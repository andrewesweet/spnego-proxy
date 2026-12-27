# Models of the rules

| Files | What they check | Time on a quad-core from 2012 |
| --- | --- | --- |
| `Breaker.tla`, `Trace.tla`, `breaker.py` | BREAKER-1 to 16: 253 runs, 70 of them with a planted fault | 5 min 46 s |
| `Tunnel.tla`, `Sockets.tla`, `cases.tsv`, `tunnel.py` | TUNNEL-1 to 20: 323 runs, 83 of them with a planted fault | 10 min 27 s |
| `Budget.tla`, `budget.sh` | what BREAKER-15 means for the directory: 9 runs, 5 of which must find a fifth failed logon | 31 s |

Set `TLA2TOOLS` to the path of `tla2tools.jar` 1.7.4, and `JAVA` if `java` is not on the path. Each script
compares every verdict with the wanted one and ends with 1 if one differs. Run them after any change to
a rule.

`breaker-trace.md` and `tunnel-trace.md` say how a recording of a real proxy is matched to a model.

A pass holds for the small numbers of clients, bytes and time steps in the configurations. It says
nothing about a port. That takes recordings.

## What the models say about the adopted promises

Each check compares what happened with what was due. What was due comes from the arrivals, the answers
and the true time, and not from the choice that the model of the proxy makes. So a planted fault is
caught by the check for its own reason, and `breaker.py` and `cases.tsv` name that check.

| Promise | Checked, and the planted faults that must be caught | Not checked here |
| --- | --- | --- |
| B1 | a failure refuses every request in the attempt (`again`), loses none (`loseWaiter`), and does not come while the KDC answers well (`giveUp`, `giveUpNow`). An attempt that waits for no answer goes on or ends at once (`dawdle`). An answer to a message that it no longer waits for grants and marks nothing (`lateMark`, `lateGrant`) | that `L` is 30 s. An answer that is good for the protocol and slow |
| B2 | no proof once the count is used up, in any order of copies, edits and lost answers (`copyFree`, `refundAll`, `shortPause`, `editTries`). A proof whose answer the proxy no longer waits for stays on the count (`refundLost`) and stays the only one of its attempt (`proveAgain`). The pause ends (`foreverSpent`). The later `Retry-After` is the longest wait (`shortRetry`), and the answer of today has none. `Budget.tla`: at most four failed logons | the flag names, a real directory |
| B4 | a held ticket serves every request, whatever the KDC does (`held`, `noHold`, `drop407`) | |
| B6 | every attempt has a request as its cause (`background`) | a KDC message that a library sends by itself |
| B7 | a request that finds the TGT due causes a refresh and is not delayed (`noRefresh`, `dropRefresh`, `noPause`). An attempt from then on, an ordinary one too, ends with a new TGT if the KDC and the login allow it (`emptyRefresh`), and does not give up while the other way to one is open (`skipWay`). Service tickets that end before the TGT, and TGTs that cannot be renewed, are in the runs | that a refresh is finished before the TGT ends. That depends on the KDC. The number of packets |
| B8 | a missing value alone leaves the count alone (`missingFails`), and a KDC exchange that fails is counted | what the macOS library reports |
| T1 | every connection of a cut tunnel that is still open is reset, in its final drain at D too (`cutEnd`, `tFin`, `dFin`, `drainD`), and not before the acknowledgement, F or D (`rashReset`). Once the proxy knows of the acknowledgement, F does not pass before the reset (`lazyReset`). What found no room at T is never passed on (`lateRoom`). An acknowledgement follows the arrival | whether the receiver's program still reads what had arrived. How a proxy asks its TCP: one that never learns of an acknowledgement passes too. A process that is killed |
| T2 | the limit runs from the admission through every phase, compared with the true time (`setupGap`, `restart`, `restartByte`), and it wins over a 407 (`setup407`). With it every admitted request ends | the 10 minutes, the choice of the error type for each phase |
| T3 | the number of client connections that are taken and not closed: silent ones, half-closed tunnels and drains included (`slotLeak`, `drainFree`, `silentFree`). A free place is filled | the listen queue of the kernel, idle clients between two requests, a K above 1 |
| T4 | the signal is no cause of a refusal, and an agreement that arrives after it is read (`stopDrop`). Agreement and commit are one step (`splitCommit`) | a target that resets right after its handshake |
| T5 | one line for each tunnel, with the bytes passed on and the first cause, which is read from the history (`noLog`, `wrongWhy`, `countHeld`, `swapAbort`, `swapClock`) | the JSON text and the names of the fields |
| T6 | no first CONNECT on a connection that was not opened for it, from a pool that this run has filled too (`borrow`) | |
| T7 | a challenge leads to a second CONNECT with another token and never to a third (`bare`, `decline`, `oldToken`, `lazy407`, `third407`), also when the KDC brings no new ticket (`refuseKept`). A plain request is sent once (`plainAgain`), and its refusal names the 407. At most one refresh in `C`, and no login that the rules forbid (`login407`) | the two models together. Tunnel takes the token as given, and Breaker takes the 407 as given |
| T8 | the refusals of the proxy and those passed on are marked apart (`mute`). TLS failures have today's name (`tlsName`) | the text of the field, the members before it, and the field that `Connection` names |

Weak fairness of the proxy's own steps is assumed in the progress checks of the tunnel. One check of
the breaker asks only that time passes, requests keep coming and the KDC answers well before the clock
moves. So it rejects a proxy that is safe and useless (`refuseAll`, `giveUp`, `dropGrant`). A KDC that
needs a part of `L` for good answers is not in it.
