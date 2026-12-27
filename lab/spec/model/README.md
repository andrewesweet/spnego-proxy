# Models of the rules

| Files | What they check | Time on one shared core of a quad-core from 2012 |
| --- | --- | --- |
| `Breaker.tla`, `Trace.tla`, `breaker.py` | BREAKER-1 to 16: 275 runs, 80 of them with a planted fault | 11 min 49 s |
| `Credentials.tla`, `breaker.py` | BREAKER-7 to 11: 10 runs, including eight planted faults and a witness | Not timed |
| `Tunnel.tla`, `Sockets.tla`, `cases.tsv`, `tunnel.py` | TUNNEL-1 to 20: 326 runs, 84 of them with a planted fault | 23 min 6 s |
| `Places.tla`, `places.sh` | the clients above K in TUNNEL-19: 22 runs, 13 of them with a planted fault | 5 min 14 s |
| `Budget.tla`, `budget.sh` | what BREAKER-15 means for the directory: 9 runs, 5 of which must find a fifth failed logon | 29 s |

The breaker models start with requests that need a token. They have no state for an authenticated
connection. In `lab trace` each GET starts a new client connection and asks for `Connection: close`.
The tunnel models cover CONNECT only. The wire case `keepalive-2-open-breaker` checks BREAKER-10 (e)
on a persistent connection. The models include the time and outcome of an attempt. They do
not choose a KDC or inspect SRV queries. BREAKER-17 has a native demand, FEAT-RULE-49,
and a failure counting case, FEAT-RULE-70.

The 285 runs of `breaker.py` include the ten selected by `^credentials_`.
In that model an unusable service grant opens a two-tick cooldown.
A cache replacement must leave the deadline alone and supply the next
attempt. Independently, token times follow a wall clock that steps from
1 to 1001 and back to 1. The witness reaches a successful retry with the
new cache and four distinct tokens. The native tests in
[the contract](../../contract/V235.md) check the ports at those boundaries.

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
| B2 | no proof once the count is used up, in any order of copies, edits and lost answers (`copyFree`, `refundAll`, `shortPause`, `editTries`). A proof whose answer the proxy no longer waits for stays on the count (`refundLost`) and stays the only one of its attempt (`proveAgain`). The pause ends (`foreverSpent`). `Retry-After` is the longest wait (`shortRetry`). `Budget.tla`: at most four failed logons | the flag names, a real directory |
| B4 | a held ticket serves every request, whatever the KDC does (`held`, `noHold`, `drop407`) | |
| B5 | 500 with the configuration type exactly if the password is stopped, its value is missing, or the KDC named error 6, 7 or 23, and else 503 with a wait (`hideStop`, `hideName`, `cryAct`). No wait beside a 500 and none missing beside a 503 (`waitAct`, `noRetry`). The wait is the one that still bars the request, or 1 (`zero`, `shortRetry`) | the text of the body, the seconds. In cache mode both answers pass for an attempt that sent nothing, because the library may hide the cause |
| B6 | every attempt has a request as its cause (`background`) | a KDC message that a library sends by itself |
| B7 | a request that finds the TGT due causes a refresh and is not delayed (`noRefresh`, `dropRefresh`, `noPause`). An attempt from then on, an ordinary one too, ends with a new TGT if the KDC and the login allow it (`emptyRefresh`), and does not give up while the other way to one is open (`skipWay`). Service tickets that end before the TGT, and TGTs that cannot be renewed, are in the runs | that a refresh is finished before the TGT ends. That depends on the KDC. The number of packets |
| B8 | a missing value alone leaves the count alone (`missingFails`), and a KDC exchange that fails is counted | what the macOS library reports |
| T1 | every connection of a cut tunnel that is still open is reset, in its final drain at D too (`cutEnd`, `tFin`, `dFin`, `drainD`), and not before the acknowledgement, F or D (`rashReset`). Once the proxy knows of the acknowledgement, F does not pass before the reset (`lazyReset`). What found no room at T is never passed on (`lateRoom`). An acknowledgement follows the arrival | whether the receiver's program still reads what had arrived. How a proxy asks its TCP: one that never learns of an acknowledgement passes too. A process that is killed |
| T2 | the limit runs from the admission through every phase, compared with the true time (`setupGap`, `restart`, `restartByte`), and it wins over a 407 (`setup407`). With it every admitted request ends | the 10 minutes, the choice of the error type for each phase |
| T3 | `Tunnel.tla`: the number of client connections that are served: silent ones, half-closed tunnels and drains included (`slotLeak`, `drainFree`, `silentFree`). `Places.tla`: at most Q more are taken (`noSmallLimit`, `drainFree`), a 503 comes after W and only without a free place (`atOnce`, `noLook`), a silent client and one that never closes hold nothing for longer than W + F (`forever`, `silentHold`, `holdDrain`), every client that connects gets a place or the 503 (`drop`, `foreverTurn`), and the signal ends the wait (`lateServe`) | the two models together, the length of the listen queue, idle clients between two requests, a K above 2, the answer to `HEAD`, `-allowed-ips` |
| T4 | the signal is no cause of a refusal, and an agreement that arrives after it is read (`stopDrop`). Agreement and commit are one step (`splitCommit`) | a target that resets right after its handshake |
| T5 | one line for each tunnel, with the bytes passed on and the first cause, which is read from the history (`noLog`, `wrongWhy`, `countHeld`, `swapAbort`, `swapClock`) | the JSON text and the names of the fields |
| T6 | no first CONNECT on a connection that was not opened for it, from a pool that this run has filled too (`borrow`) | |
| T7 | a challenge leads to a second CONNECT with another token and never to a third (`bare`, `decline`, `oldToken`, `lazy407`, `third407`), also when the KDC brings no new ticket (`refuseKept`). A plain request is sent once (`plainAgain`), and its refusal names the 407. At most one refresh in `C`, and no login that the rules forbid (`login407`) | the two models together. Tunnel takes the token as given, and Breaker takes the 407 as given |
| T8 | the refusals of the proxy and those passed on are marked apart (`mute`). A failure of TLS is named by what the proxy saw, also after the handshake (`tlsName`, `tlsAlert`) | the text of the field, the members before it, and the field that `Connection` names |

Weak fairness of the proxy's own steps is assumed in the progress checks of the tunnel. One check of
the breaker asks only that time passes, requests keep coming and the KDC answers well before the clock
moves. So it rejects a proxy that is safe and useless (`refuseAll`, `giveUp`, `dropGrant`). A KDC that
needs a part of `L` for good answers is not in it.
