# Models of the rules

| Files | What they check | Time on a quad-core from 2012 |
| --- | --- | --- |
| `Breaker.tla`, `Trace.tla`, `breaker.py` | BREAKER-1 to 16: 213 runs, 55 of them with a planted fault | 3 min 30 s |
| `Tunnel.tla`, `Sockets.tla`, `cases.tsv`, `tunnel.py` | TUNNEL-1 to 20: 292 runs, 65 planted faults | 6 min 50 s |
| `Budget.tla`, `budget.sh` | what BREAKER-15 means for the directory: 9 runs, 5 of which must find a fifth failed logon | 10 s |

Set `TLA2TOOLS` to the path of `tla2tools.jar` 1.7.4, and `JAVA` if `java` is not on the path. Each script
compares every verdict with the wanted one and ends with 1 if one differs. Run them after any change to
a rule.

`breaker-trace.md` and `tunnel-trace.md` say how a recording of a real proxy is matched to a model.

A pass holds for the small numbers of clients, bytes and time steps in the configurations. It says
nothing about a port. That takes recordings.

## What the models say about the adopted promises

| Promise | Checked, and the planted faults that must be caught | Not checked here |
| --- | --- | --- |
| B1 | a failure refuses every request in the attempt (`again`) | that `L` is 30 s |
| B2 | no proof once the count is used up, in any order of copies, edits and lost answers (`copyFree`, `refundAll`, `shortPause`, `editTries`). `Budget.tla`: at most four failed logons | the flag names, a real directory |
| B4 | a held ticket serves every request, whatever the KDC does (`held`, `noHold`, `drop407`) | |
| B6 | every attempt has a request as its cause (`background`) | a KDC message that a library sends by itself |
| B7 | the first request after the replacement time causes a refresh and is not delayed (`noRefresh`, `dropRefresh`, `noPause`) | that a refresh is finished before the TGT ends. That depends on the KDC |
| B8 | a missing value leaves the count alone (`missingFails`) | what the macOS library reports |
| T1 | every living side of a cut tunnel is reset, and not before the acknowledgement, F or D (`cutEnd`, `tFin`, `dFin`, `rashReset`) | whether the receiver's program still reads what had arrived. A process that is killed |
| T2 | the limit runs through every phase and nothing resets it (`setupGap`). With it every admitted request ends | the 10 minutes, the choice of the error type for each phase |
| T3 | the number of served clients, half-closed tunnels and drains included (`slotLeak`, `drainFree`) | the listen queue of the kernel, clients that send nothing |
| T4 | the signal is no cause of a refusal, and an agreement leads to a commit after it (`stopDrop`) | |
| T5 | one line for each tunnel, with the first cause and the bytes passed on (`noLog`, `wrongWhy`, `countHeld`) | the JSON text and the names of the fields |
| T6 | no first CONNECT on a connection that is older than its request (`borrow`) | |
| T7 | a challenge leads to a second CONNECT with another token and never to a third (`bare`, `decline`, `oldToken`, `lazy407`, `third407`). At most one refresh in `C`, and no login that the rules forbid (`login407`) | the two models together. Tunnel takes the token as given, and Breaker takes the 407 as given |
| T8 | the refusals of the proxy and those passed on are marked apart (`mute`) | the text of the field and the members before it |
