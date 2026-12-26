# Models of the rules

| Files | What they check | Time on a quad-core from 2012 |
| --- | --- | --- |
| `Breaker.tla`, `Trace.tla`, `breaker.py` | BREAKER-1 to 14: 178 runs, 41 of them with a planted fault | 2 min 16 s |
| `Tunnel.tla`, `Sockets.tla`, `cases.tsv`, `tunnel.py` | TUNNEL-1 to 18: 252 runs, 50 planted faults | about 5 min |
| `Budget.tla`, `budget.sh` | the bound of PROMISE-B2: 9 runs, 5 of which must find a fifth failed logon | 10 s |

Set `TLA2TOOLS` to the path of `tla2tools.jar` 1.7.4, and `JAVA` if `java` is not on the path. Each script
compares every verdict with the wanted one and ends with 1 if one differs. Run them after any change to
a rule.

`breaker-trace.md` and `tunnel-trace.md` say how a recording of a real proxy is matched to a model.

A pass holds for the small numbers of clients, bytes and time steps in the configurations. It says
nothing about a port. That takes recordings.
