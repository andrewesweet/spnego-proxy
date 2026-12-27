# Which planted faults does `lab trace` find?

Measured on 2026-12-27 on a quad-core machine that other work shared, two runs at a time. Seed 1, 300
scenarios for the tunnel and 100 for the breaker. "Count" is the number of rejected scenarios, "first"
the number of the first one, counted from 0. Layers: `order` is TLC against the model, `limits` the
check of times, of kernel counters and of what must happen in the end. "Rule" names what the reports
name, the most frequent first. The faults of the three ports are in [PORTS.md](PORTS.md).

## Faults in the reference proxy

```sh
lab trace -bin traceref -known none -no-shrink -proxy-args=-fault=NAME                 # tunnel
lab trace -bin traceref -known none -no-shrink -area breaker -proxy-args=-fault=NAME   # breaker
```

Without a fault, and with no known difference allowed, the reference proxy is accepted on seeds 1, 2 and
3: 300 of 300 tunnel scenarios and 100 of 100 breaker lives each time, none undecided.

All 41 tunnel faults and all 21 breaker faults are caught.

| Tunnel fault | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- |
| `no-commit` a target that aborts right after its agreement gets a 502 | limits | 9 | 24 | TUNNEL-4 |
| `no-dial-time` no limit for the connection attempt | limits | 6 | 42 | TUNNEL-6 |
| `no-setup` no limit for the set-up | limits | 20 | 20 | TUNNEL-6 |
| `setup-early` S counts from the connection | order, limits | 6 | 20 | TUNNEL-6 |
| `setup-restart` a 407 starts S anew | limits | 1 | 66 | TUNNEL-6 |
| `bare` the first CONNECT has no token | limits | 211 | 0 | TUNNEL-7 |
| `decline` answers a 407 with a refusal | order | 20 | 2 | TUNNEL-7 |
| `lost-retry` repeats a CONNECT that was lost | order | 7 | 33 | TUNNEL-7 |
| `same-token` sends the first token again | limits | 20 | 2 | TUNNEL-7 |
| `setup-407` names the 407 when S has passed | order | 20 | 20 | TUNNEL-7 |
| `no-drain` closes at once after a refusal | limits, order | 55 | 9 | TUNNEL-8, 19, 17 |
| `cut-fin` ends a cut refusal with FIN | order | 1 | 178 | TUNNEL-9 |
| `drop-members` removes the upstream's members of Proxy-Status | limits | 3 | 198 | TUNNEL-9 |
| `keep-hop` passes on a Proxy-Status that Connection names | limits | 4 | 52 | TUNNEL-9 |
| `mute` says nothing about the origin of a refusal | limits | 24 | 2 | TUNNEL-9 |
| `early-bytes` sends the client's early bytes before the 200 | order, limits | 43 | 2 | TUNNEL-10, 20 |
| `inject` writes an error message into the tunnel | limits, order | 17 | 18 | TUNNEL-11, 20 |
| `nothing` opens tunnels and moves no byte | limits, order | 124 | 5 | TUNNEL-12, 14, 15, 20 |
| `end-early` passes on the end before the last bytes | order, limits | 41 | 13 | TUNNEL-14, 12, 20, 15, 16, 4 |
| `first-fin` closes both connections on the first end of sending | order, limits | 64 | 8 | TUNNEL-14, 20, 16, 19, 17, 15 |
| `cut-end` ends a cut tunnel with FIN | order, limits | 112 | 0 | TUNNEL-15, 16, 17 |
| `keep-far` waits for R when the client is gone | limits | 3 | 119 | TUNNEL-15 |
| `lose-held` discards what it holds when a side aborts | limits | 5 | 12 | TUNNEL-15 |
| `miss-abort` does not see an abort while its buffer is full | limits | 6 | 15 | TUNNEL-15 |
| `no-cut-limit` waits for acknowledgements without a limit | limits | 9 | 15 | TUNNEL-15, 16 |
| `rash-reset` resets before everything is acknowledged | limits | 12 | 7 | TUNNEL-15, 16 |
| `idle-up-only` only bytes from the client restart the idle clock | order | 7 | 5 | TUNNEL-16, 20 |
| `late-room` passes held bytes on after T when room comes | limits | 6 | 96 | TUNNEL-16, 20 |
| `one-loop` a blocked write stops the other direction | limits | 11 | 22 | TUNNEL-16, 12, 15, 20 |
| `shared-clock` reverse traffic restarts the clock of a blocked write | limits, order | 5 | 22 | TUNNEL-16, 20, 15 |
| `deadline-fin` ends open tunnels with FIN at D | order | 7 | 10 | TUNNEL-17 |
| `minus-drain` takes a negative drain timeout for no limit | limits | 2 | 145 | TUNNEL-17 |
| `outlive` does not end at D | limits | 9 | 6 | TUNNEL-17 |
| `stop-drop` the signal refuses admitted CONNECTs | order | 4 | 10 | TUNNEL-17 |
| `zero-drain` takes a drain timeout of 0 for no limit | limits | 2 | 6 | TUNNEL-17 |
| `half-free` a half-closed tunnel takes no place | limits | 3 | 79 | TUNNEL-19 |
| `idle-free` a client that sends nothing takes no place | limits | 7 | 4 | TUNNEL-19, 15 |
| `count-held` counts bytes that it received and not only what it passed on | limits | 7 | 96 | TUNNEL-20 |
| `log-twice` writes two lines | limits | 135 | 0 | TUNNEL-20 |
| `no-log` writes no line when a tunnel closes | limits | 41 | 0 | TUNNEL-20 |
| `wrong-reason` every tunnel is completed | order, limits | 117 | 0 | TUNNEL-20 |

| Breaker fault | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- |
| `setup-kills` S ends the attempt of the request that it refuses | order | 3 | 21 | BREAKER-1, 2 |
| `burst-retry` after a failed attempt those who waited make another one | order, limits | 30 | 2 | BREAKER-2, 8, 7 |
| `background` a clock replaces the TGT | order | 8 | 1 | BREAKER-6 |
| `old-tgt` uses an old TGT and does not replace it | order | 8 | 1 | BREAKER-6 |
| `skip-way` a declined renewal ends the attempt | order | 3 | 38 | BREAKER-6, 3 |
| `keep-retired` sends a TGT again that the KDC has refused | order | 6 | 6 | BREAKER-7, 6 |
| `count-missing` a missing password is a failure | order | 4 | 8 | BREAKER-8 |
| `count-accepted` accepted proofs count too | order | 2 | 9 | BREAKER-9 |
| `count-refusals` a refusal is a failure | order | 2 | 0 | BREAKER-9 |
| `old-service` keeps the old service ticket when a new one is granted | limits, order | 6 | 1 | BREAKER-10 |
| `same-authenticator` sends one token with every request | limits | 51 | 1 | BREAKER-10, 11 |
| `retry-after` answers with 503 and Retry-After, which is for the next major version | limits | 55 | 0 | BREAKER-13 |
| `edit-clears` a new password clears the proof count | order | 1 | 34 | BREAKER-15 |
| `no-proof-limit` nothing limits the proofs | order | 7 | 2 | BREAKER-15 |
| `short-pause` the pause lasts a quarter of Z | order | 3 | 2 | BREAKER-15 |
| `decline` answers a 407 with a refusal | order | 6 | 44 | BREAKER-16 |
| `drop-ticket` a 407 drops the service ticket | order | 1 | 90 | BREAKER-16 |
| `no-refresh` no request causes a refresh | order | 15 | 1 | BREAKER-16, 3, 6 |
| `path-refresh` a request waits for the replacement of an old TGT | order | 4 | 6 | BREAKER-16, 2 |
| `plain-again` sends a GET again after a 407 | order | 4 | 3 | BREAKER-16 |
| `refresh-each` each 407 asks for a new service ticket | order | 3 | 6 | BREAKER-16, 6 |

`cut-fin`, `setup-restart`, `drop-ticket` and `edit-clears` show in one scenario only. A
shorter run, or a later change of the generator, can miss them.

## Broken Go builds

These have today's known differences and today's faults. So "count" and "first" take only the scenarios
that are accepted for the unbroken build. It has 31 rejected tunnel scenarios and 8 rejected breaker lives.

| Tunnel build | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- |
| `01-connect-port-allowlist` | order, limits | 2 | 151 | TUNNEL-3, 4, 15 |
| `03-proxy-authenticate-leaked` | limits | 5 | 11 | TUNNEL-7 |
| `07-interim-1xx` | order, limits | 38 | 1 | TUNNEL-4, 5, 8, 6 |
| `13-idle-timeout-per-direction` | order | 7 | 85 | TUNNEL-16 |
| `14-drain-cuts-busy` | order | 6 | 121 | TUNNEL-17, 8 |
| `16-tls-name-not-verified` | order, limits | 1 | 117 | TUNNEL-6, 7 |
| `17-reads-on-for-ever` | limits | 22 | 5 | TUNNEL-8 |
| an older release, which cuts a busy tunnel at T if payload came with the 200 | order | 1 | 286 | TUNNEL-16 |

`05-duplicate-content-length` and `18-second-read-deadline` break plain HTTP requests, which the tunnel
scenarios do not send. An earlier build of the tool missed both, and they were not run again. `02`, `04`,
`06`, `08`, `09` and `15` concern plain HTTP too and were never run.

| Breaker build | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- |
| `10-breaker-threshold-off-by-one` opens one failure late | order | 11 | 4 | BREAKER-9, 1 |
| `11-login-retried-after-rejected-password` | order | 14 | 14 | BREAKER-5 |
| `12-half-open-admits-two` probes twice at once | order | 9 | 4 | BREAKER-9, 1 |
| `breaker-resave` sends the rejected password again after a save | order | 3 | 30 | BREAKER-5 |
| `breaker-closes-early` closes after half of C | order | 11 | 0 | BREAKER-9, 1 |
| `breaker-refuses-joiners` refuses who comes during an attempt | order | 47 | 0 | BREAKER-1, 2, 9 |

The patches without a number are in this directory.

The older release fails 5 of 5 repeats of scenarios 89, 151, 163 and 255 of seed 2. Seed 1 has only one
scenario on a plain connection that shows its fault.
