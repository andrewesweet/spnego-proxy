# Which planted faults does `lab trace` find?

Measured on 2026-12-27 on a quad-core machine that other work shared, load average 2 to 8. Seed 1, 300
scenarios for the tunnel and 100 for the breaker. "Count" is the number of rejected scenarios that the
unbroken build does not show, "first" the number of the first one, counted from 0. Layers: `order` is
TLC against the model, `limits` the check of times and of what must happen in the end.

## Tunnel, faults in the reference proxy

`lab trace -bin traceref -proxy-args -fault=NAME`. Without a fault the reference proxy is accepted:
300 of 300 on seeds 1 and 2 with the build of these numbers.

| Fault | Verdict | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- | --- |
| `first-fin` closes both sides on the first FIN | caught | order | 62 | 13 | TUNNEL-14 |
| `end-early` passes on the end before the last bytes | caught | order, limits | 45 | 13 | TUNNEL-12, 14 |
| `early-bytes` sends early bytes before the 200 | caught | order | 62 | 2 | TUNNEL-10 |
| `lose-held` loses held bytes on an abort | caught | limits | 1 | 168 | TUNNEL-15 |
| `miss-abort` sees no abort while it is blocked | caught | limits | 4 | 15 | TUNNEL-15 |
| `idle-up-only` only the client's bytes restart the idle clock | caught | order | 8 | 5 | TUNNEL-16 |
| `shared-clock` reverse traffic hides a blocked write | caught | limits | 5 | 22 | TUNNEL-16 |
| `cut-fin` ends a cut refusal with a FIN | caught | order | 3 | 178 | TUNNEL-9 |
| `inject` adds bytes to a broken tunnel | caught | order, limits | 9 | 4 | TUNNEL-11 |
| `lost-retry` sends the CONNECT again after a loss | caught | order | 10 | 33 | TUNNEL-7 |
| `no-drain` closes at once after a refusal | caught | order | 5 | 117 | TUNNEL-8, 17 |
| `nothing` does nothing after the 200 | caught | limits, order | 129 | 4 | TUNNEL-12, 14 |
| `one-loop` one blocked direction stops the other | caught | limits | 9 | 22 | TUNNEL-12 |
| `keep-far` keeps the far connection after an abort | caught | limits | 4 | 41 | TUNNEL-15 |
| `outlive` lives on after D | caught | limits | 7 | 39 | TUNNEL-17 |
| `no-dial-time` waits for a dial without a limit | caught | limits | 9 | 42 | TUNNEL-6 |

`lose-held`, `cut-fin` and `no-drain` show in at most 5 of 300 scenarios. A run with fewer scenarios can
miss them.

## Tunnel, broken Go builds

The unbroken Go build has rejections of its own. Only what comes on top counts here.

| Build | Verdict | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- | --- |
| the release before the idle clock was mended | caught | order | 2 | 91 | TUNNEL-16 |
| `01-connect-port-allowlist` | caught | order, limits | 4 | 151 | TUNNEL-3, 4 |
| `03-proxy-authenticate-leaked` | caught | limits | 10 | 0 | TUNNEL-7 |
| `07-interim-1xx` | caught | order, limits | 44 | 8 | TUNNEL-4, 5, 6 |
| `13-idle-timeout-per-direction` | caught | order | 10 | 20 | TUNNEL-14, 16 |
| `14-drain-cuts-busy` | caught | order | 8 | 174 | TUNNEL-17 |
| `16-tls-name-not-verified` | caught | order, limits | 1 | 117 | TUNNEL-6, 7 |
| `17-reads-on-for-ever` | caught | limits | 13 | 5 | TUNNEL-8 |
| `05-duplicate-content-length` | missed | | | | plain HTTP requests, which this tool does not send |
| `18-second-read-deadline` | missed | | | | the keep-alive of plain HTTP, the same |

`02`, `04`, `06`, `08`, `09` and `15` concern plain HTTP too and were not run.

## Breaker, broken Go builds

The patches without a number are in this directory.

| Build | Verdict | Layer | Count | First | Rule |
| --- | --- | --- | --- | --- | --- |
| `10-breaker-threshold-off-by-one` opens one failure late | caught | order | 7 | 4 | BREAKER-9, 1 |
| `11-login-retried-after-rejected-password` | caught | order | 26 | 2 | BREAKER-5 |
| `12-half-open-admits-two` probes twice at once | caught | order | 10 | 3 | BREAKER-1, 9 |
| `breaker-resave` sends the rejected password again after a save | caught | order | 6 | 2 | BREAKER-5 |
| `breaker-closes-early` closes after half of C | caught | order | 7 | 0 | BREAKER-9 |
| `breaker-refuses-joiners` refuses who comes during an attempt | caught | order | 41 | 4 | BREAKER-1, 2, 8, 9 |

The `limits` layer finds no breaker fault here: it checks tokens, answers and the text of refusals, and
none of these builds breaks those.
