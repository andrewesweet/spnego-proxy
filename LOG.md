# Go port log

Round one was led by Claude Opus and reviewed by GPT-6.3 Astra. Its notes
are in #330 and #356. For round two Astra leads, DeepSeek V4.1 Flash helps
with tests, documentation and reading results, and Opus reviews.

## Round two, part A

Work began at 12:44 UTC on 27 December. The base was contract v2 and moved
to v2.1 at 13:30 and v2.2 at 14:10. Opus reviewed the changes at 13:39–13:47.
No benchmark or part B experiment was run.

| Area | Added | Removed | Approximate active minutes |
| --- | ---: | ---: | ---: |
| HTTP | 1319 | 363 | 10 |
| TUNNEL | 1404 | 157 | 24 |
| BREAKER | 1581 | 237 | 24 |
| Shared flags, configuration, dependencies and test harness | 397 | 112 | 4 |
| Documentation and native test registration | 438 | 199 | 7 |

Counts are from `git diff --numstat cc5fb65`, including tests and excluding
this log. Each file counts once. The HTTP row includes the shared head
reader, error responses and routing. TUNNEL includes startup, shutdown,
dialling, upstream TLS and 407 tests. BREAKER includes password input,
ticket acquisition, the authenticator clock and macOS authentication.
Minutes estimate hands-on work from the edit and test timeline. Helpers
worked in parallel. Lock waits, unattended test runs and the separate
release work on master are excluded.

### HTTP

Go's HTTP parser and writer handle bodies and keep-alive. The parser
also discards original fields, accepts bare LF and consumes some framing
metadata. We count and check the wire head before parsing it and keep
the original fields for TRACE. The reader keeps buffered bytes with the
right exchange. Both the direct and upstream paths check that the whole
request was consumed before reusing the connection after an error.

An authenticated upstream connection needs no further token for a plain
request. With the breaker open a GET on it still succeeds. A CONNECT
requires a fresh connection and fails if it cannot get a token.

### TUNNEL

One deadline covers setup, including a second CONNECT after a challenge.
Two copy loops let a blocked reader coexist with traffic in the reverse
direction. One coordinator decides how to close both sockets and logs the
byte counts. The existing TCP copy path and TLS record handling remain.

A reset can appear as EOF when a simultaneous write consumed the socket
error. Seed 1 exposed both the incorrect FIN and the wrong log reason.
The Linux regression consumes the error before delivering EOF to the
coordinator. Polling the socket also detects a reset behind unread bytes.
The transmit queue tells us when resetting the other end is safe. Without
that information the proxy allows the full five seconds for delivery.

The shutdown deadline needs three different outcomes. An unanswered
CONNECT closes quietly. A partial HTTP/1.0 refusal needs a reset because
EOF would complete it. A committed tunnel joins shutdown before writing
the 2xx so a stalled write cannot delay its reset or lose its log line.

The Go TLS client can report an unauthenticated TCP end as EOF. The
transport distinguishes it from a TLS close notification. Tests check
the different orders required by TLS 1.2 and TLS 1.3.

### BREAKER

A mutex protects admission, cached tickets and settlement. A channel
shares one result. The attempt has its own context so a departing client
cannot erase the outcome. A cached service ticket remains usable during a
refresh. A single clock follows the provider across ticket replacements,
including the library fallback. A large backwards clock step may still
put the time outside the service's allowed skew.

The high-level Kerberos client can retransmit a proof without consulting
the account guard. We use gokrb5 to make and verify messages with a
deadline covering discovery and the TCP exchanges. Password mode requires
a KDC reachable over TCP. The proxy asks for non-renewable tickets and
replaces them on demand. An accepted proof and a service ticket have
different effects on the two counters. The resolver uses explicit KDCs
first and only queries DNS when enabled. Tests use a scripted resolver
to check priority, empty answers and the service-unavailable marker.

### Platform coverage

No new `unsafe`, foreign function interface or C code. Existing dependencies
`golang.org/x/sys` and `golang.org/x/net` are now direct.
On Linux FEAT-AUTH-10 is NOT-COVERED. The macOS GSS
provider checks credentials on the first request so startup cannot contact
a KDC. A Darwin arm64 cross-build with CGO disabled passed. It neither
type-checks nor exercises the GSS provider.
The macOS trial still has to check cache error reporting (BREAKER-13 row 2)
and whether a blocked native call can be ended at the attempt deadline.

### Results on contract v2.2

The Linux runs finished at 14:58 UTC on 27 December. The tested code is
`bdc9c3f`. Only this log changed after the runs.

- `lab check` passed the toolchain, format, lint and test steps.
- `lab conform` passed all 224 wire demands (98 P0, 106 P1, 20 P2).
- `lab native` passed 17 of 18, including FEAT-RULE-49. The macOS
  exception above is the only uncovered demand.
- `lab trace -known none` accepted 314 tunnel and 116 breaker scenarios
  on each of seeds 1, 2, 3, 17 and 83. All 2,150 were decided. There
  were no tool errors.

### Handover after part A

PR #370 merged at `52633ec` with Go head `8664e4f`. The orchestrator
independently confirmed the check, wire and native results and accepted
all 860 scenarios on seeds 9301 and 9302. The two GSS questions above
are on the macOS trial list.

The branch has taken the merge back from `lab/port-comparison`. Wait for
the agreed v2.3 text before implementing the six library demands. Part B
has not started. Work for releases from `master` stays separate.
