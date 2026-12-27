# Go port log

Round one was led by Claude Opus and reviewed by GPT-6.3 Astra. Its notes
are in #330 and #356. For round two Astra leads, DeepSeek V4.1 Flash helps
with tests, documentation and reading results, and Opus reviews.

## Round two, part A

Work began at 12:44 UTC on 27 December. The base was contract v2 and moved
to v2.1 at 13:30. This work changes the proxy to meet the contract. No
benchmark or part B experiment was run.

| Area | Added | Removed | Approximate active minutes |
| --- | ---: | ---: | ---: |
| HTTP | 1272 | 358 | 10 |
| TUNNEL | 958 | 153 | 11 |
| BREAKER | 966 | 193 | 16 |
| Shared flags, configuration, dependencies and test harness | 395 | 111 | 4 |
| Documentation and native test registration | 422 | 199 | 5 |

Counts are from `git diff --numstat 4410f33`, including tests and excluding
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
different effects on the two counters.

### Platform coverage

No new `unsafe`, foreign function interface or C code. The existing
`golang.org/x/sys` dependency is now direct for socket and terminal
operations. On Linux FEAT-AUTH-10.native is NOT-COVERED. The macOS GSS
provider checks credentials on the first request so startup cannot contact
a KDC. A cross-build with CGO disabled cannot test that provider. The
macOS trial still has to check cache error reporting (BREAKER-13 row 2)
and whether a blocked native call can be ended at the attempt deadline.
