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

The branch took the merge back from `lab/port-comparison`. Work for
releases from `master` stays separate.

## Round two, contracts v2.3 and v2.3.1

Work started at 15:47 UTC on 27 December. The base was `608af0c`.
Astra implemented the changes. Opus reviewed `7e44bf6` once, before the
last proof and TLS tests. Counts include tests and exclude this log.
Times estimate hands-on work, excluding the interruption, lock waits
and unattended runs.

| Rules | Added | Removed | Active minutes |
| --- | ---: | ---: | ---: |
| LIBRARY-1 to 3, TLS | 54 | 0 | 2 |
| LIBRARY-4 to 7, Kerberos | 225 | 6 | 6 |
| LIBRARY-8, address fallback and DNS test helper | 170 | 20 | 5 |
| README | 37 | 2 | 1 |

No new unsafe code, FFI, C or dependencies. No benchmark or part B work.

- The TLS client already checks SANs and uses the supplied root pool.
  An issuing intermediate alone sufficed. A partial wildcard failed.
  A separate Linux test with local OCSP and CRL endpoints saw no
  lookups, with default roots or a custom bundle. A malformed OCSP
  staple did not prevent a verified connection.
- The configuration parser drops unsupported types. Reject an empty
  result at startup before the password prompt, naming the setting.
  AS and TGS request tests preserved opposite AES preference orders
  even with only AES256 in `permitted_enctypes`. Check the challenge
  and the resulting proof type against the login list too.
- The verifier can accept a ticket with a recent authentication time
  and a start outside the tolerance. Check the start separately.
  A decrypted reply matching this login confirms the proof even if
  local time checks refuse the grant. Disposable MIT KDCs at both
  −90 s and +90 s confirmed refusal at 5 s for login and service
  tickets and acceptance at 180 s. With a one-proof limit, a second
  attempt still reached the KDC. Realm keys match without case.
- Go starts its 300 ms fallback delay after lookup. With a 200 ms
  connection limit and a silent first family both routes returned 504.
  A 1 ns fallback solved that but opened a connection to each of two
  ready listeners. The revised delay is a quarter of the tighter
  remaining limit, bounded to 10–250 ms, or 250 ms without a limit.
  A slow lookup can still leave too little time for fallback.

### Results

On the laptop, `lab check` passed all four steps. The v2.3 catalogue
passed all 234 wire demands (100 P0, 114 P1 and 20 P2) and all 17 Linux
native checks. FEAT-AUTH-10 still needs macOS GSS. With `-known none`,
seeds 17 and 83 accepted 628 tunnel and 232 breaker scenarios. None
were undecided. The direct-loop and TGT renewal model verdicts matched
all five expected results, including the deliberately broken variants.

After merging `5afed48`, the full FEAT-RULE-50 to 59 set passed again
with `LAB_NET` unset. This includes the v2.3.1 cases for a service KDC
alone at ±90 seconds. No product code changed between the two runs.

After the dial revision in `9a09efb`, the two-listener regression and
delay tests passed ten times under the race detector. Only one family
received a connection. Both routes passed FEAT-RULE-57 with a 200 ms
dial limit and again with a 200 ms setup limit. Lint found no issues.
All ten library demands passed again with `LAB_NET` unset.

### Separate release follow-up

The published v1.3.11 Linux amd64 binary returned 502 in all four
empty-list cases and sent an AS request with no login types. With
`clockskew = 5` and the service KDC alone 90 seconds ahead or behind,
it returned 200 in both cases. Both routes also failed the 200 ms dial
test. The probe omitted the newer `-password-tries` option on that
binary. Keep these fixes for later `fix:` PRs to master, outside the
agreed release batch. Use the revised staggered delay for that work.

## Round two, contract v2.3.5

Work started at 22:04 UTC on 27 December from `b17a5ce`. Opus led and
implemented the changes. Astra reviewed the diff once. Counts include
tests and exclude this log.

| Rules | Added | Removed | Approximate active minutes |
| --- | ---: | ---: | ---: |
| Reading and design | 0 | 0 | 7 |
| HTTP-17, response head limit | 156 | 5 | 2 |
| HTTP-18, answer during an upload | 804 | 169 | 16 |
| FEAT-RULE-67 to 69, Kerberos | 559 | 171 | 7 |
| BREAKER-13, missing password | 44 | 6 | 5 |
| README | 32 | 4 | 2 |

No new dependency, FFI or C. One test changes a `time.Time` through
`unsafe`. No other way steps the wall clock without the monotonic one.

- **Head limit.** The reader already checked each line before the HTTP
  parser. It now stops at 1 MiB even inside an unfinished line. Each
  interim head starts a new budget.
- **Uploads.** One goroutine copies the body while the session reads the
  answer, as `Expect: 100-continue` already did. We rejected polling the
  server between writes, because a blocked write is the very case that
  matters. Relaying a success at once, instead of holding it until the
  upload ends, also cures a deadlock with a server that echoes a body
  larger than the socket buffers. A body that arrived with its head is
  still written first, without a goroutine. On one core other uploads
  cost 340 bytes, 7 allocations and 1 to 3 µs more than at `b17a5ce`. The
  time for a small body and for a token did not change.
- **TLS after a stopped upload.** Closing sends an alert behind the blocked
  body and can wait five seconds. Close the socket underneath instead.
- **Session keys.** gokrb5 accepts an RC4 key of any length and names a wrong
  length for aes256-cts-hmac-sha384-192. We check the length at receipt, for
  TGTs and referrals too, and make a sample token for a service ticket.
- **Clock.** The microseconds are a number within the second. No second
  returns between two backward steps, so only a backward step needs care.
  Then numbers start above all used before, until the clock passes the last
  used second. This needs five words. Our first version, one counter for all
  seconds, could repeat a pair after a million tokens.
- **Open breaker.** Trace seed 90210 found a fault that `b17a5ce` had too.
  With an open breaker and no TGT, a missing password gave 503 and not 500.
  The value is now read for each such request, as BREAKER-1 says. An older
  test forbade that read. It now checks only that a blocked file does not
  delay the answer. If the file does not answer within 10 ms, 503 remains.

Astra found nine points and all were valid. Three were serious: a silent
client kept its place after the server had answered and closed, a failed
upload hid a 407, and an answer right after a 100 left the connection open.
Two of the nine were tests that a fault could pass.

A server that ends its side may still read, and TCP does not show the
difference. So the upload then has five more seconds. We rejected stopping at
once, because it would cut a body that the server still wants.

Conform passed all 242 wire rules and native all its checks. Both trace areas
accepted seeds 4177 and 90210, and the breaker area 31337 too, all with
`-known none`. `check` passed.

Each native test caught its planted faults: a kept token and a shortened
cooldown for FEAT-RULE-67, a future high water mark, microseconds from the
clock, a cooldown on the wall clock and a wrapping counter for 68, and an
installed grant and an uncounted failure for 69. The other tests caught
13 more, one or more for each change.

## Round two, contract v2.3.6

Work started at 23:35 UTC on 27 December from `eac7db5` and the merge of
the contract. Opus led and implemented the change. Astra reviewed the diff
once. Counts include no merge and exclude this log.

| Part of HTTP-19 | Added | Removed | Approximate active minutes |
| --- | ---: | ---: | ---: |
| Reading and design | 0 | 0 | 5 |
| Proxy code | 148 | 44 | 3 |
| Tests and fuzz registration | 246 | 6 | 7 |
| README and standards document | 9 | 1 | 2 |

No new dependency, `unsafe`, FFI or C.

- **Cause.** `net/http` parses the target into a decoded path and encodes it
  again when it writes. Its parser also refuses a lone percent sign.
- **Design.** The parser now gets `/` in place of the path and query. So it
  still checks the authority, on which routing, Host and user information
  depend. `RequestURI` holds the received target. Controls and DEL are
  checked there. A small writer puts the received path into the request line
  that `net/http` writes. This also replaced the special case for OPTIONS
  without a path.
- **Rejected.** `URL.Opaque` goes out unchanged and needs no writer. But
  `net/http` adds a scheme to it if it starts with `//`, and an origin
  server must get such a path as it is. Writing the whole head ourselves
  would mean to write trailers, chunks and `Expect` too.
- **The short way** copied the line already. Its set of octets is wider now,
  so a path with a percent sign no longer takes the general path.
- **`#`** passes unchanged like any other octet. Directly after the host it
  gets 400, because there is no path to pass on.
- **Cost.** One more allocation and 41 bytes for each request on the general
  path. The short way allocates nothing, as before. Time on this machine
  varied more between two runs than between the versions.

Astra found four points and all were valid. The test of refused targets
turned debug logging on and so never took the short way. The writer reported
a wrong count after a failed write, which no caller used. The fuzz test
ignored the limit of the head, and the README was wrong about OPTIONS
with a query. Eleven planted faults were caught, two of them only after
another test.

Conform passed all 243 wire rules. Native had 0 failed and 0 without a check.
Both trace areas accepted seeds 7741 and 120361 with `-known none`. `check`
and the tests with the race detector passed.

### Deadlines seen by two clocks

With an open breaker, a password pipe without a writer sometimes gave 500
in place of 503. The pipe read compares the time with the deadline by itself
and ended before the timer of the context had fired. Its reason was thrown
away, and the context, asked in its place, had no error yet. So the slow file
counted as missing. The fault is there since `8fdba1b`.

The read now reports why it has no value, and that alone decides. We looked
at each place that reads a context's error after a deadline and found two
more. A dial that ended at the limit for the tunnel setup could name the dial
limit in the text of its 504. A good password could count as missing if the
attempt ended right after the read.

| 300 runs with the race detector | Alone | Beside 16 busy loops |
| --- | ---: | ---: |
| Before | 16 failed | 38 failed |
| After | 0 failed | 0 failed |

New tests force the order with a context whose deadline has passed and whose
timer never fires. They fail on the old code. Code 44 lines added and 21
removed, tests 92 and 4, about 10 active minutes. Both trace areas accepted
seeds 5023 and 88117. All other checks passed as before.

## Round two, part B

Work started at 01:10 UTC on 28 December from `2c84a63`. Opus led and
implemented the change. All seven ideas were written, tested and pushed on
branches of their own by 02:30. The other time went to checks. The numbers
come from the filter race: six blocks, one core, new divided by old, with
95 % intervals. Lines exclude tests.

| Idea | Compared with | Target | Added | Removed |
| --- | --- | --- | ---: | ---: |
| One event loop for open tunnels | `2c84a63` | S5 memory 0.491 [0.478, 0.507], S2 CPU 0.952 [0.903, 0.993] | 868 | 327 |
| Only descriptors for open tunnels | event loop | S5 memory 0.854 [0.834, 0.877] | 143 | 36 |
| Give memory back after a burst | event loop | S5 memory 0.812 [0.794, 0.823] | 54 | 0 |
| Direct socket calls | `2c84a63` | S1 CPU 0.798 [0.766, 0.860], S1max 1.110 [1.070, 1.118] | 399 | 23 |
| Tunnel setup with less work | `2c84a63` | S2 CPU 0.924 [0.878, 0.943] | 377 | 61 |
| Pipes of 1 MiB for tunnels | `2c84a63` | S4 CPU 0.938 [0.907, 0.975] | 21 | 6 |
| Plain heads with fewer steps (shared) | `2c84a63` | S1max 1.031 [1.004, 1.045] | 207 | 103 |

Three `unsafe` calls on Linux, where there were none: a read or write without
the notice to Go's scheduler, a peek, and `epoll_pwait`. No FFI, C or new
dependency. On macOS and Windows, open tunnels and plain requests still use the
ordinary calls of `net`.

- **Event loop.** Each open tunnel had three goroutines, which only waited.
  Now one goroutine serves all of them from an epoll set of its own. That set
  is a file in Go's poller, so no thread blocks in it. TLS to the upstream
  keeps its goroutines, because `crypto/tls` needs a blocking connection.
- **Descriptors.** The loop needs only the number. So the proxy copies the
  descriptor and closes Go's connection, which frees its structures.
- **Give back.** Go keeps the memory of a burst. After 64 or more tunnels
  have opened or closed, and 500 ms later, one collection returns it.
- **Direct calls.** `net` tells the scheduler about each call, which wakes
  its watcher thread about 2,000 times a second. A call that cannot block
  needs no such notice. The race detector takes its order from `net`, so race
  builds use the ordinary calls.
- **Setup.** One goroutine watches all clients during setup, in place of one
  each. The listener carries the keep-alive options, which accepted sockets
  inherit. Socket options per tunnel fell from 18 to 6 and allocated bytes
  from 25,000 to 10,900.
- **Pipes.** With 512 KiB, 3,696 of 9,554 splices in S4 were full. Bodies
  keep 512 KiB, because they gained nothing.
- **Tried or not taken.** PGO gave S1max 1.017 [0.982, 1.041] in round one.
  `libkrb5` needs cgo. A runtime for each thread is not possible in Go. Two of
  the eight places for own ideas stay empty: counts showed nothing else worth
  3 %.

A cut could lose its deadline to a later one of the copy it ends. This showed
in 7 of 1,200 race runs with TLS 1.2. The copy now looks at the cut again after
it sets a deadline. A test forces the order.

Astra reviewed the combination once and found five faults. All were valid, and
each now has a commit of its own. Four have a test that fails on the old code.
The fifth was a build.

- **Clocks of a busy loop.** With a full batch of 128 events each time, the
  loop did not go back to Go's poller and missed its deadline. So idle limits
  and the end of a shutdown waited for the traffic. The loop now looks at its
  clocks after each batch.
- **Client reader after setup.** It still read through the connection with
  direct calls. That one took back the deadline of a cut, so a tunnel with
  TLS 1.2 outlived the end of a shutdown. The reader now uses the same
  connection as the tunnel.
- **Response limit.** If the server took a request slowly, that time counted
  towards the limit for the answer. The limit now starts after the last byte.
- **Limit of a setup.** The watch slept up to 50 ms and did not see a new setup
  with an earlier limit, so a late 200 was possible. It now wakes up for it, and
  a setup cannot succeed after its limit.
- **Linux on 386.** The `syscall` package has no number for two calls there.
  That build now uses the functions of the package.

All these came from own replacements for parts of `net` and `context`. Their
tests had checked the parts alone, and not a busy loop or a session's reader.

On the repaired code, conform passed all 243 wire rules. Native had 0 failed and
0 without a check. The tunnel area accepted seed 322706381 and the breaker area
seed 385795289, both with `-known none`. `check` passed.

### A server that refuses and reads on

Astra found this in the release code, and this version had it too. A server
answered an upload with an error, sent part of the answer and read the request to
its end before it sent the rest. The proxy had stopped the upload and did not
tell the server. So all sides waited until `-response-timeout`. The new test
failed on all five routes, with a silent and with a busy client.

The first repair ended the request at once and was withdrawn. Many servers drop
the rest of their answer then. Now the proxy ends its side only when the answer
has paused for five seconds, or for half of a shorter `-response-timeout`. Each
part that arrives starts the pause again. A second test sends the answer in
parts and fails on the first repair.

An answer without a length, which only the end of the connection ends, is left
alone. If the server dropped its rest, the client would take the part for the
whole. A third test showed that. Such an exchange still waits for
`-response-timeout`.

With TLS the end is an alert, or only the end of the transport if the stop cut
off a record. An alert can wait five seconds for room, so the reading does not
wait for it. Code 64 lines added and 6 removed, tests 141 added, about 20 active
minutes.
