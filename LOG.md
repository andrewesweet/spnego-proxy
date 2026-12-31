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


## Round three

Work ran from 10:19 to 13:52 UTC on 28 December, from `8633922`. Opus led and implemented
the changes. Reference of the round is `919381f`.

### Repairs

| Part | Added | Removed | Tests added |
| --- | ---: | ---: | ---: |
| Setup limit with a controlled clock (test only) | 0 | 0 | 73 |
| Name of the limit that ended a dial | 14 | 1 | 28 |
| TLS record of a refused upload | 75 | 6 | 30 |

- **Cut between a look at the clock and the deadline.** Round two has the test
  for it already.
- **Setup clock.** A setup with an earlier limit arrives while the watch sleeps,
  and a server agrees only after the limit. Neither gets a 200. Both tests
  fail with planted faults.
- **Two limits at once.** The error text named the setup limit even when the
  dial limit was the earlier one.
- **TLS record.** A stopped upload could cut a record in half. The rest of the
  record now waits in memory and goes out before the alert, so an OpenSSL server
  can finish its answer.

### Ideas

The gains are from races on the laptop: 6 blocks, the ratio of the medians for each
block against the commit before, one core unless stated. Less is better. Lines
exclude tests. Four ideas were raced as
one step.

| Idea | Gain | Added | Removed | New `unsafe` calls |
| --- | --- | ---: | ---: | ---: |
| Set up plain tunnels in the event loop | S2 CPU 0.944 [0.896, 1.003] | 746 | 84 | 3 |
| Take clients into the event loop from the accept on | S2 CPU 0.866 [0.816, 0.956], S5 0.947 [0.934, 0.962] | 505 | 209 | 1 |
| Write closing log lines in one goroutine | S2 CPU 0.892 [0.855, 0.918] | 106 | 41 | 0 |
| Random bytes without waking the watcher | see below | 37 | 1 | 1 |
| Give up the pages of the program after a burst | see below | 71 | 2 | 0 |
| Use one processor while it is enough | see below | 104 | 2 | 0 |
| Keep less for an open tunnel (shared) | see below | 77 | 42 | 0 |
| The four above together | S5 0.506 [0.485, 0.514], S2 CPU 0.929 [0.911, 0.980] | | | |
| Last ACK of the handshake with the request (shared) | none, S2 CPU 1.000 [0.946, 1.036] | 35 | 1 | 0 |
| Build with a profile (shared) | none, S1max 1.012 [0.980, 1.021]. Dropped | | | |

| Whole stack against `919381f` | One core | Two cores |
| --- | --- | --- |
| S2 CPU | 0.675 [0.653, 0.739] | 0.504 [0.496, 0.514] |
| S5 active memory | 0.472 [0.458, 0.482] | not run |
| S1 CPU | 1.003 [0.986, 1.051] | 0.986 [0.955, 1.019] |
| S1max | 1.019 [0.997, 1.056] | not run |
| S4 CPU | 1.000 [0.963, 1.019] | 0.989 [0.972, 1.024] |
| S3 CPU down | 0.987 [0.965, 1.052] | not run |
| S3 CPU up | 0.992 [0.962, 1.035] | not run |
| S7 share | 0.987 [0.963, 1.052] | not run |

For S1max and S7 more is better. No p99 got worse.

| Median on the laptop | `919381f` | `cf00209` |
| --- | ---: | ---: |
| S2 CPU per tunnel, one core | 0.253 ms | 0.171 ms |
| S2 CPU per tunnel, two cores | 0.356 ms | 0.180 ms |
| S5 active memory | 10.88 MiB | 5.12 MiB |
| S1max | 119,600 requests/s | 121,900 requests/s |

The set-up in the event loop does not meet the rule alone, but the next idea
builds on it. The held ACK stays for another reason than speed: Linux can reset
a new connection by itself if two processors handle that ACK and the first data at
the same time, and a client would see a 502.

No FFI, C or new dependency.

- **What a new tunnel cost.** The profile of S2 had 62 % of the CPU in system
  calls. The count for each tunnel showed 16 `epoll_pwait`, 13 `nanosleep`,
  5 `futex` and 6 `epoll_ctl`. Most came from Go's poller, which got to know two
  sockets only to forget them again, and from Go's watcher thread. An ordinary
  system call wakes that thread, and it then looks around every 20 µs until it
  finds nothing to do.
- **Now.** A plain tunnel is accepted, set up and carried in the event loop.
  There are 3 `nanosleep`, 1.3 `futex` and 2.2 `epoll_ctl` left for each tunnel.
  Whatever is not plain goes to the general path with what has arrived.
- **Memory.** 6.4 of 10.7 MiB with 1,000 open tunnels were pages of the program
  file, and few of them serve open tunnels. The control group does not count
  them less, because the kernel keeps the file in its cache until it needs the
  room. The record of an open tunnel fell from 640 to 320 bytes.
- **Processors.** The number follows the CPU time of the process. The limit
  stays what `GOMAXPROCS` or the control group allow.

Three faults in the new code came up before the first hand-in:

- After a reset, Go's connection made from the bare socket has no address and
  tells its error only once. The log had `<nil>` in place of the address. The
  test that compares both ways found it.
- A refusal just before `-response-timeout` lost its body, because the wait for
  the answer went on although its head had arrived. The trace seed 563942636
  found it. The comparison has a case for it now.
- A log line released the place of its tunnel while another goroutine wrote it.

Two tests compare the event loop with the general path: 18 kinds of upstream
proxy and 17 kinds of client.

### Answers to the shared ideas

"Had it" names where the proxy does the same already. Counts and shares of the
CPU are from S1max or S2 on one core of the VPS.

| Idea | Answer | Evidence |
| --- | --- | --- |
| Direct socket calls, plain heads with fewer steps, one event loop, only descriptors, memory given back, setup with less work, pipes of 1 MiB | Had it | Go's own ideas of round two |
| All work on the main thread with one core | Not practical | Go starts its watcher thread itself. Its wake-ups fell from 13 to 3 for each tunnel instead |
| Build with a profile | Tried without a gain | 89 % of the samples of S1max, S2 and S3 are in system calls, so a tenth off the rest is about 1 %. Round one raced it at 1.017 [0.982, 1.041]. A new profile raced at 1.012 [0.980, 1.021], so it is dropped. |
| Read a head with fewer passes, one call less for each request | No gain expected | Parsing and rewriting take 4 % of the CPU of S1max. Two calls for each request find nothing: the read after an answer and the look at the upstream connection, 2.5 % each. Go's poller forgets events that arrive between two waits, so they stay |
| Leave a silent connection registered with epoll | Had it | Go registers a connection once. With plain requests in our own loop each event would cost three `epoll_pwait` instead of two, which uses up what the two calls above cost |
| Offsets into the received bytes, heads without the general formatter, field names as bits, Date once a second | Had it | `fast_head.go` since round one and two |
| Larger pipes, limited number | Had it | 1 MiB, at most four spare ones |
| First read of 16 KiB in place of 64 | Had it | The first read takes 4 KiB |
| Splice for tunnels and bodies, no buffer for an idle tunnel | Had it | Round one |
| State of rare steps only while they run | Adopted | Record of an open tunnel 640 to 320 bytes |
| Tokens from fixed parts, on the serving thread or in the event loop | Adopted | The loop makes the token if the ticket is there. Ciphers other than AES with SHA-1 use the library |
| Accept on a worker thread | Adopted | The event loop has the client from `accept4` on |
| Socket options inherited from the listener | Had it | `TCP_NODELAY` too, now |
| `accept4` without a second wake-up, first read right after the accept | Half adopted | `accept4` yes. The first read is not practical: the goroutine that accepts is not the one that owns the client afterwards. Blood saw no gain |
| Random bytes from the kernel | Had it | `crypto/rand` does that |
| New connection to the loop with the fewest | Not taken | The loops take turns. Blood saw no gain twice |
| A runtime for each thread | Not practical | Go has one scheduler |
| No Multipath TCP on the listener | Had it | Go's own idea |
| Link-time optimisation, optimisation levels | Not practical | The Go compiler has no such switch |
| Last ACK of the handshake with the request | Adopted | A test counts one segment in place of two |

### S4 on two cores, tried and not adopted

Two cores move the data in smaller pieces. For 24 GiB on the VPS, the loops woke
33,600 times instead of 1,500, and 33,100 moves had less than 256 KiB instead of
9,000. That costs about 8 % there. Nothing that gathers more or wakes for less
gave a reliable gain. The ratios are the program before to the trial, so more
than 1 is better.

| Trial, two cores | S4 CPU |
| --- | --- |
| Look again at once | 1.033 [0.969, 1.176] |
| Pause of 100 µs | 1.054 [0.898, 1.090] |
| Pause of 300 µs | 1.064 [0.853, 1.147] |
| Wait in the own epoll set, without a limit | 1.061 [1.006, 1.113], one core 0.931 [0.828, 1.031] |
| The same for 1 ms at most, with a second processor only | 0.976 [0.918, 1.047] |

The fourth keeps Go's poller waiting for as long as bulk data flows, so ordinary
requests would wait too. The fifth repairs that and gains nothing.

### The profile of the build, dropped

- **Load:** `lab bench` with its public scenarios S1max, S2 (1,300 tunnels a
  second) and S3, on one core of the VPS. The build command stayed the same.
- **A profile that no longer fits:** Go ignores entries that match nothing. So the
  program stays correct and loses the gain. A profile of the round two program
  still added 44 KiB to the executable, the current one 52 KiB.

### Tests of the release line

The tests of a52e63a, 2ebc20c and 4a8fe42 are here, or tests of the same rules
with more cases. None needed a change to the program. The upload tests that run
at the same time failed on two processors, because the time limits of their
connections began before their turn. That was a fault of the tests.

### What is left

Go is still behind Blood in three metrics. Two ideas of the allowance were not
used, because none promised enough.

- **S1max.** 81 % of the CPU is in system calls, and parsing and rewriting take
  4 %. Requests in the event loop would save the scheduler (5 %) and two calls
  that find nothing (2.5 % each). That is about 10 %, for a second copy of the
  whole HTTP path. Below full load, the three `epoll_pwait` for each event of our
  loop would use that up. This is a count and not a trial.
- **S5 memory.** Of about 4.8 MiB, 1.6 are pages of the program in use, 1.5 are
  records of the Go runtime and 1.6 are the heap.
- **S4 on two cores.** See the trials above.

### Repairs after the review

One review by Astra found nine faults, eight of them with a test. All were in
code of this round. Each repair has a test. The tests of the event loop failed on
the reviewed commit. The one for the quota calls a function that is new.

| Fault | Seen by |
| --- | --- |
| With `-drain-timeout 0` a waiting client could end twice, and the process stopped with a panic | users who stop the proxy |
| A reset in the same event as the CONNECT was lost, and the tunnel kept its place | users with `-max-conns` |
| A CONNECT right after the signal could still be admitted | TUNNEL-17 |
| With `-dial-timeout 0` the limit for the request also ended the dial | users of that setting |
| A stopped TLS upload sent later records too, and not only the one cut off | HTTP-18 |
| If the loop came late, a request went on after `-read-timeout` or `-tunnel-setup-timeout` | a machine under load |
| If epoll refused the upstream socket, a part of the CONNECT went out twice | a machine without memory for it |
| A new processor quota was not seen under full load or after a cut | containers |

The scripts that compare the loop with the general path could not find the first
ones, because the order of events decides there. The new tests drive one loop by
hand and set that order.

### A refused upload that was not refused in time

The case `upload-refused-silent-upstream-flowing` failed once beside a build. No
fault of the proxy came up in a reading of the path. The case sends 16 MiB. If the
session sees the 413 only 5 ms late, all of that has gone out. Then nothing is
stopped, the request is complete, and the proxy has no reason to end its side. The
server of the case waits for that end all the same. A planted delay of 5 ms gives
the same failure each time, on all three routes with 100 ms. This is the likely
cause of the one failure, not a proven one. `forEachRefusedUpload` had the same
limit. It now sends without an end, and passes with a delay of 100 ms.

### Repairs before the acceptance race

- **A 407 to a request without a token (BREAKER-16).** Only the first request on
  a connection to the upstream proxy carries the token. A 407 to a later one still
  fetched a new service ticket, because the session kept the grant of the first.
  Now the rejected request itself decides. The event loop never had the fault:
  each CONNECT carries a token and has a grant of its own. The new test failed for
  each request without a token, on the short and on the general path.
- **A 502 for the request after an error, with TLS to the upstream proxy.** A
  fault of this round, from the repair that sends no TLS record behind the cut
  one. If the error came when the whole body had gone out but the upload had not
  said so yet, the connection stayed in use and refused each further record.
  `TestUploadErrorAfterTheBodyKeepsConnections` failed in 377 of 3,200 runs with
  TLS and now in none of 800. The new test forces the order.
- **TLS records without tunnel bytes set the idle clock back (TUNNEL-16).** Every
  octet on the TLS connection counted, so the end of the upstream, our own
  `close_notify` and a session ticket each gave a silent tunnel another
  `-idle-timeout`. Now only bytes of the tunnel count. A record that is still
  arriving counts until its end, as FEAT-TLS-3 demands, because nobody can know
  before that what it carries. TLS 1.2 uses the same code. The event loop has
  plain connections only. Scenario 126 of the trace seed 11921 found it. The new
  test failed for all three.
- **`TestUploadCutByA407` on a network with packets of 1,500 bytes.** The server of
  the test closes with unread data, so its kernel drops what it has not sent. The
  head of 32 KiB did not fit the first ten segments, 14,480 bytes. It has 8 KiB
  now. No other test has this assumption: the whole suite passes in a private
  network with that packet size, once with the race detector and five times without.
- **A test that opened one tunnel too many.** The watcher that gives memory back
  could start inside a `synctest` bubble and stop the run with a panic. It is off in
  the tests now, and has a test of its own.

## Round four

Work began at 21:06 UTC on 28 December, from the merged round three. Opus led and
implemented the changes. DeepSeek had no part in it.

### Repairs

| Part | Added | Removed | Tests added |
| --- | ---: | ---: | ---: |
| The 2xx of a tunnel is no progress (TUNNEL-16) | 19 | 8 | 62 |
| Pages of the program file stay after a burst | 1 | 68 | -55 |
| A TLS key update leaves the idle clock alone (test only) | 0 | 0 | 70 |

- **2xx.** If the client's receive buffer is full, the proxy writes a part of the
  2xx late. That counted as a byte of the tunnel. Both paths now know which octets
  are the 2xx. Two cases failed before.
- **Page release.** The control group shows 0 bytes of file pages with and without
  it, so it is gone.
- **p99 of S1.** The orchestrator raced round three against round two again, and
  once without each of five suspects. The loss did not come back, 1.003 [0.891, 1.032]
  over 24 blocks, and no step explains it. No change had to go.
- **TLS and the idle clock.** Tests now cover the end of either side, a late
  session ticket and a key update.

### Ideas

The counts before any code, on one core of the VPS:

| Cost in S1max | Share of the CPU |
| --- | ---: |
| Scheduler | 5 % |
| Go's layers for connections and buffers | about 3 % |
| 0.62 reads for each request that find nothing | about 2 % |
| One look at the upstream connection for each request | 2 % |
| Reading the clock | 2 % |

With a delay of 500 µs to the upstream, finding work took 17 % of the CPU, 14 % of
it in Go's poller.

| Idea | Added | Removed | New `unsafe` calls |
| --- | ---: | ---: | ---: |
| Plain requests in the event loop, with the repairs after the review | 502 | 15 | 0 |

No FFI, C or new dependency. The VPS is noisy, so these figures only show the
direction. They are medians with the lowest and highest block, without and with
the idea:

| Metric | Blocks | Without | With |
| --- | ---: | --- | --- |
| S1max, CPU for 1,000 requests, ms | 5 | 15.2 [14.6, 16.9] | 12.6 [12.2, 13.8] |
| S1max, requests a second | 5 | 65,800 [58,800, 68,400] | 79,300 [72,200, 81,300] |
| S1 with a delay of 500 µs, CPU for 1,000 requests, ms | 4 | 22.3 [20.9, 25.4] | 20.8 [19.3, 21.6] |
| S1 without it | 4 | 23.1 [22.2, 26.7] | 20.9 [18.7, 24.3] |
| S1 on two cores | 3 | 25.3 [19.6, 29.1] | 25.9 [25.5, 26.3] |
| S2, CPU for a tunnel, ms | 5 | 0.158 [0.152, 0.167] | 0.163 [0.139, 0.183] |
| S5, active control group, MiB | 1 | 2.88 | 2.88 |

S2 and S5 do not pass through the new code, and S5 ran in the short form with few
tunnels. S1 on two cores shows nothing in these blocks. The p99 of S1 moved both
ways, 3.4 to 4.1 ms with the delay and 2.0 to 1.4 ms without, over blocks that
differ by more than that. Only the laptop can judge it.

The race on the laptop compares `9746f0c` with `f217b1b`, the same branch without the
idea. 12 blocks, new over old. For requests a second more is better, for the rest less.

| Metric | One core | Two cores | One core, delay of 500 µs |
| --- | --- | --- | --- |
| S1max, requests a second | 1.299 [1.285, 1.303] | not run | not run |
| S1max CPU | 0.768 [0.767, 0.777] | not run | not run |
| S1 CPU | 0.976 [0.956, 1.015] | 0.981 [0.966, 1.001] | 0.966 [0.930, 0.992] |
| S1 p99 | 1.060 [0.970, 1.162] | 1.045 [1.016, 1.149] | 0.997 |
| S2 CPU | 1.013 [1.003, 1.029] | 0.989 | 1.013 |
| S3 CPU, download | 1.002 | not run | not run |
| S3 CPU, upload | 1.007 [1.000, 1.060] | not run | not run |
| S4 | 1.012 [0.986, 1.021] | 1.016 [1.005, 1.022], its time | not run |
| S5 control group, S6 peak, S8 start | 0.998, 1.000, 1.003 | not run | not run |

- **The gain.** S1max went from 120,500 to 156,700 requests a second, and its CPU for
  1,000 requests from 8.28 to 6.36 ms. S1 CPU with the delay gained 3 %, too little
  to name it for the acceptance race.
- **Small losses.** Three intervals lie above 1: S2 CPU on one core by 1.3 %, the
  time of S4 on two cores by 1.6 %, and the p99 of S1 on two cores by 4.5 %, 0.333
  to 0.336 ms in the medians. All are inside the limits. Neither S2 nor S4 passes
  through the new code, and nobody has looked for the cause.

- **How plain requests get into the loop.** A client starts in the general path.
  After four plain requests in a row its two sockets move to an event loop. The
  loop knows a request that has arrived whole and an answer with a plain head and
  a short body of known length. Everything else goes back to a goroutine with
  every byte that the loop has read, and the general path goes on from there. So
  HEAD, CONNECT, chunked bodies, uploads in parts, pipelined requests, interim
  answers, 204, 304, 407, long answers, failures and passed limits have one
  implementation, as before.
- **What it costs.** A move costs about as much as one request. Each move back
  doubles the number of plain requests before the next one, up to 4,096, unless
  the loop has served sixteen. A client of an upstream proxy with TLS never moves.
- **A client that waits in the loop** has no goroutine and no buffers.
- **How it is checked.** `TestLoopRelayMatchesGeneralPath` runs the same requests
  and answers through both paths: 49 written scripts, a request and an answer cut at
  every octet, and 60 random mixes. It compares the octets that the client and the
  server get, the log lines and the state of the breaker.
  `TestLoopRelayClocks` has a case for `-read-timeout`, `-response-timeout` before
  and in the middle of an answer, and both steps of a shutdown, each on both paths.
  The whole suite also passed with a build in which every client moves after its
  first request, and that build passed `lab conform`.
- **What the checks found.** The general path could skip bytes at the start of a
  long answer that the loop had read already. The build that moves early found it
  before the first commit. An old fault came up too: if the upstream proxy reset the
  connection in place of an answer, the log said `EOF` on the short way, because a
  socket tells a reset only once. It now says `connection reset by peer` on both.
- **The look at the upstream connection stays.** It is 2.6 % of S1max now. The
  loop would hear of an early end by itself, but one batch of events later. That
  is below the rule and would let more requests meet a dead connection.
- **Fewer wake-ups between two loops, for S4 on two cores.** A trial cut the
  switches between threads from about 28,000 to 11,600 in a row. The CPU stayed
  level, 0.1155 and 0.1159 s/GiB. Dropped.
- **Empty the buffer pools after a burst.** It saved 0.14 to 0.28 MiB of about 9.1
  in S5, 2 %. Dropped.
- **Kernel memory in S5.** 6.0 MiB with 1,000 tunnels, about 3 KiB for each
  socket. Nothing in the program changes that.

### Answers to the shared ideas

| Idea | Answer | Evidence |
| --- | --- | --- |
| One lazy timer for a connection | Had it | `directConn` keeps the limit itself and moves the timer only when it fires too early. In the loop one timer serves all clients |
| No two-way exchange for a request without a body | Had it | An upload starts only if a part of the body is missing (`relayFast`) |
| One pass that finds the lines of a usual head | No gain expected | Parsing and rewriting take 4 % of the CPU of S1max, so the best case is below the rule |
| Build with a profile | Tried without a gain | Raced in round three at 1.012 [0.980, 1.021] |
| A runtime for each thread | Not practical | Go has one scheduler. The event loops are one for each processor already |
| The poller reports changes and not states | Had it | `EPOLLET` in the event loop and in Go's own poller |
| A busy loop finishes requests in groups of 16 | Not taken | The loop takes up to 128 events for each wait and serves each at once. Blood saw no gain |
| Keep only spare buffers that take a whole read | Had it | A loop has one buffer of 32 KiB for all its clients |
| Look at the next connections before their turn | Not taken | No gain in S7 for Blood |
| The start of a body leaves with the head, and splicing begins at once | Had it | `sendFastRequest` and `finishFastResponse` do both |
| Pipes of 1 MiB for tunnels | Had it | Round two |
| Resting tunnels in a table without a task or a timer | Had it | An open tunnel has no goroutine and no timer, and a record of 320 bytes |
| The memory of a burst goes back | Had it | Round two. Emptying the pools as well saved 2 %, see above |
| A small task for each open tunnel | Had it | There is none |
| Go's four steps | Had it | Without the page release now |
| Set-up and accept in the event loop, closing log lines in one place | Had it | Go's own ideas of round three |
| Tokens from fixed parts | Had it | Round three |
| Fewer system calls at the start and the end of a tunnel | Had it | 13 `nanosleep`, 5 `futex` and 6 `epoll_ctl` for each tunnel became 3, 1.3 and 2.2 in round three |
| Last ACK with the first data | Had it | Round three |

### Repairs after the review

One review by Astra, limited to the code of this round, found four faults and
three weak tests. All faults were in the new loop for requests. Each now has a test
that failed before.

| Fault | Seen by |
| --- | --- |
| The upstream socket took only a part of a request, and the goroutine wrote the rest before it looked for an answer. A server that refused early and read no more left the client waiting | uploads of up to 32 KiB that arrive in one piece |
| A shutdown in the middle of an answer passed over the client, which then waited for its next request until the drain limit | users who stop the proxy |
| The first idle limit after the move ran twice, because a quiet loop took the client in only when that limit woke it | `-read-timeout` |
| A head of more than 4 KiB in an answer came out with its fields in another order | nobody by meaning, but the paths have to agree |

- **Weak tests.** The test for short writes never had one. Now the peers have small
  buffers, and the tests wait until the loop has given the client back, which only a
  short write can cause. The clock tests allowed four times the limit, and two of the
  shutdown cases trusted a pause. The key update test needs AES in hardware and
  is skipped without it.
- **Why the comparison had not found them.** It had no limits of this kind, no
  small buffers and no head of that size in an answer. The three sizes around 4 KiB
  are in it now.

### S6 p99 on one core, cause not found

The acceptance race gave 1.045 [1.008, 1.827] over 24 blocks. Nine blocks of round
four were above 0.43 ms, against one of round three. The search ran on the VPS, with
a load generator that wrote down each request. Slow means above 0.3 ms. No code changed.

**The slow state did not show as something of round four.** Figures are p99 of round
four over round three, paired by block:

| Runs | Pairs | p99 |
| --- | ---: | --- |
| 5 s, 33,000 requests a second | 28 | 0.84 [0.64, 1.06] |
| 5 s, 50,000 requests a second | 10 | 0.79 [0.31, 1.96] |

In 120 pairs of short runs, the number of slow requests in the first 50 ms was also the
same: round four had more of them with a chance of 0.50 ± 0.04. The intervals are wide. At
33,000 requests the upper end is a loss of 6 % on this machine, at 50,000 it is a loss of 96 %.

- **Which requests are slow.** Those of all fast clients at once, in short stretches
  spread over the run, in both versions. At 33,000 requests a second they touch 2 to 39 %
  of all windows of 10 ms, so the slow state comes and goes and never lasts for a run.
  No moment after the first 10 ms stands out.
- **One part is the machine.** In 14 runs with a sampler, the slowest had a p99 of
  6.2 ms, and 86 % of its slow requests fell in moments when the hypervisor took the
  CPU away. The other runs had almost no such moments, so their stretches are unexplained.

What S6 has and S1 has not is the start. The slow readers connect just before the
measurement, and each fast client has sent only one request by then:

| Suspect | Test | Result |
| --- | --- | --- |
| A request leaves the loop and holds it up | A build that counts the moves, 5 runs of 5 s | Each client moved in once, and none left |
| The first long answer of a connection takes the general path, which copies it in one go while the fast clients wait. Round three does it too | Four times as many slow readers, and a trial build that splices this body | Only the first 5 ms are slow, also with 256 readers. The p99 of the trial over round four in 60 short pairs: 0.90 [0.59, 1.19] |
| All clients move to the loop at the same moment | 400 fast clients, and a trial build that never moves them | A small peak at the time of the moves. p90 is 0.21 ms there against 0.15 to 0.16 ms, but the paired interval reaches 1 |
| The slow readers wake together each 250 ms or later | Slow requests by time, over 28 runs | Nothing |

- **Why neither suspect explains it.** One percent of the requests sets p99, which is 50 ms
  of a run of 5 s. The first 10 ms are a fifth of that. They can push a run over an edge
  that it has almost reached, but not make it slow.
- **Nothing was repaired.** Splicing the first long body did not lower p99 by more than
  the noise, so it stays out. There is no slow state here that a repair could remove.
- **What would find it.** The race on the laptop, with the time and the duration of each
  request. If the slow blocks have their slow requests in the first 10 ms, the start is
  the cause. If they are spread out, it is something that the VPS does not have.

## Round five

### What could still give 5 %

With a delay of 500 µs to the upstream, Go's S1 took 21.5 ms of CPU for 1,000 requests
on the laptop, Blood's 20.2. A count of system calls on the VPS showed five `epoll_pwait` for each
request on average, and two would do. The request and its answer can cost three each: Go's
poller waits for the epoll set of the loop, the loop asks that set, and the poller often
looks once more before it waits again.

An upper bound before any real code: a trial build waited up to 1 ms in the loop's own
set and held its processor meanwhile. S1 CPU with the delay was 0.90 [0.76, 1.10] over 6 pairs
on the VPS. Five more runs were invalid, because other work of the proxy had to wait. So 5 %
is possible and not shown.

The other places where Go is behind have no idea left:

- **Upload in S3.** A body of 1 MiB takes 4.2 `splice`, and pieces of 512 KiB need 4. Larger
  pieces gave nothing in round two.
- **S1max.** Rust is ahead now, about 165,000 requests a second against 154,000 to 156,000. In a new
  profile of round four's program 89 % of the CPU is in system calls. The two writes of a request
  take 69 %, the reads 14 %, `epoll_pwait` 4 % and the look at the upstream connection 2 %. Each
  request needs its writes and reads. The Go code itself takes about 11 %, and parsing and
  rewriting are 4 of these. Nothing that could go comes to 5 %. `io_uring` would put several calls
  into one, but it means a new loop, many containers forbid it, and no measurement here says that it
  would pay.
- **Memory in S5.** Of the 8.8 MiB in the control group, 6.0 MiB were kernel memory in round
  four, about 3 KiB for each socket, and nothing in the program changes that. The control
  group does not see the pages of the program file.

### The loop waits in its own epoll set, dropped

After a plain request the loop waited for the next event in its own set and held its
processor meanwhile. That takes one call for an event in place of up to three. The loop
began no such wait after a time limit or while a goroutine served a client. The figures are
new over old in S1 on the laptop.

The first form had a limit of 1 ms, and each wait ended after 200 µs (`0541543`, 24 blocks):

| | CPU | p50 | p99 |
| --- | --- | --- | --- |
| One core | 0.926 [0.913, 0.948] | 0.983 [0.978, 0.984] | 0.964 [0.906, 1.125] |
| Two cores | 0.725 [0.707, 0.751] | 1.869 [1.733, 1.934] | 4.858 [4.172, 7.074] |

With the LAN delay its CPU was 0.861 [0.852, 0.903] over 6 blocks. The last form began no
wait after 200 µs, ended each after 100 µs and only waited if there was a single loop
(`1efe696`, 12 blocks):

| | CPU | p50 | p99 |
| --- | --- | --- | --- |
| One core, LAN delay | 0.978 [0.962, 1.021] | 1.000 [1.000, 1.007] | 1.045 [1.003, 1.285] |
| One core | 0.955 [0.923, 0.964] | 0.989 [0.981, 0.989] | 0.973 [0.735, 1.036] |
| Two cores | 0.994 [0.958, 1.025] | 1.000 [0.995, 1.003] | 0.918 [0.706, 1.321] |

The best CPU gain of the last form is 4.5 %, and with the delay it shows none. The rule asks for
5 %, so the idea is out. For the last form a count of system calls had led to an estimate of 0.88
to 0.89 with the delay. That was wrong: the CPU did not fall in step with the calls.

**What went wrong on two cores.** Two loops share the work, and the wait of one held up the
other. Trial builds on the VPS point to two ways:

- **At a low load the program uses one processor.** Then the second loop has nowhere to run
  while the first waits. A build that waited only with a single loop had the old p50 and p99.
- **With both processors in use the p99 was still 6.0 [5.4, 7.0] times the old one.** A thread of
  Go that comes back from the poller with work may run it while no other thread takes over
  the poller. Then events for the other loop wait until some thread looks for work. A
  build that woke another thread before each wait came to 1.16 [0.85, 15.9]. That is too
  imprecise to prove this cause.

So a goroutine that blocks in a raw system call can hold up others, also on another processor.
It also delays the first answer of a new client. On one core of the VPS the median went from 0.39
to 1.04 ms with the limit of 1 ms, and from 0.45 to 0.53 ms with 200 µs.

The gain would also have been for few users. It needs a single loop, so Go must start with
one processor: on a machine with one, for a process bound to one, or with `GOMAXPROCS=1`. A
limit of one CPU for a container normally gives Go two.

### The first answer of a connection, dropped

The first request of a connection takes the general path, and its answer is copied. A trial
sent a plain first answer the short way, which splices a long body. It passed all checks.
It was meant for the p99 of S6, which needs no repair, and no scenario measures the first
answer alone. S3 CPU did not move, 0.099 against 0.098 s for each GiB. So it is out.

### Heads that change with each request

The short way for plain requests does not need heads that repeat. It parses each head anew
and keeps nothing of it. Only the `Date` line of an answer is kept, for a second.

A benchmark built the upstream head for one request with a `Traceparent` field. The median of five
runs was 141 ns with one constant value, 148 ns with a new value each time and 139 ns without
the field. The ranges overlap, and nothing was allocated. That covers one step and one field.
On the laptop S1max was 154,000 to 156,000 requests a second with and without a changing field.

### Answers to the shared ideas

| Idea | Answer | Evidence |
| --- | --- | --- |
| Plain requests in the event loop | Had it | Go's own idea of round four |
| A loop at 90 % of its CPU hands tunnels to a loop that sleeps | Had it in another form | Each new tunnel goes to the next loop in turn, and the program uses more processors as the load grows. S4 on two cores takes 3.64 s, against 3.61 s for Blood with this idea |
| What only the exchange needs leaves the record when the tunnel opens | Had it | Round three: 640 to 320 bytes |
| PBKDF2 and AES from OpenSSL | Not practical | The program is built without C. Start-up is already the shortest of the three, 18.6 ms |
| An upload splices at once if 16 KiB or more are missing | Had it | `sendFastBody` splices from the first missing byte, for 32 KiB or more. The bodies of S3 have 1 MiB |
| The table of resting tunnels passes messages on | Had it | The loop reads and writes for every tunnel, at rest or not |
| One timer that rings before all limits | Had it | One timer for each loop. A new limit moves it only if it is earlier |
| The four ideas dropped by Go and Blood: pages of the program file, the pause of a bulk loop, a buffer cleared once, waiting for a report of room | Not taken | The control group does not see the pages, the pause was tried here in round three without a gain, Go's reads clear nothing, and waiting for room breaks TUNNEL-12 |

### Reasons that stood in comments

The clean-up of the comments moved these here.

- The closing log lines of the event loops go out in batches after 5 ms. A goroutine for each line
  grew its small stack inside `slog`, and each single line woke a thread.
- `getrandom` is called directly. The call of `crypto/rand` can wake Go's watcher thread, which
  costs more than the call itself for a few bytes.
- One goroutine watches the tunnel set-ups outside the event loops. Contexts of the standard
  library with a timer, and a ticker for the client, cost more than the rest of a set-up that ends
  within a millisecond.
- The deadline of a loop moves only when it has to be earlier. Setting it anew for each byte costs
  more.
- Multipath TCP is off on the listener. A kernel without it looks for a module first, and one with
  it does more work for each connection.

### Rules that a comment held

The clean-up of the comments left places where the code is surprising. They fell into four groups.

1. A rule without a test. 101 rules were broken one at a time. The old tests ran against 88 of them
   and noticed 51. The other 50 have a test now, which fails when the rule is broken, but for three
   that are named below.
2. A poor name or a bare number. These are renamed. The program has the same instructions.
3. A rule that hangs on the order of statements or on a convention. Most of these are types or
   functions now. The list is below.
4. Not worth a change. The reasons are at the end.

The third group, off the hot path:

- `parseSentHead` works on a copy of the head. Until then no test could hold the rule that nobody
  reads the head later. This costs one allocation for each request whose answer leaves the fast path.
- `Serve` gets its `WaitGroup` from a channel on which the accept loop sends it as its last step.
- `tunnelConn.kept` is a `keptBytes`, and not a slice that is nil or empty.
- The four flags of `ticketAttempt` about the password are one `passwordVerdict`.

On the general path, or once for each tunnel:

- `readStop` arms a read and stops it. No read can set its deadline without the second look at the
  flag. The three reads that did this by hand use it.
- `responseConn.writeBuffered` attaches, flushes, detaches and releases a response buffer.
- `tunnel.end` ends a tunnel: line, group, session slot, done. `serveAlone` and `closingLog` use it.
- `guarded[T]` gives its value only with the lock taken. It holds the outcome of a set-up, the upload
  beside an answer, the waiting log lines and the shared state of a loop.
- `filledPipe` holds a pipe and the number of bytes in it. One place decides whether the pipe may be
  used again. The splicer and the event loop use it.

On the hot path:

- `responseConn` has its own reader. A session cannot keep the reader of another connection.
- `loopRun` is the state of a loop's goroutine. A `join` from outside sees only `tunnelLoop`.
- A tunnel in the loop has one phase: a set-up, a relay or an open tunnel. It has none after its end.
  A second end panics, and does not free the slot of another tunnel.

Left out, because the code would be longer and no mistake would be ruled out:

- `beginSetup` still returns a `bool`. It has one caller, and a name for each of the two values says
  no more than that caller does.
- `joinGroup` returns no token for `newTunnel`. A proxy without a group is valid, so the token could
  be nil, and nobody would notice that it is missing. A tunnel in the loop exists before its group.
- `upload.settle` still returns an error. The upload may go on after it, beside the answer, so
  `finishUpload` has to ask for the state again, whatever `settle` says.
- `Gokrb5TokenProvider` has no `guarded` state. `grant` and `admit` give the lock back in the middle
  and take it again, so they would hold the value without the lock.
- `sendIfSilent` still leaves its time in `waitBegan`. The first read comes through a `bufio.Reader`,
  which passes no parameter on. The time would be a field in any case.

Not worth a change:

- `allValueBytes`: a fuzz test compares it with a table, and both broken forms failed there.
- `foldContinuation`: it writes in place, but the result is never longer than what it reads.
- `noProxyRule`: only one function makes it, and a fuzz test compares the answers with a reference.
- `readyGrant`: it goes around our breaker only if the provider has one of its own. A test holds
  that now.
- `loopHalf.destinationFailed` in the loop: Linux marks a socket whose write has failed, and
  `socketAborted` sees that first. The flag matters on other systems, and a test holds it there.
- `attemptPassword` clears a password that comes too late: only a look into freed memory could tell.
- `TestLoopRelayShutdownInAnswer` sleeps: a slow machine can only make it miss a fault.
- `writeFile` in the tests sets the mode twice: the linter allows only a constant in the first call.
- `ProxyUnderTest.Provider`: the same provider as in `cfg`, so that tests can count its tokens.
- `tunnelMemory.waiting` is set before all tests: a collection in the middle would disturb those
  that measure.
- `forwardRequest`: a short helper of a few tests.

## Round six

Go had no gain in round five, so it answers the ideas of the others and turns conventions into types.

### A bound for slow clients

A client that reads 32 KiB a second made the proxy hold 2 MiB: 1 MiB in the send buffer to the client
and up to 1 MiB in the receive buffer from the server. Blood bounds the first with `TCP_NOTSENT_LOWAT`.
Go does it now too, with a rule of its own:

- After the first part of an answer, 256 to about 768 KiB, Go asks the socket once how much is unsent.
  Up to 64 KiB, the client keeps up and has no bound. Answers below 256 KiB pay nothing.
- Otherwise the socket takes new bytes only while less than 64 KiB is unsent. What it holds already
  stays there until the client reads it.
- A client that then takes 256 KiB within 0.1 s has no bound any more. A part of 512 KiB that takes
  more than 0.4 s brings the bound back.
- After the answer the socket gets the limit back that it had before.
- An answer to a request with a body has no bound. The client may still send that body and read nothing
  until it is done, and then only a deep socket keeps both sides going.

The first form set the bound on every large answer and took it away from quick clients. For the
downloads of S3, which are 1 MiB long, that made 10.3 calls of `splice` for each one in place of 4.9,
and 2.8 of `setsockopt` in place of 0.6. The form that asks has 4.8 and 0.8, and one `ioctl` more.

The first answer of a connection takes the general path, and all slow clients of S6 are such ones, so
the bound is in both paths.

On the development machine the peak memory of S6 fell from 137 to 68 MiB, medians of eight pairs, one
core. The p99 of the quick clients scattered from 0.7 to 7.8 ms there and says nothing. On the
loopback interface the send buffer starts large, because its segments are. On a network with segments
of 1,460 bytes it grows with the speed of the client, so the saving is smaller there.
Tunnels have no bound yet.

In the filter race on the laptop, 12 blocks, the peak fell from 139 to 88 MiB: 0.629 [0.627, 0.630].
S3 was at 1.011 for downloads and 1.014 for uploads, and S1max at 0.997.

What keeps Go at 88 MiB is the other side: the socket from the server still takes about 1 MiB for each
of the 64 slow clients, 59 of 80 MiB on the development machine. Go did not bound that receive
buffer in round six. It does now, see the last exchange.

### The key of a login

gokrb5 derived the key of the password twice for each login: once for the proof, and once to open the
reply. PBKDF2 takes 1.2 ms for a key. Go now tries the key of the proof on the reply first, and gives
it to gokrb5 in a keytab if it fits. Otherwise the password goes to gokrb5 as before, so a KDC that
changes salt or type between its two answers still works.

`startup_ms` in S8 on the development machine, medians of three runs with 12, 20 and 20 pairs:

| Run | Before | After |
| --- | --- | --- |
| 1 | 11.5 | 10.2 |
| 2 | 10.2 | 8.8 |
| 3 | 9.9 | 8.0 |

In the filter race on the laptop, 12 blocks, start-up fell from 18.5 to 17.3 ms: 0.934 [0.928, 0.942].
S1 CPU was at 0.994, S1max at 0.999 and S2 CPU at 1.017 [1.008, 1.033].

### Conventions as types, the race

The changes are listed above. In the same race all of them together were at 1.001 for S1 CPU, 0.998
for S1max and 1.002 for S2 CPU, so none had to go.

### What `master` should take

| Commit | On `master` |
| --- | --- |
| One key for each login, `3a640ad` | Applies as it is |
| A response buffer attached and released in one function, `ced2c4d` | Applies as it is, simpler |
| Each test waits for its server, `a247ff2` | Applies as it is |
| One verdict on the password, `5bdd15a` | Safer. Only a test conflicts |
| A sent head read from a copy, `e367328` | Safer. Only the part in `fast_relay.go` |
| The accept loop gives its clients away, `926311b` | Safer. By hand, the loop is a simpler one there |
| Stop and arm of a read in one type, `6fe37ea` | Safer. By hand in `connect.go` and `tunnel_write.go` |
| A filled pipe goes back only empty, `7d07455` | Safer. Only the splicer |
| A server connection with its own reader, `0b8dfbb` | Simpler. By hand, without the parts of the event loop |

The bound for slow clients (`d36fef1` and its fix) could follow. It conflicts in the splicer and needs
`socketOption` and `tcpPair`, which `master` lacks. It is a change in behaviour, so it needs a decision
of its own.

Not for `master`: state behind its lock (`a645615`), because only the upload would use the type there,
and all that concerns the event loop.

### Answers to the shared ideas

| Idea | Answer | Evidence |
| --- | --- | --- |
| A session keeps its last request as a pattern, with gaps for values that change | No gain expected | Parsing and rewriting take 4 % of the CPU of S1max, so the best case is below the rule |
| The key of the password from the library for TLS | Half of it applies | Go's `crypto/pbkdf2` and the function in gokrb5 both take 1.2 ms for a key, on the same SHA-1. But gokrb5 makes the key twice for each login. It keeps the first one now, see above |
| A bound for the unsent bytes of a slow client | Adopted | See above |
| Field lines like in the last request are not parsed again, the date once a second | Had one half | The `Date` line is kept for a second. The other half is the first row of this table |
| The same, compared line by line | Not taken | Blood lost time with it |
| A new connection wakes one loop and not all | Had it | One goroutine accepts and hands each client to the next loop |
| `io_uring` with one call for each batch | Not taken | Rust's toy showed no gain over epoll |
| Accepted sockets inherit their options | Had it | Round three |
| Ask with `poll` before `accept` | Not taken | An `accept` that finds nobody costs 1.9 us here and a `poll` 0.2. That is less than 1 % of a tunnel |
| One `getrandom` for a token | Had it | One read of 20 bytes gives the confounder and the sequence number |
| A loop takes waiting clients in step with its other work | Had it in another form | The clients come from a goroutine of their own, and the loop admits them in each turn. The lab saw no late CONNECT |

## The last exchange

One idea was worth a race and stays: the hold of the receive buffer, from Rust. All others were there
already, or a count put them below the rule of 3 %.

### The receive buffer of a slow client's answer, held

What kept S6 at 88 MiB was the socket from the server. It grew to about 1 MiB for each slow client
while the first part of an answer went out. Go now sets `SO_BUF_LOCK` on that socket before the first
part and lets go when the client proves quick, and at the end of each answer. It also lets go if the
proxy waits 5 ms for the server before it has asked the client's socket. If the client then proves
slow, the hold comes back.

In the filter race on the laptop, 12 blocks, the peak of S6 fell to 0.373 [0.370, 0.377]. No other
metric moved with an interval that excludes 1. S2 CPU on two cores was wide, 1.051 [0.984, 1.079]. The
repairs of the last section came after that race.

Counts on the development machine, new against old:

| What | Result |
| --- | --- |
| S6 peak memory, medians of 5 pairs, one core | 32.9 in place of 74.0 MiB |
| S6 p99 of the quick clients, medians of the same pairs | 0.6 in place of 1.4 ms, too few pairs to say more than no loss |
| CPU of a download of 1 MiB, 1,819 rounds in turns | 0.992 [0.983, 1.002]. The old build against itself gave 1.007 |
| Time of the same download | 0.987 |
| First body of 1 MiB on a new connection, round trip of 1, 2, 4 and 30 ms | 18.3, 35.6, 69.6 and 512 ms, against 18.3, 35.5, 69.5 and 512 |

The last row is the trap of the server that is far away. Tests cover each of these rules: the start,
the end, the wait of 5 ms and the quick client. Without any one of them a test fails.

### Goose's ticket, prepared once

Go had it. `token_mint.go` keeps the derived keys of AES and HMAC with the service ticket and writes
only the time, the numbers and the random bytes. gokrb5, which derives the keys for each token, still
serves the ciphers other than AES with SHA-1. A token takes 1.5 µs and 7 allocations, against 30 to 33 µs and
794 in gokrb5. That is less than 1 % of a tunnel.

### Answers to the ideas of round six

| Idea | Answer | Evidence |
| --- | --- | --- |
| Hold the receive buffer while the client's room is smallest | Adopted | See above |
| The room of 128 or 64 KiB without the hold | Had it | Go's bound of round six |
| A room of 32 KiB | Not taken | Rust lost 13 % of p99 with it. The hold saves more |
| Ask the socket once, after the first part | Had it | Go's own idea |
| The first key opens the reply | Had it | Go's own idea |
| Single steps of SHA-1 for the key of the password | No gain expected | Whole blocks from a saved state take 0.71 to 0.76 ms for a key, the library 1.09 to 1.14. That is 0.4 of 17 ms of start-up, 2 %, and it depends on the layout of a saved state that Go does not document |
| The pattern with gaps | No gain expected | Parsing and rewriting take 4 % of the CPU of S1max, so all of it would have to go |
| Conventions as types | Had it | Round six |
| No look at an idle connection before a request | Not taken | It is one `recvfrom` for each request, and a dead connection would get the request |
| The loops start before the other tasks, fewer libraries | Not practical | One static program without libraries |
| `poll` before `accept` | Not taken | Go's own count, less than 1 % |
| The room grows in larger steps, or is forgotten after each body | Not taken | Go has one room and asks once for each answer |

### Answers to the ideas of Goose

| Idea | Answer | Evidence |
| --- | --- | --- |
| Head and content in one call, no receive that finds nothing | Had it | S1 has 2.0 `write` and 2.0 `read` for a request, one for each direction |
| Sockets inherit their options | Had it | Round three |
| No call for what epoll has told, the last end is left to `close` | No gain expected | A tunnel has two `ppoll` and one `shutdown` too many, of 53 calls. A `ppoll` takes 0.2 µs and the `shutdown` adds 0.1 µs at most to the `close`. Together 0.3 % of a tunnel |
| `splice` for bodies, pipes on demand | Had it | Rounds one and two |
| Smaller connection slots | Had it | Round three made the record of a tunnel 320 bytes. That is 0.3 of about 9 MiB in S5, and 6.0 are kernel memory |
| The ticket is prepared once | Had it | See above |
| Single steps of SHA-1, keytab in memory | Had the keytab | For the steps see above |
| One pass over a field line, the date once a second | Had it | `fast_head.go`, and the `Date` line is kept for a second |
| `TCP_NOTSENT_LOWAT` for every client | Not taken | Go bounds only clients that fall behind. With a bound for all, a download took 10.3 calls of `splice` in place of 4.9 |
| The same for tunnels | Not taken | Goose lost 4 % in S4 |

### The traps

| Trap | Go |
| --- | --- |
| Only downloads get a bound, it ends after the body, it belongs to the socket | Right. Both the bound and the hold end with each answer |
| A server that is far away | Right, see above |
| A `splice` that brings little must not end splicing | Right. No small move ends splicing here. S3 has 4.0 calls of `splice` for a request with the hold and 3.9 without |
| The key of the password stays in memory after a fault | Right. A `defer` clears it on every way out |
| A test of a short way counts that it was taken | Right for the bound, the hold and the key of the login |
| A receive that is believed to be the last hides the end | Right. Go looks at the connection before each reuse |
| A refusal of a tunnel whose body breaks in the same receive | Right, but no test said so. There is one now |
| A key table and another realm, or another order of ciphers | Does not apply. The table is made for one reply, from the realm in it, and only opens that reply |
| The end of the ticket | Right. The short way checks it for each token |

### Notes from the release thread

- `TestLoginOpensTheReplyWithTheKeyOfTheProof` is taken over. It fails if the login asks gokrb5 for the key again.
- A test of a splice filled its pipe on the belief that a page has 4 KiB. It now sets the size of the
  pipe and needs no size of a page. The test of a blocked log writes until the pipe is full.
- `TestHTTP14PipelinedReuseAfterDialFailure` and five other places dialled a port that they had just
  freed. All use port 1 now, which only root can listen on. `startup_signal_test.go` still frees a port
  first, because there the proxy has to listen on it.

### Two repairs, found by the release thread

**A chunk and its length are one system call again.** `net.Buffers` sends its parts with one `writev`
only if the connection is one of package `net`. The release thread saw in its own branch that the
wrapper for slow clients hides that. Here the wrapper for direct system calls hid it earlier, so round
six did not make it worse. The count is from strace, for 100 chunks that came one after the other:

| | System calls that write to the client, for each chunk |
| --- | --- |
| Round five | 3 |
| Round six | 3 |
| Now | 2 |

Both wrappers now pass the parts on to the socket. The end of a chunk is still a call of its own,
because it must not wait for the next chunk. A test counts the segments. No scenario of the lab sends
answers in chunks.

**The refusal of a tunnel has no bound any more.** The proxy closes a refused tunnel if the client
takes nothing for 5 s. With the bound, a refusal of 512 KiB waited for a client that does not read yet.
Before round six the socket took all of it, and it does so again.

### Two faults of the bound, found by the review for `master`

Both were there in Go too. Each test was red before the repair.

- **A client could hang.** It sends a GET and then a POST of 16 MiB on the same connection, and reads
  nothing until the POST has gone. The proxy takes the POST only after the answer to the GET. With the
  bound that answer of 1 MiB did not fit into the socket, so both sides waited. In round five the same
  test passes. Now a client with bytes waiting in its socket gets no bound. While a bound stands, a timer
  looks every 0.5 s and lifts it. A quick client pays nothing for that.
- **An answer after an upload had the bound.** The fast path and the event loop forgot the body of a
  request once it had gone out, so the request looked like one without a body. Now they remember it. No
  answer to a request with a body has a bound, on any path.

### Two more ways to hang, found by a review of Rust

Both were there in Go, and round five passes the same tests.

- **Two connections.** A client asks for A on one and for B on the other, and reads B first. The server
  handles one request at a time and sends B only once A is written. With the bound A did not fit into the
  sockets. A bound now ends if the client has bytes to take and took none for 8 s, so B comes after
  8.5 s at the latest. A client that takes a part in between keeps its bound, as those of S6 do.
- **An urgent byte.** Linux counts the waiting bytes only up to an urgent one, so a client that sent more
  behind it looked silent. Go now looks at the next byte, and that look passes over the urgent one.

After either, the rest of the answer has no bound.

### Repairs after the review

Astra found eight faults in this exchange. Each repair of the code has a test that was red before.

- **A crash.** The event loop could send only a part of a request without a body. The rest then went out
  as an upload that had no record of a body, and the proxy ended with a nil pointer. The repair of the
  answers after an upload had brought this in.
- **A lost time limit.** The timer that ends the hold looked up the socket of the server through a
  function that also sets its read deadline. So it could remove or shorten the limit for a silent server
  while the proxy waited. The socket is now looked up once, before the answer.
- **A bound that outlived `-response-timeout`.** With a limit of 5 s the second answer of a client that
  reads it first came too late. The bound now ends after a third of that limit, if that is below 8 s.
- **No `TCP_INFO`.** Where the kernel gives none, the bound stood for ever. It now ends after 8 s.
- **Locks of a dialer.** The hold wiped a lock that a dialer had set on the buffers. It keeps them now.
- Two tests and two sentences here and in the README were wrong.

One cost stays. A client that takes a little of the first answer again and again, but wants the second
one first, waits for it until the first has gone through. Without a bound the sockets take up to a few MiB
of the first at once. A larger answer had this cost before too.

### Two more faults of the bound, found by a review of Blood

Both were there in Go. The new tests were red on the last head, and round five passes the same tests.

- **A place kept too long.** A client that reads slowly or not at all kept its place while its answer
  waited for the bound. With `-max-conns` reached, the next client got a 503. Without a bound the answer
  goes into the sockets, and the place is free after the final drain of 5 s. No answer has a bound now
  while half of the places or more are taken, and one that stands ends within 0.5 s. Half, because the
  final drain takes 5 s and a new client waits only 3 s, so the last free place would be too late.
- **An answer cut at the end.** A stopping proxy cut an answer at `-drain-timeout` that the sockets would
  have taken. The signal now ends each bound at once, and no answer gets one after it.

Two costs stay. From half of `-max-conns` on, slow clients take as much memory as before round six. If the
other half of the places fills within about 3 s, a new client can still get a 503. With `-drain-timeout 0`
the process ends at the signal, so nothing can go into the sockets then.

## The closing round

All four programs get the same pool of ideas once more. The first race takes each idea by itself, against
the head with the repair below. An idea with 3 % stays, one with 1 to 3 % goes into a bundle that has to bring 3 % in all.

### Repair: a slow client and the 200

With TLS to the upstream proxy, goroutines carry a tunnel. Each part of the 200 that a client took gave
the write a new idle time, so a client could still get bytes long after `-idle-timeout`. The write of the
200 now ends at the idle limit of the tunnel. A write could also replace the deadline of a cut with its
own. All writes of a tunnel now set it in one place, which puts that of the cut back. Both repairs and
their tests come from the released proxy (#475 and `9da24e4`).

### The first race

16 blocks on the laptop, new over old with 95 % intervals. The other metrics had no harm unless named.

| Idea | Target | Effect | Result |
| --- | --- | --- | --- |
| Pattern with gaps for the heads | S1max | 1.054 [1.042, 1.061], with a changing field 1.056, S1 CPU 0.974, with the LAN delay 0.962 | Stays |
| No look at an idle server connection without news | S1max | 1.031 [1.025, 1.038], with a changing field 1.029, S1 CPU 0.989 | Stays |
| The loop waits in its own epoll set after every event | S1 CPU | 0.924 [0.919, 0.926], with the LAN delay 0.898 [0.882, 0.915] | Goes, for harm in S2: CPU 1.021 [1.004, 1.033], with the LAN delay 1.033 [1.025, 1.042], p99 there 1.125 [1.112, 1.126] |
| The line of a closed tunnel written directly | S2 CPU | 0.986 [0.974, 1.010], with the LAN delay 0.978 [0.971, 0.985] | Bundle |
| The base64 of the fixed part of a token kept | S2 CPU | 0.990 [0.977, 0.995], with the LAN delay 0.979 [0.973, 0.993] | Bundle |
| Buffer pools emptied after a burst | S5 | 0.985 [0.972, 0.995] | Bundle |

**The trade of the own wait.** It is the largest gain of the round and it does not go in.

| Metric | Without the LAN delay | With it |
| --- | --- | --- |
| S1 CPU | 7.6 % less | 10.2 % less |
| S2 CPU | 2.1 % more | 3.3 % more |

The limit for harm is 3 % on any headline metric with an interval that excludes 1, and S2 CPU with the LAN
delay is over it. The operator saw the trade and decided by the rule. S2 paid although a tunnel took 15
polls in place of 22, so once more the CPU did not fall in step with the calls.

### The second race

The last three ideas raced together, against the program with the first two. 16 blocks again, 451 rows,
none invalid. The gain is in per cent, the interval is that of new over old.

| Metric | Gain | 95 % interval |
| --- | --- | --- |
| S2 CPU, one core, with the LAN delay | 3.3 | [0.957, 0.970] |
| S2 CPU, one core | 1.7 | [0.979, 0.986] |
| S2 CPU, two cores | 0.5, not proven | [0.981, 1.032] |
| S5 | 2.0 | [0.967, 0.992] |

**The bundle stays**, by S2 CPU with the LAN delay. No loss has an interval that excludes 1. The largest
one is p99 of S1 on one core with 5.7 %, and its interval is [0.977, 1.234].

### Answers to the pool

The answers of the earlier rounds were read again, with their reasons. A line without a round below
names an answer that has changed or is new.

| Idea | Answer | Reason |
| --- | --- | --- |
| Pattern with gaps for the heads, shared by the connections of a loop (rounds five and six, Goose two) | Adopted | Dropped before on a count alone. Both heads of a request take 130 ns now, 423 before |
| The loop waits in its own epoll set (round five) | Tried, harm in S2 | Dropped at 4.5 % before. This form also waited between the events of tunnels |
| No look at an idle server connection (round six) | Adopted | Dropped on a guess. Epoll tells the loop of an end or a byte. All news of a turn is marked before the first request goes out, so no more requests than before meet a dead connection that the loop knows of. After a full batch of 128 events the loop still looks |
| Empty the buffer pools after a burst (round four) | Adopted, in the bundle | 2 % before, too little alone |
| Profile of the lab's scenarios for the compiler (rounds one to three, Goose two) | The earlier answer stands | Built again with 60 s of new samples, nine tenths of them in system calls. It had 1.017 and 1.012 before, both with 1 in the interval. The race took six programs at most, and the others promised more |
| Pipes of 1 MiB for bodies as well (round two, Goose two) | Tried again without a gain | See `splice` below |
| `poll` before `accept` (rounds two and six) | Tried again without a gain | An `accept4` in vain takes 1.25 µs and a `ppoll` 0.16. That is 0.6 % of a tunnel |
| No `ppoll` for what epoll has told, the last end left to `close` (Goose one, Blood) | Not practical | 0.3 % of a tunnel. A reset between the last event and the end would be logged as `completed`, and that weakens a rule |
| Record of an open tunnel split, the part for the exchange in a pool (Goose two) | Had it | Round three. The record has about 512 bytes, the size that Goose reached |
| A client goes to a loop with at least two fewer (rounds one and two, Goose two) | Had it in another form | The loops take turns, so 16 tunnels on two loops are 8 and 8 |
| 32 pipes, the first ones with 1 MiB (Goose two) | Had it | All pipes ask for 1 MiB and fall back to smaller ones. Four spare ones are kept |
| Half as many pipes, all of 1 MiB (Goose two) | Not taken | Go makes a new pipe if no spare one is there, so none has to copy |
| The hold on the receive buffer, and its forms (round six, last exchange) | Had it | Go's form of the last exchange starts with the answer |
| The hold forgotten after each body (Goose two) | Not taken | Go decides once for each connection to a server whether its buffer may grow |
| Last ACK with the first data | Had it | Round three |
| Optimisation level 3, link-time optimisation | Not practical | The Go compiler has no such switch |
| Accepted socket takes its options from the listener, `accept4` gives the address, epoll tells of a failed connect (Blood) | Had it | Round three |
| Single steps of SHA-1 for the key of the password (Goose one, round six) | Not practical | 2 % of the start at most, and it needs the layout of a saved state that Go does not document |
| All other ideas of rounds one to six and of Goose's round one | The earlier answer stands | See the tables of [round three](#answers-to-the-shared-ideas) to the last exchange |

### Where another program needs 10 % less

From the [counts](docs/plans/port-comparison/counts-before-closing-round.md) of `199638a`.

| Line | Go, least of the others | Why | What we did |
| --- | --- | --- | --- |
| S1max and S1, heads | 6,949, 1,931 instructions | Each head went through all rules | Pattern with gaps |
| S1max, a read that finds nothing | 1.0, 0 for a request | The look at the idle server connection | Only after news from epoll |
| S1, polls | 5.0, 1.8 for a request | Go's poller waits, the loop asks, the poller looks again | Nothing stays. The own wait saved 8 to 10 % here and cost 2 to 3 % in S2 |
| S1 and S2, loop and scheduling | 4,172 and 18,900, 2,333 and 9,800 | The same | The same |
| S2, polls | 17.9, 7.2 for a tunnel | The same | Nothing stays. With the own wait it was 15 and no gain |
| S2, log | 13,300, 2,600 | `slog` finds the caller, boxes each value and escapes each string | The line is put together in one buffer (bundle) |
| S2, token | 12,800, 2,200 | base64 of the whole token, 9,558 | The base64 of the fixed part is kept (bundle) |
| S2, memory | 12,900, 2,900 | The runtime allocates and collects. A tunnel has a record, a setup and a token | 6 of the allocations go with the line, 2 with the token. The rest is the language |
| S1max and S2, clocks | 614 and 6,500, 118 and 1,100 | Two readings for a request, for the limits. One for a whole turn would start a limit up to a turn early | Nothing |
| S2, `ppoll` and `shutdown` | 2.0 and 2.0, 0 and 1.0 | They find a reset that came after the last event | Nothing, see above |
| S2, `accept4` | 2.0, 1.0 | The second finds nobody | Nothing, 0.6 % at most |
| S2, `setsockopt` | 6.0, 4.0 | Four for the keep-alive, one for `TCP_NODELAY` and one for the last ACK of the handshake | Nothing. About 0.2 % |
| S3, `splice` | 4,169, 2,124 for a GiB | A pipe of 1 MiB has 256 pages. That is 15 segments of loopback, 955 KiB. Rust and Goose send the first part with the head. Go sends 4 KiB with it, so 66 KiB are left over | Nothing. In a small program with one thread, one round for a body cost no less CPU than two: medians 121 and 102 µs for each MiB |
| S3, reads that find nothing | 1,987, 1,024 for a GiB | A goroutine reads before it waits | Nothing. A body of 1 MiB takes 100 µs, the read 0.2 |
| S4, `epoll_ctl` | 227, 0 for a GiB | The loop asks for room only when a socket is full | Nothing, 0.1 % |
| S5, program memory | 1,180, 582 bytes for a tunnel | About 512 are the record. The rest is what Go's runtime notes about its heap | Empty the pools after a burst (bundle) |
| Without load, two cores | 73,047, 131 instructions a second | The watcher thread of the runtime | Nothing, 20 µs a second |

### The review

It found three faults, all in the new code. Each has a test now that failed before.

- **The end behind a full batch.** Epoll gives at most 128 events at once. The end of an idle server
  connection could still wait there, and the request got a 502. After a full batch the loop looks as before.
- **An upload after the reply over TLS 1.2.** A write that was about to set its deadline could put that of
  an older cut back, so its bytes still went out (TUNNEL-14). The reply is a cut like the others now.
- **The zone of a client in the log line (bundle).** It names a network interface and may hold a quote. Such
  a line goes through `slog`.

`TestClientThatReadsAnotherAnswerFirst` failed in 18 of 48 runs, on the base as often as on the new
programs. Its answer of 3 MiB did not always fit into the socket buffers. It has 2 MiB now, and 96 of 96 passed.

### Ideas that are not from the pool

They did not go in, by the rules of the round.

- Write the lines of several closed tunnels with one call.
- Set up tunnels with buffers smaller than 16 KiB.
- Read the clock once for each turn of the loop. It would save about 90 ns of a request, but a limit would
  start up to a turn too early.
