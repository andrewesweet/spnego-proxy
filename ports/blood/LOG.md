# Running log of the Blood port

Blood 0.0.30 for the latest trials, 0.0.28 from 30 December and 0.0.25 before. Newest entries last. The final report compares this log with the ones for Go and Rust.

## C and FFI

| What | Lines or calls | Why |
| --- | --- | --- |
| `krb5_shim.c` | 301 lines, 4 functions | MIT Kerberos hands out structs, macros and pointers to pointers. The shim turns them into an integer handle, two buffers and an error text. |
| `proxy_krb_setup` | 1 call, before any thread starts | It sets `KRB5_CONFIG`; `setenv` is not thread-safe. |
| `proxy_krb_login`, `_token`, `_free` | 3 calls, one task | One password login, one SPNEGO token, release. |
| `learn` and `quick_token`, inside the shim | 119 of the lines above, no call from Blood | They build the token from the service ticket at hand instead of setting GSSAPI up for each one. Without a ticket that lasts another minute, GSSAPI does it. |
| `pipe2`, `splice`, `read` | 3 calls | Bulk data moves between two sockets inside the kernel. `read` takes back what a pipe still holds. |
| `setsockopt` | 4 calls | Keep-alive times and a reset on close; `std.sys.Net` has neither. |
| `getpeername` | 1 call | `std.sys.Net.accept_nonblocking` does not return the client's address. |
| OpenSSL 3, in `tls.blood` | 29 functions, no C of ours | TLS to the upstream proxy. `pkg/tls` is unaudited by its own account. Fifteen calls set up or release a context or connection, five move bytes (`SSL_connect`, `SSL_read`, `SSL_write`, `SSL_shutdown`, `SSL_has_pending`), and the rest read state and error texts. |
| `BIO_number_read`, `BIO_number_written` | 2 of those 29 | They count bytes on the wire. A half-received TLS record is progress, so it must keep an idle tunnel open (FEAT-TLS-3). |
| `signal` | 1 call, in `main` | OpenSSL writes with `write`, and `splice` writes too. Both raise SIGPIPE on a closed connection. |
| `socketpair`, `TLS_server_method` | tests only | A real OpenSSL peer without loopback TCP. |

## What was hard

- **SPNEGO refused a good credential.** A credential from `gss_krb5_import_cred` gave `SPNEGO cannot
  find mechanisms to negotiate`. `gss_acquire_cred_from` with the SPNEGO mechanism and a named
  memory cache works.
- **MIT Kerberos reads a missing configuration file as an empty one.** The proxy started and would
  have failed at the first login. FEAT-CLI-21 caught it; the proxy now reads the file first.
- **A task may only borrow `Shareable` values.** A `linear struct` made of channels is not
  shareable, while the same struct without `linear` is. Values that a task must own travel through
  a channel or a `Mutex`.
- **A test layer cannot borrow a local.** The scripted KDC keeps its state inside the layer and
  offers a second service to steer it, as `std.sys.Clock.Test` does.
- **Two builds at once in one checkout cancel each other** (`source was superseded by a newer
  owner`). Conformance runs for several slices have to take turns.
- **`try` wraps exactly one failure type, and `?` is refused while a linear value is held.** Start-up
  does everything that can fail before it opens the poller.
- **An `Atomic` inside a linear struct in a `Vec` cannot be reached by a loop over the `Vec`.** The
  checker says `not_copyable`, for a field that nobody copies. An index loop and small methods on
  the struct work.
- **Tests that wait in real time hide in a scripted clock.** The poller waits for real even when
  the clock service is a script, so a test that turns the loop once too often hangs.
- **There is no formatter.** `blood` says `formatting is not implemented yet`, so the `format` step
  of `lab check` only refuses tabs and trailing white space.

## What found the faults

| Fault | Found by |
| --- | --- |
| A Kerberos handle or descriptor left open on an early return | the checker, each time (`linear_not_consumed`) |
| State shared between tasks without a lock | the checker (`worker_violation`) |
| Effects that a function names and does not use | the linter (`unused_needs`) |
| Listener refused port 0; missing Kerberos file accepted; 1 MiB limit on heads below what Go takes; no `proxy request` debug line | the contract, first full run |
| A server connection taken from the idle list had serial 0, so its event token could equal that of the listener | reading the code; no test and no lab case had failed |
| Each event loop kept its own accept back-off, so the second loop started again at 5 ms | the contract (FEAT-LOG-8), with two loops |
| A success in one loop reset the back-off that another loop was raising | the contract, one run in several |
| A negative Max-Forwards passed on, empty host in `CONNECT :443`, no limit on a complete response head, sessions left behind by a failed poller, smallest duration refused, lengths above 18 digits refused | the review bot on the pull request |
| With `-max-conns` reached and one client waiting, two loops used 2.8 s of CPU in 2 s, because a loop that found the house full woke every loop, itself included. Now 0 ms in 2 s | writing `house_tests.blood`, the model of that protocol. No contract case saw it then; FEAT-LIMITS-1 does now |
| A fraction of a duration cut at nine digits; an integer flag out of range called a parse error; a bracket accepted in a port | the helper's tests with Go's vectors |
| A busy tunnel kept every byte it had sent until its buffer ran empty; an upstream connection taken up again after a direct one was used as a direct one; no response timeout after an early answer, and a wrong one after `100 Continue`; the read timeout cut a response that a slow client was still reading; a request admitted between the signal and the letter to the loop; a debug line with the password of a URL; a trailer passed on although `Connection` named it | the adviser's review, with a failing test for each |
| Shutdown waited for a blocked name lookup: 19.5 s with `-drain-timeout 2s`, now 2.0 s | the adviser's review, by reading; measured here |
| TLS reads or writes that wait for the other direction could spin or stall; a zero byte in a password hid which password was refused | the adviser's review, by reading; not reproduced |
| No `Date` added to a final or interim response without one, an unsolicited 101 passed on, a body in the error for a HEAD request | the second and third reviews of the contract; the lab cases showed all of them |
| A tunnel stayed open while one side took nothing, as long as the other direction moved; both own tests of a stalled reader had a silent reverse direction | a new lab case with a TLS upstream that sends and never reads |
| Lane tests over loopback TCP failed under load | repeated runs; they now use Unix socket pairs |
| Round one: a connection handed to a loop that had just given up was lost; bytes waiting in a pipe hid a stalled server from the response timeout; a kernel that refuses `splice` ended transfers; spare pipes kept up to 128 descriptors per loop; a connection handed on got a new read deadline; two C comparisons without a sequence point | the adviser's review, by reading; a test for the first two |
| Round one: a test killed by SIGPIPE after `signal` had moved | the test run |

## Round one of optimisation, 26 and 27 December 2026

Every figure is new/old for one idea against the version before it, with 6 paired blocks and the
95 % interval. The before and after are medians. One core unless the row says otherwise.

| Idea | Aimed at | Before | After | New/old | Lines | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1. Lend buffers only to connections that have something to move | S5 loaded_pss_mib | 18.1 | 4.5 | 0.243 [0.240, 0.266] | 33 | kept; S4 CPU also 0.854 [0.833, 0.888] |
| 2. Move bulk data with `splice` through a lent pipe | S4 cpu_sec_per_gib | 0.346 | 0.183 | 0.523 [0.502, 0.537] | 272 | kept; S3 download 0.697, upload 0.688 |
| 3. Leave a silent connection registered with epoll | S1max throughput | 85,000 | 101,000 | 1.193 [1.110, 1.245] | 9 | kept |
| 4. Give a new connection to the event loop with the fewest | S1max throughput, two cores | 147,000 | 164,000 | 1.094 [1.016, 1.285] | 74 | rejected: S2 p99 on two cores 2.01 [1.13, 83] |
| 5. Make the AP-REQ from the ticket at hand, without GSSAPI | S2 cpu_ms_per_tunnel | 0.243 | 0.206 | 0.831 [0.815, 0.901] | 120 of C | kept; S2 p50 0.937 [0.928, 0.950] |
| 6. Give each known field name a bit when the head is parsed | S1max throughput | 105,000 | 125,000 | 1.195 [1.185, 1.217] | 186 | kept; two cores 1.159 [1.091, 1.214] |
| 7. Let the event loop make the token instead of asking a task | S2 cpu_ms_per_tunnel | 0.207 | 0.193 | 0.926 [0.826, 0.964] | 73 | rejected: S1 p99 1.76 [1.30, 2.12] |
| 8. `--opt 3 --lto thin` | S1max throughput | 123,000 | 125,000 | 1.009 [0.994, 1.025] | 0 | rejected: below 3 % |

Lines are those added outside the tests. Idea 2 was raced twice. The second race, given here, has the
fixes of the review and was run together with idea 3, which had moved S4 by 0.4 %.

- **Tunnels stall on two cores, with and without idea 4.** In its race the p99 of S2 passed 20 ms in 7
  of 27 rows with the idea, up to 556 ms, and in none of 9 without it. That looked like its fault. A
  second run of 12 blocks, with the blocks that the lab discarded, says otherwise: 3 of 16 rows of the
  baseline (26 to 52 ms), 1 of 16 with ideas 1 to 4 (40 ms) and 4 of 16 of the final version (51 to
  395 ms). On one core no row passed 3 ms. The cause is not known. The rule had rejected idea 4 on the
  first run, and it stays out until it is measured again.
- **The loss of idea 7 may be noise.** The binary of idea 8 holds the same code and had a p99 of
  0.42 ms where idea 7 had 0.73 ms. The rule rejects it all the same. It is the first to measure again.
- **Time.** Ideas 1 to 6 were written between 19:44 and 20:22, idea 7 and the fixes of the review by
  21:27. Single ideas were not timed. The tests take 8 s and a build 3 s. This thread could measure
  nothing between 21:25 and 23:19, because others used the machine or its lock was stuck.
- **The five kept ideas together on two cores**, against `baseline/blood`: S1max throughput 147,500 to
  189,400, 1.261 [1.218, 1.346]; S1 cpu_per_1k 0.897 [0.651, 0.912]; S2 cpu_ms_per_tunnel 0.810
  [0.682, 0.853] and p50 0.887 [0.762, 0.916], in 12 blocks; S4 cpu_sec_per_gib 0.546 [0.469, 0.607].
- **S5 is from the older lab**, which read the memory before any payload. It says nothing about
  tunnels that have carried data.

## Proofs

| What | How far |
| --- | --- |
| Circuit breaker, the shipped code | every order of failures, successes and waits, for thresholds 1 to 3 |
| Tunnel, the shipped session code | all 576 states with up to 3 bytes each way: no byte lost, doubled or swapped, no end before the last byte, closed only when both sides have ended |
| Full house and shutdown, a hand-written model of `lane.blood` | all 4,960 and 11,376 states for 1 and 2 places, two loops and four clients |
| Request heads | 2,500 trials a run, and 35,652 fuzz cases in 30 s: the parser never traps, and the next hop reads a forwarded request with the same framing and one `Host` |
| Bodies | 2,500 trials each: the same output however the input is split, and chunked output decodes to the input |

Each model has a broken variant that the checker must refuse, so a model that proves nothing shows.
The model of the full house also corrected the author: a comment said that the order of two steps
mattered, and the checker found no difference.

There is no linearizability check. The state that the loops share is three atomic counters or flags
and one mutex around the accept back-off. The model covers the counters, not the running code.

The first full run of the contract against the event loops, before any fix, passed 88 of the 91
required wire rules. The other three need TLS to the upstream.

## Several event loops with a slow login

`tools/slow_login.py` holds every KDC answer back by one second. Six requests wait for that login
while eight tunnels echo 512-byte messages and new tunnels keep opening. One run each, on a laptop
that was doing other work, with a Python client that is itself a large part of each time:

| Event loops | Login | Echo p50 | Echo worst | Connect worst |
| --- | --- | --- | --- | --- |
| 1 | 3060 ms | 2.1 ms | 24.6 ms | 15.5 ms |
| 2 | 3087 ms | 2.0 ms | 45.3 ms | 25.8 ms |
| 4 | 3091 ms | 2.4 ms | 34.8 ms | 23.9 ms |
| 2, no delay | 129 ms | 2.9 ms | 29.1 ms | 22.7 ms |

With two loops the CPU time split 500 ms to 440 ms. All four runs ended with exit status 0.

## Round two, part A, 27 December 2026

The model roles changed between rounds. Claude Opus 5.6 led round one and
GPT-6.3 Astra reviewed it. Astra led part A at high effort. DeepSeek V4.1
Flash drafted the flags and their tests, the README and a TLS 1.3 process
test. Opus had one review at high effort. Treat this as mixed-model work.

### Implementation cost

Counts are Git additions and deletions between successive milestones, including
tests and contestant entries. Changes to shared code count with the group that
introduced them. Durations are approximate elapsed minutes from the working
log. The first three minutes covered the merge and reading. Tests and helper
work overlapped implementation.

| Group | Revisions | Added | Removed | Minutes |
| --- | --- | ---: | ---: | ---: |
| HTTP and all flags, including the new limits | d9e711c to e4725c7 | 438 | 134 | 5 |
| Tunnel, admission and TLS tests | e4725c7 to a306883 | 469 | 47 | 7 |
| Kerberos, breaker, 407 and integration, including ordinary HTTP close timing | a306883 to d4dc8a5 | 761 | 325 | 20 |
| Atomic reservation and model | d4dc8a5 to d4a8687 | 29 | 13 | 1 |
| Dropped login regression and early CONNECT refusal | b6f17d0 to 4cd1923 | 44 | 2 | 1 |
| Review of tunnel endings, TLS errors, admission and name resolution | 4cd1923 to e6fd99e | 42 | 23 | 2 |
| Review of KDC deadlines, proof and timestamp handling | e6fd99e to 93bbd84 | 173 | 38 | 2 |
| TLS alert, open-breaker reuse and documentation-address fixtures | after the 2.1 merge | 68 | 8 | 1 |

No race or new performance idea. Request parsing keeps the existing incremental
scan. A raw byte count lets the reader reject an unterminated request before
allocating more. Local replies use the same framing state as forwarding so a
persistent client can reuse a connection only at a known request boundary.

The poll loops still own both ends of a tunnel. Each direction keeps its own
write clock, byte count and final drain. A cut uses the existing timer queue
to check acknowledgements only while needed. The normal path does not poll
TCP for acknowledgements. Compare-exchange reserves a place without briefly
taking the count above the limit. Otherwise a concurrent release can miss
the transition from full to free.

One task admits attempts and serves tokens. One worker owns the TGT during
an attempt. The token task keeps its own service ticket and can serve a
request while a refresh waits. Moving the login state through Blood channels
made the single owner explicit. A scripted KDC and clock made it easy to
exercise a pause without waiting 17 minutes. The live KDC caught a lifetime
error in the C login options between calls that the scripted layer could
not see. The options now live as long as the login context.

### Foreign calls

No Blood `unsafe`. The MIT shim changed by +518 and -191 lines, to 628 lines.
The previous C and FFI table describes round one. In part A the six Blood
entry points are setup, begin, login, service, token and free. Setup still
selects the configuration before threads start. Begin and service are new.
Begin sends the initial request and returns at the challenge. Login takes
the password read there. Service asks for a ticket separately. Token uses
MIT to make the authenticator and wraps the result in SPNEGO. Free destroys
either handle. The separate contexts avoid sharing mutable MIT state between
tasks. The shim no longer links GSSAPI.

MIT's automatic exchanges can retry a proof without asking Blood. The C
code drives the MIT step APIs, reads configured KDC entries, uses a bounded
TCP transfer per packet, reports whether it sent the AS request and proof,
and preserves the KDC's numeric error. This gives Blood control of the
second file read, the mark, proof count and ticket replacement. The port
uses TCP with listed KDCs or DNS SRV discovery.

Three more bindings expose state that the standard library lacks.
`SSL_version` selects half-close behaviour. `ERR_peek_error` distinguishes
a TLS alert without consuming the diagnostic. Linux `ioctl(SIOCOUTQ)` tells
the loop when a cut side has acknowledged its last byte before a reset.


### Review and checks

The review found that `getaddrinfo` could outlive the KDC deadline. For a
non-numeric KDC address a detached resolver owns only a copy of the name
and port. A timed condition wait releases the caller. Late results are
freed by the resolver. Connection attempts share the time left between
KDCs and addresses. A challenge can continue with error 91. After a proof
is sent there is no fallback transmission. A bounded set of time intervals
keeps a corrected clock from following a temporary jump into the future.
A disposable C harness under AddressSanitizer and UndefinedBehaviorSanitizer
checked a delayed resolver, late cleanup and disjoint timestamp ranges.
This did not move the host clock. A disposable MIT KDC also worked by name.

Seed 1 caught a second login after error 44 and a lost AS answer. The
shim now distinguishes a lost answer from an unsent request. The wire
shutdown cases caught an HTTP close delayed by the CONNECT drain. The
trace checker then caught the opposite error on a CONNECT refused before
admission. The port now remembers the method before validation.

The native macOS GSS.framework case FEAT-AUTH-10 cannot run on Linux.
Linux exercises password mode with MIT Kerberos. It cannot establish
anything about the default macOS credential cache. The ruling on this
case removes the startup probe under BREAKER-6. A macOS trial is separate.

### Contract 2.1 results

From the start of part A to the wire result took about 68 minutes, including
the review, the contract correction, waiting for the shared machine and
the test runs. There was no benchmark.

- `lab check -c blood` passed. Blood ran 164 tests. The keep-alive test
  expires both tickets, opens the breaker and checks three paths. A live
  authenticated connection carries the GET without a token. A lost
  connection and a CONNECT both need a token and get a refusal.
- `lab conform -c blood` passed all 224 wire demands, 98 P0, 106 P1 and 20 P2.
  Version 2.1 corrected the one-407 script and the order of the TLS 1.2
  alerts. All three corrected cases also passed separately.
- `lab native -c blood` passed all 16 checks available on Linux. The only
  uncovered demand was FEAT-AUTH-10, as above.
- `lab trace` with `-known none` accepted all 314 tunnel and 116 breaker
  scenarios on each of seeds 1, 2, 3, 17 and 42. That is 2,150 accepted,
  none rejected, none undecided and no tool errors.

### BREAKER-17 follow-up

The review after the first submission found that moving away from MIT’s
automatic exchanges had removed discovery for realms without a listed KDC.
The follow-up took about six minutes to implement and test locally. The
shim changed by +149 and −10 lines. There are two build and native runner
changes, a 154-line C test and a 20-line fixture script.

The six Blood calls are unchanged. The C shim now links `libresolv`.
`profile_get_boolean` reads `dns_lookup_kdc` only if no KDC is listed.
The default is true. `res_ninit`, `res_nquery` and `res_nclose` handle one
SRV query. `ns_initparse`, `ns_msg_getflag`, `ns_parserr`, `ns_get16`,
`ns_name_uncompress` and `res_hnok` parse and validate the answer. DNS
messages are limited to 65,535 bytes. The record length bounds target
decoding. The resolver rejects compression loops. `arc4random_uniform`
draws within each priority. The order lasts only for the attempt so the
proof can follow the challenge to the same KDC. A monotonic timed join
cancels a stalled SRV query at the remaining attempt deadline.

`sh tools/check_srv.sh` first ran under FEAT-AUTH-7.native. It scripts the
resolver at link time and uses a disposable MIT KDC. Priority 10 refuses
the connection and priority 20 serves the login and the service ticket.
The test also checks the two ends of the weighted draw, listed KDCs,
explicit true and false, the default, an absent realms section, a root
target, an empty answer, a cut at each byte, looping names and a silent
resolver. The normal test passes 100 ms of remaining budget. A separate
run with the full 30 seconds passed under AddressSanitizer and
UndefinedBehaviorSanitizer. The five wire demands STD-B3.2, FEAT-AUTH-1,
FEAT-RULE-15, FEAT-TUNNEL-2.wire and FEAT-TLS-3.wire passed on the updated
binary. The full 2.1 trace and wire totals above refer to the first submission.

### Contract 2.2

FEAT-RULE-49 now runs the resolver check on its own. Two targets at
priority 20 carry weights 1 and 9. Either can serve the login. When a KDC
is listed, the scripted alternative is unreachable. The silent case also
checks that cancellation finished before the attempt returned. This took
about two minutes of editing (+33/−10 in the manifest and fixture, including
+26/−8 in test C). No production or Blood FFI changes.

The native runner has no single-rule filter. I ran the FEAT-RULE-49
manifest command and checked its expected output. It passed. All eight
selected wire cases passed on the same binary as 5dcc192, using the 2.2
lab on one core. These were both STD-B3.2 cases, the five authenticator
time cases in the audit and `keepalive-2-open-breaker`. The orchestrator
runs the full gate.

## Contract 2.3

Read LIBRARY-1 to 8 against the port. The wire case for a common name
alone exposed OpenSSL's default. The port's new process test reproduced
that acceptance and the acceptance of a partial wildcard on the 2.2
binary. The same binary correctly refused a DNS name spelling an IP
address but refused a valid wildcard for a DNS host with a final dot.

| Group, including tests | Added | Removed | Approximate minutes of work |
| --- | ---: | ---: | ---: |
| TLS identity, SNI and custom anchors | 91 | 15 | 5 |
| Address fallback | 20 | 5 | 1 |
| Kerberos grant times and proof accounting | 83 | 4 | 4 |

The table excludes documentation and time waiting for the machine.
Blood 0.0.23 needed no unsafe code. Three more OpenSSL bindings set the
policy. `SSL_set_hostflags` disables subject fallback and partial
wildcards. `SSL_CTX_get0_param` and `X509_VERIFY_PARAM_set_flags` allow
a chain to end at an explicitly supplied issuer. The system store keeps
its defaults. OpenSSL 3.0.13 accepted the issuing CA alone only after
this change. The test checks that the proxy returns a certificate error
before sending a request. Wildcard tests use a private hosts file and
report NOT-MEASURED if mount namespaces are unavailable. The TLS tunnel,
IP and common name tests run first and need no mount.

The Opus review found the issuing CA case and a clock error that the
wire test missed. MIT 1.20.1 adjusted its exchange clock to the KDC.
With a five-second tolerance the old shim made a token for a KDC 90
seconds behind. At 90 seconds ahead only token creation failed. The
revised shim refused both grants before caching them and made tokens
in both directions with a 180-second tolerance. Only the disposable
KDC's clock changed. The shim grew by 15 lines of C. It calls
`krb5_check_clockskew` for each grant in a context without KDC time
correction. For the AS grant it creates and frees a local context with
`krb5_init_context` and `krb5_free_context`. The service context is
already local. The six calls from Blood are unchanged. The proof field
now distinguishes KDC acceptance from mere sending. The 34 extra C test
lines shift AS and TGS grant times separately at the local check.

The listed KDC loop still shares one deadline, stops on a KDC reply
and never resends a complete proof. MIT handles the configured type
lists and service host mapping. A disposable KDC logged the explicit
AS and TGS preference orders even when they differed. With both lists
omitted, changing permitted_enctypes changed the offers. The README
also records a test with a revoked leaf and an explicit CRL.

Both routes pass the original name to the resolver. The old two-second
minimum could leave no time for the other family. The dialler now divides
the earlier of the remaining dial and setup limits between the addresses.
A private loopback test stalled each family in turn. The other listener
delivered a byte with a one-second dial limit and again with only a
one-second CONNECT setup limit.

The final build passed all 234 wire demands (100 P0, 114 P1 and 20 P2).
`lab check` passed. All 17 Linux native checks passed. FEAT-AUTH-10
remains uncovered on Linux because it requires macOS GSS.framework.
With `-known none` the trace judge accepted 314 tunnel and 116 breaker
scenarios on each of seeds 23 and 71. That is 860 accepted, none
rejected or undecided and no tool errors. No performance work ran.

## Contract 2.3.1 on the shared Linux host, 27 December 2026

The guest reports KVM, AMD EPYC 9375F, x86-64, Ubuntu 24.04.5 and Linux
6.8.0-163-generic. Blood 0.0.23, Go 1.27.5, MIT Kerberos 1.20.1 and
OpenSSL 3.0.13. I used the lab environment with `LAB_NET` unset.

I ran the full gate at `5afed48` and again after the repair below.
Both runs passed `lab check` and all 234 wire demands (100 P0,
114 P1 and 20 P2), including all ten library demands. None was
NOT-MEASURED. All 17 Linux native checks passed. FEAT-AUTH-10 remains
NOT-COVERED because it needs macOS GSS.framework. With `-known none`,
each of seeds 37 and 83 passed 314 tunnel and 116 breaker scenarios.
That is 860 accepted per run, none rejected or undecided and no tool errors.

Both review findings on #357 reproduced. With `strace` injecting
`ENOSYS` on every `splice`, the bulk test received all 1,000,000 bytes
in order and saw EOF. It then failed because no bytes had waited in a
pipe. The lost connection test failed for the same reason. Both tests
now check the copy path as well as the pipe path. The bulk test also
runs with copying selected from the start on every host.

The same transfer tried `splice` 15 times. The lane returned the empty
pipe to its pool after the first refusal. A new test showed that
`Pipes.lend` then lent it again. Checking the refusal before taking a
spare left just one attempt. All 15 lane tests passed with and without
the injected error. This command repeats the refusal from this directory.

```sh
BLOOD_NO_VERDICT_CACHE=1 flock /tmp/spnego-proxy-lab.lock \
  strace -f -qq -e trace=splice -e inject=splice:error=ENOSYS blood test lane_tests.blood
```

No new FFI calls, C or unsafe code. No race or performance measurement.

### Contract 2.3.2

After merging `8ba2982` I reran FEAT-RULE-50 to 59 with `LAB_NET` unset.
All ten passed, including the two new FEAT-RULE-57 cases with both
address families ready on the direct and upstream routes. The dialler
tries one address at a time. No port change was needed.

## TUNNEL-4 and zero durations, 27 December 2026

The old test required the proxy to discard a field on an upstream 2xx
to CONNECT. Three new tests failed before the change. The output lost
end-to-end fields, joined the Via lines and supplied no Date.
In the session test the proxy counted 47 bytes of response head instead
of 96. This count separates the response from the tunnel payload.

The proxy now uses the ordinary response filter. It keeps field lines
in order, including repeated Via lines, and copies the bytes after the
colon without decoding them. The tests cover a non-UTF-8 byte, a banner
in the same read, mixed line endings, two Connection lines, proxy
authentication fields and misleading framing. The proxy keeps a received
Date or supplies the time of receipt after filtering. Its own Via comes
last. The direct answer is unchanged.

Each zero flag went through the command-line parser. Zero removed the
read, response, CONNECT setup and idle deadlines one at a time. The
idle check included a blocked write. With a zero dial timeout both the
resolver request and event loop had no deadline. With two seconds both
had the same deadline. On a direct tunnel, strace saw the proxy enable
SO_KEEPALIVE on two descriptors at 30s and none at zero.

With the lab at `f6ed61a` and `LAB_NET` unset, `lab check` passed. All
234 wire demands and all 17 Linux native checks passed. FEAT-AUTH-10
needs macOS. These results precede the new v2.3.3 cases. No new FFI
calls, C or unsafe code. No performance work.

## BREAKER-16 and a 407 on a reused connection, 27 December 2026

The session reported a 407 on every upstream GET to the token task.
On a reused connection the ticket generation could still match even
though that GET sent no token. The new two-GET test failed after
checking the tokenless head and the correct 502. It caught the unexpected
report. Each request now records whether its writer included a token.
The session reports a 407 on a plain request only if it sent a token.
A separate test checks that CONNECT still retries once with a new token.

I compared `a5e2d32` and the repair with a disposable MIT KDC. After a
200 I sent a second GET and answered it with 407. The counts below
start after the 200 and end at proxy exit. All six runs gave 502 and
sent no further AS request.

| Second GET | Token | TGS requests before | TGS requests after |
| --- | --- | ---: | ---: |
| Same upstream connection | No | 1 | 0 |
| Same client after the upstream closed | Yes | 1 | 1 |
| New client and upstream connection | Yes | 1 | 1 |

At `f6ed61a` the port checks, all 234 wire demands and all 17 Linux
native checks passed. FEAT-RULE-36 covered refresh on a challenged
POST and the CONNECT retry. The new tokenless case was not yet in
the lab. No new FFI calls, C or unsafe code.

## A bad response body before the first write, 27 December 2026

The session treated a queued final head as sent. A bare LF in the first
chunk size made it close before the client got a single byte. Two new
tests failed. One expected a 502. The other expected an earlier reply
and a 103 to survive ahead of that 502.

The session now records the byte offset where the final response starts.
Until a write passes that offset, it can discard just that response and
give 502 with `error=http_protocol_error`. HTTP-14 decides reuse from the
request. Once even one final byte has gone out, the session still cuts
the response without a last chunk. CONNECT refusals still follow TUNNEL-9.

Session tests cover both routes and HTTP/1.0 and HTTP/1.1. They check a
bare LF after a chunk size or the last chunk size, with and without an
extension, and after chunk data. They also check a non-hex size, early EOF
with chunks or Content-Length. A separate HTTP/1.1 test sends a bad
trailer after a 103 and a partly written earlier response.

On loopback in a private network namespace, all 24 replies with the head
and malformed chunks in one write gave 502 with `http_protocol_error`.
When the client read the 200 head first, all 28 replies, including four
early ends, stopped without another status or a last chunk. All 14
HTTP/1.0 connections in that group reset.

With contract v2.3.3 (`59dd4c1`) and `LAB_NET` unset, the port checks,
234 wire demands and 17 Linux native checks passed. This includes both
new CONNECT agreements and the zero read and dial cases. FEAT-AUTH-10
needs macOS. The v2.3.4 cases were not in this run. No new FFI calls,
C or unsafe code. No performance work.

## BREAKER-3 and a password read that never returns, 27 December 2026

I replaced the password file with a named pipe without a writer after
the first login. The disposable KDC issued 18-second tickets. On
`8a490cf` a GET during the last sixth succeeded, but a fresh GET after
expiry got no response in 31 seconds. Shutdown with a one-second drain
still finished within two seconds.

The authentication task used to open the file itself before admission.
One reader now handles that read, the second read before a proof and
the periodic recheck. Each wait lasts at most 250 ms, less if the
attempt has less time left. This leaves room within the one-second
tolerance for an immediate answer. The socket loops never join that
wait. While the read is stuck the file counts as missing. Ten further
calls in the unit test queued no more work. A late value was discarded
and the next call read the new value.

With the change, both GETs during the last sixth finished within one
second in total. After expiry the client got 500 with
`proxy_configuration_error` within one second and the upstream got no
connection. Shutdown passed as before. With no ticket, the first read
also timed out and a fresh login worked once the blocked read ended
and the regular file was back. A separate start-up with a pipe
containing a value reached the listening state.

The review raised two other waits. During refresh cooldown the proxy
can now skip the file check if the service ticket still works. A login
that runs out of time at the challenge reports a temporary failure.
Run `python3 tools/process_checks.py password ./proxy` to repeat these
checks. No new FFI calls, C or unsafe code.

## Large CONNECT agreements, 27 December 2026

The loop subtracted the whole agreement before deciding whether a write
had made progress. With T at three seconds the upstream saw a reset
while the client was reading an 8 MiB head in 1 MiB pieces every 750 ms.
Under the new TUNNEL-16 instruction, each write of the agreement restarts
the idle clock and the client write clock. FIN alone restarts neither.
The test now sends a marker through after 3.75 seconds. A separate
socket test checks the exact deadline after a partial write.

With T disabled, four client bytes arrived upstream with the agreement
blocked (TUNNEL-12). An upstream reset then ended the exchange within
one second of the five-second drain limit (TUNNEL-15). The log counted
four bytes up and zero down. These checks passed before and after the
clock change. Run `python3 tools/process_checks.py agreement ./proxy`.

The review suggested trying a banner in the same read as the head.
With a reset and a client that resumed reading, the socket test received
8,388,608 bytes instead of 8,388,614. The normal read limit had kept the
six received bytes out of the send queue. The final drain now takes
those bytes once, behind anything already queued. It uses the existing
`unpipe` helper and its `Sockets.read` call if older bytes are in a pipe.
The test now receives the whole head followed by the banner.
No new FFI calls, C or unsafe code. No performance work.

With the lab at `006ef05` (contract v2.3.3) and `LAB_NET` unset, the
port checks, all 234 wire demands and all 17 Linux native checks passed
after both repairs. Nothing on the wire went unmeasured. FEAT-AUTH-10
requires macOS. The new v2.3.4 cases were not in this run.

## Contract v2.3.5, 27 December 2026

The new cases failed 20 of 587 at `235cc82`. The lead was Claude Opus 5.6
in a fresh session. Lines are added and removed in the port without tests,
README and log.

| Group | Lines | Design |
| --- | ---: | --- |
| HTTP-16 | +2 -1 | The target parser takes an asterisk for OPTIONS only. TRACE is answered after parsing, so it needed nothing more. |
| HTTP-17 | +2 -2 | The limit already covered each head and unfinished lines. It fell from 16 MiB to 1 MiB. |
| HTTP-18 | +74 -12 | An early 4xx or 5xx drops the unsent upload. An early 2xx or 3xx keeps the exchange open until the upload is out. |
| LIBRARY-6 and key | about +45 -5 | Both grants are judged by local wall time before they are kept. The shim makes one trial AP-REQ for each new service ticket. |
| Clock steps | about +135 -65 | The times of the authenticators are chosen in Blood instead of C, second by second. |

The work took about 20 minutes with tests, one review and the lab runs up to
it: about three for the Kerberos groups, four for the HTTP groups and four
for the review.

**Early answers.** The server's FIN after an early 2xx does not stop the
upload, since a server may close one direction and read on. The next write
to a closed server fails and ends it. If the server takes nothing for R after
its whole answer, the exchange ends too. A client that stalls its upload has
no limit, as before.

A write can fail while the server's answer waits unread. The proxy used to
read 64 KiB more and give up. It now marks the connection as `deaf` and reads
on to the end or the reset. A reset never counts as the end of a response
delimited by close. The mark also keeps a pipe with stale bytes out of the
pool. A first version threw away a pipelined request when the write of a GET
failed. It never left this branch and has a test now.

**Clock steps.** The code in C already gave unique times, but only a real
clock step could show the rest. Now `std.sys.Clock` supplies the wall time,
`Stamps` in Blood picks unused microseconds and the shim sets them with
`krb5_set_real_time`.
The C function returns the latest possible time of the authenticator.
`tools/check_srv.sh` opens three real tokens with the service key and
finds each time in its range, across a step of 1000 s and back.

The C code joined times less than a second apart into one stretch. After an
hour of traffic on a fast clock, a correction by ten minutes would have put
each token up to ten minutes ahead, which BREAKER-11 now forbids. The table
holds the last 4096 seconds with tokens and the first free microsecond in
each. Older seconds count as full, in at most 64 stretches. So a correction
beyond the table can still move times ahead. Following every second for ever
would grow without bound.

**Unusable key.** With a session key of one byte libkrb5 gave
KRB5_CRYPTO_INTERNAL, with an unknown type KRB5_BAD_ENCTYPE. The old
shim installed such a ticket, and every token would have failed until its end.

Planted faults, each caught by the test named for it:

| Test | Fault |
| --- | --- |
| `clock steps` | A high water mark, reuse of the wall time, a cooldown one nanosecond short |
| `unusable service key` | The failure not counted, the working ticket dropped |
| `tools/check_srv.sh` | No trial at receipt, no size check |
| The test of each | Asterisk for all methods, head limit one byte higher, early 2xx not waited for, early error not stopping the upload, no reading after a failed write, no limit on half a head, no expiry check for a waiting request, old seconds not remembered |

**Review.** Astra reported six faults. Two were already repaired after the
commit it read: the lost pipelined request, and TLS without the `deaf` mark.
The others were a response head that stops halfway during a blocked upload
without a timeout, the joined stretches above, a ticket that ends while a
request waits for the token task, and a grant too large for the token buffer.
All are repaired, each with a test.

**Cost on the hot path.** One more branch for each write and for each
exchange. The choice of a time is one look in a table instead of a short scan.
The table takes 32 KiB from the first token on. The trial runs once for each
service ticket. The shim is 24 lines shorter and calls no new libkrb5
functions. No new FFI symbols. No performance work.

## Contract v2.3.6, 27 December 2026

The merged 1ccc75a passed all 627 cases, the 40 new ones of HTTP-19 included.
Reading the code against the rule still found one fault that no case tries. The
terminal TRACE echo parsed a target with an at sign again and wrote it like a
forwarded one. So an empty path gained a slash: `http://u@a.example?q` came
back as `http://a.example/?q`. HTTP-13 lets only the user information go. The
echo now copies the received line and leaves out those octets.

| Place | What the code does |
| --- | --- |
| Methods, routes, forms | One function writes every forwarded target. The path is a span of the received bytes. There is no second path for plain requests. |
| Log lines | Only the debug line `proxy request` shows a target. It is built from the parsed parts, so user information is never in it. Invalid UTF-8 becomes U+FFFD. |
| `#` | Passes unchanged after the start of the path or query. Straight after the host it gets 400. |

Astra reviewed the change and found an older fault: `http://:80/` passed as an
absolute target, although HTTP-16 demands a host. It gets 400 now. The review
also showed that a first version of the test had the high octets in the query only.

Three tests are new. One sends every octet except controls and space, with
lone percent signs, dots, slashes and `#`, for nine methods on both routes, in
both forms and with user information. One compares the TRACE echo, one the log line.

No new FFI or C. A forwarded request in absolute form costs one more comparison.

## Round two, part B, 28 December 2026

Every figure is new/old with the 95 % interval, from 6 paired blocks on the
laptop. One core unless the row says otherwise. An idea of the first batch is
compared with 3df07db, the later ones with the state before them.

| Idea | Aimed at | New/old | Result |
| --- | --- | --- | --- |
| 1. `pipe`: the first 16 pipes of a loop hold 512 KiB | S3 CPU down, up; S4 CPU | 0.778 [0.743, 0.806], 0.782 [0.731, 0.813]; 0.758 [0.702, 0.779] | kept |
| 2. `body`: the first read of a message takes 16 KiB, not 64 | S3 CPU down, up | 0.950 [0.903, 0.976], 0.959 [0.873, 0.986] | kept |
| 3. `heads`: a head is read with fewer passes and one call less | S1max | 1.044 [1.032, 1.073] | kept |
| 4. `slots`: state exists only while it is used | S5 memory | 0.894 [0.871, 0.919] | kept; S1max 0.981 [0.964, 0.992] |
| 5. `tunnel`: options from the listener, `accept4`, no second wake-up | S2 CPU | 0.963 [0.932, 1.015] | rejected: no gain shown |
| 6. `open`: idea 5, and the first read right after the accept | S2 CPU | 1.042 [0.963, 1.062] | rejected: no gain shown |
| Shared `b4`: the loop with the fewest connections, two cores | S1max | 1.018 [0.993, 1.103] | rejected: no gain shown |
| Shared `b7`: the loop makes the token | S2 CPU | 0.930 [0.901, 0.978] | rejected: S5 memory 1.075 [1.042, 1.107] |
| Shared `loop`: `b7` with a buffer that fits the token | S2 CPU | 0.926 [0.888, 0.989] | kept; S5 memory 0.982 [0.968, 1.003] |
| Shared `pgo`: build with a profile, over ideas 1 to 4 | S1max | 1.083 [1.051, 1.107] | kept; S1 CPU 0.887 [0.859, 0.936] |

- **Two ideas were left unused.** The profile showed no other large cost that
  could go without weakening a rule.
- **Ideas 5 and 6 save system calls and no CPU time.** 62 tunnels of S2 took 3,500
  calls before idea 6 and 3,019 after it. The laptop saw nothing of that.
- **Ideas 1 to 4 with the profile**, commit 20af6ee against 3df07db: S1max 1.131
  [1.109, 1.144], S1 CPU 0.889 [0.880, 0.910], S2 CPU 0.901 [0.844, 0.960],
  S3 CPU 0.661 [0.643, 0.686] down and 0.668 [0.642, 0.724] up, S4 CPU 0.725
  [0.690, 0.758], S5 memory 0.888 [0.879, 0.898]. That commit has neither `loop`
  nor the repairs below.

**Faults found and repaired.** The first three came from faults in another port,
the others from the one review by Astra. It also found two faults in
idea 6, which went away with it. The lab had seen none of them.

| Fault | Repair | Proof |
| --- | --- | --- |
| An answer or a token in the same turn as the end of S still counted | Nothing from the far side counts once S has passed | Two tests |
| Bytes in the kernel's send buffer counted as sent, so R could end a slow upload | At the end of R the loop asks the kernel whether it was still sending | `process_checks.py slow` |
| A server that refused an upload and then waited for its end never saw one | Once the answer has paused for 5 s, or for half of a shorter R, the proxy ends its side of the connection | `process_checks.py refused`, a test |
| After a failed write one direction could hold 64 KiB above B | The last read takes only what is left of B | A test |
| No token for a user with a name of 1,500 letters, only with `loop` | The trial AP-REQ gives the size of the buffer | `check_srv.sh` |
| Two tests needed pipes above 64 KiB, which the kernel may refuse | They ask for the size that was granted | The tests |

The end of a refused upload must not come at once. Some servers drop the rest of
their answer when they see it, and `process_checks.py refused` holds both kinds.
An answer that only the end of the connection ends gets no early end at all.
Under TLS a record that is out in part is completed first, with 16 KiB at most.
Then come `close_notify` and the FIN. A FIN in the middle of a record is an error
that OpenSSL servers can't answer after.

`process_checks.py clocks` fills the only loop with bulk tunnels, and the limits
T, R and D and the end of a TLS 1.2 upstream still come within 50 ms.

**Foreign calls.** No Blood `unsafe`. New are `fcntl` for the size of a pipe,
`recv` with `MSG_PEEK` for the probe of an idle connection, `getsockopt` for
`TCP_INFO`, and `proxy_krb_room` in the shim, which grew by 8 lines.

**The profile** is that of the last commit that changed code. The README says how
it is taken. It needs clang 19 with its runtime and `llvm-profdata` 19. On a
machine with 8 CPUs the command was
`LAB_GENERATOR_CPUS=6-7 LAB_UPSTREAM_CPUS=4-5 tools/profile.sh`, for a proxy on
one core.

## Round three, 28 December 2026

**The compiler.** Blood 0.0.23 with clang 19 became 0.0.25 with clang 20. The
code changed in one place: `std.sys.IoKind` has a new kind, `NotPermitted`, and
`io_text` names it. No test had to change. Of the old profile not one function
was still valid, since the layout of the code changed everywhere, so
`proxy.profdata` is new. It was taken with clang 20.1.2 and `llvm-profdata` 20
by the command that round two names above.

Round two blamed `BLOOD_CC` for a `--pgo` that Blood 0.0.23 ignored without a
word. The cause was narrower. That happened only if the file name in `BLOOD_CC`
did not begin with `clang`. Version 0.0.25 refuses such a name with an error.
With `BLOOD_CC=clang-20` the profile counts, and the binary is the same to the
last byte as without the variable.

**The reset of single tunnels with the LAN delay comes from the kernel.** Three of
260,000 tunnels with `-rtt 500us` ended with a reset before the upstream had
counted them. No change of the proxy can prevent that.

| Run on the VPS, Linux 6.8, delay as in the lab | Connections | Resets |
| --- | --- | --- |
| Blood, S2 pattern, 2,000 tunnels a second | 600,000 | 0 |
| A plain C listener, no proxy, 64 clients that write at once | 917,543 | 12 |
| The same, but the client writes 1 ms after the handshake | 318,901 | 0 |
| The same without a delay | 1,560,649 | 0 |

The delay holds the last ACK of the handshake and the first data segment back,
and lets go of both together. Two CPUs can then handle them at the same time.
One replaces the half-open socket in the kernel's table, and the other looks
there in just that moment, finds neither socket, and answers with a RST.
Kernel developers describe this race in [a patch of 2023][ehash-2023] and
[a series of 2025][ehash-2025]. The rate fits: 12 in 917,543 is one in 76,000,
and three in 260,000 is one in 87,000. The listener accepts such a connection
and reads the reset, which is why the proxy closes it without an answer. That
Go and Rust saw none is chance: if all three share the rate, all three resets
fall on one given port once in 27 times. A trace of 1,500 tunnels showed no
descriptor closed twice and no close of a client before its FIN.

[ehash-2023]: https://lore.kernel.org/netdev/20230112065336.41034-1-kerneljasonxing@gmail.com/
[ehash-2025]: https://lists.openwall.net/netdev/2025/10/14/26

**The clocks of the brief.** Both faults now have a test. A cut that comes after
the loop has looked at the clock, and before it sleeps, still ends the tunnel. A
setup whose limit is earlier than all others, and that arrives while the loop
sleeps, gets its 504 at its own limit, even if the agreement comes in the same
turn. Each test fails without the line that it guards. One loop owns a
connection, so no deadline of a copy can be set by another thread.

### Answers to the shared ideas

Counts are from the VPS, for each request or tunnel. "Before" is the state after
the compiler move.

| Idea | Answer | Evidence |
| --- | --- | --- |
| Direct calls that cannot block, without a notice to the scheduler | Had it, except the wait | `recv` and `send` go straight to the kernel with MSG_DONTWAIT. The notice around the wait costs about 0.1 µs. A request of S1max has far less than one wait, and a tunnel 8.5 |
| With one core, everything on the main thread | Had it in effect | 60 tunnels of S2 woke no other thread. The futex calls all belong to the start |
| A profile taken under the lab's own load | Had it | Round two, `pgo` |
| A head read with fewer passes | Had it | Round two, `heads` |
| Heads without the general formatter | Had it | Heads are pushed into one buffer. A request of S1 takes about 22,000 instructions in the process, and all formatting of numbers together under 700 |
| Date once a second | Not worth it | Building the date takes 711 instructions, 3 % of the process's part of a request. The kernel has most of a request, so 1 % at best |
| Plain heads with fewer steps | Had it | One pass for the fields, a bit for each known name. The largest single step left, the check of a token, takes 756 instructions |
| Pipes of 256 KiB, then 512 KiB | Had it | Round two, `pipe` |
| Pipes of 1 MiB for tunnels only | Adopted, `pipe` | 4,528 splice calls for 4 GiB in S4 instead of 8,917, and 24 of them found an empty socket instead of 812 |
| 16 KiB with the first read of a message | Had it | Round two, `body` |
| One loop for all open tunnels | Had it | No thread or task belongs to a tunnel |
| Only the descriptors of an open tunnel | Had it in effect | An open tunnel costs 1,105 bytes of PSS |
| Return the memory of a burst | Tried without a gain | With `MALLOC_TRIM_THRESHOLD_=0` S5 falls from 3.62 to 3.55 MiB |
| State of rare steps only while they run | Had it | Round two, `slots` |
| Fewer allocations for a tunnel, one watcher for all clients, options from the listener | Raced as `setup`, dropped | About 7 system calls fewer for each tunnel, and S2 CPU 0.979 [0.967, 0.999] |
| Tokens from the fixed parts of the first | Adopted, `token` | 7.2 µs to 1.9 µs in a loop. Every encryption type of the library works, because it still encrypts |
| The token in the event loop, with a buffer that fits | Had it | Round two, `loop` |
| Accept on a worker thread | Had it | Every loop accepts for itself, and the main thread only waits |
| `accept4` and no second wake-up | Part of `setup` | |
| A first read right after the accept | Rejected in round two | 1.042 [0.963, 1.062] |
| Random bytes from the kernel | Had it | The trace shows `getrandom` for each token |
| The loop with the fewest connections | Rejected twice | 1.018 [0.993, 1.103], and S2 p99 2.01 [1.13, 83] |

From round one, `--opt 3 --lto thin` was the only idea still open for Blood. The
profile has taken its place. No Multipath TCP was ever asked for. An own runtime
for each thread is what the loops already are.

**Own ideas that a count or a small program ruled out before a race.**

| Idea | Why not |
| --- | --- |
| Wake for a new client only when its first bytes are there | TUNNEL-19. A silent client above K must still get its 503 in time |
| Call `epoll_wait` directly | Saves about 0.1 µs for each of the 8 waits of a tunnel |
| Return freed memory at once | S5 3.62 to 3.55 MiB |
| Start the threads for name lookups only where the settings can need them | S5 at the end 3.16 to 3.10 MiB, and 0.2 ms less CPU time for a start. Both are below 3 % |
| Load OpenSSL only for an `https` upstream | It costs a start 0.6 ms and 0.45 MiB, but the SPAKE plugin of MIT Kerberos loads most of it at the first login anyway |
| Make the key from the password with OpenSSL | 1 ms of a start. It would take our own reader for the KDC's hints about the salt |

### Ideas in the race

Three are answers from above, five are our own. The laptop raced each one on one
core, in 6 blocks. An idea stays if its metric moves by 3 % or more, the interval
excludes 1 and no other headline metric gets worse.

| Idea | Whose | Result | Verdict |
| --- | --- | --- | --- |
| `pipe`: a pipe carries 1 MiB of a tunnel | Go | S4 CPU 0.912 [0.881, 0.957] | kept |
| `token`: tokens from the fixed parts of the first | Go, Rust | S2 CPU 0.938 [0.88, 0.997] | kept |
| `ack`: the first bytes to a server end the handshake | own | S2 CPU 1.009 [0.957, 1.030] | kept for the resets that it avoids |
| `setup`: a tunnel starts and ends with fewer calls | Go, Rust | S2 CPU 0.979 [0.967, 0.999] | dropped, below 3 % |
| `stock`: only spare buffers that take a whole read are kept | own | S2 CPU 0.985 [0.977, 1.006], S1max 0.980 [0.964, 0.994] | dropped |
| `touch`: a look at the next connections before their turn | own | S7 share 1.010 [0.977, 1.504] | dropped |
| `edge`: the poller reports changes and not states | own | S1max 1.018 [1.003, 1.025], S4 CPU 1.045 [0.978, 1.058] | dropped |
| `finish`: a busy loop finishes requests in groups of 16 | own | S1max 1.005 [0.995, 1.011], S7 without a gain in 8 blocks, S2 p99 1.56 [1.02, 2.15] | dropped |

`setup`, `stock`, `edge` and `finish` are against the ideas that stay, the others
against the program before the round. `threads` was the sixth of our eight own ideas
and never raced. The last two stay unused.

**The ideas that stay, together**, against the program before the round:

| Metric | One core | Two cores |
| --- | --- | --- |
| S2 CPU | 0.930 [0.874, 0.953] | 0.916 [0.896, 0.941] |
| S4 CPU | 0.970 [0.924, 1.010] | 0.885 [0.745, 0.946], a noisy session |
| S1max | 1.000 [0.991, 1.042] | not run |
| S1 CPU | 1.006 [0.932, 1.073] | 1.007 [0.979, 1.013] |
| S3 CPU down, up | 0.991 [0.923, 1.024], 0.953 [0.940, 1.029] | not run |
| S5 active | 0.994 [0.983, 1.008] | not run |

**A race with an old profile is not fair to an idea.** The first two batches used
the profile of the program before the round. Blood throws the counts of a function
away when its code or the layout of its data has changed. `token` lost no function,
`finish` lost the event path, `setup` lost `flush`, and `edge` lost 49 functions,
the head parser among them. In the second batch S1max fell by 6.7 % with `finish`
and by 2 % with `edge`. With a fresh profile for each program both losses were
gone. `finish` had also been kept out of S1max by then, so its share of the
repair is not known. The names are in the warning `stale fn(s)` of the build.

**What the VPS counted.**

| Idea | Count |
| --- | --- |
| `pipe` | Half of the splice calls |
| `token` | 7.2 to 1.9 µs for a token in a loop. 55,000 instructions fewer for a tunnel |
| `stock` | 35,000 instructions fewer for a tunnel, and still no gain in the race |
| `setup` | 3,045 system calls in a run of 62 tunnels, 3,501 before. No fewer instructions |
| `edge` | 126 calls of `epoll_ctl` in that run, 247 before |
| `finish` | With 512 connections the loop read 82 % of the answers before the poller reported them |
| `ack` | 8 TCP segments for a short connection instead of 10 |

**Why the S7 share swings.** On the VPS the load generator runs out of CPU before
the proxy does. A build of these ideas with counters ran S7 eight times. The last
three runs also recorded the CPU use of the generator, which had two cores. The
proxy had one.

| Step | Generator, of 2 cores | Proxy, of 1 core |
| --- | --- | --- |
| Half of the load | 1.56 to 1.62 | 0.60 to 0.69 |
| The load | 1.83 to 1.88 | 0.91 to 0.94 |
| 1.5 times the load | 1.85 to 1.87 | 0.88 to 0.91 |
| Twice the load | 1.81 to 1.91 | 0.76 to 0.91 |

- In all eight runs the proxy used 0.89 and 0.91 of its core at twice the load when
  the share was 1, and 0.48 to 0.82 when it was 0.45 to 0.93. It did not wait for
  a CPU in the poor runs. It slept, because no work was there.
- The generator starts a goroutine and a timer for each request that finds no free
  connection. Its rate is a multiple of what the proxy itself can do, so a faster
  proxy gives it more to do.
- The lab called all eight runs invalid, because the generator was busy for 81 % to
  88 % of its time. It takes the mean of the whole run, and more than half of that
  is at half of the load. A run can pass and still lack CPU at twice the load.
- This does not explain everything. The proxy also answered fewer requests for a
  second of its CPU time in the poor runs. A time on the VPS is no evidence, so
  the reason stays open.
- Not shown for the laptop. There the CPU use of generator and proxy in each step
  would settle it.

We found nothing in the proxy to repair, so no own idea was spent on it.

**`ack` repairs a fault that users can meet.** The race in the kernel that is
described above also threatens our own connections to the upstream proxy. Without
an ACK of its own the handshake ends with the first bytes, so the two can't meet
on two CPUs. In the test without a proxy no connection of 2,319,106 was reset,
against 20 of 1,824,130 in the next run with the ACK. A CONNECT straight to its
target keeps the ACK, because there the server may have to speak first. The
connections of clients to the proxy stay exposed. Only the clients could
change that.

**The review** by Astra read the whole difference of the round. It named no fault in
the tokens, but says that it did not look for weaknesses in their cryptography. It
had four points, and all are repaired:

- With more than 48 loops each still got one large pipe, so 64 loops could reach
  the 64 MiB of a user. Now the loops share exactly 48, and some get none.
- A system that refuses 1 MiB for a pipe but allows 512 KiB got neither. Now the
  second size is tried.
- The tests for `pipe` and `ack` passed with the old code too. The new ones fail
  when the pipe size, the bound or the choice of the connect call is put back.

## Round four, 28 December 2026

### Repairs before the ideas

| Fault | Repair | Proof |
| --- | --- | --- |
| A session ticket, a key update or another TLS message without data set the idle clock of a tunnel back | Only data counts, and octets of a record that is not complete yet. The end was already no progress | A test with a TLS message of OpenSSL's own. It fails with the old rule. The test with a record in pieces fails without the second half |
| A byte that waited in a socket when the idle limit ran out was lost if the loop had not had its event | The loop looks at both sockets before it ends a silent tunnel | A test for each side, which failed before |

### Answers to the ideas of round three

All counts are from the VPS and from the program at the end of round three.

| Idea | Answer | Evidence |
| --- | --- | --- |
| One lazy timer for a connection | Had it | A slot has at most one entry in the timer heap that counts, and a later limit adds none |
| No two-way exchange for a request without a body | Had it in effect | A request of S1 takes two `recv` and two `send`, like in the list |
| One pass for the lines of a usual head | Had it | Round two, `heads` |
| A profile under the lab's own load | Had it | Round two, `pgo` |
| A runtime for each thread | Had it | Each loop is one |
| Changes and not states, groups of 16, spare buffers, a look ahead | Ours, dropped | Round three |
| The start of a body leaves with the head, and splicing begins at once | Had it | 1 MiB of S3 takes one read of 16 KiB and then two pairs of `splice` |
| Pipes of 1 MiB for tunnels | Had it | Round three, `pipe` |
| Quiet tunnels rest in a table, without a task or a timer | Had it in part | A tunnel has no task, but keeps 792 bytes in the table and about 240 on the heap |
| The memory of a burst goes back | No gain | `malloc_trim` in every pause: S5 3.62 MiB, and 3.51 without |
| A small task for each open tunnel | Not for this design | There are no tasks for connections |
| Random bytes without waking a watcher thread | Had it | `getrandom` is called directly |
| Give up the pages of the program file after a burst | Dropped | Tried from outside the program: S5 3.51 to 2.33 MiB. The control group does not change, because the pages stay in the page cache, so it frees nothing |
| One processor while it is enough | Not for this language | The loops are threads without a scheduler above them |
| Half the record of an open tunnel | Taken as `slim` | About 340 of the 792 bytes serve only an exchange |
| Tunnels are set up, and clients taken, in the event loop | Had it | The loop accepts a client and sets up its tunnel itself |
| Write the closing log lines in one place | Had it | One `write` for a tunnel, from the loop |
| Tokens from the fixed parts, fewer calls, the last ACK | Had them, or dropped | Round three |
| TLS: count data and not octets | Repaired | See above |
| Look at the sockets before the clock | Repaired | See above |

### Where the kernel memory of S5 is

With 1,000 open tunnels the control group holds 8.3 MiB on the VPS: 2.3 MiB of the
process and 6.0 MiB of the kernel. Of that, 5.7 MiB are objects of 2,000 sockets,
2.9 KiB for each, and any proxy with two sockets for a tunnel pays them. The eight
threads take 128 KiB of stacks. So what we can save here is the memory of the
process, not of the kernel. 780 KiB of it are the slots of the tunnels, and about
600 KiB the relocated tables of the libraries.

### Candidates of our own

The figures under "Evidence" are from the VPS and only support the choice. The race on
the laptop decides, and its results follow the table.

| Name | Step | Metric | Evidence | State |
| --- | --- | --- | --- | --- |
| `share` | On two or more cores a loop at 90 % of its CPU hands the tunnels with about half of the bytes to a loop that sleeps | S4 on two cores, with its time | One loop had all 16 tunnels and needed 5.1 s. With two loops, 3.6 s, and 0.090 s for each GiB against 0.101 | Stays |
| `slim` | What only the exchange needs leaves the slot when the tunnel opens | S5, control group | A slot has 448 bytes and not 792. Median of three: 8.28 to 7.96 MiB | Stays |
| `key` | PBKDF2 and AES from the public API of OpenSSL, for AES with SHA-1 and 4096 rounds. All else goes to the library | S8 | Median of 12: 9.97 to 9.18 ms, with much noise | Dropped after the race |
| `fill` | Read into one buffer that is cleared once | S1max | The evidence was wrong, see below | Dropped before the race |
| Threads for name lookups start with the first name | | S5 | At most 0.2 MiB of 8.3 | Below 5 % |

Results of the filter race, new against old, with the 95 % interval:

| Name | Metric | Result |
| --- | --- | --- |
| `share` | S4 on two cores, time | 0.733 [0.720, 0.879], 4.99 to 3.67 s |
| `share` | S4 on two cores, CPU for each GiB | 1.363 [1.189, 1.382], 0.078 to 0.105 s |
| `share` | S4 on one core, time and CPU | 1.007 and 1.007 |
| `share` | S1max on one core | 0.972 [0.961, 0.980], repaired since, see below |
| `slim` | S5, control group | 0.959 [0.955, 0.967] |
| `slim` | S5, PSS for each tunnel | 0.780 |
| `slim` | S1max on one core | 0.993 [0.980, 1.001] |
| `key` | S8 | 0.967 [0.958, 0.989], below the 5 % it needed |
| `key` | S5, control group and PSS | 1.031 [1.024, 1.033] and 1.318 |
| `key` | Shutdown while idle | 1.365, 0.61 to 0.83 ms |

So `share` and `slim` stay and `key` goes.

`fill` rested on a count: 42 % of the instructions of S1 clear memory. We took
that for the room of each `recv`. With `fill` the count was the same, so we looked
at the callers. The clearing is in `std.sys.Poll.wait`, which clears 512 events,
8 KiB, before each wait. That takes about 0.05 µs, less than 1 % of a request, and
one wait serves many requests under load. `recv` never cleared anything, so `fill`
only added a copy.

`share` moves a tunnel with its buffers. The first loop takes the bytes out of a
lent pipe, because each loop has its own share of pipes, and stops watching both
sockets. A mutex guards one record for each loop: whether it is open, how many
letters with tunnels are on their way, and when it was last busy. A loop that ends
closes its record first and then waits for those letters. So no tunnel is lost
between two loops, at a stop, a forced end or a failed poller.

`key` defines the function that libkrb5 calls in libk5crypto. So type, salt and
rounds are what the library read in the answer of the KDC, and the checks of that
answer do not change. A test compares both functions for nine types with usual,
unusual and malformed parameters.

### What the second loop costs

On the VPS `share` seemed to cost no extra CPU. That was wrong: the laptop shows
36 % more for each GiB, and counts on the VPS then showed why. Counts for each GiB
of S4 on two cores, before the steps below:

| Count | One loop | Two loops |
| --- | --- | --- |
| `splice` that moved data | 3,643 | 3,000 |
| `splice` to a full socket | 637 | 6,234 |
| `epoll_pwait` | 343 | 2,944 |
| Waits that slept | 49 | 882 |
| Changes of interest | 235 | 1,800 |

The batches are not smaller: 350 KiB with two loops and 288 with one. But two loops
are faster than the load generator, which is at 92 to 94 % of its cores. So they
run dry, sleep and wake more often. The kernel also gets shorter segments, about
43 KiB and not 56, and sends about 2,200 bare ACKs and not 1,250. About 95 of the
105 ms for a GiB are spent inside `splice`.

| Step | Result on the VPS | State |
| --- | --- | --- |
| After a full socket, send only when it reports room | No failed `splice` is left | Dropped after the review, see below |
| 32 of the 48 lent pipes are large, not 16 | One loop: 1,278 to 1,604 reads for a GiB, not 1,650 to 2,809 | In |
| A bulk loop pauses 50 µs before it waits | 14 % fewer waits, the same CPU | Dropped |

With the first two steps the CPU for a GiB was 0.070 to 0.082 s with one loop and 0.083 to
0.114 with two. The runs scatter too much to say that the second loop became
cheaper. The larger part of its price is in the kernel.

`share` moves nothing outside bulk load. Tunnels that moved, with two loops:

| S1 | S1max | S2 | S3 | S4 | S5 | S7 |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 0 | 0 | 0 | 4 to 16 for each run | 0 | 0 |

### The loss of S1max on one core

With one loop `share` does no work: it looks at the load only if there are two or
more. The loss came with the build. In the program with `share` the compiler no
longer inlined the test for control characters. A request then took 72 calls of it,
and the check of header values took 1,225 instructions. The function is now
always inlined, and the calls are gone from the profile. The race of the combination
shows S1max back at 0.993 with an interval that includes 1.

### The race of the combination

`share` and `slim` together against the program at the end of round three, on the
laptop, 12 blocks, new against old:

| Metric | Result |
| --- | --- |
| S4 on two cores, time | 0.746 [0.736, 0.866], 4.85 to 3.65 s |
| S4 on two cores, CPU for each GiB, the price | 1.348 [1.174, 1.394], 0.077 to 0.104 s |
| S5, control group | 0.963 [0.956, 0.969], 7.92 to 7.63 MiB |
| S5, PSS for each tunnel | 0.782 [0.742, 0.812] |
| S1max on one core | 0.993 [0.986, 1.004] |
| S1 and S2 on one and two cores, S3 both ways, S4 on one core, S8 | Within 1.5 %, and every interval includes 1 |

### The review of round four

Astra read the diff and built tests for what it found. Most of it was about a
tunnel that changes its loop.

| Fault | Repair |
| --- | --- |
| A tunnel with a side that is only watched for errors lost that watch on the new loop. With `-idle-timeout 0` an abort there could go unnoticed for ever | The new loop always registers a socket, for errors at least |
| The step that waits for a report of room also held back the last attempt before a limit discards bytes | The step is gone, see below |
| If the idle limit passed while a tunnel changed its loop, room that came later hid that | The new loop looks at the limits first |
| The look at the sockets when the idle limit runs out could find the end of a TLS 1.2 upstream, and then more of the upload went out | What the look finds is handled before the limit |
| The same look took new bytes as a reason to go on, although the other side had taken nothing for the whole limit. We found this one with the test for the third | New bytes set back the idle clock, and not the clock of a blocked side |
| If a poller refused a socket, the session stayed without events | The session ends |
| A new tunnel in a slot could be moved for the bytes of the one before it | A sample names its client too |
| Three tests passed with the fault that they were for | The number of the refused ticket, the end of one direction and the end of a loop are now tested |

One point stays as it is: plain text that waits inside OpenSSL after a hand-over.
Astra made that state with a read of one octet. The port cannot reach it, because
each read has room for a whole record and OpenSSL does not read ahead. A test now
says so.

The step that waits for a report of room is out. A `splice` that moves only a part
leaves some 20 KiB of room in the socket, and Linux reports room only when a third
of the buffer is free. So the bytes waited until the idle limit, against TUNNEL-12.
A trace showed it as soon as the last attempt before the limit was repaired. Before,
those bytes were lost at the limit, and the trace could not see it. Three scenarios,
24 runs each: 50 of 72 rejected with the step, 0 of 72 without it. The program in the
race of the combination had the step. It saved failed calls and no time that we
could measure.

### A failure of the build without optimisation

`lab conform` tests the `dev` build and ends with exit code 0 if only a P1 rule
fails. So our script counts the failed rules. With one worker it found
`rule-promise-tunnel-16-busy` of FEAT-RULE-41: 600 busy tunnels, a share of one CPU,
and a new CONNECT that gets no answer within 5 s. Alone under the lock:

| Build | End of round three | Now |
| --- | --- | --- |
| `dev`, without optimisation | 5 of 6 fail | 5 of 6 fail |
| `release`, which users get | 0 of 5 fail | 0 of 5 fail |

So it is not from this round, and it is open for the `dev` build.

## Round five, 29 December 2026

The acceptance race of round four, 12 blocks against round three: S4 on two cores
takes 0.740 [0.736, 0.876] of the time and 0.104 instead of 0.078 CPU seconds for
each GiB. S1max is at 0.979 [0.974, 0.985]. S2 CPU on two cores is at 1.049
[1.025, 1.087] over 24 blocks.

### The 5 % more S2 CPU on two cores

We compared three programs on the VPS: the end of round three, the one in the race
of the combination, and the end of round four. **Nothing that we can count became
more expensive.** For each tunnel, with two loops:

| Count | Round three | Combination | Round four |
| --- | --- | --- | --- |
| Instructions in the process, without the clearing in the poller | 53,200 | 52,900 | 53,400 |
| The same with one loop | 51,400 | 51,700 | 52,000 |
| Simulated misses: instructions, data, branches | 2.40, 0.65, 0.89 % | 2.41, 0.65, 0.92 % | 2.39, 0.65, 0.87 % |

- System calls are the same but for one. `share` reads the CPU clock of its thread,
  at most 100 times a second for each loop. That is under 0.01 % of a core. It moved
  no tunnel.
- Page faults stay below one for each tunnel. Thread switches are equal, about 6.
- `slim`, the smaller slot, saves memory writes and adds none.

So `share` does do nothing there. One suspect was a cost that both programs have and
that depends on timing: each new connection wakes both loops, and one of them finds
nothing. We set the exclusive wake-up of Linux from outside, in eight pairs. It saves
one of 6.4 thread switches for each tunnel. The CPU did not fall, and with a single
loop it did not either. So that is not it.

What is left is the build itself. Its profile is new, and every function moved. We
can't prove that here. A race of the same source with a second profile would: if two
builds of one source differ by some percent, the 5 % are of that kind.

### Answers to the ideas of round four

Counts are from the VPS and from the program at the end of round four.

| Idea | Answer | Evidence |
| --- | --- | --- |
| Plain requests move to an event loop after four in a row | Had it | Every connection lives in an event loop from its first byte. A request of S1max takes 2 `recv`, 2 `send`, one look at the upstream connection and 0.03 waits |
| A busy loop hands tunnels to one that sleeps | Ours, `share` | |
| What only the exchange needs leaves the record | Ours, `slim` | |
| PBKDF2 and AES from OpenSSL | Ours, dropped | Round four |
| An upload splices at once if 16 KiB or more are missing | Had it | Of 1 MiB the first 16 KiB, with the head, are copied. Then come two pairs of `splice` of 512 KiB |
| Resting tunnels in a table, a tunnel only for steady traffic | Had it | A tunnel is a slot in a table and never a task. Its events go straight to that slot |
| One timer that rings before all limits | Had it in effect | One heap for each loop, and its head is the time limit of the wait. A new limit wakes nobody |
| Fewer wake-ups between two loops in S4 | Tried | Round four: 14 % fewer waits with a pause, the same CPU |
| Empty the buffer pools after a burst | Had it | A loop keeps 16 empty buffers at most, and all others go back at once |
| Drop the look at the upstream connection before each request | Not taken | It is one of five calls. Without it, bytes that nobody asked for could pass for the answer to the next request |
| One buffer that is cleared once, a pause, a report of room | Ours, dropped | Round four |
| Give the pages of the program file back | Dropped | Round four: the control group does not change |

The facts for everybody. The poller reports states and not changes, so bytes behind
an urgent mark are reported again, and the new case passes. The first read that sees
a reset writes it down in the session. A loop looks at the clocks after each batch.
An early answer is read while the request still goes out. Limits move with a tunnel
since round four.

### Where a request of S1max spends its time

One core on the VPS: **16 % in the program and 84 % in the kernel.** The program
takes about 19,100 instructions for a request. The kernel handles exactly four
segments, two in and two out, with no ACK of its own, so TCP is at its minimum.

| Part of the program | Instructions |
| --- | --- |
| Reading both heads, with names and values checked | 5,900 |
| Writing both heads | 2,900 |
| Getting and freeing memory | 2,300 |
| The steps of the loop | 4,000 |
| The date | 660 |
| Rest | 3,300 |

If a third of that went away, S1max would rise by about 5 %.

### Where the memory of S6 is

64 clients read 32 KiB a second each. With 157 MiB in the control group, 124 are in
sockets and 25 in the process. For each slow client that is:

| Place | KiB |
| --- | --- |
| Waiting in the socket of the client | 888 |
| Received from the upstream and not read yet | 1,007 |
| Copied into the process, because the socket is full | 386 |

The client takes 30 s for the first two. The window towards the upstream only grew
that large because the proxy read the first MiB at full speed.

### Candidates

| Name | Step | Metric | Evidence |
| --- | --- | --- | --- |
| `slow` | The proxy holds what a client takes in about a tenth of a second, and not what fits. `TCP_NOTSENT_LOWAT` bounds what waits in the socket. A client that keeps up gets the full room after a few rounds | S6, peak memory | The option alone, set from outside: 157 to 111 MiB. The window of the upstream should follow once less is read ahead |
| `one` | A new connection wakes one loop and not all of them | S2 CPU on two cores | Not taken. One thread switch less for each tunnel, and no CPU less, see above. The port would need its own poller for it |
| `plain` | A request pays only for what is new in it: fields that stand as they should go out in one copy, the date is written once a second, and a head like the last one on its connection is not parsed again | S1max | About 5,500 of 19,100 instructions. At 16 % that is 4.6 %, and more where the kernel is faster, so this one is at the border |
| One buffer of calls for the kernel, `io_uring` | | S1max | Not taken. Containers often forbid it, so the port would need both ways |
| Changes of state and not states | | S1max | Round three measured 1.018 |

`proxy_peak_mib` is a diagnostic in the lab, and `scenarioMetrics` has only the p99 for
S6. So `slow` needs a word on whether its metric can be named.

### What the two ideas do, before the race

`slow`: an answer starts with room for 64 KiB in the socket of its client, once 16 KiB
of its body are out. The room doubles when the client takes it within 0.1 s, and halves
when that needs more than 0.4 s. At 512 KiB the bound goes away and stays away for that
connection. Tunnels have no such bound.

| Count | Before | `slow` | Both |
| --- | --- | --- | --- |
| S6, peak of the control group in three runs, MiB | 156, 157, 157 | 64, 76, 52 | 71, 66, 69 |
| S3, `splice` for each request | 4.0 | 4.0 | 4.0 |

- A download pays four more `setsockopt` calls for each connection, not for each request.
- The instructions of S1 are the same.
- The risk is a fast client far away: its answer starts with less room and needs some
  round trips to get the full one. See the next section.

`plain`: fields that are the same bytes as in the last request of the connection are not
parsed again. No check is lost, because equal bytes give equal answers. A longer head than 4 KiB is not kept. The date is written once a second. The
loop no longer goes round a second time for a session with nothing left to do.

- It saves about 2,500 of 19,100 instructions for each request, and not the 5,500 of the
  table above. The copy of all fields in one piece is not in it.
- At 16 to 23 % in the program that is 2 to 3 % of S1max, so **it will probably miss the
  5 %**. Three runs each on the VPS overlap. The race decides.

Faults that we planted by hand first got past the tests in four places: the reset of the
room between two answers, fields compared only by length, the test for a session with
nothing to do, and the limit of 4 KiB. The tests now catch all of them.

### `slow` and a fast client far away

`lab bench -scenarios S3 -rtt 10ms`, six blocks on the VPS: download 0.999 and upload 0.999
of the speed before. But S3 keeps its connections, and `slow` only bounds the start of the
first long answer on each one. So we also timed single downloads, each on a fresh
connection. Such a time is a number of round trips and hardly depends on the CPU. The
network namespace forgets what it learned about a path, or one program would help the
other. The table shows the mean against the program before.

| Delay | 300 KiB | 1 MiB | 2 MiB | 4 MiB | 16 MiB | 64 MiB |
| --- | --- | --- | --- | --- | --- | --- |
| 10 ms to the client | 0.99 | 0.75 | | 0.86 | 0.86 | 0.96 |
| 10 ms on both sides, 8 to 30 rounds | 1.00 | | | | 0.94 | 0.98 |
| 10 ms on both sides, 120 rounds | | 1.007 | 1.010 | 1.022 | | |
| The program before against itself, 120 rounds | | 0.992 | 1.001 | 1.010 | | |
| 100 ms to the client, 8 to 30 rounds | 0.97 | 0.95 | | 1.05 | 0.98 | 1.02 |

At 10 ms no size loses 3 %. The reason: the bound counts only bytes that the kernel has
not sent yet. Bytes under way do not count, and the proxy refills the socket within
microseconds. At 100 ms single downloads of 4 MiB took between 0.9 and 4.6 s with both
programs, so the 1.05 there says little; its median is 1.000.

### `plain` needs heads that repeat

The short way of `plain` works only if all field lines are the same bytes as in the last
request of the connection. The path may differ. One changed field, such as a trace id,
sends the whole head through the parser again. One client, instructions for each request
with the wait for it, four usual fields and one trace id:

| Program | Same trace id | A new one each time |
| --- | --- | --- |
| Before | 42,500 | 42,560 |
| `plain` | 38,210 | 41,650 |
| Both | 38,390 | 41,830 |

So a changing field takes away four fifths of the gain. What stays is the date and the
shorter loop. It never costs more than before. If `plain` stays after the race, the next
step is to compare line by line, so that only the changed field is parsed.

### An old check that no longer checked

`process_checks.py agreement` failed, and it fails with the programs of rounds three and
four too. The proxy is right: since HTTP-17 a response head may have 1 MiB, and the check
still sent 8. A legal head fits into the send buffer of the kernel, so nothing blocked.
The check now runs in a network namespace of its own with small buffers.

### After the filter race: a comparison by line, dropped

Both ideas stayed. `slow` took the S6 peak from 165 to 76 MiB on the laptop, and `plain`
gave 1.047 on S1max, a little below the 5 % that a named metric needs.

We then built the next step from above: an equal line keeps its field, and only the other
lines are parsed. One client, four usual fields and one trace id, fresh profile each,
instructions for each request with the wait for it:

| Program | Same trace id | A new one each time |
| --- | --- | --- |
| Before round five | 42,500 | 42,560 |
| Both ideas | 38,420 | 41,750 |
| Line by line | 39,090 | 40,420 |

S1max on the laptop, one core, 8 blocks:

| | Same value each time | New value each time |
| --- | --- | --- |
| Both ideas over the program before | 1.050 [1.033, 1.063] | 1.005 [0.997, 1.032] |
| Line by line over the program before | 1.013 [0.991, 1.043] | 0.998 [0.968, 1.053] |
| Line by line over both ideas | 0.975 [0.950, 0.988] | 0.994 [0.971, 1.015] |

So the comparison by line is out again. **Instructions per request did not predict the time
here**: it saves 1,330 instructions with a new trace id and wins nothing, and 670 more with
equal heads cost 2.5 %. A client that changes a field with each request gets nothing
measurable from `plain`. The random test of pairs of heads stays, because it checks the
short way of `plain` too.

### The review of round five

| Finding | Answer |
| --- | --- |
| A blocked refusal of a CONNECT ends after five seconds without a last attempt (TUNNEL-9 and 12). With the limit for unsent bytes the socket takes bytes for some time before it reports so | Right, and the gap is older than `slow`. The proxy now tries once more at the limit. If bytes get out, the five seconds start again |
| The check of the blocked agreement asks for more than TUNNEL-16. The head is no progress for the idle clock | Right about the check. The client now keeps that clock going, so only the write clock depends on the head |
| The test of the limit for unsent bytes uses sockets that have no such limit | Right. It now uses a TCP connection and asks the kernel for the limit |

**One more answer, from the rules:** since 27 December each write of the agreement also
restarted the idle clock. But the rules say that the header section of the 2xx is no
progress, so a tunnel in which only the head moved lived longer than TUNNEL-16 allows. No
case of the lab found that. Now such a write restarts the client write clock alone. A
write that takes the first byte of the tunnel along counts for both. Two tests fail with
the old behaviour. The section of 27 December above describes what was true then. The lab
now has `rule-held-head-idle` for it. The old program fails that case and this one passes.

### Comments that only repeated the code

979 comment lines became 128. The code without its comments is the same in all 32 files: a
script compared the text of the Blood files and shell scripts without comments and the
syntax tree of the Python files. For the C files `gcc -fpreprocessed -E -P` agreed as
well. Facts that stood only in a comment:

- `WORTH_A_PIPE`: below 16 KiB a copy costs less than a pipe.
- `LARGE_PIPES`: a pipe of 64 KiB costs a pair of calls each time it fills, but Linux
  gives a user only 64 MiB for pipes.
- `Lane.share` waits for two looks in a row at 90 %, because the first loop to wake
  accepts most of a burst.
- `watch_wire` gives up its interest in reads only after bytes came too early. That saves
  two calls for each request.
- `is_control` is `@inline`: left to the profile, one build vectorised it and the next
  made a call for each byte.
- `check_value` has no early exit, so that the compiler can test many octets at once.
- The test of the quick ACK tries again, because a busy machine can miss the 40 ms.
- `tools/profile.sh` adds 512 connections, because the loop then finds many more events in
  a round than with the 64 of S1max.
- `process_checks.py refused` runs one route after another, because all at once kept the
  clients too busy.
- `process_checks.py tunnel` counts sockets and not `SO_KEEPALIVE` calls, or one end set
  twice would pass for both.
- `process_checks.py password` gives the last sixth of a ticket three seconds, because the
  KDC rounds lifetimes.

## The rules that stood only in comments, 29 December 2026

The removal of comments left 51 flags: places where only a comment had told why the code is
right. Each is now in one of four groups. Many of group 1 also have a part in the plan.

### Group 1: a rule without a test

Each rule was broken on purpose in a copy. These 81 faults passed all 239 unit tests and
`check_srv.sh`. Now each one fails a test. Two more passed that change nothing: `share`
counts flows only after a first busy look, and for `accept` see group 4. The faults in the
rules that already had a test, such as `Hub.sleeper` and `Lane.hears`, were noticed before.

| Flag | Faults | What fails now |
| --- | --- | --- |
| `Guard.request` | 7 | a request for a token gets one answer and starts at most one attempt |
| `Lane.share` | 2 | a tunnel that is at its end does not change its loop; tunnels stay where they are |
| `Lane.lift`, `Lane.close` | 2 | a slot takes no new client before the round is over |
| `Lane.wake` | 1 | the limit of a tunnel is held against the time when it arrives |
| `Lane.is_waiting` | 3 | a letter counts only for the question that a session still asks |
| `Lane.accept` | 3 | a place that was taken for nobody is free again; a full house stops listening |
| `reserve` | 1 | the last one who leaves a full house always sees that it was full |
| `Lane.serve` | 2 | an upload never waits in a pipe once the loop has served it; the end of one direction is no traffic |
| `Session.start_drain` | 2 | the last bytes go behind those that wait in a pipe; a reset by the client does not lose what it sent |
| `Session.still_sending` | 7 | only a request that is still on its way moves the response clock, and one more |
| `Session.is_late` | 3 | what a round took up before the setup limit counts for nothing after it |
| `Session.cut` | 3 | a cut tunnel reports no clean end and drains for five seconds |
| `Session.pace` | 1 | a client of middling speed keeps its room |
| `Session.wrote`, `server_write_failed` | 4 | a server that refused an upload restarts the clock of its answer only by a failed write; a CONNECT that the server does not take is refused at once |
| `Session.bad_body` | 1 | the bad body of a refused CONNECT brings no second answer |
| `Session.on_head` | 1 | an answer that is already written goes out before a shutdown |
| `Session.deadline` | 2 | a client that may still be sending gets five seconds after a refusal, and others one |
| `Session.awaits_server` | 2 | the response clock stands still while the client holds the answer up |
| `Session.refuse` | 3 | a refusal keeps the connection only at a known request boundary |
| `PasswordReader.run`, `Passwords.Live.read` | 3 | a password that took too long to read is no password |
| `Source.new` | 1 | the fingerprint of a password depends on the key of the process |
| `Source.checked` | 1 | a login that never proved the password clears no mark |
| `Attempt.run` | 2 | a held TGT still works after the password is gone, until the KDC refuses it |
| `Guard.admit` | 2 | nothing reads the password file while a refresh has to wait; a missing password leaves an open circuit open |
| `Stamps.forget` | 1 | a time in a row of forgotten seconds is never used again |
| `Breaker.record` | 1 | one failed probe opens the circuit again, whatever the threshold is |
| `build_config` | 1 | a file of certificates that cannot be read is refused even without TLS |
| `serve` in `main.blood` | 1 | `process_checks.py forced` |
| `krb5_shim.c`: `struct lookup`, `proxy_krb_begin`, `proxy_krb_login`, `send_packet`, `proxy_krb_service`, `learn`, `repeat`, `ap_req`, `proxy_krb_token`, `TOKEN_ROOM` | 18 | `check_srv.sh`, now with the address sanitizer |

libkrb5 itself leaks 24 bytes in `krb5_mk_req_extended` for an unknown encryption type. The
leak check is off for that one call.

### Group 2: a poor name or a bare number

Names for the 64 places of the queue, the three short times of the loops, the 500 ms of the
forced end, the time of a login attempt, the codes of the KDC and of OpenSSL, the DER types
and the states of a proof. `AnyFull` in the model of the house is now `CountsBeforeItLooks`:
it is the old design, which the model has to refuse. `Wire.deaf` and `Session.server_deaf`
had their new names since round five.

The release program has the same 265,000 lines of instructions as before. Only the addresses
of constants moved, because the texts with source positions hold other line numbers. The
object code of the shim is the same to the byte.

### Group 3: a rule that hangs on an order or a convention

A plan, no code yet. "Hot" means that each request or each tunnel byte passes through it.

| Flags | Type or structure | A breach that then does not compile | Hot |
| --- | --- | --- | --- |
| `reserve`, `accept`, `give_back`, `promote` | `take_place` returns a linear `Place`, and the queue a linear `Waiting`. The session owns it, and only `give_back` consumes it | a place lost, given back twice or to the wrong counter | no, once for each connection |
| `Breaker.record`, `Guard.admit` | `admit` returns a linear `Admission`, and `record` consumes it | a result without an admission, an admission without a result | no |
| `PasswordReader.run`, `Passwords.Live.read` | each request carries its own channel for one reply. `pending` goes | an answer to an older question | no |
| `Guard.request` | `TokenAsk` holds `Question { First, Retry { .. }, Report { .. } }` in place of three flags. Only the first two carry an address | an answer to a report | little: only if the loop has no ticket of its own |
| `Session.work`, `is_waiting`, `deadline` | the phase carries its data: `Setup { step, work: Box<Work> }`, `Tunnel`, `Cut { check_at }`, `Closing { limit }` | `work` in an open tunnel, an index before the look at the phase, a closing phase without its limit | **yes**, every access to `work` |
| `is_late`, `Lane.wake` | two types for the time of the round and the time of the clock. `is_late` takes only the second | a late check against the time of the round | **yes**, but the machine code should stay |
| `Options` | `Span` for a length of time and `Instant` for a point. `Config` holds spans | nanoseconds mixed with seconds or with a point in time | **yes**, as above |
| `read_answer`, `bad_body`, `refuse` | one function without side effects judges the head and returns a `Verdict`. A second one carries it out. `refuse` takes `Boundary { Known, Unknown }` | a report that is decided after the request is gone, a refusal that forgot the boundary | **yes**, each answer |
| `lift` | `pack` consumes a `Slot` and returns a `Parcel` without pipes. A letter holds only parcels | a tunnel that takes a lent pipe along | no |
| `overdue` with `hears`, `still_sending`, `start_drain` | `Session.at_limit` returns one of `NotYet`, `Again`, `Over`, so one `match` holds the order | a limit that expires without the last look | no, only at a limit |

The ownership contracts of the C shim. C cannot refuse to compile most of these, so the
types on the side of Blood have to do it:

| Contract today | Structure | Hot |
| --- | --- | --- |
| `struct lookup`: whoever comes second frees it, and a late resolver frees its answer too | a count of two holders and one `release_lookup` that both call and that frees the answer as well | no |
| `proxy_krb_begin`: `*out` is a handle after success and a flag after an error | two outputs, `handle` and `sent` | no |
| `proxy_krb_login`: `times[2]` is a state next to two times. The handle stays with the caller after an error too | `struct login_result { start, end, proof }` with an enum, the same `@repr(C)` struct in Blood | no |
| `send_packet`: once a proof has gone out, no other KDC may get it | the socket of the proof lives in `ticket`. `prove` can only use that one | no |
| `ticket` is a login, a TGT or a service ticket, and the fields in use differ | three structs in C and three linear types in Blood: `Login`, `Tgt`, `Service`. `login` consumes the first. A handle that is freed twice or never does not compile | the token call alone: **yes**, but it only gets another type |
| `proxy_krb_service` reads the TGT and never keeps it, so the two may be freed in any order | `const` for the TGT where MIT allows it, and a `view` in Blood | no |
| `ap_req`: the caller frees `req`, after an error too | it frees after an error by itself, and `req` is an output only after success | no, only for tickets that `learn` refuses |
| `learn`: the pattern owns its key. It is complete or `NULL` | `free_pattern` next to it, used by `learn` and `proxy_krb_free` | no |
| `repeat`: one array holds the random octets of the key and, behind them, of the sequence number | `struct secrets { key_seed, number, key, plain }`, wiped by one call | **yes**, each token |
| `proxy_krb_token`: the time in the token lies between `first` and `*last`, and the caller must reserve both | a struct `{ length, last }` as the result. Blood gets a linear `Stamp` that only `reserve` consumes | **yes**, each token |
| `TOKEN_ROOM` stands in two files | `proxy_krb_room` never answers more than the limit. Blood drops its own constant and the `min` | **yes**, each token, one step less |

The order I would take: `Place`, `Admission`, the channel of the password, the shim without
its hot part, `Question`, `Parcel`, `at_limit`. None of these is on the hot path. Then the
times, `Verdict`, the hot part of the shim, and the phases last, because they touch the most
code.

### Group 4: not worth a change

- `Mailbox.post`: a mailbox closes only when the hub is freed, after the last loop and task
  have ended. No letter can meet a closed one.
- `Hub.sleeper`: the choice and the mark stand under one lock in one function, and five
  faults in it fail a test.
- `Lane.give_back`: the model of the house proves the rule and refuses both a wake-up too
  many and one too few.
- `Lane.hears`: the exception is one line, and both faults in it fail a test.
- `Lane.accept`, the second look at the counters: the model still holds without it. A place
  that becomes free after the first look wakes the loop anyway. It costs nothing in normal
  use, so it can go along with the `Place` of group 3.
- `Session.pace` and `Lane.share`, their thresholds: they are measured, and other numbers
  would need a new race.
- `write_trace`: the offsets stand in one function and both faults in them fail a test.
- `Head.request_after`: the short way that the flag means went out in round five.

### The busy tunnels again

`rule-promise-tunnel-16-busy` of FEAT-RULE-41, open since round four: a new CONNECT beside
600 busy tunnels gets no answer within 5 s. Alone under the lock, one worker, in turns:

| Build | End of round five | With the new names |
| --- | --- | --- |
| `dev`, without optimisation | 7 of 8 fail | 8 of 8 fail |
| `release` | 1 of 6 fails | 1 of 6 fails |

So this branch did not bring it, but it is **no longer true that the release build always
passes**. The case limits the proxy to a share of one CPU that it derives from the speed of
the machine, and the shared host was not quiet. The next section has the cause and the
repair.

## 29 December: new clients beside many busy tunnels

`rule-promise-tunnel-16-busy` failed on the quiet laptop with one worker, five of five
runs, in round four and in round five alike. Mostly 4 of 12 new CONNECTs got no answer
within 5 s.

**The step that waits is the accept.** The case keeps about 1,200 sockets ready. `epoll`
gives them out in turn, 512 for each call, and the listener is one of them. So a loop sees
its listener once in two or three turns, and it took one client each time. A trace on the
VPS showed one accept in about 300 ms, up to 10 clients in the queue, and the last one
accepted after 4.0 s. The head of the CONNECT, the end of the dial and the 200 of the
upstream each wait for one more round. That is 1.1 s, the same for every client.

**The repair:** a loop takes one more client for each 64 sockets that are ready in the
turn. With few ready sockets it still takes one, so that other loops get their part of a
burst. The review asked whether a busy loop now takes clients from an idle one. It can, if
they come just before it reaches its listener. But each client wakes every loop, and an
idle loop gets there first, because it has no turn to finish. In the trace of the new
program seven clients came in at once and five a round later. All had their answer after
about 1.4 s.

**Clients see it outside the lab too.** 600 downloads ran through one loop on one core of
the VPS, and 40 clients sent a CONNECT at the same time, five times. The figures come from
a shared machine and show only the size of the effect:

| Wait for the 200 | Before | After |
| --- | --- | --- |
| Middle client | 401 to 681 ms | 170 to 292 ms |
| Last client | 882 to 989 ms | 263 to 345 ms |

One new client alone gains nothing: it waits about four rounds in both programs.

## 29 December: the C shim is gone

The rule for all ports is now: our own code is in the language of the port, calls to
libraries included. `krb5_shim.c`, 808 lines of C, went out. No exception was needed.

| File | What it holds |
| --- | --- |
| `mit.blood` | the functions of MIT Kerberos, the layouts of its structures and C memory |
| `krb5.blood` | login, service ticket and what the library holds for each |
| `contact.blood` | which KDC, its addresses, and the exchange before a deadline |
| `lookup.blood`, `srv.blood` | lookups in the background, SRV answers and their order |
| `token.blood` | the AP-REQ in the learned form and the SPNEGO frame |

What Blood 0.0.25 asks for at this border:

- A structure that C writes may hold a pointer only as a plain `u64`. A constant with an
  `assert` checks the size of each structure when the program is compiled.
  `tools/layouts.c` compares the places of all fields and the values of all constants with
  the headers of the machine, and `tools/check_srv.sh` runs it first.
- A service from C cannot be replaced in a test. So the four calls whose answer decides
  about a ticket stand in a service of their own, `Krb5Grant`.
- `std.Unsafe` is not needed. `memcpy`, declared once for each type, reads what a pointer
  of the library names.
- A thread that may be cancelled runs a Blood function, but that function must hold
  nothing. The caller owns the memory and the state of the resolver.

What changed for the user of the proxy: nothing that we know of. The names of a KDC come
from `getaddrinfo_a` and no longer from a thread of our own. glibc allows 20 lookups at once,
and a lookup that nobody has begun by its deadline is taken back. The DNS answer is read
by `srv.blood` and no longer by `libresolv`. A long message of the library stands in the log in
full and no longer ends after 511 bytes. The limit of 2,048 bytes for a repeated
authenticator is gone, so users with very long names get cheap tokens too.

**Faults of the first drafts, all repaired.** Blood stops the process where C would go on
with a wrong value, so each number from outside needs a second look.

- An error code from a KDC outside the known range stopped the process. This was the worst
  one, because any machine that can answer for the KDC could send it. Such a code now counts
  as a general error.
- A ticket close to the limit of 64 KiB could have done the same, because nothing checked the
  room before a repeated request.
- A name of 256 bytes in a DNS answer passed. The limit is 255.
- A reply that was complete only after its deadline counted as good. The review found it.
- The state of the resolver was opened outside the thread with the deadline. The review
  found that too.

**The tests.** The cases of `kdc_srv_test.c` are now `kdc_tests.blood`, `srv_tests.blood` and
`contact_tests.blood`. `mit_tests.blood` checks the place of each field. `check_srv.sh` gives
the first a KDC, a name server and a file view of their own, so the resolver of glibc is real
in them too. New is a relay that puts wrong bytes into the answers of the KDC: 1,500 logins
through it end with an error or a ticket. With `--asan` the tests count leaks as well. Two
small leaks belong to the library: the key of a password whose answer does not open, and 24
bytes for an encryption type that it does not know.

26 faults put into the code one by one: 25 failed a test. The one that lived skips the look at
`SO_ERROR` after a slow connect. The next section has the test for it.

**The price.** A request with a token takes 34,650 to 34,820 instructions in the release
build, against 34,430 to 34,510 with the C code, about 1 % more. Callgrind counted 2,000
requests of one client, twice for each program.

`tools/profile.sh` now tries a scenario again that left no counts. The tunnels of S4 end
together with the scenario, and the lab could kill the proxy before it had written them.

## 29 December: what may come from outside

The KDC error code that stopped the process asked for a second look at the whole program. A
failed check in Blood ends the process and with it all tunnels, so no value from outside may
reach one. This is the list. "Before" means a check that refuses the value.

| From | Value | How it is bounded |
| --- | --- | --- |
| Client | request head | 1 MiB, else 431 or 414; places in it are `u32` |
| Client | port, `Max-Forwards`, `Content-Length` | `decimal` stops before it passes 63 bits; a port is at most 65535 |
| Client | target, `Host`, addresses in them | only printable ASCII goes on; a slice starts and ends at a byte that was found before |
| Client | names and values that are not UTF-8 | become text for the log only, with replacement characters |
| Client, upstream | chunk size | 16 hexadecimal digits, which is just what `u64` holds |
| Client, upstream | chunk extension, trailers | 16 KiB, 64 KiB |
| Client, upstream | bytes of a body | each step takes the smaller of what came and what is left |
| Client, upstream | bytes that wait | 512 KiB, in a tunnel 1 MiB; what still fits is counted after the look for room |
| Upstream | response head | 1 MiB; the status is three digits and at least 100 |
| Upstream | folded lines, empty values | the places come from the parser, never from the message |
| Upstream | TLS errors, alerts, versions | compared and never used as an index; an unknown one is a general TLS error |
| KDC | length of a reply | 1 byte to 16 MiB before anything is read; memory grows with what comes |
| KDC | error code | a code from 128 on counts as a general error |
| KDC | times of a ticket | `u32` seconds in an `i64` of nanoseconds, with room for the renewal time |
| KDC | keys, ticket, names in it | the library reads them; `learn` takes a request only if it can write the same bytes, else the library makes each token |
| KDC | realm of a referral | must be UTF-8 without a zero byte, and with `_kerberos._tcp.` at most 254 bytes |
| DNS | SRV answer | 65,535 bytes; `skip` looks at the end before each step, pointers may not form a ring |
| DNS | weights | at most 3,640 records of 65,535 fit in a message, so the sum fits in `u32` |
| DNS | addresses | only what `sockaddr_decode` takes; an empty list is a failed lookup |
| Kernel | results of `read`, `splice`, `ioctl` | an error leaves before the number is used |

The other subtractions are between times of one loop, whose clock never goes back, or stand
behind a comparison. Durations of the command line end at 63 bits, so a sum with the present
time fits in 64.

**No new fault came out of it.** New tests hold it in place:

- A session gets any bytes from both sides and ends, failed writes, long pauses, refused
  tokens and refused dials in any order, 20,000 times. The pieces are requests, answers and
  chunks at the edges of what is allowed, cut or with changed bytes.
- A reply of a KDC with an impossible length, or cut short, is no answer.
- Each time that a KDC can give a ticket has a time to renew it.

**Two gaps of the last section are closed.** A connect that is refused late leaves the next
address its turn, and a reply that is whole only after its deadline does not count. For the
second one the test has a clock that jumps to the deadline once the last byte is read.

## 29 December: a shorter start

Two ideas for S8, from a trace of the start to the first 200 with one worker. The phases are
medians on the VPS with `strace`, which stretches them, and show only where to look:

| Phase | ms |
| --- | --- |
| Start to `listen` | 2 |
| `listen` to the first read of the client that already waits | 3.4 |
| First read to the first packet to the KDC | 0.6 |
| First answer of the KDC to the request with the proof | 3.5 |
| That request to the TGT | 1.6 |
| The service ticket | 0.6 |

**`key`: the program makes the key of the password itself.** 2.9 ms of the 3.5 are the 4,096
rounds of PBKDF2 in libk5crypto, whose own SHA-1 does not use the instructions of the
processor. `SHA1_Transform` of OpenSSL needs 0.7 ms for the same rounds. Round four tried this
with the public functions of OpenSSL and measured 0.967. They start the whole library first,
with its providers and its configuration file, and that took back most of the gain. The single
steps `SHA1_Transform` and `AES_encrypt` start nothing. OpenSSL calls them deprecated since
3.0, but all of 3.x has them.

The library still does everything else. It gets the key in a key table in memory, which goes
as soon as the login is over. The program makes the key only if the KDC names exactly one kind of
key, AES with SHA-1, the usual number of rounds and a salt, and if that kind is the first that
the library asked for. Else the library gets the password as before. Nothing is checked less:
the library still checks each answer, and a wrong key fails like a wrong password.

A test compares the keys with those of the library for random passwords and salts, and another
one changes bytes in the KDC's error. `check_srv.sh` uses the short way in each
login in which the KDC asks for a proof. Without one there is no error to read the kind of key from,
and the library gets the password.

| Start-up on the VPS, pairs in turns, with the lab | Old | New |
| --- | --- | --- |
| `key`, 10 pairs, faster in all of them | 10.6 ms | 6.8 ms |
| `loops` on top of `key`, 24 pairs, faster in 12 | 6.43 ms | 6.45 ms |

The laptop adds up to 5 ms for each `bind`, so its ratio will be nearer to 1. With 1,600
tunnels (S5) the memory is the same: 7.86 to 8.22 MiB before and 7.83 to 8.20 after, five
pairs. Round four's version had cost 3 %.

**`loops`: the event loops start before the other tasks. Dropped.** The runtime starts its
threads one after another in the order of the tasks, and the loops came last. The trace showed
3.4 ms until a waiting client was read. But most of that was the trace itself, which makes each
new thread slow. PROMISE-B6 forbids a login before a client asks, so nothing else can be done
ahead.

## 29 December: a pattern with gaps

The answer to Rust's idea of round five. Of our 19,100 instructions for each request of S1max,
5,900 read the two heads and 2,900 write them. Our own short way, `plain`, ended at the first
field that changed. The new one takes its place.

**What it does.** A session keeps its last request as it came and as it went on. If the next
one differs in the path or in a value, those become gaps, up to four. From then on a head
fits if its fixed parts are the same bytes. Only the values in the gaps are checked, by the
rules of the parser, and the head that goes on is put together from pieces. No parser runs.
The heads of answers get the same, which Rust's description does not have.

**What never becomes a gap:** a field with a rule of its own, such as `Host`,
`Content-Length`, `Connection` or `Via`, a field that did not go on as it came, an empty
value. A request with a token makes no pattern, nor does one with a `Forwarded` identifier or
at the level `debug`. A request that does not fit ends the old pattern. After eight that
did not fit in a row the session stops making new ones, so a client that never repeats
itself pays for eight.

**For an answer** the pattern counts only if the connection stays open: nothing waits for the
server, the upload is done and no shutdown runs. A 407 never becomes a pattern. A date that
the proxy adds is written anew.

**How it is tested.** Two sessions get the same bytes, and only one may use patterns. What
they send must be the same, for all pairs of 7 request lines and 26 field sections, and for
5,000 random rows of up to nine requests and answers with changed bytes. 29 faults were
planted. Eleven of them passed at first, and one of those showed that the test of `HEAD` could
not fail. Now all fail a test but one: it makes a pattern for a connection that is about to
close, and that costs only time.

| Instructions for each request, one at a time on one connection | Before | After |
| --- | --- | --- |
| Heads that are the same | 34,400 | 27,100, 21 % less |
| A trace id that changes in each request | 37,900 | 27,500, 27 % less |

What that means in time stands under "The races" below. An idle connection that has had some
requests keeps 5.7 KiB in place of 3.3, which is 1.2 MiB for 500 of them.

`tools/profile.sh` now trains with a changing field too. Without that the compiler takes the
gaps for code that nobody runs.

## Round six, 29 December 2026

### Conventions that became types

From group 3. Each has a commit of its own. The last two rows and `Timeout` are on the hot path,
the others are not.

| Rule | Type | What does not compile any more |
| --- | --- | --- |
| Every client that the hub counts is given back once, to the number it came from | `Place`, linear, owned by the slot | A slot that is dropped or overwritten with its client in it, a place given back twice or to the other number |
| A tunnel moves to another loop without a lent pipe | `Parcel`, linear. Only `pack` makes one, and it takes the pipes away first | A letter with a slot as it stands |
| Every login attempt has one result | `Admission`, linear, inside the attempt | An attempt that is dropped, a result without an attempt |
| A late password answers no other request | Each request brings the channel for its answer | A look at an answer that belongs to an older request. The flag `pending` is gone |
| A report gets no answer | `TokenAsk` is `First`, `Retry` or `Report`, and the last one names no session | An answer to a report, a retry without the token that was refused |
| The last looks at a limit come in one order | `Lane.at_limit` returns `NotYet`, `Again` or `Over` | Nothing, but the order now stands in one function without side exits |
| A timeout of zero sets no limit | `Timeout` in the configuration, and `after` gives the moment or `NEVER` | A plain number as a configured limit, a limit added to a moment without the look at zero |
| An answer is judged while its request is still there | `verdict` gets the head and what counts of the request, changes nothing and returns a `Verdict` | An act before the whole decision. A table of 22 heads tests it |

A linear value spreads to whatever holds it. So a loop, a letter and the list of attempts are
now linear too, and each needed an end that says what becomes of the values in it. `forget`
is that end where the hub itself is over.

One thing changed at run time. While a read of the password file hangs, the first request
after it waits its 250 ms and the later ones fail at once. Before, that first one failed at
once too.

Three rows of the plan stay as they are:

- **The phase that carries its `Work`.** A tunnel that is open has no `Work`, and a look at it
  there would stop the process. The type would put a `match` at 146 places, most of them on the
  hot path. Such a look was planted, and 65 unit tests failed, so the tests hold this rule.
- **The phase `Cut` that carries the time of its next look.** It was written, and it made each
  tunnel 8 bytes larger, because the number needs a tag of the same width beside it. The test
  that guards the size of an open tunnel refused it.
- **The time of the round and the time of the clock.** `is_late` asks the clock by itself, so
  nobody can give it the older time any more.

`Lane.accept` keeps its second look at the counters. The model holds without it, but it is
one line and no type replaces it.

### Answers to the ideas of round five

| Idea | Answer | Evidence |
| --- | --- | --- |
| The last request as a pattern, with gaps for the values that change | Adopted as `pattern`, for the heads of answers too | S1max 1.092 [1.089, 1.097] with equal heads and 1.125 [1.114, 1.131] with a changing field |
| The key of the password from OpenSSL, in a keytab in memory | Adopted as `key` | Round four's version gave 0.967. With single steps of SHA-1 that start nothing else, S8 on the VPS falls from 10.6 to 6.8 ms, 10 of 10 pairs, and S5 stays the same |
| A bound for what waits for a slow client | Ours, `slow` | |
| Field lines that are the same are not parsed again, the date once a second | Ours, `plain` | The pattern took its place |
| The same, line by line | Ours, dropped | |
| Wait 200 µs in the event loop after a request | Not for this language | The loop already sleeps in its own `epoll_wait`, with no runtime between them. A wait that spins would only add CPU |
| A new connection wakes one loop | Ours, dropped | |
| A plain first answer goes the short way too | Had it | There is one way for all answers of a connection |
| `io_uring` with one call for each batch | Not taken | The toy in Rust won no more with it than on epoll |
| Accepted sockets inherit their options from the listener | Tried in round three as part of `setup`, dropped | About 7 calls fewer for each tunnel, S2 CPU 0.979 [0.967, 0.999] |
| Ask with `poll` before an `accept` that may find nobody | Had it in effect | A loop takes one client for each report of the listener, and one more only for each 64 ready sockets. For 320 tunnels, 16 at a time, one loop called `accept` 320 times and always found a client. Two loops called it 341 times, and 20 found nobody |
| One `getrandom` for the subkey and the sequence number | Had it | `token.blood` asks for both in one call |

The facts for everybody. A value from outside that stops the process: the section before this
one. The bytes of the 2xx header section do not restart the idle clock.

### Own ideas that a count ruled out

| Idea | Count | Why not |
| --- | --- | --- |
| No look whether an idle server connection still lives before a request goes out on it | One of 5 system calls for each request besides the wait: 3 `recvfrom` and 2 `sendto` | An empty look takes 0.11 µs, 1.7 % of a request. Without it more requests would go out on a connection that has just closed |
| The event loops start before the other tasks | 24 pairs of S8, faster in 12 | See the section on the start |
| Fewer libraries at the start | The dynamic linker takes 0.1 ms | Nothing to gain |

### The races

On the laptop, 16 blocks each, no invalid run. A ratio is new against old, with its interval.
No metric of any of the three was harmed.

| Race | Metric | Result |
| --- | --- | --- |
| All up to `key`, without C, with the repair for busy tunnels, against round five | S8, start | 0.873 [0.860, 0.878], Holm p 0.00003 |
| | S2 p99, two cores | 0.951 [0.877, 1.011] |
| | S2 p99, one core | 0.988 [0.981, 1.041] |
| | S1max | 0.994 [0.986, 0.998] |
| | S5 memory | 1.014, from 7.61 to 7.73 MiB |
| `pattern` against that | S1max, equal heads | 1.092 [1.089, 1.097], Holm p 0.00003, 151,600 to 165,900 requests a second |
| | S1max, a changing field | 1.125 [1.114, 1.131], 145,900 to 164,300 requests a second |
| | S1 CPU | 0.959 on one core, 0.962 on two, 0.921 over the network with a delay |
| | S5 memory | 0.998 |
| The types against that | S1max | 0.995 [0.990, 0.999] |
| | All others | Within 1 % |

S2 p99 had been open since the repair for busy tunnels, and is settled with this. The larger
idle connection of `pattern` does not show in S5. The three small costs, S1max twice and S5 once,
are far below the limit of 3 %.

### The review of round six

One review of the whole round against round five, eight findings. The meeting of `verdict` and
the pattern in `read_answer` was new and had none.

| Finding | Answer |
| --- | --- |
| The key of the password stays in memory if the key table or its copy cannot be made | Repaired. It is wiped on every way out |
| A question for SRV records can start after its deadline, which the C code did not allow | Repaired. The thread looks at the clock before it asks |
| A lookup of an address that ends too late stays in memory until the next one | True, and left. Each lookup frees all that have ended, so what stays is less than 1 KiB from the last attempt and does not grow |
| The tests of the pattern counted heads that fit, not heads that took the short way. The one for the date passed without it | Repaired, and they count answers now too |
| The test with any bytes answered a report, which the loop never does, and ran only at the level `debug`, where no request makes a pattern | Repaired. It runs at both levels, and half of the sessions have patterns when it begins |
| No test showed that a login goes by the new key | A new one does, and it shows that a login without a proof goes by the password |
| The test with spoiled answers of the KDC passed without any answer | Repaired. It asks for spoiled answers and for whole ones |
| The check of the forced end could wait for ever | Repaired |

Seven planted faults, among them no short way for answers, none for requests, no login by key and
no relay. All fail a test now.

## 30 December: a client that sends before it reads

The review of the Go port found a fault that the bound for slow clients can bring, and Blood had
it since round five. A client sends a request and then a large one on the same connection. It reads
nothing until all of that has gone. Without the bound the first answer fits into the sockets. With
it the proxy waited for the client, the client for the proxy, and no limit ended that.

Each case has a `Content-Length` and a chunked answer, sent at once and with pauses. The client
sends 16 MiB and reads after that. In the first two rows it does so at once or one second after its
first request.

| Case | Answer | Round four | Round six | Repaired |
| --- | --- | --- | --- | --- |
| GET, then a large POST | 512 KiB, 1 and 2 MiB | 24 of 24 | 0 of 24 | 24 of 24 |
| POST of 1,000 bytes, then a large POST | the same | 24 of 24 | 0 of 24 | 24 of 24 |
| Large POST, the server answers beside the body | the same | 12 of 12 | 12 of 12 | 12 of 12 |
| Large POST, the server answers before it reads the body | 512 KiB to 5 MiB | 24 of 24 | 24 of 24 | 24 of 24 |
| | 6 and 8 MiB | 8 of 8 | 4 of 8 | 8 of 8 |
| The same after a long answer on the connection | 512 KiB to 8 MiB | 32 of 32 | 32 of 32 | 32 of 32 |

So an answer to a request with a body was bounded too, and its client could hang as well, after the
body as in the second row and beside it as in the fifth.

The repair: a client that may still send has no bound on its answer. That is one with an unfinished
body, with bytes that we have read and not used, or with bytes in its socket. The loop needs no
timer for the last one. epoll reports such a client, and that lifts a bound that stands. The
time in which the sockets take an answer without a bound does not count for the speed of the client.

The first form of the repair passed all cases that send at once and none that send a second later.
A client whose answer waits was watched for writing only, so nobody saw its bytes. The test of the event
loop found that. While a bound stands, the loop now watches the client for reading too.

Three tests were red before: one of the session, one of the event loop with real sockets, and the
new check of the whole process, `early`. A client that closes its half of the connection
after its request has no bound either.

## 30 December: a client that waits for another answer

The review of the Rust port found two more ways to hang with the bound for slow clients.

| Case | Round four | Before | Repaired |
| --- | --- | --- | --- |
| The client asks for A and B on two connections and reads B first. The server has small send buffers and handles one request at a time. A has 6 MiB | 3 of 3 | 0 of 3 | 3 of 3 |
| The same, 512 KiB to 4 MiB | 20 of 20 | 17 of 20 | 20 of 20 |
| An urgent byte before the second request, at once or after a pause, or inside its body | | 48 of 48, and 0 of 48 before the repair above | 48 of 48 |

The urgent byte was no problem here. epoll counts the bytes behind it too, and the number of waiting bytes,
which leaves them out, is never asked for.

For the two connections nothing on the first one tells why its client takes nothing. So there is a
limit. While the client leaves no room, the loop looks every 1.5 s at the bytes that the client has not
acknowledged. After four looks without a change the bound goes for the rest of this answer, and the hold of
the receive buffer with it. That is 6 to 7.5 s after the last byte that the client took, and 9 s at most.

**The time since the last write is no measure for this.** That was the first form of the repair. The
kernel reports room only after a large part of the socket has gone. For a client that takes 32 KiB/s, as in
S6, up to 30 s passed between two writes, and 4 of 15 clients were above 10 s. They would have lost their
bound. Their unacknowledged bytes changed at least every 1.8 s, in 48 clients.

**A short `-response-timeout`.** Go found that the second answer is then a 504 before the bound goes. It
was so here too: 0 of 4 with 1 s and 0 of 4 with 3 s, against 4 of 4 in round four. The first repair took
more looks for a shorter limit. The review showed a server that waits before it sends the body of A, so that
B has used most of its time when A stops. No share of the limit is safe from that. So no answer has a
bound if `-response-timeout` or `-tunnel-setup-timeout` is shorter than a minute. That costs memory, as in
round four. With a limit of a minute or more, B can come too late only if it has waited for 51 s or more
before A stops.

A client that reads nothing still acknowledges up to 45 KiB, about 0.2 to 0.4 s after it stopped, when TCP
asks its closed window. In 45 s nothing more came, on 48 connections. So this starts the count again
once at most.

Tests that were red before: one of the session, the one of the event loop with real sockets, and the check of the
whole process, `early`. Eleven planted faults. Four of them passed the tests at first: a client
that had room was looked at, a write did not count, the wrong socket was read, and what the sockets took
without a bound counted for the speed of the client. All fail one now.

### The review of the final version

One review of all changes since round six, five findings and a remark, four of them
reproduced. All were real.

| Finding | Answer |
| --- | --- |
| A look can find room for the client and write. The server then still had the old mark, from before the wait, and `-response-timeout` cut a healthy answer at once | Repaired. A look starts the time of the server again |
| With a limit of 2 s, B still becomes a 504 if the server waits before the body of A | Repaired, see above |
| With `-max-conns 1`, A keeps the only place, and B gets a 503 after its 3 s in the queue | Repaired. While others wait for a place, the first look ends the bound. A full proxy with a queue holds as much as in round four |
| A proxy that stops waits for the looks, and `-drain-timeout` may cut B before that | Repaired. A proxy that stops bounds no answer |
| The limit could be 10.5 s, if the first look writes the last bytes and starts the count again | Repaired. Four looks instead of five, 9 s at most |
| The body of a refused CONNECT has a bound but no looks | Repaired. It has no bound any more, because its client has a limit of 5 s |

What it said about the tests:

| Test | Answer |
| --- | --- |
| The server's room: a wait that starts anew with each write | Repaired |
| A client that may send: only bodies with a length | Repaired, one in chunks too |
| The ten seconds: the old mark | Repaired, a new test |
| The shorter limit: `/12` passes, and no second request | The rule is gone. The new test holds the minute exactly |
| The loop: a pair of Unix sockets as the server | Repaired. Each test of the loop meets its server by TCP now |
| The loop: seven to nine looks pass | Repaired, 5 or 6. The test before it shows that the bound comes by itself |
| `early`: a lost body in chunks passes, an early end spins, 15 s pass | Repaired. 11 s from the first request on, and new parts for the queue and for the stop |
| A held connection that is parked stays held | True, and left. It is idle, and the hold goes before its next use |
| The answer that overtakes its request: the end of the body may still wait in the proxy | True, and left. The client has sent all it has, so it waits for nothing but the answer |

All were red before. Thirteen more planted faults, all fail a test.

After the repairs all cases of hanging pass: 160 with early requests, 48 with an urgent byte, 6 with two
connections, 8.6 s at most, and 8 with a short limit. S6 at a fixed rate peaks at 24.3 to 24.5 MiB, and
at 58 to 76 without the hold, three runs each.

## The last exchange, 30 December 2026

Two ideas got a race: `hold`, the receive buffer of the server connection, and `setup`, fewer
system calls for a tunnel. `hold` is in and `setup` is out. The counts are from the development
machine, the races from the laptop.

### Answers to the ideas of round six

| Idea | Answer | Evidence |
| --- | --- | --- |
| The bound for slow clients, and `SO_BUF_LOCK` on the side of the server | The bound is ours, `slow`. The lock is new, tried as `hold` | S6 peak 23.5 to 25.1 MiB, 63 to 76 without it |
| The bound without the lock, with 64 KiB | Had it | This is the merged program |
| A room of 32 KiB, and no larger reads | Not taken | Rust's S6 p99 rose by 13 % |
| Ask the socket once after 256 KiB how much is unsent | Not taken | It chooses who gets the bound. Our room grows with what a client takes, so a quick one loses it by itself |
| The key that proves the login also opens the reply | Had it | A whole start calls `SHA1_Transform` 16,386 times, which is one derivation of the key |
| The key of the password with single steps of SHA-1, the pattern with gaps | Ours, `key` and `pattern` | |
| Conventions as types | Adopted in round six | |
| No look at an idle connection, loops first, fewer libraries | Ours, ruled out | |
| `poll` before `accept` | Answered in round six | 20 of 341 calls found nobody |
| Room that grows in larger steps, or late | Not taken | Rust's buffers grew more often with it |
| Forget the room of a client after each body | Not taken | Rust's downloads needed 13 % more CPU |

### Answers to the ideas of Goose's first round

| Idea | Answer | Evidence |
| --- | --- | --- |
| Head and content in one call, no receive that finds nothing | Had it | A request of S1 takes 3 `recvfrom`, 2 `sendto` and a wait. One of the three is the look at the idle connection |
| Accepted sockets inherit their options, no call asks for what epoll has told, `close` ends the last direction | Tried in round three, dropped at S2 CPU 0.979 [0.967, 0.999]. Tried again as `setup`, dropped again | We made 43.1 calls for a tunnel, Goose 33.0. Its race gave 0.962 and 0.950, ours 0.964 to 0.997 |
| `splice` for bodies, pipes opened on demand | Had it | |
| Smaller slots, fewer globals for each thread | Had it | A slot has 448 bytes at most, and a test holds that |
| The service ticket is prepared once, with its derived keys | Had it since round three, `token` | It saved 55,000 instructions for a tunnel then. A token takes 33,713 now, and none of them derives a key. The library seals the authenticator in 1.3 to 1.6 µs of the 187 µs of a tunnel |
| The key of the password from OpenSSL | Ours, `key` | |
| One pass over a field line, names as numbers, the date once a second | Had it | |
| `TCP_NOTSENT_LOWAT` of 128 KiB for every client | Ours in another form, `slow` | Only a client that takes little gets it, and it goes with the answer |
| `malloc_trim`, `TCP_WINDOW_CLAMP`, a smaller receive buffer | Not taken | Goose gave them up. We tried to give memory back in rounds three and four, without a gain |

callgrind counts 155,748 instructions for a tunnel. About 50,000 of them are only the bytes of
the list of events that each wait clears, which one instruction does, so the number is not
comparable with Goose's.

### The traps

| Trap | Here |
| --- | --- |
| Only downloads take the bound, and none during an upload | Had the first. The repair above adds the second |
| Take the bound off after the body | Had it, a test holds it |
| A held buffer slows a server that is far away | `hold` lets go at the first bytes that come after a wait of 1 ms |
| Little room must not end splicing | Cannot happen. The smallest room has 64 KiB, and a pipe takes what is left of it |
| The room belongs to the socket | Had it |
| The key stays in memory when a later step fails | Repaired in round six |
| A test of a short way counts that it was taken | Repaired in round six |
| A receive believed to be the last hides the end of a connection | Had it. We look at the connection again before each use |
| A refused CONNECT with a broken body in the same receive | Had it, "the bad body of a refused CONNECT brings no second answer" |
| A KDC that names another realm | Had it. Such a reply is an error, so no key outlives a change of the name |
| A key only for the first encryption type | Had it |
| Who builds the authenticator checks the end of the ticket | Had it. Each token looks at the end first, also for a request that has waited |

### The two races

12 blocks against the merged program with both repairs, 506 rows, none invalid.

| Idea | Metric | New against old | In |
| --- | --- | --- | --- |
| `hold` | S6 peak | 0.402 [0.346, 0.495], from 77 MiB | Yes |
| | S3 upload, the largest cost with an interval that excludes 1 | 1.019 [1.011, 1.050] | |
| `setup` | S2 CPU, one core | 0.997 [0.988, 1.002] | No, below 3 % |
| | S2 CPU, two cores | 0.964 [0.905, 1.073] | |
| | S2 CPU, over the network with a delay | 0.977 [0.965, 0.984] | |

`setup` made about 35 calls for a tunnel instead of 43. The accepted socket took its options from the
listener, `accept4` told the address, epoll told of a failed connect, and `close` sent the last end.
These calls are the cheap ones. The waits, 6.4 to 7.1 for a tunnel, stayed.

## 30 December: the server's room for a slow client

The idea is Rust's. `slow` bounds what the proxy holds for a slow client. What was left of S6 was
in the receive buffers of the server connections, which the kernel lets grow. `SO_BUF_LOCK`
keeps such a buffer at its size while the room of the exchange is the smallest one.

| Rule for the hold | S6 peak, MiB | Cost on a fast client |
| --- | --- | --- |
| None, as merged | 63 to 76 | |
| Hold from the first room on, let go after a wait of 5 ms, never hold again | 24 | The first long answer of a connection 5 to 9 % slower at 0.5 ms to the server |
| Hold only when the client's room is full | 33 to 48 | |
| Hold from the first room on, let go after a wait of 0.2 ms, hold again when the client is slow | 26 to 46 | The short wait also lets go on a busy machine |
| **The same with 1 ms** | **23.5 to 25.1**, five runs | See the next table |

The chosen rule against the merged program, single downloads on new connections, mean time:

| Way to the server and back | 300 KiB | 1 MiB | 4 MiB | 16 MiB |
| --- | --- | --- | --- | --- |
| 0.5 ms | 1.018 | 1.080 | 1.102 | 1.083 |
| 2 ms | 1.005 | 0.998 | 1.029 | 0.995 |
| 10 ms | 1.018 | 1.005 | 1.037 | 0.981 |
| 10 ms, the old program against itself | 1.026 | 1.000 | 1.046 | 0.982 |

At 0.5 ms this is 0.3 to 0.6 ms, once for each connection to a server. These are times from a shared
machine. In the race no metric got worse by more than 3 %.

The hold comes and goes with the bound, so it never meets an upload or a client that may still send.
A kernel before Linux 5.14 refuses the option, and the buffer grows as before.

With the repair for a client that may still send, three runs each: 23.0 to 24.4 MiB, and 62.1 to 69.5
without the hold.

Eleven planted faults, among them never letting go, letting go at once, never holding again
and the option on the wrong socket. At first four of them passed the tests. All fail
one now.

## 30 December: Blood 0.0.28

Read: the release notes, `UPGRADE.md` and `api-diff.txt` of 0.0.26, 0.0.27 and 0.0.28, the skill and the
guide of 0.0.28 against those of 0.0.25, the migration rules, and the pull requests that a line below names.

Two programs. The first is the move alone. The second has what is new for us.

### What touches this port

| Change | What it asks | What was done |
| --- | --- | --- |
| The lowest pin is 0.0.26 | A new `toolchain:` | `blood rewrite --to 0.0.28` changed that line and no other |
| The lock names a tag of `verify` | A new lock | `blood pkg update` |
| Other formats of store and cache | A new store, a new profile | Both |
| `{ CONST }` in a pattern always makes a local (#7118) | Another meaning without an error | We have no such pattern |
| `Vec.filled` needs `Clone` | Bounds | `Used` has it |
| `provide` of an `extern service` below the root needs it in `needs` | Move or name it | All of ours stand in `main` or in tests |
| `fork` refuses a layer with state from a `provide` inside its scope | Move the `provide` | Ours stand inside the `fork`, or the tasks that use them have a scope of their own inside |
| Typed C pointers must come from `std.ffi` (#12333) | Use those | Ours do |
| A local with a literal that changes later is owned | `clone` of a borrowed text | No such place |
| `Poll.wait` keeps its list of 512 events (#8209). Before, each wait cleared 8 KiB on the stack | Nothing | A request waits twice. `callgrind` counts 16,500 fewer cleared bytes for a request and 46,800 for a tunnel. The other instructions stay the same, 9,400 to 10,200 and about 106,000 |
| `Poll.wait` reads no clock without a scope that can be cancelled (#8209) | Nothing | |
| `Stdio.eprintln` blocks SIGPIPE before each write and frees it after (#10803) | Nothing, but it makes two system calls for a line, so two for a tunnel | Repaired in the second program |
| The architecture comes from the ELF vector instead of `uname` (#9986) | Nothing | 9 calls fewer in a run |
| 2 and 4 parts for the release build of a small program (#12107) | Nothing | Program size and build time are below |

The first program changes no line of Blood code. Both compilers accept it.

### What looked relevant and is not

| Change | Why not |
| --- | --- |
| `tls.Tls`, `tls.awslc` | TLS 1.3 only, as smallest and largest version. Users need 1.2, and the contract has cases for it |
| `crypto.Crypto`, `crypto.awslc` | HMAC with SHA-2, PBKDF2 with SHA-256, Argon2, Ed25519, AES-GCM. Kerberos needs SHA-1 and AES with CTS |
| `Ffi.archives` | Measured below, not taken |
| `recv` instead of `read`, no look at the blocking state (#8203) | Nothing changed for us: 1,202 `recvfrom` for 401 requests with both |
| Socket waits that wake when their scope ends (#8267) | Our tasks end by a closed channel or their own deadline |
| `Box` for linear values, default values in service calls, `std.Unsafe` beside other layers | No place would get shorter or cheaper |
| `std.url` | The contract asks for the rules of Go's `net/url` |
| `Bytes.with_vec`, `NonEmptyVec`, `set_v6_only`, `AccessAdvice` | No use |
| `bytes.Writer` gone, `blood daemon` gone, `Grant` with `source:` | We use none of them. The notes of `blood rewrite` about `Writer` are for our own `OpenSsl.new` |
| `BinaryHeap` lost a field | `lane.blood` has one for each loop |
| The naming rules of the linter | Off by default, now as before |

### TLS: which library

The three choices, with 0.0.28 and the same code around them:

| | OpenSSL of the system | Our bindings to the pinned AWS-LC | `tls.awslc` |
| --- | --- | --- | --- |
| TLS 1.2 | Yes | Yes | No |
| Size of the program | 1,146 kB | 4,237 kB | |
| Memory of 500 silent tunnels, control group, four runs | 2.54 to 2.57 MiB | 2.53 to 2.57 MiB | |
| PSS of the same | 2.2 to 2.8 MiB | 3.2 to 3.4 MiB | |
| Own memory before the first login | 1,296 KiB | 944 KiB | |
| The same after the first login | 1,476 KiB | 1,480 KiB | |
| Contract, one worker | 245 pass | 239 pass, 6 fail | |
| A hole in the library is closed by | An update of the system | A new release of the proxy | A new release of the proxy |

The memory before the login comes back because MIT Kerberos loads `spake.so`, a part of its own package, and that
loads the `libcrypto` of the system. So the process has both libraries and no gain. They do not clash:
the archive puts `anomaly_awslc_` before each name, and `libkrb5` itself has no tie to `libcrypto`.

The six failures are one fault. AWS-LC has a verify result other than "ok" before any certificate has come, so
errors of the handshake look like errors of the certificate. That can be repaired. Not so: AWS-LC looks for the
certificates of the system in `/etc/ssl` only, and it has no `SSL_rstate_string`, no anonymous ciphers for our tests
and no `SSL_CTX_ctrl`. **OpenSSL stays.**

### The second program

One change: `Log.Live` writes its line with `write_err_bytes`, which is what `eprintln` was in 0.0.25. The proxy
ignores SIGPIPE before it serves, so the mask did nothing. 20 tunnels made 74 calls of `rt_sigprocmask`,
and make 28 again, as with 0.0.25.

Nothing else in the three releases helps the proxy.

### Build time and size

From an empty store, three builds of each in turn, on 8 cores of the shared Linux host, with the machine's lock held:

| | 0.0.25 | 0.0.28 |
| --- | --- | --- |
| Release build | 6.1 to 6.8 s | 4.8 to 6.3 s |
| Build for development | 2.9 to 3.2 s | 1.7 to 2.4 s |
| Release program | 1,151,784 bytes | 1,144,960 bytes, also with the second change |
| Program for development | 3,840,688 bytes | 3,109,456 bytes |

### A test that asked for too much

One unit test failed once in about 40 runs, with 0.0.25 as well: "both sockets of a long answer get their limits". It
wanted at most the room of the client in hand. The proxy reads while it holds less than that, so the last
read may come on top. The test now allows that read.

## 31 December: the closing round

The pool is closed, so each idea gets its last answer here. An answer that names a round stands as it was
written there. Six ideas went to a race. Their programs start from the second program of the move.

### Candidates

Counted on the shared Linux host. Two runs of `callgrind` or one of `strace` with the same load each.

| Name | Idea | Target | Counted |
| --- | --- | --- | --- |
| `setup` | Options from the listener, `accept4` tells the address, epoll tells of a failed connect, `close` sends the last end, no wait for another loop's accept, buffers go back at the end, and reads get large ones | S2 CPU | 42.6 system calls for a tunnel instead of 50.2, on two cores 40.1 instead of 52.6. 83,500 instructions instead of 103,900, and no large allocation any more |
| `first` | A first read right after the accept | S2 CPU | 7.2 waits for a tunnel before, 5.3 now |
| `asked` | No look at an idle server connection if the poller has watched it since | S1max | 2 `recvfrom` for a request, 3 before |
| `wide` | Pipes of 1 MiB for bodies too, and the start of a body leaves with its head on a used connection as well | S3 CPU | 2.4 `splice` for an answer of 1 MiB, 4.2 before. 3.3 waits, 4.1 before. 2 `sendto` for an upload, 3 before |
| `hand` | A loop that accepts a client hands it to one with at least two fewer | S4 on two cores | 16 tunnels at once, 25 times: the smaller part was 0 to 8 before, 5 in the middle, and is 7 or 8 now |
| `lto` | Link-time optimisation over the whole program, `--lto full` | S1max, S2 CPU | 8,696 instructions for a request instead of 9,738, 96,500 for a tunnel instead of 102,400 |

### First race

16 blocks on the race laptop, against the second program of the move, `46d3a256`. Ratios are new to old, with
an interval of 95 %. For CPU less is better, for S1max more.

| Name | Target | Ratio | What happens |
| --- | --- | --- | --- |
| `setup` | S2 CPU, one core | 0.921 [0.888, 0.949] | It stays. Two cores 0.887, over a LAN 0.934, S1 CPU 0.986 |
| `asked` | S1max | 1.036 [1.023, 1.048] | It passed the race. With a changing field 1.021, S1 over a LAN 0.969. The review took it out |
| `first` | S2 CPU, one core | 0.973 [0.940, 0.989] | The bundle, as its only idea |
| `lto` | S1max | 0.996 [0.993, 1.005] | It goes. S2 CPU 1.004 [0.932, 1.037] |
| `wide` | S3 CPU | 1.007 [0.970, 1.040] down, 0.984 [0.959, 1.020] up | It goes |
| `hand` | S4 on two cores | 1.000 [0.980, 1.018] | It goes |

- `setup` holds five commits with related ideas. The race cannot tell which of them did it.
- `lto` ran 1,040 instructions fewer for a request and gained no time. `wide` halved the `splice` calls and
  gained none either. Fewer instructions or calls alone say little.
- Where an answer below names `lto`, `wide`, `hand`, `asked` or `first`, the idea was tried and is not in the program.

The same race compared the two steps of the move. The compiler alone gave S1max 1.004 [0.996, 1.011] and S2 CPU
0.993 [0.983, 1.000], on two cores 0.963 [0.917, 0.994]. The p99 of S6 was 1.074 [1.016, 1.156]. Log lines without
the signal mask gave S2 CPU 1.003 [0.973, 1.047], so they are written with `eprintln` again.

### Second race

`6870099e` with `first` against `3f75cfb6` without it, 16 blocks, 459 rows. The rule asked for a gain of 3 % on
one or two cores, with an interval that excludes 1.

| S2 CPU | Gain | Ratio |
| --- | --- | --- |
| One core | 0.3 % | [0.989, 1.001] |
| Two cores | -0.5 % | [0.990, 1.016] |
| Over a LAN | 0.3 % | [0.988, 1.010] |

`first` goes. The 1.9 waits that it saves for a tunnel cost almost nothing on the race laptop. The largest loss
with an interval that excludes 1 was 0.8 % in S1 CPU on two cores, [1.002, 1.013].

### Review

The review found that `asked` breaks STD-I3: bytes that a server sends while no request is open must never
pass for the answer to a later one. `asked` trusted the last report of the poller. A server can send in the
time between that report and the next request. The program would then take those bytes as the answer. A
shorter trust would only make the gap smaller, so the look is back, and S1max loses the 3.6 % again.

Six more findings were about `setup` and the tests:

- Half a head kept the 64 KiB of its read, and a server connection that waits beside the current one kept an
  empty buffer of that size. Now a few bytes move to a buffer of their own size.
- A loop that missed the accept lock asked again at once. If the holder waits for a processor, that burns
  one. After a miss the loop now sleeps on the lock for the next 100 µs.
- A client that connects between `listen` and the options of the listener got no keepalive and no
  `TCP_NODELAY`. Such clients come first in the queue. The loop now asks each client until one has the
  options, and sets them on those before it.
- Two tests did not check enough: the late refusal never used the connection, and the relay model did not
  notice a byte lost before the close.
- One test wanted a listener for both families and got it only where the system allows that by default.

Two more findings were about `first`, which is out: a client that had reset still started a dial, and the time
of a request started before its accept.

After the repairs a tunnel takes 89,800 instructions, and 93,300 in the raced program. Both numbers come from
one load, with 100 tunnels more in the second run. No race has measured the repairs yet.

### Requests

| Idea | From | Answer |
| --- | --- | --- |
| Status line, fields and body in one buffer and one call | One, Go | Had it |
| Plain messages without the general parser | One and two, Go | Had it. `pattern` goes further |
| Fields as offsets, one buffer for heads | One, Rust | Had it |
| A bit for each known name, a bitmap for tokens, Date by hand | One, Blood | Had it, ours |
| A silent connection stays registered | One, Blood | Had it, ours |
| Direct system calls that cannot block | Two, Go | Had it, round three |
| Everything on the main thread with one core | Two, Rust | Had it in effect, round three |
| A profile of the lab's load | Two, Blood | Had it, ours |
| A head in fewer passes, one call less | Two, Blood | Had it, ours |
| Heads without the general formatter, Date once a second | Two, Rust | Had it |
| One lazy timer, no two-way exchange without a body | Three, Rust | Had it in effect, round four |
| One pass for a usual head | Three, Rust | Had it |
| A runtime for each thread | One and three, Rust | Had it. Each loop is one |
| The poller reports changes and not states | Three, Blood | Tried again on paper, not taken. See below |
| Groups of 16 requests | Three, Blood | Tried without a gain: 1.005 |
| Only spare buffers that take a whole read | Three, Blood | `setup`, in another form. In round three all small buffers went away, with S2 CPU 0.985 and S1max 0.980. Now small ones serve the writes and four large ones the reads |
| A look at the next connections | Three, Blood | Tried without a gain |
| Plain requests move to a loop after four | Four, Go | Had it. Every connection lives in a loop |
| A pattern with gaps, for requests and answers | Five, Rust | Had it since round six |
| Equal field lines are not parsed again | Five, Blood | Had it. The pattern took its place |
| All connections of a loop share the patterns | Goose two | Ruled out by a count. See below |
| Wait in the own epoll set for 200 or 100 µs | Five, Go | Not for this language. Our loop has no runtime between it and epoll, so a wait costs one call and not three |
| A plain first answer goes the short way too | Five, Go | Had it. The body of any plain answer takes the same way |
| `io_uring` | Five, Rust | Not taken. Rust's toy gained nothing |
| No look whether an idle server connection lives | Six, Blood, and Goose's trap | `asked`. It breaks STD-I3, see the review |
| Head and content in one call, no receive that finds nothing | Goose one | Had it |
| One pass over a field line, names as numbers | Goose one | Had it |

### Bulk data

| Idea | From | Answer |
| --- | --- | --- |
| Splice for tunnels and bodies | One, all | Had it |
| Pipes of 256 and 512 KiB, the first of each loop | Two, Rust and Blood | Had it |
| Pipes of 1 MiB for tunnels | Two, Go | Had it since round three |
| Pipes of 1 MiB for bodies, as far as half of the user's 64 MiB | Goose two | `wide`. Ours take 48 MiB at most |
| Half as many pipes, all of 1 MiB | Goose two | Not taken. Tunnels without a pipe copy |
| 16 KiB with the first read | Two, Blood | Had it, ours |
| The start of a body leaves with the head, splice at once | Three and four, Rust | Had it for a new connection only. `wide` does it for a used one too |
| Fewer wake-ups between two loops, a pause before the wait | Four, Go and Blood | Tried without a gain |
| Send only when the poller reports room | Four, Blood | Not taken. Bytes wait too long |
| A busy loop hands tunnels to one that sleeps | Four, Blood | Had it, ours |
| A client goes to a loop with at least two fewer | Goose two | `hand`. The older form, always the loop with the fewest, failed in rounds one and two |

### Open tunnels

| Idea | From | Answer |
| --- | --- | --- |
| No buffer for an idle tunnel, a small stock for each loop | One, all | Had it |
| All tunnels in one loop, only the descriptors | Two, Go | Had it |
| State exists only while it is used, a split record | Two to four, Goose two | Had it. A slot has 448 bytes at most |
| Quiet tunnels rest in a table | Three and four, Rust | Had it in effect. Every tunnel is an entry of a table |
| A small task for each tunnel | Three, Rust | Not for this design |
| Memory of a burst goes back, `malloc_trim`, empty the pools | Two to four, Go and Rust | Tried again. S5 has 8.21 MiB in the control group, 8.11 without any spare buffer and 8.10 with `MALLOC_TRIM_THRESHOLD_=0`. Two runs of one program differ by 0.01, and 1.3 % is all there is |
| Give the pages of the program file back | Three and four, Go | Not taken. It frees nothing |
| One processor while it is enough | Three, Go | Not for this language |
| Fewer globals for each thread | Goose one | Had it |

### New tunnels and tokens

| Idea | From | Answer |
| --- | --- | --- |
| A token from the fixed parts of the first | One, Go | Had it since round three |
| AP-REQ by libkrb5, SPNEGO by hand | One, Rust | Had it |
| A plain CONNECT without the general parser | One, Go | Had it. There is one parser, and it is short |
| The token on the serving thread | One, Rust and Blood | Had it |
| Fewer allocations, one watcher, options from the listener | Two, Go and Rust | `setup` |
| `accept4` and no second wake-up | Two, Blood | `setup` |
| A first read after the accept | Two, Blood | `first`. Round two raced it with other steps, before tokens came from the loop |
| Accept on a worker thread | Two, Rust | Had it |
| Tunnels and clients live in the loop from the accept on | Three, Go | Had it |
| Closing log lines in one place | Three, Go | Had it. One call for each line |
| The last ACK leaves with the first data | Three | Had it, against resets |
| One timer that rings before all limits | Four, Rust | Had it in effect |
| A new connection wakes one loop | Five, Blood | Tried without a gain |
| `poll` before `accept` | Five, Rust | Had it in effect, round six |
| One `getrandom` for subkey and sequence number | Five, Rust | Had it |
| Accepted sockets inherit their options, `close` ends the last direction | Goose one and the last exchange | `setup` |
| The ticket is prepared once, with the derived keys | Goose one | Had it. The library keeps the derived keys with its key. The encryption takes 1.3 to 1.6 µs of the 187 µs of a tunnel, so an own one could gain 0.8 % at best and would support fewer types |

### Slow clients, start and build

| Idea | From | Answer |
| --- | --- | --- |
| Room of 64 KiB that follows the client | Five, Blood | Had it, ours |
| The receive buffer of the server is held | Six, Rust | Had it since the last exchange |
| Room of 32 KiB, larger steps, late growth, forget after each body | Six, Rust, and Goose two | Not taken. Each cost Rust more than it gave |
| Ask the socket once after 256 KiB | Six, Go | Not needed. A quick client loses our bound by itself |
| `TCP_NOTSENT_LOWAT` of 128 KiB for everyone | Goose one | Ours is smaller and goes away |
| `TCP_WINDOW_CLAMP`, a smaller receive buffer | Goose one | Not taken, given up by Goose |
| No Multipath TCP | One, Go | Never had it |
| Random bytes from the kernel | Two, Rust | Had it |
| The key of the password from OpenSSL, single steps of SHA-1 | Five and six | Had it, ours |
| The key that proves the login opens the reply | Six, Go | Had it. One derivation for a start |
| PBKDF2 and AES from OpenSSL's public API | Four, Blood | Dropped in round four, `key` took its place |
| Loops before other tasks, fewer libraries | Six, Blood | Tried without a gain |
| Whole-program optimisation at link time | One, Rust | `lto`. Never tried in this form. Round one raced `thin` |
| Optimisation level 3 | One and Goose two | Had it. It is what a release build of 0.0.28 does, to the last byte |
| Conventions as types | Six | Had it |

### Two ideas that stay out

**The poller reports changes.** Round three measured 1.018 [1.003, 1.025] for S1max. That form took a read
that came back short for the end of what the socket holds. Round four showed that it is not: a read also ends
at an urgent mark, with bytes behind it. A loop that hears of each change only once would forget them.
The kernel can tell about such a mark, but the poller of `std` cannot ask for it. To ask again after each
short read costs the call that the idea saves. With states the next wait reports those bytes.

**Patterns for a whole loop.** With 64 connections in turn a request has 33.7 misses in the first cache, and
1 connection has almost none. At most 17 of them belong to comparing and copying heads. All are found in the
second cache, so they take 70 ns at most of the 6 µs of a request, without counting that the processor
fetches such rows ahead. A new connection would save one or two parsed heads. No scenario counts that.

### The counts of the four programs

The page counts `d9b00dae` with 0.0.25. These are the lines where another program needs at least 10 % less.
The two steps of the move had already taken the cleared bytes and two calls of a tunnel. Our numbers behind
an answer come from own loads, so they compare with each other and not with the page.

| Line | Blood, least | Why | What we did |
| --- | --- | --- | --- |
| S1max instructions, S1 too | 7,801, 5,083 | The loop, the lending of buffers, clocks and the glue around calls. Our heads take the fewest of all four | `lto` takes 1,040 of them away. `asked` saves one call more |
| Loop, S1max | 3,326, 957 | Each event runs through the general steps of a session, 732 instructions in one function | `lto` |
| Loop, S1 | 5,018, 2,333 | Before and after a wait the runtime gives its worker away and takes it back. The code is in `std` | Written down for the report |
| Around the calls, S1max and S1 | 983, 247 | One call more, and each goes through a check of `std` for blocking | `asked`, `lto` |
| Clocks, S1max and S1 | 462, 118 | Each request sets its limits anew, in a heap | Nothing. It is 1 % of the CPU of a request at best |
| Memory, S1max and S1 | 728, 17 | Four buffers are lent for a turn and given back, so an idle connection holds none | `lto`. Buffers that stay would cost memory in S5 and S6 |
| Bodies | 274, 0 | One copy into the outgoing buffer, so head and body leave together | Nothing. Goose has 156 |
| Bytes cleared | 300 to 94,000, 0 | `Poll.wait` cleared 8 KiB for each wait | Gone with 0.0.28 |
| Bytes copied, S2 | 31,000, 0 | A spare buffer that is too small for a read moves when it grows | `setup`: a read never grows a buffer |
| S2 instructions | 95,500, 51,600 | Memory, loop and heads, see below | `setup`, `first`, `lto` |
| Crypto, S2 | 22,300, 13,600 | The plain SHA-1 of `libk5crypto`. Go has its own | Nothing. It is 1.6 µs of 187 at most, and own code would support fewer types |
| Loop, S2 | 23,900, 9,800 | More waits, and the general steps | `first` saves 1.9 waits for a tunnel |
| Memory, S2 | 19,400, 2,900 | A request that ended inside its turn freed its buffers. Small ones filled the stock, so each tunnel grew one of them and threw it away | `setup` |
| Token, S2 | 6,100, 2,200 | The ASN.1 is written octet by octet, backwards | Nothing. It is 0.3 % of a tunnel. Written down for the report |
| Heads, S2 | 6,800, 3,000 | A CONNECT takes the parser for all requests, with every check | Nothing. A second parser is a second place for a fault |
| Log, S2 | 3,000, 2,600 | Not looked into | Nothing. 400 instructions are 0.1 % of a tunnel |
| Clocks, S2 | 2,800, 1,100 | A new limit for each step of the set-up | Nothing. Each step has its own rule |
| Calls around, S2 | 7,700, 2,700 | More calls | `setup`, `first` |
| `recvfrom`, S1max and S1 | 3, 2 | A look at the idle server connection before it is used again | `asked` |
| `setsockopt`, S2 | 9, 4 | Every client got four options of its own | `setup`: 5 |
| `epoll_ctl`, S2 | 4, 2 | Each side changes its interest once: the server after its connect, the client after its end | Nothing. Two calls are 0.3 % of a tunnel, and with states an unwanted interest would wake the loop again and again |
| `shutdown`, `getsockopt`, `fcntl`, `getpeername`, S2 | 5, 1 | Asked for what the kernel had told already | `setup`: 1 |
| `getrandom`, S2 | 2, 1 | The library asks for its own bytes, beside the subkey | Nothing. The bytes belong to the encryption of the library |
| `epoll_wait`, S2 | 8.26, 7.19 | One wait before the first read | `first` |
| `accept4` and `futex` on two cores, S2 | 1.92 and 2.70, 1.00 and 0 | Every loop wakes for a client. All wanted the lock around the accept, and each but one slept for it | `setup`: a loop that finds the lock taken goes on. 1.3 and 0 |
| `madvise` on two cores, S2 | 0.70, 0 | The allocator of a second loop gave each freed buffer back to the system | `setup`: 0 |
| `splice`, S3 | 4,118, 2,094 | Bodies got pipes of 512 KiB | `wide` |
| `sendto`, S3 up | 3,073, 2,048 | On a used connection the head went out alone, and the start of the body behind it | `wide`: 2 for an upload |
| `epoll_wait`, S3 | 342, 154 | A body needs two rounds with 512 KiB | `wide` |
| `epoll_wait` and `epoll_ctl` on two cores, S4 | 303 and 235, 16 and 0 | One loop has more tunnels than the other. The emptier one runs dry and waits, and takes over tunnels | `hand`: 381 and 370 waits for a GiB instead of 553 and 466, 19 and 15 `epoll_ctl` instead of 59 and 31 |
| Program memory of an idle tunnel | 881 and 811, 582 | A slot has 448 bytes, and the spare buffers of the loop are 100 for each tunnel. The rest is names, limits and pages in part use | Nothing. Without spare buffers S5 has 1.2 % less. The kernel holds 5,700 bytes for the same tunnel |
| Instructions without load | 1,751 a second, 134 | One look at the limits each second | Nothing. It is 0.0001 % of a core |

### For the report

Ideas that are not in the pool, so they are not built:

- Write a token front to back. All its lengths are known after the first one, since only the time, the
  numbers and the encrypted part change.
- Read the clock once for a turn and take due times from a ring of ticks instead of a heap.
- A wait of `std` that does not give its worker away when no other task can run. That is a change of Blood.

## Ceiling experiment, 1 January 2027, compact runs

The worker keeps the last checked patterns with their own connection. A small record in a
second table holds the descriptors, serials, direction, time and counts. Each whole request
and answer uses the ordinary pattern matcher. The worker checks every gap, supplies a new
Date where needed and copies the body that came with this answer. On a partial transfer,
a change of shape, another event, a timeout or shutdown, the ordinary session takes over
with the time, byte counts and outstanding request in the record. The original slot and its
place remain live throughout. No connection borrows another one's head or token.

STD-I3 protects the next exchange from a stale server connection. On a plain socket the loop
asks poll with zero timeout just before sending. It asks for readable, priority and read-end
events. Errors and hang-ups count too. Any event or uncertainty hands the request to the
ordinary path with its fresh check. This path uses no TLS socket and does not change the
receive low-water mark. The test `the compact loop checks the server again before each request`
failed when the loop ignored the readiness result, and passed with the check restored.

This is a scouting build. Compare 64 and 512 clients, changing fields and S7. The test for
a quiet client brings the session up to date before inspecting its count. The new split-answer
test checks both deadlines and a return from a run with changing paths and bodies.

## Ceiling experiment, 1 January 2027, a separate path for plain tunnels

When the request starts a plain upstream CONNECT in the worker, ask whether the handshake
has already finished. Only an unambiguous writable event within the setup limit can enter
the normal connected path here. An unfinished dial or any doubt takes the usual route.
The server must still agree before the client sees success.

Once a plain tunnel is open, a worker can lend the same buffer to either direction across
all its tunnels. It reads into that buffer and sends straight away. It keeps the byte and
load counts in the original slot, moves the idle clock on progress and leaves the watches
in place. A partial write leaves just the unsent tail with the destination. A full read
moves the next turn to the pipe engine. The ordinary loop still handles ends, errors,
back-pressure, TLS and final accounting.

This is a scouting build. Compare new tunnels per second, the tail at several rates and
bulk transfer on one and two cores. The listener still uses the normal acknowledgement policy.

## Ceiling experiment, 1 January 2027, compact runs and plain tunnels

The same worker now serves both paths. Each checked head stays in the work of its
own connection. The slot number selects both that work and its pair of sockets.
Each read uses only the bytes just received. Clear the output before fitting the
head, take the body from this read and put any unsent tail on the destination.
The tunnel buffer is separate.

The test with two compact clients changes the path and body on each exchange.
One client returns to the ordinary session for a new field while the other keeps
its compact run. The test failed separately with a wrong choice of pattern and
with a substituted body. It passed again when each change was undone.

## Ceiling experiment, 1 January 2027, one compilation unit

Give the linker the whole Blood program with `--lto full`. Use the same flag
both times when collecting the profile and building the proxy. The loads
and the checks are those of the combined design. The ordinary profile loses
counts when the compiler changes the boundaries of functions.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o proxy
```

## Ceiling experiment, 1 January 2027, both patterns together

A run keeps the fixed spans of its own two heads together. Each piece
holds the offset and lengths of the input, its common prefix with the
output and the rest of the output. Compare the entire fixed input
before using its prefix. Take the rest from the saved bytes. Apply
the ordinary path or field check to the gap that follows. Write the
current Date at its offset from the end. Send nothing on a mismatch.
The ordinary session then gets the same input as before.

No connection reads another's data. The ordinary patterns stay in the
session. The extra space requested per run is at most 40 KiB of bytes,
ten pieces and their bookkeeping. Large rewritten heads can stay in
the ordinary session.

The comparison with the ordinary parser has 5,000 trials. When both
patterns exist it also checks the length and output against the new
representation. Another test cuts the input at each byte. Using the
wrong rule for a gap failed that test. The test with two clients still
checks the bytes on both sides.

Build as for whole. The profile uses the same six loads with full LTO.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o proxy
```

## 1 January 2027, combine the changes from the third race

Blend starts with whole. Models and ledger are separate commits
so either part can change without changing the others. Keep the
check of the idle socket just before the write.

| Part | Job | Cost to check |
| --- | --- | --- |
| Models | Keep both learned patterns together per connection | Extra space and work to enter a run |
| Ledger | Format one complete line per tunnel. Write lines together at the end of the turn | Shorter turns can make the groups smaller |
| Room | Limit the first part of a long response until the client acknowledges it | A slow reader can hold a pipe |
| Awake | Wait actively for up to 60 µs while the worker is catching events | CPU at light load and a wider spread when only some requests benefit |
| Greedy | Accept up to 64 clients per turn and offer every second eligible client to the next worker | Waiting for the last accept and a second worker to wake |

Finish the log before the next wait, including a wait for a
handover when abandoning a worker. Even at shutdown an accepted
client keeps its original start time and place. The tests cover
handover during shutdown, a failed poller and both limits on
admission. They also check the output of the log, per-connection
patterns and pacing with outstanding bytes in a pipe.

The worker still learns from replies to repeated HTTP requests.
Busy polling does not count towards the load used to move tunnels.
The first response bytes after a CONNECT now give a sample too.
Take the session's last progress time before the read advances it.
Only count a response once, even if its head arrives in pieces.
After sixteen replies in a row take more than 300 µs each, stop
active polling for 10 ms. Further slow replies renew the pause.
A fast reply clears the count. During the pause the worker still
handles requests and deadlines in the ordinary way.

The test with a split CONNECT reply failed on the combination
without the extra sample. The first piece now stops active waits
after a run of slow replies. Its tail cannot undo that decision.
With one worker and 1 ms round trips the time spent polling in
two seconds at 600 tunnels/s fell from 56 to 0.37 ms. At 3,000/s
it fell from 238 to 0.36 ms. The two measurements use counters
in private builds. Without delay the windows still opened at
both rates. See the comparison branch for the release figures.

Build as for whole with a fresh profile of all six loads.

```sh
BLOOD_TOOLCHAIN=0.0.28 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o "$out/blend"
```

### A dense array of active requests

`dense` starts with models. In each worker, a slot number indexes
one 704-byte row. Grow the array only when a repeated exchange can
use it. Keep the two serials, descriptors, counters and timer in
the first line. The rest holds the direction, body length, layout
of the two patterns and up to 544 bytes. A larger pair stays in
the session. The matching rules and the check on reuse stay the same.

While the row is active it owns the queued time. Copy it back on
leaving. An earlier timeout can still replace the wake. Check the
active row before the session when taking a timer from the heap.
The new tests cover both sides of the size limit and a wake that
comes due while waiting for a request, moves earlier on the request
and goes back to the session before the answer.

### Write complete tunnel lines from the worker buffer

`quill` starts with `ledger`. Write the newline into the worker's buffer.
Pass whole records to the standard error stream as bytes. Reuse the
buffer after an ordinary batch. Throw it away after an oversized line.
Startup must succeed in ignoring SIGPIPE before any worker runs.
Other messages still use the standard guarded line writer.

A pipe with no reader must not stop forwarding. Each tunnel must still
have one record with the final counts. Keep each write within the Linux
pipe limit unless a single record exceeds it. As with ledger, a crash
can lose up to one unfinished batch per worker. Debug records go out at
once. On a poller failure flush before waiting for a worker to hand
over its remaining tunnels. The poller failure test found a record
still in memory before that change. It now checks the output too.

The earlier race found no clear gain from the mask alone. Compare with
ledger to measure the combined cost of the mask, allocation and copy.

### One more turn after EOF

`hush` starts with quill. A plain socket at EOF often gets another
read event in the batch that also ends its peer. If there is no
writing to do, mark the first repeat and leave the level watch
alone. A second repeat changes the watch to report changes only.
This costs one extra wake if the other direction stays open. It
can save a change of watch when both ends finish together.

Only a read of zero ends the direction. An error or a writable
event still goes through the full loop. No repeat extends the idle
time. The existing serial check comes first and the marker belongs
to the wire. A worker that takes over sets a fresh watch.

The new test failed on quill at the first repeat. It checks both
ends finishing and a late reply after one end finishes. In the
latter case the poller must fall quiet before the reply.

## 1 January 2027, combine dense storage and hush

The fourth laptop race could not separate dense, shapes and
pages. The last two both add work to dense. Use dense alone.
Use the worker buffer for the log. Defer a change to the watch
on a finished tunnel end for one turn as in hush. Keep the
other parts of blend, including the individual socket check.

The spare pipes on blend can rise in successive quiet periods.
Each worker lends at most 64 pipes and saves at most eight
empty ones. On the first turn that ends with no clients,
return all the spares to the system. This releases their
descriptors even if the worker has no more work. It may have
to open a pipe again for the next large transfer. In the bulk
transfer test one spare remained after the last client left
before the change. Now there are none. While the other half
of the tunnel is still open the spare is still available.

A server closing without any answer gives one 502 with
`connection_terminated`. Closing Blood instead gave the token
for a malformed response on an orderly end to an ordinary
request. The new test failed on that token. Keep the existing
classification for a partial HTTP answer and for CONNECT.
Do not send a request again when the answer is lost.

## 1 January 2027: Blood 0.0.30

Read: the release notes, `UPGRADE.md` and `api-diff.txt` of 0.0.29 and 0.0.30, the migration rules, and the skill and
guide of 0.0.30 against those of 0.0.28. `blood rewrite` changed the line `toolchain:` and nothing else. Five of its
notes fired, and the table names them.

### What touches this port

| Change | What it asks | What was done |
| --- | --- | --- |
| The lowest pin is 0.0.30 | A new `toolchain:` and a new lock | Both. An older tree needs `BLOOD_TOOLCHAIN=0.0.28` from now on |
| `std.os.from_raw` needs `std.os.Libc` (note) | The service in `needs` | Named in every function on the way, 190 lines in 13 files. No code runs differently |
| `std.sys.Poller` is move-only (note) | `move` | One test helper took two pollers out of a tuple pattern, and that copied them |
| `Uring.pop_cqe` closes an accepted socket that nobody claimed (note) | `take_accepted_fd` | Only the `ring` prototype accepts that way. The compiler says nothing. It answered 0 of 20 connections, and 20 after the repair |
| `std.ffi.CStr` is bound to its scope (note) | Uses inside the `provide` of the arena | Ours are |
| `Tty.prompt_no_echo` gives other layers a virtual descriptor (note) | The layers of the system | The program has them |
| To rebind a lent local while a borrow of it lives is refused | A new name | No such place, so no such fault before |
| Other formats of store and cache | A new store, a new profile | Both |

Nothing else in the two releases helps the proxy. `Ffi.links` would say the same as our `common:`, which is still
accepted. `std.Log.Sim` is for `std.Log`, and our log is our own.

### Two compilers, one source

Both programs have the code of this move, and each has a fresh profile from its own compiler. Counted with
`callgrind`, for the program alone: 64 connections, 2,000 requests a second in S1 and 150 tunnels a second in S2. The
middle of three runs. The misses are simulated, for 32 KiB with 8 ways.

| | Closing proxy, 0.0.28 | 0.0.30 | `whole`, 0.0.28 | 0.0.30 |
| --- | ---: | ---: | ---: | ---: |
| Instructions, S1max | 6,771 | 6,276 | 1,249 | 1,119 |
| Instructions, S1 | 9,049 | 8,576 | 2,893 | 2,539 |
| Instructions, S2 | 90,535 | 88,181 | 71,522 | 69,126 |
| Instruction misses, S1max | 2 | 3 | 0 | 0 |
| Instruction misses, S1 | 42 | 57 | 0 | 0 |
| Instruction misses, S2 | 2,077 | 2,209 | 1,968 | 1,947 |
| Release program, bytes | 1,140,344 | 1,110,368 | 1,186,440 | 1,186,656 |
| Release build, empty store | 7.8 to 8.7 s | 7.8 to 8.5 s | 16.5 to 17.9 s | 18.0 to 19.1 s |
| Program for development, bytes | 3,105,960 | 2,878,960 | | |
| Build for development, empty store | 4.9 to 6.6 s | 5.2 to 5.4 s | | |

- 0.0.30 runs 3 to 12 % fewer instructions.
- The closing proxy misses more often in S1 and S2. Each column has one profile only. The raced 0.0.28 program of the
  closing round, with an older profile, had 33 misses in S1 and 2,151 in S2. So 57 and 2,209 are above both, in S2 by 3 %. `whole` does not miss more.
- Another build ran beside the first round of build times. The later rounds agree with it.
- One function of 0.0.30 has no valid profile, `Poller.waker`. It runs at the start only.

These are counts. The race decides.

### The lab

0.0.30 is the default. The entries for `blood@0.0.28` and `blood@0.0.25` stay, and `lab check` passes with the first. The lock of a tree belongs to one version,
because it names the release of `verify`. So the other compiler builds a tree only with its own lock.

## Blend2 on Blood 0.0.30

Merge the move above into blend2 on its own branch. Keep
the split ownership of the two test pollers. Carry the
service for raw descriptors through the new admission and
stream paths, the repeated exchanges and the clock tests.
Keep the change that claims accepted sockets in the ring
relay. The proxy uses the ordinary poller.

The six loads each supplied one run for the new profile.
The compiler reported no stale functions. A second release
build with the profile in the tree matched byte for byte.
The 0.0.28 branches keep their original compiler and lock.

## 1 January 2027, check idle servers together

On this branch the worker looks ahead at up to sixteen events
from a single wait. It collects the idle servers of repeated
plain requests. No session changes owner. No result transfers
to another connection. Poll the servers together with zero
timeout if there are at least two. Mark each quiet pair for
one use. Deal with the events in their original order.

A quiet result only saves the individual poll after a complete
request fits its pattern. The send spends the mark. On any
other path the worker leaves the run and its mark behind.
A pair still awaiting a reply at the start of the group has
no mark. An unsuccessful group check falls back to individual
polls. The ordinary session, including TLS, is unchanged.

This checks the sockets after the wait, even for a full batch.
A close can still arrive between the check and the write.
The test covers a close on each side of the check and a
seventeenth client outside the group. Marking all the sockets
quiet made the first assertion about the closed socket fail.
When the server closes later the client gets one 502 and
can make a new request. The proxy does not replay the old one.

## 1 January 2027, learn the gaps separately

A worker that catches every reply can spend another full
window after each reply looking for an idle client. The
first success used to pay for the second wait.

Give each repeated exchange a prediction for the next
answer. Start optimistic. After three successive gaps over
60 µs on that connection, stop predicting a quick answer.
One short gap restores the prediction. Use the timestamps
already taken for the request and its answer.

Count a prediction only after the complete request goes
out. Withdraw it on the reply or when the ordinary session
takes over. A partial write can change which end the pair
expects before it leaves. Keep the prediction separate
from that state. Close and handover go through the same
return to the ordinary session.

Learn one score while any such answer is due and one when
none is due. This still lets a different connection make
the wait worthwhile. Keep the sample every seventh gap,
the deadline, pause after interruption and 60 µs bound.
A prediction changes only how the worker waits.

With one score the test for alternating quick answers and
long gaps kept waiting after the answers. Without the
count the test for a late server failed on the first
prediction. A third test covers two answers due together,
a close and a worker leaving.

## 1 January 2027, first read on both workers

Keep the admission limit and handover from blend2. Use the
first read from spring after a worker takes the client.
The receiver checks its deadline first. A moved tunnel,
a queued client and a worker already stopping still take
the ordinary path. No new state travels with a client.

The test sends a prefix to two clients before the accept.
Each worker must read its own prefix and keep the watch for
the rest. Without the first read the local worker had zero
of the three bytes. Both workers now take three bytes and
read the remaining five at the next event.

Stop a group of idle checks at a listener or worker wake.
Either event can bring a batch of first reads. Clients after
that work use their own check or join the next group. With
the old rule the test found a quiet mark beyond the listener.
It now checks both kinds of event.

## 1 January 2027, post the group before local work

On a shared listener the first read could start many local
requests before the other worker got its group. Leave the
local sockets on their read watches until the next turn.
The receiver can read straight away. A worker alone still
reads at the accept. This needs no list of clients to resume.

With the previous rule the test found three bytes on the
accepting worker before the next turn. It now finds none.
Both workers have all eight bytes after the second write.
A separate test keeps the early read on a sole worker.

Give 17 waiting clients one more turn without a worker
wake. Check the marks on both sides of a listener or wake
inside the group. In a separate trace of the test the turn
used one poll of 16 sockets. Removing the call in dispatch
removed this poll. The individual checks still let the
functional test pass.

## 1 January 2027, sleep with no clients

The last close on a worker can leave the wait score high
when only the listener and mail remain. Block straight away
if the worker has no clients. Keep the next timer, the
listener and the wake handle. Keep both scores for the
next client. Misses after the last close no longer lower
the score. A worker with clients can therefore spend longer
looking for work after a quiet spell.

The test gives the worker a previous event but no clients.
On the candidate the poll count rose by seven. It now rises
by one. The same test checks the bound with a live client,
an empty event list and shutdown.

## 2 January 2027, upstream probes in Cache

Keep the first probe after the chosen period of silence on
both sides. Leave the client, direct connections, HTTP and
TLS alone. For a plain upstream CONNECT with a setup limit
and a probe period of at least ten seconds, use the first
setup wake if it comes within two seconds. Bring it forward
if it has yet to go on the heap. If a later wake is already
on the heap, set the options at once.

The worker still sleeps until the earliest entry. Opening
the tunnel cancels the setup limit but leaves its wake in
place. At the wake check the socket before setting options.
This also covers a server still deciding on CONNECT. Check
before handing a tunnel to another worker as the wake stays
behind. A cut has at most five seconds left to drain.

The test with no idle limit failed with the call at the wake
removed. It saw keep-alive off. It also checks the period,
interval and next deadline. In a separate live run set the
setup limit to 1.8 s. At 350 ms only the client side had
the timer. At 2.4 s both had about 27 s left. The two peers
each counted one more incoming segment between 29.3 and
31.8 s of silence. The same check with the ordinary setup
limit found both timers on at 350 ms.

Choose the wake when first putting setup on the heap,
including while waiting for a token or a dial. Waiting
until the dial had finished missed most short tunnels
with a network delay. The new token case found a wait of
60 s with the old rule and 2 s with this one. The handover
test found probes off when we removed the check before
the move. It now finds the period set to 30 s.

Repeat the silent tunnel check with this change. With
both setup limits the upstream timer was off at 350 ms.
The worker made one check and three settings on that
socket. At 2.4 s both timers had about 27 s left. Both
peers saw the first probe as before.

## 2 January 2027, socket reads and spare buffers in Cache

Use recv with zero flags on the plain relay and repeated
HTTP requests. Keep read for pipes. Ask LLVM for the next
row and the beginning of its stored head, after checking
the batch and table bounds. Blood 0.0.30 builds this in
development mode, ordinary tests, profile generation and
full LTO with the profile. The last build emits two
prefetch instructions. The reply may start on a later
line. A group check may already have read the row.

Lend a spare to the first write once the dial succeeds.
The test sees the request in the borrowed buffer and gets
it back empty after the write. Write the token and the
tunnel timestamp between the fixed parts of their lines.
The receive path, probes, prefetch and write changes each
have a separate count against the candidate in CEILING.md
on the comparison branch.

## 2 January 2027, the combined worker for judging

Use Blood 0.0.30. The entries for Rest and Cache above
describe their separate trials. Here a worker with no
clients sleeps. Keep one wait score per worker. Drop
the prediction for each short exchange and the prefetch
of the next row. Keep recv, the later upstream probes
and the spare write buffer.

### Giving the other worker a share

Use the notice already kept for moving a busy tunnel.
Look once at the start of a batch. If a delivery is
outstanding or the next worker was busy in the last
30 ms, take at most eight clients and try their first
reads here. A worker records activity after spending at
least a quarter of the sample on work, excluding active
polls. Reserving it for a tunnel also marks it busy.

Otherwise take up to 64 and offer every other new client
to that worker before trying local reads. A lightly
loaded peer can still get a delivery. A single worker
keeps the previous limit of 64 and reads straight away.
Each client still needs a place before the accept. A
delivery keeps its places until the receiver takes over.

The busy test checks the first eight reads and the return
to sharing when the notice expires. A second test leaves
one client in the post. With the check on outstanding
deliveries removed it found 16 more local clients instead
of eight. Both tests pass with the check in place.

### A large answer on a connection that stays open

A client that reads slowly must leave space for other
clients. Start at 64 KiB. While holding the upstream
receive buffer, raise it to 288 KiB if smaller. A lock
that the kernel refuses leaves the buffer alone. Release
the lock as before. This leaves TCP room to grow again.
The socket test found 32 KiB before the change. It also
checks release and a buffer already larger than the floor.

The last part of a fast answer can still be on its way
when the worker finishes the answer. Save the unfinished
step size with the existing byte mark and time. Clear the
active limit as before. At the start of the next large
answer use the ordinary check on the client's send queue.
Allow the step to finish only if the byte mark has been
reached within 100 ms. A short answer in between, an
exemption from pacing or a late sample loses that chance.
No extra queue check is needed. The upper bound stays
at 512 KiB. Do not advance on an ended answer for which
the worker did not sample the queue.

The test for late acknowledgements used to get 64 KiB
for a client that had already taken enough for 128 KiB.
It now gets 128 KiB. It still gets 64 KiB when the bytes
are queued or the sample is old.
