# Checking the referee

The table has 613 expected failures and 6,705 expected passes. See the
[v2.3.13 cases and faults](V2313.md), the
[v2.3.12 cases, fault and variants](V2312.md), the
[v2.3.11 case and fault](V2311.md), the
[v2.3.10 case and faults](V2310.md), the
[v2.3.9 case and fault](V239.md), the
[v2.3.8 case and fault](V238.md), the
[v2.3.7 cases and faults](V237.md), the
[v2.3.6 cases and faults](V236.md), the
[v2.3.5 cases and controls](V235.md), the
[v2.3.4 coverage table](COVERAGE.md), the
[v2.3.3 agreements and timers](AGREEMENTS.md) and the
[v2.3.2 library cases](LIBRARIES.md) for controls and limits.

Cases that need the machine for themselves run last, one after the other.
They judge only the plain reference and the faults, not the variants. That
takes 456 expected passes out of the 5,446 before, and four cases
of the same change add 52.

## The CPU share of the busy proxy

`rule-promise-tunnel-17-busy` measures how fast the machine moves data and
gives the proxy a share of a CPU to match. With 600 busy tunnels the proxy must
end within 3 s after D. The share was at least 5 %. On a VPS with 8 cores that
was too little for the plain reference proxy, which has 3,600 goroutines then.
It failed 9 of 13 runs there.

The share is now at least 10 %. On the VPS the plain reference passed 10 of 10
runs, and the fault `busy-clocks` failed 10 of 10.

| Machine | Share by its speed | Share used |
| --- | ---: | ---: |
| VPS, EPYC 9375F | 3 to 4 % | 10 % |
| Bravo, i5-3570K | 17 to 18 % | the same |
| Laptop, i5-13420H under WSL | 86 to 106 % | the same |

So the 10 % apply only where a loopback connection moves 48 KiB in less than
about 12 microseconds. **On such a machine the case now tests with less
pressure than before.** `rule-promise-tunnel-16-busy` keeps its 5 %.

## Authenticated connections and authenticator times

The [version one audit](AUDIT.md) added five verdicts for `repeat-time`.
It also added `keepalive-2-open-breaker` and the fault `reuse-refused`.
The table then had 324 expected failures and 2,184 expected passes.

The first GET authenticates. Both tickets expire. In another session
one failed login opens the breaker. After the password is corrected a
fresh session gets 503 with the remaining wait. The original session
must still get 200 on its second GET. The upstream must see it on the
same connection, without Proxy-Authorization. The KDC relay counts
every message, including copies, from the fresh probe until 100 ms
after the second answer.

The old reference asked for another credential and returned 503.
The corrected reference and all 20 variants passed. The planted
fault returned 503 and failed. Two extra controls outside the table
answered the GET correctly. One added a Proxy-Authorization field,
the other sent three KDC messages. Both failed for those reasons.

The full run with 24 jobs alongside the model checks gave 2,184 right
passes, 311 right failures and 13 unmeasured pairs after stalls. Rerunning
just those pairs, at most four at once, gave the 13 expected failures.
There were no wrong verdicts in either run.

## A second CONNECT and the ends of a TLS tunnel

The referee used to expand its table against the coded cases alone.
It could not select either JSON case for STD-B3.2. It did select the
new TLS 1.2 case for FEAT-RULE-9, but neither older case for the same
end of sending. The new case passed while the older two required the
opposite.

`conform` and `referee` now load the same 422 wire cases. The table can
select all 185 JSON cases and all 237 coded cases. Its regular run
judges **two JSON cases** and **102 coded cases** against the reference,
its variants and named faults. The command's `-case` filters that table.
The one-off check below took the total tried on the plain reference to
37 JSON cases, including the GET. The remaining 148 have no such result
from this check.

The run before the audit gave 2,163 expected passes and 318 expected failures
on 154 proxies in 7 min 6 s with 24 jobs. No case went unmeasured.
After extending the target comparison to the older JSON cases,
all 127 verdicts for the four corrected cases and FEAT-RULE-9
were right again.

### Before and after

The same reference binaries ran against both sets of cases. The
reference now supplies the 247-byte 502 body and answers the local
OPTIONS after GET. Without those two changes an unrelated failure
would have hidden the difference between one and two CONNECTs.

| Proxy | Previous STD-B3.2 CONNECT | Corrected case |
| --- | --- | --- |
| Plain reference | Failed on unexpected connection 2 | Passed |
| `decline` | Passed | Failed with one connection instead of two |
| `third-connect` | Failed on connection 2 before reaching the fault | Failed on unexpected connection 3 |
| `same-token` | Failed on connection 2 | Failed on the repeated authenticator |

The upstream answers each CONNECT with a 407 and `Connection: close`.
TUNNEL-7 therefore requires a new connection for the second CONNECT.
Both must name the same host and port. BREAKER-11 distinguishes the
authenticators even when the bytes of the tokens differ. BREAKER-16
allows only one transmission of the GET. The client gets the fixed
502 after one challenge to GET or two to CONNECT.

Both earlier TLS cases received eight chunks from the correct proxy.
Then the proxy cut the idle tunnel while the server waited for the
client's end. Both passed `tls12-pass-end`. The other two mutants
failed at the same point as the correct proxy, before their faults
could act. Both corrected cases pass the reference and reject all three
faults for their own reasons.

| Fault | What the upstream observed |
| --- | --- |
| `tls12-pass-end` | An end before the server sent its own alert |
| `tls12-no-reply` | A TCP end without a reply alert |
| `tls13-hold-end` | A reset while waiting for the client's end before sending the reply |

The TLS reader distinguishes an ordinary TLS end from a bare TCP FIN
in both versions. The client must receive every chunk, the reply and
an ordinary end. The server must also finish its check before the case
passes.

### One-off check of the JSON cases with CONNECT

Of 35 cases that send CONNECT, 11 passed. These were the corrected
STD-B3.2 case, `d1-connect-portless-400`, both `d2-*`, both `d3-*`,
`d4-2-connect-ports-wildcard`, `d4-connect-allowed-port`,
`d4-connect-portless-400`, `m2-http2-connect-rejected` and
`noproxy-4-portless-400`. The search also found
`g1-2-options-local-exact`, which lists CONNECT in Allow and passed.

The `host-upper` variant exposed a second problem. Both `d2-*`,
`d3-connect-no-transfer-encoding`, `d4-2-connect-ports-wildcard`
and `d4-connect-allowed-port` rejected an upper-case host and a leading
zero in the port. TUNNEL-4 permits both. With CONNECT targets compared
by host and port value, the 36 verdicts matched the plain reference.
The wrong target mutant still failed.

The other 24 hit limits of the reference. These observations give no
verdict on the ports. Here is the first unmet demand in each group.

| Cases | Why the reference cannot judge them |
| --- | --- |
| `a1-2-via-connect`, `d1-connect-port-tunnel`, `d7-upstream-connect-rejected`, `f2-5-connect-http10-suppress-interim`, `tunnel-4-fresh-connect-connection` | It omits Via. HTTP-9 and STD-A1.2 require it. |
| `c8-connect-double-host`, `c8-connect-invalid-host`, `c8-connect-invalid-host-port`, `c8-connect-missing-host` | It dials instead of rejecting the Host field under STD-C8. |
| `d4-connect-disallowed-port`, `d5-connect-reject-closes`, `errors-13-forbidden-port-body`, `k4-pipelined-forbidden-connect`, `noproxy-4-forbidden-port` | It gives the TUNNEL-3 refusal with a generic body. FEAT-ERRORS-13 fixes the text. |
| `errors-16-bad-authority`, `errors-16-connect-after-direct`, `errors-16-forbidden-port`, `errors-16-route-switch-upstream`, `k4-direct-pipelined-connect`, `noproxy-4-direct-connect` | It lacks the address-specific bypass or the successful direct GET needed for these route checks under HTTP-8 and FEAT-NOPROXY-4. |
| `f2-5-connect-interim-reject`, `f2-5-connect-interim-success` | It consumes 103. TUNNEL-5 leaves forwarding to STD-F2.5, which requires it here. |
| `limits-4-never-answers-connect`, `noproxy-7-refused-connect` | It reports the TUNNEL-6 cause with a generic body. The contract fixes the timeout text and HTTP-7 requires the direct failure to name the target. |

## Reuse after a refusal

All 2,378 verdicts on 150 proxies were right in 6 min 29 s with 24 jobs.
The 99 cases passed all 21 correct configurations. The 299 expected
failures all failed. No case lacked a measurement.

The old reference always closed after a credential refusal. The new
two-request case rejected it. The reference now keeps the client after
eligible errors on the plain requests it handles. The `close-error`
fault restores the old behaviour. Twenty-two cases reject it. The
[Go controls](../mutants/round2/README.md) cover the remaining exchanges,
including a failure during an upload and after a 103.

The direct DNS case now omits the default HTTP port on GET.
The reference misclassified that failure as an unreachable address.
After supplying port 80 at dial time it passed the 69 verdicts on 25
proxies for the three direct GET cases.

## Request and startup decisions

All 2,335 verdicts on 149 proxies were right in 7 min 32 s with 24 jobs.
There were 2,058 passes, 277 failures and no unmeasured cases. The
table covers 98 cases with 20 variants beside the plain proxy.
Three new cases exercise a direct GET with the DNS and route faults
used for CONNECT. The reference supports failed direct GET dials only.
The four other groups and CLI controls are recorded in
[the round-two trials](../mutants/round2/README.md).

The first run had one wrong verdict. The old `minus-drain` fault
passed the shutdown case because negative durations now prevent
startup. The revised fault starts when it should exit 1. The negative
duration case caught it and passed all 21 correct configurations.

## Major version

At `8dc90ef` the full run with 24 jobs took 7 min 34 s on a shared
four-core Linux host alongside the recorder. All 2,248 verdicts on 149
proxies were right. There were 1,974 passes, 274 failures and no
unmeasured cases.

The same rule sources passed 268 breaker checks, 326 tunnel checks,
22 checks of Places and nine of Budget. The quotation check found
no mismatch in 93 quotations across 36 rules. The trace results
are in [RESULTS.md](../mutants/trace/RESULTS.md).

That table checked 94 cases against the reference and 20 variants.
There were 274 pairs of a case and a planted fault, covering 128 faults.
This includes three earlier checks on certificate names and TLS 1.1.
The DNS timeout case sets the dial timeout to 1 ns. The route case first
checks that the test host reports no route. A different result there
leaves the case unmeasured.

The cases distinguish the 500 and 503 of BREAKER-13 from a 502 after
a 407 and a 504 at S. They check the error type and a single positive
wait on the 503. The relay checks a new password during a pause with
C shorter than Z, C longer than Z and no open breaker. It checks again
after 2.2 s to distinguish a remaining wait from a constant one.
An old 502 is recorded alongside the result of the next login check.
The cache exception on macOS is modelled. These Linux runs cannot test it.

| Trial | Earlier verdict | Revised verdict |
| --- | --- | --- |
| Refuse after 2.5 s with K full throughout | Pass | Fail. The earliest refusal is at W. |
| Refuse client 65 immediately after taking it from the listen queue | Pass | Fail. It must wait W of its own after the first drain. |
| Apply errors 6, 7 and 23 only to service tickets | Both cases passed | Both fail. They check the unknown user and expired password during login. |
| A valid 500 instead of a 503 expected just before the pause ends | Conclusive even after a stall | The timing checks still apply. |
| Old status and extra login | The first failure could end the case | The report names both. |

A full run of an earlier table with 32 jobs alongside the recorder left
two verdicts unmeasured after stalls. Neither was counted as a pass.

Two older cases exercise features outside the referee table. Temporary
Go builds changed the credential status to 500 and put a public parameter
before the error. The structured-field case rejected the correct type
until `2be92e4`. Then that case and the breaker state log case both passed
the correct build and failed one that sent `proxy_internal_error`.

The shared run exposed a separate race in two tests of the lab upstream.
The client could read the last byte before the server counted it. In 500
runs each the GET test failed 24 times and the POST test 23 times. Both
passed all 500 after waiting for EOF on the last response at `427bcf0`.
This changed only the tests.

## Before the major version

The review started from the cases at a2808c9 with the recorder at 24032ff.
The runs used a shared four-core Linux machine and the host network.
That table applied the 502 rule then in force.

The final run took 3 min 11 s with the default 40 jobs. All 1,406
verdicts on 118 proxies were right. There were 1,200 passes, 206 failures
and no unmeasured cases.

In an earlier run stalls left 12 pairs unmeasured. In another, nine
ran out of port reservations. The lab used to keep all reservations until
process exit. The KDC and proxy now return theirs when they stop. After
that change a run with 32 jobs alongside a mutant run judged all 1,406
pairs correctly in 3 min 51 s.

I also ran the original 193 fault and case pairs four extra times with the
revised TLS fault. The first run had six unmeasured pairs during stalls.
The next three caught all 193. No fault passed in those four runs. Repetition
does not exclude other races.

## What changed a verdict

Each row was tried against the old case before changing it.

| Case | What the old case accepted or rejected | What the case now checks |
| --- | --- | --- |
| BREAKER-8, unreachable KDC | Failed `dial-first` for opening an upstream connection. Passed `retry-after` and `challenge-client`. | BREAKER-12 permits the connection. No request may reach the upstream. Check each refusal and listen for both AS and TGS requests after the KDC returns. |
| Same | Passed `count-twice`. | One failure opens a breaker with a threshold of one. With two, the next request should succeed. A refusal explicitly naming an open breaker proves an early opening. A failed login without that evidence can be inconclusive. |
| BREAKER-3, abandoned login | Three unmeasured runs for `reject-grant`. Passed `challenge-client`. | A short KDC wait can explain a valid refusal in the control. It cannot explain a 403 or a challenge. |
| Same | Passed `leave-relogin` and `late-login`. | Count distinct proofs through the abandoned login and for two seconds after a refusal for a lost answer. Copies still count as one. The observation period is finite. |
| Same | Passed `fake-hit` and `bare-hit`. | Give the next GET its own target. Verify that it reached the upstream once with a token. The abandoned GET may or may not have arrived. |
| TUNNEL-16, silence and progress | Passed `extra-up` during silence and `echo-up` and `echo-down` during progress. | Check both receivers, including the direction in which no data was sent. |

One trial timed the complete refusal at an open breaker. A reference proxy sent
the header at once and the body 1.3 s later. It failed that trial. BREAKER-1
times the decision. Its definition of refusal excludes delivery, so this case
does not infer decision time from the end of the body.

The proxy that waits 350 ms for a KDC answer passed a 250 ms control.
Raising the delay to 450 ms during the next login gave a valid refusal.
The old case failed it three times. The correction leaves that observation
unmeasured, three times in three runs. A grant recorded at the KDC need
not have reached the proxy.

In the retry tests a slow failure and a pass with a missing measurement used
to give a pass when the pass came last. A lone slow failure could also win on
the last try. Both now leave the case unmeasured. A 403 followed by two clean
runs used to pass in the same test. The 403 now stands. See the
[verdict rules](README.md#a-verdict-is-about-the-proxy).

In a separate test two failures coincided with 600 ms pauses of the test
process. One clean run followed. The old runner gave two passes and three
failures in five trials. It could miss a pause before the first timer tick
or at the end. The corrected runner gave five unmeasured verdicts. A
discarded failure cannot establish a fault or let a lone pass decide.

One later run failed the correct `proof-first` variant in the TUNNEL-15
abort case. TCP reset the connection during dial, before CONNECT. The
cause of that reset is unknown. Injecting the same error into the client
reproduced the verdict. The case now retries that handshake once. The
single injected reset passed and a persistent reset failed. No request
is replayed.

## The TLS 1.2 race

With `end-early`, the writer used to need both bytes and an end waiting for
it. In 40 instrumented runs, the fault acted on the upload 27 times and on
the reply 12 times. All 39 failed. In the only pass both writers emptied
their queues before seeing the end. The case had no fault to detect.
The faulty writer now reserves the last TLS 1.2 reply byte. Both `end-early`
and `first-fin` failed the case in 100 of 100 repeats each.

## FEAT-RULE-41

The blocked case failed in both directions on Go, Rust and Blood, for the
baseline and round one. Across those 12 observations, the silent side reset
2.811 to 3.120 s after the last progress. The last sample before reset showed
3,954,689 to 4,146,689 bytes in the proxy's TCP send queue. The receiver had
stopped reading. These samples do not establish how many bytes the
application lost.

[TUNNEL-12, 16 and 20](../spec/rules/tunnel.md) distinguish bytes held by
the proxy from bytes already passed to TCP. At T the proxy makes the last
attempt and discards only what found no room. Each connection then drains
independently. A safe reset requires acknowledgement of everything passed
to that side or expiry of F. The side was still present and no shutdown was
in progress. Here T was 3 s and F was 5 s. Even with 1 s tolerance a reset
before 7 s with the queue still blocked fails. TUNNEL-20 counts bytes passed
on and excludes discarded bytes. It grants no earlier reset.

## Go mutants

All 18 patches applied to the frozen Go source at 712c7a2. For each patch
I ran its expected catalogue IDs against both builds. The unchanged proxy
passed every expected ID. Each mutant failed at least one. Mutant 09 failed
two of its four expected IDs. The other two concerned direct routing.
The local builds used x86-64-v2 because the machine lacks v3. The release
profile is unchanged.

On the comparison branch, the full catalogue caught 12 of the 15
requested mutants. Mutant 05 needed a rerun after port exhaustion.
Patches 13, 15 and 18 no longer applied there. I used the frozen source
for those three instead of changing the faults. The unchanged comparison
branch already failed 24 catalogue IDs in both baseline runs.

## Earlier estimates for further coverage

At that point the table covered 75 of 184 coded cases. All 183 declarative files were outside
it. The person-day estimates include faults and checks.

| Addition | Work on the reference proxy and runner | Estimate |
| --- | --- | --- |
| Fresh CONNECT after GET | Run the declarative case and check Via with the correct pseudonym on both requests. | 1 to 2 |
| One coded forwarding case | Generate a distinct Forwarded identifier per request. | 0.5 to 1 |
| 12 limit cases | Client read deadlines, keep-alive, direct routes, stalled bodies and recovery after exhausting file descriptors. | 6 to 10 |
| 10 TLS cases | Verification modes, warning, handshake errors and half-close behaviour. | 2 to 4 |
| 38 command-line cases | Flags, validation, exit codes, public messages and startup logs. | 2 to 4 |

The 61 coded cases together would take roughly 11 to 19 days. Full HTTP
forwarding coverage would take another 10 to 15 days for message handling,
hop fields, Via, loop checks and forwarding headers. That excludes parity
with all remaining cases. No such extension was built for this review.
