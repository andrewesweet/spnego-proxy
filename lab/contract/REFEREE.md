# Checking the referee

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
