# Which planted faults does `lab trace` find?

The original tables were measured on 2026-12-27 on a shared quad-core machine, two runs at a time. They use
300 tunnel scenarios and 100 breaker lives. "Count" is the number of rejected scenarios, "first" the number of the
first one, counted from 0. `order` is TLC against the model. `limits` is the check of times, of kernel
counters and of what must happen in the end. The faults of the three ports are in [PORTS.md](PORTS.md).

The last change before those measurements could only take one kind of report away, a TUNNEL-15 reset with bytes left. With
it, all runs of `traceref` without a fault and every tunnel run that had such a report were made again. The
other tunnel runs are from one commit earlier.

## A slow reader in seed 9602

In tunnel 283 the client had read 1,090,344 bytes when the kernel probe
at 567.981 ms showed 1,702,112 received and 1,617,416 passed on. The
client reset at 1,814.387 ms. Rechecking the 55 events from the printed
record reproduced the rejection of byte 1,507,328 under TUNNEL-12.
The revised check clears that byte. The record remains undecided for
byte 2,097,152. No probe showed when the proxy had it. The record
does not explain the delay at the client.

The control with the counter held at 1,507,327 fails. A later sample
of the input queue cannot restart the wait. TUNNEL-14 still waits for
the receiver to read the last byte before timing the end of sending.
A byte count cannot show that a FIN was sent.

With no known differences allowed the reference passed all 314 tunnel
scenarios on seed 9602. On seed 1 the judge caught `nothing` in scenario
5, `lose-held` in 12 and `count-held` in 22 twice each. Two runs of 18
missed `inject`. All five runs of 154 caught it under TUNNEL-11 and 20.
After excluding probes taken after release, the full seed passed again
and one more run of each of 5, 12, 22 and 154 caught its fault.

## Request and startup decisions

HTTP-10 moves `minus-drain` from the historical table below to the
contract referee. Negative durations prevent startup. Scenario 145 of
seed 1 now uses zero for an immediate drain. Against the updated reference
the previous recorder got a startup error and the revised one accepted all
three repeats with `-known none`. The same strict run on seed 82457191
accepted all 314 tunnel scenarios with no undecided verdict or tool error.

## Major version

The lab at `8dc90ef` ran the plain reference and the nine variants in
the original table, plus these five, on seed 49384721 with `-known none`.
All 2,826 tunnel scenarios and 812 breaker lives passed. None was
undecided. The contract referee checks the extra choices that a generated
scenario does not force, such as what a waiting client gets at a signal.
The runs used the host network. No allowance was made for an old 502,
a general TLS error or silence at a full listener.

| Variant | Area | Choice |
| --- | --- | --- |
| `tls-details` | tunnel | Names the alert in another parameter. |
| `tls-choices` | tunnel | Calls an early close_notify an alert and an unreadable certificate a certificate error. |
| `full-empty` | tunnel | Sends an empty 503 when full. |
| `full-stop` | tunnel | Refuses waiting clients on shutdown. |
| `retry-details` | breaker | Adds a public parameter to the refusal. |

The fault runs used seed 1, except for the name lookup in scenario 97
of seed 49384721. They checked 84 pairs of a fault and an area, including
`decline` in both areas. The short trials caught 81 of 83 pairs. The
lookup caught `dns-as-tcp` separately. Four tries of scenario 13 missed
`end-early`. The full seed caught it in 21 scenarios with four undecided.
The first 36 breaker lives missed `setup-kills`. The full seed caught
it twice. This is evidence that each fault can be found. It gives no
lower bound on how often a race will show up.

| New fault | Seed 1 scenario unless marked | Rule |
| --- | --- | --- |
| `full-early`, `full-late`, `full-type`, `full-retry`, `full-close` | 310 | TUNNEL-19 |
| `tls-no-alert`, `tls-no-cert`, `tls-as-tcp` | 311, 312, 313 respectively | TUNNEL-6 |
| `dns-as-tcp` | 49384721/97 | TUNNEL-6 |
| `old-credential`, `retry-after` (now a zero wait) | 0 | BREAKER-13 |
| `hide-login-name`, `hide-name`, `no-retry`, `short-retry`, `wrong-wait` | 2 | BREAKER-13 |
| `hide-stop`, `wait-config` | 8 | BREAKER-13 |

Earlier checks rejected a correct 503 timed from acceptance and four
correct recordings of a copied proof. The new checks time W from the
connection interval and retain the cause of a pending refusal in TLC.
The four saved recordings passed in both timing windows. A refusal 100 ms
after a failure could also name a wait of 99 s with C set to 2 s. The
timing tolerance now admits only a row possible on either side of the
change. The case with 99 s fails.

## Independent check before the major version

At `d1a97bf`, with `-known none`, the reference passed both areas on seeds 583017 and 810719.
Each of the nine variants below passed one of those seeds in its area. All 2,500 scenarios ran
alongside other work. No verdict was undecided. Each of the 67 planted faults was caught on seed 1.
This checked individual witnesses. The counts in the tables are historical. A single replay missed `no-commit`,
`end-early` and `rash-reset`. Each showed in a full tunnel run. The full breaker run also caught
`setup-kills`, which needs a second life for comparison.

Four records that failed on `293b442` passed at `d1a97bf` with the expected verdicts.

| Record | Earlier result | Required result |
| --- | --- | --- |
| 7. Reset before F, 5,000 bytes still outstanding | `cut-fin` excuses it | reject under TUNNEL-16 |
| 9. No refresh after a GET meets a 407 | `second-connect` excuses it | reject under BREAKER-16 |
| 14. A marker in the body of a 504 | missed | reject under BREAKER-14 |
| 16. Abort, FIN, signal, exit at D | also needs `final-drain` | only `cut-fin` and `tunnel-log` |

Temporary builds of the reference tried three more freedoms and six more faults. The earlier judge
rejected a correct error with quoted details and accepted all six faults. The revised judge accepts
the details, a chunked refusal and mixed case in the authentication scheme. It detects an empty
Negotiate value, a repeated token with different spacing and case, an error or a 407 mentioned only
in details, and a marker split across chunks or partly percent-encoded.

Two further controls cover a reset reported to a stalled writer and a FIN already in flight at the
closing log. The latter came from seed 642118, number 167. Its saved record now passes unaltered.

The default run adds ten cut refusals after tunnel number 299 and sixteen breaker lives after
number 99. The old ranges generated identical scenarios on seeds 1, 2 and 3. In the longer runs
on seed 1, `cut-fin` showed in 11 of 310, `edit-clears` and `drop-ticket` in 9 of 116 each.
The reference passed all 426 scenarios on seeds 583017, 642118 and 8270143 during the recheck.
With the longer runs and no allowances, the four tunnel variants passed 1,240 scenarios and
the five breaker variants passed 580 lives, split between seeds 642118 and 8270143.
All 67 faults were caught again. In particular, 1/37 missed `no-commit` six times, but 1/225
showed it in 10 of 12 repeats. Timing can change which fault a run exercises.

The check used loopback sockets on Linux. The tests also hold a writer after it has received a
reset and delay the reader of a FIN until after a send, a signal or an exit. A delayed read
cannot give an earlier log line the time it needs to claim an idle timeout, even with
`final-drain` allowed.

## The reference proxy keeps the rules

```sh
lab trace -bin traceref -known none -seed N -count 300 [-proxy-args=-variant=NAME]
lab trace -bin traceref -known none -seed N -count 100 -area breaker [-proxy-args=-variant=NAME]
```

`traceref` without a fault is accepted on seeds 1, 2 and 3: 300 of 300 tunnel scenarios and 100 of 100
breaker lives each time, none undecided, and with no known difference allowed. So is each variant, which
uses a freedom that the rules leave:

| Variant | Freedom of | Area | Accepted on seeds 1, 2, 3 |
| --- | --- | --- | --- |
| `no-ack` cannot ask its TCP for acknowledgements, and waits for F | TUNNEL-15, 16 | tunnel | 300 of 300, 300 of 300, 300 of 300 |
| `no-ack-far` the same, but only towards the far side | TUNNEL-15, 16 | tunnel | 300 of 300, 300 of 300, 300 of 300 |
| `early-retire` stops to use each ticket at 5/6 of its lifetime | BREAKER-6 | breaker | 100 of 100, 100 of 100, 100 of 100 |
| `short-kdc` gives a silent KDC up after 350 ms | BREAKER-3 | breaker | 100 of 100, 100 of 100, 100 of 100 |
| `slow-kdc` tries a KDC that it does not reach, or that says nothing, for 11 s | BREAKER-3 | breaker | 100 of 100, 100 of 100, 100 of 100 |
| `old-tgt` goes on with the old TGT when a login or a renewal gets no answer | BREAKER-3, 6 | breaker | 100 of 100, 100 of 100, 100 of 100 |
| `udp-copy` sends a copy of each proof over UDP too, and counts it | BREAKER-15 | breaker | 100 of 100, 100 of 100, 100 of 100 |
| `host-upper` sends the host in capitals and the port with a leading zero | TUNNEL-4 | tunnel | 300 of 300, 300 of 300, 300 of 300 |
| `late-log` writes the line 1.7 s after the end, but before its own | TUNNEL-20 | tunnel | 300 of 300, 300 of 300, 300 of 300 |

## Faults in the reference proxy

```sh
lab trace -bin traceref -known none -no-shrink -count 300 -proxy-args=-fault=NAME                 # tunnel
lab trace -bin traceref -known none -no-shrink -count 100 -area breaker -proxy-args=-fault=NAME   # breaker
```

On seed 1, all 43 tunnel faults and all 24 breaker faults are caught, each with a report that
names a rule which the fault breaks. The table quotes the most frequent of these reports. "Also named" are
the rules of other reports: the same fault can break them too, later in a scenario.

| Tunnel fault | Breaks | Count | First | What the judge says | Also named |
| --- | --- | --- | --- | --- | --- |
| `no-commit` a target that aborts right after its agreement gets a 502 | TUNNEL-4 | 6 | 24 | limits: the proxy had read the agreement before the far side aborted, and the client gets a refusal |  |
| `loose-length` does not see that a single Content-Length is no number | TUNNEL-5 | 12 | 3 | order, limits: a refusal of the proxy's own has no Proxy-Status with a cause | 6, 7 |
| `no-dial-time` no limit for the connection attempt | TUNNEL-6 | 5 | 42 | limits: a connection attempt that hangs is given up after C, but it never came |  |
| `no-setup` no limit for the set-up | TUNNEL-6 | 20 | 20 | limits: a set-up without an outcome ends with a 504 after S, but it never came |  |
| `setup-407` names the 407 when S has passed | TUNNEL-6 | 20 | 20 | order: a refusal because of a 407 although S has passed, after the upstream's answer <407> |  |
| `setup-early` S counts from the connection | TUNNEL-6 | 6 | 20 | order, limits: http_response_timeout was given as the cause 1.537s before its limit |  |
| `setup-restart` a 407 starts S anew | TUNNEL-6 | 8 | 36 | limits: a set-up without an outcome ends with a 504 after S, but it never came |  |
| `bare` the first CONNECT has no token | TUNNEL-7 | 222 | 0 | limits: CONNECT number 1 carries no token |  |
| `decline` answers a 407 with a refusal | TUNNEL-7 | 19 | 2 | order: a refusal because of a 407, without a second CONNECT that met one too, after the upstream's answer <407> |  |
| `lost-retry` repeats a CONNECT that was lost | TUNNEL-7 | 19 | 20 | order: a further connection without a challenge | 6, 5 |
| `same-token` sends the first token again | TUNNEL-7 | 20 | 2 | limits: the second CONNECT carries the token of the first |  |
| `no-drain` closes at once after a refusal | TUNNEL-8 | 63 | 2 | limits: the final drain of the client ends 0s after the refusal, although the client is still there | 19, 17 |
| `cut-fin` ends a cut refusal with FIN | TUNNEL-9 | 1 | 178 | order: a refusal that looks complete and is not |  |
| `drop-members` removes the upstream's members of Proxy-Status | TUNNEL-9 | 3 | 198 | limits: the proxy leaves [] of the upstream in Proxy-Status, and not ["edge; details=\"a, b\"" "\"corp proxy\"; error=http_request_denied"] |  |
| `keep-hop` passes on a Proxy-Status that Connection names | TUNNEL-9 | 4 | 52 | limits: the proxy leaves ["edge; details=\"a, b\"" "\"corp proxy\"; error=http_request_denied"] of the upstream in Proxy-Status, and not [] |  |
| `mute` says nothing about the origin of a refusal | TUNNEL-9 | 19 | 4 | limits: the last member of Proxy-Status is "" and not the proxy's own |  |
| `early-bytes` sends the client's early bytes before the 200 | TUNNEL-10 | 39 | 2 | order, limits: the line counts 0 bytes up, but it was 77 to 77 | 20 |
| `inject` writes an error message into the tunnel | TUNNEL-11 | 14 | 18 | order, limits: a byte that does not belong there at 66: "HTTP/1.1 502 Bad Gateway\r\n\r\n" | 20 |
| `nothing` opens tunnels and moves no byte | TUNNEL-12 | 125 (+3 undecided) | 5 | limits: byte 77 up arrives while its receiver reads, but it never came | 14, 15, 20, 13, 16 |
| `one-loop` a blocked write stops the other direction | TUNNEL-12 | 11 | 22 | limits: T has passed 1.935s ago with 959829 bytes up passed on, and byte 974925 arrives when room comes | 16, 20 |
| `hoard` takes from the far side what it gets, without a bound | TUNNEL-13 | 4 | 51 | limits: the proxy holds 49476952 bytes for one direction, and the product's own limit is 16 MiB (lab/spec/DIFFERENCES.md) |  |
| `end-early` passes on the end before the last bytes | TUNNEL-14 | 38 | 17 | order, limits: the line counts 0 bytes up, but it was 375 to 375 | 20, 16, 12, 15, 17 |
| `first-fin` closes both connections on the first end of sending | TUNNEL-14 | 53 | 8 | order: one side has ended its sending, and the proxy ends the other direction too | 20, 16, 19, 17 |
| `cut-end` ends a cut tunnel with FIN | TUNNEL-15, 16 | 113 | 0 | order: a tunnel that an abort cut ends with FIN |  |
| `keep-far` waits for R when the client is gone | TUNNEL-15 | 3 | 119 | limits: the client's abort ends the connection to the far side, but it never came |  |
| `lose-held` discards what it holds when a side aborts | TUNNEL-15 | 6 | 12 | limits: byte 797840 up, which the proxy had received before the abort, arrives, but the connection ended without it | 11 |
| `miss-abort` does not see an abort while its buffer is full | TUNNEL-15 | 6 | 15 | limits: the client's abort ends the connection to the far side, F later at the latest, but it never came |  |
| `no-cut-limit` waits for acknowledgements without a limit | TUNNEL-15, 16 | 9 | 15 | limits: the client's abort ends the connection to the far side, F later at the latest, but it never came |  |
| `rash-reset` resets before everything is acknowledged | TUNNEL-15, 16 | 11 | 8 | limits: connection f1 is reset while the proxy's TCP still has 589760 bytes that never arrived |  |
| `idle-up-only` only bytes from the client restart the idle clock | TUNNEL-16 | 4 | 5 | order: the proxy ends a tunnel that no side has ended, and T has not passed |  |
| `late-room` passes held bytes on after T when room comes | TUNNEL-16 | 8 | 22 | limits: T has passed 1.548s ago with 631784 bytes down passed on, and byte 697320 arrives when room comes | 20 |
| `shared-clock` reverse traffic restarts the clock of a blocked write | TUNNEL-16 | 3 | 22 | limits: T has passed 1.993s ago with 696685 bytes up passed on, and byte 866525 arrives when room comes | 20 |
| `deadline-fin` ends open tunnels with FIN at D | TUNNEL-17 | 8 | 10 | order: a tunnel that D cut ends with FIN |  |
| `minus-drain` takes a negative drain timeout for no limit | TUNNEL-17 | 2 | 145 | limits: D after the signal the process has ended, but it came 3.004s late |  |
| `outlive` does not end at D | TUNNEL-17 | 9 | 6 | limits: D after the signal the process has ended, but it never came |  |
| `stop-drop` the signal refuses admitted CONNECTs | TUNNEL-17 | 5 | 10 | order: the signal refuses a CONNECT that was admitted before it, after the upstream's answer <200> |  |
| `zero-drain` takes a drain timeout of 0 for no limit | TUNNEL-17 | 2 | 6 | limits: D after the signal the process has ended, but it never came |  |
| `half-free` a half-closed tunnel takes no place | TUNNEL-19 | 3 | 79 | limits: a client is served although K others are |  |
| `idle-free` a client that sends nothing takes no place | TUNNEL-19 | 6 | 4 | limits: a client is served although K others are |  |
| `count-held` counts bytes that it received and not only what it passed on | TUNNEL-20 | 12 | 22 | limits: the line counts 754981 bytes up, but it was 7317 to 689445 |  |
| `log-twice` writes two lines | TUNNEL-20 | 163 | 0 | limits: a second line `tunnel closed` for the same tunnel |  |
| `no-log` writes no line when a tunnel closes | TUNNEL-20 | 42 | 0 | limits: a line `tunnel closed` follows the end of the tunnel, but the process has ended without it |  |
| `wrong-reason` every tunnel is completed | TUNNEL-20 | 163 | 0 | order: a line that names "completed", which did not happen first in an open tunnel that is over |  |

| Breaker fault | Breaks | Count | First | What the judge says | Also named |
| --- | --- | --- | --- | --- | --- |
| `burst-retry` after a failed attempt those who waited make another one | BREAKER-2 | 35 | 2 | order: another login for requests whose attempt has failed | 4, 8, 7 |
| `setup-kills` an attempt ends when one of its requests leaves or meets S | BREAKER-3 | 2 | 21 | limits: an attempt ends 5ms after its message to a KDC that works, but the proxy waits 1.158s for such an answer in another life of this run |  |
| `prove-again` makes a second proof when the KDC does not answer the first | BREAKER-4 | 4 | 10 | order: another login in an attempt that has made its proof |  |
| `background` a clock replaces the TGT | BREAKER-6 | 8 | 1 | order: a message to the KDC that no request has caused |  |
| `no-refresh` no request causes a refresh | BREAKER-6, 16 | 15 | 1 | order: a request is sent again, but not in the way that a 407 allows |  |
| `old-tgt` uses an old TGT and does not replace it | BREAKER-6 | 8 | 1 | order: an old TGT is used although a renewal or a login could replace it |  |
| `path-refresh` a request waits for the replacement of an old TGT | BREAKER-6 | 4 | 6 | order: a request waits for a refresh although a service ticket is held | 16, 2 |
| `skip-way` a declined renewal ends the attempt | BREAKER-6 | 3 | 38 | order: a login although a ticket is held |  |
| `keep-retired` sends a TGT again that the KDC has refused | BREAKER-7 | 6 | 6 | order: a ticket is presented that may not be used now | 6 |
| `count-missing` a missing password is a failure | BREAKER-8 | 4 | 8 | order: a refusal without an attempt after 0 failures, N is 2. So attempts that sent nothing or refusals have opened the breaker |  |
| `count-refusals` a refusal is a failure | BREAKER-8, 9 | 2 | 0 | order: a refusal after the breaker has closed |  |
| `unreached` does not count an attempt that reached no KDC | BREAKER-8 | 2 | 35 | order: a login although an attempt that reached no KDC was the failure that opens the breaker | 9 |
| `old-service` keeps the old service ticket when a new one is granted | BREAKER-10 | 9 | 1 | order: a request is forwarded with a service ticket that a newer one has replaced |  |
| `same-authenticator` sends one token with every request | BREAKER-11 | 47 | 1 | order, limits: requests 1 and 2 carry one authenticator | 10 |
| `retry-after` answers with 503 and Retry-After, which is for the next major version | BREAKER-13 | 60 | 0 | limits: a missing credential is a 503, not a 502 |  |
| `count-accepted` accepted proofs count too | BREAKER-15 | 2 | 9 | order: a refusal after 3 proofs, of which the KDC has accepted 3, M is 3 |  |
| `edit-clears` a new password clears the proof count | BREAKER-15 | 1 | 34 | order: a login after 3 proofs that the KDC did not accept, M is 3 |  |
| `no-proof-limit` nothing limits the proofs | BREAKER-15 | 11 | 2 | order: a login after 2 proofs that the KDC did not accept, M is 2 |  |
| `refund-lost` a proof without an answer does not count | BREAKER-15 | 4 | 10 | order: a login after 2 proofs that the KDC did not accept, M is 2 |  |
| `short-pause` the pause lasts a quarter of Z | BREAKER-15 | 7 | 2 | order: a login after 2 proofs that the KDC did not accept, M is 2 |  |
| `decline` answers a 407 with a refusal | BREAKER-16 | 6 | 44 | order: a CONNECT that has met one 407 is refused without a second try |  |
| `drop-ticket` a 407 drops the service ticket | BREAKER-16 | 1 | 90 | order: a CONNECT that has met one 407 is refused without a second try |  |
| `plain-again` sends a GET again after a 407 | BREAKER-16 | 4 | 3 | order: a request that is no CONNECT is sent 2 times |  |
| `refresh-each` each 407 asks for a new service ticket | BREAKER-16 | 3 | 6 | order: a further request for a service ticket that no 407 allows now | 2 |

`cut-fin`, `edit-clears` and `drop-ticket` show in one scenario each in this table. A shorter run, or a later change of
the generator, can miss them. An attempt that dies with a client (`setup-kills`) shows only next to a life in
which the proxy waits longer, so not with `-only`.

## Broken Go builds

These have today's known differences and today's faults. So "count" and "first" take only the scenarios
that are accepted for the unbroken build. It has 33 rejected tunnel scenarios and 13 rejected breaker lives.
Some faults of the Go port are races. So a tunnel scenario counts only if it has a report that the unbroken
build gives on none of the three seeds. The table quotes the most frequent report.

| Tunnel build | Count | First | Layer | What the judge says |
| --- | --- | --- | --- | --- |
| `01-connect-port-allowlist` | 2 | 151 | order, limits | TUNNEL-8: a byte that does not belong there at 0: "a request that the client did not make: CONNECT x20.test:25 HTTP/1.1" |
| `03-proxy-authenticate-leaked` | 5 | 11 | limits | TUNNEL-7: the client gets the upstream's Proxy-Authenticate |
| `07-interim-1xx` | 34 | 7 | order, limits | TUNNEL-4: an agreement leads to a 2xx at once, but it never came |
| `13-idle-timeout-per-direction` | 5 | 85 | order | TUNNEL-16: a tunnel that T cut ends with FIN |
| `14-drain-cuts-busy` | 5 | 121 | order | TUNNEL-17: the proxy ends a tunnel that no side has ended, and T has not passed |
| `16-tls-name-not-verified` | 1 | 117 | order, limits | TUNNEL-6: a far side that cannot be reached leads to a refusal at once, but it never came |
| `17-reads-on-for-ever` | 22 | 5 | limits | TUNNEL-8: the connection is closed when the final drain is over, but it never came |
| an older release, which cuts a busy tunnel at T if payload came with the 200 | 1 | 286 | order | TUNNEL-16: the proxy ends a tunnel that no side has ended, and T has not passed |

`05-duplicate-content-length` and `18-second-read-deadline` break plain HTTP requests, which the tunnel
scenarios do not send. An earlier build of the tool missed both, and they were not run again. `02`, `04`,
`06`, `08`, `09` and `15` concern plain HTTP too and were never run.

| Breaker build | Count | First | Layer | What the judge says |
| --- | --- | --- | --- | --- |
| `10-breaker-threshold-off-by-one` opens one failure late | 10 | 4 | order | BREAKER-9: a refusal without an attempt after 2 failures, N is 3 |
| `11-login-retried-after-rejected-password` | 13 | 14 | order | BREAKER-5: a login with the password that the KDC has rejected |
| `12-half-open-admits-two` probes twice at once | 7 | 25 | order | BREAKER-9: a refusal without an attempt after 1 failures, N is 2 |
| `breaker-closes-early` closes after half of C | 13 | 0 | order | BREAKER-9: a login while the breaker is open |
| `breaker-refuses-joiners` refuses who comes during an attempt | 33 | 0 | order, limits | BREAKER-1: a refusal although nothing forbids an attempt |
| `breaker-resave` sends the rejected password again after a save | 3 | 30 | order | BREAKER-5: a login with the password that the KDC has rejected |

On 29 December 2026 the three patches without a number were fitted to the Go port at `cc7101b` and run
with seed 1 and `-count 60`. The unbroken port had 60 of 60 accepted. `breaker-closes-early` had 4 rejected
(BREAKER-8, BREAKER-9), `breaker-refuses-joiners` 15 (BREAKER-1, BREAKER-13) and `breaker-resave` 2 (BREAKER-5).

The patches without a number are in this directory.
