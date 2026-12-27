# Where the contract and the rules differ

The contract (`lab/contract`) grew out of the released Go version. The rules (`lab/spec/rules`) were
written from the RFCs and the hazards. A comparison of all demands found 127, of which 13 are fully
tested by the contract, 48 partly and 49 not at all. The rest differ, as listed here. That count was made
before the product owner's promises became rules. What they add is in the second section.

## The rule wins, and the contract changes for all three ports at once

| Rule | Contract today | Change |
| --- | --- | --- |
| BREAKER-8: a refusal leaves the count of failures alone | FEAT-BREAKER-1 says that refusals after a rejected password still count. No check looks at it | The sentence goes, and a case checks the rule. Counting refusals opens the breaker without a new failure, so a corrected password would still have to wait for `-cb-timeout` |
| TUNNEL-14: over TLS 1.2 the client's end of sending is not passed on to the upstream proxy | FEAT-TUNNEL-2 and FEAT-TLS-3 demand a `close_notify` on TLS 1.2 too | The case then demands that the answer arrives and that no `close_notify` comes before the upstream's own. RFC 5246 §7.2.1 lets the peer discard its pending answer when it gets one. TLS 1.3 stays as it is |
| BREAKER-11: no authenticator is repeated after a step of the system clock | FEAT-AUTH-1 compares tokens without a step | A case with a clock step |

## The adopted promises change the contract, with round two

Each row takes effect when all three ports are judged by the new rules, and not before.

| Rule | Contract today | Change |
| --- | --- | --- |
| BREAKER-2: a failed attempt refuses every request in it, and nobody waits longer than 30 s | FEAT-BREAKER-1 and 3 let the requests of a burst make up to `-cb-threshold` attempts | A burst makes one attempt, and one failure is counted |
| BREAKER-15: 4 sendings of a password proof, then 17 minutes without one | nothing | Two new flags, and a case with a KDC that loses its answers |
| BREAKER-6 (e): a refresh runs beside the traffic | FEAT-AUTH-8: one login after the deadline, in the path of the request | The request that finds an old TGT is forwarded before the KDC answers |
| BREAKER-6 (a): only a request leads to the KDC | FEAT-AUTH-8 has an idle wait before 5/6 of the lifetime, and none after it or at the start | The wait covers the start and the last sixth |
| TUNNEL-7 and BREAKER-16: a 407 to a CONNECT is answered with a second CONNECT, also while the KDC is down | STD-B3.2: "The request is not retried" | The sentence holds for other requests only. The final 502 keeps its fields |
| TUNNEL-9: `spnego-proxy; received-status=<code>` on a refusal that is passed on | nothing | The member is demanded as the last one, after the members that `Connection` leaves |
| TUNNEL-15 to 17: a cut tunnel ends with a reset | FEAT-TUNNEL-1 says when a tunnel closes at `-idle-timeout`, and not how | FIN is wrong, unless it passed on the other side's end before the cut. A side that acknowledges nothing may take F longer |
| TUNNEL-6: 504 after `-tunnel-setup-timeout` | nothing | A new flag, a case with 1xx responses without end, and one where the limit passes after a 407 |
| TUNNEL-17: an admitted CONNECT outlives the signal | FEAT-SHUTDOWN-1 speaks of requests in flight | The case has a CONNECT without an answer |
| TUNNEL-19: `-max-conns` | FEAT-LIMITS-1 | The same behaviour. Half-closed tunnels are added |
| TUNNEL-20: one `INFO` line for each tunnel | FEAT-LOG-1 to 8 have none | The line and its fields |

## The contract stays until the next major version

The status and the error type of a refusal are public behaviour.

| Rule | Contract |
| --- | --- |
| BREAKER-13: 500 or 503 for a missing credential (a SHOULD), and 503 with a longest wait when the proofs are used up | 502 with `proxy_internal_error` and no `Retry-After` |
| TUNNEL-6: `tls_protocol_error`, `tls_certificate_error` or `tls_alert_received` when TLS to the upstream proxy fails | `connection_refused` for all of them |

## The contract is narrower than the rule, on purpose

A rule leaves a choice free, and the product has made it: exact error bodies, `Connection: close` on
refusals, no second try of a plain request after a 407, and at most 16 MiB of growth under a stalled
reader.
