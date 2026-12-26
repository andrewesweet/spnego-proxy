# Where the contract and the rules differ

The contract (`lab/contract`) grew out of the released Go version. The rules (`lab/spec/rules`) were
written from the RFCs and the hazards. A comparison of all demands found 127, of which 13 are fully
tested by the contract, 48 partly and 49 not at all. The rest differ, as listed here.

## The rule wins, and the contract changes for all three ports at once

| Rule | Contract today | Change |
| --- | --- | --- |
| BREAKER-8: a refusal leaves the count of failures alone | FEAT-BREAKER-1 says that refusals after a rejected password still count. No check looks at it | The sentence goes, and a case checks the rule. Counting refusals opens the breaker without a new failure, so a corrected password would still have to wait for `-cb-timeout` |
| TUNNEL-14: over TLS 1.2 the client's end of sending is not passed on to the upstream proxy | FEAT-TUNNEL-2 and FEAT-TLS-3 demand a `close_notify` on TLS 1.2 too | The case then demands that the answer arrives and that no `close_notify` comes before the upstream's own. RFC 5246 §7.2.1 lets the peer discard its pending answer when it gets one. TLS 1.3 stays as it is |
| BREAKER-11: no authenticator is repeated after a step of the system clock | FEAT-AUTH-1 compares tokens without a step | A case with a clock step |

## The contract stays until the next major version

The status and the error type of a refusal are public behaviour.

| Rule | Contract |
| --- | --- |
| BREAKER-13: 500 or 503 for a missing credential (a SHOULD) | 502 with `proxy_internal_error` |
| TUNNEL-6: `tls_protocol_error`, `tls_certificate_error` or `tls_alert_received` when TLS to the upstream proxy fails | `connection_refused` |

## The contract is narrower than the rule, on purpose

A rule leaves a choice free, and the product has made it: exact error bodies, `Connection: close` on
refusals, one login while the ticket lasts, a new login after 5/6 of the lifetime, a token on the first
CONNECT, a fresh upstream connection for each CONNECT, no second try after a 407, and at most 16 MiB of
growth under a stalled reader.
