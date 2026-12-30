# Where the contract and the rules differ

The contract (`lab/contract`) grew out of the released Go version. The rules (`lab/spec/rules`) were
written from the RFCs and the hazards. A comparison of all demands found 127, of which 13 are fully
tested by the contract, 48 partly and 49 not at all. The rest differ, as listed here. That count was made
before the product owner's promises became rules. What they add is in the second section.

The [version one audit](../contract/AUDIT.md) lists the wire cases and native demands checked against each row.

## The rule wins, and the contract changes for all three ports at once

| Rule | Earlier contract | Change |
| --- | --- | --- |
| BREAKER-8: a refusal leaves the count of failures alone | FEAT-BREAKER-1 says that refusals after a rejected password still count. No check looks at it | The sentence goes, and a case checks the rule. Counting refusals opens the breaker without a new failure, so a corrected password would still have to wait for `-cb-timeout` |
| TUNNEL-14: over TLS 1.2 the client's end of sending is not passed on to the upstream proxy | FEAT-TUNNEL-2 and FEAT-TLS-3 demand a `close_notify` on TLS 1.2 too | The case then demands that the answer arrives and that no `close_notify` comes before the upstream's own. RFC 5246 §7.2.1 lets the peer discard its pending answer when it gets one. TLS 1.3 stays as it is |
| BREAKER-11: no authenticator is repeated after a step of the system clock | FEAT-AUTH-1 compares tokens without a step | A case with a clock step |

## The adopted promises change the contract, with round two

Each row takes effect when all three ports are judged by the new rules, and not before. The last four
change what a released version sends, so they come with a major version ([DECISIONS.md](DECISIONS.md)).

| Rule | Earlier contract | Change |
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
| TUNNEL-20: one `INFO` line for each tunnel | FEAT-LOG-1 to 8 have none | The line and its fields |
| TUNNEL-19: a client above `-max-conns` waits for 3 s at most and then gets a 503 with `proxy_internal_response`. At most 64 such clients are held | FEAT-LIMITS-1 and FEAT-RULE-44: no answer until a place is free. FEAT-RULE-43: the queued client gets no answer | The case has K connections, half-closed tunnels among them, and one more client: served if a place is free within 3 s, else the 503. A silent client gets it too. The body is free, except that HEAD gets no content. FEAT-ALLOWLIST-2 holds in a full proxy too |
| BREAKER-13: 500 with `proxy_configuration_error`, or 503 with `Retry-After`, for a missing credential | FEAT-AUTH-2, FEAT-ERRORS-4 to 7, FEAT-BREAKER-1 and 3, FEAT-RULE-15, 30 and 31: 502 with `proxy_internal_error` and no `Retry-After`. FEAT-ERRORS-1 lists the header fields without it | Status, type and `Retry-After` by the table of the rule. The four error texts stay apart, and those of a 500 and a 503 differ. STD-B3.2 stays: a 407 of the upstream proxy is a 502 |
| TUNNEL-6: `tls_alert_received`, `tls_certificate_error` or `tls_protocol_error` when TLS to the upstream proxy fails | FEAT-TLS-2 and FEAT-ERRORS-3: `connection_refused` for all of them | FEAT-RULE-24 to 29 cover each type for a CONNECT and for another request. FEAT-ERRORS-3 keeps the refused TCP connection |
| TUNNEL-6: `dns_error`, `dns_timeout` and `destination_ip_unroutable` for a CONNECT whose far side has no address or no route | FEAT-ERRORS-2 and 3, FEAT-NOPROXY-7: `connection_refused` for every failure that is not a timeout, `connection_timeout` for every timeout. No case looks at a name without an address | FEAT-RULE-37 to 39 cover these three failures. HTTP-6 now applies the same types to other methods |

## Request and startup changes for the same major version

The sources and exact obligations are in [http.md](rules/http.md).
The decisions apply equally to Go, Rust and Blood.

| Rule | Catalogue | Change from the previous contract |
| --- | --- | --- |
| HTTP-1 | FEAT-LIMITS-2 | Replace the unbounded head with a 1 MiB budget and 8 KiB tolerance. Check 414, 431, close and the memory held before the head ends. Bodies still stream. |
| HTTP-2 | STD-D4.2, FEAT-CLI-11 | An empty port list exits 1. Only an explicit wildcard opens all ports. |
| HTTP-3 | STD-E1, FEAT-LOG-4, TUNNEL-2 and 4 | Remove the option of forwarding by Transfer-Encoding alone. Require 400, no forwarding and close, including CONNECT. Only a response needs the conflict resolution log. |
| HTTP-4 | STD-E11 | Require 400 for bare LF in a request head. Accept bare LF in interim and final response heads on both routes. Send CRLF to the client. |
| HTTP-5 | FEAT-KEEPALIVE-3 and 4, FEAT-ERRORS-8, FEAT-CLI-6 | A partial head gets 408 on the first and later exchanges. Silence gets no response. Neither restarts the deadline. |
| HTTP-6 | FEAT-ERRORS-2 and 3, FEAT-NOPROXY-7, FEAT-RULE-24 to 29 and 37 to 39 | GET now shares the three DNS and route checks with CONNECT. Both already have TLS checks. |
| HTTP-7 | FEAT-ERRORS-2, 3, 9 and 14, FEAT-NOPROXY-6 and 7 | A direct timeout, refusal, reset or unparseable response names the target. The upstream texts stay. FEAT-ERRORS-11 keeps its separate invalid Content-Length text on both routes. |
| HTTP-8 | STD-K4 and FEAT-ERRORS-16 | Replace the blanket refusal after direct HTTP with a fresh route, authority and port checks and a new connection. |
| HTTP-9 | STD-A1 and A1.2, FEAT-KEEPALIVE-7 | Omit the HTTP name from the proxy's Via entry. Use the version received in each direction. |
| HTTP-10 | Duration flags including FEAT-RULE-31, 42 and 43 | Negative durations exit 1. Zero keeps its meaning. The recorder uses zero for immediate shutdown. The referee checks the negative value at startup. |
| HTTP-11 | FEAT-CLI-12 | Warn once for a non-loopback listener with no allowlist and still serve. |
| HTTP-12 | STD-H3 and H4, FEAT-FORWARDED-3 | With `-x-forwarded-for` replace all incoming proto and host lines on the upstream route. Keep appending the address. |
| HTTP-13 | STD-G1 and G1.2 | Terminal TRACE echoes the received head as message/http after removing fields by name. OPTIONS stays unchanged. |
| HTTP-15 | FEAT-RULE-60, STD-G1 and G1.2 | Serve an otherwise valid HTTP URI after removing user information. Never forward, echo or log it. |
| HTTP-16 | FEAT-RULE-62 | Check target forms before use, including terminal TRACE. Preserve leading slashes in origin form. |
| HTTP-17 | FEAT-RULE-63 | Count interim and final heads separately. Discard the server connection on an excessive head. |
| HTTP-18 | FEAT-RULE-64 | A blocked upload cannot delay a short error. End sending to the server only after a pause in the answer, and never before the end of one without a declared length. Preserve an upload after an early success or redirect. |
| HTTP-19 | FEAT-RULE-71, STD-C4 | Forward path and query octet for octet, also where RFC 3986 does not allow the octets. STD-C4 had one clean URI. |
| HTTP-20 | FEAT-RULE-73 | New demand. A bound on what waits for a client must not stop what the client sends. |
| BREAKER-18 | FEAT-RULE-65 | A password pipe may have a short gap between writers. Discard an incomplete value on timeout. |
| HTTP-10 | FEAT-RULE-66 | Observe both sockets with keep-alive enabled and disabled. |
| BREAKER-7 to 11 | FEAT-RULE-67 to 69 | Check platform cache changes where supported, clock steps and unusable service keys in each relevant port. |
| BREAKER-17 | FEAT-RULE-70 | Count failure to find a KDC towards opening the breaker. |
| TUNNEL-12 | FEAT-RULE-72 | Pass on the bytes behind a TCP urgent mark at once. The urgent octet itself may be lost. |
| TUNNEL-21 | FEAT-RULE-61 | The process CPU limit for 200 idle tunnels applies separately to both routes. |
| HTTP-14 | FEAT-ERRORS-1 to 16, STD-A2, A3, B3.2, E2, E6, F2 and L1 to L2 | Keep the connection after a local error on a fully read, valid persistent request while serving, except CONNECT or after response bytes. Announce closure exactly when closing. |

## The contract is narrower than the rule, on purpose

A rule leaves a choice free, and the product has made it: exact error bodies, `Connection: close` on
CONNECT refusals, no second try of a plain request after a 407, and at most 16 MiB of growth under a stalled
reader.

## Library behaviour in contract v2.3

[FEAT-RULE-50 to 59](../contract/LIBRARIES.md) cover the new
[requirements](rules/library.md). TUNNEL-6 and HTTP-6 still permit
address ordering. They now require fallback within the same deadline.
