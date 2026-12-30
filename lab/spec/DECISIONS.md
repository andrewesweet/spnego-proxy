# What the product owner has decided

The rules (`lab/spec/rules`) end with proposed promises. This file says which of them the product
owner accepted on 27 December 2026. They start with optimisation round two, for Go, Rust and Blood at
the same moment and in the same words. Until then no contestant is judged by them.

The adopted promises are part of the rules now. The section "Proposed promises" of each rules file
names the rule that carries each of them.

| Promise | Decision |
| --- | --- |
| BREAKER B1, B4, B6, B7 | adopted, no flag |
| BREAKER B8 | adopted, on macOS only after a trial has shown that the library can tell the cause |
| BREAKER B2, the limit on password proofs | adopted, with two flags: 4 proofs, then a wait of 17 minutes. 0 for the number switches it off |
| BREAKER B5, separate codes for "wait" and "correct the configuration" | in force with round two, released as a major version |
| TUNNEL T1, T3, T4, T5, T6, T7, T8 | adopted, no flag |
| TUNNEL T2, a limit on the time to set up a tunnel | adopted, with a flag, 10 minutes by default, 0 is off |
| TUNNEL T3, the 503 when the proxy is full | in force with round two, released as a major version. The client waits 3 s for a place before it |
| TUNNEL T9, how soon a vanished peer is noticed | documented only |

## Fourteen more decisions for the major version

[HTTP-1 to 14](rules/http.md) apply to all three ports from round two.
They cover the head limit, the CONNECT port list, conflicting framing,
request and response line ends, timeouts, error types, direct error messages, routing
after a direct request, Via, negative durations, a listener warning,
forwarding fields, terminal TRACE and connection reuse after a local error.
[DIFFERENCES.md](DIFFERENCES.md) maps each to its catalogue entries.

The product owner kept the existing pseudonym comparison in STD-A2.
HTTP-4 requires CRLF in requests, accepts LF in response heads and
requires CRLF on the way to the client. Chunk boundaries require CRLF. After a
complete local 502, HTTP-14 governs the client connection. Discard the
server connection that carried the framing error.

## Adopted until the product owner objects

The coordinator of the work has set these, so that the rules are complete. They change with one word of the
product owner.

| Point | Value |
| --- | --- |
| F, the time for a last drain (tunnel.md, **Limits**) | 5 s |
| W, how long a client waits for a place in a full proxy before its 503 (TUNNEL-19) | 3 s |
| Q, how many clients may wait or be refused at once above `-max-conns` (TUNNEL-19) | 64, no flag |
| The flags of BREAKER B2 | `-password-tries`, default 4, and `-password-pause`, default 17 minutes |
| HTTP-1 | Count the request line, fields and every CRLF, including the last. Allow 8 KiB above 1 MiB. Use 414 on the unfinished request line and 431 thereafter. A syntax error and excess size together allow either applicable answer. |
| HTTP-1 memory trial | At most 40 MiB of extra anonymous resident memory for eight clients with 1 MiB less four octets each. Allow four times the input for copies and allocation, plus 8 MiB shared. |
| HTTP-2 | A list of separators and white space alone is empty. An explicit wildcard allows every valid port. |
| HTTP-5 | A new connection that sends nothing closes silently, as between requests. The 408 body is free. |
| HTTP-1, 3, 4 and 5 | Use the existing `http_request_error` type. |
| HTTP-7 | Use “target” wherever the four upstream texts use “upstream proxy”. This identifies the role without echoing input. |
| HTTP-11 | One JSON line at WARN mentioning `-allowed-ips` by the first exchange. Match the effective bind address, including wildcards. |
| HTTP-13 | Include `jwt` for identity assertions such as Cf-Access-Jwt-Assertion and `signature` for signed requests such as X-Hub-Signature-256. Neither matches the other seven words. Match names only. |
| HTTP-14 | When only consumption of a complete body is in doubt, verify the announced choice by reading to the end or obtaining the answer to another request. |
| HTTP-15 | Remove user information before serving an otherwise valid HTTP URI. Preserve a supplied Authorization field. The rule covers TRACE echoes and all log levels. |
| HTTP-16 | Check the request target before forwarding, logging or local TRACE. Preserve paths that start with two slashes. |
| HTTP-17 | Apply a separate 1 MiB limit and 8 KiB tolerance to each response head, including an agreement. |
| HTTP-18 | Relay a short error within one second during a blocked upload. After the upload has stopped, end sending to the server only when the answer has paused for 5 s, or for half of `-response-timeout` if that is shorter. Each part starts the pause again. The pause is our own choice. Never end sending before the end of an answer that only the end of the connection ends. Preserve both bodies after an early success or redirect. |
| HTTP-19 | Serve a lone percent sign, printable characters outside RFC 3986 and octets above 0x7F in path and query unchanged, because common clients send such targets. This departs from the advice in RFC 9112 §3.2 to answer 400 or 301. A target with `#` may get 400. |
| HTTP-20 | A client that reads an answer only after it has sent its next request, or the rest of its upload, must not hang if the sockets take that answer without a proxy. No RFC asks for it. A bound for a client that sends nothing stays allowed. |
| BREAKER-18 | After startup wait for a complete pipe value across short gaps between writers. Discard partial input at the read limit. |
| BREAKER-7 to 11 | Test cache replacement where applicable, unusable service grants and clock changes at the native boundaries. |
| TUNNEL-21 | Less than two per cent of one core for 200 idle tunnels over five seconds. |
| The flag of TUNNEL T2 | `-tunnel-setup-timeout`, default 10 minutes |

## Settled with the rules

- **Configured KDCs take precedence over DNS** (BREAKER-17). With no listed KDC an explicit
  `dns_lookup_kdc = true` requires discovery. False rules out KDC SRV queries. Each port
  documents its default. The order among equal priorities is outside the verdict.
- **A request other than CONNECT gets no second try after a 407** (BREAKER-16). It causes a refresh, if
  one is allowed then and the request carried a token. Later requests work as soon as that refresh has brought a new ticket.
- **A refusal for lack of a Kerberos ticket is a 503 with `Retry-After`, or a 500 with
  `error=proxy_configuration_error`** (BREAKER-13). The first says "wait this long", the second "correct
  something". Used-up password proofs get the 503 with the rest of the pause. A 500 also follows when the
  KDC names a wrong `-user`, `-spn` or `-realm` or an expired password. In force with round two, released
  as a major version.
- **A failure of TLS to the upstream proxy has a name of its own** (TUNNEL-6): `tls_alert_received`,
  `tls_certificate_error` or `tls_protocol_error`, with 502 as before. In force with round two, released
  as a major version.
- **A full proxy lets a further client wait for 3 s and then answers 503** (TUNNEL-19). An answer at once
  was weighed and dropped: it would refuse clients in a short burst that today get a place a moment later.
- **`-drain-timeout 0` ends the process at the signal** (TUNNEL-17). HTTP-10 supersedes
  the old treatment of negative durations. A negative value now prevents startup.

## How it is released

A new major version is no obstacle, the product owner says. So the three changes that waited for one are
in force with round two, for all three ports at once: BREAKER B5 with the used-up proofs, the types for
TLS, and the 503 of TUNNEL T3. Together they make the release a major version.

T1 changes what a client sees after a cut: a reset in place of an ordinary end. It is released as a
fix, because the ordinary end told the client that a cut stream was whole.

## Library behaviour in contract v2.3

All three ports must meet [LIBRARY-1 to 8](rules/library.md).
[The catalogue mapping](../contract/LIBRARIES.md) distinguishes the P0
certificate rejections and trust replacement from the P1 cases.
For an empty service type list one successful login is allowed. An empty
login type list permits no AS request. Both require a local diagnostic.
