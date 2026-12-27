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

## Adopted until the product owner objects

The coordinator of the work has set these, so that the rules are complete. They change with one word of the
product owner.

| Point | Value |
| --- | --- |
| F, the time for a last drain (tunnel.md, **Limits**) | 5 s |
| W, how long a client waits for a place in a full proxy before its 503 (TUNNEL-19) | 3 s |
| Q, how many clients may wait or be refused at once above `-max-conns` (TUNNEL-19) | 64, no flag |
| The flags of BREAKER B2 | `-password-tries`, default 4, and `-password-pause`, default 17 minutes |
| The flag of TUNNEL T2 | `-tunnel-setup-timeout`, default 10 minutes |

## Settled with the rules

- **A request other than CONNECT gets no second try after a 407** (BREAKER-16). It causes a refresh, if
  one is allowed then. Later requests work as soon as that refresh has brought a new ticket.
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
- **`-drain-timeout 0` ends the process at the signal** (TUNNEL-17). The released version and all three
  ports do that today, also with a negative value, so it is public behaviour. The README has to say it.

## How it is released

A new major version is no obstacle, the product owner says. So the three changes that waited for one are
in force with round two, for all three ports at once: BREAKER B5 with the used-up proofs, the types for
TLS, and the 503 of TUNNEL T3. Together they make the release a major version.

T1 changes what a client sees after a cut: a reset in place of an ordinary end. It is released as a
fix, because the ordinary end told the client that a cut stream was whole.
