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
| BREAKER B5, separate codes for "wait" and "fix the configuration" | next major version |
| TUNNEL T1, T3, T4, T5, T6, T7, T8 | adopted, no flag |
| TUNNEL T2, a limit on the time to set up a tunnel | adopted, with a flag, 10 minutes by default, 0 is off |
| TUNNEL T3, the 503 when the proxy is full | next major version. The number and what counts towards it are documented now |
| TUNNEL T9, how soon a vanished peer is noticed | documented only |

## Adopted until the product owner objects

The coordinator of the work has set these, so that the rules are complete. They change with one word of the
product owner.

| Point | Value |
| --- | --- |
| F, the time for a last drain (tunnel.md, **Limits**) | 5 s |
| The flags of BREAKER B2 | `-password-tries`, default 4, and `-password-pause`, default 17 minutes |
| The flag of TUNNEL T2 | `-tunnel-setup-timeout`, default 10 minutes |

## Settled with the rules

- **A request other than CONNECT gets no second try after a 407** (BREAKER-16). It causes a refresh, if
  one is allowed then. Later requests work as soon as that refresh has brought a new ticket.
- **Used-up password proofs are answered like every other missing credential until the next major
  version** (BREAKER-13): 502, `error=proxy_internal_error` and no `Retry-After`. BREAKER B2 is new, but
  its refusal is not a new kind of answer. The 503 comes together with BREAKER B5.
- **Every failure of TLS to the upstream proxy keeps `error=connection_refused` until the next major
  version** (TUNNEL-6).
- **`-drain-timeout 0` ends the process at the signal** (TUNNEL-17). The released version and all three
  ports do that today, also with a negative value, so it is public behaviour. The README has to say it.

## How it is released

T1 changes what a client sees after a cut: a reset in place of an ordinary end. It is released as a
fix, because the ordinary end told the client that a cut stream was whole.
