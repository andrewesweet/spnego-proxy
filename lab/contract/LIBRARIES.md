# Library behaviour in contract v2.3.2

The [eight rules](../spec/rules/library.md) turn the Demand rows of the
[library audit](AUDIT.md#behaviour-inherited-from-libraries) into ten wire
demands. The split keeps the security failures at P0 and positive TLS
cases at P1. A README statement is reviewed with the port. The wire cannot
establish what a port documents.

| FEAT-RULE | New observation | What already counts elsewhere |
| --- | --- | --- |
| 50, 58 | Client-only, expired, common name alone, wildcard depth and partial labels, intermediate chain, IP SAN | FEAT-TLS-1 and 2, FEAT-CLI-18 to 20 and FEAT-RULE-24 to 29 cover flags, protocol, mismatched names, unknown issuer and the error after rejection |
| 51, 59 | Default trust disappears with a custom file. Both roots in one bundle work, as does an issuing CA alone | The older TLS cases already use a single CA |
| 52 | ClientHello SNI with verification on and off, and with an IP literal | A successful TLS connection does not show SNI |
| 53 | Refused and live listed KDC in both orders, then two relays losing the answer with a shared proof limit of one | FEAT-RULE-49 concerns discovery. BREAKER-3, 8 and 15 already bound time, failures and proofs |
| 54 | Both AS and TGS type lists, including local empty intersections | FEAT-CLI-21 and 23 cover configuration and the login realm. A KDC rejecting supported types remains a KDC error |
| 55 | A 90 s offset in either direction on the whole KDC or the service KDC alone, accepted at 180 s and refused at 5 s | FEAT-AUTH-7.native concerns recovery. BREAKER-6 governs expiry |
| 56 | Suffix mapping and a conflicting exact mapping, verified by the service realm | The SPN cases already check the service name. The login KDC here has neither that service nor a referral |
| 57 | Hosts, search, absolute names, immediate refusal, a silent family at 4 s and 1 s, then both families ready on both routes | FEAT-NOPROXY-1 concerns routing. FEAT-RULE-37 to 39 concern the error when the dial fails |

TUNNEL-6 and HTTP-6 now require fallback within C. The tunnel model
hides lookup and individual addresses. Its first visible success is a
connection. The deadline, connection count and failure outcomes are
unchanged. No model transition changes.

## Controls

Run from `lab` on Linux with the normal lab prerequisites, a writable
temporary directory and unprivileged user and mount namespaces.

```sh
d=$(mktemp -d)
go build -o "$d/lab" ./cmd/lab
unset LAB_NET
"$d/lab" referee -jobs 4 -case 'library-*' -json "$d/referee.json"
ids=$(printf 'FEAT-RULE-%s,' 50 51 52 53 54 55 56 57 58 59)
"$d/lab" conform -jobs 4 -bin "$proxy" -id "${ids%,}" -json "$d/port.json"
```

Set `proxy` to the absolute path of the port binary. The proxy and a preliminary
`getent` probe get private bind mounts for resolver files. The probe
executes the wrapper and checks a hosts entry. The fixture selects
`files dns` in its own name service configuration and hides the cache
socket directory if present. The DNS cases also require
the lab's private network. To run on a host without user namespaces,
set `LAB_NET=host` and expect NOT-MEASURED where facilities are missing.
No case edits the machine's resolver or Kerberos configuration.

## Two ready families in v2.3.2

FEAT-RULE-57 now includes `library-name-families-ready-direct` and
`library-name-families-ready-upstream`. The same ten demands have 43 cases.
The referee expects 903 passes and 53 failures. The new fault
`race-families` starts IPv4 and IPv6 together.

Both listeners are ready on the same port. Each of four CONNECTs gets
a fresh proxy and listener pair. The client must receive the destination
marker. Both listeners count accepts, including a losing connection that
closes without writing. The lab allows another 30 ms after the marker
to observe a queued connection.

A single accept passes the trial. TUNNEL-4 requires a fresh connection
after admission. If both listeners accept less than 10 ms after the lab
starts sending CONNECT, both starts fit inside that interval. A scheduler
pause can only widen this bound. Measuring between accepts alone could
make widely spaced starts look simultaneous.

At 10 ms or later a duplicate is inconclusive. A slow login can consume
the window, so the lab tries another CONNECT on the same proxy. A
conclusive early duplicate fails. Otherwise the ambiguity remains and
the normal case runner retries up to three runs in total. If no run can
settle it, the verdict is NOT-MEASURED. A pass cannot exclude attempts
cancelled before the handshake completes.

On the shared host 546 pairs passed as expected and 36 failed as
expected. None was wrong. The other 374 needed namespaces. In a
separate run with a local name resolving to both loopback families,
all 42 positive controls passed and both fault pairs failed. A Go
dialler with a 1 ns fallback delay also failed on both routes.
These observations do not count towards the private resolver verdicts.

## Seven extra cases in v2.3.1

The same ten demands now have 41 cases. With 21 correct proxies and
51 fault pairs the referee expects 912 verdicts. On the shared host
546 passed as expected and 36 failed as expected. None was wrong.
The remaining 330 pairs need namespaces. The three new cases among
them are the partial wildcard and both short dials.

The service-only cases shift the second realm. Login and the cross-realm
ticket stay on time. The relay must see a fresh service grant at the tight
setting. This catches a check confined to login. A check confined to
future grants fails both cases with the KDC behind.

The same Part A binaries as below each ran 26 cases here. All accepted
the 90 s offsets at 180 s. At 5 s Go returned 200 for both shifts of the
service KDC alone. Rust and Blood returned 200 with the whole KDC behind.
Only Blood rejected the issuing CA alone, with a certificate error.
A separate build of Go release v1.3.11 also accepted it.

In a separate check with a local name resolving to both loopback families,
Go passed both short dials. Rust and Blood returned 504 on both routes.
The old sequential control did too. Dividing the time left after lookup
let it pass at both limits. The two-second minimum still failed at 1 s.
These observations do not count towards the private resolver verdicts.

## Controls in v2.3

The v2.3 table had 34 cases against the reference and 20 correct
variants, plus 43 fault pairs. On the shared host 462 passed as
expected, 31 failed as expected and none gave a wrong verdict.
The remaining 264 pairs lacked namespaces. They cover
`library-tls-wildcard-{one-label,two-labels}` and
`library-name-{hosts,search,absolute,addresses,families}-{direct,upstream}`.
The first run exposed a false failure for the correct `host-upper` variant.
The listener now compares the host without case and the port as a number.

The laptop measured the original table at `3c8f978` in private namespaces.
All 693 positive and 38 negative verdicts were right. The hashes of the
machine's hosts and resolver files were unchanged. Review then exposed
four false passes on additional controls. A logged login type or a remote
KDC rejection could pass for a local diagnostic. Both now fail with the
breaker open and closed. A line can name both the local problem and the
KDC error. The judge recognises common English diagnostics, so a failure
on different wording calls for a reading of the full log.

The new lost-answer case sets the limit to one. Both listed relays
withhold any grant and reset TCP, so order cannot hide a second sending.
Across two requests all three ports sent one proof. The `one-more-proof`
fault sent two and failed.

The default-root experiment first proves trust using a temporary
`SSL_CERT_FILE` and an empty `SSL_CERT_DIR`. If that does not work the
experiment cannot judge replacement. The KDC list experiment detects a
fixed first or last choice. A shuffle can pick the live server twice.
The type case constrains requests to AES256 while policy permits AES128 too.
It cannot distinguish a provider that only supports AES256 from one that
happens to send just that type. The clock case changes the disposable
KDC's time, leaving client and host clocks untouched.

## Part A in v2.3, for information

All three binaries targeted x86-64-v2. Each ran 22 cases and had the
same 12 namespace cases unmeasured. Counts below are cases, not demands.

| Port and revision | Pass | Fail | Evidence |
| --- | ---: | ---: | --- |
| Go `8664e4f` | 18 | 4 | FEAT-RULE-54, both empty lists at both breaker thresholds. The login case sent an AS request with no types. Both cases logged only the KDC's type rejection as the cause |
| Rust `7621187` | 20 | 2 | FEAT-RULE-54, both `-open` cases. At threshold one the entire first-request log contained listening, a breaker transition and a breaker-open error. At ten it named the unsupported types |
| Blood `9122a3a` | 21 | 1 | P0 FEAT-RULE-50, `library-tls-cn-without-san`. The upstream received the GET and the client got 200 for a matching common name with no SAN |

On the laptop, x86-64-v3 builds at the same revisions ran the original
33 cases. Go passed nine demands, Rust eight and Blood nine. The extra
failures were Rust FEAT-RULE-57, `library-name-families-direct` and
`library-name-families-upstream`. Both returned 504 when IPv6 was silent
and the IPv4 listener was ready. The [Rust dialler at that revision](https://github.com/andrewesweet/spnego-proxy/blob/76211876507f632930f66afe7fd51e59def700a0/ports/rust/src/dial.rs#L228-L233)
gives one timeout to the entire address slice. The observed timeout is
consistent with the first address consuming that allowance.

The case swaps the listening and silent families. It requires a marker
from the listener and allows either order. The `dial-first` control now
tries addresses sequentially, with about two seconds per address out
of four. The case stops timing at TCP acceptance, before a subsequent
token wait. A late upstream acceptance with an unknown dial start is
unmeasured.

For the unsupported service list all three sent one proof and received
one grant across two requests. A second unsupported name gave the same
first-login result. A successful login is allowed. The second request
tests reuse with the breaker still closed at threshold ten. At one the
first refusal must still identify the local problem in the log.

Blood's [TLS adapter](../../ports/blood/tls.blood#L118) calls OpenSSL
directly through `SSL_set1_host`. It leaves the hostname flags at their
defaults. [OpenSSL's documented default](https://docs.openssl.org/3.0/man3/X509_check_host/#description)
considers the subject when there is no matching type of SAN. That explains
the observed acceptance without involving a Blood standard library verifier.
