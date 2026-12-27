# Version one cases against the round two rules

This is a reading of every row of [the differences](../spec/DIFFERENCES.md).
It compares the earlier demands with the cases at `contract/v2.1` and
records the corrections here. The names below are case IDs. A star
matches any part of an ID. A catalogue ID includes all its
cases, including aliases. The native demands are listed separately.
A case can agree with a rule and cover only part of it. The last column
distinguishes those gaps from a check that asked for the wrong behaviour.

## Authentication and tunnels

| Rule | Earlier cases and related checks | Finding |
| --- | --- | --- |
| BREAKER-8 | `breaker-open`, `breaker-probe*`, `breaker-concurrent-*`, `auth-lockout-*`, `auth-non-preauth-retried`, `errors-breaker-open-body`, `log-5-breaker-states` | Refusals leave the count alone. FEAT-RULE-10 tests this after two failures. Removed its obsolete claim that FEAT-BREAKER-1 still counted refusals. |
| TUNNEL-14 | `d2-*`, `tunnel-half-close*`, `tls-tunnel-half-close*`, `tls-tunnel-stalled-reader*`, `tunnel-idle-timeout`, `tunnel-stalled-reader` | The ordinary EOF exchange in STD-D2.2 uses plain TCP. Said so explicitly. Version 2.1 corrected both paced TLS cases. The stalled reader checks a cut, not a clean end. |
| BREAKER-11 | STD-B1, STD-B2, STD-K4, FEAT-KEEPALIVE-2, `auth-token-valid`, `auth-get-connect-tokens`, `tunnel-4-*`, `auth-cached-ticket-*`, `breaker-*-success*`, `b3-2-*` | A later plain request on an authenticated connection carries no token. Every upstream CONNECT carries one. Clarified BREAKER-6, 10, 11, 12 and 16. Five cases now check the authenticator time. Repeating a time tests the consequence of a clock step. It does not move the clock. |
| BREAKER-2 | `breaker-*`, `errors-breaker-open-body`, `auth-lockout-corrected-file`, `log-5-breaker-states` | The delayed burst shares one attempt. A successful probe can release many callers with distinct tokens. FEAT-RULE-30 also tests the wait limit. |
| BREAKER-15 | `auth-password-file`, `auth-lockout-*`, `auth-non-preauth-retried`, `breaker-*` | The earlier tests use a small number of proofs or turn the limit off. FEAT-AUTH-6 now distinguishes the mark from the proof count. Changing a file cannot erase either. FEAT-RULE-31 checks the independent limit. |
| BREAKER-6 (e) | `auth-cached-ticket-reuse`, `auth-cached-ticket-refresh` | The second case accepts renewal or login. FEAT-AUTH-8 still required a new AS exchange. Corrected it. FEAT-RULE-34 checks that traffic using a held ticket does not wait. |
| BREAKER-6 (a) | `auth-*`, `cli-spn-infer-normalize`, `cli-config-*`, `cli-user-*`, `cli-realm-*`, `cli-password-file-missing`, `cli-provider-error`, `log-2-*`, `log-5-*`, `noproxy-*-no-kerberos` | Only FEAT-AUTH-10 required a startup credential probe. Removed it. Reading configuration, logging the SPN and prompting locally require no KDC. FEAT-RULE-33 observes silence before a request and after the refresh point. |
| TUNNEL-7 and BREAKER-16 | `b3-*`, `b2-*`, `d1-*`, `d7-*`, `f2-5-*`, `k4-*`, `keepalive-2-*`, `limits-4-never-answers-connect`, `tunnel-4-*`, `auth-get-connect-tokens` | Version 2.1 corrected STD-B3.2. A 403, a 103 followed by a 403 and silence do not authorise a retry. Only the first CONNECT always needs a new connection. Clarified STD-D1 and FEAT-TUNNEL-4. A reset after the 407 head may precede the script's half-close. The next step still checks for extra bytes. |
| TUNNEL-9 | `d7-upstream-connect-rejected`, `f2-5-connect-interim-reject`, `b3-proxy-authenticate-not-forwarded`, `structured-fields-proxy-status` | The legacy refusal checks the response and Via. FEAT-RULE-5 and 48 check a cut, the retained members and the last received status. A local 502 after a 407 is a different case. |
| TUNNEL-15 to 17 | `tunnel-1-*`, `tunnel-idle-timeout`, `tunnel-stalled-reader`, `tls-tunnel-stalled-reader*`, `tunnel-5-memory`, `limits-4-tunnel-silence`, `shutdown-*` | Closing both connections is consistent with a reset. Some older checks cannot tell FIN from reset. FEAT-RULE-6 and 40 to 42 cover the cut and drain. |
| TUNNEL-6 setup limit | `limits-4-*`, `d6-payload-gating`, `f2-5-*`, `tls-handshake-timeout`, `l2-dial-timeout` | Response, dial and handshake timeouts retain their own causes. FEAT-RULE-43 adds the overall limit across interim answers and a challenge. |
| TUNNEL-17 admission | `shutdown-*`, `keepalive-4-shutdown-idle`, `log-7-shutdown-events` | The older idle, busy, buffered and deadline cases do not forbid an admitted CONNECT finishing. FEAT-RULE-7 and 42 exercise it. |
| TUNNEL-20 | FEAT-LOG-1 to 8, `tunnel-idle-timeout` | Keep the directional DEBUG message in FEAT-LOG-4. Only the whole message `tunnel closed` counts for the INFO summary. The recorder and FEAT-RULE-45 already use equality. The DEBUG case now also screens for payload and header fields. |
| TUNNEL-19 | `max-conns`, `allowlist-*`, `errors-15-*`, `limits-6-*`, `limits-7-*`, `cli-max-conns-default`, `errors-1-place` | A short wait for a free place remains legal. FEAT-RULE-44 checks the three-second bound, the queue, half-closed tunnels and denial while full. |
| BREAKER-13 | `auth-credential-body`, `auth-lockout-*`, `auth-non-preauth-retried`, `breaker-*`, `errors-credential-body`, `errors-negotiation-body`, `errors-breaker-open-body`, `errors-1-*`, `b3-2-*` | Configuration errors and temporary failures follow the 500 and 503 rows. The 407 refusal remains 502. The native classifier checks the mark. It cannot decide a wire status. |
| TUNNEL-6 TLS | `tls-upstream-modes`, `tls-bad-name*`, `tls-below-1-2-refused`, `tls-handshake-timeout`, `tls-insecure-warning`, `errors-connection-refused-body` | A TCP refusal and a timed out handshake keep their own causes. FEAT-RULE-24 to 29 test each TLS error type on both methods. |
| TUNNEL-6 DNS and route | `noproxy-7-*`, `upstream-refused-502`, `l2-dial-timeout`, `errors-connection-*-body`, STD-D7 | The closed port and silent dial cases still concern TCP. The name and route cases apply to both methods under HTTP-6. |

## Request and startup decisions

| Rule | Cases read | Finding |
| --- | --- | --- |
| HTTP-1 | `limits-2-*`, `limits-5-endless-client`, `errors-8-*`, `c8-*`, `k1-1-*` | The size budget covers the first head, a later CONNECT and streaming. The syntax cases stay below the limit. |
| HTTP-2 | `d4-*`, `cli-connect-ports-*`, `noproxy-4-*` | Empty and separator-only lists fail at startup. Only the explicit wildcard admits every port. |
| HTTP-3 | `e1-te-cl`, `e1-2-*`, `e4-*`, `e5-*`, `guardian-*`, `log-4-event-fields`, `rule-tunnel-2-*`, `rule-promise-tunnel-4-*` | Conflicting request framing is refused. Only the response case resolves and logs the conflict. |
| HTTP-4 | `request-bare-lf`, `response-lf-*`, `e10-*`, `k1-1-*`, `guardian-*`, `e3-response-obs-fold` | Leading empty CRLF and bare LF are different inputs. Both routes and CONNECT accept LF from the server. |
| HTTP-5 | `keepalive-3-*`, `keepalive-4-*`, `limits-2-read-timeout-streaming`, `cli-read-timeout-*`, `errors-8-*`, `shutdown-idle` | Silence gets no response. A partial request gets 408. Shutdown and a complete malformed head have distinct outcomes. |
| HTTP-6 | The three TUNNEL-6 rows above, `noproxy-7-get-*`, `tls-*`, `errors-direct-terminated`, `errors-connection-terminated` | The failure stage and route determine the type for GET and CONNECT. A response failure follows the handshake. |
| HTTP-7 | `errors-connection-*`, `errors-direct-terminated`, `noproxy-6-*`, `noproxy-7-*`, `e2-*`, `e6-*`, `l1-*`, `l2-*`, `errors-11-*`, `errors-12-*`, `errors-14-*`, STD-D7 | Direct failures name the target. Invalid Content-Length has its own text on either route. |
| HTTP-8 | `k4-*`, `errors-16-*`, `tunnel-4-*`, `keepalive-6-*`, `noproxy-3-*`, `noproxy-4-*` | The first CONNECT gets a fresh route and connection. Reusing a connection for another plain GET does not authorise using it for a tunnel. |
| HTTP-9 | `a1-*`, `a2-*`, `keepalive-7-*`, `j1-*`, `d1-*`, `d7-*`, `tunnel-4-*`, `f2-*`, `i4-*`, `i5-*` | Via uses the version received in that direction. The status line and outgoing request version are separate checks. |
| HTTP-10 | `cli-*-negative`, `cli-*-default`, `cli-bad-duration`, `cli-cb-*`, `breaker-cli-boundaries`, `limits-4-disabled`, `shutdown-*`, `tunnel-idle-timeout`, FEAT-RULE-31, 42 and 43 | Negative durations exit 1. Zero still has the meaning of the individual flag. |
| HTTP-11 | `cli-addr-*`, `cli-startup-fields`, `log-2-startup-fields`, `allowlist-*` | The warning depends on the actual listener and allowlist. Warning does not stop service. The wildcard cases need the private lab network. |
| HTTP-12 | `h1-*` to `h4-*`, `forwarded-*`, `noproxy-5-*`, `cli-forwarded-*`, `cli-xff-*` | Enabling the option replaces the scheme and host but appends the address. The direct route is separate. |
| HTTP-13 | `g1-*`, `c4-2-*`, `b1-*`, `b2-*` | The terminal TRACE case requires the screened head. OPTIONS remains local at zero. Forwarding and sanitising a non-terminal request remain separate. |
| HTTP-14 | `errors-*`, `a2-*`, `a3-*`, `b3-2-*`, `c8-*`, `d1-*`, `d4-*`, `d5-*`, `d7-*`, `e2-*`, `e4-*` to `e6-*`, `f2-*`, `i1-*`, `i2-*`, `j1-*`, `l1-*`, `l2-*`, `m1-*`, `m2-*`, `limits-4-*`, `limits-5-*`, `allowlist-2-*`, `noproxy-6-*`, `noproxy-7-*`, `guardian-*`, `structured-fields-proxy-status` and the credential refusals above | The reuse probe follows a complete persistent request. CONNECT refusals, unread content, earlier response bytes, address denial and shutdown require closure. Clarified the close announcement in FEAT-ALLOWLIST-2 and FEAT-ERRORS-16. Some older status and EOF checks, including `d5-connect-reject-closes`, cannot alone detect a missing Connection field. |

## All 17 earlier native demands

| Demands | Reading |
| --- | --- |
| FEAT-AUTH-2.native, FEAT-ERRORS-4 | The missing credential and the controlled token failure use BREAKER-13. The generic failure needs a stub. |
| FEAT-AUTH-3.native, FEAT-AUTH-5, FEAT-AUTH-9 | SPN normalisation, a local password prompt and provider cleanup do not start authentication. |
| FEAT-AUTH-7.native | Only a rejected proof marks the password. A refused KDC connection does not. Clarified the difference between classification and a public refusal. |
| FEAT-AUTH-10 | Removed the startup credential check and its warning. Kept the cache, SPN, provider log, first acquisition, error hint and close behaviour. |
| FEAT-BREAKER-3.native, FEAT-BREAKER-4.native | One shared attempt and one provider close. A stub result shared between callers is not a wire token. |
| FEAT-TUNNEL-1.native, FEAT-TUNNEL-2.native, FEAT-TLS-3.native | Progress and stalled writes still count within a record. Version 2.1 made the half-close order explicit. |
| FEAT-KEEPALIVE-6.native, FEAT-NOPROXY-1.native, FEAT-ALLOWLIST-1.native | Plain connection reuse, route matching and address matching do not override HTTP-8 or TUNNEL-19. |
| STD-N1, FEAT-TUNNEL-3 | Client-facing early data and system call counts do not decide any of these rows. |

The `go_tests` names give the history of a demand. The native runner
executes the checks in the contestant manifest. In particular the old
Go examples for a single CONNECT after 407, three burst attempts, 502
for every credential error, an empty port list and 400 on silence
describe earlier behaviour. Passing those examples cannot establish
the new wire outcomes.

## Behaviour inherited from libraries

This is a source reading of `baseline/go` with gokrb5 v8.4.4 and Go 1.26.
It covers password mode, the upstream TLS client and TCP name lookup. The proposals
below are the original audit. [Contract v2.3](LIBRARIES.md) adopts the Demand rows.

### KDC discovery

BREAKER-17 and FEAT-RULE-49 add a P1 native demand. The switch and
the precedence of listed KDCs are product choices. [RFC 4120
§7.2.2](https://www.rfc-editor.org/rfc/rfc4120.html#section-7.2.2)
requires TCP support. [Section 7.2.3.2](https://www.rfc-editor.org/rfc/rfc4120.html#section-7.2.3.2)
describes what the realm publishes. [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782.html)
requires the lowest reachable priority and recommends weighting ties.
The script accepts either order within a tie. [MIT Kerberos 1.21.3,
`place_srv_entry`](https://github.com/krb5/krb5/blob/krb5-1.21.3-final/src/lib/krb5/os/dnssrv.c#L73-L96)
orders by priority alone.

In the released Go code `dns_lookup_kdc` defaults to false. When true,
`config/hosts.go` looks up the transport requested by `client/network.go`.
A successful first exchange over UDP can therefore use only the UDP
record. The lab's usual configuration lists a server and selects TCP.
That setup cannot establish discovery behaviour.

On Linux the Go manifest has no check for FEAT-RULE-49. The native
runner reported `NOT-COVERED P1`. That is a gap in evidence. The scripted
resolver belongs to each port.

### Password mode

The provider loads the file once in `internal/proxy/auth_gokrb5.go`,
uses the supplied realm for the login and passes the same configuration
to the client that asks for a service ticket. FEAT-CLI-21 and 23 cover
the file and the login realm. The following paths are in gokrb5.

| Behaviour and evidence | Proposal |
| --- | --- |
| `messages/KDCReq.go` builds AS and TGS requests with `default_tkt_enctypes` and `default_tgs_enctypes`. `config/krb5conf.go` also parses `permitted_enctypes`, but these two request lists do not come from it. | **Demand** respect for explicit ticket and service key type lists within the library's supported policy. Report an empty intersection. **Documented freedom** for library defaults. State whether the provider enforces `permitted_enctypes`. |
| `messages/KDCRep.go` checks reply times against `clockskew` (default five minutes). FEAT-AUTH-7.native checks recovery after skew, without specifying how the setting affects acceptance. | **Demand** the configured tolerance for KDC replies. A site with synchronised clocks may deliberately tighten it. Keep the ticket end and breaker clocks separate. |
| `client/TGSExchange.go` calls `spnRealm` in `client/session.go`. `ResolveRealm` checks the exact service host and then domain suffixes. Without a match the client uses its own realm. | **Demand** explicit `[domain_realm]` mappings for the proxy host. A site can have the login and service in different realms. **Documented freedom** for the libraries' referral mechanisms. |
| `config/hosts.go` shuffles a realm's configured servers. `client/network.go` tries further addresses on transport failure. Picking one at startup loses failover. | **Demand** trying another listed KDC on connection failure within the same attempt and proof budget. **Not worth specifying** the shuffle or the delay per server. |
| `messages/KDCReq.go` uses `ticket_lifetime`. For non-zero `renew_lifetime` the AS request overwrites the requested renewal time with 48 hours. The TGS request uses the configured interval. BREAKER-6 concerns the granted lifetime. | **Documented freedom** for requested lifetimes. State which options work. **Not worth specifying** the 48-hour overwrite. |
| Password mode takes the login realm from `-realm`. In this path I found parsing but no use of `dns_lookup_realm`, `rdns` or `dns_canonicalize_hostname`. | **Not worth specifying** an unused switch. **Documented freedom** for additional library settings, subject to the existing SPN rules. |
| The same request constructors set options including `forwardable`, `proxiable`, `canonicalize` and address inclusion. `client/network.go` uses `udp_preference_limit` to choose transport. | **Documented freedom** for supported options and transport preferences. A port can be TCP only. **Not worth specifying** packet size thresholds or library-specific parsing quirks. |

### Upstream TLS and name lookup

`internal/proxy/dial.go` builds the TLS configuration and sets the upstream
host as the server name. FEAT-CLI-18 to 20, FEAT-TLS-1 and 2 and TUNNEL-6
already cover the minimum version, flags, defaults, a name mismatch and
error reporting. A rule about the error after rejection does not itself
say which certificates to reject.

| Behaviour and evidence | Proposal |
| --- | --- |
| `BuildTLSConfig` starts a fresh pool for `-upstream-ca`. An operator can restrict trust to a private bundle. | **Demand** that an explicit bundle replaces the default roots and accepts more than one CA. **Documented freedom** for the platform source of the default roots. |
| [Go's TLS client](https://github.com/golang/go/blob/go1.26.0/src/crypto/tls/handshake_client.go#L1099-L1186) uses [X.509 verification](https://github.com/golang/go/blob/go1.26.0/src/crypto/x509/verify.go#L537-L624) for the chain, time and server use. `VerifyHostname` matches a DNS name or an IP address to the corresponding subject alternative name. A common name alone does not suffice. Go’s verifier performs no revocation check. TUNNEL-6 classifies a rejection if one occurs. | **Demand** a trusted chain valid for server use at the time, and the correct identity. Include an intermediate, a certificate for client use only, a DNS wildcard covering one label and an IP literal. **Documented freedom** for platform revocation policy. |
| `crypto/tls/handshake_client.go` sends the DNS host in SNI and omits SNI for IP literals. Virtual hosts may present a different certificate without it. | **Demand** DNS SNI even when the certificate check is disabled, and no SNI for IP literals. **Not worth specifying** the TLS library's handshake layout. |
| Both `dialUpstream` and `dialDirect` use [Go's TCP dialler](https://github.com/golang/go/blob/go1.26.0/src/net/dial.go#L655-L760). Resolution and attempts at several returned addresses share a timeout. A working second address or other address family can save the request. | **Demand** narrowing the address choice allowed by TUNNEL-6 and HTTP-6 to provide fallback after an immediate failure and a chance for the other family within the same deadline. **Not worth specifying** address order, parallelism or the exact head start. |
| The Unix resolver in `net/dnsclient_unix.go` consults local host entries and can try search domains for short names. An absolute name ending in a dot avoids the search list. This is separate from matching `-noproxy` against the request host. | **Demand** support for local host entries, short names and absolute names through the configured resolver. Start with a successful `localhost` dial on each route. **Documented freedom** for native or built-in resolution, cache policy and local resolver order. |

## Controls

- `keepalive-2-open-breaker` checks that a later GET on the authenticated
  connection succeeds even after ticket expiry and a failed login on
  another session. The breaker models start at the need for a token.
  `lab trace` opens a new connection for each GET. Neither exercises reuse.
- Before the change, `repeat-time` passed `auth-get-connect-tokens`,
  `tunnel-4-get-connect-tokens`, `auth-cached-ticket-reuse`,
  `breaker-concurrent-probe-success` and `breaker-probe-success-concurrent`.
  The two probe names run the same case. The tokens differed in bytes. All five corrected cases reject the repeated time.
- An upstream reset after the 407 head reproduced a failure in
  `half_close`. The regression passed 20 repeats after the correction.
  Only an already disconnected socket followed by `expect_closed`
  gets this treatment.
- The direct idle log case passed on the first-round Go binary. A
  synthetic DEBUG line containing the upload marker failed the privacy
  check and did not add a second INFO summary.
- On Linux `lab native -c go` reported `NOT-COVERED P2 FEAT-AUTH-10`
  and exited zero. All eight P0 checks passed. The macOS provider
  was not exercised. No other entry in the earlier catalogue required
  a login, credential probe or KDC lookup at startup on any platform.
