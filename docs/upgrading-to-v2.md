# Upgrading from v1.3.11 to v2.0.0

Start with a copy of your service command. Check the startup conditions below, then update clients and alerts that assume every Kerberos failure returns 502. Before a rolling restart, make sure clients can handle both versions.

The comparison below uses v1.3.11 as the baseline. A change that has already shipped in a later 1.3.x patch needs no second migration. All 25 existing flags keep their names and declared defaults. Four new flags introduce three limits. [Verification and test changes](v2-verification.md) describes the comparison on contract v2.3.3 and the release checks on v2.3.4. Rule names in this guide identify the relevant behaviour. Limits and configuration choices are product policy unless an RFC is cited.

## Check startup first

Earlier versions accepted some unusable settings, sometimes failing only on the first request. In v2 invalid settings in these areas stop startup with status 1. Correct them before deploying. No switch restores the previous interpretation.

| Check | Earlier behaviour | Required action and reason |
| --- | --- | --- |
| Durations | Negative values could disable a timer or expire it immediately. | Use non-negative values. Keep `-cb-timeout` and `-password-pause` strictly positive. HTTP-10 prevents accidental changes of timeout policy. |
| Password limits | There was no password pause setting. | Choose `-password-tries` between 0 and 4294967295 and a positive `-password-pause`, even when the cap is off (BREAKER-15). |
| CONNECT ports | An explicitly empty `-connect-ports` list allowed any port. | Omit the option for 443, give a comma-separated list or explicitly use `-connect-ports '*'` for unrestricted ports. HTTP-2 and TUNNEL-3 make the choice explicit (RFC 9110 §9.3.6). |
| Password file | Only the first 4096 bytes were read. | Keep the entire file within 4096 bytes, including the line ending. Remove group and other permissions and keep the file readable after startup. FEAT-AUTH-4 prevents a truncated login. |
| Kerberos request types | Empty or unsupported encryption lists could reach the KDC. | Check both `default_tkt_enctypes` and `default_tgs_enctypes`. The proxy now checks both lists before opening the password file or prompting. Each needs at least one supported type. Separate names with spaces. `permitted_enctypes` alone does not set either list. LIBRARY-5, RFC 4120 §5.4.1. |

A malformed flag or duration still exits with status 2. A bad `-allowed-ips` entry still exits with status 1. An empty allowlist on a non-loopback listener now logs one warning, including on wildcard binds. The listener still starts. Bind to loopback or provide an allowlist to avoid the warning (HTTP-11).

## Decide how long clients can wait

| Limit | v1.3.11 | v2 and operator action |
| --- | --- | --- |
| Waiting for a response | No separate limit. | `-response-timeout 5m` limits each wait for the next response bytes on both routes, including a CONNECT answer. Upload time and client back-pressure do not count. Before the final head a timeout can yield 504. During a body it ends the transfer. For the old unlimited wait set `-response-timeout 0` for ordinary requests. CONNECT also needs `-tunnel-setup-timeout 0` (FEAT-LIMITS-4, RFC 9110 §15.6.5). |
| Setting up CONNECT | No total setup limit. | `-tunnel-setup-timeout 10m` runs from admission through authentication, connection and the upstream answer. A timeout returns 504 with the failed step in `Proxy-Status`. Set `-tunnel-setup-timeout 0` to remove this limit. Other timers still apply (TUNNEL-6). |
| Unconfirmed password attempts | No separate cap across different password values. | Password logins pause after `-password-tries 4` proofs without confirmation. The default pause is `-password-pause 17m`. A KDC error 37 (clock skew) in reply to a proof counts. After four such replies, correcting the clock still leaves up to 17 minutes to wait. A ticket rejected locally for skew after the KDC accepted the proof costs no try. Choose limits for the account policy and the number of processes. `-password-tries 0` disables this cap. Values above 4294967295 or below zero fail at startup (BREAKER-15). |
| Waiting for a request | A silent read timeout could produce 400. A zero duration set an immediate deadline. | Silence now closes without an answer. An incomplete head gets 408. The 30 s timer covers the whole head. `-read-timeout 0` disables it. Use a positive duration to bound idle clients. There is no switch for the old error (HTTP-5, HTTP-10, RFC 9110 §15.5.9). |

The earliest applicable deadline wins. With default settings a silent upstream after CONNECT normally triggers the five-minute response limit first. That gives 504 `connection_read_timeout`. If the total setup limit expires while waiting for that answer, the proxy returns 504 `http_response_timeout`. Read the body for the flag and step. See the [setup steps](../README.md#tunnel-setup-timeout).

For an established tunnel, `-idle-timeout` still defaults to five minutes. It also limits a blocked write. Set it to zero to disable both limits. The [flag table](../README.md#flags) lists the defaults.

## Update Kerberos error handling

v1.3.11 commonly returned 502 when it could not get a token. In v2, use the status and `Proxy-Status` together. A failed credential lookup is local to the proxy. The upstream has not necessarily received a request. There is no flag for the old mapping (BREAKER-13 and BREAKER-14, RFC 9110 §§10.2.3 and 15.6, RFC 9209 §2).

| Client sees | What to do |
| --- | --- |
| 500 `proxy_configuration_error` | Check the password, file access, login principal, service principal and realm. A missing or rejected password without a usable ticket, an unknown principal or an expired password can require intervention. No `Retry-After` is sent. |
| 503 `proxy_internal_error` | Wait at least the number of seconds in `Retry-After`. The KDC may be unavailable, a pause or breaker may be active, or the native cache failure may be ambiguous. While the breaker is open, no TGT is held and no password was rejected, a password file that does not answer within 10 ms also gives this status. |
| 502 after upstream 407 | Check the proxy service principal and the upstream authentication policy. The proxy handles the challenge. It never repeats a plain request. For CONNECT it can make one fresh attempt. Inspect `proxy_internal_error` and `received-status=407` instead of expecting a challenge (BREAKER-16, TUNNEL-7, RFC 9110 §11.7). |

With the breaker open and no usable TGT, the proxy reads the password file for up to 10 ms. A missing or empty file gives 500. After a rejected password, a changed value gives 503 until the breaker admits a login. A still rejected or unavailable value gives 500, including if the read takes longer. A later request can detect the correction. During a password pause without a usable TGT, the same 10 ms limit applies when checking whether to return 500 for an unavailable or rejected password or 503 for the pause (BREAKER-1, BREAKER-13 and BREAKER-15).

### Ticket acquisition and renewal

- Requests previously queued behind separate token calls. They now share an outstanding acquisition with a 30 s budget. A client leaving does not cancel it for others. One failed attempt adds one failure. Successful requests still receive distinct authenticators. Adjust `-cb-threshold` and `-cb-timeout` for the shared count. Neither flag restores per-client counting (BREAKER-1 to BREAKER-4 and BREAKER-8, RFC 4120 §3.2).
- Password mode still contacts the KDC on demand and starts refreshing the granting ticket in its final sixth of life. Previously a failed refresh could block the request. The proxy can now continue using a valid service ticket during refresh or after a failed refresh. Keep the password file available for refresh. An upstream 407 to a request that carried a token can trigger one refresh per `-cb-timeout`. Avoid relying on background renewal or a restart to clear errors (BREAKER-6 and BREAKER-7, RFC 4120 §§3.1 and 3.3).
- The proxy used to check the file at login. It now checks again before sending a proof. Each read after startup has at most five seconds within the 30-second attempt. A pipe can wait for a writer at startup. Later reads wait within the read deadline for data and for the writer to close the pipe. Supply a fresh value for each read. A timeout discards partial input. An empty regular file is unavailable immediately. Replacing the pipe with a readable file restores access on the next read. It still stops using a rejected value until the value changes. A lost reply counts towards the pause. Sending a proof adds one to the count. Acceptance by the KDC subtracts that one, even if the proxy later rejects the ticket. Earlier unconfirmed proofs remain. The pause blocks password logins only. Cached tickets remain usable. Replacing a password file with the same value does not clear a rejection. Counts are per process and lost at restart (BREAKER-5 and BREAKER-15).
- In password mode, omitting `-password-file` prompts only on a terminal. With non-terminal stdin, supply a file. The default service principal is `HTTP/<proxy-host>`, including on macOS with `-user`. Native macOS GSS uses `HTTP@<proxy-host>`. Password files, proof limits and pause settings have no role in native authentication. The CLI still validates the numeric flags.
- On macOS the native provider used to probe credentials at startup. Now the first request triggers the lookup. Check the service account with `klist` and refresh with `kinit` when needed. A successful start alone says nothing about ticket availability. A stuck native GSS call blocks new logins until it returns. Waiting requests get 503 at the 30-second deadline. This timeout does not count towards the breaker. An indeterminate cache failure gives the temporary response above (FEAT-AUTH-10, BREAKER-6 and BREAKER-13).

There is no compatibility flag for the previous ticket lifecycle or startup probe.

### Check the network and realm configuration

| Area | Change and action |
| --- | --- |
| KDC selection | The former library-driven exchange now uses TCP with one attempt budget. Allow TCP access to the listed KDCs. With no list, set `dns_lookup_kdc = true` to enable discovery and check the TCP SRV records and their priorities. An unreachable or silent KDC can give way to another before a password proof is sent. A lost proof reply does not cause a resend (BREAKER-4, LIBRARY-4, RFC 4120 §7.2). |
| Time and realm | The old service-ticket path could accept a start time beyond the configured skew. Both login and service replies now respect `clockskew` and expiry. Synchronise clocks. Host mapping in `[domain_realm]` is case-insensitive and uses an exact host before the longest matching suffix. Verify the service realm separately from `-realm` (LIBRARY-6 and LIBRARY-7, RFC 4120 §§3.1.5 and 3.3.4). |
| DNS and TCP | A short deadline could expire before the other address family had a turn. Both routes now stagger attempts by 250 ms normally, or a quarter of a short remaining budget with a 10 ms floor. DNS uses part of the same budget. Increase `-dial-timeout` if lookup is slow. Zero removes the dial limit (LIBRARY-8, RFC 8305 §5). |
| TLS | Earlier error reporting could group a certificate or handshake problem with a refused connection. Check the reported TLS cause. Use the correct DNS name or IP and a complete trust bundle. `-upstream-ca` replaces the default roots. A trusted issuing CA suffices. Partial wildcards do not match. No revocation lookup is promised (LIBRARY-1 to LIBRARY-3, RFC 9525 §6). |

No switch restores the previous selection, validation or error classification.

## Update HTTP clients and monitoring

There is no switch to restore the old parsing, forwarding or error responses. Test clients that compare a complete status line, header block or error body. Prefer the numeric status and structured `Proxy-Status` fields.

| Area | v1.3.11 | v2 and action |
| --- | --- | --- |
| Request syntax | Some malformed requests were accepted or had fields dropped. A leading empty line could be rejected. | Use HTTP/1.x with CRLF on every head line. The proxy rejects HTTP/2 requests with 400 (STD-M1 and STD-M2). One preceding empty CRLF is allowed. Remove spaces before header colons. Include exactly one valid `Host` on HTTP/1.1, including absolute URLs and CONNECT. A bad head gets 400 and closes, including on reuse (STD-C8, STD-E10, HTTP-4, RFC 9112 §§2.2, 3.2 and 5.1). |
| Request targets | The proxy accepted targets such as `http:u:pass@host/`, `u:pass@host` and `http:///u:pass@host/` and could forward them on GET. | These forms now get 400 before forwarding or a local reply. Use an absolute URL with a host or a path starting with `/`. Reserve `*` for OPTIONS and `host:port` for CONNECT. Paths starting with `//` remain paths, even when they contain `@` (HTTP-15, RFC 9112 §3.2). |
| Sizes and framing | There was no equivalent 1 MiB head limit. The proxy could choose a framing field and continue. | Keep the request line and fields, including the final CRLF, within 1 MiB. A long request line gets 414 and a long head gets 431. Send a valid length or transfer coding. A request carrying both gets 400 and closes. HTTP/1.0 requests with any `Transfer-Encoding` also get 400 and close (HTTP-1, HTTP-3, STD-E5, RFC 9112 §§6.1 and 6.3, RFC 6585 §5). |
| Via | Entries used the long form, such as `HTTP/1.1 name`. | Parse the numeric version followed by the pseudonym. For example, an HTTP/1.2 request gets `1.2 name`. Via records the version received on each hop, even when the outgoing response uses HTTP/1.1. Earlier entries remain in order. HTTP/1.0 clients must reconnect after the answer (HTTP-9, RFC 9110 §7.6.3). |
| Forwarding | Earlier host and protocol values could survive. A missing User-Agent could acquire a Go default. | Both `-forwarded` and `-x-forwarded-for` apply only to the upstream route. With `-x-forwarded-for` the proxy appends the client address and replaces the scheme and host with one value each. Omit the flag to disable this feature. Expect no invented User-Agent. Connection-specific fields and named trailers end at the hop (HTTP-12, STD-B1, RFC 9110 §§7.6.1 and 10.1.5). |
| TRACE and OPTIONS | A local terminal TRACE could return an empty body. | TRACE at `Max-Forwards: 0` echoes a screened request as `message/http`. The proxy omits user information from the authority of the target URL. Keep secrets out of paths, queries and unfiltered fields, which remain visible. OPTIONS stays empty (HTTP-13, RFC 9110 §§7.6.2 and 9.3.8). |
| Local errors | Errors typically ended the client connection. A HEAD error could carry a body. | HEAD errors have no body. Reuse is possible for a complete valid HTTP/1.1 request if no response bytes have been sent and neither side requested closure. Check `Connection`. CONNECT refusals, denied or excess clients and incomplete requests still close (HTTP-14, RFC 9110 §9.3.2 and RFC 9112 §9.3). |
| Response handling | Malformed responses could cause a silent close, especially on direct routes. The proxy could pass through the server version and omit Date. | Expect HTTP/1.1 and a Date where required. The proxy removes `Proxy-Authentication-Info` from upstream responses. A space before a response field colon is removed. Bare LF is accepted on response heads and CRLF is sent. Invalid headers or lengths, unsupported 101 upgrades and HTTP/1.0 transfer coding yield 502. A silent server close is classified separately. Update direct-route diagnostics to refer to the target (HTTP-4, HTTP-6, HTTP-7, STD-C6, STD-C10, STD-I5, STD-J2, RFC 9112 §§2.3, 5.1 and 6.1). |

### Adapt error and log parsers

The old generic dial and relay failures now have separate error types (HTTP-6, HTTP-7, TUNNEL-6, RFC 9209 §2.3). Match the status and the proxy's own `Proxy-Status` member together.

| HTTP status | Error type and meaning |
| --- | --- |
| 400, 408, 414, 431 | `http_request_error` for a malformed request, a partial request at timeout, an overlong request line or an oversized head respectively |
| 403 | `http_request_denied` for a client or port outside policy |
| 500 | `proxy_configuration_error` for a local credential or principal problem |
| 502 | `dns_error`, `destination_ip_unroutable`, `connection_refused`, `connection_terminated`, `tls_certificate_error`, `tls_alert_received`, `tls_protocol_error`, `http_protocol_error` or `proxy_loop_detected`. Rejected upstream authentication gives `proxy_internal_error` with `received-status=407` |
| 503 | `proxy_internal_error` with `Retry-After` for a temporary credential failure, or `proxy_internal_response` without it when full |
| 504 | `dns_timeout`, `connection_timeout`, `connection_write_timeout`, `connection_read_timeout`, `http_response_timeout` or `proxy_internal_error` for a CONNECT token wait |

- Look for `dns_error`, `dns_timeout` and `destination_ip_unroutable` before treating a failed connection as a refusal.
- Distinguish `tls_certificate_error`, `tls_alert_received` and `tls_protocol_error`. Check the trust bundle before changing TLS policy.
- An unanswered exchange can give `connection_terminated`. Invalid server responses give `http_protocol_error`. For a response with both a transfer coding and a length, the proxy removes the length and logs a warning with the direction and action (STD-E1, RFC 9112 §6.3).
- On a 504 during CONNECT setup, use the [step table](../README.md#tunnel-setup-timeout). A wait for a credential can give `proxy_internal_error` without the retry advice of a 503.

Logs now omit user information from the authority of a request URL. Paths and queries remain visible. Keep secrets out of both. A malformed request can produce a short diagnostic without the original input (RFC 9110 §4.2.4).

The log format and destination remain unchanged. Update parsers that match messages or levels.

| Event | v1.3.11 | v2 |
| --- | --- | --- |
| Native macOS startup | WARN on initial credential failure with a second warning about `kinit` | Both warnings are gone. Monitor the first request for credential failures. |
| Listener and requests | No dedicated warnings for these checks | WARN for an unrestricted listener, `request is not HTTP/1.x` or `whitespace in a request field name` |
| Request with both framing fields | WARN `TE/CL conflict resolved` | ERROR `failed to read request` and 400. The response conflict still logs WARN. |
| Upstream response | Generic relay and parse errors | ERROR for a response timeout, TLS error, malformed header, invalid length, unexpected upgrade or rejected authentication. A lost connection or unparseable response logs WARN. Match `error_type`. |
| Tunnel | Separate direction logs and a distinct direct CONNECT message | Both routes use DEBUG `CONNECT tunnel established` with `target`. Count one INFO `tunnel closed` per tunnel. Use `reason`, `bytes_up` and `bytes_down`. |
| Direct HTTP | Separate DEBUG lines for an idle shutdown and the end of a no-proxy loop | Match the common DEBUG messages `shutdown, closing idle connection` and `keep-alive loop ended`. A valid CONNECT after GET no longer logs the pipelining warning. |

Monitor breaker transitions and password rejection and recovery events (FEAT-LOG-5 and FEAT-LOG-6).

## Check CONNECT and shutdown

- **Admission.** Older handling compared port spellings and could refuse a valid CONNECT after a direct GET. Use a valid `host:port` with a decimal port from 1 to 65535. `0443` and `443` denote the same port. Omit content or send a single zero length. Bad requests get 400 before the port policy runs. A disallowed port gets 403. A new CONNECT gets a fresh route and connection. The proxy holds up to 1 MiB of early client data until agreement (HTTP-8, TUNNEL-1 to TUNNEL-4, RFC 9110 §9.3.6).
- **Agreement.** Earlier upstream success responses lost fields other than Via and an invalid body length could prevent the tunnel opening. On upstream success the proxy now keeps end-to-end fields, including unknown names and separate repeated lines in their original order. It appends its own Via, adds Date if absent and removes hop-by-hop, proxy authentication and framing fields. A direct CONNECT still gets a local reply with Via. Start consuming tunnel bytes immediately after the empty line. On an upstream refusal, read the body and the last `Proxy-Status` member with `received-status`. For HTTP/1.1 clients, a refusal body previously delimited by connection close now uses chunked framing. Check for the final chunk. Discard an incomplete refusal. The proxy drains the client connection for up to five seconds after a complete refusal and processes no further requests (TUNNEL-4 to TUNNEL-9, RFC 9110 §§5.1, 5.3, 6.6.1 and 9.3.6, RFC 9209 §2.1).
- **Capacity.** The default remains 512 active clients. Excess clients previously waited in the listen queue. Up to 64 extra clients can now wait for admission or a refusal. Each gets a place within three seconds or a 503 `proxy_internal_response` with an empty body and a close. There is no `Retry-After` for this response. Clients outside `-allowed-ips` get an immediate 403 even at capacity. Further clients can still wait in the listen queue. Budget descriptors for those clients as well as server connections. Back off on 503. `-max-conns 0` removes the limit, with no switch for the old queuing policy (TUNNEL-19, RFC 9110 §15.6.4).
- **Transfer.** A stalled peer or shutdown could previously leave work outstanding or make a truncated exchange look complete. The proxy now bounds pending relay data to 1 MiB per direction and the final drain to five seconds. Treat a reset as an interrupted transfer. Plain TCP and TLS 1.3 permit a reverse reply after half-close. With TLS 1.2 the proxy waits for the server to finish and replies to its close notification. It cannot signal the end of the client upload separately. Prefer TLS 1.3 if a target waits for upload EOF. TCP probes apply to both connections for ordinary HTTP as well as CONNECT. `-keepalive 0` disables them (TUNNEL-11 to TUNNEL-18, RFC 8446 §6.1).
- **TLS closure.** If a TLS upstream closes TCP without sending `close_notify`, v1.3.11 gave the client a clean end. In v2 the client receives the available bytes followed by a reset. This applies to tunnels and HTTP responses delimited by connection close. Look for `remote_aborted` in the tunnel log. Check that the upstream sends the TLS closure alert before closing TCP.
- **Shutdown.** Signal handling now starts before the listener becomes visible. The proxy stops admitting work, closes idle sessions and waits for active transfers within `-drain-timeout`. At expiry the remaining connections are cut. Allow for this in the service manager. Zero stops immediately. There is no switch for the former timing (TUNNEL-17).
- **Logs.** Previously the two copy directions logged separately. Expect one INFO `tunnel closed` summary per opened tunnel with endpoints, reason and byte counts. A direct tunnel omits `upstream_addr`. Update dashboards to distinguish idle and write timeouts, aborts, shutdown and completion. The counts measure bytes passed to the next connection. The application may have read fewer bytes. There is no switch for the previous event set (TUNNEL-20, FEAT-LOG-4).

For validation details see [the release checks](v2-verification.md).
