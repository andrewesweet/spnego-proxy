# Lab mutants: does the conformance contract catch broken proxies?

MEASURED on 2026-12-26 with `LAB_NO_LOCK=1 lab mutants` (Go 1.27.5, release
builds, conformance `-jobs 2`, three mutants at a time, scratch copies from
`git archive HEAD`). Baseline unmodified Go had 18 failing catalogue ids in
the reported run (known Go deviations plus the timing-sensitive
`FEAT-ERRORS-9`, which PASSed on an earlier run and FAILed consistently on a
quiet host); a newly failed id is a mutant FAIL where baseline PASSed.
Unexpected failures are re-run against both binaries before being counted.
Byte blocks below use `\r\n` (CR LF) and `\n` (LF) escapes.

First run: **14 CAUGHT, 2 MISSED, 0 MISATTRIBUTED**. The two misses were holes in the
contract. The cases `breaker-probe-concurrent` and `allowlist-2-denied-before-reading` close
them. A full rerun later the same day caught **16 of 16**. The table and the proofs below record
the first run.

`17-reads-on-for-ever` came later. It was built by hand and run against `FEAT-LIMITS-5` alone, on a
busy host: caught in 6 of 6 runs, with the unmodified Go build passing 6 of 6.

Before the freeze, on 5dea4c2 (Go 7e65651) and a busy host: **18 of 18 CAUGHT**, each by an expected
id, in 20 minutes. The unmodified build failed one id, `STD-C10`, whose new case Go met later in
712c7a2. Nine mutants also broke other ids, such as `STD-E1` and `STD-E8` for the chunk framing; each
extra failure came back on a rerun of the mutant and not on the unmodified build.

| Mutant | Expected catalogue ids | Newly failed ids | Verdict |
|---|---|---|---|
| `01-connect-port-allowlist` | STD-D4 FEAT-ERRORS-13 STD-D5 STD-K4 FEAT-NOPROXY-4 | FEAT-ERRORS-13 STD-D5 STD-K4 | CAUGHT |
| `02-client-proxy-authorization-forwarded` | STD-B2 FEAT-KEEPALIVE-2 STD-K4 | FEAT-KEEPALIVE-2 STD-B2 STD-K4 | CAUGHT |
| `03-proxy-authenticate-leaked` | STD-B3.wire | STD-B3.wire | CAUGHT |
| `04-chunk-framing` | STD-E7 | STD-E7 | CAUGHT |
| `05-duplicate-content-length` | STD-E5 | STD-E5 | CAUGHT |
| `06-response-splitting-octets` | STD-E6 FEAT-ERRORS-12 | FEAT-ERRORS-12 | CAUGHT |
| `07-interim-1xx` | STD-F2 STD-F2.2 STD-F2.3 STD-F2.4 STD-F2.5 | STD-F2 STD-F2.2 STD-F2.3 STD-F2.4 STD-F2.5 | CAUGHT |
| `08-http10-persistence` | STD-I1 FEAT-KEEPALIVE-5 FEAT-KEEPALIVE-7 | FEAT-KEEPALIVE-5 FEAT-KEEPALIVE-7 STD-I1 | CAUGHT |
| `09-direct-second-host` | STD-K4.2 FEAT-KEEPALIVE-6.wire FEAT-NOPROXY-1.wire FEAT-NOPROXY-3 | FEAT-KEEPALIVE-6.wire FEAT-NOPROXY-1.wire FEAT-NOPROXY-3 STD-K4.2 | CAUGHT |
| `10-breaker-threshold-off-by-one` | FEAT-BREAKER-1.wire FEAT-ERRORS-7 | FEAT-BREAKER-1.wire FEAT-ERRORS-7 | CAUGHT |
| `11-login-retried-after-rejected-password` | FEAT-AUTH-6 FEAT-LOG-6 | FEAT-AUTH-6 FEAT-LOG-6 | CAUGHT |
| `12-half-open-admits-two` | FEAT-BREAKER-2.wire FEAT-BREAKER-3.wire | none | **MISSED** |
| `13-idle-timeout-per-direction` | FEAT-TUNNEL-1.wire | FEAT-TUNNEL-1.wire | CAUGHT |
| `14-drain-cuts-busy` | FEAT-SHUTDOWN-2 | FEAT-SHUTDOWN-2 | CAUGHT |
| `15-allowlist-checked-after-reading` | FEAT-ALLOWLIST-2 | none | **MISSED** |
| `16-tls-name-not-verified` | FEAT-TLS-1 FEAT-TLS-2 | FEAT-TLS-1 FEAT-TLS-2 | CAUGHT |

## The patches fitted to the Go port of 29 December

The Go port of `cc7101b` moved much of the code that the patches change, so all of them were fitted again. The
fault of each is the same. `06` replaces control octets by spaces one step earlier, because the Go library
now refuses them itself. The patches have no context lines now, and each hunk replaces lines that occur once
in their file.

MEASURED on 2026-12-29 with `LAB_NO_LOCK=1 lab mutants` on a busy host, built with `GOAMD64=v2`: **18 of 18
CAUGHT**, each by an expected id. The unmodified build failed no id. A time limit stopped the first run after
12 mutants. The other six ran by themselves, with a baseline of their own.

| Mutant | Expected ids that newly failed | Other ids that newly failed |
|---|---|---|
| `01-connect-port-allowlist` | FEAT-ERRORS-13 FEAT-NOPROXY-4 STD-D4 STD-D5 STD-K4 | FEAT-ERRORS-16 FEAT-RULE-48 STD-A3 |
| `02-client-proxy-authorization-forwarded` | FEAT-KEEPALIVE-2 STD-B2 STD-K4 | none |
| `03-proxy-authenticate-leaked` | STD-B3.wire | FEAT-RULE-19 |
| `04-chunk-framing` | STD-E7 | FEAT-ERRORS-1 STD-E8 STD-F2.3 |
| `05-duplicate-content-length` | STD-E5 | FEAT-ERRORS-1 FEAT-KEEPALIVE-3 |
| `06-response-splitting-octets` | FEAT-ERRORS-12 STD-E6 | FEAT-LOG-4 STD-E11 |
| `07-interim-1xx` | STD-F2 STD-F2.2 STD-F2.3 STD-F2.4 STD-F2.5 | FEAT-ERRORS-1 FEAT-LIMITS-4 FEAT-RULE-22 FEAT-RULE-43 FEAT-RULE-63 STD-A1.2 STD-C10 STD-E11 |
| `08-http10-persistence` | FEAT-KEEPALIVE-5 FEAT-KEEPALIVE-7 STD-I1 | none |
| `09-direct-second-host` | FEAT-KEEPALIVE-6.wire FEAT-NOPROXY-1.wire STD-K4.2 | FEAT-NOPROXY-5 |
| `10-breaker-threshold-off-by-one` | FEAT-BREAKER-1.wire FEAT-ERRORS-7 | FEAT-BREAKER-2.wire FEAT-BREAKER-3.wire FEAT-KEEPALIVE-2 FEAT-LOG-5 FEAT-RULE-11 FEAT-RULE-12 FEAT-RULE-13 FEAT-RULE-31 FEAT-RULE-32 FEAT-RULE-35 FEAT-RULE-53 FEAT-RULE-55 FEAT-RULE-70 |
| `11-login-retried-after-rejected-password` | FEAT-AUTH-6 FEAT-LOG-6 | FEAT-BREAKER-2.wire FEAT-RULE-10 FEAT-RULE-15 FEAT-RULE-30 |
| `12-half-open-admits-two` | FEAT-BREAKER-2.wire FEAT-BREAKER-3.wire | none |
| `13-idle-timeout-per-direction` | FEAT-TUNNEL-1.wire | FEAT-RULE-41 |
| `14-drain-cuts-busy` | FEAT-SHUTDOWN-2 | FEAT-ERRORS-1 FEAT-RULE-42 FEAT-RULE-7 FEAT-SHUTDOWN-3 |
| `15-allowlist-checked-after-reading` | FEAT-ALLOWLIST-2 | FEAT-RULE-44 |
| `16-tls-name-not-verified` | FEAT-TLS-1 FEAT-TLS-2 | FEAT-RULE-26 FEAT-RULE-27 FEAT-RULE-50 FEAT-RULE-51 |
| `17-reads-on-for-ever` | FEAT-LIMITS-5 | FEAT-RULE-44 FEAT-SHUTDOWN-2 FEAT-SHUTDOWN-3 |
| `18-second-read-deadline` | FEAT-KEEPALIVE-4 | FEAT-CLI-6 |

## MISSED mutant 12: `12-half-open-admits-two`

Patch: `MaxRequests: 1` becomes `2` and the `GetToken` mutex is removed, so
two concurrent callers can enter the half-open probe. The contract cases
(`breaker-probe`, `breaker-concurrent-burst`) only send sequential or
closed-state calls, so the mutant passes every existing id.

MEASURED hand proof, original vs mutant (same KDC and password file path):

1. Password file initially `wrong-password-1\n`. Start with
   `-cb-threshold 1 -cb-timeout 250ms -password-file PW`.
2. Client bytes on one connection:
   `GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n`
   Both binaries return the 386-byte credential response (AS_REQ delta 2).
3. Sleep 400 ms, rewrite `PW` with `wrong-password-2\n`.
4. Send the same client bytes on 8 concurrent connections (barrier release).
   - original: 7 × breaker-open response, 1 × credential response; AS_REQ delta 2; upstream connections 0.
   - mutant: 6 × breaker-open response, 2 × credential responses; AS_REQ delta 2; upstream connections 0.

Exact raw response bytes observed (both binaries produce these same two forms):

```
HTTP/1.1 502 Bad Gateway\r\nContent-Length: 221\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Status: spnego-proxy; error=proxy_internal_error\r\n\r\nspnego-proxy error: proxy_internal_error\n\nKerberos credentials are expired or unavailable.\n\nSuggested action: Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status.\n
```

```
HTTP/1.1 502 Bad Gateway\r\nContent-Length: 288\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Status: spnego-proxy; error=proxy_internal_error\r\n\r\nspnego-proxy error: proxy_internal_error\n\nToken acquisition is temporarily disabled after repeated failures (circuit breaker open).\n\nSuggested action: The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status.\n
```

Case that would catch it: the same sequence above, two or more concurrent
client connections at step 4. Client bytes per connection:
`GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n` (8 copies).
Upstream bytes: none (0 accepted connections). Expected original: exactly one
credential response and the rest breaker-open; mutant gives two credential
responses.

## MISSED mutant 15: `15-allowlist-checked-after-reading`

Patch: the IP allowlist check moves from `handleClientCtx` (before reading) to
after `readNextRequest`. `allowlist-2-denied` and `errors-15-client-denied-body`
only send a valid request, so the 403 body and zero upstream requests are
identical.

MEASURED hand proof, original vs mutant (flags `-allowed-ips 10.0.0.0/8
-read-timeout 2s`, recording upstream):

- client sends `BOGUS\r\n\r\n` (malformed request) on connect:
  - original: 330-byte response, `class=client_denied_403`; upstream accepted 0 connections.
  - mutant: 344-byte response, `class=http_request_error_400`; upstream accepted 0 connections.

Exact original response bytes (client side):

```
HTTP/1.1 403 Forbidden\r\nContent-Length: 168\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Status: spnego-proxy; error=http_request_denied\r\n\r\nspnego-proxy error: http_request_denied\n\nClient IP is not in the allowlist.\n\nSuggested action: Contact the proxy administrator to add your IP to the -allowed-ips list.\n
```

Exact mutant response bytes (client side):

```
HTTP/1.1 400 Bad Request\r\nContent-Length: 181\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Status: spnego-proxy; error=http_request_error\r\n\r\nspnego-proxy error: http_request_error\n\nThe proxy could not read or parse the HTTP request.\n\nSuggested action: Verify the client is sending a well-formed HTTP request to the proxy.\n
```

Case that would catch it: start with `-allowed-ips 10.0.0.0/8` and no upstream
script (assert 0 connections); client TCP bytes `BOGUS\r\n\r\n`; expect the
exact 330-byte 403 `http_request_denied` bytes above. Upstream bytes: none (0
connections). The mutant returns the 344-byte 400 `http_request_error` response.
