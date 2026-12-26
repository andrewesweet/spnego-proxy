# Language-neutral conformance catalogue (Go baseline)

[DOCUMENTED] The catalogue in `catalogue.json` contains 167 black-box or explicitly non-black-box checks extracted from `docs/http-proxy-standards-requirements.md`, `README.md`, `CONTEXT.md`, `CLAUDE.md`, `cli.go`, `main.go`, `version.go`, `internal/proxy/*.go` and every `*_test.go`, `docs/adr/0001-introduce-client-session-handling-layer.md`, and the header comments of `formal/m1..m6/*.tla`. Where code and prose disagree, the catalogue records code behaviour and puts the disagreement in `go_deviates` or below.

## Validation output

[MEASURED] Command: `python3 docs/research/port-comparison/check_catalogue.py` (exits 0).

```text
entries: 167
by kind: feature=104, standard=63
by level: CONTRACT=104, MAY=6, MUST=52, SHOULD=5
by priority: P0=72, P1=69, P2=26
by blackbox: true=162, false=5
CLI flags checked: 25
Go tests discovered: 253
OK: catalogue is valid
```

[MEASURED] The five `blackbox: false` entries are `STD-N1`, `FEAT-AUTH-5`, `FEAT-AUTH-9`, `FEAT-AUTH-10`, and `FEAT-TUNNEL-3`; each carries a `why_not`. [DOCUMENTED] Formal-model mapping: m1=12 entries, m2=4, m3=10, m4=7, m5=5, m6=4, null=125.

## Go deviations (`go_deviates` non-null, 17 entries)

- [DOCUMENTED] **STD-A1 / STD-A1.2** — `appendHeaderValue` uses `Header.Get` then `Header.Set`, so multiple existing `Via` field lines collapse to the first on request and response.
- [DOCUMENTED] **STD-A2** — loop detection reads only `Header.Get("Via")` (first field line); a pseudonym on a later `Via` line is missed.
- [DOCUMENTED] **STD-B1.2** — request hop-by-hop sanitisation is not applied to responses: `Connection`-named fields, `Keep-Alive`, `Proxy-Connection`, `Upgrade`, `TE` are relayed downstream; only `Proxy-Authenticate` and TE/CL conflict are handled.
- [DOCUMENTED] **STD-B3** — the proxy does not consume an upstream 407/`Proxy-Authenticate` internally; it strips the header and relays the 407 status and body.
- [DOCUMENTED] **STD-C6** — Go's `ReadResponse` keeps whitespace before the colon in the header key (`Content-Type `); `validateResponseHeaderBytes` rejects it and returns 502 `http_protocol_error` instead of normalising and forwarding.
- [DOCUMENTED] **STD-D1** — a CONNECT target without a port is accepted and defaults to 443 in the allowlist and dial path, contrary to RFC 9110 §9.3.6 and the document's D1 note.
- [DOCUMENTED] **STD-E2 / FEAT-NOPROXY-6** — the `-noproxy` direct path reads final origin responses with `http.ReadResponse` only; invalid Content-Length closes the client connection with no 502.
- [DOCUMENTED] **STD-E6** — final direct-path responses bypass `validateResponseHeaderBytes` (interim responses are validated); malformed final headers close without a 502 body. Go's parser also rejects bare CR/NUL before the validator on both paths.
- [DOCUMENTED] **STD-H1** — only `for=<obfuscated>` and `proto=http` are emitted; `by` and `host` are absent; multiple existing `Forwarded` lines collapse to the first.
- [DOCUMENTED] **STD-H2** — multiple existing `X-Forwarded-For` lines collapse to the first.
- [DOCUMENTED] **STD-L2** — only dial is bounded by `-dial-timeout`; no write or upstream-response read deadline exists, so a connected stalled upstream is never timed out with 504.
- [DOCUMENTED] **FEAT-LOG-4** — Go 1.26/1.27 removes `Content-Length` from the parsed header map when `Transfer-Encoding` is present before proxy code runs, so the `TE/CL conflict resolved` log branch is normally unreachable from wire input.
- [DOCUMENTED] **FEAT-FORWARDED-4** — Go's `Request.Write` injects `User-Agent: Go-http-client/1.1` when the client sent none (ordinary requests and CONNECT), so absence is not preserved.
- [DOCUMENTED] **FEAT-FORWARDED-5** — appending logic reads only the first existing value and overwrites the header with `Set`, dropping later duplicate `Via`/`Forwarded`/`X-Forwarded-For` lines.
- [DOCUMENTED] **FEAT-FORWARDED-6** — a request header line with whitespace before the colon is parsed into a key with trailing space and silently dropped by `Request.Write`, not normalised or rejected.

## Document and comment disagreements (not already in `go_deviates`)

- [DOCUMENTED] `README.md` "Known deviation: response Via fallback" says unparseable upstream responses are raw-relayed without `Via`; `readUpstreamResponse`/`handleUpstreamResponseError` instead discard them and return 502 `http_protocol_error` (pinned by `TestUnparseableUpstreamReturns502`).
- [DOCUMENTED] `README.md` "All flags" table is incomplete: the binary defines 25 flags, including `-dial-timeout`, `-read-timeout`, `-drain-timeout`, `-keepalive`, `-idle-timeout`, `-max-conns`, `-connect-ports`, `-allowed-ips`, `-noproxy`, `-forwarded`, `-x-forwarded-for`, upstream TLS flags and `-version`.
- [DOCUMENTED] Requirements A3 lists RFC 9209 tokens such as `destination_not_found`, `destination_unavailable`, `dns_error`; the implementation uses `connection_timeout`, `connection_refused`, `connection_terminated`, `proxy_internal_error`, `http_request_error`, `proxy_loop_detected`, `http_protocol_error`, and `http_request_denied` (the last two are absent from the A3 table).
- [DOCUMENTED] `README.md` says "all error responses include Proxy-Status"; that holds for proxy-generated `writeHTTPError` responses, but relayed upstream errors (for example upstream CONNECT 403 or upstream 407) receive only `Via` and are not rewritten with `Proxy-Status`.
- [DOCUMENTED] Requirements H3 and H4 read as separately enabled forwarding headers; the code has only `-x-forwarded-for`, which enables XFF, XFP and XFH together, and XFP is always `http` because there is no client-facing TLS listener.
- [DOCUMENTED] Requirements L1 says plain-text errors are not consistently 502; current code returns structured `writeHTTPError` responses and 502 for upstream-proxy failures, but the direct `-noproxy` response-error path is the remaining exception.
- [DOCUMENTED] Requirements Tier 1 says D2 is "partially implemented"; current code implements half-close, CloseWrite propagation and buffered-data draining with tests.
- [INFERRED] Requirements F2's "header names and values validated before serialization on both routes" applies to interim responses; final responses on the direct route are not validated (see STD-E6), and the document does not say whether E2/E6 apply to a direct origin as well as an upstream proxy.

## Behaviour that depends on Go's `net/http` parser/writer

[MEASURED] I ran `go run /tmp/opencode-parsecheck.go` and a second probe on Go 1.27.5 (Linux amd64; `go.mod` says `go 1.26.0`), then removed the temporary files. Observed outputs used below: `resp_space_before_colon` kept key `Content-Type `; `resp_obs_fold` produced `X-Fold:[a b]`; `req_te_gzip`/`req_te_chunked_gzip`/`req_te_gzip_chunked` failed with `unsupported transfer encoding`; `req_cl_comma_same` failed `bad Content-Length "5, 5"`; `req_cl_dupe_same` succeeded; `resp_te_cl` had `hdr=map[]`; `req_te_cl` had `hdr=map[]`; `resp_304_cl` wrote without Content-Length; `req_http10_ka` `WriteProxy` emitted `HTTP/1.1`; `req_space_before_colon` `WriteProxy` omitted `X-Test `; `req_connect_noport` was accepted.

- [MEASURED] **Whitespace before colon** — response header keys keep trailing space and are rejected by validation (502); request header keys keep trailing space and are dropped by `WriteProxy`. A port must choose RFC normalisation/rejection over these quirks.
- [MEASURED] **obs-fold** — both request and response continuation lines are unfolded to one SP value; response `X-Fold: a b` is forwarded. RFC permits normalisation or 502; no Go test covers response obs-fold.
- [MEASURED] **Transfer-Encoding** — Go rejects `gzip`, `chunked, gzip`, and `gzip, chunked` (request and response) as unsupported; proxy maps request failures to 400 `http_request_error` and response failures to 502 `http_protocol_error`. A port must decide whether `gzip, chunked` is rejected (Go) or accepted as final chunked (RFC allows forwarding).
- [MEASURED] **Content-Length anomalies** — Go rejects `-1`, `+5`, `0x05`, `abc`, duplicate differing values, and comma-separated `5, 5`; it accepts duplicate identical `Content-Length: 5` lines (collapses to one). The proxy's response validator accepts comma-separated equal values while Go rejects them before the proxy sees them.
- [MEASURED] **TE+CL conflict** — Go removes `Content-Length` from the parsed header map when `Transfer-Encoding` is present, on both request and response, before proxy conflict code runs; outcome matches RFC but the proxy's conflict log is bypassed.
- [MEASURED] **Request writer default User-Agent** — `Request.Write`/`WriteProxy` adds `User-Agent: Go-http-client/1.1` when absent, including CONNECT; response writer also synthesises framing headers.
- [MEASURED] **HTTP/1.0 request line** — `WriteProxy` emits `HTTP/1.1` for an HTTP/1.0 input request while `Via` uses `req.Proto` (`HTTP/1.0`); a port must decide whether to preserve the client's protocol version upstream.
- [MEASURED] **Response writer status/framing** — `Response.Write` drops `Content-Length` on 204/304, writes `Connection: close` when `resp.Close` is true (including EOF-delimited responses with no CL/TE), and omits header keys it deems invalid. The proxy relies on this for pass-through framing.
- [MEASURED] **Absolute-form and Host** — `ReadRequest` accepts an absolute-form HTTP/1.1 request with no `Host` header and derives `req.Host` from the URI; a mismatch between URI host and `Host` header is resolved to the URI host on forwarding (C3).
- [MEASURED] **CONNECT portless** — `ReadRequest` accepts `CONNECT example.com` with `req.Host=example.com`; the proxy then defaults the port check/dial to 443 instead of rejecting.
- [INFERRED] **101 handling** — `ReadResponse` returns 101 as a normal response with `Close=false`; `readThroughInterim` stops there and relays it as final, but `connectionWillClose` has no 101 case, so the keep-alive loop may attempt to read another HTTP request after relaying 101. No test covers post-101 loop behaviour.
- [INFERRED] **Touched-header collapse** — `Header.Get` returns only the first value, so any port reproducing Go helper semantics must decide whether to preserve all same-name lines rather than copying `appendHeaderValue`.

## Behaviours with no existing Go test (`go_tests: []`, 19 entries)

- [MEASURED] Catalogue reports empty `go_tests` for these entries:
- [DOCUMENTED] **STD-B1.2** — response hop-by-hop header removal (currently absent).
- [DOCUMENTED] **STD-C4.2** — empty absolute path rewritten to `/`.
- [DOCUMENTED] **STD-C6** — response header whitespace before colon (wire behaviour; unit validator test only covers a space in a name).
- [DOCUMENTED] **STD-E3** — response obs-fold normalisation.
- [DOCUMENTED] **STD-N1 / STD-M1 / STD-M2 / STD-M3** — conditional HTTP/2/3 and Early-Data injection non-applicability.
- [DOCUMENTED] **FEAT-LOG-1 / FEAT-LOG-2 / FEAT-LOG-5 / FEAT-LOG-7** — JSON log schema, listening/noproxy startup fields, breaker state-change log, shutdown log messages.
- [DOCUMENTED] **FEAT-AUTH-5** — interactive terminal password prompt.
- [DOCUMENTED] **FEAT-NOPROXY-5 / FEAT-NOPROXY-6 / FEAT-NOPROXY-7** — forwarding headers omitted on bypass, malformed direct response without 502, direct dial error mapping/logging.
- [DOCUMENTED] **FEAT-FORWARDED-4 / FEAT-FORWARDED-5 / FEAT-FORWARDED-6** — User-Agent injection, duplicate header-line collapse, request header whitespace drop.

## Unsettled or untested edges for the port

- [INFERRED] Half-open probe failure reopening the breaker is described in code (`gobreaker` semantics) but not directly tested; only half-open concurrent success and closed-state concurrency are tested.
- [INFERRED] Serve-level drain-timeout expiry is not tested through `Serve`; `TestShutdownDrainTimeout` re-implements the wait race manually.
- [INFERRED] `-max-conns` wiring in `main.go` is only tested indirectly through `netutil.LimitListener` in a standalone test, not via the built binary.
- [INFERRED] Direct-path `-noproxy` malformed final response and direct dial failure have no end-to-end test; expectations in the catalogue come from code reading and the Go parser probe.
- [INFERRED] Upstream TLS certificate-verification failure mapping to 502 `connection_refused` and `-upstream-tls-insecure` success are inferred from `dialUpstream`/`handleDialError`, not pinned by an HTTP-level test; only successful TLS, handshake timeout and plain default are tested.
- [INFERRED] Native macOS GSS-API behaviour (FEAT-AUTH-10) and interactive password prompt (FEAT-AUTH-5) were not run on this Linux/WSL host; their entries are `blackbox: false` or rely on source/tests only.
- [INFERRED] The formal models were read from their header comments and mapped, not re-run with TLC during this task.
