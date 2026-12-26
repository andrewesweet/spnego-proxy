# Go conformance results: new findings and ruling-table gaps

Measured against the Go binary built by `lab conform -c go` (twice, identical
verdicts). Ruling-table failures are recorded in the catalogue and in
`CONTRADICTIONS.md`; the findings below are not explained by a ruling-table row.

## Finding 1 (P0): default `-max-conns 512` hides `CloseWrite` on client connections

`netutil.LimitListener` wraps accepted connections in a `limitListenerConn` that
does not forward `CloseWrite`. `closeWrite(clientConn)` in `internal/proxy`
silently returns nil because the type assertion fails. A tunnel whose upstream
side finishes and whose client never half-closes therefore never sends FIN to
the client and stays open until the client closes.

MEASURED bytes (case `d2-tunnel-drain`, catalogue `STD-D2`):

- Client receives `TUNNEL-DATA-FROM-UPSTREAM-THAT-MUST-ARRIVE` (asserted), then
  `read_until_eof` times out after 6 s instead of reading EOF.
- Proxy debug log: `forward done` for `from upstream to client` at
  `02:01:50.065789702Z`, followed by no client close (the reverse forward waits
  for the client).
- Re-running the same case with `-max-conns 0` PASSES (client receives payload
  then EOF); with `-idle-timeout 0` (still default `-max-conns 512`) it FAILS
  the same way.
- Same root cause in `FEAT-TUNNEL-4` (`tunnel-4-fresh-connect-connection`):
  after the tunnel's upstream connection closes, `expect_closed` times out.

This also defeats the graceful `closeWrite` in `handleClientCtx`'s defer, which
intends FIN before full close to avoid RST discarding buffered responses.

## Finding 2 (withdrawn): control-octet response header gets the unparseable-response body, not malformed-header body

**Ruling (2026-12-26): not a failure.** Status and token are judged, wording is not.

Contract (STD-E6 / FEAT-ERRORS-12): a response header value containing BEL
(`0x07`) must return 502 `http_protocol_error` with the 318-byte
malformed-response-header body:

```
spnego-proxy error: http_protocol_error

The upstream proxy sent a response containing a header field with a malformed name or a forbidden control character in its value.

Suggested action: This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator.
```

MEASURED Go bytes (case `e6-malformed-header-upstream` / `errors-12-malformed-header-body`):
Go returns 502 `http_protocol_error` with the 227-byte unparseable-response body:

```
spnego-proxy error: http_protocol_error

The upstream proxy sent a response that could not be parsed as valid HTTP.

Suggested action: This may indicate a misconfigured upstream proxy. Contact the upstream proxy administrator.
```

and logs WARN `unparseable upstream response` with
`error="malformed MIME header line: \"X-Evil: foo\\abar\""`, not ERROR
`malformed upstream response header`. Go's `net/http` parser rejects the BEL
control octet before `validateResponseHeaderBytes` runs. Status and
`Proxy-Status` token are correct; body/log classification differ.

The direct `-noproxy` route closes the client with no 502 at all (already a
ruling-table row; case `e6-malformed-header-direct`).

## Finding 3 (P1): direct dial error logs omit `error_type`

Contract FEAT-LOG-3 expects `error, error_type, target, client_addr, path` on
`noproxy direct dial failed` / `noproxy direct dial timeout`. MEASURED Go log:

```json
{"level":"ERROR","msg":"noproxy direct dial failed","error":"dial tcp 127.0.0.1:1: connect: connection refused","target":"127.0.0.1:1","client_addr":"127.0.0.1:...","path":"HTTP"}
```

`error_type` is present on upstream dial errors (`failed to connect to proxy`)
but absent on the direct path.

## Ruling-table points left unclear

- **STD-E1 (TE+CL, request)**: the ruling says "CL removed or 400, then
  connection closed". RFC 9112 §6.3 item 3 says such a message "ought to be
  handled as an error" and an intermediary that forwards it MUST remove
  Content-Length; item 4 requires 400 + connection close only when the final
  Transfer-Encoding coding is not chunked. RFC 9112 does not require closing
  after a forwarded chunked TE+CL request. The lab keeps the binding ruling
  (Go forwards with CL removed but leaves the connection open, so it FAILS);
  clarify whether "then connection closed" is required for both branches.
- **Portless CONNECT (STD-D1, STD-D4, FEAT-NOPROXY-4)**: the ruling requires
  400 but does not specify a Proxy-Status token or body; the cases assert
  status 400 and no forward only.
- **Open rows** remain open and are reported `NOT-COVERED`: upstream 407
  (`STD-B3.open`) and connected upstream that never answers (`STD-L2.open`).
