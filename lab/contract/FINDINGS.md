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

## Product notes, outside the contract

Both are read from the code. Nobody has triggered them.

- **A password over 4,096 bytes is cut without a word (FEAT-AUTH-4).** The login then fails as a
  wrong password. Refusing the file at start-up would say why. That changes released behaviour, so
  the operator decides.
- **Go reads a corrected password file twice.** `checkPasswordRejected` compares one copy and
  `ticketGrantingClient` logs in with the next. If the old file comes back in between, the rejected
  password is sent once more, which counts towards an account lockout. The Rust port had the same
  fault and now uses the copy it checked.

## Ruling-table points left unclear

- **STD-E1 (TE+CL, request)**: settled. RFC 9112 §6.1 lets a server reject such a request or
  process it by Transfer-Encoding alone, and adds that "the server MUST close the connection after
  responding to such a request". So the close is required for both branches.
- **Portless CONNECT (STD-D1, STD-D4, FEAT-NOPROXY-4)**: the ruling requires
  400 but does not specify a Proxy-Status token or body; the cases assert
  status 400 and no forward only.
- **Former open rows**: settled by the operator as `STD-B3.2` (an upstream 407 becomes a 502) and
  `FEAT-LIMITS-4` (`-response-timeout`).
