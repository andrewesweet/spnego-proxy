# spnego-proxy

An HTTP proxy that handles SPNEGO (Kerberos) authentication on behalf of
clients that don't support it. It sits between the application and the
real proxy, forwarding requests with a `Proxy-Authorization: Negotiate`
header. CONNECT tunnel payloads remain opaque.

This fork adds **native macOS GSS-API support**, allowing passwordless
operation using Kerberos tickets from the macOS credential cache
(including the Keychain-based `API:` cache type). The existing
password-based authentication via `gokrb5` is preserved as a fallback
for Linux/Windows or when explicitly requested on macOS.

## Installation

### Homebrew (macOS)

```bash
brew tap andrewesweet/spnego-proxy
brew install spnego-proxy
```

The formula builds with `CGO_ENABLED=1` to link against the native GSS.framework
for SPNEGO authentication.

### Docker

```bash
docker run --rm ghcr.io/andrewesweet/spnego-proxy -version
```

For typical usage, pass proxy flags and expose the listening port:

```bash
docker run --rm -p 127.0.0.1:3128:3128 ghcr.io/andrewesweet/spnego-proxy \
  -proxy proxy.corp.example.com:8080 \
  -addr :3128
```

Multi-arch images are available for `linux/amd64` and `linux/arm64`.

### From source (requires Go 1.26+)

```bash
go install github.com/andrewesweet/spnego-proxy@latest
```

### Build from this repository

```bash
git clone https://github.com/andrewesweet/spnego-proxy.git
cd spnego-proxy

# macOS (with CGO for GSS-API support)
CGO_ENABLED=1 go build -o spnego-proxy .

# Linux (pure Go, gokrb5 fallback)
CGO_ENABLED=0 go build -o spnego-proxy .
```

For development setup including formatting, linting, and testing, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Usage

### macOS (GSS-API mode — passwordless)

On macOS, `spnego-proxy` uses the native GSS-API framework (Heimdal) to
acquire SPNEGO tokens from the default Kerberos credential cache. This
works with tickets obtained via `kinit` or the macOS Kerberos SSO
extension automatically.

Only two flags are required:

```bash
# Ensure you have a valid Kerberos ticket
kinit user@REALM.COM
klist

# Run the proxy
./spnego-proxy \
    -addr 127.0.0.1:3128 \
    -proxy upstream-proxy.example.com:8080

# Test
curl -x http://127.0.0.1:3128 https://example.com
```

Optional flags for macOS GSS-API mode:

- `-spn` — Override the service principal name (default: `HTTP@<proxy-hostname>`)
- `-debug` — Enable debug logging

### Linux/Windows (password-based mode)

On non-macOS platforms, or when `-user` is specified on macOS, the proxy
uses the pure-Go `gokrb5` library with password-based authentication.

Required flags:

```bash
./spnego-proxy \
    -addr 127.0.0.1:3128 \
    -proxy upstream-proxy.example.com:8080 \
    -config /etc/krb5.conf \
    -user myuser \
    -realm EXAMPLE.COM \
    -password-file /path/to/password
```

All flags:

| Flag | Description | Required |
| ---- | ----------- | -------- |
| `-addr` | Listen address (default: `127.0.0.1:8080`) | No |
| `-proxy` | Upstream proxy address | Yes |
| `-spn` | Service principal name (default: `HTTP@<proxy-host>` on macOS, `HTTP/<proxy-host>` on Linux) | No |
| `-debug` | Enable debug logging | No |
| `-config` | Kerberos config file path | Password mode only |
| `-user` | Kerberos username (triggers password-based auth on macOS) | Password mode only |
| `-realm` | Kerberos realm | Password mode only |
| `-password-file` | Path to password file (prompts if omitted); see [Password handling](#password-handling) and [Kerberos account lockout protection](#kerberos-account-lockout-protection) | No |
| `-response-timeout` | Longest wait for the next bytes of a response; `0` disables it (default: `5m`); see [Response timeout](#response-timeout) | No |
| `-cb-threshold` | Consecutive token acquisition failures before the circuit breaker opens; 1–4294967295 (default: `3`) | No |
| `-cb-timeout` | Circuit breaker cooldown; must be greater than zero (default: `30s`) | No |

The circuit-breaker limits apply to both authentication modes. The proxy
validates them before creating the token provider. Validation errors print
an error and usage to stderr and exit with status 1.

### macOS with explicit password

If you provide `-user` on macOS, the proxy will use the `gokrb5`
password-based path instead of the native GSS-API:

```bash
./spnego-proxy \
    -addr 127.0.0.1:3128 \
    -proxy upstream-proxy.example.com:8080 \
    -config /etc/krb5.conf \
    -user myuser \
    -realm EXAMPLE.COM \
    -password-file /path/to/password
```

### HTTP connection reuse and shutdown

HTTP/1.1 client connections can carry successive requests, including after
responses with bodies. HTTP/1.0 connections close after each response.
The current release closes after a local error.

In the next major version a local error keeps the HTTP/1.1 connection
open if the proxy has admitted the client, read a valid non-CONNECT
request in full, sent no response bytes for it (even a 1xx), received
no `close` option and is still serving. It need not finish reading a
body to allow reuse. The usual read timeout and `-max-conns` still apply.
Otherwise it sends `Connection: close` and closes. This includes a bad or
incomplete request, any CONNECT refusal, an address denial and a full
proxy. Silence between requests closes the connection without an answer.
A partial head at the deadline gets 408. See [HTTP-14](lab/spec/rules/http.md#http-14-reuse-the-client-connection-after-a-local-error).

An HTTP/1.1 request, `CONNECT` included, needs exactly one valid `Host` field.
Without it the proxy answers `400` and forwards nothing (RFC 9112 §3.2).
HTTP/1.0 requests may omit the field if the request target names the host.

With `-noproxy`, a request for another host on the same client connection
goes through the routing decision again: matching hosts are dialled directly,
and other hosts use the upstream proxy. See the
[per-request validation requirements](docs/http-proxy-standards-requirements.md#k4-per-request-validation-on-persistent-connections)
for the direct-connection safety invariant.

On SIGINT or SIGTERM, the proxy stops accepting connections and closes idle
HTTP keep-alive connections immediately. Requests in flight can finish within
`-drain-timeout`. Shutdown stops request admission while existing exchanges drain, so
requests read after shutdown starts are not routed, including requests buffered
on the client connection. A connection that is already sending a response ends
after it: the response carries `Connection: close` when its header is serialized
after shutdown starts, and a response already past that check may still be
serialized in full.

## Standards compliance

`spnego-proxy` implements RFC 9110 (HTTP Semantics) and RFC 9209
(Proxy-Status) throughout its request and response handling:

- **Via header (RFC 9110 §7.6.3):** The proxy appends a `Via` entry to
  both forwarded requests and responses, using a randomly generated
  pseudonym to identify each proxy instance. Incoming requests whose
  `Via` header already contains the proxy's own pseudonym are rejected
  with `502 proxy_loop_detected` to prevent routing loops.

- **Proxy-Status header (RFC 9209):** All error responses include a
  structured `Proxy-Status` header (e.g.,
  `spnego-proxy; error=connection_timeout`) for machine-readable
  diagnostics.

- **Informational responses:** See [interim response handling](docs/http-proxy-standards-requirements.md#f2-interim-responses)
  for the HTTP version rules on upstream and `-noproxy` routes.

### Forwarding and TRACE in the next major version

On the upstream route, `-x-forwarded-for` still appends the client address.
It replaces **all** X-Forwarded-Proto and X-Forwarded-Host lines with
`http` and the request target's host, including an explicit port.
Even a trusted proxy in front loses its values here. Use `-forwarded`
(RFC 7239) to keep the entry of every hop. With `-x-forwarded-for` off
the three fields pass unchanged after hop-by-hop removal. Direct
connections keep their existing behaviour.

A TRACE with `Max-Forwards: 0` gets a local 200 `message/http` echo of
the received request before forwarding changes. The proxy omits each
field and its continuations if the name contains any of these words,
ignoring ASCII case.

`auth`, `cookie`, `token`, `secret`, `password`, `session`, `key`, `jwt`, `signature`

Keep secrets out of TRACE. The request line and all other fields remain
visible, even when they repeat a value from an omitted field.

### Malformed responses

The next major version accepts LF alone as a line ending in interim and
final response heads on both routes, including CONNECT. The proxy sends
CRLF to clients. Request heads require CRLF. Chunk framing is unchanged.

A response the proxy cannot relay safely becomes a `502` with
`error=http_protocol_error`: one that is not valid HTTP, one with an invalid
or conflicting `Content-Length`, one with a forbidden octet in a header field,
an HTTP/1.0 response with `Transfer-Encoding`, or a `101 Switching Protocols`,
which the proxy never asks for. This holds for the upstream proxy and for `-noproxy` targets, and
nothing of the malformed response reaches the client.

A server that closes the connection without answering gives
`error=connection_terminated` instead.

Whitespace between a response field name and its colon is removed, as
RFC 9112 §5.1 requires of a proxy, and the response is forwarded. A response
without `Date` gets one with the time of receipt.

## Architecture

The project uses Go build tags to separate platform-specific authentication:

- `main.go` — Shared proxy logic, `TokenProvider` interface, CLI flags
- `auth_gss_darwin.go` — macOS: CGO-based GSS-API token acquisition
- `gss_darwin.c` / `gss_darwin.h` — C helpers for GSS-API calls
- `auth_gokrb5.go` — Pure-Go gokrb5 password-based auth (all platforms)
- `auth_notdarwin.go` — Non-macOS: returns error when native GSS is unavailable

## Security considerations

### Deployment model

This proxy is designed to run as a per-user localhost tool, similar to
[cntlm](https://cntlm.sourceforge.net/) and
[px-proxy](https://github.com/genotrance/px). It accepts connections
from any process that can reach its listener (default `127.0.0.1:8080`).
When binding to a non-loopback address, use `-allowed-ips` to restrict
access.

### CONNECT tunneling

CONNECT tunnels are restricted to port 443 by default. Use
`-connect-ports` with a comma-separated list to allow additional ports,
or `-connect-ports '*'` to allow all ports.

### Idle tunnel timeout

CONNECT tunnels are closed after 5 minutes of inactivity by default.
Use `-idle-timeout` to adjust or `-idle-timeout 0` to disable.

Transport activity in either direction refreshes the tunnel's shared idle
budget. Received bytes and bytes accepted by the kernel for writing count
as progress. A one-way transfer stays open while that progress occurs
within the timeout. With the timeout enabled, each destination write also
has a deadline. If a write cannot make progress within the timeout, the proxy
closes both tunnel connections, even while reverse traffic continues.

The proxy cannot observe a remote application's reads from its socket
buffer. TCP can withhold receive-window updates while the application
drains small amounts of data, as described in
[RFC 9293 section 3.8.6.2.2](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.8.6.2.2).
If this prevents the kernel from accepting more bytes for longer than
`-idle-timeout`, the proxy treats it as inactivity and closes the tunnel,
even if the remote application continues reading.

### Response timeout

`-response-timeout` (default `5m`, `0` disables it) limits how long the proxy
waits for the next bytes of a response, from the upstream proxy or from a
`-noproxy` target. It covers plain requests and the answer to a `CONNECT`.
Every byte received restarts the wait, so a long download is not cut off.
Time spent sending the request or waiting for a slow client does not count.

If no response head arrives in time, the client gets a `504` with
`Proxy-Status: spnego-proxy; error=connection_read_timeout`. If the server
stalls later, in the body, the proxy closes both connections and the client
sees an incomplete message. An established tunnel is governed by
`-idle-timeout` alone.

### Upstream TLS

By default, proxy-to-upstream connections use plain TCP (matching cntlm
and px-proxy behavior). Use `-upstream-tls` to encrypt the upstream
link. A custom CA can be provided with `-upstream-ca`.

### Kerberos configuration

- Ensure `krb5.conf` is read-only and owned by root or the service
  account.
- Be aware that `KRB5_CONFIG` and `KRB5CCNAME` environment variables
  affect authentication behavior.
- Run the proxy in an environment where unauthorized modification of
  these files and variables is not possible.

### Password handling

When using password-based authentication (`-user` flag), the proxy builds
a temporary Kerberos client for each password login and destroys it before
token acquisition returns. For ticket reuse and login timing, see
[Kerberos account lockout protection](#kerberos-account-lockout-protection).
Go cannot reliably scrub string-backed memory, so the
library's password string may remain in memory after the request.

The proxy refuses a password file of more than 4096 bytes, line ending
included, and exits at startup.

With `-password-file`, the file is re-read before each password login and the
copy read at start-up is zeroed
immediately; a corrected password therefore takes effect without a
restart, and the file must stay readable with the required permissions
(0600, or 0400) while the proxy runs. A password typed at the terminal (no `-password-file`) has no
file to re-read, so the proxy keeps one copy in memory for the lifetime
of the process. Use a keytab in environments where this is a concern.

### Kerberos account lockout protection

A wrong or stale password can make the proxy send failed logins to the
KDC, and enough of them can lock the directory account. Three rules bound
that:

- **Serialised attempts.** Token acquisition is serialised, so a burst of
  concurrent client requests cannot send more logins than `-cb-threshold`
  (default 3) before the circuit breaker opens. While the circuit is open
  no login is attempted; after `-cb-timeout` (default 30s) a single probe
  is allowed. Concurrent callers wait for the preceding result, including
  during the probe.
- **Every login is counted.** The proxy never lets the Kerberos library
  renew a ticket with the password in the background. A password exchange
  runs inside the request path only when no usable TGT is cached; it hands
  the ticket to a client with no password, which is kept and reused until
  5/6 of the TGT's lifetime has passed. That client starts no renewal
  goroutine, so a login can only happen inside the request path, where the
  circuit breaker counts it. A login that fails is therefore counted, and
  no login happens without client traffic. The alternative, letting the
  library renew tickets with the password in the background, is what
  allowed failed logins to escape the breaker.
- **A rejected password stops logins.** When the KDC returns
  `KDC_ERR_PREAUTH_FAILED` for the configured password, the proxy sends no
  further logins until the password value in the file changes.
  Trailing CR/LF characters are stripped
  before comparing passwords. It re-reads the file on each refused
  attempt and every 5 minutes while rejected. It warns immediately, then
  every 5 minutes while the rejection stands, including without client
  traffic or while the circuit breaker is open. The warnings stop when the
  effective password changes or the proxy shuts down. Logins resume on
  their own when the effective password differs.
  Re-saving the same password or adding or removing trailing CR/LF characters
  does not allow a retry. A password typed at the terminal cannot change, so
  logins stay refused until the proxy restarts.
  Other acquisition failures, such as clock skew, count toward the circuit
  breaker but do not require a password change before retrying.

### CGo boundary (macOS)

The macOS GSS-API integration uses C code that has been reviewed for
buffer safety. All buffers are bounds-checked (`snprintf`, explicit
length limits) and resource cleanup is handled in all code paths.

### Logging

The proxy logs structured JSON via `slog`. Security-relevant events
(authentication failures, CONNECT attempts, circuit breaker state
changes, TE/CL conflicts) are logged but not classified separately from
operational events.

Connection accept errors include a `retry_in` field with the delay before
the next attempt. Retries start after 5 ms, double after each consecutive
failure up to 1 s, and reset after a successful accept. Shutdown interrupts
the wait.

## License

MIT — see [LICENSE](LICENSE).

Based on [montag451/spnego-proxy](https://github.com/montag451/spnego-proxy).
