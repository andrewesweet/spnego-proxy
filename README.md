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

Upgrading from 1.x? Read the [v2 migration guide](docs/upgrading-to-v2.md) before restarting the proxy.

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

### macOS (GSS-API mode, passwordless)

On macOS, `spnego-proxy` uses the native GSS-API framework (Heimdal) to
acquire SPNEGO tokens from the default Kerberos credential cache. This works
with tickets obtained through `kinit` or the macOS Kerberos SSO extension.
The proxy first checks credentials when a request needs a token. A missing
ticket therefore shows up on that request. Startup makes no KDC request.

For example, to listen on port 3128, run the following commands.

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

- `-spn` sets the service principal name. The default is derived from the
  upstream proxy host as `HTTP@<proxy-host>`.
- `-debug` enables debug logging.

### Linux and Windows (password-based mode)

On non-macOS platforms, or when `-user` is specified on macOS, the proxy uses
the pure-Go `gokrb5` library with password-based authentication.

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

### macOS with explicit password

When `-user` is provided on macOS, the proxy uses the `gokrb5`
password-based path:

```bash
./spnego-proxy \
    -addr 127.0.0.1:3128 \
    -proxy upstream-proxy.example.com:8080 \
    -config /etc/krb5.conf \
    -user myuser \
    -realm EXAMPLE.COM \
    -password-file /path/to/password
```

### Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-addr` | `127.0.0.1:8080` | Listen address. |
| `-proxy` | none | Upstream proxy address. Required. |
| `-spn` | derived from `-proxy` | Service principal name. Native macOS GSS uses `HTTP@<proxy-host>`. Password mode uses `HTTP/<proxy-host>`, including on macOS with `-user`. |
| `-debug` | `false` | Enable debug logging. Logs omit user information from the authority of a request URL. Paths and queries remain visible. |
| `-config` | none | Kerberos configuration file path for password mode. |
| `-user` | none | Kerberos user name. Setting it selects password mode, including on macOS. |
| `-realm` | none | Kerberos realm for password mode. |
| `-password-file` | none | Password mode only. If omitted, the proxy prompts on a terminal and fails with non-terminal stdin. See [Password handling](#password-handling) and [Kerberos account lockout protection](#kerberos-account-lockout-protection). |
| `-password-tries` | `4` | Password mode only. Maximum unconfirmed password proofs before a pause. Range 0 to 4294967295. `0` disables the pause. |
| `-password-pause` | `17m` | Password mode only. Wait after the proof limit is reached. Must be greater than zero. |
| `-cb-threshold` | `3` | Consecutive credential acquisition failures before the breaker opens. Range 1 to 4294967295. |
| `-cb-timeout` | `30s` | Time the breaker stays open and minimum wait after each refresh. Must be greater than zero. |
| `-dial-timeout` | `30s` | Limit for one connection attempt, covering name lookup, TCP and TLS together. `0` disables it. |
| `-read-timeout` | `30s` | Time to receive a client request head. `0` disables it. |
| `-response-timeout` | `5m` | Limit for the next bytes of a response from the upstream proxy or a direct target. `0` disables it. See [Response timeout](#response-timeout). |
| `-tunnel-setup-timeout` | `10m` | Limit from CONNECT admission to its outcome. `0` disables it. See [Tunnel setup timeout](#tunnel-setup-timeout). |
| `-idle-timeout` | `5m` | Idle limit and blocked write limit for an open CONNECT tunnel. `0` disables it. See [Idle tunnel timeout](#idle-tunnel-timeout). |
| `-keepalive` | `30s` | TCP keep-alive period on both connections for HTTP and CONNECT. `0` disables it. With the default, a dead peer is noticed after about five minutes. |
| `-drain-timeout` | `30s` | Time after SIGINT or SIGTERM before the process ends. `0` ends the process at the signal. See [Shutdown](#shutdown). |
| `-max-conns` | `512` | Maximum client connections served at once. `0` or less means no limit. See [Connection limits](#connection-limits). |
| `-connect-ports` | `443` | Comma-separated ports allowed for CONNECT tunnels. An explicit `*` allows all valid ports. An empty value exits with status 1. |
| `-allowed-ips` | empty | Comma-separated allowed client IP addresses or CIDR ranges. Empty means all addresses. A non-loopback listener with an empty list logs one startup WARN line. |
| `-noproxy` | empty | Comma-separated hosts, domains, IP addresses or CIDR ranges that bypass the upstream proxy. Also reads `NO_PROXY` and `no_proxy`. Supports `*.domain`, `.domain` and `*`. |
| `-forwarded` | `false` | On the upstream route only, append an RFC 7239 `Forwarded` entry with an obfuscated client identifier. Earlier entries remain in order. |
| `-x-forwarded-for` | `false` | On the upstream route only, send one `X-Forwarded-Proto: http`, one `X-Forwarded-Host` with the request target host and port, and append the client address to `X-Forwarded-For`. |
| `-upstream-tls` | `false` | Use TLS for the upstream proxy connection. |
| `-upstream-ca` | none | CA certificate file for upstream TLS verification. |
| `-upstream-tls-insecure` | `false` | Skip upstream TLS certificate verification. |
| `-version` | `false` | Print version information and exit. |

Negative durations, an empty port list or a limit outside its range stop
startup with status 1. Unknown flags or invalid flag syntax exit with status 2.

### HTTP connection reuse and shutdown

The proxy accepts one empty line before a request and requires CRLF in
request heads. The 1 MiB limit counts the request line, fields and final
CRLF. A longer request line gets 414 and a longer head gets 431. A request
with both `Transfer-Encoding` and `Content-Length` gets 400. An HTTP/1.0
request with any `Transfer-Encoding` gets 400 and closes.

HTTP/1.1 client connections can carry successive requests, including after
responses with bodies. HTTP/1.0 connections close after each response.

A local error keeps the HTTP/1.1 connection open if the proxy has
admitted the client, read a valid non-CONNECT
request in full, sent no response bytes for it (even a 1xx), received
no `close` option and is still serving. The proxy never drains a body just
to allow reuse. The usual read timeout and `-max-conns` still apply.
Otherwise it sends `Connection: close` and closes. This includes a bad or
incomplete request, any CONNECT refusal, an address denial and a full
proxy. Silence before a request closes the connection without an answer.
A partial head at the deadline gets 408.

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
after it: the response carries `Connection: close` when its header is serialised
after shutdown starts, and a response already past that check may still be
serialised in full.

## Standards compliance

`spnego-proxy` implements RFC 9110 (HTTP Semantics) and RFC 9209
(Proxy-Status) throughout its request and response handling:

- **Via header (RFC 9110 §7.6.3):** The proxy appends a `Via` entry to
  both forwarded requests and responses, using a randomly generated
  pseudonym to identify each proxy instance. Via records the received
  version without the `HTTP/` prefix. For example, an HTTP/1.2 request
  gets `1.2 <pseudonym>`. Incoming requests whose
  `Via` header already contains the proxy's own pseudonym are rejected
  with `502 proxy_loop_detected` to prevent routing loops.

- **Proxy-Status header (RFC 9209):** All error responses include a
  structured `Proxy-Status` header (e.g.,
  `spnego-proxy; error=connection_timeout`) for machine-readable
  diagnostics.

- **Informational responses:** See [interim response handling](docs/http-proxy-standards-requirements.md#f2-interim-responses)
  for the HTTP version rules on upstream and `-noproxy` routes.

### Forwarding and TRACE

On the upstream route, `-x-forwarded-for` still appends the client address.
It replaces **all** X-Forwarded-Proto and X-Forwarded-Host lines with
`http` and the request target's host, including an explicit port.
Even a trusted proxy in front loses its values here. Use `-forwarded`
(RFC 7239) to keep the entry of every hop. With `-x-forwarded-for` off
the three fields pass unchanged after hop-by-hop removal. Neither flag adds fields to direct requests.

Use a path starting with `/` or an absolute URL with a host. Only OPTIONS
accepts `*`. CONNECT requires `host:port`. Other target forms get 400.
A path may start with `//` and contain `@`.

Path and query reach the next server octet for octet, for every method
except CONNECT. This includes a lone percent sign, characters outside
RFC 3986 such as `|`, octets above 0x7F, dot segments and a `#`. An
empty path becomes `/`. For OPTIONS it stays empty towards the upstream
proxy, and a direct target gets `*` if there is no query. Serving such octets
departs from RFC 9112 §3.2, which advises to refuse invalid targets.
Control characters, DEL and spaces get 400. So does a `#` directly after the host.

A TRACE with `Max-Forwards: 0` gets a local 200 `message/http` echo of
the received request before forwarding changes. The proxy removes user
information from the authority of the target URL. It omits each field
and its continuations if the name contains any of these words, ignoring ASCII case.

`auth`, `cookie`, `token`, `secret`, `password`, `session`, `key`, `jwt`, `signature`

Keep secrets out of TRACE. The rest of the request line, including the
path and query, and all other fields remain visible, even when they
repeat a value from an omitted field.

### Response handling

The proxy strips `Proxy-Authentication-Info` from upstream responses.
For an HTTP/1.1 client it adds chunked framing to a CONNECT refusal
whose body would otherwise end at connection close. This lets the
client recognise an interrupted refusal.

The proxy reads the answer while a request body is on its way. If the
server refuses the body with a 4xx or 5xx, the proxy stops the upload and
closes the server connection after the answer. If the answer pauses for five
seconds, or for half of a shorter `-response-timeout`, the proxy ends its
side of that connection, because the server may be reading the request to
its end. It does not do so if only the end of the connection ends the answer,
because a cut would then look like the end. The client gets the refusal with
`Connection: close` and up to five seconds to end its upload. The proxy does
not pass on a 407 from the upstream proxy: the client gets a 502 with
`received-status=407` instead. A 2xx or 3xx
is relayed beside the upload, and both connections stay usable if the
body arrives in full. If the server ends its side after such an answer, the
rest of the upload has five seconds. If the client ends the body early, the
server learns it and may complete its answer. If the server closes without
an answer, the client gets a 502. A warning in the log names each answered request whose body
was not sent in full. With `Expect: 100-continue`, a final answer before
the body starts ends the exchange.

### Malformed responses

A response head may have at most 1 MiB, from the status line through the
empty line. Each interim and final head counts afresh, and content does
not count. The proxy refuses a larger head on both routes and for CONNECT.
It checks as data arrives, and does not wait for the end of a line.

The proxy accepts LF alone as a line ending in interim and final
response heads on both routes, including CONNECT. The proxy sends
CRLF to clients. Request heads require CRLF. Chunk framing is unchanged.

An excessive head, invalid HTTP, forbidden octets in a field, an invalid
or conflicting `Content-Length`, an HTTP/1.0 response with `Transfer-Encoding` and a
`101 Switching Protocols` all lead to 502 with `error=http_protocol_error`
on either route. The proxy ignores `Content-Length` on a 2xx to CONNECT,
even if the value is invalid.

A server that closes the connection without answering gives
`error=connection_terminated` instead.

Whitespace between a response field name and its colon is removed, as
RFC 9112 §5.1 requires of a proxy, and the response is forwarded. A response
without `Date` gets one with the time of receipt, including an upstream CONNECT success.

## Architecture

The project uses Go build tags to separate platform-specific authentication:

- `main.go` handles startup, listener warnings and shutdown.
- `cli.go` defines the flags, validation and configuration wiring.
- `internal/proxy` contains request handling, forwarding, tunnels, limits and
  authentication providers.
- `auth_gss_darwin.go` handles macOS CGO-based GSS-API token acquisition.
- `gss_darwin.c` and `gss_darwin.h` contain C helpers for GSS-API calls.
- `auth_gokrb5.go` handles pure-Go `gokrb5` password authentication on all
  platforms.
- `auth_notdarwin.go` handles platforms without native GSS-API support.

## Security considerations

### Deployment model

This proxy is designed as a per-user localhost tool, similar to
[cntlm](https://cntlm.sourceforge.net/) and
[px-proxy](https://github.com/genotrance/px). It accepts connections from any
process that can reach its listener (default `127.0.0.1:8080`). When binding
to a non-loopback address, use `-allowed-ips` to restrict access. A client
outside a configured allowlist gets 403 `http_request_denied`. A non-loopback
listener with an empty `-allowed-ips` logs one startup WARN and continues
serving.

### CONNECT tunneling

CONNECT tunnels are restricted to port 443 by default. Use
`-connect-ports` with a comma-separated list to allow other ports, or
`-connect-ports '*'` to allow all valid ports. An empty list stops startup.
The proxy compares decimal port values, so `0443` and `443` are the same port.
A CONNECT target must be `host:port` with a port value from 1 to 65535. A
CONNECT with `Transfer-Encoding` or declared content is refused. A refusal is
the last thing on that client connection, and the proxy processes no later
request on it.

On upstream success, the proxy preserves end-to-end fields, including
separate repeated lines in their original order. It appends its Via after
the received ones and adds Date if missing. It removes hop-by-hop fields,
proxy authentication fields and message framing. Tunnel data starts after
the empty line. A direct CONNECT still gets a local reply with Via.

### Tunnel setup timeout

The proxy starts a single `-tunnel-setup-timeout` (default 10 minutes) when it
admits a valid CONNECT. This covers authentication, DNS, TCP, TLS, the
upstream request, interim answers and any retry. A 407 on CONNECT causes
one retry on a new connection with a fresh token if a ticket is available.
A second 407 becomes 502 with `received-status=407`. Other methods get that
502 immediately and are never replayed.

The first timeout wins. Each connection attempt has one `-dial-timeout`
(default 30 seconds) for DNS, TCP and TLS together. When setup expires
the client gets 504. The body names the limit and the unfinished step.
With the defaults, silence while waiting for the CONNECT answer usually
triggers `-response-timeout` first, after five minutes. That gives 504
`connection_read_timeout`. The table below covers the setup timer.

When a name has both IPv4 and IPv6 addresses, the preferred family
normally gets a 250 ms head start. If the first connection stalls, the
delay before trying the other family is a quarter of the shorter of
`-dial-timeout` and the remaining CONNECT setup time, bounded to 10–250 ms.
Disabled limits are ignored. With neither limit the delay is 250 ms.
The timer starts after DNS, so a slow lookup can leave too little time
for a second attempt.

| Step | Error |
| --- | --- |
| Obtaining a token | `proxy_internal_error` |
| Looking up a name | `dns_timeout` |
| Connecting or negotiating TLS | `connection_timeout` |
| Sending CONNECT | `connection_write_timeout` |
| Waiting for the answer | `http_response_timeout` |

### Idle tunnel timeout

CONNECT tunnels are closed after 5 minutes of inactivity by default.
Use `-idle-timeout` to adjust or `-idle-timeout 0` to disable.

Transport activity in either direction refreshes the tunnel's shared idle
budget. Received bytes and bytes accepted by the kernel for writing count
as progress. The answer to CONNECT does not, even if the client reads it late.
With TLS to the upstream proxy, only bytes of the tunnel count.
A TLS alert, a session ticket or a key update does not, but a record that is
still arriving does. A one-way transfer stays open while that progress occurs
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

With plain TCP or TLS 1.3 to the upstream, either side can finish sending
while the other keeps sending. With **TLS 1.2** the target never learns
that the client finished sending. A target waiting for that signal can
stall until the idle limit. Ending the download ends the upload too. Data
the target has yet to receive is lost and the client sees a normal end.

If a TLS upstream closes TCP without sending `close_notify`, the proxy
relays the bytes it has received and resets the client connection.
This applies to tunnels and to HTTP responses whose body ends when the
connection closes. The tunnel log gives `remote_aborted` as the reason.
v1.3.11 reported a clean end in both cases.

The default `-keepalive 30s` requests a probe on each TCP connection after
30 seconds of silence, then every 30 seconds. Nine unanswered probes detect
a dead peer in about five minutes where the OS supports these settings.
Each established tunnel logs its target, client, upstream if used, bytes
sent each way and the reason it closed.

### Connection limits

`-max-conns` defaults to 512. A client counts from admission until close,
including idle HTTP connections, CONNECT setup, half-closed tunnels and
final drains. Upstream, target and KDC connections are separate. Zero or
less removes the limit.

Up to 64 extra clients each hold a descriptor while waiting or being
refused. Each gets a place within three seconds or an empty 503 with
`proxy_internal_response`, `Connection: close` and no `Retry-After`.
The IP allowlist still applies immediately. With more than 64 waiting, clients in the listen
queue can wait longer. The request deadline starts on admission.

The proxy holds at most 1 MiB per direction for tunnel or refusal data,
excluding headers and socket buffers. A final drain lasts at most five
seconds. At that limit the receiver can lose both held bytes and bytes
accepted by TCP but still unacknowledged.

### Shutdown

`-drain-timeout` defaults to 30 seconds. When it expires the proxy cuts
remaining connections, including tunnels in their final drain.
**`-drain-timeout 0` ends the process at the signal.**

### Response timeout

`-response-timeout` (default `5m`, `0` disables it) limits how long the proxy
waits for the next bytes of a response, from the upstream proxy or from a
`-noproxy` target. It covers plain requests and the answer to a `CONNECT`.
Every byte received restarts the wait, so a long download is not cut off.
Time spent sending the request or waiting for a slow client does not count.
For ordinary requests `-response-timeout 0` restores the unlimited wait.
For an unlimited wait for a CONNECT answer also set `-tunnel-setup-timeout 0`.

If no response head arrives in time, the client gets a `504` with
`Proxy-Status: spnego-proxy; error=connection_read_timeout`. If the server
stalls later, in the body, the proxy closes both connections and the client
sees an incomplete message. An established tunnel is governed by
`-idle-timeout` alone.

### Upstream TLS

By default, proxy-to-upstream connections use plain TCP. Use `-upstream-tls`
to encrypt the link. The proxy verifies the certificate chain and the
proxy host unless you set `-upstream-tls-insecure`. A PEM bundle supplied
with `-upstream-ca` replaces the default roots.

The proxy does not require a revocation check. In Linux tests with both
default roots and a custom bundle, it fetched neither a certificate
revocation list nor an OCSP response. It accepted a valid chain with
no stapled OCSP response and with a malformed one. Other platforms may
apply their own trust policies.

### Kerberos configuration

Password mode uses KDCs listed for the realm in `krb5.conf`. If none
are listed, set `dns_lookup_kdc = true` to discover them with
`_kerberos._tcp.<REALM>` SRV records. The default is false. The proxy
tries lower priority numbers first and uses DNS weights within each
priority. A target of `.` means there is no service. Discovery is part
of the 30-second attempt and only runs on demand. A silent KDC can
give way to the next server before a password proof has been sent.

In password mode, set `default_tkt_enctypes` for login requests and
`default_tgs_enctypes` for service ticket requests in `[libdefaults]`.
Separate names with spaces. Commas are not separators. Each list
keeps the supported types in the order you give them. If
either list has no supported type, the proxy names the setting and
exits with status 1 before reading the password or contacting a KDC.

`permitted_enctypes` does not restrict these two request lists. In a
test with only AES256 permitted there, both requests still offered
AES128 and AES256 in their respective configured orders. To restrict
what the proxy offers, set both request lists explicitly.

The proxy uses the service host to look up `[domain_realm]` without
regard to case. An exact host takes precedence over the longest matching
domain suffix. The login realm stays as given by `-realm`. The
`clockskew` tolerance applies to new ticket start times and never
extends a ticket's expiry.

If the KDC answers a password proof with error 37 (clock skew), the proof
counts towards `-password-tries`. With the defaults, four such replies
pause password logins for up to 17 minutes. Correcting the clock does
not end the pause early. If the KDC accepts the proof and the proxy then
rejects the ticket locally for clock skew, the proof costs no try.

A ticket whose session key cannot be used counts as a failed attempt. The
proxy never keeps it and goes on using a ticket that it already holds.
The next eligible attempt asks for another one.

Each token carries the current second of the system clock, also after the
clock was set back. The microseconds are a number and not the time. After a
backward step the numbers continue above those already used, so that a service
does not take a token for a replay. There are a million numbers. Some would
repeat after more tokens than that in one second, or after many backward steps
under load. The
`-cb-timeout` and `-password-pause` intervals follow the elapsed time.

- Ensure `krb5.conf` is read-only and owned by root or the service account.
- `KRB5_CONFIG` and `KRB5CCNAME` environment variables affect authentication
  behaviour.
- Run the proxy in an environment where unauthorised modification of these
  files and variables is not possible.

### Password handling

With password-based authentication (`-user`), the proxy builds a temporary
Kerberos client for each password login and destroys it before token
acquisition returns. For ticket reuse and login timing, see
[Kerberos account lockout protection](#kerberos-account-lockout-protection).
Go cannot reliably scrub string-backed memory, so the library's password
string may remain in memory after the request.

The proxy refuses a password file of more than 4096 bytes, line ending
included, and exits at startup.

At startup the proxy waits for a writer if the password file is a pipe.
Later reads wait within the read deadline for a writer to supply data and
close the pipe. Supply a fresh value for each read, including the second
read during login and one for each request refused while the breaker is
open or logins are paused. A timeout discards incomplete input. An empty regular
file is unavailable immediately. Replacing the pipe with a readable file
restores access on the next read.

With `-password-file`, the proxy re-reads the file before each password proof
and before starting a login. A corrected password therefore
takes effect without a restart. The file must stay readable with the required
permissions (0600 or 0400) while the proxy runs. The copy read at start-up is
zeroed immediately. Trailing CR and LF characters are stripped before
comparison and use. A password typed at the terminal when `-password-file` is
omitted has no file to re-read, so the proxy keeps one copy in memory for the
lifetime of the process. Use the macOS credential cache where available to avoid storing a password.

### Kerberos account lockout protection

Password mode requires a KDC reachable over TCP. The first login request
has no password proof. If challenged, the proxy reads the password again
and sends one proof, even if the reply is lost. Each request that needs a
ticket joins the current attempt or starts one. The attempt has 30 seconds
in total and continues if a client leaves. Each password file read after
startup has at most five seconds within that limit. A slow read can
therefore leave time to fetch a service ticket using a still valid TGT.
An open breaker refuses requests without waiting for a slow file.
During a password pause with no usable TGT, a file check to choose
between 500 and 503 takes at most 10 ms.
No request means no KDC traffic.

On macOS a stuck native GSS call blocks new logins until it returns.
Requests waiting for that login get 503 at the 30-second deadline.
This timeout does not count towards the circuit breaker.

After three failed attempts (`-cb-threshold`), the breaker opens for 30
seconds (`-cb-timeout`). The next attempt after that interval is a probe.
Success clears the failure count. A failed probe starts another interval.
A missing password alone does not count as a failed attempt. If no TGT is
held, a missing or empty file gives 500 even while the breaker is open,
because waiting does not help. If the file takes longer than 10 ms to read
then, the client gets 503, unless the KDC has rejected the password.
Cached tickets can still serve traffic while the breaker is open or a login is in progress.
The proxy requests non-renewable TGTs and replaces them on demand.

A KDC rejection (error 24) stops login with that password value.
The proxy warns immediately and checks again every five minutes while
the value remains rejected. Editing
the file lets a different value through. Restoring the rejected value
leaves it stopped until the KDC accepts a proof or the process restarts.
A terminal password can only be changed by restarting.

The pause stops password logins only. Cached tickets remain usable.
Sending a proof adds one to the `-password-tries` count. Confirmation
by the KDC subtracts that one and leaves earlier unconfirmed proofs
in the count. After a quiet interval of `-password-pause` since the
last such attempt ended, the count resets when no attempt is running.

These risks remain with the limits in place:

- **Failed logons.** With the defaults, one proxy process causes at most four
  failed logons before each pause of 17 minutes. A directory that locks at 10
  failures and forgets them after 15 minutes never locks because of this
  process alone. This holds under four conditions:
  - The directory counts each sending at most once and never counts the proof
    that was accepted. The directory counts the failure within one minute of
    the end of the attempt or never.
  - The directory forgets after 15 quiet minutes. For a longer time,
    `-password-pause` must be that time plus 2 minutes. For a lock at four
    failures or fewer, `-password-tries` must be lower than that.
  - The proxy is not restarted and no second process uses the account. Each
    restart and each further process adds up to `-password-tries` failed
    logons.
  - The directory counter is clear when the proxy starts and nobody else
    fails to log in. Failures elsewhere add to the four. A failure that falls
    into the pause also keeps the directory from forgetting them.
- **With `-password-tries 0`** no such bound exists. If KDC answers are lost,
  a wrong password can cost a failed logon in each attempt. The first
  `-cb-threshold` attempts can follow each other as fast as they fail, and
  after them one can start each `-cb-timeout`. With defaults that allows up to
  33 attempts in 15 minutes. Two wrong values that alternate in the file can
  then lock the account.
- **A wait with a good password.** After four wrong passwords in a row, the
  correct password must wait or the proxy must restart. The same happens
  after four logins whose answers were lost.
- **Logins beside traffic.** The proxy logs in when 5/6 of its TGT lifetime
  has passed while requests continue. A wrong password can therefore be
  reported while everything still works.
- **Tickets in memory.** The proxy holds the TGT and service ticket until
  they end. Anyone who can read the process memory can use them until then.
- **An upstream that refuses everything** causes at most one refresh in each
  `-cb-timeout` period while clients ask. That adds to attempts that fetch a
  ticket when none is held, at the start and after each ticket ends. An
  attempt can take several messages and up to 30 seconds. On macOS the proxy
  cannot replace a refused ticket in the cache, and a new `kinit` is needed.
- **Several processes and restarts.** Each proxy process spends its own
  failed logons. A restart forgets the mark and the count, so a supervisor that
  restarts the proxy repeatedly removes the protection.
- **500 and 503 responses.** A 500 with `proxy_configuration_error` means
  somebody must correct the password, its file, `-user`, `-realm` or `-spn`.
  A 503 with `Retry-After` means a client can try again after that time. It
  does not promise that the KDC is back then. With a wrong `-user` the
  answers can change between the two because an open breaker hides the cause
  for `-cb-timeout`.
- **A stop that is not the password's fault.** A forged error, or a new
  password that has not reached the KDC, can stop a good value. A restart
  clears it.

### CGo boundary (macOS)

The macOS GSS-API integration uses C code that has been reviewed for
buffer safety. All buffers are bounds-checked (`snprintf`, explicit
length limits) and resource cleanup is handled in all code paths.

### Logging

The proxy logs structured JSON via `slog`. A request carrying both
`Transfer-Encoding` and `Content-Length` now produces a 400 and an ERROR
(`failed to read request`). The response path still removes the length
and logs `TE/CL conflict resolved` at WARN.

See [the log changes for v2](docs/upgrading-to-v2.md#adapt-error-and-log-parsers)
for message names, levels and fields.

Security-relevant events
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
