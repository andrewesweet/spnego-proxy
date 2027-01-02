# spnego-proxy Blood port

A Blood implementation of `spnego-proxy`, an HTTP proxy that adds SPNEGO
(Kerberos) authentication for clients that do not support it. It forwards
requests to an upstream proxy with a `Proxy-Authorization: Negotiate` header and
keeps CONNECT tunnel payloads opaque.

Build on Linux with Blood 0.0.30, MIT Kerberos and OpenSSL 3 development
headers and libraries. From this directory run `blood build proxy.main -o proxy`,
then `./proxy -help`. Run the port tests with `blood test`. The lab runs
additional process checks with Python 3 and a disposable MIT KDC.

### Release build with a profile

The lab builds the [worker](design.md) with full link-time optimisation.
Use the same settings to reproduce the [comparison](CEILING.md).

```sh
BLOOD_TOOLCHAIN=0.0.30 BLOOD_CC=clang-20 blood build proxy.main --lto full --pgo use=proxy.profdata -o proxy
```

Keep `--lto full` when collecting and using the profile. Changing the
link step makes many of the counts unusable. The profile tells
the compiler which code runs often. It changes speed and size, never what the
proxy does, and a build without it is complete. Take clang 20, which made the
profile. Blood uses the newest `clang-NN` it finds, or the one in `BLOOD_CC`. It
refuses `--pgo` if that name does not begin with `clang`.

`tools/profile.sh` takes the profile. It builds a proxy that counts, runs the
lab's S1max, S2, S3 and S4 for about four seconds each, then merges the
counts. S1max also runs with 512 connections and with a changing field.
The script names what it needs. Two runs never give the same
file, because each counts what its machine managed in that time. The compiler
uses the proportions, and those stay about the same.

Take the profile again after every change of the code, and commit it last.
Nothing breaks if you don't. The compiler finds the functions that changed, warns
with `stale fn(s)` and their names, and builds them without a profile. So the
gain shrinks with each change, and the warning is the only sign of it.

## Authentication

This port uses password mode. `-user`, `-realm` and `-config` are required.
`-password-file` names a file whose value is re-read before each Kerberos login.
Without it, the proxy prompts on a terminal at start-up and keeps one copy in
memory until the process exits.

The proxy uses the realm’s `kdc = host[:port]` entries in `krb5.conf` when
present. These take precedence even if none can be reached. Port 88 is the
default. With no entries, `dns_lookup_kdc = true` in `[libdefaults]` enables
a DNS SRV lookup of `_kerberos._tcp.<REALM>`. **Blood defaults to true** when
the setting is absent. Set it to `false` to disable discovery.

Lower numbered priorities come first. Weight determines the draw among peers
at the same priority. A target of `.` means no service. An empty or unusable
answer is a failed attempt. Discovery shares the attempt’s 30-second deadline
and runs only when the proxy needs a KDC. Kerberos uses TCP. This port does
not use Kerberos over UDP, a KDC proxy or the platform cache.
Run `sh tools/check_srv.sh` here for the tests that need a KDC and a name server.
`blood test` skips them. The Linux build links `libresolv` for DNS queries.

MIT Kerberos chooses request encryption types. In tests with MIT 1.20.1
and a disposable KDC, `permitted_enctypes` supplied the defaults when
`default_tkt_enctypes` (login) and `default_tgs_enctypes` (service) were
absent. With explicit lists, the KDC saw the configured order for each
request. **Do not rely on `permitted_enctypes` alone as a restriction.**
With only AES128 permitted there, explicit AES256 lists still obtained
both tickets. Set all three lists consistently.

The proxy checks the start of each new TGT and service ticket against
local time using the configured `clockskew`. With the disposable KDC
90 seconds ahead or behind, a tolerance of 5 seconds rejected the grant
and 180 seconds allowed it. A verified password proof still counts as
accepted when the proxy rejects the ticket locally.

The proxy requests non-renewable TGTs. The first AS request carries no proof. A
password challenge causes a second read of the file just before the single
proof. The proxy sends no copies to a replica or a primary.

The password file must not be accessible by group or others, for example mode
`0600` or `0400`. It may hold at most 4096 bytes including line endings. Trailing
CR and LF bytes are removed, and a zero byte is refused. The start-up value is
zeroed after the initial read when a password file is used.

The initial read accepts a pipe. Once serving, the proxy gives each file
read up to 250 ms, or the time left in the login attempt if shorter.
One task reads the file. If it stalls, the proxy treats the password as
missing until that read ends. Later requests start no further reads in the
meantime. The proxy discards a late result and reads afresh next time.
A usable service ticket still works. If the read never returns, restart
the proxy after restoring the file.

When the KDC rejects a proof, the rejected password value is marked and no
further login is sent with that value. Another value can be tried. An accepted
proof or a restart clears the mark. Rejecting another value replaces it.
Editing the file and restoring the rejected value cannot unblock it. A password typed at the terminal cannot change, so its
mark lasts until a restart. A rejection is warned about immediately and then
every 5 minutes while it stands, with the file rechecked at the same interval.

## Upstream TLS

With verification on, OpenSSL checks the chain, validity dates, server
purpose and the host in `-proxy`. A PEM bundle supplied with `-upstream-ca`
replaces the default roots. Include only certificates you intend to trust.
The tests used an issuing CA alone, without its root.

The proxy does not enable certificate revocation checks
by CRL or OCSP. In a local test it accepted a revoked leaf even with
the issuing CA's revocation list in the bundle. An explicit OpenSSL
CRL check rejected the same leaf.

The proxy sends a DNS name in SNI without a final dot, even with
`-upstream-tls-insecure`. IP literals omit SNI. The system resolver still
receives the final dot on both routes. For a hosts file, include the exact
spelling used, including the dot for an absolute name.

With OpenSSL 3.0.13 the local TLS tests rejected a common name alone,
a partial wildcard and a DNS alternative name spelling an IP address.
They accepted a wildcard covering one complete leftmost label and an
IP alternative name matching the address.

## Flags

Durations use Go duration syntax such as `30s`, `5m` or `1m30s`. Integer and
duration syntax errors exit with status 2. Invalid values and other start-up
errors exit with status 1. `-h` and `-help` show usage and exit 0. Both one-dash
and two-dash forms are accepted.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8080` | Listener address. Required and must not be empty. |
| `-allowed-ips` | empty | Comma-separated client IP addresses or CIDR ranges. Empty allows all clients. Invalid entries fail start-up. |
| `-cb-threshold` | `3` | Consecutive token acquisition failures that open the circuit breaker. Integer from 1 to 4294967295. |
| `-cb-timeout` | `30s` | Circuit breaker cooldown. Must be greater than zero. |
| `-config` | empty | Kerberos configuration file. Required in password mode. |
| `-connect-ports` | `443` | Comma-separated ports allowed for CONNECT tunnels, or `*` for every valid port. An omitted value means 443. An explicit empty value or a value containing only separators and white space exits 1. |
| `-debug` | off | Enable debug logging. |
| `-dial-timeout` | `30s` | Limit C for one connection attempt, covering name lookup, TCP and TLS together. All addresses tried share one limit. Zero disables it. |
| `-drain-timeout` | `30s` | Limit D from SIGINT or SIGTERM to process exit. Zero ends the process at the signal. |
| `-forwarded` | off | Append an RFC 7239 `Forwarded` entry with an obfuscated client identifier and keep earlier entries in order. |
| `-idle-timeout` | `5m` | Limit T for silence and for a blocked write in an open tunnel. Zero disables it. |
| `-keepalive` | `30s` | TCP keep-alive period for client and far-side connections. Zero disables it. |
| `-max-conns` | `512` | Limit K on client connections served at the same time. Zero or less means no limit. |
| `-noproxy` | empty | Comma-separated hosts, domains, IP addresses or CIDR ranges routed directly. Supports `*.domain`, `.domain`, CIDR and `*`. Falls back to `NO_PROXY` or `no_proxy` when empty. |
| `-password-file` | empty | Path to the password file. Prompts on a terminal when empty. |
| `-password-pause` | `17m` | Limit Z without a password proof after M unaccepted proof sendings. Must be greater than zero. |
| `-password-tries` | `4` | Limit M on unaccepted password proof sendings before the pause. Integer from 0 to 4294967295. Zero switches the limit and pause off. |
| `-proxy` | empty | Upstream proxy address. Required and must not be empty. |
| `-read-timeout` | `30s` | Deadline for reading a client request head. Zero disables it. |
| `-realm` | empty | Kerberos realm. Required in password mode. |
| `-response-timeout` | `5m` | Limit R for the next byte of a response, including an interim response or a refusal body. Zero disables it. |
| `-spn` | derived from `-proxy` | Service principal name, as `service/host` or `service@host`. The default is `HTTP/<proxy-host>`. |
| `-tunnel-setup-timeout` | `10m` | Limit S from admission of a valid CONNECT to its outcome. Zero disables it. |
| `-upstream-ca` | empty | Path to a PEM bundle of CA certificates for upstream TLS verification. |
| `-upstream-tls` | off | Use TLS for the upstream proxy connection. |
| `-upstream-tls-insecure` | off | Skip upstream TLS certificate verification. Logs a warning and is not recommended. |
| `-user` | empty | Kerberos user name. Required in password mode. |
| `-version` | off | Print version information and exit 0. |
| `-x-forwarded-for` | off | On the upstream route, replace all incoming `X-Forwarded-Proto` lines with `http` and all `X-Forwarded-Host` lines with the request target host and explicit port, then append the client address to `X-Forwarded-For`. When off, all three fields remain as they were after hop-by-hop removal. |

A negative duration fails start-up with status 1. This covers `-dial-timeout`,
`-read-timeout`, `-drain-timeout`, `-keepalive`, `-idle-timeout`,
`-response-timeout`, `-cb-timeout`, `-tunnel-setup-timeout` and
`-password-pause`. Zero keeps each flag's own meaning. Integer flags such as
`-max-conns` are not duration flags.

## Limits

| Name | Value | Applies to |
| --- | --- | --- |
| C | `-dial-timeout`, default `30s` | One connection attempt, including name lookup, TCP and TLS. |
| D | `-drain-timeout`, default `30s` | Time from SIGINT or SIGTERM to process exit. `0` exits at the signal. |
| K | `-max-conns`, default `512` | Client connections served at once. Zero or less is no limit. |
| S | `-tunnel-setup-timeout`, default `10m` | Admission of a valid CONNECT to its outcome. Zero disables it. |
| R | `-response-timeout`, default `5m` | Wait for the next response byte. The time in which the kernel still sends the request does not count, but bytes in the server's own receive buffer are sent. The limit does not run while the proxy itself still holds a part of the request. Once the kernel holds the rest, a server that reads nothing is given up after twice this time at most. Zero disables it. |
| T | `-idle-timeout`, default `5m` | Shared tunnel silence clock and each direction's blocked-write clock. Zero disables it. |
| B | `524288` bytes | Bytes held for one direction of one exchange, including refusal data and excluding header sections. Fixed before the exchange starts. |
| F | `5s` | Final drain, and a client that takes nothing of a refusal. Fixed, no flag. |
| Q | `64` | Client connections above K that may wait or be refused while holding a descriptor. Fixed, no flag. |
| W | `3s` | Wait for a place in a full proxy before a 503. Fixed, no flag. |
| N | `-cb-threshold`, default `3` | Failure count that opens the breaker. |
| L | `30s` | Longest Kerberos attempt. Fixed, no flag. |
| M | `-password-tries`, default `4` | Unaccepted proof sendings before a pause. Zero switches it off. |
| Z | `-password-pause`, default `17m` | Pause after M unaccepted proof sendings. |

A server that answers an upload with a 4xx or 5xx gets no more of it. Some servers
go on with their answer only after the end of the request. So once the answer has
paused for 5 s, or for half of R if that is shorter, the proxy ends its side of
the connection and goes on reading the answer. An answer with neither
Content-Length nor chunked coding gets no such early end, because a server that
drops the rest there would leave a cut text that looks complete. That exchange
waits for the server, and R limits it.

The request head budget is 1 MiB (`1048576` octets) from the first request-line
octet through the final CRLF. An otherwise valid head up to that limit is
served. A head above the limit is rejected, even
without a line ending. An unfinished request line gets 414, and any later
overflow gets 431. There is one budget and no separate target limit. Bodies
stream and do not count against the head budget.

Each response head may also have up to 1 MiB, from the first octet of the
status line through the empty line. Every interim and final head has a
budget of its own. A larger one gives 502 with `error=http_protocol_error`,
even without a line ending, and the server connection is closed.

### Client connection limit

`-max-conns` counts served client connections from the moment a connection gets
a place until it is closed. This includes silent clients, idle keep-alive
connections, CONNECT requests in progress, open and half-closed tunnels, and
final drains. Upstream, target and KDC connections do not count.

A further client gets a place within W or a 503 with
`error=proxy_internal_response`, `Connection: close` and no `Retry-After`. Up to
Q clients above K may wait or be refused at once, each holding a descriptor. If
more than Q clients wait, later clients may wait longer than W in the listen
queue. A client excluded by `-allowed-ips` gets its 403 as soon as it is taken
and does not wait. The proxy does not process a waiting client’s request or contact the KDC or
upstream on its behalf until it has a place.

### Tunnel limits

S starts when a valid CONNECT is admitted and runs without reset through token
waiting, name lookup, TCP and TLS, each CONNECT, interim responses, a 407 and
its body, and a second CONNECT. It ends when the outcome settles. Expiry gives
504 with the `Proxy-Status` type for the step in progress.

T starts at the commit. Progress in either direction resets the shared idle
clock, and bytes passed on in a direction reset that direction's write clock.
The CONNECT agreement is no part of the tunnel. Its bytes reset only the client
write clock, and they add nothing to the tunnel byte counts.
With T disabled, a silent tunnel can remain until D. Time spent waiting for a
client place is covered by W, not by R, S or T.

B is 512 KiB per direction of one exchange, and 1 MiB per direction of an open
tunnel. The proxy stops reading at 256 KiB pending. One last transfer through a
pipe may fill the rest of B. Header sections do not count. The bound is
independent of traffic and duration.

F applies to a final drain after a cut or refusal and to a client that takes
nothing of a refusal. A cut tunnel ends with a reset where required. When F
expires, a living peer can lose at most B bytes still held by the proxy and
bytes already accepted by the proxy's TCP.

### Keep-alive and vanished peers

`-keepalive` applies to both connections and defaults to `30s`. With zero, TCP
keep-alive is disabled. With the default idle period and interval, Linux's
default nine probes notice a dead peer after about 5 minutes. Other kernels use
their own probe count.

## CONNECT tunnels

CONNECT defaults to port 443. A malformed target or a CONNECT that declares
content gets 400. A target port outside `-connect-ports` gets 403. A 2xx is sent
only when the far side agrees, and the proxy never sends a 2xx before that
agreement. Each CONNECT to the upstream proxy starts on a fresh connection.
After a 407 challenge to a CONNECT, the proxy makes exactly one second attempt
with a new token. A second 407 is refused. Other requests are not retried after
a 407.

The rule for an invalid `Content-Length` does not apply to a 2xx to CONNECT. Its
`Transfer-Encoding` and `Content-Length` fields are ignored in a 2xx, and the
next byte is tunnel data. An HTTP/1.0 response with `Transfer-Encoding` is
unusable and gives 502. Any other status with an invalid or conflicting
`Content-Length` is also unusable.

On an upstream 2xx the proxy forwards end-to-end fields in order, keeping
repeated lines separate. It removes hop-by-hop fields, proxy authentication
fields and body framing. If no `Date` remains, it adds the time it received
the response. It appends its own `Via` after the received lines. A direct
tunnel still opens with only the status line and the proxy's `Via`.

With TLS 1.2 to the upstream proxy, the target does not learn that the client
has ended its sending. With TLS 1.2 to the upstream proxy, the end of the
download also ends the upload. What the target has not got by then is lost, and
the client sees a normal end. A client that sends all its input, ends its
sending and waits for an answer can hang until T.

A refusal the proxy passes on carries the upstream's status and content prefix.
Its last `Proxy-Status` member is `spnego-proxy` with `received-status` and no
`error`. A refusal the proxy makes itself has an `error` type. A CONNECT refusal
closes the client connection after a final drain. Once refused, no later byte
on that connection is forwarded or answered.

`-drain-timeout 0` ends the process at the signal immediately. Open tunnels and
admitted CONNECTs continue until D, and D ends them with a reset where required.
Unlike R, S and T, D is not switched off by zero.

## HTTP behaviour

Request heads require CRLF, including the empty line. Response heads from an
upstream proxy or direct target accept CRLF or bare LF line by line, and all
lines sent to a client use CRLF. A request with both `Content-Length` and
`Transfer-Encoding` gets 400 with `http_request_error`, is not forwarded and
closes.

A request target is an origin path that starts with a slash, an absolute URI
with a host, or a single asterisk for OPTIONS. Anything else gets 400 with
`http_request_error` and is not forwarded. User information in an absolute
URI is removed first, and the request is served without it.

For every method except CONNECT, on both routes and in both forms, path and
query go on octet for octet. The proxy does not decode, encode or change case,
and it keeps dot segments and repeated slashes. A lone percent sign, a
printable character that RFC 3986 does not allow and an octet above 0x7F are
served unchanged. That departs from the advice in RFC 9112 section 3.2 to
answer 400 or 301. A `#` after the start of the path or query passes unchanged
too. A `#` straight after the host gets 400, as do control characters. Only an
empty path changes. It becomes `/`, except that an OPTIONS without a path stays
as it is on the way to the upstream proxy, and without a query too becomes `*`
for a direct target. A debug line shows U+FFFD in place of octets that
are not valid UTF-8.

The proxy reads the answer while it still sends the request. A final 4xx or
5xx ends the upload at once. The error is passed on with its body and
`Connection: close`, and later upload bytes are thrown away for up to F after
it. A final 2xx or 3xx does not end the upload: both bodies are delivered, and
then the connection closes. If the server takes none of the remaining upload
for R after its complete answer, the proxy ends the exchange.

`-read-timeout` starts once for each request while the proxy is ready for it and
is not restarted by arriving bytes. Expiry with no request byte closes silently,
including on a new connection. Expiry with a partial head gives 408 with
`http_request_error` and closes. The deadline stops after the head and bodies
still stream.

Errors use the same status and `Proxy-Status` cause as CONNECT for name lookup,
routing, connection and TLS failures. Direct connection failures name the
target rather than the upstream proxy. A CONNECT after a direct exchange gets a
fresh route choice, authority and port check, and a new connection.

`Via` records the received version on each hop. For HTTP/1.1 it appends
`1.1 <pseudonym>`, and for HTTP/1.0 it appends `1.0 <pseudonym>`, without the
HTTP name.

A non-loopback listener with an empty `-allowed-ips` logs one JSON WARN line
mentioning `-allowed-ips` before the first exchange and continues serving.

A local error keeps an admitted HTTP/1.1 connection open only when the request
is a valid non-CONNECT request with supported framing, the proxy has consumed
the whole request, no response byte including a 1xx has been sent for it, the
request has no `close` option and the proxy is still serving. Otherwise the
response carries `Connection: close` and the connection closes. A later
shutdown, timeout or peer departure cannot change an answer already started.

A terminal TRACE with `Max-Forwards: 0` returns a local 200 `message/http` echo
of the received request-line, fields and final empty line. The line keeps its
octets, also an empty path, and loses only user information. The echo omits any field
whose name contains `auth`, `cookie`, `token`, `secret`, `password`, `session`,
`key`, `jwt` or `signature`, ignoring ASCII case. It sets `Content-Length` to
the remaining length and closes with `Connection: close`.

## Kerberos account lockout protection

Only a client request or a 407 to it causes contact with the KDC. One attempt
runs at a time and a burst of waiting requests joins it. No request waits longer
than L for the KDC, and a failed attempt refuses every request in it at once.

Password mode holds a TGT and service ticket until they are no longer usable or
replaced. It replaces a TGT after 5/6 of its lifetime when a request arrives,
without delaying that request. A TGT refused with errors 20 or 32 is retired. A
TGT refused with 31 or 44 requires another login attempt before reuse,
unless login is barred.

A grant whose lifetime has already ended on arrival is a failed attempt and is
never used. So is a service ticket whose session key cannot make a token. A
usable service ticket stays in place, and a later attempt can fetch a new one.

Every token carries a new authenticator with the current wall time, also after
the clock was set forward and back. The proxy remembers the last 4096 seconds
with tokens one by one. A correction that lands further back, among still older
tokens, can give times that are ahead until the clock has passed them. Ordinary HTTP requests on an
already authenticated upstream connection need no new token. They continue
even with expired tickets or an open breaker, without starting a refresh.
When the connection has gone away before the request starts, the normal
token checks apply again. A CONNECT always uses a fresh upstream connection.
A 407 can trigger a service ticket refresh only if that request carried
a token. The proxy limits refreshes to one per `-cb-timeout`, while requests
with a usable service ticket continue. A CONNECT that meets a 407 gets a second
attempt with a new token. Any other request that meets a 407 gets 502 and is not
sent again.

N consecutive failures open the breaker. A success clears the count. A refusal after a rejected password
does not add a failure. A missing password file with no usable TGT ends as a
void and does not open the breaker. An open breaker refuses requests until its
cooldown ends, then admits one probe.

A Kerberos refusal is a 500 with `error=proxy_configuration_error` when the user
must correct configuration or credentials, or a 503 with
`error=proxy_internal_error` and `Retry-After` when time may cure it. Error
texts expose no account name, realm, KDC detail or local file path.

### What the user must be told

- Failed logons. With the defaults, one proxy process causes at most four failed
  logons before each pause of 17 minutes. A directory that locks at 10 failures
  and forgets them after 15 quiet minutes never locks because of this process
  alone. This holds only when the directory counts each sending at most once and
  never counts an accepted proof, counts a failure within a minute of the
  attempt end or never, forgets after 15 quiet minutes, the proxy is not
  restarted and no second process uses the account, and the directory counter
  starts clear with no other failed logins. For a longer directory memory,
  `-password-pause` must exceed it by at least 2 minutes. For a lock threshold of
  four or fewer, `-password-tries` must be lower.
- With `-password-tries 0` no such failed-logon bound exists. Lost KDC answers
  can let a wrong password cost a failed logon in each attempt. The first N can
  follow as fast as they fail, then one can start every `-cb-timeout`. At the default N and C, that allows
  up to 33 attempts in 15 minutes. Two
  alternating wrong values in the file can lock the account.
- A wait with a good password. Saving four wrong passwords in a row and then the
  right one requires waiting or restarting. The same applies after four logins
  whose answers were lost.
- Logins beside traffic. The proxy logs in when 5/6 of the TGT lifetime passes
  while requests continue, so a wrong password can be reported while traffic
  still works.
- Tickets in memory. The TGT and service ticket stay in process memory. Anyone
  who can read process memory can use them until then.
- An upstream that refuses everything causes at most one refresh per
  `-cb-timeout` while clients ask. That is on top of attempts when no ticket is
  held, at start-up and after a ticket ends. One attempt can take several
  messages and up to 30 seconds.
- Several processes. Each process spends its own failed logons. A restart
  forgets the mark and count, so repeated supervised restarts remove protection.
- 500 or 503. A 500 with `proxy_configuration_error` means somebody must correct
  the password, its file, `-user`, `-realm` or `-spn`. A 503 with `Retry-After`
  means retry after that time, not that the KDC will be back then. A wrong
  `-user` can switch between the two while an open breaker hides the cause.
- A stop that is not the password's fault. A forged error or a new password not
  yet known to the KDC can stop a good value. A restart clears it.

## Logging

Logs are JSON on stderr. `-debug` adds debug lines.

Every open tunnel produces one `INFO` line with `msg` equal to `tunnel closed`
when both connections close, including at D. The line has `client_addr`,
`target`, `upstream_addr` when not direct, `reason`, `bytes_up` and
`bytes_down`. `reason` is one of `completed`, `client_aborted`,
`remote_aborted`, `idle_timeout`, `write_timeout` or `shutdown`. The line
contains no tunnel bytes, tokens or other header fields. A CONNECT that was
never committed writes no tunnel line.
