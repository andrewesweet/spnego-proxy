# spnego-proxy in Rust

An entry in the [port comparison](../../docs/plans/port-comparison/plan.md). It takes the flags of
the Go binary and follows the [version 2 rules](../../lab/spec/DECISIONS.md).

This port is Linux only and uses MIT Kerberos through `libkrb5` (password mode only). Cache mode and
native GSS-API are out of scope. List TCP-capable `kdc` entries in the Kerberos
profile (port 88 by default). The proxy prefers the last responsive listed KDC and tries
other listed hosts on failure. If any are listed for the realm, it skips SRV discovery.

With no listed KDC, set `dns_lookup_kdc = true` in `[libdefaults]` to discover
`_kerberos._tcp.<REALM>` using the system's DNS servers. This port defaults to `false`.
The `domain` resolver orders targets by priority and weight. A target of `.` or no answer
means no KDC. Resolution shares the attempt's 30 s deadline. The proxy never retries a
password proof at another KDC. It does not use UDP for Kerberos or support KDC proxies.

### Kerberos encryption types

With MIT Kerberos 1.20.1, `permitted_enctypes` supplies the default list for each of
`default_tkt_enctypes` (login) and `default_tgs_enctypes` (service) independently.
An explicit list overrides that default. To restrict the types offered, check all
three settings.

We recorded the offers to a disposable KDC. With only AES256 permitted, the proxy
offered AES256 alone for each unset list. For each list explicitly set to AES128
then AES256, it offered both in that order. With only AES128 permitted and both
lists explicitly set to AES256, both requests offered AES256 and succeeded.

### Kerberos time checks

Before storing a new TGT or using a new service ticket, the proxy compares its start
time with the local system clock. The allowed difference is `clockskew` seconds in
`[libdefaults]` (default 300). A KDC clock ahead or behind by more than this
causes a refusal. This check does not extend the ticket's lifetime: a grant that has
already ended is refused too, and an ended TGT asks for no service ticket. If the KDC
accepted the password proof, a local time refusal does not spend a password try.

Each authenticator has the current second of the system clock, also after a step back.
Its microsecond is only a number that this process has not used in that second. Two
processes choose theirs independently.

## Build

Needs Rust 1.101.0 (rustup reads `rust-toolchain.toml`), a C compiler, CMake and the MIT Kerberos
1.20 headers (`libkrb5-dev` on Debian).

    cargo build --release

`TOKIO_WORKER_THREADS` sets the number of worker threads. The default is one per CPU. With one, the
main thread is the worker.

The lab builds with `-C profile-use=$PWD/proxy.profdata`, which tells the compiler what code is hot.
`./profile.sh` renews that file. Do that after a change of a dependency or of a hot path, because the
compiler ignores a profile that does not fit without a word. `./profile.sh check` tells if it fits.

`SPNEGO_PROXY_VERSION` and `SPNEGO_PROXY_COMMIT` at build time set what `-version` prints.

## Run

    ./spnego-proxy \
      -addr 127.0.0.1:8080 \
      -proxy upstream.proxy:8080 \
      -config /etc/krb5.conf \
      -user USER \
      -realm REALM \
      -password-file /path/to/password

`-addr` and `-proxy` must be non-empty. Password mode also needs `-user`, `-realm` and `-config`. The
service principal defaults to `HTTP/<proxy-host>` and can be set with `-spn`.

With `-password-file`, the file must not be accessible by group or others (for example mode `0600`),
must be at most 4096 bytes including any line ending, and has trailing CR/LF stripped.
The proxy reads a regular file again before each password login and while a rejection stands.
A pipe supplied at start-up, including process substitution, supplies its value once.
Without `-password-file` the proxy prompts on a terminal. A value from a pipe or terminal
cannot change and its rejection lasts until a restart.

## Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8080` | Listen address. An empty host such as `:8080` means every address. |
| `-allowed-ips` | empty | Comma-separated client IPs or CIDR ranges. Empty allows all. Excluded clients get 403. |
| `-cb-threshold` | `3` | Consecutive Kerberos failures that open the breaker. Range 1 to 4294967295. |
| `-cb-timeout` | `30s` | Breaker open time C. Must be greater than zero. |
| `-config` | empty | Kerberos configuration file. Required in password mode. |
| `-connect-ports` | `443` | Comma-separated CONNECT port list, or `*` for every valid port. An explicit empty list, or only separators and white space, fails startup with status 1. |
| `-debug` | off | Enable debug logging. |
| `-dial-timeout` | `30s` | Limit C for one connection attempt: name lookup, TCP and TLS together. `0` disables it. |
| `-drain-timeout` | `30s` | Shutdown drain time D. `0` ends the process at the signal. |
| `-forwarded` | off | Append an RFC 7239 `Forwarded` entry with an obfuscated client identifier, keeping earlier entries. |
| `-idle-timeout` | `5m` | Tunnel silence and blocked-write limit T. `0` disables it. |
| `-keepalive` | `30s` | TCP keep-alive period on client and outgoing connections. `0` disables it. Periods below 1 s act as 1 s. |
| `-max-conns` | `512` | Concurrent client connections served K. `0` or less means no limit. |
| `-noproxy` | empty | Comma-separated hosts, domains, IPs, CIDRs or `*` to bypass the upstream proxy. Supports `*.domain` and `.domain`. Falls back to `NO_PROXY`/`no_proxy` when empty. |
| `-password-file` | empty | Password file. If empty, prompt on a terminal. |
| `-password-pause` | `17m` | Wait Z after the proof limit is reached. Must be greater than zero. |
| `-password-tries` | `4` | Unaccepted password proof sendings M before a pause. Range 0 to 4294967295. `0` disables the limit and pause. |
| `-proxy` | empty | Upstream proxy address. Required. |
| `-read-timeout` | `30s` | Time to read a client request head. `0` disables it. |
| `-realm` | empty | Kerberos realm. Required in password mode. |
| `-response-timeout` | `5m` | Longest wait R for the next response bytes. `0` disables it. |
| `-spn` | derived | Service principal name. Accepts `service@host` or `service/host`. Default `HTTP/<proxy-host>`. |
| `-tunnel-setup-timeout` | `10m` | Limit S from admitting a valid CONNECT until its outcome is settled. `0` disables it. |
| `-upstream-ca` | empty | CA file for upstream TLS. When set it replaces the system roots. |
| `-upstream-tls` | off | Use TLS for the upstream proxy connection. |
| `-upstream-tls-insecure` | off | Skip upstream certificate verification. Logs a warning. |
| `-user` | empty | Kerberos user name. Required in password mode. |
| `-version` | off | Print version information and exit. |
| `-x-forwarded-for` | off | On the upstream route, send exactly one `X-Forwarded-Proto: http` and one `X-Forwarded-Host` for the request target (including an explicit port), replacing all prior lines regardless of case, and append the client address to `X-Forwarded-For`. With the flag off, all three fields stay as they were after hop-by-hop removal. |

An unknown flag or malformed value exits with status 2. Startup errors exit with status 1.
All durations must be non-negative. Both `-cb-timeout` and `-password-pause` must be positive,
even when the proof limit is off.

With a non-loopback listener and an empty `-allowed-ips`, the proxy logs one JSON WARN line
mentioning `-allowed-ips` by the first exchange and continues serving. Wildcard binds count as
non-loopback. Loopback and explicit allowlists do not warn.

### Upstream certificate verification

With `-upstream-tls`, the proxy checks the trust chain, validity period, server
purpose and proxy host against the certificate's subject alternative names.
An issuing CA alone can be a trust anchor. A DNS wildcard must be the entire
leftmost label and matches exactly one label.
`-upstream-ca` replaces the default roots. `-upstream-tls-insecure` disables
certificate verification.

**The proxy does not check revocation.** In local tests with rustls 0.23.49,
the CA bundle included a signed revocation list naming the server certificate.
The server also stapled a signed OCSP response reporting it as revoked. With
verification enabled, the proxy forwarded the request on both TLS 1.2 and TLS 1.3.

## Limits

### Connections, places and 503

A served connection counts from the moment it gets a place until it is closed. That includes an idle
connection between requests, one still reading its request, a CONNECT in progress, an open tunnel
with one or both directions open, and every final drain. Connections to the upstream proxy, a
target or a KDC do not count. `K` is `-max-conns`. `0` or less means no limit.

With K greater than zero, at most Q = 64 further client connections are taken from the listen queue
and not closed. Each waits for a place or is being refused, so up to 64 clients above K hold a
descriptor. A client that waits W = 3 s gets a 503 with `Proxy-Status: spnego-proxy;
error=proxy_internal_response`, `Connection: close`, no `Retry-After`, and no body for HEAD. Its
request is not read first. If a place becomes free within W it is served instead. When more than Q
clients wait at once, a client can wait longer than W while earlier ones turn over. The 503's final
drain lasts at most F = 5 s. An excluded client under `-allowed-ips` gets its 403 as soon as it is
taken from the listen queue without waiting for a place, and counts towards Q until closed.

### Bytes held (B)

The proxy holds at most 1 MiB of tunnel or refusal body bytes per direction (B), excluding
headers and the transport's own buffers. The Linux splice path takes at most 1 MiB into a pipe.
At most 32 pipes have that size, and the others hold 64 KiB, because Linux limits the pipes of a user
to 64 MiB together.
The copy path takes 64 KiB at a time and HTTP reads ahead by at most 16 KiB.

For a slow client of a large answer the kernel holds little as well. The proxy starts with room for 128 KiB in the socket of the client
(`TCP_NOTSENT_LOWAT`). The room doubles while the client takes it quickly, and above 256 KiB there is no bound. While the room is at its
smallest, the receive buffer on the side of the server does not grow. That needs Linux 5.14 (`SO_BUF_LOCK`). On an older kernel it may grow to
several MiB for each slow client. Bodies that are sent on in chunks, uploads,
tunnels and answers that begin before the request is complete do not have this bound.

A client may also read nothing until it has sent its next request. So the bound goes when bytes of the client wait in its socket. The
proxy looks for them when the answer begins, and every 500 ms while the client takes nothing. The bound also goes

- after 10 s, or a third of `-response-timeout` if that is shorter, in which the client acknowledges nothing. It may wait for another answer.
- when another client waits for a place (`-max-conns`), at the next look. The answer may fit into the sockets and free the place.
- when the proxy is told to stop, at once.

Such a client can hold several MiB.

### Timeouts and drain

- `-dial-timeout` covers lookup, TCP and TLS across all addresses for a single dial.
  A refusal starts the next attempt immediately if no other attempt is pending.
  Otherwise the proxy spaces starts by 10 to 250 ms, sharing the time left among
  the addresses. The deadline can expire before the next attempt is due. The second
  address uses the other IP family if available. At most two TCP connections are
  pending per dial. A third replaces the oldest. This fallback also runs when
  `-dial-timeout` is zero. KDC addresses share the time left for their host within L.
- `-response-timeout` starts again at each response byte. Sending the request and waiting for
  room at the client do not use up this time.
- `-tunnel-setup-timeout` runs from admission of a valid CONNECT to its outcome. It includes
  waiting for a token, both connection attempts, interim responses and any 407 retry.
- `-idle-timeout` starts at the commit. Traffic in either direction resets the idle clock.
  Only bytes of the tunnel count, not a FIN, a TLS alert or a session ticket.
  A blocked write has a separate clock for its direction. At the limit, the proxy tries once
  more to deliver held bytes, then discards any left and waits for TCP acknowledgements.
  Each side resets independently as soon as its data is acknowledged.
- A final drain lasts at most 5 s (F). This also limits a client that takes nothing of a refusal.
  At F a peer can lose up to B held bytes and any unacknowledged bytes in TCP.
- SIGINT or SIGTERM ends admission. Admitted exchanges continue until `-drain-timeout` expires.
  Then open or cut tunnels reset, pending setups close and the process exits. In particular,
  `-drain-timeout 0` ends the process at the signal. Zero disables the other timeouts.

### TCP keep-alive

`-keepalive` defaults to 30 s, applies to both the client connection and connections to the upstream
proxy or a direct target, and is off at `0`. The proxy sets the TCP keep-alive idle time and probe
interval to the period, with a minimum of 1 s, and leaves the kernel's probe count unchanged. With
Linux's usual default `net.ipv4.tcp_keepalive_probes = 9`, a dead peer is noticed after about
5 minutes of silence: 30 s idle plus nine probes 30 s apart. Changing that kernel setting changes
the detection time. With both `-keepalive 0` and `-idle-timeout 0`, a vanished peer can stay
unnoticed until shutdown.

## HTTP behaviour

The request line, headers and terminating empty line together are limited to 1 MiB.
An initial empty CRLF does not count. An excessive request line gets 414 and excessive headers
get 431. A partial head at the read deadline gets 408. An idle client closes silently.
Client heads require CRLF. Response heads may use LF.

Each response head is limited to 1 MiB too, from the status line through the empty line.
Every interim response has its own 1 MiB. Content does not count. At one byte more, even in
an unfinished line, the proxy drops the server connection and sends 502 with
`http_protocol_error`. An agreement to a CONNECT above the limit opens no tunnel.

A request with both Transfer-Encoding
and Content-Length gets 400. A terminal TRACE omits fields whose names indicate credentials
or other sensitive content.

Path and query go to the next server octet for octet, on both routes and in both forms of the
target. The proxy does not decode, encode, resolve dot segments or merge slashes. An empty path
becomes `/`, except for OPTIONS without a query: there it becomes `*` on the direct route and
stays empty towards the upstream proxy. A lone percent sign, a printable character that RFC 3986
does not allow and any octet above 0x7F are served, in UTF-8 or not. A target with `#`, a control
character, a space or DEL gets 400. The authority must be ASCII. A terminal TRACE echoes the
target as it arrived, without user information. No log line holds a path or query.

User information in an absolute target, as in `http://user:password@host/`, is removed with
its `@`, and the request is served as if it had been absent. It reaches no server, no TRACE
echo and no log. An `Authorization` field passes unchanged and none is made from the target.
In a CONNECT target, a `Host` field or a malformed target it gets 400.

### Answers during an upload

The proxy reads the server's answer while it sends the request body. A final 4xx or 5xx ends
the upload. The client gets the whole error with `Connection: close`, and the proxy reads on for
at most 5 s (F) so that the rest of the body cannot destroy the answer.

A server may read the request to its end before it finishes the error. So the proxy ends its
sending to the server once the answer has paused for 5 s, or for half of R (`-response-timeout`)
if that is shorter. Each part of the answer starts the pause again. An earlier end would make some
servers drop the rest of their answer. The same holds when a client breaks off its upload after
the answer has begun. A TLS upstream gets the rest of a record that was cut in half, `close_notify`
and FIN.

An answer without a length and without chunks gets no such early end. Only the end of the
connection ends it, so if the server dropped the rest, the client would take the cut text for the
whole. If that server waits for the end of the request, the exchange ends when R has passed.

After any other final answer the server gets the rest of the body, also when the answer is
complete first. The client may pause as before. The upload ends early when the server closes the
connection or takes nothing for R (`-response-timeout`). A client that never got its
`100 Continue` is not waited for after a final answer.

Chunk sizes and chunk data require CRLF on both routes. If the proxy detects a malformed
chunk while the final response is still buffered, it sends 502 with `http_protocol_error`.
Once the final response has started, a malformed or truncated chunked body causes a reset.
The proxy sends neither a second status nor a final chunk.

A local error keeps an HTTP/1.1 client connection open when the proxy is still serving,
the request was valid and fully consumed, no response has started and the request allows reuse.
A CONNECT refusal always closes. The proxy chooses the route afresh for each request and
records the received HTTP version in Via.

### CONNECT tunnels

A CONNECT needs a non-empty URI host, a colon and a decimal port from 1 to 65535. Omitting the port
or adding a scheme, path, query or user information gets 400. A CONNECT with `Transfer-Encoding`, or any
`Content-Length` other than one field holding 0, gets 400. A CONNECT to a port outside
`-connect-ports` gets 403 `http_request_denied`. `0443` means 443. A refusal of a CONNECT is the last
thing on the client connection, carries `Connection: close`, and closes after a final drain.

A CONNECT always opens a fresh connection. The proxy sends early client bytes only when
the direct connection succeeds or the upstream agrees. The rule for an invalid
`Content-Length` does not apply to a 2xx to CONNECT. The first byte after the agreement
belongs to the tunnel. Transfer-Encoding on an HTTP/1.0 response remains an error.

For an upstream 2xx, the proxy forwards end-to-end fields in order, including repeated
lines. It removes connection-specific fields, proxy authentication fields, framing and
`Trailer`. It appends its own `Via` and adds the receipt time as `Date` if absent.
On the direct route the proxy still sends its own 200 with only `Via`.

The proxy retries a challenged CONNECT once on a new connection with a new token.
A second 407 or a 407 to a plain request becomes a 502 with `received-status=407`.
Other refusals retain the upstream status and content and append this proxy's status.
A truncated refusal without a length or chunks resets the client connection.

An ordinary half-close leaves the other direction open. After an abort, the proxy tries to
deliver held bytes to the surviving side before resetting it.

With TLS 1.2 to the upstream proxy, the target does not learn that the client has ended its sending.
With TLS 1.2 to the upstream proxy, the end of the download also ends the upload. What the target
has not got by then is lost, and the client sees a normal end. A program that sends all its input,
ends its sending and then expects an answer can hang until T.

### Tunnel log line

Every committed tunnel, including one whose client left before reading the 2xx, gets one JSON INFO
line with `"msg":"tunnel closed"` when both connections have closed, or before the process ends at
D. It has `client_addr`, `target`, `upstream_addr` (absent on a direct tunnel), `reason`, `bytes_up`
(tunnel bytes passed to the far side) and `bytes_down` (tunnel bytes passed to the client, excluding
the 2xx head). `reason` is the first applicable of `completed`, `client_aborted`, `remote_aborted`,
`idle_timeout`, `write_timeout` or `shutdown`. No tunnel byte, token or header field appears in the
line. A CONNECT that was never committed, or a client refused without a place, gets no such line.

## Kerberos and account lockout

Token acquisition runs on one thread, so attempts never overlap. Requests needing a credential join
the attempt in progress. A failure or success settles every request in it at once. A request never
waits longer than L = 30 s in an attempt. This includes waiting for the password file.
One separate thread reads the file. After start-up each read has at most 500 ms, so
a usable TGT still has time to obtain a service ticket. If the read blocks in the kernel,
later callers share the wait. The proxy discards a late result before reading afresh.
Shutdown never joins the file reader. The proxy holds a service ticket until it is no longer
usable or replaced. A 407 leaves it available while the KDC is down. The proxy requests a
non-renewable TGT and logs in again at 5/6 of its lifetime while traffic is flowing.
Only a request triggers KDC traffic. Each new upstream connection gets a fresh
authenticator. A service ticket is held only once its session key has made a token. If it cannot,
that is a failure like any other and the next eligible attempt fetches a new one. Plain HTTP reuses a live authenticated connection without a token or a
refresh, even after ticket expiry or while the breaker is open. If that connection fails
before accepting a byte of the next request, the proxy obtains a token for a new one.
All state below belongs to one
process and is lost on restart. Two proxies with the same account spend failed logons separately.

A KDC answer of 24 (`KDC_ERR_PREAUTH_FAILED`) marks the password value used for the proof at the
end of the attempt. While the configured value is that marked value, no proof is sent. A different
value is free, and an accepted proof clears the mark. A missing or unreadable password value is not
a rejected password and does not itself add a failure, but with no usable TGT requests are refused
with 500 configuration error. Other KDC failures count towards the breaker without requiring a
password change. After N (`-cb-threshold`) consecutive failures, the breaker opens for C
(`-cb-timeout`). The log entry for each transition to open includes the original
failure in the `error` field. It admits one probe
when C has passed. A failed probe opens it for another C. Refusals, new passwords and clock steps do
not move its end.

M is the limit set by `-password-tries` and Z is the wait set by `-password-pause`.
An unaccepted proof adds one to the proof count for every sending, including copies. Reading that a
proof was accepted takes one off. With M greater than zero, proofs and copies stop while the count
is M or more, and the count returns to zero once no attempt is in progress and Z has passed since
the end of the last attempt that raised it. A success, a new password and a mark do not clear it.
With M = 0 nothing is counted and there is no pause.

### Lockout risks and recovery

- **Failed logons.** With the defaults, one proxy process causes at most four failed logons before
  each pause of 17 minutes. A directory that locks at 10 failures and forgets them after 15 minutes
  never locks because of this process alone. This holds under four conditions:
  - the directory counts each sending at most once and never the one that was accepted. The failure
    is counted within a minute of the end of the attempt, or never;
  - the directory forgets after 15 quiet minutes. For a longer time, `-password-pause` must be that
    time plus 2 minutes. For a lock at four failures or fewer, `-password-tries` must be lower than
    that;
  - the proxy is not restarted and no second one uses the account. Each restart and each further
    process adds up to M;
  - the directory's counter is clear when the proxy starts and nobody else fails to log in.
    Failures from elsewhere add to the four, and one that falls into the pause also keeps the
    directory from forgetting them.
- **With `-password-tries 0`** no such number exists. If KDC answers get lost, a wrong password can
  cost failed logons in each attempt. The first N can follow each other as fast as they fail, and
  after them one can start each C: up to 33 attempts in 15 minutes. Two wrong values that alternate
  in the file can then lock the account.
- **A wait with a good password.** Whoever saves four wrong passwords in a row and then the right
  one must wait or restart the proxy. The same happens after four logins whose answers were lost,
  even if every password was right.
- **Logins beside traffic.** The proxy logs in when 5/6 of its TGT's lifetime has passed, while
  requests go on. A wrong password can therefore be reported while everything still works.
- **Tickets in memory.** The proxy holds the TGT and the service ticket until they end. Whoever can
  read the memory of the process can use them until then.
- **An upstream that refuses everything** causes at most one refresh in each `-cb-timeout`, as long
  as clients ask. That comes on top of attempts that get a ticket when none is held, at the start
  and after each ticket has ended. An attempt can take several messages, and up to 30 seconds.
- **Several processes.** Each proxy process spends its own failed logons. A restart forgets the mark
  and the count, so a supervisor that restarts the proxy again and again removes the protection.
- **500 or 503.** 500 with `proxy_configuration_error` and no `Retry-After` means somebody must
  correct the password, its file, `-user`, `-realm` or `-spn` (also KDC errors 6, 7 or 23). 503 with
  `Retry-After` means the proxy tries again after that time. It does not promise the KDC is back
  then. The wait is the rest of C, or the rest of Z when that is longer and proofs are used up.
  Otherwise it is 1 second. With a wrong `-user`, answers can alternate between the two because an
  open breaker hides the cause from the client for `-cb-timeout`. The log retains it.
- **A stop that is not the password's fault.** A forged error, or a new password that has not
  reached the KDC, can stop a good value. A restart clears the mark.

## Logging

Logs are one JSON object per line on stderr with `time`, `level` and `msg`, using `DEBUG`, `INFO`,
`WARN` and `ERROR`. `-debug` enables debug lines. Rejected passwords are warned about immediately
and again every 5 minutes while the rejection stands. Logins resume when the password value
differs. Security-relevant events include authentication failures, CONNECT attempts, breaker state
changes and framing conflicts.

## Layout

| Module | Holds |
| --- | --- |
| `app`, `cli` | start-up and flags |
| `server` | accepting, connection places and draining. With two or more threads also a timer that rings every 20 ms while clients arrive, so that a new limit wakes no other thread |
| `session` | one client connection: checks, routing and errors. `short` serves plain requests that differ from the last one only in their path |
| `exchange` | one request and its response, which may overlap |
| `http` | message heads (`head`), body framing (`body`), copying (`wire`), and the usual request and answer (`plain`) |
| `tunnel` | the relay behind a CONNECT and its idle timeout |
| `rest` | tunnels that have been quiet for 500 ms: no task and no timer, only an entry in a table |
| `alarm` | one timer for all time limits of a connection |
| `splice`, `halves` | moving bulk data between sockets inside the kernel. Using a connection from both sides at once |
| `room` | how much waits in a socket for a slow reader |
| `random` | random bytes from the kernel |
| `dial` | outgoing connections and TLS |
| `auth` | `queue` (one thread owns the credentials), `breaker`, `password` (password source, rejection mark and proof limit), `krb5` (all calls into libkrb5, the key of the password, and the encryption of tokens for the AES types) |

Every Kerberos call that needs the KDC happens on the one thread in `auth::queue`. So logins cannot
overlap, and no worker thread waits for the KDC. That thread lends its tickets to the workers, which
make tokens until the service ticket expires or is replaced.

## Tests

    cargo test                             # tests/contract.rs plays the KDC, needs no other
    cargo test --release --features loom --test loom
    cargo test --release --features shuttle --test shuttle
    MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test --lib
    cargo +nightly fuzz run request        # also: response, chunked, noproxy

The first is part of `lab check`. The contract itself is tested with `lab conform -c rust`.

## Licence

MIT. See the repository root `LICENSE`.
