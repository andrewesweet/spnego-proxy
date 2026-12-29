# CONNECT tunnels

These rules cover one exchange: a CONNECT, its answer, the tunnel if there is one, and the release
of both connections. The proxy is an HTTP server to the client. In upstream mode it is an HTTP
client of the upstream proxy. After a 2xx it is a tunnel. All the time it is a TCP endpoint on two
separate connections.

Out of scope: how a token is obtained, how login attempts are limited, loop detection, the
`Host` field, `-allowed-ips`, and the choice between upstream and direct mode. The rules for
ordinary messages, written elsewhere, apply to the CONNECT, to its interim responses and to its
refusal. This file names only what is special to CONNECT.

## Words

Each word has one meaning here, and the rules use it in no other.

- **Side**: the client or the far side. **Far side**: the upstream proxy in upstream mode, the
  target in direct mode.
- **Contact**: a name lookup for the far side, a connection attempt to it, or a request sent to it.
- **Admit**: the proxy admits a CONNECT in one hidden step, when it has read the header section to
  its end, the request passes TUNNEL-1 to 3 and the checks that are out of scope here, and no signal
  to stop has come.
- **Agree**: the far side agrees to an admitted request, and the proxy learns of it. In direct mode the
  proxy's TCP reports that the handshake with the target is complete. In upstream mode the proxy has read
  the whole header section of an agreement, as TUNNEL-5 defines it.
- **Commit**: the agreement is the commit. It is one hidden step, and from it on the answer is a 2xx.
  The tunnel is **open** from the commit until a final drain starts or both connections are closed.
- **Refusal**: a final answer that is not a 2xx, made by the proxy or passed on from the upstream
  proxy. The proxy *refuses* at the moment from which the answer is a refusal.
- **End of sending**: a side ends its sending with FIN on a plain link, and with `close_notify` on a
  TLS link. The proxy sees it after the last byte of that side. The proxy ends its own sending in the
  same way, for one of three reasons: it **passes on** the end of the other side, it **replies** to a
  TLS 1.2 end, or it makes its **own end** in the final drain after a refusal. Where a rule lets the
  proxy close a connection with FIN, that FIN is none of the three.
- **Abort**: the proxy's TCP reports one connection as dead (a RST, a failed write, a timeout inside
  TCP), or its TLS link fails, or its TLS link gets FIN without `close_notify`. The report counts,
  not the moment at which the proxy looks at it. The side is then **gone** on that connection: it
  sends nothing more there and takes nothing more there.
- **Received by the proxy**: a byte is received when a read by the proxy has returned it. A byte
  that waits in the proxy's TCP is not received.
- **Passed on**: a byte is passed on when the transport of the other side's connection has accepted
  it for sending. The transport has **room** when it would accept a byte. Whether TCP then delivers
  the byte is not in the proxy's hands.
- **Held**: a byte is held when it is received and neither passed on nor discarded. The header
  section of the 2xx is held from the commit on, ahead of every byte of the far side. A refusal that
  the proxy makes itself is held from the moment it refuses.
- **Progress**: the proxy receives at least one byte of the tunnel, or passes on at least one. FIN,
  the header section of the 2xx, and TCP segments without data are not progress.
- **Cut**: an open tunnel is cut when it ends in any way but one of these two: both ends are passed on,
  or the end of a TLS 1.2 upstream is passed on to the client. So an abort, T and D cut it.
- **Outcome** of an admitted request: the first of these. The commit, the upstream's refusal is read, a 407
  to the second CONNECT is read, or another cause of TUNNEL-6 comes. The outcome is **settled** then, and
  nothing changes it. A 407 to the first CONNECT settles nothing, unless BREAKER-16 refuses the request.
- **Reset**: the proxy ends a connection with a RST. On a TLS link it sends no `close_notify` for it. A FIN
  or a `close_notify` that it sent earlier, to pass on the other side's end, stands.
- **Safe reset**: a reset of a side that these conditions permit. The proxy holds nothing more for that
  side, because it is passed on or because it was discarded at a limit after the attempt of TUNNEL-12.
  And the proxy knows that this side's TCP has acknowledged every byte passed on, or F has passed since
  the tunnel was cut. In the first case no byte is lost on the way. In the second one some can be. Each
  side is judged by itself.
- **Final drain** of a connection: its last stage. It starts at the moment that a rule names, and F
  counts from there. The proxy passes on what it holds for that side. After T it holds nothing any
  more, and the drain only waits for acknowledgements. The proxy reads and discards what the side
  sends. After a refusal, or the end of a TLS 1.2 upstream, the proxy makes its own end when it holds
  nothing more, unless it has already ended its sending there. The drain is then over when both have
  ended their sending or the side is gone, or when F has passed. Then the proxy closes the connection.
  In a cut tunnel the drain ends with a safe reset, at once when it is possible, or when the side is
  gone. An upstream that ends its sending on a TLS 1.2 link gets the reply of TUNNEL-14 instead, and no
  reset.
- **Close** a connection: the proxy stops to use it and discards what it holds for it. TCP may still
  deliver what was passed on.
- **Done**: an exchange is done when the proxy has closed both connections, or has closed the
  client's and has kept the upstream's as TUNNEL-18 allows. A kept connection no longer belongs to
  the exchange. No clock, connection attempt or held byte of the exchange is left.

**At once** means that the proxy waits for no other event and no clock. The rules do not say how
long its own work takes.

**Limits.** They are exact in the rules. A test has a tolerance of 1 s for each time that it measures,
as in [breaker.md](breaker.md). The tolerances of several steps do not add up. Only **Undecided**
speaks of that.

| Name | Meaning | Value |
| --- | --- | --- |
| R | wait for the next byte of an answer | `-response-timeout`, default 5 minutes, 0 is off |
| T | limit for silence and for a blocked write in an open tunnel | `-idle-timeout`, default 5 minutes, 0 is off |
| S | setting a tunnel up: from the admission of a CONNECT to its outcome | a new flag, `-tunnel-setup-timeout`, default 10 minutes, 0 is off |
| D | time from the signal to stop to the end of the process | `-drain-timeout`, default 30 s. With 0 D has passed at the signal |
| C | one connection attempt: name lookup, TCP and TLS together | `-dial-timeout`, default 30 s, 0 is off |
| F | a final drain, and a client that takes nothing of a refusal | 5 s |
| B | bytes held for one direction of one exchange | fixed by the implementation, at least 1 |
| K | client connections served at the same time | `-max-conns`, default 512, 0 or less is no limit |
| Q | client connections above K that wait for a place or are being refused | 64 |
| W | how long such a client waits for a place before its 503 | 3 s |

The values of F, Q and W and the name of the flag for S are adopted until the product owner objects
([DECISIONS.md](../DECISIONS.md)). Q and W have no flag, because K is the number that an operator
chooses. W is 3 s, so a client that itself gives up after 5 s still sees the 503. A place of Q is taken
for W + F = 8 s at most. With Q = 64 the proxy refuses at least 8 clients a second, even if none of
them closes its connection, and about 20 a second if they do. That costs 64 descriptors beside the 512
of the default K. The README has to give the defaults of S, D and K, the flag for C, and the values of
B, F, Q and W. It has to say that `-drain-timeout 0` ends the process at the signal, because 0 switches
the other limits off.

## Releases

Every rule separates three things. **Always** must hold at every moment. **In the end** must happen
if its condition holds and no release comes first. **Released by** names the events that end the
duty. No other event does.

| Release | Event | Duties that end |
| --- | --- | --- |
| client gone | The client aborts. | All duties towards the client |
| far side gone | The far side aborts. | All duties towards the far side on that connection |
| F over | A final drain has lasted F. | All duties towards that side |
| given up | The proxy gives a refusal up, as TUNNEL-9 defines it. | The duty to deliver the refusal |
| S over | S has passed since the admission, and the outcome is not settled. | The duties to contact, to commit and to answer a challenge |
| T over | A clock of TUNNEL-16 reaches T. | All duties of that tunnel except the attempt of TUNNEL-12, the reset, and the line of TUNNEL-20 |
| TLS 1.2 end | In an open tunnel, or in the final drain of the upstream connection, the proxy reads the upstream's end of sending on a TLS 1.2 link. | The duty to pass on bytes to the upstream proxy |
| stop | SIGINT or SIGTERM arrives. | The duty to admit, and the duty to answer a request that is not admitted |
| D over | D has passed since the signal to stop. | All duties except to close, to make the resets of TUNNEL-9 and 17, to write the line of TUNNEL-20 and to end the process |

No release ends an **Always**. So F and T still ask for the attempt of TUNNEL-12, and D for the
resets of TUNNEL-9 and 17.

## Admission and answer

### TUNNEL-1 A CONNECT without a valid host and port gets 400

> [RFC 9110 §9.3.6] There is no default port; a client MUST send the port number even if the CONNECT request is based on a URI reference that contains an authority component with an elided port (Section 4.1). [...] A server MUST reject a CONNECT request that targets an empty or invalid port number, typically by responding with a 400 (Bad Request) status code.

> [RFC 9112 §3.2.3] It consists of only the uri-host and port number of the tunnel destination, separated by a colon (":").

> [RFC 3986 §3.2.2] A host identified by an Internet Protocol literal address, version 6 [RFC3513] or later, is distinguished by enclosing the IP literal within square brackets ("[" and "]").

**Source:** RFC
**Level:** MUST
**Reading:** The proxy is the server that must reject. The RFC does not say when a number is an
invalid port. No TCP service can be reached at port 0, and no port is above 65535. `userinfo@`, a
scheme, a path and a query are not part of the authority form. "Typically" leaves the code open. The
README closes it: "A malformed request gets a `400`". RFC 3986 allows any number of digits, so the
value counts and not the spelling.
**Rule:**

- Always: a CONNECT is not admitted unless its request target is a non-empty `uri-host`, a colon and
  a decimal number whose value is from 1 to 65535.
- In the end: a CONNECT that fails this is refused with 400, subject to the size exception in HTTP-1.
- Released by: client gone, stop, D over.

**Freedom:** The body of the 400. A zone identifier in an IPv6 address and an IP literal of a future
version may be refused with 400 or passed to the system's resolver.
**Broken by:** The client sends `CONNECT example.com HTTP/1.1`. The proxy assumes 443 and opens a
tunnel.
**Undecided:** Nothing.

### TUNNEL-2 A CONNECT that declares content gets 400

> [RFC 9110 §9.3.6] A CONNECT request message does not have content.

> [RFC 9112 §6] The presence of a message body in a request is signaled by a Content-Length or Transfer-Encoding header field. Request message framing is independent of method semantics.

> [RFC 9112 §6.1] A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone. Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks.

**Source:** RFC for the contradiction, hazard for the choice
**Level:** MUST
**Reading:** The method has no content, and the framing of a request does not depend on its method.
So a declared body is a contradiction inside the request. One reader takes the bytes after the
header section as a body, another as tunnel data. If this proxy and the upstream proxy differ, an
attacker chooses which bytes become a request. Only a refusal is safe under both readings. A length
of zero declares nothing.
**Rule:**

- Always: a CONNECT is not admitted if it has a `Transfer-Encoding` field, or a `Content-Length`
  field other than one field line that holds one number with the value 0.
- In the end: a CONNECT that fails this is refused with 400, subject to the size exception in HTTP-1.
- Released by: client gone, stop, D over.

**Freedom:** The body of the 400.
**Broken by:** The client sends `Content-Length: 5` and then a TLS ClientHello. The proxy discards
five bytes as content, and the target sees a corrupt handshake.
**Undecided:** Nothing.

### TUNNEL-3 A CONNECT to a port outside the list gets 403

> [RFC 9110 §9.3.6] Proxies that support CONNECT SHOULD restrict its use to a limited set of known ports or a configurable list of safe request targets.

> [RFC 9110 §15.5.4] The 403 (Forbidden) status code indicates that the server understood the request but refuses to fulfill it.

**Source:** RFC, with the flag and its default from a product promise
**Level:** SHOULD in the RFC, MUST for the product
**Reading:** The RFC asks for a limit and leaves the list open. The README promises 443 by default,
a comma-separated list in `-connect-ports`, and `*` for all ports. A limit that a user has set and
that does not hold is worse than none, so it is a MUST here. A request that TUNNEL-1 or TUNNEL-2
stops was not "understood", and gets 400 instead.
**Rule:**

- Always: a CONNECT is not admitted unless the value of its port is in the list. `0443` is 443.
- In the end: a CONNECT that fails only this is refused with 403.
- Released by: client gone, stop, D over.

**Freedom:** The body of the 403.
**Broken by:** `CONNECT mail.example:25` with `Host: mail.example:443`. The proxy checks the port in
`Host` and opens a tunnel to port 25.
**Undecided:** Nothing.

### TUNNEL-4 An admitted request gets a 2xx exactly when its far side agrees

> [RFC 9110 §5.1] A proxy MUST forward unrecognized header fields unless the field name is listed in the Connection header field [...]

> [RFC 9110 §6.6.1] [...] append a corresponding Date header field [...]

> [RFC 9110 §9.3.6] Any 2xx (Successful) response indicates that the sender (and all inbound proxies) will switch to tunnel mode immediately after the response header section; data received after that header section is from the server identified by the request target.

> [RFC 9110 §9.3.6] A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT. [...] Responses to the CONNECT method are not cacheable.

> [RFC 9110 §15] A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges.

**Source:** RFC for "only when", hazard for "whenever", product promise for the new connection and field lines
**Level:** MUST
**Reading:** A 2xx speaks for "all inbound proxies", so the proxy cannot send it before the next hop
has agreed. Whether the program at the target has accepted the connection is not visible and does not
matter. An idle connection may have been closed by the upstream proxy a moment ago, and then the client
would get a 502 for a fault that is not there. A tunnel uses its connection up in any case, so a new
one costs one handshake at most. The other half is not in the RFC: a proxy that refuses every request,
or that answers 503 after a good handshake, sends no false 2xx, but it is useless. So agreement must
lead to a commit. If there were a moment between the two, an abort in it would give a 502 in one proxy,
and a 200 with a reset and a log line in another. So there is none. The port was judged on the request
target, and only that value may be used afterwards.
**Rule:**

- Always: the proxy contacts nobody because of a CONNECT that is not admitted, neither the far side nor
  the KDC. For an admitted request it asks for, or connects to, the host and the port value of the
  request target and nothing else. The first message of the CONNECT to the upstream proxy goes over a
  connection that was opened after the admission, for this request. It commits only when the far
  side agrees to this request. An exchange has at most one final answer. A 2xx has no
  `Transfer-Encoding` and no `Content-Length`.
- In the end: the proxy decides on every CONNECT that has arrived whole on a connection that it serves
  (TUNNEL-19): it admits it or refuses it. Other exchanges cannot hold that up. It contacts the far
  side for every admitted request, and it reads an agreement that has arrived. A cause of TUNNEL-6 may
  come before either step. The agreement is the commit, and nothing comes between them. An abort of the
  far side after it is the abort of an open tunnel (TUNNEL-15), and no 502 is possible any more.
- In the end: after the commit the proxy passes on the header section of the 2xx, all of it if the
  client makes room for it. An abort of the far side does not end this duty.
- On the upstream route, forward the end-to-end fields of the agreement, including
  unrecognised fields. Preserve the values and the separate lines for each name in
  their received order. Field name case, surrounding whitespace and the relative
  order of different names are free (RFC 9110 §5.3).
- Remove `Connection` and every field named by any of its lines, ignoring case.
  Also remove `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`,
  `Proxy-Authenticate`, `Proxy-Authentication-Info`, `Content-Length` and
  `Transfer-Encoding`. Apply these removals before adding fields.
- Append the proxy's own `Via` entry after the remaining entries (HTTP-9).
  The entries may share a line or occupy separate lines.
  Preserve a valid `Date`. A proxy with a clock adds the time of receipt if
  `Date` is absent. It may pass on an invalid date or replace it with that time.
  These forwarding duties do not apply to a locally generated direct agreement.
- Released by, before the commit: client gone, S over, D over. For the decision also: stop. After it:
  client gone, F over, T over, D over.

**Freedom:** The 2xx code of the upstream proxy or a 200. The reason phrase. The case of the host
and leading zeros of the port on the way to the upstream proxy. Idle connections to the upstream
proxy may be kept for requests other than CONNECT. The second CONNECT may use the connection of the
first (TUNNEL-7).
**Broken by:** The target accepts the connection. The proxy answers 503, closes, and does so for
every request.
**Undecided:** A target that aborts within the tolerance after its handshake. The proxy's TCP can
report that as a failed attempt, so a 502 is right too, with `error=connection_refused` or
`error=connection_terminated`. A failed connection attempt while the machine
has no file descriptors or memory left. Such a run is void. A test that sees only sockets cannot say
whether the KDC was contacted for this request or for another one at the same time. It cannot say
either whether a connection was opened before or after the admission if the two are closer than its
tolerance. It sees a used connection, and one that was opened long before.

### TUNNEL-5 The answer of the upstream proxy is read by this table

> [RFC 9110 §9.3.6] A client MUST ignore any Content-Length or Transfer-Encoding header fields received in a successful response to CONNECT.

> [RFC 9112 §6.1] A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message.

> [RFC 9110 §15.2] A client MUST be able to parse one or more 1xx responses received prior to a final response, even if the client does not expect one.

**Source:** RFC, with a product promise where two MUSTs meet
**Level:** MUST
**Reading:** The proxy is the client of the upstream proxy. For an HTTP/1.0 2xx with
`Transfer-Encoding` the first quotation says to ignore the field, and the second says to treat the
message as faulty. Both are MUSTs. The README decides: "an HTTP/1.0 response with
`Transfer-Encoding`" becomes a 502, and "This holds for the upstream proxy". The README promises the
same for "an invalid or conflicting `Content-Length`". There no second MUST helps it, because RFC
9112 §6.3 puts the 2xx to CONNECT before the case of an invalid length. So the RFC wins, and the
field is ignored in a 2xx and only there. A forbidden octet in the value is something else: then the
header section is not valid HTTP.
**Rule:** In the end: while the proxy awaits an answer, it reads what arrives. Released by: client
gone, a cause of TUNNEL-6, D over. Always: it takes each whole header section by the first row that fits.

| Header section | It is |
| --- | --- |
| Over the HTTP-17 response head limit, even before the end of a line | an unusable answer (TUNNEL-6) |
| Not valid HTTP/1.x, or a status outside 100 to 599, or 101 | an unusable answer (TUNNEL-6) |
| HTTP/1.0 with `Transfer-Encoding`, a 1xx included | an unusable answer (TUNNEL-6) |
| Any status but 2xx, with an invalid or conflicting `Content-Length` | an unusable answer (TUNNEL-6) |
| Another 1xx | nothing: the proxy goes on reading |
| 2xx, whatever `Content-Length` and `Transfer-Encoding` say | an agreement, and the next byte is tunnel data |
| 407 | a challenge (TUNNEL-7) |
| Any other | the upstream's refusal (TUNNEL-9) |

**Freedom:** None. Whether a 1xx is passed on to the client belongs to the rules for ordinary
messages.
**Broken by:** The upstream sends 200 with `Content-Length: 5` and then `hello world`. The client
gets `hello`, and the proxy treats the exchange as finished.
**Undecided:** Nothing.

### TUNNEL-6 An admitted request that gets no 2xx is refused, and the refusal names the cause

> [RFC 9209 §2.1.1] When sending the error parameter, the most specific proxy error type SHOULD be sent, provided that it accurately represents the error condition. [...] When generating an HTTP response containing the error, its HTTP status code SHOULD be set to the recommended HTTP status code.

> [RFC 9209 §2.3.13] The intermediary encountered a TLS error when communicating with the next hop, either during the handshake or afterwards. [...] Not appropriate when a TLS alert is received; see tls_alert_received.

> [RFC 9209 §2.3.14] The intermediary encountered an error when verifying the certificate presented by the next hop.

> [RFC 9209 §2.3.15] The intermediary received a TLS alert from the next hop.

> [RFC 9209 §2.3.26] The intermediary reached a configured time limit waiting for the complete response.

> [RFC 9209 §2.3.11] The intermediary was attempting to write data to a connection but was not able to (e.g., because its buffers were full).

> [RFC 9110 §15.6.5] The 504 (Gateway Timeout) status code indicates that the server, while acting as a gateway or proxy, did not receive a timely response from an upstream server it needed to access in order to complete the request.

> [RFC 9293 §3.8.3] The application can close the connection (i.e., give up on the open attempt) sooner, of course.

**Source:** RFC for the codes, product promise for `Proxy-Status`, R and S, hazard for C
**Level:** SHOULD in the RFC, MUST for the product
**Reading:** The README promises a structured `Proxy-Status` on every error response, and names the
type for a missing answer, a malformed one and a closed connection. The other types come from RFC
9209. Without C a client of an address that drops packets waits as long as the system's TCP likes,
which RFC 9293 makes at least 3 minutes. R does not cover this time, because no answer is awaited
yet. The README says of R: "Time spent sending the request or waiting for a slow client does not
count". Every byte restarts R, a 1xx response included, so an upstream proxy that sends one byte before
each end of R keeps a client waiting for ever. With R = 0 silence is enough. Nothing in R or C covers a
CONNECT that the upstream's TCP does not take, or a wait for a token. S covers all of this with one
clock that nothing restarts. It leaves C and R as they are: they name a fault earlier and more exactly.
S has to be longer than an upstream proxy needs that asks a person for approval, so it is 10 minutes and
not R. S is a promise to the client, so it wins over everything that comes later, a 407 included. It says
nothing about the wait for a place, which has its own limit (TUNNEL-19).
**Rule:**

- Always: a refusal of an admitted request that the proxy makes itself has a cause in the table,
  with the status and the `Proxy-Status` in its row. The table does not limit the upstream's
  refusal.
- Apply [LIBRARY-8](library.md) to lookup and address fallback on both routes.
  All addresses together have one C.
- Always: C and R are causes only when they have passed in full. R runs only while the proxy needs
  the next byte from the upstream proxy and holds no part of a refusal. It starts anew when the
  whole CONNECT is passed on, with every byte received, and when the proxy has passed on what it
  held.
- Always: S starts at the admission of a valid CONNECT, and not when the client connects or is served. It
  runs through the wait for a token, the name lookup, TCP, TLS, the
  sending of each CONNECT, every interim answer, a 407 and its body, and the second CONNECT. Nothing
  stops it or sets it back. It ends when the outcome is settled. S is a cause only when it has passed in
  full.
- Always: the first cause in time counts. So once S has passed without an outcome the answer is a 504, also
  after a first 407 and while the second CONNECT is on its way.
- In the end: when a cause occurs before the commit, or the proxy has read the header section of the
  upstream's refusal, it refuses at once.
- Released by: client gone, D over.

| Cause | Status | `Proxy-Status` |
| --- | --- | --- |
| The name of the far side does not resolve | 502 | `error=dns_error` |
| The far side refuses the TCP connection | 502 | `error=connection_refused` |
| There is no route to the far side | 502 | `error=destination_ip_unroutable` |
| The connection attempt is not complete after C | 504 | `error=dns_timeout` during the name lookup, else `error=connection_timeout` |
| TLS to the upstream proxy fails | 502 | `error=tls_alert_received`, `tls_certificate_error` or `tls_protocol_error`, by the table below |
| The connection is lost after its set-up: the upstream proxy ends its sending before a whole final header section, or the upstream proxy aborts before the commit in a way that is not a failure of TLS, and the proxy has read neither a challenge (TUNNEL-7) nor a refusal (TUNNEL-9) to the last CONNECT that it sent there | 502 | `error=connection_terminated` |
| The upstream proxy sends an unusable answer | 502 | `error=http_protocol_error` |
| R > 0 passes before a whole final header section | 504 | `error=connection_read_timeout` |
| S > 0 passes before the outcome is settled | 504 | by what the proxy waits for then: `error=dns_timeout` in the name lookup, `connection_timeout` in the TCP or TLS set-up, `proxy_internal_error` for a token, `connection_write_timeout` for the upstream's TCP to take a CONNECT, else `http_response_timeout` |
| A 407 to the second CONNECT, or to the first when BREAKER-16 refuses the request because no usable ticket is left | 502 | `error=proxy_internal_error; received-status=407` |
| No token can be obtained for the first CONNECT | the rules for authentication decide | the same |

How TLS to the upstream proxy failed decides the type. The first of these events that the proxy learns of
counts:

| Event | `Proxy-Status` |
| --- | --- |
| The proxy reads an alert of the upstream proxy that ends the TLS connection, `close_notify` aside. During the handshake or after it, up to a whole final header section | `error=tls_alert_received` |
| The proxy rejects the certificate of the upstream proxy: its issuer is not trusted, its name is another one, it is not valid at this time, it is revoked, or it is not meant for a server | `error=tls_certificate_error` |
| The handshake fails in any other way: the answer is not TLS, the upstream proxy picks a version or a cipher suite that the proxy does not accept, a message is wrong, or the upstream proxy ends or resets the connection before the handshake is complete | `error=tls_protocol_error` |
| After the handshake the proxy reads a record that is not valid | `error=tls_protocol_error` |

A handshake that is not complete after C is the row for C, whatever was read before. After the handshake a
FIN, a `close_notify` or a RST is a connection that is lost. With TLS 1.3 the handshake is complete for the
proxy before the upstream proxy has judged it, so an alert that asks for a client certificate comes after
it. That is why the first row does not end with the handshake.

If a new connection for the second CONNECT fails, the row of that failure applies, and not the row of
the 407. If S passes while the proxy waits for two things at once, such as a token and a connection, the
type of either is right. If S passes while the request waits in a Kerberos attempt, the request leaves
the attempt like a client that left. The attempt goes on for the others (BREAKER-3).

**Freedom:** The body, and further parameters of `Proxy-Status`. Address order within LIBRARY-8,
and which failure is named if addresses fail differently.
`alert-id` and `alert-message` beside `tls_alert_received`. Two types are
right in these cases. A certificate that cannot be decoded, one that is missing, and a signature in the
handshake that does not fit the certificate: `tls_certificate_error` or `tls_protocol_error`. A
`close_notify` before the handshake is complete: `tls_alert_received` or `tls_protocol_error`.
**Broken by:** The upstream proxy accepts the CONNECT and stays silent. After R the proxy closes the
client connection without an answer. The client cannot tell a timeout from a crash.
**Undecided:** A refusal that comes later than its limit by less than the test's tolerance. A byte that
lay in the proxy's TCP before R expired and was not received: the proxy may take it or time out. The
same holds for an agreement or a refusal that arrives as S expires. Which of two causes was the first,
if they are closer than the test's tolerance: then either is right. A resolver that reports a timeout
of its own as "not found". A test knows the admission only to within its tolerance, from the last byte
of the header section and the first contact. An alert that the upstream proxy sends just before it
closes can be erased by a RST, if the proxy was sending at that time. Then the type for an end without
an alert is right too. An end within the tolerance of the end of the handshake can be
`tls_protocol_error` or `connection_terminated`.

### TUNNEL-7 A challenge to a CONNECT is answered with exactly one second CONNECT, and never with a third

> [RFC 9110 §15.5.8] The client MAY repeat the request with a new or replaced Proxy-Authorization header field (Section 11.7.2).

> [RFC 9110 §9.2.2] A proxy MUST NOT automatically retry non-idempotent requests.

> [RFC 9112 §9.3] Likewise, a client MUST read the entire response message body if it intends to reuse the same connection for a subsequent request.

> [RFC 9110 §11.7.1] Unlike WWW-Authenticate, the Proxy-Authenticate header field applies only to the next outbound client on the response chain.

**Source:** RFC, product promise for the second try, hazard for no third
**Level:** MUST
**Reading:** The proxy is the client that a 407 addresses, and "the next outbound client". CONNECT is
not idempotent, so a lost answer is no reason to ask again: the upstream proxy may already have opened
the tunnel. A 407 is a different case, because the request was answered. No RFC bounds the repeats. An
upstream proxy that rejects every token would get requests without end, each with a fresh token under
the user's name. The least number that lets a new token replace a rejected one is 2, and the product
promises to use it: a ticket that became invalid between two requests then costs the user nothing
visible. Whether the KDC is asked for a new ticket before the second try is decided by BREAKER-16, so
that an upstream proxy that answers 407 to everything causes no flood at the KDC and no failed logon.
The first CONNECT has to carry a token already. Otherwise the second one would answer the first
challenge, and a rejected token would get no second try. The end client has no use for the challenge,
because only this proxy holds the credentials. A passed-on 407 makes a browser ask for a password that
nobody will use.
**Rule:**

- Always: for one admitted request the proxy begins to send at most two CONNECTs. One that was sent
  in part counts. The first carries a token.
- Always: it begins the second only after it has read the whole header section of a challenge to the
  first. The second carries a token that the first did not carry.
- Always: the second goes over the connection of the first only if the proxy has read the 407 to its
  end and the 407 lets the connection persist. Otherwise the proxy closes the first connection and
  uses another. An abort of the first connection, or R while the proxy reads the rest of the 407,
  rules out only the reuse of that connection.
- In the end: after a challenge to the first CONNECT the proxy sends the second. Only three things take
  its place, and then the proxy refuses. BREAKER-16 refuses the request, because no usable service ticket
  is held when its wait ends. S passes, and the answer is 504. Or the new connection fails, and the answer
  is that of its own cause in TUNNEL-6. A KDC that gives no new ticket is none of the three.
- In the end: after a challenge to the second CONNECT it refuses.
- Released by: client gone, D over.
- Always: no answer to the client, a 2xx included, has a `Proxy-Authenticate` or a
  `Proxy-Authentication-Info` field that came from the upstream proxy.

**Freedom:** Whether the second CONNECT uses the connection of the first, where the rule allows it, or a
new one. Whether the proxy reads the rest of the 407 before it goes on: it must for the same connection,
and need not for a new one. So the second CONNECT can come before the end of that body or after it.
**Broken by:** The upstream proxy reads the CONNECT and closes. The proxy silently sends it again on
a new connection. Or the upstream proxy answers 407 to a token of a ticket that has just become invalid,
and the client gets 502 although a new ticket was one question away.
**Undecided:** Two tokens can differ in bytes and still come from one ticket. A test compares only
the bytes. It must tell the CONNECTs of parallel clients apart by their targets.

### TUNNEL-8 A refusal is the last thing on the client connection

> [RFC 9931 §8] As a mitigation, proxy servers MUST close the underlying connection when rejecting a CONNECT request without processing any further requests on that connection. This requirement applies whether or not the request includes a "close" connection option.

> [RFC 9112 §9.6] A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the "close" connection option when it intends to close a connection.

> [RFC 9112 §9.6] If the server receives additional data from the client on a fully closed connection, such as another request sent by the client before receiving the server's response, the server's TCP stack will send a reset packet to the client; unfortunately, the reset packet might erase the client's unacknowledged input buffers before they can be read and interpreted by the client's HTTP parser. To avoid the TCP reset problem, servers typically close a connection in stages.

**Source:** RFC, hazard for the stages
**Level:** MUST
**Reading:** A client may send tunnel data early on behalf of an untrusted program. After a refusal
that data can look like a request, and this proxy would add the user's Kerberos identity to it. RFC
9931 allows an exception for clients that are known to wait. This product does not use it. A refusal
that the proxy passes on rejects the request just as one of its own does. If the client has sent
such data, an immediate close makes TCP send a RST that can erase the refusal, so the connection
ends with a final drain. The proxy makes its own end in it without waiting for the client,
because the client may itself wait for the end of a body that has no length.
**Rule:**

- Always: once the proxy has refused, no byte that follows the header section of the CONNECT causes
  an answer, a contact or a request. The refusal carries `Connection: close` (SHOULD).
- In the end: the final drain of the client connection starts when the whole refusal is passed on.
- Released by: client gone, given up, F over, D over.

**Freedom:** None.
**Broken by:** `CONNECT nohost.example:443` and at once `GET http://intranet.example/delete`. The
CONNECT gets 502. The proxy then forwards the GET with the user's token.
**Undecided:** A client that keeps sending for longer than F can get a RST and lose the refusal. A
test judges the refusal only if the client stopped sending before F was over.

### TUNNEL-9 The upstream's refusal reaches the client whole, or visibly cut, and says that it is not ours

> [RFC 9110 §7.6] Intermediaries are expected to forward messages even when protocol elements are not recognized (e.g., new methods, status codes, or field names) since that preserves extensibility for downstream recipients.

> [RFC 9209 §2] The first member represents the intermediary closest to the origin server, and the last member represents the intermediary closest to the user agent. [...] When adding a value to the Proxy-Status field, intermediaries SHOULD preserve the existing members of the field to allow debugging of the entire chain of intermediaries handling the request unless explicitly configured to remove them (e.g., to prevent internal network details from leaking; see Section 4).

> [RFC 9110 §7.6.1] Intermediaries MUST parse a received Connection header field before a message is forwarded and, for each connection-option in this field, remove any header or trailer field(s) from the message with the same name as the connection-option, and then remove the Connection header field itself (or replace it with the intermediary's own control options for the forwarded message).

> [RFC 9209 §2.1.4] The received-status parameter's value indicates the HTTP status code that the intermediary received from the next-hop server when obtaining this response.

> [RFC 9112 §8] A response that has neither chunked transfer coding nor Content-Length is terminated by closure of the connection and, if the header section was received intact, is considered complete unless an error was indicated by the underlying connection

**Source:** RFC, product promise for the visible cut and for the origin, hazard for F
**Level:** SHOULD for passing on, MUST for the rest
**Reading:** The upstream's own words hold the reason, for example a policy page. The README
promises for a server that stalls in the body that "the proxy closes both connections and the client
sees an incomplete message". Once the header section is passed on, there is no second status to
send, and only the way the connection ends can speak. Where the body has no length, FIN means
"complete", so only a reset says "cut". A client that does not read would hold two connections for
ever. No limit in the README covers it, so F does.
A 403 can come from `-connect-ports` or from the upstream proxy, and the user has to know whom to call.
The last member of `Proxy-Status` is this proxy's. Its `error` says that this proxy made the refusal, and
`received-status` without `error` says that it passed one on. The 407 of TUNNEL-6 has both, because this
proxy made that refusal after it received a 407. A client that reads only the last member can tell.
The MUST of RFC 9110 comes first: an upstream proxy that names `Proxy-Status` in its `Connection` field
meant the field for this hop alone, so its members end here. The proxy has no setting to remove members.
**Rule:**

- Always: a refusal that is passed on has the upstream's status and a prefix of the upstream's
  content. A body with neither a length nor chunks is whole when the upstream proxy ends its
  sending.
- Always: a refusal that is not passed on whole never looks complete, however the exchange ends, at
  D too. If the client is not gone and was given neither a length nor chunks, the proxy
  resets the connection.
- Always: a refusal that is passed on has a `Proxy-Status` field whose last member is this proxy's,
  `spnego-proxy; received-status=` and the status that the upstream proxy sent. It has no `error`. First
  the proxy removes every field that the upstream's `Connection` names, `Proxy-Status` included. The
  members that are left then stay before its own, in their order.
- Always: a refusal of a CONNECT that the proxy makes itself has a last member with an `error`, also if
  the request was not admitted: `http_request_error` with the 400 of TUNNEL-1 and 2,
  `http_request_denied` with the 403 of TUNNEL-3, `proxy_internal_response` with the 503 of TUNNEL-19. A
  503 after the signal has any type that is true, and no `Retry-After`: the proxy does not know whether it
  will be started again.
- In the end: the proxy passes on the whole refusal.
- The proxy gives the refusal up when the upstream proxy aborts or ends its sending before the end
  of the message, when R > 0 passes while it needs more of it, or when it has held a part of it for
  F and passed on none, not even in the last attempt of TUNNEL-12. Then it closes both connections at
  once. If that attempt passes something on, F starts anew.
- The second Always and F hold also for a refusal that the proxy made itself.
- Released by: client gone, given up, D over.

**Freedom:** The transfer coding towards the client. Further parameters of the proxy's own member. What to
do with a `Proxy-Status` from the upstream proxy that is not a valid list: it may be dropped.
**Broken by:** The upstream proxy sends half of a policy page and aborts. The proxy sends the final
chunk, and the client shows half a page as if it were whole.
**Undecided:** A client that is slow but reads. Its TCP may report no room for F, although the
program still reads a few bytes.

## Start of the tunnel

### TUNNEL-10 No client byte leaves the proxy before the commit

> [RFC 9931 §8] Proxy clients that send CONNECT requests on behalf of untrusted TCP clients MUST do one or both of the following: 1. Wait for a 2xx (Successful) response before forwarding any TCP payload data. 2. Send a "Connection: close" request header.

**Source:** RFC, hazard for the choice between the two
**Level:** MUST
**Reading:** The proxy is the "proxy client" of the upstream proxy. Any local program can use it, so
its clients are untrusted in this sense. The second way relies on the upstream proxy to honour
`close`. If it does not, client bytes become a request on a connection that carries the user's
identity. So the proxy waits. A client byte may arrive in the same segment as the CONNECT or at any
time after it. That makes no difference.
**Rule:** Always: before the commit no byte that follows the header section of the CONNECT is passed
on to anyone. After a refusal none ever is.
**Freedom:** How many early bytes the proxy receives before the commit, from none up to B. In direct
mode the target may get them before the client gets the 2xx.
**Broken by:** `CONNECT`, the empty line and a ClientHello arrive in one segment. The proxy sends
all of it upstream. The upstream proxy answers 407 and then reads the ClientHello as a request.
**Undecided:** Nothing.

## Relay

### TUNNEL-11 What a side gets is always a prefix of what the other side sent

> [RFC 9110 §3.7] A "tunnel" acts as a blind relay between two connections without changing the messages. Once active, a tunnel is not considered a party to the HTTP communication, though the tunnel might have been initiated by an HTTP request.

> [RFC 9110 §15.3.1] For CONNECT, there is no content because the successful result is a tunnel, which begins immediately after the 200 response header section.

**Source:** RFC
**Level:** MUST
**Reading:** "Blind" means that no value of a byte matters, also when it looks like HTTP. The proxy
is no longer a party, so it has no voice in the stream. After the commit an error cannot be told in
HTTP, because the client would take the text as data from the target. Each byte belongs to one
tunnel, one direction and one position. Where a segment ends means nothing.
**Rule:** Always:

- The bytes that the far side gets are a prefix of the bytes that the client sent after the empty
  line of its CONNECT.
- The bytes that the client gets are a prefix of the header section of the 2xx followed by the bytes
  that the far side sent: from the first byte in direct mode, from the byte after the empty line of
  the agreement in upstream mode.

A prefix has the same bytes in the same order, without a gap, a repeat or a byte of another tunnel.

**Freedom:** Segment sizes, merging and splitting of writes, the PSH flag, and what becomes of a TCP
urgent mark. The octet that it marks is an octet of the stream (RFC 9293 §3.8.5), but the sockets of
most systems take it out by default, and TUNNEL-12 asks for no special treatment. So the proxy may pass
that one octet on at its place, with a mark or without, or lose it. It may lose no other octet, and it
may not put this one anywhere else. If one side marks several octets in a row, each of them has this
freedom. On a TLS link the octet belongs to a record. A proxy that loses it sees its TLS link fail, and
that is an abort (TUNNEL-15).
**Broken by:** The target resets during a download. The proxy writes `HTTP/1.1 502 Bad Gateway` into
the stream that the client is reading.
**Undecided:** Nothing, if every byte value in the test names its tunnel, direction and position.

### TUNNEL-12 A byte waits only for room at its receiver

> [RFC 9110 §9.3.6] thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed.

> [RFC 9293 §3.8.5] This mechanism permits a point in the data stream to be designated as the end of urgent information.

> [RFC 9293 §3.9.1.2] However, this simple method is both subject to deadlocks (for example, both sides of the connection might try to do SENDs before doing any RECEIVEs) and offers poor performance, so it is not recommended.

**Source:** RFC for both directions, hazard for the rest
**Level:** MUST
**Reading:** Three waits create a deadlock that a direct connection would not have. The first is a
wait for a full buffer: most protocols answer a short message only after they have all of it. The
second is a wait for the other direction: both ends may send before they read. The third is a wait
for another exchange: one stuck tunnel would then stop the proxy for everybody. What a receiver does
not take cannot be delivered, so its room is the one legitimate wait.
**Rule:**

- In the end, while the tunnel is open: when the proxy holds nothing in a direction, it receives the
  next byte that has arrived there, or reads the end. When there is room, it passes on what it holds
  for that side, the oldest byte first. It does neither depending on more bytes, on the other
  direction, on another exchange, or on a first word from the client.
- Always: before F or T makes the proxy discard a held byte, a part of a refusal included, the proxy
  has tried to pass that byte on after the last time that there was room. Only D excuses the
  attempt.
- Released by: client gone, far side gone, TLS 1.2 end, T over, D over.

A TCP urgent mark is no reason to wait. The bytes behind it have arrived.

**Freedom:** Throughput, fairness between tunnels, sizes of reads and writes. What becomes of the
urgent octet itself (TUNNEL-11).
**Broken by:** The client uploads without reading, and the target echoes. The proxy has one loop for
both directions and blocks in its write to the client. The upload stops as well. Or the kernel ends a
read at an urgent mark, and the proxy takes the short read for an empty socket. The bytes behind the
mark then wait for a clock or for the next segment.
**Undecided:** How long a short message takes. A test measures that separately, with its own
tolerance. A test may demand only a byte that the proxy has received. It can show that by a later
byte or the end of sending of the same direction that has come through, or by an empty receive queue
at the proxy's socket. The time at which the sender sent it shows nothing. An attempt that found no
room leaves no trace. A test sees only that a byte is lost at F or T although the receiver had read
everything that arrived, earlier than the limit by more than the tolerance.

### TUNNEL-13 The proxy holds at most B bytes for a direction

> [RFC 9293 §3.8.6.1] A TCP implementation MAY keep its offered receive window closed indefinitely (MAY-8).

**Source:** hazard
**Level:** MUST
**Reading:** With a fast sender and a receiver that stopped, a proxy without a bound stores
everything. One download uses up the memory of the user's machine. TCP has the remedy. If the proxy
stops receiving, the sender's window closes and may stay closed.
**Rule:** Always: the proxy holds at most B bytes for one direction of one exchange, whether they
belong to the tunnel or to a refusal. Header sections do not count. B is fixed before the exchange
starts. It depends neither on what a side sends nor on how long it sends.
**Freedom:** The value of B, and how the storage is organised.
**Broken by:** A target sends 10 GiB to a client that sleeps. The proxy puts it in a queue that
grows until the process is killed.
**Undecided:** A test sees only how much the sender got rid of. That includes the buffers of the
kernel on both connections, which can grow. A test sets its limit well above B and those buffers. A
run between the two counts for neither.

## End of the tunnel

### TUNNEL-14 The end of sending is passed on by itself, and the other direction goes on

> [RFC 9293 §3.6.1] Since the two directions of a TCP connection are closed independently, it is possible for a connection to be "half closed", i.e., closed in only one direction, and a host is permitted to continue sending data in the open direction on a half-closed connection.

> [RFC 9110 §9.3.6] A tunnel is closed when a tunnel intermediary detects that either side has closed its connection

> [RFC 9110 §3.7] A tunnel ceases to exist when both ends of the relayed connection are closed.

> [RFC 9846 §6.1] Each party MUST send a "close_notify" alert before closing its write side of the connection, unless it has already sent some error alert. This does not have any effect on its read side of the connection. Note that this is a change from versions of TLS prior to TLS 1.3 in which implementations were required to react to a "close_notify" by discarding pending writes and sending an immediate "close_notify" alert of their own.

**Source:** hazard, as a requirement of the product that the RFCs permit
**Level:** MUST
**Reading:** RFC 9110 does not say whether one FIN means "has closed its connection". If the proxy
takes it so and closes both connections, a client that ends its sending and waits for a late answer
loses it, and reads an ordinary end without any sign of the loss. If the proxy keeps the other
direction open and the side was in truth finished, the cost is one connection until its first RST or
until T. The first error destroys data, so the end of sending ends one direction only. A slow
half-closed download is legitimate, so no separate limit applies to it. TLS 1.3 has the same two
directions. TLS 1.2 has not: whoever gets a `close_notify` discards what it still had to send. The
client's end, passed on, would destroy the answer that this rule protects (open question 4).
**Rule:**

- Always, while the tunnel is open: the proxy ends its sending towards a side only to pass on the
  end of the other side, or to reply to a TLS 1.2 end. It passes on an end only when it holds
  nothing for that side. From the cut on it passes on no end. One that it passed on before stands.
- In the end: when the proxy has read the end of a side and has passed on the last byte before it,
  it passes on the end at once. This holds for each direction by itself, for a direction without any
  byte, and for a client that ended its sending before the commit.
- When both ends are passed on, the proxy closes both connections at once.
- With TLS 1.2 to the upstream proxy, two things differ. The client's end is never passed on. When
  the proxy reads the upstream's end, in the same step it replies, unless it has already ended its
  sending there, closes the upstream connection, and discards what it holds for it, in a final drain of
  that connection too. What it still receives for it is discarded as well. The tunnel stays open until
  the upstream's end is passed on to the client. At that moment the final drain of the client
  connection starts.
- Released by: client gone, far side gone, TLS 1.2 end for the direction to the upstream proxy, T
  over, D over.

**Freedom:** Whether an end shares a segment with the last bytes.
**Broken by:** The client sends a request and ends its sending. The target needs 10 seconds for its
answer. The proxy has closed both connections on the FIN, and the client reads an empty answer.
**Undecided:** The end of sending cannot be shown to be held up while the receiver has not read all
earlier bytes. How long the passing on takes, within the test's tolerance.

### TUNNEL-15 An abort ends an open tunnel with a reset, after an attempt to deliver what is held, and the client's abort ends any exchange

> [RFC 9110 §9.3.6] the intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections, and then discard any remaining data left undelivered.

> [RFC 9112 §9.5] Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate, since prompt closure of both sides of a connection enables allocated system resources to be reclaimed.

> [RFC 9293 §3.9.1.6] This command causes all pending SENDs and RECEIVES to be aborted

> [RFC 9293 §3.10.7.4] All segment queues should be flushed. Users should also receive an unsolicited general "connection reset" signal.

> [RFC 9846 §6.1] If a transport-level close is received prior to a "close_notify", the receiver cannot know that all the data that was sent has been received.

**Source:** RFC, product promise for the reset, hazard for F and for the case before the commit
**Level:** MUST
**Reading:** The RFC asks for an attempt, not for delivery. "Outstanding" is what the proxy holds. What
still waited in its TCP may be lost with the RST. The attempt has no limit in the RFC. A living side
that does not read could hold it for ever, most of all with T = 0, so F limits it. The monitoring is a
SHOULD in the RFC. It is a MUST here: with T = 0 or R = 0 nothing else ever releases the connection
that is left, and clients that give up and try again would pile up such connections at the upstream
proxy, under the user's name. Before the commit nothing may be passed to the far side, so nothing is
left to attempt. A FIN on a TLS link without `close_notify` counts as an abort, because it may have cut
the data short. FIN is the sign of a normal end. A program that reads until the end would take half a
file for the whole one. A direct connection would have shown it a reset, so every connection of a cut
tunnel that is still open gets one. The promise covers each direction whose normal end was not passed
on before the cut. If the end was passed on, every byte before it was passed on too. The receiver reads
them and a normal end, and that is true. If F or D cuts the delivery short, it reads no end. Its
connection is reset all the same, because the other direction was cut. The quotation from §3.10.7.4 is
for a receiver in ESTABLISHED, FIN-WAIT or CLOSE-WAIT. One that has ended its own sending too, and got
our end, enters CLOSED without a signal to its program, and it needs none. A reset has a price. It
throws away what waits to be sent, and the receiver may throw away what has arrived. The first loss is
in the proxy's hands, and the safe reset avoids it. The second is not (**Undecided**).
**Rule:** In the end:

- When a side aborts while the tunnel is open, the proxy closes that side's connection at once. The
  final drain of the other connection, if it is not closed yet, starts at the abort. It ends with a safe
  reset of the living side at once when that is possible, and never with an end of sending. One case is
  exempt: an upstream that ends its sending on a TLS 1.2 link in this drain gets the reply of TUNNEL-14
  and a close, because TLS 1.2 demands them. What the proxy still holds of the upload is discarded then.
- When the client aborts before the commit or during a refusal, the proxy stops the work for this
  exchange at once. It sends no further CONNECT. It closes a connection attempt, or closes the
  connection as soon as the attempt succeeds. It closes an upstream connection that awaits an
  answer. It does not wait for R, for C or for a word from the far side.
- When the upstream proxy aborts before the commit, TUNNEL-6 and 7 say what follows, and during a refusal
  TUNNEL-9.
- The proxy notices an abort at any time, also while it holds B bytes or waits for the other side.
- Released by: the abort of the other side too, D over. F over ends the drain, not the duty to reset.

**Freedom:** How the proxy learns that everything is acknowledged. A proxy that cannot ask its TCP waits
until F is over. One that knows must not wait for F.
**Broken by:** T = 0. The client does not read, and the proxy waits in a write to it. The target
resets. The proxy never looks at the target's connection again and keeps both for ever. Or the target
crashes in the middle of a file, the proxy ends its sending with FIN, and the client keeps half a file as
if it were whole. Or the proxy resets while its TCP still has the last 200 KiB to send.
**Undecided:** Bytes that the test cannot show to have been received before the abort. When the RST
reached the proxy's TCP. A client that gives up with FIN and not with RST looks like one that waits
for its answer. Whether the program still reads bytes that its TCP had acknowledged and that it had not
read when the RST came: the receiver's TCP decides that. So a test that wants to see every byte reads
all the time. A side whose peer's end was passed on before the cut can show the reset in three ways: an
error on a later write or read, a RST on the wire, or nothing that its program can see. The test accepts
each of them, and it does not call the end that the program read before a fault. When the proxy learned
of the last acknowledgement. Bytes that are missing at the receiver do not prove an early reset, because
the receiver's TCP may have thrown them away after it acknowledged them. That takes a packet capture.
Without one such a run is inconclusive.

### TUNNEL-16 T limits silence and a blocked write, no other clock ends an open tunnel, and T ends it with a reset

> [RFC 9112 §9.5] A client, server, or proxy MAY close the transport connection at any time.

> [RFC 9293 §2.2] TCP is connection oriented, though it does not inherently include a liveness detection capability.

> [RFC 9293 §3.8.6.1] As long as the receiving TCP peer continues to send acknowledgments in response to the probe segments, the sending TCP peer MUST allow the connection to stay open (MUST-37).

**Source:** product promise, permitted by the RFC
**Level:** MUST
**Reading:** TCP does not notice a peer that vanished, and it never ends a blocked direction by
itself. MUST-37 binds TCP and not the program that uses it. The README promises one shared idle
budget for both directions, and a deadline for each write "even while reverse traffic continues".
Both clocks belong to what the proxy itself reads and writes, because it cannot see when a remote
program reads. The README also promises that an established tunnel "is governed by `-idle-timeout`
alone", so R, S and the age of a tunnel have no say. A tunnel that ends at T is cut, and neither side
may take that for the normal end of the other.
**Rule:** Two kinds of clock run while the tunnel is open, and only then.

- The idle clock starts at the commit. Every progress in either direction sets it back to zero.
- The write clock of a direction runs while the proxy holds something for that side. It starts when
  the proxy begins to hold something, and every byte passed on there, of the header section too,
  sets it back to zero.
- Always: while the tunnel is open, no clock makes the proxy close it, except one of these that has
  reached T, and D. With T = 0 neither of them runs.
- In the end: when one of them reaches T, the proxy makes the attempt of TUNNEL-12, discards what found
  no room, and starts the final drain of both connections, all in one step. Room that comes later
  changes nothing: a discarded byte is never passed on, and the log line does not count it (TUNNEL-20).
  Each ends with a safe reset of its own, and waits for nothing on the other. A side is reset as soon
  as the proxy knows that everything passed on to it is acknowledged, and at T + F at the latest. D
  goes before both.
- Released by: client gone and far side gone for that side, D over.

**Freedom:** How the proxy learns of acknowledgements, as in TUNNEL-15. The proxy may use TCP
keep-alive. A peer that TCP then reports as dead has aborted.
**Broken by:** The client uploads without pause and never reads. The upload restarts the only clock
each time, and the blocked download is never noticed.
**Undecided:** The proxy's reads and writes are hidden. The last progress lies between the last send
of one side and the last arrival at the other. A test judges only a gap that is longer or shorter
than T by more than its tolerance under both assumptions. A receiver that reads small amounts may
not reopen its window (RFC 9293 §3.8.6.2.2), and then the write is blocked although the program
reads.

### TUNNEL-17 After the signal to stop nothing is admitted, what was admitted goes on, and at D everything has ended

> [RFC 9112 §9.5] A client, server, or proxy MAY close the transport connection at any time.

**Source:** product promise for the signal and D, hazard for the end
**Level:** MUST
**Reading:** The README promises that requests in flight "can finish within `-drain-timeout`", and
that requests read after shutdown starts are not routed, "including requests buffered on the client
connection". A tunnel has no natural end. If it could outlast D, the service manager would kill the
process, with everything else that is still in progress. An open tunnel is an exchange in flight, so
it goes on until D. A CONNECT that is admitted and has no answer yet is in flight too. If the signal
refused it, a restart would hit a client whose tunnel was a moment from ready.
At D nothing may wait, not even for an acknowledgement. A tunnel is cut then, and a reset is the only
sign of it. A tunnel that was cut earlier and still drains must not end with FIN just because D comes in
between.
**Rule:**

- Always: after SIGINT or SIGTERM no request is admitted. A commit made before or after the signal
  stands. The signal itself ends no open tunnel, unless D is 0.
- Always: a CONNECT admitted before the signal goes on until D as if there were no signal, with its
  commit, its second try and its limits. The signal is no cause of a refusal for it.
- In the end: when D has passed since the signal, the proxy closes every connection, the idle ones
  to the upstream proxy included, and the process ends. This is one observable step. No work goes on
  in it, and no other clock, attempt or final drain delays it. Every connection that is left of an open
  tunnel or of a cut one is reset, one in its final drain included, whether its TCP has acknowledged
  everything or not. Two kinds of tunnel were not cut: both ends were passed on, or the end of a TLS 1.2
  upstream was. What is left of them is closed without a reset. A CONNECT without an answer gets none.
- With D = 0, D has passed at the signal. The step at D follows at once, for open
  tunnels and for CONNECTs without an answer too.
- Nothing releases the step at D.

**Freedom:** A request that is not admitted gets a 503 or a close without an answer. An end of the
process before D when no exchange is left, and no final drain of a client that got the 503 of
TUNNEL-19. The effect of a second signal.
**Broken by:** An SSH session through the tunnel never ends. The proxy waits for it long after D,
and is killed.
**Undecided:** A CONNECT whose last header byte arrives within the test's tolerance of the signal. A
process that ends later than D by less than the tolerance. Bytes that were passed on and not acknowledged
at D may be lost. If the process is killed or crashes, the kernel ends the connections, and no rule can
say how.

### TUNNEL-18 Nothing of an exchange is left, and no connection of a tunnel is used again

> [RFC 9112 §9.2] If a client receives data on a connection that doesn't have outstanding requests, the client MUST NOT consider that data to be a valid response;

> [RFC 9112 §6.3] Any 2xx (Successful) response to a CONNECT request implies that the connection will become a tunnel immediately after the empty line that concludes the header fields.

**Source:** RFC, hazard for the leak
**Level:** MUST
**Reading:** After an agreement every byte on the upstream connection is tunnel data. If that
connection returned to a pool, tunnel data could become an answer to another client, and another
client's request could enter a tunnel. An upstream connection with an unanswered CONNECT is no
better, because its agreement can still come. Only a refusal or a challenge that was read to its end
leaves a clean connection.
**Rule:**

- Always: no CONNECT takes over a connection that is kept (TUNNEL-4). After an exchange the proxy keeps
  the upstream connection only if the upstream proxy
  refused or challenged the last CONNECT on it, the proxy has read that answer to its end, and the
  answer lets the connection persist. The proxy closes every other connection of the exchange. No
  byte of a tunnel is ever read as an HTTP message.
- Always: when an exchange is done, the proxy does nothing more for it. What was passed on can still
  arrive.
- In the end: an exchange is done when a row of the progress table demands it, and what it used is then
  free for the next one. A tunnel in which both sides go on sending is not such a case. With R = 0 and
  S = 0 a silent upstream proxy, and with T = 0 a silent tunnel, can keep an exchange until D.

**Freedom:** Memory kept for reuse, if it does not grow with the number of past exchanges.
**Broken by:** The upstream's 200 had `Content-Length: 0`. The proxy sees a complete response, puts
the connection back into its pool, and sends another client's request into the tunnel.
**Undecided:** A connection that the proxy closed can stay in the kernel for a while (TIME-WAIT,
unsent data). A test looks for a leak by many exchanges one after the other, with a limit on open
files far above what is in use at one time, and with ports to spare.

### TUNNEL-19 The proxy serves at most K client connections, and a further client gets a place soon or a 503

> [RFC 9110 §15.6.4] The 503 (Service Unavailable) status code indicates that the server is currently unable to handle the request due to a temporary overload or scheduled maintenance, which will likely be alleviated after some delay. The server MAY send a Retry-After header field (Section 10.2.3) to suggest an appropriate amount of time for the client to wait before retrying the request.

> [RFC 9209 §2.3.29] The intermediary generated the response itself without attempting to connect to the next hop.

> [RFC 9209 §2.3.12] The intermediary is configured to limit the number of connections it has to the next hop, and that limit has been exceeded.

> [RFC 9110 §9.3.2] The HEAD method is identical to GET except that the server MUST NOT send content in the response.

**Source:** product promise, hazard for the need of a limit
**Level:** MUST
**Reading:** A runaway program that opens tunnels without end uses up file descriptors and memory for
everybody else. A half-closed tunnel with little traffic lives without limit (TUNNEL-14 and 16), so the
limits of one tunnel are no help. K bounds the number. With B it gives the operator the memory that the
proxy needs. A client above K that gets no answer cannot tell a full proxy from a dead one.
An answer at once would be worse than a short wait. Many exchanges end within milliseconds, so in a burst a
place is often free a moment later. A client that is refused then sees an error where it saw a small delay
before, and a client that sent a CONNECT often shows that error to the user and does not try again. A
program that opens connections in a loop would get its 503 as fast as it can ask, and W slows it down. So
the client waits for W and then gets the 503.
To wait and to answer, the proxy has to take the connection. That costs a descriptor, and so these
connections need a limit of their own, Q. Above it a client stays in the listen queue of the system, as
every client above K did before. The proxy cannot answer it there, but the places of Q come free after
W + F at the latest, whatever the clients do. So the turn of each client comes.
Such a client gets nothing but this one answer, so its request is not read first. A client that has sent
nothing would otherwise hold a place of Q for as long as it is silent.
The error is not `connection_limit_reached`, because that type speaks of connections to the next hop.
`proxy_internal_response` is true, because the proxy tried none for this client. No clock of the proxy
says when a place will be free, so `Retry-After` would be a guess, and BREAKER-13 lets a 503 with this
field mean "wait this long".
**Rule:**

- Always, for K > 0: the proxy serves at most K client connections at a time. It **serves** a connection
  from the moment when it gives it a place until it has closed it. That includes a client
  that has sent nothing, an idle one between two requests, a CONNECT in progress, a tunnel with one or
  both directions open, and every final drain of a served connection.
- Always: at most Q further client connections are taken from the listen queue and not closed. Each of them
  **waits** for a place, or it is being refused. Together that is at most K + Q client connections.
  Connections to the upstream proxy, to a target and to a KDC do not count.
- In the end: a place is free when fewer than K are served, and always for K <= 0. When a place is free, a
  client that waits is served at once, and also one in the listen queue if none waits.
- In the end: when no place is free and fewer than Q are waiting or being refused, the proxy takes the next
  client from the listen queue at once, and that client waits.
- In the end: a client that has waited for W is refused at once, whether it has sent anything or not.
  The refusal is a 503 with `error=proxy_internal_response` in the proxy's own member of
  `Proxy-Status`, with `Connection: close` and without `Retry-After`. If what has arrived until then
  begins with `HEAD` and a space, the answer has no content. The final drain follows as in TUNNEL-8,
  with the proxy's own end at once and with F. Then the place of Q is free.
- Always: before the 503 the proxy interprets nothing else that the client sent. A client that is not
  served causes no contact and no message to a KDC, and no second answer. None is refused for lack of a
  place earlier than W, or while a place is free.
- Always: a client that `-allowed-ips` excludes gets its 403 as soon as it is taken from the listen
  queue, and does not wait. Without a free place it counts towards Q until it is closed.
- Always: after the signal to stop no client that waits is served. Its wait is over at once, and it
  gets the 503 or a close without an answer. The final drain of a refused client goes on until F or D,
  and the process does not end before it, except at D. Clients in the listen queue get a close or a
  reset.
- No clock but W runs during the wait. R, S and T do not. S starts at the admission of a valid CONNECT, and
  the time to read a request starts when the client gets its place.
- Released by: client gone, D over. A client that ends its sending while it waits is not gone.
- The README names `-max-conns`, its default, what counts, and B. It gives W and Q, and says that a further
  client gets a place within W or a 503, that up to Q clients above K hold a descriptor, and that a client
  may wait longer than W when more than Q wait at once.

**Freedom:** The order in which waiting clients are served. The length of the listen queue. How K and Q are
counted inside. The body of the 503, and whether the log mentions it. Whether the proxy notices before W
that a waiting client has aborted.
**Broken by:** The proxy counts requests and not connections, or takes a tunnel off the count at the
first FIN. 5,000 half-closed tunnels use up all file descriptors, and nobody gets an answer. Or 64 clients
connect to a full proxy and send nothing, the proxy waits for their requests before it refuses them, and
nobody else gets a 503.
**Undecided:** The kernel completes the TCP handshake of a client in the listen queue, and takes its
first bytes. So a connection that succeeds says nothing. W starts when the proxy takes the connection.
A test knows that moment only while fewer than Q clients are above K. Then the 503 comes between W and
W + 1 s after the client has connected. When a place is free within 1 s of the end of W, the 503 and
the service are both right. The proxy closes a connection a little later than the client sees it, so
the test gives its tolerance to both sides of that moment. A client that sends for longer than F can
lose the 503 to a RST.

### TUNNEL-20 One log line says why a tunnel ended and how many bytes went each way

> [RFC 9110 §9.3.6] A tunnel is closed when a tunnel intermediary detects that either side has closed its connection

**Source:** product promise
**Level:** MUST
**Reading:** After the 2xx the proxy has no voice towards the client (TUNNEL-11). A reset at T, at D and
after an abort of the far side look alike there. So the log is the only place for the reason. The log is
part of the public contract, and the names have to be the same in all three ports. They follow the lines
that exist: JSON on stderr with `time`, `level` and `msg`, and names in `snake_case`.
**Rule:**

- In the end: for every tunnel that was open the proxy writes one line at level `INFO` with the `msg`
  `tunnel closed`, when it has closed both connections. At D it writes the line before the process ends.
- Always: there is at most one such line for a tunnel, and none for a CONNECT that was never committed, a
  client without a place included (TUNNEL-19). The commit counts, not what the client saw: one that left
  before it read the 2xx had a tunnel.
- The line has these fields:

| Field | Type | Value |
| --- | --- | --- |
| `client_addr` | string | address and port of the client, as in the other lines |
| `target` | string | host and port of the request target |
| `upstream_addr` | string | the address of the upstream proxy, as in the other lines. The field is absent in direct mode |
| `reason` | string | one of the values below |
| `bytes_up` | number | bytes of the tunnel passed on to the far side |
| `bytes_down` | number | bytes of the tunnel passed on to the client, without the header section of the 2xx |

| `reason` | The first of these events in the open tunnel |
| --- | --- |
| `completed` | both ends were passed on, or the end of a TLS 1.2 upstream was passed on |
| `client_aborted` | the client aborted |
| `remote_aborted` | the far side aborted |
| `idle_timeout` | the idle clock reached T |
| `write_timeout` | a write clock reached T |
| `shutdown` | D passed |

- Always: the line contains no byte of the tunnel, no token and no other header field.
- Released by: stderr that takes nothing, an end of the process that is not its own.

**Freedom:** Further fields. The order of the fields. The time between the close and the line, except at
D. Two events that the proxy sees in one step may be named in either order.
**Broken by:** Every tunnel gets `completed`, or the byte counts include what was received and then
discarded.
**Undecided:** Which of two events came first, if they are closer than the test's tolerance. A count
that the test cannot fix: after a cut it knows only that `bytes_up` is at least what the far side read,
and at most what the client sent. After `completed` both counts are exact, but with TLS 1.2 `bytes_up`
is not, because the upstream's end discards the rest of the upload.

### TUNNEL-21 Idle tunnels use less than two per cent of one core

**Source:** Product decision.
**Level:** MUST for the product.
**Reading:** Keeping idle connections open should leave CPU time for active ones.
**Rule:** Hold 200 established CONNECT tunnels open without traffic for
five seconds. The proxy must use less than 100 ms of process CPU time
in that interval. Each tunnel must still pass data in both directions.
Test the direct and upstream routes separately.
**Freedom:** Scheduling, polling and notification mechanisms.
**Broken by:** Waking each tunnel on a short timer to check for work.
**Undecided:** If process accounting, clock resolution, scheduling or
descriptor limits prevent a reliable trial, report NOT-MEASURED.

## Open questions

**1. F is 5 s,** adopted until the product owner objects. F has a price: a side that has not
acknowledged or taken everything F after the cut can lose what the proxy still holds for it, at most B
bytes, and what the proxy's TCP had accepted and that side had not acknowledged by then. The README
names F, with the flag for C.

**2 is settled** by TUNNEL-17: `-drain-timeout 0` ends the process at the signal. R, S and T are off at 0,
and D is not, so the README has to say it.

**3 is settled** by TUNNEL-19, with W and Q.

**4. Three sentences are missing in the README.** "The rule for an invalid `Content-Length` does not
apply to a 2xx to CONNECT" (TUNNEL-5). "With TLS 1.2 to the upstream proxy, the target does not
learn that the client has ended its sending" (TUNNEL-14). "With TLS 1.2 to the upstream proxy, the end of
the download also ends the upload: what the target has not got by then is lost, and the client sees a
normal end" (TUNNEL-14 and 15). A program that sends all its input, ends
its sending and only then expects an answer hangs there until T.

## State and events

One record for each exchange `e`. Directions are `up` (client to far side) and `down`. Time appears
only as clocks that expire.

**A byte** is a triple `<<exchange, direction, position>>`. Positions count from 1, after the empty
line of the CONNECT (`up`), after the empty line of the agreement (`down`, upstream mode) or from
the first byte of the target (`down`, direct mode). A stream is a sequence of such triples, so a
repeat, a gap, a swap or a byte of another tunnel is visible in the state.

**Variables of an exchange**

| Variable | Values |
| --- | --- |
| `mode`, `link` | `direct`, `upstream`; `plain`, `tls12`, `tls13` |
| `phase` | `new`, `reaching`, `open`, `refusing`, `draining`, `done` |
| `answer` | `none`, `success`, `refusal`. Set once, never changed |
| `head` | the 2xx header section: `none`, `held`, `passed` |
| `hop` | the current connection to the far side: `none`, `trying`, `connected`, `asked`, `agreed`, `closed`, `kept`. `agreed` only from the commit on |
| `asks` | CONNECTs that the proxy began to send: 0, 1, 2 |
| `cause` | none, or the first cause of TUNNEL-6 that has occurred |
| `reply` | last whole header section read on `hop`: `none`, `interim`, `agreement`, `challenge`, `refusal`, `unusable` |
| `body` | the refusal: `none`, `arriving`, `whole`, `cut`; with `bodyHeld` true or false |
| `clientOpen` | whether the proxy still has the client connection |
| `drainTo` | in `draining`, the direction whose receiver has the last connection. After T both have a drain |
| `why` | none, or the reason of TUNNEL-20. Set once, never changed |
| `line` | none, or the log line with its two counts |

**Variables of a direction** `d` of an exchange

| Variable | Values |
| --- | --- |
| `sent[d]`, `received[d]`, `passed[d]`, `seen[d]` | streams: sent by the side, received by the proxy, passed on, arrived at the other side |
| `room[d]` | whether the transport of the receiving side accepts a byte now. It is not the same as "the program reads" |
| `ended[d]`, `endRead[d]`, `endPassed[d]`, `endSeen[d]` | history of the end of sending: sent, seen by the proxy, passed on, arrived. True for ever once true, also after a later abort |
| `finish[d]` | how the proxy ended its sending in `d`, for whichever reason: `none`, `fin`, `rst` |
| `unacked[d]` | whether the receiving side's TCP has still to acknowledge something passed on |
| `known[d]` | whether the proxy knows that nothing passed on is unacknowledged. True at the start |
| `dropped[d]` | whether a release has discarded what was held. `held[d]` is `received[d]` without `passed[d]`, and empty if `dropped[d]` |

**Variables of a side** `s`: `gone[s]` (the proxy's TCP has reported the abort), `noticed[s]` (the
proxy has seen the report). For the far side they speak of `hop` only.

**Clocks**, each `off`, `running` or `expired`: `connect` (C), `answerWait` (R), `idle` (T), `write[d]`
(T), `setup` (S), `bodyWait` (F, while a part of a refusal is held), `drain` (F). `setup` runs in
`reaching` until the outcome is settled, `drain` in `draining` and after T, `idle` and
`write[d]` only in `open`. For the whole process: `stop` and `exited` (true or false), `deadline` (D),
`serving`, the client connections that have a place, at most K, and `above`, those that are taken from the
listen queue without one, at most Q. A connection in `above` has one of two phases of its own: `waiting`,
with the clock `patience` (W), and `turned`, with the clock `drain` (F). It has no record of an exchange
until it is served.

**Phases**

| From | To | On |
| --- | --- | --- |
| `new` | `reaching` | Admit |
| `new`, `reaching` | `refusing` | Refuse |
| `reaching` | `open` | the commit: ReadReply of an agreement, or in direct mode HandshakeDone |
| `open` | `draining` | an abort is reported and the other connection is not closed; or PassEnd(`down`) after TLSReply |
| `refusing` | `draining` | the refusal is `whole` and no part of it is held |
| `open` | `done` | Close: both ends passed on, or an abort with no other connection left. After T: both sides are reset or gone |
| `refusing` | `done` | Close: the refusal is given up |
| `draining` | `done` | Close: the drain is over |
| `new`, `reaching`, `refusing` | `done` | Close: client gone; in `new` also `stop` |
| all but `done` | `done` | Exit at D |

A phase changes in the same step as its cause, so F counts from that step and not from a later one.

**Events of the environment**

| Event | Visible at a socket |
| --- | --- |
| Client sends a CONNECT, sends a byte, ends its sending, resets | yes, at the client. The arrival at the proxy, here and below, is hidden and lies between the sending and the step that reads it |
| Far side accepts, refuses or ignores the connection attempt | yes, at the far side. Only the time that passes shows that it ignores one |
| Upstream proxy sends an interim response, an agreement, a challenge, a refusal or a part of one, an unusable answer | yes, at the upstream proxy |
| Far side sends a byte, ends its sending, resets | yes, at the far side |
| A side reads, or stops to read | yes, in the test program |
| What was passed on arrives at a side, or its TCP acknowledges it. Possible after `done` too | the arrival, at that side |
| `room[d]` becomes true | hidden. It can become true without a read by the program, and lasts until the proxy uses it |
| TCP reports an abort to the proxy. A clock expires | hidden |
| SIGINT or SIGTERM | yes, to whoever sends it. Its handling is hidden |

**Events of the implementation**. No step passes anything to a side that is gone. Contact, Ask,
Replace, HandshakeDone, ReadReply and Refuse need a client that is not gone.

| Event | Condition | Visible at a socket |
| --- | --- | --- |
| Serve | a client is `waiting`, or none is and one is in the listen queue; `serving` is less than K, no `stop` | hidden. Shown by the first contact or answer |
| Take | a client is in the listen queue, `serving` is K, `above` is less than Q, no `stop` | hidden |
| TurnAway | `waiting`, and `patience` is `expired` or `stop` has come. The 503 and the proxy's own end in one step, then `turned` | yes, at the client |
| LetGo | `turned`, and the client has ended its sending or aborted, or `drain` is `expired`. Or `waiting`, and the client has aborted or `stop` has come | a RST for later bytes |
| Admit | `new`, the request passes, no `stop` | hidden |
| Contact | `reaching`, `hop` is `none`. Always a new connection | at the far side |
| Ask | `hop` is `connected`; or `asks` is 1, the challenge was read to its end and persists | yes, a CONNECT at the upstream proxy |
| ReadReply, ReadChallenge | `hop` is `asked`, and a header section, or the rest of a challenge, has arrived | hidden. Reading an agreement is the commit in the same step: `answer`, `head`, `phase` and `hop` change together |
| Replace | `asks` is 1, `reply` is `challenge`. Closes `hop`, which becomes `none`; `gone` and `noticed` of the far side become false | FIN or RST at the upstream proxy |
| HandshakeDone | direct mode, `hop` is `trying`, and the handshake is complete. It is the commit | hidden. Shown by the first byte of the 2xx at the client, or by a client byte at the target |
| Refuse | `answer` is `none`, and the request is not admitted, or there is a cause of TUNNEL-6, or `reply` is `refusal`. A challenge is a cause only if `asks` is 2 or no token can be had for the second. Drops `up` | hidden. Shown by the first byte of the refusal |
| ReadBody | `refusing`, `body` is `arriving`, fewer than B bytes are held | hidden |
| PassRefusal | `refusing`, `bodyHeld`, `room[down]` | yes, at the client |
| PassHead | `head` is `held`, `room[down]`, `open` or draining to the client | yes, at the client |
| Receive(d), ReadEnd(d) | `open`, or for `up` before the commit; the byte or end has arrived; for a byte fewer than B are held | hidden |
| Pass(d) | `open` or draining to that side, `held[d]` not empty, `room[d]`, and for `down` `head` is `passed` | yes, at the other side |
| PassEnd(d) | `open`, `endRead[d]`, nothing is held for that side; not for `up` if `link` is `tls12`, and then for `down` only after TLSReply | yes, FIN or `close_notify` |
| TLSReply | `link` is `tls12`, `open` or draining to the upstream proxy, and its end has arrived. It takes the place of ReadEnd(`down`), sets `endRead[down]`, drops `up` and closes `hop` | yes, `close_notify` and FIN at the upstream proxy |
| Notice(s) | `gone[s]`. Closes that connection and drops what is held for it | hidden |
| DrainEnd | `draining` after a refusal or a TLS 1.2 end, nothing is held for that side, `finish` is `none` | yes, FIN or `close_notify` |
| Learn(d) | `unacked[d]` is false. Sets `known[d]`. A proxy that cannot ask its TCP never does it | hidden |
| SafeReset(s) | the tunnel is cut, nothing is held for side `s`, and `known` is true for it or `drain` is `expired`. `drain` does not expire while it is possible | yes, RST |
| Discard | `draining`, or `up` after TLSReply; something has arrived from the living side | hidden |
| Close | see **Phases**. For F and T only if nothing that is held has room. A cut tunnel only after a SafeReset of each side that is not gone. Writes the `line` | FIN and RST are visible. A close after FIN is not, except by a RST for later bytes. The line is on stderr |
| Exit | `stop`, and every exchange is `done`; or `deadline` is `expired`, and then it closes in the same step every connection that is left, those of open and cut tunnels with a RST, and writes their lines | yes, all connections end, and the process |

**Safety** (**Always**)

- `seen[d]` is a prefix of `passed[d]`, `passed[d]` of `received[d]`, `received[d]` of `sent[d]`.
  Every byte in them has this `e` and this `d` (11).
- `answer` is written once. It becomes `success` in the same step in which the far side's agreement to this
  request is read or reported, and in no other (4).
- `passed["up"]` is empty unless `answer = "success"`. `passed["down"]` is empty unless `head =
  "passed"` (10, 11).
- `asks <= 2`, and `asks = 2` implies that the first was answered by a challenge. Every CONNECT carries a
  token, and the second another one than the first (7).
- The first CONNECT goes over a connection that was opened for it (4).
- No contact and no Admit for a CONNECT that fails TUNNEL-1 to 3, or after a refusal (1 to 4, 8).
- `endPassed[d]` implies `endRead[d]` and `passed[d] = received[d]`. While `open`, `finish[d]` is
  `none` unless `endPassed[d]` or a TLSReply explains it (14).
- `held[d]` has at most B bytes (13). F and T drop nothing that has room (12).
- The client gets a mark of completeness only if `body = "whole"` and no part of the refusal is
  held. Without a length and chunks FIN is such a mark, at Exit too (9).
- `open` ends only by both ends passed on, a TLS 1.2 end, an abort, T or D (14 to 17). This rejects
  a proxy that closes both connections on the first FIN.
- When a cut tunnel is `done`, `finish` is `rst` for every side that was not gone, at Exit too. The one
  exemption is an upstream that got the TLS 1.2 reply. It has `fin`. A side whose peer's end was passed
  on before the cut keeps `endPassed` as well. `finish` never becomes `rst` while something is
  `unacked`, unless F or D is over. F does not pass while a safe reset is possible. After T `passed`
  grows only by the attempt at T (15 to 17).
- A refusal of an admitted request never has the signal as its cause (17). `setup` expires only after S
  without an outcome, and then the answer is 504 (6). A 407 names the refusal only after the second
  CONNECT, or if no token can be had for it (6, 7).
- The last member of `Proxy-Status` has an `error` exactly if the proxy made the refusal (6, 9).
- At most K client connections are served, whatever phase they are in, and at most Q more are taken
  from the listen queue and not closed (19).
- Without `stop`, `patience` expires only after W without a place, and no client is turned away earlier. A
  client that is not served causes no Contact (19).
- A tunnel that is `done` has one line, with its first cause and the lengths of `passed`. Nothing else has
  one (20).
- `idle` expires only after T without Receive or Pass. `write[d]` expires only after T with
  something held for that side and no Pass or PassHead there (16).
- `hop = "kept"` implies that `reply` is `refusal` or `challenge` and was read to its end (18).
- After `done` the proxy takes no step for `e`. Only `seen` and `endSeen` can still catch up (18).

**Progress** (**In the end**). Every row assumes the same of the proxy: a step from the table above
that stays possible is taken in the end, and a clock that keeps running expires. This counts for
each step, each exchange and each direction by itself, because a proxy that always serves `up` and
never `down` is wrong. Where several steps are possible, the proxy may choose. Formally this is weak
fairness of each step. Strong fairness is not needed, because room lasts until it is used. Of the
sides only the condition is assumed. Of the network it is assumed that what a side sends reaches the
proxy in order, or that the proxy's TCP reports an abort.

| Property | Condition |
| --- | --- |
| A CONNECT that has arrived whole on a served connection is admitted, refused or closed, whatever other exchanges do (1 to 4, 17) | none |
| An admitted request leads to `answer` or `done` (4, 6, 7) | direct mode: none. Upstream mode: a token is obtained or fails, the upstream's TCP takes each CONNECT whole, and to each CONNECT the upstream proxy sends a whole final answer, or aborts, or ends its sending, or R > 0 and it does not send bytes for ever without a final answer. Or S > 0, and then nothing else is needed. Or D |
| An agreement that has arrived is read, which is `success`, or `answer` or `done` comes first (4, 17) | no abort and no cause of TUNNEL-6 before the reading |
| A challenge to the first CONNECT leads to the second, or to a refusal with another cause (7) | as for an admitted request |
| In `open`, if nothing is held in a direction, the next byte or end that has arrived there is received, or the phase changes (12) | none. For `up` no TLS 1.2 end |
| From the commit on, everything held is passed on or dropped, early bytes and the header section of the 2xx included (4, 12, 15) | the side makes room again and again, or T > 0, or the phase changes, or D |
| In `open`, `endRead[d]` leads to `endPassed[d]`, or the phase changes (14) | as for something held. Not for `up` with TLS 1.2 |
| In `open`, the sent ends of both sides lead to `done` (14) | both sides make room again and again, or T > 0, or D |
| The client's abort leads to `done`, and so does the abort of either side in `open` (15). The abort of a challenged connection does not, because the exchange can live on over another (7) | none |
| A refusal leads to `done` (8, 9) | none if the proxy made it. Else the upstream proxy ends the message, ends its sending or aborts, or R > 0 and it does not send content for ever. Or D |
| An `open` tunnel in which progress ceases leads to `done` (16) | T > 0 |
| A client in the listen queue is served, or gets a 503, or is gone (19) | no `stop`. The other clients need not do anything |
| A client that has been taken is served within W, or is turned away then and gone within F more (19) | none |
| `stop` leads to `done` for every `e`, and to `exited` (17) | none |

## Walks

- (a) **Both sides end while data waits both ways.** Each direction passes on its held bytes, for the
  client after the header section of the 2xx, and then its end. The second end closes both connections.
  If one side takes nothing, its write clock ends the tunnel at T, and both sides get a reset, the one that
  has read a normal end before included. With T =
  0 it waits for room or D (12, 14, 16). With TLS 1.2 the upstream's end discards the upload that is
  still held, and the client gets its bytes, the end and a final drain. Holds.
- (b) **One side resets, the other does not read, T = 0.** The drain of the other connection starts at
  the abort. The proxy notices the abort although its buffer is full. If room comes, it passes on what
  it holds, and resets when it knows of the acknowledgement. If no room comes, it has tried, and resets
  at F (12, 15). The log names the side that aborted (20). Holds.
- (c) **The client ends its sending before the 2xx.** Not an abort. The commit follows, the client
  gets the 2xx, the far side gets the early bytes and then the end, perhaps before the client gets
  the 2xx, and the answer flows back (10, 14). Holds. With TLS 1.2 the end stays with the proxy.
- (d) **Early bytes and then a refusal.** Nobody gets the bytes. The client gets the whole refusal
  and FIN, because the proxy reads and discards for up to F after the last byte (8, 10). If the
  client takes nothing for F, the refusal is given up and is visibly cut (9). Holds.
- (e) **The client ends its sending, the target answers after 10 s.** The end reaches the target at
  once. The answer reaches the client if T is 0, or if it arrives before T. Otherwise both sides are
  reset at T, and the client does not take the silence for an empty answer (14, 16). Holds.
- (f) **One side reads nothing while the other direction is busy.** The busy direction goes on. When
  the proxy cannot pass on a held byte for T, it has tried, and cuts the tunnel. Each side is reset as
  soon as the proxy knows that it has acknowledged everything, and at T + F at the latest. With T = 0
  the busy direction goes on without limit, and at most B bytes are held (12, 13, 16). Holds.
- (g) **The signal comes while the CONNECT is upstream, then the 200.** The proxy commits as if there were
  no signal, and the tunnel runs until D at most. Then both sides are reset and the log says `shutdown`.
  If D comes before the 200, both connections close without an answer (4, 17, 18, 20). Holds.
- (h) **2xx, banner and FIN in one segment.** The header section is the agreement, the banner has the
  positions from 1, and FIN is the end after them. The client gets the 2xx, the banner, then the end,
  and may still send (5, 11, 14). With TLS 1.2 that leads nowhere: the proxy replies, discards the
  upload, and the client's drain starts when the end is passed on. With TLS and a bare FIN the far side
  has aborted. Before the agreement is read that gives 502. After it the client gets the 2xx and the
  received part of the banner, if it makes room within F (4, 6, 15). Holds.
- (i) **Several 103, then a 407 with a body.** The 103s decide nothing, and each restarts R. In
  HTTP/1.0 with `Transfer-Encoding` the first would already give 502. The 407 demands one more CONNECT,
  on the same connection only after its body is read. If that connection aborts first, the proxy uses
  another. If S passes in all this, the answer is 504. A second 407 gives 502 with
  `error=proxy_internal_error; received-status=407` and no challenge (5, 6, 7). Holds.
- (j) **The client aborts, the upstream says nothing, R = 0.** The proxy closes both connections at
  once and waits for no clock (15). Holds. If the client gives up with FIN, it looks like (c), and
  with R = 0 the exchange stays until the upstream proxy speaks or ends, S passes, or D comes.
- (k) **The client waits for the end of a refusal without a length.** The proxy ends its own sending
  right after the last byte and does not wait for the client (8). If the refusal was cut, also by D,
  the client gets a reset and not FIN (9). Holds.
- (l) **The upstream proxy sends 103 every four minutes and never an answer.** R starts anew each time. S
  ends the wait after 10 minutes, with 504 and `error=http_response_timeout`. The upstream connection is
  closed (6). Holds. With S = 0 the client waits as long as the upstream proxy likes.
- (m) **The far side ends its sending, and later its TCP sends a RST, while the client still uploads.**
  The client has read a normal end already, and that stands: the download was whole. The abort cuts the
  tunnel, because the client's end was not passed on. The client's connection is reset, as a direct one
  would be, so a later write fails (15). The log says `remote_aborted`. Holds.
- (n) **K tunnels are open, and one more client connects.** The proxy takes it, and its CONNECT stays
  unread. One tunnel was cut a while ago and still drains. It counts until its client connection is closed.
  If that happens before W has passed, the new client is served, its CONNECT is admitted, and only now S
  starts for it (6, 19). If not, it gets the 503 after 3 s and FIN, and its CONNECT is never read. Holds.
- (o) **K tunnels are open, and 200 clients connect and send nothing.** 64 of them are taken, and the
  others stay in the listen queue. After 3 s the 64 get their 503. They do not close, so their
  connections are closed after 8 s, and the next 64 are taken. The last of the 200 gets its 503 after
  about 27 s. A client that connects behind them gets it after about 27 s too (19). Holds.
- (p) **The signal comes while clients wait.** They get the 503 or a close at once. No place that
  becomes free is given away any more. The drains of the clients with a 503 end after F at the latest,
  and an end of the process waits for them unless D comes first (17, 19). Holds.

## Proposed promises

The product owner has decided on these ([DECISIONS.md](../DECISIONS.md)). An adopted promise is a rule
now, and only the pointer is left here. The headings have four `#`, because `check-quotes.py` takes three
for a rule.

- **PROMISE-T1, adopted.** *A tunnel that was cut never looks like one that ended normally.* TUNNEL-15, 16
  and 17 carry it, with "safe reset" under **Words**. It holds for each direction whose normal end was not
  passed on before the cut. Half a file is no longer taken for the whole one.
- **PROMISE-T2, adopted with a flag.** *A CONNECT is answered or refused within a time that you can
  set, whatever the upstream proxy sends.* TUNNEL-6 carries it, with S in the table of limits. No
  served client hangs before its tunnel exists. The time starts at the admission of a valid CONNECT,
  not in the queue.
- **PROMISE-T3, adopted.** *The proxy never serves more than a documented number of connections, and a
  proxy that is full says so.* TUNNEL-19 carries it, with Q and W in the table of limits. A client
  above the number gets a place within 3 s or a 503, so it can tell a full proxy from a dead one. A
  released version lets it wait without an answer, so the 503 comes with a major version.
- **PROMISE-T4, adopted.** *After a signal to stop, open tunnels and CONNECTs in progress go on until
  `-drain-timeout`, which is 30 seconds by default.* TUNNEL-17 carries it. A restart refuses no client
  whose tunnel was a moment from ready.
- **PROMISE-T5, adopted.** *The log says for every tunnel why it ended and how many bytes went each way.*
  TUNNEL-20 carries it, with fixed names. After the 2xx nothing else can tell the reason.
- **PROMISE-T6, adopted.** *Every CONNECT to the upstream proxy uses a new connection.* TUNNEL-4 carries it
  for the first message, and TUNNEL-7 says what the second may use: the connection of the first is not
  idle, so it brings no stale 502.
- **PROMISE-T7, adopted.** *If the upstream proxy rejects a token, the proxy tries exactly once more with a
  new one.* TUNNEL-7 carries it. BREAKER-16 says where the new token comes from and protects the KDC and
  the account.
- **PROMISE-T8, adopted.** *Every refused CONNECT says who refused it, this proxy or the upstream proxy.*
  TUNNEL-9 carries it, with the types of TUNNEL-6. The user knows whom to call.

#### PROMISE-T9 A peer that vanished is noticed within a few minutes, even with `-idle-timeout 0`

**Status:** documented only. The README names the flag for TCP keep-alive and says after how long a dead
peer is noticed. No rule demands it.
**Today:** The product already has a flag for TCP keep-alive, with a default of 30 seconds. The
README does not name it, and TUNNEL-16 allows keep-alive without a promise. Without keep-alive and
with T = 0, a laptop that lost its network leaves its tunnels open until D.
**Gain:** `-idle-timeout 0` becomes safe for people with long silent sessions.
**Cost:** The flag must act on both connections. The README must name it and say after how long a
dead peer is noticed, because the 30 seconds alone do not tell. Probes wake sleeping devices. A
tunnel that would have survived a long network failure in silence ends. With T of 5 minutes there is
little to gain. No new flag.
**Advice:** adopt for T = 0, leave free otherwise

**Leave free**

- The value of B: a fixed number would forbid larger buffers on fast links and transfer inside the
  kernel.
- How many early client bytes are read before the commit: the client sees no difference.
- Whether the upstream connection is kept after a refusal: safe either way under TUNNEL-18.
- A limit for half-closed tunnels or for the age of a tunnel: it would cut legitimate long
  downloads.
- A client that gives up with FIN before the answer: to treat it as gone would break walk (c).
- The effect of a second signal: the service manager can already kill the process.
- An exact time for passing on a short message: it depends on the machine, and a number would be
  false on some.
