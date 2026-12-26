# CONNECT tunnels

These rules cover one exchange: a CONNECT, its answer, the tunnel if there is one, and the release
of both connections. The proxy is an HTTP server to the client. In upstream mode it is an HTTP
client of the upstream proxy. After a 2xx it is a tunnel. All the time it is a TCP endpoint on two
separate connections.

Out of scope: how a token is obtained, how login attempts are limited, `Via` and loop detection, the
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
- **Agree**: the far side agrees to an admitted request when the TCP handshake with the target is
  complete (direct mode), or when the proxy has read an agreement as TUNNEL-5 defines it (upstream
  mode).
- **Commit**: the moment from which the answer to an admitted request is a 2xx. It is one hidden
  step of the proxy. The tunnel is **open** from the commit until a final drain starts or both
  connections are closed.
- **Refusal**: a final answer that is not a 2xx, made by the proxy or passed on from the upstream
  proxy. The proxy *refuses* at the moment from which the answer is a refusal.
- **End of sending**: a side ends its sending with FIN on a plain link, and with `close_notify` on a
  TLS link. The proxy sees it after the last byte of that side. The proxy ends its own sending in
  the same way, for one of three reasons: it **passes on** the end of the other side, it **replies**
  to a TLS 1.2 end, or it makes its
  **own end** in a final drain. Where a rule lets the proxy close a connection with FIN, that FIN is none
  of the three.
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
- **Final drain** of a connection: its last stage. It starts at the moment that a rule names, and F
  counts from there. The proxy passes on what it holds for that side, and then makes its own end,
  unless it has already ended its sending there. It reads and discards what the side sends. The
  drain is over when both have ended their sending or the side is gone, or when F has passed. Then
  the proxy closes the connection. After an abort (TUNNEL-15) the own end may be a reset, which ends
  the drain, but not before that side's TCP has acknowledged every byte passed on. Only D lifts this
  condition.
- **Close** a connection: the proxy stops to use it and discards what it holds for it. TCP may still
  deliver what was passed on.
- **Done**: an exchange is done when the proxy has closed both connections, or has closed the
  client's and has kept the upstream's as TUNNEL-18 allows. A kept connection no longer belongs to
  the exchange. No clock, connection attempt or held byte of the exchange is left.

**At once** means that the proxy waits for no other event and no clock. The rules do not say how
long its own work takes.

**Limits.** They are exact in the rules. A test adds its own tolerance, and only **Undecided**
speaks of that.

| Name | Meaning | Value |
| --- | --- | --- |
| R | wait for the next byte of an answer | `-response-timeout`, default 5 minutes, 0 is off |
| T | limit for silence and for a blocked write in an open tunnel | `-idle-timeout`, default 5 minutes, 0 is off |
| D | time from the signal to stop to the end of the process | `-drain-timeout`, default 30 s, which the README does not say |
| C | one connection attempt: name lookup, TCP and TLS together | a flag, default 30 s, which the README does not name |
| F | a final drain, and a client that takes nothing of a refusal | 5 s, proposed, the product owner decides |
| B | bytes held for one direction of one exchange | fixed by the implementation, at least 1 |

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
| T over | A clock of TUNNEL-16 reaches T. | All duties of that tunnel except to close it |
| TLS 1.2 end | In an open tunnel, or in the final drain of the upstream connection, the proxy reads the upstream's end of sending on a TLS 1.2 link. | The duty to pass on bytes to the upstream proxy |
| stop | SIGINT or SIGTERM arrives. | The duties to admit, to contact and to commit, and the duty to answer a request that is not admitted |
| D over | D has passed since the signal to stop. | All duties except to close and to end the process |

No release ends an **Always**. So F and T still ask for the attempt of TUNNEL-12, and D for the
reset of TUNNEL-9.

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
- In the end: a CONNECT that fails this is refused with 400, whatever else is wrong with it.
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
- In the end: a CONNECT that fails this is refused with 400, whatever else is wrong with it.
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

> [RFC 9110 §9.3.6] Any 2xx (Successful) response indicates that the sender (and all inbound proxies) will switch to tunnel mode immediately after the response header section; data received after that header section is from the server identified by the request target.

> [RFC 9110 §9.3.6] A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT. [...] Responses to the CONNECT method are not cacheable.

> [RFC 9110 §15] A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges.

**Source:** RFC for "only when", hazard for "whenever"
**Level:** MUST
**Reading:** A 2xx speaks for "all inbound proxies", so the proxy cannot send it before the next hop
has agreed. Whether the program at the target has accepted the connection is not visible and does
not matter. The other half is not in the RFC: a proxy that refuses every request, or that answers
503 after a good handshake, sends no false 2xx, but it is useless. So agreement must lead to a
commit. The port was judged on the request target, and only that value may be used afterwards.
**Rule:**

- Always: the proxy contacts nobody because of a CONNECT that is not admitted, neither the far side
  nor the KDC. For an admitted request it asks for, or connects to, the host and the port value of
  the request target and nothing else. It commits only after the far side has agreed to this
  request. An exchange has at most one final answer. A 2xx has no `Transfer-Encoding` and no
  `Content-Length`.
- In the end: the proxy decides on every CONNECT that has arrived whole, whatever other exchanges
  do: it admits it or refuses it. It contacts the far side for every admitted request. When the far
  side agrees, it commits at once. A cause of TUNNEL-6 may come before either step.
- In the end: after the commit the proxy passes on the header section of the 2xx, all of it if the
  client makes room for it. An abort of the far side does not end this duty.
- Released by, before the commit: client gone, stop, D over. After it: client gone, F over, T over,
  D over.

**Freedom:** The 2xx code of the upstream proxy or a 200. The reason phrase. The case of the host
and leading zeros of the port on the way to the upstream proxy. Idle connections to the upstream
proxy that no request caused.
**Broken by:** The target accepts the connection. The proxy answers 503, closes, and does so for
every request.
**Undecided:** A failed connection attempt while the machine has no file descriptors or memory left.
Such a run is void. A test that sees only sockets cannot say whether the KDC was contacted for this
request or for another one at the same time.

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
gone, a cause of TUNNEL-6, stop, D over. Always: it takes each whole header section by the first row that fits.

| Header section | It is |
| --- | --- |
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

> [RFC 9110 §15.6.5] The 504 (Gateway Timeout) status code indicates that the server, while acting as a gateway or proxy, did not receive a timely response from an upstream server it needed to access in order to complete the request.

> [RFC 9293 §3.8.3] The application can close the connection (i.e., give up on the open attempt) sooner, of course.

**Source:** RFC for the codes, product promise for `Proxy-Status` and R, hazard for C
**Level:** SHOULD in the RFC, MUST for the product
**Reading:** The README promises a structured `Proxy-Status` on every error response, and names the
type for a missing answer, a malformed one and a closed connection. The other types come from RFC
9209. Without C a client of an address that drops packets waits as long as the system's TCP likes,
which RFC 9293 makes at least 3 minutes. R does not cover this time, because no answer is awaited
yet. The README says of R: "Time spent sending the request or waiting for a slow client does not
count". So no limit covers a CONNECT that the upstream's TCP does not take (PROMISE-T2).
**Rule:**

- Always: a refusal of an admitted request that the proxy makes itself has a cause in the table,
  with the status and the `Proxy-Status` in its row. The table does not limit the upstream's
  refusal.
- Always: C and R are causes only when they have passed in full. R runs only while the proxy needs
  the next byte from the upstream proxy and holds no part of a refusal. It starts anew when the
  whole CONNECT is passed on, with every byte received, and when the proxy has passed on what it
  held.
- In the end: when a cause occurs before the commit, or the proxy has read the header section of the
  upstream's refusal, it refuses at once.
- Released by: client gone, D over.

| Cause | Status | `Proxy-Status` |
| --- | --- | --- |
| The name of the far side does not resolve | 502 | `error=dns_error` |
| The far side refuses the TCP connection | 502 | `error=connection_refused` |
| There is no route to the far side | 502 | `error=destination_ip_unroutable` |
| The connection attempt is not complete after C | 504 | `error=dns_timeout` during the name lookup, else `error=connection_timeout` |
| TLS to the upstream proxy fails during the connection attempt | 502 | `error=tls_protocol_error`, `tls_certificate_error` or `tls_alert_received` |
| The connection is lost after its set-up, a borrowed idle one included: the upstream proxy ends its sending before a whole final header section, or the far side aborts before the commit, and the proxy has read neither a challenge (TUNNEL-7) nor a refusal (TUNNEL-9) to the last CONNECT | 502 | `error=connection_terminated` |
| The upstream proxy sends an unusable answer | 502 | `error=http_protocol_error` |
| R > 0 passes before a whole final header section | 504 | `error=connection_read_timeout` |
| A challenge that TUNNEL-7 leaves unanswered | 502 | `received-status=407` |
| No token can be obtained | the rules for authentication decide | the same |
| The signal to stop, if the proxy chooses not to go on | 503 | no `error` that names the far side |

**Freedom:** The body, and further parameters of `Proxy-Status`. Which address of a name is tried,
in which order, and which failure is named if they fail differently. All addresses together have one
C. If several causes hold before the proxy refuses, any of them. The signal to stop is such a cause
also beside an agreement or a refusal of the upstream proxy.
**Broken by:** The upstream proxy accepts the CONNECT and stays silent. After R the proxy closes the
client connection without an answer. The client cannot tell a timeout from a crash.
**Undecided:** A refusal that comes later than its limit by less than the test's tolerance. A byte
that lay in the proxy's TCP before R expired and was not received: the proxy may take it or time
out. A resolver that reports a timeout of its own as "not found".

### TUNNEL-7 A CONNECT is sent a second time only to answer a challenge, and never a third time

> [RFC 9110 §15.5.8] The client MAY repeat the request with a new or replaced Proxy-Authorization header field (Section 11.7.2).

> [RFC 9110 §9.2.2] A proxy MUST NOT automatically retry non-idempotent requests.

> [RFC 9112 §9.3] Likewise, a client MUST read the entire response message body if it intends to reuse the same connection for a subsequent request.

> [RFC 9110 §11.7.1] Unlike WWW-Authenticate, the Proxy-Authenticate header field applies only to the next outbound client on the response chain.

**Source:** RFC, hazard for the number 2
**Level:** MUST
**Reading:** The proxy is the client that a 407 addresses, and "the next outbound client". CONNECT
is not idempotent, so a lost answer is no reason to ask again: the upstream proxy may already have
opened the tunnel. A 407 is a different case, because the request was answered. No RFC bounds the
repeats. An upstream proxy that rejects every token would get requests without end, each with a
fresh token under the user's name. The least number that lets a new token replace a rejected one is
2 (open question 1). The end client has no use for the challenge, because only this proxy holds the
credentials. A passed-on 407 makes a browser ask for a password that nobody will use.
**Rule:**

- Always: for one admitted request the proxy begins to send at most two CONNECTs. One that was sent
  in part counts.
- Always: it begins the second only after it has read the whole header section of a challenge to the
  first. The second carries a token that the first did not carry.
- Always: the second goes over the connection of the first only if the proxy has read the 407 to its
  end and the 407 lets the connection persist. Otherwise the proxy closes the first connection and
  uses another. An abort of the first connection, or R while the proxy reads the rest of the 407,
  rules out only the reuse of that connection.
- In the end: after a challenge the proxy sends the second CONNECT, or refuses, under the conditions
  of the progress table. Released by: client gone, D over.
- Always: no answer to the client, a 2xx included, has a `Proxy-Authenticate` or a
  `Proxy-Authentication-Info` field that came from the upstream proxy.

**Freedom:** From the moment when it has read the header section of a challenge until it begins to
send the second CONNECT, the proxy may decide to leave the challenge unanswered.
It may send the first CONNECT without a token. It may use a new connection even when it could reuse
the first.
**Broken by:** The upstream proxy reads the CONNECT and closes. The proxy silently sends it again on
a new connection.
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

### TUNNEL-9 The upstream's refusal reaches the client whole, or visibly cut

> [RFC 9110 §7.6] Intermediaries are expected to forward messages even when protocol elements are not recognized (e.g., new methods, status codes, or field names) since that preserves extensibility for downstream recipients.

> [RFC 9112 §8] A response that has neither chunked transfer coding nor Content-Length is terminated by closure of the connection and, if the header section was received intact, is considered complete unless an error was indicated by the underlying connection

**Source:** RFC, product promise for the visible cut, hazard for F
**Level:** SHOULD for passing on, MUST for the rest
**Reading:** The upstream's own words hold the reason, for example a policy page. The README
promises for a server that stalls in the body that "the proxy closes both connections and the client
sees an incomplete message". Once the header section is passed on, there is no second status to
send, and only the way the connection ends can speak. Where the body has no length, FIN means
"complete", so only a reset says "cut". A client that does not read would hold two connections for
ever. No limit in the README covers it, so F does.
**Rule:**

- Always: a refusal that is passed on has the upstream's status and a prefix of the upstream's
  content. A body with neither a length nor chunks is whole when the upstream proxy ends its
  sending.
- Always: a refusal that is not passed on whole never looks complete, however the exchange ends, at
  D too. If the client is not gone and was given neither a length nor chunks, the proxy
  resets the connection.
- In the end: the proxy passes on the whole refusal.
- The proxy gives the refusal up when the upstream proxy aborts or ends its sending before the end
  of the message, when R > 0 passes while it needs more of it, or when it has held a part of it for
  F and passed on none, not even in the last attempt of TUNNEL-12. Then it closes both connections at
  once. If that attempt passes something on, F starts anew.
- The second Always and F hold also for a refusal that the proxy made itself.
- Released by: client gone, given up, D over.

**Freedom:** The transfer coding towards the client.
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

**Freedom:** Segment sizes, merging and splitting of writes, the PSH flag. TCP urgent data needs no
special treatment.
**Broken by:** The target resets during a download. The proxy writes `HTTP/1.1 502 Bad Gateway` into
the stream that the client is reading.
**Undecided:** Nothing, if every byte value in the test names its tunnel, direction and position.

### TUNNEL-12 A byte waits only for room at its receiver

> [RFC 9110 §9.3.6] thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed.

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
  next byte that has arrived there, or reads the end. When there is room, it passes on what it holds for that side, the
  oldest byte first. It does neither depending on more bytes, on the other direction, on another
  exchange, or on a first word from the client.
- Always: before F or T makes the proxy discard a held byte, a part of a refusal included, the proxy
  has tried to pass that byte on after the last time that there was room. Only D excuses the
  attempt.
- Released by: client gone, far side gone, TLS 1.2 end, T over, D over.

**Freedom:** Throughput, fairness between tunnels, sizes of reads and writes.
**Broken by:** The client uploads without reading, and the target echoes. The proxy has one loop for
both directions and blocks in its write to the client. The upload stops as well.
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
  nothing for that side.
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

### TUNNEL-15 An abort ends an open tunnel after an attempt to deliver what is held, and the client's abort ends any exchange

> [RFC 9110 §9.3.6] the intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections, and then discard any remaining data left undelivered.

> [RFC 9112 §9.5] Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate, since prompt closure of both sides of a connection enables allocated system resources to be reclaimed.

> [RFC 9846 §6.1] If a transport-level close is received prior to a "close_notify", the receiver cannot know that all the data that was sent has been received.

**Source:** RFC, hazard for F and for the case before the commit
**Level:** MUST
**Reading:** The RFC asks for an attempt, not for delivery. "Outstanding" is what the proxy holds.
What still waited in its TCP may be lost with the RST. The attempt has no limit in the RFC. A living
side that does not read could hold it for ever, most of all with T = 0, so F limits it. The
monitoring is a SHOULD in the RFC. It is a MUST here: with T = 0 or R = 0 nothing else ever releases
the connection that is left, and clients that give up and try again would pile up such connections
at the upstream proxy, under the user's name. Before the commit nothing may be passed to the far
side, so nothing is left to attempt. A FIN on a TLS link without `close_notify` counts as an abort,
because it may have cut the data short.
**Rule:** In the end:

- When a side aborts while the tunnel is open, the proxy closes that side's connection at once. The
  final drain of the other connection, if it is not closed yet, starts at the abort.
- When the client aborts before the commit or during a refusal, the proxy stops the work for this
  exchange at once. It sends no further CONNECT. It closes a connection attempt, or closes the
  connection as soon as the attempt succeeds. It closes an upstream connection that awaits an
  answer. It does not wait for R, for C or for a word from the far side.
- When the far side aborts before the commit, TUNNEL-6 and 7 say what follows, and during a refusal
  TUNNEL-9.
- The proxy notices an abort at any time, also while it holds B bytes or waits for the other side.
- Released by: the abort of the other side too, F over, D over.

**Freedom:** Whether the proxy's own end towards the living side is an end of sending or a reset,
also after FIN without `close_notify`.
**Broken by:** T = 0. The client does not read, and the proxy waits in a write to it. The target
resets. The proxy never looks at the target's connection again and keeps both for ever.
**Undecided:** Bytes that the test cannot show to have been received before the abort. When the RST
reached the proxy's TCP. A client that gives up with FIN and not with RST looks like one that waits
for its answer.

### TUNNEL-16 T limits silence and a blocked write, and no other clock ends an open tunnel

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
alone", so R and the age of a tunnel have no say.
**Rule:** Two kinds of clock run while the tunnel is open, and only then.

- The idle clock starts at the commit. Every progress in either direction sets it back to zero.
- The write clock of a direction runs while the proxy holds something for that side. It starts when
  the proxy begins to hold something, and every byte passed on there, of the header section too,
  sets it back to zero.
- Always: while the tunnel is open, no clock makes the proxy close it, except one of these that has
  reached T, and D. With T = 0 neither of them runs.
- In the end: when one of them reaches T, the proxy makes the attempt of TUNNEL-12 and closes both
  connections at once, without a final drain.
- Released by: client gone, far side gone, D over.

**Freedom:** FIN or RST at the close. The proxy may use TCP keep-alive. A peer that TCP then reports
as dead has aborted.
**Broken by:** The client uploads without pause and never reads. The upload restarts the only clock
each time, and the blocked download is never noticed.
**Undecided:** The proxy's reads and writes are hidden. The last progress lies between the last send
of one side and the last arrival at the other. A test judges only a gap that is longer or shorter
than T by more than its tolerance under both assumptions. A receiver that reads small amounts may
not reopen its window (RFC 9293 §3.8.6.2.2), and then the write is blocked although the program
reads.

### TUNNEL-17 After the signal to stop nothing is admitted, and at D everything has ended

> [RFC 9112 §9.5] A client, server, or proxy MAY close the transport connection at any time.

**Source:** product promise for the signal and D, hazard for the end
**Level:** MUST
**Reading:** The README promises that requests in flight "can finish within `-drain-timeout`", and
that requests read after shutdown starts are not routed, "including requests buffered on the client
connection". A tunnel has no natural end. If it could outlast D, the service manager would kill the
process, with everything else that is still in progress. An open tunnel is an exchange in flight, so
it goes on until D.
**Rule:**

- Always: after SIGINT or SIGTERM no request is admitted. A commit made before or after the signal
  stands. The signal itself ends no open tunnel.
- In the end: a CONNECT admitted before the signal either goes on as if there were no signal, or is
  refused with 503. The proxy may choose the refusal until the commit, also when it has read an
  agreement.
- In the end: when D has passed since the signal, the proxy closes every connection, the idle ones
  to the upstream proxy included, and the process ends. This is one observable step. No work goes on
  in it, and no other clock, attempt or final drain delays it. A CONNECT without an answer gets
  none.
- Released by: client gone, for the 503. Nothing releases the step at D.

**Freedom:** The choice for a request that is admitted but not committed. A request that is not
admitted gets a refusal or a close without an answer. For a tunnel, FIN or RST at D. An end of the
process before D when no exchange is left. The effect of a second signal.
**Broken by:** An SSH session through the tunnel never ends. The proxy waits for it long after D,
and is killed.
**Undecided:** A CONNECT whose last header byte arrives within the test's tolerance of the signal. A
process that ends later than D by less than the tolerance.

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

- Always: after an exchange the proxy keeps the upstream connection only if the upstream proxy
  refused or challenged the last CONNECT on it, the proxy has read that answer to its end, and the
  answer lets the connection persist. The proxy closes every other connection of the exchange. No
  byte of a tunnel is ever read as an HTTP message.
- Always: when an exchange is done, the proxy does nothing more for it. What was passed on can still
  arrive.
- In the end: an exchange is done when a row of the progress table demands it, and what it used is
  then free for the next one. A tunnel in which both sides go on sending is not such a case. With R = 0 a silent upstream proxy, and with T = 0 a silent
  tunnel, can keep an exchange until D.

**Freedom:** Memory kept for reuse, if it does not grow with the number of past exchanges.
**Broken by:** The upstream's 200 had `Content-Length: 0`. The proxy sees a complete response, puts
the connection back into its pool, and sends another client's request into the tunnel.
**Undecided:** A connection that the proxy closed can stay in the kernel for a while (TIME-WAIT,
unsent data). A test looks for a leak by many exchanges one after the other, with a limit on open
files far above what is in use at one time, and with ports to spare.

## Open questions

**1. What are F and the number of CONNECTs?** The rules use 5 s and 2. Both are proposed. F has a
price: a client that pauses for longer than F at the moment the far side aborts loses what the proxy
still holds for it, at most B bytes. *Recommendation: 5 s and 2, and name them in the README, with
the flag for C.*

**2. What does `-drain-timeout 0` mean?** R and T are off at 0. Without D an open tunnel could keep
the process for ever. *Recommendation: the process ends at once, and the README says so, with the
default of 30 s.*

**3. How is the number of connections limited?** The README does not mention `-max-conns`. Without a
documented limit a client can keep any number of half-closed tunnels alive with little traffic.
*Recommendation: PROMISE-T3.*

**4. Two sentences are missing in the README.** "The rule for an invalid `Content-Length` does not
apply to a 2xx to CONNECT" (TUNNEL-5). "With TLS 1.2 to the upstream proxy, the target does not
learn that the client has ended its sending" (TUNNEL-14). A program that sends all its input, ends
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
| `hop` | the current connection to the far side: `none`, `trying`, `connected`, `asked`, `agreed`, `closed`, `kept` |
| `asks` | CONNECTs that the proxy began to send: 0, 1, 2 |
| `reply` | last whole header section read on `hop`: `none`, `interim`, `agreement`, `challenge`, `refusal`, `unusable` |
| `body` | the refusal: `none`, `arriving`, `whole`, `cut`; with `bodyHeld` true or false |
| `clientOpen` | whether the proxy still has the client connection |
| `drainTo` | in `draining`, the direction whose receiver has the last connection |

**Variables of a direction** `d` of an exchange

| Variable | Values |
| --- | --- |
| `sent[d]`, `received[d]`, `passed[d]`, `seen[d]` | streams: sent by the side, received by the proxy, passed on, arrived at the other side |
| `room[d]` | whether the transport of the receiving side accepts a byte now. It is not the same as "the program reads" |
| `ended[d]`, `endRead[d]`, `endPassed[d]`, `endSeen[d]` | history of the end of sending: sent, seen by the proxy, passed on, arrived. True for ever once true, also after a later abort |
| `finish[d]` | how the proxy ended its sending in `d`, for whichever reason: `none`, `fin`, `rst` |
| `unacked[d]` | whether the receiving side's TCP has still to acknowledge something passed on |
| `dropped[d]` | whether a release has discarded what was held. `held[d]` is `received[d]` without `passed[d]`, and empty if `dropped[d]` |

**Variables of a side** `s`: `gone[s]` (the proxy's TCP has reported the abort), `noticed[s]` (the
proxy has seen the report). For the far side they speak of `hop` only.

**Clocks**, each `off`, `running` or `expired`: `connect` (C), `answerWait` (R), `idle` (T),
`write[d]` (T), `bodyWait` (F, while a part of a refusal is held), `drain` (F). `drain` runs in
`draining` and only there, `idle` and `write[d]` only in `open`. For the whole process: `stop` and
`exited` (true or false) and `deadline` (D).

**Phases**

| From | To | On |
| --- | --- | --- |
| `new` | `reaching` | Admit |
| `new`, `reaching` | `refusing` | Refuse |
| `reaching` | `open` | Commit |
| `open` | `draining` | an abort is reported and the other connection is not closed; or PassEnd(`down`) after TLSReply |
| `refusing` | `draining` | the refusal is `whole` and no part of it is held |
| `open` | `done` | Close: both ends passed on, T, or an abort with no other connection left |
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
Replace, Commit and Refuse need a client that is not gone.

| Event | Condition | Visible at a socket |
| --- | --- | --- |
| Admit | `new`, the request passes, no `stop` | hidden |
| Contact | `reaching`, `hop` is `none`. A new attempt, or an idle connection | a new attempt, at the far side |
| Ask | `hop` is `connected`; or `asks` is 1, the challenge was read to its end and persists | yes, a CONNECT at the upstream proxy |
| ReadReply, ReadChallenge | `hop` is `asked`, and a header section, or the rest of a challenge, has arrived | hidden |
| Replace | `asks` is 1, `reply` is `challenge`. Closes `hop`, which becomes `none`; `gone` and `noticed` of the far side become false | FIN or RST at the upstream proxy |
| Commit | `hop` is `agreed`, the far side is not gone, `answer` is `none` | hidden. Shown by the first byte of the 2xx at the client, or by a client byte at the far side |
| Refuse | `answer` is `none`, and the request is not admitted, or there is a cause of TUNNEL-6, or `reply` is `refusal`. Drops `up` | hidden. Shown by the first byte of the refusal |
| ReadBody | `refusing`, `body` is `arriving`, fewer than B bytes are held | hidden |
| PassRefusal | `refusing`, `bodyHeld`, `room[down]` | yes, at the client |
| PassHead | `head` is `held`, `room[down]`, `open` or draining to the client | yes, at the client |
| Receive(d), ReadEnd(d) | `open`, or for `up` before the commit; the byte or end has arrived; for a byte fewer than B are held | hidden |
| Pass(d) | `open` or draining to that side, `held[d]` not empty, `room[d]`, and for `down` `head` is `passed` | yes, at the other side |
| PassEnd(d) | `open`, `endRead[d]`, nothing is held for that side; not for `up` if `link` is `tls12`, and then for `down` only after TLSReply | yes, FIN or `close_notify` |
| TLSReply | `link` is `tls12`, `open` or draining to the upstream proxy, and its end has arrived. It takes the place of ReadEnd(`down`), sets `endRead[down]`, drops `up` and closes `hop` | yes, `close_notify` and FIN at the upstream proxy |
| Notice(s) | `gone[s]`. Closes that connection and drops what is held for it | hidden |
| DrainEnd | `draining`, nothing is held for that side, `finish` is `none` | yes, FIN or `close_notify`; after an abort also RST if not `unacked` |
| Discard | `draining`, or `up` after TLSReply; something has arrived from the living side | hidden |
| Close | see **Phases**. For F and T only if nothing that is held has room | FIN and RST are visible. A close after FIN is not, except by a RST for later bytes |
| Exit | `stop`, and every exchange is `done`; or `deadline` is `expired`, and then it closes in the same step every connection that is left | yes, all connections end, and the process |

**Safety** (**Always**)

- `seen[d]` is a prefix of `passed[d]`, `passed[d]` of `received[d]`, `received[d]` of `sent[d]`.
  Every byte in them has this `e` and this `d` (11).
- `answer` is written once. `success` implies that the far side agreed to this request before (4).
- `passed["up"]` is empty unless `answer = "success"`. `passed["down"]` is empty unless `head =
  "passed"` (10, 11).
- `asks <= 2`, and `asks = 2` implies that the first was answered by a challenge (7).
- No contact and no Admit for a CONNECT that fails TUNNEL-1 to 3, or after a refusal (1 to 4, 8).
- `endPassed[d]` implies `endRead[d]` and `passed[d] = received[d]`. While `open`, `finish[d]` is
  `none` unless `endPassed[d]` or a TLSReply explains it (14).
- `held[d]` has at most B bytes (13). F and T drop nothing that has room (12).
- The client gets a mark of completeness only if `body = "whole"` and no part of the refusal is
  held. Without a length and chunks FIN is such a mark, at Exit too (9).
- `open` ends only by both ends passed on, a TLS 1.2 end, an abort, T or D (14 to 17). This rejects
  a proxy that closes both connections on the first FIN.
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
| A CONNECT that has arrived whole is admitted, refused or closed, whatever other exchanges do (1 to 4, 17) | none |
| An admitted request leads to `answer` or `done` (4, 6, 7) | direct mode: none. Upstream mode: a token is obtained or fails, the upstream's TCP takes each CONNECT whole, and to each CONNECT the upstream proxy sends a whole final answer, or aborts, or ends its sending, or R > 0 and it does not send bytes for ever without a final answer. Or D |
| An agreement that was read leads to `success` or `done` (4) | no `stop` and no abort before the commit |
| In `open`, if nothing is held in a direction, the next byte or end that has arrived there is received, or the phase changes (12) | none. For `up` no TLS 1.2 end |
| From the commit on, everything held is passed on or dropped, early bytes and the header section of the 2xx included (4, 12, 15) | the side makes room again and again, or T > 0, or the phase changes, or D |
| In `open`, `endRead[d]` leads to `endPassed[d]`, or the phase changes (14) | as for something held. Not for `up` with TLS 1.2 |
| In `open`, the sent ends of both sides lead to `done` (14) | both sides make room again and again, or T > 0, or D |
| The client's abort leads to `done`, and so does the abort of either side in `open` (15). The abort of a challenged connection does not, because the exchange can live on over another (7) | none |
| A refusal leads to `done` (8, 9) | none if the proxy made it. Else the upstream proxy ends the message, ends its sending or aborts, or R > 0 and it does not send content for ever. Or D |
| An `open` tunnel in which progress ceases leads to `done` (16) | T > 0 |
| `stop` leads to `done` for every `e`, and to `exited` (17) | none |

## Walks

- (a) **Both sides end while data waits both ways.** Each direction passes on its held bytes, for
  the client after the header section of the 2xx, and then its end. The second end closes both
  connections. If one side takes nothing, its write clock ends the tunnel at T. With T = 0 it waits
  for room or D (12, 14, 16). With TLS 1.2 the upstream's end discards the upload that is still
  held, and the client gets its bytes, the end and a final drain. Holds.
- (b) **One side resets, the other does not read, T = 0.** The drain of the other connection starts
  at the abort. The proxy notices the abort although its buffer is full. If room comes, it passes on
  what it holds and makes its own end. If none comes, it has tried, and closes at F (12, 15). Holds.
- (c) **The client ends its sending before the 2xx.** Not an abort. The commit follows, the client
  gets the 2xx, the far side gets the early bytes and then the end, perhaps before the client gets
  the 2xx, and the answer flows back (10, 14). Holds. With TLS 1.2 the end stays with the proxy.
- (d) **Early bytes and then a refusal.** Nobody gets the bytes. The client gets the whole refusal
  and FIN, because the proxy reads and discards for up to F after the last byte (8, 10). If the
  client takes nothing for F, the refusal is given up and is visibly cut (9). Holds.
- (e) **The client ends its sending, the target answers after 10 s.** The end reaches the target at
  once. The answer reaches the client if T is 0, or if it arrives before T. Otherwise the tunnel is closed, and that is right (14, 16). Holds.
- (f) **One side reads nothing while the other direction is busy.** The busy direction goes on. When
  the proxy cannot pass on a held byte for T, it has tried, and closes both connections. With T = 0
  the busy direction goes on without limit, and at most B bytes are held (12, 13, 16). Holds.
- (g) **The signal comes while the CONNECT is upstream, then the 200.** Three outcomes. The proxy
  commits, and the tunnel runs until D at most. Or it refuses with 503, before or after it reads the
  200, and closes the upstream connection, because no answer on it was a refusal or a challenge. Or
  D comes first, and both connections close without an answer (4, 6, 17, 18). Holds.
- (h) **2xx, banner and FIN in one segment.** The header section is the agreement, the banner has
  the positions from 1, and FIN is the end after them. The client gets the 2xx, the banner, then the
  end, and may still send (5, 11, 14). With TLS 1.2 that leads nowhere: the proxy replies, discards the upload,
  and the client's drain starts when the end is passed on. With TLS and a bare FIN the far side has
  aborted. Before the commit that gives 502. After it the client gets the 2xx and the received part
  of the banner, if it makes room within F (4, 6, 15). Holds.
- (i) **Several 103, then a 407 with a body.** The 103s decide nothing, and each restarts R. In
  HTTP/1.0 with `Transfer-Encoding` the first would already give 502. The 407 allows one more
  CONNECT, on the same connection only after its body is read. If that connection aborts first, the proxy uses another or refuses. A second 407 gives 502 with
  `received-status=407` and no challenge (5, 6, 7). Holds.
- (j) **The client aborts, the upstream says nothing, R = 0.** The proxy closes both connections at
  once and waits for no clock (15). Holds. If the client gives up with FIN, it looks like (c), and
  with R = 0 the exchange stays until the upstream proxy speaks or ends, or until D.
- (k) **The client waits for the end of a refusal without a length.** The proxy ends its own sending
  right after the last byte and does not wait for the client (8). If the refusal was cut, also by D,
  the client gets a reset and not FIN (9). Holds.

## Proposed promises

F and the limit of two CONNECTs already stand in the rules, marked as proposed. They are not
repeated here. The headings have four `#`, because `check-quotes.py` takes three for a rule.

#### PROMISE-T1 A tunnel that was cut never looks like one that ended normally

**Today:** After an abort, at T and at D the proxy may end the living side's connection with FIN or
with a reset (Freedom of TUNNEL-15, 16 and 17). FIN is also the sign of a normal end.
**Gain:** A program that reads unencrypted data until the end cannot take half a file for the whole
one. The reset is better than FIN because it is what the program would have got without the proxy.
**Cost:** A receiver may lose bytes that its TCP has acknowledged and that it has not read, because
RFC 9293 §3.10.7.4 lets TCP flush its queues on a RST. FIN does not have this price, but its error
is silent, and this one is not. At T and at D the proxy must reset only after the other TCP has
acknowledged what was passed on, or after waiting at most F, and not beyond D. Clients see
"connection reset" where some saw an ordinary end. No new flag. It changes CONNECT behaviour, so the
owner has to decide whether it is a breaking change.
**Advice:** adopt

#### PROMISE-T2 A CONNECT is answered or refused within a time that you can set, whatever the upstream proxy sends

**Today:** Every byte restarts R, 1xx responses included (TUNNEL-6). An upstream proxy that sends
one byte before each end of R keeps a client waiting without limit. With R = 0 silence is enough.
Nothing limits a CONNECT that the upstream's TCP does not take.
**Gain:** No client hangs before its tunnel exists, because the limit covers all of this. The
operator has one number for "how long can this take".
**Cost:** One more clock and one new flag, default 10 minutes, 0 is off. Its name must not look like
that of the flag for C. An upstream proxy that asks a person for approval and sends 1xx responses
for longer would now fail with 504. A new flag is a minor version.
**Advice:** adopt with a flag

#### PROMISE-T3 The proxy never serves more than a documented number of connections, and says so when it is full

**Today:** The README names no limit. A half-closed tunnel with little traffic lives without limit
(TUNNEL-14, 16). B limits one direction, but nothing documented limits their number (TUNNEL-13).
**Gain:** A runaway program cannot use up file descriptors and memory for everybody else. With B in
the README too, the operator can compute the memory that the proxy needs.
**Cost:** The README must describe `-max-conns`: its default, that half-closed tunnels and
connections in final drain count, and whether a client above the limit waits or gets 503. A 503 is
better, because a client that waits cannot tell a full proxy from a dead one. If the flag exists
with this behaviour, it is only documentation. A lower default is a breaking change.
**Advice:** adopt

#### PROMISE-T4 After a signal to stop, open tunnels and CONNECTs in progress go on until `-drain-timeout`, which is 30 seconds by default

**Today:** A CONNECT that is admitted and not yet committed may be refused, even after the far side
agreed (TUNNEL-17). The default is 30 seconds. The README does not say so, nor that tunnels count as
requests in flight.
**Gain:** A restart does not refuse a client whose tunnel was a moment from ready. The operator can
set the service manager's own limit above D and never sees a kill.
**Cost:** The implementation loses the shortcut of dropping what is not committed. No new flag. Not
a breaking change, because the default stays.
**Advice:** adopt

#### PROMISE-T5 The log says for every tunnel why it ended and how many bytes went each way

**Today:** The rules say nothing. After the 2xx the proxy has no voice towards the client
(TUNNEL-11), so T, D, F and an abort by the far side look alike there.
**Gain:** "Why did my connection drop?" has an answer: idle, blocked write, client, far side, or
stop.
**Cost:** One more JSON line for each tunnel. The log is part of the public contract, so its field
names become fixed. The line holds the target that the log of CONNECT attempts may already hold, no
content and no token. A minor version.
**Advice:** adopt

#### PROMISE-T6 Every CONNECT to the upstream proxy uses a new connection

**Today:** The proxy may use an idle upstream connection (TUNNEL-4). If the upstream proxy closes it
at that moment, the client gets 502, whether the CONNECT was sent or not (TUNNEL-6, 7).
**Gain:** A 502 `connection_terminated` that comes only from a stale connection goes away. A tunnel
uses up its connection anyway, so reuse saves one handshake at most.
**Cost:** One TCP handshake, and one TLS handshake if used, for a CONNECT that could have found an
idle connection. The second CONNECT after a 407 may stay on the first connection, because that one
is not idle. No flag, not a breaking change.
**Advice:** adopt

#### PROMISE-T7 If the upstream proxy rejects a token, the proxy tries exactly once more with a new one

**Today:** The proxy may leave a 407 unanswered (Freedom of TUNNEL-7).
**Gain:** A ticket that became invalid between two requests costs the user nothing visible.
**Cost:** One more request to the upstream proxy when the user really has no right to it. The new
token must stay under the rules that protect the account from a lockout: if it needs a login that
they forbid, there is no second try. No flag, not a breaking change.
**Advice:** adopt

#### PROMISE-T8 Every refused CONNECT says who refused it, this proxy or the upstream proxy

**Today:** A refusal made here has `Proxy-Status` (TUNNEL-6). A refusal passed on need not name its
origin (TUNNEL-9).
**Gain:** With a 403 the user knows whether to change `-connect-ports` or to call the network team.
**Cost:** One field on refusals passed on, for example `Proxy-Status: spnego-proxy;
received-status=403`, after the entries that are already there. An added header is a minor version.
**Advice:** adopt

#### PROMISE-T9 A peer that vanished is noticed within a few minutes, even with `-idle-timeout 0`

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
