# CONNECT tunnels

These rules cover the life of one tunnel, from the CONNECT request to the release of both
connections. The proxy plays four roles in turn. It is an HTTP server to the client. In
upstream mode it is an HTTP client of the upstream proxy. After the 2xx it is a tunnel. All
the time it is a TCP endpoint on two separate connections.

Words used below:

- **Far side**: the upstream proxy in upstream mode, the target in direct mode.
- **Side**: the client or the far side.
- **Refusal**: a final response to CONNECT whose status is not 2xx.
- **End of sending**: the side sent FIN. On a TLS link, a `close_notify` counts too.
- **Abort**: the side sent RST, or TCP reported the connection dead.
- **Outstanding data**: bytes the proxy has received and not yet passed on.
- **R**, **T**, **D**: the values of `-response-timeout`, `-idle-timeout`, `-drain-timeout`.
- **G**: the allowance for scheduling and for the network, 5 seconds. It is an allowance for
  tests, not a promise. A rule with "at most X + G" is broken only after X + G.

Out of scope: how the token is obtained, how login attempts are limited, `Via` and loop
detection, the `Host` field, `-allowed-ips`, and the choice between upstream and direct mode.

## Admission and answer

### TUNNEL-1 A CONNECT without a valid host and port is refused with 400

> [RFC 9110 §9.3.6] There is no default port; a client MUST send the port number even if the CONNECT request is based on a URI reference that contains an authority component with an elided port (Section 4.1). [...] A server MUST reject a CONNECT request that targets an empty or invalid port number, typically by responding with a 400 (Bad Request) status code.

> [RFC 9112 §3.2.3] It consists of only the uri-host and port number of the tunnel destination, separated by a colon (":").

> [RFC 3986 §3.2.3] The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character.

**Source:** RFC
**Level:** MUST
**Reading:** The proxy is the server that must reject. A port is valid when it is decimal and
from 1 to 65535. The RFC does not name 0, but no TCP service can be reached there, so 0 is
invalid here. An empty host names no destination. `userinfo@`, a scheme, a path or a query are
not part of the authority form. An IPv6 address needs its square brackets, or the last colon is
ambiguous. "Typically" leaves the code open, but no other code describes a malformed target,
and the product promises 400 for a malformed request.
**Rule:** Given a CONNECT whose request target is not `host:port` with a non-empty host and a
decimal port from 1 to 65535, when its header section is complete, then the client receives
400. Neither the upstream proxy nor any target sees a connection or a request because of it.
**Freedom:** Leading zeros in the port, a zone identifier in an IPv6 address, and unusual
characters in a registered name may be accepted or refused. The body of the 400 is free. For
port 0 alone, 403 is also correct, because 0 is a well-formed number outside every list.
**Broken by:** The client sends `CONNECT example.com HTTP/1.1`. The proxy assumes 443 and
answers 200.

### TUNNEL-2 A CONNECT to a port outside the allowed list is refused with 403 before any contact

> [RFC 9110 §9.3.6] There are significant risks in establishing a tunnel to arbitrary servers, particularly when the destination is a well-known or reserved TCP port that is not intended for Web traffic. [...] Proxies that support CONNECT SHOULD restrict its use to a limited set of known ports or a configurable list of safe request targets.

> [RFC 9110 §15.5.4] The 403 (Forbidden) status code indicates that the server understood the request but refuses to fulfill it.

**Source:** RFC, with the default and the flag from a product promise
**Level:** SHOULD
**Reading:** The RFC asks for a limit and leaves the list to the product. The product promises
443 by default, a comma-separated list in `-connect-ports`, and `*` for every port. The list
holds in both modes. It must be judged on the request target, because that is the value the
RFC says identifies the destination. If the proxy judged one value and used another, for
example `Host`, the limit would protect nothing.
**Rule:** Given a valid target whose port is not allowed, when the CONNECT arrives, then the
client receives 403, and neither the upstream proxy, nor any target, nor the KDC is contacted
for it. Given
a valid target whose port is allowed, then the port is no reason for a refusal. The far side
that is asked for or connected to is always the host and port of the request target.
**Freedom:** The body of the 403. The letter case of the host and leading zeros of the port may
be normalised on the way to the upstream proxy. The proxy may hold idle upstream connections
that this request did not cause.
**Broken by:** The client sends `CONNECT mail.example:25` with `Host: mail.example:443`. The
proxy checks the port in `Host` and opens a tunnel to port 25.

### TUNNEL-3 The client gets a 2xx only when the tunnel exists, and any 2xx from upstream makes one

> [RFC 9110 §9.3.6] Any 2xx (Successful) response indicates that the sender (and all inbound proxies) will switch to tunnel mode immediately after the response header section; data received after that header section is from the server identified by the request target. Any response other than a successful response indicates that the tunnel has not yet been formed.

> [RFC 9112 §6.3] Any 2xx (Successful) response to a CONNECT request implies that the connection will become a tunnel immediately after the empty line that concludes the header fields.

> [RFC 9110 §15.2] A client MUST be able to parse one or more 1xx responses received prior to a final response, even if the client does not expect one.

**Source:** RFC
**Level:** MUST
**Reading:** A 2xx speaks for the sender "and all inbound proxies". So the proxy cannot send it
before it knows that the next hop has agreed. In upstream mode it knows when the whole header
section of a final 2xx has arrived. In direct mode it knows when the TCP connection to the
target is established. "Any 2xx" covers 200 to 299. 204, 206 and an HTTP/1.0 200 also form a
tunnel. A 1xx is not final and decides nothing. A `Connection: close` in the 2xx, or HTTP/1.0 on
either side, speaks about HTTP persistence and does not end a tunnel.
**Rule:** Given a CONNECT, when the client receives a 2xx, then the upstream proxy had already
sent the complete header section of a final 2xx to a CONNECT for that target, or the target had
already accepted the TCP connection. When the upstream proxy sends a complete, valid 2xx header
section and the client is still connected, then the client receives a 2xx at most G later, and
the tunnel is open. The client receives exactly one final response to the CONNECT.
**Freedom:** The proxy may pass on the upstream's 2xx code or send 200 itself. The reason phrase
and additional header fields are free, within TUNNEL-4. How 1xx responses are passed on belongs
to the rules for responses.
**Broken by:** In direct mode the proxy answers 200 first and then dials. The target refuses.
The client has started TLS on a tunnel that never existed.

### TUNNEL-4 A 2xx to CONNECT has no framing fields, and framing fields from upstream are ignored

> [RFC 9110 §9.3.6] A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT. A client MUST ignore any Content-Length or Transfer-Encoding header fields received in a successful response to CONNECT.

> [RFC 9110 §11.7.1] Unlike WWW-Authenticate, the Proxy-Authenticate header field applies only to the next outbound client on the response chain.

**Source:** RFC
**Level:** MUST
**Reading:** The proxy has both roles at once. As client of the upstream it ignores the fields.
As server to its own client it must not send them, not even `Content-Length: 0`, and not when
it merely passes on what it received. Such a field is not a malformed response, so it is no
reason to refuse the tunnel. A `Proxy-Authenticate` with the last leg of the Negotiate exchange
is addressed to this proxy, which is "the next outbound client". The end client cannot use it,
so it stops here.
**Rule:** Given a CONNECT, when the client receives a 2xx, then its header section contains no
`Transfer-Encoding`, no `Content-Length` and no `Proxy-Authenticate` that came from the upstream
proxy. Given an upstream 2xx that carries any `Content-Length` or `Transfer-Encoding`, even an
invalid one, then the tunnel opens, and every byte after the empty line is tunnel data.
**Freedom:** Other fields, such as `Via`, `Date` and `Proxy-Status`, may be present or absent.
**Broken by:** The upstream sends `200` with `Content-Length: 5` and then `hello world`. The
client gets `hello`, and the proxy then treats the connection as finished.

### TUNNEL-5 A refusal from the upstream proxy reaches the client as that refusal

> [RFC 9110 §9.3.6] Any response other than a successful response indicates that the tunnel has not yet been formed.

> [RFC 9110 §7.6] Intermediaries are expected to forward messages even when protocol elements are not recognized (e.g., new methods, status codes, or field names) since that preserves extensibility for downstream recipients.

**Source:** RFC
**Level:** SHOULD
**Reading:** Without a 2xx the proxy is still an ordinary message-forwarding proxy, and the
response has a body framed by the usual rules. The RFC says "expected", which is less than a
MUST. The user needs the upstream's own answer, because it holds the reason, for example a
policy page. 502 is for an *invalid* response, and a refusal is a valid one. 407 has its own
rule. 101 is not a valid answer, because nobody asked for an upgrade.
**Rule:** Given a well-formed final response from the upstream proxy with a status from 300 to
599 except 407, when it answers the CONNECT, then the client receives the same status and the
same content, no tunnel is open, and no byte the client sent after the CONNECT reaches the
upstream proxy.
**Freedom:** The transfer coding of the content may change. Header fields change as they do for
any forwarded response. The reason phrase is free.
**Broken by:** The upstream answers 403 with a page that names the policy. The client gets a
502 without the reason.

### TUNNEL-6 A repeated 407 from upstream ends in a bounded number of attempts and never in a tunnel

> [RFC 9110 §15.5.8] The client MAY repeat the request with a new or replaced Proxy-Authorization header field (Section 11.7.2).

> [RFC 9110 §11.7.1] A proxy MUST send at least one Proxy-Authenticate header field in each 407 (Proxy Authentication Required) response that it generates.

> [RFC 4559 §5] This cycle can continue until the security context is complete.

**Source:** RFC for the right to repeat, hazard for the bound
**Level:** MUST
**Reading:** The proxy is the client that a 407 addresses. It may repeat the CONNECT with a new
token. The RFCs give no bound. The harm without one: an upstream that always says 407 turns one
client request into endless requests, each with a fresh token, and the client waits for ever.
Three sends are enough for one attempt without a token, one with a token, and one with a renewed
token or a further leg. The number 3 is chosen here, not quoted. What the client then sees is
Open question 1.
**Rule:** Given an upstream proxy that answers every CONNECT with 407, when a client sends one
CONNECT, then the upstream proxy receives at most 3 CONNECT requests for it. The client receives
one final response, which is a 4xx or a 5xx, at most G after the last 407. If that response is a
407, it carries at least one `Proxy-Authenticate` field.
**Freedom:** One, two or three attempts. The same upstream connection or a new one for each. A
token in the first attempt or only after a 407.
**Broken by:** The upstream has a wrong clock and rejects every token. The proxy asks for a new
token and repeats the CONNECT without end.

### TUNNEL-7 The proxy does not resend a CONNECT that got no answer

> [RFC 9110 §9.2.2] Of the request methods defined by this specification, PUT, DELETE, and safe request methods are idempotent. [...] A proxy MUST NOT automatically retry non-idempotent requests.

**Source:** RFC
**Level:** MUST
**Reading:** CONNECT is not in the list, so it is not idempotent. The upstream may have opened
the connection to the target before its answer was lost. The ban concerns a repeat after a
failure of communication. A repeat after a 407 is a new request with new credentials, and
TUNNEL-6 allows it. A new TCP connection attempt before any request was sent is not a repeat.
**Rule:** Given that the upstream proxy received a CONNECT in full, when its connection ends or
times out before a complete final header section, then the upstream proxy receives no second
CONNECT for the same client request, and the client gets the failure from TUNNEL-8.
**Freedom:** Trying several addresses of one name while none is connected. Using a new or a kept
upstream connection for the CONNECT.
**Broken by:** The upstream reads the CONNECT and closes. The proxy silently sends it again on a
new connection.

### TUNNEL-8 A failure to reach the far side is answered with 502 or 504

> [RFC 9110 §15.6.3] The 502 (Bad Gateway) status code indicates that the server, while acting as a gateway or proxy, received an invalid response from an inbound server it accessed while attempting to fulfill the request.

> [RFC 9110 §15.6.5] The 504 (Gateway Timeout) status code indicates that the server, while acting as a gateway or proxy, did not receive a timely response from an upstream server it needed to access in order to complete the request.

> [RFC 9209 §2.1.1] Each proxy error type has a recommended HTTP status code. When generating an HTTP response containing the error, its HTTP status code SHOULD be set to the recommended HTTP status code.

**Source:** RFC, with R from a product promise
**Level:** SHOULD
**Reading:** The client must learn that there is no tunnel, and why. RFC 9209 gives each cause a
code. The product promises `Proxy-Status` on every error response, so the error type is
observable. The type must not be false, but a more general type is allowed, because the RFC asks
for the most specific one only with SHOULD. The product promises that each byte received
restarts R.
**Rule:** Given a CONNECT that passed TUNNEL-1 and TUNNEL-2, when a cause below prevents the
tunnel, then the client receives the status in the table, in a response that carries
`Proxy-Status`.

| Cause | Status | Error type |
| --- | --- | --- |
| The name of the far side does not resolve | 502 | `dns_error` |
| Name resolution times out | 504 | `dns_timeout` |
| The far side refuses the TCP connection | 502 | `connection_refused` |
| There is no route to the far side | 502 | `destination_ip_unroutable` |
| The TCP connection is not established in time | 504 | `connection_timeout` |
| TLS to the upstream proxy fails | 502 | a `tls_` type |
| The upstream closes before a complete final header section | 502 | `connection_terminated` |
| The upstream sends something that is not a valid HTTP response, or 101 | 502 | `http_protocol_error` |
| The upstream sends no byte for R while a final header section is awaited | 504 | `connection_read_timeout` |

In the last row the 504 comes at least R and at most R + G after the last byte from the
upstream, or after the CONNECT was sent if there was none. With R = 0 it does not come. In
the other rows, except the two that time out, it comes at most G after the cause.
**Freedom:** Parameters of `Proxy-Status`, a more general true error type, and the body. The
limits for name resolution and connection attempts are the implementation's own, but they are
finite (Open question 2). A name that does not resolve may be reported as either `dns_` type
with its status if the resolver does not tell them apart. If no token can be obtained, the
answer is a 5xx that the rules for authentication decide.
**Broken by:** The upstream accepts the CONNECT and stays silent. The proxy closes the client
connection after R without a response, and the client cannot tell a timeout from a crash.

### TUNNEL-9 After a refusal the client connection is closed and nothing more on it is processed

> [RFC 9931 §8] As a mitigation, proxy servers MUST close the underlying connection when rejecting a CONNECT request without processing any further requests on that connection. This requirement applies whether or not the request includes a "close" connection option.

> [RFC 9931 §8] As a performance optimization, proxy servers MAY disable this mitigation if the client is known to wait for a 2xx (Successful) response before forwarding untrusted TCP payload data (i.e., complying with item 1 above).

> [RFC 9112 §9.6] A sender SHOULD send a Connection header field (Section 7.6.1 of [HTTP]) containing the "close" connection option when it intends to close a connection.

**Source:** RFC
**Level:** MUST
**Reading:** RFC 9931 updates RFC 9112. Before it, bytes after a refused CONNECT were the next
request. A client may send tunnel data early on behalf of an untrusted program, and that data
can look like a request. This proxy makes it worse: it would add the user's Kerberos identity to
the forged request. "Rejecting" covers every refusal the client sees, made by this proxy or
passed on. The exception needs a list of known clients. No such list is promised, so the rule
ignores the exception. The MUST outranks the product's promise that HTTP/1.1 client connections
carry successive requests.
**Rule:** Given a CONNECT, when the client has been sent a refusal, then the proxy closes the
client connection at most G after the end of the response has been taken by the client. No byte
received after the CONNECT header section causes a response, a connection or a request to
anyone. The refusal carries `Connection: close` (SHOULD).
**Freedom:** A test must not demand that the connection stays open. A port that uses the
exception must document its list of clients; the tests use a client that is not on it.
**Broken by:** The client sends `CONNECT nohost.example:443` and at once `GET
http://intranet.example/delete`. The CONNECT fails with 502. The proxy then forwards the GET
with the user's token.

### TUNNEL-10 A CONNECT with declared content is refused or the declaration has no effect

> [RFC 9110 §9.3.6] A CONNECT request message does not have content. The interpretation of data sent after the header section of the CONNECT request message is specific to the version of HTTP in use.

> [RFC 9112 §11.2] Request smuggling ([Linhart]) is a technique that exploits differences in protocol parsing among various recipients to hide additional requests (which might otherwise be blocked or disabled by policy) within an apparently harmless request.

> [RFC 9112 §6.3] If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection. [...] If the unrecoverable error is in a request message, the server MUST respond with a 400 (Bad Request) status code and then close the connection.

**Source:** RFC for the absence of content and for invalid framing, hazard for the rest
**Level:** MUST
**Reading:** `Content-Length: 5` or `Transfer-Encoding: chunked` on a CONNECT contradicts the
method. One reading takes the declared bytes as content and drops them. Another takes them as
tunnel data. If this proxy and the upstream proxy choose differently, bytes vanish or change
place. The least rule is that the next hop never sees the declaration and no byte vanishes from
an open tunnel. For framing that is itself invalid, RFC 9112 leaves no choice. Whether to refuse
valid framing is Open question 3.
**Rule:** Given a CONNECT with an invalid `Content-Length`, or with a `Transfer-Encoding` that does
not end in `chunked`, then the client receives 400. Given a CONNECT with another
`Transfer-Encoding`, or with a valid `Content-Length` other than `0`, then either the client receives a 4xx or 5xx refusal, or the tunnel opens and every byte after
the empty line of the CONNECT is delivered to the far side as tunnel data. In no case does the
upstream proxy receive a CONNECT with `Transfer-Encoding` or a `Content-Length` other than `0`.
**Freedom:** For valid framing: refusal or tunnel, as long as one of the two holds in full. 400 is
the natural code. `Content-Length: 0` may be refused or accepted.
**Broken by:** The client sends `Content-Length: 5` and then a TLS ClientHello. The proxy
discards five bytes as content, and the target sees a corrupt handshake.

## Early bytes

### TUNNEL-11 Early client bytes wait for the 2xx and are then the first bytes of the tunnel

> [RFC 9931 §8] Proxy clients that send CONNECT requests on behalf of untrusted TCP clients MUST do one or both of the following: 1. Wait for a 2xx (Successful) response before forwarding any TCP payload data. 2. Send a "Connection: close" request header.

> [RFC 9110 §9.3.6] thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed.

**Source:** RFC, with a hazard that removes the second choice
**Level:** MUST
**Reading:** The proxy is the "proxy client" towards the upstream. Any local program can use it,
so its clients are untrusted in this sense. RFC 9931 offers two ways. The second relies on the
upstream to honour `close`. If it does not, client bytes are parsed as a request on a connection
that carries the user's authentication. So the proxy waits. The bytes are not lost: they are
data that the client sent into the tunnel, only soon. Where the header section ends has nothing
to do with segments.
**Rule:** Given a client that sends bytes after the empty line of its CONNECT, in the same
segment or later, before it receives an answer, then the far side receives none of them before
the upstream has sent its 2xx header section. When the tunnel opens, the far side receives them
first, complete and in order, before any later client byte. If the CONNECT is refused, nobody
receives them.
**Freedom:** How many early bytes the proxy reads before the 2xx. It may read none beyond those
that came with the header section and leave the rest to TCP flow control. In direct mode the
far side may receive the early bytes before the client receives the 2xx.
**Broken by:** `CONNECT`, the empty line and a ClientHello arrive in one segment. The proxy's
HTTP parser keeps the ClientHello in its buffer. The relay reads from the socket and never
sends it.

### TUNNEL-12 Early bytes from the far side follow the 2xx header section to the client

> [RFC 9110 §9.3.6] data received after that header section is from the server identified by the request target.

> [RFC 9110 §15.3.1] For CONNECT, there is no content because the successful result is a tunnel, which begins immediately after the 200 response header section.

**Source:** RFC
**Level:** MUST
**Reading:** Some servers speak first, for example with a banner. In upstream mode the banner can
share a segment with the 2xx. In direct mode it can arrive before the proxy has written its 2xx.
The client must be able to parse the response, so the header section comes first and is whole.
**Rule:** Given a far side that sends bytes as early as it can, when the tunnel opens, then the
client receives the complete 2xx header section, then exactly those bytes from the first one,
then the later ones. The client need not send anything first.
**Freedom:** Whether the header section and the first bytes share a segment.
**Broken by:** The upstream sends its 200 and an SSH banner in one segment. The proxy drops the
rest of its read buffer when it switches to relaying. Both ends wait for ever.

## Relay

### TUNNEL-13 Each side receives exactly the bytes the other side sent, in order, and nothing else

> [RFC 9110 §3.7] A "tunnel" acts as a blind relay between two connections without changing the messages. Once active, a tunnel is not considered a party to the HTTP communication, though the tunnel might have been initiated by an HTTP request.

> [RFC 9293 §2.2] TCP provides a reliable, in-order, byte-stream service to applications.

**Source:** RFC
**Level:** MUST
**Reading:** "Blind" means that no value of a byte matters, including bytes that look like HTTP.
Once active, the proxy is not a party, so it has no voice in the stream. An error, a timeout or
a shutdown after the 2xx cannot be told in HTTP, because the client would take the text as data
from the target.
**Rule:** Given an open tunnel, then at every moment the bytes a side has received through the
tunnel are a prefix of the bytes the other side has sent into it. While both sides are connected
and the tunnel is not ended by another rule, the prefix grows to the whole.
**Freedom:** Segment sizes, merging and splitting of writes, the PSH flag. TCP urgent data needs
no special treatment.
**Broken by:** The target resets during a download. The proxy writes
`HTTP/1.1 502 Bad Gateway` into the stream that the client is reading.

### TUNNEL-14 A byte is passed on without waiting for more bytes

> [RFC 9293 §3.9.1.2] An application program is logically required to set the PUSH flag in a SEND call whenever it needs to force delivery of the data to avoid a communication deadlock.

**Source:** hazard
**Level:** MUST
**Reading:** The RFC shows the danger at the level of TCP. The harm at this level is the same.
Most protocols wait for an answer to a short message. If the proxy holds a short message until
its buffer is full, the answer never comes, and both ends wait until the tunnel is closed as
idle.
**Rule:** Given an open tunnel in which one side sends one or more bytes and then nothing, when
the receiver is reading, then the receiver has all of them at most G after they were sent.
**Freedom:** Short delays to merge writes.
**Broken by:** The client sends a 20-byte request. The proxy waits to fill 4096 bytes.

### TUNNEL-15 A receiver that does not read stops only its own direction

> [RFC 9110 §9.3.6] blind forwarding of data, in both directions, until the tunnel is closed.

> [RFC 9293 §3.9.1.2] However, this simple method is both subject to deadlocks (for example, both sides of the connection might try to do SENDs before doing any RECEIVEs) and offers poor performance, so it is not recommended.

**Source:** RFC for both directions, hazard for independence
**Level:** MUST
**Reading:** The two ends of the tunnel can be programs that send before they read. On a direct
connection each direction has its own flow control. If the proxy waits for one write before it
serves the other direction, it creates a deadlock that would not exist without it. One stuck
tunnel must also not hold up the others, because one client could then stop the proxy for all.
**Rule:** Given an open tunnel where side X does not read, when X itself sends and the other side
reads, then the other side receives X's bytes under TUNNEL-14. Given that neither side reads,
when one of them starts to read again before the idle rules end the tunnel, then it receives all
bytes the other sent, in order. In both cases other tunnels work, and new CONNECT requests are
answered as if the stalled tunnel did not exist.
**Freedom:** Throughput, fairness and the size of buffers. A limit on the number of connections
is allowed if it is documented.
**Broken by:** The client uploads without reading, and the target echoes. The proxy has one loop
for both directions and blocks in its write to the client. The upload stops as well.

### TUNNEL-16 Data for a slow receiver is held back at the sender, not stored without limit

> [RFC 9293 §3.8.6.1] A TCP implementation MAY keep its offered receive window closed indefinitely (MAY-8).

> [RFC 9112 §9.5] A server SHOULD sustain persistent connections, when possible, and allow the underlying transport's flow-control mechanisms to resolve temporary overloads rather than terminate connections with the expectation that clients will retry.

**Source:** hazard
**Level:** MUST
**Reading:** The harm: a fast sender and a stopped receiver make the proxy store everything. One
download can use up the memory of the user's machine. TCP has the remedy. If the proxy stops
reading, the sender's window closes. An observer cannot see the proxy's memory, but can see how
many bytes the sender got rid of. This number includes four kernel buffers, and systems can grow
each to several MiB. So the bound for a test must be generous.
**Rule:** Given an open tunnel whose receiver has stopped reading, when the sender keeps sending,
then the sender's TCP stops accepting data after a finite amount that does not depend on how
much there is to send. The sum of bytes accepted from the sender and not read by the receiver
stays below 64 MiB with default kernel settings on the test machine.
**Freedom:** Any buffer size and strategy below that bound. A test must first find the kernel's
buffer limits, and must raise the bound if they alone exceed it.
**Broken by:** A target sends 10 GiB to a client that sleeps. The proxy puts it in a queue that
grows until the process is killed.

## End of a tunnel

### TUNNEL-17 End of sending is passed on, and the other direction keeps working

> [RFC 9110 §9.3.6] A tunnel is closed when a tunnel intermediary detects that either side has closed its connection: the intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections, and then discard any remaining data left undelivered.

> [RFC 9110 §3.7] A tunnel ceases to exist when both ends of the relayed connection are closed.

> [RFC 9293 §3.6] CLOSE is an operation meaning "I have no more data to send." [...] The user who CLOSEs may continue to RECEIVE until the TCP receiver is told that the remote peer has CLOSED also.

> [RFC 9293 §3.6.1] Since the two directions of a TCP connection are closed independently, it is possible for a connection to be "half closed", i.e., closed in only one direction, and a host is permitted to continue sending data in the open direction on a half-closed connection.

> [RFC 9112 §9.6] Note that a TCP connection that is half-closed by the client does not delimit a request message, nor does it imply that the client is no longer interested in a response.

**Source:** RFC for the reading, hazard for the choice
**Level:** MUST
**Reading:** The words "has closed its connection" allow two readings.
Reading A: a FIN closes the side. The proxy delivers that side's data, closes both connections
and discards what still flows the other way.
Reading B: a FIN ends one direction. The side has closed its *connection* only when both
directions have ended or the connection was aborted.
For A: a program that calls a full close also sends only a FIN, and RFC 9110 expects data left
undelivered. For B: TCP itself separates the two. RFC 9293 calls a connection after one FIN
"half closed", which is not closed, and lets the other direction go on. RFC 9112 says of the
same event that the client may still want the answer. RFC 9110 §3.7 ends a tunnel when *both*
ends are closed.
The FIN does not tell the proxy which case it sees. So compare the errors. If A is wrong, the
receiver loses the rest of an answer, and it cannot notice, because the stream ends with an
ordinary FIN. If B is wrong, the proxy holds a dead connection until its first write brings a
RST, or until the idle limit. The first error destroys user data. The second costs a socket for
a limited time. B is chosen. It also obeys the MUST in the first quotation: when the side turns
out to be fully closed, TUNNEL-18 applies.
**Rule:** Given an open tunnel, when side X ends its sending while the connection is otherwise
intact, then the other side Y receives all bytes that X sent, and then the end of sending, at
most G after Y has read the last byte. Y never receives an end of sending before the last byte
of X. While Y keeps sending and X keeps reading, X receives all of Y's bytes under TUNNEL-13,
until Y ends its sending or another rule ends the tunnel. This holds for either side as X, and
also when the client's FIN arrives before the 2xx: the CONNECT is still answered, and the FIN is
passed on after the early bytes.
**Freedom:** Whether Y's FIN shares a segment with the last bytes. A TLS upstream that sends FIN
without `close_notify` may be treated as an end of sending or as an abort. The TLS link to an upstream
that cannot take a half-close is Open question 4.
**Broken by:** The client sends a request through the tunnel and ends its sending. The target
needs 10 seconds and then sends the answer. The proxy has closed both connections on the FIN,
and the client reads an empty answer.

### TUNNEL-18 When one side is gone, its last data is delivered and both connections are closed

> [RFC 9110 §9.3.6] the intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections, and then discard any remaining data left undelivered.

> [RFC 9293 §3.5.3] If the receiver was in any other state, it aborts the connection and advises the user and goes to the CLOSED state.

> [RFC 9112 §9.5] Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate, since prompt closure of both sides of a connection enables allocated system resources to be reclaimed.

**Source:** RFC
**Level:** MUST
**Reading:** Under both readings of TUNNEL-17 a side is closed after an abort, and after both
directions have ended. A write that fails says the same as an abort. The order in the RFC
matters: first deliver, then close, then discard. "Outstanding data that came from the closed
side" goes to the living side. Data for the dead side has no receiver and is dropped. "Attempt"
has no time limit in the RFC. A living side that does not read could hold the tunnel for ever,
so the idle limit applies to this last delivery too.
**Rule:** Given an open tunnel, when side X aborts, or a write to X fails, then the living side Y
receives every byte that X sent at least G before the abort, provided that Y is reading. The
proxy closes Y's connection at most G after Y has taken that data, even if Y is still sending
and never reads or ends. When both sides have ended their sending and all data is delivered,
then both connections are closed at most G later.
**Freedom:** Bytes that X sent less than G before its abort may be lost, because TCP may drop
them. Y's connection may end with FIN or with RST (Open question 5). If Y is not reading at the
abort, the proxy may give up at once or keep trying, for T > 0 at most T + G.
**Broken by:** The target is killed while the client only reads and sends nothing. The proxy
closes its side to the target and leaves the client connection open for ever.

### TUNNEL-19 A close by the proxy does not destroy bytes already on their way

> [RFC 9112 §9.6] If the server receives additional data from the client on a fully closed connection, such as another request sent by the client before receiving the server's response, the server's TCP stack will send a reset packet to the client; unfortunately, the reset packet might erase the client's unacknowledged input buffers before they can be read and interpreted by the client's HTTP parser. To avoid the TCP reset problem, servers typically close a connection in stages.

> [RFC 9293 §3.6.1] If such a host issues a CLOSE call while received data is still pending in the TCP connection, or if new data is received after CLOSE is called, its TCP implementation SHOULD send a RST to show that data was lost (SHLD-3).

**Source:** hazard, with the mechanism from two RFCs
**Level:** SHOULD
**Reading:** The proxy closes connections on which the peer may still be sending in two places.
One is a refusal while the client has already sent its ClientHello (TUNNEL-9). The other is the
living side after an abort (TUNNEL-18). An immediate full close makes the kernel send RST, and
the peer can lose the refusal or the last data. The RFC says what servers "typically" do and
gives no keyword, so this is a SHOULD. The stages are: end sending, read and discard, then
close.
**Rule:** Given a peer that has sent bytes the proxy will not use, and keeps sending for less
than 1 second after the proxy's last byte, when the proxy closes that connection, then a peer
that reads continuously receives the proxy's last bytes in full, followed by FIN, before any RST.
**Freedom:** How long the proxy reads and discards, from 1 second up to G after its last byte. A peer that keeps
sending longer may get a RST. The proxy may skip this for a connection it closes because of an
idle limit or the end of D.
**Broken by:** The client sends CONNECT to a forbidden port and a ClientHello in one segment. The
proxy writes 403 and closes with the ClientHello unread. The client sees "connection reset"
and never the 403.

### TUNNEL-20 A client that aborts before the answer leaves nothing behind

> [RFC 9112 §9.5] Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate, since prompt closure of both sides of a connection enables allocated system resources to be reclaimed.

**Source:** RFC for the monitoring, hazard for the outcome
**Level:** SHOULD
**Reading:** The harm: clients give up on slow destinations and try again. If each lost attempt
leaves a connection to the far side, they pile up at the user's upstream proxy, under the user's
name. Only an abort counts. A FIN before the answer is an end of sending, and TUNNEL-17 covers
it.
**Rule:** Given a CONNECT without an answer, when the client aborts, then every connection to the
far side that this CONNECT caused is closed, at most G after the later of two moments: the
abort, and the moment the far side accepts the connection or answers.
**Freedom:** The proxy may stop the attempt at once or let it finish and then close. An upstream
connection that got a complete refusal may be kept for later requests.
**Broken by:** The client resets while the upstream is still dialling. The upstream's 200 arrives
later, and the proxy keeps that tunnel open until the idle limit.

## Limits

### TUNNEL-21 A tunnel ends when no byte moved in either direction for T

> [RFC 9112 §9.5] A client, server, or proxy MAY close the transport connection at any time.

> [RFC 9293 §2.2] TCP is connection oriented, though it does not inherently include a liveness detection capability.

**Source:** product promise, permitted by the RFC
**Level:** MUST
**Reading:** TCP does not notice a peer that vanished without a word. Without a limit such
tunnels collect for ever. The product promises 5 minutes by default, one budget for both
directions, and that bytes received and bytes accepted by the kernel for writing both count. One
clock is also what blind forwarding needs. With a clock for each direction, a long download
would end because the client has nothing to say. Bytes count. TCP signals without data, such as
keep-alive probes, window probes and empty acknowledgements, do not count. The client cannot
rely on them, and the proxy cannot see them.
**Rule:** Given an open tunnel and T > 0, when neither side sends or can be sent a byte any more,
then the proxy closes both connections, not earlier than T after the last byte moved in either
direction, and at most T + G after it. If no byte ever moved, the time counts from the 2xx. While at least one byte moves in either direction in
every period shorter than T, this rule does not close the tunnel. The same clock runs after one
side has ended its sending. The default of T is 5 minutes.
**Freedom:** Whether an end of sending restarts the clock. FIN or RST at the close. For a test,
"last byte moved" lies between the last send by a side and the last read by a side.
**Broken by:** A 20-minute download with a silent client and T = 5 minutes. The proxy has a read
limit on the client connection and closes the tunnel after 5 minutes.

### TUNNEL-22 A write that makes no progress for T ends the tunnel, even with reverse traffic

> [RFC 9293 §3.8.6.1] As long as the receiving TCP peer continues to send acknowledgments in response to the probe segments, the sending TCP peer MUST allow the connection to stay open (MUST-37). [...] The behavior is subject to the implementation's resource management concerns, as noted in [41].

> [RFC 9112 §9.5] A client, server, or proxy MAY close the transport connection at any time.

**Source:** product promise
**Level:** MUST
**Reading:** MUST-37 binds the TCP implementation, not the program that uses it. So TCP will
never end a stalled direction by itself, and the program may. No RFC and no hazard demands this
rule, because TUNNEL-16 already bounds the memory. It stands only on the promise in the product
README. The promise there says "each destination write also has a deadline". A stall is visible to
the proxy only when the kernel accepts no more bytes. Data that fits into kernel buffers is not
a stalled write. The README names a limit: a receiver that reads very little may not reopen its
window within T, because RFC 9293 §3.8.6.2.2 lets it wait for up to half its buffer.
**Rule:** Given an open tunnel and T > 0, when side X reads nothing and the other side Y has sent
so much that its own TCP accepts no more, then the proxy closes both connections, not earlier
than T after X's last read, and at most T + G after the moment Y's TCP stopped accepting. This
holds even if bytes flow from X to Y all the time. While X reads at least its whole receive
buffer in every period of T/2, this rule does not close the tunnel.
**Freedom:** Everything between these two cases. Undelivered data may be dropped. FIN or RST at
the close.
**Broken by:** The client uploads without pause and never reads. The upload restarts the shared
clock each time, and the stalled download is never noticed.

### TUNNEL-23 T = 0 switches both idle limits off, and no other clock ends an open tunnel

> [RFC 9110 §9.3.6] blind forwarding of data, in both directions, until the tunnel is closed.

**Source:** product promise
**Level:** MUST
**Reading:** The product promises that `-idle-timeout 0` disables the limit, and that an
established tunnel is governed by `-idle-timeout` alone. So 0 does not mean "at once". R stops
to matter when the final header section has arrived. There is no maximum age. A user who sets 0
accepts that a vanished peer is noticed late or never.
**Rule:** Given an open tunnel, when T = 0, then no period of silence and no stalled write makes
the proxy close it. Given any T, then neither R nor the age of the tunnel makes the proxy close
it. Shutdown is the only exception (TUNNEL-24).
**Freedom:** The proxy may use TCP keep-alive. If the kernel then reports the peer as dead, that
is an abort under TUNNEL-18.
**Broken by:** R is 10 seconds and T is 5 minutes. The proxy sets R as a read limit on the
upstream connection and forgets to remove it. The tunnel ends after 10 silent seconds.

### TUNNEL-24 Shutdown admits no new tunnel and ends every open one within D

> [RFC 9112 §9.5] A client, server, or proxy MAY close the transport connection at any time.

**Source:** hazard, with D from a product promise
**Level:** MUST
**Reading:** A tunnel has no natural end, so a proxy that waits for its tunnels never stops. The
harm: the service manager kills it later, with the data of all other exchanges. The product
promises that shutdown starts on SIGINT or SIGTERM, that the proxy then stops accepting, that
exchanges in progress may finish within D, and that later requests are not routed. The README
does not say that a tunnel counts as such an exchange, nor what the default of D is. What a
tunnel may do during D is Open question 6.
**Rule:** Given open tunnels, when the proxy receives SIGINT or SIGTERM, then a CONNECT that
arrives after that opens no tunnel and causes no contact with the far side. At most D + G after
the signal, both connections of every tunnel are closed and the process has ended. Until its
end, each tunnel obeys TUNNEL-13.
**Freedom:** A CONNECT in progress at the signal may be finished or refused. The status of such a
refusal. A late CONNECT may be refused with a response or by closing the connection. FIN or RST
at the end of D. The effect of a second signal.
**Broken by:** An SSH session through the tunnel never ends. The proxy waits for it after
SIGTERM, long after D.

## Release

### TUNNEL-25 After a tunnel neither connection carries HTTP again, and nothing of it remains

> [RFC 9110 §9.3.6] the intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections, and then discard any remaining data left undelivered.

> [RFC 9112 §9.2] If a client receives data on a connection that doesn't have outstanding requests, the client MUST NOT consider that data to be a valid response;

**Source:** RFC
**Level:** MUST
**Reading:** "Close both connections" leaves nothing to reuse. After the 2xx every byte on either
connection is tunnel data. If the proxy went back to HTTP, tunnel data could become a request
with the user's credentials, or an answer to another client. "Nothing remains" is visible as
capacity: a leak shows when tunnels follow each other in large numbers.
**Rule:** Given a tunnel that opened, when it has ended for any reason, then both connections are
closed, and no byte received on either is ever treated as an HTTP message. No later request is
sent on that upstream connection. Given a limit of N open files for the process, when many more
than N tunnels are opened and ended one after another, by FIN, by abort and by idle limit, then
the last one works like the first.
**Freedom:** TIME-WAIT and orphaned connections in the kernel. Memory kept for reuse, if it does
not grow with the number of past tunnels.
**Broken by:** The upstream's 200 had `Content-Length: 0`. The proxy sees a complete response,
puts the upstream connection back into its pool, and sends another client's request into the
tunnel.

## Open questions

**1. What does the client see when the upstream proxy still answers 407 (TUNNEL-6)?**
Reading A: pass the 407 on with the upstream's `Proxy-Authenticate`. RFC 9110 §7.6 expects
messages to be forwarded, and the client sees the true cause.
Reading B: answer 502. RFC 9110 §11.7.1 says that the challenge applies "only to the next
outbound client", which is this proxy, and only this proxy has credentials.
*Recommendation: B, with a `Proxy-Status` that names the upstream's 407 (`received-status`).* A
passed-on 407 makes a browser ask the user for a password that this proxy will not use, and the
password crosses the local link. Until this is decided a test accepts 407 and 502.

**2. How long may a connection attempt take (TUNNEL-8)?**
RFC 9293 §3.8.3 makes TCP try for at least 3 minutes and lets the application give up sooner.
The product README gives no limit and no flag. *Recommendation: promise a fixed 30 seconds for
the whole attempt, name resolution and TLS included, and write it in the README.* Until then a
test can check only that the 504 comes at last, and may wait 5 minutes.

**3. Is a CONNECT with declared content refused (TUNNEL-10)?**
For valid framing both answers conform. *Recommendation: refuse with 400 when `Transfer-Encoding` is present or
`Content-Length` is not `0`. Accept `Content-Length: 0`, which says the truth.* A refusal is the
only answer that cannot differ from the upstream's view.

**4. How is an end of sending passed on over TLS to the upstream proxy (TUNNEL-17)?**
In TLS 1.3 a `close_notify` closes one direction. RFC 8446 §6.1 says that older versions required
the peer to answer by "discarding pending writes". With TLS 1.2 the passed-on end can thus
destroy the answer that TUNNEL-17 protects. *Recommendation: send `close_notify` at once with
TLS 1.3. With TLS 1.2, hold it back until the upstream has ended its sending or the tunnel ends.*
The cost is that a target behind TLS 1.2 does not see the end of sending. Until this is decided,
tests of TUNNEL-17 with TLS use version 1.3 only.

**5. Does the living side get RST when the other side aborted (TUNNEL-18)?**
With FIN, a receiver of unencrypted data without a length takes a broken transfer as complete.
With RST, the receiver can lose the data that RFC 9110 §9.3.6 wants delivered (RFC 9112 §9.6).
*Recommendation: allow both. Prefer to deliver the data and then to send FIN, because delivery has
a MUST and the signal has no keyword.* Protocols that need to know carry their own end mark, as
TLS does.

**6. Do open tunnels keep relaying during D (TUNNEL-24)?**
Reading A: a tunnel is a "request in flight" and relays until it ends or D is over.
Reading B: the exchange was over with the 2xx, so tunnels are closed at the signal.
*Recommendation: A.* It loses no data that B would save, and it costs at most D. The README must
then say so, and must state the default of `-drain-timeout`, which it does not mention. Until
this is decided a test accepts an end at any time from the signal to D + G.

**7. Does a slow trickle of header bytes hold a CONNECT open for ever (TUNNEL-8)?**
The product promises that every byte restarts R. An upstream that sends one byte before each end
of R can hold the client for as long as the limit on the header size allows.
*Recommendation: keep the promise, and add a separate limit on the whole wait for a final header
section only with a flag of its own.* The upstream is chosen by the user, so the harm is small.

## State and events

A model needs one record for each tunnel. Time appears only as the expiry of a named clock. Bytes
need no values, only positions in a stream.

**Phase of the tunnel**

| Phase | Meaning |
| --- | --- |
| `Checking` | The CONNECT header section is complete. Nobody has been contacted. |
| `Reaching` | A connection attempt, a CONNECT to the upstream, or its answer is pending. |
| `Open` | A 2xx is decided. Its header section is the first item for the client. |
| `Ending` | One side is gone, or a limit or D has expired. Last data is being delivered. |
| `Refused` | A refusal is decided. It is being sent, then the client connection closes. |
| `Done` | Both connections are closed. This is the only final phase. |

There is no way from `Refused` to `Open`, and none from `Open` or `Ending` to `Refused`.

**Variables for each direction** (client to far side, and back)

| Variable | Values |
| --- | --- |
| `sent`, `held`, `delivered` | Sequences or counters. `delivered` followed by `held` is a prefix of `sent`. `held` is bounded. |
| `sending` | `open`, `ended` (FIN seen), `gone` (abort seen) |
| `endPassed` | Whether the end of sending was passed on. True only if `sending` is `ended` and `held` is empty. |
| `reading` | Whether the receiver reads now |
| `stall` | Clock for a write without progress. It runs only while `held` is not empty and `reading` is false. |

**Variables for the tunnel**: the phase, the number of CONNECTs sent upstream (0 to 3), the reply
to the client (none, 2xx, or a refusal with its status), one idle clock for both directions, and a
flag for shutdown.

**Events that the environment controls**

- Client: sends CONNECT (valid, invalid target, forbidden port, declared content), sends bytes at
  any time after it, ends sending, aborts, stops reading, reads again.
- Far side: accepts, refuses or ignores the connection attempt. Sends a 2xx, 407, another
  refusal, a malformed answer, or part of an answer. Then the same five actions as the client.
- Clocks: R, T for idle, T for a stalled write, D, and the limit of a connection attempt expire.
- Operator: sends SIGINT or SIGTERM.

**Events that the implementation chooses** (each may happen at any moment when it is enabled, but
if it stays enabled it must happen within G)

- Contact the far side. Send the CONNECT. Repeat it after a 407 while the count is below 3.
- Send the 2xx header section. Send a refusal.
- Move bytes from `sent` to `held`, in any amount that the bound allows. Move bytes from `held`
  to `delivered`, in any amount.
- Pass on an end of sending.
- Enter `Ending`, discard data that can no longer be delivered, close either connection.
- Close with FIN or with RST where the Freedom of a rule permits both.

**Properties to check**

- Safety: the prefix relation of TUNNEL-13; no 2xx before the far side agreed (3); no early byte
  at the far side before its 2xx (11); no processing after a refusal (9); no `endPassed` with data
  in `held` (17); at most 3 CONNECTs (6); bounded `held` (16); no HTTP after `Open` (25).
- Liveness, if the implementation's enabled events happen: `held` drains while the receiver reads,
  whatever the other direction does (14, 15); a FIN arrives (17); `Done` is reached after an
  abort, after two ends of sending, after T, and after D (18, 21, 22, 24).
- Absence of a false end: with T = 0, no shutdown, no abort, and `sending` still `open` in at least
  one direction, the phase stays `Open` (17, 23).
