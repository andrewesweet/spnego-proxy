# Requests and startup

These rules apply to the product. The proxy first checks
the client address and grants a place under TUNNEL-19. Only a served
connection reaches the request rules. They apply afresh on each exchange.
A request head includes the request line, the field lines and the empty
line that ends them. The answers below are due while the client is still
there and the proxy is serving. The shutdown rules still apply.

### HTTP-1 Bound the request head

> [RFC 9110 §5.4] A server that receives a request header field line, field value, or set of fields larger than it wishes to process MUST respond with an appropriate 4xx (Client Error) status code.

> [RFC 9112 §3] A server that receives a request-target longer than any URI it wishes to parse MUST respond with a 414 (URI Too Long) status code (see Section 15.5.15 of [HTTP]).

> [RFC 6585 §5] The 431 status code indicates that the server is unwilling to process the request because its header fields are too large.

**Source:** RFC, hazard and product decision 1.
**Level:** MUST for the product.
**Reading:** A client can keep a line open forever. Bound storage before
looking for the next line end. Leave room for large Kerberos tokens.
**Rule:** Count raw octets from the first octet of the request line through
the final CRLF inclusive. Count each line end. Exclude a preceding empty
line, the body and any bytes of the next exchange. Serve an otherwise valid
head up to and including 1 MiB (1,048,576 octets). Reject above 1 MiB plus
8 KiB, even without a line end. If the budget runs out before the request
line ends, send 414. Otherwise send 431. Use `http_request_error`, forward
nothing and close. There is one budget. No separate target limit applies.

Storage for an unfinished head must stay bounded. On Linux, eight live
clients each four octets short of 1 MiB may add at most 40 MiB of
anonymous resident memory to the proxy process. Sample the idle proxy before
the clients connect and again once all eight prefixes have left the TCP
queues. This allows 4 MiB per reader for the input, work space and allocation
overhead, plus 8 MiB shared.
**Freedom:** Reject or serve in the tolerance band. With a malformed prefix
and an excessive head, either 400 or the size refusal is right. Within the
limit a syntax error still gets 400.
**Broken by:** Reading an entire line into memory before checking its length.
**Undecided:** Nothing.

### HTTP-2 An empty port list is a startup error

> [RFC 9110 §9.3.6] Proxies that support CONNECT SHOULD restrict its use to a limited set of known ports or a configurable list of safe request targets.

**Source:** RFC, hazard and product decision 2.
**Level:** SHOULD in the RFC, MUST for the product.
**Reading:** Omitting a configuration value must never open every port.
**Rule:** An omitted `-connect-ports` means 443. An explicitly empty value
or a list containing only separators and white space ends startup with exit
status 1. An explicit `*` allows every valid port under TUNNEL-3.
**Freedom:** Diagnostic text.
**Broken by:** An empty environment variable silently opens port 25.
**Undecided:** Nothing.

### HTTP-3 Reject conflicting request framing

> [RFC 9112 §6.1] A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone. Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks.

**Source:** RFC, hazard and product decision 3.
**Level:** MUST for the product.
**Reading:** Choosing rejection avoids two readers finding different message ends.
**Rule:** Both fields in a request mean 400 `http_request_error`, no
forwarding and a closed connection. Order, case, method and a length of zero
make no difference. For CONNECT apply TUNNEL-2 and TUNNEL-4 before making
contact with the far side or the KDC. Under RFC 9112 §6.1 an HTTP/1.0
request with Transfer-Encoding has faulty framing even without a length.
Give it the same local 400 and close.
**Freedom:** HTTP-1 for excessive heads. Responses keep their existing rules.
**Broken by:** Stripping Content-Length and forwarding a chunked POST.
**Undecided:** Nothing.

### HTTP-4 Require CRLF from clients and accept LF in response heads

> [RFC 9112 §2.2] Although the line terminator for the start-line and fields is the sequence CRLF, a recipient MAY recognize a single LF as a line terminator and ignore any preceding CR.

**Source:** RFC, hazard and product decision 4.
**Level:** MAY in the RFC. The two directions below are MUST for the product.
**Reading:** Different line boundaries can turn a field into a second request.
**Rule:** A bare LF ending the request line, a field line or the empty
line gets 400 `http_request_error` without forwarding. Close as for a
malformed request. A preceding empty CRLF remains allowed under STD-E10.

Accept CRLF and bare LF independently on the status line, each field
line and the empty line of every interim and final response from an
upstream proxy or a direct target. This includes the responses to
CONNECT. End every line sent to the client with CRLF. A bare CR remains
an error and requires a 502 before the final head goes out. Tunnel
bytes are data after the agreement.

RFC 9112 §7.1 requires CRLF on each chunk-size line, with or without
extensions, on the last chunk line and after each chunk's data. If one
of these boundaries is malformed, send a 502 if no final response byte
has gone out. A streaming proxy may already have started the response.
In that case end it visibly incomplete. Send no last chunk and close
or reset the chunked connection. Reset an HTTP/1.0 connection. Data
before the fault may arrive. Nothing after it may arrive as body or as
another response. Never reuse the server connection. After a complete
local 502 before any response bytes from the server, HTTP-14 decides
client reuse. A subsequent request must use a fresh server connection.
**Freedom:** HTTP-1 for excessive heads.
**Broken by:** Accepting LF after Host in a request, refusing an upstream
103 for its LF line ends or copying those line ends to the client.
**Undecided:** Bare LF on a trailer field line.

### HTTP-5 Only a partial request gets 408

> [RFC 9110 §15.5.9] The 408 (Request Timeout) status code indicates that the server did not receive a complete request message within the time that it was prepared to wait.

> [RFC 9209 §2.3.16] The intermediary is generating a client (4xx) response on the origin's behalf. Applicable status codes include (but are not limited to) 400, 403, 405, 406, 408, 411, 413, 414, 415, 416, 417, and 429.

**Source:** RFC and product decision 5.
**Level:** MUST for the product.
**Reading:** Silence has no request to answer. A timeout is distinct from malformed input.
**Rule:** With a positive `-read-timeout`, start one timer when ready for
each request. Zero disables this timer, even for the first request. At its
expiry close silently if no request octet has arrived, including on a new
connection. With a partial head send 408 `http_request_error` and close.
A byte does not restart the deadline. Clear it after the head. Bodies
still stream. A complete malformed head gets 400 even after a good request.
**Freedom:** The body of the 408. A client FIN is a separate event.
**Broken by:** Silently dropping a partial second request at the deadline.
**Undecided:** Nothing.

### HTTP-6 Name the failed step on every method

> [RFC 9209 §2.1.1] When sending the error parameter, the most specific proxy error type SHOULD be sent, provided that it accurately represents the error condition.

> [RFC 9209 §2.3.1] The intermediary encountered a timeout when trying to find an IP address for the next-hop hostname.

> [RFC 9209 §2.3.2] The intermediary encountered a DNS error when trying to find an IP address for the next-hop hostname.

> [RFC 9209 §2.3.6] The intermediary cannot find a route to the next-hop IP address.

**Source:** RFC, TUNNEL-6 including its TLS quotations and product decision 6.
**Level:** SHOULD in the RFC, MUST for the product.
**Reading:** Operators need the same diagnosis for the same failed connection.
**Rule:** Before a final answer, other methods use the same status and
`Proxy-Status` as CONNECT for name lookup, routing, connection and TLS
failures. On both routes apply [LIBRARY-8](library.md) to lookup and address
fallback within one C. Apply both TUNNEL-6 tables for those causes. DNS timeout gives
504 `dns_timeout`, failed lookup gives 502 `dns_error`, no route gives
502 `destination_ip_unroutable`. TLS alert, certificate and protocol errors
give 502 with their respective types. The CONNECT setup clock does not apply.
**Freedom:** The same ambiguous causes and further parameters as in TUNNEL-6.
**Broken by:** Calling a failed GET lookup a refused TCP connection.
**Undecided:** Nothing.

### HTTP-7 Direct errors identify the target

> [RFC 9209 §2.1.1] When sending the error parameter, the most specific proxy error type SHOULD be sent, provided that it accurately represents the error condition.

**Source:** Product decision 7. The RFC governs the type alone.
**Level:** MUST for the product.
**Reading:** Sending an operator to the wrong machine wastes recovery time.
**Rule:** For a direct connection timeout, refusal, loss or unparseable
response, the message and advice refer to the target. Use the corresponding
FEAT-ERRORS-2, 3, 9 or 14 text with each “upstream proxy” replaced by
“target”. Recompute Content-Length. Do not echo a client-supplied address.
**Freedom:** The upstream route keeps its existing messages. Other error
texts stay as they are on both routes. In particular, an invalid
Content-Length diagnosed under FEAT-ERRORS-11 keeps its own message.
**Broken by:** Blaming the upstream proxy for a refused direct connection.
**Undecided:** Nothing.

### HTTP-8 Choose a fresh route for CONNECT

> [RFC 9110 §3.3] HTTP is defined as a stateless protocol, meaning that each request message's semantics can be understood in isolation, and that the relationship between connections and messages on them has no impact on the interpretation of those messages.

> [RFC 9110 §9.3.6] The CONNECT method requests that the recipient establish a tunnel to the destination origin server identified by the request target and, if successful, thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed.

**Source:** RFC and product decision 8.
**Level:** MUST for the product.
**Reading:** Reusing the previous HTTP connection as a tunnel would bypass route selection.
**Rule:** On a persistent client connection after a direct exchange, process
CONNECT in order as on the upstream route, including when already buffered.
Apply TUNNEL-1 to 4 to its own authority. Check the address and port and
apply `-noproxy` afresh. Open a new connection for the tunnel even for
the same destination. Never tunnel on the previous plain HTTP connection.
**Freedom:** The usual route and admission rules.
**Broken by:** Answering 400 solely because the preceding GET went direct.
**Undecided:** Nothing.

### HTTP-9 Record the received HTTP version in Via

> [RFC 9110 §7.6.3] A proxy MUST send an appropriate Via header field, as described below, in each message that it forwards.

> [RFC 9110 §7.6.3] For brevity, the protocol-name is omitted when the received protocol is HTTP.

**Source:** RFC and product decision 9.
**Level:** MUST for the product.
**Reading:** Each hop records the version it received in that direction.
**Rule:** Append `1.1 <name>` for HTTP/1.1 and `1.0 <name>` for HTTP/1.0
to the existing Via entries in order. Use the proxy pseudonym. For a
response use the received response version even if the client used another.
**Freedom:** Existing field line combination rules. Loop comparison is unchanged.
**Broken by:** Writing `HTTP/1.1` or copying the request version into a response entry.
**Undecided:** Nothing.

### HTTP-10 Reject negative durations and honour zero

**Source:** Hazard and product decision 10.
**Level:** MUST for the product.
**Reading:** A sign error can silently disable a timeout.
**Rule:** A parsed duration below zero ends startup with exit status 1.
Invalid duration syntax still exits 2. Integer flags such as `-max-conns`
are unaffected. Zero has the following meaning for each duration.
Disabling one limit leaves the other limits in force.

| Flag | Meaning of zero |
| --- | --- |
| `-dial-timeout` | No limit C on one attempt including lookup, TCP and TLS together |
| `-read-timeout` | No deadline for the client request head on any request |
| `-response-timeout` | No limit R on waiting for the next response bytes on either route |
| `-tunnel-setup-timeout` | No limit S from CONNECT admission to its outcome |
| `-idle-timeout` | No silence or blocked write limit T in an open tunnel |
| `-keepalive` | Disable TCP keep-alive on both connections for HTTP and CONNECT |
| `-drain-timeout` | End the process at the stop signal |
| `-cb-timeout` | Reject at startup with exit status 1 |
| `-password-pause` | Reject at startup with exit status 1 |

The README promises a TCP keep-alive period on both connections, for
HTTP and CONNECT. For a positive period request a probe after that
much silence and the same interval between unanswered probes, wherever
the operating system supports those settings. The default is 30 s.

**Freedom:** Diagnostic text unless otherwise promised.
**Broken by:** Starting with a negative drain time as if it were zero.
**Undecided:** Nothing.

### HTTP-11 Warn once on an unrestricted listener

**Source:** Hazard and product decision 11.
**Level:** MUST for the product.
**Reading:** The operator may have exposed a credentialled proxy unintentionally.
**Rule:** At startup with a non-loopback listener and an empty
`-allowed-ips`, log one JSON WARN line about unrestricted access mentioning
`-allowed-ips` and continue serving. It must be present by the first
exchange. Wildcard binds count as non-loopback. Use the bound address for
a host name. Omit this warning on loopback or with an explicit allowlist.
**Freedom:** Wording. Other warnings are independent.
**Broken by:** Binding all interfaces silently or exiting after the warning.
**Undecided:** Nothing.

### HTTP-12 Replace the forwarded scheme and host

> [RFC 7239 §4] A proxy server that wants to add a new "Forwarded" header field value can either append it to the last existing "Forwarded" header field after a comma separator or add a new field at the end of the header block.

> [RFC 9110 §7.6.1] Intermediaries MUST parse a received Connection header field before a message is forwarded and, for each connection-option in this field, remove any header or trailer field(s) from the message with the same name as the connection-option, and then remove the Connection header field itself (or replace it with the intermediary's own control options for the forwarded message).

**Source:** Product decision 12 and hazard. RFC 7239 defines Forwarded.
The X-Forwarded fields are a product choice.
**Level:** MUST for the product.
**Reading:** A recipient relying on this proxy for the scheme or host
must get the answer this proxy saw. A client must not choose it by
sending an earlier field line.
**Rule:** On the upstream route, remove hop-by-hop fields first. With
`-x-forwarded-for` on, send exactly one X-Forwarded-Proto with value
`http` and one X-Forwarded-Host with the host of the request target,
including an explicit port. Replace every prior line regardless of case.
Still append the client address to X-Forwarded-For. With the flag off,
leave all three fields as they were after hop removal. Independently,
`-forwarded` appends a Forwarded entry and keeps earlier entries in order.
**Freedom:** No change to the bypass route or to field combination rules.
**Broken by:** Keeping the scheme supplied by an earlier proxy.
**Undecided:** Nothing.

### HTTP-13 Reflect a terminal TRACE without sensitive fields

> [RFC 9110 §9.3.8] The final recipient of the request SHOULD reflect the message received, excluding some fields described below, back to the client as the content of a 200 (OK) response.

> [RFC 9110 §9.3.8] The final recipient of the request SHOULD exclude any request fields that are likely to contain sensitive data when that recipient generates the response content.

> [RFC 9110 §9.3.8] A client MUST NOT send content in a TRACE request.

**Source:** RFC, hazard and product decision 13.
**Level:** SHOULD in the RFC, MUST for the product.
**Reading:** TRACE diagnoses what arrived. Rewriting fields before the
echo hides the changes made upstream. Omit fields likely to carry credentials.
Extending the RFC's guidance on fields to the request target is our own
reading, as HTTP-15 explains.
**Rule:** For a valid TRACE ending here with Max-Forwards zero, return
200 with Content-Type `message/http`. Do not forward it. Echo the received
request line, field lines and final empty line with their original octets,
order, spacing, case and CRLF, before local changes. Validate the target
first. For a valid target containing user information, HTTP-15 requires
removing the user information and its delimiter
from the echoed request line. This is the only change to that line.

Omit an entire field, including any continuation lines, when its name
contains any of `auth`, `cookie`, `token`, `secret`, `password`, `session`,
`key`, `jwt` or `signature`, ignoring ASCII case. Do not copy it to any
other part of the answer. Test names only. A value shared with a retained
field or the request line does not remove it. Set Content-Length to the
remaining octet count. Close with `Connection: close`. No Allow, Via or
Proxy-Status in the response head. A received Via stays in the echo.
**Freedom:** The existing choice to reject obsolete folding before
reflection. OPTIONS and non-terminal TRACE keep their previous rules.
**Broken by:** Returning an empty body or moving an excluded value to
a response header.
**Undecided:** Nothing.

### HTTP-14 Reuse the client connection after a local error

> [RFC 9112 §9.3] A server MUST read the entire request message body or close the connection after sending its response; otherwise, the remaining data on a persistent connection would be misinterpreted as the next request.

> [RFC 9112 §9.3] A proxy server MUST NOT maintain a persistent connection with an HTTP/1.0 client (see Appendix C.2.2 for information and discussion of the problems with the Keep-Alive header field implemented by many HTTP/1.0 clients).

> [RFC 9112 §9.6] A server that sends a "close" connection option MUST initiate closure of the connection (see below) after it sends the response containing the "close" connection option. The server MUST NOT process any further requests received on that connection.

**Source:** RFC, TUNNEL-8, hazard and product decision 14.
**Level:** MUST for the product.
**Reading:** A failed dial does not spoil the client stream. An unread
body does. Mistaking its bytes for another request would cross a message
boundary. After CONNECT the next bytes could belong to a tunnel.
**Rule:** Decide at the start of the final error response made by this
proxy. Keep the client connection open **if and only if** all these hold.

1. This is a valid non-CONNECT request from an admitted client. Its
   transfer coding is supported under STD-E4.
2. The proxy has consumed the entire request. With no declared content
   or a single zero length, the end of a valid head suffices. Otherwise
   consume the declared octets or validate the complete chunked coding
   through the last chunk, trailers and final empty line. Bytes waiting
   in a socket or an input buffer do not by themselves count.
3. No response byte for this request has gone to the client, including
   any 1xx. Bytes answering an earlier request do not count.
4. The request is HTTP/1.1 with no `close` option in any Connection
   field line, ignoring case. The proxy is still serving.

| Catalogue error | Decision |
| --- | --- |
| FEAT-ERRORS-2, 3 and 9, HTTP-6, FEAT-LIMITS-4. Dial, name, route, TLS, write or response failure | Keep when the four conditions hold. Otherwise close. |
| FEAT-ERRORS-4 to 7 and BREAKER-12 to 16. Local login, credential, breaker or replacement of 407 | Keep under the same conditions, even on 500 or 503. Otherwise close. |
| FEAT-ERRORS-10. Loop | Keep under the same conditions. Otherwise close. |
| FEAT-ERRORS-11, 12 and 14, STD-F2. Invalid length, field, response or unexpected upgrade | Keep under the same conditions. Otherwise close. |
| FEAT-ERRORS-8 and STD-E4. Bad, partial or excessive request or unsupported transfer coding (400, 408, 414, 431 or 501) | Close. |
| FEAT-ERRORS-13 and 16, TUNNEL-8. Any CONNECT refusal | Close, even without early bytes. |
| FEAT-ERRORS-15 and TUNNEL-19. Address denial or no place | Close. |
| Shutdown before the error head, or a prior 1xx for this request | Close. |

Send the `close` option exactly when closing. A later shutdown, timeout
or peer departure cannot change an answer already started. If the final
answer has already begun, never send a second status. Terminate an
incomplete answer under its existing framing rules. A forwarded response
keeps its own rules.

On reuse, start the usual next-request deadline, keep the place under
`-max-conns` and answer the next request in order, even if pipelined.
No part of the previous request may enter it. Recheck routing and
admission as after a success. On close, process no further request.
**Freedom:** The proxy need not read on solely to enable reuse. If valid
content was sent in full but the observer cannot tell whether the proxy
consumed it before deciding, the observer accepts either announcement
and checks it. With `close`, the client must see the end. Without it, a
timely second request must get its own answer. When the server received
the complete fixed-length body before causing the error, consumption
is established. For chunked input the server can witness a unique last
trailer and the end of the message. The end of the outgoing body alone
does not prove that the proxy read the incoming trailers.
**Broken by:** Always closing on a failed lookup, silently closing after
promising persistence, or reading another request after an incomplete upload.
**Undecided:** Nothing.

### HTTP-15 Keep user information in the target private

> [RFC 9110 §4.2.4] Before making use of an "http" or "https" URI reference received from an untrusted source, a recipient SHOULD parse for userinfo and treat its presence as an error; [...]

**Source:** RFC 9110 §§4.2.4 and 9.3.8 and product decision.
**Level:** MUST for the product. We depart from the SHOULD for an
untrusted reference.
**Reading:** In a listener trial, wget with
`--auth-no-challenge` sent both the user information in the target and
an Authorization field. curl sent a clean target and the field. Refusal
breaks the wget request. Removing the user information preserves the
destination without revealing it. Applying the TRACE field guidance
of RFC 9110 §9.3.8 to the target is our own reading.
**Rule:** On both routes, for every method except CONNECT, remove the
user information and its delimiter from an otherwise valid absolute
HTTP URI. Serve it exactly as if they were absent. Forward a supplied
Authorization field unchanged. Never create one from the target.
Never forward or echo the user information.
Never write it to a log at any level, including debug. This also holds
for error text and malformed targets. User information in a CONNECT
authority or a malformed absolute target requires 400 `http_request_error`.
**Freedom:** How to remove user information.
**Broken by:** Echoing the original target in a terminal TRACE.
**Undecided:** Nothing.

### HTTP-16 Validate the target before using it

> [RFC 9112 §3.2] Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.

> [RFC 9112 §3.2.4] The "asterisk-form" of request-target is only used for a server-wide OPTIONS request (Section 9.3.7 of [HTTP]).

**Source:** RFC 9112 §3.2, product decision and the hazard in HTTP-15.
**Level:** MUST for the product.
**Reading:** The proxy must know where the authority ends before logging
or reflecting a target. The product requires a host in absolute form and
chooses refusal over redirection. A leading double slash in origin form
is part of the path.
**Rule:** CONNECT requires authority form under TUNNEL-1 and TUNNEL-2.
For other methods require origin form starting with a slash, absolute
form with a host, or a single asterisk for OPTIONS only. Otherwise send
400 `http_request_error` locally. Never log, forward or echo that target,
including on terminal TRACE. Preserve an origin path starting with one
or two slashes, including any at sign. HTTP-15 still governs user
information in an otherwise valid absolute URI.
**Freedom:** How to parse the target.
**Broken by:** Accepting a hostless absolute target because Host is valid.
**Undecided:** Nothing.

### HTTP-17 Bound each response head

> [RFC 9110 §5.4] HTTP does not place a predefined limit on the length of each field line, field value, or on the length of a header or trailer section as a whole, as described in Section 2.

**Source:** Hazard and product decision. RFC 9110 §5.4 leaves the limit open.
**Level:** MUST for the product.
**Reading:** In its client role the proxy can be left waiting for an
unbounded field. Truncation can change framing. Bound the head as in
HTTP-1 and decide before passing on its first byte.
**Rule:** On either route, count received octets from the first byte of
the status line through the empty line inclusive. Apply a fresh budget
to every interim and final head including CONNECT. Exclude content and
tunnel bytes. Accept a valid head through 1 MiB. Above 1 MiB plus 8 KiB
reject even an unfinished line. Discard the server connection, send
502 `http_protocol_error` and apply HTTP-14 to the client. An excessive
agreement never commits a tunnel.
**Freedom:** Accept or reject within the extra 8 KiB.
**Broken by:** Charging a final head for a previous 103.
**Undecided:** Nothing.

### HTTP-18 Read the answer during an upload

> [RFC 9112 §9.5] A client sending a message body SHOULD monitor the network connection for an error response while it is transmitting the request.

> [RFC 9112 §9.5] If the client sees a response that indicates the server does not wish to receive the message body and is closing the connection, the client SHOULD immediately cease transmitting the body and close its side of the connection.

> [RFC 9112 §6.3] Otherwise, this is a response message without a declared message body length, so the message body length is determined by the number of octets received prior to the server closing the connection.

> [RFC 9112 §8] A response that has neither chunked transfer coding nor Content-Length is terminated by closure of the connection and, if the header section was received intact, is considered complete unless an error was indicated by the underlying connection

**Source:** RFC, deadlock hazard and product decision. The exception for an
answer without a declared length rests on the framing in RFC 9112 §6.3 and
§8. The pause and its length are our own choice.
**Level:** SHOULD in the RFC, MUST for this proxy on both routes. **The
pause departs from the word "immediately" in RFC 9112 §9.5** for the end of
sending, not for the upload.
**Reading:** The proxy acts as the server's client. If the server refuses
the upload and stops reading, waiting for the next write can hide the
answer forever. A successful answer can precede the end of the upload.
A server can take the end of the proxy's side for a client that has left,
and drop the rest of its answer. Another server sends the rest only after
it has read that end. The pause serves both. If only the end of the
connection ends the answer, a server that drops the rest makes a cut answer
look whole. There the proxy never causes that end.
**Rule:** Monitor the server even during a blocked write. On a final 4xx
or 5xx, stop the upload and relay the error and its body. The existing
407 handling still applies. With a reading client, forward a complete
short error within one second of receiving it. R covers gaps in response
data. Go on relaying after the upload has stopped. End sending to the
server only when no part of the answer has come for 5 s, or for half of R
if R is on and shorter than 10 s. Each part starts this pause again. Keep
relaying after that end too. If the answer has neither a Content-Length
nor chunked coding, so that only the end of the connection ends it, do not
end sending before the answer is over. Close the server connection once
the answer is over. Send Connection: close, end sending
to the client and drain its input within F so that further upload bytes
cannot destroy the answer. Stop uploading if the server closes. For a
2xx or 3xx while the server still reads, deliver both bodies in full.
The rules for Expect: 100-continue are unchanged.
**Freedom:** When to relay an early non-error response if both bodies
complete. If the stop cuts a TLS record on its way to the server, the proxy
may finish that record before it ends sending, or end only the transport.
The pause belongs to an upload that the proxy itself stops after a 4xx or 5xx.
If the client ends its own side in the middle of the upload while an answer
with a Content-Length or chunked coding is on its way, whatever its status,
the proxy may pass that end on at once or wait.
**Broken by:** Waiting for the entire upload before reading a 413. Ending
sending to the server together with the upload. Never ending it while the
server waits for that. Ending it in an answer without a declared length.
**Undecided:** The observation allows one second of timing tolerance.

### HTTP-19 Forward path and query octet for octet

> [RFC 9110 §7.7] A proxy MUST NOT modify the "absolute-path" and "query" parts of the received target URI when forwarding it to the next inbound server except as required by that forwarding protocol.

> [RFC 9112 §3.2] Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301 (Moved Permanently) redirect with the request-target properly encoded.

> [RFC 9112 §3.2] A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect, since the invalid request-line might be deliberately crafted to bypass security filters along the request chain.

**Source:** RFC and product decision.
**Level:** MUST in the RFC for forwarding unchanged. Serving the octets in
point 2 is a MUST for the product. **It departs from the advice of
RFC 9112 §3.2.** Such a line gets neither the 400 nor the 301 of the first
SHOULD. The second forbids a correction without a redirect. The proxy keeps
its words, because it corrects nothing, but not its aim: it processes a line
that the RFC wants stopped.
**Reading:** Common clients send such targets. In a listener trial
Chromium 161, Firefox 162 and curl 8.5 sent a lone percent sign in path and
query unchanged. All three sent a raw `|` in a query. Firefox and curl
also sent one in a path. curl sent every other printable character and raw
octets above 0x7F as given. The WHATWG URL standard leaves a lone percent
sign alone and encodes `"` but not `|` in a path. As in HTTP-15, serve what
common clients send. The RFC fears a line crafted to pass a filter. With
the same octets the next server reads what the client wrote, and the
proxy adds no second reading. A server that parses octets as RFC 9112
§§2.2 and 3 say finds the same message boundary, because point 2 admits
neither SP nor CR nor LF.
**Rule:** For every method except CONNECT, on both routes and for origin
and absolute form:

1. Forward path and query with their original octets. Do not decode,
   encode, change case, remove dot segments or merge slashes. An empty path
   keeps STD-C4.2.
2. A percent sign without two hexadecimal digits, a printable ASCII
   character that RFC 3986 does not allow there and an octet from 0x80 to
   0xFF do not make a target invalid. Serve them unchanged.
3. Answer a target containing `#` with a local 400 `http_request_error`
   or pass it on unchanged. Never encode the `#` or cut the target there.
4. A terminal TRACE echoes the same octets under HTTP-13.

The authority ends before the first `/`, `?` or `#` and keeps HTTP-15 and
HTTP-16. Point 2 does not apply to it. Control characters and spaces keep
their present rules.
**Freedom:** Either answer to `#`. HTTP-16 decides the target form sent to
the upstream proxy.
**Broken by:** Refusing `/a%`, sending `/a|b` as `/a%7Cb` or resolving
`/a/../b`.
**Undecided:** How the next server reads such a target. Some treat 0x85
and 0xA0 as white space.

### HTTP-20 Do not hang with a client that reads late

> [RFC 9110 §7.5] All responses, regardless of the status code (including interim responses) can be sent at any time after a request is received, even if the request is not yet complete.

> [RFC 9110 §7.5] A client that receives a response while it is still sending the associated request SHOULD continue sending that request unless it receives an explicit indication to the contrary

> [RFC 9112 §9.3.2] A client that supports persistent connections MAY "pipeline" its requests (i.e., send multiple requests without waiting for each response).

> [RFC 9112 §9.5] A server SHOULD sustain persistent connections, when possible, and allow the underlying transport's flow-control mechanisms to resolve temporary overloads rather than terminate connections with the expectation that clients will retry.

**Source:** product decision and deadlock hazard.
**Level:** MUST for the product. **No RFC asks for it.** RFC 9112 §9.5 leaves
a client that does not read to the flow control of the transport, and names
no amount that a proxy has to take. It asks a client to watch for an error
during an upload, not to read a good answer.
**Reading:** Many clients with blocking sockets send their whole request
before they read. Such a client may send a GET and then a long POST. Or
the server answers a POST before the end of its body. Without a proxy
the sockets of the two hosts take an answer of some size, and all goes
well. A proxy that bounds what waits for a client, and reads nothing from
that client until the answer is out, waits for the client while the client
waits for the proxy. Nothing ends that.
**Rule:** A client may read an answer only after it has sent all of its next
request, or all of the upload that the answer belongs to. If a plain
connection between two hosts takes that answer for a client that does not
read, such a client must not hang with the proxy. This holds on both routes,
with and without TLS towards the upstream proxy, and for an answer with a
Content-Length or with chunked coding. The cases use an answer of 1 MiB
and an upload of 16 MiB.
**Freedom:** How the proxy does it. It may leave the bound to the kernel, lift
its own bound for a client that sends, or go on reading from the client while
the answer waits. A bound for a client that sends nothing stays allowed.
HTTP-18 lets the proxy hold an early answer back until the upload is over.
After an announced close the proxy need not serve the next request.
**Broken by:** A small `TCP_NOTSENT_LOWAT` or a small send buffer on the
client connection, together with a proxy that does not read from the client
while it writes an answer.
**Undecided:** An answer that a plain connection would not take either. There
both ends wait without a proxy too.
