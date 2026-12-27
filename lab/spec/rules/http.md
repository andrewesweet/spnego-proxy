# Requests and startup

These eleven product decisions apply from round two. The proxy first checks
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
clients each one final CRLF pair short of 1 MiB may add at most 40 MiB of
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
contact with the far side or the KDC.
**Freedom:** HTTP-1 for excessive heads. Responses keep their existing rules.
**Broken by:** Stripping Content-Length and forwarding a chunked POST.
**Undecided:** Nothing.

### HTTP-4 Require CRLF on requests

> [RFC 9112 §2.2] Although the line terminator for the start-line and fields is the sequence CRLF, a recipient MAY recognize a single LF as a line terminator and ignore any preceding CR.

**Source:** RFC, hazard and product decision 4.
**Level:** MUST for the product.
**Reading:** Different line boundaries can turn a field into a second request.
**Rule:** A bare LF ending the request line, a field line or the empty
line gets 400 `http_request_error` without forwarding. Close as for a
malformed request. A preceding empty CRLF remains allowed under STD-E10.
**Freedom:** HTTP-1 for excessive heads.
**Broken by:** Accepting LF after Host when the other lines use CRLF.
**Undecided:** Whether to narrow the RFC choice for upstream replies.
This rule leaves them alone.

### HTTP-5 Only a partial request gets 408

> [RFC 9110 §15.5.9] The 408 (Request Timeout) status code indicates that the server did not receive a complete request message within the time that it was prepared to wait.

> [RFC 9209 §2.3.16] The intermediary is generating a client (4xx) response on the origin's behalf. Applicable status codes include (but are not limited to) 400, 403, 405, 406, 408, 411, 413, 414, 415, 416, 417, and 429.

**Source:** RFC and product decision 5.
**Level:** MUST for the product.
**Reading:** Silence has no request to answer. A timeout is distinct from malformed input.
**Rule:** Start one `-read-timeout` when ready for each request. At its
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
failures. Apply both TUNNEL-6 tables for those causes. DNS timeout gives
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

### HTTP-10 Reject negative durations at startup

**Source:** Hazard and product decision 10.
**Level:** MUST for the product.
**Reading:** A sign error can silently disable a timeout.
**Rule:** A parsed duration below zero ends startup with exit status 1.
This covers `-dial-timeout`, `-read-timeout`, `-drain-timeout`, `-keepalive`,
`-idle-timeout`, `-response-timeout`, `-cb-timeout`, `-tunnel-setup-timeout`
and `-password-pause`. Zero retains each flag's own meaning. Invalid duration
syntax still exits 2. Integer flags such as `-max-conns` are unaffected.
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
