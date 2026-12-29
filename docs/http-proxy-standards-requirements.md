# HTTP Proxy Standards Compliance Requirements for spnego-proxy

## 1. Applicable Standards

### De Jure Standards (IETF RFCs)

| RFC | Title | Status | Relevance to spnego-proxy |
| ----- | ------- | -------- | --------------------------- |
| [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) | HTTP Semantics | Internet Standard | Core proxy behavior: Via, Connection, CONNECT, Max-Forwards, Expect, proxy auth |
| [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html) | HTTP/1.1 | Internet Standard | Message framing, Transfer-Encoding/Content-Length handling, CONNECT tunneling |
| [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) | HTTP/2 | Internet Standard | HTTP/2 proxy semantics, pseudo-headers, connection-specific header removal |
| [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html) | HTTP/3 | Internet Standard | HTTP/3 proxy semantics (QUIC transport) |
| [RFC 9209](https://www.rfc-editor.org/rfc/rfc9209.html) | Proxy-Status Header | Proposed Standard | Structured error reporting from intermediaries |
| [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111.html) | HTTP Caching | Internet Standard | Cache-related headers proxies must not corrupt |
| [RFC 7239](https://www.rfc-editor.org/rfc/rfc7239.html) | Forwarded HTTP Extension | Proposed Standard | Standardized client identity forwarding |
| [RFC 4559](https://www.rfc-editor.org/rfc/rfc4559.html) | SPNEGO-based HTTP Auth | Informational | Negotiate authentication scheme (already implemented) |
| [RFC 8470](https://www.rfc-editor.org/rfc/rfc8470.html) | Using Early Data in HTTP | Standards Track | 0-RTT / Early-Data header handling for intermediaries |

### De Facto Standards

| Header/Convention | Origin | Relevance |
| ------------------- | -------- | ----------- |
| `X-Forwarded-For` | Squid proxy (1990s) | Client IP preservation; widely expected by upstream proxies |
| `X-Forwarded-Proto` | De facto convention | Original protocol scheme preservation |
| `X-Forwarded-Host` | De facto convention | Original Host header preservation |
| `Proxy-Connection` | Netscape Navigator (non-standard) | Legacy hop-by-hop header; must not be forwarded |

---

## 2. Requirements Extracted from Standards

Each requirement is tagged with:

- **Normative level**: MUST, SHOULD, or MAY (per RFC 2119)
- **Source**: Exact RFC and section
- **Applicability**: Whether it applies to the current spnego-proxy architecture (forward proxy, HTTP/1.1, TCP transport)

---

### Group A: Proxy Identification and Traceability

#### A1. Via Header — Append on Every Forwarded Message

> "An intermediary MUST send an appropriate Via header field, as described in Section 7.6.3, in each message that it forwards."
>
> — RFC 9110, §7.6.3

**Level**: MUST
**Details**: Each intermediary appends its own Via entry using the protocol version received in that direction and a `received-by` identifier (hostname, IP or pseudonym). For HTTP/1.1 the entry is `1.1 <pseudonym>` and for HTTP/1.0 it is `1.0 <pseudonym>`. The protocol name `HTTP` is omitted. A response entry uses the received response version even when the client used another version. Existing Via entries stay in order.

**Format**: `Via: <received-protocol> <received-by> [<comment>]`
**Example**: `Via: 1.1 pseudonym`

**Privacy note**: An intermediary used as a portal through a network firewall SHOULD NOT forward the names and ports of hosts within the firewall region unless explicitly enabled to do so. An intermediary MAY replace the received-by with a pseudonym (RFC 9110, §7.6.3).

**Testing strategy**:

- **White-box integration test**: Send a request through spnego-proxy to a test upstream that echoes back received headers. Assert the request arriving at upstream contains a `Via` header with the correct protocol version and identifier.
- **Test chained Via**: Send a request that already has a `Via` header. Assert the proxy appends (not replaces) its entry.
- **Test pseudonym mode**: When configured for privacy, assert the Via entry uses a pseudonym rather than hostname.
- **Traceability**: Each assertion maps to RFC 9110, §7.6.3 ¶2–3.

#### A2. Via Header — Loop Detection

> The Via header field can be used to detect forwarding loops, since each intermediary that processes a message is required to add its own Via entry.
>
> — RFC 9110, §7.6.3

**Level**: SHOULD (implied by MUST append + detection guidance)
**Details**: A proxy SHOULD detect its own identifier in an incoming Via header and return `502 Bad Gateway` (or use `Proxy-Status: proxy_loop_detected` per RFC 9209, §2.3.2.8).

**Testing strategy**:

- **White-box integration test**: Construct a request with a `Via` header already containing the proxy's identifier. Assert the proxy returns 502 or a loop-detection error response.
- **Traceability**: RFC 9110 §7.6.3 + RFC 9209 §2.3.2.8.

#### A3. Proxy-Status Header — Error Reporting

> "When generating a Proxy-Status field, each member of the list identifies the intermediary that inserted the value."
>
> — RFC 9209, §2

**Level**: MAY (proxy decides when to add it)
**Details**: When the proxy generates an error response (e.g., upstream connection failure, auth failure, timeout), it SHOULD include a `Proxy-Status` header with a structured value identifying the proxy and the error type. The intermediary identifier MUST have a type of either String or Token (RFC 9209, §2).

Defined error types used by spnego-proxy:

| Error Type | Description | HTTP Status |
| --- | --- | --- |
| `destination_ip_unroutable` | No route to the next hop | 502 |
| `connection_timeout` | Connecting to the next hop timed out | 504 |
| `connection_refused` | Next hop refuses the TCP connection | 502 |
| `connection_terminated` | Connection closed or lost prematurely | 502 |
| `connection_read_timeout` | Next response bytes did not arrive in time | 504 |
| `connection_write_timeout` | Next hop did not accept a request in time | 504 |
| `dns_error` | DNS resolution failure | 502 |
| `dns_timeout` | DNS resolution timed out | 504 |
| `http_protocol_error` | Unusable or malformed HTTP response | 502 |
| `http_request_error` | Malformed, incomplete or excessive request | 400, 408, 414 or 431 |
| `http_request_denied` | Client address or CONNECT port not allowed | 403 |
| `proxy_internal_error` | Internal proxy, breaker or credential failure | 500, 502, 503 or 504 |
| `proxy_internal_response` | Refusal made without contacting the next hop | 503 |
| `proxy_loop_detected` | Request loop detected | 502 |
| `proxy_configuration_error` | Password, cache or proxy configuration needs correction | 500 |
| `tls_alert_received` | TLS alert from the upstream proxy | 502 |
| `tls_certificate_error` | Upstream certificate rejected | 502 |
| `tls_protocol_error` | TLS handshake or record failure | 502 |

**Testing strategy**:

- **White-box integration test**: For each error scenario (upstream unreachable, DNS failure, timeout, auth failure), trigger the condition and assert the error response includes a correctly-formatted `Proxy-Status` header with the appropriate error type.
- **Test structured field format**: Assert the Proxy-Status value parses as a valid Structured Field (RFC 8941).
- **Traceability**: Each error type maps 1:1 to RFC 9209 §2.3.2.x.

---

### Group B: Hop-by-Hop Header Handling

#### B1. Connection Header — Remove Hop-by-Hop Headers

> "A proxy or gateway MUST parse a received Connection header field before a message is forwarded and, for each connection-option in this field, remove the corresponding header field(s) from the message and then remove the Connection header field itself (or replace it with the intermediary's own connection options for the forwarded message)."
>
> — RFC 9110, §7.6.1

**Level**: MUST
**Details**: Before forwarding, the proxy MUST:

1. Parse the `Connection` header to find all listed field names
2. Remove each header field named in Connection
3. Remove the Connection header itself
4. Also remove these well-known hop-by-hop headers even if not listed: `Keep-Alive`, `Transfer-Encoding` (when translating versions), `TE`, `Trailer`, `Upgrade`, `Proxy-Connection`

**Testing strategy**:

- **White-box integration test**: Send a request with `Connection: X-Custom-Hop\r\nX-Custom-Hop: value\r\nKeep-Alive: timeout=5`. Assert the upstream receives neither `Connection`, `X-Custom-Hop`, nor `Keep-Alive`.
- **Test Proxy-Connection removal**: Send a request with `Proxy-Connection: keep-alive`. Assert it is not forwarded.
- **Traceability**: RFC 9110 §7.6.1 ¶5–7.

#### B2. Proxy-Authorization — Hop-by-Hop Consumption

> "A proxy that forwards a request MUST NOT forward the Proxy-Authorization field value from a downstream client."
>
> — RFC 9110, §11.7.1

**Level**: MUST NOT
**Details**: The `Proxy-Authorization` header is hop-by-hop. A proxy MUST consume it (for its own authentication) and NOT forward it to the next hop unless the next hop explicitly requires it with its own 407 challenge. spnego-proxy already injects its own `Proxy-Authorization: Negotiate` header; it must ensure it does not also forward any `Proxy-Authorization` sent by the original client.

**Testing strategy**:

- **White-box integration test**: Send a request with `Proxy-Authorization: Basic dXNlcjpwYXNz` from the client. Assert the upstream receives `Proxy-Authorization: Negotiate <token>` (injected by spnego-proxy) and NOT the client's original Basic auth header.
- **Traceability**: RFC 9110 §11.7.1.

#### B3. Do Not Forward Proxy-Authenticate Downstream

> "A proxy MUST NOT forward a Proxy-Authenticate header field to a client unless the proxy is explicitly configured to do so."
>
> — RFC 9110, §11.7.2 (implied by hop-by-hop semantics)

**Level**: MUST NOT (implied)
**Details**: If the upstream proxy returns `407 Proxy Authentication Required` with a `Proxy-Authenticate` header, the upstream has rejected spnego-proxy's own credentials. The client cannot act on that. No answer to the client, including a 2xx, carries `Proxy-Authenticate` or `Proxy-Authentication-Info` from the upstream proxy.

For a request other than CONNECT, the proxy refuses it at once with 502 and `Proxy-Status: spnego-proxy; error=proxy_internal_error; received-status=407`. The request is never sent again. For a CONNECT, the proxy reads the whole 407 header section, then retries once on a fresh connection with a new token if a ticket is available. A second 407 to the same CONNECT is refused with the same 502 and never reaches the client.

**Testing strategy**:

- **White-box integration test**: Configure a mock upstream that returns 407 with `Proxy-Authenticate: Negotiate` to a GET. Assert the client gets the 502, no challenge field, and the upstream sees one request.
- **CONNECT retry test**: Return 407 once to a CONNECT, then accept. Assert the upstream sees two CONNECTs with different token bytes and the client gets the 2xx.
- **Traceability**: RFC 9110 §11.7.2, RFC 9110 §9.2.2.

---

### Group C: Request Forwarding Fidelity

#### C1. Preserve Header Field Order

> "A proxy MUST NOT change the order of these field line values when forwarding a message."
>
> — RFC 9110, §5.3

**Level**: MUST NOT
**Details**: When multiple header fields share the same name, their relative order is semantically significant. The proxy must preserve this ordering when forwarding.

**Testing strategy**:

- **White-box integration test**: Send a request with multiple `Cookie` headers (or other repeated headers) in a specific order. Assert the upstream receives them in the same order.
- **Traceability**: RFC 9110 §5.3 ¶1.

#### C2. Forward Unrecognized Header Fields

> "A proxy MUST forward unrecognized header fields unless the field name is listed in the Connection header field (Section 7.6.1) or the proxy is specifically configured to block, or otherwise transform, such fields."
>
> — RFC 9110, §5.1

**Level**: MUST
**Details**: The proxy must be transparent to headers it does not understand. Only hop-by-hop headers (listed in Connection) or explicitly blocked headers may be removed.

**Testing strategy**:

- **White-box integration test**: Send a request with a custom header `X-Exotic-Widget: foo`. Assert it arrives at the upstream unchanged.
- **Traceability**: RFC 9110 §5.1.

#### C3. Host Header Regeneration from Request-Target

> "When a proxy receives a request with an absolute-form of request-target, the proxy MUST ignore the received Host header field (if any) and instead replace it with the host information of the request-target."
>
> — RFC 9112, §3.2.2

**Level**: MUST
**Details**: When a client sends a request to a forward proxy, it uses absolute-form (e.g., `GET http://example.com/path HTTP/1.1`). The proxy MUST regenerate the Host header from the request-target URI, ignoring any Host header the client sent. This is stronger than mere "reconciliation" — the request-target is authoritative.

**Testing strategy**:

- **White-box integration test**: Send `GET http://example.com/path HTTP/1.1` with `Host: other.com`. Assert the upstream receives `Host: example.com`.
- **Test with matching Host**: Send with `Host: example.com`. Assert Host is still correctly set.
- **Traceability**: RFC 9112 §3.2.2.

#### C4. Preserve Request-Target Path and Query

> "A proxy MUST NOT modify the 'absolute-path' and 'query' parts of the received request-target when forwarding it to the next inbound server, except to replace an empty path with '/' or '*'."
>
> — RFC 9112, §3.2.2

**Level**: MUST NOT
**Details**: The proxy must forward the path and query string exactly as received. Only an empty path may be replaced: with `/`, or for `OPTIONS` without a query with `*` towards an origin server. The upstream proxy receives an `OPTIONS` target without a path as the client sent it, because `/` would name one resource instead of the server (RFC 9110 §4.2.3, RFC 9112 §3.2.4). This also holds for octets that RFC 3986 does not allow there: a lone percent sign, other printable characters, octets above 0x7F and `#` pass unchanged. Control characters, DEL and spaces get 400.

**Testing strategy**:

- **White-box integration test**: Send `GET http://example.com/path?q=1&r=2%20 HTTP/1.1`. Assert the upstream receives the path and query unmodified.
- **Test empty path**: Send `GET http://example.com HTTP/1.1`. Assert the upstream receives `/` as the path. `TestEmptyPathTarget` covers this and `OPTIONS` on both routes.
- **Traceability**: RFC 9112 §3.2.2.

#### C5. Do Not Forward Authorization Header (Pass-Through)

> "A proxy forwarding a request MUST NOT modify any Authorization header fields in that request."
>
> — RFC 9110, §11.7.2

**Level**: MUST NOT modify
**Details**: The `Authorization` header is end-to-end (unlike `Proxy-Authorization`). The proxy must pass it through unaltered to the origin server.

**Testing strategy**:

- **White-box integration test**: Send a request with `Authorization: Bearer token123`. Assert the upstream receives it unchanged.
- **Traceability**: RFC 9110 §11.7.2.

#### C6. Remove Whitespace Between Header Name and Colon

> "A proxy MUST remove any whitespace between a header field name and colon in a response message before forwarding the message downstream."
>
> — RFC 9112, §5.2

**Level**: MUST
**Details**: If the upstream sends a response with `Header : value` (space before colon), the proxy must normalize it to `Header: value` before forwarding to the client.

**Testing strategy**:

- **White-box integration test**: Mock upstream sends a response with `Content-Type : text/plain` (space before colon). Assert the client receives `Content-Type: text/plain` (no space).
- **Traceability**: RFC 9112 §5.2.

#### C7. No-Transform Content Integrity

> "A proxy MUST NOT transform the content of a message that contains a no-transform cache directive."
>
> — RFC 9110, §7.7

**Level**: MUST NOT
**Details**: When `Cache-Control: no-transform` is present, the proxy must not modify the message body in any way (compression, encoding changes, etc.). Since spnego-proxy is transparent by design, this is likely already satisfied, but should be tested.

**Testing strategy**:

- **White-box integration test**: Send a request with `Cache-Control: no-transform`. Assert the response body arrives at the client byte-for-byte identical to what the upstream sent.
- **Traceability**: RFC 9110 §7.7.

#### C8. Exactly One Valid Host Field

> "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value."
>
> — RFC 9112, §3.2

**Level**: MUST
**Details**: The check covers absolute-form requests and CONNECT, although the proxy routes them by the request target. An empty value is accepted if the target names the host. A request that names no host at all gets 400 in HTTP/1.0 too.

**Testing strategy**:

- **White-box integration test**: `TestHostFieldRequired` and `TestOriginFormNeedsHost` cover both routes, GET and CONNECT, as first and as later request.
- **Unit test**: `TestIsValidHost`.
- **Traceability**: RFC 9112 §3.2; RFC 9110 §7.2.

#### C10. Date on Responses Without One

> "A recipient with a clock that receives a response message without a Date header field MUST record the time it was received and append a corresponding Date header field to the message's header section if it is cached or forwarded downstream."
>
> — RFC 9110, §6.6.1

**Level**: MUST
**Details**: The proxy adds the field to every response it forwards, interim responses included, and never changes a value the server sent. This includes upstream 2xx answers to CONNECT. Locally generated direct CONNECT agreements and the proxy's own errors get none.

**Testing strategy**:

- **White-box integration test**: `TestDateAddedToResponse` covers both routes. `TestConnectAgreementHeaders` checks upstream CONNECT responses.
- **Traceability**: RFC 9110 §6.6.1.

---

### Group D: CONNECT Tunnel Handling

#### D1. CONNECT — Tunnel Establishment

> "The CONNECT method requests that the recipient establish a tunnel to the destination origin server identified by the request target and, if successful, thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed."
>
> — RFC 9110, §9.3.6

**Level**: MUST (implicit in method definition)
**Details**: spnego-proxy implements CONNECT tunneling. The request-target MUST be a non-empty `host:port` authority with a decimal port value from 1 to 65535. `0443` means 443. A target with no port, an empty host, a scheme, user information, a path or a query gets 400 `http_request_error`. A CONNECT with `Transfer-Encoding` or with any `Content-Length` field other than one field line holding a single value 0 gets 400 `http_request_error`. No contact with the far side or the KDC is made for a refused CONNECT. A 2xx response indicates tunnel mode is active.

**Testing strategy**:

- **Existing tests** cover basic CONNECT tunneling.
- **Additional test**: Assert that a CONNECT request without a port is rejected with 400 (RFC 9110 §9.3.6).
- **Content declaration test**: Assert that a CONNECT with `Transfer-Encoding` or a non-zero or repeated `Content-Length` gets 400 without forwarding.
- **Traceability**: RFC 9110 §9.3.6.

#### D2. CONNECT — Tunnel Closure and Data Draining

> "A tunnel intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections, and then discard any remaining data left undelivered."
>
> — RFC 9110, §9.3.6

**Level**: MUST
**Details**: Each direction of a tunnel closes independently. When a side ends its sending, the proxy passes on that end after the last held byte for that side, and the other direction continues. Both connections close when both ends have been passed on. An abort ends an open tunnel with a reset after one attempt to deliver held bytes. A cut tunnel resets each side whose normal end was not passed on before the cut, once that reset is safe or at most five seconds later. A side that satisfies the conditions for a safe reset is reset as soon as the proxy knows its TCP acknowledged everything passed on. A tunnel that was cut never looks like one that ended normally.

With TLS 1.2 to the upstream proxy, the client's end of sending is never passed on, so the target does not learn that the client ended its sending. When the proxy reads the upstream's end, it replies with `close_notify`, closes the upstream connection, discards remaining upload bytes and drains that connection. The tunnel stays open until the upstream's end is passed on to the client, and the client connection then enters its final drain. The end of the download also ends the upload, and the client sees a normal end.

**Testing strategy**:

- **Existing tests** (`TestHandleClientForwardsBufferedData`) cover part of this.
- **Additional test**: Close the upstream side with pending data. Assert all pending bytes are delivered to the client before the client connection is closed.
- **Cut test**: Abort the target in the middle of a download. Assert the client connection is reset and does not read a normal end.
- **Traceability**: RFC 9110 §9.3.6, RFC 9293 §3.6.1.

#### D3. CONNECT — No Transfer-Encoding in 2xx Response

> "A server MUST NOT send a Transfer-Encoding header field in any 2xx (Successful) response to a CONNECT request."
>
> — RFC 9112, §6.1

**Level**: MUST NOT
**Details**: When generating the 200 response to a CONNECT request, spnego-proxy must not include `Content-Length` or `Transfer-Encoding`. A 2xx response to CONNECT ignores any `Content-Length` and `Transfer-Encoding` received from the upstream proxy, including an invalid or conflicting `Content-Length`. An HTTP/1.0 upstream response with `Transfer-Encoding` remains unusable and gives 502 `http_protocol_error`.

**Testing strategy**:

- **White-box integration test**: Perform a CONNECT request. Assert the 200 response contains no `Transfer-Encoding` and no `Content-Length`.
- **Upstream 2xx test**: Return 200 with `Content-Length: 5` followed by tunnel bytes. Assert the client receives all tunnel bytes from the first byte.
- **Traceability**: RFC 9110 §9.3.6, RFC 9112 §6.1.

#### D4. CONNECT — Restrict to Safe Ports

> "Proxies that support CONNECT SHOULD restrict its use to a set of known ports or a configurable list of safe request targets."
>
> — RFC 9110, §9.3.6

**Level**: SHOULD in the RFC, MUST for spnego-proxy
**Details**: The default CONNECT port list is 443. An omitted `-connect-ports` uses 443. An explicit comma-separated list allows the named ports and `*` allows every valid port. An explicitly empty value, or one with only separators and white space, ends startup with status 1. A CONNECT whose port is outside the list gets 403 with `error=http_request_denied`.

**Testing strategy**:

- **White-box integration test**: Attempt CONNECT to a disallowed port (for example port 25). Assert the proxy returns 403.
- **Test allowed ports**: CONNECT to 443. Assert tunnel is established.
- **Empty list test**: Start with `-connect-ports ""` or `-connect-ports " , "`. Assert exit status 1.
- **Traceability**: RFC 9110 §9.3.6.

#### D5. CONNECT — Close Connection on Rejection

> "Proxy servers MUST close the underlying connection when rejecting a CONNECT request, without processing any further requests on that connection."
>
> — RFC 9112, §11.2

**Level**: MUST
**Details**: When the proxy rejects a CONNECT request (for example a forbidden port or declared content), it must close the TCP connection after sending the error response and its final drain. It must not process further requests on the same connection.

**Testing strategy**:

- **White-box integration test**: Send a CONNECT request that the proxy rejects (e.g., bad port). Assert the connection is closed after the error response. Attempt to send another request on the same connection; assert it fails.
- **Traceability**: RFC 9112 §11.2.

#### D6. CONNECT — Wait for 2xx Before Forwarding Payload

> "Proxy clients that send CONNECT requests on behalf of untrusted TCP clients MUST wait for a 2xx (Successful) response before forwarding any TCP payload data."
>
> — RFC 9112, §11.2

**Level**: MUST
**Details**: For each admitted CONNECT, the proxy waits for the commit before passing on any byte that follows the CONNECT header section. In direct mode the commit is the completed TCP handshake with the target. In upstream mode the commit is the complete header section of the upstream proxy's 2xx. The proxy holds at most 1 MiB of early client data before the commit. After a refusal it never passes on any early byte.

**Testing strategy**:

- **White-box integration test**: Client sends CONNECT followed immediately by payload data. Assert that spnego-proxy holds the payload and only forwards it after the commit.
- **Traceability**: RFC 9110 §9.3.6, RFC 9931 §8.

#### D7. CONNECT — No 2xx Without Established Connection

> "A proxy MUST NOT respond with any 2xx (Successful) status code unless it has either a direct or tunnel connection established to the authority."
>
> — RFC 9110, §9.3.6

**Level**: MUST NOT
**Details**: The proxy sends the 2xx to the client only after the far side agrees to this request. In direct mode agreement is the completed TCP handshake with the target. In upstream mode agreement is the complete header section of the upstream proxy's 2xx. The proxy opens an upstream connection after admission for the first CONNECT to the upstream proxy. A CONNECT on a persistent client connection after a direct exchange is checked afresh and opens a new connection.

**Testing strategy**:

- **White-box integration test**: Mock upstream that delays its response or connection acceptance. Assert the client receives no 2xx before the upstream agrees.
- **Test upstream refusal**: Mock upstream that refuses connection or returns non-2xx. Assert the client receives an error.
- **Traceability**: RFC 9110 §9.3.6, RFC 9112 §9.3.

---

### Group E: Message Framing and Body Integrity

#### E1. Transfer-Encoding / Content-Length Conflict Resolution

> "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length. Such a message might indicate an attempt to perform request smuggling (Section 11.2) or response splitting (Section 11.1)."
>
> "An intermediary that chooses to forward the message MUST first remove the received Content-Length field prior to forwarding it downstream."
>
> "A server MAY reject a request that contains both Content-Length and Transfer-Encoding or process such a request in accordance with the Transfer-Encoding alone. Regardless, the server MUST close the connection after responding to such a request to avoid the potential attacks."
>
> — RFC 9112, §6.1

**Level**: MUST
**Details**: A request that contains both `Transfer-Encoding` and `Content-Length` is refused with 400 `http_request_error`. The proxy forwards nothing and closes the connection. Field order, case, method and a zero length make no difference. For CONNECT the target and declared content checks apply before any contact with the far side or the KDC.

A response with both fields keeps the response framing rules. The proxy removes `Content-Length` before forwarding the response.

**Testing strategy**:

- **Request conflict test**: Send a request with both `Transfer-Encoding: chunked` and `Content-Length: 100`. Assert the client gets 400 `http_request_error`, nothing reaches the upstream and the connection closes.
- **Test response direction**: Mock an upstream response with both headers. Assert the client receives only `Transfer-Encoding`.
- **Traceability**: RFC 9112 §6.1, RFC 9112 §11.2 (request smuggling).

#### E2. Invalid Content-Length Without Transfer-Encoding

> "If it is in a response message received by a proxy, the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway) response to the client."
>
> — RFC 9112, §6.1

**Level**: MUST
**Details**: If the upstream or direct target sends a response with an invalid or conflicting Content-Length without Transfer-Encoding, the proxy rejects it with 502 `http_protocol_error`. A 2xx response to CONNECT ignores `Content-Length` and `Transfer-Encoding`, including invalid lengths. An HTTP/1.0 response with `Transfer-Encoding` remains unusable and gets 502.

**Testing strategy**:

- **White-box integration test**: Mock upstream sends a response with `Content-Length: abc` (non-numeric). Assert the proxy returns 502 to the client.
- **CONNECT 2xx exception test**: Mock upstream sends 200 to CONNECT with `Content-Length: abc` followed by tunnel bytes. Assert the client receives the bytes as tunnel data.
- **Traceability**: RFC 9112 §6.1, RFC 9110 §9.3.6.

#### E3. obs-fold Handling

> "A proxy or gateway that receives an obs-fold in a response message that is not within a message/http container MUST either discard the message and replace it with a 502 (Bad Gateway) response, or replace each received obs-fold with one or more SP octets prior to interpreting the field value or forwarding the message downstream."
>
> — RFC 9112, §5.2

**Level**: MUST
**Details**: Obsolete line folding (continuation lines starting with whitespace) in response headers must be either normalized or rejected.

**Testing strategy**:

- **White-box integration test**: Mock upstream sends a response with an obs-fold header (`Header: value\r\n continued`). Assert the proxy either normalizes it to `Header: value continued` or returns 502.
- **Traceability**: RFC 9112 §5.2.

#### E4. Non-chunked Transfer-Encoding on Inbound Request

> "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection."
>
> — RFC 9112, §6.1

**Level**: MUST
**Details**: A request whose `Transfer-Encoding` does not end in `chunked` (for example `gzip` alone or `chunked, gzip`) has unknown framing. The proxy MUST reject it with 400 `http_request_error`, MUST NOT forward it and closes the connection.

**Testing strategy**:

- **White-box integration test** (`TestE3_RFC9112_NonChunkedTransferEncoding_Request` in `framing_conformance_test.go`): raw request lines with `Transfer-Encoding: gzip` and `Transfer-Encoding: chunked, gzip` assert 400 `http_request_error` and zero forwarded requests at the upstream.
- **Traceability**: RFC 9112 §6.1.

#### E5. Request-side Content-Length Anomalies

> "A recipient MUST anticipate the possibility of multiple Content-Length header fields ... If at least one such field is present, but with an invalid value, ... the recipient MUST treat the message as invalid."
>
> — RFC 9112, §6.1

**Level**: MUST
**Details**: Request-side `Content-Length` values that are negative, hex-prefixed, non-numeric, prefixed with `+`, OWS-only or supplied as multiple differing values must all be rejected with 400 `http_request_error` before the request is forwarded.

**Testing strategy**:

- **White-box integration test** (`TestE4_RFC9112_RequestContentLengthAnomalies`): matrix of malformed CL values via raw socket asserts 400 and zero forwarded requests.
- **Traceability**: RFC 9112 §6.1.

#### E6. Forbidden Control Octets in Upstream Response Headers

> "Field values containing CR, LF, or NUL characters are invalid and dangerous, due to the varying ways that implementations might parse and interpret those characters."
>
> — RFC 9110, §5.5

**Level**: MUST
**Details**: After parsing the upstream response, every field name must match the RFC 9110 §5.1 `tchar` production and every field value must contain only `field-vchar / SP / HTAB / obs-text` octets. Bare CR, bare LF, NUL, and other ASCII control characters (0x00–0x08, 0x0A–0x1F, 0x7F) in a value indicate a malformed emitter or a response-splitting attempt; the proxy MUST close the connection and return 502 `http_protocol_error`.

**Defence-in-depth**: Go's `textproto` parser already splits on properly-framed CRLF, so a clean two-header payload like `X-Evil: foo\r\nInjected: 1\r\n` parses into two distinct, well-formed headers and is indistinguishable from an intentional dual-header response. This validator catches the variants that survive parsing: bare CR mid-value, NUL bytes, BEL, and other C0 controls.

**Testing strategy**:

- **White-box integration test** (`TestE5_RFC9110_ResponseHeaderControlOctetsRejected`): raw upstream emits headers with bare CR, NUL, and BEL inside values → assert 502 with `http_protocol_error` and no injected header on the client.
- **Unit test** (`TestValidateResponseHeaderBytes_Unit`): table-driven coverage of acceptable values (clean ASCII, tab, obs-text UTF-8 bytes) and rejected values (bare CR/LF, NUL, BEL, DEL, malformed names).
- **Traceability**: RFC 9110 §5.5, RFC 9112 §11.1.

#### E7. Chunk-extension Forwarding Safety

> "A recipient MUST be able to parse the chunked transfer coding ... A recipient MUST ignore unrecognized chunk extensions."
>
> — RFC 9112, §7.1.1

**Level**: MUST
**Details**: The proxy MUST relay a chunked request body whose chunks carry chunk-extensions without misframing the message. Extensions MAY be dropped on egress.

**Testing strategy**:

- **White-box integration test** (`TestE6_RFC9112_ChunkExtensionsForwardedSafely`): chunked POST with `5;ext=foo\r\nhello\r\n0\r\n\r\n` → upstream receives the intact body `hello`.
- **Traceability**: RFC 9112 §7.1.1.

#### E8. Chunked Trailer Consistency

> "When a chunked message containing a non-empty trailer is received, the recipient MAY process the fields as if they were appended to the message's header section. ... A proxy MUST forward a non-empty trailer in a downstream message only if it advertised the trailer field names in the Trailer header field."
>
> — RFC 9112, §7.1.2

**Level**: MUST
**Details**: If the proxy advertises trailer fields via the `Trailer` response header, it MUST deliver them; if it strips trailers, it MUST also strip the `Trailer` advertisement so downstream recipients do not wait for trailers that will never arrive.

**Testing strategy**:

- **White-box integration test** (`TestE7_RFC9112_ChunkedResponseWithTrailerConsistent`): upstream emits a chunked response declaring `Trailer: X-Checksum` and supplies the trailer. Assert that whenever `Trailer` survives in the response headers, the corresponding trailer value is present in `resp.Trailer`.
- **Traceability**: RFC 9112 §7.1.2.

#### E9. Responses That End at the Header Section

> "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
>
> — RFC 9112, §6.3

**Level**: MUST
**Details**: The proxy forwards such a response without a body and without Transfer-Encoding. It keeps the Content-Length of a HEAD or 304 response, which describes the omitted body, and drops the one of a 204 (RFC 9110 §8.6).

**Testing strategy**:

- **White-box integration test**: `TestResponseWithoutBodyEndsAtHead` sends a response to HEAD, a 204 and a 304, with and without framing fields, on both routes and asserts that the next response on the client connection is read correctly. The `TestF2_*` tests cover the framing of 1xx responses.
- **Traceability**: RFC 9112 §6.3.

#### E10. Empty Line Before a Request

> "In the interest of robustness, a server that is expecting to receive and parse a request-line SHOULD ignore at least one empty line (CRLF) received prior to the request-line."
>
> — RFC 9112, §2.2

**Level**: SHOULD
**Details**: The proxy ignores one empty line before a request, on a new connection and between two requests. A second one is a malformed request.

**Testing strategy**:

- **White-box integration test**: `TestEmptyLineBeforeRequest` covers both routes; `TestEmptyLineOnlyConnection` covers a connection that sends nothing else.
- **Traceability**: RFC 9112 §2.2.

#### E11. Request and Response Line Endings

> "Although the line terminator for the start-line and fields is the sequence CRLF, a recipient MAY recognize a single LF as a line terminator and ignore any preceding CR."
>
> — RFC 9112, §2.2

**Level**: MUST for spnego-proxy
**Details**: A bare LF ending the request line, a field line or the empty line of a request gets 400 `http_request_error`, with no forwarding and a closed connection. One preceding empty CRLF remains allowed. On every interim and final response from the upstream proxy or a direct target, including responses to CONNECT, the proxy accepts CRLF and bare LF independently on the status line, each field line and the empty line. Every line sent to the client ends with CRLF. A bare CR is an error. Chunk-size lines, chunk terminators and tunnel bytes keep their existing handling.

**Testing strategy**:

- **Request line-ending test**: Send a request whose request line, field line or empty line ends with bare LF. Assert 400 and no forwarding.
- **Response line-ending test**: Return an interim and a final response using CRLF and bare LF independently on both routes. Assert the client receives CRLF line endings and the same field content.
- **Traceability**: RFC 9112 §2.2, RFC 9110 §7.6.

---

### Group F: Expect / 100-Continue Handling

#### F1. Forward Expect: 100-continue

> "A proxy MUST, if it knows the next-hop server complies with HTTP/1.1 or higher, or does not know the HTTP version of the next-hop server, forward the request, including the Expect header field."
>
> — RFC 9110, §10.1.1

**Level**: MUST
**Details**: If a client sends `Expect: 100-continue`, the proxy must forward the Expect header to the upstream (unless the upstream is known to be HTTP/1.0).

For plain HTTP on both upstream and `-noproxy` routes, the proxy reads responses while forwarding an `Expect: 100-continue` upload. It recognizes the `100-continue` token case-insensitively in comma-separated lists across all `Expect` field lines, ignoring surrounding whitespace. An HTTP/1.1 client can therefore receive `100 Continue` before sending its body. If the endpoint instead sends an early final response, the proxy relays it and closes the connection when the upload is incomplete.

**Testing strategy**:

- **White-box integration test**: Client sends `Expect: 100-continue`. Assert the upstream receives the `Expect` header.
- **Upload regression test**: `TestF2_ExpectContinueBeforeUpload` in [protocol_edge_cases_test.go](../internal/proxy/protocol_edge_cases_test.go) covers clients that wait for `100 Continue` before sending fixed-length or chunked bodies, comma-separated and repeated `Expect` fields, and early final rejection without an upload, on both routes.
- **Response handling**: See [F2](#f2-interim-responses).
- **Traceability**: RFC 9110 §10.1.1 ¶4.

#### F2. Interim responses

**Source**: RFC 9110 §15.2.

**Level**: MUST / MUST NOT
**Details**: For each request, the proxy keeps reading after every 1xx response until the final response arrives, except after `101 Switching Protocols`. It relays interim responses to HTTP/1.1 clients and suppresses them for HTTP/1.0 clients, regardless of whether the request includes `Expect`. Each relayed response carries the proxy's `Via` entry. The proxy never forwards `Upgrade`, so a 101 is a fault of the server (RFC 9110 §7.8): the client gets a 502 with `http_protocol_error`, and both connections close.

Relayed interim responses have no body and omit `Content-Length`, `Transfer-Encoding`, and `Trailer` headers. Header names and values are validated before serialization on both routes.

This behavior applies to plain HTTP and CONNECT through the upstream proxy, and to plain HTTP on the `-noproxy` direct path. Direct CONNECT establishes a TCP tunnel without reading an upstream HTTP response. On upstream CONNECT, interim responses do not establish or reject the tunnel; the subsequent final response determines the outcome. On persistent HTTP connections, reading through interim responses keeps each final response paired with its own request.

**Testing strategy**:

- **HTTP regression tests**: The `TestF2_*` tests in [protocol_edge_cases_test.go](../internal/proxy/protocol_edge_cases_test.go) cover ordered interim and final responses, version-dependent suppression, bodyless interim framing, and request/response alignment on both routes.
- **CONNECT regression test**: `TestD6D7_ConnectInterimResponsesBeforeFinal` in [connect_test.go](../internal/proxy/connect_test.go) covers 103 followed by success or rejection for HTTP/1.1 and HTTP/1.0 clients, including tunnel payload preservation.
- **Fuzz target**: `FuzzReadThroughInterim` in [response_fuzz_test.go](../internal/proxy/response_fuzz_test.go) checks interim sequences, that a 101 is refused, and unread bytes after the final response.
- **Traceability**: RFC 9110 §15.2; RFC 9112 §6.3.

---

### Group G: Max-Forwards Handling

#### G1. Max-Forwards for TRACE and OPTIONS

> "A proxy MUST, before forwarding a TRACE or OPTIONS request with a Max-Forwards value, decrement the value by 1. If the decremented value is zero (0), the proxy MUST NOT forward the request; instead, the proxy SHOULD generate a 200 (OK) response."
>
> — RFC 9110, §7.6.2

**Level**: MUST / SHOULD
**Details**: For TRACE and OPTIONS requests that include `Max-Forwards`, the proxy decrements the value and stops forwarding at zero. For OPTIONS a zero value gets a local 200. For a valid TRACE with zero value the proxy returns 200 with `Content-Type: message/http` and echoes the received request line, field lines and final empty line with their original octets, order, spacing, case and CRLF. It removes user information from the target URL. It omits each field whose name contains any of `auth`, `cookie`, `token`, `secret`, `password`, `session`, `key`, `jwt` or `signature`, ignoring ASCII case, together with any continuation lines. The field filter tests names only. The response has `Connection: close`, a recomputed `Content-Length`, and no `Allow`, `Via` or `Proxy-Status`. A received `Via` in the echoed request stays.

**Testing strategy**:

- **White-box integration test**: Send `OPTIONS * HTTP/1.1` with `Max-Forwards: 1`. Assert the proxy decrements to 0 and generates a 200 response itself.
- **Send with Max-Forwards: 2**: Assert the upstream receives `Max-Forwards: 1`.
- **TRACE reflection test**: Send a TRACE with `Max-Forwards: 0` and sensitive field names plus a retained field sharing a value. Assert the sensitive fields are absent and all other octets are echoed.
- **TRACE target test**: Send absolute URLs with and without user information, including an embedded `@`. Check that the proxy removes only the user information and its separator, preserving any `@` in the path or query.
- **Traceability**: RFC 9110 §7.6.2, RFC 9110 §9.3.8.

---

### Group H: Forwarded / X-Forwarded-* Headers

#### H1. Forwarded Header (RFC 7239)

> "The Forwarded HTTP header field is an OPTIONAL header field that, when used, contains a list of parameter-identifier pairs that disclose information that is altered or lost when a proxy is involved in the path of the request."
>
> — RFC 7239, §4

**Level**: MAY (optional but standardized)
**Details**: With `-forwarded`, the proxy appends a `Forwarded` header entry with these parameters and keeps earlier entries in order:

- `for=<client-ip>` — the client's IP address, obfuscated by default (§6.3)
- `by=<proxy-ip>` — the proxy's receiving interface, obfuscated by default (§5.1)
- `host=<original-host>` — the request target host
- `proto=<scheme>` — `http`

Syntax constraints:

- IPv6 addresses and `node:port` MUST be quoted (RFC 7239, §4)
- Obfuscated identifiers MUST have a leading underscore `_` (RFC 7239, §6.3)
- Obfuscated identifiers SHOULD be randomly generated per request (RFC 7239, §6.3)

**Testing strategy**:

- **White-box integration test**: Enable `-forwarded`. Assert the upstream receives a `Forwarded` entry with obfuscated identifiers.
- **Test IPv6 quoting**: Connect from an IPv6 address. Assert the `for` parameter is properly quoted.
- **Test obfuscation**: Assert identifiers are obfuscated and do not contain raw IP addresses.
- **Test chaining**: Send a request that already has a `Forwarded` header. Assert the proxy appends its entry after the earlier entries.
- **Traceability**: RFC 7239 §§4–6.

#### H2. X-Forwarded-For (De Facto)

**Level**: MAY (no RFC, de facto convention)
**Details**: On the upstream route with `-x-forwarded-for` enabled, the proxy appends the client address to `X-Forwarded-For`. It also sends exactly one `X-Forwarded-Proto` with value `http` and exactly one `X-Forwarded-Host` with the request target host including an explicit port. It replaces every earlier line of those two fields regardless of case. With the flag disabled, all three fields stay as they were after hop-by-hop removal. Direct connections keep their existing forwarding behaviour.

**Testing strategy**:

- **White-box integration test**: Enable `-x-forwarded-for`. Assert the upstream receives `X-Forwarded-For: <client-ip>`, one `X-Forwarded-Proto: http` and one `X-Forwarded-Host`.
- **Test chaining**: Send an existing `X-Forwarded-For: 1.2.3.4`, repeated `X-Forwarded-Proto: https` and `X-Forwarded-Host: old.example`. Assert the upstream gets `X-Forwarded-For: 1.2.3.4, <client-ip>`, one `X-Forwarded-Proto: http` and one `X-Forwarded-Host` for the request target.
- **Traceability**: RFC 9110 §7.6, de facto convention.

#### H3. X-Forwarded-Proto (De Facto)

**Level**: MAY
**Details**: With `-x-forwarded-for` enabled, the upstream route sends exactly one `X-Forwarded-Proto: http` and replaces all earlier lines regardless of case. With the flag disabled, earlier lines stay as they were after hop-by-hop removal.

**Testing strategy**:

- **White-box integration test**: Enable `-x-forwarded-for`. Assert the upstream receives one `X-Forwarded-Proto: http`.
- **Replacement test**: Send repeated `X-Forwarded-Proto` lines with mixed case. Assert only one line remains with value `http`.
- **Traceability**: De facto convention.

#### H4. X-Forwarded-Host (De Facto)

**Level**: MAY
**Details**: With `-x-forwarded-for` enabled, the upstream route sends exactly one `X-Forwarded-Host` with the host and explicit port of the request target and replaces all earlier lines regardless of case. With the flag disabled, earlier lines stay as they were after hop-by-hop removal.

**Testing strategy**:

- **White-box integration test**: Enable `-x-forwarded-for`. Send a request for `http://example.com:8080/path`. Assert the upstream receives one `X-Forwarded-Host: example.com:8080`.
- **Replacement test**: Send repeated `X-Forwarded-Host` lines with mixed case. Assert only one line remains.
- **Traceability**: De facto convention.

---

### Group I: Connection Management

#### I1. No Persistent Connection with HTTP/1.0 Clients

> "A proxy server MUST NOT maintain a persistent connection with an HTTP/1.0 client."
>
> — RFC 9112, §9.3

**Level**: MUST NOT
**Details**: If a client identifies as HTTP/1.0, the proxy must close the connection after the response. HTTP/1.0 does not support persistent connections by default (the `Connection: keep-alive` extension is non-standard and unreliable through proxies).

**Testing strategy**:

- **White-box integration test**: Send an HTTP/1.0 request. Assert the proxy closes the connection after the response.
- **Test HTTP/1.0 with Connection: keep-alive**: Assert the proxy still closes the connection (keep-alive is not reliable for HTTP/1.0 through proxies).
- **Traceability**: RFC 9112 §9.3.

#### I2. Honor Connection: close

> "A server that receives a 'close' connection option MUST initiate closure of the connection after it sends the final response to the request that contained the 'close'. The server MUST NOT process any further requests on that connection."
>
> — RFC 9112, §9.6

**Level**: MUST
**Details**: When a client sends `Connection: close`, the proxy must close the connection after sending the response.

**Testing strategy**:

- **White-box integration test**: Client sends a request with `Connection: close`. Assert the proxy closes the connection after the response.
- **Traceability**: RFC 9112 §9.6.

#### I4. No Transfer-Encoding to HTTP/1.0 Clients

> "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions)."
>
> — RFC 9112, §6.1

**Level**: MUST NOT
**Details**: The proxy decodes a chunked response for an HTTP/1.0 client, drops the trailer section and ends the body by closing the connection. If the chunked body is cut short, it resets the connection, so that the part does not look complete.

**Testing strategy**:

- **White-box integration test**: `TestHTTP10ClientGetsNoTransferEncoding` covers both routes, HEAD and a malformed chunk.
- **Traceability**: RFC 9112 §6.1.

#### I5. Transfer-Encoding in an HTTP/1.0 Response

> "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message."
>
> — RFC 9112, §6.1

**Level**: MUST
**Details**: The client gets a 502 with `http_protocol_error`, and both connections close.

**Testing strategy**:

- **White-box integration test**: `TestHTTP10TransferEncodingRefused` covers both routes.
- **Traceability**: RFC 9112 §6.1.

---

### Group J: Protocol Version and Upgrade

#### J1. Advertise HTTP/1.1

> "An HTTP intermediary that advertises conformance to HTTP/1.1 MUST advertise HTTP/1.1 in the responses it generates."
>
> — RFC 9112, §2.1 (paraphrased from version negotiation rules)

**Level**: MUST
**Details**: The proxy should use `HTTP/1.1` in its response status line, even when communicating with HTTP/1.0 clients, as long as it implements HTTP/1.1 correctly (especially chunked encoding). The same holds for a message it forwards: an intermediary sends its own version, not the one it received (RFC 9112 §2.3). `Via` names the received version.

**Testing strategy**:

- **White-box integration test**: Send an HTTP/1.0 request. Assert the proxy's own error responses (e.g., 502) use `HTTP/1.1` in the status line.
- **Forwarded responses**: `TestResponseCarriesOwnVersion` sends HTTP/1.0 responses on both routes.
- **Traceability**: RFC 9112 §2.1.

#### J2. Upgrade Header Handling

> "A proxy or gateway MUST NOT forward the Upgrade header field to the next inbound server unless the proxy or gateway supports the protocol indicated by the Upgrade header field."
>
> — RFC 9110, §7.8

**Level**: MUST NOT (unless supported)
**Details**: The proxy should strip the `Upgrade` header unless it can actually negotiate the protocol upgrade.

**Testing strategy**:

- **White-box integration test**: Client sends `Upgrade: websocket`. Assert the proxy strips it unless WebSocket tunneling is supported.
- **Traceability**: RFC 9110 §7.8.

---

### Group K: Security and Access Control

#### K1. Request Smuggling Prevention

> See Group E (E1, E2) for Transfer-Encoding/Content-Length handling.
>
> — RFC 9112, §11.2

**Level**: MUST
**Details**: Covered by E1 and E2. This is cross-referenced here for completeness. The proxy must rigorously handle message framing to prevent request smuggling.

#### K4. Per-request validation on persistent connections

> "A proxy MUST NOT forward a request without first determining whether the request is well-formed and whether its framing is unambiguous."
>
> — RFC 9112, §11.2 (in spirit; framing rules in §6 apply per request)

**Level**: MUST
**Details**: When a client sends HTTP requests on a persistent connection (HTTP/1.1 keep-alive), the proxy MUST parse and validate every request independently. Bytes pipelined behind a validated first request MUST NOT be raw-copied onto an already-authenticated upstream connection. They MUST be re-parsed and run through the full hop-by-hop sanitisation and per-request policy pipeline (Via loop, connect-ports, Max-Forwards, forwarding-header injection). A CONNECT after a direct exchange is processed afresh. It runs the authority, port and `-noproxy` checks and opens a new upstream connection. The previous plain HTTP connection never becomes a tunnel.

A local error on an HTTP/1.1 connection keeps it open only when the request was valid, not CONNECT, fully consumed, had no response bytes sent and was HTTP/1.1 without a `close` option while the proxy is serving. The `close` option is sent exactly when the proxy closes. Otherwise the proxy closes and processes no further request.

**Testing strategy**:

- **PoC reproduction**: `TestHandleClientRejectsSmuggledRequest` — client pipelines a forbidden CONNECT behind a valid GET; assert upstream receives only the GET.
- **Header stripping**: `TestRFC4559_ConnectionBoundAuthSingleTokenAcquisition` — pipelined request with attacker `Proxy-Authorization` is stripped; SPNEGO token acquired once.
- **Host binding and rerouting**: `TestHandleDirectHTTPReroutesSecondHost` checks both direct and upstream routing and asserts that the second request never reaches the first target.
- **CONNECT smuggle**: `TestDirectConnectAfterGet`.
- **Loop exit signals**: `TestHandleClientConnectionCloseTerminatesLoop`, `TestI2_RFC9112_RequestConnectionCloseTerminatesKeepAliveLoop`, `TestI1I2_ConnectionClosedAfterResponse`.
- **Traceability**: RFC 9112 §11.2, RFC 9112 §9.3, RFC 4559 §5, RFC 9110 §11.7.1.

#### K2. CONNECT Port Restriction

> See D4 above.
>
> — RFC 9110, §9.3.6

#### K3. Proxy-Connection Stripping

**Level**: MUST (de facto requirement; never forward non-standard hop-by-hop headers)
**Details**: The non-standard `Proxy-Connection` header was introduced by Netscape and is sometimes sent by older clients. It must not be forwarded as it can confuse upstream servers and other intermediaries.

Per RFC 9113, §8.2.2: "intermediaries SHOULD also remove other connection-specific header fields, such as Keep-Alive, Proxy-Connection, Transfer-Encoding, and Upgrade."

**Testing strategy**:

- **White-box integration test**: Client sends `Proxy-Connection: keep-alive`. Assert it does not appear in the request forwarded to upstream.
- **Traceability**: RFC 9113 §8.2.2, de facto best practice.

---

### Group L: Error Response Generation

#### L1. 502 Bad Gateway for Upstream Failures

> "If the response received by a proxy is invalid or cannot be forwarded, the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway) response to the client."
>
> — RFC 9112, §6.1

**Level**: MUST
**Details**: A malformed or unusable upstream response, an upstream connection refusal or loss or a TLS failure gets 502 with the matching `Proxy-Status` error. Examples are `dns_error`, `destination_ip_unroutable`, `connection_refused`, `connection_terminated`, `http_protocol_error`, `tls_alert_received`, `tls_certificate_error` and `tls_protocol_error`. The proxy closes the upstream connection and discards the unusable response. For a direct target, the error message and advice name the target.

**Testing strategy**:

- **White-box integration test**: Mock upstream that closes the connection immediately. Assert the proxy returns 502 with `connection_terminated`.
- **Test with malformed response**: Mock upstream sends invalid HTTP. Assert 502 with `http_protocol_error`.
- **Traceability**: RFC 9112 §6.1, RFC 9209 §2.3.

#### L2. 504 Gateway Timeout for Upstream Timeouts

**Level**: SHOULD (implied by HTTP status code semantics)
**Details**: A timeout waiting for the upstream proxy or direct target gets 504 with a specific `Proxy-Status` type. A name lookup timeout gives `dns_timeout`. A connection attempt timeout gives `connection_timeout`. A wait for the next response bytes gives `connection_read_timeout`. A write that the upstream transport does not accept gives `connection_write_timeout`. A tunnel setup limit gives the type for the step that is waiting, as listed in the README. A full proxy gives 503 with `proxy_internal_response`.

**Testing strategy**:

- **White-box integration test**: Set a very short dial timeout. Mock upstream that delays beyond it. Assert the proxy returns 504 with `connection_timeout`.
- **Response timeout test**: Delay the response beyond `-response-timeout`. Assert 504 with `connection_read_timeout`.
- **Traceability**: RFC 9110 §15.6.5, RFC 9209 §2.3.

---

### Group M: HTTP/2 and HTTP/3 Considerations

#### M1. HTTP/2 Connection-Specific Header Removal

> "An intermediary transforming an HTTP/1.x message to HTTP/2 MUST remove connection-specific header fields as discussed in Section 7.6.1 of [HTTP], or their messages will be treated by other HTTP/3 endpoints as malformed."
>
> — RFC 9113, §8.2.2

**Level**: MUST (when doing HTTP/1.x to HTTP/2 translation)
**Details**: Not currently applicable since spnego-proxy operates at TCP level with HTTP/1.x only. Becomes relevant if HTTP/2 support is added.

#### M2. HTTP/2 CONNECT Pseudo-Header Requirements

> "In HTTP/2, the CONNECT method: the :method pseudo-header field is set to CONNECT; the :scheme and :path pseudo-header fields MUST be omitted; the :authority pseudo-header field contains the host and port to connect to."
>
> — RFC 9113, §8.5

**Level**: MUST (when implementing HTTP/2)
**Details**: Not currently applicable. Relevant if HTTP/2 client-facing or upstream support is added.

#### M3. HTTP/3 Support

**Level**: N/A currently
**Details**: HTTP/3 uses QUIC (UDP) transport. spnego-proxy uses TCP. HTTP/3 support would require a fundamentally different transport layer. This is included for completeness.

---

### Group N: Early Data (0-RTT)

#### N1. Early-Data Header for Intermediaries

> "An intermediary that forwards a request prior to the completion of the TLS handshake with its client MUST send it with the Early-Data header field set to '1'."
>
> — RFC 8470, §5.1

**Level**: MUST (when forwarding early data)
**Details**: If spnego-proxy accepts TLS connections and forwards requests received during 0-RTT, it must add `Early-Data: 1`. Not currently applicable (spnego-proxy listens on plain TCP).

#### N2. Must Not Remove Early-Data Header

> "An intermediary MUST NOT remove this header field if it is present in a request."
>
> — RFC 8470, §5.1

**Level**: MUST NOT
**Details**: Even without TLS support, the proxy must pass through an `Early-Data` header if present.

**Testing strategy**:

- **White-box integration test**: Client sends `Early-Data: 1`. Assert the upstream receives it unchanged.
- **Traceability**: RFC 8470 §5.1.

---

## 3. Requirements Grouped by Current Applicability

### Tier 1: Immediately Applicable (HTTP/1.1, forward proxy, current architecture)

| ID | Requirement | Level |
| ---- | ------------- | ------- |
| A1 | Via header — append on forwarded messages | MUST |
| A2 | Via header — loop detection | SHOULD |
| B1 | Connection header — remove hop-by-hop headers | MUST |
| B2 | Proxy-Authorization — consume, don't forward client's | MUST NOT forward |
| B3 | Proxy-Authenticate — don't forward upstream's challenges | MUST NOT forward |
| C1 | Preserve header field order | MUST NOT reorder |
| C2 | Forward unrecognized headers | MUST |
| C3 | Host header regeneration from request-target | MUST |
| C4 | Preserve request-target path and query | MUST NOT modify |
| C5 | Pass through Authorization header unmodified | MUST NOT modify |
| C6 | Remove whitespace between header name and colon | MUST |
| C7 | No-transform content integrity | MUST NOT transform |
| C8 | Exactly one valid Host field | MUST |
| C10 | Add Date to a response without one | MUST |
| D1 | CONNECT tunnel establishment | Implemented |
| D2 | CONNECT tunnel closure / data draining | MUST |
| D3 | No Transfer-Encoding in CONNECT 2xx | MUST NOT |
| D4 | CONNECT port restriction | SHOULD |
| D5 | Close connection on CONNECT rejection | MUST |
| D6 | Wait for 2xx before forwarding CONNECT payload | MUST |
| D7 | No 2xx without established upstream connection | MUST NOT |
| E1 | TE/CL conflict resolution | MUST |
| E2 | Invalid Content-Length → 502 | MUST |
| E3 | obs-fold handling | MUST |
| E4 | Non-chunked Transfer-Encoding on request → 400 | MUST |
| E5 | Request-side Content-Length anomalies → 400 | MUST |
| E6 | Control octets in upstream response headers → 502 | MUST |
| E7 | Chunk-extensions forwarded without misframing | MUST |
| E8 | Chunked trailer consistency | MUST |
| E9 | Responses to HEAD, 204 and 304 end at the header section | MUST |
| E10 | Ignore one empty line before a request | SHOULD |
| F1 | Forward Expect: 100-continue | MUST |
| F2 | [Interim responses](#f2-interim-responses) | MUST / MUST NOT |
| G1 | Max-Forwards for TRACE/OPTIONS | MUST |
| I1 | No persistent connection with HTTP/1.0 clients | MUST NOT |
| I2 | Honor Connection: close | MUST |
| I4 | No Transfer-Encoding to HTTP/1.0 clients | MUST NOT |
| I5 | HTTP/1.0 response with Transfer-Encoding is faulty | MUST |
| J1 | Advertise HTTP/1.1 | MUST |
| J2 | Strip Upgrade unless supported | MUST NOT forward |
| K3 | Strip Proxy-Connection | SHOULD |
| L1 | 502 for upstream failures | MUST |
| L2 | 504 for upstream timeouts | SHOULD |
| N2 | Preserve Early-Data header | MUST NOT remove |

### Tier 2: Valuable Additions (optional but high value)

| ID | Requirement | Level |
| ---- | ------------- | ------- |
| A3 | Proxy-Status error reporting | MAY |
| H1 | Forwarded header (RFC 7239) | MAY |
| H2 | X-Forwarded-For | MAY |
| H3 | X-Forwarded-Proto | MAY |
| H4 | X-Forwarded-Host | MAY |

### Tier 3: Future / Not Applicable Yet

| ID | Requirement | Level |
| ---- | ------------- | ------- |
| M1 | HTTP/2 connection-specific header removal | MUST (when HTTP/2) |
| M2 | HTTP/2 CONNECT pseudo-headers | MUST (when HTTP/2) |
| M3 | HTTP/3 support | N/A |
| N1 | Early-Data header injection | MUST (when TLS) |

---

## 4. Recommended Implementation Order

Ordered by value: correctness/security requirements first, then observability, then optional features.

### Phase 1: Test Infrastructure Foundation

**Prerequisite**: Create a shared white-box integration test harness that can:

- Start spnego-proxy with a mock `TokenProvider`
- Start a programmable mock upstream proxy that can echo headers, delay, return errors, etc.
- Capture requests arriving at the upstream
- Assert on both client-received responses and upstream-received requests

This harness will be reused by all subsequent requirement implementations and iteratively improved.

### Phase 2: Correctness — Hop-by-Hop Header Hygiene (Security-Critical)

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 1 | B1 | Connection header / hop-by-hop removal | **Security**: prevents request smuggling, hop-by-hop header leakage; most fundamental proxy requirement |
| 2 | B2 | Consume client Proxy-Authorization | **Security**: prevents credential leakage to upstream |
| 3 | K3 | Strip Proxy-Connection | **Security**: prevents confusion with non-standard hop-by-hop header |
| 4 | J2 | Strip Upgrade unless supported | **Security**: prevents protocol confusion |
| 5 | E1 | TE/CL conflict → remove CL | **Security**: prevents request smuggling |
| 6 | E2 | Invalid CL → 502 | **Security**: prevents message framing attacks |

### Phase 3: Correctness — Proxy Identity and Error Handling

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 7 | A1 | Via header | **Compliance**: MUST-level RFC 9110 requirement; enables loop detection |
| 8 | A2 | Via loop detection | **Reliability**: prevents infinite proxy loops |
| 9 | L1 | 502 for upstream failures | **Compliance**: proper error status codes |
| 10 | L2 | 504 for timeouts | **Compliance**: distinguishes timeout from failure |
| 11 | D3 | No TE in CONNECT 2xx | **Compliance**: MUST NOT violation is easy to fix |
| 12 | J1 | Advertise HTTP/1.1 | **Compliance**: version advertisement |

### Phase 4: Correctness — Request Forwarding Fidelity

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 13 | C1 | Preserve header order | **Correctness**: MUST NOT reorder |
| 14 | C2 | Forward unrecognized headers | **Correctness**: MUST forward (likely already works, needs test) |
| 15 | C3 | Host header regeneration from request-target | **Correctness**: MUST regenerate from URI |
| 16 | C4 | Preserve request-target path and query | **Correctness**: MUST NOT modify |
| 17 | C5 | Pass through Authorization header | **Correctness**: MUST NOT modify end-to-end auth |
| 18 | C6 | Remove whitespace before colon in responses | **Correctness**: MUST normalize |
| 19 | C7 | No-transform content integrity | **Correctness**: MUST NOT transform with no-transform |
| 20 | B3 | Don't forward Proxy-Authenticate | **Correctness**: consume upstream auth challenges |
| 21 | E3 | obs-fold handling | **Correctness**: MUST handle legacy headers |

### Phase 5: Correctness — CONNECT Hardening

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 22 | D5 | Close connection on CONNECT rejection | **Security**: MUST close to prevent smuggling |
| 23 | D6 | Wait for 2xx before forwarding CONNECT payload | **Security**: MUST prevent premature forwarding |
| 24 | D7 | No 2xx without established upstream connection | **Correctness**: MUST NOT send premature 200 |
| 25 | D2 | CONNECT data draining on close | **Correctness**: normal end and cut resets follow the tunnel rules |
| 26 | D4 | CONNECT port restriction | **Security**: SHOULD restrict |

### Phase 6: Correctness — Protocol Edge Cases

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 27 | F1 | Forward Expect: 100-continue | **Correctness**: prevents client hangs |
| 28 | F2 | [Interim responses](#f2-interim-responses) | **Correctness**: version-dependent behavior |
| 29 | G1 | Max-Forwards for TRACE/OPTIONS | **Correctness**: MUST decrement |
| 30 | I1 | No persistent connection with HTTP/1.0 | **Correctness**: MUST NOT maintain |
| 31 | I2 | Honor Connection: close | **Correctness**: MUST close when requested |
| 32 | N2 | Preserve Early-Data header | **Correctness**: MUST NOT remove |

### Phase 7: Observability — Proxy-Status

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 33 | A3 | Proxy-Status header | **Observability**: structured error reporting aids debugging |

### Phase 8: Client Identity Forwarding

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 34 | H1 | Forwarded header (RFC 7239) | **Observability**: standardized client identity |
| 35 | H2 | X-Forwarded-For | **Compatibility**: widely expected de facto header |
| 36 | H3 | X-Forwarded-Proto | **Compatibility**: scheme preservation |
| 37 | H4 | X-Forwarded-Host | **Compatibility**: host preservation |

### Phase 9: Future — HTTP/2 and HTTP/3

| Priority | ID | Requirement | Rationale |
| ---------- | ----- | ------------- | ----------- |
| 38 | M1 | HTTP/2 header cleanup | **Future**: when HTTP/2 support is added |
| 39 | M2 | HTTP/2 CONNECT | **Future**: when HTTP/2 support is added |
| 40 | M3 | HTTP/3 support | **Future**: requires QUIC transport |
| 41 | N1 | Early-Data injection | **Future**: when TLS listener is added |

---

## 5. Testing Strategy Overview

### Shared Test Harness Design

The test harness should support:

```text
Client <--TCP--> spnego-proxy <--TCP--> Mock Upstream Proxy
```

**Components**:

1. **MockUpstreamProxy**: A programmable HTTP server that:
   - Records all received requests (headers, body, method, URI)
   - Returns configurable responses (status, headers, body, delays)
   - Can simulate errors (close connection, send malformed responses, delay indefinitely)
   - Can require Negotiate auth (return 407 then accept)

2. **ProxyUnderTest**: spnego-proxy started with:
   - A mock `TokenProvider` (returns a fixed token)
   - Configurable flags (debug, timeouts, etc.)
   - Listening on a dynamic port

3. **TestClient**: Makes HTTP requests through the proxy and captures responses.

4. **Assertions**: Helper functions to:
   - Assert a header is present/absent in upstream-received requests
   - Assert header order
   - Assert response status codes
   - Assert `Via`, `Forwarded`, `Proxy-Status` field syntax

### Test Naming Convention

Tests should be named to trace back to the standard:

```text
TestRFC9110_7_6_3_ViaHeaderAppended
TestRFC9110_7_6_1_HopByHopHeadersRemoved
TestRFC9112_6_1_TECLConflictRemovesCL
TestRFC9209_ProxyStatusOnUpstreamTimeout
TestRFC7239_ForwardedHeaderObfuscation
```

### Iterative Test Infrastructure

The test harness itself can be built incrementally:

- **Phase 1**: Basic request echo + header capture (sufficient for Groups B, C)
- **Phase 2**: Error simulation (sufficient for Groups E, K)
- **Phase 3**: Configurable response generation (sufficient for Groups D, F)
- **Phase 4**: Protocol version handling (sufficient for Groups G, I)

---

## 6. Version Differences Summary

| Requirement | HTTP/1.0 | HTTP/1.1 | HTTP/2 | HTTP/3 |
| --- | --- | --- | --- | --- |
| Via header | MUST | MUST | MUST | MUST |
| Connection header removal | MUST | MUST | N/A (no Connection in H2/H3) | N/A |
| Proxy-Connection removal | SHOULD | SHOULD | MUST (malformed if present) | MUST |
| Transfer-Encoding handling | N/A (no chunked) | MUST | N/A (frames handle framing) | N/A |
| CONNECT method | Supported | Supported | Extended CONNECT (§8.5) | Extended CONNECT |
| Forwarded header | MAY | MAY | MAY | MAY |
| Proxy-Status | MAY | MAY | MAY | MAY |
| Expect: 100-continue | Ignore | MUST forward | N/A (H2 flow control) | N/A |
| Max-Forwards | MUST | MUST | MUST | MUST |
| Upgrade header | Strip | Strip unless supported | N/A (no Upgrade in H2) | N/A |

---

## References

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)
- [RFC 9114 — HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html)
- [RFC 9209 — Proxy-Status Header](https://www.rfc-editor.org/rfc/rfc9209.html)
- [RFC 9111 — HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111.html)
- [RFC 7239 — Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239.html)
- [RFC 4559 — SPNEGO-based HTTP Authentication](https://www.rfc-editor.org/rfc/rfc4559.html)
- [RFC 8470 — Using Early Data in HTTP](https://www.rfc-editor.org/rfc/rfc8470.html)
- [Mark Nottingham — "What Proxies Must Do"](https://www.mnot.net/blog/2011/07/11/what_proxies_must_do)
