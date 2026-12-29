// The answers that the proxy makes itself. The texts are a part of the contract.
import std;
namespace answer;

// Why an exchange cannot go on.
enum Cause {
    None,
    ClientGone,         // nobody is left to answer
    Malformed, HeadLate, TargetLong, HeadLong, CodingUnknown,
    PortDenied, AddressDenied, Full, Stopping,
    Loop,
    DnsError, DnsTimeout, ConnectRefused, ConnectTimeout, NoRoute,
    TlsAlert, TlsCertificate, TlsProtocol,
    Terminated, BadLength, BadField, BadResponse, ReadTimeout, WriteTimeout, AnswerTimeout,
    Challenged, TokenTimeout,
    Credentials, NegotiationFinal, Negotiation, BreakerOpen, TokenOther,
}

struct Text { status: i64, error: u8[..32], message: u8[..160], action: u8[..256] }

let UNLUCKY = "This may indicate a misconfigured upstream proxy. Contact the upstream proxy administrator.";
let WELL_FORMED = "Verify the client is sending a well-formed HTTP request to the proxy.";
let LONGER = "The upstream proxy may be overloaded. Retry the request later or raise the time limit of the proxy.";
let KDC = "Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable.";

fn text(c: Cause) -> Text {
    match c {
        Malformed => Text { 400, "http_request_error", "The proxy could not read or parse the HTTP request.", WELL_FORMED },
        HeadLate => Text { 408, "http_request_error", "The client did not send a whole request head in time.",
                           "Send the whole request head at once, or raise -read-timeout." },
        TargetLong => Text { 414, "http_request_error", "The request line is longer than the proxy accepts.",
                             "Shorten the request target." },
        HeadLong => Text { 431, "http_request_error", "The request head is longer than the proxy accepts.",
                           "Remove or shorten request header fields." },
        CodingUnknown => Text { 501, "http_request_error", "The request has a transfer coding that the proxy does not support.",
                                "Send the request body with a Content-Length or with the chunked coding alone." },
        PortDenied => Text { 403, "http_request_denied", "CONNECT to the requested port is not allowed.",
                             "The proxy restricts CONNECT tunneling to specific ports. Contact the proxy administrator." },
        AddressDenied => Text { 403, "http_request_denied", "Client IP is not in the allowlist.",
                                "Contact the proxy administrator to add your IP to the -allowed-ips list." },
        Full => Text { 503, "proxy_internal_response", "The proxy serves as many client connections as it may.",
                       "Retry later, or raise -max-conns." },
        Stopping => Text { 503, "proxy_internal_response", "The proxy is shutting down.", "Retry later." },
        Loop => Text { 502, "proxy_loop_detected",
                       "A routing loop was detected: the request has already passed through this proxy instance.",
                       "Check the proxy chain configuration for circular routing. The Via header in the request contains this proxy's identity." },
        DnsError => Text { 502, "dns_error", "The proxy could not resolve the upstream proxy host name.",
                           "Verify the upstream proxy host name and the DNS configuration of this host." },
        DnsTimeout => Text { 504, "dns_timeout", "The proxy timed out resolving the upstream proxy host name.",
                             "Verify the DNS configuration of this host and network connectivity to the DNS resolver." },
        ConnectRefused => Text { 502, "connection_refused", "The upstream proxy refused the connection.",
                                 "Verify the upstream proxy is running and listening on the configured address. Check firewall rules and network connectivity." },
        ConnectTimeout => Text { 504, "connection_timeout", "The proxy timed out connecting to the upstream proxy.",
                                 "Verify the upstream proxy address and that it is reachable from this host. Check for network connectivity issues or firewall rules." },
        NoRoute => Text { 502, "destination_ip_unroutable", "The proxy could not reach the upstream proxy address because there is no route.",
                          "Verify the upstream proxy address and the network routes of this host." },
        TlsAlert => Text { 502, "tls_alert_received", "The upstream proxy sent a TLS alert.",
                           "Check the upstream proxy's TLS configuration and certificate. Verify that it accepts TLS 1.2 or later from this proxy." },
        TlsCertificate => Text { 502, "tls_certificate_error", "The proxy rejected the upstream proxy's TLS certificate.",
                                 "Verify that the upstream proxy certificate is valid and issued for the configured host. Check -upstream-ca or the system trust store." },
        TlsProtocol => Text { 502, "tls_protocol_error", "TLS negotiation with the upstream proxy failed.",
                              "Verify that the upstream proxy speaks TLS 1.2 or later on this port and that -upstream-tls is configured for it." },
        Terminated => Text { 502, "connection_terminated", "The connection to the upstream proxy was lost while relaying the request.",
                             "The upstream proxy may have closed the connection unexpectedly. Retry the request." },
        BadLength => Text { 502, "http_protocol_error", "The upstream proxy sent a response with an invalid Content-Length header.",
                            "This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator." },
        BadField => Text { 502, "http_protocol_error", "The upstream proxy sent a response with a malformed header field.",
                           "This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator." },
        BadResponse => Text { 502, "http_protocol_error", "The upstream proxy sent a response that could not be parsed as valid HTTP.", UNLUCKY },
        ReadTimeout => Text { 504, "connection_read_timeout", "The proxy timed out waiting for a response.",
                              "Retry the request. If the server is known to be slow to answer, raise -response-timeout." },
        WriteTimeout => Text { 504, "connection_write_timeout", "The upstream proxy did not take the request in time.", LONGER },
        AnswerTimeout => Text { 504, "http_response_timeout", "The upstream proxy did not complete its answer in time.", LONGER },
        Challenged => Text { 502, "proxy_internal_error", "The upstream proxy rejected this proxy's Kerberos authentication.",
                             "Check that this account may use the upstream proxy and that -spn names its Kerberos service. The upstream answered 407." },
        TokenTimeout => Text { 504, "proxy_internal_error", "The proxy did not obtain a SPNEGO authentication token in time.", KDC },
        Credentials => Text { 500, "proxy_configuration_error", "Kerberos credentials are expired or unavailable.",
                              "Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status." },
        NegotiationFinal => Text { 500, "proxy_configuration_error", "SPNEGO negotiation with the KDC failed.", KDC },
        Negotiation => Text { 503, "proxy_internal_error", "SPNEGO negotiation with the KDC failed.", KDC },
        BreakerOpen => Text { 503, "proxy_internal_error",
                              "Token acquisition is temporarily disabled after repeated failures (circuit breaker open).",
                              "The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status." },
        TokenOther => Text { 503, "proxy_internal_error", "The proxy failed to acquire a SPNEGO authentication token.",
                             "Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one." },
        None, ClientGone => Text { 500, "proxy_internal_error", "", "" },
    }
}

fn reason(status: i64) -> const u8[:] {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        414 => "URI Too Long",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn replaced(out: u8[>..]&, s: const u8[:], direct: bool) {
    if direct { format_replaced(out, s, "upstream proxy", "target"); } else { out.append(s); }
}

// The error names a target on the direct route, except for a wrong Content-Length.
fn write(out: u8[>..]&, c: Cause, direct: bool, head_only: bool, close: bool, retry_after: i64) {
    let t = text(c);
    let to_target = direct && c != Cause.BadLength;
    var body: u8[>..] = [];
    format(body, "spnego-proxy error: ", t.error, "\n\n");
    replaced(body, t.message, to_target);
    body.append("\n\nSuggested action: ");
    replaced(body, t.action, to_target);
    body.push('\n');
    format(out, "HTTP/1.1 ", t.status, " ", reason(t.status), "\r\n");
    if close { out.append("Connection: close\r\n"); }
    format(out, "Content-Length: ", body.len, "\r\nContent-Type: text/plain; charset=utf-8\r\n",
           "Proxy-Status: spnego-proxy; error=", t.error);
    if c == Cause.Challenged { out.append("; received-status=407"); }
    out.append("\r\n");
    if retry_after > 0 { format(out, "Retry-After: ", retry_after, "\r\n"); }
    out.append("\r\n");
    if !head_only { out.append(body); }
}
