//! The errors this proxy answers with, and the one format they share.

use crate::auth::AuthError;

/// A response made by the proxy itself. Each one maps to a status, an RFC 9209 `Proxy-Status`
/// error token, a message and a suggested action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyError {
    ConnectionTimeout,
    ConnectionRefused,
    ConnectionTerminated,
    ResponseTimeout,
    TokenAcquisition,
    CredentialFailure,
    NegotiationFailure,
    BreakerOpen,
    AuthenticationRejected,
    BadRequest,
    LoopDetected,
    InvalidContentLength,
    MalformedResponseHeader,
    UnparseableResponse,
    ForbiddenPort,
    ClientDenied,
    MismatchedTarget,
}

impl ProxyError {
    pub fn status(self) -> (u16, &'static str) {
        match self {
            Self::ConnectionTimeout | Self::ResponseTimeout => (504, "Gateway Timeout"),
            Self::BadRequest | Self::MismatchedTarget => (400, "Bad Request"),
            Self::ForbiddenPort | Self::ClientDenied => (403, "Forbidden"),
            _ => (502, "Bad Gateway"),
        }
    }

    /// The RFC 9209 error type.
    pub fn token(self) -> &'static str {
        match self {
            Self::ConnectionTimeout => "connection_timeout",
            Self::ConnectionRefused => "connection_refused",
            Self::ConnectionTerminated => "connection_terminated",
            Self::ResponseTimeout => "connection_read_timeout",
            Self::TokenAcquisition
            | Self::CredentialFailure
            | Self::NegotiationFailure
            | Self::BreakerOpen
            | Self::AuthenticationRejected => "proxy_internal_error",
            Self::BadRequest => "http_request_error",
            Self::LoopDetected => "proxy_loop_detected",
            Self::InvalidContentLength
            | Self::MalformedResponseHeader
            | Self::UnparseableResponse => "http_protocol_error",
            Self::ForbiddenPort | Self::ClientDenied | Self::MismatchedTarget => {
                "http_request_denied"
            }
        }
    }

    fn text(self) -> (&'static str, &'static str) {
        match self {
            Self::ConnectionTimeout => (
                "The proxy timed out connecting to the upstream proxy.",
                "Verify the upstream proxy address and that it is reachable from this host. Check for network connectivity issues or firewall rules.",
            ),
            Self::ConnectionRefused => (
                "The upstream proxy refused the connection.",
                "Verify the upstream proxy is running and listening on the configured address. Check firewall rules and network connectivity.",
            ),
            Self::ConnectionTerminated => (
                "The connection to the upstream proxy was lost while relaying the request.",
                "The upstream proxy may have closed the connection unexpectedly. Retry the request.",
            ),
            Self::ResponseTimeout => (
                "The proxy timed out waiting for a response.",
                "Retry the request. If the server is known to be slow to answer, raise -response-timeout.",
            ),
            Self::TokenAcquisition => (
                "The proxy failed to acquire a SPNEGO authentication token.",
                "Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one.",
            ),
            Self::CredentialFailure => (
                "Kerberos credentials are expired or unavailable.",
                "Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status.",
            ),
            Self::NegotiationFailure => (
                "SPNEGO negotiation with the KDC failed.",
                "Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable.",
            ),
            Self::BreakerOpen => (
                "Token acquisition is temporarily disabled after repeated failures (circuit breaker open).",
                "The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status.",
            ),
            Self::AuthenticationRejected => (
                "The upstream proxy rejected this proxy's Kerberos authentication.",
                "Check that this account may use the upstream proxy and that -spn names its Kerberos service. The upstream answered 407.",
            ),
            Self::BadRequest => (
                "The proxy could not read or parse the HTTP request.",
                "Verify the client is sending a well-formed HTTP request to the proxy.",
            ),
            Self::LoopDetected => (
                "A routing loop was detected: the request has already passed through this proxy instance.",
                "Check the proxy chain configuration for circular routing. The Via header in the request contains this proxy's identity.",
            ),
            Self::InvalidContentLength => (
                "The upstream proxy sent a response with an invalid Content-Length header.",
                "This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator.",
            ),
            Self::MalformedResponseHeader => (
                "The upstream proxy sent a response containing a header field with a malformed name or a forbidden control character in its value.",
                "This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator.",
            ),
            Self::UnparseableResponse => (
                "The upstream proxy sent a response that could not be parsed as valid HTTP.",
                "This may indicate a misconfigured upstream proxy. Contact the upstream proxy administrator.",
            ),
            Self::ForbiddenPort => (
                "CONNECT to the requested port is not allowed.",
                "The proxy restricts CONNECT tunneling to specific ports. Contact the proxy administrator.",
            ),
            Self::ClientDenied => (
                "Client IP is not in the allowlist.",
                "Contact the proxy administrator to add your IP to the -allowed-ips list.",
            ),
            Self::MismatchedTarget => (
                "Pipelined request is incompatible with the existing direct connection.",
                "Open a new connection to the proxy and retry.",
            ),
        }
    }

    /// The whole response. `with_body` is false for HEAD, whose answers never carry a body.
    pub fn response(self, with_body: bool) -> String {
        let (code, reason) = self.status();
        let token = self.token();
        let (message, action) = self.text();
        let body =
            format!("spnego-proxy error: {token}\n\n{message}\n\nSuggested action: {action}\n");
        let detail = if self == Self::AuthenticationRejected {
            "; received-status=407"
        } else {
            ""
        };
        format!(
            "HTTP/1.1 {code} {reason}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Proxy-Status: spnego-proxy; error={token}{detail}\r\n\r\n{}",
            body.len(),
            if with_body { &body } else { "" },
        )
    }
}

impl From<&AuthError> for ProxyError {
    fn from(error: &AuthError) -> Self {
        match error {
            AuthError::Credential(_) => Self::CredentialFailure,
            AuthError::Negotiation(_) => Self::NegotiationFailure,
            AuthError::BreakerOpen { .. } => Self::BreakerOpen,
            AuthError::Other(_) => Self::TokenAcquisition,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_errors_map_to_distinct_502_bodies() {
        let cases = [
            (
                AuthError::Other("x".into()),
                "failed to acquire a SPNEGO authentication token",
                225,
            ),
            (
                AuthError::Credential("x".into()),
                "Kerberos credentials are expired or unavailable",
                221,
            ),
            (
                AuthError::Negotiation("x".into()),
                "SPNEGO negotiation with the KDC failed",
                209,
            ),
            (
                AuthError::BreakerOpen { threshold: 3 },
                "Token acquisition is temporarily disabled",
                288,
            ),
        ];
        for (error, message, length) in cases {
            let response = ProxyError::from(&error).response(true);
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{head}");
            assert!(
                head.ends_with("\r\nProxy-Status: spnego-proxy; error=proxy_internal_error"),
                "{head}"
            );
            assert!(
                head.contains(&format!("\r\nContent-Length: {length}\r\n")),
                "{head}"
            );
            assert_eq!(body.len(), length);
            assert!(body.contains(message), "{body}");
        }
    }

    #[test]
    fn an_answer_to_head_has_the_length_but_no_body() {
        let response = ProxyError::ConnectionRefused.response(false);
        assert!(response.contains("Content-Length: 227\r\n"));
        assert!(response.ends_with("\r\n\r\n"));
    }

    #[test]
    fn a_rejected_login_names_the_status_it_got() {
        let response = ProxyError::AuthenticationRejected.response(true);
        assert!(response.contains(
            "Proxy-Status: spnego-proxy; error=proxy_internal_error; received-status=407\r\n"
        ));
        assert!(response.contains("Content-Length: 247\r\n"));
    }
}
