package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// proxyError describes a structured error response that the proxy sends to
// clients. Each field maps to part of the human-readable body format:
//
//	spnego-proxy error: <errorType>
//
//	<message>
//
//	Suggested action: <action>
type proxyError struct {
	statusCode int    // HTTP status code (e.g. 502, 504)
	errorType  string // RFC 9209 Proxy-Status token
	message    string // human-readable description
	action     string // suggested remediation

	// receivedStatus is the upstream status code behind this error, reported in
	// the RFC 9209 §2.3.4 received-status parameter. 0 omits the parameter.
	retryAt        time.Time
	receivedStatus int
}

// proxyStatus renders the Proxy-Status field value (RFC 9209, with RFC 8941
// Structured Fields syntax).
func (e *proxyError) proxyStatus() string {
	if e.receivedStatus == 0 {
		return proxyStatusPrefix + e.errorType
	}
	return fmt.Sprintf("%s%s; received-status=%d", proxyStatusPrefix, e.errorType, e.receivedStatus)
}

// body renders the structured plain-text response body.
func (e *proxyError) body() string {
	if e.action == "" {
		return fmt.Sprintf("spnego-proxy error: %s\n\n%s\n", e.errorType, e.message)
	}
	return fmt.Sprintf("spnego-proxy error: %s\n\n%s\n\nSuggested action: %s\n", e.errorType, e.message, e.action)
}

// RFC 9209 Proxy-Status error type tokens.
const (
	errorTypeConnectionTimeout     = "connection_timeout"
	errorTypeConnectionReadTimeout = "connection_read_timeout"
	errorTypeConnectionRefused     = "connection_refused"
	errorTypeConnectionTerminated  = "connection_terminated"
	errorTypeProxyInternalError    = "proxy_internal_error"
	errorTypeHTTPRequestError      = "http_request_error"
	errorTypeProxyLoopDetected     = "proxy_loop_detected"
	errorTypeHTTPProtocolError     = "http_protocol_error"
	errorTypeHTTPRequestDenied     = "http_request_denied"
)

// Pre-defined proxy errors for each scenario the proxy can encounter.
var (
	errDNS = &proxyError{
		statusCode: http.StatusBadGateway, errorType: "dns_error",
		message: "The proxy could not resolve the target host name.",
		action:  "Verify the target host name and the DNS configuration of this host.",
	}
	errDNSTimeout = &proxyError{
		statusCode: http.StatusGatewayTimeout, errorType: "dns_timeout",
		message: "The proxy timed out resolving the target host name.",
		action:  "Verify the DNS configuration of this host and network connectivity to the DNS resolver.",
	}
	errNoRoute = &proxyError{
		statusCode: http.StatusBadGateway, errorType: "destination_ip_unroutable",
		message: "The proxy could not reach the target address because there is no route.",
		action:  "Verify the target address and the network routes of this host.",
	}
	errTLSAlert = &proxyError{
		statusCode: http.StatusBadGateway, errorType: "tls_alert_received",
		message: "The upstream proxy sent a TLS alert.",
		action:  "Check the upstream proxy's TLS configuration and certificate. Verify that it accepts TLS 1.2 or later from this proxy.",
	}
	errTLSCertificate = &proxyError{
		statusCode: http.StatusBadGateway, errorType: "tls_certificate_error",
		message: "The proxy rejected the upstream proxy's TLS certificate.",
		action:  "Verify that the upstream proxy certificate is valid and issued for the configured host. Check -upstream-ca or the system trust store.",
	}
	errTLSProtocol = &proxyError{
		statusCode: http.StatusBadGateway, errorType: "tls_protocol_error",
		message: "TLS negotiation with the upstream proxy failed.",
		action:  "Verify that the upstream proxy speaks TLS 1.2 or later on this port and that -upstream-tls is configured for it.",
	}
	errConnectionTimeout = &proxyError{
		statusCode: http.StatusGatewayTimeout,
		errorType:  errorTypeConnectionTimeout,
		message:    "The proxy timed out connecting to the upstream proxy.",
		action:     "Verify the upstream proxy address and that it is reachable from this host. Check for network connectivity issues or firewall rules.",
	}
	errConnectionRefused = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeConnectionRefused,
		message:    "The upstream proxy refused the connection.",
		action:     "Verify the upstream proxy is running and listening on the configured address. Check firewall rules and network connectivity.",
	}
	errResponseWaitExpired = &proxyError{
		statusCode: http.StatusGatewayTimeout,
		errorType:  errorTypeConnectionReadTimeout,
		message:    "The proxy timed out waiting for a response.",
		action:     "Retry the request. If the server is known to be slow to answer, raise -response-timeout.",
	}
	errTokenAcquisition = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeProxyInternalError,
		message:    "The proxy failed to acquire a SPNEGO authentication token.",
		action:     "Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one.",
	}
	errCredentialFailure = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeProxyInternalError,
		message:    "Kerberos credentials are expired or unavailable.",
		action:     "Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status.",
	}
	errNegotiationFailure = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeProxyInternalError,
		message:    "SPNEGO negotiation with the KDC failed.",
		action:     "Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable.",
	}
	errCircuitBreakerOpen = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeProxyInternalError,
		message:    "Token acquisition is temporarily disabled after repeated failures (circuit breaker open).",
		action:     "The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status.",
	}
	errUpstreamAuthRejected = &proxyError{
		statusCode:     http.StatusBadGateway,
		errorType:      errorTypeProxyInternalError,
		message:        "The upstream proxy rejected this proxy's Kerberos authentication.",
		action:         "Check that this account may use the upstream proxy and that -spn names its Kerberos service. The upstream answered 407.",
		receivedStatus: http.StatusProxyAuthRequired,
	}
	errHTTPRequestError = &proxyError{
		statusCode: http.StatusBadRequest,
		errorType:  errorTypeHTTPRequestError,
		message:    "The proxy could not read or parse the HTTP request.",
		action:     "Verify the client is sending a well-formed HTTP request to the proxy.",
	}
	errConnectionTerminated = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeConnectionTerminated,
		message:    "The connection to the upstream proxy was lost while relaying the request.",
		action:     "The upstream proxy may have closed the connection unexpectedly. Retry the request.",
	}
	errProxyLoopDetected = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeProxyLoopDetected,
		message:    "A routing loop was detected: the request has already passed through this proxy instance.",
		action:     "Check the proxy chain configuration for circular routing. The Via header in the request contains this proxy's identity.",
	}
	errInvalidContentLength = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeHTTPProtocolError,
		message:    "The upstream proxy sent a response with an invalid Content-Length header.",
		action:     "This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator.",
	}
	errMalformedResponseHeader = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeHTTPProtocolError,
		message:    "The upstream proxy sent a response containing a header field with a malformed name or a forbidden control character in its value.",
		action:     "This may indicate a misconfigured upstream proxy or an attempt at response splitting. Contact the upstream proxy administrator.",
	}
	errConnectTargetInvalid = &proxyError{
		statusCode: http.StatusBadRequest,
		errorType:  errorTypeHTTPRequestError,
		message:    "The CONNECT request target is not host:port with a port from 1 to 65535.",
		action:     "Send the port with the host name, for example example.com:443.",
	}
	errForbiddenPort = &proxyError{
		statusCode: http.StatusForbidden,
		errorType:  errorTypeHTTPRequestDenied,
		message:    "CONNECT to the requested port is not allowed.",
		action:     "The proxy restricts CONNECT tunneling to specific ports. Contact the proxy administrator.",
	}
	errUnparseableResponse = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeHTTPProtocolError,
		message:    "The upstream proxy sent a response that could not be parsed as valid HTTP.",
		action:     "This may indicate a misconfigured upstream proxy. Contact the upstream proxy administrator.",
	}
	errExcessiveResponseHead = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeHTTPProtocolError,
		message:    "The upstream proxy sent a response head larger than 1 MiB.",
		action:     "Check the header fields that the upstream proxy sends, for example repeated Set-Cookie fields.",
	}
	errUnrequestedUpgrade = &proxyError{
		statusCode: http.StatusBadGateway,
		errorType:  errorTypeHTTPProtocolError,
		message:    "The server answered 101 Switching Protocols, but the proxy never asks for another protocol.",
		action:     "Use CONNECT for protocols such as WebSocket.",
	}
	errClientDenied = &proxyError{
		statusCode: http.StatusForbidden,
		errorType:  errorTypeHTTPRequestDenied,
		message:    "Client IP is not in the allowlist.",
		action:     "Contact the proxy administrator to add your IP to the -allowed-ips list.",
	}
)

// writeHTTPError sends a structured HTTP error response to the client with an
// RFC 9209 Proxy-Status header indicating the error type. req is the request it
// answers, or nil if none was read; only its method counts, because the answer
// to HEAD has no body. It is best-effort; write failures are silently ignored because the connection is
// about to be closed.
func writeHTTPError(conn net.Conn, req *http.Request, pe *proxyError) {
	_ = sendHTTPError(conn, req, pe, false)
}

// reject keeps only a client stream known to start at the next request.
// Drop the upstream connection even on a complete upload: its response
// could be incomplete or a 407 that we did not drain.
func (s *ClientSession) reject(req *http.Request, pe *proxyError) {
	keep := req != nil && req.Method != http.MethodConnect && req.Proto == "HTTP/1.1" &&
		!req.Close && !s.interim && s.ctx.Err() == nil && consumed(req)
	if s.proxyConn != nil {
		_ = s.proxyConn.Close()
		s.proxyConn, s.upstreamReader = nil, nil
	}
	s.retryClient = sendHTTPError(s.conn, req, pe, keep) == nil && keep
}

func sendHTTPError(conn net.Conn, req *http.Request, pe *proxyError, keep bool) error {
	body := pe.body()
	header := http.Header{
		headerContentType: {contentTypeTextUTF8},
		headerConnection:  {connectionClose},
		headerProxyStatus: {pe.proxyStatus()},
	}

	if keep {
		header.Del(headerConnection)
	}
	if !pe.retryAt.IsZero() {
		wait := max(time.Until(pe.retryAt), 1)
		header.Set("Retry-After", strconv.FormatInt(int64((wait-1)/time.Second)+1, 10))
	}
	resp := &http.Response{
		Request:       req,
		StatusCode:    pe.statusCode,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	return resp.Write(conn)
}

// The GSS library does not always distinguish an empty cache from an
// unreachable KDC. Preserve CredentialError for callers and the local hint.
var errCacheUnknown = errors.New("native credential cache status unknown")

// tokenErrorToProxyError maps a GetToken error to the most specific proxyError
// sentinel, falling back to errTokenAcquisition for unrecognised errors.
func tokenErrorToProxyError(err error) *proxyError {
	var refusal *ticketRefusal
	var cbErr *CircuitBreakerError
	var credErr *CredentialError
	var negErr *NegotiationError
	if errors.As(err, &refusal) {
		return &refusal.response
	}
	// Native GSS may hide the cause. Until it can distinguish an empty
	// cache, report a temporary failure (BREAKER-13, row 6).
	pe := *errTokenAcquisition
	switch {
	case errors.As(err, &cbErr):
		pe = *errCircuitBreakerOpen
	case errors.As(err, &credErr):
		pe = *errCredentialFailure
	case errors.As(err, &negErr):
		pe = *errNegotiationFailure
	}
	if credErr != nil && !errors.Is(err, errCacheUnknown) || negErr != nil && kdcConfigurationError(err) {
		pe.statusCode, pe.errorType = http.StatusInternalServerError, "proxy_configuration_error"
		return &pe
	}
	pe.statusCode = http.StatusServiceUnavailable
	pe.retryAt = time.Now()
	return &pe
}

// classifyResponseError maps an error from reading a response to the error the
// client gets, and to the message and level it is logged with on the upstream
// route.
func classifyResponseError(err error) (pe *proxyError, message string, level slog.Level) {
	if pe := tlsFailure(err); pe != nil {
		return pe, "TLS error reading response", slog.LevelError
	}
	switch {
	case errors.Is(err, errContentLengthInvalid):
		return errInvalidContentLength, "invalid Content-Length in upstream response", slog.LevelError
	case errors.Is(err, errMalformedResponse):
		return errMalformedResponseHeader, "malformed upstream response header", slog.LevelError
	case errors.Is(err, errResponseHeadTooLarge):
		return errExcessiveResponseHead, "upstream response head too large", slog.LevelError
	case errors.Is(err, errSwitchedProtocols):
		return errUnrequestedUpgrade, "server switched protocols without a request to do so", slog.LevelError
	case errors.Is(err, errUpstreamRejectedAuth):
		return errUpstreamAuthRejected, "upstream proxy rejected authentication", slog.LevelError
	case errors.Is(err, errResponseTimeout):
		return errResponseWaitExpired, "timed out waiting for the upstream response", slog.LevelError
	case isExpectedCloseError(err), errors.Is(err, io.ErrUnexpectedEOF):
		return errConnectionTerminated, "upstream connection lost before a response", slog.LevelWarn
	default:
		return errUnparseableResponse, "unparseable upstream response", slog.LevelWarn
	}
}

// handleUpstreamResponseError logs an error from readUpstreamResponse and
// sends the matching error response to the client.
func logUpstreamResponseError(proxyConn net.Conn, err error, clientAddr string) *proxyError {
	pe, message, level := classifyResponseError(err)
	slog.Log(context.Background(), level, message,
		"error", err, "error_type", pe.errorType,
		"client_addr", clientAddr,
		"upstream_addr", proxyConn.RemoteAddr())
	return pe
}

func setupTimeoutError(kind string) *proxyError {
	step := "waiting for the CONNECT response"
	switch kind {
	case errorTypeProxyInternalError:
		step = "obtaining a token"
	case "dns_timeout":
		step = "looking up a name"
	case errorTypeConnectionTimeout:
		step = "connecting or negotiating TLS"
	case "connection_write_timeout":
		step = "sending CONNECT"
	}
	return &proxyError{
		statusCode: http.StatusGatewayTimeout,
		errorType:  kind,
		message:    "Tunnel setup timed out while " + step + ".",
		action:     "Retry the request. If setup needs longer, raise -tunnel-setup-timeout.",
	}
}

func directError(pe *proxyError) *proxyError {
	switch pe {
	case errConnectionTimeout, errConnectionRefused, errConnectionTerminated, errUnparseableResponse, errExcessiveResponseHead:
		target := *pe
		target.message = strings.ReplaceAll(target.message, "upstream proxy", "target")
		target.action = strings.ReplaceAll(target.action, "upstream proxy", "target")
		return &target
	}
	return pe
}
