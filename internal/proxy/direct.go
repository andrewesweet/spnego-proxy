package proxy

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// stripIPv6Brackets removes one surrounding "[]" pair from a bare bracketed
// IPv6 literal that has no port (e.g. "[::1]" -> "::1"). It is a no-op for any
// other input. Used on host-canonicalisation paths where net.SplitHostPort has
// already failed (no port present).
func stripIPv6Brackets(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

// sameHost reports whether two HTTP Host values refer to the same
// target. It canonicalises by lower-casing and applying defaultPort when a
// host has no explicit port. Bracketed IPv6 addresses without a port (e.g.
// "[::1]") are normalised to "[::1]:<defaultPort>" so they match the same
// IPv6 address written with an explicit port.
func sameHost(a, b, defaultPort string) bool {
	canon := func(h string) string {
		h = strings.ToLower(strings.TrimSpace(h))
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			host = h
			port = defaultPort
			// Strip brackets so net.JoinHostPort below re-adds them once.
			host = stripIPv6Brackets(host)
		}
		return net.JoinHostPort(host, port)
	}
	return canon(a) == canon(b)
}

// dialDirect dials a target host directly, on port 80 when the host has no
// explicit port. Used by both noproxy bypass paths; a CONNECT target always
// has a port (validateRequest).
func dialDirect(host string, timeout time.Duration) (net.Conn, string, error) {
	target := host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "80")
	}
	dialer := NewTCPDialer(timeout)
	conn, err := dialer.Dial("tcp", target)
	return conn, target, err
}

// handleDialError logs and responds to a failed dial attempt. An empty path
// identifies an upstream dial; direct dials use "HTTP" or "CONNECT".
func (s *ClientSession) handleDialError(req *http.Request, err error, target, path string) {
	s.reportDialError(req, err, target, path, dialError(err, target))
}

func (s *ClientSession) reportDialError(req *http.Request, err error, target, path string, pe *proxyError) {
	message := "noproxy direct dial failed"
	if pe.statusCode == http.StatusGatewayTimeout {
		message = "noproxy direct dial timeout"
	}
	if path == "" {
		slog.Error("failed to connect to proxy", "error", err, "error_type", pe.errorType, "client_addr", s.clientAddr, "upstream_addr", target)
	} else {
		slog.Error(message, "error", err, "error_type", pe.errorType, "target", target, "client_addr", s.clientAddr, "path", path)
	}
	if path != "" {
		pe = directError(pe)
	}
	s.reject(req, pe)
}

// logDirectError logs a failure on a direct (noproxy) connection: at Debug
// level for an expected connection close, at Error level otherwise. what
// names the failed step; the logged message is what + " closed" or
// what + " failed".
func (s *ClientSession) logDirectError(what string, err error, target string) {
	if isExpectedCloseError(err) {
		slog.Debug(what+" closed", "error", err, "target", target, "client_addr", s.clientAddr)
		return
	}
	slog.Error(what+" failed", "error", err, "target", target, "client_addr", s.clientAddr)
}

// forwardDirect forwards an HTTP request directly to the target host,
// bypassing the upstream proxy. Used for noproxy bypass of non-CONNECT
// requests. The request is converted from absolute-URI (proxy form) to
// origin form.
//
// The function runs a keep-alive loop bound to the original target host:
// subsequent pipelined requests are re-parsed and validated on the same
// direct TCP connection. That connection is only ever used for the host it
// was dialled for, so a request for any other host ends the loop and is
// returned to the caller for routing again (D6) rather than being sent on
// this connection. That keeps a smuggled request from reaching a host it was
// not authorised for while letting one client connection carry requests for
// many hosts.
func (s *ClientSession) forwardDirect(req *http.Request) (*http.Request, bool) {
	conn, target, err := dialDirect(req.Host, s.cfg.DialTimeout)
	if err != nil {
		s.handleDialError(req, err, target, "HTTP")
		return nil, false
	}
	defer func() { _ = conn.Close() }()

	configureKeepAlive(s.conn, s.cfg.KeepAlive)
	configureKeepAlive(conn, s.cfg.KeepAlive)

	boundHost := req.Host
	targetConn := newResponseConn(conn, s.cfg.ResponseTimeout)
	upstreamReader := newHeadReader(targetConn)

	for iter := 0; ; iter++ {
		if iter > 0 {
			var reroute bool
			req, reroute = s.nextDirectRequest(conn, upstreamReader, boundHost, target, iter)
			if req == nil {
				return nil, false
			}
			if reroute {
				return req, true
			}
		}
		if !s.relayDirect(req, targetConn, upstreamReader, target, iter) {
			return nil, false
		}
	}
}

// nextDirectRequest reads the next pipelined request on an established direct
// connection. It returns nil when the keep-alive loop must stop: the client
// stopped sending or validation rejected the request. A CONNECT is always
// returned to the caller for fresh routing. Any
// client-facing error response has already been written in those cases.
//
// A request for a host other than the one this connection is bound to is
// returned with reroute set: the caller closes this connection and routes the
// request again, so the binding is never widened. The same happens when the
// connection is closed or not silent (checkReusable).
func (s *ClientSession) nextDirectRequest(conn net.Conn, upstreamReader *headReader, boundHost, target string, iter int) (req *http.Request, reroute bool) {
	s.interim = false
	req = s.readNextRequest(iter, nil)
	if req == nil {
		return nil, false
	}
	if req.Method == http.MethodConnect {
		return req, true
	}
	if !sameHost(req.Host, boundHost, "80") {
		slog.Debug("noproxy direct connection is bound to another host, rerouting", "bound_host", boundHost, "request_host", req.Host, "client_addr", s.clientAddr)
		return req, true
	}
	if err := checkReusable(conn, upstreamReader); err != nil {
		logNotReusable(err, s.clientAddr, target)
		return req, true
	}
	proceed, pe := s.validateRequest(req)
	if !proceed {
		if pe == errProxyLoopDetected {
			s.reject(req, pe)
		} else if pe != nil {
			writeHTTPError(s.conn, req, pe)
		}
		return nil, false
	}
	injectVia(req.Header, req.Proto, s.cfg.Pseudonym)
	return req, false
}

// relayDirect writes one request to the direct target connection in origin
// form and relays the response back to the client with Via injected. It
// reports whether both connections may be reused for a further request;
// false means the connection must be closed, either because of an error or
// because a side signalled close.
func (s *ClientSession) relayDirect(req *http.Request, targetConn *responseConn, upstreamReader *headReader, target string, iter int) bool {
	slog.Debug("noproxy HTTP response forwarding start", "target", target, "client_addr", s.clientAddr, "iter", iter)
	resp, up, requestErr, clientErr, rerr := exchangeRequest(s.conn, s.reqReader, targetConn, req, func() error {
		// Write request in origin form (not proxy form).
		keepEmptyOptionsPath(req, false)
		return req.Write(targetConn)
	}, func() (*http.Response, error) {
		return s.observeInterim(readForwardableResponse(upstreamReader, req, s.cfg.Pseudonym))
	})
	if requestErr != nil {
		s.logDirectError("noproxy write request", requestErr, target)
		s.reject(req, directError(errConnectionTerminated))
		return false
	}
	if clientErr != nil {
		s.logDirectError("noproxy forward response", clientErr, target)
		return false
	}
	if rerr != nil {
		s.logDirectError("noproxy read response", rerr, target)
		pe, _, _ := classifyResponseError(rerr)
		s.reject(req, directError(pe))
		return false
	}
	err := s.writeResponse(resp, targetConn)
	complete := s.finishUpload(up, req, resp, err)
	if err != nil {
		s.logDirectError("noproxy forward response", err, target)
		return false
	}
	slog.Debug("noproxy HTTP response forwarding done", "target", target, "client_addr", s.clientAddr, "iter", iter)
	return complete && !connectionWillClose(req, resp)
}
