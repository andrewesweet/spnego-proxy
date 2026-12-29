package proxy

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

func stripIPv6Brackets(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return host[1 : len(host)-1]
	}
	return host
}

func sameHost(a, b, defaultPort string) bool {
	canon := func(h string) string {
		h = strings.ToLower(strings.TrimSpace(h))
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			host = h
			port = defaultPort
			host = stripIPv6Brackets(host)
		}
		return net.JoinHostPort(host, port)
	}
	return canon(a) == canon(b)
}

func dialDirect(host string, timeout time.Duration) (net.Conn, string, error) {
	target := host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "80")
	}
	dialer := NewTCPDialer(timeout)
	conn, err := dialer.Dial("tcp", target)
	return conn, target, err
}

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

func (s *ClientSession) logDirectError(what string, err error, target string) {
	if isExpectedCloseError(err) {
		slog.Debug(what+" closed", "error", err, "target", target, "client_addr", s.clientAddr)
		return
	}
	slog.Error(what+" failed", "error", err, "target", target, "client_addr", s.clientAddr)
}

// forwardDirect forwards a request directly, keeping the connection bound to one host (D6).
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

// nextDirectRequest returns a request for another host with reroute set (D6).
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

func (s *ClientSession) relayDirect(req *http.Request, targetConn *responseConn, upstreamReader *headReader, target string, iter int) bool {
	slog.Debug("noproxy HTTP response forwarding start", "target", target, "client_addr", s.clientAddr, "iter", iter)
	resp, up, requestErr, clientErr, rerr := exchangeRequest(s.conn, s.reqReader, targetConn, req, func() error {
		return writeRequest(targetConn, req, false)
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
