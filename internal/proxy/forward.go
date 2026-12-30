package proxy

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *ClientSession) validateRequest(req *http.Request) (proceed bool, pe *proxyError) {
	// net/http also parses the HTTP/2 preface, which this proxy does not speak.
	if req.ProtoMajor != 1 {
		slog.Warn("request is not HTTP/1.x", "proto", req.Proto, "client_addr", s.clientAddr, "method", req.Method)
		return false, errHTTPRequestError
	}

	// RFC 9112 §5.1: net/http keeps a name with whitespace before the colon as
	// an unknown field and drops it when it writes the request.
	for name := range req.Header {
		if strings.ContainsAny(name, " \t") {
			slog.Warn("whitespace in a request field name", "field", name, "client_addr", s.clientAddr, "method", req.Method, "host", req.Host)
			return false, errHTTPRequestError
		}
	}

	// RFC 9110 §7.6.3: loop detection must run BEFORE sanitizeHopByHop so
	// that a client sending "Connection: Via" cannot strip Via and bypass
	// the check.
	if prior := strings.Join(req.Header.Values(headerVia), ", "); strings.Contains(prior, s.cfg.Pseudonym) {
		slog.Warn("proxy loop detected", "via", prior, "pseudonym", s.cfg.Pseudonym, "client_addr", s.clientAddr, "method", req.Method, "host", req.Host)
		return false, errProxyLoopDetected
	}

	if req.Method == http.MethodConnect {
		if req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
			return false, errHTTPRequestError
		}
		port, ok := connectTargetPort(req.RequestURI)
		if !ok {
			slog.Warn("CONNECT target is not host:port", "target", targetWithoutUserinfo(req.Method, req.RequestURI), "client_addr", s.clientAddr)
			return false, errConnectTargetInvalid
		}
		// D4 (RFC 9110 §9.3.6): restrict CONNECT to allowed ports.
		if !connectPortAllowed(port, s.cfg.ConnectPorts) {
			slog.Warn("CONNECT port not allowed", "host", req.Host, "port", port, "client_addr", s.clientAddr)
			return false, errForbiddenPort
		}
	}

	// G1 (RFC 9110 §7.6.2): TRACE/OPTIONS Max-Forwards.
	if !s.applyMaxForwards(req) {
		return false, nil
	}

	// Hop-by-hop sanitisation (RFC 9110 §7.6.1) runs every iteration so a smuggled Proxy-Authorization cannot ride a reused upstream connection.
	sanitizeHopByHop(req)

	// Request.Write adds its own User-Agent when the field is absent. An empty
	// value makes it write none.
	if _, ok := req.Header[headerUserAgent]; !ok {
		req.Header[headerUserAgent] = []string{""}
	}
	return true, nil
}

// applyMaxForwards implements the G1 (RFC 9110 §7.6.2) Max-Forwards rule.
func (s *ClientSession) applyMaxForwards(req *http.Request) bool {
	if req.Method != http.MethodTrace && req.Method != http.MethodOptions {
		return true
	}
	mf := req.Header.Get(headerMaxForwards)
	if mf == "" {
		return true
	}
	switch n, err := strconv.Atoi(mf); {
	case err != nil:
		slog.Debug("non-numeric Max-Forwards value, forwarding unmodified", "max_forwards", mf, "client_addr", s.clientAddr)
	case n <= 0:
		slog.Debug("Max-Forwards: 0, responding locally", "method", req.Method, "client_addr", s.clientAddr)
		writeMaxForwardsResponse(s.conn, req, filterTraceHead(s.reqReader.traceRequestHead()))
		return false
	default:
		req.Header.Set(headerMaxForwards, strconv.Itoa(n-1))
	}
	return true
}

// connectionWillClose reports whether either side ends the connection (RFC 9112 §9.3).
func connectionWillClose(req *http.Request, resp *http.Response) bool {
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		return true
	}
	return req.Close || resp.Close
}

func (s *ClientSession) dialAndAuthUpstream(req *http.Request) net.Conn {
	proxyConn, token := s.openUpstream(func() *http.Request { return req })
	if proxyConn != nil {
		req.Header.Set(headerProxyAuthorization, negotiateScheme+token)
	}
	return proxyConn
}

func (s *ClientSession) openUpstream(request func() *http.Request) (net.Conn, string) {
	grant, terr := getGrant(s.forceContext(), s.cfg.Provider, nil)
	s.grant = grant
	token := grant.token
	if terr != nil {
		req := request()
		pe := tokenErrorToProxyError(terr)
		slog.Error("failed to get SPNEGO token", "error", terr, "error_type", pe.errorType, "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "method", req.Method, "host", req.Host)
		s.reject(req, pe)
		return nil, ""
	}

	proxyConn, derr := dialUpstream(s.cfg.Upstream, s.cfg.UpstreamTLS)
	if derr != nil {
		s.handleDialError(request(), derr, s.cfg.Upstream, "")
		return nil, ""
	}
	s.configureKeepAlives(proxyConn)
	return proxyConn, token
}

func handleClient(conn net.Conn, cfg Config) {
	handleClientCtx(context.Background(), conn, cfg)
}

func handleClientCtx(ctx context.Context, conn net.Conn, cfg Config) {
	if t := serveClient(ctx, conn, cfg); t != nil {
		t.run()
	}
}

func serveClient(ctx context.Context, conn net.Conn, cfg Config) *tunnel {
	if cfg.Pseudonym == "" {
		slog.Error("empty pseudonym in ProxyConfig, refusing connection", "client_addr", conn.RemoteAddr())
		endClientConn(ctx, conn)
		return nil
	}
	clientAddr := conn.RemoteAddr().String()

	if len(cfg.AllowedIPs) > 0 {
		clientHost := extractHost(clientAddr)
		if !ipAllowed(net.ParseIP(clientHost), cfg.AllowedIPs) {
			slog.Warn("client IP not in allowlist", "client_addr", clientAddr)
			writeHTTPError(conn, nil, errClientDenied)
			endClientConn(ctx, conn)
			return nil
		}
	}

	slog.Debug("new client", "client_addr", clientAddr)
	defer slog.Debug("stop processing request", "client_addr", clientAddr)

	s := newClientSession(ctx, conn, cfg)
	return s.serve(conn, s.run)
}

func newClientSession(ctx context.Context, conn net.Conn, cfg Config) *ClientSession {
	s := &ClientSession{
		ctx:        ctx,
		conn:       newDirectConn(conn),
		cfg:        cfg,
		clientAddr: conn.RemoteAddr().String(),
		fast:       fastPathAllowed(&cfg),
		loopAfter:  cmp.Or(cfg.loopAfter, loopAfterRequests),
	}
	s.reqReader = newHeadReader(s.conn)
	return s
}

func (s *ClientSession) serve(conn net.Conn, f func()) (t *tunnel) {
	goroutineClients.Add(1)
	defer goroutineClients.Add(-1)
	ctx, cfg := s.ctx, &s.cfg
	defer func() {
		if t != nil {
			return
		}
		// The client reads the whole answer and EOF, not a reset (issue #75).
		if s.reqReader.method == http.MethodConnect && cfg.force != nil {
			ctx = cfg.force
		}
		endClientConn(ctx, conn)
	}()
	if cfg.force != nil {
		s.stopForce = context.AfterFunc(cfg.force, func() { _ = conn.Close() })
		defer s.stopForce()
	}
	stop := context.AfterFunc(ctx, s.beginShutdown)
	defer stop()
	defer func() {
		if s.proxyConn != nil {
			_ = s.proxyConn.Close()
		}
	}()

	f()
	return s.tunnel
}

func (s *ClientSession) run() {
	// pending is a direct-connection request for another host to route again (D6).
	var pending *http.Request
	for iter := s.first; ; iter++ {
		s.retryClient, s.interim = false, false
		req := pending
		pending = nil
		if req == nil {
			var fast fastRequest
			req = s.readNextRequest(iter, &fast)
			if fast.isConnect {
				s.openFastTunnel(fast)
				return
			}
			if fast.out != nil {
				if !s.relayFast(fast) && !s.retryClient || s.joinsLoop() {
					return
				}
				continue
			}
			s.plain = 0
			if req == nil {
				return
			}
		}

		proceed, pe := s.validateRequest(req)
		if !proceed {
			if pe == errProxyLoopDetected {
				s.reject(req, pe)
				if s.retryClient {
					continue
				}
			} else if pe != nil {
				writeHTTPError(s.conn, req, pe)
			}
			return
		}

		next, cont := s.routeRequest(req, iter)
		if !cont && !s.retryClient {
			return
		}
		pending = next
	}
}

// routeRequest routes one validated request; a non-nil request must be routed again (D6).
func (s *ClientSession) routeRequest(req *http.Request, iter int) (*http.Request, bool) {
	if s.cfg.NoProxy != nil {
		if matched, pattern := s.cfg.NoProxy.Match(req.Host); matched {
			slog.Debug("noproxy bypass", "host", req.Host, "pattern", pattern, "method", req.Method, "client_addr", s.clientAddr)
			if req.Method == http.MethodConnect {
				s.connect(req, true, nil, nil)
				return nil, false
			}
			injectVia(req.Header, req.Proto, s.cfg.Pseudonym)
			return s.forwardDirect(req)
		}
	}
	if req.Method == http.MethodConnect {
		s.connect(req, false, nil, nil)
		return nil, false
	}
	if !s.relayViaUpstream(req, iter) {
		return nil, false
	}
	return nil, true
}

var errSessionShutdown = errors.New("proxy: shutdown")

// readRequest reads the next request under the read timeout (D8).
func (s *ClientSession) readRequest(fast *fastRequest) (*http.Request, error) {
	var deadline time.Time
	if s.cfg.ReadTimeout > 0 {
		start := s.accepted
		if s.accepted = (time.Time{}); start.IsZero() {
			start = time.Now()
		}
		deadline = start.Add(s.cfg.ReadTimeout)
	}
	_ = s.conn.SetReadDeadline(deadline)
	s.mu.Lock()
	select {
	case <-s.ctx.Done():
		s.mu.Unlock()
		return nil, errSessionShutdown
	default:
	}
	s.idle = true
	s.mu.Unlock()
	var req *http.Request
	_, err := s.reqReader.Peek(1)
	if err == nil && (fast == nil || !s.takeFastRequest(fast)) {
		req, err = s.reqReader.readRequest()
	}
	s.mu.Lock()
	s.idle = false
	s.mu.Unlock()
	_ = s.conn.SetReadDeadline(time.Time{})
	select {
	case <-s.ctx.Done():
		if fast != nil {
			fast.release()
		}
		return nil, errSessionShutdown
	default:
	}
	return req, err
}

func (s *ClientSession) beginShutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idle {
		_ = s.conn.Close()
	}
	if s.room != nil {
		s.room.letGo()
	}
}

func (s *ClientSession) newServerConn(conn net.Conn) *responseConn {
	c := newResponseConn(conn, s.cfg.ResponseTimeout)
	c.session = s
	return c
}

func (s *ClientSession) readNextRequest(iter int, fast *fastRequest) *http.Request {
	req, err := s.readRequest(fast)
	if err == nil {
		return req
	}
	switch {
	case errors.Is(err, errSessionShutdown):
		slog.Debug("shutdown, closing idle connection", "iter", iter, "client_addr", s.clientAddr)
	case requestErrorStatus(err) != 0:
		s.rejectUnreadable(err)
	case isTimeoutError(err), iter > 0:
		slog.Debug("keep-alive loop ended", "error", requestReadLogError(err), "iter", iter, "client_addr", s.clientAddr)
	case isExpectedCloseError(err):
		slog.Debug("client connection closed before request", "error", requestReadLogError(err), "client_addr", s.clientAddr)
	default:
		s.rejectUnreadable(err)
	}
	return nil
}

func (s *ClientSession) rejectUnreadable(err error) {
	pe := *errHTTPRequestError
	if status := requestErrorStatus(err); status != 0 {
		pe.statusCode = status
	}
	slog.Error("failed to read request", "error", requestReadLogError(err), "error_type", errHTTPRequestError.errorType, "client_addr", s.clientAddr)
	writeHTTPError(s.conn, &http.Request{Method: s.reqReader.method}, &pe)
}

// relayViaUpstream forwards one plain-HTTP request through the upstream proxy, reusing its connection while open and silent (RFC 4559 §5).
func (s *ClientSession) relayViaUpstream(req *http.Request, iter int) bool {
	injectForwardingHeaders(req, s.clientAddr, s.cfg.Forwarding)
	if s.proxyConn != nil {
		s.dropUnlessReusable()
	}
	if s.proxyConn == nil {
		conn := s.dialAndAuthUpstream(req)
		if conn == nil {
			return false
		}
		s.proxyConn = s.newServerConn(newDirectConn(conn))
	}
	injectVia(req.Header, req.Proto, s.cfg.Pseudonym)

	slog.Debug("proxy request", "method", req.Method, "uri", targetWithoutUserinfo(req.Method, req.RequestURI), "proto", req.Proto, "headers", len(req.Header), "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "via", req.Header.Get(headerVia), "iter", iter)
	resp, up, requestErr, clientErr, rerr := exchangeRequest(s.conn, s.reqReader, s.proxyConn, req, func() error { //nolint:bodyclose // finishReply closes it
		return writeRequest(s.proxyConn, req, true)
	}, func() (*http.Response, error) {
		return s.observeInterim(readUpstreamResponse(s.proxyConn.reader, req, s.cfg.Pseudonym))
	})
	if requestErr != nil {
		s.rejectUnsent(req, requestErr)
		return false
	}
	return s.finishReply(req, up, resp, clientErr, rerr)
}

// dropUnlessReusable closes the kept upstream connection unless it is open and silent; the check may consume a byte, so ask once.
func (s *ClientSession) dropUnlessReusable() {
	if err := checkReusable(s.proxyConn.Conn, s.proxyConn.reader); err != nil {
		s.dropProxyConn(err)
	}
}

func (s *ClientSession) dropProxyConn(err error) {
	logNotReusable(err, s.clientAddr, s.cfg.Upstream)
	_ = s.proxyConn.Close()
	s.proxyConn = nil
}

func (s *ClientSession) rejectUnsent(req *http.Request, err error) {
	slog.Error("failed to write request to proxy", "error", err, "error_type", errConnectionTerminated.errorType, "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "method", req.Method, "host", req.Host)
	s.reject(req, errConnectionTerminated)
}

func (s *ClientSession) relayReply(req *http.Request, up *upload) bool {
	resp, clientErr, err := readThroughInterim(s.conn, req, func() (*http.Response, error) { //nolint:bodyclose // finishReply closes it
		return s.observeInterim(readUpstreamResponse(s.proxyConn.reader, req, s.cfg.Pseudonym))
	}, up.continued)
	if requestErr := up.settle(resp, err); requestErr != nil {
		s.rejectUnsent(req, requestErr)
		return false
	}
	return s.finishReply(req, up, resp, clientErr, err)
}

func (s *ClientSession) finishReply(req *http.Request, up *upload, resp *http.Response, clientErr, err error) bool {
	if clientErr != nil {
		logForwardError(clientErr, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
		return false
	}
	if err != nil {
		// Only the first request on a connection carries the token of s.grant.
		if errors.Is(err, errUpstreamRejectedAuth) && req.Header.Get(headerProxyAuthorization) != "" {
			refreshAfterRejection(s.cfg.Provider, s.grant)
		}
		s.reject(req, logUpstreamResponseError(s.proxyConn, err, s.clientAddr))
		return false
	}
	err = s.writeResponse(resp, s.proxyConn)
	complete := s.finishUpload(up, req, resp, err)
	if err != nil {
		logForwardError(err, s.proxyConn.RemoteAddr(), s.conn.RemoteAddr())
		return false
	}
	return complete && !connectionWillClose(req, resp)
}

// writeResponse relays one response; a failed write leaves the client stream misaligned (D2).
func (s *ClientSession) writeResponse(resp *http.Response, server *responseConn) error {
	select {
	case <-s.ctx.Done():
		resp.Close = true
	default:
	}
	err := relayResponse(s.conn, resp, server)
	_ = resp.Body.Close()
	return err
}

func (s *ClientSession) observeInterim(resp *http.Response, err error) (*http.Response, error) {
	if err == nil && isInterimResponse(resp) {
		s.interim = true
	}
	return resp, err
}
