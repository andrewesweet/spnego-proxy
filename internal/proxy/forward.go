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

// validateRequest runs the per-request validation pipeline shared by
// every iteration of the client-facing keep-alive loop (issue #215). It
// performs, in order: HTTP version and field name checks, Via loop detection,
// CONNECT target and port allowlist, Max-Forwards decrement (with local response for the terminal
// case), and hop-by-hop header sanitisation.
//
// Return values:
//   - proceed=true, pe=nil      → forward the request.
//   - proceed=false, pe=nil     → proxy already wrote a local response
//     (Max-Forwards: 0); caller should stop reading further requests.
//   - proceed=false, pe!=nil    → reject; caller must writeHTTPError(pe)
//     and stop reading further requests.
//
// Noproxy matching and forwarding-header injection are NOT performed here;
// they are caller-side routing decisions that vary by call site.
func (s *ClientSession) validateRequest(req *http.Request) (proceed bool, pe *proxyError) {
	// net/http also parses the HTTP/2 preface, "PRI * HTTP/2.0". This proxy
	// speaks HTTP/1.x only.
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

	// Hop-by-hop sanitisation (RFC 9110 §7.6.1) — runs on every
	// iteration so a smuggled Proxy-Authorization cannot ride an
	// already-authenticated upstream connection.
	sanitizeHopByHop(req)

	// Request.Write adds its own User-Agent when the field is absent. An empty
	// value makes it write none.
	if _, ok := req.Header[headerUserAgent]; !ok {
		req.Header[headerUserAgent] = []string{""}
	}
	return true, nil
}

// applyMaxForwards implements the G1 (RFC 9110 §7.6.2) Max-Forwards rule for
// TRACE and OPTIONS: decrement the header when it carries a positive count,
// leave a non-numeric value untouched, and answer locally when the count has
// reached zero. It reports whether the request should still be forwarded;
// false means a local response has already been written.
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

// connectionWillClose reports whether either side has signalled that the
// connection should not be reused after the current request/response
// exchange. RFC 9112 §9.3 forbids persistent connections with HTTP/1.0
// clients even when they send "Connection: Keep-Alive"; the stdlib's
// req.Close / resp.Close flags cover the other cases (Connection: close
// on either side, HTTP/1.0 without keep-alive).
func connectionWillClose(req *http.Request, resp *http.Response) bool {
	if req.ProtoMajor == 1 && req.ProtoMinor == 0 {
		return true
	}
	return req.Close || resp.Close
}

// dialAndAuthUpstream acquires a SPNEGO token, sets Proxy-Authorization on
// req, dials the upstream proxy, and enables TCP keepalive on both
// sockets when configured. On any failure it writes a proxyError to the
// client conn and returns nil. Returns the open upstream connection on
// success. The connection is RETURNED rather than stored on the session:
// the keep-alive path assigns it to s.proxyConn (reused across iterations)
// while tunnelViaUpstream keeps it method-local (fresh per CONNECT), so
// the two must not alias.
func (s *ClientSession) dialAndAuthUpstream(req *http.Request) net.Conn {
	proxyConn, token := s.openUpstream(func() *http.Request { return req })
	if proxyConn != nil {
		req.Header.Set(headerProxyAuthorization, negotiateScheme+token)
	}
	return proxyConn
}

// openUpstream is dialAndAuthUpstream for a caller that puts the token into the
// request itself. It calls request only to report a failure.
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

// handleClient handles a single client connection. cfg groups all
// non-connection parameters including upstream address, token provider,
// timeouts, CONNECT port restrictions (D4, RFC 9110 §9.3.6), and
// forwarding header injection (RFC 7239 Forwarded, X-Forwarded-For, etc.).
//
// handleClient is the stable test-harness seam. It delegates to handleClientCtx
// with a background context, so callers retain the same signature without
// participating in Serve's shutdown lifecycle.
func handleClient(conn net.Conn, cfg Config) {
	handleClientCtx(context.Background(), conn, cfg)
}

// handleClientCtx serves one client connection to its end. serveClient performs
// the connection-level guards (pseudonym, IP allowlist), closes the connections
// (issue #75 ordering), constructs the per-connection ClientSession, and
// delegates the request lifecycle to ClientSession.run. Context cancellation closes an idle connection immediately and ends a busy
// HTTP connection after its response.
func handleClientCtx(ctx context.Context, conn net.Conn, cfg Config) {
	if t := serveClient(ctx, conn, cfg); t != nil {
		t.run()
	}
}

// serveClient serves the requests of one connection. If the last one opened a
// tunnel, it returns the tunnel, which then owns conn: the caller can run it
// without the stack and the buffers that the requests needed.
func serveClient(ctx context.Context, conn net.Conn, cfg Config) *tunnel {
	if cfg.Pseudonym == "" {
		slog.Error("empty pseudonym in ProxyConfig, refusing connection", "client_addr", conn.RemoteAddr())
		endClientConn(ctx, conn)
		return nil
	}
	clientAddr := conn.RemoteAddr().String()

	// Check IP allowlist before processing anything.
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

// serve calls f, which serves the client on conn, and ends the connections unless f
// opened a tunnel.
func (s *ClientSession) serve(conn net.Conn, f func()) (t *tunnel) {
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
	// Shutdown closes a connection that is idle between requests at once: the
	// blocked request read would otherwise hold the drain for its whole
	// read-timeout. A busy connection is left alone so the request in flight
	// still gets an answer.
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

// run executes the client-facing keep-alive loop: read a request, run the
// validation pipeline, route it (noproxy bypass, CONNECT-via-upstream, or
// plain HTTP through the upstream proxy), and repeat until either side
// signals close or an error occurs. Connection cleanup follows handleClientCtx's
// ownership rules when run returns.
func (s *ClientSession) run() {
	// pending carries a request that arrived on a direct (noproxy) connection
	// which is bound to another host: it has already been read and must now
	// be routed again on a fresh connection instead of being refused (D6).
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

// routeRequest sends one validated request down the routing decision:
// noproxy bypass, CONNECT-via-upstream, or plain HTTP through the upstream
// proxy. It reports whether the session may continue, and returns a non-nil
// request when the request could not be served on the direct connection it
// arrived on: the caller must route that request again, which is what keeps
// a direct connection bound to the single host it was dialled for.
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
	// CONNECT-via-upstream terminates the keep-alive loop: a tunnel cannot
	// share the authenticated upstream connection with further HTTP requests.
	if req.Method == http.MethodConnect {
		s.connect(req, false, nil, nil)
		return nil, false
	}
	if !s.relayViaUpstream(req, iter) {
		return nil, false
	}
	return nil, true
}

// errSessionShutdown reports that the session stopped waiting for the next
// request because shutdown started.
var errSessionShutdown = errors.New("proxy: shutdown")

// readRequest reads the next request from the client under the read timeout.
// The session counts as idle while it waits, which lets shutdown close the
// connection at once instead of waiting for the deadline (D8). If fast is not
// nil and the request can go the short way, readRequest stores it there and
// returns no request.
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
}

// readNextRequest reads the next request from the client connection under
// the read timeout. It returns nil when no further request will arrive. A
// malformed request gets a 400 on every iteration. At timeout, a partial
// head gets 408 and a silent connection closes without an answer.
//
// If the request can go the short way, readNextRequest stores it in fast and
// returns nil.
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

// rejectUnreadable logs a failed request read and answers it with a 400.
func (s *ClientSession) rejectUnreadable(err error) {
	pe := *errHTTPRequestError
	if status := requestErrorStatus(err); status != 0 {
		pe.statusCode = status
	}
	slog.Error("failed to read request", "error", requestReadLogError(err), "error_type", errHTTPRequestError.errorType, "client_addr", s.clientAddr)
	writeHTTPError(s.conn, &http.Request{Method: s.reqReader.method}, &pe)
}

// relayViaUpstream forwards one plain-HTTP request through the upstream
// proxy and relays the response to the client. The upstream connection is
// lazy-dialled on the first such request and the SPNEGO-authenticated
// connection is reused on subsequent ones (RFC 4559 §5) while it is open and
// silent; otherwise a new one is dialled and authenticated. It reports whether
// the client connection may carry a further request; false means it must be
// closed, either because of an error or because a side signalled close.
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
		s.proxyConn = newResponseConn(newDirectConn(conn), s.cfg.ResponseTimeout)
		s.upstreamReader = newHeadReader(s.proxyConn)
	}
	injectVia(req.Header, req.Proto, s.cfg.Pseudonym)

	slog.Debug("proxy request", "method", req.Method, "uri", targetWithoutUserinfo(req.Method, req.RequestURI), "proto", req.Proto, "headers", len(req.Header), "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "via", req.Header.Get(headerVia), "iter", iter)
	if s.fast && consumed(req) && req.Method != http.MethodHead && req.ProtoAtLeast(1, 1) && !req.Close {
		// This is the first request of most connections. A plain answer goes the
		// short way, which splices a long body: copying one keeps other clients
		// waiting.
		if err := writeRequest(s.proxyConn, req, true); err != nil {
			s.rejectUnsent(req, err)
			return false
		}
		if more, relayed := s.relayPlainReply(s.upstreamReader.peekHead()); relayed {
			return more
		}
		return s.relayReply(req, nil)
	}
	resp, up, requestErr, clientErr, rerr := exchangeRequest(s.conn, s.reqReader, s.proxyConn, req, func() error { //nolint:bodyclose // finishReply closes it
		return writeRequest(s.proxyConn, req, true)
	}, func() (*http.Response, error) {
		return s.observeInterim(readUpstreamResponse(s.upstreamReader, req, s.cfg.Pseudonym))
	})
	if requestErr != nil {
		s.rejectUnsent(req, requestErr)
		return false
	}
	return s.finishReply(req, up, resp, clientErr, rerr)
}

// dropUnlessReusable closes the kept upstream connection unless it is open and
// silent. The check may take a byte from the connection, so its result must not
// be asked for twice.
func (s *ClientSession) dropUnlessReusable() {
	if err := checkReusable(s.proxyConn.Conn, s.upstreamReader); err != nil {
		s.dropProxyConn(err)
	}
}

// dropProxyConn closes the kept upstream connection, which err says is not
// reusable.
func (s *ClientSession) dropProxyConn(err error) {
	logNotReusable(err, s.clientAddr, s.cfg.Upstream)
	_ = s.proxyConn.Close()
	s.proxyConn = nil
}

// rejectUnsent logs and answers a request that the upstream proxy did not take.
func (s *ClientSession) rejectUnsent(req *http.Request, err error) {
	slog.Error("failed to write request to proxy", "error", err, "error_type", errConnectionTerminated.errorType, "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "method", req.Method, "host", req.Host)
	s.reject(req, errConnectionTerminated)
}

// relayReply reads the response to req, whose body is sent or on its way in up,
// and relays it. It reports whether the client connection may carry a further
// request.
func (s *ClientSession) relayReply(req *http.Request, up *upload) bool {
	resp, clientErr, err := readThroughInterim(s.conn, req, func() (*http.Response, error) { //nolint:bodyclose // finishReply closes it
		return s.observeInterim(readUpstreamResponse(s.upstreamReader, req, s.cfg.Pseudonym))
	}, up.continued)
	if requestErr := up.settle(resp, err); requestErr != nil {
		s.rejectUnsent(req, requestErr)
		return false
	}
	return s.finishReply(req, up, resp, clientErr, err)
}

// finishReply relays the final response, or reports the failure to get it.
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

// writeResponse relays one response to the client. relayResponse reads the body
// to its end, so no separate drain follows: a read or close failure on the body
// comes back as the error, and callers treat it as fatal because a failed write
// leaves the client stream misaligned (D2).
// Shutdown is checked against the context before serialization, independently
// of the idle-connection watcher. Do not hold s.mu across Write: cancellation
// must not block on or alter a response whose serialization has already begun.
func (s *ClientSession) writeResponse(resp *http.Response, server *responseConn) error {
	select {
	case <-s.ctx.Done():
		resp.Close = true
	default:
	}
	err := relayResponse(s.conn, resp, server)
	// Write has already closed the body when it succeeded; this close only
	// releases it on the error path.
	_ = resp.Body.Close()
	return err
}

// observeInterim records the first client response boundary. An HTTP/1.0
// client does not see interim responses and cannot persist anyway.
func (s *ClientSession) observeInterim(resp *http.Response, err error) (*http.Response, error) {
	if err == nil && isInterimResponse(resp) {
		s.interim = true
	}
	return resp, err
}
