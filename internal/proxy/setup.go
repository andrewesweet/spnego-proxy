package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"
)

func (s *ClientSession) forceContext() context.Context {
	if s.cfg.force != nil {
		return s.cfg.force
	}
	return context.Background()
}

// connect sets up the tunnel for req. fast holds the rewritten head if req came
// the short way. begun, if not nil, says what the first attempt has done already.
func (s *ClientSession) connect(req *http.Request, direct bool, fast *[]byte, begun *begunSetup) {
	s.reqReader.method = http.MethodConnect
	start := time.Now()
	if begun != nil {
		start = begun.start
	}
	ctx := newSetupContextSince(start, s.forceContext(), s.conn, s.cfg.TunnelSetupTimeout)
	defer ctx.end()
	if s.proxyConn != nil {
		_ = s.proxyConn.Close()
		s.proxyConn = nil
	}
	if !direct && fast == nil {
		injectForwardingHeaders(req, s.clientAddr, s.cfg.Forwarding)
		injectVia(req.Header, req.Proto, s.cfg.Pseudonym)
	}
	var prior *tokenGrant
	for ; ; begun = nil {
		var grant tokenGrant
		var err error
		if begun != nil {
			grant = begun.grant
			if begun.dialing.IsZero() {
				begun = nil
				if ctx.Err() != nil {
					s.setupTimeout(ctx, req, errorTypeProxyInternalError)
					return
				}
			}
		} else if !direct {
			grant, err = getGrant(ctx, s.cfg.Provider, prior)
			if ctx.Err() != nil {
				s.setupTimeout(ctx, req, errorTypeProxyInternalError)
				return
			}
			if err != nil {
				pe := tokenErrorToProxyError(err)
				if prior != nil {
					pe = errUpstreamAuthRejected
				}
				slog.Error("failed to get SPNEGO token", "error", err, "error_type", pe.errorType, "client_addr", s.clientAddr, "upstream_addr", s.cfg.Upstream, "method", req.Method, "host", req.Host)
				writeHTTPError(s.conn, req, pe)
				return
			}
		}
		var peer net.Conn
		target, path := s.cfg.Upstream, ""
		dialing, dialLimit := time.Now(), s.cfg.DialTimeout
		if begun != nil {
			dialing, dialLimit = begun.dialing, upstreamDialLimit(&s.cfg)
			peer, err = begun.peer, begun.dialErr
		} else if direct {
			target, path = req.Host, "CONNECT"
			dialer := setupDialer(ctx, NewTCPDialer(s.cfg.DialTimeout))
			peer, err = dialer.DialContext(ctx, "tcp", target)
		} else {
			dialLimit = upstreamDialLimit(&s.cfg)
			peer, err = dialUpstreamContext(ctx, target, s.cfg.UpstreamTLS)
		}
		if err != nil {
			if !ctx.gone() {
				pe := dialError(err, target)
				if pe.statusCode == http.StatusGatewayTimeout && setupEndedDial(ctx, dialing, dialLimit) {
					pe = setupTimeoutError(pe.errorType)
				}
				s.reportDialError(req, err, target, path, pe)
			}
			return
		}
		s.configureKeepAlives(peer)
		reader := newHeadReader(peer)
		if direct {
			resp := &http.Response{StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
			injectVia(resp.Header, req.Proto, s.cfg.Pseudonym)
			s.commitTunnel(req, peer, reader, resp, nil, true)
			return
		}
		server := newResponseConn(peer, s.cfg.ResponseTimeout)
		reader.src.conn = server
		if begun != nil {
			begun.expectAnswer(reader, server)
		}
		interrupt := ctx.AfterFunc(func() { _ = peer.Close() })
		slog.Debug("proxy request", "method", req.Method, "host", req.Host, "client_addr", s.clientAddr, "upstream_addr", target)
		switch {
		case begun != nil && begun.sent:
			err = begun.sendErr
		case fast == nil:
			req.Header.Set(headerProxyAuthorization, negotiateScheme+grant.token)
			err = req.WriteProxy(peer)
		default:
			_, err = peer.Write(authorizeHead(fast, grant.token))
			restoreHead(fast)
		}
		if err != nil {
			interrupt()
			_ = peer.Close()
			if ctx.Err() != nil {
				s.setupTimeout(ctx, req, "connection_write_timeout")
			} else {
				s.rejectUnsent(req, err)
			}
			return
		}
		if fast != nil {
			if head := reader.peekHead(); len(head) > 0 {
				if reply, ok := appendFastConnectReply(nil, head, s.cfg.Pseudonym); ok && interrupt() {
					_, _ = reader.Discard(len(head))
					s.commitTunnel(req, peer, reader, nil, reply, false)
					return
				}
			}
		}
		resp, clientErr, readErr := readThroughInterim(s.conn, req, func() (*http.Response, error) { //nolint:bodyclose // relayResponse owns refusals, successful CONNECT hands the stream to the tunnel
			return readUpstreamResponse(reader, req, s.cfg.Pseudonym)
		}, nil)
		if !interrupt() || ctx.Err() != nil {
			_ = peer.Close()
			s.setupTimeout(ctx, req, "http_response_timeout")
			return
		}
		if clientErr != nil {
			_ = peer.Close()
			logForwardError(clientErr, peer.RemoteAddr(), s.conn.RemoteAddr())
			return
		}
		if errors.Is(readErr, errUpstreamRejectedAuth) && prior == nil {
			_ = peer.Close()
			prior = &grant
			continue
		}
		if readErr != nil {
			pe := logUpstreamResponseError(peer, readErr, s.clientAddr)
			_ = peer.Close()
			writeHTTPError(s.conn, req, pe)
			return
		}
		if resp.StatusCode/100 == 2 {
			s.commitTunnel(req, peer, reader, resp, nil, false)
			return
		}
		ctx.hasAnswer()
		closePeer := ctx.AfterFunc(func() { _ = peer.Close() })
		resp.Close = true
		appendHeaderValue(resp.Header, headerProxyStatus, "spnego-proxy; received-status="+strconv.Itoa(resp.StatusCode))
		// Chunk a close-delimited refusal where possible. A cut during
		// shutdown then cannot be mistaken for a complete response.
		if resp.ContentLength < 0 && req.ProtoAtLeast(1, 1) && !endsAtHead(resp) {
			resp.TransferEncoding = []string{"chunked"}
		}
		client := trackTunnelActivity(s.conn, newTunnelClock(lingerTimeout))
		if err := relayResponse(client, resp, server); err != nil {
			logForwardError(err, peer.RemoteAddr(), s.conn.RemoteAddr())
			_ = s.conn.Close()
		}
		closePeer()
		_ = peer.Close()
		slog.Debug("upstream rejected CONNECT", "status", resp.StatusCode, "client_addr", s.clientAddr)
		return
	}
}

// upstreamDialLimit returns the limit for a dial to the upstream proxy, or 0.
func upstreamDialLimit(cfg *Config) time.Duration {
	if d := cfg.UpstreamTLS.Dialer; d != nil {
		return d.Timeout
	}
	return 0
}

// authorizeHead returns the rewritten head in fast with the token in it.
func authorizeHead(fast *[]byte, token string) []byte {
	out := append((*fast)[:len(*fast)-len(crlf)], headerProxyAuthorization+": "+negotiateScheme...)
	out = append(append(out, token...), crlf+crlf...)
	*fast = out[:len(*fast)]
	return out
}

// restoreHead takes the token out again, for another attempt.
func restoreHead(fast *[]byte) {
	copy((*fast)[len(*fast)-len(crlf):], crlf)
}

// deadlinePassed reports whether ctx has reached its deadline. A dial watches
// the deadline by itself and can fail before the timer of ctx has fired, so
// ctx.Err alone may still be nil.
func deadlinePassed(ctx context.Context) bool {
	if err := ctx.Err(); err != nil {
		return errors.Is(err, context.DeadlineExceeded)
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// setupEndedDial reports whether a dial that began at start and had its own limit
// timed out because of the limit for the setup. Both may have passed by now, and
// the earlier one ended the dial.
func setupEndedDial(ctx context.Context, start time.Time, limit time.Duration) bool {
	deadline, _ := ctx.Deadline()
	return deadlinePassed(ctx) && (limit == 0 || !deadline.After(start.Add(limit)))
}

func (s *ClientSession) setupTimeout(ctx context.Context, req *http.Request, kind string) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		writeHTTPError(s.conn, req, setupTimeoutError(kind))
	}
}

func (s *ClientSession) commitTunnel(req *http.Request, peer net.Conn, reader *headReader, resp *http.Response, reply []byte, direct bool) {
	// Join before writing the 2xx. At D even a blocked write must
	// leave a reset on both sides and a final log line.
	if !s.joinGroup() {
		_ = peer.Close()
		return
	}
	reader.src.conn = peer
	_ = peer.SetReadDeadline(time.Time{})
	// Both readers use the connections that the tunnel has. A cut stops a read
	// by a deadline there, which a directConn above would take back.
	client := plainConn(s.conn)
	s.reqReader.src.conn = client
	t := newTunnel(client, peer, s.reqReader, reader, s.cfg.IdleTimeout)
	t.group = s.cfg.tunnels
	t.target = req.Host
	if !direct {
		t.upstream = s.cfg.Upstream
	}
	t.force = s.forceContext()
	s.tunnel = t
	// The agreement is the first write towards the client. It must
	// share the tunnel's progress clocks and abort handling, without
	// blocking the upload or counting the head as tunnel payload.
	t.halves[1].agreement = reply
	if reply == nil {
		t.halves[1].agreement = connectOK(resp)
	}
	slog.Debug("CONNECT tunnel established", "target", req.Host, "client_addr", s.clientAddr)
}
