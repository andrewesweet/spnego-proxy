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

// A FIN can be followed by a long download. Watch only for an abort,
// without taking any of the early tunnel bytes from the client.
func watchAbort(ctx context.Context, client net.Conn, cancel context.CancelFunc) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if socketAborted(client, true) {
				cancel()
				return
			}
		}
	}
}

func (s *ClientSession) connect(req *http.Request, direct bool, fast *[]byte) {
	s.reqReader.method = http.MethodConnect
	life, stop := context.WithCancel(s.forceContext())
	defer stop()
	ctx := life
	if s.cfg.TunnelSetupTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(life, s.cfg.TunnelSetupTimeout)
		defer cancel()
	}
	go watchAbort(life, s.conn, stop)
	if s.proxyConn != nil {
		_ = s.proxyConn.Close()
		s.proxyConn = nil
	}
	if !direct && fast == nil {
		injectForwardingHeaders(req, s.clientAddr, s.cfg.Forwarding)
		injectVia(req.Header, req.Proto, s.cfg.Pseudonym)
	}
	var prior *tokenGrant
	for {
		var grant tokenGrant
		var err error
		if !direct {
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
		setupFirst := endsFirst(ctx, s.cfg.DialTimeout)
		if direct {
			target, path = req.Host, "CONNECT"
			dialer := setupDialer(ctx, NewTCPDialer(s.cfg.DialTimeout))
			peer, err = dialer.DialContext(ctx, "tcp", target)
		} else {
			peer, err = dialUpstreamContext(ctx, target, s.cfg.UpstreamTLS)
		}
		if err != nil {
			if life.Err() == nil {
				pe := dialError(err, target)
				if setupFirst && deadlinePassed(ctx) && pe.statusCode == http.StatusGatewayTimeout {
					pe = setupTimeoutError(pe.errorType)
				}
				s.reportDialError(req, err, target, path, pe)
			}
			return
		}
		configureKeepAlive(s.conn, s.cfg.KeepAlive)
		configureKeepAlive(peer, s.cfg.KeepAlive)
		reader := newHeadReader(peer)
		if direct {
			resp := &http.Response{StatusCode: http.StatusOK, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
			injectVia(resp.Header, req.Proto, s.cfg.Pseudonym)
			s.commitTunnel(req, peer, reader, resp, nil, true)
			return
		}
		server := newResponseConn(peer, s.cfg.ResponseTimeout)
		reader.src.conn = server
		interrupt := context.AfterFunc(ctx, func() { _ = peer.Close() })
		slog.Debug("proxy request", "method", req.Method, "host", req.Host, "client_addr", s.clientAddr, "upstream_addr", target)
		if fast == nil {
			req.Header.Set(headerProxyAuthorization, negotiateScheme+grant.token)
			err = req.WriteProxy(peer)
		} else {
			head := (*fast)[:len(*fast)-len(crlf)]
			out := append(head, headerProxyAuthorization+": "+negotiateScheme...)
			out = append(append(out, grant.token...), crlf+crlf...)
			_, err = peer.Write(out)
			*fast = append(out[:len(head)], crlf...)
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
		closePeer := context.AfterFunc(life, func() { _ = peer.Close() })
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

// endsFirst reports whether ctx has a deadline that comes no later than a limit
// which starts now. A limit of 0 never ends.
func endsFirst(ctx context.Context, limit time.Duration) bool {
	deadline, ok := ctx.Deadline()
	return ok && (limit <= 0 || time.Until(deadline) <= limit)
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

func (s *ClientSession) setupTimeout(ctx context.Context, req *http.Request, kind string) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		writeHTTPError(s.conn, req, setupTimeoutError(kind))
	}
}

func (s *ClientSession) commitTunnel(req *http.Request, peer net.Conn, reader *headReader, resp *http.Response, reply []byte, direct bool) {
	if s.cfg.tunnels != nil {
		// Join before writing the 2xx. At D even a blocked write must
		// leave a reset on both sides and a final log line.
		s.cfg.tunnels.RLock()
		if !s.stopForce() || s.cfg.force.Err() != nil {
			s.cfg.tunnels.RUnlock()
			_ = peer.Close()
			return
		}
	}
	reader.src.conn = peer
	_ = peer.SetReadDeadline(time.Time{})
	t := newTunnel(s.conn, peer, s.reqReader, reader, s.cfg.IdleTimeout)
	t.target = req.Host
	if !direct {
		t.upstream = s.cfg.Upstream
	}
	t.force = s.forceContext()
	s.tunnel = t
	// The agreement is the first write towards the client. It must
	// share the tunnel's progress clocks and abort handling, without
	// blocking the upload or counting the head as tunnel payload.
	t.halves[1].agreement = func(client net.Conn) error {
		if reply != nil {
			_, err := client.Write(reply)
			return err
		}
		return writeConnectOK(client, resp)
	}
	slog.Debug("CONNECT tunnel established", "target", req.Host, "client_addr", s.clientAddr)
}
