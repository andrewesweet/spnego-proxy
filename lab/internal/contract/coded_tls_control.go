package contract

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func init() {
	registerCoded(CodedCase{
		ID: "rule-promise-tunnel-16-tls-control", Catalogue: "FEAT-RULE-41", Parallel: true,
		Catches: "takes a session ticket or a key update of the upstream proxy for progress of the tunnel, and so sets the idle clock back",
		Run:     runTunnel16TLSControl,
	})
}

// tlsControls are messages of TLS 1.3 that a server may send at any time after
// the handshake. None of them carries a byte of the tunnel.
var tlsControls = map[string]func(*tls13Writer) error{
	"ticket":           (*tls13Writer).ticket,
	"key-update":       func(w *tls13Writer) error { return w.keyUpdate(false) },
	"key-update-asked": func(w *tls13Writer) error { return w.keyUpdate(true) },
}

func runTunnel16TLSControl(ctx context.Context, cc *CaseContext) error {
	return ptTunnel16Env(ctx, cc, func(k *env.KDC, fx *tlsFixtures) error {
		runs := map[string]func() error{}
		for name, send := range tlsControls {
			runs[name] = func() error { return tunnel16TLSControl(ctx, cc, k, fx, send) }
		}
		return together(runs)
	})
}

// tunnel16TLSControl sends one message and a byte of payload, which shows that
// the proxy has taken the message. From then on only messages come. T must cut
// the tunnel as if nothing had come.
func tunnel16TLSControl(ctx context.Context, cc *CaseContext, k *env.KDC, fx *tlsFixtures, send func(*tls13Writer) error) error {
	const (
		T     = 2 * time.Second
		every = 700 * time.Millisecond
		// A proxy that cannot ask for acknowledgements may wait for F after the cut.
		latest = T + ptF + ptTol
	)
	var secrets tls13Secrets
	sent := make(chan time.Time, 1)
	srv, err := ptStartServer(secrets.config(ptNewTLS13Server(fx)), func(pc *ptConn) {
		req, err := ReadRequest(bufio.NewReader(pc.conn), true)
		if err != nil || req.Method != "CONNECT" {
			pc.srv.AddErr("want a CONNECT, read %+v: %v", req, err)
			return
		}
		w, err := secrets.writer(pc.conn.(*tls.Conn), pc.raw)
		if err != nil {
			pc.srv.AddVoid("%v", err)
			return
		}
		if _, err := io.WriteString(w, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			pc.srv.AddErr("write 200: %v", err)
			return
		}
		// It reads the answer to a key update, and the end.
		stream := ptStartStream(pc.conn)
		if err := send(w); err != nil {
			pc.srv.AddErr("first message: %v", err)
			return
		}
		at := time.Now()
		if _, err := io.WriteString(w, "x"); err != nil {
			pc.srv.AddErr("payload: %v", err)
			return
		}
		sent <- at
		tick := time.NewTicker(every)
		defer tick.Stop()
		for end := time.After(latest + ptTol); ; {
			select {
			case <-tick.C:
				if send(w) != nil {
					return // the cut has come
				}
			case <-stream.done:
				return
			case <-end:
				return
			}
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	p, err := cc.startProxy(ctx, k, srv.Addr(), nil,
		"-connect-ports", "443", "-idle-timeout", T.String(), "-upstream-tls", "-upstream-ca", fx.caFile)
	if err != nil {
		return err
	}
	defer p.Stop()
	conn, err := ptDialProxy(ctx, p.Addr)
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	defer conn.Close()
	resp, br, err := ptOpenTunnel(conn, "example.com:443")
	if err != nil {
		return errors.Join(srv.verdict(), err)
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("CONNECT status: want 200, got %d", resp.StatusCode)
	}
	stream := ptStartStream(br)
	if data, ok := stream.WaitLen(1, T-ptTol); !ok || string(data) != "x" {
		return errors.Join(srv.verdict(), fmt.Errorf("the payload after the first message did not arrive: got %s", rawSnippet(data, 128)))
	}
	seen := time.Now()
	from := <-sent
	data, rerr, at, timedOut := stream.Wait(time.Until(seen.Add(latest)))
	if err := srv.verdict(); err != nil {
		return err
	}
	switch {
	case timedOut:
		return fmt.Errorf("the tunnel is still open %s after its last byte with -idle-timeout %s. Only TLS messages without payload came every %s", latest, T, every)
	case string(data) != "x":
		return wireFailure("the client got %s, want only the payload", rawSnippet(data, 128))
	case !ptIsReset(rerr):
		return fmt.Errorf("the client's connection ended with %w, want a reset at -idle-timeout", rerr)
	case at.Sub(from) < T-ptTol:
		return fmt.Errorf("the tunnel was cut %s after its last byte, before -idle-timeout %s", at.Sub(from).Round(time.Millisecond), T)
	}
	return nil
}
