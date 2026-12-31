package proxy

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type cutBeforeUnlimited struct {
	net.Conn
	cut func()
}

func (c cutBeforeUnlimited) SetWriteDeadline(until time.Time) error {
	if until.IsZero() {
		c.cut()
	}
	return c.Conn.SetWriteDeadline(until)
}

func TestCutEndsAWriteToTLSWithoutIdleTimeout(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close() //nolint:errcheck // test cleanup
	var tun *tunnel
	transport := &tunnelConn{Conn: cutBeforeUnlimited{near, func() { tun.cut("write_timeout") }}, tlsTransport: true}
	tun = newTunnel(far, &upstreamTLSConn{transport: transport}, nil, nil, 0)
	transport.clock.Store(tun.clock)
	limit := time.AfterFunc(time.Second, func() { _ = near.Close() })
	defer limit.Stop()
	if _, err := transport.Write([]byte("x")); !isTimeoutError(err) {
		t.Errorf("the write ended with %v, want the timeout of the cut", err)
	}
}

func TestTLS12ReplyEndsABlockedUploadAtOnce(t *testing.T) {
	_, conn, peer, upstream := newTunnelTestConnections(t, "tls12")
	tun := newTunnel(conn, peer, nil, nil, time.Minute)
	tun.force = t.Context()
	upload := make(chan error, 1)
	go func() { _, err := peer.Write(make([]byte, 16<<20)); upload <- err }()
	tun.cut("client_aborted")
	select {
	case err := <-upload:
		t.Fatalf("the upload ended before the reply with %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	tun.replyTLS12()
	select {
	case err := <-upload:
		if !isTimeoutError(err) {
			t.Errorf("the upload ended with %v, want a timeout", err)
		}
	case <-time.After(time.Second):
		t.Error("the upload still waited for the server")
	}
	_ = upstream.Close()
	_ = peer.(*upstreamTLSConn).transport.Close()
	<-tun.tlsReply
}

type heldLimit struct {
	net.Conn
	before func()
}

func (c *heldLimit) SetWriteDeadline(until time.Time) error {
	if before := c.before; before != nil && time.Until(until) > lingerTimeout/2 {
		c.before = nil
		before()
	}
	return c.Conn.SetWriteDeadline(until)
}

func TestTLS12ReplyOutlastsTheLimitOfAnUpload(t *testing.T) {
	for _, at := range []string{"its own limit", "the limit of the cut"} {
		t.Run(at, func(t *testing.T) {
			_, conn, peer, upstream := newTunnelTestConnections(t, "tls12")
			tun := newTunnel(conn, peer, nil, nil, time.Minute)
			tun.force = t.Context()
			transport := peer.(*upstreamTLSConn).transport
			transport.clock.Store(tun.clock)
			held := &heldLimit{Conn: transport.Conn}
			held.before = func() {
				tun.cut("client_aborted")
				if at == "the limit of the cut" {
					held.before = tun.replyTLS12
				} else {
					tun.replyTLS12()
				}
			}
			transport.Conn = held
			if _, err := peer.Write([]byte("pending")); !isTimeoutError(err) {
				t.Errorf("the upload ended with %v, want a timeout", err)
			}
			if tun.tlsReply == nil {
				t.Fatal("no reply")
			}
			<-tun.tlsReply
			// The dropped record leaves a gap, so the server cannot read the alert.
			if got, err := io.ReadAll(upstream); len(got) > 0 || errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("the server got %q and %v, want only an alert", got, err)
			}
		})
	}
}
