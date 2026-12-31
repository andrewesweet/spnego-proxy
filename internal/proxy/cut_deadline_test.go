package proxy

import (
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
