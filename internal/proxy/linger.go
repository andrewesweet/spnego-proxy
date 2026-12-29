package proxy

import (
	"context"
	"io"
	"net"
	"time"
)

const lingerTimeout = 5 * time.Second

// finishClientConn ends the response stream and then discards what the client
// still sends until it closes, lingerTimeout passes, or ctx is done. Closing
// with unread bytes makes the kernel send a reset that can discard an unread
// answer (RFC 9112 §9.6). The caller closes conn.
func finishClientConn(ctx context.Context, conn net.Conn) {
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		return
	}
	if err := closeWrite(conn); err != nil {
		return
	}
	drainClient(ctx, conn, time.Now().Add(lingerTimeout))
}

func endClientConn(ctx context.Context, conn net.Conn) {
	finishClientConn(ctx, conn)
	_ = conn.Close()
}

func drainClient(ctx context.Context, conn net.Conn, deadline time.Time) {
	_ = conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	_, _ = io.Copy(io.Discard, conn)
}
