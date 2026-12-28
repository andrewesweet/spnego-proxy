package proxy

import (
	"context"
	"io"
	"net"
	"time"
)

// lingerTimeout limits how long a finished client connection stays half-open.
const lingerTimeout = 5 * time.Second

// finishClientConn ends the response stream and then discards what the client
// still sends, until the client closes, lingerTimeout has passed in all, or ctx
// is done. The caller closes conn.
//
// Closing a socket with unread bytes makes the kernel send a reset, which can
// discard an answer that the client has not read yet (RFC 9112 §9.6). A client
// that is refused in the middle of an upload would see a reset and no reason.
func finishClientConn(ctx context.Context, conn net.Conn) {
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		return
	}
	if err := closeWrite(conn); err != nil {
		return // already closed or reset
	}
	drainClient(ctx, conn, time.Now().Add(lingerTimeout))
}

// endClientConn is finishClientConn and the close.
func endClientConn(ctx context.Context, conn net.Conn) {
	finishClientConn(ctx, conn)
	_ = conn.Close()
}

func drainClient(ctx context.Context, conn net.Conn, deadline time.Time) {
	_ = conn.SetReadDeadline(deadline)
	// Shutdown waits for every session, so it ends the wait. AfterFunc is set
	// after the deadline: its own deadline must be the later one.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	_, _ = io.Copy(io.Discard, conn)
}
