package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"
)

// errUnsolicitedBytes reports bytes from a server that has no request to
// answer.
var errUnsolicitedBytes = errors.New("server sent bytes that answer no request")

// checkReusable reports whether another request may be sent on a connection
// whose last response has been read: nil when it is open and silent, io.EOF
// when the server closed it, and errUnsolicitedBytes when bytes are waiting.
// HTTP/1.1 matches responses to requests only by their order, so those bytes
// would be taken for the answer to the next request (RFC 9112 §9.2).
//
// The check sees what has reached this host. Bytes that arrive after it and
// before the real answer cannot be told apart from that answer.
func checkReusable(conn net.Conn, reader interface{ Buffered() int }) error {
	if reader.Buffered() > 0 {
		return errUnsolicitedBytes
	}
	if tc, ok := conn.(*upstreamTLSConn); ok {
		// A TLS record that was read with the last response is in neither
		// reader nor the socket. With an expired deadline, Read returns
		// such a record and never waits for the network.
		if err := readUntil(tc, time.Unix(1, 0)); err != nil {
			return err
		}
		conn = tc.transport.Conn
	}
	return checkSocketSilent(plainConn(conn))
}

// readUntil returns nil when a read on conn gets nothing before deadline. The
// connection must not be used after an error.
func readUntil(conn net.Conn, deadline time.Time) error {
	_ = conn.SetReadDeadline(deadline)
	n, err := conn.Read(make([]byte, 1))
	_ = conn.SetReadDeadline(time.Time{})
	switch {
	case n > 0:
		return errUnsolicitedBytes
	case err == nil:
		return io.ErrNoProgress
	case isTimeoutError(err):
		return nil
	default:
		return err
	}
}

// logNotReusable logs why a kept connection is replaced by a new one: a close is
// routine, unsolicited bytes are not.
func logNotReusable(err error, clientAddr, serverAddr string) {
	level := slog.LevelWarn
	if isExpectedCloseError(err) {
		level = slog.LevelDebug
	}
	slog.Log(context.Background(), level, "kept connection not reused", "error", err, "client_addr", clientAddr, "server_addr", serverAddr)
}
