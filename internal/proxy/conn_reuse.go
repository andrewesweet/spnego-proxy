package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"
)

var errUnsolicitedBytes = errors.New("server sent bytes that answer no request")

// checkReusable reports whether another request may be sent on a connection whose last response was read (RFC 9112 §9.2).
func checkReusable(conn net.Conn, reader interface{ Buffered() int }) error {
	if reader.Buffered() > 0 {
		return errUnsolicitedBytes
	}
	if tc, ok := conn.(*upstreamTLSConn); ok {
		// A TLS record read with the last response is in neither reader nor socket; an expired deadline returns it.
		if err := readUntil(tc, time.Unix(1, 0)); err != nil {
			return err
		}
		conn = tc.transport.Conn
	}
	return checkSocketSilent(plainConn(conn))
}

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

func logNotReusable(err error, clientAddr, serverAddr string) {
	level := slog.LevelWarn
	if isExpectedCloseError(err) {
		level = slog.LevelDebug
	}
	slog.Log(context.Background(), level, "kept connection not reused", "error", err, "client_addr", clientAddr, "server_addr", serverAddr)
}
