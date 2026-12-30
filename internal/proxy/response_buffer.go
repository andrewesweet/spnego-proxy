package proxy

import (
	"io"
	"net"
	"sync"
)

const responseBufferSize = 8 << 10

var responseBufferPool = sync.Pool{New: func() any { return new(responseBuffer) }}

// net/http writes the status line, each field and the body on their own.
type responseBuffer struct {
	conn net.Conn
	n    int
	err  error
	buf  [responseBufferSize]byte
}

func (c *responseConn) writeBuffered(client net.Conn, write func(io.Writer) error) error {
	b := responseBufferPool.Get().(*responseBuffer)
	b.conn, b.n, b.err = client, 0, nil
	c.beforeWait = b.flush
	err := write(b)
	c.beforeWait = nil
	if ferr := b.flush(); err == nil {
		err = ferr
	}
	b.conn, b.err = nil, nil
	responseBufferPool.Put(b)
	return err
}

func (b *responseBuffer) Write(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.n+len(p) <= len(b.buf) {
		b.n += copy(b.buf[b.n:], p)
		return len(p), nil
	}
	if b.n == 0 {
		n, err := b.conn.Write(p)
		b.err = err
		return n, err
	}
	held := b.n
	b.n = 0
	n, err := writeParts(b.conn, net.Buffers{b.buf[:held], p})
	b.err = err
	return max(int(n)-held, 0), err
}

type partsWriter interface {
	writeParts(parts net.Buffers) (int64, error)
}

// net.Buffers needs one system call only on a connection of package net.
func writeParts(conn net.Conn, parts net.Buffers) (int64, error) {
	if w, ok := conn.(partsWriter); ok {
		return w.writeParts(parts)
	}
	return parts.WriteTo(conn)
}

func (b *responseBuffer) flush() error {
	if b.err != nil || b.n == 0 {
		return b.err
	}
	_, b.err = b.conn.Write(b.buf[:b.n])
	b.n = 0
	return b.err
}
