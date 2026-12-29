package proxy

import (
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

func newResponseBuffer(conn net.Conn) *responseBuffer {
	b := responseBufferPool.Get().(*responseBuffer)
	b.conn, b.n, b.err = conn, 0, nil
	return b
}

func (b *responseBuffer) release() {
	b.conn, b.err = nil, nil
	responseBufferPool.Put(b)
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
	parts := net.Buffers{b.buf[:held], p}
	n, err := parts.WriteTo(b.conn)
	b.err = err
	return max(int(n)-held, 0), err
}

func (b *responseBuffer) flush() error {
	if b.err != nil || b.n == 0 {
		return b.err
	}
	_, b.err = b.conn.Write(b.buf[:b.n])
	b.n = 0
	return b.err
}
