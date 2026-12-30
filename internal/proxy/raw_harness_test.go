package proxy

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

const rawIOTimeout = 5 * time.Second

// Only root can listen on port 1, so no other test takes it. A port that was
// just freed can go to the next listener.
const refusingAddress = "127.0.0.1:1"

type rawTCPServer struct {
	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func startRawTCPServer(t *testing.T, handle func(net.Conn)) *rawTCPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw server: %v", err)
	}
	s := &rawTCPServer{ln: ln, conns: make(map[net.Conn]struct{})}
	s.wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.conns == nil {
				s.mu.Unlock()
				_ = conn.Close()
				return
			}
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			s.wg.Go(func() {
				defer func() {
					_ = conn.Close()
					s.mu.Lock()
					delete(s.conns, conn)
					s.mu.Unlock()
				}()
				handle(conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.conns = nil
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func (s *rawTCPServer) Addr() string { return s.ln.Addr().String() }

func dialRawClient(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, rawIOTimeout)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(rawIOTimeout)); err != nil {
		t.Fatalf("set client deadline: %v", err)
	}
	return conn
}

func writeProxyGet(t *testing.T, w io.Writer, host, path string) {
	t.Helper()
	if _, err := fmt.Fprintf(w, "GET http://%s%s HTTP/1.1\r\nHost: %s\r\n\r\n", host, path, host); err != nil {
		t.Fatalf("write request: %v", err)
	}
}
