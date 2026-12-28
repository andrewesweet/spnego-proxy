package bench

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("LAB_FAKE_PROXY") == "1" {
		fakeProxyMain(os.Args)
		return
	}
	os.Exit(m.Run())
}

var fakeProxyMemory [][]byte

func fakeProxyArgs(args []string) (addr, upstream string) {
	for i := 0; i < len(args)-1; i++ {
		switch args[i] {
		case "-addr":
			addr = args[i+1]
		case "-proxy":
			upstream = args[i+1]
		}
	}
	return
}

func fakeProxyMain(args []string) {
	addr, upstream := fakeProxyArgs(args)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake proxy:", err)
		os.Exit(2)
	}
	if file := os.Getenv("LAB_FAKE_PROFILE"); file != "" {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM)
		go func() {
			<-stop
			time.Sleep(100 * time.Millisecond)
			_ = os.WriteFile(file, []byte("profile"), 0o600)
			os.Exit(0)
		}()
	}
	var seq atomic.Uint64
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			br := bufio.NewReaderSize(c, 64*1024)
			var line string
			for {
				var err error
				line, err = br.ReadString('\n')
				if err != nil {
					return
				}
				for {
					h, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if h == "\r\n" || h == "\n" {
						break
					}
				}
				if self := strings.HasPrefix(line, "CONNECT "); self {
					break
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
					return
				}
			}
			target := strings.Fields(line)[1]
			u, err := net.DialTimeout("tcp", upstream, 5*time.Second)
			if err != nil {
				return
			}
			defer u.Close()
			tok := fmt.Sprintf("fake-%d-%d", os.Getpid(), seq.Add(1))
			req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Negotiate %s\r\n\r\n", target, target, tok)
			if _, err := io.WriteString(u, req); err != nil {
				return
			}
			ubr := bufio.NewReaderSize(u, 64*1024)
			for {
				h, err := ubr.ReadString('\n')
				if err != nil {
					return
				}
				if h == "\r\n" || h == "\n" {
					break
				}
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			cr := &firstReadAlloc{br: br, alloc: os.Getenv("LAB_FAKE_ALLOC") == "1"}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				io.Copy(c, ubr)
				_ = c.(*net.TCPConn).CloseWrite()
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(u, cr)
				_ = u.(*net.TCPConn).CloseWrite()
			}()
			wg.Wait()
		}()
	}
}

type firstReadAlloc struct {
	br    *bufio.Reader
	alloc bool
	once  sync.Once
}

func (r *firstReadAlloc) Read(p []byte) (int, error) {
	n, err := r.br.Read(p)
	if n > 0 && r.alloc {
		r.once.Do(func() {
			buf := make([]byte, 16<<20)
			for i := 0; i < len(buf); i += 4096 {
				buf[i] = 1
			}
			fakeProxyMemory = append(fakeProxyMemory, buf)
		})
	}
	return n, err
}
