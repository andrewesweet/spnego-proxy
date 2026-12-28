package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// mergeEnv combines base and override maps.
func mergeEnv(base, extra map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func (cc *CaseContext) startProxy(ctx context.Context, k *env.KDC, upstream string, extraEnv map[string]string, flags ...string) (*env.Proxy, error) {
	return startProxyRetry(ctx, cc.Bin, k, upstream, env.Limits{Workers: 2, CPUQuota: cc.cpuQuota}, mergeEnv(cc.BaseEnv, extraEnv), flags...)
}

func startProxyRetry(ctx context.Context, bin string, k *env.KDC, upstream string, limits env.Limits, envMap map[string]string, flags ...string) (*env.Proxy, error) {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		pctx := ctx
		if len(envMap) > 0 {
			pctx = env.WithEnv(ctx, envMap)
		}
		setupMu.Lock()
		p, err := env.StartProxy(pctx, bin, k, upstream, limits, flags...)
		setupMu.Unlock()
		if err == nil {
			return p, nil
		}
		last = err
		if !strings.Contains(err.Error(), "address already in use") {
			break
		}
		time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
	}
	return nil, last
}

// freeClosedAddr returns a loopback TCP address with nothing listening.
func freeClosedAddr() (string, error) {
	port, err := env.FreePort()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("127.0.0.1:%d", port), nil
}

func writePasswordTemp(dir, content string, mode os.FileMode) (string, error) {
	path := filepath.Join(dir, "password-"+fmt.Sprint(time.Now().UnixNano()))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", err
	}
	if err := os.Chmod(path, mode); err != nil {
		return "", err
	}
	return path, nil
}

func copyPasswordFile(k *env.KDC, content string, mode os.FileMode) (string, error) {
	parent := ""
	if k != nil {
		parent = k.Dir
	}
	dir, err := os.MkdirTemp(parent, "pw-")
	if err != nil {
		return "", err
	}
	return writePasswordTemp(dir, content, mode)
}

type binaryUsage struct {
	once  sync.Once
	flags map[string]bool
}

var binaryUsageCache sync.Map // binary path -> *binaryUsage

// hasFlag asks a binary for its usage once and reports whether -name is
// listed. The answer is cached for the run.
func (cc *CaseContext) hasFlag(ctx context.Context, name string) bool {
	v, _ := binaryUsageCache.LoadOrStore(cc.Bin, &binaryUsage{})
	u := v.(*binaryUsage)
	u.once.Do(func() {
		u.flags = map[string]bool{}
		code, _, errText, err := runBinary(ctx, cc.Bin, nil, "-h")
		if err != nil || code != 0 {
			return
		}
		for flagName := range splitHelpFlags(errText) {
			u.flags[flagName] = true
		}
	})
	return u.flags[name]
}

// proofLimitOffFlags adds -password-tries 0 only when the binary lists the
// flag, so cases about another promise are not stopped by BREAKER-15 when a
// correct proxy sends counted copies.
func (cc *CaseContext) proofLimitOffFlags(ctx context.Context, flags []string) []string {
	for _, f := range flags {
		if f == "-password-tries" || strings.HasPrefix(f, "-password-tries=") {
			return flags
		}
	}
	if !cc.hasFlag(ctx, "password-tries") {
		return flags
	}
	out := append([]string{}, flags...)
	out = append(out, "-password-tries", "0")
	return out
}

func (cc *CaseContext) startProxyNoProofLimit(ctx context.Context, k *env.KDC, upstream string, flags ...string) (*env.Proxy, error) {
	return cc.startProxy(ctx, k, upstream, nil, cc.proofLimitOffFlags(ctx, flags)...)
}

// RecordingUpstream accepts HTTP requests (including CONNECT as an ordinary
// request, replying 200 with no tunnel) for coded cases that only need a
// responsive upstream and request/token capture.
type RecordingUpstream struct {
	Addr string
	ln   net.Listener
	wg   sync.WaitGroup
	mu   sync.Mutex
	// OnRequest optionally returns raw response bytes; nil means 200 OK "OK".
	OnRequest func(req *Message) []byte

	connCount int
	reqs      []*Message
	closed    chan struct{}
	closeOnce sync.Once
}

func StartRecordingUpstream() (*RecordingUpstream, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, notMeasured("start the upstream: %w", err)
	}
	u := &RecordingUpstream{Addr: ln.Addr().String(), ln: ln, closed: make(chan struct{})}
	u.wg.Go(u.acceptLoop)
	return u, nil
}

func (u *RecordingUpstream) acceptLoop() {
	for {
		conn, err := u.ln.Accept()
		if err != nil {
			return
		}
		u.mu.Lock()
		u.connCount++
		u.mu.Unlock()
		u.wg.Go(func() {
			defer conn.Close()
			br := bufio.NewReader(conn)
			for {
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				req, err := ReadRequest(br, false)
				if err != nil {
					return
				}
				u.mu.Lock()
				u.reqs = append(u.reqs, req)
				cb := u.OnRequest
				u.mu.Unlock()
				var raw []byte
				if cb != nil {
					raw = cb(req)
				}
				if raw == nil {
					raw = []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
				}
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write(raw); err != nil {
					return
				}
			}
		})
	}
}

func (u *RecordingUpstream) Requests() []*Message {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]*Message, len(u.reqs))
	copy(out, u.reqs)
	return out
}

func (u *RecordingUpstream) Connections() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.connCount
}

func (u *RecordingUpstream) Close() {
	u.closeOnce.Do(func() {
		close(u.closed)
		_ = u.ln.Close()
	})
	done := make(chan struct{})
	go func() { u.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

// sendRawRequest dials proxyAddr, writes req, and reads one HTTP response.
func sendRawRequest(proxyAddr, req string, connect bool) (*Message, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	m, err := ReadResponse(br, connect)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// sendRawRequestRaw returns the raw bytes of one response until EOF, for
// proxy error responses that close the connection.
func sendRawRequestRaw(proxyAddr, req string, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	return io.ReadAll(conn)
}

func sendRequestAndRead(proxyAddr, req string) (*Message, error) {
	return sendRawRequest(proxyAddr, req, strings.HasPrefix(req, "CONNECT "))
}

// runBinary runs the contestant binary with args and returns exit code,
// stdout, stderr. It assumes the process exits on its own (CLI error cases).
func runBinary(ctx context.Context, bin string, extraEnv map[string]string, args ...string) (int, string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	envList := []string{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if _, override := extraEnv[name]; override {
			continue
		}
		if name == "NO_PROXY" || name == "no_proxy" {
			continue
		}
		envList = append(envList, kv)
	}
	for k, v := range extraEnv {
		envList = append(envList, k+"="+v)
	}
	cmd.Env = envList
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			err = nil
		}
	}
	return code, out.String(), errb.String(), err
}

func headerValue(m *Message, name string) string {
	return m.Joined(name)
}

func bodyString(m *Message) string { return string(m.Body) }

// waitExit waits for a proxy process to exit with timeout and returns code.
func waitExit(p *env.Proxy, timeout time.Duration) (int, error) {
	code, err := p.Wait(timeout)
	if err != nil {
		return -1, err
	}
	return code, nil
}

// sendSignal sends sig to the proxy process.
func sendSignal(p *env.Proxy, sig os.Signal) error {
	return p.Signal(sig)
}

// connectTimeoutAddr is a loopback TCP listener with a full accept queue and
// no reader, so a fresh connect gets no SYN-ACK and times out. It proves the
// dial timeout path rather than relying on a stalled application protocol.
type connectTimeoutAddr struct {
	addr string
	fd   int
	held []net.Conn
	once sync.Once
}

// startConnectTimeoutAddr creates the listener and fills its queue until a
// fresh dial times out, which checks the address is really silent first.
func startConnectTimeoutAddr() (*connectTimeoutAddr, error) {
	return silentLoopback(false)
}

func silentLoopback(ipv6 bool) (*connectTimeoutAddr, error) {
	family := syscall.AF_INET
	var sa syscall.Sockaddr = &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if ipv6 {
		family = syscall.AF_INET6
		sa = &syscall.SockaddrInet6{Addr: [16]byte{15: 1}}
	}
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("blackhole socket: %w", err)
	}
	fail := func(err error) (*connectTimeoutAddr, error) {
		_ = syscall.Close(fd)
		return nil, err
	}
	if err := syscall.Bind(fd, sa); err != nil {
		return fail(fmt.Errorf("blackhole bind: %w", err))
	}
	if err := syscall.Listen(fd, 1); err != nil {
		return fail(fmt.Errorf("blackhole listen: %w", err))
	}
	got, err := syscall.Getsockname(fd)
	if err != nil {
		return fail(fmt.Errorf("blackhole getsockname: %w", err))
	}
	b := &connectTimeoutAddr{fd: fd}
	if ipv6 {
		b.addr = net.JoinHostPort("::1", fmt.Sprint(got.(*syscall.SockaddrInet6).Port))
	} else {
		b.addr = net.JoinHostPort(net.IPv4(127, 0, 0, 1).String(), fmt.Sprint(got.(*syscall.SockaddrInet4).Port))
	}
	for range 32 {
		conn, err := net.DialTimeout("tcp", b.addr, 120*time.Millisecond)
		if err == nil {
			b.held = append(b.held, conn)
			continue
		}
		ne, ok := err.(net.Error)
		if !ok || !ne.Timeout() {
			b.Close()
			return nil, fmt.Errorf("blackhole fill dial: %w", err)
		}
		// Confirm with a fresh dial that the queue is now dropping SYNs.
		conn, err = net.DialTimeout("tcp", b.addr, 250*time.Millisecond)
		if err == nil {
			b.held = append(b.held, conn)
			continue
		}
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			b.Close()
			return nil, fmt.Errorf("blackhole verify dial: %w", err)
		}
		return b, nil
	}
	b.Close()
	return nil, errors.New("blackhole listener never filled its accept queue")
}

func (b *connectTimeoutAddr) Addr() string { return b.addr }

func (b *connectTimeoutAddr) Close() {
	b.once.Do(func() {
		_ = syscall.Close(b.fd)
		for _, c := range b.held {
			_ = c.Close()
		}
		b.held = nil
	})
}

// sleepCtx waits for d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var sigTerm = syscall.SIGTERM
