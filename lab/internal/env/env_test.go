package env

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

var testProxyBin string

func TestMain(m *testing.M) {
	if os.Getenv("LAB_HELPER") == "1" {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "lab-env-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "env test: mktemp:", err)
		os.Exit(1)
	}
	c, err := LoadContestant("go")
	if err != nil {
		fmt.Fprintln(os.Stderr, "env test: load contestant:", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	testProxyBin = filepath.Join(dir, "spnego-proxy")
	err = c.BuildTo(ctx, "dev", testProxyBin)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "env test: build:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func waitUntil(t *testing.T, timeout time.Duration, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitTokenCount(t *testing.T, s *upstream.Server, n int) []string {
	t.Helper()
	var sample []string
	waitUntil(t, 5*time.Second, fmt.Sprintf("%d token samples", n), func() bool {
		st := s.Stats()
		sample = st.TokenSample
		return len(sample) >= n
	})
	return sample
}

func waitASReqs(t *testing.T, k *KDC, want int) {
	t.Helper()
	var got int
	waitUntil(t, 3*time.Second, fmt.Sprintf("%d AS_REQ lines", want), func() bool {
		n, err := k.ASReqs()
		if err != nil {
			t.Fatal(err)
		}
		got = n
		return n >= want
	})
	if got != want {
		t.Fatalf("AS_REQ lines = %d, want exactly %d", got, want)
	}
}

func readHead(t *testing.T, br *bufio.Reader) (int, map[string]string) {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("bad status line %q", line)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("bad status line %q", line)
	}
	headers := map[string]string{}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok {
			headers[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	return code, headers
}

func readBody(t *testing.T, br *bufio.Reader, headers map[string]string) []byte {
	t.Helper()
	n, _ := strconv.Atoi(headers["content-length"])
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

func proxyGET(t *testing.T, proxyAddr, target string) (int, map[string]string, []byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: any\r\nConnection: close\r\n\r\n", target)
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	code, h := readHead(t, br)
	var body []byte
	if cl := h["content-length"]; cl != "" && cl != "0" {
		body = readBody(t, br, h)
	}
	return code, h, body
}

func startKDC(t *testing.T) *KDC {
	t.Helper()
	k, err := StartKDC(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Stop() })
	return k
}

func startProxyFor(t *testing.T, k *KDC, l Limits, envMap map[string]string, extra ...string) (*Proxy, *upstream.Server) {
	t.Helper()
	up, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })
	ctx := context.Background()
	if envMap != nil {
		ctx = WithEnv(ctx, envMap)
	}
	p, err := StartProxy(ctx, testProxyBin, k, up.Addr, l, extra...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Stop() })
	return p, up
}

func TestLoadContestantAndEnvFor(t *testing.T) {
	c, err := LoadContestant("go")
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "go" || c.Dir != "." || c.Build["dev"] == "" || c.Build["release"] == "" {
		t.Fatalf("unexpected contestant: %+v", c)
	}
	if _, err := LoadContestant("no-such-contestant"); err == nil {
		t.Fatal("missing contestant loaded")
	}
	env := c.EnvFor(Limits{Workers: 4})
	if env["GOMAXPROCS"] != "4" {
		t.Fatalf("EnvFor GOMAXPROCS = %q, want 4", env["GOMAXPROCS"])
	}
}

func TestTwoKDCsAtOnce(t *testing.T) {
	var wg sync.WaitGroup
	kds := make([]*KDC, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			kds[i], errs[i] = StartKDC(context.Background())
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("KDC %d: %v", i, err)
		}
		t.Cleanup(func() { _ = kds[i].Stop() })
	}
	if kds[0].Dir == kds[1].Dir || kds[0].port == kds[1].port {
		t.Fatalf("KDCs collided: dirs %q/%q ports %d/%d", kds[0].Dir, kds[1].Dir, kds[0].port, kds[1].port)
	}
	tokens := make([]string, 2)
	for i, k := range kds {
		p, up := startProxyFor(t, k, Limits{Workers: 1, MemoryMax: "256M", TasksMax: 128}, nil)
		code, _, body := proxyGET(t, p.Addr, "http://any/bytes/64?seed=1")
		if code != 200 || len(body) != 64 {
			t.Fatalf("KDC %d GET status=%d len=%d", i, code, len(body))
		}
		tokens[i] = waitTokenCount(t, up, 1)[0]
		princ, err := VerifyToken(k, tokens[i])
		if err != nil {
			t.Fatalf("KDC %d verify: %v", i, err)
		}
		if princ != k.User+"@"+k.Realm {
			t.Fatalf("KDC %d principal = %q", i, princ)
		}
		waitASReqs(t, k, 2)
	}
	if _, err := VerifyToken(kds[1], tokens[0]); err == nil {
		t.Fatal("KDC 1 accepted KDC 0's token")
	}
}

func TestGoProxyTokenVerifyAndFlippedByte(t *testing.T) {
	k := startKDC(t)
	p, up := startProxyFor(t, k, Limits{Workers: 1, MemoryMax: "256M", TasksMax: 128}, nil)
	code, _, body := proxyGET(t, p.Addr, "http://any/bytes/256?seed=3")
	if code != 200 || len(body) != 256 {
		t.Fatalf("GET status=%d len=%d", code, len(body))
	}
	tok := waitTokenCount(t, up, 1)[0]
	princ, err := VerifyToken(k, tok)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if princ != "alice@TEST.LOCAL" {
		t.Fatalf("principal = %q", princ)
	}
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		t.Fatalf("token is not base64: %v", err)
	}
	raw[len(raw)/2] ^= 0x01
	flipped := base64.StdEncoding.EncodeToString(raw)
	if _, err := VerifyToken(k, flipped); err == nil {
		t.Fatal("flipped token was accepted")
	}

	// The next request has the same ticket and another authenticator.
	if code, _, _ := proxyGET(t, p.Addr, "http://any/bytes/256?seed=4"); code != 200 {
		t.Fatalf("second GET status=%d", code)
	}
	one, err := InspectToken(k, tok)
	if err != nil {
		t.Fatal(err)
	}
	two, err := InspectToken(k, waitTokenCount(t, up, 2)[1])
	if err != nil {
		t.Fatal(err)
	}
	if one.Ticket == "" || one.Ticket != two.Ticket {
		t.Fatalf("tickets %q and %q, want the same one", one.Ticket, two.Ticket)
	}
	if one.CTime == two.CTime && one.CUSec == two.CUSec {
		t.Fatalf("both authenticators have the time %s and %d µs", one.CTime, one.CUSec)
	}
	waitASReqs(t, k, 2)
}

func TestSetPasswordWhileRunning(t *testing.T) {
	k := startKDC(t)
	const newPass = "new-pass-99"
	if err := k.SetPassword(newPass); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(k.PasswordFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "correct-horse-1" {
		t.Fatalf("SetPassword changed PasswordFile to %q", data)
	}
	if err := os.WriteFile(k.PasswordFile, []byte(newPass), 0o600); err != nil {
		t.Fatal(err)
	}
	p, up := startProxyFor(t, k, Limits{Workers: 1, MemoryMax: "256M", TasksMax: 128}, nil)
	code, _, body := proxyGET(t, p.Addr, "http://any/bytes/128?seed=5")
	if code != 200 || len(body) != 128 {
		t.Fatalf("GET status=%d len=%d", code, len(body))
	}
	tok := waitTokenCount(t, up, 1)[0]
	if _, err := VerifyToken(k, tok); err != nil {
		t.Fatalf("verify after password change: %v", err)
	}
	waitASReqs(t, k, 2)
}

func TestUsageCPUAndPinning(t *testing.T) {
	k := startKDC(t)
	t.Setenv("NO_PROXY", "127.0.0.1")
	t.Setenv("no_proxy", "127.0.0.1")
	l := Limits{CPUs: "0", MemoryMax: "128M", TasksMax: 64, Workers: 2}
	p, up := startProxyFor(t, k, l, map[string]string{
		"GOMAXPROCS": "$WORKERS",
		"LAB_EXTRA":  "yes",
	})

	cpus, err := procCPUs(p.PID)
	if err != nil {
		t.Fatal(err)
	}
	if !sameCPUs(cpus, []int{0}) {
		t.Fatalf("Cpus_allowed_list = %v, want [0]", cpus)
	}
	if data, err := os.ReadFile(filepath.Join(p.cgroupPath, "pids.max")); err != nil || strings.TrimSpace(string(data)) != "64" {
		t.Fatalf("pids.max = %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(p.cgroupPath, "memory.max")); err != nil || strings.TrimSpace(string(data)) != strconv.Itoa(128<<20) {
		t.Fatalf("memory.max = %q, %v", data, err)
	}
	environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", p.PID))
	if err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{}
	for _, kv := range strings.Split(string(environ), "\x00") {
		if name, value, ok := strings.Cut(kv, "="); ok {
			envMap[name] = value
		}
	}
	if envMap["GOMAXPROCS"] != "2" || envMap["LAB_EXTRA"] != "yes" {
		t.Fatalf("process env GOMAXPROCS=%q LAB_EXTRA=%q", envMap["GOMAXPROCS"], envMap["LAB_EXTRA"])
	}
	if _, ok := envMap["NO_PROXY"]; ok {
		t.Fatal("NO_PROXY was passed to proxy")
	}
	if _, ok := envMap["no_proxy"]; ok {
		t.Fatal("no_proxy was passed to proxy")
	}

	before, err := p.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if before.PSS <= 0 || before.RSS <= 0 || before.CgroupBytes <= 0 || before.Threads < 1 || before.FDs < 3 {
		t.Fatalf("implausible initial usage: %+v", before)
	}
	for i := 0; i < 5; i++ {
		code, _, body := proxyGET(t, p.Addr, fmt.Sprintf("http://any/bytes/64?seed=%d", i))
		if code != 200 || len(body) != 64 {
			t.Fatalf("GET %d status=%d len=%d", i, code, len(body))
		}
	}
	after, err := p.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if after.CPU <= before.CPU {
		t.Fatalf("CPU did not grow: before=%s after=%s", before.CPU, after.CPU)
	}
	if after.CgroupPeak < after.CgroupBytes {
		t.Fatalf("CgroupPeak %d < CgroupBytes %d", after.CgroupPeak, after.CgroupBytes)
	}
	st := up.Stats()
	if st.Requests != 5 || len(st.Violations) != 0 {
		t.Fatalf("upstream stats = %+v", st)
	}
}

func TestContextCancellationStopsProxy(t *testing.T) {
	k := startKDC(t)
	up, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	p, err := StartProxy(ctx, testProxyBin, k, up.Addr, Limits{Workers: 1, MemoryMax: "128M", TasksMax: 64})
	if err != nil {
		t.Fatal(err)
	}
	pid := p.PID
	cancel()
	waitUntil(t, 5*time.Second, "proxy exit after cancel", func() bool {
		return !pidAlive(pid)
	})
	waitDone := make(chan struct{})
	go func() {
		_, _ = p.Wait(2 * time.Second)
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Wait hung after context cancel")
	}
	if err := p.Stop(); err != nil {
		t.Fatalf("Stop after cancel: %v", err)
	}
}

func TestSignalAndWait(t *testing.T) {
	k := startKDC(t)
	p, _ := startProxyFor(t, k, Limits{Workers: 1, MemoryMax: "128M", TasksMax: 64}, nil)
	// StartProxy only waits for the listener, which exists before main installs
	// its signal handler. Serve one request so SIGTERM reaches that handler.
	code, _, body := proxyGET(t, p.Addr, "http://any/bytes/64?seed=signal")
	if code != 200 || len(body) != 64 {
		t.Fatalf("warm-up GET status=%d len=%d", code, len(body))
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	code, err := p.Wait(5 * time.Second)
	if err != nil {
		t.Fatalf("Wait after SIGTERM: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if err := p.Stop(); err != nil {
		t.Fatalf("Stop after exit: %v", err)
	}
}

func TestKillingParentLeavesNoProxyRunning(t *testing.T) {
	k := startKDC(t)
	up, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperStartProxy$")
	cmd.Env = append(os.Environ(),
		"LAB_HELPER=1",
		"LAB_PROXY_BIN="+testProxyBin,
		"LAB_UPSTREAM="+up.Addr,
		"LAB_KRB5CONF="+k.Krb5Conf,
		"LAB_USER="+k.User,
		"LAB_REALM="+k.Realm,
		"LAB_PASSFILE="+k.PasswordFile,
		"LAB_SPN="+k.SPN,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	var pid int
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "PID="); ok {
			pid, err = strconv.Atoi(strings.TrimSpace(rest))
			if err != nil {
				t.Fatalf("bad PID line %q", line)
			}
			break
		}
	}
	if pid == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("helper did not report a PID (scanner err: %v)", sc.Err())
	}
	if !pidAlive(pid) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("proxy pid %d not alive before killing parent", pid)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_, _ = cmd.Process.Wait()
	waitUntil(t, 5*time.Second, "proxy death after parent kill", func() bool {
		return !pidAlive(pid)
	})
}

func helperProxyScript(t *testing.T, childFile string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-proxy.sh")
	script := `#!/bin/sh
addr=""
while [ $# -gt 0 ]; do
  case "$1" in
    -addr) addr="$2"; shift 2 ;;
    *) shift ;;
  esac
done
sleep 300 &
echo $! > "$LAB_CHILD_FILE"
exec python3 - "$addr" <<'PY'
import socket, sys
host, port = sys.argv[1].rsplit(':', 1)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, int(port)))
s.listen(64)
while True:
    c, _ = s.accept()
    c.close()
PY
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func readPIDFile(t *testing.T, path string) int {
	t.Helper()
	var pid int
	waitUntil(t, 5*time.Second, "child pid file", func() bool {
		data, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		pid, err = strconv.Atoi(strings.TrimSpace(string(data)))
		return err == nil && pid > 0
	})
	return pid
}

func TestStopKillsProcessTree(t *testing.T) {
	childFile := filepath.Join(t.TempDir(), "child.pid")
	t.Setenv("LAB_CHILD_FILE", childFile)
	bin := helperProxyScript(t, childFile)
	p, err := StartProxy(context.Background(), bin, &KDC{
		Krb5Conf: "x", User: "u", Realm: "r", PasswordFile: "p", SPN: "HTTP/localhost",
	}, "127.0.0.1:1", Limits{Workers: 1, MemoryMax: "128M", TasksMax: 64})
	if err != nil {
		t.Fatal(err)
	}
	child := readPIDFile(t, childFile)
	if !pidAlive(child) {
		t.Fatalf("child %d not alive", child)
	}
	if err := p.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, pid := range []int{p.PID, child} {
		waitUntil(t, 5*time.Second, fmt.Sprintf("pid %d exit", pid), func() bool {
			return !pidAlive(pid)
		})
	}
}

func TestKillingParentKillsProcessTree(t *testing.T) {
	childFile := filepath.Join(t.TempDir(), "child.pid")
	bin := helperProxyScript(t, childFile)
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperStartProxy$")
	cmd.Env = append(os.Environ(),
		"LAB_HELPER=1",
		"LAB_PROXY_BIN="+bin,
		"LAB_UPSTREAM=127.0.0.1:1",
		"LAB_KRB5CONF=x", "LAB_USER=u", "LAB_REALM=r", "LAB_PASSFILE=p", "LAB_SPN=HTTP/localhost",
		"LAB_CHILD_FILE="+childFile,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	sc := bufio.NewScanner(stdout)
	proxyPID := 0
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "PID="); ok {
			proxyPID, err = strconv.Atoi(strings.TrimSpace(rest))
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if proxyPID == 0 {
		t.Fatalf("helper did not report PID: %v", sc.Err())
	}
	childPID := readPIDFile(t, childFile)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_, _ = cmd.Process.Wait()
	for _, pid := range []int{proxyPID, childPID} {
		waitUntil(t, 5*time.Second, fmt.Sprintf("pid %d exit after parent kill", pid), func() bool {
			return !pidAlive(pid)
		})
	}
}

func TestHelperStartProxy(t *testing.T) {
	if os.Getenv("LAB_HELPER") != "1" {
		return
	}
	k := &KDC{
		Krb5Conf:     os.Getenv("LAB_KRB5CONF"),
		User:         os.Getenv("LAB_USER"),
		Realm:        os.Getenv("LAB_REALM"),
		PasswordFile: os.Getenv("LAB_PASSFILE"),
		SPN:          os.Getenv("LAB_SPN"),
	}
	p, err := StartProxy(context.Background(), os.Getenv("LAB_PROXY_BIN"), k, os.Getenv("LAB_UPSTREAM"), Limits{Workers: 1, MemoryMax: "128M", TasksMax: 64})
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper StartProxy:", err)
		os.Exit(2)
	}
	fmt.Printf("PID=%d\n", p.PID)
	_ = os.Stdout.Sync()
	select {}
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}
