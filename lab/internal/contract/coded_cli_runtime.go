package contract

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func runCLISPN(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	// Inferred SPN from -proxy host when -spn is empty.
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-spn", "")
	if err != nil {
		return err
	}
	if _, err := WaitPseudonym(ctx, p); err != nil {
		_ = p.Stop()
		return err
	}
	logs := string(p.Stderr())
	if !strings.Contains(logs, "inferred service principal name") || !strings.Contains(logs, "HTTP/127.0.0.1") {
		_ = p.Stop()
		return fmt.Errorf("inferred SPN log missing HTTP/127.0.0.1:\n%s", tailLines(logs, 12))
	}
	_ = p.Stop()
	// Explicit service@host form is normalised and authenticates.
	p2, err := cc.startProxy(ctx, k, up.Addr, nil, "-spn", "HTTP@localhost")
	if err != nil {
		return err
	}
	defer p2.Stop()
	m, err := sendRequestAndRead(p2.Addr, testGET)
	if err != nil {
		return err
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("explicit -spn HTTP@localhost: status want 200, got %d body %q", m.StatusCode, string(m.Body))
	}
	return nil
}

func runCLIDebug(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-debug")
	if err != nil {
		return err
	}
	defer p.Stop()
	if _, err := WaitPseudonym(ctx, p); err != nil {
		return err
	}
	if m, err := sendRequestAndRead(p.Addr, testGET); err != nil || m.StatusCode != 200 {
		return fmt.Errorf("request with -debug: err=%v m=%v", err, m)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		logs := string(p.Stderr())
		if strings.Contains(logs, `"level":"DEBUG"`) && strings.Contains(logs, `"msg":"proxy request"`) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no DEBUG logs with -debug:\n%s", tailLines(logs, 15))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func startProxyDirect(ctx context.Context, cc *CaseContext, k *env.KDC, upstream string, envExtra map[string]string, flags ...string) (string, *lockedBuffer, func(), error) {
	port, err := env.FreePort()
	if err != nil {
		return "", nil, nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	args := []string{
		"-addr", addr, "-proxy", upstream,
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm,
		"-password-file", k.PasswordFile, "-spn", k.SPN,
	}
	args = append(args, flags...)
	cmd := exec.CommandContext(ctx, cc.Bin, args...)
	var envList []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "NO_PROXY" || name == "no_proxy" {
			continue
		}
		envList = append(envList, kv)
	}
	for name, value := range envExtra {
		envList = append(envList, name+"="+value)
	}
	cmd.Env = envList
	buf := &lockedBuffer{}
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		return "", nil, nil, err
	}
	stop := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), `"msg":"listening"`) {
			return addr, buf, stop, nil
		}
		select {
		case <-ctx.Done():
			stop()
			return "", nil, nil, ctx.Err()
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	return "", nil, nil, fmt.Errorf("proxy did not log listening; output: %s", tailLines(buf.String(), 10))
}

func runCLINoProxyPrecedence(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	// Env only.
	_, buf, stop, err := startProxyDirect(ctx, cc, k, up.Addr, map[string]string{"NO_PROXY": "example.com"})
	if err != nil {
		return err
	}
	logs := buf.String()
	stop()
	if !strings.Contains(logs, `"msg":"noproxy bypass configured"`) || !strings.Contains(logs, `"patterns":"example.com"`) || !strings.Contains(logs, `"source":"env"`) {
		return fmt.Errorf("env noproxy log wrong:\n%s", tailLines(logs, 12))
	}
	// Flag wins over env.
	_, buf2, stop2, err := startProxyDirect(ctx, cc, k, up.Addr, map[string]string{"NO_PROXY": "example.com"}, "-noproxy", "127.0.0.1")
	if err != nil {
		return err
	}
	logs2 := buf2.String()
	stop2()
	if !strings.Contains(logs2, `"patterns":"127.0.0.1"`) || !strings.Contains(logs2, `"source":"flag"`) {
		return fmt.Errorf("flag noproxy log wrong:\n%s", tailLines(logs2, 12))
	}
	return nil
}

func runCLIStartupFields(ctx context.Context, cc *CaseContext) error {
	k, err := startFreshKDC(ctx)
	if err != nil {
		return err
	}
	defer k.Stop()
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, k, up.Addr, nil, "-max-conns", "10")
	if err != nil {
		return err
	}
	if _, err := WaitPseudonym(ctx, p); err != nil {
		_ = p.Stop()
		return err
	}
	var listening map[string]any
	for _, entry := range JSONLogs(p.Stderr()) {
		if entry["msg"] == "listening" {
			listening = entry
			break
		}
	}
	_ = p.Stop()
	if listening == nil {
		return fmt.Errorf("no listening log:\n%s", tailLines(string(p.Stderr()), 12))
	}
	for _, field := range []string{"addr", "proxy", "via_pseudonym", "max_conns"} {
		if _, ok := listening[field]; !ok {
			return fmt.Errorf("listening log missing %s: %v", field, listening)
		}
	}
	if got, ok := listening["max_conns"].(float64); !ok || got != 10 {
		return fmt.Errorf("listening max_conns: want 10, got %v", listening["max_conns"])
	}
	pseudo, _ := listening["via_pseudonym"].(string)
	if !strings.HasPrefix(pseudo, "spnego-proxy-") || len(pseudo) != len("spnego-proxy-")+8 {
		return fmt.Errorf("via_pseudonym format: got %q", pseudo)
	}
	// Bind failure exits 1 with failed to listen.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer occupied.Close()
	code, _, errText, err := runBinary(ctx, cc.Bin, nil,
		"-addr", occupied.Addr().String(), "-proxy", up.Addr,
		"-config", k.Krb5Conf, "-user", k.User, "-realm", k.Realm, "-password-file", k.PasswordFile)
	if err != nil {
		return err
	}
	if code != 1 || !strings.Contains(errText, "failed to listen") {
		return fmt.Errorf("bind failure: want exit 1 with failed to listen, got exit %d stderr %q", code, errText)
	}
	// Ensure JSON field types are visible to the compiler.
	var _ = json.Number("")
	var _ = env.Limits{}
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "cli-spn-infer-normalize", Catalogue: "FEAT-CLI-3", Catches: "infers wrong SPN or fails to normalise HTTP@host", Run: runCLISPN})
	registerCoded(CodedCase{ID: "auth-3-spn", Catalogue: "FEAT-AUTH-3.wire", Catches: "infers/normalises SPN wrongly on wire", Run: runCLISPN})
	registerCoded(CodedCase{ID: "cli-debug", Catalogue: "FEAT-CLI-4", Catches: "-debug does not raise log level to DEBUG", Run: runCLIDebug})
	registerCoded(CodedCase{ID: "cli-noproxy-precedence", Catalogue: "FEAT-CLI-13", Catches: "noproxy precedence/log source wrong", Run: runCLINoProxyPrecedence})
	registerCoded(CodedCase{ID: "noproxy-2-precedence", Catalogue: "FEAT-NOPROXY-2", Catches: "flag/env noproxy precedence or source log wrong", Run: runCLINoProxyPrecedence})
	registerCoded(CodedCase{ID: "cli-startup-fields", Catalogue: "FEAT-CLI-29", Catches: "listening log fields/via_pseudonym/max_conns wrong or bind failure exit wrong", Run: runCLIStartupFields})
}
