package contract

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

func waitJSONLog(ctx context.Context, p *env.Proxy, msg string) (map[string]any, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, entry := range JSONLogs(p.Stderr()) {
			if entry["msg"] == msg {
				return entry, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("log event %q not found; stderr:\n%s", msg, tailLines(string(p.Stderr()), 15))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func requireFields(entry map[string]any, fields ...string) error {
	for _, f := range fields {
		v, ok := entry[f]
		if !ok {
			return fmt.Errorf("log %v: missing field %s", entry["msg"], f)
		}
		if s, isStr := v.(string); isStr && s == "" {
			return fmt.Errorf("log %v: empty field %s", entry["msg"], f)
		}
		if v == nil {
			return fmt.Errorf("log %v: null field %s", entry["msg"], f)
		}
	}
	return nil
}

func runLogEventFields(ctx context.Context, cc *CaseContext) error {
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
	p, err := cc.startProxy(ctx, k, up.Addr, nil)
	if err != nil {
		return err
	}
	pseudo, err := WaitPseudonym(ctx, p)
	if err != nil {
		_ = p.Stop()
		return err
	}
	// Loop, forbidden port, malformed request.
	if _, err := sendRequestAndRead(p.Addr, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nVia: 1.1 "+pseudo+"\r\n\r\n"); err != nil {
		_ = p.Stop()
		return err
	}
	if _, err := sendRequestAndRead(p.Addr, "CONNECT example.com:25 HTTP/1.1\r\nHost: example.com:25\r\n\r\n"); err != nil {
		_ = p.Stop()
		return err
	}
	if _, err := sendRawRequestRaw(p.Addr, "GARBAGE\r\n\r\n", 5*time.Second); err != nil {
		_ = p.Stop()
		return err
	}
	loop, err := waitJSONLog(ctx, p, "proxy loop detected")
	if err != nil {
		_ = p.Stop()
		return err
	}
	if err := requireFields(loop, "via", "pseudonym", "client_addr", "method", "host"); err != nil {
		_ = p.Stop()
		return err
	}
	portLog, err := waitJSONLog(ctx, p, "CONNECT port not allowed")
	if err != nil {
		_ = p.Stop()
		return err
	}
	if err := requireFields(portLog, "host", "port", "client_addr"); err != nil {
		_ = p.Stop()
		return err
	}
	readLog, err := waitJSONLog(ctx, p, "failed to read request")
	if err != nil {
		_ = p.Stop()
		return err
	}
	if err := requireFields(readLog, "error", "error_type", "client_addr"); err != nil {
		_ = p.Stop()
		return err
	}
	if readLog["error_type"] != "http_request_error" {
		_ = p.Stop()
		return fmt.Errorf("failed to read request error_type: want http_request_error, got %v", readLog["error_type"])
	}
	_ = p.Stop()

	// Failed to get SPNEGO token (wrong password).
	pw, err := copyPasswordFile(k, "wrong-password\n", 0o600)
	if err != nil {
		return err
	}
	p2, err := cc.startProxyNoProofLimit(ctx, k, up.Addr, "-password-file", pw)
	if err != nil {
		return err
	}
	if _, err := sendRequestAndRead(p2.Addr, testGET); err != nil {
		_ = p2.Stop()
		return err
	}
	tokenLog, err := waitJSONLog(ctx, p2, "failed to get SPNEGO token")
	if err != nil {
		_ = p2.Stop()
		return err
	}
	if err := requireFields(tokenLog, "error", "error_type", "client_addr", "upstream_addr", "method", "host"); err != nil {
		_ = p2.Stop()
		return err
	}
	_ = p2.Stop()

	// Failed to connect to upstream proxy: token succeeds, dial to port 1 is refused.
	p3, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil)
	if err != nil {
		return err
	}
	if _, err := sendRequestAndRead(p3.Addr, testGET); err != nil {
		_ = p3.Stop()
		return err
	}
	dialLog, err := waitJSONLog(ctx, p3, "failed to connect to proxy")
	if err != nil {
		_ = p3.Stop()
		return err
	}
	if err := requireFields(dialLog, "error", "error_type", "client_addr", "upstream_addr"); err != nil {
		_ = p3.Stop()
		return err
	}
	_ = p3.Stop()

	// Client IP not in allowlist.
	p4, err := cc.startProxy(ctx, k, up.Addr, nil, "-allowed-ips", "10.0.0.0/8")
	if err != nil {
		return err
	}
	if _, err := sendRequestAndRead(p4.Addr, testGET); err != nil {
		_ = p4.Stop()
		return err
	}
	deniedLog, err := waitJSONLog(ctx, p4, "client IP not in allowlist")
	if err != nil {
		_ = p4.Stop()
		return err
	}
	if err := requireFields(deniedLog, "client_addr"); err != nil {
		_ = p4.Stop()
		return err
	}
	_ = p4.Stop()

	// Direct dial errors include path HTTP and CONNECT.
	p5, err := cc.startProxy(ctx, k, "127.0.0.1:1", nil, "-noproxy", "*", "-connect-ports", "*")
	if err != nil {
		return err
	}
	if _, err := sendRequestAndRead(p5.Addr, "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"); err != nil {
		_ = p5.Stop()
		return err
	}
	directLog, err := waitJSONLog(ctx, p5, "noproxy direct dial failed")
	if err != nil {
		_ = p5.Stop()
		return err
	}
	if err := requireFields(directLog, "error", "error_type", "target", "client_addr", "path"); err != nil {
		_ = p5.Stop()
		return err
	}
	if directLog["path"] != "HTTP" {
		_ = p5.Stop()
		return fmt.Errorf("direct HTTP dial log path: want HTTP, got %v", directLog["path"])
	}
	if _, err := sendRequestAndRead(p5.Addr, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"); err != nil {
		_ = p5.Stop()
		return err
	}
	deadline := time.Now().Add(2 * time.Second)
	foundConnect := false
	for !foundConnect && time.Now().Before(deadline) {
		for _, entry := range JSONLogs(p5.Stderr()) {
			if entry["msg"] == "noproxy direct dial failed" && entry["path"] == "CONNECT" {
				foundConnect = true
				break
			}
		}
		if !foundConnect {
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = p5.Stop()
	if !foundConnect {
		return fmt.Errorf("no direct CONNECT dial failure log with path CONNECT:\n%s", tailLines(string(p5.Stderr()), 15))
	}
	_ = strings.TrimSpace
	return nil
}

func init() {
	registerCoded(CodedCase{ID: "log-3-event-fields", Catalogue: "FEAT-LOG-3", Catches: "operational log event names or JSON fields missing/wrong", Run: runLogEventFields})
}
