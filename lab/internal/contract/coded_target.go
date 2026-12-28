package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
)

// HTTP-16. Validate the form before local TRACE or forwarding. A slash
// starts a path, even if another slash follows it.
func init() {
	for _, v := range []struct{ name, target string }{
		{"opaque", "http:" + uriInfo + "@host/"},
		{"scheme", uriInfo + "@host"},
		{"empty-host", "http:///" + uriInfo + "@h/"},
		{"one-slash", "http:/path"},
		{"asterisk", "*"},
		{"path", "/" + uriInfo + "@host/"},
		{"double-slash", "//" + uriInfo + "@host/"},
	} {
		if strings.HasPrefix(v.target, "/") {
			registerCoded(CodedCase{ID: "target-direct-" + v.name, Catalogue: "FEAT-RULE-62", Parallel: true, Catches: "direct route loses the origin path", Run: func(ctx context.Context, cc *CaseContext) error { return targetTrial(ctx, cc, "GET", v.target, true) }})
		}
		for _, method := range []string{"GET", "TRACE"} {
			if method == "TRACE" && strings.HasPrefix(v.target, "/") {
				continue
			}
			registerCoded(CodedCase{ID: "target-" + strings.ToLower(method) + "-" + v.name, Catalogue: "FEAT-RULE-62", Parallel: true, Catches: "uses an invalid target or mistakes a path for an authority", Run: func(ctx context.Context, cc *CaseContext) error {
				return targetTrial(ctx, cc, method, v.target, false)
			}})
		}
	}
}

// A port is no host, with or without user information before it.
func init() {
	for _, method := range []string{"GET", "TRACE"} {
		registerCoded(CodedCase{ID: "target-" + strings.ToLower(method) + "-no-host", Catalogue: "FEAT-RULE-62", Parallel: true, Catches: "accepts an absolute target that has a port but no host, because Host is valid", Run: func(ctx context.Context, cc *CaseContext) error {
			runs := map[string]func() error{}
			for _, target := range []string{"http://:80/", "http://:/", "http://" + uriUser + "@:80/"} {
				runs[target] = func() error { return targetTrial(ctx, cc, method, target, false) }
			}
			return together(runs)
		}})
	}
}

func targetTrial(ctx context.Context, cc *CaseContext, method, target string, direct bool) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	flags := []string{"-debug"}
	host := "example.com"
	if direct {
		host = up.Addr
		flags = append(flags, "-noproxy", "*")
	}
	p, err := cc.startProxy(ctx, cc.KDC, up.Addr, nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err = fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n", method, target, host); err != nil {
		return err
	}
	raw, _, timeout := readAllClient(c, 6*time.Second)
	_ = c.Close()
	if timeout {
		return errors.New("no end after Connection: close")
	}
	if err = p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if _, err = p.Wait(5 * time.Second); err != nil {
		return err
	}
	return checkTarget(target, host, direct, raw, p.Stderr(), up.Requests())
}

func checkTarget(target, host string, direct bool, raw, logs []byte, reqs []*Message) error {
	m, err := ReadResponse(bufio.NewReader(bytes.NewReader(raw)), false)
	if err != nil {
		return err
	}
	if strings.HasPrefix(target, "/") {
		if m.StatusCode != 200 || len(reqs) != 1 || reqs[0].Method != "GET" || reqs[0].Joined("Host") != host {
			return fmt.Errorf("origin path: status %d, %d requests or wrong authority", m.StatusCode, len(reqs))
		}
		if got := reqs[0].Target; got != target && (direct || got != "http://"+host+target) {
			return errors.New("lost or changed origin path")
		}
		return nil
	}
	if m.StatusCode != 400 || len(reqs) != 0 {
		return fmt.Errorf("invalid target got %d and %d peer requests", m.StatusCode, len(reqs))
	}
	for _, data := range [][]byte{raw, logs} {
		if bytes.Contains(data, []byte(uriPassword)) || (target != "*" && bytes.Contains(data, []byte(target))) || bytes.Contains(data, []byte(" * HTTP/")) || bytes.Contains(data, []byte(`"uri":"*"`)) {
			return errors.New("invalid target in response or log")
		}
	}
	return checkOwnError(m.Fields, "http_request_error")
}
