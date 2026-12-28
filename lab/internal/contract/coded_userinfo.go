package contract

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	uriUser     = "labUserMarker"
	uriPassword = "labValueMarker"
	uriInfo     = uriUser + ":" + uriPassword
)

const sampleAuthorization = "Example supplied-by-client"

func init() {
	for _, route := range []string{"direct", "upstream"} {
		for _, v := range []struct{ name, info string }{
			{"normal", uriInfo}, {"empty-user", ":" + uriPassword}, {"empty-password", uriUser + ":"}, {"escaped", uriUser + "%40x:" + uriPassword + "%3A"},
		} {
			for _, auth := range []bool{false, true} {
				if !auth && v.name == "normal" {
					continue
				}
				id := "userinfo-" + route + "-" + v.name
				if auth {
					id += "-auth"
				}
				registerCoded(CodedCase{ID: id, Catalogue: "FEAT-RULE-60", Parallel: true, Catches: "rejects valid user information or changes the supplied Authorization field", Run: func(ctx context.Context, cc *CaseContext) error {
					return uriTrial(ctx, cc, route, v.info, auth)
				}})
			}
		}
	}

	for _, route := range []string{"direct", "upstream", "trace", "connect", "connect-no-port", "malformed"} {
		registerCoded(CodedCase{ID: "userinfo-" + route, Catalogue: "FEAT-RULE-60", Parallel: true,
			Catches: "passes user information from an HTTP URI to a peer, a terminal echo or a log",
			Run:     func(ctx context.Context, cc *CaseContext) error { return uriTrial(ctx, cc, route, uriInfo, false) }})
	}
}

// The echo of a terminal TRACE loses the user information and nothing else
// (HTTP-13), so an empty path stays empty.
func init() {
	const host = "example.com"
	for _, v := range []struct {
		name, catches string
		targets       map[string]string // what is sent, and what comes back
	}{
		{"empty-path", "adds a slash to an empty path when it removes user information from a terminal echo", map[string]string{
			"http://" + uriUser + "@" + host + "?q": "http://" + host + "?q",
			"http://" + uriInfo + "@" + host:        "http://" + host,
		}},
		{"query-at", "takes an at sign in the query for the end of user information and changes a terminal echo", map[string]string{
			"http://" + host + "?x=@": "http://" + host + "?x=@",
		}},
	} {
		registerCoded(CodedCase{ID: "userinfo-trace-" + v.name, Catalogue: "FEAT-RULE-60", Parallel: true, Catches: v.catches, Run: func(ctx context.Context, cc *CaseContext) error {
			runs := map[string]func() error{}
			for sent, clean := range v.targets {
				runs[clean] = func() error { return traceTargetTrial(ctx, cc, sent, clean) }
			}
			return together(runs)
		}})
	}
}

func traceTargetTrial(ctx context.Context, cc *CaseContext, sent, clean string) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	p, err := cc.startProxy(ctx, cc.KDC, up.Addr, nil, "-debug")
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	const rest = " HTTP/1.1\r\nHost: example.com\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(c, "TRACE "+sent+rest); err != nil {
		return err
	}
	raw, _, timeout := readAllClient(c, 8*time.Second)
	_ = c.Close()
	if timeout {
		return errors.New("client did not close after Connection: close")
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if _, err := p.Wait(5 * time.Second); err != nil {
		return err
	}
	return judgeURI("trace", "TRACE "+clean+rest, raw, up.Requests(), p.Stderr())
}

func uriTrial(ctx context.Context, cc *CaseContext, route, info string, auth bool) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	flags := []string{"-debug"}
	host, method := "example.com", "GET"
	extra := ""
	if auth {
		extra = "Authorization: " + sampleAuthorization + "\r\n"
	}
	switch route {
	case "connect", "connect-no-port", "malformed":
		flags = nil
	case "direct":
		host = up.Addr
		flags = append(flags, "-noproxy", "*")
	case "trace":
		method = "TRACE"
		extra = "Max-Forwards: 0\r\n"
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
	clean := method + " http://" + host + "/test?q=1 HTTP/1.1\r\nHost: " + host + "\r\n" + extra + "Connection: close\r\n\r\n"
	request := strings.Replace(clean, "http://", "http://"+info+"@", 1)
	switch route {
	case "connect":
		request = "CONNECT " + uriInfo + "@" + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\nConnection: close\r\n\r\n"
	case "connect-no-port":
		request = "CONNECT " + uriInfo + "@" + host + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	case "malformed":
		request = strings.Replace(request, host+"/test", host+":bad/test", 1)
	}
	if _, err := io.WriteString(c, request); err != nil {
		return err
	}
	raw, _, timeout := readAllClient(c, 8*time.Second)
	_ = c.Close() // Release the final drain before stopping the process.
	if timeout {
		return errors.New("client did not close after Connection: close")
	}
	// Include buffered and shutdown log lines. Stderr includes stdout too.
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	if _, err := p.Wait(5 * time.Second); err != nil {
		return err
	}
	requests := up.Requests()
	if err := judgeURI(route, clean, raw, requests, p.Stderr()); err != nil {
		return err
	}
	if route == "direct" || route == "upstream" {
		if !strings.EqualFold(requests[0].Joined("Host"), host) {
			return errors.New("wrong Host after removing user information")
		}
		return checkSuppliedAuth(requests[0], auth)
	}
	return nil
}

func checkSuppliedAuth(r *Message, supplied bool) error {
	var want []string
	if supplied {
		want = []string{sampleAuthorization}
	}
	if !slices.Equal(r.Values("Authorization"), want) {
		return errors.New("Authorization was added, lost, changed or repeated")
	}
	return nil
}

// uriLeaks looks for the user information wherever HTTP-15 forbids it.
func uriLeaks(raw []byte, requests []*Message, logs []byte) error {
	marked := func(b []byte) bool {
		for _, v := range []string{uriUser, uriPassword, base64.StdEncoding.EncodeToString([]byte(uriInfo))} {
			if bytes.Contains(b, []byte(v)) {
				return true
			}
		}
		return false
	}
	var leaks []error
	if marked(raw) {
		leaks = append(leaks, errors.New("user information in client answer"))
	}
	if marked(logs) {
		leaks = append(leaks, errors.New("user information in process log"))
	}
	for _, r := range requests {
		if marked(r.RawHead) || marked(r.Body) {
			leaks = append(leaks, errors.New("user information forwarded to peer"))
		}
	}
	return errors.Join(leaks...)
}

func judgeURI(route, clean string, raw []byte, requests []*Message, logs []byte) error {
	if err := uriLeaks(raw, requests, logs); err != nil {
		return err
	}
	m, err := ReadResponse(bufio.NewReader(bytes.NewReader(raw)), false)
	if err != nil {
		return err
	}
	if m.StatusCode == 400 && (strings.HasPrefix(route, "connect") || route == "malformed") {
		if len(requests) != 0 {
			return errors.New("forwarded the refused request")
		}
		return checkOwnError(m.Fields, "http_request_error")
	}
	if strings.HasPrefix(route, "connect") || route == "malformed" {
		return fmt.Errorf("want 400 for invalid target, got %d", m.StatusCode)
	}
	if m.StatusCode != 200 {
		return fmt.Errorf("want a sanitised 200, got %d", m.StatusCode)
	}
	if route == "trace" {
		if len(requests) != 0 || string(m.Body) != clean || !strings.EqualFold(m.Joined("Content-Type"), "message/http") {
			return errors.New("terminal TRACE must echo only the cleaned request locally")
		}
		return nil
	}
	target := "/test?q=1"
	if route == "upstream" {
		target = "http://example.com" + target
	}
	if len(requests) != 1 || requests[0].Method != "GET" || requests[0].Target != target || string(m.Body) != "OK" {
		return errors.New("expected one GET for the cleaned target and its answer")
	}
	return nil
}
