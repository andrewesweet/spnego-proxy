package contract

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

func init() {
	registerCoded(CodedCase{
		ID: "g1-2-trace-echo-screening", Catalogue: "STD-G1.2", Parallel: true,
		Catches: "terminal TRACE copies a screened field into the answer, changes retained bytes or forwards",
		Run:     runG1TraceEcho,
	})
}

func runG1TraceEcho(ctx context.Context, cc *CaseContext) error {
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()
	k, p, err := ruleKDCAndProxy(ctx, cc, up.Addr)
	if err != nil {
		return err
	}
	defer k.Stop()
	defer p.Stop()

	// Every removed field has a unique synthetic marker. A separate pair
	// shares a value to distinguish filtering by name from filtering by value.
	const prefix = "TRACE http://example.com/coded-echo HTTP/1.1\r\n" +
		"hOsT:  example.com\r\nMax-Forwards: 0\r\nVia: 1.1 previous\r\n" +
		"Connection: X-Nominated\r\nX-Nominated: preserved\r\n" +
		"X-Duplicate:   spaced  value\r\nx-duplicate: shared\r\n" +
		"X-Safe: auth cookie token secret password session key jwt signature\r\n"
	const tail = "X-Last: retained\r\n\r\n"
	var fields strings.Builder
	for i, name := range []string{"AuTh", "Cookie", "Token", "TOKEN", "Secret", "PassWord", "Session", "Key", "JWT", "Signature"} {
		fmt.Fprintf(&fields, "X-%s-Id: synthetic-hidden-%d\r\n", name, i)
	}
	fields.WriteString("X-Key: shared\r\n")
	const folded = prefix + "X-Safe: first\r\n second\r\n"
	err = errors.Join(
		checkTraceEcho(p.Addr, prefix+fields.String()+tail, prefix+tail, false),
		checkTraceEcho(p.Addr, folded+"X-Session: synthetic-hidden-a\r\n\tsynthetic-hidden-b\r\n"+tail, folded+tail, true),
	)
	if len(up.Requests()) != 0 {
		return errors.New("forwarded terminal TRACE")
	}
	return err
}

func checkTraceEcho(addr, request, want string, folded bool) error {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, request); err != nil {
		return err
	}
	raw, err := readRawUntilClose(c, 6*time.Second)
	if err != nil {
		return err
	}
	// Include the status line, headers and any bytes outside the declared body.
	if bytes.Contains(raw, []byte("synthetic-hidden-")) {
		return errors.New("TRACE answer contains a screened marker")
	}
	m, err := ReadResponse(bufio.NewReader(bytes.NewReader(raw)), false)
	if err != nil {
		return err
	}
	if err := errorConnection(m, true); err != nil {
		return err
	}
	if len(raw) != len(m.RawHead)+len(m.Body) {
		return errors.New("unexpected bytes outside the TRACE answer")
	}
	if folded && m.StatusCode == 400 {
		return nil
	}
	if m.StatusCode != 200 || string(m.Body) != want {
		return fmt.Errorf("want screened request in 200 answer (folded=%t), got %q and %d body bytes", folded, m.StatusLine, len(m.Body))
	}
	if ct := m.Values("Content-Type"); len(ct) != 1 || !strings.EqualFold(ct[0], "message/http") {
		return fmt.Errorf("TRACE Content-Type %q", ct)
	}
	if cl := m.Values("Content-Length"); len(cl) != 1 || cl[0] != strconv.Itoa(len(want)) {
		return fmt.Errorf("TRACE Content-Length %q", cl)
	}
	for _, field := range []string{"Allow", "Via", "Proxy-Status", "Transfer-Encoding"} {
		if len(m.Values(field)) != 0 {
			return fmt.Errorf("unexpected %s in TRACE response head", field)
		}
	}
	return nil
}
