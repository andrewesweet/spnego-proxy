package contract

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// HTTP-17 counts the raw status line through the empty line. An interim
// response has its own budget and any following body has none of it.
func init() {
	for _, route := range []string{"direct", "upstream", "connect"} {
		for _, kind := range []string{"boundary", "many", "oversize", "aggregate", "interim", "unfinished"} {
			registerCoded(CodedCase{ID: "response-limit-" + route + "-" + kind, Catalogue: "FEAT-RULE-63", Parallel: true,
				Catches: "miscounts response heads or accepts an oversized " + kind + " response",
				Run:     func(ctx context.Context, cc *CaseContext) error { return responseLimit(ctx, cc, route, kind) }})
		}
	}
}

func headPrefix(status string) string {
	start := "HTTP/1.1 " + status + "\r\n"
	if status == "200 OK" {
		start += "Content-Length: 2\r\n"
	}
	return start + "X-Pad: "
}

func exactPad(value, status string, extra int) bool {
	return len(value) == (1<<20)-len(headPrefix(status))-4-extra && strings.TrimLeft(value, "p") == ""
}

func sizedHead(status string, size int) string {
	start := headPrefix(status)
	const end = "\r\n\r\n"
	return start + strings.Repeat("p", size-len(start)-len(end)) + end
}

func finalStatus(connect bool) string {
	if connect {
		return "200 Connection Established"
	}
	return "200 OK"
}

const fieldCount = 250

func limitFields() string {
	var b strings.Builder
	value := strings.Repeat("x", 4096)
	for i := range fieldCount {
		fmt.Fprintf(&b, "X-Row-%03d: %s\r\n", i, value)
	}
	return b.String()
}

func limitAnswer(kind string, connect bool) string {
	status := finalStatus(connect)
	const maxHead = 1 << 20
	const over = maxHead + (8 << 10) + 1
	switch kind {
	case "boundary":
		return sizedHead("103 Early Hints", maxHead) + sizedHead(status, maxHead) + "OK"
	case "interim":
		return sizedHead("103 Early Hints", over) + sizedHead(status, 96) + "OK"
	case "aggregate", "many":
		// A limit on individual lines alone would accept this head.
		fields := limitFields()
		size := over
		if kind == "many" {
			size = maxHead
		}
		return strings.Replace(sizedHead(status, size-len(fields)), "X-Pad:", fields+"X-Pad:", 1) + "OK"
	case "unfinished":
		return sizedHead(status, over+4)[:over]
	default:
		return sizedHead(status, over) + "OK"
	}
}

func route235(route, addr string) (host string, flags []string) {
	if route == "direct" {
		return addr, []string{"-noproxy", "*"}
	}
	return "example.com", nil
}

func responseLimit(ctx context.Context, cc *CaseContext, route, kind string) error {
	connect := route == "connect"
	wire := limitAnswer(kind, connect)
	discarded := make(chan bool, 1)
	srv, err := ptStartServer(nil, func(pc *ptConn) {
		br := bufio.NewReader(pc.conn)
		req, err := ReadRequest(br, true)
		if err != nil {
			return
		}
		if strings.HasSuffix(req.Target, "/next") {
			_, _ = io.WriteString(pc.conn, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfresh")
			return
		}
		_, _ = io.WriteString(pc.conn, wire)
		// Never finish an unfinished line. Only a fresh connection serves /next.
		_, err = br.ReadByte()
		select {
		case discarded <- err != nil:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	host, flags := route235(route, srv.Addr())
	p, err := cc.startProxy(ctx, cc.KDC, srv.Addr(), nil, flags...)
	if err != nil {
		return err
	}
	defer p.Stop()
	c, err := dialRuleProxy(ctx, p.Addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	get := "GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	req := get
	if connect {
		req = directConnectRequest("example.com:443")
	}
	if _, err = io.WriteString(c, req); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	if kind == "boundary" || kind == "many" {
		return checkBoundary(br, connect, kind == "many")
	}
	probe := "GET http://" + host + "/next HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	if err = checkOverLimit(c, br, connect, probe); err != nil {
		return err
	}
	select {
	case closed := <-discarded:
		if !closed {
			return errors.New("reused server after oversized head")
		}
	case <-time.After(2 * time.Second):
		return errors.New("server connection not discarded")
	}
	return nil
}

func checkOverLimit(c io.Writer, br *bufio.Reader, connect bool, probe string) error {
	if !connect {
		return afterChunkError(c, br, probe)
	}
	m, err := ReadResponse(br, true)
	if err != nil {
		return err
	}
	if m.StatusCode != 502 {
		return fmt.Errorf("CONNECT got %d, want 502", m.StatusCode)
	}
	if err := checkOwnError(m.Fields, "http_protocol_error"); err != nil {
		return err
	}
	if err := errorConnection(m, true); err != nil {
		return err
	}
	if _, err := br.ReadByte(); err != io.EOF && !isRuleReset(err) {
		return errors.New("oversize CONNECT did not close after 502")
	}
	return nil
}

func checkBoundary(br *bufio.Reader, connect, many bool) error {
	m, err := ReadResponse(br, connect)
	if err != nil {
		return err
	}
	if !many && m.StatusCode == 103 {
		if !exactPad(m.Joined("X-Pad"), "103 Early Hints", 0) {
			return errors.New("changed interim field")
		}
		m, err = ReadResponse(br, connect)
		if err != nil {
			return err
		}
	} else if !many && !connect {
		return fmt.Errorf("lost 103 before %d", m.StatusCode)
	}
	extra := 0
	if many {
		value := strings.Repeat("x", 4096)
		for i := range fieldCount {
			name := fmt.Sprintf("X-Row-%03d", i)
			if m.Joined(name) != value {
				return fmt.Errorf("lost or changed %s", name)
			}
			extra += len(name) + len(value) + 4
		}
	}
	if m.StatusCode != 200 || !exactPad(m.Joined("X-Pad"), finalStatus(connect), extra) {
		return fmt.Errorf("status %d with %d padding bytes at limit", m.StatusCode, len(m.Joined("X-Pad")))
	}
	body := m.Body
	if connect {
		body = make([]byte, 2)
		if _, err = io.ReadFull(br, body); err != nil {
			return err
		}
	}
	if string(body) != "OK" {
		return errors.New("lost bytes following response head")
	}
	return nil
}
