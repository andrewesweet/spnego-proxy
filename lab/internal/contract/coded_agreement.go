package contract

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

const agreementDate = "Sun, 06 Nov 1994 08:49:37 GMT"

type agreementCase struct {
	id, demand, catches string
	parts               []string
}

func init() {
	for _, a := range []agreementCase{
		{"rule-agreement-empty", "FEAT-RULE-19", "omits Via or Date when the agreement has no fields, with or without a banner", []string{"HTTP/1.1 200 OK\r\n\r\n"}},
		{"rule-agreement-short", "FEAT-RULE-19", "loses an unknown field or omits Date on a short 200", []string{
			"HTTP/1.1 200 OK\r\nX-Route: north\r\n\r\n",
		}},
		{"rule-agreement-split", "FEAT-RULE-19", "loses repeated fields, changes Date or Via, or forwards hop or framing fields on a split 2xx", []string{
			"HTTP/1.1 201 Created\r\nX-Local: first\r\nX-Route: north\r\nVia: 1.0 edge\r\nSet-Cookie: a=1\r\nConnec",
			"tion: keep-alive, x-LOCAL\r\nKeep-Alive: timeout=2\r\nProxy-Connection: close\r\nTE: trailers\r\nUpgrade: example\r\n" +
				"Proxy-Authenticate: Example\r\nProxy-Authentication-Info: nextnonce=\"test\"\r\nTrailer: X-End\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n",
			"Date: " + agreementDate + "\r\nVia: 1.1 relay\r\nx-route: south\r\nConnection: X-Next\r\nX-Next: last\r\nSet-Cookie: b=2\r\n\r\n",
		}},
		{"rule-zero-read", "FEAT-CLI-6", "zero read timeout closes a silent client or a partial request", nil},
		{"rule-zero-dial", "FEAT-CLI-5", "zero dial timeout expires before the upstream TLS handshake completes", nil},
	} {
		registerCoded(CodedCase{ID: a.id, Catalogue: a.demand, Catches: a.catches, Parallel: true, Run: a.run})
	}
}

// The zero cases require a working tunnel but make no judgement about fields.
// A field failure must not be reported as a failure of a timer too.
func (a agreementCase) run(ctx context.Context, cc *CaseContext) error {
	if a.id == "rule-agreement-empty" {
		return errors.Join(a.exchange(ctx, cc, ""), a.exchange(ctx, cc, "ready\r\n"))
	}
	return a.exchange(ctx, cc, "ready\r\n")
}

func (a agreementCase) exchange(ctx context.Context, cc *CaseContext, banner string) error {
	var flags []string
	var cfg *tls.Config
	switch a.id {
	case "rule-zero-read":
		flags = []string{"-read-timeout", "0"}
	case "rule-zero-dial":
		fx, err := newTLSFixtures(cc.KDC)
		if err != nil {
			return err
		}
		cfg = &tls.Config{Certificates: []tls.Certificate{fx.goodCert}, MinVersion: tls.VersionTLS12}
		flags = append(tlsUpstreamCAFlags(fx), "-dial-timeout", "0")
	}
	addr, stop, err := startRawTarget(func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if cfg != nil {
			time.Sleep(250 * time.Millisecond)
			c = tls.Server(c, cfg)
		}
		r, err := ReadRequest(bufio.NewReader(c), true)
		if err != nil || r.Method != "CONNECT" {
			return
		}
		parts := a.parts
		if parts == nil {
			parts = []string{"HTTP/1.1 200 OK\r\n\r\n"}
		}
		for i, part := range parts {
			if i > 0 {
				time.Sleep(25 * time.Millisecond)
			}
			if i == len(parts)-1 {
				part += banner
			}
			if _, err := io.WriteString(c, part); err != nil {
				return
			}
		}
		_, _ = io.Copy(io.Discard, c)
	})
	if err != nil {
		return notMeasured("start upstream: %w", err)
	}
	defer stop()
	p, err := cc.startProxy(ctx, cc.KDC, addr, nil, flags...)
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
	req := directConnectRequest("example.com:443")
	if a.id == "rule-zero-read" {
		time.Sleep(200 * time.Millisecond)
		if _, err := io.WriteString(c, req[:10]); err != nil {
			return fmt.Errorf("after silence: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
		req = req[10:]
	}
	start := time.Now()
	if _, err := io.WriteString(c, req); err != nil {
		return fmt.Errorf("finish CONNECT: %w", err)
	}
	br := bufio.NewReader(c)
	m, err := ReadResponseFor(br, true, "CONNECT")
	if err != nil {
		return fmt.Errorf("read agreement: %w", err)
	}
	end := time.Now()
	if m.StatusCode != 200 && !(a.id == "rule-agreement-split" && m.StatusCode == 201) {
		return fmt.Errorf("expected agreement, got %s %s", m.StatusLine, m.Joined("Proxy-Status"))
	}
	b := make([]byte, len(banner))
	if _, err := io.ReadFull(br, b); err != nil || string(b) != banner {
		return fmt.Errorf("tunnel banner %q, want %q (read error %v)", b, banner, err)
	}
	if a.parts == nil {
		return nil
	}
	pseudo, err := WaitPseudonym(ctx, p)
	if err != nil {
		return err
	}
	return checkAgreement(m, pseudo, a.id, start, end)
}

func checkAgreement(m *Message, pseudo, id string, start, end time.Time) error {
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Upgrade", "Proxy-Authenticate", "Proxy-Authentication-Info", "Content-Length", "Transfer-Encoding", "X-Local", "X-Next"} {
		if len(m.Values(name)) != 0 {
			return fmt.Errorf("agreement forwarded %s", name)
		}
	}
	routes := []string{"north"}
	via := []string{"1.1 " + pseudo}
	if id == "rule-agreement-empty" {
		routes = nil
	}
	if id == "rule-agreement-split" {
		routes = append(routes, "south")
		via = append([]string{"1.0 edge", "1.1 relay"}, via...)
		if got := m.Values("Set-Cookie"); !slices.Equal(got, []string{"a=1", "b=2"}) {
			return fmt.Errorf("Set-Cookie lines %q, want a=1 then b=2", got)
		}
		if got := m.Values("Date"); !slices.Equal(got, []string{agreementDate}) {
			return fmt.Errorf("Date %q, want %q", got, agreementDate)
		}
	} else {
		if err := checkReceivedNow(m.Joined("Date"), start, end); err != nil {
			return fmt.Errorf("Date at receipt: %w", err)
		}
	}
	if got := m.Values("X-Route"); !slices.Equal(got, routes) {
		return fmt.Errorf("X-Route lines %q, want %q", got, routes)
	}
	got := strings.Split(m.Joined("Via"), ",")
	for i, v := range got {
		got[i] = strings.Join(strings.Fields(v), " ")
	}
	if !slices.Equal(got, via) {
		return fmt.Errorf("Via members %q, want %q", got, via)
	}
	return nil
}
