package load

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/changing"
	"github.com/andrewesweet/spnego-proxy/lab/internal/upstream"
)

// startFieldRelay is a proxy that hands the header of each request to edit,
// with the header of the request before it on the same connection.
func startFieldRelay(t *testing.T, to string, edit func(head, before []string) []string) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns atomic.Int64
	relay := func(client net.Conn) {
		defer client.Close()
		server, err := net.Dial("tcp4", to)
		if err != nil {
			return
		}
		defer server.Close()
		go func() { _, _ = io.Copy(client, server); _ = client.Close() }()
		token := fmt.Appendf(nil, "%s-%d", t.Name(), conns.Add(1))
		extra := "Proxy-Authorization: Negotiate " + base64.StdEncoding.EncodeToString(token) + "\r\n"
		var before []string
		for in := bufio.NewReader(client); ; {
			var head []string
			for len(head) == 0 || head[len(head)-1] != "\r\n" {
				line, err := in.ReadString('\n')
				if err != nil {
					return
				}
				head = append(head, line)
			}
			head = head[:len(head)-1]
			sent := edit(append([]string(nil), head...), before)
			if _, err := io.WriteString(server, strings.Join(sent, "")+extra+"\r\n"); err != nil {
				return
			}
			before, extra = head, ""
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go relay(c)
		}
	}()
	return ln.Addr().String()
}

func TestChangingField(t *testing.T) {
	line := func(head []string) int {
		for i, l := range head {
			if strings.HasPrefix(l, changing.Name+": ") {
				return i
			}
		}
		return -1
	}
	run := func(t *testing.T, mode Mode, percent *int, edit func(head, before []string) []string) (*Result, upstream.Stats) {
		t.Parallel()
		srv, err := upstream.Start("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		cfg := baseConfig(mode, startFieldRelay(t, srv.Addr, edit))
		cfg.Conns, cfg.BodySize, cfg.Rate, cfg.Duration, cfg.Changing = 2, 64, 200, 200*time.Millisecond, percent
		cfg.StepDuration, cfg.FinalDuration = 100*time.Millisecond, 500*time.Millisecond
		cfg.SlowReaders, cfg.SlowRate, cfg.SlowBody = 1, 32<<10, 1<<20
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Success < 10 || res.Errors.Total() != 0 {
			t.Fatalf("success=%d errors=%+v", res.Success, res.Errors)
		}
		return res, srv.Stats()
	}
	same := func(head, _ []string) []string { return head }
	for _, mode := range []Mode{ModeS1, ModeS6, ModeS7} {
		for _, percent := range []int{0, 50, 100} {
			t.Run(fmt.Sprintf("%s %d", mode, percent), func(t *testing.T) {
				res, st := run(t, mode, &percent, same)
				if want := res.Success + res.ProbeSuccess; st.ChangingFields < want || len(st.Violations) != 0 {
					t.Errorf("%d right fields for %d answers, violations %v", st.ChangingFields, want, st.Violations)
				}
			})
		}
		t.Run(string(mode)+" without", func(t *testing.T) {
			_, st := run(t, mode, nil, func(head, _ []string) []string {
				if line(head) >= 0 {
					t.Error("a request has the field")
				}
				return head
			})
			if st.ChangingFields != 0 || len(st.Violations) != 0 {
				t.Errorf("%d fields, violations %v", st.ChangingFields, st.Violations)
			}
		})
	}
	all := 100
	for name, edit := range map[string]func(head, before []string) []string{
		"stale": func(head, before []string) []string {
			if before != nil {
				head[line(head)] = before[line(before)]
			}
			return head
		},
		"changed": func(head, _ []string) []string {
			i := line(head)
			head[i] = strings.Replace(head[i], "-01\r\n", "-00\r\n", 1)
			return head
		},
		"twice": func(head, _ []string) []string { return append(head, head[line(head)]) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, st := run(t, ModeS1, &all, edit); st.Violations[upstream.ViolWrongField] == 0 {
				t.Errorf("went unnoticed, %d right fields", st.ChangingFields)
			}
		})
	}
	t.Run("lost", func(t *testing.T) {
		res, st := run(t, ModeS1, &all, func(head, _ []string) []string {
			i := line(head)
			return append(head[:i], head[i+1:]...)
		})
		if st.ChangingFields >= res.Success {
			t.Errorf("%d right fields for %d answers", st.ChangingFields, res.Success)
		}
	})
}
