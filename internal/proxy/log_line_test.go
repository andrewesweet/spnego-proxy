package proxy

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

func closedTunnel(client net.Conn, target, upstream string, up, down int64) *tunnel {
	t := &tunnel{}
	t.target, t.upstream, t.reason = target, upstream, "completed"
	t.halves[0].src, t.halves[0].sent, t.halves[1].sent = client, up, down
	return t
}

func generalClosedLine(t *testing.T, now time.Time, tun *tunnel) string {
	t.Helper()
	var line bytes.Buffer
	record := slog.NewRecord(now, slog.LevelInfo, "tunnel closed", 0)
	record.Add("client_addr", tun.halves[0].src.RemoteAddr().String(), "target", tun.target, "reason", tun.reason,
		"bytes_up", tun.halves[0].sent, "bytes_down", tun.halves[1].sent)
	if tun.upstream != "" {
		record.Add("upstream_addr", tun.upstream)
	}
	if err := slog.NewJSONHandler(&line, nil).Handle(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	return line.String()
}

func TestClosedLineMatchesTheGeneralOne(t *testing.T) {
	client := addrConn{addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 50000}}
	for _, now := range []time.Time{time.Now(), time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), time.Date(2026, 1, 2, 3, 4, 5, 600, time.FixedZone("", -5400))} {
		for _, tun := range []*tunnel{
			closedTunnel(client, "a.example:443", "192.0.2.9:3128", 1, 1<<40),
			closedTunnel(client, "[2001:db8::1]:443", "", 0, 0),
			closedTunnel(client, "<a>&'b:443", "proxy.example:1", 0, -1),
		} {
			line, ok := appendClosedLine(nil, now, tun)
			if want := generalClosedLine(t, now, tun); !ok || string(line) != want {
				t.Errorf("got  %swant %s", line, want)
			}
		}
	}
}

func TestLogHandlerWritesClosedTunnels(t *testing.T) {
	before := slog.Default()
	defer slog.SetDefault(before)
	client := addrConn{addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 50000}}
	for target, direct := range map[string]bool{"a.example:443": true, "a\"b:443": false, "a\\b:443": false, "a\nb:443": false, "\u00e4:443": false, "\x7f:1": false} {
		var out bytes.Buffer
		h := NewLogHandler(&out)
		slog.SetDefault(slog.New(h))
		tun := closedTunnel(client, target, "", 1, 2)
		if got := isPlainText(target); got != direct {
			t.Errorf("%q is plain: %v", target, got)
		}
		tun.logClosed()
		_, got, _ := bytes.Cut(out.Bytes(), []byte(`"level"`))
		_, want, _ := bytes.Cut([]byte(generalClosedLine(t, time.Now(), tun)), []byte(`"level"`))
		if !bytes.Equal(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

type addrPortConn struct{ addrConn }

func (c addrPortConn) remoteAddress() netip.AddrPort { return c.addr.(*net.TCPAddr).AddrPort() }

func TestLogHandlerEscapesTheZoneOfAClient(t *testing.T) {
	before := slog.Default()
	defer slog.SetDefault(before)
	client := addrConn{addr: &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 50000, Zone: `vlan"1`}}
	for name, conn := range map[string]net.Conn{"text": client, "number": addrPortConn{client}} {
		var out bytes.Buffer
		slog.SetDefault(slog.New(NewLogHandler(&out)))
		closedTunnel(conn, "a.example:443", "", 1, 2).logClosed()
		var line struct {
			Client string `json:"client_addr"`
		}
		if err := json.Unmarshal(out.Bytes(), &line); err != nil || line.Client != client.addr.String() {
			t.Errorf("%s: %v in %s", name, err, out.Bytes())
		}
	}
}

func BenchmarkClosedLine(b *testing.B) {
	before := slog.Default()
	defer slog.SetDefault(before)
	client := addrConn{addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 50000}}
	for name, h := range map[string]slog.Handler{"slog": slog.NewJSONHandler(discardLines{}, nil), "direct": NewLogHandler(discardLines{})} {
		b.Run(name, func(b *testing.B) {
			slog.SetDefault(slog.New(h))
			tun := closedTunnel(client, "a.example:443", "192.0.2.9:3128", 64, 64)
			b.ReportAllocs()
			for b.Loop() {
				tun.logClosed()
			}
		})
	}
}

type discardLines struct{}

func (discardLines) Write(p []byte) (int, error) { return len(p), nil }
