package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestTCPDialerFallbackDelay(t *testing.T) {
	for limit, want := range map[time.Duration]time.Duration{
		0:                      250 * time.Millisecond,
		30 * time.Second:       250 * time.Millisecond,
		200 * time.Millisecond: 50 * time.Millisecond,
		20 * time.Millisecond:  10 * time.Millisecond,
	} {
		if got := NewTCPDialer(limit).FallbackDelay; got != want {
			t.Errorf("limit %v: delay %v, want %v", limit, got, want)
		}
	}
}

// Both listeners can accept the first connection immediately. The other
// family should see no unused connection, even when the name has both records.
func TestDialOneConnectionWhenBothFamiliesReady(t *testing.T) {
	v4, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v4.Close() }()
	port := v4.Addr().(*net.TCPAddr).Port
	v6, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable on the same port: %v", err)
	}
	defer func() { _ = v6.Close() }()
	d := NewTCPDialer(2 * time.Second)
	d.Resolver = testDNSResolver(t, func(q dnsmessage.Question) ([]dnsmessage.Resource, bool) {
		r := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}}
		switch q.Type {
		case dnsmessage.TypeA:
			r.Body = &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}
		case dnsmessage.TypeAAAA:
			r.Body = &dnsmessage.AAAAResource{AAAA: [16]byte{15: 1}}
		default:
			return nil, true
		}
		return []dnsmessage.Resource{r}, true
	})
	addr := net.JoinHostPort("both.example.", strconv.Itoa(port))
	conn, err := dialUpstream(addr, UpstreamTLSConfig{Dialer: d})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	first, other := v4, v6
	if conn.RemoteAddr().(*net.TCPAddr).IP.To4() == nil {
		first, other = v6, v4
	}
	_ = first.SetDeadline(time.Now().Add(time.Second))
	accepted, err := first.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = accepted.Close()
	_ = other.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if extra, err := other.Accept(); err == nil {
		_ = extra.Close()
		t.Fatal("both families received a connection")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func testDNSResolver(t *testing.T, answer func(dnsmessage.Question) ([]dnsmessage.Resource, bool)) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		client, server := net.Pipe()
		done := make(chan struct{})
		t.Cleanup(func() { _ = client.Close(); _ = server.Close(); <-done })
		go func() {
			defer close(done)
			defer func() { _ = server.Close() }()
			var length uint16
			if err := binary.Read(server, binary.BigEndian, &length); err != nil {
				return
			}
			query := make([]byte, length)
			if _, err := io.ReadFull(server, query); err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(query); err != nil || len(msg.Questions) != 1 {
				t.Errorf("invalid query: %v", err)
				return
			}
			records, reply := answer(msg.Questions[0])
			if !reply {
				_, _ = io.Copy(io.Discard, server)
				return
			}
			msg.Response = true
			msg.RecursionAvailable = true
			msg.Additionals = nil
			msg.Answers = records
			data, err := msg.Pack()
			if err != nil || len(data) > 65535 {
				t.Errorf("invalid response: %v", err)
				return
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(data))) //nolint:gosec // checked above
			if _, err = server.Write(append(frame, data...)); err != nil {
				t.Error(err)
			}
		}()
		return client, nil
	}}
}
