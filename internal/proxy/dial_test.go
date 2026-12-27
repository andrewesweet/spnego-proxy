package proxy

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"testing/synctest"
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

func TestFallbackUsesRemainingSetupTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		time.Sleep(800 * time.Millisecond)
		for _, timeout := range []time.Duration{0, 30 * time.Second} {
			d := NewTCPDialer(timeout)
			if got := setupDialer(ctx, d).FallbackDelay; got != 50*time.Millisecond {
				t.Errorf("200 ms of setup left: got %v, want 50 ms", got)
			}
			if d.FallbackDelay != 250*time.Millisecond {
				t.Error("setup changed the shared dialler")
			}
		}
		if got := setupDialer(ctx, NewTCPDialer(80*time.Millisecond)).FallbackDelay; got != 20*time.Millisecond {
			t.Errorf("shorter dial limit: got %v, want 20 ms", got)
		}
	})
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
