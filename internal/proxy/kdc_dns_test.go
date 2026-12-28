package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/config"
	"golang.org/x/net/dns/dnsmessage"
)

type testSRV struct {
	priority, weight, port uint16
	target                 string
}

// The resolver treats net.Pipe as a stream, so the DNS message has a
// two-byte length prefix. All query decoding and reply encoding belongs
// to dnsmessage. No packet goes to the machine's configured resolver.
type scriptedDNS struct {
	t         *testing.T
	answers   func(dnsmessage.Question) ([]testSRV, bool)
	mu        sync.Mutex
	questions []dnsmessage.Question
}

func newScriptedDNS(t *testing.T, answers func(dnsmessage.Question) ([]testSRV, bool)) *scriptedDNS {
	return &scriptedDNS{t: t, answers: answers}
}

func (s *scriptedDNS) resolver() *net.Resolver {
	return testDNSResolver(s.t, func(q dnsmessage.Question) ([]dnsmessage.Resource, bool) {
		s.mu.Lock()
		s.questions = append(s.questions, q)
		s.mu.Unlock()
		records, reply := s.answers(q)
		var answers []dnsmessage.Resource
		for _, r := range records {
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeSRV, TTL: 60},
				Body:   &dnsmessage.SRVResource{Priority: r.priority, Weight: r.weight, Port: r.port, Target: dnsmessage.MustNewName(r.target)},
			})
		}
		return answers, reply
	})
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

func (s *scriptedDNS) questionList() []dnsmessage.Question {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]dnsmessage.Question(nil), s.questions...)
}

func TestKDCDiscoveryWithScriptedResolver(t *testing.T) {
	const realm = "REALM"
	newProvider := func(resolver *net.Resolver, setDNS, dnsEnabled bool, listed ...string) *Gokrb5TokenProvider {
		cfg := config.New()
		cfg.LibDefaults.DefaultRealm = realm
		cfg.Realms = []config.Realm{{Realm: realm, KDC: listed}}
		if setDNS {
			cfg.LibDefaults.DNSLookupKDC = dnsEnabled
		}
		return &Gokrb5TokenProvider{realm: realm, cfg: cfg, resolver: resolver}
	}

	t.Run("disabled and listed KDC", func(t *testing.T) {
		cases := []struct {
			name      string
			setDNS    bool
			dns       bool
			listed    string
			wantErr   bool
			wantCount int
		}{
			{name: "unset defaults false", wantErr: true},
			{name: "explicit false", setDNS: true, wantErr: true},
			{name: "explicit false with listed KDC", setDNS: true, listed: "listed.example:88", wantCount: 1},
			{name: "explicit true with listed KDC", setDNS: true, dns: true, listed: "listed.example:88", wantCount: 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := newScriptedDNS(t, func(dnsmessage.Question) ([]testSRV, bool) {
					t.Error("resolver queried when DNS lookup should not be used")
					return []testSRV{{port: 88, target: "unexpected."}}, true
				})
				var listed []string
				if tc.listed != "" {
					listed = []string{tc.listed}
				}
				provider := newProvider(srv.resolver(), tc.setDNS, tc.dns, listed...)
				if !tc.setDNS && provider.cfg.LibDefaults.DNSLookupKDC {
					t.Fatal("unset DNSLookupKDC is not false by default")
				}
				n, addrs, err := provider.kdcs(t.Context(), realm)
				if tc.wantErr {
					if err == nil || n != 0 || len(addrs) != 0 {
						t.Fatalf("kdcs() = %d, %v, %v; want no KDC and error", n, addrs, err)
					}
				} else {
					want := map[int]string{1: tc.listed}
					if err != nil || n != tc.wantCount || !maps.Equal(addrs, want) {
						t.Fatalf("kdcs() = %d, %v, %v; want %d, %v, nil", n, addrs, err, tc.wantCount, want)
					}
				}
				if got := len(srv.questionList()); got != 0 {
					t.Fatalf("resolver queried %d times, want 0", got)
				}
			})
		}
	})

	t.Run("SRV priority weights and exact question", func(t *testing.T) {
		records := []testSRV{
			{priority: 20, weight: 50, port: 3920, target: "later.example."},
			{priority: 10, weight: 0, port: 3910, target: "zero.example."},
			{priority: 10, weight: 100, port: 3911, target: "weighted.example."},
			{priority: 5, weight: 0, port: 3905, target: "best.example."},
		}
		srv := newScriptedDNS(t, func(dnsmessage.Question) ([]testSRV, bool) {
			return records, true
		})
		provider := newProvider(srv.resolver(), true, true)
		n, addrs, err := provider.kdcs(t.Context(), realm)
		want := map[int]string{
			1: "best.example.:3905",
			2: "weighted.example.:3911",
			3: "zero.example.:3910",
			4: "later.example.:3920",
		}
		// The relative order of two records with the same priority is free.
		if addrs[2] == want[3] {
			want[2], want[3] = want[3], want[2]
		}
		if err != nil || n != len(want) || !maps.Equal(addrs, want) {
			t.Fatalf("kdcs() = %d, %v, %v; want %d, %v, nil", n, addrs, err, len(want), want)
		}
		if !provider.cfg.LibDefaults.DNSLookupKDC {
			t.Fatal("kdcs cleared DNSLookupKDC on the provider config")
		}
		questions := srv.questionList()
		if len(questions) != 1 {
			t.Fatalf("got %d DNS questions, want 1", len(questions))
		}
		q := questions[0]
		if q.Name.String() != "_kerberos._tcp.REALM." || q.Type != dnsmessage.TypeSRV || q.Class != dnsmessage.ClassINET {
			t.Fatalf("question = %q type %v class %v; want _kerberos._tcp.REALM. SRV IN", q.Name.String(), q.Type, q.Class)
		}
	})

	t.Run("no SRV records", func(t *testing.T) {
		srv := newScriptedDNS(t, func(dnsmessage.Question) ([]testSRV, bool) { return nil, true })
		provider := newProvider(srv.resolver(), true, true)
		provider.user, provider.spn = "user", "HTTP/proxy.example"
		provider.stdinPassword = []byte("test")
		provider.guard = ticketGuard{threshold: 1, cooldown: time.Minute}
		defer func() { _ = provider.Close() }()
		if len(srv.questionList()) != 0 {
			t.Fatal("query before login")
		}
		if _, err := provider.GetToken(); err == nil || provider.guard.failures != 1 || len(srv.questionList()) == 0 {
			t.Fatalf("empty discovery: %v, failures %d", err, provider.guard.failures)
		}
		n := len(srv.questionList())
		if _, err := provider.GetToken(); err == nil || len(srv.questionList()) != n {
			t.Fatal("open breaker caused another lookup")
		}
	})

	t.Run("root SRV target", func(t *testing.T) {
		srv := newScriptedDNS(t, func(dnsmessage.Question) ([]testSRV, bool) {
			return []testSRV{{priority: 0, weight: 0, port: 88, target: "."}}, true
		})
		provider := newProvider(srv.resolver(), true, true)
		n, addrs, err := provider.kdcs(t.Context(), realm)
		if n != 0 || addrs != nil || err == nil || err.Error() != "realm has no Kerberos service" {
			t.Fatalf("kdcs() = %d, %v, %v; want root target error", n, addrs, err)
		}
	})

	t.Run("silent DNS bounded by attempt context", func(t *testing.T) {
		srv := newScriptedDNS(t, func(dnsmessage.Question) ([]testSRV, bool) {
			return nil, false
		})
		provider := newProvider(srv.resolver(), true, true)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		n, addrs, err := provider.kdcs(ctx, realm)
		elapsed := time.Since(start)
		if err == nil || n != 0 || len(addrs) != 0 {
			t.Fatalf("kdcs() = %d, %v, %v; want timeout error", n, addrs, err)
		}
		// The pipe's deadline can fire just before the context timer.
		if deadline, _ := ctx.Deadline(); time.Now().Before(deadline) || !isTimeoutError(err) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DNS deadline, got %v after %v", err, elapsed)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("silent DNS took %v, want bounded by short attempt context", elapsed)
		}
		if len(srv.questionList()) == 0 {
			t.Fatal("silent DNS case never queried the scripted resolver")
		}
	})
}
