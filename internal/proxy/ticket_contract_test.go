package proxy

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// platformCache stands for the credential cache of the platform. kinit can
// replace its content at any time. An empty one gives an error.
type platformCache struct {
	mu      sync.Mutex
	content string
	reads   int
}

func (c *platformCache) replace(content string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.content = content
}

func (c *platformCache) GetToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	if c.content == "" {
		return "", &CredentialError{authError{msg: "empty cache", cause: errCacheUnknown}}
	}
	return c.content, nil
}

func (c *platformCache) Close() error { return nil }

// FEAT-RULE-67, BREAKER-7 and 9. Each eligible attempt reads the cache again.
// Replacing it does not end the cooldown.
func TestContractCacheReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const threshold, cooldown = 2, 30 * time.Second
		cache := &platformCache{}
		cb := NewCircuitBreakerTokenProvider(cache, threshold, cooldown)
		for range threshold {
			if _, err := cb.grant(t.Context(), nil); err == nil {
				t.Fatal("a token from an empty cache")
			}
		}
		opened := time.Now()
		cache.replace("second")
		for _, at := range []time.Duration{0, time.Second, cooldown / 2, cooldown - time.Millisecond} {
			time.Sleep(at - time.Since(opened))
			_, err := cb.grant(t.Context(), nil)
			var refusal *ticketRefusal
			if !errors.As(err, &refusal) || cache.reads != threshold {
				t.Fatalf("%v into the cooldown: %d reads of the cache, %v", at, cache.reads, err)
			}
			if got := refusal.response.retryAt.Sub(opened); got != cooldown {
				t.Errorf("retry after %v, want the unchanged %v", got, cooldown)
			}
		}
		time.Sleep(cooldown + time.Millisecond - time.Since(opened))
		for _, content := range []string{"second", "third"} {
			cache.replace(content)
			if g, err := cb.grant(t.Context(), nil); err != nil || g.token != content {
				t.Fatalf("token %q from a cache that holds %q: %v", g.token, content, err)
			}
		}
	})
}

// steppedClock is a system clock that a test controls. Setting step moves the
// wall clock alone, as an administrator or NTP does.
type steppedClock struct {
	base          time.Time
	elapsed, step time.Duration
}

func (c *steppedClock) now() time.Time {
	now := c.base.Add(c.elapsed)
	// The first word of a time with a monotonic reading holds the wall seconds
	// above 30 bits of nanoseconds. No function of package time changes them
	// alone. The caller checks the result.
	*(*uint64)(unsafe.Pointer(&now)) += uint64(c.step/time.Second) << 30 //nolint:gosec // see above
	return now
}

// FEAT-RULE-68, BREAKER-9 and 11. Authenticators stay distinct and follow the
// corrected wall clock. The cooldown follows the elapsed time.
func TestContractClockSteps(t *testing.T) {
	clock := &steppedClock{base: time.Now()}
	clock.step = -time.Hour
	if at := clock.now(); at.Sub(clock.base) != 0 || at.Unix() != clock.base.Unix()-3600 {
		t.Fatalf("no wall clock step: %v, %v", clock.base, at)
	}
	clock.step = 0

	t.Run("authenticators", func(t *testing.T) {
		p := newTestGokrb5TokenProvider(t)
		p.clock = clock.now
		type pair struct {
			second      int64
			microsecond int
		}
		seen := map[pair]bool{}
		// Replacing the ticket must not start the sequence again. The last
		// type is one that gokrb5 encrypts.
		for _, etype := range []int32{etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC} {
			cl, ticket, key, _ := newTestTicket(t, etype)
			mint, err := newTokenMint(cl, ticket, key)
			if err != nil {
				t.Fatal(err)
			}
			p.service = &serviceTicket{mint: mint}
			steps := []time.Duration{0, 1000 * time.Second, 0, 0, -time.Hour, 1000 * time.Second, 0}
			for range 300 {
				steps = append(steps, 0)
			}
			for i, step := range steps {
				clock.step = step
				g, err := p.makeGrant(p.service, false)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := base64.StdEncoding.DecodeString(g.token)
				if err != nil {
					t.Fatal(err)
				}
				var token spnego.SPNEGOToken
				if err := token.Unmarshal(raw); err != nil {
					t.Fatal(err)
				}
				a := decodeToken(t, &token, key).Authenticator
				if got, want := a.CTime.Unix(), clock.now().Unix(); got != want {
					t.Fatalf("type %d, token %d after a step of %v: second %d, want %d", etype, i, step, got, want)
				}
				at := pair{a.CTime.Unix(), a.Cusec}
				if seen[at] || a.Cusec < 0 || a.Cusec >= microsecondsPerSecond {
					t.Fatalf("type %d, token %d: the pair %v is not new and valid", etype, i, at)
				}
				seen[at] = true
			}
		}
	})

	// A long time with a wrong clock uses many numbers. None may return with
	// a second that was used before, in any order of steps.
	t.Run("sequence", func(t *testing.T) {
		type pair struct {
			second int64
			number int
		}
		s := stampSequence{start: microsecondsPerSecond - 3}
		seen := map[pair]bool{}
		draw := func(second int64) {
			at := pair{second, s.next(second)}
			if seen[at] || at.number < 0 || at.number >= microsecondsPerSecond {
				t.Fatalf("the pair %v is not new and valid", at)
			}
			seen[at] = true
		}
		draw(1000)
		for i := range int64(microsecondsPerSecond - 1) {
			draw(5000 + i/1000)
		}
		draw(1000)
		random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a repeatable test
		second := int64(1000)
		for range 200_000 {
			switch random.IntN(100) {
			case 0:
				second = 1000 + random.Int64N(5000)
			case 1, 2, 3, 4, 5:
				second++
			}
			draw(second)
		}
	})

	t.Run("cooldown", func(t *testing.T) {
		clock.step = 0
		kdc, as := startLockoutKDC(t, 0)
		p := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
		p.clock = clock.now
		const cooldown = 10 * time.Second
		cb := NewCircuitBreakerTokenProvider(p, 1, cooldown)
		address := p.cfg.Realms[0].KDC
		p.cfg.Realms[0].KDC = []string{closedLoopbackAddress(t)}
		if _, err := cb.GetToken(); err == nil {
			t.Fatal("a token without a KDC")
		}
		p.cfg.Realms[0].KDC = address
		for _, at := range []struct{ elapsed, step time.Duration }{
			{0, 0}, {0, 2 * time.Hour}, {cooldown / 2, 2 * time.Hour}, {cooldown / 2, 0}, {cooldown / 2, -2 * time.Hour}, {cooldown - time.Millisecond, 2 * time.Hour},
		} {
			clock.elapsed, clock.step = at.elapsed, at.step
			_, err := cb.GetToken()
			var refusal *ticketRefusal
			if !errors.As(err, &refusal) || as.count() != 0 {
				t.Fatalf("%v into the cooldown, wall clock moved by %v: %d logins, %v", at.elapsed, at.step, as.count(), err)
			}
			if got := refusal.response.retryAt.Sub(clock.now()); got != cooldown-at.elapsed {
				t.Errorf("%v into the cooldown, wall clock moved by %v: retry after %v", at.elapsed, at.step, got)
			}
		}
		clock.elapsed, clock.step = cooldown, 0
		if _, err := cb.GetToken(); err != nil || as.count() != 1 {
			t.Fatalf("after the cooldown: %d logins, %v", as.count(), err)
		}
	})
}

// startRewritingKDC relays each exchange with the KDC at upstream and lets
// rewrite change the reply.
func startRewritingKDC(t *testing.T, upstream string, rewrite func(request, reply []byte) ([]byte, error)) string {
	t.Helper()
	read := func(r io.Reader) ([]byte, error) {
		var size [4]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}
		message := make([]byte, binary.BigEndian.Uint32(size[:]))
		_, err := io.ReadFull(r, message)
		return message, err
	}
	write := func(w io.Writer, message []byte) error {
		_, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(message))), message...)) //nolint:gosec // a small test message
		return err
	}
	return startRawTCPServer(t, func(conn net.Conn) {
		request, err := read(conn)
		if err != nil {
			return
		}
		server, err := net.DialTimeout("tcp", upstream, rawIOTimeout)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = server.Close() }()
		_ = server.SetDeadline(time.Now().Add(rawIOTimeout))
		if err := write(server, request); err != nil {
			t.Error(err)
			return
		}
		reply, err := read(server)
		if err == nil {
			reply, err = rewrite(request, reply)
		}
		if err != nil {
			t.Error(err)
			return
		}
		_ = write(conn, reply)
	}).Addr()
}

// FEAT-RULE-69, BREAKER-8 and 10. A service grant whose key makes no token is
// a counted failure. It never takes the place of a ticket.
func TestContractUnusableServiceKey(t *testing.T) {
	for name, bad := range map[string]types.EncryptionKey{
		"short AES key":   {KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: make([]byte, 31)},
		"short RC4 key":   {KeyType: etypeID.RC4_HMAC, KeyValue: make([]byte, 5)},
		"unknown type":    {KeyType: 99, KeyValue: make([]byte, 32)},
		"no key material": {KeyType: etypeID.AES128_CTS_HMAC_SHA1_96},
	} {
		t.Run(name, func(t *testing.T) {
			kdc, as := startLockoutKDC(t, 0)
			p := newLockoutProvider(t, kdc, writePasswordFile(t, kdc.Principals[testKDCUser].Password, 0o600))
			cb := NewCircuitBreakerTokenProvider(p, CBConsecutiveFailures, time.Minute)
			var spoil atomic.Bool
			var grants atomic.Int64
			var tgtKey types.EncryptionKey
			p.cfg.Realms[0].KDC = []string{startRewritingKDC(t, p.cfg.Realms[0].KDC[0], func(request, reply []byte) ([]byte, error) {
				var envelope asn1.RawValue
				if _, err := asn1.Unmarshal(request, &envelope); err != nil || envelope.Tag != msgtype.KRB_TGS_REQ {
					return reply, err
				}
				grants.Add(1)
				if !spoil.Load() {
					return reply, nil
				}
				var rep messages.TGSRep
				if err := rep.Unmarshal(reply); err != nil {
					return nil, err
				}
				if err := rep.DecryptEncPart(tgtKey); err != nil {
					return nil, err
				}
				rep.DecryptedEncPart.Key = bad
				part, err := rep.DecryptedEncPart.Marshal()
				if err != nil {
					return nil, err
				}
				if rep.EncPart, err = crypto.GetEncryptedData(part, tgtKey, keyusage.TGS_REP_ENCPART_SESSION_KEY, 0); err != nil {
					return nil, err
				}
				return rep.Marshal()
			})}
			first, err := cb.grant(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			p.mu.Lock()
			held := p.service
			tgtKey = p.tgt.part.Key
			p.mu.Unlock()
			state := func(service *serviceTicket, failures uint32, requests int64) {
				t.Helper()
				p.mu.Lock()
				defer p.mu.Unlock()
				if p.service != service || p.guard.failures != failures || grants.Load() != requests {
					t.Fatalf("usable ticket kept: %t, failures %d, want %d, service requests %d, want %d",
						p.service == service, p.guard.failures, failures, grants.Load(), requests)
				}
			}
			// A refresh after a 407 must leave the usable ticket in place.
			spoil.Store(true)
			first.waited = false
			if g, err := cb.grant(t.Context(), &first); err != nil || g.generation != first.generation {
				t.Fatalf("refresh with an unusable key: generation %d, want %d, %v", g.generation, first.generation, err)
			}
			state(held, 1, 2)
			// Without one the request is refused, and may be tried again.
			p.mu.Lock()
			p.service = nil
			p.mu.Unlock()
			_, err = cb.grant(t.Context(), nil)
			if err == nil {
				t.Fatal("a token from an unusable key")
			}
			if pe := tokenErrorToProxyError(err); pe.statusCode != http.StatusServiceUnavailable {
				t.Errorf("status %d, want 503", pe.statusCode)
			}
			state(nil, 2, 3)
			spoil.Store(false)
			if _, err := cb.grant(t.Context(), nil); err != nil {
				t.Fatalf("a usable grant after the unusable ones: %v", err)
			}
			if p.service == nil || p.guard.failures != 0 || as.count() != 1 {
				t.Fatalf("after recovery: failures %d, logins %d", p.guard.failures, as.count())
			}
		})
	}
}
