package proxy

import (
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"testing"
	"time"
	"unsafe"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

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
