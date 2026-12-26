package verify

import (
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func runBreakerScenario(t *testing.T, cfg BreakerConfig) []string {
	t.Helper()
	var b *Breaker
	synctest.Test(t, func(t *testing.T) {
		b = NewBreaker(cfg)
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 2; j++ {
					_ = b.GetToken()
				}
			}()
		}
		wg.Wait()
		// All four callers finished; breaker must be open now. Advance fake
		// time past the timeout so the next burst enters half-open.
		time.Sleep(cfg.Timeout + time.Millisecond)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = b.GetToken()
			}()
		}
		wg.Wait()
	})
	st := b.stats()
	var broken []string
	if st.BadLogins > uint64(cfg.Threshold)+st.Probes {
		broken = append(broken, "KDCFailuresBounded")
	}
	if st.StartedOp {
		broken = append(broken, "NoLoginWhileOpen")
	}
	if st.PeakHalf > 1 {
		broken = append(broken, "SingleProbe")
	}
	t.Logf("stats: badLogins=%d probes=%d peakHalf=%d startedOpen=%v state=%v",
		st.BadLogins, st.Probes, st.PeakHalf, st.StartedOp, st.State)
	if len(broken) > 0 {
		t.Logf("broken invariants: %s", strings.Join(broken, ", "))
	}
	return broken
}

func goodConfig() BreakerConfig {
	return BreakerConfig{
		Threshold:   3,
		Timeout:     30 * time.Second,
		MaxRequests: 1,
		Serialize:   true,
		InnerSleep:  10 * time.Millisecond,
	}
}

func TestBreakerGood(t *testing.T) {
	if broken := runBreakerScenario(t, goodConfig()); len(broken) > 0 {
		t.Fatalf("good breaker broke %v", broken)
	}
}

// TestBreakerBug is run with SPIKE_BUG=unserialised or SPIKE_BUG=max2 to
// reproduce the corresponding BreakerSabotage*.cfg counterexample.
func TestBreakerBug(t *testing.T) {
	bug := os.Getenv("SPIKE_BUG")
	if bug == "" || bug == "none" {
		t.Skip("set SPIKE_BUG=unserialised or SPIKE_BUG=max2")
	}
	cfg := goodConfig()
	cfg.Bug = bug
	if broken := runBreakerScenario(t, cfg); len(broken) > 0 {
		t.Fatalf("bug %q detected by invariant(s): %s", bug, strings.Join(broken, ", "))
	} else {
		t.Fatalf("bug %q was not detected", bug)
	}
}
