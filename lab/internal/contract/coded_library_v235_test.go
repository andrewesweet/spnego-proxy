package contract

import (
	"testing"
	"time"
)

func TestLib235SNITrailingDot(t *testing.T) {
	correct := library235SNIObs{
		names:    []string{"sni.trailing.test"},
		status:   200,
		body:     "OK",
		requests: 1,
	}
	if err := judgeTrailingDotSNI(correct, "sni.trailing.test."); err != nil {
		t.Fatalf("correct observation: %v", err)
	}
	for _, tc := range []struct {
		name string
		obs  library235SNIObs
	}{
		{"planted trailing dot", library235SNIObs{names: []string{"sni.trailing.test."}, status: 200, body: "OK", requests: 1}},
		{"missing SNI", library235SNIObs{names: []string{""}, status: 200, body: "OK", requests: 1}},
		{"no ClientHello", library235SNIObs{names: nil, status: 200, body: "OK", requests: 1}},
		{"rejected request", library235SNIObs{names: []string{"sni.trailing.test"}, status: 502, requests: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeTrailingDotSNI(tc.obs, "sni.trailing.test."); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}

func TestLib235EnctypePreference(t *testing.T) {
	if err := judgeOfferedEnctypes("AS", [][]int64{{17, 18}}, []int64{17, 18}); err != nil {
		t.Fatalf("correct AS observation: %v", err)
	}
	if err := judgeOfferedEnctypes("TGS", [][]int64{{18, 17}}, []int64{18, 17}); err != nil {
		t.Fatalf("correct TGS observation: %v", err)
	}
	for _, tc := range []struct {
		name string
		kind string
		got  [][]int64
		want []int64
	}{
		{"planted reversed AS order", "AS", [][]int64{{18, 17}}, []int64{17, 18}},
		{"planted reversed TGS order", "TGS", [][]int64{{17, 18}}, []int64{18, 17}},
		{"planted missing AS request", "AS", nil, []int64{17, 18}},
		{"planted extra type", "AS", [][]int64{{17, 18, 23}}, []int64{17, 18}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeOfferedEnctypes(tc.kind, tc.got, tc.want); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}

func TestLib235EnctypeMixedUnsupported(t *testing.T) {
	if err := judgeOfferedEnctypes("AS", [][]int64{{17, 18}}, []int64{17, 18}); err != nil {
		t.Fatalf("correct mixed AS observation: %v", err)
	}
	if err := judgeOfferedEnctypes("TGS", [][]int64{{18, 17}}, []int64{18, 17}); err != nil {
		t.Fatalf("correct mixed TGS observation: %v", err)
	}
	for _, tc := range []struct {
		name string
		kind string
		got  [][]int64
		want []int64
	}{
		{"planted unsupported type leaked", "AS", [][]int64{{23, 17, 18}}, []int64{17, 18}},
		{"planted supported type dropped", "TGS", [][]int64{{18}}, []int64{18, 17}},
		{"planted no TGS request", "TGS", nil, []int64{18, 17}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeOfferedEnctypes(tc.kind, tc.got, tc.want); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}

func TestLib235ClockskewExpiry(t *testing.T) {
	correctAS := library235ExpiryObs{kind: "AS", status: 503, asGranted: 1}
	if err := judgeExpiredGrant(correctAS); err != nil {
		t.Fatalf("correct AS observation: %v", err)
	}
	correctTGS := library235ExpiryObs{kind: "TGS", status: 503, asGranted: 1, serviceGranted: 1, tgsRequests: 1}
	if err := judgeExpiredGrant(correctTGS); err != nil {
		t.Fatalf("correct TGS observation: %v", err)
	}
	for _, tc := range []struct {
		name string
		obs  library235ExpiryObs
	}{
		{"planted forwarded expired AS grant", library235ExpiryObs{kind: "AS", status: 200, asGranted: 1, forwarded: 1}},
		{"planted TGS with expired TGT", library235ExpiryObs{kind: "AS", status: 503, asGranted: 1, tgsRequests: 1}},
		{"planted forwarded expired TGS grant", library235ExpiryObs{kind: "TGS", status: 200, asGranted: 1, serviceGranted: 1, tgsRequests: 1, forwarded: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeExpiredGrant(tc.obs); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
	if err := judgeExpiredGrant(library235ExpiryObs{kind: "AS", status: 503}); !isNotMeasured(err) {
		t.Fatalf("missing AS grant evidence: got %v, want not measured", err)
	}
	if err := judgeExpiredGrant(library235ExpiryObs{kind: "TGS", status: 503, asGranted: 1, tgsRequests: 1}); !isNotMeasured(err) {
		t.Fatalf("missing TGS grant evidence: got %v, want not measured", err)
	}
}

func TestLib235ClockskewTimers(t *testing.T) {
	correctBreaker := library235BreakerTimerObs{
		cooldown:            3 * time.Second,
		firstStatus:         503,
		firstRetryAfter:     3 * time.Second,
		immediateStatus:     503,
		immediateRetryAfter: 3 * time.Second,
		recoveredStatus:     200,
		recoveredForwarded:  true,
	}
	if err := judgeSkewBreakerTimer(correctBreaker); err != nil {
		t.Fatalf("correct breaker observation: %v", err)
	}
	correctTransport := library235TransportTimerObs{
		status: 504, errorType: "connection_timeout", elapsed: 2 * time.Second, limit: 2 * time.Second,
	}
	if err := judgeSkewTransportTimer(correctTransport); err != nil {
		t.Fatalf("correct transport observation: %v", err)
	}
	for _, tc := range []struct {
		name string
		obs  library235BreakerTimerObs
	}{
		{"planted breaker shifted by skew", library235BreakerTimerObs{
			cooldown: 3 * time.Second, firstStatus: 503, firstRetryAfter: 93 * time.Second,
			immediateStatus: 503, immediateRetryAfter: 93 * time.Second, recoveredStatus: 200, recoveredForwarded: true,
		}},
		{"planted KDC traffic while open", library235BreakerTimerObs{
			cooldown: 3 * time.Second, firstStatus: 503, firstRetryAfter: 3 * time.Second,
			immediateStatus: 503, immediateRetryAfter: 3 * time.Second, kdcMessagesWhileOpen: 1,
			recoveredStatus: 200, recoveredForwarded: true,
		}},
		{"planted never reopens", library235BreakerTimerObs{
			cooldown: 3 * time.Second, firstStatus: 503, firstRetryAfter: 3 * time.Second,
			immediateStatus: 503, immediateRetryAfter: 3 * time.Second, recoveredStatus: 503,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeSkewBreakerTimer(tc.obs); err == nil {
				t.Fatal("wrong breaker observation was accepted")
			}
		})
	}
	for _, tc := range []struct {
		name string
		obs  library235TransportTimerObs
	}{
		{"planted extended dial timeout", library235TransportTimerObs{status: 504, errorType: "connection_timeout", elapsed: 92 * time.Second, limit: 2 * time.Second}},
		{"planted immediate dial timeout", library235TransportTimerObs{status: 504, errorType: "connection_timeout", elapsed: 100 * time.Millisecond, limit: 2 * time.Second}},
		{"planted wrong timeout type", library235TransportTimerObs{status: 504, errorType: "dns_timeout", elapsed: 2 * time.Second, limit: 2 * time.Second}},
		{"planted wrong status", library235TransportTimerObs{status: 502, errorType: "connection_timeout", elapsed: 2 * time.Second, limit: 2 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeSkewTransportTimer(tc.obs); err == nil {
				t.Fatal("wrong transport observation was accepted")
			}
		})
	}
}

func TestLib235GetAddressFallback(t *testing.T) {
	for _, route := range []string{"direct", "upstream"} {
		correct := library235FallbackObs{
			route: route, status: 200, markerOK: true, requestSeen: true,
		}
		if err := judgeGetFallback(correct); err != nil {
			t.Fatalf("correct %s observation: %v", route, err)
		}
	}
	for _, tc := range []struct {
		name string
		obs  library235FallbackObs
	}{
		{"planted refused fallback", library235FallbackObs{route: "direct", status: 502, requestSeen: false}},
		{"planted missing marker", library235FallbackObs{route: "upstream", status: 200, requestSeen: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeGetFallback(tc.obs); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}

func TestLib235GetDialBudgetDirect(t *testing.T) {
	correct := library235DialBudgetObs{
		route: "direct", status: 504, errorType: "connection_timeout",
		querySeen: true, elapsedFromQuery: 3 * time.Second, elapsedFromGET: 3 * time.Second, limit: 3 * time.Second,
	}
	if err := judgeSharedDialBudget(correct); err != nil {
		t.Fatalf("correct direct observation: %v", err)
	}
	correct.elapsedFromQuery = time.Second
	if err := judgeSharedDialBudget(correct); err != nil {
		t.Fatal("late query counted as early expiry:", err)
	}
	for _, tc := range []struct {
		name string
		obs  library235DialBudgetObs
	}{
		{"planted restarted C after lookup", library235DialBudgetObs{
			route: "direct", status: 504, errorType: "connection_timeout",
			querySeen: true, elapsedFromQuery: 5 * time.Second, elapsedFromGET: 5 * time.Second, limit: 3 * time.Second,
		}},
		{"planted early timeout", library235DialBudgetObs{
			route: "direct", status: 504, errorType: "connection_timeout",
			querySeen: true, elapsedFromQuery: 100 * time.Millisecond, elapsedFromGET: 100 * time.Millisecond, limit: 3 * time.Second,
		}},
		{"planted dns_timeout after lookup answered", library235DialBudgetObs{
			route: "direct", status: 504, errorType: "dns_timeout",
			querySeen: true, elapsedFromQuery: 3 * time.Second, elapsedFromGET: 3 * time.Second, limit: 3 * time.Second,
		}},
		{"planted no DNS query", library235DialBudgetObs{
			route: "direct", status: 504, errorType: "connection_timeout",
			querySeen: false, elapsedFromQuery: 3 * time.Second, elapsedFromGET: 3 * time.Second, limit: 3 * time.Second,
		}},
		{"planted wrong status", library235DialBudgetObs{
			route: "direct", status: 502, errorType: "connection_refused",
			querySeen: true, elapsedFromQuery: 3 * time.Second, elapsedFromGET: 3 * time.Second, limit: 3 * time.Second,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeSharedDialBudget(tc.obs); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}

func TestLib235GetDialBudgetUpstream(t *testing.T) {
	correct := library235DialBudgetObs{
		route: "upstream", status: 504, errorType: "connection_timeout",
		querySeen: true, elapsedFromQuery: 3 * time.Second, elapsedFromGET: 3 * time.Second, limit: 3 * time.Second,
	}
	if err := judgeSharedDialBudget(correct); err != nil {
		t.Fatalf("correct upstream observation: %v", err)
	}
	for _, tc := range []struct {
		name string
		obs  library235DialBudgetObs
	}{
		{"planted restarted C after lookup", library235DialBudgetObs{
			route: "upstream", status: 504, errorType: "connection_timeout",
			querySeen: true, elapsedFromQuery: 5 * time.Second, elapsedFromGET: 5 * time.Second, limit: 3 * time.Second,
		}},
		{"planted early timeout", library235DialBudgetObs{
			route: "upstream", status: 504, errorType: "connection_timeout",
			querySeen: true, elapsedFromQuery: 100 * time.Millisecond, elapsedFromGET: 100 * time.Millisecond, limit: 3 * time.Second,
		}},
		{"planted dns_timeout after lookup answered", library235DialBudgetObs{
			route: "upstream", status: 504, errorType: "dns_timeout",
			querySeen: true, elapsedFromQuery: 3 * time.Second, elapsedFromGET: 3 * time.Second, limit: 3 * time.Second,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeSharedDialBudget(tc.obs); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}

func TestReadyGET(t *testing.T) {
	ms := time.Millisecond
	obs := library235ReadyObs{status: 200, markerOK: true, observedWindow: 2 * time.Second, accepts: []time.Duration{ms}}
	if err := judgeReadyGET(obs); err != nil {
		t.Fatal(err)
	}
	obs.accepts = append(obs.accepts, 8*ms)
	if err := judgeReadyGET(obs); err == nil || isNotMeasured(err) {
		t.Fatal("missed two starts inside 10 ms")
	}
	for _, late := range []time.Duration{10 * ms, 20 * ms, 400 * ms} {
		obs.accepts[1] = late
		if err := judgeReadyGET(obs); !isNotMeasured(err) {
			t.Fatalf("accepted a time of accept as evidence of a start at %s", late)
		}
	}
}

func TestLib235Breaker17ResolverFailures(t *testing.T) {
	cooldown := 8 * time.Second
	correct := []library235ResolverStep{
		{status: 503, retryAfter: time.Second},
		{status: 503, retryAfter: cooldown},
		{status: 503, retryAfter: cooldown},
	}
	if err := judgeResolverFailureSequence(correct, cooldown); err != nil {
		t.Fatalf("correct resolver failure sequence: %v", err)
	}
	for _, tc := range []struct {
		name  string
		steps []library235ResolverStep
	}{
		{"planted resolver failure not counted", []library235ResolverStep{
			{status: 503, retryAfter: time.Second},
			{status: 503, retryAfter: time.Second},
			{status: 503, retryAfter: time.Second},
		}},
		{"planted third request ran an attempt", []library235ResolverStep{
			{status: 503, retryAfter: time.Second},
			{status: 503, retryAfter: cooldown},
			{status: 503, retryAfter: time.Second},
		}},
		{"planted request forwarded", []library235ResolverStep{
			{status: 503, retryAfter: time.Second, forwarded: 1},
			{status: 503, retryAfter: cooldown},
			{status: 503, retryAfter: cooldown},
		}},
		{"planted wrong status", []library235ResolverStep{
			{status: 500, retryAfter: time.Second},
			{status: 503, retryAfter: cooldown},
			{status: 503, retryAfter: cooldown},
		}},
		{"planted missing step", []library235ResolverStep{
			{status: 503, retryAfter: time.Second},
			{status: 503, retryAfter: cooldown},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := judgeResolverFailureSequence(tc.steps, cooldown); err == nil {
				t.Fatal("wrong observation was accepted")
			}
		})
	}
}
