package contract

import "testing"

func b235IndependenceGood() b235IndependenceObservation {
	return b235IndependenceObservation{
		TriggerTransmissions: 2,
		TriggerStatus:        200,
		OpenStatus:           503,
		OpenHasChallenge:     false,
		OpenUpstreamHit:      false,
		OpenKDCContacted:     false,
		TunnelEchoAfter:      true,
		ForwardedSeen:        true,
		ForwardedStatus:      200,
		ForwardedBody:        b235HeldBody,
		DirectBeforeStatus:   200,
		DirectBeforeBody:     b235DirectBody,
		DirectAfterStatus:    200,
		DirectAfterBody:      b235DirectBody,
		DirectUpstreamHit:    false,
		TokensValid:          true,
	}
}

func TestB235IndependenceJudge(t *testing.T) {
	if err := judgeB235Independence(b235IndependenceGood()); err != nil {
		t.Fatalf("good observation rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*b235IndependenceObservation)
	}{
		{"trigger had no retry after 407", func(o *b235IndependenceObservation) { o.TriggerTransmissions = 1 }},
		{"retried trigger refused", func(o *b235IndependenceObservation) { o.TriggerStatus = 502 }},
		{"breaker stayed closed", func(o *b235IndependenceObservation) { o.OpenStatus = 200 }},
		{"open refusal carried challenge", func(o *b235IndependenceObservation) { o.OpenHasChallenge = true }},
		{"open refusal reached upstream", func(o *b235IndependenceObservation) { o.OpenUpstreamHit = true }},
		{"open refusal contacted KDC", func(o *b235IndependenceObservation) { o.OpenKDCContacted = true }},
		{"established tunnel did not echo after opening", func(o *b235IndependenceObservation) { o.TunnelEchoAfter = false }},
		{"forwarded request was not seen before opening", func(o *b235IndependenceObservation) { o.ForwardedSeen = false }},
		{"forwarded request refused", func(o *b235IndependenceObservation) { o.ForwardedStatus = 503; o.ForwardedBody = "" }},
		{"forwarded request body changed", func(o *b235IndependenceObservation) { o.ForwardedBody = "BAD" }},
		{"held direct request refused", func(o *b235IndependenceObservation) { o.DirectBeforeStatus = 503; o.DirectBeforeBody = "" }},
		{"held direct request changed", func(o *b235IndependenceObservation) { o.DirectBeforeBody = "UPSTREAM" }},
		{"new direct request refused", func(o *b235IndependenceObservation) { o.DirectAfterStatus = 503; o.DirectAfterBody = "" }},
		{"new direct request changed", func(o *b235IndependenceObservation) { o.DirectAfterBody = "UPSTREAM" }},
		{"direct request reached upstream", func(o *b235IndependenceObservation) { o.DirectUpstreamHit = true }},
		{"token invalid or reused authenticator", func(o *b235IndependenceObservation) { o.TokensValid = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := b235IndependenceGood()
			tc.edit(&obs)
			if err := judgeB235Independence(obs); err == nil {
				t.Fatal("planted wrong observation passed the case")
			}
		})
	}
}
