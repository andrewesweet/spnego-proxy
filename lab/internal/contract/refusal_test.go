package contract

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBreaker13Fields(t *testing.T) {
	for _, tc := range []struct {
		code   int
		wait   int
		values []string
		pass   bool
	}{
		{500, 0, nil, true}, {500, 0, []string{""}, false},
		{503, 1, nil, false}, {503, 1, []string{"0"}, false}, {503, 1, []string{"1", "1"}, false},
		{503, 1, []string{"+1"}, false}, {503, 1, []string{"1.0"}, false}, {503, 1, []string{"01"}, true},
		{503, 8, []string{"6"}, false}, {503, 8, []string{"7"}, true}, {503, 8, []string{"9"}, true}, {503, 8, []string{"10"}, false},
	} {
		kind := "proxy_internal_error"
		if tc.code == 500 {
			kind = "proxy_configuration_error"
		}
		m := &Message{StatusCode: tc.code, Fields: []HeaderField{{Name: "Proxy-Status", Value: "spnego-proxy; error=" + kind + `; details="public"`}}}
		for _, v := range tc.values {
			m.Fields = append(m.Fields, HeaderField{Name: "Retry-After", Value: v})
		}
		if err := checkRow(m, tc.code, time.Duration(tc.wait)*time.Second, ""); (err == nil) != tc.pass {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestOldStatusAndFurtherFailure(t *testing.T) {
	c := CodedCase{Run: func(ctx context.Context, cc *CaseContext) error {
		if err := cc.refused(&Message{StatusCode: 502}, "first", 500, 0, ""); err != nil {
			return err
		}
		return errors.New("second login while open")
	}}
	if res := c.wire().Judge(t.Context(), &CaseContext{}); res.Verdict != VerdictFail || !strings.Contains(res.Error, "BREAKER-13") || !strings.Contains(res.Error, "second login") {
		t.Errorf("missing failure: %+v", res)
	}
}

func TestRowEvidence(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   evidence
	}{{500, timingSensitive}, {502, conclusive}} {
		m := &Message{StatusCode: tc.status, Fields: []HeaderField{{Name: "Proxy-Status", Value: "spnego-proxy; error=proxy_configuration_error"}}}
		c := CodedCase{Run: func(_ context.Context, cc *CaseContext) error {
			return cc.refused(m, "after a pause", 503, time.Second, "")
		}}
		if err := c.run(t.Context(), &CaseContext{}); err == nil || classify(err) != tc.want {
			t.Errorf("got %v with evidence %v, want %v", err, classify(err), tc.want)
		}
	}
}

func TestEachRunHasItsOwnAnswers(t *testing.T) {
	status := 502
	c := CodedCase{Run: func(_ context.Context, cc *CaseContext) error {
		return cc.refused(&Message{StatusCode: status, Fields: []HeaderField{{Name: "Proxy-Status", Value: "spnego-proxy; error=proxy_configuration_error"}}}, "refusal", 0, 0, "")
	}}
	cc := &CaseContext{}
	if err := c.run(t.Context(), cc); err == nil {
		t.Fatal("accepted status 502")
	}
	status = 500
	if err := c.run(t.Context(), cc); err != nil {
		t.Errorf("the second run reports the first one's failure: %v", err)
	}
}
