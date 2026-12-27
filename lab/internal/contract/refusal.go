package contract

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A wrong row must not end a test of what the next request does. Keep
// the first wrong answer of each kind alongside any independent failure.
// Each run, including a rerun after a stall, starts with its own list.
type answers struct {
	mu       sync.Mutex
	wrong    map[string]bool
	failures []error
}

func (c CodedCase) run(ctx context.Context, cc *CaseContext) error {
	local := *cc
	local.answers = &answers{wrong: map[string]bool{}}
	err := c.Run(ctx, &local)
	local.answers.mu.Lock()
	defer local.answers.mu.Unlock()
	if len(local.answers.failures) == 0 {
		return err
	}
	return errors.Join(append(local.answers.failures, err)...)
}

func (cc *CaseContext) note(label string, err error) {
	if err == nil {
		return
	}
	a := cc.answers
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.wrong[err.Error()] {
		a.wrong[err.Error()] = true
		a.failures = append(a.failures, fmt.Errorf("BREAKER-13 %s: %w", label, err))
	}
}

// Zero means that the other checks do not distinguish the causes. A
// positive duration is the rest of C or Z at the observed answer.
func checkRow(m *Message, status int, wait time.Duration, body string) error {
	if status == 0 {
		status = m.StatusCode
	}
	if m.StatusCode != status || status != 500 && status != 503 {
		if status != 500 && status != 503 {
			return fmt.Errorf("want 500 or 503, got %d", m.StatusCode)
		}
		return fmt.Errorf("want %d, got %d", status, m.StatusCode)
	}
	kind := "proxy_configuration_error"
	retry := m.Values("Retry-After")
	if status == 503 {
		kind = "proxy_internal_error"
		seconds, err := strconv.ParseUint(strings.TrimSpace(m.Joined("Retry-After")), 10, 63)
		if len(retry) != 1 || err != nil || seconds == 0 {
			return fmt.Errorf("want one positive Retry-After, got %q", retry)
		}
		want := uint64(1 + max(wait-1, 0)/time.Second)
		if wait > 0 && (seconds+1 < want || seconds > want+1) {
			return fmt.Errorf("Retry-After %d, want %d within 1 s", seconds, want)
		}
	} else if len(retry) > 0 {
		return fmt.Errorf("500 with Retry-After %q", retry)
	}
	if err := checkOwnError(m.Fields, kind); err != nil {
		return err
	}
	members := ptProxyStatusMembers(m.Fields)
	if len(members) != 1 {
		return fmt.Errorf("want one Proxy-Status member, got %d", len(members))
	}
	member, _ := ptParseStatusMember(members[0])
	if _, ok := member.params["received-status"]; ok {
		return errors.New("received-status without an upstream answer")
	}
	if body != "" {
		// These exact-body cases send a complete persistent GET.
		if err := errorConnection(m, false); err != nil {
			return err
		}
		if string(m.Body) != body {
			return fmt.Errorf("wrong %d body for %s", status, kind)
		}
		if m.Joined("Content-Type") != "text/plain; charset=utf-8" || m.Joined("Content-Length") != strconv.Itoa(len(body)) || len(m.Values("Date"))+len(m.Values("Via")) > 0 {
			return fmt.Errorf("wrong fields for the %d body", status)
		}
	}
	return nil
}

func (cc *CaseContext) refused(m *Message, label string, status int, wait time.Duration, body string) error {
	if m == nil {
		return fmt.Errorf("%s: no response", label)
	}
	if m.StatusCode == 200 {
		return fmt.Errorf("%s: expected refusal, got 200", label)
	}
	if m.StatusCode/100 != 5 {
		return wireFailure("%s: expected refusal, got %d", label, m.StatusCode)
	}
	if len(m.Values("Proxy-Authenticate")) != 0 {
		return wireFailure("%s: challenge on a credential refusal", label)
	}
	// A stall may change the applicable row or the remaining wait. Return
	// these mismatches to the caller's clock guard. Only a response
	// impossible in every row is conclusive irrespective of time.
	if err := checkRow(m, 0, 0, ""); err != nil {
		cc.note(label, wireFailure("%w", err))
		return nil
	}
	if err := checkRow(m, status, wait, body); err != nil {
		return fmt.Errorf("BREAKER-13 %s: %w", label, err)
	}
	return nil
}
