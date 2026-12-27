package contract

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestJudgeRepeatsWhatIsNotMeasured(t *testing.T) {
	void := func() error { return fmt.Errorf("part: %w", notMeasured("no stimulus")) }
	fault := errors.New("the proxy is wrong")
	for _, tc := range []struct {
		name    string
		results []error // of each run; the last one repeats
		verdict string
		tries   int
	}{
		{"pass", []error{nil}, VerdictPass, 0},
		{"fail", []error{fault}, VerdictFail, 0},
		{"never measured", []error{void()}, VerdictNotMeasured, measureTries},
		{"measured later", []error{void(), nil}, VerdictPass, 2},
		{"fails later", []error{void(), fault}, VerdictFail, 2},
		{"one part fails", []error{errors.Join(void(), fault)}, VerdictFail, 0},
		{"no part measured", []error{errors.Join(void(), void())}, VerdictNotMeasured, measureTries},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs := 0
			res := judge(t.Context(), func(context.Context) error {
				runs++
				return tc.results[min(runs, len(tc.results))-1]
			})
			if res.Verdict != tc.verdict || res.Tries != tc.tries {
				t.Errorf("verdict %s after %d tries, want %s after %d", res.Verdict, res.Tries, tc.verdict, tc.tries)
			}
			if (res.Error == "") != (tc.verdict == VerdictPass) {
				t.Errorf("error %q with verdict %s", res.Error, res.Verdict)
			}
		})
	}
}

// TestFailureOnSlowMachine: one failure in a run with a stall is not enough.
func TestFailureOnSlowMachine(t *testing.T) {
	fault, void := errors.New("late"), notMeasured("no stimulus")
	for _, tc := range []struct {
		name    string
		results []error // of runs in which the lab stood still for a moment
		verdict string
		tries   int
	}{
		{"pass", []error{nil}, VerdictPass, 0},
		{"single pass after failure", []error{fault, void, nil}, VerdictNotMeasured, 3},
		{"failure on last try", []error{void, void, fault}, VerdictNotMeasured, 3},
		{"pass then failure after no measurement", []error{void, fault, nil}, VerdictNotMeasured, 3},
		{"unmeasured wire error", []error{errors.Join(fault, notMeasured("wrong stimulus: %w", wireFailure("403"))), nil, nil}, VerdictPass, 3},
		{"cooldown may have expired", []error{(&CaseContext{}).breakerRefusal(&Message{StatusCode: 200}, nil, 0, "open", 0), nil, nil}, VerdictPass, 3},
		{"fails twice", []error{fault, fault}, VerdictFail, 2},
		{"fails once", []error{fault, nil, nil}, VerdictPass, 3},
		{"two of three", []error{fault, nil, fault}, VerdictFail, 3},
		{"fails, then nothing", []error{fault, void, void}, VerdictNotMeasured, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs := 0
			res := repeat(t.Context(), func() (time.Duration, error) {
				runs++
				return smallStall + 1, tc.results[runs-1]
			})
			if res.Verdict != tc.verdict || res.Tries != tc.tries {
				t.Errorf("verdict %s after %d tries, want %s after %d", res.Verdict, res.Tries, tc.verdict, tc.tries)
			}
		})
	}
}

// A stall cannot explain a proxy refusing a valid login with 403. Two clean reruns
// must not hide an intermittent error that was already on the wire.
func TestRefusalDuringStall(t *testing.T) {
	m := &Message{StatusCode: 403}
	failure := (&CaseContext{}).breakerRefusal(m, nil, 0, "client that stays", 0)
	runs := 0
	res := repeat(t.Context(), func() (time.Duration, error) {
		runs++
		if runs == 1 {
			return smallStall + 1, errors.Join(notMeasured("other side"), fmt.Errorf("control: %w", failure))
		}
		return 0, nil
	})
	if res.Verdict != VerdictFail || runs != 1 {
		t.Fatalf("403 followed by two clean runs: got %s after %d runs", res.Verdict, runs)
	}
}

// These older cases once contradicted their coded counterparts. Exercise
// both kinds of case whenever the reference or the rules change.
func TestRefereeChallengeAndHalfClose(t *testing.T) {
	table, err := LoadRefereeTable()
	if err != nil {
		t.Fatal(err)
	}
	for id, faults := range map[string][]string{
		"b3-2-upstream-407-connect":     {"decline", "third-connect", "same-token", "repeat-time"},
		"b3-2-upstream-407-get":         {"plain-again"},
		"tls-tunnel-half-close":         {"tls12-pass-end", "tls12-no-reply", "tls13-hold-end"},
		"tls-tunnel-half-close-feature": {"tls12-pass-end", "tls12-no-reply", "tls13-hold-end"},
	} {
		if !slices.Contains(table.Cases, id) {
			t.Errorf("missing case %s", id)
		}
		for _, f := range faults {
			if !slices.Contains(table.Faults[f], id) {
				t.Errorf("%s must reject %s", id, f)
			}
		}
	}
}

// TestRefereeTable compares contract/referee.json with the faults and variants
// that the reference proxy has.
func TestRefereeTable(t *testing.T) {
	table, err := LoadRefereeTable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), "go", "run", "../../cmd/traceref", "-names").Output()
	if err != nil {
		t.Fatalf("names of the reference proxy: %v", err)
	}
	names := map[string][]string{}
	for line := range strings.Lines(string(out)) {
		if f := strings.Split(line, "\t"); len(f) == 3 {
			names[f[0]] = append(names[f[0]], f[1])
		}
	}
	if len(names["fault"]) == 0 || len(names["variant"]) == 0 {
		t.Fatalf("the reference proxy names no fault or no variant: %q", out)
	}
	if err := table.Check(names["fault"], names["variant"]); err != nil {
		t.Error(err)
	}
	if ids := table.Unshown(); len(ids) > 0 {
		t.Errorf("no fault shows that these cases find anything: %q", ids)
	}
}

func TestIdleDebugIsSeparateFromTunnelSummary(t *testing.T) {
	log := []byte(`{"level":"INFO","msg":"tunnel closed"}
{"level":"DEBUG","msg":"tunnel closed after idle timeout","data":"` + ptMarkerUp + `"}`)
	if got := len(ptTunnelClosedLogs(log)); got != 1 {
		t.Fatalf("want one summary, got %d", got)
	}
	if err := checkIdleDebug(log); err == nil {
		t.Fatal("accepted payload in the idle DEBUG line")
	}
}

func TestLogLineLeak(t *testing.T) {
	const token = "YIICeQYGKwYBBQUCoIICbTCCAmmgDTALBgkqhkiG9xIBAgKi"
	for _, tc := range []struct {
		name, note string
		leaks      bool
	}{
		{"nothing", `"15 bytes held"`, false},
		{"token", `"` + token + `"`, true},
		{"part of a token", `"` + token[10:30] + `"`, true},
		{"token with escapes", `"\u0059IICeQYGKwYB\u0042QUCoIICbTCCAmm"`, true},
		{"payload deeper down", `{"a":["` + ptMarkerUp + `"]}`, true},
		{"payload as a name", `{"` + ptMarkerDown + `":1}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := ptTunnelClosedLogs([]byte(`{"level":"INFO","msg":"tunnel closed","note":` + tc.note + "}\n"))
			if len(lines) != 1 {
				t.Fatalf("got %d lines", len(lines))
			}
			if err := ptCheckLogLineLeak(lines[0], []string{token}); (err != nil) != tc.leaks {
				t.Errorf("got %v, want a leak: %v", err, tc.leaks)
			}
		})
	}
}

func TestDiscardedFailureNeedsTwoPasses(t *testing.T) {
	for _, tc := range []struct {
		failures int
		want     string
	}{{1, VerdictPass}, {2, VerdictNotMeasured}, {3, VerdictNotMeasured}} {
		runs := 0
		res := repeat(t.Context(), func() (time.Duration, error) {
			runs++
			if runs <= tc.failures {
				return longestStall + 1, errors.New("late reset")
			}
			return 0, nil
		})
		if res.Verdict != tc.want || runs != measureTries {
			t.Errorf("%d disputed failures: %s after %d runs, want %s after three", tc.failures, res.Verdict, runs, tc.want)
		}
	}
}
