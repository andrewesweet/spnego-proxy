package contract

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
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
