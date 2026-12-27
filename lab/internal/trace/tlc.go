package trace

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TLC runs the model checker on many recordings at once, because a start of
// the JVM costs seconds.
type TLC struct {
	Java, Jar string
	Models    string // directory of the modules
	Keep      string // keeps the generated modules here if not empty

	mu      sync.Mutex
	Runs    int
	States  int
	Elapsed time.Duration
}

// NewTLC finds the tools as the scripts in lab/spec/model do.
func NewTLC(models string) (*TLC, error) {
	t := &TLC{Java: os.Getenv("JAVA"), Jar: os.Getenv("TLA2TOOLS"), Models: models}
	if t.Java == "" {
		t.Java = "java"
	}
	if t.Jar == "" {
		return nil, errors.New("set TLA2TOOLS to the path of tla2tools.jar 1.7.4, and JAVA if java is not on the path")
	}
	if _, err := os.Stat(t.Jar); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath(t.Java); err != nil {
		return nil, err
	}
	return t, nil
}

// explained is how far TLC came with one recording: Got outputs of Want. Used
// are the known differences that the explanation needs.
type explained struct {
	Got, Want int
	Used      []string
}

func (e explained) accepted() bool { return e.Got == e.Want }

var (
	reachedLine = regexp.MustCompile(`<<"explained", (\d+), (\d+), (\d+)>>`)
	usedLine    = regexp.MustCompile(`<<"used", (\d+), \{(.*)\}>>`)
	statesLine  = regexp.MustCompile(`(\d+) states generated, (\d+) distinct states found, 0 states left on queue`)
)

// run checks one module with TLC and returns the progress of each of n records.
// Any end other than a complete search is an error, never a verdict.
func (t *TLC) run(ctx context.Context, module, cfg string, n int) ([]explained, error) {
	dir, err := os.MkdirTemp("", "lab-tlc-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	files, err := filepath.Glob(filepath.Join(t.Models, "*.tla"))
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("no models in %s", t.Models)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), data, 0o600); err != nil {
			return nil, err
		}
	}
	for name, text := range map[string]string{"Run.tla": module, "Run.cfg": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			return nil, err
		}
		if t.Keep != "" {
			_ = os.MkdirAll(t.Keep, 0o755)
			_ = os.WriteFile(filepath.Join(t.Keep, filepath.Base(dir)+"-"+name), []byte(text), 0o600)
		}
	}
	started := time.Now()
	// TLC unpacks its standard modules into the temporary directory, and two of
	// them in one directory read each other's half-written files.
	cmd := exec.CommandContext(ctx, t.Java, "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-Xss8m", "-Xmx1500m", "-Djava.io.tmpdir="+dir, "-cp", t.Jar, "tlc2.TLC",
		"-workers", "1", "-metadir", filepath.Join(dir, "states"), "-config", "Run.cfg", "Run.tla")
	cmd.Dir = dir
	log, err := cmd.CombinedOutput()
	out := string(log)
	if t.Keep != "" {
		_ = os.WriteFile(filepath.Join(t.Keep, filepath.Base(dir)+"-Run.out"), fmt.Appendf(log, "%v\n", time.Since(started)), 0o600)
	}
	states := statesLine.FindStringSubmatch(out)
	if err != nil || !strings.Contains(out, "Model checking completed. No error has been found.") || states == nil {
		return nil, fmt.Errorf("TLC did not finish its search: %v\n%s", err, tail(out, 30))
	}
	result := make([]explained, n)
	for i := range result {
		result[i].Got = -1
	}
	for _, m := range reachedLine.FindAllStringSubmatch(out, -1) {
		rec, _ := strconv.Atoi(m[1])
		got, _ := strconv.Atoi(m[2])
		want, _ := strconv.Atoi(m[3])
		if rec < 1 || rec > n {
			return nil, fmt.Errorf("TLC names recording %d of %d", rec, n)
		}
		result[rec-1] = explained{Got: max(got, result[rec-1].Got), Want: want}
	}
	for _, m := range usedLine.FindAllStringSubmatch(out, -1) {
		if rec, _ := strconv.Atoi(m[1]); rec >= 1 && rec <= n && m[2] != "" {
			for id := range strings.SplitSeq(m[2], ", ") {
				result[rec-1].Used = append(result[rec-1].Used, strings.Trim(id, `"`))
			}
		}
	}
	for i, r := range result {
		if r.Got < 0 {
			return nil, fmt.Errorf("TLC says nothing about recording %d", i+1)
		}
	}
	count, _ := strconv.Atoi(states[2])
	t.mu.Lock()
	t.Runs++
	t.States += count
	t.Elapsed += time.Since(started)
	t.mu.Unlock()
	return result, nil
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

const tunnelConfig = `SPECIFICATION TraceSpec
CONSTANTS
  N = 1
  B = 12
  M = 12
  Mode = %q
  Link = %q
  R = TRUE
  S = TRUE
  Steps = 0
  T = TRUE
  K = 0
  Fault = "-"
  Trace = TRUE
  Features = {"up","down","ends","reset","early","challenge","body","headers","invalid","framing","fail","signal","room"}
  Path <- NoPath
  Bad <- KnownBad
  Recs <- Recordings
VIEW View
CONSTRAINT Open1
INVARIANT Report
CHECK_DEADLOCK FALSE
`

func tunnelModule(recs []recording) string {
	var b strings.Builder
	b.WriteString("---- MODULE Run ----\nEXTENDS TunnelTrace\nNoPath == <<>>\nRecordings == <<\n")
	for i, r := range recs {
		if i > 0 {
			b.WriteString(",\n")
		}
		b.WriteString(r.tla())
	}
	b.WriteString(">>\n====\n")
	return b.String()
}

// planted returns a recording that the model must explain and one that it must
// not: a tunnel that opens, and one that ends without a reason. A TLC run that
// says otherwise about them is worth nothing.
func planted(mode string) (good, bad recording) {
	good = recording{far: "accept", req: "good", outs: []output{{kind: "conn", n: 1, c: 1}}}
	h := 0
	if mode == "upstream" {
		good.http = []httpItem{{1, "200"}}
		good.outs = append(good.outs, output{kind: "ask", n: 1, c: 1})
		h = 1
	}
	good.nu = 1
	good.outs = append(good.outs, output{kind: "ok", n: 200, h: h}, output{kind: "arr", dir: "up", n: 1, c: 1, au: 1, h: h})
	bad = good
	bad.outs = append(slices.Clone(good.outs), output{kind: "end", dir: "down", au: 1, h: h})
	return good, bad
}

// Explain judges recordings of one mode and link. It splits them into batches
// and runs two TLC at once.
// setting is what the recordings of one TLC run share: the mode and the link.
type setting [2]string

// explainAll judges the recordings of every setting.
func (t *TLC) explainAll(ctx context.Context, groups map[setting][]recording) (map[setting][]explained, error) {
	out := map[setting][]explained{}
	var errs []error
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 2)
	for k, list := range groups {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			got, err := t.Explain(ctx, k[0], k[1], list)
			mu.Lock()
			defer mu.Unlock()
			out[k], errs = got, append(errs, err)
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

// subsets returns every choice from a list with fewer than n of its members, the
// small ones first.
func subsets(list []string, n int) [][]string {
	out := [][]string{}
	for bits := range 1 << len(list) {
		var one []string
		for i, s := range list {
			if bits>>i&1 == 1 {
				one = append(one, s)
			}
		}
		if len(one) < n {
			out = append(out, one)
		}
	}
	slices.SortStableFunc(out, func(a, b []string) int { return cmp.Compare(len(a), len(b)) })
	return out
}

func (t *TLC) Explain(ctx context.Context, mode, link string, recs []recording) ([]explained, error) {
	const batch = 120
	good, bad := planted(mode)
	result := make([]explained, len(recs))
	errs := make([]error, (len(recs)+batch-1)/batch)
	slots := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for b := range errs {
		from, to := b*batch, min(len(recs), (b+1)*batch)
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			list := append([]recording{good, bad}, recs[from:to]...)
			got, err := t.run(ctx, tunnelModule(list), fmt.Sprintf(tunnelConfig, mode, link), len(list))
			if err != nil {
				errs[b] = err
				return
			}
			if !got[0].accepted() || got[1].Got != len(bad.outs)-1 {
				errs[b] = fmt.Errorf("TLC judged the planted recordings wrongly: %v, %v", got[0], got[1])
				return
			}
			copy(result[from:to], got[2:])
		})
	}
	wg.Wait()
	return result, errors.Join(errs...)
}
