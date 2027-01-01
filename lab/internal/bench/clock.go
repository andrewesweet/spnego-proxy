package bench

import (
	"cmp"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

const (
	clockNap = 2 * time.Millisecond
	// The scheduler may let another thread run for a few milliseconds first. Longer than this, the CPU was away.
	clockGapMin = 5 * time.Millisecond
	// A busy proxy alone makes the clock on its CPU up to 10 ms late.
	clockStill = 10 * time.Millisecond
)

// clockGap is a time in which a CPU did not wake a thread that was due. It counts from the start of the load.
type clockGap struct {
	CPU     int     `json:"cpu"`
	StartMs float64 `json:"start_ms"`
	Ms      float64 `json:"ms"`
	due     time.Time
}

func (r *runner) clockCPUs(budget int, mask string) []int {
	proxy, _ := limitsFor(budget, mask)
	gen, up := r.cpus.split(r.scenario)
	all, err := parseCPUs(strings.Join([]string{proxy, gen, up}, ","))
	if err != nil {
		return nil
	}
	return all
}

// watchClocks keeps a thread on each CPU that only sleeps and looks at the time. ok is false if a CPU had none.
func watchClocks(cpus []int) (stop func() (gaps []clockGap, ok bool)) {
	quit := make(chan struct{})
	var mu sync.Mutex
	var gaps []clockGap
	all := len(cpus) > 0
	var wg sync.WaitGroup
	for _, cpu := range cpus {
		wg.Go(func() {
			back, err := stayOn(cpu)
			if err != nil {
				mu.Lock()
				all = false
				mu.Unlock()
				return
			}
			defer back()
			for {
				select {
				case <-quit:
					return
				default:
				}
				slept := time.Now()
				nap := syscall.NsecToTimespec(int64(clockNap))
				_ = syscall.Nanosleep(&nap, nil)
				due := slept.Add(clockNap)
				if late := time.Since(due); late >= clockGapMin {
					mu.Lock()
					gaps = append(gaps, clockGap{CPU: cpu, Ms: ms(late), due: due})
					mu.Unlock()
				}
			}
		})
	}
	return func() ([]clockGap, bool) {
		close(quit)
		wg.Wait()
		slices.SortFunc(gaps, func(a, b clockGap) int { return cmp.Or(a.due.Compare(b.due), a.CPU-b.CPU) })
		return gaps, all
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// stayOn keeps the goroutine on one CPU until back. The thread must live on: the kernel kills the KDC when the thread that started it ends.
func stayOn(cpu int) (back func(), err error) {
	runtime.LockOSThread()
	before := make([]uint64, 1024)
	n, err := affinity(syscall.SYS_SCHED_GETAFFINITY, before)
	if err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	mask := make([]uint64, cpu/64+1)
	mask[cpu/64] = 1 << (cpu % 64)
	if _, err := affinity(syscall.SYS_SCHED_SETAFFINITY, mask); err != nil {
		runtime.UnlockOSThread()
		return nil, err
	}
	return func() {
		_, _ = affinity(syscall.SYS_SCHED_SETAFFINITY, before[:n/8])
		runtime.UnlockOSThread()
	}, nil
}

func affinity(call uintptr, mask []uint64) (int, error) {
	n, _, e := syscall.RawSyscall(call, 0, uintptr(8*len(mask)), uintptr(unsafe.Pointer(&mask[0])))
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

// steady is the median over the windows of a run, in milliseconds. One pause spoils one or two windows and not the run.
func steady(windows []load.Window, of func(load.Window) float64) float64 {
	v := make([]float64, 0, len(windows))
	for _, w := range windows {
		if w.N > 0 {
			v = append(v, of(w)/1000)
		}
	}
	if len(v) == 0 {
		return 0
	}
	median, _, _ := medianValues(v)
	return median
}

type pauses struct{ windows, slow, clock, calmClock int }

// pausesOf counts the windows with an answer slower than 20 ms, and the windows in which a clock stood still, with and without one.
func pausesOf(row Row) (p pauses) {
	length := ms(load.TailWindow)
	for i, w := range row.Windows {
		if w.N == 0 {
			continue
		}
		p.windows++
		from := float64(i) * length
		late := slices.ContainsFunc(row.ClockGaps, func(g clockGap) bool {
			return g.Ms >= ms(clockStill) && g.StartMs < from+length+w.Max/1000 && g.StartMs+g.Ms > from
		})
		switch {
		case w.Over20 > 0:
			p.slow++
			if late {
				p.clock++
			}
		case late:
			p.calmClock++
		}
	}
	return p
}

func renderPauses(b *strings.Builder, sc string, opts Options, rows []Row) {
	type sum struct {
		pauses
		runs, hit int
	}
	seen := map[string]*sum{}
	for _, row := range rows {
		if row.Scenario != sc || !row.Valid || row.Discarded || !row.ClockWatched || len(row.Windows) == 0 {
			continue
		}
		s := seen[row.Contestant]
		if s == nil {
			s = &sum{}
			seen[row.Contestant] = s
		}
		p := pausesOf(row)
		s.windows, s.slow, s.clock, s.calmClock, s.runs = s.windows+p.windows, s.slow+p.slow, s.clock+p.clock, s.calmClock+p.calmClock, s.runs+1
		if p.slow > 0 {
			s.hit++
		}
	}
	if len(seen) == 0 {
		return
	}
	fmt.Fprintf(b, "### %s, pauses\n\nThe steady percentiles are the median over pieces of %d ms, so a single pause does not move them. This table counts the pieces with an answer slower than 20 ms. ", sc, load.TailWindow.Milliseconds())
	fmt.Fprintf(b, "A clock is late if a CPU of the lab or of the proxy woke a sleeping thread %d ms or more too late. Where that is much more frequent in the slow pieces than in the others, the machine stood still and not the proxy.\n\n", clockStill.Milliseconds())
	b.WriteString("| Program | Runs | Runs with a pause | Pieces | Slow pieces | Clock late in them | Clock late in the others |\n|---|---:|---:|---:|---:|---:|---:|\n")
	for _, c := range opts.Contestants {
		if s := seen[c.Name]; s != nil {
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %d | %d |\n", c.Name, s.runs, s.hit, s.windows, s.slow, s.clock, s.calmClock)
		}
	}
	b.WriteString("\n")
}
