// Package bench runs paired block benchmarks of spnego-proxy contestants.
// It starts a fresh proxy process and port for every measurement, balances
// contestant orders and the A/B CPU masks, checks upstream work against the
// generator, and feeds valid block rows to internal/stats. A row whose
// generator and upstream counts disagree is INVALID and never averaged.
package bench

import (
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

// Contestant is one runnable proxy binary. The command-line lab builds
// binaries from lab/contestants/*.json; selftest supplies built scratch
// binaries directly.
type Contestant struct {
	Name string
	Bin  string
	Env  map[string]string
}

// Options selects what a bench run measures.
type Options struct {
	Contestants []Contestant
	Scenarios   []string
	Budget      int // 1 or 2 vCPUs for the proxy
	Blocks      int

	// Between names a file that is made before each attempt at a block. The
	// block starts when somebody outside has removed it, so that upkeep such
	// as a cache trim runs between measurements. Empty is no pause.
	Between string

	// Terminate ends each proxy with SIGTERM and waits for it. Otherwise it is
	// killed.
	Terminate bool

	// Unlocked says that the run shares the machine with other runs of the lab.
	// It gives counts only. Its rows are marked and are not compared.
	Unlocked bool

	Root         string // repository root; discovered when empty
	WorkDir      string // results directory; default lab/results/<time>
	LoadgenBin   string // built when empty
	UpstreamdBin string // built when empty

	// Optional overrides (selftest uses short values; official runs use the
	// defaults below).
	Quick            bool
	CapacityDuration time.Duration
	ConfirmDuration  time.Duration
	FixedRunDuration time.Duration
	S4Bytes          int64
	S5Stages         []int
	S5Hold           time.Duration
	FixedRates       map[string]float64 // scenario -> absolute rate, skips capacity search
	SkipCapacity     bool
	RTT              time.Duration // network delay applied by the caller
	Workload         Workload      // zero: the published scenarios
	OrderSeed        int64         // running order and masks; zero takes the time
	Pairs            [][2]string   // comparisons named in advance; empty means all
	Progress         func(string)
}

func (o *Options) defaults() {
	if o.Budget != 1 && o.Budget != 2 {
		o.Budget = 1
	}
	if o.Blocks <= 0 {
		o.Blocks = 1
	}
	if o.OrderSeed == 0 {
		o.OrderSeed = time.Now().Unix()
	}
	if len(o.Scenarios) == 0 {
		o.Scenarios = []string{"S1", "S1max", "S1wrk", "S2", "S4", "S5", "S8"}
	}
	if o.CapacityDuration <= 0 {
		if o.Quick {
			o.CapacityDuration = 350 * time.Millisecond
		} else {
			o.CapacityDuration = time.Second
		}
	}
	if o.ConfirmDuration <= 0 {
		if o.Quick {
			o.ConfirmDuration = 700 * time.Millisecond
		} else {
			o.ConfirmDuration = 30 * time.Second
		}
	}
	if o.FixedRunDuration <= 0 {
		if o.Quick {
			o.FixedRunDuration = 600 * time.Millisecond
		} else {
			o.FixedRunDuration = 5 * time.Second
		}
	}
	if o.S4Bytes <= 0 {
		if o.Quick {
			o.S4Bytes = 1 << 30
		} else {
			o.S4Bytes = 32 << 30 // about 5 s for the fastest proxy
		}
	}
	if len(o.S5Stages) == 0 {
		if o.Quick {
			o.S5Stages = []int{50, 100}
		} else {
			o.S5Stages = []int{100, 500, 1000}
		}
	}
	if o.S5Hold <= 0 {
		o.S5Hold = time.Second
	}
	if o.Progress == nil {
		o.Progress = func(string) {}
	}
}

// ErrorsJSON is the row form of the generator error classes.
type ErrorsJSON struct {
	Connect   int64 `json:"connect"`
	Status    int64 `json:"status"`
	Timeout   int64 `json:"timeout"`
	Reset     int64 `json:"reset"`
	ShortBody int64 `json:"short_body"`
	BadHash   int64 `json:"bad_hash"`
	Total     int64 `json:"total"`
}

func errorsFromCounts(c, st, to, re, sh, bh int64) ErrorsJSON {
	return ErrorsJSON{Connect: c, Status: st, Timeout: to, Reset: re, ShortBody: sh, BadHash: bh,
		Total: c + st + to + re + sh + bh}
}

// StepRow is one S7 phase in a row.
type StepRow struct {
	Name            string       `json:"name"`
	Multiplier      float64      `json:"multiplier"`
	Rate            float64      `json:"rate"`
	DurationSeconds float64      `json:"duration_seconds"`
	Scheduled       int64        `json:"scheduled"`
	Started         int64        `json:"started"`
	Sent            int64        `json:"sent"`
	Success         int64        `json:"success"`
	Missed          int64        `json:"missed"`
	NotOffered      int64        `json:"not_offered"`
	Refused         int64        `json:"refused"`
	Failed          int64        `json:"failed"`
	GoodputRPS      float64      `json:"goodput_rps"`
	P99Ms           float64      `json:"p99_ms"`
	P50Ms           float64      `json:"p50_ms"`
	Errors          ErrorsJSON   `json:"errors"`
	AtEnd           load.S7Where `json:"at_end"`
	GenCPUShare     float64      `json:"generator_cpu_share"`    // of the CPUs that the generator may use
	ProxyCPUShare   float64      `json:"proxy_cpu_share"`        // of the budget
	UpstreamShare   float64      `json:"upstream_cpu_share"`     // of the CPUs that the upstream may use
	NotMeasured     string       `json:"not_measured,omitempty"` // why the step says nothing about the proxy
}

// Row is one measurement row, written as a JSON line to rows.jsonl.
type Row struct {
	Scenario            string             `json:"scenario"`
	Version             int                `json:"version,omitempty"` // of the scenario, see scenarioVersions
	Block               int                `json:"block"`
	Order               int                `json:"order"`
	Contestant          string             `json:"contestant"`
	Mask                string             `json:"mask"` // A or B
	Budget              int                `json:"budget"`
	Valid               bool               `json:"valid"`
	InvalidReason       string             `json:"invalid_reason,omitempty"`
	Unlocked            bool               `json:"unlocked,omitempty"` // taken beside other runs of the lab; counts only
	Discarded           bool               `json:"discarded"`          // its block was disturbed and rerun
	Attempt             int                `json:"attempt"`            // 0 for the block's first run
	OtherCPUCores       float64            `json:"other_cpu_cores"`    // Linux other processes plus Windows other work
	CacheDrops          int64              `json:"cache_drops"`        // times the page cache was emptied during the run
	ReclaimedPages      int64              `json:"reclaimed_pages"`    // pages taken back through memory.reclaim during the run
	TCPPressures        int64              `json:"tcp_pressures"`      // times TCP reached the kernel's memory limit
	TCPTimeouts         int64              `json:"tcp_timeouts"`       // retransmission timeouts
	ListenOverflows     int64              `json:"listen_overflows"`
	WindowsWatched      bool               `json:"windows_watched"`
	WindowsOtherCores   float64            `json:"windows_other_cores"`
	WindowsMinFreeBytes int64              `json:"windows_min_free_bytes"`
	WindowsSamplerCPU   float64            `json:"windows_sampler_cpu_seconds"`
	Steps               []StepRow          `json:"steps,omitempty"`
	Metrics             map[string]float64 `json:"metrics"`
	Errors              ErrorsJSON         `json:"errors"`
	Excused             int64              `json:"excused,omitempty"`       // failures that a reset by the kernel explains
	KernelResets        int                `json:"kernel_resets,omitempty"` // seen on the way to the upstream, harmless ones included
	Scheduled           int64              `json:"scheduled"`
	Missed              int64              `json:"missed"`
	Unfinished          int64              `json:"unfinished"`
	StallsOver100ms     int64              `json:"stalls_over_100ms"`
	UpstreamCount       int64              `json:"upstream_count"`
	GeneratorCount      int64              `json:"generator_count"`
	Violations          int64              `json:"violations"`
	GenCPUShare         float64            `json:"generator_cpu_share"`
	UpstreamShare       float64            `json:"upstream_cpu_share"`
	GenPeakShare        float64            `json:"generator_cpu_peak_share,omitempty"` // busiest interval of S3 and S4
	UpstreamPeakShare   float64            `json:"upstream_cpu_peak_share,omitempty"`
	GenCPUList          string             `json:"generator_cpus,omitempty"` // that the kernel let it use
	UpstreamCPUList     string             `json:"upstream_cpus,omitempty"`
	ProxyCPUShare       float64            `json:"proxy_cpu_share"`
	ProxyThreads        int                `json:"proxy_threads"`
	GenThreads          int                `json:"generator_threads"`
	UpstreamThreads     int                `json:"upstream_threads"`
	ProxyPeakBytes      int64              `json:"proxy_peak_bytes"`
	ProxyPSSBytes       int64              `json:"proxy_pss_bytes"`
	GeneratorCPU        float64            `json:"generator_cpu_seconds"`
	ProxyCPU            float64            `json:"proxy_cpu_seconds"`
	UpstreamCPU         float64            `json:"upstream_cpu_seconds"`
	LabCPU              float64            `json:"lab_cpu_seconds"` // whole guest less outside processes
	SystemCPU           float64            `json:"system_cpu_seconds"`
	UnassignedCPU       float64            `json:"unassigned_cpu_seconds"`
	CounterReadMs       float64            `json:"counter_read_ms"`
	HelperLimited       bool               `json:"helper_limited"`
	WallSeconds         float64            `json:"wall_seconds"`
	Rate                float64            `json:"rate,omitempty"`
	GitRevision         string             `json:"git_revision"`
	ToolVersions        map[string]string  `json:"tool_versions"`
	TimestampUnix       int64              `json:"timestamp_unix"`
}

// CapacityTrial is one capacity-search or confirmation attempt.
type CapacityTrial struct {
	Scenario            string     `json:"scenario"`
	Contestant          string     `json:"contestant"`
	Block               int        `json:"block"` // 0 for search/confirm
	Rate                float64    `json:"rate"`
	Pass                bool       `json:"pass"`
	Reason              string     `json:"reason,omitempty"`
	P99Ms               float64    `json:"p99_ms"`
	P50Ms               float64    `json:"p50_ms"`
	Success             int64      `json:"success"`
	Scheduled           int64      `json:"scheduled"`
	Errors              int64      `json:"errors"`
	ErrorClasses        ErrorsJSON `json:"error_classes"`
	Missed              int64      `json:"missed"`
	Unfinished          int64      `json:"unfinished"`
	Duration            float64    `json:"duration_seconds"`
	GenCPUShare         float64    `json:"generator_cpu_share"`
	UpstreamShare       float64    `json:"upstream_cpu_share"`
	ProxyCPUShare       float64    `json:"proxy_cpu_share"`
	OtherCPUCores       float64    `json:"other_cpu_cores"`
	CacheDrops          int64      `json:"cache_drops"`
	ReclaimedPages      int64      `json:"reclaimed_pages"`
	WindowsOtherCores   float64    `json:"windows_other_cores"`
	WindowsMinFreeBytes int64      `json:"windows_min_free_bytes"`
	Discarded           bool       `json:"discarded"`
}

// Summary is the result of a bench run.
type Summary struct {
	Dir        string
	Rows       []Row
	Trials     []CapacityTrial
	Comparison *stats.Comparison
	Report     string // markdown path
	RowsPath   string
	Invalid    int
}
