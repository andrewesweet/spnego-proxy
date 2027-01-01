package bench

import (
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
	"github.com/andrewesweet/spnego-proxy/lab/internal/stats"
)

type Contestant struct {
	Name     string
	Settings string // the contestant as asked for, perhaps with @version
	Bin      string
	Env      map[string]string
}

type Options struct {
	Contestants []Contestant
	Scenarios   []string
	Budget      int
	Blocks      int

	Between string

	Terminate bool

	Unlocked bool

	Root         string
	HelperTree   string // where the generator and the upstream come from, if not from the revision of the lab
	WorkDir      string
	LoadgenBin   string
	UpstreamdBin string

	Quick            bool
	CapacityDuration time.Duration
	ConfirmDuration  time.Duration
	FixedRunDuration time.Duration
	S4Bytes          int64
	S5Stages         []int
	S5Hold           time.Duration
	FixedRates       map[string]float64
	SkipCapacity     bool
	RTT              time.Duration
	Workload         Workload
	OrderSeed        int64
	Pairs            [][2]string
	Loads            map[string][]float64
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
			o.S4Bytes = 32 << 30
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
	GenCPUShare     float64      `json:"generator_cpu_share"`
	ProxyCPUShare   float64      `json:"proxy_cpu_share"`
	UpstreamShare   float64      `json:"upstream_cpu_share"`
	NotMeasured     string       `json:"not_measured,omitempty"`
}

type Row struct {
	Scenario            string             `json:"scenario"`
	Version             int                `json:"version,omitempty"`
	Block               int                `json:"block"`
	Order               int                `json:"order"`
	Contestant          string             `json:"contestant"`
	Mask                string             `json:"mask"`
	Budget              int                `json:"budget"`
	Valid               bool               `json:"valid"`
	InvalidReason       string             `json:"invalid_reason,omitempty"`
	Unlocked            bool               `json:"unlocked,omitempty"`
	Discarded           bool               `json:"discarded"`
	Attempt             int                `json:"attempt"`
	Repeat              int                `json:"repeat,omitempty"`
	CountsThoughHit     bool               `json:"counts_though_hit,omitempty"`
	OtherCPUCores       float64            `json:"other_cpu_cores"`
	OtherCPUSeconds     float64            `json:"other_guest_cpu_seconds"`
	CacheDrops          int64              `json:"cache_drops"`
	ReclaimedPages      int64              `json:"reclaimed_pages"`
	TCPPressures        int64              `json:"tcp_pressures"`
	TCPTimeouts         int64              `json:"tcp_timeouts"`
	ListenOverflows     int64              `json:"listen_overflows"`
	WindowsWatched      bool               `json:"windows_watched"`
	WindowsOtherCores   float64            `json:"windows_other_cores"`
	WindowsMinFreeBytes int64              `json:"windows_min_free_bytes"`
	WindowsSamplerCPU   float64            `json:"windows_sampler_cpu_seconds"`
	Steps               []StepRow          `json:"steps,omitempty"`
	Metrics             map[string]float64 `json:"metrics"`
	Errors              ErrorsJSON         `json:"errors"`
	Excused             int64              `json:"excused,omitempty"`
	KernelResets        int                `json:"kernel_resets,omitempty"`
	Scheduled           int64              `json:"scheduled"`
	Missed              int64              `json:"missed"`
	Unfinished          int64              `json:"unfinished"`
	StallsOver100ms     int64              `json:"stalls_over_100ms"`
	UpstreamCount       int64              `json:"upstream_count"`
	GeneratorCount      int64              `json:"generator_count"`
	Violations          int64              `json:"violations"`
	GenCPUShare         float64            `json:"generator_cpu_share"`
	UpstreamShare       float64            `json:"upstream_cpu_share"`
	GenPeakShare        float64            `json:"generator_cpu_peak_share,omitempty"`
	UpstreamPeakShare   float64            `json:"upstream_cpu_peak_share,omitempty"`
	GenCPUList          string             `json:"generator_cpus,omitempty"`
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
	Buckets             load.Buckets       `json:"latency_buckets,omitempty"`
	Windows             []load.Window      `json:"latency_windows,omitempty"`
	ClockGaps           []clockGap         `json:"clock_gaps,omitempty"`
	ClockWatched        bool               `json:"clock_watched,omitempty"`
	Sources             int                `json:"generator_sources,omitempty"`
	BindMs              float64            `json:"bind_ms,omitempty"`
	LabCPU              float64            `json:"lab_cpu_seconds"`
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

type CapacityTrial struct {
	Scenario            string     `json:"scenario"`
	Contestant          string     `json:"contestant"`
	Block               int        `json:"block"`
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

type Summary struct {
	Dir        string
	Rows       []Row
	Trials     []CapacityTrial
	Comparison *stats.Comparison
	Report     string
	RowsPath   string
	Invalid    int
}
