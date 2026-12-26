package verify

import (
	"errors"
	"sync"
	"time"
)

type breakerState int

const (
	stateClosed breakerState = iota
	stateOpen
	stateHalfOpen
)

var (
	errAuth    = errors.New("auth failed")
	errOpen    = errors.New("circuit breaker open")
	errTooMany = errors.New("half-open probe in progress")
)

type BreakerConfig struct {
	Threshold   uint32
	Timeout     time.Duration
	MaxRequests uint32
	Serialize   bool
	InnerSleep  time.Duration
	Bug         string
}

type Breaker struct {
	cfg BreakerConfig

	stateMu sync.Mutex
	execCh  chan struct{}

	state     breakerState
	gen       uint64
	requests  uint32
	consec    uint32
	openedAt  time.Time
	badLogins uint64
	probes    uint64
	peakHalf  uint32
	startedOp bool
}

func NewBreaker(cfg BreakerConfig) *Breaker {
	if cfg.Bug == "unserialised" {
		cfg.Serialize = false
	}
	if cfg.Bug == "max2" {
		cfg.Serialize = false
		cfg.MaxRequests = 2
	}
	return &Breaker{cfg: cfg, state: stateClosed, execCh: make(chan struct{}, 1)}
}

func (b *Breaker) newGenerationLocked(s breakerState, now time.Time) {
	b.state = s
	b.gen++
	b.requests = 0
	b.consec = 0
	if s == stateOpen {
		b.openedAt = now
	}
}

func (b *Breaker) admit(now time.Time) (uint64, error) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.state == stateOpen {
		if now.Sub(b.openedAt) >= b.cfg.Timeout {
			b.newGenerationLocked(stateHalfOpen, now)
		} else {
			return 0, errOpen
		}
	}
	if b.state == stateHalfOpen {
		if b.requests >= b.cfg.MaxRequests {
			return 0, errTooMany
		}
		b.requests++
		b.probes++
		if b.requests > b.peakHalf {
			b.peakHalf = b.requests
		}
	} else {
		b.requests++
	}
	return b.gen, nil
}

func (b *Breaker) inner() error {
	b.stateMu.Lock()
	b.badLogins++
	if b.state == stateOpen {
		b.startedOp = true
	}
	b.stateMu.Unlock()
	time.Sleep(b.cfg.InnerSleep)
	return errAuth
}

func (b *Breaker) after(gen uint64, now time.Time) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if gen != b.gen {
		return
	}
	switch b.state {
	case stateHalfOpen:
		b.newGenerationLocked(stateOpen, now)
	case stateClosed:
		b.consec++
		if b.consec >= b.cfg.Threshold {
			b.newGenerationLocked(stateOpen, now)
		}
	}
}

func (b *Breaker) GetToken() error {
	if b.cfg.Serialize {
		// A channel, not sync.Mutex: channel receive is durably blocking for
		// testing/synctest, so the fake clock advances while callers wait.
		b.execCh <- struct{}{}
		defer func() { <-b.execCh }()
	}
	gen, err := b.admit(time.Now())
	if err != nil {
		return err
	}
	_ = b.inner()
	b.after(gen, time.Now())
	return errAuth
}

type BreakerStats struct {
	BadLogins uint64
	Probes    uint64
	PeakHalf  uint32
	StartedOp bool
	State     breakerState
}

func (b *Breaker) stats() BreakerStats {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	return BreakerStats{
		BadLogins: b.badLogins,
		Probes:    b.probes,
		PeakHalf:  b.peakHalf,
		StartedOp: b.startedOp,
		State:     b.state,
	}
}
