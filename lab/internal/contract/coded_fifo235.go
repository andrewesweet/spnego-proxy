package contract

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// BREAKER-18 (FEAT-RULE-65):
//
//	"After startup each login and refresh read waits up to the port's
//	 documented read limit for a pipe writer to supply a complete value and
//	 close. Accept a value complete within 100 ms of the read starting. At the
//	 limit discard incomplete input and treat the value as unavailable. An
//	 empty regular file is unavailable immediately. The existing L and
//	 shutdown limits still apply. The brief 10 ms check during an open breaker
//	 or password pause is exempt."
//
// The documented limits are 5 s for Go, 500 ms for Rust and 250 ms for Blood.
// The cases replace the password file with a FIFO after start-up. The cycling
// writer closes after each complete value and reopens about 20 ms later, so it
// supplies a fresh copy for every read without assuming how many reads one
// login makes. The timeout case holds a partial value past the largest
// documented limit, then supplies a wrong late suffix, and finally checks a
// fresh complete value.

const (
	b235MaxReadLimit = 5 * time.Second
	b235TimeoutWait  = b235MaxReadLimit + 5*time.Second
	b235WriterGap    = 20 * time.Millisecond
	b235WriterPoll   = time.Millisecond
	b235RequestWait  = 10 * time.Second
	// Give a late read task time to finish before the fresh read starts.
	b235LateSettle = 500 * time.Millisecond
)

func b235InstallFIFO(path string) error {
	tmp := path + ".pipe"
	_ = os.Remove(tmp)
	if err := syscall.Mkfifo(tmp, 0600); err != nil {
		return notMeasured("create pipe: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return notMeasured("replace password file: %w", err)
	}
	return nil
}

func b235WriteFull(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

type b235CyclingWriter struct {
	path      string
	value     []byte
	stop      chan struct{}
	done      chan struct{}
	stopOnce  sync.Once
	writes    atomic.Int32
	ambiguous bool
}

func startB235CyclingWriter(path string, value []byte) *b235CyclingWriter {
	w := &b235CyclingWriter{
		path:  path,
		value: append([]byte(nil), value...),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	go w.run()
	return w
}

func (w *b235CyclingWriter) run() {
	defer close(w.done)
	separated := true
	last := time.Now()
	for {
		select {
		case <-w.stop:
			return
		default:
		}
		f, err := os.OpenFile(w.path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			if errors.Is(err, syscall.ENXIO) {
				separated = true
				last = time.Now()
			}
			if !errors.Is(err, syscall.ENXIO) && !errors.Is(err, syscall.EINTR) {
				return
			}
			select {
			case <-w.stop:
				return
			case <-time.After(b235WriterPoll):
			}
			continue
		}
		select {
		case <-w.stop:
			_ = f.Close()
			return
		default:
		}
		// A short first delay also exercises readers that open only
		// once. Later writers leave a 20 ms gap after the previous EOF.
		if w.writeCount() == 0 {
			time.Sleep(50 * time.Millisecond)
		}
		if !separated || time.Since(last) > 100*time.Millisecond {
			w.ambiguous = true
		}
		if err := b235WriteFull(f, w.value); err == nil {
			w.writes.Add(1)
		}
		_ = f.Close()
		last = time.Now()
		separated = false
		select {
		case <-w.stop:
			return
		case <-time.After(b235WriterGap):
		}
	}
}

func (w *b235CyclingWriter) stopAndWait() {
	w.stopOnce.Do(func() { close(w.stop) })
	<-w.done
}

func (w *b235CyclingWriter) writeCount() int { return int(w.writes.Load()) }

// Call after stopAndWait. Without an intervening writer open that
// found no reader, two values could have gone to the same read.
func (w *b235CyclingWriter) verdict(err error) error {
	if err != nil && w.ambiguous {
		return notMeasured("pipe writer timing or reader turnover uncertain: %w", err)
	}
	return err
}

type b235PartialWriter struct {
	path           string
	partial        []byte
	late           []byte
	release        chan struct{}
	done           chan struct{}
	releaseOnce    sync.Once
	opened         atomic.Bool
	partialWritten atomic.Bool
}

func startB235PartialWriter(path string, partial, late []byte) *b235PartialWriter {
	w := &b235PartialWriter{
		path:    path,
		partial: append([]byte(nil), partial...),
		late:    append([]byte(nil), late...),
		release: make(chan struct{}),
		done:    make(chan struct{}),
	}
	go w.run()
	return w
}

func (w *b235PartialWriter) run() {
	defer close(w.done)
	var f *os.File
	for {
		select {
		case <-w.release:
			return
		default:
		}
		var err error
		f, err = os.OpenFile(w.path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.ENXIO) && !errors.Is(err, syscall.EINTR) {
			return
		}
		select {
		case <-w.release:
			return
		case <-time.After(b235WriterPoll):
		}
	}
	w.opened.Store(true)
	if err := b235WriteFull(f, w.partial); err != nil {
		_ = f.Close()
		return
	}
	w.partialWritten.Store(true)
	<-w.release
	_ = b235WriteFull(f, w.late)
	_ = f.Close()
}

func (w *b235PartialWriter) releaseAndWait() {
	w.releaseOnce.Do(func() { close(w.release) })
	<-w.done
}

func (w *b235PartialWriter) abort() { w.releaseAndWait() }

func b235PartialValues(value string) ([]byte, []byte) {
	if len(value) < 2 {
		return []byte("partial"), []byte("WRONG\n")
	}
	return []byte(value[:len(value)/2]), []byte("WRONG\n")
}

type b235FIFOLoginObservation struct {
	WriterWrites     int
	Status           int
	Body             string
	UpstreamRequests int
	TokenValid       bool
	Proofs           int
	ASGranted        int
}

// judgeB235FIFOLogin decides the positive login case. A correct port reads at
// least one complete value from the pipe and uses it for one accepted login.
func judgeB235FIFOLogin(obs b235FIFOLoginObservation) error {
	var errs []error
	if obs.WriterWrites <= 0 {
		errs = append(errs, errors.New("no complete value from the password pipe was read for login"))
	}
	if obs.Status != 200 {
		errs = append(errs, fmt.Errorf("login request: status %d, want 200", obs.Status))
	}
	if obs.Body != "OK" {
		errs = append(errs, fmt.Errorf("login request: body %q, want %q", obs.Body, "OK"))
	}
	if obs.UpstreamRequests != 1 {
		errs = append(errs, fmt.Errorf("login request reached upstream %d time(s), want 1", obs.UpstreamRequests))
	}
	if !obs.TokenValid {
		errs = append(errs, errors.New("login request did not carry a valid token with a fresh authenticator"))
	}
	if obs.Proofs != 1 {
		errs = append(errs, fmt.Errorf("login sent %d distinct proof(s), want 1", obs.Proofs))
	}
	if obs.ASGranted < 1 {
		errs = append(errs, fmt.Errorf("login obtained %d TGT(s), want at least 1", obs.ASGranted))
	}
	return errors.Join(errs...)
}

func runB235FIFOLogin(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()

	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()

	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr,
		"-cb-threshold", "1000",
		"-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()

	if err := b235InstallFIFO(k.PasswordFile); err != nil {
		return err
	}
	w := startB235CyclingWriter(k.PasswordFile, []byte(k.Password+"\n"))
	defer w.stopAndWait()

	m, _, err := promiseRequest(p.Addr, testGET, b235RequestWait)
	w.stopAndWait()
	if err != nil {
		return w.verdict(fmt.Errorf("login through the password pipe: %w", err))
	}

	obs := b235FIFOLoginObservation{
		WriterWrites:     w.writeCount(),
		Status:           m.StatusCode,
		Body:             string(m.Body),
		UpstreamRequests: len(up.Requests()),
		Proofs:           relay.DistinctProofRequests(),
		ASGranted:        relay.ASGranted(),
	}
	if reqs := up.Requests(); len(reqs) == 1 {
		book := newTokenBook(k)
		if _, err := book.read(reqs[0].Joined("Proxy-Authorization"), "login GET"); err == nil {
			obs.TokenValid = true
		}
	}
	return w.verdict(judgeB235FIFOLogin(obs))
}

type b235FIFORefreshObservation struct {
	WriterWrites          int
	Status                int
	Body                  string
	UpstreamRequestsDelta int
	TokenValid            bool
	ProofDelta            int
	ASGrantedDelta        int
	ServiceGrantedDelta   int
}

// judgeB235FIFORefresh decides the positive due-refresh case. The held
// service ticket forwards the request, and the refresh reads a fresh complete
// pipe value to obtain a new TGT and service ticket.
func judgeB235FIFORefresh(obs b235FIFORefreshObservation) error {
	var errs []error
	if obs.WriterWrites <= 0 {
		errs = append(errs, errors.New("no complete value from the password pipe was read for the due refresh"))
	}
	if obs.Status != 200 {
		errs = append(errs, fmt.Errorf("due refresh request: status %d, want 200", obs.Status))
	}
	if obs.Body != "OK" {
		errs = append(errs, fmt.Errorf("due refresh request: body %q, want %q", obs.Body, "OK"))
	}
	if obs.UpstreamRequestsDelta != 1 {
		errs = append(errs, fmt.Errorf("due refresh request reached upstream %d time(s), want 1", obs.UpstreamRequestsDelta))
	}
	if !obs.TokenValid {
		errs = append(errs, errors.New("due refresh request did not carry a valid token with a fresh authenticator"))
	}
	if obs.ProofDelta != 1 {
		errs = append(errs, fmt.Errorf("due refresh sent %d distinct proof(s), want 1", obs.ProofDelta))
	}
	if obs.ASGrantedDelta < 1 {
		errs = append(errs, fmt.Errorf("due refresh obtained %d new TGT(s), want at least 1", obs.ASGrantedDelta))
	}
	if obs.ServiceGrantedDelta < 1 {
		errs = append(errs, fmt.Errorf("due refresh obtained %d new service ticket(s), want at least 1", obs.ServiceGrantedDelta))
	}
	return errors.Join(errs...)
}

func runB235FIFORefresh(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{TicketLifetime: 36 * time.Second})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()

	if err := breakerKadmin(ctx, k, "modprinc -allow_renewable "+k.User); err != nil {
		return notMeasured("make TGT non-renewable: %w", err)
	}
	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()

	relay.SetServiceError(12)
	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr,
		"-cb-threshold", "10",
		"-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()

	start := time.Now()
	m, _, err := promiseRequest(p.Addr, testGET, b235RequestWait)
	if err != nil {
		return fmt.Errorf("TGT only request: %w", err)
	}
	if m.StatusCode/100 != 5 || len(up.Requests()) != 0 {
		return fmt.Errorf("TGT only request: got status %d with %d upstream request(s), want a local refusal", m.StatusCode, len(up.Requests()))
	}
	if relay.ASGranted() != 1 {
		return notMeasured("need one TGT, got %d", relay.ASGranted())
	}
	since := time.Now()
	relay.SetServiceError(0)
	if err := sleepCtx(ctx, 24*time.Second); err != nil {
		return err
	}
	m, _, err = promiseRequest(p.Addr, testGET, b235RequestWait)
	if err != nil {
		return fmt.Errorf("younger service ticket request: %w", err)
	}
	if m.StatusCode != 200 || string(m.Body) != "OK" {
		return fmt.Errorf("younger service ticket request: got %d %q, want 200 %q", m.StatusCode, string(m.Body), "OK")
	}
	if len(up.Requests()) != 1 {
		return fmt.Errorf("younger service ticket request reached upstream %d time(s), want 1", len(up.Requests()))
	}
	if time.Since(start) > 32*time.Second {
		return notMeasured("missed the ticket overlap")
	}
	if wait := time.Until(since.Add(31 * time.Second)); wait > 0 {
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}

	if err := b235InstallFIFO(k.PasswordFile); err != nil {
		return err
	}
	w := startB235CyclingWriter(k.PasswordFile, []byte(k.Password+"\n"))
	defer w.stopAndWait()

	proofsBefore := relay.DistinctProofRequests()
	asBefore := relay.ASGranted()
	serviceBefore := relay.ServiceGranted()
	upBefore := len(up.Requests())

	m, _, err = promiseRequest(p.Addr, testGET, b235RequestWait)
	if err != nil {
		w.stopAndWait()
		return w.verdict(fmt.Errorf("due refresh request: %w", err))
	}

	deadline := time.Now().Add(8 * time.Second)
	for {
		if relay.DistinctProofRequests() >= proofsBefore+1 &&
			relay.ASGranted() >= asBefore+1 &&
			relay.ServiceGranted() >= serviceBefore+1 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		if err := sleepCtx(ctx, 20*time.Millisecond); err != nil {
			return err
		}
	}
	w.stopAndWait()

	obs := b235FIFORefreshObservation{
		WriterWrites:          w.writeCount(),
		Status:                m.StatusCode,
		Body:                  string(m.Body),
		UpstreamRequestsDelta: len(up.Requests()) - upBefore,
		ProofDelta:            relay.DistinctProofRequests() - proofsBefore,
		ASGrantedDelta:        relay.ASGranted() - asBefore,
		ServiceGrantedDelta:   relay.ServiceGranted() - serviceBefore,
	}
	book := newTokenBook(k)
	reqs := up.Requests()
	if len(reqs) > upBefore {
		obs.TokenValid = true
		for i := upBefore; i < len(reqs); i++ {
			if _, err := book.read(reqs[i].Joined("Proxy-Authorization"), fmt.Sprintf("due refresh GET %d", i-upBefore+1)); err != nil {
				obs.TokenValid = false
				break
			}
		}
	}
	return w.verdict(judgeB235FIFORefresh(obs))
}

type b235FIFOTimeoutObservation struct {
	PartialOpened      bool
	PartialWritten     bool
	FirstAnswered      bool
	FirstStatus        int
	FirstChallenge     bool
	ProofsDuringHold   int
	ASDuringHold       int
	UpstreamDuringHold int

	RecoveryWriterWrites     int
	RecoveryStatus           int
	RecoveryBody             string
	RecoveryUpstreamRequests int
	RecoveryTokenValid       bool
	RecoveryProofs           int
	RecoveryASGranted        int
}

// judgeB235FIFOTimeout decides the limit and partial-discard case. The first
// request must refuse while the writer holds a partial value past the largest
// documented limit, without sending a proof or forwarding. A fresh complete
// value afterwards must log in once; neither the partial value nor the late
// suffix may be reused.
func judgeB235FIFOTimeout(obs b235FIFOTimeoutObservation) error {
	var errs []error
	if !obs.PartialOpened {
		errs = append(errs, errors.New("the proxy did not begin a pipe read while the partial writer was waiting"))
	}
	if !obs.PartialWritten {
		errs = append(errs, errors.New("the partial value was not written to the pipe read"))
	}
	if !obs.FirstAnswered {
		errs = append(errs, fmt.Errorf("request stayed unanswered while the writer held partial input past the documented read limit"))
	}
	if obs.FirstStatus != 500 {
		errs = append(errs, fmt.Errorf("request with unavailable partial password got status %d, want 500", obs.FirstStatus))
	}
	if obs.FirstChallenge {
		errs = append(errs, errors.New("refusal of unavailable partial password carried Proxy-Authenticate"))
	}
	if obs.ProofsDuringHold != 0 {
		errs = append(errs, fmt.Errorf("partial input caused %d password proof(s), want none", obs.ProofsDuringHold))
	}
	if obs.ASDuringHold != 0 {
		errs = append(errs, fmt.Errorf("unavailable password caused %d AS request(s), want none", obs.ASDuringHold))
	}
	if obs.UpstreamDuringHold != 0 {
		errs = append(errs, fmt.Errorf("unavailable password caused %d upstream request(s), want none", obs.UpstreamDuringHold))
	}
	if obs.RecoveryWriterWrites <= 0 {
		errs = append(errs, errors.New("no complete value was read from the pipe after the timeout"))
	}
	if obs.RecoveryStatus != 200 {
		errs = append(errs, fmt.Errorf("request after the timeout got status %d, want 200", obs.RecoveryStatus))
	}
	if obs.RecoveryBody != "OK" {
		errs = append(errs, fmt.Errorf("request after the timeout got body %q, want %q", obs.RecoveryBody, "OK"))
	}
	if obs.RecoveryUpstreamRequests != 1 {
		errs = append(errs, fmt.Errorf("request after the timeout reached upstream %d time(s), want 1", obs.RecoveryUpstreamRequests))
	}
	if !obs.RecoveryTokenValid {
		errs = append(errs, errors.New("request after the timeout did not carry a valid token with a fresh authenticator"))
	}
	if obs.RecoveryProofs != 1 {
		errs = append(errs, fmt.Errorf("login after the timeout sent %d distinct proof(s), want 1 (partial input must be discarded)", obs.RecoveryProofs))
	}
	if obs.RecoveryASGranted < 1 {
		errs = append(errs, fmt.Errorf("login after the timeout obtained %d TGT(s), want at least 1", obs.RecoveryASGranted))
	}
	return errors.Join(errs...)
}

func runB235FIFOTimeout(ctx context.Context, cc *CaseContext) error {
	k, relay, err := startWatchedKDC(ctx, env.KDCOptions{})
	if err != nil {
		return err
	}
	defer k.Stop()
	defer relay.Close()

	up, err := StartRecordingUpstream()
	if err != nil {
		return err
	}
	defer up.Close()

	p, err := cc.startProxyNoProofLimit(ctx, k, up.Addr,
		"-cb-threshold", "1000",
		"-cb-timeout", "30s")
	if err != nil {
		return err
	}
	defer p.Stop()

	if err := b235InstallFIFO(k.PasswordFile); err != nil {
		return err
	}
	partial, late := b235PartialValues(k.Password)
	partialWriter := startB235PartialWriter(k.PasswordFile, partial, late)
	defer partialWriter.abort()

	firstCh := make(chan b235ClientResult, 1)
	go func() {
		m, _, err := promiseRequest(p.Addr, testGET, b235TimeoutWait+2*time.Second)
		firstCh <- b235ClientResult{m: m, err: err}
	}()
	var first b235ClientResult
	answered := false
	select {
	case first = <-firstCh:
		answered = true
	case <-time.After(b235TimeoutWait):
	}
	if !answered {
		partialWriter.releaseAndWait()
		return judgeB235FIFOTimeout(b235FIFOTimeoutObservation{
			PartialOpened:  partialWriter.opened.Load(),
			PartialWritten: partialWriter.partialWritten.Load(),
			FirstAnswered:  false,
		})
	}

	obs := b235FIFOTimeoutObservation{
		PartialOpened:      partialWriter.opened.Load(),
		PartialWritten:     partialWriter.partialWritten.Load(),
		FirstAnswered:      true,
		ProofsDuringHold:   relay.DistinctProofRequests(),
		ASDuringHold:       relay.DistinctASRequests(),
		UpstreamDuringHold: len(up.Requests()),
	}
	if first.err == nil && first.m != nil {
		obs.FirstStatus = first.m.StatusCode
		obs.FirstChallenge = len(first.m.Values("Proxy-Authenticate")) != 0
	}
	partialWriter.releaseAndWait()
	if err := sleepCtx(ctx, b235LateSettle); err != nil {
		return err
	}
	if first.err != nil {
		return judgeB235FIFOTimeout(obs)
	}

	w := startB235CyclingWriter(k.PasswordFile, []byte(k.Password+"\n"))
	defer w.stopAndWait()
	proofsBefore := relay.DistinctProofRequests()
	asBefore := relay.ASGranted()
	upBefore := len(up.Requests())

	m, _, err := promiseRequest(p.Addr, testGET, b235RequestWait)
	w.stopAndWait()
	if err == nil && m != nil {
		obs.RecoveryStatus = m.StatusCode
		obs.RecoveryBody = string(m.Body)
	}
	obs.RecoveryWriterWrites = w.writeCount()
	obs.RecoveryUpstreamRequests = len(up.Requests()) - upBefore
	obs.RecoveryProofs = relay.DistinctProofRequests() - proofsBefore
	obs.RecoveryASGranted = relay.ASGranted() - asBefore
	book := newTokenBook(k)
	reqs := up.Requests()
	if len(reqs) > upBefore {
		obs.RecoveryTokenValid = true
		for i := upBefore; i < len(reqs); i++ {
			if _, err := book.read(reqs[i].Joined("Proxy-Authorization"), fmt.Sprintf("recovery GET %d", i-upBefore+1)); err != nil {
				obs.RecoveryTokenValid = false
				break
			}
		}
	}
	return w.verdict(judgeB235FIFOTimeout(obs))
}

func init() {
	for _, c := range []CodedCase{
		{
			ID:        "breaker235-fifo-login",
			Catalogue: "FEAT-RULE-65",
			Catches:   "does not wait for a password pipe writer or rejects a complete value supplied promptly after start-up",
			Parallel:  true,
			Run:       runB235FIFOLogin,
		},
		{
			ID:        "breaker235-fifo-refresh",
			Catalogue: "FEAT-RULE-65",
			Catches:   "a due refresh does not read a complete value from a password pipe writer",
			Parallel:  true,
			Run:       runB235FIFORefresh,
		},
		{
			ID:        "breaker235-fifo-timeout",
			Catalogue: "FEAT-RULE-65",
			Catches:   "a pipe read hangs on a partial value, uses partial input, sends a proof without a value, or reuses a late value",
			Parallel:  true,
			Run:       runB235FIFOTimeout,
		},
	} {
		registerCoded(c)
	}
}
