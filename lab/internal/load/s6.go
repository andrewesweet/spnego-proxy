package load

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type slowState struct {
	mu       sync.Mutex
	errs     Errors
	requests atomic.Int64
	bytes    atomic.Int64
	finished atomic.Int64
}

func (s *slowState) addErr(kind string) {
	s.mu.Lock()
	s.errs.add(kind)
	s.mu.Unlock()
}

// streamSeedState matches the upstream's seedState FNV hash of seed=N.
func streamSeedState(seed uint64) uint64 {
	h := uint64(14695981039346656037)
	for _, b := range []byte(strconv.FormatUint(seed, 10)) {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return h ^ 0x9E3779B97F4A7C15
}

func fillStreamRange(dst []byte, seed uint64, off int64) {
	for i := 0; i < len(dst); {
		pos := off + int64(i)
		block := uint64(pos / 8)
		x := seed + (block+1)*0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z ^= z >> 31
		var word [8]byte
		binary.LittleEndian.PutUint64(word[:], z)
		n := copy(dst[i:], word[int(pos%8):])
		i += n
	}
}

func runS6(ctx context.Context, cfg *Config, res *Result) error {
	var (
		conns    = newConnSet()
		wg       sync.WaitGroup
		ready    sync.WaitGroup
		stop     = make(chan struct{})
		stopOnce sync.Once
		waitDone = make(chan struct{})
		started  bool
		slow     slowState
	)
	slowCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopAndWait := func() {
		stopOnce.Do(func() {
			close(stop)
			cancel()
			conns.closeAll()
			go func() { wg.Wait(); close(waitDone) }()
		})
		<-waitDone
	}
	startSlow := func() {
		if started {
			return
		}
		started = true
		for i := 0; i < cfg.SlowReaders; i++ {
			wg.Add(1)
			ready.Add(1)
			go func(idx int) {
				defer wg.Done()
				runSlowReader(slowCtx, stop, cfg, conns, idx, &slow, ready.Done)
			}(i)
		}
		ready.Wait()
	}
	cfg.preSchedule = startSlow
	cfg.postSchedule = func() {
		if started {
			stopAndWait()
		}
	}
	err := executeScheduled(ctx, cfg, res, cfg.Conns, s1Worker)
	if started {
		stopAndWait()
	}
	res.SlowReaders = cfg.SlowReaders
	res.SlowRequests = slow.requests.Load()
	res.SlowBytes = slow.bytes.Load()
	res.SlowFinished = slow.finished.Load()
	slow.mu.Lock()
	res.SlowErrors = slow.errs
	slow.mu.Unlock()
	return err
}

func stopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

func buildSlowRequest(dst []byte, host string, body int, seed uint64) []byte {
	dst = dst[:0]
	dst = append(dst, "GET http://"...)
	dst = append(dst, host...)
	dst = append(dst, "/stream/"...)
	dst = strconv.AppendInt(dst, int64(body), 10)
	dst = append(dst, "?seed="...)
	dst = strconv.AppendUint(dst, seed, 10)
	dst = append(dst, " HTTP/1.1\r\nHost: "...)
	dst = append(dst, host...)
	dst = append(dst, "\r\n"...)
	dst = append(dst, clientHeaders...)
	dst = append(dst, "\r\n"...)
	return dst
}

func runSlowReader(ctx context.Context, stop <-chan struct{}, cfg *Config, conns *connSet, idx int, slow *slowState, readyDone func()) {
	conn, err := dialTCP(ctx, cfg.Target, cfg.Timeout)
	if err != nil {
		if !stopped(stop) {
			slow.addErr(errorKind(err, "connect"))
		}
		readyDone()
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(16 * 1024)
	}
	conns.add(conn)
	defer func() {
		conns.remove(conn)
		_ = conn.Close()
	}()
	seed := seedFor(cfg.Seed, int64(0x5100+idx))
	state := streamSeedState(seed)
	wbuf := make([]byte, 0, 256)
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	if err := writeAll(conn, buildSlowRequest(wbuf, cfg.Host, cfg.SlowBody, seed)); err != nil {
		if !stopped(stop) {
			slow.addErr(errorKind(err, "write"))
		}
		readyDone()
		return
	}
	slow.requests.Add(1)
	cr := newConnReader(conn, 4096)
	hdr, err := cr.readHeaderBlock()
	if err != nil {
		if !stopped(stop) {
			slow.addErr(errorKind(err, "header"))
		}
		readyDone()
		return
	}
	meta, perr := parseResponseHeader(hdr)
	if perr != nil {
		slow.addErr("status")
		readyDone()
		return
	}
	if meta.Status != 200 {
		slow.addErr("status")
		readyDone()
		return
	}
	if meta.Chunked || !meta.HasLength || meta.ContentLength != int64(cfg.SlowBody) {
		slow.addErr("short_body")
		readyDone()
		return
	}
	pending := make([]byte, cr.w-cr.r)
	copy(pending, cr.buf[cr.r:cr.w])
	cr.r = cr.w
	_ = conn.SetDeadline(time.Time{})
	readyDone()

	chunk := cfg.SlowRate / 4
	if chunk < 1024 {
		chunk = 1024
	}
	if chunk > 64*1024 {
		chunk = 64 * 1024
	}
	buf := make([]byte, chunk)
	verify := make([]byte, chunk)
	remaining := int64(cfg.SlowBody)
	off := int64(0)
	next := time.Now()
	for remaining > 0 {
		if stopped(stop) {
			return
		}
		if wait := time.Until(next); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-stop:
				timer.Stop()
				return
			}
		}
		want := chunk
		if remaining < int64(want) {
			want = int(remaining)
		}
		got := 0
		if len(pending) > 0 {
			n := copy(buf[:want], pending)
			pending = pending[n:]
			got += n
		}
		if got < want {
			_ = conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
			n, err := io.ReadFull(conn, buf[got:want])
			got += n
			if err != nil {
				if stopped(stop) {
					return
				}
				kind := errorKind(err, "body")
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					kind = "short_body"
				}
				slow.addErr(kind)
				return
			}
		}
		fillStreamRange(verify[:got], state, off)
		if !bytes.Equal(buf[:got], verify[:got]) {
			slow.addErr("bad_hash")
			return
		}
		slow.bytes.Add(int64(got))
		off += int64(got)
		remaining -= int64(got)
		next = next.Add(time.Duration(float64(got) / float64(cfg.SlowRate) * float64(time.Second)))
		if remaining == 0 {
			if !stopped(stop) {
				slow.finished.Add(1)
			}
			return
		}
	}
}
