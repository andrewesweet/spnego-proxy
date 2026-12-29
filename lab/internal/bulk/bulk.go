package bulk

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sync"
)

const (
	TagSize  = 16
	places   = 1 << 13
	step     = 8
	Chunk    = 64 << 10
	ReadSize = 256 << 10
)

var (
	poolMu sync.RWMutex
	pool   []byte
)

func prepared(chunk int) []byte {
	need := chunk - TagSize + (places-1)*step
	poolMu.RLock()
	p := pool
	poolMu.RUnlock()
	if len(p) >= need {
		return p
	}
	poolMu.Lock()
	defer poolMu.Unlock()
	if len(pool) < need {
		p = make([]byte, need)
		Fill(p, 0x5bd1e995)
		pool = p
	}
	return pool
}

type Stream struct {
	seed  uint64
	chunk int64
	pool  []byte
}

func NewStream(seed uint64, chunk int) Stream {
	return Stream{seed: seed, chunk: int64(chunk), pool: prepared(chunk)}
}

func Seed(tag []byte) uint64 { return binary.LittleEndian.Uint64(tag) }

func (s *Stream) at(tag *[TagSize]byte, off int64) (head, rest []byte) {
	binary.LittleEndian.PutUint64(tag[:], s.seed)
	binary.LittleEndian.PutUint64(tag[8:], uint64(off))
	place := int(mix(s.seed+uint64(off)*0x9e3779b97f4a7c15)%places) * step
	return tag[:], s.pool[place : place+int(s.chunk)-TagSize]
}

func (s *Stream) Matches(p []byte, off int64) bool {
	var tag [TagSize]byte
	for len(p) > 0 {
		in := int(off % s.chunk)
		head, want := s.at(&tag, off-int64(in))
		if in < TagSize {
			want = head[in:]
		} else {
			want = want[in-TagSize:]
		}
		n := min(len(p), len(want))
		if !bytes.Equal(p[:n], want[:n]) {
			return false
		}
		p, off = p[n:], off+int64(n)
	}
	return true
}

type Writer struct {
	tags  [][TagSize]byte
	parts net.Buffers
}

func (w *Writer) Write(c io.Writer, first []byte, s *Stream, off int64, n int) error {
	chunks := (n + int(s.chunk) - 1) / int(s.chunk)
	if len(w.tags) < chunks {
		w.tags = make([][TagSize]byte, chunks)
	}
	parts := w.parts[:0]
	if len(first) > 0 {
		parts = append(parts, first)
	}
	for i := 0; n > 0; i++ {
		head, rest := s.at(&w.tags[i], off)
		head = head[:min(n, len(head))]
		rest = rest[:min(n-len(head), len(rest))]
		parts = append(parts, head)
		if len(rest) > 0 {
			parts = append(parts, rest)
		}
		n -= len(head) + len(rest)
		off += int64(len(head) + len(rest))
	}
	w.parts = parts
	_, err := parts.WriteTo(c) // moves its own copy of the slice
	return err
}

func Proof(seed uint64, n int64) (proof [64]byte) {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:], seed)
	binary.LittleEndian.PutUint64(b[8:], uint64(n))
	sum := sha256.Sum256(b[:])
	hex.Encode(proof[:], sum[:])
	return proof
}

func Fill(dst []byte, seed uint64) {
	x := seed
	for len(dst) >= 8 {
		x += 0x9e3779b97f4a7c15
		binary.LittleEndian.PutUint64(dst, mix(x))
		dst = dst[8:]
	}
	var tail [8]byte
	binary.LittleEndian.PutUint64(tail[:], mix(x+0x9e3779b97f4a7c15))
	copy(dst, tail[:])
}

func mix(z uint64) uint64 {
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
