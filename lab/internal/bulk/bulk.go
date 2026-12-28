// Package bulk has the bytes of the bulk transfer scenarios. They are made
// once, so that neither the generator nor the upstream spends time on them
// while it measures. The receiver knows every byte in advance and compares it,
// which leaves nothing for a checksum to miss.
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
	// TagSize is the length of the tag at the start of every chunk: the seed of
	// the stream, and the offset of the chunk in it.
	TagSize = 16
	// Behind the tag comes a window of the prepared bytes. Seed and offset
	// choose one of places windows, step bytes apart. So two streams rarely
	// carry the same bytes at one offset, and a proxy that mixes them up is
	// noticed. The pool is small enough to stay in a processor's cache.
	places = 1 << 13
	step   = 8
	// Chunk is the usual length of a chunk with its tag.
	Chunk = 64 << 10
	// ReadSize is the most that a receiver takes with one call. With less it
	// makes more calls, with more the bytes leave the cache before they are
	// compared.
	ReadSize = 256 << 10
)

var (
	poolMu sync.RWMutex
	pool   []byte
)

// prepared returns the pool for chunks of this length.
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
	if len(pool) < need { // a longer pool starts with the same bytes
		p = make([]byte, need)
		Fill(p, 0x5bd1e995)
		pool = p
	}
	return pool
}

// Stream is the content of one transfer in one direction.
type Stream struct {
	seed  uint64
	chunk int64
	pool  []byte
}

// NewStream returns the stream of a seed, in chunks of at least 32 bytes.
func NewStream(seed uint64, chunk int) Stream {
	return Stream{seed: seed, chunk: int64(chunk), pool: prepared(chunk)}
}

// Seed returns the seed in the first tag of a stream.
func Seed(tag []byte) uint64 { return binary.LittleEndian.Uint64(tag) }

// at returns the chunk that starts at off. Only the tag is written.
func (s *Stream) at(tag *[TagSize]byte, off int64) (head, rest []byte) {
	binary.LittleEndian.PutUint64(tag[:], s.seed)
	binary.LittleEndian.PutUint64(tag[8:], uint64(off))
	place := int(mix(s.seed+uint64(off)*0x9e3779b97f4a7c15)%places) * step
	return tag[:], s.pool[place : place+int(s.chunk)-TagSize]
}

// Matches compares p with the bytes of the stream from off on.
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

// Writer sends streams without copying their parts together.
type Writer struct {
	tags  [][TagSize]byte
	parts net.Buffers
}

// Write sends n bytes of the stream from off on, which is the start of a
// chunk, and the bytes of first before them. All go to the kernel in one call,
// as if they lay in one buffer.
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

// Proof is what a receiver says about a body that arrived whole. It has the 64
// characters of a SHA-256 sum and stands for seed and length alone. Every byte
// has been compared by then.
func Proof(seed uint64, n int64) (proof [64]byte) {
	var b [16]byte
	binary.LittleEndian.PutUint64(b[:], seed)
	binary.LittleEndian.PutUint64(b[8:], uint64(n))
	sum := sha256.Sum256(b[:])
	hex.Encode(proof[:], sum[:])
	return proof
}

// Fill makes pseudo-random bytes.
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
