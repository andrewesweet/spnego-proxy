package bulk

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync/atomic"
	"syscall"
)

// FlowChunk is the distance between two tags of a flow.
const FlowChunk = 1 << 20

// endSeed marks the tag that ends a flow. FlowSeed never returns it.
const endSeed = math.MaxUint64

var ErrFlow = errors.New("bulk: a flow lost, repeated or changed bytes")

func FlowSeed(x uint64) uint64 { return x >> 1 }

// SendFlow writes whole chunks until stop, and then a tag with their total length.
func SendFlow(c net.Conn, seed uint64, stop *atomic.Bool, sent *atomic.Int64) error {
	var w Writer
	stream := NewStream(seed, FlowChunk)
	off := int64(0)
	for ; !stop.Load(); off += FlowChunk {
		if err := w.Write(c, nil, &stream, off, FlowChunk); err != nil {
			return err
		}
		sent.Add(FlowChunk)
	}
	return EndFlow(c, off)
}

func EndFlow(c net.Conn, length int64) error {
	var tag [TagSize]byte
	binary.LittleEndian.PutUint64(tag[:], endSeed)
	binary.LittleEndian.PutUint64(tag[8:], uint64(length))
	_, err := c.Write(tag[:])
	return err
}

// ReceiveFlow reads a flow to its end. It checks the tags, and the kernel drops the bytes between them without a copy,
// so that the lab keeps up with a fast proxy. early holds bytes of the flow that were read before.
func ReceiveFlow(c *net.TCPConn, early []byte, received *atomic.Int64) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var stream Stream
	var tag [TagSize]byte
	unused := make([]byte, FlowChunk)
	for off := int64(0); ; off += FlowChunk {
		n := copy(tag[:], early)
		early = early[n:]
		if _, err := io.ReadFull(c, tag[n:]); err != nil {
			return err
		}
		if Seed(tag[:]) == endSeed {
			if int64(binary.LittleEndian.Uint64(tag[8:])) != off || len(early) > 0 {
				return ErrFlow
			}
			return nil
		}
		if off == 0 {
			stream = NewStream(Seed(tag[:]), FlowChunk)
		}
		if !stream.Matches(tag[:], off) {
			return ErrFlow
		}
		n = min(len(early), FlowChunk-TagSize)
		early = early[n:]
		for left := FlowChunk - TagSize - n; left > 0; {
			n, err := drop(raw, unused[:left])
			if err != nil {
				return err
			}
			left -= n
		}
		received.Add(FlowChunk)
	}
}

func drop(raw syscall.RawConn, unused []byte) (n int, err error) {
	waited := raw.Read(func(fd uintptr) bool {
		for {
			if n, _, err = syscall.Recvfrom(int(fd), unused, syscall.MSG_TRUNC); err != syscall.EINTR {
				return err != syscall.EAGAIN
			}
		}
	})
	if waited != nil {
		return 0, waited
	}
	if err == nil && n == 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}
