package proxy

import (
	"crypto/fips140"
	"crypto/rand"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// readRandom fills p, which has 1 to 256 bytes, from the source of crypto/rand:
// the kernel. Go's own call tells the scheduler first, which can wake its watcher
// thread. For a few bytes that costs more than the call. The kernel serves up to
// 256 bytes whole and at once, except before its generator is ready. That case,
// and FIPS mode, which has a generator of its own, are left to crypto/rand.
func readRandom(p []byte) error {
	if !fips140.Enabled() {
		n, _, errno := syscall.RawSyscall(unix.SYS_GETRANDOM, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), unix.GRND_NONBLOCK) //nolint:gosec // p outlives the call
		if errno == 0 && int(n) == len(p) {
			return nil
		}
	}
	_, err := rand.Read(p)
	return err
}
