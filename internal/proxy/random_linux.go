package proxy

import (
	"crypto/fips140"
	"crypto/rand"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// readRandom fills p, which has 1 to 256 bytes, from the kernel with getrandom
// without waking Go's scheduler watcher thread; FIPS mode and an unready
// generator fall back to crypto/rand.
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
