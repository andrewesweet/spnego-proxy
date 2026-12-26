package env

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

var lockPath = filepath.Join(os.TempDir(), "spnego-proxy-lab.lock")

// Lock takes the machine-wide advisory flock for one lab run at a time and
// blocks until available.
func Lock() (unlock func(), err error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}
	var done bool
	return func() {
		if done {
			return
		}
		done = true
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
