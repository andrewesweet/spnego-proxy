package env

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const lockPath = "/tmp/spnego-proxy-lab.lock"

var openedHere sync.Map

func Lock() (unlock func(), err error) { return lockFile(lockPath) }

func lockFile(path string) (unlock func(), err error) {
	if inheritsLock(path) {
		return func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	fd := strconv.Itoa(int(f.Fd()))
	openedHere.Store(fd, true)
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == syscall.EWOULDBLOCK {
		fmt.Fprintf(os.Stderr, "lab: waiting for %s, held by another run\n", path)
		for {
			if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != syscall.EINTR {
				break
			}
		}
	}
	if err != nil {
		openedHere.Delete(fd)
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	var done bool
	return func() {
		if done {
			return
		}
		done = true
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		openedHere.Delete(fd)
		_ = f.Close()
	}, nil
}

// A flock belongs to the open file, not to a process, and the kernel lists it in
// the fdinfo of every descriptor that shares that file.
func inheritsLock(path string) bool {
	fds, _ := filepath.Glob("/proc/self/fd/*")
	for _, fd := range fds {
		if _, own := openedHere.Load(filepath.Base(fd)); own {
			continue
		}
		if target, err := os.Readlink(fd); err != nil || target != path {
			continue
		}
		info, _ := os.ReadFile("/proc/self/fdinfo/" + filepath.Base(fd))
		for line := range strings.Lines(string(info)) {
			// A waiting request reads "1: -> FLOCK"; only a held lock counts.
			if f := strings.Fields(line); len(f) > 4 && f[0] == "lock:" && f[2] == "FLOCK" && f[4] == "WRITE" {
				return true
			}
		}
	}
	return false
}
