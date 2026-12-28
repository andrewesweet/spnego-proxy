package proxy

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// dropProgramPages has the process give up the pages of its own program file.
// Most of them serve the start, the set-up of tunnels and the collector, and a
// process that only holds open tunnels needs few. The kernel keeps the file in
// its cache as long as it likes, so a page that is needed again comes back
// without a read from the disk.
func dropProgramPages() {
	program, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return
	}
	maps, err := os.Open("/proc/self/smaps")
	if err != nil {
		return
	}
	defer maps.Close() //nolint:errcheck // it was only read
	for _, m := range programMappings(maps, program) {
		_, _, _ = syscall.RawSyscall(syscall.SYS_MADVISE, m.start, m.end-m.start, syscall.MADV_DONTNEED)
	}
}

type mapping struct{ start, end uintptr }

// programMappings returns the mappings of the file that hold nothing but what is
// in the file. Others, such as one that a debugger or a relocation has written
// to, would lose that.
func programMappings(smaps io.Reader, file string) []mapping {
	var all []mapping
	var m mapping
	candidate := false
	for lines := bufio.NewScanner(smaps); lines.Scan(); {
		line := lines.Text()
		if name, value, ok := strings.Cut(line, ":"); ok && !strings.Contains(name, " ") {
			if name == "Anonymous" && candidate && strings.TrimSpace(value) == "0 kB" {
				all = append(all, m)
			}
			continue
		}
		// address, permissions, offset, device, inode, path
		fields := strings.Fields(line)
		candidate = false
		if len(fields) < 6 || strings.Contains(fields[1], "w") || strings.Join(fields[5:], " ") != file {
			continue
		}
		from, to, _ := strings.Cut(fields[0], "-")
		start, err1 := strconv.ParseUint(from, 16, strconv.IntSize)
		end, err2 := strconv.ParseUint(to, 16, strconv.IntSize)
		m, candidate = mapping{uintptr(start), uintptr(end)}, err1 == nil && err2 == nil && start < end
	}
	return all
}
