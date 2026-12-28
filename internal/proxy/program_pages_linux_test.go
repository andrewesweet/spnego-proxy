package proxy

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const testSmaps = `00400000-00775000 r-xp 00000000 fd:01 42 /opt/my proxy
Size:               3540 kB
Rss:                3000 kB
Anonymous:             0 kB
VmFlags: rd ex mr mw me
00775000-00afa000 r--p 00375000 fd:01 42 /opt/my proxy
Rss:                3000 kB
Anonymous:             4 kB
00afa000-00b00000 rw-p 006fa000 fd:01 42 /opt/my proxy
Anonymous:             0 kB
00b00000-00b01000 r--p 006fa000 fd:01 43 /opt/my proxy.so
Anonymous:             0 kB
00b01000-00b02000 r--p 006fa000 fd:01 42 /opt/my proxy
Anonymous:             0 kB
c000000000-c000400000 rw-p 00000000 00:00 0 [anon: Go: heap]
Anonymous:             0 kB
7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0
Anonymous:             0 kB
`

func TestProgramMappings(t *testing.T) {
	got := programMappings(strings.NewReader(testSmaps), "/opt/my proxy")
	want := []mapping{{0x400000, 0x775000}, {0xb01000, 0xb02000}}
	if !slices.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
}

// TestDropProgramPages drops the pages of the running test and goes on.
func TestDropProgramPages(t *testing.T) {
	program, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	smaps, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		t.Skip(err)
	}
	if len(programMappings(strings.NewReader(string(smaps)), program)) == 0 {
		t.Error("the program has no mapping that can go")
	}
	dropProgramPages()
	if after, err := os.ReadFile("/proc/self/smaps"); err != nil || len(after) == 0 {
		t.Errorf("reading after the drop: %d bytes, %v", len(after), err)
	}
}
