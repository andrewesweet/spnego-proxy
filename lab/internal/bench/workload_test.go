package bench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func TestWorkload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.json")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{`{"name":"x","con":3}`, `{"conns":3}`, `{"name":"x","headers":["no colon"]}`, `{"name":"x","changing":101}`, `{"name":"x","changing":-1}`, `{"name":"x","headers":["A: b\r\nC: d"]}`} {
		write(bad)
		if _, err := ReadWorkload(path); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	write(`{"name":"x","conns":3,"bulk_size":7,"headers":["A: b"]}`)
	w, err := ReadWorkload(path)
	if err != nil {
		t.Fatal(err)
	}
	s1 := load.Config{Mode: load.ModeS1, Conns: 64, BodySize: 1024}
	w.apply(&s1)
	if s1.Conns != 3 || s1.BodySize != 1024 || len(s1.Headers) != 1 {
		t.Errorf("S1 = %+v", s1)
	}
	flow := load.Config{Mode: load.ModeFlow, Tunnels: 16}
	if (Workload{Tunnels: 5}).apply(&flow); flow.Tunnels != 5 {
		t.Errorf("S4down = %+v", flow)
	}
	s3 := load.Config{Mode: load.ModeS3, Conns: 16, BodySize: 1}
	w.apply(&s3)
	if s3.Conns != 16 || s3.BodySize != 7 {
		t.Errorf("S3 = %+v", s3)
	}
}

func TestWorkloadChanging(t *testing.T) {
	if text, err := json.Marshal(Workload{}); err != nil || strings.Contains(string(text), "changing") {
		t.Errorf("the published workload is now %s, %v", text, err)
	}
	none := 0
	w := Workload{Changing: &none}
	for mode, want := range map[load.Mode]bool{load.ModeS1: true, load.ModeS6: true, load.ModeS7: true, load.ModeS2: false, load.ModeS3: false, load.ModeS4: false} {
		cfg := load.Config{Mode: mode}
		w.apply(&cfg)
		if got := slices.Contains(loadgenArgs(cfg, 4), "-changing"); got != want {
			t.Errorf("%s: the generator is told is %v, want %v", mode, got, want)
		}
	}
	m := &measurement{upAfter: upSnapshot{Fields: 9}}
	for answered, valid := range map[int64]bool{9: true, 10: false} {
		row := Row{Valid: true}
		if checkFields(&row, load.Config{Changing: &none}, m, answered); row.Valid != valid {
			t.Errorf("%d answers and 9 right fields: valid is %v", answered, row.Valid)
		}
	}
}
