package bench

import (
	"os"
	"path/filepath"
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
	for _, bad := range []string{`{"name":"x","con":3}`, `{"conns":3}`, `{"name":"x","headers":["no colon"]}`, `{"name":"x","headers":["A: b\r\nC: d"]}`} {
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
	s3 := load.Config{Mode: load.ModeS3, Conns: 16, BodySize: 1}
	w.apply(&s3)
	if s3.Conns != 16 || s3.BodySize != 7 {
		t.Errorf("S3 = %+v", s3)
	}
}
