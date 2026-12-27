package bench

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHandOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "between")
	if err := handOver(t.Context(), "", time.Minute); err != nil {
		t.Fatal(err)
	}
	removed := make(chan struct{})
	go func() {
		defer close(removed)
		for os.Remove(path) != nil {
			time.Sleep(time.Millisecond)
		}
	}()
	if err := handOver(t.Context(), path, time.Minute); err != nil {
		t.Fatal(err)
	}
	<-removed
	if err := handOver(t.Context(), path, 10*time.Millisecond); err == nil {
		t.Fatal("a block started although nobody removed the file")
	}
}
