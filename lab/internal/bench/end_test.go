package bench

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

// A profiler writes its file when the proxy gets SIGTERM. By default a proxy is killed.
func TestTerminateLetsTheProxyWriteItsFile(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, terminate := range []bool{false, true} {
		file := filepath.Join(t.TempDir(), "profile")
		ctx := env.WithEnv(t.Context(), map[string]string{"LAB_FAKE_PROXY": "1", "LAB_FAKE_PROFILE": file})
		proxy, err := env.StartProxy(ctx, exe, &env.KDC{}, "127.0.0.1:1", env.Limits{Workers: 1})
		if err != nil {
			t.Fatal(err)
		}
		r := &runner{opts: Options{Terminate: terminate}}
		r.end(proxy)
		if _, err := os.Stat(file); (err == nil) != terminate {
			t.Errorf("terminate=%t: the file of the profiler: %v", terminate, err)
		}
	}
}
