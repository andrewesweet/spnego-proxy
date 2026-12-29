package bench

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildCacheStartsEmptyAndIsPerBuild(t *testing.T) {
	root := t.TempDir()
	cacheEnv, err := buildCacheEnv(filepath.Join(root, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"GOCACHE", "CARGO_TARGET_DIR", "BLOOD_CACHE_DIR", "GOOSE_HOME"} {
		dir := cacheEnv[key]
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("%s dir: %v", key, err)
		}
		if len(entries) != 0 {
			t.Fatalf("%s started non-empty: %v", key, entries)
		}
	}
	other, err := buildCacheEnv(filepath.Join(root, "other"))
	if err != nil {
		t.Fatal(err)
	}
	if other["BLOOD_CACHE_DIR"] == cacheEnv["BLOOD_CACHE_DIR"] {
		t.Fatal("separate builds share the Blood cache")
	}
	if cacheEnv["BLOOD_PKG_CACHE"] == "" {
		t.Fatal("BLOOD_PKG_CACHE default missing")
	}
}
