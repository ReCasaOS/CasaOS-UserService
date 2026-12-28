package v1

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A write interrupted by an abrupt stop (SIGKILL/power loss) can leave a
// .custom-* staging file behind; the next write must reclaim stale ones
// while keeping files of concurrent in-flight writers.
func TestCustomConfigReclaimsStagingFiles(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, ".custom-stale")
	if err := os.WriteFile(stale, []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	older := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, older, older); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, ".custom-fresh")
	if err := os.WriteFile(fresh, []byte("in-flight"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "files_config.json")
	if err := writeCustomConfig(path, []byte(`{"mode":"last"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale staging file not reclaimed: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh staging file must survive reclaim: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != `{"mode":"last"}` {
		t.Fatalf("writeCustomConfig result: %q, %v", data, err)
	}
}
