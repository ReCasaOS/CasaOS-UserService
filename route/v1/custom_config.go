package v1

import (
	"os"
	"path/filepath"
	"time"
)

// Staging files older than this may only come from an interrupted write
// (SIGKILL/power loss between CreateTemp and Rename); newer ones may belong
// to concurrent in-flight writers and are kept.
const stagingFileTTL = 1 * time.Hour

// Best-effort reclaim of .custom-* staging files left behind by an abrupt
// stop. Failures never fail the write itself.
func reclaimStagingFiles(dir string) {
	cutoff := time.Now().Add(-stagingFileTTL)
	matches, err := filepath.Glob(filepath.Join(dir, ".custom-*"))
	if err != nil {
		return
	}
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		_ = os.Remove(match)
	}
}

// Replace a custom preference in the account directory atomically. Concurrent
// readers see one complete value, and a failed write leaves the previous value.
func writeCustomConfig(path string, data []byte) error {
	reclaimStagingFiles(filepath.Dir(path))
	tmp, err := os.CreateTemp(filepath.Dir(path), ".custom-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if info, err := os.Stat(path); err == nil {
		if err := tmp.Chmod(info.Mode().Perm()); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
