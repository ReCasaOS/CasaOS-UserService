package v1

import (
	"os"
	"path/filepath"
)

// Replace a custom preference in the account directory atomically. Concurrent
// readers see one complete value, and a failed write leaves the previous value.
func writeCustomConfig(path string, data []byte) error {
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
