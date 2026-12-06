package v1

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNvidiaGPUCountWithoutToolSkipsProbe(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := nvidiaGPUCount(func() (int, error) {
		t.Fatal("NVIDIA probe was called without nvidia-smi")
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNvidiaGPUCountReportsRealProbeFailures(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "nvidia-smi"), []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	want := errors.New("GPU query failed")
	count, err := nvidiaGPUCount(func() (int, error) { return 1, want })
	if count != 1 || !errors.Is(err, want) {
		t.Fatalf("got count %d and error %v", count, err)
	}
}
