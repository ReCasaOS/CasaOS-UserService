package v1

import (
	"errors"
	"os/exec"
)

// The NVIDIA query is optional. Systems without NVIDIA's tool have no
// NVIDIA devices to report through this endpoint.
func nvidiaGPUCount(probe func() (int, error)) (int, error) {
	if _, err := exec.LookPath("nvidia-smi"); errors.Is(err, exec.ErrNotFound) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	return probe()
}
