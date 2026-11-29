package runtime

import (
	"errors"
	"fmt"
	"os/exec"
	goruntime "runtime"

	"github.com/kido-sh/kido/internal/mount"
)

func resolveQEMUCPUs(requested int, backend string) (int, error) {
	maxCPUs := goruntime.NumCPU()
	if requested == 0 {
		requested = min(defaultCPUs, maxCPUs)
	}
	if requested < 1 || requested > maxCPUs {
		return 0, fmt.Errorf("--cpus %d: must be between 1 and %d", requested, maxCPUs)
	}
	return requested, nil
}

func prepareQEMUBoot(cpus int) (*qemuLaunch, error) {
	return &qemuLaunch{
		machineArgs:  []string{"-machine", "virt,gic-version=3", "-accel", "hvf", "-cpu", "host"},
		readyTimeout: readyTimeout,
		start:        func(cmd *exec.Cmd) error { return cmd.Start() },
	}, nil
}

// qemuLiveFS is false on macOS: the vz backend shares mounts live, QEMU copies them.
func qemuLiveFS() bool { return false }

func startQEMUFS(string, []mount.Share) ([]string, func(), error) {
	return nil, nil, errors.New("live mounts need the vz backend on macOS")
}

func prepareQEMUBootX86(string, string, bool) (*qemuLaunch, error) {
	return nil, errors.New("native x86_64 images run on Linux hosts (QEMU with OVMF)")
}

func startQEMUMetal(string, *Info) ([]string, func(), error) {
	return nil, nil, errors.New("--gpu needs the vz backend on macOS")
}
