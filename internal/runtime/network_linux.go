package runtime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

func vmnetSupported() error {
	return errors.New("user networks require macOS 26 or later (vmnet is not available on Linux)")
}

func gpuSupported(backend, gpuWorker string) error {
	if backend != backendKVM && backend != backendQEMU {
		return errors.New("--gpu on Linux requires the kvm or qemu backend")
	}
	if backend == backendQEMU && VMMPath() == "" {
		return errors.New("--gpu on the qemu backend needs kido-vmm (its --vhost-user-metal backend): install it next to kido or in ../libexec/kido, or set KIDO_VMM")
	}
	if gpuWorker != "" {
		if !isExecutableRegularFile(gpuWorker) {
			return fmt.Errorf("--gpu-worker %q is not an executable file", gpuWorker)
		}
		return nil
	}
	if p := os.Getenv("KIDO_METAL_WORKER"); p != "" {
		if !isExecutableRegularFile(p) {
			return fmt.Errorf("KIDO_METAL_WORKER %q is not an executable file", p)
		}
		return nil
	}
	if p := os.Getenv("KIDO_VK_WORKER"); p != "" {
		if !isExecutableRegularFile(p) {
			return fmt.Errorf("KIDO_VK_WORKER %q is not an executable file", p)
		}
		return nil
	}
	if hasMetalWorkerManifest() {
		return nil
	}
	if VKWorkerPath() == "" {
		return errors.New("--gpu on Linux requires a Metal worker manifest in metal-workers.d, kido-vk-worker (next to kido-vmm or in PATH), KIDO_METAL_WORKER, or --gpu-worker")
	}
	matches, _ := filepath.Glob("/dev/dri/renderD*")
	if len(matches) == 0 {
		return errors.New("--gpu on Linux requires a Vulkan render node under /dev/dri/renderD*")
	}
	for _, p := range matches {
		if unix.Access(p, unix.R_OK|unix.W_OK) == nil {
			return nil
		}
	}
	return errors.New("--gpu on Linux requires read/write access to /dev/dri/renderD* (add your user to the render group)")
}

func processRunning(comm string) bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		if st, ok := parseProcStat(string(b)); ok && !procStatDead(st.state) && st.comm == comm {
			return true
		}
	}
	return false
}
