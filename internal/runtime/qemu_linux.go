package runtime

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"syscall"
	"time"

	"github.com/kido-sh/kido/internal/mount"
)

func resolveQEMUCPUs(requested int, backend string) (int, error) {
	mode, err := KVMModeFromEnv()
	if err != nil {
		return 0, err
	}
	if backend == backendKVM {
		if mode == KVMModeTCG {
			return 0, errors.New("KIDO_ACCEL=tcg is not supported by the kvm backend; unset KIDO_ACCEL or use KIDO_BACKEND=qemu")
		}
		plan, err := SelectLinuxKVMAffinity()
		if err != nil {
			return 0, err
		}
		if plan.MaxCPUs > kvmMaxCPUs {
			plan.MaxCPUs = kvmMaxCPUs
		}
		return resolvePlanCPUs(requested, plan)
	}
	if mode == KVMModeTCG {
		maxCPUs := goruntime.NumCPU()
		if allowed, err := linuxAllowedCPUs(); err == nil && len(allowed) > 0 {
			maxCPUs = len(allowed)
		}
		if requested == 0 {
			return min(defaultCPUs, maxCPUs), nil
		}
		if requested < 1 || requested > maxCPUs {
			return 0, fmt.Errorf("--cpus %d: must be between 1 and %d", requested, maxCPUs)
		}
		return requested, nil
	}
	plan, err := SelectLinuxKVMAffinity()
	if err != nil {
		return 0, err
	}
	return resolvePlanCPUs(requested, plan)
}

func prepareQEMUBoot(cpus int) (*qemuLaunch, error) {
	mode, err := KVMModeFromEnv()
	if err != nil {
		return nil, err
	}
	machineArgs, timeout := linuxQEMUAccelConfig(mode)
	if mode == KVMModeTCG {
		return &qemuLaunch{
			machineArgs:  machineArgs,
			bootArgs:     tcgBootArgs,
			readyTimeout: timeout,
			start:        func(cmd *exec.Cmd) error { return cmd.Start() },
		}, nil
	}
	if _, err := probeDevKVM(); err != nil {
		return nil, err
	}
	plan, err := SelectLinuxKVMAffinity()
	if err != nil {
		return nil, err
	}
	if _, err := resolvePlanCPUs(cpus, plan); err != nil {
		return nil, err
	}
	mask, err := cpuSetFromIDs(plan.PinCPUs)
	if err != nil {
		return nil, err
	}
	return &qemuLaunch{
		machineArgs:  machineArgs,
		readyTimeout: timeout,
		start:        func(cmd *exec.Cmd) error { return startPinned(cmd, mask) },
	}, nil
}

// qemuLiveFS reports whether QEMU containers can share -v mounts live: kido-vmm, whichever host
// arch it is built for, serves them to QEMU's vhost-user-fs-pci device.
func qemuLiveFS() bool { return VMMPath() != "" }

// startQEMUFS starts `kido-vmm --vhost-user-fs` in dir for shares and waits for its socket. It
// returns QEMU's arguments for the device (tag "kido", which the guest mounts as kido:NAME) and a
// function that stops the backend; the backend also exits by itself when QEMU closes the socket.
func startQEMUFS(dir string, shares []mount.Share) ([]string, func(), error) {
	vmm := VMMPath()
	if vmm == "" {
		return nil, nil, errors.New("live mounts on the qemu backend need kido-vmm: install it next to kido or in ../libexec/kido, set KIDO_VMM, or use --copy-mounts")
	}
	const sock = "fs.sock"
	os.Remove(filepath.Join(dir, sock))
	logf, err := os.OpenFile(filepath.Join(dir, "vhostfs.log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, nil, err
	}
	defer logf.Close()
	cmd := exec.Command(vmm, append([]string{"--vhost-user-fs", "--socket", sock}, mount.ShareArgs(shares)...)...)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start %s --vhost-user-fs: %w", vmm, err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	stop := func() { cmd.Process.Kill() }
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, sock)); err == nil {
			break
		}
		select {
		case <-exited:
			return nil, nil, fmt.Errorf("kido-vmm --vhost-user-fs exited: %s", tail(filepath.Join(dir, "vhostfs.log"), 5))
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			stop()
			return nil, nil, errors.New("kido-vmm --vhost-user-fs did not create its socket within 5s")
		}
	}
	return []string{"-chardev", "socket,id=kidofs,path=" + sock, "-device", "vhost-user-fs-pci,chardev=kidofs,tag=kido"}, stop, nil
}

// ovmfPairs are where distributions put OVMF's code and the matching variable store template.
var ovmfPairs = [][2]string{
	{"/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"}, // Arch
	{"/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"},         // Debian, Ubuntu
	{"/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"},
	{"/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"},   // Fedora
	{"/usr/share/qemu/edk2-x86_64-code.fd", "/usr/share/qemu/edk2-i386-vars.fd"}, // QEMU's own
}

// findOVMF returns OVMF's code and variable store template: $KIDO_OVMF_CODE and $KIDO_OVMF_VARS, or
// the first pair a distribution installed.
func findOVMF() (string, string, error) {
	if code, vars := os.Getenv("KIDO_OVMF_CODE"), os.Getenv("KIDO_OVMF_VARS"); code != "" || vars != "" {
		if code == "" || vars == "" {
			return "", "", errors.New("set both KIDO_OVMF_CODE and KIDO_OVMF_VARS")
		}
		return code, vars, nil
	}
	for _, p := range ovmfPairs {
		if fileExists(p[0]) && fileExists(p[1]) {
			return p[0], p[1], nil
		}
	}
	return "", "", errors.New("OVMF not found: native x86_64 images boot with UEFI firmware; install OVMF " +
		"(such as `sudo pacman -S edk2-ovmf` or `sudo apt install ovmf`) or set KIDO_OVMF_CODE and KIDO_OVMF_VARS")
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// findQEMUX86 returns qemu-system-x86_64: $KIDO_QEMU_X86_64, next to the arm64 QEMU kido found, or on PATH.
func findQEMUX86(aarch64 string) (string, error) {
	if p := os.Getenv("KIDO_QEMU_X86_64"); p != "" {
		return p, nil
	}
	if aarch64 != "" {
		if p := filepath.Join(filepath.Dir(aarch64), "qemu-system-x86_64"); fileExists(p) {
			return p, nil
		}
	}
	if p, err := exec.LookPath("qemu-system-x86_64"); err == nil {
		return p, nil
	}
	return "", errors.New("qemu-system-x86_64 not found: native x86_64 images need it " +
		"(such as `sudo pacman -S qemu-system-x86` or `sudo apt install qemu-system-x86`), or set KIDO_QEMU_X86_64")
}

// prepareQEMUBootX86 sets up a native x86_64 guest: q35 with KVM when the host is x86_64 and
// /dev/kvm opens (TCG otherwise), OVMF with this container's own variable store, which boots
// xnu-loader from the disk's ESP, and the boot-args through fw_cfg.
func prepareQEMUBootX86(dir, aarch64QEMU string, keepVars bool) (*qemuLaunch, error) {
	bin, err := findQEMUX86(aarch64QEMU)
	if err != nil {
		return nil, err
	}
	code, vars, err := findOVMF()
	if err != nil {
		return nil, err
	}
	// a fresh variable store every boot; a fork keeps the one cloned from its snapshot
	if _, serr := os.Stat(filepath.Join(dir, "ovmf-vars.fd")); !keepVars || serr != nil {
		tmpl, err := os.ReadFile(vars)
		if err != nil {
			return nil, fmt.Errorf("OVMF variable store: %w", err)
		}
		if err := writeFileAtomic(filepath.Join(dir, "ovmf-vars.fd"), tmpl); err != nil {
			return nil, err
		}
	}
	accel := []string{"-accel", "tcg,thread=multi", "-cpu", "max"}
	timeout := tcgReadyTimeout
	var extra []string
	if goruntime.GOARCH == "amd64" {
		if _, err := probeDevKVM(); err == nil {
			accel = []string{"-accel", "kvm", "-cpu", "host"}
			timeout = readyTimeout
		}
	}
	if accel[1] != "kvm" {
		extra = tcgBootArgs
	}
	machine := append([]string{"-machine", "q35"}, accel...)
	machine = append(machine,
		"-drive", "if=pflash,format=raw,readonly=on,file="+code,
		"-drive", "if=pflash,format=raw,file=ovmf-vars.fd",
		// 64-bit BARs below 4 GiB, inside the windows xnu-loader's /pci node describes
		"-fw_cfg", "name=opt/ovmf/X-PciMmio64Mb,string=0",
		"-fw_cfg", "name=opt/sh.kido/boot-args,file="+qemuFwCfgArgs,
	)
	return &qemuLaunch{
		machineArgs:  machine,
		bootArgs:     extra,
		readyTimeout: timeout,
		start:        func(cmd *exec.Cmd) error { return cmd.Start() },
		x86:          true,
		binary:       bin,
	}, nil
}

// NativeX86Diag is what native x86_64 images need on this host, for kido doctor.
type NativeX86Diag struct {
	QEMU, QEMUErr     string
	OVMFCode, OVMFErr string
	KVM               bool
}

// ProbeNativeX86 finds qemu-system-x86_64 and OVMF and opens /dev/kvm, as a native x86_64 boot would.
func ProbeNativeX86(aarch64QEMU string) NativeX86Diag {
	var d NativeX86Diag
	if q, err := findQEMUX86(aarch64QEMU); err != nil {
		d.QEMUErr = err.Error()
	} else {
		d.QEMU = q
	}
	if code, _, err := findOVMF(); err != nil {
		d.OVMFErr = err.Error()
	} else {
		d.OVMFCode = code
	}
	_, err := probeDevKVM()
	d.KVM = err == nil && goruntime.GOARCH == "amd64"
	return d
}
