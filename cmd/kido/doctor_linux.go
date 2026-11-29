package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/kido-sh/kido/internal/runtime"
	"github.com/kido-sh/kido/internal/setup"
)

const doctorSummary = "Check that this Linux host can run kido containers"

func doctorUsage() string {
	return "\n\nChecks the Linux host (arm64 with KVM, or any arch with QEMU TCG), KVM, kido-vmm or QEMU, KIDO_HOME, disk space, the local images\n" +
		"and the registry credentials, and prints a fix for each problem. Exit status 1 when a check fails."
}

func doctorPlatformChecks(ctx context.Context, home, backend string, berr error) []checkResult {
	mode, merr := runtime.KVMModeFromEnv()
	kvm := runtime.ProbeLinuxKVM()
	results := []checkResult{
		evaluateArchitecture(goruntime.GOARCH, kvm, mode, merr),
		checkLinux(),
		checkKVMForHost(goruntime.GOARCH, kvm, mode, merr),
		checkBackend(backend, berr, mode, merr),
	}
	if berr == nil && backend == "kvm" {
		results = append(results, checkLinuxVMM(ctx))
	} else if berr == nil && backend == "qemu" {
		results = append(results, checkQEMU(ctx, home, mode, merr)...)
	}
	if goruntime.GOARCH == "amd64" {
		q, _ := setup.FindQEMU(home)
		results = append(results, checkNativeX86(runtime.ProbeNativeX86(q.Path)))
	}
	return results
}

// checkNativeX86 reports whether native x86_64 images (KidoDarwin built for x86_64, label
// sh.kido.arch=x86_64) can run: they boot with qemu-system-x86_64 and OVMF, under KVM.
func checkNativeX86(d runtime.NativeX86Diag) checkResult {
	const name = "Native x86_64"
	switch {
	case d.QEMUErr != "":
		return warn(name, "native x86_64 images cannot run: "+d.QEMUErr, "install qemu-system-x86_64, such as `sudo pacman -S qemu-system-x86`")
	case d.OVMFErr != "":
		return warn(name, "native x86_64 images cannot run: "+d.OVMFErr, "install OVMF, such as `sudo pacman -S edk2-ovmf` or `sudo apt install ovmf`")
	case !d.KVM:
		return warn(name, "ready, but without /dev/kvm native x86_64 images run under TCG", "give your user access to /dev/kvm")
	}
	return pass(name, "KVM with "+d.QEMU+" and "+d.OVMFCode)
}

func diskMountLabel(dir string, _ *unix.Statfs_t) string {
	return dir
}

func evaluateArchitecture(goarch string, kvm runtime.KVMDiag, mode string, modeErr error) checkResult {
	const name = "Architecture"
	tcg := modeErr == nil && mode == runtime.KVMModeTCG
	if !runtime.HostKVMCapable(goarch) {
		if tcg {
			return pass(name, goarch+" (arm64 guests run under QEMU TCG emulation)")
		}
		return fail(name, goarch+": KVM cannot run arm64 guests on this host",
			"unset KIDO_ACCEL (or set KIDO_ACCEL=tcg) to emulate the arm64 guest with QEMU TCG")
	}
	summary := kvm.Plan.Summary()
	if kvm.PlanErr != nil {
		detail := fmt.Sprintf("arm64 (%v)", kvm.PlanErr)
		if summary != "" {
			detail = fmt.Sprintf("arm64 (%s, %v)", summary, kvm.PlanErr)
		}
		fix := "check process CPU affinity and KIDO_KVM_CPUS"
		if len(kvm.Plan.Clusters) > 0 {
			fix = "unset KIDO_KVM_CPUS or set it to CPUs from one cluster, such as " + runtime.FormatCPUList(kvm.Plan.Clusters[0].CPUs)
		}
		if tcg {
			return warn(name, detail+", ignored with KIDO_ACCEL=tcg", fix)
		}
		return fail(name, detail, fix)
	}
	if kvm.Plan.Manual {
		if tcg {
			return pass(name, fmt.Sprintf("arm64 (%s, KIDO_KVM_CPUS=%s ignored under TCG)", summary, runtime.FormatCPUList(kvm.Plan.PinCPUs)))
		}
		return pass(name, fmt.Sprintf("arm64 (%s, KVM pins to CPUs %s via KIDO_KVM_CPUS)", summary, runtime.FormatCPUList(kvm.Plan.PinCPUs)))
	}
	if kvm.Plan.Heterogeneous {
		if tcg {
			return pass(name, fmt.Sprintf("arm64 (%s, no KVM pinning under TCG)", summary))
		}
		return pass(name, fmt.Sprintf("arm64 (%s, KVM pins to CPUs %s)", summary, runtime.FormatCPUList(kvm.Plan.PinCPUs)))
	}
	return pass(name, fmt.Sprintf("arm64 (%s)", summary))
}

func checkLinux() checkResult {
	const name = "Linux"
	osName := linuxOSName()
	if rel := linuxKernelRelease(); rel != "" {
		return pass(name, fmt.Sprintf("%s (kernel %s)", osName, rel))
	}
	return pass(name, osName)
}

// checkKVMForHost is checkKVM, except on hosts where KVM cannot run the arm64 guest at all: there
// /dev/kvm is irrelevant, because the guest always runs under TCG.
func checkKVMForHost(goarch string, kvm runtime.KVMDiag, mode string, modeErr error) checkResult {
	if !runtime.HostKVMCapable(goarch) {
		return pass("KVM", "not used: "+goarch+" hosts emulate the arm64 guest with QEMU TCG")
	}
	return checkKVM(kvm, mode, modeErr)
}

func checkKVM(kvm runtime.KVMDiag, mode string, modeErr error) checkResult {
	const name = "KVM"
	tcg := modeErr == nil && mode == runtime.KVMModeTCG
	if kvm.Available {
		return pass(name, fmt.Sprintf("/dev/kvm is accessible (API v%d)", kvm.APIVersion))
	}
	switch {
	case errors.Is(kvm.Err, unix.EACCES), errors.Is(kvm.Err, unix.EPERM):
		fix := "run `sudo usermod -aG kvm $USER` and log in again, or set KIDO_ACCEL=tcg for software emulation"
		if tcg {
			return warn(name, "/dev/kvm: permission denied (KIDO_ACCEL=tcg selected)", fix)
		}
		return fail(name, "/dev/kvm: permission denied", fix)
	case errors.Is(kvm.Err, unix.ENOENT), errors.Is(kvm.Err, unix.ENODEV):
		fix := "enable KVM in the kernel or firmware and load the kvm module, or set KIDO_ACCEL=tcg for software emulation"
		if tcg {
			return warn(name, "/dev/kvm is not available (KIDO_ACCEL=tcg selected)", fix)
		}
		return fail(name, "/dev/kvm is not available", fix)
	case kvm.APIVersion != 0:
		fix := "kido requires Linux KVM API version 12, or set KIDO_ACCEL=tcg for software emulation"
		if tcg {
			return warn(name, fmt.Sprintf("/dev/kvm reports API version %d, want 12 (KIDO_ACCEL=tcg selected)", kvm.APIVersion), fix)
		}
		return fail(name, fmt.Sprintf("/dev/kvm reports API version %d, want 12", kvm.APIVersion), "kido requires Linux KVM API version 12")
	default:
		msg := "/dev/kvm is not available"
		if kvm.Err != nil {
			msg = kvm.Err.Error()
		}
		if tcg {
			return warn(name, msg+" (KIDO_ACCEL=tcg selected)", "check /dev/kvm permissions and kernel KVM support")
		}
		return fail(name, msg, "check /dev/kvm permissions and kernel KVM support")
	}
}

func checkBackend(backend string, err error, mode string, modeErr error) checkResult {
	const name = "Backend"
	if err != nil {
		return fail(name, err.Error(), "unset KIDO_BACKEND or set KIDO_BACKEND=kvm or KIDO_BACKEND=qemu (vz is macOS-only)")
	}
	if backend == "vz" {
		return fail(name, "vz (Virtualization.framework) is macOS-only", "unset KIDO_BACKEND or set KIDO_BACKEND=kvm or KIDO_BACKEND=qemu")
	}
	if modeErr != nil {
		return fail(name, modeErr.Error(), "unset KIDO_ACCEL or set it to auto, kvm, or tcg")
	}
	if backend == "kvm" {
		if mode == runtime.KVMModeTCG {
			return fail(name, "kvm: native kido-vmm requires /dev/kvm (KIDO_ACCEL=tcg is QEMU-only)", "unset KIDO_ACCEL or set KIDO_BACKEND=qemu")
		}
		return pass(name, "kvm: native Linux /dev/kvm VMM (kido-vmm)")
	}
	if mode == runtime.KVMModeTCG {
		return pass(name, "qemu: QEMU with TCG (KIDO_ACCEL=tcg)")
	}
	return pass(name, "qemu: QEMU with KVM")
}

func checkLinuxVMM(ctx context.Context) checkResult {
	const name = "VMM"
	const fix = "install kido-vmm next to kido or in ../libexec/kido, set KIDO_VMM, or use KIDO_BACKEND=qemu"
	p := runtime.VMMPath()
	if p == "" {
		return fail(name, "kido-vmm not found", fix)
	}
	if err := isExecutableFile(p); err != nil {
		return fail(name, fmt.Sprintf("%s: %v", p, err), fix)
	}
	out, err := runFixed(ctx, nil, p, "--version")
	if err != nil {
		return fail(name, fmt.Sprintf("%s does not run: %v", p, err), fix)
	}
	if v := firstLine(out); v != "" {
		return pass(name, v+": "+p)
	}
	return pass(name, p)
}

func checkQEMU(ctx context.Context, home, mode string, modeErr error) []checkResult {
	const name = "QEMU"
	setupFix := "install qemu-system-aarch64 and qemu-img, such as `sudo apt install qemu-system-arm qemu-utils`, or set KIDO_QEMU to its absolute path"
	q, err := setup.FindQEMU(home)
	if errors.Is(err, setup.ErrNoQEMU) {
		return []checkResult{fail(name, "not found: KIDO_QEMU is unset and qemu-system-aarch64 is not on PATH", setupFix)}
	}
	if err != nil {
		return []checkResult{fail(name, err.Error(), setupFix)}
	}
	source := q.Source
	if v := setup.CurrentVersion(home); q.Source == setup.SourceSetup && v != "" {
		source += " " + v
	}
	if err := isExecutableFile(q.Path); err != nil {
		return []checkResult{fail(name, fmt.Sprintf("%s (%s): %v", q.Path, source, err), setupFix)}
	}
	var results []checkResult
	if out, err := runFixed(ctx, nil, q.Path, "--version"); err != nil {
		results = append(results, fail(name, fmt.Sprintf("%s (%s) does not run: %v", q.Path, source, err), setupFix))
	} else {
		results = append(results, pass(name, firstLine(out)+": "+q.Path+" ("+source+")"))
	}

	const accelName = "QEMU accel"
	tcg := modeErr == nil && mode == runtime.KVMModeTCG
	if out, err := runFixed(ctx, nil, q.Path, "-accel", "help"); err != nil {
		results = append(results, warn(accelName, fmt.Sprintf("%s -accel help failed: %v", filepath.Base(q.Path), err), ""))
	} else if tcg && accelHelpHas(out, "tcg") {
		results = append(results, pass(accelName, "tcg accelerator supported (software emulation)"))
	} else if accelHelpHasKVM(out) {
		results = append(results, pass(accelName, "kvm accelerator supported"))
	} else if tcg {
		results = append(results, warn(accelName, "QEMU does not list kvm in `-accel help` (KIDO_ACCEL=tcg selected)",
			"install a QEMU build with KVM support"))
	} else {
		results = append(results, fail(accelName, "QEMU does not list kvm in `-accel help`",
			"install a QEMU build with KVM support, such as `sudo apt install qemu-system-arm`"))
	}

	const imgName = "qemu-img"
	imgFix := "install qemu-img, such as `sudo apt install qemu-utils`"
	if err := isExecutableFile(q.Img); err != nil {
		return append(results, fail(imgName, fmt.Sprintf("%s: %v", q.Img, err), imgFix))
	}
	if out, err := runFixed(ctx, nil, q.Img, "--version"); err != nil {
		results = append(results, fail(imgName, fmt.Sprintf("%s does not run: %v", q.Img, err), imgFix))
	} else {
		results = append(results, pass(imgName, firstLine(out)))
	}
	return results
}

func accelHelpHasKVM(out string) bool { return accelHelpHas(out, "kvm") }

func accelHelpHas(out, accel string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == accel {
			return true
		}
	}
	return false
}
