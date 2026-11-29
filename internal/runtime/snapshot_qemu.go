package runtime

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Memory snapshots and forks on the QEMU backend use QEMU's own machinery: the VM is stopped on its
// monitor, its RAM and device state migrate to a file (migrate file:...), and the qcow2 overlay
// (and a native x86_64 guest's OVMF variable store) are cloned beside it. A fork starts QEMU with
// the same machine and -incoming file:..., and keeps the source's pinned agent identity.

const qemuStateFile = "vm.state"

// monitorOutput runs one HMP command on the VM's monitor and returns what it printed.
func (r *Runtime) monitorOutput(id, cmd string) (string, error) {
	path := r.file(id, "monitor.sock")
	if len(path) >= 104 {
		return "", fmt.Errorf("monitor socket path %s is too long for a unix socket; use a shorter KIDO_HOME", path)
	}
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return "", fmt.Errorf("qemu monitor: %w", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	if _, err := readUntilPrompt(conn, br); err != nil {
		return "", err
	}
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", fmt.Errorf("qemu monitor %s: %w", cmd, err)
	}
	out, err := readUntilPrompt(conn, br)
	if err != nil {
		return "", fmt.Errorf("qemu monitor %s: %w", cmd, err)
	}
	return out, nil
}

func readUntilPrompt(conn net.Conn, br *bufio.Reader) (string, error) {
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", fmt.Errorf("qemu monitor: %w", err)
		}
		buf = append(buf, b)
		if bytes.HasSuffix(buf, []byte("(qemu) ")) {
			return string(buf[:len(buf)-len("(qemu) ")]), nil
		}
	}
}

// qemuPause and qemuResume stop and continue a QEMU container's vCPUs.
func (r *Runtime) qemuPause(id string) error  { return r.monitor(id, "stop") }
func (r *Runtime) qemuResume(id string) error { return r.monitor(id, "cont") }

// qemuSaveState migrates the stopped VM's RAM and device state into path and waits until QEMU has
// written all of it. QEMU flushes and inactivates the disks at the end; cont reactivates them.
func (r *Runtime) qemuSaveState(id, path string, timeout time.Duration) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if strings.ContainsAny(abs, " ,\n") {
		return fmt.Errorf("snapshot path %q cannot be given to QEMU", abs)
	}
	if out, err := r.monitorOutput(id, "migrate -d file:"+abs); err != nil {
		return err
	} else if strings.Contains(strings.ToLower(out), "error") {
		return fmt.Errorf("qemu migrate: %s", Sanitize(strings.TrimSpace(out)))
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := r.monitorOutput(id, "info migrate")
		if err != nil {
			return err
		}
		switch {
		case strings.Contains(out, "completed"):
			return nil
		case strings.Contains(out, "failed"), strings.Contains(out, "cancelled"):
			return fmt.Errorf("qemu migrate: %s", Sanitize(strings.TrimSpace(out)))
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("qemu did not finish saving the VM state within %s", timeout)
}

// qemuSnapshotFiles clones a QEMU container's disk overlay and OVMF variables into tmpDir.
func qemuSnapshotFiles(srcDir, tmpDir string) error {
	if err := requireRegularFile(filepath.Join(srcDir, "disk.qcow2")); err != nil {
		return fmt.Errorf("snapshot root disk: %w", err)
	}
	if err := cloneFile(filepath.Join(srcDir, "disk.qcow2"), filepath.Join(tmpDir, "disk.qcow2")); err != nil {
		return fmt.Errorf("snapshot root disk: %w", err)
	}
	vars := filepath.Join(srcDir, "ovmf-vars.fd")
	if _, err := os.Lstat(vars); err == nil {
		if err := cloneFile(vars, filepath.Join(tmpDir, "ovmf-vars.fd")); err != nil {
			return fmt.Errorf("snapshot OVMF variables: %w", err)
		}
	}
	return nil
}

// qemuRestore boots a fork of a QEMU snapshot: the cloned overlay and variables, and QEMU
// incoming the saved state instead of booting the guest.
func (r *Runtime) qemuRestore(ctxBoot func(*Info) error, info *Info, snap *Snapshot, snapDir string) error {
	dir := r.dir(info.ID)
	if err := cloneFile(filepath.Join(snapDir, "disk.qcow2"), filepath.Join(dir, "disk.qcow2")); err != nil {
		return fmt.Errorf("clone root disk: %w", err)
	}
	if _, err := os.Lstat(filepath.Join(snapDir, "ovmf-vars.fd")); err == nil {
		if err := cloneFile(filepath.Join(snapDir, "ovmf-vars.fd"), filepath.Join(dir, "ovmf-vars.fd")); err != nil {
			return fmt.Errorf("clone OVMF variables: %w", err)
		}
	}
	state := filepath.Join(snapDir, qemuStateFile)
	if err := requireRegularFile(state); err != nil {
		return fmt.Errorf("snapshot %s: %w", qemuStateFile, err)
	}
	abs, err := filepath.Abs(state)
	if err != nil {
		return err
	}
	info.GuestArch = snap.GuestArch
	info.restoreState = abs
	return ctxBoot(info)
}

// qemuContinueIncoming waits until QEMU has loaded the incoming state and continues the VM: the
// state was saved with the vCPUs stopped, and QEMU keeps that run state across the migration.
func (r *Runtime) qemuContinueIncoming(id string, exited <-chan struct{}, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return fmt.Errorf("the VM exited while loading its snapshot")
		default:
		}
		st, err := r.monitorOutput(id, "info status")
		if err == nil {
			switch {
			case strings.Contains(st, "status: running"):
				return nil
			case strings.Contains(st, "status: paused"), strings.Contains(st, "status: postmigrate"):
				if mig, err := r.monitorOutput(id, "info migrate"); err == nil && strings.Contains(mig, "completed") {
					return r.monitor(id, "cont")
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("QEMU did not load the snapshot within %s", timeout)
}
