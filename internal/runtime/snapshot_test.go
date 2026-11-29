package runtime

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kido-sh/kido/internal/engine"
	"github.com/kido-sh/kido/internal/mount"
)

func TestParseExtraDiskArgs(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "mounts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mounts", "in-0.img"), make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	got := parseExtraDiskArgs(dir, []string{
		"--extra-disk-ro", "mounts/in-0.img",
		"--extra-disk", "mounts/out-0.img",
		"--share", "m1=/tmp/foo",
		"--extra-disk", "mounts/out-1.img",
	})
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(got), got)
	}
	if got[0].File != "mounts/in-0.img" || !got[0].ReadOnly || got[0].SizeBytes != 8192 {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].File != "mounts/out-0.img" || got[1].ReadOnly {
		t.Errorf("got[1] = %+v", got[1])
	}
	if got[2].File != "mounts/out-1.img" || got[2].ReadOnly {
		t.Errorf("got[2] = %+v", got[2])
	}
}

func TestFakeVMMHelper(t *testing.T) {
	if os.Getenv("KIDO_TEST_FAKE_VMM") != "1" {
		return
	}
	time.Sleep(60 * time.Second)
}

func spawnFakeVMM(t *testing.T) (pid int, start int64) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	fakeVMM := filepath.Join(binDir, "kido-vmm")
	if err := hardlinkOrClone(exe, fakeVMM); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fakeVMM, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(fakeVMM, "-test.run=^TestFakeVMMHelper$")
	cmd.Env = append(os.Environ(), "KIDO_TEST_FAKE_VMM=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid = cmd.Process.Pid
	start = procStart(pid)
	if !processAlive(pid, start) {
		t.Fatalf("fake kido-vmm (pid=%d) is not recognized as alive", pid)
	}
	return pid, start
}

func makeFakeContainer(t *testing.T, rt *Runtime, id, name, backend string, running, gpu bool) *Info {
	t.Helper()
	dir := rt.dir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info := &Info{
		ID:       id,
		Name:     name,
		Image:    "darwin:latest",
		RootUUID: "12345678-1234-1234-1234-1234567890ab",
		Created:  time.Now().UTC(),
		CPUs:     2,
		MemoryMB: 1024,
		GPU:      gpu,
		Backend:  backend,
		GuestIP:  "192.168.64.50",
		GuestGW:  "192.168.64.1",
		GuestMAC: "02:dc:72:a8:40:32",
	}
	if running {
		info.PID, info.PIDStart = spawnFakeVMM(t)
		info.StartedAt = time.Now().UTC()
	} else {
		info.StartedAt = time.Now().UTC().Add(-time.Minute)
		info.FinishedAt = time.Now().UTC()
	}
	if err := rt.save(info); err != nil {
		t.Fatal(err)
	}
	return info
}

func TestCheckForkableInvariants(t *testing.T) {
	home := t.TempDir()
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Stopped container -> rejected.
	stopped := makeFakeContainer(t, rt, "000000000001", "stopped-c", backendVZ, false, false)
	stopped, _ = rt.load(stopped.ID)
	if err := rt.checkForkable(stopped); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("stopped container: got err=%v, want not running", err)
	}

	// 2. GPU container -> rejected.
	gpuCtr := makeFakeContainer(t, rt, "000000000002", "gpu-c", backendVZ, true, true)
	gpuCtr, _ = rt.load(gpuCtr.ID)
	if err := rt.checkForkable(gpuCtr); err == nil || !strings.Contains(err.Error(), "--gpu") {
		t.Fatalf("gpu container: got err=%v, want --gpu error", err)
	}

	// 3. QEMU backend -> snapshot-capable through its monitor; without one it is rejected.
	qemuCtr := makeFakeContainer(t, rt, "000000000003", "qemu-c", backendQEMU, true, false)
	qemuCtr, _ = rt.load(qemuCtr.ID)
	if err := rt.checkForkable(qemuCtr); err == nil || !strings.Contains(err.Error(), "control socket") {
		t.Fatalf("qemu container without a monitor: got err=%v, want control socket error", err)
	}
	if err := os.WriteFile(rt.file(qemuCtr.ID, "monitor.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rt.checkForkable(qemuCtr); err != nil {
		t.Fatalf("qemu container with a monitor: got err=%v, want nil", err)
	}

	// 4. Live virtio-fs host directory share -> rejected.
	liveCtr := makeFakeContainer(t, rt, "000000000004", "live-share-c", backendVZ, true, false)
	hostDir := t.TempDir()
	if err := mount.Save(rt.dir(liveCtr.ID), []engine.Mount{{Source: hostDir, Target: "/data"}}, true); err != nil {
		t.Fatal(err)
	}
	liveCtr, _ = rt.load(liveCtr.ID)
	if err := rt.checkForkable(liveCtr); err == nil || !strings.Contains(err.Error(), "virtio-fs") {
		t.Fatalf("live virtio-fs container: got err=%v, want virtio-fs error", err)
	}

	// 5. Missing control.sock -> rejected.
	noSock := makeFakeContainer(t, rt, "000000000005", "nosock-c", backendKVM, true, false)
	noSock, _ = rt.load(noSock.ID)
	if err := rt.checkForkable(noSock); err == nil || !strings.Contains(err.Error(), "control socket") {
		t.Fatalf("no control.sock container: got err=%v, want control socket error", err)
	}

	// 6. Copy mount (not live virtio-fs) + control.sock -> ALLOWED!
	copyCtr := makeFakeContainer(t, rt, "000000000006", "copy-mount-c", backendKVM, true, false)
	if err := mount.Save(rt.dir(copyCtr.ID), []engine.Mount{{Source: hostDir, Target: "/data"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rt.file(copyCtr.ID, "control.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	copyCtr, _ = rt.load(copyCtr.ID)
	if err := rt.checkForkable(copyCtr); err != nil {
		t.Fatalf("copy-mount container should be forkable, got err=%v", err)
	}
}

func startMockControlSock(t *testing.T, dir string, handler func(cmd string) string) (stop func()) {
	t.Helper()
	sockPath := filepath.Join(dir, "control.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			reply := handler(strings.TrimSpace(line))
			_, _ = io.WriteString(conn, reply+"\n")
			conn.Close()
		}
	}()
	return func() {
		l.Close()
		wg.Wait()
	}
}

func TestSnapshotCreateListInspectRemoveAndResumeOnError(t *testing.T) {
	// Use a short base directory so unix control.sock stays under 104 bytes on macOS.
	home, err := os.MkdirTemp("/tmp", "kido-st-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "00000000000a", "box-a", backendKVM, true, false)
	ctrDir := rt.dir(ctr.ID)
	// Write fake disk + pinned keys.
	if err := os.WriteFile(filepath.Join(ctrDir, "disk.img"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "key"), priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "agent.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var cmds []string
	failSnapshot := false
	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		mu.Lock()
		cmds = append(cmds, cmd)
		shouldFail := failSnapshot
		mu.Unlock()
		switch {
		case cmd == "PAUSE":
			return "OK"
		case cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			if shouldFail {
				return "ERR simulated snapshot failure"
			}
			targetDir := strings.TrimPrefix(cmd, "SNAPSHOT ")
			_ = os.WriteFile(filepath.Join(targetDir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(targetDir, "state.bin"), []byte("state"), 0o600)
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// Invalid snapshot name rejected.
	if _, err := rt.CreateSnapshot(context.Background(), "box-a", "../evil", SnapshotOptions{}); err == nil {
		t.Fatal("expected invalid snapshot name to be rejected")
	}

	// Failure during SNAPSHOT must still send RESUME to the paused VM.
	mu.Lock()
	failSnapshot = true
	mu.Unlock()
	if _, err := rt.CreateSnapshot(context.Background(), "box-a", "s-fail", SnapshotOptions{}); err == nil {
		t.Fatal("expected snapshot failure")
	}
	mu.Lock()
	gotFailCmds := append([]string(nil), cmds...)
	cmds = nil
	failSnapshot = false
	mu.Unlock()
	if len(gotFailCmds) != 3 || gotFailCmds[0] != "PAUSE" || !strings.HasPrefix(gotFailCmds[1], "SNAPSHOT ") || gotFailCmds[2] != "RESUME" {
		t.Fatalf("expected PAUSE -> SNAPSHOT -> RESUME on error, got %v", gotFailCmds)
	}

	// Successful snapshot.
	snap, err := rt.CreateSnapshot(context.Background(), "box-a", "s1", SnapshotOptions{})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if snap.Name != "s1" || snap.SourceID != ctr.ID || snap.Backend != backendKVM || snap.DiskFormat != "raw" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Duplicate snapshot name rejected.
	if _, err := rt.CreateSnapshot(context.Background(), "box-a", "s1", SnapshotOptions{}); err == nil {
		t.Fatal("expected duplicate snapshot name to fail")
	}

	// List & Get.
	list, err := rt.ListSnapshots()
	if err != nil || len(list) != 1 || list[0].Name != "s1" {
		t.Fatalf("ListSnapshots = %+v, err=%v", list, err)
	}
	got, err := rt.GetSnapshot("s1")
	if err != nil || got.SourceName != "box-a" {
		t.Fatalf("GetSnapshot = %+v, err=%v", got, err)
	}

	// Remove & verify gone.
	if err := rt.RemoveSnapshot("s1"); err != nil {
		t.Fatalf("RemoveSnapshot: %v", err)
	}
	if _, err := rt.GetSnapshot("s1"); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("expected ErrNoSnapshot after removal, got %v", err)
	}
}

func TestVmmControlRejectsLongPathAndNewline(t *testing.T) {
	if _, err := vmmControl("/tmp", "PAUSE\nRESUME", time.Second); err == nil {
		t.Fatal("expected newline in command to be rejected")
	}
	longDir := "/" + strings.Repeat("a", 120)
	if _, err := vmmControl(longDir, "PAUSE", time.Second); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("expected long socket path error, got %v", err)
	}
}

func TestSafeSubpathAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"", "/etc/passwd", "../escape", "a/../../escape", "..", "."} {
		if _, err := safeSubpath(root, bad); err == nil {
			t.Fatalf("safeSubpath(%q) unexpectedly succeeded", bad)
		}
	}
	got, err := safeSubpath(root, "extra/extra-0.img")
	if err != nil || got != filepath.Join(root, "extra", "extra-0.img") {
		t.Fatalf("safeSubpath valid = %q, %v", got, err)
	}

	home := t.TempDir()
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rt.snapshotsDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// Symlink snapshot directory must be rejected by GetSnapshot and RemoveSnapshot.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "snapshot.json"), []byte(`{"name":"sym-dir"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, rt.snapshotDir("sym-dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.GetSnapshot("sym-dir"); err == nil {
		t.Fatal("GetSnapshot followed symlink snapshot directory")
	}
	if err := rt.RemoveSnapshot("sym-dir"); err == nil {
		t.Fatal("RemoveSnapshot accepted symlink snapshot directory")
	}
	if _, err := os.Stat(filepath.Join(outside, "snapshot.json")); err != nil {
		t.Fatal("outside directory was modified by symlink RemoveSnapshot")
	}

	// Symlink snapshot.json inside real snapshot directory must be rejected.
	realSnap := rt.snapshotDir("sym-json")
	if err := os.MkdirAll(realSnap, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideJSON := filepath.Join(outside, "real.json")
	if err := os.WriteFile(outsideJSON, []byte(`{"name":"sym-json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideJSON, filepath.Join(realSnap, "snapshot.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.GetSnapshot("sym-json"); err == nil {
		t.Fatal("GetSnapshot followed symlink snapshot.json")
	}
}

func TestSnapshotRejectsTraversalExtraDiskAndPreservesSourceOnDuplicateStop(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "kido-st-sec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	rt, err := New(home)
	if err != nil {
		t.Fatal(err)
	}

	ctr := makeFakeContainer(t, rt, "00000000000b", "box-b", backendKVM, true, false)
	ctrDir := rt.dir(ctr.ID)
	if err := os.WriteFile(filepath.Join(ctrDir, "disk.img"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "key"), priv.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrDir, "agent.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}

	stop := startMockControlSock(t, ctrDir, func(cmd string) string {
		switch {
		case cmd == "PAUSE", cmd == "RESUME":
			return "OK"
		case strings.HasPrefix(cmd, "SNAPSHOT "):
			targetDir := strings.TrimPrefix(cmd, "SNAPSHOT ")
			_ = os.WriteFile(filepath.Join(targetDir, "ram.bin"), []byte("ram"), 0o600)
			_ = os.WriteFile(filepath.Join(targetDir, "state.bin"), []byte("state"), 0o600)
			return "OK"
		default:
			return "ERR unknown"
		}
	})
	defer stop()

	// Malicious traversal in container ExtraDisks must fail and resume VM.
	loaded, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	loaded.ExtraDisks = []SnapshotDisk{{File: "../outside.img"}}
	if err := rt.save(loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "box-b", "s-bad-extra", SnapshotOptions{}); err == nil {
		t.Fatal("expected traversal extra disk to be rejected")
	}

	// Clear ExtraDisks, create snapshot s-ok, then attempt duplicate with Stop:true.
	loaded.ExtraDisks = nil
	if err := rt.save(loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "box-b", "s-ok", SnapshotOptions{}); err != nil {
		t.Fatalf("CreateSnapshot s-ok: %v", err)
	}
	if _, err := rt.CreateSnapshot(context.Background(), "box-b", "s-ok", SnapshotOptions{Stop: true}); err == nil {
		t.Fatal("expected duplicate snapshot name to fail")
	}
	after, err := rt.load(ctr.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != engine.StateRunning {
		t.Fatalf("source container should still be running after duplicate snapshot failure, got %s", after.State)
	}
}
