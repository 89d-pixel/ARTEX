package hostd

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

// This acceptance test owns its read-only emulator. It never chooses a serial
// from adb devices and refuses any existing listener on the test port.
func testPackageAVD(t *testing.T, j packageJob) {
	withPackageAVD(t, j, testSinglePackageAVD)
}

func withPackageAVD(t *testing.T, j packageJob, run func(*testing.T, packageJob)) {
	t.Helper()
	home, _ := os.UserHomeDir()
	sdk := filepath.Join(home, "Library/Android/sdk")
	const dev = "emulator-5586"
	adb, err := exec.LookPath("adb")
	if err != nil {
		t.Fatal(err)
	}
	j.device = dev
	j.s.probe.ToolPaths = map[string]string{"adb": adb}
	devices, err := exec.Command(adb, "devices").Output()
	if err != nil || strings.Contains(string(devices), dev) {
		t.Fatal("reserved test port busy")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sdk, "emulator/emulator"), "-avd", "pixel_6_api35", "-read-only", "-port", "5586", "-no-window", "-no-boot-anim", "-no-audio", "-no-snapshot", "-gpu", "swiftshader_indirect")
	cmd.Env = append(os.Environ(), "ANDROID_SDK_ROOT="+sdk, "ANDROID_HOME="+sdk)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cancel()
			<-done
		}
	}()
	for {
		select {
		case e := <-done:
			done <- e
			t.Fatalf("emulator startup: %v", e)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(2 * time.Second):
		}
		if v, e := j.adb("shell", "getprop", "sys.boot_completed"); e == nil && v == "1" {
			break
		}
	}
	boot, _ := j.adb("shell", "getprop", "ro.boot.qemu")
	kernel, _ := j.adb("shell", "getprop", "ro.kernel.qemu")
	hardware, _ := j.adb("shell", "getprop", "ro.hardware")
	if boot != "1" && kernel != "1" && hardware != "ranchu" {
		t.Fatalf("unrecognized emulator: hardware=%s", hardware)
	}
	name, e := j.adb("emu", "avd", "name")
	if e != nil || !strings.HasPrefix(name, "pixel_6_api35") {
		t.Fatal("unexpected AVD")
	}
	run(t, j)
}

func testSinglePackageAVD(t *testing.T, j packageJob) {
	root := filepath.Join("..", "fixtures", "android-runtime-lab")
	registry, e := runtimeexp.Load(filepath.Join(root, "build/runtime-fixture-manifest.json"))
	if e != nil || len(registry) != 1 {
		t.Fatal("fixture registration missing", e)
	}
	base, e := os.ReadFile(filepath.Join(root, "app/build/outputs/apk/debug/app-debug.apk"))
	if e != nil {
		t.Fatal(e)
	}
	q := j.q
	q.TargetSHA = runtimeexp.SHA(base)
	q.CandidateSHA = j.result.Candidate.SHA
	q.BackupID = "backup-avd"
	q.Protocol = 1
	q.Profile = "android-runtime-lab-v1"
	q.ApprovalID = "approval-avd"
	q.ExpectedSHA = q.TargetSHA
	q.Action = "backup"
	q.OperationID = "op-backup"
	if !q.valid(registry) {
		t.Fatal("baseline or debug signer does not match registration")
	}
	if v, e := j.adb("shell", "pm", "list", "packages", runtimeexp.Package); e != nil {
		t.Fatal(e)
	} else if !strings.Contains(v, "package:"+runtimeexp.Package) {
		if err := os.WriteFile(filepath.Join(j.dir, "seed.apk"), base, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := j.adb("install", "seed.apk"); err != nil || !strings.Contains(out, "Success") {
			t.Fatal("failed to seed read-only AVD")
		}
	}
	for _, action := range []string{"backup", "install", "verify", "rollback"} {
		q.Action = action
		q.OperationID = "op-" + action
		if action == "verify" || action == "rollback" {
			q.ExpectedSHA = q.CandidateSHA
		}
		if !q.valid(registry) {
			t.Fatal("bad request", action)
		}
		j.q = q
		j.result = &PackageResult{}
		j.dir = t.TempDir()
		if err := j.execute(); err != nil {
			t.Fatalf("%s failed: %v, result=%+v", action, err, j.result)
		}
		t.Logf("device=%s stage=%s current_installation_sha=%s", j.device, j.result.Stage, j.result.CurrentSHA)
	}
}
