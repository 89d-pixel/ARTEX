package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Explicit opt-in. No serial override: the only allowed AVD is our own read-only child.
func startPlatformAVD(t *testing.T, ctx context.Context) {
	home, _ := os.UserHomeDir()
	sdk := filepath.Join(home, "Library/Android/sdk")
	if list, err := exec.CommandContext(ctx, "adb", "devices").Output(); err != nil || bytes.Contains(list, []byte("emulator-5586")) {
		t.Fatal("reserved device already present")
	}
	for _, p := range []string{"5586", "5587"} {
		l, err := net.Listen("tcp", "127.0.0.1:"+p)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sdk, "emulator/emulator"), "-avd", "pixel_6_api35", "-read-only", "-port", "5586", "-no-window", "-no-snapshot", "-no-audio", "-no-boot-anim", "-gpu", "swiftshader_indirect")
	cmd.Env = append(os.Environ(), "ANDROID_SDK_ROOT="+sdk, "ANDROID_HOME="+sdk)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	adb := func(args ...string) string {
		b, _ := exec.CommandContext(ctx, "adb", append([]string{"-s", "emulator-5586"}, args...)...).Output()
		return strings.TrimSpace(string(b))
	}
	for adb("shell", "getprop", "sys.boot_completed") != "1" {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case err := <-done:
			done <- err
			t.Fatal("AVD startup", err)
		case <-time.After(2 * time.Second):
		}
	}
	if !strings.HasPrefix(adb("emu", "avd", "name"), "pixel_6_api35") || (adb("shell", "getprop", "ro.boot.qemu") != "1" && adb("shell", "getprop", "ro.kernel.qemu") != "1" && adb("shell", "getprop", "ro.hardware") != "ranchu") {
		t.Fatal("AVD ownership not confirmed")
	}
	const pkg = "io.artex.revlab.fixture"
	if adb("shell", "pm", "path", pkg) != "" {
		t.Fatal("fixture already present")
	}
	apk := "../revlab/fixtures/android-runtime-lab/app/build/outputs/apk/debug/app-debug.apk"
	if !strings.Contains(adb("install", apk), "Success") || !strings.HasPrefix(adb("shell", "pm", "path", pkg), "package:") {
		t.Fatal("isolated fixture unavailable")
	}
	t.Log("read-only pixel_6_api35: fixture present")
	testAPK := "../revlab/fixtures/android-runtime-lab/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
	if adb("shell", "pm", "path", pkg+".test") != "" || !strings.Contains(adb("install", "-t", testAPK), "Success") {
		t.Fatal("isolated test APK unavailable")
	}
	result := adb("shell", "am", "instrument", "-w", pkg+".test/"+pkg+".FixtureSuiteRunner")
	for _, want := range []string{"INSTRUMENTATION_RESULT: passed=4", "INSTRUMENTATION_RESULT: verdict=passed", "INSTRUMENTATION_CODE: -1"} {
		if !strings.Contains(result, want) {
			t.Fatalf("incomplete Android baseline: %s", result)
		}
	}
	t.Log("Android FixtureSuiteRunner: 4/4; local state reset included")
}

func TestPlatformIsolatedBrowser(t *testing.T) {
	exe := os.Getenv("ARTEX_P4B_HOSTD")
	if exe == "" {
		t.Skip("not_run: no isolated hostd")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	t.Cleanup(cancel)
	if os.Getenv("ARTEX_P4B_AVD") == "1" {
		startPlatformAVD(t, ctx)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tok := randomHex(32)
	cmd := exec.CommandContext(ctx, exe, "-host-id", "local", "-workspace-root", t.TempDir(), "-listen", addr, "-register-url", "")
	cmd.Env = append(os.Environ(), "REVLAB_HOSTD_TOKEN="+tok, "REVLAB_RUNTIME_FIXTURE_MANIFESTS=", "REVLAB_PARENT_PID=")
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() })
	endpoint := "http://" + addr
	for deadline := time.Now().Add(25 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("isolated hostd failed to start")
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			break
		}
	}
	rs, _, id := analysisRunFixtureWithHost(t, endpoint, tok)
	svc := rs.s.revlabSvc()
	if err = svc.store.UpsertHost(ctx, revlabstore.HostRecord{ID: "local", Endpoint: endpoint, Online: true}); err != nil {
		t.Fatal(err)
	}
	base := "/api/revlab/targets/" + id
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Fixture check", Strategy: "static", Key: "one"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	path := base + "/runtime-observations/platform-check"
	for _, a := range []string{"native", "unidbg", "ios"} {
		q := map[string]any{"adapter": a, "project_id": "p1", "run_id": run.ID, "host_id": "local", "confirm_self_check": true}
		raw := revlabExpectStatus(t, rs, "POST", path, q, 201)
		var res struct {
			O runtimeObservation `json:"observation"`
		}
		if json.Unmarshal(raw, &res) != nil || res.O.Platform == nil || res.O.Platform.Check == nil {
			t.Fatal(string(raw))
		}
		o := res.O
		c := o.Platform.Check
		if !c.Valid(a) || a == "native" && c.Status != "completed" || a == "unidbg" && os.Getenv("REVLAB_UNIDBG_CHECK_CLASSPATH") != "" && c.Status != "completed" || a == "ios" && c.Status != "not_run" {
			t.Fatal(string(raw))
		}
		t.Logf("%s: %s %s sha=%s", a, c.Status, c.Reason, c.SHA)
		history := base + "/runtime-observations/" + o.ID + "/lifecycle?project_id=p1&run_id=" + run.ID
		var snapshot struct {
			Lifecycle platformLifecycle `json:"lifecycle"`
		}
		if json.Unmarshal(revlabExpectStatus(t, rs, "GET", history, nil, 200), &snapshot) != nil || snapshot.Lifecycle.ObservationID != o.ID || snapshot.Lifecycle.DeviceEvidence || snapshot.Lifecycle.Adapter != a {
			t.Fatal("invalid lifecycle readback")
		}
		if a == "ios" && snapshot.Lifecycle.Restoration != "not_run" {
			t.Fatal("false device restoration")
		}
		if a == "native" {
			t.Logf("processes %d and %d; events %d", c.Runs[0].Identity.PID, c.Runs[1].Identity.PID, len(o.Samples))
			review := map[string]any{"project_id": "p1", "run_id": run.ID, "revision": 1, "check_sha256": o.Platform.CheckSHA, "verdict": "rejected", "note": "test-only review"}
			rp := base + "/runtime-observations/" + o.ID + "/check-review"
			revlabExpectStatus(t, rs, "POST", rp, review, 200)
			if json.Unmarshal(revlabExpectStatus(t, rs, "GET", history, nil, 200), &snapshot) != nil || len(snapshot.Lifecycle.ReviewIDs) != 1 || snapshot.Lifecycle.RestorationID == "" {
				t.Fatal("lost review or restoration")
			}
			revlabExpectStatus(t, rs, "POST", rp, review, 409)
			q["pid"] = 42
			revlabExpectStatus(t, rs, "POST", path, q, 400)
		}
	}
	export := os.Getenv("ARTEX_P4B_WEB")
	if export == "" {
		t.Skip("browser not_run: no test export")
	}
	backend, _ := url.Parse(rs.ts.URL)
	mux := http.NewServeMux()
	mux.Handle("/api/", httputil.NewSingleHostReverseProxy(backend))
	mux.Handle("/", http.FileServer(http.Dir(export)))
	web := httptest.NewServer(mux)
	defer web.Close()
	input, _ := json.Marshal(map[string]any{"url": web.URL, "token": rs.token, "run": run, "avd": os.Getenv("ARTEX_P4B_AVD") == "1"})
	browser := exec.CommandContext(ctx, "python3", "../web/scripts/p4b-browser.py")
	browser.Stdin = bytes.NewReader(input)
	b, err := browser.CombinedOutput()
	if err != nil {
		t.Fatal(fmt.Sprintf("browser: %v: %s", err, b))
	}
	t.Log(string(b))
}
