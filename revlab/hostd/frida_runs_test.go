package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

func runtimeHostFixture(t *testing.T, block <-chan struct{}) (*Server, *atomic.Int32, *atomic.Int64, Config) {
	t.Helper()
	root := t.TempDir()
	var calls atomic.Int32
	var pid atomic.Int64
	pid.Store(123)
	target := runtimeexp.Catalog()["local_display_branch"]
	manifest := map[string]any{"fixture_id": "test-fixture", "package": runtimeexp.Package, "build_status": "compiled", "source_sha256": strings.Repeat("a", 64), "apk": map[string]any{"sha256": strings.Repeat("b", 64), "certificate_sha256": []string{strings.Repeat("c", 64)}, "native_libraries": map[string]string{}}, "runtime_targets": map[string]runtimeexp.Target{target.Key: target}, "runtime_scripts": map[string]string{"score_plus_25_v1": runtimeexp.SHA(runtimeexp.RegisteredScript("score_plus_25_v1"))}}
	b, _ := json.Marshal(manifest)
	manifestPath := filepath.Join(t.TempDir(), "mock-build.json")
	if err := os.WriteFile(manifestPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{HostID: "local", Token: "test-token", WorkspaceRoot: root, RuntimeFixtureManifests: manifestPath, Prober: func(context.Context, Config) ProbeResult {
		return ProbeResult{Host: revlab.HostNode{ID: "local"}, ToolPaths: map[string]string{"adb": fakeADB, "frida": fakeFridaCLI}}
	}, CommandRunner: func(ctx context.Context, q ToolExecRequest) (ToolExecResult, error) {
		args := strings.Join(q.Args, " ")
		if q.Binary == fakeFridaCLI {
			if args == "--version" {
				return ToolExecResult{Stdout: "16.7.19"}, nil
			}
			calls.Add(1)
			if !strings.HasSuffix(args, " -q -t inf") || q.Timeout < time.Second || q.Timeout > 60*time.Second {
				t.Error("quiet execution must remain attached inside the bounded command window", q)
			}
			if q.StdoutLimit != 16384 || q.StderrLimit != 4096 {
				t.Error("unbounded Frida request", q)
			}
			if block != nil {
				select {
				case <-block:
				case <-ctx.Done():
					return ToolExecResult{ExitCode: -1}, ctx.Err()
				}
			}
			return ToolExecResult{Stdout: strings.Repeat("界", 6000), Stderr: strings.Repeat("x", 5000), ExitCode: 0}, nil
		}
		switch {
		case strings.Contains(args, "pidof frida-server"):
			return ToolExecResult{Stdout: "777"}, nil
		case strings.Contains(args, "pidof "+runtimeexp.Package):
			return ToolExecResult{Stdout: fmt.Sprint(pid.Load())}, nil
		case strings.Contains(args, "/cmdline"):
			return ToolExecResult{Stdout: runtimeexp.Package + "\x00"}, nil
		case strings.Contains(args, "id -u"):
			return ToolExecResult{Stdout: "10088"}, nil
		case strings.Contains(args, "stat -c %u:%i"):
			return ToolExecResult{Stdout: "10088:78"}, nil
		case strings.Contains(args, "pm path"):
			return ToolExecResult{Stdout: "package:/data/app/" + runtimeexp.Package + "-abc/base.apk"}, nil
		case strings.HasSuffix(args, "/stat"):
			return ToolExecResult{Stdout: fmt.Sprintf("%d (fixture) S %s%d", pid.Load(), strings.Repeat("0 ", 18), pid.Load()*100)}, nil
		case strings.Contains(args, "/boot_id"):
			return ToolExecResult{Stdout: "01234567-89ab-cdef-0123-456789abcdef"}, nil
		case strings.Contains(args, "sha256sum"):
			return ToolExecResult{Stdout: strings.Repeat("b", 64) + "  /data/app/" + runtimeexp.Package + "-abc/base.apk"}, nil
		case strings.Contains(args, "dumpsys package"):
			return ToolExecResult{Stdout: "versionCode=1 minSdk=26"}, nil
		default:
			return ToolExecResult{Stdout: "arm64-v8a"}, nil
		}
	}}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, &calls, &pid, cfg
}
func runtimeHostRequest(t *testing.T, s *Server) FridaRunRequest {
	t.Helper()
	process, install, err := s.runtimeIdentity(t.Context(), "dev", runtimeexp.Package)
	if err != nil {
		t.Fatal(err)
	}
	target := s.fridaRuns.fixtures["test-fixture"].Targets["local_display_branch"]
	script, err := runtimeexp.Script(target, json.RawMessage("true"))
	if err != nil {
		t.Fatal(err)
	}
	q := FridaRunRequest{ExecutionID: "execution-test", ExperimentID: "experiment-test", TaskID: "101", Package: runtimeexp.Package, ProcessIdentity: process, Installation: install, ScriptRelPath: "revlab/runtime-experiments/experiment-test/script.js", ScriptSHA256: runtimeexp.SHA(script), ApprovedSpecSHA256: strings.Repeat("d", 64), FixtureManifestID: "test-fixture", Kind: "return_override", Target: target, Value: json.RawMessage("true")}
	route := "/v1/workspace/upload?task_id=101&rel_path=" + q.ScriptRelPath + "&sha256=" + q.ScriptSHA256
	request := httptest.NewRequest("POST", route, bytes.NewReader(script))
	request.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	return q
}
func waitRuntimeHost(t *testing.T, s *Server, id string) FridaRunResult {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		rec, ok := s.readFridaRun("dev", id)
		if ok && !runtimeHostActiveForTest(rec.Result.State) {
			return rec.Result
		}
	}
	t.Fatal("Frida result did not settle")
	return FridaRunResult{}
}
func runtimeHostActiveForTest(s string) bool {
	return s == "preparing" || s == "running" || s == "stopping"
}
func TestFridaRunRESTMCPSharedLockJournalAndBounds(t *testing.T) {
	block := make(chan struct{})
	s, calls, pid, cfg := runtimeHostFixture(t, block)
	q := runtimeHostRequest(t, s)
	first, err := s.startFridaRun("dev", q, false)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := s.startFridaRun("dev", q, false)
	if err != nil || duplicate.ExecutionID != first.ExecutionID {
		t.Fatal(duplicate, err)
	}
	mismatch := q
	n := 2
	mismatch.TimeoutSec = &n
	if _, err = s.startFridaRun("dev", mismatch, false); err == nil {
		t.Fatal("different request accepted for same execution")
	}
	for end := time.Now().Add(time.Second); calls.Load() == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	raw, _ := json.Marshal(map[string]any{"device_id": "dev", "target": runtimeexp.Package, "task_id": "101", "script_rel_path": q.ScriptRelPath})
	legacy := s.toolFridaRun(t.Context(), raw)
	if !legacy.IsError || !strings.Contains(legacy.Content[0].Text, "unreconciled") {
		t.Fatal("MCP bypassed REST lock", legacy)
	}
	rec, _ := s.readFridaRun("dev", q.ExecutionID)
	if rec.Result.EventNo < 2 {
		t.Fatal("execution not journaled before run")
	}
	close(block)
	result := waitRuntimeHost(t, s, q.ExecutionID)
	if calls.Load() != 1 || len(result.Stdout) > 16384 || len(result.Stderr) > 4096 || result.StdoutBytes != 18000 || !result.StdoutTruncated || !result.StderrTruncated || result.ExitCode == nil || result.State != "completed" {
		t.Fatal(result, calls.Load())
	}
	s.Close()
	restarted, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if replay, err := restarted.startFridaRun("dev", q, false); err != nil || replay.ExecutionID != q.ExecutionID || calls.Load() != 1 {
		t.Fatal("journal replayed", replay, err)
	}
	pid.Store(124)
	if _, err = restarted.reconcileFridaRun(t.Context(), "dev", q.ExecutionID); err != nil {
		t.Fatal(err)
	}
}
func TestFridaRunStopAndRestartUnknown(t *testing.T) {
	block := make(chan struct{})
	s, calls, _, _ := runtimeHostFixture(t, block)
	q := runtimeHostRequest(t, s)
	if _, err := s.startFridaRun("dev", q, false); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Second); calls.Load() == 0 && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if _, err := s.stopFridaRun("other", q.ExecutionID); err == nil {
		t.Fatal("cross-device stop")
	}
	if _, err := s.stopFridaRun("dev", q.ExecutionID); err != nil {
		t.Fatal(err)
	}
	result := waitRuntimeHost(t, s, q.ExecutionID)
	if result.State != "cancelled" || calls.Load() != 1 {
		t.Fatal(result)
	}
	s.fridaRuns.mu.Lock()
	rec := s.fridaRuns.records[q.ExecutionID]
	rec.Result.State = "running"
	rec.Result.FinishedAt = nil
	if err := s.fridaRuns.persist(rec); err != nil {
		t.Fatal(err)
	}
	s.fridaRuns.mu.Unlock()
	cfg := s.Config()
	s.Close()
	next, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	unknown, _ := next.readFridaRun("dev", q.ExecutionID)
	if unknown.Result.State != "unknown" || unknown.Released {
		t.Fatal(unknown)
	}
}
func TestFridaRunTimeoutValidationAndImmutableUpload(t *testing.T) {
	s, _, _, _ := runtimeHostFixture(t, nil)
	q := runtimeHostRequest(t, s)
	for _, timeout := range []string{"0", "-1", "61", "1.2", "null"} {
		raw := fmt.Sprintf(`{"device_id":"dev","target":%q,"task_id":"101","script_rel_path":%q,"timeout_sec":%s}`, runtimeexp.Package, q.ScriptRelPath, timeout)
		if result := s.toolFridaRun(t.Context(), json.RawMessage(raw)); !result.IsError {
			t.Fatal("bad timeout accepted", timeout)
		}
	}
	data := []byte("different")
	request := httptest.NewRequest(http.MethodPost, "/v1/workspace/upload?task_id=101&rel_path="+q.ScriptRelPath+"&sha256="+runtimeexp.SHA(data), bytes.NewReader(data))
	request.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, request)
	if w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	if _, err := s.fridaScriptBytes(q); err != nil {
		t.Fatal("upload overwrote script", err)
	}
	raw, _ := json.Marshal(WorkspaceSyncRequest{TaskID: q.TaskID, RelPath: q.ScriptRelPath, ContentBase64: "ZGlmZmVyZW50"})
	syncRequest := httptest.NewRequest("POST", "/v1/workspace/sync", bytes.NewReader(raw))
	syncRequest.Header.Set("Authorization", "Bearer test-token")
	blocked := httptest.NewRecorder()
	s.Handler().ServeHTTP(blocked, syncRequest)
	if blocked.Code != 409 {
		t.Fatal("legacy sync bypassed immutable namespace", blocked.Code)
	}

}

// Identity replies for the legacy MCP transport's existing fake-tool tests.
func runtimeLegacyIdentityReply(q ToolExecRequest, pkg string, pid int) (ToolExecResult, bool) {
	if q.Binary != fakeADB {
		return ToolExecResult{}, false
	}
	args := strings.Join(q.Args, " ")
	out := ""
	switch {
	case strings.HasSuffix(args, "/cmdline"):
		out = pkg + "\x00"
	case strings.HasSuffix(args, "pidof "+pkg):
		out = fmt.Sprint(pid)
	case strings.HasSuffix(args, "run-as "+pkg+" id -u"):
		out = "10088"
	case strings.Contains(args, "stat -c %u:%i /proc/"):
		out = "10088:78"
	case strings.HasSuffix(args, "pm path "+pkg):
		out = "package:/data/app/" + pkg + "-abc/base.apk"
	case strings.HasSuffix(args, fmt.Sprintf("/proc/%d/stat", pid)):
		out = fmt.Sprintf("%d (fixture) S %s12345", pid, strings.Repeat("0 ", 18))
	case strings.HasSuffix(args, "/proc/sys/kernel/random/boot_id"):
		out = "01234567-89ab-cdef-0123-456789abcdef"
	case strings.HasSuffix(args, "sha256sum /data/app/"+pkg+"-abc/base.apk"):
		out = strings.Repeat("a", 64) + "  /data/app/" + pkg + "-abc/base.apk"
	default:
		return ToolExecResult{}, false
	}
	return ToolExecResult{Stdout: out}, true
}
