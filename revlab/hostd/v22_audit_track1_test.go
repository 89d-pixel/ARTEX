package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// ---------- P0-03: Debug Session Ownership Isolation & Permission Levels ----------

func TestP003DebugSessionOwnershipIsolationAndPermissionModes(t *testing.T) {
	srv, err := NewServer(Config{
		HostID:              "p003-host",
		Token:               "p003-token",
		WorkspaceRoot:       t.TempDir(),
		MaxDebugSessions:    8,
		DebugSessionIdleTTL: 5 * time.Minute,
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "p003-host", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"lldb"}},
				ToolPaths: map[string]string{"lldb": "/usr/bin/lldb"},
				ProbedAt:  time.Now().UTC(),
			}
		},
		DebugSessionFactory: func(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error) {
			return &mockDebugRunner{spec: spec}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	doReq := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer p003-token")
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Default permission_mode must be "observe" and ownership fields must be stored immutably.
	rec := doReq(http.MethodPost, "/v1/debug/sessions", `{
		"pid": 1111,
		"owner_target_id": "target-alpha",
		"owner_project_id": "proj-1",
		"owner_actor": "alice"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("create observe session = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var sessA DebugSessionCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sessA); err != nil {
		t.Fatalf("decode sessA: %v", err)
	}
	if sessA.PermissionMode != DebugPermissionObserve ||
		sessA.OwnerTargetID != "target-alpha" ||
		sessA.OwnerProjectID != "proj-1" ||
		sessA.OwnerActor != "alice" {
		t.Fatalf("unexpected sessA metadata: %+v", sessA)
	}

	// Create a second session for another target in explicit "control" mode via X-Revlab-* headers.
	rec = doReq(http.MethodPost, "/v1/debug/sessions", `{"pid":2222,"permission_mode":"control"}`, map[string]string{
		headerRevlabTargetID:  "target-beta",
		headerRevlabProjectID: "proj-2",
		headerRevlabActor:     "bob",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create control session = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var sessB DebugSessionCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sessB); err != nil {
		t.Fatalf("decode sessB: %v", err)
	}
	if sessB.PermissionMode != DebugPermissionControl ||
		sessB.OwnerTargetID != "target-beta" ||
		sessB.OwnerProjectID != "proj-2" ||
		sessB.OwnerActor != "bob" {
		t.Fatalf("unexpected sessB metadata: %+v", sessB)
	}

	// Invalid permission_mode -> 400.
	rec = doReq(http.MethodPost, "/v1/debug/sessions", `{"pid":3333,"permission_mode":"root"}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid permission_mode = %d, want 400", rec.Code)
	}

	// Conflicting header vs body ownership on create -> 403.
	rec = doReq(http.MethodPost, "/v1/debug/sessions", `{"pid":3333,"owner_target_id":"target-alpha"}`, map[string]string{
		headerRevlabTargetID: "target-beta",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("conflicting create headers/body = %d, want 403", rec.Code)
	}

	// 2. GET /v1/debug/sessions supports filtering by owner_target_id, owner_project_id, owner_actor.
	for _, tc := range []struct {
		query  string
		wantID string
	}{
		{"?owner_target_id=target-alpha", sessA.SessionID},
		{"?owner_project_id=proj-2", sessB.SessionID},
		{"?owner_actor=alice", sessA.SessionID},
		{"?owner_target_id=target-beta&owner_project_id=proj-2&owner_actor=bob", sessB.SessionID},
	} {
		rec = doReq(http.MethodGet, "/v1/debug/sessions"+tc.query, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s = %d, want 200", tc.query, rec.Code)
		}
		var list DebugSessionListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if list.Count != 1 || list.Sessions[0].SessionID != tc.wantID {
			t.Fatalf("list %s = %+v, want single session %s", tc.query, list.Sessions, tc.wantID)
		}
	}

	// 3. Cross-owner Exec & Delete MUST return 403 Forbidden (headers, body, or omitted headers).
	aliceHeaders := map[string]string{
		headerRevlabTargetID:  "target-alpha",
		headerRevlabProjectID: "proj-1",
		headerRevlabActor:     "alice",
	}
	bobHeaders := map[string]string{
		headerRevlabTargetID:  "target-beta",
		headerRevlabProjectID: "proj-2",
		headerRevlabActor:     "bob",
	}

	// Bob tries to exec on Alice's session -> 403.
	rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessA.SessionID+"/exec", `{"command":"bt"}`, bobHeaders)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner exec (headers) = %d (%s), want 403", rec.Code, rec.Body.String())
	}
	// Body ownership mismatch -> 403.
	rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessA.SessionID+"/exec", `{
		"command": "bt",
		"owner_target_id": "target-beta",
		"owner_project_id": "proj-1",
		"owner_actor": "alice"
	}`, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner exec (body) = %d (%s), want 403", rec.Code, rec.Body.String())
	}
	// Missing ownership headers on an owned session -> 403 (no bypass by omission).
	rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessA.SessionID+"/exec", `{"command":"bt"}`, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing ownership on owned session exec = %d (%s), want 403", rec.Code, rec.Body.String())
	}
	// Bob tries to delete Alice's session -> 403.
	rec = doReq(http.MethodDelete, "/v1/debug/sessions/"+sessA.SessionID, "", bobHeaders)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-owner delete = %d (%s), want 403", rec.Code, rec.Body.String())
	}
	// Omitted headers delete on Alice's session -> 403.
	rec = doReq(http.MethodDelete, "/v1/debug/sessions/"+sessA.SessionID, "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unscoped delete on owned session = %d (%s), want 403", rec.Code, rec.Body.String())
	}

	// 4. Observe mode: pure read-only commands allowed; control commands forbidden (403).
	observeAllowed := []string{
		"bt",
		"register read",
		"memory read -c 16 0x1000",
		"disassemble -n main",
		"image list",
		"image lookup -a 0x1000",
		"frame variable",
		"watchpoint list",
		"breakpoint list",
	}
	for _, cmd := range observeAllowed {
		rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessA.SessionID+"/exec", fmt.Sprintf(`{"command":%q}`, cmd), aliceHeaders)
		if rec.Code != http.StatusOK {
			t.Fatalf("observe allowed cmd %q = %d (%s), want 200", cmd, rec.Code, rec.Body.String())
		}
	}

	observeForbidden := []string{
		"continue",
		"c",
		"stepi",
		"si",
		"nexti",
		"ni",
		"breakpoint set -n main",
		"b main",
		"watchpoint set expression -w write -s 4 -- 0x1000",
	}
	for _, cmd := range observeForbidden {
		rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessA.SessionID+"/exec", fmt.Sprintf(`{"command":%q}`, cmd), aliceHeaders)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("observe forbidden cmd %q = %d (%s), want 403", cmd, rec.Code, rec.Body.String())
		}
	}

	// 5. Control mode: stepping/breakpoints/watchpoints allowed for owner; shell/memory write still 400!
	for _, cmd := range []string{
		"continue",
		"stepi",
		"nexti",
		"breakpoint set -n main",
		"watchpoint set expression -w write -s 4 -- 0x1000",
	} {
		rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessB.SessionID+"/exec", fmt.Sprintf(`{"command":%q}`, cmd), bobHeaders)
		if rec.Code != http.StatusOK {
			t.Fatalf("control allowed cmd %q = %d (%s), want 200", cmd, rec.Code, rec.Body.String())
		}
	}
	for _, bad := range []string{"platform shell id", "memory write 0x1000 0x90", "register write x0 0"} {
		rec = doReq(http.MethodPost, "/v1/debug/sessions/"+sessB.SessionID+"/exec", fmt.Sprintf(`{"command":%q}`, bad), bobHeaders)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("control forbidden cmd %q = %d (%s), want 400", bad, rec.Code, rec.Body.String())
		}
	}

	// 6. CDB observe vs control policy check.
	for _, ro := range []string{"k", "r", "db 0x1000 L8", "u 0x1000", "lm", "dv", "bl"} {
		if err := ValidateCDBCommandForMode(ro, DebugPermissionObserve); err != nil {
			t.Fatalf("CDB observe cmd %q rejected: %v", ro, err)
		}
	}
	for _, ctrl := range []string{"g", "p", "t", "bp 0x1000", "ba w4 0x1000"} {
		if err := ValidateCDBCommandForMode(ctrl, DebugPermissionObserve); !errors.Is(err, errDebugPermissionDenied) {
			t.Fatalf("CDB control cmd %q in observe mode err = %v, want errDebugPermissionDenied", ctrl, err)
		}
		if err := ValidateCDBCommandForMode(ctrl, DebugPermissionControl); err != nil {
			t.Fatalf("CDB control cmd %q in control mode rejected: %v", ctrl, err)
		}
	}

	// 7. Legitimate owner delete succeeds.
	rec = doReq(http.MethodDelete, "/v1/debug/sessions/"+sessA.SessionID, "", aliceHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner delete alice = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodDelete, "/v1/debug/sessions/"+sessB.SessionID, "", bobHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner delete bob = %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

// ---------- P1-08: Debug Session Timeout Desync Recovery & Non-Blocking Scanner ----------

type blockingTimeoutRunner struct {
	closed atomic.Bool
}

func (r *blockingTimeoutRunner) InitialOutput() string { return "ready" }
func (r *blockingTimeoutRunner) Exec(ctx context.Context, command string) (string, bool, error) {
	<-ctx.Done()
	return "partial-stale-output", false, ctx.Err()
}
func (r *blockingTimeoutRunner) Close() error {
	r.closed.Store(true)
	return nil
}

func TestP108DebugSessionTimeoutDesyncKillsSessionAndNonBlockingScanner(t *testing.T) {
	runner := &blockingTimeoutRunner{}
	mgr := NewDebugSessionManager(4, time.Hour, func(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error) {
		return runner, nil
	})
	defer mgr.CloseAll()

	info, err := mgr.Create(context.Background(), DebugSessionSpec{Backend: "lldb", PID: 9001})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	execCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_, execErr := mgr.Exec(execCtx, info.SessionID, "bt")
	if execErr == nil {
		t.Fatalf("expected timeout error, got nil")
	}
	if !errors.Is(execErr, context.DeadlineExceeded) || !errors.Is(execErr, errDebugSessionDesynced) {
		t.Fatalf("unexpected timeout err: %v (want DeadlineExceeded + errDebugSessionDesynced)", execErr)
	}
	if !strings.Contains(execErr.Error(), "desync") {
		t.Fatalf("timeout error should mention desync/termination, got: %v", execErr)
	}
	if !runner.closed.Load() {
		t.Fatalf("expected underlying runner.Close() to be called immediately on timeout")
	}
	if active := mgr.List(); len(active) != 0 {
		t.Fatalf("expected timed-out session to be removed from active sessions, got %d", len(active))
	}
	// Follow-up Exec must fail with not found (never reuse desynced stream).
	if _, err := mgr.Exec(context.Background(), info.SessionID, "bt"); !errors.Is(err, errDebugSessionNotFound) {
		t.Fatalf("exec after timeout = %v, want errDebugSessionNotFound", err)
	}

	// Verify scanLinesToChannel never blocks when output channel is full and stopCh closes.
	pr, pw := io.Pipe()
	ch := make(chan string, 1) // tiny buffer intentionally filled immediately
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	scanFinished := make(chan struct{})

	go func() {
		defer close(scanFinished)
		scanLinesToChannel(pr, ch, stopCh, doneCh)
	}()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; i < 100; i++ {
			if _, wErr := fmt.Fprintf(pw, "line-%d\n", i); wErr != nil {
				return
			}
		}
		_ = pw.Close()
	}()

	// Wait until buffer is filled and scanner is blocked trying to send line-1.
	time.Sleep(25 * time.Millisecond)
	close(stopCh)
	_ = pr.Close()

	select {
	case <-scanFinished:
	case <-time.After(1 * time.Second):
		t.Fatalf("scanLinesToChannel leaked/blocked after stopCh closed with full channel")
	}
	<-writerDone
}

// ---------- P1-09: Frida Backtrace Sampling Separated from Cumulative Hit Count ----------

func TestP109FridaBacktraceSamplingAndCallerCounts(t *testing.T) {
	// Verify embedded Frida agent script contains sampling + per-caller counters + confidence.
	for _, want := range []string{
		"MAX_BACKTRACE_SAMPLES_PER_KEY",
		"MAX_CALLER_BUCKETS_PER_KEY",
		"shouldSampleBacktrace",
		"sample_count",
		"caller_counts",
		"backtrace_confidence",
		"Backtracer.ACCURATE",
		"Backtracer.FUZZY",
		"stack_frames",
	} {
		if !strings.Contains(fridaTracePythonScript, want) {
			t.Fatalf("fridaTracePythonScript missing %q", want)
		}
	}

	// Verify HTTP trace endpoint preserves & normalizes SampleCount, CallerCounts, BacktraceConfidence.
	srv, err := NewServer(Config{
		HostID:        "p109-host",
		Token:         "p109-tok",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "p109-host", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"adb", "frida"}},
				ToolPaths:     map[string]string{"adb": "/usr/bin/adb", "frida_python": "/opt/venv/bin/python3"},
				PythonPath:    "/opt/venv/bin/python3",
				PythonModules: map[string]bool{"frida": true},
				ProbedAt:      time.Now().UTC(),
			}
		},
		CommandRunner: func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if req.Binary == "/opt/venv/bin/python3" {
				if len(req.Args) >= 2 && req.Args[1] == fridaVersionPyOneLiner {
					return ToolExecResult{ExitCode: 0, Stdout: "16.5.9\n"}, nil
				}
				return ToolExecResult{
					ExitCode: 0,
					Stdout: `{
						"ok": true,
						"hooked_count": 1,
						"java_hooked_count": 0,
						"java_bridge_ready": true,
						"hits": [
							{
								"node_id": "native:libcrypto.so!hash_buf",
								"name": "libcrypto.so!hash_buf",
								"hit_count": 120,
								"sample_count": 64,
								"caller_counts": {
									"libapp.so+0x1200": 40,
									"libapp.so+0x2400": 24
								},
								"backtrace_confidence": "exact",
								"caller_id": "libapp.so+0x1200",
								"caller_addr": "0x7f10001200",
								"stack_frames": ["libapp.so+0x1200", "libart.so+0x5500"]
							}
						]
					}`,
				}, nil
			}
			// Mock adb calls.
			joined := strings.Join(req.Args, " ")
			switch {
			case strings.Contains(joined, "ro.product.cpu.abi"):
				return ToolExecResult{ExitCode: 0, Stdout: "arm64-v8a\n"}, nil
			case strings.Contains(joined, "pidof"):
				return ToolExecResult{ExitCode: 0, Stdout: "5555\n"}, nil
			case strings.Contains(joined, "readlink"):
				return ToolExecResult{ExitCode: 0, Stdout: "/data/local/tmp/frida-server\n"}, nil
			default:
				return ToolExecResult{ExitCode: 0, Stdout: "ok\n"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/devices/emulator-5554/frida/trace", strings.NewReader(`{
		"package": "com.example.demo",
		"duration_sec": 3,
		"capture_backtrace": true,
		"targets": [{"node_id":"native:libcrypto.so!hash_buf","name":"libcrypto.so!hash_buf","lang":"native"}]
	}`))
	req.Header.Set("Authorization", "Bearer p109-tok")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("frida trace = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var resp FridaTraceResult
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode trace resp: %v", err)
	}
	if len(resp.Hits) != 1 {
		t.Fatalf("expected 1 hit, got %+v", resp.Hits)
	}
	hit := resp.Hits[0]
	if hit.HitCount != 120 || hit.SampleCount != 64 || hit.BacktraceConfidence != "exact" {
		t.Fatalf("unexpected hit sampling fields: %+v", hit)
	}
	if hit.CallerCounts["libapp.so+0x1200"] != 40 || hit.CallerCounts["libapp.so+0x2400"] != 24 {
		t.Fatalf("unexpected caller_counts: %+v", hit.CallerCounts)
	}
	if len(hit.StackFrames) != 2 {
		t.Fatalf("expected sample stack_frames preserved, got %+v", hit.StackFrames)
	}
}

// ---------- P1-11: Live Memory Process Resolution Priority & Real Identity ----------

func TestP111LiveMemoryProcessPriorityAndResolvedIdentity(t *testing.T) {
	var adbCalls []string
	var lastPayload liveMemoryScriptPayload
	var scriptReply string

	srv, err := NewServer(Config{
		HostID:        "p111-host",
		Token:         "p111-tok",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "p111-host", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"adb", "frida"}},
				ToolPaths:     map[string]string{"adb": "/usr/bin/adb", "frida_python": "/opt/venv/bin/python3"},
				PythonPath:    "/opt/venv/bin/python3",
				PythonModules: map[string]bool{"frida": true},
				ProbedAt:      time.Now().UTC(),
			}
		},
		CommandRunner: func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if req.Binary == "/opt/venv/bin/python3" {
				lastPayload = liveMemoryScriptPayload{}
				_ = json.Unmarshal(req.Stdin, &lastPayload)
				return ToolExecResult{ExitCode: 0, Stdout: scriptReply}, nil
			}
			joined := strings.Join(req.Args, " ")
			adbCalls = append(adbCalls, joined)
			switch {
			case strings.Contains(joined, "ro.product.cpu.abi"):
				return ToolExecResult{ExitCode: 0, Stdout: "arm64-v8a\n"}, nil
			case strings.Contains(joined, "pidof frida-server"):
				return ToolExecResult{ExitCode: 0, Stdout: "888\n"}, nil
			case strings.Contains(joined, "pidof com.default.pkg"):
				return ToolExecResult{ExitCode: 0, Stdout: "9999\n"}, nil
			case strings.Contains(joined, "readlink"):
				return ToolExecResult{ExitCode: 0, Stdout: "/data/local/tmp/frida-server\n"}, nil
			default:
				return ToolExecResult{ExitCode: 0, Stdout: "ok\n"}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Case 1: pid + process_name + package_name -> PID MUST win, package_name MUST NOT be resolved.
	adbCalls = nil
	scriptReply = `{"ok":true,"resolved_pid":4321,"resolved_process":"real_worker","resolved_address":"0x70001000","size":4,"hex":"deadbeef"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/emulator-5554/memory/read", strings.NewReader(`{
		"pid": 4321,
		"process_name": "other_proc",
		"package_name": "com.default.pkg",
		"address": "0x70001000",
		"size": 4
	}`))
	req.Header.Set("Authorization", "Bearer p111-tok")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("case 1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lastPayload.PID != 4321 || lastPayload.ProcessName != "" || lastPayload.PackageName != "" {
		t.Fatalf("case 1 payload priority violated: %+v", lastPayload)
	}
	for _, call := range adbCalls {
		if strings.Contains(call, "com.default.pkg") {
			t.Fatalf("case 1 should NOT resolve package_name when pid is explicit, got adb call: %s", call)
		}
	}
	var resp1 LiveMemoryReadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp1); err != nil {
		t.Fatal(err)
	}
	if resp1.ResolvedPID != 4321 || resp1.ResolvedProcess != "real_worker" || resp1.Process != "real_worker" {
		t.Fatalf("case 1 resolved identity mismatch: %+v", resp1)
	}

	// Case 2: process_name + package_name (no pid) -> process_name MUST win, package_name MUST NOT override.
	adbCalls = nil
	scriptReply = `{"ok":true,"resolved_pid":7777,"resolved_process":"native_daemon","resolved_address":"0x70002000","size":4,"hex":"cafebabe"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/devices/emulator-5554/memory/read", strings.NewReader(`{
		"process_name": "native_daemon",
		"package_name": "com.default.pkg",
		"address": "0x70002000",
		"size": 4
	}`))
	req.Header.Set("Authorization", "Bearer p111-tok")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("case 2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lastPayload.PID != 0 || lastPayload.ProcessName != "native_daemon" || lastPayload.PackageName != "" {
		t.Fatalf("case 2 payload priority violated: %+v", lastPayload)
	}
	for _, call := range adbCalls {
		if strings.Contains(call, "com.default.pkg") {
			t.Fatalf("case 2 should NOT resolve package_name when process_name is explicit, got adb call: %s", call)
		}
	}
	var resp2 LiveMemoryReadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2.ResolvedPID != 7777 || resp2.ResolvedProcess != "native_daemon" || resp2.Process != "native_daemon" {
		t.Fatalf("case 2 resolved identity mismatch: %+v", resp2)
	}

	// Case 3: Verify Python resolve_target directly enforces pid > process_name > package_name.
	if pyBin, err := exec.LookPath("python3"); err == nil {
		testPy := `
import sys, types
fake_frida = types.ModuleType("frida")
sys.modules["frida"] = fake_frida
ns = {}
exec(sys.stdin.read(), ns)

class Proc:
    def __init__(self, pid, name):
        self.pid = pid
        self.name = name

class Dev:
    def enumerate_processes(self):
        return [Proc(101, "pkg.default"), Proc(202, "explicit.proc"), Proc(303, "explicit.pid")]

dev = Dev()
assert ns["resolve_target"](dev, {"pid": 303, "process_name": "explicit.proc", "package_name": "pkg.default"}) == (303, 303, "explicit.pid")
assert ns["resolve_target"](dev, {"pid": 0, "process_name": "explicit.proc", "package_name": "pkg.default"}) == (202, 202, "explicit.proc")
assert ns["resolve_target"](dev, {"pid": 0, "process_name": "", "package_name": "pkg.default"}) == (101, 101, "pkg.default")
print("OK")
`
		cmd := exec.Command(pyBin, "-c", testPy)
		cmd.Stdin = strings.NewReader(liveMemoryReadPythonScript)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil || !strings.Contains(string(out), "OK") {
			t.Fatalf("python resolve_target priority test failed: %v\n%s", runErr, string(out))
		}
	}
}

// ---------- P1-12 & P2-04: Decompiler Cache Manifest, Per-Run Export Isolation & Reclaimable Lock Table ----------

func TestP112GhidraManifestRebuildOnSameContentDifferentFilenameAndStaleExportGuard(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	identicalContent := []byte("\x7fELF\x02\x01\x01\x00same-content-different-name")
	if err := os.WriteFile(filepath.Join(sampleDir, "alpha.so"), identicalContent, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "beta.so"), identicalContent, 0o640); err != nil {
		t.Fatal(err)
	}
	ghidraBin := configTestBinary(t, t.TempDir(), "analyzeHeadless")

	var calls []ToolExecRequest
	skipWritingExport := false
	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"ghidra"}},
				ToolPaths: map[string]string{"ghidra": ghidraBin},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			calls = append(calls, req)
			if len(req.Args) >= 2 && slices.Contains(req.Args, "-import") {
				_ = os.WriteFile(filepath.Join(req.Args[0], req.Args[1]+".gpr"), []byte("GPR"), 0o600)
			}
			if !skipWritingExport {
				for _, kv := range req.Env {
					if outPath, ok := strings.CutPrefix(kv, "REVLAB_GHIDRA_OUT="); ok {
						_ = os.WriteFile(outPath, []byte(`{"program":"ok","call_index":`+fmt.Sprintf("%d", len(calls))+`}`), 0o600)
					}
				}
			}
			return ToolExecResult{ExitCode: 0, Stdout: "ok"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Call 1: import alpha.so -> writes manifest.json with imported_filename="alpha.so".
	res1 := srv.toolGhidraAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"alpha.so"}`))
	if res1.IsError {
		t.Fatalf("call 1 failed: %s", res1.Content[0].Text)
	}
	var out1 map[string]any
	_ = json.Unmarshal([]byte(res1.Content[0].Text), &out1)
	cacheDirAbs := filepath.Join(ws, filepath.FromSlash(out1["cache_dir"].(string)))
	manifest1, err := readDecompilerManifest(cacheDirAbs)
	if err != nil {
		t.Fatalf("read manifest1: %v", err)
	}
	if manifest1.ImportedFilename != "alpha.so" || manifest1.SHA256 == "" || manifest1.ScriptHash == "" || manifest1.ToolVersion == "" {
		t.Fatalf("incomplete manifest1: %+v", manifest1)
	}

	// Call 2: analyze beta.so (IDENTICAL SHA256, different filename!)
	// Must detect filename conflict via manifest.json, rebuild clean cache dir, and run -import beta.so!
	res2 := srv.toolGhidraAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"beta.so"}`))
	if res2.IsError {
		t.Fatalf("call 2 failed: %s", res2.Content[0].Text)
	}
	var out2 map[string]any
	_ = json.Unmarshal([]byte(res2.Content[0].Text), &out2)
	if out2["cache_hit"] != false || out2["cache_rebuilt"] != true {
		t.Fatalf("expected cache_hit=false & cache_rebuilt=true for different filename, got %+v", out2)
	}
	if !slices.Contains(calls[1].Args, "-import") || slices.Contains(calls[1].Args, "-process") {
		t.Fatalf("call 2 should rebuild and -import beta.so, got args: %v", calls[1].Args)
	}
	manifest2, err := readDecompilerManifest(cacheDirAbs)
	if err != nil {
		t.Fatalf("read manifest2: %v", err)
	}
	if manifest2.ImportedFilename != "beta.so" {
		t.Fatalf("manifest2.ImportedFilename = %q, want beta.so", manifest2.ImportedFilename)
	}

	// Call 3: simulate Ghidra failing to generate the new export-<runID>.json.
	// Pre-plant a stale export.json & previous export-<oldRunID>.json; MUST NOT be read!
	_ = os.WriteFile(filepath.Join(cacheDirAbs, "ghidra_export.json"), []byte(`{"stale":true}`), 0o600)
	_ = os.WriteFile(filepath.Join(cacheDirAbs, "export.json"), []byte(`{"stale":true}`), 0o600)
	skipWritingExport = true
	res3 := srv.toolGhidraAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"beta.so"}`))
	if res3.IsError {
		t.Fatalf("call 3 failed: %s", res3.Content[0].Text)
	}
	var out3 map[string]any
	_ = json.Unmarshal([]byte(res3.Content[0].Text), &out3)
	if out3["cache_hit"] != true {
		t.Fatalf("call 3 should hit cache for matching beta.so manifest, got %v", out3["cache_hit"])
	}
	if out3["export_missing"] != true || out3["export"] != nil {
		t.Fatalf("call 3 must NOT read stale export files, got export_missing=%v export=%v", out3["export_missing"], out3["export"])
	}
	if srv.cacheLockCount() != 0 {
		t.Fatalf("expected cacheLocks to reclaim all idle entries, got %d", srv.cacheLockCount())
	}
}

func TestP112IDAManifestInvalidationOnScriptChangeAndP204ReclaimableCacheLocks(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "sample.so"), []byte("\x7fELF\x02\x01\x01\x00ida-manifest-test"), 0o640); err != nil {
		t.Fatal(err)
	}
	scriptFile := filepath.Join(sampleDir, "custom.py")
	if err := os.WriteFile(scriptFile, []byte("# version 1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	idaBin := configTestBinary(t, t.TempDir(), "idat")

	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"ida"}},
				ToolPaths: map[string]string{"ida": idaBin},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			for _, arg := range req.Args {
				if idb, ok := strings.CutPrefix(arg, "-o"); ok {
					_ = os.WriteFile(idb, []byte("IDB"), 0o600)
				}
			}
			for _, kv := range req.Env {
				if outPath, ok := strings.CutPrefix(kv, "REVLAB_IDA_OUT="); ok {
					_ = os.WriteFile(outPath, []byte(`{"ok":true}`), 0o600)
				}
			}
			return ToolExecResult{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Run 1 with script v1 -> cache miss.
	r1 := srv.toolIDAAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"sample.so","script":"custom.py"}`))
	var o1 map[string]any
	_ = json.Unmarshal([]byte(r1.Content[0].Text), &o1)
	if o1["cache_hit"] != false {
		t.Fatalf("run 1 cache_hit = %v, want false", o1["cache_hit"])
	}

	// Mutate custom.py -> script_hash changes -> must rebuild cache!
	if err := os.WriteFile(scriptFile, []byte("# version 2 changed!\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	r2 := srv.toolIDAAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"sample.so","script":"custom.py"}`))
	var o2 map[string]any
	_ = json.Unmarshal([]byte(r2.Content[0].Text), &o2)
	if o2["cache_hit"] != false || o2["cache_rebuilt"] != true {
		t.Fatalf("run 2 after script change should rebuild cache, got %+v", o2)
	}

	// P2-04: Concurrency + reclamation test for cacheLocks under -race.
	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		key := fmt.Sprintf("key-%d", i%4)
		wg.Add(1)
		go func(k string) {
			defer wg.Done()
			unlock := srv.lockCacheKey(k)
			defer unlock()
			// Double unlock must be safe (no refcount underflow).
			if k == "key-0" {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(2 * time.Millisecond)
				active.Add(-1)
			}
			unlock()
		}(key)
	}
	wg.Wait()
	if maxActive.Load() > 1 {
		t.Fatalf("lockCacheKey failed mutual exclusion on key-0: maxActive=%d", maxActive.Load())
	}
	if got := srv.cacheLockCount(); got != 0 {
		t.Fatalf("cacheLocks leaked %d entries after all unlocks, want 0", got)
	}
}

// ---------- P1-13: Unicorn Loader Address Modes, Arch/Endianness Checks & Real Segment Permissions ----------

func TestP113UnicornArchEndianValidationAddressModeAndSegmentPerms(t *testing.T) {
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	if err := exec.Command(pyBin, "-c", "import unicorn").Run(); err != nil {
		t.Skip("unicorn python module not installed")
	}

	scriptPath := filepath.Join("assets", "unicorn_runner.py")
	pyTest := `
import importlib.util, json, struct, subprocess, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("unicorn_runner", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

def build_elf64(e_machine, ei_data, segs, entry_va, e_type=2):
    endian = "<" if ei_data == 1 else ">"
    ehdr_sz, phdr_sz = 64, 56
    ident = b"\x7fELF" + bytes([2, ei_data, 1, 0]) + bytes(8)
    max_end = 0x1000
    for s in segs:
        max_end = max(max_end, s["file_off"] + len(s["data"]))
    blob = bytearray(max_end + 0x100)
    ehdr = struct.pack(
        endian + "16sHHIQQQIHHHHHH",
        ident, e_type, e_machine, 1, entry_va, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, len(segs), 0, 0, 0,
    )
    blob[0:64] = ehdr
    for idx, s in enumerate(segs):
        ph = struct.pack(
            endian + "IIQQQQQQ",
            1, s["flags"], s["file_off"], s["vaddr"], s["vaddr"],
            len(s["data"]), s.get("memsz", len(s["data"])), 0x1000,
        )
        off = ehdr_sz + idx * phdr_sz
        blob[off:off+phdr_sz] = ph
        blob[s["file_off"]:s["file_off"]+len(s["data"])] = s["data"]
    return bytes(blob)

def build_elf32(e_machine, ei_data, segs, entry_va):
    endian = "<" if ei_data == 1 else ">"
    ehdr_sz, phdr_sz = 52, 32
    ident = b"\x7fELF" + bytes([1, ei_data, 1, 0]) + bytes(8)
    max_end = 0x1000
    for s in segs:
        max_end = max(max_end, s["file_off"] + len(s["data"]))
    blob = bytearray(max_end + 0x100)
    ehdr = struct.pack(
        endian + "16sHHIIIIIHHHHHH",
        ident, 2, e_machine, 1, entry_va, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, len(segs), 0, 0, 0,
    )
    blob[0:52] = ehdr
    for idx, s in enumerate(segs):
        ph = struct.pack(
            endian + "IIIIIIII",
            1, s["file_off"], s["vaddr"], s["vaddr"],
            len(s["data"]), s.get("memsz", len(s["data"])), s["flags"], 0x1000,
        )
        off = ehdr_sz + idx * phdr_sz
        blob[off:off+phdr_sz] = ph
        blob[s["file_off"]:s["file_off"]+len(s["data"])] = s["data"]
    return bytes(blob)

def build_pe64(machine, sections, entry_rva=0x1000, image_base=0x140000000):
    pe_off = 0x80
    opt_size = 0xF0
    sec_off = pe_off + 24 + opt_size
    max_end = 0x400
    for s in sections:
        max_end = max(max_end, s["raw_ptr"] + len(s["data"]))
    blob = bytearray(max_end + 0x200)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, pe_off)
    blob[pe_off:pe_off+4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", blob, pe_off + 4, machine, len(sections), 0, 0, 0, opt_size, 0x22)
    opt_off = pe_off + 24
    struct.pack_into("<H", blob, opt_off, 0x20B)  # PE32+
    struct.pack_into("<I", blob, opt_off + 16, entry_rva)
    struct.pack_into("<Q", blob, opt_off + 24, image_base)
    struct.pack_into("<I", blob, opt_off + 60, 0x200)
    for idx, s in enumerate(sections):
        off = sec_off + idx * 40
        name_b = s["name"].encode("ascii")[:8].ljust(8, b"\x00")
        blob[off:off+8] = name_b
        struct.pack_into(
            "<IIIIIIHHI", blob, off + 8,
            s.get("vsize", len(s["data"])), s["rva"], len(s["data"]), s["raw_ptr"],
            0, 0, 0, 0, s["chars"],
        )
        blob[s["raw_ptr"]:s["raw_ptr"]+len(s["data"])] = s["data"]
    return bytes(blob)

# 1. ELF64 x86_64: .text (R|X) at 0x401000 (file_off 0x1000) + .rodata (R) at 0x402000 (file_off 0x2000)
# mov eax, [rip + 0xffa]; ret -> reads 0x402000
elf_read_ro = build_elf64(62, 1, [
    {"vaddr": 0x401000, "file_off": 0x1000, "flags": 5, "data": bytes.fromhex("8b05fa0f0000c3")},
    {"vaddr": 0x402000, "file_off": 0x2000, "flags": 4, "data": struct.pack("<I", 0x11223344)},
], entry_va=0x401000)

# Test address_mode: auto -> va, explicit va, explicit rva, explicit file_offset
r_auto = mod.emulate_snippet(elf_read_ro, arch="x86_64", entry_offset=0x401000, address_mode="auto")
assert not r_auto["fault"] and r_auto["return_value"] == 0x11223344 and r_auto["resolved_address_mode"] == "va", r_auto

r_va = mod.emulate_snippet(elf_read_ro, arch="x86_64", entry_offset=0x401000, address_mode="va")
assert not r_va["fault"] and r_va["return_value"] == 0x11223344 and r_va["resolved_address_mode"] == "va", r_va

r_rva = mod.emulate_snippet(elf_read_ro, arch="x86_64", entry_offset=0x0, address_mode="rva")
assert not r_rva["fault"] and r_rva["resolved_address_mode"] == "rva", r_rva

# ELF PIE (ET_DYN) with RVA 0x1000 -> bias 0x400000 + 0x1000 = 0x401000, file_offset 0x500
elf_pie = build_elf64(62, 1, [
    {"vaddr": 0x1000, "file_off": 0x500, "flags": 5, "data": bytes.fromhex("b82a000000c3")},  # mov eax, 42; ret
], entry_va=0x1000, e_type=3)
r_pie_rva = mod.emulate_snippet(elf_pie, arch="x86_64", entry_offset=0x1000, address_mode="rva")
assert not r_pie_rva["fault"] and r_pie_rva["return_value"] == 42 and r_pie_rva["resolved_address_mode"] == "rva", r_pie_rva
r_pie_fo = mod.emulate_snippet(elf_pie, arch="x86_64", entry_offset=0x500, address_mode="file_offset")
assert not r_pie_fo["fault"] and r_pie_fo["return_value"] == 42 and r_pie_fo["resolved_address_mode"] == "file_offset", r_pie_fo
try:
    mod.emulate_snippet(elf_pie, arch="x86_64", entry_offset=0x500, address_mode="va")
    raise AssertionError("expected ADDRESS_RESOLUTION_ERROR for file_offset passed in va mode")
except mod.UnicornValidationError as e:
    assert e.code == "ADDRESS_RESOLUTION_ERROR", e.to_dict()

# 2. Arch / Endianness / ABI cross-validation conflicts -> UnicornValidationError!
try:
    mod.emulate_snippet(elf_read_ro, arch="arm64")
    raise AssertionError("expected ARCH_MISMATCH for x86_64 ELF run as arm64")
except mod.UnicornValidationError as e:
    assert e.code == "ARCH_MISMATCH", e.to_dict()

try:
    mod.emulate_snippet(elf_read_ro, arch="x86_64", abi="win64")
    raise AssertionError("expected ABI_MISMATCH for ELF run with explicit win64 ABI")
except mod.UnicornValidationError as e:
    assert e.code == "ABI_MISMATCH", e.to_dict()

# ELF32 MIPS Big-Endian (e_machine=8, EI_DATA=2) requested as mipsel -> ENDIAN_MISMATCH
elf_mips_be = build_elf32(8, 2, [
    {"vaddr": 0x401000, "file_off": 0x1000, "flags": 5, "data": bytes.fromhex("0085102103e0000800000000")},
], entry_va=0x401000)
r_mips_ok = mod.emulate_snippet(elf_mips_be, arch="mips", regs_in={"arg0": 3, "arg1": 4})
assert not r_mips_ok["fault"] and r_mips_ok["return_value"] == 7, r_mips_ok
try:
    mod.emulate_snippet(elf_mips_be, arch="mipsel")
    raise AssertionError("expected ENDIAN_MISMATCH for MIPS BE ELF run as mipsel")
except mod.UnicornValidationError as e:
    assert e.code == "ENDIAN_MISMATCH", e.to_dict()

# 3. Real ELF segment permissions: writing to .rodata (PF_R only) MUST fault with WRITE_PROT!
# mov dword ptr [rip + 0xff6], 0x99; ret  (writes to 0x402000 from 0x401000: c7 05 f6 0f 00 00 99 00 00 00 c3)
elf_write_ro = build_elf64(62, 1, [
    {"vaddr": 0x401000, "file_off": 0x1000, "flags": 5, "data": bytes.fromhex("c705f60f000099000000c3")},
    {"vaddr": 0x402000, "file_off": 0x2000, "flags": 4, "data": struct.pack("<I", 0)},
], entry_va=0x401000)
r_wprot = mod.emulate_snippet(elf_write_ro, arch="x86_64")
assert r_wprot["fault"] and r_wprot["fault_diagnostic"]["access_type"] == "WRITE_PROT", r_wprot

# Executing .rodata (PF_R only, no PF_X) MUST fault with FETCH_PROT!
r_fprot = mod.emulate_snippet(elf_write_ro, arch="x86_64", entry_offset=0x402000, address_mode="va")
assert r_fprot["fault"] and r_fprot["fault_diagnostic"]["access_type"] == "FETCH_PROT", r_fprot

# 4. Page-aligned overlapping segments take permission UNION on shared page, without leaking exec to next page!
# Seg1: 0x401000..0x401100 R|X; Seg2: 0x401800..0x402200 R|W
# Shared page 0x401000..0x402000 -> rwx; second page 0x402000..0x403000 -> rw-
elf_overlap = build_elf64(62, 1, [
    {"vaddr": 0x401000, "file_off": 0x1000, "flags": 5, "data": bytes.fromhex("c705fa07000037130000b801000000c3")},
    {"vaddr": 0x401800, "file_off": 0x1800, "flags": 6, "memsz": 0xA00, "data": b"\x00" * 0x10},
], entry_va=0x401000)
r_ov = mod.emulate_snippet(elf_overlap, arch="x86_64")
assert not r_ov["fault"] and r_ov["return_value"] == 1, r_ov
regions = {r["start"]: r["perms"] for r in r_ov["memory_layout"]["mapped_regions"]}
assert regions["0x401000"] == "rwx", regions
assert regions["0x402000"] == "rw-", regions

# 5. PE64 machine/ABI validation & section permissions (.text RX, .rdata R, .data RW)
pe_ok = build_pe64(0x8664, [
    # mov eax, 99; ret
    {"name": ".text", "rva": 0x1000, "raw_ptr": 0x400, "chars": 0x60000020, "data": bytes.fromhex("b863000000c3")},
    {"name": ".rdata", "rva": 0x2000, "raw_ptr": 0x600, "chars": 0x40000040, "data": struct.pack("<I", 0xABCD)},
    {"name": ".data", "rva": 0x3000, "raw_ptr": 0x800, "chars": 0xC0000040, "data": struct.pack("<I", 0)},
])
r_pe = mod.emulate_snippet(pe_ok, arch="x86_64", entry_offset=0x1000, address_mode="rva")
assert not r_pe["fault"] and r_pe["return_value"] == 99 and r_pe["abi"] == "win64" and r_pe["resolved_address_mode"] == "rva", r_pe
pe_regions = {r["start"]: r["perms"] for r in r_pe["memory_layout"]["mapped_regions"]}
assert pe_regions["0x140001000"] == "r-x", pe_regions
assert pe_regions["0x140002000"] == "r--", pe_regions
assert pe_regions["0x140003000"] == "rw-", pe_regions

try:
    mod.emulate_snippet(pe_ok, arch="arm64")
    raise AssertionError("expected ARCH_MISMATCH for PE64 AMD64 run as arm64")
except mod.UnicornValidationError as e:
    assert e.code == "ARCH_MISMATCH", e.to_dict()

try:
    mod.emulate_snippet(pe_ok, arch="x86_64", abi="sysv")
    raise AssertionError("expected ABI_MISMATCH for PE64 run with explicit sysv")
except mod.UnicornValidationError as e:
    assert e.code == "ABI_MISMATCH", e.to_dict()

# 6. Structured JSON error via --boundary-stdin on ARCH_MISMATCH
proc = subprocess.run(
    [sys.executable, sys.argv[1], "--boundary-stdin"],
    input=json.dumps({"arch": "arm64", "code_hex": elf_read_ro.hex()}).encode(),
    capture_output=True,
    check=False,
)
assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
err_obj = json.loads(proc.stdout.decode())
assert err_obj["ok"] is False and err_obj["error_code"] == "ARCH_MISMATCH", err_obj

print("ALL_P113_PASS")
`
	cmd := exec.Command(pyBin, "-c", pyTest, scriptPath)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil || !bytes.Contains(out, []byte("ALL_P113_PASS")) {
		t.Fatalf("P1-13 Unicorn runner verification failed: %v\n%s", runErr, string(out))
	}

	// Verify /v1/emulate/boundary HTTP handler forwards address_mode & maps structured ARCH_MISMATCH to 400.
	var capturedStdin string
	srv, err := NewServer(Config{
		Token:         "u-tok",
		WorkspaceRoot: t.TempDir(),
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"unicorn"}},
				PythonPath:    "/fake/python3",
				PythonModules: map[string]bool{"unicorn": true},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			capturedStdin = string(req.Stdin)
			if strings.Contains(capturedStdin, `"address_mode":"va"`) {
				return ToolExecResult{
					ExitCode: 2,
					Stdout:   `{"ok":false,"error_code":"ARCH_MISMATCH","error":"ELF architecture conflict","details":{"requested_arch":"arm64"}}`,
				}, nil
			}
			return ToolExecResult{
				ExitCode: 0,
				Stdout:   `{"ok":true,"arch":"x86_64","code_size":1,"entry_offset":"0x0","resolved_address_mode":"rva","crash_detected":false,"cases":[]}`,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	rec, body := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "u-tok", map[string]any{
		"arch":         "x86_64",
		"address_mode": "rva",
		"code_hex":     "c3",
	})
	if rec.Code != http.StatusOK || body["resolved_address_mode"] != "rva" {
		t.Fatalf("boundary rva status=%d body=%v", rec.Code, body)
	}
	if !strings.Contains(capturedStdin, `"address_mode":"rva"`) {
		t.Fatalf("expected address_mode forwarded in stdin, got: %s", capturedStdin)
	}

	recErr, errBody := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "u-tok", map[string]any{
		"arch":         "arm64",
		"address_mode": "va",
		"code_hex":     "c3",
	})
	if recErr.Code != http.StatusBadRequest || errBody["error_code"] != "ARCH_MISMATCH" {
		t.Fatalf("expected HTTP 400 ARCH_MISMATCH, got status=%d body=%v", recErr.Code, errBody)
	}

	recBadMode, _ := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "u-tok", map[string]any{
		"arch":         "x86_64",
		"address_mode": "invalid",
		"code_hex":     "c3",
	})
	if recBadMode.Code != http.StatusBadRequest {
		t.Fatalf("invalid address_mode status=%d, want 400", recBadMode.Code)
	}
}
