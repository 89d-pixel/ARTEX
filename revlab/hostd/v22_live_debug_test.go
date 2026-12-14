package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// ---------- 1. Live Read-Only Process Memory Inspection Tests ----------

func TestLiveMemoryReadValidationAndPointerPreviews(t *testing.T) {
	// Verify embedded script is strictly read-only.
	for _, mustHave := range []string{"readByteArray", "findModuleByName", "DebugSymbol.fromAddress"} {
		if !strings.Contains(liveMemoryReadPythonScript, mustHave) {
			t.Fatalf("liveMemoryReadPythonScript missing expected read-only API %q", mustHave)
		}
	}
	for _, mustNotHave := range []string{"Memory.write", "Memory.protect", "Interceptor.replace"} {
		if strings.Contains(liveMemoryReadPythonScript, mustNotHave) {
			t.Fatalf("liveMemoryReadPythonScript must never contain mutating API %q", mustNotHave)
		}
	}

	var capturedStdin []byte
	var capturedBinary string
	srv, err := NewServer(Config{
		HostID:        "test-mem-host",
		Token:         "mem-secret",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "test-mem-host", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"adb", "frida"}},
				ToolPaths:     map[string]string{"adb": "/usr/local/bin/adb", "frida_python": "/opt/venv/bin/python3"},
				PythonPath:    "/opt/venv/bin/python3",
				PythonModules: map[string]bool{"frida": true},
				ProbedAt:      time.Now().UTC(),
			}
		},
		CommandRunner: func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if req.Binary == "/opt/venv/bin/python3" {
				capturedBinary = req.Binary
				capturedStdin = append([]byte(nil), req.Stdin...)
				return ToolExecResult{
					ExitCode: 0,
					Stdout: `{
						"ok": true,
						"resolved_address": "0x7f001000",
						"module": "libnative.so",
						"offset": "0x1000",
						"size": 16,
						"hex": "48656c6c6f0001020020007f00000000",
						"pointer_previews": [
							{
								"field_offset": 8,
								"target_addr": "0x7f002000",
								"symbol": "libnative.so!g_config",
								"hex_preview": "deadbeef01020304"
							}
						],
						"warnings": []
					}`,
				}, nil
			}
			// Mock adb calls for Android device test.
			if strings.HasSuffix(req.Binary, "adb") {
				joined := strings.Join(req.Args, " ")
				switch {
				case strings.Contains(joined, "ro.product.cpu.abi"):
					return ToolExecResult{ExitCode: 0, Stdout: "arm64-v8a\n"}, nil
				case strings.Contains(joined, "pidof"):
					return ToolExecResult{ExitCode: 0, Stdout: "4242\n"}, nil
				case strings.Contains(joined, "readlink"):
					return ToolExecResult{ExitCode: 0, Stdout: "/data/local/tmp/frida-server\n"}, nil
				default:
					return ToolExecResult{ExitCode: 0, Stdout: "ok\n"}, nil
				}
			}
			return ToolExecResult{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Auth check: missing token -> 401.
	unauthReq := httptest.NewRequest(http.MethodPost, "/v1/devices/local/memory/read", strings.NewReader(`{"pid":123,"address":"0x7f001000"}`))
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated memory/read = %d, want 401", unauthRec.Code)
	}

	// Valid local hex address + deref_offsets.
	body := `{"pid":4242,"address":"0x7f001000","size":16,"deref_offsets":[8],"ptr_size":8}`
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/local/memory/read", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer mem-secret")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("local hex read = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var resp LiveMemoryReadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.DeviceID != "local" || resp.Backend != "frida" || resp.Size != 16 {
		t.Fatalf("unexpected response metadata: %+v", resp)
	}
	if resp.ASCIIPreview != "Hello.... ......" {
		t.Fatalf("ascii_preview = %q, want %q", resp.ASCIIPreview, "Hello.... ......")
	}
	if len(resp.PointerPreviews) != 1 || resp.PointerPreviews[0].Symbol != "libnative.so!g_config" || resp.PointerPreviews[0].FieldOffset != 8 {
		t.Fatalf("pointer_previews = %+v, want libnative.so!g_config at offset 8", resp.PointerPreviews)
	}
	if capturedBinary != "/opt/venv/bin/python3" {
		t.Fatalf("capturedBinary = %q, want /opt/venv/bin/python3", capturedBinary)
	}
	var sentPayload liveMemoryScriptPayload
	if err := json.Unmarshal(capturedStdin, &sentPayload); err != nil {
		t.Fatalf("decode sent payload: %v", err)
	}
	if !sentPayload.Local || sentPayload.PID != 4242 || sentPayload.IsRelative || sentPayload.Offset != "0x7f001000" {
		t.Fatalf("sentPayload = %+v", sentPayload)
	}

	// Valid Android module+0x... read with package_name.
	bodyMod := `{"package_name":"com.example.demo","address":"libnative.so+0x1234"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/devices/emulator-5554/memory/read", strings.NewReader(bodyMod))
	req.Header.Set("Authorization", "Bearer mem-secret")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("android module+offset read = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(capturedStdin, &sentPayload); err != nil {
		t.Fatalf("decode android sent payload: %v", err)
	}
	if sentPayload.Local || !sentPayload.IsRelative || sentPayload.Module != "libnative.so" || sentPayload.Offset != "0x1234" || sentPayload.Size != 64 {
		t.Fatalf("android sentPayload = %+v, want relative libnative.so+0x1234 default size 64", sentPayload)
	}

	// Invalid requests -> 400.
	badCases := []struct {
		name string
		body string
	}{
		{"size over 4096", `{"pid":1,"address":"0x1000","size":4097}`},
		{"size explicit zero", `{"pid":1,"address":"0x1000","size":0}`},
		{"size negative", `{"pid":1,"address":"0x1000","size":-8}`},
		{"shell injection semicolon", `{"pid":1,"address":"libfoo.so+0x10;id"}`},
		{"shell injection subshell", `{"pid":1,"address":"$(id)+0x10"}`},
		{"path traversal in module", `{"pid":1,"address":"../../etc/passwd+0x10"}`},
		{"invalid hex", `{"pid":1,"address":"0xZZZZ"}`},
		{"missing target", `{"address":"0x1000","size":32}`},
		{"write attempt field", `{"pid":1,"address":"0x1000","size":16,"write":"9090"}`},
		{"patch attempt field", `{"pid":1,"address":"0x1000","size":16,"patch":true}`},
		{"invalid ptr_size", `{"pid":1,"address":"0x1000","size":32,"ptr_size":6}`},
		{"too many deref offsets", `{"pid":1,"address":"0x1000","size":128,"deref_offsets":[0,8,16,24,32,40,48,56,64]}`},
		{"deref offset out of bounds", `{"pid":1,"address":"0x1000","size":16,"deref_offsets":[12],"ptr_size":8}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/v1/devices/local/memory/read", strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer mem-secret")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s: status = %d (%s), want 400", tc.name, w.Code, w.Body.String())
			}
		})
	}
}

func TestLiveMemoryReadPreconditionFailed412(t *testing.T) {
	// Case 1: Frida explicitly absent on host -> 412.
	srvNoFrida, err := NewServer(Config{
		HostID:        "no-frida-host",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "no-frida-host", OS: revlab.HostDarwin, Arch: "arm64"},
				ToolPaths:     map[string]string{},
				PythonModules: map[string]bool{"frida": false},
				ProbedAt:      time.Now().UTC(),
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srvNoFrida.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/devices/local/memory/read", strings.NewReader(`{"pid":123,"address":"0x1000"}`))
	req.Host = "127.0.0.1:9100"
	rec := httptest.NewRecorder()
	srvNoFrida.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("missing frida on local = %d (%s), want 412", rec.Code, rec.Body.String())
	}

	// Case 2: Android device with no adb -> 412.
	req = httptest.NewRequest(http.MethodPost, "/v1/devices/emulator-5554/memory/read", strings.NewReader(`{"package_name":"com.example.app","address":"libfoo.so+0x10"}`))
	req.Host = "127.0.0.1:9100"
	rec = httptest.NewRecorder()
	srvNoFrida.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("missing adb on android = %d (%s), want 412", rec.Code, rec.Body.String())
	}

	// Case 3: Python script reports device not found -> 412.
	srvDevMissing, err := NewServer(Config{
		HostID:        "dev-missing",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "dev-missing", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"frida"}},
				ToolPaths:     map[string]string{"frida_python": "/opt/venv/bin/python3"},
				PythonModules: map[string]bool{"frida": true},
				ProbedAt:      time.Now().UTC(),
			}
		},
		CommandRunner: func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
			return ToolExecResult{
				ExitCode: 1,
				Stdout:   `{"ok":false,"error":"frida device 'local' not found"}`,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srvDevMissing.Close()

	req = httptest.NewRequest(http.MethodPost, "/v1/devices/local/memory/read", strings.NewReader(`{"pid":999,"address":"0x1000"}`))
	req.Host = "127.0.0.1:9100"
	rec = httptest.NewRecorder()
	srvDevMissing.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("device not found = %d (%s), want 412", rec.Code, rec.Body.String())
	}
}

// ---------- 2. Upgraded LLDB & CDB Policy Tests ----------

func TestV22LLDBAndCDBPolicyRules(t *testing.T) {
	lldbAllowed := []string{
		"process attach --pid 1234",
		"process attach --pid=42",
		"process attach -p 9876",
		"watchpoint set expression -w write -- 0x1000",
		"watchpoint set expression -w write -s 4 -- 0x7ff00010",
		"watchpoint set expression -w read_write -s 8 -- 0xdeadbeef",
		"watchpoint set expression -w read -s 1 -- 0x1000",
		"watchpoint set expression -w write -s 2 -- 0x1000",
		"watchpoint list",
		"watchpoint delete 1",
		"breakpoint set -n main",
		"breakpoint list",
		"thread backtrace",
		"bt",
		"register read",
		"memory read -c 32 0x1000",
		"disassemble -n main",
		"image list",
		"image lookup -a 0x1000",
		"frame variable",
		"continue",
		"c",
		"stepi",
		"si",
		"nexti",
		"ni",
	}
	for _, cmd := range lldbAllowed {
		if err := ValidateLLDBCommand(cmd); err != nil {
			t.Errorf("ValidateLLDBCommand(%q) = %v, want allowed", cmd, err)
		}
	}

	lldbDenied := []string{
		"process attach --name foo",
		"process attach --name foo;id",
		"process attach --pid 0",
		"process attach --pid -5",
		"process attach --pid abc",
		"process attach --pid 1234 --waitfor",
		"watchpoint set expression -w write -s 16 -- 0x1000",
		"watchpoint set expression -w write -s 0 -- 0x1000",
		"watchpoint set expression -w write -- main",
		"watchpoint set expression -w write -- 0x1000 0x2000",
		"watchpoint set expression -w exec -- 0x1000",
		"watchpoint set variable g_flag",
		"memory write 0x1000 0x90",
		"register write rax 0x0",
		"platform shell id",
		"script import os",
		"command script import evil",
		"bt | cat",
		"register read > /tmp/out",
		"memory read < /tmp/in",
		"bt; id",
		"bt `id`",
		"image lookup -f ../../etc/passwd",
	}
	for _, cmd := range lldbDenied {
		err := ValidateLLDBCommand(cmd)
		if err == nil {
			t.Errorf("ValidateLLDBCommand(%q) allowed, want denied", cmd)
		} else if !errors.Is(err, errLLDBNotAllowed) {
			t.Errorf("ValidateLLDBCommand(%q) err = %v, want errLLDBNotAllowed", cmd, err)
		}
	}

	cdbAllowed := []string{
		"k",
		"kb 10",
		"r",
		"r rax",
		"db 0x1000 L20",
		"dq 0x7ff00000 L4",
		"u 0x1000 L10",
		"lm",
		"dv",
		"bp 0x1000",
		"bl",
		"bc 1",
		"ba w4 0x1000",
		"g",
		"p",
		"t",
	}
	for _, cmd := range cdbAllowed {
		if err := ValidateCDBCommand(cmd); err != nil {
			t.Errorf("ValidateCDBCommand(%q) = %v, want allowed", cmd, err)
		}
	}

	cdbDenied := []string{
		".shell whoami",
		"!process 0 0",
		".writemem C:\\tmp\\dump 0x1000 L10",
		"eb 0x1000 90",
		"r rax=0",
		"ba w16 0x1000",
		"k; .shell id",
		"k | findstr foo",
	}
	for _, cmd := range cdbDenied {
		if err := ValidateCDBCommand(cmd); err == nil {
			t.Errorf("ValidateCDBCommand(%q) allowed, want denied", cmd)
		}
	}
}

// ---------- 3. Managed Stateful Debug Session Tests ----------

type mockDebugRunner struct {
	spec       DebugSessionSpec
	closed     atomic.Bool
	closeCount atomic.Int32

	mu       sync.Mutex
	executed []string
}

func (m *mockDebugRunner) InitialOutput() string {
	return fmt.Sprintf("(%s) target ready: %s pid=%d", m.spec.Backend, m.spec.BinaryPath, m.spec.PID)
}

func (m *mockDebugRunner) Exec(ctx context.Context, command string) (string, bool, error) {
	m.mu.Lock()
	m.executed = append(m.executed, command)
	m.mu.Unlock()
	switch {
	case command == "bt" || command == "thread backtrace":
		return "* thread #1, stop reason = breakpoint 1.1\n  * frame #0: 0x0000000100003f40 sample`main + 16\n    frame #1: 0x0000000180001000 dyld`start + 2360", false, nil
	case strings.HasPrefix(command, "register read"):
		return "General Purpose Registers:\n        x0 = 0x0000000000000001\n        pc = 0x0000000100003f40\n        sp = 0x000000016fdfeff0", false, nil
	case command == "r":
		return "rax=0000000000000001 rip=00007ff712340000 rsp=0000005f0010ff00", false, nil
	default:
		return "ok: " + command, false, nil
	}
}

func (m *mockDebugRunner) Close() error {
	m.closed.Store(true)
	m.closeCount.Add(1)
	return nil
}

func TestStatefulDebugSessionLifecycleAndMCP(t *testing.T) {
	var runnersMu sync.Mutex
	var runners []*mockDebugRunner

	srv, err := NewServer(Config{
		HostID:              "dbg-host",
		Token:               "dbg-token",
		WorkspaceRoot:       t.TempDir(),
		MaxDebugSessions:    8,
		DebugSessionIdleTTL: 5 * time.Minute,
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "dbg-host", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"lldb"}},
				ToolPaths: map[string]string{"lldb": "/usr/bin/lldb"},
				ProbedAt:  time.Now().UTC(),
			}
		},
		DebugSessionFactory: func(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error) {
			r := &mockDebugRunner{spec: spec}
			runnersMu.Lock()
			runners = append(runners, r)
			runnersMu.Unlock()
			return r, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	doAuth := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer dbg-token")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Unauthenticated create -> 401.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/debug/sessions", strings.NewReader(`{"pid":1234}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth POST /v1/debug/sessions = %d, want 401", rec.Code)
	}

	// Create session by PID.
	rec = doAuth(http.MethodPost, "/v1/debug/sessions", `{"pid":1234}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create debug session = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var created DebugSessionCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if !created.OK || !strings.HasPrefix(created.SessionID, "dbg-") || created.Backend != "lldb" || created.State != "attached" {
		t.Fatalf("unexpected created session: %+v", created)
	}
	if !strings.Contains(created.InitialOutput, "pid=1234") {
		t.Fatalf("initial_output = %q, want pid=1234", created.InitialOutput)
	}

	// Exec allowed read-only commands: bt + register read + watchpoint.
	rec = doAuth(http.MethodPost, "/v1/debug/sessions/"+created.SessionID+"/exec", `{"command":"bt"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("exec bt = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var execResp DebugSessionExecResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &execResp); err != nil {
		t.Fatalf("decode bt exec: %v", err)
	}
	if !execResp.OK || len(execResp.Frames) != 2 {
		t.Fatalf("bt execResp = %+v, want 2 parsed frames", execResp)
	}

	rec = doAuth(http.MethodPost, "/v1/debug/sessions/"+created.SessionID+"/exec", `{"command":"register read"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("exec register read = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &execResp); err != nil {
		t.Fatalf("decode register read exec: %v", err)
	}
	if execResp.Registers["pc"] != "0x0000000100003f40" || execResp.Registers["x0"] != "0x0000000000000001" {
		t.Fatalf("registers = %+v, want pc and x0", execResp.Registers)
	}

	// Exec forbidden commands -> 400.
	for _, badCmd := range []string{"platform shell id", "memory write 0x1000 0x90", "register write x0 0", "script import os"} {
		rec = doAuth(http.MethodPost, "/v1/debug/sessions/"+created.SessionID+"/exec", fmt.Sprintf(`{"command":%q}`, badCmd))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("exec forbidden %q = %d (%s), want 400", badCmd, rec.Code, rec.Body.String())
		}
	}

	// List active sessions -> 1.
	rec = doAuth(http.MethodGet, "/v1/debug/sessions", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list sessions = %d, want 200", rec.Code)
	}
	var listResp DebugSessionListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listResp.Count != 1 || listResp.MaxSessions != 8 || listResp.Sessions[0].SessionID != created.SessionID {
		t.Fatalf("listResp = %+v", listResp)
	}

	// Close session -> 200 and runner closed.
	rec = doAuth(http.MethodDelete, "/v1/debug/sessions/"+created.SessionID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete session = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	runnersMu.Lock()
	closed := runners[0].closed.Load()
	runnersMu.Unlock()
	if !closed {
		t.Fatalf("expected runner Close() to be called on DELETE")
	}

	// Exec on closed session -> 404.
	rec = doAuth(http.MethodPost, "/v1/debug/sessions/"+created.SessionID+"/exec", `{"command":"bt"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("exec on closed session = %d, want 404", rec.Code)
	}

	// MCP tool catalog includes revlab_dbg_session and supports create/list/exec/close.
	hasTool := false
	for _, tool := range srv.mcpToolCatalog() {
		if tool.Name == "revlab_dbg_session" {
			hasTool = true
			break
		}
	}
	if !hasTool {
		t.Fatalf("revlab_dbg_session missing from mcpToolCatalog")
	}

	mcpCall := func(args map[string]any) MCPToolCallResult {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "revlab_dbg_session",
				"arguments": args,
			},
		})
		r := doAuth(http.MethodPost, "/mcp", string(payload))
		if r.Code != http.StatusOK {
			t.Fatalf("MCP POST = %d (%s)", r.Code, r.Body.String())
		}
		var rpcResp struct {
			Result MCPToolCallResult `json:"result"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &rpcResp); err != nil {
			t.Fatalf("decode MCP response: %v", err)
		}
		return rpcResp.Result
	}

	cRes := mcpCall(map[string]any{"action": "create", "pid": 5678, "permission_mode": "control"})
	if cRes.IsError {
		t.Fatalf("MCP create error: %s", cRes.Content[0].Text)
	}
	var mcpCreated DebugSessionCreateResponse
	if err := json.Unmarshal([]byte(cRes.Content[0].Text), &mcpCreated); err != nil {
		t.Fatalf("decode MCP create result: %v", err)
	}
	if mcpCreated.PermissionMode != DebugPermissionControl {
		t.Fatalf("MCP create permission_mode = %q, want %q", mcpCreated.PermissionMode, DebugPermissionControl)
	}

	eRes := mcpCall(map[string]any{"action": "exec", "session_id": mcpCreated.SessionID, "command": "watchpoint set expression -w write -s 4 -- 0x1000"})
	if eRes.IsError {
		t.Fatalf("MCP exec allowed command failed: %s", eRes.Content[0].Text)
	}
	badRes := mcpCall(map[string]any{"action": "exec", "session_id": mcpCreated.SessionID, "command": "memory write 0x1000 0x00"})
	if !badRes.IsError {
		t.Fatalf("MCP exec memory write should fail, got: %s", badRes.Content[0].Text)
	}
	lRes := mcpCall(map[string]any{"action": "list"})
	if lRes.IsError || !strings.Contains(lRes.Content[0].Text, mcpCreated.SessionID) {
		t.Fatalf("MCP list unexpected: %+v", lRes)
	}
	clRes := mcpCall(map[string]any{"action": "close", "session_id": mcpCreated.SessionID})
	if clRes.IsError {
		t.Fatalf("MCP close failed: %s", clRes.Content[0].Text)
	}
}

func TestDebugSessionIdleTTLMaxCapAndConcurrency(t *testing.T) {
	var closedCount atomic.Int32
	mgr := NewDebugSessionManager(8, 50*time.Millisecond, func(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error) {
		return &mockDebugRunner{spec: spec}, nil
	})
	defer mgr.CloseAll()

	// Verify max 8 cap and concurrent safety under -race.
	var ids []string
	for i := 0; i < 8; i++ {
		info, err := mgr.Create(context.Background(), DebugSessionSpec{Backend: "lldb", PID: 1000 + i})
		if err != nil {
			t.Fatalf("Create #%d failed: %v", i, err)
		}
		ids = append(ids, info.SessionID)
	}
	// 9th session must fail with errDebugSessionLimit.
	if _, err := mgr.Create(context.Background(), DebugSessionSpec{Backend: "lldb", PID: 9999}); !errors.Is(err, errDebugSessionLimit) {
		t.Fatalf("9th session err = %v, want errDebugSessionLimit", err)
	}

	// Concurrent Exec + List across all 8 sessions under -race.
	var wg sync.WaitGroup
	for _, sid := range ids {
		sid := sid
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := mgr.Exec(context.Background(), sid, "bt"); err != nil {
					t.Errorf("concurrent Exec(%s) failed: %v", sid, err)
				}
				_ = mgr.List()
			}
		}()
	}
	wg.Wait()

	// Wait for idle TTL reaper to clean up all sessions automatically.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(mgr.List()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if n := len(mgr.List()); n != 0 {
		t.Fatalf("expected idle TTL reaper to clear all sessions, still have %d", n)
	}

	// Verify CloseAll invokes runner Close on remaining sessions.
	mgr2 := NewDebugSessionManager(4, time.Hour, func(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error) {
		return &countingCloseRunner{closedCount: &closedCount, spec: spec}, nil
	})
	for i := 0; i < 3; i++ {
		if _, err := mgr2.Create(context.Background(), DebugSessionSpec{Backend: "cdb", PID: 2000 + i}); err != nil {
			t.Fatalf("mgr2 Create #%d: %v", i, err)
		}
	}
	mgr2.CloseAll()
	if got := closedCount.Load(); got != 3 {
		t.Fatalf("CloseAll closed %d runners, want 3", got)
	}
}

type countingCloseRunner struct {
	closedCount *atomic.Int32
	spec        DebugSessionSpec
}

func (c *countingCloseRunner) InitialOutput() string { return "cdb ready" }
func (c *countingCloseRunner) Exec(ctx context.Context, cmd string) (string, bool, error) {
	return "rax=0000000000000042 rip=00007ff600001000", false, nil
}
func (c *countingCloseRunner) Close() error {
	c.closedCount.Add(1)
	return nil
}

func TestDebugSessionWindowsCDBSelection(t *testing.T) {
	srv, err := NewServer(Config{
		HostID:        "win-dbg-host",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "win-dbg-host", OS: revlab.HostWindows, Arch: "amd64", Tools: []string{"windbg"}},
				ToolPaths: map[string]string{"cdb": `C:\Debuggers\cdb.exe`},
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

	req := httptest.NewRequest(http.MethodPost, "/v1/debug/sessions", strings.NewReader(`{"pid":4321}`))
	req.Host = "127.0.0.1:9100"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("windows create = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var created DebugSessionCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if created.Backend != "cdb" {
		t.Fatalf("backend = %q, want cdb", created.Backend)
	}

	// Allowed CDB register read returns parsed registers.
	req = httptest.NewRequest(http.MethodPost, "/v1/debug/sessions/"+created.SessionID+"/exec", strings.NewReader(`{"command":"r"}`))
	req.Host = "127.0.0.1:9100"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cdb exec r = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var execResp DebugSessionExecResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &execResp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if execResp.Registers["rip"] != "0x00007ff712340000" {
		t.Fatalf("cdb registers = %+v, want rip", execResp.Registers)
	}

	// Disallowed CDB shell escape -> 400.
	req = httptest.NewRequest(http.MethodPost, "/v1/debug/sessions/"+created.SessionID+"/exec", strings.NewReader(`{"command":".shell whoami"}`))
	req.Host = "127.0.0.1:9100"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("cdb .shell = %d, want 400", rec.Code)
	}
}

// ---------- 4. Frida Backtrace & RegisterNatives Tests ----------

func TestFridaTraceBacktraceAndRegisterNatives(t *testing.T) {
	// Verify embedded script contains bounded read-only backtrace & RegisterNatives hooks.
	for _, want := range []string{
		"Thread.backtrace",
		"Backtracer.FUZZY",
		"DebugSymbol.fromAddress",
		"getStackTrace",
		"libart.so",
		"RegisterNatives",
		"CheckJNI",
		"MAX_JNI_REG_PER_CALL = 64",
		"jni_registrations",
	} {
		if !strings.Contains(fridaTracePythonScript, want) {
			t.Fatalf("fridaTracePythonScript missing %q", want)
		}
	}

	var capturedTraceStdin []byte
	srv, err := NewServer(Config{
		HostID:        "frida-v22-host",
		Token:         "frida-tok",
		WorkspaceRoot: t.TempDir(),
		Prober: func(ctx context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "frida-v22-host", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"adb", "frida"}},
				ToolPaths:     map[string]string{"adb": "/usr/local/bin/adb", "frida_python": "/opt/venv/bin/python3"},
				PythonPath:    "/opt/venv/bin/python3",
				PythonModules: map[string]bool{"frida": true},
				ProbedAt:      time.Now().UTC(),
			}
		},
		CommandRunner: func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if req.Binary == "/opt/venv/bin/python3" && len(req.Args) >= 2 && req.Args[0] == "-c" {
				if req.Args[1] == fridaVersionPyOneLiner {
					return ToolExecResult{ExitCode: 0, Stdout: "16.5.9\n"}, nil
				}
				capturedTraceStdin = append([]byte(nil), req.Stdin...)
				return ToolExecResult{
					ExitCode: 0,
					Stdout: `{
						"ok": true,
						"hooked_count": 3,
						"java_hooked_count": 1,
						"java_bridge_ready": true,
						"hits": [
							{
								"node_id": "native:libcrypto.so!sign_req",
								"name": "libcrypto.so!sign_req",
								"hit_count": 4,
								"sample_args": "a0=0x7f10, a1=0x20",
								"sample_ret": "0x0",
								"caller_id": "libapp.so+0x4120",
								"caller_addr": "0x7f88004120",
								"stack_frames": ["libapp.so+0x4120", "libart.so+0x98100"]
							}
						],
						"jni_registrations": [
							{
								"java_class": "com/example/app/NativeBridge",
								"method_name": "computeToken",
								"signature": "(Ljava/lang/String;)[B",
								"module": "libapp.so",
								"rva": "0x1a40",
								"fn_ptr": "0x7f88001a40"
							}
						],
						"warnings": []
					}`,
				}, nil
			}
			if strings.HasSuffix(req.Binary, "adb") {
				joined := strings.Join(req.Args, " ")
				switch {
				case strings.Contains(joined, "ro.product.cpu.abi"):
					return ToolExecResult{ExitCode: 0, Stdout: "arm64-v8a\n"}, nil
				case strings.Contains(joined, "pidof"):
					return ToolExecResult{ExitCode: 0, Stdout: "7777\n"}, nil
				case strings.Contains(joined, "readlink"):
					return ToolExecResult{ExitCode: 0, Stdout: "/data/local/tmp/frida-server\n"}, nil
				default:
					return ToolExecResult{ExitCode: 0, Stdout: "ok\n"}, nil
				}
			}
			return ToolExecResult{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	reqBody, _ := json.Marshal(FridaTraceRequest{
		Package:                "com.example.app",
		DurationSec:            3,
		CaptureBacktrace:       true,
		CaptureRegisterNatives: true,
		Targets: []FridaTraceTarget{
			{NodeID: "native:libcrypto.so!sign_req", Name: "libcrypto.so!sign_req", Lang: "native"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/devices/emulator-5554/frida/trace", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer frida-tok")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("frida/trace = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// Verify stdin payload passed capture_backtrace & capture_register_natives.
	var sent fridaTracePayload
	if err := json.Unmarshal(capturedTraceStdin, &sent); err != nil {
		t.Fatalf("decode sent trace payload: %v", err)
	}
	if !sent.CaptureBacktrace || !sent.CaptureRegisterNatives {
		t.Fatalf("sent flags = {bt:%v rn:%v}, want both true", sent.CaptureBacktrace, sent.CaptureRegisterNatives)
	}

	// Verify FridaTraceResponse alias & full schema unmarshaling.
	var resp FridaTraceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode FridaTraceResponse: %v", err)
	}
	if !resp.OK || len(resp.Hits) != 1 {
		t.Fatalf("unexpected trace response: %+v", resp)
	}
	hit := resp.Hits[0]
	if hit.CallerID != "libapp.so+0x4120" || hit.CallerAddr != "0x7f88004120" || len(hit.StackFrames) != 2 {
		t.Fatalf("hit backtrace fields = %+v, want caller_id, caller_addr, and 2 stack_frames", hit)
	}
	if len(resp.JNIRegistrations) != 1 {
		t.Fatalf("jni_registrations = %+v, want 1 entry", resp.JNIRegistrations)
	}
	reg := resp.JNIRegistrations[0]
	if reg.JavaClass != "com.example.app.NativeBridge" ||
		reg.MethodName != "computeToken" ||
		reg.Signature != "(Ljava/lang/String;)[B" ||
		reg.Module != "libapp.so" ||
		reg.RVA != "0x1a40" ||
		reg.FnPtr != "0x7f88001a40" ||
		reg.JavaNodeID != "java:com.example.app.NativeBridge.computeToken" ||
		reg.NativeNodeID != "native:libapp.so!0x1a40" {
		t.Fatalf("normalized jni_registration = %+v", reg)
	}
}
