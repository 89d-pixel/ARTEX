package hostd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

func newTestHostdServer(t *testing.T, token string) *Server {
	t.Helper()
	ws := t.TempDir()
	srv, err := NewServer(Config{
		HostID:        "test-mac-host",
		HostName:      "Test Mac",
		ListenAddr:    "127.0.0.1:9100",
		Token:         token,
		WorkspaceRoot: ws,
		Prober: func(_ context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host: revlab.HostNode{
					ID:       cfg.HostID,
					Name:     cfg.HostName,
					OS:       revlab.HostDarwin,
					Arch:     revlab.ArchARM64,
					Endpoint: "http://127.0.0.1:9100",
					Online:   true,
					Tools:    []string{"adb", "frida", "ghidra", "unicorn"},
					Devices: []revlab.DeviceSummary{
						{ID: "127.0.0.1:26688", Name: "MuMu", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, Online: true},
					},
				},
				ToolPaths:     map[string]string{},
				PythonModules: map[string]bool{"unicorn": true},
				Devices: []revlab.DeviceSummary{
					{ID: "127.0.0.1:26688", Name: "MuMu", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, Online: true},
				},
			}
		},
		FrameCapturer: func(_ context.Context, _ string) ([]byte, error) {
			return append([]byte{}, pngSignature...), nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func TestBearerAuthAndSafeJoin(t *testing.T) {
	srv := newTestHostdServer(t, "secret-token")

	// Unauthorized request rejected.
	req := httptest.NewRequest(http.MethodGet, "/v1/probe", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/probe without token = %d, want 401", rec.Code)
	}

	// Authorized request succeeds.
	req = httptest.NewRequest(http.MethodGet, "/v1/probe", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/probe with token = %d, want 200", rec.Code)
	}

	// Path traversal cases strictly blocked.
	root := t.TempDir()
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", `..\..\windows\win.ini`, "a/../../b", "C:\\temp\\a.apk", "bad\x00name"} {
		if _, err := safeJoin(root, bad); err == nil {
			t.Errorf("safeJoin(%q) succeeded, expected traversal rejection", bad)
		}
	}
	if _, err := safeJoin(root, "samples/app.apk"); err != nil {
		t.Errorf("safeJoin(valid) failed: %v", err)
	}
}

func TestBuildInputADBArgsInjectionDefense(t *testing.T) {
	if _, err := buildInputADBArgs("127.0.0.1:26688", InputEvent{Action: "tap", X: 100, Y: 200}); err != nil {
		t.Fatalf("valid tap failed: %v", err)
	}
	if _, err := buildInputADBArgs("127.0.0.1:26688", InputEvent{Action: "text", Text: "hello;rm -rf /"}); err == nil {
		t.Fatalf("expected shell injection in text to be rejected")
	}
	if _, err := buildInputADBArgs("bad;id", InputEvent{Action: "tap", X: 1, Y: 1}); err == nil {
		t.Fatalf("expected invalid device id to be rejected")
	}
}

func TestMCPStreamableHTTPRoundTrip(t *testing.T) {
	srv := newTestHostdServer(t, "mcp-tok")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postMCP := func(body any, sessionID string) *http.Response {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer mcp-tok")
		req.Header.Set("Content-Type", "application/json")
		if sessionID != "" {
			req.Header.Set(mcpHeaderSessionID, sessionID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		return resp
	}

	// 1. initialize negotiates 2025-11-25 and returns Mcp-Session-Id.
	resp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-11-25"},
	}, "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	sid := resp.Header.Get(mcpHeaderSessionID)
	if !strings.HasPrefix(sid, "revlab-") {
		t.Fatalf("missing Mcp-Session-Id header, got %q", sid)
	}

	// 2. notifications/initialized returns 202 Accepted.
	nresp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	}, sid)
	nresp.Body.Close()
	if nresp.StatusCode != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", nresp.StatusCode)
	}

	// 3. tools/list returns catalog.
	lresp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	}, sid)
	defer lresp.Body.Close()
	var listRPC struct {
		Result MCPToolsListResult `json:"result"`
	}
	if err := json.NewDecoder(lresp.Body).Decode(&listRPC); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listRPC.Result.Tools) < 8 {
		t.Fatalf("expected >= 8 MCP tools, got %d", len(listRPC.Result.Tools))
	}

	// 4. Sync a synthetic ELF file and run revlab_static_triage.
	elfPayload := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0}, 64)...)
	syncBody, _ := json.Marshal(WorkspaceSyncRequest{
		TaskID:        "task-42",
		RelPath:       "samples/libdemo.so",
		ContentBase64: base64.StdEncoding.EncodeToString(elfPayload),
	})
	sreq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/workspace/sync", bytes.NewReader(syncBody))
	sreq.Header.Set("Authorization", "Bearer mcp-tok")
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil || sresp.StatusCode != http.StatusOK {
		t.Fatalf("workspace sync failed: err=%v status=%v", err, sresp)
	}
	sresp.Body.Close()

	tresp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "revlab_static_triage",
			"arguments": map[string]any{"task_id": "task-42", "rel_path": "samples/libdemo.so"},
		},
	}, sid)
	defer tresp.Body.Close()
	var triageRPC struct {
		Result MCPToolCallResult `json:"result"`
	}
	if err := json.NewDecoder(tresp.Body).Decode(&triageRPC); err != nil {
		t.Fatalf("decode triage: %v", err)
	}
	if triageRPC.Result.IsError || len(triageRPC.Result.Content) == 0 || !strings.Contains(triageRPC.Result.Content[0].Text, `"magic": "elf"`) {
		t.Fatalf("unexpected triage result: %+v", triageRPC.Result)
	}

	// 5. LLDB forbidden script injection is blocked.
	dresp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "revlab_dbg_exec",
			"arguments": map[string]any{
				"task_id":  "task-42",
				"rel_path": "samples/libdemo.so",
				"commands": []string{"script import os; os.system('id')"},
			},
		},
	}, sid)
	defer dresp.Body.Close()
	var dbgRPC struct {
		Result MCPToolCallResult `json:"result"`
	}
	if err := json.NewDecoder(dresp.Body).Decode(&dbgRPC); err != nil {
		t.Fatalf("decode dbg: %v", err)
	}
	if !dbgRPC.Result.IsError {
		t.Fatalf("expected forbidden lldb script command to fail")
	}

	// 6. DELETE /mcp tears down session.
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	delReq.Header.Set("Authorization", "Bearer mcp-tok")
	delReq.Header.Set(mcpHeaderSessionID, sid)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /mcp failed: err=%v status=%v", err, delResp)
	}
	delResp.Body.Close()

	// Verify synced file stayed inside WorkspaceRoot.
	if _, err := os.Stat(filepath.Join(srv.Config().WorkspaceRoot, "task-42", "samples", "libdemo.so")); err != nil {
		t.Fatalf("expected synced file on disk: %v", err)
	}
}

// --- installed apps: packages / pull-apk / app-action / workspace file ---

const (
	appTestDevice = "127.0.0.1:26688"
	appTestPkg    = "com.example.app"
	appTestRemote = "/data/app/~~QKq1kZ3e_Fw0X0bQ==/com.example.app-AbC_dE==/base.apk"
)

// appTestAPK is what the fake `adb pull` writes: a ZIP local-file header plus body.
var appTestAPK = append([]byte("PK\x03\x04"), bytes.Repeat([]byte("dex!"), 2048)...)

// fakeAndroidReply emulates one Android 12 device with two third-party apps
// (one running, with a :push sub-process), a system app, and frida-server.
func fakeAndroidReply(argv []string) (ToolExecResult, error) {
	if argv[0] != fakeADB || len(argv) < 4 || argv[1] != "-s" {
		return defaultFakeReply(argv)
	}
	args := argv[3:]
	joined := strings.Join(args, " ")
	switch {
	case joined == "shell pm list packages -f -3":
		return ToolExecResult{Stdout: "package:" + appTestRemote + "=" + appTestPkg + "\r\n" +
			"package:/data/app/~~zz==/com.other.tool-1==/base.apk=com.other.tool\r\n" +
			"package:/data/app/x/base.apk=bad;pkg\r\n" + // injected name: dropped
			"garbage line\r\n"}, nil
	case joined == "shell pm list packages -f":
		return ToolExecResult{Stdout: "package:" + appTestRemote + "=" + appTestPkg + "\n" +
			"package:/data/app/~~zz==/com.other.tool-1==/base.apk=com.other.tool\n" +
			"package:/system/priv-app/Settings/Settings.apk=com.android.settings\n" +
			"package:/data/app/~~u==/com.google.android.gms-2==/base.apk=com.google.android.gms\n"}, nil
	case joined == "shell pm list packages -3":
		return ToolExecResult{Stdout: "package:" + appTestPkg + "\npackage:com.other.tool\n"}, nil
	case joined == "shell ps -A -o PID,NAME":
		return ToolExecResult{Stdout: "  PID NAME\n    1 init\n 4321 " + appTestPkg + "\n 4400 com.other.tool:push\n  777 frida-server-16.5.2-android-arm64\n"}, nil
	case joined == "shell pm path "+appTestPkg:
		return ToolExecResult{Stdout: "package:" + appTestRemote + "\npackage:/data/app/~~QKq1kZ3e_Fw0X0bQ==/com.example.app-AbC_dE==/split_config.arm64_v8a.apk\n"}, nil
	case strings.HasPrefix(joined, "shell pm path "):
		return ToolExecResult{ExitCode: 1}, nil
	case args[0] == "pull" && len(args) == 3:
		if args[1] != appTestRemote {
			return ToolExecResult{ExitCode: 1, Stderr: "adb: error: failed to stat remote object"}, nil
		}
		if err := os.WriteFile(args[2], appTestAPK, 0o600); err != nil {
			return ToolExecResult{ExitCode: 1, Stderr: err.Error()}, nil
		}
		return ToolExecResult{Stdout: args[1] + ": 1 file pulled.\n"}, nil
	case joined == "shell pidof "+appTestPkg:
		return ToolExecResult{Stdout: "4321\n"}, nil
	case strings.HasPrefix(joined, "shell pidof "):
		return ToolExecResult{ExitCode: 1}, nil
	case joined == "shell dumpsys package "+appTestPkg:
		return ToolExecResult{Stdout: "Packages:\n  Package [" + appTestPkg + "] (3f2a1b):\n    userId=10123\n" +
			"    primaryCpuAbi=arm64-v8a\n    flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ]\n" +
			"  Package [com.shared.peer] (9a):\n    primaryCpuAbi=x86\n"}, nil
	case strings.HasPrefix(joined, "shell monkey -p com.nolauncher "):
		return ToolExecResult{Stdout: "** No activities found to run, monkey aborted.\n"}, nil
	case strings.HasPrefix(joined, "shell monkey "):
		return ToolExecResult{Stdout: "Events injected: 1\n"}, nil
	}
	return ToolExecResult{}, nil
}

func TestDevicePackagesListsAppsWithRunningState(t *testing.T) {
	tools := &fakeTools{reply: fakeAndroidReply}
	srv := newDeviceTestServer(t, "tok", tools)

	rec, _ := doJSON(t, srv, http.MethodGet, "/v1/devices/"+appTestDevice+"/packages", "tok", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("packages = %d (%s)", rec.Code, rec.Body)
	}
	var resp DevicePackagesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DeviceID != appTestDevice || resp.HostID != "mac-studio" || len(resp.Packages) != 2 {
		t.Fatalf("unexpected response: %s", rec.Body)
	}
	want := []DevicePackage{
		{Package: appTestPkg, APKPath: appTestRemote, Running: true, PID: 4321},
		{Package: "com.other.tool", APKPath: "/data/app/~~zz==/com.other.tool-1==/base.apk", Running: true, PID: 4400},
	}
	for i, w := range want {
		if resp.Packages[i] != w {
			t.Errorf("packages[%d] = %+v, want %+v", i, resp.Packages[i], w)
		}
	}
	if tools.find(func(a []string) bool {
		return strings.Join(a, " ") == fakeADB+" -s "+appTestDevice+" shell pm list packages -f -3"
	}) == nil {
		t.Fatalf("default listing must pass -3 as its own argv entry")
	}

	// include_system=1: no -3, system flag from the -3 cross-check (gms lives
	// under /data/app but is still a system app).
	for _, flag := range []string{"1", "true"} {
		rec, _ = doJSON(t, srv, http.MethodGet, "/v1/devices/"+appTestDevice+"/packages?include_system="+flag, "tok", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("include_system=%s = %d (%s)", flag, rec.Code, rec.Body)
		}
		resp = DevicePackagesResponse{}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		sys := map[string]bool{}
		for _, p := range resp.Packages {
			sys[p.Package] = p.IsSystem
		}
		if len(sys) != 4 || sys[appTestPkg] || !sys["com.android.settings"] || !sys["com.google.android.gms"] {
			t.Fatalf("include_system=%s system flags wrong: %v", flag, sys)
		}
	}

	for _, bad := range []string{"bad;id", "-s", "a..b"} {
		rec, _ = doJSON(t, srv, http.MethodGet, "/v1/devices/"+bad+"/packages", "tok", nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("device %q = %d, want 400", bad, rec.Code)
		}
	}
	rec, _ = doJSON(t, srv, http.MethodGet, "/v1/devices/"+appTestDevice+"/packages", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("packages without token = %d, want 401", rec.Code)
	}
}

func TestDevicePullAPKStoresVerifiedCopy(t *testing.T) {
	tools := &fakeTools{reply: fakeAndroidReply}
	srv := newDeviceTestServer(t, "tok", tools)
	root := srv.Config().WorkspaceRoot
	sum := sha256.Sum256(appTestAPK)
	shaHex := hex.EncodeToString(sum[:])

	// task_id as a JSON number is accepted.
	rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/pull-apk", "tok", `{"package":"`+appTestPkg+`","task_id":7}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("pull-apk = %d (%s)", rec.Code, rec.Body)
	}
	var res PullAPKResult
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	wantName := appTestPkg + "-" + shaHex[:12] + ".apk"
	if res.Package != appTestPkg || res.RemotePath != appTestRemote || res.SHA256 != shaHex ||
		res.SizeBytes != int64(len(appTestAPK)) || res.Filename != wantName || res.RelPath != "pulled/"+wantName || res.TaskID != "7" {
		t.Fatalf("unexpected pull result: %s", rec.Body)
	}
	if res.StoredPath != filepath.Join(root, "7", "pulled", wantName) {
		t.Fatalf("stored_path = %q", res.StoredPath)
	}
	if got, err := os.ReadFile(res.StoredPath); err != nil || !bytes.Equal(got, appTestAPK) {
		t.Fatalf("stored APK mismatch: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "7", "pulled", ".pull-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
	pull := tools.find(func(a []string) bool { return len(a) > 3 && a[3] == "pull" })
	if len(pull) != 6 || pull[4] != appTestRemote || !strings.HasPrefix(filepath.Base(pull[5]), ".pull-") {
		t.Fatalf("pull argv = %q", pull)
	}

	// The pulled file is downloadable through GET /v1/workspace/file.
	req := httptest.NewRequest(http.MethodGet, "/v1/workspace/file?task_id=7&rel_path=pulled/"+wantName, nil)
	req.Host = "127.0.0.1:9100"
	req.Header.Set("Authorization", "Bearer tok")
	frec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(frec, req)
	if frec.Code != http.StatusOK || !bytes.Equal(frec.Body.Bytes(), appTestAPK) {
		t.Fatalf("workspace/file = %d, %d bytes", frec.Code, frec.Body.Len())
	}

	// Default task is "revlab".
	rec, _ = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/pull-apk", "tok", map[string]string{"package": appTestPkg})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"task_id":"revlab"`) {
		t.Fatalf("pull-apk default task = %d (%s)", rec.Code, rec.Body)
	}

	// Not installed -> 404; injection and traversal -> 400 before any adb call.
	rec, _ = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/pull-apk", "tok", map[string]string{"package": "com.not.installed"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing package = %d (%s), want 404", rec.Code, rec.Body)
	}
	tools.reset()
	for _, body := range []map[string]string{
		{"package": "com.x;reboot"},
		{"package": "com.x$(id)"},
		{"package": "-f"},
		{"package": "com..x"},
		{"package": ""},
		{"package": appTestPkg, "task_id": "../etc"},
		{"package": appTestPkg, "task_id": "a/b"},
	} {
		rec, _ = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/pull-apk", "tok", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("pull-apk %v = %d, want 400", body, rec.Code)
		}
	}
	if n := tools.count(); n != 0 {
		t.Fatalf("invalid requests ran %d commands", n)
	}
}

func TestDevicePullAPKRejectsNonAPKAndOddRemotePath(t *testing.T) {
	tools := &fakeTools{}
	tools.reply = func(argv []string) (ToolExecResult, error) {
		joined := strings.Join(argv[1:], " ")
		switch {
		case strings.Contains(joined, "pm path com.odd.path"):
			return ToolExecResult{Stdout: "package:/data/app/a b;rm/base.apk\n"}, nil
		case len(argv) > 3 && argv[3] == "pull":
			_ = os.WriteFile(argv[5], []byte("not a zip"), 0o600)
			return ToolExecResult{}, nil
		}
		return fakeAndroidReply(argv)
	}
	srv := newDeviceTestServer(t, "tok", tools)

	rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/pull-apk", "tok", map[string]string{"package": appTestPkg})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "ZIP header") {
		t.Fatalf("non-zip pull = %d (%s), want 502 ZIP header", rec.Code, rec.Body)
	}
	if left, _ := filepath.Glob(filepath.Join(srv.Config().WorkspaceRoot, "revlab", "pulled", "*")); len(left) != 0 {
		t.Fatalf("rejected pull left files: %v", left)
	}
	rec, _ = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/pull-apk", "tok", map[string]string{"package": "com.odd.path"})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("odd remote path = %d (%s), want 502", rec.Code, rec.Body)
	}
	if tools.find(func(a []string) bool { return len(a) > 4 && a[3] == "pull" && strings.Contains(a[4], ";") }) != nil {
		t.Fatalf("a remote path with metacharacters reached adb pull")
	}
}

func TestWorkspaceFileRefusesTraversalAndSymlinks(t *testing.T) {
	srv := newDeviceTestServer(t, "tok", &fakeTools{})
	root := srv.Config().WorkspaceRoot
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.MkdirAll(filepath.Join(root, "7"), 0o750)
	if err := os.Symlink(outside, filepath.Join(root, "7", "link.apk")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	get := func(q string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/workspace/file?"+q, nil)
		req.Host = "127.0.0.1:9100"
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for q, want := range map[string]int{
		"task_id=7&rel_path=../../etc/passwd":   http.StatusBadRequest,
		"task_id=7&rel_path=%2Fetc%2Fpasswd":    http.StatusBadRequest,
		"task_id=..&rel_path=x":                 http.StatusBadRequest,
		"task_id=7&rel_path=link.apk":           http.StatusBadRequest,
		"task_id=7&rel_path=missing.apk":        http.StatusNotFound,
		"task_id=7&rel_path=":                   http.StatusBadRequest,
		"task_id=7&rel_path=C:%5Cwindows%5Cx":   http.StatusBadRequest,
		"task_id=7&rel_path=pulled%00/evil.apk": http.StatusBadRequest,
	} {
		if got := get(q); got != want {
			t.Errorf("GET /v1/workspace/file?%s = %d, want %d", q, got, want)
		}
	}
}

func TestDeviceAppActions(t *testing.T) {
	tools := &fakeTools{reply: fakeAndroidReply}
	srv := newDeviceTestServer(t, "tok", tools)
	path := "/v1/devices/" + appTestDevice + "/app-action"
	ran := func(argv ...string) bool {
		want := strings.Join(append([]string{fakeADB, "-s", appTestDevice, "shell"}, argv...), "\x00")
		return tools.find(func(a []string) bool { return strings.Join(a, "\x00") == want }) != nil
	}

	rec, out := doJSON(t, srv, http.MethodPost, path, "tok", map[string]string{"package": appTestPkg, "action": "launch"})
	if rec.Code != http.StatusOK || out["ok"] != true || out["action"] != "launch" {
		t.Fatalf("launch = %d (%s)", rec.Code, rec.Body)
	}
	if !ran("monkey", "-p", appTestPkg, "-c", "android.intent.category.LAUNCHER", "1") {
		t.Fatalf("launch argv not as expected: %v", tools.calls)
	}
	rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", map[string]string{"package": appTestPkg, "action": "STOP"})
	if rec.Code != http.StatusOK || !ran("am", "force-stop", appTestPkg) {
		t.Fatalf("stop = %d (%s)", rec.Code, rec.Body)
	}
	rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", map[string]string{"package": "com.nolauncher", "action": "launch"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("launch without launcher = %d (%s), want 422", rec.Code, rec.Body)
	}

	rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", map[string]string{"package": appTestPkg, "action": "debug_info"})
	if rec.Code != http.StatusOK {
		t.Fatalf("debug_info = %d (%s)", rec.Code, rec.Body)
	}
	var info struct {
		OK                 bool   `json:"ok"`
		Package            string `json:"package"`
		Running            bool   `json:"running"`
		PID                int    `json:"pid"`
		APKPath            string `json:"apk_path"`
		Debuggable         bool   `json:"debuggable"`
		FridaServerRunning bool   `json:"frida_server_running"`
		ABI                string `json:"abi"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &info)
	if !info.OK || info.Package != appTestPkg || !info.Running || info.PID != 4321 || info.APKPath != appTestRemote ||
		!info.Debuggable || !info.FridaServerRunning || info.ABI != "arm64-v8a" {
		t.Fatalf("debug_info = %s", rec.Body)
	}
	for _, argv := range [][]string{{"pidof", appTestPkg}, {"dumpsys", "package", appTestPkg}, {"pm", "path", appTestPkg}, {"ps", "-A", "-o", "PID,NAME"}} {
		if !ran(argv...) {
			t.Errorf("debug_info did not run %q", argv)
		}
	}
	rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", map[string]string{"package": "com.not.installed", "action": "debug_info"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("debug_info missing pkg = %d, want 404", rec.Code)
	}

	tools.reset()
	for _, body := range []map[string]string{
		{"package": appTestPkg, "action": "uninstall"},
		{"package": appTestPkg, "action": ""},
		{"package": "com.x && reboot", "action": "launch"},
		{"package": "com.x\nreboot", "action": "stop"},
		{"package": "$(reboot)", "action": "debug_info"},
	} {
		rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("app-action %q = %d, want 400", body, rec.Code)
		}
	}
	if n := tools.count(); n != 0 {
		t.Fatalf("rejected app-actions ran %d commands", n)
	}
}

func TestParseInstalledAppHelpers(t *testing.T) {
	// Old toolbox ps: no -A, NAME is last, an empty WCHAN column is fine.
	procs := parsePSOutput("USER     PID   PPID  VSIZE  RSS     WCHAN    PC         NAME\r\n" +
		"root      1     0     8904   788   ffffffff 00000000 S /init\r\n" +
		"u0_a50    2345  123   1024   10    ffffffff 00000000 S com.legacy.app\r\n")
	if pid, ok := processPID(procs, "com.legacy.app"); !ok || pid != 2345 {
		t.Fatalf("legacy ps pid = %d %v", pid, ok)
	}
	if _, ok := processPID(procs, "com.legacy"); ok {
		t.Fatalf("prefix of another package must not count as running")
	}
	if got := parsePSOutput("bad pid '-A'\n"); len(got) != 0 {
		t.Fatalf("error output parsed as processes: %v", got)
	}
	if p, err := parsePMPath("package:/data/app/x/split_a.apk\npackage:/data/app/x/base.apk\n"); err != nil || p != "/data/app/x/base.apk" {
		t.Fatalf("parsePMPath base = %q %v", p, err)
	}
	if p, err := parsePMPath("package:/system/app/Foo/Foo.apk\n"); err != nil || p != "/system/app/Foo/Foo.apk" {
		t.Fatalf("parsePMPath first = %q %v", p, err)
	}
	for _, bad := range []string{"", "package:relative/base.apk", "package:/data/../etc/base.apk", "package:/data/app/x/base.so", "package:/data/app/`id`/base.apk"} {
		if _, err := parsePMPath(bad); err == nil {
			t.Errorf("parsePMPath(%q) accepted", bad)
		}
	}
	if dbg, abi := parseDumpsysPackage("Package [com.a] (1):\n  pkgFlags=[ HAS_CODE ]\n  primaryCpuAbi=null\n", "com.a"); dbg || abi != "" {
		t.Fatalf("non-debuggable parse = %v %q", dbg, abi)
	}
	// DEBUGGABLE in another package's section must not leak.
	if dbg, _ := parseDumpsysPackage("Package [com.a] (1):\n  flags=[ HAS_CODE ]\nPackage [com.b] (2):\n  flags=[ DEBUGGABLE ]\n", "com.a"); dbg {
		t.Fatalf("debuggable leaked from another package section")
	}
}

func TestProbeRevlabStaticImage(t *testing.T) {
	newAcc := func() *probeAcc {
		return &probeAcc{tools: map[string]struct{}{}, paths: map[string]string{}, pythonModules: map[string]bool{}}
	}
	var gotArgv []string
	var gotTimeout time.Duration
	hitHeavy := func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
		gotArgv = append([]string{req.Binary}, req.Args...)
		gotTimeout = req.Timeout
		return ToolExecResult{Stdout: "sha256:3f1c0ffee|1\n"}, nil
	}
	acc := newAcc()
	if !probeRevlabStaticImage(context.Background(), acc, "/usr/local/bin/docker", hitHeavy) {
		t.Fatal("heavy image present but not reported")
	}
	wantArgv := `/usr/local/bin/docker image inspect --format {{.Id}}|{{index .Config.Labels "org.artex.revlab.heavy"}} artex-mcp-revlab-static:local`
	if strings.Join(gotArgv, " ") != wantArgv || gotTimeout != 3*time.Second {
		t.Fatalf("argv = %q timeout = %v", gotArgv, gotTimeout)
	}
	if _, ok := acc.tools["angr"]; !ok || acc.paths["revlab-static-docker"] != "docker://artex-mcp-revlab-static:local" {
		t.Fatalf("acc = %+v", acc)
	}
	if _, ok := acc.paths["docker"]; ok {
		t.Fatalf("docker path must not be recorded (would enable redroid on macOS/Windows)")
	}
	rep := revlab.EvaluateReadiness(revlab.HostNode{ID: "h", OS: revlab.HostDarwin, Online: true, Tools: []string{"angr"}}, acc.paths, false)
	for _, c := range rep.Checks {
		if c.ID == "revlab-static-docker" && (c.Status != revlab.CheckOK || c.DetectedPath != "docker://artex-mcp-revlab-static:local") {
			t.Fatalf("revlab-static-docker check = %+v", c)
		}
	}

	// Light image (heavy=0 or unlabeled) must NOT mark angr ready.
	for name, out := range map[string]string{
		"light image heavy=0": "sha256:3f1c0ffee|0\n",
		"unlabeled image":     "sha256:3f1c0ffee|<no value>\n",
	} {
		lightAcc := newAcc()
		runLight := func(_ context.Context, _ ToolExecRequest) (ToolExecResult, error) {
			return ToolExecResult{Stdout: out}, nil
		}
		if probeRevlabStaticImage(context.Background(), lightAcc, "/usr/bin/docker", runLight) {
			t.Errorf("%s: should not report angr ready", name)
		}
		if _, ok := lightAcc.tools["angr"]; ok {
			t.Errorf("%s: angr should not be in tools", name)
		}
		if lightAcc.paths["revlab-static-docker"] != "docker://artex-mcp-revlab-static:local" {
			t.Errorf("%s: expected revlab-static-docker path recorded", name)
		}
	}

	for name, run := range map[string]func(context.Context, ToolExecRequest) (ToolExecResult, error){
		"missing image": func(context.Context, ToolExecRequest) (ToolExecResult, error) {
			return ToolExecResult{ExitCode: 1, Stderr: "Error: No such image"}, nil
		},
		"daemon down": func(context.Context, ToolExecRequest) (ToolExecResult, error) {
			return ToolExecResult{ExitCode: -1}, context.DeadlineExceeded
		},
		"odd output": func(context.Context, ToolExecRequest) (ToolExecResult, error) {
			return ToolExecResult{Stdout: "[]"}, nil
		},
	} {
		acc := newAcc()
		if probeRevlabStaticImage(context.Background(), acc, "/usr/bin/docker", run) || len(acc.tools) != 0 {
			t.Errorf("%s: reported image", name)
		}
	}
	if probeRevlabStaticImage(context.Background(), newAcc(), "", hitHeavy) {
		t.Fatal("no docker CLI must not report the image")
	}
}

// --- recording proxy: adb reverse wiring ---

func TestDeviceProxyLoopbackSetsReverseBeforeProxy(t *testing.T) {
	tools := &fakeTools{}
	srv := newDeviceTestServer(t, "tok", tools)
	base := []string{fakeADB, "-s", appTestDevice}
	joinArgv := func(a []string) string { return strings.Join(a, "\x00") }
	indexOf := func(want []string) int {
		tools.mu.Lock()
		defer tools.mu.Unlock()
		for i, c := range tools.calls {
			if joinArgv(c) == joinArgv(want) {
				return i
			}
		}
		return -1
	}
	reverseArgv := append(append([]string{}, base...), "reverse", "tcp:8788", "tcp:8788")
	setArgv := append(append([]string{}, base...), "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:8788")

	rec, out := doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/proxy", "tok",
		map[string]any{"action": "set", "host": "127.0.0.1", "port": 8788})
	if rec.Code != http.StatusOK {
		t.Fatalf("set proxy = %d (%s)", rec.Code, rec.Body)
	}
	if out["reversed"] != true || out["proxy"] != "127.0.0.1:8788" {
		t.Fatalf("unexpected set response: %s", rec.Body)
	}
	ri, si := indexOf(reverseArgv), indexOf(setArgv)
	if ri < 0 || si < 0 || ri > si {
		t.Fatalf("want reverse (idx %d) before settings put (idx %d); calls=%v", ri, si, tools.calls)
	}

	// localhost is loopback too; the "proxy" shorthand must behave the same.
	tools.reset()
	rec, out = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/proxy", "tok",
		map[string]any{"proxy": "localhost:9090"})
	if rec.Code != http.StatusOK || out["reversed"] != true {
		t.Fatalf("localhost set = %d (%s)", rec.Code, rec.Body)
	}
	if indexOf(append(append([]string{}, base...), "reverse", "tcp:9090", "tcp:9090")) < 0 {
		t.Fatalf("localhost:9090 must reverse tcp:9090; calls=%v", tools.calls)
	}

	// Non-loopback (e.g. 10.0.2.2 or a LAN IP) is reachable directly: no reverse.
	tools.reset()
	rec, out = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/proxy", "tok",
		map[string]any{"host": "10.0.2.2", "port": 8788})
	if rec.Code != http.StatusOK || out["reversed"] != false {
		t.Fatalf("non-loopback set = %d (%s)", rec.Code, rec.Body)
	}
	if tools.find(func(a []string) bool { return len(a) > 3 && a[3] == "reverse" }) != nil {
		t.Fatalf("non-loopback proxy must not call adb reverse; calls=%v", tools.calls)
	}

	// Clear: http_proxy is reset first, then the reverse mapping is removed.
	tools.reset()
	rec, out = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/proxy", "tok",
		map[string]any{"action": "clear"})
	if rec.Code != http.StatusOK || out["action"] != "clear" {
		t.Fatalf("clear = %d (%s)", rec.Code, rec.Body)
	}
	ci := indexOf(append(append([]string{}, base...), "shell", "settings", "put", "global", "http_proxy", ":0"))
	di := indexOf(append(append([]string{}, base...), "shell", "settings", "delete", "global", "http_proxy"))
	rmi := indexOf(append(append([]string{}, base...), "reverse", "--remove", "tcp:8788"))
	if ci < 0 || di < 0 || rmi < 0 || ci > rmi || di > rmi {
		t.Fatalf("clear order wrong (put :0=%d delete=%d remove=%d); calls=%v", ci, di, rmi, tools.calls)
	}
}

func TestDeviceProxyReverseFailureAndBestEffortRemove(t *testing.T) {
	tools := &fakeTools{reply: func(argv []string) (ToolExecResult, error) {
		if len(argv) > 3 && argv[3] == "reverse" {
			return ToolExecResult{ExitCode: 1, Stderr: "adb: error: more than one device/emulator"}, nil
		}
		return ToolExecResult{}, nil
	}}
	srv := newDeviceTestServer(t, "tok", tools)

	rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/proxy", "tok",
		map[string]any{"host": "127.0.0.1", "port": 8788})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "reverse") {
		t.Fatalf("reverse failure = %d (%s), want 502 mentioning reverse", rec.Code, rec.Body)
	}
	if tools.find(func(a []string) bool { return strings.Contains(strings.Join(a, " "), "http_proxy") }) != nil {
		t.Fatalf("http_proxy must not be set when reverse failed; calls=%v", tools.calls)
	}

	// A failing `reverse --remove` (mapping never existed) must not fail clear.
	tools.reset()
	rec, _ = doJSON(t, srv, http.MethodPost, "/v1/devices/"+appTestDevice+"/proxy", "tok",
		map[string]any{"action": "clear", "port": 9090})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear with failing reverse --remove = %d (%s)", rec.Code, rec.Body)
	}
	if tools.find(func(a []string) bool {
		return strings.Join(a[1:], " ") == "-s "+appTestDevice+" reverse --remove tcp:9090"
	}) == nil {
		t.Fatalf("clear must remove the requested port mapping; calls=%v", tools.calls)
	}
}

// --- push-ca ---

var testCAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("fake-der-bytes-for-test")}))

func TestDevicePushCA(t *testing.T) {
	var pushed []byte
	var pushedMode os.FileMode
	tools := &fakeTools{reply: func(argv []string) (ToolExecResult, error) {
		if len(argv) == 6 && argv[3] == "push" {
			// Read while the handler still holds the file: it is removed afterwards.
			st, err := os.Stat(argv[4])
			if err != nil {
				return ToolExecResult{ExitCode: 1, Stderr: err.Error()}, nil
			}
			pushedMode = st.Mode().Perm()
			pushed, _ = os.ReadFile(argv[4])
			return ToolExecResult{Stdout: "1 file pushed"}, nil
		}
		return ToolExecResult{}, nil
	}}
	srv := newDeviceTestServer(t, "tok", tools)
	path := "/v1/devices/" + appTestDevice + "/push-ca"

	rec, out := doJSON(t, srv, http.MethodPost, path, "tok", map[string]any{"pem": testCAPEM})
	if rec.Code != http.StatusOK {
		t.Fatalf("push-ca = %d (%s)", rec.Code, rec.Body)
	}
	sum := sha256.Sum256([]byte(testCAPEM))
	if out["ok"] != true || out["device_id"] != appTestDevice ||
		out["remote_path"] != "/sdcard/Download/artex-mitmproxy-ca.crt" ||
		out["sha256"] != hex.EncodeToString(sum[:]) || out["bytes"] != float64(len(testCAPEM)) {
		t.Fatalf("unexpected push-ca response: %s", rec.Body)
	}
	if string(pushed) != testCAPEM || pushedMode != 0o600 {
		t.Fatalf("temp file content/mode wrong: mode=%o content=%q", pushedMode, pushed)
	}
	argv := tools.find(func(a []string) bool { return len(a) > 3 && a[3] == "push" })
	if argv[1] != "-s" || argv[2] != appTestDevice || argv[5] != "/sdcard/Download/artex-mitmproxy-ca.crt" {
		t.Fatalf("unexpected push argv: %v", argv)
	}
	if _, err := os.Stat(argv[4]); !os.IsNotExist(err) {
		t.Fatalf("temp file %s must be removed after push (stat err=%v)", argv[4], err)
	}

	// Custom filename.
	rec, out = doJSON(t, srv, http.MethodPost, path, "tok", map[string]any{"pem": testCAPEM, "filename": "my_ca-1.pem"})
	if rec.Code != http.StatusOK || out["remote_path"] != "/sdcard/Download/my_ca-1.pem" {
		t.Fatalf("custom filename = %d (%s)", rec.Code, rec.Body)
	}

	// Invalid PEM and filenames never reach adb.
	tools.reset()
	badBodies := []map[string]any{
		{"pem": ""},
		{"pem": "hello"},
		{"pem": "-----BEGIN CERTIFICATE-----\nnot base64 !!!\n-----END CERTIFICATE-----\n"},
		{"pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")})) + "-----BEGIN CERTIFICATE----- -----END CERTIFICATE-----"},
		{"pem": testCAPEM, "filename": "../etc/x.crt"},
		{"pem": testCAPEM, "filename": "a b.crt"},
		{"pem": testCAPEM, "filename": "x;rm -rf.crt"},
		{"pem": testCAPEM, "filename": ".."},
		{"pem": testCAPEM, "filename": strings.Repeat("a", 200)},
	}
	for _, b := range badBodies {
		rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", b)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %v = %d (%s), want 400", b, rec.Code, rec.Body)
		}
	}
	rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", map[string]any{"pem": testCAPEM + strings.Repeat("A", 70<<10)})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize body = %d, want 413", rec.Code)
	}
	rec, _ = doJSON(t, srv, http.MethodPost, "/v1/devices/bad;id/push-ca", "tok", map[string]any{"pem": testCAPEM})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad device id = %d, want 400", rec.Code)
	}
	if tools.count() != 0 {
		t.Fatalf("rejected requests must not run adb; calls=%v", tools.calls)
	}
	rec, _ = doJSON(t, srv, http.MethodPost, path, "", map[string]any{"pem": testCAPEM})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("push-ca without token = %d, want 401", rec.Code)
	}

	// adb failure surfaces as 502.
	tools.reply = func(argv []string) (ToolExecResult, error) {
		return ToolExecResult{ExitCode: 1, Stderr: "adb: error: device offline"}, nil
	}
	rec, _ = doJSON(t, srv, http.MethodPost, path, "tok", map[string]any{"pem": testCAPEM})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "device offline") {
		t.Fatalf("adb failure = %d (%s), want 502", rec.Code, rec.Body)
	}
}
