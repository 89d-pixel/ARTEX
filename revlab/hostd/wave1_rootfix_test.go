package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab"
)

// ---------- 1. Frida "e;" Bug, Classifier & Partial-Degrade ----------

func TestSanitizeTraceTargetsDalvikESemicolonAndPartialDegrade(t *testing.T) {
	targets := []FridaTraceTarget{
		// Packageless Dalvik class mislabeled as native with addr (the classic "e;" bug!).
		{NodeID: "java:Le;->a()", Name: "a", Lang: "native", Pkg: "Le;", Addr: "0x1234"},
		// Dalvik with package Lx/e; without explicit lang.
		{NodeID: "Lx/e;->sign(Ljava/lang/String;)Ljava/lang/String;", Name: "sign", Pkg: "Lx/e;"},
		// Valid native JNI symbol without .so module.
		{NodeID: "jni:Java_com_demo_Sign_gen", Name: "Java_com_demo_Sign_gen", Lang: "native", Pkg: "Lcom/demo/Sign;"},
		// Valid native module + offset.
		{NodeID: "native:libsign.so!0x14a20", Name: "sub_14a20", Lang: "native", Pkg: "lib/arm64-v8a/libsign.so"},
		// Non-hookable container / section / init nodes -> skipped cleanly!
		{NodeID: "dex:classes.dex", Name: "classes.dex", Lang: "java"},
		{NodeID: "branch:0x10", Name: "branch_10", Lang: "native"},
		{NodeID: "bb:0x20", Name: "bb_20", Lang: "native"},
		{NodeID: "ui:MainActivity", Name: "MainActivity", Lang: "java"},
		{NodeID: "class:com.demo.Foo", Name: "Foo", Lang: "java"},
		{NodeID: "Lcom/demo/Foo;-><clinit>()V", Name: "<clinit>", Lang: "java"},
		{NodeID: "native:libsign.so!.init_array", Name: ".init_array", Lang: "native"},
		// Non-Android languages -> skipped cleanly!
		{NodeID: "objc:Foo.bar", Name: "Foo.bar", Lang: "objc"},
		{NodeID: "swift:App.run", Name: "App.run", Lang: "swift"},
		{NodeID: "dart:main", Name: "main", Lang: "dart"},
		{NodeID: "csharp:Game.Start", Name: "Game.Start", Lang: "csharp"},
		{NodeID: "js:bundle.init", Name: "bundle.init", Lang: "js"},
		{NodeID: "pe:kernel32!CreateFileW", Name: "kernel32!CreateFileW", Lang: "pe_native"},
		// Dirty unparseable native target with C++ :: (must NOT split into module!) -> skipped cleanly.
		{NodeID: "n_bad_cpp", Name: "foo::bar", Lang: "native", Pkg: "com.demo.NotALib"},
	}

	valid, skipped, warnings, fatalErr := sanitizeTraceTargets(targets)
	if fatalErr != nil {
		t.Fatalf("unexpected fatal error: %v", fatalErr)
	}
	if len(valid) != 4 {
		t.Fatalf("valid count = %d, want 4; valid=%+v skipped=%+v", len(valid), valid, skipped)
	}
	if valid[0].Lang != "java" || valid[0].Class != "e" || valid[0].Method != "a" {
		t.Fatalf("target[0] = %+v, want java e.a", valid[0])
	}
	if valid[1].Lang != "java" || valid[1].Class != "x.e" || valid[1].Method != "sign" {
		t.Fatalf("target[1] = %+v, want java x.e.sign", valid[1])
	}
	if valid[2].Lang != "native" || valid[2].Module != "" || valid[2].Symbol != "Java_com_demo_Sign_gen" {
		t.Fatalf("target[2] = %+v, want native module='' symbol=Java_com_demo_Sign_gen", valid[2])
	}
	if valid[3].Lang != "native" || valid[3].Module != "libsign.so" || valid[3].Addr != "0x14a20" {
		t.Fatalf("target[3] = %+v, want native libsign.so!0x14a20", valid[3])
	}
	if len(skipped) != len(targets)-4 {
		t.Fatalf("skipped count = %d, want %d; skipped=%+v", len(skipped), len(targets)-4, skipped)
	}
	if len(warnings) == 0 {
		t.Fatalf("expected non-empty warnings for skipped targets")
	}
}

func TestNormalizeDalvikClassAndParseNativeRejectsDalvik(t *testing.T) {
	if got := normalizeDalvikClass("Le;"); got != "e" {
		t.Fatalf("normalizeDalvikClass(Le;) = %q, want e", got)
	}
	if got := normalizeDalvikClass("java:Lx/e;"); got != "x.e" {
		t.Fatalf("normalizeDalvikClass(java:Lx/e;) = %q, want x.e", got)
	}
	if _, _, err := parseNativeTarget("", "Lx/e;", "", ""); err == nil {
		t.Fatalf("parseNativeTarget must reject Dalvik descriptor Lx/e;")
	}
	if _, _, err := parseNativeTarget("", "java:com.demo.App", "", ""); err == nil {
		t.Fatalf("parseNativeTarget must reject java: prefix")
	}
	if mod, sym, err := parseNativeTarget("", "Java_com_demo_Foo_bar", "com.demo.Foo", ""); err != nil || mod != "" || sym != "Java_com_demo_Foo_bar" {
		t.Fatalf("parseNativeTarget(Java_...) = (%q, %q, %v), want ('', Java_com_demo_Foo_bar, nil)", mod, sym, err)
	}
}

func TestResolveFridaPythonPrefersFridaCapableInterpreter(t *testing.T) {
	srv, err := NewServer(Config{
		WorkspaceRoot: t.TempDir(),
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:          revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true},
				PythonPath:    "/usr/bin/python3",
				PythonModules: map[string]bool{"frida": false},
				ToolPaths: map[string]string{
					"frida_python": "/opt/frida-venv/bin/python3",
				},
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.resolveFridaPython(); got != "/opt/frida-venv/bin/python3" {
		t.Fatalf("resolveFridaPython() = %q, want /opt/frida-venv/bin/python3", got)
	}
}

func TestToolFridaRunPIDvsPackageAndTimeoutPreservesStdout(t *testing.T) {
	ws := t.TempDir()
	taskDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(taskDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "hook.js"), []byte("console.log('hi');"), 0o640); err != nil {
		t.Fatal(err)
	}

	var capturedArgs [][]string
	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			if result, ok := runtimeLegacyIdentityReply(req, "com.demo.app", 12345); ok {
				return result, nil
			}
			joined := strings.Join(req.Args, " ")
			switch {
			case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof frida-server"):
				return ToolExecResult{Stdout: "777\n"}, nil
			case req.Binary == fakeFridaCLI && joined == "--version":
				return ToolExecResult{Stdout: "17.1.0\n"}, nil
			case req.Binary == fakeFridaCLI:
				capturedArgs = append(capturedArgs, req.Args)
				return ToolExecResult{Stdout: "captured-line-1\n", TimedOut: true, ExitCode: -1}, context.DeadlineExceeded
			default:
				return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
			}
		},
	}

	srv := newFridaTestServer(t, runner, ws, fakeFridaPy, nil)

	// 1. Numeric PID -> -p <pid> + DeadlineExceeded preserves stdout!
	resPID := srv.toolFridaRun(context.Background(), json.RawMessage(`{"device_id":"emulator-5554","target":"12345","task_id":"t1","script_rel_path":"hook.js","timeout_sec":3}`))
	if resPID.IsError {
		t.Fatalf("PID frida run returned error on timeout: %s", resPID.Content[0].Text)
	}
	var outPID map[string]any
	if err := json.Unmarshal([]byte(resPID.Content[0].Text), &outPID); err != nil {
		t.Fatal(err)
	}
	if outPID["timed_out"] != true || !strings.Contains(outPID["stdout"].(string), "captured-line-1") {
		t.Fatalf("timeout did not preserve stdout: %+v", outPID)
	}

	// 2. Package names resolve to the verified main-process PID before attach.
	resPkg := srv.toolFridaRun(context.Background(), json.RawMessage(`{"device_id":"emulator-5554","target":"com.demo.app","task_id":"t1","script_rel_path":"hook.js","timeout_sec":3}`))
	if resPkg.IsError {
		t.Fatalf("pkg frida run returned error: %s", resPkg.Content[0].Text)
	}

	if len(capturedArgs) != 2 {
		t.Fatalf("capturedArgs = %v, want 2 calls", capturedArgs)
	}
	if !slices.Contains(capturedArgs[0], "-p") || slices.Contains(capturedArgs[0], "-N") {
		t.Fatalf("numeric target args = %v, want -p", capturedArgs[0])
	}
	if !slices.Contains(capturedArgs[1], "-p") || slices.Contains(capturedArgs[1], "-N") {
		t.Fatalf("package target args = %v, want the identity-pinned -p", capturedArgs[1])
	}
}

// ---------- 2. IDA Pro 9.5 3-Tier Discovery & Space-Safe Headless ----------

func TestIDAResolution3TierAndAppBundleAndSpaceSafe(t *testing.T) {
	ws := t.TempDir()
	t.Setenv(envIDAPath, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")

	// Build a fake macOS .app bundle with both GUI `ida` and headless `idat`.
	appDir := filepath.Join(t.TempDir(), "IDA Professional 9.5.app")
	macOSDir := filepath.Join(appDir, "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guiBin := filepath.Join(macOSDir, "ida")
	idatBin := filepath.Join(macOSDir, "idat")
	if runtime.GOOS == "windows" {
		guiBin += ".exe"
		idatBin += ".exe"
	}
	if err := os.WriteFile(guiBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(idatBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Verify resolveIDAPathCandidate expands .app and upgrades GUI ida -> sibling idat.
	if got := resolveIDAPathCandidate(appDir); got != idatBin {
		t.Fatalf("resolveIDAPathCandidate(.app) = %q, want %q", got, idatBin)
	}
	if got := resolveIDAPathCandidate(guiBin); got != idatBin {
		t.Fatalf("resolveIDAPathCandidate(gui ida) = %q, want sibling %q", got, idatBin)
	}

	// Create artifact under workspace with spaces in directory name.
	sampleRel := "sub dir/libdemo.so"
	sampleAbs := filepath.Join(ws, "task1", sampleRel)
	if err := os.MkdirAll(filepath.Dir(sampleAbs), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sampleAbs, []byte("\x7fELF\x02\x01\x01\x00"), 0o640); err != nil {
		t.Fatal(err)
	}

	var gotReq ToolExecRequest
	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"ida"}},
				ToolPaths: map[string]string{"ida_app": appDir},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			gotReq = req
			for _, kv := range req.Env {
				if outPath, ok := strings.CutPrefix(kv, "REVLAB_IDA_OUT="); ok {
					_ = os.WriteFile(outPath, []byte(`{"function_count":3,"nodes":[]}`), 0o600)
				}
			}
			return ToolExecResult{ExitCode: 0, Stdout: "done"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Tier 3: auto_probe via ida_app
	res := srv.toolIDAAnalyze(context.Background(), json.RawMessage(`{"task_id":"task1","rel_path":"sub dir/libdemo.so"}`))
	if res.IsError {
		t.Fatalf("auto_probe IDA failed: %s", res.Content[0].Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatal(err)
	}
	if out["source"] != "auto_probe" || out["resolved_ida_path"] != idatBin {
		t.Fatalf("auto_probe result = %+v", out)
	}
	if !slices.Contains(gotReq.Env, "TVHEADLESS=1") {
		t.Fatalf("missing TVHEADLESS=1 in env: %v", gotReq.Env)
	}
	hasOutEnv := false
	for _, kv := range gotReq.Env {
		if strings.HasPrefix(kv, "REVLAB_IDA_OUT=") {
			hasOutEnv = true
		}
	}
	if !hasOutEnv {
		t.Fatalf("missing REVLAB_IDA_OUT in env: %v", gotReq.Env)
	}
	// Verify isolated -o temp .i64 and default embedded script -S without output path arg!
	hasIsolatedIDB, hasScript := false, false
	for _, arg := range gotReq.Args {
		if strings.HasPrefix(arg, "-o") && strings.HasSuffix(arg, "analysis.i64") {
			hasIsolatedIDB = true
		}
		if strings.HasPrefix(arg, "-S") && strings.Contains(arg, "batch_export_callgraph.py") {
			hasScript = true
		}
	}
	if !hasIsolatedIDB || !hasScript {
		t.Fatalf("unexpected IDA args: %v", gotReq.Args)
	}

	// Tier 2: REVLAB_IDA_PATH env overrides auto_probe.
	envBin := configTestBinary(t, t.TempDir(), "idat-env")
	t.Setenv(envIDAPath, envBin)
	gotBin, gotSrc, err := srv.resolveIDABinary()
	if err != nil || gotBin != envBin || gotSrc != "env" {
		t.Fatalf("tier 2 = (%q, %q, %v), want (%q, env, nil)", gotBin, gotSrc, err, envBin)
	}

	// Tier 1: tools.json override beats REVLAB_IDA_PATH env.
	ovBin := configTestBinary(t, t.TempDir(), "idat-override")
	tc := emptyToolConfig()
	tc.Overrides["ida"] = ovBin
	if err := saveToolConfig(srv.Config().ToolsConfigPath, tc); err != nil {
		t.Fatal(err)
	}
	gotBin, gotSrc, err = srv.resolveIDABinary()
	if err != nil || gotBin != ovBin || gotSrc != "override" {
		t.Fatalf("tier 1 = (%q, %q, %v), want (%q, override, nil)", gotBin, gotSrc, err, ovBin)
	}
}

// ---------- 3. Deobf radare2 Alias + YARA + Explicit Errors ----------

func TestToolConfigMirrorsAutoProbedAliasAndDeobfYARA(t *testing.T) {
	ws := t.TempDir()
	r2Bin := configTestBinary(t, t.TempDir(), "r2")
	yaraBin := configTestBinary(t, t.TempDir(), "yara")

	// Also verify non-executable resource overrides and Windows Program Files (x86) parens.
	resFile := filepath.Join(ws, "frida-server-android-arm64")
	if err := os.WriteFile(resFile, []byte("\x7fELF"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := emptyToolConfig()
	tc.Overrides["frida_server"] = resFile
	tc.CustomTools = []CustomToolSpec{{
		ID:       "mytool",
		Name:     "MyTool",
		Binary:   filepath.Join(ws, "Program Files (x86)", "tool"),
		ReadOnly: true,
	}}
	if err := tc.validate(); err != nil {
		t.Fatalf("ToolConfig.validate rejected parens in absolute path or frida_server: %v", err)
	}

	// Verify probeWithConfig mirrors auto-probed "radare2" -> "r2" and accepts frida_server resource.
	resProbe := probeWithConfig(context.Background(), Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"radare2", "yara"}},
				ToolPaths: map[string]string{"radare2": r2Bin, "yara": yaraBin},
			}
		},
	}, ToolConfig{Overrides: map[string]string{"frida_server": resFile}, Env: map[string]string{}, CustomTools: []CustomToolSpec{}})
	if resProbe.ToolPaths["r2"] != r2Bin {
		t.Fatalf("auto-probed radare2 not mirrored to r2: %+v", resProbe.ToolPaths)
	}
	if resProbe.ToolPaths["frida_server"] != resFile || resProbe.ToolErrors["frida_server"] != "" {
		t.Fatalf("resource override frida_server failed: paths=%+v errs=%+v", resProbe.ToolPaths, resProbe.ToolErrors)
	}

	// Create sample for toolDeobfRun.
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "sample.so"), []byte("\x7fELF UPX! .vmp0"), 0o640); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"radare2", "yara"}},
				ToolPaths: map[string]string{"radare2": r2Bin, "yara": yaraBin},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if req.Binary == r2Bin {
				return ToolExecResult{Stdout: `[{"name":"entry0","offset":4096}]`}, nil
			}
			if req.Binary == yaraBin {
				return ToolExecResult{Stdout: "RevLab_Packer_UPX sample.so\nRevLab_Protector_VMProtect sample.so\n"}, nil
			}
			return ToolExecResult{ExitCode: 1, Stderr: "unexpected binary"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res := srv.toolDeobfRun(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"sample.so","engine":"auto"}`))
	if res.IsError {
		t.Fatalf("toolDeobfRun auto failed: %s", res.Content[0].Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out["r2_functions_json"].(string), "entry0") {
		t.Fatalf("missing r2_functions_json: %+v", out)
	}
	matches, _ := out["yara_matches"].([]any)
	if len(matches) != 2 {
		t.Fatalf("yara_matches = %v, want 2 matches", matches)
	}

	// Explicit error when requested engine fails (no silent fallback!).
	srvFail, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"yara"}},
				ToolPaths: map[string]string{"yara": yaraBin},
			}
		},
		CommandRunner: func(_ context.Context, _ ToolExecRequest) (ToolExecResult, error) {
			return ToolExecResult{ExitCode: 2, Stderr: "syntax error in rules"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	failRes := srvFail.toolDeobfRun(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"sample.so","engine":"yara"}`))
	if !failRes.IsError || !strings.Contains(failRes.Content[0].Text, "syntax error") {
		t.Fatalf("expected explicit yara error, got: %+v", failRes)
	}
}

// ---------- 4. Unicorn /v1/emulate/boundary & >4 MiB Layout ----------

func TestEmulateBoundaryRouteAndLargeBinaryValidation(t *testing.T) {
	var capturedStdin string
	srv, err := NewServer(Config{
		Token:         "tok",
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
			return ToolExecResult{
				Stdout: `{"ok":true,"arch":"arm64","code_size":8,"entry_offset":"0x0","crash_detected":false,"cases":[{"input":{"x0":2,"x1":3},"registers":{"x0":5},"return_reg":"x0","return_value":5,"pc":"0x520000","steps":2,"fault":false,"error":""}]}`,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated -> 401
	if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "", map[string]any{"code_hex": "0000018bc0035fd6"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rec.Code)
	}
	// Bad arch -> 400
	if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "tok", map[string]any{"arch": "mips999", "code_hex": "0000018b"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad arch status = %d, want 400", rec.Code)
	}
	// Negative entry_addr -> 400
	if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "tok", map[string]any{"arch": "arm64", "code_hex": "0000018b", "entry_addr": "-4"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative entry_addr status = %d, want 400", rec.Code)
	}
	// Valid ARM64 add x0, x0, x1; ret -> 200
	rec, body := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "tok", map[string]any{
		"arch":     "arm64",
		"code_hex": "0000018bc0035fd6",
		"inputs":   []map[string]any{{"x0": 2, "x1": 3}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if body["ok"] != true || body["arch"] != "arm64" || body["crash_detected"] != false {
		t.Fatalf("unexpected body: %+v", body)
	}
	if !strings.Contains(capturedStdin, `"code_hex":"0000018bc0035fd6"`) {
		t.Fatalf("stdin payload missing code_hex: %s", capturedStdin)
	}
	// Verify embedded runner script computes dynamic stack_base > code_base + 5 MiB (no 0x00800000 hardcode!).
	if strings.Contains(embeddedUnicornRunnerScript, "stack_base = 0x00800000") {
		t.Fatal("embeddedUnicornRunnerScript must not hardcode stack_base = 0x00800000")
	}
}

// ---------- 5. Ghidra PostScript, NeverD 256-char & CustomToolRun ----------

func TestGhidraPostScriptAndCustomToolRun(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "libtest.so"), []byte("\x7fELF"), 0o640); err != nil {
		t.Fatal(err)
	}
	ghidraBin := configTestBinary(t, t.TempDir(), "analyzeHeadless")
	customBin := configTestBinary(t, t.TempDir(), "myscanner")

	var gotGhidraReq ToolExecRequest
	var gotCustomReq ToolExecRequest
	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"ghidra"}},
				ToolPaths: map[string]string{"ghidra": ghidraBin},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if filepath.Base(req.Binary) == filepath.Base(ghidraBin) {
				gotGhidraReq = req
				for _, kv := range req.Env {
					if p, ok := strings.CutPrefix(kv, "REVLAB_GHIDRA_OUT="); ok {
						_ = os.WriteFile(p, []byte(`{"function_count":2,"nodes":[{"id":"native:libtest.so!0x100"}]}`), 0o600)
					}
				}
				return ToolExecResult{ExitCode: 0, Stdout: "INFO analyzeHeadless ok"}, nil
			}
			if filepath.Base(req.Binary) == filepath.Base(customBin) {
				gotCustomReq = req
				return ToolExecResult{ExitCode: 0, Stdout: "custom-ok"}, nil
			}
			return ToolExecResult{ExitCode: 1}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	gRes := srv.toolGhidraAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"libtest.so"}`))
	if gRes.IsError {
		t.Fatalf("toolGhidraAnalyze failed: %s", gRes.Content[0].Text)
	}
	if !slices.Contains(gotGhidraReq.Args, "-postScript") || !slices.Contains(gotGhidraReq.Args, "-scriptPath") {
		t.Fatalf("ghidra args missing -scriptPath / -postScript: %v", gotGhidraReq.Args)
	}
	if !strings.Contains(gRes.Content[0].Text, `"function_count": 2`) {
		t.Fatalf("ghidra result missing parsed export: %s", gRes.Content[0].Text)
	}

	// Register read-only custom tool via replaceToolConfig and run revlab_custom_tool_run.
	tc := emptyToolConfig()
	tc.CustomTools = []CustomToolSpec{
		{ID: "myscanner", Name: "MyScanner", Binary: customBin, ReadOnly: true},
		{ID: "mutator", Name: "Mutator", Binary: customBin, ReadOnly: false},
	}
	if _, err := srv.replaceToolConfig(context.Background(), tc); err != nil {
		t.Fatal(err)
	}
	cRes := srv.toolCustomToolRun(context.Background(), json.RawMessage(`{"tool_id":"myscanner","task_id":"t1","rel_path":"libtest.so","extra_args":["--json"]}`))
	if cRes.IsError || !strings.Contains(cRes.Content[0].Text, "custom-ok") {
		t.Fatalf("custom tool run failed: %+v", cRes)
	}
	if gotCustomReq.Binary != customBin || len(gotCustomReq.Args) != 2 || gotCustomReq.Args[0] != "--json" {
		t.Fatalf("unexpected custom tool exec: %+v", gotCustomReq)
	}
	// Non-read-only or unregistered custom tools must be refused.
	if r := srv.toolCustomToolRun(context.Background(), json.RawMessage(`{"tool_id":"mutator","task_id":"t1","rel_path":"libtest.so"}`)); !r.IsError {
		t.Fatalf("non-read-only custom tool was allowed")
	}
	if r := srv.toolCustomToolRun(context.Background(), json.RawMessage(`{"tool_id":"unknown","task_id":"t1","rel_path":"libtest.so"}`)); !r.IsError {
		t.Fatalf("unregistered custom tool was allowed")
	}
}

// ---------- 6. Security: LLDB Allowlist, safeJoin Dangling Symlink, Activity Quoting ----------

func TestLLDBAllowlistBlocksPrefixAndEnvBypasses(t *testing.T) {
	bypasses := []string{
		"breakpoint set -n main --comm bt",
		"breakpoint set -n main --py mod.Cls",
		`breakpoint set -n main --c"omm" bt`,
		`breakpoint set -n main -'C' bt`,
		`breakpoint set -n main \-C bt`,
		"process launch --sh=/bin/sh",
		"process launch --shell-exp true",
		"process launch -v DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
		"process launch --environment FOO=BAR",
		"process launch -E FOO=BAR",
		"memory read --out /tmp/leak 0x1000",
		"disassemble --unknown-flag",
	}
	for _, cmd := range bypasses {
		err := validateLLDBCommand(cmd)
		if err == nil {
			t.Errorf("validateLLDBCommand(%q) allowed, want refused", cmd)
		} else if !errors.Is(err, errLLDBNotAllowed) {
			t.Errorf("validateLLDBCommand(%q) error %v does not wrap errLLDBNotAllowed", cmd, err)
		}
	}
}

func TestSafeJoinFailsClosedOnDanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	root := t.TempDir()
	// Create a dangling symlink inside workspace pointing outside workspace!
	dangling := filepath.Join(root, "escape-link")
	if err := os.Symlink("/nonexistent-outside-revlab/secret.bin", dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := safeJoin(root, "escape-link"); err == nil {
		t.Fatalf("safeJoin allowed dangling symlink directly")
	}
	if _, err := safeJoin(root, "escape-link/subfile.bin"); err == nil {
		t.Fatalf("safeJoin allowed child under dangling symlink")
	}
}

func TestSecurityRegexesAndActivitySingleQuoting(t *testing.T) {
	if reSafeFlagArg.MatchString("-leading-dash") {
		t.Fatal("reSafeFlagArg must reject leading '-'")
	}
	if reNonNegOffset.MatchString("-0x10") || reNonNegOffset.MatchString("-1") {
		t.Fatal("reNonNegOffset must reject negative values")
	}
	if !reNonNegOffset.MatchString("0x14a20") || !reNonNegOffset.MatchString("0") {
		t.Fatal("reNonNegOffset must accept non-negative hex/dec")
	}

	// Verify toolDeviceExec single-quotes Activity containing '$' to prevent shell expansion.
	var gotArgs []string
	srv := newFridaTestServer(t, &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			gotArgs = req.Args
			return ToolExecResult{ExitCode: 0}, nil
		},
	}, "", fakeFridaPy, nil)

	res := srv.toolDeviceExec(context.Background(), json.RawMessage(`{"device_id":"emulator-5554","action":"launch","package":"com.demo.app","activity":".Main$InnerActivity"}`))
	if res.IsError {
		t.Fatalf("toolDeviceExec launch failed: %s", res.Content[0].Text)
	}
	wantComp := "'com.demo.app/.Main$InnerActivity'"
	if !slices.Contains(gotArgs, wantComp) {
		t.Fatalf("launch args = %v, want single-quoted component %s", gotArgs, wantComp)
	}
}

func TestRunningAVDsProbesOnlineEmulatorEvenWhenLDPlayerPresent(t *testing.T) {
	probed := false
	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			if strings.Join(req.Args, " ") == "-s emulator-5554 emu avd name" {
				probed = true
				return ToolExecResult{Stdout: "Pixel_8_API_35\nOK\n"}, nil
			}
			return ToolExecResult{ExitCode: 1}, nil
		},
	}
	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	snap := srv.Snapshot()
	// Simulate LDPlayer heuristic misclassifying emulator-5554 as EmuLDPlayer.
	devices := []revlab.DeviceSummary{
		{ID: "emulator-5554", Kind: revlab.EmuLDPlayer, Online: true},
	}
	got := srv.runningAVDs(context.Background(), snap, devices)
	if !probed || got["Pixel_8_API_35"] != "emulator-5554" {
		t.Fatalf("runningAVDs failed when Kind=EmuLDPlayer: probed=%v got=%v", probed, got)
	}
}
