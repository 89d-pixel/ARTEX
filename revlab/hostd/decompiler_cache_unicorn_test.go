package hostd

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab"
)

func TestIDAPersistentCacheReuseDecompileAddrsAndLargeExportSummary(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	samplePath := filepath.Join(sampleDir, "target.so")
	if err := os.WriteFile(samplePath, []byte("\x7fELF\x02\x01\x01\x00cache-test-binary"), 0o640); err != nil {
		t.Fatal(err)
	}
	idaBin := configTestBinary(t, t.TempDir(), "idat")

	var calls []ToolExecRequest
	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"ida"}},
				ToolPaths: map[string]string{"ida": idaBin},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			calls = append(calls, req)
			// Simulate IDA writing .i64 on first run (-o<idbPath>) and export JSON on every run.
			for _, arg := range req.Args {
				if idb, ok := strings.CutPrefix(arg, "-o"); ok {
					_ = os.WriteFile(idb, []byte("FAKE_IDB_DATABASE_BYTES"), 0o600)
				}
			}
			for _, kv := range req.Env {
				if outPath, ok := strings.CutPrefix(kv, "REVLAB_IDA_OUT="); ok {
					// On second call, emit >32KB valid JSON to verify clean summary + artifact persistence!
					if len(calls) == 2 {
						nodes := make([]map[string]any, 0, 200)
						for i := 0; i < 200; i++ {
							nodes = append(nodes, map[string]any{
								"id":           "native:target.so!0x1000",
								"name":         "sub_long_business_function_name_padding_for_size",
								"origin":       "app_code",
								"bb_count":     12,
								"max_in_degree": 4,
								"padding":      strings.Repeat("x", 180),
							})
						}
						raw, _ := json.Marshal(map[string]any{
							"input_file":                  samplePath,
							"processor":                   "ARM64",
							"total_function_count":        500,
							"function_count":              len(nodes),
							"edge_count":                  10,
							"nodes":                       nodes,
							"string_xrefs":                []map[string]any{{"addr": "0x2000", "value": "secret", "refs": []map[string]any{{"func_addr": "0x1000", "func_name": "sub_1000"}}}},
							"requested_decompile_targets": []string{"0x14a20", "sub_1000"},
							"decompiled":                  map[string]string{"sub_14a20": "int sub_14a20() { return 42; }"},
						})
						_ = os.WriteFile(outPath, raw, 0o600)
					} else {
						_ = os.WriteFile(outPath, []byte(`{"input_file":"target.so","function_count":2,"nodes":[{"id":"native:target.so!0x1000","origin":"app_code"}]}`), 0o600)
					}
				}
			}
			return ToolExecResult{ExitCode: 0, Stdout: "ok"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Call 1: cache miss -> passes -o<cacheDir>/analysis.i64 and REVLAB_IDA_SAVE_IDB=1
	res1 := srv.toolIDAAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"target.so"}`))
	if res1.IsError {
		t.Fatalf("first IDA call failed: %s", res1.Content[0].Text)
	}
	var out1 map[string]any
	if err := json.Unmarshal([]byte(res1.Content[0].Text), &out1); err != nil {
		t.Fatal(err)
	}
	if out1["cache_hit"] != false {
		t.Fatalf("call 1 cache_hit = %v, want false", out1["cache_hit"])
	}
	if !strings.HasPrefix(out1["cache_dir"].(string), "decompiler-cache/ida-") {
		t.Fatalf("unexpected cache_dir: %v", out1["cache_dir"])
	}
	if !slices.Contains(calls[0].Env, "REVLAB_IDA_SAVE_IDB=1") {
		t.Fatalf("call 1 missing REVLAB_IDA_SAVE_IDB=1: %v", calls[0].Env)
	}

	// Call 2: cache hit! Reuses analysis.i64 directly (no -o), forwards REVLAB_IDA_DECOMPILE_ADDRS,
	// and summarizes >32KB JSON cleanly without mid-JSON slicing!
	res2 := srv.toolIDAAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"target.so","decompile_addrs":["0x14a20","sub_1000"]}`))
	if res2.IsError {
		t.Fatalf("second IDA call failed: %s", res2.Content[0].Text)
	}
	var out2 map[string]any
	if err := json.Unmarshal([]byte(res2.Content[0].Text), &out2); err != nil {
		t.Fatalf("second IDA response is not valid JSON: %v", err)
	}
	if out2["cache_hit"] != true {
		t.Fatalf("call 2 cache_hit = %v, want true", out2["cache_hit"])
	}
	for _, arg := range calls[1].Args {
		if strings.HasPrefix(arg, "-o") {
			t.Fatalf("cache hit must reopen cached .i64 directly without -o, got args: %v", calls[1].Args)
		}
	}
	if !slices.Contains(calls[1].Env, "REVLAB_IDA_DECOMPILE_ADDRS=0x14a20,sub_1000") {
		t.Fatalf("call 2 missing REVLAB_IDA_DECOMPILE_ADDRS: %v", calls[1].Env)
	}
	if out2["export_truncated"] != true {
		t.Fatalf("expected export_truncated=true for >32KB export, got %v", out2["export_truncated"])
	}
	artifactRel, _ := out2["export_artifact_path"].(string)
	runID2, _ := out2["run_id"].(string)
	if runID2 == "" || !strings.HasPrefix(artifactRel, "decompiler-cache/ida-") || !strings.HasSuffix(artifactRel, "export-"+runID2+".json") {
		t.Fatalf("unexpected export_artifact_path=%q run_id=%q", artifactRel, runID2)
	}
	// Verify full artifact file exists on disk and parses cleanly as JSON with all 200 nodes.
	fullRaw, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(artifactRel)))
	if err != nil {
		t.Fatalf("read persisted artifact: %v", err)
	}
	var fullParsed map[string]any
	if err := json.Unmarshal(fullRaw, &fullParsed); err != nil {
		t.Fatalf("persisted artifact invalid JSON: %v", err)
	}
	if len(fullParsed["nodes"].([]any)) != 200 {
		t.Fatalf("persisted artifact lost nodes: got %d", len(fullParsed["nodes"].([]any)))
	}
	// Inline summary must preserve decompiled output and cap nodes cleanly.
	expObj := out2["export"].(map[string]any)
	if expObj["_truncated"] != true || len(expObj["nodes"].([]any)) != 80 {
		t.Fatalf("unexpected inline export summary: _truncated=%v nodes=%d", expObj["_truncated"], len(expObj["nodes"].([]any)))
	}
	decMap := expObj["decompiled"].(map[string]any)
	if !strings.Contains(decMap["sub_14a20"].(string), "return 42") {
		t.Fatalf("inline summary dropped decompiled output: %+v", decMap)
	}

	// Reject unsafe decompile_addrs selector
	badRes := srv.toolIDAAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"target.so","decompile_addrs":["--bad-flag"]}`))
	if !badRes.IsError {
		t.Fatalf("expected error for leading-dash decompile_addrs")
	}
}

func TestGhidraPersistentProjectCacheAndDecompileAddrs(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "app.bin"), []byte("\x7fELFghidra-cache"), 0o640); err != nil {
		t.Fatal(err)
	}
	ghidraBin := configTestBinary(t, t.TempDir(), "analyzeHeadless")

	var calls []ToolExecRequest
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
			// Simulate Ghidra creating <projDir>/revlab_proj.gpr on import
			if len(req.Args) >= 2 && slices.Contains(req.Args, "-import") {
				_ = os.WriteFile(filepath.Join(req.Args[0], req.Args[1]+".gpr"), []byte("GPR"), 0o600)
			}
			for _, kv := range req.Env {
				if outPath, ok := strings.CutPrefix(kv, "REVLAB_GHIDRA_OUT="); ok {
					_ = os.WriteFile(outPath, []byte(`{"program":"app.bin","function_count":5,"decompiled":{"main":"int main(){return 0;}"}}`), 0o600)
				}
			}
			return ToolExecResult{ExitCode: 0, Stdout: "ok"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// First call: imports and persists project (must NOT pass -deleteProject)
	res1 := srv.toolGhidraAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"app.bin"}`))
	if res1.IsError {
		t.Fatalf("ghidra call 1 failed: %s", res1.Content[0].Text)
	}
	var out1 map[string]any
	_ = json.Unmarshal([]byte(res1.Content[0].Text), &out1)
	if out1["cache_hit"] != false {
		t.Fatalf("call 1 cache_hit = %v, want false", out1["cache_hit"])
	}
	if slices.Contains(calls[0].Args, "-deleteProject") || !slices.Contains(calls[0].Args, "-import") {
		t.Fatalf("call 1 args should import without -deleteProject: %v", calls[0].Args)
	}

	// Second call: reuses cached .gpr with -process + -noanalysis and passes target_addrs!
	res2 := srv.toolGhidraAnalyze(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"app.bin","target_addrs":"main,0x401000"}`))
	if res2.IsError {
		t.Fatalf("ghidra call 2 failed: %s", res2.Content[0].Text)
	}
	var out2 map[string]any
	_ = json.Unmarshal([]byte(res2.Content[0].Text), &out2)
	if out2["cache_hit"] != true {
		t.Fatalf("call 2 cache_hit = %v, want true", out2["cache_hit"])
	}
	if !slices.Contains(calls[1].Args, "-process") || !slices.Contains(calls[1].Args, "-noanalysis") {
		t.Fatalf("call 2 should reuse cached project via -process -noanalysis: %v", calls[1].Args)
	}
	if !slices.Contains(calls[1].Env, "REVLAB_GHIDRA_DECOMPILE_ADDRS=main,0x401000") {
		t.Fatalf("call 2 missing REVLAB_GHIDRA_DECOMPILE_ADDRS: %v", calls[1].Env)
	}
}

func TestEmulateBoundaryThumbMipsAndWin64ABI(t *testing.T) {
	var lastStdin string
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
			lastStdin = string(req.Stdin)
			return ToolExecResult{
				Stdout: `{"ok":true,"arch":"thumb","code_size":4,"entry_offset":"0x0","crash_detected":false,"cases":[]}`,
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		arch     string
		wantArch string
		abi      string
		wantABI  string
	}{
		{"thumb", "thumb", "", "auto"},
		{"mips", "mips", "", "auto"},
		{"mipsel", "mipsel", "", "auto"},
		{"x86_64", "x86_64", "win64", "win64"},
	} {
		rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "tok", map[string]any{
			"arch":     tc.arch,
			"abi":      tc.abi,
			"code_hex": "40187047",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("arch=%s abi=%s status=%d body=%s", tc.arch, tc.abi, rec.Code, rec.Body.String())
		}
		if !strings.Contains(lastStdin, `"arch":"`+tc.wantArch+`"`) || !strings.Contains(lastStdin, `"abi":"`+tc.wantABI+`"`) {
			t.Fatalf("unexpected stdin for %+v: %s", tc, lastStdin)
		}
	}

	// Bad ABI -> 400
	if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulate/boundary", "tok", map[string]any{
		"arch": "x86_64", "abi": "invalid_abi", "code_hex": "c3",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad abi status = %d, want 400", rec.Code)
	}
}

func TestStaticTriageOptionalDIEC(t *testing.T) {
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "t1")
	if err := os.MkdirAll(sampleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "sample.exe"), []byte("MZ\x90\x00"), 0o640); err != nil {
		t.Fatal(err)
	}
	diecBin := configTestBinary(t, t.TempDir(), "diec")

	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{
				Host:      revlab.HostNode{ID: "h", OS: hostOSValue(), Online: true, Tools: []string{"diec"}},
				ToolPaths: map[string]string{"diec": diecBin},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if req.Binary == diecBin {
				return ToolExecResult{ExitCode: 0, Stdout: `{"detects":[{"filetype":"PE64","values":[{"name":"UPX"}]}]}`}, nil
			}
			return ToolExecResult{ExitCode: 1}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res := srv.toolStaticTriage(context.Background(), json.RawMessage(`{"task_id":"t1","rel_path":"sample.exe"}`))
	if res.IsError {
		t.Fatalf("toolStaticTriage failed: %s", res.Content[0].Text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatal(err)
	}
	if out["diec"] == nil {
		t.Fatalf("expected diec parsed JSON in triage output: %+v", out)
	}
}
