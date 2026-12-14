package hostd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeverDMCPToolValidationAndExecution(t *testing.T) {
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "42", "revlab")
	if err := os.MkdirAll(sampleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "libtest.so"), []byte("\x7fELF\x02\x01\x01\x00"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotReq ToolExecRequest
	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		HostID:        "test-neverd",
		Token:         "secret-token",
		Prober: func(_ context.Context, _ Config) ProbeResult {
			return ProbeResult{
				ToolPaths: map[string]string{"neverd": "/usr/local/bin/neverd"},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			gotReq = req
			return ToolExecResult{
				ExitCode: 0,
				Stdout:   `{"functions":[{"name":"main","addr":"0x1000"}]}`,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Verify revlab_neverd_analyze is advertised in MCP catalog.
	found := false
	for _, tool := range srv.mcpToolCatalog() {
		if tool.Name == "revlab_neverd_analyze" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("revlab_neverd_analyze missing from mcpToolCatalog")
	}

	// Reject disallowed subcommand (e.g. patch-bytes).
	badAction, _ := json.Marshal(map[string]any{
		"task_id":  "42",
		"rel_path": "revlab/libtest.so",
		"action":   "patch-bytes",
	})
	res := srv.dispatchMCPTool(context.Background(), "revlab_neverd_analyze", badAction)
	if !res.IsError {
		t.Fatalf("expected error for mutating/disallowed neverd action")
	}

	// Reject flag injection via func.
	badFunc, _ := json.Marshal(map[string]any{
		"task_id":  "42",
		"rel_path": "revlab/libtest.so",
		"action":   "disasm",
		"func":     "--output=/tmp/pwn",
	})
	res = srv.dispatchMCPTool(context.Background(), "revlab_neverd_analyze", badFunc)
	if !res.IsError {
		t.Fatalf("expected error for flag injection in func")
	}

	// Valid disasm invocation includes --annotate, --func=0x1000, --json and confined path.
	okArgs, _ := json.Marshal(map[string]any{
		"task_id":  "42",
		"rel_path": "revlab/libtest.so",
		"action":   "disasm",
		"func":     "0x1000",
	})
	res = srv.dispatchMCPTool(context.Background(), "revlab_neverd_analyze", okArgs)
	if res.IsError {
		t.Fatalf("unexpected error: %+v", res)
	}
	if gotReq.Binary != "/usr/local/bin/neverd" {
		t.Fatalf("unexpected binary: %q", gotReq.Binary)
	}
	joined := strings.Join(gotReq.Args, " ")
	for _, want := range []string{"disasm", "--annotate", "--func=0x1000", "--json", "libtest.so"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in args %q", want, joined)
		}
	}
}

func TestNeverDMobileOutputDirAndExtractedLibs(t *testing.T) {
	ws := t.TempDir()
	sampleDir := filepath.Join(ws, "5", "revlab")
	if err := os.MkdirAll(sampleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sampleDir, "com.xt.launcher-2932fdf05c2b.apk"), []byte("PK\x03\x04fakeapk"), 0o600); err != nil {
		t.Fatal(err)
	}

	var capturedOutDir string
	srv, err := NewServer(Config{
		WorkspaceRoot: ws,
		HostID:        "test-neverd-mobile",
		Token:         "secret-token",
		Prober: func(_ context.Context, _ Config) ProbeResult {
			return ProbeResult{
				ToolPaths: map[string]string{"neverd": "/usr/local/bin/neverd"},
			}
		},
		CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
			if len(req.Args) < 5 || req.Args[0] != "mobile" {
				t.Errorf("unexpected mobile args: %v", req.Args)
			}
			outIdx := -1
			for i := 0; i < len(req.Args)-1; i++ {
				if req.Args[i] == "-o" {
					outIdx = i + 1
					break
				}
			}
			if outIdx < 0 {
				t.Fatalf("expected -o <new-output-directory> in args %v", req.Args)
			}
			capturedOutDir = req.Args[outIdx]

			// Parent directory (<task_workspace>/neverd-mobile) must exist.
			realWS, err := filepath.EvalSymlinks(ws)
			if err != nil {
				t.Fatalf("EvalSymlinks(ws): %v", err)
			}
			wantParent := filepath.Join(realWS, "5", "neverd-mobile")
			if filepath.Dir(capturedOutDir) != wantParent {
				t.Fatalf("output dir parent = %q, want %q", filepath.Dir(capturedOutDir), wantParent)
			}
			if st, err := os.Stat(wantParent); err != nil || !st.IsDir() {
				t.Fatalf("expected parent dir %q to exist: err=%v", wantParent, err)
			}

			// Leaf directory MUST NOT pre-exist when neverd starts.
			if _, err := os.Lstat(capturedOutDir); !os.IsNotExist(err) {
				t.Fatalf("leaf dir %q must not pre-exist before neverd runs (err=%v)", capturedOutDir, err)
			}

			// Simulate neverd mobile creating the output directory and unpacking native libs + dex.
			libDir := filepath.Join(capturedOutDir, "lib", "arm64-v8a")
			if err := os.MkdirAll(libDir, 0o755); err != nil {
				t.Fatalf("mkdir fake mobile output: %v", err)
			}
			for rel, data := range map[string][]byte{
				"lib/arm64-v8a/libxt_guard.so": []byte("\x7fELF\x02\x01\x01\x00"),
				"classes.dex":                  []byte("dex\n035\x00"),
				"AndroidManifest.xml":          []byte("<manifest/>"),
			} {
				if err := os.WriteFile(filepath.Join(capturedOutDir, filepath.FromSlash(rel)), data, 0o600); err != nil {
					t.Fatalf("write fake output %s: %v", rel, err)
				}
			}
			return ToolExecResult{
				ExitCode: 0,
				Stdout:   `{"status":"ok","schema_version":1}`,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	args, _ := json.Marshal(map[string]any{
		"task_id":  "5",
		"rel_path": "revlab/com.xt.launcher-2932fdf05c2b.apk",
		"action":   "mobile",
	})
	res := srv.dispatchMCPTool(context.Background(), "revlab_neverd_analyze", args)
	if res.IsError {
		t.Fatalf("unexpected MCP error: %+v", res)
	}
	if len(res.Content) == 0 {
		t.Fatalf("empty MCP response content")
	}
	var out struct {
		Action              string   `json:"action"`
		ExitCode            int      `json:"exit_code"`
		OutputDir           string   `json:"output_dir"`
		ExtractedNativeLibs []string `json:"extracted_native_libs"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("decode MCP output: %v (raw=%s)", err, res.Content[0].Text)
	}
	if out.Action != "mobile" || out.ExitCode != 0 {
		t.Fatalf("unexpected mobile result: %+v", out)
	}
	if !strings.HasPrefix(out.OutputDir, "neverd-mobile/com.xt.launcher-2932fdf05c2b-") {
		t.Fatalf("unexpected output_dir: %q", out.OutputDir)
	}
	wantDex := out.OutputDir + "/classes.dex"
	wantSO := out.OutputDir + "/lib/arm64-v8a/libxt_guard.so"
	if len(out.ExtractedNativeLibs) != 2 || out.ExtractedNativeLibs[0] != wantDex || out.ExtractedNativeLibs[1] != wantSO {
		t.Fatalf("extracted_native_libs = %v, want [%q %q]", out.ExtractedNativeLibs, wantDex, wantSO)
	}
}
