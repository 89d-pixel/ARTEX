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
