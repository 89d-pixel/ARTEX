package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

func TestNativeFridaTraceAcceptsCompleteOutputAfterWaitDelay(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		stdout string
		status int
	}{
		{name: "complete JSON", stdout: `{"ok":true,"hooked_count":1,"hits":[{"node_id":"native:fixture_score","name":"fixture_score","hit_count":3}]}`, status: 200},
		{name: "partial JSON still fails", stdout: `{"ok":true,"hooked_count":1`, status: 502},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv, err := NewServer(Config{WorkspaceRoot: t.TempDir(), Prober: func(context.Context, Config) ProbeResult {
				return ProbeResult{PythonPath: "/python", PythonModules: map[string]bool{"frida": true}}
			}, CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
				if req.Binary == "/python" {
					return ToolExecResult{ExitCode: -1, Stdout: test.stdout}, exec.ErrWaitDelay
				}
				return ToolExecResult{Stdout: exe + " Mon Dec 14 10:00:00 2026\n"}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			body, _ := json.Marshal(NativeFridaTraceRequest{PID: os.Getpid(), DurationSec: 3, Targets: []FridaTraceTarget{{NodeID: "native:fixture_score", Name: "fixture_score", Lang: "native"}}})
			req := httptest.NewRequest(http.MethodPost, "/v1/native/frida/trace", bytes.NewReader(body))
			req.Host = "localhost"
			res := httptest.NewRecorder()
			srv.Handler().ServeHTTP(res, req)
			if res.Code != test.status {
				t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
			}
			if test.status == 200 {
				var result NativeFridaTraceResult
				if json.Unmarshal(res.Body.Bytes(), &result) != nil || !result.OK || len(result.Hits) != 1 || result.Hits[0].HitCount != 3 || result.ProcessSHA256 == "" {
					t.Fatalf("bad result: %s", res.Body.String())
				}
			}
		})
	}
}

func TestNativeFridaCapabilityDeclaresOnlyLocalRestartTrace(t *testing.T) {
	m := platformMatrix(func(id string) bool { return id == "frida_python" }, false)
	n := m.Adapters[1]
	if !m.Valid() || n.Attach != "local" || n.ExecutionPlane != "frida" || n.Read != "trace" || !n.Restore || n.Modify || n.Spawn || n.Limitation != "local_restart_trace_only" {
		t.Fatalf("overstated native capability: %+v", n)
	}
	if got := platformMatrix(func(string) bool { return false }, false); got.Adapters[1].Restore {
		t.Fatal("restore declared without Frida")
	}
}

func TestNativeFridaWaitDelayIsNotIgnoredWithoutOutput(t *testing.T) {
	srv, err := NewServer(Config{WorkspaceRoot: t.TempDir(), Prober: func(context.Context, Config) ProbeResult {
		return ProbeResult{PythonPath: "/python", PythonModules: map[string]bool{"frida": true}}
	}, CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
		if req.Binary == "/python" {
			return ToolExecResult{ExitCode: -1}, exec.ErrWaitDelay
		}
		exe, _ := os.Executable()
		return ToolExecResult{Stdout: exe + " Mon Dec 14 10:00:00 2026\n"}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	body, _ := json.Marshal(NativeFridaTraceRequest{PID: os.Getpid(), DurationSec: 3, Targets: []FridaTraceTarget{{NodeID: "native:fixture_score", Name: "fixture_score", Lang: "native"}}})
	res := httptest.NewRecorder()
	srv.handleNativeFridaTrace(res, httptest.NewRequest(http.MethodPost, "/v1/native/frida/trace", bytes.NewReader(body)))
	if res.Code != 502 {
		t.Fatalf("WaitDelay without output was hidden: %d %s", res.Code, res.Body.String())
	}
}

func TestNativeProcessIdentityRejectsInvalidPID(t *testing.T) {
	srv := &Server{}
	if _, err := srv.nativeProcessIdentity(t.Context(), 1); err == nil {
		t.Fatal("invalid PID accepted")
	}
}
