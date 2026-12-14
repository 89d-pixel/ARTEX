package hostd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/Autumn-27/artex/revlab"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestPlatformMatrix(t *testing.T) {
	for _, ios := range []bool{true, false} {
		for _, tools := range []bool{true, false} {
			p := ProbeResult{Devices: []revlab.DeviceSummary{{Platform: revlab.PlatformIOS, Online: ios}}}
			if tools {
				p.PythonPath = "python"
				p.PythonModules = map[string]bool{"unicorn": true, "frida": true}
				p.ToolPaths = map[string]string{"unidbg": "checkout", "lldb": "lldb", "pymobiledevice3": "pymobiledevice3"}
			}
			m := BuildCapabilityMatrix(p).PlatformAdapters
			if !m.Valid() || m.IOSOnline != ios || m.Adapters[0].Acceptance != "not_run" || m.Adapters[3].Acceptance != "unsupported" || (m.Adapters[2].Read == "boundary") != tools {
				t.Fatalf("bad capabilities: %+v", m)
			}
			m.Adapters[1].Spawn = true
			if m.Valid() {
				t.Fatal("spawn promoted")
			}
			m.Adapters[1].Spawn = false
			m.Adapters[0].Acceptance = "passed"
			if m.Valid() {
				t.Fatal("false acceptance")
			}
		}
	}
}

func TestPlatformLocalFileSession(t *testing.T) {
	lldb, err := exec.LookPath("lldb")
	if err != nil {
		t.Skip("not_run: LLDB missing")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	m := NewDebugSessionManager(1, time.Minute, nil)
	defer m.CloseAll()
	owner := DebugSessionOwnership{TargetID: "self", ProjectID: "p", Actor: "tester"}
	v, err := m.Create(ctx, DebugSessionSpec{Backend: "lldb", DebuggerBin: lldb, BinaryPath: exe, PermissionMode: "observe", OwnerTargetID: owner.TargetID, OwnerProjectID: owner.ProjectID, OwnerActor: owner.Actor})
	if err != nil {
		t.Fatal(err)
	}
	if v.State != "ready" || v.PID != 0 || len(m.ListFiltered(owner)) != 1 || len(m.ListFiltered(DebugSessionOwnership{Actor: "other"})) != 0 {
		t.Fatal("bad session identity")
	}
	if err := m.CloseWithOwnership(v.SessionID, owner); err != nil || len(m.ListFiltered(owner)) != 0 {
		t.Fatalf("close: %v", err)
	}
	t.Logf("LLDB file only: magic=%x sha256=%x state=%s closed; attach/restore not_run", raw[:4], sha256.Sum256(raw), v.State)
}

func TestPlatformRealUnicorn(t *testing.T) {
	py := os.Getenv("ARTEX_P4B_PYTHON")
	if py == "" {
		t.Skip("not_run: ARTEX_P4B_PYTHON unset")
	}
	if err := exec.CommandContext(t.Context(), py, "-c", "import unicorn").Run(); err != nil {
		t.Skip("not_run: no Unicorn module")
	}
	srv, err := NewServer(Config{Token: "test", WorkspaceRoot: t.TempDir(), Prober: func(context.Context, Config) ProbeResult {
		return ProbeResult{Host: revlab.HostNode{ID: "local", OS: hostOSValue(), Online: true}, PythonPath: py, PythonModules: map[string]bool{"unicorn": true}}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	rec, _ := doJSON(t, srv, "POST", "/v1/emulate/boundary", "test", map[string]any{"arch": "arm64", "code_hex": "0000018bc0035fd6", "inputs": []map[string]any{{"x0": 2, "x1": 3}}})
	var v EmulateBoundaryResponse
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.ExecutionPlane != "emulated" || !v.OK || len(v.Cases) != 1 || v.Cases[0].ReturnValue != 5 || v.Cases[0].Fault {
		t.Fatalf("unicorn: %d %s", rec.Code, rec.Body.String())
	}
	t.Logf("%s %s: 2+3=%d steps=%d", v.ExecutionPlane, v.Arch, v.Cases[0].ReturnValue, v.Cases[0].Steps)
}
