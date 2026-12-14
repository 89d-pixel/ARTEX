package hostd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

func TestPlatformCheckMatrix(t *testing.T) {
	t.Setenv("REVLAB_UNIDBG_CHECK_CLASSPATH", "")
	for _, tc := range []struct {
		online, tools bool
		reason        string
	}{{false, false, "no_device"}, {true, false, "tool_missing"}, {true, true, "identity_unavailable"}} {
		srv, err := NewServer(Config{WorkspaceRoot: t.TempDir(), Token: "fixture", Prober: func(context.Context, Config) ProbeResult {
			return ProbeResult{Host: revlab.HostNode{ID: "local"}, Devices: []revlab.DeviceSummary{{Platform: revlab.PlatformIOS, Online: tc.online}}, PythonPath: "probe", PythonModules: map[string]bool{"frida": tc.tools}, ToolPaths: map[string]string{"pymobiledevice3": "probe"}}
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		for _, id := range []string{"ios", "native", "unidbg"} {
			path := "/v1/platform-checks/" + id
			if rec, _ := doJSON(t, srv, http.MethodPost, path, "", map[string]any{}); rec.Code != 401 {
				t.Fatal("missing authentication")
			}
			if rec, _ := doJSON(t, srv, http.MethodPost, path, "fixture", map[string]any{"pid": 42}); rec.Code != 400 {
				t.Fatal("unexpected parameter accepted")
			}
			rec, data := doJSON(t, srv, http.MethodPost, path, "fixture", map[string]any{})
			if rec.Code != 200 || data["device_evidence"] != false || id == "ios" && (data["reason"] != tc.reason || data["status"] != "not_run") || id != "ios" && data["status"] != "unsupported" {
				t.Fatal(id, rec.Code, data)
			}
		}
	}
}

func TestPlatformFixtureProcess(t *testing.T) {
	exe := os.Getenv("ARTEX_P4B_HOSTD")
	if exe == "" {
		t.Skip("not_run: build the owned fixture first")
	}
	sha, err := selfDigest(exe)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	epoch := time.Now().UTC().Format(time.RFC3339Nano)
	c := PlatformCheck{Adapter: "native", Plane: "fixture", Status: "completed", Reason: "baseline_retested", SHA: sha}
	for i := 0; i < 2; i++ {
		v, err := runOwnedFixture(ctx, exe, epoch)
		if err != nil {
			t.Fatal(err)
		}
		c.Runs = append(c.Runs, v)
	}
	if !c.Valid("native") {
		t.Fatal("invalid fixture report")
	}
	t.Logf("%s/%s %s: PID %d -> %d", runtime.GOOS, runtime.GOARCH, sha, c.Runs[0].Identity.PID, c.Runs[1].Identity.PID)
	c.DeviceEvidence = true
	if c.Valid("native") {
		t.Fatal("device evidence")
	}
	c.DeviceEvidence = false
	c.Runs[1].Events[0].Value = 100
	if c.Valid("native") {
		t.Fatal("bad retest")
	}
	c.Runs[1].Events[0].Value = 1
	c.Runs[1].Identity.ProcessInstance = fmt.Sprintf("%064d", 0)
	if c.Valid("native") {
		t.Fatal("bad instance")
	}
}
