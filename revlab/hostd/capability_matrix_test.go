package hostd

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

func TestCapabilityMatrixEvidence(t *testing.T) {
	snap := ProbeResult{
		Host:          revlab.HostNode{Tools: []string{"adb", "frida", "jadx", "ida"}},
		ToolErrors:    map[string]string{"ida": "not found"},
		PythonPath:    "/local/python",
		PythonModules: map[string]bool{"frida": false, "unicorn": true},
		Devices:       []revlab.DeviceSummary{{Platform: revlab.PlatformAndroid, Online: true}},
		ProbedAt:      time.Unix(12345, 0),
	}
	m := BuildCapabilityMatrix(snap)
	if !m.ProbedAt.Equal(snap.ProbedAt) {
		t.Fatal("lost probe timestamp")
	}
	seen := map[string]bool{}
	for _, r := range m.Rows {
		key := strings.Join([]string{r.Platform, r.Format, r.Arch, r.Capability}, "/")
		if seen[key] || r.Tools == nil || r.MissingTools == nil {
			t.Fatalf("duplicate or incomplete row: %+v", r)
		}
		seen[key] = true
		want := "unavailable"
		switch r.Capability {
		case "device_inventory":
			want = "verified"
		case "unicorn_emulation":
			want = "preview_only"
		case "frida_attach":
			if !slices.Equal(r.MissingTools, []string{"frida_python"}) {
				t.Errorf("CLI mistaken for Python support: %+v", r)
			}
		case "static_analysis":
			if r.Format == "apk" || r.Format == "dex" {
				want = "available"
			}
		}
		if r.Status != want {
			t.Errorf("%s = %s, want %s", key, r.Status, want)
		}
	}
	for _, key := range []string{
		"android/apk/any/static_analysis", "android/dex/dalvik/static_analysis", "android/so/arm/static_analysis",
		"ios/ipa/arm64/static_analysis", "ios/mach-o/arm64/static_analysis", "windows/pe/x86/static_analysis",
		"windows/dll/x86_64/static_analysis", "linux/elf/arm64/static_analysis", "macos/mach-o/x86_64/static_analysis",
		"unity/il2cpp/any/static_analysis", "offline/raw/arm/unicorn_emulation", "android/device/any/device_inventory",
		"android/java/any/frida_attach", "android/native/any/frida_spawn",
	} {
		if !seen[key] {
			t.Errorf("missing row %s", key)
		}
	}
}

func TestCapabilityMatrixRoute(t *testing.T) {
	runner := &fridaFakeRunner{}
	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	const path = "/v1/capabilities"
	if rec, _ := doJSON(t, srv, http.MethodGet, path, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: got %d", rec.Code)
	}
	rec, _ := doJSON(t, srv, http.MethodGet, path, "test-tok", nil)
	var m CapabilityMatrix
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &m) != nil {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	if m.HostID != "test-host" || m.HostOS != revlab.HostDarwin || m.HostArch != revlab.ArchARM64 || len(m.Rows) == 0 {
		t.Fatal("incomplete host inventory")
	}
	if strings.Contains(rec.Body.String(), fakeFridaPy) || len(runner.snapshot()) != 0 {
		t.Fatal("inventory leaked a tool path or ran a command")
	}
	for _, r := range m.Rows {
		if r.Capability == "frida_attach" && r.Status != "available" {
			t.Errorf("unexpected attach status: %+v", r)
		}
	}
}
