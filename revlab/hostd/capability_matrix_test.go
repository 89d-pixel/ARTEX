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

func TestCapabilityMatrixEvidenceAndCollapse(t *testing.T) {
	snap := ProbeResult{
		Host:          revlab.HostNode{Tools: []string{"adb", "frida", "aapt2", "neverd", "ghidra", "radare2", "ida"}},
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
	seen := map[string]CapabilityRow{}
	for _, r := range m.Rows {
		key := strings.Join([]string{r.Platform, r.Format, r.Capability}, "/")
		if _, dup := seen[key]; dup {
			t.Fatalf("expected collapsed single row per (platform,format,capability), got duplicate: %+v", r)
		}
		if r.Tools == nil || r.MissingTools == nil {
			t.Fatalf("incomplete row: %+v", r)
		}
		// Ensure non-hostd tools like il2cppdumper/jadx are not listed.
		for _, tool := range append(append([]string{}, r.Tools...), r.MissingTools...) {
			if tool == "il2cppdumper" || tool == "cpp2il" || tool == "jadx" || tool == "androguard" {
				t.Fatalf("row %s lists tool %q not executed by hostd: %+v", key, tool, r)
			}
		}
		seen[key] = r
		switch r.Capability {
		case "device_inventory":
			if r.Status != "verified" {
				t.Errorf("%s = %s, want verified", key, r.Status)
			}
		case "unicorn_emulation":
			if r.Status != "available" {
				t.Errorf("%s = %s, want available", key, r.Status)
			}
			if r.Arch != "arm64/arm/x86_64/x86" || !slices.Equal(r.Arches, []string{"arm64", "arm", "x86_64", "x86"}) {
				t.Errorf("unicorn arches not collapsed: arch=%q arches=%v", r.Arch, r.Arches)
			}
			if r.Tool != "unicorn" {
				t.Errorf("unicorn tool = %q, want unicorn", r.Tool)
			}
		case "frida_attach":
			if r.Status != "unavailable" || !slices.Equal(r.MissingTools, []string{"frida_python"}) {
				t.Errorf("CLI mistaken for Python support: %+v", r)
			}
		case "frida_spawn":
			if r.Status != "unavailable" {
				t.Errorf("%s = %s, want unavailable", key, r.Status)
			}
		case "static_analysis":
			if r.Status != "available" {
				t.Errorf("%s = %s, want available", key, r.Status)
			}
		}
	}

	// Verify collapsed native static rows include neverd, exclude errored ida, and collapse arches.
	soRow, ok := seen["android/so/static_analysis"]
	if !ok {
		t.Fatalf("missing android/so/static_analysis row")
	}
	if soRow.Arch != "arm64/arm/x86_64/x86" || !slices.Equal(soRow.Arches, []string{"arm64", "arm", "x86_64", "x86"}) {
		t.Fatalf("android/so arches = %q / %v, want collapsed 4 arches", soRow.Arch, soRow.Arches)
	}
	if !slices.Equal(soRow.Tools, []string{"ghidra", "neverd", "radare2"}) || soRow.Tool != "ghidra, neverd, radare2" {
		t.Fatalf("android/so tools = %v (%q), want [ghidra neverd radare2]", soRow.Tools, soRow.Tool)
	}

	peRow := seen["windows/pe/static_analysis"]
	if peRow.Arch != "arm64/x86_64/x86" || !slices.Equal(peRow.Arches, []string{"arm64", "x86_64", "x86"}) {
		t.Fatalf("windows/pe arches = %q / %v, want arm64/x86_64/x86", peRow.Arch, peRow.Arches)
	}
	macRow := seen["macos/mach-o/static_analysis"]
	if macRow.Arch != "arm64/x86_64" || !slices.Equal(macRow.Arches, []string{"arm64", "x86_64"}) {
		t.Fatalf("macos/mach-o arches = %q / %v, want arm64/x86_64", macRow.Arch, macRow.Arches)
	}
	apkRow := seen["android/apk/static_analysis"]
	if !slices.Equal(apkRow.Tools, []string{"aapt2", "neverd"}) || apkRow.Tool != "aapt2, neverd" {
		t.Fatalf("android/apk tools = %v (%q), want [aapt2 neverd]", apkRow.Tools, apkRow.Tool)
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
