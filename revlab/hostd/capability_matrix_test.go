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
		Host: revlab.HostNode{
			OS:    revlab.HostDarwin,
			Arch:  revlab.ArchARM64,
			Tools: []string{"adb", "frida", "aapt2", "apktool", "jadx", "neverd", "ghidra", "radare2", "yara", "diec", "lldb", "ida"},
		},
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
		// Ensure plane-A container-only tools are not falsely listed by hostd.
		for _, tool := range append(append([]string{}, r.Tools...), r.MissingTools...) {
			if tool == "il2cppdumper" || tool == "cpp2il" || tool == "androguard" {
				t.Fatalf("row %s lists tool %q not executed by hostd: %+v", key, tool, r)
			}
		}
		seen[key] = r
		switch r.Capability {
		case "device_inventory":
			if r.Platform == "android" && r.Status != "verified" {
				t.Errorf("%s = %s, want verified", key, r.Status)
			}
		case "unicorn_emulation":
			if r.Status != "available" {
				t.Errorf("%s = %s, want available", key, r.Status)
			}
			wantArches := []string{"arm64", "arm", "thumb", "x86_64", "x86", "mips", "mipsel", "riscv"}
			if r.Arch != strings.Join(wantArches, "/") || !slices.Equal(r.Arches, wantArches) {
				t.Errorf("unicorn arches not collapsed: arch=%q arches=%v", r.Arch, r.Arches)
			}
			if r.Tool != "unicorn" {
				t.Errorf("unicorn tool = %q, want unicorn", r.Tool)
			}
		case "frida_attach":
			if r.Platform == "android" && (r.Status != "unavailable" || !slices.Equal(r.MissingTools, []string{"frida_python"})) {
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

	// Verify collapsed native static rows include yara/diec/neverd, exclude errored ida, and collapse arches.
	soRow, ok := seen["android/so/static_analysis"]
	if !ok {
		t.Fatalf("missing android/so/static_analysis row")
	}
	if soRow.Arch != "arm64/arm/x86_64/x86" || !slices.Equal(soRow.Arches, []string{"arm64", "arm", "x86_64", "x86"}) {
		t.Fatalf("android/so arches = %q / %v, want collapsed 4 arches", soRow.Arch, soRow.Arches)
	}
	wantNative := []string{"diec", "ghidra", "neverd", "radare2", "yara"}
	if !slices.Equal(soRow.Tools, wantNative) || soRow.Tool != strings.Join(wantNative, ", ") {
		t.Fatalf("android/so tools = %v (%q), want %v", soRow.Tools, soRow.Tool, wantNative)
	}

	// Verify Android APK includes jadx and apktool alongside aapt2 and neverd.
	apkRow := seen["android/apk/static_analysis"]
	wantAPK := []string{"aapt2", "apktool", "jadx", "neverd"}
	if !slices.Equal(apkRow.Tools, wantAPK) || apkRow.Tool != strings.Join(wantAPK, ", ") {
		t.Fatalf("android/apk tools = %v (%q), want %v", apkRow.Tools, apkRow.Tool, wantAPK)
	}

	// Verify native_debug rows include lldb for macOS/Linux and list x64dbg/cdb as missing on this host.
	macDbg := seen["macos/mach-o/native_debug"]
	if macDbg.Status != "available" || !slices.Equal(macDbg.Tools, []string{"lldb"}) {
		t.Fatalf("macos/mach-o/native_debug = %+v, want available [lldb]", macDbg)
	}
	winDbg := seen["windows/pe/native_debug"]
	if winDbg.Status != "unavailable" || !slices.Equal(winDbg.MissingTools, []string{"cdb", "x64dbg"}) {
		t.Fatalf("windows/pe/native_debug = %+v, want unavailable missing [cdb x64dbg]", winDbg)
	}

	peRow := seen["windows/pe/static_analysis"]
	if peRow.Arch != "arm64/x86_64/x86" || !slices.Equal(peRow.Arches, []string{"arm64", "x86_64", "x86"}) {
		t.Fatalf("windows/pe arches = %q / %v, want arm64/x86_64/x86", peRow.Arch, peRow.Arches)
	}
	macRow := seen["macos/mach-o/static_analysis"]
	if macRow.Arch != "arm64/x86_64" || !slices.Equal(macRow.Arches, []string{"arm64", "x86_64"}) {
		t.Fatalf("macos/mach-o arches = %q / %v, want arm64/x86_64", macRow.Arch, macRow.Arches)
	}
}

func TestCapabilityMatrixDynamicFridaCustomToolsAndWindowsDebuggers(t *testing.T) {
	snap := ProbeResult{
		Host: revlab.HostNode{
			OS:    revlab.HostWindows,
			Arch:  revlab.ArchAMD64,
			Tools: []string{"adb", "x64dbg", "windbg", "pymobiledevice3"},
		},
		ToolPaths: map[string]string{
			"cdb": `C:\Debuggers\cdb.exe`,
		},
		PythonPath:    `C:\Python311\python.exe`,
		PythonModules: map[string]bool{"frida": true, "unicorn": true},
		Devices: []revlab.DeviceSummary{
			{ID: "ios-1", Platform: revlab.PlatformIOS, Online: true},
		},
		CustomTools: []CustomToolSpec{
			{ID: "my-pe-scan", Name: "PE Scanner", Category: "windows_pe", ReadOnly: true, Available: true, Purpose: "Custom PE triage"},
			{ID: "offline-tool", Name: "Offline Tool", Category: "native", ReadOnly: true, Available: false},
		},
		ProbedAt: time.Unix(99999, 0),
	}

	m := BuildCapabilityMatrix(snap)
	findRow := func(platform, format, capability, tool string) *CapabilityRow {
		for i := range m.Rows {
			r := &m.Rows[i]
			if r.Platform == platform && r.Format == format && r.Capability == capability {
				if tool == "" || slices.Contains(r.Tools, tool) || slices.Contains(r.MissingTools, tool) {
					return r
				}
			}
		}
		return nil
	}

	// Windows PE native_debug sees both cdb and x64dbg!
	winDbg := findRow("windows", "pe", "native_debug", "")
	if winDbg == nil || winDbg.Status != "available" || !slices.Equal(winDbg.Tools, []string{"cdb", "x64dbg"}) {
		t.Fatalf("windows/pe/native_debug = %+v, want available [cdb x64dbg]", winDbg)
	}

	// Desktop Frida (windows/native) and iOS Frida (ios/native) dynamically included when frida_python is available!
	winFrida := findRow("windows", "native", "frida_attach", "frida_python")
	if winFrida == nil || winFrida.Status != "available" {
		t.Fatalf("missing desktop windows frida_attach row: %+v", winFrida)
	}
	iosFrida := findRow("ios", "native", "frida_attach", "frida_python")
	if iosFrida == nil || iosFrida.Status != "available" || !slices.Contains(iosFrida.Tools, "pymobiledevice3") {
		t.Fatalf("missing ios frida_attach row: %+v", iosFrida)
	}

	// Online iOS device upgrades ios/device/device_inventory to verified!
	iosDev := findRow("ios", "device", "device_inventory", "pymobiledevice3")
	if iosDev == nil || iosDev.Status != "verified" {
		t.Fatalf("ios/device/device_inventory = %+v, want verified", iosDev)
	}

	// Custom tools appear dynamically!
	ctAvail := findRow("windows", "pe", "custom_tool", "my-pe-scan")
	if ctAvail == nil || ctAvail.Status != "available" || !strings.Contains(ctAvail.Notes, "Custom PE triage") {
		t.Fatalf("missing available custom_tool row: %+v", ctAvail)
	}
	ctMiss := findRow("native", "binary", "custom_tool", "offline-tool")
	if ctMiss == nil || ctMiss.Status != "unavailable" {
		t.Fatalf("missing unavailable custom_tool row: %+v", ctMiss)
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
