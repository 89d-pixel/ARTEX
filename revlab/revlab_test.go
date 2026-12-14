package revlab

import (
	"slices"
	"strings"
	"testing"
)

func TestKindFromNameAndPlatformFor(t *testing.T) {
	cases := []struct {
		file     string
		wantKind TargetKind
		wantOK   bool
		wantPlat Platform
	}{
		{"target.apk", KindAPK, true, PlatformAndroid},
		{"APP.IPA", KindIPA, true, PlatformIOS},
		{"libcheck.so", KindSO, true, PlatformNative},
		{"Game.exe", KindPE, true, PlatformWindows},
		{"hook.dll", KindDLL, true, PlatformWindows},
		{"driver.sys", KindPE, true, PlatformWindows},
		{"libfoo.dylib", KindDylib, true, PlatformNative},
		{"classes2.dex", KindDEX, true, PlatformAndroid},
		{"readme.txt", "", false, PlatformNative},
	}

	for _, tc := range cases {
		gotKind, ok := KindFromName(tc.file)
		if ok != tc.wantOK || gotKind != tc.wantKind {
			t.Errorf("KindFromName(%q) = (%q, %v), want (%q, %v)", tc.file, gotKind, ok, tc.wantKind, tc.wantOK)
		}
		if ok {
			if gotPlat := PlatformFor(gotKind); gotPlat != tc.wantPlat {
				t.Errorf("PlatformFor(%q) = %q, want %q", gotKind, gotPlat, tc.wantPlat)
			}
		}
	}

	// Unity IL2CPP and Flutter AOT ship on both Android and iOS.
	if got := PlatformFor(KindUnity); got != PlatformAny {
		t.Errorf("PlatformFor(KindUnity) = %q, want %q", got, PlatformAny)
	}
	if got := PlatformFor(KindFlutter); got != PlatformAny {
		t.Errorf("PlatformFor(KindFlutter) = %q, want %q", got, PlatformAny)
	}
}

func TestCatalogInvariants(t *testing.T) {
	tools := Catalog()
	if len(tools) == 0 {
		t.Fatal("Catalog() returned empty slice")
	}

	seen := make(map[string]bool, len(tools))
	for i, tool := range tools {
		if tool.ID == "" || tool.Name == "" || tool.Purpose == "" {
			t.Errorf("tool[%d] missing required fields: %+v", i, tool)
		}
		if seen[tool.ID] {
			t.Errorf("duplicate tool ID %q", tool.ID)
		}
		seen[tool.ID] = true
		if i > 0 && tools[i-1].ID > tool.ID {
			t.Errorf("Catalog() not sorted: %q came after %q", tool.ID, tools[i-1].ID)
		}
		switch tool.Plane {
		case PlaneSandboxMCP, PlaneHostDaemon, PlaneSidecar:
		default:
			t.Errorf("tool %q has invalid plane %q", tool.ID, tool.Plane)
		}
		switch tool.Approval {
		case ApprovalReadOnly, ApprovalMutating:
		default:
			t.Errorf("tool %q has invalid approval tier %q", tool.ID, tool.Approval)
		}
		if len(tool.Platforms) == 0 || len(tool.Phases) == 0 {
			t.Errorf("tool %q must declare at least one platform and phase", tool.ID)
		}
	}

	// Verify key cross-platform, local macOS, Windows, and deobfuscation/VM tools exist.
	mustExist := []string{
		"ida", "ghidra", "mumu", "ldplayer", "x64dbg", "windbg", "frida", "unidbg", "unicorn",
		"goomba", "d810-ng", "msynth", "triton", "angr", "miasm", "vtil", "novmp", "z3",
		"simplify", "de4dot", "webcrack", "blutter", "il2cppdumper",
	}
	for _, id := range mustExist {
		if _, ok := ToolByID(id); !ok {
			t.Errorf("expected tool %q in catalog", id)
		}
	}

	// Verify dynamic/device tools are NEVER placed in the network-isolated sandbox MCP plane.
	for _, id := range []string{"frida", "adb", "mumu", "ldplayer", "x64dbg", "ida", "scrcpy", "pymobiledevice3"} {
		tool, ok := ToolByID(id)
		if !ok {
			t.Fatalf("missing tool %q", id)
		}
		if tool.Plane == PlaneSandboxMCP {
			t.Errorf("tool %q cannot run in %q plane (needs host/device access)", id, PlaneSandboxMCP)
		}
	}

	// Verify deobfuscation class is populated and mutating tools are separated for intercept rules.
	if deobf := ToolsByClass(ClassDeobfuscate); len(deobf) < 10 {
		t.Errorf("expected >= 10 deobfuscation/VM tools, got %d", len(deobf))
	}
	mutating := MutatingTools()
	mutIDs := make([]string, 0, len(mutating))
	for _, m := range mutating {
		mutIDs = append(mutIDs, m.ID)
	}
	if !slices.Contains(mutIDs, "frida") || !slices.Contains(mutIDs, "x64dbg") {
		t.Errorf("expected frida and x64dbg in MutatingTools(), got %v", mutIDs)
	}
	if slices.Contains(mutIDs, "ida") || slices.Contains(mutIDs, "goomba") {
		t.Errorf("read-only static tools should not require mutating approval: %v", mutIDs)
	}
}

func TestSelectHostMultiPlatformRouting(t *testing.T) {
	macHost := HostNode{
		ID:       "mac-m5",
		Name:     "MacBook Pro M5",
		OS:       HostDarwin,
		Arch:     ArchARM64,
		Endpoint: "http://127.0.0.1:9100",
		Online:   true,
		Tools:    []string{"ida", "goomba", "ghidra", "frida", "adb", "mumu", "unidbg", "lldb"},
		Devices: []DeviceSummary{
			{ID: "mumu-0", Name: "MuMu Android 12", Kind: EmuMuMu, Platform: PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "127.0.0.1:26688"},
		},
	}
	winHost := HostNode{
		ID:       "win-re",
		Name:     "Windows RE Box",
		OS:       HostWindows,
		Arch:     ArchAMD64,
		Endpoint: "http://10.0.0.20:9100",
		Online:   true,
		Tools:    []string{"ida", "goomba", "x64dbg", "windbg", "novmp", "vtil", "frida", "ldplayer"},
		Devices: []DeviceSummary{
			{ID: "ld-0", Name: "LDPlayer 9", Kind: EmuLDPlayer, Platform: PlatformAndroid, ABI: "x86_64", Online: true},
		},
	}
	offlineLinux := HostNode{
		ID:     "linux-off",
		OS:     HostLinux,
		Arch:   ArchAMD64,
		Online: false,
		Tools:  []string{"redroid", "frida", "ida"},
	}

	hosts := []HostNode{offlineLinux, winHost, macHost}

	// Windows PE + x64dbg -> routes to Windows host.
	got, ok := SelectHost(hosts, RouteRequest{Platform: PlatformWindows, RequiredTools: []string{"x64dbg"}})
	if !ok || got.ID != "win-re" {
		t.Fatalf("Windows PE route = (%q, %v), want win-re", got.ID, ok)
	}

	// VMProtect x64 devirtualization -> routes to Windows host with novmp+vtil.
	got, ok = SelectHost(hosts, RouteRequest{Platform: PlatformWindows, RequiredTools: []string{"novmp", "vtil"}})
	if !ok || got.ID != "win-re" {
		t.Fatalf("NoVmp route = (%q, %v), want win-re", got.ID, ok)
	}

	// iOS/macOS analysis -> routes to macOS host by OS affinity.
	got, ok = SelectHost(hosts, RouteRequest{Platform: PlatformIOS, RequiredTools: []string{"ida", "lldb"}})
	if !ok || got.ID != "mac-m5" {
		t.Fatalf("iOS route = (%q, %v), want mac-m5", got.ID, ok)
	}

	// Operator pinned host wins when eligible.
	got, ok = SelectHost(hosts, RouteRequest{Platform: PlatformAndroid, RequiredTools: []string{"frida"}, NeedsDevice: true, PreferredHost: "win-re"})
	if !ok || got.ID != "win-re" {
		t.Fatalf("Pinned Android route = (%q, %v), want win-re", got.ID, ok)
	}

	// Missing required device on platform fails cleanly instead of picking wrong host.
	if _, ok := SelectHost(hosts, RouteRequest{Platform: PlatformIOS, NeedsDevice: true}); ok {
		t.Fatalf("expected no host for iOS NeedsDevice when no iOS device is online")
	}

	// Target.Describe sanity check.
	desc := (Target{ID: "t1", Kind: KindAPK, Platform: PlatformAndroid, SHA256: "abcdef0123456789", Label: "com.demo.app"}).Describe()
	if !strings.Contains(desc, "com.demo.app") || !strings.Contains(desc, "sha256:abcdef012345") {
		t.Errorf("unexpected Target.Describe() output: %q", desc)
	}
}
