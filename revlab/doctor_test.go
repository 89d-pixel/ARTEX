package revlab

import "testing"

func TestDoctorCustomAndNeverD(t *testing.T) {
	for _, os := range []HostOS{HostDarwin, HostLinux, HostWindows} {
		h := HostNode{OS: os, Online: true}
		r := EvaluateHost(h, nil, false, DoctorCheckResult{ID: "local", Status: CheckOK, DetectedPath: "local-path"}, DoctorCheckResult{ID: "missing", Error: "missing binary"})
		if r.MissingRequired != 1 || r.MissingRecommended == 0 || r.MissingOptional == 0 || r.ReadyCount != 1 || r.ReadyCount+r.MissingRequired+r.MissingRecommended+r.MissingOptional != r.TotalApplicable {
			t.Fatalf("bad counters: %+v", r)
		}
		if r.Checks[0].Tier != TierRequired {
			t.Fatal("required checks not first")
		}
		found := false
		for _, ch := range r.Checks {
			if ch.ID == "neverd" {
				found = ch.Tier == TierRecommended && ch.Status == CheckMissing && ch.Guide.Command != "" && len(ch.Guide.EnvVars) > 0 && ch.Guide.EnvVars[0] == "REVLAB_NEVERD_PATH"
			}
		}
		if !found {
			t.Fatalf("missing NeverD guide for %s", os)
		}
		ready := EvaluateReadiness(h, map[string]string{"neverd": "/bin/neverd"}, false)
		if ready.MissingRecommended != r.MissingRecommended-1 {
			t.Fatal("NeverD readiness not counted")
		}
	}
}

func TestEvaluateReadinessCrossPlatform(t *testing.T) {
	// Fresh Windows machine with only ADB installed: should flag missing optional/recommended
	// tools with Windows-specific winget/choco guides and include x64dbg check (not Xcode/LLDB).
	winHost := HostNode{
		ID:     "win-fresh",
		Name:   "Fresh Windows PC",
		OS:     HostWindows,
		Arch:   ArchAMD64,
		Online: true,
		Tools:  []string{"adb"},
	}
	rep := EvaluateReadiness(winHost, map[string]string{"adb": `C:\Android\platform-tools\adb.exe`}, false)
	if rep.MissingRequired != 0 {
		t.Fatalf("expected 0 missing required when adb is present, got %d", rep.MissingRequired)
	}
	if rep.ReadyCount != 1 {
		t.Fatalf("expected ReadyCount=1, got %d", rep.ReadyCount)
	}
	foundX64dbg := false
	for _, c := range rep.Checks {
		if c.ID == "lldb-xcode" {
			t.Errorf("Windows doctor report should not include macOS/Linux lldb-xcode check")
		}
		if c.ID == "x64dbg" {
			foundX64dbg = true
			if c.Guide.Command == "" {
				t.Errorf("x64dbg missing Windows install guide")
			}
		}
	}
	if !foundX64dbg {
		t.Fatalf("expected x64dbg check on Windows host")
	}

	// Empty/offline macOS machine: ADB is marked CheckMissing with brew command.
	emptyMac := HostNode{ID: "mac-empty", OS: HostDarwin, Online: false}
	macRep := EvaluateReadiness(emptyMac, nil, true)
	if macRep.MissingRequired < 1 {
		t.Fatalf("expected missing required count >= 1 on empty host, got %d", macRep.MissingRequired)
	}
	if macRep.Checks[0].Status != CheckMissing {
		t.Errorf("missing required checks should sort first, got %q", macRep.Checks[0].Status)
	}
}
