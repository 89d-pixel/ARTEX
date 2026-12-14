package hostd

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// CapabilityMatrix describes the host at the time of its last probe.
type CapabilityMatrix struct {
	PlatformChecks     map[string]bool `json:"platform_checks_v1,omitempty"`
	PlatformAdapters   *PlatformMatrix `json:"platform_adapters_v1,omitempty"`
	RuntimeExperiments map[string]any  `json:"runtime_experiments_v1,omitempty"`
	PackageVersions    map[string]any  `json:"package_versions_v1,omitempty"`
	HostID             string          `json:"host_id"`
	HostOS             revlab.HostOS   `json:"host_os"`
	HostArch           revlab.HostArch `json:"host_arch"`
	ProbedAt           time.Time       `json:"probed_at"`
	Rows               []CapabilityRow `json:"rows"`
}

// CapabilityRow lists tool IDs, never local paths. Arch is the artifact's
// architecture (or collapsed slash-separated list), independent of the host CPU.
type CapabilityRow struct {
	Platform     string   `json:"platform"`
	Format       string   `json:"format"`
	Arch         string   `json:"arch"`
	Arches       []string `json:"arches,omitempty"`
	Capability   string   `json:"capability"`
	Status       string   `json:"status"`
	Tool         string   `json:"tool,omitempty"`
	Tools        []string `json:"tools"`
	MissingTools []string `json:"missing_tools"`
	Notes        string   `json:"notes"`
}

func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request) {
	matrix := BuildCapabilityMatrix(s.Snapshot())
	matrix.PlatformChecks = s.platformChecks()
	matrix.RuntimeExperiments = s.runtimeCapabilities()
	matrix.PackageVersions = s.packageCapabilities()
	writeJSON(w, http.StatusOK, matrix)
}

// BuildCapabilityMatrix dynamically builds capability rows from snap.Host.Tools,
// snap.ToolPaths, snap.CustomTools, and snap.Devices, collapsing rows that share
// identical (platform, format, capability, status, sorted(tools), sorted(missing_tools)).
func BuildCapabilityMatrix(snap ProbeResult) CapabilityMatrix {
	m := CapabilityMatrix{
		HostID: snap.Host.ID, HostOS: snap.Host.OS, HostArch: snap.Host.Arch,
		ProbedAt: snap.ProbedAt,
	}
	detected := func(id string) bool {
		if snap.ToolErrors[id] != "" {
			return false
		}
		switch id {
		case "frida_python", "unicorn":
			module := id
			if id == "frida_python" {
				module = "frida"
			}
			if found, checked := snap.PythonModules[module]; checked {
				return found && snap.PythonPath != ""
			}
			return snap.ToolPaths[id] != ""
		case "cdb":
			if snap.ToolErrors["windbg"] != "" && snap.ToolPaths["cdb"] == "" {
				return false
			}
			return snap.Host.HasTool("cdb") || snap.Host.HasTool("windbg") ||
				snap.ToolPaths["cdb"] != "" || snap.ToolPaths["windbg"] != ""
		default:
			return snap.Host.HasTool(id) || snap.ToolPaths[id] != ""
		}
	}
	row := func(platform, format, arch, capability string, tools ...string) CapabilityRow {
		r := CapabilityRow{
			Platform: platform, Format: format, Arch: arch, Arches: []string{arch},
			Capability: capability, Status: "available",
			Tools: []string{}, MissingTools: []string{},
		}
		for _, id := range tools {
			if detected(id) {
				r.Tools = append(r.Tools, id)
			} else {
				r.MissingTools = append(r.MissingTools, id)
				r.Status = "unavailable"
			}
		}
		sort.Strings(r.Tools)
		sort.Strings(r.MissingTools)
		r.Tool = strings.Join(r.Tools, ", ")
		return r
	}

	var rawRows []CapabilityRow

	// Each alternative reader/debugger is sufficient on its own; only list
	// missing alternatives if none were detected.
	anyOf := func(platform, format, arch, capability, notes string, candidates ...string) {
		r := row(platform, format, arch, capability, candidates...)
		if len(r.Tools) > 0 {
			r.Status = "available"
			r.MissingTools = []string{}
		}
		r.Notes = notes
		rawRows = append(rawRows, r)
	}

	static := func(platform, format, arch string, readers ...string) {
		anyOf(platform, format, arch, "static_analysis",
			"Any listed host tool is sufficient; format support not tested.", readers...)
	}

	// 1. Static analysis rows (Android APK includes jadx/apktool; native includes yara/diec)
	static("android", "apk", "any", "aapt2", "apktool", "jadx", "neverd")
	nativeStatic := []string{"ida", "ghidra", "neverd", "radare2", "yara", "diec"}
	staticArches := []string{"arm64", "arm", "x86_64", "x86"}
	for _, arch := range staticArches {
		static("android", "so", arch, nativeStatic...)
		static("linux", "elf", arch, nativeStatic...)
		if arch != "arm" {
			static("windows", "pe", arch, nativeStatic...)
			static("windows", "dll", arch, nativeStatic...)
		}
		if arch == "arm64" || arch == "x86_64" {
			static("macos", "mach-o", arch, nativeStatic...)
		}
	}
	static("ios", "ipa", "arm64", nativeStatic...)
	static("ios", "mach-o", "arm64", nativeStatic...)

	// 2. Native debugger rows (lldb on POSIX, x64dbg/cdb on Windows)
	anyOf("linux", "elf", "x86_64", "native_debug",
		"Bounded host debugger inspection via revlab_dbg_exec.", "lldb")
	anyOf("linux", "elf", "arm64", "native_debug",
		"Bounded host debugger inspection via revlab_dbg_exec.", "lldb")
	anyOf("macos", "mach-o", "arm64", "native_debug",
		"Bounded host debugger inspection via revlab_dbg_exec.", "lldb")
	anyOf("macos", "mach-o", "x86_64", "native_debug",
		"Bounded host debugger inspection via revlab_dbg_exec.", "lldb")
	anyOf("windows", "pe", "x86_64", "native_debug",
		"Windows native debugger support (x64dbg or WinDbg CDB).", "x64dbg", "cdb")
	anyOf("windows", "pe", "x86", "native_debug",
		"Windows native debugger support (x64dbg or WinDbg CDB).", "x64dbg", "cdb")
	anyOf("windows", "dll", "x86_64", "native_debug",
		"Windows native debugger support (x64dbg or WinDbg CDB).", "x64dbg", "cdb")
	anyOf("windows", "dll", "x86", "native_debug",
		"Windows native debugger support (x64dbg or WinDbg CDB).", "x64dbg", "cdb")

	// 3. Dynamic device inventory rows from snap.Devices + adb/pymobiledevice3
	hasOnlineAndroid := false
	hasOnlineIOS := false
	hasAnyIOSDevice := false
	for _, d := range snap.Devices {
		if d.Platform == revlab.PlatformAndroid && d.Online {
			hasOnlineAndroid = true
		}
		if d.Platform == revlab.PlatformIOS {
			hasAnyIOSDevice = true
			if d.Online {
				hasOnlineIOS = true
			}
		}
	}

	androidDevices := row("android", "device", "any", "device_inventory", "adb")
	if hasOnlineAndroid && androidDevices.Status == "available" {
		androidDevices.Status = "verified"
		androidDevices.Notes = "The probe observed an online Android device."
	}
	rawRows = append(rawRows, androidDevices)

	if detected("pymobiledevice3") || hasAnyIOSDevice {
		iosDevices := row("ios", "device", "arm64", "device_inventory", "pymobiledevice3")
		if hasOnlineIOS && iosDevices.Status == "available" {
			iosDevices.Status = "verified"
			iosDevices.Notes = "The probe observed an online iOS device."
		} else {
			iosDevices.Notes = "Host iOS inspection tooling detected via pymobiledevice3."
		}
		rawRows = append(rawRows, iosDevices)
	}

	// 4. Frida instrumentation rows (Android + Desktop/iOS when Frida is probed)
	for _, format := range []string{"java", "native"} {
		attach := row("android", format, "any", "frida_attach", "adb", "frida_python")
		attach.Notes = "Host dependencies only; device readiness and Java bridge not verified."
		spawn := row("android", format, "any", "frida_spawn", "adb", "frida_python")
		spawn.Status = "unavailable"
		spawn.Notes = "This hostd supports attach only."
		rawRows = append(rawRows, attach, spawn)
	}

	if detected("frida_python") {
		desktopPlatform := desktopPlatformName(snap.Host.OS)
		desktopArch := string(snap.Host.Arch)
		if desktopArch == "" {
			desktopArch = "any"
		}
		desktopAttach := row(desktopPlatform, "native", desktopArch, "frida_attach", "frida_python")
		desktopAttach.Notes = "Local desktop process Frida attach via host Python frida module."
		rawRows = append(rawRows, desktopAttach)

		if detected("pymobiledevice3") || hasAnyIOSDevice || snap.Host.OS == revlab.HostDarwin {
			iosTools := []string{"frida_python"}
			if detected("pymobiledevice3") {
				iosTools = append(iosTools, "pymobiledevice3")
			}
			iosAttach := row("ios", "native", "arm64", "frida_attach", iosTools...)
			if hasOnlineIOS && iosAttach.Status == "available" {
				iosAttach.Notes = "Host Frida Python + online iOS device detected; jailbreak/frida-server readiness not verified."
			} else {
				iosAttach.Notes = "Host Frida Python detected for iOS attach; target device readiness not verified."
			}
			rawRows = append(rawRows, iosAttach)
		}
	}

	// 5. Offline Unicorn emulation rows (including thumb, mips, mipsel, riscv)
	emuArches := []string{"arm64", "arm", "thumb", "x86_64", "x86", "mips", "mipsel", "riscv"}
	for _, arch := range emuArches {
		r := row("offline", "raw", arch, "unicorn_emulation", "unicorn")
		if r.Status == "available" {
			r.Notes = "Bounded offline boundary emulation via POST /v1/emulate/boundary and revlab_emulate_unicorn."
		} else {
			r.Notes = "Install Python unicorn module to enable POST /v1/emulate/boundary and revlab_emulate_unicorn."
		}
		rawRows = append(rawRows, r)
	}

	// 6. Operator-registered custom tools from tools.json (snap.CustomTools)
	for _, ct := range snap.CustomTools {
		if strings.TrimSpace(ct.ID) == "" {
			continue
		}
		platform, format := customToolPlatformFormat(ct.Category)
		status := "unavailable"
		tools := []string{}
		missing := []string{}
		if ct.Available && snap.ToolErrors[ct.ID] == "" {
			status = "available"
			tools = []string{ct.ID}
		} else {
			missing = []string{ct.ID}
		}
		notes := strings.TrimSpace(ct.Purpose)
		if notes == "" {
			notes = strings.TrimSpace(ct.Name)
		}
		if !ct.ReadOnly {
			if notes != "" {
				notes += " "
			}
			notes += "(not marked read_only; unavailable via revlab_custom_tool_run)"
		}
		rawRows = append(rawRows, CapabilityRow{
			Platform:     platform,
			Format:       format,
			Arch:         "any",
			Arches:       []string{"any"},
			Capability:   "custom_tool",
			Status:       status,
			Tool:         strings.Join(tools, ", "),
			Tools:        tools,
			MissingTools: missing,
			Notes:        notes,
		})
	}

	m.Rows = collapseCapabilityRows(rawRows)
	m.PlatformAdapters = platformMatrix(detected, hasOnlineIOS)
	return m
}

func desktopPlatformName(hostOS revlab.HostOS) string {
	switch hostOS {
	case revlab.HostDarwin:
		return "macos"
	case revlab.HostWindows:
		return "windows"
	case revlab.HostLinux:
		return "linux"
	default:
		return "desktop"
	}
}

func customToolPlatformFormat(category string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "android":
		return "android", "apk"
	case "ios":
		return "ios", "mach-o"
	case "windows_pe":
		return "windows", "pe"
	case "native", "deobfuscate":
		return "native", "binary"
	default:
		return "host", "any"
	}
}

// collapseCapabilityRows merges rows sharing identical
// (platform, format, capability, status, sorted(tools), sorted(missing_tools))
// while preserving first-seen order.
func collapseCapabilityRows(rows []CapabilityRow) []CapabilityRow {
	type collapseKey struct {
		platform string
		format   string
		cap      string
		status   string
		tools    string
		missing  string
	}
	idxByKey := make(map[collapseKey]int, len(rows))
	out := make([]CapabilityRow, 0, len(rows))
	for _, r := range rows {
		sort.Strings(r.Tools)
		sort.Strings(r.MissingTools)
		r.Tool = strings.Join(r.Tools, ", ")
		key := collapseKey{
			platform: r.Platform,
			format:   r.Format,
			cap:      r.Capability,
			status:   r.Status,
			tools:    strings.Join(r.Tools, ","),
			missing:  strings.Join(r.MissingTools, ","),
		}
		if idx, exists := idxByKey[key]; exists {
			existing := &out[idx]
			for _, a := range r.Arches {
				if !containsStr(existing.Arches, a) {
					existing.Arches = append(existing.Arches, a)
				}
			}
			existing.Arch = strings.Join(existing.Arches, "/")
			continue
		}
		if len(r.Arches) == 0 && r.Arch != "" {
			r.Arches = []string{r.Arch}
		}
		r.Arch = strings.Join(r.Arches, "/")
		idxByKey[key] = len(out)
		out = append(out, r)
	}
	return out
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
