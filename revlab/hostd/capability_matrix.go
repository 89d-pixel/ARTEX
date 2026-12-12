package hostd

import (
	"net/http"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// CapabilityMatrix describes the host at the time of its last probe.
type CapabilityMatrix struct {
	HostID   string          `json:"host_id"`
	HostOS   revlab.HostOS   `json:"host_os"`
	HostArch revlab.HostArch `json:"host_arch"`
	ProbedAt time.Time       `json:"probed_at"`
	Rows     []CapabilityRow `json:"rows"`
}

// CapabilityRow lists tool IDs, never local paths. Arch is the artifact's
// architecture, independent of the host CPU.
type CapabilityRow struct {
	Platform     string   `json:"platform"`
	Format       string   `json:"format"`
	Arch         string   `json:"arch"`
	Capability   string   `json:"capability"`
	Status       string   `json:"status"`
	Tools        []string `json:"tools"`
	MissingTools []string `json:"missing_tools"`
	Notes        string   `json:"notes"`
}

func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, BuildCapabilityMatrix(s.Snapshot()))
}

// BuildCapabilityMatrix reports detection separately from successful use.
// The probe checks module discovery, not imports or device trace success.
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
		default:
			return snap.Host.HasTool(id) || snap.ToolPaths[id] != ""
		}
	}
	row := func(platform, format, arch, capability string, tools ...string) CapabilityRow {
		r := CapabilityRow{
			Platform: platform, Format: format, Arch: arch, Capability: capability,
			Status: "available", Tools: []string{}, MissingTools: []string{},
		}
		for _, id := range tools {
			if detected(id) {
				r.Tools = append(r.Tools, id)
			} else {
				r.MissingTools = append(r.MissingTools, id)
				r.Status = "unavailable"
			}
		}
		return r
	}

	// Each static reader is an alternative, not a required dependency of
	// the others. Only list missing alternatives if none were detected.
	static := func(platform, format, arch string, readers ...string) {
		r := row(platform, format, arch, "static_analysis", readers...)
		if len(r.Tools) > 0 {
			r.Status = "available"
			r.MissingTools = []string{}
		}
		r.Notes = "Any listed reader is sufficient; format support not tested."
		m.Rows = append(m.Rows, r)
	}
	static("android", "apk", "any", "jadx", "apktool", "androguard")
	static("android", "dex", "dalvik", "jadx", "androguard")
	native := []string{"ida", "ghidra", "radare2"}
	arches := []string{"arm64", "arm", "x86_64", "x86"}
	for _, arch := range arches {
		static("android", "so", arch, native...)
		static("linux", "elf", arch, native...)
		if arch != "arm" {
			static("windows", "pe", arch, native...)
			static("windows", "dll", arch, native...)
		}
		if arch == "arm64" || arch == "x86_64" {
			static("macos", "mach-o", arch, native...)
		}
	}
	static("ios", "ipa", "arm64", "ida", "ghidra", "radare2")
	static("ios", "mach-o", "arm64", native...)
	static("unity", "il2cpp", "any", "il2cppdumper", "cpp2il")

	devices := row("android", "device", "any", "device_inventory", "adb")
	for _, d := range snap.Devices {
		if d.Online && d.Platform == revlab.PlatformAndroid && devices.Status == "available" {
			devices.Status = "verified"
			devices.Notes = "The probe observed an online Android device."
			break
		}
	}
	m.Rows = append(m.Rows, devices)
	for _, format := range []string{"java", "native"} {
		attach := row("android", format, "any", "frida_attach", "adb", "frida_python")
		attach.Notes = "Host dependencies only; device readiness and Java bridge not verified."
		spawn := row("android", format, "any", "frida_spawn", "adb", "frida_python")
		spawn.Status = "unavailable"
		spawn.Notes = "This hostd supports attach only."
		m.Rows = append(m.Rows, attach, spawn)
	}
	for _, arch := range arches {
		r := row("offline", "raw", arch, "unicorn_emulation", "unicorn")
		if r.Status == "available" {
			r.Status = "preview_only"
		}
		r.Notes = "Module inventory only; this hostd does not provide boundary execution."
		m.Rows = append(m.Rows, r)
	}
	return m
}
