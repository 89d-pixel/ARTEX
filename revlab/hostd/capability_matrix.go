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
	HostID   string          `json:"host_id"`
	HostOS   revlab.HostOS   `json:"host_os"`
	HostArch revlab.HostArch `json:"host_arch"`
	ProbedAt time.Time       `json:"probed_at"`
	Rows     []CapabilityRow `json:"rows"`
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
	writeJSON(w, http.StatusOK, BuildCapabilityMatrix(s.Snapshot()))
}

// BuildCapabilityMatrix reports detection separately from successful use,
// listing only tools hostd can actually execute and collapsing rows that share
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

	// Each static reader is an alternative, not a required dependency of
	// the others. Only list missing alternatives if none were detected.
	static := func(platform, format, arch string, readers ...string) {
		r := row(platform, format, arch, "static_analysis", readers...)
		if len(r.Tools) > 0 {
			r.Status = "available"
			r.MissingTools = []string{}
		}
		r.Notes = "Any listed hostd reader is sufficient; format support not tested."
		rawRows = append(rawRows, r)
	}

	// Only list tools hostd actually executes via its MCP/REST endpoints.
	static("android", "apk", "any", "aapt2", "neverd")
	native := []string{"ida", "ghidra", "neverd", "radare2"}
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
	static("ios", "ipa", "arm64", native...)
	static("ios", "mach-o", "arm64", native...)

	devices := row("android", "device", "any", "device_inventory", "adb")
	for _, d := range snap.Devices {
		if d.Online && d.Platform == revlab.PlatformAndroid && devices.Status == "available" {
			devices.Status = "verified"
			devices.Notes = "The probe observed an online Android device."
			break
		}
	}
	rawRows = append(rawRows, devices)

	for _, format := range []string{"java", "native"} {
		attach := row("android", format, "any", "frida_attach", "adb", "frida_python")
		attach.Notes = "Host dependencies only; device readiness and Java bridge not verified."
		spawn := row("android", format, "any", "frida_spawn", "adb", "frida_python")
		spawn.Status = "unavailable"
		spawn.Notes = "This hostd supports attach only."
		rawRows = append(rawRows, attach, spawn)
	}

	for _, arch := range arches {
		r := row("offline", "raw", arch, "unicorn_emulation", "unicorn")
		if r.Status == "available" {
			r.Notes = "Bounded offline boundary emulation via POST /v1/emulate/boundary and revlab_emulate_unicorn."
		} else {
			r.Notes = "Install Python unicorn module to enable POST /v1/emulate/boundary and revlab_emulate_unicorn."
		}
		rawRows = append(rawRows, r)
	}

	m.Rows = collapseCapabilityRows(rawRows)
	return m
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
