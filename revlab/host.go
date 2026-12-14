package revlab

import "sort"

// HostOS identifies the operating system running a revlab-hostd daemon or
// desktop shell (macOS, Windows, Linux).
type HostOS string

const (
	HostDarwin  HostOS = "darwin"
	HostWindows HostOS = "windows"
	HostLinux   HostOS = "linux"
)

// HostArch identifies the CPU architecture of a revlab-hostd node.
type HostArch string

const (
	ArchARM64 HostArch = "arm64"
	ArchAMD64 HostArch = "amd64"
)

// ExecutionPlane states where a tool executes in the dual-plane architecture.
type ExecutionPlane string

const (
	// PlaneSandboxMCP runs inside a task-scoped, network-isolated stdio MCP
	// container (docs/MCP-CONTAINERS.md) for offline static/emulation tools.
	PlaneSandboxMCP ExecutionPlane = "sandbox_mcp"
	// PlaneHostDaemon runs on an operator-owned macOS/Windows/Linux host via
	// cmd/revlab-hostd over Remote HTTP/SSE MCP + async device stream APIs.
	PlaneHostDaemon ExecutionPlane = "host_daemon"
	// PlaneSidecar runs in an optional compose sidecar service (e.g. Ghidra or
	// Linux redroid) on an internal network.
	PlaneSidecar ExecutionPlane = "sidecar"
)

// ToolApprovalTier classifies how a tool interacts with ARTEX's intercept layer
// (intercept/intercept.go gates ExecuteExtraTool by default).
type ToolApprovalTier string

const (
	// ApprovalReadOnly inspects artifacts, symbols, or device metadata without
	// mutating target/device state; recommended default intercept rule: allow.
	ApprovalReadOnly ToolApprovalTier = "read_only"
	// ApprovalMutating installs packages, injects Frida, dumps memory, patches
	// binaries, writes debugger memory, or provisions devices; rule: ask.
	ApprovalMutating ToolApprovalTier = "mutating"
)

// EmulatorKind identifies a concrete device/emulator driver managed by hostd.
type EmulatorKind string

const (
	EmuMuMu       EmulatorKind = "mumu"        // MuMuPlayer Pro (macOS mumu-cli) / MuMu 12 (Windows MuMuManager)
	EmuLDPlayer   EmulatorKind = "ldplayer"    // Windows LDPlayer (dnconsole.exe)
	EmuAVD        EmulatorKind = "avd"         // Android Studio AVD (macOS HVF / Windows WHPX)
	EmuRedroid    EmulatorKind = "redroid"     // Linux containerized Android
	EmuCorellium  EmulatorKind = "corellium"   // Commercial virtual iOS/Android API
	EmuUSBAndroid EmulatorKind = "usb_android" // Physical Android device over ADB
	EmuUSBIOS     EmulatorKind = "usb_ios"     // Physical iOS device over usbmuxd / pymobiledevice3
)

// DeviceSummary describes one emulator instance or attached physical device
// reported by a host node.
type DeviceSummary struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Kind     EmulatorKind `json:"kind"`
	Platform Platform     `json:"platform"`
	ABI      string       `json:"abi,omitempty"` // e.g. arm64-v8a, x86_64
	Online   bool         `json:"online"`
	ADBAddr  string       `json:"adb_addr,omitempty"` // e.g. 127.0.0.1:26688
}

// HostNode is one registered macOS, Windows, or Linux revlab-hostd endpoint
// visible to the ARTEX server and Web/Desktop UI.
type HostNode struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	OS       HostOS          `json:"os"`
	Arch     HostArch        `json:"arch"`
	Endpoint string          `json:"endpoint"` // Remote HTTP/SSE base URL
	Online   bool            `json:"online"`
	Tools    []string        `json:"tools"`             // Detected catalog Tool.IDs
	Devices  []DeviceSummary `json:"devices,omitempty"` // Detected emulators & USB devices
}

// HasTool reports whether the host detected the given catalog tool ID.
func (h HostNode) HasTool(toolID string) bool {
	for _, t := range h.Tools {
		if t == toolID {
			return true
		}
	}
	return false
}

// HasOnlineDevice reports whether the host has at least one online device for
// the requested platform (PlatformAny matches any online device).
func (h HostNode) HasOnlineDevice(p Platform) bool {
	for _, d := range h.Devices {
		if !d.Online {
			continue
		}
		if p == PlatformAny || d.Platform == p {
			return true
		}
	}
	return false
}

// RouteRequest describes what a reverse-engineering step needs from a hostd node.
type RouteRequest struct {
	Platform      Platform // Target platform (e.g. android, ios, windows)
	RequiredTools []string // All listed Tool.IDs must be present on the host
	NeedsDevice   bool     // Require an online emulator/device matching Platform
	PreferredHost string   // Optional operator-pinned HostNode.ID
}

// SelectHost picks the best online HostNode for req using deterministic scoring:
// pinned host (if eligible) > OS/platform affinity > online device match > ID tie-break.
// Returns false when no online host satisfies all hard requirements.
func SelectHost(hosts []HostNode, req RouteRequest) (HostNode, bool) {
	var candidates []HostNode
	for _, h := range hosts {
		if !h.Online {
			continue
		}
		if !hasAllTools(h, req.RequiredTools) {
			continue
		}
		if req.NeedsDevice && !h.HasOnlineDevice(req.Platform) {
			continue
		}
		if req.PreferredHost != "" && h.ID == req.PreferredHost {
			return h, true
		}
		candidates = append(candidates, h)
	}
	if len(candidates) == 0 {
		return HostNode{}, false
	}

	sort.Slice(candidates, func(i, j int) bool {
		si := hostScore(candidates[i], req)
		sj := hostScore(candidates[j], req)
		if si != sj {
			return si > sj
		}
		return candidates[i].ID < candidates[j].ID
	})
	return candidates[0], true
}

func hasAllTools(h HostNode, required []string) bool {
	for _, id := range required {
		if !h.HasTool(id) {
			return false
		}
	}
	return true
}

func hostScore(h HostNode, req RouteRequest) int {
	score := 0
	// Strong OS-to-target affinity so macOS gets iOS/macOS and Windows gets PE.
	switch req.Platform {
	case PlatformIOS, PlatformMacOS:
		if h.OS == HostDarwin {
			score += 100
		}
	case PlatformWindows:
		if h.OS == HostWindows {
			score += 100
		}
	case PlatformLinux:
		if h.OS == HostLinux {
			score += 100
		}
	case PlatformAndroid:
		if h.HasOnlineDevice(PlatformAndroid) {
			score += 50
		}
		if h.OS == HostDarwin || h.OS == HostWindows {
			score += 20
		}
	}
	if h.HasOnlineDevice(req.Platform) {
		score += 30
	}
	// Slight preference for native ARM64/host tool richness as a secondary tie-breaker.
	score += len(h.Tools)
	return score
}
