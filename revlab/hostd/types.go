// Package hostd implements the cross-platform ARTEX RevLab host daemon
// (macOS arm64, Windows amd64, Linux amd64) using only the Go standard library.
//
// It probes native reverse-engineering toolchains (IDA Pro, Ghidra, MuMu,
// LDPlayer, Android AVD, Frida, Unicorn, LLDB, x64dbg, etc.), exposes a
// bearer-authenticated HTTP API for device control, async SSE screen streaming,
// and sandboxed workspace sync, and serves a Streamable HTTP MCP (JSON-RPC 2.0)
// endpoint compatible with ARTEX's mcphttp.Client.
package hostd

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// Version is the hostd daemon protocol/build version reported in health and MCP.
const Version = "0.1.0"

// DefaultProtocolVersion is the latest MCP Streamable HTTP protocol version
// supported by ARTEX's mcphttp.Client.
const DefaultProtocolVersion = "2025-11-25"

// Config configures a hostd Server or probe run.
type Config struct {
	OwnedNativeCheck         bool          `json:"-"`
	RuntimeFixtureManifests  string        `json:"runtime_fixture_manifests,omitempty"`
	HostID                   string        `json:"host_id"`
	HostName                 string        `json:"host_name"`
	ListenAddr               string        `json:"listen_addr"`
	Endpoint                 string        `json:"endpoint"`
	Token                    string        `json:"-"`
	WorkspaceRoot            string        `json:"workspace_root"`
	ToolsConfigPath          string        `json:"tools_config_path,omitempty"`
	RegisterURL              string        `json:"register_url,omitempty"`
	RegisterInterval         time.Duration `json:"register_interval,omitempty"`
	CommandTimeout           time.Duration `json:"command_timeout,omitempty"`
	MaxConcurrentScreenshots int           `json:"max_concurrent_screenshots,omitempty"`
	StreamInterval           time.Duration `json:"stream_interval,omitempty"`
	PingInterval             time.Duration `json:"ping_interval,omitempty"`
	// MCPSessionIdleTTL expires MCP sessions idle this long (default 30m).
	MCPSessionIdleTTL time.Duration `json:"mcp_session_idle_ttl,omitempty"`
	// MCPMaxSessions caps live MCP sessions; the least recently used one is
	// evicted beyond it (default 1024).
	MCPMaxSessions int `json:"mcp_max_sessions,omitempty"`
	// AllowedOrigins lists browser Origins allowed to call hostd. Empty (the
	// default) refuses every request carrying an Origin header: hostd's real
	// clients (ARTEX server, mcphttp, the desktop shell's reqwest) send none.
	AllowedOrigins []string `json:"allowed_origins,omitempty"`
	// AllowedHosts adds Host header names accepted when no Token is set, on
	// top of IP literals, localhost, host.docker.internal,
	// host.containers.internal and Endpoint's host (DNS-rebinding guard).
	AllowedHosts []string `json:"allowed_hosts,omitempty"`

	// Prober optionally overrides the default OS probe (used by tests).
	Prober func(ctx context.Context, cfg Config) ProbeResult `json:"-"`
	// FrameCapturer optionally overrides ADB screencap (used by tests).
	FrameCapturer func(ctx context.Context, deviceID string) ([]byte, error) `json:"-"`
	// CommandRunner optionally replaces subprocess execution for every tool
	// hostd invokes (adb, emulator CLIs, docker, debuggers). Tests use it to
	// assert the exact argv without real binaries; production leaves it nil.
	CommandRunner func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) `json:"-"`

	// DebugSessionIdleTTL expires idle managed debugger sessions (default 10m).
	DebugSessionIdleTTL time.Duration `json:"debug_session_idle_ttl,omitempty"`
	// MaxDebugSessions caps concurrent managed debugger sessions (default 8).
	MaxDebugSessions int `json:"max_debug_sessions,omitempty"`
	// DebugSessionFactory optionally overrides interactive debugger spawning
	// (used by tests to inject deterministic mock sessions).
	DebugSessionFactory DebugSessionFactory `json:"-"`
}

// ProbeResult is the full host capability snapshot returned by Probe and
// GET /v1/probe.
type ProbeResult struct {
	Sources       map[string]string `json:"sources,omitempty"`
	CustomTools   []CustomToolSpec  `json:"custom_tools,omitempty"`
	ToolErrors    map[string]string `json:"tool_errors,omitempty"`
	ConfigError   string            `json:"config_error,omitempty"`
	config        ToolConfig
	Host          revlab.HostNode        `json:"host"`
	ToolPaths     map[string]string      `json:"tool_paths"`
	PythonPath    string                 `json:"python_path,omitempty"`
	PythonModules map[string]bool        `json:"python_modules,omitempty"`
	AVDNames      []string               `json:"avd_names,omitempty"`
	Devices       []revlab.DeviceSummary `json:"devices,omitempty"`
	ProbedAt      time.Time              `json:"probed_at"`
}

// HealthStatus is what an unauthenticated GET /health gets when a token is
// configured: enough for a liveness check, nothing about the host's paths,
// tools or devices.
type HealthStatus struct {
	OK        bool   `json:"ok"`
	Version   string `json:"version"`
	UptimeSec int64  `json:"uptime_sec"`
}

// HostStatus is the payload returned by GET /health to an authorized caller
// (or to anyone when hostd runs without a token, where /v1/probe is open too).
type HostStatus struct {
	OK            bool            `json:"ok"`
	Version       string          `json:"version"`
	UptimeSec     int64           `json:"uptime_sec"`
	Host          revlab.HostNode `json:"host"`
	ToolCount     int             `json:"tool_count"`
	DeviceCount   int             `json:"device_count"`
	WorkspaceRoot string          `json:"workspace_root"`
	Probe         ProbeResult     `json:"probe"`
}

// ToolExecRequest describes a bounded host command execution request.
type ToolExecRequest struct {
	StdoutLimit int           `json:"stdout_limit,omitempty"`
	StderrLimit int           `json:"stderr_limit,omitempty"`
	Binary      string        `json:"binary"`
	Args        []string      `json:"args,omitempty"`
	WorkDir     string        `json:"work_dir,omitempty"`
	Timeout     time.Duration `json:"timeout,omitempty"`
	Env         []string      `json:"env,omitempty"`
	Stdin       []byte        `json:"-"`
}

// ToolExecResult captures the bounded stdout/stderr/exit status of a command.
type ToolExecResult struct {
	StdoutBytes     int64  `json:"stdout_bytes,omitempty"`
	StderrBytes     int64  `json:"stderr_bytes,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	ExitCode        int    `json:"exit_code"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	DurationMs      int64  `json:"duration_ms"`
	TimedOut        bool   `json:"timed_out,omitempty"`
	Truncated       bool   `json:"truncated,omitempty"`
}

// DeviceFrame is one SSE event emitted by GET /v1/devices/{id}/stream.
// Its JSON shape mirrors ARTEX's sharedbrowser_api.go frame events.
type DeviceFrame struct {
	Type     string `json:"type"`
	Data     string `json:"data"`
	Mime     string `json:"mime"`
	TS       int64  `json:"ts"`
	DeviceID string `json:"device_id,omitempty"`
}

// InputEvent represents a validated device input injection request for
// POST /v1/devices/{id}/input.
type InputEvent struct {
	Action     string `json:"action"` // tap | swipe | text | keyevent
	X          int    `json:"x,omitempty"`
	Y          int    `json:"y,omitempty"`
	X2         int    `json:"x2,omitempty"`
	Y2         int    `json:"y2,omitempty"`
	DurationMs int    `json:"duration_ms,omitempty"`
	Text       string `json:"text,omitempty"`
	KeyCode    string `json:"keycode,omitempty"`
}

// ProxyRequest configures or clears the Android emulator HTTP proxy via
// POST /v1/devices/{id}/proxy.
type ProxyRequest struct {
	Action string `json:"action"` // set | clear (default: set)
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	Proxy  string `json:"proxy,omitempty"` // optional "host:port" shorthand
}

// WorkspaceSyncRequest uploads/caches a task artifact into the hostd sandbox
// workspace via POST /v1/workspace/sync.
type WorkspaceSyncRequest struct {
	TaskID        string `json:"task_id"`
	RelPath       string `json:"rel_path"`
	ContentBase64 string `json:"content_base64"`
	SHA256        string `json:"sha256,omitempty"`
}

// WorkspaceSyncResponse confirms a synced task artifact.
type WorkspaceSyncResponse struct {
	TaskID     string `json:"task_id"`
	RelPath    string `json:"rel_path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	StoredPath string `json:"stored_path,omitempty"`
}

// EmulatorInfo is one entry of GET /v1/emulators: a startable emulator
// instance (running or not) or an online adb device with no managed instance
// behind it (USB phone, `adb connect`ed LAN device).
type EmulatorInfo struct {
	ID string `json:"id"`
	// Name is the instance handle to send back as "name" to
	// POST /v1/emulators/action: MuMu/LDPlayer/redroid index ("0") or AVD
	// name ("Pixel_7_API_35"). For plain adb devices it is the adb serial.
	Name        string              `json:"name"`
	DisplayName string              `json:"display_name,omitempty"`
	Kind        revlab.EmulatorKind `json:"kind"`
	Platform    revlab.Platform     `json:"platform"`
	ABI         string              `json:"abi"`
	// State is "running", "stopped", or "unknown" (adb lists the device but
	// it is offline/unauthorized).
	State   string `json:"state"`
	ADBAddr string `json:"adb_addr"`
	// DeviceID is the adb serial to use with /v1/devices/{id}/... once booted.
	DeviceID     string `json:"device_id,omitempty"`
	HostID       string `json:"host_id"`
	Controllable bool   `json:"controllable"`
}

// EmulatorListResponse is returned by GET /v1/emulators.
type EmulatorListResponse struct {
	HostID    string         `json:"host_id"`
	HostOS    revlab.HostOS  `json:"host_os"`
	Emulators []EmulatorInfo `json:"emulators"`
	Count     int            `json:"count"`
	// Warnings carries non-fatal enumeration failures (e.g. mumu-cli crashed)
	// so the UI can say why an instance list is incomplete.
	Warnings []string `json:"warnings,omitempty"`
}

// EmulatorActionRequest is the body of POST /v1/emulators/action.
type EmulatorActionRequest struct {
	Kind     string `json:"kind"`   // mumu | avd | ldplayer | redroid
	Name     string `json:"name"`   // instance handle from EmulatorInfo.Name
	Action   string `json:"action"` // start | stop
	Headless bool   `json:"headless,omitempty"`
}

// EmulatorActionResult is returned by POST /v1/emulators/action.
type EmulatorActionResult struct {
	OK     bool   `json:"ok"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Action string `json:"action"`
	// State is the expected next state: "starting", "stopping" or "stopped".
	State      string `json:"state,omitempty"`
	Message    string `json:"message,omitempty"`
	Command    string `json:"command,omitempty"` // audit rendering of the argv, never re-fed to a shell
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detached   bool   `json:"detached,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ADBConnectRequest is the body of POST /v1/devices/connect.
type ADBConnectRequest struct {
	Address string `json:"address"` // host:port
}

// ADBConnectResult is returned by POST /v1/devices/connect.
type ADBConnectResult struct {
	OK        bool                   `json:"ok"`
	Connected bool                   `json:"connected"`
	Address   string                 `json:"address"`
	Message   string                 `json:"message,omitempty"`
	Output    string                 `json:"output,omitempty"`
	Device    *revlab.DeviceSummary  `json:"device,omitempty"`
	Devices   []revlab.DeviceSummary `json:"devices"`
	Error     string                 `json:"error,omitempty"`
}

// DeviceInstallRequest is the body of POST /v1/devices/{id}/install.
type DeviceInstallRequest struct {
	TaskID  string `json:"task_id"`
	RelPath string `json:"rel_path"`
}

// DeviceInstallResult is returned by POST /v1/devices/{id}/install.
type DeviceInstallResult struct {
	OK         bool   `json:"ok"`
	Installed  bool   `json:"installed"`
	DeviceID   string `json:"device_id"`
	TaskID     string `json:"task_id"`
	RelPath    string `json:"rel_path"`
	Package    string `json:"package,omitempty"`
	Message    string `json:"message,omitempty"`
	Output     string `json:"output,omitempty"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// --- Streamable HTTP MCP (JSON-RPC 2.0) structs ---

// RPCRequest is a JSON-RPC 2.0 request or notification frame.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCResponse is a JSON-RPC 2.0 response frame.
type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCPServerInfo describes this MCP server during initialize.
type MCPServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// MCPCapabilities advertises supported MCP capabilities.
type MCPCapabilities struct {
	Tools map[string]any `json:"tools"`
}

// MCPInitializeParams is the payload of an MCP initialize request.
type MCPInitializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities,omitempty"`
	ClientInfo      map[string]any `json:"clientInfo,omitempty"`
}

// MCPInitializeResult is returned by initialize.
type MCPInitializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    MCPCapabilities `json:"capabilities"`
	ServerInfo      MCPServerInfo   `json:"serverInfo"`
}

// MCPToolAnnotations hints approval tier metadata to MCP clients.
type MCPToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
}

// MCPTool describes one tool returned by tools/list.
type MCPTool struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	InputSchema map[string]any      `json:"inputSchema"`
	Annotations *MCPToolAnnotations `json:"annotations,omitempty"`
}

// MCPToolsListResult is returned by tools/list.
type MCPToolsListResult struct {
	Tools []MCPTool `json:"tools"`
}

// MCPToolCallParams is the payload of tools/call.
type MCPToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// MCPContentBlock is one content item inside a tools/call result.
type MCPContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// MCPToolCallResult is returned by tools/call.
type MCPToolCallResult struct {
	Content []MCPContentBlock `json:"content"`
	IsError bool              `json:"isError,omitempty"`
}

// HostDoctorResponse is returned by GET /v1/doctor. The embedded report is
// computed by revlab.EvaluateReadiness; ToolPaths is keyed by catalog tool ID
// so the ARTEX server can re-score with its own CA state.
type HostDoctorResponse struct {
	revlab.DoctorReport
	ToolPaths     map[string]string `json:"tool_paths"`
	PythonPath    string            `json:"python_path,omitempty"`
	PythonModules map[string]bool   `json:"python_modules,omitempty"`
	// Env lists only the probe's path variables that are set (never tokens);
	// EnvVars is every variable the probe honours, for setup guidance.
	Env      map[string]string `json:"env"`
	EnvVars  []string          `json:"env_vars"`
	ProbedAt time.Time         `json:"probed_at"`
}

// DevicePackage is one installed app in GET /v1/devices/{id}/packages.
type DevicePackage struct {
	Package  string `json:"package"`
	APKPath  string `json:"apk_path"`
	IsSystem bool   `json:"is_system"`
	Running  bool   `json:"running"`
	PID      int    `json:"pid"`
}

// DevicePackagesResponse is returned by GET /v1/devices/{id}/packages.
type DevicePackagesResponse struct {
	DeviceID string          `json:"device_id"`
	HostID   string          `json:"host_id"`
	Packages []DevicePackage `json:"packages"`
}

// FlexString accepts a JSON string or number ("7" and 7 both become "7"):
// the web console sends numeric task ids, the ARTEX server sends strings.
type FlexString string

// UnmarshalJSON implements json.Unmarshaler.
func (f *FlexString) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = FlexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = FlexString(n.String())
	return nil
}

// PullAPKRequest is the body of POST /v1/devices/{id}/pull-apk. An empty
// task_id stores the APK under the "revlab" workspace task, matching the
// ARTEX server's layout for samples without a task.
type PullAPKRequest struct {
	Package string     `json:"package"`
	TaskID  FlexString `json:"task_id"`
}

// PullAPKResult is returned by POST /v1/devices/{id}/pull-apk. RelPath is
// relative to <workspace>/<task_id>; fetch the bytes with
// GET /v1/workspace/file?task_id=...&rel_path=...
type PullAPKResult struct {
	DeviceID   string `json:"device_id"`
	TaskID     string `json:"task_id"`
	Package    string `json:"package"`
	RemotePath string `json:"remote_path"`
	RelPath    string `json:"rel_path"`
	Filename   string `json:"filename"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	StoredPath string `json:"stored_path"`
}

// AppActionRequest is the body of POST /v1/devices/{id}/app-action.
type AppActionRequest struct {
	Package string `json:"package"`
	Action  string `json:"action"` // launch | stop | debug_info
}

// AppDebugInfo is the debug_info payload, flattened into AppActionResult.
type AppDebugInfo struct {
	Running            bool   `json:"running"`
	PID                int    `json:"pid"`
	APKPath            string `json:"apk_path"`
	Debuggable         bool   `json:"debuggable"`
	FridaServerRunning bool   `json:"frida_server_running"`
	ABI                string `json:"abi"`
}

// AppActionResult is returned by POST /v1/devices/{id}/app-action. For
// action=debug_info the AppDebugInfo fields appear at the top level.
type AppActionResult struct {
	OK         bool   `json:"ok"`
	DeviceID   string `json:"device_id"`
	Package    string `json:"package"`
	Action     string `json:"action"`
	Output     string `json:"output,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	*AppDebugInfo
}
