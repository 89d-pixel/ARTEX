package hostd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	mcpHeaderSessionID       = "Mcp-Session-Id"
	mcpHeaderProtocolVersion = "MCP-Protocol-Version"
)

var (
	supportedMCPProtocols = []string{"2025-11-25", "2025-06-18", "2024-11-05"}
	reSafeFlagArg         = regexp.MustCompile(`^[A-Za-z0-9._:/@+][A-Za-z0-9._:/@+-]{0,127}$`)
	reSafeFuncSelector    = regexp.MustCompile(`^[A-Za-z0-9_.:/@+$][A-Za-z0-9_.:/@+$+-]{0,255}$`)
	reNonNegOffset        = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$`)
	reDecimalPID          = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	reLLDBForbidden       = regexp.MustCompile(`(?i)\b(script|platform\s+shell|command\s+script|process\s+launch\s+--shell)\b`)
)

func (s *Server) handleMCPPost(w http.ResponseWriter, r *http.Request) {
	var req RPCRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSON(w, http.StatusBadRequest, RPCResponse{
			JSONRPC: "2.0",
			Error:   &RPCError{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeJSON(w, http.StatusBadRequest, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: -32600, Message: "unsupported jsonrpc version"},
		})
		return
	}

	// JSON-RPC notification (no id, or notifications/*): ARTEX mcphttp expects 202 Accepted.
	if len(req.ID) == 0 || string(req.ID) == "null" || strings.HasPrefix(req.Method, "notifications/") {
		if sid := strings.TrimSpace(r.Header.Get(mcpHeaderSessionID)); sid != "" {
			s.touchSession(sid)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if req.Method == "initialize" {
		var params MCPInitializeParams
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		proto := negotiateProtocol(params.ProtocolVersion)
		sid := s.newSession()
		w.Header().Set(mcpHeaderSessionID, sid)
		w.Header().Set(mcpHeaderProtocolVersion, proto)
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: MCPInitializeResult{
				ProtocolVersion: proto,
				Capabilities: MCPCapabilities{
					Tools: map[string]any{"listChanged": false},
				},
				ServerInfo: MCPServerInfo{
					Name:    "revlab-hostd",
					Version: Version,
				},
			},
		})
		return
	}

	if sid := strings.TrimSpace(r.Header.Get(mcpHeaderSessionID)); sid != "" {
		if !s.touchSession(sid) {
			writeJSONError(w, http.StatusNotFound, "unknown or expired MCP session")
			return
		}
		w.Header().Set(mcpHeaderSessionID, sid)
	}

	switch req.Method {
	case "ping":
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  MCPToolsListResult{Tools: s.mcpToolCatalog()},
		})
	case "tools/call":
		var params MCPToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeJSON(w, http.StatusOK, RPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &RPCError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.cfg.CommandTimeout)
		defer cancel()
		res := s.dispatchMCPTool(ctx, params.Name, params.Arguments)
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		})
	default:
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)},
		})
	}
}

func (s *Server) handleMCPDelete(w http.ResponseWriter, r *http.Request) {
	sid := strings.TrimSpace(r.Header.Get(mcpHeaderSessionID))
	if sid == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.sessMu.Lock()
	delete(s.sessions, sid)
	s.sessMu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func negotiateProtocol(requested string) string {
	req := strings.TrimSpace(requested)
	for _, p := range supportedMCPProtocols {
		if req == p {
			return p
		}
	}
	return DefaultProtocolVersion
}

// MCP sessions only record last activity, but clients that never send
// DELETE /mcp (crashed agents, killed tasks) used to leave entries forever.
// Idle sessions expire; the MCP spec has clients re-initialize on 404.
const (
	defaultMCPSessionIdleTTL = 30 * time.Minute
	defaultMCPMaxSessions    = 1024
)

func (s *Server) newSession() string {
	var raw [16]byte
	// crypto/rand.Read does not fail on supported platforms (Go 1.24+ aborts
	// instead), so there is no predictable fallback ID here.
	_, _ = rand.Read(raw[:])
	sid := "revlab-" + hex.EncodeToString(raw[:])
	now := time.Now()
	s.sessMu.Lock()
	s.pruneSessionsLocked(now)
	s.sessions[sid] = now
	s.sessMu.Unlock()
	return sid
}

// pruneSessionsLocked drops idle sessions and, if still at the cap, the least
// recently used ones. O(n) with n <= the cap, run once per initialize.
func (s *Server) pruneSessionsLocked(now time.Time) {
	ttl, maxSessions := s.mcpSessionLimits()
	for id, last := range s.sessions {
		if now.Sub(last) > ttl {
			delete(s.sessions, id)
		}
	}
	for len(s.sessions) >= maxSessions {
		var oldestID string
		var oldest time.Time
		for id, last := range s.sessions {
			if oldestID == "" || last.Before(oldest) {
				oldestID, oldest = id, last
			}
		}
		delete(s.sessions, oldestID)
	}
}

func (s *Server) touchSession(sid string) bool {
	ttl, _ := s.mcpSessionLimits()
	now := time.Now()
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	last, ok := s.sessions[sid]
	if !ok {
		return false
	}
	if now.Sub(last) > ttl {
		delete(s.sessions, sid)
		return false
	}
	s.sessions[sid] = now
	return true
}

func (s *Server) mcpSessionLimits() (time.Duration, int) {
	ttl, maxSessions := s.cfg.MCPSessionIdleTTL, s.cfg.MCPMaxSessions
	if ttl <= 0 {
		ttl = defaultMCPSessionIdleTTL
	}
	if maxSessions <= 0 {
		maxSessions = defaultMCPMaxSessions
	}
	return ttl, maxSessions
}

// sessionCount is for tests and diagnostics.
func (s *Server) sessionCount() int {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	return len(s.sessions)
}

func (s *Server) mcpToolCatalog() []MCPTool {
	ro := &MCPToolAnnotations{ReadOnlyHint: true, DestructiveHint: false}
	mut := &MCPToolAnnotations{ReadOnlyHint: false, DestructiveHint: true}

	return []MCPTool{
		{
			Name:        "revlab_host_probe",
			Description: "Inspect this hostd node's OS, arch, detected native reverse-engineering tools, and online emulators/devices. Read-only.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"refresh": map[string]any{"type": "boolean", "description": "Re-scan host tools and ADB devices before returning."},
				},
			},
		},
		{
			Name:        "revlab_static_triage",
			Description: "Run read-only static triage (magic bytes, SHA256, size, aapt2/otool/yara/upx) on a workspace artifact.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "revlab_ida_analyze",
			Description: "Run read-only headless IDA Pro analysis (auto-discovers licensed idat/idat64 or uses tools.json override / REVLAB_IDA_PATH). Exports functions, JNI/exports, strings, and static call edges.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path"},
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
					"script":  map[string]any{"type": "string", "description": "Optional workspace-relative IDAPython read-only export script (defaults to built-in callgraph exporter)."},
				},
			},
		},
		{
			Name:        "revlab_ghidra_analyze",
			Description: "Run read-only host-native Ghidra analyzeHeadless with embedded callgraph/symbol/string exporter on a workspace binary.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "revlab_neverd_analyze",
			Description: "Run fast read-only NeverD CLI native analysis (disasm, decompile, funcs, callgraph, cfg, info, strings, imports, exports, headers, sections, mobile) on a workspace binary.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"info", "funcs", "disasm", "decompile", "callgraph", "cfg", "strings", "imports", "exports", "headers", "sections", "mobile"},
						"description": "Read-only NeverD CLI subcommand (default: info).",
					},
					"func": map[string]any{
						"type":        "string",
						"description": "Optional function name or hex address for disasm/decompile/cfg (e.g. main or 0x14a20).",
					},
					"callees": map[string]any{
						"type":        "boolean",
						"description": "When action=decompile and func is set, also decompile direct/indirect callees.",
					},
				},
			},
		},
		{
			Name:        "revlab_deobf_run",
			Description: "Run read-only deobfuscation/signature triage (radare2 CFG stats, YARA OLLVM/VMP signatures, or route guidance to revlab-static symbolic engines).",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
					"engine":   map[string]any{"type": "string", "enum": []string{"auto", "r2", "yara", "sandbox_hint"}},
				},
			},
		},
		{
			Name:        "revlab_emulate_unicorn",
			Description: "Run bounded offline multi-arch (arm64/arm/x86_64/x86) Unicorn emulation on a workspace binary slice using the host Python reverse environment. Read-only.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
					"arch":     map[string]any{"type": "string", "enum": []string{"arm64", "arm", "x86_64", "x86"}, "description": "Target CPU architecture (default: arm64)."},
					"offset":   map[string]any{"type": "string", "description": "Non-negative hex or decimal entry offset (e.g. 0x0)."},
					"stop":     map[string]any{"type": "string", "description": "Optional non-negative stop offset (0 = return via sentinel)."},
					"vectors":  map[string]any{"type": "string", "description": "JSON array of register input maps."},
				},
			},
		},
		{
			Name:        "revlab_custom_tool_run",
			Description: "Run an operator-registered read-only custom CLI tool from tools.json custom_tools on a workspace artifact.",
			Annotations: ro,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"tool_id", "task_id", "rel_path"},
				"properties": map[string]any{
					"tool_id":    map[string]any{"type": "string", "description": "Registered custom tool ID from tools.json custom_tools."},
					"task_id":    map[string]any{"type": "string"},
					"rel_path":   map[string]any{"type": "string"},
					"extra_args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional safe CLI flags passed before the artifact path."},
				},
			},
		},
		{
			Name:        "revlab_device_read",
			Description: "Read-only inspection of an online Android device (list devices, packages, top activity, logcat tail, or UI hierarchy).",
			Annotations: ro,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"device_id": map[string]any{"type": "string"},
					"action":    map[string]any{"type": "string", "enum": []string{"list", "packages", "top_activity", "logcat"}},
				},
			},
		},
		{
			Name:        "revlab_device_exec",
			Description: "Mutating Android device action (install workspace APK, launch activity, or forward TCP port). Requires intercept approval.",
			Annotations: mut,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"device_id", "action"},
				"properties": map[string]any{
					"device_id": map[string]any{"type": "string"},
					"action":    map[string]any{"type": "string", "enum": []string{"install", "launch", "forward"}},
					"task_id":   map[string]any{"type": "string"},
					"rel_path":  map[string]any{"type": "string"},
					"package":   map[string]any{"type": "string"},
					"activity":  map[string]any{"type": "string"},
					"local":     map[string]any{"type": "string"},
					"remote":    map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "revlab_frida_run",
			Description: "Mutating Frida instrumentation session on an authorized device/process with strict timeout and workspace-confined script. Requires intercept approval.",
			Annotations: mut,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"device_id", "target", "task_id", "script_rel_path"},
				"properties": map[string]any{
					"device_id":       map[string]any{"type": "string"},
					"target":          map[string]any{"type": "string", "description": "Authorized package name or PID."},
					"task_id":         map[string]any{"type": "string"},
					"script_rel_path": map[string]any{"type": "string", "description": "Workspace-relative Frida JS script."},
					"timeout_sec":     map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "revlab_dbg_exec",
			Description: "Mutating bounded debugger inspection via LLDB (macOS/Linux) or CDB/x64dbg (Windows) on a workspace artifact; blocks arbitrary shell/script commands. Requires intercept approval.",
			Annotations: mut,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "rel_path", "commands"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"rel_path": map[string]any{"type": "string"},
					"commands": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
	}
}

func (s *Server) dispatchMCPTool(ctx context.Context, name string, rawArgs json.RawMessage) MCPToolCallResult {
	switch name {
	case "revlab_host_probe":
		var a struct {
			Refresh bool `json:"refresh"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		res := s.Snapshot()
		if a.Refresh {
			res = s.RefreshProbe(ctx)
		}
		return mcpJSONResult(res)

	case "revlab_static_triage":
		return s.toolStaticTriage(ctx, rawArgs)
	case "revlab_ida_analyze":
		return s.toolIDAAnalyze(ctx, rawArgs)
	case "revlab_ghidra_analyze":
		return s.toolGhidraAnalyze(ctx, rawArgs)
	case "revlab_neverd_analyze":
		return s.toolNeverDAnalyze(ctx, rawArgs)
	case "revlab_deobf_run":
		return s.toolDeobfRun(ctx, rawArgs)
	case "revlab_emulate_unicorn":
		return s.toolEmulateUnicorn(ctx, rawArgs)
	case "revlab_custom_tool_run":
		return s.toolCustomToolRun(ctx, rawArgs)
	case "revlab_device_read":
		return s.toolDeviceRead(ctx, rawArgs)
	case "revlab_device_exec":
		return s.toolDeviceExec(ctx, rawArgs)
	case "revlab_frida_run":
		return s.toolFridaRun(ctx, rawArgs)
	case "revlab_dbg_exec":
		return s.toolDbgExec(ctx, rawArgs)
	default:
		return mcpErrorResult(fmt.Sprintf("unknown tool %q", name))
	}
}

func (s *Server) resolveTaskArtifact(taskID, relPath string) (string, error) {
	if err := validateTaskID(taskID); err != nil {
		return "", err
	}
	taskDir := filepath.Join(s.cfg.WorkspaceRoot, taskID)
	full, err := safeJoin(taskDir, relPath)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(full)
	if err != nil {
		return "", fmt.Errorf("artifact not accessible: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("artifact path points to a directory")
	}
	return full, nil
}

func (s *Server) toolStaticTriage(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID  string `json:"task_id"`
		RelPath string `json:"rel_path"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return mcpErrorResult("read artifact: " + err.Error())
	}
	sum := sha256.Sum256(data)
	out := map[string]any{
		"task_id":  a.TaskID,
		"rel_path": a.RelPath,
		"size":     len(data),
		"sha256":   hex.EncodeToString(sum[:]),
		"magic":    sniffMagic(data),
	}

	if aapt2 := s.toolPath("aapt2"); aapt2 != "" && strings.HasSuffix(strings.ToLower(full), ".apk") {
		if res, err := s.runTool(ctx, ToolExecRequest{Binary: aapt2, Args: []string{"dump", "badging", full}, Timeout: 20 * time.Second}); err == nil && res.ExitCode == 0 {
			out["aapt2_badging"] = truncateStr(res.Stdout, 8192)
		}
	}
	if otool := s.toolPath("otool"); otool != "" && strings.HasPrefix(out["magic"].(string), "macho") {
		if res, err := s.runTool(ctx, ToolExecRequest{Binary: otool, Args: []string{"-L", full}, Timeout: 15 * time.Second}); err == nil && res.ExitCode == 0 {
			out["otool_libs"] = truncateStr(res.Stdout, 8192)
		}
	}
	if upx := s.toolPath("upx"); upx != "" {
		if res, err := s.runTool(ctx, ToolExecRequest{Binary: upx, Args: []string{"-t", full}, Timeout: 10 * time.Second}); err == nil {
			out["upx_packed"] = res.ExitCode == 0
		}
	}
	if yaraMatches, yaraErr := s.runEmbeddedYARA(ctx, full); yaraErr == nil {
		out["yara_matches"] = yaraMatches
	}
	return mcpJSONResult(out)
}

// resolveIDABinary locates a headless IDA binary with 3-tier priority:
//  1. tools.json overrides["ida"]
//  2. REVLAB_IDA_PATH (tools.json env, then process environment)
//  3. Auto-probed ida / ida_app / live standard install locations
func (s *Server) resolveIDABinary() (binPath, source string, err error) {
	snap := s.Snapshot()

	// Tier 1: tools.json overrides["ida"] (snapshot config, then disk fallback).
	override := strings.TrimSpace(snap.config.Overrides["ida"])
	if override == "" {
		if cfgPath, cErr := toolsConfigPath(s.cfg); cErr == nil {
			if tc, lErr := loadToolConfig(cfgPath); lErr == nil {
				override = strings.TrimSpace(tc.Overrides["ida"])
			}
		}
	}
	if override != "" {
		if resolved := resolveIDAPathCandidate(override); resolved != "" {
			return resolved, "override", nil
		}
		if s.cfg.CommandRunner != nil && fileExists(override) {
			return override, "override", nil
		}
		return "", "override", fmt.Errorf("configured tools.json overrides.ida %q does not contain a usable idat/ida binary", override)
	}

	// Tier 2: REVLAB_IDA_PATH (tools.json env first, then process env).
	envPath := strings.TrimSpace(snap.config.Env[envIDAPath])
	if envPath == "" {
		envPath = envValue(envIDAPath)
	}
	if envPath != "" {
		if resolved := resolveIDAPathCandidate(envPath); resolved != "" {
			return resolved, "env", nil
		}
		return "", "env", fmt.Errorf("configured REVLAB_IDA_PATH %q does not contain a usable idat/ida binary", envPath)
	}

	// Tier 3: Auto-probed tool paths + live fallback.
	if probed := strings.TrimSpace(snap.ToolPaths["ida"]); probed != "" {
		if resolved := resolveIDAPathCandidate(probed); resolved != "" {
			return resolved, "auto_probe", nil
		}
		if s.cfg.CommandRunner != nil {
			return probed, "auto_probe", nil
		}
	}
	if appPath := strings.TrimSpace(snap.ToolPaths["ida_app"]); appPath != "" {
		if resolved := idatIn(appPath); resolved != "" {
			return resolved, "auto_probe", nil
		}
	}
	if s.cfg.Prober == nil {
		if live := findLiveIDABinary(); live != "" {
			return live, "auto_probe", nil
		}
	}
	return "", "", nil
}

func findLiveIDABinary() string {
	home, _ := os.UserHomeDir()
	var globs []string
	switch runtime.GOOS {
	case "darwin":
		globs = []string{
			"/Applications/IDA Professional*.app",
			"/Applications/IDA*.app",
			filepath.Join(home, "Applications", "IDA*.app"),
		}
	case "linux":
		globs = []string{"/opt/ida*", filepath.Join(home, "ida*")}
	case "windows":
		pf := os.Getenv("ProgramFiles")
		if pf != "" {
			globs = append(globs, filepath.Join(pf, "IDA Professional*"), filepath.Join(pf, "IDA*"))
		}
		globs = append(globs, `C:\IDA*`)
	}
	for _, dir := range newestGlobDirs(globs...) {
		if idat := idatIn(dir); idat != "" {
			return idat
		}
	}
	return ""
}

func formatIDAScriptFlag(scriptPath string) string {
	if strings.ContainsRune(scriptPath, ' ') {
		return fmt.Sprintf(`-S"%s"`, scriptPath)
	}
	return "-S" + scriptPath
}

func (s *Server) toolIDAAnalyze(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID  string `json:"task_id"`
		RelPath string `json:"rel_path"`
		Script  string `json:"script"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	idaBin, source, err := s.resolveIDABinary()
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	if idaBin == "" {
		return mcpJSONResult(map[string]any{
			"status":   "unconfigured",
			"message":  "No licensed IDA Pro binary detected. Install IDA Pro or configure tools.json overrides.ida / REVLAB_IDA_PATH, or use revlab_neverd_analyze / revlab_ghidra_analyze.",
			"artifact": a.RelPath,
		})
	}

	tmpDir, err := os.MkdirTemp("", "revlab-ida-*")
	if err != nil {
		return mcpErrorResult("create temp ida workdir: " + err.Error())
	}
	defer os.RemoveAll(tmpDir)

	idbPath := filepath.Join(tmpDir, "analysis.i64")
	outJSON := filepath.Join(tmpDir, "export.json")

	var scriptPath string
	if strings.TrimSpace(a.Script) != "" {
		scriptPath, err = s.resolveTaskArtifact(a.TaskID, a.Script)
		if err != nil {
			return mcpErrorResult("invalid script path: " + err.Error())
		}
	} else {
		scriptPath = filepath.Join(tmpDir, "batch_export_callgraph.py")
		if err := os.WriteFile(scriptPath, []byte(embeddedIDABatchExportScript), 0o600); err != nil {
			return mcpErrorResult("write embedded IDA export script: " + err.Error())
		}
	}

	args := []string{"-A", "-o" + idbPath, formatIDAScriptFlag(scriptPath), full}
	timeout := s.cfg.CommandTimeout
	if timeout < 120*time.Second {
		timeout = 120 * time.Second
	}
	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  idaBin,
		Args:    args,
		Env:     []string{"TVHEADLESS=1", "REVLAB_IDA_OUT=" + outJSON},
		Timeout: timeout,
	})
	if err != nil {
		return mcpErrorResult("ida batch failed: " + err.Error())
	}
	payload := map[string]any{
		"resolved_ida_path": idaBin,
		"source":            source,
		"exit_code":         res.ExitCode,
		"duration_ms":       res.DurationMs,
		"stdout":            truncateStr(res.Stdout, 8192),
		"stderr":            truncateStr(res.Stderr, 4096),
	}
	if raw, err := os.ReadFile(outJSON); err == nil {
		payload["export_json"] = truncateStr(string(raw), 32768)
		var parsed map[string]any
		if json.Unmarshal(raw, &parsed) == nil {
			payload["export"] = parsed
		}
	}
	return mcpJSONResult(payload)
}

func (s *Server) toolGhidraAnalyze(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID  string `json:"task_id"`
		RelPath string `json:"rel_path"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	ghidraBin := s.toolPath("ghidra")
	if ghidraBin == "" {
		return mcpErrorResult("host-native analyzeHeadless not detected; use the built-in ghidra_* sidecar tools or revlab_neverd_analyze instead")
	}
	projDir, err := os.MkdirTemp("", "revlab-ghidra-*")
	if err != nil {
		return mcpErrorResult("create temp ghidra project dir: " + err.Error())
	}
	defer os.RemoveAll(projDir)

	scriptDir := filepath.Join(projDir, "scripts")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		return mcpErrorResult("create ghidra script dir: " + err.Error())
	}
	const postScriptName = "revlab_ghidra_export.py"
	if err := os.WriteFile(filepath.Join(scriptDir, postScriptName), []byte(embeddedGhidraPostScript), 0o600); err != nil {
		return mcpErrorResult("write embedded ghidra postScript: " + err.Error())
	}
	outJSON := filepath.Join(projDir, "ghidra_export.json")

	timeout := s.cfg.CommandTimeout
	if timeout < 180*time.Second {
		timeout = 180 * time.Second
	}
	res, err := s.runTool(ctx, ToolExecRequest{
		Binary: ghidraBin,
		Args: []string{
			projDir, "revlab_proj",
			"-import", full,
			"-readOnly",
			"-deleteProject",
			"-scriptPath", scriptDir,
			"-postScript", postScriptName,
		},
		Env:     []string{"REVLAB_GHIDRA_OUT=" + outJSON},
		Timeout: timeout,
	})
	if err != nil {
		return mcpErrorResult("ghidra analyzeHeadless failed: " + err.Error())
	}
	payload := map[string]any{
		"exit_code":   res.ExitCode,
		"duration_ms": res.DurationMs,
		"stdout":      truncateStr(res.Stdout, 8192),
		"stderr":      truncateStr(res.Stderr, 4096),
	}
	if raw, err := os.ReadFile(outJSON); err == nil {
		payload["export_json"] = truncateStr(string(raw), 32768)
		var parsed map[string]any
		if json.Unmarshal(raw, &parsed) == nil {
			payload["export"] = parsed
		}
	}
	return mcpJSONResult(payload)
}

var neverdAllowedActions = map[string]bool{
	"info":      true,
	"funcs":     true,
	"disasm":    true,
	"decompile": true,
	"callgraph": true,
	"cfg":       true,
	"strings":   true,
	"imports":   true,
	"exports":   true,
	"headers":   true,
	"sections":  true,
	"mobile":    true,
}

func (s *Server) toolNeverDAnalyze(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID  string `json:"task_id"`
		RelPath string `json:"rel_path"`
		Action  string `json:"action"`
		Func    string `json:"func"`
		Callees bool   `json:"callees"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	action := strings.TrimSpace(a.Action)
	if action == "" {
		action = "info"
	}
	if !neverdAllowedActions[action] {
		return mcpErrorResult(fmt.Sprintf("unsupported neverd action %q", action))
	}
	fn := strings.TrimSpace(a.Func)
	if fn != "" {
		if strings.HasPrefix(fn, "-") || !reSafeFuncSelector.MatchString(fn) {
			return mcpErrorResult("invalid func selector")
		}
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	neverdBin := s.toolPath("neverd")
	if neverdBin == "" {
		return mcpErrorResult("neverd CLI not detected on this host (set REVLAB_NEVERD_PATH or install neverd)")
	}

	args := []string{action}
	var mobileTaskDir, mobileOutAbs, mobileOutRel string
	if action == "mobile" {
		mobileTaskDir, mobileOutAbs, mobileOutRel, err = s.prepareNeverDMobileOutputDir(a.TaskID, a.RelPath)
		if err != nil {
			return mcpErrorResult("prepare neverd mobile output directory: " + err.Error())
		}
		args = append(args, "-o", mobileOutAbs)
	}
	if action == "disasm" {
		args = append(args, "--annotate")
	}
	if fn != "" && (action == "disasm" || action == "decompile" || action == "cfg") {
		args = append(args, "--func="+fn)
		if action == "decompile" && a.Callees {
			args = append(args, "--callees")
		}
	}
	args = append(args, "--json", full)

	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  neverdBin,
		Args:    args,
		Timeout: s.cfg.CommandTimeout,
	})
	if err != nil {
		return mcpErrorResult("neverd execution failed: " + err.Error())
	}
	payload := map[string]any{
		"action":      action,
		"func":        fn,
		"exit_code":   res.ExitCode,
		"duration_ms": res.DurationMs,
		"stdout":      truncateStr(res.Stdout, 32768),
		"stderr":      truncateStr(res.Stderr, 4096),
	}
	if action == "mobile" {
		payload["output_dir"] = mobileOutRel
		if res.ExitCode == 0 {
			payload["extracted_native_libs"] = collectNeverDMobileArtifacts(mobileTaskDir, mobileOutAbs)
		} else {
			payload["extracted_native_libs"] = []string{}
		}
	}
	return mcpJSONResult(payload)
}

const neverdMobileMaxWalkEntries = 500

func sanitizeNeverDMobileStem(relPath string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"))
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	var b strings.Builder
	for _, r := range stem {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if len(out) > 48 {
		out = strings.TrimRight(out[:48], "._-")
	}
	if out == "" {
		return "sample"
	}
	return out
}

// prepareNeverDMobileOutputDir ensures <task_workspace>/neverd-mobile exists and
// returns the resolved task directory plus a guaranteed-non-existing leaf
// directory path inside it for `neverd mobile -o`.
func (s *Server) prepareNeverDMobileOutputDir(taskID, relPath string) (taskDir, absDir, relDir string, err error) {
	if err := validateTaskID(taskID); err != nil {
		return "", "", "", err
	}
	taskDir, err = safeJoin(s.cfg.WorkspaceRoot, taskID)
	if err != nil {
		return "", "", "", err
	}
	parentDir, err := safeJoin(taskDir, "neverd-mobile")
	if err != nil {
		return "", "", "", err
	}
	if err := os.MkdirAll(parentDir, 0o750); err != nil {
		return "", "", "", fmt.Errorf("create neverd-mobile parent dir: %w", err)
	}
	// Resolve taskDir after MkdirAll so WalkDir paths share the exact canonical
	// prefix on platforms where TempDir or WorkspaceRoot traverses a symlink
	// (e.g. macOS /var -> /private/var).
	if realTaskDir, rErr := filepath.EvalSymlinks(taskDir); rErr == nil {
		taskDir = realTaskDir
	}
	stem := sanitizeNeverDMobileStem(relPath)
	for attempt := 0; attempt < 8; attempt++ {
		leaf := fmt.Sprintf("%s-%d", stem, time.Now().UnixNano())
		if attempt > 0 {
			var rnd [4]byte
			_, _ = rand.Read(rnd[:])
			leaf += "-" + hex.EncodeToString(rnd[:])
		}
		candRel := "neverd-mobile/" + leaf
		candAbs, err := safeJoin(taskDir, candRel)
		if err != nil {
			return "", "", "", err
		}
		if _, statErr := os.Lstat(candAbs); errors.Is(statErr, os.ErrNotExist) {
			return taskDir, candAbs, candRel, nil
		}
	}
	return "", "", "", errors.New("could not allocate unique neverd mobile output directory")
}

func isNeverDMobileExtractedLib(name string) bool {
	lower := strings.ToLower(name)
	switch filepath.Ext(lower) {
	case ".so", ".dylib", ".dll", ".dex":
		return true
	}
	return strings.Contains(lower, ".so.")
}

// collectNeverDMobileArtifacts walks a newly populated neverd mobile output
// directory (bounded to neverdMobileMaxWalkEntries) and returns sorted
// workspace-relative paths to extracted native/DEX binaries.
func collectNeverDMobileArtifacts(taskDir, outAbsDir string) []string {
	libs := make([]string, 0)
	entries := 0
	_ = filepath.WalkDir(outAbsDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entries >= neverdMobileMaxWalkEntries {
			return filepath.SkipAll
		}
		entries++
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !isNeverDMobileExtractedLib(d.Name()) {
			return nil
		}
		rel, rErr := filepath.Rel(taskDir, p)
		if rErr != nil || !filepath.IsLocal(rel) {
			return nil
		}
		libs = append(libs, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(libs)
	return libs
}

func (s *Server) runEmbeddedYARA(ctx context.Context, targetPath string) ([]string, error) {
	yaraBin := s.toolPath("yara")
	if yaraBin == "" {
		return nil, errors.New("yara not detected on host")
	}
	tmpDir, err := os.MkdirTemp("", "revlab-yara-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	rulesPath := filepath.Join(tmpDir, "obf_packers.yar")
	if err := os.WriteFile(rulesPath, []byte(embeddedYARARules), 0o600); err != nil {
		return nil, err
	}
	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  yaraBin,
		Args:    []string{"-w", rulesPath, targetPath},
		Timeout: 20 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("yara exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout))
	}
	matches := make([]string, 0)
	for _, line := range strings.Split(strings.ReplaceAll(res.Stdout, "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) > 0 {
			matches = append(matches, fields[0])
		}
	}
	return matches, nil
}

func (s *Server) toolDeobfRun(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID  string `json:"task_id"`
		RelPath string `json:"rel_path"`
		Engine  string `json:"engine"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	engine := strings.ToLower(strings.TrimSpace(a.Engine))
	if engine == "" {
		engine = "auto"
	}
	switch engine {
	case "auto", "r2", "yara", "sandbox_hint":
	default:
		return mcpErrorResult(fmt.Sprintf("unsupported deobf engine %q (want auto, r2, yara, or sandbox_hint)", a.Engine))
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	out := map[string]any{
		"artifact": a.RelPath,
		"engine":   engine,
		"sandbox_recommended_tools": []string{
			"revlab_static_deobf_mba",
			"revlab_static_deobf_dex_js",
			"revlab_static_deobf_symbolic",
		},
	}

	r2Bin := firstNonEmpty(s.toolPath("radare2"), s.toolPath("r2"))
	yaraBin := s.toolPath("yara")
	ranAny := false

	if engine == "r2" || engine == "auto" {
		if r2Bin == "" {
			if engine == "r2" {
				return mcpErrorResult("radare2/r2 not detected on host")
			}
		} else {
			res, r2Err := s.runTool(ctx, ToolExecRequest{
				Binary:  r2Bin,
				Args:    []string{"-q", "-c", "aa;aflj", full},
				Timeout: 30 * time.Second,
			})
			if r2Err != nil {
				if engine == "r2" {
					return mcpErrorResult(fmt.Sprintf("radare2 execution failed: %v (%s)", r2Err, firstLine(res.Stderr, res.Stdout)))
				}
				out["r2_error"] = fmt.Sprintf("%v (%s)", r2Err, firstLine(res.Stderr, res.Stdout))
			} else if res.ExitCode != 0 {
				if engine == "r2" {
					return mcpErrorResult(fmt.Sprintf("radare2 exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout)))
				}
				out["r2_exit_code"] = res.ExitCode
				out["r2_stderr"] = truncateStr(res.Stderr, 4096)
			} else {
				ranAny = true
				out["r2_exit_code"] = res.ExitCode
				out["r2_functions_json"] = truncateStr(res.Stdout, 16384)
				if strings.TrimSpace(res.Stderr) != "" {
					out["r2_stderr"] = truncateStr(res.Stderr, 2048)
				}
			}
		}
	}

	if engine == "yara" || engine == "auto" {
		if yaraBin == "" {
			if engine == "yara" {
				return mcpErrorResult("yara not detected on host")
			}
		} else {
			matches, yErr := s.runEmbeddedYARA(ctx, full)
			if yErr != nil {
				if engine == "yara" {
					return mcpErrorResult("yara scan failed: " + yErr.Error())
				}
				out["yara_error"] = yErr.Error()
			} else {
				ranAny = true
				out["yara_matches"] = matches
			}
		}
	}

	if engine == "auto" && !ranAny && r2Bin == "" && yaraBin == "" {
		return mcpErrorResult("neither radare2/r2 nor yara detected on host; use revlab-static sandbox tools (revlab_static_deobf_mba, revlab_static_deobf_dex_js, revlab_static_deobf_symbolic) or pass engine='sandbox_hint'")
	}

	return mcpJSONResult(out)
}

func (s *Server) toolEmulateUnicorn(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID  string `json:"task_id"`
		RelPath string `json:"rel_path"`
		Arch    string `json:"arch"`
		Offset  string `json:"offset"`
		Stop    string `json:"stop"`
		Vectors string `json:"vectors"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	arch, err := normalizeUnicornArch(a.Arch)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	pyPath := s.resolveUnicornPython()
	if pyPath == "" {
		return mcpErrorResult("host Python with unicorn module not detected")
	}

	tmpDir, err := os.MkdirTemp("", "revlab-unicorn-mcp-*")
	if err != nil {
		return mcpErrorResult("create temp unicorn dir: " + err.Error())
	}
	defer os.RemoveAll(tmpDir)
	scriptPath := filepath.Join(tmpDir, "unicorn_runner.py")
	if err := os.WriteFile(scriptPath, []byte(embeddedUnicornRunnerScript), 0o600); err != nil {
		return mcpErrorResult("write embedded unicorn script: " + err.Error())
	}

	args := []string{scriptPath, "--binary", full, "--arch", arch}
	if a.Offset != "" {
		if !reNonNegOffset.MatchString(strings.TrimSpace(a.Offset)) {
			return mcpErrorResult("invalid offset format: expected non-negative hex or decimal integer")
		}
		args = append(args, "--offset", strings.TrimSpace(a.Offset))
	}
	if a.Stop != "" {
		if !reNonNegOffset.MatchString(strings.TrimSpace(a.Stop)) {
			return mcpErrorResult("invalid stop offset format: expected non-negative hex or decimal integer")
		}
		args = append(args, "--stop", strings.TrimSpace(a.Stop))
	}
	if strings.TrimSpace(a.Vectors) != "" {
		if !json.Valid([]byte(a.Vectors)) {
			return mcpErrorResult("vectors must be valid JSON")
		}
		args = append(args, "--vectors", a.Vectors)
	}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: pyPath, Args: args, Timeout: 20 * time.Second})
	if err != nil {
		return mcpErrorResult("unicorn emulation failed: " + err.Error())
	}
	return mcpJSONResult(map[string]any{
		"arch":      arch,
		"exit_code": res.ExitCode,
		"stdout":    truncateStr(res.Stdout, 16384),
		"stderr":    truncateStr(res.Stderr, 4096),
	})
}

func validateCustomToolArg(arg string) error {
	if arg == "" || len(arg) > 128 {
		return errors.New("extra_args entries must be 1..128 chars")
	}
	if strings.IndexFunc(arg, unicode.IsControl) >= 0 {
		return errors.New("extra_args contains control character")
	}
	if strings.ContainsAny(arg, ";&|<>`$\"'*?!{}()") {
		return fmt.Errorf("extra_args %q contains unsafe shell metacharacters", arg)
	}
	return nil
}

func (s *Server) toolCustomToolRun(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		ToolID    string   `json:"tool_id"`
		TaskID    string   `json:"task_id"`
		RelPath   string   `json:"rel_path"`
		ExtraArgs []string `json:"extra_args"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	toolID := strings.TrimSpace(a.ToolID)
	if !toolIDPattern.MatchString(toolID) {
		return mcpErrorResult("invalid tool_id")
	}
	if len(a.ExtraArgs) > 16 {
		return mcpErrorResult("extra_args exceeds maximum of 16 entries")
	}
	for _, arg := range a.ExtraArgs {
		if err := validateCustomToolArg(arg); err != nil {
			return mcpErrorResult(err.Error())
		}
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}

	snap := s.Snapshot()
	var matched *CustomToolSpec
	for i := range snap.CustomTools {
		if snap.CustomTools[i].ID == toolID {
			matched = &snap.CustomTools[i]
			break
		}
	}
	if matched == nil {
		return mcpErrorResult(fmt.Sprintf("custom tool %q is not registered in tools.json custom_tools", toolID))
	}
	if !matched.ReadOnly {
		return mcpErrorResult(fmt.Sprintf("custom tool %q is not marked read_only and cannot run via revlab_custom_tool_run", toolID))
	}
	if !matched.Available || matched.ResolvedPath == "" {
		return mcpErrorResult(fmt.Sprintf("custom tool %q is unavailable: %s", toolID, firstNonEmpty(matched.Error, "not resolved")))
	}

	args := make([]string, 0, len(a.ExtraArgs)+1)
	args = append(args, a.ExtraArgs...)
	args = append(args, full)

	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  matched.ResolvedPath,
		Args:    args,
		Timeout: s.cfg.CommandTimeout,
	})
	if err != nil {
		return mcpErrorResult(fmt.Sprintf("custom tool %q execution failed: %v", toolID, err))
	}
	return mcpJSONResult(map[string]any{
		"tool_id":     toolID,
		"exit_code":   res.ExitCode,
		"duration_ms": res.DurationMs,
		"stdout":      truncateStr(res.Stdout, 32768),
		"stderr":      truncateStr(res.Stderr, 4096),
	})
}

func (s *Server) toolDeviceRead(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		DeviceID string `json:"device_id"`
		Action   string `json:"action"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	if a.Action == "" || a.Action == "list" {
		return mcpJSONResult(map[string]any{"devices": s.listLiveDevices(ctx)})
	}
	if err := validateDeviceID(a.DeviceID); err != nil {
		return mcpErrorResult(err.Error())
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		return mcpErrorResult(errADBNotFound.Error())
	}
	var argv []string
	switch a.Action {
	case "packages":
		argv = []string{"-s", a.DeviceID, "shell", "pm", "list", "packages", "-3"}
	case "top_activity":
		argv = []string{"-s", a.DeviceID, "shell", "dumpsys", "window", "displays"}
	case "logcat":
		argv = []string{"-s", a.DeviceID, "logcat", "-d", "-t", "100"}
	default:
		return mcpErrorResult(fmt.Sprintf("unsupported action %q", a.Action))
	}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: adbPath, Args: argv, Timeout: 15 * time.Second})
	if err != nil {
		return mcpErrorResult("adb read failed: " + err.Error())
	}
	return mcpJSONResult(map[string]any{
		"exit_code": res.ExitCode,
		"stdout":    truncateStr(res.Stdout, 16384),
		"stderr":    truncateStr(res.Stderr, 4096),
	})
}

func (s *Server) toolDeviceExec(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		DeviceID string `json:"device_id"`
		Action   string `json:"action"`
		TaskID   string `json:"task_id"`
		RelPath  string `json:"rel_path"`
		Package  string `json:"package"`
		Activity string `json:"activity"`
		Local    string `json:"local"`
		Remote   string `json:"remote"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	if err := validateDeviceID(a.DeviceID); err != nil {
		return mcpErrorResult(err.Error())
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		return mcpErrorResult(errADBNotFound.Error())
	}
	var argv []string
	switch a.Action {
	case "install":
		apkPath, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
		if err != nil {
			return mcpErrorResult(err.Error())
		}
		argv = []string{"-s", a.DeviceID, "install", "-r", apkPath}
	case "launch":
		if err := validatePackageName(a.Package); err != nil {
			return mcpErrorResult(err.Error())
		}
		if a.Activity != "" {
			if err := validateActivityName(a.Activity); err != nil {
				return mcpErrorResult(err.Error())
			}
			// Single-quote component so Android's /system/bin/sh does not expand '$' in inner class activities.
			component := "'" + a.Package + "/" + a.Activity + "'"
			argv = []string{"-s", a.DeviceID, "shell", "am", "start", "-n", component}
		} else {
			argv = []string{"-s", a.DeviceID, "shell", "monkey", "-p", a.Package, "-c", "android.intent.category.LAUNCHER", "1"}
		}
	case "forward":
		if err := validatePortSpec(a.Local); err != nil {
			return mcpErrorResult(err.Error())
		}
		if err := validatePortSpec(a.Remote); err != nil {
			return mcpErrorResult(err.Error())
		}
		argv = []string{"-s", a.DeviceID, "forward", a.Local, a.Remote}
	default:
		return mcpErrorResult(fmt.Sprintf("unsupported device_exec action %q", a.Action))
	}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: adbPath, Args: argv, Timeout: 45 * time.Second})
	if err != nil {
		return mcpErrorResult("adb exec failed: " + err.Error())
	}
	return mcpJSONResult(map[string]any{
		"exit_code": res.ExitCode,
		"stdout":    truncateStr(res.Stdout, 8192),
		"stderr":    truncateStr(res.Stderr, 4096),
	})
}

func (s *Server) toolFridaRun(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		DeviceID      string `json:"device_id"`
		Target        string `json:"target"`
		TaskID        string `json:"task_id"`
		ScriptRelPath string `json:"script_rel_path"`
		TimeoutSec    int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	if err := validateDeviceID(a.DeviceID); err != nil {
		return mcpErrorResult(err.Error())
	}
	if !reSafeFlagArg.MatchString(a.Target) {
		return mcpErrorResult("invalid frida target identifier")
	}
	scriptPath, err := s.resolveTaskArtifact(a.TaskID, a.ScriptRelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	fridaBin := s.toolPath("frida")
	if fridaBin == "" {
		return mcpErrorResult("frida CLI not detected on host")
	}
	ensureRes, err := s.ensureFridaServer(ctx, a.DeviceID)
	if err != nil || !ensureRes.OK {
		msg := ensureRes.Error
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return mcpErrorResult("ensure frida-server failed: " + msg)
	}
	timeout := 15 * time.Second
	if a.TimeoutSec > 0 && a.TimeoutSec <= 60 {
		timeout = time.Duration(a.TimeoutSec) * time.Second
	}
	targetFlag := "-N"
	if reDecimalPID.MatchString(a.Target) {
		targetFlag = "-p"
	}
	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  fridaBin,
		Args:    []string{"-D", a.DeviceID, targetFlag, a.Target, "-l", scriptPath, "-q"},
		Timeout: timeout,
	})
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return mcpErrorResult("frida run failed: " + err.Error())
	}
	timedOut := res.TimedOut || errors.Is(err, context.DeadlineExceeded)
	return mcpJSONResult(map[string]any{
		"exit_code":        res.ExitCode,
		"timed_out":        timedOut,
		"frida_started":    ensureRes.Started,
		"frida_server_pid": ensureRes.PID,
		"stdout":           truncateStr(res.Stdout, 16384),
		"stderr":           truncateStr(res.Stderr, 4096),
	})
}

func (s *Server) toolDbgExec(ctx context.Context, rawArgs json.RawMessage) MCPToolCallResult {
	var a struct {
		TaskID   string   `json:"task_id"`
		RelPath  string   `json:"rel_path"`
		Commands []string `json:"commands"`
	}
	if err := json.Unmarshal(rawArgs, &a); err != nil {
		return mcpErrorResult("invalid arguments: " + err.Error())
	}
	full, err := s.resolveTaskArtifact(a.TaskID, a.RelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	if len(a.Commands) == 0 || len(a.Commands) > 20 {
		return mcpErrorResult("commands must contain 1..20 debugger instructions")
	}
	for _, cmd := range a.Commands {
		if err := validateLLDBCommand(cmd); err != nil {
			return mcpErrorResult(err.Error())
		}
	}
	lldbBin := s.toolPath("lldb")
	if lldbBin == "" {
		return mcpErrorResult("lldb not detected on host")
	}
	args := []string{"--batch", "--no-lldbinit", full}
	for _, cmd := range a.Commands {
		args = append(args, "-o", cmd)
	}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: lldbBin, Args: args, Timeout: 30 * time.Second})
	if err != nil {
		return mcpErrorResult("lldb batch failed: " + err.Error())
	}
	return mcpJSONResult(map[string]any{
		"exit_code": res.ExitCode,
		"stdout":    truncateStr(res.Stdout, 16384),
		"stderr":    truncateStr(res.Stderr, 4096),
	})
}

func sniffMagic(data []byte) string {
	switch {
	case len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F':
		return "elf"
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		return "pe"
	case len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04:
		return "zip/apk/ipa"
	case len(data) >= 4 && data[0] == 'd' && data[1] == 'e' && data[2] == 'x' && data[3] == '\n':
		return "dex"
	case len(data) >= 4 && ((data[0] == 0xcf && data[1] == 0xfa && data[2] == 0xed && data[3] == 0xfe) ||
		(data[0] == 0xca && data[1] == 0xfe && data[2] == 0xba && data[3] == 0xbe)):
		return "macho"
	default:
		return "unknown"
	}
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n...[truncated]"
}

func mcpJSONResult(v any) MCPToolCallResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcpErrorResult("marshal result: " + err.Error())
	}
	return MCPToolCallResult{
		Content: []MCPContentBlock{{Type: "text", Text: string(b)}},
	}
}

func mcpErrorResult(msg string) MCPToolCallResult {
	return MCPToolCallResult{
		Content: []MCPContentBlock{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
