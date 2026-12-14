package hostd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

const (
	defaultListenAddr               = "127.0.0.1:9100"
	defaultCommandTimeout           = 60 * time.Second
	defaultMaxConcurrentScreenshots = 2
	defaultStreamInterval           = 500 * time.Millisecond
	defaultPingInterval             = 20 * time.Second
	maxWorkspaceSyncBytes           = 64 << 20 // 64 MiB max synced artifact per request
	maxJSONBodyBytes                = 1 << 20  // 1 MiB for control/MCP JSON requests
)

var (
	reTaskID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reDeviceID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	reInputText  = regexp.MustCompile(`^[A-Za-z0-9._@:/+-]{1,256}$`)
	reKeyCode    = regexp.MustCompile(`^([0-9]{1,4}|KEYCODE_[A-Z0-9_]{1,40})$`)
	reProxyHost  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	rePackage    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]*$`)
	reActivity   = regexp.MustCompile(`^[A-Za-z0-9_./$-]{1,256}$`)
	rePortSpec   = regexp.MustCompile(`^tcp:[0-9]{1,5}$`)
	pngSignature = []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}
)

// Server is the revlab-hostd HTTP + Streamable HTTP MCP server.
type Server struct {
	platformCheckBusy atomic.Bool
	fridaRuns         fridaRunRegistry
	ownedMu           sync.Mutex
	ownedClosed       bool
	ownedCtx          context.Context
	ownedCancel       context.CancelFunc
	ownedCommands     sync.WaitGroup
	closeOnce         sync.Once
	cfg               Config
	startedAt         time.Time
	screenshotSem     chan struct{}
	mux               *http.ServeMux

	mu        sync.RWMutex
	refreshMu sync.Mutex
	probe     ProbeResult

	sessMu   sync.Mutex
	sessions map[string]time.Time

	// emuInflight serializes start/stop per emulator instance (devices.go) so
	// a double click cannot launch the same AVD twice or race stop vs start.
	emuMu       sync.Mutex
	emuInflight map[string]bool

	// cacheLocks serializes concurrent IDA/Ghidra runs targeting the same
	// persistent decompiler cache key (<tool>-<sha256_prefix>) using a
	// reference-counted lock table that reclaims idle entries immediately.
	cacheMu    sync.Mutex
	cacheLocks map[string]*refCountedMutex

	// debugSessions manages bounded stateful read-only debugger sessions (lldb/cdb).
	debugSessions *DebugSessionManager
}

// NewServer initializes a hostd Server, creates its workspace root, runs an
// initial host probe, and registers all HTTP and MCP routes.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	if cfg.CommandTimeout <= 0 {
		cfg.CommandTimeout = defaultCommandTimeout
	}
	if cfg.MaxConcurrentScreenshots <= 0 {
		cfg.MaxConcurrentScreenshots = defaultMaxConcurrentScreenshots
	}
	if cfg.StreamInterval <= 0 {
		cfg.StreamInterval = defaultStreamInterval
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = defaultPingInterval
	}
	if strings.TrimSpace(cfg.WorkspaceRoot) == "" {
		cfg.WorkspaceRoot = filepath.Join(os.TempDir(), "revlab-hostd-workspace")
	}
	absRoot, err := filepath.Abs(cfg.WorkspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace root: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o750); err != nil {
		return nil, fmt.Errorf("create workspace root: %w", err)
	}
	if resolvedRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolvedRoot
	}
	cfg.WorkspaceRoot = absRoot
	cfg.ToolsConfigPath, err = toolsConfigPath(cfg)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:           cfg,
		startedAt:     time.Now().UTC(),
		screenshotSem: make(chan struct{}, cfg.MaxConcurrentScreenshots),
		mux:           http.NewServeMux(),
		sessions:      make(map[string]time.Time),
		cacheLocks:    make(map[string]*refCountedMutex),
		debugSessions: NewDebugSessionManager(cfg.MaxDebugSessions, cfg.DebugSessionIdleTTL, cfg.DebugSessionFactory),
	}
	s.ownedCtx, s.ownedCancel = context.WithCancel(context.Background())

	probeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := loadToolConfig(cfg.ToolsConfigPath)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("load tools config: %w", err)
	}
	s.probe = probeWithConfig(probeCtx, cfg, c)

	if err := s.initFridaRuns(); err != nil {
		s.Close()
		return nil, err
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the server's HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.guardBrowser(s.mux)
}

// Close releases background resources owned by Server (such as active
// interactive debugger sessions and idle reapers).
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.ownedMu.Lock()
		s.ownedClosed = true
		if s.ownedCancel != nil {
			s.ownedCancel()
		}
		s.ownedMu.Unlock()
		if s.debugSessions != nil {
			s.debugSessions.CloseAll()
		}
		s.closeFridaRuns()
		s.ownedCommands.Wait()
	})
}

// Config returns a copy of the resolved server configuration.
func (s *Server) Config() Config {
	return s.cfg
}

// Snapshot returns the most recently cached ProbeResult.
func (s *Server) Snapshot() ProbeResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.probe
}

// RefreshProbe re-runs OS and device probing and caches the result.
func (s *Server) RefreshProbe(ctx context.Context) ProbeResult {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	c, err := loadToolConfig(s.cfg.ToolsConfigPath)
	if err != nil {
		snap := s.Snapshot()
		snap.ConfigError = err.Error()
		return snap
	}
	return s.refreshLocked(ctx, c)
}

func (s *Server) refreshLocked(ctx context.Context, c ToolConfig) ProbeResult {
	res := probeWithConfig(ctx, s.cfg, c)
	s.mu.Lock()
	s.probe = res
	s.mu.Unlock()
	return res
}

func (s *Server) handleToolsConfig(w http.ResponseWriter, r *http.Request) {
	snap := s.Snapshot()
	if r.Method == http.MethodPut {
		c, err := decodeToolConfig(r.Body)
		if err == nil {
			snap, err = s.replaceToolConfig(r.Context(), c)
		}
		if err != nil {
			status := http.StatusBadRequest
			var pathErr *os.PathError
			var linkErr *os.LinkError
			if errors.Is(err, errConfigSize) {
				status = http.StatusRequestEntityTooLarge
			} else if errors.As(err, &pathErr) || errors.As(err, &linkErr) {
				status = http.StatusInternalServerError
			}
			writeJSONError(w, status, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"config_path": s.cfg.ToolsConfigPath, "overrides": snap.config.Overrides, "env": snap.config.Env, "custom_tools": snap.CustomTools, "sources": snap.Sources, "probed_tools": snap.Host.Tools, "tool_paths": snap.ToolPaths, "tool_errors": snap.ToolErrors})
}

func (s *Server) replaceToolConfig(ctx context.Context, c ToolConfig) (ProbeResult, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if err := ctx.Err(); err != nil {
		return ProbeResult{}, err
	}
	if err := saveToolConfig(s.cfg.ToolsConfigPath, c); err != nil {
		return ProbeResult{}, err
	}
	// Complete publication after the rename even if the HTTP client disconnects.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	return s.refreshLocked(ctx, c), nil
}

func (s *Server) registerRoutes() {
	// Health endpoint (public or bearer-authenticated; exposes non-secret HostNode snapshot).
	s.mux.HandleFunc("GET /health", s.handleHealth)

	// Authenticated REST APIs.
	s.mux.HandleFunc("GET /v1/probe", s.requireAuth(s.handleProbe))
	s.mux.HandleFunc("GET /v1/capabilities", s.requireAuth(s.handleCapabilities))
	s.mux.HandleFunc("GET /v1/config/tools", s.requireAuth(s.handleToolsConfig))
	s.mux.HandleFunc("PUT /v1/config/tools", s.requireAuth(s.handleToolsConfig))
	s.mux.HandleFunc("GET /v1/devices", s.requireAuth(s.handleDevices))
	s.mux.HandleFunc("POST /v1/devices/{id}/input", s.requireAuth(s.handleDeviceInput))
	s.mux.HandleFunc("GET /v1/devices/{id}/screenshot", s.requireAuth(s.handleDeviceScreenshot))
	s.mux.HandleFunc("GET /v1/devices/{id}/stream", s.requireAuth(s.handleDeviceStream))
	s.mux.HandleFunc("POST /v1/devices/{id}/proxy", s.requireAuth(s.handleDeviceProxy))
	s.mux.HandleFunc("POST /v1/devices/{id}/memory/read", s.requireAuth(s.handleDeviceMemoryRead))
	s.mux.HandleFunc("POST /v1/native/frida/trace", s.requireAuth(s.handleNativeFridaTrace))
	s.mux.HandleFunc("POST /v1/native/process/action", s.requireAuth(s.handleNativeProcessAction))
	s.mux.HandleFunc("POST /v1/workspace/sync", s.requireAuth(s.handleWorkspaceSync))
	s.mux.HandleFunc("POST /v1/emulate/boundary", s.requireAuth(s.handleEmulateBoundary))
	s.mux.HandleFunc("POST /v1/platform-checks/{adapter}", s.requireAuth(s.handlePlatformCheck))
	// Managed stateful read-only debugger sessions (debug_session.go).
	s.mux.HandleFunc("POST /v1/debug/sessions", s.requireAuth(s.handleDebugSessionCreate))
	s.mux.HandleFunc("GET /v1/debug/sessions", s.requireAuth(s.handleDebugSessionList))
	s.mux.HandleFunc("POST /v1/debug/sessions/{id}/exec", s.requireAuth(s.handleDebugSessionExec))
	s.mux.HandleFunc("DELETE /v1/debug/sessions/{id}", s.requireAuth(s.handleDebugSessionDelete))
	// Environment doctor (doctor.go): lists tool paths and env, so auth-only.
	s.mux.HandleFunc("GET /v1/doctor", s.requireAuth(s.handleConfiguredDoctor))

	// Streamable HTTP MCP (JSON-RPC 2.0).
	s.mux.HandleFunc("POST /mcp", s.requireAuth(s.handleMCPPost))
	s.mux.HandleFunc("DELETE /mcp", s.requireAuth(s.handleMCPDelete))

	// Device management center (devices.go).
	s.registerDeviceRoutes()
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Token != "" {
			if !s.authorized(r) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="revlab-hostd"`)
				writeJSONError(w, http.StatusUnauthorized, "unauthorized: valid bearer token required")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) authorized(r *http.Request) bool {
	want := s.cfg.Token
	if want == "" {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return false
	}
	got := strings.TrimSpace(auth[7:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// --- REST Handlers ---

// handleHealth stays reachable without a token so load balancers and the
// desktop shell can poll liveness, but the detailed snapshot (tool install
// paths, workspace root, AVD names, device serials) is only for callers that
// could read /v1/probe anyway.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	uptime := int64(time.Since(s.startedAt).Seconds())
	if s.cfg.Token != "" && !s.authorized(r) {
		writeJSON(w, http.StatusOK, HealthStatus{OK: true, Version: Version, UptimeSec: uptime})
		return
	}
	snap := s.Snapshot()
	status := HostStatus{
		OK:            true,
		Version:       Version,
		UptimeSec:     uptime,
		Host:          snap.Host,
		ToolCount:     len(snap.Host.Tools),
		DeviceCount:   len(snap.Devices),
		WorkspaceRoot: s.cfg.WorkspaceRoot,
		Probe:         snap,
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res := s.RefreshProbe(ctx)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleConfiguredDoctor(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	snap := s.Snapshot()
	if queryFlag(q.Get("refresh")) || snap.ProbedAt.IsZero() {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		snap = s.RefreshProbe(ctx)
		if snap.ConfigError != "" {
			writeJSONError(w, http.StatusInternalServerError, snap.ConfigError)
			return
		}
	}
	paths := doctorToolPaths(snap)
	var custom []revlab.DoctorCheckResult
	for _, t := range snap.CustomTools {
		status := revlab.CheckOptionalAbsent
		if t.Available {
			status = revlab.CheckOK
		}
		if strings.HasPrefix(t.Error, "unsupported platform:") {
			status = revlab.CheckNotApplicable
		}
		custom = append(custom, revlab.DoctorCheckResult{ID: t.ID, ToolID: t.ID, Category: revlab.DoctorCategory(t.Category), Name: t.Name, Status: status, DetectedPath: t.ResolvedPath, ImpactMissing: t.Purpose, Error: t.Error})
	}
	report := revlab.EvaluateHost(snap.Host, paths, queryFlag(q.Get("ca_cert_ready")), custom...)
	for i, check := range report.Checks {
		if check.Status != revlab.CheckOK {
			report.Checks[i].Error = snap.ToolErrors[check.ToolID]
		}
	}
	env := probeEnvSnapshot()
	for k, v := range snap.config.Env {
		env[k] = v
	}
	writeJSON(w, http.StatusOK, HostDoctorResponse{DoctorReport: report, ToolPaths: paths, PythonPath: snap.PythonPath, PythonModules: snap.PythonModules, Env: env, EnvVars: probeEnvVars, ProbedAt: snap.ProbedAt})
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	devices := s.listLiveDevices(ctx)
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": devices,
		"count":   len(devices),
	})
}

func (s *Server) listLiveDevices(ctx context.Context) []revlab.DeviceSummary {
	snap := s.Snapshot()
	adbPath := snap.ToolPaths["adb"]
	if adbPath == "" || s.cfg.Prober != nil {
		if snap.Devices == nil {
			return []revlab.DeviceSummary{}
		}
		return snap.Devices
	}
	hasMuMu := snap.Host.HasTool("mumu")
	hasLDPlayer := snap.Host.HasTool("ldplayer")
	hasRedroid := snap.Host.HasTool("redroid")
	devices := probeADBDevices(ctx, adbPath, hasMuMu, hasLDPlayer, hasRedroid, s.cfg.CommandRunner)
	if devices == nil {
		devices = []revlab.DeviceSummary{}
	}
	s.mu.Lock()
	s.probe.Devices = devices
	s.probe.Host.Devices = devices
	s.mu.Unlock()
	return devices
}

func (s *Server) handleDeviceInput(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var ev InputEvent
	if err := decodeJSONBody(r, &ev, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	adbArgs, err := buildInputADBArgs(deviceID, ev)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "adb not detected on host")
		return
	}
	res, err := s.runTool(r.Context(), ToolExecRequest{
		Binary:  adbPath,
		Args:    adbArgs,
		Timeout: 10 * time.Second,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "adb input failed: "+err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb input exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr)))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"device_id":   deviceID,
		"action":      ev.Action,
		"duration_ms": res.DurationMs,
	})
}

func (s *Server) handleDeviceScreenshot(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pngData, err := s.captureScreenshot(r.Context(), deviceID)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errScreenshotBusy) {
			status = http.StatusTooManyRequests
		} else if errors.Is(err, errADBNotFound) {
			status = http.StatusServiceUnavailable
		}
		writeJSONError(w, status, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngData)
}

func (s *Server) handleDeviceStream(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	if s.cfg.FrameCapturer == nil && s.toolPath("adb") == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "adb not detected on host")
		return
	}

	// Optional ?interval_ms= query bounded to [100ms, 5000ms].
	interval := s.cfg.StreamInterval
	if raw := strings.TrimSpace(r.URL.Query().Get("interval_ms")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 100 && ms <= 5000 {
			interval = time.Duration(ms) * time.Millisecond
		}
	}

	// Disable write deadline for long-lived SSE stream (mirrors server/sharedbrowser_api.go).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ctx := r.Context()
	frameTicker := time.NewTicker(interval)
	defer frameTicker.Stop()
	pingTicker := time.NewTicker(s.cfg.PingInterval)
	defer pingTicker.Stop()

	sendFrame := func() bool {
		frameCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		pngData, err := s.captureScreenshot(frameCtx, deviceID)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return false
			}
			errPayload, _ := json.Marshal(map[string]any{
				"type":      "error",
				"device_id": deviceID,
				"error":     err.Error(),
				// web/src/components/revlab DeviceStreamEvent reads `message`.
				"message": err.Error(),
				"ts":      time.Now().UnixMilli(),
			})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", errPayload)
			flusher.Flush()
			return true
		}
		frame := DeviceFrame{
			Type:     "frame",
			Data:     base64.StdEncoding.EncodeToString(pngData),
			Mime:     "image/png",
			TS:       time.Now().UnixMilli(),
			DeviceID: deviceID,
		}
		payload, err := json.Marshal(frame)
		if err != nil {
			return true
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
		return true
	}

	// Emit first frame immediately upon subscription.
	if !sendFrame() {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-frameTicker.C:
			if !sendFrame() {
				return
			}
		case <-pingTicker.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleDeviceProxy(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req ProxyRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "set"
	}
	var (
		proxyAddr string
		proxyHost string
		proxyPort int
	)
	switch action {
	case "set":
		host, port, err := resolveProxyTarget(req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		proxyHost, proxyPort = host, port
		proxyAddr = fmt.Sprintf("%s:%d", host, port)
	case "clear":
		proxyAddr = ":0"
		proxyPort = clearProxyPort(req)
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported proxy action %q (want set or clear)", req.Action))
		return
	}

	adbPath := s.toolPath("adb")
	if adbPath == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "adb not detected on host")
		return
	}
	portSpec := "tcp:" + strconv.Itoa(proxyPort)

	// A loopback proxy address means "the ARTEX proxy on this host". Inside an
	// emulator 127.0.0.1 is the guest's own loopback, so without `adb reverse`
	// the device would send every request into a black hole.
	reversed := false
	if action == "set" && isLoopbackProxyHost(proxyHost) {
		res, err := s.runTool(r.Context(), ToolExecRequest{
			Binary:  adbPath,
			Args:    []string{"-s", deviceID, "reverse", portSpec, portSpec},
			Timeout: 10 * time.Second,
		})
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb reverse %s %s on %s failed (device cannot reach host proxy): %v", portSpec, portSpec, deviceID, err))
			return
		}
		if res.ExitCode != 0 {
			writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb reverse %s %s on %s exited %d (device cannot reach host proxy): %s", portSpec, portSpec, deviceID, res.ExitCode, strings.TrimSpace(res.Stderr)))
			return
		}
		reversed = true
	}

	res, err := s.runTool(r.Context(), ToolExecRequest{
		Binary:  adbPath,
		Args:    []string{"-s", deviceID, "shell", "settings", "put", "global", "http_proxy", proxyAddr},
		Timeout: 10 * time.Second,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "adb proxy command failed: "+err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb proxy exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr)))
		return
	}
	if action == "clear" {
		_, _ = s.runTool(r.Context(), ToolExecRequest{
			Binary:  adbPath,
			Args:    []string{"-s", deviceID, "shell", "settings", "delete", "global", "http_proxy"},
			Timeout: 10 * time.Second,
		})
		// Best effort: the mapping may never have existed (non-loopback proxy,
		// or adb server restarted), and that must not fail the clear.
		_, _ = s.runTool(r.Context(), ToolExecRequest{
			Binary:  adbPath,
			Args:    []string{"-s", deviceID, "reverse", "--remove", portSpec},
			Timeout: 10 * time.Second,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"device_id": deviceID,
		"action":    action,
		"proxy":     proxyAddr,
		"reversed":  reversed,
	})
}

// isLoopbackProxyHost reports whether host names the hostd machine itself
// from the caller's point of view, i.e. needs `adb reverse` to be reachable
// from inside an emulator.
func isLoopbackProxyHost(host string) bool {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// clearProxyPort picks which `adb reverse` mapping a clear should remove.
// Invalid or missing ports fall back to the ARTEX default instead of failing,
// because clearing must always succeed in turning the proxy off.
func clearProxyPort(req ProxyRequest) int {
	port := req.Port
	if raw := strings.TrimSpace(req.Proxy); raw != "" {
		if idx := strings.LastIndex(raw, ":"); idx >= 0 {
			if p, err := strconv.Atoi(raw[idx+1:]); err == nil {
				port = p
			}
		}
	}
	if port < 1 || port > 65535 {
		return defaultProxyPort
	}
	return port
}

func (s *Server) handleWorkspaceSync(w http.ResponseWriter, r *http.Request) {
	// Cap total HTTP request size to allow base64 expansion of maxWorkspaceSyncBytes.
	maxBody := int64(maxWorkspaceSyncBytes*4/3 + 64*1024)
	var req WorkspaceSyncRequest
	if err := decodeJSONBody(r, &req, maxBody); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := validateTaskID(req.TaskID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if experimentNamespace(req.RelPath) {
		writeJSONError(w, 409, "experiment scripts require the immutable upload endpoint")
		return
	}
	taskDir, err := safeJoin(s.cfg.WorkspaceRoot, req.TaskID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	targetPath, err := safeJoin(taskDir, req.RelPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.ContentBase64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid content_base64: "+err.Error())
		return
	}
	if len(data) > maxWorkspaceSyncBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "synced file exceeds 64 MiB limit")
		return
	}
	sum := sha256.Sum256(data)
	gotHex := hex.EncodeToString(sum[:])
	if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" && want != gotHex {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: got %s, want %s", gotHex, want))
		return
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create target directory: "+err.Error())
		return
	}
	// Re-verify symlink safety after directory creation.
	if _, err := safeJoin(taskDir, req.RelPath); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(targetPath), ".sync-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create temp file: "+err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		writeJSONError(w, http.StatusInternalServerError, "write file: "+err.Error())
		return
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		writeJSONError(w, http.StatusInternalServerError, "close file: "+err.Error())
		return
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		writeJSONError(w, http.StatusInternalServerError, "commit synced file: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, WorkspaceSyncResponse{
		TaskID:     req.TaskID,
		RelPath:    req.RelPath,
		SHA256:     gotHex,
		Size:       int64(len(data)),
		StoredPath: targetPath,
	})
}

// --- Screenshot Capture ---

var (
	errScreenshotBusy = errors.New("screenshot concurrency limit reached; retry shortly")
	errADBNotFound    = errors.New("adb not detected on host")
)

func (s *Server) captureScreenshot(ctx context.Context, deviceID string) ([]byte, error) {
	select {
	case s.screenshotSem <- struct{}{}:
		defer func() { <-s.screenshotSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(2 * time.Second):
		return nil, errScreenshotBusy
	}

	if s.cfg.FrameCapturer != nil {
		return s.cfg.FrameCapturer(ctx, deviceID)
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		return nil, errADBNotFound
	}
	data, stderr, err := runCommandRaw(ctx, adbPath, []string{"-s", deviceID, "exec-out", "screencap", "-p"}, 10*time.Second, 20<<20)
	if err != nil {
		return nil, fmt.Errorf("screencap failed: %w (%s)", err, strings.TrimSpace(stderr))
	}
	if len(data) < len(pngSignature) || !bytes.Equal(data[:len(pngSignature)], pngSignature) {
		return nil, errors.New("screencap did not return a valid PNG image")
	}
	return data, nil
}

func (s *Server) toolPath(key string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.probe.ToolPaths[key]
}

// --- Security & Validation Helpers ---

// safeJoin resolves rel inside root and strictly blocks path traversal (`..`),
// absolute paths, NUL bytes, Windows drive prefixes, and symlink escapes.
func safeJoin(root, rel string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", errors.New("workspace root is empty")
	}
	if rel == "" {
		return "", errors.New("relative path is required")
	}
	if strings.ContainsRune(rel, '\x00') {
		return "", errors.New("invalid NUL byte in path")
	}
	norm := strings.ReplaceAll(rel, "\\", "/")
	if strings.HasPrefix(norm, "/") || filepath.IsAbs(rel) {
		return "", errors.New("absolute paths are not allowed")
	}
	if len(norm) >= 2 && norm[1] == ':' {
		return "", errors.New("drive-letter paths are not allowed")
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", errors.New("path traversal ('..') is not allowed")
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errors.New("path escapes workspace root")
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}
	absTarget, err := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(cleaned)))
	if err != nil {
		return "", fmt.Errorf("resolve target: %w", err)
	}
	relCheck, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return "", fmt.Errorf("check relative path: %w", err)
	}
	if relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
		return "", errors.New("path escapes workspace root")
	}

	// Defend against symlink escapes on existing ancestors (fail-closed on dangling symlinks or errors).
	evalRoot, err := resolveExistingPrefix(absRoot)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root symlinks: %w", err)
	}
	evalTarget, err := resolveExistingPrefix(absTarget)
	if err != nil {
		return "", fmt.Errorf("symlink check failed: %w", err)
	}
	symRel, err := filepath.Rel(evalRoot, evalTarget)
	if err != nil || symRel == ".." || strings.HasPrefix(symRel, ".."+string(os.PathSeparator)) {
		return "", errors.New("symlink escapes workspace root")
	}

	return absTarget, nil
}

// resolveExistingPrefix walks up from p until an existing path component is
// found and evaluates symlinks on that prefix. It fails closed on dangling
// symlinks, symlink loops, or stat errors so callers cannot bypass workspace
// confinement by planting a dangling symlink pointing outside the root.
func resolveExistingPrefix(p string) (string, error) {
	cur := p
	var tail []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", fmt.Errorf("dangling or unresolvable symlink at %q: %w", cur, evalErr)
			}
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("lstat %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no existing ancestor found for %q", p)
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
}

func validateTaskID(id string) error {
	if !reTaskID.MatchString(id) || id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("invalid task_id %q", id)
	}
	return nil
}

func validateDeviceID(id string) error {
	if !reDeviceID.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid device id %q", id)
	}
	return nil
}

func validatePackageName(pkg string) error {
	if len(pkg) == 0 || len(pkg) > 128 || !rePackage.MatchString(pkg) || strings.Contains(pkg, "..") {
		return fmt.Errorf("invalid package name %q", pkg)
	}
	return nil
}

func validateActivityName(act string) error {
	if !reActivity.MatchString(act) || strings.Contains(act, "..") {
		return fmt.Errorf("invalid activity name %q", act)
	}
	return nil
}

func validatePortSpec(spec string) error {
	if !rePortSpec.MatchString(spec) {
		return fmt.Errorf("invalid port spec %q (expected tcp:<port>)", spec)
	}
	port, err := strconv.Atoi(strings.TrimPrefix(spec, "tcp:"))
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid tcp port in %q", spec)
	}
	return nil
}

// buildInputADBArgs validates an InputEvent and returns the exact argv passed
// to `adb` (never via `sh -c`).
func buildInputADBArgs(deviceID string, ev InputEvent) ([]string, error) {
	if err := validateDeviceID(deviceID); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(ev.Action))
	switch action {
	case "tap":
		if ev.X < 0 || ev.X > 10000 || ev.Y < 0 || ev.Y > 10000 {
			return nil, errors.New("tap coordinates must be between 0 and 10000")
		}
		return []string{"-s", deviceID, "shell", "input", "tap", strconv.Itoa(ev.X), strconv.Itoa(ev.Y)}, nil
	case "swipe":
		if ev.X < 0 || ev.X > 10000 || ev.Y < 0 || ev.Y > 10000 || ev.X2 < 0 || ev.X2 > 10000 || ev.Y2 < 0 || ev.Y2 > 10000 {
			return nil, errors.New("swipe coordinates must be between 0 and 10000")
		}
		dur := ev.DurationMs
		if dur <= 0 {
			dur = 300
		}
		if dur > 10000 {
			return nil, errors.New("swipe duration_ms must be <= 10000")
		}
		return []string{
			"-s", deviceID, "shell", "input", "swipe",
			strconv.Itoa(ev.X), strconv.Itoa(ev.Y),
			strconv.Itoa(ev.X2), strconv.Itoa(ev.Y2),
			strconv.Itoa(dur),
		}, nil
	case "text":
		// Android's `adb shell input text` parses on device shell, so enforce a
		// strict shell-safe character allowlist.
		if !reInputText.MatchString(ev.Text) {
			return nil, errors.New("text must be 1..256 chars matching [A-Za-z0-9._@:/+-] (no shell metacharacters or spaces)")
		}
		return []string{"-s", deviceID, "shell", "input", "text", ev.Text}, nil
	case "keyevent":
		kc := strings.TrimSpace(ev.KeyCode)
		if !reKeyCode.MatchString(kc) {
			return nil, fmt.Errorf("invalid keycode %q", ev.KeyCode)
		}
		return []string{"-s", deviceID, "shell", "input", "keyevent", kc}, nil
	default:
		return nil, fmt.Errorf("unsupported input action %q (want tap, swipe, text, keyevent)", ev.Action)
	}
}

// defaultProxyPort is the ARTEX traffic-recording proxy listener.
const defaultProxyPort = 8788

func resolveProxyTarget(req ProxyRequest) (string, int, error) {
	host := strings.TrimSpace(req.Host)
	port := req.Port
	if raw := strings.TrimSpace(req.Proxy); raw != "" {
		h, pStr, ok := strings.Cut(raw, ":")
		if !ok {
			return "", 0, fmt.Errorf("invalid proxy %q (expected host:port)", raw)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid proxy port in %q", raw)
		}
		host = h
		port = p
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if port == 0 {
		port = defaultProxyPort
	}
	if !reProxyHost.MatchString(host) {
		return "", 0, fmt.Errorf("invalid proxy host %q", host)
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid proxy port %d", port)
	}
	return host, port, nil
}

// --- JSON HTTP Utilities ---

func decodeJSONBody(r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"marshal error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
