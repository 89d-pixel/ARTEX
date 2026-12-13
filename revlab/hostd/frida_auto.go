package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	envFridaServerName = "REVLAB_FRIDA_SERVER_NAME"
	envFridaServerDir  = "REVLAB_FRIDA_SERVER_DIR"
	envFridaJavaBridge = "REVLAB_FRIDA_JAVA_BRIDGE"

	defaultFridaServerName   = "frida-server"
	defaultFridaRemoteDir    = "/data/local/tmp"
	defaultFridaRemoteLog    = "/data/local/tmp/frida-server.log"
	defaultFridaTraceSec     = 10
	minFridaTraceSec         = 3
	maxFridaTraceSec         = 60
	maxFridaTraceTargets     = 64
	fridaPushTimeout         = 60 * time.Second
	fridaDownloadTimeout     = 45 * time.Second
	fridaDownloadMaxBytes    = 64 << 20 // 64 MiB safety cap on downloaded frida-server archive/binary
	fridaShellShortTimeout   = 8 * time.Second
	fridaConnectCheckTimeout = 6 * time.Second

	// frida-java-bridge bundle cache: <workspace_root>/frida-bridges/<bundle>.
	javaBridgeOverrideKey  = "frida_java_bridge"
	javaBridgeDirName      = "frida-bridges"
	javaBridgeBundleName   = "frida-java-bridge.bundle.js"
	javaBridgeEntryName    = "_entry.js"
	javaBridgePackage      = "frida-java-bridge"
	javaBridgeMaxBytes     = 10 << 20
	javaBridgeFirstMajor   = 17
	javaBridgeEntrySource  = "import Java from \"frida-java-bridge\";\nglobalThis.Java = Java;\n"
	javaBridgeOfflineHint  = "set REVLAB_FRIDA_JAVA_BRIDGE (or tools.json overrides.frida_java_bridge) to a prebuilt bundle: frida-compile _entry.js -B iife -S -c -o frida-java-bridge.bundle.js"
	fridaVersionPyOneLiner = "import frida; print(frida.__version__)"
)

var (
	// Tunable in tests so polling/nudge paths stay fast and deterministic.
	fridaStartPollTimeout     = 5 * time.Second
	fridaStartPollInterval    = 300 * time.Millisecond
	fridaLaunchPollTimeout    = 4 * time.Second
	fridaLaunchPollInterval   = 300 * time.Millisecond
	fridaForegroundNudgeDelay = 1500 * time.Millisecond

	errFridaServerNotFound = errors.New("frida-server binary not found on device or host cache")

	// Whole auto-build budget (frida-pm install + frida-compile); tunable in tests.
	javaBridgeBuildTimeout = 45 * time.Second
	// After a failed build (typically offline), skip retries for this long so
	// every trace request does not pay the network timeout again.
	javaBridgeRetryCooldown = 10 * time.Minute

	// Serializes auto-builds process-wide: two concurrent traces must not run
	// frida-pm in the same directory, and the loser reuses the winner's bundle.
	javaBridgeBuildMu       sync.Mutex
	javaBridgeBuildFailedAt = map[string]time.Time{}

	reFridaServerName   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reRemoteFridaPath   = regexp.MustCompile(`^/(?:data/local/tmp|system/bin)/[A-Za-z0-9._-]{1,128}$`)
	reSemverPrefix      = regexp.MustCompile(`(\d+\.\d+\.\d+(?:[.-][A-Za-z0-9]+)?)`)
	reTraceNodeID       = regexp.MustCompile(`^[A-Za-z0-9._:$!#/@()\[\];<>+ -]{0,512}$`)
	reDalvikDescriptor  = regexp.MustCompile(`^L[A-Za-z0-9_$/]+;$`)
	reDalvikDescInline  = regexp.MustCompile(`L[A-Za-z0-9_$/]+;`)
	reJavaClassName     = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.]{0,255}$`)
	reJavaMethodName    = regexp.MustCompile(`^(?:[A-Za-z_$][A-Za-z0-9_$]{0,127}|<init>)$`)
	reNativeModuleName  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
	reNativeSymbolName  = regexp.MustCompile(`^[A-Za-z0-9_.@$+-]{1,256}$`)
	reHexAddr           = regexp.MustCompile(`^0[xX][0-9a-fA-F]{1,16}$`)
	reJavaDottedNoLib   = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)

	// Optional test hook for auto_download in ensureFridaServer.
	fridaDownloadBaseURL = "https://github.com/frida/frida/releases/download"
)

// FridaEnsureRequest is the optional body of POST /v1/devices/{id}/frida/ensure.
type FridaEnsureRequest struct {
	AutoDownload bool `json:"auto_download,omitempty"`
}

// SkippedTraceTarget records a non-hookable or dirty target skipped during
// partial-degrade sanitization so valid targets and baseline observers still run.
type SkippedTraceTarget struct {
	Index  int    `json:"index"`
	NodeID string `json:"node_id,omitempty"`
	Name   string `json:"name,omitempty"`
	Lang   string `json:"lang,omitempty"`
	Reason string `json:"reason"`
}

// FridaEnsureResult is returned by ensureFridaServer and POST /v1/devices/{id}/frida/ensure.
type FridaEnsureResult struct {
	OK               bool   `json:"ok"`
	DeviceID         string `json:"device_id"`
	Running          bool   `json:"running"`
	Started          bool   `json:"started"`
	PID              int    `json:"pid,omitempty"`
	DeviceABI        string `json:"device_abi,omitempty"`
	HostFridaVersion string `json:"host_frida_version,omitempty"`
	BinaryPath       string `json:"binary_path,omitempty"`
	Message          string `json:"message,omitempty"`
	Error            string `json:"error,omitempty"`
}

// FridaTraceTarget identifies a single call-graph method or native symbol to
// observe in read-only mode during a bounded Frida trace window.
type FridaTraceTarget struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	Lang   string `json:"lang"`
	Pkg    string `json:"pkg,omitempty"`
	Addr   string `json:"addr,omitempty"`
}

// FridaTraceRequest is the body of POST /v1/devices/{id}/frida/trace.
type FridaTraceRequest struct {
	Mode                   string             `json:"mode,omitempty"`
	DiffPhase              string             `json:"diff_phase,omitempty"`
	Package                string             `json:"package"`
	Targets                []FridaTraceTarget `json:"targets,omitempty"`
	DurationSec            int                `json:"duration_sec,omitempty"`
	LaunchIfStopped        bool               `json:"launch_if_stopped,omitempty"`
	CaptureBacktrace       bool               `json:"capture_backtrace,omitempty"`
	CaptureRegisterNatives bool               `json:"capture_register_natives,omitempty"`
}

// FridaTraceHit summarizes real runtime hits observed on one method or symbol.
type FridaTraceHit struct {
	NodeID              string         `json:"node_id,omitempty"`
	Name                string         `json:"name"`
	HitCount            int64          `json:"hit_count"`
	SampleCount         int            `json:"sample_count,omitempty"`
	CallerCounts        map[string]int `json:"caller_counts,omitempty"`
	BacktraceConfidence string         `json:"backtrace_confidence,omitempty"`
	SampleArgs          string         `json:"sample_args,omitempty"`
	SampleRet           string         `json:"sample_ret,omitempty"`
	CallerID            string         `json:"caller_id,omitempty"`
	CallerAddr          string         `json:"caller_addr,omitempty"`
	StackFrames         []string       `json:"stack_frames,omitempty"`
}

// FridaJNIRegistration captures a read-only JNI RegisterNatives binding
// linking a Java class/method/signature to its resolved native target.
type FridaJNIRegistration struct {
	JavaClass    string `json:"java_class"`
	MethodName   string `json:"method_name"`
	Signature    string `json:"signature"`
	Module       string `json:"module,omitempty"`
	RVA          string `json:"rva,omitempty"`
	FnPtr        string `json:"fn_ptr,omitempty"`
	JavaNodeID   string `json:"java_node_id,omitempty"`
	NativeNodeID string `json:"native_node_id,omitempty"`
}

// FridaTraceResult is returned by POST /v1/devices/{id}/frida/trace.
type FridaTraceResult struct {
	DiffPhase        string                 `json:"diff_phase,omitempty"`
	OK               bool                   `json:"ok"`
	DeviceID         string                 `json:"device_id"`
	Package          string                 `json:"package"`
	PID              int                    `json:"pid,omitempty"`
	FridaStarted     bool                   `json:"frida_started"`
	DurationMs       int64                  `json:"duration_ms"`
	HookedCount      int                    `json:"hooked_count"`
	Hits             []FridaTraceHit        `json:"hits"`
	JNIRegistrations []FridaJNIRegistration `json:"jni_registrations,omitempty"`
	SkippedTargets   []SkippedTraceTarget   `json:"skipped_targets,omitempty"`
	Warnings         []string               `json:"warnings,omitempty"`
	Error            string                 `json:"error,omitempty"`
	// JavaBridgeReady reports whether the agent saw a usable global Java
	// (Frida 16 built-in, or Frida 17 + frida-java-bridge bundle) inside an ART process.
	JavaBridgeReady bool `json:"java_bridge_ready"`
	// JavaHookedCount is the Java-layer subset of HookedCount.
	JavaHookedCount int `json:"java_hooked_count,omitempty"`
}

// FridaTraceResponse is a type alias for FridaTraceResult.
type FridaTraceResponse = FridaTraceResult

type sanitizedTraceTarget struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	Lang   string `json:"lang"` // "java" or "native"
	Class  string `json:"class,omitempty"`
	Method string `json:"method,omitempty"`
	Module string `json:"module,omitempty"`
	Symbol string `json:"symbol,omitempty"`
	Addr   string `json:"addr,omitempty"`
}

type fridaTracePayload struct {
	DeviceID    string                 `json:"device_id"`
	Package     string                 `json:"package"`
	PID         int                    `json:"pid"`
	DurationSec int                    `json:"duration_sec"`
	Targets     []sanitizedTraceTarget `json:"targets"`
	// JavaBridgePath is a host-local frida-java-bridge iife bundle prepended to
	// the agent on Frida >= 17; empty means "rely on built-in Java (Frida 16)".
	JavaBridgePath         string `json:"java_bridge_path,omitempty"`
	CaptureBacktrace       bool   `json:"capture_backtrace,omitempty"`
	CaptureRegisterNatives bool   `json:"capture_register_natives,omitempty"`
}

type fridaTraceScriptOutput struct {
	OK               bool                   `json:"ok"`
	HookedCount      int                    `json:"hooked_count"`
	JavaHookedCount  int                    `json:"java_hooked_count"`
	JavaBridgeReady  bool                   `json:"java_bridge_ready"`
	Hits             []FridaTraceHit        `json:"hits"`
	JNIRegistrations []FridaJNIRegistration `json:"jni_registrations,omitempty"`
	Warnings         []string               `json:"warnings,omitempty"`
	Error            string                 `json:"error,omitempty"`
}

// ---------- HTTP Handlers ----------

// handleDeviceFridaEnsure implements POST /v1/devices/{id}/frida/ensure.
func (s *Server) handleDeviceFridaEnsure(w http.ResponseWriter, r *http.Request) {
	deviceID, _, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	var req FridaEnsureRequest
	if r.Body != nil {
		if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	timeout := 90 * time.Second
	if req.AutoDownload {
		timeout = 135 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	res, err := s.ensureFridaServerWithOpts(ctx, deviceID, req.AutoDownload)
	if err != nil || !res.OK {
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, errADBNotFound):
			status = http.StatusServiceUnavailable
		case errors.Is(err, errFridaServerNotFound):
			status = http.StatusPreconditionFailed
		case errors.Is(err, context.DeadlineExceeded):
			status = http.StatusGatewayTimeout
		}
		if res.Error == "" && err != nil {
			res.Error = err.Error()
		}
		if res.DeviceID == "" {
			res.DeviceID = deviceID
		}
		writeJSON(w, status, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleDeviceFridaTrace implements POST /v1/devices/{id}/frida/trace.
func (s *Server) handleDeviceFridaTrace(w http.ResponseWriter, r *http.Request) {
	deviceID, adbPath, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	var req FridaTraceRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	pkg := strings.TrimSpace(req.Package)
	if err := validatePackageName(pkg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Mode != "" && req.Mode != "attach" {
		writeJSONError(w, http.StatusBadRequest, "unsupported mode: only attach is available")
		return
	}
	if req.DiffPhase != "" && req.DiffPhase != "baseline" && req.DiffPhase != "triggered" {
		writeJSONError(w, http.StatusBadRequest, "diff_phase must be baseline or triggered")
		return
	}
	durationSec := req.DurationSec
	if durationSec == 0 {
		durationSec = defaultFridaTraceSec
	}
	if durationSec < minFridaTraceSec || durationSec > maxFridaTraceSec {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("duration_sec must be between %d and %d", minFridaTraceSec, maxFridaTraceSec))
		return
	}
	if len(req.Targets) > maxFridaTraceTargets {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("targets exceeds maximum of %d items", maxFridaTraceTargets))
		return
	}
	sanitized, skipped, sanitizeWarnings, err := sanitizeTraceTargets(req.Targets)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Keep the caller's label out of the device and Python payloads.
	respond := func(status int, result FridaTraceResult) {
		result.DiffPhase = req.DiffPhase
		if len(skipped) > 0 && len(result.SkippedTargets) == 0 {
			result.SkippedTargets = skipped
		}
		writeJSON(w, status, result)
	}
	totalTimeout := time.Duration(durationSec)*time.Second + 90*time.Second
	ctx, cancel := context.WithTimeout(r.Context(), totalTimeout)
	defer cancel()

	start := time.Now()
	ensureRes, err := s.ensureFridaServer(ctx, deviceID)
	if err != nil || !ensureRes.OK {
		status := http.StatusBadGateway
		if errors.Is(err, errFridaServerNotFound) {
			status = http.StatusPreconditionFailed
		} else if errors.Is(err, errADBNotFound) {
			status = http.StatusServiceUnavailable
		}
		errMsg := ensureRes.Error
		if errMsg == "" && err != nil {
			errMsg = err.Error()
		}
		respond(status, FridaTraceResult{
			OK:             false,
			DeviceID:       deviceID,
			Package:        pkg,
			DurationMs:     time.Since(start).Milliseconds(),
			Hits:           []FridaTraceHit{},
			SkippedTargets: skipped,
			Warnings:       sanitizeWarnings,
			Error:          "ensure frida-server failed: " + errMsg,
		})
		return
	}

	pid, launchedErr, launchStatus := s.resolveOrLaunchPackagePID(ctx, adbPath, deviceID, pkg, req.LaunchIfStopped)
	if launchedErr != nil {
		respond(launchStatus, FridaTraceResult{
			OK:             false,
			DeviceID:       deviceID,
			Package:        pkg,
			FridaStarted:   ensureRes.Started,
			DurationMs:     time.Since(start).Milliseconds(),
			Hits:           []FridaTraceHit{},
			SkippedTargets: skipped,
			Warnings:       sanitizeWarnings,
			Error:          launchedErr.Error(),
		})
		return
	}

	pyPath := s.resolveFridaPython()
	if pyPath == "" {
		respond(http.StatusServiceUnavailable, FridaTraceResult{
			OK:             false,
			DeviceID:       deviceID,
			Package:        pkg,
			PID:            pid,
			FridaStarted:   ensureRes.Started,
			DurationMs:     time.Since(start).Milliseconds(),
			Hits:           []FridaTraceHit{},
			SkippedTargets: skipped,
			Warnings:       sanitizeWarnings,
			Error:          "host Python with frida module not detected; set REVLAB_PYTHON or install frida in host Python",
		})
		return
	}

	// Frida 17 dropped the built-in global Java; locate (or build once) a
	// frida-java-bridge bundle. Failure only degrades Java hooks to a warning.
	hostWarnings := append([]string(nil), sanitizeWarnings...)
	bridgePath, bridgeWarn := resolveOrPrepareJavaBridge(ctx, s.cfg, s.runTool, s.Snapshot(), pyPath, javaBridgeNeed{
		HostFridaVersion: ensureRes.HostFridaVersion,
		HasJavaTargets:   hasJavaTraceTarget(sanitized),
	})
	if bridgeWarn != "" {
		hostWarnings = append(hostWarnings, bridgeWarn)
	}

	payload := fridaTracePayload{
		DeviceID:               deviceID,
		Package:                pkg,
		PID:                    pid,
		DurationSec:            durationSec,
		Targets:                sanitized,
		JavaBridgePath:         bridgePath,
		CaptureBacktrace:       req.CaptureBacktrace,
		CaptureRegisterNatives: req.CaptureRegisterNatives,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal trace config: "+err.Error())
		return
	}

	// Best-effort lightweight foreground activation during real device runs so
	// idle apps get a chance to invoke lifecycle methods without fabricating hits.
	nudgeCtx, nudgeCancel := context.WithCancel(ctx)
	var nudgeWG sync.WaitGroup
	if s.cfg.CommandRunner == nil && fridaForegroundNudgeDelay > 0 {
		nudgeWG.Add(1)
		go func() {
			defer nudgeWG.Done()
			timer := time.NewTimer(fridaForegroundNudgeDelay)
			defer timer.Stop()
			select {
			case <-nudgeCtx.Done():
				return
			case <-timer.C:
				_, _ = s.adbShell(nudgeCtx, adbPath, deviceID, 5*time.Second,
					"monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
			}
		}()
	}

	execTimeout := time.Duration(durationSec)*time.Second + 20*time.Second
	execRes, execErr := s.runTool(ctx, ToolExecRequest{
		Binary:  pyPath,
		Args:    []string{"-c", fridaTracePythonScript},
		Stdin:   payloadBytes,
		Timeout: execTimeout,
	})
	nudgeCancel()
	nudgeWG.Wait()

	durMs := time.Since(start).Milliseconds()
	if execErr != nil {
		status := http.StatusBadGateway
		if errors.Is(execErr, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		respond(status, FridaTraceResult{
			OK:           false,
			DeviceID:     deviceID,
			Package:      pkg,
			PID:          pid,
			FridaStarted: ensureRes.Started,
			DurationMs:   durMs,
			Hits:         []FridaTraceHit{},
			Warnings:     hostWarnings,
			Error:        fmt.Sprintf("frida trace execution failed: %v (%s)", execErr, firstLine(execRes.Stderr, execRes.Stdout)),
		})
		return
	}

	parsed, parseErr := parseFridaTraceOutput(execRes.Stdout)
	if parseErr != nil {
		respond(http.StatusBadGateway, FridaTraceResult{
			OK:           false,
			DeviceID:     deviceID,
			Package:      pkg,
			PID:          pid,
			FridaStarted: ensureRes.Started,
			DurationMs:   durMs,
			Hits:         []FridaTraceHit{},
			Warnings:     hostWarnings,
			Error:        fmt.Sprintf("frida trace exited %d: %s", execRes.ExitCode, firstLine(execRes.Stderr, execRes.Stdout, parseErr.Error())),
		})
		return
	}
	if !parsed.OK || execRes.ExitCode != 0 {
		errMsg := parsed.Error
		if errMsg == "" {
			errMsg = fmt.Sprintf("frida trace exited %d: %s", execRes.ExitCode, firstLine(execRes.Stderr, execRes.Stdout))
		}
		respond(http.StatusBadGateway, FridaTraceResult{
			OK:               false,
			DeviceID:         deviceID,
			Package:          pkg,
			PID:              pid,
			FridaStarted:     ensureRes.Started,
			DurationMs:       durMs,
			HookedCount:      parsed.HookedCount,
			Hits:             nonNilHits(parsed.Hits),
			JNIRegistrations: normalizeJNIRegistrations(parsed.JNIRegistrations),
			Warnings:         mergeTraceWarnings(hostWarnings, parsed.Warnings),
			Error:            errMsg,
			JavaBridgeReady:  parsed.JavaBridgeReady,
			JavaHookedCount:  parsed.JavaHookedCount,
		})
		return
	}

	respond(http.StatusOK, FridaTraceResult{
		OK:               true,
		DeviceID:         deviceID,
		Package:          pkg,
		PID:              pid,
		FridaStarted:     ensureRes.Started,
		DurationMs:       durMs,
		HookedCount:      parsed.HookedCount,
		Hits:             nonNilHits(parsed.Hits),
		JNIRegistrations: normalizeJNIRegistrations(parsed.JNIRegistrations),
		Warnings:         mergeTraceWarnings(hostWarnings, parsed.Warnings),
		JavaBridgeReady:  parsed.JavaBridgeReady,
		JavaHookedCount:  parsed.JavaHookedCount,
	})
}

// ---------- Core ensureFridaServer Logic ----------

// ensureFridaServer ensures frida-server is running on an authorized ADB device:
//  1. Checks if frida-server is already running (pidof / ps -A), while probing
//     device ABI and host Frida version.
//  2. If not running, looks for a usable binary on-device (/data/local/tmp/frida-server*,
//     /system/bin/frida-server), then in configured host caches (tools.json override,
//     REVLAB_FRIDA_SERVER_DIR, <workspace_root>/frida-servers) and pushes it via adb.
//  3. Starts frida-server detached (direct if uid=0, else su -c / su 0 sh -c),
//     polls up to 5s for a live PID, and runs a lightweight host frida check when available.
func (s *Server) ensureFridaServer(ctx context.Context, deviceID string) (FridaEnsureResult, error) {
	return s.ensureFridaServerWithOpts(ctx, deviceID, false)
}

func (s *Server) ensureFridaServerWithOpts(ctx context.Context, deviceID string, autoDownload bool) (FridaEnsureResult, error) {
	res := FridaEnsureResult{DeviceID: deviceID}
	if err := validateDeviceID(deviceID); err != nil {
		res.Error = err.Error()
		return res, err
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		res.Error = errADBNotFound.Error()
		return res, errADBNotFound
	}
	serverName, err := resolvedFridaServerName()
	if err != nil {
		res.Error = err.Error()
		return res, err
	}

	// Step 1: Probe device ABI, host Frida version, and whether frida-server is running.
	res.DeviceABI = s.probeDeviceABI(ctx, adbPath, deviceID)
	res.HostFridaVersion = s.detectHostFridaVersion(ctx)

	if pid, procName := s.findRunningFridaServer(ctx, adbPath, deviceID, serverName); pid > 0 {
		res.OK = true
		res.Running = true
		res.Started = false
		res.PID = pid
		res.BinaryPath = s.resolveRunningFridaPath(ctx, adbPath, deviceID, pid, procName, serverName)
		res.Message = "already running"
		return res, nil
	}

	// Step 2: Locate usable binary on device or in host local cache.
	remoteBin := s.findDeviceFridaServer(ctx, adbPath, deviceID, serverName, res.HostFridaVersion, res.DeviceABI)
	pushed := false
	downloaded := false
	if remoteBin == "" {
		localBin := s.findHostCachedFridaServer(serverName, res.HostFridaVersion, res.DeviceABI)
		var downloadNote string
		if localBin == "" && autoDownload {
			dlPath, dlErr := s.downloadFridaServer(ctx, res.HostFridaVersion, res.DeviceABI)
			if dlErr == nil && dlPath != "" {
				localBin = dlPath
				downloaded = true
			} else if dlErr != nil {
				downloadNote = " auto_download failed: " + dlErr.Error() + "."
			}
		}
		if localBin == "" {
			archHint := fridaArchForABI(res.DeviceABI)
			if archHint == "" {
				archHint = "arm64"
			}
			verHint := res.HostFridaVersion
			if verHint == "" {
				verHint = "<host-frida-version>"
			}
			abiDisplay := res.DeviceABI
			if abiDisplay == "" {
				abiDisplay = "unknown"
			}
			msg := fmt.Sprintf(
				"frida-server not found on device (/data/local/tmp/%s*, /system/bin/%s) or host cache;%s expected host Frida version %s for device ABI %s (e.g. frida-server-%s-android-%s). Configure %s, place the binary in <workspace_root>/frida-servers, or set overrides.frida_server in tools.json",
				serverName, serverName, downloadNote, verHint, abiDisplay, verHint, archHint, envFridaServerDir,
			)
			res.Error = msg
			res.Message = msg
			return res, fmt.Errorf("%w: %s", errFridaServerNotFound, msg)
		}

		targetRemote := defaultFridaRemoteDir + "/" + serverName
		pushRes, pushErr := s.runTool(ctx, ToolExecRequest{
			Binary:  adbPath,
			Args:    []string{"-s", deviceID, "push", localBin, targetRemote},
			Timeout: fridaPushTimeout,
		})
		if pushErr != nil {
			res.Error = fmt.Sprintf("adb push %s to %s failed: %v", filepath.Base(localBin), targetRemote, pushErr)
			return res, fmt.Errorf("%s: %w", res.Error, pushErr)
		}
		if pushRes.ExitCode != 0 {
			res.Error = fmt.Sprintf("adb push %s to %s exited %d: %s", filepath.Base(localBin), targetRemote, pushRes.ExitCode, firstLine(pushRes.Stderr, pushRes.Stdout))
			return res, errors.New(res.Error)
		}
		remoteBin = targetRemote
		pushed = true
	}

	if !reRemoteFridaPath.MatchString(remoteBin) {
		res.Error = fmt.Sprintf("refusing unsafe remote frida-server path %q", remoteBin)
		return res, errors.New(res.Error)
	}
	res.BinaryPath = remoteBin

	// Ensure executable permission on /data/local/tmp binaries.
	if strings.HasPrefix(remoteBin, defaultFridaRemoteDir+"/") {
		chmodRes, chmodErr := s.adbShell(ctx, adbPath, deviceID, fridaShellShortTimeout, "chmod", "0755", remoteBin)
		if chmodErr != nil {
			res.Error = fmt.Sprintf("chmod 0755 %s failed: %v", remoteBin, chmodErr)
			return res, fmt.Errorf("%s: %w", res.Error, chmodErr)
		}
		if chmodRes.ExitCode != 0 {
			res.Error = fmt.Sprintf("chmod 0755 %s exited %d: %s", remoteBin, chmodRes.ExitCode, firstLine(chmodRes.Stderr, chmodRes.Stdout))
			return res, errors.New(res.Error)
		}
	}

	// Step 3: Start frida-server detached as root and poll up to 5s for a live PID.
	isRoot := s.isADBShellRoot(ctx, adbPath, deviceID)
	launchCmd := fmt.Sprintf("nohup %s -D >%s 2>&1 </dev/null &", remoteBin, defaultFridaRemoteLog)
	if err := s.launchRemoteFridaServer(ctx, adbPath, deviceID, isRoot, launchCmd); err != nil {
		res.Error = err.Error()
		return res, err
	}

	binBase := filepath.Base(remoteBin)
	pid := s.waitForFridaServerPID(ctx, adbPath, deviceID, serverName, binBase)
	if pid <= 0 {
		logTail := ""
		if tailRes, err := s.adbShell(ctx, adbPath, deviceID, 4*time.Second, "tail", "-n", "12", defaultFridaRemoteLog); err == nil {
			logTail = strings.TrimSpace(combinedOutput(tailRes))
		}
		if logTail != "" {
			res.Error = fmt.Sprintf("frida-server did not stay running within %s (log: %s)", fridaStartPollTimeout, truncateStr(logTail, 512))
		} else {
			res.Error = fmt.Sprintf("frida-server did not start within %s", fridaStartPollTimeout)
		}
		return res, errors.New(res.Error)
	}

	res.OK = true
	res.Running = true
	res.Started = true
	res.PID = pid

	connNote := s.verifyHostFridaConnectivity(ctx, deviceID)
	switch {
	case downloaded && pushed && connNote != "":
		res.Message = "downloaded, pushed and started; " + connNote
	case downloaded && pushed:
		res.Message = "downloaded, pushed and started"
	case pushed && connNote != "":
		res.Message = "pushed and started; " + connNote
	case pushed:
		res.Message = "pushed and started"
	case connNote != "":
		res.Message = "started; " + connNote
	default:
		res.Message = "started"
	}
	return res, nil
}

// downloadFridaServer fetches and decompresses the matching frida-server binary
// into <workspace_root>/frida-servers when auto_download=true.
func (s *Server) downloadFridaServer(ctx context.Context, hostVer, deviceABI string) (string, error) {
	ver := parseSemver(hostVer)
	if ver == "" {
		return "", errors.New("host Frida version is unknown; cannot determine frida-server release version")
	}
	arch := fridaArchForABI(deviceABI)
	if arch == "" {
		return "", fmt.Errorf("unsupported or unknown device ABI %q", deviceABI)
	}
	root := strings.TrimSpace(s.cfg.WorkspaceRoot)
	if root == "" {
		return "", errors.New("workspace_root is empty")
	}
	cacheDir := filepath.Join(root, "frida-servers")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return "", fmt.Errorf("create frida-servers cache dir: %w", err)
	}
	binName := fmt.Sprintf("frida-server-%s-android-%s", ver, arch)
	destPath := filepath.Join(cacheDir, binName)
	if info, err := os.Stat(destPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return destPath, nil
	}

	dlURL := fmt.Sprintf("%s/%s/%s.xz", strings.TrimRight(fridaDownloadBaseURL, "/"), ver, binName)
	dlCtx, cancel := context.WithTimeout(ctx, fridaDownloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", fmt.Errorf("build download request: %w", err)
	}
	client := &http.Client{Timeout: fridaDownloadTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch %s: %w", dlURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch %s returned HTTP %d", dlURL, resp.StatusCode)
	}

	tmpXZ, err := os.CreateTemp(cacheDir, ".frida-dl-*.xz")
	if err != nil {
		return "", fmt.Errorf("create temp archive: %w", err)
	}
	tmpXZPath := tmpXZ.Name()
	defer os.Remove(tmpXZPath)

	n, err := io.Copy(tmpXZ, io.LimitReader(resp.Body, fridaDownloadMaxBytes+1))
	_ = tmpXZ.Close()
	if err != nil {
		return "", fmt.Errorf("download archive: %w", err)
	}
	if n == 0 || n > fridaDownloadMaxBytes {
		return "", fmt.Errorf("downloaded archive size %d out of bounds", n)
	}

	tmpBinPath := tmpXZPath + ".bin"
	defer os.Remove(tmpBinPath)

	// Decompress .xz using host Python stdlib lzma (portable across macOS/Linux/Windows)
	// or fall back to `xz -dc` if Python is unavailable.
	decompressed := false
	if pyPath := s.resolveFridaPython(); pyPath != "" {
		const pyXZ = `import lzma, sys
src, dst, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
total = 0
with lzma.open(src, 'rb') as fin, open(dst, 'wb') as fout:
    while True:
        chunk = fin.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise ValueError("decompressed frida-server exceeds safety cap")
        fout.write(chunk)
`
		res, err := s.runTool(dlCtx, ToolExecRequest{
			Binary:  pyPath,
			Args:    []string{"-c", pyXZ, tmpXZPath, tmpBinPath, strconv.Itoa(fridaDownloadMaxBytes)},
			Timeout: 30 * time.Second,
		})
		if err == nil && res.ExitCode == 0 {
			decompressed = true
		}
	}
	if !decompressed {
		if xzBin, err := exec.LookPath("xz"); err == nil {
			res, err := s.runTool(dlCtx, ToolExecRequest{
				Binary:  xzBin,
				Args:    []string{"-d", "-f", "-k", tmpXZPath},
				Timeout: 30 * time.Second,
			})
			if err == nil && res.ExitCode == 0 {
				unpacked := strings.TrimSuffix(tmpXZPath, ".xz")
				if err := os.Rename(unpacked, tmpBinPath); err == nil {
					decompressed = true
				}
			}
		}
	}
	if !decompressed {
		return "", errors.New("could not decompress frida-server .xz archive (need host Python lzma or xz)")
	}
	head, err := readFileHead(tmpBinPath, 4)
	if err != nil || len(head) < 4 || head[0] != 0x7f || head[1] != 'E' || head[2] != 'L' || head[3] != 'F' {
		return "", errors.New("downloaded frida-server is not a valid ELF binary")
	}
	if err := os.Chmod(tmpBinPath, 0o750); err != nil {
		return "", err
	}
	if err := os.Rename(tmpBinPath, destPath); err != nil {
		return "", fmt.Errorf("install cached frida-server: %w", err)
	}
	return destPath, nil
}

func resolvedFridaServerName() (string, error) {
	name := envValue(envFridaServerName)
	if name == "" {
		return defaultFridaServerName, nil
	}
	if !reFridaServerName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid %s %q (allowed: [A-Za-z0-9._-], max 64 chars)", envFridaServerName, name)
	}
	return name, nil
}

func (s *Server) probeDeviceABI(ctx context.Context, adbPath, deviceID string) string {
	res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "getprop", "ro.product.cpu.abi")
	if err != nil || res.ExitCode != 0 {
		return ""
	}
	abi := strings.TrimSpace(res.Stdout)
	if reDeviceABI.MatchString(abi) {
		return abi
	}
	return ""
}

func (s *Server) detectHostFridaVersion(ctx context.Context) string {
	if fridaBin := s.toolPath("frida"); fridaBin != "" {
		if res, err := s.runTool(ctx, ToolExecRequest{
			Binary:  fridaBin,
			Args:    []string{"--version"},
			Timeout: 5 * time.Second,
		}); err == nil && res.ExitCode == 0 {
			if ver := parseSemver(firstNonEmpty(res.Stdout, res.Stderr)); ver != "" {
				return ver
			}
		}
	}
	if pyPath := s.resolveFridaPython(); pyPath != "" {
		if res, err := s.runTool(ctx, ToolExecRequest{
			Binary:  pyPath,
			Args:    []string{"-c", "import frida; print(frida.__version__)"},
			Timeout: 5 * time.Second,
		}); err == nil && res.ExitCode == 0 {
			if ver := parseSemver(res.Stdout); ver != "" {
				return ver
			}
		}
	}
	return ""
}

func parseSemver(s string) string {
	m := reSemverPrefix.FindStringSubmatch(strings.TrimSpace(s))
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func parseFirstPID(out string) int {
	for _, f := range strings.Fields(out) {
		if pid, err := strconv.Atoi(f); err == nil && pid > 0 {
			return pid
		}
	}
	return 0
}

func (s *Server) findRunningFridaServer(ctx context.Context, adbPath, deviceID, serverName string) (int, string) {
	if res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "pidof", serverName); err == nil && res.ExitCode == 0 {
		if pid := parseFirstPID(res.Stdout); pid > 0 {
			return pid, serverName
		}
	}
	procs := s.deviceProcesses(ctx, adbPath, deviceID)
	return matchFridaProcess(procs, serverName)
}

func matchFridaProcess(procs []deviceProcess, serverName string) (int, string) {
	want := strings.ToLower(serverName)
	for _, p := range procs {
		base := strings.ToLower(filepath.Base(p.Name))
		if base == want || strings.HasPrefix(base, want+"-") {
			return p.PID, filepath.Base(p.Name)
		}
	}
	if want == defaultFridaServerName {
		for _, p := range procs {
			base := strings.ToLower(filepath.Base(p.Name))
			if strings.Contains(base, "frida-server") {
				return p.PID, filepath.Base(p.Name)
			}
		}
	}
	return 0, ""
}

func (s *Server) resolveRunningFridaPath(ctx context.Context, adbPath, deviceID string, pid int, procName, serverName string) string {
	if res, err := s.adbShell(ctx, adbPath, deviceID, 4*time.Second, "readlink", fmt.Sprintf("/proc/%d/exe", pid)); err == nil && res.ExitCode == 0 {
		p := strings.TrimSpace(res.Stdout)
		if reRemoteFridaPath.MatchString(p) {
			return p
		}
	}
	name := firstNonEmpty(procName, serverName)
	if reFridaServerName.MatchString(name) {
		return defaultFridaRemoteDir + "/" + name
	}
	return defaultFridaRemoteDir + "/" + defaultFridaServerName
}

func (s *Server) findDeviceFridaServer(ctx context.Context, adbPath, deviceID, serverName, hostVer, deviceABI string) string {
	if res, err := s.adbShell(ctx, adbPath, deviceID, fridaShellShortTimeout, "ls", "-1", defaultFridaRemoteDir); err == nil && res.ExitCode == 0 {
		if picked := pickDeviceTmpFridaBinary(res.Stdout, serverName, hostVer, deviceABI); picked != "" {
			return defaultFridaRemoteDir + "/" + picked
		}
	}
	sysCandidates := []string{"/system/bin/" + serverName}
	if serverName != defaultFridaServerName {
		sysCandidates = append(sysCandidates, "/system/bin/"+defaultFridaServerName)
	}
	for _, cand := range sysCandidates {
		if !reRemoteFridaPath.MatchString(cand) {
			continue
		}
		if res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "ls", "-1", cand); err == nil && res.ExitCode == 0 {
			out := strings.TrimSpace(res.Stdout)
			if out == cand || strings.HasSuffix(out, "/"+filepath.Base(cand)) {
				return cand
			}
		}
	}
	return ""
}

func pickDeviceTmpFridaBinary(lsOutput, serverName, hostVer, deviceABI string) string {
	var names []string
	for _, raw := range strings.Split(strings.ReplaceAll(lsOutput, "\r\n", "\n"), "\n") {
		entry := strings.TrimSpace(raw)
		if entry == "" || strings.ContainsAny(entry, " \t:/\\") || !reFridaServerName.MatchString(entry) {
			continue
		}
		if isIgnoredFridaFilename(entry) {
			continue
		}
		if entry == serverName {
			return entry
		}
		names = append(names, entry)
	}
	if serverName != defaultFridaServerName {
		for _, n := range names {
			if n == defaultFridaServerName {
				return n
			}
		}
	}
	return pickBestFridaCandidate(names, serverName, hostVer, deviceABI)
}

func (s *Server) findHostCachedFridaServer(serverName, hostVer, deviceABI string) string {
	snap := s.Snapshot()

	// Check explicit override in tools.json (snapshot config, ToolPaths, or disk).
	override := strings.TrimSpace(snap.config.Overrides["frida_server"])
	if override == "" {
		override = strings.TrimSpace(snap.ToolPaths["frida_server"])
	}
	if override == "" {
		if cfgPath, err := toolsConfigPath(s.cfg); err == nil {
			if tc, err := loadToolConfig(cfgPath); err == nil {
				override = strings.TrimSpace(tc.Overrides["frida_server"])
			}
		}
	}

	var dirs []string
	if override != "" {
		if info, err := os.Stat(override); err == nil {
			if info.Mode().IsRegular() && info.Size() > 0 {
				return override
			}
			if info.IsDir() {
				dirs = append(dirs, override)
			}
		}
	}
	if envDir := envValue(envFridaServerDir); envDir != "" {
		if info, err := os.Stat(envDir); err == nil {
			if info.Mode().IsRegular() && info.Size() > 0 {
				return envDir
			}
			if info.IsDir() {
				dirs = append(dirs, envDir)
			}
		}
	}
	if root := strings.TrimSpace(s.cfg.WorkspaceRoot); root != "" {
		wsDir := filepath.Join(root, "frida-servers")
		if dirExists(wsDir) {
			dirs = append(dirs, wsDir)
		}
	}

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var names []string
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if isIgnoredFridaFilename(name) {
				continue
			}
			info, err := ent.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				continue
			}
			names = append(names, name)
		}
		if best := pickBestFridaCandidate(names, serverName, hostVer, deviceABI); best != "" {
			return filepath.Join(dir, best)
		}
	}
	return ""
}

func isIgnoredFridaFilename(name string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".log", ".xz", ".gz", ".bz2", ".zip", ".tar", ".tgz", ".txt", ".md", ".json", ".sha256", ".sig", ".tmp", ".bak", ".part"} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func fridaArchForABI(abi string) string {
	switch strings.ToLower(strings.TrimSpace(abi)) {
	case "arm64-v8a", "arm64", "aarch64":
		return "arm64"
	case "armeabi-v7a", "armeabi", "arm":
		return "arm"
	case "x86_64", "amd64":
		return "x86_64"
	case "x86", "i386", "i686":
		return "x86"
	default:
		return ""
	}
}

func detectFilenameArch(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64"):
		return "arm64"
	case strings.Contains(lower, "x86_64") || strings.Contains(lower, "amd64"):
		return "x86_64"
	case strings.Contains(lower, "android-arm") || strings.HasSuffix(lower, "-arm") || strings.Contains(lower, "armeabi"):
		return "arm"
	case strings.Contains(lower, "android-x86") || strings.HasSuffix(lower, "-x86"):
		return "x86"
	default:
		return ""
	}
}

func pickBestFridaCandidate(names []string, serverName, hostVer, deviceABI string) string {
	wantArch := fridaArchForABI(deviceABI)
	wantMajor := ""
	if hostVer != "" {
		if maj, _, ok := strings.Cut(hostVer, "."); ok && maj != "" {
			wantMajor = maj + "."
		}
	}
	lowServer := strings.ToLower(serverName)

	type scored struct {
		name  string
		score int
	}
	var cands []scored
	for _, n := range names {
		low := strings.ToLower(n)
		if !(low == lowServer || strings.HasPrefix(low, lowServer+"-") || low == defaultFridaServerName || strings.HasPrefix(low, defaultFridaServerName+"-")) {
			continue
		}
		fileArch := detectFilenameArch(low)
		if wantArch != "" && fileArch != "" && fileArch != wantArch {
			continue
		}
		score := 1
		if wantArch != "" && fileArch == wantArch {
			score += 100
		}
		if hostVer != "" && strings.Contains(low, strings.ToLower(hostVer)) {
			score += 50
		} else if wantMajor != "" && strings.Contains(low, "-"+wantMajor) {
			score += 20
		}
		if low == lowServer {
			score += 15
		} else if low == defaultFridaServerName {
			score += 10
		}
		cands = append(cands, scored{name: n, score: score})
	}
	if len(cands) == 0 {
		return ""
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].name > cands[j].name
	})
	return cands[0].name
}

func (s *Server) isADBShellRoot(ctx context.Context, adbPath, deviceID string) bool {
	res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "id")
	if err != nil || res.ExitCode != 0 {
		return false
	}
	return strings.Contains(res.Stdout, "uid=0")
}

func (s *Server) launchRemoteFridaServer(ctx context.Context, adbPath, deviceID string, isRoot bool, launchCmd string) error {
	// adb shell joins arguments with spaces before passing them to Android's /system/bin/sh,
	// so the command passed to `sh -c` / `su -c` must be single-quoted.
	quoted := "'" + strings.ReplaceAll(launchCmd, "'", `'\''`) + "'"
	if isRoot {
		res, err := s.adbShell(ctx, adbPath, deviceID, fridaShellShortTimeout, "sh", "-c", quoted)
		if err != nil {
			return fmt.Errorf("start frida-server as root failed: %w", err)
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("start frida-server as root exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout))
		}
		return nil
	}

	attempts := [][]string{
		{"su", "-c", quoted},
		{"su", "0", "sh", "-c", quoted},
	}
	var lastErr string
	for _, argv := range attempts {
		res, err := s.adbShell(ctx, adbPath, deviceID, fridaShellShortTimeout, argv...)
		if err == nil && res.ExitCode == 0 {
			return nil
		}
		if err != nil {
			lastErr = err.Error()
		} else {
			lastErr = fmt.Sprintf("exit %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout))
		}
	}
	return fmt.Errorf("start frida-server via su failed (%s)", lastErr)
}

func (s *Server) waitForFridaServerPID(ctx context.Context, adbPath, deviceID, serverName, binBase string) int {
	deadline := time.Now().Add(fridaStartPollTimeout)
	for {
		if pid, _ := s.findRunningFridaServer(ctx, adbPath, deviceID, serverName); pid > 0 {
			return pid
		}
		if binBase != "" && binBase != serverName {
			if pid, _ := s.findRunningFridaServer(ctx, adbPath, deviceID, binBase); pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			return 0
		}
		wait := fridaStartPollInterval
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(wait):
		}
	}
}

func (s *Server) verifyHostFridaConnectivity(ctx context.Context, deviceID string) string {
	// Prefer frida-ps sitting beside the detected frida binary, else Python frida API.
	if fridaBin := s.toolPath("frida"); fridaBin != "" {
		fridaPSName := "frida-ps"
		if runtime.GOOS == "windows" {
			fridaPSName = "frida-ps.exe"
		}
		cand := filepath.Join(filepath.Dir(fridaBin), fridaPSName)
		if fileExists(cand) {
			res, err := s.runTool(ctx, ToolExecRequest{
				Binary:  cand,
				Args:    []string{"-D", deviceID},
				Timeout: fridaConnectCheckTimeout,
			})
			if err == nil && res.ExitCode == 0 {
				return "frida connectivity verified"
			}
			return "pid verified (host frida-ps check warning)"
		}
	}
	if pyPath := s.resolveFridaPython(); pyPath != "" {
		res, err := s.runTool(ctx, ToolExecRequest{
			Binary:  pyPath,
			Args:    []string{"-c", fridaConnectivityPythonScript, deviceID},
			Timeout: fridaConnectCheckTimeout,
		})
		if err == nil && res.ExitCode == 0 {
			return "frida connectivity verified"
		}
		return "pid verified (host frida check warning)"
	}
	return ""
}

// ---------- Host Python Lookup ----------

// resolveFridaPython searches for a host Python interpreter with frida in order:
//  1. ToolPaths["frida_python"] (explicitly verified frida-capable interpreter)
//  2. snap.PythonPath when snap.PythonModules["frida"] is true
//  3. python3/python sibling next to ToolPaths["frida"] (same venv as frida CLI)
//  4. REVLAB_PYTHON environment variable
//  5. snap.PythonPath fallback (when module map was not explicitly negative)
//  6. python3 (or python on Windows) on PATH
func (s *Server) resolveFridaPython() string {
	snap := s.Snapshot()
	if p := strings.TrimSpace(snap.ToolPaths["frida_python"]); p != "" {
		return p
	}
	if p := strings.TrimSpace(snap.PythonPath); p != "" && snap.PythonModules["frida"] {
		return p
	}
	if fridaBin := strings.TrimSpace(snap.ToolPaths["frida"]); fridaBin != "" {
		dir := filepath.Dir(fridaBin)
		names := []string{"python3", "python"}
		if runtime.GOOS == "windows" {
			names = []string{"python.exe", "python3.exe"}
		}
		for _, name := range names {
			cand := filepath.Join(dir, name)
			if fileExists(cand) {
				return cand
			}
		}
		if s.cfg.CommandRunner != nil && strings.TrimSpace(snap.PythonPath) == "" {
			return filepath.Join(dir, names[0])
		}
	}
	if p := envValue(envRevlabPython); p != "" {
		if fileExists(p) || s.cfg.CommandRunner != nil {
			return p
		}
	}
	if p := strings.TrimSpace(snap.PythonPath); p != "" {
		if checked, exists := snap.PythonModules["frida"]; !exists || checked {
			return p
		}
	}
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p
		}
	}
	return strings.TrimSpace(snap.PythonPath)
}

// ---------- frida-java-bridge (Frida 17+) ----------

// javaBridgeNeed carries what the trace request already knows, so bridge
// preparation neither re-probes the host Frida version nor builds for
// native-only traces.
type javaBridgeNeed struct {
	// HostFridaVersion comes from ensureFridaServer; when empty it is probed
	// through pythonPath (the interpreter that actually runs the agent).
	HostFridaVersion string
	HasJavaTargets   bool
}

type toolRunnerFunc func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error)

func hasJavaTraceTarget(targets []sanitizedTraceTarget) bool {
	for _, t := range targets {
		if t.Lang == "java" {
			return true
		}
	}
	return false
}

func mergeTraceWarnings(host, agent []string) []string {
	if len(host) == 0 {
		return agent
	}
	out := make([]string, 0, len(host)+len(agent))
	out = append(out, host...)
	return append(out, agent...)
}

// fridaMajorVersion returns the leading integer of a semver string, or 0.
func fridaMajorVersion(ver string) int {
	ver = parseSemver(ver)
	if ver == "" {
		return 0
	}
	major, err := strconv.Atoi(strings.SplitN(ver, ".", 2)[0])
	if err != nil {
		return 0
	}
	return major
}

// usableJavaBridgeBundle accepts only a regular, non-empty file within the
// size cap the Python loader also enforces.
func usableJavaBridgeBundle(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= javaBridgeMaxBytes
}

// lookupJavaBridgeBundle applies the configured priority without building:
//  1. tools.json overrides["frida_java_bridge"] (snapshot config, ToolPaths, then disk)
//  2. REVLAB_FRIDA_JAVA_BRIDGE
//  3. <workspace_root>/frida-bridges/frida-java-bridge.bundle.js
func lookupJavaBridgeBundle(cfg Config, snap ProbeResult) string {
	override := strings.TrimSpace(snap.config.Overrides[javaBridgeOverrideKey])
	if override == "" {
		override = strings.TrimSpace(snap.ToolPaths[javaBridgeOverrideKey])
	}
	if override == "" {
		if cfgPath, err := toolsConfigPath(cfg); err == nil {
			if tc, err := loadToolConfig(cfgPath); err == nil {
				override = strings.TrimSpace(tc.Overrides[javaBridgeOverrideKey])
			}
		}
	}
	if usableJavaBridgeBundle(override) {
		return override
	}
	if env := envValue(envFridaJavaBridge); usableJavaBridgeBundle(env) {
		return env
	}
	if root := strings.TrimSpace(cfg.WorkspaceRoot); root != "" {
		if cached := filepath.Join(root, javaBridgeDirName, javaBridgeBundleName); usableJavaBridgeBundle(cached) {
			return cached
		}
	}
	return ""
}

// findFridaNodeTool locates frida-pm / frida-compile next to the Frida Python
// interpreter (same venv), next to the frida CLI, then on PATH.
func findFridaNodeTool(snap ProbeResult, pythonPath, name string) string {
	names := []string{name}
	if runtime.GOOS == "windows" {
		names = []string{name + ".exe", name}
	}
	var dirs []string
	if pythonPath != "" {
		dirs = append(dirs, filepath.Dir(pythonPath))
	}
	if fridaBin := strings.TrimSpace(snap.ToolPaths["frida"]); fridaBin != "" {
		dirs = append(dirs, filepath.Dir(fridaBin))
	}
	for _, dir := range dirs {
		for _, n := range names {
			if cand := filepath.Join(dir, n); fileExists(cand) {
				return cand
			}
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil && p != "" {
			return p
		}
	}
	return ""
}

// resolveOrPrepareJavaBridge returns a frida-java-bridge bundle path for the
// trace agent plus an optional human-readable warning. It never fails the
// trace: on any problem it returns "" and native observation continues.
//
// An auto-build into <workspace_root>/frida-bridges/ runs only when no bundle
// exists, the host Frida major is >= 17, and the request has a Java target.
func resolveOrPrepareJavaBridge(ctx context.Context, cfg Config, runner toolRunnerFunc, snap ProbeResult, pythonPath string, need javaBridgeNeed) (string, string) {
	if p := lookupJavaBridgeBundle(cfg, snap); p != "" {
		return p, ""
	}
	if !need.HasJavaTargets {
		return "", ""
	}
	ver := need.HostFridaVersion
	if ver == "" && pythonPath != "" {
		if res, err := runner(ctx, ToolExecRequest{
			Binary:  pythonPath,
			Args:    []string{"-c", fridaVersionPyOneLiner},
			Timeout: 5 * time.Second,
		}); err == nil && res.ExitCode == 0 {
			ver = parseSemver(res.Stdout)
		}
	}
	major := fridaMajorVersion(ver)
	if major == 0 {
		return "", "frida-java-bridge: host Frida version unknown; Java hooks rely on a built-in Java runtime (" + javaBridgeOfflineHint + ")"
	}
	if major < javaBridgeFirstMajor {
		return "", "" // Frida 16 ships Java in the runtime.
	}
	root := strings.TrimSpace(cfg.WorkspaceRoot)
	if root == "" {
		return "", "frida-java-bridge: workspace_root is empty, cannot auto-build; Java hooks skipped, native tracing continues; " + javaBridgeOfflineHint
	}
	p, err := buildJavaBridgeBundle(ctx, runner, snap, pythonPath, filepath.Join(root, javaBridgeDirName))
	if err != nil {
		return "", fmt.Sprintf("frida-java-bridge auto-build failed (Frida %s): %v; Java hooks skipped, native tracing continues; %s", ver, err, javaBridgeOfflineHint)
	}
	return p, ""
}

// buildJavaBridgeBundle runs `frida-pm install frida-java-bridge` (only when
// node_modules lacks it) and `frida-compile` in bridgeDir under one mutex and
// a single javaBridgeBuildTimeout budget.
//
// Output format matters: frida-compile's default ESM output starts with a
// "📦" multi-module header; appending the agent to it loads without a syntax
// error but the agent never runs (verified on Frida 17.9.11: rpc export
// missing). `-B iife` yields plain JS that defines globalThis.Java and can be
// prepended to the agent; `-S -c` drop the inline source map (~720 KB -> ~240 KB).
func buildJavaBridgeBundle(ctx context.Context, runner toolRunnerFunc, snap ProbeResult, pythonPath, bridgeDir string) (string, error) {
	javaBridgeBuildMu.Lock()
	defer javaBridgeBuildMu.Unlock()

	bundle := filepath.Join(bridgeDir, javaBridgeBundleName)
	// A concurrent request may have finished the build while we waited.
	if usableJavaBridgeBundle(bundle) {
		return bundle, nil
	}
	if failedAt, ok := javaBridgeBuildFailedAt[bridgeDir]; ok && time.Since(failedAt) < javaBridgeRetryCooldown {
		return "", fmt.Errorf("previous build failed %s ago, retry suppressed for %s", time.Since(failedAt).Round(time.Second), javaBridgeRetryCooldown)
	}
	path, err := runJavaBridgeBuild(ctx, runner, snap, pythonPath, bridgeDir, bundle)
	if err != nil {
		javaBridgeBuildFailedAt[bridgeDir] = time.Now()
		return "", err
	}
	delete(javaBridgeBuildFailedAt, bridgeDir)
	return path, nil
}

func runJavaBridgeBuild(ctx context.Context, runner toolRunnerFunc, snap ProbeResult, pythonPath, bridgeDir, bundle string) (string, error) {
	pmPath := findFridaNodeTool(snap, pythonPath, "frida-pm")
	compilePath := findFridaNodeTool(snap, pythonPath, "frida-compile")
	switch {
	case pmPath == "" && compilePath == "":
		return "", errors.New("frida-pm and frida-compile not found next to host Python or on PATH")
	case pmPath == "":
		return "", errors.New("frida-pm not found next to host Python or on PATH")
	case compilePath == "":
		return "", errors.New("frida-compile not found next to host Python or on PATH")
	}

	buildCtx, cancel := context.WithTimeout(ctx, javaBridgeBuildTimeout)
	defer cancel()
	remaining := func() time.Duration {
		if dl, ok := buildCtx.Deadline(); ok {
			if d := time.Until(dl); d > 0 {
				return d
			}
		}
		return time.Millisecond
	}

	if err := os.MkdirAll(bridgeDir, 0o750); err != nil {
		return "", fmt.Errorf("create %s: %w", bridgeDir, err)
	}
	if err := os.WriteFile(filepath.Join(bridgeDir, javaBridgeEntryName), []byte(javaBridgeEntrySource), 0o640); err != nil {
		return "", fmt.Errorf("write entry: %w", err)
	}

	if !dirExists(filepath.Join(bridgeDir, "node_modules", javaBridgePackage)) {
		res, err := runner(buildCtx, ToolExecRequest{
			Binary:  pmPath,
			Args:    []string{"install", javaBridgePackage},
			WorkDir: bridgeDir,
			Timeout: remaining(),
		})
		if err != nil {
			return "", fmt.Errorf("frida-pm install %s: %w", javaBridgePackage, err)
		}
		if res.ExitCode != 0 || res.TimedOut {
			return "", fmt.Errorf("frida-pm install %s exited %d: %s", javaBridgePackage, res.ExitCode, firstLine(res.Stderr, res.Stdout))
		}
	}

	// Compile to a temp name and rename, so a half-written bundle is never
	// picked up by lookupJavaBridgeBundle in a later request.
	tmpName := javaBridgeBundleName + ".tmp"
	tmpPath := filepath.Join(bridgeDir, tmpName)
	_ = os.Remove(tmpPath)
	res, err := runner(buildCtx, ToolExecRequest{
		Binary:  compilePath,
		Args:    []string{javaBridgeEntryName, "-B", "iife", "-S", "-c", "-o", tmpName},
		WorkDir: bridgeDir,
		Timeout: remaining(),
	})
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("frida-compile: %w", err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("frida-compile exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout))
	}
	if !usableJavaBridgeBundle(tmpPath) {
		_ = os.Remove(tmpPath)
		return "", errors.New("frida-compile produced no usable bundle (missing, empty or > 10 MiB)")
	}
	if head, err := readFileHead(tmpPath, 8); err == nil && strings.HasPrefix(string(head), "📦") {
		_ = os.Remove(tmpPath)
		return "", errors.New("frida-compile emitted an ESM 📦 bundle instead of iife; upgrade frida-tools (needs -B iife)")
	}
	if err := os.Rename(tmpPath, bundle); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("install bundle: %w", err)
	}
	return bundle, nil
}

func readFileHead(p string, n int) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	m, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:m], nil
}

// ---------- App PID Resolution & Launch ----------

func (s *Server) resolveOrLaunchPackagePID(ctx context.Context, adbPath, deviceID, pkg string, launchIfStopped bool) (int, error, int) {
	if pid := s.findPackagePID(ctx, adbPath, deviceID, pkg); pid > 0 {
		return pid, nil, http.StatusOK
	}
	if !launchIfStopped {
		return 0, fmt.Errorf("package %s is not running on %s (set launch_if_stopped=true to start it)", pkg, deviceID), http.StatusConflict
	}

	res, err := s.adbShell(ctx, adbPath, deviceID, 10*time.Second,
		"monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
	if err != nil {
		return 0, fmt.Errorf("launch %s on %s failed: %w", pkg, deviceID, err), http.StatusBadGateway
	}
	out := combinedOutput(res)
	if strings.Contains(out, "No activities found") || strings.Contains(out, "monkey aborted") {
		return 0, fmt.Errorf("cannot launch %s on %s: not installed or no LAUNCHER activity (%s)", pkg, deviceID, firstLine(out)), http.StatusUnprocessableEntity
	}
	if res.ExitCode != 0 {
		return 0, fmt.Errorf("launch %s on %s exited %d: %s", pkg, deviceID, res.ExitCode, firstLine(res.Stderr, res.Stdout)), http.StatusBadGateway
	}

	deadline := time.Now().Add(fridaLaunchPollTimeout)
	for {
		if pid := s.findPackagePID(ctx, adbPath, deviceID, pkg); pid > 0 {
			return pid, nil, http.StatusOK
		}
		if time.Now().After(deadline) {
			break
		}
		wait := fridaLaunchPollInterval
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err(), http.StatusGatewayTimeout
		case <-time.After(wait):
		}
	}
	return 0, fmt.Errorf("package %s launched on %s but PID did not appear within %s", pkg, deviceID, fridaLaunchPollTimeout), http.StatusGatewayTimeout
}

func (s *Server) findPackagePID(ctx context.Context, adbPath, deviceID, pkg string) int {
	if res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "pidof", pkg); err == nil && res.ExitCode == 0 {
		if pid := parseFirstPID(res.Stdout); pid > 0 {
			return pid
		}
	}
	procs := s.deviceProcesses(ctx, adbPath, deviceID)
	if pid, ok := processPID(procs, pkg); ok && pid > 0 {
		return pid
	}
	return 0
}

// ---------- Strict Target Validation & Partial-Degrade ----------

var nonHookableNodePrefixes = []string{
	"dex:", "entry:", "sink:", "manifest:", "module:",
	"ui:", "app:", "pkg:", "class:", "branch:", "bb:",
}

var nonAndroidTraceLangs = map[string]bool{
	"objc":      true,
	"swift":     true,
	"dart":      true,
	"csharp":    true,
	"js":        true,
	"pe_native": true,
}

func hasControlOrNUL(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// hasTraceInjection detects security redlines (quotes, backticks, backslashes,
// shell/JS metacharacters, or semicolons outside valid Dalvik descriptors).
func hasTraceInjection(s string, allowDalvikSemicolon bool) bool {
	if hasControlOrNUL(s) {
		return true
	}
	if strings.ContainsAny(s, "'\"`\\{}|&") || strings.Contains(s, "$(") {
		return true
	}
	if strings.ContainsRune(s, ';') {
		if !allowDalvikSemicolon {
			return true
		}
		// Semicolons are ONLY allowed as terminators of Dalvik type descriptors L...;
		stripped := reDalvikDescInline.ReplaceAllString(s, "")
		if strings.ContainsRune(stripped, ';') {
			return true
		}
	}
	return false
}

func isDalvikDescriptor(raw string) bool {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "java:")
	return reDalvikDescriptor.MatchString(s)
}

func isNativeLibName(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || isDalvikDescriptor(s) {
		return false
	}
	s = strings.TrimPrefix(s, "native:")
	s = strings.TrimPrefix(s, "jni:")
	if strings.Contains(s, "/") {
		s = filepath.Base(s)
	}
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".dylib") || strings.HasSuffix(lower, ".dll") || strings.Contains(lower, ".so.") {
		return reNativeModuleName.MatchString(s) && !strings.Contains(s, "..")
	}
	return false
}

func hasNativeLibSignal(nodeID, name, pkg string) bool {
	if isNativeLibName(pkg) {
		return true
	}
	if strings.HasPrefix(nodeID, "native:") || strings.HasPrefix(nodeID, "jni:") {
		rest := strings.TrimPrefix(strings.TrimPrefix(nodeID, "native:"), "jni:")
		modPart, _, _ := strings.Cut(rest, "!")
		if isNativeLibName(modPart) {
			return true
		}
	}
	if modPart, _, ok := strings.Cut(name, "!"); ok && isNativeLibName(modPart) {
		return true
	}
	return false
}

func hasStrongJavaSignal(nodeID, name, pkg string) bool {
	if strings.HasPrefix(nodeID, "java:") || strings.Contains(nodeID, "->") || strings.Contains(name, "->") {
		return true
	}
	if isDalvikDescriptor(nodeID) || isDalvikDescriptor(name) || isDalvikDescriptor(pkg) {
		return true
	}
	return false
}

func hasStrongNativeSignal(nodeID, name, pkg string) bool {
	if hasNativeLibSignal(nodeID, name, pkg) {
		return true
	}
	if strings.HasPrefix(name, "Java_") || name == "JNI_OnLoad" {
		return true
	}
	if _, sym, ok := strings.Cut(name, "!"); ok {
		sym = strings.TrimSpace(sym)
		if strings.HasPrefix(sym, "Java_") || sym == "JNI_OnLoad" {
			return true
		}
	}
	if strings.HasPrefix(nodeID, "native:") || strings.HasPrefix(nodeID, "jni:") {
		rest := strings.TrimPrefix(strings.TrimPrefix(nodeID, "native:"), "jni:")
		if _, tail, ok := strings.Cut(rest, "!"); ok {
			tail = strings.TrimSpace(tail)
			if strings.HasPrefix(tail, "Java_") || tail == "JNI_OnLoad" {
				return true
			}
		}
	}
	return false
}

func isNonHookableNode(nodeID, name string) (bool, string) {
	for _, pfx := range nonHookableNodePrefixes {
		if strings.HasPrefix(nodeID, pfx) {
			return true, fmt.Sprintf("container/non-hookable node prefix %q", pfx)
		}
	}
	if name == "<clinit>" || strings.Contains(nodeID, "-><clinit>(") || strings.HasSuffix(nodeID, "-><clinit>") {
		return true, "static initializer <clinit> is not hookable"
	}
	if name == ".init_array" || strings.HasSuffix(nodeID, "!.init_array") {
		return true, "ELF .init_array section is not hookable"
	}
	return false, ""
}

// sanitizeTraceTargets validates targets with security redlines (returning fatalErr -> HTTP 400)
// and partial-degrade for dirty/non-hookable nodes (returned in skipped + warnings).
func sanitizeTraceTargets(targets []FridaTraceTarget) (valid []sanitizedTraceTarget, skipped []SkippedTraceTarget, warnings []string, fatalErr error) {
	valid = make([]sanitizedTraceTarget, 0, len(targets))
	addSkip := func(idx int, t FridaTraceTarget, reason string) {
		skipped = append(skipped, SkippedTraceTarget{
			Index:  idx,
			NodeID: strings.TrimSpace(t.NodeID),
			Name:   strings.TrimSpace(t.Name),
			Lang:   strings.TrimSpace(t.Lang),
			Reason: reason,
		})
		if len(warnings) < 24 {
			label := firstNonEmpty(strings.TrimSpace(t.NodeID), strings.TrimSpace(t.Name), fmt.Sprintf("targets[%d]", idx))
			warnings = append(warnings, fmt.Sprintf("skipped target %s: %s", label, reason))
		}
	}

	for i, t := range targets {
		nodeID := strings.TrimSpace(t.NodeID)
		name := strings.TrimSpace(t.Name)
		lang := strings.ToLower(strings.TrimSpace(t.Lang))
		pkg := strings.TrimSpace(t.Pkg)
		addr := strings.TrimSpace(t.Addr)

		// 1. Security redlines -> HTTP 400.
		if hasTraceInjection(nodeID, true) || !reTraceNodeID.MatchString(nodeID) {
			return nil, nil, nil, fmt.Errorf("targets[%d]: invalid or unsafe node_id %q", i, nodeID)
		}
		if hasTraceInjection(name, true) {
			return nil, nil, nil, fmt.Errorf("targets[%d]: unsafe characters in name %q", i, name)
		}
		if hasTraceInjection(pkg, true) {
			return nil, nil, nil, fmt.Errorf("targets[%d]: unsafe characters in pkg %q", i, pkg)
		}
		if hasTraceInjection(lang, false) {
			return nil, nil, nil, fmt.Errorf("targets[%d]: unsafe characters in lang %q", i, t.Lang)
		}
		if hasTraceInjection(addr, false) {
			return nil, nil, nil, fmt.Errorf("targets[%d]: unsafe characters in addr %q", i, addr)
		}

		// 2. Container / non-hookable nodes -> skip cleanly.
		if skip, reason := isNonHookableNode(nodeID, name); skip {
			addSkip(i, t, reason)
			continue
		}
		if name == "" && addr == "" && nodeID == "" {
			addSkip(i, t, "empty target (name, addr, and node_id all empty)")
			continue
		}

		// 3. Non-Android languages -> skip cleanly.
		if lang != "" && lang != "java" && lang != "kotlin" && lang != "native" {
			if nonAndroidTraceLangs[lang] {
				addSkip(i, t, fmt.Sprintf("non-Android language %q skipped", t.Lang))
			} else {
				addSkip(i, t, fmt.Sprintf("unsupported language %q skipped", t.Lang))
			}
			continue
		}

		// 4. Feature-first Java vs Native classifier.
		// Explicit C JNI export symbols (Java_* / JNI_OnLoad) are always native.
		// Otherwise strong Java/Dalvik signals win FIRST even if addr != "" or
		// lang == "native" (unless a valid native library .so/.dylib/.dll signal is present).
		nativeLibSig := hasNativeLibSignal(nodeID, name, pkg)
		strongJava := hasStrongJavaSignal(nodeID, name, pkg)
		strongNative := hasStrongNativeSignal(nodeID, name, pkg)
		explicitNativeJNISym := strings.HasPrefix(name, "Java_") || name == "JNI_OnLoad"

		var resolvedLang string
		switch {
		case explicitNativeJNISym:
			resolvedLang = "native"
		case strongJava && !nativeLibSig:
			resolvedLang = "java"
		case strongNative:
			resolvedLang = "native"
		case lang == "java" || lang == "kotlin":
			resolvedLang = "java"
		case lang == "native":
			resolvedLang = "native"
		case addr != "":
			resolvedLang = "native"
		default:
			resolvedLang = "java"
		}

		// Validate addr when present.
		if addr != "" && !reHexAddr.MatchString(addr) {
			if resolvedLang == "java" {
				// Java targets don't need native hex addr; ignore non-hex addr noise.
				addr = ""
			} else {
				addSkip(i, t, fmt.Sprintf("invalid hex addr %q", addr))
				continue
			}
		}

		// Extract hex offset from native:<mod>!0x<addr> when addr was omitted.
		if resolvedLang == "native" && addr == "" && (strings.HasPrefix(nodeID, "native:") || strings.HasPrefix(nodeID, "jni:")) {
			rest := strings.TrimPrefix(strings.TrimPrefix(nodeID, "native:"), "jni:")
			if _, tail, ok := strings.Cut(rest, "!"); ok && reHexAddr.MatchString(tail) {
				addr = tail
			}
		}

		st := sanitizedTraceTarget{
			NodeID: nodeID,
			Name:   name,
			Lang:   resolvedLang,
			Addr:   addr,
		}
		if resolvedLang == "java" {
			cls, method, err := parseJavaTarget(nodeID, name, pkg)
			if err != nil {
				addSkip(i, t, err.Error())
				continue
			}
			st.Class = cls
			st.Method = method
			if st.Name == "" {
				if method != "" {
					st.Name = cls + "." + method
				} else {
					st.Name = cls
				}
			}
		} else {
			mod, sym, err := parseNativeTarget(nodeID, name, pkg, addr)
			if err != nil {
				addSkip(i, t, err.Error())
				continue
			}
			st.Module = mod
			st.Symbol = sym
			if st.Name == "" {
				if mod != "" && addr != "" {
					st.Name = mod + "!" + addr
				} else {
					st.Name = firstNonEmpty(sym, addr)
				}
			}
		}
		valid = append(valid, st)
	}
	return valid, skipped, warnings, nil
}

func normalizeDalvikClass(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "java:")
	if reDalvikDescriptor.MatchString(s) {
		s = strings.ReplaceAll(s[1:len(s)-1], "/", ".")
	}
	return s
}

func stripMethodSignature(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '('); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func parseJavaTarget(nodeID, name, pkg string) (className, methodName string, err error) {
	if name == "" && nodeID == "" {
		return "", "", errors.New("java target name is required")
	}
	// First check if nodeID itself carries a rich Dalvik or java: class+method identifier.
	if strings.Contains(nodeID, "->") && !strings.ContainsAny(name, "()'\"`") {
		c, m, _ := strings.Cut(nodeID, "->")
		className = normalizeDalvikClass(c)
		methodName = stripMethodSignature(m)
	} else if strings.HasPrefix(nodeID, "java:") && !strings.ContainsAny(name, "()'\"`") {
		rest := strings.TrimPrefix(nodeID, "java:")
		if isDalvikDescriptor(rest) {
			className = normalizeDalvikClass(rest)
			if name != "" && !strings.ContainsAny(name, ".;/") && name != nodeID {
				methodName = stripMethodSignature(name)
			}
		} else if idx := strings.LastIndex(rest, "."); idx > 0 {
			className = strings.TrimSpace(rest[:idx])
			methodName = stripMethodSignature(rest[idx+1:])
		}
	}

	if className == "" {
		if strings.Contains(name, "->") {
			c, m, _ := strings.Cut(name, "->")
			className, methodName = normalizeDalvikClass(c), stripMethodSignature(m)
		} else if strings.Contains(name, "#") {
			c, m, _ := strings.Cut(name, "#")
			className, methodName = normalizeDalvikClass(c), stripMethodSignature(m)
		} else if isDalvikDescriptor(name) {
			className = normalizeDalvikClass(name)
			methodName = ""
		} else if !strings.Contains(name, ".") {
			if pkg == "" {
				return "", "", fmt.Errorf("java target %q requires class name in name or pkg", name)
			}
			className, methodName = normalizeDalvikClass(pkg), stripMethodSignature(name)
		} else {
			normPkg := normalizeDalvikClass(pkg)
			if normPkg != "" && !strings.HasPrefix(name, normPkg+".") && strings.Count(name, ".") == 1 {
				// e.g. pkg="com.example", name="MainActivity.onCreate"
				c, m, _ := strings.Cut(name, ".")
				className, methodName = normPkg+"."+c, stripMethodSignature(m)
			} else if normPkg != "" && strings.HasPrefix(name, normPkg+".") && !strings.Contains(strings.TrimPrefix(name, normPkg+"."), ".") {
				// e.g. pkg="com.example", name="com.example.MainActivity" (class only)
				className = name
				methodName = ""
			} else {
				idx := strings.LastIndex(name, ".")
				className = normalizeDalvikClass(name[:idx])
				methodName = stripMethodSignature(name[idx+1:])
			}
		}
	}

	if !reJavaClassName.MatchString(className) || strings.Contains(className, "..") {
		return "", "", fmt.Errorf("invalid java class name %q", className)
	}
	if methodName != "" {
		if !reJavaMethodName.MatchString(methodName) {
			return "", "", fmt.Errorf("invalid java method name %q", methodName)
		}
		if methodName == "<init>" {
			methodName = "$init"
		}
	}
	return className, methodName, nil
}

func isJavaLikeModule(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "java:") || isDalvikDescriptor(s) || strings.Contains(s, "->") || strings.Contains(s, ";") {
		return true
	}
	if isNativeLibName(s) {
		return false
	}
	// Dotted Java class/package name without a native library extension (e.g. com.example.Foo).
	return reJavaDottedNoLib.MatchString(s)
}

func parseNativeTarget(nodeID, name, pkg, addr string) (moduleName, symbolName string, err error) {
	// Reject Dalvik descriptors or Java identifiers masquerading as native targets
	// BEFORE filepath.Base or ':' splitting can turn "Lx/e;" into "e;".
	if isDalvikDescriptor(name) || strings.HasPrefix(name, "java:") || strings.Contains(name, "->") {
		return "", "", fmt.Errorf("java/dalvik target %q cannot be parsed as native", name)
	}

	moduleName = strings.TrimSpace(pkg)
	if isJavaLikeModule(moduleName) {
		// If pkg is a Java class/descriptor (e.g. JNI bridge node with Java_ symbol),
		// clear moduleName rather than turning it into a broken module like "e;".
		moduleName = ""
	}

	if (strings.HasPrefix(nodeID, "native:") || strings.HasPrefix(nodeID, "jni:")) && strings.Contains(nodeID, "!") && !strings.ContainsAny(name, "()'\"`") {
		rest := strings.TrimPrefix(strings.TrimPrefix(nodeID, "native:"), "jni:")
		m, s, _ := strings.Cut(rest, "!")
		if m = strings.TrimSpace(m); m != "" && !isJavaLikeModule(m) {
			moduleName = m
		}
		if s != "" && !strings.HasPrefix(strings.ToLower(s), "0x") {
			if plus := strings.IndexByte(s, '+'); plus > 0 {
				s = s[:plus]
			}
			symbolName = strings.TrimSpace(s)
		}
	}
	if symbolName == "" {
		if strings.Contains(name, "!") {
			m, s, _ := strings.Cut(name, "!")
			m = strings.TrimSpace(m)
			if isJavaLikeModule(m) {
				return "", "", fmt.Errorf("invalid native module name %q", m)
			}
			moduleName = m
			symbolName = strings.TrimSpace(s)
		} else if strings.Contains(name, ":") && !strings.HasPrefix(name, "java:") && !strings.Contains(name, "::") {
			m, s, _ := strings.Cut(name, ":")
			m = strings.TrimSpace(m)
			if isNativeLibName(m) {
				moduleName = m
				symbolName = strings.TrimSpace(s)
			} else {
				return "", "", fmt.Errorf("invalid native module name %q", m)
			}
		} else {
			symbolName = name
		}
	}
	if plus := strings.IndexByte(symbolName, '+'); plus > 0 {
		symbolName = strings.TrimSpace(symbolName[:plus])
	}
	// Strip leading "native:"/"jni:" namespace or directory path ONLY after Dalvik/Java rejection.
	moduleName = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(moduleName), "native:"), "jni:")
	if isJavaLikeModule(moduleName) {
		return "", "", fmt.Errorf("invalid native module name %q", moduleName)
	}
	if strings.Contains(moduleName, "/") {
		moduleName = filepath.Base(moduleName)
	}

	if moduleName != "" {
		if !reNativeModuleName.MatchString(moduleName) || strings.Contains(moduleName, "..") {
			return "", "", fmt.Errorf("invalid native module name %q", moduleName)
		}
	}
	if symbolName != "" {
		if !reNativeSymbolName.MatchString(symbolName) || strings.Contains(symbolName, "..") {
			return "", "", fmt.Errorf("invalid native symbol name %q", symbolName)
		}
	}
	if symbolName == "" && (moduleName == "" || addr == "") {
		return "", "", errors.New("native target requires symbol name or module+addr")
	}
	return moduleName, symbolName, nil
}

func parseFridaTraceOutput(stdout string) (fridaTraceScriptOutput, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return fridaTraceScriptOutput{}, errors.New("empty trace output")
	}
	var out fridaTraceScriptOutput
	if err := json.Unmarshal([]byte(trimmed), &out); err == nil {
		return out, nil
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			if err := json.Unmarshal([]byte(line), &out); err == nil {
				return out, nil
			}
		}
	}
	return fridaTraceScriptOutput{}, errors.New("trace output did not contain valid JSON")
}

func nonNilHits(hits []FridaTraceHit) []FridaTraceHit {
	if hits == nil {
		return []FridaTraceHit{}
	}
	out := make([]FridaTraceHit, len(hits))
	for i, h := range hits {
		if len(h.CallerCounts) > 0 {
			cleaned := make(map[string]int, len(h.CallerCounts))
			totalSamples := 0
			for caller, cnt := range h.CallerCounts {
				k := strings.TrimSpace(caller)
				if k == "" || cnt <= 0 {
					continue
				}
				cleaned[k] += cnt
				totalSamples += cnt
			}
			if len(cleaned) == 0 {
				h.CallerCounts = nil
			} else {
				h.CallerCounts = cleaned
				if h.SampleCount < totalSamples {
					h.SampleCount = totalSamples
				}
			}
		} else {
			h.CallerCounts = nil
		}
		h.BacktraceConfidence = strings.ToLower(strings.TrimSpace(h.BacktraceConfidence))
		out[i] = h
	}
	return out
}

func normalizeJNIRegistrations(regs []FridaJNIRegistration) []FridaJNIRegistration {
	if len(regs) == 0 {
		return nil
	}
	out := make([]FridaJNIRegistration, 0, len(regs))
	for _, r := range regs {
		r.JavaClass = strings.ReplaceAll(strings.TrimSpace(r.JavaClass), "/", ".")
		r.MethodName = strings.TrimSpace(r.MethodName)
		r.Signature = strings.TrimSpace(r.Signature)
		r.Module = strings.TrimSpace(r.Module)
		r.RVA = strings.TrimSpace(r.RVA)
		r.FnPtr = strings.TrimSpace(r.FnPtr)
		if r.JavaNodeID == "" && r.JavaClass != "" && r.MethodName != "" {
			r.JavaNodeID = "java:" + r.JavaClass + "." + r.MethodName
		}
		if r.NativeNodeID == "" {
			if r.Module != "" && r.RVA != "" {
				r.NativeNodeID = "native:" + r.Module + "!" + r.RVA
			} else if r.Module != "" && r.FnPtr != "" {
				r.NativeNodeID = "native:" + r.Module + "!" + r.FnPtr
			} else if r.FnPtr != "" {
				r.NativeNodeID = "native:" + r.FnPtr
			}
		}
		out = append(out, r)
	}
	return out
}

// ---------- Controlled Python + Frida Read-Only Scripts ----------

// fridaConnectivityPythonScript checks that host Frida can reach device_id.
const fridaConnectivityPythonScript = `
import sys, frida
dev_id = sys.argv[1]
dev = None
try:
    dev = frida.get_device(dev_id, timeout=4)
except Exception:
    for d in frida.enumerate_devices():
        if d.id == dev_id:
            dev = d
            break
if dev is None:
    sys.exit(2)
dev.enumerate_processes()
print("ok")
`

// fridaTracePythonScript reads a validated JSON trace config from stdin,
// attaches to the target PID in strictly read-only mode (never mutating
// arguments or return values), collects hit counts over duration_sec, detaches
// cleanly, and emits a single JSON summary line on stdout.
const fridaTracePythonScript = `
import json, os, sys, time
import frida

AGENT_JS = r"""
'use strict';

var hitMap = {};
var warnings = [];
var hookedCount = 0;
var javaHookedCount = 0;
var javaBridgeReady = false;
var hookedNativeAddrs = {};
var captureBacktrace = false;
var jniRegistrations = [];
var jniRegSeen = {};
var MAX_JNI_REG_PER_CALL = 64;
var MAX_JNI_REG_TOTAL = 256;
var MAX_BACKTRACE_SAMPLES_PER_KEY = 64;
var MAX_CALLER_BUCKETS_PER_KEY = 32;

function pushWarn(msg) {
  if (warnings.length < 24) {
    warnings.push(String(msg).slice(0, 160));
  }
}

function redactSummary(raw) {
  if (raw === undefined) return '';
  if (raw === null) return 'null';
  var s = String(raw).replace(/[\r\n\t]+/g, ' ').trim();
  if (s.length > 96) s = s.slice(0, 93) + '...';
  s = s.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[redacted]');
  s = s.replace(/([A-Za-z0-9+/]{32,}={0,2})/g, '[redacted]');
  return s;
}

// Java values are summarized as type (+ length) only: strings and arrays can
// carry tokens/PII, and reading them must never call back into app code
// beyond trivial length accessors.
function describeJavaValue(v) {
  if (v === undefined) return '';
  if (v === null) return 'null';
  if (typeof v === 'string') return 'String(len=' + v.length + ')';
  if (typeof v === 'number' || typeof v === 'boolean') return typeof v;
  var cls = '';
  try { cls = v.$className || ''; } catch (e) {}
  if (cls === 'java.lang.String') {
    try { return 'String(len=' + v.length() + ')'; } catch (e) { return 'String'; }
  }
  try {
    if (typeof v.length === 'number') {
      return (cls || 'array') + '[len=' + v.length + ']';
    }
  } catch (e) {}
  return cls || typeof v;
}

function formatJavaArgs(args) {
  if (!args || args.length === 0) return '';
  var parts = [];
  var n = Math.min(args.length, 4);
  for (var i = 0; i < n; i++) {
    try {
      parts.push(describeJavaValue(args[i]));
    } catch (e) {
      parts.push('<arg>');
    }
  }
  if (args.length > n) parts.push('+' + (args.length - n));
  return redactSummary(parts.join(', '));
}

function formatJavaVal(v) {
  try {
    return redactSummary(describeJavaValue(v));
  } catch (e) {
    return '<val>';
  }
}

function shouldSampleBacktrace(key) {
  if (!captureBacktrace) return false;
  var existing = hitMap[key];
  if (!existing) return true;
  return (existing.sample_count || 0) < MAX_BACKTRACE_SAMPLES_PER_KEY;
}

function recordHit(key, nodeId, name, sampleArgs, sampleRet, btInfo) {
  var entry = hitMap[key];
  if (!entry) {
    entry = {
      node_id: nodeId || '',
      name: name || key,
      hit_count: 0,
      sample_count: 0,
      caller_counts: {},
      backtrace_confidence: '',
      sample_args: '',
      sample_ret: ''
    };
    hitMap[key] = entry;
  }
  entry.hit_count += 1;
  if (!entry.sample_args && sampleArgs) {
    entry.sample_args = sampleArgs;
  }
  if (!entry.sample_ret && sampleRet) {
    entry.sample_ret = sampleRet;
  }
  if (btInfo) {
    var callerKey = btInfo.caller_id || btInfo.caller_addr || '';
    var hasFrames = btInfo.stack_frames && btInfo.stack_frames.length > 0;
    if (callerKey || hasFrames) {
      entry.sample_count = (entry.sample_count || 0) + 1;
    }
    if (callerKey) {
      if (Object.prototype.hasOwnProperty.call(entry.caller_counts, callerKey)) {
        entry.caller_counts[callerKey] += 1;
      } else if (Object.keys(entry.caller_counts).length < MAX_CALLER_BUCKETS_PER_KEY) {
        entry.caller_counts[callerKey] = 1;
      }
      if (!entry.caller_id) {
        entry.caller_id = btInfo.caller_id || callerKey;
      }
    }
    if (!entry.caller_addr && btInfo.caller_addr) {
      entry.caller_addr = btInfo.caller_addr;
    }
    if (btInfo.confidence) {
      if (!entry.backtrace_confidence || (entry.backtrace_confidence === 'exact' && btInfo.confidence === 'fuzzy')) {
        entry.backtrace_confidence = btInfo.confidence;
      }
    }
    if ((!entry.stack_frames || entry.stack_frames.length === 0) && hasFrames) {
      entry.stack_frames = btInfo.stack_frames;
    }
  }
}

function captureNativeBacktrace(ctx) {
  if (!captureBacktrace || !ctx) return null;
  try {
    var bt = [];
    var confidence = 'fuzzy';
    try {
      if (typeof Backtracer !== 'undefined' && Backtracer.ACCURATE) {
        bt = Thread.backtrace(ctx, Backtracer.ACCURATE).slice(0, 6);
        if (bt && bt.length > 0) {
          confidence = 'exact';
        }
      }
    } catch (ae) {
      bt = [];
    }
    if (!bt || bt.length === 0) {
      bt = Thread.backtrace(ctx, Backtracer.FUZZY).slice(0, 6);
      confidence = 'fuzzy';
    }
    var frames = [];
    var callerId = '';
    var callerAddr = '';
    for (var i = 0; i < bt.length; i++) {
      var addr = bt[i];
      if (!addr || addr.isNull()) continue;
      var label = addr.toString();
      try {
        var sym = DebugSymbol.fromAddress(addr);
        if (sym && sym.moduleName) {
          var mod = Process.findModuleByName(sym.moduleName);
          if (mod && mod.base) {
            label = sym.moduleName + '+0x' + addr.sub(mod.base).toString(16);
          } else if (sym.name) {
            label = sym.moduleName + '!' + sym.name;
          } else {
            label = sym.moduleName + '@' + addr.toString();
          }
        }
      } catch (e) {}
      frames.push(label);
      if (!callerAddr) {
        callerAddr = addr.toString();
        callerId = label;
      }
    }
    return {caller_id: callerId, caller_addr: callerAddr, stack_frames: frames, confidence: confidence};
  } catch (e) {
    return null;
  }
}

function captureJavaBacktrace() {
  if (!captureBacktrace || !javaBridgeReady) return null;
  try {
    var Exc = Java.use('java.lang.Exception');
    var st = Exc.$new().getStackTrace();
    var frames = [];
    var cap = Math.min(st.length, 6);
    for (var i = 0; i < cap; i++) {
      var el = st[i];
      if (!el) continue;
      var cls = el.getClassName ? el.getClassName() : '';
      var mth = el.getMethodName ? el.getMethodName() : '';
      var ln = el.getLineNumber ? el.getLineNumber() : -1;
      frames.push(cls + '.' + mth + (ln >= 0 ? ':' + ln : ''));
    }
    var caller = frames.length > 1 ? frames[1] : (frames.length > 0 ? frames[0] : '');
    return {caller_id: caller, caller_addr: '', stack_frames: frames, confidence: 'exact'};
  } catch (e) {
    return null;
  }
}

function recordRet(key, sampleRet) {
  var entry = hitMap[key];
  if (entry && !entry.sample_ret && sampleRet) {
    entry.sample_ret = sampleRet;
  }
}

function hookJavaMethod(cls, methodName, key, nodeId, displayName) {
  var member = cls[methodName];
  if (!member || !member.overloads) {
    return 0;
  }
  var count = 0;
  var overloads = member.overloads;
  var maxOv = Math.min(overloads.length, 16);
  for (var i = 0; i < maxOv; i++) {
    (function(ov) {
      try {
        // Read-only: arguments and return value pass through untouched, and
        // bookkeeping failures can never change what the app observes.
        ov.implementation = function() {
          try {
            var btInfo = null;
            if (shouldSampleBacktrace(key)) {
              btInfo = captureJavaBacktrace();
            }
            recordHit(key, nodeId, displayName, formatJavaArgs(arguments), '', btInfo);
          } catch (e) {}
          var ret = ov.apply(this, arguments);
          try { recordRet(key, formatJavaVal(ret)); } catch (e) {}
          return ret;
        };
        count += 1;
      } catch (e) {
        pushWarn('java hook ' + displayName + ': ' + e.message);
      }
    })(overloads[i]);
  }
  return count;
}

function findExportCompat(modName, symName) {
  if (!symName) return null;
  if (modName) {
    try {
      var m = Process.findModuleByName(modName);
      if (m && typeof m.findExportByName === 'function') {
        var p = m.findExportByName(symName);
        if (p && !p.isNull()) return p;
      }
    } catch (e) {}
  }
  try {
    if (typeof Module.findGlobalExportByName === 'function') {
      var gp = Module.findGlobalExportByName(symName);
      if (gp && !gp.isNull()) return gp;
    }
  } catch (e) {}
  try {
    if (typeof Module.findExportByName === 'function') {
      var lp = Module.findExportByName(modName || null, symName);
      if (lp && !lp.isNull()) return lp;
    }
  } catch (e) {}
  return null;
}

function attachNativePointer(addrPtr, key, nodeId, displayName) {
  if (!addrPtr || addrPtr.isNull()) return false;
  var addrKey = addrPtr.toString();
  if (hookedNativeAddrs[addrKey]) {
    hookedNativeAddrs[addrKey].push({key: key, node_id: nodeId, name: displayName});
    return true;
  }
  var listeners = [{key: key, node_id: nodeId, name: displayName}];
  hookedNativeAddrs[addrKey] = listeners;
  Interceptor.attach(addrPtr, {
    onEnter: function(args) {
      var summary = '';
      try {
        summary = 'a0=' + args[0] + ', a1=' + args[1];
      } catch (e) {}
      var btInfo = null;
      if (captureBacktrace) {
        var needBT = false;
        for (var j = 0; j < listeners.length; j++) {
          if (shouldSampleBacktrace(listeners[j].key)) { needBT = true; break; }
        }
        if (needBT) {
          btInfo = captureNativeBacktrace(this.context);
        }
      }
      this._listeners = listeners;
      for (var i = 0; i < listeners.length; i++) {
        var l = listeners[i];
        recordHit(l.key, l.node_id, l.name, redactSummary(summary), '', btInfo);
      }
    },
    onLeave: function(retval) {
      var retSummary = '';
      try {
        retSummary = retval ? retval.toString() : '';
      } catch (e) {}
      var ls = this._listeners || [];
      for (var i = 0; i < ls.length; i++) {
        recordRet(ls[i].key, redactSummary(retSummary));
      }
    }
  });
  hookedCount += 1;
  return true;
}

function installRegisterNativesObserver() {
  try {
    var artMod = Process.findModuleByName('libart.so');
    if (!artMod) {
      pushWarn('register_natives: libart.so not loaded');
      return;
    }
    var syms = [];
    if (typeof artMod.enumerateSymbols === 'function') {
      syms = artMod.enumerateSymbols();
    } else if (typeof Module.enumerateSymbols === 'function') {
      syms = Module.enumerateSymbols('libart.so');
    }
    var targetSym = null;
    for (var i = 0; i < syms.length; i++) {
      var s = syms[i];
      if (!s || !s.name || !s.address || s.address.isNull()) continue;
      if (s.name.indexOf('RegisterNatives') !== -1 &&
          s.name.indexOf('CheckJNI') === -1 &&
          s.name.indexOf('Unregister') === -1) {
        targetSym = s;
        break;
      }
    }
    if (!targetSym) {
      pushWarn('register_natives: RegisterNatives symbol not found in libart.so');
      return;
    }
    var ptrSize = Process.pointerSize;
    Interceptor.attach(targetSym.address, {
      onEnter: function(args) {
        try {
          if (jniRegistrations.length >= MAX_JNI_REG_TOTAL) return;
          var methodsPtr = args[2];
          if (!methodsPtr || methodsPtr.isNull()) return;
          var nMethods = args[3].toInt32();
          if (nMethods <= 0) return;
          var count = Math.min(nMethods, MAX_JNI_REG_PER_CALL);
          var javaClass = '';
          try {
            if (typeof Java !== 'undefined' && Java.vm && typeof Java.vm.tryGetEnv === 'function') {
              var env = Java.vm.tryGetEnv();
              if (env && typeof env.getClassName === 'function') {
                javaClass = String(env.getClassName(args[1]) || '').replace(/\//g, '.');
              }
            }
          } catch (ce) {}
          for (var idx = 0; idx < count && jniRegistrations.length < MAX_JNI_REG_TOTAL; idx++) {
            try {
              var entryPtr = methodsPtr.add(idx * ptrSize * 3);
              var namePtr = entryPtr.readPointer();
              var sigPtr = entryPtr.add(ptrSize).readPointer();
              var fnPtr = entryPtr.add(ptrSize * 2).readPointer();
              var mName = (!namePtr.isNull()) ? (namePtr.readUtf8String() || '') : '';
              var sig = (!sigPtr.isNull()) ? (sigPtr.readUtf8String() || '') : '';
              if (!mName) continue;
              var fnHex = fnPtr ? fnPtr.toString() : '';
              var modName = '';
              var rva = '';
              if (fnPtr && !fnPtr.isNull()) {
                var fnMod = Process.findModuleByAddress(fnPtr);
                if (fnMod) {
                  modName = fnMod.name || '';
                  if (fnMod.base) {
                    rva = '0x' + fnPtr.sub(fnMod.base).toString(16);
                  }
                }
              }
              var dedupKey = javaClass + '|' + mName + '|' + sig + '|' + fnHex;
              if (jniRegSeen[dedupKey]) continue;
              jniRegSeen[dedupKey] = true;
              var jNode = javaClass ? ('java:' + javaClass + '.' + mName) : '';
              var nNode = modName ? ('native:' + modName + '!' + (rva || fnHex)) : ('native:' + fnHex);
              jniRegistrations.push({
                java_class: javaClass,
                method_name: mName,
                signature: sig,
                module: modName,
                rva: rva,
                fn_ptr: fnHex,
                java_node_id: jNode,
                native_node_id: nNode
              });
            } catch (ie) {}
          }
        } catch (e) {}
      }
    });
    hookedCount += 1;
  } catch (e) {
    pushWarn('register_natives observer: ' + e.message);
  }
}

rpc.exports = {
  init: function(cfg) {
    var targets = cfg.targets || [];
    var pkg = cfg.package || '';
    captureBacktrace = !!cfg.capture_backtrace;

    var hasJavaTargets = false;
    for (var q = 0; q < targets.length; q++) {
      if (targets[q].lang === 'java') { hasJavaTargets = true; break; }
    }

    // 1. Java targets + lightweight lifecycle observer scoped to target package.
    //    Frida 16 provides Java built-in; Frida 17 needs the frida-java-bridge
    //    bundle prepended by the Python loader.
    var javaPresent = (typeof Java !== 'undefined');
    try { javaBridgeReady = javaPresent && !!Java.available; } catch (e) { javaBridgeReady = false; }
    if (!javaPresent && hasJavaTargets) {
      pushWarn('Java bridge not loaded (Frida 17 needs frida-java-bridge; set REVLAB_FRIDA_JAVA_BRIDGE); java targets skipped');
    } else if (javaPresent && !javaBridgeReady && hasJavaTargets) {
      pushWarn('Java runtime not available in target process; java targets skipped');
    }
    if (javaBridgeReady) {
      try {
        Java.perform(function() {
          for (var i = 0; i < targets.length; i++) {
            var t = targets[i];
            if (t.lang !== 'java') continue;
            var key = t.node_id || t.name || (t.class + '.' + t.method);
            var displayName = t.name || (t.method ? (t.class + '.' + t.method) : t.class);
            try {
              var cls = Java.use(t.class);
              if (t.method) {
                var n = hookJavaMethod(cls, t.method, key, t.node_id, displayName);
                hookedCount += n;
                javaHookedCount += n;
                if (n === 0) {
                  pushWarn('java method not found: ' + displayName);
                }
              } else {
                var declared = cls.class.getDeclaredMethods();
                var cap = Math.min(declared.length, 12);
                var seen = {};
                for (var j = 0; j < cap; j++) {
                  var mName = declared[j].getName();
                  if (seen[mName] || mName.indexOf('$') === 0) continue;
                  seen[mName] = true;
                  var dn = hookJavaMethod(cls, mName, key + '.' + mName, t.node_id, t.class + '.' + mName);
                  hookedCount += dn;
                  javaHookedCount += dn;
                }
              }
            } catch (e) {
              pushWarn('java target ' + displayName + ': ' + e.message);
            }
          }

          // Baseline read-only Activity lifecycle observer for the target package.
          try {
            var Activity = Java.use('android.app.Activity');
            var onResumeOv = Activity.onResume.overload();
            onResumeOv.implementation = function() {
              try {
                var clsName = this.getClass().getName();
                if (!pkg || clsName.indexOf(pkg) === 0) {
                  var name = clsName + '.onResume';
                  recordHit('lifecycle:' + name, '', name, clsName, '');
                }
              } catch (e) {}
              return onResumeOv.apply(this, arguments);
            };
            hookedCount += 1;
            javaHookedCount += 1;
          } catch (e) {
            pushWarn('activity lifecycle observer: ' + e.message);
          }
        });
      } catch (e) {
        pushWarn('Java.perform failed: ' + e.message);
      }
    }

    // 2. Native targets (explicit module/export or module+offset; Frida 16 & 17 compatible).
    for (var k = 0; k < targets.length; k++) {
      var nt = targets[k];
      if (nt.lang !== 'native') continue;
      var nKey = nt.node_id || nt.name || ((nt.module || '') + '!' + (nt.symbol || nt.addr || ''));
      var nName = nt.name || ((nt.module || '') + '!' + (nt.symbol || nt.addr || ''));
      try {
        var targetPtr = null;
        if (nt.symbol) {
          targetPtr = findExportCompat(nt.module || null, nt.symbol);
        }
        if ((!targetPtr || targetPtr.isNull()) && nt.module && nt.addr) {
          var mod = Process.findModuleByName(nt.module);
          if (mod) {
            targetPtr = mod.base.add(ptr(nt.addr));
          }
        }
        if (targetPtr && !targetPtr.isNull()) {
          attachNativePointer(targetPtr, nKey, nt.node_id, nName);
        } else {
          pushWarn('native target not resolved: ' + nName);
        }
      } catch (e) {
        pushWarn('native target ' + nName + ': ' + e.message);
      }
    }

    // 3. Lightweight libc baseline observers (Frida 16 & 17 compatible: openat, __system_property_get, connect).
    try {
      var openatPtr = findExportCompat('libc.so', 'openat');
      if (openatPtr && !openatPtr.isNull() && !hookedNativeAddrs[openatPtr.toString()]) {
        hookedNativeAddrs[openatPtr.toString()] = [{key: 'libc:openat', node_id: '', name: 'libc.so!openat'}];
        Interceptor.attach(openatPtr, {
          onEnter: function(args) {
            try {
              if (!args[1].isNull()) {
                var p = args[1].readUtf8String();
                if (p && ((pkg && p.indexOf(pkg) !== -1) || p.indexOf('.so') !== -1 || p.indexOf('/data/') === 0 || p.indexOf('/proc/') === 0)) {
                  recordHit('libc:openat', '', 'libc.so!openat', redactSummary(p), '');
                }
              }
            } catch (e) {}
          }
        });
        hookedCount += 1;
      }
    } catch (e) {
      pushWarn('libc openat observer: ' + e.message);
    }

    try {
      var propPtr = findExportCompat('libc.so', '__system_property_get');
      if (propPtr && !propPtr.isNull() && !hookedNativeAddrs[propPtr.toString()]) {
        hookedNativeAddrs[propPtr.toString()] = [{key: 'libc:__system_property_get', node_id: '', name: 'libc.so!__system_property_get'}];
        Interceptor.attach(propPtr, {
          onEnter: function(args) {
            try {
              if (!args[0].isNull()) {
                var prop = args[0].readUtf8String();
                if (prop) {
                  recordHit('libc:__system_property_get', '', 'libc.so!__system_property_get', redactSummary(prop), '');
                }
              }
            } catch (e) {}
          }
        });
        hookedCount += 1;
      }
    } catch (e) {
      pushWarn('libc prop observer: ' + e.message);
    }

    try {
      var connPtr = findExportCompat('libc.so', 'connect');
      if (connPtr && !connPtr.isNull() && !hookedNativeAddrs[connPtr.toString()]) {
        hookedNativeAddrs[connPtr.toString()] = [{key: 'libc:connect', node_id: '', name: 'libc.so!connect'}];
        Interceptor.attach(connPtr, {
          onEnter: function(args) {
            try {
              recordHit('libc:connect', '', 'libc.so!connect', 'fd=' + args[0].toInt32(), '');
            } catch (e) {}
          }
        });
        hookedCount += 1;
      }
    } catch (e) {
      pushWarn('libc connect observer: ' + e.message);
    }

    if (cfg.capture_register_natives) {
      installRegisterNativesObserver();
    }

    return {hooked_count: hookedCount, java_hooked_count: javaHookedCount, java_bridge_ready: javaBridgeReady, warnings: warnings};
  },

  snapshot: function() {
    var list = [];
    var keys = Object.keys(hitMap);
    for (var i = 0; i < keys.length; i++) {
      var item = hitMap[keys[i]];
      if (item && item.hit_count > 0) {
        var outItem = {
          node_id: item.node_id,
          name: item.name,
          hit_count: item.hit_count,
          sample_args: item.sample_args,
          sample_ret: item.sample_ret
        };
        if (item.sample_count > 0) outItem.sample_count = item.sample_count;
        if (item.caller_counts && Object.keys(item.caller_counts).length > 0) {
          outItem.caller_counts = item.caller_counts;
        }
        if (item.backtrace_confidence) outItem.backtrace_confidence = item.backtrace_confidence;
        if (item.caller_id) outItem.caller_id = item.caller_id;
        if (item.caller_addr) outItem.caller_addr = item.caller_addr;
        if (item.stack_frames && item.stack_frames.length > 0) outItem.stack_frames = item.stack_frames;
        list.push(outItem);
      }
    }
    list.sort(function(a, b) {
      if (b.hit_count !== a.hit_count) return b.hit_count - a.hit_count;
      return a.name < b.name ? -1 : (a.name > b.name ? 1 : 0);
    });
    return {
      hooked_count: hookedCount,
      java_hooked_count: javaHookedCount,
      java_bridge_ready: javaBridgeReady,
      hits: list,
      jni_registrations: jniRegistrations,
      warnings: warnings
    };
  }
};
"""

JAVA_BRIDGE_MAX_BYTES = 10 * 1024 * 1024
JAVA_BRIDGE_FIRST_MAJOR = 17

def frida_major():
    try:
        return int(str(frida.__version__).split(".", 1)[0])
    except Exception:
        return 0

def load_java_bridge(path, warnings):
    """Return frida-java-bridge iife source to prepend to AGENT_JS, or None.

    Frida 16 ships Java in its runtime, so the bundle is skipped there to avoid
    shadowing the built-in. Frida 17 ESM bundles (first line is the package
    marker) cannot be concatenated with a plain script: the agent silently
    never runs, so they are rejected with a rebuild hint instead.
    """
    if not path:
        return None
    if frida_major() < JAVA_BRIDGE_FIRST_MAJOR:
        return None
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        warnings.append(f"frida-java-bridge unreadable: {exc}")
        return None
    if size <= 0 or size > JAVA_BRIDGE_MAX_BYTES:
        warnings.append(f"frida-java-bridge bundle size {size} outside 1..{JAVA_BRIDGE_MAX_BYTES} bytes; java hooks skipped")
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            src = fh.read()
    except Exception as exc:
        warnings.append(f"frida-java-bridge unreadable: {exc}")
        return None
    if src.lstrip("\ufeff").startswith("\U0001F4E6"):
        warnings.append("frida-java-bridge bundle is ESM (frida-compile default); rebuild with: frida-compile _entry.js -B iife -S -c -o frida-java-bridge.bundle.js")
        return None
    return src

def resolve_device(dev_id):
    try:
        return frida.get_device(dev_id, timeout=5)
    except Exception:
        pass
    for d in frida.enumerate_devices():
        if d.id == dev_id:
            return d
    raise RuntimeError(f"frida device {dev_id!r} not found")

def main():
    cfg = json.loads(sys.stdin.read())
    dev_id = cfg["device_id"]
    pid = int(cfg["pid"])
    duration_sec = int(cfg["duration_sec"])

    host_warnings = []
    bridge_src = load_java_bridge(cfg.get("java_bridge_path") or "", host_warnings)

    session = None
    script = None
    try:
        dev = resolve_device(dev_id)
        session = dev.attach(pid)
        if bridge_src is not None:
            # The ";" guards against a bundle that ends without a terminator.
            try:
                script = session.create_script(bridge_src + "\n;\n" + AGENT_JS)
                script.load()
            except Exception as exc:
                host_warnings.append(f"frida-java-bridge failed to load, retrying without Java bridge: {str(exc)[:120]}")
                if script is not None:
                    try:
                        script.unload()
                    except Exception:
                        pass
                script = None
        if script is None:
            script = session.create_script(AGENT_JS)
            script.load()
        script.exports_sync.init(cfg)
        time.sleep(duration_sec)
        snap = script.exports_sync.snapshot()
        out = {
            "ok": True,
            "hooked_count": int(snap.get("hooked_count", 0)),
            "java_hooked_count": int(snap.get("java_hooked_count", 0)),
            "java_bridge_ready": bool(snap.get("java_bridge_ready", False)),
            "hits": snap.get("hits", []),
            "jni_registrations": snap.get("jni_registrations", []),
            "warnings": host_warnings + list(snap.get("warnings", [])),
        }
        print(json.dumps(out, ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc), "hits": [], "warnings": host_warnings}, ensure_ascii=False))
        sys.exit(1)
    finally:
        if script is not None:
            try:
                script.unload()
            except Exception:
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass

if __name__ == "__main__":
    main()
`
