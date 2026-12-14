package hostd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxBoundaryCodeBytes = 16 << 20 // 16 MiB cap on emulated code slice
	maxBoundaryInputs    = 32
	maxBoundarySteps     = 200000
	maxBoundaryTimeoutMs = 20000
)

// EmulateBoundaryRequest is the body of POST /v1/emulate/boundary.
type EmulateBoundaryRequest struct {
	Arch        string           `json:"arch,omitempty"`
	ABI         string           `json:"abi,omitempty"`
	AddressMode string           `json:"address_mode,omitempty"`
	CodeHex     string           `json:"code_hex,omitempty"`
	TaskID      string           `json:"task_id,omitempty"`
	RelPath     string           `json:"rel_path,omitempty"`
	EntryAddr   string           `json:"entry_addr,omitempty"`
	StopOffset  string           `json:"stop_offset,omitempty"`
	Inputs      []map[string]any `json:"inputs,omitempty"`
	LibcStubs   map[string]any   `json:"libc_stubs,omitempty"`
	MaxSteps    int              `json:"max_steps,omitempty"`
	TimeoutMs   int              `json:"timeout_ms,omitempty"`
}

// EmulateBoundaryCase captures one input vector execution outcome.
type EmulateBoundaryCase struct {
	Input           map[string]any   `json:"input"`
	Registers       map[string]int64 `json:"registers,omitempty"`
	ReturnReg       string           `json:"return_reg,omitempty"`
	ReturnValue     int64            `json:"return_value"`
	PC              string           `json:"pc,omitempty"`
	Steps           int              `json:"steps"`
	Fault           bool             `json:"fault"`
	Error           string           `json:"error,omitempty"`
	FaultDiagnostic map[string]any   `json:"fault_diagnostic,omitempty"`
	LibcCalls       []map[string]any `json:"libc_calls,omitempty"`
}

// EmulateBoundaryResponse is returned by POST /v1/emulate/boundary.
type EmulateBoundaryResponse struct {
	ExecutionPlane      string                `json:"execution_plane"`
	OK                  bool                  `json:"ok"`
	Arch                string                `json:"arch"`
	CodeSize            int                   `json:"code_size"`
	EntryOffset         string                `json:"entry_offset,omitempty"`
	ResolvedAddressMode string                `json:"resolved_address_mode,omitempty"`
	CrashDetected       bool                  `json:"crash_detected"`
	Cases               []EmulateBoundaryCase `json:"cases"`
	DurationMs          int64                 `json:"duration_ms"`
	ErrorCode           string                `json:"error_code,omitempty"`
	Error               string                `json:"error,omitempty"`
	Details             map[string]any        `json:"details,omitempty"`
}

func normalizeUnicornArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "arm64", "aarch64", "arm64-v8a", "arm64e":
		return "arm64", nil
	case "arm", "armeabi", "armeabi-v7a", "armv7", "arm32":
		return "arm", nil
	case "thumb", "thumb2", "thumbv7", "arm-thumb":
		return "thumb", nil
	case "x86_64", "amd64", "x64":
		return "x86_64", nil
	case "x86", "i386", "i686", "x86_32":
		return "x86", nil
	case "mips", "mipsbe", "mips32", "mips32be":
		return "mips", nil
	case "mipsel", "mipsle", "mips32el", "mips32le":
		return "mipsel", nil
	default:
		return "", fmt.Errorf("unsupported arch %q (want arm64, arm, thumb, x86_64, x86, mips, or mipsel)", raw)
	}
}

func normalizeUnicornABI(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto", nil
	case "sysv", "unix", "linux", "darwin", "posix":
		return "sysv", nil
	case "win64", "windows", "ms", "msvc":
		return "win64", nil
	default:
		return "", fmt.Errorf("unsupported abi %q (want auto, sysv, or win64)", raw)
	}
}

func normalizeUnicornAddressMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto", nil
	case "va", "rva", "file_offset":
		return strings.ToLower(strings.TrimSpace(raw)), nil
	default:
		return "", fmt.Errorf("unsupported address_mode %q (want auto, va, rva, or file_offset)", raw)
	}
}

func (s *Server) resolveUnicornPython() string {
	snap := s.Snapshot()
	if snap.PythonPath != "" && snap.PythonModules["unicorn"] {
		return snap.PythonPath
	}
	if p := strings.TrimSpace(snap.ToolPaths["unicorn"]); p != "" {
		return p
	}
	return ""
}

// handleEmulateBoundary implements POST /v1/emulate/boundary for bounded
// read-only offline Unicorn boundary verification.
func (s *Server) handleEmulateBoundary(w http.ResponseWriter, r *http.Request) {
	var req EmulateBoundaryRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes*2); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	arch, err := normalizeUnicornArch(req.Arch)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	abi, err := normalizeUnicornABI(req.ABI)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	addressMode, err := normalizeUnicornAddressMode(req.AddressMode)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	entryAddr := strings.TrimSpace(req.EntryAddr)
	if entryAddr != "" && !reNonNegOffset.MatchString(entryAddr) {
		writeJSONError(w, http.StatusBadRequest, "invalid entry_addr: expected non-negative hex or decimal integer")
		return
	}
	stopOffset := strings.TrimSpace(req.StopOffset)
	if stopOffset != "" && !reNonNegOffset.MatchString(stopOffset) {
		writeJSONError(w, http.StatusBadRequest, "invalid stop_offset: expected non-negative hex or decimal integer")
		return
	}

	codeHex := strings.TrimSpace(req.CodeHex)
	codeHex = strings.ReplaceAll(codeHex, " ", "")
	codeHex = strings.ReplaceAll(codeHex, "\n", "")
	codeHex = strings.ReplaceAll(codeHex, "\r", "")
	codeHex = strings.TrimPrefix(strings.TrimPrefix(codeHex, "0x"), "0X")

	if codeHex == "" && req.TaskID != "" && req.RelPath != "" {
		full, err := s.resolveTaskArtifact(req.TaskID, req.RelPath)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		info, err := os.Stat(full)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "stat artifact: "+err.Error())
			return
		}
		if info.Size() > maxBoundaryCodeBytes {
			writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("binary exceeds %d MiB emulation limit", maxBoundaryCodeBytes>>20))
			return
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "read artifact: "+err.Error())
			return
		}
		codeHex = hex.EncodeToString(raw)
	}

	if codeHex == "" {
		writeJSONError(w, http.StatusBadRequest, "code_hex (or task_id + rel_path) is required")
		return
	}
	if len(codeHex)/2 > maxBoundaryCodeBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("code_hex exceeds %d MiB limit", maxBoundaryCodeBytes>>20))
		return
	}
	if _, err := hex.DecodeString(codeHex); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid code_hex: "+err.Error())
		return
	}

	if len(req.Inputs) > maxBoundaryInputs {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("inputs exceeds maximum of %d vectors", maxBoundaryInputs))
		return
	}

	maxSteps := req.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 10000
	}
	if maxSteps > maxBoundarySteps {
		maxSteps = maxBoundarySteps
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs > maxBoundaryTimeoutMs {
		timeoutMs = maxBoundaryTimeoutMs
	}

	pyPath := s.resolveUnicornPython()
	if pyPath == "" {
		writeJSON(w, http.StatusServiceUnavailable, EmulateBoundaryResponse{
			ExecutionPlane: "emulated",
			OK:             false,
			Arch:           arch,
			Cases:          []EmulateBoundaryCase{},
			Error:          "host Python with unicorn module not detected; install unicorn in host Python or set REVLAB_PYTHON",
		})
		return
	}

	tmpDir, err := os.MkdirTemp("", "revlab-unicorn-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create temp dir: "+err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	scriptPath := filepath.Join(tmpDir, "unicorn_runner.py")
	if err := os.WriteFile(scriptPath, []byte(embeddedUnicornRunnerScript), 0o600); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "write embedded unicorn runner: "+err.Error())
		return
	}

	inputs := req.Inputs
	if len(inputs) == 0 {
		inputs = []map[string]any{{}}
	}
	payloadMap := map[string]any{
		"arch":         arch,
		"abi":          abi,
		"address_mode": addressMode,
		"code_hex":     codeHex,
		"entry_addr":   entryAddr,
		"stop_offset":  stopOffset,
		"inputs":       inputs,
		"max_steps":    maxSteps,
		"timeout_ms":   timeoutMs,
	}
	if len(req.LibcStubs) > 0 {
		payloadMap["libc_stubs"] = req.LibcStubs
	}
	stdinPayload, err := json.Marshal(payloadMap)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal boundary payload: "+err.Error())
		return
	}

	execTimeout := time.Duration(timeoutMs)*time.Millisecond*time.Duration(min(len(inputs), 4)) + 10*time.Second
	if execTimeout > 30*time.Second {
		execTimeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), execTimeout+5*time.Second)
	defer cancel()

	start := time.Now()
	res, runErr := s.runTool(ctx, ToolExecRequest{
		Binary:  pyPath,
		Args:    []string{scriptPath, "--boundary-stdin"},
		Stdin:   stdinPayload,
		Timeout: execTimeout,
	})
	durMs := time.Since(start).Milliseconds()

	if runErr != nil {
		status := http.StatusBadGateway
		if errors.Is(runErr, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		writeJSON(w, status, EmulateBoundaryResponse{
			ExecutionPlane: "emulated",
			OK:             false,
			Arch:           arch,
			CodeSize:       len(codeHex) / 2,
			Cases:          []EmulateBoundaryCase{},
			DurationMs:     durMs,
			Error:          fmt.Sprintf("unicorn boundary execution failed: %v (%s)", runErr, firstLine(res.Stderr, res.Stdout)),
		})
		return
	}
	if res.ExitCode != 0 {
		var structured struct {
			OK        bool           `json:"ok"`
			ErrorCode string         `json:"error_code"`
			Error     string         `json:"error"`
			Details   map[string]any `json:"details"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &structured); err == nil && structured.Error != "" {
			status := http.StatusBadGateway
			switch structured.ErrorCode {
			case "ARCH_MISMATCH", "ENDIAN_MISMATCH", "ABI_MISMATCH", "INVALID_ADDRESS_MODE", "ADDRESS_RESOLUTION_ERROR", "VALIDATION_ERROR":
				status = http.StatusBadRequest
			}
			writeJSON(w, status, EmulateBoundaryResponse{
				ExecutionPlane: "emulated",
				OK:             false,
				Arch:           arch,
				CodeSize:       len(codeHex) / 2,
				Cases:          []EmulateBoundaryCase{},
				DurationMs:     durMs,
				ErrorCode:      structured.ErrorCode,
				Error:          structured.Error,
				Details:        structured.Details,
			})
			return
		}
		writeJSON(w, http.StatusBadGateway, EmulateBoundaryResponse{
			ExecutionPlane: "emulated",
			OK:             false,
			Arch:           arch,
			CodeSize:       len(codeHex) / 2,
			Cases:          []EmulateBoundaryCase{},
			DurationMs:     durMs,
			Error:          fmt.Sprintf("unicorn runner exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout)),
		})
		return
	}

	var parsed EmulateBoundaryResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &parsed); err != nil {
		writeJSON(w, http.StatusBadGateway, EmulateBoundaryResponse{
			ExecutionPlane: "emulated",
			OK:             false,
			Arch:           arch,
			CodeSize:       len(codeHex) / 2,
			Cases:          []EmulateBoundaryCase{},
			DurationMs:     durMs,
			Error:          "parse unicorn output JSON: " + err.Error(),
		})
		return
	}
	if parsed.Cases == nil {
		parsed.Cases = []EmulateBoundaryCase{}
	}
	parsed.ExecutionPlane = "emulated"
	parsed.DurationMs = durMs
	writeJSON(w, http.StatusOK, parsed)
}
