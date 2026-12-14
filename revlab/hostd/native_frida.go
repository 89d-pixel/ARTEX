package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type NativeProcessIdentity struct {
	PID             int    `json:"pid"`
	Path            string `json:"path"`
	SHA256          string `json:"sha256"`
	Started         string `json:"started"`
	ProcessInstance string `json:"process_instance"`
}

type NativeFridaTraceRequest struct {
	PID              int                `json:"pid"`
	Targets          []FridaTraceTarget `json:"targets"`
	DurationSec      int                `json:"duration_sec"`
	CaptureBacktrace bool               `json:"capture_backtrace,omitempty"`
}

type NativeFridaTraceResult struct {
	OK               bool                   `json:"ok"`
	DeviceID         string                 `json:"device_id"`
	PID              int                    `json:"pid"`
	Package          string                 `json:"package"`
	ProcessSHA256    string                 `json:"process_sha256"`
	ProcessInstance  string                 `json:"process_instance"`
	DurationMs       int64                  `json:"duration_ms"`
	HookedCount      int                    `json:"hooked_count"`
	Hits             []FridaTraceHit        `json:"hits"`
	JNIRegistrations []FridaJNIRegistration `json:"jni_registrations,omitempty"`
	SkippedTargets   []SkippedTraceTarget   `json:"skipped_targets,omitempty"`
	Warnings         []string               `json:"warnings,omitempty"`
	Error            string                 `json:"error,omitempty"`
}

func (s *Server) nativeProcessIdentity(ctx context.Context, pid int) (NativeProcessIdentity, error) {
	var out NativeProcessIdentity
	if pid < 2 {
		return out, errors.New("invalid native process")
	}
	ps, err := exec.LookPath("ps")
	if err != nil {
		return out, err
	}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: ps, Args: []string{"-p", strconv.Itoa(pid), "-o", "args=,lstart="}, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 {
		return out, errors.New("native process unavailable")
	}
	line := strings.TrimSpace(res.Stdout)
	if line == "" {
		return out, errors.New("native process unavailable")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return out, errors.New("native process unavailable")
	}
	path := fields[0]
	if !strings.HasPrefix(path, "/") {
		absolute, absErr := filepath.Abs(path)
		if absErr != nil {
			return out, errors.New("native executable path unavailable")
		}
		path = absolute
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return out, errors.New("native executable is not a regular file")
	}
	digest, err := hashFileSHA256(path)
	if err != nil {
		return out, err
	}
	started := strings.TrimSpace(strings.TrimPrefix(line, path))
	return NativeProcessIdentity{PID: pid, Path: path, SHA256: digest, Started: started, ProcessInstance: runtimeexp.JSONSHA([]any{pid, path, digest, started})}, nil
}

func (s *Server) handleNativeFridaTrace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q NativeFridaTraceRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil || dec.Decode(new(any)) != io.EOF {
		writeJSONError(w, 400, "invalid native trace request")
		return
	}
	if q.DurationSec < minFridaTraceSec || q.DurationSec > maxFridaTraceSec || len(q.Targets) == 0 || len(q.Targets) > maxFridaTraceTargets {
		writeJSONError(w, 400, "invalid native trace duration or targets")
		return
	}
	identity, err := s.nativeProcessIdentity(r.Context(), q.PID)
	if err != nil {
		writeJSONError(w, 409, err.Error())
		return
	}
	targets, skipped, warnings, err := sanitizeTraceTargets(q.Targets)
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	if len(targets) == 0 {
		writeJSONError(w, 422, "no hookable native targets")
		return
	}
	pyPath := s.resolveFridaPython()
	if pyPath == "" {
		writeJSONError(w, 503, "host Python with frida module not detected")
		return
	}
	payload := fridaTracePayload{DeviceID: "local", Package: filepath.Base(identity.Path), PID: q.PID, DurationSec: q.DurationSec, Targets: targets, CaptureBacktrace: q.CaptureBacktrace}
	body, _ := json.Marshal(payload)
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(q.DurationSec+45)*time.Second)
	defer cancel()
	res, err := s.runTool(ctx, ToolExecRequest{Binary: pyPath, Args: []string{"-c", fridaTracePythonScript}, Stdin: body, Timeout: time.Duration(q.DurationSec+30) * time.Second})
	if errors.Is(err, exec.ErrWaitDelay) && len(res.Stdout) > 0 {
		err = nil
		res.ExitCode = 0
	}
	result := NativeFridaTraceResult{DeviceID: "local", PID: q.PID, Package: filepath.Base(identity.Path), ProcessSHA256: identity.SHA256, ProcessInstance: identity.ProcessInstance, DurationMs: time.Since(start).Milliseconds(), SkippedTargets: skipped, Warnings: warnings}
	if err != nil {
		result.Error = err.Error()
		writeJSON(w, 502, result)
		return
	}
	parsed, parseErr := parseFridaTraceOutput(res.Stdout)
	if parseErr != nil || !parsed.OK || res.ExitCode != 0 {
		result.Error = parsed.Error
		if result.Error == "" && parseErr != nil {
			result.Error = parseErr.Error()
		}
		if result.Error == "" {
			result.Error = fmt.Sprintf("frida exited %d", res.ExitCode)
		}
		writeJSON(w, 502, result)
		return
	}
	result.OK = true
	result.HookedCount = parsed.HookedCount
	result.Hits = nonNilHits(parsed.Hits)
	result.JNIRegistrations = normalizeJNIRegistrations(parsed.JNIRegistrations)
	result.Warnings = mergeTraceWarnings(result.Warnings, parsed.Warnings)
	writeJSON(w, 200, result)
}

type NativeProcessActionRequest struct {
	PID    int    `json:"pid"`
	Action string `json:"action"`
}

type NativeProcessActionResult struct {
	OK       bool                  `json:"ok"`
	Action   string                `json:"action"`
	Previous NativeProcessIdentity `json:"previous"`
	Current  NativeProcessIdentity `json:"current"`
}

func (s *Server) handleNativeProcessAction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q NativeProcessActionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil || dec.Decode(new(any)) != io.EOF || (q.Action != "stop" && q.Action != "restart") {
		writeJSONError(w, 400, "invalid native process action")
		return
	}
	previous, err := s.nativeProcessIdentity(r.Context(), q.PID)
	if err != nil {
		writeJSONError(w, 409, err.Error())
		return
	}
	killPath, err := exec.LookPath("kill")
	if err != nil {
		writeJSONError(w, 500, "kill unavailable")
		return
	}
	res, err := s.runTool(r.Context(), ToolExecRequest{Binary: killPath, Args: []string{"-TERM", strconv.Itoa(q.PID)}, Timeout: 5 * time.Second})
	if err != nil || res.ExitCode != 0 {
		writeJSONError(w, 502, "cannot stop native process")
		return
	}
	for range 40 {
		if _, err := s.nativeProcessIdentity(r.Context(), q.PID); err != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := s.nativeProcessIdentity(r.Context(), q.PID); err == nil {
		writeJSONError(w, 409, "native process did not stop")
		return
	}
	result := NativeProcessActionResult{Action: q.Action, Previous: previous}
	if q.Action == "restart" {
		if info, err := os.Lstat(previous.Path); err != nil || !info.Mode().IsRegular() {
			writeJSONError(w, 409, "native executable changed")
			return
		}
		if digest, err := hashFileSHA256(previous.Path); err != nil || digest != previous.SHA256 {
			writeJSONError(w, 409, "native executable changed")
			return
		}
		cmd := exec.CommandContext(context.Background(), previous.Path)
		configureProcessTree(cmd)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			log.Printf("[revlab] native process restart failed: %v", err)
			writeJSONError(w, 502, "cannot restart native process")
			return
		}
		newPID := cmd.Process.Pid
		_ = cmd.Process.Release()
		time.Sleep(100 * time.Millisecond)
		current, err := s.nativeProcessIdentity(r.Context(), newPID)
		if err != nil {
			writeJSONError(w, 502, "restarted process identity unavailable")
			return
		}
		result.Current = current
	}
	result.OK = true
	writeJSON(w, 200, result)
}
