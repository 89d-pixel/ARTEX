package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

const FridaStdoutLimit = 16 << 10
const FridaStderrLimit = 4 << 10

type FridaRunRequest struct {
	Kind               string                      `json:"kind,omitempty"`
	Target             runtimeexp.Target           `json:"target,omitempty"`
	Value              json.RawMessage             `json:"value,omitempty"`
	RegisteredScriptID string                      `json:"registered_script_id,omitempty"`
	ExecutionID        string                      `json:"execution_id"`
	ExperimentID       string                      `json:"experiment_id"`
	TaskID             string                      `json:"task_id"`
	Package            string                      `json:"package"`
	Mode               string                      `json:"mode,omitempty"`
	ProcessIdentity    RuntimeProcessIdentity      `json:"process_identity"`
	Installation       RuntimeInstallationIdentity `json:"installation"`
	ScriptRelPath      string                      `json:"script_rel_path"`
	ScriptSHA256       string                      `json:"script_sha256"`
	TimeoutSec         *int                        `json:"timeout_sec,omitempty"`
	ApprovedSpecSHA256 string                      `json:"approved_spec_sha256"`
	FixtureManifestID  string                      `json:"fixture_manifest_id"`
}
type FridaRunResult struct {
	SchemaVersion     int                    `json:"schema_version"`
	ExecutionID       string                 `json:"execution_id"`
	ExperimentID      string                 `json:"experiment_id"`
	DeviceID          string                 `json:"device_id"`
	Package           string                 `json:"package"`
	State             string                 `json:"state"`
	StartedAt         time.Time              `json:"started_at"`
	FinishedAt        *time.Time             `json:"finished_at,omitempty"`
	DurationMs        int64                  `json:"duration_ms"`
	PreparationMs     int64                  `json:"preparation_ms"`
	ExitCode          *int                   `json:"exit_code"`
	TimedOut          bool                   `json:"timed_out"`
	TerminationReason string                 `json:"termination_reason"`
	Stdout            string                 `json:"stdout"`
	Stderr            string                 `json:"stderr"`
	StdoutBytes       int64                  `json:"stdout_bytes"`
	StderrBytes       int64                  `json:"stderr_bytes"`
	StdoutTruncated   bool                   `json:"stdout_truncated"`
	StderrTruncated   bool                   `json:"stderr_truncated"`
	ScriptSHA256      string                 `json:"script_sha256"`
	ProcessIdentity   RuntimeProcessIdentity `json:"process_identity"`
	DetachStatus      string                 `json:"detach_status"`
	HostEpoch         string                 `json:"host_epoch"`
	Error             string                 `json:"error,omitempty"`
	FridaStarted      bool                   `json:"frida_started"`
	FridaServerPID    int                    `json:"frida_server_pid"`
	EventNo           int64                  `json:"event_no"`
}

func boundedUTF8(s string, limit int) string {
	if limit > 0 && len(s) > limit {
		s = s[:limit]
	}
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
func boundToolResult(r ToolExecResult, q ToolExecRequest) ToolExecResult {
	if q.StdoutLimit > 0 {
		if r.StdoutBytes == 0 {
			r.StdoutBytes = int64(len(r.Stdout))
		}
		r.StdoutTruncated = r.StdoutTruncated || len(r.Stdout) > q.StdoutLimit
		r.Stdout = boundedUTF8(r.Stdout, q.StdoutLimit)
	}
	if q.StderrLimit > 0 {
		if r.StderrBytes == 0 {
			r.StderrBytes = int64(len(r.Stderr))
		}
		r.StderrTruncated = r.StderrTruncated || len(r.Stderr) > q.StderrLimit
		r.Stderr = boundedUTF8(r.Stderr, q.StderrLimit)
	}
	r.Truncated = r.Truncated || r.StdoutTruncated || r.StderrTruncated
	return r
}
func fridaWindow(seconds *int) (time.Duration, error) {
	if seconds == nil {
		return 15 * time.Second, nil
	}
	if *seconds < 1 || *seconds > 60 {
		return 0, errors.New("timeout_sec must be an integer from 1 to 60")
	}
	return time.Duration(*seconds) * time.Second, nil
}
func validateFridaRun(q FridaRunRequest, device string) error {
	if validateDeviceID(device) != nil || validateTaskID(q.TaskID) != nil || validatePackageName(q.Package) != nil || !runtimeexp.IDPattern.MatchString(q.ExecutionID) || !runtimeexp.IDPattern.MatchString(q.ExperimentID) {
		return errors.New("invalid execution scope")
	}
	if q.Mode != "" && q.Mode != "attach" {
		return errors.New("only attach is supported")
	}
	if _, err := fridaWindow(q.TimeoutSec); err != nil {
		return err
	}
	if !runtimeexp.DigestPattern.MatchString(q.ScriptSHA256) || q.ProcessIdentity.Package != q.Package || q.ProcessIdentity.PID < 2 || q.ProcessIdentity.ProcessInstance != q.ProcessIdentity.instanceDigest() {
		return errors.New("invalid script or process identity")
	}
	return nil
}
func (s *Server) runtimeIdentity(ctx context.Context, device, pkg string) (RuntimeProcessIdentity, RuntimeInstallationIdentity, error) {
	var identity RuntimeProcessIdentity
	var install RuntimeInstallationIdentity
	adb := s.toolPath("adb")
	if adb == "" {
		return identity, install, errors.New("adb unavailable")
	}
	d := runtimeDevice{s, adb, device, pkg}
	p, err := d.identify(ctx)
	if err != nil {
		return identity, install, err
	}
	pid, _ := strconv.Atoi(p.pid)
	uid, _ := strconv.ParseUint(p.uid, 10, 64)
	identity = RuntimeProcessIdentity{Package: pkg, PID: pid, UID: uid, StartTicks: p.startTicks, BootID: p.bootID, HostEpoch: s.startedAt.Format(time.RFC3339Nano)}
	identity.ProcessInstance = identity.instanceDigest()
	install = RuntimeInstallationIdentity{Package: pkg, BaseAPKPath: p.apk, BaseAPKSHA256: p.apkSHA, Status: "partial", Missing: []string{"version_code", "certificate_sha256", "installation_set_sha256"}}
	// Matching the SHA of the installed signed bytes binds the certificate from
	// the locally trusted, apksigner-verified build manifest to this installation.
	for _, fixture := range s.fridaRuns.fixtures {
		if fixture.Package == pkg && fixture.APK.SHA256 == p.apkSHA {
			dump, e := d.query(ctx, "dumpsys", "package", pkg)
			if e != nil {
				return identity, install, e
			}
			for _, field := range strings.Fields(dump) {
				if strings.HasPrefix(field, "versionCode=") {
					version := strings.TrimPrefix(field, "versionCode=")
					if _, e := strconv.ParseUint(version, 10, 64); e == nil {
						install.VersionCode = version
						break
					}
				}
			}
			if install.VersionCode == "" {
				return identity, install, errors.New("package version unavailable")
			}
			paths, pathErr := d.query(ctx, "pm", "path", pkg)
			if pathErr != nil || len(strings.Split(strings.TrimSpace(paths), "\n")) != 1 {
				return identity, install, errors.New("runtime experiments support a single APK installation only")
			}
			abi, abiErr := d.query(ctx, "getprop", "ro.product.cpu.abi")
			if abiErr != nil || (abi != "arm64-v8a" && abi != "x86_64") {
				return identity, install, errors.New("fixture ABI unavailable")
			}
			install.ABI = abi
			install.CertificateSHA256 = append([]string(nil), fixture.APK.CertificateSHA256...)
			install.Status = "registered_build"
			install.Missing = []string{"installation_set_sha256"}
			break
		}
	}
	return identity, install, nil
}
func (s *Server) fridaScriptBytes(q FridaRunRequest) ([]byte, error) {
	full, err := s.resolveTaskArtifact(q.TaskID, q.ScriptRelPath)
	if err != nil {
		return nil, err
	}
	_ = full // resolveTaskArtifact preserves the legacy path contract.
	d, err := runtimeDir(s.cfg.WorkspaceRoot, path.Join(q.TaskID, path.Dir(q.ScriptRelPath)), false)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	info, err := d.Lstat(path.Base(q.ScriptRelPath))
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("unsafe script file")
	}
	f, err := d.Open(path.Base(q.ScriptRelPath))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(info, st) {
		return nil, errors.New("script is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, runtimeexp.MaxScript+1))
	if err != nil || len(b) > runtimeexp.MaxScript || runtimeexp.SHA(b) != q.ScriptSHA256 {
		return nil, errors.New("script bytes changed or exceed limit")
	}
	return b, nil
}
func (s *Server) runFridaScript(ctx context.Context, device string, q FridaRunRequest, legacy bool, stage func(string) error) FridaRunResult {
	start := time.Now().UTC()
	result := FridaRunResult{SchemaVersion: 1, ExecutionID: q.ExecutionID, ExperimentID: q.ExperimentID, DeviceID: device, Package: q.Package, State: "failed", StartedAt: start, ScriptSHA256: q.ScriptSHA256, ProcessIdentity: q.ProcessIdentity, HostEpoch: s.startedAt.Format(time.RFC3339Nano), DetachStatus: "unknown"}
	finish := func(reason string, err error) FridaRunResult {
		now := time.Now().UTC()
		result.FinishedAt = &now
		result.DurationMs = now.Sub(start).Milliseconds()
		result.TerminationReason = reason
		if err != nil {
			result.Error = err.Error()
		}
		return result
	}
	if err := validateFridaRun(q, device); err != nil {
		return finish("rejected_before_execution", err)
	}
	prep, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	script, err := s.fridaScriptBytes(q)
	if err != nil {
		return finish("rejected_before_execution", err)
	}
	actual, install, err := s.runtimeIdentity(prep, device, q.Package)
	if err != nil || actual != q.ProcessIdentity {
		return finish("identity_changed", errors.New("process identity changed before preparation"))
	}
	if !legacy && runtimeexp.JSONSHA(install) != runtimeexp.JSONSHA(q.Installation) {
		return finish("identity_changed", errors.New("installation changed"))
	}
	bin := s.toolPath("frida")
	if bin == "" {
		return finish("rejected_before_execution", errors.New("frida CLI unavailable"))
	}
	ensure, err := s.ensureFridaServer(prep, device)
	if err != nil || !ensure.OK {
		return finish("preparation_failed", fmt.Errorf("Frida preparation failed: %s", ensure.Error))
	}
	result.FridaStarted, result.FridaServerPID = ensure.Started, ensure.PID
	actual, install, err = s.runtimeIdentity(prep, device, q.Package)
	if err != nil || actual != q.ProcessIdentity || (!legacy && runtimeexp.JSONSHA(install) != runtimeexp.JSONSHA(q.Installation)) {
		return finish("identity_changed", errors.New("identity changed during preparation"))
	}
	if !legacy && q.Target.Kind == "native" {
		if err = s.validateRuntimeNative(prep, device, q); err != nil {
			return finish("native_identity_changed", err)
		}
	}
	if _, err = s.fridaScriptBytes(q); err != nil {
		return finish("script_changed", err)
	}
	// Execute a private copy of the already verified bytes, not a mutable upload
	// pathname. Only this executor owns and removes this temporary script.
	dir, err := os.MkdirTemp(s.cfg.WorkspaceRoot, ".frida-executor-")
	if err != nil {
		return finish("preparation_failed", err)
	}
	defer os.RemoveAll(dir)
	file := path.Join(dir, "script.js")
	if err = os.WriteFile(file, script, 0400); err != nil {
		return finish("preparation_failed", err)
	}
	window, _ := fridaWindow(q.TimeoutSec)
	args := []string{"-D", device, "-p", strconv.Itoa(q.ProcessIdentity.PID)}
	if !legacy && (q.Target.Kind == "java" || q.Kind == "script") && fridaMajorVersion(ensure.HostFridaVersion) >= 17 {
		bridge, warning := resolveOrPrepareJavaBridge(prep, s.cfg, s.runTool, s.Snapshot(), s.resolveFridaPython(), javaBridgeNeed{HostFridaVersion: ensure.HostFridaVersion, HasJavaTargets: true})
		if bridge == "" {
			return finish("preparation_failed", fmt.Errorf("Java bridge unavailable: %s", warning))
		}
		args = append(args, "-l", bridge)
	}
	// Quiet mode otherwise exits immediately after loading the script. Keep the
	// CLI attached until our bounded command context expires or stop cancels it.
	// The command runner, not a second CLI timer, owns the execution deadline.
	args = append(args, "-l", file, "-q", "-t", "inf")
	if err = stage("running"); err != nil {
		return finish("journal_failed_before_execution", err)
	}
	result.PreparationMs = time.Since(start).Milliseconds()
	result.State = "running"
	execution, err := s.runTool(ctx, ToolExecRequest{Binary: bin, Args: args, Timeout: window, StdoutLimit: FridaStdoutLimit, StderrLimit: FridaStderrLimit})
	result.Stdout, result.Stderr, result.StdoutBytes, result.StderrBytes = execution.Stdout, execution.Stderr, execution.StdoutBytes, execution.StderrBytes
	result.StdoutTruncated, result.StderrTruncated = execution.StdoutTruncated, execution.StderrTruncated
	result.ExitCode = &execution.ExitCode
	result.TimedOut = execution.TimedOut || errors.Is(err, context.DeadlineExceeded)
	switch {
	case result.TimedOut:
		result.State = "timed_out"
	case ctx.Err() != nil:
		result.State = "cancelled"
	case err != nil || execution.ExitCode != 0:
		result.State = "failed"
	default:
		result.State = "completed"
	}
	// CLI exit proves executor termination, not target-state restoration.
	result.DetachStatus = "executor_exited"
	return finish(result.State, err)
}

func (s *Server) validateRuntimeNative(ctx context.Context, device string, q FridaRunRequest) error {
	if q.Target.ABI != q.Installation.ABI {
		return errors.New("native ABI differs from installation")
	}
	d := runtimeDevice{s, s.toolPath("adb"), device, q.Package}
	maps, err := d.app(ctx, "cat", fmt.Sprintf("/proc/%d/maps", q.ProcessIdentity.PID))
	if err != nil {
		return err
	}
	candidate := ""
	for _, line := range strings.Split(maps, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 6 || path.Base(fields[5]) != q.Target.Module {
			continue
		}
		file := fields[5]
		if !validRuntimePath(file) || !strings.HasPrefix(file, path.Dir(q.Installation.BaseAPKPath)+"/") {
			return errors.New("native module is outside installation")
		}
		if candidate != "" && candidate != file {
			return errors.New("ambiguous native module")
		}
		candidate = file
	}
	if candidate == "" {
		return errors.New("registered native module is not mapped")
	}
	hash, err := d.app(ctx, "sha256sum", candidate)
	parts := strings.Fields(hash)
	if err != nil || len(parts) != 2 || parts[0] != q.Target.ModuleSHA256 || parts[1] != candidate {
		return errors.New("mapped native module digest changed")
	}
	return nil
}
