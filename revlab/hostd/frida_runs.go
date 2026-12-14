package hostd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type fridaJournal struct {
	Request       FridaRunRequest `json:"request"`
	RequestSHA256 string          `json:"request_sha256"`
	Result        FridaRunResult  `json:"result"`
	Legacy        bool            `json:"legacy"`
	Released      bool            `json:"released"`
}
type fridaRunRegistry struct {
	mu       sync.Mutex
	root     *os.Root
	records  map[string]fridaJournal
	active   map[string]context.CancelFunc
	locks    map[string]string
	fixtures map[string]runtimeexp.Fixture
	closed   bool
	wg       sync.WaitGroup
}
type fridaRunConflict struct {
	ActiveExperimentID string
	Message            string
}

func (e *fridaRunConflict) Error() string    { return e.Message }
func fridaBinding(device, pkg string) string { return device + "\x00" + pkg }
func randomRunID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%s-%x", prefix, b)
}
func (s *Server) initFridaRuns() error {
	r := &s.fridaRuns
	r.records = map[string]fridaJournal{}
	r.active = map[string]context.CancelFunc{}
	r.locks = map[string]string{}
	manifests := s.cfg.RuntimeFixtureManifests
	if manifests == "" {
		manifests = os.Getenv("REVLAB_RUNTIME_FIXTURE_MANIFESTS")
	}
	var err error
	r.fixtures, err = runtimeexp.Load(manifests)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.cfg.WorkspaceRoot, ".frida-runs")
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return errors.New("unsafe Frida journal directory")
	}
	r.root, err = os.OpenRoot(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		f, e := r.root.Open(entry.Name())
		if e != nil {
			return e
		}
		b, e := io.ReadAll(io.LimitReader(f, 512<<10))
		f.Close()
		if e != nil {
			return e
		}
		var rec fridaJournal
		if json.Unmarshal(b, &rec) != nil || entry.Name() != rec.Request.ExecutionID+".json" || validateFridaRun(rec.Request, rec.Result.DeviceID) != nil || rec.RequestSHA256 != runtimeexp.JSONSHA(rec.Request) {
			return errors.New("invalid Frida journal; refusing execution")
		}
		if rec.Result.State == "preparing" || rec.Result.State == "running" || rec.Result.State == "stopping" {
			rec.Result.State = "unknown"
			rec.Result.TerminationReason = "host_restarted"
			rec.Result.DetachStatus = "unknown"
			rec.Result.EventNo++
			if e = r.persist(rec); e != nil {
				return e
			}
		}
		r.records[rec.Request.ExecutionID] = rec
		if !rec.Released {
			key := fridaBinding(rec.Result.DeviceID, rec.Request.Package)
			if r.locks[key] != "" {
				return errors.New("conflicting retained Frida journal locks")
			}
			r.locks[key] = rec.Request.ExecutionID
		}
	}
	return nil
}
func (r *fridaRunRegistry) persist(rec fridaJournal) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	name := rec.Request.ExecutionID + ".json"
	tmp := randomRunID("journal") + ".tmp"
	f, err := r.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		r.root.Remove(tmp)
		return err
	}
	if err = r.root.Rename(tmp, name); err != nil {
		r.root.Remove(tmp)
		return err
	}
	d, err := r.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (s *Server) validateFixtureRun(q FridaRunRequest) error {
	f, ok := s.fridaRuns.fixtures[q.FixtureManifestID]
	if !ok || q.Package != f.Package || q.Installation.BaseAPKSHA256 != f.APK.SHA256 || q.Installation.Status != "registered_build" || !runtimeexp.DigestPattern.MatchString(q.ApprovedSpecSHA256) {
		return errors.New("registered fixture build and approved spec required")
	}
	if q.ScriptRelPath != "revlab/runtime-experiments/"+q.ExperimentID+"/script.js" {
		return errors.New("script outside experiment namespace")
	}
	switch q.Kind {
	case "return_override":
		registered, ok := f.Targets[q.Target.Key]
		if !ok || runtimeexp.JSONSHA(registered) != runtimeexp.JSONSHA(q.Target) {
			return errors.New("target not registered for fixture build")
		}
		script, err := runtimeexp.Script(q.Target, q.Value)
		if err != nil || runtimeexp.SHA(script) != q.ScriptSHA256 {
			return errors.New("script does not match fixed template")
		}
	case "script":
		if f.Scripts[q.RegisteredScriptID] != q.ScriptSHA256 {
			return errors.New("script digest is not registered")
		}
	default:
		return errors.New("unsupported fixture operation")
	}
	return nil
}
func (s *Server) startFridaRun(device string, q FridaRunRequest, legacy bool) (FridaRunResult, error) {
	if err := validateFridaRun(q, device); err != nil {
		return FridaRunResult{}, err
	}
	if q.TimeoutSec == nil {
		seconds := 15
		q.TimeoutSec = &seconds
	}
	if !legacy {
		if err := s.validateFixtureRun(q); err != nil {
			return FridaRunResult{}, err
		}
	}
	r := &s.fridaRuns
	r.mu.Lock()
	defer r.mu.Unlock()
	digest := runtimeexp.JSONSHA(q)
	if prior, ok := r.records[q.ExecutionID]; ok {
		if prior.RequestSHA256 != digest || prior.Result.DeviceID != device || prior.Legacy != legacy {
			return FridaRunResult{}, &fridaRunConflict{prior.Request.ExperimentID, "execution ID reused with different request"}
		}
		return prior.Result, nil
	}
	if r.closed {
		return FridaRunResult{}, errors.New("Frida registry closed")
	}
	key := fridaBinding(device, q.Package)
	if id := r.locks[key]; id != "" {
		return FridaRunResult{}, &fridaRunConflict{r.records[id].Request.ExperimentID, "package has an active or unreconciled execution"}
	}
	result := FridaRunResult{SchemaVersion: 1, ExecutionID: q.ExecutionID, ExperimentID: q.ExperimentID, DeviceID: device, Package: q.Package, State: "preparing", StartedAt: time.Now().UTC(), ScriptSHA256: q.ScriptSHA256, ProcessIdentity: q.ProcessIdentity, HostEpoch: s.startedAt.Format(time.RFC3339Nano), DetachStatus: "unknown", EventNo: 1}
	rec := fridaJournal{Request: q, RequestSHA256: digest, Result: result, Legacy: legacy}
	if err := r.persist(rec); err != nil {
		return FridaRunResult{}, err
	}
	r.records[q.ExecutionID] = rec
	r.locks[key] = q.ExecutionID
	ctx, cancel := context.WithTimeout(s.ownedCtx, 160*time.Second)
	r.active[q.ExecutionID] = cancel
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer cancel()
		stage := func(state string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			current := r.records[q.ExecutionID]
			current.Result.State = state
			current.Result.EventNo++
			if err := r.persist(current); err != nil {
				return err
			}
			r.records[q.ExecutionID] = current
			return nil
		}
		completed := s.runFridaScript(ctx, device, q, legacy, stage)
		r.mu.Lock()
		defer r.mu.Unlock()
		current := r.records[q.ExecutionID]
		completed.EventNo = current.Result.EventNo + 1
		current.Result = completed
		// Definite pre-execution failures have no executor effects to restore.
		current.Released = (legacy && completed.DetachStatus == "executor_exited") || completed.ExitCode == nil && completed.DetachStatus == "unknown" && completed.TerminationReason != "cancelled"
		if err := r.persist(current); err != nil {
			current = r.records[q.ExecutionID]
			current.Result.State = "unknown"
			current.Result.Error = "final journal persistence failed"
			current.Released = false
		}
		r.records[q.ExecutionID] = current
		delete(r.active, q.ExecutionID)
		if current.Released {
			delete(r.locks, key)
		}
	}()
	return result, nil
}
func (s *Server) readFridaRun(device, id string) (fridaJournal, bool) {
	r := &s.fridaRuns
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[id]
	return rec, ok && rec.Result.DeviceID == device
}
func (s *Server) stopFridaRun(device, id string) (FridaRunResult, error) {
	r := &s.fridaRuns
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[id]
	if !ok || rec.Result.DeviceID != device {
		return FridaRunResult{}, os.ErrNotExist
	}
	if cancel := r.active[id]; cancel != nil {
		rec.Result.State = "stopping"
		rec.Result.EventNo++
		if err := r.persist(rec); err != nil {
			return FridaRunResult{}, err
		}
		r.records[id] = rec
		cancel()
	}
	return rec.Result, nil
}
func (s *Server) reconcileFridaRun(ctx context.Context, device, id string) (FridaRunResult, error) {
	rec, ok := s.readFridaRun(device, id)
	if !ok {
		return FridaRunResult{}, os.ErrNotExist
	}
	current, install, err := s.runtimeIdentity(ctx, device, rec.Request.Package)
	if err != nil {
		return rec.Result, err
	}
	r := &s.fridaRuns
	r.mu.Lock()
	defer r.mu.Unlock()
	rec = r.records[id]
	if r.active[id] != nil || current.ProcessInstance == rec.Request.ProcessIdentity.ProcessInstance || install.BaseAPKSHA256 != rec.Request.Installation.BaseAPKSHA256 {
		return rec.Result, errors.New("executor must end and a different process of the same installation must be observed")
	}
	rec.Released = true
	rec.Result.EventNo++
	if err = r.persist(rec); err != nil {
		return rec.Result, err
	}
	r.records[id] = rec
	delete(r.locks, fridaBinding(device, rec.Request.Package))
	return rec.Result, nil
}
func (s *Server) closeFridaRuns() {
	r := &s.fridaRuns
	r.mu.Lock()
	r.closed = true
	for _, cancel := range r.active {
		cancel()
	}
	r.mu.Unlock()
	r.wg.Wait()
	if r.root != nil {
		r.root.Close()
	}
}
func writeFridaRunError(w http.ResponseWriter, err error) {
	code := 400
	body := map[string]any{"code": "frida_run_error", "message": err.Error(), "retryable": false}
	var conflict *fridaRunConflict
	if errors.As(err, &conflict) {
		code = 409
		body["active_experiment_id"] = conflict.ActiveExperimentID
	}
	if errors.Is(err, os.ErrNotExist) {
		code = 404
	}
	writeJSON(w, code, map[string]any{"error": body})
}
func decodeFridaControl(w http.ResponseWriter, r *http.Request, q any) error {
	if r.URL.RawQuery != "" {
		return errors.New("query parameters are not accepted")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return errors.New("invalid JSON")
	}
	if value, ok := fields["timeout_sec"]; ok && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return errors.New("null timeout is not omission")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(q); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func (s *Server) handleFridaRun(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q FridaRunRequest
	if err := decodeFridaControl(w, r, &q); err != nil {
		writeFridaRunError(w, err)
		return
	}
	result, err := s.startFridaRun(r.PathValue("id"), q, false)
	if err != nil {
		writeFridaRunError(w, err)
		return
	}
	writeJSON(w, 202, result)
}
func (s *Server) handleFridaRunStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rec, ok := s.readFridaRun(r.PathValue("id"), r.PathValue("executionID"))
	if !ok {
		writeFridaRunError(w, os.ErrNotExist)
		return
	}
	writeJSON(w, 200, rec.Result)
}
func (s *Server) handleFridaRunStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q struct {
		OperationID string `json:"operation_id"`
	}
	if err := decodeFridaControl(w, r, &q); err != nil || !runtimeexp.IDPattern.MatchString(q.OperationID) {
		writeFridaRunError(w, errors.New("invalid stop operation"))
		return
	}
	result, err := s.stopFridaRun(r.PathValue("id"), r.PathValue("executionID"))
	if err != nil {
		writeFridaRunError(w, err)
		return
	}
	writeJSON(w, 202, result)
}
func (s *Server) handleFridaRunReconcile(w http.ResponseWriter, r *http.Request) {
	var q struct{}
	if err := decodeFridaControl(w, r, &q); err != nil {
		writeFridaRunError(w, err)
		return
	}
	result, err := s.reconcileFridaRun(r.Context(), r.PathValue("id"), r.PathValue("executionID"))
	if err != nil {
		writeFridaRunError(w, err)
		return
	}
	writeJSON(w, 200, result)
}
func (s *Server) handleRuntimeIdentity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	pkg := r.URL.Query().Get("package")
	if len(r.URL.Query()) != 1 || len(r.URL.Query()["package"]) != 1 || validatePackageName(pkg) != nil || validateDeviceID(r.PathValue("id")) != nil {
		writeFridaRunError(w, errors.New("invalid identity request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	process, install, err := s.runtimeIdentity(ctx, r.PathValue("id"), pkg)
	if err != nil {
		writeFridaRunError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"process": process, "installation": install, "host_epoch": s.startedAt.Format(time.RFC3339Nano)})
}
func (s *Server) runtimeCapabilities() map[string]any {
	revision := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, v := range info.Settings {
			if v.Key == "vcs.revision" {
				revision = v.Value
			}
		}
	}
	ids := []string{}
	for id := range s.fridaRuns.fixtures {
		ids = append(ids, id)
	}
	return map[string]any{"protocol_version": 1, "build_revision": revision, "host_epoch": s.startedAt.Format(time.RFC3339Nano), "attach_only": true, "query": true, "stop": true, "kinds": []string{"return_override", "script"}, "fixture_ids": ids, "limits": map[string]int{"default_timeout_sec": 15, "max_timeout_sec": 60, "stdout_bytes": FridaStdoutLimit, "stderr_bytes": FridaStderrLimit, "script_bytes": runtimeexp.MaxScript}}
}

func (s *Server) runLegacyFrida(ctx context.Context, raw json.RawMessage) MCPToolCallResult {
	var a struct {
		DeviceID      string `json:"device_id"`
		Target        string `json:"target"`
		TaskID        string `json:"task_id"`
		ScriptRelPath string `json:"script_rel_path"`
		TimeoutSec    *int   `json:"timeout_sec"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return mcpErrorResult(err.Error())
	}
	if dec.Decode(new(any)) != io.EOF {
		return mcpErrorResult("trailing JSON")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if value, ok := fields["timeout_sec"]; ok && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return mcpErrorResult("null timeout is not omission")
	}
	if validateDeviceID(a.DeviceID) != nil {
		return mcpErrorResult("invalid device")
	}
	if _, err := fridaWindow(a.TimeoutSec); err != nil {
		return mcpErrorResult(err.Error())
	}
	pkg := a.Target
	if reDecimalPID.MatchString(a.Target) {
		d := runtimeDevice{s, s.toolPath("adb"), a.DeviceID, ""}
		v, err := d.query(ctx, "cat", "/proc/"+a.Target+"/cmdline")
		if err != nil {
			return mcpErrorResult(err.Error())
		}
		pkg = strings.TrimRight(v, "\x00")
	}
	if validatePackageName(pkg) != nil {
		return mcpErrorResult("cannot resolve target package")
	}
	process, install, err := s.runtimeIdentity(ctx, a.DeviceID, pkg)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	if reDecimalPID.MatchString(a.Target) && fmt.Sprint(process.PID) != a.Target {
		return mcpErrorResult("PID no longer belongs to target package")
	}
	file, err := s.resolveTaskArtifact(a.TaskID, a.ScriptRelPath)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	f, err := os.Open(file)
	if err != nil {
		return mcpErrorResult(err.Error())
	}
	script, err := io.ReadAll(io.LimitReader(f, runtimeexp.MaxScript+1))
	f.Close()
	if err != nil || len(script) > runtimeexp.MaxScript {
		return mcpErrorResult("script exceeds limit")
	}
	q := FridaRunRequest{ExecutionID: randomRunID("exec"), ExperimentID: randomRunID("mcp"), TaskID: a.TaskID, Package: pkg, ProcessIdentity: process, Installation: install, ScriptRelPath: a.ScriptRelPath, ScriptSHA256: runtimeexp.SHA(script), TimeoutSec: a.TimeoutSec}
	if _, err = s.startFridaRun(a.DeviceID, q, true); err != nil {
		return mcpErrorResult(err.Error())
	}
	timer := time.NewTicker(10 * time.Millisecond)
	defer timer.Stop()
	for {
		rec, _ := s.readFridaRun(a.DeviceID, q.ExecutionID)
		switch rec.Result.State {
		case "preparing", "running", "stopping":
		default:
			if rec.Result.ExitCode == nil && rec.Result.State == "failed" {
				return mcpErrorResult(rec.Result.Error)
			}
			return mcpJSONResult(rec.Result)
		}
		select {
		case <-ctx.Done():
			_, _ = s.stopFridaRun(a.DeviceID, q.ExecutionID)
			return mcpErrorResult("Frida request cancelled; query execution " + q.ExecutionID)
		case <-timer.C:
		}
	}
}
