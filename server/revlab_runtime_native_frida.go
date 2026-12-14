package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/Autumn-27/artex/revlab/hostd"
)

type nativeFridaObservationRequest struct {
	Scope        RuntimeScopeInput `json:"scope"`
	NodeIDs      []string          `json:"node_ids"`
	PID          int               `json:"pid"`
	DurationSec  int               `json:"duration_sec"`
	SetupConsent bool              `json:"setup_consent"`
}

func (s *Server) resolveNativeRuntimeScope(ctx context.Context, targetID string, q RuntimeScopeInput) (ResolvedRuntimeScope, error) {
	var empty ResolvedRuntimeScope
	if q.HostID == "" || q.DeviceID != "" || q.Package != "" || q.Branch != "" {
		return empty, revlabErrf(400, "native observations require only project, run and host scope")
	}
	scope, err := s.resolveRuntimeScope(ctx, targetID, q, RuntimeScopeRead)
	if err != nil {
		return empty, err
	}
	if scope.Run.State == "failed" || scope.Run.State == "cancelled" {
		return empty, revlabErrf(409, "inactive scope")
	}
	caps, err := s.platformCapabilities(ctx, scope.HostID)
	if err != nil {
		return empty, err
	}
	if caps == nil || len(caps.Adapters) != 5 || caps.Adapters[1].ID != "native" || caps.Adapters[1].Attach != "local" || caps.Adapters[1].ExecutionPlane != "frida" {
		return empty, revlabErrf(422, "local native Frida attach unsupported")
	}
	scope.DeviceID = "local"
	return scope, nil
}

func nativeObservationTargets(graph *callgraph.Graph, nodeIDs []string) ([]revlabTraceTarget, error) {
	selected := callgraph.New(graph.TargetID())
	seen := map[string]bool{}
	for _, id := range nodeIDs {
		n, ok := graph.Node(id)
		if !ok || seen[id] || id == "" || id != strings.TrimSpace(id) || len(id) > revlabMaxNodeIDLen || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			return nil, revlabErrf(400, "node selection is missing, duplicate or outside this target")
		}
		seen[id] = true
		selected.Merge([]callgraph.Node{n}, nil)
	}
	targets := revlabSelectTraceTargets(selected, "", 64)
	if len(targets) != len(nodeIDs) {
		return nil, revlabErrf(422, "one or more selected nodes cannot be traced")
	}
	return targets, nil
}

func nativeHostTraceRequest(pid, duration int, targets []revlabTraceTarget) hostd.NativeFridaTraceRequest {
	req := hostd.NativeFridaTraceRequest{PID: pid, Targets: make([]hostd.FridaTraceTarget, 0, len(targets)), DurationSec: duration}
	for _, target := range targets {
		req.Targets = append(req.Targets, hostd.FridaTraceTarget{NodeID: target.NodeID, Name: target.Name, Lang: target.Lang, Pkg: target.Pkg, Addr: target.Addr})
	}
	return req
}

func (s *Server) callNativeTrace(ctx context.Context, endpoint, hostID, expectedSHA string, req hostd.NativeFridaTraceRequest) (hostd.NativeFridaTraceResult, error) {
	var result hostd.NativeFridaTraceResult
	body, _ := json.Marshal(req)
	status, raw, err := s.revlabSvc().callHostd(ctx, s.revlabSvc().streamClient, "POST", endpoint, "/v1/native/frida/trace", bytes.NewReader(body), "application/json", int64(len(body)))
	if err != nil || status != 200 {
		return result, runtimeHostError(hostID, status, raw, err)
	}
	if json.Unmarshal(raw, &result) != nil || !result.OK || result.DeviceID != "local" || result.PID != req.PID || result.ProcessInstance == "" || result.ProcessSHA256 != expectedSHA || result.DurationMs < 0 || len(result.Hits) > 64 {
		return result, errors.New("invalid native trace result or process identity changed")
	}
	return result, nil
}

func (s *Server) revlabNativeFridaObservation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q nativeFridaObservationRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	dec.DisallowUnknownFields()
	if r.URL.RawQuery != "" || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
		writeRuntimeObservationError(w, revlabErrf(400, "invalid native observation request"))
		return
	}
	if q.PID < 2 || q.DurationSec < 3 || q.DurationSec > 60 || !q.SetupConsent || len(q.NodeIDs) == 0 || len(q.NodeIDs) > 64 {
		writeRuntimeObservationError(w, revlabErrf(400, "invalid native process, duration, consent or node selection"))
		return
	}
	scope, err := s.resolveNativeRuntimeScope(r.Context(), target.ID, q.Scope)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	if _, err = platformArtifact(s.revlabSvc(), target, "native"); err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	graph, err := s.revlabSvc().store.LoadCallGraph(r.Context(), target.ID)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	targets, err := nativeObservationTargets(graph, q.NodeIDs)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	o := runtimeObservation{SchemaVersion: 1, Revision: 1, ID: "obs-" + randomHex(12), TargetID: target.ID, Scope: scope, Purpose: "native_frida", NodeIDs: append([]string(nil), q.NodeIDs...), State: "collecting", CreatedAt: time.Now().UTC(), DurationSec: q.DurationSec, SetupConsent: true, Hits: []revlabDynamicTraceHitOut{}, Samples: []runtimeObservationSample{}, Edges: []callgraph.Edge{}, Warnings: []string{}, SkippedTargets: []any{}, Gaps: []string{"invocation_order_unavailable", "automatic_assertions_not_run", "operator_review_not_run"}, Platform: &platformEvidence{Adapter: "native", ExecutionPlane: "frida", Acceptance: "not_run", Verification: "unverified", Recovery: "not_required"}}
	svc := s.revlabSvc()
	ws := &svc.observations
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.closed {
		writeRuntimeObservationError(w, revlabErrf(503, "observation service is closing"))
		return
	}
	if _, err := svc.store.SaveRuntimeObservation(r.Context(), o.entity(), 0, nil); err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	endpoint, err := svc.resolveHostEndpoint(r.Context(), scope.HostID)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	workerCtx, cancel := context.WithTimeout(svc.ctx, time.Duration(q.DurationSec+45)*time.Second)
	if ws.active == nil {
		ws.active = map[string]context.CancelFunc{}
	}
	ws.active[o.ID] = cancel
	ws.wg.Add(1)
	go func() {
		defer ws.wg.Done()
		defer cancel()
		defer func() { ws.mu.Lock(); delete(ws.active, o.ID); ws.mu.Unlock() }()
		s.collectNativeFridaObservation(workerCtx, endpoint, o, targets, q.PID)
	}()
	statusPath := "/api/revlab/targets/" + url.PathEscape(target.ID) + "/runtime-observations/" + o.ID + "?" + url.Values{"project_id": {o.Scope.ProjectID}, "run_id": {o.Scope.RunID}}.Encode()
	writeJSON(w, 202, map[string]any{"schema_version": 1, "revision": o.Revision, "observation_id": o.ID, "state": o.State, "status_path": statusPath})
}

func nativeTraceHits(hits []hostd.FridaTraceHit) []revlabHostdTraceHit {
	out := make([]revlabHostdTraceHit, 0, len(hits))
	for _, h := range hits {
		frames := make([]revlabHostdStackFrame, 0, len(h.StackFrames))
		for _, frame := range h.StackFrames {
			frames = append(frames, revlabHostdStackFrame{Name: frame})
		}
		callers := make(map[string]int64, len(h.CallerCounts))
		for caller, count := range h.CallerCounts {
			callers[caller] = int64(count)
		}
		out = append(out, revlabHostdTraceHit{NodeID: h.NodeID, Name: h.Name, HitCount: h.HitCount, CallerCounts: callers, BacktraceConfidence: h.BacktraceConfidence, SampleArgs: h.SampleArgs, SampleRet: h.SampleRet, CallerID: h.CallerID, CallerAddr: h.CallerAddr, StackFrames: frames})
	}
	return out
}

func (s *Server) collectNativeFridaObservation(ctx context.Context, endpoint string, o runtimeObservation, targets []revlabTraceTarget, pid int) {
	svc := s.revlabSvc()
	finishError := func(state string, err error) {
		now := time.Now().UTC()
		o.State = state
		o.Error = err.Error()
		o.FinishedAt = &now
		o.Revision++
		saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, saveErr := svc.store.SaveRuntimeObservation(saveCtx, o.entity(), o.Revision-1, nil); saveErr != nil {
			log.Printf("[revlab] native observation %s remains unresolved: %v", o.ID, saveErr)
		}
	}
	result, err := s.callNativeTrace(ctx, endpoint, o.Scope.HostID, o.Scope.TargetSHA256, nativeHostTraceRequest(pid, o.DurationSec, targets))
	if err != nil {
		finishError("reconciliation_required", err)
		return
	}
	unlock := revlabLockGraph(o.TargetID)
	defer unlock()
	graph, err := svc.store.LoadCallGraph(ctx, o.TargetID)
	if err != nil {
		finishError("reconciliation_required", err)
		return
	}
	perCall := callgraph.New(o.TargetID)
	nodes := graph.Nodes()
	for i := range nodes {
		nodes[i].HitCount = 0
		nodes[i].Meta = nil
		nodes[i].TaskIDs = nil
		nodes[i].IntentIDs = nil
		nodes[i].SourceTaskID = 0
	}
	perCall.Merge(nodes, nil)
	task, _ := strconv.ParseInt(o.Scope.TaskID, 10, 64)
	hits := nativeTraceHits(result.Hits)
	o.Hits, o.TotalHits = revlabMapDynamicTraceHits(perCall, "local", task, 0, hits)
	for _, n := range perCall.Nodes() {
		if n.HitCount == 0 {
			continue
		}
		samples, _ := n.Meta["trace_samples"].([]any)
		for _, sample := range samples {
			o.Samples = append(o.Samples, runtimeObservationSample{ID: fmt.Sprintf("%s-sample-%d", o.ID, len(o.Samples)+1), NodeID: n.ID, Source: "native_frida_aggregate_or_sample", Value: sample})
		}
	}
	o.Edges = perCall.Edges()
	revlabMapDynamicTraceHits(graph, "local", task, 0, hits)
	now := time.Now().UTC()
	o.FinishedAt = &now
	o.State = "completed"
	o.Revision++
	o.Projected = true
	o.PID, o.DurationMs, o.HookedCount = result.PID, result.DurationMs, result.HookedCount
	o.Scope.Package = result.Package
	o.Platform.SampleSHA = result.ProcessSHA256
	o.Platform.Process = &hostd.NativeProcessIdentity{PID: result.PID, Path: result.Package, SHA256: result.ProcessSHA256, ProcessInstance: result.ProcessInstance}
	o.Platform.Acceptance = "completed"
	for _, warning := range result.Warnings {
		o.Warnings = append(o.Warnings, revlabRedactTraceText(warning, revlabMaxTraceSampleStrLen))
	}
	for _, skip := range result.SkippedTargets {
		o.SkippedTargets = append(o.SkippedTargets, revlabRedactAny(revlabCleanAny(skip, 0)))
	}
	if o.TotalHits == 0 {
		o.Gaps = append(o.Gaps, "no_hits")
	}
	saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, saveErr := svc.store.SaveRuntimeObservation(saveCtx, o.entity(), o.Revision-1, graph); saveErr != nil {
		log.Printf("[revlab] native observation %s result not durably committed: %v", o.ID, saveErr)
	}
}

func nativeRuntimeProcessIdentity(v hostd.NativeProcessIdentity) hostd.RuntimeProcessIdentity {
	return hostd.RuntimeProcessIdentity{Package: filepath.Base(v.Path), PID: v.PID, StartTicks: v.Started, ProcessInstance: v.ProcessInstance}
}

func (s *Server) revlabNativeFridaRestore(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q struct {
		Scope            RuntimeScopeInput `json:"scope"`
		ExpectedRevision int64             `json:"expected_revision"`
		ConfirmRestart   bool              `json:"confirm_restart"`
	}
	if err := runtimeDecode(w, r, &q, 8192); err != nil || !q.ConfirmRestart || q.ExpectedRevision < 2 {
		writeRuntimeObservationError(w, revlabErrf(400, "invalid native recovery request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	scope, err := s.resolveNativeRuntimeScope(ctx, target.ID, q.Scope)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	if _, err = platformArtifact(s.revlabSvc(), target, "native"); err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	rows, err := s.runtimeObservations(ctx, scope)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	var o *runtimeObservation
	for i := range rows {
		if rows[i].ID == r.PathValue("observation_id") {
			o = &rows[i]
			break
		}
	}
	if o == nil {
		writeRuntimeObservationError(w, revlabErrf(404, "native observation not found in scope"))
		return
	}
	p := o.Platform
	if o.Purpose != "native_frida" || o.State != "completed" || o.Revision != q.ExpectedRevision || p == nil || p.Process == nil || p.Process.PID != o.PID || p.Process.SHA256 != scope.TargetSHA256 || p.RecoveryTrace != nil {
		writeRuntimeObservationError(w, revlabErrf(409, "native observation is stale, incomplete or already recovered"))
		return
	}
	graph, err := s.revlabSvc().store.LoadCallGraph(ctx, target.ID)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	targets, err := nativeObservationTargets(graph, o.NodeIDs)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	endpoint, err := s.revlabSvc().resolveHostEndpoint(ctx, scope.HostID)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	previous := *p.Process
	failRecovery := func(status int, message, recovery string, current *hostd.NativeProcessIdentity) {
		before := nativeRuntimeProcessIdentity(previous)
		var after *hostd.RuntimeProcessIdentity
		if current != nil {
			value := nativeRuntimeProcessIdentity(*current)
			after = &value
		}
		restorationState := "reconciliation_required"
		if recovery == "restart_trace_inconclusive" {
			restorationState = "inconclusive"
		}
		p.Restorations = append(p.Restorations, runtimeRestoration{ID: "restore-" + randomHex(12), Action: "native_restart_and_trace", State: restorationState, Actor: s.revlabDebugActor(r), Before: before, After: after, ObservationID: o.ID, Error: message, AutomatedVerdict: "inconclusive", CreatedAt: time.Now().UTC()})
		p.Recovery = recovery
		o.Gaps = append(o.Gaps, recovery)
		o.Revision++
		if _, saveErr := s.revlabSvc().store.SaveRuntimeObservation(ctx, o.entity(), q.ExpectedRevision, nil); saveErr != nil {
			writeRuntimeObservationError(w, saveErr)
			return
		}
		writeRuntimeObservationError(w, revlabErrf(status, "%s", message))
	}
	actionBody, _ := json.Marshal(hostd.NativeProcessActionRequest{PID: o.PID, Action: "restart"})
	status, raw, err := s.revlabSvc().callHostd(ctx, s.revlabSvc().streamClient, "POST", endpoint, "/v1/native/process/action", bytes.NewReader(actionBody), "application/json", int64(len(actionBody)))
	if err != nil || status != 200 {
		failRecovery(502, "native restart dispatch outcome unknown", "unknown", nil)
		return
	}
	var action hostd.NativeProcessActionResult
	if json.Unmarshal(raw, &action) != nil || !action.OK || action.Action != "restart" || action.Previous.PID != o.PID || action.Previous.ProcessInstance != p.Process.ProcessInstance || action.Previous.SHA256 != scope.TargetSHA256 || action.Current.PID < 2 || action.Current.PID == o.PID || action.Current.SHA256 != scope.TargetSHA256 || action.Current.ProcessInstance == "" || action.Current.ProcessInstance == action.Previous.ProcessInstance {
		failRecovery(502, "invalid native restart identity", "unknown", nil)
		return
	}
	p.Process = &action.Current
	o.PID = action.Current.PID
	trace, err := s.callNativeTrace(ctx, endpoint, scope.HostID, scope.TargetSHA256, nativeHostTraceRequest(action.Current.PID, o.DurationSec, targets))
	if err != nil || trace.ProcessInstance != action.Current.ProcessInstance {
		failRecovery(409, "native process restarted but recovery trace requires reconciliation", "unknown", &action.Current)
		return
	}
	var hits int64
	for _, hit := range trace.Hits {
		if hit.HitCount < 0 {
			failRecovery(502, "invalid native recovery hit count", "unknown", &action.Current)
			return
		}
		hits += hit.HitCount
	}
	if trace.HookedCount < 1 || hits < 1 {
		failRecovery(422, "native restart completed but recovery trace had no hits", "restart_trace_inconclusive", &action.Current)
		return
	}
	before, after := nativeRuntimeProcessIdentity(action.Previous), nativeRuntimeProcessIdentity(action.Current)
	now := time.Now().UTC()
	p.Restorations = append(p.Restorations, runtimeRestoration{ID: "restore-" + randomHex(12), Action: "native_restart_and_trace", State: "completed", Actor: s.revlabDebugActor(r), Before: before, After: &after, ObservationID: o.ID, AutomatedVerdict: "passed", CreatedAt: now})
	p.RecoveryTrace = &trace
	p.Recovery = "restart_trace_verified"
	o.Gaps = append(o.Gaps, "recovery_limited_to_process_restart_and_trace")
	o.Revision++
	if _, err = s.revlabSvc().store.SaveRuntimeObservation(ctx, o.entity(), q.ExpectedRevision, nil); err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"schema_version": 1, "revision": o.Revision, "observation": o})
}
