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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

type runtimeObservationRequest struct {
	PreflightID  string            `json:"preflight_id,omitempty"`
	Scope        RuntimeScopeInput `json:"scope"`
	NodeIDs      []string          `json:"node_ids"`
	Purpose      string            `json:"purpose"`
	ExperimentID string            `json:"experiment_id,omitempty"`
	DurationSec  int               `json:"duration_sec"`
	SetupConsent bool              `json:"setup_consent"`
}

// Counts and samples belong to this request only. Record IDs are archive IDs,
// never invented device invocation IDs. The legacy trace protocol aggregates
// calls and cannot prove invocation order, a full installation, or a verdict.
type runtimeObservation struct {
	Platform        *platformEvidence          `json:"platform,omitempty"`
	ExperimentID    string                     `json:"experiment_id,omitempty"`
	SchemaVersion   int                        `json:"schema_version"`
	Revision        int64                      `json:"revision"`
	ID              string                     `json:"id"`
	TargetID        string                     `json:"target_id"`
	Scope           ResolvedRuntimeScope       `json:"scope"`
	Purpose         string                     `json:"purpose"`
	NodeIDs         []string                   `json:"node_ids"`
	State           string                     `json:"state"`
	CreatedAt       time.Time                  `json:"created_at"`
	FinishedAt      *time.Time                 `json:"finished_at,omitempty"`
	DurationSec     int                        `json:"duration_sec"`
	DurationMs      int64                      `json:"duration_ms,omitempty"`
	PID             int                        `json:"pid,omitempty"`
	HookedCount     int                        `json:"hooked_count"`
	JavaBridgeReady bool                       `json:"java_bridge_ready"`
	FridaStarted    bool                       `json:"frida_started"`
	SetupConsent    bool                       `json:"setup_consent"`
	Hits            []revlabDynamicTraceHitOut `json:"hits"`
	TotalHits       int64                      `json:"total_hits"`
	Samples         []runtimeObservationSample `json:"samples"`
	Edges           []callgraph.Edge           `json:"edges"`
	Warnings        []string                   `json:"warnings"`
	SkippedTargets  []any                      `json:"skipped_targets"`
	Gaps            []string                   `json:"gaps"`
	Error           string                     `json:"error,omitempty"`
	Projected       bool                       `json:"projected"`
}
type runtimeObservationSample struct {
	ID     string `json:"id"`
	NodeID string `json:"node_id"`
	Source string `json:"source"`
	Value  any    `json:"value"`
}

func (o runtimeObservation) entity() revlabstore.EntityRecord {
	raw, _ := json.Marshal(o)
	return revlabstore.EntityRecord{ID: o.ID, TargetID: o.TargetID, Kind: revlabstore.RuntimeObservationKind, Name: o.ID, CreatedAt: o.CreatedAt, Attrs: map[string]any{"record": string(raw)}}
}

type runtimeObservationWorkers struct {
	mu     sync.Mutex
	active map[string]context.CancelFunc
	closed bool
	wg     sync.WaitGroup
}

func (ws *runtimeObservationWorkers) close() {
	ws.mu.Lock()
	ws.closed = true
	for _, cancel := range ws.active {
		cancel()
	}
	ws.mu.Unlock()
	ws.wg.Wait()
}
func (s *Server) registerRevlabRuntimeObservations(handle func(string, http.HandlerFunc)) {
	const base = " /api/revlab/targets/{id}/runtime-observations"
	handle("GET /api/revlab/targets/{id}/runtime-platforms", s.revlabRuntimePlatforms)
	handle("POST"+base+"/platform", s.revlabRuntimePlatforms)
	handle("POST"+base+"/platform-check", s.revlabPlatformCheck)
	handle("POST"+base+"/native-frida", s.revlabNativeFridaObservation)
	handle("POST"+base+"/{observation_id}/native-restore", s.revlabNativeFridaRestore)
	handle("POST"+base+"/{observation_id}/check-review", s.revlabPlatformCheckReview)
	handle("GET"+base+"/{observation_id}/lifecycle", s.revlabReadPlatformLifecycle)
	handle("POST"+base, s.revlabRuntimeObservations)
	handle("GET"+base, s.revlabRuntimeObservations)
	handle("GET"+base+"/{observation_id}", s.revlabRuntimeObservations)
}
func writeRuntimeObservationError(w http.ResponseWriter, err error) {
	status := 500
	var api *revlabAPIError
	if errors.As(err, &api) {
		status = api.status
	}
	code := "runtime_observation_error"
	if status == 409 {
		code = "scope_or_revision_conflict"
	}
	if status == 400 {
		code = "invalid_request"
	}
	if status == 422 {
		code = "unsupported"
	}
	writeJSON(w, status, map[string]any{"schema_version": 1, "error": map[string]any{"code": code, "message": err.Error(), "retryable": false}})
}
func (s *Server) revlabRuntimeObservations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		var q runtimeObservationRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
		dec.DisallowUnknownFields()
		if r.URL.RawQuery != "" || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			writeRuntimeObservationError(w, revlabErrf(400, "invalid observation request"))
			return
		}
		o, err := s.admitRuntimeObservation(r.Context(), target.ID, q)
		if err != nil {
			writeRuntimeObservationError(w, err)
			return
		}
		statusPath := "/api/revlab/targets/" + url.PathEscape(target.ID) + "/runtime-observations/" + o.ID + "?" + url.Values{"project_id": {o.Scope.ProjectID}, "run_id": {o.Scope.RunID}}.Encode()
		writeJSON(w, 202, map[string]any{"schema_version": 1, "revision": o.Revision, "observation_id": o.ID, "state": o.State, "status_path": statusPath})
		return
	}
	q, err := runtimeReadScope(r.URL.Query())
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	scope, err := s.resolveRuntimeScope(r.Context(), target.ID, q, RuntimeScopeRead)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	rows, err := s.runtimeObservations(r.Context(), scope)
	if err != nil {
		writeRuntimeObservationError(w, err)
		return
	}
	if id := r.PathValue("observation_id"); id != "" {
		for _, o := range rows {
			if o.ID == id {
				writeJSON(w, 200, map[string]any{"schema_version": 1, "revision": o.Revision, "observation": o})
				return
			}
		}
		writeRuntimeObservationError(w, revlabErrf(404, "observation not found in this scope"))
		return
	}
	writeJSON(w, 200, map[string]any{"schema_version": 1, "observations": rows})
}
func (s *Server) runtimeObservations(ctx context.Context, scope ResolvedRuntimeScope) ([]runtimeObservation, error) {
	svc := s.revlabSvc()
	// Read after taking the lifecycle lock. Otherwise a GET can load revision 1,
	// race the worker's final commit/removal, and try to mark that stale row unknown.
	svc.observations.mu.Lock()
	defer svc.observations.mu.Unlock()
	rows, err := svc.store.ListEntities(ctx, scope.TargetID, revlabstore.RuntimeObservationKind)
	if err != nil {
		return nil, err
	}
	out := []runtimeObservation{}
	for _, row := range rows {
		var o runtimeObservation
		raw, _ := row.Attrs["record"].(string)
		if json.Unmarshal([]byte(raw), &o) != nil || row.ID != o.ID || o.TargetID != scope.TargetID || o.Scope.TargetID != scope.TargetID || o.SchemaVersion != 1 {
			return nil, errors.New("invalid stored observation")
		}
		if o.Scope.ProjectID != scope.ProjectID || o.Scope.RunID != scope.RunID || o.Scope.TaskID != scope.TaskID {
			continue
		}
		// A server restart cannot resume an old trace safely. Preserve the admission
		// identity and mark it unknown; never launch another request from a GET.
		_, active := svc.observations.active[o.ID]
		if o.State == "collecting" && !active {
			o.State = "reconciliation_required"
			o.Revision++
			o.Error = "server stopped before a durable trace result; no automatic replay"
			_, err = svc.store.SaveRuntimeObservation(ctx, o.entity(), o.Revision-1, nil)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}
func (s *Server) admitRuntimeObservation(ctx context.Context, targetID string, q runtimeObservationRequest) (runtimeObservation, error) {
	var empty runtimeObservation
	access := RuntimeScopeWrite
	if q.ExperimentID != "" {
		if _, err := s.loadRuntimeExperiment(ctx, targetID, q.ExperimentID, q.Scope, RuntimeScopeCleanup); err != nil {
			return empty, err
		}
		access = RuntimeScopeCleanup
	}
	if q.Purpose != "before" && q.Purpose != "after" && q.Purpose != "recovery" && q.Purpose != "baseline" {
		return empty, revlabErrf(400, "invalid observation purpose")
	}
	// The existing trace endpoint can ensure Frida and activate the foreground
	// app even with launch_if_stopped=false. Explicitly authorize that setup.
	if !q.SetupConsent {
		return empty, revlabErrf(400, "setup_consent is required for Frida preparation and foreground activation")
	}
	if q.DurationSec < revlabMinDynamicTraceS || q.DurationSec > revlabMaxDynamicTraceS || len(q.NodeIDs) == 0 || len(q.NodeIDs) > revlabMaxTraceTargets {
		return empty, revlabErrf(400, "invalid duration or node selection")
	}
	scope, err := s.resolveRuntimeScope(ctx, targetID, q.Scope, access)
	if err != nil {
		return empty, err
	}
	unlock := revlabLockSample(scope.TargetSHA256)
	defer unlock()
	scope, err = s.resolveRuntimeScope(ctx, targetID, q.Scope, access)
	if err != nil {
		return empty, err
	}
	svc := s.revlabSvc()
	endpoint, err := svc.resolveHostEndpoint(ctx, scope.HostID)
	if err != nil {
		return empty, err
	}
	graph, err := svc.store.LoadCallGraph(ctx, targetID)
	if err != nil {
		return empty, err
	}
	selected := callgraph.New(targetID)
	seen := map[string]bool{}
	for _, id := range q.NodeIDs {
		n, ok := graph.Node(id)
		if !ok || seen[id] || id == "" || id != strings.TrimSpace(id) || len(id) > revlabMaxNodeIDLen || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			return empty, revlabErrf(400, "node selection is missing, duplicate or outside this target")
		}
		seen[id] = true
		selected.Merge([]callgraph.Node{n}, nil)
	}
	targets := revlabSelectTraceTargets(selected, scope.Package, revlabMaxTraceTargets)
	if len(targets) != len(q.NodeIDs) {
		return empty, revlabErrf(422, "one or more selected nodes cannot be traced")
	}
	if q.ExperimentID != "" || q.PreflightID != "" {
		if q.PreflightID != "" {
			if _, err := s.runtimePreflightFor(ctx, targetID, runtimePreviewRequest{Scope: q.Scope, PreflightID: q.PreflightID}); err != nil {
				return empty, err
			}
		}
		pf, err := s.readRuntimeIdentity(ctx, q.Scope)
		if err != nil {
			return empty, err
		}
		scope.ProcessIdentity = &pf.Process
		scope.Installation = &pf.Installation
	}
	o := runtimeObservation{ExperimentID: q.ExperimentID, SchemaVersion: 1, Revision: 1, ID: "obs-" + randomHex(12), TargetID: targetID, Scope: scope, Purpose: q.Purpose, NodeIDs: append([]string(nil), q.NodeIDs...), State: "collecting", CreatedAt: time.Now().UTC(), DurationSec: q.DurationSec, SetupConsent: true, Hits: []revlabDynamicTraceHitOut{}, Samples: []runtimeObservationSample{}, Edges: []callgraph.Edge{}, Warnings: []string{}, SkippedTargets: []any{}, Gaps: []string{"invocation_order_unavailable", "process_instance_unavailable", "installation_identity_unavailable", "automatic_assertions_not_run", "operator_review_not_run"}}
	if scope.ProcessIdentity != nil {
		o.Gaps = []string{"invocation_order_unavailable", "automatic_assertions_not_run", "operator_review_not_run"}
	}
	ws := &svc.observations
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.closed {
		return empty, revlabErrf(503, "observation service is closing")
	}
	if _, err = svc.store.SaveRuntimeObservation(ctx, o.entity(), 0, nil); err != nil {
		return empty, err
	}
	workerCtx, cancel := context.WithTimeout(svc.ctx, time.Duration(q.DurationSec+revlabDynamicTraceOverheadS)*time.Second)
	if ws.active == nil {
		ws.active = map[string]context.CancelFunc{}
	}
	ws.active[o.ID] = cancel
	ws.wg.Add(1)
	go func() {
		defer ws.wg.Done()
		defer cancel()
		defer func() { ws.mu.Lock(); delete(ws.active, o.ID); ws.mu.Unlock() }()
		s.collectRuntimeObservation(workerCtx, endpoint, o, targets)
	}()
	return o, nil
}
func (s *Server) collectRuntimeObservation(ctx context.Context, endpoint string, o runtimeObservation, targets []revlabTraceTarget) {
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
			log.Printf("[revlab] observation %s remains unresolved: %v", o.ID, saveErr)
		}
	}
	access := RuntimeScopeWrite
	if o.ExperimentID != "" {
		access = RuntimeScopeCleanup
	}
	fresh, err := s.resolveRuntimeScope(ctx, o.TargetID, o.Scope.RuntimeScopeInput, access)
	if err != nil || fresh.BindingVersion != o.Scope.BindingVersion {
		finishError("failed", errors.New("runtime scope changed before dispatch"))
		return
	}
	req := revlabHostdTraceRequest{Mode: "attach", Package: o.Scope.Package, DurationSec: o.DurationSec, LaunchIfStopped: false, Targets: targets}
	body, _ := json.Marshal(req)
	status, raw, err := svc.callHostd(ctx, svc.streamClient, "POST", endpoint, "/v1/devices/"+url.PathEscape(o.Scope.DeviceID)+"/frida/trace", bytes.NewReader(body), "application/json", int64(len(body)))
	if err != nil || status != 200 {
		finishError("reconciliation_required", runtimeHostError(o.Scope.HostID, status, raw, err))
		return
	}
	var result revlabHostdTraceResponse
	if json.Unmarshal(raw, &result) != nil || !result.OK || result.DeviceID != o.Scope.DeviceID || result.Package != o.Scope.Package || result.DurationMs < 0 || result.PID < 0 || len(result.Hits) > revlabMaxHitsPerRequest || len(result.JNIRegistrations) > revlabMaxHitsPerRequest {
		finishError("reconciliation_required", errors.New("invalid trace result; no automatic replay"))
		return
	}
	if o.Scope.ProcessIdentity != nil {
		pf, identityErr := s.readRuntimeIdentity(ctx, o.Scope.RuntimeScopeInput)
		if identityErr != nil || result.PID != o.Scope.ProcessIdentity.PID || pf.Process != *o.Scope.ProcessIdentity || runtimeexp.JSONSHA(pf.Installation) != runtimeexp.JSONSHA(o.Scope.Installation) {
			finishError("reconciliation_required", errors.New("process or installation changed during observation"))
			return
		}
	}
	// Serialize with legacy graph projection. The same transaction publishes the
	// record and graph; a repeated completion cannot add a second hit delta.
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
	o.Hits, o.TotalHits = revlabMapDynamicTraceHits(perCall, o.Scope.DeviceID, task, 0, result.Hits, result.JNIRegistrations...)
	for _, n := range perCall.Nodes() {
		if n.HitCount == 0 {
			continue
		}
		samples, _ := n.Meta["trace_samples"].([]any)
		for _, sample := range samples {
			o.Samples = append(o.Samples, runtimeObservationSample{ID: fmt.Sprintf("%s-sample-%d", o.ID, len(o.Samples)+1), NodeID: n.ID, Source: "frida_aggregate_or_sample", Value: sample})
		}
	}
	o.Edges = perCall.Edges()
	revlabMapDynamicTraceHits(graph, o.Scope.DeviceID, task, 0, result.Hits, result.JNIRegistrations...)
	now := time.Now().UTC()
	o.FinishedAt = &now
	o.State = "completed"
	o.Revision++
	o.Projected = true
	o.PID, o.DurationMs, o.HookedCount, o.JavaBridgeReady, o.FridaStarted = result.PID, result.DurationMs, result.HookedCount, result.JavaBridgeReady, result.FridaStarted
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
	// Failure leaves the durable admission unresolved. A GET exposes unknown,
	// and cannot convert it into an execution retry.
	if _, saveErr := svc.store.SaveRuntimeObservation(saveCtx, o.entity(), o.Revision-1, graph); saveErr != nil {
		log.Printf("[revlab] observation %s result not durably committed: %v", o.ID, saveErr)
	}
}
