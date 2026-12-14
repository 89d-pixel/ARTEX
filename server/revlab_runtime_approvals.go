package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func (s *Server) loadRuntimeExperiment(ctx context.Context, target, id string, scope RuntimeScopeInput, access RuntimeScopeAccess) (runtimeExperiment, error) {
	resolved, err := s.resolveRuntimeScope(ctx, target, scope, access)
	if err != nil {
		return runtimeExperiment{}, err
	}
	record, ok, err := s.revlabSvc().store.RuntimeExperiment(ctx, id)
	if err != nil {
		return runtimeExperiment{}, err
	}
	if !ok || record.TargetID != target || record.ProjectID != scope.ProjectID || record.RunID != scope.RunID {
		return runtimeExperiment{}, revlabErrf(404, "experiment not found in scope")
	}
	e, err := runtimeDecodeRecord(record)
	if err != nil {
		return e, err
	}
	if e.Scope.TaskID != resolved.TaskID || e.Scope.TargetSHA256 != resolved.TargetSHA256 {
		return e, revlabErrf(409, "experiment task or sample binding changed")
	}
	if access != RuntimeScopeRead && e.Scope.RuntimeScopeInput != scope {
		return e, revlabErrf(409, "request must match the archived experiment binding")
	}
	return e, nil
}
func runtimeIdem(e runtimeExperiment, action, key string) (string, error) {
	if !runtimeScopeText(key, true) {
		return "", revlabErrf(400, "idempotency_key is required")
	}
	return runtimeexp.JSONSHA([]string{e.Scope.ProjectID, e.Scope.RunID, action, key}), nil
}
func (s *Server) revlabRuntimeExperimentRead(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	values := r.URL.Query()
	for key, v := range values {
		if len(v) != 1 || !(key == "project_id" || key == "run_id" || key == "cursor" || key == "limit" || key == "after_event_no" || key == "event_no") {
			runtimeWriteError(w, revlabErrf(400, "invalid runtime query"))
			return
		}
	}
	scope := RuntimeScopeInput{ProjectID: values.Get("project_id"), RunID: values.Get("run_id")}
	resolved, err := s.resolveRuntimeScope(r.Context(), target.ID, scope, RuntimeScopeRead)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	id := r.PathValue("experimentID")
	if id == "" {
		records, err := s.revlabSvc().store.RuntimeExperiments(r.Context(), target.ID, scope.ProjectID, scope.RunID)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		limit := 50
		if value := values.Get("limit"); value != "" {
			limit, err = strconv.Atoi(value)
			if err != nil || limit < 1 || limit > 100 {
				runtimeWriteError(w, revlabErrf(400, "limit must be 1 through 100"))
				return
			}
		}
		rows := []runtimeExperiment{}
		next := ""
		for _, record := range records {
			if cursor := values.Get("cursor"); cursor != "" && record.ID >= cursor {
				continue
			}
			if len(rows) == limit {
				next = rows[len(rows)-1].ID
				break
			}
			e, err := runtimeDecodeRecord(record)
			if err != nil || e.Scope.TaskID != resolved.TaskID {
				runtimeWriteError(w, errors.New("invalid experiment history"))
				return
			}
			rows = append(rows, e)
		}
		writeJSON(w, 200, map[string]any{"schema_version": 1, "experiments": rows, "next_cursor": next})
		return
	}
	ws := &s.revlabSvc().experiments
	ws.mu.Lock()
	e, err := s.loadRuntimeExperiment(r.Context(), target.ID, id, scope, RuntimeScopeRead)
	if err == nil && e.TestActive != "" && ws.active[testWorkerKey(id)] == nil {
		e, err = s.interruptRuntimeTest(r.Context(), e, "server", "interrupted")
	}
	if err == nil && ws.active[id] == nil && (e.Lifecycle == "queued" || e.Lifecycle == "preparing" || e.Lifecycle == "running" || e.Lifecycle == "collecting") {
		if e.DispatchStartedAt == nil {
			e.Lifecycle = "failed"
			e.ExecutionState = "not_started"
			e.Error = "server interrupted before dispatch; no automatic retry"
		} else {
			e.Lifecycle = "reconciliation_required"
			e.ExecutionState = "unknown"
			e.Recovery = "unknown"
			e.Error = "server interrupted after dispatch; query the original execution"
		}
		e, _, err = s.saveRuntimeChange(r.Context(), e, e.Revision, "server", "restart_detected", "", "", false, e.DispatchStartedAt == nil, map[string]any{"state": e.Lifecycle})
	}
	if err == nil && ws.active[id] == nil && ws.active[testWorkerKey(id)] == nil && len(e.Restorations) > 0 && e.Restorations[len(e.Restorations)-1].State == e.Recovery && (e.Recovery == "stopping" || e.Recovery == "restarting" || e.Recovery == "collecting") {
		e.Takeover = true
		e.Recovery = "unknown"
		if len(e.Restorations) > 0 {
			e.Restorations[len(e.Restorations)-1].State = "unknown"
			e.Restorations[len(e.Restorations)-1].Error = "server interrupted restoration; no automatic replay"
		}
		e, _, err = s.saveRuntimeChange(r.Context(), e, e.Revision, "server", "restoration_interrupted", "", "", false, false, map[string]any{"restoration": latestRuntimeRestoration(e)})
	}
	ws.mu.Unlock()
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	s.drainRuntimeTimeline(r.Context(), e.record())
	if attachment := r.PathValue("attachmentID"); attachment != "" {
		s.readRuntimeAttachment(w, e, attachment)
		return
	}
	switch path.Base(r.URL.Path) {
	case "events":
		after := int64(0)
		if v := values.Get("after_event_no"); v != "" {
			after, err = strconv.ParseInt(v, 10, 64)
		}
		limit := 200
		if v := values.Get("limit"); v != "" {
			limit, err = strconv.Atoi(v)
		}
		if err != nil || after < 0 || limit < 1 || limit > 200 {
			runtimeWriteError(w, revlabErrf(400, "invalid event page"))
			return
		}
		events, err := s.revlabSvc().store.RuntimeExperimentEvents(r.Context(), id, after, limit)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"schema_version": 1, "revision": e.Revision, "events": events, "latest_event_no": e.Revision})
	case "export":
		s.exportRuntimeExperiment(w, r, e)
	default:
		script, err := runtimeexp.ReadArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, "script.js")
		if err != nil || runtimeexp.SHA(script) != e.ScriptSHA256 {
			runtimeWriteError(w, revlabErrf(409, "archived script integrity failed"))
			return
		}
		writeJSON(w, 200, map[string]any{"schema_version": 1, "revision": e.Revision, "experiment": e, "execution": runtimeEventExecution(e.Execution), "observations": e.ObservationIDs, "reviews": e.Reviews, "restorations": e.Restorations, "latest_event_no": e.Revision, "script": string(script)})
	}
}
func (s *Server) revlabRuntimeExperimentControl(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q runtimeControl
	if err := runtimeDecode(w, r, &q, 16<<10); err != nil {
		runtimeWriteError(w, err)
		return
	}
	action := path.Base(r.URL.Path)
	access := RuntimeScopeCleanup
	if action == "approvals" || action == "execute" || (action == "tests" || action == "evidence") && q.Phase != "recovery" {
		access = RuntimeScopeWrite
	}
	e, err := s.loadRuntimeExperiment(r.Context(), target.ID, r.PathValue("experimentID"), q.Scope, access)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		runtimeWriteError(w, revlabErrf(403, "an authenticated interactive operator is required"))
		return
	}
	key := ""
	requestSHA := runtimeexp.JSONSHA([]any{e.ID, action, q})
	if action == "execute" || action == "stop" || action == "restorations" || action == "tests" {
		key, err = runtimeIdem(e, action, q.IdempotencyKey)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		record, exists, err := s.revlabSvc().store.RuntimeIdempotency(r.Context(), key, requestSHA)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		if exists {
			saved, err := runtimeDecodeRecord(record)
			if err != nil {
				runtimeWriteError(w, err)
				return
			}
			writeJSON(w, 202, runtimeActionResponse(saved, action))
			return
		}
	}
	// A stop for the same active test remains valid across progress events,
	// but must never cancel a later run. All other writes use strict CAS.
	if action == "takeover" && q.TestID != "" && q.TestID != e.TestActive {
		runtimeWriteError(w, revlabErrf(409, "fixture test changed"))
		return
	}
	if q.ExpectedRevision != e.Revision && !(action == "takeover" && q.ExpectedRevision > 0 && q.ExpectedRevision < e.Revision && q.TestID != "" && q.TestID == e.TestActive) {
		runtimeWriteError(w, &revlabstore.RuntimeExperimentConflict{CurrentRevision: e.Revision, Message: "experiment revision changed"})
		return
	}
	status := 200
	var changed bool
	if e.TestActive != "" && action != "takeover" && action != "stop" || e.Takeover && (action == "execute" || action == "approvals") {
		runtimeWriteError(w, revlabErrf(409, "fixture control held; take over or finish cleanup first"))
		return
	}
	switch action {
	case "evidence":
		e, err = s.archiveRuntimeEvidence(r.Context(), e, q, actor)
		status = 201
	case "tests":
		e, err = s.admitRuntimeTest(r.Context(), e, q, actor, key, requestSHA)
		status = 202
	case "takeover":
		e, err = s.takeOverRuntimeTest(r.Context(), e, actor)
	case "approvals":
		if !q.Consent || !e.Executable || !e.Enabled || e.ExecutionID != "" || q.PreviewSHA256 != e.PreviewSHA256 || time.Now().After(e.ExpiresAt) {
			err = revlabErrf(409, "preview is not eligible for approval")
			break
		}
		if err = s.checkRuntimeApprovedIdentity(r.Context(), e); err != nil {
			break
		}
		e.Approval = &runtimeApproval{ID: "approval-" + randomHex(12), Actor: actor, PreviewSHA256: e.PreviewSHA256, ExpiresAt: e.ExpiresAt}
		e, _, err = s.saveRuntimeChange(r.Context(), e, e.Revision, actor, "approved", "", "", false, false, e.Approval)
		status = 201
	case "execute":
		if !e.Enabled || !e.Executable || e.ExecutionID != "" || e.Approval == nil || e.Approval.ID != q.ApprovalID || e.Approval.Actor != actor || q.PreviewSHA256 != e.PreviewSHA256 || time.Now().After(e.Approval.ExpiresAt) {
			err = revlabErrf(409, "fixed preview approval is missing, expired or already consumed")
			break
		}
		if err = s.checkRuntimeApprovedIdentity(r.Context(), e); err != nil {
			break
		}
		e.ExecutionID = "execution-" + randomHex(12)
		e.Approval.ExecutionID = e.ExecutionID
		e.Lifecycle = "queued"
		e.Recovery = "pending"
		ws := &s.revlabSvc().experiments
		ws.mu.Lock()
		if ws.closed {
			err = revlabErrf(503, "runtime service is closing")
		} else {
			e, changed, err = s.saveRuntimeChange(r.Context(), e, e.Revision, actor, "execution_queued", key, requestSHA, true, false, map[string]any{"execution_id": e.ExecutionID})
			if err == nil && changed {
				s.startRuntimeWorkerLocked(e, func(ctx context.Context) { s.executeRuntimeExperiment(ctx, e) })
			}
		}
		ws.mu.Unlock()
		status = 202
	case "availability":
		if q.Enabled == nil {
			err = revlabErrf(400, "enabled is required")
			break
		}
		e.Enabled = *q.Enabled
		e, _, err = s.saveRuntimeChange(r.Context(), e, e.Revision, actor, "availability_changed", "", "", false, false, map[string]any{"enabled": e.Enabled})
	case "stop":
		if e.TestActive != "" {
			e, err = s.takeOverRuntimeTest(r.Context(), e, actor)
			if err != nil {
				break
			}
		}
		if e.ExecutionID == "" {
			err = revlabErrf(409, "experiment has no execution")
			break
		}
		e.Recovery = "stopping"
		operation := "stop-" + randomHex(12)
		e.OperationID = operation
		e, changed, err = s.saveRuntimeChange(r.Context(), e, e.Revision, actor, "stop_requested", key, requestSHA, false, false, map[string]any{"operation_id": operation})
		if err == nil && changed {
			var result hostd.FridaRunResult
			err = s.runtimeHostJSON(r.Context(), e.Scope.HostID, "POST", runtimeHostRunPath(e)+"/stop", map[string]string{"operation_id": operation}, &result)
			if err != nil {
				e, _ = s.updateRuntimeExperiment(r.Context(), e.ID, "stop_unknown", func(current *runtimeExperiment) { current.Recovery = "unknown"; current.Error = err.Error() })
				err = nil
			}
			if err == nil && !runtimeHostActive(result.State) && validateRuntimeExecution(e, result) == nil {
				e, _ = s.updateRuntimeExperiment(r.Context(), e.ID, "stop_completed", func(current *runtimeExperiment) { current.Recovery = "pending" })
			}
		}
		status = 202
	case "reconcile":
		e, err = s.reconcileRuntimeExperiment(r.Context(), e, q, actor)
	case "reviews":
		e, err = s.reviewRuntimeExperiment(r.Context(), e, q, actor)
		status = 201
	case "restorations":
		if e.Recovery == "verified" {
			err = revlabErrf(409, "recovery already signed")
			break
		}
		if !q.Consent || e.ExecutionID == "" || (q.Action != "stop_check" && q.Action != "restart_and_verify") {
			err = revlabErrf(400, "a supported restoration action and consent are required")
			break
		}
		restoration := runtimeRestoration{ID: "restoration-" + randomHex(12), Action: q.Action, State: "stopping", Actor: actor, Before: *e.Scope.ProcessIdentity, AutomatedVerdict: "not_run", CreatedAt: time.Now().UTC()}
		e.OperationID = restoration.ID
		e.Restorations = append(e.Restorations, restoration)
		e.Recovery = "stopping"
		ws := &s.revlabSvc().experiments
		ws.mu.Lock()
		if ws.closed || ws.active[e.ID] != nil || ws.active[testWorkerKey(e.ID)] != nil {
			err = revlabErrf(409, "wait for the execution monitor or request stop first")
		} else {
			e, changed, err = s.saveRuntimeChange(r.Context(), e, e.Revision, actor, "restoration_requested", key, requestSHA, false, false, restoration)
			if err == nil && changed {
				s.startRuntimeWorkerLocked(e, func(ctx context.Context) { s.restoreRuntimeExperiment(ctx, e, restoration.ID, q.Action) })
			}
		}
		ws.mu.Unlock()
		status = 202
	default:
		err = revlabErrf(404, "unknown runtime action")
	}
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	writeJSON(w, status, runtimeActionResponse(e, action))
}
func runtimeControlResponse(e runtimeExperiment) map[string]any {
	out := map[string]any{"schema_version": 1, "revision": e.Revision, "experiment": e, "experiment_id": e.ID, "execution_id": e.ExecutionID, "state": e.Lifecycle, "status_path": "/api/revlab/targets/" + url.PathEscape(e.Scope.TargetID) + "/runtime-experiments/" + e.ID + "?" + url.Values{"project_id": {e.Scope.ProjectID}, "run_id": {e.Scope.RunID}}.Encode()}
	if e.Approval != nil {
		out["approval_id"] = e.Approval.ID
		out["expires_at"] = e.Approval.ExpiresAt
	}
	if len(e.Restorations) > 0 {
		out["restoration_id"] = e.Restorations[len(e.Restorations)-1].ID
	}
	return out
}
func runtimeHostRunPath(e runtimeExperiment) string {
	return "/v1/devices/" + url.PathEscape(e.Scope.DeviceID) + "/frida/runs/" + e.ExecutionID
}
func (s *Server) checkRuntimeApprovedIdentity(ctx context.Context, e runtimeExperiment) error {
	fixtures, err := runtimeexp.Load(os.Getenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS"))
	if err != nil {
		return err
	}
	fixture, ok := fixtures[e.FixtureManifestID]
	if !ok || fixture.ManifestSHA256 != e.FixtureManifestSHA256 {
		return revlabErrf(409, "registered fixture manifest changed")
	}

	fresh, err := s.resolveRuntimeScope(ctx, e.Scope.TargetID, e.Scope.RuntimeScopeInput, RuntimeScopeWrite)
	if err != nil {
		return err
	}
	if fresh.BindingVersion != e.Scope.BindingVersion {
		return revlabErrf(409, "project binding changed")
	}
	pf, err := s.readRuntimeIdentity(ctx, e.Scope.RuntimeScopeInput)
	if err != nil {
		return err
	}
	if e.Scope.ProcessIdentity == nil || e.Scope.Installation == nil || pf.Process != *e.Scope.ProcessIdentity || runtimeexp.JSONSHA(pf.Installation) != runtimeexp.JSONSHA(*e.Scope.Installation) {
		return revlabErrf(409, "process or installation changed; create a new preview")
	}
	script, err := runtimeexp.ReadArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, "script.js")
	if err != nil || runtimeexp.SHA(script) != e.ScriptSHA256 {
		return revlabErrf(409, "approved script changed")
	}
	return nil
}
func (s *Server) startRuntimeWorkerLocked(e runtimeExperiment, work func(context.Context)) {
	ws := &s.revlabSvc().experiments
	if ws.active == nil {
		ws.active = map[string]context.CancelFunc{}
	}
	ctx, cancel := context.WithTimeout(s.revlabSvc().ctx, 180*time.Second)
	ws.active[e.ID] = cancel
	ws.wg.Add(1)
	go func() {
		defer ws.wg.Done()
		defer cancel()
		defer func() { ws.mu.Lock(); delete(ws.active, e.ID); ws.mu.Unlock() }()
		work(ctx)
	}()
}

// Rebase worker facts on the latest projection without overwriting concurrent
// availability or review edits. CAS retries never dispatch device operations.
func (s *Server) updateRuntimeExperiment(ctx context.Context, id, kind string, change func(*runtimeExperiment)) (runtimeExperiment, error) {
	var e runtimeExperiment
	for attempt := 0; attempt < 5; attempt++ {
		record, ok, err := s.revlabSvc().store.RuntimeExperiment(ctx, id)
		if err != nil || !ok {
			return e, errors.New("experiment unavailable")
		}
		e, err = runtimeDecodeRecord(record)
		if err != nil {
			return e, err
		}
		change(&e)
		unchanged, _ := json.Marshal(e)
		if bytes.Equal(unchanged, record.Data) {
			return e, nil
		}
		saved, _, err := s.saveRuntimeChange(ctx, e, record.Revision, "server", kind, "", "", false, e.Lifecycle == "failed" && e.ExecutionState == "not_started" && (e.DispatchStartedAt == nil || e.Execution != nil && runtimeDefinitelyNotStarted(*e.Execution)), map[string]any{"lifecycle": e.Lifecycle, "execution_state": e.ExecutionState, "recovery": e.Recovery, "execution": runtimeEventExecution(e.Execution), "restoration": latestRuntimeRestoration(e)})
		if err == nil {
			return saved, nil
		}
		var conflict *revlabstore.RuntimeExperimentConflict
		if !errors.As(err, &conflict) {
			return e, err
		}
	}
	return e, revlabErrf(409, "experiment changed repeatedly")
}

func runtimeActionResponse(e runtimeExperiment, action string) map[string]any {
	out := runtimeControlResponse(e)
	if e.OperationID != "" {
		out["operation_id"] = e.OperationID
	}
	if action == "stop" || action == "restorations" {
		out["state"] = e.Recovery
	}
	if action == "reviews" && len(e.Reviews) > 0 {
		out["review"] = e.Reviews[len(e.Reviews)-1]
	}
	return out
}
