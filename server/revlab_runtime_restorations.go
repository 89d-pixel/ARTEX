package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

func (s *Server) uploadRuntimeScript(ctx context.Context, e runtimeExperiment) error {
	script, err := runtimeexp.ReadArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, "script.js")
	if err != nil || runtimeexp.SHA(script) != e.ScriptSHA256 {
		return revlabErrf(409, "approved script bytes changed")
	}
	svc := s.revlabSvc()
	endpoint, err := svc.resolveHostEndpoint(ctx, e.Scope.HostID)
	if err != nil {
		return err
	}
	route := "/v1/workspace/upload?" + url.Values{"task_id": {e.Scope.TaskID}, "rel_path": {e.ScriptRelPath}, "sha256": {e.ScriptSHA256}}.Encode()
	status, raw, err := svc.callHostd(ctx, svc.httpClient, "POST", endpoint, route, bytes.NewReader(script), "application/octet-stream", int64(len(script)))
	if err != nil || status != 200 {
		return runtimeHostError(e.Scope.HostID, status, raw, err)
	}
	var receipt hostd.WorkspaceSyncResponse
	if json.Unmarshal(raw, &receipt) != nil || receipt.TaskID != e.Scope.TaskID || receipt.RelPath != e.ScriptRelPath || receipt.SHA256 != e.ScriptSHA256 || receipt.Size != int64(len(script)) {
		return revlabErrf(502, "immutable upload receipt mismatch")
	}
	return nil
}
func (s *Server) executeRuntimeExperiment(ctx context.Context, e runtimeExperiment) {
	failed := func(err error, unknown bool) {
		saveCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = s.updateRuntimeExperiment(saveCtx, e.ID, "execution_error", func(current *runtimeExperiment) {
			current.Error = err.Error()
			if unknown {
				current.Lifecycle = "reconciliation_required"
				current.ExecutionState = "unknown"
				current.Recovery = "unknown"
			} else {
				current.Lifecycle = "failed"
				current.ExecutionState = "not_started"
				current.Recovery = "not_required"
			}
		})
	}
	var err error
	e, err = s.updateRuntimeExperiment(ctx, e.ID, "preparing", func(current *runtimeExperiment) { current.Lifecycle = "preparing" })
	if err != nil {
		return
	}
	if e.Approval == nil || time.Now().After(e.Approval.ExpiresAt) {
		failed(errors.New("approval expired before dispatch"), false)
		return
	}
	if err = s.checkRuntimeApprovedIdentity(ctx, e); err != nil {
		failed(err, false)
		return
	}
	if err = s.uploadRuntimeScript(ctx, e); err != nil {
		failed(err, false)
		return
	}
	// This durable fence always precedes the one and only POST run.
	e, err = s.updateRuntimeExperiment(ctx, e.ID, "dispatch_started", func(current *runtimeExperiment) {
		now := time.Now().UTC()
		current.DispatchStartedAt = &now
		current.Lifecycle = "running"
		current.ExecutionState = "running"
	})
	if err != nil {
		return
	}
	request := hostd.FridaRunRequest{ExecutionID: e.ExecutionID, ExperimentID: e.ID, TaskID: e.Scope.TaskID, Package: e.Scope.Package, Mode: "attach", ProcessIdentity: *e.Scope.ProcessIdentity, Installation: *e.Scope.Installation, ScriptRelPath: e.ScriptRelPath, ScriptSHA256: e.ScriptSHA256, TimeoutSec: &e.TimeoutSec, ApprovedSpecSHA256: e.SpecSHA256, FixtureManifestID: e.FixtureManifestID, Kind: e.Kind, Target: e.CanonicalTarget, Value: e.Operation.Value, RegisteredScriptID: e.Operation.ScriptArtifactID}
	var result hostd.FridaRunResult
	err = s.runtimeHostJSON(ctx, e.Scope.HostID, "POST", "/v1/devices/"+url.PathEscape(e.Scope.DeviceID)+"/frida/run", request, &result)
	if err != nil {
		failed(err, true)
		return
	}
	if err = validateRuntimeExecution(e, result); err != nil {
		failed(err, true)
		return
	}
	e, err = s.persistRuntimeResult(ctx, e, result)
	if err != nil {
		return
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for runtimeHostActive(result.State) {
		select {
		case <-ctx.Done():
			failed(ctx.Err(), true)
			return
		case <-ticker.C:
		}
		if err = s.runtimeHostJSON(ctx, e.Scope.HostID, "GET", runtimeHostRunPath(e), nil, &result); err != nil {
			failed(err, true)
			return
		}
		if err = validateRuntimeExecution(e, result); err != nil {
			failed(err, true)
			return
		}
		e, err = s.persistRuntimeResult(ctx, e, result)
		if err != nil {
			return
		}
	}
}
func runtimeHostActive(state string) bool {
	return state == "preparing" || state == "running" || state == "stopping"
}
func validateRuntimeExecution(e runtimeExperiment, result hostd.FridaRunResult) error {
	if result.SchemaVersion != 1 || result.ExecutionID != e.ExecutionID || result.ExperimentID != e.ID || result.DeviceID != e.Scope.DeviceID || result.Package != e.Scope.Package || result.ScriptSHA256 != e.ScriptSHA256 || e.Scope.ProcessIdentity == nil || result.ProcessIdentity != *e.Scope.ProcessIdentity || result.HostEpoch != e.Scope.ProcessIdentity.HostEpoch || result.EventNo < 1 || len(result.Stdout) > hostd.FridaStdoutLimit || len(result.Stderr) > hostd.FridaStderrLimit {
		return revlabErrf(502, "hostd execution identity or output mismatch")
	}
	switch result.State {
	case "preparing", "running", "stopping", "completed", "failed", "cancelled", "timed_out", "unknown":
	default:
		return revlabErrf(502, "invalid hostd execution state")
	}
	return nil
}
func (s *Server) persistRuntimeResult(ctx context.Context, e runtimeExperiment, result hostd.FridaRunResult) (runtimeExperiment, error) {
	if e.Execution != nil && result.EventNo <= e.Execution.EventNo {
		return e, nil
	}
	result.Stdout = revlabRedactTraceText(result.Stdout, hostd.FridaStdoutLimit)
	result.Stderr = revlabRedactTraceText(result.Stderr, hostd.FridaStderrLimit)
	if !runtimeHostActive(result.State) && result.State != "unknown" {
		for name, data := range map[string]string{"stdout.txt": result.Stdout, "stderr.txt": result.Stderr} {
			if err := runtimeexp.WriteArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, name, []byte(data)); err != nil {
				return e, err
			}
		}
	}

	return s.updateRuntimeExperiment(ctx, e.ID, "hostd_result", func(current *runtimeExperiment) {
		if current.Execution != nil && current.Execution.EventNo >= result.EventNo {
			return
		}
		current.Execution = &result
		current.ExecutionState = result.State
		if runtimeDefinitelyNotStarted(result) {
			current.Lifecycle = "failed"
			current.ExecutionState = "not_started"
			current.Recovery = "not_required"
			return
		}
		if runtimeHostActive(result.State) {
			current.Lifecycle = "running"
			current.ExecutionState = "running"
		} else if result.State == "unknown" {
			current.Lifecycle = "reconciliation_required"
			current.Recovery = "unknown"
		} else {
			current.Lifecycle = "finished"
			if len(current.Restorations) == 0 && !current.Takeover {
				current.Recovery = "pending"
			}
		}
	})
}
func (s *Server) reconcileRuntimeExperiment(ctx context.Context, e runtimeExperiment, q runtimeControl, actor string) (runtimeExperiment, error) {
	switch q.Action {
	case "query_hostd":
		if e.ExecutionID == "" {
			return e, revlabErrf(409, "no execution to query")
		}
		var result hostd.FridaRunResult
		err := s.runtimeHostJSON(ctx, e.Scope.HostID, "GET", runtimeHostRunPath(e), nil, &result)
		if err == nil {
			err = validateRuntimeExecution(e, result)
		}
		if err != nil {
			return s.updateRuntimeExperiment(ctx, e.ID, "reconcile_unknown", func(current *runtimeExperiment) {
				current.Lifecycle = "reconciliation_required"
				current.ExecutionState = "unknown"
				current.Recovery = "unknown"
				current.Error = err.Error()
			})
		}
		return s.persistRuntimeResult(ctx, e, result)
	case "reject":
		if strings.TrimSpace(q.Note) == "" || e.ExecutionState != "unknown" {
			return e, revlabErrf(400, "unknown execution and a manual closure note are required")
		}
		e.Lifecycle = "closed_unresolved"
		e.Error = q.Note
		e.Verification = "rejected"
		saved, _, err := s.saveRuntimeChange(ctx, e, e.Revision, actor, "closed_unresolved", "", "", false, false, map[string]any{"note": q.Note, "execution_state": "unknown", "evidence_ids": q.EvidenceIDs})
		return saved, err
	case "start_verification":
		if !q.Consent {
			return e, revlabErrf(400, "observation setup consent is required")
		}
		o, err := s.admitRuntimeObservation(ctx, e.Scope.TargetID, runtimeObservationRequest{Scope: e.Scope.RuntimeScopeInput, NodeIDs: e.NodeIDs, Purpose: "after", ExperimentID: e.ID, DurationSec: 3, SetupConsent: true})
		if err != nil {
			return e, err
		}
		e.ObservationIDs = append(e.ObservationIDs, o.ID)
		saved, _, err := s.saveRuntimeChange(ctx, e, e.Revision, actor, "verification_observation", "", "", false, false, map[string]string{"observation_id": o.ID})
		return saved, err
	default:
		return e, revlabErrf(400, "unsupported reconcile action")
	}
}
func (s *Server) reviewRuntimeExperiment(ctx context.Context, e runtimeExperiment, q runtimeControl, actor string) (runtimeExperiment, error) {
	if q.Verdict != "verified" && q.Verdict != "rejected" || strings.TrimSpace(q.Note) == "" || len(q.Note) > 4096 || len(q.EvidenceIDs) > 64 {
		return e, revlabErrf(400, "review requires verdict, note and bounded evidence references")
	}
	if q.ClaimScope != "" && q.ClaimScope != "effect" && q.ClaimScope != "recovery" {
		return e, revlabErrf(400, "invalid review claim scope")
	}
	if q.ClaimScope == "recovery" {
		return s.reviewRuntimeRecovery(ctx, e, q, actor)
	}
	observations, err := s.runtimeObservations(ctx, e.Scope)
	if err != nil {
		return e, err
	}
	evidence := []runtimeObservation{}
	matchedValue := false
	for _, id := range q.EvidenceIDs {
		found := false
		for _, o := range observations {
			if o.ID == id && o.ExperimentID == e.ID && o.Scope.RuntimeScopeInput == e.Scope.RuntimeScopeInput && o.State == "completed" {
				evidence = append(evidence, o)
				found = true
				if e.DispatchStartedAt != nil && o.CreatedAt.After(*e.DispatchStartedAt) && o.PID == e.Scope.ProcessIdentity.PID && o.Scope.ProcessIdentity != nil && *o.Scope.ProcessIdentity == *e.Scope.ProcessIdentity && runtimeexp.JSONSHA(o.Scope.Installation) == runtimeexp.JSONSHA(e.Scope.Installation) {
					for _, sample := range o.Samples {
						if sample.NodeID != e.NodeIDs[0] {
							continue
						}
						v, ok := sample.Value.(map[string]any)
						if !ok {
							continue
						}
						expected := strings.TrimSpace(string(e.Operation.Value))
						if e.Kind == "script" {
							expected = "25"
						}
						if expected != "" && (fmt.Sprint(v["ret"]) == expected || fmt.Sprint(v["returned"]) == expected) {
							matchedValue = true
						}
					}
				}
			}
		}
		if !found {
			return e, revlabErrf(409, "review evidence is not a completed observation of this experiment")
		}
	}
	if q.Verdict == "verified" && (e.Execution == nil || e.ExecutionState == "unknown" || runtimeHostActive(e.Execution.State) || !matchedValue) {
		return e, revlabErrf(409, "verified requires a known execution and matching per-experiment return-value evidence; exit status and hit totals are insufficient")
	}
	if q.Supersedes != "" {
		found := false
		for _, review := range e.Reviews {
			if review.ID == q.Supersedes {
				found = true
			}
		}
		if !found {
			return e, revlabErrf(404, "superseded review not found")
		}
	}
	review := runtimeReview{ClaimScope: "effect", ID: "review-" + randomHex(12), Actor: actor, Verdict: q.Verdict, Note: q.Note, EvidenceIDs: q.EvidenceIDs, EvidenceSHA256: runtimeexp.JSONSHA(evidence), EventWatermark: e.Revision, CreatedAt: time.Now().UTC(), Supersedes: q.Supersedes}
	e.Reviews = append(e.Reviews, review)
	e.Verification = q.Verdict
	saved, _, err := s.saveRuntimeChange(ctx, e, e.Revision, actor, "operator_review", "", "", false, false, review)
	return saved, err
}
func (s *Server) restoreRuntimeExperiment(parent context.Context, e runtimeExperiment, id, action string) {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	update := func(state, detail string, process *hostd.RuntimeProcessIdentity, snapshot string) {
		saveCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_, _ = s.updateRuntimeExperiment(saveCtx, e.ID, "restoration_"+state, func(current *runtimeExperiment) {
			if state == "pending" && action == "restart_and_verify" && process != nil && snapshot != "" {
				current.Takeover = false
			}
			if state == "failed" || state == "unknown" {
				current.Takeover = true
			}
			current.Recovery = state
			for i := range current.Restorations {
				if current.Restorations[i].ID == id {
					current.Restorations[i].State = state
					current.Restorations[i].Error = detail
					current.Restorations[i].After = process
					current.Restorations[i].SnapshotID = snapshot
				}
			}
		})
	}
	var result hostd.FridaRunResult
	if err := s.runtimeHostJSON(ctx, e.Scope.HostID, "POST", runtimeHostRunPath(e)+"/stop", map[string]string{"operation_id": id}, &result); err != nil {
		update("unknown", err.Error(), nil, "")
		return
	}
	stopDeadline := time.Now().Add(10 * time.Second)
	for runtimeHostActive(result.State) && time.Now().Before(stopDeadline) {
		select {
		case <-ctx.Done():
			update("unknown", ctx.Err().Error(), nil, "")
			return
		case <-time.After(100 * time.Millisecond):
		}
		if err := s.runtimeHostJSON(ctx, e.Scope.HostID, "GET", runtimeHostRunPath(e), nil, &result); err != nil {
			update("unknown", err.Error(), nil, "")
			return
		}
	}
	if validateRuntimeExecution(e, result) != nil || result.State == "unknown" || runtimeHostActive(result.State) {
		update("unknown", "executor termination not confirmed", nil, "")
		return
	}
	if action == "stop_check" {
		update("pending", "executor ended; process effects and behavior restoration are not proven", nil, "")
		return
	}
	before, identityErr := s.readRuntimeIdentity(ctx, e.Scope.RuntimeScopeInput)
	if identityErr != nil || e.Scope.ProcessIdentity == nil || before.Process != *e.Scope.ProcessIdentity || before.Installation.BaseAPKSHA256 != e.Scope.Installation.BaseAPKSHA256 || runtimeexp.JSONSHA(before.Installation.CertificateSHA256) != runtimeexp.JSONSHA(e.Scope.Installation.CertificateSHA256) {
		update("unknown", "original installation must be identified before restarting", nil, "")
		return
	}
	update("restarting", "", nil, "")
	endpoint, err := s.revlabSvc().resolveHostEndpoint(ctx, e.Scope.HostID)
	if err != nil {
		update("unknown", err.Error(), nil, "")
		return
	}
	for _, step := range []string{"stop", "debug_info", "launch"} {
		status, body, err := s.revlabSvc().appAction(ctx, endpoint, e.Scope.DeviceID, e.Scope.Package, step)
		var res hostd.AppActionResult
		if err != nil || status != 200 || json.Unmarshal(body, &res) != nil || !res.OK || (step == "debug_info" && (res.AppDebugInfo == nil || res.Running)) {
			update("failed", "package "+step+" not confirmed", nil, "")
			return
		}
	}
	var pf runtimePreflight
	fresh := false
	for deadline := time.Now().Add(15 * time.Second); ; {
		pf, err = s.readRuntimeIdentity(ctx, e.Scope.RuntimeScopeInput)
		if err == nil && pf.Process.ProcessInstance != e.Scope.ProcessIdentity.ProcessInstance && pf.Installation.BaseAPKSHA256 == e.Scope.Installation.BaseAPKSHA256 && runtimeexp.JSONSHA(pf.Installation.CertificateSHA256) == runtimeexp.JSONSHA(e.Scope.Installation.CertificateSHA256) {
			fresh = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			update("unknown", "fresh process of the original installation not proven", nil, "")
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !fresh {
		update("unknown", "fresh process of the original installation not proven", nil, "")
		return
	}
	update("collecting", "", &pf.Process, "")
	snapshot, err := s.captureRuntimeSnapshotAccess(ctx, e.Scope.TargetID, runtimeSnapshotRequest{ProjectID: e.Scope.ProjectID, RunID: e.Scope.RunID, HostID: e.Scope.HostID, DeviceID: e.Scope.DeviceID, Package: e.Scope.Package, Phase: "baseline", Branch: e.Scope.Branch, Consent: true}, RuntimeScopeCleanup)
	if err != nil || snapshot.ProcessIdentity == nil || snapshot.ProcessIdentity.ProcessInstance != pf.Process.ProcessInstance {
		update("unknown", "fresh recovery baseline could not be archived", &pf.Process, "")
		return
	}
	// The host lock only releases after independently confirming process turnover.
	if err = s.runtimeHostJSON(ctx, e.Scope.HostID, "POST", runtimeHostRunPath(e)+"/reconcile", struct{}{}, &result); err != nil {
		update("unknown", err.Error(), &pf.Process, snapshot.ID)
		return
	}
	if validateRuntimeExecution(e, result) != nil || runtimeHostActive(result.State) || result.State == "unknown" {
		update("unknown", "invalid recovery receipt", &pf.Process, snapshot.ID)
		return
	}
	update("pending", "", &pf.Process, snapshot.ID)
}
func (s *Server) exportRuntimeExperiment(w http.ResponseWriter, r *http.Request, e runtimeExperiment) {
	watermark := e.Revision
	if value := r.URL.Query().Get("event_no"); value != "" {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < 1 || n > e.Revision {
			runtimeWriteError(w, revlabErrf(400, "invalid export watermark"))
			return
		}
		watermark = n
	}
	entries := map[string][]byte{}
	root := runtimeArtifactRoot(s.revlabSvc())
	for _, name := range []string{"script.js", "spec.json"} {
		b, err := runtimeexp.ReadArtifact(root, e.Scope.TaskID, e.ID, name)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		if (name == "script.js" && runtimeexp.SHA(b) != e.ScriptSHA256) || (name == "spec.json" && runtimeexp.SHA(b) != e.SpecSHA256) {
			runtimeWriteError(w, revlabErrf(409, "export integrity check failed"))
			return
		}
		entries[name] = b
	}
	events := []json.RawMessage{}
	var exportedExecution json.RawMessage
	exportedRestorations := map[string]json.RawMessage{}
	observationRefs := map[string]bool{}
	observationRefs[e.BaselineObservationID] = true
	tests := map[string]runtimeTest{}
	var cutoff time.Time
	after := int64(0)
	for {
		page, err := s.revlabSvc().store.RuntimeExperimentEvents(r.Context(), e.ID, after, 200)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		for _, event := range page {
			if event.EventNo <= watermark {
				b, _ := json.Marshal(event)
				events = append(events, b)
				cutoff = event.CreatedAt
				var payload map[string]json.RawMessage
				_ = json.Unmarshal(event.Payload, &payload)
				if strings.HasPrefix(event.Kind, "test_") {
					b := event.Payload
					if v := payload["test"]; len(v) > 0 {
						b = v
					}
					var test runtimeTest
					if json.Unmarshal(b, &test) == nil && test.ID != "" {
						tests[test.ID] = test
						observationRefs[test.ObservationID] = true
					}
				}
				if value := payload["execution"]; len(value) > 0 && string(value) != "null" {
					exportedExecution = value
				}
				if value := payload["restoration"]; len(value) > 0 && string(value) != "null" {
					var item runtimeRestoration
					if json.Unmarshal(value, &item) == nil && item.ID != "" {
						exportedRestorations[item.ID] = value
					}
				}
				if event.Kind == "restoration_requested" {
					var item runtimeRestoration
					if json.Unmarshal(event.Payload, &item) == nil {
						exportedRestorations[item.ID] = event.Payload
					}
				}
				var observationID string
				if json.Unmarshal(payload["observation_id"], &observationID) == nil && observationID != "" {
					observationRefs[observationID] = true
				}

			}
			after = event.EventNo
		}
		if len(page) < 200 || after >= watermark {
			break
		}
	}
	var lines bytes.Buffer
	for _, event := range events {
		lines.Write(event)
		lines.WriteByte('\n')
	}
	entries["events.jsonl"] = lines.Bytes()
	reviews := []runtimeReview{}
	for _, review := range e.Reviews {
		if review.EventWatermark < watermark {
			if review.ClaimScope == "recovery" {
				// A recovery signature concerns exactly the last restoration at that event.
				for i := len(e.Restorations) - 1; i >= 0; i-- {
					id := e.Restorations[i].ID
					var item runtimeRestoration
					if json.Unmarshal(exportedRestorations[id], &item) != nil || item.CreatedAt.After(review.CreatedAt) {
						continue
					}
					if item.State == "pending" && item.After != nil && item.SnapshotID != "" {
						item.State = "verified"
						exportedRestorations[id], _ = json.Marshal(item)
					}
					break
				}
			}
			for _, id := range review.EvidenceIDs {
				observationRefs[id] = true
			}
			reviews = append(reviews, review)
		}
	}
	entries["reviews.json"], _ = json.Marshal(reviews)
	if len(exportedExecution) > 0 {
		var execution map[string]any
		_ = json.Unmarshal(exportedExecution, &execution)
		for _, stream := range []string{"stdout", "stderr"} {
			if digest, ok := execution[stream+"_sha256"].(string); ok {
				data, err := runtimeexp.ReadArtifact(root, e.Scope.TaskID, e.ID, stream+".txt")
				if err != nil || runtimeexp.SHA(data) != digest {
					runtimeWriteError(w, revlabErrf(409, "output artifact integrity failed"))
					return
				}
				entries[stream+".txt"] = data
				execution[stream] = string(data)
			}
		}
		entries["execution.json"], _ = json.Marshal(execution)
	}
	entries["restorations.json"], _ = json.Marshal(exportedRestorations)
	observations, err := s.runtimeObservations(r.Context(), e.Scope)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	missing, err := s.exportRuntimeFacts(r.Context(), e, watermark, tests, entries, reviews)
	if err != nil {
		runtimeWriteError(w, revlabErrf(409, "%v", err))
		return
	}
	index := []string{}
	for _, observation := range observations {
		if observationRefs[observation.ID] && runtimeexp.IDPattern.MatchString(observation.ID) && observation.Scope.RuntimeScopeInput == e.Scope.RuntimeScopeInput && observation.Scope.TaskID == e.Scope.TaskID && (observation.ExperimentID == e.ID || observation.ID == e.BaselineObservationID && observation.ExperimentID == "") && observation.FinishedAt != nil && !observation.FinishedAt.After(cutoff) {
			index = append(index, observation.ID)
			entries["observations/"+observation.ID+".json"], _ = json.Marshal(observation)
		}
	}

	entries["observations/index.json"], _ = json.Marshal(index)
	entries["manifest.json"], _ = json.Marshal(map[string]any{"schema_version": 1, "experiment_id": e.ID, "scope": e.Scope, "spec_sha256": e.SpecSHA256, "script_sha256": e.ScriptSHA256, "event_watermark": watermark, "output_redaction": "server_trace_redaction_v1", "missing": missing})
	sums := map[string]string{}
	for name, b := range entries {
		sums[name] = runtimeexp.SHA(b)
	}
	entries["checksums.json"], _ = json.Marshal(sums)
	var archive bytes.Buffer
	zipper := zip.NewWriter(&archive)
	for name, data := range entries {
		file, err := zipper.Create(name)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		if _, err = file.Write(data); err != nil {
			runtimeWriteError(w, err)
			return
		}
	}
	if err := zipper.Close(); err != nil {
		runtimeWriteError(w, err)
		return
	}
	if archive.Len() > 128<<20 {
		runtimeWriteError(w, revlabErrf(413, "export exceeds limit"))
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+e.ID+`.zip"`)
	w.WriteHeader(200)
	_, _ = w.Write(archive.Bytes())
}

func latestRuntimeRestoration(e runtimeExperiment) *runtimeRestoration {
	if len(e.Restorations) == 0 {
		return nil
	}
	copy := e.Restorations[len(e.Restorations)-1]
	return &copy
}

// Recovery signing compares actual baseline/recovery return samples. It never
// treats executor exit, a screenshot, or cumulative graph hits as verification.
func (s *Server) reviewRuntimeRecovery(ctx context.Context, e runtimeExperiment, q runtimeControl, actor string) (runtimeExperiment, error) {
	if q.Verdict != "verified" {
		return e, revlabErrf(400, "recovery signing requires a verified verdict")
	}
	restoration := latestRuntimeRestoration(e)
	if e.Takeover || restoration != nil && restoration.AutomatedVerdict != "not_run" && restoration.AutomatedVerdict != "passed" {
		return e, revlabErrf(409, "recovery retest or manual takeover unresolved")
	}
	if restoration == nil || restoration.After == nil || restoration.SnapshotID == "" || e.BaselineObservationID == "" {
		return e, revlabErrf(409, "recovery requires a fresh process, archived baseline and original observation")
	}
	observations, err := s.runtimeObservations(ctx, e.Scope)
	if err != nil {
		return e, err
	}
	values := func(o runtimeObservation) map[string]bool {
		out := map[string]bool{}
		for _, sample := range o.Samples {
			if sample.NodeID != e.NodeIDs[0] {
				continue
			}
			v, ok := sample.Value.(map[string]any)
			if !ok {
				continue
			}
			if value, ok := v["ret"]; ok {
				out[fmt.Sprint(value)] = true
			}
		}
		return out
	}
	baselineValues := map[string]bool{}
	for _, observation := range observations {
		if observation.ID == e.BaselineObservationID && observation.Scope.RuntimeScopeInput == e.Scope.RuntimeScopeInput && observation.State == "completed" && observation.Scope.ProcessIdentity != nil && runtimeexp.JSONSHA(observation.Scope.Installation) == runtimeexp.JSONSHA(e.Scope.Installation) {
			baselineValues = values(observation)
		}
	}
	matched := false
	evidence := []runtimeObservation{}
	for _, id := range q.EvidenceIDs {
		found := false
		for _, observation := range observations {
			if observation.ID == id && observation.ExperimentID == e.ID && observation.State == "completed" && observation.Scope.RuntimeScopeInput == e.Scope.RuntimeScopeInput && observation.PID == restoration.After.PID && observation.Scope.ProcessIdentity != nil && *observation.Scope.ProcessIdentity == *restoration.After && runtimeexp.JSONSHA(observation.Scope.Installation) == runtimeexp.JSONSHA(e.Scope.Installation) && observation.CreatedAt.After(restoration.CreatedAt) {
				found = true
				evidence = append(evidence, observation)
				for value := range values(observation) {
					if baselineValues[value] {
						matched = true
					}
				}
			}
		}
		if !found {
			return e, revlabErrf(409, "recovery evidence is outside the fresh restored process")
		}
	}
	if !matched {
		return e, revlabErrf(409, "recovery requires matching original and fresh return-value observations")
	}
	review := runtimeReview{ID: "review-" + randomHex(12), ClaimScope: "recovery", Actor: actor, Verdict: "verified", Note: q.Note, EvidenceIDs: q.EvidenceIDs, EvidenceSHA256: runtimeexp.JSONSHA([]any{restoration, evidence}), EventWatermark: e.Revision, CreatedAt: time.Now().UTC()}
	e.Reviews = append(e.Reviews, review)
	e.Recovery = "verified"
	e.Restorations[len(e.Restorations)-1].State = "verified"
	if e.ExecutionState == "unknown" {
		e.Lifecycle = "closed_unresolved"
	}
	saved, _, err := s.saveRuntimeChange(ctx, e, e.Revision, actor, "operator_recovery_review", "", "", false, true, review)
	return saved, err
}

func runtimeDefinitelyNotStarted(result hostd.FridaRunResult) bool {
	if result.State != "failed" || result.ExitCode != nil {
		return false
	}
	switch result.TerminationReason {
	case "rejected_before_execution", "identity_changed", "preparation_failed", "script_changed", "journal_failed_before_execution", "native_identity_changed":
		return true
	}
	return false
}

// Large output is an immutable artifact, not an event payload. Escaping control
// bytes can multiply JSON size even when raw stdout is within its byte limit.
func runtimeEventExecution(result *hostd.FridaRunResult) any {
	if result == nil {
		return nil
	}
	copy := *result
	copy.Stdout, copy.Stderr = "", ""
	raw, _ := json.Marshal(copy)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if !runtimeHostActive(result.State) && result.State != "unknown" {
		out["stdout_sha256"] = runtimeexp.SHA([]byte(result.Stdout))
		out["stderr_sha256"] = runtimeexp.SHA([]byte(result.Stderr))
	}
	return out
}
