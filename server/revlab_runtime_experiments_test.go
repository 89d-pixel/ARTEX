package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRuntimeExperimentMainMuxApprovalExecutionAndReconciliation(t *testing.T) {
	runtimeMuxFixture(t, "")
}

func TestRuntimeFixtureOfflineChain(t *testing.T)      { runtimeMuxFixture(t, "chain") }
func TestRuntimeFixtureFailedRestoration(t *testing.T) { runtimeMuxFixture(t, "failure") }
func runtimeMuxFixture(t *testing.T, scenario string) {
	rs, _, target := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	t.Cleanup(svc.experiments.close)
	base := "/api/revlab/targets/" + target
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Fixed fixture experiment", Strategy: "static", Key: "p1"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	bindRuntimeTestTarget(t, rs, target, "local", "dev", runtimeexp.Package)
	scope := RuntimeScopeInput{ProjectID: "p1", RunID: run.ID, HostID: "local", DeviceID: "dev", Package: runtimeexp.Package, Branch: "test"}
	graph := callgraph.New(target)
	graph.Merge([]callgraph.Node{{ID: "fixture-node", Name: "currentState", Pkg: runtimeexp.Package + ".FixtureEntitlement", Lang: callgraph.LangJava, Meta: map[string]any{"signature": "()Z"}}}, nil)
	if scenario != "" {
		graph = callgraph.New(target)
		graph.Merge([]callgraph.Node{{ID: "fixture-node", Name: "scoreDelta", Pkg: runtimeexp.Package + ".FixtureNative", Lang: callgraph.LangJava, Meta: map[string]any{"signature": "(I)I"}}}, nil)
	}
	if err := svc.store.SaveCallGraph(t.Context(), target, graph); err != nil {
		t.Fatal(err)
	}
	capture := hostd.RuntimeCapture{Package: runtimeexp.Package}
	runtimeTestIdentity(&capture)
	capture.Installation.Status = "registered_build"
	capture.Installation.VersionCode = "1"
	capture.Installation.CertificateSHA256 = []string{strings.Repeat("c", 64)}
	capture.Installation.Missing = []string{"installation_set_sha256"}
	selector := runtimeexp.Catalog()["local_display_branch"]
	manifest := map[string]any{"fixture_id": "fixture-test", "package": runtimeexp.Package, "build_status": "compiled", "source_sha256": strings.Repeat("a", 64), "apk": map[string]any{"sha256": capture.Installation.BaseAPKSHA256, "certificate_sha256": capture.Installation.CertificateSHA256}, "runtime_targets": map[string]runtimeexp.Target{selector.Key: selector}, "runtime_scripts": map[string]string{}}
	var adapter offlineFixture
	if scenario != "" {
		selector = runtimeexp.Catalog()["score_delta_java"]
		manifest["runtime_targets"] = map[string]runtimeexp.Target{selector.Key: selector}
		manifest["test_apk"] = map[string]any{"sha256": strings.Repeat("f", 64), "certificate_sha256": capture.Installation.CertificateSHA256}
		manifest["cases"] = []string{hostd.LiveScoreCase}
	}
	raw, _ := json.Marshal(manifest)
	file := filepath.Join(t.TempDir(), "mock-fixture.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS", file)
	var calls, executions atomic.Int32
	var restarted atomic.Bool
	var rejectUpload, unknown atomic.Bool
	var mu sync.Mutex
	results := map[string]hostd.FridaRunResult{}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if scenario != "" && adapter.handle(w, r) {
			return
		}
		switch {
		case r.URL.Path == "/v1/capabilities":
			writeJSON(w, 200, map[string]any{"runtime_experiments_v1": map[string]any{"protocol_version": 1, "query": true, "stop": true, "fixture_ids": []string{"fixture-test"}}})
		case strings.HasSuffix(r.URL.Path, "/runtime-identity"):
			identity := *capture.ProcessIdentity
			if restarted.Load() {
				identity.PID = 124
				identity.StartTicks = "54321"
				identity.ProcessInstance = runtimeexp.JSONSHA([]any{identity.Package, identity.PID, identity.UID, identity.StartTicks, identity.BootID, identity.HostEpoch})
			}
			writeJSON(w, 200, map[string]any{"process": identity, "installation": capture.Installation})
		case strings.HasSuffix(r.URL.Path, "/app-action"):
			var action hostd.AppActionRequest
			_ = json.NewDecoder(r.Body).Decode(&action)
			if scenario != "" && action.Action == "debug_info" && !adapter.stopped.Load() {
				writeJSON(w, 200, hostd.AppActionResult{OK: true, DeviceID: "dev", Package: runtimeexp.Package, Action: action.Action, AppDebugInfo: &hostd.AppDebugInfo{Running: true}})
				return
			}
			if action.Action == "stop" {
				adapter.stopped.Store(true)
				if scenario == "failure" {
					w.WriteHeader(503)
					return
				}
			}
			if action.Action == "launch" {
				adapter.stopped.Store(false)
				restarted.Store(true)
			}
			writeJSON(w, 200, hostd.AppActionResult{OK: true, DeviceID: "dev", Package: runtimeexp.Package, Action: action.Action, AppDebugInfo: &hostd.AppDebugInfo{Running: false}})
		case strings.HasSuffix(r.URL.Path, "/runtime-snapshots"):
			var q hostd.RuntimeCaptureRequest
			_ = json.NewDecoder(r.Body).Decode(&q)
			c := hostd.RuntimeCapture{ID: q.ID, TaskID: q.TaskID, DeviceID: "dev", HostID: "local", Package: q.Package, Warnings: []string{}}
			runtimeTestIdentity(&c)
			c.ProcessIdentity.PID = 124
			c.ProcessIdentity.StartTicks = "54321"
			p := c.ProcessIdentity
			p.ProcessInstance = runtimeexp.JSONSHA([]any{p.Package, p.PID, p.UID, p.StartTicks, p.BootID, p.HostEpoch})
			file := "/data/app/" + runtimeexp.Package + "-abc/base.apk"
			c.Modules = []hostd.RuntimeModule{{ID: "mod-" + runtimeexp.SHA([]byte(file))[:24], Name: "base.apk", Path: file, Status: "metadata_only", Error: "mock metadata only"}}
			writeJSON(w, 200, c)
		case r.URL.Path == "/v1/workspace/upload":
			if rejectUpload.Load() {
				writeErr(w, 502, "injected upload failure")
				return
			}
			var content bytes.Buffer
			_, _ = content.ReadFrom(r.Body)
			writeJSON(w, 200, hostd.WorkspaceSyncResponse{TaskID: run.TaskID, RelPath: r.URL.Query().Get("rel_path"), SHA256: runtimeexp.SHA(content.Bytes()), Size: int64(content.Len())})
		case strings.HasSuffix(r.URL.Path, "/frida/run"):
			executions.Add(1)
			var q hostd.FridaRunRequest
			_ = json.NewDecoder(r.Body).Decode(&q)
			if q.TaskID != run.TaskID || q.Mode != "attach" {
				t.Error("bad dispatch", q)
			}
			zero := 0
			now := time.Now().UTC()
			result := hostd.FridaRunResult{SchemaVersion: 1, ExecutionID: q.ExecutionID, ExperimentID: q.ExperimentID, DeviceID: "dev", Package: runtimeexp.Package, State: "completed", StartedAt: now, FinishedAt: &now, ExitCode: &zero, ScriptSHA256: q.ScriptSHA256, ProcessIdentity: q.ProcessIdentity, HostEpoch: q.ProcessIdentity.HostEpoch, DetachStatus: "executor_exited", EventNo: 3, Stdout: "token=private-value"}
			mu.Lock()
			results[q.ExecutionID] = result
			mu.Unlock()
			if unknown.Load() {
				w.WriteHeader(502)
				return
			}
			writeJSON(w, 202, result)
		case strings.Contains(r.URL.Path, "/frida/runs/"):
			id := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/devices/dev/frida/runs/"), "/")[0]
			mu.Lock()
			result, ok := results[id]
			mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				return
			}
			writeJSON(w, 200, result)
		default:
			w.WriteHeader(404)
		}
	}))
	defer fake.Close()
	if err := svc.store.UpsertHost(t.Context(), revlabstore.HostRecord{ID: "local", Endpoint: fake.URL, Online: true}); err != nil {
		t.Fatal(err)
	}
	var pf runtimePreflight
	raw = revlabExpectStatus(t, rs, "POST", base+"/runtime/preflight", map[string]any{"scope": scope, "node_ids": []string{"fixture-node"}, "operation_kind": "return_override"}, 200)
	if json.Unmarshal(raw, &pf) != nil {
		t.Fatal(string(raw))
	}
	baselineScope, err := rs.s.resolveRuntimeScope(t.Context(), target, scope, RuntimeScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	baselineScope.ProcessIdentity = capture.ProcessIdentity
	baselineScope.Installation = capture.Installation
	original := runtimeObservation{SchemaVersion: 1, Revision: 1, ID: "obs-original", TargetID: target, Scope: baselineScope, State: "completed", PID: 123, CreatedAt: time.Now().UTC(), Samples: []runtimeObservationSample{{ID: "sample-original", NodeID: "fixture-node", Source: "mock_trace", Value: map[string]any{"ret": "false"}}}}
	if scenario != "" {
		now := time.Now().UTC()
		original.FinishedAt = &now
		original.NodeIDs = []string{"fixture-node"}
		original.Purpose = "baseline"
		original.Samples[0].Value = map[string]any{"ret": "10"}
	}
	if _, err := svc.store.SaveRuntimeObservation(t.Context(), original.entity(), 0, nil); err != nil {
		t.Fatal(err)
	}
	prefix := base + "/runtime-experiments"
	query := "?project_id=p1&run_id=" + run.ID
	preview := func() runtimeExperiment {
		before := calls.Load()
		baselineID := ""
		if scope.DeviceID == "dev" {
			baselineID = "obs-original"
		}
		raw := revlabExpectStatus(t, rs, "POST", prefix+"/preview", runtimePreviewRequest{BaselineObservationID: baselineID, Scope: scope, PreflightID: pf.ID, Kind: "return_override", FixtureManifestID: "fixture-test", NodeIDs: []string{"fixture-node"}, Operation: runtimeOperation{TargetKey: "local_display_branch", ReturnType: "boolean", Value: json.RawMessage("true")}}, 201)
		var envelope struct {
			Experiment runtimeExperiment `json:"experiment"`
		}
		_ = json.Unmarshal(raw, &envelope)
		if calls.Load() != before || !envelope.Experiment.Executable {
			t.Fatal("preview touched device or did not enable registered fixture", string(raw))
		}
		return envelope.Experiment
	}
	read := func(id string) runtimeExperiment {
		raw := revlabExpectStatus(t, rs, "GET", prefix+"/"+id+query, nil, 200)
		var envelope struct {
			Experiment runtimeExperiment `json:"experiment"`
		}
		_ = json.Unmarshal(raw, &envelope)
		return envelope.Experiment
	}
	control := func(e runtimeExperiment, action string, q runtimeControl, status int) runtimeExperiment {
		q.Scope = e.Scope.RuntimeScopeInput
		raw := revlabExpectStatus(t, rs, "POST", prefix+"/"+e.ID+"/"+action, q, status)
		var envelope struct {
			Experiment runtimeExperiment `json:"experiment"`
		}
		_ = json.Unmarshal(raw, &envelope)
		return envelope.Experiment
	}
	if scenario != "" {
		raw := revlabExpectStatus(t, rs, "POST", prefix+"/preview", runtimePreviewRequest{BaselineObservationID: original.ID, Scope: scope, PreflightID: pf.ID, Kind: "return_override", FixtureManifestID: "fixture-test", NodeIDs: []string{"fixture-node"}, Operation: runtimeOperation{TargetKey: selector.Key, ReturnType: "int32", Value: json.RawMessage("25")}}, 201)
		var envelope struct {
			Experiment runtimeExperiment `json:"experiment"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			t.Fatal(string(raw))
		}
		e := envelope.Experiment
		wait := func(done func(runtimeExperiment) bool) {
			t.Helper()
			for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
				e = read(e.ID)
				if done(e) {
					return
				}
			}
			t.Fatalf("fixture timed out: %s %s %#v", e.Lifecycle, e.Recovery, e.Tests)
		}
		stage := func(phase, id string) {
			t.Helper()
			action := "start"
			if e.Takeover {
				action = "continue"
			}
			e = control(e, "tests", runtimeControl{ExpectedRevision: e.Revision, IdempotencyKey: "test-" + phase, Phase: phase, ObservationID: id, Action: action, Consent: true, ApproveRecovery: true}, 202)
			wait(func(v runtimeExperiment) bool { return v.TestActive == "" })
			if e.Tests[len(e.Tests)-1].Verdict != "passed" && !(scenario == "failure" && phase == "experiment") {
				t.Fatalf("fixture %s: %+v", phase, e.Tests[len(e.Tests)-1])
			}
		}
		control(e, "evidence", runtimeControl{ExpectedRevision: e.Revision, Consent: true, Action: "screenshot", Phase: "baseline", ObservationID: "obs-foreign"}, 409)
		if scenario == "chain" {
			adapter.hold.Store(true)
			defer adapter.hold.Store(false)
			e = control(e, "tests", runtimeControl{ExpectedRevision: e.Revision, IdempotencyKey: "take-over", Phase: "baseline", ObservationID: original.ID, Action: "start", Consent: true}, 202)
			wait(func(v runtimeExperiment) bool { return adapter.entered.Load() })
			control(e, "takeover", runtimeControl{ExpectedRevision: e.Revision, TestID: "test-wrong"}, 409)
			e = control(e, "takeover", runtimeControl{ExpectedRevision: e.Revision - 1, TestID: e.TestActive}, 200)
			adapter.hold.Store(false)
			wait(func(v runtimeExperiment) bool {
				svc.experiments.mu.Lock()
				defer svc.experiments.mu.Unlock()
				return svc.experiments.active[testWorkerKey(e.ID)] == nil
			})
			if !e.Takeover || adapter.backs.Load() != 0 {
				t.Fatal("manual takeover failed")
			}
		}
		stage("baseline", original.ID)
		watermark := e.Revision
		e = control(e, "approvals", runtimeControl{ExpectedRevision: e.Revision, Consent: true, PreviewSHA256: e.PreviewSHA256}, 201)
		e = control(e, "execute", runtimeControl{ExpectedRevision: e.Revision, ApprovalID: e.Approval.ID, PreviewSHA256: e.PreviewSHA256, IdempotencyKey: "execute-fixture"}, 202)
		wait(func(v runtimeExperiment) bool { return v.Lifecycle == "finished" })
		observe := func(phase, ret string) *runtimeObservation {
			t.Helper()
			now := time.Now().UTC()
			o := original
			o.ID = "obs-" + phase
			o.ExperimentID = e.ID
			o.Purpose = phase
			o.CreatedAt = now
			o.FinishedAt = &now
			o.Scope = e.Scope
			o.Samples = []runtimeObservationSample{{ID: "sample-" + phase, NodeID: "fixture-node", Source: "mock_trace", Value: map[string]any{"ret": ret}}}
			if phase == "recovery" {
				o.Scope.ProcessIdentity = latestRuntimeRestoration(e).After
				o.PID = o.Scope.ProcessIdentity.PID
			}
			if _, err := svc.store.SaveRuntimeObservation(t.Context(), o.entity(), 0, nil); err != nil {
				t.Fatal(err)
			}
			return &o
		}
		after := observe("after", "25")
		adapter.modified.Store(scenario != "failure")
		stage("experiment", after.ID)
		if scenario == "failure" {
			wait(func(v runtimeExperiment) bool { return v.Recovery == "failed" })
			if !e.Takeover || e.AutomatedVerdict != "failed" || adapter.backs.Load() != 1 || len(e.Evidence) != 4 {
				t.Fatal("failure was not fenced", e.Recovery, e.AutomatedVerdict)
			}
			other := e
			other.ID = "experiment-other"
			other.ExecutionID = ""
			other.Revision = 0
			if _, _, err := rs.s.saveRuntimeChange(t.Context(), other, 0, "test", "attempt", "", "", true, false, struct{}{}); err == nil {
				t.Fatal("failed recovery released binding")
			}
			return
		}
		if e.AutomatedVerdict != "passed" || e.Verification != "unverified" {
			t.Fatal("automation wrote manual verdict")
		}
		e = control(e, "reviews", runtimeControl{ExpectedRevision: e.Revision, Verdict: "rejected", Note: "manual conflict", EvidenceIDs: []string{after.ID}}, 201)
		if !e.ReviewConflict {
			t.Fatal("missing conflict")
		}
		e = control(e, "reviews", runtimeControl{ExpectedRevision: e.Revision, Verdict: "verified", Supersedes: e.Reviews[0].ID, Note: "reviewed mock score", EvidenceIDs: []string{after.ID}}, 201)
		if e.ReviewConflict {
			t.Fatal("stale conflict")
		}
		dir := revlabDecompiledDir(rs.dataDir, target)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "note.c"), []byte("int a;"), 0600); err != nil {
			t.Fatal(err)
		}
		head := ""
		review := e.Reviews[len(e.Reviews)-1]
		notes := recoveryNotes{ExperimentRefs: []recoveryExperimentRef{{RunID: run.ID, ExperimentID: e.ID, ExecutionID: e.ExecutionID, ReviewID: review.ID, Verdict: review.Verdict, EventWatermark: review.EventWatermark + 1, ScriptSHA: e.ScriptSHA256}}, Tool: "editor", Logic: "fixture", Steps: "rename", ObservationRefs: []recoveryObservationRef{{ID: after.ID, RunID: run.ID}}}
		revlabExpectStatus(t, rs, "POST", base+"/code/recovery?project_id=p1&kind=workspace&path=note.c", recoveryRequest{Expected: &head, SourceSHA: recoveryHash("int a;"), Recovered: "int points;", recoveryNotes: notes}, 201)
		adapter.modified.Store(false)
		e = control(e, "restorations", runtimeControl{ExpectedRevision: e.Revision, Consent: true, Action: "restart_and_verify", IdempotencyKey: "fixture-restore"}, 202)
		wait(func(v runtimeExperiment) bool { return len(v.Restorations) > 0 && v.Restorations[0].SnapshotID != "" })
		recovered := observe("recovery", "10")
		stage("recovery", recovered.ID)
		if e.Recovery == "verified" {
			t.Fatal("automatic recovery signed")
		}
		e = control(e, "reviews", runtimeControl{ExpectedRevision: e.Revision, Verdict: "verified", ClaimScope: "recovery", Note: "reviewed matching recovery", EvidenceIDs: []string{recovered.ID}}, 201)
		if e.Recovery != "verified" || len(e.Evidence) != 6 {
			t.Fatal("incomplete chain")
		}
		attachmentURL := prefix + "/" + e.ID + "/evidence/"
		if b := revlabExpectStatus(t, rs, "GET", attachmentURL+e.Evidence[0].ID+query, nil, 200); runtimeexp.SHA(b) != e.Evidence[0].SHA256 {
			t.Fatal("wrong evidence bytes")
		}
		revlabExpectStatus(t, rs, "GET", attachmentURL+"ev-foreign"+query, nil, 404)
		export := prefix + "/" + e.ID + "/export" + query
		checkFixtureZip(t, revlabExpectStatus(t, rs, "GET", export, nil, 200), 6)
		checkFixtureZip(t, revlabExpectStatus(t, rs, "GET", export+"&event_no="+strconv.FormatInt(watermark, 10), nil, 200), 2)
		if err := os.Remove(filepath.Join(runtimeArtifactRoot(svc), e.Scope.TaskID, "revlab/runtime-experiments", e.ID, e.Evidence[0].fileName())); err != nil {
			t.Fatal(err)
		}
		revlabExpectStatus(t, rs, "GET", export, nil, 409)
		revlabExpectStatus(t, rs, "GET", attachmentURL+e.Evidence[0].ID+query, nil, 409)
		return
	}
	expired := preview()
	expired, err = rs.s.updateRuntimeExperiment(t.Context(), expired.ID, "test_expired_preview", func(current *runtimeExperiment) { current.ExpiresAt = time.Now().Add(-time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	beforeExpired := calls.Load()
	control(expired, "approvals", runtimeControl{ExpectedRevision: expired.Revision, PreviewSHA256: expired.PreviewSHA256, Consent: true}, 409)
	if calls.Load() != beforeExpired {
		t.Fatal("expired preview reached device")
	}
	e := preview()
	control(e, "execute", runtimeControl{ExpectedRevision: e.Revision, IdempotencyKey: "no-approval", PreviewSHA256: e.PreviewSHA256}, 409)
	approved := control(e, "approvals", runtimeControl{ExpectedRevision: e.Revision, PreviewSHA256: e.PreviewSHA256, Consent: true}, 201)
	q := runtimeControl{Scope: scope, ExpectedRevision: approved.Revision, ApprovalID: approved.Approval.ID, PreviewSHA256: approved.PreviewSHA256, IdempotencyKey: "execute-once"}
	admitted := control(approved, "execute", q, 202)
	again := control(approved, "execute", q, 202)
	if again.ExecutionID != admitted.ExecutionID {
		t.Fatal("idempotency changed execution")
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond * 5) {
		e = read(e.ID)
		if e.Lifecycle == "finished" {
			break
		}
	}
	if e.Lifecycle != "finished" || e.Verification != "unverified" || executions.Load() != 1 || e.Execution == nil || strings.Contains(e.Execution.Stdout, "private-value") {
		t.Fatal(e, executions.Load())
	}
	control(e, "reviews", runtimeControl{ExpectedRevision: e.Revision, Verdict: "verified", Note: "exit zero alone"}, 409)
	e = control(e, "reviews", runtimeControl{ExpectedRevision: e.Revision, Verdict: "rejected", Note: "behavior not independently observed"}, 201)
	stale := q
	stale.IdempotencyKey = "another"
	control(e, "execute", stale, 409)
	second := preview()
	second = control(second, "approvals", runtimeControl{ExpectedRevision: second.Revision, PreviewSHA256: second.PreviewSHA256, Consent: true}, 201)
	control(second, "execute", runtimeControl{ExpectedRevision: second.Revision, PreviewSHA256: second.PreviewSHA256, ApprovalID: second.Approval.ID, IdempotencyKey: "binding-collision"}, 409)
	raw = revlabExpectStatus(t, rs, "GET", prefix+"/"+e.ID+"/export"+query, nil, 200)
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(archive.File) < 5 {
		t.Fatal("invalid export", err)
	}
	revlabExpectStatus(t, rs, "GET", prefix+"/"+e.ID+"?project_id=p1&run_id=other", nil, 409)
	// An explicit request on another binding loses its response after dispatch.
	scope.DeviceID = "dev-other"
	bindRuntimeTestTarget(t, rs, target, "local", scope.DeviceID, runtimeexp.Package)
	raw = revlabExpectStatus(t, rs, "POST", base+"/runtime/preflight", map[string]any{"scope": scope, "node_ids": []string{"fixture-node"}, "operation_kind": "return_override"}, 200)
	_ = json.Unmarshal(raw, &pf)
	lost := preview()
	lost = control(lost, "approvals", runtimeControl{ExpectedRevision: lost.Revision, PreviewSHA256: lost.PreviewSHA256, Consent: true}, 201)
	unknown.Store(true)
	lost = control(lost, "execute", runtimeControl{ExpectedRevision: lost.Revision, PreviewSHA256: lost.PreviewSHA256, ApprovalID: lost.Approval.ID, IdempotencyKey: "unknown-dispatch"}, 202)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond * 5) {
		lost = read(lost.ID)
		if lost.Lifecycle == "reconciliation_required" {
			break
		}
	}
	if lost.ExecutionState != "unknown" || executions.Load() != 2 {
		t.Fatal(lost, executions.Load())
	}
	for i := 0; i < 3; i++ {
		lost = control(lost, "reconcile", runtimeControl{ExpectedRevision: lost.Revision, Action: "query_hostd"}, 200)
	}
	if executions.Load() != 2 {
		t.Fatal("reconciliation replayed execute")
	}
	lost = control(lost, "reconcile", runtimeControl{ExpectedRevision: lost.Revision, Action: "reject", Note: "operator closes unresolved attempt"}, 200)
	if lost.Lifecycle != "closed_unresolved" || lost.ExecutionState != "unknown" {
		t.Fatal(lost)
	}
	// A cancelled analysis run retains cleanup access.
	runResponse(t, rs, base+"/analysis-runs/"+run.ID+"/cancel", run.revlabAnalysisScope)
	e = read(e.ID)
	e = control(e, "stop", runtimeControl{ExpectedRevision: e.Revision, IdempotencyKey: "stop-after-cancel"}, 202)
	if e.Recovery != "stopping" && e.Recovery != "pending" {
		t.Fatal(e)
	}
	e = read(e.ID)
	e = control(e, "restorations", runtimeControl{ExpectedRevision: e.Revision, IdempotencyKey: "recover-cancelled-run", Action: "restart_and_verify", Consent: true}, 202)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond * 5) {
		e = read(e.ID)
		if len(e.Restorations) > 0 && e.Restorations[len(e.Restorations)-1].SnapshotID != "" {
			break
		}
	}
	if len(e.Restorations) != 1 || e.Restorations[0].SnapshotID == "" || e.Restorations[0].After == nil || e.Restorations[0].After.ProcessInstance == e.Restorations[0].Before.ProcessInstance || e.Recovery != "pending" || e.Restorations[0].AutomatedVerdict != "not_run" {
		t.Fatal("restore evidence not archived", e)
	}
	recovered := original
	recovered.ID = "obs-recovery"
	recovered.ExperimentID = e.ID
	recovered.PID = 124
	recovered.CreatedAt = time.Now().UTC()
	recovered.Scope = e.Scope
	recovered.Scope.ProcessIdentity = e.Restorations[0].After
	if _, err := svc.store.SaveRuntimeObservation(t.Context(), recovered.entity(), 0, nil); err != nil {
		t.Fatal(err)
	}
	e = control(e, "reviews", runtimeControl{ExpectedRevision: e.Revision, ClaimScope: "recovery", Verdict: "verified", Note: "operator compared original and fresh fixture returns", EvidenceIDs: []string{recovered.ID}}, 201)
	if e.Recovery != "verified" || e.Verification != "rejected" {
		t.Fatal("recovery rewrote execution review", e)
	}
	response, err := http.Get(rs.ts.URL + prefix + query)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatal(response.StatusCode)
	}
}

func TestRuntimeExecutionEventKeepsEscapedOutputOutOfEventPayload(t *testing.T) {
	result := hostd.FridaRunResult{State: "completed", Stdout: strings.Repeat("\x00", hostd.FridaStdoutLimit), Stderr: strings.Repeat("\t", hostd.FridaStderrLimit)}
	raw, err := json.Marshal(runtimeEventExecution(&result))
	if err != nil || len(raw) > 32<<10 {
		t.Fatal("output inflated event", len(raw), err)
	}
	var event map[string]any
	_ = json.Unmarshal(raw, &event)
	if event["stdout"] != "" || event["stdout_sha256"] != runtimeexp.SHA([]byte(result.Stdout)) {
		t.Fatal(event)
	}
}
