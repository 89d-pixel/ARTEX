package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

type runtimeOperation struct {
	TargetKey        string                     `json:"target_key,omitempty"`
	ReturnType       string                     `json:"return_type,omitempty"`
	Value            json.RawMessage            `json:"value,omitempty"`
	ScriptArtifactID string                     `json:"script_artifact_id,omitempty"`
	ScriptSHA256     string                     `json:"script_sha256,omitempty"`
	Parameters       map[string]json.RawMessage `json:"parameters,omitempty"`
}
type runtimePreviewRequest struct {
	Scope                 RuntimeScopeInput `json:"scope"`
	PreflightID           string            `json:"preflight_id"`
	Kind                  string            `json:"kind"`
	FixtureManifestID     string            `json:"fixture_manifest_id"`
	NodeIDs               []string          `json:"node_ids"`
	Operation             runtimeOperation  `json:"operation"`
	BaselineObservationID string            `json:"baseline_observation_id,omitempty"`
	TimeoutSec            *int              `json:"timeout_sec,omitempty"`
	Script                string            `json:"script,omitempty"` // unregistered text is an archive-only draft
}
type runtimeApproval struct {
	ID            string    `json:"id"`
	Actor         string    `json:"actor"`
	PreviewSHA256 string    `json:"preview_sha256"`
	ExpiresAt     time.Time `json:"expires_at"`
	ExecutionID   string    `json:"execution_id,omitempty"`
}
type runtimeReview struct {
	ClaimScope     string    `json:"claim_scope"`
	ID             string    `json:"id"`
	Actor          string    `json:"actor"`
	Verdict        string    `json:"verdict"`
	Note           string    `json:"note"`
	EvidenceIDs    []string  `json:"evidence_ids"`
	EvidenceSHA256 string    `json:"evidence_manifest_sha"`
	EventWatermark int64     `json:"event_watermark"`
	CreatedAt      time.Time `json:"created_at"`
	Supersedes     string    `json:"supersedes_review_id,omitempty"`
}
type runtimeRestoration struct {
	ID               string                        `json:"id"`
	Action           string                        `json:"action"`
	State            string                        `json:"state"`
	Actor            string                        `json:"actor"`
	Before           hostd.RuntimeProcessIdentity  `json:"before"`
	After            *hostd.RuntimeProcessIdentity `json:"after,omitempty"`
	SnapshotID       string                        `json:"snapshot_id,omitempty"`
	ObservationID    string                        `json:"observation_id,omitempty"`
	Error            string                        `json:"error,omitempty"`
	AutomatedVerdict string                        `json:"automated_verdict"`
	CreatedAt        time.Time                     `json:"created_at"`
}
type runtimeExperiment struct {
	Evidence              []runtimeAttachment   `json:"evidence,omitempty"`
	Tests                 []runtimeTest         `json:"tests,omitempty"`
	TestActive            string                `json:"test_active,omitempty"`
	Takeover              bool                  `json:"manual_takeover,omitempty"`
	ReviewConflict        bool                  `json:"review_conflict,omitempty"`
	OperationID           string                `json:"operation_id,omitempty"`
	SchemaVersion         int                   `json:"schema_version"`
	ID                    string                `json:"id"`
	Revision              int64                 `json:"revision"`
	Scope                 ResolvedRuntimeScope  `json:"scope"`
	Kind                  string                `json:"kind"`
	FixtureManifestID     string                `json:"fixture_manifest_id"`
	FixtureManifestSHA256 string                `json:"fixture_manifest_sha256"`
	NodeIDs               []string              `json:"node_ids"`
	CanonicalTarget       runtimeexp.Target     `json:"canonical_target"`
	Operation             runtimeOperation      `json:"operation"`
	TimeoutSec            int                   `json:"timeout_sec"`
	BaselineObservationID string                `json:"baseline_observation_id,omitempty"`
	SpecSHA256            string                `json:"spec_sha256"`
	ScriptSHA256          string                `json:"script_sha256"`
	ScriptRelPath         string                `json:"script_rel_path"`
	PreviewSHA256         string                `json:"preview_sha256"`
	ExpiresAt             time.Time             `json:"expires_at"`
	CreatedAt             time.Time             `json:"created_at"`
	Enabled               bool                  `json:"enabled"`
	Executable            bool                  `json:"executable"`
	Blockers              []string              `json:"blockers"`
	Effects               []string              `json:"effects"`
	UnknownEffects        []string              `json:"unknown_effects"`
	RestorePlan           []string              `json:"restore_plan"`
	Lifecycle             string                `json:"lifecycle"`
	ExecutionState        string                `json:"execution_state"`
	Verification          string                `json:"verification"`
	AutomatedVerdict      string                `json:"automated_verdict"`
	Recovery              string                `json:"recovery"`
	Approval              *runtimeApproval      `json:"approval,omitempty"`
	ExecutionID           string                `json:"execution_id,omitempty"`
	Execution             *hostd.FridaRunResult `json:"execution,omitempty"`
	DispatchStartedAt     *time.Time            `json:"dispatch_started_at,omitempty"`
	Reviews               []runtimeReview       `json:"reviews"`
	Restorations          []runtimeRestoration  `json:"restorations"`
	ObservationIDs        []string              `json:"observation_ids"`
	Error                 string                `json:"error,omitempty"`
}

func (e runtimeExperiment) record() revlabstore.RuntimeExperimentRecord {
	b, _ := json.Marshal(e)
	return revlabstore.RuntimeExperimentRecord{ID: e.ID, TargetID: e.Scope.TargetID, ProjectID: e.Scope.ProjectID, RunID: e.Scope.RunID, BindingKey: revlabstore.RuntimeBindingKey(e.Scope.HostID, e.Scope.DeviceID, e.Scope.Package), SpecSHA256: e.SpecSHA256, ExecutionID: e.ExecutionID, Revision: e.Revision, Data: b, CreatedAt: e.CreatedAt}
}
func runtimeDecodeRecord(r revlabstore.RuntimeExperimentRecord) (runtimeExperiment, error) {
	var e runtimeExperiment
	err := json.Unmarshal(r.Data, &e)
	if err != nil || e.ID != r.ID || e.Revision != r.Revision || e.Scope.TargetID != r.TargetID || e.Scope.ProjectID != r.ProjectID || e.Scope.RunID != r.RunID || e.SpecSHA256 != r.SpecSHA256 || e.ExecutionID != r.ExecutionID {
		return e, errors.New("invalid stored runtime experiment")
	}
	return e, nil
}

type runtimePreflight struct {
	Fixtures     map[string]runtimeexp.Fixture     `json:"fixtures"`
	ID           string                            `json:"id"`
	Scope        ResolvedRuntimeScope              `json:"resolved_scope"`
	Capabilities map[string]any                    `json:"capabilities"`
	Process      hostd.RuntimeProcessIdentity      `json:"process"`
	Installation hostd.RuntimeInstallationIdentity `json:"installation"`
	CreatedAt    time.Time                         `json:"created_at"`
	Executable   bool                              `json:"executable"`
	Blockers     []string                          `json:"blockers"`
}
type runtimeControl struct {
	TestID           string            `json:"test_id,omitempty"`
	ObservationID    string            `json:"observation_id,omitempty"`
	Phase            string            `json:"phase,omitempty"`
	TrafficID        string            `json:"traffic_id,omitempty"`
	FindingID        int64             `json:"finding_id,omitempty"`
	Domain           string            `json:"domain,omitempty"`
	ApproveRecovery  bool              `json:"approve_recovery,omitempty"`
	ClaimScope       string            `json:"claim_scope,omitempty"`
	Scope            RuntimeScopeInput `json:"scope"`
	ExpectedRevision int64             `json:"expected_revision"`
	IdempotencyKey   string            `json:"idempotency_key,omitempty"`
	ApprovalID       string            `json:"approval_id,omitempty"`
	PreviewSHA256    string            `json:"preview_sha256,omitempty"`
	Consent          bool              `json:"consent,omitempty"`
	Action           string            `json:"action,omitempty"`
	Note             string            `json:"note,omitempty"`
	EvidenceIDs      []string          `json:"evidence_ids,omitempty"`
	Verdict          string            `json:"verdict,omitempty"`
	Enabled          *bool             `json:"enabled,omitempty"`
	Supersedes       string            `json:"supersedes_review_id,omitempty"`
}
type runtimeExperimentWorkers struct {
	mu     sync.Mutex
	active map[string]context.CancelFunc
	closed bool
	wg     sync.WaitGroup
}

func (ws *runtimeExperimentWorkers) close() {
	ws.mu.Lock()
	ws.closed = true
	for _, cancel := range ws.active {
		cancel()
	}
	ws.mu.Unlock()
	ws.wg.Wait()
}

func (s *Server) registerRevlabRuntimeExperiments(handle func(string, http.HandlerFunc)) {
	base := " /api/revlab/targets/{id}/runtime-experiments"
	handle("POST /api/revlab/targets/{id}/runtime/preflight", s.revlabRuntimePreflight)
	handle("POST"+base+"/preview", s.revlabRuntimePreview)
	handle("GET"+base, s.revlabRuntimeExperimentRead)
	for _, suffix := range []string{"/{experimentID}", "/{experimentID}/events", "/{experimentID}/export", "/{experimentID}/evidence/{attachmentID}"} {
		handle("GET"+base+suffix, s.revlabRuntimeExperimentRead)
	}
	for _, action := range []string{"approvals", "execute", "stop", "reconcile", "reviews", "restorations", "evidence", "tests", "takeover"} {
		handle("POST"+base+"/{experimentID}/"+action, s.revlabRuntimeExperimentControl)
	}
	handle("PATCH"+base+"/{experimentID}/availability", s.revlabRuntimeExperimentControl)
}
func runtimeDecode(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	if r.URL.RawQuery != "" {
		return revlabErrf(400, "body scope only")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return revlabErrf(413, "request exceeds limit")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return revlabErrf(400, "invalid request JSON")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if timeout, ok := fields["timeout_sec"]; ok && bytes.Equal(bytes.TrimSpace(timeout), []byte("null")) {
		return revlabErrf(400, "null timeout is not omission")
	}
	return nil
}
func runtimeWriteError(w http.ResponseWriter, err error) {
	status := 500
	body := map[string]any{"code": "runtime_error", "message": err.Error(), "retryable": false}
	var api *revlabAPIError
	if errors.As(err, &api) {
		status = api.status
	}
	var conflict *revlabstore.RuntimeExperimentConflict
	if errors.As(err, &conflict) {
		status = 409
		body["current_revision"] = conflict.CurrentRevision
		body["active_experiment_id"] = conflict.ActiveExperimentID
	}
	writeJSON(w, status, map[string]any{"schema_version": 1, "error": body})
}
func (s *Server) runtimeHostJSON(ctx context.Context, hostID, method, route string, input, out any) error {
	svc := s.revlabSvc()
	ep, err := svc.resolveHostEndpoint(ctx, hostID)
	if err != nil {
		return err
	}
	var body io.Reader
	var raw []byte
	if input != nil {
		raw, _ = json.Marshal(input)
		body = bytes.NewReader(raw)
	}
	status, data, err := svc.callHostd(ctx, svc.httpClient, method, ep, route, body, "application/json", int64(len(raw)))
	if err != nil || status < 200 || status >= 300 {
		return runtimeHostError(hostID, status, data, err)
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return revlabErrf(502, "invalid hostd runtime response")
	}
	return nil
}
func (s *Server) readRuntimeIdentity(ctx context.Context, scope RuntimeScopeInput) (runtimePreflight, error) {
	pf := runtimePreflight{Blockers: []string{}}
	var caps struct {
		Runtime map[string]any `json:"runtime_experiments_v1"`
	}
	if err := s.runtimeHostJSON(ctx, scope.HostID, "GET", "/v1/capabilities", nil, &caps); err != nil {
		return pf, err
	}
	if caps.Runtime == nil || caps.Runtime["protocol_version"] != float64(1) || caps.Runtime["query"] != true || caps.Runtime["stop"] != true {
		return pf, revlabErrf(501, "hostd runtime_experiments_v1 is unavailable")
	}
	pf.Capabilities = caps.Runtime
	var identity struct {
		Process      hostd.RuntimeProcessIdentity      `json:"process"`
		Installation hostd.RuntimeInstallationIdentity `json:"installation"`
	}
	if err := s.runtimeHostJSON(ctx, scope.HostID, "GET", "/v1/devices/"+url.PathEscape(scope.DeviceID)+"/runtime-identity?package="+url.QueryEscape(scope.Package), nil, &identity); err != nil {
		return pf, err
	}
	if identity.Process.Package != scope.Package || identity.Process.PID < 2 || !runtimeexp.DigestPattern.MatchString(identity.Process.ProcessInstance) || identity.Installation.Package != scope.Package || !runtimeexp.DigestPattern.MatchString(identity.Installation.BaseAPKSHA256) {
		return pf, revlabErrf(502, "invalid runtime identity")
	}
	pf.Process, pf.Installation = identity.Process, identity.Installation
	pf.CreatedAt = time.Now().UTC()
	pf.Executable = identity.Installation.Status == "registered_build" && identity.Installation.VersionCode != "" && len(identity.Installation.CertificateSHA256) > 0
	if !pf.Executable {
		pf.Blockers = append(pf.Blockers, "registered_installation_identity_required")
	}
	return pf, nil
}
func (s *Server) revlabRuntimePreflight(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q struct {
		Scope         RuntimeScopeInput `json:"scope"`
		NodeIDs       []string          `json:"node_ids"`
		OperationKind string            `json:"operation_kind"`
	}
	if err := runtimeDecode(w, r, &q, 16<<10); err != nil {
		runtimeWriteError(w, err)
		return
	}
	scope, err := s.resolveRuntimeScope(r.Context(), target.ID, q.Scope, RuntimeScopeWrite)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	pf, err := s.readRuntimeIdentity(r.Context(), q.Scope)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	pf.Fixtures, err = runtimeexp.Load(os.Getenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS"))
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	pf.ID = "preflight-" + randomHex(12)
	pf.Scope = scope
	pf.Scope.ProcessIdentity = &pf.Process
	pf.Scope.Installation = &pf.Installation
	b, _ := json.Marshal(pf)
	err = s.revlabSvc().store.UpsertEntities(r.Context(), []revlabstore.EntityRecord{{ID: pf.ID, TargetID: target.ID, Kind: "runtime_preflight_v1", Attrs: map[string]any{"record": string(b)}, CreatedAt: pf.CreatedAt}})
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	writeJSON(w, 200, pf)
}
func (s *Server) runtimePreflightFor(ctx context.Context, target string, q runtimePreviewRequest) (runtimePreflight, error) {
	rows, err := s.revlabSvc().store.ListEntities(ctx, target, "runtime_preflight_v1")
	if err != nil {
		return runtimePreflight{}, err
	}
	for _, row := range rows {
		if row.ID != q.PreflightID {
			continue
		}
		var pf runtimePreflight
		raw, _ := row.Attrs["record"].(string)
		if json.Unmarshal([]byte(raw), &pf) != nil || pf.ID != row.ID || pf.Scope.RuntimeScopeInput != q.Scope || time.Since(pf.CreatedAt) > 10*time.Minute {
			return pf, revlabErrf(409, "preflight expired or scope changed")
		}
		return pf, nil
	}
	return runtimePreflight{}, revlabErrf(409, "read-only preflight is required before preview")
}
func runtimeArtifactRoot(svc *revlabService) string { return filepath.Join(svc.baseDataDir(), "tasks") }
func (s *Server) saveRuntimeChange(ctx context.Context, e runtimeExperiment, expected int64, actor, kind, key, request string, acquire, release bool, payload any) (runtimeExperiment, bool, error) {
	e.Revision = expected + 1
	e.ReviewConflict = reviewConflict(e.AutomatedVerdict, e.Verification)
	b, _ := json.Marshal(payload)
	cmd := revlabstore.RuntimeExperimentCommand{ExpectedRevision: expected, Record: e.record(), Event: revlabstore.RuntimeExperimentEvent{SourceEventID: e.ID + ":" + strconv.FormatInt(e.Revision, 10), Actor: actor, Kind: kind, Payload: b}, IdempotencyKey: key, RequestSHA256: request, AcquireBinding: acquire, ReleaseBinding: release}
	record, changed, err := s.revlabSvc().store.ApplyRuntimeExperiment(ctx, cmd)
	if err != nil {
		return e, false, err
	}
	saved, err := runtimeDecodeRecord(record)
	if err == nil {
		s.drainRuntimeTimeline(ctx, record)
	}
	return saved, changed, err
}
func (s *Server) revlabRuntimePreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q runtimePreviewRequest
	if err := runtimeDecode(w, r, &q, 96<<10); err != nil {
		runtimeWriteError(w, err)
		return
	}
	e, script, err := s.previewRuntimeExperiment(r.Context(), target.ID, q)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"schema_version": 1, "revision": e.Revision, "experiment": e, "preview": e.PreviewSHA256, "script": string(script), "impact": e.Effects, "restore_plan": e.RestorePlan})
}
func (s *Server) previewRuntimeExperiment(ctx context.Context, target string, q runtimePreviewRequest) (runtimeExperiment, []byte, error) {
	var e runtimeExperiment
	scope, err := s.resolveRuntimeScope(ctx, target, q.Scope, RuntimeScopeWrite)
	if err != nil {
		return e, nil, err
	}
	if q.Kind != "return_override" && q.Kind != "script" || len(q.NodeIDs) != 1 || len(q.Script) > runtimeexp.MaxScript {
		return e, nil, revlabErrf(400, "one exact node and a supported kind are required")
	}
	seconds := 15
	if q.TimeoutSec != nil {
		seconds = *q.TimeoutSec
	}
	if seconds < 1 || seconds > 60 {
		return e, nil, revlabErrf(400, "timeout_sec must be 1 through 60")
	}
	pf, err := s.runtimePreflightFor(ctx, target, q)
	if err != nil {
		return e, nil, err
	}
	if pf.Scope.BindingVersion != scope.BindingVersion || pf.Scope.TargetSHA256 != scope.TargetSHA256 {
		return e, nil, revlabErrf(409, "binding or sample changed since preflight")
	}
	scope.ProcessIdentity = &pf.Process
	scope.Installation = &pf.Installation
	fixtures, err := runtimeexp.Load(os.Getenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS"))
	if err != nil {
		return e, nil, err
	}
	fixture, registered := fixtures[q.FixtureManifestID]
	e = runtimeExperiment{SchemaVersion: 1, ID: "experiment-" + randomHex(12), Scope: scope, Kind: q.Kind, FixtureManifestID: q.FixtureManifestID, FixtureManifestSHA256: fixture.ManifestSHA256, NodeIDs: q.NodeIDs, Operation: q.Operation, TimeoutSec: seconds, BaselineObservationID: q.BaselineObservationID, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(10 * time.Minute), Enabled: true, Blockers: append([]string{}, pf.Blockers...), Effects: []string{"owned_fixture_process_return_value"}, UnknownEffects: []string{"behavior_assertions_not_run"}, RestorePlan: []string{"stop_owned_executor", "restart_same_fixture_installation", "capture_fresh_baseline", "fixture_behavior_retest"}, Lifecycle: "draft", ExecutionState: "not_started", Verification: "unverified", AutomatedVerdict: "not_run", Recovery: "not_required", Reviews: []runtimeReview{}, Restorations: []runtimeRestoration{}, ObservationIDs: []string{}}
	if !registered || fixture.Package != scope.Package || fixture.APK.SHA256 != pf.Installation.BaseAPKSHA256 {
		e.Blockers = append(e.Blockers, "fixture_build_not_registered")
	}
	var script []byte
	if q.Kind == "return_override" {
		selector, ok := fixture.Targets[q.Operation.TargetKey]
		if !ok {
			return e, nil, revlabErrf(422, "target is not in the fixture build manifest")
		}
		if q.Operation.ReturnType != selector.ReturnType || q.Script != "" || q.Operation.ScriptArtifactID != "" || len(q.Operation.Parameters) != 0 {
			return e, nil, revlabErrf(400, "operation does not match fixed template")
		}
		e.CanonicalTarget = selector
		script, err = runtimeexp.Script(selector, q.Operation.Value)
		if err != nil {
			return e, nil, revlabErrf(400, "%s", err)
		}
	} else {
		script = []byte(q.Script)
		if len(script) == 0 {
			script = runtimeexp.RegisteredScript(q.Operation.ScriptArtifactID)
		}
		if len(q.Operation.Parameters) > 0 {
			e.Blockers = append(e.Blockers, "script_parameters_not_registered")
		}
		if len(script) == 0 || fixture.Scripts[q.Operation.ScriptArtifactID] != runtimeexp.SHA(script) || q.Operation.ScriptSHA256 != runtimeexp.SHA(script) {
			e.Blockers = append(e.Blockers, "custom_script_is_archive_only")
		}
		e.CanonicalTarget = runtimeexp.Catalog()["score_delta_java"]
	}
	graph, err := s.revlabSvc().store.LoadCallGraph(ctx, target)
	if err != nil {
		return e, nil, err
	}
	node, exists := graph.Node(q.NodeIDs[0])
	if !exists {
		return e, nil, revlabErrf(400, "node is outside target")
	}
	selector := e.CanonicalTarget
	if selector.Kind == "native" && selector.ABI != pf.Installation.ABI {
		return e, nil, revlabErrf(422, "native fixture ABI does not match current installation")
	}
	if selector.Kind == "java" {
		signature := firstNonEmpty(revlabMetaString(node.Meta, "signature"), revlabMetaString(node.Meta, "descriptor"), revlabMetaString(node.Meta, "method_signature"))
		nameOK := node.Name == selector.Method && node.Pkg == selector.Class || node.Name == selector.Class+"."+selector.Method
		// Static DEX/JNI extraction stores the declaring class in java_class
		// while Pkg remains its Java package. Keep the exact overload gate.
		declaringClass := revlabMetaString(node.Meta, "java_class")
		if dot := strings.LastIndexByte(selector.Class, '.'); dot > 0 && node.Name == selector.Method && declaringClass == selector.Class && node.Pkg == selector.Class[:dot] {
			nameOK = true
		}
		if !nameOK || signature != selector.Signature {
			if q.Kind == "script" && len(e.Blockers) > 0 {
				e.Blockers = append(e.Blockers, "draft_node_has_no_registered_selector")
			} else {
				return e, nil, revlabErrf(422, "real Java node and exact overload signature are required")
			}
		}
	} else {
		if node.Name != selector.Symbol || revlabMetaString(node.Meta, "module_sha256") != selector.ModuleSHA256 || revlabMetaString(node.Meta, "abi") != selector.ABI {
			return e, nil, revlabErrf(422, "exact native symbol, ABI and module digest are required")
		}
	}
	if q.BaselineObservationID != "" {
		observations, err := s.runtimeObservations(ctx, scope)
		if err != nil {
			return e, nil, err
		}
		matched := false
		for _, o := range observations {
			if o.ID == q.BaselineObservationID && o.Scope.RuntimeScopeInput == q.Scope && o.State == "completed" {
				matched = true
			}
		}
		if !matched {
			return e, nil, revlabErrf(409, "baseline observation is outside this scope")
		}
	}
	e.ScriptSHA256 = runtimeexp.SHA(script)
	e.ScriptRelPath = "revlab/runtime-experiments/" + e.ID + "/script.js"
	spec, _ := json.Marshal(map[string]any{"scope": scope, "kind": e.Kind, "node_ids": e.NodeIDs, "target": e.CanonicalTarget, "operation": e.Operation, "timeout_sec": seconds, "script_sha256": e.ScriptSHA256, "fixture_manifest_sha256": e.FixtureManifestSHA256, "baseline_observation_id": e.BaselineObservationID, "effects": e.Effects, "restore_plan": e.RestorePlan})
	e.SpecSHA256 = runtimeexp.SHA(spec)
	e.PreviewSHA256 = runtimeexp.JSONSHA([]any{e.SpecSHA256, e.ExpiresAt, e.ScriptSHA256})
	e.Executable = len(e.Blockers) == 0
	if e.Executable {
		e.Lifecycle = "ready"
	}
	root := runtimeArtifactRoot(s.revlabSvc())
	if err = runtimeexp.WriteArtifact(root, scope.TaskID, e.ID, "spec.json", spec); err != nil {
		return e, nil, err
	}
	if err = runtimeexp.WriteArtifact(root, scope.TaskID, e.ID, "script.js", script); err != nil {
		return e, nil, err
	}
	e, _, err = s.saveRuntimeChange(ctx, e, 0, "operator", "preview_created", "", "", false, false, map[string]any{"spec_sha256": e.SpecSHA256, "executable": e.Executable})
	return e, script, err
}

func (s *Server) drainRuntimeTimeline(ctx context.Context, record revlabstore.RuntimeExperimentRecord) {
	after := int64(0)
	for {
		events, err := s.revlabSvc().store.RuntimeExperimentEvents(ctx, record.ID, after, 200)
		if err != nil {
			return
		}
		for _, event := range events {
			if !event.TimelineDelivered {
				if s.revlabSvc().store.DeliverRuntimeTimeline(ctx, record, event) != nil {
					return
				}
			}
			after = event.EventNo
		}
		if len(events) < 200 {
			return
		}
	}
}
