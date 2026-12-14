package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	store "github.com/Autumn-27/artex/revlab/store"
)

type packageApproval struct {
	ID      string    `json:"approval_id"`
	Action  string    `json:"action"`
	Actor   string    `json:"actor"`
	Expires time.Time `json:"expires_at"`
}
type packageVersion struct {
	Profile      string                      `json:"build_profile_id,omitempty"`
	OriginalSet  *runtimeexp.InstallationSet `json:"original_installation_set,omitempty"`
	CandidateSet *runtimeexp.InstallationSet `json:"candidate_installation_set,omitempty"`
	CurrentSet   *runtimeexp.InstallationSet `json:"current_installation_set,omitempty"`
	ID           string                      `json:"version_id"`
	Scope        ResolvedRuntimeScope        `json:"scope"`
	Revision     int64                       `json:"revision"`
	Created      time.Time                   `json:"created_at"`
	SourceIDs    []string                    `json:"source_version_ids"`
	Refs         []recoveryExperimentRef     `json:"experiment_refs,omitempty"`
	Export       string                      `json:"source_patch_artifact_id"`
	Patch        string                      `json:"source_patch_version"`
	Tree         string                      `json:"tree_sha256"`
	TargetSHA    string                      `json:"target_sample_sha"`
	CandidateSHA string                      `json:"candidate_apk_sha"`
	InstalledSHA string                      `json:"current_installation_sha"`
	Signature    string                      `json:"signature"`
	State        string                      `json:"state"`
	Rollback     string                      `json:"rollback_state"`
	BuildStatus  string                      `json:"build_status"`
	BuildID      string                      `json:"build_id,omitempty"`
	Build        *hostd.PackageResult        `json:"build,omitempty"`
	Backup       *hostd.BackupManifest       `json:"backup,omitempty"`
	Approval     *packageApproval            `json:"approval,omitempty"`
	Operation    string                      `json:"operation_id,omitempty"`
	InstallID    string                      `json:"installation_operation_id,omitempty"`
	VerifyID     string                      `json:"test_run_id,omitempty"`
	RollbackID   string                      `json:"rollback_id,omitempty"`
	Result       *hostd.PackageResult        `json:"result,omitempty"`
}
type packageChange struct {
	Scope    RuntimeScopeInput `json:"scope"`
	Versions []string          `json:"source_version_ids,omitempty"`
	Export   string            `json:"source_patch_artifact_id,omitempty"`
	Profile  string            `json:"build_profile_id,omitempty"`
	Original string            `json:"expected_original_installation_sha,omitempty"`
	Expected string            `json:"expected_installation_sha,omitempty"`
	Backup   string            `json:"backup_id,omitempty"`
	Approval string            `json:"approval_id,omitempty"`
	Action   string            `json:"action,omitempty"`
	Confirm  bool              `json:"confirmed,omitempty"`
	Revision int64             `json:"expected_revision"`
	Key      string            `json:"idempotency_key"`
}

func packageJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) registerRevlabPackageVersions(handle func(string, http.HandlerFunc)) {
	const base = " /api/revlab/targets/{id}/package-versions"
	for _, path := range []string{"", "/{version}", "/{version}/events", "/{version}/operations/{operation}"} {
		handle("GET"+base+path, s.packageVersions)
	}
	handle("POST"+base+"/candidates", s.packageVersions)
	for _, action := range []string{"approve", "backup", "build", "install", "verify", "rollback"} {
		handle("POST"+base+"/{version}/"+action, s.packageVersions)
	}
	handle("POST /api/revlab/targets/{id}/code/recovery/project-exports", s.reconstructionExports)
	handle("GET /api/revlab/targets/{id}/code/recovery/project-exports/{export}/download", s.reconstructionExports)
}
func (v packageVersion) record() store.RuntimeExperimentRecord {
	b, _ := json.Marshal(v)
	sc := v.Scope
	spec := []string{v.Export, v.Patch, v.Tree, v.TargetSHA, v.Signature, sc.BindingVersion}
	if v.OriginalSet != nil {
		spec = append(spec, v.Profile, v.OriginalSet.SHA)
	}
	return store.RuntimeExperimentRecord{ID: v.ID, TargetID: sc.TargetID, ProjectID: sc.ProjectID, RunID: sc.RunID, BindingKey: store.RuntimeBindingKey(sc.HostID, sc.DeviceID, sc.Package), SpecSHA256: runtimeexp.JSONSHA(spec), Revision: v.Revision, CreatedAt: v.Created, Data: b}
}
func decodePackage(row store.RuntimeExperimentRecord) (packageVersion, error) {
	var v packageVersion
	if !strings.HasPrefix(row.ID, "apk-") || json.Unmarshal(row.Data, &v) != nil || !v.validSets() || v.ID != row.ID || v.Revision != row.Revision || v.Scope.TargetID != row.TargetID || v.Scope.ProjectID != row.ProjectID || v.Scope.RunID != row.RunID || v.record().SpecSHA256 != row.SpecSHA256 {
		return v, revlabErrf(409, "invalid package record")
	}
	return v, nil
}

func (s *Server) savePackage(ctx context.Context, v packageVersion, actor, kind, key, digest string, acquire, release bool) (packageVersion, bool, error) {
	v.Revision++
	payload, _ := json.Marshal(map[string]any{"operation_id": v.Operation, "state": v.State, "rollback_state": v.Rollback, "approval": v.Approval, "result": v.Result, "source_patch_version": v.Patch})
	ev := store.RuntimeExperimentEvent{SourceEventID: fmt.Sprintf("%s:%d", v.ID, v.Revision), Actor: actor, Kind: "package_" + kind, Payload: payload, EventNo: v.Revision, CreatedAt: time.Now().UTC()}
	st := s.revlabSvc().store
	row, changed, err := st.ApplyRuntimeExperiment(ctx, store.RuntimeExperimentCommand{ExpectedRevision: v.Revision - 1, Record: v.record(), Event: ev, IdempotencyKey: key, RequestSHA256: digest, AcquireBinding: acquire, ReleaseBinding: release})
	if err != nil {
		return v, false, err
	}
	if changed {
		_ = st.DeliverRuntimeTimeline(ctx, row, ev)
	}
	saved, err := decodePackage(row)
	return saved, changed, err
}

func (s *Server) packageVersions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	id := r.PathValue("version")
	ctx := r.Context()
	svc := s.revlabSvc()
	st := svc.store
	if r.Method == "GET" {
		q, err := runtimeReadScope(r.URL.Query())
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		sc, err := s.resolveRuntimeScope(ctx, t.ID, q, RuntimeScopeRead)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		rows, err := st.PackageVersions(ctx, t.ID, q.ProjectID, q.RunID)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		versions := []packageVersion{}
		for _, row := range rows {
			v, err := decodePackage(row)
			if err != nil {
				runtimeWriteError(w, err)
				return
			}
			if v.Scope.TaskID != sc.TaskID || v.TargetSHA != sc.TargetSHA256 {
				continue
			}
			if id == "" {
				versions = append(versions, v)
				continue
			}
			if v.ID != id {
				continue
			}
			op := r.PathValue("operation")
			if strings.HasSuffix(r.URL.Path, "/events") || op != "" {
				events, err := st.RuntimeExperimentEvents(ctx, id, 0, 200)
				if err != nil {
					runtimeWriteError(w, err)
					return
				}
				if op != "" {
					var matches []store.RuntimeExperimentEvent
					for _, e := range events {
						var p struct {
							Op string `json:"operation_id"`
						}
						if json.Unmarshal(e.Payload, &p) == nil && p.Op == op {
							matches = append(matches, e)
						}
					}
					if len(matches) == 0 {
						writeErr(w, 404, "unknown operation")
						return
					}
					packageJSON(w, 200, map[string]any{"version": v, "events": matches})
					return
				}
				packageJSON(w, 200, events)
				return
			}
			packageJSON(w, 200, v)
			return
		}
		if id != "" {
			writeErr(w, 404, "unknown package version")
			return
		}
		packageJSON(w, 200, versions)
		return
	}
	var q packageChange
	if err := runtimeDecode(w, r, &q, 16384); err != nil {
		runtimeWriteError(w, err)
		return
	}
	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		writeErr(w, 403, "operator required")
		return
	}
	if q.Scope.Package != runtimeexp.Package || !runtimeexp.IDPattern.MatchString(q.Key) {
		writeErr(w, 400, "invalid fixture scope or key")
		return
	}
	sc, err := s.resolveRuntimeScope(ctx, t.ID, q.Scope, RuntimeScopeWrite)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	action := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
	key := "apk-" + runtimeexp.JSONSHA([]string{t.ID, sc.ProjectID, sc.RunID, actor, q.Key})
	digest := runtimeexp.JSONSHA([]any{action, id, q, sc.BindingVersion})
	if old, hit, e := st.RuntimeIdempotency(ctx, key, digest); e != nil {
		runtimeWriteError(w, e)
		return
	} else if hit {
		v, e := decodePackage(old)
		if e != nil {
			runtimeWriteError(w, e)
			return
		}
		packageJSON(w, 200, v)
		return
	}
	if action == "candidates" {
		v, e := s.newPackage(sc, "project-exports", q)
		if e != nil {
			runtimeWriteError(w, e)
			return
		}
		v, _, e = s.savePackage(ctx, v, actor, "candidate", key, digest, false, false)
		if e != nil {
			runtimeWriteError(w, e)
			return
		}
		packageJSON(w, 201, v)
		return
	}
	row, found, err := st.RuntimeExperiment(ctx, id)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	if !found {
		writeErr(w, 404, "unknown package version")
		return
	}
	v, err := decodePackage(row)
	if err != nil || v.Scope.RuntimeScopeInput != q.Scope || v.Scope.TargetID != t.ID || v.Scope.TaskID != sc.TaskID || v.Scope.BindingVersion != sc.BindingVersion || v.TargetSHA != t.SHA256 || q.Revision != v.Revision {
		writeErr(w, 409, "package scope or revision changed")
		return
	}
	if action == "approve" {
		if !q.Confirm || !v.allowed(q.Action) {
			writeErr(w, 409, "explicit approval required for valid next action")
			return
		}
		v.Approval = &packageApproval{"approval-" + randomHex(12), q.Action, actor, time.Now().UTC().Add(5 * time.Minute)}
		v, _, err = s.savePackage(ctx, v, actor, "approved", key, digest, false, false)
		if err != nil {
			runtimeWriteError(w, err)
			return
		}
		packageJSON(w, 201, v)
		return
	}
	req, err := v.start(action, actor, q)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	var cap struct {
		Package struct {
			Protocol     int      `json:"protocol"`
			Available    bool     `json:"available"`
			Profile      string   `json:"profile"`
			Split        bool     `json:"split"`
			SplitProfile string   `json:"split_profile"`
			Package      string   `json:"split_package"`
			Order        []string `json:"split_order"`
			Sets         []string `json:"split_set_sha256"`
		} `json:"package_versions_v1"`
	}
	if s.runtimeHostJSON(ctx, sc.HostID, "GET", "/v1/capabilities", nil, &cap) != nil || cap.Package.Protocol != 1 || !cap.Package.Available || cap.Package.Profile != fixtures.Profile {
		writeErr(w, 409, "package_versions_v1 unavailable")
		return
	}
	if c := cap.Package; v.OriginalSet != nil && (!c.Split || c.SplitProfile != v.Profile || c.Package != runtimeexp.Package || !slices.Equal(c.Order, []string{"base", "config.en", "config.fr"}) || !slices.Contains(c.Sets, v.OriginalSet.SHA)) {
		writeErr(w, 409, "registered split installation profile unavailable")
		return
	}
	v, changed, err := s.savePackage(ctx, v, actor, action+"_started", key, digest, action == "install" || action == "backup", false)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	if changed {
		go s.runPackage(v, req, actor)
	}
	packageJSON(w, 202, v)
}

func registeredPackage(target string) (runtimeexp.Fixture, bool) {
	registry, err := runtimeexp.Load(os.Getenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS"))
	if err != nil {
		return runtimeexp.Fixture{}, false
	}
	return runtimeexp.PackageFixture(registry, target)
}

func (s *Server) newPackage(sc ResolvedRuntimeScope, task string, q packageChange) (packageVersion, error) {
	var v packageVersion
	if q.Revision != 0 || !q.Confirm {
		return v, revlabErrf(409, "confirm original identity and source diff")
	}
	svc := s.revlabSvc()
	ex, _, err := readReconstruction(runtimeArtifactRoot(svc), task, q.Export, recoveryScope{sc.TargetID, sc.ProjectID, sc.TargetSHA256})
	if err != nil {
		return v, err
	}
	if !slices.Equal(q.Versions, ex.Versions) || ex.Template != q.Profile {
		return v, revlabErrf(409, "source versions changed")
	}
	for _, ref := range ex.Refs {
		if ref.RunID != sc.RunID || ref.Verdict != "verified" {
			return v, revlabErrf(409, "only verified same-run references accepted")
		}
	}
	f, ok := registeredPackage(sc.TargetSHA256)
	if !ok {
		return v, revlabErrf(409, "registered owned fixture required")
	}
	if f.InstallationSet != nil {
		if q.Profile != fixtures.SplitProfile || !f.InstallationSet.Matches(ex.OriginalSet) || q.Original != f.InstallationSet.SHA {
			return v, revlabErrf(409, "complete original installation set required")
		}
		v.Profile, v.OriginalSet = q.Profile, f.InstallationSet
	} else if q.Profile != fixtures.Profile || q.Original != sc.TargetSHA256 {
		return v, revlabErrf(409, "original installation mismatch")
	}
	v.Signature = f.APK.CertificateSHA256[0]
	v.ID = "apk-" + randomHex(16)
	v.Scope = sc
	v.Created = time.Now().UTC()
	v.TargetSHA = sc.TargetSHA256
	v.Patch = ex.Patch
	v.Tree = ex.Tree
	v.Export = ex.ID
	v.SourceIDs = ex.Versions
	v.Refs = ex.Refs
	v.State = "candidate"
	v.Rollback = "not_required"
	v.BuildStatus = "not_run"
	return v, nil
}
func (v packageVersion) validSets() bool {
	if v.Profile == "" || v.Profile == fixtures.Profile {
		return v.OriginalSet == nil && v.CandidateSet == nil && v.CurrentSet == nil
	}
	if v.Profile != fixtures.SplitProfile || !v.OriginalSet.Valid() || v.TargetSHA != v.OriginalSet.Base.SHA || v.Signature != v.OriginalSet.Base.Certificate {
		return false
	}
	if v.CandidateSHA != "" || v.CandidateSet != nil {
		if !v.CandidateSet.CandidateFor(v.OriginalSet) || v.CandidateSHA != v.CandidateSet.Base.SHA || v.Build == nil || !v.CandidateSet.Matches(v.Build.CandidateSet) {
			return false
		}
	}
	return v.InstalledSHA == "" && v.CurrentSet == nil || v.CurrentSet.Valid() && v.InstalledSHA == v.CurrentSet.SHA
}

func (v packageVersion) originalIdentity() string {
	if v.OriginalSet != nil {
		return v.OriginalSet.SHA
	}
	return v.TargetSHA
}
func (v packageVersion) candidateIdentity() string {
	if v.CandidateSet != nil {
		return v.CandidateSet.SHA
	}
	return v.CandidateSHA
}
func (v packageVersion) allowed(action string) bool {
	switch action {
	case "build":
		return v.State == "candidate"
	case "backup":
		return v.State == "ready"
	case "install":
		return v.State == "backed_up"
	case "verify":
		return v.State == "installed_unverified"
	case "rollback":
		return v.State == "verified" || v.State == "installed_unverified" || v.State == "rollback_required"
	}
	return false
}
func (v *packageVersion) start(action, actor string, q packageChange) (hostd.PackageRequest, error) {
	var p hostd.PackageRequest
	a := v.Approval
	if !v.validSets() || !v.allowed(action) || a == nil || a.Action != action || a.Actor != actor || a.ID != q.Approval || !time.Now().Before(a.Expires) {
		return p, revlabErrf(409, "missing or stale package approval")
	}
	p = hostd.PackageRequest{Protocol: 1, Profile: fixtures.Profile, TaskID: v.Scope.TaskID, Action: action, ApprovalID: a.ID, OperationID: "op-" + randomHex(16), VersionID: v.ID, Certificate: v.Signature, SourcePatchVersion: v.Patch, TargetSHA: v.TargetSHA, TreeSHA: v.Tree, CandidateSHA: v.CandidateSHA, ExpectedSHA: q.Expected, BackupID: q.Backup}
	if v.OriginalSet != nil {
		if action != "build" && v.CandidateSet == nil {
			return p, revlabErrf(409, "candidate set missing")
		}
		p.Profile, p.OriginalSet, p.CandidateSet = v.Profile, v.OriginalSet, v.CandidateSet
	}
	if action != "build" && action != "backup" && (v.Backup == nil || !v.Backup.Valid(p, v.Scope.DeviceID) || q.Expected != v.InstalledSHA) {
		return p, revlabErrf(409, "backup or installed identity mismatch")
	}
	switch action {
	case "build":
		p.ExpectedSHA = ""
		p.BackupID = ""
		v.State = "building"
		v.BuildID = p.OperationID
	case "backup":
		p.BackupID = "backup-" + randomHex(12)
		p.ExpectedSHA = v.originalIdentity()
		v.State = "backing_up"
	case "install":
		if q.Expected != v.originalIdentity() {
			return p, revlabErrf(409, "original installation mismatch")
		}
		v.InstallID = p.OperationID
		v.State = "installing"
	case "verify", "rollback":
		if q.Expected != v.candidateIdentity() {
			return p, revlabErrf(409, "candidate installation mismatch")
		}
		if action == "verify" {
			v.VerifyID = p.OperationID
			v.State = "verifying"
		} else {
			v.RollbackID = p.OperationID
			v.State = "rolling_back"
			v.Rollback = "pending"
		}
	}
	v.Operation = p.OperationID
	v.Result = nil
	v.Approval = nil
	return p, nil
}

// Keep the device lease on any ambiguous installation outcome, including a
// transport failure after dispatch. No retry can issue a second installation.
func (v *packageVersion) finish(p hostd.PackageRequest, r hostd.PackageResult) bool {
	split := v.OriginalSet != nil
	if split && p.Action != "build" {
		if !r.CurrentSet.Valid() || r.CurrentSHA != r.CurrentSet.SHA {
			if r.Error == "" {
				r.Error = "missing or invalid device installation set"
			}
			r.CurrentSHA = ""
			v.CurrentSet = nil
		} else {
			v.CurrentSet = r.CurrentSet
		}
	}
	v.Result = &r
	v.State = "failed"
	if p.Action != "build" {
		v.InstalledSHA = r.CurrentSHA
	}
	switch p.Action {
	case "build":
		v.Build = &r
		v.BuildStatus = "failed"
		if r.Stage == "blocked" {
			v.BuildStatus = "not_run"
		}
		if r.Compiled {
			v.BuildStatus = "compiled"
		}
		c := r.Candidate
		if split {
			if !r.CandidateSet.CandidateFor(v.OriginalSet) || runtimeexp.JSONSHA(c) != runtimeexp.JSONSHA(r.CandidateSet.Base) {
				return false
			}
		} else if r.CandidateSet != nil || c != nil && (c.Config != "" || c.Split != "") {
			return false
		}
		if r.Error == "" && r.Stage == "ready" && r.Compiled && r.Aligned && c != nil && c.Certificate == v.Signature && c.Package == runtimeexp.Package && c.Version == 1 && c.Bytes > 0 && len(c.ABIs) > 0 && runtimeexp.DigestPattern.MatchString(c.SHA) && c.SHA != v.TargetSHA {
			v.CandidateSHA = c.SHA
			v.CandidateSet = r.CandidateSet
			v.State = "ready"
		}
	case "backup":
		if r.Error == "" && r.Stage == "backed_up" && r.Backup != nil && r.Backup.Valid(p, v.Scope.DeviceID) && r.CurrentSHA == v.originalIdentity() {
			v.Backup = r.Backup
			v.State = "backed_up"
			return true
		}
		if split {
			v.Rollback = "manual"
		}
		return !split
	case "install":
		if r.Error == "" && r.Stage == "installed_unverified" && r.Attempted && r.CurrentSHA == v.candidateIdentity() {
			v.State = r.Stage
			v.Rollback = "available"
		} else if r.Stage == "preflight" && !r.Attempted {
			v.Rollback = "manual"
			return !split
		} else {
			v.State = "rollback_required"
			v.Rollback = "manual"
		}
	case "verify":
		if r.Error == "" && r.Stage == "verified" && r.CurrentSHA == v.candidateIdentity() {
			v.State = "verified"
		} else {
			v.State = "rollback_required"
			v.Rollback = "required"
		}
	case "rollback":
		if r.Error == "" && r.Stage == "rolled_back" && r.Attempted && r.CurrentSHA == v.originalIdentity() {
			v.State = "rolled_back"
			v.Rollback = "rolled_back"
			return true
		}
		v.State = "rollback_failed"
		v.Rollback = "manual"
	}
	return false
}
func (s *Server) runPackage(v packageVersion, p hostd.PackageRequest, actor string) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	svc := s.revlabSvc()
	ep, err := svc.resolveHostEndpoint(ctx, v.Scope.HostID)
	var result hostd.PackageResult
	if err == nil {
		raw, _ := json.Marshal(p)
		client := *svc.httpClient
		client.Timeout = 5*time.Minute + 10*time.Second
		status, data, e := svc.callHostd(ctx, &client, "POST", ep, "/v1/devices/"+url.PathEscape(v.Scope.DeviceID)+"/package-versions", bytes.NewReader(raw), "application/json", int64(len(raw)))
		if e == nil && status == 200 {
			if json.Unmarshal(data, &result) != nil {
				result = hostd.PackageResult{}
			}
		}
	}
	if result.OperationID != p.OperationID || result.Device != v.Scope.DeviceID || result.RequestSHA != runtimeexp.JSONSHA(p) {
		result = hostd.PackageResult{OperationID: p.OperationID, Stage: "unknown", Error: "host outcome unknown; manual intervention required"}
	}
	release := v.finish(p, result)
	_, _, _ = s.savePackage(ctx, v, actor, p.Action+"_finished", "", "", false, release)
}
