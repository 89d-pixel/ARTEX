package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const runtimeSnapshotKind = "runtime_snapshot_v1"

type revlabRuntimeSnapshot struct {
	hostd.RuntimeCapture
	TargetID   string    `json:"target_id"`
	ProjectID  string    `json:"project_id"`
	RunID      string    `json:"run_id"`
	Phase      string    `json:"phase"`
	Branch     string    `json:"branch"`
	BaselineID string    `json:"baseline_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type runtimeSnapshotRequest struct {
	ProjectID  string `json:"project_id"`
	RunID      string `json:"run_id"`
	HostID     string `json:"host_id"`
	DeviceID   string `json:"device_id"`
	Package    string `json:"package"`
	Phase      string `json:"phase"`
	Branch     string `json:"branch"`
	BaselineID string `json:"baseline_id,omitempty"`
	Consent    bool   `json:"consent"`
}

func (s *Server) registerRevlabRuntimeSnapshots(handle func(string, http.HandlerFunc)) {
	const route = " /api/revlab/targets/{id}/runtime-snapshots"
	handle("GET"+route, s.revlabRuntimeSnapshots)
	handle("POST"+route, s.revlabRuntimeSnapshots)
}

func (q runtimeSnapshotRequest) Scope() RuntimeScopeInput {
	return RuntimeScopeInput{ProjectID: q.ProjectID, RunID: q.RunID, HostID: q.HostID, DeviceID: q.DeviceID, Package: q.Package, Branch: q.Branch}
}

func (svc *revlabService) runtimeSnapshots(ctx context.Context, run revlabAnalysisRun) ([]revlabRuntimeSnapshot, error) {
	rows, err := svc.store.ListEntities(ctx, run.TargetID, runtimeSnapshotKind)
	if err != nil {
		return nil, err
	}
	out := []revlabRuntimeSnapshot{}
	for _, row := range rows {
		var snap revlabRuntimeSnapshot
		raw, _ := row.Attrs["record"].(string)
		if json.Unmarshal([]byte(raw), &snap) != nil || row.ID != snap.ID || snap.TargetID != run.TargetID || row.TargetID != run.TargetID {
			return nil, errors.New("invalid stored runtime snapshot")
		}
		if snap.ProjectID == run.ProjectID && snap.RunID == run.ID && snap.TaskID == run.TaskID {
			out = append(out, snap)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (q runtimeSnapshotRequest) baseline(rows []revlabRuntimeSnapshot) (map[string]string, error) {
	if q.Phase == "baseline" && q.BaselineID == "" {
		return nil, nil
	}
	if q.Phase != "authenticated" || q.BaselineID == "" {
		return nil, revlabErrf(400, "invalid phase or missing baseline_id")
	}
	for _, b := range rows {
		if b.ID == q.BaselineID && b.Phase == "baseline" && b.HostID == q.HostID && b.DeviceID == q.DeviceID && b.Package == q.Package && b.Branch == q.Branch {
			seen := map[string]string{}
			for _, m := range b.Modules {
				seen[m.Path] = m.SHA256
			}
			return seen, nil
		}
	}
	return nil, revlabErrf(409, "baseline must match this run, branch, device and package")
}

func (s *Server) revlabRuntimeSnapshots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q runtimeSnapshotRequest
	post := r.Method == http.MethodPost
	if post {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if r.URL.RawQuery != "" || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.Consent || q.Branch == "" || strings.TrimSpace(q.Branch) != q.Branch || len(q.Branch) > 128 || strings.IndexFunc(q.Branch, unicode.IsControl) >= 0 || q.HostID == "" || revlabValidateHostID(q.HostID) != nil || revlabValidateDeviceID(q.DeviceID) != nil || revlabValidatePackage(q.Package) != nil {
			writeErr(w, 400, "invalid runtime snapshot request or consent")
			return
		}
	} else {
		scope, err := runtimeReadScope(r.URL.Query())
		if err != nil {
			writeRevlabAPIErr(w, err)
			return
		}
		q.ProjectID, q.RunID = scope.ProjectID, scope.RunID
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	access := RuntimeScopeRead
	if post {
		access = RuntimeScopeWrite
	}
	scope, err := s.resolveRuntimeScope(ctx, target.ID, q.Scope(), access)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	svc := s.revlabSvc()
	rows, err := svc.runtimeSnapshots(ctx, scope.Run)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	if !post {
		writeJSON(w, 200, map[string]any{"snapshots": rows})
		return
	}
	snap, err := s.captureRuntimeSnapshot(ctx, target.ID, q)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"snapshot": snap})
}

// captureRuntimeSnapshot is shared by HTTP and fixed test drivers. It never retries a hostd POST.
func (s *Server) captureRuntimeSnapshot(ctx context.Context, targetID string, q runtimeSnapshotRequest) (revlabRuntimeSnapshot, error) {
	return s.captureRuntimeSnapshotAccess(ctx, targetID, q, RuntimeScopeWrite)
}
func (s *Server) captureRuntimeSnapshotAccess(ctx context.Context, targetID string, q runtimeSnapshotRequest, access RuntimeScopeAccess) (revlabRuntimeSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if !q.Consent {
		return revlabRuntimeSnapshot{}, revlabErrf(400, "snapshot consent required")
	}
	scope, err := s.resolveRuntimeScope(ctx, targetID, q.Scope(), access)
	if err != nil {
		return revlabRuntimeSnapshot{}, err
	}
	svc := s.revlabSvc()
	run := scope.Run
	rows, err := svc.runtimeSnapshots(ctx, run)
	if err != nil {
		return revlabRuntimeSnapshot{}, err
	}
	base, err := q.baseline(rows)
	if err != nil {
		return revlabRuntimeSnapshot{}, err
	}
	endpoint, err := svc.resolveHostEndpoint(ctx, q.HostID)
	if err != nil {
		return revlabRuntimeSnapshot{}, revlabErrf(revlabHostErrStatus(err), "%s", err)
	}
	var nonce [12]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return revlabRuntimeSnapshot{}, revlabErrf(500, "cannot allocate snapshot ID")
	}
	req := hostd.RuntimeCaptureRequest{ID: fmt.Sprintf("snap-%x", nonce), TaskID: run.TaskID, Package: q.Package, Consent: true}
	body, _ := json.Marshal(req)
	status, raw, err := svc.callHostd(ctx, svc.streamClient, "POST", endpoint, "/v1/devices/"+url.PathEscape(q.DeviceID)+"/runtime-snapshots", bytes.NewReader(body), "application/json", int64(len(body)))
	if err != nil || status != 200 {
		return revlabRuntimeSnapshot{}, runtimeHostError(q.HostID, status, raw, err)
	}
	var c hostd.RuntimeCapture
	if json.Unmarshal(raw, &c) == nil && c.SchemaVersion == 0 {
		return revlabRuntimeSnapshot{}, revlabErrf(501, "hostd runtime snapshot identity unavailable; history remains readable")
	}
	if json.Unmarshal(raw, &c) != nil || c.ValidateForCollection(req, q.HostID, q.DeviceID) != nil {
		return revlabRuntimeSnapshot{}, revlabErrf(502, "invalid runtime capture manifest")
	}
	if c.Warnings == nil {
		c.Warnings = []string{}
	}
	snap := revlabRuntimeSnapshot{RuntimeCapture: c, TargetID: targetID, ProjectID: q.ProjectID, RunID: q.RunID, Phase: q.Phase, Branch: q.Branch, BaselineID: q.BaselineID, CreatedAt: time.Now().UTC()}
	if err := svc.downloadRuntime(ctx, endpoint, &snap); err != nil {
		return revlabRuntimeSnapshot{}, revlabErrf(502, "runtime artifact download or integrity check failed")
	}
	fresh, err := s.resolveRuntimeScope(ctx, targetID, q.Scope(), access)
	if err != nil || fresh.TaskID != scope.TaskID || fresh.BindingVersion != scope.BindingVersion || ctx.Err() != nil {
		return revlabRuntimeSnapshot{}, revlabErrf(409, "runtime task changed or cancelled")
	}
	components := map[string]string{}
	for i := range snap.Modules {
		m := &snap.Modules[i]
		sha, exists := base[m.Path]
		m.IsNew = base != nil && (!exists || sha != "" && m.SHA256 != "" && sha != m.SHA256)
		if m.Status != "captured" {
			continue
		}
		if components[m.SHA256] == "" {
			id, err := s.runtimeComponent(ctx, &snap, *m)
			if err != nil {
				return revlabRuntimeSnapshot{}, err
			}
			components[m.SHA256] = id
		}
		m.ComponentTargetID = components[m.SHA256]
	}
	if ctx.Err() != nil {
		return revlabRuntimeSnapshot{}, revlabErrf(408, "snapshot cancelled")
	}
	record, err := json.Marshal(snap)
	if err == nil {
		err = svc.store.UpsertEntities(ctx, []revlabstore.EntityRecord{{ID: snap.ID, TargetID: snap.TargetID, Name: snap.ID, Kind: runtimeSnapshotKind, Attrs: map[string]any{"record": string(record)}, CreatedAt: snap.CreatedAt}})
	}
	if err != nil {
		return revlabRuntimeSnapshot{}, err
	}
	return snap, nil
}

// Verify the full batch before publishing any project object. Hostd paths
// are never used as local filenames until the manifest has been checked.
func (svc *revlabService) downloadRuntime(ctx context.Context, endpoint string, snap *revlabRuntimeSnapshot) error {
	staging, err := os.MkdirTemp("", "revlab-snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	root := filepath.Join(svc.baseDataDir(), "tasks")
	if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if st, err := os.Lstat(root); err != nil || !st.IsDir() {
		return errors.New("unsafe task root")
	}
	saved := map[string]bool{}
	for _, m := range snap.Modules {
		if m.Status != "captured" || saved[m.ArtifactRelPath] {
			continue
		}
		p := revlabPulledAPK{SHA256: m.SHA256, SizeBytes: m.Size, RelPath: m.ArtifactRelPath}
		tmp, err := svc.downloadHostdFile(ctx, endpoint, snap.HostID, snap.TaskID, p, staging)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(tmp)
		if err != nil {
			return err
		}
		if err := hostd.SaveRuntimeArtifact(ctx, root, snap.TaskID, snap.ID, m, data); err != nil {
			return err
		}
		saved[m.ArtifactRelPath] = true
	}
	return ctx.Err()
}

func (s *Server) runtimeComponent(ctx context.Context, snap *revlabRuntimeSnapshot, m hostd.RuntimeModule) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	task, _ := strconv.ParseInt(snap.TaskID, 10, 64)
	svc := s.revlabSvc()
	unlock := revlabLockSample(m.SHA256)
	defer unlock()
	// Reuse only a component from this task. A global SHA hit may belong to a
	// different project, or be the parent target with its own notes and role.
	matches, err := svc.store.ListTargetsBySHA256(ctx, m.SHA256)
	if err != nil {
		return "", err
	}
	var id string
	for _, t := range matches {
		if t.TaskID == task && t.Meta["runtime_run_id"] == snap.RunID && t.Meta["runtime_project_id"] == snap.ProjectID && t.Meta["runtime_parent_id"] == snap.TargetID {
			if file, e := svc.revlabTargetSamplePath(t); e == nil {
				if hash, n, e := revlabFileSHA256(file); e == nil && hash == m.SHA256 && n == m.Size {
					id = t.ID
					break
				}
			}
		}
	}
	if id == "" {
		kind, ok := revlab.KindFromName(m.Name)
		if !ok {
			kind = revlab.TargetKind("jar")
		}
		id = "tgt-" + m.SHA256[:12] + "-" + randomHex(4)
		t := revlabstore.TargetRecord{ID: id, TaskID: task, Kind: kind, Platform: revlab.PlatformAndroid, SHA256: m.SHA256, Label: m.Name, RelPath: m.ArtifactRelPath, CreatedAt: snap.CreatedAt, Meta: map[string]any{"filename": m.Name, "size_bytes": m.Size, "phase": string(revlab.PhaseStaticTriage), "runtime_parent_id": snap.TargetID, "runtime_run_id": snap.RunID, "runtime_project_id": snap.ProjectID, "runtime_snapshot_id": snap.ID, "runtime_path": m.Path}}
		if err := svc.store.UpsertTarget(ctx, t); err != nil {
			return "", err
		}
	}
	objs, err := svc.store.ListProjectObjects(ctx, snap.ProjectID)
	if err != nil {
		return "", err
	}
	linked := false
	for _, obj := range objs {
		if obj.TargetID == id {
			linked = true
			break
		}
	}
	if !linked {
		if _, err = svc.store.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: snap.ProjectID, TargetID: id, Role: "component"}); err != nil {
			return "", err
		}
	}
	if _, err := s.revlabAnalyzeStatic(ctx, id, false, task); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		snap.Warnings = append(snap.Warnings, "Static analysis unavailable: "+m.Name)
	}
	return id, nil
}
