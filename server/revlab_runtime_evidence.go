package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

type runtimeAttachment struct {
	Traffic       *trafficAttribution  `json:"traffic_attribution,omitempty"`
	ID            string               `json:"id"`
	ExperimentID  string               `json:"experiment_id"`
	ObservationID string               `json:"observation_id"`
	Scope         ResolvedRuntimeScope `json:"scope"`
	Phase         string               `json:"phase"`
	Kind          string               `json:"kind"`
	Source        string               `json:"source"`
	Provenance    string               `json:"provenance"`
	SHA256        string               `json:"sha256"`
	Size          int                  `json:"size"`
	Width         int                  `json:"width,omitempty"`
	Height        int                  `json:"height,omitempty"`
	StartedAt     time.Time            `json:"started_at"`
	CapturedAt    time.Time            `json:"captured_at"`
	Filter        string               `json:"filter"`
	Truncated     bool                 `json:"truncated"`
	Candidate     bool                 `json:"candidate,omitempty"`
	TrafficID     string               `json:"traffic_id,omitempty"`
	SnapshotID    string               `json:"snapshot_id,omitempty"`
	FindingID     int64                `json:"finding_id,omitempty"`
	EventNo       int64                `json:"event_no"`
}

func (s *Server) readRuntimeAttachment(w http.ResponseWriter, e runtimeExperiment, id string) {
	for _, a := range e.Evidence {
		if a.ID != id || a.ExperimentID != e.ID || a.Scope.RuntimeScopeInput != e.Scope.RuntimeScopeInput || a.Scope.TaskID != e.Scope.TaskID || a.Scope.TargetID != e.Scope.TargetID || a.fileName() == "" {
			continue
		}
		data, err := runtimeexp.ReadArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, a.fileName())
		if err != nil || len(data) != a.Size || runtimeexp.SHA(data) != a.SHA256 {
			runtimeWriteError(w, revlabErrf(409, "attachment integrity failed"))
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if a.Kind == "screenshot" {
			w.Header().Set("Content-Type", "image/png")
		}
		_, _ = w.Write(data)
		return
	}
	runtimeWriteError(w, revlabErrf(404, "attachment unavailable"))
}

func (a runtimeAttachment) fileName() string {
	switch a.Kind {
	case "screenshot":
		return a.ID + ".png"
	case "logcat":
		return a.ID + ".log"
	}
	return ""
}

func belongsToPhase(e runtimeExperiment, o runtimeObservation, phase string) bool {
	sc := o.Scope
	if sc.RuntimeScopeInput != e.Scope.RuntimeScopeInput || sc.TargetID != e.Scope.TargetID || o.TargetID != sc.TargetID || sc.TaskID != e.Scope.TaskID || sc.TargetSHA256 != e.Scope.TargetSHA256 || sc.AnalysisMode != e.Scope.AnalysisMode || sc.ResearchLineID != e.Scope.ResearchLineID || sc.Package != runtimeexp.Package || sc.ProcessIdentity == nil || sc.Installation == nil || e.Scope.ProcessIdentity == nil || runtimeexp.JSONSHA(sc.Installation) != runtimeexp.JSONSHA(e.Scope.Installation) || o.State != "completed" || o.FinishedAt == nil || o.FinishedAt.Before(o.CreatedAt) || o.PID != sc.ProcessIdentity.PID || len(e.NodeIDs) != 1 || !slices.Contains(o.NodeIDs, e.NodeIDs[0]) {
		return false
	}
	switch phase {
	case "baseline":
		return o.ID == e.BaselineObservationID && o.ExperimentID == "" && (o.Purpose == "before" || o.Purpose == "baseline") && *sc.ProcessIdentity == *e.Scope.ProcessIdentity
	case "experiment":
		return o.ExperimentID == e.ID && o.Purpose == "after" && e.DispatchStartedAt != nil && !o.CreatedAt.Before(*e.DispatchStartedAt) && *sc.ProcessIdentity == *e.Scope.ProcessIdentity
	case "recovery":
		r := latestRuntimeRestoration(e)
		return r != nil && r.After != nil && r.SnapshotID != "" && r.After.ProcessInstance != e.Scope.ProcessIdentity.ProcessInstance && o.ExperimentID == e.ID && (o.Purpose == "recovery" || o.Purpose == "after") && !o.CreatedAt.Before(r.CreatedAt) && *sc.ProcessIdentity == *r.After
	}
	return false
}

func (s *Server) phaseObservation(ctx context.Context, e runtimeExperiment, q runtimeControl) (runtimeObservation, error) {
	if !q.Consent || q.ObservationID == "" || !e.Executable || e.Scope.Package != runtimeexp.Package {
		return runtimeObservation{}, revlabErrf(400, "fixture, observation and consent required")
	}
	obs, err := s.runtimeObservations(ctx, e.Scope)
	if err != nil {
		return runtimeObservation{}, err
	}
	for _, o := range obs {
		if o.ID == q.ObservationID && belongsToPhase(e, o, q.Phase) {
			return o, nil
		}
	}
	return runtimeObservation{}, revlabErrf(409, "missing completed observation for this phase and process")
}
func fixtureBinding(e runtimeExperiment, o runtimeObservation, id string) hostd.FixtureBinding {
	return hostd.FixtureBinding{RequestID: id, ManifestID: e.FixtureManifestID, ManifestSHA: e.FixtureManifestSHA256, Process: *o.Scope.ProcessIdentity, Installation: *o.Scope.Installation}
}

// The generic host relay has a 1 MiB cap. Only this dedicated, fixed endpoint
// accepts a larger bounded response for base64 PNGs.
func (s *Server) freshAttachment(ctx context.Context, e runtimeExperiment, o runtimeObservation, a *runtimeAttachment) ([]byte, error) {
	svc := s.revlabSvc()
	ep, err := svc.resolveHostEndpoint(ctx, e.Scope.HostID)
	if err != nil {
		return nil, err
	}
	q := hostd.RuntimeEvidenceRequest{FixtureBinding: fixtureBinding(e, o, a.ID), Kind: a.Kind}
	body, _ := json.Marshal(q)
	ctx, cancel := context.WithTimeout(ctx, 32*time.Second)
	defer cancel()
	req, err := svc.newHostdRequest(ctx, "POST", ep, "/v1/devices/"+url.PathEscape(e.Scope.DeviceID)+"/runtime-evidence", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	start := time.Now().UTC()
	res, err := svc.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	const limit = 8<<20 + 16384
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var v hostd.RuntimeEvidenceResult
	if err != nil || res.StatusCode != 200 || len(data) > limit || json.Unmarshal(data, &v) != nil || v.Validate(q, e.Scope.DeviceID) != nil || v.StartedAt.Before(start.Add(-5*time.Second)) || v.CapturedAt.After(time.Now().Add(5*time.Second)) || v.Size == 0 {
		return nil, revlabErrf(502, "missing or invalid fresh fixture evidence")
	}
	a.Source = "hostd_live"
	a.StartedAt = v.StartedAt
	a.CapturedAt = v.CapturedAt
	a.Filter = v.Filter
	a.Truncated = v.Truncated
	a.Width = v.Width
	a.Height = v.Height
	a.Size = v.Size
	a.SHA256 = v.SHA256
	return v.Data, nil
}

// Only durable snapshot fields count. A single traced node is a possible source,
// not an invocation identifier; this proxy format has no such identifier.
type trafficAttribution struct {
	WindowEnd      time.Time `json:"window_end"`
	TaskID         string    `json:"task_id"`
	NodeCandidates []string  `json:"node_candidates"`
	Gap            string    `json:"gap"`
	Rewritten      bool      `json:"rewritten"`
}

func correlateTraffic(o runtimeObservation, rawURL, domain string, at time.Time, rewritten bool) *trafficAttribution {
	if o.FinishedAt == nil || o.FinishedAt.Before(o.CreatedAt) || o.Scope.TaskID == "" || o.Platform != nil {
		return nil
	}
	u, err := url.Parse(rawURL)
	end := o.FinishedAt.Add(5 * time.Second)
	if err != nil || u.User != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || !strings.EqualFold(domain, u.Hostname()) || at.Before(o.CreatedAt.Add(-5*time.Second)) || at.After(end) {
		return nil
	}
	a := &trafficAttribution{WindowEnd: end, TaskID: o.Scope.TaskID, Rewritten: rewritten, Gap: "no_invocation_id", NodeCandidates: []string{}}
	for _, hit := range o.Hits {
		if hit.HitCount > 0 && slices.Contains(o.NodeIDs, hit.NodeID) && !slices.Contains(a.NodeCandidates, hit.NodeID) {
			a.NodeCandidates = append(a.NodeCandidates, hit.NodeID)
		}
	}
	return a
}

func (s *Server) trafficAttachment(ctx context.Context, q runtimeControl, o runtimeObservation, a *runtimeAttachment) error {
	missing := revlabErrf(409, "no existing task-bound traffic in observation window")
	if s.m == nil || s.m.pg == nil || q.FindingID <= 0 || !runtimeScopeText(q.TrafficID, true) || !runtimeScopeText(q.Domain, true) {
		return missing
	}
	f, err := s.m.pg.GetFinding(q.FindingID)
	if err != nil || f == nil || f.TaskID == nil || strconv.FormatInt(*f.TaskID, 10) != o.Scope.TaskID {
		return missing
	}
	refs, err := s.m.pg.GetFindingTraffic(ctx, q.FindingID)
	if err != nil || refs == nil {
		return missing
	}
	for _, ref := range refs.Bindings {
		v := ref.Snapshot
		at := time.Unix(v.CapturedAt, 0).UTC()
		attribution := correlateTraffic(o, v.URL, q.Domain, at, v.Rewritten)
		if attribution == nil || ref.FindingID != q.FindingID || v.ID == "" || ref.SnapshotID != v.ID || v.SourceTrafficID != q.TrafficID {
			continue
		}
		// These snapshots have no invocation identifier. Never promote a temporal
		// association into call-level evidence or copy URLs, headers or bodies.
		a.Source = "traffic_reference"
		a.Candidate = true
		a.FindingID = q.FindingID
		a.TrafficID = q.TrafficID
		a.SnapshotID = v.ID
		a.Filter = strings.ToLower(q.Domain)
		a.Traffic = attribution
		a.StartedAt = o.CreatedAt.Add(-5 * time.Second)
		a.CapturedAt = at
		a.SHA256 = runtimeexp.JSONSHA([]any{v.ID, v.SourceTrafficID, v.ReqHash, v.RespHash, v.CapturedAt})
		return nil
	}
	return missing
}

func (s *Server) archiveRuntimeEvidence(ctx context.Context, e runtimeExperiment, q runtimeControl, actor string) (runtimeExperiment, error) {
	o, err := s.phaseObservation(ctx, e, q)
	if err != nil {
		return e, err
	}
	a := runtimeAttachment{ID: "ev-" + randomHex(12), ExperimentID: e.ID, ObservationID: o.ID, Scope: o.Scope, Phase: q.Phase, Kind: q.Action, Provenance: "runtime_observation"}
	if len(e.Evidence) >= 20 {
		return e, revlabErrf(413, "attachment count exceeded")
	}
	switch a.Kind {
	case "screenshot", "logcat":
		if q.Phase == "baseline" && e.ExecutionID != "" || q.Phase == "experiment" && len(e.Restorations) > 0 {
			return e, revlabErrf(409, "cannot capture a past phase")
		}
		data, err := s.freshAttachment(ctx, e, o, &a)
		if err != nil {
			return e, err
		}
		size := a.Size
		for _, prev := range e.Evidence {
			size += prev.Size
		}
		if size > 32<<20 {
			return e, revlabErrf(413, "attachment budget exceeded")
		}
		if err = runtimeexp.WriteArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, a.fileName(), data); err != nil {
			return e, err
		}
	case "traffic":
		if err = s.trafficAttachment(ctx, q, o, &a); err != nil {
			return e, err
		}
	default:
		return e, revlabErrf(400, "unsupported evidence action")
	}
	// Rebase on monitor updates, never retry capture or accept a changed phase.
	for range 5 {
		rec, ok, err := s.revlabSvc().store.RuntimeExperiment(ctx, e.ID)
		if err != nil || !ok {
			return e, revlabErrf(409, "experiment unavailable")
		}
		current, err := runtimeDecodeRecord(rec)
		if err != nil {
			return e, err
		}
		if len(current.Evidence) >= 20 || current.ExecutionID != e.ExecutionID || len(current.Restorations) != len(e.Restorations) || !belongsToPhase(current, o, q.Phase) {
			return e, revlabErrf(409, "evidence scope changed")
		}
		size := a.Size
		for _, prev := range current.Evidence {
			size += prev.Size
		}
		if size > 32<<20 {
			return e, revlabErrf(413, "attachment budget exceeded")
		}
		a.EventNo = current.Revision + 1
		current.Evidence = append(current.Evidence, a)
		saved, _, err := s.saveRuntimeChange(ctx, current, current.Revision, actor, "evidence_archived", "", "", false, false, a)
		if err == nil {
			return saved, nil
		}
	}
	return e, revlabErrf(409, "evidence archive contention")
}
