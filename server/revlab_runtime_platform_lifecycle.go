package server

import (
	"encoding/json"
	"net/http"
	"reflect"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

// This view only describes durable evidence. Fetching it never contacts a host.
type platformLifecycle struct {
	ObservationID  string             `json:"observation_id"`
	Adapter        string             `json:"adapter"`
	ExecutionPlane string             `json:"execution_plane"`
	DeviceEvidence bool               `json:"device_evidence"`
	Reason         string             `json:"reason"`
	Identity       string             `json:"identity"`
	Installation   string             `json:"installation"`
	Observation    string             `json:"observation"`
	Stop           string             `json:"stop"`
	Restoration    string             `json:"restoration"`
	CheckSHA       string             `json:"check_sha256"`
	FixtureSHA     string             `json:"fixture_sha256,omitempty"`
	Runs           []hostd.FixtureRun `json:"runs,omitempty"`
	RestorationID  string             `json:"restoration_id,omitempty"`
	ReviewIDs      []string           `json:"review_ids"`
}

func platformCheckDigest(o runtimeObservation) string {
	s := o.Scope
	return runtimeexp.JSONSHA([]any{s.TargetID, s.ProjectID, s.RunID, s.HostID, o.ID, o.Platform.Check})
}

func checkedPlatformLifecycle(o runtimeObservation) (platformLifecycle, bool) {
	var empty platformLifecycle
	p := o.Platform
	if o.Purpose != "platform_check" || p == nil || p.Check == nil || o.Projected || o.TotalHits != 0 || o.FridaStarted || o.Scope.ProcessIdentity != nil || o.Scope.Installation != nil || o.TargetID != o.Scope.TargetID || o.ID == "" || p.Operation.TargetKey != "platform_self_check" || p.Acceptance != "not_run" || p.Verification != "unreviewed" {
		return empty, false
	}
	c := p.Check
	if !c.Valid(p.Adapter) || c.Plane != p.ExecutionPlane || c.Status != o.State || p.CheckSHA != platformCheckDigest(o) || len(p.Reviews) > 1 || o.Revision != 1+int64(len(p.Reviews)) {
		return empty, false
	}
	v := platformLifecycle{ObservationID: o.ID, Adapter: p.Adapter, ExecutionPlane: c.Plane, Reason: c.Reason, CheckSHA: p.CheckSHA, Installation: "not_run", Identity: "not_run", Observation: "not_run", Stop: "not_run", Restoration: "not_run", ReviewIDs: []string{}}
	for _, r := range p.Reviews {
		if c.Status != "completed" || r.ID == "" || r.Actor == "" || r.ClaimScope != "self_check_only" || r.EvidenceSHA256 != p.CheckSHA || len(r.EvidenceIDs) != 1 || r.EvidenceIDs[0] != o.ID || r.Verdict != "verified" && r.Verdict != "rejected" {
			return empty, false
		}
		v.ReviewIDs = append(v.ReviewIDs, r.ID)
	}
	if len(c.Runs) == 0 {
		if len(o.Samples) != 0 || len(p.Restorations) != 0 || p.Recovery != "not_applicable" {
			return empty, false
		}
		if c.Status == "completed" && c.Plane == "emulated" {
			v.Observation = "emulated"
			v.Stop = "emulator_closed"
			v.FixtureSHA = c.SHA
		}
		return v, true
	}
	if len(o.Samples) != 6 || len(p.Restorations) != 1 || p.Recovery != "fixture_retested" {
		return empty, false
	}
	r := p.Restorations[0]
	if r.ID == "" || r.ObservationID != o.ID || r.Actor == "" || r.Action != "fixture_restart" || r.State != "fixture_retested" || r.AutomatedVerdict != "passed" || r.Before != c.Runs[0].Identity || r.After == nil || *r.After != c.Runs[1].Identity {
		return empty, false
	}
	seen := map[string]bool{}
	for i, s := range o.Samples {
		run := c.Runs[i/3]
		src := "fixture"
		if i >= 3 {
			src = "retest"
		}
		if s.ID == "" || seen[s.ID] || s.Source != src || s.NodeID != run.Identity.ProcessInstance {
			return empty, false
		}
		seen[s.ID] = true
		// Value is an interface: after persistence a typed event becomes a JSON object.
		b, err := json.Marshal(run.Events[i%3])
		if err != nil {
			return empty, false
		}
		var expected any
		raw, err := json.Marshal(s.Value)
		if err != nil {
			return empty, false
		}
		var actual any
		if json.Unmarshal(b, &expected) != nil || json.Unmarshal(raw, &actual) != nil || !reflect.DeepEqual(actual, expected) {
			return empty, false
		}
	}
	v.Identity = "fixture_process"
	v.Observation = "fixture_events"
	v.Stop = "fixture_exited"
	v.Restoration = "fixture_retested"
	v.RestorationID = r.ID
	v.FixtureSHA = c.SHA
	v.Runs = c.Runs
	return v, true
}

func (s *Server) revlabReadPlatformLifecycle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q, err := runtimeReadScope(r.URL.Query())
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	scope, err := s.resolveRuntimeScope(r.Context(), r.PathValue("id"), q, RuntimeScopeRead)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	rows, err := s.runtimeObservations(r.Context(), scope)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	for _, o := range rows {
		if o.ID != r.PathValue("observation_id") || o.Purpose != "platform_check" {
			continue
		}
		v, ok := checkedPlatformLifecycle(o)
		if !ok || scope.TargetSHA256 != o.Scope.TargetSHA256 {
			runtimeWriteError(w, revlabErrf(409, "inconsistent lifecycle evidence"))
			return
		}
		writeJSON(w, 200, map[string]any{"schema_version": 1, "revision": o.Revision, "lifecycle": v})
		return
	}
	runtimeWriteError(w, revlabErrf(404, "no platform check in scope"))
}
