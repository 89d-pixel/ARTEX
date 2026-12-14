package server

import (
	"context"
	"encoding/json"
	"strings"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

type recoveryExperimentRef struct {
	RunID          string `json:"run_id"`
	ExperimentID   string `json:"experiment_id"`
	ExecutionID    string `json:"execution_id"`
	EventWatermark int64  `json:"event_watermark"`
	ScriptSHA      string `json:"script_sha256"`
	ReviewID       string `json:"review_id"`
	Verdict        string `json:"verdict"`
	EvidenceSHA    string `json:"evidence_manifest_sha,omitempty"`
}
type recoveryObservationRef struct {
	RunID string `json:"run_id"`
	ID    string `json:"observation_id"`
	SHA   string `json:"sha256,omitempty"`
}
type recoveryEvidenceIndex struct {
	recoveryScope
	Experiments  []recoveryExperimentRef  `json:"experiment_refs"`
	Observations []recoveryObservationRef `json:"observation_refs"`
}

func (v recoveryManifest) evidenceIndex() recoveryEvidenceIndex {
	return recoveryEvidenceIndex{v.recoveryScope, append([]recoveryExperimentRef{}, v.ExperimentRefs...), append([]recoveryObservationRef{}, v.ObservationRefs...)}
}

// Archive readers never reconcile jobs, issue device requests, or alter records.
func archivedObservations(ctx context.Context, svc *revlabService, scope recoveryScope) (map[string]runtimeObservation, error) {
	rows, err := svc.store.ListEntities(ctx, scope.TargetID, revlabstore.RuntimeObservationKind)
	if err != nil {
		return nil, err
	}
	observations := map[string]runtimeObservation{}
	for _, row := range rows {
		var o runtimeObservation
		raw, _ := row.Attrs["record"].(string)
		if json.Unmarshal([]byte(raw), &o) != nil || o.ID != row.ID || o.SchemaVersion != 1 || row.TargetID != scope.TargetID || o.TargetID != scope.TargetID || o.Scope.TargetID != scope.TargetID {
			return nil, revlabErrf(409, "invalid archived observation")
		}
		if o.Scope.ProjectID == scope.ProjectID && o.Scope.TargetSHA256 == scope.TargetSHA && o.State == "completed" {
			observations[o.ID] = o
		}
	}
	return observations, nil
}

func archivedReview(ctx context.Context, svc *revlabService, e runtimeExperiment, review runtimeReview) bool {
	if review.EventWatermark < 1 || review.EventWatermark >= e.Revision || strings.TrimSpace(review.Actor) == "" || strings.TrimSpace(review.Note) == "" {
		return false
	}
	events, err := svc.store.RuntimeExperimentEvents(ctx, e.ID, review.EventWatermark, 1)
	if err != nil || len(events) != 1 {
		return false
	}
	event := events[0]
	var frozen runtimeReview
	kind := "operator_review"
	if review.ClaimScope == "recovery" {
		kind = "operator_recovery_review"
	}
	return event.ExperimentID == e.ID && event.EventNo == review.EventWatermark+1 && event.Kind == kind && event.Actor == review.Actor && json.Unmarshal(event.Payload, &frozen) == nil && recoveryDigest(frozen) == recoveryDigest(review)
}

func (s *Server) checkRecoveryRefs(ctx context.Context, v *recoveryManifest, fill bool) error {
	if len(v.ExperimentRefs)+len(v.ObservationRefs) == 0 {
		return nil
	}
	if v.ProjectID == "" || len(v.ExperimentRefs)+len(v.ObservationRefs) > 32 {
		return revlabErrf(400, "invalid recovery evidence scope or count")
	}
	svc := s.revlabSvc()
	bad := revlabErrf(409, "reference outside recovery scope or evidence changed")
	observations, err := archivedObservations(ctx, svc, v.recoveryScope)
	if err != nil {
		return err
	}
	var owner *ResolvedRuntimeScope
	bind := func(scope ResolvedRuntimeScope, runID string) bool {
		if scope.TargetID != v.TargetID || scope.ProjectID != v.ProjectID || scope.TargetSHA256 != v.TargetSHA || scope.RunID != runID || scope.TaskID == "" {
			return false
		}
		if owner != nil {
			return owner.RuntimeScopeInput == scope.RuntimeScopeInput && owner.TaskID == scope.TaskID && owner.ResearchLineID == scope.ResearchLineID && owner.AnalysisMode == scope.AnalysisMode
		}
		resolved, err := s.resolveRuntimeScope(ctx, v.TargetID, scope.RuntimeScopeInput, RuntimeScopeRead)
		if err != nil || resolved.TaskID != scope.TaskID || resolved.AnalysisMode != scope.AnalysisMode || resolved.ResearchLineID != scope.ResearchLineID {
			return false
		}
		owner = &scope
		return true
	}
	seen := map[string]bool{}
	for i := range v.ExperimentRefs {
		ref := &v.ExperimentRefs[i]
		if ref.ExperimentID == "" || seen[ref.ExperimentID] || ref.ExecutionID == "" || ref.ReviewID == "" || len(ref.ScriptSHA) != 64 {
			return bad
		}
		seen[ref.ExperimentID] = true
		record, ok, err := svc.store.RuntimeExperiment(ctx, ref.ExperimentID)
		if err != nil {
			return err
		}
		if !ok {
			return bad
		}
		e, err := runtimeDecodeRecord(record)
		if err != nil || !bind(e.Scope, ref.RunID) || e.ExecutionID != ref.ExecutionID || e.ScriptSHA256 != ref.ScriptSHA || ref.EventWatermark > e.Revision || ref.EventWatermark < 1 {
			return bad
		}
		found := false
		for _, review := range e.Reviews {
			if review.ID != ref.ReviewID {
				continue
			}
			if review.Verdict != ref.Verdict || review.EventWatermark+1 != ref.EventWatermark || !archivedReview(ctx, svc, e, review) || len(review.EvidenceSHA256) != 64 {
				return bad
			}
			if fill && ref.EvidenceSHA == "" {
				ref.EvidenceSHA = review.EvidenceSHA256
			}
			if ref.EvidenceSHA != review.EvidenceSHA256 {
				return bad
			}
			found = true
		}
		if !found {
			return bad
		}
	}
	for i := range v.ObservationRefs {
		ref := &v.ObservationRefs[i]
		o, ok := observations[ref.ID]
		if !ok || seen[ref.ID] || !bind(o.Scope, ref.RunID) {
			return bad
		}
		seen[ref.ID] = true
		digest := recoveryDigest(o)
		if fill && ref.SHA == "" {
			ref.SHA = digest
		}
		if ref.SHA != digest {
			return bad
		}
	}
	return nil
}
