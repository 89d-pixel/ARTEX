package server

import (
	"context"
	"fmt"
	"slices"
)

// Historical totals do not identify either a reviewed observation or its owner.
func reviewConflict(automatic, manual string) bool {
	return automatic == "failed" && manual == "verified" || automatic == "passed" && manual == "rejected"
}

func reviewedArchiveNodes(ctx context.Context, svc *revlabService, e runtimeExperiment, observations map[string]runtimeObservation) []string {
	if e.Verification != "verified" || reviewConflict(e.AutomatedVerdict, e.Verification) || e.Lifecycle != "finished" || e.ExecutionID == "" || e.Execution == nil || e.ExecutionState == "unknown" || e.ExecutionState == "not_started" || e.ExecutionState != e.Execution.State || e.Execution.ExecutionID != e.ExecutionID || e.Execution.ExperimentID != e.ID || e.Execution.ScriptSHA256 != e.ScriptSHA256 || e.Scope.ProcessIdentity == nil || e.Scope.Installation == nil || e.DispatchStartedAt == nil {
		return nil
	}
	for _, review := range slices.Backward(e.Reviews) {
		if review.ClaimScope != "effect" {
			continue
		}
		if review.Verdict != "verified" || len(review.EvidenceIDs) == 0 || !archivedReview(ctx, svc, e, review) {
			return nil
		}
		refs := []runtimeObservation{}
		var ids []string
		for _, id := range review.EvidenceIDs {
			o, ok := observations[id]
			if !ok || o.ExperimentID != e.ID || o.Purpose != "after" || o.Scope.RuntimeScopeInput != e.Scope.RuntimeScopeInput || o.Scope.TaskID != e.Scope.TaskID || o.Scope.AnalysisMode != e.Scope.AnalysisMode || o.Scope.ResearchLineID != e.Scope.ResearchLineID || o.Scope.TargetSHA256 != e.Scope.TargetSHA256 || o.Scope.ProcessIdentity == nil || *o.Scope.ProcessIdentity != *e.Scope.ProcessIdentity || recoveryDigest(o.Scope.Installation) != recoveryDigest(e.Scope.Installation) || o.CreatedAt.Before(*e.DispatchStartedAt) || o.FinishedAt == nil || o.FinishedAt.After(review.CreatedAt) {
				return nil
			}
			refs = append(refs, o)
			for _, sample := range o.Samples {
				if sample.ID != "" && slices.Contains(e.NodeIDs, sample.NodeID) && slices.Contains(o.NodeIDs, sample.NodeID) {
					ids = append(ids, sample.NodeID)
				}
			}
		}
		if recoveryDigest(refs) != review.EvidenceSHA256 {
			return nil
		}
		return ids
	}
	return nil
}

type runtimeAuditSummary struct {
	Sources      map[string]int `json:"evidence_sources,omitempty"`
	TestPhases   map[string]int `json:"test_phases,omitempty"`
	Experiments  int            `json:"experiments"`
	Verified     int            `json:"verified"`
	Conflicts    int            `json:"review_conflict"`
	Gaps         int            `json:"missing_provenance"`
	CodeVersions int            `json:"code_versions"`
	Automated    map[string]int `json:"automated"`
	Manual       map[string]int `json:"manual"`
	Recovery     map[string]int `json:"recovery"`
}

func (a runtimeAuditSummary) markdown() string {
	if a.Experiments+a.CodeVersions == 0 {
		return ""
	}
	return fmt.Sprintf("\n\n## Archived evidence\n\nExperiments: %d; reviewed with matching records: %d; review conflicts: %d; missing provenance: %d.\n\nAutomatic: %v. Operator: %v. Recovery: %v. Reconstruction versions: %d.\n\nFixture tests: %v. Evidence sources: %v.\n", a.Experiments, a.Verified, a.Conflicts, a.Gaps, a.Automated, a.Manual, a.Recovery, a.CodeVersions, a.TestPhases, a.Sources)
}
func (s *Server) runtimeAudit(ctx context.Context, sc recoveryScope) (runtimeAuditSummary, error) {
	a := runtimeAuditSummary{Sources: map[string]int{}, TestPhases: map[string]int{}, Automated: map[string]int{}, Manual: map[string]int{}, Recovery: map[string]int{}}
	svc := s.revlabSvc()
	idx, err := sc.recoveryIndex(svc.baseDataDir())
	if err != nil {
		return a, err
	}
	a.CodeVersions = idx.Count
	if sc.ProjectID == "" {
		return a, nil
	}
	records, err := svc.store.RuntimeExperiments(ctx, sc.TargetID, sc.ProjectID, "")
	if err != nil || len(records) == 0 {
		return a, err
	}
	obs, err := archivedObservations(ctx, svc, sc)
	if err != nil {
		return a, err
	}
	for _, record := range records {
		e, err := runtimeDecodeRecord(record)
		if err != nil {
			return a, err
		}
		a.Experiments++
		for _, attachment := range e.Evidence {
			a.Sources[attachment.Source+":"+attachment.Kind]++
		}
		for _, test := range e.Tests {
			a.TestPhases[test.Phase+":"+test.Verdict]++
		}
		a.Automated[e.AutomatedVerdict]++
		a.Manual[e.Verification]++
		a.Recovery[e.Recovery]++
		if reviewConflict(e.AutomatedVerdict, e.Verification) {
			a.Conflicts++
			continue
		}
		if e.Verification != "verified" {
			continue
		}
		resolved, err := s.resolveRuntimeScope(ctx, sc.TargetID, e.Scope.RuntimeScopeInput, RuntimeScopeRead)
		if err != nil || e.Scope.TargetSHA256 != sc.TargetSHA || resolved.TaskID != e.Scope.TaskID || resolved.AnalysisMode != e.Scope.AnalysisMode || resolved.ResearchLineID != e.Scope.ResearchLineID || len(reviewedArchiveNodes(ctx, svc, e, obs)) == 0 {
			a.Gaps++
			continue
		}
		a.Verified++
	}
	return a, nil
}
