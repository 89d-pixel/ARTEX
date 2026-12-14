package server

import (
	"context"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
)

type platformHost struct {
	*hostd.PlatformMatrix
	Checks map[string]bool
}

func (s *Server) revlabPlatformCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var q struct {
		Project string `json:"project_id"`
		Run     string `json:"run_id"`
		Host    string `json:"host_id"`
		Adapter string `json:"adapter"`
		Confirm bool   `json:"confirm_self_check"`
	}
	if err := runtimeDecode(w, r, &q, 2048); err != nil {
		runtimeWriteError(w, err)
		return
	}
	if !q.Confirm || q.Host == "" || revlabValidateHostID(q.Host) != nil || q.Adapter != "native" && q.Adapter != "ios" && q.Adapter != "unidbg" {
		runtimeWriteError(w, revlabErrf(400, "invalid self-check request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	scope, err := s.resolveRuntimeScope(ctx, t.ID, RuntimeScopeInput{ProjectID: q.Project, RunID: q.Run, HostID: q.Host}, RuntimeScopeRead)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	if scope.Run.State == "failed" || scope.Run.State == "cancelled" {
		runtimeWriteError(w, revlabErrf(409, "inactive scope"))
		return
	}
	caps, err := s.platformCapabilities(ctx, q.Host)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	if caps == nil || caps.Checks == nil {
		runtimeWriteError(w, revlabErrf(422, "self-check unsupported"))
		return
	}
	start := time.Now().UTC()
	var c hostd.PlatformCheck
	if err = s.runtimeHostJSON(ctx, q.Host, "POST", "/v1/platform-checks/"+q.Adapter, struct{}{}, &c); err != nil {
		runtimeWriteError(w, err)
		return
	}
	end := time.Now().UTC()
	if !c.Valid(q.Adapter) || c.Status == "completed" && !caps.Checks[q.Adapter] || len(c.Runs) > 0 && (c.Runs[0].Events[0].At.Before(start.Add(-5*time.Second)) || c.Runs[1].StoppedAt.After(end.Add(5*time.Second))) {
		runtimeWriteError(w, revlabErrf(502, "invalid self-check result"))
		return
	}
	p := &platformEvidence{Check: &c, Tools: caps.Tools, IOSOnline: caps.IOSOnline, Adapter: c.Adapter, ExecutionPlane: c.Plane, Operation: runtimeOperation{TargetKey: "platform_self_check"}, Format: "fixture", Acceptance: "not_run", Verification: "unreviewed", Recovery: "not_applicable", Reviews: []runtimeReview{}, Restorations: []runtimeRestoration{}}
	o := runtimeObservation{ID: "obs-" + randomHex(12), Revision: 1, SchemaVersion: 1, TargetID: t.ID, Scope: scope, Purpose: "platform_check", State: c.Status, CreatedAt: start, FinishedAt: &end, DurationMs: end.Sub(start).Milliseconds(), Platform: p, NodeIDs: []string{}, Hits: []revlabDynamicTraceHitOut{}, Samples: []runtimeObservationSample{}, Warnings: []string{}, SkippedTargets: []any{}, Gaps: []string{"not_target_evidence"}}
	if c.Status != "completed" {
		o.Gaps = append(o.Gaps, c.Reason)
	}
	if len(c.Runs) == 2 {
		for i, run := range c.Runs {
			for _, event := range run.Events {
				o.Samples = append(o.Samples, runtimeObservationSample{ID: "sample-" + randomHex(12), NodeID: run.Identity.ProcessInstance, Source: []string{"fixture", "retest"}[i], Value: event})
			}
		}
		p.Recovery = "fixture_retested"
		p.Restorations = append(p.Restorations, runtimeRestoration{ID: "restore-" + randomHex(12), Action: "fixture_restart", State: "fixture_retested", Actor: s.revlabDebugActor(r), Before: c.Runs[0].Identity, After: &c.Runs[1].Identity, ObservationID: o.ID, AutomatedVerdict: "passed", CreatedAt: end})
	}
	p.CheckSHA = platformCheckDigest(o)
	if _, err = s.revlabSvc().store.SaveRuntimeObservation(ctx, o.entity(), 0, nil); err != nil {
		runtimeWriteError(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"schema_version": 1, "observation": o})
}

// A human can review the diagnostic only. It cannot verify the target or close an experiment.
func (s *Server) revlabPlatformCheckReview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var q struct {
		Project  string `json:"project_id"`
		Run      string `json:"run_id"`
		Revision int64  `json:"revision"`
		SHA      string `json:"check_sha256"`
		Verdict  string `json:"verdict"`
		Note     string `json:"note"`
	}
	if err := runtimeDecode(w, r, &q, 2048); err != nil {
		runtimeWriteError(w, err)
		return
	}
	if q.Verdict != "verified" && q.Verdict != "rejected" || !runtimeScopeText(q.Note, true) {
		runtimeWriteError(w, revlabErrf(400, "invalid review"))
		return
	}
	ctx := r.Context()
	scope, err := s.resolveRuntimeScope(ctx, r.PathValue("id"), RuntimeScopeInput{ProjectID: q.Project, RunID: q.Run}, RuntimeScopeRead)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	rows, err := s.runtimeObservations(ctx, scope)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	for _, o := range rows {
		if o.ID != r.PathValue("observation_id") {
			continue
		}
		p := o.Platform
		if _, ok := checkedPlatformLifecycle(o); !ok || o.Scope.TargetSHA256 != scope.TargetSHA256 || p.Check.Status != "completed" || o.Revision != q.Revision || p.CheckSHA != q.SHA || len(p.Reviews) > 0 {
			break
		}
		p.Reviews = append(p.Reviews, runtimeReview{ClaimScope: "self_check_only", ID: "review-" + randomHex(12), Actor: s.revlabDebugActor(r), Verdict: q.Verdict, Note: q.Note, EvidenceIDs: []string{o.ID}, EvidenceSHA256: p.CheckSHA, CreatedAt: time.Now().UTC()})
		o.Revision++
		if _, err = s.revlabSvc().store.SaveRuntimeObservation(ctx, o.entity(), q.Revision, nil); err != nil {
			break
		}
		writeJSON(w, 200, map[string]any{"schema_version": 1, "observation": o})
		return
	}
	runtimeWriteError(w, revlabErrf(409, "check unavailable or stale"))
}
