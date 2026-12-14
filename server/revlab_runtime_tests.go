package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

type runtimeTestStep struct {
	Action     string    `json:"action"`
	StartedAt  time.Time `json:"started_at"`
	Deadline   time.Time `json:"deadline"`
	FinishedAt time.Time `json:"finished_at"`
	State      string    `json:"state"`
	Detail     string    `json:"detail,omitempty"`
	Attachment string    `json:"attachment_id,omitempty"`
}
type runtimeTest struct {
	ID               string                   `json:"id"`
	CaseID           string                   `json:"case_id"`
	Version          int                      `json:"version"`
	Phase            string                   `json:"phase"`
	Actor            string                   `json:"actor"`
	ManifestSHA      string                   `json:"fixture_manifest_sha"`
	TestSHA          string                   `json:"test_apk_sha256"`
	ObservationID    string                   `json:"observation_id"`
	NodeIDs          []string                 `json:"node_ids"`
	Process          string                   `json:"process_instance"`
	APK              string                   `json:"apk_sha256"`
	Preconditions    []string                 `json:"preconditions"`
	Actions          []string                 `json:"actions"`
	Assertions       []int32                  `json:"assertions"`
	ArtifactPolicy   []string                 `json:"artifact_policy"`
	Cleanup          string                   `json:"cleanup"`
	ApprovedRecovery bool                     `json:"approved_recovery"`
	TimeoutSec       int                      `json:"timeout_sec"`
	StartedAt        time.Time                `json:"started_at"`
	Deadline         time.Time                `json:"deadline"`
	Steps            []runtimeTestStep        `json:"steps"`
	Result           *hostd.FixtureTestResult `json:"observations,omitempty"`
	Verdict          string                   `json:"automated_verdict"`
	EventNo          int64                    `json:"event_no"`
}

func testWorkerKey(id string) string { return "tests:" + id }

func scoreAssertions(e runtimeExperiment, phase string) ([]int32, error) {
	out := []int32{0, 10, 20, 30}
	if phase != "experiment" {
		return out, nil
	}
	var delta int64
	if e.Kind == "script" && e.Operation.ScriptArtifactID == "score_plus_25_v1" {
		delta = 25
	} else {
		switch e.CanonicalTarget.Key {
		case "score_delta_java", "native_score", "score_event":
			n, err := strconv.ParseInt(string(e.Operation.Value), 10, 32)
			if err != nil {
				return nil, err
			}
			delta = n
		default:
			return nil, revlabErrf(422, "fixed suite requires a score fixture node")
		}
	}
	for i := 1; i <= 3; i++ {
		n := delta * int64(i)
		if e.CanonicalTarget.Key == "score_event" {
			n = delta
		}
		if int64(int32(n)) != n {
			return nil, revlabErrf(422, "score sequence exceeds int32")
		}
		out[i] = int32(n)
	}
	return out, nil
}

func phasePassed(e runtimeExperiment, phase string) bool {
	for i := len(e.Tests) - 1; i >= 0; i-- {
		if e.Tests[i].Phase == phase {
			return e.Tests[i].Verdict == "passed"
		}
	}
	return false
}
func (s *Server) admitRuntimeTest(ctx context.Context, e runtimeExperiment, q runtimeControl, actor, key, sha string) (runtimeExperiment, error) {
	o, err := s.phaseObservation(ctx, e, q)
	if err != nil {
		return e, err
	}
	if len(e.Tests) >= 8 || len(e.Evidence) > 18 || !e.Enabled && q.Phase != "recovery" || e.Takeover != (q.Action == "continue") || !e.Takeover && q.Action != "start" {
		return e, revlabErrf(409, "explicit start or continuation required within suite limits")
	}
	if _, err = scoreAssertions(e, "experiment"); err != nil {
		return e, err
	}
	switch q.Phase {
	case "baseline":
		if e.ExecutionID != "" || e.Lifecycle != "ready" {
			return e, revlabErrf(409, "baseline must precede execution")
		}
	case "experiment":
		if e.Takeover && e.Recovery == "stopping" || !phasePassed(e, "baseline") || e.Approval == nil || e.Approval.ExecutionID != e.ExecutionID || e.Execution == nil || e.ExecutionState == "unknown" || len(e.Restorations) > 0 || e.Recovery != "pending" {
			return e, revlabErrf(409, "passed baseline and current execution required")
		}
	case "recovery":
		if e.Recovery != "pending" && e.Recovery != "failed" {
			return e, revlabErrf(409, "fresh restoration required")
		}
	default:
		return e, revlabErrf(400, "unsupported phase")
	}
	fixtures, err := runtimeexp.Load(os.Getenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS"))
	f := fixtures[e.FixtureManifestID]
	if err != nil || !hostd.RegisteredTest(f) || f.ManifestSHA256 != e.FixtureManifestSHA256 || f.APK.SHA256 != o.Scope.Installation.BaseAPKSHA256 {
		return e, revlabErrf(409, "registered fixture and matching signed test APK required")
	}
	expected, err := scoreAssertions(e, q.Phase)
	if err != nil {
		return e, err
	}
	now := time.Now().UTC()
	test := runtimeTest{ID: "test-" + randomHex(12), CaseID: hostd.LiveScoreCase, Phase: q.Phase, Version: 1, ManifestSHA: e.FixtureManifestSHA256, TestSHA: f.TestAPK.SHA256, Actor: actor, ObservationID: o.ID, NodeIDs: e.NodeIDs, Process: o.Scope.ProcessIdentity.ProcessInstance, APK: f.APK.SHA256, Preconditions: []string{"owned_binding", "registered_build", "test_apk_sha256", "foreground", "reset_generation+1", "fixture_score=0", "fixture_event_seq=0"}, Actions: []string{"debug_info", "instrumentation"}, Assertions: expected, ArtifactPolicy: []string{"screenshot", "logcat"}, Cleanup: "back", ApprovedRecovery: q.ApproveRecovery && q.Phase == "experiment" && slices.Contains(e.RestorePlan, "restart_same_fixture_installation"), TimeoutSec: 30, StartedAt: now, Deadline: now.Add(30 * time.Second), Steps: []runtimeTestStep{}, Verdict: "running", EventNo: e.Revision + 1}
	ws := &s.revlabSvc().experiments
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.closed || ws.active[testWorkerKey(e.ID)] != nil || ws.active[e.ID] != nil && q.Phase != "experiment" {
		return e, revlabErrf(409, "device worker busy")
	}
	e.Tests = append(e.Tests, test)
	e.TestActive = test.ID
	e.Takeover = false
	saved, changed, err := s.saveRuntimeChange(ctx, e, e.Revision, actor, "test_started", key, sha, true, false, test)
	if err == nil && changed {
		worker := saved
		worker.ID = testWorkerKey(e.ID)
		s.startRuntimeWorkerLocked(worker, func(ctx context.Context) { s.runRuntimeTest(ctx, saved, o, test) })
	}
	return saved, err
}

func (s *Server) interruptRuntimeTest(ctx context.Context, e runtimeExperiment, actor, reason string) (runtimeExperiment, error) {
	if e.TestActive == "" || len(e.Tests) == 0 {
		return e, revlabErrf(409, "no running test")
	}
	t := &e.Tests[len(e.Tests)-1]
	t.Verdict = "inconclusive"
	t.EventNo = e.Revision + 1
	e.Takeover = true
	e.TestActive = ""
	saved, _, err := s.saveRuntimeChange(ctx, e, e.Revision, actor, "test_"+reason, "", "", false, false, t)
	return saved, err
}
func (s *Server) takeOverRuntimeTest(ctx context.Context, e runtimeExperiment, actor string) (runtimeExperiment, error) {
	ws := &s.revlabSvc().experiments
	ws.mu.Lock()
	defer ws.mu.Unlock()
	var saved runtimeExperiment
	var err error
	for range 5 {
		saved, err = s.interruptRuntimeTest(ctx, e, actor, "takeover")
		var conflict *revlabstore.RuntimeExperimentConflict
		if !errors.As(err, &conflict) {
			break
		}
		rec, found, loadErr := s.revlabSvc().store.RuntimeExperiment(ctx, e.ID)
		if loadErr != nil || !found {
			break
		}
		latest, loadErr := runtimeDecodeRecord(rec)
		if loadErr != nil || latest.TestActive != e.TestActive {
			break
		}
		e = latest
	}
	if err == nil {
		if cancel := ws.active[testWorkerKey(e.ID)]; cancel != nil {
			cancel()
		}
	}
	return saved, err
}

// Only persistence is retried on CAS conflicts. Device actions are never replayed.
func (s *Server) recordTest(id string, t runtimeTest, finish bool) (runtimeExperiment, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 5 {
		rec, ok, err := s.revlabSvc().store.RuntimeExperiment(ctx, id)
		if err != nil || !ok {
			return runtimeExperiment{}, errors.New("experiment unavailable")
		}
		e, err := runtimeDecodeRecord(rec)
		if err != nil || e.TestActive != t.ID || len(e.Tests) == 0 {
			return e, errors.New("test no longer owns input")
		}
		t.EventNo = e.Revision + 1
		e.Tests[len(e.Tests)-1] = t
		kind := "test_step"
		if finish {
			kind = "test_finished"
			e.TestActive = ""
			if t.Phase == "recovery" {
				r := &e.Restorations[len(e.Restorations)-1]
				r.AutomatedVerdict = t.Verdict
				r.ObservationID = t.ObservationID
				if t.Verdict != "passed" {
					e.Takeover = true
					e.Recovery = "failed"
					r.State = "failed"
					r.Error = "fixture recovery retest failed"
				} else {
					e.Recovery = "pending"
					r.State = "pending"
					r.Error = ""
				}
			} else if t.Phase == "experiment" {
				e.AutomatedVerdict = t.Verdict
				if t.Verdict != "passed" {
					e.Takeover = true
					e.Recovery = "stopping"
				}
			} else if t.Verdict != "passed" {
				e.Takeover = true
			}
		}
		saved, _, err := s.saveRuntimeChange(ctx, e, e.Revision, "server", kind, "", "", false, finish && t.Phase == "baseline" && t.Verdict == "passed", map[string]any{"test": t, "restoration": latestRuntimeRestoration(e), "observation_id": t.ObservationID})
		var conflict *revlabstore.RuntimeExperimentConflict
		if !errors.As(err, &conflict) {
			return saved, err
		}
	}
	return runtimeExperiment{}, errors.New("test record contention")
}
func (s *Server) runRuntimeTest(parent context.Context, e runtimeExperiment, o runtimeObservation, t runtimeTest) {
	ctx, cancel := context.WithDeadline(parent, t.Deadline)
	defer cancel()
	base := "/v1/devices/" + url.PathEscape(e.Scope.DeviceID)
	q := hostd.FixtureTestRequest{FixtureBinding: fixtureBinding(e, o, t.ID), CaseID: t.CaseID, TestSHA: t.TestSHA}
	action := func(name string, work func(*runtimeTestStep) error) bool {
		if ctx.Err() != nil {
			return false
		}
		step := runtimeTestStep{Action: name, StartedAt: time.Now().UTC(), Deadline: t.Deadline, State: "passed"}
		if err := work(&step); err != nil {
			step.State = "failed"
			step.Detail = err.Error()
			if len(step.Detail) > 320 {
				step.Detail = step.Detail[:320]
			}
		}
		step.FinishedAt = time.Now().UTC()
		t.Steps = append(t.Steps, step)
		if _, err := s.recordTest(e.ID, t, false); err != nil {
			cancel()
			return false
		}
		return step.State == "passed"
	}
	device := func(name string) bool {
		return action(name, func(step *runtimeTestStep) error {
			q.Action = name
			var v hostd.FixtureTestResult
			if err := s.runtimeHostJSON(ctx, e.Scope.HostID, "POST", base+"/fixture-tests", q, &v); err != nil {
				return err
			}
			if v.DeviceID != e.Scope.DeviceID || runtimeexp.JSONSHA(v.FixtureTestRequest) != runtimeexp.JSONSHA(q) || len(v.Scores) > 4 || len(v.Sequence) > 4 {
				return errors.New("fixture receipt mismatch")
			}
			if name == "instrumentation" {
				t.Result = &v
				if v.Generation < 1 || !slices.Equal(v.Sequence, []int{0, 1, 2, 3}) || !slices.Equal(v.Scores, t.Assertions) {
					return errors.New("fixture_score or fixture_event_seq assertion failed")
				}
			}
			if !v.OK {
				return errors.New("fixture action failed")
			}
			return nil
		})
	}
	ok := action("debug_info", func(step *runtimeTestStep) error {
		pf, err := s.readRuntimeIdentity(ctx, e.Scope.RuntimeScopeInput)
		if err != nil || pf.Process != q.Process || runtimeexp.JSONSHA(pf.Installation) != runtimeexp.JSONSHA(q.Installation) {
			return errors.New("fixture process or installation changed")
		}
		var info hostd.AppActionResult
		if err = s.runtimeHostJSON(ctx, e.Scope.HostID, "POST", base+"/app-action", hostd.AppActionRequest{Action: "debug_info", Package: runtimeexp.Package}, &info); err != nil || !info.OK || info.DeviceID != e.Scope.DeviceID || info.Package != runtimeexp.Package || info.Action != "debug_info" || info.AppDebugInfo == nil || !info.Running {
			return errors.New("running fixture not confirmed")
		}
		return nil
	})
	if ok {
		ok = device("instrumentation")
	}
	// Even on an assertion failure, retain what is still available. No more UI
	// input follows a failed assertion or a lost control lease.
	missing := false
	for _, kind := range t.ArtifactPolicy {
		if !action(kind, func(step *runtimeTestStep) error {
			saved, err := s.archiveRuntimeEvidence(ctx, e, runtimeControl{Consent: true, Phase: t.Phase, Action: kind, ObservationID: o.ID}, t.Actor)
			if err != nil {
				return err
			}
			step.Attachment = saved.Evidence[len(saved.Evidence)-1].ID
			return nil
		}) {
			missing = true
		}
	}
	if ok && !missing {
		ok = device(t.Cleanup)
	}
	t.Verdict = "passed"
	if !ok || ctx.Err() != nil {
		t.Verdict = "failed"
	} else if missing {
		t.Verdict = "inconclusive"
	}
	saved, err := s.recordTest(e.ID, t, true)
	if err != nil || parent.Err() != nil || t.Verdict == "passed" || t.Phase != "experiment" {
		return
	}
	s.failedTestRecovery(parent, saved, t)
}

func (s *Server) failedTestRecovery(ctx context.Context, e runtimeExperiment, t runtimeTest) {
	action := "stop_check"
	if t.ApprovedRecovery {
		action = "restart_and_verify"
	}
	r := runtimeRestoration{ID: "restoration-" + randomHex(12), Action: action, State: "stopping", Actor: t.Actor, Before: *e.Scope.ProcessIdentity, AutomatedVerdict: "not_run", CreatedAt: time.Now().UTC()}
	saved, err := s.updateRuntimeExperiment(ctx, e.ID, "test_failure_stop_requested", func(current *runtimeExperiment) {
		current.OperationID = r.ID
		current.Recovery = "stopping"
		current.Restorations = append(current.Restorations, r)
		current.Takeover = !t.ApprovedRecovery
	})
	if err == nil {
		s.restoreRuntimeExperiment(ctx, saved, r.ID, action)
	}
}

func (s *Server) exportRuntimeFacts(ctx context.Context, e runtimeExperiment, watermark int64, tests map[string]runtimeTest, entries map[string][]byte, reviews []runtimeReview) ([]string, error) {
	missing := []string{}
	attachments := []runtimeAttachment{}
	verdict := "not_run"
	manual := "unverified"
	ordered := []runtimeTest{}
	for _, t := range e.Tests {
		if frozen, ok := tests[t.ID]; ok {
			ordered = append(ordered, frozen)
			if frozen.Phase == "experiment" && frozen.Verdict != "running" {
				verdict = frozen.Verdict
			}
		}
	}
	for _, a := range e.Evidence {
		if a.EventNo > watermark {
			continue
		}
		if a.EventNo < 1 || a.ExperimentID != e.ID || a.Scope.RuntimeScopeInput != e.Scope.RuntimeScopeInput || a.Scope.TaskID != e.Scope.TaskID || a.Scope.TargetID != e.Scope.TargetID || !runtimeexp.IDPattern.MatchString(a.ID) {
			return nil, errors.New("attachment ownership mismatch")
		}
		events, err := s.revlabSvc().store.RuntimeExperimentEvents(ctx, e.ID, a.EventNo-1, 1)
		var frozen runtimeAttachment
		if err != nil || len(events) != 1 || events[0].Kind != "evidence_archived" || json.Unmarshal(events[0].Payload, &frozen) != nil || runtimeexp.JSONSHA(a) != runtimeexp.JSONSHA(frozen) {
			return nil, errors.New("missing attachment receipt")
		}
		if a.Kind != "traffic" {
			data, err := runtimeexp.ReadArtifact(runtimeArtifactRoot(s.revlabSvc()), e.Scope.TaskID, e.ID, a.fileName())
			if err != nil || len(data) != a.Size || runtimeexp.SHA(data) != a.SHA256 {
				return nil, errors.New("attachment integrity failed")
			}
			entries["evidence/"+a.fileName()] = data
		}
		attachments = append(attachments, a)
	}
	for _, review := range reviews {
		if !archivedReview(ctx, s.revlabSvc(), e, review) {
			return nil, errors.New("review receipt mismatch")
		}
		if review.ClaimScope == "effect" {
			manual = review.Verdict
		}
	}
	if len(ordered) == 0 {
		missing = append(missing, "tests")
	}
	if len(attachments) == 0 {
		missing = append(missing, "attachments")
	}
	entries["tests.json"], _ = json.Marshal(ordered)
	entries["evidence/index.json"], _ = json.Marshal(attachments)
	entries["review-summary.json"], _ = json.Marshal(map[string]any{"verification": manual, "automated_verdict": verdict, "review_conflict": reviewConflict(verdict, manual), "event_watermark": watermark})
	return missing, nil
}
