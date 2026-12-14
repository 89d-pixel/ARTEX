package server

import (
	"context"
	"encoding/json"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	"github.com/Autumn-27/norma/llm"
	"sync/atomic"
	"testing"
	"time"
)

func analysisRunFixture(t *testing.T) (*revlabTestServer, *revlabFakeTasks, string) {
	t.Helper()
	return analysisRunFixtureWithHost(t, "", "")
}
func analysisRunFixtureWithHost(t *testing.T, hostURL, hostToken string) (*revlabTestServer, *revlabFakeTasks, string) {
	t.Helper()
	rs := newRevlabTestServer(t, hostURL, hostToken)
	f := newRevlabFakeTasks(rs)
	id := revlabCGUpload(t, rs, "fixture.so", revlabTestELF(t)).ID
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: "p1", Name: "fixture", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: "p1", TargetID: id}); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"one", "two"} {
		if _, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{ID: line, TargetID: id, ProjectID: "p1", Title: line}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(rs.s.revlabSvc().analysisRuns.close)
	return rs, f, id
}

func runResponse(t *testing.T, rs *revlabTestServer, url string, body any) revlabAnalysisRun {
	t.Helper()
	b := revlabExpectStatus(t, rs, "POST", url, body, 200)
	var out struct {
		Run revlabAnalysisRun `json:"run"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.Run.ID == "" {
		t.Fatalf("run response: %s", b)
	}
	return out.Run
}

func waitAnalysisRun(t *testing.T, rs *revlabTestServer, url string, state string) revlabAnalysisRun {
	t.Helper()
	var out struct {
		Runs []revlabAnalysisRun `json:"runs"`
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond * 10) {
		b := revlabExpectStatus(t, rs, "GET", url, nil, 200)
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Runs) == 1 && out.Runs[0].State == state {
			return out.Runs[0]
		}
	}
	t.Fatalf("expected %s, got %+v", state, out.Runs)
	return revlabAnalysisRun{}
}

func TestRevlabAnalysisRunLifecycle(t *testing.T) {
	rs, f, id := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	url := "/api/revlab/targets/" + id + "/analysis-runs"
	list := url + "?project_id=p1&mode=feature&line_id=one"
	scope := revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}
	req := revlabRunRequest{revlabAnalysisScope: scope, Goal: "Describe the fixture structure", Strategy: "static", Key: "key1"}
	r := runResponse(t, rs, url, req)
	req.Goal += " "
	if runResponse(t, rs, url, req).ID != r.ID {
		t.Fatal("duplicate")
	}
	req.Goal += "changed"
	revlabExpectStatus(t, rs, "POST", url, req, 409)
	req.Key = "key2"
	revlabExpectStatus(t, rs, "POST", url, req, 409)
	base := url + "/" + r.ID + "/"
	revlabExpectStatus(t, rs, "POST", base+"cancel", revlabAnalysisScope{ProjectID: "p1", Mode: "full"}, 404)
	revlabExpectStatus(t, rs, "POST", base+"pause", revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "two"}, 404)
	r = waitAnalysisRun(t, rs, list, "waiting")
	if r.Stages[runSemantic].Reason != "provider_unavailable" || r.Stages[runStatic].EvidenceCount == nil || *r.Stages[runStatic].EvidenceCount < 1 {
		t.Fatalf("unexpected stages %+v", r.Stages)
	}
	target, ok, err := svc.store.GetTargetByID(context.Background(), id)
	if !ok || err != nil || target.Meta["static_analyzed_sha256"] != target.SHA256 || r.Stages[runStatic].Status != "completed" || r.TaskID != "101" {
		t.Fatalf("static: %+v %+v %v", r, target.Meta, err)
	}
	if runResponse(t, rs, base+"pause", scope).State != "paused" {
		t.Fatal("pause")
	}
	runResponse(t, rs, base+"resume", scope)
	got := waitAnalysisRun(t, rs, list, "waiting")
	if !got.Stages[runStatic].FinishedAt.Equal(*r.Stages[runStatic].FinishedAt) || got.TaskID != r.TaskID {
		t.Fatal("replayed static or task")
	}
	if runResponse(t, rs, base+"cancel", scope).State != "cancelled" {
		t.Fatal("cancel")
	}
	specs, started := f.snapshot()
	if len(specs) != 1 || len(started) != 0 {
		t.Fatalf("tasks=%d starts=%v", len(specs), started)
	}
}

type runTestProvider struct {
	llm.Provider
	calls atomic.Int32
	text  string
	block chan struct{}
}

func (p *runTestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	if req.Tools == nil || len(req.Tools) != 0 || req.MaxTokens > 1200 {
		panic("unexpected completion capabilities")
	}
	if p.block != nil {
		close(p.block)
		<-ctx.Done()
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: p.text}}}, "end_turn", llm.Usage{}, nil
}

func TestRevlabAnalysisRunSemantic(t *testing.T) {
	for _, tc := range []struct {
		name, text, reason string
		stage              int
	}{
		{"review", `{"summary":"Library structure","node_ids":[1],"uncertainty":"Purpose unconfirmed","needs_runtime":false}`, "review_required", runReport},
		{"runtime", `{"summary":"Library structure","node_ids":[1],"uncertainty":"Missing runtime evidence","needs_runtime":true}`, "device_required", runDynamic},
		{"bad_reference", `{"summary":"Invalid","node_ids":[9999],"uncertainty":"Unknown","needs_runtime":false}`, "invalid_semantic_response", runSemantic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs, f, id := analysisRunFixture(t)
			p := &runTestProvider{text: tc.text}
			rs.s.llmProv = p
			rs.s.llmOn = true
			url := "/api/revlab/targets/" + id + "/analysis-runs"
			scope := revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}
			runResponse(t, rs, url, revlabRunRequest{revlabAnalysisScope: scope, Goal: "Describe the fixture structure", Strategy: "auto", Key: "key"})
			list := url + "?project_id=p1&mode=feature&line_id=one"
			r := waitAnalysisRun(t, rs, list, "waiting")
			if r.Stages[tc.stage].Reason != tc.reason {
				t.Fatalf("unexpected stages %+v", r.Stages)
			}
			entry, found, err := rs.s.revlabSvc().store.GetResearchEntryByScope(context.Background(), id, "p1", r.ID+"-draft")
			if err != nil || found != (tc.stage != runSemantic) {
				t.Fatalf("draft=%v %v", found, err)
			}
			if found {
				if entry.LineID != "one" || entry.TaskID != 101 || entry.LedgerStatus != "draft" || entry.ReviewedAt != nil || entry.NodeID == "" {
					t.Fatalf("draft=%+v", entry)
				}
				runResponse(t, rs, url+"/"+r.ID+"/resume", scope)
				waitAnalysisRun(t, rs, list, "waiting")
			}
			specs, started := f.snapshot()
			if len(specs) != 1 || len(started) != 0 || p.calls.Load() != 1 {
				t.Fatal("duplicate or unsafe dispatch")
			}
		})
	}
}

func TestRevlabAnalysisRunRestartReadOnly(t *testing.T) {
	rs, f, id := revlabSummaryFixture(t)
	svc := rs.s.revlabSvc()
	ctx := context.Background()
	rec := revlabRunRecord{Key: "key", Run: revlabAnalysisRun{ID: "run-test", TargetID: id, State: "running", revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "full"}}}
	for i, name := range revlabRunStages {
		rec.Run.Stages[i] = revlabRunStage{ID: name, Status: "pending"}
	}
	if err := rec.save(ctx, svc); err != nil {
		t.Fatal(err)
	}
	r := waitAnalysisRun(t, rs, "/api/revlab/targets/"+id+"/analysis-runs?project_id=p1&mode=full", "paused")
	rows, err := svc.loadRuns(ctx, id)
	if err != nil || len(rows) != 1 || rows[0].Run.State != "running" || !rows[0].Run.UpdatedAt.Equal(rec.Run.UpdatedAt) || r.Stages[0].Reason != "restart_resume_required" {
		t.Fatalf("GET mutated state: %+v %v", rows, err)
	}
	if specs, _ := f.snapshot(); len(specs) != 0 {
		t.Fatal("restarted task")
	}
}

func TestRevlabAnalysisRunDeletedLineStop(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	p := &runTestProvider{block: make(chan struct{})}
	rs.s.llmProv = p
	rs.s.llmOn = true
	url := "/api/revlab/targets/" + id + "/analysis-runs"
	scope := revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}
	r := runResponse(t, rs, url, revlabRunRequest{revlabAnalysisScope: scope, Goal: "Describe fixture structure", Strategy: "static", Key: "key"})
	select {
	case <-p.block:
	case <-time.After(5 * time.Second):
		t.Fatal("worker not dispatched")
	}
	if ok, err := rs.s.revlabSvc().store.DeleteResearchLineByScope(context.Background(), id, "p1", "one"); !ok || err != nil {
		t.Fatal(err)
	}
	base := url + "/" + r.ID + "/"
	if runResponse(t, rs, base+"pause", scope).State != "paused" {
		t.Fatal("not paused")
	}
	revlabExpectStatus(t, rs, "POST", base+"resume", scope, 404)
	if runResponse(t, rs, base+"cancel", scope).State != "cancelled" {
		t.Fatal("not cancelled")
	}
}

func TestRevlabAnalysisRunBindingConflict(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	url := "/api/revlab/targets/" + id + "/analysis-runs"
	scope := revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}
	r := runResponse(t, rs, url, revlabRunRequest{revlabAnalysisScope: scope, Goal: "Describe fixture structure", Strategy: "static", Key: "key"})
	waitAnalysisRun(t, rs, url+"?project_id=p1&mode=feature&line_id=one", "waiting")
	if err := rs.s.revlabLinkTask(context.Background(), id, 101, "import"); err != nil {
		t.Fatal(err)
	}
	if err := rs.s.revlabLinkAnalysisTask(context.Background(), id, 101, "different", revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "two"}); err == nil {
		t.Fatal("allowed scope change")
	}
	links, err := rs.s.revlabSvc().store.ListEntities(context.Background(), id, revlabstore.ProjectTaskEntityKind)
	if err != nil || len(links) != 1 || links[0].Attrs["research_line_id"] != "one" || links[0].Attrs["via"] != r.ID {
		t.Fatal("overwritten task association")
	}
	links[0].Attrs["research_line_id"] = "two"
	if err := rs.s.revlabSvc().store.UpsertEntities(context.Background(), links); err != nil {
		t.Fatal(err)
	}
	revlabExpectStatus(t, rs, "POST", url+"/"+r.ID+"/resume", scope, 409)
}

func TestRevlabAnalysisRunFactOwnership(t *testing.T) {
	r := revlabAnalysisRun{ID: "run-1", TargetID: "target", TaskID: "101", revlabAnalysisScope: revlabAnalysisScope{Mode: "feature", ProjectID: "p1", LineID: "one"}}
	e := revlabstore.ResearchEntryRecord{ID: "old", TargetID: r.TargetID, TaskID: 101, LineID: r.LineID, Kind: "fact", Meta: map[string]any{"run_id": r.ID}}
	if r.ownsFact(e) {
		t.Fatal("accepted editable task and meta as provenance")
	}
	e.ID = r.ID + "-draft"
	if !r.ownsFact(e) {
		t.Fatal("lost owned fact")
	}
	e.LineID = "two"
	if r.ownsFact(e) {
		t.Fatal("accepted moved fact")
	}
}

func TestRevlabAnalysisRunRuntimeResume(t *testing.T) {
	rs, f, id := analysisRunFixture(t)
	p := &runTestProvider{text: `{"summary":"Fixture library","node_ids":[1],"uncertainty":"Runtime use unknown","needs_runtime":true}`}
	rs.s.llmProv, rs.s.llmOn = p, true
	url := "/api/revlab/targets/" + id + "/analysis-runs"
	list := url + "?project_id=p1&mode=feature&line_id=one"
	scope := revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}
	runResponse(t, rs, url, revlabRunRequest{revlabAnalysisScope: scope, Goal: "Describe fixture structure", Strategy: "auto", Key: "key"})
	r := waitAnalysisRun(t, rs, list, "waiting")
	ctx, st := context.Background(), rs.s.revlabSvc().store
	e, found, err := st.GetResearchEntryByScope(ctx, id, "p1", r.ID+"-draft")
	if err != nil || !found || r.Stages[runDynamic].Status != "waiting" {
		t.Fatalf("missing draft or runtime wait: %+v %v", r, err)
	}
	trace := func(task int64) {
		t.Helper()
		_, err := st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{TargetID: id, Kind: "dynamic_trace", Title: "fixture", Payload: map[string]any{"task_id": task, "hit_nodes": 1, "total_hits": 2}})
		if err != nil {
			t.Fatal(err)
		}
	}
	resume := func(want string) {
		t.Helper()
		runResponse(t, rs, url+"/"+r.ID+"/resume", scope)
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			rows, err := rs.s.revlabSvc().loadRuns(ctx, id)
			if err != nil || len(rows) != 1 {
				t.Fatal(err)
			}
			got := rows[0].Run
			if got.State != "waiting" && got.State != "completed" {
				continue
			}
			if got.Stages[runDynamic].Status != want || (want == "completed" && got.Stages[runReport].Status == "pending") || !got.Stages[runStatic].FinishedAt.Equal(*r.Stages[runStatic].FinishedAt) {
				t.Fatalf("unexpected progress: %+v", got)
			}
			return
		}
		t.Fatal("resume did not settle")
	}
	review := func(kind string) {
		t.Helper()
		now := time.Now().UTC()
		e.Kind, e.LedgerStatus, e.ReviewedBy, e.ReviewedAt = kind, "reviewed", "fixture", &now
		if _, err := st.UpsertResearchEntryByScope(ctx, "p1", e); err != nil {
			t.Fatal(err)
		}
	}
	trace(999)
	review("fact")
	resume("waiting")
	trace(e.TaskID)
	review("hypothesis")
	resume("waiting")
	review("fact")
	// Task-level totals cannot satisfy an exact run review.
	resume("waiting")
	if specs, started := f.snapshot(); len(specs) != 1 || len(started) != 0 || p.calls.Load() != 1 {
		t.Fatal("replayed work")
	}
}

func TestRevlabAnalysisRunCallReconciliation(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	p := &runTestProvider{block: make(chan struct{})}
	rs.s.llmProv, rs.s.llmOn = p, true
	url := "/api/revlab/targets/" + id + "/analysis-runs"
	list := url + "?project_id=p1&mode=feature&line_id=one"
	scope := revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}
	r := runResponse(t, rs, url, revlabRunRequest{revlabAnalysisScope: scope, Goal: "Describe fixture structure", Strategy: "auto", Key: "key"})
	select {
	case <-p.block:
	case <-time.After(5 * time.Second):
		t.Fatal("provider not called")
	}
	base := url + "/" + r.ID + "/"
	runResponse(t, rs, base+"pause", scope)
	resume := func(want string) {
		t.Helper()
		runResponse(t, rs, base+"resume", scope)
		got := waitAnalysisRun(t, rs, list, "waiting")
		if got.Stages[runSemantic].Reason != want || p.calls.Load() != 1 {
			t.Fatalf("want %s, got %+v, calls=%d", want, got.Stages, p.calls.Load())
		}
	}
	resume("provider_call_reconciliation_required")
	meta := map[string]any{"run_id": r.ID}
	for _, flag := range []any{nil, "false"} {
		if flag != nil {
			meta["needs_runtime"] = flag
		}
		draft := revlabstore.ResearchEntryRecord{ID: r.ID + "-draft", TargetID: id, TaskID: 101, LineID: "one", Kind: "hypothesis", Title: "fixture", Meta: meta}
		if _, err := rs.s.revlabSvc().store.UpsertResearchEntryByScope(context.Background(), "p1", draft); err != nil {
			t.Fatal(err)
		}
		resume("draft_runtime_flag_invalid")
	}
}

func TestRevlabAnalysisRunJoinReload(t *testing.T) {
	rs, f, id := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	ctx := context.Background()
	scope := revlabAnalysisScope{Mode: "feature", ProjectID: "p1", LineID: "one"}
	rec := revlabRunRecord{Key: "key", Run: revlabAnalysisRun{ID: "run-join", TargetID: id, State: "waiting", revlabAnalysisScope: scope}}
	for i, name := range revlabRunStages {
		rec.Run.Stages[i] = revlabRunStage{ID: name, Status: "pending"}
	}
	if err := rec.save(ctx, svc); err != nil {
		t.Fatal(err)
	}
	stopping, cancel := context.WithCancel(ctx)
	w := &revlabRunWorker{cancel: cancel, done: make(chan struct{})}
	ws := &svc.analysisRuns
	ws.mu.Lock()
	ws.active = map[string]*revlabRunWorker{rec.Run.ID: w}
	ws.mu.Unlock()
	url := "/api/revlab/targets/" + id + "/analysis-runs"
	result := make(chan int, 1)
	go func() { status, _ := rs.do(t, "POST", url+"/run-join/resume", scope); result <- status }()
	select {
	case <-stopping.Done():
	case <-time.After(2 * time.Second):
		close(w.done)
		t.Fatal("resume did not join")
	}
	read := make(chan int, 1)
	go func() {
		status, _ := rs.do(t, "GET", url+"?project_id=p1&mode=feature&line_id=two", nil)
		read <- status
	}()
	select {
	case status := <-read:
		if status != 200 {
			t.Errorf("independent read: %d", status)
		}
	case <-time.After(2 * time.Second):
		t.Error("join blocked other scope")
	}
	rec.Run.State = "failed"
	if err := rec.save(ctx, svc); err != nil {
		t.Error(err)
	}
	close(w.done)
	if status := <-result; status != 409 {
		t.Fatalf("overwrote terminal checkpoint: %d", status)
	}
	waitAnalysisRun(t, rs, url+"?project_id=p1&mode=feature&line_id=one", "failed")
	if specs, _ := f.snapshot(); len(specs) != 0 {
		t.Fatal("started another task")
	}
}
