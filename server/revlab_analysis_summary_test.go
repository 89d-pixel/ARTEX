package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func revlabSummaryFixture(t *testing.T) (*revlabTestServer, *revlabFakeTasks, string) {
	t.Helper()
	rs := newRevlabTestServer(t, "", "")
	fake := newRevlabFakeTasks(rs)
	code, body := rs.upload(t, nil, "fixture.apk", []byte("summary fixture"))
	if code != http.StatusCreated {
		t.Fatalf("fixture: %d %s", code, body)
	}
	id := revlabDecode(t, body)["id"].(string)
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	for _, p := range []string{"p1", "p2"} {
		if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: p, Name: p, Status: "active"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: p, TargetID: id}); err != nil {
			t.Fatal(err)
		}
	}
	for line, p := range map[string]string{"one": "p1", "two": "p1", "three": "p2", "legacy": ""} {
		if _, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{ID: line, TargetID: id, ProjectID: p, Title: "question " + line}); err != nil {
			t.Fatal(err)
		}
	}
	g := callgraph.New(id)
	g.MergeStatic([]callgraph.Node{{ID: "alpha"}, {ID: "beta"}, {ID: "gamma"}}, nil)
	if err := st.SaveCallGraph(ctx, id, g); err != nil {
		t.Fatal(err)
	}
	return rs, fake, id
}

func revlabReadSummary(t *testing.T, rs *revlabTestServer, id, query string) revlabAnalysisSummaryDTO {
	t.Helper()
	body := revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/targets/"+id+"/analysis-summary?"+query, nil, 200)
	var out revlabAnalysisSummaryDTO
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.Tasks == nil || out.Conclusions == nil || out.ScopeNodeIDs == nil || out.Warnings == nil || out.TargetID != id {
		t.Fatalf("incomplete summary: %s", body)
	}
	return out
}

func TestRevlabAnalysisSummaryIsolation(t *testing.T) {
	rs, fake, id := revlabSummaryFixture(t)
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	const query = "project_id=p1&mode=feature&line_id=one"
	for q, status := range map[string]int{
		"mode=feature": 400, "mode=full&line_id=one": 400, "mode=other": 400,
		"mode=feature&line_id=one": 404, "mode=feature&project_id=p2&line_id=one": 404,
		"project_id=unbound": 403, query + "&line_id=two": 400,
	} {
		revlabExpectStatus(t, rs, "GET", "/api/revlab/targets/"+id+"/analysis-summary?"+q, nil, status)
	}
	if out := revlabReadSummary(t, rs, id, query); out.State != "not_started" || out.LastResultAt != nil || len(out.ScopeNodeIDs) != 0 {
		t.Fatalf("graph/line alone is not a result: %+v", out)
	}
	var result time.Time
	for _, e := range []revlabstore.ResearchEntryRecord{
		{ID: "a", LineID: "one", Kind: "fact", Title: "beta", TaskID: 7, EvidenceRefs: []string{"node:alpha", "missing", "alpha"}, LedgerStatus: "reviewed"},
		{ID: "b", LineID: "two", Kind: "todo", Title: "other line", NodeID: "beta"},
		{ID: "c", LineID: "three", Kind: "fact", Title: "other project", NodeID: "gamma", LedgerStatus: "reviewed"},
		{ID: "d", LineID: "legacy", Kind: "conflict", Title: "legacy only"},
	} {
		e.TargetID = id
		saved, err := st.UpsertResearchEntry(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		if e.ID == "a" {
			result = saved.UpdatedAt
		}
	}
	for task, scope := range map[int64]revlabAnalysisScope{
		7: {Mode: "feature", ProjectID: "p1", LineID: "one"},
		8: {Mode: "feature", ProjectID: "p1", LineID: "two"},
		9: {Mode: "feature", ProjectID: "p2", LineID: "three"},
	} {
		if err := rs.s.revlabLinkAnalysisTask(ctx, id, task, "launch-task", scope); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat := result.Add(time.Hour).Truncate(time.Second)
	fake.put(TaskDTO{ID: "7", Name: "ours", Status: "done", LastActivity: heartbeat.Unix()})
	fake.put(TaskDTO{ID: "8", Status: "paused"})
	fake.put(TaskDTO{ID: "9", Status: "running"})
	fake.put(TaskDTO{ID: "10", Status: "running", Description: "target_id: " + id + " project_id=p1 line_id=one"})
	out := revlabReadSummary(t, rs, id, query)
	if out.Question != "question one" || out.State != "reviewed" || out.Counts != (revlabAnalysisCounts{Reviewed: 1}) || len(out.Conclusions) != 1 || out.Conclusions[0].ID != "a" || !slices.Equal(out.ScopeNodeIDs, []string{"alpha"}) || !slices.Equal(out.Conclusions[0].NodeIDs, out.ScopeNodeIDs) {
		t.Fatalf("line isolation: %+v", out)
	}
	if len(out.Tasks) != 1 || out.Tasks[0].ID != "7" || out.Tasks[0].LastResultAt == nil || !out.Tasks[0].LastResultAt.Equal(result) || out.LastResultAt == nil || !out.LastResultAt.Equal(result) || out.LastActivityAt == nil || !out.LastActivityAt.Equal(heartbeat) {
		t.Fatalf("task scope or clock: %+v", out)
	}
	full := revlabReadSummary(t, rs, id, "project_id=p1&mode=full")
	if full.Counts != (revlabAnalysisCounts{Reviewed: 1, Todos: 1}) || len(full.Tasks) != 2 || !slices.Equal(full.ScopeNodeIDs, []string{"alpha", "beta"}) {
		t.Fatalf("project isolation: %+v", full)
	}
	if legacy := revlabReadSummary(t, rs, id, "mode=full"); legacy.Counts != (revlabAnalysisCounts{Conflicts: 1}) || len(legacy.Tasks) != 0 {
		t.Fatalf("legacy scope: %+v", legacy)
	}
	if specs, starts := fake.snapshot(); len(specs)+len(starts) != 0 {
		t.Fatal("GET dispatched work")
	}
}

func TestRevlabAnalysisSummaryUnknownAndTimes(t *testing.T) {
	rs, fake, id := revlabSummaryFixture(t)
	ctx := context.Background()
	if err := rs.s.revlabLinkTask(ctx, id, 17, "import"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ status, state string }{
		{"", "unknown"}, {"paused", "paused"}, {"blocked", "blocked"}, {"running", "running"}, {"failed", "failed"}, {"done", "unknown"}, {"created", "unknown"}, {"queued", "unknown"},
	} {
		if tc.status != "" {
			fake.put(TaskDTO{ID: "17", Status: tc.status, CreatedUnix: 111, LastActivity: 222, CompletedUnix: 333, LLMFailoverReason: "not a blocker"})
		}
		out := revlabReadSummary(t, rs, id, "mode=full")
		if out.State != tc.state || out.LastResultAt != nil || len(out.Tasks) != 1 || out.Tasks[0].Blocker != "" || out.Tasks[0].LastResultAt != nil {
			t.Fatalf("%q: %+v", tc.status, out)
		}
	}
	fake.put(TaskDTO{ID: "17", Status: "paused", Planning: &PlanningDTO{State: "paused", Reason: "manual pause"}})
	if out := revlabReadSummary(t, rs, id, ""); out.Tasks[0].Blocker != "manual pause" {
		t.Fatalf("missing pause reason: %+v", out)
	}
	fake.put(TaskDTO{ID: "17", Status: "done"})
	for _, e := range []revlabstore.ResearchEntryRecord{
		{ID: "a", Kind: "checkpoint", Title: "one", LedgerStatus: "reviewed", NodeID: "alpha"},
		{ID: "b", Kind: "fact", Title: "alpha", LedgerStatus: "reviewed", NodeID: "gone"},
		{ID: "c", Kind: "fact", Title: "old", LedgerStatus: "stale", NodeID: "alpha"},
	} {
		e.TargetID, e.LineID = id, "legacy"
		if _, err := rs.s.revlabSvc().store.UpsertResearchEntry(ctx, e); err != nil {
			t.Fatal(err)
		}
		out := revlabReadSummary(t, rs, id, "mode=full")
		if out.State != "partial" || len(out.Conclusions) != 1 || out.Counts.Reviewed != 1 || out.Tasks[0].LastResultAt != nil {
			t.Fatalf("checkpoint, stale or missing citation counted as complete: %+v", out)
		}
	}
}

func TestRevlabScopedTaskListMatchesSummary(t *testing.T) {
	rs, fake, id := revlabSummaryFixture(t)
	for n, p := range []string{"", "p1", "p2"} {
		if err := rs.s.revlabLinkAnalysisTask(context.Background(), id, int64(n+7), "launch-task", revlabAnalysisScope{Mode: "full", ProjectID: p}); err != nil {
			t.Fatal(err)
		}
	}
	fake.put(TaskDTO{ID: "7", Status: "created"})
	fake.put(TaskDTO{ID: "8", Status: "completed", Paused: true})
	fake.put(TaskDTO{ID: "9", Status: "running", Queued: true})
	fake.put(TaskDTO{ID: "10", Status: "running", Description: "target_id: " + id})
	base := "/api/revlab/targets/" + id + "/tasks?project_id="
	for p, want := range map[string]string{"": "7", "p1": "8", "p2": "9"} {
		body := revlabExpectStatus(t, rs, http.MethodGet, base+p, nil, http.StatusOK)
		var got struct {
			Project *string `json:"project_id"`
			Tasks   []struct {
				ID, Status     string
				Paused, Queued bool
			} `json:"tasks"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		summary := revlabReadSummary(t, rs, id, "mode=full&project_id="+p)
		if got.Project == nil || *got.Project != p || len(got.Tasks) != 1 || got.Tasks[0].ID != want || got.Tasks[0].Paused != (want == "8") || got.Tasks[0].Queued != (want == "9") || len(summary.Tasks) != 1 || summary.Tasks[0].ID != want {
			t.Fatalf("scope %q: %s %+v", p, body, summary.Tasks)
		}
		wantStatus := map[string]string{"7": "created", "8": "paused", "9": "queued"}[want]
		if got.Tasks[0].Status != wantStatus || summary.Tasks[0].Status != wantStatus {
			t.Fatalf("scope %q: wanted %q, got %s %+v", p, wantStatus, body, summary.Tasks)
		}
	}
	revlabExpectStatus(t, rs, http.MethodGet, base+"not-bound", nil, http.StatusForbidden)
	revlabExpectStatus(t, rs, http.MethodGet, base+"p1&project_id=p2", nil, http.StatusBadRequest)
}

func TestRevlabTaskDisplayParity(t *testing.T) {
	for _, tc := range []struct {
		older        TaskDTO
		badge, state string
	}{
		{TaskDTO{Status: "completed", Paused: true}, "paused", "paused"},
		{TaskDTO{Status: "running", Paused: true, Queued: true}, "paused", "paused"},
		{TaskDTO{Status: "done", Queued: true}, "queued", "unknown"},
		{TaskDTO{Status: "created"}, "created", "unknown"},
		{TaskDTO{Status: " Running "}, "running", "running"},
	} {
		newer := TaskDTO{Status: "done"}
		id, badge := revlabActiveTask([]revlabLinkedTask{{ID: "9", DTO: &newer}, {ID: "8", DTO: &tc.older}})
		summary := revlabAnalysisSummaryDTO{State: "reviewed", Tasks: []revlabAnalysisTask{{ID: "9", Status: "done"}, {ID: "8", Status: revlabTaskDisplayStatus(&tc.older)}}}
		summary.resolveState()
		if id != "8" || badge != tc.badge || summary.State != tc.state {
			t.Errorf("want #8 %s/%s, got #%s %s/%s", tc.badge, tc.state, id, badge, summary.State)
		}
	}
}

func TestRevlabResearchWriteScopeIsolation(t *testing.T) {
	rs, _, target := revlabSummaryFixture(t)
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: "p2", Name: "p2", Status: "archived"}); err != nil {
		t.Fatal(err)
	}
	for id, scope := range map[int64]revlabAnalysisScope{7: {Mode: "full"}, 8: {Mode: "feature", ProjectID: "p1", LineID: "one"}, 9: {Mode: "feature", ProjectID: "p1", LineID: "missing"}} {
		if err := rs.s.revlabLinkAnalysisTask(ctx, target, id, "launch-task", scope); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		task              int64
		project, wantLine string
		reject            bool
	}{
		{7, "", "legacy", false}, {7, "p1", "", true}, {8, "", "one", false}, {8, "p2", "", true}, {9, "", "", true},
	} {
		args := map[string]any{"target_id": target, "title": "Scope check", "line_title": "question legacy", "task_id": 123}
		if tt.project != "" {
			args["project_id"] = tt.project
		}
		out, failed := revlabCallToolWithCtx(t, agent.WithRunInfo(ctx, agent.RunInfo{TaskID: tt.task}), rs.s, "revlab_research_append", args)
		if failed != tt.reject {
			t.Fatalf("%+v returned %s", tt, out)
		}
		if failed {
			continue
		}
		var rec revlabstore.ResearchEntryRecord
		if json.Unmarshal([]byte(out), &rec) != nil || rec.TaskID != tt.task || rec.LineID != tt.wantLine {
			t.Fatalf("wrong owner: %+v %s", tt, out)
		}
	}
	lines, err := st.ListResearchLines(ctx, target)
	if err != nil || len(lines) != 4 {
		t.Fatalf("ghost lines: %v %v", len(lines), err)
	}
}

func TestRevlabAnalysisSummaryPendingChecks(t *testing.T) {
	rs, fake, id := revlabSummaryFixture(t)
	ctx := context.Background()
	if err := rs.s.revlabLinkAnalysisTask(ctx, id, 7, "launch-task", revlabAnalysisScope{Mode: "full"}); err != nil {
		t.Fatal(err)
	}
	fake.put(TaskDTO{ID: "7", Status: "created", LastActivity: 222})
	initial := revlabReadSummary(t, rs, id, "mode=full")
	if initial.PendingChecks == nil || len(initial.Tasks) != 1 || initial.Tasks[0].Mode != "full" || initial.Tasks[0].LineID != "" || initial.State == "not_started" || initial.LastResultAt != nil {
		t.Fatalf("activity without evidence: %+v", initial)
	}
	for key, title := range map[string]string{"check-a": "驱动加载", "check-b": "模拟器纯C加载"} {
		_, err := rs.s.revlabSvc().store.UpsertResearchEntry(ctx, revlabstore.ResearchEntryRecord{ID: key, TargetID: id, LineID: "legacy", Kind: "todo", Title: title, TaskID: 7})
		if err != nil {
			t.Fatal(err)
		}
	}
	out := revlabReadSummary(t, rs, id, "mode=full")
	if len(out.PendingChecks) != 2 || out.PendingChecks[0].ID == out.PendingChecks[1].ID || out.Counts.Todos != 2 || out.Counts.Reviewed != 0 || out.LastResultAt != nil || out.Tasks[0].LastResultAt != nil || len(out.Conclusions) != 0 {
		t.Fatalf("pending items must not count as evidence: %+v", out)
	}
	feature := revlabReadSummary(t, rs, id, "mode=feature&line_id=legacy")
	if len(feature.Tasks) != 0 || len(feature.PendingChecks) != 2 {
		t.Fatalf("unbound task attached to line: %+v", feature)
	}
	project := revlabReadSummary(t, rs, id, "mode=full&project_id=p1")
	if len(project.Tasks) != 0 || len(project.PendingChecks) != 0 {
		t.Fatalf("project scope leaked: %+v", project)
	}
}

func TestRevlabAnalysisLaunchModes(t *testing.T) {
	rs, fake, id := revlabSummaryFixture(t)
	path := "/api/revlab/targets/" + id + "/launch-task"
	for _, req := range []map[string]string{
		{"unknown": "field"}, {"analysis_mode": "bad"}, {"analysis_mode": "feature", "goal": "specific question"},
		{"analysis_mode": "feature", "research_line_id": "one", "project_id": "p1", "goal": " [targetless] "},
		{"analysis_mode": "feature", "research_line_id": "one", "project_id": "p1", "description": "not a goal"},
		{"analysis_mode": "full", "research_line_id": "one"},
	} {
		revlabExpectStatus(t, rs, "POST", path, req, 400)
	}
	revlabExpectStatus(t, rs, "POST", path, map[string]string{"analysis_mode": "feature", "research_line_id": "two", "project_id": "p2", "goal": "specific question"}, 404)
	revlabExpectStatus(t, rs, "POST", path, map[string]string{"project_id": "unbound"}, 403)
	if specs, starts := fake.snapshot(); len(specs)+len(starts) != 0 {
		t.Fatal("invalid request reached backend")
	}
	revlabExpectStatus(t, rs, "POST", path, map[string]string{"analysis_mode": "feature", "project_id": "p1", "research_line_id": "one", "goal": "specific question"}, 201)
	revlabExpectStatus(t, rs, "POST", path, map[string]string{"analysis_mode": "full", "project_id": "p1"}, 201)
	revlabExpectStatus(t, rs, "POST", path, map[string]string{"name": "legacy"}, 201)
	specs, starts := fake.snapshot()
	if len(specs) != 3 || len(starts) != 3 || !strings.Contains(specs[0].Goal, "specific question") || !strings.Contains(specs[0].Description, `line_id="one"`) || !strings.Contains(specs[1].Description, "全样本") || specs[2].Name != "legacy" {
		t.Fatalf("unexpected mock specs: %+v", specs)
	}
	for _, spec := range specs {
		for _, part := range []string{"已证实实现", "引用", "尚缺证据", "当前阻塞", "停止重复"} {
			if !strings.Contains(spec.Description, part) {
				t.Errorf("missing delivery requirement: %s", part)
			}
		}
	}
	out := revlabReadSummary(t, rs, id, "project_id=p1&mode=feature&line_id=one")
	if out.State != "running" || len(out.Tasks) != 1 || out.Tasks[0].ID != starts[0] || out.LastResultAt != nil {
		t.Fatalf("launch attribution: %+v", out)
	}
}
