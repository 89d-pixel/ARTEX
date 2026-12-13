package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

// TestRevlabX1StrictProjectIDResearchAndPerProjectGoal verifies:
//   - P0-01: Empty project_id writes NEVER mutate/delete business-project research lines or entries,
//     and unscoped /research/import ignores stray JSON project_id (query project_id is authoritative).
//   - P0-04 / P1-05: Per-project research_goal isolation across GET /research, PUT /research/goal,
//     GET /targets/{id}, and GET /targets.
func TestRevlabX1StrictProjectIDResearchAndPerProjectGoal(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "shared-x1.apk", []byte("PK\x03\x04shared-x1"))
	st := rs.s.revlabSvc().store
	ctx := context.Background()

	for _, pid := range []string{"proj-a", "proj-b"} {
		if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{
			ID: pid, Name: pid, Status: "active",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{
			ProjectID: pid, TargetID: tgt.ID,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Create a line + entry inside proj-a.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/lines?project_id=proj-a", map[string]any{
		"title": "ProjA Private Line",
	})
	if code != http.StatusCreated {
		t.Fatalf("create proj-a line = %d: %s", code, body)
	}
	var lineA revlabResearchLineDTO
	if err := json.Unmarshal(body, &lineA); err != nil {
		t.Fatal(err)
	}

	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/lines/"+lineA.ID+"/entries?project_id=proj-a", map[string]any{
		"kind":  "fact",
		"title": "ProjA Private Fact",
	})
	if code != http.StatusCreated {
		t.Fatalf("create proj-a entry = %d: %s", code, body)
	}
	var entryA revlabstore.ResearchEntryRecord
	if err := json.Unmarshal(body, &entryA); err != nil {
		t.Fatal(err)
	}

	// P0-01: Unscoped (empty project_id) writes against proj-a line/entry MUST all return 404!
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPatch, "/api/revlab/targets/" + tgt.ID + "/research/lines/" + lineA.ID, map[string]any{"title": "Hijacked"}},
		{http.MethodDelete, "/api/revlab/targets/" + tgt.ID + "/research/lines/" + lineA.ID, nil},
		{http.MethodPost, "/api/revlab/targets/" + tgt.ID + "/research/lines/" + lineA.ID + "/entries", map[string]any{"title": "Injected"}},
		{http.MethodPatch, "/api/revlab/targets/" + tgt.ID + "/research/entries/" + entryA.ID, map[string]any{"title": "Hijacked Entry"}},
		{http.MethodDelete, "/api/revlab/targets/" + tgt.ID + "/research/entries/" + entryA.ID, nil},
	} {
		c, b := rs.do(t, tc.method, tc.path, tc.body)
		if c != http.StatusNotFound {
			t.Fatalf("unscoped %s %s against proj-a record = %d (%s), want 404", tc.method, tc.path, c, b)
		}
	}

	// P0-01: Unscoped /research/import with a stray project_id="proj-a" in JSON payload
	// must import into unscoped ("") rather than silently mutating proj-a!
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/import", map[string]any{
		"project_id": "proj-a",
		"lines":      []map[string]any{{"title": "Unscoped Imported Line"}},
	})
	if code != http.StatusCreated {
		t.Fatalf("unscoped import with stray body project_id = %d: %s", code, body)
	}
	var impResp struct {
		Workspace revlabResearchWorkspaceDTO `json:"workspace"`
	}
	if err := json.Unmarshal(body, &impResp); err != nil {
		t.Fatal(err)
	}
	if len(impResp.Workspace.Lines) != 1 || impResp.Workspace.Lines[0].ProjectID != "" {
		t.Fatalf("unscoped import must persist with empty project_id, got %+v", impResp.Workspace.Lines)
	}
	// Verify proj-a still has ONLY its 1 original line (not the unscoped import).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/research?project_id=proj-a", nil)
	if code != http.StatusOK {
		t.Fatalf("GET proj-a research = %d: %s", code, body)
	}
	var wsA revlabResearchWorkspaceDTO
	_ = json.Unmarshal(body, &wsA)
	if len(wsA.Lines) != 1 || wsA.Lines[0].ID != lineA.ID || len(wsA.Lines[0].Entries) != 1 {
		t.Fatalf("proj-a research mutated unexpectedly: %+v", wsA)
	}

	// P0-04 / P1-05: Per-project research_goal isolation.
	for _, tc := range []struct {
		query string
		goal  string
	}{
		{"", "Unscoped Target Goal"},
		{"?project_id=proj-a", "Project A Goal"},
		{"?project_id=proj-b", "Project B Goal"},
	} {
		c, b := rs.do(t, http.MethodPut, "/api/revlab/targets/"+tgt.ID+"/research/goal"+tc.query, map[string]any{"goal": tc.goal})
		if c != http.StatusOK {
			t.Fatalf("PUT goal%s = %d: %s", tc.query, c, b)
		}
	}

	// Verify GET /research and GET /targets/{id} return each scope's exact goal without cross-overwrite.
	for _, tc := range []struct {
		query string
		want  string
	}{
		{"", "Unscoped Target Goal"},
		{"?project_id=proj-a", "Project A Goal"},
		{"?project_id=proj-b", "Project B Goal"},
	} {
		c, b := rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/research"+tc.query, nil)
		if c != http.StatusOK {
			t.Fatalf("GET research%s = %d: %s", tc.query, c, b)
		}
		var ws revlabResearchWorkspaceDTO
		_ = json.Unmarshal(b, &ws)
		if ws.ResearchGoal != tc.want {
			t.Fatalf("GET research%s goal = %q, want %q", tc.query, ws.ResearchGoal, tc.want)
		}

		c, b = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+tc.query, nil)
		if c != http.StatusOK {
			t.Fatalf("GET target%s = %d: %s", tc.query, c, b)
		}
		dto := revlabDecode(t, b)
		if got, _ := dto["research_goal"].(string); got != tc.want {
			t.Fatalf("GET /targets/{id}%s research_goal = %q, want %q", tc.query, got, tc.want)
		}
	}
}

// TestRevlabX1TopicFacetProtectionSummaryAndEmptyTaskGuard verifies:
//   - P0-05: Filtering /topic by protection_category narrows nodes/edges while
//     keeping all 7 facet badges in protection_summary at the active task scope.
//   - P2-02: Empty task/intent scope never leaks target-level IsPacked/ObfuscationTags/StaticIndicators
//     into protection_summary, and category-filtered empty results never set unattributed_legacy=true.
func TestRevlabX1TopicFacetProtectionSummaryAndEmptyTaskGuard(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "prot-x1.so", revlabTestELF(t))
	st := rs.s.revlabSvc().store
	ctx := context.Background()

	// Mark target as packed/obfuscated at target level.
	rec, ok, err := st.GetTargetByID(ctx, tgt.ID)
	if err != nil || !ok {
		t.Fatalf("GetTargetByID: ok=%v err=%v", ok, err)
	}
	rec.IsPacked = true
	rec.IsObfuscated = true
	rec.ObfuscationTags = []string{"ollvm-cff"}
	if rec.Meta == nil {
		rec.Meta = map[string]any{}
	}
	rec.Meta["static_indicators"] = []string{"packer:upx"}
	if err := st.UpsertTarget(ctx, rec); err != nil {
		t.Fatal(err)
	}

	// Task 10 has both anti_debug and string_encryption nodes.
	g := callgraph.New(tgt.ID)
	g.Merge([]callgraph.Node{
		{ID: "native:libsec.so!ptrace_guard", Name: "ptrace_guard", Lang: callgraph.LangNative, SourceTaskID: 10, Meta: map[string]any{"layer": "native", "source": "static_extract"}},
		{ID: "native:libsec.so!decrypt_string_pool", Name: "decrypt_string_pool", Lang: callgraph.LangNative, SourceTaskID: 10, Meta: map[string]any{"layer": "native", "source": "static_extract"}},
		{ID: "native:libsec.so!legacy_plain", Name: "legacy_plain", Lang: callgraph.LangNative},
	}, nil)
	if err := st.SaveCallGraph(ctx, tgt.ID, g); err != nil {
		t.Fatal(err)
	}

	// 1. Filter by task_id=10 & protection_category=anti_debug:
	//    nodes should narrow to anti_debug ONLY, while protection_summary retains
	//    BOTH anti_debug AND string_encryption from task 10's full scope!
	code, body := rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=protection-map&task_id=10&protection_category=anti_debug", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /topic filtered = %d: %s", code, body)
	}
	var resp revlabTopicProjectionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Nodes) != 1 || resp.Nodes[0].ID != "native:libsec.so!ptrace_guard" {
		t.Fatalf("expected only ptrace_guard node after anti_debug filter, got %+v", resp.Nodes)
	}
	dimByCat := map[string]callgraph.ProtectionDimension{}
	for _, d := range resp.ProtectionSummary.Dimensions {
		dimByCat[d.Category] = d
	}
	if dimByCat[callgraph.ProtAntiDebug].Status != callgraph.ProtectionStatusDetected ||
		dimByCat[callgraph.ProtStringEncryption].Status != callgraph.ProtectionStatusDetected {
		t.Fatalf("scope-level protection_summary lost sibling facet counts: anti_debug=%+v string_enc=%+v",
			dimByCat[callgraph.ProtAntiDebug], dimByCat[callgraph.ProtStringEncryption])
	}

	// 2. Category filter with 0 matches must NOT set unattributed_legacy=true (even though legacy_plain exists).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=protection-map&task_id=10&protection_category=risk_reporting", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /topic empty category = %d: %s", code, body)
	}
	var emptyCatResp revlabTopicProjectionResponse
	if err := json.Unmarshal(body, &emptyCatResp); err != nil {
		t.Fatal(err)
	}
	if len(emptyCatResp.Nodes) != 0 || emptyCatResp.TaskScope == nil || emptyCatResp.TaskScope.UnattributedLegacy {
		t.Fatalf("empty category filter must not set unattributed_legacy=true: nodes=%d scope=%+v", len(emptyCatResp.Nodes), emptyCatResp.TaskScope)
	}

	// 3. Empty task_id=9999 must NEVER inherit target-level packed/obfuscated/indicators in protection_summary!
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=protection-map&task_id=9999", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /topic empty task = %d: %s", code, body)
	}
	var emptyTaskResp revlabTopicProjectionResponse
	if err := json.Unmarshal(body, &emptyTaskResp); err != nil {
		t.Fatal(err)
	}
	if len(emptyTaskResp.Nodes) != 0 {
		t.Fatalf("expected 0 nodes for task 9999, got %d", len(emptyTaskResp.Nodes))
	}
	if emptyTaskResp.ProtectionSummary.DetectedCount != 0 || emptyTaskResp.ProtectionSummary.SuspectedCount != 0 {
		t.Fatalf("empty task leaked target-level protection detections: %+v", emptyTaskResp.ProtectionSummary)
	}
}

// TestRevlabX1VerificationConcurrentCASAndReadOnlyReject verifies P1-01:
//   - Concurrent /approve: exactly 1 gets 200, rest get 409 Conflict.
//   - Reject is allowed even after policy is downgraded to read_only (approve is 403).
//   - Concurrent /run: exactly 1 claims running and succeeds (200), rest get 409 Conflict.
func TestRevlabX1VerificationConcurrentCASAndReadOnlyReject(t *testing.T) {
	// Slow mock hostd for emulate_boundary so multiple concurrent /run calls overlap in-flight.
	emulEntered := make(chan struct{}, 1)
	emulRelease := make(chan struct{})
	var hostdCalls atomic.Int32
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/emulate/boundary" {
			hostdCalls.Add(1)
			select {
			case emulEntered <- struct{}{}:
			default:
			}
			<-emulRelease
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"crash_detected":false}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, "")
	const tid = "tgt-x1-cas"
	seedWorkbenchTarget(t, rs, tid)
	if err := rs.s.revlabSvc().store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID: "emul-h", Endpoint: mockHostd.URL, Online: true, LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Enable authorized_test with approval gate.
	code, _ := rs.do(t, http.MethodPut, "/api/revlab/targets/"+tid+"/policy", map[string]any{
		"auth_mode": "authorized_test", "require_approval": true,
	})
	if code != http.StatusOK {
		t.Fatalf("put policy = %d", code)
	}

	// 1. Concurrent double-approve -> exactly 1 gets 200, all others get 409.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications", map[string]any{
		"title": "Concurrent approve test", "test_kind": "controlled_arg_test",
	})
	if code != http.StatusCreated {
		t.Fatalf("create plan = %d: %s", code, body)
	}
	var p1 revlabstore.VerificationPlan
	_ = json.Unmarshal(body, &p1)

	const workers = 6
	var okCnt, conflictCnt atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+p1.ID+"/approve", map[string]any{
				"decision": "approve",
			})
			switch c {
			case http.StatusOK:
				okCnt.Add(1)
			case http.StatusConflict:
				conflictCnt.Add(1)
			default:
				t.Errorf("unexpected approve status %d", c)
			}
		}()
	}
	wg.Wait()
	if okCnt.Load() != 1 || conflictCnt.Load() != workers-1 {
		t.Fatalf("double-approve CAS mismatch: ok=%d conflict=%d", okCnt.Load(), conflictCnt.Load())
	}

	// 2. Reject is ALLOWED even after policy switched back to read_only (approve is 403).
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications", map[string]any{
		"title": "Readonly reject test", "test_kind": "controlled_arg_test",
	})
	if code != http.StatusCreated {
		t.Fatalf("create plan2 = %d: %s", code, body)
	}
	var p2 revlabstore.VerificationPlan
	_ = json.Unmarshal(body, &p2)

	code, _ = rs.do(t, http.MethodPut, "/api/revlab/targets/"+tid+"/policy", map[string]any{
		"auth_mode": "read_only", "require_approval": true,
	})
	if code != http.StatusOK {
		t.Fatalf("downgrade policy = %d", code)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+p2.ID+"/approve", map[string]any{
		"decision": "approve",
	})
	if code != http.StatusForbidden {
		t.Fatalf("approve in read_only = %d (%s), want 403", code, body)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+p2.ID+"/approve", map[string]any{
		"decision": "reject", "approval_note": "Policy downgraded to read_only",
	})
	if code != http.StatusOK {
		t.Fatalf("reject in read_only = %d (%s), want 200", code, body)
	}
	var rejectedPlan revlabstore.VerificationPlan
	_ = json.Unmarshal(body, &rejectedPlan)
	if rejectedPlan.Status != "rejected" {
		t.Fatalf("expected status=rejected, got %q", rejectedPlan.Status)
	}

	// 3. Concurrent double-execute on emulate_boundary -> exactly 1 runs hostd & returns 200, others get 409!
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications", map[string]any{
		"title": "Concurrent run test", "test_kind": "emulate_boundary",
	})
	if code != http.StatusCreated {
		t.Fatalf("create emul plan = %d: %s", code, body)
	}
	var p3 revlabstore.VerificationPlan
	_ = json.Unmarshal(body, &p3)

	var runOK, runConflict atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+p3.ID+"/run", map[string]any{
				"host_id": "emul-h", "code_hex": "d65f03c0",
			})
			switch c {
			case http.StatusOK:
				runOK.Add(1)
			case http.StatusConflict:
				runConflict.Add(1)
			default:
				t.Errorf("unexpected concurrent run status %d", c)
			}
		}()
	}
	select {
	case <-emulEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for winner to enter hostd emulation")
	}
	// Let the competing requests hit the running CAS check while the winner is in-flight.
	time.Sleep(40 * time.Millisecond)
	close(emulRelease)
	wg.Wait()
	if runOK.Load() != 1 || runConflict.Load() != workers-1 || hostdCalls.Load() != 1 {
		t.Fatalf("concurrent run CAS mismatch: ok=%d conflict=%d hostdCalls=%d", runOK.Load(), runConflict.Load(), hostdCalls.Load())
	}
}

// TestRevlabX1StaticCacheHelperTimelineFromSeqSearchAndDuration verifies:
//   - P1-03 / P2-03: shared revlabIsStaticAnalysisCached, accurate static_cached/has_graph/already_analyzed,
//     and static_analyzed_task_ids in target.Meta.
//   - P1-2: GET /timeline?from_seq=1&limit=60 retrieves seq 1..60 when > 1000 events exist,
//     and /search filters timeline events whose line_id belongs to another business project.
//   - P2-01: dynamic-trace rejects duration_sec < 3 or > 60 with 400 on server before calling hostd.
func TestRevlabX1StaticCacheHelperTimelineFromSeqSearchAndDuration(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "x1-cache.so", revlabTestELF(t))
	st := rs.s.revlabSvc().store
	ctx := context.Background()

	// 1. Before analyze_static: summary reports already_analyzed=false, static_cached=false, has_graph=false.
	out, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_callgraph_summary", map[string]any{"target_id": tgt.ID})
	if failed {
		t.Fatalf("summary before static failed: %s", out)
	}
	var sum0 map[string]any
	_ = json.Unmarshal([]byte(out), &sum0)
	if sum0["already_analyzed"] != false || sum0["static_cached"] != false || sum0["has_graph"] != false || sum0["cached"] != false {
		t.Fatalf("expected all false before static analysis, got %s", out)
	}

	// Upsert 1 manual AI node without running analyze_static -> has_graph=true, static_cached=false!
	if _, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_callgraph_upsert", map[string]any{
		"target_id": tgt.ID,
		"task_id":   15,
		"nodes":     []map[string]any{{"id": "native:manual_fn", "symbol": "manual_fn", "language": "native"}},
	}); failed {
		t.Fatal("manual upsert failed")
	}
	out, failed = revlabCallToolWithCtx(t, ctx, rs.s, "revlab_callgraph_summary", map[string]any{"target_id": tgt.ID})
	if failed {
		t.Fatalf("summary after manual upsert failed: %s", out)
	}
	var sumManual map[string]any
	_ = json.Unmarshal([]byte(out), &sumManual)
	if sumManual["has_graph"] != true || sumManual["static_cached"] != false || sumManual["already_analyzed"] != false {
		t.Fatalf("manual upsert must set has_graph=true, static_cached=false, already_analyzed=false: %s", out)
	}

	// Run analyze_static with task_id=42 -> records static_analyzed_task_ids=[42] and flips static_cached=true!
	if outA, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_callgraph_analyze_static", map[string]any{
		"target_id": tgt.ID, "task_id": 42,
	}); failed {
		t.Fatalf("analyze_static failed: %s", outA)
	}
	freshTarget, ok, err := st.GetTargetByID(ctx, tgt.ID)
	if err != nil || !ok {
		t.Fatalf("GetTargetByID: %v", err)
	}
	taskIDs := revlabMetaInt64Slice(freshTarget.Meta, "static_analyzed_task_ids")
	if len(taskIDs) != 1 || taskIDs[0] != 42 {
		t.Fatalf("expected static_analyzed_task_ids=[42], got %v", taskIDs)
	}
	out, failed = revlabCallToolWithCtx(t, ctx, rs.s, "revlab_callgraph_summary", map[string]any{"target_id": tgt.ID})
	if failed {
		t.Fatalf("summary after static failed: %s", out)
	}
	var sumStatic map[string]any
	_ = json.Unmarshal([]byte(out), &sumStatic)
	if sumStatic["has_graph"] != true || sumStatic["static_cached"] != true || sumStatic["already_analyzed"] != true {
		t.Fatalf("after static analysis expected all true, got %s", out)
	}

	// 2. P1-2: Timeline ?from_seq=1&limit=60 with > 1000 events + timeline search line_id project filter.
	for _, pid := range []string{"proj-a", "proj-b"} {
		if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: pid, Name: pid, Status: "active"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: pid, TargetID: tgt.ID}); err != nil {
			t.Fatal(err)
		}
	}
	lineA, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{
		ID: "rline-proj-a", TargetID: tgt.ID, ProjectID: "proj-a", Title: "Line A",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed an event carrying proj-a's line_id in payload (and another in ev.LineID).
	if _, err := st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, Kind: "note", Title: "ProjATopLineSecret", LineID: lineA.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, Kind: "note", Title: "ProjAPayloadLineSecret", Payload: map[string]any{"line_id": lineA.ID},
	}); err != nil {
		t.Fatal(err)
	}
	// Seed > 1050 more events so total > 1050.
	for i := 0; i < 1060; i++ {
		if _, err := st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
			TargetID: tgt.ID, Kind: "tick", Title: "tick",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// GET /timeline?from_seq=1&limit=60 -> returns seq 1..60 even though latest_seq > 1060!
	code, body := rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/timeline?from_seq=1&limit=60", nil)
	if code != http.StatusOK {
		t.Fatalf("GET timeline from_seq=1 = %d: %s", code, body)
	}
	var tlResp struct {
		Events    []revlabstore.TimelineEvent `json:"events"`
		LatestSeq int64                       `json:"latest_seq"`
	}
	if err := json.Unmarshal(body, &tlResp); err != nil {
		t.Fatal(err)
	}
	if len(tlResp.Events) != 60 || tlResp.Events[0].Seq != 1 || tlResp.Events[59].Seq != 60 || tlResp.LatestSeq < 1060 {
		t.Fatalf("from_seq=1&limit=60 mismatch: len=%d first=%d last=%d latest=%d",
			len(tlResp.Events), tlResp.Events[0].Seq, tlResp.Events[len(tlResp.Events)-1].Seq, tlResp.LatestSeq)
	}
	// Invalid from_seq=0 -> 400.
	code, _ = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/timeline?from_seq=0", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("from_seq=0 = %d, want 400", code)
	}
	// Default (no from_seq/since_seq) returns latest tail.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/timeline?limit=10", nil)
	if code != http.StatusOK {
		t.Fatalf("GET latest timeline = %d: %s", code, body)
	}
	var tailResp struct {
		Events    []revlabstore.TimelineEvent `json:"events"`
		LatestSeq int64                       `json:"latest_seq"`
	}
	_ = json.Unmarshal(body, &tailResp)
	if len(tailResp.Events) != 10 || tailResp.Events[9].Seq != tailResp.LatestSeq {
		t.Fatalf("latest tail mismatch: len=%d last=%d latest=%d", len(tailResp.Events), tailResp.Events[len(tailResp.Events)-1].Seq, tailResp.LatestSeq)
	}

	// Timeline search project isolation: proj-b and unscoped must NOT see proj-a line events; proj-a MUST see both!
	for _, query := range []string{"ProjATopLineSecret", "ProjAPayloadLineSecret"} {
		for _, tc := range []struct {
			label    string
			url      string
			wantHits int
		}{
			{"proj-b", "/api/revlab/targets/" + tgt.ID + "/search?scope=evidence&q=" + query + "&project_id=proj-b", 0},
			{"unscoped", "/api/revlab/targets/" + tgt.ID + "/search?scope=evidence&q=" + query, 0},
			{"proj-a", "/api/revlab/targets/" + tgt.ID + "/search?scope=evidence&q=" + query + "&project_id=proj-a", 1},
		} {
			code, body = rs.do(t, http.MethodGet, tc.url, nil)
			if code != http.StatusOK {
				t.Fatalf("%s search for %s: code=%d body=%s", tc.label, query, code, body)
			}
			var sr struct {
				Total   int                  `json:"total"`
				Results []revlabSearchResult `json:"results"`
			}
			if err := json.Unmarshal(body, &sr); err != nil {
				t.Fatal(err)
			}
			if sr.Total != tc.wantHits || len(sr.Results) != tc.wantHits {
				t.Fatalf("%s search for %s: got total=%d len=%d, want %d (body=%s)", tc.label, query, sr.Total, len(sr.Results), tc.wantHits, body)
			}
		}
	}

	// 3. P2-01: Server rejects duration_sec < 3 or > 60 with 400 before calling hostd.
	for _, badDur := range []int{-1, 1, 2, 61} {
		code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/dynamic-trace", map[string]any{
			"duration_sec": badDur,
		})
		if code != http.StatusBadRequest {
			t.Fatalf("dynamic-trace duration_sec=%d = %d (%s), want 400", badDur, code, body)
		}
	}
}
