package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	revlabstream "github.com/Autumn-27/artex/revlab/stream"
	actool "github.com/Autumn-27/norma/tool"
)

func revlabCallToolWithCtx(t *testing.T, ctx context.Context, s *Server, name string, args any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	for _, tl := range s.revlabAgentTools() {
		if tl.Name() == name {
			res, err := tl.Call(ctx, raw, nil)
			if err != nil {
				t.Fatalf("tool %s returned Go error: %v", name, err)
			}
			var sb strings.Builder
			for _, c := range res.Content {
				sb.WriteString(c.Text)
			}
			return sb.String(), res.IsError
		}
	}
	t.Fatalf("revlab tool %q not registered", name)
	return "", true
}

// 1. Task-scoped subgraph API, unattributed_legacy, total vs returned stats,
// and /targets/{id}/tasks subgraph counts.
func TestRevlabV3TaskScopedSubgraphAndStats(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "scoped.so", revlabTestELF(t))

	// Upsert nodes attributed to Task 42 / Intent 7 via RunInfoFrom(ctx).
	ctx42 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42, IntentID: 7})
	out, failed := revlabCallToolWithCtx(t, ctx42, rs.s, "revlab_callgraph_upsert", map[string]any{
		"target_id": tgt.ID,
		"nodes": []map[string]any{
			{"id": "native:libcore.so!init_antidebug", "symbol": "init_antidebug", "language": "native", "layer": "sink", "behavior": "anti_debug"},
			{"id": "java:com.demo.Auth.login", "symbol": "login", "language": "java", "layer": "entry", "is_entry": true},
		},
		"edges": []map[string]any{
			{"source": "java:com.demo.Auth.login", "target": "native:libcore.so!init_antidebug", "kind": "jni"},
		},
		"flows": []map[string]any{
			{"id": "flow-42", "title": "Task 42 Auth Flow", "entry_node_id": "java:com.demo.Auth.login", "node_ids": []string{"java:com.demo.Auth.login", "native:libcore.so!init_antidebug"}},
		},
	})
	if failed {
		t.Fatalf("upsert task 42 failed: %s", out)
	}

	// Upsert a node attributed to Task 99 using string task_id ("99").
	out, failed = revlabCallToolWithCtx(t, context.Background(), rs.s, "revlab_callgraph_upsert", map[string]any{
		"target_id": tgt.ID,
		"task_id":   "99",
		"nodes": []map[string]any{
			{"id": "java:com.demo.Pay.pay", "symbol": "pay", "language": "java", "layer": "app"},
		},
	})
	if failed {
		t.Fatalf("upsert task 99 failed: %s", out)
	}

	// Query full graph with limit=1 -> total_nodes=3, returned_nodes=1.
	code, body := rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"?limit=1", nil)
	if code != http.StatusOK {
		t.Fatalf("GET callgraph limit=1: %d %s", code, body)
	}
	var fullView revlabCallGraphView
	if err := json.Unmarshal(body, &fullView); err != nil {
		t.Fatal(err)
	}
	if fullView.Stats["total_nodes"] != float64(3) || fullView.Stats["returned_nodes"] != float64(1) || !fullView.Truncated {
		t.Fatalf("expected total_nodes=3 returned_nodes=1 truncated=true, got stats=%v truncated=%v", fullView.Stats, fullView.Truncated)
	}

	// Query task_id=42 -> strictly returns 2 nodes, 1 edge, 1 flow.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"?task_id=42", nil)
	if code != http.StatusOK {
		t.Fatalf("GET callgraph task_id=42: %d %s", code, body)
	}
	var view42 revlabCallGraphView
	if err := json.Unmarshal(body, &view42); err != nil {
		t.Fatal(err)
	}
	if len(view42.Nodes) != 2 || len(view42.Edges) != 1 || len(view42.Flows) != 1 {
		t.Fatalf("task 42 view mismatch: nodes=%d edges=%d flows=%d", len(view42.Nodes), len(view42.Edges), len(view42.Flows))
	}
	if view42.TaskScope == nil || view42.TaskScope.UnattributedLegacy || view42.TaskScope.MatchedNodes != 2 || view42.TaskScope.TotalTargetNodes != 3 {
		t.Fatalf("unexpected task_scope for task 42: %+v", view42.TaskScope)
	}

	// Query unknown task_id=777 when ALL target nodes are attributed to other tasks (42, 99):
	// must return 0 nodes AND unattributed_legacy=false (P2-02: no unattributed nodes exist!).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"?task_id=777", nil)
	if code != http.StatusOK {
		t.Fatalf("GET callgraph task_id=777 (all attributed): %d %s", code, body)
	}
	var viewNoMatch revlabCallGraphView
	if err := json.Unmarshal(body, &viewNoMatch); err != nil {
		t.Fatal(err)
	}
	if len(viewNoMatch.Nodes) != 0 || viewNoMatch.TaskScope == nil || viewNoMatch.TaskScope.UnattributedLegacy || viewNoMatch.TaskScope.TotalTargetNodes != 3 {
		t.Fatalf("expected unattributed_legacy=false when all 3 nodes belong to other tasks, got nodes=%d scope=%+v", len(viewNoMatch.Nodes), viewNoMatch.TaskScope)
	}

	// Now seed one unattributed legacy node (no task_id) and verify task_id=777 sets unattributed_legacy=true!
	legacyG := callgraph.New(tgt.ID)
	legacyG.MergeStatic([]callgraph.Node{{ID: "native:legacy_unattributed", Name: "legacy_unattributed", Lang: callgraph.LangNative}}, nil)
	if err := rs.s.revlabSvc().store.SaveCallGraph(context.Background(), tgt.ID, legacyG); err != nil {
		t.Fatal(err)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"?task_id=777", nil)
	if code != http.StatusOK {
		t.Fatalf("GET callgraph task_id=777 (with legacy node): %d %s", code, body)
	}
	var viewLegacy revlabCallGraphView
	if err := json.Unmarshal(body, &viewLegacy); err != nil {
		t.Fatal(err)
	}
	if len(viewLegacy.Nodes) != 0 || viewLegacy.TaskScope == nil || !viewLegacy.TaskScope.UnattributedLegacy || viewLegacy.TaskScope.TotalTargetNodes != 4 {
		t.Fatalf("expected unattributed_legacy=true with 0 nodes when legacy node exists, got nodes=%d scope=%+v", len(viewLegacy.Nodes), viewLegacy.TaskScope)
	}

	// Link task 42 to target and verify GET /api/revlab/targets/{id}/tasks attaches subgraph counts.
	if err := rs.s.revlabLinkTask(context.Background(), tgt.ID, 42, "launch-task"); err != nil {
		t.Fatal(err)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/tasks", nil)
	if code != http.StatusOK {
		t.Fatalf("GET target tasks: %d %s", code, body)
	}
	var tasksResp struct {
		Tasks []map[string]any `json:"tasks"`
	}
	if err := json.Unmarshal(body, &tasksResp); err != nil {
		t.Fatal(err)
	}
	if len(tasksResp.Tasks) != 1 || tasksResp.Tasks[0]["subgraph_node_count"] != float64(2) || tasksResp.Tasks[0]["subgraph_edge_count"] != float64(1) {
		t.Fatalf("expected task 42 subgraph counts (2, 1), got %+v", tasksResp.Tasks)
	}
}

// 2. /topic protection_summary (7 categories) + static cache short-circuit +
// revlab_callgraph_summary + revlab_struct_upsert / revlab_structs_query.
func TestRevlabV3TopicProtectionSummaryStaticCacheAndStructTools(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "packed.so", revlabTestELF(t))

	// First analyze-static parses disk and emits 1 static_analysis timeline event.
	out1, failed := revlabCallToolWithCtx(t, context.Background(), rs.s, "revlab_callgraph_analyze_static", map[string]any{
		"target_id": tgt.ID,
		"task_id":   "12",
	})
	if failed {
		t.Fatalf("first analyze_static failed: %s", out1)
	}
	var sum1 map[string]any
	if err := json.Unmarshal([]byte(out1), &sum1); err != nil {
		t.Fatal(err)
	}
	if sum1["cached"] == true || sum1["already_analyzed"] == true {
		t.Fatalf("first analyze_static should not be cached: %s", out1)
	}
	evBefore, err := rs.s.revlabSvc().store.ListTimelineEvents(context.Background(), tgt.ID, 0, "static_analysis", 20)
	if err != nil || len(evBefore) != 1 {
		t.Fatalf("expected 1 static_analysis event, got %d err=%v", len(evBefore), err)
	}

	// Second analyze-static (same SHA256, non-empty graph) short-circuits from cache and does NOT spam timeline!
	out2, failed := revlabCallToolWithCtx(t, context.Background(), rs.s, "revlab_callgraph_analyze_static", map[string]any{
		"target_id": tgt.ID,
	})
	if failed {
		t.Fatalf("second analyze_static failed: %s", out2)
	}
	var sum2 map[string]any
	if err := json.Unmarshal([]byte(out2), &sum2); err != nil {
		t.Fatal(err)
	}
	if sum2["cached"] != true || sum2["already_analyzed"] != true {
		t.Fatalf("second analyze_static expected cached=true & already_analyzed=true, got %s", out2)
	}
	evAfter, err := rs.s.revlabSvc().store.ListTimelineEvents(context.Background(), tgt.ID, 0, "static_analysis", 20)
	if err != nil || len(evAfter) != 1 {
		t.Fatalf("cached analyze_static must not emit extra timeline events: got %d", len(evAfter))
	}

	// Read-only revlab_callgraph_summary returns protection_summary & already_analyzed=true.
	sumOut, failed := revlabCallToolWithCtx(t, context.Background(), rs.s, "revlab_callgraph_summary", map[string]any{
		"target_id": tgt.ID,
	})
	if failed {
		t.Fatalf("revlab_callgraph_summary failed: %s", sumOut)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(sumOut), &summary); err != nil {
		t.Fatal(err)
	}
	if summary["already_analyzed"] != true || summary["protection_summary"] == nil {
		t.Fatalf("unexpected revlab_callgraph_summary: %s", sumOut)
	}

	// GET /api/revlab/callgraph/{targetId}/topic returns 7-category protection_summary.
	code, body := rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=protection-map", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /topic: %d %s", code, body)
	}
	var topicResp struct {
		ProtectionSummary *callgraph.ProtectionPostureSummary `json:"protection_summary"`
	}
	if err := json.Unmarshal(body, &topicResp); err != nil {
		t.Fatal(err)
	}
	if topicResp.ProtectionSummary == nil || len(topicResp.ProtectionSummary.Dimensions) != 7 {
		t.Fatalf("expected 7 protection dimensions in /topic, got %+v", topicResp.ProtectionSummary)
	}

	// revlab_struct_upsert with sample_hex decodes fields & persists struct; revlab_structs_query retrieves it.
	ctxTask := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 55})
	stOut, failed := revlabCallToolWithCtx(t, ctxTask, rs.s, "revlab_struct_upsert", map[string]any{
		"target_id":     tgt.ID,
		"name":          "AuthPacketHeader",
		"protocol_hint": "custom_tlv",
		"fields": []map[string]any{
			{"offset": 0, "name": "magic", "type": "u32", "endian": "big"},
			{"offset": 4, "name": "version", "type": "u16", "endian": "little"},
		},
		"sample_hex": "CAFEBABE 0200",
	})
	if failed {
		t.Fatalf("revlab_struct_upsert failed: %s", stOut)
	}
	var stResp map[string]any
	if err := json.Unmarshal([]byte(stOut), &stResp); err != nil {
		t.Fatal(err)
	}
	preview, _ := stResp["decoded_preview"].([]any)
	if len(preview) != 2 {
		t.Fatalf("expected 2 decoded_preview fields, got %s", stOut)
	}

	qOut, failed := revlabCallToolWithCtx(t, context.Background(), rs.s, "revlab_structs_query", map[string]any{
		"target_id": tgt.ID,
		"name":      "AuthPacket",
	})
	if failed {
		t.Fatalf("revlab_structs_query failed: %s", qOut)
	}
	if !strings.Contains(qOut, "AuthPacketHeader") {
		t.Fatalf("revlab_structs_query missing persisted struct: %s", qOut)
	}
}

// 3. revlab_research_append auto-injects task_id from RunInfoFrom(ctx) and rejects empty title.
func TestRevlabV3ResearchAppendAutoTaskIDAndValidation(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "notes.so", revlabTestELF(t))

	// Empty / control-only title is rejected.
	if out, failed := revlabCallToolWithCtx(t, context.Background(), rs.s, "revlab_research_append", map[string]any{
		"target_id": tgt.ID,
		"title":     "   \x00  ",
	}); !failed {
		t.Fatalf("expected empty title rejection, got: %s", out)
	}

	// Active task context auto-injects TaskID even if agent omitted task_id or passed 0.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 88, IntentID: 3})
	out, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_research_append", map[string]any{
		"target_id": tgt.ID,
		"title":     "AES key derivation verified",
		"body":      "PBKDF2-HMAC-SHA256 at libcore.so!0x1234",
		"task_id":   0,
	})
	if failed {
		t.Fatalf("revlab_research_append failed: %s", out)
	}
	var rec revlabstore.ResearchEntryRecord
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.TaskID != 88 {
		t.Fatalf("expected auto-injected task_id=88, got %d", rec.TaskID)
	}
}

// 4. Dynamic trace pre-filtering, sample_ret, warnings forwarding, 412 passthrough, task_id attribution.
func TestRevlabV3DynamicTracePreFilterWarningsAnd412(t *testing.T) {
	// Unit-test pre-filtering and language-clean Pkg population.
	g := callgraph.New("tgt-trace-filter")
	g.Merge([]callgraph.Node{
		{ID: "dex:classes.dex", Name: "classes.dex", Lang: callgraph.LangJava},
		{ID: "ui:MainActivity", Name: "MainActivity", Lang: callgraph.LangJava},
		{ID: "java:com.demo.App.<clinit>", Name: "<clinit>", Lang: callgraph.LangJava, Pkg: "Lcom/demo/App;"},
		{ID: "java:com.demo.Auth.sign", Name: "sign", Lang: callgraph.LangJava, Pkg: "Lcom/demo/Auth;"},
		{ID: "native:libguard.so!Java_com_demo_Guard_verify", Name: "Java_com_demo_Guard_verify", Lang: callgraph.LangNative, Pkg: "Lx/e;", Meta: map[string]any{"module_name": "libguard.so"}},
		{ID: "native:orphan_sym", Name: "Java_com_demo_Orphan_check", Lang: callgraph.LangNative, Pkg: "Lx/e;"},
	}, nil)
	targets := revlabSelectTraceTargets(g, "com.demo", 32)
	if len(targets) != 3 {
		t.Fatalf("expected 3 hookable targets after filtering containers/<clinit>, got %+v", targets)
	}
	byID := map[string]revlabTraceTarget{}
	for _, tg := range targets {
		byID[tg.NodeID] = tg
	}
	if byID["java:com.demo.Auth.sign"].Pkg != "com.demo.Auth" {
		t.Fatalf("Java target Pkg not Dalvik-normalized: %+v", byID["java:com.demo.Auth.sign"])
	}
	if byID["native:libguard.so!Java_com_demo_Guard_verify"].Pkg != "libguard.so" {
		t.Fatalf("Native target Pkg should be libguard.so, got %+v", byID["native:libguard.so!Java_com_demo_Guard_verify"])
	}
	if byID["native:orphan_sym"].Pkg != "" {
		t.Fatalf("Native target must NEVER carry Java class Lx/e; in Pkg: %+v", byID["native:orphan_sym"])
	}

	// Integration test: structured 412 is NOT mapped to 501, and 200 forwards warnings/java_bridge_ready/sample_ret + task_id.
	var return412 atomic.Bool
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/devices/dev-1/frida/trace" {
			if return412.Load() {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = w.Write([]byte(`{"error":"frida java bridge missing","code":"java_bridge_unavailable"}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"ok": true,
				"device_id": "dev-1",
				"package": "com.demo.app",
				"pid": 4321,
				"hooked_count": 2,
				"java_bridge_ready": true,
				"java_hooked_count": 1,
				"warnings": ["1 target skipped"],
				"skipped_targets": [{"index": 0, "reason": "non-hookable"}],
				"hits": [{"node_id": "java:com.demo.Auth.sign", "name": "sign", "hit_count": 3, "sample_args": "u=alice", "sample_ret": "sig-ok"}]
			}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, "")
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "trace-host",
		Endpoint: mockHostd.URL,
		Online:   true,
		Devices:  []revlab.DeviceSummary{{ID: "dev-1", Platform: revlab.PlatformAndroid, Online: true}},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	tgt := revlabCGUpload(t, rs, "trace.apk", []byte("PK\x03\x04trace"))

	// 412 Precondition Failed must pass through with 412 (never 501!).
	return412.Store(true)
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/dynamic-trace", map[string]any{
		"host_id": "trace-host", "device_id": "dev-1", "package": "com.demo.app",
	})
	if code != http.StatusPreconditionFailed {
		t.Fatalf("expected 412 passthrough, got %d: %s", code, body)
	}

	// 200 OK forwards warnings, skipped_targets, java_bridge_ready, java_hooked_count, sample_ret, and task_id.
	return412.Store(false)
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/dynamic-trace", map[string]any{
		"host_id": "trace-host", "device_id": "dev-1", "package": "com.demo.app", "task_id": "77",
	})
	if code != http.StatusOK {
		t.Fatalf("dynamic-trace = %d: %s", code, body)
	}
	resp := revlabDecode(t, body)
	if resp["java_bridge_ready"] != true || resp["java_hooked_count"] != float64(1) || resp["task_id"] != float64(77) {
		t.Fatalf("missing forwarded trace metadata: %s", body)
	}
	if warns, _ := resp["warnings"].([]any); len(warns) != 1 {
		t.Fatalf("warnings not forwarded: %s", body)
	}
	if skipped, _ := resp["skipped_targets"].([]any); len(skipped) != 1 {
		t.Fatalf("skipped_targets not forwarded: %s", body)
	}

	// Verify node attributed to task 77 and trace_samples captured sample_ret.
	stored, err := rs.s.revlab.store.LoadCallGraph(context.Background(), tgt.ID)
	if err != nil {
		t.Fatal(err)
	}
	n, ok := stored.Node("java:com.demo.Auth.sign")
	if !ok || n.SourceTaskID != 77 {
		t.Fatalf("expected hit node attributed to task 77, got %+v ok=%v", n, ok)
	}
	rawSamples, _ := json.Marshal(n.Meta["trace_samples"])
	if !strings.Contains(string(rawSamples), "sig-ok") {
		t.Fatalf("sample_ret not persisted into trace_samples: %s", rawSamples)
	}
}

// 5. Project isolation across research PATCH/import, search, ai-context, export-report,
// /projects/compare/diff bypass removal, and DELETE 409 + decompiled cleanup.
func TestRevlabV3ProjectIsolationAndDeleteGuards(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt1 := revlabCGUpload(t, rs, "iso1.apk", []byte("PK\x03\x04iso1"))
	tgt2 := revlabCGUpload(t, rs, "iso2.apk", []byte("PK\x03\x04iso2"))
	st := rs.s.revlab.store
	ctx := context.Background()

	// Seed node + project A & project B.
	g := callgraph.New(tgt1.ID)
	g.Merge([]callgraph.Node{{ID: "java:com.demo.Main.run", Name: "run", Lang: callgraph.LangJava}}, nil)
	if err := st.SaveCallGraph(ctx, tgt1.ID, g); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []string{"proj-a", "proj-b"} {
		if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: pid, Name: pid, Status: "active"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: "proj-a", TargetID: tgt1.ID}); err != nil {
		t.Fatal(err)
	}

	// /projects/compare/diff bypass must be rejected (404, not 200!).
	code, body := rs.do(t, http.MethodGet, "/api/revlab/projects/compare/diff?base="+tgt1.ID+"&head="+tgt2.ID, nil)
	if code != http.StatusNotFound {
		t.Fatalf("expected /projects/compare/diff bypass removed (404), got %d: %s", code, body)
	}

	// Unbound project_id on search / ai-context / export-report / import must be rejected (403).
	for _, tc := range []struct{ method, path string; body any }{
		{http.MethodGet, "/api/revlab/targets/" + tgt1.ID + "/search?q=secret&project_id=proj-b", nil},
		{http.MethodPost, "/api/revlab/targets/" + tgt1.ID + "/ai-context?project_id=proj-b", map[string]any{"node_id": "java:com.demo.Main.run"}},
		{http.MethodGet, "/api/revlab/targets/" + tgt1.ID + "/export-report?audience=rd&project_id=proj-b", nil},
		{http.MethodPost, "/api/revlab/targets/" + tgt1.ID + "/research/import?project_id=proj-b", map[string]any{"lines": []map[string]any{{"title": "X"}}}},
	} {
		c, b := rs.do(t, tc.method, tc.path, tc.body)
		if c != http.StatusForbidden {
			t.Fatalf("%s %s with unbound project_id = %d (%s), want 403", tc.method, tc.path, c, b)
		}
	}

	// Import research into proj-a and verify PATCH returns full DTO with entries slice,
	// while unscoped search/ai-context/export-report NEVER leaks proj-a notes!
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt1.ID+"/research/import?project_id=proj-a", map[string]any{
		"lines": []map[string]any{
			{
				"title": "Project A Secret Line",
				"entries": []map[string]any{
					{"kind": "fact", "title": "ProjAOnlyMarker", "body": "Only visible in proj-a"},
				},
			},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("import proj-a = %d: %s", code, body)
	}
	var impResp struct {
		Workspace revlabResearchWorkspaceDTO `json:"workspace"`
	}
	if err := json.Unmarshal(body, &impResp); err != nil || len(impResp.Workspace.Lines) != 1 || impResp.Workspace.Lines[0].ProjectID != "proj-a" {
		t.Fatalf("import response workspace not scoped to proj-a: %s", body)
	}
	lineID := impResp.Workspace.Lines[0].ID

	// PATCH /research/lines/{lineId} returns full DTO with non-nil entries!
	code, body = rs.do(t, http.MethodPatch, "/api/revlab/targets/"+tgt1.ID+"/research/lines/"+lineID+"?project_id=proj-a", map[string]any{
		"summary": "updated summary",
	})
	if code != http.StatusOK {
		t.Fatalf("PATCH line = %d: %s", code, body)
	}
	var patchedLine revlabResearchLineDTO
	if err := json.Unmarshal(body, &patchedLine); err != nil || patchedLine.Entries == nil || len(patchedLine.Entries) != 1 {
		t.Fatalf("PATCH line did not return full DTO with entries: %s", body)
	}

	// Default unscoped search/ai-context/export-report must NOT leak ProjAOnlyMarker!
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt1.ID+"/search?q=ProjAOnlyMarker&scope=research", nil)
	var unscopedSearch struct {
		Total   int                  `json:"total"`
		Results []revlabSearchResult `json:"results"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &unscopedSearch) != nil || unscopedSearch.Total != 0 || len(unscopedSearch.Results) != 0 {
		t.Fatalf("unscoped search leaked proj-a research: %d %s", code, body)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt1.ID+"/search?q=ProjAOnlyMarker&scope=research&project_id=proj-a", nil)
	var scopedSearch struct {
		Total   int                  `json:"total"`
		Results []revlabSearchResult `json:"results"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &scopedSearch) != nil || scopedSearch.Total == 0 {
		t.Fatalf("proj-a scoped search missed ProjAOnlyMarker: %d %s", code, body)
	}

	// Seed 25 timeline events and verify ai-context returns the LATEST 20 (seq 6..25, not 1..20!).
	for i := 1; i <= 25; i++ {
		if _, err := st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
			TargetID: tgt1.ID, Kind: "note", Title: "ev",
		}); err != nil {
			t.Fatal(err)
		}
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt1.ID+"/ai-context", map[string]any{
		"node_id": "java:com.demo.Main.run",
	})
	if code != http.StatusOK || strings.Contains(string(body), "ProjAOnlyMarker") {
		t.Fatalf("unscoped ai-context failed or leaked proj-a: %d %s", code, body)
	}
	var aiResp struct {
		RecentTimeline []revlabstore.TimelineEvent `json:"recent_timeline"`
	}
	if err := json.Unmarshal(body, &aiResp); err != nil || len(aiResp.RecentTimeline) != 20 || aiResp.RecentTimeline[19].Seq != 25 {
		t.Fatalf("ai-context did not return latest 20 timeline events (want last seq=25): len=%d body=%s", len(aiResp.RecentTimeline), body)
	}

	// Unscoped export-report must NOT contain ProjAOnlyMarker; proj-a export-report MUST contain it.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt1.ID+"/export-report?audience=rd", nil)
	if code != http.StatusOK || strings.Contains(string(body), "ProjAOnlyMarker") {
		t.Fatalf("unscoped export-report leaked proj-a research: %d", code)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt1.ID+"/export-report?audience=rd&project_id=proj-a", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "ProjAOnlyMarker") {
		t.Fatalf("proj-a export-report missing ProjAOnlyMarker: %d", code)
	}

	// Create decompiled dir and verify DELETE returns 409 while referenced, then removes decompiled dir on ?force=1.
	decompDir := revlabDecompiledDir(rs.s.revlab.baseDataDir(), tgt1.ID)
	if err := os.MkdirAll(decompDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decompDir, "Main.java"), []byte("class Main{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	code, _ = rs.do(t, http.MethodDelete, "/api/revlab/targets/"+tgt1.ID, nil)
	if code != http.StatusConflict {
		t.Fatalf("expected 409 deleting target still referenced by proj-a, got %d", code)
	}
	code, body = rs.do(t, http.MethodDelete, "/api/revlab/targets/"+tgt1.ID+"?force=1", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 force deleting target, got %d %s", code, body)
	}
	if _, err := os.Stat(decompDir); !os.IsNotExist(err) {
		t.Fatalf("decompiled dir %s was not cleaned up on delete (err=%v)", decompDir, err)
	}
}

// 6. Verification state machine & security: server-generated ID, session ApprovedBy,
// rejected cannot execute regardless of RequireApproval, no offline cross-host fallback.
func TestRevlabV3VerificationStateMachineAndSecurity(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	const tid = "tgt-v3-ver"
	seedWorkbenchTarget(t, rs, tid)

	// Enable authorized_test with require_approval=true.
	code, _ := rs.do(t, http.MethodPut, "/api/revlab/targets/"+tid+"/policy", map[string]any{
		"auth_mode":        "authorized_test",
		"require_approval": true,
	})
	if code != http.StatusOK {
		t.Fatalf("put policy = %d", code)
	}

	// Server MUST ignore client-supplied id to prevent overwriting audit history.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications", map[string]any{
		"id":        "attacker-supplied-id",
		"title":     "State machine test",
		"test_kind": "controlled_arg_test",
	})
	if code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", code, body)
	}
	var plan revlabstore.VerificationPlan
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatal(err)
	}
	if plan.ID == "attacker-supplied-id" || !strings.HasPrefix(plan.ID, "vplan-") {
		t.Fatalf("expected server-generated vplan-* ID, got %q", plan.ID)
	}

	// Reject plan with spoofed req.ApprovedBy -> ApprovedBy must come from session, NOT req.ApprovedBy!
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+plan.ID+"/approve", map[string]any{
		"approved_by": "spoofed-ciso",
		"decision":    "reject",
	})
	if code != http.StatusOK {
		t.Fatalf("reject plan = %d %s", code, body)
	}
	if err := json.Unmarshal(body, &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Status != "rejected" || plan.ApprovedBy == "spoofed-ciso" {
		t.Fatalf("expected status=rejected and non-spoofed ApprovedBy, got status=%q approved_by=%q", plan.Status, plan.ApprovedBy)
	}

	// Even if require_approval is later turned OFF, a rejected plan MUST NOT execute (409).
	code, _ = rs.do(t, http.MethodPut, "/api/revlab/targets/"+tid+"/policy", map[string]any{
		"auth_mode":        "authorized_test",
		"require_approval": false,
	})
	if code != http.StatusOK {
		t.Fatalf("update policy = %d", code)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+plan.ID+"/run", map[string]any{})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 running rejected plan even with require_approval=false, got %d %s", code, body)
	}

	// Offline explicit host_id must NEVER silently fall back to another online host.
	onlineHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected cross-host fallback request to online hostd: %s", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer onlineHostd.Close()
	_ = rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{ID: "online-h", Endpoint: onlineHostd.URL, Online: true})
	_ = rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{ID: "offline-h", Endpoint: "http://127.0.0.1:19999", Online: false})

	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications", map[string]any{
		"title":     "Boundary emul",
		"test_kind": "emulate_boundary",
	})
	if code != http.StatusCreated {
		t.Fatalf("create emulate plan = %d %s", code, body)
	}
	var emulPlan revlabstore.VerificationPlan
	_ = json.Unmarshal(body, &emulPlan)
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tid+"/verifications/"+emulPlan.ID+"/run", map[string]any{
		"host_id":  "offline-h",
		"code_hex": "d65f03c0",
	})
	if code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when explicit host_id is offline (no cross-host fallback), got %d %s", code, body)
	}
}

// 7. Hostd sync SSRF/authErr abort, numeric task_id normalization, /sse stripping,
// revlab_custom_tool_run match, cross-intent .so resolution & ambiguous conflict error.
func TestRevlabV3HostdSyncHardening(t *testing.T) {
	// /sse suffix stripping & revlab_custom_tool_run exact match.
	base, err := revlabHostdBaseURLFromMCP("http://127.0.0.1:9100/sse/")
	if err != nil || base != "http://127.0.0.1:9100" {
		t.Fatalf("revlabHostdBaseURLFromMCP(/sse) = %q err=%v", base, err)
	}
	mcpRow := &db.MCPServer{Name: "revlab-hostd", Transport: "sse", URL: "http://127.0.0.1:9100/sse"}
	if !isRevlabHostdArtifactTool(mcpRow, "mcp__revlab-hostd__revlab_custom_tool_run") {
		t.Fatal("expected revlab_custom_tool_run to be recognized as artifact tool")
	}

	// Setup local task workspace with cross-intent .so files.
	dataDir := t.TempDir()
	i10Dir := filepath.Join(dataDir, "tasks", "42", "i10", "work")
	i20Dir := filepath.Join(dataDir, "tasks", "42", "i20", "work")
	if err := os.MkdirAll(i10Dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(i20Dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(i10Dir, "libunique.so"), []byte("ELF-UNIQUE"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(i10Dir, "libconflict.so"), []byte("ELF-V1"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(i20Dir, "libconflict.so"), []byte("ELF-V2-DIFFERENT"), 0o640); err != nil {
		t.Fatal(err)
	}

	var uploadedCount atomic.Int32
	var receivedIn json.RawMessage
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspace/upload" {
			uploadedCount.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHostd.Close()

	// Test 1: authErr aborts upload immediately (never swallowed!).
	authErrSyncer := newRevlabHostdArtifactSyncer(dataDir, func(*url.URL) (string, error) {
		return "", errors.New("refusing token for untrusted host")
	})
	info, err := os.Stat(filepath.Join(i10Dir, "libunique.so"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authErrSyncer.syncArtifact(context.Background(), mockHostd.URL, nil, false, "42", "i10/work/libunique.so", filepath.Join(i10Dir, "libunique.so"), info, false); err == nil || !strings.Contains(err.Error(), "refusing token") {
		t.Fatalf("expected authErr abort, got %v", err)
	}
	if uploadedCount.Load() != 0 {
		t.Fatalf("upload proceeded despite authErr!")
	}

	// Test 2: SSRF validation blocks cloud metadata URL in syncArtifact.
	okSyncer := newRevlabHostdArtifactSyncer(dataDir, nil)
	if _, err := okSyncer.syncArtifact(context.Background(), "http://169.254.169.254", nil, false, "42", "i10/work/libunique.so", filepath.Join(i10Dir, "libunique.so"), info, false); err == nil {
		t.Fatal("expected metadata SSRF URL to be rejected by syncArtifact")
	}

	// Test 3: Cross-intent fallback resolves unique i10/work/libunique.so, errors on ambiguous multi-hash libconflict.so,
	// and normalizes numeric task_id (42) to string ("42").
	fakeTool := wrTool("mcp__revlab-hostd__revlab_custom_tool_run", "stub", objSchema(map[string]any{}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			receivedIn = append([]byte(nil), in...)
			return jsonResult(map[string]any{"ok": true})
		})
	wrapped := &revlabHostdSyncTool{
		CoreTool: fakeTool,
		mcp:      &db.MCPServer{Name: "revlab-hostd", Transport: "http", URL: mockHostd.URL + "/mcp"},
		syncer:   okSyncer,
	}

	// Ambiguous multi-hash conflict across i10 and i20 must fail explicitly.
	res, err := wrapped.Call(context.Background(), json.RawMessage(`{"task_id":42,"rel_path":"work/libconflict.so"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(revlabToolResultText(res), "ambiguous") {
		t.Fatalf("expected ambiguous conflict error, got res=%+v err=%v", res, err)
	}

	// Unique cross-intent artifact succeeds AND numeric task_id=42 is normalized to string "42".
	res, err = wrapped.Call(context.Background(), json.RawMessage(`{"task_id":42,"rel_path":"work/libunique.so"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("cross-intent unique sync failed: res=%+v err=%v", res, err)
	}
	var forwarded map[string]any
	if err := json.Unmarshal(receivedIn, &forwarded); err != nil {
		t.Fatal(err)
	}
	if tidStr, ok := forwarded["task_id"].(string); !ok || tidStr != "42" {
		t.Fatalf("numeric task_id not normalized to string \"42\": %s", receivedIn)
	}
	if forwarded["rel_path"] != "i10/work/libunique.so" {
		t.Fatalf("expected cross-intent rel_path i10/work/libunique.so, got %v", forwarded["rel_path"])
	}

	// Test 4: Concurrent singleflight deduplicates simultaneous uploads for the same key.
	slowUploads := atomic.Int32{}
	slowGate := make(chan struct{})
	slowHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowUploads.Add(1)
		<-slowGate
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer slowHostd.Close()

	sfSyncer := newRevlabHostdArtifactSyncer(dataDir, nil)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = sfSyncer.syncArtifact(context.Background(), slowHostd.URL, nil, false, "42", "i10/work/libunique.so", filepath.Join(i10Dir, "libunique.so"), info, false)
		}(i)
	}
	time.Sleep(40 * time.Millisecond)
	close(slowGate)
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("singleflight caller %d error: %v", i, e)
		}
	}
	if slowUploads.Load() != 1 {
		t.Fatalf("expected singleflight to deduplicate 4 concurrent uploads into 1, got %d", slowUploads.Load())
	}
}



// 8. E2E Fixture Isolation (X-Revlab-Test-Mode: 1 -> 403 on non-fixture targets,
// fixture targets hidden from GET /api/revlab/targets unless ?include_fixtures=1)
// plus misc hardening (tool-config 401->502, proxy state, stop cancels bridge,
// SSE malformed Last-Event-ID 400, probe unknown host 404, capabilities collapse & rec.ID).
func TestRevlabV3FixtureIsolationAndMiscHardening(t *testing.T) {
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/config/tools":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"bad hostd token"}`))
		case "/v1/devices/dev-p/proxy":
			_, _ = w.Write([]byte(`{"ok":true,"proxy":"127.0.0.1:8788","ca_installed":false,"message":"push CA cert"}`))
		case "/v1/capabilities":
			_, _ = w.Write([]byte(`{
				"host_id": "spoofed-host-id",
				"host_os": "darwin",
				"host_arch": "arm64",
				"rows": [
					{"platform":"android","format":"so","arch":"arm64","capability":"static_analysis","status":"available","tools":["neverd","ida"],"missing_tools":[]},
					{"platform":"android","format":"so","arch":"x86_64","capability":"static_analysis","status":"available","tools":["ida","neverd"],"missing_tools":[]}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, "")
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "real-host-1",
		Name:     "Real Host",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		Devices:  []revlab.DeviceSummary{{ID: "dev-p", Platform: revlab.PlatformAndroid, Online: true}},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Production target vs E2E fixture target.
	prod := revlabCGUpload(t, rs, "prod.apk", []byte("PK\x03\x04prod-app"))
	fixture := revlabCGUpload(t, rs, "fixture.apk", []byte("PK\x03\x04e2e-fixture"))
	// Mark fixture via store (or X-Revlab-Test-Mode upload).
	fRec, _, _ := rs.s.revlab.store.GetTargetByID(context.Background(), fixture.ID)
	fRec.Meta["is_e2e_fixture"] = true
	if err := rs.s.revlab.store.UpsertTarget(context.Background(), fRec); err != nil {
		t.Fatal(err)
	}

	// Default GET /api/revlab/targets hides is_e2e_fixture targets; ?include_fixtures=1 shows both.
	code, body := rs.do(t, http.MethodGet, "/api/revlab/targets", nil)
	if code != http.StatusOK || strings.Contains(string(body), fixture.ID) || !strings.Contains(string(body), prod.ID) {
		t.Fatalf("GET /targets should hide fixture %s and show prod %s: %d %s", fixture.ID, prod.ID, code, body)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets?include_fixtures=1", nil)
	if code != http.StatusOK || !strings.Contains(string(body), fixture.ID) {
		t.Fatalf("GET /targets?include_fixtures=1 should include fixture %s: %d %s", fixture.ID, code, body)
	}

	// X-Revlab-Test-Mode: 1 refuses writes against prod target (403), allows writes against fixture target.
	doTestMode := func(method, path string, payload any) int {
		var rdr io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, rs.ts.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+rs.token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Revlab-Test-Mode", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if st := doTestMode(http.MethodPatch, "/api/revlab/targets/"+prod.ID, map[string]any{"notes": "should fail"}); st != http.StatusForbidden {
		t.Fatalf("X-Revlab-Test-Mode write on prod target = %d, want 403", st)
	}
	if st := doTestMode(http.MethodPost, "/api/revlab/callgraph/"+prod.ID+"/upsert", map[string]any{"nodes": []map[string]any{{"id": "n1"}}}); st != http.StatusForbidden {
		t.Fatalf("X-Revlab-Test-Mode callgraph upsert on prod target = %d, want 403", st)
	}
	if st := doTestMode(http.MethodPatch, "/api/revlab/targets/"+fixture.ID, map[string]any{"notes": "ok on fixture"}); st != http.StatusOK {
		t.Fatalf("X-Revlab-Test-Mode write on fixture target = %d, want 200", st)
	}

	// tool-config upstream 401 -> 502 Bad Gateway (never 401!).
	code, _ = rs.do(t, http.MethodGet, "/api/revlab/hosts/real-host-1/tool-config", nil)
	if code != http.StatusBadGateway {
		t.Fatalf("tool-config upstream 401 = %d, want 502", code)
	}

	// Probe unknown host ID -> 404 Not Found.
	code, _ = rs.do(t, http.MethodPost, "/api/revlab/hosts/nonexistent-host-xyz/probe", nil)
	if code != http.StatusNotFound {
		t.Fatalf("probe unknown host = %d, want 404", code)
	}

	// Device proxy returns hostd JSON (ca_installed, message) and persists proxy_enabled/proxy_addr in ControlState.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/dev-p/proxy", map[string]any{"host_id": "real-host-1", "enable": true})
	if code != http.StatusOK {
		t.Fatalf("device proxy = %d %s", code, body)
	}
	pResp := revlabDecode(t, body)
	if pResp["ca_installed"] != false || pResp["message"] != "push CA cert" || pResp["proxy_enabled"] != true {
		t.Fatalf("device proxy did not forward hostd JSON: %s", body)
	}

	// Device control "stop" cancels active bridge and returns persisted proxy_enabled/proxy_addr.
	key := revlabstream.DeviceKey("real-host-1", "dev-p")
	bCtx, bCancel := context.WithCancel(context.Background())
	rs.s.revlab.bridgeMu.Lock()
	rs.s.revlab.bridges[key] = &revlabBridge{ctx: bCtx, cancel: bCancel}
	rs.s.revlab.bridgeMu.Unlock()
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/dev-p/control", map[string]any{"host_id": "real-host-1", "action": "stop"})
	if code != http.StatusOK {
		t.Fatalf("device control stop = %d %s", code, body)
	}
	if bCtx.Err() == nil {
		t.Fatal("device control stop did not cancel active bridge")
	}
	ctrlResp := revlabDecode(t, body)
	if ctrlResp["proxy_enabled"] != true || ctrlResp["proxy_addr"] != "127.0.0.1:8788" {
		t.Fatalf("device control state missing persisted proxy fields: %s", body)
	}

	// Malformed Last-Event-ID on SSE events/stream returns 400 Bad Request.
	sseReq, _ := http.NewRequest(http.MethodGet, rs.ts.URL+"/api/revlab/targets/"+prod.ID+"/events/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+rs.token)
	sseReq.Header.Set("Last-Event-ID", "not-a-number")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed Last-Event-ID = %d, want 400", sseResp.StatusCode)
	}

	// Capabilities trusts authoritative rec.ID (not spoofed-host-id) and collapses arm64/x86_64 into arches + tool.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/capabilities", nil)
	if code != http.StatusOK {
		t.Fatalf("capabilities = %d %s", code, body)
	}
	var capResp struct {
		Hosts  []revlabHostCapabilities `json:"hosts"`
		Matrix []revlabCapabilityRow    `json:"matrix"`
	}
	if err := json.Unmarshal(body, &capResp); err != nil {
		t.Fatal(err)
	}
	if len(capResp.Hosts) != 1 || capResp.Hosts[0].HostID != "real-host-1" {
		t.Fatalf("capabilities trusted spoofed host_id instead of rec.ID: %+v", capResp.Hosts)
	}
	if len(capResp.Matrix) != 1 || capResp.Matrix[0].Arch != "arm64/x86_64" || len(capResp.Matrix[0].Arches) != 2 || capResp.Matrix[0].Tool != "ida, neverd" {
		t.Fatalf("capabilities did not collapse identical arch rows cleanly: %+v", capResp.Matrix)
	}
}
