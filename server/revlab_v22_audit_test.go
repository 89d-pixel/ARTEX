package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabV22AuditLedgerTrustBoundaryAndConcurrentReviewCAS409(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store

	tgt := revlabstore.TargetRecord{
		ID: "tgt-ledger-sec", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		SHA256: strings.Repeat("e", 64), Label: "sec.apk",
	}
	if err := st.UpsertTarget(ctx, tgt); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{
		ID: "bproj-sec", Name: "Sec Project", Status: "active",
	}, []string{tgt.ID}); err != nil {
		t.Fatal(err)
	}
	line, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{
		ID: "line-sec", TargetID: tgt.ID, ProjectID: "bproj-sec", Title: "Audit Line", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. P0-02: Forbid ordinary creation with ledger_status=reviewed, verified=true, meta.verified=true, or evidenced without evidence.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"forged_reviewed", map[string]any{"title": "Fake", "ledger_status": "reviewed"}},
		{"forged_verified_field", map[string]any{"title": "Fake", "verified": true}},
		{"forged_meta_verified", map[string]any{"title": "Fake", "meta": map[string]any{"verified": true}}},
		{"evidenced_without_evidence", map[string]any{"title": "No Proof", "ledger_status": "evidenced"}},
	} {
		code, resp := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/lines/"+line.ID+"/entries?project_id=bproj-sec", tc.body)
		if code != http.StatusBadRequest {
			t.Fatalf("case %s expected 400, got %d: %s", tc.name, code, resp)
		}
	}

	// 2. P0-02: Creating an entry with injected meta.revisions / reviewed_by / reviewed_at MUST strictly strip them.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/lines/"+line.ID+"/entries?project_id=bproj-sec", map[string]any{
		"kind":        "fact",
		"title":       "Legit finding",
		"body":        "Observed offset",
		"source":      "ida:0x1234",
		"reviewed_by": "spoofed-admin",
		"reviewed_at": "2025-01-01T00:00:00Z",
		"meta": map[string]any{
			"revisions":               []map[string]any{{"action": "reviewed", "actor": "spoofed-admin", "to_state": "reviewed"}},
			"reviewed_by":             "spoofed-admin",
			"reviewed_at":             "2025-01-01T00:00:00Z",
			"custom_tag":              "allowed",
			"inherited_from_target":   "old",
			"inherited_from_entry_id": "old-note",
			" Inheritance_Item_ID ":   "entry:old-note",
			"needs_review":            true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create entry = %d: %s", code, body)
	}
	var entry revlabstore.ResearchEntryRecord
	if err := json.Unmarshal(body, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.LedgerStatus != revlabstore.LedgerStatusEvidenced || entry.ReviewedBy != "" || entry.ReviewedAt != nil || entry.Version != 1 {
		t.Fatalf("unexpected created entry state: %+v", entry)
	}
	if _, hasRB := entry.Meta["reviewed_by"]; hasRB {
		t.Fatalf("meta.reviewed_by was not stripped: %+v", entry.Meta)
	}
	if _, hasRA := entry.Meta["reviewed_at"]; hasRA {
		t.Fatalf("meta.reviewed_at was not stripped: %+v", entry.Meta)
	}
	if entry.Meta["custom_tag"] != "allowed" {
		t.Fatalf("benign custom meta lost: %+v", entry.Meta)
	}
	for _, key := range []string{"inherited_from_target", "inherited_from_entry_id", "Inheritance_Item_ID", "needs_review"} {
		if _, ok := entry.Meta[key]; ok {
			t.Fatalf("unexpected client provenance %s: %+v", key, entry.Meta)
		}
	}
	revs := revlabstore.ReadEntryRevisions(entry)
	if len(revs) != 1 || revs[0].Action != "created" || revs[0].Actor == "spoofed-admin" {
		t.Fatalf("injected revisions must be stripped and replaced by server-exclusive created revision: %+v", revs)
	}

	// 3. P0-02: revlab_research_append tool enforces the exact same boundary.
	if out, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_research_append", map[string]any{
		"target_id": tgt.ID, "project_id": "bproj-sec", "title": "AI fake reviewed", "ledger_status": "reviewed",
	}); !failed {
		t.Fatalf("revlab_research_append should reject ledger_status=reviewed, got: %s", out)
	}
	if out, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_research_append", map[string]any{
		"target_id": tgt.ID, "project_id": "bproj-sec", "title": "AI fake verified", "verified": true,
	}); !failed {
		t.Fatalf("revlab_research_append should reject verified=true, got: %s", out)
	}
	out, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_research_append", map[string]any{
		"target_id": tgt.ID, "project_id": "bproj-sec", "title": "AI legit note", "source": "frida",
		"meta": map[string]any{"revisions": []any{map[string]any{"action": "reviewed"}}, "reviewed_by": "spoof", "inherited_from_entry": "old-note"},
	})
	if failed {
		t.Fatalf("revlab_research_append legit call failed: %s", out)
	}
	var toolEntry revlabstore.ResearchEntryRecord
	if err := json.Unmarshal([]byte(out), &toolEntry); err != nil {
		t.Fatal(err)
	}
	if len(revlabstore.ReadEntryRevisions(toolEntry)) != 1 || revlabstore.ReadEntryRevisions(toolEntry)[0].Action != "created" {
		t.Fatalf("revlab_research_append failed to strip external revisions: %+v", toolEntry.Meta)
	}

	if _, ok := toolEntry.Meta["inherited_from_entry"]; ok {
		t.Fatalf("tool accepted client provenance: %+v", toolEntry.Meta)
	}
	path := "/api/revlab/targets/" + tgt.ID + "/research/entries/" + entry.ID
	for _, suffix := range []string{"", "/review"} {
		for _, bad := range []any{nil, 0, -1, 1.5, "1", true} {
			code, body := rs.do(t, http.MethodPatch, path+suffix+"?project_id=bproj-sec", map[string]any{
				"ledger_status": "draft", "expected_version": bad, "version": 1,
			})
			if code != http.StatusBadRequest || !strings.Contains(string(body), "expected_version") {
				t.Fatalf("%s invalid version %#v: %d %s", suffix, bad, code, body)
			}
		}
	}
	// 4. P1-03: Concurrent dual-reviewer CAS against expected_version=1 -> one 200 OK, one 409 Conflict!
	var ok200, conflict409 atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, status := range []string{"reviewed", "conflicted"} {
		wg.Add(1)
		go func(stVal string) {
			defer wg.Done()
			<-start
			c, _ := rs.do(t, http.MethodPatch, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/review?project_id=bproj-sec", map[string]any{
				"ledger_status":    stVal,
				"expected_version": entry.Version,
				"note":             "concurrent review " + stVal,
			})
			switch c {
			case http.StatusOK:
				ok200.Add(1)
			case http.StatusConflict:
				conflict409.Add(1)
			default:
				t.Errorf("unexpected status %d for %s", c, stVal)
			}
		}(status)
	}
	close(start)
	wg.Wait()
	if ok200.Load() != 1 || conflict409.Load() != 1 {
		t.Fatalf("dual concurrent review CAS expected 1x200 + 1x409, got ok=%d conflict=%d", ok200.Load(), conflict409.Load())
	}
	for _, tc := range []struct {
		body map[string]any
		want int
	}{
		{map[string]any{"title": "stale", "version": 1}, 409},
		{map[string]any{"title": "legacy", "version": 2}, 200},
		{map[string]any{"title": "omitted"}, 200},
	} {
		code, body := rs.do(t, http.MethodPatch, path+"?project_id=bproj-sec", tc.body)
		if code != tc.want {
			t.Fatalf("legacy patch %+v: %d %s", tc.body, code, body)
		}
	}
}

func TestRevlabV22AuditVersionConditions(t *testing.T) {
	for _, tc := range []struct {
		expected, legacy json.RawMessage
		header           []string
		want             int
	}{
		{nil, nil, nil, 0}, {nil, nil, []string{"3"}, 3}, {nil, nil, []string{`"3"`}, 3},
		{json.RawMessage("3"), json.RawMessage("3"), []string{`W/"3"`}, 3},
		{nil, json.RawMessage("null"), nil, -1}, {json.RawMessage("1"), json.RawMessage("2"), nil, -1},
		{json.RawMessage("1"), nil, []string{"2"}, -1}, {nil, nil, []string{""}, -1},
		{nil, nil, []string{"0"}, -1}, {nil, nil, []string{`"1`}, -1}, {nil, nil, []string{"1", "2"}, -1},
	} {
		got, err := revlabParseExpectedVersion(tc.expected, tc.legacy, tc.header)
		if (err != nil) != (tc.want < 0) || (err == nil && got != tc.want) {
			t.Fatalf("version %+v: got %d, %v", tc, got, err)
		}
	}
}

func TestRevlabV22AuditReplayStructuredTechniquesAndStrictProjectIsolation(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store

	tgt := revlabstore.TargetRecord{
		ID:              "tgt-replay-iso",
		Kind:            revlab.KindAPK,
		Platform:        revlab.PlatformAndroid,
		SHA256:          strings.Repeat("f", 64),
		Label:           "iso.apk",
		ObfuscationTags: []string{"ollvm"},
		Meta:            map[string]any{"arch": "arm64-v8a"},
	}
	if err := st.UpsertTarget(ctx, tgt); err != nil {
		t.Fatal(err)
	}
	for _, pid := range []string{"proj-one", "proj-two"} {
		if _, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{
			ID: pid, Name: pid, Status: "active",
		}, []string{tgt.ID}); err != nil {
			t.Fatal(err)
		}
	}
	g := callgraph.New(tgt.ID)
	g.Merge([]callgraph.Node{
		{
			ID: "native:libguard.so!sub_7000", Name: "sub_7000", Lang: callgraph.LangNative, Pkg: "libguard.so", Addr: "0x7000", HitCount: 7,
			Meta: map[string]any{"layer": "native", "semantic_name": "checkFridaPort", "behavior": "anti_debug"},
		},
	}, nil)
	if err := st.SaveCallGraph(ctx, tgt.ID, g); err != nil {
		t.Fatal(err)
	}

	lineOne, _ := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{ID: "line-one", TargetID: tgt.ID, ProjectID: "proj-one", Title: "P1"})
	lineUnscoped, _ := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{ID: "line-unscoped", TargetID: tgt.ID, ProjectID: "", Title: "Unscoped"})
	entry, _ := st.UpsertResearchEntryByScope(ctx, "proj-one", revlabstore.ResearchEntryRecord{
		ID: "ent-one", TargetID: tgt.ID, LineID: lineOne.ID, Kind: "fact", Title: "Frida check",
		Source: "frida", NodeID: "native:libguard.so!sub_7000", EvidenceRefs: []string{"native:libguard.so!sub_7000"},
	})

	// 1. Project-one event -> MUST appear with scope="project"
	_, _ = st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, LineID: lineOne.ID, Kind: "research_entry_reviewed", Title: "ProjOne Review",
		NodeID: "native:libguard.so!sub_7000", Payload: map[string]any{"project_id": "proj-one", "entry_id": entry.ID},
	})
	// 2. Public target-level event (no project_id, no line_id, non-business) -> MUST appear with scope="target_shared"
	_, _ = st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, Kind: "dynamic_trace", Title: "Public Target Trace",
		NodeID: "native:libguard.so!sub_7000",
	})
	// 3. Unscoped business event (no project_id, belongs to unscoped line) -> MUST NOT leak into proj-one!
	_, _ = st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, LineID: lineUnscoped.ID, Kind: "research_entry_reviewed", Title: "LEAK Unscoped Business",
		NodeID: "native:libguard.so!sub_7000",
	})
	// 4. Other project event -> MUST NOT leak into proj-one!
	_, _ = st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, Kind: "dynamic_trace", Title: "LEAK ProjTwo",
		NodeID: "native:libguard.so!sub_7000", Payload: map[string]any{"project_id": "proj-two"},
	})

	code, body := rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/replay?project_id=proj-one", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /replay = %d: %s", code, body)
	}
	var replay ResearchReplayResponse
	if err := json.Unmarshal(body, &replay); err != nil {
		t.Fatal(err)
	}

	// Verify structured detected_techniques matches /topic identically.
	tCode, tBody := rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=protection-map", nil)
	if tCode != http.StatusOK {
		t.Fatalf("GET /topic = %d: %s", tCode, tBody)
	}
	var topicResp revlabTopicProjectionResponse
	if err := json.Unmarshal(tBody, &topicResp); err != nil {
		t.Fatal(err)
	}
	if len(replay.TargetIdentity.DetectedTechniques) != len(topicResp.ProtectionSummary.DetectedTechniques) {
		t.Fatalf("replay detected_techniques (%d) != /topic (%d)", len(replay.TargetIdentity.DetectedTechniques), len(topicResp.ProtectionSummary.DetectedTechniques))
	}

	// Verify canonical linked_nodes DTO fields.
	if len(replay.LinkedNodes) != 1 {
		t.Fatalf("expected 1 linked node, got %+v", replay.LinkedNodes)
	}
	ln := replay.LinkedNodes[0]
	if ln.ID != "native:libguard.so!sub_7000" || ln.SemanticName != "checkFridaPort" || ln.Layer != "native" || ln.Lang != "native" || ln.Addr != "0x7000" || ln.DynamicHits != 7 {
		t.Fatalf("unexpected canonical linked_node: %+v", ln)
	}

	// Verify strict timeline isolation and explicit scope labels.
	seenScope := map[string]string{}
	for _, ev := range replay.TimelineEvents {
		if strings.Contains(ev.Title, "LEAK") {
			t.Fatalf("cross-project or unscoped business event leaked into replay: %+v", ev)
		}
		seenScope[ev.Title] = ev.Scope
	}
	if seenScope["ProjOne Review"] != "project" || seenScope["Public Target Trace"] != "target_shared" {
		t.Fatalf("expected project & target_shared scopes, got %+v", seenScope)
	}
}

func TestRevlabV22AuditDebugSessionOwnershipAndMemoryReadResolution(t *testing.T) {
	const hostToken = "v22-audit-debug-secret"
	var (
		mu             sync.Mutex
		lastCreateBody map[string]any
		lastMemBody    map[string]any
	)
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+hostToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/debug/sessions":
			mu.Lock()
			if err := json.Unmarshal(raw, &lastCreateBody); err != nil {
				t.Fatal(err)
			}
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"session_id":"dbg-owned-1","backend":"lldb","status":"ready"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/debug/sessions":
			_, _ = w.Write([]byte(`{"sessions":[{"session_id":"dbg-owned-1","status":"ready"},{"session_id":"dbg-foreign-9","status":"ready"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/debug/sessions/dbg-owned-1/exec":
			_, _ = w.Write([]byte(`{"session_id":"dbg-owned-1","output":"ok"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/debug/sessions/dbg-owned-1":
			_, _ = w.Write([]byte(`{"ok":true,"closed":"dbg-owned-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/devices/emu-1/memory/read":
			mu.Lock()
			if err := json.Unmarshal(raw, &lastMemBody); err != nil {
				t.Fatal(err)
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true,"address":"0x1000","size":4,"hex":"78563412","resolved_pid":8888,"resolved_process":"custom_daemon"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	ctx := context.Background()
	st := rs.s.revlabSvc().store

	_ = st.UpsertHost(ctx, revlabstore.HostRecord{
		ID: "host-dbg", Name: "Dbg Host", OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
		Endpoint: mockHostd.URL, Online: true,
		Devices:  []revlab.DeviceSummary{{ID: "emu-1", Platform: revlab.PlatformAndroid, Online: true}},
		LastSeen: time.Now().UTC(),
	})
	_ = st.UpsertTarget(ctx, revlabstore.TargetRecord{
		ID: "tgt-A", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		Meta: map[string]any{"source_host_id": "host-dbg", "source_device_id": "emu-1", "package": "com.default.pkg"},
	})
	_ = st.UpsertTarget(ctx, revlabstore.TargetRecord{
		ID: "tgt-B", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		Meta: map[string]any{"source_host_id": "host-dbg", "source_device_id": "emu-1"},
	})

	// 1. P0-03: Default target policy is read_only -> permission_mode=control MUST be rejected with 403.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-A/debug/sessions", map[string]any{
		"backend": "lldb", "permission_mode": "control",
	})
	if code != http.StatusForbidden {
		t.Fatalf("control mode on read_only target expected 403, got %d: %s", code, body)
	}

	// 2. Create default observe session on tgt-A -> passes owner_* fields to hostd.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-A/debug/sessions", map[string]any{
		"backend": "lldb", "pid": 42,
	})
	if code != http.StatusCreated {
		t.Fatalf("create observe session = %d: %s", code, body)
	}
	mu.Lock()
	if lastCreateBody["owner_target_id"] != "tgt-A" || lastCreateBody["permission_mode"] != "observe" || lastCreateBody["owner_actor"] == "" {
		t.Fatalf("expected server-authoritative owner fields forwarded to hostd, got %+v", lastCreateBody)
	}
	mu.Unlock()

	// 3. GET /debug/sessions on tgt-A returns ONLY dbg-owned-1 (filters out untracked dbg-foreign-9).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/tgt-A/debug/sessions", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "dbg-owned-1") || strings.Contains(string(body), "dbg-foreign-9") {
		t.Fatalf("tgt-A session list filtering failed: %d %s", code, body)
	}
	// GET /debug/sessions on tgt-B returns EMPTY list (zero leakage of tgt-A's session!).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/tgt-B/debug/sessions", nil)
	if code != http.StatusOK || strings.Contains(string(body), "dbg-owned-1") {
		t.Fatalf("tgt-B must NOT see tgt-A debug session: %d %s", code, body)
	}

	// 4. Cross-target exec & delete from tgt-B MUST return 403 Forbidden!
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-B/debug/sessions/dbg-owned-1/exec", map[string]any{
		"command": "register read x0",
	})
	if code != http.StatusForbidden {
		t.Fatalf("cross-target exec expected 403, got %d: %s", code, body)
	}
	code, body = rs.do(t, http.MethodDelete, "/api/revlab/targets/tgt-B/debug/sessions/dbg-owned-1", nil)
	if code != http.StatusForbidden {
		t.Fatalf("cross-target delete expected 403, got %d: %s", code, body)
	}

	// 5. Observe session on tgt-A allows read-only command, rejects mutating control command with 403.
	code, _ = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-A/debug/sessions/dbg-owned-1/exec", map[string]any{
		"command": "memory write 0x1000 0x90",
	})
	if code != http.StatusForbidden {
		t.Fatalf("mutating command on observe session expected 403, got %d", code)
	}
	code, _ = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-A/debug/sessions/dbg-owned-1/exec", map[string]any{
		"command": "register read x0",
	})
	if code != http.StatusOK {
		t.Fatalf("observe command expected 200, got %d", code)
	}

	// 6. P1-11: memory/read with explicit process_name MUST NOT be overwritten by default package_name,
	//    and MUST pass through resolved_pid and resolved_process.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-A/memory/read", map[string]any{
		"address":      "0x1000",
		"size":         4,
		"process_name": "custom_daemon",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /memory/read = %d: %s", code, body)
	}
	mu.Lock()
	if _, hasPkg := lastMemBody["package_name"]; hasPkg {
		t.Fatalf("P1-11 violated: default package_name must NOT be sent when explicit process_name is given: %+v", lastMemBody)
	}
	if lastMemBody["process_name"] != "custom_daemon" {
		t.Fatalf("expected process_name=custom_daemon forwarded, got %+v", lastMemBody)
	}
	mu.Unlock()
	var memOut map[string]any
	if err := json.Unmarshal(body, &memOut); err != nil {
		t.Fatal(err)
	}
	if memOut["resolved_pid"] != float64(8888) || memOut["resolved_process"] != "custom_daemon" {
		t.Fatalf("expected resolved_pid & resolved_process passed through, got %+v", memOut)
	}
}

func TestRevlabV22AuditInheritanceIdempotencyConflict(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store
	ids := []string{"tgt-inh-v1", "tgt-inh-v2"}
	for _, id := range ids {
		if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{ID: id, Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: "bproj-inh", Name: "Inh", Status: "active"}, ids); err != nil {
		t.Fatal(err)
	}
	sharedNode := callgraph.Node{ID: "native:libcc.so!sub_1000", Name: "sub_1000", Lang: callgraph.LangNative, Pkg: "libcc.so", Meta: map[string]any{"layer": "native", "bb_count": 8, "edge_count": 10}}
	for _, id := range ids {
		g := callgraph.New(id)
		g.MergeStatic([]callgraph.Node{sharedNode}, nil)
		if err := st.SaveCallGraph(ctx, id, g); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range []revlabstore.ResearchLineRecord{
		{ID: "l1", TargetID: ids[0], ProjectID: "bproj-inh", Title: "Main"},
		{ID: "l2", TargetID: ids[1], ProjectID: "bproj-inh", Title: "Dest"},
	} {
		if _, err := st.UpsertResearchLine(ctx, line); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []revlabstore.ResearchEntryRecord{
		{ID: "ent-ok", Title: "Verified Sign", Source: "ida", LedgerStatus: revlabstore.LedgerStatusReviewed},
		{ID: "ent-stale", Title: "Stale Note", Source: "ida", LedgerStatus: revlabstore.LedgerStatusStale},
		{ID: "ent-draft", Title: "Draft Note", LedgerStatus: revlabstore.LedgerStatusDraft},
	} {
		entry.TargetID, entry.LineID, entry.NodeID = ids[0], "l1", sharedNode.ID
		if _, err := st.UpsertResearchEntryByScope(ctx, "bproj-inh", entry); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range []revlabstore.StructRecord{
		{ID: "st-conflict", TargetID: ids[0], Name: "OldStruct", Fields: []callgraph.StructField{{Name: "a", Type: "uint32", NodeRefs: []string{sharedNode.ID}}}},
		{ID: "st-conflict", TargetID: ids[1], Name: "ExistingV2Struct", Fields: []callgraph.StructField{{Name: "keep_me", Type: "uint64"}}},
	} {
		if _, err := st.UpsertStruct(ctx, item); err != nil {
			t.Fatal(err)
		}
	}

	// A pre-fix ordinary entry with matching metadata is not proof of inheritance.
	legacy, err := st.UpsertResearchEntryByScope(ctx, "bproj-inh", revlabstore.ResearchEntryRecord{
		ID: "legacy-note", TargetID: ids[1], LineID: "l2", Title: "Ordinary record",
		Meta: map[string]any{"inherited_from_target": ids[0], "inherited_from_entry": "ent-ok", "inheritance_item_id": "entry:ent-ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 1. P1-06 & P0-01: Apply with canonical DTO (including target_line_id & idempotency_key).
	reqPayload := map[string]any{
		"from_target_id":  "tgt-inh-v1",
		"to_target_id":    "tgt-inh-v2",
		"item_ids":        []string{"entry:ent-ok", "entry:ent-stale", "entry:ent-draft", "struct:st-conflict"},
		"target_line_id":  "l2",
		"idempotency_key": "idem-apply-001",
	}
	code, body := rs.do(t, http.MethodPost, "/api/revlab/projects/bproj-inh/inheritance/apply", reqPayload)
	if code != http.StatusOK {
		t.Fatalf("POST /inheritance/apply = %d: %s", code, body)
	}
	var resp1 struct {
		AppliedCount int                                `json:"applied_count"`
		SkippedCount int                                `json:"skipped_count"`
		Results      []revlabInheritanceApplyItemResult `json:"results"`
	}
	if err := json.Unmarshal(body, &resp1); err != nil {
		t.Fatal(err)
	}
	if resp1.AppliedCount != 2 || resp1.SkippedCount != 2 {
		t.Fatalf("expected applied=2 (ent-ok, ent-draft) skipped=2 (ent-stale, st-conflict), got %+v", resp1)
	}
	byItem := map[string]revlabInheritanceApplyItemResult{}
	for _, r := range resp1.Results {
		byItem[r.ItemID] = r
	}
	if byItem["entry:ent-ok"].TargetRef == "" || byItem["entry:ent-ok"].LedgerStatus != revlabstore.LedgerStatusEvidenced {
		t.Fatalf("ent-ok unexpected result: %+v", byItem["entry:ent-ok"])
	}
	if byItem["entry:ent-draft"].LedgerStatus != revlabstore.LedgerStatusDraft {
		t.Fatalf("P1-04: draft must stay draft on apply, got %+v", byItem["entry:ent-draft"])
	}
	if byItem["struct:st-conflict"].Status != "skipped" || !strings.Contains(byItem["struct:st-conflict"].Reason, "conflict") {
		t.Fatalf("P1-06: existing struct ID must be skipped with conflict reason, got %+v", byItem["struct:st-conflict"])
	}
	// Verify destination struct was NOT overwritten!
	keptSt, found, err := st.GetStruct(ctx, "tgt-inh-v2", "st-conflict")
	if err != nil || !found {
		t.Fatalf("destination struct: found=%v, err=%v", found, err)
	}
	if keptSt.Name != "ExistingV2Struct" {
		t.Fatalf("existing struct was overwritten: %+v", keptSt)
	}

	// 2. Retry with same idempotency_key AND retry with a DIFFERENT key (persistent item dedupe): zero duplicate entries!
	const applyPath = "/api/revlab/projects/bproj-inh/inheritance/apply"
	if deleted, err := st.DeleteResearchEntryByScope(ctx, ids[1], "bproj-inh", legacy.ID); err != nil || !deleted {
		t.Fatalf("remove fixture: %v, %v", deleted, err)
	}
	createdID := byItem["entry:ent-ok"].TargetRef
	codePatch, patch := rs.do(t, http.MethodPatch, "/api/revlab/targets/"+ids[1]+"/research/entries/"+createdID+"?project_id=bproj-inh", map[string]any{
		"meta": map[string]any{"inherited_from_entry": "other", "inheritance_item_id": "other", "custom_tag": "kept"},
	})
	var edited revlabstore.ResearchEntryRecord
	if codePatch != 200 || json.Unmarshal(patch, &edited) != nil || edited.Meta["inherited_from_entry"] != "ent-ok" || edited.Meta["custom_tag"] != "kept" {
		t.Fatalf("edit changed provenance or lost custom metadata: %d %s", codePatch, patch)
	}
	for _, change := range []map[string]any{{"item_ids": []string{"entry:ent-ok"}}, {"target_line_id": "different"}} {
		other := make(map[string]any)
		for k, v := range reqPayload {
			other[k] = v
		}
		for k, v := range change {
			other[k] = v
		}
		if c, b := rs.do(t, http.MethodPost, applyPath, other); c != http.StatusConflict {
			t.Fatalf("changed request %v: %d %s", change, c, b)
		}
	}
	reqPayload["item_ids"] = []string{" entry:ent-draft ", "struct:st-conflict", "entry:ent-stale", "entry:ent-ok", "entry:ent-ok"}
	code2, replay := rs.do(t, http.MethodPost, applyPath, reqPayload)
	if string(replay) != string(body) {
		t.Fatalf("replay did not return original receipt: %s", replay)
	}
	if code2 != http.StatusOK {
		t.Fatalf("idempotent retry failed: %d", code2)
	}
	svc := rs.s.revlabSvc()
	svc.inheritanceMu.Lock()
	svc.inheritanceApplied, svc.inheritanceIdemRes = nil, nil
	svc.inheritanceMu.Unlock()
	reqPayload["idempotency_key"] = "idem-apply-002"
	code3, body3 := rs.do(t, http.MethodPost, "/api/revlab/projects/bproj-inh/inheritance/apply", reqPayload)
	if code3 != http.StatusOK {
		t.Fatalf("second retry failed: %d: %s", code3, body3)
	}
	var resp3 struct {
		AppliedCount int `json:"applied_count"`
		SkippedCount int `json:"skipped_count"`
	}
	if err := json.Unmarshal(body3, &resp3); err != nil {
		t.Fatal(err)
	}
	if resp3.AppliedCount != 0 {
		t.Fatalf("persistent dedupe should apply 0 duplicates on retry, got %+v (%s)", resp3, body3)
	}
	v2Entries, err := st.ListResearchEntriesByScope(ctx, "tgt-inh-v2", "bproj-inh")
	if err != nil {
		t.Fatal(err)
	}
	if len(v2Entries) != 2 {
		t.Fatalf("expected exactly 2 inherited entries after retries, got %d", len(v2Entries))
	}
}

func TestRevlabV22AuditCallerCounts(t *testing.T) {
	ctx := context.Background()
	const hostToken = "v22-audit-trace-token"
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/devices/emu-9/frida/trace" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"ok": true,
				"device_id": "emu-9",
				"package": "com.example.cc",
				"pid": 900,
				"hits": [
					{
						"node_id": "native:libcc.so!sub_1000",
						"name": "sub_1000",
						"lang": "native",
						"pkg": "libcc.so",
						"hit_count": 10,
						"caller_counts": {
							"java:com.example.cc.A.call": 7,
							"java:com.example.cc.B.call": 3
						},
						"backtrace_confidence": "exact"
					}
				]
			}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	st := rs.s.revlabSvc().store

	if err := st.UpsertHost(ctx, revlabstore.HostRecord{
		ID: "host-cc", Name: "CC Host", OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
		Endpoint: mockHostd.URL, Online: true,
		Devices:  []revlab.DeviceSummary{{ID: "emu-9", Platform: revlab.PlatformAndroid, Online: true}},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{ID: "tgt-inh-v2", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		Meta: map[string]any{"source_host_id": "host-cc", "source_device_id": "emu-9", "package": "com.example.cc"},
	}); err != nil {
		t.Fatal(err)
	}
	sharedNode := callgraph.Node{
		ID: "native:libcc.so!sub_1000", Name: "sub_1000", Lang: callgraph.LangNative, Pkg: "libcc.so",
		Meta: map[string]any{"layer": "native", "bb_count": 8, "edge_count": 10},
	}
	g2 := callgraph.New("tgt-inh-v2")
	g2.MergeStatic([]callgraph.Node{
		sharedNode,
		{ID: "native:libcc.so!dyn_only_flag", Name: "dyn_only_flag", Lang: callgraph.LangNative, Meta: map[string]any{"dynamic_verified": true}},
	}, nil)
	if err := st.SaveCallGraph(ctx, "tgt-inh-v2", g2); err != nil {
		t.Fatal(err)
	}
	// P1-09: Dynamic trace with caller_counts writes exact per-caller weights (7 and 3, NOT 10) + backtrace_confidence.
	tCode, tBody := rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-inh-v2/dynamic-trace", map[string]any{
		"device_id": "emu-9", "package": "com.example.cc", "duration_sec": 3,
	})
	if tCode != http.StatusOK {
		t.Fatalf("POST /dynamic-trace = %d: %s", tCode, tBody)
	}
	gAfter, err := st.LoadCallGraph(ctx, "tgt-inh-v2")
	if err != nil {
		t.Fatal(err)
	}
	eA, okA := gAfter.Edge("java:com.example.cc.A.call", "native:libcc.so!sub_1000", callgraph.EdgeDynamic)
	eB, okB := gAfter.Edge("java:com.example.cc.B.call", "native:libcc.so!sub_1000", callgraph.EdgeDynamic)
	if !okA || !okB || eA.HitCount != 7 || eB.HitCount != 3 {
		t.Fatalf("P1-09 expected caller_counts edge weights 7 and 3, got A=(%v,%d) B=(%v,%d)", okA, eA.HitCount, okB, eB.HitCount)
	}
	if revlabMetaString(eA.Meta, "backtrace_confidence") != "exact" {
		t.Fatalf("expected backtrace_confidence=exact saved on edge, got %+v", eA.Meta)
	}
}

func TestRevlabV22AuditStatsParity(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store
	const id = "tgt-inh-v2"
	if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{ID: id, Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid}); err != nil {
		t.Fatal(err)
	}
	g := callgraph.New(id)
	g.MergeStatic([]callgraph.Node{
		{ID: "reviewed", Name: "reviewed", Meta: map[string]any{"dynamic_verified": true}},
		{ID: "repeated", Name: "repeated", HitCount: 10},
		{ID: "static", Name: "static"},
	}, nil)
	if err := st.SaveCallGraph(ctx, id, g); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "?q=static&limit=1", "?dynamic_only=true&limit=1", "/topic?lens=feature-trace"} {
		t.Run("graph"+suffix, func(t *testing.T) {
			code, body := rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+id+suffix, nil)
			if code != http.StatusOK {
				t.Fatalf("GET graph = %d: %s", code, body)
			}
			var response struct {
				Stats map[string]int `json:"stats"`
			}
			if err := json.Unmarshal(body, &response); err != nil {
				t.Fatal(err)
			}
			if response.Stats["total_nodes"] != 3 || response.Stats["dynamic_verified_count"] != 2 {
				t.Fatalf("expected 2 verified nodes of 3, got %+v", response.Stats)
			}
			if strings.HasPrefix(suffix, "/topic") && response.Stats["dynamic_verified_nodes"] != 2 {
				t.Fatalf("legacy count mismatch: %+v", response.Stats)
			}
		})
	}
	t.Run("report", func(t *testing.T) {
		code, body := rs.do(t, http.MethodGet, "/api/revlab/targets/"+id+"/export-report?audience=security", nil)
		if code != http.StatusOK {
			t.Fatalf("GET report = %d: %s", code, body)
		}
		var report struct {
			Graph struct {
				Stats map[string]int `json:"stats"`
			} `json:"graph_summary"`
		}
		if err := json.Unmarshal(body, &report); err != nil {
			t.Fatal(err)
		}
		if report.Graph.Stats["total_nodes"] != 3 || report.Graph.Stats["dynamic_verified_count"] != 2 {
			t.Fatalf("expected 2 verified nodes of 3 in report, got %+v", report.Graph.Stats)
		}
	})
}
