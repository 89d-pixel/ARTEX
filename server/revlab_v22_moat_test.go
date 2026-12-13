package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabV22VersionInheritanceAndStrictProjectScope(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store

	// Seed 3 targets: v1 & v2 in projA, outsider in projB.
	for _, rec := range []revlabstore.TargetRecord{
		{ID: "tgt-v1", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid, SHA256: strings.Repeat("1", 64), Label: "app-v1.apk"},
		{ID: "tgt-v2", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid, SHA256: strings.Repeat("2", 64), Label: "app-v2.apk"},
		{ID: "tgt-other", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid, SHA256: strings.Repeat("3", 64), Label: "other.apk"},
	} {
		if err := st.UpsertTarget(ctx, rec); err != nil {
			t.Fatalf("UpsertTarget(%s): %v", rec.ID, err)
		}
	}

	projA, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{
		ID:     "bproj-alpha",
		Name:   "Alpha Release Tracking",
		Status: "active",
	}, []string{"tgt-v1", "tgt-v2"})
	if err != nil {
		t.Fatalf("CreateBusinessProject A: %v", err)
	}
	projB, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{
		ID:     "bproj-beta",
		Name:   "Beta Isolated",
		Status: "active",
	}, []string{"tgt-v1", "tgt-other"})
	if err != nil {
		t.Fatalf("CreateBusinessProject B: %v", err)
	}

	// Build v1 & v2 callgraphs with high-conf match, moderate-conf match, removed, and added nodes.
	g1 := callgraph.New("tgt-v1")
	g1.MergeStatic([]callgraph.Node{
		{
			ID:   "native:libauth.so!sub_14A20",
			Name: "sub_14A20",
			Lang: callgraph.LangNative,
			Pkg:  "libauth.so",
			Addr: "0x14a20",
			Meta: map[string]any{
				"layer":         string(callgraph.LayerNative),
				"semantic_name": "signAuthToken",
				"reviewed":      true,
				"bb_count":      12,
				"edge_count":    16,
				"max_in_degree": 3,
				"string_xrefs":  []string{"X-Auth-Token", "hmac_v2"},
				"callees":       []string{"HMAC", "EVP_sha256"},
				"pseudocode":    `int sub_14A20(char *a1, int a2) { int v1 = 0x14a20; return HMAC(v1, "hmac_v2", a1, a2, "X-Auth-Token"); }`,
			},
		},
		{
			ID:   "java:a.b",
			Name: "b",
			Lang: callgraph.LangJava,
			Pkg:  "a",
			Meta: map[string]any{
				"layer":         string(callgraph.LayerApp),
				"semantic_name": "checkEntitlement",
				"bb_count":      10,
				"edge_count":    14,
				"max_in_degree": 2,
				"string_xrefs":  []string{"entitlement_ok", "tier_pro", "flag_v1"},
				"callees":       []string{"Prefs.getBool", "Api.verify", "Log.d"},
			},
		},
		{
			ID:   "native:libauth.so!removed_fn",
			Name: "removed_fn",
			Lang: callgraph.LangNative,
			Pkg:  "libauth.so",
			Meta: map[string]any{
				"layer":         string(callgraph.LayerNative),
				"semantic_name": "obsoletePinCheck",
				"string_xrefs":  []string{"obsolete_pin"},
			},
		},
	}, nil)
	if err := st.SaveCallGraph(ctx, "tgt-v1", g1); err != nil {
		t.Fatal(err)
	}

	g2 := callgraph.New("tgt-v2")
	g2.MergeStatic([]callgraph.Node{
		{
			ID:   "native:libauth.so!sub_15B80",
			Name: "sub_15B80",
			Lang: callgraph.LangNative,
			Pkg:  "libauth.so",
			Addr: "0x15b80",
			Meta: map[string]any{
				"layer":         string(callgraph.LayerNative),
				"bb_count":      12,
				"edge_count":    16,
				"max_in_degree": 3,
				"string_xrefs":  []string{"X-Auth-Token", "hmac_v2"},
				"callees":       []string{"HMAC", "EVP_sha256"},
				"pseudocode":    `int sub_15B80(char *a9, int a5) { int v4 = 0x15b80; return HMAC(v4, "hmac_v2", a9, a5, "X-Auth-Token"); }`,
			},
		},
		{
			ID:   "java:c.d",
			Name: "d",
			Lang: callgraph.LangJava,
			Pkg:  "c",
			Meta: map[string]any{
				"layer":         string(callgraph.LayerApp),
				"bb_count":      11,
				"edge_count":    15,
				"max_in_degree": 2,
				"string_xrefs":  []string{"entitlement_ok", "tier_pro", "flag_v2"},
				"callees":       []string{"Prefs.getBool", "Api.verify", "Analytics.send"},
			},
		},
		{
			ID:   "sink:new_crypto_gate",
			Name: "NewCryptoGate",
			Lang: callgraph.LangNative,
			Pkg:  "libauth.so",
			Meta: map[string]any{"layer": string(callgraph.LayerSink), "behavior": "crypto"},
		},
	}, nil)
	if err := st.SaveCallGraph(ctx, "tgt-v2", g2); err != nil {
		t.Fatal(err)
	}

	// Research lines & entries in projA AND an isolated entry in projB on tgt-v1.
	lineA, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{
		ID: "line-alpha-v1", TargetID: "tgt-v1", ProjectID: projA.ID, Title: "Auth Signing", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	lineB, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{
		ID: "line-beta-v1", TargetID: "tgt-v1", ProjectID: projB.ID, Title: "Secret Beta Line", Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertResearchEntryByScope(ctx, projA.ID, revlabstore.ResearchEntryRecord{
		ID: "ent-reusable", TargetID: "tgt-v1", LineID: lineA.ID, Kind: "fact",
		Title: "HMAC Signing Confirmed", Body: "Observed in native:libauth.so!sub_14A20",
		Source: "frida/trace", NodeID: "native:libauth.so!sub_14A20", LedgerStatus: revlabstore.LedgerStatusReviewed,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertResearchEntryByScope(ctx, projA.ID, revlabstore.ResearchEntryRecord{
		ID: "ent-confirm", TargetID: "tgt-v1", LineID: lineA.ID, Kind: "hypothesis",
		Title: "Entitlement Gate", Body: "Located at java:a.b",
		Source: "jadx", NodeID: "java:a.b", LedgerStatus: revlabstore.LedgerStatusEvidenced,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertResearchEntryByScope(ctx, projA.ID, revlabstore.ResearchEntryRecord{
		ID: "ent-invalid", TargetID: "tgt-v1", LineID: lineA.ID, Kind: "fact",
		Title: "Obsolete Pin Check", Body: "At native:libauth.so!removed_fn",
		NodeID: "native:libauth.so!removed_fn",
	}); err != nil {
		t.Fatal(err)
	}
	// Secret entry in projB MUST NEVER leak into projA's inheritance report.
	if _, err := st.UpsertResearchEntryByScope(ctx, projB.ID, revlabstore.ResearchEntryRecord{
		ID: "ent-beta-secret", TargetID: "tgt-v1", LineID: lineB.ID, Kind: "fact",
		Title: "Beta Confidential", Body: "At native:libauth.so!sub_14A20",
		NodeID: "native:libauth.so!sub_14A20",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Strict project_id isolation: target from projB rejected in projA inheritance.
	code, body := rs.do(t, http.MethodGet, "/api/revlab/projects/"+projA.ID+"/inheritance?from_target_id=tgt-v1&to_target_id=tgt-other", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-project target, got %d: %s", code, body)
	}

	// 2. GET /inheritance for projA (tgt-v1 -> tgt-v2).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/projects/"+projA.ID+"/inheritance?from_target_id=tgt-v1&to_target_id=tgt-v2", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /inheritance = %d: %s", code, body)
	}
	var report callgraph.InheritanceReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	if report.ProjectID != projA.ID {
		t.Fatalf("expected project_id=%s, got %q", projA.ID, report.ProjectID)
	}
	if report.Summary.Reusable < 2 || report.Summary.NeedsConfirm < 2 || report.Summary.Invalidated < 2 || report.Summary.NewFindings < 1 {
		t.Fatalf("unexpected inheritance bucket summary: %+v", report.Summary)
	}
	// Verify projB's secret entry did not leak into projA.
	for _, list := range [][]callgraph.InheritanceItem{report.Reusable, report.NeedsConfirm, report.Invalidated, report.NewFindings} {
		for _, it := range list {
			if it.SourceEntryID == "ent-beta-secret" {
				t.Fatalf("cross-project leakage: projB entry appeared in projA inheritance report")
			}
		}
	}

	// 3. Selective POST /inheritance/apply: apply reusable entry + needs_confirm semantic name + needs_confirm entry.
	//    Do NOT select the high-conf semantic name (verify selective apply skips unselected items).
	applyCode, applyBody := rs.do(t, http.MethodPost, "/api/revlab/projects/"+projA.ID+"/inheritance/apply", map[string]any{
		"from_target_id": "tgt-v1",
		"to_target_id":   "tgt-v2",
		"item_ids":       []string{"sem:java:a.b", "entry:ent-reusable", "entry:ent-confirm", "entry:ent-invalid"},
	})
	if applyCode != http.StatusOK {
		t.Fatalf("POST /inheritance/apply = %d: %s", applyCode, applyBody)
	}
	var applyResp struct {
		AppliedCount int                                `json:"applied_count"`
		SkippedCount int                                `json:"skipped_count"`
		Results      []revlabInheritanceApplyItemResult `json:"results"`
	}
	if err := json.Unmarshal(applyBody, &applyResp); err != nil {
		t.Fatal(err)
	}
	if applyResp.AppliedCount != 3 || applyResp.SkippedCount != 1 {
		t.Fatalf("expected applied=3 skipped=1 (invalidated skipped), got %+v", applyResp)
	}

	// Verify target callgraph node java:c.d got semantic_name with provenance AND needs_review=true, reviewed=false!
	g2After, err := st.LoadCallGraph(ctx, "tgt-v2")
	if err != nil {
		t.Fatal(err)
	}
	nCD, ok := g2After.Node("java:c.d")
	if !ok {
		t.Fatalf("expected java:c.d in tgt-v2")
	}
	if revlabMetaString(nCD.Meta, "semantic_name") != "checkEntitlement" {
		t.Fatalf("expected semantic_name=checkEntitlement, got %+v", nCD.Meta)
	}
	if revlabMetaString(nCD.Meta, "inherited_from_target") != "tgt-v1" || revlabMetaString(nCD.Meta, "inherited_from_node") != "java:a.b" {
		t.Fatalf("expected inheritance provenance meta, got %+v", nCD.Meta)
	}
	if !revlabMetaBool(nCD.Meta, "needs_review") || revlabMetaBool(nCD.Meta, "reviewed") {
		t.Fatalf("needs_confirm semantic name MUST have needs_review=true and reviewed=false, got %+v", nCD.Meta)
	}
	// Verify unselected high-conf semantic name was NOT applied.
	n15B80, _ := g2After.Node("native:libauth.so!sub_15B80")
	if revlabMetaString(n15B80.Meta, "semantic_name") != "" {
		t.Fatalf("unselected semantic name should not have been applied, got %+v", n15B80.Meta)
	}
	// Verify symbol mapping for java:c.d is NOT marked Reviewed=true.
	symsV2, err := st.ListSymbolMappings(ctx, "tgt-v2")
	if err != nil {
		t.Fatal(err)
	}
	for _, sm := range symsV2 {
		if sm.SymbolID == "java:c.d" && sm.Reviewed {
			t.Fatalf("needs_confirm inherited symbol mapping must NEVER be marked Reviewed=true")
		}
	}

	// Verify inherited research entries on tgt-v2 are scoped strictly to projA with proper LedgerStatus.
	v2Entries, err := st.ListResearchEntriesByScope(ctx, "tgt-v2", projA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(v2Entries) != 2 {
		t.Fatalf("expected 2 inherited entries in tgt-v2/projA, got %d", len(v2Entries))
	}
	statusBySrc := make(map[string]string)
	for _, e := range v2Entries {
		srcID := revlabMetaString(e.Meta, "inherited_from_entry")
		statusBySrc[srcID] = e.LedgerStatus
		if revlabMetaString(e.Meta, "inherited_from_target") != "tgt-v1" {
			t.Fatalf("missing inherited_from_target on entry %+v", e)
		}
	}
	if statusBySrc["ent-reusable"] != revlabstore.LedgerStatusEvidenced {
		t.Fatalf("reusable entry should inherit as evidenced, got %q", statusBySrc["ent-reusable"])
	}
	if statusBySrc["ent-confirm"] != revlabstore.LedgerStatusDraft {
		t.Fatalf("needs_confirm entry must inherit as draft (never reviewed), got %q", statusBySrc["ent-confirm"])
	}

	// Verify timeline audit event emitted.
	evs, err := st.ListTimelineEvents(ctx, "tgt-v2", 0, "version_inheritance_applied", 10)
	if err != nil || len(evs) == 0 {
		t.Fatalf("expected version_inheritance_applied timeline event, got len=%d err=%v", len(evs), err)
	}
}

func TestRevlabV22EvidenceLedgerReviewAndReplay(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store

	tgt := revlabstore.TargetRecord{
		ID:              "tgt-ledger",
		Kind:            revlab.KindAPK,
		Platform:        revlab.PlatformAndroid,
		SHA256:          strings.Repeat("a", 64),
		Label:           "ledger-demo.apk",
		ObfuscationTags: []string{"ollvm", "anti_frida"},
		Meta:            map[string]any{"arch": "arm64-v8a", "protection_techniques": []string{"ssl_pinning"}},
	}
	if err := st.UpsertTarget(ctx, tgt); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{
		ID: "bproj-ledger", Name: "Ledger Project", Status: "active",
	}, []string{tgt.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateBusinessProject(ctx, revlabstore.BusinessProjectRecord{
		ID: "bproj-other", Name: "Other Project", Status: "active",
	}, []string{tgt.ID}); err != nil {
		t.Fatal(err)
	}

	g := callgraph.New(tgt.ID)
	g.MergeStatic([]callgraph.Node{
		{ID: "native:libsec.so!sub_4010", Name: "sub_4010", Lang: callgraph.LangNative, Pkg: "libsec.so", Addr: "0x4010"},
	}, nil)
	if err := st.SaveCallGraph(ctx, tgt.ID, g); err != nil {
		t.Fatal(err)
	}

	// Create research line & entry via REST inside bproj-ledger.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/lines?project_id=bproj-ledger", map[string]any{
		"title": "Crypto Verification",
	})
	if code != http.StatusCreated {
		t.Fatalf("create line = %d: %s", code, body)
	}
	var lineDTO revlabResearchLineDTO
	if err := json.Unmarshal(body, &lineDTO); err != nil {
		t.Fatal(err)
	}

	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/research/lines/"+lineDTO.ID+"/entries?project_id=bproj-ledger", map[string]any{
		"kind":            "fact",
		"title":           "AES-GCM key derived from device fingerprint",
		"body":            "Verified in native:libsec.so!sub_4010",
		"source":          "frida_trace_run_1",
		"node_id":         "native:libsec.so!sub_4010",
		"evidence_refs":   []string{"native:libsec.so!sub_4010"},
		"supporting_refs": []string{"trace:seq-1"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create entry = %d: %s", code, body)
	}
	var entry revlabstore.ResearchEntryRecord
	if err := json.Unmarshal(body, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.LedgerStatus != revlabstore.LedgerStatusEvidenced {
		t.Fatalf("expected initial derived ledger_status=evidenced, got %q", entry.LedgerStatus)
	}

	// Emit a related node timeline event + an unrelated other-project event.
	_, _ = st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, LineID: lineDTO.ID, Kind: "dynamic_trace", Title: "Hit sub_4010",
		NodeID: "native:libsec.so!sub_4010", Payload: map[string]any{"project_id": "bproj-ledger"},
	})
	_, _ = st.AppendTimelineEvent(ctx, revlabstore.TimelineEvent{
		TargetID: tgt.ID, Kind: "dynamic_trace", Title: "Leaked other project event",
		NodeID: "native:libsec.so!sub_4010", Payload: map[string]any{"project_id": "bproj-other"},
	})

	// Cross-project review attempt MUST fail (404).
	code, body = rs.do(t, http.MethodPatch, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/review?project_id=bproj-other", map[string]any{
		"ledger_status": "reviewed",
	})
	if code != http.StatusNotFound {
		t.Fatalf("cross-project review expected 404, got %d: %s", code, body)
	}

	// Transition evidenced -> reviewed -> conflicted in bproj-ledger.
	code, body = rs.do(t, http.MethodPatch, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/review?project_id=bproj-ledger", map[string]any{
		"ledger_status": "reviewed",
		"note":          "Confirmed against live decrypted buffer",
	})
	if code != http.StatusOK {
		t.Fatalf("review -> reviewed = %d: %s", code, body)
	}
	var reviewed revlabstore.ResearchEntryRecord
	if err := json.Unmarshal(body, &reviewed); err != nil {
		t.Fatal(err)
	}
	if reviewed.LedgerStatus != revlabstore.LedgerStatusReviewed || reviewed.ReviewedBy == "" || reviewed.ReviewedAt == nil {
		t.Fatalf("expected reviewed_by & reviewed_at set, got %+v", reviewed)
	}

	code, body = rs.do(t, http.MethodPatch, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/review?project_id=bproj-ledger", map[string]any{
		"ledger_status":      "conflicted",
		"contradicting_refs": []string{"trace:server_reject_2"},
		"note":               "Server rejected replayed ciphertext",
	})
	if code != http.StatusOK {
		t.Fatalf("review -> conflicted = %d: %s", code, body)
	}

	// Cross-project replay attempt MUST fail (404).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/replay?project_id=bproj-other", nil)
	if code != http.StatusNotFound {
		t.Fatalf("cross-project replay expected 404, got %d: %s", code, body)
	}

	// Replay inside bproj-ledger.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/research/entries/"+entry.ID+"/replay?project_id=bproj-ledger", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /replay = %d: %s", code, body)
	}
	var replay ResearchReplayResponse
	if err := json.Unmarshal(body, &replay); err != nil {
		t.Fatal(err)
	}
	if replay.Entry.LedgerStatus != revlabstore.LedgerStatusConflicted {
		t.Fatalf("expected entry status conflicted, got %q", replay.Entry.LedgerStatus)
	}
	if replay.TargetIdentity.SHA256 != tgt.SHA256 || replay.TargetIdentity.Arch != "arm64-v8a" {
		t.Fatalf("unexpected target_identity: %+v", replay.TargetIdentity)
	}
	hasTech := func(sub string) bool {
		for _, dt := range replay.TargetIdentity.DetectedTechniques {
			if strings.Contains(strings.ToLower(dt.ID), sub) || strings.Contains(strings.ToLower(dt.Label), sub) {
				return true
			}
			for _, sig := range dt.MatchedSignals {
				if strings.Contains(strings.ToLower(sig), sub) {
					return true
				}
			}
		}
		return false
	}
	if !hasTech("ollvm") || !hasTech("ssl") {
		t.Fatalf("expected structured detected_techniques to contain ollvm and ssl pinning, got %+v", replay.TargetIdentity.DetectedTechniques)
	}
	if len(replay.LinkedNodes) != 1 || replay.LinkedNodes[0].ID != "native:libsec.so!sub_4010" || replay.LinkedNodes[0].Layer == "" {
		t.Fatalf("expected 1 canonical linked node sub_4010, got %+v", replay.LinkedNodes)
	}
	if len(replay.Revisions) < 3 {
		t.Fatalf("expected >=3 chronological revisions (created, reviewed, conflicted), got %+v", replay.Revisions)
	}
	if replay.Revisions[0].Action != "created" || replay.Revisions[len(replay.Revisions)-1].ToState != "conflicted" {
		t.Fatalf("unexpected revision sequence: %+v", replay.Revisions)
	}
	for _, ev := range replay.TimelineEvents {
		if strings.Contains(ev.Title, "Leaked other project") {
			t.Fatalf("cross-project timeline event leaked into replay: %+v", ev)
		}
	}
	if len(replay.TimelineEvents) < 3 {
		t.Fatalf("expected >=3 timeline events (dynamic_trace + 2 reviews), got %d", len(replay.TimelineEvents))
	}
}

func TestRevlabV22LiveMemoryProxyStructDecodeAndDebugSessions(t *testing.T) {
	const hostToken = "v22-live-mem-secret"
	var (
		mu       sync.Mutex
		seenReqs []string
	)
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+hostToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenReqs = append(seenReqs, r.Method+" "+r.URL.Path+" "+string(rawBody))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/devices/emu-5554/memory/read":
			// Return little-endian magic=0x11223344 (44332211) + flags=0x0007 (0700) + padding (0000) + 8-byte ptr=0x0000007f12345678
			_, _ = w.Write([]byte(`{"ok":true,"address":"0x7f001000","size":16,"hex":"4433221107000000785634127f000000"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/debug/sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"session_id":"dbg-sess-1","backend":"lldb","status":"ready"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/debug/sessions/dbg-sess-1/exec":
			_, _ = w.Write([]byte(`{"session_id":"dbg-sess-1","output":"x0 = 0x0000007f001000"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/debug/sessions/dbg-sess-1":
			_, _ = w.Write([]byte(`{"ok":true,"closed":"dbg-sess-1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	ctx := context.Background()
	st := rs.s.revlabSvc().store

	if err := st.UpsertHost(ctx, revlabstore.HostRecord{
		ID:       "host-lab",
		Name:     "Lab Host",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		Devices:  []revlab.DeviceSummary{{ID: "emu-5554", Platform: revlab.PlatformAndroid, Online: true}},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{
		ID:       "tgt-mem",
		Kind:     revlab.KindAPK,
		Platform: revlab.PlatformAndroid,
		SHA256:   strings.Repeat("b", 64),
		Label:    "com.example.memapp",
		Meta:     map[string]any{"source_host_id": "host-lab", "source_device_id": "emu-5554", "package": "com.example.memapp"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertStruct(ctx, revlabstore.StructRecord{
		ID:       "st-session",
		TargetID: "tgt-mem",
		Name:     "SessionCtx",
		Fields: []callgraph.StructField{
			{Offset: 0, Name: "magic", Type: "u32"},
			{Offset: 4, Name: "flags", Type: "u16"},
			{Offset: 8, Name: "vtable", Type: "ptr"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. POST /api/revlab/targets/tgt-mem/memory/read with struct_id -> raw hex + decoded_fields!
	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-mem/memory/read", map[string]any{
		"address":    "0x7f001000",
		"size":       16,
		"struct_id":  "st-session",
		"endianness": "little",
		"ptr_size":   8,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /memory/read = %d: %s", code, body)
	}
	var memResp struct {
		OK            bool                     `json:"ok"`
		Hex           string                   `json:"hex"`
		StructID      string                   `json:"struct_id"`
		DecodedFields []callgraph.DecodedField `json:"decoded_fields"`
	}
	if err := json.Unmarshal(body, &memResp); err != nil {
		t.Fatal(err)
	}
	if !memResp.OK || memResp.Hex != "4433221107000000785634127f000000" || memResp.StructID != "st-session" {
		t.Fatalf("unexpected memory/read response: %+v", memResp)
	}
	if len(memResp.DecodedFields) != 3 {
		t.Fatalf("expected 3 decoded fields, got %+v", memResp.DecodedFields)
	}
	if !strings.Contains(memResp.DecodedFields[0].Value, "0x11223344") {
		t.Fatalf("expected magic decoded as 0x11223344, got %+v", memResp.DecodedFields[0])
	}
	if !strings.Contains(memResp.DecodedFields[2].Value, "0x0000007f12345678") && !strings.Contains(memResp.DecodedFields[2].Value, "0x7f12345678") {
		t.Fatalf("expected ptr decoded as 0x7f12345678, got %+v", memResp.DecodedFields[2])
	}

	// 2. Stateful debug session create -> exec -> delete proxy round-trip.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-mem/debug/sessions", map[string]any{
		"backend": "lldb",
		"pid":     1234,
	})
	if code != http.StatusCreated || !strings.Contains(string(body), "dbg-sess-1") {
		t.Fatalf("POST /debug/sessions = %d: %s", code, body)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-mem/debug/sessions/dbg-sess-1/exec", map[string]any{
		"command": "register read x0",
	})
	if code != http.StatusOK || !strings.Contains(string(body), "0x0000007f001000") {
		t.Fatalf("POST /debug/sessions/exec = %d: %s", code, body)
	}
	code, body = rs.do(t, http.MethodDelete, "/api/revlab/targets/tgt-mem/debug/sessions/dbg-sess-1", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "dbg-sess-1") {
		t.Fatalf("DELETE /debug/sessions = %d: %s", code, body)
	}
}

func TestRevlabV22FridaBacktraceAndRegisterNativesIngestion(t *testing.T) {
	const hostToken = "v22-frida-token"
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/devices/emu-5554/frida/trace" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"ok": true,
				"device_id": "emu-5554",
				"package": "com.example.traceapp",
				"pid": 4321,
				"hooked_count": 2,
				"hits": [
					{
						"node_id": "native:libcore.so!sub_2000",
						"name": "sub_2000",
						"lang": "native",
						"pkg": "libcore.so",
						"addr": "0x2000",
						"caller_id": "java:com.example.traceapp.AuthMgr.sign",
						"caller_name": "AuthMgr.sign",
						"hit_count": 3,
						"stack_frames": [
							{"node_id": "java:com.example.traceapp.AuthMgr.sign", "name": "AuthMgr.sign", "lang": "java"},
							{"node_id": "java:com.example.traceapp.LoginActivity.onClick", "name": "LoginActivity.onClick", "lang": "java"}
						]
					}
				],
				"jni_registrations": [
					{
						"java_node_id": "java:com.example.traceapp.NativeBridge.nativeSign",
						"java_class": "com.example.traceapp.NativeBridge",
						"java_method": "nativeSign",
						"signature": "([B)[B",
						"native_node_id": "native:libcore.so!sub_2000",
						"native_name": "sub_2000",
						"native_addr": "0x2000",
						"module": "libcore.so",
						"fn_ptr": "0x7f10002000"
					}
				]
			}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	ctx := context.Background()
	st := rs.s.revlabSvc().store

	if err := st.UpsertHost(ctx, revlabstore.HostRecord{
		ID: "host-frida", Name: "Frida Host", OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
		Endpoint: mockHostd.URL, Online: true,
		Devices:  []revlab.DeviceSummary{{ID: "emu-5554", Platform: revlab.PlatformAndroid, Online: true}},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{
		ID: "tgt-frida", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		SHA256: strings.Repeat("c", 64), Label: "com.example.traceapp",
		Meta: map[string]any{"source_host_id": "host-frida", "source_device_id": "emu-5554", "package": "com.example.traceapp"},
	}); err != nil {
		t.Fatal(err)
	}
	g := callgraph.New("tgt-frida")
	g.MergeStatic([]callgraph.Node{
		{ID: "native:libcore.so!sub_2000", Name: "sub_2000", Lang: callgraph.LangNative, Pkg: "libcore.so", Addr: "0x2000"},
	}, nil)
	if err := st.SaveCallGraph(ctx, "tgt-frida", g); err != nil {
		t.Fatal(err)
	}

	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-frida/dynamic-trace", map[string]any{
		"device_id":    "emu-5554",
		"package":      "com.example.traceapp",
		"duration_sec": 3,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /dynamic-trace = %d: %s", code, body)
	}

	gAfter, err := st.LoadCallGraph(ctx, "tgt-frida")
	if err != nil {
		t.Fatal(err)
	}

	// Verify EdgeDynamic caller_id -> hit.NodeID
	if _, ok := gAfter.Edge("java:com.example.traceapp.AuthMgr.sign", "native:libcore.so!sub_2000", callgraph.EdgeDynamic); !ok {
		t.Fatalf("expected EdgeDynamic AuthMgr.sign -> sub_2000, edges=%+v", gAfter.Edges())
	}
	// Verify EdgeDynamic backtrace chain LoginActivity.onClick -> AuthMgr.sign
	if _, ok := gAfter.Edge("java:com.example.traceapp.LoginActivity.onClick", "java:com.example.traceapp.AuthMgr.sign", callgraph.EdgeDynamic); !ok {
		t.Fatalf("expected EdgeDynamic backtrace edge LoginActivity.onClick -> AuthMgr.sign, edges=%+v", gAfter.Edges())
	}
	// Verify EdgeJNI java_node_id -> native_node_id with Meta["register_natives"] == true
	jniEdge, ok := gAfter.Edge("java:com.example.traceapp.NativeBridge.nativeSign", "native:libcore.so!sub_2000", callgraph.EdgeJNI)
	if !ok {
		t.Fatalf("expected EdgeJNI from RegisterNatives, edges=%+v", gAfter.Edges())
	}
	if !revlabMetaBool(jniEdge.Meta, "register_natives") {
		t.Fatalf("expected Meta[register_natives]=true on JNI edge, got %+v", jniEdge.Meta)
	}
}

func TestRevlabV22BlutterAdapterImportEndpoint(t *testing.T) {
	ctx := context.Background()
	rs := newRevlabTestServer(t, "", "")
	st := rs.s.revlabSvc().store

	if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{
		ID: "tgt-flutter-ios", Kind: revlab.KindIPA, Platform: revlab.PlatformIOS,
		SHA256: strings.Repeat("d", 64), Label: "Runner.ipa",
	}); err != nil {
		t.Fatal(err)
	}

	code, body := rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-flutter-ios/adapters/import", map[string]any{
		"adapter": "flutter",
		"payload_json": map[string]any{
			"classes": []map[string]any{
				{
					"name":    "CheckoutService",
					"library": "package:shop/checkout.dart",
					"methods": []map[string]any{
						{"name": "submitOrder", "offset": "0x310400"},
					},
				},
			},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("POST /adapters/import(flutter) = %d: %s", code, body)
	}
	g, err := st.LoadCallGraph(ctx, "tgt-flutter-ios")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := g.Node("module:App.framework/App"); !ok {
		t.Fatalf("expected module:App.framework/App for iOS Flutter import, nodes=%+v", g.Nodes())
	}
	foundDart := false
	for _, n := range g.Nodes() {
		if n.Lang == callgraph.LangDart && n.Addr == "0x310400" {
			foundDart = true
		}
	}
	if !foundDart {
		t.Fatalf("expected LangDart node at 0x310400")
	}
}
