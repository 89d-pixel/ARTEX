package store

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
)

func TestMigration0006Registered(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatalf("Migrations: %v", err)
	}
	found := false
	for _, m := range migs {
		if m.Version == 6 && m.Name == "0006_task_scoped_callgraph.sql" {
			found = true
			for _, want := range []string{"source_task_id", "task_ids", "meta_json", "idx_revlab_cg_nodes_task_ids", "idx_revlab_cg_edges_task_ids", "idx_revlab_research_lines_project_id"} {
				if !strings.Contains(m.SQL, want) {
					t.Fatalf("migration 0006 missing %q", want)
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected migration 0006_task_scoped_callgraph.sql in %+v", migs)
	}
}

func TestSaveCallGraphMergeParityAndTaskSubgraphStats(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()

	// Save pass 1: Task 10 with reviewed symbol and tags.
	g1 := callgraph.New("tgt-parity")
	g1.Merge([]callgraph.Node{
		{
			ID:           "fn:verify",
			Name:         "sub_1000",
			Lang:         callgraph.LangNative,
			Addr:         "0x1000",
			HitCount:     3,
			SourceTaskID: 10,
			Meta: map[string]any{
				"semantic_name":   "verifyAuthSig",
				"symbol_reviewed": true,
				"tags":            []string{"auth"},
				"static_evidence": []string{"ev1"},
			},
		},
		{ID: "fn:only10", Name: "only10", SourceTaskID: 10},
		{ID: "fn:only10_leaf", Name: "only10_leaf", SourceTaskID: 10},
	}, []callgraph.Edge{
		{SrcID: "fn:verify", DstID: "fn:only10", Kind: callgraph.EdgeStatic, SourceTaskID: 10},
	})
	if err := s.SaveCallGraph(ctx, "tgt-parity", g1); err != nil {
		t.Fatalf("SaveCallGraph 1: %v", err)
	}

	// Save pass 2: Task 20 enriches fn:verify with unreviewed semantic_name & new tag.
	g2 := callgraph.New("tgt-parity")
	g2.Merge([]callgraph.Node{
		{
			ID:           "fn:verify",
			SourceTaskID: 20,
			IntentIDs:    []int64{7},
			Meta: map[string]any{
				"semantic_name":   "wrongAutoGuess",
				"symbol_reviewed": false,
				"tags":            []string{"crypto"},
				"static_evidence": []string{"ev2"},
			},
		},
	}, []callgraph.Edge{
		{SrcID: "fn:verify", DstID: "fn:only10", Kind: callgraph.EdgeStatic, SourceTaskID: 20},
	})
	if err := s.SaveCallGraph(ctx, "tgt-parity", g2); err != nil {
		t.Fatalf("SaveCallGraph 2: %v", err)
	}

	loaded, err := s.LoadCallGraph(ctx, "tgt-parity")
	if err != nil {
		t.Fatalf("LoadCallGraph: %v", err)
	}
	n, ok := loaded.Node("fn:verify")
	if !ok {
		t.Fatalf("fn:verify missing")
	}
	if n.Meta["semantic_name"] != "verifyAuthSig" || n.Meta["symbol_reviewed"] != true {
		t.Fatalf("human-reviewed symbol was clobbered: %+v", n.Meta)
	}
	if n.SourceTaskID != 10 || len(n.TaskIDs) != 2 || n.TaskIDs[0] != 10 || n.TaskIDs[1] != 20 {
		t.Fatalf("unexpected task attribution: src=%d ids=%v", n.SourceTaskID, n.TaskIDs)
	}
	if len(n.IntentIDs) != 1 || n.IntentIDs[0] != 7 {
		t.Fatalf("unexpected intent_ids: %v", n.IntentIDs)
	}

	stats, err := s.CountTaskSubgraphStats(ctx, "tgt-parity")
	if err != nil {
		t.Fatalf("CountTaskSubgraphStats: %v", err)
	}
	if stats[10] != (TaskSubgraphCount{TaskID: 10, Nodes: 3, Edges: 1}) {
		t.Fatalf("unexpected stats[10]: %+v", stats[10])
	}
	// Edge (fn:verify -> fn:only10) in Task 20 pulls fn:only10 as placeholder inheriting TaskID 20.
	if stats[20] != (TaskSubgraphCount{TaskID: 20, Nodes: 2, Edges: 1}) {
		t.Fatalf("unexpected stats[20]: %+v", stats[20])
	}
}

func TestStrictResearchProjectIsolationAndProjectReferences(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	if err := s.UpsertTarget(ctx, TargetRecord{
		ID: "tgt-iso", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		SHA256: "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
	}); err != nil {
		t.Fatal(err)
	}

	// SHA256 normalized to lowercase on UpsertTarget.
	gotT, ok, err := s.FindTargetBySHA256(ctx, "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	if err != nil || !ok || gotT.SHA256 != strings.ToLower(gotT.SHA256) {
		t.Fatalf("SHA256 normalization failed: %+v ok=%v err=%v", gotT, ok, err)
	}

	// Create unscoped + project-a + project-b research lines and entries.
	for _, proj := range []string{"", "proj-a", "proj-b"} {
		if _, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
			ID: "line-" + proj, TargetID: "tgt-iso", ProjectID: proj, Title: "Line " + proj,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpsertResearchEntry(ctx, ResearchEntryRecord{
			ID: "entry-" + proj, TargetID: "tgt-iso", LineID: "line-" + proj, Title: "Entry " + proj,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Empty project_id MUST strictly return ONLY unscoped records (NEVER leak proj-a / proj-b).
	unscopedLines, err := s.ListResearchLinesByScope(ctx, "tgt-iso", "")
	if err != nil || len(unscopedLines) != 1 || unscopedLines[0].ProjectID != "" {
		t.Fatalf("empty project_id leaked scoped lines: %+v err=%v", unscopedLines, err)
	}
	unscopedEntries, err := s.ListResearchEntriesByScope(ctx, "tgt-iso", "")
	if err != nil || len(unscopedEntries) != 1 || unscopedEntries[0].LineID != "line-" {
		t.Fatalf("empty project_id leaked scoped entries: %+v err=%v", unscopedEntries, err)
	}

	// HasOtherProjectReferences check.
	if _, err := s.CreateBusinessProject(ctx, BusinessProjectRecord{ID: "proj-a", Name: "A"}, []string{"tgt-iso"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateBusinessProject(ctx, BusinessProjectRecord{ID: "proj-b", Name: "B"}, []string{"tgt-iso"}); err != nil {
		t.Fatal(err)
	}
	hasOther, err := s.HasOtherProjectReferences(ctx, "tgt-iso", "proj-a")
	if err != nil || !hasOther {
		t.Fatalf("expected HasOtherProjectReferences=true when proj-b also references target, got %v err=%v", hasOther, err)
	}
	if _, err := s.DetachProjectObject(ctx, "proj-b", "tgt-iso"); err != nil {
		t.Fatal(err)
	}
	hasOther, err = s.HasOtherProjectReferences(ctx, "tgt-iso", "proj-a")
	if err != nil || hasOther {
		t.Fatalf("expected HasOtherProjectReferences=false after detaching proj-b, got %v err=%v", hasOther, err)
	}
}

func TestStoreParityFixesSearchEntitiesDevicesSymbolsDeepCopy(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	meta := map[string]any{"nested": map[string]any{"k": "orig"}}
	if err := s.UpsertTarget(ctx, TargetRecord{ID: "tgt-1", Meta: meta}); err != nil {
		t.Fatal(err)
	}
	// Deep copy isolation on TargetRecord.Meta.
	meta["nested"].(map[string]any)["k"] = "mutated"
	gotT, _, _ := s.GetTargetByID(ctx, "tgt-1")
	if gotT.Meta["nested"].(map[string]any)["k"] != "orig" {
		t.Fatalf("TargetRecord.Meta shallow copy leaked mutation")
	}

	// SearchTimelineEvents matches "<clinit>" and "->" without HTML escaping mismatch.
	if _, err := s.AppendTimelineEvent(ctx, TimelineEvent{
		TargetID: "tgt-1",
		Kind:     "trace",
		Title:    "jvm init",
		Payload:  map[string]any{"sym": "Lcom/demo/Guard;-><clinit>()V"},
	}); err != nil {
		t.Fatal(err)
	}
	hits, err := s.SearchTimelineEvents(ctx, "tgt-1", "<clinit>", 10)
	if err != nil || len(hits) != 1 {
		t.Fatalf("SearchTimelineEvents failed to match <clinit>: %+v err=%v", hits, err)
	}
	hits2, err := s.SearchTimelineEvents(ctx, "tgt-1", "->", 10)
	if err != nil || len(hits2) != 1 {
		t.Fatalf("SearchTimelineEvents failed to match '->': %+v err=%v", hits2, err)
	}

	// UpsertEntities memory atomicity: missing second target must NOT write first entity.
	err = s.UpsertEntities(ctx, []EntityRecord{
		{ID: "e1", TargetID: "tgt-1", Kind: "k", Name: "n1"},
		{ID: "e2", TargetID: "tgt-missing", Kind: "k", Name: "n2"},
	})
	if err == nil {
		t.Fatalf("expected UpsertEntities to fail on missing target")
	}
	ents, _ := s.ListEntities(ctx, "tgt-1", "")
	if len(ents) != 0 {
		t.Fatalf("UpsertEntities partially mutated memory before failing: %+v", ents)
	}

	// Device session memory key uses NUL separator (no collision with colons).
	if err := s.SetDeviceController(ctx, DeviceSession{HostID: "h:a", DeviceID: "b", Controller: "operator"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeviceController(ctx, DeviceSession{HostID: "h", DeviceID: "a:b", Controller: "agent"}); err != nil {
		t.Fatal(err)
	}
	s1, ok1, _ := s.GetDeviceSession(ctx, "h:a", "b")
	s2, ok2, _ := s.GetDeviceSession(ctx, "h", "a:b")
	if !ok1 || !ok2 || s1.Controller != "operator" || s2.Controller != "agent" {
		t.Fatalf("device session colon key collision: s1=%+v s2=%+v", s1, s2)
	}

	// Symbol mapping normalizes spaced JNI descriptors.
	m, err := s.UpsertSymbolMapping(ctx, SymbolMappingRecord{
		TargetID:     "tgt-1",
		SymbolID:     "Lcom/demo/Foo;->bar([B [B)Z",
		SemanticName: "verifyBytes",
		Reviewed:     true,
	})
	if err != nil {
		t.Fatalf("UpsertSymbolMapping: %v", err)
	}
	if m.SymbolID != "Lcom/demo/Foo;->bar([B[B)Z" {
		t.Fatalf("expected normalized SymbolID, got %q", m.SymbolID)
	}
}

func TestStoreX1ScopedResearchCASVerificationAndTimelineFromSeq(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	if err := s.UpsertTarget(ctx, TargetRecord{ID: "tgt-x1"}); err != nil {
		t.Fatal(err)
	}

	// 1. P0-01: Scoped research store operations strictly enforce exact project_id equality.
	lineA, err := s.UpsertResearchLine(ctx, ResearchLineRecord{ID: "line-a", TargetID: "tgt-x1", ProjectID: "proj-a", Title: "A"})
	if err != nil {
		t.Fatal(err)
	}
	entA, err := s.UpsertResearchEntryByScope(ctx, "proj-a", ResearchEntryRecord{
		ID: "ent-a", TargetID: "tgt-x1", LineID: lineA.ID, Kind: "fact", Title: "Secret A",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Empty project_id and wrong project_id must fail to read/write/delete proj-a records.
	if _, found, err := s.GetResearchLineByScope(ctx, "tgt-x1", "", lineA.ID); err != nil || found {
		t.Fatalf("GetResearchLineByScope empty projectID matched proj-a line: found=%v err=%v", found, err)
	}
	if _, err := s.UpsertResearchEntryByScope(ctx, "", ResearchEntryRecord{
		ID: entA.ID, TargetID: "tgt-x1", LineID: lineA.ID, Kind: "fact", Title: "Hijack",
	}); err == nil {
		t.Fatalf("expected UpsertResearchEntryByScope with empty projectID to fail on proj-a line")
	}
	if deleted, err := s.DeleteResearchEntryByScope(ctx, "tgt-x1", "", entA.ID); err != nil || deleted {
		t.Fatalf("DeleteResearchEntryByScope with empty projectID deleted proj-a entry: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := s.DeleteResearchLineByScope(ctx, "tgt-x1", "", lineA.ID); err != nil || deleted {
		t.Fatalf("DeleteResearchLineByScope with empty projectID deleted proj-a line: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := s.DeleteResearchEntryByScope(ctx, "tgt-x1", "proj-b", entA.ID); err != nil || deleted {
		t.Fatalf("DeleteResearchEntryByScope with proj-b deleted proj-a entry: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := s.DeleteResearchEntryByScope(ctx, "tgt-x1", "proj-a", entA.ID); err != nil || !deleted {
		t.Fatalf("DeleteResearchEntryByScope with proj-a failed: deleted=%v err=%v", deleted, err)
	}
	if deleted, err := s.DeleteResearchLineByScope(ctx, "tgt-x1", "proj-a", lineA.ID); err != nil || !deleted {
		t.Fatalf("DeleteResearchLineByScope with proj-a failed: deleted=%v err=%v", deleted, err)
	}

	// 2. P1-01: Concurrent TransitionVerificationPlan CAS guarantees exactly one winner.
	if _, err := s.UpsertVerificationPlan(ctx, VerificationPlan{
		ID: "vp-cas", TargetID: "tgt-x1", Title: "CAS Test", Mode: "controlled_arg_test", Status: "pending_approval",
	}); err != nil {
		t.Fatal(err)
	}
	var approvedWins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := s.TransitionVerificationPlan(ctx, "tgt-x1", "vp-cas", []string{"pending_approval"}, func(p *VerificationPlan) error {
				p.Status = "approved"
				return nil
			})
			if err != nil {
				t.Errorf("TransitionVerificationPlan approve error: %v", err)
				return
			}
			if ok {
				approvedWins.Add(1)
			}
		}()
	}
	wg.Wait()
	if approvedWins.Load() != 1 {
		t.Fatalf("expected exactly 1 CAS approve winner, got %d", approvedWins.Load())
	}

	var runWins atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := s.TransitionVerificationPlan(ctx, "tgt-x1", "vp-cas", []string{"approved", "draft"}, func(p *VerificationPlan) error {
				p.Status = "running"
				return nil
			})
			if err != nil {
				t.Errorf("TransitionVerificationPlan run error: %v", err)
				return
			}
			if ok {
				runWins.Add(1)
			}
		}()
	}
	wg.Wait()
	if runWins.Load() != 1 {
		t.Fatalf("expected exactly 1 CAS run claim winner, got %d", runWins.Load())
	}

	// 3. P1-2: ListTimelineEventsFrom retrieves inclusive historical prefix even when > 1000 events exist.
	for i := 1; i <= 1050; i++ {
		if _, err := s.AppendTimelineEvent(ctx, TimelineEvent{
			TargetID: "tgt-x1", Kind: "note", Title: "ev",
		}); err != nil {
			t.Fatal(err)
		}
	}
	head, err := s.ListTimelineEventsFrom(ctx, "tgt-x1", 1, "", 60)
	if err != nil {
		t.Fatalf("ListTimelineEventsFrom: %v", err)
	}
	if len(head) != 60 || head[0].Seq != 1 || head[59].Seq != 60 {
		t.Fatalf("expected seq 1..60, got len=%d first=%d last=%d", len(head), head[0].Seq, head[len(head)-1].Seq)
	}
}
