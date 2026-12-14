package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
)

func TestWorkbenchMigration0005Registered(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatalf("Migrations: %v", err)
	}
	var found *Migration
	for i := range migs {
		if migs[i].Version == 5 {
			found = &migs[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected migration version 5, got %d migrations", len(migs))
	}
	if found.Name != "0005_workbench_extensions.sql" {
		t.Fatalf("unexpected migration 5 name: %s", found.Name)
	}
	for _, table := range []string{
		"revlab_struct_defs",
		"revlab_verification_plans",
		"revlab_baselines",
		"revlab_timeline_events",
		"revlab_target_policies",
	} {
		if !strings.Contains(found.SQL, table) {
			t.Fatalf("migration 0005 missing table %s", table)
		}
	}
}

func TestWorkbenchStructsCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	saved, err := s.UpsertStruct(ctx, StructRecord{
		ID:           "st-1",
		TargetID:     "tgt-1",
		Name:         "PacketHeader",
		BaseAddr:     "0x7f1000",
		ProtocolHint: "tlv",
		Fields: []callgraph.StructField{
			{Offset: 0, Name: "magic", Type: "uint32", Endian: "little", Verified: true},
			{Offset: 4, Name: "len", Type: "uint16", Endian: "big"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertStruct: %v", err)
	}
	if saved.CreatedAt.IsZero() || len(saved.Fields) != 2 {
		t.Fatalf("unexpected saved struct: %+v", saved)
	}

	// Mutating returned slice must not affect store state.
	saved.Fields[0].Name = "mutated"
	got, ok, err := s.GetStruct(ctx, "tgt-1", "st-1")
	if err != nil || !ok || got.Fields[0].Name != "magic" {
		t.Fatalf("expected isolated struct copy, got=%+v ok=%v err=%v", got, ok, err)
	}

	now = now.Add(time.Minute)
	if _, err := s.UpsertStruct(ctx, StructRecord{
		ID:       "st-2",
		TargetID: "tgt-1",
		Name:     "SessionCtx",
	}); err != nil {
		t.Fatalf("UpsertStruct 2: %v", err)
	}

	list, err := s.ListStructs(ctx, "tgt-1")
	if err != nil || len(list) != 2 || list[0].ID != "st-2" {
		t.Fatalf("expected 2 structs newest first, got=%+v err=%v", list, err)
	}

	deleted, err := s.DeleteStruct(ctx, "tgt-1", "st-1")
	if err != nil || !deleted {
		t.Fatalf("DeleteStruct: deleted=%v err=%v", deleted, err)
	}
	deletedAgain, err := s.DeleteStruct(ctx, "tgt-1", "st-1")
	if err != nil || deletedAgain {
		t.Fatalf("expected second delete false, got deleted=%v err=%v", deletedAgain, err)
	}
}

func TestWorkbenchVerificationPlansCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	now := time.Date(2026, 12, 12, 14, 10, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	plan, err := s.UpsertVerificationPlan(ctx, VerificationPlan{
		ID:       "vp-1",
		TargetID: "tgt-1",
		LineID:   "line-1",
		NodeID:   "jni:libguard.so!verify",
		Title:    "Boundary check for verify()",
		TestMatrix: []map[string]any{
			{"case": "zero_len", "input": ""},
			{"case": "max_int", "input": "2147483647"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertVerificationPlan: %v", err)
	}
	if plan.Mode != "offline_boundary" || plan.Status != "draft" {
		t.Fatalf("expected default mode/status, got %+v", plan)
	}

	approvedAt := now.Add(2 * time.Minute)
	plan.Status = "completed"
	plan.ApprovedBy = "analyst-leo"
	plan.ApprovedAt = &approvedAt
	plan.RestoreStatus = "verified"
	plan.Verdict = "server_enforced"
	plan.Results = map[string]any{"passed": 2, "crashes": 0}
	plan.Attribution = map[string]any{"stack_match": true}

	if _, err := s.UpsertVerificationPlan(ctx, plan); err != nil {
		t.Fatalf("UpsertVerificationPlan update: %v", err)
	}

	got, ok, err := s.GetVerificationPlan(ctx, "tgt-1", "vp-1")
	if err != nil || !ok {
		t.Fatalf("GetVerificationPlan: ok=%v err=%v", ok, err)
	}
	if got.Verdict != "server_enforced" || got.ApprovedBy != "analyst-leo" || got.ApprovedAt == nil {
		t.Fatalf("unexpected verification plan: %+v", got)
	}

	list, err := s.ListVerificationPlans(ctx, "tgt-1")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListVerificationPlans: len=%d err=%v", len(list), err)
	}
}

func TestWorkbenchBaselinesCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	now := time.Date(2026, 12, 12, 14, 20, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	g := callgraph.New("tgt-1")
	g.Merge([]callgraph.Node{{ID: "n1", Name: "foo"}}, nil)
	snap := callgraph.FreezeBaseline("base-1", "v1.0", "abcd", g, nil, map[string]string{"n1": "fooSem"})

	rec, err := s.CreateBaseline(ctx, BaselineRecord{
		ID:       "base-1",
		TargetID: "tgt-1",
		Snapshot: *snap,
	})
	if err != nil {
		t.Fatalf("CreateBaseline: %v", err)
	}
	if rec.NodeCount != 1 || rec.Label != "v1.0" || rec.TargetSHA256 != "abcd" {
		t.Fatalf("unexpected baseline record: %+v", rec)
	}
	// Duplicate ID must fail.
	if _, err := s.CreateBaseline(ctx, BaselineRecord{ID: "base-1", TargetID: "tgt-1", Snapshot: *snap}); err == nil {
		t.Fatalf("expected duplicate baseline creation to fail")
	}

	got, ok, err := s.GetBaseline(ctx, "tgt-1", "base-1")
	if err != nil || !ok || got.Snapshot.ReviewedSymbols["n1"] != "fooSem" {
		t.Fatalf("GetBaseline mismatch: got=%+v ok=%v err=%v", got, ok, err)
	}

	list, err := s.ListBaselines(ctx, "tgt-1")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListBaselines: len=%d err=%v", len(list), err)
	}
}

func TestWorkbenchTimelineMonotonicAndConcurrent(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()

	// Concurrent appends to two distinct targets verify race safety and per-target monotonic seq.
	const nEvents = 25
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < nEvents; i++ {
			kind := "dynamic_hit"
			if i%2 == 0 {
				kind = "packet"
			}
			if _, err := s.AppendTimelineEvent(ctx, TimelineEvent{
				TargetID: "tgt-a",
				Kind:     kind,
				Title:    "event",
				Payload:  map[string]any{"idx": i},
			}); err != nil {
				t.Errorf("AppendTimelineEvent tgt-a: %v", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if _, err := s.AppendTimelineEvent(ctx, TimelineEvent{
				TargetID: "tgt-b",
				Kind:     "graph_update",
				Title:    "event-b",
			}); err != nil {
				t.Errorf("AppendTimelineEvent tgt-b: %v", err)
			}
		}
	}()
	wg.Wait()

	allA, err := s.ListTimelineEvents(ctx, "tgt-a", 0, "", 100)
	if err != nil || len(allA) != nEvents {
		t.Fatalf("expected %d events for tgt-a, got %d err=%v", nEvents, len(allA), err)
	}
	for i, ev := range allA {
		if ev.Seq != int64(i+1) {
			t.Fatalf("expected strictly monotonic seq %d, got %d", i+1, ev.Seq)
		}
	}

	// Gap backfill: sinceSeq=20 should return seqs 21..25.
	tail, err := s.ListTimelineEvents(ctx, "tgt-a", 20, "", 10)
	if err != nil || len(tail) != 5 || tail[0].Seq != 21 || tail[4].Seq != 25 {
		t.Fatalf("unexpected sinceSeq backfill: %+v err=%v", tail, err)
	}

	// Kind filter + limit.
	pkts, err := s.ListTimelineEvents(ctx, "tgt-a", 0, "packet", 3)
	if err != nil || len(pkts) != 3 {
		t.Fatalf("expected 3 packet events, got %d err=%v", len(pkts), err)
	}
	for _, ev := range pkts {
		if ev.Kind != "packet" {
			t.Fatalf("unexpected kind %q", ev.Kind)
		}
	}

	// Independent sequence per target.
	allB, err := s.ListTimelineEvents(ctx, "tgt-b", 0, "", 50)
	if err != nil || len(allB) != 10 || allB[0].Seq != 1 || allB[9].Seq != 10 {
		t.Fatalf("expected independent 1..10 seq for tgt-b, got %+v err=%v", allB, err)
	}
}

func TestWorkbenchTargetPolicyDefaultsValidationAndCascade(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()

	// Default policy when unconfigured.
	def, err := s.GetTargetPolicy(ctx, "tgt-pol")
	if err != nil {
		t.Fatalf("GetTargetPolicy default: %v", err)
	}
	if def.AuthMode != "read_only" || def.EgressMode != "redacted_only" || !def.RequireApproval {
		t.Fatalf("unexpected default policy: %+v", def)
	}

	// Reject invalid modes.
	if _, err := s.UpsertTargetPolicy(ctx, TargetPolicy{TargetID: "tgt-pol", AuthMode: "root_all"}); err == nil {
		t.Fatalf("expected invalid auth_mode error")
	}
	if _, err := s.UpsertTargetPolicy(ctx, TargetPolicy{TargetID: "tgt-pol", EgressMode: "leaked"}); err == nil {
		t.Fatalf("expected invalid egress_mode error")
	}

	// Persist valid policy.
	saved, err := s.UpsertTargetPolicy(ctx, TargetPolicy{
		TargetID:        "tgt-pol",
		AuthMode:        "authorized_test",
		EgressMode:      "local_only",
		AllowedHosts:    []string{"host-lab-1"},
		RequireApproval: true,
		Notes:           "Lab device authorized for boundary tests",
	})
	if err != nil {
		t.Fatalf("UpsertTargetPolicy: %v", err)
	}
	if saved.AuthMode != "authorized_test" || saved.EgressMode != "local_only" {
		t.Fatalf("unexpected saved policy: %+v", saved)
	}

	// Verify DeleteTarget cascades all workbench records for the deleted target.
	if err := s.UpsertTarget(ctx, TargetRecord{
		ID:       "tgt-pol",
		Kind:     revlab.KindAPK,
		Platform: revlab.PlatformAndroid,
		SHA256:   "1111111111111111111111111111111111111111111111111111111111111111",
	}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}
	_, _ = s.UpsertStruct(ctx, StructRecord{ID: "s1", TargetID: "tgt-pol", Name: "S"})
	_, _ = s.UpsertVerificationPlan(ctx, VerificationPlan{ID: "v1", TargetID: "tgt-pol", Title: "V"})
	_, _ = s.CreateBaseline(ctx, BaselineRecord{ID: "b1", TargetID: "tgt-pol"})
	_, _ = s.AppendTimelineEvent(ctx, TimelineEvent{TargetID: "tgt-pol", Kind: "test"})

	deleted, err := s.DeleteTarget(ctx, "tgt-pol")
	if err != nil || !deleted {
		t.Fatalf("DeleteTarget: deleted=%v err=%v", deleted, err)
	}
	if structs, _ := s.ListStructs(ctx, "tgt-pol"); len(structs) != 0 {
		t.Fatalf("expected structs cascaded on DeleteTarget")
	}
	if plans, _ := s.ListVerificationPlans(ctx, "tgt-pol"); len(plans) != 0 {
		t.Fatalf("expected verification plans cascaded on DeleteTarget")
	}
	if bases, _ := s.ListBaselines(ctx, "tgt-pol"); len(bases) != 0 {
		t.Fatalf("expected baselines cascaded on DeleteTarget")
	}
	if evs, _ := s.ListTimelineEvents(ctx, "tgt-pol", 0, "", 10); len(evs) != 0 {
		t.Fatalf("expected timeline events cascaded on DeleteTarget")
	}
	// Policy reverts to safe defaults after target deletion.
	afterDel, _ := s.GetTargetPolicy(ctx, "tgt-pol")
	if afterDel.AuthMode != "read_only" || afterDel.EgressMode != "redacted_only" {
		t.Fatalf("expected default policy after DeleteTarget, got %+v", afterDel)
	}
}

func TestWorkbenchMemoryDeepCopyAndStats(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, nil)
	if err != nil {
		t.Fatalf("Open memory store: %v", err)
	}
	const tid = "tgt-deepcopy-stats"
	planIn := VerificationPlan{
		ID:       "vp-dc",
		TargetID: tid,
		Title:    "Deep copy isolation",
		Mode:     "differential_readonly",
		Status:   "completed",
		Results: map[string]any{
			"nested": map[string]any{"code": 403, "tags": []any{"server", "matched"}},
		},
		TestMatrix: []map[string]any{
			{"case": "c1", "params": map[string]any{"cd": 0}},
		},
	}
	saved, err := s.UpsertVerificationPlan(ctx, planIn)
	if err != nil {
		t.Fatalf("UpsertVerificationPlan: %v", err)
	}
	planIn.Results["nested"].(map[string]any)["code"] = 999
	saved.Results["nested"].(map[string]any)["tags"].([]any)[0] = "MUTATED"
	planIn.TestMatrix[0]["params"].(map[string]any)["cd"] = 777

	reloaded, ok, err := s.GetVerificationPlan(ctx, tid, "vp-dc")
	if err != nil || !ok {
		t.Fatalf("GetVerificationPlan ok=%v err=%v", ok, err)
	}
	if reloaded.Results["nested"].(map[string]any)["code"] != 403 ||
		reloaded.Results["nested"].(map[string]any)["tags"].([]any)[0] != "server" ||
		reloaded.TestMatrix[0]["params"].(map[string]any)["cd"] != 0 {
		t.Fatalf("memory store leaked nested mutation: %#v / %#v", reloaded.Results, reloaded.TestMatrix)
	}

	for i := 0; i < 515; i++ {
		if _, err := s.AppendTimelineEvent(ctx, TimelineEvent{
			TargetID: tid,
			Kind:     "bulk_test",
			Title:    "ev",
			Payload:  map[string]any{"nested": map[string]any{"i": i}},
		}); err != nil {
			t.Fatalf("AppendTimelineEvent %d: %v", i, err)
		}
	}
	total, byKind, tip, err := s.TimelineStats(ctx, tid)
	if err != nil || total != 515 || byKind["bulk_test"] != 515 || tip != 515 {
		t.Fatalf("TimelineStats unexpected: total=%d byKind=%v tip=%d err=%v", total, byKind, tip, err)
	}
	tail, cursor, err := s.ListLatestTimelineWithCursor(ctx, tid, "bulk_test", 5)
	if err != nil || cursor != 515 || len(tail) != 5 || tail[0].Seq != 511 || tail[4].Seq != 515 {
		t.Fatalf("ListLatestTimelineWithCursor unexpected: cursor=%d len=%d err=%v", cursor, len(tail), err)
	}
}

func TestWorkbenchMemoryDeepCopyTypedStructsAndSnapshot(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	const tid = "tgt-typed-deepcopy"

	type trialRecord struct {
		CaseID     string
		Input      map[string]any
		CallStack  []string
		RestoredOK *bool
	}

	if err := s.UpsertTarget(ctx, TargetRecord{
		ID:       tid,
		Kind:     revlab.KindAPK,
		Platform: revlab.PlatformAndroid,
		SHA256:   "sha-typed-deepcopy",
		Label:    "TypedDeepCopyApp",
		IsPacked: true,
		Meta:     map[string]any{"nested": map[string]any{"owner": "qa"}},
	}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}

	restored := true
	callerTrials := []trialRecord{
		{
			CaseID: "trial-1",
			Input: map[string]any{
				"cooldown": 0,
				"nested":   map[string]any{"flag": "orig", "nums": []int{1, 2, 3}},
			},
			CallStack:  []string{"java:Skill.cast", "native:libgame.so!send"},
			RestoredOK: &restored,
		},
	}

	saved, err := s.UpsertVerificationPlan(ctx, VerificationPlan{
		ID:            "vp-typed",
		TargetID:      tid,
		Title:         "Typed struct deep copy check",
		Mode:          "controlled_field_test",
		Status:        "completed",
		RestoreStatus: "verified",
		Verdict:       "server-authoritative",
		Results: map[string]any{
			"trials": callerTrials,
		},
	})
	if err != nil {
		t.Fatalf("UpsertVerificationPlan: %v", err)
	}

	// Mutate caller's typed slice, nested map, nested int slice, CallStack, and *bool pointer after save.
	callerTrials[0].CaseID = "MUTATED_CALLER"
	callerTrials[0].Input["cooldown"] = 999
	callerTrials[0].Input["nested"].(map[string]any)["flag"] = "DIRTY"
	callerTrials[0].Input["nested"].(map[string]any)["nums"].([]int)[0] = 42
	callerTrials[0].CallStack[0] = "MUTATED_FRAME"
	*callerTrials[0].RestoredOK = false

	// Also mutate the returned value from UpsertVerificationPlan.
	savedTrials := saved.Results["trials"].([]trialRecord)
	savedTrials[0].CaseID = "MUTATED_SAVED"
	savedTrials[0].Input["cooldown"] = 888
	*savedTrials[0].RestoredOK = false

	// Reload via GetVerificationPlan -> stored state must be 100% untouched.
	got, ok, err := s.GetVerificationPlan(ctx, tid, "vp-typed")
	if err != nil || !ok {
		t.Fatalf("GetVerificationPlan ok=%v err=%v", ok, err)
	}
	gotTrials, ok := got.Results["trials"].([]trialRecord)
	if !ok || len(gotTrials) != 1 {
		t.Fatalf("expected []trialRecord of len 1, got %#v", got.Results["trials"])
	}
	if gotTrials[0].CaseID != "trial-1" ||
		gotTrials[0].Input["cooldown"] != 0 ||
		gotTrials[0].Input["nested"].(map[string]any)["flag"] != "orig" ||
		gotTrials[0].Input["nested"].(map[string]any)["nums"].([]int)[0] != 1 ||
		gotTrials[0].CallStack[0] != "java:Skill.cast" ||
		gotTrials[0].RestoredOK == nil || !*gotTrials[0].RestoredOK {
		t.Fatalf("mutation leaked into stored typed struct slice: %+v", gotTrials[0])
	}

	// Mutate the GetVerificationPlan result and verify a second read is still isolated.
	gotTrials[0].Input["nested"].(map[string]any)["flag"] = "MUTATED_AFTER_GET"
	*gotTrials[0].RestoredOK = false

	gotAgain, ok, err := s.GetVerificationPlan(ctx, tid, "vp-typed")
	if err != nil || !ok {
		t.Fatalf("second GetVerificationPlan ok=%v err=%v", ok, err)
	}
	gotAgainTrials := gotAgain.Results["trials"].([]trialRecord)
	if gotAgainTrials[0].Input["nested"].(map[string]any)["flag"] != "orig" || !*gotAgainTrials[0].RestoredOK {
		t.Fatalf("mutation after Get leaked into store: %+v", gotAgainTrials[0])
	}

	// Populate additional workbench state and test GetReportWorkbenchSnapshot consistency under concurrent writes.
	_, _ = s.UpsertStruct(ctx, StructRecord{ID: "st-snap", TargetID: tid, Name: "SnapStruct"})
	_, _ = s.UpsertSymbolMapping(ctx, SymbolMappingRecord{TargetID: tid, SymbolID: "n1", OriginalName: "sub_1", SemanticName: "Check", Reviewed: true, Source: "human"})
	_, _ = s.CreateBaseline(ctx, BaselineRecord{ID: "base-snap", TargetID: tid, Label: "v1"})
	_, _ = s.UpsertTargetPolicy(ctx, TargetPolicy{TargetID: tid, AuthMode: "authorized_test", EgressMode: "redacted_only", RequireApproval: true})

	var wg sync.WaitGroup
	stopWrite := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			_, _ = s.AppendTimelineEvent(ctx, TimelineEvent{
				TargetID: tid,
				Kind:     "snap_tick",
				Title:    "tick",
			})
		}
		close(stopWrite)
	}()

	for i := 0; i < 25; i++ {
		snap, err := s.GetReportWorkbenchSnapshot(ctx, tid)
		if err != nil {
			t.Fatalf("GetReportWorkbenchSnapshot #%d: %v", i, err)
		}
		if !snap.SnapshotConsistent || snap.BoundarySeq != snap.BoundarySeqEnd || snap.TotalEvents != snap.BoundarySeq {
			t.Fatalf("inconsistent memory snapshot #%d: boundary=%d..%d total=%d consistent=%v",
				i, snap.BoundarySeq, snap.BoundarySeqEnd, snap.TotalEvents, snap.SnapshotConsistent)
		}
		if snap.Target == nil || snap.Target.ID != tid || snap.Target.SHA256 != "sha-typed-deepcopy" || !snap.Target.IsPacked {
			t.Fatalf("snapshot #%d missing or mismatched Target: %+v", i, snap.Target)
		}
		// Mutating returned Target.Meta must never leak back into store.
		if nested, ok := snap.Target.Meta["nested"].(map[string]any); ok {
			nested["owner"] = "MUTATED"
		}
		if len(snap.Structs) != 1 || len(snap.VerificationPlans) != 1 || len(snap.SymbolMappings) != 1 || len(snap.Baselines) != 1 {
			t.Fatalf("unexpected snapshot collections: structs=%d plans=%d syms=%d baselines=%d",
				len(snap.Structs), len(snap.VerificationPlans), len(snap.SymbolMappings), len(snap.Baselines))
		}
	}
	<-stopWrite
	wg.Wait()

	// Confirm Target.Meta mutation never leaked into the in-memory store.
	verifySnap, err := s.GetReportWorkbenchSnapshot(ctx, tid)
	if err != nil {
		t.Fatalf("verify GetReportWorkbenchSnapshot: %v", err)
	}
	if verifySnap.Target == nil || verifySnap.Target.Meta["nested"].(map[string]any)["owner"] != "qa" {
		t.Fatalf("Target.Meta mutation leaked into store: %+v", verifySnap.Target)
	}
}

func TestWorkbenchDeepCopyCycleSafetyAndMissingTargetSnapshot(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()

	// 1. Cyclic map[string]any: m["self"] = m
	cyclicMap := map[string]any{"label": "orig"}
	cyclicMap["self"] = cyclicMap
	clonedMap := deepCloneMap(cyclicMap)
	if clonedMap == nil || clonedMap["label"] != "orig" {
		t.Fatalf("cyclic map clone failed: %#v", clonedMap)
	}
	selfMap, ok := clonedMap["self"].(map[string]any)
	if !ok || selfMap["label"] != "orig" {
		t.Fatalf("cyclic map self-link broken: %#v", clonedMap["self"])
	}
	cyclicMap["label"] = "MUTATED_ORIG"
	if clonedMap["label"] != "orig" || selfMap["label"] != "orig" {
		t.Fatalf("cyclic map mutation leaked into clone: %#v", clonedMap)
	}
	selfMap["label"] = "CLONE_UPDATED"
	if clonedMap["label"] != "CLONE_UPDATED" {
		t.Fatalf("expected cyclic map clone to preserve internal self-cycle")
	}
	if cyclicMap["label"] != "MUTATED_ORIG" {
		t.Fatalf("mutating cyclic map clone affected original")
	}

	// 2. Cyclic []any: sl[0] = sl
	cyclicSlice := make([]any, 2)
	cyclicSlice[0] = cyclicSlice
	cyclicSlice[1] = "orig-item"
	clonedSlice, ok := deepCloneAny(cyclicSlice).([]any)
	if !ok || len(clonedSlice) != 2 || clonedSlice[1] != "orig-item" {
		t.Fatalf("cyclic slice clone failed: %#v", clonedSlice)
	}
	selfSlice, ok := clonedSlice[0].([]any)
	if !ok || len(selfSlice) != 2 || selfSlice[1] != "orig-item" {
		t.Fatalf("cyclic slice self-link broken: %#v", clonedSlice[0])
	}
	cyclicSlice[1] = "MUTATED_SLICE"
	if clonedSlice[1] != "orig-item" || selfSlice[1] != "orig-item" {
		t.Fatalf("cyclic slice mutation leaked into clone: %#v", clonedSlice)
	}
	selfSlice[1] = "CLONE_SLICE_UPDATED"
	if clonedSlice[1] != "CLONE_SLICE_UPDATED" {
		t.Fatalf("expected cyclic slice clone to preserve internal self-cycle")
	}

	// 3. Cyclic struct pointer + cross-container cycle (struct -> map -> slice -> struct).
	type cyclicNode struct {
		Name string
		Next *cyclicNode
		Meta map[string]any
	}
	origNode := &cyclicNode{Name: "root"}
	origNode.Next = origNode
	crossSlice := []any{origNode}
	origNode.Meta = map[string]any{
		"self_node":  origNode,
		"ring_slice": crossSlice,
	}
	crossSlice = append(crossSlice, origNode.Meta)
	origNode.Meta["ring_slice"] = crossSlice

	// Persist cyclic payload via in-memory UpsertVerificationPlan to exercise full store path.
	saved, err := s.UpsertVerificationPlan(ctx, VerificationPlan{
		ID:       "vp-cyclic",
		TargetID: "tgt-cyclic",
		Title:    "Cyclic deep copy",
		Results: map[string]any{
			"node":  origNode,
			"slice": cyclicSlice,
			"map":   cyclicMap,
		},
	})
	if err != nil {
		t.Fatalf("UpsertVerificationPlan cyclic: %v", err)
	}
	origNode.Name = "MUTATED_NODE"
	origNode.Meta["extra"] = "leaked"

	got, found, err := s.GetVerificationPlan(ctx, "tgt-cyclic", saved.ID)
	if err != nil || !found {
		t.Fatalf("GetVerificationPlan cyclic found=%v err=%v", found, err)
	}
	gotNode, ok := got.Results["node"].(*cyclicNode)
	if !ok || gotNode == nil || gotNode == origNode {
		t.Fatalf("expected isolated *cyclicNode clone, got %#v", got.Results["node"])
	}
	if gotNode.Name != "root" || gotNode.Next != gotNode {
		t.Fatalf("cyclic struct pointer clone mismatch: name=%q self=%v", gotNode.Name, gotNode.Next == gotNode)
	}
	if _, leaked := gotNode.Meta["extra"]; leaked {
		t.Fatalf("mutation leaked into cyclicNode.Meta: %#v", gotNode.Meta)
	}
	if backNode, ok := gotNode.Meta["self_node"].(*cyclicNode); !ok || backNode != gotNode {
		t.Fatalf("cross-container cycle broken: %#v", gotNode.Meta["self_node"])
	}

	// 4. Missing target snapshot returns sql.ErrNoRows.
	if _, err := s.GetReportWorkbenchSnapshot(ctx, "tgt-does-not-exist"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows for missing target snapshot, got %v", err)
	}
}
