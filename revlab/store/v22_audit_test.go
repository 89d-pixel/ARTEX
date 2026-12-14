package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
)

func TestV22ResearchEntryAtomicCASAndNoLostRevisions(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	verifyLedgerConcurrency(t, st)
}

func verifyLedgerConcurrency(t *testing.T, st *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tid := fmt.Sprintf("tgt-cas-%d", time.Now().UnixNano())
	if err := st.UpsertTarget(ctx, TargetRecord{
		ID: tid, Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := st.DeleteTarget(ctx, tid); err != nil {
			t.Errorf("cleanup CAS target: %v", err)
		}
	}()
	line, err := st.UpsertResearchLine(ctx, ResearchLineRecord{
		ID: "line-" + tid, TargetID: tid, ProjectID: "project-" + tid, Title: "CAS Line",
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := st.UpsertResearchEntryByScope(ctx, "project-"+tid, ResearchEntryRecord{
		ID:           "entry-" + tid,
		TargetID:     tid,
		LineID:       line.ID,
		Kind:         "fact",
		Title:        "Key schedule",
		Source:       "ida:0x1000",
		LedgerStatus: LedgerStatusEvidenced,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Version != 1 {
		t.Fatalf("expected initial Version=1, got %d", created.Version)
	}

	// 1. Concurrent optimistic CAS against Version=1: exactly 1 succeeds, others get ErrResearchConflict.
	const workers = 6
	var okCnt, conflictCnt atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, found, err := st.ReviewResearchEntryAtomic(ctx, tid, "project-"+tid, "entry-"+tid, created.Version, func(e *ResearchEntryRecord) error {
				e.LedgerStatus = LedgerStatusReviewed
				e.ReviewedBy = fmt.Sprintf("reviewer-%d", idx)
				AppendEntryRevision(e, ResearchEntryRevision{
					Action:  "reviewed",
					Actor:   e.ReviewedBy,
					ToState: LedgerStatusReviewed,
				})
				return nil
			})
			if !found {
				t.Errorf("entry not found in worker %d", idx)
				return
			}
			if errors.Is(err, ErrResearchConflict) {
				conflictCnt.Add(1)
				return
			}
			if err != nil {
				t.Errorf("unexpected error in worker %d: %v", idx, err)
				return
			}
			okCnt.Add(1)
		}(i)
	}
	close(start)
	wg.Wait()

	if okCnt.Load() != 1 || conflictCnt.Load() != workers-1 {
		t.Fatalf("CAS mismatch: ok=%d conflict=%d want 1/%d", okCnt.Load(), conflictCnt.Load(), workers-1)
	}

	// 2. Concurrent serialized atomic updates (expectedVersion=0) must never lose revisions.
	const serialWorkers = 5
	start2 := make(chan struct{})
	for i := 0; i < serialWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start2
			_, found, err := st.ReviewResearchEntryAtomic(ctx, tid, "project-"+tid, "entry-"+tid, 0, func(e *ResearchEntryRecord) error {
				AppendEntryRevision(e, ResearchEntryRevision{
					Action: "reviewed",
					Actor:  fmt.Sprintf("concurrent-%d", idx),
				})
				return nil
			})
			if !found || err != nil {
				t.Errorf("serialized atomic review failed: found=%v err=%v", found, err)
			}
		}(i)
	}
	close(start2)
	wg.Wait()

	final, found, err := st.GetResearchEntryByScope(ctx, tid, "project-"+tid, "entry-"+tid)
	if err != nil || !found {
		t.Fatalf("GetResearchEntryByScope: found=%v err=%v", found, err)
	}
	if final.Version != 1+1+serialWorkers {
		t.Fatalf("expected final Version=%d, got %d", 2+serialWorkers, final.Version)
	}
	revs := ReadEntryRevisions(final)
	if len(revs) != 1+serialWorkers {
		t.Fatalf("expected %d revisions preserved without loss, got %d", 1+serialWorkers, len(revs))
	}
}

func TestV22ResearchEntryMetaNormalizationParity(t *testing.T) {
	ts := time.Date(2026, 12, 13, 12, 0, 0, 123456789, time.FixedZone("CST", 8*3600))
	in := ResearchEntryRecord{
		ID:             "ent-norm",
		TargetID:       "tgt-norm",
		LineID:         "line-norm",
		Title:          "Norm test",
		ReviewedAt:     &ts,
		CreatedAt:      ts,
		UpdatedAt:      ts,
		SupportingRefs: []string{" ref1 ", "", "ref1", "ref2"},
		EvidenceRefs:   []string{"   "},
		Meta: map[string]any{
			"_version":            99,
			"_supporting_refs":    []string{"forged"},
			"_contradicting_refs": []string{"forged"},
			"_node_id":            "forged",
			"_evidence_refs":      []string{"forged"},
			"note":                "keep-me",
		},
	}

	// Simulate memory normalization path.
	memCopy := cloneResearchEntry(in)
	// Simulate PG pack -> unpack round-trip path.
	raw, err := packResearchEntryMeta(in)
	if err != nil {
		t.Fatalf("packResearchEntryMeta: %v", err)
	}
	pgCopy := ResearchEntryRecord{
		ID:         in.ID,
		TargetID:   in.TargetID,
		LineID:     in.LineID,
		Title:      in.Title,
		ReviewedAt: &ts,
		CreatedAt:  ts.UTC().Truncate(time.Microsecond),
		UpdatedAt:  ts.UTC().Truncate(time.Microsecond),
	}
	unpackResearchEntryMeta(&pgCopy, raw)

	if !memCopy.CreatedAt.Equal(pgCopy.CreatedAt) || memCopy.CreatedAt.Location() != time.UTC {
		t.Fatalf("timestamp parity mismatch: mem=%v pg=%v", memCopy.CreatedAt, pgCopy.CreatedAt)
	}
	if !memCopy.ReviewedAt.Equal(*pgCopy.ReviewedAt) || memCopy.ReviewedAt.Nanosecond()%1000 != 0 {
		t.Fatalf("reviewed_at microsecond parity mismatch: mem=%v pg=%v", memCopy.ReviewedAt, pgCopy.ReviewedAt)
	}
	if len(memCopy.SupportingRefs) != 2 || len(pgCopy.SupportingRefs) != 2 {
		t.Fatalf("supporting_refs parity mismatch: mem=%v pg=%v", memCopy.SupportingRefs, pgCopy.SupportingRefs)
	}
	if memCopy.EvidenceRefs != nil || pgCopy.EvidenceRefs != nil {
		t.Fatalf("empty evidence_refs must normalize to nil: mem=%#v pg=%#v", memCopy.EvidenceRefs, pgCopy.EvidenceRefs)
	}
	for _, reserved := range []string{"_version", "_supporting_refs", "_contradicting_refs", "_node_id", "_evidence_refs"} {
		if _, ok := memCopy.Meta[reserved]; ok {
			t.Fatalf("mem retained reserved key %q", reserved)
		}
		if _, ok := pgCopy.Meta[reserved]; ok {
			t.Fatalf("pg retained reserved key %q", reserved)
		}
	}
	if memCopy.Meta["note"] != "keep-me" || pgCopy.Meta["note"] != "keep-me" {
		t.Fatalf("user meta note lost: mem=%+v pg=%+v", memCopy.Meta, pgCopy.Meta)
	}
}

func TestV22ApplyCallGraphSemanticInheritanceSingleStateMachine(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := callgraph.New("tgt-sem")
	g.Merge([]callgraph.Node{
		{
			ID:   "native:liba.so!sub_1000",
			Name: "sub_1000",
			Lang: callgraph.LangNative,
			Meta: map[string]any{
				"reviewed":        true,
				"symbol_reviewed": true,
				"human_reviewed":  true,
				"needs_review":    true, // previously split state!
			},
		},
	}, nil)
	if err := st.SaveCallGraph(ctx, "tgt-sem", g); err != nil {
		t.Fatal(err)
	}

	if err := st.ApplyCallGraphSemanticInheritance(ctx, "tgt-sem", map[string]callgraph.NodeSemanticInheritanceUpdate{
		"native:liba.so!sub_1000": {
			SemanticName:        "verifyToken",
			InheritedFromTarget: "tgt-v1",
			InheritedFromNode:   "native:liba.so!sub_0900",
			InheritanceScore:    0.82,
			Reviewed:            false,
			NeedsReview:         true,
		},
	}); err != nil {
		t.Fatalf("ApplyCallGraphSemanticInheritance: %v", err)
	}

	loaded, err := st.LoadCallGraph(ctx, "tgt-sem")
	if err != nil {
		t.Fatal(err)
	}
	n, ok := loaded.Node("native:liba.so!sub_1000")
	if !ok {
		t.Fatal("node missing")
	}
	if n.Meta["reviewed"] != false || n.Meta["symbol_reviewed"] != false || n.Meta["human_reviewed"] != false || n.Meta["needs_review"] != true {
		t.Fatalf("expected single consistent unreviewed+needs_review state, got %+v", n.Meta)
	}
}
