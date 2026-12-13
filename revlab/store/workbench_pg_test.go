package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestWorkbenchRealPostgreSQLContract runs all migrations, idempotent
// reopen, concurrent AppendTimelineEvent, nested JSONB round-trip isolation,
// atomic ListLatestTimelineWithCursor, all-time TimelineStats (>500 rows),
// lightweight ListBaselineSummaries, and DeleteTarget cascade against a real
// PostgreSQL server when ARTEX_TEST_PG_DSN is set.
func TestWorkbenchRealPostgreSQLContract(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG_DSN")
	if dsn == "" {
		if os.Getenv("ARTEX_TEST_PG_REQUIRED") == "1" {
			t.Fatalf("ARTEX_TEST_PG_REQUIRED=1 but ARTEX_TEST_PG_DSN is empty; refusing to silently skip PostgreSQL contract verification")
		}
		t.Skip("set ARTEX_TEST_PG_DSN to run real PostgreSQL workbench integration test")
	}
	t.Logf("pg_contract_env: ARTEX_TEST_PG_REQUIRED=%q", os.Getenv("ARTEX_TEST_PG_REQUIRED"))
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open pg: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping pg: %v", err)
	}

	// Open twice to verify idempotent migrations, including the evidence ledger.
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}
	if _, err := Open(ctx, db); err != nil {
		t.Fatalf("Open #2 (idempotent): %v", err)
	}

	t.Run("LedgerConcurrency", func(t *testing.T) { verifyLedgerConcurrency(t, s) })

	tid := fmt.Sprintf("tgt-pg-contract-%d", time.Now().UnixNano())
	if err := s.UpsertTarget(ctx, TargetRecord{
		ID:       tid,
		Kind:     revlab.TargetKind("apk"),
		Platform: revlab.PlatformAndroid,
		SHA256:   "pg-sha256-" + tid,
		Label:    "PGContractApp",
	}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.DeleteTarget(context.Background(), tid)
	})

	// 1. Nested JSONB verification plan round-trip.
	plan, err := s.UpsertVerificationPlan(ctx, VerificationPlan{
		ID:       "vp-pg-1",
		TargetID: tid,
		NodeID:   "native:lib.so!fn",
		Title:    "PG nested JSONB check",
		Mode:     "differential_readonly",
		Status:   "completed",
		Verdict:  "server-authoritative",
		Results: map[string]any{
			"nested": map[string]any{"status": float64(403), "tags": []any{"a", "b"}},
		},
	})
	if err != nil {
		t.Fatalf("UpsertVerificationPlan: %v", err)
	}
	gotPlan, ok, err := s.GetVerificationPlan(ctx, tid, plan.ID)
	if err != nil || !ok {
		t.Fatalf("GetVerificationPlan ok=%v err=%v", ok, err)
	}
	nested, _ := gotPlan.Results["nested"].(map[string]any)
	if nested == nil || nested["status"] != float64(403) {
		t.Fatalf("nested JSONB mismatch: %#v", gotPlan.Results)
	}

	// 2. Concurrent AppendTimelineEvent (12 writers × 50 = 600 events > 500 cap!)
	// INTERLEAVED WITH live concurrent ListLatestTimelineWithCursor and
	// GetReportWorkbenchSnapshot readers to prove REPEATABLE READ snapshot
	// consistency WHILE writes are actively occurring (G3 / G6).
	const workers, perWorker = 12, 50
	var writerWG sync.WaitGroup
	var readerWG sync.WaitGroup
	errCh := make(chan error, workers*perWorker+256)
	writersDone := make(chan struct{})

	for w := 0; w < workers; w++ {
		writerWG.Add(1)
		go func(wid int) {
			defer writerWG.Done()
			for i := 0; i < perWorker; i++ {
				kind := "graph_delta"
				if i%2 == 1 {
					kind = "struct_updated"
				}
				_, err := s.AppendTimelineEvent(ctx, TimelineEvent{
					TargetID: tid,
					Kind:     kind,
					Title:    fmt.Sprintf("w%d-%d", wid, i),
					Payload:  map[string]any{"w": wid, "i": i},
				})
				if err != nil {
					errCh <- err
				}
			}
		}(w)
	}

	// Concurrent atomic paired multi-table PostgreSQL writer (epochs 1..20):
	// Each transaction atomically updates revlab_targets (sha256, is_packed, meta_json)
	// AND inserts a paired struct into revlab_struct_defs so GetReportWorkbenchSnapshot
	// readers prove true cross-source REPEATABLE READ snapshot consistency.
	const totalEpochs = 20
	readerStarted := make(chan struct{})
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		<-readerStarted
		for e := 1; e <= totalEpochs; e++ {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				errCh <- fmt.Errorf("begin atomic epoch %d tx: %w", e, err)
				return
			}
			epochSHA := fmt.Sprintf("epoch-%04d-sha", e)
			isPacked := e%2 == 1
			metaJSON := fmt.Sprintf(`{"rev_epoch":%d}`, e)
			if _, err := tx.ExecContext(ctx, `
UPDATE revlab_targets
SET sha256 = $2, is_packed = $3, meta_json = $4::jsonb
WHERE id = $1`, tid, epochSHA, isPacked, metaJSON); err != nil {
				_ = tx.Rollback()
				errCh <- fmt.Errorf("atomic epoch %d update target: %w", e, err)
				return
			}
			structID := fmt.Sprintf("struct-epoch-%04d", e)
			structName := fmt.Sprintf("EpochStruct_%04d", e)
			if _, err := tx.ExecContext(ctx, `
INSERT INTO revlab_struct_defs (target_id, id, name, base_addr, protocol_hint, fields_json, created_at, updated_at)
VALUES ($1, $2, $3, '', '', '[{"offset":0,"name":"magic","type":"uint32","size":4}]'::jsonb, NOW(), NOW())
ON CONFLICT (target_id, id) DO UPDATE SET
    name       = EXCLUDED.name,
    fields_json = EXCLUDED.fields_json,
    updated_at = EXCLUDED.updated_at`, tid, structID, structName); err != nil {
				_ = tx.Rollback()
				errCh <- fmt.Errorf("atomic epoch %d insert struct: %w", e, err)
				return
			}
			if err := tx.Commit(); err != nil {
				errCh <- fmt.Errorf("commit atomic epoch %d tx: %w", e, err)
				return
			}
			time.Sleep(6 * time.Millisecond)
		}
	}()

	// Reader goroutine #1: interleaved ListLatestTimelineWithCursor checks.
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		var prevCursor int64
		for {
			tail, cursor, err := s.ListLatestTimelineWithCursor(ctx, tid, "", 15)
			if err != nil {
				errCh <- fmt.Errorf("interleaved ListLatestTimelineWithCursor: %w", err)
				return
			}
			if cursor < prevCursor {
				errCh <- fmt.Errorf("cursor moved backwards: prev=%d cur=%d", prevCursor, cursor)
				return
			}
			prevCursor = cursor
			var prevSeq int64
			for _, ev := range tail {
				if ev.Seq <= prevSeq {
					errCh <- fmt.Errorf("non-monotonic tail seq: prev=%d cur=%d", prevSeq, ev.Seq)
					return
				}
				if ev.Seq > cursor {
					errCh <- fmt.Errorf("snapshot violation: tail event seq=%d > cursor=%d", ev.Seq, cursor)
					return
				}
				prevSeq = ev.Seq
			}
			if cursor > 0 && len(tail) > 0 && tail[len(tail)-1].Seq != cursor {
				errCh <- fmt.Errorf("snapshot skew: tail last seq=%d != cursor=%d", tail[len(tail)-1].Seq, cursor)
				return
			}
			select {
			case <-writersDone:
				return
			default:
			}
		}
	}()

	// Reader goroutine #2: interleaved GetReportWorkbenchSnapshot checks proving
	// strict cross-source REPEATABLE READ consistency across Target, Structs, and Timeline.
	observedEpochs := make(map[int]int)
	intermediateEpochs := make(map[int]int)
	totalSnapshotReads := 0
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		close(readerStarted)
		var prevBoundarySeq int64
		for {
			snap, err := s.GetReportWorkbenchSnapshot(ctx, tid)
			if err != nil {
				errCh <- fmt.Errorf("interleaved GetReportWorkbenchSnapshot: %w", err)
				return
			}
			if snap.Target == nil || snap.Target.ID != tid {
				errCh <- fmt.Errorf("report snapshot missing or mismatched atomic target: %+v", snap.Target)
				return
			}
			structSet := make(map[string]bool, len(snap.Structs))
			for _, st := range snap.Structs {
				structSet[st.ID] = true
			}
			epoch := 0
			if snap.Target.SHA256 != "pg-sha256-"+tid {
				if n, scanErr := fmt.Sscanf(snap.Target.SHA256, "epoch-%d-sha", &epoch); scanErr != nil || n != 1 || epoch < 1 || epoch > totalEpochs {
					errCh <- fmt.Errorf("unexpected target sha256 in snapshot: %q (err=%v)", snap.Target.SHA256, scanErr)
					return
				}
			}
			if epoch == 0 {
				if structSet["struct-epoch-0001"] {
					errCh <- fmt.Errorf("cross-source snapshot violation: target at epoch=0 but struct-epoch-0001 already visible")
					return
				}
			} else {
				wantPacked := epoch%2 == 1
				if snap.Target.IsPacked != wantPacked {
					errCh <- fmt.Errorf("cross-source snapshot violation: epoch=%d is_packed=%v want=%v", epoch, snap.Target.IsPacked, wantPacked)
					return
				}
				metaEpoch, ok := snap.Target.Meta["rev_epoch"].(float64)
				if !ok || int(metaEpoch) != epoch {
					errCh <- fmt.Errorf("cross-source snapshot violation: sha epoch=%d != meta rev_epoch=%#v", epoch, snap.Target.Meta["rev_epoch"])
					return
				}
				wantStruct := fmt.Sprintf("struct-epoch-%04d", epoch)
				nextStruct := fmt.Sprintf("struct-epoch-%04d", epoch+1)
				if !structSet[wantStruct] {
					errCh <- fmt.Errorf("cross-source snapshot violation: target at epoch=%d but paired %s missing from structs", epoch, wantStruct)
					return
				}
				if structSet[nextStruct] {
					errCh <- fmt.Errorf("cross-source snapshot violation: target at epoch=%d but future %s leaked into structs", epoch, nextStruct)
					return
				}
			}
			if !snap.SnapshotConsistent || snap.BoundarySeq != snap.BoundarySeqEnd || snap.LatestTimelineSeq != snap.BoundarySeq {
				errCh <- fmt.Errorf("report snapshot inconsistent: consistent=%v start=%d end=%d latest=%d",
					snap.SnapshotConsistent, snap.BoundarySeq, snap.BoundarySeqEnd, snap.LatestTimelineSeq)
				return
			}
			if snap.BoundarySeq < prevBoundarySeq {
				errCh <- fmt.Errorf("report snapshot boundary moved backwards: prev=%d cur=%d", prevBoundarySeq, snap.BoundarySeq)
				return
			}
			prevBoundarySeq = snap.BoundarySeq
			if snap.TotalEvents != snap.BoundarySeq {
				errCh <- fmt.Errorf("report snapshot event count skew: total_events=%d boundary_seq=%d",
					snap.TotalEvents, snap.BoundarySeq)
				return
			}
			totalSnapshotReads++
			observedEpochs[epoch]++
			if epoch >= 1 && epoch < totalEpochs {
				intermediateEpochs[epoch]++
			}
			select {
			case <-writersDone:
				return
			default:
			}
		}
	}()

	writerWG.Wait()
	close(writersDone)
	readerWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent PG contract check failed: %v", err)
	}
	t.Logf("pg_concurrent_interleaving: total_reads=%d distinct_epochs=%d intermediate_epochs=%d epochs=%v",
		totalSnapshotReads, len(observedEpochs), len(intermediateEpochs), observedEpochs)
	if len(intermediateEpochs) < 3 {
		t.Fatalf("expected >= 3 distinct intermediate epochs (1..19) observed concurrently, got %d (%v)", len(intermediateEpochs), observedEpochs)
	}
	if totalSnapshotReads < 10 {
		t.Fatalf("expected >= 10 concurrent snapshot reads, got %d", totalSnapshotReads)
	}

	// 3. Verify all-time TimelineStats (600 events, not truncated at 500!) and final GetReportWorkbenchSnapshot.
	total, byKind, latestSeq, err := s.TimelineStats(ctx, tid)
	if err != nil {
		t.Fatalf("TimelineStats: %v", err)
	}
	if total != 600 || latestSeq != 600 || byKind["graph_delta"] != 300 || byKind["struct_updated"] != 300 {
		t.Fatalf("TimelineStats mismatch: total=%d latest=%d byKind=%v", total, latestSeq, byKind)
	}
	finalSnap, err := s.GetReportWorkbenchSnapshot(ctx, tid)
	if err != nil {
		t.Fatalf("final GetReportWorkbenchSnapshot: %v", err)
	}
	wantFinalSHA := fmt.Sprintf("epoch-%04d-sha", totalEpochs)
	if finalSnap.Target == nil || finalSnap.Target.ID != tid || finalSnap.Target.SHA256 != wantFinalSHA || finalSnap.Target.IsPacked != (totalEpochs%2 == 1) {
		t.Fatalf("final report snapshot missing or mismatched target: %+v (want sha=%s)", finalSnap.Target, wantFinalSHA)
	}
	if !finalSnap.SnapshotConsistent || finalSnap.BoundarySeq != 600 || finalSnap.TotalEvents != 600 || len(finalSnap.VerificationPlans) != 1 || len(finalSnap.Structs) != totalEpochs {
		t.Fatalf("final report snapshot mismatch: consistent=%v boundary=%d..%d total=%d plans=%d structs=%d",
			finalSnap.SnapshotConsistent, finalSnap.BoundarySeq, finalSnap.BoundarySeqEnd, finalSnap.TotalEvents, len(finalSnap.VerificationPlans), len(finalSnap.Structs))
	}

	// 4. Verify atomic ListLatestTimelineWithCursor returns exact tail + cursor.
	tail, cursor, err := s.ListLatestTimelineWithCursor(ctx, tid, "", 10)
	if err != nil {
		t.Fatalf("ListLatestTimelineWithCursor: %v", err)
	}
	if cursor != 600 || len(tail) != 10 || tail[0].Seq != 591 || tail[9].Seq != 600 {
		t.Fatalf("tail mismatch: cursor=%d len=%d first=%d last=%d", cursor, len(tail), tail[0].Seq, tail[len(tail)-1].Seq)
	}

	// 5. Baseline create + lightweight summary list.
	_, err = s.CreateBaseline(ctx, BaselineRecord{
		ID:           "base-pg-1",
		TargetID:     tid,
		Label:        "v1-pg",
		TargetSHA256: "pg-sha256-" + tid,
		NodeCount:    12,
		EdgeCount:    15,
		Snapshot:     callgraph.GraphBaseline{ID: "base-pg-1", TargetID: tid, Label: "v1-pg"},
	})
	if err != nil {
		t.Fatalf("CreateBaseline: %v", err)
	}
	summaries, err := s.ListBaselineSummaries(ctx, tid)
	if err != nil || len(summaries) != 1 || summaries[0].Label != "v1-pg" {
		t.Fatalf("ListBaselineSummaries err=%v got=%+v", err, summaries)
	}

	// 6. DeleteTarget cascades all 0005 tables cleanly.
	if _, err := s.DeleteTarget(ctx, tid); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}
	totalAfter, _, _, err := s.TimelineStats(ctx, tid)
	if err != nil || totalAfter != 0 {
		t.Fatalf("expected 0 timeline events after DeleteTarget cascade, got total=%d err=%v", totalAfter, err)
	}
}
