package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testRuntimeExperimentTransactions(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	target := "exp-test-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := s.UpsertTarget(ctx, TargetRecord{ID: target}); err != nil {
		t.Fatal(err)
	}
	create := func(id, branch string) RuntimeExperimentRecord {
		r := RuntimeExperimentRecord{ID: target + id, TargetID: target, ProjectID: "project", RunID: "run" + branch, BindingKey: "host/dev/io.fixture", SpecSHA256: "spec", Revision: 1, Data: json.RawMessage(`{"state":"ready"}`), CreatedAt: time.Now().UTC()}
		saved, _, err := s.ApplyRuntimeExperiment(ctx, RuntimeExperimentCommand{Record: r, Event: RuntimeExperimentEvent{SourceEventID: r.ID + ":1", Kind: "preview", Payload: json.RawMessage(`{}`)}})
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	one, two := create("one", "a"), create("two", "b")
	next := one
	next.Revision = 2
	next.ExecutionID = target + "execution"
	command := RuntimeExperimentCommand{ExpectedRevision: 1, Record: next, AcquireBinding: true, IdempotencyKey: target + "idem", RequestSHA256: "request", Event: RuntimeExperimentEvent{SourceEventID: one.ID + ":2", Kind: "execute", Payload: json.RawMessage(`{}`)}}
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, changed, err := s.ApplyRuntimeExperiment(ctx, command)
			if err != nil || got.ExecutionID != next.ExecutionID {
				t.Error(got, err)
			}
			if changed {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("duplicate admission", winners.Load())
	}
	mismatch := command
	mismatch.RequestSHA256 = "different"
	if _, _, err := s.ApplyRuntimeExperiment(ctx, mismatch); err == nil {
		t.Fatal("idempotency collision")
	}
	two.Revision = 2
	two.ExecutionID = target + "exec2"
	_, _, err := s.ApplyRuntimeExperiment(ctx, RuntimeExperimentCommand{ExpectedRevision: 1, Record: two, AcquireBinding: true, Event: RuntimeExperimentEvent{SourceEventID: two.ID + ":2", Kind: "execute", Payload: json.RawMessage(`{}`)}})
	var conflict *RuntimeExperimentConflict
	if !errors.As(err, &conflict) || conflict.ActiveExperimentID != one.ID {
		t.Fatal("cross-run lock", err)
	}
	changed := next
	changed.Revision = 3
	changed.ExecutionID = "new-execution"
	if _, _, err = s.ApplyRuntimeExperiment(ctx, RuntimeExperimentCommand{ExpectedRevision: 2, Record: changed, Event: RuntimeExperimentEvent{SourceEventID: one.ID + ":3", Kind: "retry", Payload: json.RawMessage(`{}`)}}); err == nil {
		t.Fatal("second execution accepted")
	}
	events, err := s.RuntimeExperimentEvents(ctx, one.ID, 0, 200)
	if err != nil || len(events) != 2 {
		t.Fatal(events, err)
	}
	for i := 0; i < 2; i++ {
		if err = s.DeliverRuntimeTimeline(ctx, next, events[1]); err != nil {
			t.Fatal(err)
		}
	}
	timeline, err := s.ListTimelineEvents(ctx, target, 0, "runtime_experiment", 100)
	if err != nil || len(timeline) != 1 {
		t.Fatal("timeline duplicate", timeline, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err = s.ApplyRuntimeExperiment(cancelled, command); err == nil {
		t.Fatal("cancelled write")
	}
}
func TestRuntimeExperimentMemoryTransactions(t *testing.T) {
	testRuntimeExperimentTransactions(t, New(nil))
}
func TestRuntimeExperimentPostgresTransactions(t *testing.T) {
	dsn := os.Getenv("ARTEX_REVLAB_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("PostgreSQL DSN absent; not_run")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	testRuntimeExperimentTransactions(t, s)
}
