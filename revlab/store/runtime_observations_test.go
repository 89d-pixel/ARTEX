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

	"github.com/Autumn-27/artex/revlab/callgraph"
)

func testObservationAtomic(t *testing.T, st *Store) {
	t.Helper()
	ctx := t.Context()
	id := "runtime-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := st.UpsertTarget(ctx, TargetRecord{ID: id}); err != nil {
		t.Fatal(err)
	}
	record := func(revision int64, projected bool) EntityRecord {
		raw, _ := json.Marshal(map[string]any{"id": id + "-obs", "target_id": id, "revision": revision, "projected": projected})
		return EntityRecord{ID: id + "-obs", TargetID: id, Kind: RuntimeObservationKind, CreatedAt: time.Now().UTC(), Attrs: map[string]any{"record": string(raw)}}
	}
	if changed, err := st.SaveRuntimeObservation(ctx, record(1, false), 0, nil); !changed || err != nil {
		t.Fatal(changed, err)
	}
	graph := callgraph.New(id)
	graph.Merge([]callgraph.Node{{ID: "method", HitCount: 3}}, nil)
	var applied atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			changed, err := st.SaveRuntimeObservation(ctx, record(2, true), 1, graph)
			if err != nil {
				t.Error(err)
			}
			if changed {
				applied.Add(1)
			}
		}()
	}
	wg.Wait()
	if applied.Load() != 1 {
		t.Fatal("completion projected more than once", applied.Load())
	}
	stored, err := st.LoadCallGraph(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	node, _ := stored.Node("method")
	if node.HitCount != 3 {
		t.Fatal(node)
	}
	if _, err := st.SaveRuntimeObservation(ctx, record(3, true), 2, graph); !errors.Is(err, ErrObservationConflict) {
		t.Fatal("changed final observation", err)
	}
	if changed, err := st.SaveRuntimeObservation(ctx, record(3, true), 2, nil); !changed || err != nil {
		t.Fatal("metadata-only recovery update rejected", changed, err)
	}
	stored, err = st.LoadCallGraph(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	node, _ = stored.Node("method")
	if node.HitCount != 3 {
		t.Fatal("metadata update replayed graph hits", node)
	}
	if _, err := st.SaveRuntimeObservation(ctx, record(4, true), 3, graph); !errors.Is(err, ErrObservationConflict) {
		t.Fatal("projected metadata accepted another graph", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.SaveRuntimeObservation(cancelled, record(2, true), 1, graph); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// A serialization failure must publish neither record nor graph.
	bad := callgraph.New(id)
	bad.Merge([]callgraph.Node{{ID: "bad", Meta: map[string]any{"bad": make(chan int)}}}, nil)
	another := record(1, false)
	another.ID += "-bad"
	raw, _ := json.Marshal(map[string]any{"id": another.ID, "target_id": id, "revision": 1, "projected": true})
	another.Attrs["record"] = string(raw)
	if _, err := st.SaveRuntimeObservation(ctx, another, 0, bad); err == nil {
		t.Fatal("unserializable graph accepted")
	}
	rows, err := st.ListEntities(ctx, id, RuntimeObservationKind)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	stored, _ = st.LoadCallGraph(ctx, id)
	if _, ok := stored.Node("bad"); ok {
		t.Fatal("partial graph published")
	}
}
func TestRuntimeObservationMemoryAtomic(t *testing.T) { testObservationAtomic(t, New(nil)) }
func TestRuntimeObservationPostgresAtomic(t *testing.T) {
	dsn := os.Getenv("ARTEX_REVLAB_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_REVLAB_TEST_PG_DSN not set; no database started")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	testObservationAtomic(t, st)
}
