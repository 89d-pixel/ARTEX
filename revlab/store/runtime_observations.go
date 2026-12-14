package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/revlab/callgraph"
)

const RuntimeObservationKind = "runtime_observation_v1"

var ErrObservationConflict = errors.New("runtime observation revision conflict")

// SaveRuntimeObservation commits the record, its projection marker, and graph
// in one transaction. Re-delivery of an identical revision is a no-op, including
// after a lost commit acknowledgement. A projected record accepts only a
// metadata-only CAS update without a graph, so recovery evidence cannot replay hits.
// It never replays a device operation.
func (s *Store) SaveRuntimeObservation(ctx context.Context, rec EntityRecord, expected int64, graph *callgraph.Graph) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	raw, ok := rec.Attrs["record"].(string)
	var header struct {
		ID        string `json:"id"`
		TargetID  string `json:"target_id"`
		Revision  int64  `json:"revision"`
		Projected bool   `json:"projected"`
	}
	if rec.ID == "" || rec.TargetID == "" || rec.Kind != RuntimeObservationKind || !ok || json.Unmarshal([]byte(raw), &header) != nil || header.ID != rec.ID || header.TargetID != rec.TargetID || header.Revision != expected+1 || graph != nil && !header.Projected {
		return false, errors.New("invalid observation record or projection")
	}
	attrs, err := marshalJSONMap(rec.Attrs)
	if err != nil {
		return false, err
	}
	check := func(previous EntityRecord, found bool) (bool, error) {
		if !found {
			if expected != 0 || header.Projected {
				return false, ErrObservationConflict
			}
			return true, nil
		}
		if previous.TargetID != rec.TargetID || previous.Kind != rec.Kind {
			return false, ErrObservationConflict
		}
		old, _ := previous.Attrs["record"].(string)
		if old == raw {
			return false, nil
		}
		var h struct {
			Revision  int64 `json:"revision"`
			Projected bool  `json:"projected"`
		}
		if json.Unmarshal([]byte(old), &h) != nil || h.Revision != expected || h.Projected && (graph != nil || !header.Projected) {
			return false, ErrObservationConflict
		}
		return true, nil
	}
	var nodes []callgraph.Node
	var edges []callgraph.Edge
	if graph != nil {
		snap := graph.Snapshot()
		nodes, edges = snap.Nodes, snap.Edges
		if _, err := json.Marshal(snap); err != nil {
			return false, err
		}
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.targets[rec.TargetID]; !ok {
			return false, sql.ErrNoRows
		}
		previous, found := s.mem.entities[rec.ID]
		changed, err := check(previous, found)
		if err != nil || !changed {
			return changed, err
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if graph != nil {
			stored := s.mem.graphs[rec.TargetID]
			if stored == nil {
				stored = callgraph.New(rec.TargetID)
				s.mem.graphs[rec.TargetID] = stored
			}
			stored.Merge(nodes, edges)
		}
		s.mem.entities[rec.ID] = cloneEntityRecord(rec)
		return true, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Same ordering and advisory key as SaveCallGraph, including the first insert.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext('revlab_cg:' || $1))", rec.TargetID); err != nil {
		return false, err
	}
	previous := EntityRecord{ID: rec.ID}
	var priorAttrs []byte
	err = tx.QueryRowContext(ctx, "SELECT target_id, kind, attrs_json FROM revlab_entities WHERE id=$1 FOR UPDATE", rec.ID).Scan(&previous.TargetID, &previous.Kind, &priorAttrs)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if found {
		if err = json.Unmarshal(priorAttrs, &previous.Attrs); err != nil {
			return false, err
		}
	}
	changed, err := check(previous, found)
	if err != nil || !changed {
		return changed, err
	}
	if graph != nil {
		if err = saveCallGraphTx(ctx, tx, rec.TargetID, nodes, edges); err != nil {
			return false, err
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO revlab_entities(id,target_id,kind,name,attrs_json,created_at)
 VALUES($1,$2,$3,$4,$5::jsonb,$6) ON CONFLICT(id) DO UPDATE SET attrs_json=EXCLUDED.attrs_json
 WHERE revlab_entities.target_id=EXCLUDED.target_id AND revlab_entities.kind=EXCLUDED.kind`, rec.ID, rec.TargetID, rec.Kind, rec.Name, string(attrs), rec.CreatedAt)
	if err != nil {
		return false, fmt.Errorf("save observation: %w", err)
	}
	if affected, countErr := result.RowsAffected(); countErr != nil || affected != 1 {
		return false, ErrObservationConflict
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
