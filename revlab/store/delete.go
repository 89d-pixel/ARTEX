package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
)

var ErrTargetDeleteChanged = errors.New("target or deletion dependencies changed; refresh the deletion check")

// TargetDeleteSnapshot keeps task-manager calls outside the store lock. Only
// the dependency kinds that can prevent deletion are read and compared.
type TargetDeleteSnapshot struct {
	Target   TargetRecord
	Projects []DeleteProjectRef
	Entities []EntityRecord
	runKind  string
}

type DeleteProjectRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (d TargetDeleteSnapshot) matches(other TargetDeleteSnapshot) bool {
	return reflect.DeepEqual(d, other)
}

func (s *Store) DeleteTargetIfUnchanged(ctx context.Context, expected TargetDeleteSnapshot) (bool, error) {
	return s.deleteTarget(ctx, expected.Target.ID, &expected)
}

func (s *Store) ReadTargetDeleteSnapshot(ctx context.Context, id, runKind string) (TargetDeleteSnapshot, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if _, ok := s.mem.targets[id]; !ok {
			return TargetDeleteSnapshot{}, sql.ErrNoRows
		}
		return s.memoryDeleteSnapshot(id, runKind), nil
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return TargetDeleteSnapshot{}, err
	}
	defer tx.Rollback()
	return sqlDeleteSnapshot(ctx, tx, id, runKind, false)
}

func (s *Store) memoryDeleteSnapshot(id, runKind string) TargetDeleteSnapshot {
	d := TargetDeleteSnapshot{Target: cloneTargetRecord(s.mem.targets[id]), Projects: []DeleteProjectRef{}, runKind: runKind}
	for _, p := range s.mem.projectObjects {
		if p.TargetID == id {
			d.Projects = append(d.Projects, DeleteProjectRef{p.ProjectID, s.mem.projects[p.ProjectID].Name})
		}
	}
	for _, e := range s.mem.entities {
		if e.TargetID == id && (e.Kind == ProjectTaskEntityKind || e.Kind == runKind || e.Kind == RuntimeObservationKind) {
			d.Entities = append(d.Entities, cloneEntityRecord(e))
		}
	}
	sort.Slice(d.Projects, func(i, j int) bool { return d.Projects[i].ID < d.Projects[j].ID })
	sort.Slice(d.Entities, func(i, j int) bool { return d.Entities[i].ID < d.Entities[j].ID })
	return d
}

func sqlDeleteSnapshot(ctx context.Context, tx *sql.Tx, id, runKind string, lock bool) (TargetDeleteSnapshot, error) {
	// The parent lock conflicts with FK key-share locks taken on new links
	// and entities. Also lock existing rows against in-place state changes.
	var suffix string
	if lock {
		suffix = " FOR UPDATE"
	}
	d := TargetDeleteSnapshot{Projects: []DeleteProjectRef{}, runKind: runKind}
	t, err := scanTargetRow(tx.QueryRowContext(ctx, `SELECT `+targetColumns+` FROM revlab_targets WHERE id=$1`+suffix, id))
	if err != nil {
		return d, err
	}
	d.Target = t
	projects, err := tx.QueryContext(ctx, `SELECT o.project_id,p.name FROM revlab_project_objects o
		JOIN revlab_projects p ON p.id=o.project_id WHERE o.target_id=$1 ORDER BY o.project_id`+suffix, id)
	if err != nil {
		return d, err
	}
	defer projects.Close()
	for projects.Next() {
		var p DeleteProjectRef
		if err := projects.Scan(&p.ID, &p.Name); err != nil {
			return d, err
		}
		d.Projects = append(d.Projects, p)
	}
	if err := projects.Err(); err != nil {
		return d, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,kind,name,attrs_json FROM revlab_entities
		WHERE target_id=$1 AND kind IN ($2,$3,$4) ORDER BY id`+suffix, id, ProjectTaskEntityKind, runKind, RuntimeObservationKind)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		e := EntityRecord{TargetID: id}
		var attrs []byte
		if err := rows.Scan(&e.ID, &e.Kind, &e.Name, &attrs); err != nil {
			return d, err
		}
		if err := json.Unmarshal(attrs, &e.Attrs); err != nil {
			return d, err
		}
		d.Entities = append(d.Entities, e)
	}
	return d, rows.Err()
}
