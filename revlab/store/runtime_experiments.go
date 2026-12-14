package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type RuntimeExperimentRecord struct {
	ID          string          `json:"id"`
	TargetID    string          `json:"target_id"`
	ProjectID   string          `json:"project_id"`
	RunID       string          `json:"run_id"`
	BindingKey  string          `json:"binding_key"`
	SpecSHA256  string          `json:"spec_sha256"`
	ExecutionID string          `json:"execution_id,omitempty"`
	Revision    int64           `json:"revision"`
	Data        json.RawMessage `json:"data"`
	CreatedAt   time.Time       `json:"created_at"`
}
type RuntimeExperimentEvent struct {
	ExperimentID      string          `json:"experiment_id"`
	EventNo           int64           `json:"event_no"`
	SourceEventID     string          `json:"source_event_id"`
	Actor             string          `json:"actor"`
	Kind              string          `json:"kind"`
	Payload           json.RawMessage `json:"payload"`
	CreatedAt         time.Time       `json:"created_at"`
	TimelineDelivered bool            `json:"timeline_delivered"`
}
type RuntimeExperimentCommand struct {
	ExpectedRevision int64
	Record           RuntimeExperimentRecord
	Event            RuntimeExperimentEvent
	IdempotencyKey   string
	RequestSHA256    string
	AcquireBinding   bool
	ReleaseBinding   bool
}
type RuntimeExperimentConflict struct {
	ActiveExperimentID string
	CurrentRevision    int64
	Message            string
}

func (e *RuntimeExperimentConflict) Error() string { return e.Message }

type runtimeIdempotency struct {
	Request string
	Record  RuntimeExperimentRecord
}

func runtimeClone[T any](v T) T {
	b, _ := json.Marshal(v)
	var out T
	_ = json.Unmarshal(b, &out)
	return out
}
func validateRuntimeChange(old RuntimeExperimentRecord, found bool, c RuntimeExperimentCommand) error {
	n := c.Record
	if n.ID == "" || n.TargetID == "" || n.ProjectID == "" || n.RunID == "" || n.BindingKey == "" || n.SpecSHA256 == "" || !json.Valid(n.Data) || len(n.Data) > 256<<10 || len(c.Event.Payload) > 32<<10 || !json.Valid(c.Event.Payload) || c.Event.SourceEventID == "" || c.Event.Kind == "" || n.Revision != c.ExpectedRevision+1 {
		return errors.New("invalid experiment transaction")
	}
	if !found {
		if c.ExpectedRevision != 0 {
			return &RuntimeExperimentConflict{Message: "experiment missing"}
		}
		return nil
	}
	if old.Revision != c.ExpectedRevision {
		return &RuntimeExperimentConflict{CurrentRevision: old.Revision, Message: "experiment revision changed"}
	}
	if old.TargetID != n.TargetID || old.ProjectID != n.ProjectID || old.RunID != n.RunID || old.BindingKey != n.BindingKey || old.SpecSHA256 != n.SpecSHA256 || (old.ExecutionID != "" && old.ExecutionID != n.ExecutionID) {
		return &RuntimeExperimentConflict{CurrentRevision: old.Revision, Message: "immutable experiment identity changed"}
	}
	return nil
}
func (s *Store) RuntimeExperiment(ctx context.Context, id string) (RuntimeExperimentRecord, bool, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		v, ok := s.mem.runtimeExperiments[id]
		return runtimeClone(v), ok, nil
	}
	var raw []byte
	err := s.db.QueryRowContext(ctx, "SELECT record_json FROM revlab_runtime_experiments WHERE id=$1", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return RuntimeExperimentRecord{}, false, nil
	}
	if err != nil {
		return RuntimeExperimentRecord{}, false, err
	}
	var v RuntimeExperimentRecord
	err = json.Unmarshal(raw, &v)
	return v, err == nil, err
}
func (s *Store) RuntimeExperiments(ctx context.Context, target, project, run string) ([]RuntimeExperimentRecord, error) {
	return s.runtimeRecords(ctx, target, project, run, false)
}

// Package versions share the transaction log and the device lease, but must
// never be decoded or counted as temporary experiments.
func (s *Store) PackageVersions(ctx context.Context, target, project, run string) ([]RuntimeExperimentRecord, error) {
	return s.runtimeRecords(ctx, target, project, run, true)
}
func (s *Store) runtimeRecords(ctx context.Context, target, project, run string, packages bool) ([]RuntimeExperimentRecord, error) {
	out := []RuntimeExperimentRecord{}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, v := range s.mem.runtimeExperiments {
			if v.TargetID == target && (project == "" || v.ProjectID == project) && (run == "" || v.RunID == run) {
				out = append(out, runtimeClone(v))
			}
		}
	} else {
		rows, err := s.db.QueryContext(ctx, `SELECT record_json FROM revlab_runtime_experiments WHERE target_id=$1 AND ($2='' OR project_id=$2) AND ($3='' OR run_id=$3)`, target, project, run)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			var v RuntimeExperimentRecord
			if err = rows.Scan(&b); err != nil {
				return nil, err
			}
			if err = json.Unmarshal(b, &v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}
	}
	filtered := out[:0]
	for _, row := range out {
		if strings.HasPrefix(row.ID, "apk-") == packages {
			filtered = append(filtered, row)
		}
	}
	out = filtered
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}
func (s *Store) RuntimeIdempotency(ctx context.Context, key, digest string) (RuntimeExperimentRecord, bool, error) {
	if key == "" {
		return RuntimeExperimentRecord{}, false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		v, ok := s.mem.runtimeIdempotency[key]
		if ok && v.Request != digest {
			return RuntimeExperimentRecord{}, true, &RuntimeExperimentConflict{Message: "idempotency key reused with different request"}
		}
		return runtimeClone(v.Record), ok, nil
	}
	var request string
	var raw []byte
	err := s.db.QueryRowContext(ctx, "SELECT request_sha256,result_json FROM revlab_runtime_idempotency WHERE scope_key=$1", key).Scan(&request, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return RuntimeExperimentRecord{}, false, nil
	}
	if err != nil {
		return RuntimeExperimentRecord{}, false, err
	}
	if request != digest {
		return RuntimeExperimentRecord{}, true, &RuntimeExperimentConflict{Message: "idempotency key reused with different request"}
	}
	var v RuntimeExperimentRecord
	err = json.Unmarshal(raw, &v)
	return v, true, err
}
func (s *Store) ApplyRuntimeExperiment(ctx context.Context, c RuntimeExperimentCommand) (RuntimeExperimentRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return RuntimeExperimentRecord{}, false, err
	}
	c.Record.CreatedAt = c.Record.CreatedAt.UTC()
	c.Event.ExperimentID = c.Record.ID
	c.Event.EventNo = c.Record.Revision
	c.Event.CreatedAt = time.Now().UTC()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return RuntimeExperimentRecord{}, false, err
		}
		if c.IdempotencyKey != "" {
			if prior, ok := s.mem.runtimeIdempotency[c.IdempotencyKey]; ok {
				if prior.Request != c.RequestSHA256 {
					return RuntimeExperimentRecord{}, false, &RuntimeExperimentConflict{Message: "idempotency request conflict"}
				}
				return runtimeClone(prior.Record), false, nil
			}
		}
		old, found := s.mem.runtimeExperiments[c.Record.ID]
		if err := validateRuntimeChange(old, found, c); err != nil {
			return old, false, err
		}
		if _, ok := s.mem.targets[c.Record.TargetID]; !ok {
			return old, false, sql.ErrNoRows
		}
		if owner := s.mem.runtimeLocks[c.Record.BindingKey]; c.AcquireBinding && owner != "" && owner != c.Record.ID {
			return old, false, &RuntimeExperimentConflict{ActiveExperimentID: owner, Message: "runtime binding is occupied"}
		}
		for _, events := range s.mem.runtimeEvents {
			for _, event := range events {
				if event.SourceEventID == c.Event.SourceEventID {
					return old, false, &RuntimeExperimentConflict{Message: "duplicate event source"}
				}
			}
		}
		for _, record := range s.mem.runtimeExperiments {
			if c.Record.ExecutionID != "" && record.ExecutionID == c.Record.ExecutionID && record.ID != c.Record.ID {
				return old, false, &RuntimeExperimentConflict{Message: "execution ID already owned"}
			}
		}
		if c.AcquireBinding {
			s.mem.runtimeLocks[c.Record.BindingKey] = c.Record.ID
		}
		if c.ReleaseBinding && s.mem.runtimeLocks[c.Record.BindingKey] == c.Record.ID {
			delete(s.mem.runtimeLocks, c.Record.BindingKey)
		}
		s.mem.runtimeExperiments[c.Record.ID] = runtimeClone(c.Record)
		s.mem.runtimeEvents[c.Record.ID] = append(s.mem.runtimeEvents[c.Record.ID], runtimeClone(c.Event))
		if c.IdempotencyKey != "" {
			s.mem.runtimeIdempotency[c.IdempotencyKey] = runtimeIdempotency{c.RequestSHA256, runtimeClone(c.Record)}
		}
		return runtimeClone(c.Record), true, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RuntimeExperimentRecord{}, false, err
	}
	defer tx.Rollback()
	// Stable ordering: idempotency domain, binding, then experiment record.
	for _, key := range []string{"runtime_idem:" + c.IdempotencyKey, "runtime_binding:" + c.Record.BindingKey, "runtime_experiment:" + c.Record.ID} {
		if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", key); err != nil {
			return RuntimeExperimentRecord{}, false, err
		}
	}
	if c.IdempotencyKey != "" {
		var hash string
		var raw []byte
		err = tx.QueryRowContext(ctx, "SELECT request_sha256,result_json FROM revlab_runtime_idempotency WHERE scope_key=$1", c.IdempotencyKey).Scan(&hash, &raw)
		if err == nil {
			if hash != c.RequestSHA256 {
				return RuntimeExperimentRecord{}, false, &RuntimeExperimentConflict{Message: "idempotency request conflict"}
			}
			var prior RuntimeExperimentRecord
			err = json.Unmarshal(raw, &prior)
			return prior, false, err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return RuntimeExperimentRecord{}, false, err
		}
	}
	var raw []byte
	var old RuntimeExperimentRecord
	err = tx.QueryRowContext(ctx, "SELECT record_json FROM revlab_runtime_experiments WHERE id=$1 FOR UPDATE", c.Record.ID).Scan(&raw)
	found := err == nil
	if found {
		if err = json.Unmarshal(raw, &old); err != nil {
			return old, false, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return old, false, err
	}
	if err = validateRuntimeChange(old, found, c); err != nil {
		return old, false, err
	}
	if c.AcquireBinding {
		var owner string
		err = tx.QueryRowContext(ctx, "SELECT experiment_id FROM revlab_runtime_binding_locks WHERE binding_key=$1", c.Record.BindingKey).Scan(&owner)
		if err == nil && owner != c.Record.ID {
			return old, false, &RuntimeExperimentConflict{ActiveExperimentID: owner, Message: "runtime binding is occupied"}
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return old, false, err
		}
	}
	raw, err = json.Marshal(c.Record)
	if err != nil {
		return old, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO revlab_runtime_experiments(id,target_id,project_id,run_id,binding_key,spec_sha256,execution_id,revision,record_json,created_at) VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,$9::jsonb,$10) ON CONFLICT(id) DO UPDATE SET execution_id=EXCLUDED.execution_id,revision=EXCLUDED.revision,record_json=EXCLUDED.record_json`, c.Record.ID, c.Record.TargetID, c.Record.ProjectID, c.Record.RunID, c.Record.BindingKey, c.Record.SpecSHA256, c.Record.ExecutionID, c.Record.Revision, string(raw), c.Record.CreatedAt)
	if err != nil {
		return old, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO revlab_runtime_experiment_events(experiment_id,event_no,source_event_id,actor,kind,payload_json,created_at) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7)`, c.Record.ID, c.Event.EventNo, c.Event.SourceEventID, c.Event.Actor, c.Event.Kind, string(c.Event.Payload), c.Event.CreatedAt)
	if err != nil {
		return old, false, err
	}
	if c.AcquireBinding {
		_, err = tx.ExecContext(ctx, `INSERT INTO revlab_runtime_binding_locks(binding_key,experiment_id,acquired_at) VALUES($1,$2,$3) ON CONFLICT(binding_key) DO NOTHING`, c.Record.BindingKey, c.Record.ID, c.Event.CreatedAt)
		if err != nil {
			return old, false, err
		}
	}
	if c.ReleaseBinding {
		if _, err = tx.ExecContext(ctx, "DELETE FROM revlab_runtime_binding_locks WHERE binding_key=$1 AND experiment_id=$2", c.Record.BindingKey, c.Record.ID); err != nil {
			return old, false, err
		}
	}
	if c.IdempotencyKey != "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO revlab_runtime_idempotency(scope_key,request_sha256,experiment_id,result_json) VALUES($1,$2,$3,$4::jsonb)`, c.IdempotencyKey, c.RequestSHA256, c.Record.ID, string(raw))
		if err != nil {
			return old, false, err
		}
	}
	if err = tx.Commit(); err != nil {
		return old, false, err
	}
	return c.Record, true, nil
}
func (s *Store) RuntimeExperimentEvents(ctx context.Context, id string, after int64, limit int) ([]RuntimeExperimentEvent, error) {
	if limit < 1 || limit > 200 {
		limit = 200
	}
	out := []RuntimeExperimentEvent{}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, e := range s.mem.runtimeEvents[id] {
			if e.EventNo > after && len(out) < limit {
				out = append(out, runtimeClone(e))
			}
		}
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT event_no,source_event_id,actor,kind,payload_json,created_at,timeline_delivered FROM revlab_runtime_experiment_events WHERE experiment_id=$1 AND event_no>$2 ORDER BY event_no LIMIT $3`, id, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e := RuntimeExperimentEvent{ExperimentID: id}
		if err = rows.Scan(&e.EventNo, &e.SourceEventID, &e.Actor, &e.Kind, &e.Payload, &e.CreatedAt, &e.TimelineDelivered); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Delivery is idempotent via source_event_id, independent of device dispatch.
func (s *Store) DeliverRuntimeTimeline(ctx context.Context, rec RuntimeExperimentRecord, e RuntimeExperimentEvent) error {
	ev := TimelineEvent{TargetID: rec.TargetID, Kind: "runtime_experiment", Title: e.Kind, Summary: fmt.Sprintf("experiment=%s event=%d", rec.ID, e.EventNo), CreatedAt: e.CreatedAt, SourceEventID: e.SourceEventID, Payload: map[string]any{"experiment_id": rec.ID, "project_id": rec.ProjectID, "run_id": rec.RunID, "event_no": e.EventNo}}
	if strings.HasPrefix(rec.ID, "apk-") {
		ev.Kind = "package_version"
		ev.Summary = fmt.Sprintf("package_version=%s event=%d", rec.ID, e.EventNo)
		delete(ev.Payload, "experiment_id")
		ev.Payload["version_id"] = rec.ID
	}
	if _, err := s.AppendTimelineEvent(ctx, ev); err != nil {
		return err
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		events := s.mem.runtimeEvents[rec.ID]
		for i := range events {
			if events[i].EventNo == e.EventNo {
				events[i].TimelineDelivered = true
			}
		}
		return nil
	}
	_, err := s.db.ExecContext(ctx, "UPDATE revlab_runtime_experiment_events SET timeline_delivered=TRUE WHERE experiment_id=$1 AND event_no=$2", rec.ID, e.EventNo)
	return err
}
func RuntimeBindingKey(host, device, pkg string) string {
	return strings.Join([]string{host, device, pkg}, "/")
}
