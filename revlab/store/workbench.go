package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
)

func scopedKey(targetID, id string) string {
	return targetID + "\x00" + id
}

// ---------- Memory / Protocol Struct Definitions ----------

// StructRecord persists one ReClass-style memory struct or protocol layout
// scoped to a RevLab target.
type StructRecord struct {
	ID           string                  `json:"id"`
	TargetID     string                  `json:"target_id"`
	Name         string                  `json:"name"`
	BaseAddr     string                  `json:"base_addr,omitempty"`
	ProtocolHint string                  `json:"protocol_hint,omitempty"`
	Fields       []callgraph.StructField `json:"fields"`
	CreatedAt    time.Time               `json:"created_at"`
	UpdatedAt    time.Time               `json:"updated_at"`
}

// ToStructDef converts StructRecord to the engine-level callgraph.StructDef.
func (r StructRecord) ToStructDef() callgraph.StructDef {
	cp := cloneStructRecord(r)
	return callgraph.StructDef{
		ID:           cp.ID,
		TargetID:     cp.TargetID,
		Name:         cp.Name,
		BaseAddr:     cp.BaseAddr,
		ProtocolHint: cp.ProtocolHint,
		Fields:       cp.Fields,
		UpdatedAt:    cp.UpdatedAt,
	}
}

// ListStructs returns all struct definitions for targetID ordered by UpdatedAt desc, ID asc.
func (s *Store) ListStructs(ctx context.Context, targetID string) ([]StructRecord, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []StructRecord
		for _, rec := range s.mem.structDefs {
			if rec.TargetID == targetID {
				out = append(out, cloneStructRecord(rec))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
				return out[i].UpdatedAt.After(out[j].UpdatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, name, base_addr, protocol_hint, fields_json, created_at, updated_at
FROM revlab_struct_defs
WHERE target_id = $1
ORDER BY updated_at DESC, id ASC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list structs: %w", err)
	}
	defer rows.Close()
	var out []StructRecord
	for rows.Next() {
		rec, err := scanStructRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetStruct loads a single struct definition by (targetID, id).
func (s *Store) GetStruct(ctx context.Context, targetID, id string) (StructRecord, bool, error) {
	targetID = strings.TrimSpace(targetID)
	id = strings.TrimSpace(id)
	if targetID == "" || id == "" {
		return StructRecord{}, false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		rec, ok := s.mem.structDefs[scopedKey(targetID, id)]
		if !ok {
			return StructRecord{}, false, nil
		}
		return cloneStructRecord(rec), true, nil
	}
	rec, err := scanStructRow(s.db.QueryRowContext(ctx, `
SELECT id, target_id, name, base_addr, protocol_hint, fields_json, created_at, updated_at
FROM revlab_struct_defs
WHERE target_id = $1 AND id = $2`, targetID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return StructRecord{}, false, nil
	}
	if err != nil {
		return StructRecord{}, false, fmt.Errorf("get struct %s/%s: %w", targetID, id, err)
	}
	return rec, true, nil
}

// UpsertStruct creates or updates a struct definition scoped to rec.TargetID.
func (s *Store) UpsertStruct(ctx context.Context, rec StructRecord) (StructRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	rec.TargetID = strings.TrimSpace(rec.TargetID)
	rec.Name = strings.TrimSpace(rec.Name)
	if rec.ID == "" || rec.TargetID == "" || rec.Name == "" {
		return StructRecord{}, errors.New("struct definition requires id, target_id, and name")
	}
	now := s.currentTime()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}
	rec.UpdatedAt = now
	if rec.Fields == nil {
		rec.Fields = []callgraph.StructField{}
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := scopedKey(rec.TargetID, rec.ID)
		if prev, ok := s.mem.structDefs[k]; ok && !prev.CreatedAt.IsZero() {
			rec.CreatedAt = prev.CreatedAt
		}
		cp := cloneStructRecord(rec)
		s.mem.structDefs[k] = cp
		return cloneStructRecord(cp), nil
	}

	fieldsJSON, err := marshalJSONSlice(rec.Fields)
	if err != nil {
		return StructRecord{}, fmt.Errorf("marshal struct fields: %w", err)
	}
	err = s.db.QueryRowContext(ctx, `
INSERT INTO revlab_struct_defs (target_id, id, name, base_addr, protocol_hint, fields_json, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
ON CONFLICT (target_id, id) DO UPDATE SET
    name          = EXCLUDED.name,
    base_addr     = EXCLUDED.base_addr,
    protocol_hint = EXCLUDED.protocol_hint,
    fields_json   = EXCLUDED.fields_json,
    updated_at    = EXCLUDED.updated_at
RETURNING created_at, updated_at`,
		rec.TargetID, rec.ID, rec.Name, rec.BaseAddr, rec.ProtocolHint, string(fieldsJSON), rec.CreatedAt, rec.UpdatedAt,
	).Scan(&rec.CreatedAt, &rec.UpdatedAt)
	if err != nil {
		return StructRecord{}, fmt.Errorf("upsert struct %s/%s: %w", rec.TargetID, rec.ID, err)
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return rec, nil
}

// DeleteStruct removes one struct definition by (targetID, id).
func (s *Store) DeleteStruct(ctx context.Context, targetID, id string) (bool, error) {
	targetID = strings.TrimSpace(targetID)
	id = strings.TrimSpace(id)
	if targetID == "" || id == "" {
		return false, nil
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := scopedKey(targetID, id)
		if _, ok := s.mem.structDefs[k]; !ok {
			return false, nil
		}
		delete(s.mem.structDefs, k)
		return true, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM revlab_struct_defs WHERE target_id = $1 AND id = $2`, targetID, id)
	if err != nil {
		return false, fmt.Errorf("delete struct %s/%s: %w", targetID, id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func scanStructRow(sc rowScanner) (StructRecord, error) {
	var rec StructRecord
	var fieldsRaw []byte
	if err := sc.Scan(
		&rec.ID, &rec.TargetID, &rec.Name, &rec.BaseAddr, &rec.ProtocolHint,
		&fieldsRaw, &rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return StructRecord{}, err
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	if len(fieldsRaw) > 0 {
		if err := json.Unmarshal(fieldsRaw, &rec.Fields); err != nil {
			return StructRecord{}, fmt.Errorf("unmarshal struct fields: %w", err)
		}
	}
	if rec.Fields == nil {
		rec.Fields = []callgraph.StructField{}
	}
	return rec, nil
}

// ---------- Controlled Verification Plans ----------

// VerificationPlan stores a controlled verification test matrix, approval
// audit record, execution results, restore verification state, and dual-side
// adjudication verdict.
type VerificationPlan struct {
	ID            string           `json:"id"`
	TargetID      string           `json:"target_id"`
	LineID        string           `json:"line_id,omitempty"`
	NodeID        string           `json:"node_id,omitempty"`
	Title         string           `json:"title"`
	Mode          string           `json:"mode"`   // offline_boundary | differential_replay | controlled_probe
	Status        string           `json:"status"` // draft | pending_approval | approved | running | completed | rejected | failed
	ApprovedBy    string           `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time       `json:"approved_at,omitempty"`
	ApprovalNote  string           `json:"approval_note,omitempty"`
	TestMatrix    []map[string]any `json:"test_matrix,omitempty"`
	Results       map[string]any   `json:"results,omitempty"`
	RestoreStatus string           `json:"restore_status,omitempty"` // not_needed | pending | verified | failed
	Verdict       string           `json:"verdict,omitempty"`        // client_enforced | server_enforced | dual_enforced | inconclusive | vulnerable | safe
	Attribution   map[string]any   `json:"attribution,omitempty"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
}

// ListVerificationPlans lists verification plans for targetID ordered newest updated first.
func (s *Store) ListVerificationPlans(ctx context.Context, targetID string) ([]VerificationPlan, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []VerificationPlan
		for _, p := range s.mem.verificationPlans {
			if p.TargetID == targetID {
				out = append(out, cloneVerificationPlan(p))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
				return out[i].UpdatedAt.After(out[j].UpdatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, line_id, node_id, title, mode, status,
       approved_by, approved_at, approval_note,
       test_matrix_json, results_json, restore_status, verdict, attribution_json,
       created_at, updated_at
FROM revlab_verification_plans
WHERE target_id = $1
ORDER BY updated_at DESC, id ASC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list verification plans: %w", err)
	}
	defer rows.Close()
	var out []VerificationPlan
	for rows.Next() {
		p, err := scanVerificationPlanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetVerificationPlan loads one verification plan by (targetID, planID).
func (s *Store) GetVerificationPlan(ctx context.Context, targetID, planID string) (VerificationPlan, bool, error) {
	targetID = strings.TrimSpace(targetID)
	planID = strings.TrimSpace(planID)
	if targetID == "" || planID == "" {
		return VerificationPlan{}, false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.mem.verificationPlans[scopedKey(targetID, planID)]
		if !ok {
			return VerificationPlan{}, false, nil
		}
		return cloneVerificationPlan(p), true, nil
	}
	p, err := scanVerificationPlanRow(s.db.QueryRowContext(ctx, `
SELECT id, target_id, line_id, node_id, title, mode, status,
       approved_by, approved_at, approval_note,
       test_matrix_json, results_json, restore_status, verdict, attribution_json,
       created_at, updated_at
FROM revlab_verification_plans
WHERE target_id = $1 AND id = $2`, targetID, planID))
	if errors.Is(err, sql.ErrNoRows) {
		return VerificationPlan{}, false, nil
	}
	if err != nil {
		return VerificationPlan{}, false, fmt.Errorf("get verification plan %s/%s: %w", targetID, planID, err)
	}
	return p, true, nil
}

// UpsertVerificationPlan creates or updates a verification plan.
func (s *Store) UpsertVerificationPlan(ctx context.Context, plan VerificationPlan) (VerificationPlan, error) {
	plan.ID = strings.TrimSpace(plan.ID)
	plan.TargetID = strings.TrimSpace(plan.TargetID)
	plan.Title = strings.TrimSpace(plan.Title)
	if plan.ID == "" || plan.TargetID == "" || plan.Title == "" {
		return VerificationPlan{}, errors.New("verification plan requires id, target_id, and title")
	}
	if strings.TrimSpace(plan.Mode) == "" {
		plan.Mode = "offline_boundary"
	}
	if strings.TrimSpace(plan.Status) == "" {
		plan.Status = "draft"
	}
	now := s.currentTime()
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = now
	} else {
		plan.CreatedAt = plan.CreatedAt.UTC()
	}
	plan.UpdatedAt = now
	if plan.ApprovedAt != nil {
		ts := plan.ApprovedAt.UTC()
		plan.ApprovedAt = &ts
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := scopedKey(plan.TargetID, plan.ID)
		if prev, ok := s.mem.verificationPlans[k]; ok && !prev.CreatedAt.IsZero() {
			plan.CreatedAt = prev.CreatedAt
		}
		cp := cloneVerificationPlan(plan)
		s.mem.verificationPlans[k] = cp
		return cloneVerificationPlan(cp), nil
	}

	matrixJSON, err := marshalJSONSlice(plan.TestMatrix)
	if err != nil {
		return VerificationPlan{}, fmt.Errorf("marshal test_matrix: %w", err)
	}
	resultsJSON, err := marshalJSONMap(plan.Results)
	if err != nil {
		return VerificationPlan{}, fmt.Errorf("marshal results: %w", err)
	}
	attrJSON, err := marshalJSONMap(plan.Attribution)
	if err != nil {
		return VerificationPlan{}, fmt.Errorf("marshal attribution: %w", err)
	}
	var approvedAt sql.NullTime
	if plan.ApprovedAt != nil {
		approvedAt = sql.NullTime{Time: plan.ApprovedAt.UTC(), Valid: true}
	}

	err = s.db.QueryRowContext(ctx, `
INSERT INTO revlab_verification_plans (
    target_id, id, line_id, node_id, title, mode, status,
    approved_by, approved_at, approval_note,
    test_matrix_json, results_json, restore_status, verdict, attribution_json,
    created_at, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13, $14, $15::jsonb, $16, $17)
ON CONFLICT (target_id, id) DO UPDATE SET
    line_id          = EXCLUDED.line_id,
    node_id          = EXCLUDED.node_id,
    title            = EXCLUDED.title,
    mode             = EXCLUDED.mode,
    status           = EXCLUDED.status,
    approved_by      = EXCLUDED.approved_by,
    approved_at      = EXCLUDED.approved_at,
    approval_note    = EXCLUDED.approval_note,
    test_matrix_json = EXCLUDED.test_matrix_json,
    results_json     = EXCLUDED.results_json,
    restore_status   = EXCLUDED.restore_status,
    verdict          = EXCLUDED.verdict,
    attribution_json = EXCLUDED.attribution_json,
    updated_at       = EXCLUDED.updated_at
RETURNING created_at, updated_at`,
		plan.TargetID, plan.ID, plan.LineID, plan.NodeID, plan.Title, plan.Mode, plan.Status,
		plan.ApprovedBy, approvedAt, plan.ApprovalNote,
		string(matrixJSON), string(resultsJSON), plan.RestoreStatus, plan.Verdict, string(attrJSON),
		plan.CreatedAt, plan.UpdatedAt,
	).Scan(&plan.CreatedAt, &plan.UpdatedAt)
	if err != nil {
		return VerificationPlan{}, fmt.Errorf("upsert verification plan %s/%s: %w", plan.TargetID, plan.ID, err)
	}
	plan.CreatedAt = plan.CreatedAt.UTC()
	plan.UpdatedAt = plan.UpdatedAt.UTC()
	return plan, nil
}

// TransitionVerificationPlan atomically transitions a verification plan from
// one of allowedFrom statuses by executing mutate under an exclusive lock
// (s.mu.Lock in memory; SELECT ... FOR UPDATE inside a transaction in PG).
//
// Returns:
//   - (nil, false, nil)      if the plan does not exist
//   - (&current, false, nil) if current.Status is not in allowedFrom
//   - (&updated, true, nil)  if the transition succeeded and was persisted
//   - (nil, false, err)      if mutate or storage returned an error
func (s *Store) TransitionVerificationPlan(
	ctx context.Context,
	targetID, planID string,
	allowedFrom []string,
	mutate func(*VerificationPlan) error,
) (*VerificationPlan, bool, error) {
	targetID = strings.TrimSpace(targetID)
	planID = strings.TrimSpace(planID)
	if targetID == "" || planID == "" {
		return nil, false, nil
	}

	now := s.currentTime()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := scopedKey(targetID, planID)
		cur, ok := s.mem.verificationPlans[k]
		if !ok {
			return nil, false, nil
		}
		if !slices.Contains(allowedFrom, cur.Status) {
			cp := cloneVerificationPlan(cur)
			return &cp, false, nil
		}
		next := cloneVerificationPlan(cur)
		if mutate != nil {
			if err := mutate(&next); err != nil {
				return nil, false, err
			}
		}
		next.ID = cur.ID
		next.TargetID = cur.TargetID
		next.CreatedAt = cur.CreatedAt
		next.UpdatedAt = now
		if next.ApprovedAt != nil {
			ts := next.ApprovedAt.UTC()
			next.ApprovedAt = &ts
		}
		stored := cloneVerificationPlan(next)
		s.mem.verificationPlans[k] = stored
		ret := cloneVerificationPlan(stored)
		return &ret, true, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("begin verification transition tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	cur, err := scanVerificationPlanRow(tx.QueryRowContext(ctx, `
SELECT id, target_id, line_id, node_id, title, mode, status,
       approved_by, approved_at, approval_note,
       test_matrix_json, results_json, restore_status, verdict, attribution_json,
       created_at, updated_at
FROM revlab_verification_plans
WHERE target_id = $1 AND id = $2
FOR UPDATE`, targetID, planID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("lock verification plan %s/%s: %w", targetID, planID, err)
	}
	if !slices.Contains(allowedFrom, cur.Status) {
		return &cur, false, nil
	}

	next := cloneVerificationPlan(cur)
	if mutate != nil {
		if err := mutate(&next); err != nil {
			return nil, false, err
		}
	}
	next.ID = cur.ID
	next.TargetID = cur.TargetID
	next.CreatedAt = cur.CreatedAt
	next.UpdatedAt = s.currentTime()
	if next.ApprovedAt != nil {
		ts := next.ApprovedAt.UTC()
		next.ApprovedAt = &ts
	}

	matrixJSON, err := marshalJSONSlice(next.TestMatrix)
	if err != nil {
		return nil, false, fmt.Errorf("marshal test_matrix: %w", err)
	}
	resultsJSON, err := marshalJSONMap(next.Results)
	if err != nil {
		return nil, false, fmt.Errorf("marshal results: %w", err)
	}
	attrJSON, err := marshalJSONMap(next.Attribution)
	if err != nil {
		return nil, false, fmt.Errorf("marshal attribution: %w", err)
	}
	var approvedAt sql.NullTime
	if next.ApprovedAt != nil {
		approvedAt = sql.NullTime{Time: next.ApprovedAt.UTC(), Valid: true}
	}

	if err := tx.QueryRowContext(ctx, `
UPDATE revlab_verification_plans SET
    line_id          = $3,
    node_id          = $4,
    title            = $5,
    mode             = $6,
    status           = $7,
    approved_by      = $8,
    approved_at      = $9,
    approval_note    = $10,
    test_matrix_json = $11::jsonb,
    results_json     = $12::jsonb,
    restore_status   = $13,
    verdict          = $14,
    attribution_json = $15::jsonb,
    updated_at       = $16
WHERE target_id = $1 AND id = $2
RETURNING created_at, updated_at`,
		next.TargetID, next.ID, next.LineID, next.NodeID, next.Title, next.Mode, next.Status,
		next.ApprovedBy, approvedAt, next.ApprovalNote,
		string(matrixJSON), string(resultsJSON), next.RestoreStatus, next.Verdict, string(attrJSON),
		next.UpdatedAt,
	).Scan(&next.CreatedAt, &next.UpdatedAt); err != nil {
		return nil, false, fmt.Errorf("update verification plan %s/%s: %w", targetID, planID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, fmt.Errorf("commit verification plan %s/%s: %w", targetID, planID, err)
	}
	next.CreatedAt = next.CreatedAt.UTC()
	next.UpdatedAt = next.UpdatedAt.UTC()
	return &next, true, nil
}

func scanVerificationPlanRow(sc rowScanner) (VerificationPlan, error) {
	var p VerificationPlan
	var approvedAt sql.NullTime
	var matrixRaw, resultsRaw, attrRaw []byte
	if err := sc.Scan(
		&p.ID, &p.TargetID, &p.LineID, &p.NodeID, &p.Title, &p.Mode, &p.Status,
		&p.ApprovedBy, &approvedAt, &p.ApprovalNote,
		&matrixRaw, &resultsRaw, &p.RestoreStatus, &p.Verdict, &attrRaw,
		&p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return VerificationPlan{}, err
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	if approvedAt.Valid {
		ts := approvedAt.Time.UTC()
		p.ApprovedAt = &ts
	}
	if len(matrixRaw) > 0 {
		if err := json.Unmarshal(matrixRaw, &p.TestMatrix); err != nil {
			return VerificationPlan{}, fmt.Errorf("unmarshal test_matrix: %w", err)
		}
	}
	if len(resultsRaw) > 0 {
		if err := json.Unmarshal(resultsRaw, &p.Results); err != nil {
			return VerificationPlan{}, fmt.Errorf("unmarshal results: %w", err)
		}
	}
	if len(attrRaw) > 0 {
		if err := json.Unmarshal(attrRaw, &p.Attribution); err != nil {
			return VerificationPlan{}, fmt.Errorf("unmarshal attribution: %w", err)
		}
	}
	return p, nil
}

// ---------- Frozen Graph Baselines ----------

// BaselineRecord persists one frozen GraphBaseline snapshot for cross-version
// regression analysis.
type BaselineRecord struct {
	ID           string                  `json:"id"`
	TargetID     string                  `json:"target_id"`
	Label        string                  `json:"label"`
	TargetSHA256 string                  `json:"target_sha256"`
	NodeCount    int                     `json:"node_count"`
	EdgeCount    int                     `json:"edge_count"`
	Snapshot     callgraph.GraphBaseline `json:"snapshot"`
	CreatedAt    time.Time               `json:"created_at"`
}

// BaselineSummary is the lightweight metadata view of a BaselineRecord without
// loading the full snapshot_json payload (used by list/dropdown endpoints).
type BaselineSummary struct {
	ID           string    `json:"id"`
	TargetID     string    `json:"target_id"`
	Label        string    `json:"label"`
	TargetSHA256 string    `json:"target_sha256"`
	NodeCount    int       `json:"node_count"`
	EdgeCount    int       `json:"edge_count"`
	CreatedAt    time.Time `json:"created_at"`
}

// ListBaselineSummaries returns lightweight metadata rows for targetID ordered
// newest first, avoiding reading or transmitting full snapshot_json blobs.
func (s *Store) ListBaselineSummaries(ctx context.Context, targetID string) ([]BaselineSummary, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []BaselineSummary
		for _, rec := range s.mem.baselines {
			if rec.TargetID == targetID {
				out = append(out, BaselineSummary{
					ID:           rec.ID,
					TargetID:     rec.TargetID,
					Label:        rec.Label,
					TargetSHA256: rec.TargetSHA256,
					NodeCount:    rec.NodeCount,
					EdgeCount:    rec.EdgeCount,
					CreatedAt:    rec.CreatedAt,
				})
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.After(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, label, target_sha256, node_count, edge_count, created_at
FROM revlab_baselines
WHERE target_id = $1
ORDER BY created_at DESC, id ASC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list baseline summaries: %w", err)
	}
	defer rows.Close()
	var out []BaselineSummary
	for rows.Next() {
		var rec BaselineSummary
		if err := rows.Scan(&rec.ID, &rec.TargetID, &rec.Label, &rec.TargetSHA256, &rec.NodeCount, &rec.EdgeCount, &rec.CreatedAt); err != nil {
			return nil, err
		}
		rec.CreatedAt = rec.CreatedAt.UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListBaselines lists all baselines for targetID ordered newest first.
func (s *Store) ListBaselines(ctx context.Context, targetID string) ([]BaselineRecord, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []BaselineRecord
		for _, rec := range s.mem.baselines {
			if rec.TargetID == targetID {
				out = append(out, cloneBaselineRecord(rec))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.After(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, label, target_sha256, node_count, edge_count, snapshot_json, created_at
FROM revlab_baselines
WHERE target_id = $1
ORDER BY created_at DESC, id ASC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list baselines: %w", err)
	}
	defer rows.Close()
	var out []BaselineRecord
	for rows.Next() {
		rec, err := scanBaselineRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetBaseline loads a single baseline snapshot by (targetID, baselineID).
func (s *Store) GetBaseline(ctx context.Context, targetID, baselineID string) (BaselineRecord, bool, error) {
	targetID = strings.TrimSpace(targetID)
	baselineID = strings.TrimSpace(baselineID)
	if targetID == "" || baselineID == "" {
		return BaselineRecord{}, false, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		rec, ok := s.mem.baselines[scopedKey(targetID, baselineID)]
		if !ok {
			return BaselineRecord{}, false, nil
		}
		return cloneBaselineRecord(rec), true, nil
	}
	rec, err := scanBaselineRow(s.db.QueryRowContext(ctx, `
SELECT id, target_id, label, target_sha256, node_count, edge_count, snapshot_json, created_at
FROM revlab_baselines
WHERE target_id = $1 AND id = $2`, targetID, baselineID))
	if errors.Is(err, sql.ErrNoRows) {
		return BaselineRecord{}, false, nil
	}
	if err != nil {
		return BaselineRecord{}, false, fmt.Errorf("get baseline %s/%s: %w", targetID, baselineID, err)
	}
	return rec, true, nil
}

// CreateBaseline persists a new frozen baseline snapshot.
func (s *Store) CreateBaseline(ctx context.Context, rec BaselineRecord) (BaselineRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	rec.TargetID = strings.TrimSpace(rec.TargetID)
	if rec.ID == "" || rec.TargetID == "" {
		return BaselineRecord{}, errors.New("baseline requires id and target_id")
	}
	if strings.TrimSpace(rec.Label) == "" {
		rec.Label = rec.Snapshot.Label
	}
	if rec.Label == "" {
		rec.Label = rec.ID
	}
	if strings.TrimSpace(rec.TargetSHA256) == "" {
		rec.TargetSHA256 = rec.Snapshot.TargetSHA256
	}
	if rec.NodeCount == 0 && rec.Snapshot.NodeCount > 0 {
		rec.NodeCount = rec.Snapshot.NodeCount
	}
	if rec.EdgeCount == 0 && rec.Snapshot.EdgeCount > 0 {
		rec.EdgeCount = rec.Snapshot.EdgeCount
	}
	if rec.Snapshot.ID == "" {
		rec.Snapshot.ID = rec.ID
	}
	if rec.Snapshot.TargetID == "" {
		rec.Snapshot.TargetID = rec.TargetID
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.currentTime()
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := scopedKey(rec.TargetID, rec.ID)
		if _, exists := s.mem.baselines[k]; exists {
			return BaselineRecord{}, fmt.Errorf("baseline %q already exists for target %q", rec.ID, rec.TargetID)
		}
		cp := cloneBaselineRecord(rec)
		s.mem.baselines[k] = cp
		return cloneBaselineRecord(cp), nil
	}

	snapJSON, err := json.Marshal(rec.Snapshot)
	if err != nil {
		return BaselineRecord{}, fmt.Errorf("marshal baseline snapshot: %w", err)
	}
	err = s.db.QueryRowContext(ctx, `
INSERT INTO revlab_baselines (target_id, id, label, target_sha256, node_count, edge_count, snapshot_json, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
RETURNING created_at`,
		rec.TargetID, rec.ID, rec.Label, rec.TargetSHA256, rec.NodeCount, rec.EdgeCount, string(snapJSON), rec.CreatedAt,
	).Scan(&rec.CreatedAt)
	if err != nil {
		return BaselineRecord{}, fmt.Errorf("create baseline %s/%s: %w", rec.TargetID, rec.ID, err)
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	return rec, nil
}

func scanBaselineRow(sc rowScanner) (BaselineRecord, error) {
	var rec BaselineRecord
	var snapRaw []byte
	if err := sc.Scan(
		&rec.ID, &rec.TargetID, &rec.Label, &rec.TargetSHA256,
		&rec.NodeCount, &rec.EdgeCount, &snapRaw, &rec.CreatedAt,
	); err != nil {
		return BaselineRecord{}, err
	}
	rec.CreatedAt = rec.CreatedAt.UTC()
	if len(snapRaw) > 0 {
		if err := json.Unmarshal(snapRaw, &rec.Snapshot); err != nil {
			return BaselineRecord{}, fmt.Errorf("unmarshal baseline snapshot: %w", err)
		}
	}
	return rec, nil
}

// ---------- Monotonic Unified Timeline Events ----------

// TimelineEvent is one ordered event on a target's unified reverse-engineering
// timeline (backing SSE Last-Event-ID incremental sync and gap backfill).
type TimelineEvent struct {
	SourceEventID string         `json:"source_event_id,omitempty"`
	Seq           int64          `json:"seq"`
	TargetID      string         `json:"target_id"`
	LineID        string         `json:"line_id,omitempty"`
	Kind          string         `json:"kind"`
	Title         string         `json:"title"`
	Summary       string         `json:"summary,omitempty"`
	NodeID        string         `json:"node_id,omitempty"`
	Payload       map[string]any `json:"payload,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
}

// AppendTimelineEvent appends ev to target's unified timeline, assigning a
// strictly monotonic per-target Seq starting at 1.
func (s *Store) AppendTimelineEvent(ctx context.Context, ev TimelineEvent) (TimelineEvent, error) {
	ev.TargetID = strings.TrimSpace(ev.TargetID)
	ev.Kind = strings.TrimSpace(ev.Kind)
	if ev.TargetID == "" || ev.Kind == "" {
		return TimelineEvent{}, errors.New("timeline event requires target_id and kind")
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = s.currentTime()
	} else {
		ev.CreatedAt = ev.CreatedAt.UTC()
	}

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ev.SourceEventID != "" {
			for _, events := range s.mem.timelineEvents {
				for _, old := range events {
					if old.SourceEventID == ev.SourceEventID {
						return cloneTimelineEvent(old), nil
					}
				}
			}
		}
		nextSeq := s.mem.timelineSeq[ev.TargetID] + 1
		s.mem.timelineSeq[ev.TargetID] = nextSeq
		ev.Seq = nextSeq
		cp := cloneTimelineEvent(ev)
		s.mem.timelineEvents[ev.TargetID] = append(s.mem.timelineEvents[ev.TargetID], cp)
		return cloneTimelineEvent(cp), nil
	}

	payloadJSON, err := marshalJSONMap(ev.Payload)
	if err != nil {
		return TimelineEvent{}, fmt.Errorf("marshal timeline payload: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TimelineEvent{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// Serialize per-target sequence assignment across concurrent writers.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "revlab_timeline:"+ev.TargetID); err != nil {
		return TimelineEvent{}, fmt.Errorf("lock timeline seq: %w", err)
	}
	if ev.SourceEventID != "" {
		var seq int64
		err := tx.QueryRowContext(ctx, "SELECT seq FROM revlab_timeline_events WHERE source_event_id=$1", ev.SourceEventID).Scan(&seq)
		if err == nil {
			ev.Seq = seq
			return ev, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return TimelineEvent{}, err
		}
	}
	var nextSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM revlab_timeline_events WHERE target_id = $1`, ev.TargetID).Scan(&nextSeq); err != nil {
		return TimelineEvent{}, fmt.Errorf("next timeline seq: %w", err)
	}
	ev.Seq = nextSeq
	if err := tx.QueryRowContext(ctx, `
INSERT INTO revlab_timeline_events (target_id, seq, line_id, kind, title, summary, node_id, payload_json, created_at, source_event_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9,NULLIF($10,''))
RETURNING created_at`,
		ev.TargetID, ev.Seq, ev.LineID, ev.Kind, ev.Title, ev.Summary, ev.NodeID, string(payloadJSON), ev.CreatedAt, ev.SourceEventID,
	).Scan(&ev.CreatedAt); err != nil {
		return TimelineEvent{}, fmt.Errorf("insert timeline event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return TimelineEvent{}, err
	}
	ev.CreatedAt = ev.CreatedAt.UTC()
	return ev, nil
}

// ListTimelineEvents returns events for targetID with seq > sinceSeq,
// optionally filtered by kind, ordered by seq ASC, capped by limit (default 200, max 1000).
func (s *Store) ListTimelineEvents(ctx context.Context, targetID string, sinceSeq int64, kind string, limit int) ([]TimelineEvent, error) {
	targetID = strings.TrimSpace(targetID)
	kind = strings.TrimSpace(kind)
	if targetID == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 200
	} else if limit > 1000 {
		limit = 1000
	}

	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		all := s.mem.timelineEvents[targetID]
		out := make([]TimelineEvent, 0, min(len(all), limit))
		for _, ev := range all {
			if ev.Seq <= sinceSeq {
				continue
			}
			if kind != "" && ev.Kind != kind {
				continue
			}
			out = append(out, cloneTimelineEvent(ev))
			if len(out) >= limit {
				break
			}
		}
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT seq, target_id, line_id, kind, title, summary, node_id, payload_json, created_at, COALESCE(source_event_id, '')
FROM revlab_timeline_events
WHERE target_id = $1 AND seq > $2 AND ($3 = '' OR kind = $3)
ORDER BY seq ASC
LIMIT $4`, targetID, sinceSeq, kind, limit)
	if err != nil {
		return nil, fmt.Errorf("list timeline events: %w", err)
	}
	defer rows.Close()
	var out []TimelineEvent
	for rows.Next() {
		var ev TimelineEvent
		var payloadRaw []byte
		if err := rows.Scan(&ev.Seq, &ev.TargetID, &ev.LineID, &ev.Kind, &ev.Title, &ev.Summary, &ev.NodeID, &payloadRaw, &ev.CreatedAt, &ev.SourceEventID); err != nil {
			return nil, err
		}
		ev.CreatedAt = ev.CreatedAt.UTC()
		if len(payloadRaw) > 0 {
			if err := json.Unmarshal(payloadRaw, &ev.Payload); err != nil {
				return nil, fmt.Errorf("unmarshal timeline payload: %w", err)
			}
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListTimelineEventsFrom returns events for targetID with seq >= fromSeq
// (inclusive, clamped to >= 1), optionally filtered by kind, ordered by
// seq ASC, capped by limit (default 200, max 1000).
func (s *Store) ListTimelineEventsFrom(ctx context.Context, targetID string, fromSeq int64, kind string, limit int) ([]TimelineEvent, error) {
	targetID = strings.TrimSpace(targetID)
	kind = strings.TrimSpace(kind)
	if targetID == "" {
		return nil, nil
	}
	if fromSeq < 1 {
		fromSeq = 1
	}
	if limit <= 0 {
		limit = 200
	} else if limit > 1000 {
		limit = 1000
	}

	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		all := s.mem.timelineEvents[targetID]
		out := make([]TimelineEvent, 0, min(len(all), limit))
		for _, ev := range all {
			if ev.Seq < fromSeq {
				continue
			}
			if kind != "" && ev.Kind != kind {
				continue
			}
			out = append(out, cloneTimelineEvent(ev))
			if len(out) >= limit {
				break
			}
		}
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT seq, target_id, line_id, kind, title, summary, node_id, payload_json, created_at, COALESCE(source_event_id, '')
FROM revlab_timeline_events
WHERE target_id = $1 AND seq >= $2 AND ($3 = '' OR kind = $3)
ORDER BY seq ASC
LIMIT $4`, targetID, fromSeq, kind, limit)
	if err != nil {
		return nil, fmt.Errorf("list timeline events from %d: %w", fromSeq, err)
	}
	defer rows.Close()
	var out []TimelineEvent
	for rows.Next() {
		var ev TimelineEvent
		var payloadRaw []byte
		if err := rows.Scan(&ev.Seq, &ev.TargetID, &ev.LineID, &ev.Kind, &ev.Title, &ev.Summary, &ev.NodeID, &payloadRaw, &ev.CreatedAt, &ev.SourceEventID); err != nil {
			return nil, err
		}
		ev.CreatedAt = ev.CreatedAt.UTC()
		if len(payloadRaw) > 0 {
			if err := json.Unmarshal(payloadRaw, &ev.Payload); err != nil {
				return nil, fmt.Errorf("unmarshal timeline payload: %w", err)
			}
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// LatestTimelineSeq returns the maximum assigned sequence number for targetID
// (0 when no timeline events exist). Used so SSE clients and tail queries know
// the exact tip cursor without replaying historical backlog.
func (s *Store) LatestTimelineSeq(ctx context.Context, targetID string) (int64, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return 0, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.mem.timelineSeq[targetID], nil
	}
	var seq int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM revlab_timeline_events WHERE target_id = $1`, targetID).Scan(&seq); err != nil {
		return 0, fmt.Errorf("latest timeline seq: %w", err)
	}
	return seq, nil
}

// ListLatestTimelineEvents returns the most recent limit events for targetID
// (optionally filtered by kind) ordered ascending by seq.
func (s *Store) ListLatestTimelineEvents(ctx context.Context, targetID, kind string, limit int) ([]TimelineEvent, error) {
	events, _, err := s.ListLatestTimelineWithCursor(ctx, targetID, kind, limit)
	return events, err
}

// ListLatestTimelineWithCursor atomically returns the most recent limit events
// (ordered ascending by seq) together with the exact global latestSeq observed
// at the same snapshot boundary (single RLock in memory, REPEATABLE READ tx in
// PostgreSQL) so initial SSE subscriptions never suffer a cursor gap.
func (s *Store) ListLatestTimelineWithCursor(ctx context.Context, targetID, kind string, limit int) ([]TimelineEvent, int64, error) {
	targetID = strings.TrimSpace(targetID)
	kind = strings.TrimSpace(kind)
	if targetID == "" {
		return nil, 0, nil
	}
	if limit <= 0 {
		limit = 200
	} else if limit > 1000 {
		limit = 1000
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		list := s.mem.timelineEvents[targetID]
		latestSeq := s.mem.timelineSeq[targetID]
		// Walk backwards so we allocate and clone at most limit events (O(limit)).
		out := make([]TimelineEvent, 0, min(limit, len(list)))
		for i := len(list) - 1; i >= 0 && len(out) < limit; i-- {
			if kind != "" && list[i].Kind != kind {
				continue
			}
			out = append(out, cloneTimelineEvent(list[i]))
		}
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		return out, latestSeq, nil
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("begin timeline snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var latestSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM revlab_timeline_events WHERE target_id = $1`, targetID).Scan(&latestSeq); err != nil {
		return nil, 0, fmt.Errorf("snapshot latest timeline seq: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `
SELECT seq, target_id, line_id, kind, title, summary, node_id, payload_json, created_at, COALESCE(source_event_id, '')
FROM (
	SELECT seq, target_id, line_id, kind, title, summary, node_id, payload_json, created_at, source_event_id
	FROM revlab_timeline_events
	WHERE target_id = $1 AND ($2 = '' OR kind = $2)
	ORDER BY seq DESC
	LIMIT $3
) recent
ORDER BY seq ASC`, targetID, kind, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("list latest timeline events: %w", err)
	}
	defer rows.Close()
	var out []TimelineEvent
	for rows.Next() {
		var ev TimelineEvent
		var payloadRaw []byte
		if err := rows.Scan(&ev.Seq, &ev.TargetID, &ev.LineID, &ev.Kind, &ev.Title, &ev.Summary, &ev.NodeID, &payloadRaw, &ev.CreatedAt, &ev.SourceEventID); err != nil {
			return nil, 0, err
		}
		ev.CreatedAt = ev.CreatedAt.UTC()
		if len(payloadRaw) > 0 {
			if err := json.Unmarshal(payloadRaw, &ev.Payload); err != nil {
				return nil, 0, fmt.Errorf("unmarshal timeline payload: %w", err)
			}
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, latestSeq, nil
}

// TimelineStats aggregates true all-time event totals, per-kind counts, and
// maximum seq for targetID without row-limit truncation.
func (s *Store) TimelineStats(ctx context.Context, targetID string) (int64, map[string]int64, int64, error) {
	targetID = strings.TrimSpace(targetID)
	byKind := make(map[string]int64)
	if targetID == "" {
		return 0, byKind, 0, nil
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		list := s.mem.timelineEvents[targetID]
		for _, ev := range list {
			byKind[ev.Kind]++
		}
		return int64(len(list)), byKind, s.mem.timelineSeq[targetID], nil
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return 0, nil, 0, fmt.Errorf("begin timeline stats tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
SELECT kind, COUNT(*), COALESCE(MAX(seq), 0)
FROM revlab_timeline_events
WHERE target_id = $1
GROUP BY kind`, targetID)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("timeline stats: %w", err)
	}
	defer rows.Close()
	var total, latestSeq int64
	for rows.Next() {
		var kind string
		var cnt, maxSeq int64
		if err := rows.Scan(&kind, &cnt, &maxSeq); err != nil {
			return 0, nil, 0, err
		}
		byKind[kind] = cnt
		total += cnt
		if maxSeq > latestSeq {
			latestSeq = maxSeq
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, 0, err
	}
	return total, byKind, latestSeq, nil
}

// ---------- Target Authorization & Egress Policies ----------

// TargetPolicy governs authorization mode (read_only vs authorized_test) and
// AI model egress redaction policy (allow_external | redacted_only | local_only)
// for one target.
type TargetPolicy struct {
	TargetID        string    `json:"target_id"`
	AuthMode        string    `json:"auth_mode"`   // read_only | authorized_test
	EgressMode      string    `json:"egress_mode"` // allow_external | redacted_only | local_only
	AllowedHosts    []string  `json:"allowed_hosts,omitempty"`
	RequireApproval bool      `json:"require_approval"`
	Notes           string    `json:"notes,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func defaultTargetPolicy(targetID string) TargetPolicy {
	return TargetPolicy{
		TargetID:        targetID,
		AuthMode:        "read_only",
		EgressMode:      "redacted_only",
		RequireApproval: true,
	}
}

// GetTargetPolicy returns the persisted policy for targetID, or the safe
// default (AuthMode="read_only", EgressMode="redacted_only", RequireApproval=true)
// when none has been configured yet.
func (s *Store) GetTargetPolicy(ctx context.Context, targetID string) (TargetPolicy, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return TargetPolicy{}, errors.New("target_id is required")
	}
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		p, ok := s.mem.targetPolicies[targetID]
		if !ok {
			return defaultTargetPolicy(targetID), nil
		}
		return cloneTargetPolicy(p), nil
	}

	var p TargetPolicy
	var hostsRaw []byte
	err := s.db.QueryRowContext(ctx, `
SELECT target_id, auth_mode, egress_mode, allowed_hosts_json, require_approval, notes, updated_at
FROM revlab_target_policies
WHERE target_id = $1`, targetID).Scan(
		&p.TargetID, &p.AuthMode, &p.EgressMode, &hostsRaw, &p.RequireApproval, &p.Notes, &p.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultTargetPolicy(targetID), nil
	}
	if err != nil {
		return TargetPolicy{}, fmt.Errorf("get target policy %s: %w", targetID, err)
	}
	p.UpdatedAt = p.UpdatedAt.UTC()
	if len(hostsRaw) > 0 {
		if err := json.Unmarshal(hostsRaw, &p.AllowedHosts); err != nil {
			return TargetPolicy{}, fmt.Errorf("unmarshal allowed_hosts: %w", err)
		}
	}
	return p, nil
}

// UpsertTargetPolicy validates and persists a target's authorization & egress policy.
func (s *Store) UpsertTargetPolicy(ctx context.Context, p TargetPolicy) (TargetPolicy, error) {
	p.TargetID = strings.TrimSpace(p.TargetID)
	if p.TargetID == "" {
		return TargetPolicy{}, errors.New("target policy requires target_id")
	}
	p.AuthMode = strings.TrimSpace(p.AuthMode)
	if p.AuthMode == "" {
		p.AuthMode = "read_only"
	}
	switch p.AuthMode {
	case "read_only", "authorized_test":
	default:
		return TargetPolicy{}, fmt.Errorf("invalid auth_mode %q (expected read_only or authorized_test)", p.AuthMode)
	}

	p.EgressMode = strings.TrimSpace(p.EgressMode)
	if p.EgressMode == "" {
		p.EgressMode = "redacted_only"
	}
	switch p.EgressMode {
	case "allow_external", "redacted_only", "local_only":
	default:
		return TargetPolicy{}, fmt.Errorf("invalid egress_mode %q (expected allow_external, redacted_only, or local_only)", p.EgressMode)
	}

	p.UpdatedAt = s.currentTime()

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		cp := cloneTargetPolicy(p)
		s.mem.targetPolicies[p.TargetID] = cp
		return cloneTargetPolicy(cp), nil
	}

	hostsJSON, err := marshalJSONSlice(p.AllowedHosts)
	if err != nil {
		return TargetPolicy{}, fmt.Errorf("marshal allowed_hosts: %w", err)
	}
	err = s.db.QueryRowContext(ctx, `
INSERT INTO revlab_target_policies (target_id, auth_mode, egress_mode, allowed_hosts_json, require_approval, notes, updated_at)
VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7)
ON CONFLICT (target_id) DO UPDATE SET
    auth_mode          = EXCLUDED.auth_mode,
    egress_mode        = EXCLUDED.egress_mode,
    allowed_hosts_json = EXCLUDED.allowed_hosts_json,
    require_approval   = EXCLUDED.require_approval,
    notes              = EXCLUDED.notes,
    updated_at         = EXCLUDED.updated_at
RETURNING updated_at`,
		p.TargetID, p.AuthMode, p.EgressMode, string(hostsJSON), p.RequireApproval, p.Notes, p.UpdatedAt,
	).Scan(&p.UpdatedAt)
	if err != nil {
		return TargetPolicy{}, fmt.Errorf("upsert target policy %s: %w", p.TargetID, err)
	}
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

// ---------- Consistent Point-in-Time Report Snapshot ----------

// ReportWorkbenchSnapshot holds a single point-in-time consistent view of all
// RevLab target workbench data needed for multi-audience report generation.
// In memory it is captured under a single RLock; in PostgreSQL it executes
// inside a single REPEATABLE READ READ ONLY transaction so concurrent writes
// cannot produce cross-source skew between graph, plans, structs, and timeline.
type ReportWorkbenchSnapshot struct {
	TargetID           string
	Target             *TargetRecord
	Graph              *callgraph.Graph
	FlowEntities       []EntityRecord
	SymbolMappings     []SymbolMappingRecord
	Structs            []StructRecord
	VerificationPlans  []VerificationPlan
	ResearchLines      []ResearchLineRecord
	ResearchEntries    []ResearchEntryRecord
	Baselines          []BaselineSummary
	Policy             TargetPolicy
	TotalEvents        int64
	TimelineByKind     map[string]int64
	LatestTimelineSeq  int64
	BoundarySeq        int64
	BoundarySeqEnd     int64
	SnapshotConsistent bool
}

// GetReportWorkbenchSnapshot reads all report inputs for targetID at a single
// consistent snapshot boundary.
func (s *Store) GetReportWorkbenchSnapshot(ctx context.Context, targetID string) (ReportWorkbenchSnapshot, error) {
	targetID = strings.TrimSpace(targetID)
	snap := ReportWorkbenchSnapshot{
		TargetID:       targetID,
		Graph:          callgraph.New(targetID),
		TimelineByKind: make(map[string]int64),
		Policy:         defaultTargetPolicy(targetID),
	}
	if targetID == "" {
		return snap, errors.New("target_id is required")
	}

	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()

		tRec, ok := s.mem.targets[targetID]
		if !ok {
			return ReportWorkbenchSnapshot{}, sql.ErrNoRows
		}
		tCopy := deepCloneTargetRecord(tRec)
		snap.Target = &tCopy

		snap.BoundarySeq = s.mem.timelineSeq[targetID]
		if stored, ok := s.mem.graphs[targetID]; ok && stored != nil {
			snap.Graph.MergeStatic(stored.Nodes(), stored.Edges())
		}
		for _, e := range s.mem.entities {
			if e.TargetID == targetID && e.Kind == FlowEntityKind {
				cp := cloneEntityRecord(e)
				cp.Attrs = deepCloneMap(e.Attrs)
				snap.FlowEntities = append(snap.FlowEntities, cp)
			}
		}
		sort.Slice(snap.FlowEntities, func(i, j int) bool {
			if snap.FlowEntities[i].Name != snap.FlowEntities[j].Name {
				return snap.FlowEntities[i].Name < snap.FlowEntities[j].Name
			}
			return snap.FlowEntities[i].ID < snap.FlowEntities[j].ID
		})
		for _, m := range s.mem.symbolMappings {
			if m.TargetID == targetID {
				snap.SymbolMappings = append(snap.SymbolMappings, m)
			}
		}
		sort.Slice(snap.SymbolMappings, func(i, j int) bool {
			return snap.SymbolMappings[i].SymbolID < snap.SymbolMappings[j].SymbolID
		})
		for _, rec := range s.mem.structDefs {
			if rec.TargetID == targetID {
				snap.Structs = append(snap.Structs, cloneStructRecord(rec))
			}
		}
		sort.Slice(snap.Structs, func(i, j int) bool {
			if !snap.Structs[i].UpdatedAt.Equal(snap.Structs[j].UpdatedAt) {
				return snap.Structs[i].UpdatedAt.After(snap.Structs[j].UpdatedAt)
			}
			return snap.Structs[i].ID < snap.Structs[j].ID
		})
		for _, p := range s.mem.verificationPlans {
			if p.TargetID == targetID {
				snap.VerificationPlans = append(snap.VerificationPlans, cloneVerificationPlan(p))
			}
		}
		sort.Slice(snap.VerificationPlans, func(i, j int) bool {
			if !snap.VerificationPlans[i].UpdatedAt.Equal(snap.VerificationPlans[j].UpdatedAt) {
				return snap.VerificationPlans[i].UpdatedAt.After(snap.VerificationPlans[j].UpdatedAt)
			}
			return snap.VerificationPlans[i].ID < snap.VerificationPlans[j].ID
		})
		for _, l := range s.mem.researchLines {
			if l.TargetID == targetID {
				snap.ResearchLines = append(snap.ResearchLines, l)
			}
		}
		sort.Slice(snap.ResearchLines, func(i, j int) bool {
			if !snap.ResearchLines[i].CreatedAt.Equal(snap.ResearchLines[j].CreatedAt) {
				return snap.ResearchLines[i].CreatedAt.Before(snap.ResearchLines[j].CreatedAt)
			}
			return snap.ResearchLines[i].ID < snap.ResearchLines[j].ID
		})
		for _, e := range s.mem.researchEntries {
			if e.TargetID == targetID {
				snap.ResearchEntries = append(snap.ResearchEntries, cloneResearchEntry(e))
			}
		}
		sort.Slice(snap.ResearchEntries, func(i, j int) bool {
			if !snap.ResearchEntries[i].CreatedAt.Equal(snap.ResearchEntries[j].CreatedAt) {
				return snap.ResearchEntries[i].CreatedAt.Before(snap.ResearchEntries[j].CreatedAt)
			}
			return snap.ResearchEntries[i].ID < snap.ResearchEntries[j].ID
		})
		for _, rec := range s.mem.baselines {
			if rec.TargetID == targetID {
				snap.Baselines = append(snap.Baselines, BaselineSummary{
					ID:           rec.ID,
					TargetID:     rec.TargetID,
					Label:        rec.Label,
					TargetSHA256: rec.TargetSHA256,
					NodeCount:    rec.NodeCount,
					EdgeCount:    rec.EdgeCount,
					CreatedAt:    rec.CreatedAt,
				})
			}
		}
		sort.Slice(snap.Baselines, func(i, j int) bool {
			if !snap.Baselines[i].CreatedAt.Equal(snap.Baselines[j].CreatedAt) {
				return snap.Baselines[i].CreatedAt.After(snap.Baselines[j].CreatedAt)
			}
			return snap.Baselines[i].ID < snap.Baselines[j].ID
		})
		list := s.mem.timelineEvents[targetID]
		for _, ev := range list {
			snap.TimelineByKind[ev.Kind]++
		}
		snap.TotalEvents = int64(len(list))
		snap.LatestTimelineSeq = s.mem.timelineSeq[targetID]
		snap.BoundarySeqEnd = snap.LatestTimelineSeq
		snap.SnapshotConsistent = snap.BoundarySeq == snap.BoundarySeqEnd
		if pol, ok := s.mem.targetPolicies[targetID]; ok {
			snap.Policy = cloneTargetPolicy(pol)
		}
		return snap, nil
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return ReportWorkbenchSnapshot{}, fmt.Errorf("begin report snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM revlab_timeline_events WHERE target_id = $1`, targetID).Scan(&snap.BoundarySeq); err != nil {
		return ReportWorkbenchSnapshot{}, fmt.Errorf("snapshot boundary seq start: %w", err)
	}

	// 0. Authoritative target metadata inside the same REPEATABLE READ snapshot.
	tRec, err := scanTargetRow(tx.QueryRowContext(ctx,
		`SELECT `+targetColumns+` FROM revlab_targets WHERE id = $1`, targetID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ReportWorkbenchSnapshot{}, sql.ErrNoRows
		}
		return ReportWorkbenchSnapshot{}, fmt.Errorf("snapshot target: %w", err)
	}
	snap.Target = &tRec

	// 1. Call graph nodes & edges (including migration 0006 attribution & edge meta columns).
	loadedGraph, err := loadCallGraphInTx(ctx, tx, targetID)
	if err != nil {
		return ReportWorkbenchSnapshot{}, fmt.Errorf("snapshot callgraph: %w", err)
	}
	snap.Graph = loadedGraph

	// 2. Flow entities.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, target_id, kind, name, attrs_json, created_at
FROM revlab_entities
WHERE target_id = $1 AND kind = $2
ORDER BY kind ASC, name ASC, id ASC`, targetID, FlowEntityKind)
		if err != nil {
			return fmt.Errorf("snapshot flows: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var rec EntityRecord
			var attrsRaw []byte
			if err := rows.Scan(&rec.ID, &rec.TargetID, &rec.Kind, &rec.Name, &attrsRaw, &rec.CreatedAt); err != nil {
				return err
			}
			if len(attrsRaw) > 0 {
				if err := json.Unmarshal(attrsRaw, &rec.Attrs); err != nil {
					return fmt.Errorf("unmarshal flow entity attrs: %w", err)
				}
			}
			snap.FlowEntities = append(snap.FlowEntities, rec)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 3. Symbol mappings.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT target_id, symbol_id, original_name, semantic_name, comment, reviewed, source, updated_at
FROM revlab_symbol_mappings
WHERE target_id = $1
ORDER BY symbol_id ASC`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot symbols: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var m SymbolMappingRecord
			if err := rows.Scan(&m.TargetID, &m.SymbolID, &m.OriginalName, &m.SemanticName, &m.Comment, &m.Reviewed, &m.Source, &m.UpdatedAt); err != nil {
				return err
			}
			snap.SymbolMappings = append(snap.SymbolMappings, m)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 4. Struct definitions.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, target_id, name, base_addr, protocol_hint, fields_json, created_at, updated_at
FROM revlab_struct_defs
WHERE target_id = $1
ORDER BY updated_at DESC, id ASC`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot structs: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			rec, err := scanStructRow(rows)
			if err != nil {
				return err
			}
			snap.Structs = append(snap.Structs, rec)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 5. Verification plans.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, target_id, line_id, node_id, title, mode, status,
       approved_by, approved_at, approval_note,
       test_matrix_json, results_json, restore_status, verdict, attribution_json,
       created_at, updated_at
FROM revlab_verification_plans
WHERE target_id = $1
ORDER BY updated_at DESC, id ASC`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot verification plans: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			p, err := scanVerificationPlanRow(rows)
			if err != nil {
				return err
			}
			snap.VerificationPlans = append(snap.VerificationPlans, p)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 6. Research lines.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, target_id, project_id, title, summary, status, created_at, updated_at
FROM revlab_research_lines
WHERE target_id = $1
ORDER BY created_at ASC, id ASC`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot research lines: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var l ResearchLineRecord
			if err := rows.Scan(&l.ID, &l.TargetID, &l.ProjectID, &l.Title, &l.Summary, &l.Status, &l.CreatedAt, &l.UpdatedAt); err != nil {
				return err
			}
			snap.ResearchLines = append(snap.ResearchLines, l)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 7. Research entries.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, target_id, line_id, kind, title, body, source, task_id,
       ledger_status, reviewed_by, reviewed_at, applicable_target_id, meta_json,
       created_at, updated_at
FROM revlab_research_entries
WHERE target_id = $1
ORDER BY created_at ASC, id ASC`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot research entries: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanResearchEntryRow(rows)
			if err != nil {
				return err
			}
			snap.ResearchEntries = append(snap.ResearchEntries, e)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 8. Baseline summaries.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT id, target_id, label, target_sha256, node_count, edge_count, created_at
FROM revlab_baselines
WHERE target_id = $1
ORDER BY created_at DESC, id ASC`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot baselines: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var rec BaselineSummary
			if err := rows.Scan(&rec.ID, &rec.TargetID, &rec.Label, &rec.TargetSHA256, &rec.NodeCount, &rec.EdgeCount, &rec.CreatedAt); err != nil {
				return err
			}
			rec.CreatedAt = rec.CreatedAt.UTC()
			snap.Baselines = append(snap.Baselines, rec)
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 9. All-time timeline stats.
	if err := func() error {
		rows, err := tx.QueryContext(ctx, `
SELECT kind, COUNT(*), COALESCE(MAX(seq), 0)
FROM revlab_timeline_events
WHERE target_id = $1
GROUP BY kind`, targetID)
		if err != nil {
			return fmt.Errorf("snapshot timeline stats: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var kind string
			var cnt, maxSeq int64
			if err := rows.Scan(&kind, &cnt, &maxSeq); err != nil {
				return err
			}
			snap.TimelineByKind[kind] = cnt
			snap.TotalEvents += cnt
			if maxSeq > snap.LatestTimelineSeq {
				snap.LatestTimelineSeq = maxSeq
			}
		}
		return rows.Err()
	}(); err != nil {
		return ReportWorkbenchSnapshot{}, err
	}

	// 10. Target policy.
	{
		var p TargetPolicy
		var hostsRaw []byte
		err := tx.QueryRowContext(ctx, `
SELECT target_id, auth_mode, egress_mode, allowed_hosts_json, require_approval, notes, updated_at
FROM revlab_target_policies
WHERE target_id = $1`, targetID).Scan(
			&p.TargetID, &p.AuthMode, &p.EgressMode, &hostsRaw, &p.RequireApproval, &p.Notes, &p.UpdatedAt,
		)
		if err == nil {
			p.UpdatedAt = p.UpdatedAt.UTC()
			if len(hostsRaw) > 0 {
				if uErr := json.Unmarshal(hostsRaw, &p.AllowedHosts); uErr != nil {
					return ReportWorkbenchSnapshot{}, fmt.Errorf("snapshot unmarshal allowed_hosts: %w", uErr)
				}
			}
			snap.Policy = p
		} else if !errors.Is(err, sql.ErrNoRows) {
			return ReportWorkbenchSnapshot{}, fmt.Errorf("snapshot target policy: %w", err)
		}
	}

	// 11. Closing sequence boundary inside the same REPEATABLE READ snapshot.
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM revlab_timeline_events WHERE target_id = $1`, targetID).Scan(&snap.BoundarySeqEnd); err != nil {
		return ReportWorkbenchSnapshot{}, fmt.Errorf("snapshot boundary seq end: %w", err)
	}
	if snap.LatestTimelineSeq < snap.BoundarySeqEnd {
		snap.LatestTimelineSeq = snap.BoundarySeqEnd
	}
	snap.SnapshotConsistent = snap.BoundarySeq == snap.BoundarySeqEnd && snap.LatestTimelineSeq == snap.BoundarySeqEnd
	return snap, nil
}

// ---------- Deep-clone helpers for in-memory isolation ----------

func cloneStructRecord(r StructRecord) StructRecord {
	out := r
	if r.Fields != nil {
		out.Fields = make([]callgraph.StructField, len(r.Fields))
		for i, f := range r.Fields {
			cp := f
			if f.NodeRefs != nil {
				cp.NodeRefs = append([]string(nil), f.NodeRefs...)
			}
			out.Fields[i] = cp
		}
	}
	return out
}

var (
	timeType         = reflect.TypeOf(time.Time{})
	mapStringAnyType = reflect.TypeOf((map[string]any)(nil))
	sliceAnyType     = reflect.TypeOf(([]any)(nil))
	sliceMapType     = reflect.TypeOf(([]map[string]any)(nil))
)

type deepCloneVisitKey struct {
	typ    reflect.Type
	ptr    uintptr
	length int
}

// deepCloneAny performs a true recursive, cycle-safe deep copy for both
// JSON-compatible values and arbitrary typed Go structs/slices/maps/pointers so
// the in-memory store enforces the same value-isolation semantics as PostgreSQL
// JSONB persistence (P1-06 / R2-P1-04 / P2-01).
func deepCloneAny(v any) any {
	if v == nil {
		return nil
	}
	return deepCloneAnyVisited(v, make(map[deepCloneVisitKey]reflect.Value))
}

func deepCloneAnyVisited(v any, visited map[deepCloneVisitKey]reflect.Value) any {
	switch x := v.(type) {
	case nil, bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64, complex64, complex128,
		time.Time:
		return v
	case map[string]any:
		return deepCloneMapVisited(x, visited)
	case []any:
		if x == nil {
			return nil
		}
		if len(x) == 0 {
			return []any{}
		}
		rv := reflect.ValueOf(x)
		key := deepCloneVisitKey{typ: sliceAnyType, ptr: rv.Pointer(), length: len(x)}
		if prev, ok := visited[key]; ok {
			return prev.Interface().([]any)
		}
		cp := make([]any, len(x))
		visited[key] = reflect.ValueOf(cp)
		for i, item := range x {
			cp[i] = deepCloneAnyVisited(item, visited)
		}
		return cp
	case []string:
		if x == nil {
			return nil
		}
		return append([]string(nil), x...)
	case []map[string]any:
		if x == nil {
			return nil
		}
		if len(x) == 0 {
			return []map[string]any{}
		}
		rv := reflect.ValueOf(x)
		key := deepCloneVisitKey{typ: sliceMapType, ptr: rv.Pointer(), length: len(x)}
		if prev, ok := visited[key]; ok {
			return prev.Interface().([]map[string]any)
		}
		cp := make([]map[string]any, len(x))
		visited[key] = reflect.ValueOf(cp)
		for i, m := range x {
			cp[i] = deepCloneMapVisited(m, visited)
		}
		return cp
	case []byte:
		if x == nil {
			return nil
		}
		return append([]byte(nil), x...)
	default:
		rv := reflect.ValueOf(v)
		if !rv.IsValid() {
			return nil
		}
		return deepCloneReflect(rv, visited).Interface()
	}
}

func deepCloneReflect(rv reflect.Value, visited map[deepCloneVisitKey]reflect.Value) reflect.Value {
	if !rv.IsValid() {
		return rv
	}
	switch rv.Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64,
		reflect.Complex64, reflect.Complex128,
		reflect.String:
		return rv

	case reflect.Interface:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		clonedElem := deepCloneReflect(rv.Elem(), visited)
		out := reflect.New(rv.Type()).Elem()
		out.Set(clonedElem)
		return out

	case reflect.Pointer:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		key := deepCloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if prev, ok := visited[key]; ok {
			return prev
		}
		cp := reflect.New(rv.Type().Elem())
		visited[key] = cp
		cp.Elem().Set(deepCloneReflect(rv.Elem(), visited))
		return cp

	case reflect.Slice:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		if rv.Len() == 0 {
			return reflect.MakeSlice(rv.Type(), 0, 0)
		}
		key := deepCloneVisitKey{typ: rv.Type(), ptr: rv.Pointer(), length: rv.Len()}
		if prev, ok := visited[key]; ok {
			return prev
		}
		cp := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		visited[key] = cp
		for i := 0; i < rv.Len(); i++ {
			cp.Index(i).Set(deepCloneReflect(rv.Index(i), visited))
		}
		return cp

	case reflect.Array:
		cp := reflect.New(rv.Type()).Elem()
		for i := 0; i < rv.Len(); i++ {
			cp.Index(i).Set(deepCloneReflect(rv.Index(i), visited))
		}
		return cp

	case reflect.Map:
		if rv.IsNil() {
			return reflect.Zero(rv.Type())
		}
		key := deepCloneVisitKey{typ: rv.Type(), ptr: rv.Pointer()}
		if prev, ok := visited[key]; ok {
			return prev
		}
		cp := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		visited[key] = cp
		iter := rv.MapRange()
		for iter.Next() {
			k := deepCloneReflect(iter.Key(), visited)
			val := deepCloneReflect(iter.Value(), visited)
			cp.SetMapIndex(k, val)
		}
		return cp

	case reflect.Struct:
		if rv.Type() == timeType {
			return rv
		}
		cp := reflect.New(rv.Type()).Elem()
		cp.Set(rv)
		for i := 0; i < rv.NumField(); i++ {
			if cp.Field(i).CanSet() {
				cp.Field(i).Set(deepCloneReflect(rv.Field(i), visited))
			}
		}
		return cp

	default:
		return rv
	}
}

func deepCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	return deepCloneMapVisited(m, make(map[deepCloneVisitKey]reflect.Value))
}

func deepCloneMapVisited(m map[string]any, visited map[deepCloneVisitKey]reflect.Value) map[string]any {
	if m == nil {
		return nil
	}
	rv := reflect.ValueOf(m)
	key := deepCloneVisitKey{typ: mapStringAnyType, ptr: rv.Pointer()}
	if prev, ok := visited[key]; ok {
		return prev.Interface().(map[string]any)
	}
	cp := make(map[string]any, len(m))
	visited[key] = reflect.ValueOf(cp)
	for k, v := range m {
		cp[k] = deepCloneAnyVisited(v, visited)
	}
	return cp
}

func deepCloneTargetRecord(t TargetRecord) TargetRecord {
	out := t
	if t.ObfuscationTags != nil {
		out.ObfuscationTags = append([]string(nil), t.ObfuscationTags...)
	}
	out.Meta = deepCloneMap(t.Meta)
	return out
}

func cloneVerificationPlan(p VerificationPlan) VerificationPlan {
	out := p
	if p.ApprovedAt != nil {
		ts := p.ApprovedAt.UTC()
		out.ApprovedAt = &ts
	}
	visited := make(map[deepCloneVisitKey]reflect.Value)
	if p.TestMatrix != nil {
		out.TestMatrix = make([]map[string]any, len(p.TestMatrix))
		for i, m := range p.TestMatrix {
			out.TestMatrix[i] = deepCloneMapVisited(m, visited)
		}
	}
	out.Results = deepCloneMapVisited(p.Results, visited)
	out.Attribution = deepCloneMapVisited(p.Attribution, visited)
	return out
}

func cloneBaselineRecord(r BaselineRecord) BaselineRecord {
	out := r
	if r.Snapshot.NodeHashes != nil {
		out.Snapshot.NodeHashes = make(map[string]string, len(r.Snapshot.NodeHashes))
		maps.Copy(out.Snapshot.NodeHashes, r.Snapshot.NodeHashes)
	}
	if r.Snapshot.NodeSignatures != nil {
		out.Snapshot.NodeSignatures = make(map[string]string, len(r.Snapshot.NodeSignatures))
		maps.Copy(out.Snapshot.NodeSignatures, r.Snapshot.NodeSignatures)
	}
	if r.Snapshot.EdgeKeys != nil {
		out.Snapshot.EdgeKeys = append([]string(nil), r.Snapshot.EdgeKeys...)
	}
	if r.Snapshot.FlowIDs != nil {
		out.Snapshot.FlowIDs = append([]string(nil), r.Snapshot.FlowIDs...)
	}
	if r.Snapshot.ReviewedSymbols != nil {
		out.Snapshot.ReviewedSymbols = make(map[string]string, len(r.Snapshot.ReviewedSymbols))
		maps.Copy(out.Snapshot.ReviewedSymbols, r.Snapshot.ReviewedSymbols)
	}
	return out
}

func cloneTimelineEvent(ev TimelineEvent) TimelineEvent {
	out := ev
	out.Payload = deepCloneMap(ev.Payload)
	return out
}

func cloneTargetPolicy(p TargetPolicy) TargetPolicy {
	out := p
	if p.AllowedHosts != nil {
		out.AllowedHosts = append([]string(nil), p.AllowedHosts...)
	}
	return out
}
