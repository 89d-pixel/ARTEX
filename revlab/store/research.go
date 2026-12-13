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

	"github.com/Autumn-27/artex/revlab/callgraph"
)

// ResearchLineRecord belongs to a target and optionally a business project.
type ResearchLineRecord struct {
	ID        string    `json:"id"`
	TargetID  string    `json:"target_id"`
	ProjectID string    `json:"project_id,omitempty"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Evidence Ledger status constants for ResearchEntryRecord.
const (
	LedgerStatusDraft      = "draft"
	LedgerStatusEvidenced  = "evidenced"
	LedgerStatusReviewed   = "reviewed"
	LedgerStatusConflicted = "conflicted"
	LedgerStatusStale      = "stale"
)

// ValidLedgerStatus reports whether s is a supported Evidence Ledger status.
func ValidLedgerStatus(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case LedgerStatusDraft, LedgerStatusEvidenced, LedgerStatusReviewed, LedgerStatusConflicted, LedgerStatusStale:
		return true
	}
	return false
}

// ResearchEntryRevision captures one immutable audit trail step for a research
// entry (creation, inheritance, update, or review transition).
type ResearchEntryRevision struct {
	Action    string    `json:"action"` // created | updated | inherited | reviewed
	Actor     string    `json:"actor,omitempty"`
	FromState string    `json:"from_state,omitempty"`
	ToState   string    `json:"to_state,omitempty"`
	Note      string    `json:"note,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// ResearchEntryRecord is one structured note / evidence record inside a
// ResearchLineRecord. Kind is one of fact, hypothesis, conflict, todo, checkpoint.
type ResearchEntryRecord struct {
	ID                 string         `json:"id"`
	TargetID           string         `json:"target_id"`
	LineID             string         `json:"line_id"`
	Kind               string         `json:"kind"`
	Title              string         `json:"title"`
	Body               string         `json:"body"`
	Source             string         `json:"source"`
	TaskID             int64          `json:"task_id,omitempty"`
	LedgerStatus       string         `json:"ledger_status,omitempty"` // draft | evidenced | reviewed | conflicted | stale
	ReviewedBy         string         `json:"reviewed_by,omitempty"`
	ReviewedAt         *time.Time     `json:"reviewed_at,omitempty"`
	SupportingRefs     []string       `json:"supporting_refs,omitempty"`
	ContradictingRefs  []string       `json:"contradicting_refs,omitempty"`
	ApplicableTargetID string         `json:"applicable_target_id,omitempty"`
	NodeID             string         `json:"node_id,omitempty"`
	EvidenceRefs       []string       `json:"evidence_refs,omitempty"`
	Meta               map[string]any `json:"meta,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

// DeriveLedgerStatus returns e.LedgerStatus if valid, otherwise infers a
// sensible status for legacy entries (reviewed -> conflicted -> evidenced -> draft).
func DeriveLedgerStatus(e ResearchEntryRecord) string {
	st := strings.ToLower(strings.TrimSpace(e.LedgerStatus))
	if ValidLedgerStatus(st) {
		return st
	}
	if strings.TrimSpace(e.ReviewedBy) != "" || e.ReviewedAt != nil {
		return LedgerStatusReviewed
	}
	if strings.EqualFold(strings.TrimSpace(e.Kind), "conflict") || len(e.ContradictingRefs) > 0 {
		return LedgerStatusConflicted
	}
	if strings.TrimSpace(e.Source) != "" || len(e.SupportingRefs) > 0 || len(e.EvidenceRefs) > 0 {
		return LedgerStatusEvidenced
	}
	return LedgerStatusDraft
}

// AppendEntryRevision records a revision transition inside entry.Meta["revisions"].
func AppendEntryRevision(entry *ResearchEntryRecord, rev ResearchEntryRevision) {
	if entry == nil {
		return
	}
	if rev.Timestamp.IsZero() {
		rev.Timestamp = time.Now().UTC()
	} else {
		rev.Timestamp = rev.Timestamp.UTC()
	}
	revs := ReadEntryRevisions(*entry)
	revs = append(revs, rev)
	if entry.Meta == nil {
		entry.Meta = make(map[string]any)
	}
	rawList := make([]any, 0, len(revs))
	for _, r := range revs {
		item := map[string]any{
			"action":    r.Action,
			"timestamp": r.Timestamp.UTC().Format(time.RFC3339Nano),
		}
		if r.Actor != "" {
			item["actor"] = r.Actor
		}
		if r.FromState != "" {
			item["from_state"] = r.FromState
		}
		if r.ToState != "" {
			item["to_state"] = r.ToState
		}
		if r.Note != "" {
			item["note"] = r.Note
		}
		rawList = append(rawList, item)
	}
	entry.Meta["revisions"] = rawList
}

// ReadEntryRevisions parses chronological revisions persisted in entry.Meta["revisions"].
func ReadEntryRevisions(entry ResearchEntryRecord) []ResearchEntryRevision {
	if entry.Meta == nil {
		return nil
	}
	raw, ok := entry.Meta["revisions"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out []ResearchEntryRevision
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	for i := range out {
		out[i].Timestamp = out[i].Timestamp.UTC()
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Timestamp.Before(out[j].Timestamp)
	})
	return out
}

func cloneResearchEntry(e ResearchEntryRecord) ResearchEntryRecord {
	cp := e
	cp.LedgerStatus = DeriveLedgerStatus(cp)
	if e.ReviewedAt != nil {
		ts := e.ReviewedAt.UTC()
		cp.ReviewedAt = &ts
	}
	if len(e.SupportingRefs) > 0 {
		cp.SupportingRefs = append([]string(nil), e.SupportingRefs...)
	}
	if len(e.ContradictingRefs) > 0 {
		cp.ContradictingRefs = append([]string(nil), e.ContradictingRefs...)
	}
	if len(e.EvidenceRefs) > 0 {
		cp.EvidenceRefs = append([]string(nil), e.EvidenceRefs...)
	}
	if e.Meta != nil {
		cp.Meta = callgraph.DeepCopyMap(e.Meta)
	}
	return cp
}

const (
	metaKeySupportingRefs    = "_supporting_refs"
	metaKeyContradictingRefs = "_contradicting_refs"
	metaKeyNodeID            = "_node_id"
	metaKeyEvidenceRefs      = "_evidence_refs"
)

func packResearchEntryMeta(e ResearchEntryRecord) ([]byte, error) {
	packed := make(map[string]any, len(e.Meta)+4)
	for k, v := range e.Meta {
		packed[k] = v
	}
	if len(e.SupportingRefs) > 0 {
		packed[metaKeySupportingRefs] = e.SupportingRefs
	} else {
		delete(packed, metaKeySupportingRefs)
	}
	if len(e.ContradictingRefs) > 0 {
		packed[metaKeyContradictingRefs] = e.ContradictingRefs
	} else {
		delete(packed, metaKeyContradictingRefs)
	}
	if strings.TrimSpace(e.NodeID) != "" {
		packed[metaKeyNodeID] = strings.TrimSpace(e.NodeID)
	} else {
		delete(packed, metaKeyNodeID)
	}
	if len(e.EvidenceRefs) > 0 {
		packed[metaKeyEvidenceRefs] = e.EvidenceRefs
	} else {
		delete(packed, metaKeyEvidenceRefs)
	}
	return marshalJSONMap(packed)
}

func unpackResearchEntryMeta(e *ResearchEntryRecord, raw []byte) {
	if len(raw) == 0 {
		e.LedgerStatus = DeriveLedgerStatus(*e)
		return
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		e.LedgerStatus = DeriveLedgerStatus(*e)
		return
	}
	extractStrSlice := func(k string) []string {
		v, ok := m[k]
		if !ok {
			return nil
		}
		delete(m, k)
		switch list := v.(type) {
		case []any:
			out := make([]string, 0, len(list))
			for _, item := range list {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
			return out
		case []string:
			return append([]string(nil), list...)
		}
		return nil
	}
	e.SupportingRefs = extractStrSlice(metaKeySupportingRefs)
	e.ContradictingRefs = extractStrSlice(metaKeyContradictingRefs)
	e.EvidenceRefs = extractStrSlice(metaKeyEvidenceRefs)
	if v, ok := m[metaKeyNodeID]; ok {
		delete(m, metaKeyNodeID)
		if s, ok := v.(string); ok {
			e.NodeID = strings.TrimSpace(s)
		}
	}
	if len(m) > 0 {
		e.Meta = m
	}
	e.LedgerStatus = DeriveLedgerStatus(*e)
}

func scanResearchEntryRow(sc rowScanner) (ResearchEntryRecord, error) {
	var e ResearchEntryRecord
	var reviewedAt sql.NullTime
	var metaRaw []byte
	if err := sc.Scan(
		&e.ID, &e.TargetID, &e.LineID, &e.Kind, &e.Title, &e.Body, &e.Source, &e.TaskID,
		&e.LedgerStatus, &e.ReviewedBy, &reviewedAt, &e.ApplicableTargetID, &metaRaw,
		&e.CreatedAt, &e.UpdatedAt,
	); err != nil {
		return ResearchEntryRecord{}, err
	}
	e.CreatedAt = e.CreatedAt.UTC()
	e.UpdatedAt = e.UpdatedAt.UTC()
	if reviewedAt.Valid {
		ts := reviewedAt.Time.UTC()
		e.ReviewedAt = &ts
	}
	unpackResearchEntryMeta(&e, metaRaw)
	return e, nil
}

// ResearchCounts summarizes how many lines and entries a project has.
type ResearchCounts struct {
	Lines       int `json:"lines"`
	Entries     int `json:"entries"`
	Checkpoints int `json:"checkpoints"`
}

// UpsertResearchLine creates or updates a research line for a project.
func (s *Store) UpsertResearchLine(ctx context.Context, line ResearchLineRecord) (ResearchLineRecord, error) {
	line.ID = strings.TrimSpace(line.ID)
	line.TargetID = strings.TrimSpace(line.TargetID)
	line.ProjectID = strings.TrimSpace(line.ProjectID)
	line.Title = strings.TrimSpace(line.Title)
	if line.ID == "" || line.TargetID == "" || line.Title == "" {
		return ResearchLineRecord{}, errors.New("research line requires id, target_id and title")
	}
	if strings.TrimSpace(line.Status) == "" {
		line.Status = "active"
	}
	now := s.currentTime()
	if line.CreatedAt.IsZero() {
		line.CreatedAt = now
	}
	line.UpdatedAt = now

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.targets[line.TargetID]; !ok {
			return ResearchLineRecord{}, fmt.Errorf("target %q not found", line.TargetID)
		}
		if prev, ok := s.mem.researchLines[line.ID]; ok {
			if prev.TargetID != line.TargetID || prev.ProjectID != line.ProjectID {
				return ResearchLineRecord{}, fmt.Errorf("research line %q belongs to another project", line.ID)
			}
			line.CreatedAt = prev.CreatedAt
		}
		s.mem.researchLines[line.ID] = line
		return line, nil
	}

	err := s.db.QueryRowContext(ctx, `
INSERT INTO revlab_research_lines (id, target_id, project_id, title, summary, status, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (id) DO UPDATE SET
    title = EXCLUDED.title,
    summary = EXCLUDED.summary,
    status = EXCLUDED.status,
    updated_at = EXCLUDED.updated_at
WHERE revlab_research_lines.target_id = EXCLUDED.target_id
  AND revlab_research_lines.project_id = EXCLUDED.project_id
RETURNING created_at, updated_at
`, line.ID, line.TargetID, line.ProjectID, line.Title, line.Summary, line.Status, line.CreatedAt, line.UpdatedAt).
		Scan(&line.CreatedAt, &line.UpdatedAt)
	if err != nil {
		return ResearchLineRecord{}, fmt.Errorf("upsert research line %s: %w", line.ID, err)
	}
	line.CreatedAt = line.CreatedAt.UTC()
	line.UpdatedAt = line.UpdatedAt.UTC()
	return line, nil
}

// GetResearchLineByScope loads a single research line strictly matching both
// targetID and projectID.
func (s *Store) GetResearchLineByScope(ctx context.Context, targetID, projectID, lineID string) (ResearchLineRecord, bool, error) {
	projectID = strings.TrimSpace(projectID)
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		l, ok := s.mem.researchLines[lineID]
		if !ok || l.TargetID != targetID || l.ProjectID != projectID {
			return ResearchLineRecord{}, false, nil
		}
		return l, true, nil
	}
	var l ResearchLineRecord
	err := s.db.QueryRowContext(ctx, `
SELECT id, target_id, project_id, title, summary, status, created_at, updated_at
FROM revlab_research_lines
WHERE id = $1 AND target_id = $2 AND project_id = $3
`, lineID, targetID, projectID).Scan(&l.ID, &l.TargetID, &l.ProjectID, &l.Title, &l.Summary, &l.Status, &l.CreatedAt, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ResearchLineRecord{}, false, nil
	}
	if err != nil {
		return ResearchLineRecord{}, false, fmt.Errorf("get research line %s: %w", lineID, err)
	}
	l.CreatedAt = l.CreatedAt.UTC()
	l.UpdatedAt = l.UpdatedAt.UTC()
	return l, true, nil
}

// GetResearchLine loads a single research line scoped to a project.
func (s *Store) GetResearchLine(ctx context.Context, targetID, lineID string) (ResearchLineRecord, bool, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		l, ok := s.mem.researchLines[lineID]
		if !ok || l.TargetID != targetID {
			return ResearchLineRecord{}, false, nil
		}
		return l, true, nil
	}
	var l ResearchLineRecord
	err := s.db.QueryRowContext(ctx, `
SELECT id, target_id, project_id, title, summary, status, created_at, updated_at
FROM revlab_research_lines
WHERE id = $1 AND target_id = $2
`, lineID, targetID).Scan(&l.ID, &l.TargetID, &l.ProjectID, &l.Title, &l.Summary, &l.Status, &l.CreatedAt, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ResearchLineRecord{}, false, nil
	}
	if err != nil {
		return ResearchLineRecord{}, false, fmt.Errorf("get research line %s: %w", lineID, err)
	}
	l.CreatedAt = l.CreatedAt.UTC()
	l.UpdatedAt = l.UpdatedAt.UTC()
	return l, true, nil
}

// ListResearchLines returns all research lines for a target across all scopes
// ordered oldest first.
func (s *Store) ListResearchLines(ctx context.Context, targetID string) ([]ResearchLineRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]ResearchLineRecord, 0)
		for _, l := range s.mem.researchLines {
			if l.TargetID == targetID {
				out = append(out, l)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.Before(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, project_id, title, summary, status, created_at, updated_at
FROM revlab_research_lines
WHERE target_id = $1
ORDER BY created_at ASC, id ASC
`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list research lines: %w", err)
	}
	defer rows.Close()
	out := make([]ResearchLineRecord, 0)
	for rows.Next() {
		var l ResearchLineRecord
		if err := rows.Scan(&l.ID, &l.TargetID, &l.ProjectID, &l.Title, &l.Summary, &l.Status, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		l.CreatedAt = l.CreatedAt.UTC()
		l.UpdatedAt = l.UpdatedAt.UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListResearchLinesByScope strictly isolates results to project_id = projectID
// (so empty projectID ONLY matches unscoped records and NEVER leaks across
// business projects).
func (s *Store) ListResearchLinesByScope(ctx context.Context, targetID, projectID string) ([]ResearchLineRecord, error) {
	projectID = strings.TrimSpace(projectID)
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]ResearchLineRecord, 0)
		for _, l := range s.mem.researchLines {
			if l.TargetID == targetID && l.ProjectID == projectID {
				out = append(out, l)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.Before(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, project_id, title, summary, status, created_at, updated_at
FROM revlab_research_lines
WHERE target_id = $1 AND project_id = $2
ORDER BY created_at ASC, id ASC
`, targetID, projectID)
	if err != nil {
		return nil, fmt.Errorf("list research lines: %w", err)
	}
	defer rows.Close()
	out := make([]ResearchLineRecord, 0)
	for rows.Next() {
		var l ResearchLineRecord
		if err := rows.Scan(&l.ID, &l.TargetID, &l.ProjectID, &l.Title, &l.Summary, &l.Status, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		l.CreatedAt = l.CreatedAt.UTC()
		l.UpdatedAt = l.UpdatedAt.UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteResearchLineByScope removes one research line and all of its entries
// only when the line strictly matches both targetID and projectID.
func (s *Store) DeleteResearchLineByScope(ctx context.Context, targetID, projectID, lineID string) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		l, ok := s.mem.researchLines[lineID]
		if !ok || l.TargetID != targetID || l.ProjectID != projectID {
			return false, nil
		}
		delete(s.mem.researchLines, lineID)
		for eid, e := range s.mem.researchEntries {
			if e.TargetID == targetID && e.LineID == lineID {
				delete(s.mem.researchEntries, eid)
			}
		}
		return true, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
DELETE FROM revlab_research_entries e
USING revlab_research_lines l
WHERE e.target_id = $1 AND e.line_id = $2
  AND l.id = e.line_id AND l.target_id = e.target_id AND l.project_id = $3
`, targetID, lineID, projectID); err != nil {
		_ = tx.Rollback()
		return false, fmt.Errorf("delete research line entries: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
DELETE FROM revlab_research_lines
WHERE target_id = $1 AND id = $2 AND project_id = $3
`, targetID, lineID, projectID)
	if err != nil {
		_ = tx.Rollback()
		return false, fmt.Errorf("delete research line %s: %w", lineID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return false, err
	}
	if n == 0 {
		_ = tx.Rollback()
		return false, nil
	}
	return true, tx.Commit()
}

// DeleteResearchLine removes one research line and all of its entries.
func (s *Store) DeleteResearchLine(ctx context.Context, targetID, lineID string) (bool, error) {
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		l, ok := s.mem.researchLines[lineID]
		if !ok || l.TargetID != targetID {
			return false, nil
		}
		delete(s.mem.researchLines, lineID)
		for eid, e := range s.mem.researchEntries {
			if e.TargetID == targetID && e.LineID == lineID {
				delete(s.mem.researchEntries, eid)
			}
		}
		return true, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM revlab_research_entries WHERE target_id = $1 AND line_id = $2`, targetID, lineID); err != nil {
		_ = tx.Rollback()
		return false, fmt.Errorf("delete research line entries: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM revlab_research_lines WHERE target_id = $1 AND id = $2`, targetID, lineID)
	if err != nil {
		_ = tx.Rollback()
		return false, fmt.Errorf("delete research line %s: %w", lineID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		_ = tx.Rollback()
		return false, err
	}
	if n == 0 {
		_ = tx.Rollback()
		return false, nil
	}
	return true, tx.Commit()
}

// UpsertResearchEntryByScope creates or updates a structured research entry
// while enforcing that the destination line (and, on update, the existing
// entry's parent line) strictly matches projectID.
func (s *Store) UpsertResearchEntryByScope(ctx context.Context, projectID string, entry ResearchEntryRecord) (ResearchEntryRecord, error) {
	projectID = strings.TrimSpace(projectID)
	entry.ID = strings.TrimSpace(entry.ID)
	entry.TargetID = strings.TrimSpace(entry.TargetID)
	entry.LineID = strings.TrimSpace(entry.LineID)
	entry.Kind = strings.TrimSpace(entry.Kind)
	if entry.ID == "" || entry.TargetID == "" || entry.LineID == "" {
		return ResearchEntryRecord{}, errors.New("research entry requires id, target_id and line_id")
	}
	if entry.Kind == "" {
		entry.Kind = "fact"
	}
	entry.LedgerStatus = DeriveLedgerStatus(entry)
	entry.ReviewedBy = strings.TrimSpace(entry.ReviewedBy)
	entry.ApplicableTargetID = strings.TrimSpace(entry.ApplicableTargetID)
	entry.NodeID = strings.TrimSpace(entry.NodeID)
	now := s.currentTime()
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	entry.UpdatedAt = now

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		line, ok := s.mem.researchLines[entry.LineID]
		if !ok || line.TargetID != entry.TargetID || line.ProjectID != projectID {
			return ResearchEntryRecord{}, fmt.Errorf("research line %q not found in scope %q", entry.LineID, projectID)
		}
		if prev, ok := s.mem.researchEntries[entry.ID]; ok {
			prevLine, prevLineOK := s.mem.researchLines[prev.LineID]
			if prev.TargetID != entry.TargetID || !prevLineOK || prevLine.ProjectID != projectID {
				return ResearchEntryRecord{}, fmt.Errorf("research entry %q belongs to another project", entry.ID)
			}
			entry.CreatedAt = prev.CreatedAt
		}
		cp := cloneResearchEntry(entry)
		s.mem.researchEntries[entry.ID] = cp
		return cloneResearchEntry(cp), nil
	}

	metaJSON, err := packResearchEntryMeta(entry)
	if err != nil {
		return ResearchEntryRecord{}, fmt.Errorf("marshal research entry meta %s: %w", entry.ID, err)
	}
	var reviewedAt any
	if entry.ReviewedAt != nil {
		reviewedAt = entry.ReviewedAt.UTC()
	}

	err = s.db.QueryRowContext(ctx, `
INSERT INTO revlab_research_entries (
    id, target_id, line_id, kind, title, body, source, task_id,
    ledger_status, reviewed_by, reviewed_at, applicable_target_id, meta_json,
    created_at, updated_at
)
SELECT $1, l.target_id, l.id, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15
FROM revlab_research_lines l
WHERE l.target_id = $2 AND l.id = $3 AND l.project_id = $16
FOR KEY SHARE OF l
ON CONFLICT (id) DO UPDATE SET
    line_id = EXCLUDED.line_id,
    kind = EXCLUDED.kind,
    title = EXCLUDED.title,
    body = EXCLUDED.body,
    source = EXCLUDED.source,
    task_id = EXCLUDED.task_id,
    ledger_status = EXCLUDED.ledger_status,
    reviewed_by = EXCLUDED.reviewed_by,
    reviewed_at = EXCLUDED.reviewed_at,
    applicable_target_id = EXCLUDED.applicable_target_id,
    meta_json = EXCLUDED.meta_json,
    updated_at = EXCLUDED.updated_at
WHERE revlab_research_entries.target_id = EXCLUDED.target_id
  AND EXISTS (
      SELECT 1 FROM revlab_research_lines src
      WHERE src.id = revlab_research_entries.line_id
        AND src.target_id = EXCLUDED.target_id
        AND src.project_id = $16
  )
RETURNING created_at, updated_at
`, entry.ID, entry.TargetID, entry.LineID, entry.Kind, entry.Title, entry.Body, entry.Source, entry.TaskID,
		entry.LedgerStatus, entry.ReviewedBy, reviewedAt, entry.ApplicableTargetID, string(metaJSON),
		entry.CreatedAt, entry.UpdatedAt, projectID).
		Scan(&entry.CreatedAt, &entry.UpdatedAt)
	if err != nil {
		return ResearchEntryRecord{}, fmt.Errorf("upsert research entry %s: %w", entry.ID, err)
	}
	entry.CreatedAt = entry.CreatedAt.UTC()
	entry.UpdatedAt = entry.UpdatedAt.UTC()
	return cloneResearchEntry(entry), nil
}

// UpsertResearchEntry creates or updates a structured research entry inside a line.
func (s *Store) UpsertResearchEntry(ctx context.Context, entry ResearchEntryRecord) (ResearchEntryRecord, error) {
	entry.ID = strings.TrimSpace(entry.ID)
	entry.TargetID = strings.TrimSpace(entry.TargetID)
	entry.LineID = strings.TrimSpace(entry.LineID)
	entry.Kind = strings.TrimSpace(entry.Kind)
	if entry.ID == "" || entry.TargetID == "" || entry.LineID == "" {
		return ResearchEntryRecord{}, errors.New("research entry requires id, target_id and line_id")
	}
	if entry.Kind == "" {
		entry.Kind = "fact"
	}
	entry.LedgerStatus = DeriveLedgerStatus(entry)
	entry.ReviewedBy = strings.TrimSpace(entry.ReviewedBy)
	entry.ApplicableTargetID = strings.TrimSpace(entry.ApplicableTargetID)
	entry.NodeID = strings.TrimSpace(entry.NodeID)
	now := s.currentTime()
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	entry.UpdatedAt = now

	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		line, ok := s.mem.researchLines[entry.LineID]
		if !ok || line.TargetID != entry.TargetID {
			return ResearchEntryRecord{}, fmt.Errorf("research line %q not found in project %q", entry.LineID, entry.TargetID)
		}
		if prev, ok := s.mem.researchEntries[entry.ID]; ok {
			if prev.TargetID != entry.TargetID || s.mem.researchLines[prev.LineID].ProjectID != line.ProjectID {
				return ResearchEntryRecord{}, fmt.Errorf("research entry %q belongs to another project", entry.ID)
			}
			entry.CreatedAt = prev.CreatedAt
		}
		cp := cloneResearchEntry(entry)
		s.mem.researchEntries[entry.ID] = cp
		return cloneResearchEntry(cp), nil
	}

	metaJSON, err := packResearchEntryMeta(entry)
	if err != nil {
		return ResearchEntryRecord{}, fmt.Errorf("marshal research entry meta %s: %w", entry.ID, err)
	}
	var reviewedAt any
	if entry.ReviewedAt != nil {
		reviewedAt = entry.ReviewedAt.UTC()
	}

	// Keep the parent stable through the insert; migration 0002 has separate
	// foreign keys for target and line, not a composite ownership constraint.
	err = s.db.QueryRowContext(ctx, `
INSERT INTO revlab_research_entries (
    id, target_id, line_id, kind, title, body, source, task_id,
    ledger_status, reviewed_by, reviewed_at, applicable_target_id, meta_json,
    created_at, updated_at
)
SELECT $1, l.target_id, l.id, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15
FROM revlab_research_lines l WHERE l.target_id = $2 AND l.id = $3
FOR KEY SHARE OF l
ON CONFLICT (id) DO UPDATE SET
    line_id = EXCLUDED.line_id,
    kind = EXCLUDED.kind,
    title = EXCLUDED.title,
    body = EXCLUDED.body,
    source = EXCLUDED.source,
    task_id = EXCLUDED.task_id,
    ledger_status = EXCLUDED.ledger_status,
    reviewed_by = EXCLUDED.reviewed_by,
    reviewed_at = EXCLUDED.reviewed_at,
    applicable_target_id = EXCLUDED.applicable_target_id,
    meta_json = EXCLUDED.meta_json,
    updated_at = EXCLUDED.updated_at
WHERE revlab_research_entries.target_id = EXCLUDED.target_id
  AND (revlab_research_entries.line_id = EXCLUDED.line_id OR EXISTS (
      SELECT 1 FROM revlab_research_lines src
      JOIN revlab_research_lines dst ON dst.project_id = src.project_id AND dst.target_id = src.target_id
      WHERE src.id = revlab_research_entries.line_id AND dst.id = EXCLUDED.line_id
  ))
RETURNING created_at, updated_at
`, entry.ID, entry.TargetID, entry.LineID, entry.Kind, entry.Title, entry.Body, entry.Source, entry.TaskID,
		entry.LedgerStatus, entry.ReviewedBy, reviewedAt, entry.ApplicableTargetID, string(metaJSON),
		entry.CreatedAt, entry.UpdatedAt).
		Scan(&entry.CreatedAt, &entry.UpdatedAt)
	if err != nil {
		return ResearchEntryRecord{}, fmt.Errorf("upsert research entry %s: %w", entry.ID, err)
	}
	entry.CreatedAt = entry.CreatedAt.UTC()
	entry.UpdatedAt = entry.UpdatedAt.UTC()
	return cloneResearchEntry(entry), nil
}

// GetResearchEntryByScope loads one research entry strictly matching both
// targetID and the parent line's projectID.
func (s *Store) GetResearchEntryByScope(ctx context.Context, targetID, projectID, entryID string) (ResearchEntryRecord, bool, error) {
	projectID = strings.TrimSpace(projectID)
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		e, ok := s.mem.researchEntries[entryID]
		if !ok || e.TargetID != targetID {
			return ResearchEntryRecord{}, false, nil
		}
		line, ok := s.mem.researchLines[e.LineID]
		if !ok || line.TargetID != targetID || line.ProjectID != projectID {
			return ResearchEntryRecord{}, false, nil
		}
		return cloneResearchEntry(e), true, nil
	}
	e, err := scanResearchEntryRow(s.db.QueryRowContext(ctx, `
SELECT e.id, e.target_id, e.line_id, e.kind, e.title, e.body, e.source, e.task_id,
       e.ledger_status, e.reviewed_by, e.reviewed_at, e.applicable_target_id, e.meta_json,
       e.created_at, e.updated_at
FROM revlab_research_entries e
JOIN revlab_research_lines l ON l.id = e.line_id AND l.target_id = e.target_id
WHERE e.id = $1 AND e.target_id = $2 AND l.project_id = $3
`, entryID, targetID, projectID))
	if errors.Is(err, sql.ErrNoRows) {
		return ResearchEntryRecord{}, false, nil
	}
	if err != nil {
		return ResearchEntryRecord{}, false, fmt.Errorf("get research entry %s: %w", entryID, err)
	}
	return e, true, nil
}

// GetResearchEntry loads one research entry scoped to a project.
func (s *Store) GetResearchEntry(ctx context.Context, targetID, entryID string) (ResearchEntryRecord, bool, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		e, ok := s.mem.researchEntries[entryID]
		if !ok || e.TargetID != targetID {
			return ResearchEntryRecord{}, false, nil
		}
		return cloneResearchEntry(e), true, nil
	}
	e, err := scanResearchEntryRow(s.db.QueryRowContext(ctx, `
SELECT id, target_id, line_id, kind, title, body, source, task_id,
       ledger_status, reviewed_by, reviewed_at, applicable_target_id, meta_json,
       created_at, updated_at
FROM revlab_research_entries
WHERE id = $1 AND target_id = $2
`, entryID, targetID))
	if errors.Is(err, sql.ErrNoRows) {
		return ResearchEntryRecord{}, false, nil
	}
	if err != nil {
		return ResearchEntryRecord{}, false, fmt.Errorf("get research entry %s: %w", entryID, err)
	}
	return e, true, nil
}

// ListResearchEntries returns all research entries for a target across all
// scopes ordered oldest first.
func (s *Store) ListResearchEntries(ctx context.Context, targetID string) ([]ResearchEntryRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]ResearchEntryRecord, 0)
		for _, e := range s.mem.researchEntries {
			if e.TargetID == targetID {
				out = append(out, cloneResearchEntry(e))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.Before(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, line_id, kind, title, body, source, task_id,
       ledger_status, reviewed_by, reviewed_at, applicable_target_id, meta_json,
       created_at, updated_at
FROM revlab_research_entries
WHERE target_id = $1
ORDER BY created_at ASC, id ASC
`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list research entries: %w", err)
	}
	defer rows.Close()
	out := make([]ResearchEntryRecord, 0)
	for rows.Next() {
		e, err := scanResearchEntryRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListResearchEntriesByScope strictly isolates entries via the parent line's
// project_id = projectID (so empty projectID ONLY matches unscoped lines and
// NEVER leaks across business projects).
func (s *Store) ListResearchEntriesByScope(ctx context.Context, targetID, projectID string) ([]ResearchEntryRecord, error) {
	projectID = strings.TrimSpace(projectID)
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]ResearchEntryRecord, 0)
		for _, e := range s.mem.researchEntries {
			if e.TargetID != targetID {
				continue
			}
			line, ok := s.mem.researchLines[e.LineID]
			if ok && line.TargetID == targetID && line.ProjectID == projectID {
				out = append(out, cloneResearchEntry(e))
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
				return out[i].CreatedAt.Before(out[j].CreatedAt)
			}
			return out[i].ID < out[j].ID
		})
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, target_id, line_id, kind, title, body, source, task_id,
       ledger_status, reviewed_by, reviewed_at, applicable_target_id, meta_json,
       created_at, updated_at
FROM revlab_research_entries
WHERE target_id = $1 AND line_id IN (
    SELECT id FROM revlab_research_lines WHERE target_id = $1 AND project_id = $2
)
ORDER BY created_at ASC, id ASC
`, targetID, projectID)
	if err != nil {
		return nil, fmt.Errorf("list research entries: %w", err)
	}
	defer rows.Close()
	out := make([]ResearchEntryRecord, 0)
	for rows.Next() {
		e, err := scanResearchEntryRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteResearchEntryByScope deletes one entry only when its parent line
// strictly matches both targetID and projectID.
func (s *Store) DeleteResearchEntryByScope(ctx context.Context, targetID, projectID, entryID string) (bool, error) {
	projectID = strings.TrimSpace(projectID)
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		e, ok := s.mem.researchEntries[entryID]
		if !ok || e.TargetID != targetID {
			return false, nil
		}
		line, ok := s.mem.researchLines[e.LineID]
		if !ok || line.TargetID != targetID || line.ProjectID != projectID {
			return false, nil
		}
		delete(s.mem.researchEntries, entryID)
		return true, nil
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM revlab_research_entries e
USING revlab_research_lines l
WHERE e.target_id = $1 AND e.id = $2
  AND l.id = e.line_id AND l.target_id = e.target_id AND l.project_id = $3
`, targetID, entryID, projectID)
	if err != nil {
		return false, fmt.Errorf("delete research entry %s: %w", entryID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// DeleteResearchEntry deletes one entry scoped to a project.
func (s *Store) DeleteResearchEntry(ctx context.Context, targetID, entryID string) (bool, error) {
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		e, ok := s.mem.researchEntries[entryID]
		if !ok || e.TargetID != targetID {
			return false, nil
		}
		delete(s.mem.researchEntries, entryID)
		return true, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM revlab_research_entries WHERE target_id = $1 AND id = $2`, targetID, entryID)
	if err != nil {
		return false, fmt.Errorf("delete research entry %s: %w", entryID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// TargetResearchCountsBatch returns research line/entry/checkpoint counts per project.
func (s *Store) TargetResearchCountsBatch(ctx context.Context, targetIDs []string) (map[string]ResearchCounts, error) {
	out := make(map[string]ResearchCounts, len(targetIDs))
	ids := make([]string, 0, len(targetIDs))
	for _, id := range targetIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := out[id]; dup {
			continue
		}
		out[id] = ResearchCounts{}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return out, nil
	}

	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, l := range s.mem.researchLines {
			if c, ok := out[l.TargetID]; ok {
				c.Lines++
				out[l.TargetID] = c
			}
		}
		for _, e := range s.mem.researchEntries {
			if c, ok := out[e.TargetID]; ok {
				c.Entries++
				if e.Kind == "checkpoint" {
					c.Checkpoints++
				}
				out[e.TargetID] = c
			}
		}
		return out, nil
	}

	// One snapshot for both counts, including concurrent cascading deletes.
	rows, err := s.db.QueryContext(ctx, `
SELECT l.target_id, COUNT(DISTINCT l.id), COUNT(e.id), COUNT(*) FILTER (WHERE e.kind = 'checkpoint')
FROM revlab_research_lines l LEFT JOIN revlab_research_entries e
    ON e.line_id = l.id AND e.target_id = l.target_id
WHERE l.target_id = ANY($1::text[])
GROUP BY l.target_id`, ids)
	if err != nil {
		return nil, fmt.Errorf("count research: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c ResearchCounts
		if err := rows.Scan(&id, &c.Lines, &c.Entries, &c.Checkpoints); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}
