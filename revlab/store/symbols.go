package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
)

// SymbolMappingRecord stores an analyst- or AI-assigned semantic name for a
// symbol inside a specific target version while strictly preserving OriginalName.
type SymbolMappingRecord struct {
	TargetID     string    `json:"target_id"`
	SymbolID     string    `json:"symbol_id"`
	OriginalName string    `json:"original_name"`
	SemanticName string    `json:"semantic_name"`
	Comment      string    `json:"comment,omitempty"`
	Reviewed     bool      `json:"reviewed"`
	Source       string    `json:"source"` // human | ai | inherited
	UpdatedAt    time.Time `json:"updated_at"`
}

func symbolMappingKey(targetID, symbolID string) string {
	return targetID + "\x00" + symbolID
}

// Only these mapping-owned keys may change. Avoid replaying graph snapshots:
// list-valued evidence would otherwise be merged again, potentially capped.
func (s *Store) syncSymbolsLocked(targetID string, changes map[string]SymbolMappingRecord) {
	g := s.mem.graphs[targetID]
	if g == nil || len(changes) == 0 {
		return
	}
	snap := g.Snapshot()
	nodes := snap.Nodes
	changed := false
	for i := range nodes {
		n := &nodes[i]
		m, ok := changes[callgraph.NormalizeNodeID(n.ID)]
		if !ok {
			continue
		}
		if n.Meta == nil {
			n.Meta = make(map[string]any)
		}
		n.Meta["semantic_name"] = m.SemanticName
		n.Meta["symbol_reviewed"] = m.Reviewed
		n.Meta["reviewed"] = m.Reviewed
		n.Meta["human_reviewed"] = m.Reviewed
		if m.Reviewed {
			n.Meta["needs_review"] = false
		}
		changed = true
	}
	if changed {
		// MergeStatic fills missing keys only, so rebuild from the exact snapshot.
		next := callgraph.New(targetID)
		next.MergeStatic(nodes, snap.Edges)
		s.mem.graphs[targetID] = next
	}
}

// The data-modifying CTE runs in the same statement as the mapping write.
const syncSymbolNodesSQL = `
, synced AS (
    UPDATE revlab_callgraph_nodes AS n
    SET meta_json = COALESCE(NULLIF(n.meta_json, 'null'::jsonb), '{}'::jsonb)
        || jsonb_build_object(
            'semantic_name', w.semantic_name,
            'symbol_reviewed', w.reviewed,
            'reviewed', w.reviewed,
            'human_reviewed', w.reviewed
        )
        || CASE WHEN w.reviewed THEN '{"needs_review": false}'::jsonb ELSE '{}'::jsonb END
    FROM written AS w
    WHERE n.target_id = w.target_id AND n.node_id = w.symbol_id
)
`

// UpsertSymbolMapping saves a semantic symbol mapping and syncs an existing node.
func (s *Store) UpsertSymbolMapping(ctx context.Context, m SymbolMappingRecord) (SymbolMappingRecord, error) {
	m.TargetID = strings.TrimSpace(m.TargetID)
	m.SymbolID = callgraph.NormalizeNodeID(m.SymbolID)
	m.OriginalName = callgraph.NormalizeJNIDescriptor(strings.TrimSpace(m.OriginalName))
	if m.TargetID == "" || m.SymbolID == "" || strings.ContainsRune(m.SymbolID, 0) || strings.ContainsRune(m.TargetID, 0) {
		return SymbolMappingRecord{}, errors.New("symbol mapping requires valid target_id and symbol_id")
	}
	m.Source = strings.TrimSpace(m.Source)
	switch m.Source {
	case "":
		m.Source = "human"
	case "human", "ai", "inherited":
	default:
		return SymbolMappingRecord{}, errors.New("invalid mapping source")
	}
	m.UpdatedAt = s.currentTime()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.targets[m.TargetID]; !ok {
			return SymbolMappingRecord{}, fmt.Errorf("target %q not found", m.TargetID)
		}
		k := symbolMappingKey(m.TargetID, m.SymbolID)
		if prev := s.mem.symbolMappings[k]; prev.OriginalName != "" {
			m.OriginalName = prev.OriginalName
		}
		s.mem.symbolMappings[k] = m
		s.syncSymbolsLocked(m.TargetID, map[string]SymbolMappingRecord{m.SymbolID: m})
		return m, nil
	}
	err := s.db.QueryRowContext(ctx, `
WITH written AS (
    INSERT INTO revlab_symbol_mappings AS dst (target_id, symbol_id, original_name, semantic_name, comment, reviewed, source, updated_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
    ON CONFLICT (target_id, symbol_id) DO UPDATE SET
        original_name = COALESCE(NULLIF(dst.original_name, ''), EXCLUDED.original_name),
        semantic_name = EXCLUDED.semantic_name,
        comment = EXCLUDED.comment,
        reviewed = EXCLUDED.reviewed,
        source = EXCLUDED.source,
        updated_at = EXCLUDED.updated_at
    RETURNING *
)`+syncSymbolNodesSQL+`SELECT original_name, updated_at FROM written`,
		m.TargetID, m.SymbolID, m.OriginalName, m.SemanticName, m.Comment, m.Reviewed, m.Source, m.UpdatedAt).Scan(&m.OriginalName, &m.UpdatedAt)
	if err != nil {
		return SymbolMappingRecord{}, fmt.Errorf("upsert symbol mapping %s/%s: %w", m.TargetID, m.SymbolID, err)
	}
	m.UpdatedAt = m.UpdatedAt.UTC()
	return m, nil
}

// ListSymbolMappings returns all stored symbol mappings for a target.
func (s *Store) ListSymbolMappings(ctx context.Context, targetID string) ([]SymbolMappingRecord, error) {
	if s.db == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out := make([]SymbolMappingRecord, 0)
		for _, m := range s.mem.symbolMappings {
			if m.TargetID == targetID {
				out = append(out, m)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].SymbolID < out[j].SymbolID })
		return out, nil
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT target_id, symbol_id, original_name, semantic_name, comment, reviewed, source, updated_at
FROM revlab_symbol_mappings
WHERE target_id = $1
ORDER BY symbol_id ASC
`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list symbol mappings: %w", err)
	}
	defer rows.Close()
	out := make([]SymbolMappingRecord, 0)
	for rows.Next() {
		var m SymbolMappingRecord
		if err := rows.Scan(&m.TargetID, &m.SymbolID, &m.OriginalName, &m.SemanticName, &m.Comment, &m.Reviewed, &m.Source, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.UpdatedAt = m.UpdatedAt.UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

// InheritSymbolMappings copies semantic symbol mappings from an older target
// version (fromTargetID) to a newer target version (toTargetID).
//
// R08 guarantee: existing human-confirmed mappings (reviewed == true) on
// toTargetID are NEVER overwritten; inherited mappings start with reviewed=false
// and source="inherited" so an analyst can verify them in the new version.
func (s *Store) InheritSymbolMappings(ctx context.Context, fromTargetID, toTargetID string) (inherited, skippedReviewed int, err error) {
	fromTargetID = strings.TrimSpace(fromTargetID)
	toTargetID = strings.TrimSpace(toTargetID)
	if fromTargetID == "" || toTargetID == "" || fromTargetID == toTargetID {
		return 0, 0, errors.New("inherit requires two distinct target IDs")
	}
	now := s.currentTime()
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.mem.targets[toTargetID]; !ok {
			return 0, 0, fmt.Errorf("target %q not found", toTargetID)
		}
		changes := make(map[string]SymbolMappingRecord)
		for _, m := range s.mem.symbolMappings {
			if m.TargetID != fromTargetID {
				continue
			}
			normSymID := callgraph.NormalizeNodeID(m.SymbolID)
			m.SymbolID = normSymID
			prev := s.mem.symbolMappings[symbolMappingKey(toTargetID, normSymID)]
			if prev.Reviewed {
				skippedReviewed++
				continue
			}
			if prev.OriginalName != "" {
				m.OriginalName = prev.OriginalName
			} else if g := s.mem.graphs[toTargetID]; g != nil {
				if n, ok := g.Node(normSymID); ok && n.Name != "" {
					m.OriginalName = n.Name
				}
			}
			m.TargetID, m.Source, m.Reviewed, m.UpdatedAt = toTargetID, "inherited", false, now
			changes[normSymID] = m
		}
		for id, m := range changes {
			s.mem.symbolMappings[symbolMappingKey(toTargetID, id)] = m
		}
		s.syncSymbolsLocked(toTargetID, changes)
		return len(changes), skippedReviewed, nil
	}
	// Test reviewed under the conflict lock, not in a separate preflight read.
	err = s.db.QueryRowContext(ctx, `
WITH src AS (
    SELECT symbol_id, original_name, semantic_name, comment
    FROM revlab_symbol_mappings WHERE target_id = $1
), written AS (
    INSERT INTO revlab_symbol_mappings AS dst (target_id, symbol_id, original_name, semantic_name, comment, reviewed, source, updated_at)
    SELECT $2::text, s.symbol_id, COALESCE(NULLIF(n.name,''),s.original_name), s.semantic_name, s.comment, false, 'inherited', $3::timestamptz
    FROM src s LEFT JOIN revlab_callgraph_nodes n ON n.target_id = $2 AND n.node_id = s.symbol_id
    ORDER BY s.symbol_id
    ON CONFLICT (target_id, symbol_id) DO UPDATE SET
        original_name = COALESCE(NULLIF(dst.original_name,''), EXCLUDED.original_name),
        semantic_name = EXCLUDED.semantic_name,
        comment = EXCLUDED.comment,
        reviewed = false, source = 'inherited', updated_at = EXCLUDED.updated_at
    WHERE NOT dst.reviewed
    RETURNING *
)`+syncSymbolNodesSQL+`
SELECT count(*), (SELECT count(*) FROM src) - count(*) FROM written`, fromTargetID, toTargetID, now).Scan(&inherited, &skippedReviewed)
	if err != nil {
		return 0, 0, fmt.Errorf("inherit symbol mappings: %w", err)
	}
	return inherited, skippedReviewed, nil
}

// DeleteSymbolMapping removes a symbol mapping for (targetID, symbolID).
func (s *Store) DeleteSymbolMapping(ctx context.Context, targetID, symbolID string) (bool, error) {
	targetID = strings.TrimSpace(targetID)
	symbolID = callgraph.NormalizeNodeID(symbolID)
	if targetID == "" || symbolID == "" {
		return false, nil
	}
	if s.db == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		k := symbolMappingKey(targetID, symbolID)
		if _, ok := s.mem.symbolMappings[k]; !ok {
			return false, nil
		}
		delete(s.mem.symbolMappings, k)
		return true, nil
	}
	res, err := s.db.ExecContext(ctx, `
DELETE FROM revlab_symbol_mappings
WHERE target_id = $1 AND symbol_id = $2
`, targetID, symbolID)
	if err != nil {
		return false, fmt.Errorf("delete symbol mapping %s/%s: %w", targetID, symbolID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
