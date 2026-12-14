package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// ListTimelineEventsAfter returns events for targetID with seq > sinceSeq
// ordered by seq ASC, capped by limit (default 200, max 1000).
func (s *Store) ListTimelineEventsAfter(ctx context.Context, targetID string, sinceSeq int64, limit int) ([]TimelineEvent, error) {
	return s.ListTimelineEvents(ctx, targetID, sinceSeq, "", limit)
}

// SearchTimelineEvents searches ALL persisted timeline events for targetID
// (without any 500-event ascending prefix cap) matching query case-insensitively
// against title, summary, kind, node_id, and payload_json, ordered newest first
// (seq DESC) up to limit (default 200, max 1000).
func (s *Store) SearchTimelineEvents(ctx context.Context, targetID, query string, limit int) ([]TimelineEvent, error) {
	targetID = strings.TrimSpace(targetID)
	query = strings.TrimSpace(query)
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
		list := s.mem.timelineEvents[targetID]
		if len(list) == 0 {
			return nil, nil
		}
		qLower := strings.ToLower(query)
		out := make([]TimelineEvent, 0, min(limit, len(list)))
		for i := len(list) - 1; i >= 0 && len(out) < limit; i-- {
			if timelineEventMatchesQuery(list[i], qLower) {
				out = append(out, cloneTimelineEvent(list[i]))
			}
		}
		return out, nil
	}

	var (
		rows *sql.Rows
		err  error
	)
	if query == "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT seq, target_id, line_id, kind, title, summary, node_id, payload_json, created_at, COALESCE(source_event_id, '')
FROM revlab_timeline_events
WHERE target_id = $1
ORDER BY seq DESC
LIMIT $2`, targetID, limit)
	} else {
		pattern := escapeTimelineLikePattern(query)
		rows, err = s.db.QueryContext(ctx, `
SELECT seq, target_id, line_id, kind, title, summary, node_id, payload_json, created_at, COALESCE(source_event_id, '')
FROM revlab_timeline_events
WHERE target_id = $1
  AND (
      title ILIKE $2 ESCAPE '\'
      OR summary ILIKE $2 ESCAPE '\'
      OR kind ILIKE $2 ESCAPE '\'
      OR node_id ILIKE $2 ESCAPE '\'
      OR payload_json::text ILIKE $2 ESCAPE '\'
  )
ORDER BY seq DESC
LIMIT $3`, targetID, pattern, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("search timeline events: %w", err)
	}
	defer rows.Close()

	var out []TimelineEvent
	for rows.Next() {
		var ev TimelineEvent
		var payloadRaw []byte
		if err := rows.Scan(
			&ev.Seq, &ev.TargetID, &ev.LineID, &ev.Kind,
			&ev.Title, &ev.Summary, &ev.NodeID, &payloadRaw, &ev.CreatedAt, &ev.SourceEventID,
		); err != nil {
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

func escapeTimelineLikePattern(q string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + replacer.Replace(q) + "%"
}

func timelineEventMatchesQuery(ev TimelineEvent, qLower string) bool {
	if qLower == "" {
		return true
	}
	if strings.Contains(strings.ToLower(ev.Title), qLower) ||
		strings.Contains(strings.ToLower(ev.Summary), qLower) ||
		strings.Contains(strings.ToLower(ev.Kind), qLower) ||
		strings.Contains(strings.ToLower(ev.NodeID), qLower) {
		return true
	}
	if len(ev.Payload) > 0 {
		// Disable HTML escaping so JVM/JNI symbols like "<clinit>", "<init>",
		// and "->" match identically to PostgreSQL payload_json::text ILIKE.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(ev.Payload); err == nil {
			return strings.Contains(strings.ToLower(buf.String()), qLower)
		}
	}
	return false
}
