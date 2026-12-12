package store

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestListTargetsByTaskLinks(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1700000000, 0).UTC()
	targets := []TargetRecord{
		{ID: "z-original", TaskID: 7, CreatedAt: now.Add(-time.Second)},
		{ID: "c-both", TaskID: 7, CreatedAt: now},
		{ID: "b-linked", TaskID: 9, CreatedAt: now},
		{ID: "a-upload", CreatedAt: now},
		{ID: "other", TaskID: 9, CreatedAt: now},
	}
	links := []EntityRecord{
		{ID: "both", TargetID: "c-both", Kind: ProjectTaskEntityKind, Name: "7"},
		{ID: "link", TargetID: "b-linked", Kind: ProjectTaskEntityKind, Name: "7"},
		{ID: "duplicate", TargetID: "b-linked", Kind: ProjectTaskEntityKind, Name: "7"},
		{ID: "upload", TargetID: "a-upload", Kind: ProjectTaskEntityKind, Name: "7"},
		{ID: "wrong-kind", TargetID: "other", Kind: ProjectMetaEntityKind, Name: "7"},
		{ID: "wrong-name", TargetID: "other", Kind: ProjectTaskEntityKind, Name: "07", Attrs: map[string]any{"task_id": "7"}},
		{ID: "zero", TargetID: "other", Kind: ProjectTaskEntityKind, Name: "0"},
	}
	check := func(t *testing.T, st *Store) {
		t.Helper()
		for _, tc := range []struct {
			taskID int64
			want   []string
		}{
			{7, []string{"z-original", "a-upload", "b-linked", "c-both"}},
			{9, []string{"b-linked", "other"}},
			{0, []string{"a-upload"}},
			{8, nil},
		} {
			rows, err := st.ListTargetsByTask(ctx, tc.taskID)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, row := range rows {
				ids = append(ids, row.ID)
			}
			if !slices.Equal(ids, tc.want) {
				t.Errorf("ListTargetsByTask(%d) = %v, want %v", tc.taskID, ids, tc.want)
			}
		}
	}
	t.Run("memory", func(t *testing.T) {
		st := NewMemory()
		for _, target := range targets {
			if err := st.UpsertTarget(ctx, target); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.UpsertEntities(ctx, links); err != nil {
			t.Fatal(err)
		}
		check(t, st)
	})
	t.Run("sql", func(t *testing.T) {
		// Exercise the actual SELECT offline; the PostgreSQL writes use JSONB casts.
		db, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := db.ExecContext(ctx, query, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec(`CREATE TABLE revlab_targets (
			id TEXT PRIMARY KEY, task_id INTEGER, created_at TIMESTAMP,
			asset_id INTEGER DEFAULT 0, kind TEXT DEFAULT '', platform TEXT DEFAULT '',
			sha256 TEXT DEFAULT '', label TEXT DEFAULT '', rel_path TEXT DEFAULT '',
			is_packed BOOLEAN DEFAULT FALSE, is_obfuscated BOOLEAN DEFAULT FALSE,
			obfuscation_tags TEXT DEFAULT '[]', meta_json TEXT DEFAULT '{}')`)
		exec(`CREATE TABLE revlab_entities (target_id TEXT, kind TEXT, name TEXT)`)
		for _, target := range targets {
			exec(`INSERT INTO revlab_targets (id, task_id, created_at) VALUES (?, ?, ?)`, target.ID, target.TaskID, target.CreatedAt)
		}
		for _, link := range links {
			exec(`INSERT INTO revlab_entities VALUES (?, ?, ?)`, link.TargetID, link.Kind, link.Name)
		}
		check(t, New(db))
	})
}
