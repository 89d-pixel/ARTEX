package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestRevlabPgxTextArray(t *testing.T) {
	m := pgtype.NewMap()
	for _, ids := range [][]string{{}, {"a,b", "quoted\"name", "中文", "NULL", "a\\b"}} {
		for _, format := range []int16{pgtype.BinaryFormatCode, pgtype.TextFormatCode} {
			raw, err := m.Encode(pgtype.TextArrayOID, format, ids, nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			if err = m.Scan(pgtype.TextArrayOID, format, raw, &got); err != nil || !slices.Equal(got, ids) {
				t.Fatalf("round trip %v: %v", got, err)
			}
		}
	}
}

func TestRevlabProjectStoreConsistency(t *testing.T) {
	t.Run("memory", func(t *testing.T) { checkProjectStore(t, NewMemory()) })
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("ARTEX_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("set ARTEX_TEST_POSTGRES_DSN to exercise migrations on PostgreSQL")
		}
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		schema := fmt.Sprintf("revlab_test_%d", time.Now().UnixNano())
		cfg.RuntimeParams["search_path"] = schema
		db := stdlib.OpenDB(*cfg)
		defer db.Close()
		if _, err = db.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := db.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
				t.Error(err)
			}
		}()
		s := New(db)
		if err = s.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		checkProjectStore(t, s)
	})
}

func checkProjectStore(t *testing.T, s *Store) {
	ctx := t.Context()
	for _, id := range []string{"a", "b"} {
		if err := s.UpsertTarget(ctx, TargetRecord{ID: id, Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid, SHA256: strings.Repeat(id, 64)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpsertResearchLine(ctx, ResearchLineRecord{ID: "l" + id, TargetID: id, Title: id}); err != nil {
			t.Fatal(err)
		}
	}
	project := BusinessProjectRecord{ID: "p", Name: "first"}
	if _, err := s.CreateBusinessProject(ctx, project, []string{"a", "missing"}); !errors.Is(err, ErrProjectTargetMissing) {
		t.Fatalf("missing object: %v", err)
	}
	if _, ok, err := s.GetBusinessProject(ctx, "p"); ok || err != nil {
		t.Fatalf("partial creation: %v %v", ok, err)
	}
	if _, err := s.CreateBusinessProject(ctx, project, []string{"a", "a", "b"}); err != nil {
		t.Fatal(err)
	}
	links, err := s.ListProjectObjects(ctx, "p")
	if err != nil || len(links) != 2 {
		t.Fatalf("links: %v %v", links, err)
	}
	for _, link := range links {
		if (link.TargetID == "a") != (link.Role == "primary") {
			t.Fatalf("role: %+v", link)
		}
	}
	if _, err := s.UpsertResearchLine(ctx, ResearchLineRecord{ID: "la", TargetID: "b", Title: "other"}); err == nil {
		t.Fatal("changed line owner")
	}
	e := ResearchEntryRecord{ID: "e", TargetID: "a", LineID: "la", Kind: "checkpoint", Title: "note"}
	if _, err := s.UpsertResearchEntry(ctx, e); err != nil {
		t.Fatal(err)
	}
	e.TargetID = "b"
	if _, err := s.UpsertResearchEntry(ctx, e); err == nil {
		t.Fatal("accepted foreign line")
	}
	e.LineID = "lb"
	if _, err := s.UpsertResearchEntry(ctx, e); err == nil {
		t.Fatal("changed entry owner")
	}
	counts, err := s.TargetResearchCountsBatch(ctx, []string{"a", " a ", "b", "missing", ""})
	if err != nil || len(counts) != 3 || counts["a"] != (ResearchCounts{Lines: 1, Entries: 1, Checkpoints: 1}) || counts["b"] != (ResearchCounts{Lines: 1}) || counts["missing"] != (ResearchCounts{}) {
		t.Fatalf("counts: %+v %v", counts, err)
	}
	g := callgraph.New("b")
	g.MergeStatic([]callgraph.Node{{ID: "f", Name: "original", Meta: map[string]any{"pseudocode": "keep"}}}, nil)
	if err := s.SaveCallGraph(ctx, "b", g); err != nil {
		t.Fatal(err)
	}
	for _, m := range []SymbolMappingRecord{{TargetID: "a", SymbolID: "f", SemanticName: "new"}, {TargetID: "a", SymbolID: "g", SemanticName: "ignored"}, {TargetID: "b", SymbolID: "g", SemanticName: "confirmed", Reviewed: true}} {
		if _, err := s.UpsertSymbolMapping(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if n, skipped, err := s.InheritSymbolMappings(ctx, "a", "b"); err != nil || n != 1 || skipped != 1 {
		t.Fatalf("inherit %d %d %v", n, skipped, err)
	}
	g, err = s.LoadCallGraph(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := g.Node("f"); !ok || n.Meta["semantic_name"] != "new" || n.Meta["pseudocode"] != "keep" {
		t.Fatalf("node: %+v", n)
	}
	if ok, err := s.DeleteTarget(ctx, "b"); err != nil || !ok {
		t.Fatalf("delete: %v", err)
	}
	if maps, err := s.ListSymbolMappings(ctx, "b"); err != nil || len(maps) != 0 {
		t.Fatalf("orphan symbols: %v %v", maps, err)
	}
	if links, err := s.ListProjectObjects(ctx, "p"); err != nil || len(links) != 1 || links[0].TargetID != "a" {
		t.Fatalf("bad links: %v %v", links, err)
	}
}

func TestBusinessProjectsAndSharedTargetIsolation(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()

	for _, tgt := range []TargetRecord{
		{ID: "apk-v1", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid, SHA256: "1111111111111111111111111111111111111111111111111111111111111111", Label: "app-v1.apk"},
		{ID: "apk-v2", Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid, SHA256: "2222222222222222222222222222222222222222222222222222222222222222", Label: "app-v2.apk"},
	} {
		if err := s.UpsertTarget(ctx, tgt); err != nil {
			t.Fatalf("UpsertTarget %s: %v", tgt.ID, err)
		}
	}

	// Create two independent business projects referencing the same approved sample (R02).
	p1, err := s.UpsertBusinessProject(ctx, BusinessProjectRecord{
		ID:           "bp-login",
		Name:         "登录姿势",
		ResearchGoal: "还原登录协议",
	})
	if err != nil {
		t.Fatalf("UpsertBusinessProject 1: %v", err)
	}
	p2, err := s.UpsertBusinessProject(ctx, BusinessProjectRecord{
		ID:           "bp-payment",
		Name:         "支付风控",
		ResearchGoal: "审计支付签名",
	})
	if err != nil {
		t.Fatalf("UpsertBusinessProject 2: %v", err)
	}

	if _, err := s.AttachProjectObject(ctx, ProjectObjectRecord{
		ProjectID: p1.ID, TargetID: "apk-v1", Role: "primary", VersionTag: "v1.0", Notes: "登录项目备注",
	}); err != nil {
		t.Fatalf("attach p1 v1: %v", err)
	}
	if _, err := s.AttachProjectObject(ctx, ProjectObjectRecord{
		ProjectID: p1.ID, TargetID: "apk-v2", Role: "version", VersionTag: "v2.0",
	}); err != nil {
		t.Fatalf("attach p1 v2: %v", err)
	}
	if _, err := s.AttachProjectObject(ctx, ProjectObjectRecord{
		ProjectID: p2.ID, TargetID: "apk-v1", Role: "primary", VersionTag: "v1.0", Notes: "支付项目独立备注",
	}); err != nil {
		t.Fatalf("attach p2 v1: %v", err)
	}

	objs1, err := s.ListProjectObjects(ctx, p1.ID)
	if err != nil || len(objs1) != 2 {
		t.Fatalf("p1 objects: len=%d err=%v", len(objs1), err)
	}
	objs2, err := s.ListProjectObjects(ctx, p2.ID)
	if err != nil || len(objs2) != 1 || objs2[0].Notes != "支付项目独立备注" {
		t.Fatalf("p2 objects isolated notes failed: %+v err=%v", objs2, err)
	}

	// Attach project-scoped research lines to both p1 and p2 on shared target apk-v1.
	if _, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
		ID: "rl-p1", TargetID: "apk-v1", ProjectID: p1.ID, Title: "p1 private line", Status: "active",
	}); err != nil {
		t.Fatalf("upsert p1 research line: %v", err)
	}
	if _, err := s.UpsertResearchEntry(ctx, ResearchEntryRecord{
		ID: "re-p1", TargetID: "apk-v1", LineID: "rl-p1", Kind: "fact", Title: "p1 fact",
	}); err != nil {
		t.Fatalf("upsert p1 research entry: %v", err)
	}
	if _, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
		ID: "rl-p2", TargetID: "apk-v1", ProjectID: p2.ID, Title: "p2 private line", Status: "active",
	}); err != nil {
		t.Fatalf("upsert p2 research line: %v", err)
	}

	// Deleting p1 removes its links and project-scoped research without deleting the shared target or p2's data.
	deleted, err := s.DeleteBusinessProject(ctx, p1.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteBusinessProject: deleted=%v err=%v", deleted, err)
	}
	if _, ok, _ := s.GetTargetByID(ctx, "apk-v1"); !ok {
		t.Fatalf("shared target apk-v1 must survive business project deletion")
	}
	objs2, _ = s.ListProjectObjects(ctx, p2.ID)
	if len(objs2) != 1 {
		t.Fatalf("p2 link must survive p1 deletion")
	}
	if lines1, _ := s.ListResearchLinesByScope(ctx, "apk-v1", p1.ID); len(lines1) != 0 {
		t.Fatalf("p1 project-scoped research lines should be removed on project delete, got %d", len(lines1))
	}
	if entries1, _ := s.ListResearchEntriesByScope(ctx, "apk-v1", p1.ID); len(entries1) != 0 {
		t.Fatalf("p1 project-scoped research entries should be removed on project delete, got %d", len(entries1))
	}
	if lines2, _ := s.ListResearchLinesByScope(ctx, "apk-v1", p2.ID); len(lines2) != 1 {
		t.Fatalf("p2 research line must survive p1 deletion, got %d", len(lines2))
	}
}

func TestSymbolMappingsAndVersionInheritance(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()

	for _, id := range []string{"v1", "v2"} {
		if err := s.UpsertTarget(ctx, TargetRecord{
			ID: id, Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
			SHA256: "333333333333333333333333333333333333333333333333333333333333333" + id[1:],
			Label:  id + ".apk",
		}); err != nil {
			t.Fatalf("UpsertTarget %s: %v", id, err)
		}
	}

	// v1 has two symbols.
	if _, err := s.UpsertSymbolMapping(ctx, SymbolMappingRecord{
		TargetID: "v1", SymbolID: "a.b.c", OriginalName: "a.b.c", SemanticName: "旧版登录签名", Reviewed: true, Source: "human",
	}); err != nil {
		t.Fatalf("upsert v1 sym1: %v", err)
	}
	if _, err := s.UpsertSymbolMapping(ctx, SymbolMappingRecord{
		TargetID: "v1", SymbolID: "a.b.d", OriginalName: "a.b.d", SemanticName: "设备指纹采集", Reviewed: true, Source: "human",
	}); err != nil {
		t.Fatalf("upsert v1 sym2: %v", err)
	}

	// v2 already has a human-reviewed override for a.b.c.
	if _, err := s.UpsertSymbolMapping(ctx, SymbolMappingRecord{
		TargetID: "v2", SymbolID: "a.b.c", OriginalName: "a.b.c", SemanticName: "新版人工确认签名", Reviewed: true, Source: "human",
	}); err != nil {
		t.Fatalf("upsert v2 sym1: %v", err)
	}

	// Inherit v1 -> v2: a.b.d is inherited (reviewed=false, source=inherited), a.b.c MUST NOT be overwritten (R08).
	inherited, skipped, err := s.InheritSymbolMappings(ctx, "v1", "v2")
	if err != nil {
		t.Fatalf("InheritSymbolMappings: %v", err)
	}
	if inherited != 1 || skipped != 1 {
		t.Fatalf("expected inherited=1 skipped=1, got inherited=%d skipped=%d", inherited, skipped)
	}

	list, err := s.ListSymbolMappings(ctx, "v2")
	if err != nil || len(list) != 2 {
		t.Fatalf("ListSymbolMappings v2: %+v err=%v", list, err)
	}
	byID := map[string]SymbolMappingRecord{}
	for _, m := range list {
		byID[m.SymbolID] = m
	}
	if byID["a.b.c"].SemanticName != "新版人工确认签名" || !byID["a.b.c"].Reviewed {
		t.Fatalf("human-reviewed mapping was overwritten: %+v", byID["a.b.c"])
	}
	if byID["a.b.d"].SemanticName != "设备指纹采集" || byID["a.b.d"].Reviewed || byID["a.b.d"].Source != "inherited" {
		t.Fatalf("inherited mapping mismatch: %+v", byID["a.b.d"])
	}
}

func TestMigrationsIncludeVersion3(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatalf("Migrations: %v", err)
	}
	if len(migs) < 3 || migs[2].Version != 3 {
		t.Fatalf("expected migration version 3, got %+v", migs)
	}
}
