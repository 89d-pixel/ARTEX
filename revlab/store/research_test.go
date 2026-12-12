package store

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

func TestResearchLinesAndEntriesLifecycle(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return base })

	if err := s.UpsertTarget(ctx, TargetRecord{
		ID:       "tgt-login",
		Kind:     revlab.KindAPK,
		Platform: revlab.PlatformAndroid,
		SHA256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Label:    "login.apk",
	}); err != nil {
		t.Fatalf("UpsertTarget: %v", err)
	}

	// Create two lines.
	l1, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
		ID:       "line-main",
		TargetID: "tgt-login",
		Title:    "登录签名主线",
		Summary:  "还原请求签名参数",
	})
	if err != nil {
		t.Fatalf("UpsertResearchLine 1: %v", err)
	}
	base = base.Add(time.Minute)
	l2, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
		ID:       "line-native",
		TargetID: "tgt-login",
		Title:    "SO 校验分支",
	})
	if err != nil {
		t.Fatalf("UpsertResearchLine 2: %v", err)
	}

	// Create entries across lines.
	e1, err := s.UpsertResearchEntry(ctx, ResearchEntryRecord{
		ID:       "ent-1",
		TargetID: "tgt-login",
		LineID:   l1.ID,
		Kind:     "fact",
		Title:    "发现 JNI 签名入口",
		Body:     "Java_com_demo_Sign_sign 位于 libsign.so+0x14a20",
		Source:   "jadx/com/demo/Sign.java:42",
	})
	if err != nil {
		t.Fatalf("UpsertResearchEntry 1: %v", err)
	}
	base = base.Add(time.Minute)
	_, err = s.UpsertResearchEntry(ctx, ResearchEntryRecord{
		ID:       "ent-2",
		TargetID: "tgt-login",
		LineID:   l1.ID,
		Kind:     "checkpoint",
		Title:    "确认 HMAC-SHA256 算法",
		Body:     "与 :8788 抓包对拍一致",
		Source:   "frida/trace.log",
		TaskID:   42,
	})
	if err != nil {
		t.Fatalf("UpsertResearchEntry 2: %v", err)
	}

	// Move entry e1 to line-native and verify persistence.
	e1.LineID = l2.ID
	e1.Title = "已迁移的 JNI 入口"
	if _, err := s.UpsertResearchEntry(ctx, e1); err != nil {
		t.Fatalf("move entry: %v", err)
	}

	counts, err := s.TargetResearchCountsBatch(ctx, []string{"tgt-login"})
	if err != nil {
		t.Fatalf("TargetResearchCountsBatch: %v", err)
	}
	if got := counts["tgt-login"]; got.Lines != 2 || got.Entries != 2 || got.Checkpoints != 1 {
		t.Fatalf("unexpected counts: %+v", got)
	}

	// Deleting a line cascades its entries.
	deleted, err := s.DeleteResearchLine(ctx, "tgt-login", l2.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteResearchLine: deleted=%v err=%v", deleted, err)
	}
	entries, err := s.ListResearchEntries(ctx, "tgt-login")
	if err != nil {
		t.Fatalf("ListResearchEntries: %v", err)
	}
	if len(entries) != 1 || entries[0].ID != "ent-2" {
		t.Fatalf("expected only ent-2 after deleting line-native, got %+v", entries)
	}

	// Deleting the target cascades remaining research lines and entries.
	ok, err := s.DeleteTarget(ctx, "tgt-login")
	if err != nil || !ok {
		t.Fatalf("DeleteTarget: ok=%v err=%v", ok, err)
	}
	lines, err := s.ListResearchLines(ctx, "tgt-login")
	if err != nil || len(lines) != 0 {
		t.Fatalf("expected 0 lines after DeleteTarget, got %d err=%v", len(lines), err)
	}
	entries, err = s.ListResearchEntries(ctx, "tgt-login")
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 entries after DeleteTarget, got %d err=%v", len(entries), err)
	}
}

func TestRevlabResearchProjectScope(t *testing.T) {
	ctx := context.Background()
	s := NewMemory()
	const target = "shared"
	if err := s.UpsertTarget(ctx, TargetRecord{
		ID: target, Kind: revlab.KindAPK, Platform: revlab.PlatformAndroid,
		SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Label: "shared.apk",
	}); err != nil {
		t.Fatal(err)
	}
	for _, project := range []string{"", "a", "b"} {
		line, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
			ID: "line-" + project, TargetID: target, ProjectID: project, Title: "shared name",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpsertResearchEntry(ctx, ResearchEntryRecord{
			ID: "entry-" + project, TargetID: target, LineID: line.ID, Title: "note-" + project,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.UpsertResearchLine(ctx, ResearchLineRecord{
		ID: "line-a", TargetID: target, ProjectID: "b", Title: "overwrite",
	}); err == nil {
		t.Fatal("accepted cross-project line overwrite")
	}
	if _, err := s.UpsertResearchEntry(ctx, ResearchEntryRecord{
		ID: "entry-a", TargetID: target, LineID: "line-b", Title: "move",
	}); err == nil {
		t.Fatal("accepted cross-project entry move")
	}
	for _, project := range []string{"a", "b"} {
		lines, err := s.ListResearchLinesByScope(ctx, target, project)
		if err != nil || len(lines) != 1 || lines[0].ProjectID != project || lines[0].ID != "line-"+project || lines[0].Title != "shared name" {
			t.Fatalf("project %s lines: %+v, err=%v", project, lines, err)
		}
		entries, err := s.ListResearchEntriesByScope(ctx, target, project)
		if err != nil || len(entries) != 1 || entries[0].LineID != lines[0].ID || entries[0].Title != "note-"+project {
			t.Fatalf("project %s entries: %+v, err=%v", project, entries, err)
		}
	}
	if lines, err := s.ListResearchLines(ctx, target); err != nil || len(lines) != 3 {
		t.Fatalf("unfiltered lines: %+v, err=%v", lines, err)
	}
	if lines, err := s.ListResearchLinesByScope(ctx, target, "missing"); err != nil || len(lines) != 0 {
		t.Fatalf("unknown scope: %+v, err=%v", lines, err)
	}
}

func TestMigrationsIncludeResearchWorkspace(t *testing.T) {
	migs, err := Migrations()
	if err != nil {
		t.Fatalf("Migrations: %v", err)
	}
	if len(migs) < 2 || migs[1].Version != 2 {
		t.Fatalf("expected migration version 2, got %+v", migs)
	}
	if len(migs) < 4 || migs[3].Version != 4 {
		t.Fatalf("expected project-scoped research migration, got %+v", migs)
	}
}
