package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabDeleteTargetProtection(t *testing.T) {
	ctx := t.Context()
	st := revlabstore.NewMemory()
	svc := &revlabService{store: st, dataDir: t.TempDir()}
	s := &Server{revlab: svc}
	target := revlabstore.TargetRecord{ID: "tgt-protected", SHA256: strings.Repeat("a", 64), RelPath: "uploads/test/note.txt"}
	if err := st.UpsertTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(svc.dataDir, "revlab", target.RelPath)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	graph := callgraph.New(target.ID)
	graph.MergeStatic([]callgraph.Node{{ID: "node"}}, nil)
	if err := st.SaveCallGraph(ctx, target.ID, graph); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{7, 8} {
		if err := s.revlabLinkTask(ctx, target.ID, id, "test"); err != nil {
			t.Fatal(err)
		}
	}
	var linked TaskDTO
	svc.tasks.list = func() ([]TaskDTO, bool) {
		// A newer finished task must not hide the live link; task 9 is unrelated.
		return []TaskDTO{linked, {ID: "8", Status: "completed", CreatedUnix: 2}, {ID: "9", Status: "running"}}, true
	}
	remove := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodDelete, "/api/revlab/targets/"+target.ID, nil)
		r.SetPathValue("id", target.ID)
		w := httptest.NewRecorder()
		s.revlabDeleteTarget(w, r)
		return w
	}
	for _, task := range []TaskDTO{
		{ID: "7", Status: "created"},
		{ID: "7", Status: "queued"},
		{ID: "7", Status: "running"},
		{ID: "7", Status: "paused"},
		{ID: "7", Queued: true},
		{ID: "7", Paused: true},
	} {
		linked = task
		if w := remove(); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "#7") {
			t.Fatalf("status=%q queued=%t paused=%t: DELETE = %d %s, want 409 for #7", task.Status, task.Queued, task.Paused, w.Code, w.Body)
		}
	}
	if ok, err := st.TargetExists(ctx, target.ID); err != nil || !ok {
		t.Fatalf("target missing after conflict: %v", err)
	}
	if links, err := st.ListEntities(ctx, target.ID, revlabstore.ProjectTaskEntityKind); err != nil || len(links) != 2 {
		t.Fatalf("links after conflict = %v, %v", links, err)
	}
	if nodes, _, _, _, err := st.TargetGraphCounts(ctx, target.ID); err != nil || nodes != 1 {
		t.Fatalf("nodes after conflict = %d, %v", nodes, err)
	}
	if content, err := os.ReadFile(file); err != nil || string(content) != "keep" {
		t.Fatalf("file after conflict = %q, %v", content, err)
	}
	linked = TaskDTO{ID: "7", Status: "completed"}
	if w := remove(); w.Code != http.StatusOK {
		t.Fatalf("DELETE after completion = %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced upload to be removed, stat error = %v", err)
	}
}

func TestRevlabDeleteTargetProtectsOriginalTask(t *testing.T) {
	st := revlabstore.NewMemory()
	target := revlabstore.TargetRecord{ID: "tgt-original", TaskID: 7}
	if err := st.UpsertTarget(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	s := &Server{revlab: &revlabService{store: st}}
	s.revlab.tasks.list = func() ([]TaskDTO, bool) {
		return []TaskDTO{{ID: "7", Status: "created"}}, true
	}
	r := httptest.NewRequest(http.MethodDelete, "/api/revlab/targets/"+target.ID, nil)
	r.SetPathValue("id", target.ID)
	w := httptest.NewRecorder()
	s.revlabDeleteTarget(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("DELETE for original task = %d %s, want 409", w.Code, w.Body)
	}
	if ok, err := st.TargetExists(t.Context(), target.ID); err != nil || !ok {
		t.Fatalf("original target missing after conflict: %v", err)
	}
}
