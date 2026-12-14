package server

import (
	"encoding/json"
	"net/http"
	"testing"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabDeleteCheckAndConsent(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	const id = "tgt-check-delete"
	const path = "/api/revlab/targets/" + id
	seedWorkbenchTarget(t, rs, id)
	st := rs.s.revlab.store
	attach := func(pid string) {
		t.Helper()
		if _, err := st.CreateBusinessProject(t.Context(), revlabstore.BusinessProjectRecord{ID: pid, Name: "Name " + pid}, []string{id}); err != nil {
			t.Fatal(err)
		}
	}
	check := func() revlabDeleteImpact {
		t.Helper()
		body := revlabExpectStatus(t, rs, http.MethodGet, path+"/delete-check", nil, 200)
		var got revlabDeleteImpact
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if got.TargetID != id || got.Projects == nil || got.Tasks == nil || got.ActiveRuns == nil {
			t.Fatalf("invalid check: %s", body)
		}
		return got
	}
	if got := check(); !got.CanDelete || got.RequiresDetachConfirmation {
		t.Fatalf("unexpected impact: %+v", got)
	}
	attach("p1")
	if got := check(); !got.RequiresDetachConfirmation || len(got.Projects) != 1 || got.Projects[0].Name != "Name p1" {
		t.Fatalf("unexpected project: %+v", got)
	}
	revlabExpectStatus(t, rs, http.MethodDelete, path+"?project_id=p1", nil, 409)
	attach("p2")
	revlabExpectStatus(t, rs, http.MethodDelete, path+"?force=1&detach_project=p1", nil, 409)
	if got := check(); len(got.Projects) != 2 {
		t.Fatalf("links lost: %+v", got)
	}
	revlabExpectStatus(t, rs, http.MethodDelete, path+"?force=1&detach_project=p2&detach_project=p1", nil, 200)
	for _, pid := range []string{"p1", "p2"} {
		if _, ok, err := st.GetBusinessProject(t.Context(), pid); err != nil || !ok {
			t.Fatalf("project %s missing: %v", pid, err)
		}
		if links, err := st.ListProjectObjects(t.Context(), pid); err != nil || len(links) != 0 {
			t.Fatalf("links: %v %v", links, err)
		}
	}
	revlabExpectStatus(t, rs, http.MethodGet, path+"/delete-check", nil, 404)
}

func TestRevlabDeleteCheckBlockers(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	const id = "tgt-delete-blockers"
	const path = "/api/revlab/targets/" + id
	seedWorkbenchTarget(t, rs, id)
	svc := rs.s.revlab
	if err := rs.s.revlabLinkTask(t.Context(), id, 7, "test"); err != nil {
		t.Fatal(err)
	}
	svc.tasks.list = func() ([]TaskDTO, bool) { return nil, false }
	revlabExpectStatus(t, rs, http.MethodGet, path+"/delete-check", nil, 503)
	revlabExpectStatus(t, rs, http.MethodDelete, path+"?force=1", nil, 503)
	task := TaskDTO{ID: "7", Status: "completed", Paused: true}
	svc.tasks.list = func() ([]TaskDTO, bool) { return []TaskDTO{task}, true }
	check := func() revlabDeleteImpact {
		t.Helper()
		var got revlabDeleteImpact
		if err := json.Unmarshal(revlabExpectStatus(t, rs, http.MethodGet, path+"/delete-check", nil, 200), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := check(); got.CanDelete || len(got.Tasks) != 1 || got.Tasks[0].Status != "paused" {
		t.Fatalf("task: %+v", got)
	}
	revlabExpectStatus(t, rs, http.MethodDelete, path+"?force=1", nil, 409)
	task.Paused = false
	if !check().CanDelete {
		t.Fatal("completed task blocked deletion")
	}
	rec := revlabRunRecord{Key: "test", Run: revlabAnalysisRun{ID: "run-delete-test", TargetID: id}}
	for i, stage := range revlabRunStages {
		rec.Run.Stages[i].ID = stage
	}
	for _, state := range []string{"queued", "running", "waiting", "paused", "new-state", "cancelled"} {
		rec.Run.State = state
		if err := rec.save(t.Context(), svc); err != nil {
			t.Fatal(err)
		}
		got := check()
		if state == "cancelled" {
			if !got.CanDelete || len(got.ActiveRuns) != 0 {
				t.Fatalf("cancelled: %+v", got)
			}
			break
		}
		if got.CanDelete || len(got.ActiveRuns) != 1 || got.ActiveRuns[0].State != state {
			t.Fatalf("run: %+v", got)
		}
		revlabExpectStatus(t, rs, http.MethodDelete, path+"?force=1", nil, 409)
		if records, err := svc.loadRuns(t.Context(), id); err != nil || len(records) != 1 || records[0].Run.State != state {
			t.Fatalf("check mutated run: %v %v", records, err)
		}
	}
	revlabExpectStatus(t, rs, http.MethodDelete, path+"?force=1", nil, 200)
}

func TestRevlabDeleteConcurrentChange(t *testing.T) {
	for _, kind := range []string{"project", "run", "link"} {
		t.Run(kind, func(t *testing.T) {
			rs := newRevlabTestServer(t, "", "")
			const id = "tgt-concurrent-change"
			seedWorkbenchTarget(t, rs, id)
			svc := rs.s.revlab
			// Task lookup happens between the dependency read and conditional delete.
			svc.tasks.list = func() ([]TaskDTO, bool) {
				var err error
				switch kind {
				case "project":
					_, err = svc.store.CreateBusinessProject(t.Context(), revlabstore.BusinessProjectRecord{ID: "later", Name: "Later"}, []string{id})
				case "run":
					rec := revlabRunRecord{Key: "test", Run: revlabAnalysisRun{ID: "later", TargetID: id, State: "running"}}
					err = rec.save(t.Context(), svc)
				case "link":
					err = rs.s.revlabLinkTask(t.Context(), id, 8, "test")
				}
				if err != nil {
					t.Error(err)
				}
				return []TaskDTO{{ID: "8", Status: "running"}}, true
			}
			revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/"+id+"?force=1", nil, 409)
			if ok, err := svc.store.TargetExists(t.Context(), id); err != nil || !ok {
				t.Fatalf("target missing: %v", err)
			}
		})
	}
}
