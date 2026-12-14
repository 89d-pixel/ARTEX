package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

type revlabDeleteTask struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type revlabDeleteRun struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	ProjectID string `json:"project_id,omitempty"`
	Mode      string `json:"analysis_mode,omitempty"`
	LineID    string `json:"research_line_id,omitempty"`
}

type revlabDeleteImpact struct {
	RuntimeExperiments         []string                       `json:"runtime_experiments,omitempty"`
	PackageVersions            []string                       `json:"package_versions,omitempty"`
	TargetID                   string                         `json:"target_id"`
	Projects                   []revlabstore.DeleteProjectRef `json:"projects"`
	Tasks                      []revlabDeleteTask             `json:"tasks"`
	RuntimeObservations        []string                       `json:"runtime_observations,omitempty"`
	ActiveRuns                 []revlabDeleteRun              `json:"active_runs"`
	CanDelete                  bool                           `json:"can_delete"`
	RequiresDetachConfirmation bool                           `json:"requires_detach_confirmation"`
}

func (s *Server) revlabDeleteCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	_, impact, ok := s.revlabDeletionImpact(w, r, t)
	if ok {
		writeJSON(w, http.StatusOK, impact)
	}
}

func (s *Server) revlabDeletionImpact(w http.ResponseWriter, r *http.Request, t revlabstore.TargetRecord) (revlabstore.TargetDeleteSnapshot, revlabDeleteImpact, bool) {
	d, err := s.revlabSvc().store.ReadTargetDeleteSnapshot(r.Context(), t.ID, revlabRunKind)
	impact := revlabDeleteImpact{TargetID: t.ID, Projects: d.Projects, Tasks: []revlabDeleteTask{}, ActiveRuns: []revlabDeleteRun{}, RequiresDetachConfirmation: len(d.Projects) > 0}
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "target no longer exists")
		return d, impact, false
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return d, impact, false
	}
	if d.Target.SHA256 != t.SHA256 || revlabIsE2EFixture(d.Target) != revlabIsE2EFixture(t) {
		writeErr(w, 409, "target changed during deletion check")
		return d, impact, false
	}
	experiments, err := s.revlabSvc().store.RuntimeExperiments(r.Context(), t.ID, "", "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return d, impact, false
	}
	for _, experiment := range experiments {
		impact.RuntimeExperiments = append(impact.RuntimeExperiments, experiment.ID)
	}
	packages, err := s.revlabSvc().store.PackageVersions(r.Context(), t.ID, "", "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return d, impact, false
	}
	for _, p := range packages {
		impact.PackageVersions = append(impact.PackageVersions, p.ID)
	}
	links := slices.Clone(d.Entities)
	for _, e := range d.Entities {
		if e.Kind == revlabstore.RuntimeObservationKind {
			var observation runtimeObservation
			raw, _ := e.Attrs["record"].(string)
			if json.Unmarshal([]byte(raw), &observation) != nil || observation.State == "collecting" || observation.State == "reconciliation_required" {
				impact.RuntimeObservations = append(impact.RuntimeObservations, e.ID)
			}
		}
		if e.Kind != revlabRunKind {
			continue
		}
		var rec revlabRunRecord
		data, _ := e.Attrs["record"].(string)
		if json.Unmarshal([]byte(data), &rec) != nil || rec.Run.ID != e.ID || rec.Run.TargetID != t.ID || rec.Key == "" || rec.Run.State == "" {
			writeErr(w, 500, "invalid persisted analysis run")
			return d, impact, false
		}
		run := rec.Run
		if run.TaskID != "" {
			links = append(links, revlabstore.EntityRecord{TargetID: t.ID, Kind: revlabstore.ProjectTaskEntityKind, Name: run.TaskID})
		}
		switch run.State {
		case "completed", "failed", "cancelled":
		default:
			impact.ActiveRuns = append(impact.ActiveRuns, revlabDeleteRun{run.ID, run.State, run.ProjectID, run.Mode, run.LineID})
		}
	}
	idx := s.revlabBuildTaskIndex()
	if !idx.have && (s.revlabSvc().tasks.list != nil || s.m != nil) {
		writeErr(w, 503, "task status unavailable")
		return d, impact, false
	}
	for _, linked := range idx.linked(d.Target, links) {
		// A standalone store has no task manager. Its legacy task IDs are
		// archival references, not evidence of a running task.
		status := "archived"
		if linked.DTO != nil {
			status = revlabTaskDisplayStatus(linked.DTO)
		}
		if status == "" {
			status = "unknown"
		}
		impact.Tasks = append(impact.Tasks, revlabDeleteTask{linked.ID, status})
	}
	impact.CanDelete = impact.blocker() == ""
	return d, impact, true
}

func (d revlabDeleteImpact) blocker() string {
	if len(d.RuntimeExperiments) > 0 {
		return fmt.Sprintf("runtime experiment %s retains execution/audit references; archive it before deleting the target", d.RuntimeExperiments[0])
	}
	if len(d.PackageVersions) > 0 {
		return fmt.Sprintf("package version %s retains installation and backup references", d.PackageVersions[0])
	}
	if len(d.RuntimeObservations) > 0 {
		return fmt.Sprintf("runtime observation %s requires a durable result or reconciliation before deletion", d.RuntimeObservations[0])
	}
	for _, task := range d.Tasks {
		switch task.Status {
		case "completed", "failed", "error", "stopped", "canceled", "cancelled", "aborted", "finished", "succeeded", "done", "archived":
		default:
			return fmt.Sprintf("stop or finish task #%s (%s) before deleting this target", task.ID, task.Status)
		}
	}
	if len(d.ActiveRuns) > 0 {
		run := d.ActiveRuns[0]
		return fmt.Sprintf("cancel or finish analysis run %s (%s) before deleting this target", run.ID, run.State)
	}
	return ""
}

func (d revlabDeleteImpact) conflict(r *http.Request) string {
	if reason := d.blocker(); reason != "" {
		return reason
	}
	q := r.URL.Query()
	if d.RequiresDetachConfirmation && !queryTruthy(q.Get("force")) {
		return "target is still referenced by business projects; confirm detachment before deleting"
	}
	// Older API clients may still send force alone. The dialog pins consent
	// to the exact project set displayed, including across concurrent attaches.
	if ids, ok := q["detach_project"]; ok {
		slices.Sort(ids)
		current := make([]string, 0, len(d.Projects))
		for _, p := range d.Projects {
			current = append(current, p.ID)
		}
		slices.Sort(current)
		if !slices.Equal(ids, current) {
			return "business project references changed; refresh and confirm again"
		}
	}
	return ""
}
