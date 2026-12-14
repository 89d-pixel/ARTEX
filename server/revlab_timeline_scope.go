package server

import (
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	"net/http"
)

// Filter at delivery, after the global cursor and gap checks. Events from a
// different run advance the scan but never reach a scoped consumer.
func (s *Server) timelineScope(w http.ResponseWriter, r *http.Request, target string) (func(revlabstore.TimelineEvent) bool, bool) {
	q := r.URL.Query()
	if !q.Has("project_id") && !q.Has("run_id") {
		return nil, true
	}
	project, run := q.Get("project_id"), q.Get("run_id")
	if len(q["project_id"]) != 1 || len(q["run_id"]) > 1 || !runtimeScopeText(project, true) || !runtimeScopeText(run, q.Has("run_id")) {
		writeErr(w, 400, "invalid timeline scope")
		return nil, false
	}
	if !s.revlabRequireProjectTargetBinding(w, r, project, target) {
		return nil, false
	}
	if run != "" {
		if _, err := s.resolveRuntimeScope(r.Context(), target, RuntimeScopeInput{ProjectID: project, RunID: run}, RuntimeScopeRead); err != nil {
			writeRevlabAPIErr(w, err)
			return nil, false
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	return func(ev revlabstore.TimelineEvent) bool {
		return ev.TargetID == target && ev.Payload["project_id"] == project && (run == "" || ev.Payload["run_id"] == run)
	}, true
}
