package server

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

type revlabAnalysisScope struct {
	ProjectID string `json:"project_id"`
	Mode      string `json:"analysis_mode"`
	LineID    string `json:"research_line_id"`
}

type revlabAnalysisCounts struct {
	Reviewed   int `json:"reviewed"`
	Unreviewed int `json:"unreviewed"`
	Hypotheses int `json:"hypotheses"`
	Conflicts  int `json:"conflicts"`
	Todos      int `json:"todos"`
}

type revlabAnalysisConclusion struct {
	ID           string     `json:"id"`
	Title        string     `json:"title"`
	Body         string     `json:"body"`
	LedgerStatus string     `json:"ledger_status"`
	NodeIDs      []string   `json:"node_ids"`
	UpdatedAt    *time.Time `json:"updated_at"`
}

type revlabAnalysisTask struct {
	ID           string     `json:"id"`
	Mode         string     `json:"analysis_mode"`
	LineID       string     `json:"research_line_id"`
	Name         string     `json:"name"`
	Status       string     `json:"status"`
	UpdatedAt    *time.Time `json:"updated_at"`
	LastResultAt *time.Time `json:"last_result_at"`
	Blocker      string     `json:"blocker"`
}

type revlabPendingCheck struct {
	ID     string `json:"id"`
	LineID string `json:"line_id"`
	Title  string `json:"title"`
}

type revlabAnalysisSummaryDTO struct {
	TargetID       string                     `json:"target_id"`
	ProjectID      string                     `json:"project_id"`
	Mode           string                     `json:"mode"`
	LineID         string                     `json:"line_id"`
	Question       string                     `json:"question"`
	State          string                     `json:"state"`
	LastActivityAt *time.Time                 `json:"last_activity_at"`
	LastResultAt   *time.Time                 `json:"last_result_at"`
	Counts         revlabAnalysisCounts       `json:"counts"`
	Conclusions    []revlabAnalysisConclusion `json:"conclusions"`
	Tasks          []revlabAnalysisTask       `json:"tasks"`
	PendingChecks  []revlabPendingCheck       `json:"pending_checks"`
	ScopeNodeIDs   []string                   `json:"scope_node_ids"`
	Warnings       []string                   `json:"warnings"`
}

func (scope *revlabAnalysisScope) validate(w http.ResponseWriter, r *http.Request, s *Server, targetID string) bool {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["project_id"]) > 1 || len(q["mode"]) > 1 || len(q["line_id"]) > 1 {
		writeErr(w, http.StatusBadRequest, "invalid or ambiguous analysis scope")
		return false
	}
	scope.ProjectID = strings.TrimSpace(scope.ProjectID)
	if q.Has("project_id") {
		project := strings.TrimSpace(q.Get("project_id"))
		if scope.ProjectID != "" && scope.ProjectID != project {
			writeErr(w, http.StatusBadRequest, "conflicting project_id")
			return false
		}
		scope.ProjectID = project
	}
	scope.Mode = firstNonEmpty(strings.TrimSpace(scope.Mode), "full")
	scope.LineID = strings.TrimSpace(scope.LineID)
	if scope.Mode != "full" && scope.Mode != "feature" {
		writeErr(w, http.StatusBadRequest, "mode must be full or feature")
		return false
	}
	if (scope.Mode == "feature") != (scope.LineID != "") {
		writeErr(w, http.StatusBadRequest, "a research line is required for feature only")
		return false
	}
	return s.revlabRequireProjectTargetBinding(w, r, scope.ProjectID, targetID)
}

func (s *Server) revlabAnalysisLine(w http.ResponseWriter, r *http.Request, targetID string, scope revlabAnalysisScope) (revlabstore.ResearchLineRecord, bool) {
	line, found, err := s.revlabSvc().store.GetResearchLineByScope(r.Context(), targetID, scope.ProjectID, scope.LineID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return line, false
	}
	if !found || line.TargetID != targetID || line.ProjectID != scope.ProjectID || line.ID != scope.LineID {
		writeErr(w, http.StatusNotFound, "research line not found")
		return line, false
	}
	return line, true
}

func (scope revlabAnalysisScope) deliveryRequirements() string {
	text := "全样本：按研究线汇总已覆盖和未覆盖范围，单个检查点不能代表全样本完成。"
	if scope.Mode == "feature" {
		text = fmt.Sprintf("功能研究：只回答 goal 指定的问题，结果限定于研究线 line_id=%q，不得混入其他研究线。", scope.LineID)
	}
	return fmt.Sprintf("\n\n[阶段交付与验收] analysis_mode=%s project_id=%q\n%s\n每阶段分别列出已证实实现、当前范围引用及复核状态、尚缺证据、当前阻塞。无证据时明确写未知，不以文本命中或节点数代替结论。没有新增证据时停止重复调用相同工具，交付阶段结果。", scope.Mode, scope.ProjectID, text)
}

func (s *Server) revlabAnalysisSummary(w http.ResponseWriter, r *http.Request) {
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	scope := revlabAnalysisScope{Mode: q.Get("mode"), LineID: q.Get("line_id")}
	if !scope.validate(w, r, s, target.ID) {
		return
	}
	ctx := r.Context()
	ws, err := s.revlabBuildResearchWorkspaceScoped(ctx, target.ID, scope.ProjectID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	out := revlabAnalysisSummaryDTO{
		TargetID: target.ID, ProjectID: scope.ProjectID, Mode: scope.Mode, LineID: scope.LineID,
		Question: ws.ResearchGoal, Conclusions: []revlabAnalysisConclusion{}, Tasks: []revlabAnalysisTask{},
		ScopeNodeIDs: []string{}, Warnings: []string{},
		PendingChecks: []revlabPendingCheck{},
	}
	lines := make([]revlabResearchLineDTO, 0, len(ws.Lines))
	var graph *callgraph.Graph
	for _, line := range ws.Lines {
		if line.TargetID != target.ID || line.ProjectID != scope.ProjectID || (scope.Mode == "feature" && line.ID != scope.LineID) {
			continue
		}
		lines = append(lines, line)
		if graph == nil && len(line.Entries) != 0 {
			graph, err = s.revlabLoadCallGraph(ctx, target.ID)
			if err != nil {
				writeRevlabAPIErr(w, err)
				return
			}
		}
	}
	if scope.Mode == "feature" {
		if len(lines) != 1 {
			writeErr(w, http.StatusNotFound, "research line not found")
			return
		}
		out.Question = firstNonEmpty(lines[0].Title, lines[0].Summary)
	}
	links, err := s.revlabSvc().store.ListEntities(ctx, target.ID, revlabstore.ProjectTaskEntityKind)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	results := out.collectEntries(lines, graph)
	out.collectTasks(s.revlabTasks(), target.TaskID, links, results)
	out.resolveState()
	writeJSON(w, http.StatusOK, out)
}

func revlabLatestTime(prev *time.Time, t time.Time) *time.Time {
	if t.IsZero() || (prev != nil && !t.After(*prev)) {
		return prev
	}
	t = t.UTC()
	return &t
}

// Only explicit references in the selected ledger can establish scope. Never
// search titles, free-form sources or the graph for similar-looking text.
func revlabAnalysisNodes(g *callgraph.Graph, e revlabstore.ResearchEntryRecord) []string {
	refs := []string{e.NodeID, revlabMetaString(e.Meta, "node_id"), revlabMetaString(e.Meta, "target_node_id")}
	refs = append(refs, e.EvidenceRefs...)
	refs = append(refs, e.SupportingRefs...)
	ids := []string{}
	seen := map[string]bool{}
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		n, ok := g.Node(callgraph.NormalizeNodeID(ref))
		if !ok && strings.HasPrefix(ref, "node:") {
			n, ok = g.Node(callgraph.NormalizeNodeID(strings.TrimPrefix(ref, "node:")))
		}
		if ok && !seen[n.ID] {
			ids = append(ids, n.ID)
			seen[n.ID] = true
		}
	}
	sort.Strings(ids)
	return ids
}

func (out *revlabAnalysisSummaryDTO) collectEntries(lines []revlabResearchLineDTO, graph *callgraph.Graph) map[string]*time.Time {
	results := map[string]*time.Time{}
	nodes := map[string]bool{}
	covered := 0
	missingRefs := false
	for _, line := range lines {
		out.LastActivityAt = revlabLatestTime(out.LastActivityAt, line.UpdatedAt)
		fact := false
		for _, e := range line.Entries {
			if e.TargetID != out.TargetID || e.LineID != line.ID || (e.ApplicableTargetID != "" && e.ApplicableTargetID != out.TargetID) {
				continue
			}
			out.LastActivityAt = revlabLatestTime(out.LastActivityAt, e.UpdatedAt)
			if strings.TrimSpace(e.Title) == "" && strings.TrimSpace(e.Body) == "" {
				continue
			}
			status := revlabstore.DeriveLedgerStatus(e)
			ids := revlabAnalysisNodes(graph, e)
			for _, id := range ids {
				nodes[id] = true
			}
			switch {
			case e.Kind == "conflict" || status == revlabstore.LedgerStatusConflicted:
				out.Counts.Conflicts++
			case e.Kind == "hypothesis":
				out.Counts.Hypotheses++
			case e.Kind == "todo":
				out.Counts.Todos++
				out.PendingChecks = append(out.PendingChecks, revlabPendingCheck{
					ID: e.ID, LineID: line.ID, Title: firstNonEmpty(e.Title, e.Body),
				})
				continue
			case e.Kind == "fact" || e.Kind == "checkpoint":
				if len(ids) == 0 || status == revlabstore.LedgerStatusStale {
					out.Counts.Unreviewed++
					missingRefs = true
					break
				}
				if status == revlabstore.LedgerStatusReviewed {
					out.Counts.Reviewed++
					fact = fact || e.Kind == "fact"
				} else {
					out.Counts.Unreviewed++
				}
				out.Conclusions = append(out.Conclusions, revlabAnalysisConclusion{
					ID: e.ID, Title: e.Title, Body: e.Body, LedgerStatus: status, NodeIDs: ids, UpdatedAt: revlabLatestTime(nil, e.UpdatedAt),
				})
			default:
				out.Counts.Unreviewed++
			}
			out.LastResultAt = revlabLatestTime(out.LastResultAt, e.UpdatedAt)
			if e.TaskID > 0 {
				id := strconv.FormatInt(e.TaskID, 10)
				results[id] = revlabLatestTime(results[id], e.UpdatedAt)
			}
		}
		if fact {
			covered++
		}
	}
	if missingRefs {
		out.Warnings = append(out.Warnings, "missing_or_stale_references")
	}
	for id := range nodes {
		out.ScopeNodeIDs = append(out.ScopeNodeIDs, id)
	}
	sort.Strings(out.ScopeNodeIDs)
	c := out.Counts
	out.State = "not_started"
	if c != (revlabAnalysisCounts{}) {
		out.State = "partial"
		if c.Todos > 0 && c.Reviewed+c.Unreviewed+c.Hypotheses+c.Conflicts == 0 {
			out.State = "unknown"
		}
		if covered == len(lines) && c.Unreviewed+c.Hypotheses+c.Conflicts+c.Todos == 0 && (out.Mode == "feature" || c.Reviewed > 1) {
			out.State = "reviewed"
		}
	}
	return results
}

// Task descriptions and client-editable entry.task_id alone do not confer
// access to a task. Require a matching stored target association as well.
func (out *revlabAnalysisSummaryDTO) scopedTaskLinks(original int64, links []revlabstore.EntityRecord) map[string]revlabAnalysisTask {
	ids := map[string]revlabAnalysisTask{}
	if original > 0 && out.ProjectID == "" && out.Mode == "full" {
		id := strconv.FormatInt(original, 10)
		ids[id] = revlabAnalysisTask{ID: id, Status: "unknown", Mode: "unknown"}
	}
	for _, link := range links {
		if link.TargetID != out.TargetID || link.Kind != revlabstore.ProjectTaskEntityKind || link.Name == "" {
			continue
		}
		project, _ := link.Attrs["project_id"].(string)
		line, _ := link.Attrs["research_line_id"].(string)
		if project != out.ProjectID || (out.Mode == "feature" && line != out.LineID) {
			delete(ids, link.Name)
			continue
		}
		mode, _ := link.Attrs["analysis_mode"].(string)
		if (mode != "feature" || line == "") && (mode != "full" || line != "") {
			mode = "unknown"
		}
		ids[link.Name] = revlabAnalysisTask{ID: link.Name, Status: "unknown", Mode: mode, LineID: line}
	}
	return ids
}

func (out *revlabAnalysisSummaryDTO) collectTasks(backend revlabTaskBackend, original int64, links []revlabstore.EntityRecord, results map[string]*time.Time) {
	ids := out.scopedTaskLinks(original, links)
	if len(ids) == 0 {
		return
	}
	list, available := backend.list()
	if available {
		for _, d := range list {
			t, ok := ids[d.ID]
			if !ok {
				continue
			}
			delete(ids, d.ID)
			t.Name, t.Status, t.LastResultAt = d.Name, firstNonEmpty(revlabTaskDisplayStatus(&d), "unknown"), results[d.ID]
			if d.Planning != nil && (t.Status == "failed" || t.Status == "paused" || t.Status == "blocked") {
				t.Blocker = strings.TrimSpace(d.Planning.Reason)
			}
			t.UpdatedAt = t.LastResultAt
			if ts := max(d.LastActivity, d.CompletedUnix); ts > 0 {
				t.UpdatedAt = revlabLatestTime(t.UpdatedAt, time.Unix(ts, 0))
				out.LastActivityAt = revlabLatestTime(out.LastActivityAt, *t.UpdatedAt)
			}
			out.Tasks = append(out.Tasks, t)
		}
	}
	if len(ids) > 0 {
		out.Warnings = append(out.Warnings, "task_status_unavailable")
	}
	for id, task := range ids {
		task.LastResultAt = results[id]
		out.Tasks = append(out.Tasks, task)
	}
	sort.Slice(out.Tasks, func(i, j int) bool {
		a, b := out.Tasks[i], out.Tasks[j]
		if a.UpdatedAt != nil && b.UpdatedAt != nil && !a.UpdatedAt.Equal(*b.UpdatedAt) {
			return a.UpdatedAt.After(*b.UpdatedAt)
		}
		if (a.UpdatedAt == nil) != (b.UpdatedAt == nil) {
			return a.UpdatedAt != nil
		}
		return len(a.ID) > len(b.ID) || (len(a.ID) == len(b.ID) && a.ID > b.ID)
	})
}

func (out *revlabAnalysisSummaryDTO) resolveState() {
	if len(out.Tasks) == 0 {
		return
	}
	status := out.Tasks[0].Status
	for _, task := range out.Tasks[1:] {
		if revlabTaskDisplayRank(task.Status) < revlabTaskDisplayRank(status) {
			status = task.Status
		}
	}
	switch status {
	case "running", "paused", "blocked", "failed":
		out.State = status
	case "queued", "created":
		// Previously reviewed evidence does not certify pending work.
		if out.State == "not_started" || out.State == "reviewed" {
			out.State = "unknown"
		}
	case "done", "completed":
		if out.State == "not_started" {
			out.State = "unknown"
		}
	default:
		out.State = "unknown"
	}
}
