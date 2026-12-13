package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabMaxResearchBodyBytes   = 256 << 10 // 256 KiB per line/entry/goal request
	revlabMaxResearchImportBytes = 2 << 20   // 2 MiB per Studio snapshot import
	revlabMaxResearchGoalBytes   = 8 << 10
	revlabMaxResearchTitleBytes  = 256
	revlabMaxResearchTextBytes   = 64 << 10
	revlabMaxResearchSourceBytes = 16 << 10
	revlabMaxImportLines         = 100
	revlabMaxImportEntries       = 2000
)

var (
	revlabValidResearchKinds = map[string]bool{
		"fact":       true,
		"hypothesis": true,
		"conflict":   true,
		"todo":       true,
		"checkpoint": true,
	}
	revlabValidResearchStatuses = map[string]bool{
		"active":   true,
		"archived": true,
		"merged":   true,
	}
)

func revlabIsValidResearchKind(kind string) bool {
	if revlabValidResearchKinds[kind] {
		return true
	}
	return revlabCustomSlugRe.MatchString(kind)
}

type revlabResearchLineDTO struct {
	ID        string                            `json:"id"`
	TargetID  string                            `json:"target_id"`
	ProjectID string                            `json:"project_id,omitempty"`
	Title     string                            `json:"title"`
	Summary   string                            `json:"summary,omitempty"`
	Status    string                            `json:"status"`
	CreatedAt time.Time                         `json:"created_at"`
	UpdatedAt time.Time                         `json:"updated_at"`
	Entries   []revlabstore.ResearchEntryRecord `json:"entries"`
}

type revlabResearchWorkspaceDTO struct {
	TargetID     string                  `json:"target_id"`
	ResearchGoal string                  `json:"research_goal"`
	Lines        []revlabResearchLineDTO `json:"lines"`
}

func revlabNewResearchID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().UnixMilli(), hex.EncodeToString(b[:]))
}

func revlabResearchProjectID(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get("project_id"))
}

// revlabVerifyProjectTargetBinding ensures that whenever a non-empty business
// project_id is provided, targetID is actually attached to that project in
// revlab_project_objects.
func revlabVerifyProjectTargetBinding(ctx context.Context, st *revlabstore.Store, projectID, targetID string) error {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil
	}
	if !revlabToolProjectID.MatchString(projectID) {
		return revlabErrf(http.StatusBadRequest, "invalid project_id %q", projectID)
	}
	objs, err := st.ListProjectObjects(ctx, projectID)
	if err != nil {
		return err
	}
	for _, obj := range objs {
		if obj.TargetID == targetID {
			return nil
		}
	}
	return revlabErrf(http.StatusForbidden, "target %q is not bound to business project %q", targetID, projectID)
}

func (s *Server) revlabRequireProjectTargetBinding(w http.ResponseWriter, r *http.Request, projectID, targetID string) bool {
	if strings.TrimSpace(projectID) == "" {
		return true
	}
	st, err := s.revlabStore()
	if err != nil {
		writeRevlabAPIErr(w, err)
		return false
	}
	if err := revlabVerifyProjectTargetBinding(r.Context(), st, projectID, targetID); err != nil {
		writeRevlabAPIErr(w, err)
		return false
	}
	return true
}

// Scope both the source and destination of edits, not just the workspace view.
func (s *Server) revlabResearchLineForEdit(w http.ResponseWriter, r *http.Request, targetID, lineID string) (revlabstore.ResearchLineRecord, bool) {
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, targetID) {
		return revlabstore.ResearchLineRecord{}, false
	}
	line, found, err := s.revlabSvc().store.GetResearchLineByScope(r.Context(), targetID, projectID, lineID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return revlabstore.ResearchLineRecord{}, false
	}
	if !found || line.ProjectID != projectID {
		writeErr(w, http.StatusNotFound, "research line not found")
		return revlabstore.ResearchLineRecord{}, false
	}
	return line, true
}

func (s *Server) revlabBuildResearchWorkspaceScoped(ctx context.Context, targetID, projectID string) (revlabResearchWorkspaceDTO, error) {
	svc := s.revlabSvc()
	meta, err := s.revlabProjectMeta(ctx, targetID)
	if err != nil {
		return revlabResearchWorkspaceDTO{}, err
	}
	var targetMeta map[string]any
	if t, ok, err := svc.store.GetTargetByID(ctx, targetID); err == nil && ok {
		targetMeta = t.Meta
	}
	goal := revlabReadResearchGoal(meta, targetMeta, projectID)
	lines, err := svc.store.ListResearchLinesByScope(ctx, targetID, projectID)
	if err != nil {
		return revlabResearchWorkspaceDTO{}, err
	}
	entries, err := svc.store.ListResearchEntriesByScope(ctx, targetID, projectID)
	if err != nil {
		return revlabResearchWorkspaceDTO{}, err
	}
	entriesByLine := make(map[string][]revlabstore.ResearchEntryRecord, len(lines))
	for _, e := range entries {
		entriesByLine[e.LineID] = append(entriesByLine[e.LineID], e)
	}
	outLines := make([]revlabResearchLineDTO, 0, len(lines))
	for _, l := range lines {
		list := entriesByLine[l.ID]
		if list == nil {
			list = []revlabstore.ResearchEntryRecord{}
		}
		outLines = append(outLines, revlabResearchLineDTO{
			ID:        l.ID,
			TargetID:  l.TargetID,
			ProjectID: l.ProjectID,
			Title:     l.Title,
			Summary:   l.Summary,
			Status:    l.Status,
			CreatedAt: l.CreatedAt,
			UpdatedAt: l.UpdatedAt,
			Entries:   list,
		})
	}
	return revlabResearchWorkspaceDTO{
		TargetID:     targetID,
		ResearchGoal: goal,
		Lines:        outLines,
	}, nil
}

func (s *Server) revlabBuildResearchWorkspace(r *http.Request, targetID string) (revlabResearchWorkspaceDTO, error) {
	return s.revlabBuildResearchWorkspaceScoped(r.Context(), targetID, revlabResearchProjectID(r))
}

// GET /api/revlab/targets/{id}/research
func (s *Server) revlabGetResearch(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	if !s.revlabRequireProjectTargetBinding(w, r, revlabResearchProjectID(r), t.ID) {
		return
	}
	ws, err := s.revlabBuildResearchWorkspace(r, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

// PUT /api/revlab/targets/{id}/research/goal
func (s *Server) revlabUpdateResearchGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}
	var req struct {
		Goal string `json:"goal"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid research goal JSON: "+err.Error())
		return
	}
	goal := revlabCleanText(strings.TrimSpace(req.Goal), revlabMaxResearchGoalBytes)
	if _, err := s.revlabUpdateResearchGoalMeta(r.Context(), t.ID, projectID, goal); err != nil {
		writeErr(w, http.StatusInternalServerError, "update research goal: "+err.Error())
		return
	}
	resp := map[string]any{
		"target_id":     t.ID,
		"research_goal": goal,
	}
	if projectID != "" {
		resp["project_id"] = projectID
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/revlab/targets/{id}/research/lines
func (s *Server) revlabCreateResearchLine(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		ProjectID string `json:"project_id"`
		Title     string `json:"title"`
		Summary   string `json:"summary"`
		Status    string `json:"status"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid research line JSON: "+err.Error())
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if scope := revlabResearchProjectID(r); scope != "" {
		if projectID != "" && projectID != scope {
			writeErr(w, http.StatusBadRequest, "conflicting project_id")
			return
		}
		projectID = scope
	}
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}
	title := revlabCleanText(strings.TrimSpace(req.Title), revlabMaxResearchTitleBytes)
	if title == "" {
		writeErr(w, http.StatusBadRequest, "research line title is required")
		return
	}
	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = "active"
	}
	if !revlabValidResearchStatuses[status] {
		writeErr(w, http.StatusBadRequest, "invalid research line status")
		return
	}
	rec, err := s.revlabSvc().store.UpsertResearchLine(r.Context(), revlabstore.ResearchLineRecord{
		ID:        revlabNewResearchID("rline"),
		TargetID:  t.ID,
		ProjectID: projectID,
		Title:     title,
		Summary:   revlabCleanText(strings.TrimSpace(req.Summary), revlabMaxResearchTextBytes),
		Status:    status,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, revlabResearchLineDTO{
		ID:        rec.ID,
		TargetID:  rec.TargetID,
		ProjectID: rec.ProjectID,
		Title:     rec.Title,
		Summary:   rec.Summary,
		Status:    rec.Status,
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
		Entries:   []revlabstore.ResearchEntryRecord{},
	})
}

// PATCH /api/revlab/targets/{id}/research/lines/{lineId}
func (s *Server) revlabUpdateResearchLine(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	lineID := strings.TrimSpace(r.PathValue("lineId"))
	if lineID == "" {
		writeErr(w, http.StatusBadRequest, "missing lineId")
		return
	}
	var req struct {
		Title   *string `json:"title"`
		Summary *string `json:"summary"`
		Status  *string `json:"status"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid research line patch JSON: "+err.Error())
		return
	}
	existing, found := s.revlabResearchLineForEdit(w, r, t.ID, lineID)
	if !found {
		return
	}
	if req.Title != nil {
		title := revlabCleanText(strings.TrimSpace(*req.Title), revlabMaxResearchTitleBytes)
		if title == "" {
			writeErr(w, http.StatusBadRequest, "research line title cannot be empty")
			return
		}
		existing.Title = title
	}
	if req.Summary != nil {
		existing.Summary = revlabCleanText(strings.TrimSpace(*req.Summary), revlabMaxResearchTextBytes)
	}
	if req.Status != nil {
		status := strings.TrimSpace(*req.Status)
		if !revlabValidResearchStatuses[status] {
			writeErr(w, http.StatusBadRequest, "invalid research line status")
			return
		}
		existing.Status = status
	}
	updated, err := s.revlabSvc().store.UpsertResearchLine(r.Context(), existing)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	scopedEntries, err := s.revlabSvc().store.ListResearchEntriesByScope(r.Context(), t.ID, updated.ProjectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	lineEntries := make([]revlabstore.ResearchEntryRecord, 0)
	for _, e := range scopedEntries {
		if e.LineID == updated.ID {
			lineEntries = append(lineEntries, e)
		}
	}
	writeJSON(w, http.StatusOK, revlabResearchLineDTO{
		ID:        updated.ID,
		TargetID:  updated.TargetID,
		ProjectID: updated.ProjectID,
		Title:     updated.Title,
		Summary:   updated.Summary,
		Status:    updated.Status,
		CreatedAt: updated.CreatedAt,
		UpdatedAt: updated.UpdatedAt,
		Entries:   lineEntries,
	})
}

// DELETE /api/revlab/targets/{id}/research/lines/{lineId}
func (s *Server) revlabDeleteResearchLine(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	lineID := strings.TrimSpace(r.PathValue("lineId"))
	if lineID == "" {
		writeErr(w, http.StatusBadRequest, "missing lineId")
		return
	}
	line, found := s.revlabResearchLineForEdit(w, r, t.ID, lineID)
	if !found {
		return
	}
	deleted, err := s.revlabSvc().store.DeleteResearchLineByScope(r.Context(), t.ID, line.ProjectID, lineID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "research line not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": lineID})
}

// POST /api/revlab/targets/{id}/research/lines/{lineId}/entries
func (s *Server) revlabCreateResearchEntry(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	lineID := strings.TrimSpace(r.PathValue("lineId"))
	if lineID == "" {
		writeErr(w, http.StatusBadRequest, "missing lineId")
		return
	}
	line, found := s.revlabResearchLineForEdit(w, r, t.ID, lineID)
	if !found {
		return
	}

	var req struct {
		Kind   string `json:"kind"`
		Title  string `json:"title"`
		Body   string `json:"body"`
		Source string `json:"source"`
		TaskID int64  `json:"task_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid research entry JSON: "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = "fact"
	}
	if !revlabIsValidResearchKind(kind) {
		writeErr(w, http.StatusBadRequest, "invalid research entry kind")
		return
	}
	title := revlabCleanText(strings.TrimSpace(req.Title), revlabMaxResearchTitleBytes)
	body := revlabCleanText(strings.TrimSpace(req.Body), revlabMaxResearchTextBytes)
	source := revlabCleanText(strings.TrimSpace(req.Source), revlabMaxResearchSourceBytes)
	if title == "" && body == "" {
		writeErr(w, http.StatusBadRequest, "entry title or body is required")
		return
	}
	if req.TaskID < 0 {
		writeErr(w, http.StatusBadRequest, "task_id must be non-negative")
		return
	}

	rec, err := s.revlabSvc().store.UpsertResearchEntryByScope(r.Context(), line.ProjectID, revlabstore.ResearchEntryRecord{
		ID:       revlabNewResearchID("rent"),
		TargetID: t.ID,
		LineID:   lineID,
		Kind:     kind,
		Title:    title,
		Body:     body,
		Source:   source,
		TaskID:   req.TaskID,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

// PATCH /api/revlab/targets/{id}/research/entries/{entryId}
func (s *Server) revlabUpdateResearchEntry(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	entryID := strings.TrimSpace(r.PathValue("entryId"))
	if entryID == "" {
		writeErr(w, http.StatusBadRequest, "missing entryId")
		return
	}
	var req struct {
		LineID *string `json:"line_id"`
		Kind   *string `json:"kind"`
		Title  *string `json:"title"`
		Body   *string `json:"body"`
		Source *string `json:"source"`
		TaskID *int64  `json:"task_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid research entry patch JSON: "+err.Error())
		return
	}

	existing, found, err := s.revlabSvc().store.GetResearchEntry(r.Context(), t.ID, entryID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "research entry not found")
		return
	}
	source, found := s.revlabResearchLineForEdit(w, r, t.ID, existing.LineID)
	if !found {
		return
	}
	if req.LineID != nil {
		targetLine := strings.TrimSpace(*req.LineID)
		if dest, lineFound, err := s.revlabSvc().store.GetResearchLine(r.Context(), t.ID, targetLine); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		} else if !lineFound || dest.ProjectID != source.ProjectID {
			writeErr(w, http.StatusBadRequest, "destination research line not found")
			return
		}
		existing.LineID = targetLine
	}
	if req.Kind != nil {
		kind := strings.ToLower(strings.TrimSpace(*req.Kind))
		if !revlabIsValidResearchKind(kind) {
			writeErr(w, http.StatusBadRequest, "invalid research entry kind")
			return
		}
		existing.Kind = kind
	}
	if req.Title != nil {
		existing.Title = revlabCleanText(strings.TrimSpace(*req.Title), revlabMaxResearchTitleBytes)
	}
	if req.Body != nil {
		existing.Body = revlabCleanText(strings.TrimSpace(*req.Body), revlabMaxResearchTextBytes)
	}
	if req.Source != nil {
		existing.Source = revlabCleanText(strings.TrimSpace(*req.Source), revlabMaxResearchSourceBytes)
	}
	if req.TaskID != nil {
		if *req.TaskID < 0 {
			writeErr(w, http.StatusBadRequest, "task_id must be non-negative")
			return
		}
		existing.TaskID = *req.TaskID
	}
	if existing.Title == "" && existing.Body == "" {
		writeErr(w, http.StatusBadRequest, "entry title or body is required")
		return
	}

	updated, err := s.revlabSvc().store.UpsertResearchEntryByScope(r.Context(), source.ProjectID, existing)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// DELETE /api/revlab/targets/{id}/research/entries/{entryId}
func (s *Server) revlabDeleteResearchEntry(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	entryID := strings.TrimSpace(r.PathValue("entryId"))
	if entryID == "" {
		writeErr(w, http.StatusBadRequest, "missing entryId")
		return
	}
	entry, found, err := s.revlabSvc().store.GetResearchEntry(r.Context(), t.ID, entryID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "research entry not found")
		return
	}
	line, found := s.revlabResearchLineForEdit(w, r, t.ID, entry.LineID)
	if !found {
		return
	}
	deleted, err := s.revlabSvc().store.DeleteResearchEntryByScope(r.Context(), t.ID, line.ProjectID, entryID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "research entry not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": entryID})
}

// POST /api/revlab/targets/{id}/research/import
// Imports research lines & entries from a Studio JSON snapshot (version 1) or
// a direct { lines: [...] } payload into the project's server-persisted research
// workspace without overwriting existing lines.
func (s *Server) revlabImportResearch(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	type importEntry struct {
		Kind      string `json:"kind"`
		Title     string `json:"title"`
		Body      string `json:"body"`
		Source    string `json:"source"`
		CreatedAt string `json:"createdAt"`
	}
	type importLine struct {
		Title   string        `json:"title"`
		Summary string        `json:"summary"`
		Entries []importEntry `json:"entries"`
	}
	var payload struct {
		Version   int    `json:"version"`
		ProjectID string `json:"project_id"`
		Project   *struct {
			Title string       `json:"title"`
			Lines []importLine `json:"lines"`
		} `json:"project"`
		Lines []importLine `json:"lines"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchImportBytes))
	if err := dec.Decode(&payload); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid research import JSON: "+err.Error())
		return
	}
	// Query project_id is authoritative for imports so a stray project_id inside
	// an exported snapshot never silently imports into a business project when
	// the caller is importing into (and reloading) the unscoped workspace.
	projectID := revlabResearchProjectID(r)
	if bodyProjectID := strings.TrimSpace(payload.ProjectID); projectID != "" && bodyProjectID != "" && bodyProjectID != projectID {
		writeErr(w, http.StatusBadRequest, "conflicting project_id")
		return
	}
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}
	lines := payload.Lines
	if payload.Project != nil && len(payload.Project.Lines) > 0 {
		lines = payload.Project.Lines
	}
	if len(lines) == 0 {
		writeErr(w, http.StatusBadRequest, "no research lines found in import payload")
		return
	}
	if len(lines) > revlabMaxImportLines {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("too many research lines (max %d)", revlabMaxImportLines))
		return
	}

	totalEntries := 0
	for _, l := range lines {
		totalEntries += len(l.Entries)
	}
	if totalEntries > revlabMaxImportEntries {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("too many research entries (max %d)", revlabMaxImportEntries))
		return
	}

	svc := s.revlabSvc()
	importedLines := 0
	importedEntries := 0
	for idx, l := range lines {
		title := revlabCleanText(strings.TrimSpace(l.Title), revlabMaxResearchTitleBytes)
		if title == "" {
			title = fmt.Sprintf("导入研究线 %d", idx+1)
		}
		lineRec, err := svc.store.UpsertResearchLine(r.Context(), revlabstore.ResearchLineRecord{
			ID:        revlabNewResearchID("rline"),
			TargetID:  t.ID,
			ProjectID: projectID,
			Title:     title,
			Summary:   revlabCleanText(strings.TrimSpace(l.Summary), revlabMaxResearchTextBytes),
			Status:    "active",
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		importedLines++

		for _, e := range l.Entries {
			kind := strings.ToLower(strings.TrimSpace(e.Kind))
			if !revlabIsValidResearchKind(kind) {
				kind = "fact"
			}
			eTitle := revlabCleanText(strings.TrimSpace(e.Title), revlabMaxResearchTitleBytes)
			eBody := revlabCleanText(strings.TrimSpace(e.Body), revlabMaxResearchTextBytes)
			eSource := revlabCleanText(strings.TrimSpace(e.Source), revlabMaxResearchSourceBytes)
			if eTitle == "" && eBody == "" {
				continue
			}
			var created time.Time
			if ts := strings.TrimSpace(e.CreatedAt); ts != "" {
				if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
					created = parsed.UTC()
				}
			}
			if _, err := svc.store.UpsertResearchEntryByScope(r.Context(), projectID, revlabstore.ResearchEntryRecord{
				ID:        revlabNewResearchID("rent"),
				TargetID:  t.ID,
				LineID:    lineRec.ID,
				Kind:      kind,
				Title:     eTitle,
				Body:      eBody,
				Source:    eSource,
				CreatedAt: created,
			}); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			importedEntries++
		}
	}

	ws, err := s.revlabBuildResearchWorkspaceScoped(r.Context(), t.ID, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"imported_lines":   importedLines,
		"imported_entries": importedEntries,
		"workspace":        ws,
	})
}
