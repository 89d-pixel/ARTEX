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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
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

// revlabSanitizeClientEntryMeta removes server-owned audit and ledger fields
// so external callers can never inject fabricated revisions, review stamps,
// or internal persistence metadata.
func revlabSanitizeClientEntryMeta(in map[string]any) map[string]any {
	cleaned := revlabCleanMetaMap(in)
	if len(cleaned) == 0 {
		return nil
	}
	for k := range cleaned {
		key := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(key, "inherited_") || strings.HasPrefix(key, "inheritance_") {
			delete(cleaned, k)
			continue
		}
		switch key {
		case "revisions", "reviewed_by", "reviewed_at", "verified",
			"target_node_id", "needs_review", "match_reasons",
			"_version", "_supporting_refs", "_contradicting_refs", "_node_id", "_evidence_refs":
			delete(cleaned, k)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	return cleaned
}

func revlabMetaHasVerifiedTrue(m map[string]any) bool {
	if len(m) == 0 {
		return false
	}
	for k, v := range m {
		if strings.EqualFold(strings.TrimSpace(k), "verified") {
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
	}
	return false
}

// revlabResolveCreateLedgerStatus enforces the P0-02 trust boundary for
// ordinary research entry creation (HTTP POST and AI tool):
//   - Rejects "reviewed" (and "stale"/"conflicted") and verified=true.
//   - Allows only "draft", or "evidenced" when evidence (source / evidence_refs / supporting_refs) is present.
func revlabResolveCreateLedgerStatus(requested string, verified *bool, rawMeta map[string]any, source string, supportingRefs, evidenceRefs []string) (string, error) {
	if (verified != nil && *verified) || revlabMetaHasVerifiedTrue(rawMeta) {
		return "", revlabErrf(http.StatusBadRequest, "ordinary entry creation cannot set verified=true; use the review endpoint")
	}
	hasEvidence := strings.TrimSpace(source) != "" || len(supportingRefs) > 0 || len(evidenceRefs) > 0
	st := strings.ToLower(strings.TrimSpace(requested))
	switch st {
	case "":
		if hasEvidence {
			return revlabstore.LedgerStatusEvidenced, nil
		}
		return revlabstore.LedgerStatusDraft, nil
	case revlabstore.LedgerStatusDraft:
		return revlabstore.LedgerStatusDraft, nil
	case revlabstore.LedgerStatusEvidenced:
		if !hasEvidence {
			return "", revlabErrf(http.StatusBadRequest, "ledger_status=evidenced requires source, supporting_refs, or evidence_refs")
		}
		return revlabstore.LedgerStatusEvidenced, nil
	case revlabstore.LedgerStatusReviewed:
		return "", revlabErrf(http.StatusBadRequest, "ordinary entry creation cannot set ledger_status=reviewed; use PATCH .../review")
	case revlabstore.LedgerStatusConflicted, revlabstore.LedgerStatusStale:
		return "", revlabErrf(http.StatusBadRequest, "ordinary entry creation only allows draft or evidenced (use PATCH .../review for %s)", st)
	default:
		return "", revlabErrf(http.StatusBadRequest, "invalid ledger_status (allowed on creation: draft, evidenced)")
	}
}

// Only omission of every precondition permits a legacy unconditional write.
func revlabParseExpectedVersion(expected, legacy json.RawMessage, ifMatch []string) (int, error) {
	var version int
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{{"expected_version", expected}, {"version", legacy}} {
		if field.raw == nil {
			continue
		}
		var n int
		if json.Unmarshal(field.raw, &n) != nil || n <= 0 {
			return 0, fmt.Errorf("%s must be a positive integer", field.name)
		}
		if version != 0 && version != n {
			return 0, errors.New("conflicting version preconditions")
		}
		version = n
	}
	if len(ifMatch) != 0 {
		raw := strings.TrimSpace(ifMatch[0])
		if strings.HasPrefix(raw, `W/"`) {
			raw = raw[2:]
		}
		if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
			raw = raw[1 : len(raw)-1]
		}
		n, err := strconv.ParseUint(raw, 10, strconv.IntSize-1)
		if len(ifMatch) != 1 || err != nil || n == 0 {
			return 0, errors.New("If-Match must specify one positive version")
		}
		if version != 0 && version != int(n) {
			return 0, errors.New("conflicting version preconditions")
		}
		version = int(n)
	}
	return version, nil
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
		Kind               string         `json:"kind"`
		Title              string         `json:"title"`
		Body               string         `json:"body"`
		Source             string         `json:"source"`
		TaskID             int64          `json:"task_id"`
		LedgerStatus       string         `json:"ledger_status"`
		Verified           *bool          `json:"verified"`
		ReviewedBy         string         `json:"reviewed_by"`
		ReviewedAt         any            `json:"reviewed_at"`
		SupportingRefs     []string       `json:"supporting_refs"`
		ContradictingRefs  []string       `json:"contradicting_refs"`
		ApplicableTargetID string         `json:"applicable_target_id"`
		NodeID             string         `json:"node_id"`
		EvidenceRefs       []string       `json:"evidence_refs"`
		Meta               map[string]any `json:"meta"`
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
	supportingRefs := revlabCleanStringSlice(req.SupportingRefs, 128, 512)
	contradictingRefs := revlabCleanStringSlice(req.ContradictingRefs, 128, 512)
	evidenceRefs := revlabCleanStringSlice(req.EvidenceRefs, 128, 512)

	ledgerStatus, err := revlabResolveCreateLedgerStatus(req.LedgerStatus, req.Verified, req.Meta, source, supportingRefs, evidenceRefs)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	applicableTarget := strings.TrimSpace(req.ApplicableTargetID)
	if applicableTarget != "" {
		if err := revlabValidateTargetID(applicableTarget); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid applicable_target_id: "+err.Error())
			return
		}
	} else {
		applicableTarget = t.ID
	}

	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		actor = "operator"
	}
	// Strictly strip external revisions, reviewed_by, reviewed_at, verified,
	// and internal keys before server-exclusive initial revision append.
	entryRec := revlabstore.ResearchEntryRecord{
		ID:                 revlabNewResearchID("rent"),
		TargetID:           t.ID,
		LineID:             lineID,
		Kind:               kind,
		Title:              title,
		Body:               body,
		Source:             source,
		TaskID:             req.TaskID,
		LedgerStatus:       ledgerStatus,
		ReviewedBy:         "",
		ReviewedAt:         nil,
		SupportingRefs:     supportingRefs,
		ContradictingRefs:  contradictingRefs,
		ApplicableTargetID: applicableTarget,
		NodeID:             revlabCleanText(strings.TrimSpace(req.NodeID), revlabMaxNodeIDLen),
		EvidenceRefs:       evidenceRefs,
		Meta:               revlabSanitizeClientEntryMeta(req.Meta),
	}
	revlabstore.AppendEntryRevision(&entryRec, revlabstore.ResearchEntryRevision{
		Action:    "created",
		Actor:     actor,
		ToState:   entryRec.LedgerStatus,
		Timestamp: time.Now().UTC(),
	})

	rec, err := s.revlabSvc().store.UpsertResearchEntryByScope(r.Context(), line.ProjectID, entryRec)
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
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}
	var req struct {
		LineID             *string         `json:"line_id"`
		Kind               *string         `json:"kind"`
		Title              *string         `json:"title"`
		Body               *string         `json:"body"`
		Source             *string         `json:"source"`
		TaskID             *int64          `json:"task_id"`
		LedgerStatus       *string         `json:"ledger_status"`
		ExpectedVersion    json.RawMessage `json:"expected_version"`
		Version            json.RawMessage `json:"version"`
		SupportingRefs     *[]string       `json:"supporting_refs"`
		ContradictingRefs  *[]string       `json:"contradicting_refs"`
		ApplicableTargetID *string         `json:"applicable_target_id"`
		NodeID             *string         `json:"node_id"`
		EvidenceRefs       *[]string       `json:"evidence_refs"`
		Meta               map[string]any  `json:"meta"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid research entry patch JSON: "+err.Error())
		return
	}
	if revlabMetaHasVerifiedTrue(req.Meta) {
		writeErr(w, http.StatusBadRequest, "cannot set meta.verified=true directly; use PATCH .../review")
		return
	}
	if req.Kind != nil {
		kind := strings.ToLower(strings.TrimSpace(*req.Kind))
		if !revlabIsValidResearchKind(kind) {
			writeErr(w, http.StatusBadRequest, "invalid research entry kind")
			return
		}
	}
	if req.TaskID != nil && *req.TaskID < 0 {
		writeErr(w, http.StatusBadRequest, "task_id must be non-negative")
		return
	}
	if req.LedgerStatus != nil {
		st := strings.ToLower(strings.TrimSpace(*req.LedgerStatus))
		if !revlabstore.ValidLedgerStatus(st) {
			writeErr(w, http.StatusBadRequest, "invalid ledger_status (allowed: draft, evidenced, reviewed, conflicted, stale)")
			return
		}
		if st == revlabstore.LedgerStatusReviewed {
			writeErr(w, http.StatusBadRequest, "cannot promote to reviewed via generic PATCH; use PATCH .../review")
			return
		}
	}
	if req.ApplicableTargetID != nil {
		at := strings.TrimSpace(*req.ApplicableTargetID)
		if at != "" {
			if err := revlabValidateTargetID(at); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid applicable_target_id: "+err.Error())
				return
			}
		}
	}

	ctx := r.Context()
	svc := s.revlabSvc()

	expectedVer, versionErr := revlabParseExpectedVersion(req.ExpectedVersion, req.Version, r.Header.Values("If-Match"))
	if versionErr != nil {
		writeErr(w, http.StatusBadRequest, versionErr.Error())
		return
	}
	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		actor = "operator"
	}

	// Ensure destination research line (if moving) is checked only after we know
	// the entry exists in the caller's projectID scope (preserving 404 on cross-scope).
	var destLineValidated bool
	if req.LineID != nil {
		if _, foundEntry, err := svc.store.GetResearchEntryByScope(ctx, t.ID, projectID, entryID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		} else if !foundEntry {
			writeErr(w, http.StatusNotFound, "research entry not found")
			return
		}
		targetLine := strings.TrimSpace(*req.LineID)
		if dest, lineFound, err := svc.store.GetResearchLineByScope(ctx, t.ID, projectID, targetLine); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		} else if !lineFound || dest.ProjectID != projectID {
			writeErr(w, http.StatusBadRequest, "destination research line not found")
			return
		}
		destLineValidated = true
	}
	_ = destLineValidated

	updated, found, err := svc.store.ReviewResearchEntryAtomic(ctx, t.ID, projectID, entryID, expectedVer, func(existing *revlabstore.ResearchEntryRecord) error {
		prevStatus := revlabstore.DeriveLedgerStatus(*existing)
		before := *existing
		beforeMetaNode := revlabMetaString(existing.Meta, "node_id")
		if req.LineID != nil {
			existing.LineID = strings.TrimSpace(*req.LineID)
		}
		if req.Kind != nil {
			existing.Kind = strings.ToLower(strings.TrimSpace(*req.Kind))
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
			existing.TaskID = *req.TaskID
		}
		if req.LedgerStatus != nil {
			existing.LedgerStatus = strings.ToLower(strings.TrimSpace(*req.LedgerStatus))
		}
		if req.SupportingRefs != nil {
			existing.SupportingRefs = revlabCleanStringSlice(*req.SupportingRefs, 128, 512)
		}
		if req.ContradictingRefs != nil {
			existing.ContradictingRefs = revlabCleanStringSlice(*req.ContradictingRefs, 128, 512)
		}
		if req.ApplicableTargetID != nil {
			existing.ApplicableTargetID = strings.TrimSpace(*req.ApplicableTargetID)
		}
		if req.NodeID != nil {
			existing.NodeID = revlabCleanText(strings.TrimSpace(*req.NodeID), revlabMaxNodeIDLen)
		}
		if req.EvidenceRefs != nil {
			existing.EvidenceRefs = revlabCleanStringSlice(*req.EvidenceRefs, 128, 512)
		}
		if req.Meta != nil {
			if existing.Meta == nil {
				existing.Meta = make(map[string]any)
			}
			for k, v := range revlabSanitizeClientEntryMeta(req.Meta) {
				existing.Meta[k] = v
			}
		}
		if existing.Title == "" && existing.Body == "" {
			return revlabErrf(http.StatusBadRequest, "entry title or body is required")
		}
		newStatus := revlabstore.DeriveLedgerStatus(*existing)
		// Compare normalized values inside the CAS. A review belongs to the
		// original claim and scope, not to the mutable entry ID alone.
		ownerChanged := before.LineID != existing.LineID || before.TaskID != existing.TaskID ||
			before.ApplicableTargetID != existing.ApplicableTargetID
		claimChanged := before.Kind != existing.Kind || before.Title != existing.Title ||
			before.Body != existing.Body || before.Source != existing.Source || before.NodeID != existing.NodeID ||
			beforeMetaNode != revlabMetaString(existing.Meta, "node_id") ||
			!slices.Equal(before.EvidenceRefs, existing.EvidenceRefs) ||
			!slices.Equal(before.SupportingRefs, existing.SupportingRefs) ||
			!slices.Equal(before.ContradictingRefs, existing.ContradictingRefs)
		note := ""
		if ownerChanged || claimChanged || newStatus != prevStatus {
			existing.ReviewedBy, existing.ReviewedAt = "", nil
			if newStatus == revlabstore.LedgerStatusReviewed {
				newStatus = revlabstore.LedgerStatusStale
			}
			if ownerChanged {
				note = "Entry ownership changed; review required"
			} else if claimChanged && prevStatus == revlabstore.LedgerStatusReviewed {
				note = "Reviewed evidence changed; review required"
			}
		}
		existing.LedgerStatus = newStatus
		revlabstore.AppendEntryRevision(existing, revlabstore.ResearchEntryRevision{
			Action:    "updated",
			Actor:     actor,
			FromState: prevStatus,
			ToState:   newStatus,
			Note:      note,
			Timestamp: time.Now().UTC(),
		})
		return nil
	})
	if err != nil {
		if errors.Is(err, revlabstore.ErrResearchConflict) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeRevlabAPIErr(w, err)
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "research entry not found")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// PATCH /api/revlab/targets/{id}/research/entries/{entryId}/review
// Atomically transitions an Evidence Ledger entry status (reviewed | conflicted |
// stale | evidenced | draft) with optimistic CAS version checking, server-derived
// reviewer identity, timestamp, audit revision, and strict project_id isolation.
func (s *Server) revlabReviewResearchEntry(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	entryID := strings.TrimSpace(r.PathValue("entryId"))
	if entryID == "" {
		writeErr(w, http.StatusBadRequest, "missing entryId")
		return
	}
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}

	var req struct {
		LedgerStatus       string          `json:"ledger_status"`
		Status             string          `json:"status"`
		Note               string          `json:"note"`
		ReviewNote         string          `json:"review_note"`
		Reason             string          `json:"reason"`
		ExpectedVersion    json.RawMessage `json:"expected_version"`
		Version            json.RawMessage `json:"version"`
		SupportingRefs     []string        `json:"supporting_refs"`
		ContradictingRefs  []string        `json:"contradicting_refs"`
		ApplicableTargetID *string         `json:"applicable_target_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxResearchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid review JSON: "+err.Error())
		return
	}
	nextStatus := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.LedgerStatus, req.Status)))
	if !revlabstore.ValidLedgerStatus(nextStatus) {
		writeErr(w, http.StatusBadRequest, "invalid ledger_status (allowed: draft, evidenced, reviewed, conflicted, stale)")
		return
	}
	if req.ApplicableTargetID != nil {
		at := strings.TrimSpace(*req.ApplicableTargetID)
		if at != "" {
			if err := revlabValidateTargetID(at); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid applicable_target_id: "+err.Error())
				return
			}
		}
	}

	expectedVer, versionErr := revlabParseExpectedVersion(req.ExpectedVersion, req.Version, r.Header.Values("If-Match"))
	if versionErr != nil {
		writeErr(w, http.StatusBadRequest, versionErr.Error())
		return
	}
	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		actor = "operator"
	}
	cleanActor := revlabCleanText(actor, 128)
	note := revlabCleanText(strings.TrimSpace(firstNonEmpty(req.Note, req.ReviewNote, req.Reason)), 2048)

	ctx := r.Context()
	svc := s.revlabSvc()
	var prevStatus string
	updated, found, err := svc.store.ReviewResearchEntryAtomic(ctx, t.ID, projectID, entryID, expectedVer, func(existing *revlabstore.ResearchEntryRecord) error {
		prevStatus = revlabstore.DeriveLedgerStatus(*existing)
		now := time.Now().UTC()
		existing.LedgerStatus = nextStatus
		existing.ReviewedBy = cleanActor
		existing.ReviewedAt = &now
		if len(req.SupportingRefs) > 0 {
			existing.SupportingRefs = revlabCleanStringSlice(req.SupportingRefs, 128, 512)
		}
		if len(req.ContradictingRefs) > 0 {
			existing.ContradictingRefs = revlabCleanStringSlice(req.ContradictingRefs, 128, 512)
		}
		if req.ApplicableTargetID != nil {
			existing.ApplicableTargetID = strings.TrimSpace(*req.ApplicableTargetID)
		}
		revlabstore.AppendEntryRevision(existing, revlabstore.ResearchEntryRevision{
			Action:    "reviewed",
			Actor:     existing.ReviewedBy,
			FromState: prevStatus,
			ToState:   nextStatus,
			Note:      note,
			Timestamp: now,
		})
		return nil
	})
	if err != nil {
		if errors.Is(err, revlabstore.ErrResearchConflict) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeRevlabAPIErr(w, err)
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "research entry not found")
		return
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		LineID:   updated.LineID,
		Kind:     "research_entry_reviewed",
		Title:    fmt.Sprintf("Ledger entry %q marked %s by %s", firstNonEmpty(updated.Title, updated.ID), nextStatus, updated.ReviewedBy),
		Summary:  firstNonEmpty(note, fmt.Sprintf("%s -> %s", prevStatus, nextStatus)),
		NodeID:   updated.NodeID,
		Payload: map[string]any{
			"entry_id":    updated.ID,
			"line_id":     updated.LineID,
			"project_id":  projectID,
			"from_status": prevStatus,
			"to_status":   nextStatus,
			"reviewed_by": updated.ReviewedBy,
			"version":     updated.Version,
			"note":        note,
		},
	})

	writeJSON(w, http.StatusOK, updated)
}

// ResearchReplayTargetIdentity describes the analyzed binary target in a
// verifiable research replay response, using the exact same structured
// DetectedProtectionTechnique contract as CallGraph /topic and Reports.
type ResearchReplayTargetIdentity struct {
	ID                 string                                  `json:"id"`
	Name               string                                  `json:"name"`
	SHA256             string                                  `json:"sha256,omitempty"`
	Kind               string                                  `json:"kind,omitempty"`
	Platform           string                                  `json:"platform,omitempty"`
	Arch               string                                  `json:"arch,omitempty"`
	DetectedTechniques []callgraph.DetectedProtectionTechnique `json:"detected_techniques"`
}

// ResearchReplayLinkedNode is the canonical node summary returned by replay.
type ResearchReplayLinkedNode struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SemanticName string   `json:"semantic_name,omitempty"`
	Layer        string   `json:"layer"`
	Lang         string   `json:"lang,omitempty"`
	Addr         string   `json:"addr,omitempty"`
	DynamicHits  int64    `json:"dynamic_hits"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

// ResearchReplayTimelineEvent annotates each replayed timeline event with its
// explicit isolation scope ("project" vs "target_shared").
type ResearchReplayTimelineEvent struct {
	revlabstore.TimelineEvent
	Scope string `json:"scope"` // "project" | "target_shared"
}

// ResearchReplayResponse is a read-only chronological evidence replay package
// for auditing how a research conclusion was reached and reviewed.
type ResearchReplayResponse struct {
	Entry          revlabstore.ResearchEntryRecord     `json:"entry"`
	TargetIdentity ResearchReplayTargetIdentity        `json:"target_identity"`
	LinkedNodes    []ResearchReplayLinkedNode          `json:"linked_nodes"`
	EvidenceRefs   []string                            `json:"evidence_refs,omitempty"`
	TimelineEvents []ResearchReplayTimelineEvent       `json:"timeline_events"`
	Revisions      []revlabstore.ResearchEntryRevision `json:"revisions"`
}

func revlabIsBusinessScopedTimelineEvent(ev revlabstore.TimelineEvent) bool {
	k := strings.ToLower(strings.TrimSpace(ev.Kind))
	if strings.HasPrefix(k, "research_") ||
		strings.HasPrefix(k, "version_inheritance") ||
		strings.HasPrefix(k, "inheritance_") {
		return true
	}
	if ev.Payload != nil {
		if strings.TrimSpace(revlabMetaString(ev.Payload, "entry_id")) != "" {
			return true
		}
		if strings.TrimSpace(revlabMetaString(ev.Payload, "line_id")) != "" {
			return true
		}
	}
	return false
}

// GET /api/revlab/targets/{id}/research/entries/{entryId}/replay
func (s *Server) revlabReplayResearchEntry(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	entryID := strings.TrimSpace(r.PathValue("entryId"))
	if entryID == "" {
		writeErr(w, http.StatusBadRequest, "missing entryId")
		return
	}
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	entry, found, err := svc.store.GetResearchEntryByScope(ctx, t.ID, projectID, entryID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "research entry not found")
		return
	}

	g, err := s.revlabLoadCallGraph(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load call graph: "+err.Error())
		return
	}

	// Build target identity using ProjectTopicGraphWithOptions so detected_techniques
	// uses the exact same structured []callgraph.DetectedProtectionTechnique
	// contract as CallGraph /topic and Reports.
	syms, err := svc.store.ListSymbolMappings(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list symbol mappings: "+err.Error())
		return
	}
	reviewed := make(map[string]bool, len(syms)*2)
	for _, sym := range syms {
		if sym.Reviewed {
			reviewed[sym.SymbolID] = true
			if norm := callgraph.NormalizeNodeID(sym.SymbolID); norm != "" {
				reviewed[norm] = true
			}
			if sym.OriginalName != "" {
				reviewed[sym.OriginalName] = true
				if norm := callgraph.NormalizeJNIDescriptor(sym.OriginalName); norm != "" {
					reviewed[norm] = true
				}
			}
		}
	}
	topicOpts := revlabTargetTopicOptions(t, true, reviewed)
	topicProj := callgraph.ProjectTopicGraphWithOptions(g, callgraph.LensProtectionMap, topicOpts)
	detectedTech := []callgraph.DetectedProtectionTechnique{}
	if topicProj != nil && topicProj.ProtectionSummary != nil && len(topicProj.ProtectionSummary.DetectedTechniques) > 0 {
		detectedTech = append(detectedTech, topicProj.ProtectionSummary.DetectedTechniques...)
	}

	arch := strings.TrimSpace(firstNonEmpty(revlabMetaString(t.Meta, "arch"), revlabMetaString(t.Meta, "abi")))
	allNodes := g.Nodes()
	nodeByID := make(map[string]callgraph.Node, len(allNodes))
	for _, n := range allNodes {
		nodeByID[n.ID] = n
		if arch == "" {
			if a := revlabMetaString(n.Meta, "arch"); a != "" {
				arch = a
			}
		}
	}

	// Resolve linked callgraph nodes referenced by entry fields, evidence_refs,
	// supporting/contradicting refs, or body text.
	linkedSet := make(map[string]struct{})
	nodeMatchedRefs := make(map[string][]string)
	tryLink := func(cand, rawRef string) {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			return
		}
		if _, ok := nodeByID[cand]; ok {
			linkedSet[cand] = struct{}{}
			if rawRef != "" {
				nodeMatchedRefs[cand] = append(nodeMatchedRefs[cand], rawRef)
			}
			return
		}
		if norm := callgraph.NormalizeNodeID(cand); norm != "" {
			if _, ok := nodeByID[norm]; ok {
				linkedSet[norm] = struct{}{}
				if rawRef != "" {
					nodeMatchedRefs[norm] = append(nodeMatchedRefs[norm], rawRef)
				}
			}
		}
	}
	tryLink(entry.NodeID, "")
	if entry.Meta != nil {
		tryLink(revlabMetaString(entry.Meta, "target_node_id"), "")
		tryLink(revlabMetaString(entry.Meta, "node_id"), "")
	}
	for _, ref := range entry.EvidenceRefs {
		tryLink(ref, ref)
		if strings.HasPrefix(ref, "node:") {
			tryLink(strings.TrimPrefix(ref, "node:"), ref)
		}
	}
	for _, ref := range entry.SupportingRefs {
		tryLink(ref, ref)
	}
	for _, ref := range entry.ContradictingRefs {
		tryLink(ref, ref)
	}
	haystack := strings.Join([]string{entry.Source, entry.Title, entry.Body}, " ")
	for _, n := range allNodes {
		if n.ID != "" && strings.Contains(haystack, n.ID) {
			linkedSet[n.ID] = struct{}{}
		}
	}

	linkedNodes := make([]ResearchReplayLinkedNode, 0, len(linkedSet))
	for nid := range linkedSet {
		n := nodeByID[nid]
		layer, _ := revlabNodeLayerBehavior(n)
		refs := revlabCleanStringSlice(append(append([]string(nil), nodeMatchedRefs[nid]...), revlabNormalizeStringList(n.Meta["evidence_ref"])...), 64, 512)
		linkedNodes = append(linkedNodes, ResearchReplayLinkedNode{
			ID:           n.ID,
			Name:         n.Name,
			SemanticName: revlabMetaString(n.Meta, "semantic_name"),
			Layer:        layer,
			Lang:         string(n.Lang),
			Addr:         n.Addr,
			DynamicHits:  n.HitCount,
			EvidenceRefs: refs,
		})
	}
	sort.Slice(linkedNodes, func(i, j int) bool {
		return linkedNodes[i].ID < linkedNodes[j].ID
	})

	// Collect chronological timeline events matching entry, line, or linked nodes
	// with strict project_id isolation. Research line lookup failure MUST fail
	// closed rather than falling back to unfiltered event matching.
	allEvents, err := svc.store.ListTimelineEvents(ctx, t.ID, 0, "", 1000)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load timeline events: "+err.Error())
		return
	}
	allLines, lErr := svc.store.ListResearchLines(ctx, t.ID)
	if lErr != nil {
		writeErr(w, http.StatusInternalServerError, "load research lines: "+lErr.Error())
		return
	}
	lineProjectByID := make(map[string]string, len(allLines))
	for _, l := range allLines {
		lineProjectByID[l.ID] = strings.TrimSpace(l.ProjectID)
	}

	matchedEvents := make([]ResearchReplayTimelineEvent, 0)
	for _, ev := range allEvents {
		evProj := strings.TrimSpace(revlabMetaString(ev.Payload, "project_id"))
		evLine := firstNonEmpty(strings.TrimSpace(ev.LineID), strings.TrimSpace(revlabMetaString(ev.Payload, "line_id")))
		isBusiness := revlabIsBusinessScopedTimelineEvent(ev)

		var scope string
		if projectID != "" {
			// Strict business-project scope:
			// 1. Reject any event attributed to a different project.
			if evProj != "" && evProj != projectID {
				continue
			}
			// 2. If event references a research line, that line MUST exist and belong to projectID.
			if evLine != "" {
				ownerProj, known := lineProjectByID[evLine]
				if !known || ownerProj != projectID {
					continue
				}
				scope = "project"
			} else if evProj == projectID {
				scope = "project"
			} else {
				// No project_id and no line_id: reject unscoped business events;
				// allow public target-level technical events only as target_shared.
				if isBusiness {
					continue
				}
				scope = "target_shared"
			}
		} else {
			// Unscoped workspace: reject any business-project-owned event.
			if evProj != "" {
				continue
			}
			if evLine != "" {
				ownerProj, known := lineProjectByID[evLine]
				if !known || ownerProj != "" {
					continue
				}
			}
			scope = "target_shared"
		}

		matchesEntry := strings.TrimSpace(revlabMetaString(ev.Payload, "entry_id")) == entry.ID
		matchesLine := evLine != "" && evLine == entry.LineID
		_, matchesNode := linkedSet[strings.TrimSpace(ev.NodeID)]
		if scope == "target_shared" && projectID != "" {
			// Public target-level events only enter a business project's replay
			// when they directly reference one of the entry's linked nodes.
			if !matchesNode {
				continue
			}
		}
		if matchesEntry || matchesLine || matchesNode {
			matchedEvents = append(matchedEvents, ResearchReplayTimelineEvent{
				TimelineEvent: ev,
				Scope:         scope,
			})
		}
	}
	sort.SliceStable(matchedEvents, func(i, j int) bool {
		if !matchedEvents[i].CreatedAt.Equal(matchedEvents[j].CreatedAt) {
			return matchedEvents[i].CreatedAt.Before(matchedEvents[j].CreatedAt)
		}
		return matchedEvents[i].Seq < matchedEvents[j].Seq
	})

	// Build chronological revision audit trail (always includes initial creation).
	revisions := revlabstore.ReadEntryRevisions(entry)
	hasInitial := false
	for _, rv := range revisions {
		if rv.Action == "created" || rv.Action == "inherited" {
			hasInitial = true
			break
		}
	}
	if !hasInitial {
		revisions = append([]revlabstore.ResearchEntryRevision{{
			Action:    "created",
			ToState:   revlabstore.DeriveLedgerStatus(entry),
			Timestamp: entry.CreatedAt.UTC(),
		}}, revisions...)
	}
	sort.SliceStable(revisions, func(i, j int) bool {
		return revisions[i].Timestamp.Before(revisions[j].Timestamp)
	})

	writeJSON(w, http.StatusOK, ResearchReplayResponse{
		Entry: entry,
		TargetIdentity: ResearchReplayTargetIdentity{
			ID:                 t.ID,
			Name:               firstNonEmpty(t.Label, t.ID),
			SHA256:             t.SHA256,
			Kind:               string(t.Kind),
			Platform:           string(t.Platform),
			Arch:               arch,
			DetectedTechniques: detectedTech,
		},
		LinkedNodes:    linkedNodes,
		EvidenceRefs:   entry.EvidenceRefs,
		TimelineEvents: matchedEvents,
		Revisions:      revisions,
	})
}

func revlabCleanStringSlice(in []string, maxItems, maxItemLen int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, min(len(in), maxItems))
	for _, raw := range in {
		s := revlabCleanText(strings.TrimSpace(raw), maxItemLen)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxItems {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func revlabCleanMetaMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		cleanKey := revlabCleanText(strings.TrimSpace(k), 128)
		if cleanKey == "" {
			continue
		}
		out[cleanKey] = revlabCleanAny(v, 0)
	}
	if len(out) == 0 {
		return nil
	}
	return out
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
