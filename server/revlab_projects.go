package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabMaxProjectBodyBytes = 128 << 10
	revlabMaxDiffItems        = 200
)

var (
	revlabValidProjectStatuses = map[string]bool{
		"active":   true,
		"archived": true,
	}
	revlabValidObjectRoles = map[string]bool{
		"primary":   true,
		"version":   true,
		"component": true,
		"companion": true,
	}
)

type revlabProjectObjectDTO struct {
	ProjectID  string    `json:"project_id"`
	TargetID   string    `json:"target_id"`
	Role       string    `json:"role"`
	VersionTag string    `json:"version_tag,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	AddedAt    time.Time `json:"added_at"`
	// Decorated target summary fields when the target exists.
	Label       string `json:"label,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Platform    string `json:"platform,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	PackageName string `json:"package_name,omitempty"`
	NodeCount   int    `json:"node_count"`
	FlowCount   int    `json:"flow_count"`
	SinkCount   int    `json:"sink_count"`
}

type revlabBusinessProjectDTO struct {
	ID              string                   `json:"id"`
	Name            string                   `json:"name"`
	Description     string                   `json:"description,omitempty"`
	ResearchGoal    string                   `json:"research_goal,omitempty"`
	Status          string                   `json:"status"`
	DefaultDeviceID string                   `json:"default_device_id,omitempty"`
	DefaultHostID   string                   `json:"default_host_id,omitempty"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
	Objects         []revlabProjectObjectDTO `json:"objects"`
}

func (s *Server) revlabDecorateBusinessProjects(r *http.Request, projects []revlabstore.BusinessProjectRecord) ([]revlabBusinessProjectDTO, error) {
	ctx := r.Context()
	svc := s.revlabSvc()
	if len(projects) == 0 {
		return []revlabBusinessProjectDTO{}, nil
	}
	links, err := svc.store.ListProjectObjects(ctx, "")
	if err != nil {
		return nil, err
	}
	allTargets, err := svc.store.ListTargetsByTask(ctx, 0)
	if err != nil {
		return nil, err
	}
	targetByID := make(map[string]revlabstore.TargetRecord, len(allTargets))
	targetIDs := make([]string, 0, len(allTargets))
	for _, t := range allTargets {
		targetByID[t.ID] = t
		targetIDs = append(targetIDs, t.ID)
	}
	counts, err := svc.store.TargetGraphCountsBatch(ctx, targetIDs)
	if err != nil {
		return nil, err
	}
	metaEnts, err := svc.store.ListEntitiesForTargets(ctx, targetIDs, revlabstore.ProjectMetaEntityKind)
	if err != nil {
		return nil, err
	}
	pkgByTarget := map[string]string{}
	for _, e := range metaEnts {
		if e.Name == revlabstore.ProjectMetaName {
			if pkg, _ := e.Attrs["package_name"].(string); pkg != "" {
				pkgByTarget[e.TargetID] = pkg
			}
		}
	}

	objsByProject := make(map[string][]revlabProjectObjectDTO, len(projects))
	for _, l := range links {
		dto := revlabProjectObjectDTO{
			ProjectID:  l.ProjectID,
			TargetID:   l.TargetID,
			Role:       l.Role,
			VersionTag: l.VersionTag,
			Notes:      l.Notes,
			AddedAt:    l.AddedAt,
		}
		if t, ok := targetByID[l.TargetID]; ok {
			dto.Label = firstNonEmpty(t.Label, t.ID)
			dto.Kind = string(t.Kind)
			dto.Platform = string(t.Platform)
			dto.SHA256 = t.SHA256
			if pkg := pkgByTarget[t.ID]; pkg != "" {
				dto.PackageName = pkg
			} else if pkg, _ := t.Meta["package"].(string); pkg != "" {
				dto.PackageName = pkg
			}
			c := counts[t.ID]
			dto.NodeCount = c.Nodes
			dto.FlowCount = c.Flows
			dto.SinkCount = c.Sinks
		}
		objsByProject[l.ProjectID] = append(objsByProject[l.ProjectID], dto)
	}

	out := make([]revlabBusinessProjectDTO, 0, len(projects))
	for _, p := range projects {
		objs := objsByProject[p.ID]
		if objs == nil {
			objs = []revlabProjectObjectDTO{}
		}
		out = append(out, revlabBusinessProjectDTO{
			ID:              p.ID,
			Name:            p.Name,
			Description:     p.Description,
			ResearchGoal:    p.ResearchGoal,
			Status:          p.Status,
			DefaultDeviceID: p.DefaultDeviceID,
			DefaultHostID:   p.DefaultHostID,
			CreatedAt:       p.CreatedAt,
			UpdatedAt:       p.UpdatedAt,
			Objects:         objs,
		})
	}
	return out, nil
}

// GET /api/revlab/projects
func (s *Server) revlabListBusinessProjects(w http.ResponseWriter, r *http.Request) {
	projects, err := s.revlabSvc().store.ListBusinessProjects(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos, err := s.revlabDecorateBusinessProjects(r, projects)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": dtos})
}

// POST /api/revlab/projects
func (s *Server) revlabCreateBusinessProject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string   `json:"name"`
		Description     string   `json:"description"`
		ResearchGoal    string   `json:"research_goal"`
		DefaultDeviceID string   `json:"default_device_id"`
		DefaultHostID   string   `json:"default_host_id"`
		TargetIDs       []string `json:"target_ids"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxProjectBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid project JSON: "+err.Error())
		return
	}
	name := revlabCleanText(strings.TrimSpace(req.Name), 200)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "project name is required")
		return
	}
	devID, hostID := strings.TrimSpace(req.DefaultDeviceID), strings.TrimSpace(req.DefaultHostID)
	if err := revlabValidateProjectBinding(devID, hostID, ""); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	svc := s.revlabSvc()
	for _, tid := range req.TargetIDs {
		if err := revlabValidateTargetID(strings.TrimSpace(tid)); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid target id")
			return
		}
	}
	rec, err := svc.store.CreateBusinessProject(r.Context(), revlabstore.BusinessProjectRecord{
		ID:              revlabNewResearchID("bproj"),
		Name:            name,
		Description:     revlabCleanText(strings.TrimSpace(req.Description), 4096),
		ResearchGoal:    revlabCleanText(strings.TrimSpace(req.ResearchGoal), revlabMaxResearchGoalBytes),
		Status:          "active",
		DefaultDeviceID: devID,
		DefaultHostID:   hostID,
	}, req.TargetIDs)
	if errors.Is(err, revlabstore.ErrProjectTargetMissing) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos, err := s.revlabDecorateBusinessProjects(r, []revlabstore.BusinessProjectRecord{rec})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, dtos[0])
}

// PATCH /api/revlab/projects/{id}
func (s *Server) revlabPatchBusinessProject(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing project id")
		return
	}
	var req struct {
		Name            *string `json:"name"`
		Description     *string `json:"description"`
		ResearchGoal    *string `json:"research_goal"`
		Status          *string `json:"status"`
		DefaultDeviceID *string `json:"default_device_id"`
		DefaultHostID   *string `json:"default_host_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxProjectBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid project patch JSON: "+err.Error())
		return
	}
	svc := s.revlabSvc()
	existing, ok, err := svc.store.GetBusinessProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "business project not found")
		return
	}
	if req.Name != nil {
		name := revlabCleanText(strings.TrimSpace(*req.Name), 200)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "project name cannot be empty")
			return
		}
		existing.Name = name
	}
	if req.Description != nil {
		existing.Description = revlabCleanText(strings.TrimSpace(*req.Description), 4096)
	}
	if req.ResearchGoal != nil {
		existing.ResearchGoal = revlabCleanText(strings.TrimSpace(*req.ResearchGoal), revlabMaxResearchGoalBytes)
	}
	if req.Status != nil {
		st := strings.TrimSpace(*req.Status)
		if !revlabValidProjectStatuses[st] {
			writeErr(w, http.StatusBadRequest, "invalid project status")
			return
		}
		existing.Status = st
	}
	if req.DefaultDeviceID != nil || req.DefaultHostID != nil {
		dev := existing.DefaultDeviceID
		host := existing.DefaultHostID
		if req.DefaultDeviceID != nil {
			dev = strings.TrimSpace(*req.DefaultDeviceID)
		}
		if req.DefaultHostID != nil {
			host = strings.TrimSpace(*req.DefaultHostID)
		}
		if err := revlabValidateProjectBinding(dev, host, ""); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.DefaultDeviceID = dev
		existing.DefaultHostID = host
	}
	updated, err := svc.store.UpsertBusinessProject(r.Context(), existing)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos, err := s.revlabDecorateBusinessProjects(r, []revlabstore.BusinessProjectRecord{updated})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dtos[0])
}

// DELETE /api/revlab/projects/{id}
func (s *Server) revlabDeleteBusinessProject(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing project id")
		return
	}
	deleted, err := s.revlabSvc().store.DeleteBusinessProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "business project not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
}

// POST /api/revlab/projects/{id}/objects
func (s *Server) revlabAttachBusinessProjectObject(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing project id")
		return
	}
	var req struct {
		TargetID   string `json:"target_id"`
		Role       string `json:"role"`
		VersionTag string `json:"version_tag"`
		Notes      string `json:"notes"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxProjectBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid attach object JSON: "+err.Error())
		return
	}
	targetID := strings.TrimSpace(req.TargetID)
	if err := revlabValidateTargetID(targetID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "version"
	}
	if !revlabValidObjectRoles[role] {
		writeErr(w, http.StatusBadRequest, "invalid object role (allowed: primary, version, component, companion)")
		return
	}

	svc := s.revlabSvc()
	proj, ok, err := svc.store.GetBusinessProject(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "business project not found")
		return
	}
	if _, tok, err := svc.store.GetTargetByID(r.Context(), targetID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if !tok {
		writeErr(w, http.StatusNotFound, "target sample not found")
		return
	}

	if _, err := svc.store.AttachProjectObject(r.Context(), revlabstore.ProjectObjectRecord{
		ProjectID:  proj.ID,
		TargetID:   targetID,
		Role:       role,
		VersionTag: revlabCleanText(strings.TrimSpace(req.VersionTag), 64),
		Notes:      revlabCleanText(strings.TrimSpace(req.Notes), 1024),
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos, err := s.revlabDecorateBusinessProjects(r, []revlabstore.BusinessProjectRecord{proj})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dtos[0])
}

// DELETE /api/revlab/projects/{id}/objects/{targetId}
func (s *Server) revlabDetachBusinessProjectObject(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	targetID := strings.TrimSpace(r.PathValue("targetId"))
	if id == "" || targetID == "" {
		writeErr(w, http.StatusBadRequest, "missing project id or targetId")
		return
	}
	detached, err := s.revlabSvc().store.DetachProjectObject(r.Context(), id, targetID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !detached {
		writeErr(w, http.StatusNotFound, "project object link not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detached": targetID})
}

type revlabDiffNodeItem struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	SemanticName string `json:"semantic_name,omitempty"`
	Lang         string `json:"lang,omitempty"`
	Layer        string `json:"layer,omitempty"`
	Behavior     string `json:"behavior,omitempty"`
	Addr         string `json:"addr,omitempty"`
	Change       string `json:"change,omitempty"`
}

func revlabNodeMetaStr(n callgraph.Node, key string) string {
	if n.Meta == nil {
		return ""
	}
	v, _ := n.Meta[key].(string)
	return strings.TrimSpace(v)
}

// GET /api/revlab/projects/{id}/diff?base=<targetA>&head=<targetB>
// Compares two targets attached to a business project (or any two accessible
// targets when id == "compare"): metadata, call graph nodes, sinks, feature
// flows and inheritable symbol mappings.
func (s *Server) revlabDiffTargets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	svc := s.revlabSvc()
	baseID := strings.TrimSpace(r.URL.Query().Get("base"))
	headID := strings.TrimSpace(r.URL.Query().Get("head"))
	if err := revlabValidateTargetID(baseID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid base target: "+err.Error())
		return
	}
	if err := revlabValidateTargetID(headID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid head target: "+err.Error())
		return
	}
	if baseID == headID {
		writeErr(w, http.StatusBadRequest, "base and head targets must be different")
		return
	}

	projectID := strings.TrimSpace(r.PathValue("id"))
	if projectID == "" {
		writeErr(w, http.StatusBadRequest, "missing project id")
		return
	}
	links, err := svc.store.ListProjectObjects(ctx, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load project objects")
		return
	}
	var baseLinked, headLinked bool
	for _, link := range links {
		baseLinked = baseLinked || link.TargetID == baseID
		headLinked = headLinked || link.TargetID == headID
	}
	if !baseLinked || !headLinked {
		writeErr(w, http.StatusNotFound, "both versions must belong to this project")
		return
	}
	baseRec, ok, err := svc.store.GetTargetByID(ctx, baseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load base target")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "base target not found")
		return
	}
	headRec, ok, err := svc.store.GetTargetByID(ctx, headID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load head target")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "head target not found")
		return
	}

	baseGraph, err := s.revlabLoadCallGraph(ctx, baseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load base callgraph: "+err.Error())
		return
	}
	headGraph, err := s.revlabLoadCallGraph(ctx, headID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load head callgraph: "+err.Error())
		return
	}

	baseNodes := map[string]callgraph.Node{}
	for _, n := range baseGraph.Nodes() {
		baseNodes[n.ID] = n
	}
	headNodes := map[string]callgraph.Node{}
	for _, n := range headGraph.Nodes() {
		headNodes[n.ID] = n
	}

	var addedNodes, removedNodes, changedNodes []revlabDiffNodeItem
	var addedSinks, removedSinks []revlabDiffNodeItem
	commonCount := 0

	toItem := func(n callgraph.Node, change string) revlabDiffNodeItem {
		return revlabDiffNodeItem{
			ID:           n.ID,
			Name:         n.Name,
			SemanticName: revlabNodeMetaStr(n, "semantic_name"),
			Lang:         string(n.Lang),
			Layer:        string(callgraph.InferLayer(n)),
			Behavior:     revlabNodeMetaStr(n, "behavior"),
			Addr:         n.Addr,
			Change:       change,
		}
	}

	for id, hn := range headNodes {
		bn, exists := baseNodes[id]
		if !exists {
			item := toItem(hn, "added")
			addedNodes = append(addedNodes, item)
			if callgraph.InferLayer(hn) == callgraph.LayerSink {
				addedSinks = append(addedSinks, item)
			}
			continue
		}
		commonCount++
		var diffs []string
		if bn.Addr != hn.Addr {
			diffs = append(diffs, fmt.Sprintf("addr %s -> %s", bn.Addr, hn.Addr))
		}
		if revlabNodeMetaStr(bn, "semantic_name") != revlabNodeMetaStr(hn, "semantic_name") {
			diffs = append(diffs, "semantic_name")
		}
		if revlabNodeMetaStr(bn, "behavior") != revlabNodeMetaStr(hn, "behavior") {
			diffs = append(diffs, "behavior")
		}
		if len(diffs) > 0 {
			changedNodes = append(changedNodes, toItem(hn, strings.Join(diffs, ", ")))
		}
	}
	for id, bn := range baseNodes {
		if _, exists := headNodes[id]; !exists {
			item := toItem(bn, "removed")
			removedNodes = append(removedNodes, item)
			if callgraph.InferLayer(bn) == callgraph.LayerSink {
				removedSinks = append(removedSinks, item)
			}
		}
	}

	sortItems := func(list []revlabDiffNodeItem) []revlabDiffNodeItem {
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		if len(list) > revlabMaxDiffItems {
			return list[:revlabMaxDiffItems]
		}
		if list == nil {
			return []revlabDiffNodeItem{}
		}
		return list
	}

	baseFlows, err := s.revlabLoadFlows(ctx, baseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load version data")
		return
	}
	headFlows, err := s.revlabLoadFlows(ctx, headID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load version data")
		return
	}
	baseFlowSet := map[string]callgraph.FeatureFlow{}
	for _, f := range baseFlows {
		baseFlowSet[f.ID] = f
	}
	headFlowSet := map[string]callgraph.FeatureFlow{}
	for _, f := range headFlows {
		headFlowSet[f.ID] = f
	}
	var addedFlows, removedFlows []string
	for id, f := range headFlowSet {
		if _, ok := baseFlowSet[id]; !ok {
			addedFlows = append(addedFlows, firstNonEmpty(f.Title, f.ID))
		}
	}
	for id, f := range baseFlowSet {
		if _, ok := headFlowSet[id]; !ok {
			removedFlows = append(removedFlows, firstNonEmpty(f.Title, f.ID))
		}
	}
	sort.Strings(addedFlows)
	sort.Strings(removedFlows)
	if addedFlows == nil {
		addedFlows = []string{}
	}
	if removedFlows == nil {
		removedFlows = []string{}
	}

	baseSyms, err := svc.store.ListSymbolMappings(ctx, baseID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load version data")
		return
	}
	headSyms, err := svc.store.ListSymbolMappings(ctx, headID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load version data")
		return
	}
	headReviewed := map[string]bool{}
	for _, m := range headSyms {
		if m.Reviewed {
			headReviewed[m.SymbolID] = true
		}
	}
	inheritable := 0
	protectedReviewed := 0
	for _, m := range baseSyms {
		if headReviewed[m.SymbolID] {
			protectedReviewed++
		} else {
			inheritable++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"base": map[string]any{
			"id":          baseRec.ID,
			"label":       firstNonEmpty(baseRec.Label, baseRec.ID),
			"kind":        baseRec.Kind,
			"platform":    baseRec.Platform,
			"sha256":      baseRec.SHA256,
			"is_packed":   baseRec.IsPacked,
			"node_count":  baseGraph.NodeCount(),
			"edge_count":  baseGraph.EdgeCount(),
			"flow_count":  len(baseFlows),
			"symbol_maps": len(baseSyms),
		},
		"head": map[string]any{
			"id":          headRec.ID,
			"label":       firstNonEmpty(headRec.Label, headRec.ID),
			"kind":        headRec.Kind,
			"platform":    headRec.Platform,
			"sha256":      headRec.SHA256,
			"is_packed":   headRec.IsPacked,
			"node_count":  headGraph.NodeCount(),
			"edge_count":  headGraph.EdgeCount(),
			"flow_count":  len(headFlows),
			"symbol_maps": len(headSyms),
		},
		"summary": map[string]any{
			"same_sha256":        baseRec.SHA256 != "" && baseRec.SHA256 == headRec.SHA256,
			"common_nodes":       commonCount,
			"added_nodes":        len(addedNodes),
			"removed_nodes":      len(removedNodes),
			"changed_nodes":      len(changedNodes),
			"added_sinks":        len(addedSinks),
			"removed_sinks":      len(removedSinks),
			"inheritable_syms":   inheritable,
			"protected_reviewed": protectedReviewed,
		},
		"added_nodes":   sortItems(addedNodes),
		"removed_nodes": sortItems(removedNodes),
		"changed_nodes": sortItems(changedNodes),
		"added_sinks":   sortItems(addedSinks),
		"removed_sinks": sortItems(removedSinks),
		"added_flows":   addedFlows,
		"removed_flows": removedFlows,
	})
}
