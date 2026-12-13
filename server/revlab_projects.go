package server

import (
	"bytes"
	"context"
	"crypto/sha256"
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

// ============================================================================
// V2.2 Version Research Inheritance Engine API
// ============================================================================

type revlabInheritanceComputeBundle struct {
	report     *callgraph.InheritanceReport
	diff       *callgraph.GraphDiff
	entriesMap map[string]revlabstore.ResearchEntryRecord
	structsMap map[string]revlabstore.StructRecord
}

func (s *Server) revlabComputeProjectInheritance(ctx context.Context, projectID, fromID, toID string) (*revlabInheritanceComputeBundle, error) {
	svc := s.revlabSvc()
	if _, ok, err := svc.store.GetBusinessProject(ctx, projectID); err != nil {
		return nil, err
	} else if !ok {
		return nil, revlabErrf(http.StatusNotFound, "business project %q not found", projectID)
	}

	links, err := svc.store.ListProjectObjects(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("load project objects: %w", err)
	}
	var fromLinked, toLinked bool
	for _, link := range links {
		if link.TargetID == fromID {
			fromLinked = true
		}
		if link.TargetID == toID {
			toLinked = true
		}
	}
	if !fromLinked || !toLinked {
		return nil, revlabErrf(http.StatusForbidden, "both from_target_id and to_target_id must belong to business project %q", projectID)
	}

	if _, ok, err := svc.store.GetTargetByID(ctx, fromID); err != nil {
		return nil, fmt.Errorf("load from target: %w", err)
	} else if !ok {
		return nil, revlabErrf(http.StatusNotFound, "from_target_id %q not found", fromID)
	}
	if _, ok, err := svc.store.GetTargetByID(ctx, toID); err != nil {
		return nil, fmt.Errorf("load to target: %w", err)
	} else if !ok {
		return nil, revlabErrf(http.StatusNotFound, "to_target_id %q not found", toID)
	}

	fromGraphRaw, err := s.revlabLoadCallGraph(ctx, fromID)
	if err != nil {
		return nil, fmt.Errorf("load from callgraph: %w", err)
	}
	toGraph, err := s.revlabLoadCallGraph(ctx, toID)
	if err != nil {
		return nil, fmt.Errorf("load to callgraph: %w", err)
	}

	// Build an enriched in-memory copy of fromGraph incorporating persisted
	// symbol mappings so semantic renames stored in revlab_symbol_mappings are
	// evaluated identically to inline node metadata.
	fromSyms, err := svc.store.ListSymbolMappings(ctx, fromID)
	if err != nil {
		return nil, fmt.Errorf("load from symbol mappings: %w", err)
	}
	symByID := make(map[string]revlabstore.SymbolMappingRecord, len(fromSyms))
	for _, sm := range fromSyms {
		symByID[sm.SymbolID] = sm
		if norm := callgraph.NormalizeNodeID(sm.SymbolID); norm != "" {
			symByID[norm] = sm
		}
	}

	fromSnap := fromGraphRaw.Snapshot()
	enrichedFrom := callgraph.New(fromID)
	enrichedNodes := make([]callgraph.Node, 0, len(fromSnap.Nodes))
	for _, n := range fromSnap.Nodes {
		if sm, ok := symByID[n.ID]; ok {
			if n.Meta == nil {
				n.Meta = make(map[string]any)
			}
			if sm.SemanticName != "" && strings.TrimSpace(revlabNodeMetaStr(n, "semantic_name")) == "" {
				n.Meta["semantic_name"] = sm.SemanticName
			}
			if sm.Reviewed {
				n.Meta["reviewed"] = true
			}
		}
		enrichedNodes = append(enrichedNodes, n)
	}
	enrichedFrom.Merge(enrichedNodes, fromSnap.Edges)

	fromEntries, err := svc.store.ListResearchEntriesByScope(ctx, fromID, projectID)
	if err != nil {
		return nil, fmt.Errorf("load scoped research entries: %w", err)
	}
	entriesMap := make(map[string]revlabstore.ResearchEntryRecord, len(fromEntries))
	entryInputs := make([]callgraph.InheritanceEntryInput, 0, len(fromEntries))
	for _, e := range fromEntries {
		entriesMap[e.ID] = e
		var nodeIDs []string
		if e.NodeID != "" {
			nodeIDs = append(nodeIDs, e.NodeID)
		}
		nodeIDs = append(nodeIDs, e.EvidenceRefs...)
		nodeIDs = append(nodeIDs, e.SupportingRefs...)
		entryInputs = append(entryInputs, callgraph.InheritanceEntryInput{
			ID:           e.ID,
			LineID:       e.LineID,
			Kind:         e.Kind,
			Title:        e.Title,
			Body:         e.Body,
			Source:       e.Source,
			LedgerStatus: revlabstore.DeriveLedgerStatus(e),
			NodeIDs:      nodeIDs,
		})
	}

	fromStructs, err := svc.store.ListStructs(ctx, fromID)
	if err != nil {
		return nil, fmt.Errorf("load structs: %w", err)
	}
	structsMap := make(map[string]revlabstore.StructRecord, len(fromStructs))
	structDefs := make([]callgraph.StructDef, 0, len(fromStructs))
	for _, st := range fromStructs {
		structsMap[st.ID] = st
		structDefs = append(structDefs, st.ToStructDef())
	}

	diff := callgraph.DiffGraphs(enrichedFrom, toGraph)
	report := callgraph.ComputeVersionInheritance(enrichedFrom, toGraph, diff, entryInputs, structDefs)
	report.ProjectID = projectID
	return &revlabInheritanceComputeBundle{
		report:     report,
		diff:       diff,
		entriesMap: entriesMap,
		structsMap: structsMap,
	}, nil
}

// GET /api/revlab/projects/{id}/inheritance?from_target_id=<A>&to_target_id=<B>
func (s *Server) revlabGetVersionInheritance(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.PathValue("id"))
	if projectID == "" {
		writeErr(w, http.StatusBadRequest, "missing project id")
		return
	}
	q := r.URL.Query()
	fromID := firstNonEmpty(strings.TrimSpace(q.Get("from_target_id")), strings.TrimSpace(q.Get("from")), strings.TrimSpace(q.Get("base")))
	toID := firstNonEmpty(strings.TrimSpace(q.Get("to_target_id")), strings.TrimSpace(q.Get("to")), strings.TrimSpace(q.Get("head")))
	if err := revlabValidateTargetID(fromID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid from_target_id: "+err.Error())
		return
	}
	if err := revlabValidateTargetID(toID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid to_target_id: "+err.Error())
		return
	}
	if fromID == toID {
		writeErr(w, http.StatusBadRequest, "from_target_id and to_target_id must be different")
		return
	}

	bundle, err := s.revlabComputeProjectInheritance(r.Context(), projectID, fromID, toID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, bundle.report)
}

type revlabInheritanceApplyItemResult struct {
	ItemID       string `json:"item_id"`
	ItemType     string `json:"item_type,omitempty"`
	Bucket       string `json:"bucket,omitempty"`
	Status       string `json:"status"` // applied | skipped | failed
	Reason       string `json:"reason,omitempty"`
	TargetRef    string `json:"target_ref,omitempty"`
	TargetNodeID string `json:"target_node_id,omitempty"`
	CreatedID    string `json:"created_id,omitempty"`
	NeedsReview  bool   `json:"needs_review,omitempty"`
	LedgerStatus string `json:"ledger_status,omitempty"`
}

// POST /api/revlab/projects/{id}/inheritance/apply
func (s *Server) revlabApplyVersionInheritance(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.PathValue("id"))
	if projectID == "" {
		writeErr(w, http.StatusBadRequest, "missing project id")
		return
	}
	var req struct {
		FromTargetID   string   `json:"from_target_id"`
		ToTargetID     string   `json:"to_target_id"`
		ItemIDs        []string `json:"item_ids"`
		TargetLineID   string   `json:"target_line_id"`
		IdempotencyKey string   `json:"idempotency_key"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxProjectBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid inheritance apply JSON: "+err.Error())
		return
	}
	fromID := strings.TrimSpace(req.FromTargetID)
	toID := strings.TrimSpace(req.ToTargetID)
	if err := revlabValidateTargetID(fromID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid from_target_id: "+err.Error())
		return
	}
	if err := revlabValidateTargetID(toID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid to_target_id: "+err.Error())
		return
	}
	if fromID == toID {
		writeErr(w, http.StatusBadRequest, "from_target_id and to_target_id must be different")
		return
	}
	seenReq := make(map[string]bool, len(req.ItemIDs))
	items := make([]string, 0, len(req.ItemIDs))
	for _, raw := range req.ItemIDs {
		if id := strings.TrimSpace(raw); id != "" && !seenReq[id] {
			items = append(items, id)
			seenReq[id] = true
		}
	}
	req.ItemIDs = items
	if len(req.ItemIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "item_ids is required")
		return
	}
	idemKey := strings.TrimSpace(firstNonEmpty(req.IdempotencyKey, r.Header.Get("Idempotency-Key")))
	if len(idemKey) > 128 {
		writeErr(w, http.StatusBadRequest, "idempotency_key must be at most 128 bytes")
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()

	// Cache values are a fixed-width request digest followed by the original response.
	destLineID := strings.TrimSpace(req.TargetLineID)
	fullIdemKey := ""
	var digest [sha256.Size]byte
	if idemKey != "" {
		fullIdemKey = projectID + "\x00" + fromID + "\x00" + toID + "\x00" + idemKey
		ids := append([]string(nil), req.ItemIDs...)
		sort.Strings(ids)
		canonical, _ := json.Marshal(append([]string{destLineID}, ids...))
		digest = sha256.Sum256(canonical)
	}
	replay := func() bool {
		if fullIdemKey == "" {
			return false
		}
		svc.inheritanceMu.Lock()
		cached := svc.inheritanceIdemRes[fullIdemKey]
		svc.inheritanceMu.Unlock()
		if len(cached) == 0 {
			return false
		}
		if !bytes.HasPrefix(cached, digest[:]) {
			writeErr(w, http.StatusConflict, "idempotency_key already used for a different inheritance request")
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cached[sha256.Size:])
		return true
	}
	if replay() {
		return
	}

	bundle, err := s.revlabComputeProjectInheritance(ctx, projectID, fromID, toID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}

	// Validate explicit target_line_id against strict project_id scope before mutating anything.
	if destLineID != "" {
		line, found, err := svc.store.GetResearchLineByScope(ctx, toID, projectID, destLineID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "load target research line: "+err.Error())
			return
		}
		if !found || line.ProjectID != projectID {
			writeErr(w, http.StatusForbidden, fmt.Sprintf("target_line_id %q does not belong to target %q in project %q", destLineID, toID, projectID))
			return
		}
	}

	// Index all evaluated items and old->new node mapping.
	itemByID := make(map[string]callgraph.InheritanceItem)
	for _, list := range [][]callgraph.InheritanceItem{
		bundle.report.Reusable,
		bundle.report.NeedsConfirm,
		bundle.report.Invalidated,
		bundle.report.NewFindings,
	} {
		for _, it := range list {
			itemByID[it.ID] = it
		}
	}
	oldToNewNode := make(map[string]string, len(bundle.diff.Nodes))
	for _, dn := range bundle.diff.Nodes {
		if dn.OldNodeID != "" && dn.NewNodeID != "" {
			oldToNewNode[dn.OldNodeID] = dn.NewNodeID
		}
	}

	// Lock destination graph & serialize inheritance applies for toID to prevent
	// duplicate concurrent writes or half-baked partial batches.
	unlockGraph := revlabLockGraph(toID)
	defer unlockGraph()

	// Re-check request-level idempotency cache under destination lock.
	if replay() {
		return
	}

	// Existing symbol mappings on destination target (to protect human-reviewed symbols
	// and support clean rollback + idempotent dedupe).
	existingToSyms, err := svc.store.ListSymbolMappings(ctx, toID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target symbols: "+err.Error())
		return
	}
	existingSymByID := make(map[string]revlabstore.SymbolMappingRecord, len(existingToSyms))
	for _, sm := range existingToSyms {
		existingSymByID[callgraph.NormalizeNodeID(sm.SymbolID)] = sm
	}

	// Existing research entries on destination target in projectID for persistent
	// item-level idempotency deduplication across retries/restarts.
	existingToEntries, err := svc.store.ListResearchEntriesByScope(ctx, toID, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target research entries: "+err.Error())
		return
	}
	existingInheritedEntry := make(map[string]string) // srcEntryID -> destEntryID
	for _, e := range existingToEntries {
		srcEID := revlabMetaString(e.Meta, "inherited_from_entry")
		if srcEID == "" || revlabMetaString(e.Meta, "inherited_from_target") != fromID ||
			revlabMetaString(e.Meta, "inheritance_item_id") != "entry:"+srcEID {
			continue
		}
		// Pre-fix ordinary entries may carry client-supplied provenance. Require
		// the original server revision, not just the mutable metadata or latest review.
		revs := revlabstore.ReadEntryRevisions(e)
		if len(revs) > 0 && revs[0].Action == "inherited" &&
			strings.HasPrefix(revs[0].Note, fmt.Sprintf("inherited from %s entry %s (bucket=", fromID, srcEID)) {
			existingInheritedEntry[srcEID] = e.ID
		}
	}

	// Existing structs on destination target to prevent silent overwrite conflicts.
	existingToStructsList, err := svc.store.ListStructs(ctx, toID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target structs: "+err.Error())
		return
	}
	existingToStructs := make(map[string]revlabstore.StructRecord, len(existingToStructsList))
	for _, st := range existingToStructsList {
		existingToStructs[st.ID] = st
	}

	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		actor = "operator"
	}

	// Rollback tracking so any mid-batch failure leaves zero half-baked mutations.
	var (
		createdLineID    string
		createdEntryIDs  []string
		createdStructIDs []string
		mutatedSymIDs    []string
		prevSymSnapshots = make(map[string]revlabstore.SymbolMappingRecord)
		hadPrevSym       = make(map[string]bool)
		pendingGraphUpds = make(map[string]callgraph.NodeSemanticInheritanceUpdate)
		appliedItemRefs  = make(map[string]string) // (proj,from,to,itemID) -> targetRef
	)
	rollbackBatch := func() {
		for i := len(createdEntryIDs) - 1; i >= 0; i-- {
			_, _ = svc.store.DeleteResearchEntryByScope(ctx, toID, projectID, createdEntryIDs[i])
		}
		if createdLineID != "" {
			_, _ = svc.store.DeleteResearchLineByScope(ctx, toID, projectID, createdLineID)
		}
		for i := len(createdStructIDs) - 1; i >= 0; i-- {
			_, _ = svc.store.DeleteStruct(ctx, toID, createdStructIDs[i])
		}
		for i := len(mutatedSymIDs) - 1; i >= 0; i-- {
			sid := mutatedSymIDs[i]
			if hadPrevSym[sid] {
				_, _ = svc.store.UpsertSymbolMapping(ctx, prevSymSnapshots[sid])
			} else {
				_, _ = svc.store.DeleteSymbolMapping(ctx, toID, sid)
			}
		}
	}

	ensureDestLine := func() (string, error) {
		if destLineID != "" {
			return destLineID, nil
		}
		lines, err := svc.store.ListResearchLinesByScope(ctx, toID, projectID)
		if err != nil {
			return "", err
		}
		for _, l := range lines {
			if l.Status == "" || l.Status == "active" {
				destLineID = l.ID
				return destLineID, nil
			}
		}
		if len(lines) > 0 {
			destLineID = lines[0].ID
			return destLineID, nil
		}
		created, err := svc.store.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{
			ID:        revlabNewResearchID("rline"),
			TargetID:  toID,
			ProjectID: projectID,
			Title:     fmt.Sprintf("Inherited Research (%s)", fromID),
			Summary:   fmt.Sprintf("Research entries inherited from %s within project %s", fromID, projectID),
			Status:    "active",
		})
		if err != nil {
			return "", err
		}
		destLineID = created.ID
		createdLineID = created.ID
		return destLineID, nil
	}

	var toGraph *callgraph.Graph
	loadToGraphLocked := func() (*callgraph.Graph, error) {
		if toGraph != nil {
			return toGraph, nil
		}
		g, err := svc.store.LoadCallGraph(ctx, toID)
		if err != nil {
			return nil, err
		}
		toGraph = g
		return toGraph, nil
	}

	itemKey := func(itemID string) string {
		return projectID + "\x00" + fromID + "\x00" + toID + "\x00" + itemID
	}
	lookupAppliedRef := func(itemID string) (string, bool) {
		svc.inheritanceMu.Lock()
		ref, ok := svc.inheritanceApplied[itemKey(itemID)]
		svc.inheritanceMu.Unlock()
		return ref, ok
	}

	results := make([]revlabInheritanceApplyItemResult, 0, len(req.ItemIDs))
	appliedCount := 0
	skippedCount := 0
	failedCount := 0
	appliedIDs := make([]string, 0, len(req.ItemIDs))

	failBatch := func(item callgraph.InheritanceItem, targetRef, msg string) {
		rollbackBatch()
		failedCount++
		results = append(results, revlabInheritanceApplyItemResult{
			ItemID:       item.ID,
			ItemType:     item.ItemType,
			Bucket:       string(item.Bucket),
			Status:       "failed",
			Reason:       msg,
			TargetRef:    targetRef,
			TargetNodeID: item.TargetNodeID,
		})
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":          msg,
			"rolled_back":    true,
			"project_id":     projectID,
			"from_target_id": fromID,
			"to_target_id":   toID,
			"applied_count":  0,
			"skipped_count":  skippedCount,
			"failed_count":   failedCount,
			"results":        results,
		})
	}

	for _, itemID := range req.ItemIDs {
		item, ok := itemByID[itemID]
		if !ok {
			skippedCount++
			results = append(results, revlabInheritanceApplyItemResult{
				ItemID: itemID,
				Status: "skipped",
				Reason: "item not found in inheritance report",
			})
			continue
		}
		if item.Bucket == callgraph.BucketInvalidated || item.Bucket == callgraph.BucketNewFindings {
			skippedCount++
			results = append(results, revlabInheritanceApplyItemResult{
				ItemID:   item.ID,
				ItemType: item.ItemType,
				Bucket:   string(item.Bucket),
				Status:   "skipped",
				Reason:   fmt.Sprintf("bucket %q is not directly inheritable", item.Bucket),
			})
			continue
		}

		needsReview := item.Bucket == callgraph.BucketNeedsConfirm

		switch item.ItemType {
		case "semantic_name":
			if item.TargetNodeID == "" || item.SemanticName == "" {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:   item.ID,
					ItemType: item.ItemType,
					Bucket:   string(item.Bucket),
					Status:   "skipped",
					Reason:   "missing target node or semantic name",
				})
				continue
			}
			normTargetNode := callgraph.NormalizeNodeID(item.TargetNodeID)
			if prevSym, hasSym := existingSymByID[normTargetNode]; hasSym && prevSym.Reviewed {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:       item.ID,
					ItemType:     item.ItemType,
					Bucket:       string(item.Bucket),
					Status:       "skipped",
					TargetRef:    item.TargetNodeID,
					TargetNodeID: item.TargetNodeID,
					Reason:       "conflict: target node already has a human-reviewed symbol mapping",
				})
				continue
			}
			g, err := loadToGraphLocked()
			if err != nil {
				failBatch(item, item.TargetNodeID, "load target callgraph: "+err.Error())
				return
			}
			node, exists := g.Node(item.TargetNodeID)
			if !exists {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:       item.ID,
					ItemType:     item.ItemType,
					Bucket:       string(item.Bucket),
					Status:       "skipped",
					TargetRef:    item.TargetNodeID,
					TargetNodeID: item.TargetNodeID,
					Reason:       "target node not found in destination callgraph",
				})
				continue
			}
			// Idempotency check: if already inherited with identical provenance & semantic name, skip.
			if revlabMetaString(node.Meta, "inherited_from_target") == fromID &&
				revlabMetaString(node.Meta, "inherited_from_node") == item.SourceNodeID &&
				revlabMetaString(node.Meta, "semantic_name") == item.SemanticName {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:       item.ID,
					ItemType:     item.ItemType,
					Bucket:       string(item.Bucket),
					Status:       "skipped",
					TargetRef:    item.TargetNodeID,
					TargetNodeID: item.TargetNodeID,
					Reason:       "already inherited (idempotent duplicate)",
				})
				continue
			}

			// Snapshot previous symbol mapping for clean rollback if batch fails later.
			if prevSym, hasSym := existingSymByID[normTargetNode]; hasSym {
				prevSymSnapshots[normTargetNode] = prevSym
				hadPrevSym[normTargetNode] = true
			}
			if _, err := svc.store.UpsertSymbolMapping(ctx, revlabstore.SymbolMappingRecord{
				TargetID:     toID,
				SymbolID:     item.TargetNodeID,
				OriginalName: firstNonEmpty(node.Name, item.TargetNodeID),
				SemanticName: item.SemanticName,
				Comment:      fmt.Sprintf("Inherited from %s/%s (score=%.2f, bucket=%s)", fromID, item.SourceNodeID, item.MatchScore, item.Bucket),
				Reviewed:     false,
				Source:       "inherited",
			}); err != nil {
				failBatch(item, item.TargetNodeID, "persist inherited symbol mapping: "+err.Error())
				return
			}
			mutatedSymIDs = append(mutatedSymIDs, normTargetNode)

			// Stage explicit single-state-machine callgraph update (P1-05).
			upd := callgraph.NodeSemanticInheritanceUpdate{
				SemanticName:        item.SemanticName,
				InheritedFromTarget: fromID,
				InheritedFromNode:   item.SourceNodeID,
				InheritanceScore:    item.MatchScore,
				Reviewed:            false,
				NeedsReview:         needsReview,
			}
			g.ApplyNodeSemanticInheritance(item.TargetNodeID, upd)
			pendingGraphUpds[normTargetNode] = upd

			appliedCount++
			appliedIDs = append(appliedIDs, item.ID)
			appliedItemRefs[itemKey(item.ID)] = item.TargetNodeID
			results = append(results, revlabInheritanceApplyItemResult{
				ItemID:       item.ID,
				ItemType:     item.ItemType,
				Bucket:       string(item.Bucket),
				Status:       "applied",
				TargetRef:    item.TargetNodeID,
				TargetNodeID: item.TargetNodeID,
				NeedsReview:  needsReview,
			})

		case "research_entry":
			srcEntry, ok := bundle.entriesMap[item.SourceEntryID]
			if !ok {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:   item.ID,
					ItemType: item.ItemType,
					Bucket:   string(item.Bucket),
					Status:   "skipped",
					Reason:   "source research entry not found in project scope",
				})
				continue
			}
			// P1-04 defense-in-depth: never promote stale/conflicted source entries.
			srcStatus := revlabstore.DeriveLedgerStatus(srcEntry)
			if srcStatus == revlabstore.LedgerStatusStale || srcStatus == revlabstore.LedgerStatusConflicted {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:   item.ID,
					ItemType: item.ItemType,
					Bucket:   string(item.Bucket),
					Status:   "skipped",
					Reason:   fmt.Sprintf("source entry status %q cannot be promoted", srcStatus),
				})
				continue
			}
			// Item-level persistent idempotency dedupe.
			if prevCreatedID, dup := existingInheritedEntry[srcEntry.ID]; dup {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:       item.ID,
					ItemType:     item.ItemType,
					Bucket:       string(item.Bucket),
					Status:       "skipped",
					TargetRef:    prevCreatedID,
					TargetNodeID: item.TargetNodeID,
					CreatedID:    prevCreatedID,
					Reason:       "already inherited (idempotent duplicate)",
				})
				continue
			}
			lineID, err := ensureDestLine()
			if err != nil {
				failBatch(item, "", "ensure target research line: "+err.Error())
				return
			}
			newStatus := revlabstore.LedgerStatusEvidenced
			if needsReview || srcStatus == revlabstore.LedgerStatusDraft {
				newStatus = revlabstore.LedgerStatusDraft
			}
			meta := revlabSanitizeClientEntryMeta(srcEntry.Meta)
			if meta == nil {
				meta = make(map[string]any)
			}
			meta["inherited_from_target"] = fromID
			meta["inherited_from_entry"] = srcEntry.ID
			meta["inheritance_item_id"] = item.ID
			if item.SourceNodeID != "" {
				meta["inherited_from_node"] = item.SourceNodeID
			}
			if item.TargetNodeID != "" {
				meta["target_node_id"] = item.TargetNodeID
			}
			meta["inheritance_score"] = item.MatchScore
			meta["inheritance_bucket"] = string(item.Bucket)
			if needsReview || srcStatus == revlabstore.LedgerStatusDraft {
				meta["needs_review"] = true
			}

			newEntry := revlabstore.ResearchEntryRecord{
				ID:                 revlabNewResearchID("rent"),
				TargetID:           toID,
				LineID:             lineID,
				Kind:               srcEntry.Kind,
				Title:              srcEntry.Title,
				Body:               srcEntry.Body,
				Source:             srcEntry.Source,
				TaskID:             srcEntry.TaskID,
				LedgerStatus:       newStatus,
				ReviewedBy:         "",
				ReviewedAt:         nil,
				SupportingRefs:     append([]string(nil), srcEntry.SupportingRefs...),
				ContradictingRefs:  append([]string(nil), srcEntry.ContradictingRefs...),
				ApplicableTargetID: toID,
				NodeID:             item.TargetNodeID,
				EvidenceRefs:       append([]string(nil), srcEntry.EvidenceRefs...),
				Meta:               meta,
			}
			revlabstore.AppendEntryRevision(&newEntry, revlabstore.ResearchEntryRevision{
				Action:    "inherited",
				Actor:     actor,
				FromState: srcStatus,
				ToState:   newStatus,
				Note:      fmt.Sprintf("inherited from %s entry %s (bucket=%s, score=%.2f)", fromID, srcEntry.ID, item.Bucket, item.MatchScore),
				Timestamp: time.Now().UTC(),
			})
			saved, err := svc.store.UpsertResearchEntryByScope(ctx, projectID, newEntry)
			if err != nil {
				failBatch(item, "", "persist inherited research entry: "+err.Error())
				return
			}
			createdEntryIDs = append(createdEntryIDs, saved.ID)
			existingInheritedEntry[srcEntry.ID] = saved.ID
			appliedCount++
			appliedIDs = append(appliedIDs, item.ID)
			appliedItemRefs[itemKey(item.ID)] = saved.ID
			results = append(results, revlabInheritanceApplyItemResult{
				ItemID:       item.ID,
				ItemType:     item.ItemType,
				Bucket:       string(item.Bucket),
				Status:       "applied",
				TargetRef:    saved.ID,
				TargetNodeID: item.TargetNodeID,
				CreatedID:    saved.ID,
				NeedsReview:  needsReview || srcStatus == revlabstore.LedgerStatusDraft,
				LedgerStatus: saved.LedgerStatus,
			})

		case "struct_binding":
			srcStruct, ok := bundle.structsMap[item.StructID]
			if !ok {
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:   item.ID,
					ItemType: item.ItemType,
					Bucket:   string(item.Bucket),
					Status:   "skipped",
					Reason:   "source struct not found",
				})
				continue
			}
			// P1-06: Do NOT silently overwrite an existing struct with the same ID on toID.
			if existingSt, exists := existingToStructs[srcStruct.ID]; exists {
				reason := "conflict: struct with same id already exists on destination target"
				if prevRef, wasApplied := lookupAppliedRef(item.ID); wasApplied && prevRef == existingSt.ID {
					reason = "already inherited (idempotent duplicate)"
				}
				skippedCount++
				results = append(results, revlabInheritanceApplyItemResult{
					ItemID:       item.ID,
					ItemType:     item.ItemType,
					Bucket:       string(item.Bucket),
					Status:       "skipped",
					TargetRef:    existingSt.ID,
					TargetNodeID: item.TargetNodeID,
					CreatedID:    existingSt.ID,
					Reason:       reason,
				})
				continue
			}
			copiedFields := make([]callgraph.StructField, len(srcStruct.Fields))
			for i, f := range srcStruct.Fields {
				cf := f
				if len(f.NodeRefs) > 0 {
					remapped := make([]string, 0, len(f.NodeRefs))
					for _, ref := range f.NodeRefs {
						if mapped, ok := oldToNewNode[ref]; ok && mapped != "" {
							remapped = append(remapped, mapped)
						} else {
							remapped = append(remapped, ref)
						}
					}
					cf.NodeRefs = remapped
				}
				if needsReview {
					cf.Verified = false
				}
				copiedFields[i] = cf
			}
			saved, err := svc.store.UpsertStruct(ctx, revlabstore.StructRecord{
				ID:           srcStruct.ID,
				TargetID:     toID,
				Name:         srcStruct.Name,
				BaseAddr:     srcStruct.BaseAddr,
				ProtocolHint: srcStruct.ProtocolHint,
				Fields:       copiedFields,
			})
			if err != nil {
				failBatch(item, srcStruct.ID, "persist inherited struct: "+err.Error())
				return
			}
			createdStructIDs = append(createdStructIDs, saved.ID)
			existingToStructs[saved.ID] = saved
			appliedCount++
			appliedIDs = append(appliedIDs, item.ID)
			appliedItemRefs[itemKey(item.ID)] = saved.ID
			results = append(results, revlabInheritanceApplyItemResult{
				ItemID:       item.ID,
				ItemType:     item.ItemType,
				Bucket:       string(item.Bucket),
				Status:       "applied",
				TargetRef:    saved.ID,
				TargetNodeID: item.TargetNodeID,
				CreatedID:    saved.ID,
				NeedsReview:  needsReview,
			})

		default:
			skippedCount++
			results = append(results, revlabInheritanceApplyItemResult{
				ItemID:   item.ID,
				ItemType: item.ItemType,
				Bucket:   string(item.Bucket),
				Status:   "skipped",
				Reason:   "unsupported item type",
			})
		}
	}

	if len(pendingGraphUpds) > 0 {
		if err := svc.store.ApplyCallGraphSemanticInheritance(ctx, toID, pendingGraphUpds); err != nil {
			rollbackBatch()
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error":          "persist inherited callgraph semantics: " + err.Error(),
				"rolled_back":    true,
				"project_id":     projectID,
				"from_target_id": fromID,
				"to_target_id":   toID,
				"applied_count":  0,
				"skipped_count":  skippedCount,
				"failed_count":   len(pendingGraphUpds),
			})
			return
		}
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: toID,
		LineID:   destLineID,
		Kind:     "version_inheritance_applied",
		Title:    fmt.Sprintf("Applied %d inherited research item(s) from %s", appliedCount, fromID),
		Summary:  fmt.Sprintf("project=%s applied=%d skipped=%d failed=%d", projectID, appliedCount, skippedCount, failedCount),
		Payload: map[string]any{
			"project_id":      projectID,
			"from_target_id":  fromID,
			"to_target_id":    toID,
			"applied_count":   appliedCount,
			"skipped_count":   skippedCount,
			"failed_count":    failedCount,
			"applied_ids":     appliedIDs,
			"idempotency_key": idemKey,
			"actor":           actor,
		},
	})

	respBody := map[string]any{
		"project_id":     projectID,
		"from_target_id": fromID,
		"to_target_id":   toID,
		"applied_count":  appliedCount,
		"skipped_count":  skippedCount,
		"failed_count":   failedCount,
		"results":        results,
	}
	if idemKey != "" {
		respBody["idempotency_key"] = idemKey
	}
	rawResp, _ := json.Marshal(respBody)

	svc.inheritanceMu.Lock()
	if svc.inheritanceApplied == nil {
		svc.inheritanceApplied = make(map[string]string)
	}
	for k, ref := range appliedItemRefs {
		svc.inheritanceApplied[k] = ref
	}
	if fullIdemKey != "" && len(rawResp) > 0 {
		if svc.inheritanceIdemRes == nil {
			svc.inheritanceIdemRes = make(map[string][]byte)
		}
		svc.inheritanceIdemRes[fullIdemKey] = append(digest[:], rawResp...)
	}
	svc.inheritanceMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rawResp)
}
