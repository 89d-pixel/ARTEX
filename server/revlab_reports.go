package server

// RevLab Version Baselines, Regression Diff & Stale-Evidence Detection,
// Multi-Audience Report Export (rd | security | executive | ci SARIF 2.1.0),
// and Built-in Commercial Playbook Catalog.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabMaxBaselineBodyBytes = 64 << 10
	revlabSARIFSchemaURI       = "https://json.schemastore.org/sarif-2.1.0.json"
)

// ---------- Version Baselines & Regression ----------

// GET /api/revlab/targets/{id}/baselines
func (s *Server) revlabListBaselines(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	baselines, err := s.revlabSvc().store.ListBaselineSummaries(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list baselines: "+err.Error())
		return
	}
	if baselines == nil {
		baselines = []revlabstore.BaselineSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id": t.ID,
		"baselines": baselines,
	})
}

// POST /api/revlab/targets/{id}/baselines
func (s *Server) revlabCreateBaseline(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, revlabMaxBaselineBodyBytes)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid baseline JSON: "+err.Error())
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	g, err := svc.store.LoadCallGraph(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load call graph: "+err.Error())
		return
	}
	flows, err := s.revlabLoadFlows(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load flows: "+err.Error())
		return
	}
	syms, err := svc.store.ListSymbolMappings(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list symbol mappings: "+err.Error())
		return
	}
	reviewed := make(map[string]string)
	for _, sym := range syms {
		if sym.Reviewed && strings.TrimSpace(sym.SemanticName) != "" {
			reviewed[sym.SymbolID] = sym.SemanticName
		}
	}

	baseID := strings.TrimSpace(revlabCleanText(req.ID, 128))
	if baseID == "" {
		baseID = "base-" + randomHex(6)
	}
	label := strings.TrimSpace(revlabCleanText(req.Label, 256))
	if label == "" {
		label = fmt.Sprintf("%s (%s)", firstNonEmpty(t.Label, t.ID), time.Now().UTC().Format("2006-01-02"))
	}

	snap := callgraph.FreezeBaseline(baseID, label, t.SHA256, g, flows, reviewed)
	rec := revlabstore.BaselineRecord{
		ID:           snap.ID,
		TargetID:     t.ID,
		Label:        snap.Label,
		TargetSHA256: t.SHA256,
		NodeCount:    snap.NodeCount,
		EdgeCount:    snap.EdgeCount,
		Snapshot:     *snap,
		CreatedAt:    snap.CreatedAt,
	}
	saved, err := svc.store.CreateBaseline(ctx, rec)
	if err != nil {
		if strings.Contains(err.Error(), "already exists") {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "create baseline: "+err.Error())
		return
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		Kind:     "baseline_frozen",
		Title:    fmt.Sprintf("Frozen baseline %s", saved.Label),
		Summary:  fmt.Sprintf("%d nodes, %d edges, %d reviewed symbols", saved.NodeCount, saved.EdgeCount, len(reviewed)),
		Payload: map[string]any{
			"baseline_id":      saved.ID,
			"label":            saved.Label,
			"target_sha256":    saved.TargetSHA256,
			"node_count":       saved.NodeCount,
			"edge_count":       saved.EdgeCount,
			"reviewed_symbols": len(reviewed),
		},
	})

	writeJSON(w, http.StatusCreated, saved)
}

type revlabStaleEntryDTO struct {
	EntryID string `json:"entry_id"`
	LineID  string `json:"line_id"`
	Kind    string `json:"kind"`
	Title   string `json:"title"`
	Source  string `json:"source"`
	Reason  string `json:"reason"`
}

// POST /api/revlab/targets/{id}/regression
func (s *Server) revlabRunRegression(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		BaselineID       string `json:"baseline_id"`
		BaselineTargetID string `json:"baseline_target_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, revlabMaxBaselineBodyBytes)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid regression JSON: "+err.Error())
		return
	}
	baselineID := strings.TrimSpace(req.BaselineID)
	if baselineID == "" {
		writeErr(w, http.StatusBadRequest, "baseline_id is required")
		return
	}
	baseTargetID := strings.TrimSpace(req.BaselineTargetID)
	if baseTargetID == "" {
		baseTargetID = t.ID
	} else if err := revlabValidateTargetID(baseTargetID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid baseline_target_id: "+err.Error())
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	baseRec, found, err := svc.store.GetBaseline(ctx, baseTargetID, baselineID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load baseline: "+err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("baseline %q not found on target %q", baselineID, baseTargetID))
		return
	}

	g, err := svc.store.LoadCallGraph(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load call graph: "+err.Error())
		return
	}
	flows, err := s.revlabLoadFlows(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load flows: "+err.Error())
		return
	}
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}
	entries, err := svc.store.ListResearchEntriesByScope(ctx, t.ID, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list research entries: "+err.Error())
		return
	}

	// Build evidenceNodeLinks by correlating research entries against node IDs
	// from both the baseline snapshot and the current graph.
	knownNodes := make(map[string]struct{}, len(baseRec.Snapshot.NodeHashes)+g.NodeCount())
	for id := range baseRec.Snapshot.NodeHashes {
		knownNodes[id] = struct{}{}
	}
	for _, n := range g.Nodes() {
		knownNodes[n.ID] = struct{}{}
	}

	entryByID := make(map[string]revlabstore.ResearchEntryRecord, len(entries))
	evidenceNodeLinks := make(map[string][]string, len(entries))
	for _, e := range entries {
		entryByID[e.ID] = e
		haystack := strings.Join([]string{e.Source, e.Title, e.Body}, " ")
		for nid := range knownNodes {
			if nid != "" && strings.Contains(haystack, nid) {
				evidenceNodeLinks[e.ID] = append(evidenceNodeLinks[e.ID], nid)
			}
		}
	}

	diff := callgraph.DiffAgainstBaseline(&baseRec.Snapshot, t.ID, t.SHA256, g, flows, evidenceNodeLinks)

	staleEntries := make([]revlabStaleEntryDTO, 0, len(diff.StaleEvidenceIDs))
	for _, eid := range diff.StaleEvidenceIDs {
		if e, ok := entryByID[eid]; ok {
			staleEntries = append(staleEntries, revlabStaleEntryDTO{
				EntryID: e.ID,
				LineID:  e.LineID,
				Kind:    e.Kind,
				Title:   e.Title,
				Source:  e.Source,
				Reason:  "references node(s) removed, changed, or migrated since baseline " + baseRec.ID,
			})
		}
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		Kind:     "regression_diff",
		Title:    fmt.Sprintf("Regression diff against baseline %s", baseRec.Label),
		Summary:  diff.Summary,
		Payload: map[string]any{
			"baseline_id":        baseRec.ID,
			"baseline_target_id": baseTargetID,
			"added_nodes":        len(diff.AddedNodes),
			"removed_nodes":      len(diff.RemovedNodes),
			"changed_nodes":      len(diff.ChangedNodes),
			"migrated_nodes":     len(diff.MigratedNodes),
			"stale_entries":      len(staleEntries),
		},
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":          t.ID,
		"current_target_id":  t.ID,
		"baseline_id":        baseRec.ID,
		"baseline_label":     baseRec.Label,
		"baseline_target_id": baseTargetID,
		"diff":               diff,
		"stale_entries":      staleEntries,
	})
}

// ---------- Multi-Audience Report Export ----------

// revlabReportSource abstracts store reads for report export so production uses
// atomic GetReportWorkbenchSnapshot and tests can inject per-source faults safely.
type revlabReportSource interface {
	GetReportWorkbenchSnapshot(ctx context.Context, targetID string) (revlabstore.ReportWorkbenchSnapshot, error)
	GetTargetByID(ctx context.Context, id string) (revlabstore.TargetRecord, bool, error)
	LoadCallGraph(ctx context.Context, targetID string) (*callgraph.Graph, error)
	ListEntities(ctx context.Context, targetID, kind string) ([]revlabstore.EntityRecord, error)
	ListSymbolMappings(ctx context.Context, targetID string) ([]revlabstore.SymbolMappingRecord, error)
	ListStructs(ctx context.Context, targetID string) ([]revlabstore.StructRecord, error)
	ListVerificationPlans(ctx context.Context, targetID string) ([]revlabstore.VerificationPlan, error)
	ListResearchLinesByScope(ctx context.Context, targetID, projectID string) ([]revlabstore.ResearchLineRecord, error)
	ListResearchEntriesByScope(ctx context.Context, targetID, projectID string) ([]revlabstore.ResearchEntryRecord, error)
	TimelineStats(ctx context.Context, targetID string) (int64, map[string]int64, int64, error)
	LatestTimelineSeq(ctx context.Context, targetID string) (int64, error)
	GetTargetPolicy(ctx context.Context, targetID string) (revlabstore.TargetPolicy, error)
}

var revlabReportSourceOverrides sync.Map // map[*Server]revlabReportSource

func (s *Server) revlabReportStore() revlabReportSource {
	if ov, ok := revlabReportSourceOverrides.Load(s); ok {
		if src, ok := ov.(revlabReportSource); ok && src != nil {
			return src
		}
	}
	return s.revlabSvc().store
}

// ReportIntegrityManifest models four independent report truthfulness dimensions
// (completeness, evaluation_status, restore_health, snapshot_consistent) plus
// traceable counts and sequence boundaries across all 4 report audiences.
type ReportIntegrityManifest struct {
	TargetID                 string   `json:"target_id"`
	TargetSHA256             string   `json:"target_sha256"`
	Completeness             string   `json:"completeness"`
	EvaluationStatus         string   `json:"evaluation_status"`
	RestoreHealth            string   `json:"restore_health"`
	SnapshotConsistent       bool     `json:"snapshot_consistent"`
	BoundarySeq              int64    `json:"boundary_seq"`
	BoundarySeqEnd           int64    `json:"boundary_seq_end"`
	LatestSeq                int64    `json:"latest_seq"`
	TimelineWindow           string   `json:"timeline_window"`
	ExecutedPlans            int      `json:"executed_plans"`
	PendingPlans             int      `json:"pending_plans"`
	ExplicitPassPlans        int      `json:"explicit_pass_plans"`
	ProtectionTriggeredPlans int      `json:"protection_triggered_plans"`
	ConclusivePlans          int      `json:"conclusive_plans"`
	InconclusivePlans        int      `json:"inconclusive_plans"`
	FailedPlans              int      `json:"failed_plans"`
	RestoreFailedPlans       int      `json:"restore_failed_plans"`
	FailedSources            []string `json:"failed_sources"`
	GeneratedAt              string   `json:"generated_at"`
}

type revlabRemediationItem struct {
	Priority string `json:"priority"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type revlabReportAssessment struct {
	Manifest              ReportIntegrityManifest
	VerdictCounts         map[string]int
	ServerRPCCount        int
	ConflictCount         int
	GapCount              int
	VulnerableCount       int
	StabilityBugCount     int
	RemediationPriorities []revlabRemediationItem
	Conclusion            string
	CleanVerified         bool
}

type revlabReportData struct {
	Target             *revlabstore.TargetRecord
	Graph              *callgraph.Graph
	Flows              []callgraph.FeatureFlow
	Symbols            []revlabstore.SymbolMappingRecord
	Structs            []revlabstore.StructRecord
	Plans              []revlabstore.VerificationPlan
	Lines              []revlabstore.ResearchLineRecord
	Entries            []revlabstore.ResearchEntryRecord
	TotalEvents        int64
	TimelineByKind     map[string]int64
	LatestTimelineSeq  int64
	BoundarySeq        int64
	BoundarySeqEnd     int64
	SnapshotConsistent bool
	Policy             revlabstore.TargetPolicy
	FailedSources      []string
}

func decodeFlowsFromEntities(ents []revlabstore.EntityRecord) ([]callgraph.FeatureFlow, error) {
	flows := make([]callgraph.FeatureFlow, 0, len(ents))
	var decodeErrs []string
	for i, e := range ents {
		entLabel := firstNonEmpty(strings.TrimSpace(e.ID), strings.TrimSpace(e.Name), fmt.Sprintf("index=%d", i))
		raw, err := json.Marshal(e.Attrs)
		if err != nil {
			decodeErrs = append(decodeErrs, fmt.Sprintf("entity %s marshal: %v", entLabel, err))
			continue
		}
		var f callgraph.FeatureFlow
		if err := json.Unmarshal(raw, &f); err != nil {
			decodeErrs = append(decodeErrs, fmt.Sprintf("entity %s unmarshal: %v", entLabel, err))
			continue
		}
		if strings.TrimSpace(f.ID) == "" {
			decodeErrs = append(decodeErrs, fmt.Sprintf("entity %s missing flow id", entLabel))
			continue
		}
		flows = append(flows, f)
	}
	sort.SliceStable(flows, func(i, j int) bool { return flows[i].ID < flows[j].ID })
	if len(decodeErrs) > 0 {
		return flows, fmt.Errorf("%d corrupted flow entity(ies): %s", len(decodeErrs), strings.Join(decodeErrs, "; "))
	}
	return flows, nil
}

func loadRevlabReportData(ctx context.Context, src revlabReportSource, targetID, projectID string) revlabReportData {
	// Primary path: single point-in-time snapshot (single RLock in memory,
	// single REPEATABLE READ READ ONLY tx in PostgreSQL).
	if snap, err := src.GetReportWorkbenchSnapshot(ctx, targetID); err == nil {
		g := snap.Graph
		if g == nil {
			g = callgraph.New(targetID)
		}
		byKind := snap.TimelineByKind
		if byKind == nil {
			byKind = map[string]int64{}
		}
		failedSources := make([]string, 0)
		flows, flowDecodeErr := decodeFlowsFromEntities(snap.FlowEntities)
		if flowDecodeErr != nil {
			failedSources = append(failedSources, fmt.Sprintf("flow_entities_decode: %v", flowDecodeErr))
		}
		scopedLines := make([]revlabstore.ResearchLineRecord, 0, len(snap.ResearchLines))
		allowedLines := make(map[string]bool, len(snap.ResearchLines))
		for _, l := range snap.ResearchLines {
			if l.ProjectID == projectID {
				scopedLines = append(scopedLines, l)
				allowedLines[l.ID] = true
			}
		}
		scopedEntries := make([]revlabstore.ResearchEntryRecord, 0, len(snap.ResearchEntries))
		for _, e := range snap.ResearchEntries {
			if allowedLines[e.LineID] {
				scopedEntries = append(scopedEntries, e)
			}
		}
		return revlabReportData{
			Target:             snap.Target,
			Graph:              g,
			Flows:              flows,
			Symbols:            snap.SymbolMappings,
			Structs:            snap.Structs,
			Plans:              snap.VerificationPlans,
			Lines:              scopedLines,
			Entries:            scopedEntries,
			TotalEvents:        snap.TotalEvents,
			TimelineByKind:     byKind,
			LatestTimelineSeq:  snap.LatestTimelineSeq,
			BoundarySeq:        snap.BoundarySeq,
			BoundarySeqEnd:     snap.BoundarySeqEnd,
			SnapshotConsistent: snap.SnapshotConsistent,
			Policy:             snap.Policy,
			FailedSources:      failedSources,
		}
	} else {
		// Fallback per-source path when the atomic snapshot fails (so we can
		// pinpoint exact failed_sources for 503 reporting or allow_partial=1).
		failedSources := make([]string, 0)
		recordSourceErr := func(name string, srcErr error) {
			if srcErr != nil {
				failedSources = append(failedSources, fmt.Sprintf("%s: %v", name, srcErr))
			}
		}

		seqBefore, beforeErr := src.LatestTimelineSeq(ctx, targetID)
		var targetPtr *revlabstore.TargetRecord
		if tRec, found, tErr := src.GetTargetByID(ctx, targetID); tErr != nil {
			recordSourceErr("target", tErr)
		} else if found {
			targetPtr = &tRec
		}
		g, gErr := src.LoadCallGraph(ctx, targetID)
		recordSourceErr("callgraph", gErr)
		if g == nil {
			g = callgraph.New(targetID)
		}
		flowEnts, flowErr := src.ListEntities(ctx, targetID, revlabFlowEntityKind)
		recordSourceErr("flows", flowErr)
		flows, flowDecodeErr := decodeFlowsFromEntities(flowEnts)
		recordSourceErr("flow_entities_decode", flowDecodeErr)
		syms, symErr := src.ListSymbolMappings(ctx, targetID)
		recordSourceErr("symbols", symErr)
		structs, structErr := src.ListStructs(ctx, targetID)
		recordSourceErr("structs", structErr)
		plans, planErr := src.ListVerificationPlans(ctx, targetID)
		recordSourceErr("verifications", planErr)
		lines, lineErr := src.ListResearchLinesByScope(ctx, targetID, projectID)
		recordSourceErr("research_lines", lineErr)
		entries, entryErr := src.ListResearchEntriesByScope(ctx, targetID, projectID)
		recordSourceErr("research_entries", entryErr)
		totalEvents, timelineByKind, latestTimelineSeq, tlErr := src.TimelineStats(ctx, targetID)
		recordSourceErr("timeline_stats", tlErr)
		if timelineByKind == nil {
			timelineByKind = map[string]int64{}
		}
		policy, polErr := src.GetTargetPolicy(ctx, targetID)
		recordSourceErr("target_policy", polErr)
		seqAfter, afterErr := src.LatestTimelineSeq(ctx, targetID)

		if len(failedSources) == 0 {
			recordSourceErr("snapshot", err)
		}
		boundaryStart := seqBefore
		boundaryEnd := seqAfter
		if beforeErr != nil {
			boundaryStart = latestTimelineSeq
		}
		if afterErr != nil {
			boundaryEnd = latestTimelineSeq
		}
		snapshotConsistent := len(failedSources) == 0 && beforeErr == nil && afterErr == nil && boundaryStart == boundaryEnd
		return revlabReportData{
			Target:             targetPtr,
			Graph:              g,
			Flows:              flows,
			Symbols:            syms,
			Structs:            structs,
			Plans:              plans,
			Lines:              lines,
			Entries:            entries,
			TotalEvents:        totalEvents,
			TimelineByKind:     timelineByKind,
			LatestTimelineSeq:  latestTimelineSeq,
			BoundarySeq:        boundaryStart,
			BoundarySeqEnd:     boundaryEnd,
			SnapshotConsistent: snapshotConsistent,
			Policy:             policy,
			FailedSources:      failedSources,
		}
	}
}

func isPlanExecuted(p revlabstore.VerificationPlan) bool {
	status := strings.ToLower(strings.TrimSpace(p.Status))
	verdict := strings.ToLower(strings.TrimSpace(p.Verdict))
	switch status {
	case "draft", "pending", "pending_approval", "approved", "running":
		return false
	case "completed", "failed", "error":
		return true
	default:
		return verdict != ""
	}
}

func planHasFailedTrialRestore(p revlabstore.VerificationPlan) bool {
	if p.Results == nil {
		return false
	}
	rawTrials, ok := p.Results["trials"]
	if !ok || rawTrials == nil {
		return false
	}
	switch ts := rawTrials.(type) {
	case []revlabVerificationTrial:
		for _, tr := range ts {
			if tr.RestoredOK != nil && !*tr.RestoredOK {
				return true
			}
		}
	case []map[string]any:
		for _, m := range ts {
			if b, ok := m["restored_ok"].(bool); ok && !b {
				return true
			}
		}
	case []any:
		for _, item := range ts {
			if m, ok := item.(map[string]any); ok {
				if b, ok := m["restored_ok"].(bool); ok && !b {
					return true
				}
			}
		}
	}
	return false
}

// inspectPlanRestoreStatus classifies an executed plan's restoration state into
// "restore_failed", "restore_pending", "restored_ok", or "not_applicable".
func inspectPlanRestoreStatus(p revlabstore.VerificationPlan) string {
	if planHasFailedTrialRestore(p) {
		return "restore_failed"
	}
	rs := strings.ToLower(strings.TrimSpace(p.RestoreStatus))
	switch rs {
	case "failed", "dirty", "restore_failed", "error":
		return "restore_failed"
	case "pending", "unknown":
		return "restore_pending"
	case "verified", "restored_ok", "ok", "restored":
		return "restored_ok"
	case "not_needed", "not_applicable", "n/a", "":
		if !isReadOnlyVerificationMode(p.Mode) {
			return "restore_pending"
		}
		return "not_applicable"
	default:
		return "restore_pending"
	}
}

type planClassification int

const (
	planClassUnexecuted planClassification = iota
	planClassExecutionFailed
	planClassInconclusive
	planClassVulnerable
	planClassStabilityBug
	planClassServerAuth
	planClassProtectionTriggered
	planClassPass
)

func classifyVerificationPlan(p revlabstore.VerificationPlan) planClassification {
	if !isPlanExecuted(p) {
		return planClassUnexecuted
	}
	status := strings.ToLower(strings.TrimSpace(p.Status))
	verdict := strings.ToLower(strings.TrimSpace(p.Verdict))
	if status == "failed" || status == "error" || verdict == "failed" || verdict == "error" {
		return planClassExecutionFailed
	}
	switch verdict {
	case "", "inconclusive", "pending", "unknown", "skipped", "not_applicable":
		return planClassInconclusive
	case "client-trust-flaw", "client_trust_flaw", "vulnerable", "confirmed", "fail":
		return planClassVulnerable
	case "stability-logic-bug", "stability_logic_bug", "bug-confirmed", "bug_confirmed", "crash":
		return planClassStabilityBug
	case "server-authoritative", "server_authoritative", "server_enforced", "dual_enforced":
		return planClassServerAuth
	case "protection-triggered", "protection_triggered", "protected":
		return planClassProtectionTriggered
	case "verified-safe", "verified_safe", "verified-clean", "verified_clean",
		"clean", "safe", "pass", "passed", "no-issue", "no_issue", "expected",
		"confirmed-safe", "confirmed_safe":
		return planClassPass
	default:
		// Fail closed: unknown verdicts are never silently treated as passing.
		return planClassInconclusive
	}
}

func ensureTargetPackedGap(t revlabstore.TargetRecord, label string, g *callgraph.Graph, proj *callgraph.TopicProjection) {
	if !t.IsPacked || proj == nil {
		return
	}
	for _, gap := range proj.Gaps {
		if gap.Reason == callgraph.GapPacked {
			return
		}
	}
	if g != nil {
		for _, n := range g.Nodes() {
			if src, _ := n.Meta["runtime_dump_source"].(string); strings.TrimSpace(src) != "" {
				return
			}
		}
	}
	anchor := "target:" + t.ID
	if g != nil {
		for _, n := range g.Nodes() {
			if n.ID != "" {
				anchor = n.ID
				break
			}
		}
	}
	proj.Gaps = append(proj.Gaps, callgraph.GapAnchor{
		ID:              "gap:packed:" + t.ID,
		AnchorNodeID:    anchor,
		Reason:          callgraph.GapPacked,
		Summary:         fmt.Sprintf("Target %s is marked packed; static disassembly may omit decrypted runtime code.", label),
		SuggestedAction: "Capture and ingest an authorized runtime memory/DEX/ELF dump via ingest-dump to close packed coverage gaps.",
	})
	proj.Stats.GapCount = len(proj.Gaps)
}

func evaluateReportAssessment(
	t revlabstore.TargetRecord,
	proj *callgraph.TopicProjection,
	data revlabReportData,
) revlabReportAssessment {
	completeness := "complete"
	if len(data.FailedSources) > 0 {
		completeness = "partial"
	}

	verdictCounts := map[string]int{
		"client-trust-flaw":    0,
		"stability-logic-bug":  0,
		"protection-triggered": 0,
		"server-authoritative": 0,
		"inconclusive":         0,
		"execution-failed":     0,
		"pass":                 0,
	}

	var (
		executedPlans            int
		pendingPlans             int
		explicitPassPlans        int
		protectionTriggeredPlans int
		conclusivePlans          int
		inconclusivePlans        int
		failedPlans              int
		restoreFailedPlans       int
		restorePendingPlans      int
		restoreOKPlans           int
		vulnerableCount          int
		stabilityBugCount        int
	)

	for _, p := range data.Plans {
		cls := classifyVerificationPlan(p)
		if cls == planClassUnexecuted {
			pendingPlans++
			continue
		}
		executedPlans++
		switch cls {
		case planClassExecutionFailed:
			failedPlans++
			verdictCounts["execution-failed"]++
		case planClassInconclusive:
			inconclusivePlans++
			verdictCounts["inconclusive"]++
		case planClassVulnerable:
			conclusivePlans++
			vulnerableCount++
			verdictCounts["client-trust-flaw"]++
		case planClassStabilityBug:
			conclusivePlans++
			stabilityBugCount++
			verdictCounts["stability-logic-bug"]++
		case planClassServerAuth:
			conclusivePlans++
			explicitPassPlans++
			verdictCounts["server-authoritative"]++
		case planClassProtectionTriggered:
			conclusivePlans++
			protectionTriggeredPlans++
			verdictCounts["protection-triggered"]++
		case planClassPass:
			conclusivePlans++
			explicitPassPlans++
			verdictCounts["pass"]++
		}

		switch inspectPlanRestoreStatus(p) {
		case "restore_failed":
			restoreFailedPlans++
		case "restore_pending":
			restorePendingPlans++
		case "restored_ok":
			restoreOKPlans++
		}
	}

	restoreHealth := "not_applicable"
	switch {
	case restoreFailedPlans > 0:
		restoreHealth = "restore_failed"
	case restorePendingPlans > 0:
		restoreHealth = "restore_pending"
	case restoreOKPlans > 0:
		restoreHealth = "restored_ok"
	}

	evaluationStatus := "not_evaluated"
	switch {
	case executedPlans == 0:
		evaluationStatus = "not_evaluated"
	case failedPlans > 0:
		evaluationStatus = "execution_failed"
	case conclusivePlans == 0:
		evaluationStatus = "inconclusive"
	case pendingPlans > 0 || inconclusivePlans > 0 || restoreFailedPlans > 0 || restorePendingPlans > 0:
		evaluationStatus = "partially_evaluated"
	default:
		evaluationStatus = "verified"
	}

	serverRPCCount := 0
	for _, n := range proj.Nodes {
		if revlabMetaBool(n.Meta, "is_server_rpc") || revlabMetaBool(n.Meta, "authority_audit") {
			serverRPCCount++
		}
	}

	failedSourcesCopy := append([]string{}, data.FailedSources...)
	if failedSourcesCopy == nil {
		failedSourcesCopy = []string{}
	}

	manifest := ReportIntegrityManifest{
		TargetID:                 t.ID,
		TargetSHA256:             t.SHA256,
		Completeness:             completeness,
		EvaluationStatus:         evaluationStatus,
		RestoreHealth:            restoreHealth,
		SnapshotConsistent:       data.SnapshotConsistent,
		BoundarySeq:              data.BoundarySeq,
		BoundarySeqEnd:           data.BoundarySeqEnd,
		LatestSeq:                data.LatestTimelineSeq,
		TimelineWindow:           "all_time",
		ExecutedPlans:            executedPlans,
		PendingPlans:             pendingPlans,
		ExplicitPassPlans:        explicitPassPlans,
		ProtectionTriggeredPlans: protectionTriggeredPlans,
		ConclusivePlans:          conclusivePlans,
		InconclusivePlans:        inconclusivePlans,
		FailedPlans:              failedPlans,
		RestoreFailedPlans:       restoreFailedPlans,
		FailedSources:            failedSourcesCopy,
		GeneratedAt:              time.Now().UTC().Format(time.RFC3339),
	}

	remediation := make([]revlabRemediationItem, 0)
	if completeness != "complete" {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "critical",
			Title:    "Restore Failed Data Sources",
			Detail:   fmt.Sprintf("One or more authoritative data sources failed to load (%s); restore store health and re-export before release decisions.", strings.Join(failedSourcesCopy, "; ")),
		})
	}
	if restoreHealth == "restore_failed" {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "critical",
			Title:    "Remediate Target State Restoration Failure",
			Detail:   fmt.Sprintf("%d executed verification plan(s) failed state restoration (restore_status=failed/dirty or trial restored_ok=false); clean and re-verify target environment immediately.", restoreFailedPlans),
		})
	}
	if vulnerableCount > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "critical",
			Title:    "Enforce Server-Side Authority",
			Detail:   fmt.Sprintf("Move trust decisions identified in %d client-trust-flaw/vulnerable verification(s) onto authoritative backend validation.", vulnerableCount),
		})
	}
	if stabilityBugCount > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "high",
			Title:    "Fix Boundary & Fault Conditions",
			Detail:   fmt.Sprintf("Resolve %d crash/logic bug(s) surfaced by boundary emulation and fault testing.", stabilityBugCount),
		})
	}
	if failedPlans > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "high",
			Title:    "Investigate Failed Verification Executions",
			Detail:   fmt.Sprintf("%d verification plan(s) encountered execution failures; repair harness/target issues and re-run to obtain conclusive verdicts.", failedPlans),
		})
	}
	if pendingPlans > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Execute Remaining Verification Plans",
			Detail:   fmt.Sprintf("%d unexecuted verification plan(s) remain (draft/pending/approved/running); complete execution before release sign-off.", pendingPlans),
		})
	}
	if protectionTriggeredPlans > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Review Runtime Protection / Anti-Tamper Triggers",
			Detail:   fmt.Sprintf("Protection or anti-tamper mechanisms triggered during %d executed verification plan(s) and require manual security review before sign-off.", protectionTriggeredPlans),
		})
	}
	if inconclusivePlans > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Resolve Inconclusive Verification Plans",
			Detail:   fmt.Sprintf("%d executed verification plan(s) returned inconclusive verdicts; re-run with full call-stack attribution and instrumentation.", inconclusivePlans),
		})
	}
	if restoreHealth == "restore_pending" {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Confirm Controlled Test Restoration",
			Detail:   "One or more executed controlled verification plans still have pending restore confirmation; verify clean target state.",
		})
	}
	if serverRPCCount > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Audit ServerRPC Surface",
			Detail:   fmt.Sprintf("Complete authorization verification across %d identified ServerRPC method(s).", serverRPCCount),
		})
	}
	if proj.ConflictCount > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Reconcile Static/Dynamic Evidence Conflicts",
			Detail:   fmt.Sprintf("Investigate %d static-vs-dynamic call-graph conflict(s) to confirm true runtime behavior.", proj.ConflictCount),
		})
	}
	if proj.Stats.GapCount > 0 {
		remediation = append(remediation, revlabRemediationItem{
			Priority: "medium",
			Title:    "Close Analysis Blind Spots",
			Detail:   fmt.Sprintf("Address %d explicit gap anchor(s) (packed, reflection, or unobserved boundaries) in the next test cycle.", proj.Stats.GapCount),
		})
	}

	// CRITICAL RULE (G1 / P0-01): Only declare verified clean when ALL
	// truthfulness invariants strictly hold.
	cleanVerified := completeness == "complete" &&
		manifest.SnapshotConsistent &&
		evaluationStatus == "verified" &&
		executedPlans > 0 &&
		explicitPassPlans == executedPlans &&
		pendingPlans == 0 &&
		inconclusivePlans == 0 &&
		failedPlans == 0 &&
		protectionTriggeredPlans == 0 &&
		(restoreHealth == "restored_ok" || restoreHealth == "not_applicable") &&
		vulnerableCount == 0 &&
		stabilityBugCount == 0 &&
		serverRPCCount == 0 &&
		proj.ConflictCount == 0 &&
		proj.Stats.GapCount == 0 &&
		len(remediation) == 0

	var conclusion string
	switch {
	case cleanVerified:
		conclusion = "Verified clean across executed checks with no critical findings open; maintain baseline regression tracking across upcoming releases."
	case completeness != "complete":
		conclusion = "Report Incomplete (incomplete_data): one or more authoritative data sources failed to load; restore failed sources and re-export before making release decisions."
	case restoreHealth == "restore_failed":
		conclusion = "Restore Failed (restore_failed): target state restoration failed on one or more executed verification plans; remediate target state before sign-off."
	case evaluationStatus == "not_evaluated":
		conclusion = "Not Yet Verified (not_evaluated): zero verification plans have been executed for this target; schedule verification before release sign-off."
	case evaluationStatus == "execution_failed":
		conclusion = "Execution Failed (execution_failed): one or more verification plans failed during execution; resolve execution errors and re-run before release sign-off."
	case evaluationStatus == "inconclusive":
		conclusion = "Inconclusive (inconclusive): executed verification plans produced no conclusive verdicts; re-run with complete instrumentation and call-stack attribution."
	case evaluationStatus == "partially_evaluated":
		conclusion = "Partially Evaluated (partially_evaluated): some verification checks completed conclusively while other plans remain unexecuted, inconclusive, or pending restoration; finish verification before release sign-off."
	case vulnerableCount > 0 || stabilityBugCount > 0:
		conclusion = "Defects Confirmed: executed verification checks surfaced confirmed security or stability defects requiring remediation before release."
	case protectionTriggeredPlans > 0:
		conclusion = "Manual Security Review Required (protection_triggered): protection/anti-tamper mechanisms triggered during verification and require manual security review before sign-off."
	case len(remediation) > 0:
		conclusion = "Open Audit Items Remain: resolve listed remediation priorities (blind-spot gaps, evidence conflicts, or unaudited ServerRPC endpoints) before release sign-off."
	default:
		conclusion = "Snapshot Boundary Drift Detected: re-export on a quiescent target for formal release sign-off."
	}

	return revlabReportAssessment{
		Manifest:              manifest,
		VerdictCounts:         verdictCounts,
		ServerRPCCount:        serverRPCCount,
		ConflictCount:         proj.ConflictCount,
		GapCount:              proj.Stats.GapCount,
		VulnerableCount:       vulnerableCount,
		StabilityBugCount:     stabilityBugCount,
		RemediationPriorities: remediation,
		Conclusion:            conclusion,
		CleanVerified:         cleanVerified,
	}
}

func renderIntegrityManifestMarkdown(manifest ReportIntegrityManifest) string {
	var b strings.Builder
	failedStr := "none"
	if len(manifest.FailedSources) > 0 {
		failedStr = strings.Join(manifest.FailedSources, "; ")
	}
	b.WriteString("## Traceability & Integrity Manifest\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Target ID | `%s` |\n", manifest.TargetID)
	fmt.Fprintf(&b, "| Target SHA-256 | `%s` |\n", firstNonEmpty(manifest.TargetSHA256, "unknown"))
	fmt.Fprintf(&b, "| Completeness | `%s` |\n", manifest.Completeness)
	fmt.Fprintf(&b, "| Evaluation Status | `%s` |\n", manifest.EvaluationStatus)
	fmt.Fprintf(&b, "| Restore Health | `%s` |\n", manifest.RestoreHealth)
	fmt.Fprintf(&b, "| Snapshot Consistent | `%t` |\n", manifest.SnapshotConsistent)
	fmt.Fprintf(&b, "| Boundary Seq | `%d`..`%d` (latest: `%d`) |\n", manifest.BoundarySeq, manifest.BoundarySeqEnd, manifest.LatestSeq)
	fmt.Fprintf(&b, "| Timeline Window | `%s` |\n", manifest.TimelineWindow)
	fmt.Fprintf(&b, "| Verification Plans | executed=%d, pending=%d, explicit_pass=%d, protection_triggered=%d, conclusive=%d, inconclusive=%d, failed=%d, restore_failed=%d |\n",
		manifest.ExecutedPlans, manifest.PendingPlans, manifest.ExplicitPassPlans, manifest.ProtectionTriggeredPlans,
		manifest.ConclusivePlans, manifest.InconclusivePlans, manifest.FailedPlans, manifest.RestoreFailedPlans)
	fmt.Fprintf(&b, "| Failed Sources | %s |\n", failedStr)
	fmt.Fprintf(&b, "| Generated At | `%s` |\n\n", manifest.GeneratedAt)

	rawManifest, _ := json.Marshal(manifest)
	fmt.Fprintf(&b, "<!-- revlab-integrity-manifest: %s -->\n", string(rawManifest))
	return b.String()
}

// A clean technical assessment alone does not establish that the ledger in
// this report has been reviewed. Check the same snapshot used by the renderer.
func revlabReportDeliveryReady(targetID, projectID string, data revlabReportData, assessment revlabReportAssessment) bool {
	if !assessment.CleanVerified || !assessment.Manifest.SnapshotConsistent || assessment.Manifest.Completeness != "complete" ||
		len(data.FailedSources) != 0 || data.Graph == nil || len(data.Entries) == 0 {
		return false
	}
	lines := make(map[string]bool, len(data.Lines))
	for _, line := range data.Lines {
		if line.ID == "" || line.TargetID != targetID || line.ProjectID != projectID || lines[line.ID] {
			return false
		}
		lines[line.ID] = true
	}
	hasFact := false
	for _, e := range data.Entries {
		if !lines[e.LineID] || e.TargetID != targetID || (e.ApplicableTargetID != "" && e.ApplicableTargetID != targetID) ||
			(e.Kind != "fact" && e.Kind != "checkpoint") || revlabstore.DeriveLedgerStatus(e) != revlabstore.LedgerStatusReviewed ||
			(strings.TrimSpace(e.Title) == "" && strings.TrimSpace(e.Body) == "") || len(revlabAnalysisNodes(data.Graph, e)) == 0 {
			return false
		}
		hasFact = hasFact || e.Kind == "fact"
	}
	return hasFact
}

// GET /api/revlab/targets/{id}/export-report?audience=rd|security|executive|ci&delivery=preview|formal
func (s *Server) revlabExportReport(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	audience := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("audience")))
	if audience == "" {
		audience = "rd"
	}
	switch audience {
	case "rd", "security", "executive", "ci":
	default:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid audience %q (want rd, security, executive, or ci)", audience))
		return
	}

	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}

	ctx := r.Context()
	q := r.URL.Query()
	delivery := q.Get("delivery")
	if len(q["delivery"]) > 1 || len(q["project_id"]) > 1 || len(q["audience"]) > 1 || (delivery != "" && delivery != "preview" && delivery != "formal") {
		writeErr(w, http.StatusBadRequest, "invalid or ambiguous report scope or delivery mode")
		return
	}
	formal := delivery == "formal"
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Revlab-Report-Delivery", "preview")
	allowPartial := !formal && (q.Get("allow_partial") == "1" || strings.EqualFold(q.Get("allow_partial"), "true"))
	data := loadRevlabReportData(ctx, s.revlabReportStore(), t.ID, projectID)
	// P1-02: Use authoritative target metadata captured inside the exact same
	// atomic snapshot so SHA256, IsPacked, and Label cannot skew across reads.
	if data.Target != nil {
		t = *data.Target
	}

	audit, auditErr := s.runtimeAudit(ctx, recoveryScope{t.ID, projectID, t.SHA256})
	if auditErr != nil {
		data.FailedSources = append(data.FailedSources, "runtime_archive")
	}
	// P0-01: Never silently turn data-source read failures into a clean report.
	if len(data.FailedSources) > 0 && !allowPartial {
		w.Header().Set("X-Revlab-Report-Integrity-Status", "failed:blocked")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":               "report generation blocked: one or more authoritative data sources failed to load (pass allow_partial=1 for a clearly marked partial preview)",
			"completeness":        "failed",
			"failed_sources":      data.FailedSources,
			"snapshot_consistent": false,
		})
		return
	}

	reviewedMap := make(map[string]bool)
	for _, sym := range data.Symbols {
		if sym.Reviewed {
			reviewedMap[sym.SymbolID] = true
			if sym.OriginalName != "" {
				reviewedMap[sym.OriginalName] = true
			}
		}
	}
	label := firstNonEmpty(t.Label, t.ID)
	proj := callgraph.ProjectTopicGraphWithOptions(data.Graph, callgraph.LensSecurityAudit, revlabTargetTopicOptions(t, true, reviewedMap))
	ensureTargetPackedGap(t, label, data.Graph, proj)
	assess := evaluateReportAssessment(t, proj, data)
	if audit.Conflicts > 0 || audit.Gaps > 0 || auditErr != nil {
		assess.CleanVerified = false
		assess.Manifest.EvaluationStatus = "inconclusive"
		assess.Conclusion = "Runtime evidence requires review"
	}
	manifest := assess.Manifest

	w.Header().Set("X-Revlab-Report-Integrity-Status", fmt.Sprintf("%s:%s", manifest.Completeness, manifest.EvaluationStatus))
	deliveryReady := revlabReportDeliveryReady(t.ID, projectID, data, assess)
	if formal {
		if !deliveryReady {
			writeErr(w, http.StatusConflict, "formal delivery requires a complete verified snapshot and reviewed research evidence")
			return
		}
		w.Header().Set("X-Revlab-Report-Delivery", "formal")
	}
	rawDownload := r.URL.Query().Get("raw") == "1" || strings.EqualFold(r.URL.Query().Get("raw"), "true")

	switch audience {
	case "rd":
		md := renderRDMarkdownReport(t, label, data.Graph, data.Flows, proj, data.Structs, data.Plans, data.Lines, data.Entries, assess)
		md += audit.markdown()
		if manifest.Completeness != "complete" {
			md = fmt.Sprintf("> **WARNING: PARTIAL REPORT** — Failed data sources: %s\n\n", strings.Join(manifest.FailedSources, "; ")) + md
		}
		filename := revlabAudienceFilename(label, t.ID, "rd", "md")
		if rawDownload {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, md)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"target_id":      t.ID,
			"audience":       "rd",
			"filename":       filename,
			"content_type":   "text/markdown",
			"integrity":      manifest,
			"clean_verified": assess.CleanVerified,
			"conclusion":     assess.Conclusion,
			"markdown":       md,
		})

	case "security":
		verifiedSyms := make([]revlabstore.SymbolMappingRecord, 0)
		for _, sym := range data.Symbols {
			if sym.Reviewed {
				verifiedSyms = append(verifiedSyms, sym)
			}
		}
		if rawDownload {
			filename := revlabAudienceFilename(label, t.ID, "security", "json")
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		graphSummary := map[string]any{
			"stats":          proj.Stats,
			"conflict_count": proj.ConflictCount,
			"gaps":           proj.Gaps,
			"flows_count":    len(data.Flows),
		}
		secPayload := map[string]any{
			"runtime_audit":  audit,
			"project_id":     projectID,
			"delivery_ready": deliveryReady,
			"audience":       "security",
			"generated_at":   manifest.GeneratedAt,
			"target_id":      t.ID,
			"target_sha256":  t.SHA256,
			"integrity":      manifest,
			"assessment": map[string]any{
				"completeness":           manifest.Completeness,
				"evaluation_status":      manifest.EvaluationStatus,
				"restore_health":         manifest.RestoreHealth,
				"clean_verified":         assess.CleanVerified,
				"conclusion":             assess.Conclusion,
				"verdict_counts":         assess.VerdictCounts,
				"remediation_priorities": assess.RemediationPriorities,
			},
			"target": map[string]any{
				"id":       t.ID,
				"label":    label,
				"kind":     t.Kind,
				"platform": t.Platform,
				"sha256":   t.SHA256,
			},
			"policy":           revlabTargetPolicyResponse(data.Policy),
			"graph_summary":    graphSummary,
			"verified_symbols": verifiedSyms,
			"structs":          data.Structs,
			"verifications":    data.Plans,
			"timeline_summary": map[string]any{
				"window":       "all_time",
				"total_events": data.TotalEvents,
				"latest_seq":   data.LatestTimelineSeq,
				"boundary_seq": data.BoundarySeq,
				"boundary_end": data.BoundarySeqEnd,
				"by_kind":      data.TimelineByKind,
			},
			"research_entries": data.Entries,
		}
		if proj.ProtectionSummary != nil && len(proj.ProtectionSummary.DetectedTechniques) > 0 {
			graphSummary["detected_techniques"] = proj.ProtectionSummary.DetectedTechniques
			secPayload["detected_techniques"] = proj.ProtectionSummary.DetectedTechniques
		}
		writeJSON(w, http.StatusOK, secPayload)

	case "executive":
		rawBody := renderExecutiveMarkdownBody(t, label, proj, assess) + audit.markdown()
		redactedBody, redactedCount := revlabRedactEgressText(rawBody)
		execManifest := manifest
		if len(manifest.FailedSources) > 0 {
			redSources := make([]string, len(manifest.FailedSources))
			for i, fs := range manifest.FailedSources {
				rfs, n := revlabRedactEgressText(fs)
				redSources[i] = rfs
				redactedCount += n
			}
			execManifest.FailedSources = redSources
		}
		redactedMD := redactedBody + "\n" + renderIntegrityManifestMarkdown(execManifest)
		filename := revlabAudienceFilename(label, t.ID, "executive", "md")
		if rawDownload {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, redactedMD)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"target_id":      t.ID,
			"audience":       "executive",
			"filename":       filename,
			"content_type":   "text/markdown",
			"redacted_count": redactedCount,
			"integrity":      execManifest,
			"clean_verified": assess.CleanVerified,
			"conclusion":     assess.Conclusion,
			"markdown":       redactedMD,
		})

	case "ci":
		sarif := buildSARIFReport(t, label, data.Graph, proj, data.Plans, assess)
		w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
		if rawDownload {
			filename := revlabAudienceFilename(label, t.ID, "ci", "sarif.json")
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(sarif)
	}
}

func revlabAudienceFilename(label, targetID, audience, ext string) string {
	base := strings.Trim(revlabReportNameUnsafe.ReplaceAllString(label, "_"), "._-")
	if base == "" {
		base = targetID
	}
	if len(base) > 64 {
		base = base[:64]
	}
	return fmt.Sprintf("%s-%s-report.%s", base, audience, ext)
}

func renderRDMarkdownReport(
	t revlabstore.TargetRecord,
	label string,
	g *callgraph.Graph,
	flows []callgraph.FeatureFlow,
	proj *callgraph.TopicProjection,
	structs []revlabstore.StructRecord,
	plans []revlabstore.VerificationPlan,
	lines []revlabstore.ResearchLineRecord,
	entries []revlabstore.ResearchEntryRecord,
	assess revlabReportAssessment,
) string {
	var b strings.Builder
	m := assess.Manifest
	fmt.Fprintf(&b, "# R&D Reverse-Engineering & Verification Report: %s\n\n", label)
	fmt.Fprintf(&b, "- **Target ID**: `%s`\n", t.ID)
	fmt.Fprintf(&b, "- **SHA-256**: `%s`\n", firstNonEmpty(t.SHA256, "unknown"))
	fmt.Fprintf(&b, "- **Platform / Kind**: `%s` / `%s`\n", t.Platform, t.Kind)
	fmt.Fprintf(&b, "- **Data Completeness**: `%s`\n", m.Completeness)
	fmt.Fprintf(&b, "- **Evaluation Status**: `%s`\n", m.EvaluationStatus)
	fmt.Fprintf(&b, "- **Restore Health**: `%s`\n", m.RestoreHealth)
	fmt.Fprintf(&b, "- **Generated At**: %s\n\n", m.GeneratedAt)

	fmt.Fprintf(&b, "> **Assessment**: %s\n\n", assess.Conclusion)

	b.WriteString("## 1. Call Graph Coverage\n\n")
	fmt.Fprintf(&b, "| Metric | Count |\n|---|---|\n")
	fmt.Fprintf(&b, "| Total Nodes | %d |\n", proj.Stats.TotalNodes)
	fmt.Fprintf(&b, "| Total Edges | %d |\n", proj.Stats.TotalEdges)
	fmt.Fprintf(&b, "| Static Fact Nodes | %d |\n", proj.Stats.StaticFactNodes)
	fmt.Fprintf(&b, "| Dynamic Verified Nodes | %d |\n", proj.Stats.DynamicVerifiedNodes)
	fmt.Fprintf(&b, "| Human Reviewed Nodes | %d |\n", proj.Stats.HumanReviewedNodes)
	fmt.Fprintf(&b, "| Evidence Conflicts | %d |\n", proj.ConflictCount)
	fmt.Fprintf(&b, "| Explicit Blind-Spot Gaps | %d |\n\n", proj.Stats.GapCount)

	if proj.ProtectionSummary != nil && len(proj.ProtectionSummary.DetectedTechniques) > 0 {
		b.WriteString("## Detected Protection Techniques\n\n")
		b.WriteString("| Technique | Label | Group | Status | Evidence Nodes | Dynamic Verified | Signals |\n|---|---|---|---|---|---|---|\n")
		for _, tech := range proj.ProtectionSummary.DetectedTechniques {
			fmt.Fprintf(&b, "| `%s` | %s | `%s` | `%s` | %d | %d | %s |\n",
				tech.ID, tech.Label, tech.Group, tech.Status, tech.EvidenceNodeCount, tech.DynamicVerifiedCount, strings.Join(tech.MatchedSignals, ", "))
		}
		b.WriteString("\n")
	}

	if len(flows) > 0 {
		b.WriteString("## 2. Feature Flows\n\n")
		for _, f := range flows {
			fmt.Fprintf(&b, "### %s (`%s`)\n", firstNonEmpty(f.Title, f.ID), f.ID)
			if f.Summary != "" {
				fmt.Fprintf(&b, "%s\n\n", f.Summary)
			}
			for i, step := range f.Steps {
				fmt.Fprintf(&b, "%d. %s\n", i+1, step)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## 3. Verification Findings & Reproduction Checklist\n\n")
	fmt.Fprintf(&b, "- Executed: **%d** | Pending: **%d** | Explicit Pass: **%d** | Protection Triggered: **%d** | Conclusive: **%d** | Inconclusive: **%d** | Execution Failed: **%d** | Restore Failed: **%d**\n\n",
		m.ExecutedPlans, m.PendingPlans, m.ExplicitPassPlans, m.ProtectionTriggeredPlans,
		m.ConclusivePlans, m.InconclusivePlans, m.FailedPlans, m.RestoreFailedPlans)
	if len(assess.RemediationPriorities) > 0 {
		for _, item := range assess.RemediationPriorities {
			fmt.Fprintf(&b, "- **[%s] %s**: %s\n", strings.ToUpper(item.Priority), item.Title, item.Detail)
		}
		b.WriteString("\n")
	}
	if len(plans) == 0 {
		b.WriteString("_No verification plans executed yet._\n\n")
	} else {
		for _, p := range plans {
			fmt.Fprintf(&b, "- [ ] **%s** (`%s`) — Mode: `%s`, Status: `%s`, Verdict: **%s**, Restore: `%s`\n",
				p.Title, p.ID, p.Mode, p.Status, firstNonEmpty(p.Verdict, "pending"), firstNonEmpty(p.RestoreStatus, "n/a"))
			if p.NodeID != "" {
				fmt.Fprintf(&b, "  - Anchor Node: `%s`\n", p.NodeID)
			}
			if reason, _ := p.Attribution["reason"].(string); reason != "" {
				fmt.Fprintf(&b, "  - Attribution: %s\n", reason)
			}
		}
		b.WriteString("\n")
	}

	if len(structs) > 0 {
		b.WriteString("## 4. Reconstructed Memory / Protocol Structs\n\n")
		for _, st := range structs {
			fmt.Fprintf(&b, "### `%s` (%d fields)\n\n```c\n%s```\n\n", st.Name, len(st.Fields), callgraph.ExportCHeader(st.ToStructDef()))
		}
	}

	if len(proj.Gaps) > 0 || proj.ConflictCount > 0 {
		b.WriteString("## 5. Evidence Warnings & Blind Spots\n\n")
		for _, gap := range proj.Gaps {
			fmt.Fprintf(&b, "- **%s** on `%s`: %s — _Action_: %s\n", gap.Reason, gap.AnchorNodeID, gap.Summary, gap.SuggestedAction)
		}
		for _, tn := range proj.Nodes {
			if tn.Evidence.Conflict {
				fmt.Fprintf(&b, "- **conflict** on `%s`: %s\n", tn.ID, firstNonEmpty(tn.Evidence.ConflictReason, "static vs dynamic conflict"))
			}
		}
		b.WriteString("\n")
	}

	if len(lines) > 0 || len(entries) > 0 {
		b.WriteString("## 6. Research Notes Summary\n\n")
		fmt.Fprintf(&b, "Active research lines: %d | Evidence entries: %d\n\n", len(lines), len(entries))
		for _, e := range entries {
			fmt.Fprintf(&b, "- **[%s]** %s (`%s`): %s\n", e.Kind, e.Title, e.Source, truncateText(e.Body, 200))
		}
		b.WriteString("\n")
	}

	b.WriteString(renderIntegrityManifestMarkdown(m))

	_ = g
	return b.String()
}

func renderExecutiveMarkdownBody(
	t revlabstore.TargetRecord,
	label string,
	proj *callgraph.TopicProjection,
	assess revlabReportAssessment,
) string {
	m := assess.Manifest
	vc := assess.VerdictCounts

	var b strings.Builder
	fmt.Fprintf(&b, "# Executive Security & Reverse-Engineering Summary: %s\n\n", label)
	fmt.Fprintf(&b, "- **Asset Fingerprint (SHA-256)**: `%s`\n", firstNonEmpty(t.SHA256, "n/a"))
	fmt.Fprintf(&b, "- **Platform**: `%s` (`%s`)\n", t.Platform, t.Kind)
	fmt.Fprintf(&b, "- **Data Completeness**: `%s`\n", m.Completeness)
	fmt.Fprintf(&b, "- **Evaluation Status**: `%s`\n", m.EvaluationStatus)
	fmt.Fprintf(&b, "- **Restore Health**: `%s`\n", m.RestoreHealth)
	fmt.Fprintf(&b, "- **Verification Plans Executed**: %d (pending=%d, explicit_pass=%d, protection_triggered=%d, conclusive=%d, inconclusive=%d, failed=%d, restore_failed=%d)\n",
		m.ExecutedPlans, m.PendingPlans, m.ExplicitPassPlans, m.ProtectionTriggeredPlans,
		m.ConclusivePlans, m.InconclusivePlans, m.FailedPlans, m.RestoreFailedPlans)
	fmt.Fprintf(&b, "- **Report Date**: %s\n\n", time.Now().UTC().Format("2006-01-02"))
	if len(m.FailedSources) > 0 {
		fmt.Fprintf(&b, "> **INCOMPLETE DATA WARNING**: Some sources could not be read (%s). Do not treat zero counts as verified absence of risk.\n\n", strings.Join(m.FailedSources, "; "))
	}

	b.WriteString("## Risk Distribution\n\n")
	type riskRow struct {
		label    string
		count    int
		severity string
	}
	riskRows := []riskRow{
		{"Client-Trust Flaws / Vulnerable Checks", vc["client-trust-flaw"], "Critical"},
		{"Stability / Logic Bugs", vc["stability-logic-bug"], "High"},
		{"Verification Restore Failures", m.RestoreFailedPlans, "Critical"},
		{"Verification Execution Failures", m.FailedPlans, "High"},
		{"Unexecuted / Pending Verification Plans", m.PendingPlans, "Medium"},
		{"Inconclusive Verification Plans", m.InconclusivePlans, "Medium"},
		{"Self-Protection Triggers Requiring Review", m.ProtectionTriggeredPlans, "Medium"},
		{"ServerRPC Endpoints Requiring Audit", assess.ServerRPCCount, "Medium"},
		{"Static/Dynamic Evidence Conflicts", proj.ConflictCount, "Medium"},
		{"Server-Authoritative Controls Verified", vc["server-authoritative"], "Info"},
	}
	var nonZeroRows []riskRow
	for _, row := range riskRows {
		if row.count > 0 {
			nonZeroRows = append(nonZeroRows, row)
		}
	}
	if len(nonZeroRows) > 0 {
		b.WriteString("| Finding Category | Count | Severity |\n|---|---|---|\n")
		for _, row := range nonZeroRows {
			fmt.Fprintf(&b, "| %s | %d | %s |\n", row.label, row.count, row.severity)
		}
		b.WriteString("\n")
	} else {
		b.WriteString("_No non-zero risk counts recorded._\n\n")
	}

	if proj.ProtectionSummary != nil && len(proj.ProtectionSummary.DetectedTechniques) > 0 {
		b.WriteString("## Detected Protection Techniques\n\n")
		b.WriteString("| Technique | Label | Group | Status | Evidence Nodes |\n|---|---|---|---|---|\n")
		for _, tech := range proj.ProtectionSummary.DetectedTechniques {
			fmt.Fprintf(&b, "| `%s` | %s | `%s` | `%s` | %d |\n",
				tech.ID, tech.Label, tech.Group, tech.Status, tech.EvidenceNodeCount)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Analysis Coverage & Open Gaps\n\n")
	covPct := 0.0
	if proj.Stats.TotalNodes > 0 {
		covPct = float64(proj.Stats.DynamicVerifiedNodes) * 100.0 / float64(proj.Stats.TotalNodes)
	}
	fmt.Fprintf(&b, "- **Analyzed Symbols**: %d total (%d dynamically verified, %.1f%% runtime coverage; %d analyst-reviewed)\n",
		proj.Stats.TotalNodes, proj.Stats.DynamicVerifiedNodes, covPct, proj.Stats.HumanReviewedNodes)
	fmt.Fprintf(&b, "- **Open Visibility Gaps**: %d\n\n", proj.Stats.GapCount)

	b.WriteString("## Remediation Priorities\n\n")
	if len(assess.RemediationPriorities) > 0 {
		for i, item := range assess.RemediationPriorities {
			fmt.Fprintf(&b, "%d. **[%s] %s**: %s\n", i+1, strings.ToUpper(item.Priority), item.Title, item.Detail)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "**Overall Conclusion**: %s\n", assess.Conclusion)

	return b.String()
}

func buildSARIFReport(
	t revlabstore.TargetRecord,
	label string,
	g *callgraph.Graph,
	proj *callgraph.TopicProjection,
	plans []revlabstore.VerificationPlan,
	assess revlabReportAssessment,
) map[string]any {
	rules := []map[string]any{
		{
			"id":                   "REVLAB-001",
			"name":                 "VerificationDefect",
			"shortDescription":     map[string]any{"text": "Vulnerable or failing verification verdict (client-trust flaw, stability/crash defect)"},
			"defaultConfiguration": map[string]any{"level": "error"},
		},
		{
			"id":                   "REVLAB-002",
			"name":                 "VerificationRestoreFailure",
			"shortDescription":     map[string]any{"text": "Controlled verification plan failed target state restoration"},
			"defaultConfiguration": map[string]any{"level": "error"},
		},
		{
			"id":                   "REVLAB-003",
			"name":                 "VerificationInconclusiveOrFailed",
			"shortDescription":     map[string]any{"text": "Verification plan failed execution, produced an inconclusive verdict, or triggered runtime protection requiring manual review"},
			"defaultConfiguration": map[string]any{"level": "warning"},
		},
		{
			"id":                   "REVLAB-004",
			"name":                 "ServerRPCAuthorityAudit",
			"shortDescription":     map[string]any{"text": "ServerRPC endpoint requires server-side authority validation audit"},
			"defaultConfiguration": map[string]any{"level": "warning"},
		},
		{
			"id":                   "REVLAB-005",
			"name":                 "AnalysisCoverageGap",
			"shortDescription":     map[string]any{"text": "Explicit unanalyzed blind spot or discontinuity (packed, reflection, async, unobserved)"},
			"defaultConfiguration": map[string]any{"level": "note"},
		},
		{
			"id":                   "REVLAB-006",
			"name":                 "GraphEvidenceConflict",
			"shortDescription":     map[string]any{"text": "Conflict between static call-graph analysis and dynamic observation"},
			"defaultConfiguration": map[string]any{"level": "warning"},
		},
	}

	artifactURI := firstNonEmpty(t.RelPath, label, t.ID)
	results := make([]map[string]any, 0)

	makeLocation := func(nodeID, symbol, filePath string) []map[string]any {
		uri := firstNonEmpty(filePath, artifactURI)
		loc := map[string]any{
			"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": uri},
			},
		}
		if nodeID != "" || symbol != "" {
			loc["logicalLocations"] = []map[string]any{
				{
					"name":               firstNonEmpty(symbol, nodeID),
					"fullyQualifiedName": firstNonEmpty(nodeID, symbol),
					"kind":               "function",
				},
			}
		}
		return []map[string]any{loc}
	}

	resolveNodeFile := func(nodeID string) (string, string) {
		if g != nil && nodeID != "" {
			if n, ok := g.Node(nodeID); ok {
				return firstNonEmpty(n.FilePath, n.Pkg), firstNonEmpty(n.Name, n.ID)
			}
		}
		return "", nodeID
	}

	for _, p := range plans {
		cls := classifyVerificationPlan(p)
		if cls == planClassUnexecuted {
			continue
		}
		nodeFile, nodeSym := resolveNodeFile(p.NodeID)
		reason, _ := p.Attribution["reason"].(string)

		switch cls {
		case planClassVulnerable, planClassStabilityBug:
			msg := fmt.Sprintf("Verification plan %q (%s) reported %s", p.Title, p.ID, firstNonEmpty(p.Verdict, "defect"))
			if reason != "" {
				msg += ": " + reason
			}
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-001",
				"level":     "error",
				"message":   map[string]any{"text": msg},
				"locations": makeLocation(p.NodeID, firstNonEmpty(nodeSym, p.Title), nodeFile),
				"properties": map[string]any{
					"plan_id":        p.ID,
					"mode":           p.Mode,
					"verdict":        p.Verdict,
					"restore_status": p.RestoreStatus,
				},
			})
		case planClassExecutionFailed, planClassInconclusive:
			msg := fmt.Sprintf("Verification plan %q (%s) ended with status=%s verdict=%s", p.Title, p.ID, p.Status, firstNonEmpty(p.Verdict, "inconclusive"))
			if reason != "" {
				msg += ": " + reason
			}
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-003",
				"level":     "warning",
				"message":   map[string]any{"text": msg},
				"locations": makeLocation(p.NodeID, firstNonEmpty(nodeSym, p.Title), nodeFile),
				"properties": map[string]any{
					"plan_id":        p.ID,
					"mode":           p.Mode,
					"status":         p.Status,
					"verdict":        p.Verdict,
					"restore_status": p.RestoreStatus,
				},
			})
		case planClassProtectionTriggered:
			msg := fmt.Sprintf("Verification plan %q (%s) triggered protection/anti-tamper mechanisms (verdict=%s) and requires manual security review before sign-off", p.Title, p.ID, firstNonEmpty(p.Verdict, "protection-triggered"))
			if reason != "" {
				msg += ": " + reason
			}
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-003",
				"level":     "warning",
				"message":   map[string]any{"text": msg},
				"locations": makeLocation(p.NodeID, firstNonEmpty(nodeSym, p.Title), nodeFile),
				"properties": map[string]any{
					"plan_id":              p.ID,
					"mode":                 p.Mode,
					"status":               p.Status,
					"verdict":              p.Verdict,
					"restore_status":       p.RestoreStatus,
					"protection_triggered": true,
				},
			})
		}

		if inspectPlanRestoreStatus(p) == "restore_failed" {
			msg := fmt.Sprintf("Verification plan %q (%s) failed target state restoration (restore_status=%s)", p.Title, p.ID, firstNonEmpty(p.RestoreStatus, "failed"))
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-002",
				"level":     "error",
				"message":   map[string]any{"text": msg},
				"locations": makeLocation(p.NodeID, firstNonEmpty(nodeSym, p.Title), nodeFile),
				"properties": map[string]any{
					"plan_id":        p.ID,
					"mode":           p.Mode,
					"restore_status": p.RestoreStatus,
				},
			})
		}
	}

	for _, tn := range proj.Nodes {
		if tn.Evidence.Conflict {
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-006",
				"level":     "warning",
				"message":   map[string]any{"text": fmt.Sprintf("Evidence conflict on node %s: %s", tn.ID, firstNonEmpty(tn.Evidence.ConflictReason, "static vs dynamic mismatch"))},
				"locations": makeLocation(tn.ID, firstNonEmpty(tn.SemanticName, tn.Name), firstNonEmpty(tn.FilePath, tn.Pkg)),
			})
		}
		if revlabMetaBool(tn.Meta, "is_server_rpc") || revlabMetaBool(tn.Meta, "authority_audit") {
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-004",
				"level":     "warning",
				"message":   map[string]any{"text": fmt.Sprintf("ServerRPC %s requires server-side parameter and authority verification", firstNonEmpty(tn.SemanticName, tn.Name, tn.ID))},
				"locations": makeLocation(tn.ID, firstNonEmpty(tn.SemanticName, tn.Name), firstNonEmpty(tn.FilePath, tn.Pkg)),
			})
		}
	}

	for _, gap := range proj.Gaps {
		gapFile, gapSym := resolveNodeFile(gap.AnchorNodeID)
		results = append(results, map[string]any{
			"ruleId":    "REVLAB-005",
			"level":     "note",
			"message":   map[string]any{"text": fmt.Sprintf("Coverage gap (%s) at %s: %s", gap.Reason, firstNonEmpty(gap.AnchorNodeID, gap.ID), gap.Summary)},
			"locations": makeLocation(firstNonEmpty(gap.AnchorNodeID, gap.ID), firstNonEmpty(gapSym, gap.ID), gapFile),
			"properties": map[string]any{
				"gap_reason":       gap.Reason,
				"suggested_action": gap.SuggestedAction,
			},
		})
	}

	hasDetectedTechs := proj.ProtectionSummary != nil && len(proj.ProtectionSummary.DetectedTechniques) > 0
	if hasDetectedTechs {
		rules = append(rules, map[string]any{
			"id":                   "REVLAB-007",
			"name":                 "DetectedProtectionTechnique",
			"shortDescription":     map[string]any{"text": "Data-driven protection, obfuscation, or packing technique detected on target"},
			"defaultConfiguration": map[string]any{"level": "note"},
		})
		for _, tech := range proj.ProtectionSummary.DetectedTechniques {
			anchorID := ""
			if len(tech.RepresentativeNodeIDs) > 0 {
				anchorID = tech.RepresentativeNodeIDs[0]
			}
			nodeFile, nodeSym := resolveNodeFile(anchorID)
			results = append(results, map[string]any{
				"ruleId":    "REVLAB-007",
				"level":     "note",
				"message":   map[string]any{"text": fmt.Sprintf("Detected protection technique %s (%s, group=%s, status=%s, evidence_nodes=%d)", tech.ID, tech.Label, tech.Group, tech.Status, tech.EvidenceNodeCount)},
				"locations": makeLocation(firstNonEmpty(anchorID, tech.ID), firstNonEmpty(nodeSym, tech.Label), nodeFile),
				"properties": map[string]any{
					"technique_id":           tech.ID,
					"technique_label":        tech.Label,
					"technique_group":        tech.Group,
					"status":                 tech.Status,
					"evidence_node_count":    tech.EvidenceNodeCount,
					"dynamic_verified_count": tech.DynamicVerifiedCount,
					"matched_signals":        tech.MatchedSignals,
				},
			})
		}
	}

	sort.SliceStable(results, func(i, j int) bool {
		ri, _ := results[i]["ruleId"].(string)
		rj, _ := results[j]["ruleId"].(string)
		return ri < rj
	})

	m := assess.Manifest
	execSuccessful := m.Completeness == "complete" && m.EvaluationStatus != "execution_failed"
	runProps := map[string]any{
		"target_id":      t.ID,
		"target_label":   label,
		"target_sha256":  t.SHA256,
		"integrity":      m,
		"conclusion":     assess.Conclusion,
		"clean_verified": assess.CleanVerified,
	}
	if hasDetectedTechs {
		runProps["detected_techniques"] = proj.ProtectionSummary.DetectedTechniques
	}

	return map[string]any{
		"$schema": revlabSARIFSchemaURI,
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "ARTEX RevLab",
						"version":        "2.0.0",
						"informationUri": "https://artex.local/revlab",
						"rules":          rules,
					},
				},
				"invocations": []map[string]any{
					{
						"executionSuccessful": execSuccessful,
						"endTimeUtc":          m.GeneratedAt,
					},
				},
				"properties": runProps,
				"results":    results,
			},
		},
	}
}

// ---------- Built-in Commercial Playbooks ----------

type revlabPlaybookStep struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Action      string `json:"action"`
	Description string `json:"description"`
}

type revlabPlaybook struct {
	ID              string               `json:"id"`
	Title           string               `json:"title"`
	Name            string               `json:"name"`
	Category        string               `json:"category"`
	Summary         string               `json:"summary"`
	RecommendedLens callgraph.TopicLens  `json:"recommended_lens"`
	RequiredTools   []string             `json:"required_tools"`
	Steps           []revlabPlaybookStep `json:"steps"`
	PromptTemplate  string               `json:"prompt_template"`
	PromptTemplates []string             `json:"prompt_templates"`
}

// revlabPlaybookToolsForTarget returns format/platform-appropriate tooling for
// a playbook so Windows PE / Linux ELF / iOS Mach-O / Firmware targets never
// list Android-only tools like jadx/adb.
func revlabPlaybookToolsForTarget(playbookID string, t revlabstore.TargetRecord) []string {
	kind := strings.ToLower(strings.TrimSpace(string(t.Kind)))
	plat := strings.ToLower(strings.TrimSpace(string(t.Platform)))
	isPE := kind == "pe" || kind == "exe" || kind == "dll" || kind == "sys" || plat == "windows"
	isApple := kind == "ipa" || kind == "macho" || kind == "dylib" || plat == "ios" || plat == "macos"
	isFirmware := kind == "firmware" || kind == "bin" || kind == "img" || kind == "fw" || plat == "firmware" || plat == "embedded"
	isELF := kind == "elf" || kind == "so" || plat == "linux"
	isAndroid := kind == "apk" || kind == "dex" || plat == "android"

	switch playbookID {
	case "feature-implementation":
		switch {
		case isPE:
			return []string{"ida", "neverd", "ghidra", "x64dbg", "frida"}
		case isApple:
			return []string{"ida", "neverd", "ghidra", "lldb", "frida"}
		case isFirmware:
			return []string{"ghidra", "ida", "neverd", "unicorn"}
		case isELF && !isAndroid:
			return []string{"ida", "neverd", "ghidra", "gdb", "frida"}
		default:
			return []string{"jadx", "ida", "neverd", "adb", "frida"}
		}
	case "game-skill-audit":
		switch {
		case isPE:
			return []string{"il2cppdumper", "ida", "neverd", "x64dbg", "frida"}
		case isApple:
			return []string{"il2cppdumper", "ida", "neverd", "lldb", "frida"}
		default:
			return []string{"il2cppdumper", "ida", "neverd", "ghidra", "frida"}
		}
	case "self-protection-map":
		switch {
		case isPE:
			return []string{"ida", "neverd", "ghidra", "x64dbg", "frida"}
		case isApple:
			return []string{"ida", "neverd", "ghidra", "lldb", "frida"}
		case isFirmware:
			return []string{"ghidra", "ida", "neverd", "unicorn"}
		case isELF && !isAndroid:
			return []string{"ida", "neverd", "ghidra", "gdb", "frida"}
		default:
			return []string{"jadx", "ida", "neverd", "adb", "frida"}
		}
	case "legacy-takeover":
		switch {
		case isPE:
			return []string{"ida", "neverd", "ghidra", "unicorn"}
		case isApple:
			return []string{"ida", "neverd", "ghidra", "lldb", "unicorn"}
		case isFirmware:
			return []string{"ghidra", "ida", "neverd", "unicorn"}
		case isELF && !isAndroid:
			return []string{"ida", "neverd", "ghidra", "unicorn"}
		default:
			return []string{"ida", "ghidra", "jadx", "unicorn"}
		}
	default:
		return []string{"ida", "neverd", "ghidra"}
	}
}

// GET /api/revlab/playbooks[?target_id=...]
func (s *Server) revlabListPlaybooks(w http.ResponseWriter, r *http.Request) {
	playbooks := []revlabPlaybook{
		{
			ID:              "feature-implementation",
			Title:           "Feature Implementation & Protocol Recovery",
			Name:            "Feature Implementation & Protocol Recovery",
			Category:        "rd_understanding",
			Summary:         "Trace a target feature from entrypoint through native/runtime bridges to network serialization and recover structured request/response schemas.",
			RecommendedLens: callgraph.LensFeatureTrace,
			RequiredTools:   []string{"jadx", "ida", "adb", "frida"},
			Steps: []revlabPlaybookStep{
				{ID: "static-skeleton", Title: "Extract Static Call-Graph Skeleton", Action: "analyze_static", Description: "Build the initial multi-layer static graph and inspect entry/bridge/sink clusters."},
				{ID: "action-diff", Title: "Capture Baseline vs Triggered Action Diff", Action: "locate_diff", Description: "Record idle baseline trace and feature-triggered trace to isolate exclusive feature functions (T \\ B)."},
				{ID: "packet-backtrace", Title: "Correlate Outbound Packet Call Stack", Action: "packet_backtrace", Description: "Link observed network requests back to caller frames and verify serialization paths."},
				{ID: "struct-decode", Title: "Recover Payload Struct & Export C/Python", Action: "struct_decode", Description: "Define or auto-infer packet struct fields in the ReClass inspector and export typed parsers."},
			},
			PromptTemplates: []string{
				"Explain the end-to-end data transformation from entry point to network sink for the selected node.",
				"Derive the binary wire layout from the pseudocode offsets and generate a StructDef JSON.",
			},
		},
		{
			ID:              "game-skill-audit",
			Title:           "Game Skill & ServerRPC Authority Audit",
			Name:            "Game Skill & ServerRPC Authority Audit",
			Category:        "security_audit",
			Summary:         "Import Unity IL2CPP or Unreal SDK metadata, surface ServerRPC boundaries, and verify server-side authority on authorized test builds.",
			RecommendedLens: callgraph.LensSecurityAudit,
			RequiredTools:   []string{"il2cppdumper", "ida", "ghidra", "frida"},
			Steps: []revlabPlaybookStep{
				{ID: "adapter-import", Title: "Import Engine Metadata (Unity IL2CPP / Unreal SDK)", Action: "adapter_import", Description: "Ingest script.json or UE SDK JSON to populate managed/native mappings and flag ServerRPC endpoints."},
				{ID: "watchpoint", Title: "Map Cooldown / Damage State Watchpoints", Action: "watchpoint", Description: "Locate all writers to skill cooldown, ammo, or damage structs via memory watchpoints."},
				{ID: "policy-auth", Title: "Confirm Authorized Test Policy", Action: "update_policy", Description: "Explicitly mark the self-owned test target as auth_mode=authorized_test before creating controlled checks."},
				{ID: "dual-side-verify", Title: "Execute Approved Dual-Side Authority Verification", Action: "run_verification", Description: "Run approval-gated verification with strict call-stack attribution to classify server-authoritative vs client-trust-flaw."},
			},
			PromptTemplates: []string{
				"Audit this ServerRPC handler for client-trusted parameters (cooldown, position, damage, currency) and propose a verification matrix.",
				"Summarize all call-stack-attributed verification outcomes into a CI SARIF security report.",
			},
		},
		{
			ID:              "self-protection-map",
			Title:           "Self-Protection & Anti-Tamper Coverage Map",
			Name:            "Self-Protection & Anti-Tamper Coverage Map",
			Category:        "hardening_audit",
			Summary:         "Map anti-debug, anti-hook, packer/VM, and integrity checks across early startup and runtime phases to evaluate defensive coverage.",
			RecommendedLens: callgraph.LensProtectionMap,
			RequiredTools:   []string{"jadx", "ida", "ghidra", "adb", "frida"},
			Steps: []revlabPlaybookStep{
				{ID: "protection-lens", Title: "Project Protection-Map Topic Lens", Action: "topic_lens", Description: "Switch to protection-map lens to group anti_debug, anti_hook, packer_vm, and integrity_sink swimlanes."},
				{ID: "gap-review", Title: "Inspect Packed & Reflection Gap Anchors", Action: "inspect_gaps", Description: "Review explicit GapAnchors where static disassembly is obscured by packing or reflective loading."},
				{ID: "dump-ingest", Title: "Re-Ingest Unpacked Runtime Dump", Action: "ingest_dump", Description: "Feed authorized unpacked DEX/ELF/PE dumps back into the static call graph and resolve static-vs-dump conflicts."},
				{ID: "exec-report", Title: "Export Executive Hardening Summary", Action: "export_report", Description: "Generate a redacted executive report detailing defensive coverage and remaining protection blind spots."},
			},
			PromptTemplates: []string{
				"Inventory every anti-debug, anti-hook, and integrity check reachable from startup and highlight uncovered attack paths.",
				"Explain the static-vs-runtime conflicts flagged after dump re-ingestion.",
			},
		},
		{
			ID:              "legacy-takeover",
			Title:           "Legacy Binary Takeover & Regression Baseline",
			Name:            "Legacy Binary Takeover & Regression Baseline",
			Category:        "maintenance",
			Summary:         "Establish a reproducible symbol knowledge base, sync reviewed renames with IDA/Ghidra/JADX, and track cross-version regressions.",
			RecommendedLens: callgraph.LensDecisionFlow,
			RequiredTools:   []string{"ida", "ghidra", "jadx", "unicorn"},
			Steps: []revlabPlaybookStep{
				{ID: "bridge-sync", Title: "Sync Existing Symbols via IDA/Ghidra/JADX Bridge", Action: "bridge_sync", Description: "Preview and import external disassembler renames while strictly protecting human-reviewed symbols."},
				{ID: "boundary-emul", Title: "Run Offline Boundary Emulation on Critical Parsers", Action: "emulate_boundary", Description: "Exercise legacy native parsing functions in an offline Unicorn sandbox to uncover boundary crashes."},
				{ID: "freeze-baseline", Title: "Freeze Version Baseline Snapshot", Action: "create_baseline", Description: "Snapshot the call graph topology, flows, and reviewed symbols tied to the binary SHA-256."},
				{ID: "regression-diff", Title: "Run Cross-Version Regression & Stale-Evidence Check", Action: "run_regression", Description: "Compare a new release against the frozen baseline to surface migrated nodes and invalidated research notes."},
			},
			PromptTemplates: []string{
				"Summarize all semantic changes and migrated functions between the frozen baseline and current release.",
				"List stale research entries impacted by changed nodes and draft re-verification tasks.",
			},
		},
	}

	targetID := ""
	if r != nil {
		targetID = strings.TrimSpace(r.URL.Query().Get("target_id"))
	}
	if targetID != "" {
		t, err := s.revlabFindTarget(r.Context(), targetID, revlabTaskHint(r))
		if err != nil {
			writeRevlabAPIErr(w, err)
			return
		}
		g, _ := s.revlabLoadCallGraph(r.Context(), t.ID)

		hasGameSignals := false
		hasProtectionSignals := t.IsPacked || t.IsObfuscated || len(t.ObfuscationTags) > 0
		if g != nil {
			for _, n := range g.Nodes() {
				if revlabMetaBool(n.Meta, "is_server_rpc") || revlabMetaBool(n.Meta, "authority_audit") {
					hasGameSignals = true
				}
				adapter := strings.ToLower(revlabMetaString(n.Meta, "adapter"))
				if adapter == "unity_il2cpp" || adapter == "unreal_sdk" {
					hasGameSignals = true
				}
				low := strings.ToLower(n.ID + " " + n.Name + " " + n.Pkg)
				if strings.Contains(low, "il2cpp") || strings.Contains(low, "gameassembly") || strings.Contains(low, "unityengine") || strings.Contains(low, "unreal") {
					hasGameSignals = true
				}
			}
			proj := callgraph.ProjectTopicGraphWithOptions(g, callgraph.LensProtectionMap, revlabTargetTopicOptions(t, true, nil))
			if proj.ProtectionSummary != nil && len(proj.ProtectionSummary.DetectedTechniques) > 0 {
				hasProtectionSignals = true
			}
		}
		for _, mod := range revlabNormalizeStringList(t.Meta["static_modules"]) {
			low := strings.ToLower(mod)
			if strings.Contains(low, "il2cpp") || strings.Contains(low, "gameassembly") || strings.Contains(low, "unity") || strings.Contains(low, "libue4") {
				hasGameSignals = true
			}
		}

		type rankedPB struct {
			pb    revlabPlaybook
			score int
		}
		var ranked []rankedPB
		for _, pb := range playbooks {
			// Omit game-specific ServerRPC playbook for non-game targets without
			// Unity/Unreal/ServerRPC signals.
			if pb.ID == "game-skill-audit" && !hasGameSignals {
				continue
			}
			pb.RequiredTools = revlabPlaybookToolsForTarget(pb.ID, t)
			score := 50
			switch pb.ID {
			case "self-protection-map":
				if hasProtectionSignals {
					score = 100
				}
			case "game-skill-audit":
				if hasGameSignals {
					score = 95
				}
			case "feature-implementation":
				score = 80
			case "legacy-takeover":
				kind := strings.ToLower(string(t.Kind))
				if kind == "pe" || kind == "elf" || kind == "firmware" || kind == "macho" {
					score = 85
				} else {
					score = 60
				}
			}
			ranked = append(ranked, rankedPB{pb: pb, score: score})
		}
		sort.SliceStable(ranked, func(i, j int) bool {
			return ranked[i].score > ranked[j].score
		})
		playbooks = make([]revlabPlaybook, len(ranked))
		for i, item := range ranked {
			playbooks[i] = item.pb
		}
	}

	for i := range playbooks {
		if playbooks[i].Title == "" {
			playbooks[i].Title = playbooks[i].Name
		}
		if playbooks[i].PromptTemplate == "" && len(playbooks[i].PromptTemplates) > 0 {
			playbooks[i].PromptTemplate = playbooks[i].PromptTemplates[0]
		}
	}
	resp := map[string]any{
		"playbooks": playbooks,
	}
	if targetID != "" {
		resp["target_id"] = targetID
	}
	writeJSON(w, http.StatusOK, resp)
}
