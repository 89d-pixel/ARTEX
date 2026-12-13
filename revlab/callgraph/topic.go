package callgraph

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// TopicLens selects one of the four commercial workbench perspectives over a
// single underlying static+dynamic call graph.
type TopicLens string

const (
	LensFeatureTrace  TopicLens = "feature-trace"
	LensDecisionFlow  TopicLens = "decision-flow"
	LensProtectionMap TopicLens = "protection-map"
	LensSecurityAudit TopicLens = "security-audit"
)

// AllTopicLenses returns the four supported lenses in display order.
func AllTopicLenses() []TopicLens {
	return []TopicLens{
		LensFeatureTrace,
		LensDecisionFlow,
		LensProtectionMap,
		LensSecurityAudit,
	}
}

// Valid reports whether l is a recognized topic lens.
func (l TopicLens) Valid() bool {
	switch l {
	case LensFeatureTrace, LensDecisionFlow, LensProtectionMap, LensSecurityAudit:
		return true
	}
	return false
}

// ParseTopicLens normalizes a user-supplied lens string, defaulting to
// LensFeatureTrace when unrecognized or empty.
func ParseTopicLens(s string) TopicLens {
	v := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
	switch TopicLens(v) {
	case LensFeatureTrace, LensDecisionFlow, LensProtectionMap, LensSecurityAudit:
		return TopicLens(v)
	default:
		return LensFeatureTrace
	}
}

// EdgeGranularity isolates architectural granularity levels so module-level
// imports and function/branch-level call edges are never silently conflated.
type EdgeGranularity string

const (
	GranularityModule   EdgeGranularity = "module"
	GranularityClass    EdgeGranularity = "class"
	GranularityFunction EdgeGranularity = "function"
	GranularityBranch   EdgeGranularity = "branch"
)

// Canonical 7 protection posture categories.
const (
	ProtOLLVMObfuscation   = "ollvm_obfuscation"
	ProtStringEncryption   = "string_encryption"
	ProtAntiDebug          = "anti_debug"
	ProtAntiHook           = "anti_hook"
	ProtCommercialPacker   = "commercial_packer"
	ProtIntegritySignature = "integrity_signature"
	ProtRiskReporting      = "risk_reporting"
)

// Protection adjudication statuses (strict 3-state model).
const (
	ProtectionStatusDetected  = "detected"
	ProtectionStatusSuspected = "suspected"
	ProtectionStatusNotFound  = "not_found"
)

// AllProtectionCategories returns the 7 canonical protection posture categories
// in display order.
func AllProtectionCategories() []string {
	return []string{
		ProtOLLVMObfuscation,
		ProtStringEncryption,
		ProtAntiDebug,
		ProtAntiHook,
		ProtCommercialPacker,
		ProtIntegritySignature,
		ProtRiskReporting,
	}
}

var protectionCategoryLabels = map[string]string{
	ProtOLLVMObfuscation:   "OLLVM / 控制流混淆",
	ProtStringEncryption:   "字符串 / 资源加密",
	ProtAntiDebug:          "反调试 / 环境探测",
	ProtAntiHook:           "反 Hook / 注入防护",
	ProtCommercialPacker:   "商业加固 / 壳 / VMP",
	ProtIntegritySignature: "签名 / 完整性 / Root 校验",
	ProtRiskReporting:      "风控上报 / 封禁遥测",
}

// ProtectionDimension summarizes evidence and 3-state adjudication for one of
// the 7 canonical protection dimensions.
type ProtectionDimension struct {
	Category              string   `json:"category"`
	Label                 string   `json:"label"`
	Status                string   `json:"status"` // detected | suspected | not_found
	EvidenceNodeCount     int      `json:"evidence_node_count"`
	DynamicVerifiedCount  int      `json:"dynamic_verified_count"`
	RepresentativeNodeIDs []string `json:"representative_node_ids,omitempty"`
	MatchedSignals        []string `json:"matched_signals,omitempty"`
	RelatedGapIDs         []string `json:"related_gap_ids,omitempty"`
}

// DetectedProtectionTechnique represents one specific protection technique,
// packer, obfuscator, or runtime defense actually discovered on this target.
// Unlike the fixed 7-dimension macro rollup, DetectedTechniques is strictly
// data-driven: only techniques with actual evidence on this sample appear.
type DetectedProtectionTechnique struct {
	ID                    string   `json:"id"`
	Label                 string   `json:"label"`
	Group                 string   `json:"group"`  // packer | obfuscation | anti_debug | anti_hook | integrity | risk_reporting
	Status                string   `json:"status"` // detected | suspected
	EvidenceNodeCount     int      `json:"evidence_node_count"`
	DynamicVerifiedCount  int      `json:"dynamic_verified_count"`
	RepresentativeNodeIDs []string `json:"representative_node_ids,omitempty"`
	MatchedSignals        []string `json:"matched_signals,omitempty"`
}

// ProtectionPostureSummary aggregates both the backward-compatible 7-dimension
// macro posture view and the data-driven DetectedTechniques discovered on this
// target.
type ProtectionPostureSummary struct {
	DetectedCount      int                           `json:"detected_count"`
	SuspectedCount     int                           `json:"suspected_count"`
	NotFoundCount      int                           `json:"not_found_count"`
	Dimensions         []ProtectionDimension         `json:"dimensions"`
	DetectedTechniques []DetectedProtectionTechnique `json:"detected_techniques,omitempty"`
}

// TopicProjectionOptions configures ProjectTopicGraphWithOptions with reviewed
// symbols and target-level static metadata.
type TopicProjectionOptions struct {
	ReviewedSymbols    map[string]bool `json:"reviewed_symbols,omitempty"`
	TargetIsPacked     bool            `json:"target_is_packed,omitempty"`
	TargetIsObfuscated bool            `json:"target_is_obfuscated,omitempty"`
	ObfuscationTags    []string        `json:"obfuscation_tags,omitempty"`
	StaticIndicators   []string        `json:"static_indicators,omitempty"`
}

// EvidenceFlags carries non-mutually-exclusive provenance and verification
// badges for a node or edge. For example, a symbol can simultaneously be a
// StaticFact, DynamicVerified, and HumanReviewed, or StaticFact + Conflict.
type EvidenceFlags struct {
	StaticFact      bool    `json:"static_fact"`
	DynamicVerified bool    `json:"dynamic_verified"`
	Inferred        bool    `json:"inferred"`
	Conflict        bool    `json:"conflict"`
	HumanReviewed   bool    `json:"human_reviewed"`
	DynamicHitCount int64   `json:"dynamic_hit_count,omitempty"`
	SeqNumbers      []int64 `json:"seq_numbers,omitempty"`
	ConflictReason  string  `json:"conflict_reason,omitempty"`
}

// GapReason enumerates explicit break/blind-spot categories on the graph.
const (
	GapPacked         = "packed"
	GapReflection     = "reflection"
	GapAsync          = "async"
	GapPermission     = "permission"
	GapTruncated      = "truncated"
	GapUnobserved     = "unobserved"
	GapNativeBoundary = "native_boundary"
	GapServerBoundary = "server_boundary"
	GapObfuscated     = "obfuscated"
)

// GapAnchor represents an explicit, actionable discontinuity or blind spot in
// the projected call graph so analysts never mistake missing edges for absent
// behavior.
type GapAnchor struct {
	ID              string `json:"id"`
	AnchorNodeID    string `json:"anchor_node_id"`
	Reason          string `json:"reason"` // packed | reflection | async | permission | truncated | unobserved | native_boundary | server_boundary | obfuscated
	Summary         string `json:"summary"`
	SuggestedAction string `json:"suggested_action"`
	SourceLabel     string `json:"source_label,omitempty"`
	TargetLabel     string `json:"target_label,omitempty"`
	TemplateKey     string `json:"template_key,omitempty"`
	LensRelevant    bool   `json:"lens_relevant"`
}

// TopicNode is a graph node enriched with swimlane placement, granularity,
// lens relevance, protection categories, detected protection techniques, and
// non-mutually-exclusive evidence flags.
type TopicNode struct {
	Node
	SemanticName         string          `json:"semantic_name,omitempty"`
	Origin               string          `json:"origin,omitempty"`
	Layer                NodeLayer       `json:"layer"`
	Swimlane             string          `json:"swimlane"`
	Granularity          EdgeGranularity `json:"granularity"`
	Evidence             EvidenceFlags   `json:"evidence"`
	Relevance            float64         `json:"relevance"`
	Highlight            bool            `json:"highlight,omitempty"`
	ProtectionCategories []string        `json:"protection_categories,omitempty"`
	DetectedTechniques   []string        `json:"detected_techniques,omitempty"`
}

// TopicEdge is a directed edge enriched with granularity isolation and
// non-mutually-exclusive evidence flags.
type TopicEdge struct {
	Edge
	Granularity EdgeGranularity `json:"granularity"`
	Evidence    EvidenceFlags   `json:"evidence"`
}

// TopicStats summarizes coverage and evidence counts for a TopicProjection.
type TopicStats struct {
	TotalNodes           int `json:"total_nodes"`
	TotalEdges           int `json:"total_edges"`
	ModuleEdgeCount      int `json:"module_edge_count"`
	MethodEdgeCount      int `json:"method_edge_count"`
	StaticFactNodes      int `json:"static_fact_nodes"`
	DynamicVerifiedNodes int `json:"dynamic_verified_nodes"`
	DynamicVerifiedCount int `json:"dynamic_verified_count"`
	InferredNodes        int `json:"inferred_nodes"`
	HumanReviewedNodes   int `json:"human_reviewed_nodes"`
	ConflictNodes        int `json:"conflict_nodes"`
	ConflictEdges        int `json:"conflict_edges"`
	GapCount             int `json:"gap_count"`
	HighlightedNodes     int `json:"highlighted_nodes"`
	LensCoreNodes        int `json:"lens_core_nodes"`
}

// TopicProjection is the output of ProjectTopicGraph / ProjectTopicGraphWithOptions
// for a specific TopicLens.
type TopicProjection struct {
	TargetID          string                    `json:"target_id"`
	Lens              TopicLens                 `json:"lens"`
	Swimlanes         []string                  `json:"swimlanes"`
	Nodes             []TopicNode               `json:"nodes"`
	Edges             []TopicEdge               `json:"edges"`
	ModuleEdges       []TopicEdge               `json:"module_edges,omitempty"`
	MethodEdges       []TopicEdge               `json:"method_edges,omitempty"`
	Gaps              []GapAnchor               `json:"gaps,omitempty"`
	ConflictCount     int                       `json:"conflict_count"`
	Stats             TopicStats                `json:"stats"`
	ProtectionSummary *ProtectionPostureSummary `json:"protection_summary,omitempty"`
}

func swimlanesForLens(lens TopicLens) []string {
	switch lens {
	case LensDecisionFlow:
		return []string{"entry", "input_parse", "guard_check", "decision_core", "outcome_sink"}
	case LensProtectionMap:
		return []string{"entry", "anti_debug", "anti_hook", "packer_vm", "integrity_sink"}
	case LensSecurityAudit:
		return []string{"attack_surface", "auth_boundary", "server_rpc", "privilege_native", "high_risk_sink"}
	default:
		return []string{"entry", "app", "bridge", "native", "sink"}
	}
}

// ProjectTopicGraph projects g through lens without mutating g. It is a thin
// backward-compatible wrapper around ProjectTopicGraphWithOptions.
func ProjectTopicGraph(g *Graph, lens TopicLens, reviewedSymbols map[string]bool) *TopicProjection {
	return ProjectTopicGraphWithOptions(g, lens, TopicProjectionOptions{
		ReviewedSymbols: reviewedSymbols,
	})
}

// ProjectTopicGraphWithOptions projects g through lens without mutating g,
// attaching non-mutually-exclusive EvidenceFlags, separating module vs method
// edges, detecting static-vs-dynamic conflicts, synthesizing explicit
// GapAnchors, and adjudicating the 7-dimension ProtectionPostureSummary.
func ProjectTopicGraphWithOptions(g *Graph, lens TopicLens, opts TopicProjectionOptions) *TopicProjection {
	if !lens.Valid() {
		lens = ParseTopicLens(string(lens))
	}
	proj := &TopicProjection{
		Lens:      lens,
		Swimlanes: swimlanesForLens(lens),
		Nodes:     []TopicNode{},
		Edges:     []TopicEdge{},
	}
	if g == nil {
		proj.ProtectionSummary = buildProtectionPostureSummary(nil, nil, opts)
		return proj
	}

	snap := g.Snapshot()
	proj.TargetID = snap.TargetID

	rawNodes := snap.Nodes
	rawEdges := snap.Edges
	reviewedSymbols := opts.ReviewedSymbols

	nodeByID := make(map[string]Node, len(rawNodes))
	nodeGran := make(map[string]EdgeGranularity, len(rawNodes))
	nodeLayer := make(map[string]NodeLayer, len(rawNodes))
	hasAnyDynamic := false
	for _, n := range rawNodes {
		nodeByID[n.ID] = n
		nodeGran[n.ID] = inferNodeGranularity(n)
		nodeLayer[n.ID] = InferLayer(n)
		if n.HitCount > 0 || metaBool(n.Meta, "dynamic_verified") {
			hasAnyDynamic = true
		}
	}

	// Index outgoing edges per source to detect static-vs-dynamic conflicts and gaps.
	outBySrc := make(map[string][]Edge, len(rawNodes))
	srcHasDynOut := make(map[string]bool)
	srcHasDynSynthOut := make(map[string]bool)
	for _, e := range rawEdges {
		outBySrc[e.SrcID] = append(outBySrc[e.SrcID], e)
		if e.HitCount > 0 || e.Kind == EdgeDynamic {
			hasAnyDynamic = true
			if e.HitCount > 0 {
				srcHasDynOut[e.SrcID] = true
			}
			if e.Kind == EdgeDynamic {
				srcHasDynSynthOut[e.SrcID] = true
			}
		}
	}

	// Build TopicEdges with evidence flags and conflict detection.
	nodeConflictReasons := make(map[string][]string)
	topicEdges := make([]TopicEdge, 0, len(rawEdges))
	moduleEdges := make([]TopicEdge, 0)
	methodEdges := make([]TopicEdge, 0)
	conflictEdgeCount := 0

	for _, e := range rawEdges {
		gran := inferEdgeGranularity(e, nodeGran[e.SrcID], nodeGran[e.DstID])
		ev := buildEdgeEvidence(e, nodeByID, reviewedSymbols)

		// Detect static-vs-dynamic conflict:
		// If the caller fired dynamically on another edge (especially a dynamic-only
		// sibling edge), an unhit static or inferred sibling edge is flagged.
		if e.HitCount == 0 && (srcHasDynOut[e.SrcID] || srcHasDynSynthOut[e.SrcID]) {
			if srcHasDynSynthOut[e.SrcID] && (ev.StaticFact || ev.Inferred) {
				ev.Conflict = true
				ev.ConflictReason = fmt.Sprintf("static/inferred %s edge to %s never fired while sibling dynamic edge executed", e.Kind, e.DstID)
			} else if ev.Inferred && srcHasDynOut[e.SrcID] {
				ev.Conflict = true
				ev.ConflictReason = fmt.Sprintf("inferred %s edge to %s never fired while sibling edge executed dynamically", e.Kind, e.DstID)
			}
		}
		if ev.Conflict {
			conflictEdgeCount++
			nodeConflictReasons[e.SrcID] = append(nodeConflictReasons[e.SrcID], ev.ConflictReason)
		}

		te := TopicEdge{
			Edge:        e,
			Granularity: gran,
			Evidence:    ev,
		}
		topicEdges = append(topicEdges, te)
		if gran == GranularityModule {
			moduleEdges = append(moduleEdges, te)
		} else {
			methodEdges = append(methodEdges, te)
		}
	}

	// Build TopicNodes with swimlanes, lens relevance, protection categories, and evidence flags.
	topicNodes := make([]TopicNode, 0, len(rawNodes))
	topicNodeByID := make(map[string]TopicNode, len(rawNodes))
	gapMap := make(map[string]GapAnchor)
	addGap := func(anchorID, reason, summary, action, templateKey, sourceLabel, targetLabel string) {
		id := fmt.Sprintf("gap:%s:%s", reason, anchorID)
		if _, exists := gapMap[id]; exists {
			return
		}
		gapMap[id] = GapAnchor{
			ID:              id,
			AnchorNodeID:    anchorID,
			Reason:          reason,
			Summary:         summary,
			SuggestedAction: action,
			SourceLabel:     sourceLabel,
			TargetLabel:     targetLabel,
			TemplateKey:     templateKey,
		}
	}

	var stats TopicStats
	standaloneNodeConflicts := 0
	for _, n := range rawNodes {
		layer := nodeLayer[n.ID]
		gran := nodeGran[n.ID]
		ev := buildNodeEvidence(n, reviewedSymbols)
		ownConflict := ev.Conflict

		if reasons := nodeConflictReasons[n.ID]; len(reasons) > 0 && !ev.Conflict {
			ev.Conflict = true
			ev.ConflictReason = reasons[0]
		}
		if ownConflict {
			standaloneNodeConflicts++
		}

		swimlane, rel := classifyNodeForLens(n, layer, lens)
		protCats, protTechs := classifyNodeProtections(n, layer)
		origin := ClassifyNodeOrigin(&n)
		isCore := rel >= 0.7
		tn := TopicNode{
			Node:                 n,
			SemanticName:         metaString(n.Meta, "semantic_name"),
			Origin:               origin,
			Layer:                layer,
			Swimlane:             swimlane,
			Granularity:          gran,
			Evidence:             ev,
			Relevance:            rel,
			Highlight:            isCore || ev.Conflict,
			ProtectionCategories: protCats,
			DetectedTechniques:   protTechs,
		}
		topicNodes = append(topicNodes, tn)
		topicNodeByID[n.ID] = tn

		if tn.Highlight {
			stats.HighlightedNodes++
		}
		if isCore {
			stats.LensCoreNodes++
		}
		if ev.StaticFact {
			stats.StaticFactNodes++
		}
		if ev.DynamicVerified {
			stats.DynamicVerifiedNodes++
			stats.DynamicVerifiedCount++
		}
		if ev.Inferred {
			stats.InferredNodes++
		}
		if ev.HumanReviewed {
			stats.HumanReviewedNodes++
		}
		if ev.Conflict {
			stats.ConflictNodes++
		}

		// Synthesize explicit GapAnchors from node signals and outgoing edges.
		detectNodeGaps(n, layer, ev, outBySrc[n.ID], nodeLayer, hasAnyDynamic, addGap)
	}

	// Also detect reflection gaps on edges.
	for _, e := range rawEdges {
		if e.Kind == EdgeReflect {
			srcLabel := e.SrcID
			if sn, ok := nodeByID[e.SrcID]; ok {
				srcLabel = nodeDisplayName(sn)
			}
			dstLabel := e.DstID
			if dn, ok := nodeByID[e.DstID]; ok {
				dstLabel = nodeDisplayName(dn)
			}
			addGap(
				e.SrcID,
				GapReflection,
				fmt.Sprintf("Reflective dispatch from %s to %s may hide additional runtime targets", e.SrcID, e.DstID),
				"Attach Frida reflection/ClassLoader trace or run action-diff capture to enumerate dynamic targets",
				"reflection_dispatch",
				srcLabel,
				dstLabel,
			)
		}
	}

	gaps := make([]GapAnchor, 0, len(gapMap))
	for _, gap := range gapMap {
		tn, hasNode := topicNodeByID[gap.AnchorNodeID]
		gap.LensRelevant = isGapRelevantForLens(gap, tn, hasNode, lens)
		gaps = append(gaps, gap)
	}
	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].LensRelevant != gaps[j].LensRelevant {
			return gaps[i].LensRelevant
		}
		pi := gapPriorityForLens(gaps[i].Reason, lens)
		pj := gapPriorityForLens(gaps[j].Reason, lens)
		if pi != pj {
			return pi < pj
		}
		return gaps[i].ID < gaps[j].ID
	})

	stats.TotalNodes = len(topicNodes)
	stats.TotalEdges = len(topicEdges)
	stats.ModuleEdgeCount = len(moduleEdges)
	stats.MethodEdgeCount = len(methodEdges)
	stats.ConflictEdges = conflictEdgeCount
	stats.GapCount = len(gaps)

	proj.Nodes = topicNodes
	proj.Edges = topicEdges
	proj.ModuleEdges = moduleEdges
	proj.MethodEdges = methodEdges
	proj.Gaps = gaps
	// Avoid double-counting edge conflicts that were propagated to source nodes.
	proj.ConflictCount = conflictEdgeCount + standaloneNodeConflicts
	proj.Stats = stats
	proj.ProtectionSummary = buildProtectionPostureSummary(topicNodes, gaps, opts)
	return proj
}

func inferNodeGranularity(n Node) EdgeGranularity {
	if g := strings.ToLower(strings.TrimSpace(metaString(n.Meta, "granularity"))); g != "" {
		switch EdgeGranularity(g) {
		case GranularityModule, GranularityClass, GranularityFunction, GranularityBranch:
			return EdgeGranularity(g)
		}
	}
	if metaBool(n.Meta, "cluster") {
		return GranularityModule
	}
	switch {
	case strings.HasPrefix(n.ID, "module:"),
		strings.HasPrefix(n.ID, "dex:"),
		strings.HasPrefix(n.ID, "pkg:"),
		strings.HasPrefix(n.ID, "entry:"),
		strings.HasPrefix(n.ID, "app:"):
		return GranularityModule
	case strings.HasPrefix(n.ID, "class:"):
		return GranularityClass
	case strings.HasPrefix(n.ID, "branch:"), strings.HasPrefix(n.ID, "bb:"):
		return GranularityBranch
	default:
		// Includes function/method nodes and sink:* behavior endpoints so
		// function -> sink:* calls stay in MethodEdges rather than ModuleEdges.
		return GranularityFunction
	}
}

func inferEdgeGranularity(e Edge, srcGran, dstGran EdgeGranularity) EdgeGranularity {
	if srcGran == GranularityBranch || dstGran == GranularityBranch {
		return GranularityBranch
	}
	if srcGran == GranularityModule || dstGran == GranularityModule {
		return GranularityModule
	}
	if srcGran == GranularityClass || dstGran == GranularityClass {
		return GranularityClass
	}
	return GranularityFunction
}

func hasInferredEvidenceFlag(m map[string]any) bool {
	for _, f := range metaStrings(m, "evidence_flags") {
		if strings.EqualFold(strings.TrimSpace(f), "inferred") {
			return true
		}
	}
	return false
}

// IsNodeDynamicVerified reports whether n carries runtime dynamic execution
// verification evidence (HitCount > 0, dynamic_verified metadata, dynamic
// trace source, or trace_samples). Shared across /callgraph, /topic, and
// overview stats so every UI page reports the exact same dynamic_verified_count.
func IsNodeDynamicVerified(n Node) bool {
	if n.HitCount > 0 || metaBool(n.Meta, "dynamic_verified") {
		return true
	}
	source := strings.ToLower(strings.TrimSpace(metaString(n.Meta, "source")))
	switch source {
	case "dynamic", "frida", "watchpoint", "packet_backtrace":
		return true
	}
	return len(metaStrings(n.Meta, "trace_samples")) > 0
}

func buildNodeEvidence(n Node, reviewed map[string]bool) EvidenceFlags {
	source := strings.ToLower(strings.TrimSpace(metaString(n.Meta, "source")))
	provKind := strings.ToLower(strings.TrimSpace(metaString(n.Meta, "provenance_kind")))
	hasServerToolProvenance := strings.TrimSpace(metaString(n.Meta, "tool_provenance")) != ""

	isDeterministicToolSource := hasServerToolProvenance ||
		source == "static_extract" ||
		source == "decompiler" ||
		source == "ida" ||
		source == "ghidra" ||
		source == "jadx" ||
		source == "neverd" ||
		source == "adapter"

	isAIAuthored := source == "ai" ||
		source == "llm" ||
		source == "inferred" ||
		source == "heuristic" ||
		provKind == "ai_inferred" ||
		metaBool(n.Meta, "inferred") ||
		hasInferredEvidenceFlag(n.Meta)

	// P1-10: An AI-authored node NEVER earns StaticFact merely from an arbitrary
	// LLM-supplied string evidence_ref, static_evidence, or provenance_kind="tool_observed".
	// Only server-issued tool_provenance (or runtime_dump_source / deterministic
	// non-AI tool ingestion) establishes StaticFact.
	hasToolEvidence := isDeterministicToolSource ||
		metaString(n.Meta, "runtime_dump_source") != "" ||
		(!isAIAuthored && (provKind == "tool_observed" ||
			metaBool(n.Meta, "static_fact") ||
			metaString(n.Meta, "evidence_ref") != "" ||
			len(metaStrings(n.Meta, "static_evidence")) > 0))

	isDyn := IsNodeDynamicVerified(n)

	var isStatic bool
	var isInferred bool
	if isAIAuthored {
		isStatic = hasServerToolProvenance || metaString(n.Meta, "runtime_dump_source") != ""
		// AI inference stays independently observable as Inferred even when
		// later human-reviewed, unless backed by deterministic server tool_provenance.
		isInferred = !isStatic
	} else {
		isInferred = false
		isStatic = hasToolEvidence ||
			n.Addr != "" ||
			n.FilePath != "" ||
			strings.HasPrefix(n.ID, "entry:") ||
			strings.HasPrefix(n.ID, "dex:") ||
			strings.HasPrefix(n.ID, "module:") ||
			strings.HasPrefix(n.ID, "jni:") ||
			strings.HasPrefix(n.ID, "sink:")
		// Legacy / deterministic nodes with no explicit source or dynamic hits
		// remain StaticFact for backward compatibility.
		if !isStatic && !isDyn && !isInferred {
			isStatic = true
		}
	}

	isReviewed := metaBool(n.Meta, "symbol_reviewed") ||
		metaBool(n.Meta, "human_reviewed") ||
		provKind == "human_reviewed"
	if !isReviewed && len(reviewed) > 0 {
		if reviewed[n.ID] || reviewed[NormalizeNodeID(n.ID)] ||
			(n.Name != "" && (reviewed[n.Name] || reviewed[NormalizeJNIDescriptor(n.Name)])) {
			isReviewed = true
		}
	}

	conflict := metaBool(n.Meta, "conflict") || metaBool(n.Meta, "dump_conflict")
	conflictReason := metaString(n.Meta, "conflict_reason")
	if conflictReason != "" {
		conflict = true
	}

	return EvidenceFlags{
		StaticFact:      isStatic,
		DynamicVerified: isDyn,
		Inferred:        isInferred,
		Conflict:        conflict,
		HumanReviewed:   isReviewed,
		DynamicHitCount: n.HitCount,
		SeqNumbers:      metaInt64Slice(n.Meta, "seq_numbers"),
		ConflictReason:  conflictReason,
	}
}

func buildEdgeEvidence(e Edge, nodeByID map[string]Node, reviewed map[string]bool) EvidenceFlags {
	source := strings.ToLower(strings.TrimSpace(metaString(e.Meta, "source")))
	provKind := strings.ToLower(strings.TrimSpace(metaString(e.Meta, "provenance_kind")))
	hasServerToolProvenance := strings.TrimSpace(metaString(e.Meta, "tool_provenance")) != ""
	isAIAuthored := source == "ai" || source == "llm" || source == "inferred" ||
		provKind == "ai_inferred" || metaBool(e.Meta, "inferred") || hasInferredEvidenceFlag(e.Meta)

	// P1-10: AI edges cannot forge StaticFact with a plain string evidence_ref;
	// only server-issued tool_provenance upgrades an AI edge to StaticFact.
	hasToolEvidence := hasServerToolProvenance ||
		(!isAIAuthored && (provKind == "tool_observed" ||
			metaBool(e.Meta, "static_fact") ||
			metaString(e.Meta, "evidence_ref") != ""))
	isAIInferred := isAIAuthored && !hasToolEvidence

	isStatic := e.Kind != EdgeDynamic && !isAIInferred
	isDyn := e.HitCount > 0 || e.Kind == EdgeDynamic || e.FirstHitAt != nil
	isInferred := isAIInferred || e.Kind == EdgeReflect || e.Kind == EdgeVMHandler || e.Kind == EdgeDeobfRecovered

	srcReviewed := isSymbolReviewed(nodeByID[e.SrcID], reviewed)
	dstReviewed := isSymbolReviewed(nodeByID[e.DstID], reviewed)

	return EvidenceFlags{
		StaticFact:      isStatic,
		DynamicVerified: isDyn,
		Inferred:        isInferred,
		HumanReviewed:   srcReviewed && dstReviewed,
		DynamicHitCount: e.HitCount,
	}
}

func isSymbolReviewed(n Node, reviewed map[string]bool) bool {
	if metaBool(n.Meta, "symbol_reviewed") || metaBool(n.Meta, "human_reviewed") {
		return true
	}
	if len(reviewed) == 0 {
		return false
	}
	return reviewed[n.ID] || reviewed[NormalizeNodeID(n.ID)] ||
		(n.Name != "" && (reviewed[n.Name] || reviewed[NormalizeJNIDescriptor(n.Name)]))
}

// ---------------------------------------------------------------------------
// Structured tokenization & disclaimer filtering
// ---------------------------------------------------------------------------

// tokenizeStructured splits identifiers on punctuation/separators AND
// camelCase / PascalCase boundaries into lowercase ASCII tokens, emitting both
// each full alphanumeric segment (e.g. "destroyforcibly", "registernatives")
// and its camelCase sub-tokens (e.g. "destroy", "forcibly", "verify", "sig").
//
// Because matching is strictly token-based rather than substring-based:
//   - "SharedPreferences" -> {"sharedpreferences", "shared", "preferences"} (never matches "sha")
//   - "assignValue"       -> {"assignvalue", "assign", "value"} (never matches "sign")
//   - "invalidateCache"   -> {"invalidatecache", "invalidate", "cache"} (never matches "valid")
//   - "universalAdapter"  -> {"universaladapter", "universal", "adapter"} (never matches "rsa")
//   - "oracleClient"      -> {"oracleclient", "oracle", "client"} (never matches "acl")
func tokenizeStructured(inputs ...string) map[string]bool {
	toks := make(map[string]bool)
	for _, raw := range inputs {
		if raw == "" {
			continue
		}
		runes := []rune(raw)
		segStart := -1
		subStart := -1
		flushSub := func(end int) {
			if subStart < 0 || end <= subStart {
				subStart = -1
				return
			}
			word := strings.ToLower(string(runes[subStart:end]))
			if word != "" {
				toks[word] = true
			}
			subStart = -1
		}
		flushSeg := func(end int) {
			flushSub(end)
			if segStart >= 0 && end > segStart {
				seg := strings.ToLower(string(runes[segStart:end]))
				if seg != "" {
					toks[seg] = true
				}
			}
			segStart = -1
		}
		for i, r := range runes {
			isASCIIAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !isASCIIAlnum {
				flushSeg(i)
				continue
			}
			if segStart < 0 {
				segStart = i
				subStart = i
				continue
			}
			prev := runes[i-1]
			// CamelCase boundary: lower/digit -> Upper (e.g. verify|Sig, sha256|Verify)
			if unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) {
				flushSub(i)
				subStart = i
				continue
			}
			// Acronym boundary: Upper -> Upper+lower (e.g. HTTP|Server, JNI|OnLoad, AES|Gcm)
			if unicode.IsUpper(r) && unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
				flushSub(i)
				subStart = i
				continue
			}
		}
		flushSeg(len(runes))
	}
	return toks
}

func hasToken(toks map[string]bool, candidates ...string) bool {
	for _, c := range candidates {
		if toks[c] {
			return true
		}
	}
	return false
}

func isSupersededNode(n Node) bool {
	tagsBlob := strings.ToLower(strings.Join(metaStrings(n.Meta, "tags"), " "))
	return containsAny(tagsBlob, "superseded", "incorrect-mapping", "historical-aggregate")
}

func sanitizeAnalysisTags(tags []string) string {
	tagsBlob := strings.ToLower(strings.Join(tags, " "))
	return strings.NewReplacer(
		"approved-dynamic-hook-candidate", "",
		"dynamic-hook-candidate", "",
		"hook-candidate", "",
	).Replace(tagsBlob)
}

func isProtectionDisclaimer(s string) bool {
	return containsAny(s,
		"不足以", "不能据此", "未发现", "未见", "无反调试", "无反hook", "无反 hook",
		"通常在此", "no anti", "not anti", "no evidence", "not detected", "none found",
	)
}

// cleanNonDisclaimedSummary strips clauses that explicitly disclaim protection
// findings (e.g. "静态证据支持控制流混淆，但不足以命名为反调试、反 Hook 或壳解密"
// -> keeps the positive prefix "静态证据支持控制流混淆" while stripping the
// negative disclaimer tail).
func cleanNonDisclaimedSummary(summary string) string {
	s := strings.ToLower(strings.TrimSpace(summary))
	if s == "" {
		return ""
	}
	if containsAny(s, "通常在此", "no evidence of", "not detected", "未发现", "未见", "无反调试", "无反hook", "无反 hook") {
		// Entire sentence is generic template or pure negative disclaimer.
		for _, cut := range []string{"但不足以", "不足以", "不能据此"} {
			if idx := strings.Index(s, cut); idx > 0 {
				return strings.TrimSpace(s[:idx])
			}
		}
		return ""
	}
	for _, cut := range []string{"但不足以", "不足以", "不能据此", "no anti", "not anti", "no evidence"} {
		if idx := strings.Index(s, cut); idx >= 0 {
			return strings.TrimSpace(s[:idx])
		}
	}
	return s
}

func isAndroidXOrUIBoilerplate(n Node, identBlob, symbolBlob string) (isAndroidX bool, isUI bool) {
	isAndroidX = containsAny(symbolBlob,
		"androidx.graphics.path.",
		"androidx.profileinstaller.",
		"androidx.startup.",
		"libandroidx.graphics.path.so",
	)
	isUI = isAndroidX ||
		strings.HasPrefix(n.ID, "ui:") ||
		containsAny(identBlob, "compose", "onvaluechange", "输入框", "按钮", "文案", "主界面", "错误提示", "提交回调", "账户页")
	return isAndroidX, isUI
}

// ---------------------------------------------------------------------------
// 4-Lens classification
// ---------------------------------------------------------------------------

func classifyNodeForLens(n Node, layer NodeLayer, lens TopicLens) (swimlane string, relevance float64) {
	// Downweight superseded / incorrect-mapping / historical-aggregate globally across ALL 4 lenses.
	if isSupersededNode(n) {
		switch lens {
		case LensDecisionFlow:
			return "input_parse", 0.20
		case LensProtectionMap:
			return "entry", 0.20
		case LensSecurityAudit:
			return "auth_boundary", 0.20
		default:
			return string(layer), 0.20
		}
	}

	sanitizedTags := sanitizeAnalysisTags(metaStrings(n.Meta, "tags"))
	semName := metaString(n.Meta, "semantic_name")
	identTokens := tokenizeStructured(n.ID, n.Name, n.Pkg, semName, sanitizedTags)

	switch lens {
	case LensFeatureTrace:
		rel := 0.55
		if n.HitCount > 0 {
			rel = 0.90
		} else if layer == LayerEntry || layer == LayerBridge || layer == LayerSink {
			rel = 0.75
		}
		return string(layer), rel

	case LensDecisionFlow:
		if layer == LayerEntry {
			return "entry", 0.75
		}
		// Check LayerSink BEFORE keyword heuristics so sink:network / sink:crypto
		// always land in outcome_sink rather than input_parse or decision_core.
		if layer == LayerSink {
			return "outcome_sink", 0.82
		}
		isDecision := hasToken(identTokens,
			"check", "verify", "valid", "validate", "validator", "validation",
			"guard", "auth", "authenticate", "authorize", "license", "vip", "flag",
			"branch", "permit", "allow", "deny", "decision", "login", "sign", "signature",
		) || containsAny(strings.ToLower(semName), "校验", "验证", "鉴权", "判定", "授权", "签名", "门控")
		if isDecision {
			isCoreCrypto := hasToken(identTokens,
				"sign", "signature", "hmac", "aes", "gcm", "rsa", "sha", "sha1", "sha256", "sha512", "core", "decision",
			)
			if layer == LayerNative || layer == LayerBridge || isCoreCrypto {
				return "decision_core", 0.95
			}
			return "guard_check", 0.90
		}
		if hasToken(identTokens, "parse", "parser", "decode", "decoder", "deserialize", "proto", "protobuf", "json", "tlv", "input", "request", "packet") ||
			containsAny(strings.ToLower(semName), "解析", "解码", "反序列化") {
			return "input_parse", 0.85
		}
		if layer == LayerNative || layer == LayerBridge {
			return "decision_core", 0.60
		}
		return "input_parse", 0.45

	case LensProtectionMap:
		return classifyProtectionMapNode(n, layer)

	case LensSecurityAudit:
		// Check LayerSink BEFORE keyword heuristics so sink:network / sink:ipc
		// never misclassify as attack_surface.
		if layer == LayerSink {
			if bk, ok := NodeBehavior(n); ok && (bk == BehaviorKernelDriver || bk == BehaviorMemory || bk == BehaviorProcess || bk == BehaviorNetwork || bk == BehaviorCrypto) {
				return "high_risk_sink", 0.95
			}
			return "high_risk_sink", 0.80
		}
		if metaBool(n.Meta, "is_server_rpc") || metaBool(n.Meta, "authority_audit") ||
			hasToken(identTokens, "serverrpc", "rpc", "grpc", "endpoint") ||
			strings.HasPrefix(n.ID, "endpoint:") {
			return "server_rpc", 0.98
		}
		if hasToken(identTokens, "auth", "authenticate", "authorize", "token", "session", "oauth", "jwt", "permission", "acl", "role", "admin", "verify") ||
			containsAny(strings.ToLower(semName), "鉴权", "权限", "令牌", "会话") {
			return "auth_boundary", 0.90
		}
		if layer == LayerEntry ||
			hasToken(identTokens, "activity", "receiver", "provider", "service", "intent", "deeplink", "webview", "http", "https", "socket", "export", "exported") {
			return "attack_surface", 0.85
		}
		if layer == LayerNative || layer == LayerBridge {
			return "privilege_native", 0.75
		}
		return "auth_boundary", 0.45
	}

	return string(layer), 0.50
}

// ---------------------------------------------------------------------------
// Dynamic protection & packer taxonomy + 7-dimension macro rollup
// ---------------------------------------------------------------------------

// Protection technique groups for UI grouping and macro category rollup.
const (
	TechGroupPacker        = "packer"
	TechGroupObfuscation   = "obfuscation"
	TechGroupAntiDebug     = "anti_debug"
	TechGroupAntiHook      = "anti_hook"
	TechGroupIntegrity     = "integrity"
	TechGroupRiskReporting = "risk_reporting"
)

type techDef struct {
	id            string
	label         string
	group         string
	macroCategory string
}

type techMatch struct {
	id            string
	label         string
	group         string
	macroCategory string
	signal        string
	strong        bool // true if backed by concrete static/symbol/flag evidence rather than weak heuristic
}

var knownProtectionTechniques = map[string]techDef{
	// Android commercial packers
	"packer:bangcle":      {id: "packer:bangcle", label: "梆梆加固", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:ijiami":       {id: "packer:ijiami", label: "爱加密", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:360jiagu":     {id: "packer:360jiagu", label: "360 加固", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:tencent_legu": {id: "packer:tencent_legu", label: "腾讯乐固", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:yidun":        {id: "packer:yidun", label: "网易易盾", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:ali_security": {id: "packer:ali_security", label: "阿里聚安全", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:naga":         {id: "packer:naga", label: "娜迦加固", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:baidu":        {id: "packer:baidu", label: "百度加固", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:dexprotector": {id: "packer:dexprotector", label: "DexProtector", group: TechGroupPacker, macroCategory: ProtCommercialPacker},

	// x86 / x64 / Native packers & VM protectors
	"packer:upx":       {id: "packer:upx", label: "UPX 加壳", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:vmprotect": {id: "packer:vmprotect", label: "VMProtect", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:themida":   {id: "packer:themida", label: "Themida / WinLicense", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:enigma":    {id: "packer:enigma", label: "Enigma Protector", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:aspack":    {id: "packer:aspack", label: "ASPack", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:armadillo": {id: "packer:armadillo", label: "Armadillo", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:mpress":    {id: "packer:mpress", label: "MPRESS", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:obsidium":  {id: "packer:obsidium", label: "Obsidium", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:pecompact": {id: "packer:pecompact", label: "PECompact", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:safengine": {id: "packer:safengine", label: "Safengine", group: TechGroupPacker, macroCategory: ProtCommercialPacker},
	"packer:generic":   {id: "packer:generic", label: "自定义加壳 / 保护壳", group: TechGroupPacker, macroCategory: ProtCommercialPacker},

	// Obfuscators & specific passes
	"obf:ollvm_cff":         {id: "obf:ollvm_cff", label: "OLLVM 控制流平坦化", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:ollvm_bcf":         {id: "obf:ollvm_bcf", label: "OLLVM 虚假控制流", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:ollvm_sub":         {id: "obf:ollvm_sub", label: "OLLVM 指令替换", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:ollvm":             {id: "obf:ollvm", label: "OLLVM 混淆", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:hikari":            {id: "obf:hikari", label: "Hikari 混淆", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:r8_proguard":       {id: "obf:r8_proguard", label: "R8 / ProGuard 混淆", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:dexguard":          {id: "obf:dexguard", label: "DexGuard", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},
	"obf:string_encryption": {id: "obf:string_encryption", label: "字符串加密", group: TechGroupObfuscation, macroCategory: ProtStringEncryption},
	"obf:generic":           {id: "obf:generic", label: "代码混淆", group: TechGroupObfuscation, macroCategory: ProtOLLVMObfuscation},

	// Runtime defenses
	"anti_debug":          {id: "anti_debug", label: "反调试检测", group: TechGroupAntiDebug, macroCategory: ProtAntiDebug},
	"anti_emulator":       {id: "anti_emulator", label: "模拟器/环境检测", group: TechGroupAntiDebug, macroCategory: ProtAntiDebug},
	"anti_hook":           {id: "anti_hook", label: "反 Hook / Frida 检测", group: TechGroupAntiHook, macroCategory: ProtAntiHook},
	"integrity_signature": {id: "integrity_signature", label: "签名与完整性校验", group: TechGroupIntegrity, macroCategory: ProtIntegritySignature},
	"root_detect":         {id: "root_detect", label: "Root / Magisk 检测", group: TechGroupIntegrity, macroCategory: ProtIntegritySignature},
	"ssl_pinning":         {id: "ssl_pinning", label: "SSL Pinning", group: TechGroupIntegrity, macroCategory: ProtIntegritySignature},
	"risk_reporting":      {id: "risk_reporting", label: "风控/异常上报", group: TechGroupRiskReporting, macroCategory: ProtRiskReporting},
}

var packerSlugAliases = map[string]string{
	"bangcle":      "packer:bangcle",
	"secneo":       "packer:bangcle",
	"libsecmain":   "packer:bangcle",
	"libsecexe":    "packer:bangcle",
	"梆梆":           "packer:bangcle",
	"梆梆加固":         "packer:bangcle",
	"ijiami":       "packer:ijiami",
	"爱加密":          "packer:ijiami",
	"360jiagu":     "packer:360jiagu",
	"360_jiagu":    "packer:360jiagu",
	"jiagu":        "packer:360jiagu",
	"libjiagu":     "packer:360jiagu",
	"360加固":        "packer:360jiagu",
	"tencent_legu": "packer:tencent_legu",
	"legu":         "packer:tencent_legu",
	"libshella":    "packer:tencent_legu",
	"libshellx":    "packer:tencent_legu",
	"腾讯乐固":         "packer:tencent_legu",
	"乐固":           "packer:tencent_legu",
	"yidun":        "packer:yidun",
	"libnesec":     "packer:yidun",
	"网易易盾":         "packer:yidun",
	"易盾":           "packer:yidun",
	"ali_security": "packer:ali_security",
	"ali":          "packer:ali_security",
	"alisecurity":  "packer:ali_security",
	"aliprotect":   "packer:ali_security",
	"sgmain":       "packer:ali_security",
	"libsgmain":    "packer:ali_security",
	"libmobisec":   "packer:ali_security",
	"聚安全":          "packer:ali_security",
	"阿里聚安全":        "packer:ali_security",
	"naga":         "packer:naga",
	"娜迦":           "packer:naga",
	"娜迦加固":         "packer:naga",
	"baidu":        "packer:baidu",
	"baiduprotect": "packer:baidu",
	"baidu_protect": "packer:baidu",
	"libbaiduprotect": "packer:baidu",
	"百度加固":         "packer:baidu",
	"dexprotector": "packer:dexprotector",
	"upx":          "packer:upx",
	"vmprotect":    "packer:vmprotect",
	"vmp":          "packer:vmprotect",
	"themida":      "packer:themida",
	"winlicense":   "packer:themida",
	"enigma":       "packer:enigma",
	"enigmaprotector": "packer:enigma",
	"aspack":       "packer:aspack",
	"armadillo":    "packer:armadillo",
	"mpress":       "packer:mpress",
	"obsidium":     "packer:obsidium",
	"pecompact":    "packer:pecompact",
	"safengine":    "packer:safengine",
	"se_shield":    "packer:safengine",
	"shield_vm":    "packer:safengine",
	"shielden":     "packer:safengine",
	"generic":      "packer:generic",
}

var obfSlugAliases = map[string]string{
	"ollvm_cff":         "obf:ollvm_cff",
	"ollvm_fla":         "obf:ollvm_cff",
	"cff":               "obf:ollvm_cff",
	"fla":               "obf:ollvm_cff",
	"ollvm_bcf":         "obf:ollvm_bcf",
	"bcf":               "obf:ollvm_bcf",
	"ollvm_sub":         "obf:ollvm_sub",
	"ollvm":             "obf:ollvm",
	"obfuscator_llvm":   "obf:ollvm",
	"hikari":            "obf:hikari",
	"r8_proguard":       "obf:r8_proguard",
	"r8":                "obf:r8_proguard",
	"proguard":          "obf:r8_proguard",
	"dexguard":          "obf:dexguard",
	"string_encryption": "obf:string_encryption",
	"string_enc":        "obf:string_encryption",
	"str_enc":           "obf:string_encryption",
	"generic":           "obf:generic",
}

func isNegativeIndicatorValue(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "none", "false", "no", "null", "nil", "n/a", "unknown",
		"unpacked", "not_packed", "not-packed", "not_found", "not-found",
		"无", "未加壳", "无壳", "无混淆", "未混淆", "protection-map", "protection_map":
		return true
	}
	return isProtectionDisclaimer(s)
}

func sanitizeTechSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastUnderscore := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (r > 127 && (unicode.IsLetter(r) || unicode.IsDigit(r))) {
			b.WriteRune(r)
			lastUnderscore = false
		} else if r == '_' || r == '-' || r == ' ' || r == '/' || r == '.' {
			if !lastUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

func formatCustomTechLabel(prefix, rawSuffix string) string {
	display := strings.TrimSpace(rawSuffix)
	if display == "" {
		return prefix
	}
	switch prefix {
	case "packer":
		return display + " (加壳)"
	case "obf":
		return display + " (混淆)"
	default:
		return display
	}
}

func inferCustomAntiGroup(slug string) (string, string) {
	switch {
	case containsAny(slug, "hook", "frida", "xposed", "inject", "substrate", "dobby"):
		return TechGroupAntiHook, ProtAntiHook
	case containsAny(slug, "tamper", "sig", "root", "ssl", "cert", "integrity"):
		return TechGroupIntegrity, ProtIntegritySignature
	case containsAny(slug, "cheat", "fraud", "risk", "ban", "telemetry"):
		return TechGroupRiskReporting, ProtRiskReporting
	default:
		return TechGroupAntiDebug, ProtAntiDebug
	}
}

func inferCustomProtectionGroup(slug string) (string, string) {
	switch {
	case containsAny(slug, "pack", "vmp", "shell", "jiagu", "themida", "upx", "shield", "cryptor"):
		return TechGroupPacker, ProtCommercialPacker
	case containsAny(slug, "obf", "ollvm", "cff", "bcf", "hikari", "proguard", "dexguard"):
		return TechGroupObfuscation, ProtOLLVMObfuscation
	case containsAny(slug, "hook", "frida", "xposed", "inject"):
		return TechGroupAntiHook, ProtAntiHook
	case containsAny(slug, "debug", "ptrace", "emu", "vm", "sandbox", "dump"):
		return TechGroupAntiDebug, ProtAntiDebug
	case containsAny(slug, "risk", "cheat", "telemetry", "ban"):
		return TechGroupRiskReporting, ProtRiskReporting
	default:
		return TechGroupIntegrity, ProtIntegritySignature
	}
}

func resolveKnownTech(id, sig string, strong bool) techMatch {
	def := knownProtectionTechniques[id]
	return techMatch{
		id:            def.id,
		label:         def.label,
		group:         def.group,
		macroCategory: def.macroCategory,
		signal:        sig,
		strong:        strong,
	}
}

// CanonicalizeProtectionFilterID maps user/API protection_category filter values
// (including aliases such as "packer:vmp" or "obf:ollvm-cff" or custom
// "packer:custom-vmp-x86") to their canonical technique or macro category ID.
func CanonicalizeProtectionFilterID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "packer:") {
		slug := sanitizeTechSlug(strings.TrimPrefix(s, "packer:"))
		if slug == "" {
			return ""
		}
		if canon, ok := packerSlugAliases[slug]; ok {
			return canon
		}
		return "packer:" + slug
	}
	if strings.HasPrefix(s, "obf:") || strings.HasPrefix(s, "obfuscator:") {
		suffix := strings.TrimPrefix(strings.TrimPrefix(s, "obfuscator:"), "obf:")
		slug := sanitizeTechSlug(suffix)
		if slug == "" {
			return ""
		}
		if canon, ok := obfSlugAliases[slug]; ok {
			return canon
		}
		return "obf:" + slug
	}
	if strings.HasPrefix(s, "protection:") {
		slug := sanitizeTechSlug(strings.TrimPrefix(s, "protection:"))
		if slug == "" {
			return ""
		}
		if _, ok := knownProtectionTechniques[slug]; ok {
			return slug
		}
		return "protection:" + slug
	}
	norm := strings.ReplaceAll(s, "-", "_")
	if _, ok := knownProtectionTechniques[norm]; ok {
		return norm
	}
	if canon, ok := packerSlugAliases[norm]; ok {
		return canon
	}
	if canon, ok := obfSlugAliases[norm]; ok {
		return canon
	}
	return norm
}

// matchTagOrIndicator resolves one explicit tag, indicator, or structured
// metadata value (from opts.StaticIndicators, opts.ObfuscationTags,
// node.Meta["tags"], node.Meta["packer"], node.Meta["obfuscator"], or
// node.Meta["protection_techniques"]) into concrete techMatch entries.
// Supports open-ended dynamic pass-through for packer:<name>, obf:<name>,
// anti_<name>, and protection:<name>.
func matchTagOrIndicator(rawTag string, defaultNamespace string) []techMatch {
	trimmed := strings.TrimSpace(rawTag)
	if isNegativeIndicatorValue(trimmed) {
		return nil
	}
	lower := strings.ToLower(trimmed)
	// Strip hook-candidate workflow tags so they never pollute anti_hook.
	if lower == "approved-dynamic-hook-candidate" || lower == "dynamic-hook-candidate" || lower == "hook-candidate" {
		return nil
	}
	sig := "indicator:" + lower

	// 1. Explicit namespaced tags or explicit meta["packer"] / meta["obfuscator"] values.
	switch {
	case strings.HasPrefix(lower, "packer:") || defaultNamespace == "packer":
		rawSuffix := trimmed
		if strings.HasPrefix(lower, "packer:") {
			rawSuffix = strings.TrimSpace(trimmed[len("packer:"):])
		}
		if isNegativeIndicatorValue(rawSuffix) {
			return nil
		}
		slug := sanitizeTechSlug(rawSuffix)
		if slug == "" {
			return nil
		}
		if canon, ok := packerSlugAliases[slug]; ok {
			return []techMatch{resolveKnownTech(canon, sig, true)}
		}
		id := "packer:" + slug
		return []techMatch{{
			id:            id,
			label:         formatCustomTechLabel("packer", rawSuffix),
			group:         TechGroupPacker,
			macroCategory: ProtCommercialPacker,
			signal:        sig,
			strong:        true,
		}}

	case strings.HasPrefix(lower, "obf:") || strings.HasPrefix(lower, "obfuscator:") || defaultNamespace == "obf":
		rawSuffix := trimmed
		if strings.HasPrefix(lower, "obfuscator:") {
			rawSuffix = strings.TrimSpace(trimmed[len("obfuscator:"):])
		} else if strings.HasPrefix(lower, "obf:") {
			rawSuffix = strings.TrimSpace(trimmed[len("obf:"):])
		}
		if isNegativeIndicatorValue(rawSuffix) {
			return nil
		}
		slug := sanitizeTechSlug(rawSuffix)
		if slug == "" {
			return nil
		}
		if canon, ok := obfSlugAliases[slug]; ok {
			return []techMatch{resolveKnownTech(canon, sig, true)}
		}
		id := "obf:" + slug
		return []techMatch{{
			id:            id,
			label:         formatCustomTechLabel("obf", rawSuffix),
			group:         TechGroupObfuscation,
			macroCategory: ProtOLLVMObfuscation,
			signal:        sig,
			strong:        true,
		}}

	case strings.HasPrefix(lower, "protection:"):
		rawSuffix := strings.TrimSpace(trimmed[len("protection:"):])
		if isNegativeIndicatorValue(rawSuffix) {
			return nil
		}
		slug := sanitizeTechSlug(rawSuffix)
		if slug == "" {
			return nil
		}
		if _, ok := knownProtectionTechniques[slug]; ok {
			return []techMatch{resolveKnownTech(slug, sig, true)}
		}
		if canon, ok := packerSlugAliases[slug]; ok {
			return []techMatch{resolveKnownTech(canon, sig, true)}
		}
		if canon, ok := obfSlugAliases[slug]; ok {
			return []techMatch{resolveKnownTech(canon, sig, true)}
		}
		grp, macro := inferCustomProtectionGroup(slug)
		return []techMatch{{
			id:            "protection:" + slug,
			label:         formatCustomTechLabel("protection", rawSuffix),
			group:         grp,
			macroCategory: macro,
			signal:        sig,
			strong:        true,
		}}
	}

	// 2. Explicit anti_<name> / anti-<name> tags (known + open-ended pass-through).
	if strings.HasPrefix(lower, "anti_") || strings.HasPrefix(lower, "anti-") {
		slug := sanitizeTechSlug(lower)
		switch slug {
		case "anti_debug", "anti_analysis":
			return []techMatch{resolveKnownTech("anti_debug", sig, true)}
		case "anti_emulator":
			return []techMatch{resolveKnownTech("anti_emulator", sig, true)}
		case "anti_hook":
			return []techMatch{resolveKnownTech("anti_hook", sig, true)}
		case "anti_cheat":
			return []techMatch{resolveKnownTech("risk_reporting", sig, true)}
		default:
			if slug != "" && slug != "anti" {
				grp, macro := inferCustomAntiGroup(slug)
				return []techMatch{{
					id:            slug,
					label:         trimmed,
					group:         grp,
					macroCategory: macro,
					signal:        sig,
					strong:        true,
				}}
			}
		}
	}

	// 3. Unprefixed explicit indicators / tags.
	toks := tokenizeStructured(lower)
	var out []techMatch
	addKnown := func(id string) {
		out = append(out, resolveKnownTech(id, sig, true))
	}

	// Specific packers
	out = append(out, matchSpecificPackersFromText(toks, lower, sig)...)
	// Generic packed indicator only when no specific packer matched and not unpacked.
	if len(out) == 0 && !containsWord(lower, "unpacked") &&
		(hasToken(toks, "packer", "packed") || containsAny(lower, "加壳", "脱壳")) {
		addKnown("packer:generic")
	}

	// Specific obfuscators & passes
	hasSpecificOLLVM := false
	if hasToken(toks, "cff", "fla") || containsAny(lower, "ollvm_cff", "ollvm-cff", "ollvm_fla", "ollvm-fla", "控制流平坦化") {
		addKnown("obf:ollvm_cff")
		hasSpecificOLLVM = true
	}
	if hasToken(toks, "bcf") || containsAny(lower, "ollvm_bcf", "ollvm-bcf", "虚假控制流", "不透明谓词") {
		addKnown("obf:ollvm_bcf")
		hasSpecificOLLVM = true
	}
	if containsAny(lower, "ollvm_sub", "ollvm-sub", "指令替换", "instruction substitution") {
		addKnown("obf:ollvm_sub")
		hasSpecificOLLVM = true
	}
	if !hasSpecificOLLVM && (hasToken(toks, "ollvm") || containsAny(lower, "obfuscator-llvm", "控制流混淆")) {
		addKnown("obf:ollvm")
	}
	if hasToken(toks, "hikari") {
		addKnown("obf:hikari")
	}
	if hasToken(toks, "proguard", "r8") || containsAny(lower, "r8_proguard", "r8-proguard") {
		addKnown("obf:r8_proguard")
	}
	if hasToken(toks, "dexguard") {
		addKnown("obf:dexguard")
	}
	if (hasToken(toks, "string", "str") && hasToken(toks, "enc", "encrypt", "encrypted", "encryption", "obfusc")) ||
		containsAny(lower, "string_enc", "string_encryption", "字符串加密") {
		addKnown("obf:string_encryption")
	} else if !hasSpecificOLLVM && !hasToken(toks, "ollvm", "hikari", "proguard", "r8", "dexguard") &&
		(hasToken(toks, "obfusc", "obfuscate", "obfuscated", "obfuscation") || strings.Contains(lower, "混淆")) {
		addKnown("obf:generic")
	}

	// Runtime defenses
	if hasToken(toks, "ptrace", "antidebug", "tracerpid", "debugger", "isdebuggerconnected") ||
		containsAny(lower, "反调试", "调试检测") {
		addKnown("anti_debug")
	}
	if hasToken(toks, "emulator", "qemu", "goldfish") || containsAny(lower, "environment-probe", "模拟器检测") {
		addKnown("anti_emulator")
	}
	if hasToken(toks, "frida", "xposed", "lsposed", "antihook", "dobby", "substrate", "shadowhook", "sandhook", "zygisk") ||
		containsAny(lower, "反hook", "反 hook", "hook检测", "jni-register") {
		addKnown("anti_hook")
	}
	if hasToken(toks, "root", "magisk", "kernelsu", "apatch", "jailbreak", "isrooted", "checkroot") ||
		containsAny(lower, "root_detect", "root-detect") {
		addKnown("root_detect")
	}
	if hasToken(toks, "sslpinning", "certpinning", "certificatepinner") ||
		containsAny(lower, "ssl_pinning", "ssl-pinning", "证书固定") {
		addKnown("ssl_pinning")
	}
	if hasToken(toks, "integrity", "tamper", "safetynet", "playintegrity", "signature", "attestation") ||
		containsAny(lower, "签名校验", "完整性") {
		addKnown("integrity_signature")
	}
	if hasToken(toks, "telemetry", "risk", "anticheat", "fraud") ||
		containsAny(lower, "report_debug", "risk_report", "risk_reporting", "风控", "封禁", "异常上报") {
		addKnown("risk_reporting")
	}
	return out
}

// matchSpecificPackersFromText matches ONLY genuine commercial / binary packer
// signatures (NEVER ordinary JNI_OnLoad, dlopen, dlsym, System.loadLibrary,
// DexClassLoader, or generic ELF/asset loaders).
func matchSpecificPackersFromText(toks map[string]bool, blob string, sig string) []techMatch {
	var out []techMatch
	add := func(id string) {
		out = append(out, resolveKnownTech(id, sig, true))
	}

	// Android commercial packers
	if hasToken(toks, "bangcle", "secneo", "libsecmain", "libsecexe", "libdexhelper") || containsAny(blob, "梆梆") {
		add("packer:bangcle")
	}
	if hasToken(toks, "ijiami", "libijm", "ijmdata") || containsAny(blob, "爱加密") {
		add("packer:ijiami")
	}
	if hasToken(toks, "360jiagu", "jiagu", "libjiagu") || containsAny(blob, "360加固", "360 加固", "奇虎加固") {
		add("packer:360jiagu")
	}
	if hasToken(toks, "legu", "libshella", "libshellx", "txshell") || containsAny(blob, "tencent_legu", "腾讯乐固", "乐固") {
		add("packer:tencent_legu")
	}
	if hasToken(toks, "yidun", "libnesec") || containsAny(blob, "网易易盾", "易盾") {
		add("packer:yidun")
	}
	if hasToken(toks, "sgmain", "libsgmain", "libmobisec", "aliprotect", "alisecurity") ||
		containsAny(blob, "ali_security", "聚安全", "阿里聚安全", "阿里加固") {
		add("packer:ali_security")
	}
	if hasToken(toks, "naga", "libddog", "libfdog", "libchaosvmp") || containsAny(blob, "娜迦") {
		add("packer:naga")
	}
	if hasToken(toks, "baiduprotect", "libbaiduprotect") || containsAny(blob, "baidu_protect", "百度加固") {
		add("packer:baidu")
	}
	if hasToken(toks, "dexprotector") {
		add("packer:dexprotector")
	}

	// x86 / x64 / Native packers & VMs
	if hasToken(toks, "upx", "upx0", "upx1") {
		add("packer:upx")
	}
	if hasToken(toks, "vmprotect", "vmp", "vmp0", "vmp1", "vmp2") {
		add("packer:vmprotect")
	}
	if hasToken(toks, "themida", "winlicense", "winlice", "oreans") {
		add("packer:themida")
	}
	if hasToken(toks, "enigma", "enigmaprotector") {
		add("packer:enigma")
	}
	if hasToken(toks, "aspack") {
		add("packer:aspack")
	}
	if hasToken(toks, "armadillo") {
		add("packer:armadillo")
	}
	if hasToken(toks, "mpress") {
		add("packer:mpress")
	}
	if hasToken(toks, "obsidium") {
		add("packer:obsidium")
	}
	if hasToken(toks, "pecompact") {
		add("packer:pecompact")
	}
	if hasToken(toks, "safengine", "shielden") || containsAny(blob, "se_shield", "shield_vm") {
		add("packer:safengine")
	}
	return out
}

// ClassifyNodeProtectionCategories returns the sorted canonical macro protection
// posture categories matched by n (empty for non-protection or boilerplate nodes).
func ClassifyNodeProtectionCategories(n Node) []string {
	cats, _ := classifyNodeProtections(n, InferLayer(n))
	return cats
}

// ClassifyNodeProtectionTechniques returns the sorted dynamic protection
// technique IDs matched by n (e.g. "packer:ijiami", "obf:ollvm_cff",
// "packer:custom_vmp_x86", "anti_debug").
func ClassifyNodeProtectionTechniques(n Node) []string {
	_, techs := classifyNodeProtections(n, InferLayer(n))
	return techs
}

func classifyNodeProtections(n Node, layer NodeLayer) (categories []string, techniques []string) {
	matches := matchNodeProtectionTechniques(n, layer)
	if len(matches) == 0 {
		return nil, nil
	}
	seenCat := make(map[string]bool, len(matches))
	seenTech := make(map[string]bool, len(matches))
	for _, m := range matches {
		if m.macroCategory != "" && !seenCat[m.macroCategory] {
			seenCat[m.macroCategory] = true
			categories = append(categories, m.macroCategory)
		}
		if m.id != "" && !seenTech[m.id] {
			seenTech[m.id] = true
			techniques = append(techniques, m.id)
		}
	}
	sort.Strings(categories)
	sort.Strings(techniques)
	return categories, techniques
}

func hasNodePackerTechnique(n Node, layer NodeLayer) bool {
	for _, m := range matchNodeProtectionTechniques(n, layer) {
		if m.group == TechGroupPacker {
			return true
		}
	}
	return false
}

func stripExplicitTaxonomyTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		l := strings.ToLower(strings.TrimSpace(raw))
		if strings.HasPrefix(l, "packer:") ||
			strings.HasPrefix(l, "obf:") ||
			strings.HasPrefix(l, "obfuscator:") ||
			strings.HasPrefix(l, "protection:") ||
			strings.HasPrefix(l, "anti_") ||
			strings.HasPrefix(l, "anti-") {
			continue
		}
		out = append(out, raw)
	}
	return out
}

func matchNodeProtectionTechniques(n Node, layer NodeLayer) []techMatch {
	if isSupersededNode(n) {
		return nil
	}
	rawTags := metaStrings(n.Meta, "tags")
	// Exclude explicit namespaced taxonomy tags (handled authoritatively in Step A)
	// from heuristic tokenization so custom tags like "packer:custom_vmp_x86" do
	// not bleed sub-tokens ("vmp") into unrelated built-in rules like VMProtect.
	sanitizedTags := sanitizeAnalysisTags(stripExplicitTaxonomyTags(rawTags))
	symbolBlob := strings.ToLower(strings.Join([]string{n.ID, n.Name, n.Pkg}, " "))
	semName := metaString(n.Meta, "semantic_name")
	identBlob := strings.ToLower(strings.Join([]string{n.ID, n.Name, n.Pkg, semName, sanitizedTags}, " "))
	summaryClean := cleanNonDisclaimedSummary(metaString(n.Meta, "summary"))
	isAndroidX, isUI := isAndroidXOrUIBoilerplate(n, identBlob, symbolBlob)
	if isAndroidX {
		return nil
	}

	identTokens := tokenizeStructured(n.ID, n.Name, n.Pkg, semName, sanitizedTags)
	summaryTokens := tokenizeStructured(summaryClean)
	tagTokens := tokenizeStructured(sanitizedTags)
	tagBlob := strings.ToLower(sanitizedTags)

	var out []techMatch
	seen := make(map[string]bool)
	addMatch := func(m techMatch) {
		if m.id == "" || seen[m.id] {
			return
		}
		seen[m.id] = true
		out = append(out, m)
	}
	addKnown := func(id, sig string, strong bool) {
		addMatch(resolveKnownTech(id, sig, strong))
	}

	// A. Explicit structured metadata fields & tags (with open-ended pass-through).
	for _, v := range metaStrings(n.Meta, "packer") {
		for _, m := range matchTagOrIndicator(v, "packer") {
			addMatch(m)
		}
	}
	for _, v := range metaStrings(n.Meta, "obfuscator") {
		for _, m := range matchTagOrIndicator(v, "obf") {
			addMatch(m)
		}
	}
	for _, v := range metaStrings(n.Meta, "protection_techniques") {
		for _, m := range matchTagOrIndicator(v, "") {
			addMatch(m)
		}
	}
	for _, tag := range rawTags {
		for _, m := range matchTagOrIndicator(tag, "") {
			addMatch(m)
		}
	}
	// Also honor explicit namespaced prefixes embedded in node ID or Name (e.g. packer:custom_vmp_x86).
	for _, cand := range []string{n.ID, n.Name} {
		lc := strings.ToLower(strings.TrimSpace(cand))
		if strings.HasPrefix(lc, "packer:") || strings.HasPrefix(lc, "obf:") || strings.HasPrefix(lc, "protection:") {
			for _, m := range matchTagOrIndicator(cand, "") {
				addMatch(m)
			}
		}
	}

	// B. Genuine Commercial / Binary Packers (strictly NO JNI_OnLoad / dlopen / dlsym / System.loadLibrary / DexClassLoader!).
	isUnpacked := metaBool(n.Meta, "unpacked") || containsWord(identBlob, "unpacked") || containsWord(summaryClean, "unpacked")
	for _, m := range matchSpecificPackersFromText(identTokens, identBlob, "packer/signature") {
		addMatch(m)
	}
	for _, m := range matchSpecificPackersFromText(summaryTokens, summaryClean, "packer/summary") {
		addMatch(m)
	}
	hasSpecificPacker := false
	for _, m := range out {
		if m.group == TechGroupPacker && m.id != "packer:generic" {
			hasSpecificPacker = true
			break
		}
	}
	if !hasSpecificPacker && !isUnpacked && (metaBool(n.Meta, "is_packed") ||
		hasToken(tagTokens, "packer", "packed") ||
		containsAny(tagBlob, "加壳", "脱壳") ||
		hasToken(identTokens, "packer")) {
		addKnown("packer:generic", "packer/is_packed", true)
	}

	// C. Obfuscators & Specific Passes.
	if hasToken(identTokens, "cff", "fla") ||
		containsAny(identBlob, "ollvm_cff", "ollvm-cff", "ollvm_fla", "ollvm-fla", "控制流平坦化") ||
		hasToken(summaryTokens, "cff", "fla") ||
		containsAny(summaryClean, "控制流平坦化") {
		addKnown("obf:ollvm_cff", "obf/ollvm-cff", true)
	}
	if hasToken(identTokens, "bcf") ||
		containsAny(identBlob, "ollvm_bcf", "ollvm-bcf", "虚假控制流", "不透明谓词") ||
		hasToken(summaryTokens, "bcf") ||
		containsAny(summaryClean, "虚假控制流", "不透明谓词") {
		addKnown("obf:ollvm_bcf", "obf/ollvm-bcf", true)
	}
	if containsAny(identBlob, "ollvm_sub", "ollvm-sub", "指令替换", "instruction substitution") ||
		containsAny(summaryClean, "ollvm_sub", "ollvm-sub", "指令替换", "instruction substitution") {
		addKnown("obf:ollvm_sub", "obf/ollvm-sub", true)
	}
	if hasToken(identTokens, "hikari") || hasToken(summaryTokens, "hikari") {
		addKnown("obf:hikari", "obf/hikari", true)
	}
	if hasToken(identTokens, "proguard") ||
		containsAny(identBlob, "r8_proguard", "r8-proguard", "r8/proguard") ||
		hasToken(summaryTokens, "proguard") {
		addKnown("obf:r8_proguard", "obf/r8-proguard", true)
	}
	if hasToken(identTokens, "dexguard") || hasToken(summaryTokens, "dexguard") {
		addKnown("obf:dexguard", "obf/dexguard", true)
	}
	hasSpecificOLLVM := seen["obf:ollvm_cff"] || seen["obf:ollvm_bcf"] || seen["obf:ollvm_sub"]
	if !hasSpecificOLLVM && (hasToken(identTokens, "ollvm", "llvm") ||
		containsAny(identBlob, "obfuscator-llvm", "控制流混淆") ||
		hasToken(summaryTokens, "ollvm") ||
		containsAny(summaryClean, "控制流混淆")) {
		addKnown("obf:ollvm", "obf/ollvm", true)
	}
	hasSpecificObf := false
	for _, m := range out {
		if m.group == TechGroupObfuscation && m.id != "obf:string_encryption" && m.id != "obf:generic" {
			hasSpecificObf = true
			break
		}
	}
	if !hasSpecificObf && (metaBool(n.Meta, "is_obfuscated") ||
		hasToken(identTokens, "obfusc", "obfuscate", "obfuscated", "obfuscation") ||
		containsAny(identBlob, "混淆")) {
		addKnown("obf:generic", "obf/generic", true)
	}

	// D. String / Asset / Payload Encryption.
	if !isUI && (hasToken(identTokens, "decrypt", "decryption", "cipher", "aes", "gcm", "chacha", "rc4", "xor") &&
		(hasToken(identTokens, "str", "string", "strings", "asset", "assets", "pak", "res", "resource", "config", "payload", "dex", "key", "keystore") ||
			containsAny(identBlob, "字符串加密", "字符串解密", "资源加密", "资源解密", "配置解密")) ||
		containsAny(identBlob, "字符串加密", "字符串解密", "资源解密", "资源释放") ||
		containsAny(summaryClean, "字符串加密", "字符串解密") ||
		(hasToken(identTokens, "extract", "unpack", "decrypt") && hasToken(identTokens, "asset", "assets", "pak", "resource", "payload"))) {
		addKnown("obf:string_encryption", "string/asset-encryption", true)
	}

	// E. Anti-Debug & Anti-Emulator / Environment Probe.
	// Note: ordinary kill()/sysctl()/prctl() without anti-debug context and
	// generic sink:device nodes must NOT trigger false-positive detections.
	if metaBool(n.Meta, "anti_debug") ||
		hasToken(identTokens,
			"ptrace", "tracerpid", "antidebug", "isdebuggerconnected", "isdebugger", "debugger",
			"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
			"destroyforcibly", "sigtrap", "seccomp", "rdtsc", "csops",
		) ||
		(hasToken(identTokens, "kill", "sigkill", "killprocess", "tgkill", "tkill") &&
			hasToken(identTokens, "debug", "debugger", "anti", "tamper", "guard", "frida", "hook", "self")) ||
		containsAny(identBlob,
			"anti_debug", "anti-debug", "ro.debuggable", "proc/self/status",
			"pt_deny_attach", "p_traced", "anti_analysis", "反调试", "调试检测", "进程内存读取",
		) ||
		containsAny(summaryClean,
			"ptrace", "tracerpid", "antidebug", "anti_debug", "anti-debug",
			"isdebuggerconnected", "isdebuggerpresent", "ro.debuggable", "proc/self/status", "反调试", "调试检测",
		) {
		addKnown("anti_debug", "anti-debug", true)
	}
	if hasEmulatorArtifactSignals(identTokens, identBlob, summaryClean) {
		addKnown("anti_emulator", "anti-emulator/env-probe", true)
	}

	// F. Anti-Hook / Frida / Xposed / GOT-PLT / Inline-Hook.
	// Note: bare "got", "plt", "maps", or "hook" without anti-hook context must
	// NOT trigger false-positive anti_hook posture.
	if hasAntiHookSignals(n, identTokens, identBlob, summaryClean) {
		addKnown("anti_hook", "anti-hook/injection", true)
	}

	// G. Root / Magisk Detection, SSL Pinning, and Signature / Integrity Verification.
	// Note: generic sink:crypto / ordinary sha256/aes without integrity/signature
	// context must NOT trigger integrity_signature.
	if !isUI {
		if hasToken(identTokens, "magisk", "kernelsu", "apatch", "superuser", "jailbreak", "cydia", "isrooted", "checkroot") ||
			(hasToken(identTokens, "root") && (hasToken(identTokens, "detect", "check", "guard", "probe", "anti", "su", "env") || containsAny(identBlob, "root检测", "root 检测", "root 环境"))) ||
			containsAny(identBlob, "root_detect", "root-detect", "/bin/su", "/xbin/su", "which su", "root检测", "root 检测", "root 环境") {
			addKnown("root_detect", "root/magisk-detect", true)
		}
		if hasToken(identTokens, "sslpinning", "certpinning", "certificatepinner") ||
			containsAny(identBlob, "ssl_pinning", "ssl-pinning", "cert_pinning", "cert_pin", "certpin", "证书固定", "证书绑定") ||
			(hasToken(identTokens, "pinning", "pin") && hasToken(identTokens, "ssl", "tls", "cert", "certificate", "http", "https")) {
			addKnown("ssl_pinning", "ssl-pinning", true)
		}
		if hasIntegritySignatureSignals(identTokens, identBlob, summaryClean) {
			addKnown("integrity_signature", "integrity/signature", true)
		}
	}

	// H. Risk Reporting / Ban / Telemetry / Debug Reporting.
	if !isUI && (hasToken(identTokens, "telemetry", "ban", "banned", "risk", "fraud", "cheat", "anticheat") ||
		containsAny(identBlob, "report_debug", "risk_report", "anti_cheat", "风控", "封禁", "调试上报", "异常上报", "风险上报") ||
		containsAny(summaryClean, "风控上报", "封禁", "调试上报", "risk telemetry")) {
		addKnown("risk_reporting", "risk-reporting/telemetry", true)
	}

	return out
}

func hasEmulatorArtifactSignals(identTokens map[string]bool, identBlob, summaryClean string) bool {
	return hasToken(identTokens,
		"qemu", "emulator", "goldfish", "vbox", "virtualbox", "genymotion",
		"cpuid", "hypervisor", "vmware", "bluestacks", "nox", "ldplayer", "antiemulator",
	) ||
		containsAny(identBlob,
			"anti_emulator", "anti-emulator", "ro.kernel.qemu", "ro.hardware.goldfish",
			"ro.product.model.emulator", "qemu_pipe", "environment-probe",
			"模拟器检测", "环境异常",
		) ||
		containsAny(summaryClean,
			"ro.kernel.qemu", "qemu", "goldfish", "virtualbox", "genymotion", "hypervisor", "cpuid", "模拟器检测",
		)
}

func hasAntiHookSignals(n Node, identTokens map[string]bool, identBlob, summaryClean string) bool {
	if metaBool(n.Meta, "anti_hook") {
		return true
	}
	if bk, ok := NodeBehavior(n); ok && bk == BehaviorHook {
		return true
	}
	if hasToken(identTokens,
		"frida", "xposed", "lsposed", "substrate", "dobby", "whale",
		"shadowhook", "sandhook", "zygisk", "antihook", "inlinehook",
		"artmethod", "ishooked", "checkhook",
	) {
		return true
	}
	// Require hook/scan/check/integrity context for got/plt/maps/hook so
	// ordinary ELF PLT stubs, HashMap/maps helpers, or UI hooks never fire.
	if hasToken(identTokens, "got", "plt") && hasToken(identTokens, "hook", "check", "verify", "scan", "tamper", "integrity", "guard", "anti", "detect") {
		return true
	}
	if hasToken(identTokens, "maps") && hasToken(identTokens, "scan", "check", "frida", "hook", "anti", "detect", "guard", "proc", "self") {
		return true
	}
	if containsAny(identBlob,
		"gum-js-loop", "anti_hook", "anti-hook", "method_hook", "inline_hook", "inline-hook", "inline hook",
		"got_hook", "plt_hook", "got/plt", "proc/self/maps", "jni-register",
		"hook_detect", "detect_hook", "反hook", "反 hook", "hook检测", "hook 检测",
	) {
		return true
	}
	return containsAny(summaryClean,
		"frida", "xposed", "lsposed", "substrate", "dobby", "shadowhook", "sandhook",
		"gum-js-loop", "antihook", "anti_hook", "anti-hook", "proc/self/maps",
		"inline hook", "inline_hook", "got_hook", "plt_hook", "反hook", "反 hook", "hook检测",
	)
}

func hasIntegritySignatureSignals(identTokens map[string]bool, identBlob, summaryClean string) bool {
	if hasVerifySigTokens(identTokens, identBlob) {
		return true
	}
	if hasToken(identTokens,
		"getsignatures", "signinginfo", "winverifytrust", "seccodecheckvalidity",
		"apksignature", "codesign", "codesigning",
		"tamper", "antitamper", "integrity", "authenticity",
		"safetynet", "playintegrity", "attest", "attestation",
		"certpin", "sigcheck", "selfcheck",
	) {
		return true
	}
	if (hasToken(identTokens, "crc32", "crc16", "checksum") &&
		hasToken(identTokens, "self", "code", "text", "elf", "apk", "dex", "section", "binary", "tamper", "integrity", "verify", "check", "guard")) {
		return true
	}
	if containsAny(identBlob,
		"get_signatures", "apk_signature", "cert_pin", "self_check", "self-check",
		"winverifytrust", "seccodecheckvalidity", "signinginfo",
		"完整性", "防篡改", "签名校验", "签名验证",
	) {
		return true
	}
	return containsAny(summaryClean,
		"get_signatures", "apk_signature", "winverifytrust", "seccodecheckvalidity",
		"完整性校验", "防篡改", "签名校验", "签名验证", "self-check",
	)
}

func isMultiPlatformStartupEntry(n Node, symbolBlob string, identTokens map[string]bool) bool {
	if strings.HasPrefix(n.ID, "entry:") {
		return true
	}
	if metaBool(n.Meta, "is_entry") {
		if bk, ok := NodeBehavior(n); !ok || bk != BehaviorUIRender {
			return true
		}
	}
	// Android lifecycle bootstrap
	if containsAny(symbolBlob,
		"mainactivity", "attachbasecontext",
		"application.oncreate", "application;->oncreate",
		"contentprovider.oncreate", "contentprovider;->oncreate",
		"activity.oncreate", "activity;->oncreate",
		"activity.onresume", "activity;->onresume",
		"->oncreate(", ".oncreate", "->onresume(", ".onresume",
	) {
		return true
	}
	// Windows PE startup entrypoints
	if hasToken(identTokens, "winmain", "wwinmain", "dllmain", "driverentry", "tlscallback", "maincrtstartup", "winmaincrtstartup", "dllmaincrtstartup") ||
		containsAny(symbolBlob, "tls_callback", "tlscallback", "driverentry", "dllmain", "winmain") {
		return true
	}
	// ELF / Firmware startup entrypoints
	nameLower := strings.ToLower(strings.TrimSpace(n.Name))
	if nameLower == "_start" || nameLower == "main" || nameLower == "reset_handler" || nameLower == "reset_isr" ||
		strings.Contains(symbolBlob, ".init_array") ||
		strings.HasSuffix(symbolBlob, "!_start") || strings.HasSuffix(symbolBlob, "!main") ||
		strings.HasSuffix(symbolBlob, "::main") || strings.Contains(symbolBlob, "reset_handler") {
		return true
	}
	// iOS / macOS startup entrypoints
	if containsAny(symbolBlob, "didfinishlaunchingwithoptions", "willfinishlaunchingwithoptions", "lc_main") ||
		nameLower == "+load" || (strings.HasPrefix(nameLower, "+[") && strings.HasSuffix(nameLower, " load]")) {
		return true
	}
	return false
}

func hasVerifySigTokens(toks map[string]bool, blob string) bool {
	if containsAny(blob, "签名校验", "签名验证", "授权签名", "校验签名", "release 签名") {
		return true
	}
	if hasToken(toks, "verifysig", "verifysignature", "sigverify", "signatureverify", "checksig", "checksignature") {
		return true
	}
	return hasToken(toks, "verify", "check", "validate") &&
		hasToken(toks, "sig", "signature", "sha", "sha256", "sha1", "cert", "certificate", "checksum", "crc", "crc32", "hmac", "integrity")
}

// classifyProtectionMapNode classifies a node strictly for the protection-map
// (自我保护全景) lens using generic protection heuristics (zero single-sample
// overfitting literals). Only genuine protection, anti-debug, anti-hook,
// packer/obfuscation/VM, integrity/root, and core bootstrap entry nodes
// earn Highlight=true (relevance >= 0.70); unrelated UI/Compose/business/AndroidX
// nodes remain unhighlighted at low relevance (0.25-0.35).
func classifyProtectionMapNode(n Node, layer NodeLayer) (string, float64) {
	sanitizedTags := sanitizeAnalysisTags(metaStrings(n.Meta, "tags"))
	symbolBlob := strings.ToLower(strings.Join([]string{n.ID, n.Name, n.Pkg}, " "))
	semName := metaString(n.Meta, "semantic_name")
	identBlob := strings.ToLower(strings.Join([]string{n.ID, n.Name, n.Pkg, semName, sanitizedTags}, " "))
	identTokens := tokenizeStructured(n.ID, n.Name, n.Pkg, semName, sanitizedTags)
	summaryClean := cleanNonDisclaimedSummary(metaString(n.Meta, "summary"))
	summaryTokens := tokenizeStructured(summaryClean)

	isAndroidX, isUI := isAndroidXOrUIBoilerplate(n, identBlob, symbolBlob)

	// 0. Multi-platform startup entrypoints (Android, Windows PE, ELF/Firmware,
	// iOS/macOS, and explicit meta["is_entry"]) take precedence over incidental
	// keywords in semantic names.
	if !strings.HasPrefix(n.ID, "ui:") && !isAndroidX && isMultiPlatformStartupEntry(n, symbolBlob, identTokens) {
		return "entry", 0.80
	}

	// 1. Anti-debug / anti-emulator / tracer / environment probe checks.
	if !isAndroidX && (metaBool(n.Meta, "anti_debug") ||
		hasToken(identTokens,
			"ptrace", "tracerpid", "antidebug", "isdebuggerconnected", "isdebugger", "debugger",
			"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
			"destroyforcibly", "sigtrap", "seccomp", "rdtsc", "csops",
		) ||
		(hasToken(identTokens, "kill", "sigkill", "killprocess", "tgkill", "tkill") &&
			hasToken(identTokens, "debug", "debugger", "anti", "tamper", "guard", "frida", "hook", "self")) ||
		containsAny(identBlob,
			"anti_debug", "anti-debug", "ro.debuggable", "proc/self/status",
			"pt_deny_attach", "p_traced", "anti_analysis", "反调试", "调试检测", "调试上报", "进程内存读取",
		) ||
		containsAny(summaryClean,
			"ptrace", "tracerpid", "antidebug", "anti_debug", "anti-debug",
			"isdebuggerconnected", "isdebuggerpresent", "ro.debuggable", "proc/self/status",
			"反调试", "调试检测", "调试上报",
		) ||
		hasEmulatorArtifactSignals(identTokens, identBlob, summaryClean)) {
		return "anti_debug", 0.90
	}

	// 2. Anti-hook / Frida / Xposed / GOT-PLT / inline-hook.
	if !isAndroidX && hasAntiHookSignals(n, identTokens, identBlob, summaryClean) {
		return "anti_hook", 0.90
	}

	// 3a. Primary genuine packer / obfuscation / VM / encrypted-asset signals
	// (ordinary dlopen / dlsym / JNI_OnLoad / .init_array / System.loadLibrary
	// MUST NOT be placed here with high relevance unless genuine packer/VM/obf signals exist).
	if !isAndroidX && (metaBool(n.Meta, "is_packed") || metaBool(n.Meta, "is_obfuscated") ||
		hasToken(identTokens,
			"packer", "unpack", "upx", "vmprotect", "themida", "winlicense",
			"jiagu", "360jiagu", "bangcle", "secneo", "ijiami", "legu", "yidun",
			"sgmain", "naga", "baiduprotect", "dexprotector",
			"enigma", "aspack", "armadillo", "mpress", "obsidium", "pecompact", "safengine",
			"ollvm", "hikari", "dexguard", "proguard",
			"obfusc", "obfuscate", "obfuscated", "obfuscation",
			"vmp", "llvm", "cff", "bcf", "fla", "shield",
		) ||
		(hasToken(identTokens, "extract", "unpack", "decrypt") && hasToken(identTokens, "asset", "assets", "pak", "resource", "payload")) ||
		containsAny(identBlob,
			"packer:", "obf:", "vm_handler", "控制流平坦化", "字符串加密", "混淆", "加壳",
			"inmemorydexclassloader",
		) ||
		hasToken(summaryTokens, "vmprotect", "ollvm", "ijiami", "bangcle", "themida", "hikari") ||
		containsAny(summaryClean, "控制流平坦化", "控制流混淆", "字符串加密", "inmemorydexclassloader")) {
		return "packer_vm", 0.88
	}

	// 4. Integrity / signature / tamper / root-env / SSL pinning / ban telemetry.
	if !isUI && (hasIntegritySignatureSignals(identTokens, identBlob, summaryClean) ||
		hasToken(identTokens,
			"magisk", "kernelsu", "apatch", "superuser", "jailbreak", "cydia",
			"sslpinning", "certpinning", "certificatepinner",
			"isrooted", "checkroot", "ban", "telemetry", "anticheat",
		) ||
		(hasToken(identTokens, "root") && (hasToken(identTokens, "detect", "check", "guard", "probe", "anti", "su", "env") || containsAny(identBlob, "root检测", "root 检测", "root 环境"))) ||
		containsAny(identBlob,
			"root_detect", "root-detect", "/bin/su", "/xbin/su", "which su", "root检测", "root 检测", "root 环境",
			"ssl_pinning", "ssl-pinning", "cert_pinning", "cert_pin",
			"风控", "封禁", "report_debug",
		)) {
		return "integrity_sink", 0.85
	}

	// 3b. Secondary explicit guard / decrypt helper signals (excluding ordinary
	// JNI_OnLoad / dlopen / dlsym / .init_array loaders).
	nameLower := strings.ToLower(strings.TrimSpace(n.Name))
	isOrdinaryLoader := nameLower == "jni_onload" || nameLower == "jni_onunload" ||
		nameLower == "dlopen" || nameLower == "dlsym" || nameLower == "dl_iterate_phdr" ||
		strings.Contains(nameLower, ".init_array")
	if !isUI && !isAndroidX && !isOrdinaryLoader && (hasToken(identTokens, "guard", "decrypt") ||
		(strings.Contains(identBlob, "<clinit>") && hasToken(identTokens, "guard", "shield", "pack", "protect"))) {
		return "packer_vm", 0.82
	}

	// 5. Explicit non-UI entry nodes.
	if layer == LayerEntry && !isUI {
		if bk, ok := NodeBehavior(n); !ok || bk != BehaviorUIRender {
			return "entry", 0.75
		}
	}

	// Unhighlighted fallback for non-protection business/UI/boilerplate nodes.
	switch layer {
	case LayerSink:
		return "integrity_sink", 0.35
	case LayerBridge, LayerNative:
		return "packer_vm", 0.35
	default:
		if isUI {
			return "entry", 0.25
		}
		return "entry", 0.30
	}
}

func techGroupOrder(group string) int {
	switch group {
	case TechGroupPacker:
		return 0
	case TechGroupObfuscation:
		return 1
	case TechGroupAntiDebug:
		return 2
	case TechGroupAntiHook:
		return 3
	case TechGroupIntegrity:
		return 4
	case TechGroupRiskReporting:
		return 5
	default:
		return 6
	}
}

func rankRepresentativeNodeIDs(nodes []TopicNode, limit int) []string {
	if len(nodes) == 0 || limit <= 0 {
		return nil
	}
	ranked := append([]TopicNode(nil), nodes...)
	sort.Slice(ranked, func(i, j int) bool {
		ni, nj := ranked[i], ranked[j]
		if ni.Evidence.DynamicVerified != nj.Evidence.DynamicVerified {
			return ni.Evidence.DynamicVerified
		}
		if ni.Evidence.HumanReviewed != nj.Evidence.HumanReviewed {
			return ni.Evidence.HumanReviewed
		}
		if ni.HitCount != nj.HitCount {
			return ni.HitCount > nj.HitCount
		}
		if ni.Relevance != nj.Relevance {
			return ni.Relevance > nj.Relevance
		}
		return ni.ID < nj.ID
	})
	repLimit := minInt(len(ranked), limit)
	repIDs := make([]string, repLimit)
	for i := 0; i < repLimit; i++ {
		repIDs[i] = ranked[i].ID
	}
	return repIDs
}

// buildProtectionPostureSummary adjudicates both the backward-compatible
// 7-dimension macro posture view (detected | suspected | not_found) and the
// data-driven DetectedTechniques list containing ONLY techniques actually
// discovered on this target.
func buildProtectionPostureSummary(nodes []TopicNode, gaps []GapAnchor, opts TopicProjectionOptions) *ProtectionPostureSummary {
	type dimAcc struct {
		nodes      []TopicNode
		dynCount   int
		signals    map[string]bool
		gapIDs     map[string]bool
		hasStrong  bool
		hasSuspect bool
	}
	type techAcc struct {
		id         string
		label      string
		group      string
		nodes      []TopicNode
		dynCount   int
		signals    map[string]bool
		hasStrong  bool
		hasSuspect bool
	}

	accs := make(map[string]*dimAcc, 7)
	for _, cat := range AllProtectionCategories() {
		accs[cat] = &dimAcc{
			signals: make(map[string]bool),
			gapIDs:  make(map[string]bool),
		}
	}
	techAccs := make(map[string]*techAcc)
	getTech := func(m techMatch) *techAcc {
		ta, ok := techAccs[m.id]
		if !ok {
			ta = &techAcc{
				id:      m.id,
				label:   m.label,
				group:   m.group,
				signals: make(map[string]bool),
			}
			techAccs[m.id] = ta
		}
		return ta
	}

	// 1. Target-level explicit metadata indicators.
	if opts.TargetIsPacked {
		a := accs[ProtCommercialPacker]
		a.hasStrong = true
		a.signals["target:is_packed"] = true
	}
	if opts.TargetIsObfuscated {
		a := accs[ProtOLLVMObfuscation]
		a.hasSuspect = true
		a.signals["target:is_obfuscated"] = true
	}
	for _, rawTag := range append(append([]string(nil), opts.ObfuscationTags...), opts.StaticIndicators...) {
		for _, m := range matchTagOrIndicator(rawTag, "") {
			if a, ok := accs[m.macroCategory]; ok {
				if m.strong {
					a.hasStrong = true
				} else {
					a.hasSuspect = true
				}
				a.signals[m.signal] = true
			}
			ta := getTech(m)
			if m.strong {
				ta.hasStrong = true
			} else {
				ta.hasSuspect = true
			}
			ta.signals[m.signal] = true
		}
	}

	// 2. Node-level protection evidence.
	for _, tn := range nodes {
		matches := matchNodeProtectionTechniques(tn.Node, tn.Layer)
		if len(matches) == 0 {
			continue
		}
		seenCat := make(map[string]bool, len(matches))
		seenTech := make(map[string]bool, len(matches))
		for _, m := range matches {
			isStrong := tn.Evidence.DynamicVerified || tn.Evidence.HumanReviewed || (m.strong && tn.Evidence.StaticFact && !tn.Evidence.Inferred)

			if a, ok := accs[m.macroCategory]; ok {
				a.signals[m.signal] = true
				if !seenCat[m.macroCategory] {
					seenCat[m.macroCategory] = true
					a.nodes = append(a.nodes, tn)
					if tn.Evidence.DynamicVerified {
						a.dynCount++
					}
				}
				if isStrong {
					a.hasStrong = true
				} else {
					a.hasSuspect = true
				}
			}

			ta := getTech(m)
			ta.signals[m.signal] = true
			if !seenTech[m.id] {
				seenTech[m.id] = true
				ta.nodes = append(ta.nodes, tn)
				if tn.Evidence.DynamicVerified {
					ta.dynCount++
				}
			}
			if isStrong {
				ta.hasStrong = true
			} else {
				ta.hasSuspect = true
			}
		}
	}

	// 3. Gap anchors can contribute suspected clues & related_gap_ids.
	hasPackedGap := false
	hasObfGap := false
	for _, gap := range gaps {
		var cat string
		switch gap.Reason {
		case GapPacked:
			cat = ProtCommercialPacker
			hasPackedGap = true
		case GapObfuscated:
			cat = ProtOLLVMObfuscation
			hasObfGap = true
		case GapPermission:
			cat = ProtAntiDebug
		}
		if cat != "" {
			a := accs[cat]
			a.gapIDs[gap.ID] = true
			if !a.hasStrong {
				a.hasSuspect = true
			}
			a.signals["gap:"+gap.Reason] = true
		}
	}

	// 4. Generic fallback techniques ONLY when target-level flags/gaps indicate
	// packing or obfuscation without any more specific vendor/pass detected.
	hasSpecificPacker := false
	hasSpecificObf := false
	for id, ta := range techAccs {
		if ta.group == TechGroupPacker && id != "packer:generic" {
			hasSpecificPacker = true
		}
		if ta.group == TechGroupObfuscation && id != "obf:string_encryption" && id != "obf:generic" {
			hasSpecificObf = true
		}
	}
	if !hasSpecificPacker && (opts.TargetIsPacked || hasPackedGap) {
		ta := getTech(resolveKnownTech("packer:generic", "target:is_packed", opts.TargetIsPacked))
		if opts.TargetIsPacked {
			ta.hasStrong = true
			ta.signals["target:is_packed"] = true
		}
		if hasPackedGap {
			ta.hasSuspect = true
			ta.signals["gap:packed"] = true
		}
	}
	if !hasSpecificObf && (opts.TargetIsObfuscated || hasObfGap) {
		ta := getTech(resolveKnownTech("obf:generic", "target:is_obfuscated", false))
		ta.hasSuspect = true
		if opts.TargetIsObfuscated {
			ta.signals["target:is_obfuscated"] = true
		}
		if hasObfGap {
			ta.signals["gap:obfuscated"] = true
		}
	}

	summary := &ProtectionPostureSummary{
		Dimensions: make([]ProtectionDimension, 0, 7),
	}
	for _, cat := range AllProtectionCategories() {
		a := accs[cat]
		status := ProtectionStatusNotFound
		switch {
		case a.hasStrong:
			status = ProtectionStatusDetected
			summary.DetectedCount++
		case a.hasSuspect:
			status = ProtectionStatusSuspected
			summary.SuspectedCount++
		default:
			summary.NotFoundCount++
		}

		repIDs := rankRepresentativeNodeIDs(a.nodes, 8)

		var sigs []string
		for s := range a.signals {
			sigs = append(sigs, s)
		}
		sort.Strings(sigs)

		var relGaps []string
		for gid := range a.gapIDs {
			relGaps = append(relGaps, gid)
		}
		sort.Strings(relGaps)

		summary.Dimensions = append(summary.Dimensions, ProtectionDimension{
			Category:              cat,
			Label:                 protectionCategoryLabels[cat],
			Status:                status,
			EvidenceNodeCount:     len(a.nodes),
			DynamicVerifiedCount:  a.dynCount,
			RepresentativeNodeIDs: repIDs,
			MatchedSignals:        sigs,
			RelatedGapIDs:         relGaps,
		})
	}

	// Build data-driven DetectedTechniques (strictly NEVER includes not_found).
	if len(techAccs) > 0 {
		techs := make([]DetectedProtectionTechnique, 0, len(techAccs))
		for _, ta := range techAccs {
			if !ta.hasStrong && !ta.hasSuspect {
				continue
			}
			status := ProtectionStatusSuspected
			if ta.hasStrong {
				status = ProtectionStatusDetected
			}
			var sigs []string
			for s := range ta.signals {
				sigs = append(sigs, s)
			}
			sort.Strings(sigs)
			techs = append(techs, DetectedProtectionTechnique{
				ID:                    ta.id,
				Label:                 ta.label,
				Group:                 ta.group,
				Status:                status,
				EvidenceNodeCount:     len(ta.nodes),
				DynamicVerifiedCount:  ta.dynCount,
				RepresentativeNodeIDs: rankRepresentativeNodeIDs(ta.nodes, 8),
				MatchedSignals:        sigs,
			})
		}
		sort.Slice(techs, func(i, j int) bool {
			gi, gj := techGroupOrder(techs[i].Group), techGroupOrder(techs[j].Group)
			if gi != gj {
				return gi < gj
			}
			if techs[i].Status != techs[j].Status {
				return techs[i].Status == ProtectionStatusDetected
			}
			if techs[i].EvidenceNodeCount != techs[j].EvidenceNodeCount {
				return techs[i].EvidenceNodeCount > techs[j].EvidenceNodeCount
			}
			if techs[i].DynamicVerifiedCount != techs[j].DynamicVerifiedCount {
				return techs[i].DynamicVerifiedCount > techs[j].DynamicVerifiedCount
			}
			return techs[i].ID < techs[j].ID
		})
		summary.DetectedTechniques = techs
	}

	return summary
}

// ---------------------------------------------------------------------------
// Gap detection & lens prioritization
// ---------------------------------------------------------------------------

func isGapRelevantForLens(gap GapAnchor, tn TopicNode, hasNode bool, lens TopicLens) bool {
	switch lens {
	case LensProtectionMap:
		if gap.Reason == GapPacked || gap.Reason == GapPermission || gap.Reason == GapObfuscated {
			return true
		}
		return hasNode && tn.Highlight && (tn.Swimlane == "anti_debug" || tn.Swimlane == "anti_hook" || tn.Swimlane == "packer_vm" || tn.Swimlane == "integrity_sink")
	case LensDecisionFlow:
		if gap.Reason == GapUnobserved || gap.Reason == GapAsync {
			return true
		}
		return hasNode && tn.Highlight && (tn.Swimlane == "guard_check" || tn.Swimlane == "decision_core" || tn.Swimlane == "outcome_sink")
	case LensSecurityAudit:
		if gap.Reason == GapServerBoundary || gap.Reason == GapReflection || gap.Reason == GapUnobserved || gap.Reason == GapPermission {
			return true
		}
		return hasNode && tn.Highlight && (tn.Swimlane == "server_rpc" || tn.Swimlane == "auth_boundary" || tn.Swimlane == "high_risk_sink" || tn.Swimlane == "privilege_native")
	default:
		if gap.Reason == GapReflection || gap.Reason == GapUnobserved || gap.Reason == GapNativeBoundary || gap.Reason == GapAsync {
			return true
		}
		return hasNode && tn.Highlight
	}
}

func gapPriorityForLens(reason string, lens TopicLens) int {
	switch lens {
	case LensProtectionMap:
		switch reason {
		case GapPacked:
			return 0
		case GapObfuscated:
			return 1
		case GapPermission:
			return 2
		case GapReflection:
			return 3
		case GapUnobserved:
			return 4
		case GapNativeBoundary:
			return 5
		case GapAsync:
			return 6
		case GapTruncated:
			return 7
		default:
			return 8
		}
	case LensDecisionFlow:
		switch reason {
		case GapUnobserved:
			return 0
		case GapAsync:
			return 1
		case GapReflection:
			return 2
		case GapServerBoundary:
			return 3
		case GapTruncated:
			return 4
		case GapNativeBoundary:
			return 5
		case GapPacked:
			return 6
		default:
			return 7
		}
	case LensSecurityAudit:
		switch reason {
		case GapServerBoundary:
			return 0
		case GapReflection:
			return 1
		case GapUnobserved:
			return 2
		case GapPermission:
			return 3
		case GapNativeBoundary:
			return 4
		case GapPacked:
			return 5
		case GapAsync:
			return 6
		default:
			return 7
		}
	default:
		switch reason {
		case GapReflection:
			return 0
		case GapUnobserved:
			return 1
		case GapNativeBoundary:
			return 2
		case GapAsync:
			return 3
		case GapPacked:
			return 4
		case GapTruncated:
			return 5
		case GapPermission:
			return 6
		default:
			return 7
		}
	}
}

func detectNodeGaps(
	n Node,
	layer NodeLayer,
	ev EvidenceFlags,
	outEdges []Edge,
	nodeLayer map[string]NodeLayer,
	graphHasDynamic bool,
	addGap func(anchorID, reason, summary, action, templateKey, sourceLabel, targetLabel string),
) {
	if isSupersededNode(n) {
		return
	}
	summaryClean := cleanNonDisclaimedSummary(metaString(n.Meta, "summary"))
	blob := strings.ToLower(strings.Join([]string{
		n.ID,
		n.Name,
		summaryClean,
		strings.Join(metaStrings(n.Meta, "tags"), " "),
		strings.Join(metaStrings(n.Meta, "static_evidence"), " "),
		strings.Join(metaStrings(n.Meta, "indicators"), " "),
	}, " "))
	identTokens := tokenizeStructured(
		n.ID, n.Name, n.Pkg, metaString(n.Meta, "semantic_name"),
		strings.Join(metaStrings(n.Meta, "tags"), " "),
		strings.Join(metaStrings(n.Meta, "indicators"), " "),
	)
	label := nodeDisplayName(n)

	// 1. Packed boundary without runtime dump recovery (exclude "unpacked").
	isUnpacked := metaBool(n.Meta, "unpacked") || metaString(n.Meta, "runtime_dump_source") != "" ||
		containsWord(blob, "unpacked")
	if !isUnpacked && (metaBool(n.Meta, "is_packed") ||
		containsWord(blob, "packed") ||
		hasNodePackerTechnique(n, layer)) {
		addGap(
			n.ID,
			GapPacked,
			fmt.Sprintf("Node %s appears packed or protected; static disassembly may be incomplete", label),
			"Run spawn-mode dump / memory unpack and call IngestRuntimeDump to recover static symbols",
			"packed_binary",
			label,
			"",
		)
	}

	// 2. Obfuscated control-flow / OLLVM boundary.
	if metaBool(n.Meta, "is_obfuscated") ||
		hasToken(identTokens, "ollvm", "obfuscated", "obfuscation", "cff", "bcf", "fla") ||
		containsAny(summaryClean, "ollvm", "控制流平坦化", "控制流混淆", "不透明谓词") {
		addGap(
			n.ID,
			GapObfuscated,
			fmt.Sprintf("Node %s exhibits control-flow or symbol obfuscation; static CFG may be flattened", label),
			"Use dynamic trace, Unicorn boundary emulation, or deobfuscation pass to recover true branches",
			"obfuscated_node",
			label,
			"",
		)
	}

	// 3. Reflection / dynamic dispatch boundary.
	if metaBool(n.Meta, "uses_reflection") ||
		containsAny(blob, "class.forname", "getdeclaredmethod", "method.invoke", "dexclassloader", "inmemorydexclassloader", "dlsym", "objc_msgsend", "reflection") {
		addGap(
			n.ID,
			GapReflection,
			fmt.Sprintf("Node %s uses reflective or dynamic symbol resolution", label),
			"Enable Frida dynamic trace or reflection hook to capture resolved callees",
			"reflection_node",
			label,
			"",
		)
	}

	// 4. Async dispatch boundary.
	if metaBool(n.Meta, "async_boundary") ||
		containsAny(blob, "handler.post", "asynctask", "executor", "runnable", "dispatch_async", "pthread_create", "createthread", "coroutine", "async_boundary") {
		addGap(
			n.ID,
			GapAsync,
			fmt.Sprintf("Node %s crosses an asynchronous thread/queue dispatch boundary", label),
			"Correlate caller and worker via timestamped timeline events or thread-aware packet backtrace",
			"async_dispatch",
			label,
			"",
		)
	}

	// 5. Permission / sandbox boundary.
	if metaBool(n.Meta, "permission_blocked") ||
		containsAny(blob, "permission_denied", "ptrace_denied", "selinux", "sandbox_blocked", "require_root") {
		addGap(
			n.ID,
			GapPermission,
			fmt.Sprintf("Observation at %s was restricted by OS/sandbox permissions", label),
			"Switch to authorized test device or run offline Unicorn boundary emulation",
			"permission_restricted",
			label,
			"",
		)
	}

	// 6. Truncated static/dynamic exploration.
	if metaBool(n.Meta, "truncated") || metaBool(n.Meta, "max_depth_reached") ||
		containsAny(blob, "truncated", "limit exceeded", "max_depth") {
		addGap(
			n.ID,
			GapTruncated,
			fmt.Sprintf("Subgraph expansion around %s was truncated by safety/depth limits", label),
			"Run targeted decompiler or local subgraph expansion anchored at this node",
			"subgraph_truncated",
			label,
			"",
		)
	}

	// 7. Native boundary (managed/bridge crossing into native without resolved native implementation).
	hasNativeCallee := false
	for _, e := range outEdges {
		if nodeLayer[e.DstID] == LayerNative {
			hasNativeCallee = true
			break
		}
	}
	if metaBool(n.Meta, "native_boundary") ||
		((layer == LayerBridge || metaBool(n.Meta, "is_jni_bridge")) && !hasNativeCallee && !isAndroidXBoilerplateID(n.ID)) {
		addGap(
			n.ID,
			GapNativeBoundary,
			fmt.Sprintf("Bridge node %s crosses into native code without a resolved native implementation edge", label),
			"Decompile the backing shared library or hook RegisterNatives / JNI entry to link native callees",
			"native_boundary",
			label,
			"",
		)
	}

	// 8. Server boundary (client-to-server RPC / authority boundary).
	if metaBool(n.Meta, "is_server_rpc") || metaBool(n.Meta, "authority_audit") ||
		metaBool(n.Meta, "server_boundary") || strings.HasPrefix(n.ID, "endpoint:") {
		addGap(
			n.ID,
			GapServerBoundary,
			fmt.Sprintf("Node %s crosses a client-server authority boundary; server-side enforcement is opaque to binary analysis", label),
			"Correlate captured protocol requests/responses and verify server-side authority checks",
			"server_boundary",
			label,
			"",
		)
	}

	// 9. Unobserved runtime path (ALWAYS guarded by !ev.DynamicVerified so verified
	// nodes never report stale unobserved gaps).
	if !ev.DynamicVerified && (metaBool(n.Meta, "unobserved") ||
		(graphHasDynamic && layer == LayerBridge && len(outEdges) > 0)) {
		addGap(
			n.ID,
			GapUnobserved,
			fmt.Sprintf("Bridge/boundary node %s has static edges but zero runtime observations", label),
			"Trigger the target feature with Frida attach/spawn or run action-diff capture to verify execution",
			"unobserved_bridge",
			label,
			"",
		)
	}
}

func isAndroidXBoilerplateID(id string) bool {
	l := strings.ToLower(id)
	return containsAny(l, "androidx.graphics.path", "androidx.profileinstaller", "androidx.startup", "libandroidx.graphics.path.so")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// containsWord reports whether any lowercase ASCII word appears in s bounded
// on both sides by non-alphanumeric characters (preventing false positives such
// as "got" in "forgot", "kill" in "skill", "elf" in "self", or "ban" in "bank").
func containsWord(s string, words ...string) bool {
	isWordChar := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	for _, w := range words {
		if w == "" {
			continue
		}
		start := 0
		for {
			idx := strings.Index(s[start:], w)
			if idx < 0 {
				break
			}
			pos := start + idx
			end := pos + len(w)
			leftOK := pos == 0 || !isWordChar(s[pos-1])
			rightOK := end == len(s) || !isWordChar(s[end])
			if leftOK && rightOK {
				return true
			}
			start = pos + 1
		}
	}
	return false
}

func metaInt64Slice(m map[string]any, key string) []int64 {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	seen := make(map[int64]bool)
	var out []int64
	add := func(v int64) {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	switch x := raw.(type) {
	case []int64:
		for _, v := range x {
			add(v)
		}
	case []int:
		for _, v := range x {
			add(int64(v))
		}
	case []float64:
		for _, v := range x {
			add(int64(v))
		}
	case []any:
		for _, item := range x {
			switch n := item.(type) {
			case int64:
				add(n)
			case int:
				add(int64(n))
			case float64:
				add(int64(n))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
