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

// ProtectionPostureSummary aggregates the 7-dimension protection posture view.
type ProtectionPostureSummary struct {
	DetectedCount  int                   `json:"detected_count"`
	SuspectedCount int                   `json:"suspected_count"`
	NotFoundCount  int                   `json:"not_found_count"`
	Dimensions     []ProtectionDimension `json:"dimensions"`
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
// lens relevance, protection categories, and non-mutually-exclusive evidence flags.
type TopicNode struct {
	Node
	SemanticName         string          `json:"semantic_name,omitempty"`
	Layer                NodeLayer       `json:"layer"`
	Swimlane             string          `json:"swimlane"`
	Granularity          EdgeGranularity `json:"granularity"`
	Evidence             EvidenceFlags   `json:"evidence"`
	Relevance            float64         `json:"relevance"`
	Highlight            bool            `json:"highlight,omitempty"`
	ProtectionCategories []string        `json:"protection_categories,omitempty"`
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
		protCats := ClassifyNodeProtectionCategories(n)
		isCore := rel >= 0.7
		tn := TopicNode{
			Node:                 n,
			SemanticName:         metaString(n.Meta, "semantic_name"),
			Layer:                layer,
			Swimlane:             swimlane,
			Granularity:          gran,
			Evidence:             ev,
			Relevance:            rel,
			Highlight:            isCore || ev.Conflict,
			ProtectionCategories: protCats,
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

func buildNodeEvidence(n Node, reviewed map[string]bool) EvidenceFlags {
	source := strings.ToLower(metaString(n.Meta, "source"))
	isStatic := source == "static_extract" ||
		source == "decompiler" ||
		source == "ida" ||
		source == "ghidra" ||
		source == "jadx" ||
		source == "adapter" ||
		metaBool(n.Meta, "static_fact") ||
		metaString(n.Meta, "runtime_dump_source") != "" ||
		len(metaStrings(n.Meta, "static_evidence")) > 0 ||
		n.Addr != "" ||
		n.FilePath != "" ||
		strings.HasPrefix(n.ID, "entry:") ||
		strings.HasPrefix(n.ID, "dex:") ||
		strings.HasPrefix(n.ID, "module:") ||
		strings.HasPrefix(n.ID, "jni:") ||
		strings.HasPrefix(n.ID, "sink:")

	isDyn := n.HitCount > 0 ||
		metaBool(n.Meta, "dynamic_verified") ||
		source == "dynamic" ||
		source == "frida" ||
		source == "watchpoint" ||
		source == "packet_backtrace" ||
		len(metaStrings(n.Meta, "trace_samples")) > 0

	isInferred := metaBool(n.Meta, "inferred") ||
		source == "ai" ||
		source == "llm" ||
		source == "inferred" ||
		source == "heuristic"

	// If a node has no explicit source or dynamic hits, treat it as static fact
	// unless it was explicitly marked inferred.
	if !isStatic && !isDyn && !isInferred {
		isStatic = true
	}

	isReviewed := metaBool(n.Meta, "symbol_reviewed") || metaBool(n.Meta, "human_reviewed")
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
	isStatic := e.Kind != EdgeDynamic
	isDyn := e.HitCount > 0 || e.Kind == EdgeDynamic || e.FirstHitAt != nil
	isInferred := e.Kind == EdgeReflect || e.Kind == EdgeVMHandler || e.Kind == EdgeDeobfRecovered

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
// Protection-map classification & 7-dimension protection category matching
// ---------------------------------------------------------------------------

type protMatch struct {
	category string
	signal   string
	strong   bool // true if backed by concrete static/symbol/flag evidence rather than weak heuristic
}

// ClassifyNodeProtectionCategories returns the sorted canonical protection
// posture categories matched by n (empty for non-protection or boilerplate nodes).
func ClassifyNodeProtectionCategories(n Node) []string {
	matches := matchNodeProtectionSignals(n, InferLayer(n))
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if !seen[m.category] {
			seen[m.category] = true
			out = append(out, m.category)
		}
	}
	sort.Strings(out)
	return out
}

func matchNodeProtectionSignals(n Node, layer NodeLayer) []protMatch {
	if isSupersededNode(n) {
		return nil
	}
	sanitizedTags := sanitizeAnalysisTags(metaStrings(n.Meta, "tags"))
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

	var out []protMatch
	add := func(cat, sig string, strong bool) {
		out = append(out, protMatch{category: cat, signal: sig, strong: strong})
	}

	// 1. OLLVM / Control-Flow Obfuscation
	if metaBool(n.Meta, "is_obfuscated") ||
		hasToken(identTokens, "ollvm", "obfusc", "obfuscate", "obfuscated", "obfuscation", "cff", "bcf", "fla", "llvm") ||
		containsAny(identBlob, "控制流平坦化", "控制流混淆", "不透明谓词", "虚假控制流", "混淆") ||
		hasToken(summaryTokens, "ollvm", "cff", "bcf", "fla") ||
		containsAny(summaryClean, "控制流平坦化", "控制流混淆", "不透明谓词") {
		add(ProtOLLVMObfuscation, "ollvm/obfuscation", true)
	}

	// 2. String / Asset / Payload Encryption
	if !isUI && (hasToken(identTokens, "decrypt", "decryption", "cipher", "aes", "gcm", "chacha", "rc4", "xor") &&
		(hasToken(identTokens, "str", "string", "strings", "asset", "assets", "pak", "res", "resource", "config", "payload", "dex", "key", "keystore") ||
			containsAny(identBlob, "字符串加密", "字符串解密", "资源加密", "资源解密", "配置解密")) ||
		containsAny(identBlob, "字符串加密", "字符串解密", "资源解密", "资源释放") ||
		containsAny(summaryClean, "字符串加密", "字符串解密") ||
		(hasToken(identTokens, "extract", "unpack", "decrypt") && hasToken(identTokens, "asset", "assets", "pak", "resource", "payload"))) {
		add(ProtStringEncryption, "string/asset-encryption", true)
	}

	// 3. Anti-Debug / Anti-Emulator / Environment Probe
	if metaBool(n.Meta, "anti_debug") ||
		hasToken(identTokens,
			"ptrace", "tracerpid", "antidebug", "isdebuggerconnected", "isdebugger", "debugger",
			"qemu", "emulator", "goldfish", "getauxval", "destroyforcibly", "sigtrap", "seccomp",
			"rdtsc", "sysctl", "csops", "prctl", "sigkill", "killprocess", "tgkill", "tkill",
			"hwcap", "kill", "timing",
		) ||
		containsAny(identBlob,
			"anti_debug", "anti-debug", "ro.debuggable", "ro.kernel.qemu", "proc/self/status",
			"__system_property_get", "clock_gettime", "gettimeofday", "environment-probe",
			"ro.arch", "anti_analysis", "反调试", "调试检测", "模拟器检测", "环境异常", "进程内存读取",
		) ||
		containsAny(summaryClean,
			"ptrace", "tracerpid", "antidebug", "anti_debug", "anti-debug",
			"isdebuggerconnected", "ro.debuggable", "ro.kernel.qemu", "proc/self/status",
			"反调试", "调试检测", "模拟器检测",
		) || n.ID == "sink:device" {
		add(ProtAntiDebug, "anti-debug/env-probe", true)
	}

	// 4. Anti-Hook / Frida / Xposed / GOT-PLT / Inline-Hook / RegisterNatives
	if metaBool(n.Meta, "anti_hook") ||
		hasToken(identTokens,
			"frida", "xposed", "lsposed", "substrate", "dobby", "whale",
			"shadowhook", "sandhook", "zygisk", "antihook", "inlinehook",
			"registernatives", "artmethod", "ishooked", "checkhook",
			"got", "plt", "maps", "hook",
		) ||
		containsAny(identBlob,
			"gum-js-loop", "anti_hook", "anti-hook", "method_hook", "inline_hook", "inline-hook", "inline hook",
			"got_hook", "plt_hook", "got/plt", "proc/self/maps", "jni-register",
			"hook_detect", "detect_hook", "反hook", "反 hook", "hook检测", "hook 检测",
		) ||
		containsAny(summaryClean,
			"frida", "xposed", "lsposed", "substrate", "dobby", "shadowhook", "sandhook",
			"gum-js-loop", "antihook", "anti_hook", "anti-hook", "proc/self/maps",
			"inline hook", "inline_hook", "got_hook", "plt_hook", "反hook", "反 hook", "hook检测",
		) || func() bool { bk, ok := NodeBehavior(n); return ok && bk == BehaviorHook }() {
		add(ProtAntiHook, "anti-hook/injection", true)
	}

	// 5. Commercial Packer / Shell / VMP / Dynamic Native Loader
	isExplicitPacker := metaBool(n.Meta, "is_packed") ||
		hasToken(identTokens, "packer", "upx", "vmprotect", "themida", "jiagu", "bangcle", "secneo", "vmp", "shield") ||
		containsAny(identBlob, "packer:", "加壳", "脱壳", "vm_handler", "dexclassloader", "inmemorydexclassloader", "pathclassloader") ||
		containsAny(summaryClean, "vmprotect", "dexclassloader", "inmemorydexclassloader")
	isNativeLoader := !isUI && (hasToken(identTokens, "dlopen", "dlsym", "loadlibrary", "phdr") ||
		containsAny(identBlob, "jni_onload", "dl_iterate_phdr", "system.load", ".init_array") ||
		(hasToken(identTokens, "guard") && (layer == LayerBridge || layer == LayerNative || strings.Contains(identBlob, "<clinit>"))))
	if isExplicitPacker {
		add(ProtCommercialPacker, "packer/vmp/dynamic-dex", true)
	} else if isNativeLoader {
		add(ProtCommercialPacker, "native-loader/jni-init", true)
	}

	// 6. Integrity / Signature / SHA-256 / Tamper / Root / Keystore / AES-GCM
	if !isUI && (hasVerifySigTokens(identTokens, identBlob) ||
		hasToken(identTokens,
			"sha256", "signature", "checksum", "crc32", "crc16", "crc", "hmac",
			"tamper", "integrity", "authenticity",
			"magisk", "kernelsu", "apatch", "superuser", "jailbreak", "cydia",
			"safetynet", "playintegrity", "attest", "attestation", "sslpinning",
			"keystore", "aesgcm", "x509", "certificate", "cert",
			"isrooted", "checkroot", "root", "safety",
		) ||
		(hasToken(identTokens, "aes") && hasToken(identTokens, "gcm")) ||
		containsAny(identBlob,
			"sha-256", "aes-gcm", "aes_gcm", "完整性", "root_detect",
			"/bin/su", "/xbin/su", "which su", "sink:crypto", "sink:kernel_driver",
		) ||
		(layer == LayerSink && func() bool { bk, ok := NodeBehavior(n); return ok && bk == BehaviorCrypto }())) {
		add(ProtIntegritySignature, "integrity/signature/root", true)
	}

	// 7. Risk Reporting / Ban / Telemetry / Debug Reporting
	if !isUI && (hasToken(identTokens, "telemetry", "ban", "banned", "risk", "fraud", "cheat", "anticheat") ||
		containsAny(identBlob, "report_debug", "risk_report", "anti_cheat", "风控", "封禁", "调试上报", "异常上报", "风险上报") ||
		containsAny(summaryClean, "风控上报", "封禁", "调试上报", "risk telemetry")) {
		add(ProtRiskReporting, "risk-reporting/telemetry", true)
	}

	return out
}

func hasVerifySigTokens(toks map[string]bool, blob string) bool {
	if containsAny(blob, "签名校验", "签名验证", "授权签名", "校验签名") {
		return true
	}
	if hasToken(toks, "verifysig", "verifysignature", "sigverify", "signatureverify") {
		return true
	}
	return hasToken(toks, "verify", "check", "validate") &&
		hasToken(toks, "sig", "signature", "sha", "sha256", "sha1", "cert", "certificate", "checksum", "crc", "crc32", "hmac", "integrity")
}

// classifyProtectionMapNode classifies a node strictly for the protection-map
// (自我保护全景) lens using generic protection heuristics (zero single-sample
// overfitting literals). Only genuine protection, anti-debug, anti-hook,
// packer/obfuscation/JNI-loader, integrity/root, and core bootstrap entry nodes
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

	// 0. Explicit app entrypoints & core Android lifecycle bootstrap methods
	// take precedence over incidental keywords in semantic names.
	if strings.HasPrefix(n.ID, "entry:") {
		return "entry", 0.80
	}
	if !strings.HasPrefix(n.ID, "ui:") && !isAndroidX && containsAny(symbolBlob,
		"mainactivity", "attachbasecontext",
		"application.oncreate", "application;->oncreate",
		"contentprovider.oncreate", "contentprovider;->oncreate",
		"activity.oncreate", "activity;->oncreate",
		"activity.onresume", "activity;->onresume",
		"->oncreate(", ".oncreate", "->onresume(", ".onresume",
	) {
		return "entry", 0.80
	}

	// 1. Anti-debug / anti-emulator / tracer / environment probe checks.
	if !isAndroidX && (metaBool(n.Meta, "anti_debug") ||
		hasToken(identTokens,
			"ptrace", "tracerpid", "antidebug", "isdebuggerconnected", "isdebugger", "debugger",
			"qemu", "emulator", "goldfish", "getauxval", "destroyforcibly", "sigtrap", "seccomp",
			"rdtsc", "sysctl", "csops", "prctl", "sigkill", "killprocess", "tgkill", "tkill",
			"hwcap", "kill", "timing",
		) ||
		containsAny(identBlob,
			"anti_debug", "anti-debug", "ro.debuggable", "ro.kernel.qemu", "proc/self/status",
			"__system_property_get", "clock_gettime", "gettimeofday", "environment-probe",
			"ro.arch", "anti_analysis", "反调试", "调试检测", "模拟器检测", "调试上报", "环境异常", "进程内存读取",
		) ||
		containsAny(summaryClean,
			"ptrace", "tracerpid", "antidebug", "anti_debug", "anti-debug",
			"isdebuggerconnected", "ro.debuggable", "ro.kernel.qemu", "proc/self/status",
			"反调试", "调试检测", "模拟器检测", "调试上报",
		) || n.ID == "sink:device") {
		return "anti_debug", 0.90
	}

	// 2. Anti-hook / Frida / Xposed / GOT-PLT / inline-hook / RegisterNatives.
	if !isAndroidX && (metaBool(n.Meta, "anti_hook") ||
		hasToken(identTokens,
			"frida", "xposed", "lsposed", "substrate", "dobby", "whale",
			"shadowhook", "sandhook", "zygisk", "antihook", "inlinehook",
			"registernatives", "artmethod", "ishooked", "checkhook",
			"got", "plt", "maps", "hook",
		) ||
		containsAny(identBlob,
			"gum-js-loop", "anti_hook", "anti-hook", "method_hook", "inline_hook", "inline-hook", "inline hook",
			"got_hook", "plt_hook", "got/plt", "proc/self/maps", "jni-register",
			"hook_detect", "detect_hook", "反hook", "反 hook", "hook检测", "hook 检测",
		) ||
		containsAny(summaryClean,
			"frida", "xposed", "lsposed", "substrate", "dobby", "shadowhook", "sandhook",
			"gum-js-loop", "antihook", "anti_hook", "anti-hook", "proc/self/maps",
			"inline hook", "inline_hook", "got_hook", "plt_hook", "反hook", "反 hook", "hook检测",
		)) {
		return "anti_hook", 0.90
	}
	if bk, ok := NodeBehavior(n); ok && bk == BehaviorHook {
		return "anti_hook", 0.88
	}

	// 3a. Primary packer / obfuscation / VM / dynamic loader / JNI_OnLoad / asset extraction signals
	// (checked before integrity_sink so explicit loader/packer/asset-extract methods stay in packer_vm).
	if !isAndroidX && (metaBool(n.Meta, "is_packed") || metaBool(n.Meta, "is_obfuscated") ||
		hasToken(identTokens,
			"packer", "unpack", "upx", "vmprotect", "themida", "jiagu", "bangcle", "secneo",
			"ollvm", "obfusc", "obfuscate", "obfuscated", "obfuscation",
			"dlopen", "dlsym", "phdr", "loadlibrary",
			"vmp", "llvm", "cff", "bcf", "fla", "shell", "shield",
		) ||
		(hasToken(identTokens, "extract", "unpack") && hasToken(identTokens, "asset", "assets", "pak", "resource", "payload")) ||
		(hasToken(identTokens, "native") && hasToken(identTokens, "init", "getconfig")) ||
		containsAny(identBlob,
			"vm_handler", "控制流平坦化", "字符串加密", "混淆", "加壳",
			"jni_onload", "dl_iterate_phdr",
			"dexclassloader", "inmemorydexclassloader", "pathclassloader",
			"system.load", ".init_array",
		) ||
		hasToken(summaryTokens, "vmprotect", "ollvm") ||
		containsAny(summaryClean, "控制流平坦化", "控制流混淆", "字符串加密", "dexclassloader", "inmemorydexclassloader")) {
		return "packer_vm", 0.88
	}

	// 4. Integrity / signature / SHA-256 / tamper / root-env / keystore / AES-GCM / crypto sink / ban telemetry.
	if !isUI && (hasVerifySigTokens(identTokens, identBlob) ||
		hasToken(identTokens,
			"sha256", "signature", "checksum", "crc32", "crc16", "crc", "hmac",
			"tamper", "integrity", "authenticity",
			"magisk", "kernelsu", "apatch", "superuser", "jailbreak", "cydia",
			"safetynet", "playintegrity", "attest", "attestation", "sslpinning",
			"keystore", "aesgcm", "cipher", "x509", "certificate", "cert",
			"isrooted", "checkroot", "root", "safety", "ban", "telemetry",
		) ||
		(hasToken(identTokens, "aes") && hasToken(identTokens, "gcm")) ||
		containsAny(identBlob,
			"sha-256", "aes-gcm", "aes_gcm", "完整性", "root_detect",
			"/bin/su", "/xbin/su", "which su",
			"风控", "封禁", "report_debug",
			"sink:crypto", "sink:kernel_driver",
		) ||
		(layer == LayerSink && func() bool { bk, ok := NodeBehavior(n); return ok && bk == BehaviorCrypto }())) {
		return "integrity_sink", 0.85
	}

	// 3b. Secondary guard / native loader / decrypt / guard <clinit> signals
	// (checked after integrity_sink so Guard signature/SHA-256 methods land in integrity_sink).
	if !isUI && (hasToken(identTokens, "guard", "decrypt") ||
		(strings.Contains(identBlob, "<clinit>") && hasToken(identTokens, "guard", "loader", "native", "jni", "shield", "pack", "protect"))) {
		return "packer_vm", 0.82
	}

	// 5. Explicit non-UI entry nodes (e.g. meta is_entry=true without ui_render).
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

// buildProtectionPostureSummary adjudicates all 7 canonical protection
// categories under strict 3-state semantics (detected | suspected | not_found).
func buildProtectionPostureSummary(nodes []TopicNode, gaps []GapAnchor, opts TopicProjectionOptions) *ProtectionPostureSummary {
	type dimAcc struct {
		nodes      []TopicNode
		dynCount   int
		signals    map[string]bool
		gapIDs     map[string]bool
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
		tag := strings.ToLower(strings.TrimSpace(rawTag))
		if tag == "" || isProtectionDisclaimer(tag) {
			continue
		}
		toks := tokenizeStructured(tag)
		switch {
		case hasToken(toks, "ollvm", "cff", "bcf", "fla") || strings.Contains(tag, "obfusc"):
			accs[ProtOLLVMObfuscation].hasStrong = true
			accs[ProtOLLVMObfuscation].signals["indicator:"+tag] = true
		case strings.Contains(tag, "packer:") || hasToken(toks, "upx", "vmprotect", "themida", "jiagu", "bangcle", "secneo", "vmp"):
			accs[ProtCommercialPacker].hasStrong = true
			accs[ProtCommercialPacker].signals["indicator:"+tag] = true
		case hasToken(toks, "string", "str") && hasToken(toks, "encrypt", "encrypted", "encryption", "obfusc"):
			accs[ProtStringEncryption].hasStrong = true
			accs[ProtStringEncryption].signals["indicator:"+tag] = true
		case hasToken(toks, "ptrace", "antidebug", "tracerpid", "debugger", "emulator") || strings.Contains(tag, "anti_debug") || strings.Contains(tag, "anti-debug"):
			accs[ProtAntiDebug].hasStrong = true
			accs[ProtAntiDebug].signals["indicator:"+tag] = true
		case hasToken(toks, "frida", "xposed", "lsposed", "antihook", "dobby", "substrate") || strings.Contains(tag, "anti_hook") || strings.Contains(tag, "anti-hook"):
			accs[ProtAntiHook].hasStrong = true
			accs[ProtAntiHook].signals["indicator:"+tag] = true
		case hasToken(toks, "integrity", "tamper", "root", "magisk", "safetynet", "sslpinning", "signature"):
			accs[ProtIntegritySignature].hasStrong = true
			accs[ProtIntegritySignature].signals["indicator:"+tag] = true
		case hasToken(toks, "telemetry", "risk", "anticheat") || strings.Contains(tag, "report_debug"):
			accs[ProtRiskReporting].hasStrong = true
			accs[ProtRiskReporting].signals["indicator:"+tag] = true
		}
	}

	// 2. Node-level protection evidence.
	for _, tn := range nodes {
		if len(tn.ProtectionCategories) == 0 {
			continue
		}
		matches := matchNodeProtectionSignals(tn.Node, tn.Layer)
		seenCat := make(map[string]bool, len(matches))
		for _, m := range matches {
			a, ok := accs[m.category]
			if !ok {
				continue
			}
			a.signals[m.signal] = true
			if !seenCat[m.category] {
				seenCat[m.category] = true
				a.nodes = append(a.nodes, tn)
				if tn.Evidence.DynamicVerified {
					a.dynCount++
				}
			}
			// Strong detection requires: explicit static fact (not purely inferred),
			// human review, or dynamic verification (HitCount > 0 / dynamic_verified).
			if tn.Evidence.DynamicVerified || tn.Evidence.HumanReviewed || (m.strong && tn.Evidence.StaticFact && !tn.Evidence.Inferred) {
				a.hasStrong = true
			} else {
				a.hasSuspect = true
			}
		}
	}

	// 3. Gap anchors can contribute suspected clues & related_gap_ids.
	for _, gap := range gaps {
		var cat string
		switch gap.Reason {
		case GapPacked:
			cat = ProtCommercialPacker
		case GapObfuscated:
			cat = ProtOLLVMObfuscation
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

		// Rank representative nodes: DynamicVerified > HumanReviewed > HitCount > Relevance > ID.
		sort.Slice(a.nodes, func(i, j int) bool {
			ni, nj := a.nodes[i], a.nodes[j]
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
		repLimit := minInt(len(a.nodes), 8)
		var repIDs []string
		if repLimit > 0 {
			repIDs = make([]string, repLimit)
			for i := 0; i < repLimit; i++ {
				repIDs[i] = a.nodes[i].ID
			}
		}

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
		containsAny(blob, "packer:", "upx", "vmprotect", "themida", "jiagu", "bangcle", "secneo") ||
		containsWord(blob, "packed")) {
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
