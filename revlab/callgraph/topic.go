package callgraph

import (
	"fmt"
	"sort"
	"strings"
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
// lens relevance, and non-mutually-exclusive evidence flags.
type TopicNode struct {
	Node
	SemanticName string          `json:"semantic_name,omitempty"`
	Layer        NodeLayer       `json:"layer"`
	Swimlane     string          `json:"swimlane"`
	Granularity  EdgeGranularity `json:"granularity"`
	Evidence     EvidenceFlags   `json:"evidence"`
	Relevance    float64         `json:"relevance"`
	Highlight    bool            `json:"highlight,omitempty"`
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

// TopicProjection is the output of ProjectTopicGraph for a specific TopicLens.
type TopicProjection struct {
	TargetID      string      `json:"target_id"`
	Lens          TopicLens   `json:"lens"`
	Swimlanes     []string    `json:"swimlanes"`
	Nodes         []TopicNode `json:"nodes"`
	Edges         []TopicEdge `json:"edges"`
	ModuleEdges   []TopicEdge `json:"module_edges,omitempty"`
	MethodEdges   []TopicEdge `json:"method_edges,omitempty"`
	Gaps          []GapAnchor `json:"gaps,omitempty"`
	ConflictCount int         `json:"conflict_count"`
	Stats         TopicStats  `json:"stats"`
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

// ProjectTopicGraph projects g through lens without mutating g, attaching
// non-mutually-exclusive EvidenceFlags, separating module vs method edges,
// detecting static-vs-dynamic conflicts, and synthesizing explicit GapAnchors.
func ProjectTopicGraph(g *Graph, lens TopicLens, reviewedSymbols map[string]bool) *TopicProjection {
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
		return proj
	}
	proj.TargetID = g.TargetID()

	rawNodes := g.Nodes()
	rawEdges := g.Edges()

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

	// Build TopicNodes with swimlanes, lens relevance, and evidence flags.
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
	for _, n := range rawNodes {
		layer := nodeLayer[n.ID]
		gran := nodeGran[n.ID]
		ev := buildNodeEvidence(n, reviewedSymbols)

		if reasons := nodeConflictReasons[n.ID]; len(reasons) > 0 && !ev.Conflict {
			ev.Conflict = true
			ev.ConflictReason = reasons[0]
		}

		swimlane, rel := classifyNodeForLens(n, layer, lens)
		tn := TopicNode{
			Node:         n,
			SemanticName: metaString(n.Meta, "semantic_name"),
			Layer:        layer,
			Swimlane:     swimlane,
			Granularity:  gran,
			Evidence:     ev,
			Relevance:    rel,
			Highlight:    rel >= 0.7 || ev.Conflict,
		}
		topicNodes = append(topicNodes, tn)
		topicNodeByID[n.ID] = tn

		if tn.Highlight {
			stats.HighlightedNodes++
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
		detectNodeGaps(n, layer, outBySrc[n.ID], hasAnyDynamic, addGap)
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
	proj.ConflictCount = stats.ConflictNodes + stats.ConflictEdges
	proj.Stats = stats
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
		strings.HasPrefix(n.ID, "sink:"),
		strings.HasPrefix(n.ID, "app:"):
		return GranularityModule
	case strings.HasPrefix(n.ID, "class:"):
		return GranularityClass
	case strings.HasPrefix(n.ID, "branch:"), strings.HasPrefix(n.ID, "bb:"):
		return GranularityBranch
	default:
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

func classifyNodeForLens(n Node, layer NodeLayer, lens TopicLens) (swimlane string, relevance float64) {
	blob := strings.ToLower(strings.Join([]string{
		n.ID,
		n.Name,
		n.Pkg,
		metaString(n.Meta, "semantic_name"),
		metaString(n.Meta, "summary"),
		metaString(n.Meta, "behavior"),
		strings.Join(metaStrings(n.Meta, "tags"), " "),
		strings.Join(metaStrings(n.Meta, "static_evidence"), " "),
	}, " "))

	switch lens {
	case LensFeatureTrace:
		rel := 0.55
		if n.HitCount > 0 {
			rel = 0.9
		} else if layer == LayerEntry || layer == LayerBridge || layer == LayerSink {
			rel = 0.75
		}
		return string(layer), rel

	case LensDecisionFlow:
		if layer == LayerEntry {
			return "entry", 0.75
		}
		if containsAny(blob, "check", "verify", "valid", "guard", "auth", "license", "vip", "flag", "branch", "permit", "allow", "deny", "decision", "login", "sign") {
			if layer == LayerNative || layer == LayerBridge || containsAny(blob, "sign", "hmac", "aes", "rsa", "sha", "core", "decision") {
				return "decision_core", 0.95
			}
			return "guard_check", 0.9
		}
		if containsAny(blob, "parse", "decode", "deserialize", "proto", "json", "tlv", "input", "request", "packet") {
			return "input_parse", 0.85
		}
		if layer == LayerSink {
			return "outcome_sink", 0.8
		}
		if layer == LayerNative || layer == LayerBridge {
			return "decision_core", 0.6
		}
		return "input_parse", 0.45

	case LensProtectionMap:
		return classifyProtectionMapNode(n, layer, blob)

	case LensSecurityAudit:
		if metaBool(n.Meta, "is_server_rpc") || metaBool(n.Meta, "authority_audit") || containsAny(blob, "serverrpc", "server_rpc", "rpc", "grpc", "endpoint") {
			return "server_rpc", 0.98
		}
		if containsAny(blob, "auth", "token", "session", "oauth", "jwt", "permission", "acl", "role", "admin", "verify") {
			return "auth_boundary", 0.9
		}
		if layer == LayerEntry || containsAny(blob, "activity", "receiver", "provider", "service", "intent", "deeplink", "webview", "http", "socket", "export") {
			return "attack_surface", 0.85
		}
		if layer == LayerSink {
			if bk, ok := NodeBehavior(n); ok && (bk == BehaviorKernelDriver || bk == BehaviorMemory || bk == BehaviorProcess || bk == BehaviorNetwork || bk == BehaviorCrypto) {
				return "high_risk_sink", 0.95
			}
			return "high_risk_sink", 0.8
		}
		if layer == LayerNative || layer == LayerBridge {
			return "privilege_native", 0.75
		}
		return "auth_boundary", 0.45
	}

	return string(layer), 0.5
}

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
	outEdges []Edge,
	graphHasDynamic bool,
	addGap func(anchorID, reason, summary, action, templateKey, sourceLabel, targetLabel string),
) {
	blob := strings.ToLower(strings.Join([]string{
		n.ID,
		n.Name,
		metaString(n.Meta, "summary"),
		strings.Join(metaStrings(n.Meta, "tags"), " "),
		strings.Join(metaStrings(n.Meta, "static_evidence"), " "),
		strings.Join(metaStrings(n.Meta, "indicators"), " "),
	}, " "))
	label := nodeDisplayName(n)

	// 1. Packed boundary without runtime dump recovery.
	if (metaBool(n.Meta, "is_packed") || containsAny(blob, "packer:", "upx", "vmprotect", "themida", "jiagu", "bangcle", "secneo", "packed")) &&
		metaString(n.Meta, "runtime_dump_source") == "" {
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

	// 2. Reflection / dynamic dispatch boundary.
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

	// 3. Async dispatch boundary.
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

	// 4. Permission / sandbox boundary.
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

	// 5. Truncated static/dynamic exploration.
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

	// 6. Unobserved runtime path (explicitly marked, or a bridge/JNI boundary
	// with zero dynamic hits while other parts of the graph have dynamic hits).
	if metaBool(n.Meta, "unobserved") ||
		(graphHasDynamic && n.HitCount == 0 && layer == LayerBridge && len(outEdges) > 0) {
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

func hasVerifySig(blob string) bool {
	if containsAny(blob,
		"verifyauthoritysig", "verifyreleasesig", "verifysig", "verifysignature",
		"sigverify", "signatureverify", "签名校验", "签名验证",
	) {
		return true
	}
	return strings.Contains(blob, "verify") && containsAny(blob, "signature", "authoritysig", "releasesig", "签名")
}

// classifyProtectionMapNode classifies a node strictly for the protection-map
// (自我保护全景) lens. Only genuine protection, anti-debug, anti-hook, packer/
// obfuscation/JNI-loader, integrity/root, and core bootstrap entry nodes earn
// Highlight=true (relevance >= 0.70); unrelated UI/Compose/business/AndroidX
// nodes remain unhighlighted at low relevance (0.25–0.35).
//
// Crucially, classification uses the node's structured identity (ID, Name, Pkg,
// semantic_name, and sanitized tags) rather than free-form static_evidence or
// prose summary notes, so analyst commentary (e.g. "后续可 Hook 观测", "推断经
// RegisterNatives 注册", "reflection signature=...", or "服务端 release shell")
// never pulls ordinary UI/business/AndroidX nodes into protection core lanes.
func classifyProtectionMapNode(n Node, layer NodeLayer, _ string) (string, float64) {
	tagsBlob := strings.ToLower(strings.Join(metaStrings(n.Meta, "tags"), " "))
	if containsAny(tagsBlob, "superseded", "incorrect-mapping", "historical-aggregate") {
		return "entry", 0.25
	}

	// Sanitize benign dynamic-analysis planning tags so UI hook targets never
	// masquerade as anti-hook defenses.
	sanitizedTags := strings.NewReplacer(
		"approved-dynamic-hook-candidate", "",
		"dynamic-hook-candidate", "",
		"hook-candidate", "",
	).Replace(tagsBlob)

	symbolBlob := strings.ToLower(strings.Join([]string{n.ID, n.Name, n.Pkg}, " "))
	identBlob := strings.ToLower(strings.Join([]string{
		n.ID,
		n.Name,
		n.Pkg,
		metaString(n.Meta, "semantic_name"),
		sanitizedTags,
	}, " "))
	summaryBlob := strings.ToLower(metaString(n.Meta, "summary"))
	// Ignore summary text that is a generic template description or explicitly
	// disclaims protection behavior (e.g. "不足以命名为反调试", "不能据此单独认定反调试",
	// "通常在此...做反调试").
	if containsAny(summaryBlob,
		"不足以", "不能据此", "未发现", "未见", "无反调试", "无反hook", "无反 hook",
		"通常在此", "no anti", "not anti", "no evidence of anti",
	) {
		summaryBlob = ""
	}

	// Exclude known AndroidX / Compose UI boilerplate from ever being promoted
	// to core protection lanes unless it is an explicit anti-debug/hook/packer.
	isAndroidXBoilerplate := containsAny(symbolBlob,
		"androidx.graphics.path.",
		"androidx.profileinstaller.",
		"androidx.startup.",
		"libandroidx.graphics.path.so",
	)
	isUIBoilerplate := isAndroidXBoilerplate ||
		strings.HasPrefix(n.ID, "ui:") ||
		containsAny(identBlob, "compose", "onvaluechange", "输入框", "按钮", "文案", "主界面", "错误提示", "提交回调", "账户页")

	// 0. Explicit app entrypoints & core Android lifecycle bootstrap methods
	// take precedence over incidental keywords in semantic names (e.g. "v2 签名身份").
	if strings.HasPrefix(n.ID, "entry:") {
		return "entry", 0.80
	}
	if !strings.HasPrefix(n.ID, "ui:") && containsAny(symbolBlob,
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
	if !isAndroidXBoilerplate && (containsAny(identBlob,
		"ptrace", "tracerpid", "antidebug", "anti_debug", "anti-debug",
		"isdebuggerconnected", "isdebugger", "debugger",
		"ro.debuggable", "ro.kernel.qemu", "qemu", "emulator", "goldfish",
		"proc/self/status", "__system_property_get", "getauxval",
		"destroyforcibly", "sigtrap", "seccomp", "clock_gettime", "gettimeofday", "rdtsc",
		"sysctl", "csops", "prctl", "sigkill", "killprocess", "tgkill", "tkill",
		"environment-probe", "hwcap", "ro.arch", "anti_analysis",
		"反调试", "调试检测", "模拟器检测", "调试上报", "环境异常", "进程内存读取",
	) || containsWord(identBlob, "kill", "timing") ||
		containsAny(summaryBlob,
			"ptrace", "tracerpid", "antidebug", "anti_debug", "anti-debug",
			"isdebuggerconnected", "ro.debuggable", "ro.kernel.qemu", "proc/self/status",
			"反调试", "调试检测", "模拟器检测", "调试上报",
		) || n.ID == "sink:device") {
		return "anti_debug", 0.90
	}

	// 2. Anti-hook / Frida / Xposed / GOT-PLT / inline-hook / RegisterNatives.
	if !isAndroidXBoilerplate && (containsAny(identBlob,
		"frida", "xposed", "lsposed", "substrate", "dobby", "whale",
		"shadowhook", "sandhook", "zygisk", "gum-js-loop",
		"antihook", "anti_hook", "anti-hook",
		"method_hook", "inline_hook", "inlinehook", "inline-hook", "inline hook",
		"got_hook", "plt_hook", "got/plt", "proc/self/maps",
		"registernatives", "jni-register", "artmethod",
		"hook_detect", "detect_hook", "ishooked", "checkhook",
		"反hook", "反 hook", "hook检测", "hook 检测",
	) || containsWord(identBlob, "got", "plt", "maps", "hook") ||
		containsAny(summaryBlob,
			"frida", "xposed", "lsposed", "substrate", "dobby", "shadowhook", "sandhook",
			"gum-js-loop", "antihook", "anti_hook", "anti-hook", "proc/self/maps",
			"inline hook", "inline_hook", "got_hook", "plt_hook", "反hook", "反 hook", "hook检测",
		)) {
		return "anti_hook", 0.90
	}
	if bk, ok := NodeBehavior(n); ok && bk == BehaviorHook {
		return "anti_hook", 0.88
	}

	// 3a. Primary packer / obfuscation / VM / dynamic loader / JNI_OnLoad signals
	// (checked before integrity_sink so explicit loader/packer methods stay in packer_vm).
	if !isAndroidXBoilerplate && (metaBool(n.Meta, "is_packed") ||
		containsAny(identBlob,
			"packer", "unpack", "upx", "vmprotect", "themida", "jiagu", "bangcle", "secneo",
			"ollvm", "obfusc", "vm_handler", "控制流平坦化", "字符串加密", "混淆", "加壳",
			"jni_onload", "dlopen", "dlsym", "dl_iterate_phdr", "phdr",
			"dexclassloader", "inmemorydexclassloader", "pathclassloader",
			"rt.pak", "extractrtasset", "nativeinit", "nativegetconfig",
			"loadlibrary", "system.load", ".init_array",
		) || containsWord(identBlob, "vmp", "llvm", "cff", "bcf", "fla", "shell", "shield") ||
		containsAny(summaryBlob,
			"vmprotect", "ollvm", "控制流平坦化", "字符串加密", "dexclassloader", "inmemorydexclassloader",
		)) {
		return "packer_vm", 0.88
	}

	// 4. Integrity / signature / SHA-256 / tamper / root-env / keystore / AES-GCM / ban telemetry.
	if !isUIBoilerplate && (hasVerifySig(identBlob) ||
		containsAny(identBlob,
			"authoritysig", "releasesig", "verifyfilesha256",
			"sha256", "sha-256", "signature", "checksum", "crc32", "crc16", "hmac",
			"tamper", "integrity", "authenticity", "完整性",
			"magisk", "kernelsu", "apatch", "superuser", "jailbreak", "cydia",
			"safetynet", "playintegrity", "attest", "sslpinning",
			"keystore", "aes-gcm", "aes_gcm", "aesgcm", "hcr2", "cipher",
			"cardrecord", "checkcard", "x509", "certificate",
			"su ", "/bin/su", "/xbin/su", "which su",
			"root_detect", "isrooted", "checkroot",
			"风控", "封禁", "report_debug", "telemetry",
			"sink:crypto", "sink:kernel_driver",
		) || containsWord(identBlob, "root", "crc", "aes", "gcm", "cert", "safety", "ban")) {
		return "integrity_sink", 0.85
	}

	// 3b. Secondary guard / native loader / decrypt / guard <clinit> signals
	// (checked after integrity_sink so NativeGuard signature/SHA-256 methods land in integrity_sink).
	if !isUIBoilerplate && (containsAny(identBlob, "xt_guard", "nativeguard", "decrypt") ||
		(strings.Contains(identBlob, "<clinit>") && containsAny(identBlob, "guard", "loader", "native", "jni", "shield", "pack", "protect"))) {
		return "packer_vm", 0.82
	}

	// 5. Explicit non-UI entry nodes (e.g. meta is_entry=true without ui_render).
	if layer == LayerEntry && !isUIBoilerplate {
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
		if isUIBoilerplate {
			return "entry", 0.25
		}
		return "entry", 0.30
	}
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
