package callgraph

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"maps"
	"math"
	"math/bits"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// GraphBaseline is a frozen structural snapshot of a target's call graph,
// feature flows, and reviewed symbols used for cross-version regression diffs.
type GraphBaseline struct {
	ID              string            `json:"id"`
	TargetID        string            `json:"target_id"`
	Label           string            `json:"label"`
	TargetSHA256    string            `json:"target_sha256"`
	CreatedAt       time.Time         `json:"created_at"`
	NodeHashes      map[string]string `json:"node_hashes"`
	NodeSignatures  map[string]string `json:"node_signatures,omitempty"`
	EdgeKeys        []string          `json:"edge_keys"`
	FlowIDs         []string          `json:"flow_ids,omitempty"`
	ReviewedSymbols map[string]string `json:"reviewed_symbols,omitempty"`
	NodeCount       int               `json:"node_count"`
	EdgeCount       int               `json:"edge_count"`
}

// NodeMigration links a node removed from the baseline to a newly added node
// in the current version that matches by structural/semantic signature.
type NodeMigration struct {
	OldNodeID  string  `json:"old_node_id"`
	NewNodeID  string  `json:"new_node_id"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
}

// GraphDiffResult describes structural, flow, and evidence-validity deltas
// between a frozen GraphBaseline and a current target graph.
type GraphDiffResult struct {
	BaselineID       string          `json:"baseline_id"`
	CurrentTargetID  string          `json:"current_target_id"`
	CurrentSHA256    string          `json:"current_sha256,omitempty"`
	AddedNodes       []string        `json:"added_nodes,omitempty"`
	RemovedNodes     []string        `json:"removed_nodes,omitempty"`
	ChangedNodes     []string        `json:"changed_nodes,omitempty"`
	MigratedNodes    []NodeMigration `json:"migrated_nodes,omitempty"`
	AddedEdges       []string        `json:"added_edges,omitempty"`
	RemovedEdges     []string        `json:"removed_edges,omitempty"`
	AddedFlows       []string        `json:"added_flows,omitempty"`
	RemovedFlows     []string        `json:"removed_flows,omitempty"`
	StaleEvidenceIDs []string        `json:"stale_evidence_ids,omitempty"`
	Summary          string          `json:"summary"`
}

// FreezeBaseline creates a deterministic frozen snapshot of g, flows, and
// reviewed symbol mappings.
func FreezeBaseline(id, label, targetSHA256 string, g *Graph, flows []FeatureFlow, reviewed map[string]string) *GraphBaseline {
	base := &GraphBaseline{
		ID:              strings.TrimSpace(id),
		Label:           strings.TrimSpace(label),
		TargetSHA256:    strings.ToLower(strings.TrimSpace(targetSHA256)),
		CreatedAt:       time.Now().UTC(),
		NodeHashes:      make(map[string]string),
		NodeSignatures:  make(map[string]string),
		EdgeKeys:        []string{},
		FlowIDs:         []string{},
		ReviewedSymbols: make(map[string]string),
	}

	if len(reviewed) > 0 {
		maps.Copy(base.ReviewedSymbols, reviewed)
	}

	if g != nil {
		snap := g.Snapshot()
		base.TargetID = snap.TargetID
		nodes := snap.Nodes
		edges := snap.Edges
		base.NodeCount = len(nodes)
		base.EdgeCount = len(edges)
		base.NodeHashes = make(map[string]string, len(nodes))
		base.NodeSignatures = make(map[string]string, len(nodes))
		for _, n := range nodes {
			base.NodeHashes[n.ID] = computeNodeHash(n)
			base.NodeSignatures[n.ID] = computeNodeSignature(n, reviewed[n.ID])
		}
		edgeKeys := make([]string, 0, len(edges))
		for _, e := range edges {
			edgeKeys = append(edgeKeys, formatEdgeKey(e))
		}
		sort.Strings(edgeKeys)
		base.EdgeKeys = edgeKeys
	}

	seenFlow := make(map[string]bool, len(flows))
	for _, f := range flows {
		if fid := strings.TrimSpace(f.ID); fid != "" && !seenFlow[fid] {
			seenFlow[fid] = true
			base.FlowIDs = append(base.FlowIDs, fid)
		}
	}
	sort.Strings(base.FlowIDs)

	return base
}

// DiffAgainstBaseline compares current graph g and flows against base,
// detecting added, removed, changed, and migrated nodes as well as edge/flow
// deltas and stale evidence IDs.
func DiffAgainstBaseline(
	base *GraphBaseline,
	currentTargetID, currentSHA256 string,
	g *Graph,
	flows []FeatureFlow,
	evidenceNodeLinks map[string][]string,
) *GraphDiffResult {
	res := &GraphDiffResult{
		CurrentTargetID: strings.TrimSpace(currentTargetID),
		CurrentSHA256:   strings.ToLower(strings.TrimSpace(currentSHA256)),
	}
	if base != nil {
		res.BaselineID = base.ID
	}

	curHashes := make(map[string]string)
	curSigs := make(map[string]string)
	curNodesByID := make(map[string]Node)
	curEdgeSet := make(map[string]bool)

	if g != nil {
		snap := g.Snapshot()
		if res.CurrentTargetID == "" {
			res.CurrentTargetID = snap.TargetID
		}
		for _, n := range snap.Nodes {
			curHashes[n.ID] = computeNodeHash(n)
			curSigs[n.ID] = computeNodeSignature(n, metaString(n.Meta, "semantic_name"))
			curNodesByID[n.ID] = n
		}
		for _, e := range snap.Edges {
			curEdgeSet[formatEdgeKey(e)] = true
		}
	}

	baseHashes := map[string]string{}
	baseSigs := map[string]string{}
	baseReviewed := map[string]string{}
	baseEdgeSet := map[string]bool{}
	baseFlowSet := map[string]bool{}
	if base != nil {
		baseHashes = base.NodeHashes
		baseSigs = base.NodeSignatures
		baseReviewed = base.ReviewedSymbols
		for _, ek := range base.EdgeKeys {
			baseEdgeSet[ek] = true
		}
		for _, fid := range base.FlowIDs {
			baseFlowSet[fid] = true
		}
	}

	// Raw added, removed, changed node sets.
	rawAdded := make(map[string]bool)
	rawRemoved := make(map[string]bool)
	var changed []string

	for id, h := range curHashes {
		baseH, ok := baseHashes[id]
		if !ok {
			rawAdded[id] = true
		} else if baseH != h {
			changed = append(changed, id)
		}
	}
	for id := range baseHashes {
		if _, ok := curHashes[id]; !ok {
			rawRemoved[id] = true
		}
	}

	// Match migrations between rawRemoved and rawAdded using structural/semantic
	// signatures (same lang|pkg|name or same reviewed semantic name).
	addedBySig := make(map[string][]string)
	addedBySem := make(map[string][]string)
	addedIDsSorted := sortedBoolKeys(rawAdded)
	for _, id := range addedIDsSorted {
		if sig := curSigs[id]; sig != "" {
			addedBySig[sig] = append(addedBySig[sig], id)
		}
		if sem := strings.ToLower(strings.TrimSpace(metaString(curNodesByID[id].Meta, "semantic_name"))); sem != "" {
			addedBySem[sem] = append(addedBySem[sem], id)
		}
	}

	usedAdded := make(map[string]bool)
	var migrations []NodeMigration
	for _, oldID := range sortedBoolKeys(rawRemoved) {
		var matchedNew string
		var reason string
		var conf float64

		if sig := baseSigs[oldID]; sig != "" {
			for _, cand := range addedBySig[sig] {
				if !usedAdded[cand] {
					matchedNew = cand
					reason = "matched by symbol signature (" + sig + ")"
					conf = 0.9
					break
				}
			}
		}
		if matchedNew == "" {
			if sem := strings.ToLower(strings.TrimSpace(baseReviewed[oldID])); sem != "" {
				for _, cand := range addedBySem[sem] {
					if !usedAdded[cand] {
						matchedNew = cand
						reason = "matched by reviewed semantic name (" + baseReviewed[oldID] + ")"
						conf = 0.85
						break
					}
				}
			}
		}

		if matchedNew != "" {
			usedAdded[matchedNew] = true
			delete(rawRemoved, oldID)
			delete(rawAdded, matchedNew)
			migrations = append(migrations, NodeMigration{
				OldNodeID:  oldID,
				NewNodeID:  matchedNew,
				Reason:     reason,
				Confidence: conf,
			})
		}
	}

	res.AddedNodes = sortedBoolKeys(rawAdded)
	res.RemovedNodes = sortedBoolKeys(rawRemoved)
	sort.Strings(changed)
	res.ChangedNodes = changed
	res.MigratedNodes = migrations

	// Edge diffs.
	for ek := range curEdgeSet {
		if !baseEdgeSet[ek] {
			res.AddedEdges = append(res.AddedEdges, ek)
		}
	}
	for ek := range baseEdgeSet {
		if !curEdgeSet[ek] {
			res.RemovedEdges = append(res.RemovedEdges, ek)
		}
	}
	sort.Strings(res.AddedEdges)
	sort.Strings(res.RemovedEdges)

	// Flow diffs.
	curFlowSet := make(map[string]bool, len(flows))
	for _, f := range flows {
		if fid := strings.TrimSpace(f.ID); fid != "" {
			curFlowSet[fid] = true
		}
	}
	for fid := range curFlowSet {
		if !baseFlowSet[fid] {
			res.AddedFlows = append(res.AddedFlows, fid)
		}
	}
	for fid := range baseFlowSet {
		if !curFlowSet[fid] {
			res.RemovedFlows = append(res.RemovedFlows, fid)
		}
	}
	sort.Strings(res.AddedFlows)
	sort.Strings(res.RemovedFlows)

	// Invalidate evidence linked to removed, changed, or migrated nodes.
	res.StaleEvidenceIDs = InvalidateEvidence(res, evidenceNodeLinks)

	res.Summary = fmt.Sprintf(
		"nodes: +%d -%d ~%d migrated:%d | edges: +%d -%d | flows: +%d -%d | stale_evidence: %d",
		len(res.AddedNodes), len(res.RemovedNodes), len(res.ChangedNodes), len(res.MigratedNodes),
		len(res.AddedEdges), len(res.RemovedEdges),
		len(res.AddedFlows), len(res.RemovedFlows),
		len(res.StaleEvidenceIDs),
	)
	return res
}

// InvalidateEvidence returns the sorted list of evidence IDs from
// evidenceNodeLinks that reference at least one removed, changed, or migrated
// node in diff.
func InvalidateEvidence(diff *GraphDiffResult, evidenceNodeLinks map[string][]string) []string {
	if diff == nil || len(evidenceNodeLinks) == 0 {
		return nil
	}
	impacted := make(map[string]bool, len(diff.RemovedNodes)+len(diff.ChangedNodes)+len(diff.MigratedNodes))
	for _, id := range diff.RemovedNodes {
		impacted[id] = true
	}
	for _, id := range diff.ChangedNodes {
		impacted[id] = true
	}
	for _, m := range diff.MigratedNodes {
		impacted[m.OldNodeID] = true
	}
	if len(impacted) == 0 {
		return nil
	}

	var stale []string
	for evID, nodeIDs := range evidenceNodeLinks {
		for _, nid := range nodeIDs {
			if impacted[nid] {
				stale = append(stale, evID)
				break
			}
		}
	}
	sort.Strings(stale)
	return stale
}

func computeNodeHash(n Node) string {
	return computeNodeStructuralHash(n, computeFuncFingerprintWithIndex(graphFPIndex{}, n))
}

// computeNodeStructuralHash hashes identity, metadata, pseudocode, AND full
// structural fingerprint dimensions (CFG topology, normalized string xrefs,
// callee signatures) so content or structural changes on the same node ID are
// never missed as "unchanged".
func computeNodeStructuralHash(n Node, fp FuncFingerprint) string {
	h := sha256.New()
	writePart := func(k, v string) {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte("="))
		_, _ = h.Write([]byte(v))
		_, _ = h.Write([]byte("\n"))
	}
	writePart("id", n.ID)
	writePart("name", n.Name)
	writePart("lang", string(n.Lang))
	writePart("pkg", n.Pkg)
	writePart("addr", normalizeHexAddr(n.Addr))
	writePart("file_path", n.FilePath)
	writePart("layer", string(InferLayer(n)))
	writePart("behavior", metaString(n.Meta, "behavior"))
	writePart("semantic_name", metaString(n.Meta, "semantic_name"))
	writePart("pseudocode", metaString(n.Meta, "pseudocode"))
	writePart("decompiled", metaString(n.Meta, "decompiled"))
	evs := metaStrings(n.Meta, "static_evidence")
	sort.Strings(evs)
	writePart("static_evidence", strings.Join(evs, "|"))
	writePart("cfg", fmt.Sprintf("%d:%d:%d:%d:%d", fp.BBCount, fp.EdgeCount, fp.MaxInDegree, fp.InDegree, fp.OutDegree))
	writePart("string_xrefs", strings.Join(fp.StringXrefs, "|"))
	writePart("callees", strings.Join(fp.Callees, "|"))
	if fp.HasSimHash {
		writePart("simhash", fmt.Sprintf("%016x:%d", fp.SimHash, fp.TokenCount))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func computeNodeSignature(n Node, semanticName string) string {
	name := strings.TrimSpace(n.Name)
	if name == "" || name == n.ID {
		name = strings.TrimSpace(semanticName)
	}
	if name == "" {
		return ""
	}
	return strings.ToLower(fmt.Sprintf("%s|%s|%s", n.Lang, strings.TrimSpace(n.Pkg), name))
}

func formatEdgeKey(e Edge) string {
	return fmt.Sprintf("%s|%s|%s", e.SrcID, e.DstID, e.Kind)
}

func sortedBoolKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ============================================================================
// V2.2 4-Dimension Structural Function-Level BinDiff
// ============================================================================

// DiffStatus classifies a node delta between two graph versions.
type DiffStatus string

const (
	DiffUnchanged DiffStatus = "unchanged"
	DiffChanged   DiffStatus = "changed"
	DiffAdded     DiffStatus = "added"
	DiffRemoved   DiffStatus = "removed"
	DiffMigrated  DiffStatus = "migrated"
)

const (
	structuralMatchMinScore       = 0.72
	structuralMatchHighConfidence = 0.90
)

// FuncFingerprint is a deterministic 4-dimension structural signature used to
// match functions across versions even when stripped (sub_14A20 -> sub_15B80)
// or obfuscated/R8-renamed (a.b -> c.d).
type FuncFingerprint struct {
	NodeID string     `json:"node_id"`
	Lang   MethodLang `json:"lang"`
	Layer  NodeLayer  `json:"layer"`

	// Dimension 1: CFG & Call-Graph Topology
	BBCount        int  `json:"bb_count,omitempty"`
	EdgeCount      int  `json:"edge_count,omitempty"`
	MaxInDegree    int  `json:"max_in_degree,omitempty"`
	InDegree       int  `json:"in_degree,omitempty"`
	OutDegree      int  `json:"out_degree,omitempty"`
	HasExplicitCFG bool `json:"has_explicit_cfg,omitempty"`

	// Dimension 2: Normalized String & Constant Xrefs
	StringXrefs []string `json:"string_xrefs,omitempty"`

	// Dimension 3: Normalized 1-Hop Callee / API / Sink Signature
	Callees []string `json:"callees,omitempty"`

	// Dimension 4: Normalized Pseudocode / Token 64-bit SimHash
	SimHash    uint64 `json:"simhash,omitempty"`
	HasSimHash bool   `json:"has_simhash,omitempty"`
	TokenCount int    `json:"token_count,omitempty"`
}

// DiffNode represents one function/node delta produced by DiffGraphs.
type DiffNode struct {
	Status          DiffStatus `json:"status"`
	OldNodeID       string     `json:"old_node_id,omitempty"`
	NewNodeID       string     `json:"new_node_id,omitempty"`
	OldNode         *Node      `json:"old_node,omitempty"`
	NewNode         *Node      `json:"new_node,omitempty"`
	MatchScore      float64    `json:"match_score,omitempty"`
	MatchReasons    []string   `json:"match_reasons,omitempty"`
	NeedsReview     bool       `json:"needs_review,omitempty"`
	OldSemanticName string     `json:"old_semantic_name,omitempty"`
	OldReviewed     bool       `json:"old_reviewed,omitempty"`
	Changes         []string   `json:"changes,omitempty"`
}

// GraphDiffSummary aggregates counts across a GraphDiff.
type GraphDiffSummary struct {
	Unchanged    int `json:"unchanged"`
	Changed      int `json:"changed"`
	Added        int `json:"added"`
	Removed      int `json:"removed"`
	Migrated     int `json:"migrated"`
	NeedsReview  int `json:"needs_review"`
	AddedEdges   int `json:"added_edges"`
	RemovedEdges int `json:"removed_edges"`
}

// GraphDiff holds full node- and edge-level structural diff results between
// two target call graphs.
type GraphDiff struct {
	FromTargetID string           `json:"from_target_id,omitempty"`
	ToTargetID   string           `json:"to_target_id,omitempty"`
	Nodes        []DiffNode       `json:"nodes"`
	AddedEdges   []string         `json:"added_edges,omitempty"`
	RemovedEdges []string         `json:"removed_edges,omitempty"`
	Summary      GraphDiffSummary `json:"summary"`
}

var (
	reQuotedString  = regexp.MustCompile(`"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'`)
	reHexLiteral    = regexp.MustCompile(`\b0[xX][0-9a-fA-F]+\b`)
	reAutoFuncName  = regexp.MustCompile(`\b(?:sub|FUN|loc|off|unk|dword|qword|byte|word|j_sub)_[0-9a-fA-F]+\b`)
	reLocalVarToken = regexp.MustCompile(`\b(?:[va]\d+|var_[0-9a-zA-Z]+|arg_[0-9a-zA-Z]+)\b`)
	reCodeToken     = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*|[0-9]+|==|!=|<=|>=|&&|\|\||->|<<|>>`)
)

// ComputeFuncFingerprint computes a deterministic 4-dimension structural
// fingerprint for node n within graph g.
func ComputeFuncFingerprint(g *Graph, n Node) FuncFingerprint {
	var snap Snapshot
	if g != nil {
		snap = g.Snapshot()
	}
	idx := buildGraphFPIndex(snap)
	return computeFuncFingerprintWithIndex(idx, n)
}

type graphFPIndex struct {
	nodesByID map[string]Node
	inDegree  map[string]int
	outDegree map[string]int
	callees   map[string][]string
}

func buildGraphFPIndex(snap Snapshot) graphFPIndex {
	idx := graphFPIndex{
		nodesByID: make(map[string]Node, len(snap.Nodes)),
		inDegree:  make(map[string]int, len(snap.Nodes)),
		outDegree: make(map[string]int, len(snap.Nodes)),
		callees:   make(map[string][]string, len(snap.Nodes)),
	}
	for _, n := range snap.Nodes {
		idx.nodesByID[n.ID] = n
	}
	for _, e := range snap.Edges {
		if e.SrcID == "" || e.DstID == "" {
			continue
		}
		idx.outDegree[e.SrcID]++
		idx.inDegree[e.DstID]++
		idx.callees[e.SrcID] = append(idx.callees[e.SrcID], e.DstID)
	}
	return idx
}

func computeFuncFingerprintWithIndex(idx graphFPIndex, n Node) FuncFingerprint {
	fp := FuncFingerprint{
		NodeID:    n.ID,
		Lang:      n.Lang,
		Layer:     InferLayer(n),
		InDegree:  idx.inDegree[n.ID],
		OutDegree: idx.outDegree[n.ID],
	}

	// Dimension 1: CFG Topology from Meta + graph degrees.
	bbCount, hasBB := metaInt(n.Meta, "bb_count", "basic_blocks", "cfg_blocks")
	edgeCount, hasEdges := metaInt(n.Meta, "edge_count", "cfg_edges")
	maxIn, hasMaxIn := metaInt(n.Meta, "max_in_degree", "cfg_max_in_degree")
	if inMeta, ok := metaInt(n.Meta, "in_degree"); ok && inMeta > fp.InDegree {
		fp.InDegree = inMeta
	}
	if outMeta, ok := metaInt(n.Meta, "out_degree"); ok && outMeta > fp.OutDegree {
		fp.OutDegree = outMeta
	}
	if hasBB {
		fp.BBCount = bbCount
	}
	if hasEdges {
		fp.EdgeCount = edgeCount
	}
	if hasMaxIn {
		fp.MaxInDegree = maxIn
	}
	fp.HasExplicitCFG = (hasBB && fp.BBCount > 0) || (hasEdges && fp.EdgeCount > 0) || (hasMaxIn && fp.MaxInDegree > 0)

	// Dimension 2: String & Constant Xrefs.
	strSet := make(map[string]struct{})
	addNormToken := func(set map[string]struct{}, raw string) {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || len(s) < 2 {
			return
		}
		set[s] = struct{}{}
	}
	for _, key := range []string{"string_xrefs", "strings", "constants"} {
		for _, s := range metaStrings(n.Meta, key) {
			addNormToken(strSet, s)
		}
	}
	pseudo := metaString(n.Meta, "pseudocode")
	if pseudo == "" {
		pseudo = metaString(n.Meta, "decompiled")
	}
	if pseudo != "" {
		for _, m := range reQuotedString.FindAllStringSubmatch(pseudo, -1) {
			tok := m[1]
			if tok == "" {
				tok = m[2]
			}
			addNormToken(strSet, tok)
		}
	}
	fp.StringXrefs = sortedSetKeys(strSet)

	// Dimension 3: Callee / API / Sink signature.
	calleeSet := make(map[string]struct{})
	addCallee := func(raw string) {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			return
		}
		// Skip opaque auto-generated callee names so renamed helpers don't poison callee signatures.
		if reAutoFuncName.MatchString(s) && s == reAutoFuncName.FindString(s) {
			return
		}
		calleeSet[s] = struct{}{}
	}
	for _, dstID := range idx.callees[n.ID] {
		dst, ok := idx.nodesByID[dstID]
		if !ok {
			addCallee(dstID)
			continue
		}
		if beh := metaString(dst.Meta, "behavior"); beh != "" {
			addCallee("behavior:" + beh)
		}
		if sem := metaString(dst.Meta, "semantic_name"); sem != "" {
			addCallee(sem)
		}
		if dst.Name != "" && !isObfuscatedShortName(dst.Name) {
			addCallee(dst.Name)
		} else if dst.ID != "" && strings.HasPrefix(dst.ID, "sink:") {
			addCallee(dst.ID)
		}
	}
	for _, key := range []string{"callees", "api_calls", "sinks"} {
		for _, c := range metaStrings(n.Meta, key) {
			addCallee(c)
		}
	}
	if beh := metaString(n.Meta, "behavior"); beh != "" {
		addCallee("self_behavior:" + beh)
	}
	fp.Callees = sortedSetKeys(calleeSet)

	// Dimension 4: Normalized Pseudocode / Token 64-bit SimHash.
	if pseudo != "" {
		tokens := normalizePseudocodeTokens(pseudo)
		if len(tokens) > 0 {
			fp.SimHash = computeSimHash64(tokens)
			fp.HasSimHash = true
			fp.TokenCount = len(tokens)
		}
	}

	return fp
}

func isObfuscatedShortName(name string) bool {
	s := strings.TrimSpace(name)
	if len(s) == 0 || len(s) > 2 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

func metaInt(m map[string]any, keys ...string) (int, bool) {
	if m == nil {
		return 0, false
	}
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case int:
			return v, true
		case int32:
			return int(v), true
		case int64:
			return int(v), true
		case uint:
			return int(v), true
		case uint32:
			return int(v), true
		case uint64:
			return int(v), true
		case float32:
			return int(v), true
		case float64:
			return int(v), true
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return parsed, true
			}
		}
	}
	return 0, false
}

func sortedSetKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// normalizePseudocodeTokens strips volatile addresses, auto-generated function
// names, and local variable identifiers so functionally equivalent pseudocode
// hashes identically across rebuilds/relocations.
func normalizePseudocodeTokens(code string) []string {
	s := reAutoFuncName.ReplaceAllString(code, "FUNC")
	s = reHexLiteral.ReplaceAllString(s, "HEX")
	s = reLocalVarToken.ReplaceAllString(s, "VAR")
	raw := reCodeToken.FindAllString(s, -1)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, tok := range raw {
		out = append(out, strings.ToLower(tok))
	}
	return out
}

// computeSimHash64 computes a deterministic 64-bit Charikar SimHash over
// unigrams and bigrams of tokens using 64-bit FNV-1a.
func computeSimHash64(tokens []string) uint64 {
	if len(tokens) == 0 {
		return 0
	}
	var acc [64]int
	addFeature := func(feat string, weight int) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(feat))
		sum := h.Sum64()
		for bit := 0; bit < 64; bit++ {
			if (sum>>uint(bit))&1 == 1 {
				acc[bit] += weight
			} else {
				acc[bit] -= weight
			}
		}
	}
	for i, tok := range tokens {
		addFeature("u:"+tok, 2)
		if i+1 < len(tokens) {
			addFeature("b:"+tok+"|"+tokens[i+1], 3)
		}
	}
	var out uint64
	for bit := 0; bit < 64; bit++ {
		if acc[bit] >= 0 {
			out |= 1 << uint(bit)
		}
	}
	return out
}

func simHashSimilarity(a, b uint64) float64 {
	dist := bits.OnesCount64(a ^ b)
	return 1.0 - float64(dist)/64.0
}

func diceSorted(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	i, j := 0, 0
	inter := 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			inter++
			i++
			j++
		case a[i] < b[j]:
			i++
		default:
			j++
		}
	}
	denom := len(a) + len(b)
	if denom == 0 {
		return 0
	}
	return float64(2*inter) / float64(denom)
}

func ratioSim(a, b int) float64 {
	if a == 0 && b == 0 {
		return 1.0
	}
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	hi := a
	if b > hi {
		hi = b
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return 1.0 - float64(diff)/float64(hi)
}

func cfgTopologySimilarity(a, b FuncFingerprint) (float64, bool) {
	bothExplicit := a.HasExplicitCFG && b.HasExplicitCFG
	bothGraphDeg := (a.InDegree+a.OutDegree) > 0 && (b.InDegree+b.OutDegree) > 0
	if !bothExplicit && !bothGraphDeg {
		return 0, false
	}

	var sum, w float64
	if bothExplicit {
		if a.BBCount > 0 || b.BBCount > 0 {
			sum += 3.0 * ratioSim(a.BBCount, b.BBCount)
			w += 3.0
		}
		if a.EdgeCount > 0 || b.EdgeCount > 0 {
			sum += 3.0 * ratioSim(a.EdgeCount, b.EdgeCount)
			w += 3.0
		}
		if a.MaxInDegree > 0 || b.MaxInDegree > 0 {
			sum += 1.5 * ratioSim(a.MaxInDegree, b.MaxInDegree)
			w += 1.5
		}
	}
	if bothGraphDeg {
		degWeight := 1.0
		if !bothExplicit {
			degWeight = 2.0
		}
		sum += degWeight * ratioSim(a.InDegree, b.InDegree)
		sum += degWeight * ratioSim(a.OutDegree, b.OutDegree)
		w += 2.0 * degWeight
	}
	if w == 0 {
		return 0, false
	}
	return sum / w, true
}

// CompareFuncFingerprints evaluates the weighted 4-dimension structural
// similarity in [0, 1] using only dimensions present on both fingerprints.
func CompareFuncFingerprints(a, b FuncFingerprint) (float64, []string) {
	const (
		wCFG      = 0.25
		wStrings  = 0.30
		wCallees  = 0.25
		wSimHash  = 0.20
		reasonMin = 0.50
	)

	var (
		weightedSum  float64
		totalWeight  float64
		richDims     int
		reasons      []string
	)

	if cfgSim, ok := cfgTopologySimilarity(a, b); ok {
		weightedSum += wCFG * cfgSim
		totalWeight += wCFG
		if a.HasExplicitCFG && b.HasExplicitCFG && (a.BBCount >= 3 || a.EdgeCount >= 3) && (b.BBCount >= 3 || b.EdgeCount >= 3) {
			richDims++
		}
		if cfgSim >= reasonMin {
			reasons = append(reasons, "cfg_topology")
		}
	}

	if len(a.StringXrefs) > 0 && len(b.StringXrefs) > 0 {
		sSim := diceSorted(a.StringXrefs, b.StringXrefs)
		weightedSum += wStrings * sSim
		totalWeight += wStrings
		richDims++
		if sSim >= reasonMin {
			reasons = append(reasons, "string_xrefs")
		}
	}

	if len(a.Callees) > 0 && len(b.Callees) > 0 {
		cSim := diceSorted(a.Callees, b.Callees)
		weightedSum += wCallees * cSim
		totalWeight += wCallees
		richDims++
		if cSim >= reasonMin {
			reasons = append(reasons, "callee_signature")
		}
	}

	if a.HasSimHash && b.HasSimHash {
		pSim := simHashSimilarity(a.SimHash, b.SimHash)
		weightedSum += wSimHash * pSim
		totalWeight += wSimHash
		if a.TokenCount >= 4 && b.TokenCount >= 4 {
			richDims++
		}
		if pSim >= reasonMin {
			reasons = append(reasons, "pseudocode_simhash")
		}
	}

	// Guard against false-positive matching on bare stub nodes that only share
	// trivial graph in/out degree with zero content or explicit CFG evidence.
	if totalWeight == 0 || richDims == 0 {
		return 0, nil
	}

	score := weightedSum / totalWeight
	if score < 0 {
		score = 0
	} else if score > 1 {
		score = 1
	}
	return math.Round(score*1000) / 1000, reasons
}

func langsCompatibleForDiff(a, b MethodLang) bool {
	if a == b || a == "" || b == "" {
		return true
	}
	isJVM := func(l MethodLang) bool { return l == LangJava || l == LangKotlin }
	if isJVM(a) && isJVM(b) {
		return true
	}
	isApple := func(l MethodLang) bool { return l == LangObjC || l == LangSwift }
	if isApple(a) && isApple(b) {
		return true
	}
	return false
}

func layersCompatibleForDiff(a, b NodeLayer) bool {
	return a == b
}

func describeNodeChanges(oldN, newN Node, oldFP, newFP FuncFingerprint) []string {
	var changes []string
	if normalizeHexAddr(oldN.Addr) != normalizeHexAddr(newN.Addr) {
		changes = append(changes, fmt.Sprintf("addr:%s->%s", oldN.Addr, newN.Addr))
	}
	if oldN.Name != newN.Name {
		changes = append(changes, fmt.Sprintf("name:%s->%s", oldN.Name, newN.Name))
	}
	if metaString(oldN.Meta, "semantic_name") != metaString(newN.Meta, "semantic_name") {
		changes = append(changes, "semantic_name")
	}
	if metaString(oldN.Meta, "behavior") != metaString(newN.Meta, "behavior") {
		changes = append(changes, "behavior")
	}
	if metaString(oldN.Meta, "pseudocode") != metaString(newN.Meta, "pseudocode") ||
		metaString(oldN.Meta, "decompiled") != metaString(newN.Meta, "decompiled") {
		changes = append(changes, "pseudocode")
	}
	if oldFP.BBCount != newFP.BBCount || oldFP.EdgeCount != newFP.EdgeCount ||
		oldFP.MaxInDegree != newFP.MaxInDegree || oldFP.InDegree != newFP.InDegree || oldFP.OutDegree != newFP.OutDegree {
		changes = append(changes, "cfg_topology")
	}
	if strings.Join(oldFP.StringXrefs, "|") != strings.Join(newFP.StringXrefs, "|") {
		changes = append(changes, "string_xrefs")
	}
	if strings.Join(oldFP.Callees, "|") != strings.Join(newFP.Callees, "|") {
		changes = append(changes, "callee_signature")
	}
	if len(changes) == 0 {
		changes = append(changes, "metadata")
	}
	return changes
}

func fpHasRichEvidence(fp FuncFingerprint) bool {
	if fp.HasExplicitCFG && (fp.BBCount >= 3 || fp.EdgeCount >= 3) {
		return true
	}
	if len(fp.StringXrefs) > 0 || len(fp.Callees) > 0 {
		return true
	}
	return fp.HasSimHash && fp.TokenCount >= 4
}

func diffLangBucket(l MethodLang) string {
	switch l {
	case LangJava, LangKotlin:
		return "jvm"
	case LangObjC, LangSwift:
		return "apple"
	case "":
		return ""
	default:
		return string(l)
	}
}

const (
	diffBucketDirectLimit     = 64
	diffBucketTopKCandidates  = 32
	diffInvertedMaxPostingLen = 64
	diffTopoWindowRadius      = 16
)

type diffBucketKey struct {
	lang  string
	layer NodeLayer
}

// DiffGraphs compares two target call graphs with 3-stage matching:
//  1. Exact Node.ID match using full structural hash (CFG, strings, callees, pseudocode)
//  2. Exact lang|pkg|name signature match verified by 4-dimension fingerprints +
//     multi-candidate ambiguity detection (lowering confidence & setting NeedsReview=true)
//  3. Bucketed (lang, layer) + bounded Top-K bipartite 4-dimension structural matching
//     for remaining compatible removed <-> added nodes (score >= 0.72).
func DiffGraphs(fromGraph, toGraph *Graph) *GraphDiff {
	diff := &GraphDiff{
		Nodes: []DiffNode{},
	}

	var fromSnap, toSnap Snapshot
	if fromGraph != nil {
		fromSnap = fromGraph.Snapshot()
		diff.FromTargetID = fromSnap.TargetID
	}
	if toGraph != nil {
		toSnap = toGraph.Snapshot()
		diff.ToTargetID = toSnap.TargetID
	}

	fromIdx := buildGraphFPIndex(fromSnap)
	toIdx := buildGraphFPIndex(toSnap)

	fromEdges := make(map[string]bool, len(fromSnap.Edges))
	for _, e := range fromSnap.Edges {
		fromEdges[formatEdgeKey(e)] = true
	}
	toEdges := make(map[string]bool, len(toSnap.Edges))
	for _, e := range toSnap.Edges {
		toEdges[formatEdgeKey(e)] = true
	}
	for ek := range toEdges {
		if !fromEdges[ek] {
			diff.AddedEdges = append(diff.AddedEdges, ek)
		}
	}
	for ek := range fromEdges {
		if !toEdges[ek] {
			diff.RemovedEdges = append(diff.RemovedEdges, ek)
		}
	}
	sort.Strings(diff.AddedEdges)
	sort.Strings(diff.RemovedEdges)

	unmatchedFrom := make(map[string]Node, len(fromSnap.Nodes))
	unmatchedTo := make(map[string]Node, len(toSnap.Nodes))

	// Stage 1: Exact ID match with full structural fingerprint hash.
	for _, oldN := range fromSnap.Nodes {
		if newN, ok := toIdx.nodesByID[oldN.ID]; ok {
			oldCopy := cloneNode(oldN)
			newCopy := cloneNode(newN)
			oldFP := computeFuncFingerprintWithIndex(fromIdx, oldN)
			newFP := computeFuncFingerprintWithIndex(toIdx, newN)
			dn := DiffNode{
				OldNodeID:       oldN.ID,
				NewNodeID:       newN.ID,
				OldNode:         &oldCopy,
				NewNode:         &newCopy,
				MatchScore:      1.0,
				MatchReasons:    []string{"exact_id"},
				OldSemanticName: metaString(oldN.Meta, "semantic_name"),
				OldReviewed:     metaBool(oldN.Meta, "reviewed"),
			}
			if computeNodeStructuralHash(oldN, oldFP) == computeNodeStructuralHash(newN, newFP) {
				dn.Status = DiffUnchanged
				diff.Summary.Unchanged++
			} else {
				dn.Status = DiffChanged
				dn.Changes = describeNodeChanges(oldN, newN, oldFP, newFP)
				diff.Summary.Changed++
			}
			diff.Nodes = append(diff.Nodes, dn)
		} else {
			unmatchedFrom[oldN.ID] = oldN
		}
	}
	for _, newN := range toSnap.Nodes {
		if _, ok := fromIdx.nodesByID[newN.ID]; !ok {
			unmatchedTo[newN.ID] = newN
		}
	}

	// Precompute 4-dimension fingerprints once for all unmatched nodes (reused across Stage 2 & 3).
	fromFPs := make(map[string]FuncFingerprint, len(unmatchedFrom))
	for id, n := range unmatchedFrom {
		fromFPs[id] = computeFuncFingerprintWithIndex(fromIdx, n)
	}
	toFPs := make(map[string]FuncFingerprint, len(unmatchedTo))
	for id, n := range unmatchedTo {
		toFPs[id] = computeFuncFingerprintWithIndex(toIdx, n)
	}

	// Stage 2: Exact lang|pkg|name signature match WITH 4-dimension structural
	// verification and multi-candidate ambiguity detection.
	type sigGroupKey struct {
		sig   string
		layer NodeLayer
	}
	fromBySig := make(map[sigGroupKey][]string)
	toBySig := make(map[sigGroupKey][]string)

	for id, n := range unmatchedFrom {
		if sig := computeNodeSignature(n, metaString(n.Meta, "semantic_name")); sig != "" {
			k := sigGroupKey{sig: sig, layer: fromFPs[id].Layer}
			fromBySig[k] = append(fromBySig[k], id)
		}
	}
	for id, n := range unmatchedTo {
		if sig := computeNodeSignature(n, metaString(n.Meta, "semantic_name")); sig != "" {
			k := sigGroupKey{sig: sig, layer: toFPs[id].Layer}
			toBySig[k] = append(toBySig[k], id)
		}
	}

	sigKeys := make([]sigGroupKey, 0, len(fromBySig))
	for k := range fromBySig {
		if len(toBySig[k]) > 0 {
			sigKeys = append(sigKeys, k)
		}
	}
	sort.Slice(sigKeys, func(i, j int) bool {
		if sigKeys[i].sig != sigKeys[j].sig {
			return sigKeys[i].sig < sigKeys[j].sig
		}
		return sigKeys[i].layer < sigKeys[j].layer
	})

	for _, gk := range sigKeys {
		fGroup := fromBySig[gk]
		tGroup := toBySig[gk]
		sort.Strings(fGroup)
		sort.Strings(tGroup)
		isAmbiguous := len(fGroup) > 1 || len(tGroup) > 1

		type sigPair struct {
			oldID     string
			newID     string
			fpScore   float64
			fpReasons []string
			bothRich  bool
		}
		pairs := make([]sigPair, 0, len(fGroup)*len(tGroup))
		for _, oid := range fGroup {
			ofp := fromFPs[oid]
			oRich := fpHasRichEvidence(ofp)
			for _, nid := range tGroup {
				nfp := toFPs[nid]
				nRich := fpHasRichEvidence(nfp)
				fpScore, fpReasons := CompareFuncFingerprints(ofp, nfp)
				pairs = append(pairs, sigPair{
					oldID:     oid,
					newID:     nid,
					fpScore:   fpScore,
					fpReasons: fpReasons,
					bothRich:  oRich && nRich,
				})
			}
		}
		sort.Slice(pairs, func(i, j int) bool {
			if pairs[i].fpScore != pairs[j].fpScore {
				return pairs[i].fpScore > pairs[j].fpScore
			}
			if pairs[i].oldID != pairs[j].oldID {
				return pairs[i].oldID < pairs[j].oldID
			}
			return pairs[i].newID < pairs[j].newID
		})

		for _, p := range pairs {
			oldN, okOld := unmatchedFrom[p.oldID]
			newN, okNew := unmatchedTo[p.newID]
			if !okOld || !okNew {
				continue
			}
			// In ambiguous overload groups with rich fingerprints, skip clearly unrelated pairs.
			if isAmbiguous && p.bothRich && p.fpScore < 0.50 {
				continue
			}

			reasons := make([]string, 0, len(p.fpReasons)+3)
			reasons = append(reasons, "symbol_signature")
			reasons = append(reasons, p.fpReasons...)

			var score float64
			var needsReview bool

			if isAmbiguous {
				reasons = append(reasons, "ambiguous_signature")
				needsReview = true
				if p.bothRich {
					score = math.Round((0.20*0.85+0.80*p.fpScore)*1000) / 1000
					if score > 0.85 {
						score = 0.85
					}
					if p.fpScore < structuralMatchMinScore {
						reasons = append(reasons, "structural_drift")
					}
				} else {
					score = 0.65
					reasons = append(reasons, "unverified_structure")
				}
			} else if p.bothRich {
				switch {
				case p.fpScore >= structuralMatchHighConfidence:
					score = math.Round((0.30*0.95+0.70*p.fpScore)*1000) / 1000
					needsReview = false
				case p.fpScore >= structuralMatchMinScore:
					score = math.Round((0.25*0.95+0.75*p.fpScore)*1000) / 1000
					if score >= structuralMatchHighConfidence {
						score = 0.88
					}
					needsReview = true
					reasons = append(reasons, "structural_drift")
				default:
					score = math.Round((0.35*0.80+0.65*p.fpScore)*1000) / 1000
					if score > 0.75 {
						score = 0.75
					}
					needsReview = true
					reasons = append(reasons, "structural_mismatch")
				}
			} else {
				// Same name but lacking structural fingerprint evidence on one/both sides:
				// cannot blindly trust as 0.95 verified.
				score = 0.85
				needsReview = true
				reasons = append(reasons, "unverified_structure")
			}

			oldCopy := cloneNode(oldN)
			newCopy := cloneNode(newN)
			diff.Nodes = append(diff.Nodes, DiffNode{
				Status:          DiffMigrated,
				OldNodeID:       oldN.ID,
				NewNodeID:       newN.ID,
				OldNode:         &oldCopy,
				NewNode:         &newCopy,
				MatchScore:      score,
				MatchReasons:    reasons,
				NeedsReview:     needsReview,
				OldSemanticName: metaString(oldN.Meta, "semantic_name"),
				OldReviewed:     metaBool(oldN.Meta, "reviewed"),
			})
			diff.Summary.Migrated++
			if needsReview {
				diff.Summary.NeedsReview++
			}
			delete(unmatchedFrom, p.oldID)
			delete(unmatchedTo, p.newID)
		}
	}

	// Stage 3: Bucketed (lang, layer) + bounded Top-K bipartite 4-dimension structural matching.
	if len(unmatchedFrom) > 0 && len(unmatchedTo) > 0 {
		fromBuckets := make(map[diffBucketKey][]string)
		toBuckets := make(map[diffBucketKey][]string)
		toByLayer := make(map[NodeLayer][]string)

		for id := range unmatchedFrom {
			fp := fromFPs[id]
			if !fpHasRichEvidence(fp) {
				continue
			}
			bk := diffBucketKey{lang: diffLangBucket(fp.Lang), layer: fp.Layer}
			fromBuckets[bk] = append(fromBuckets[bk], id)
		}
		for id := range unmatchedTo {
			fp := toFPs[id]
			if !fpHasRichEvidence(fp) {
				continue
			}
			bk := diffBucketKey{lang: diffLangBucket(fp.Lang), layer: fp.Layer}
			toBuckets[bk] = append(toBuckets[bk], id)
			toByLayer[fp.Layer] = append(toByLayer[fp.Layer], id)
		}
		for bk := range fromBuckets {
			sort.Strings(fromBuckets[bk])
		}
		for bk := range toBuckets {
			sort.Strings(toBuckets[bk])
		}
		for layer := range toByLayer {
			sort.Strings(toByLayer[layer])
		}

		type bucketIndex struct {
			ids         []string
			byString    map[string][]string
			byCallee    map[string][]string
			sortedTopo  []string
			sortedToken []string
		}
		buildBucketIndex := func(ids []string) *bucketIndex {
			bi := &bucketIndex{ids: ids}
			if len(ids) <= diffBucketDirectLimit {
				return bi
			}
			bi.byString = make(map[string][]string, len(ids)*2)
			bi.byCallee = make(map[string][]string, len(ids)*2)
			for _, id := range ids {
				fp := toFPs[id]
				for _, s := range fp.StringXrefs {
					if len(bi.byString[s]) <= diffInvertedMaxPostingLen {
						bi.byString[s] = append(bi.byString[s], id)
					}
				}
				for _, c := range fp.Callees {
					if len(bi.byCallee[c]) <= diffInvertedMaxPostingLen {
						bi.byCallee[c] = append(bi.byCallee[c], id)
					}
				}
			}
			bi.sortedTopo = append([]string(nil), ids...)
			sort.Slice(bi.sortedTopo, func(i, j int) bool {
				a, b := toFPs[bi.sortedTopo[i]], toFPs[bi.sortedTopo[j]]
				if a.BBCount != b.BBCount {
					return a.BBCount < b.BBCount
				}
				if a.EdgeCount != b.EdgeCount {
					return a.EdgeCount < b.EdgeCount
				}
				degA, degB := a.InDegree+a.OutDegree, b.InDegree+b.OutDegree
				if degA != degB {
					return degA < degB
				}
				return bi.sortedTopo[i] < bi.sortedTopo[j]
			})
			bi.sortedToken = make([]string, 0, len(ids))
			for _, id := range ids {
				if toFPs[id].HasSimHash {
					bi.sortedToken = append(bi.sortedToken, id)
				}
			}
			sort.Slice(bi.sortedToken, func(i, j int) bool {
				a, b := toFPs[bi.sortedToken[i]], toFPs[bi.sortedToken[j]]
				if a.TokenCount != b.TokenCount {
					return a.TokenCount < b.TokenCount
				}
				return bi.sortedToken[i] < bi.sortedToken[j]
			})
			return bi
		}

		selectTopKCandidates := func(oldFP FuncFingerprint, bi *bucketIndex) []string {
			if bi == nil || len(bi.ids) == 0 {
				return nil
			}
			if len(bi.ids) <= diffBucketDirectLimit {
				return bi.ids
			}
			votes := make(map[string]int, diffBucketTopKCandidates*2)
			for _, s := range oldFP.StringXrefs {
				postings := bi.byString[s]
				if len(postings) > 0 && len(postings) <= diffInvertedMaxPostingLen {
					for _, nid := range postings {
						votes[nid] += 3
					}
				}
			}
			for _, c := range oldFP.Callees {
				postings := bi.byCallee[c]
				if len(postings) > 0 && len(postings) <= diffInvertedMaxPostingLen {
					for _, nid := range postings {
						votes[nid] += 2
					}
				}
			}
			if len(bi.sortedTopo) > 0 && (oldFP.HasExplicitCFG || oldFP.InDegree+oldFP.OutDegree > 0) {
				pos := sort.Search(len(bi.sortedTopo), func(i int) bool {
					fp := toFPs[bi.sortedTopo[i]]
					if fp.BBCount != oldFP.BBCount {
						return fp.BBCount >= oldFP.BBCount
					}
					if fp.EdgeCount != oldFP.EdgeCount {
						return fp.EdgeCount >= oldFP.EdgeCount
					}
					return (fp.InDegree + fp.OutDegree) >= (oldFP.InDegree + oldFP.OutDegree)
				})
				lo := max(0, pos-diffTopoWindowRadius)
				hi := min(len(bi.sortedTopo), pos+diffTopoWindowRadius)
				for _, nid := range bi.sortedTopo[lo:hi] {
					votes[nid]++
				}
			}
			if oldFP.HasSimHash && len(bi.sortedToken) > 0 {
				pos := sort.Search(len(bi.sortedToken), func(i int) bool {
					return toFPs[bi.sortedToken[i]].TokenCount >= oldFP.TokenCount
				})
				lo := max(0, pos-diffTopoWindowRadius)
				hi := min(len(bi.sortedToken), pos+diffTopoWindowRadius)
				for _, nid := range bi.sortedToken[lo:hi] {
					votes[nid]++
				}
			}
			if len(votes) == 0 {
				return nil
			}
			type scoredID struct {
				id   string
				vote int
				dist int
			}
			ranked := make([]scoredID, 0, len(votes))
			for nid, v := range votes {
				nfp := toFPs[nid]
				d := absInt(oldFP.BBCount-nfp.BBCount) + absInt(oldFP.EdgeCount-nfp.EdgeCount) +
					absInt((oldFP.InDegree+oldFP.OutDegree)-(nfp.InDegree+nfp.OutDegree))
				ranked = append(ranked, scoredID{id: nid, vote: v, dist: d})
			}
			sort.Slice(ranked, func(i, j int) bool {
				if ranked[i].vote != ranked[j].vote {
					return ranked[i].vote > ranked[j].vote
				}
				if ranked[i].dist != ranked[j].dist {
					return ranked[i].dist < ranked[j].dist
				}
				return ranked[i].id < ranked[j].id
			})
			limit := min(len(ranked), diffBucketTopKCandidates)
			out := make([]string, limit)
			for i := 0; i < limit; i++ {
				out[i] = ranked[i].id
			}
			return out
		}

		bucketIndexes := make(map[diffBucketKey]*bucketIndex, len(toBuckets))
		for bk, ids := range toBuckets {
			bucketIndexes[bk] = buildBucketIndex(ids)
		}
		layerIndexes := make(map[NodeLayer]*bucketIndex)

		type structuralCand struct {
			oldID   string
			newID   string
			score   float64
			reasons []string
		}
		var candidates []structuralCand

		bkList := make([]diffBucketKey, 0, len(fromBuckets))
		for bk := range fromBuckets {
			bkList = append(bkList, bk)
		}
		sort.Slice(bkList, func(i, j int) bool {
			if bkList[i].lang != bkList[j].lang {
				return bkList[i].lang < bkList[j].lang
			}
			return bkList[i].layer < bkList[j].layer
		})

		for _, bk := range bkList {
			var targetIdxList []*bucketIndex
			if bk.lang == "" {
				li, ok := layerIndexes[bk.layer]
				if !ok {
					li = buildBucketIndex(toByLayer[bk.layer])
					layerIndexes[bk.layer] = li
				}
				if li != nil && len(li.ids) > 0 {
					targetIdxList = append(targetIdxList, li)
				}
			} else {
				if bi := bucketIndexes[bk]; bi != nil && len(bi.ids) > 0 {
					targetIdxList = append(targetIdxList, bi)
				}
				if wild := bucketIndexes[diffBucketKey{lang: "", layer: bk.layer}]; wild != nil && len(wild.ids) > 0 {
					targetIdxList = append(targetIdxList, wild)
				}
			}
			if len(targetIdxList) == 0 {
				continue
			}

			for _, oldID := range fromBuckets[bk] {
				oldFP := fromFPs[oldID]
				for _, bi := range targetIdxList {
					for _, newID := range selectTopKCandidates(oldFP, bi) {
						newFP := toFPs[newID]
						if !langsCompatibleForDiff(oldFP.Lang, newFP.Lang) || !layersCompatibleForDiff(oldFP.Layer, newFP.Layer) {
							continue
						}
						score, reasons := CompareFuncFingerprints(oldFP, newFP)
						if score >= structuralMatchMinScore {
							candidates = append(candidates, structuralCand{
								oldID:   oldID,
								newID:   newID,
								score:   score,
								reasons: reasons,
							})
						}
					}
				}
			}
		}

		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].score != candidates[j].score {
				return candidates[i].score > candidates[j].score
			}
			if len(candidates[i].reasons) != len(candidates[j].reasons) {
				return len(candidates[i].reasons) > len(candidates[j].reasons)
			}
			if candidates[i].oldID != candidates[j].oldID {
				return candidates[i].oldID < candidates[j].oldID
			}
			return candidates[i].newID < candidates[j].newID
		})

		for _, cand := range candidates {
			oldN, okOld := unmatchedFrom[cand.oldID]
			newN, okNew := unmatchedTo[cand.newID]
			if !okOld || !okNew {
				continue
			}
			oldCopy := cloneNode(oldN)
			newCopy := cloneNode(newN)
			needsReview := cand.score >= structuralMatchMinScore && cand.score < structuralMatchHighConfidence
			diff.Nodes = append(diff.Nodes, DiffNode{
				Status:          DiffMigrated,
				OldNodeID:       oldN.ID,
				NewNodeID:       newN.ID,
				OldNode:         &oldCopy,
				NewNode:         &newCopy,
				MatchScore:      cand.score,
				MatchReasons:    cand.reasons,
				NeedsReview:     needsReview,
				OldSemanticName: metaString(oldN.Meta, "semantic_name"),
				OldReviewed:     metaBool(oldN.Meta, "reviewed"),
			})
			diff.Summary.Migrated++
			if needsReview {
				diff.Summary.NeedsReview++
			}
			delete(unmatchedFrom, cand.oldID)
			delete(unmatchedTo, cand.newID)
		}
	}

	// Stage 4: Remaining unmatched removed and added nodes.
	remFrom := make([]string, 0, len(unmatchedFrom))
	for id := range unmatchedFrom {
		remFrom = append(remFrom, id)
	}
	sort.Strings(remFrom)
	for _, id := range remFrom {
		n := cloneNode(unmatchedFrom[id])
		diff.Nodes = append(diff.Nodes, DiffNode{
			Status:          DiffRemoved,
			OldNodeID:       n.ID,
			OldNode:         &n,
			OldSemanticName: metaString(n.Meta, "semantic_name"),
			OldReviewed:     metaBool(n.Meta, "reviewed"),
		})
		diff.Summary.Removed++
	}

	remTo := make([]string, 0, len(unmatchedTo))
	for id := range unmatchedTo {
		remTo = append(remTo, id)
	}
	sort.Strings(remTo)
	for _, id := range remTo {
		n := cloneNode(unmatchedTo[id])
		diff.Nodes = append(diff.Nodes, DiffNode{
			Status:    DiffAdded,
			NewNodeID: n.ID,
			NewNode:   &n,
		})
		diff.Summary.Added++
	}

	diff.Summary.AddedEdges = len(diff.AddedEdges)
	diff.Summary.RemovedEdges = len(diff.RemovedEdges)

	// Deterministic ordering of output nodes.
	sort.Slice(diff.Nodes, func(i, j int) bool {
		if diff.Nodes[i].Status != diff.Nodes[j].Status {
			return diffStatusRank(diff.Nodes[i].Status) < diffStatusRank(diff.Nodes[j].Status)
		}
		ai := firstNonEmptyDiffKey(diff.Nodes[i].OldNodeID, diff.Nodes[i].NewNodeID)
		aj := firstNonEmptyDiffKey(diff.Nodes[j].OldNodeID, diff.Nodes[j].NewNodeID)
		if ai != aj {
			return ai < aj
		}
		return diff.Nodes[i].NewNodeID < diff.Nodes[j].NewNodeID
	})

	return diff
}

func diffStatusRank(s DiffStatus) int {
	switch s {
	case DiffMigrated:
		return 0
	case DiffChanged:
		return 1
	case DiffRemoved:
		return 2
	case DiffAdded:
		return 3
	case DiffUnchanged:
		return 4
	default:
		return 5
	}
}

func firstNonEmptyDiffKey(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
