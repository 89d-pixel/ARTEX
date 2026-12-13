package callgraph

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"sort"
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
	evs := metaStrings(n.Meta, "static_evidence")
	sort.Strings(evs)
	writePart("static_evidence", strings.Join(evs, "|"))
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
