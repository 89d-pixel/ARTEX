package callgraph

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// InheritanceBucket classifies how an analysis artifact from an older version
// transfers to a newer version of the same target.
type InheritanceBucket string

const (
	BucketReusable     InheritanceBucket = "reusable"
	BucketNeedsConfirm InheritanceBucket = "needs_confirm"
	BucketInvalidated  InheritanceBucket = "invalidated"
	BucketNewFindings  InheritanceBucket = "new_findings"
)

// InheritanceEntryInput is a lightweight representation of a research entry
// from the source target used to evaluate cross-version research inheritance
// without coupling callgraph to persistence records.
type InheritanceEntryInput struct {
	ID           string   `json:"id"`
	LineID       string   `json:"line_id,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Title        string   `json:"title"`
	Body         string   `json:"body,omitempty"`
	Source       string   `json:"source,omitempty"`
	LedgerStatus string   `json:"ledger_status,omitempty"`
	NodeIDs      []string `json:"node_ids,omitempty"`
}

// InheritanceItem represents one evaluable research artifact (research entry,
// semantic node name, struct binding, or newly discovered node) in a version
// inheritance report.
type InheritanceItem struct {
	ID                string            `json:"id"`
	ItemType          string            `json:"item_type"` // "research_entry" | "semantic_name" | "struct_binding" | "new_node"
	Bucket            InheritanceBucket `json:"bucket"`
	Title             string            `json:"title"`
	Summary           string            `json:"summary,omitempty"`
	SourceTargetID    string            `json:"source_target_id,omitempty"`
	TargetTargetID    string            `json:"target_target_id,omitempty"`
	SourceNodeID      string            `json:"source_node_id,omitempty"`
	TargetNodeID      string            `json:"target_node_id,omitempty"`
	SourceEntryID     string            `json:"source_entry_id,omitempty"`
	StructID          string            `json:"struct_id,omitempty"`
	SemanticName      string            `json:"semantic_name,omitempty"`
	MatchScore        float64           `json:"match_score,omitempty"`
	MatchReasons      []string          `json:"match_reasons,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	Confidence        float64           `json:"confidence,omitempty"`
	OldStatus         string            `json:"old_status,omitempty"`
	RecommendedStatus string            `json:"recommended_status,omitempty"`
}

// InheritanceSummary aggregates counts per bucket across an InheritanceReport.
type InheritanceSummary struct {
	Reusable       int `json:"reusable"`
	NeedsConfirm   int `json:"needs_confirm"`
	Invalidated    int `json:"invalidated"`
	NewFindings    int `json:"new_findings"`
	TotalEvaluated int `json:"total_evaluated"`
}

// InheritanceReport categorizes every semantic rename, research entry, struct
// binding, and newly added function between two versions of a target.
type InheritanceReport struct {
	ProjectID    string             `json:"project_id,omitempty"`
	FromTargetID string             `json:"from_target_id"`
	ToTargetID   string             `json:"to_target_id"`
	GeneratedAt  time.Time          `json:"generated_at"`
	Summary      InheritanceSummary `json:"summary"`
	Reusable     []InheritanceItem  `json:"reusable"`
	NeedsConfirm []InheritanceItem  `json:"needs_confirm"`
	Invalidated  []InheritanceItem  `json:"invalidated"`
	NewFindings  []InheritanceItem  `json:"new_findings"`
	DiffSummary  GraphDiffSummary   `json:"diff_summary"`
}

// ComputeVersionInheritance categorizes every semantic node rename, research
// entry, struct binding, and newly discovered target node into four buckets:
// reusable, needs_confirm, invalidated, and new_findings.
func ComputeVersionInheritance(
	fromGraph, toGraph *Graph,
	diff *GraphDiff,
	fromEntries []InheritanceEntryInput,
	fromStructs []StructDef,
) *InheritanceReport {
	if diff == nil {
		diff = DiffGraphs(fromGraph, toGraph)
	}

	fromTargetID := diff.FromTargetID
	if fromTargetID == "" && fromGraph != nil {
		fromTargetID = fromGraph.TargetID()
	}
	toTargetID := diff.ToTargetID
	if toTargetID == "" && toGraph != nil {
		toTargetID = toGraph.TargetID()
	}

	report := &InheritanceReport{
		FromTargetID: fromTargetID,
		ToTargetID:   toTargetID,
		GeneratedAt:  time.Now().UTC(),
		Reusable:     []InheritanceItem{},
		NeedsConfirm: []InheritanceItem{},
		Invalidated:  []InheritanceItem{},
		NewFindings:  []InheritanceItem{},
		DiffSummary:  diff.Summary,
	}

	diffByOldID := make(map[string]DiffNode, len(diff.Nodes))
	var addedNodes []DiffNode
	for _, dn := range diff.Nodes {
		if dn.OldNodeID != "" {
			diffByOldID[dn.OldNodeID] = dn
		}
		if dn.Status == DiffAdded {
			addedNodes = append(addedNodes, dn)
		}
	}

	fromNodes := []Node{}
	fromNodeIDs := []string{}
	if fromGraph != nil {
		fromNodes = fromGraph.Nodes()
		fromNodeIDs = make([]string, 0, len(fromNodes))
		for _, n := range fromNodes {
			fromNodeIDs = append(fromNodeIDs, n.ID)
		}
	}

	addItem := func(item InheritanceItem) {
		switch item.Bucket {
		case BucketReusable:
			report.Reusable = append(report.Reusable, item)
		case BucketNeedsConfirm:
			report.NeedsConfirm = append(report.NeedsConfirm, item)
		case BucketInvalidated:
			report.Invalidated = append(report.Invalidated, item)
		case BucketNewFindings:
			report.NewFindings = append(report.NewFindings, item)
		}
	}

	// 1. Evaluate semantic node names from fromGraph.
	for _, n := range fromNodes {
		sem := strings.TrimSpace(metaString(n.Meta, "semantic_name"))
		if sem == "" {
			continue
		}
		dn, ok := diffByOldID[n.ID]
		oldStatus := "unreviewed"
		if metaBool(n.Meta, "reviewed") || (ok && dn.OldReviewed) {
			oldStatus = "reviewed"
		}

		item := InheritanceItem{
			ID:             "sem:" + n.ID,
			ItemType:       "semantic_name",
			Title:          sem,
			Summary:        fmt.Sprintf("Semantic name %q on %s", sem, firstNonEmptyDiffKey(n.Name, n.ID)),
			SourceTargetID: fromTargetID,
			TargetTargetID: toTargetID,
			SourceNodeID:   n.ID,
			SemanticName:   sem,
			OldStatus:      oldStatus,
		}

		if !ok || dn.Status == DiffRemoved {
			item.Bucket = BucketInvalidated
			item.Confidence = 0.0
			item.Reason = "source function removed in target version"
			item.RecommendedStatus = "stale"
			addItem(item)
			continue
		}

		item.TargetNodeID = dn.NewNodeID
		item.MatchScore = dn.MatchScore
		item.MatchReasons = append([]string(nil), dn.MatchReasons...)

		switch dn.Status {
		case DiffUnchanged:
			item.Bucket = BucketReusable
			item.Confidence = 1.0
			item.Reason = "function unchanged across versions"
			if oldStatus == "reviewed" {
				item.RecommendedStatus = "reviewed"
			} else {
				item.RecommendedStatus = "inherited"
			}
		case DiffMigrated:
			item.Confidence = dn.MatchScore
			if !dn.NeedsReview && dn.MatchScore >= structuralMatchHighConfidence {
				item.Bucket = BucketReusable
				item.Reason = fmt.Sprintf("high-confidence structural match (%.2f: %s)", dn.MatchScore, strings.Join(dn.MatchReasons, ", "))
				item.RecommendedStatus = "inherited"
			} else {
				item.Bucket = BucketNeedsConfirm
				item.Reason = fmt.Sprintf("moderate-confidence structural match (%.2f: %s) requires analyst review", dn.MatchScore, strings.Join(dn.MatchReasons, ", "))
				item.RecommendedStatus = "needs_review"
			}
		case DiffChanged:
			item.Bucket = BucketNeedsConfirm
			item.Confidence = 0.78
			item.Reason = fmt.Sprintf("function body/metadata changed (%s); confirm semantic name still holds", strings.Join(dn.Changes, ", "))
			item.RecommendedStatus = "needs_review"
		default:
			item.Bucket = BucketInvalidated
			item.Confidence = 0.0
			item.Reason = "source function missing in target version"
			item.RecommendedStatus = "stale"
		}
		addItem(item)
	}

	// 2. Evaluate research entries from fromEntries.
	for _, e := range fromEntries {
		linked := collectEntryNodeRefs(e, fromNodeIDs)
		oldStatus := strings.ToLower(strings.TrimSpace(e.LedgerStatus))
		if oldStatus == "" {
			if strings.EqualFold(strings.TrimSpace(e.Kind), "conflict") {
				oldStatus = "conflicted"
			} else if strings.TrimSpace(e.Source) != "" {
				oldStatus = "evidenced"
			} else {
				oldStatus = "draft"
			}
		}

		item := InheritanceItem{
			ID:             "entry:" + e.ID,
			ItemType:       "research_entry",
			Title:          firstNonEmptyDiffKey(strings.TrimSpace(e.Title), e.ID),
			Summary:        truncateInheritanceText(e.Body, 180),
			SourceTargetID: fromTargetID,
			TargetTargetID: toTargetID,
			SourceEntryID:  e.ID,
			OldStatus:      oldStatus,
		}

		var (
			bucket     InheritanceBucket
			primaryOld string
			primaryNew string
			score      float64
			reasons    []string
			reason     string
		)
		if len(linked) == 0 {
			bucket = BucketNeedsConfirm
			score = 0.60
			reason = "research entry has no bound callgraph node; confirm applicability to target version"
		} else {
			bucket, primaryOld, primaryNew, score, reasons, reason = evaluateLinkedNodeRefs(linked, diffByOldID)
		}

		item.SourceNodeID = primaryOld
		item.TargetNodeID = primaryNew
		item.MatchScore = score
		item.MatchReasons = reasons

		// P1-04: Enforce source entry trustworthiness.
		// A source entry marked stale, conflicted, or draft MUST NEVER enter
		// BucketReusable or be silently promoted to "evidenced".
		switch oldStatus {
		case "stale":
			item.Bucket = BucketInvalidated
			item.Confidence = 0.0
			item.RecommendedStatus = "stale"
			item.Reason = fmt.Sprintf("source entry is stale and cannot be reused (%s)", reason)
		case "conflicted":
			item.Bucket = BucketInvalidated
			item.Confidence = math.Min(score, 0.35)
			item.RecommendedStatus = "conflicted"
			item.Reason = fmt.Sprintf("source entry is conflicted and cannot be promoted (%s)", reason)
		case "draft":
			if bucket == BucketInvalidated {
				item.Bucket = BucketInvalidated
				item.Confidence = 0.0
				item.RecommendedStatus = "stale"
				item.Reason = reason
			} else {
				item.Bucket = BucketNeedsConfirm
				item.Confidence = math.Min(score, 0.70)
				item.RecommendedStatus = "draft"
				item.Reason = fmt.Sprintf("source entry is unverified draft; capped at needs_confirm/draft (%s)", reason)
			}
		default:
			// Source entry is trusted (reviewed or evidenced).
			item.Bucket = bucket
			item.Confidence = score
			item.Reason = reason
			switch bucket {
			case BucketReusable:
				item.RecommendedStatus = "evidenced"
			case BucketNeedsConfirm:
				item.RecommendedStatus = "draft"
			case BucketInvalidated:
				item.RecommendedStatus = "stale"
			}
		}
		addItem(item)
	}

	// 3. Evaluate struct bindings from fromStructs.
	for _, st := range fromStructs {
		refSet := make(map[string]struct{})
		for _, f := range st.Fields {
			for _, ref := range f.NodeRefs {
				if norm := NormalizeNodeID(ref); norm != "" {
					refSet[norm] = struct{}{}
				}
			}
		}
		refs := sortedSetKeys(refSet)

		item := InheritanceItem{
			ID:             "struct:" + st.ID,
			ItemType:       "struct_binding",
			Title:          firstNonEmptyDiffKey(strings.TrimSpace(st.Name), st.ID),
			Summary:        fmt.Sprintf("%d field(s) %s", len(st.Fields), strings.TrimSpace(st.ProtocolHint)),
			SourceTargetID: fromTargetID,
			TargetTargetID: toTargetID,
			StructID:       st.ID,
			OldStatus:      "defined",
		}

		if len(refs) == 0 {
			item.Bucket = BucketNeedsConfirm
			item.Confidence = 0.65
			item.Reason = "struct has no bound callgraph nodes; verify field offsets in target version"
			item.RecommendedStatus = "needs_review"
			addItem(item)
			continue
		}

		bucket, primaryOld, primaryNew, score, reasons, reason := evaluateLinkedNodeRefs(refs, diffByOldID)
		item.Bucket = bucket
		item.SourceNodeID = primaryOld
		item.TargetNodeID = primaryNew
		item.MatchScore = score
		item.MatchReasons = reasons
		item.Confidence = score
		item.Reason = reason
		switch bucket {
		case BucketReusable:
			item.RecommendedStatus = "verified"
		case BucketNeedsConfirm:
			item.RecommendedStatus = "needs_review"
		case BucketInvalidated:
			item.RecommendedStatus = "stale"
		}
		addItem(item)
	}

	// 4. Surface newly added target functions/sinks/bridges as new_findings.
	for _, dn := range addedNodes {
		if dn.NewNode == nil {
			continue
		}
		n := *dn.NewNode
		if metaBool(n.Meta, "is_container") {
			continue
		}
		layer := InferLayer(n)
		title := firstNonEmptyDiffKey(metaString(n.Meta, "semantic_name"), firstNonEmptyDiffKey(n.Name, n.ID))
		reason := fmt.Sprintf("new %s node added in target version", layer)
		if beh := metaString(n.Meta, "behavior"); beh != "" {
			reason = fmt.Sprintf("new %s node (%s) added in target version", layer, beh)
		}
		addItem(InheritanceItem{
			ID:                "new:" + n.ID,
			ItemType:          "new_node",
			Bucket:            BucketNewFindings,
			Title:             title,
			Summary:           firstNonEmptyDiffKey(metaString(n.Meta, "summary"), n.Pkg),
			SourceTargetID:    fromTargetID,
			TargetTargetID:    toTargetID,
			TargetNodeID:      n.ID,
			Reason:            reason,
			Confidence:        1.0,
			RecommendedStatus: "draft",
		})
	}

	sortInheritanceItems(report.Reusable)
	sortInheritanceItems(report.NeedsConfirm)
	sortInheritanceItems(report.Invalidated)
	sortInheritanceItems(report.NewFindings)

	report.Summary = InheritanceSummary{
		Reusable:     len(report.Reusable),
		NeedsConfirm: len(report.NeedsConfirm),
		Invalidated:  len(report.Invalidated),
		NewFindings:  len(report.NewFindings),
		TotalEvaluated: len(report.Reusable) +
			len(report.NeedsConfirm) +
			len(report.Invalidated) +
			len(report.NewFindings),
	}
	return report
}

func collectEntryNodeRefs(e InheritanceEntryInput, knownNodeIDs []string) []string {
	seen := make(map[string]struct{})
	for _, nid := range e.NodeIDs {
		if norm := NormalizeNodeID(nid); norm != "" {
			seen[norm] = struct{}{}
		}
	}
	haystack := strings.Join([]string{e.Source, e.Title, e.Body}, " ")
	if haystack != "" {
		for _, nid := range knownNodeIDs {
			if nid != "" && strings.Contains(haystack, nid) {
				seen[nid] = struct{}{}
			}
		}
	}
	return sortedSetKeys(seen)
}

func evaluateLinkedNodeRefs(
	refs []string,
	diffByOldID map[string]DiffNode,
) (bucket InheritanceBucket, primaryOld, primaryNew string, score float64, reasons []string, reason string) {
	bucket = BucketReusable
	minScore := 1.0
	reasonSet := make(map[string]struct{})
	var notes []string

	for _, ref := range refs {
		dn, ok := diffByOldID[ref]
		if !ok || dn.Status == DiffRemoved {
			bucket = BucketInvalidated
			if primaryOld == "" {
				primaryOld = ref
			}
			minScore = 0.0
			notes = append(notes, fmt.Sprintf("referenced node %s removed", ref))
			continue
		}
		if primaryOld == "" {
			primaryOld = dn.OldNodeID
			primaryNew = dn.NewNodeID
		}
		for _, r := range dn.MatchReasons {
			reasonSet[r] = struct{}{}
		}
		switch dn.Status {
		case DiffUnchanged:
			// keeps reusable
		case DiffMigrated:
			if dn.MatchScore < minScore {
				minScore = dn.MatchScore
			}
			if dn.NeedsReview || dn.MatchScore < structuralMatchHighConfidence {
				if bucket == BucketReusable {
					bucket = BucketNeedsConfirm
				}
				notes = append(notes, fmt.Sprintf("node %s structurally migrated to %s (%.2f, needs review)", dn.OldNodeID, dn.NewNodeID, dn.MatchScore))
			} else {
				notes = append(notes, fmt.Sprintf("node %s migrated to %s (%.2f)", dn.OldNodeID, dn.NewNodeID, dn.MatchScore))
			}
		case DiffChanged:
			if bucket == BucketReusable {
				bucket = BucketNeedsConfirm
			}
			if 0.78 < minScore {
				minScore = 0.78
			}
			notes = append(notes, fmt.Sprintf("node %s changed (%s)", dn.OldNodeID, strings.Join(dn.Changes, ", ")))
		}
	}

	reasons = sortedSetKeys(reasonSet)
	score = math.Round(minScore*1000) / 1000
	if len(notes) == 0 {
		reason = "all referenced nodes unchanged in target version"
	} else {
		reason = strings.Join(notes, "; ")
	}
	return bucket, primaryOld, primaryNew, score, reasons, reason
}

func sortInheritanceItems(items []InheritanceItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].ItemType != items[j].ItemType {
			return items[i].ItemType < items[j].ItemType
		}
		if items[i].Confidence != items[j].Confidence {
			return items[i].Confidence > items[j].Confidence
		}
		return items[i].ID < items[j].ID
	})
}

func truncateInheritanceText(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}
