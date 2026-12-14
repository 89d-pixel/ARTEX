package server

// RevLab call-graph API: semantic call-graph view, AI/IDE write-back (upsert),
// pure-Go static skeleton extraction, path queries and Markdown export.
//
// Both the HTTP handlers here and the native agent tools in revlab_tools.go go
// through the same revlab* core functions, so a graph written by a Kimi/Claude
// task is byte-for-byte what the web UI renders.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabMaxUpsertNodes = 5000
	revlabMaxUpsertEdges = 10000
	revlabMaxUpsertFlows = 100
	// 5000 nodes with pseudocode can legitimately reach tens of MiB.
	revlabMaxUpsertBodyBytes = 48 << 20

	revlabFlowEntityKind = revlabstore.FlowEntityKind

	revlabMaxNodeIDLen     = callgraph.MaxHitIDLen
	revlabMaxShortText     = 512
	revlabMaxSummaryText   = 8 << 10
	revlabMaxCodeText      = 256 << 10 // pseudocode / decompiler output
	revlabMaxFreeformBytes = 64 << 10  // static_evidence / trace_samples / evidence_links (JSON)
	revlabMaxTags          = 64
	revlabMaxFlowSteps     = 512
	revlabMaxFlowNodeIDs   = 2048

	revlabDefaultPathDepth = 12
	revlabMaxPathDepth     = 20
	revlabDefaultPathLimit = 8
	revlabMaxPathLimit     = 32
)

// revlabFlowIDPattern keeps flow IDs usable inside entity primary keys and URLs.
var revlabFlowIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// revlabCustomSlugRe validates custom edge kinds and research entry kinds.
var revlabCustomSlugRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// revlabNodeMetaKeys are the semantic fields stored in Node.Meta and surfaced
// as top-level keys of every node in the call-graph response.
var revlabNodeMetaKeys = []string{
	"semantic_name", "summary", "process_zone",
	"tags", "pseudocode", "decompiler", "trace_samples", "evidence_links",
	"class_name", "module_name", "label",
	"raw_layer", "provenance_kind", "evidence_ref", "source",
}

// revlabGraphLocks serializes load→merge→save per target inside this process.
// The store merges additively so concurrent writers never lose rows, but a
// replace=true reset racing a merge would otherwise resurrect half a graph.
var revlabGraphLocks sync.Map // targetID -> *sync.Mutex

func revlabLockGraph(targetID string) func() {
	v, _ := revlabGraphLocks.LoadOrStore(targetID, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// revlabAPIError carries an HTTP status so agent tools and handlers share
// one error path.
type revlabAPIError struct {
	status int
	msg    string
}

func (e *revlabAPIError) Error() string { return e.msg }

func revlabErrf(status int, format string, args ...any) error {
	return &revlabAPIError{status: status, msg: fmt.Sprintf(format, args...)}
}

func writeRevlabAPIErr(w http.ResponseWriter, err error) {
	var apiErr *revlabAPIError
	if errors.As(err, &apiErr) {
		writeErr(w, apiErr.status, apiErr.msg)
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

// revlabResolveTaskContext returns the authoritative (taskID, intentID) for a
// RevLab operation. Server-attached agent.RunInfo always wins during an active
// task run; outside an active task it falls back to explicitTaskID, then
// target.TaskID.
func revlabResolveTaskContext(ctx context.Context, explicitTaskID int64, target *revlabstore.TargetRecord) (taskID int64, intentID int64) {
	if ctx != nil {
		if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
			return ri.TaskID, ri.IntentID
		}
		if info, ok := agent.SandboxRunInfoFromContext(ctx); ok {
			if parsed, err := strconv.ParseInt(strings.TrimSpace(info.TaskID), 10, 64); err == nil && parsed > 0 {
				return parsed, 0
			}
		}
	}
	if explicitTaskID > 0 {
		return explicitTaskID, 0
	}
	if target != nil && target.TaskID > 0 {
		return target.TaskID, 0
	}
	return 0, 0
}

// revlabSubgraphFilterFromQuery parses optional task_id, intent_id,
// protection_category (comma-separated), and context_hops (0|1) query params.
func revlabSubgraphFilterFromQuery(r *http.Request) (callgraph.SubgraphFilter, bool, error) {
	q := r.URL.Query()
	var sf callgraph.SubgraphFilter
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return sf, false, revlabErrf(http.StatusBadRequest, "invalid task_id %q: want non-negative integer", raw)
		}
		sf.TaskID = v
	}
	if raw := strings.TrimSpace(q.Get("intent_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return sf, false, revlabErrf(http.StatusBadRequest, "invalid intent_id %q: want non-negative integer", raw)
		}
		sf.IntentID = v
	}
	if raw := strings.TrimSpace(q.Get("protection_category")); raw != "" {
		seen := make(map[string]bool)
		for _, part := range strings.Split(raw, ",") {
			cat := strings.ToLower(strings.TrimSpace(part))
			if cat != "" && !seen[cat] {
				seen[cat] = true
				sf.ProtectionCategories = append(sf.ProtectionCategories, cat)
			}
		}
	}
	if raw := strings.TrimSpace(q.Get("context_hops")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || (v != 0 && v != 1) {
			return sf, false, revlabErrf(http.StatusBadRequest, "invalid context_hops %q: want 0 or 1", raw)
		}
		sf.IncludeContextHops = v
	}
	if raw := strings.TrimSpace(q.Get("hide_noise")); raw != "" {
		sf.HideNoise = strings.EqualFold(raw, "true") || raw == "1"
	}
	active := sf.TaskID > 0 || sf.IntentID > 0 || len(sf.ProtectionCategories) > 0 || sf.HideNoise
	return sf, active, nil
}

// revlabPathTargetID accepts both the new /callgraph/{targetId} routes and the
// legacy /targets/{id}/callgraph route.
func revlabPathTargetID(r *http.Request) string {
	if v := r.PathValue("targetId"); v != "" {
		return v
	}
	return r.PathValue("id")
}

// ---------- Target lookup ----------

// revlabSQLDB returns the Postgres handle the RevLab store was opened on, or
// nil in in-memory mode (tests, no database configured).
func (s *Server) revlabSQLDB() *sql.DB {
	if s.m == nil || s.m.pg == nil || s.m.pg.DB == nil {
		return nil
	}
	return s.m.pg.DB
}

// revlabFindTarget resolves one target by ID, whichever task it is bound to.
// taskHint is kept for the agent tools' signature; the store no longer needs it.
func (s *Server) revlabFindTarget(ctx context.Context, targetID string, _ int64) (revlabstore.TargetRecord, error) {
	st, err := s.revlabStore()
	if err != nil {
		return revlabstore.TargetRecord{}, err
	}
	if err := revlabValidateTargetID(targetID); err != nil {
		return revlabstore.TargetRecord{}, revlabErrf(http.StatusBadRequest, "%s", err.Error())
	}
	t, ok, err := st.GetTargetByID(ctx, targetID)
	if err != nil {
		return revlabstore.TargetRecord{}, err
	}
	if !ok {
		return revlabstore.TargetRecord{}, revlabErrf(http.StatusNotFound, "target %q not found; upload or pull the sample first", targetID)
	}
	return t, nil
}

// revlabTargetSamplePath maps a target's stored rel_path to an absolute file
// under the sample directory, refusing anything that escapes it (absolute
// paths, "..", or a symlink pointing outside).
func (svc *revlabService) revlabTargetSamplePath(t revlabstore.TargetRecord) (string, error) {
	rel := strings.TrimSpace(t.RelPath)
	if rel == "" {
		return "", revlabErrf(http.StatusNotFound, "target %q has no stored sample file (rel_path is empty)", t.ID)
	}
	if strings.ContainsRune(rel, 0) || filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", revlabErrf(http.StatusBadRequest, "target %q rel_path %q is not a relative sample path", t.ID, rel)
	}
	base, _ := svc.sampleBaseDir(t.TaskID)
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	abs := filepath.Join(baseAbs, filepath.FromSlash(rel))
	if !revlabPathWithin(baseAbs, abs) {
		return "", revlabErrf(http.StatusBadRequest, "target %q rel_path %q escapes the sample directory", t.ID, rel)
	}
	info, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		return "", revlabErrf(http.StatusNotFound, "sample file for target %q is missing on disk (%s)", t.ID, rel)
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		realBase, err := filepath.EvalSymlinks(baseAbs)
		if err != nil {
			return "", err
		}
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil || !revlabPathWithin(realBase, realPath) {
			return "", revlabErrf(http.StatusBadRequest, "sample for target %q is a symlink leaving the sample directory", t.ID)
		}
		if info, err = os.Stat(realPath); err != nil {
			return "", err
		}
		abs = realPath
	}
	if !info.Mode().IsRegular() {
		return "", revlabErrf(http.StatusBadRequest, "sample for target %q is not a regular file", t.ID)
	}
	return abs, nil
}

func revlabPathWithin(base, p string) bool {
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ---------- Flows ----------

func revlabFlowEntityID(targetID, flowID string) string {
	return "ff:" + targetID + ":" + flowID
}

func (s *Server) revlabLoadFlows(ctx context.Context, targetID string) ([]callgraph.FeatureFlow, error) {
	st, err := s.revlabStore()
	if err != nil {
		return nil, err
	}
	ents, err := st.ListEntities(ctx, targetID, revlabFlowEntityKind)
	if err != nil {
		return nil, err
	}
	flows := make([]callgraph.FeatureFlow, 0, len(ents))
	for _, e := range ents {
		raw, err := json.Marshal(e.Attrs)
		if err != nil {
			continue
		}
		var f callgraph.FeatureFlow
		if err := json.Unmarshal(raw, &f); err != nil || f.ID == "" {
			// A corrupt row must not take the whole graph view down.
			continue
		}
		flows = append(flows, f)
	}
	sort.SliceStable(flows, func(i, j int) bool { return flows[i].ID < flows[j].ID })
	return flows, nil
}

func (s *Server) revlabSaveFlows(ctx context.Context, targetID string, flows []callgraph.FeatureFlow) (int, error) {
	st, err := s.revlabStore()
	if err != nil {
		return 0, err
	}
	if len(flows) == 0 {
		return 0, nil
	}
	ents := make([]revlabstore.EntityRecord, 0, len(flows))
	for _, f := range flows {
		raw, err := json.Marshal(f)
		if err != nil {
			return 0, fmt.Errorf("marshal flow %q: %w", f.ID, err)
		}
		var attrs map[string]any
		if err := json.Unmarshal(raw, &attrs); err != nil {
			return 0, fmt.Errorf("encode flow %q: %w", f.ID, err)
		}
		name := f.Title
		if name == "" {
			name = f.ID
		}
		ents = append(ents, revlabstore.EntityRecord{
			ID:       revlabFlowEntityID(targetID, f.ID),
			TargetID: targetID,
			Kind:     revlabFlowEntityKind,
			Name:     name,
			Attrs:    attrs,
		})
	}
	if err := st.UpsertEntities(ctx, ents); err != nil {
		return 0, err
	}
	return len(ents), nil
}

// sanitizeRevlabFlow cleans one client/AI-provided flow; a missing ID is
// generated so the flow stays addressable by /report?flow_id=.
func sanitizeRevlabFlow(f callgraph.FeatureFlow, idx int) (callgraph.FeatureFlow, error) {
	f.ID = strings.TrimSpace(revlabCleanText(f.ID, 128))
	if f.ID == "" {
		f.ID = "flow-" + randomHex(4)
	}
	if !revlabFlowIDPattern.MatchString(f.ID) || strings.Contains(f.ID, "..") {
		return f, revlabErrf(http.StatusBadRequest, "flows[%d].id %q: want 1-128 chars of [A-Za-z0-9._:-]", idx, f.ID)
	}
	f.Title = revlabCleanText(f.Title, revlabMaxShortText)
	f.Summary = revlabCleanText(f.Summary, revlabMaxSummaryText)
	f.Category = revlabCleanText(f.Category, 128)
	f.EntryNodeID = callgraph.NormalizeNodeID(revlabCleanText(f.EntryNodeID, revlabMaxNodeIDLen))
	f.SinkNodeIDs = revlabCleanIDList(f.SinkNodeIDs, revlabMaxFlowNodeIDs)
	f.NodeIDs = revlabCleanIDList(f.NodeIDs, revlabMaxFlowNodeIDs)
	if len(f.Steps) > revlabMaxFlowSteps {
		return f, revlabErrf(http.StatusRequestEntityTooLarge, "flows[%d] has %d steps, max %d", idx, len(f.Steps), revlabMaxFlowSteps)
	}
	for i, step := range f.Steps {
		f.Steps[i] = revlabCleanText(step, revlabMaxSummaryText)
	}
	return f, nil
}

func revlabCleanIDList(in []string, maxItems int) []string {
	if len(in) == 0 {
		return in
	}
	out := make([]string, 0, min(len(in), maxItems))
	for _, id := range in {
		id = callgraph.NormalizeNodeID(revlabCleanText(id, revlabMaxNodeIDLen))
		if id == "" {
			continue
		}
		out = append(out, id)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

// revlabCleanAny strips NULs from every string in a decoded JSON value and
// bounds nesting so an AI cannot store a pathological document.
func revlabCleanAny(v any, depth int) any {
	if depth > 8 {
		return nil
	}
	switch t := v.(type) {
	case string:
		return revlabCleanText(t, revlabMaxSummaryText)
	case []any:
		out := make([]any, 0, min(len(t), 256))
		for i, x := range t {
			if i >= 256 {
				break
			}
			out = append(out, revlabCleanAny(x, depth+1))
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if len(out) >= 128 {
				break
			}
			out[revlabCleanText(k, 128)] = revlabCleanAny(x, depth+1)
		}
		return out
	default:
		return v
	}
}

// ---------- Upsert payload ----------

// revlabUpsertNode is the frontend node shape (web/src/components/revlab);
// it maps onto callgraph.Node with semantic fields kept in Meta.
type revlabUpsertNode struct {
	ID             string          `json:"id"`
	Label          string          `json:"label"`
	SemanticName   string          `json:"semantic_name"`
	Summary        string          `json:"summary"`
	Symbol         string          `json:"symbol"`
	Name           string          `json:"name"` // callgraph.Node spelling
	PackageName    string          `json:"package_name"`
	Pkg            string          `json:"pkg"`
	ClassName      string          `json:"class_name"`
	ModuleName     string          `json:"module_name"`
	Address        string          `json:"address"`
	Addr           string          `json:"addr"`
	Language       string          `json:"language"`
	Lang           string          `json:"lang"`
	Layer          string          `json:"layer"`
	Behavior       string          `json:"behavior"`
	ProcessZone    string          `json:"process_zone"`
	IsEntry        *bool           `json:"is_entry"`
	IsJNIBridge    *bool           `json:"is_jni_bridge"`
	IsObfuscated   *bool           `json:"is_obfuscated"`
	IsSink         *bool           `json:"is_sink"`
	Pseudocode     string          `json:"pseudocode"`
	Decompiler     string          `json:"decompiler"`
	StaticEvidence json.RawMessage `json:"static_evidence"`
	Tags           []string        `json:"tags"`
	TraceSamples   json.RawMessage `json:"trace_samples"`
	EvidenceLinks  json.RawMessage `json:"evidence_links"`
	HitCount       int64           `json:"hit_count"`
	ProvenanceKind string          `json:"provenance_kind,omitempty"` // tool_observed | ai_inferred | human_reviewed
	EvidenceRef    string          `json:"evidence_ref,omitempty"`
	Source         string          `json:"source,omitempty"`
	Origin         string          `json:"origin,omitempty"`
}

type revlabUpsertEdge struct {
	Source         string `json:"source"`
	SrcID          string `json:"src_id"`
	Target         string `json:"target"`
	DstID          string `json:"dst_id"`
	Kind           string `json:"kind"`
	Label          string `json:"label"`
	HitCount       int64  `json:"hit_count"`
	SampleArgs     string `json:"sample_args"`
	ProvenanceKind string `json:"provenance_kind,omitempty"`
	EvidenceRef    string `json:"evidence_ref,omitempty"`
	EdgeSource     string `json:"edge_source,omitempty"`
}

type revlabUpsertRequest struct {
	TaskID  revlabFlexInt64         `json:"task_id,omitempty"`
	Nodes   []revlabUpsertNode      `json:"nodes"`
	Edges   []revlabUpsertEdge      `json:"edges"`
	Flows   []callgraph.FeatureFlow `json:"flows"`
	Replace bool                    `json:"replace"`

	// fromAITool is set exclusively by the server's AI tool wrapper
	// (revlab_callgraph_upsert) and cannot be spoofed via JSON.
	fromAITool bool
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func revlabCleanID(raw, field string, idx int) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", revlabErrf(http.StatusBadRequest, "%s[%d]: id is required", field, idx)
	}
	if len(id) > revlabMaxNodeIDLen || strings.ContainsRune(id, 0) {
		return "", revlabErrf(http.StatusBadRequest, "%s[%d]: id must be at most %d bytes without NUL", field, idx, revlabMaxNodeIDLen)
	}
	return callgraph.NormalizeNodeID(revlabCleanText(id, revlabMaxNodeIDLen)), nil
}

func revlabRawJSONField(raw json.RawMessage, field string, idx int) (any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if len(raw) > revlabMaxFreeformBytes {
		return nil, revlabErrf(http.StatusRequestEntityTooLarge, "nodes[%d].%s is %d bytes, max %d", idx, field, len(raw), revlabMaxFreeformBytes)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, revlabErrf(http.StatusBadRequest, "nodes[%d].%s: %v", idx, field, err)
	}
	return revlabCleanAny(v, 0), nil
}

func revlabNormalizeStringList(raw any) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	switch v := raw.(type) {
	case string:
		add(v)
	case []string:
		for _, s := range v {
			add(s)
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	}
	return out
}

func revlabNormalizeLayer(raw string) (canonical string, inferredBehavior string) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		return "", ""
	case "entry", "ui", "activity", "launcher", "component", "exported":
		return "entry", ""
	case "app", "business", "logic", "service", "viewmodel", "domain", "java", "kotlin", "dart", "js":
		return "app", ""
	case "bridge", "jni", "ipc", "binder", "ffi", "interop":
		return "bridge", ""
	case "native", "so", "elf", "c", "cpp", "asm", "macho", "pe":
		return "native", ""
	case "sink", "system", "kernel", "driver":
		return "sink", ""
	case "crypto", "network", "storage", "file_io", "anti_analysis", "anti_debug", "root_detect", "kernel_driver", "process", "device":
		return "sink", v
	}
	if layer, ok := callgraph.ParseNodeLayer(v); ok {
		return string(layer), ""
	}
	return "app", ""
}

func revlabNodeLayerBehavior(n callgraph.Node) (string, string) {
	layer, inferred := revlabNormalizeLayer(revlabMetaString(n.Meta, "layer"))
	if layer == "" {
		layer = string(callgraph.InferLayer(n))
	}
	return layer, firstNonEmpty(strings.TrimSpace(revlabMetaString(n.Meta, "behavior")), inferred)
}

func (in revlabUpsertNode) toNode(idx int, fromAITool bool) (callgraph.Node, error) {
	id, err := revlabCleanID(in.ID, "nodes", idx)
	if err != nil {
		return callgraph.Node{}, err
	}
	n := callgraph.Node{
		ID:       id,
		Name:     callgraph.NormalizeJNIDescriptor(revlabCleanText(firstNonEmpty(in.Symbol, in.Name, in.Label), revlabMaxShortText)),
		Lang:     callgraph.MethodLang(revlabCleanText(strings.ToLower(strings.TrimSpace(firstNonEmpty(in.Language, in.Lang))), 32)),
		Pkg:      revlabCleanText(firstNonEmpty(in.PackageName, in.Pkg), revlabMaxShortText),
		Addr:     revlabCleanText(firstNonEmpty(in.Address, in.Addr), 64),
		HitCount: max(0, min(in.HitCount, callgraph.MaxHitCount)),
		Meta:     map[string]any{},
	}
	setStr := func(key, val string, maxBytes int) {
		if v := strings.TrimSpace(revlabCleanText(val, maxBytes)); v != "" {
			n.Meta[key] = v
		}
	}
	setStr("semantic_name", in.SemanticName, revlabMaxShortText)
	setStr("summary", in.Summary, revlabMaxSummaryText)
	setStr("class_name", in.ClassName, revlabMaxShortText)
	setStr("module_name", in.ModuleName, revlabMaxShortText)
	setStr("layer", in.Layer, 64)
	setStr("behavior", in.Behavior, 128)
	setStr("process_zone", in.ProcessZone, 128)
	setStr("pseudocode", in.Pseudocode, revlabMaxCodeText)
	setStr("decompiler", in.Decompiler, 64)
	setStr("evidence_ref", in.EvidenceRef, revlabMaxShortText)
	setStr("origin", strings.ToLower(strings.TrimSpace(in.Origin)), 64)
	if fromAITool {
		// P1-10: AI tool upserts are strictly AI-inferred; an LLM cannot forge
		// StaticFact, tool_provenance, or human_reviewed merely by sending
		// string evidence_ref / decompiler / provenance_kind fields.
		n.Meta["source"] = "ai"
		n.Meta["provenance_kind"] = "ai_inferred"
		n.Meta["inferred"] = true
	} else {
		setStr("source", strings.ToLower(strings.TrimSpace(in.Source)), 64)
		if pk := strings.ToLower(strings.TrimSpace(in.ProvenanceKind)); pk != "" {
			switch pk {
			case "tool_observed", "ai_inferred", "human_reviewed":
				n.Meta["provenance_kind"] = pk
				switch pk {
				case "tool_observed":
					n.Meta["tool_provenance"] = "server_tool_observed"
					n.Meta["static_fact"] = true
				case "ai_inferred":
					n.Meta["inferred"] = true
					if _, hasSrc := n.Meta["source"]; !hasSrc {
						n.Meta["source"] = "ai"
					}
				case "human_reviewed":
					n.Meta["human_reviewed"] = true
					n.Meta["symbol_reviewed"] = true
				}
			default:
				return callgraph.Node{}, revlabErrf(http.StatusBadRequest, "nodes[%d].provenance_kind %q: want tool_observed, ai_inferred, or human_reviewed", idx, in.ProvenanceKind)
			}
		}
	}
	if in.Label != "" && in.Label != n.Name {
		setStr("label", in.Label, revlabMaxShortText)
	}
	for key, p := range map[string]*bool{"is_entry": in.IsEntry, "is_jni_bridge": in.IsJNIBridge, "is_obfuscated": in.IsObfuscated, "is_sink": in.IsSink} {
		if p != nil {
			n.Meta[key] = *p
		}
	}
	if len(in.Tags) > 0 {
		tags := make([]any, 0, min(len(in.Tags), revlabMaxTags))
		for _, t := range in.Tags {
			if t = strings.TrimSpace(revlabCleanText(t, 64)); t != "" {
				tags = append(tags, t)
			}
			if len(tags) >= revlabMaxTags {
				break
			}
		}
		if len(tags) > 0 {
			n.Meta["tags"] = tags
		}
	}
	for field, raw := range map[string]json.RawMessage{
		"static_evidence": in.StaticEvidence, "trace_samples": in.TraceSamples, "evidence_links": in.EvidenceLinks,
	} {
		v, err := revlabRawJSONField(raw, field, idx)
		if err != nil {
			return callgraph.Node{}, err
		}
		if field == "static_evidence" {
			if evidence := revlabNormalizeStringList(v); len(evidence) > 0 {
				n.Meta[field] = evidence
			}
		} else if v != nil {
			n.Meta[field] = v
		}
	}
	if len(n.Meta) == 0 {
		n.Meta = nil
	}
	return n, nil
}

func (in revlabUpsertEdge) toEdge(idx int, fromAITool bool) (callgraph.Edge, error) {
	src, err := revlabCleanID(firstNonEmpty(in.Source, in.SrcID), "edges", idx)
	if err != nil {
		return callgraph.Edge{}, revlabErrf(http.StatusBadRequest, "edges[%d]: source/src_id is required (max %d bytes)", idx, revlabMaxNodeIDLen)
	}
	dst, err := revlabCleanID(firstNonEmpty(in.Target, in.DstID), "edges", idx)
	if err != nil {
		return callgraph.Edge{}, revlabErrf(http.StatusBadRequest, "edges[%d]: target/dst_id is required (max %d bytes)", idx, revlabMaxNodeIDLen)
	}
	kind := callgraph.EdgeKind(strings.ToLower(strings.TrimSpace(in.Kind)))
	if kind == "" {
		kind = callgraph.EdgeStatic
	}
	if !kind.Valid() && !revlabCustomSlugRe.MatchString(string(kind)) {
		return callgraph.Edge{}, revlabErrf(http.StatusBadRequest,
			"edges[%d]: invalid kind %q (want built-in edge kind or custom slug matching ^[a-z0-9_]{1,40}$)", idx, in.Kind)
	}
	var meta map[string]any
	setMeta := func(k string, v any) {
		if meta == nil {
			meta = make(map[string]any)
		}
		meta[k] = v
	}
	if ref := strings.TrimSpace(revlabCleanText(in.EvidenceRef, revlabMaxShortText)); ref != "" {
		setMeta("evidence_ref", ref)
	}
	if fromAITool {
		// P1-10: AI tool edges cannot forge StaticFact via string evidence_ref.
		setMeta("source", "ai")
		setMeta("provenance_kind", "ai_inferred")
		setMeta("inferred", true)
	} else {
		if srcTag := strings.ToLower(strings.TrimSpace(revlabCleanText(in.EdgeSource, 64))); srcTag != "" {
			setMeta("source", srcTag)
		}
		if pk := strings.ToLower(strings.TrimSpace(in.ProvenanceKind)); pk != "" {
			switch pk {
			case "tool_observed", "ai_inferred", "human_reviewed":
				setMeta("provenance_kind", pk)
				if pk == "tool_observed" {
					setMeta("tool_provenance", "server_tool_observed")
					setMeta("static_fact", true)
				} else if pk == "ai_inferred" {
					setMeta("inferred", true)
					if _, ok := meta["source"]; !ok {
						setMeta("source", "ai")
					}
				}
			default:
				return callgraph.Edge{}, revlabErrf(http.StatusBadRequest, "edges[%d].provenance_kind %q: want tool_observed, ai_inferred, or human_reviewed", idx, in.ProvenanceKind)
			}
		}
	}
	return callgraph.Edge{
		SrcID:      src,
		DstID:      dst,
		Kind:       kind,
		HitCount:   max(0, min(in.HitCount, callgraph.MaxHitCount)),
		SampleArgs: revlabCleanText(in.SampleArgs, callgraph.MaxHitSampleArgsLen),
		Meta:       meta,
	}, nil
}

// revlabResetCallGraph deletes the stored graph and flows of one target for
// replace=true. Only Postgres mode can delete: the in-memory store exposes no
// delete API, so there it reports false and the write degrades to a merge.
func (s *Server) revlabResetCallGraph(ctx context.Context, targetID string) (bool, error) {
	if _, err := s.revlabStore(); err != nil {
		return false, err
	}
	db := s.revlabSQLDB()
	if db == nil {
		return false, nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	for _, q := range []string{
		`DELETE FROM revlab_callgraph_edges WHERE target_id = $1`,
		`DELETE FROM revlab_callgraph_nodes WHERE target_id = $1`,
		`DELETE FROM revlab_entities WHERE target_id = $1 AND kind = '` + revlabFlowEntityKind + `'`,
	} {
		if _, err := tx.ExecContext(ctx, q, targetID); err != nil {
			_ = tx.Rollback()
			return false, fmt.Errorf("reset call graph: %w", err)
		}
	}
	return true, tx.Commit()
}

// revlabUpsertResult is what both POST /upsert and the revlab_callgraph_upsert
// tool return.
type revlabUpsertResult struct {
	OK         bool           `json:"ok"`
	TargetID   string         `json:"target_id"`
	NodesAdded int            `json:"nodes_added"`
	EdgesAdded int            `json:"edges_added"`
	FlowsSaved int            `json:"flows_saved"`
	Replaced   bool           `json:"replaced"`
	Warning    string         `json:"warning,omitempty"`
	Stats      map[string]any `json:"stats"`
}

// revlabUpsertCallGraph validates and merges one write-back batch.
func (s *Server) revlabUpsertCallGraph(ctx context.Context, targetID string, req revlabUpsertRequest, taskHint int64) (*revlabUpsertResult, error) {
	target, err := s.revlabFindTarget(ctx, targetID, taskHint)
	if err != nil {
		return nil, err
	}
	explicitTaskID := taskHint
	if explicitTaskID <= 0 && int64(req.TaskID) > 0 {
		explicitTaskID = int64(req.TaskID)
	}
	taskID, intentID := revlabResolveTaskContext(ctx, explicitTaskID, &target)
	if len(req.Nodes) > revlabMaxUpsertNodes {
		return nil, revlabErrf(http.StatusRequestEntityTooLarge, "%d nodes in one request; send at most %d per batch", len(req.Nodes), revlabMaxUpsertNodes)
	}
	if len(req.Edges) > revlabMaxUpsertEdges {
		return nil, revlabErrf(http.StatusRequestEntityTooLarge, "%d edges in one request; send at most %d per batch", len(req.Edges), revlabMaxUpsertEdges)
	}
	if len(req.Flows) > revlabMaxUpsertFlows {
		return nil, revlabErrf(http.StatusRequestEntityTooLarge, "%d flows in one request; send at most %d per batch", len(req.Flows), revlabMaxUpsertFlows)
	}
	if len(req.Nodes) == 0 && len(req.Edges) == 0 && len(req.Flows) == 0 && !req.Replace {
		return nil, revlabErrf(http.StatusBadRequest, "empty upsert: provide nodes, edges or flows")
	}

	nodes := make([]callgraph.Node, 0, len(req.Nodes))
	for i, in := range req.Nodes {
		n, err := in.toNode(i, req.fromAITool)
		if err != nil {
			return nil, err
		}
		if taskID > 0 {
			n.SourceTaskID = taskID
			n.TaskIDs = callgraph.MergeInt64IDs(n.TaskIDs, nil, taskID)
		}
		if intentID > 0 {
			n.IntentIDs = callgraph.MergeInt64IDs(n.IntentIDs, nil, intentID)
		}
		nodes = append(nodes, n)
	}
	edges := make([]callgraph.Edge, 0, len(req.Edges))
	for i, in := range req.Edges {
		e, err := in.toEdge(i, req.fromAITool)
		if err != nil {
			return nil, err
		}
		if taskID > 0 {
			e.SourceTaskID = taskID
			e.TaskIDs = callgraph.MergeInt64IDs(e.TaskIDs, nil, taskID)
		}
		if intentID > 0 {
			e.IntentIDs = callgraph.MergeInt64IDs(e.IntentIDs, nil, intentID)
		}
		edges = append(edges, e)
	}
	flows := make([]callgraph.FeatureFlow, 0, len(req.Flows))
	for i, f := range req.Flows {
		cleaned, err := sanitizeRevlabFlow(f, i)
		if err != nil {
			return nil, err
		}
		if taskID > 0 {
			if cleaned.SourceTaskID == 0 {
				cleaned.SourceTaskID = taskID
			}
			cleaned.TaskIDs = callgraph.MergeInt64IDs(cleaned.TaskIDs, nil, taskID)
		}
		if intentID > 0 {
			cleaned.IntentIDs = callgraph.MergeInt64IDs(cleaned.IntentIDs, nil, intentID)
		}
		flows = append(flows, cleaned)
	}

	unlock := revlabLockGraph(targetID)
	defer unlock()

	svc := s.revlabSvc()
	res := &revlabUpsertResult{OK: true, TargetID: targetID}
	var g *callgraph.Graph
	if req.Replace {
		replaced, err := s.revlabResetCallGraph(ctx, targetID)
		if err != nil {
			return nil, err
		}
		res.Replaced = replaced
		if !replaced {
			res.Warning = "replace is not supported by the in-memory RevLab store; the batch was merged instead"
		}
	}
	if req.Replace && res.Replaced {
		g = callgraph.New(targetID)
	} else {
		loaded, err := svc.store.LoadCallGraph(ctx, targetID)
		if err != nil {
			return nil, err
		}
		g = loaded
	}
	res.NodesAdded, res.EdgesAdded = g.Merge(nodes, edges)
	// Resolve aliases after merging so inferred behavior never replaces an
	// explicit annotation from storage or another update in the same batch,
	// while preserving the original custom layer in Meta["raw_layer"].
	for _, update := range nodes {
		n, _ := g.Node(update.ID)
		raw := revlabMetaString(n.Meta, "layer")
		if raw == "" {
			continue
		}
		layer, inferred := revlabNormalizeLayer(raw)
		if layer == raw {
			continue
		}
		meta := map[string]any{"layer": layer}
		if strings.TrimSpace(revlabMetaString(n.Meta, "raw_layer")) == "" {
			meta["raw_layer"] = raw
		}
		if inferred != "" && strings.TrimSpace(revlabMetaString(n.Meta, "behavior")) == "" {
			meta["behavior"] = inferred
		}
		g.Merge([]callgraph.Node{{ID: n.ID, Meta: meta}}, nil)
	}
	if err := svc.store.SaveCallGraph(ctx, targetID, g); err != nil {
		return nil, err
	}
	saved, err := s.revlabSaveFlows(ctx, targetID, flows)
	if err != nil {
		return nil, err
	}
	res.FlowsSaved = saved

	// Report stats from what the store now holds, not the in-flight graph.
	stored, err := svc.store.LoadCallGraph(ctx, targetID)
	if err != nil {
		return nil, err
	}
	allFlows, err := s.revlabLoadFlows(ctx, targetID)
	if err != nil {
		return nil, err
	}
	res.Stats = revlabBuildCallGraphView(stored, allFlows, revlabGraphFilter{}).Stats
	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: targetID,
		Kind:     "graph_delta",
		Title:    fmt.Sprintf("Call graph updated (+%d nodes, +%d edges)", res.NodesAdded, res.EdgesAdded),
		Summary:  fmt.Sprintf("flows_saved=%d replaced=%v", res.FlowsSaved, res.Replaced),
		Payload: map[string]any{
			"nodes_added": res.NodesAdded,
			"edges_added": res.EdgesAdded,
			"flows_saved": res.FlowsSaved,
			"replaced":    res.Replaced,
			"task_id":     taskID,
			"intent_id":   intentID,
		},
	})
	return res, nil
}

// ---------- View building ----------

type revlabGraphFilter struct {
	dynamicOnly bool
	language    string
	pkgPrefix   string
	query       string
	limit       int
}

func revlabFilterFromQuery(r *http.Request) revlabGraphFilter {
	q := r.URL.Query()
	f := revlabGraphFilter{
		dynamicOnly: strings.EqualFold(q.Get("dynamic_only"), "true") || q.Get("dynamic_only") == "1",
		language:    strings.TrimSpace(q.Get("language")),
		pkgPrefix:   strings.TrimSpace(q.Get("package")),
		query:       strings.ToLower(strings.TrimSpace(q.Get("q"))),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			f.limit = n
		}
	}
	return f
}

// revlabCallGraphView is the JSON shape of GET /callgraph/{targetId}. Field
// names of the pre-semantic response are unchanged.
type revlabCallGraphView struct {
	TargetID        string                  `json:"target_id"`
	TargetLabel     string                  `json:"target_label"`
	Nodes           []map[string]any        `json:"nodes"`
	Edges           []map[string]any        `json:"edges"`
	Flows           []callgraph.FeatureFlow `json:"flows"`
	Truncated       bool                    `json:"truncated"`
	Stats           map[string]any          `json:"stats"`
	Modules         any                     `json:"modules,omitempty"`
	Indicators      any                     `json:"indicators,omitempty"`
	TaskScope       *callgraph.SubgraphMeta `json:"task_scope,omitempty"`
	AlreadyAnalyzed bool                    `json:"already_analyzed,omitempty"`
	Cached          bool                    `json:"cached,omitempty"`
}

func revlabMetaBool(meta map[string]any, key string) bool {
	b, _ := meta[key].(bool)
	return b
}

func revlabMetaString(meta map[string]any, key string) string {
	s, _ := meta[key].(string)
	return s
}

// Include both legacy sink aliases and sinks named by a feature flow.
func revlabIsSinkNode(n callgraph.Node, flowSinks map[string]bool) bool {
	layer, _ := revlabNodeLayerBehavior(n)
	return flowSinks[n.ID] || layer == string(callgraph.LayerSink)
}

func revlabNodeJSON(n callgraph.Node) map[string]any {
	isJNI := strings.HasPrefix(n.Name, "Java_") || n.Name == "JNI_OnLoad" || revlabMetaBool(n.Meta, "is_jni_bridge")
	label := n.Name
	if l := revlabMetaString(n.Meta, "label"); l != "" {
		label = l
	}
	layer, behavior := revlabNodeLayerBehavior(n)
	obj := map[string]any{
		"id":            n.ID,
		"label":         label,
		"symbol":        n.Name,
		"package_name":  n.Pkg,
		"address":       n.Addr,
		"language":      string(n.Lang),
		"hit_count":     n.HitCount,
		"is_jni_bridge": isJNI,
		"is_entry":      revlabMetaBool(n.Meta, "is_entry"),
		"is_obfuscated": revlabMetaBool(n.Meta, "is_obfuscated"),
		"layer":         layer,
		"origin":        callgraph.ClassifyNodeOrigin(&n),
	}
	if behavior != "" {
		obj["behavior"] = behavior
	}
	if evidence := revlabNormalizeStringList(n.Meta["static_evidence"]); len(evidence) > 0 {
		obj["static_evidence"] = evidence
	}
	if n.FilePath != "" {
		obj["file_path"] = n.FilePath
	}
	if n.SourceTaskID > 0 {
		obj["source_task_id"] = n.SourceTaskID
	}
	if len(n.TaskIDs) > 0 {
		obj["task_ids"] = n.TaskIDs
	}
	if len(n.IntentIDs) > 0 {
		obj["intent_ids"] = n.IntentIDs
	}
	for _, k := range revlabNodeMetaKeys {
		if k == "label" {
			continue
		}
		if v, ok := n.Meta[k]; ok && v != nil {
			obj[k] = v
		}
	}
	return obj
}

func revlabBuildCallGraphView(g *callgraph.Graph, flows []callgraph.FeatureFlow, f revlabGraphFilter) revlabCallGraphView {
	limit := revlabMaxCallGraphNodes
	if f.limit > 0 && f.limit < limit {
		limit = f.limit
	}
	flowSinks := map[string]bool{}
	for _, fl := range flows {
		for _, id := range fl.SinkNodeIDs {
			flowSinks[id] = true
		}
	}

	rawNodes := g.Nodes()
	rawEdges := g.Edges()
	kept := make(map[string]bool, min(len(rawNodes), limit))
	view := revlabCallGraphView{
		TargetID: g.TargetID(),
		Nodes:    make([]map[string]any, 0, min(len(rawNodes), limit)),
		Edges:    make([]map[string]any, 0),
		Flows:    flows,
	}
	if view.Flows == nil {
		view.Flows = []callgraph.FeatureFlow{}
	}
	var dynamicNodes, dynamicVerifiedCount, jniBridges, sinkNodes, dynamicEdges int
	for _, n := range rawNodes {
		isDynVerified := callgraph.IsNodeDynamicVerified(n)
		// Match total_nodes: coverage describes the snapshot, not the filtered page.
		if isDynVerified {
			dynamicVerifiedCount++
		}
		if f.dynamicOnly && !isDynVerified {
			continue
		}
		if f.language != "" && f.language != "all" && string(n.Lang) != f.language {
			continue
		}
		if f.pkgPrefix != "" && !strings.HasPrefix(n.Pkg, f.pkgPrefix) {
			continue
		}
		if f.query != "" && !revlabNodeMatches(n, f.query) {
			continue
		}
		if len(view.Nodes) >= limit {
			view.Truncated = true
			continue
		}
		kept[n.ID] = true
		obj := revlabNodeJSON(n)
		if n.HitCount > 0 {
			dynamicNodes++
		}
		if obj["is_jni_bridge"] == true {
			jniBridges++
		}
		if revlabIsSinkNode(n, flowSinks) {
			sinkNodes++
		}
		view.Nodes = append(view.Nodes, obj)
	}
	for i, e := range rawEdges {
		if !kept[e.SrcID] || !kept[e.DstID] {
			continue
		}
		if f.dynamicOnly && e.HitCount == 0 && e.Kind != callgraph.EdgeDynamic {
			continue
		}
		if e.HitCount > 0 || e.Kind == callgraph.EdgeDynamic {
			dynamicEdges++
		}
		obj := map[string]any{
			"id":        fmt.Sprintf("e-%d", i),
			"source":    e.SrcID,
			"target":    e.DstID,
			"kind":      string(e.Kind),
			"hit_count": e.HitCount,
			"is_jni":    e.Kind == callgraph.EdgeJNI,
		}
		if e.SampleArgs != "" {
			obj["sample_args"] = e.SampleArgs
		}
		if e.SourceTaskID > 0 {
			obj["source_task_id"] = e.SourceTaskID
		}
		if len(e.TaskIDs) > 0 {
			obj["task_ids"] = e.TaskIDs
		}
		if len(e.IntentIDs) > 0 {
			obj["intent_ids"] = e.IntentIDs
		}
		view.Edges = append(view.Edges, obj)
	}
	view.Stats = map[string]any{
		"total_nodes":            len(rawNodes),
		"total_edges":            len(rawEdges),
		"returned_nodes":         len(view.Nodes),
		"returned_edges":         len(view.Edges),
		"dynamic_nodes":          dynamicNodes,
		"dynamic_verified_count": dynamicVerifiedCount,
		"dynamic_edges":          dynamicEdges,
		"jni_bridges":            jniBridges,
		"sink_nodes":             sinkNodes,
		"flows_count":            len(view.Flows),
	}
	return view
}

func revlabNodeMatches(n callgraph.Node, q string) bool {
	for _, s := range []string{n.Name, n.Pkg, n.ID, revlabMetaString(n.Meta, "semantic_name"), revlabMetaString(n.Meta, "summary")} {
		if s != "" && strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

// revlabTargetLabel is best-effort: the graph view still renders for targets
// that are task-bound in memory mode.
func (s *Server) revlabTargetLabel(ctx context.Context, targetID string) string {
	t, err := s.revlabFindTarget(ctx, targetID, 0)
	if err != nil {
		return ""
	}
	return t.Label
}

// ---------- Static analysis ----------

// revlabStaticOutcome bundles the persisted view with extraction metadata the
// agent tool summarizes.
type revlabStaticOutcome struct {
	View            revlabCallGraphView
	NodesAdded      int
	EdgesAdded      int
	Replaced        bool
	AlreadyAnalyzed bool
	Cached          bool
	Result          *callgraph.ExtractResult
}

func revlabMergeUniqueStrings(existing, incoming []string) []string {
	seen := make(map[string]bool, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, s := range existing {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range incoming {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// revlabIsStaticAnalysisCached reports whether t's current sample SHA256 has
// already been statically extracted into a non-empty persisted call graph.
func revlabIsStaticAnalysisCached(t *revlabstore.TargetRecord, g *callgraph.Graph) bool {
	if t == nil || strings.TrimSpace(t.SHA256) == "" || g == nil || g.NodeCount() == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(revlabMetaString(t.Meta, "static_analyzed_sha256")), strings.TrimSpace(t.SHA256))
}

func revlabMetaInt64Slice(meta map[string]any, key string) []int64 {
	if meta == nil {
		return nil
	}
	raw, ok := meta[key]
	if !ok || raw == nil {
		return nil
	}
	var out []int64
	switch v := raw.(type) {
	case []int64:
		out = append(out, v...)
	case []int:
		for _, n := range v {
			out = append(out, int64(n))
		}
	case []float64:
		for _, n := range v {
			out = append(out, int64(n))
		}
	case []any:
		for _, item := range v {
			switch n := item.(type) {
			case int64:
				out = append(out, n)
			case int:
				out = append(out, int64(n))
			case float64:
				out = append(out, int64(n))
			}
		}
	}
	return callgraph.MergeInt64IDs(out, nil)
}

func revlabRecordStaticAnalyzedTaskID(meta map[string]any, taskID int64) (map[string]any, bool) {
	if taskID <= 0 {
		return meta, false
	}
	existing := revlabMetaInt64Slice(meta, "static_analyzed_task_ids")
	for _, id := range existing {
		if id == taskID {
			return meta, false
		}
	}
	cp := callgraph.DeepCopyMap(meta)
	if cp == nil {
		cp = make(map[string]any, 1)
	}
	cp["static_analyzed_task_ids"] = callgraph.MergeInt64IDs(existing, nil, taskID)
	return cp, true
}

func (s *Server) revlabAnalyzeStatic(ctx context.Context, targetID string, replace bool, taskHint int64) (*revlabStaticOutcome, error) {
	target, err := s.revlabFindTarget(ctx, targetID, taskHint)
	if err != nil {
		return nil, err
	}
	taskID, _ := revlabResolveTaskContext(ctx, taskHint, &target)
	svc := s.revlabSvc()

	// Idempotent short-circuit cache: if this exact sample SHA256 was already
	// analyzed and the graph is non-empty, return cached metadata without
	// re-parsing disk or spamming "+0 nodes" timeline events.
	if !replace && target.SHA256 != "" && strings.EqualFold(strings.TrimSpace(revlabMetaString(target.Meta, "static_analyzed_sha256")), strings.TrimSpace(target.SHA256)) {
		unlock := revlabLockGraph(targetID)
		if freshTarget, ok, tErr := svc.store.GetTargetByID(ctx, targetID); tErr == nil && ok {
			target = freshTarget
		}
		existingGraph, loadErr := svc.store.LoadCallGraph(ctx, targetID)
		if loadErr != nil {
			unlock()
			return nil, loadErr
		}
		if revlabIsStaticAnalysisCached(&target, existingGraph) {
			if updatedMeta, changed := revlabRecordStaticAnalyzedTaskID(target.Meta, taskID); changed {
				target.Meta = updatedMeta
				_ = svc.store.UpsertTarget(ctx, target)
			}
			flows, flowErr := s.revlabLoadFlows(ctx, targetID)
			unlock()
			if flowErr != nil {
				return nil, flowErr
			}
			out := &revlabStaticOutcome{
				AlreadyAnalyzed: true,
				Cached:          true,
			}
			out.View = revlabBuildCallGraphView(existingGraph, flows, revlabGraphFilter{})
			out.View.TargetLabel = target.Label
			out.View.Modules = revlabNormalizeStringList(target.Meta["static_modules"])
			out.View.Indicators = revlabNormalizeStringList(target.Meta["static_indicators"])
			out.View.AlreadyAnalyzed = true
			out.View.Cached = true
			return out, nil
		}
		unlock()
	}

	absPath, err := svc.revlabTargetSamplePath(target)
	if err != nil {
		return nil, err
	}
	label := target.Label
	if label == "" {
		label = filepath.Base(absPath)
	}
	res, err := callgraph.ExtractStaticSkeleton(targetID, absPath, label)
	if err != nil {
		return nil, revlabErrf(http.StatusUnprocessableEntity, "static extraction of %s failed: %v", filepath.Base(absPath), err)
	}

	unlock := revlabLockGraph(targetID)
	defer unlock()

	// Re-read target under lock to avoid clobbering concurrent metadata updates.
	if freshTarget, ok, err := svc.store.GetTargetByID(ctx, targetID); err == nil && ok {
		target = freshTarget
	}

	out := &revlabStaticOutcome{Result: res}
	g := callgraph.New(targetID)
	if replace {
		if out.Replaced, err = s.revlabResetCallGraph(ctx, targetID); err != nil {
			return nil, err
		}
	}
	if !out.Replaced {
		if g, err = svc.store.LoadCallGraph(ctx, targetID); err != nil {
			return nil, err
		}
	}
	// Static skeleton nodes intentionally stay unattributed shared baseline
	// (source="static_extract") so running static extraction does not dump
	// hundreds of skeleton nodes into one task's exclusive subgraph; task
	// auditability is tracked in target.Meta["static_analyzed_task_ids"].
	// MergeStatic only fills empty fields, so re-running static analysis never
	// clobbers semantic names or hit counts an AI or Frida already recorded.
	nodesBefore, edgesBefore := g.NodeCount(), g.EdgeCount()
	if res.Graph != nil {
		g.MergeStatic(res.Graph.Nodes(), res.Graph.Edges())
	}
	out.NodesAdded, out.EdgesAdded = g.NodeCount()-nodesBefore, g.EdgeCount()-edgesBefore
	if err := svc.store.SaveCallGraph(ctx, targetID, g); err != nil {
		return nil, err
	}

	// Persist static indicators, modules, obfuscation tags, cache SHA256, and
	// triggering task IDs on the target record so /topic protection_summary,
	// repeat calls, and task audit trails stay accurate.
	metaCopy := callgraph.DeepCopyMap(target.Meta)
	if metaCopy == nil {
		metaCopy = make(map[string]any, 4)
	}
	if len(res.Indicators) > 0 {
		metaCopy["static_indicators"] = append([]string(nil), res.Indicators...)
		target.ObfuscationTags = revlabMergeUniqueStrings(target.ObfuscationTags, res.Indicators)
		for _, ind := range res.Indicators {
			low := strings.ToLower(strings.TrimSpace(ind))
			// Only mark IsPacked from genuine explicit packer/encryption signatures,
			// never from weak single tokens like "packed" in URLs or entropy hints.
			if strings.HasPrefix(low, "packer:") {
				suffix := strings.TrimSpace(strings.TrimPrefix(low, "packer:"))
				if suffix != "" && suffix != "none" && suffix != "false" && suffix != "unpacked" {
					target.IsPacked = true
				}
			} else if low == "encrypted:fairplay" {
				target.IsPacked = true
			}
			if strings.HasPrefix(low, "obf:") || strings.HasPrefix(low, "obfuscator:") || strings.Contains(low, "ollvm") {
				target.IsObfuscated = true
			}
		}
	} else {
		metaCopy["static_indicators"] = []string{}
	}
	if revlabMetaString(metaCopy, "arch") == "" && res.Graph != nil {
		for _, n := range res.Graph.Nodes() {
			if arch := strings.TrimSpace(revlabMetaString(n.Meta, "arch")); arch != "" {
				metaCopy["arch"] = arch
				break
			}
		}
	}
	if len(res.Modules) > 0 {
		metaCopy["static_modules"] = append([]string(nil), res.Modules...)
	}
	if target.SHA256 != "" {
		metaCopy["static_analyzed_sha256"] = target.SHA256
	}
	if taskID > 0 {
		metaCopy["static_analyzed_task_ids"] = callgraph.MergeInt64IDs(revlabMetaInt64Slice(metaCopy, "static_analyzed_task_ids"), nil, taskID)
	}
	target.Meta = metaCopy
	if err := svc.store.UpsertTarget(ctx, target); err != nil {
		return nil, err
	}

	// Auto-generated flows must not overwrite a same-ID flow an analyst refined.
	existing, err := s.revlabLoadFlows(ctx, targetID)
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(existing))
	for _, f := range existing {
		have[f.ID] = true
	}
	var fresh []callgraph.FeatureFlow
	for i, f := range res.Flows {
		if have[f.ID] {
			continue
		}
		if cleaned, err := sanitizeRevlabFlow(f, i); err == nil {
			fresh = append(fresh, cleaned)
		}
	}
	if _, err := s.revlabSaveFlows(ctx, targetID, fresh); err != nil {
		return nil, err
	}

	stored, err := svc.store.LoadCallGraph(ctx, targetID)
	if err != nil {
		return nil, err
	}
	flows, err := s.revlabLoadFlows(ctx, targetID)
	if err != nil {
		return nil, err
	}
	out.View = revlabBuildCallGraphView(stored, flows, revlabGraphFilter{})
	out.View.TargetLabel = target.Label
	out.View.Modules = res.Modules
	out.View.Indicators = res.Indicators
	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: targetID,
		Kind:     "static_analysis",
		Title:    fmt.Sprintf("Static skeleton analyzed (+%d nodes, +%d edges)", out.NodesAdded, out.EdgesAdded),
		Summary:  fmt.Sprintf("replaced=%v", out.Replaced),
		Payload: map[string]any{
			"nodes_added": out.NodesAdded,
			"edges_added": out.EdgesAdded,
			"replaced":    out.Replaced,
			"task_id":     taskID,
		},
	})
	return out, nil
}

// ---------- Paths ----------

type revlabPathsResult struct {
	TargetID string                 `json:"target_id"`
	Mode     string                 `json:"mode"`
	From     string                 `json:"from"`
	To       string                 `json:"to"`
	MaxDepth int                    `json:"max_depth"`
	Limit    int                    `json:"limit"`
	Paths    []callgraph.PathResult `json:"paths"`
}

func revlabClampInt(v, def, maxV int) int {
	if v <= 0 {
		return def
	}
	return min(v, maxV)
}

func (s *Server) revlabLoadCallGraph(ctx context.Context, targetID string) (*callgraph.Graph, error) {
	st, err := s.revlabStore()
	if err != nil {
		return nil, err
	}
	return st.LoadCallGraph(ctx, targetID)
}

func (s *Server) revlabQueryPaths(ctx context.Context, targetID, from, to, mode string, maxDepth, limit int) (*revlabPathsResult, error) {
	if err := revlabValidateTargetID(targetID); err != nil {
		return nil, revlabErrf(http.StatusBadRequest, "%s", err.Error())
	}
	from, to = callgraph.NormalizeNodeID(from), callgraph.NormalizeNodeID(to)
	for name, v := range map[string]string{"from": from, "to": to} {
		if len(v) > revlabMaxNodeIDLen || strings.ContainsRune(v, 0) {
			return nil, revlabErrf(http.StatusBadRequest, "%s must be a node id of at most %d bytes", name, revlabMaxNodeIDLen)
		}
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch {
	case to == "":
		mode = "sinks"
	case mode == "":
		mode = "pair"
	}
	if mode != "pair" && mode != "sinks" {
		return nil, revlabErrf(http.StatusBadRequest, "mode %q: want pair or sinks", mode)
	}
	if mode == "pair" && from == "" {
		return nil, revlabErrf(http.StatusBadRequest, "mode=pair needs both from and to node ids")
	}
	maxDepth = revlabClampInt(maxDepth, revlabDefaultPathDepth, revlabMaxPathDepth)
	limit = revlabClampInt(limit, revlabDefaultPathLimit, revlabMaxPathLimit)

	g, err := s.revlabLoadCallGraph(ctx, targetID)
	if err != nil {
		return nil, err
	}
	for name, v := range map[string]string{"from": from, "to": to} {
		if v == "" || (name == "to" && mode == "sinks") {
			continue
		}
		if _, ok := g.Node(v); !ok {
			return nil, revlabErrf(http.StatusNotFound, "%s node %q is not in the call graph of %s", name, v, targetID)
		}
	}
	out := &revlabPathsResult{TargetID: targetID, Mode: mode, From: from, To: to, MaxDepth: maxDepth, Limit: limit}
	if mode == "pair" {
		out.Paths = g.FindPaths(from, to, maxDepth, limit)
	} else {
		out.Paths = g.FindPathsToSinks(from, maxDepth, limit)
	}
	if out.Paths == nil {
		out.Paths = []callgraph.PathResult{}
	}
	return out, nil
}

// ---------- Report ----------

var revlabReportNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func revlabReportFilename(label, targetID, flowID string) string {
	base := strings.Trim(revlabReportNameUnsafe.ReplaceAllString(label, "_"), "._-")
	if base == "" {
		base = targetID
	}
	if len(base) > 80 {
		base = base[:80]
	}
	if flowID != "" {
		base += "-" + strings.Trim(revlabReportNameUnsafe.ReplaceAllString(flowID, "_"), "._-")
	}
	return base + "-callgraph-report.md"
}

// ---------- HTTP handlers ----------

func (s *Server) revlabCallGraphGet(w http.ResponseWriter, r *http.Request) {
	targetID := revlabPathTargetID(r)
	if err := revlabValidateTargetID(targetID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sf, sfActive, err := revlabSubgraphFilterFromQuery(r)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	g, err := s.revlabLoadCallGraph(r.Context(), targetID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	flows, err := s.revlabLoadFlows(r.Context(), targetID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var taskScope *callgraph.SubgraphMeta
	if sfActive {
		sub, meta := g.FilterSubgraph(sf)
		flows = callgraph.FilterFlowsForSubgraph(flows, sf, sub)
		g = sub
		taskScope = &meta
	}
	view := revlabBuildCallGraphView(g, flows, revlabFilterFromQuery(r))
	view.TargetLabel = s.revlabTargetLabel(r.Context(), targetID)
	view.TaskScope = taskScope
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) revlabCallGraphUpsert(w http.ResponseWriter, r *http.Request) {
	targetID := revlabPathTargetID(r)
	if err := revlabValidateTargetID(targetID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, revlabMaxUpsertBodyBytes)
	var req revlabUpsertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upsert body exceeds %d MiB; split it into smaller batches", revlabMaxUpsertBodyBytes>>20))
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid upsert payload: "+err.Error())
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	if v := r.URL.Query().Get("replace"); v == "1" || strings.EqualFold(v, "true") {
		req.Replace = true
	}
	res, err := s.revlabUpsertCallGraph(r.Context(), targetID, req, revlabTaskHint(r))
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) revlabCallGraphAnalyzeStatic(w http.ResponseWriter, r *http.Request) {
	targetID := revlabPathTargetID(r)
	v := r.URL.Query().Get("replace")
	replace := v == "1" || strings.EqualFold(v, "true")
	out, err := s.revlabAnalyzeStatic(r.Context(), targetID, replace, revlabTaskHint(r))
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out.View)
}

func (s *Server) revlabCallGraphPaths(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	maxDepth, _ := strconv.Atoi(q.Get("max_depth"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	res, err := s.revlabQueryPaths(r.Context(), revlabPathTargetID(r), q.Get("from"), q.Get("to"), q.Get("mode"), maxDepth, limit)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) revlabCallGraphReport(w http.ResponseWriter, r *http.Request) {
	targetID := revlabPathTargetID(r)
	if err := revlabValidateTargetID(targetID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	flowID := strings.TrimSpace(r.URL.Query().Get("flow_id"))
	if flowID != "" && (!revlabFlowIDPattern.MatchString(flowID) || strings.Contains(flowID, "..")) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid flow_id %q", flowID))
		return
	}
	g, err := s.revlabLoadCallGraph(r.Context(), targetID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	flows, err := s.revlabLoadFlows(r.Context(), targetID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if flowID != "" && !slicesContainsFlow(flows, flowID) {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("flow %q not found for target %s", flowID, targetID))
		return
	}
	label := s.revlabTargetLabel(r.Context(), targetID)
	if label == "" {
		label = targetID
	}
	md := g.ToMarkdownReport(label, flows, flowID)
	filename := revlabReportFilename(label, targetID, flowID)
	if v := r.URL.Query().Get("raw"); v == "1" || strings.EqualFold(v, "true") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, md)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_id": targetID, "filename": filename, "markdown": md})
}

func slicesContainsFlow(flows []callgraph.FeatureFlow, id string) bool {
	for _, f := range flows {
		if f.ID == id {
			return true
		}
	}
	return false
}

// revlabTaskHint reads ?task_id= so memory-mode lookups can find task-bound
// targets; Postgres mode ignores it.
func revlabTaskHint(r *http.Request) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("task_id")), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
