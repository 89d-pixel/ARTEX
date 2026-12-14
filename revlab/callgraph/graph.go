// Package callgraph models cross-layer static and dynamic call graphs for
// reverse-engineered targets (Java/Kotlin <-> JNI <-> native, Obj-C/Swift <->
// native, Dart/Flutter, C#/IL2CPP, JS, and PE native).
//
// It supports deduplicating multi-analyzer static graphs (JADX, IDA, Ghidra,
// Blutter), replaying runtime hits (Frida Stalker, LLDB, x64dbg) with automatic
// dynamic edge synthesis, shortest-path queries from entrypoints to sinks,
// package-level clustering for large @antv/g6 views, and local neighborhood
// extraction for @xyflow/react views.
package callgraph

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// MethodLang identifies the source or binary layer of a call graph node.
type MethodLang string

const (
	LangJava     MethodLang = "java"
	LangKotlin   MethodLang = "kotlin"
	LangNative   MethodLang = "native"
	LangObjC     MethodLang = "objc"
	LangSwift    MethodLang = "swift"
	LangDart     MethodLang = "dart"
	LangCSharp   MethodLang = "csharp"
	LangJS       MethodLang = "js"
	LangPENative MethodLang = "pe_native"
)

// EdgeKind classifies how a call relationship was established.
type EdgeKind string

const (
	EdgeStatic         EdgeKind = "static"
	EdgeJNI            EdgeKind = "jni"
	EdgeReflect        EdgeKind = "reflect"
	EdgeDynamic        EdgeKind = "dynamic"
	EdgeVMHandler      EdgeKind = "vm_handler"
	EdgeDeobfRecovered EdgeKind = "deobf_recovered"

	// Behavior-oriented kinds used by the static skeleton extractor and by
	// analysts annotating cross-process / kernel / data-flow relationships.
	EdgeIPC      EdgeKind = "ipc"
	EdgeHook     EdgeKind = "hook"
	EdgeMemRW    EdgeKind = "mem_rw"
	EdgeSyscall  EdgeKind = "syscall"
	EdgeNetwork  EdgeKind = "network"
	EdgeDataFlow EdgeKind = "data_flow"
)

// Valid reports whether k is one of the known edge kinds.
func (k EdgeKind) Valid() bool {
	switch k {
	case EdgeStatic, EdgeJNI, EdgeReflect, EdgeDynamic, EdgeVMHandler, EdgeDeobfRecovered,
		EdgeIPC, EdgeHook, EdgeMemRW, EdgeSyscall, EdgeNetwork, EdgeDataFlow:
		return true
	}
	return false
}

// MaxAttributionIDs caps per-node/per-edge TaskIDs and IntentIDs slices.
const MaxAttributionIDs = 512

// Node is one function, method, handler, or package cluster in a call graph.
type Node struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Lang         MethodLang     `json:"lang"`
	Pkg          string         `json:"pkg,omitempty"`
	Addr         string         `json:"addr,omitempty"`
	FilePath     string         `json:"file_path,omitempty"`
	HitCount     int64          `json:"hit_count"`
	SourceTaskID int64          `json:"source_task_id,omitempty"`
	TaskIDs      []int64        `json:"task_ids,omitempty"`
	IntentIDs    []int64        `json:"intent_ids,omitempty"`
	Meta         map[string]any `json:"meta,omitempty"`
}

// DeepCopyMap returns a cycle-safe recursive deep copy of m.
func DeepCopyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	visited := make(map[uintptr]any)
	return deepCopyMapVisited(m, visited)
}

// DeepCopyValue returns a cycle-safe recursive deep copy of v.
func DeepCopyValue(v any) any {
	if v == nil {
		return nil
	}
	visited := make(map[uintptr]any)
	return deepCopyValueVisited(v, visited)
}

func deepCopyMapVisited(m map[string]any, visited map[uintptr]any) map[string]any {
	if m == nil {
		return nil
	}
	ptr := reflect.ValueOf(m).Pointer()
	if ptr != 0 {
		if prev, ok := visited[ptr]; ok {
			if prevMap, ok := prev.(map[string]any); ok {
				return prevMap
			}
		}
	}
	out := make(map[string]any, len(m))
	if ptr != 0 {
		visited[ptr] = out
	}
	for k, v := range m {
		out[k] = deepCopyValueVisited(v, visited)
	}
	return out
}

func deepCopyValueVisited(v any, visited map[uintptr]any) any {
	switch x := v.(type) {
	case nil, bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, uintptr,
		float32, float64, json.Number, time.Time:
		return x
	case map[string]any:
		return deepCopyMapVisited(x, visited)
	case []any:
		if x == nil {
			return nil
		}
		ptr := reflect.ValueOf(x).Pointer()
		if ptr != 0 && len(x) > 0 {
			if prev, ok := visited[ptr]; ok {
				if prevSlice, ok := prev.([]any); ok {
					return prevSlice
				}
			}
		}
		out := make([]any, len(x))
		if ptr != 0 && len(x) > 0 {
			visited[ptr] = out
		}
		for i, item := range x {
			out[i] = deepCopyValueVisited(item, visited)
		}
		return out
	case []string:
		if x == nil {
			return nil
		}
		out := make([]string, len(x))
		copy(out, x)
		return out
	case []int64:
		if x == nil {
			return nil
		}
		out := make([]int64, len(x))
		copy(out, x)
		return out
	case []int:
		if x == nil {
			return nil
		}
		out := make([]int, len(x))
		copy(out, x)
		return out
	case []float64:
		if x == nil {
			return nil
		}
		out := make([]float64, len(x))
		copy(out, x)
		return out
	case []byte:
		if x == nil {
			return nil
		}
		out := make([]byte, len(x))
		copy(out, x)
		return out
	case []map[string]any:
		if x == nil {
			return nil
		}
		out := make([]map[string]any, len(x))
		for i, item := range x {
			out[i] = deepCopyMapVisited(item, visited)
		}
		return out
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Map:
			if rv.IsNil() {
				return v
			}
			ptr := rv.Pointer()
			if ptr != 0 {
				if prev, ok := visited[ptr]; ok {
					return prev
				}
			}
			out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
			if ptr != 0 {
				visited[ptr] = out.Interface()
			}
			iter := rv.MapRange()
			for iter.Next() {
				val := deepCopyValueVisited(iter.Value().Interface(), visited)
				if val == nil {
					out.SetMapIndex(iter.Key(), reflect.Zero(rv.Type().Elem()))
				} else {
					out.SetMapIndex(iter.Key(), reflect.ValueOf(val))
				}
			}
			return out.Interface()
		case reflect.Slice:
			if rv.IsNil() {
				return v
			}
			ptr := rv.Pointer()
			if ptr != 0 && rv.Len() > 0 {
				if prev, ok := visited[ptr]; ok {
					return prev
				}
			}
			out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
			if ptr != 0 && rv.Len() > 0 {
				visited[ptr] = out.Interface()
			}
			for i := 0; i < rv.Len(); i++ {
				val := deepCopyValueVisited(rv.Index(i).Interface(), visited)
				if val != nil {
					out.Index(i).Set(reflect.ValueOf(val))
				}
			}
			return out.Interface()
		}
		return v
	}
}

// MergeInt64IDs unions, deduplicates, filters positive IDs, sorts ascending,
// and caps the slice at limit (defaults to MaxAttributionIDs when limit <= 0).
func MergeInt64IDs(existing, incoming []int64, extra ...int64) []int64 {
	return mergeInt64IDsLimit(existing, incoming, MaxAttributionIDs, extra...)
}

func mergeInt64IDsLimit(existing, incoming []int64, limit int, extra ...int64) []int64 {
	if limit <= 0 {
		limit = MaxAttributionIDs
	}
	seen := make(map[int64]struct{}, len(existing)+len(incoming)+len(extra))
	out := make([]int64, 0, len(existing)+len(incoming)+len(extra))
	add := func(v int64) {
		if v <= 0 {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, v := range existing {
		add(v)
	}
	for _, v := range incoming {
		add(v)
	}
	for _, v := range extra {
		add(v)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func cloneInt64Slice(in []int64) []int64 {
	if len(in) == 0 {
		return nil
	}
	out := make([]int64, len(in))
	copy(out, in)
	return out
}

func containsInt64(list []int64, target int64) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func cloneNode(n Node) Node {
	out := n
	out.TaskIDs = cloneInt64Slice(n.TaskIDs)
	out.IntentIDs = cloneInt64Slice(n.IntentIDs)
	if n.Meta != nil {
		out.Meta = DeepCopyMap(n.Meta)
	}
	return out
}

// Edge is one directed caller -> callee relationship.
type Edge struct {
	SrcID        string         `json:"src_id"`
	DstID        string         `json:"dst_id"`
	Kind         EdgeKind       `json:"kind"`
	HitCount     int64          `json:"hit_count"`
	FirstHitAt   *time.Time     `json:"first_hit_at,omitempty"`
	SampleArgs   string         `json:"sample_args,omitempty"`
	SourceTaskID int64          `json:"source_task_id,omitempty"`
	TaskIDs      []int64        `json:"task_ids,omitempty"`
	IntentIDs    []int64        `json:"intent_ids,omitempty"`
	Meta         map[string]any `json:"meta,omitempty"`
}

func cloneEdge(e Edge) Edge {
	out := e
	if e.FirstHitAt != nil {
		ts := e.FirstHitAt.UTC()
		out.FirstHitAt = &ts
	}
	out.TaskIDs = cloneInt64Slice(e.TaskIDs)
	out.IntentIDs = cloneInt64Slice(e.IntentIDs)
	if e.Meta != nil {
		out.Meta = DeepCopyMap(e.Meta)
	}
	return out
}

// EdgeKey uniquely identifies an edge in a graph.
type EdgeKey struct {
	SrcID string
	DstID string
	Kind  EdgeKind
}

// DynamicHit is one runtime execution observation from Frida Stalker, LLDB,
// x64dbg, or an emulator trace.
type DynamicHit struct {
	SrcID      string     `json:"src_id,omitempty"`
	DstID      string     `json:"dst_id"`
	Kind       EdgeKind   `json:"kind,omitempty"`
	Count      int64      `json:"count,omitempty"`
	Timestamp  time.Time  `json:"timestamp,omitempty"`
	SampleArgs string     `json:"sample_args,omitempty"`
	SrcName    string     `json:"src_name,omitempty"`
	SrcLang    MethodLang `json:"src_lang,omitempty"`
	SrcPkg     string     `json:"src_pkg,omitempty"`
	DstName    string     `json:"dst_name,omitempty"`
	DstLang    MethodLang `json:"dst_lang,omitempty"`
	DstPkg     string     `json:"dst_pkg,omitempty"`
	TaskID     int64      `json:"task_id,omitempty"`
	IntentID   int64      `json:"intent_id,omitempty"`
}

// ApplySummary summarizes the mutations made by ApplyDynamicHits.
type ApplySummary struct {
	NodesTouched int `json:"nodes_touched"`
	EdgesUpdated int `json:"edges_updated"`
	EdgesAdded   int `json:"edges_added"`
}

// Graph is a thread-safe hybrid static + dynamic call graph for one target.
type Graph struct {
	mu       sync.RWMutex
	targetID string
	nodes    map[string]*Node
	edges    map[EdgeKey]*Edge
	out      map[string]map[EdgeKey]struct{}
	in       map[string]map[EdgeKey]struct{}
}

// New creates an empty call graph scoped to targetID.
func New(targetID string) *Graph {
	return &Graph{
		targetID: targetID,
		nodes:    make(map[string]*Node),
		edges:    make(map[EdgeKey]*Edge),
		out:      make(map[string]map[EdgeKey]struct{}),
		in:       make(map[string]map[EdgeKey]struct{}),
	}
}

// TargetID returns the owning target identifier.
func (g *Graph) TargetID() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.targetID
}

// NodeCount returns the number of nodes in the graph.
func (g *Graph) NodeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.nodes)
}

// EdgeCount returns the number of directed edges in the graph.
func (g *Graph) EdgeCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.edges)
}

// Node returns a copy of the node with id, if present.
func (g *Graph) Node(id string) (Node, bool) {
	id = NormalizeNodeID(id)
	g.mu.RLock()
	defer g.mu.RUnlock()
	n, ok := g.nodes[id]
	if !ok {
		return Node{}, false
	}
	return cloneNode(*n), true
}

// Edge returns a copy of the edge matching (srcID, dstID, kind), if present.
func (g *Graph) Edge(srcID, dstID string, kind EdgeKind) (Edge, bool) {
	srcID = NormalizeNodeID(srcID)
	dstID = NormalizeNodeID(dstID)
	g.mu.RLock()
	defer g.mu.RUnlock()
	e, ok := g.edges[EdgeKey{SrcID: srcID, DstID: dstID, Kind: kind}]
	if !ok {
		return Edge{}, false
	}
	return cloneEdge(*e), true
}

// Nodes returns all nodes sorted deterministically by ID.
func (g *Graph) Nodes() []Node {
	g.mu.RLock()
	defer g.mu.RUnlock()
	res := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		res = append(res, cloneNode(*n))
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].ID < res[j].ID
	})
	return res
}

// Edges returns all edges sorted deterministically by (SrcID, DstID, Kind).
func (g *Graph) Edges() []Edge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	res := make([]Edge, 0, len(g.edges))
	for _, e := range g.edges {
		res = append(res, cloneEdge(*e))
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].SrcID != res[j].SrcID {
			return res[i].SrcID < res[j].SrcID
		}
		if res[i].DstID != res[j].DstID {
			return res[i].DstID < res[j].DstID
		}
		return res[i].Kind < res[j].Kind
	})
	return res
}

// Snapshot is the JSON-serializable representation of a Graph.
type Snapshot struct {
	TargetID  string `json:"target_id,omitempty"`
	Clustered bool   `json:"clustered,omitempty"`
	Nodes     []Node `json:"nodes"`
	Edges     []Edge `json:"edges"`
}

// Snapshot returns a deterministic, JSON-ready snapshot of the graph captured
// atomically under a single read lock.
func (g *Graph) Snapshot() Snapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()

	nodes := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodes = append(nodes, cloneNode(*n))
	}
	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].ID < nodes[j].ID
	})

	edges := make([]Edge, 0, len(g.edges))
	for _, e := range g.edges {
		edges = append(edges, cloneEdge(*e))
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].SrcID != edges[j].SrcID {
			return edges[i].SrcID < edges[j].SrcID
		}
		if edges[i].DstID != edges[j].DstID {
			return edges[i].DstID < edges[j].DstID
		}
		return edges[i].Kind < edges[j].Kind
	})

	return Snapshot{
		TargetID: g.targetID,
		Nodes:    nodes,
		Edges:    edges,
	}
}

// MarshalJSON serializes the graph as a deterministic Snapshot object.
func (g *Graph) MarshalJSON() ([]byte, error) {
	return json.Marshal(g.Snapshot())
}

// MergeStatic deduplicates and merges static nodes and edges from multiple
// analyzers (JADX, IDA, Ghidra, Blutter, etc.) into the graph without losing
// previously recorded dynamic hit counts.
func (g *Graph) MergeStatic(nodes []Node, edges []Edge) {
	g.mu.Lock()
	defer g.mu.Unlock()

	// Process already-canonical node IDs before non-canonical (e.g. spaced JNI
	// descriptor) duplicates so canonical rows establish primary metadata while
	// legacy duplicates backfill missing fields and union list metadata.
	var nonCanonical []Node
	for _, n := range nodes {
		normID := NormalizeNodeID(n.ID)
		if normID == "" {
			continue
		}
		if normID != n.ID {
			n.ID = normID
			n.Name = NormalizeJNIDescriptor(n.Name)
			nonCanonical = append(nonCanonical, n)
			continue
		}
		n.Name = NormalizeJNIDescriptor(n.Name)
		g.upsertNodeLocked(n)
	}
	for _, n := range nonCanonical {
		g.upsertNodeLocked(n)
	}
	for _, e := range edges {
		e.SrcID = NormalizeNodeID(e.SrcID)
		e.DstID = NormalizeNodeID(e.DstID)
		if e.SrcID == "" || e.DstID == "" {
			continue
		}
		if e.Kind == "" {
			e.Kind = EdgeStatic
		}
		if _, ok := g.nodes[e.SrcID]; !ok {
			g.upsertNodeLocked(Node{
				ID:           e.SrcID,
				Name:         e.SrcID,
				SourceTaskID: e.SourceTaskID,
				TaskIDs:      cloneInt64Slice(e.TaskIDs),
				IntentIDs:    cloneInt64Slice(e.IntentIDs),
			})
		}
		if _, ok := g.nodes[e.DstID]; !ok {
			g.upsertNodeLocked(Node{
				ID:           e.DstID,
				Name:         e.DstID,
				SourceTaskID: e.SourceTaskID,
				TaskIDs:      cloneInt64Slice(e.TaskIDs),
				IntentIDs:    cloneInt64Slice(e.IntentIDs),
			})
		}
		g.upsertEdgeLocked(e)
	}
}

func normalizeNodeFields(n *Node) {
	if n.HitCount < 0 {
		n.HitCount = 0
	} else if n.HitCount > MaxHitCount {
		n.HitCount = MaxHitCount
	}
	if n.SourceTaskID < 0 {
		n.SourceTaskID = 0
	}
	n.TaskIDs = MergeInt64IDs(n.TaskIDs, nil, n.SourceTaskID)
	if n.SourceTaskID == 0 && len(n.TaskIDs) > 0 {
		n.SourceTaskID = n.TaskIDs[0]
	}
	n.IntentIDs = MergeInt64IDs(n.IntentIDs, nil)
}

func normalizeEdgeFields(e *Edge) {
	if e.HitCount < 0 {
		e.HitCount = 0
	} else if e.HitCount > MaxHitCount {
		e.HitCount = MaxHitCount
	}
	if e.SourceTaskID < 0 {
		e.SourceTaskID = 0
	}
	e.TaskIDs = MergeInt64IDs(e.TaskIDs, nil, e.SourceTaskID)
	if e.SourceTaskID == 0 && len(e.TaskIDs) > 0 {
		e.SourceTaskID = e.TaskIDs[0]
	}
	e.IntentIDs = MergeInt64IDs(e.IntentIDs, nil)
}

func (g *Graph) upsertNodeLocked(in Node) {
	in.ID = NormalizeNodeID(in.ID)
	in.Name = NormalizeJNIDescriptor(in.Name)
	normalizeNodeFields(&in)
	existing, ok := g.nodes[in.ID]
	if !ok {
		cp := cloneNode(in)
		if cp.Name == "" {
			cp.Name = cp.ID
		}
		g.nodes[cp.ID] = &cp
		return
	}
	if in.Name != "" && (existing.Name == "" || existing.Name == existing.ID) {
		existing.Name = in.Name
	}
	if in.Lang != "" && existing.Lang == "" {
		existing.Lang = in.Lang
	}
	if in.Pkg != "" && existing.Pkg == "" {
		existing.Pkg = in.Pkg
	}
	if in.Addr != "" && existing.Addr == "" {
		existing.Addr = in.Addr
	}
	if in.FilePath != "" && existing.FilePath == "" {
		existing.FilePath = in.FilePath
	}
	if in.HitCount > existing.HitCount {
		existing.HitCount = in.HitCount
	}
	if existing.SourceTaskID == 0 && in.SourceTaskID > 0 {
		existing.SourceTaskID = in.SourceTaskID
	}
	existing.TaskIDs = MergeInt64IDs(existing.TaskIDs, in.TaskIDs, existing.SourceTaskID, in.SourceTaskID)
	existing.IntentIDs = MergeInt64IDs(existing.IntentIDs, in.IntentIDs)
	if len(in.Meta) > 0 {
		if existing.Meta == nil {
			existing.Meta = make(map[string]any, len(in.Meta))
		}
		for k, v := range in.Meta {
			if isEmptyMetaValue(v) {
				continue
			}
			old, exists := existing.Meta[k]
			switch {
			case !exists || isEmptyMetaValue(old):
				existing.Meta[k] = DeepCopyValue(v)
			case listMergeKeys[k]:
				existing.Meta[k] = mergeMetaList(old, v)
			}
		}
	}
}

// MergeEdge merges incoming edge metadata, hit counts, timestamps, and task/intent
// attribution into existing. Exported so PostgreSQL and memory stores share
// identical merge semantics.
func MergeEdge(existing *Edge, in Edge) {
	normalizeEdgeFields(&in)
	if in.HitCount > existing.HitCount {
		existing.HitCount = in.HitCount
	}
	if existing.HitCount > MaxHitCount {
		existing.HitCount = MaxHitCount
	}
	if in.FirstHitAt != nil {
		ts := in.FirstHitAt.UTC()
		if existing.FirstHitAt == nil || ts.Before(*existing.FirstHitAt) {
			existing.FirstHitAt = &ts
		}
	}
	if in.SampleArgs != "" && existing.SampleArgs == "" {
		existing.SampleArgs = in.SampleArgs
	}
	if existing.SourceTaskID == 0 && in.SourceTaskID > 0 {
		existing.SourceTaskID = in.SourceTaskID
	}
	existing.TaskIDs = MergeInt64IDs(existing.TaskIDs, in.TaskIDs, existing.SourceTaskID, in.SourceTaskID)
	existing.IntentIDs = MergeInt64IDs(existing.IntentIDs, in.IntentIDs)
	if len(in.Meta) > 0 {
		if existing.Meta == nil {
			existing.Meta = make(map[string]any, len(in.Meta))
		}
		for k, v := range in.Meta {
			if isEmptyMetaValue(v) {
				continue
			}
			old, has := existing.Meta[k]
			switch {
			case !has || isEmptyMetaValue(old):
				existing.Meta[k] = DeepCopyValue(v)
			case listMergeKeys[k]:
				existing.Meta[k] = mergeMetaList(old, v)
			case semanticOverrideKeys[k]:
				existing.Meta[k] = DeepCopyValue(v)
			}
		}
	}
}

func (g *Graph) upsertEdgeLocked(in Edge) {
	normalizeEdgeFields(&in)
	key := EdgeKey{SrcID: in.SrcID, DstID: in.DstID, Kind: in.Kind}
	existing, ok := g.edges[key]
	if !ok {
		cp := cloneEdge(in)
		g.edges[key] = &cp
		g.indexEdgeLocked(key)
		return
	}
	MergeEdge(existing, in)
}

func (g *Graph) indexEdgeLocked(key EdgeKey) {
	if g.out[key.SrcID] == nil {
		g.out[key.SrcID] = make(map[EdgeKey]struct{})
	}
	g.out[key.SrcID][key] = struct{}{}
	if g.in[key.DstID] == nil {
		g.in[key.DstID] = make(map[EdgeKey]struct{})
	}
	g.in[key.DstID][key] = struct{}{}
}

// ApplyDynamicHits replays runtime execution hits onto matching static nodes
// and edges. When a hit observes a caller -> callee pair that has no static
// edge (for example reflection, dynamic JNI registration, or a VM handler
// dispatch), it synthesizes a new EdgeDynamic edge and records its hit count.
func (g *Graph) ApplyDynamicHits(hits []DynamicHit) ApplySummary {
	g.mu.Lock()
	defer g.mu.Unlock()

	var summary ApplySummary
	touchedNodes := make(map[string]struct{})

	for _, hit := range hits {
		hit.SrcID = NormalizeNodeID(hit.SrcID)
		hit.DstID = NormalizeNodeID(hit.DstID)
		hit.SrcName = NormalizeJNIDescriptor(hit.SrcName)
		hit.DstName = NormalizeJNIDescriptor(hit.DstName)
		if hit.SrcID == "" && hit.DstID == "" {
			continue
		}
		count := clampHitCount(hit.Count)
		ts := hit.Timestamp.UTC()
		if hit.Timestamp.IsZero() {
			ts = time.Now().UTC()
		}

		if hit.SrcID != "" {
			src := g.ensureHitNodeLocked(hit.SrcID, hit.SrcName, hit.SrcLang, hit.SrcPkg)
			src.HitCount = addHitCount(src.HitCount, count)
			if hit.TaskID > 0 {
				if src.SourceTaskID == 0 {
					src.SourceTaskID = hit.TaskID
				}
				src.TaskIDs = MergeInt64IDs(src.TaskIDs, nil, hit.TaskID)
			}
			if hit.IntentID > 0 {
				src.IntentIDs = MergeInt64IDs(src.IntentIDs, nil, hit.IntentID)
			}
			touchedNodes[hit.SrcID] = struct{}{}
		}
		if hit.DstID != "" {
			dst := g.ensureHitNodeLocked(hit.DstID, hit.DstName, hit.DstLang, hit.DstPkg)
			if hit.DstID != hit.SrcID {
				dst.HitCount = addHitCount(dst.HitCount, count)
			}
			if hit.TaskID > 0 {
				if dst.SourceTaskID == 0 {
					dst.SourceTaskID = hit.TaskID
				}
				dst.TaskIDs = MergeInt64IDs(dst.TaskIDs, nil, hit.TaskID)
			}
			if hit.IntentID > 0 {
				dst.IntentIDs = MergeInt64IDs(dst.IntentIDs, nil, hit.IntentID)
			}
			touchedNodes[hit.DstID] = struct{}{}
		}

		if hit.SrcID != "" && hit.DstID != "" {
			targetEdge := g.findEdgeForHitLocked(hit.SrcID, hit.DstID, hit.Kind)
			if targetEdge != nil {
				targetEdge.HitCount = addHitCount(targetEdge.HitCount, count)
				if targetEdge.FirstHitAt == nil || ts.Before(*targetEdge.FirstHitAt) {
					tCopy := ts
					targetEdge.FirstHitAt = &tCopy
				}
				if hit.SampleArgs != "" {
					targetEdge.SampleArgs = hit.SampleArgs
				}
				if hit.TaskID > 0 {
					if targetEdge.SourceTaskID == 0 {
						targetEdge.SourceTaskID = hit.TaskID
					}
					targetEdge.TaskIDs = MergeInt64IDs(targetEdge.TaskIDs, nil, hit.TaskID)
				}
				if hit.IntentID > 0 {
					targetEdge.IntentIDs = MergeInt64IDs(targetEdge.IntentIDs, nil, hit.IntentID)
				}
				summary.EdgesUpdated++
			} else {
				kind := hit.Kind
				if kind == "" {
					kind = EdgeDynamic
				}
				tCopy := ts
				newEdge := Edge{
					SrcID:        hit.SrcID,
					DstID:        hit.DstID,
					Kind:         kind,
					HitCount:     count,
					FirstHitAt:   &tCopy,
					SampleArgs:   hit.SampleArgs,
					SourceTaskID: hit.TaskID,
					TaskIDs:      MergeInt64IDs(nil, nil, hit.TaskID),
					IntentIDs:    MergeInt64IDs(nil, nil, hit.IntentID),
				}
				key := EdgeKey{SrcID: newEdge.SrcID, DstID: newEdge.DstID, Kind: newEdge.Kind}
				g.edges[key] = &newEdge
				g.indexEdgeLocked(key)
				summary.EdgesAdded++
			}
		}
	}

	summary.NodesTouched = len(touchedNodes)
	return summary
}

func (g *Graph) ensureHitNodeLocked(id, name string, lang MethodLang, pkg string) *Node {
	if existing, ok := g.nodes[id]; ok {
		if name != "" && (existing.Name == "" || existing.Name == existing.ID) {
			existing.Name = name
		}
		if lang != "" && existing.Lang == "" {
			existing.Lang = lang
		}
		if pkg != "" && existing.Pkg == "" {
			existing.Pkg = pkg
		}
		return existing
	}
	if name == "" {
		name = id
	}
	n := &Node{
		ID:   id,
		Name: name,
		Lang: lang,
		Pkg:  pkg,
	}
	g.nodes[id] = n
	return n
}

func (g *Graph) findEdgeForHitLocked(srcID, dstID string, preferredKind EdgeKind) *Edge {
	if preferredKind != "" {
		// Strict kind match: when the caller specifies an explicit edge kind
		// (e.g. EdgeNetwork / EdgeMemRW / EdgeDynamic), never hijack an
		// unrelated existing EdgeStatic edge.
		if e, ok := g.edges[EdgeKey{SrcID: srcID, DstID: dstID, Kind: preferredKind}]; ok {
			return e
		}
		return nil
	}
	// Look for any existing edge connecting srcID -> dstID with deterministic priority.
	outKeys := g.out[srcID]
	if len(outKeys) == 0 {
		return nil
	}
	var matching []EdgeKey
	for k := range outKeys {
		if k.DstID == dstID {
			matching = append(matching, k)
		}
	}
	if len(matching) == 0 {
		return nil
	}
	sort.Slice(matching, func(i, j int) bool {
		pi, pj := edgeKindPriority(matching[i].Kind), edgeKindPriority(matching[j].Kind)
		if pi != pj {
			return pi < pj
		}
		return matching[i].Kind < matching[j].Kind
	})
	return g.edges[matching[0]]
}

func edgeKindPriority(k EdgeKind) int {
	switch k {
	case EdgeJNI:
		return 0
	case EdgeStatic:
		return 1
	case EdgeReflect:
		return 2
	case EdgeVMHandler:
		return 3
	case EdgeDeobfRecovered:
		return 4
	case EdgeDynamic:
		return 5
	case EdgeIPC:
		return 6
	case EdgeHook:
		return 7
	case EdgeMemRW:
		return 8
	case EdgeSyscall:
		return 9
	case EdgeNetwork:
		return 10
	case EdgeDataFlow:
		return 11
	default:
		return 12
	}
}

// ShortestPath finds a shortest directed call chain from srcID to dstID via
// deterministic BFS. It returns the ordered node IDs, the traversed edges, and
// whether a path was found.
func (g *Graph) ShortestPath(srcID, dstID string) ([]string, []Edge, bool) {
	srcID = NormalizeNodeID(srcID)
	dstID = NormalizeNodeID(dstID)
	g.mu.RLock()
	defer g.mu.RUnlock()

	if _, ok := g.nodes[srcID]; !ok {
		return nil, nil, false
	}
	if _, ok := g.nodes[dstID]; !ok {
		return nil, nil, false
	}
	if srcID == dstID {
		return []string{srcID}, nil, true
	}

	visited := map[string]bool{srcID: true}
	parent := make(map[string]bfsStep)
	queue := []string{srcID}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		outKeys := g.sortedOutKeysLocked(cur)
		for _, k := range outKeys {
			next := k.DstID
			if visited[next] {
				continue
			}
			visited[next] = true
			parent[next] = bfsStep{prev: cur, edge: cloneEdge(*g.edges[k])}
			if next == dstID {
				return reconstructPath(srcID, dstID, parent)
			}
			queue = append(queue, next)
		}
	}
	return nil, nil, false
}

func (g *Graph) sortedOutKeysLocked(nodeID string) []EdgeKey {
	outSet := g.out[nodeID]
	keys := make([]EdgeKey, 0, len(outSet))
	for k := range outSet {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].DstID != keys[j].DstID {
			return keys[i].DstID < keys[j].DstID
		}
		return edgeKindPriority(keys[i].Kind) < edgeKindPriority(keys[j].Kind)
	})
	return keys
}

// bfsStep records how BFS reached a node so the path can be rebuilt backwards.
// Package-level (not function-local) so reconstructPath can share the type.
type bfsStep struct {
	prev string
	edge Edge
}

func reconstructPath(srcID, dstID string, parent map[string]bfsStep) ([]string, []Edge, bool) {
	var revNodes []string
	var revEdges []Edge
	cur := dstID
	for cur != srcID {
		st, ok := parent[cur]
		if !ok {
			return nil, nil, false
		}
		revNodes = append(revNodes, cur)
		revEdges = append(revEdges, st.edge)
		cur = st.prev
	}
	revNodes = append(revNodes, srcID)

	nodes := make([]string, len(revNodes))
	for i := range revNodes {
		nodes[i] = revNodes[len(revNodes)-1-i]
	}
	edges := make([]Edge, len(revEdges))
	for i := range revEdges {
		edges[i] = revEdges[len(revEdges)-1-i]
	}
	return nodes, edges, true
}

// ClusteredGraph is a collapsed graph view produced by ClusterByPackage for
// rendering large call graphs in @antv/g6.
type ClusteredGraph struct {
	TargetID      string `json:"target_id,omitempty"`
	Clustered     bool   `json:"clustered"`
	OriginalNodes int    `json:"original_nodes"`
	OriginalEdges int    `json:"original_edges"`
	MaxNodes      int    `json:"max_nodes"`
	Nodes         []Node `json:"nodes"`
	Edges         []Edge `json:"edges"`
}

// ClusterByPackage aggregates nodes by package when the graph exceeds maxNodes,
// producing a collapsed overview suitable for @antv/g6. If the distinct package
// count still exceeds maxNodes, package prefixes are progressively coarsened
// (e.g. com.example.a.b -> com.example.a) until within budget or irreducible.
func (g *Graph) ClusterByPackage(maxNodes int) ClusteredGraph {
	g.mu.RLock()
	defer g.mu.RUnlock()

	origNodes := len(g.nodes)
	origEdges := len(g.edges)
	if maxNodes <= 0 || origNodes <= maxNodes {
		nodes := make([]Node, 0, origNodes)
		for _, n := range g.nodes {
			nodes = append(nodes, cloneNode(*n))
		}
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
		edges := make([]Edge, 0, origEdges)
		for _, e := range g.edges {
			edges = append(edges, cloneEdge(*e))
		}
		sort.Slice(edges, func(i, j int) bool {
			if edges[i].SrcID != edges[j].SrcID {
				return edges[i].SrcID < edges[j].SrcID
			}
			if edges[i].DstID != edges[j].DstID {
				return edges[i].DstID < edges[j].DstID
			}
			return edges[i].Kind < edges[j].Kind
		})
		return ClusteredGraph{
			TargetID:      g.targetID,
			Clustered:     false,
			OriginalNodes: origNodes,
			OriginalEdges: origEdges,
			MaxNodes:      maxNodes,
			Nodes:         nodes,
			Edges:         edges,
		}
	}

	// Map each node to its package label and iteratively coarsen depth if needed.
	nodePkg := make(map[string]string, origNodes)
	maxDepth := 0
	for id, n := range g.nodes {
		pkg := effectivePackage(n)
		nodePkg[id] = pkg
		if d := packageDepth(pkg); d > maxDepth {
			maxDepth = d
		}
	}

	distinct := countDistinctValues(nodePkg)
	for depth := maxDepth - 1; distinct > maxNodes && depth >= 1; depth-- {
		for id, pkg := range nodePkg {
			nodePkg[id] = truncatePackage(pkg, depth)
		}
		distinct = countDistinctValues(nodePkg)
	}

	type clusterAcc struct {
		pkg           string
		memberCount   int
		hitCount      int64
		internalEdges int
		langCounts    map[MethodLang]int
	}
	clusters := make(map[string]*clusterAcc, distinct)
	for id, n := range g.nodes {
		pkg := nodePkg[id]
		acc, ok := clusters[pkg]
		if !ok {
			acc = &clusterAcc{
				pkg:        pkg,
				langCounts: make(map[MethodLang]int),
			}
			clusters[pkg] = acc
		}
		acc.memberCount++
		acc.hitCount = addHitCount(acc.hitCount, n.HitCount)
		if n.Lang != "" {
			acc.langCounts[n.Lang]++
		}
	}

	sortedEdges := make([]*Edge, 0, len(g.edges))
	for _, e := range g.edges {
		sortedEdges = append(sortedEdges, e)
	}
	sort.Slice(sortedEdges, func(i, j int) bool {
		if sortedEdges[i].SrcID != sortedEdges[j].SrcID {
			return sortedEdges[i].SrcID < sortedEdges[j].SrcID
		}
		if sortedEdges[i].DstID != sortedEdges[j].DstID {
			return sortedEdges[i].DstID < sortedEdges[j].DstID
		}
		return sortedEdges[i].Kind < sortedEdges[j].Kind
	})

	edgeMap := make(map[EdgeKey]*Edge)
	for _, e := range sortedEdges {
		srcPkg := nodePkg[e.SrcID]
		dstPkg := nodePkg[e.DstID]
		if srcPkg == dstPkg {
			if acc := clusters[srcPkg]; acc != nil {
				acc.internalEdges++
			}
			continue
		}
		key := EdgeKey{
			SrcID: "pkg:" + srcPkg,
			DstID: "pkg:" + dstPkg,
			Kind:  e.Kind,
		}
		agg, ok := edgeMap[key]
		if !ok {
			cp := Edge{
				SrcID:      key.SrcID,
				DstID:      key.DstID,
				Kind:       key.Kind,
				HitCount:   e.HitCount,
				SampleArgs: e.SampleArgs,
			}
			if e.FirstHitAt != nil {
				ts := e.FirstHitAt.UTC()
				cp.FirstHitAt = &ts
			}
			edgeMap[key] = &cp
			continue
		}
		agg.HitCount = addHitCount(agg.HitCount, e.HitCount)
		if e.FirstHitAt != nil {
			ts := e.FirstHitAt.UTC()
			if agg.FirstHitAt == nil || ts.Before(*agg.FirstHitAt) {
				agg.FirstHitAt = &ts
			}
		}
		if agg.SampleArgs == "" && e.SampleArgs != "" {
			agg.SampleArgs = e.SampleArgs
		}
	}

	outNodes := make([]Node, 0, len(clusters))
	for pkg, acc := range clusters {
		outNodes = append(outNodes, Node{
			ID:       "pkg:" + pkg,
			Name:     pkg,
			Lang:     dominantLang(acc.langCounts),
			Pkg:      pkg,
			HitCount: acc.hitCount,
			Meta: map[string]any{
				"cluster":        true,
				"member_count":   acc.memberCount,
				"internal_edges": acc.internalEdges,
			},
		})
	}
	sort.Slice(outNodes, func(i, j int) bool { return outNodes[i].ID < outNodes[j].ID })

	outEdges := make([]Edge, 0, len(edgeMap))
	for _, e := range edgeMap {
		outEdges = append(outEdges, cloneEdge(*e))
	}
	sort.Slice(outEdges, func(i, j int) bool {
		if outEdges[i].SrcID != outEdges[j].SrcID {
			return outEdges[i].SrcID < outEdges[j].SrcID
		}
		if outEdges[i].DstID != outEdges[j].DstID {
			return outEdges[i].DstID < outEdges[j].DstID
		}
		return outEdges[i].Kind < outEdges[j].Kind
	})

	return ClusteredGraph{
		TargetID:      g.targetID,
		Clustered:     true,
		OriginalNodes: origNodes,
		OriginalEdges: origEdges,
		MaxNodes:      maxNodes,
		Nodes:         outNodes,
		Edges:         outEdges,
	}
}

func effectivePackage(n *Node) string {
	if strings.TrimSpace(n.Pkg) != "" {
		return strings.TrimSpace(n.Pkg)
	}
	if n.Lang != "" {
		return string(n.Lang)
	}
	return "(default)"
}

func packageDepth(pkg string) int {
	if pkg == "" {
		return 0
	}
	sep := packageSeparator(pkg)
	if sep == "" {
		return 1
	}
	return len(strings.Split(pkg, sep))
}

func truncatePackage(pkg string, depth int) string {
	sep := packageSeparator(pkg)
	if sep == "" {
		return pkg
	}
	parts := strings.Split(pkg, sep)
	if len(parts) <= depth {
		return pkg
	}
	return strings.Join(parts[:depth], sep)
}

func packageSeparator(pkg string) string {
	if strings.Contains(pkg, ".") {
		return "."
	}
	if strings.Contains(pkg, "/") {
		return "/"
	}
	if strings.Contains(pkg, "::") {
		return "::"
	}
	return ""
}

func countDistinctValues(m map[string]string) int {
	seen := make(map[string]struct{}, len(m))
	for _, v := range m {
		seen[v] = struct{}{}
	}
	return len(seen)
}

func dominantLang(counts map[MethodLang]int) MethodLang {
	var best MethodLang
	bestCount := -1
	for lang, c := range counts {
		if c > bestCount || (c == bestCount && lang < best) {
			best = lang
			bestCount = c
		}
	}
	return best
}

// SubgraphAround extracts the local k-hop neighborhood (both incoming callers
// and outgoing callees) around nodeID for interactive @xyflow/react rendering.
// All directed edges whose endpoints are both within the extracted node set are
// preserved.
func (g *Graph) SubgraphAround(nodeID string, depth int) *Graph {
	nodeID = NormalizeNodeID(nodeID)
	g.mu.RLock()
	defer g.mu.RUnlock()

	sub := New(g.targetID)
	if _, ok := g.nodes[nodeID]; !ok {
		return sub
	}
	if depth < 0 {
		depth = 0
	}

	type item struct {
		id   string
		dist int
	}
	included := map[string]bool{nodeID: true}
	queue := []item{{id: nodeID, dist: 0}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.dist >= depth {
			continue
		}
		for k := range g.out[cur.id] {
			if !included[k.DstID] {
				included[k.DstID] = true
				queue = append(queue, item{id: k.DstID, dist: cur.dist + 1})
			}
		}
		for k := range g.in[cur.id] {
			if !included[k.SrcID] {
				included[k.SrcID] = true
				queue = append(queue, item{id: k.SrcID, dist: cur.dist + 1})
			}
		}
	}

	for id := range included {
		sub.upsertNodeLocked(cloneNode(*g.nodes[id]))
	}
	for _, e := range g.edges {
		if included[e.SrcID] && included[e.DstID] {
			sub.upsertEdgeLocked(cloneEdge(*e))
		}
	}
	return sub
}

// Limits for DynamicHit values arriving from tracers over HTTP. They keep a
// single bad report from poisoning a target's graph: before them, one hit with
// count=MaxInt64 made every later hit on that node fail with "bigint out of
// range" in Postgres (and wrap negative in memory).
const (
	// MaxHitCountPerEvent caps one DynamicHit.Count. Tracers batch at most a
	// few thousand calls per report.
	MaxHitCountPerEvent int64 = 1_000_000
	// MaxHitCount saturates stored counters. MaxHitCount+MaxHitCountPerEvent
	// still fits in int64/BIGINT, so the add itself can never overflow.
	MaxHitCount int64 = 1 << 62
	// MaxHitIDLen bounds node IDs (also the Postgres primary-key columns,
	// whose btree entries fail above ~2.7 KB).
	MaxHitIDLen = 512
	// MaxHitLabelLen bounds names, packages, languages and edge kinds.
	MaxHitLabelLen = 512
	// MaxHitSampleArgsLen bounds the sample-arguments preview kept per edge.
	MaxHitSampleArgsLen = 4096
)

// ErrInvalidHit marks a DynamicHit rejected by NormalizeHit; callers map it
// to HTTP 400.
var ErrInvalidHit = errors.New("invalid dynamic hit")

// NormalizeHit validates IDs and clamps every other field of an untrusted hit.
// IDs are rejected rather than truncated: two different long IDs truncated to
// the same prefix would silently merge unrelated nodes.
func NormalizeHit(h DynamicHit) (DynamicHit, error) {
	for _, id := range []struct{ field, v string }{{"src_id", h.SrcID}, {"dst_id", h.DstID}} {
		if len(id.v) > MaxHitIDLen {
			return h, fmt.Errorf("%w: %s is %d bytes, max %d", ErrInvalidHit, id.field, len(id.v), MaxHitIDLen)
		}
		if strings.ContainsRune(id.v, 0) || !utf8.ValidString(id.v) {
			return h, fmt.Errorf("%w: %s must be valid UTF-8 without NUL bytes", ErrInvalidHit, id.field)
		}
	}
	h.SrcID = NormalizeNodeID(h.SrcID)
	h.DstID = NormalizeNodeID(h.DstID)
	if h.SrcID == "" && h.DstID == "" {
		return h, fmt.Errorf("%w: src_id or dst_id is required", ErrInvalidHit)
	}
	h.Count = clampHitCount(h.Count)
	h.Kind = EdgeKind(cleanHitText(string(h.Kind), MaxHitLabelLen))
	h.SrcName = NormalizeJNIDescriptor(cleanHitText(h.SrcName, MaxHitLabelLen))
	h.DstName = NormalizeJNIDescriptor(cleanHitText(h.DstName, MaxHitLabelLen))
	h.SrcPkg = cleanHitText(h.SrcPkg, MaxHitLabelLen)
	h.DstPkg = cleanHitText(h.DstPkg, MaxHitLabelLen)
	h.SrcLang = MethodLang(cleanHitText(string(h.SrcLang), MaxHitLabelLen))
	h.DstLang = MethodLang(cleanHitText(string(h.DstLang), MaxHitLabelLen))
	h.SampleArgs = cleanHitText(h.SampleArgs, MaxHitSampleArgsLen)
	return h, nil
}

func clampHitCount(n int64) int64 {
	switch {
	case n <= 0:
		return 1
	case n > MaxHitCountPerEvent:
		return MaxHitCountPerEvent
	default:
		return n
	}
}

// addHitCount accumulates with saturation at MaxHitCount.
func addHitCount(total, n int64) int64 {
	if total < 0 {
		total = 0
	}
	if total >= MaxHitCount-n {
		return MaxHitCount
	}
	return total + n
}

// cleanHitText drops NUL bytes (Postgres TEXT/JSONB reject them) and cuts to
// maxBytes on a rune boundary so the result stays valid UTF-8.
func cleanHitText(s string, maxBytes int) string {
	if strings.ContainsRune(s, 0) {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// ---------------------------------------------------------------------------
// Cross-layer swimlanes and behavior sinks
// ---------------------------------------------------------------------------

// NodeLayer is one of the five swimlanes used to lay out a cross-layer graph:
// entry -> app (Java/ObjC/.NET/...) -> bridge (JNI/ObjC runtime/exports) ->
// native module code -> behavior sink.
type NodeLayer string

const (
	LayerEntry  NodeLayer = "entry"
	LayerApp    NodeLayer = "app"
	LayerBridge NodeLayer = "bridge"
	LayerNative NodeLayer = "native"
	LayerSink   NodeLayer = "sink"
)

// AllNodeLayers returns the swimlanes in render order (left to right).
func AllNodeLayers() []NodeLayer {
	return []NodeLayer{LayerEntry, LayerApp, LayerBridge, LayerNative, LayerSink}
}

// Valid reports whether l is one of the five known swimlanes.
func (l NodeLayer) Valid() bool {
	switch l {
	case LayerEntry, LayerApp, LayerBridge, LayerNative, LayerSink:
		return true
	}
	return false
}

// ParseNodeLayer normalizes a user/LLM-supplied layer string. It accepts the
// canonical values case-insensitively plus a few common aliases.
func ParseNodeLayer(s string) (NodeLayer, bool) {
	v := strings.ToLower(strings.TrimSpace(s))
	switch v {
	case "entry", "entrypoint", "entry_point":
		return LayerEntry, true
	case "app", "application", "java", "managed":
		return LayerApp, true
	case "bridge", "jni", "jni_bridge":
		return LayerBridge, true
	case "native", "so", "binary":
		return LayerNative, true
	case "sink", "behavior":
		return LayerSink, true
	}
	return "", false
}

// BehaviorKind is one of ten target-agnostic behavior sink categories. The
// same categories apply to Android .so, Windows PE and Apple Mach-O targets.
type BehaviorKind string

const (
	BehaviorMemory       BehaviorKind = "memory"
	BehaviorProcess      BehaviorKind = "process"
	BehaviorHook         BehaviorKind = "hook"
	BehaviorNetwork      BehaviorKind = "network"
	BehaviorCrypto       BehaviorKind = "crypto"
	BehaviorStorage      BehaviorKind = "storage"
	BehaviorIPC          BehaviorKind = "ipc"
	BehaviorDevice       BehaviorKind = "device"
	BehaviorUIRender     BehaviorKind = "ui_render"
	BehaviorKernelDriver BehaviorKind = "kernel_driver"
)

// AllBehaviorKinds returns the ten behavior categories in triage priority
// order (most security-relevant first).
func AllBehaviorKinds() []BehaviorKind {
	return []BehaviorKind{
		BehaviorHook, BehaviorMemory, BehaviorProcess, BehaviorKernelDriver, BehaviorNetwork,
		BehaviorCrypto, BehaviorIPC, BehaviorStorage, BehaviorDevice, BehaviorUIRender,
	}
}

// Valid reports whether b is one of the ten known behavior categories.
func (b BehaviorKind) Valid() bool {
	switch b {
	case BehaviorMemory, BehaviorProcess, BehaviorHook, BehaviorNetwork, BehaviorCrypto,
		BehaviorStorage, BehaviorIPC, BehaviorDevice, BehaviorUIRender, BehaviorKernelDriver:
		return true
	}
	return false
}

// ParseBehaviorKind normalizes a behavior string ("UI-Render", "kernel",
// "net", ...) to a canonical BehaviorKind.
func ParseBehaviorKind(s string) (BehaviorKind, bool) {
	v := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "-", "_")
	switch v {
	case "memory", "mem", "mem_rw":
		return BehaviorMemory, true
	case "process", "proc":
		return BehaviorProcess, true
	case "hook", "hooking":
		return BehaviorHook, true
	case "network", "net":
		return BehaviorNetwork, true
	case "crypto", "cryptography":
		return BehaviorCrypto, true
	case "storage", "file", "fs":
		return BehaviorStorage, true
	case "ipc":
		return BehaviorIPC, true
	case "device", "hardware":
		return BehaviorDevice, true
	case "ui_render", "ui", "render", "uirender":
		return BehaviorUIRender, true
	case "kernel_driver", "kernel", "driver", "syscall":
		return BehaviorKernelDriver, true
	}
	return "", false
}

// layerLabelZH / behaviorLabelZH are the human labels used in reports.
var layerLabelZH = map[NodeLayer]string{
	LayerEntry:  "入口层",
	LayerApp:    "应用层",
	LayerBridge: "桥接层",
	LayerNative: "原生层",
	LayerSink:   "行为 Sink 层",
}

var behaviorLabelZH = map[BehaviorKind]string{
	BehaviorMemory:       "内存读写",
	BehaviorProcess:      "进程/动态加载",
	BehaviorHook:         "Hook/注入",
	BehaviorNetwork:      "网络通信",
	BehaviorCrypto:       "加解密/摘要",
	BehaviorStorage:      "文件/存储",
	BehaviorIPC:          "进程间通信",
	BehaviorDevice:       "设备/环境探测",
	BehaviorUIRender:     "UI/渲染",
	BehaviorKernelDriver: "内核/驱动交互",
}

// BehaviorLabelZH returns the Chinese display label for b (or b itself).
func BehaviorLabelZH(b BehaviorKind) string {
	if s, ok := behaviorLabelZH[b]; ok {
		return s
	}
	return string(b)
}

// NodeBehavior returns the behavior category recorded in n.Meta["behavior"].
func NodeBehavior(n Node) (BehaviorKind, bool) {
	return ParseBehaviorKind(metaString(n.Meta, "behavior"))
}

// InferLayer returns the swimlane of n. An explicit Meta["layer"] wins; then
// is_entry / is_sink / behavior / JNI bridge markers; then the ID prefix
// convention of the static extractor; finally the node language.
func InferLayer(n Node) NodeLayer {
	if l, ok := ParseNodeLayer(metaString(n.Meta, "layer")); ok {
		return l
	}
	if metaBool(n.Meta, "is_entry") {
		return LayerEntry
	}
	if metaBool(n.Meta, "is_sink") {
		return LayerSink
	}
	if _, ok := NodeBehavior(n); ok {
		return LayerSink
	}
	if metaBool(n.Meta, "is_jni_bridge") || strings.HasPrefix(n.Name, "Java_") ||
		n.Name == "JNI_OnLoad" || n.Name == "JNI_OnUnload" {
		return LayerBridge
	}
	switch {
	case strings.HasPrefix(n.ID, "entry:"):
		return LayerEntry
	case strings.HasPrefix(n.ID, "sink:"):
		return LayerSink
	case strings.HasPrefix(n.ID, "bridge:"), strings.HasPrefix(n.ID, "jni:"):
		return LayerBridge
	}
	switch n.Lang {
	case LangNative, LangPENative:
		return LayerNative
	}
	return LayerApp
}

func metaString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func metaBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	case float64:
		return v != 0
	case int:
		return v != 0
	}
	return false
}

// metaStrings flattens a []string / []any / string meta value to strings.
func metaStrings(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	var out []string
	for _, v := range toAnySlice(m[key]) {
		switch x := v.(type) {
		case string:
			if x != "" {
				out = append(out, x)
			}
		case map[string]any:
			b, err := json.Marshal(x)
			if err == nil {
				out = append(out, string(b))
			}
		default:
			out = append(out, fmt.Sprint(x))
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Feature flows and path queries
// ---------------------------------------------------------------------------

// FeatureFlow is a human-readable "feature slice": an entry -> ... -> sink
// chain grouped by behavior, e.g. "网络通信链路".
type FeatureFlow struct {
	ID           string    `json:"id"`
	Title        string    `json:"title"`
	Summary      string    `json:"summary,omitempty"`
	Category     string    `json:"category,omitempty"`
	EntryNodeID  string    `json:"entry_node_id,omitempty"`
	SinkNodeIDs  []string  `json:"sink_node_ids,omitempty"`
	NodeIDs      []string  `json:"node_ids,omitempty"`
	Steps        FlowSteps `json:"steps,omitempty"`
	SourceTaskID int64     `json:"source_task_id,omitempty"`
	TaskIDs      []int64   `json:"task_ids,omitempty"`
	IntentIDs    []int64   `json:"intent_ids,omitempty"`
}

// FlowSteps is the ordered, human-readable step list of a FeatureFlow. It
// always marshals as a plain JSON string array (what the web UI and stored
// rows expect), but unmarshals leniently: LLM agents regularly send
// [{"order":1,"action":"点击登录","detail":"..."}] instead of strings, and a
// strict []string turned every such upsert into a hard JSON error (Task #2
// failed 8 upserts this way). Objects are flattened into one readable line
// rather than rejected.
type FlowSteps []string

// UnmarshalJSON accepts null, a string array, an array mixing strings and
// objects/numbers, a single multi-line string, or a single step object.
func (s *FlowSteps) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("flow steps: %w", err)
	}
	switch v := raw.(type) {
	case nil:
		*s = nil
	case string:
		// One string with several lines is a common shorthand for a list.
		var out FlowSteps
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				out = append(out, line)
			}
		}
		*s = out
	case []any:
		out := make(FlowSteps, 0, len(v))
		for _, item := range v {
			if text := formatFlowStep(item); text != "" {
				out = append(out, text)
			}
		}
		*s = out
	default:
		if text := formatFlowStep(v); text != "" {
			*s = FlowSteps{text}
		} else {
			*s = nil
		}
	}
	return nil
}

// Key groups searched (in order) when flattening a step object. The first
// non-empty key of each group wins.
var (
	flowStepOrderKeys  = []string{"step", "order", "index", "seq", "no", "number"}
	flowStepTitleKeys  = []string{"title", "name", "action", "summary", "label"}
	flowStepDetailKeys = []string{"detail", "details", "description", "desc", "evidence", "note"}
	flowStepNodeKeys   = []string{"node_id", "node", "function", "method", "symbol"}
)

// formatFlowStep renders one step element as text, e.g.
// {"order":1,"action":"点击登录","detail":"调用 NativeGuard.nativeCheckCardPrefix"}
// -> "1. 点击登录 — 调用 NativeGuard.nativeCheckCardPrefix".
func formatFlowStep(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return formatFlowStepObject(x)
	default:
		return flowStepScalar(x)
	}
}

func formatFlowStepObject(m map[string]any) string {
	pick := func(keys []string) (string, string) {
		for _, k := range keys {
			if text := flowStepScalar(m[k]); text != "" {
				return k, text
			}
		}
		return "", ""
	}
	_, order := pick(flowStepOrderKeys)
	_, title := pick(flowStepTitleKeys)
	_, node := pick(flowStepNodeKeys)
	var details []string
	for _, k := range flowStepDetailKeys {
		if text := flowStepScalar(m[k]); text != "" && text != title && !containsString(details, text) {
			details = append(details, text)
		}
	}
	if title == "" && len(details) > 0 {
		title, details = details[0], details[1:]
	}
	if title == "" && node != "" {
		title, node = node, ""
	}
	if title == "" {
		// Nothing recognizable: keep the information instead of dropping it.
		// json.Marshal sorts map keys, so the output is deterministic.
		if len(m) == 0 {
			return ""
		}
		b, err := json.Marshal(m)
		if err != nil {
			return ""
		}
		return string(b)
	}
	var b strings.Builder
	if order != "" {
		b.WriteString(strings.TrimSuffix(order, "."))
		b.WriteString(". ")
	}
	b.WriteString(title)
	tail := strings.Join(details, "；")
	if node != "" && !strings.Contains(tail, node) && !strings.Contains(title, node) {
		if tail != "" {
			tail += " "
		}
		tail += "[" + node + "]"
	}
	if tail != "" {
		b.WriteString(" — ")
		b.WriteString(tail)
	}
	return b.String()
}

// flowStepScalar stringifies one field value of a step object.
func flowStepScalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		// "4.0" and 4 are the same step number; keep huge/odd literals verbatim.
		if f, err := x.Float64(); err == nil && f == float64(int64(f)) {
			return strconvFloat(f)
		}
		return x.String()
	case float64:
		return strconvFloat(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			if text := formatFlowStep(item); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		return formatFlowStepObject(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func strconvFloat(f float64) string {
	if f == float64(int64(f)) {
		return fmt.Sprintf("%d", int64(f))
	}
	return fmt.Sprintf("%g", f)
}

// PathResult is one simple directed path returned by FindPaths.
type PathResult struct {
	NodeIDs []string `json:"node_ids"`
	Edges   []Edge   `json:"edges"`
	Length  int      `json:"length"`
}

const (
	defaultPathDepth = 12
	maxPathDepth     = 20
	defaultPathLimit = 8
	maxPathLimit     = 32
	// pathSearchBudget caps partial paths enqueued per query so a dense or
	// cyclic graph cannot blow up memory/CPU (simple-path enumeration is
	// exponential in the worst case).
	pathSearchBudget = 50_000
)

func clampPathBounds(maxDepth, limit int) (int, int) {
	switch {
	case maxDepth <= 0:
		maxDepth = defaultPathDepth
	case maxDepth > maxPathDepth:
		maxDepth = maxPathDepth
	}
	switch {
	case limit <= 0:
		limit = defaultPathLimit
	case limit > maxPathLimit:
		limit = maxPathLimit
	}
	return maxDepth, limit
}

type pathState struct {
	nodes []string
	edges []EdgeKey
}

// bestOutEdgesLocked returns one edge per distinct callee (the most-hit one,
// then by kind priority) so parallel edges of different kinds do not multiply
// the number of otherwise identical paths.
func (g *Graph) bestOutEdgesLocked(id string) []EdgeKey {
	best := make(map[string]EdgeKey)
	for k := range g.out[id] {
		cur, ok := best[k.DstID]
		if !ok || g.betterEdgeLocked(k, cur) {
			best[k.DstID] = k
		}
	}
	keys := make([]EdgeKey, 0, len(best))
	for _, k := range best {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].DstID < keys[j].DstID })
	return keys
}

func (g *Graph) betterEdgeLocked(a, b EdgeKey) bool {
	ea, eb := g.edges[a], g.edges[b]
	if ea.HitCount != eb.HitCount {
		return ea.HitCount > eb.HitCount
	}
	return edgeKindPriority(a.Kind) < edgeKindPriority(b.Kind)
}

// searchPathsLocked runs a bounded breadth-first enumeration of simple paths
// starting from starts. A path stops when it reaches a target. perNodeCap
// bounds how many partial paths from the same start may pass through one
// node, which keeps alternatives without exponential blowup.
func (g *Graph) searchPathsLocked(starts []string, isTarget func(string) bool, maxDepth, maxResults, perNodeCap int) []pathState {
	queue := make([]pathState, 0, len(starts))
	for _, s := range starts {
		queue = append(queue, pathState{nodes: []string{s}})
	}
	visits := make(map[[2]string]int)
	var results []pathState
	enqueued := 0
	for head := 0; head < len(queue); head++ {
		st := queue[head]
		queue[head] = pathState{}
		if len(st.edges) >= maxDepth {
			continue
		}
		cur := st.nodes[len(st.nodes)-1]
		for _, k := range g.bestOutEdgesLocked(cur) {
			next := k.DstID
			if containsString(st.nodes, next) {
				continue
			}
			ns := pathState{
				nodes: append(append(make([]string, 0, len(st.nodes)+1), st.nodes...), next),
				edges: append(append(make([]EdgeKey, 0, len(st.edges)+1), st.edges...), k),
			}
			if isTarget(next) {
				results = append(results, ns)
				if len(results) >= maxResults {
					return results
				}
				continue
			}
			vk := [2]string{st.nodes[0], next}
			if visits[vk] >= perNodeCap {
				continue
			}
			visits[vk]++
			enqueued++
			if enqueued > pathSearchBudget {
				return results
			}
			queue = append(queue, ns)
		}
	}
	return results
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

type scoredPath struct {
	res      PathResult
	hitParts int
	hitTotal int64
	key      string
}

func (g *Graph) scorePathLocked(st pathState) scoredPath {
	sp := scoredPath{
		res: PathResult{
			NodeIDs: st.nodes,
			Edges:   make([]Edge, 0, len(st.edges)),
			Length:  len(st.edges),
		},
		key: strings.Join(st.nodes, "\x00"),
	}
	for _, id := range st.nodes {
		if n := g.nodes[id]; n != nil && n.HitCount > 0 {
			sp.hitParts++
			sp.hitTotal = addHitCount(sp.hitTotal, n.HitCount)
		}
	}
	for _, k := range st.edges {
		e := g.edges[k]
		sp.res.Edges = append(sp.res.Edges, cloneEdge(*e))
		if e.HitCount > 0 {
			sp.hitParts++
			sp.hitTotal = addHitCount(sp.hitTotal, e.HitCount)
		}
	}
	return sp
}

func sortScoredPaths(ps []scoredPath) {
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.res.Length != b.res.Length {
			return a.res.Length < b.res.Length
		}
		if a.hitParts != b.hitParts {
			return a.hitParts > b.hitParts
		}
		if a.hitTotal != b.hitTotal {
			return a.hitTotal > b.hitTotal
		}
		return a.key < b.key
	})
}

// FindPaths enumerates up to limit simple directed paths from fromID to toID
// of at most maxDepth edges (defaults 12/8, capped at 20/32). Results are
// ordered by length, then by how many nodes/edges on the path were observed
// at runtime (dynamic hits), so confirmed chains float to the top.
func (g *Graph) FindPaths(fromID, toID string, maxDepth, limit int) []PathResult {
	fromID = NormalizeNodeID(fromID)
	toID = NormalizeNodeID(toID)
	maxDepth, limit = clampPathBounds(maxDepth, limit)
	g.mu.RLock()
	defer g.mu.RUnlock()

	if _, ok := g.nodes[fromID]; !ok {
		return nil
	}
	if _, ok := g.nodes[toID]; !ok {
		return nil
	}
	if fromID == toID {
		return []PathResult{{NodeIDs: []string{fromID}, Edges: []Edge{}, Length: 0}}
	}
	// Collect a few extra candidates so same-length paths with more dynamic
	// hits can outrank the first ones BFS happened to find.
	states := g.searchPathsLocked([]string{fromID}, func(id string) bool { return id == toID },
		maxDepth, limit*4, limit*4)
	scored := make([]scoredPath, 0, len(states))
	for _, st := range states {
		scored = append(scored, g.scorePathLocked(st))
	}
	sortScoredPaths(scored)
	if len(scored) > limit {
		scored = scored[:limit]
	}
	out := make([]PathResult, len(scored))
	for i := range scored {
		out[i] = scored[i].res
	}
	return out
}

// FindPathsToSinks finds paths ending at behavior sink nodes (InferLayer ==
// LayerSink). With a non-empty fromID it searches from that node only;
// otherwise it starts from every entry node and every non-sink node with no
// callers. At most one path (the best) is kept per (start, sink) pair so the
// result covers many sinks instead of repeating one; results are sorted by
// length then dynamic hits and capped at limit.
func (g *Graph) FindPathsToSinks(fromID string, maxDepth, limit int) []PathResult {
	fromID = NormalizeNodeID(fromID)
	maxDepth, limit = clampPathBounds(maxDepth, limit)
	g.mu.RLock()
	defer g.mu.RUnlock()

	sinks := make(map[string]bool)
	for id, n := range g.nodes {
		if InferLayer(*n) == LayerSink {
			sinks[id] = true
		}
	}
	if len(sinks) == 0 {
		return nil
	}

	var starts []string
	if fromID != "" {
		if _, ok := g.nodes[fromID]; !ok {
			return nil
		}
		if sinks[fromID] {
			return []PathResult{{NodeIDs: []string{fromID}, Edges: []Edge{}, Length: 0}}
		}
		starts = []string{fromID}
	} else {
		for id, n := range g.nodes {
			if sinks[id] {
				continue
			}
			if InferLayer(*n) == LayerEntry || len(g.in[id]) == 0 {
				starts = append(starts, id)
			}
		}
		sort.Strings(starts)
	}
	if len(starts) == 0 {
		return nil
	}

	states := g.searchPathsLocked(starts, func(id string) bool { return sinks[id] },
		maxDepth, 2048, 4)
	bestPerPair := make(map[[2]string]scoredPath)
	for _, st := range states {
		sp := g.scorePathLocked(st)
		pair := [2]string{st.nodes[0], st.nodes[len(st.nodes)-1]}
		cur, ok := bestPerPair[pair]
		if !ok {
			bestPerPair[pair] = sp
			continue
		}
		tmp := []scoredPath{cur, sp}
		sortScoredPaths(tmp)
		bestPerPair[pair] = tmp[0]
	}
	scored := make([]scoredPath, 0, len(bestPerPair))
	for _, sp := range bestPerPair {
		scored = append(scored, sp)
	}
	sortScoredPaths(scored)
	if len(scored) > limit {
		scored = scored[:limit]
	}
	out := make([]PathResult, len(scored))
	for i := range scored {
		out[i] = scored[i].res
	}
	return out
}

// ---------------------------------------------------------------------------
// Incremental merge
// ---------------------------------------------------------------------------

// semanticOverrideKeys are analyst/LLM-produced fields where a newer
// non-empty value supersedes the old one (a re-analysis is assumed better).
var semanticOverrideKeys = map[string]bool{
	"semantic_name": true,
	"summary":       true,
	"layer":         true,
	"behavior":      true,
	"process_zone":  true,
	"category":      true,
	"pseudocode":    true,
	"decompiler":    true,
	"confidence":    true,
	"role":          true,
}

// listMergeKeys accumulate across merges (union, deduplicated).
var listMergeKeys = map[string]bool{
	"tags":            true,
	"static_evidence": true,
	"trace_samples":   true,
	"evidence_links":  true,
}

// maxMetaListLen bounds accumulated list fields; when exceeded the oldest
// entries are dropped because trace samples / evidence get refreshed.
const maxMetaListLen = 64

// Merge incrementally merges nodes and edges, returning how many were new.
// Unlike MergeStatic it is designed for repeated enrichment passes (static
// extractor, decompiler, LLM annotation, tracer):
//   - existing Meta keys are never dropped;
//   - semantic fields (semantic_name, summary, layer, behavior, ...) take the
//     newer non-empty value;
//   - tags / static_evidence / trace_samples / evidence_links are unioned;
//   - other Meta keys are only filled when missing or empty;
//   - HitCount keeps the max, so re-merging a snapshot is idempotent.
//
// Edges referencing unknown nodes create placeholder nodes (counted as added).
func (g *Graph) Merge(nodes []Node, edges []Edge) (nodesAdded, edgesAdded int) {
	g.mu.Lock()
	defer g.mu.Unlock()

	for _, n := range nodes {
		n.ID = NormalizeNodeID(n.ID)
		if n.ID == "" {
			continue
		}
		n.Name = NormalizeJNIDescriptor(n.Name)
		existing, ok := g.nodes[n.ID]
		if !ok {
			g.upsertNodeLocked(n)
			nodesAdded++
			continue
		}
		mergeNodeInto(existing, n)
	}
	for _, e := range edges {
		e.SrcID = NormalizeNodeID(e.SrcID)
		e.DstID = NormalizeNodeID(e.DstID)
		if e.SrcID == "" || e.DstID == "" {
			continue
		}
		if e.Kind == "" {
			e.Kind = EdgeStatic
		}
		for _, id := range []string{e.SrcID, e.DstID} {
			if _, ok := g.nodes[id]; !ok {
				g.upsertNodeLocked(Node{
					ID:           id,
					Name:         id,
					SourceTaskID: e.SourceTaskID,
					TaskIDs:      cloneInt64Slice(e.TaskIDs),
					IntentIDs:    cloneInt64Slice(e.IntentIDs),
				})
				nodesAdded++
			}
		}
		if _, ok := g.edges[EdgeKey{SrcID: e.SrcID, DstID: e.DstID, Kind: e.Kind}]; !ok {
			edgesAdded++
		}
		g.upsertEdgeLocked(e)
	}
	return nodesAdded, edgesAdded
}

// NodeSemanticInheritanceUpdate carries explicit single-state-machine semantic
// inheritance fields to apply to an existing callgraph node.
type NodeSemanticInheritanceUpdate struct {
	SemanticName        string
	InheritedFromTarget string
	InheritedFromNode   string
	InheritanceScore    float64
	Reviewed            bool
	NeedsReview         bool
}

// ApplyNodeSemanticInheritanceToNode explicitly sets semantic inheritance
// metadata and a single, mutually consistent review state on n (reviewed,
// symbol_reviewed, human_reviewed, needs_review). Unlike Merge/MergeStatic,
// this never leaves stale/split review flags behind.
func ApplyNodeSemanticInheritanceToNode(n *Node, upd NodeSemanticInheritanceUpdate) {
	if n == nil {
		return
	}
	if n.Meta == nil {
		n.Meta = make(map[string]any, 8)
	}
	// Single-state-machine invariant: a node needing review can never simultaneously be reviewed.
	reviewed := upd.Reviewed && !upd.NeedsReview
	needsReview := upd.NeedsReview

	if sem := strings.TrimSpace(upd.SemanticName); sem != "" {
		n.Meta["semantic_name"] = sem
	}
	if fromT := strings.TrimSpace(upd.InheritedFromTarget); fromT != "" {
		n.Meta["inherited_from_target"] = fromT
	}
	if fromN := strings.TrimSpace(upd.InheritedFromNode); fromN != "" {
		n.Meta["inherited_from_node"] = fromN
	}
	n.Meta["inheritance_score"] = upd.InheritanceScore

	// Write all review state keys atomically and consistently.
	n.Meta["reviewed"] = reviewed
	n.Meta["symbol_reviewed"] = reviewed
	n.Meta["human_reviewed"] = reviewed
	n.Meta["needs_review"] = needsReview
	if reviewed {
		n.Meta["provenance_kind"] = "human_reviewed"
	} else if strings.EqualFold(metaString(n.Meta, "provenance_kind"), "human_reviewed") {
		delete(n.Meta, "provenance_kind")
	}
}

// ApplyNodeSemanticInheritance explicitly updates nodeID in g with upd under
// write lock, bypassing preserve-existing MergeStatic/Merge semantics so
// reviewed / symbol_reviewed / human_reviewed / needs_review are always a
// single consistent state machine.
func (g *Graph) ApplyNodeSemanticInheritance(nodeID string, upd NodeSemanticInheritanceUpdate) (Node, bool) {
	if g == nil {
		return Node{}, false
	}
	nid := NormalizeNodeID(nodeID)
	if nid == "" {
		return Node{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	existing, ok := g.nodes[nid]
	if !ok {
		return Node{}, false
	}
	ApplyNodeSemanticInheritanceToNode(existing, upd)
	return cloneNode(*existing), true
}

// MergeNode merges incoming node fields, task/intent attribution, hit count,
// and metadata into existing while preserving non-empty fields, unioning list
// metadata, protecting human-reviewed symbol names, and clamping HitCount.
// Exported so PostgreSQL and memory stores share identical merge semantics.
func MergeNode(existing *Node, in Node) {
	mergeNodeInto(existing, in)
}

func mergeNodeInto(existing *Node, in Node) {
	normalizeNodeFields(&in)
	if in.Name != "" && (existing.Name == "" || existing.Name == existing.ID) {
		existing.Name = in.Name
	}
	if in.Lang != "" && existing.Lang == "" {
		existing.Lang = in.Lang
	}
	if in.Pkg != "" && existing.Pkg == "" {
		existing.Pkg = in.Pkg
	}
	if in.Addr != "" && existing.Addr == "" {
		existing.Addr = in.Addr
	}
	if in.FilePath != "" && existing.FilePath == "" {
		existing.FilePath = in.FilePath
	}
	if in.HitCount > existing.HitCount {
		existing.HitCount = in.HitCount
	}
	if existing.HitCount > MaxHitCount {
		existing.HitCount = MaxHitCount
	}
	if existing.SourceTaskID == 0 && in.SourceTaskID > 0 {
		existing.SourceTaskID = in.SourceTaskID
	}
	existing.TaskIDs = MergeInt64IDs(existing.TaskIDs, in.TaskIDs, existing.SourceTaskID, in.SourceTaskID)
	existing.IntentIDs = MergeInt64IDs(existing.IntentIDs, in.IntentIDs)
	if len(in.Meta) == 0 {
		return
	}
	if existing.Meta == nil {
		existing.Meta = make(map[string]any, len(in.Meta))
	}
	existingReviewed := metaBool(existing.Meta, "symbol_reviewed") || metaBool(existing.Meta, "human_reviewed")
	incomingReviewed := metaBool(in.Meta, "symbol_reviewed") || metaBool(in.Meta, "human_reviewed")
	for k, v := range in.Meta {
		if isEmptyMetaValue(v) {
			continue
		}
		// Never downgrade human-reviewed flags or overwrite a human-reviewed
		// semantic_name with an unreviewed incoming value.
		if (k == "symbol_reviewed" || k == "human_reviewed") && existingReviewed && !metaBool(in.Meta, k) {
			continue
		}
		if k == "semantic_name" && existingReviewed && !incomingReviewed && metaString(existing.Meta, "semantic_name") != "" {
			continue
		}
		old, has := existing.Meta[k]
		switch {
		case !has || isEmptyMetaValue(old):
			existing.Meta[k] = DeepCopyValue(v)
		case listMergeKeys[k]:
			existing.Meta[k] = mergeMetaList(old, v)
		case semanticOverrideKeys[k]:
			existing.Meta[k] = DeepCopyValue(v)
		case k == "symbol_reviewed" || k == "human_reviewed":
			if metaBool(in.Meta, k) {
				existing.Meta[k] = true
			}
		}
	}
}

func isEmptyMetaValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	case []string:
		return len(x) == 0
	case []map[string]any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

func toAnySlice(v any) []any {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	case []map[string]any:
		out := make([]any, len(x))
		for i, m := range x {
			out[i] = m
		}
		return out
	case string:
		if x == "" {
			return nil
		}
		return []any{x}
	default:
		return []any{x}
	}
}

func metaListKey(v any) string {
	switch x := v.(type) {
	case string:
		return "s:" + x
	case map[string]any:
		if id, ok := x["id"].(string); ok && id != "" {
			return "id:" + id
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("v:%v", v)
	}
	return "j:" + string(b)
}

// mergeMetaList unions two list-ish values preserving order (old first) and
// returns []string when every element is a string, else []any.
func mergeMetaList(oldV, newV any) any {
	seen := make(map[string]struct{})
	var merged []any
	for _, v := range append(toAnySlice(oldV), toAnySlice(newV)...) {
		k := metaListKey(v)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		merged = append(merged, DeepCopyValue(v))
	}
	if len(merged) > maxMetaListLen {
		merged = merged[len(merged)-maxMetaListLen:]
	}
	allStrings := true
	for _, v := range merged {
		if _, ok := v.(string); !ok {
			allStrings = false
			break
		}
	}
	if allStrings {
		out := make([]string, len(merged))
		for i, v := range merged {
			out[i] = v.(string)
		}
		return out
	}
	return merged
}

// ---------------------------------------------------------------------------
// Markdown / Mermaid report
// ---------------------------------------------------------------------------

const (
	reportMaxFlowNodes     = 40
	reportMaxEvidenceNodes = 24
	reportMaxListItems     = 6
	reportMaxPseudoLines   = 24
	mermaidLabelMaxRunes   = 48
)

// mermaidEscaper turns label text into Mermaid entity codes. Mermaid parses
// (), [], {}, quotes, pipes and angle brackets as shape/edge syntax even in
// many quoted contexts, so all of them are encoded. Replacer is single-pass,
// so the '#' and ';' inside emitted entities are not re-escaped.
var mermaidEscaper = strings.NewReplacer(
	"#", "#35;",
	"\"", "#quot;",
	"(", "#40;",
	")", "#41;",
	"[", "#91;",
	"]", "#93;",
	"{", "#123;",
	"}", "#125;",
	"<", "#lt;",
	">", "#gt;",
	"|", "#124;",
	"`", "#96;",
	";", "#59;",
	"&", "#38;",
	"\n", " ",
	"\r", " ",
	"\t", " ",
)

// MermaidEscapeLabel returns s truncated and escaped for use inside a quoted
// Mermaid node or edge label.
func MermaidEscapeLabel(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > mermaidLabelMaxRunes {
		r := []rune(s)
		s = string(r[:mermaidLabelMaxRunes-1]) + "…"
	}
	return mermaidEscaper.Replace(s)
}

var markdownCellEscaper = strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ")

func mdCell(s string) string { return markdownCellEscaper.Replace(strings.TrimSpace(s)) }

func nodeDisplayName(n Node) string {
	if s := metaString(n.Meta, "semantic_name"); s != "" {
		return s
	}
	if n.Name != "" {
		return n.Name
	}
	return n.ID
}

// ToMarkdownReport renders the graph as a Markdown analysis report with
// Mermaid "flowchart LR" diagrams. flows are the feature slices to describe;
// flowID (optional) restricts the report to one of them. When flows is empty,
// slices are synthesized from FindPathsToSinks.
func (g *Graph) ToMarkdownReport(targetLabel string, flows []FeatureFlow, flowID string) string {
	nodes := g.Nodes()
	edges := g.Edges()
	byID := make(map[string]Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	if strings.TrimSpace(targetLabel) == "" {
		targetLabel = g.TargetID()
	}

	selected := flows
	flowNotFound := false
	if flowID != "" {
		selected = nil
		for _, f := range flows {
			if f.ID == flowID {
				selected = []FeatureFlow{f}
				break
			}
		}
		if selected == nil {
			flowNotFound = true
			selected = flows
		}
	}
	if len(selected) == 0 {
		selected = g.autoFlowsFromPaths(byID)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# 调用图分析报告：%s\n\n", strings.TrimSpace(targetLabel))

	// 1. Overview.
	dynNodes, dynEdges := 0, 0
	for _, n := range nodes {
		if n.HitCount > 0 {
			dynNodes++
		}
	}
	kindCounts := make(map[EdgeKind]int)
	for _, e := range edges {
		kindCounts[e.Kind]++
		if e.HitCount > 0 || e.Kind == EdgeDynamic {
			dynEdges++
		}
	}
	kinds := make([]string, 0, len(kindCounts))
	for k, c := range kindCounts {
		kinds = append(kinds, fmt.Sprintf("%s×%d", k, c))
	}
	sort.Strings(kinds)
	b.WriteString("## 1. 目标概览\n\n| 项 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 目标 | %s |\n", mdCell(targetLabel))
	fmt.Fprintf(&b, "| 目标 ID | `%s` |\n", mdCell(g.TargetID()))
	fmt.Fprintf(&b, "| 节点数 | %d |\n| 边数 | %d |\n", len(nodes), len(edges))
	fmt.Fprintf(&b, "| 动态命中节点 | %d |\n| 动态命中边 | %d |\n", dynNodes, dynEdges)
	fmt.Fprintf(&b, "| 边类型分布 | %s |\n\n", mdCell(strings.Join(kinds, ", ")))

	// 2. Five-layer stats.
	type layerAcc struct {
		count, hits int
		samples     []string
	}
	layers := make(map[NodeLayer]*layerAcc)
	behaviors := make(map[BehaviorKind][]Node)
	for _, n := range nodes {
		l := InferLayer(n)
		acc := layers[l]
		if acc == nil {
			acc = &layerAcc{}
			layers[l] = acc
		}
		acc.count++
		if n.HitCount > 0 {
			acc.hits++
		}
		if len(acc.samples) < 3 {
			acc.samples = append(acc.samples, nodeDisplayName(n))
		}
		if l == LayerSink {
			if bk, ok := NodeBehavior(n); ok {
				behaviors[bk] = append(behaviors[bk], n)
			}
		}
	}
	activeLayers := 0
	for _, l := range AllNodeLayers() {
		if acc := layers[l]; acc != nil && acc.count > 0 {
			activeLayers++
		}
	}
	if activeLayers == len(AllNodeLayers()) {
		b.WriteString("## 2. 五层泳道统计\n\n")
	} else {
		b.WriteString("## 2. 分层泳道统计\n\n")
	}
	if activeLayers == 0 {
		b.WriteString("_暂无节点。_\n\n")
	} else {
		b.WriteString("| 层 | 节点数 | 动态命中 | 代表节点 |\n| --- | --- | --- | --- |\n")
		for _, l := range AllNodeLayers() {
			acc := layers[l]
			if acc == nil || acc.count == 0 {
				continue
			}
			fmt.Fprintf(&b, "| %s (`%s`) | %d | %d | %s |\n", layerLabelZH[l], l, acc.count, acc.hits,
				mdCell(strings.Join(acc.samples, "、")))
		}
		b.WriteString("\n")
	}

	// 3. Behavior sinks.
	if len(behaviors) > 0 {
		b.WriteString("## 3. 行为 Sink 概览\n\n| 行为 | 类别 | Sink 节点 | 动态命中 | 证据摘录 |\n| --- | --- | --- | --- | --- |\n")
		for _, bk := range AllBehaviorKinds() {
			ns := behaviors[bk]
			if len(ns) == 0 {
				continue
			}
			var hits int64
			var names, ev []string
			for _, n := range ns {
				hits = addHitCount(hits, n.HitCount)
				names = append(names, nodeDisplayName(n))
				for _, s := range metaStrings(n.Meta, "static_evidence") {
					if len(ev) < 2 {
						ev = append(ev, s)
					}
				}
			}
			fmt.Fprintf(&b, "| %s | `%s` | %s | %d | %s |\n", BehaviorLabelZH(bk), bk,
				mdCell(strings.Join(names, "、")), hits, mdCell(truncateRunes(strings.Join(ev, "；"), 160)))
		}
		b.WriteString("\n")
	}

	// 4. Feature slices.
	b.WriteString("## 4. 功能切片\n\n")
	if flowNotFound {
		fmt.Fprintf(&b, "> 未找到功能切片 `%s`，以下列出全部切片。\n\n", flowID)
	}
	if len(selected) == 0 {
		b.WriteString("_未发现入口到行为 Sink 的链路。_\n\n")
	}
	evidenceIDs := make([]string, 0)
	seenEvidence := make(map[string]bool)
	for i, f := range selected {
		title := f.Title
		if title == "" {
			title = f.ID
		}
		fmt.Fprintf(&b, "### 4.%d %s\n\n", i+1, title)
		if f.ID != "" {
			fmt.Fprintf(&b, "- 切片 ID：`%s`\n", f.ID)
		}
		if f.Category != "" {
			cat := f.Category
			if bk, ok := ParseBehaviorKind(cat); ok {
				cat = fmt.Sprintf("%s (`%s`)", BehaviorLabelZH(bk), bk)
			}
			fmt.Fprintf(&b, "- 类别：%s\n", cat)
		}
		if f.EntryNodeID != "" {
			fmt.Fprintf(&b, "- 入口：%s\n", refName(byID, f.EntryNodeID))
		}
		if len(f.SinkNodeIDs) > 0 {
			var ss []string
			for _, id := range f.SinkNodeIDs {
				ss = append(ss, refName(byID, id))
			}
			fmt.Fprintf(&b, "- Sink：%s\n", strings.Join(ss, "、"))
		}
		if f.Summary != "" {
			fmt.Fprintf(&b, "\n%s\n", f.Summary)
		}
		if len(f.Steps) > 0 {
			b.WriteString("\n**步骤**\n\n")
			for j, s := range f.Steps {
				fmt.Fprintf(&b, "%d. %s\n", j+1, strings.ReplaceAll(s, "\n", " "))
			}
		}
		flowNodes := flowNodeSet(f, byID)
		if len(flowNodes) > 0 {
			b.WriteString("\n")
			b.WriteString(mermaidFlowchart(flowNodes, byID, edges))
		}
		b.WriteString("\n")
		for _, id := range flowNodes {
			if !seenEvidence[id] {
				seenEvidence[id] = true
				evidenceIDs = append(evidenceIDs, id)
			}
		}
	}

	// 5. Key node evidence.
	keyNodes := pickEvidenceNodes(evidenceIDs, byID, nodes)
	if len(keyNodes) > 0 {
		b.WriteString("## 5. 关键节点证据\n\n")
		incomingSamples := make(map[string][]string)
		for _, e := range edges {
			if e.SampleArgs != "" && len(incomingSamples[e.DstID]) < reportMaxListItems {
				incomingSamples[e.DstID] = append(incomingSamples[e.DstID],
					fmt.Sprintf("%s → %s (%s, hits=%d)：%s", e.SrcID, e.DstID, e.Kind, e.HitCount, truncateRunes(e.SampleArgs, 200)))
			}
		}
		for _, n := range keyNodes {
			fmt.Fprintf(&b, "### %s\n\n", nodeDisplayName(n))
			fmt.Fprintf(&b, "- ID：`%s`\n", n.ID)
			fmt.Fprintf(&b, "- 层：%s", layerLabelZH[InferLayer(n)])
			if bk, ok := NodeBehavior(n); ok {
				fmt.Fprintf(&b, " / 行为：%s", BehaviorLabelZH(bk))
			}
			b.WriteString("\n")
			if n.Name != "" && n.Name != nodeDisplayName(n) {
				fmt.Fprintf(&b, "- 符号：`%s`\n", n.Name)
			}
			if n.Lang != "" {
				fmt.Fprintf(&b, "- 语言：%s\n", n.Lang)
			}
			if n.Pkg != "" {
				fmt.Fprintf(&b, "- 模块/包：%s\n", n.Pkg)
			}
			if n.Addr != "" {
				fmt.Fprintf(&b, "- 地址：`%s`\n", n.Addr)
			}
			if z := metaString(n.Meta, "process_zone"); z != "" {
				fmt.Fprintf(&b, "- 执行区域：%s\n", z)
			}
			fmt.Fprintf(&b, "- 动态命中：%d\n", n.HitCount)
			if s := metaString(n.Meta, "summary"); s != "" {
				fmt.Fprintf(&b, "- 摘要：%s\n", strings.ReplaceAll(s, "\n", " "))
			}
			writeList(&b, "静态证据", metaStrings(n.Meta, "static_evidence"))
			dyn := append(metaStrings(n.Meta, "trace_samples"), incomingSamples[n.ID]...)
			writeList(&b, "动态证据", dyn)
			writeList(&b, "关联证据", metaStrings(n.Meta, "evidence_links"))
			if pseudo := metaString(n.Meta, "pseudocode"); strings.TrimSpace(pseudo) != "" {
				lines := strings.Split(strings.TrimRight(pseudo, "\n"), "\n")
				truncated := false
				if len(lines) > reportMaxPseudoLines {
					lines = lines[:reportMaxPseudoLines]
					truncated = true
				}
				code := strings.Join(lines, "\n")
				fence := codeFence(code)
				lang := markdownLangForNode(n.Lang)
				if d := metaString(n.Meta, "decompiler"); d != "" {
					fmt.Fprintf(&b, "- 反编译器：%s\n", d)
				}
				fmt.Fprintf(&b, "\n%s%s\n%s\n", fence, lang, code)
				if truncated {
					b.WriteString("// ...（已截断）\n")
				}
				b.WriteString(fence + "\n")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

func writeList(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "- %s：\n", title)
	for i, s := range items {
		if i >= reportMaxListItems {
			fmt.Fprintf(b, "  - …（共 %d 条）\n", len(items))
			break
		}
		fmt.Fprintf(b, "  - %s\n", truncateRunes(strings.ReplaceAll(s, "\n", " "), 240))
	}
}

// codeFence returns a backtick fence longer than any backtick run in code so
// decompiler output containing ``` cannot terminate the block early.
func codeFence(code string) string {
	longest, run := 0, 0
	for _, r := range code {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	n := 3
	if longest >= n {
		n = longest + 1
	}
	return strings.Repeat("`", n)
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

func refName(byID map[string]Node, id string) string {
	if n, ok := byID[id]; ok {
		return fmt.Sprintf("%s (`%s`)", nodeDisplayName(n), id)
	}
	return fmt.Sprintf("`%s`", id)
}

func flowNodeSet(f FeatureFlow, byID map[string]Node) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		if id == "" || seen[id] || len(out) >= reportMaxFlowNodes {
			return
		}
		if _, ok := byID[id]; !ok {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(f.EntryNodeID)
	for _, id := range f.NodeIDs {
		add(id)
	}
	for _, id := range f.SinkNodeIDs {
		add(id)
	}
	return out
}

// mermaidFlowchart renders the subgraph induced by ids, grouped into layer
// swimlanes. Node IDs are replaced with n0..nN because raw IDs contain ':',
// '!', '$' etc. that Mermaid would misparse.
func mermaidFlowchart(ids []string, byID map[string]Node, edges []Edge) string {
	alias := make(map[string]string, len(ids))
	for i, id := range ids {
		alias[id] = fmt.Sprintf("n%d", i)
	}
	var b strings.Builder
	b.WriteString("```mermaid\nflowchart LR\n")
	byLayer := make(map[NodeLayer][]string)
	for _, id := range ids {
		l := InferLayer(byID[id])
		byLayer[l] = append(byLayer[l], id)
	}
	for _, l := range AllNodeLayers() {
		members := byLayer[l]
		if len(members) == 0 {
			continue
		}
		fmt.Fprintf(&b, "  subgraph L_%s[\"%s\"]\n", l, MermaidEscapeLabel(layerLabelZH[l]))
		for _, id := range members {
			n := byID[id]
			label := MermaidEscapeLabel(nodeDisplayName(n))
			if n.HitCount > 0 {
				label += MermaidEscapeLabel(fmt.Sprintf(" (hits %d)", n.HitCount))
			}
			switch l {
			case LayerEntry:
				fmt.Fprintf(&b, "    %s([\"%s\"])\n", alias[id], label)
			case LayerSink:
				fmt.Fprintf(&b, "    %s{{\"%s\"}}\n", alias[id], label)
			default:
				fmt.Fprintf(&b, "    %s[\"%s\"]\n", alias[id], label)
			}
		}
		b.WriteString("  end\n")
	}
	type pair struct{ s, d string }
	best := make(map[pair]Edge)
	var order []pair
	for _, e := range edges {
		if alias[e.SrcID] == "" || alias[e.DstID] == "" {
			continue
		}
		p := pair{e.SrcID, e.DstID}
		cur, ok := best[p]
		if !ok {
			order = append(order, p)
			best[p] = e
			continue
		}
		if e.HitCount > cur.HitCount || (e.HitCount == cur.HitCount && edgeKindPriority(e.Kind) < edgeKindPriority(cur.Kind)) {
			best[p] = e
		}
	}
	for _, p := range order {
		e := best[p]
		arrow := "-->"
		label := string(e.Kind)
		if e.HitCount > 0 {
			arrow = "==>"
			label = fmt.Sprintf("%s ×%d", e.Kind, e.HitCount)
		}
		fmt.Fprintf(&b, "  %s %s|\"%s\"| %s\n", alias[p.s], arrow, MermaidEscapeLabel(label), alias[p.d])
	}
	b.WriteString("  classDef entry fill:#dbeafe,stroke:#2563eb\n")
	b.WriteString("  classDef app fill:#dcfce7,stroke:#16a34a\n")
	b.WriteString("  classDef bridge fill:#fef3c7,stroke:#d97706\n")
	b.WriteString("  classDef native fill:#ede9fe,stroke:#7c3aed\n")
	b.WriteString("  classDef sink fill:#fee2e2,stroke:#dc2626\n")
	for _, l := range AllNodeLayers() {
		members := byLayer[l]
		if len(members) == 0 {
			continue
		}
		as := make([]string, len(members))
		for i, id := range members {
			as[i] = alias[id]
		}
		fmt.Fprintf(&b, "  class %s %s\n", strings.Join(as, ","), l)
	}
	b.WriteString("```\n")
	return b.String()
}

func pickEvidenceNodes(flowIDs []string, byID map[string]Node, all []Node) []Node {
	var out []Node
	seen := make(map[string]bool)
	add := func(n Node) {
		if seen[n.ID] || len(out) >= reportMaxEvidenceNodes {
			return
		}
		seen[n.ID] = true
		out = append(out, n)
	}
	interesting := func(n Node) bool {
		return n.HitCount > 0 || metaString(n.Meta, "pseudocode") != "" ||
			len(metaStrings(n.Meta, "static_evidence")) > 0 || len(metaStrings(n.Meta, "trace_samples")) > 0 ||
			metaString(n.Meta, "summary") != ""
	}
	for _, id := range flowIDs {
		if n, ok := byID[id]; ok && interesting(n) {
			add(n)
		}
	}
	if len(flowIDs) == 0 {
		ranked := append([]Node(nil), all...)
		sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].HitCount > ranked[j].HitCount })
		for _, n := range ranked {
			if interesting(n) {
				add(n)
			}
		}
	}
	return out
}

// autoFlowsFromPaths synthesizes report slices when the caller has none.
func (g *Graph) autoFlowsFromPaths(byID map[string]Node) []FeatureFlow {
	paths := g.FindPathsToSinks("", 0, 0)
	flows := make([]FeatureFlow, 0, len(paths))
	for i, p := range paths {
		if len(p.NodeIDs) == 0 {
			continue
		}
		entry := p.NodeIDs[0]
		sink := p.NodeIDs[len(p.NodeIDs)-1]
		cat := ""
		if n, ok := byID[sink]; ok {
			if bk, ok := NodeBehavior(n); ok {
				cat = string(bk)
			}
		}
		steps := make([]string, 0, len(p.NodeIDs))
		for _, id := range p.NodeIDs {
			n := byID[id]
			steps = append(steps, fmt.Sprintf("[%s] %s", layerLabelZH[InferLayer(n)], nodeDisplayName(n)))
		}
		flows = append(flows, FeatureFlow{
			ID:          fmt.Sprintf("auto-path-%d", i+1),
			Title:       fmt.Sprintf("自动路径 %d：%s → %s", i+1, nodeDisplayName(byID[entry]), nodeDisplayName(byID[sink])),
			Category:    cat,
			EntryNodeID: entry,
			SinkNodeIDs: []string{sink},
			NodeIDs:     p.NodeIDs,
			Steps:       steps,
		})
	}
	return flows
}

// ---------------------------------------------------------------------------
// Task-scoped & protection-category subgraph extraction
// ---------------------------------------------------------------------------

// SubgraphFilter narrows a target's accumulated call graph to a specific
// ARTEX task, intent, and/or protection posture categories without mutating g.
type SubgraphFilter struct {
	TaskID               int64    `json:"task_id,omitempty"`
	IntentID             int64    `json:"intent_id,omitempty"`
	ProtectionCategories []string `json:"protection_categories,omitempty"`
	IncludeContextHops   int      `json:"include_context_hops,omitempty"`
	HideNoise            bool     `json:"hide_noise,omitempty"`
}

// SubgraphMeta reports match statistics and legacy attribution state for a
// FilterSubgraph call.
type SubgraphMeta struct {
	TaskID               int64    `json:"task_id,omitempty"`
	IntentID             int64    `json:"intent_id,omitempty"`
	ProtectionCategories []string `json:"protection_categories,omitempty"`
	MatchedNodes         int      `json:"matched_nodes"`
	MatchedEdges         int      `json:"matched_edges"`
	TotalTargetNodes     int      `json:"total_target_nodes"`
	TotalTargetEdges     int      `json:"total_target_edges"`
	UnattributedLegacy   bool     `json:"unattributed_legacy"`
}

// FilterSubgraph extracts a task/intent/protection-scoped subgraph from g.
//
// When TaskID > 0:
//   - Core nodes are all nodes with TaskID in TaskIDs (or SourceTaskID == TaskID).
//   - Core edges are all edges with TaskID in TaskIDs (or SourceTaskID == TaskID);
//     their endpoints are always pulled in and marked meta["inherited_anchor"]=true
//     when not themselves attributed to TaskID so no edge ever dangles.
//   - Unattributed static/shared edges (no task attribution) whose BOTH endpoints
//     belong to the task's core node set are included, while edges attributed
//     exclusively to another task are NEVER pulled in.
//   - If MatchedNodes == 0 and TotalTargetNodes > 0, an empty subgraph is
//     returned with UnattributedLegacy = true (never silently dumping the whole
//     target graph).
func (g *Graph) FilterSubgraph(opts SubgraphFilter) (*Graph, SubgraphMeta) {
	cats := normalizeFilterCategories(opts.ProtectionCategories)
	meta := SubgraphMeta{
		TaskID:               opts.TaskID,
		IntentID:             opts.IntentID,
		ProtectionCategories: cats,
	}
	if g == nil {
		return New(""), meta
	}

	snap := g.Snapshot()
	meta.TotalTargetNodes = len(snap.Nodes)
	meta.TotalTargetEdges = len(snap.Edges)

	if opts.TaskID <= 0 && opts.IntentID <= 0 && len(cats) == 0 {
		out := New(snap.TargetID)
		out.MergeStatic(snap.Nodes, snap.Edges)
		if opts.HideNoise {
			out = out.PruneNoise(true)
		}
		meta.MatchedNodes = out.NodeCount()
		meta.MatchedEdges = out.EdgeCount()
		return out, meta
	}

	nodeByID := make(map[string]Node, len(snap.Nodes))
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
	}

	catSet := make(map[string]bool, len(cats)*2)
	for _, c := range cats {
		catSet[c] = true
		if canon := CanonicalizeProtectionFilterID(c); canon != "" {
			catSet[canon] = true
		}
	}
	nodeMatchesProt := func(n Node) bool {
		if len(catSet) == 0 {
			return true
		}
		for _, c := range ClassifyNodeProtectionCategories(n) {
			if catSet[c] {
				return true
			}
		}
		for _, t := range ClassifyNodeProtectionTechniques(n) {
			if catSet[t] {
				return true
			}
		}
		return false
	}

	edgeAllowedForTask := func(e Edge) bool {
		if opts.TaskID <= 0 {
			return true
		}
		if edgeMatchesTask(e, opts.TaskID) {
			return true
		}
		// Static/shared edges with no task ownership are allowed; edges owned
		// exclusively by another task are strictly excluded.
		return e.SourceTaskID == 0 && len(e.TaskIDs) == 0
	}

	edgeAllowedForIntent := func(e Edge) bool {
		if opts.IntentID <= 0 {
			return true
		}
		if edgeMatchesIntent(e, opts.IntentID) {
			return true
		}
		return len(e.IntentIDs) == 0
	}

	coreNodes := make(map[string]bool)
	inheritedAnchors := make(map[string]bool)
	includedEdges := make(map[EdgeKey]Edge)

	// 1. Select core nodes & core edges from TaskID / IntentID / ProtectionCategories.
	if opts.TaskID > 0 || opts.IntentID > 0 {
		for _, n := range snap.Nodes {
			if opts.TaskID > 0 && !nodeMatchesTask(n, opts.TaskID) {
				continue
			}
			if opts.IntentID > 0 && !nodeMatchesIntent(n, opts.IntentID) {
				continue
			}
			if !nodeMatchesProt(n) {
				continue
			}
			coreNodes[n.ID] = true
		}

		for _, e := range snap.Edges {
			taskHit := opts.TaskID <= 0 || edgeMatchesTask(e, opts.TaskID)
			intentHit := opts.IntentID <= 0 || edgeMatchesIntent(e, opts.IntentID)
			if !taskHit || !intentHit {
				continue
			}
			// If protection categories are also requested, keep attributed edges
			// that touch at least one matching protection node.
			if len(catSet) > 0 {
				src, okS := nodeByID[e.SrcID]
				dst, okD := nodeByID[e.DstID]
				if (!okS || !nodeMatchesProt(src)) && (!okD || !nodeMatchesProt(dst)) {
					continue
				}
			}
			includedEdges[EdgeKey{SrcID: e.SrcID, DstID: e.DstID, Kind: e.Kind}] = e
			if !coreNodes[e.SrcID] {
				inheritedAnchors[e.SrcID] = true
			}
			if !coreNodes[e.DstID] {
				inheritedAnchors[e.DstID] = true
			}
		}

		// Include static/shared edges whose BOTH endpoints are in the core node set.
		for _, e := range snap.Edges {
			key := EdgeKey{SrcID: e.SrcID, DstID: e.DstID, Kind: e.Kind}
			if _, exists := includedEdges[key]; exists {
				continue
			}
			if !coreNodes[e.SrcID] || !coreNodes[e.DstID] {
				continue
			}
			if !edgeAllowedForTask(e) || !edgeAllowedForIntent(e) {
				continue
			}
			includedEdges[key] = e
		}
	} else {
		// ProtectionCategories-only filter.
		for _, n := range snap.Nodes {
			if nodeMatchesProt(n) {
				coreNodes[n.ID] = true
			}
		}
		for _, e := range snap.Edges {
			if coreNodes[e.SrcID] && coreNodes[e.DstID] {
				includedEdges[EdgeKey{SrcID: e.SrcID, DstID: e.DstID, Kind: e.Kind}] = e
			}
		}
	}

	includedNodes := make(map[string]bool, len(coreNodes)+len(inheritedAnchors))
	for id := range coreNodes {
		includedNodes[id] = true
	}
	for id := range inheritedAnchors {
		includedNodes[id] = true
	}

	// 2. Optional k-hop context expansion (never crossing edges exclusive to another task).
	hops := opts.IncludeContextHops
	if hops > 3 {
		hops = 3
	}
	if hops > 0 && len(includedNodes) > 0 {
		outAdj := make(map[string][]Edge)
		inAdj := make(map[string][]Edge)
		for _, e := range snap.Edges {
			if !edgeAllowedForTask(e) || !edgeAllowedForIntent(e) {
				continue
			}
			outAdj[e.SrcID] = append(outAdj[e.SrcID], e)
			inAdj[e.DstID] = append(inAdj[e.DstID], e)
		}
		frontier := make([]string, 0, len(includedNodes))
		for id := range includedNodes {
			frontier = append(frontier, id)
		}
		sort.Strings(frontier)
		for step := 0; step < hops && len(frontier) > 0; step++ {
			var nextFrontier []string
			seenNext := make(map[string]bool)
			for _, id := range frontier {
				for _, e := range outAdj[id] {
					includedEdges[EdgeKey{SrcID: e.SrcID, DstID: e.DstID, Kind: e.Kind}] = e
					if !includedNodes[e.DstID] {
						includedNodes[e.DstID] = true
						inheritedAnchors[e.DstID] = true
						if !seenNext[e.DstID] {
							seenNext[e.DstID] = true
							nextFrontier = append(nextFrontier, e.DstID)
						}
					}
				}
				for _, e := range inAdj[id] {
					includedEdges[EdgeKey{SrcID: e.SrcID, DstID: e.DstID, Kind: e.Kind}] = e
					if !includedNodes[e.SrcID] {
						includedNodes[e.SrcID] = true
						inheritedAnchors[e.SrcID] = true
						if !seenNext[e.SrcID] {
							seenNext[e.SrcID] = true
							nextFrontier = append(nextFrontier, e.SrcID)
						}
					}
				}
			}
			sort.Strings(nextFrontier)
			frontier = nextFrontier
		}
	}

	// Legacy empty guard: ONLY flag UnattributedLegacy when a pure task/intent
	// filter (without protection_category narrowing) matched zero nodes AND the
	// full target graph actually contains unattributed legacy nodes (so a
	// category filter returning 0 nodes or a graph whose nodes all belong to
	// other tasks never falsely sets UnattributedLegacy).
	if len(includedNodes) == 0 {
		if (opts.TaskID > 0 || opts.IntentID > 0) && len(cats) == 0 {
			for _, n := range snap.Nodes {
				if n.SourceTaskID == 0 && len(n.TaskIDs) == 0 && len(metaInt64Slice(n.Meta, "task_ids")) == 0 {
					meta.UnattributedLegacy = true
					break
				}
			}
		}
		return New(snap.TargetID), meta
	}

	outNodes := make([]Node, 0, len(includedNodes))
	nodeIDs := make([]string, 0, len(includedNodes))
	for id := range includedNodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)
	for _, id := range nodeIDs {
		n, ok := nodeByID[id]
		if !ok {
			n = Node{ID: id, Name: id}
		} else {
			n = cloneNode(n)
		}
		if inheritedAnchors[id] && !coreNodes[id] {
			if n.Meta == nil {
				n.Meta = make(map[string]any, 1)
			}
			n.Meta["inherited_anchor"] = true
		}
		outNodes = append(outNodes, n)
	}

	outEdges := make([]Edge, 0, len(includedEdges))
	for _, e := range includedEdges {
		outEdges = append(outEdges, cloneEdge(e))
	}
	sort.Slice(outEdges, func(i, j int) bool {
		if outEdges[i].SrcID != outEdges[j].SrcID {
			return outEdges[i].SrcID < outEdges[j].SrcID
		}
		if outEdges[i].DstID != outEdges[j].DstID {
			return outEdges[i].DstID < outEdges[j].DstID
		}
		return outEdges[i].Kind < outEdges[j].Kind
	})

	sub := New(snap.TargetID)
	sub.MergeStatic(outNodes, outEdges)
	if opts.HideNoise {
		sub = sub.PruneNoise(true)
	}
	meta.MatchedNodes = sub.NodeCount()
	meta.MatchedEdges = sub.EdgeCount()
	return sub, meta
}

// FilterFlowsForSubgraph filters feature flows to match opts (strictly matching
// TaskID / IntentID when specified, and intersecting sub when only protection
// categories are specified).
func FilterFlowsForSubgraph(flows []FeatureFlow, opts SubgraphFilter, sub *Graph) []FeatureFlow {
	if len(flows) == 0 {
		return nil
	}
	cats := normalizeFilterCategories(opts.ProtectionCategories)
	if opts.TaskID <= 0 && opts.IntentID <= 0 && len(cats) == 0 {
		out := make([]FeatureFlow, len(flows))
		copy(out, flows)
		return out
	}

	var subNodes map[string]bool
	if sub != nil {
		ns := sub.Nodes()
		subNodes = make(map[string]bool, len(ns))
		for _, n := range ns {
			subNodes[n.ID] = true
		}
	}

	out := make([]FeatureFlow, 0, len(flows))
	for _, f := range flows {
		if opts.TaskID > 0 {
			if f.SourceTaskID != opts.TaskID && !containsInt64(f.TaskIDs, opts.TaskID) {
				continue
			}
		}
		if opts.IntentID > 0 {
			if !containsInt64(f.IntentIDs, opts.IntentID) {
				continue
			}
		}
		if len(cats) > 0 && subNodes != nil {
			touches := false
			if f.EntryNodeID != "" && subNodes[NormalizeNodeID(f.EntryNodeID)] {
				touches = true
			}
			for _, id := range f.NodeIDs {
				if subNodes[NormalizeNodeID(id)] {
					touches = true
					break
				}
			}
			if !touches {
				for _, id := range f.SinkNodeIDs {
					if subNodes[NormalizeNodeID(id)] {
						touches = true
						break
					}
				}
			}
			if !touches {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

func nodeMatchesTask(n Node, taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	if n.SourceTaskID == taskID || containsInt64(n.TaskIDs, taskID) {
		return true
	}
	return containsInt64(metaInt64Slice(n.Meta, "task_ids"), taskID)
}

func edgeMatchesTask(e Edge, taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	if e.SourceTaskID == taskID || containsInt64(e.TaskIDs, taskID) {
		return true
	}
	return containsInt64(metaInt64Slice(e.Meta, "task_ids"), taskID)
}

func nodeMatchesIntent(n Node, intentID int64) bool {
	if intentID <= 0 {
		return true
	}
	if containsInt64(n.IntentIDs, intentID) {
		return true
	}
	return containsInt64(metaInt64Slice(n.Meta, "intent_ids"), intentID)
}

func edgeMatchesIntent(e Edge, intentID int64) bool {
	if intentID <= 0 {
		return true
	}
	if containsInt64(e.IntentIDs, intentID) {
		return true
	}
	return containsInt64(metaInt64Slice(e.Meta, "intent_ids"), intentID)
}

func normalizeFilterCategories(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		c := strings.ToLower(strings.TrimSpace(raw))
		c = strings.ReplaceAll(c, "-", "_")
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func markdownLangForNode(lang MethodLang) string {
	switch strings.ToLower(strings.TrimSpace(string(lang))) {
	case "java":
		return "java"
	case "kotlin", "kt":
		return "kotlin"
	case "objc", "objective-c", "objective_c":
		return "objc"
	case "swift":
		return "swift"
	case "csharp", "c#", "cs":
		return "csharp"
	case "dart":
		return "dart"
	case "js", "javascript":
		return "javascript"
	case "ts", "typescript":
		return "typescript"
	case "lua":
		return "lua"
	case "python", "py":
		return "python"
	case "go", "golang":
		return "go"
	case "rust", "rs":
		return "rust"
	default:
		return "c"
	}
}

// ---------------------------------------------------------------------------
// Node origin classification (FLIRT / SDK / System Library / Compiler Stub)
// and non-mutating noise pruning
// ---------------------------------------------------------------------------

const (
	OriginAppCode       = "app_code"
	OriginThirdPartySDK = "third_party_sdk"
	OriginSystemLib     = "system_lib"
	OriginCompilerStub  = "compiler_stub"
)

func isValidNodeOrigin(s string) bool {
	switch s {
	case OriginAppCode, OriginThirdPartySDK, OriginSystemLib, OriginCompilerStub:
		return true
	}
	return false
}

var compilerStubPrefixes = []string{
	".plt", "__plt_", "j_", "__imp_", "__stub_", "__cxa_", "__stack_chk",
	"__security_check_cookie", "__gshandlercheck", "_rtc_", "__aeabi_",
	"__gnu_", "__chkstk", "___chkstk", "__asan_", "__ubsan_", "__sanitizer_",
}

var compilerStubExact = map[string]bool{
	"_init": true, "_fini": true,
	"register_tm_clones": true, "deregister_tm_clones": true,
	"__do_global_dtors_aux": true, "frame_dummy": true,
	"__libc_csu_init": true, "__libc_csu_fini": true,
	"__tmaincrtstartup": true, "__scrt_common_main": true,
}

var systemLibPatterns = []string{
	// Java / Android OS runtime
	"java.", "javax.", "android.", "dalvik.", "sun.", "com.android.",
	"org.xml.", "org.w3c.", "ljava/", "ljavax/", "landroid/", "ldalvik/",
	// Linux / Android NDK libc & C++ stdlib
	"libc.so", "libc++.so", "libc++_shared.so", "libstdc++.so", "libm.so",
	"libdl.so", "liblog.so", "libz.so", "libandroid.so", "libart.so",
	"libbinder.so", "libpthread.so", "libgcc_s.so", "ld-linux", "linker64", "libbionic",
	// Windows OS DLLs & MSVC CRT
	"kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "advapi32.dll",
	"gdi32.dll", "ws2_32.dll", "shell32.dll", "ole32.dll", "oleaut32.dll",
	"crypt32.dll", "bcrypt.dll", "winhttp.dll", "wininet.dll", "rpcrt4.dll",
	"ucrtbase.dll", "msvcrt.dll", "vcruntime", "msvcp", "api-ms-win-", "libcmt",
	// Apple Foundation / UIKit / Swift stdlib / libSystem
	"libsystem", "libobjc", "libdispatch", "libdyld", "libswiftcore",
	"libswiftfoundation", "foundation.framework", "corefoundation.framework",
	"uikit.framework", "appkit.framework", "security.framework", "cfnetwork.framework",
	"foundation.", "corefoundation.", "uikit.", "appkit.", "swift.",
}

var thirdPartySDKPatterns = []string{
	// AndroidX / Jetpack / Kotlin / JetBrains
	"androidx.", "libandroidx.", "kotlin.", "kotlinx.", "org.jetbrains.", "org.intellij.",
	"com.google.android.material.", "com.google.android.gms.", "com.google.firebase.",
	"com.google.common.", "com.google.gson.", "com.google.protobuf.", "google::protobuf",
	// Networking / Serialization / UI / Reactive
	"okhttp3.", "okio.", "retrofit2.", "com.squareup.", "com.bumptech.glide.",
	"io.reactivex.", "io.netty.", "org.apache.", "org.slf4j.", "ch.qos.logback.",
	"org.json.", "com.fasterxml.jackson.", "org.bouncycastle.",
	// Cross-platform & Game Engines
	"io.flutter.", "libflutter.so", "flutter.", "unityengine.", "com.unity3d.", "libunity.so",
	// Native crypto/transport/media/storage SDKs
	"openssl", "boringssl", "libcrypto.so", "libssl.so", "libcurl",
	"libpng", "libjpeg", "libwebp", "libzstd", "libsqlite",
	// Common mobile third-party SDKs
	"com.facebook.", "com.alibaba.", "com.tencent.mmkv", "com.tencent.bugly",
	"com.umeng.", "com.bytedance.", "com.appsflyer.", "io.sentry.",
}

// ClassifyNodeOrigin classifies a call graph node into one of four origins:
// "app_code", "third_party_sdk", "system_lib", or "compiler_stub".
// Explicit Meta["origin"], Meta["is_thunk"], and Meta["is_lib"] are honored first.
func ClassifyNodeOrigin(n *Node) string {
	if n == nil {
		return OriginAppCode
	}
	if explicit := strings.ToLower(strings.TrimSpace(metaString(n.Meta, "origin"))); isValidNodeOrigin(explicit) {
		return explicit
	}
	if metaBool(n.Meta, "is_thunk") {
		return OriginCompilerStub
	}

	// Preserve top-level entry/sink/endpoint/dex container anchors as app_code
	// unless explicitly marked otherwise.
	if strings.HasPrefix(n.ID, "entry:") || strings.HasPrefix(n.ID, "sink:") || strings.HasPrefix(n.ID, "endpoint:") {
		return OriginAppCode
	}

	nameLower := strings.ToLower(strings.TrimSpace(n.Name))
	idLower := strings.ToLower(strings.TrimSpace(n.ID))
	pkgLower := strings.ToLower(strings.TrimSpace(n.Pkg))
	modLower := strings.ToLower(strings.TrimSpace(metaString(n.Meta, "module_name")))

	// 1. Compiler stubs & PLT/IAT thunks.
	if strings.HasSuffix(nameLower, "@plt") || strings.HasSuffix(idLower, "@plt") ||
		compilerStubExact[nameLower] ||
		strings.Contains(idLower, "!thunk_") || strings.HasPrefix(nameLower, "thunk_") {
		return OriginCompilerStub
	}
	for _, pref := range compilerStubPrefixes {
		if strings.HasPrefix(nameLower, pref) {
			return OriginCompilerStub
		}
	}

	// Build normalized target string for library/package matching.
	fields := []string{pkgLower, modLower, idLower, nameLower}
	matchesPatterns := func(patterns []string) bool {
		for _, f := range fields {
			if f == "" {
				continue
			}
			// Strip common RevLab ID prefixes before prefix/contains checks.
			clean := f
			for _, pfx := range []string{"java:", "kotlin:", "native:", "pe:", "elf:", "macho:", "module:", "jni:", "bridge:", "class:", "il2cpp:", "manifest:"} {
				clean = strings.TrimPrefix(clean, pfx)
			}
			for _, pat := range patterns {
				if strings.HasPrefix(clean, pat) || strings.Contains(clean, "/"+pat) || strings.Contains(clean, ":"+pat) || strings.Contains(clean, "!"+pat) {
					return true
				}
				// Shared library filenames & C++ namespaces can appear anywhere in pkg/module/id.
				if strings.HasSuffix(pat, ".so") || strings.HasSuffix(pat, ".dll") ||
					strings.HasSuffix(pat, ".framework") || strings.Contains(pat, "::") ||
					pat == "openssl" || pat == "boringssl" || pat == "libcurl" ||
					pat == "vcruntime" || pat == "msvcp" || pat == "api-ms-win-" ||
					pat == "libsystem" || pat == "libobjc" || pat == "libdispatch" ||
					pat == "libdyld" || pat == "libswiftcore" || pat == "libswiftfoundation" ||
					pat == "libcmt" || pat == "libbionic" || pat == "ld-linux" || pat == "linker64" {
					if strings.Contains(clean, pat) {
						return true
					}
				}
			}
		}
		return false
	}

	// 2. System libraries (libc, libc++, MSVC CRT, Apple Foundation/Swift stdlib, Android/Java core).
	if matchesPatterns(systemLibPatterns) {
		return OriginSystemLib
	}

	// 3. Third-party SDKs (AndroidX, Jetpack, Kotlin stdlib, OkHttp, Protobuf, Flutter, Unity, OpenSSL, etc.).
	if matchesPatterns(thirdPartySDKPatterns) {
		return OriginThirdPartySDK
	}

	// 4. Explicit is_lib marker (e.g. from IDA FLIRT / Ghidra FID) defaults to third_party_sdk.
	if metaBool(n.Meta, "is_lib") {
		return OriginThirdPartySDK
	}

	return OriginAppCode
}

func isCoreNonNoiseNode(n Node) bool {
	if ClassifyNodeOrigin(&n) == OriginAppCode {
		return true
	}
	l := InferLayer(n)
	if l == LayerEntry || l == LayerSink {
		return true
	}
	if metaBool(n.Meta, "is_entry") || metaBool(n.Meta, "is_sink") ||
		metaBool(n.Meta, "is_server_rpc") || metaBool(n.Meta, "human_reviewed") ||
		metaBool(n.Meta, "symbol_reviewed") {
		return true
	}
	return false
}

// PruneNoise returns a new Graph with third-party SDK, system library, and
// compiler stub noise folded away without mutating g. When keepBoundaryCalls
// is true, noise nodes directly called by (or calling) app_code/core nodes are
// preserved as boundary anchors while deep internal SDK/stdlib subgraphs
// (noise -> noise) are omitted.
func (g *Graph) PruneNoise(keepBoundaryCalls bool) *Graph {
	if g == nil {
		return New("")
	}
	snap := g.Snapshot()
	core := make(map[string]bool, len(snap.Nodes))
	nodeByID := make(map[string]Node, len(snap.Nodes))
	for _, n := range snap.Nodes {
		nodeByID[n.ID] = n
		if isCoreNonNoiseNode(n) {
			core[n.ID] = true
		}
	}

	kept := make(map[string]bool, len(core))
	boundary := make(map[string]bool)
	for id := range core {
		kept[id] = true
	}

	if keepBoundaryCalls {
		for _, e := range snap.Edges {
			if core[e.SrcID] && !core[e.DstID] {
				kept[e.DstID] = true
				boundary[e.DstID] = true
			} else if !core[e.SrcID] && core[e.DstID] {
				kept[e.SrcID] = true
				boundary[e.SrcID] = true
			}
		}
	}

	outNodes := make([]Node, 0, len(kept))
	for _, n := range snap.Nodes {
		if !kept[n.ID] {
			continue
		}
		cp := cloneNode(n)
		if cp.Meta == nil {
			cp.Meta = make(map[string]any, 2)
		}
		if _, ok := cp.Meta["origin"]; !ok {
			cp.Meta["origin"] = ClassifyNodeOrigin(&cp)
		}
		if boundary[n.ID] {
			cp.Meta["pruned_boundary"] = true
		}
		outNodes = append(outNodes, cp)
	}

	outEdges := make([]Edge, 0, len(snap.Edges))
	for _, e := range snap.Edges {
		if !kept[e.SrcID] || !kept[e.DstID] {
			continue
		}
		// Fold internal noise -> noise edges even if both happen to be boundary nodes.
		if !core[e.SrcID] && !core[e.DstID] {
			continue
		}
		outEdges = append(outEdges, cloneEdge(e))
	}

	pruned := New(snap.TargetID)
	pruned.MergeStatic(outNodes, outEdges)
	return pruned
}
