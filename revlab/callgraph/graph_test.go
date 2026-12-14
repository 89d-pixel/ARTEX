package callgraph

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMergeStaticDeduplicationAndEnrichment(t *testing.T) {
	g := New("target-apk-1")

	// First pass: JADX Java/JNI stub.
	g.MergeStatic(
		[]Node{
			{ID: "java:MainActivity.onClick", Name: "onClick", Lang: LangJava, Pkg: "com.demo.ui", FilePath: "MainActivity.java"},
			{ID: "native:Java_com_demo_Auth_checkVip", Name: "Java_com_demo_Auth_checkVip", Lang: LangNative, Pkg: "libcheck.so", Meta: map[string]any{"source": "jadx"}},
		},
		[]Edge{
			{SrcID: "java:MainActivity.onClick", DstID: "native:Java_com_demo_Auth_checkVip", Kind: EdgeJNI},
		},
	)

	// Second pass: IDA Pro enriches native node with address and extra metadata, plus duplicate edge.
	g.MergeStatic(
		[]Node{
			{ID: "native:Java_com_demo_Auth_checkVip", Name: "Java_com_demo_Auth_checkVip", Lang: LangNative, Addr: "0x14a20", FilePath: "libcheck.so", Meta: map[string]any{"ida_decompiled": true}},
			{ID: "native:hmac_verify", Name: "hmac_verify", Lang: LangNative, Pkg: "libcheck.so", Addr: "0x15100"},
		},
		[]Edge{
			{SrcID: "java:MainActivity.onClick", DstID: "native:Java_com_demo_Auth_checkVip", Kind: EdgeJNI},
			{SrcID: "native:Java_com_demo_Auth_checkVip", DstID: "native:hmac_verify", Kind: EdgeStatic},
		},
	)

	if got := g.NodeCount(); got != 3 {
		t.Fatalf("NodeCount = %d, want 3", got)
	}
	if got := g.EdgeCount(); got != 2 {
		t.Fatalf("EdgeCount = %d, want 2", got)
	}

	n, ok := g.Node("native:Java_com_demo_Auth_checkVip")
	if !ok {
		t.Fatal("missing JNI node")
	}
	if n.Addr != "0x14a20" {
		t.Fatalf("Addr = %q, want 0x14a20", n.Addr)
	}
	if n.Meta["source"] != "jadx" || n.Meta["ida_decompiled"] != true {
		t.Fatalf("unexpected merged meta: %#v", n.Meta)
	}
}

func TestApplyDynamicHitsHighlightAndSynthesizeEdge(t *testing.T) {
	g := New("target-apk-2")
	g.MergeStatic(
		[]Node{
			{ID: "ui:vipBtn", Name: "onVipClick", Lang: LangKotlin, Pkg: "com.demo.ui"},
			{ID: "java:loader", Name: "invokeHidden", Lang: LangJava, Pkg: "com.demo.reflect"},
			{ID: "native:check", Name: "Java_com_demo_check", Lang: LangNative, Pkg: "libsec.so"},
		},
		[]Edge{
			{SrcID: "ui:vipBtn", DstID: "java:loader", Kind: EdgeStatic},
			// Note: static analysis missed the reflective edge java:loader -> native:check!
		},
	)

	t1 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(3 * time.Second)

	summary := g.ApplyDynamicHits([]DynamicHit{
		{SrcID: "ui:vipBtn", DstID: "java:loader", Count: 2, Timestamp: t1, SampleArgs: `{"btn":"vip"}`},
		{SrcID: "java:loader", DstID: "native:check", Count: 1, Timestamp: t2, SampleArgs: `{"uid":"u123"}`},
		{SrcID: "java:loader", DstID: "native:check", Count: 4, Timestamp: t2.Add(time.Second), SampleArgs: `{"uid":"u456"}`},
	})

	if summary.NodesTouched != 3 {
		t.Fatalf("NodesTouched = %d, want 3", summary.NodesTouched)
	}
	if summary.EdgesUpdated != 2 {
		t.Fatalf("EdgesUpdated = %d, want 2 (1 static + 1 repeat dynamic)", summary.EdgesUpdated)
	}
	if summary.EdgesAdded != 1 {
		t.Fatalf("EdgesAdded = %d, want 1", summary.EdgesAdded)
	}

	// Static edge should be highlighted with HitCount = 2.
	staticEdge, ok := g.Edge("ui:vipBtn", "java:loader", EdgeStatic)
	if !ok {
		t.Fatal("missing static edge")
	}
	if staticEdge.HitCount != 2 || staticEdge.FirstHitAt == nil || !staticEdge.FirstHitAt.Equal(t1) {
		t.Fatalf("unexpected static edge hit state: %+v", staticEdge)
	}

	// Missing reflective edge should be synthesized as EdgeDynamic with accumulated count = 5.
	dynEdge, ok := g.Edge("java:loader", "native:check", EdgeDynamic)
	if !ok {
		t.Fatal("expected synthesized EdgeDynamic edge")
	}
	if dynEdge.HitCount != 5 {
		t.Fatalf("dynEdge.HitCount = %d, want 5", dynEdge.HitCount)
	}
	if dynEdge.FirstHitAt == nil || !dynEdge.FirstHitAt.Equal(t2) {
		t.Fatalf("dynEdge.FirstHitAt = %v, want %v", dynEdge.FirstHitAt, t2)
	}
	if dynEdge.SampleArgs != `{"uid":"u456"}` {
		t.Fatalf("dynEdge.SampleArgs = %q", dynEdge.SampleArgs)
	}

	nativeNode, _ := g.Node("native:check")
	if nativeNode.HitCount != 5 {
		t.Fatalf("nativeNode.HitCount = %d, want 5", nativeNode.HitCount)
	}
}

func TestShortestPathCrossLayerJNI(t *testing.T) {
	g := New("target-jni")
	g.MergeStatic(
		[]Node{
			{ID: "entry", Name: "MainActivity.onClick", Lang: LangJava, Pkg: "com.app.ui"},
			{ID: "mid1", Name: "AuthMgr.check", Lang: LangJava, Pkg: "com.app.auth"},
			{ID: "mid2", Name: "SlowWrapper.run", Lang: LangJava, Pkg: "com.app.auth"},
			{ID: "jni", Name: "Java_com_app_Native_sign", Lang: LangNative, Pkg: "libsign.so"},
			{ID: "sink", Name: "AES_encrypt", Lang: LangNative, Pkg: "libcrypto.so"},
			{ID: "isolated", Name: "unused", Lang: LangJava, Pkg: "com.app.unused"},
		},
		[]Edge{
			// Longer path: entry -> mid1 -> mid2 -> jni -> sink (4 hops)
			{SrcID: "entry", DstID: "mid1", Kind: EdgeStatic},
			{SrcID: "mid1", DstID: "mid2", Kind: EdgeStatic},
			{SrcID: "mid2", DstID: "jni", Kind: EdgeJNI},
			// Shorter path: entry -> mid1 -> jni -> sink (3 hops)
			{SrcID: "mid1", DstID: "jni", Kind: EdgeJNI},
			{SrcID: "jni", DstID: "sink", Kind: EdgeStatic},
		},
	)

	nodes, edges, ok := g.ShortestPath("entry", "sink")
	if !ok {
		t.Fatal("expected shortest path to be found")
	}
	wantNodes := []string{"entry", "mid1", "jni", "sink"}
	if len(nodes) != len(wantNodes) {
		t.Fatalf("path = %v, want %v", nodes, wantNodes)
	}
	for i := range wantNodes {
		if nodes[i] != wantNodes[i] {
			t.Fatalf("path[%d] = %q, want %q (full=%v)", i, nodes[i], wantNodes[i], nodes)
		}
	}
	if len(edges) != 3 || edges[1].Kind != EdgeJNI {
		t.Fatalf("unexpected path edges: %+v", edges)
	}

	if _, _, ok := g.ShortestPath("entry", "isolated"); ok {
		t.Fatal("expected unreachable node to return ok=false")
	}
	if p, e, ok := g.ShortestPath("entry", "entry"); !ok || len(p) != 1 || p[0] != "entry" || len(e) != 0 {
		t.Fatalf("self path unexpected: %v %v %v", p, e, ok)
	}
}

func TestClusterByPackageLargeGraph(t *testing.T) {
	g := New("target-large")

	// Create 120 nodes across 6 subpackages under 2 root domains.
	pkgs := []string{
		"com.app.ui.home",
		"com.app.ui.vip",
		"com.app.net.http",
		"com.app.net.ws",
		"org.crypto.aes",
		"org.crypto.hmac",
	}
	var nodes []Node
	var edges []Edge
	for pIdx, pkg := range pkgs {
		for i := 0; i < 20; i++ {
			id := fmt.Sprintf("%s.fn%d", pkg, i)
			nodes = append(nodes, Node{
				ID:       id,
				Name:     fmt.Sprintf("fn%d", i),
				Lang:     LangJava,
				Pkg:      pkg,
				HitCount: int64(i + 1),
			})
			if i > 0 {
				edges = append(edges, Edge{
					SrcID:    fmt.Sprintf("%s.fn%d", pkg, i-1),
					DstID:    id,
					Kind:     EdgeStatic,
					HitCount: 1,
				})
			}
		}
		if pIdx > 0 {
			edges = append(edges, Edge{
				SrcID:    fmt.Sprintf("%s.fn0", pkgs[pIdx-1]),
				DstID:    fmt.Sprintf("%s.fn0", pkg),
				Kind:     EdgeStatic,
				HitCount: 3,
			})
		}
	}
	g.MergeStatic(nodes, edges)

	// Above node count: should not cluster.
	unclustered := g.ClusterByPackage(200)
	if unclustered.Clustered || len(unclustered.Nodes) != 120 {
		t.Fatalf("expected unclustered 120 nodes, got clustered=%v len=%d", unclustered.Clustered, len(unclustered.Nodes))
	}

	// Threshold 10: should cluster cleanly into 6 package nodes with 5 cross-package edges.
	clustered := g.ClusterByPackage(10)
	if !clustered.Clustered {
		t.Fatal("expected Clustered=true")
	}
	if len(clustered.Nodes) != 6 {
		t.Fatalf("clustered nodes = %d, want 6", len(clustered.Nodes))
	}
	if len(clustered.Edges) != 5 {
		t.Fatalf("clustered edges = %d, want 5", len(clustered.Edges))
	}
	for _, cn := range clustered.Nodes {
		if cn.Meta["cluster"] != true || cn.Meta["member_count"] != 20 {
			t.Fatalf("unexpected cluster meta on %s: %#v", cn.ID, cn.Meta)
		}
		// Sum of 1..20 = 210
		if cn.HitCount != 210 {
			t.Fatalf("cluster %s HitCount = %d, want 210", cn.ID, cn.HitCount)
		}
	}

	// Threshold 3: forces progressive prefix coarsening (depth 4 -> 3 -> 2 -> 1 -> com / org).
	coarsened := g.ClusterByPackage(3)
	if !coarsened.Clustered || len(coarsened.Nodes) > 3 {
		t.Fatalf("expected <=3 coarsened nodes, got %d (%+v)", len(coarsened.Nodes), coarsened.Nodes)
	}
}

func TestSubgraphAround(t *testing.T) {
	g := New("target-sub")
	g.MergeStatic(
		[]Node{
			{ID: "n0", Name: "n0", Lang: LangJava},
			{ID: "n1", Name: "n1", Lang: LangJava},
			{ID: "n2", Name: "n2", Lang: LangNative},
			{ID: "n3", Name: "n3", Lang: LangNative},
			{ID: "n4", Name: "n4", Lang: LangNative},
		},
		[]Edge{
			{SrcID: "n0", DstID: "n1", Kind: EdgeStatic},
			{SrcID: "n1", DstID: "n2", Kind: EdgeJNI},
			{SrcID: "n2", DstID: "n3", Kind: EdgeStatic},
			{SrcID: "n3", DstID: "n4", Kind: EdgeStatic},
		},
	)

	// 1-hop around n2 should include incoming n1, center n2, outgoing n3 (and edges n1->n2, n2->n3).
	sub := g.SubgraphAround("n2", 1)
	if sub.NodeCount() != 3 || sub.EdgeCount() != 2 {
		t.Fatalf("sub(n2, 1) nodes=%d edges=%d, want 3, 2", sub.NodeCount(), sub.EdgeCount())
	}
	if _, ok := sub.Node("n0"); ok {
		t.Fatal("n0 should not be in 1-hop subgraph around n2")
	}
	if _, ok := sub.Node("n4"); ok {
		t.Fatal("n4 should not be in 1-hop subgraph around n2")
	}

	// Depth 0 includes only center node.
	sub0 := g.SubgraphAround("n2", 0)
	if sub0.NodeCount() != 1 || sub0.EdgeCount() != 0 {
		t.Fatalf("sub(n2, 0) nodes=%d edges=%d, want 1, 0", sub0.NodeCount(), sub0.EdgeCount())
	}

	// Unknown node yields empty graph.
	empty := g.SubgraphAround("missing", 2)
	if empty.NodeCount() != 0 || empty.EdgeCount() != 0 {
		t.Fatalf("expected empty graph for missing center")
	}
}

func TestNormalizeHitTruncatesTextOnRuneBoundary(t *testing.T) {
	long := strings.Repeat("界", MaxHitSampleArgsLen) // 3 bytes per rune
	h, err := NormalizeHit(DynamicHit{SrcID: "a", DstID: "b", SampleArgs: long + "\x00", SrcName: "n\x00ame"})
	if err != nil {
		t.Fatalf("NormalizeHit: %v", err)
	}
	if len(h.SampleArgs) > MaxHitSampleArgsLen || !utf8.ValidString(h.SampleArgs) {
		t.Fatalf("SampleArgs len=%d valid=%v, want <= %d and valid UTF-8", len(h.SampleArgs), utf8.ValidString(h.SampleArgs), MaxHitSampleArgsLen)
	}
	if h.SrcName != "name" {
		t.Fatalf("SrcName = %q, want NUL stripped", h.SrcName)
	}
	if h.Count != 1 {
		t.Fatalf("Count = %d, want default 1", h.Count)
	}
	if _, err := NormalizeHit(DynamicHit{}); err == nil {
		t.Fatalf("NormalizeHit(empty) succeeded, want error")
	}
}

func TestApplyDynamicHitsSaturates(t *testing.T) {
	g := New("t")
	g.ApplyDynamicHits([]DynamicHit{{SrcID: "a", DstID: "b", Count: 1}})
	// Force a counter right below the ceiling, then add more.
	g.mu.Lock()
	g.nodes["a"].HitCount = MaxHitCount - 1
	g.mu.Unlock()
	g.ApplyDynamicHits([]DynamicHit{{SrcID: "a", DstID: "b", Count: MaxHitCountPerEvent}})
	for _, n := range g.Nodes() {
		if n.ID == "a" && n.HitCount != MaxHitCount {
			t.Fatalf("saturated HitCount = %d, want %d", n.HitCount, MaxHitCount)
		}
		if n.HitCount < 0 {
			t.Fatalf("node %s HitCount overflowed to %d", n.ID, n.HitCount)
		}
	}
}

// ---------------------------------------------------------------------------
// Layers, behaviors, edge kinds
// ---------------------------------------------------------------------------

func TestEdgeKindAndEnumValidation(t *testing.T) {
	for _, k := range []EdgeKind{EdgeStatic, EdgeJNI, EdgeReflect, EdgeDynamic, EdgeVMHandler, EdgeDeobfRecovered,
		EdgeIPC, EdgeHook, EdgeMemRW, EdgeSyscall, EdgeNetwork, EdgeDataFlow} {
		if !k.Valid() {
			t.Errorf("%q should be valid", k)
		}
	}
	if EdgeKind("bogus").Valid() || EdgeKind("").Valid() {
		t.Error("unknown edge kinds must be invalid")
	}
	// Wire values are part of the server/web contract.
	wire := map[EdgeKind]string{EdgeIPC: "ipc", EdgeHook: "hook", EdgeMemRW: "mem_rw", EdgeSyscall: "syscall",
		EdgeNetwork: "network", EdgeDataFlow: "data_flow"}
	for k, v := range wire {
		if string(k) != v {
			t.Errorf("%v wire value = %q, want %q", k, k, v)
		}
	}
	// Old kinds keep their relative priority (findEdgeForHitLocked relies on it).
	if !(edgeKindPriority(EdgeJNI) < edgeKindPriority(EdgeStatic) && edgeKindPriority(EdgeStatic) < edgeKindPriority(EdgeDynamic) &&
		edgeKindPriority(EdgeDynamic) < edgeKindPriority(EdgeIPC) && edgeKindPriority(EdgeDataFlow) < edgeKindPriority("x")) {
		t.Error("edge kind priority order changed")
	}

	if got := AllNodeLayers(); len(got) != 5 || got[0] != LayerEntry || got[4] != LayerSink {
		t.Fatalf("AllNodeLayers = %v", got)
	}
	if got := AllBehaviorKinds(); len(got) != 10 {
		t.Fatalf("AllBehaviorKinds = %v", got)
	}
	for _, b := range AllBehaviorKinds() {
		if !b.Valid() || BehaviorLabelZH(b) == string(b) {
			t.Errorf("behavior %q invalid or missing label", b)
		}
		if got, ok := ParseBehaviorKind(strings.ToUpper(string(b))); !ok || got != b {
			t.Errorf("ParseBehaviorKind(%q) = %q,%v", strings.ToUpper(string(b)), got, ok)
		}
	}
	for in, want := range map[string]BehaviorKind{"UI-Render": BehaviorUIRender, " net ": BehaviorNetwork, "kernel": BehaviorKernelDriver, "mem_rw": BehaviorMemory} {
		if got, ok := ParseBehaviorKind(in); !ok || got != want {
			t.Errorf("ParseBehaviorKind(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "gpu", "sinks"} {
		if _, ok := ParseBehaviorKind(bad); ok {
			t.Errorf("ParseBehaviorKind(%q) should fail", bad)
		}
		if _, ok := ParseNodeLayer(bad); ok {
			t.Errorf("ParseNodeLayer(%q) should fail", bad)
		}
	}
	if l, ok := ParseNodeLayer(" Native "); !ok || l != LayerNative || !l.Valid() || NodeLayer("x").Valid() {
		t.Fatalf("ParseNodeLayer native = %q,%v", l, ok)
	}
}

func TestInferLayer(t *testing.T) {
	cases := []struct {
		name string
		n    Node
		want NodeLayer
	}{
		{"explicit layer wins over everything", Node{ID: "sink:x", Name: "Java_a_b", Lang: LangNative, Meta: map[string]any{"layer": "app", "is_entry": true}}, LayerApp},
		{"invalid explicit layer ignored", Node{ID: "x", Lang: LangNative, Meta: map[string]any{"layer": "weird"}}, LayerNative},
		{"is_entry bool", Node{ID: "x", Lang: LangJava, Meta: map[string]any{"is_entry": true}}, LayerEntry},
		{"is_entry string from JSON-ish source", Node{ID: "x", Meta: map[string]any{"is_entry": "true"}}, LayerEntry},
		{"behavior -> sink", Node{ID: "x", Lang: LangNative, Meta: map[string]any{"behavior": "network"}}, LayerSink},
		{"invalid behavior ignored", Node{ID: "x", Lang: LangNative, Meta: map[string]any{"behavior": "???"}}, LayerNative},
		{"is_sink", Node{ID: "x", Meta: map[string]any{"is_sink": true}}, LayerSink},
		{"is_jni_bridge", Node{ID: "x", Lang: LangNative, Meta: map[string]any{"is_jni_bridge": true}}, LayerBridge},
		{"Java_ name", Node{ID: "native:Java_com_a_B_c", Name: "Java_com_a_B_c", Lang: LangNative}, LayerBridge},
		{"JNI_OnLoad name", Node{ID: "n", Name: "JNI_OnLoad", Lang: LangNative}, LayerBridge},
		{"entry: prefix", Node{ID: "entry:app.apk"}, LayerEntry},
		{"sink: prefix", Node{ID: "sink:memory"}, LayerSink},
		{"jni: prefix", Node{ID: "jni:lib.so!x"}, LayerBridge},
		{"native lang", Node{ID: "n", Lang: LangNative}, LayerNative},
		{"pe native lang", Node{ID: "n", Lang: LangPENative}, LayerNative},
		{"java lang", Node{ID: "n", Lang: LangJava}, LayerApp},
		{"objc lang", Node{ID: "n", Lang: LangObjC}, LayerApp},
		{"no info", Node{ID: "n"}, LayerApp},
	}
	for _, c := range cases {
		if got := InferLayer(c.n); got != c.want {
			t.Errorf("%s: InferLayer = %q, want %q", c.name, got, c.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Path queries
// ---------------------------------------------------------------------------

func pathGraph() *Graph {
	g := New("paths")
	g.MergeStatic([]Node{
		{ID: "entry", Meta: map[string]any{"is_entry": true}},
		{ID: "a", Lang: LangJava}, {ID: "b", Lang: LangJava}, {ID: "c", Lang: LangNative},
		{ID: "sinkNet", Meta: map[string]any{"behavior": "network"}},
		{ID: "sinkMem", Meta: map[string]any{"behavior": "memory"}},
		{ID: "orphanRoot", Lang: LangNative},
	}, []Edge{
		{SrcID: "entry", DstID: "a"}, {SrcID: "entry", DstID: "b"},
		{SrcID: "a", DstID: "c"}, {SrcID: "b", DstID: "c"},
		{SrcID: "c", DstID: "sinkNet", Kind: EdgeNetwork},
		{SrcID: "c", DstID: "a", Kind: EdgeReflect}, // cycle a <-> c
		{SrcID: "entry", DstID: "sinkNet", Kind: EdgeNetwork},
		{SrcID: "b", DstID: "sinkMem", Kind: EdgeMemRW},
		{SrcID: "orphanRoot", DstID: "sinkMem", Kind: EdgeMemRW},
		{SrcID: "a", DstID: "c", Kind: EdgeJNI}, // parallel edge must not duplicate paths
	})
	return g
}

func TestFindPathsOrderingCyclesAndBounds(t *testing.T) {
	g := pathGraph()
	paths := g.FindPaths("entry", "sinkNet", 0, 0)
	want := [][]string{{"entry", "sinkNet"}, {"entry", "a", "c", "sinkNet"}, {"entry", "b", "c", "sinkNet"}}
	if len(paths) != len(want) {
		t.Fatalf("got %d paths: %+v", len(paths), paths)
	}
	for i := range want {
		if !slices.Equal(paths[i].NodeIDs, want[i]) || paths[i].Length != len(want[i])-1 || len(paths[i].Edges) != paths[i].Length {
			t.Fatalf("path %d = %+v, want %v", i, paths[i], want[i])
		}
		for j, e := range paths[i].Edges {
			if e.SrcID != paths[i].NodeIDs[j] || e.DstID != paths[i].NodeIDs[j+1] {
				t.Fatalf("edge %d does not connect path nodes: %+v", j, e)
			}
		}
	}
	// Parallel edges: the JNI edge (higher priority) represents a->c.
	if paths[1].Edges[1].Kind != EdgeJNI {
		t.Fatalf("a->c edge kind = %s, want jni", paths[1].Edges[1].Kind)
	}

	// Dynamic hits reorder same-length paths: b-route becomes preferred.
	g.ApplyDynamicHits([]DynamicHit{{SrcID: "entry", DstID: "b", Count: 3}, {SrcID: "b", DstID: "c", Count: 3}})
	paths = g.FindPaths("entry", "sinkNet", 0, 0)
	if !slices.Equal(paths[1].NodeIDs, []string{"entry", "b", "c", "sinkNet"}) {
		t.Fatalf("hit path not preferred among equal lengths: %+v", paths)
	}

	if got := g.FindPaths("entry", "sinkNet", 1, 0); len(got) != 1 || got[0].Length != 1 {
		t.Fatalf("maxDepth=1 paths = %+v", got)
	}
	if got := g.FindPaths("entry", "sinkNet", 0, 1); len(got) != 1 {
		t.Fatalf("limit=1 paths = %+v", got)
	}
	if got := g.FindPaths("entry", "entry", 0, 0); len(got) != 1 || got[0].Length != 0 || got[0].Edges == nil {
		t.Fatalf("self path = %+v", got)
	}
	if got := g.FindPaths("entry", "missing", 0, 0); got != nil {
		t.Fatalf("missing target = %+v", got)
	}
	if got := g.FindPaths("sinkNet", "entry", 0, 0); len(got) != 0 {
		t.Fatalf("reverse direction must find nothing: %+v", got)
	}
}

func TestClampPathBounds(t *testing.T) {
	cases := [][4]int{{0, 0, 12, 8}, {-1, -5, 12, 8}, {5, 3, 5, 3}, {100, 100, 20, 32}, {20, 32, 20, 32}}
	for _, c := range cases {
		d, l := clampPathBounds(c[0], c[1])
		if d != c[2] || l != c[3] {
			t.Errorf("clampPathBounds(%d,%d) = %d,%d want %d,%d", c[0], c[1], d, l, c[2], c[3])
		}
	}
}

// A layered complete DAG has width^(layers-1) simple paths (here 8^9 ≈ 1.3e8);
// the bounded search must stay fast and return the limit.
func TestFindPathsExplosionIsBounded(t *testing.T) {
	g := New("dense")
	const layers, width = 10, 8
	var nodes []Node
	var edges []Edge
	nodes = append(nodes, Node{ID: "src", Meta: map[string]any{"is_entry": true}}, Node{ID: "dst", Meta: map[string]any{"behavior": "crypto"}})
	id := func(l, w int) string { return fmt.Sprintf("L%d_%d", l, w) }
	for l := 0; l < layers; l++ {
		for w := 0; w < width; w++ {
			nodes = append(nodes, Node{ID: id(l, w), Lang: LangNative})
			if l == 0 {
				edges = append(edges, Edge{SrcID: "src", DstID: id(l, w)})
			} else {
				for p := 0; p < width; p++ {
					edges = append(edges, Edge{SrcID: id(l-1, p), DstID: id(l, w)})
					edges = append(edges, Edge{SrcID: id(l, w), DstID: id(l-1, p), Kind: EdgeDynamic}) // back edges: cycles
				}
			}
			if l == layers-1 {
				edges = append(edges, Edge{SrcID: id(l, w), DstID: "dst"})
			}
		}
	}
	g.MergeStatic(nodes, edges)
	start := time.Now()
	paths := g.FindPaths("src", "dst", 20, 32)
	if len(paths) != 32 {
		t.Fatalf("paths = %d, want 32", len(paths))
	}
	for _, p := range paths {
		if p.Length != layers+1 {
			t.Fatalf("expected shortest length %d, got %d", layers+1, p.Length)
		}
	}
	sinkPaths := g.FindPathsToSinks("", 20, 32)
	if len(sinkPaths) != 1 || sinkPaths[0].Length != layers+1 {
		t.Fatalf("FindPathsToSinks on dense graph = %d paths", len(sinkPaths))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("bounded search too slow: %s", d)
	}
}

func TestFindPathsToSinks(t *testing.T) {
	g := pathGraph()

	// Explicit start: best path per sink.
	got := g.FindPathsToSinks("entry", 0, 0)
	if len(got) != 2 {
		t.Fatalf("from entry: %+v", got)
	}
	if !slices.Equal(got[0].NodeIDs, []string{"entry", "sinkNet"}) || !slices.Equal(got[1].NodeIDs, []string{"entry", "b", "sinkMem"}) {
		t.Fatalf("from entry ordering: %+v", got)
	}

	// Auto mode: entry + in-degree-0 roots (orphanRoot); one path per (start,sink).
	auto := g.FindPathsToSinks("", 0, 0)
	if len(auto) != 3 {
		t.Fatalf("auto: %+v", auto)
	}
	starts := map[string]bool{}
	for i, p := range auto {
		starts[p.NodeIDs[0]] = true
		if i > 0 && auto[i-1].Length > p.Length {
			t.Fatalf("auto results not sorted by length: %+v", auto)
		}
		last, _ := g.Node(p.NodeIDs[len(p.NodeIDs)-1])
		if InferLayer(last) != LayerSink {
			t.Fatalf("path does not end at a sink: %+v", p)
		}
	}
	if !starts["entry"] || !starts["orphanRoot"] {
		t.Fatalf("auto starts = %v", starts)
	}
	if lim := g.FindPathsToSinks("", 0, 1); len(lim) != 1 {
		t.Fatalf("limit=1: %+v", lim)
	}

	// Dynamic hits break ties between equal-length candidates.
	g2 := New("tie")
	g2.MergeStatic([]Node{
		{ID: "e1", Meta: map[string]any{"is_entry": true}}, {ID: "e2", Meta: map[string]any{"is_entry": true}},
		{ID: "s1", Meta: map[string]any{"behavior": "hook"}}, {ID: "s2", Meta: map[string]any{"behavior": "ipc"}},
	}, []Edge{{SrcID: "e1", DstID: "s1"}, {SrcID: "e2", DstID: "s2"}})
	g2.ApplyDynamicHits([]DynamicHit{{SrcID: "e2", DstID: "s2", Count: 5}})
	tie := g2.FindPathsToSinks("", 0, 0)
	if len(tie) != 2 || tie[0].NodeIDs[0] != "e2" {
		t.Fatalf("hit path should rank first: %+v", tie)
	}

	if got := g.FindPathsToSinks("sinkNet", 0, 0); len(got) != 1 || got[0].Length != 0 {
		t.Fatalf("from a sink: %+v", got)
	}
	if got := g.FindPathsToSinks("missing", 0, 0); got != nil {
		t.Fatalf("missing start: %+v", got)
	}
	noSinks := New("x")
	noSinks.MergeStatic(nil, []Edge{{SrcID: "a", DstID: "b"}})
	if got := noSinks.FindPathsToSinks("", 0, 0); got != nil {
		t.Fatalf("no sinks: %+v", got)
	}
	if got := New("empty").FindPathsToSinks("", 0, 0); got != nil {
		t.Fatalf("empty graph: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

func TestMergeIncrementalSemantics(t *testing.T) {
	g := New("merge")
	na, ea := g.Merge([]Node{{
		ID: "native:check", Name: "native:check", Lang: LangNative, HitCount: 3,
		Meta: map[string]any{
			"semantic_name":   "旧名称",
			"summary":         "old",
			"tags":            []string{"jni", "vip"},
			"static_evidence": []any{"ida: xref 0x1000"},
			"trace_samples":   []any{map[string]any{"id": "t1", "args": "uid=1"}},
			"ida_func_size":   120,
			"keep_me":         "x",
		},
	}}, []Edge{{SrcID: "java:Vip.isVip", DstID: "native:check", Kind: EdgeJNI, HitCount: 2}})
	if na != 2 || ea != 1 { // node + placeholder for java:Vip.isVip
		t.Fatalf("first merge added %d nodes %d edges, want 2/1", na, ea)
	}

	na, ea = g.Merge([]Node{{
		ID: "native:check", Name: "check_vip", Addr: "0x14a20", HitCount: 1,
		Meta: map[string]any{
			"semantic_name":   "VIP 校验",
			"summary":         "", // empty must not erase
			"tags":            []any{"vip", "crypto"},
			"static_evidence": "ghidra: calls HMAC",
			"trace_samples":   []any{map[string]any{"id": "t1", "args": "dup"}, map[string]any{"id": "t2", "args": "uid=2"}},
			"evidence_links":  []any{map[string]any{"id": "traffic-1", "kind": "traffic"}},
			"ida_func_size":   999, // non-semantic existing key: keep old
			"new_key":         true,
		},
	}, {ID: ""}}, []Edge{
		{SrcID: "java:Vip.isVip", DstID: "native:check", Kind: EdgeJNI, HitCount: 1},
		{SrcID: "native:check", DstID: "sink:crypto"},
		{SrcID: "", DstID: "x"},
	})
	if na != 1 || ea != 1 { // sink:crypto placeholder, one new static edge
		t.Fatalf("second merge added %d nodes %d edges, want 1/1", na, ea)
	}
	n, _ := g.Node("native:check")
	if n.Name != "check_vip" || n.Addr != "0x14a20" || n.HitCount != 3 {
		t.Fatalf("node fields = %+v", n)
	}
	m := n.Meta
	if m["semantic_name"] != "VIP 校验" || m["summary"] != "old" || m["ida_func_size"] != 120 || m["keep_me"] != "x" || m["new_key"] != true {
		t.Fatalf("meta = %#v", m)
	}
	if tags, _ := m["tags"].([]string); !slices.Equal(tags, []string{"jni", "vip", "crypto"}) {
		t.Fatalf("tags = %#v", m["tags"])
	}
	if ev, _ := m["static_evidence"].([]string); !slices.Equal(ev, []string{"ida: xref 0x1000", "ghidra: calls HMAC"}) {
		t.Fatalf("static_evidence = %#v", m["static_evidence"])
	}
	if ts, _ := m["trace_samples"].([]any); len(ts) != 2 {
		t.Fatalf("trace_samples deduped by id = %#v", m["trace_samples"])
	}
	if el, _ := m["evidence_links"].([]any); len(el) != 1 {
		t.Fatalf("evidence_links = %#v", m["evidence_links"])
	}
	if e, _ := g.Edge("java:Vip.isVip", "native:check", EdgeJNI); e.HitCount != 2 {
		t.Fatalf("edge hit count = %d, want max 2", e.HitCount)
	}
	if e, ok := g.Edge("native:check", "sink:crypto", EdgeStatic); !ok || e.Kind != EdgeStatic {
		t.Fatal("default edge kind should be static")
	}

	// Idempotent: re-merging the snapshot adds nothing and changes nothing.
	snap := g.Snapshot()
	na, ea = g.Merge(snap.Nodes, snap.Edges)
	if na != 0 || ea != 0 {
		t.Fatalf("re-merge added %d/%d", na, ea)
	}
	if again, _ := g.Node("native:check"); len(again.Meta["tags"].([]string)) != 3 {
		t.Fatalf("re-merge duplicated list entries: %#v", again.Meta["tags"])
	}

	// Merge must not alias caller-owned maps.
	in := map[string]any{"summary": "s"}
	g.Merge([]Node{{ID: "alias", Meta: in}}, nil)
	in["summary"] = "mutated"
	if n, _ := g.Node("alias"); n.Meta["summary"] != "s" {
		t.Fatal("Merge aliased the input Meta map")
	}
}

func TestMergeMetaListCap(t *testing.T) {
	var old []string
	for i := 0; i < maxMetaListLen; i++ {
		old = append(old, fmt.Sprintf("e%d", i))
	}
	merged := mergeMetaList(old, []string{"newest"}).([]string)
	if len(merged) != maxMetaListLen || merged[len(merged)-1] != "newest" || merged[0] != "e1" {
		t.Fatalf("cap kept wrong window: len=%d first=%s last=%s", len(merged), merged[0], merged[len(merged)-1])
	}
	mixed := mergeMetaList("a", []any{map[string]any{"k": 1}, "a"}).([]any)
	if len(mixed) != 2 {
		t.Fatalf("mixed merge = %#v", mixed)
	}
}

// ---------------------------------------------------------------------------
// Markdown / Mermaid report
// ---------------------------------------------------------------------------

func reportGraph() (*Graph, []FeatureFlow) {
	g := New("report-target")
	g.Merge([]Node{
		{ID: "entry:app", Name: "app.apk", Meta: map[string]any{"is_entry": true, "semantic_name": `入口 "App" (main)`}},
		{ID: "java:Vip.isVip", Name: "isVip", Lang: LangJava, Meta: map[string]any{"semantic_name": "isVip() [VIP|check] {x} <b> #1;"}},
		{ID: "jni:lib!Java_Vip_isVip", Name: "Java_Vip_isVip", Lang: LangNative, Addr: "0x14a20", Meta: map[string]any{
			"summary":         "JNI 校验\n入口",
			"pseudocode":      "int check(){\n  // ``` tricky fence\n  return hmac(a, b);\n}",
			"decompiler":      "ida",
			"static_evidence": []string{"libcheck.so 导出 Java_Vip_isVip"},
			"trace_samples":   []any{"uid=1001 -> true"},
		}},
		{ID: "module:lib", Name: "libcheck.so", Lang: LangNative},
		{ID: "sink:crypto", Name: "加解密", Meta: map[string]any{"behavior": "crypto", "static_evidence": []string{"libcheck.so → HMAC"}}},
	}, []Edge{
		{SrcID: "entry:app", DstID: "java:Vip.isVip"},
		{SrcID: "java:Vip.isVip", DstID: "jni:lib!Java_Vip_isVip", Kind: EdgeJNI},
		{SrcID: "jni:lib!Java_Vip_isVip", DstID: "module:lib"},
		{SrcID: "module:lib", DstID: "sink:crypto", Kind: EdgeDataFlow},
	})
	g.ApplyDynamicHits([]DynamicHit{{SrcID: "java:Vip.isVip", DstID: "jni:lib!Java_Vip_isVip", Count: 4, SampleArgs: "uid=1001|vip"}})
	flows := []FeatureFlow{
		{ID: "flow-crypto", Title: "VIP 校验链路", Summary: "Java 层 isVip 经 JNI 调用 HMAC", Category: "crypto",
			EntryNodeID: "entry:app", SinkNodeIDs: []string{"sink:crypto"},
			NodeIDs: []string{"entry:app", "java:Vip.isVip", "jni:lib!Java_Vip_isVip", "module:lib", "sink:crypto", "ghost"},
			Steps:   []string{"点击 VIP", "JNI 校验"}},
		{ID: "flow-other", Title: "其他切片", NodeIDs: []string{"entry:app"}},
	}
	return g, flows
}

var (
	mermaidNodeLine = regexp.MustCompile(`^    n\d+(?:\(\["|\{\{"|\[")(.*)(?:"\]\)|"\}\}|"\])$`)
	mermaidEdgeLine = regexp.MustCompile(`^  n\d+ (?:-->|==>)\|"(.*)"\| n\d+$`)
	mermaidSubgraph = regexp.MustCompile(`^  subgraph L_[a-z]+\["(.*)"\]$`)
)

// assertMermaidValid checks every line of every mermaid block against the
// grammar subset we emit, and that labels contain no raw syntax characters.
func assertMermaidValid(t *testing.T, md string) int {
	t.Helper()
	blocks := strings.Split(md, "```mermaid\n")
	for _, blk := range blocks[1:] {
		body, _, ok := strings.Cut(blk, "```")
		if !ok {
			t.Fatal("unterminated mermaid block")
		}
		lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
		if lines[0] != "flowchart LR" {
			t.Fatalf("first line = %q", lines[0])
		}
		for _, ln := range lines[1:] {
			var label string
			switch {
			case mermaidNodeLine.MatchString(ln):
				label = mermaidNodeLine.FindStringSubmatch(ln)[1]
			case mermaidEdgeLine.MatchString(ln):
				label = mermaidEdgeLine.FindStringSubmatch(ln)[1]
			case mermaidSubgraph.MatchString(ln):
				label = mermaidSubgraph.FindStringSubmatch(ln)[1]
			case ln == "  end", strings.HasPrefix(ln, "  classDef "), regexp.MustCompile(`^  class (n\d+,)*n\d+ [a-z]+$`).MatchString(ln):
				continue
			default:
				t.Fatalf("unexpected mermaid line %q", ln)
			}
			if strings.ContainsAny(label, "\"()[]{}<>|`\n") {
				t.Fatalf("unescaped mermaid label %q in line %q", label, ln)
			}
		}
	}
	return len(blocks) - 1
}

func TestToMarkdownReport(t *testing.T) {
	g, flows := reportGraph()
	md := g.ToMarkdownReport("Demo|App", flows, "")
	for _, want := range []string{
		"# 调用图分析报告：Demo|App",
		"| 目标 | Demo\\|App |",
		"## 2. 五层泳道统计",
		"| 入口层 (`entry`) | 1 |",
		"| 行为 Sink 层 (`sink`) | 1 |",
		"## 3. 行为 Sink 概览",
		"| 加解密/摘要 | `crypto` |",
		"### 4.1 VIP 校验链路",
		"- 类别：加解密/摘要 (`crypto`)",
		"1. 点击 VIP",
		"## 5. 关键节点证据",
		"- 地址：`0x14a20`",
		"libcheck.so 导出 Java_Vip_isVip",
		"uid=1001 -> true",
		"uid=1001|vip",
		"- 反编译器：ida",
		"````c\n", // fence longer than the ``` inside the pseudocode
		"jni ×4",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q\n%s", want, md)
		}
	}
	if n := assertMermaidValid(t, md); n != 2 {
		t.Fatalf("mermaid blocks = %d, want 2", n)
	}
	if strings.Contains(md, "ghost") {
		t.Error("unknown node IDs in a flow must be skipped")
	}
	if !strings.Contains(md, "#quot;App#quot; #40;main#41;") || !strings.Contains(md, "#91;VIP#124;check#93;") {
		t.Errorf("labels not entity-escaped:\n%s", md)
	}

	one := g.ToMarkdownReport("Demo", flows, "flow-crypto")
	if strings.Contains(one, "其他切片") || !strings.Contains(one, "VIP 校验链路") {
		t.Fatal("flowID filter failed")
	}
	missing := g.ToMarkdownReport("Demo", flows, "nope")
	if !strings.Contains(missing, "未找到功能切片 `nope`") || !strings.Contains(missing, "其他切片") {
		t.Fatal("unknown flowID should note and fall back to all flows")
	}

	auto := g.ToMarkdownReport("", nil, "")
	if !strings.Contains(auto, "# 调用图分析报告：report-target") || !strings.Contains(auto, "自动路径 1") {
		t.Fatalf("auto flows missing:\n%s", auto)
	}
	assertMermaidValid(t, auto)

	empty := New("e").ToMarkdownReport("x", nil, "")
	if !strings.Contains(empty, "未发现入口到行为 Sink 的链路") {
		t.Fatalf("empty graph report:\n%s", empty)
	}
}

func TestMermaidEscapeLabelAndCodeFence(t *testing.T) {
	got := MermaidEscapeLabel(`a"b(c)[d]{e}<f>|g` + "`h;i&j#k\nl")
	want := "a#quot;b#40;c#41;#91;d#93;#123;e#125;#lt;f#gt;#124;g#96;h#59;i#38;j#35;k l"
	if got != want {
		t.Fatalf("MermaidEscapeLabel = %q\nwant %q", got, want)
	}
	long := MermaidEscapeLabel(strings.Repeat("长", 100))
	if utf8.RuneCountInString(long) != mermaidLabelMaxRunes || !strings.HasSuffix(long, "…") {
		t.Fatalf("long label = %q", long)
	}
	if codeFence("no ticks") != "```" || codeFence("a ```` b") != "`````" {
		t.Fatal("codeFence length wrong")
	}
}

// Run with -race: Merge/ApplyDynamicHits writers vs. path and report readers.
func TestGraphConcurrentMergeAndQueries(t *testing.T) {
	g, flows := reportGraph()
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(3)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				id := fmt.Sprintf("n%d_%d", w, i)
				g.Merge([]Node{{ID: id, Lang: LangNative, Meta: map[string]any{"tags": []string{"t"}}}},
					[]Edge{{SrcID: "module:lib", DstID: id}, {SrcID: id, DstID: "sink:crypto", Kind: EdgeDataFlow}})
			}
		}(w)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				g.ApplyDynamicHits([]DynamicHit{{SrcID: "module:lib", DstID: "sink:crypto"}})
				_ = g.FindPaths("entry:app", "sink:crypto", 0, 0)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_ = g.FindPathsToSinks("", 0, 0)
				_ = g.ToMarkdownReport("x", flows, "")
			}
		}()
	}
	wg.Wait()
	if g.NodeCount() != 5+4*50 {
		t.Fatalf("NodeCount = %d", g.NodeCount())
	}
}

// Task #2: Kimi sent flows[].steps as objects and every upsert failed with
// "cannot unmarshal object into Go struct field FeatureFlow.steps of type string".
func TestFeatureFlowStepsAcceptObjectsAndStrings(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want []string
	}{
		{"strings", `["点击 VIP", "JNI 校验"]`, []string{"点击 VIP", "JNI 校验"}},
		{"task2 objects", `[{"order": 1, "action": "点击登录", "detail": "调用 NativeGuard.nativeCheckCardPrefix"},
			{"order": 2, "action": "native 校验", "node_id": "native:libguard.so!0x1a2b0"}]`,
			[]string{"1. 点击登录 — 调用 NativeGuard.nativeCheckCardPrefix", "2. native 校验 — [native:libguard.so!0x1a2b0]"}},
		{"alternate keys", `[{"step": "3", "title": "签名", "description": "HMAC-SHA256", "evidence": "strings: hmac_key"}]`,
			[]string{"3. 签名 — HMAC-SHA256；strings: hmac_key"}},
		{"name and summary only", `[{"index": 4.0, "name": "上报"}, {"summary": "仅摘要"}]`,
			[]string{"4. 上报", "仅摘要"}},
		{"detail without title", `[{"order": 5, "detail": "只有细节", "node_id": "java:A.b"}]`,
			[]string{"5. 只有细节 — [java:A.b]"}},
		{"node already in detail", `[{"action": "调用", "detail": "进入 java:A.b", "node_id": "java:A.b"}]`,
			[]string{"调用 — 进入 java:A.b"}},
		{"mixed with null and numbers", `["a", null, 7, {"action": "b"}, true]`, []string{"a", "7", "b", "true"}},
		{"unknown object keys keep data", `[{"foo": "bar", "x": 1}]`, []string{`{"foo":"bar","x":1}`}},
		{"empty object dropped", `[{}, " "]`, []string{}},
		{"nested evidence list", `[{"action": "取证", "evidence": ["s1", {"name": "s2"}]}]`, []string{"取证 — s1, s2"}},
		{"multi-line string", `"第一步\n\n 第二步 "`, []string{"第一步", "第二步"}},
		{"single object", `{"order": 1, "action": "唯一"}`, []string{"1. 唯一"}},
		{"null", `null`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var steps FlowSteps
			if err := json.Unmarshal([]byte(tc.raw), &steps); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.raw, err)
			}
			if !slices.Equal([]string(steps), tc.want) || (tc.want == nil) != (steps == nil) {
				t.Fatalf("steps = %q, want %q", []string(steps), tc.want)
			}
		})
	}
}

func TestFeatureFlowStepsRoundTripAsStringArray(t *testing.T) {
	raw := `{"id":"flow-login","title":"登录","steps":[{"order":1,"action":"点击登录","detail":"调用 NativeGuard.nativeCheckCardPrefix"},"2. 返回"]}`
	var f FeatureFlow
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatalf("FeatureFlow with object steps must decode: %v", err)
	}
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	// Serialized form is a plain []string: old rows and the web UI read it as-is.
	var generic struct {
		Steps []string `json:"steps"`
	}
	if err := json.Unmarshal(out, &generic); err != nil {
		t.Fatalf("marshaled steps are not a string array: %s (%v)", out, err)
	}
	want := []string{"1. 点击登录 — 调用 NativeGuard.nativeCheckCardPrefix", "2. 返回"}
	if !slices.Equal(generic.Steps, want) {
		t.Fatalf("round trip steps = %q, want %q", generic.Steps, want)
	}
	// Re-decoding the stored form is the identity.
	var again FeatureFlow
	if err := json.Unmarshal(out, &again); err != nil || !slices.Equal([]string(again.Steps), want) {
		t.Fatalf("re-decode = %q (%v)", []string(again.Steps), err)
	}
	// No steps: omitempty keeps the field out, as before.
	if b, _ := json.Marshal(FeatureFlow{ID: "x", Title: "t"}); strings.Contains(string(b), "steps") {
		t.Fatalf("empty steps serialized: %s", b)
	}
	// Truly malformed JSON is still an error, not silently accepted.
	if err := json.Unmarshal([]byte(`{"steps":[1,}`), &again); err == nil {
		t.Fatal("malformed JSON accepted")
	}
}
