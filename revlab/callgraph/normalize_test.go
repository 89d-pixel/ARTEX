package callgraph

import (
	"testing"
	"time"
)

func TestNormalizeJNIDescriptorAndNodeID(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "smali object params with spaces after semicolons",
			in:   "Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager; Ljava/lang/String; Ljava/lang/String;)Z",
			want: "Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;)Z",
		},
		{
			name: "smali primitive array params with spaces",
			in:   "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyAuthoritySig([B [B)Z",
			want: "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyAuthoritySig([B[B)Z",
		},
		{
			name: "smali release sig array params with spaces",
			in:   "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyReleaseSig([B [B)Z",
			want: "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyReleaseSig([B[B)Z",
		},
		{
			name: "smali sha256 string params with spaces",
			in:   "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyFileSha256(Ljava/lang/String; Ljava/lang/String;)Z",
			want: "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyFileSha256(Ljava/lang/String;Ljava/lang/String;)Z",
		},
		{
			name: "standalone jni descriptor with padding and commas",
			in:   "( Landroid/content/res/AssetManager; , Ljava/lang/String;  I ) I",
			want: "(Landroid/content/res/AssetManager;Ljava/lang/String;I)I",
		},
		{
			name: "java prefixed descriptor with spaces",
			in:   "java:com.demo.Guard.verify(Ljava/lang/String; [B J)Z",
			want: "java:com.demo.Guard.verify(Ljava/lang/String;[BJ)Z",
		},
		{
			name: "jni prefixed descriptor with spaces and object return",
			in:   "jni:libguard.so!check(Ljava/lang/String; I)Ljava/lang/String;",
			want: "jni:libguard.so!check(Ljava/lang/String;I)Ljava/lang/String;",
		},
		{
			name: "already canonical smali descriptor unchanged",
			in:   "Lcom/xt/launcher/MainActivity;->onCreate(Landroid/os/Bundle;)V",
			want: "Lcom/xt/launcher/MainActivity;->onCreate(Landroid/os/Bundle;)V",
		},
		{
			name: "c signature left untouched",
			in:   "bool CheckLicense(void*)",
			want: "bool CheckLicense(void*)",
		},
		{
			name: "java stack frame left untouched",
			in:   "com.app.ui.LoginButton.onClick(LoginButton.java:88)",
			want: "com.app.ui.LoginButton.onClick(LoginButton.java:88)",
		},
		{
			name: "native symbol left untouched",
			in:   "native:libxt_guard.so!__system_property_get",
			want: "native:libxt_guard.so!__system_property_get",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeJNIDescriptor(tc.in); got != tc.want {
				t.Fatalf("NormalizeJNIDescriptor(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if got := NormalizeNodeID("  " + tc.in + "  "); got != tc.want {
				t.Fatalf("NormalizeNodeID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestMergeAndMergeStaticDeduplicateSpacedJNIDescriptors(t *testing.T) {
	spacedID := "Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager; Ljava/lang/String; Ljava/lang/String;)Z"
	canonicalID := "Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;)Z"
	spacedSigID := "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyAuthoritySig([B [B)Z"
	canonicalSigID := "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyAuthoritySig([B[B)Z"

	g := New("tgt-jni-dedupe")

	// Upsert #1: spaced descriptor IDs + caller edge + hit count.
	n1, e1 := g.Merge([]Node{
		{
			ID:       spacedID,
			Name:     spacedID,
			Lang:     LangJava,
			Pkg:      "com.xt.launcher.account",
			HitCount: 3,
			Meta: map[string]any{
				"layer":         "jni",
				"semantic_name": "RT 资源本地提取 JNI 声明",
				"tags":          []string{"jni-decl"},
			},
		},
		{
			ID:   spacedSigID,
			Name: "nativeVerifyAuthoritySig",
			Lang: LangJava,
			Pkg:  "com.xt.launcher.account",
		},
	}, []Edge{
		{SrcID: "Lx/ov0;->a()V", DstID: spacedID, Kind: EdgeStatic, HitCount: 2},
		{SrcID: spacedID, DstID: "native:libxt_guard.so!0xa6af0", Kind: EdgeJNI},
	})
	if n1 != 4 || e1 != 2 {
		t.Fatalf("first Merge added (%d nodes, %d edges), want (4, 2)", n1, e1)
	}

	// Upsert #2: canonical (unspaced) descriptors merge into the exact same nodes!
	n2, e2 := g.Merge([]Node{
		{
			ID:       canonicalID,
			Name:     "nativeExtractRtAsset",
			Lang:     LangJava,
			HitCount: 5,
			Meta: map[string]any{
				"layer":         "bridge",
				"semantic_name": "rt.pak 原生资源释放",
				"tags":          []string{"protection-map"},
			},
		},
		{
			ID:   canonicalSigID,
			Name: "nativeVerifyAuthoritySig",
			Lang: LangJava,
			Meta: map[string]any{"layer": "bridge", "tags": []string{"integrity-candidate"}},
		},
	}, []Edge{
		{SrcID: "Lx/ov0;->a()V", DstID: canonicalID, Kind: EdgeStatic, HitCount: 4},
		{SrcID: canonicalSigID, DstID: "native:libxt_guard.so!0xa3e94", Kind: EdgeJNI},
	})
	if n2 != 1 || e2 != 1 {
		t.Fatalf("second Merge added (%d nodes, %d edges), want (1 new native callee, 1 new edge)", n2, e2)
	}

	if got := g.NodeCount(); got != 5 {
		t.Fatalf("NodeCount = %d, want 5 (no spaced/unspaced duplicates)", got)
	}
	if got := g.EdgeCount(); got != 3 {
		t.Fatalf("EdgeCount = %d, want 3 (duplicate caller->callee edge merged)", got)
	}

	// Dynamic hits reported using the spaced ID accumulate onto the canonical node & edge.
	ts := time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)
	summary := g.ApplyDynamicHits([]DynamicHit{
		{SrcID: "Lx/ov0;->a()V", DstID: spacedID, Count: 2, Timestamp: ts},
	})
	if summary.EdgesAdded != 0 || summary.EdgesUpdated != 1 {
		t.Fatalf("ApplyDynamicHits summary = %+v, want EdgesAdded=0 EdgesUpdated=1", summary)
	}

	// Lookup works with both canonical and spaced IDs.
	node, ok := g.Node(spacedID)
	if !ok {
		t.Fatalf("Node(spacedID) not found")
	}
	if node.ID != canonicalID {
		t.Fatalf("canonical node.ID = %q, want %q", node.ID, canonicalID)
	}
	if node.Pkg != "com.xt.launcher.account" {
		t.Fatalf("expected Pkg preserved from spaced upsert, got %q", node.Pkg)
	}
	if node.HitCount != 7 {
		t.Fatalf("expected HitCount = 5 + 2 = 7, got %d", node.HitCount)
	}
	if got := metaString(node.Meta, "semantic_name"); got != "rt.pak 原生资源释放" {
		t.Fatalf("semantic_name = %q, want updated canonical name", got)
	}
	tags := metaStrings(node.Meta, "tags")
	if len(tags) != 2 {
		t.Fatalf("expected unioned tags [jni-decl protection-map], got %v", tags)
	}

	edge, ok := g.Edge("Lx/ov0;->a()V", spacedID, EdgeStatic)
	if !ok || edge.DstID != canonicalID || edge.HitCount != 6 {
		t.Fatalf("unexpected merged edge: ok=%v edge=%+v", ok, edge)
	}

	// Verify MergeStatic (used by Store.LoadCallGraph on legacy DB rows) also
	// deduplicates spaced + canonical rows deterministically regardless of order.
	loaded := New("tgt-legacy-load")
	loaded.MergeStatic([]Node{
		{
			ID:   spacedID,
			Name: "nativeExtractRtAsset",
			Lang: LangJava,
			Pkg:  "com.xt.launcher.account",
			Meta: map[string]any{"layer": "jni", "semantic_name": "legacy spaced"},
		},
		{
			ID:       canonicalID,
			Name:     "nativeExtractRtAsset",
			Lang:     LangJava,
			HitCount: 2,
			Meta:     map[string]any{"layer": "bridge", "semantic_name": "canonical bridge", "tags": []string{"protection-map"}},
		},
	}, []Edge{
		{SrcID: "entry:app", DstID: spacedID, Kind: EdgeStatic},
		{SrcID: canonicalID, DstID: "native:libxt_guard.so!0xa6af0", Kind: EdgeJNI},
	})
	if loaded.NodeCount() != 3 || loaded.EdgeCount() != 2 {
		t.Fatalf("legacy MergeStatic produced (%d nodes, %d edges), want (3, 2)", loaded.NodeCount(), loaded.EdgeCount())
	}
	merged, ok := loaded.Node(canonicalID)
	if !ok {
		t.Fatal("missing canonical node after legacy MergeStatic")
	}
	if merged.Pkg != "com.xt.launcher.account" {
		t.Fatalf("expected Pkg backfilled from spaced row, got %q", merged.Pkg)
	}
	if metaString(merged.Meta, "semantic_name") != "canonical bridge" || metaString(merged.Meta, "layer") != "bridge" {
		t.Fatalf("expected canonical row metadata to take precedence, got %+v", merged.Meta)
	}
	if paths := loaded.FindPaths("entry:app", "native:libxt_guard.so!0xa6af0", 4, 4); len(paths) != 1 {
		t.Fatalf("expected unbroken path through deduplicated node, got %+v", paths)
	}
}
