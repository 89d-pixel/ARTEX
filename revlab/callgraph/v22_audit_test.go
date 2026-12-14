package callgraph

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestV22AuditBinDiffFullHashSameNameAmbiguityAndLargeGraphBucketing(t *testing.T) {
	// 1. P1-07a: Exact-ID node with changed CFG/string_xrefs/callees MUST be DiffChanged (never DiffUnchanged).
	g1 := New("tgt-hash-v1")
	g2 := New("tgt-hash-v2")
	g1.MergeStatic([]Node{
		{
			ID: "native:libcore.so!check_sig", Name: "check_sig", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1000",
			Meta: map[string]any{
				"layer":        string(LayerNative),
				"bb_count":     6,
				"edge_count":   8,
				"string_xrefs": []string{"sig_v1"},
				"callees":      []string{"SHA1"},
			},
		},
	}, nil)
	g2.MergeStatic([]Node{
		{
			ID: "native:libcore.so!check_sig", Name: "check_sig", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1000",
			Meta: map[string]any{
				"layer":        string(LayerNative),
				"bb_count":     10,
				"edge_count":   14,
				"string_xrefs": []string{"sig_v2"},
				"callees":      []string{"SHA256"},
			},
		},
	}, nil)
	dHash := DiffGraphs(g1, g2)
	if dHash.Summary.Changed != 1 || dHash.Summary.Unchanged != 0 {
		t.Fatalf("expected same-ID CFG/strings/callees change to be DiffChanged, got summary=%+v nodes=%+v", dHash.Summary, dHash.Nodes)
	}
	for _, want := range []string{"cfg_topology", "string_xrefs", "callee_signature"} {
		if !slices.Contains(dHash.Nodes[0].Changes, want) {
			t.Fatalf("expected change %q recorded, got %v", want, dHash.Nodes[0].Changes)
		}
	}

	// 2. P1-07b: Same lang|pkg|name multi-candidate ambiguity & structural drift MUST NOT get 0.95/NeedsReview=false.
	ambFrom := New("tgt-amb-v1")
	ambTo := New("tgt-amb-v2")
	ambFrom.MergeStatic([]Node{
		{
			ID: "java:com.app.Auth.verify#1", Name: "verify", Lang: LangJava, Pkg: "com.app.Auth",
			Meta: map[string]any{
				"layer": string(LayerApp), "bb_count": 8, "edge_count": 10,
				"string_xrefs": []string{"token_hmac", "auth_header"}, "callees": []string{"Mac.doFinal"},
			},
		},
		{
			ID: "java:com.app.Auth.verify#2", Name: "verify", Lang: LangJava, Pkg: "com.app.Auth",
			Meta: map[string]any{
				"layer": string(LayerApp), "bb_count": 5, "edge_count": 6,
				"string_xrefs": []string{"cert_chain", "x509_root"}, "callees": []string{"X509.verify"},
			},
		},
		// Unique signature but completely rewritten body -> structural_mismatch & NeedsReview=true.
		{
			ID: "native:liba.so!rewrite_old", Name: "doAuth", Lang: LangNative, Pkg: "liba.so",
			Meta: map[string]any{
				"layer": string(LayerNative), "bb_count": 4, "edge_count": 5,
				"string_xrefs": []string{"old_plaintext_key"}, "callees": []string{"MD5"},
			},
		},
	}, nil)
	ambTo.MergeStatic([]Node{
		{
			ID: "java:com.app.Auth.verify#A", Name: "verify", Lang: LangJava, Pkg: "com.app.Auth",
			Meta: map[string]any{
				"layer": string(LayerApp), "bb_count": 8, "edge_count": 10,
				"string_xrefs": []string{"token_hmac", "auth_header"}, "callees": []string{"Mac.doFinal"},
			},
		},
		{
			ID: "java:com.app.Auth.verify#B", Name: "verify", Lang: LangJava, Pkg: "com.app.Auth",
			Meta: map[string]any{
				"layer": string(LayerApp), "bb_count": 5, "edge_count": 6,
				"string_xrefs": []string{"cert_chain", "x509_root"}, "callees": []string{"X509.verify"},
			},
		},
		{
			ID: "native:liba.so!rewrite_new", Name: "doAuth", Lang: LangNative, Pkg: "liba.so",
			Meta: map[string]any{
				"layer": string(LayerNative), "bb_count": 28, "edge_count": 44,
				"string_xrefs": []string{"ed25519_curve", "nonce_v3"}, "callees": []string{"EVP_DigestVerify"},
			},
		},
	}, nil)

	dAmb := DiffGraphs(ambFrom, ambTo)
	byOld := make(map[string]DiffNode)
	for _, dn := range dAmb.Nodes {
		if dn.OldNodeID != "" {
			byOld[dn.OldNodeID] = dn
		}
	}
	m1 := byOld["java:com.app.Auth.verify#1"]
	if m1.NewNodeID != "java:com.app.Auth.verify#A" || !m1.NeedsReview || m1.MatchScore >= 0.90 || !slices.Contains(m1.MatchReasons, "ambiguous_signature") {
		t.Fatalf("ambiguous overload #1 must match #A with NeedsReview=true & lowered score: %+v", m1)
	}
	m2 := byOld["java:com.app.Auth.verify#2"]
	if m2.NewNodeID != "java:com.app.Auth.verify#B" || !m2.NeedsReview || m2.MatchScore >= 0.90 {
		t.Fatalf("ambiguous overload #2 must match #B with NeedsReview=true & lowered score: %+v", m2)
	}
	mRewrite := byOld["native:liba.so!rewrite_old"]
	if !mRewrite.NeedsReview || mRewrite.MatchScore > 0.75 || !slices.Contains(mRewrite.MatchReasons, "structural_mismatch") {
		t.Fatalf("same-name structurally rewritten function must downgrade & require review: %+v", mRewrite)
	}

	// 3. P2-01: Large graph (300 vs 300 unmatched nodes) uses (lang, layer) bucketing + Top-K fast path.
	bigFrom := New("tgt-big-v1")
	bigTo := New("tgt-big-v2")
	const nNodes = 300
	fromNodes := make([]Node, 0, nNodes)
	toNodes := make([]Node, 0, nNodes)
	for i := 0; i < nNodes; i++ {
		lang := LangNative
		layer := LayerNative
		if i%2 == 1 {
			lang = LangJava
			layer = LayerApp
		}
		fromNodes = append(fromNodes, Node{
			ID:   fmt.Sprintf("v1:fn_%04d", i),
			Name: fmt.Sprintf("sub_%04x", 0x1000+i),
			Lang: lang,
			Meta: map[string]any{
				"layer":        string(layer),
				"bb_count":     5 + (i % 20),
				"edge_count":   7 + (i % 25),
				"string_xrefs": []string{fmt.Sprintf("unique_str_%04d", i), "shared_domain"},
				"callees":      []string{fmt.Sprintf("api_%03d", i%50)},
			},
		})
		toNodes = append(toNodes, Node{
			ID:   fmt.Sprintf("v2:fn_%04d", i),
			Name: fmt.Sprintf("sub_%04x", 0x5000+i),
			Lang: lang,
			Meta: map[string]any{
				"layer":        string(layer),
				"bb_count":     5 + (i % 20),
				"edge_count":   7 + (i % 25),
				"string_xrefs": []string{fmt.Sprintf("unique_str_%04d", i), "shared_domain"},
				"callees":      []string{fmt.Sprintf("api_%03d", i%50)},
			},
		})
	}
	bigFrom.MergeStatic(fromNodes, nil)
	bigTo.MergeStatic(toNodes, nil)

	t0 := time.Now()
	dBig := DiffGraphs(bigFrom, bigTo)
	elapsed := time.Since(t0)
	if dBig.Summary.Migrated != nNodes {
		t.Fatalf("bucketed Top-K diff expected %d migrations, got %d (elapsed=%v)", nNodes, dBig.Summary.Migrated, elapsed)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("bucketed Top-K diff on %dx%d graph too slow: %v", nNodes, nNodes, elapsed)
	}
}

func TestV22AuditInheritanceSourceTrustAndSingleStateMachine(t *testing.T) {
	from := New("app-v1")
	to := New("app-v2")
	sameNode := Node{
		ID: "native:libsec.so!sign", Name: "sign", Lang: LangNative, Pkg: "libsec.so",
		Meta: map[string]any{"layer": string(LayerNative), "bb_count": 8, "edge_count": 10},
	}
	from.MergeStatic([]Node{sameNode}, nil)
	to.MergeStatic([]Node{sameNode}, nil)

	// P1-04: Even when linked node is 100% unchanged, stale/conflicted/draft entries
	// MUST NEVER enter reusable or be promoted to evidenced!
	entries := []InheritanceEntryInput{
		{ID: "e-reviewed", Title: "Trusted reviewed", LedgerStatus: "reviewed", NodeIDs: []string{sameNode.ID}},
		{ID: "e-stale", Title: "Old stale note", LedgerStatus: "stale", NodeIDs: []string{sameNode.ID}},
		{ID: "e-conflicted", Title: "Disputed note", LedgerStatus: "conflicted", NodeIDs: []string{sameNode.ID}},
		{ID: "e-draft", Title: "Unverified draft", LedgerStatus: "draft", NodeIDs: []string{sameNode.ID}},
	}
	report := ComputeVersionInheritance(from, to, nil, entries, nil)

	byID := make(map[string]InheritanceItem)
	for _, list := range [][]InheritanceItem{report.Reusable, report.NeedsConfirm, report.Invalidated, report.NewFindings} {
		for _, it := range list {
			byID[it.ID] = it
		}
	}
	if byID["entry:e-reviewed"].Bucket != BucketReusable || byID["entry:e-reviewed"].RecommendedStatus != "evidenced" {
		t.Fatalf("trusted reviewed entry on unchanged node should be reusable/evidenced, got %+v", byID["entry:e-reviewed"])
	}
	if byID["entry:e-stale"].Bucket == BucketReusable || byID["entry:e-stale"].RecommendedStatus == "evidenced" {
		t.Fatalf("P1-04 violated: stale entry must NEVER enter reusable or promote to evidenced: %+v", byID["entry:e-stale"])
	}
	if byID["entry:e-conflicted"].Bucket == BucketReusable || byID["entry:e-conflicted"].RecommendedStatus == "evidenced" {
		t.Fatalf("P1-04 violated: conflicted entry must NEVER enter reusable or promote to evidenced: %+v", byID["entry:e-conflicted"])
	}
	if byID["entry:e-draft"].Bucket != BucketNeedsConfirm || byID["entry:e-draft"].RecommendedStatus != "draft" {
		t.Fatalf("P1-04 violated: draft entry must stay capped at needs_confirm/draft: %+v", byID["entry:e-draft"])
	}

	// P1-05: ApplyNodeSemanticInheritance maintains a single consistent review state machine.
	to.Merge([]Node{{
		ID: sameNode.ID,
		Meta: map[string]any{
			"reviewed": true, "symbol_reviewed": true, "human_reviewed": true, "needs_review": true,
		},
	}}, nil)
	updated, ok := to.ApplyNodeSemanticInheritance(sameNode.ID, NodeSemanticInheritanceUpdate{
		SemanticName:        "signPayloadV2",
		InheritedFromTarget: "app-v1",
		InheritedFromNode:   sameNode.ID,
		InheritanceScore:    0.84,
		Reviewed:            true, // intentionally contradictory with NeedsReview=true -> must resolve to Reviewed=false!
		NeedsReview:         true,
	})
	if !ok {
		t.Fatal("ApplyNodeSemanticInheritance returned false")
	}
	if metaBool(updated.Meta, "reviewed") || metaBool(updated.Meta, "symbol_reviewed") || metaBool(updated.Meta, "human_reviewed") || !metaBool(updated.Meta, "needs_review") {
		t.Fatalf("single state machine violated: %+v", updated.Meta)
	}
}

func TestV22AuditDynamicVerifiedCountAndAIReviewIndependence(t *testing.T) {
	g := New("tgt-stats")
	g.Merge([]Node{
		{ID: "fn:hit", Name: "hit", Lang: LangNative, HitCount: 4},
		{ID: "fn:dyn_flag", Name: "dyn_flag", Lang: LangNative, Meta: map[string]any{"dynamic_verified": true}},
		{
			ID: "fn:ai_reviewed", Name: "ai_reviewed", Lang: LangNative,
			Meta: map[string]any{"source": "ai", "provenance_kind": "ai_inferred", "evidence_ref": "ida:0x9000"},
		},
	}, nil)

	proj := ProjectTopicGraphWithOptions(g, LensFeatureTrace, TopicProjectionOptions{
		ReviewedSymbols: map[string]bool{"fn:ai_reviewed": true},
	})
	if proj.Stats.DynamicVerifiedCount != 2 || proj.Stats.DynamicVerifiedNodes != 2 {
		t.Fatalf("expected DynamicVerifiedCount==DynamicVerifiedNodes==2, got %+v", proj.Stats)
	}
	for _, tn := range proj.Nodes {
		if tn.ID == "fn:ai_reviewed" {
			if tn.Evidence.StaticFact || !tn.Evidence.Inferred || !tn.Evidence.HumanReviewed {
				t.Fatalf("AI node reviewed by human without tool_provenance must keep StaticFact=false, Inferred=true, HumanReviewed=true; got %+v", tn.Evidence)
			}
		}
	}
}
