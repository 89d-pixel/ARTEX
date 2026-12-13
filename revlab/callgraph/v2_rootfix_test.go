package callgraph

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func TestToolBridgePythonInjectionNeutralized(t *testing.T) {
	// Strict hex address validation must reject code injection payloads.
	for _, bad := range []string{
		"0x1; __import__('os').system('id') #",
		"0xdeadbeef\n__import__('os').system('pwn')",
		"0x",
		"0x-1",
		"0x1_2",
		"0x1234g",
		"not-an-addr",
	} {
		if got := normalizeHexAddr(bad); got != "" {
			t.Fatalf("normalizeHexAddr(%q) = %q, want empty", bad, got)
		}
	}
	if got := normalizeHexAddr("0X00012aB"); got != "0x12ab" {
		t.Fatalf("normalizeHexAddr valid hex = %q, want 0x12ab", got)
	}

	g := New("tgt-1\n__import__('os').system('id')")
	g.Merge([]Node{
		{
			ID:   "fn:evil",
			Name: "sub_1\nprint('pwn')",
			Addr: "0x1; __import__('os').system('id') #",
			Meta: map[string]any{
				"semantic_name": "okName\n__import__('os').system('x')",
				"summary":       "line1\n__import__('os').system('y')\r\nline2",
				"symbol_reviewed": true,
			},
		},
	}, nil)

	maliciousSyms := []BridgeSymbol{
		{
			ID:           "sym:1",
			Addr:         "0x1; __import__('os').system('id') #",
			OriginalName: "orig\nexec('boom')",
			SemanticName: "safeFn",
			Comment:      "cmt\n__import__('os').system('z')",
		},
		{
			ID:           "sym:good",
			Addr:         "0x00401000",
			OriginalName: "sub_401000",
			SemanticName: "verifyToken",
			Comment:      "good \"quoted\"\nsecond line",
		},
	}

	for _, tool := range []string{"ida", "ghidra", "jadx"} {
		_, script, err := ExportToolBridge(g, tool, maliciousSyms)
		if err != nil {
			t.Fatalf("ExportToolBridge(%s): %v", tool, err)
		}
		for _, line := range strings.Split(script, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "__import__") || strings.HasPrefix(trimmed, "exec(") || strings.HasPrefix(trimmed, "print(") {
				t.Fatalf("%s script contains injected executable line: %q\nfull:\n%s", tool, line, script)
			}
			if strings.Contains(trimmed, "ea = 0x1;") || strings.Contains(trimmed, "toAddr(\"0x1;") {
				t.Fatalf("%s script interpolated unvalidated malicious address: %q", tool, line)
			}
		}
		if !strings.Contains(script, "verifyToken") {
			t.Fatalf("%s script missing legitimate symbol:\n%s", tool, script)
		}
	}
}

func TestFilterSubgraphTaskIsolationAndLegacyEmptyGuard(t *testing.T) {
	g := New("tgt-multi-task")
	g.Merge([]Node{
		{ID: "n:t1_a", Name: "t1_a", Lang: LangJava, SourceTaskID: 101},
		{ID: "n:t1_b", Name: "t1_b", Lang: LangNative, SourceTaskID: 101, TaskIDs: []int64{101, 102}},
		{ID: "n:t2_only", Name: "t2_only", Lang: LangNative, SourceTaskID: 102},
		{ID: "n:anchor", Name: "shared_anchor", Lang: LangNative}, // unattributed static node
	}, []Edge{
		// Unattributed static edge between two Task 101 core nodes -> included for Task 101
		{SrcID: "n:t1_a", DstID: "n:t1_b", Kind: EdgeStatic},
		// Edge attributed to Task 101 pointing to unattributed anchor -> pulls in anchor with inherited_anchor=true
		{SrcID: "n:t1_b", DstID: "n:anchor", Kind: EdgeJNI, SourceTaskID: 101},
		// Task 102 exclusive edge between two nodes that happen to be in Task 101 -> MUST NOT leak into Task 101!
		{SrcID: "n:t1_a", DstID: "n:t1_b", Kind: EdgeDynamic, SourceTaskID: 102},
		// Task 102 exclusive edge to Task 102 node -> MUST NOT leak into Task 101!
		{SrcID: "n:t1_b", DstID: "n:t2_only", Kind: EdgeStatic, SourceTaskID: 102},
	})

	sub101, meta101 := g.FilterSubgraph(SubgraphFilter{TaskID: 101})
	if meta101.UnattributedLegacy {
		t.Fatalf("expected UnattributedLegacy=false for matched task 101, got %+v", meta101)
	}
	if meta101.TotalTargetNodes != 4 || meta101.TotalTargetEdges != 4 {
		t.Fatalf("unexpected totals: %+v", meta101)
	}
	if sub101.NodeCount() != 3 || sub101.EdgeCount() != 2 {
		t.Fatalf("expected 3 nodes (t1_a, t1_b, anchor) and 2 edges, got nodes=%d edges=%d", sub101.NodeCount(), sub101.EdgeCount())
	}
	if _, ok := sub101.Node("n:t2_only"); ok {
		t.Fatalf("Task 102 node leaked into Task 101 subgraph")
	}
	if _, ok := sub101.Edge("n:t1_a", "n:t1_b", EdgeDynamic); ok {
		t.Fatalf("Task 102 exclusive edge leaked into Task 101 subgraph")
	}
	if _, ok := sub101.Edge("n:t1_a", "n:t1_b", EdgeStatic); !ok {
		t.Fatalf("unattributed static edge between Task 101 core nodes should be preserved")
	}
	anchor, ok := sub101.Node("n:anchor")
	if !ok || !metaBool(anchor.Meta, "inherited_anchor") {
		t.Fatalf("expected pulled-in anchor node marked inherited_anchor=true, got %+v ok=%v", anchor, ok)
	}
	// Original graph must not be mutated with inherited_anchor.
	origAnchor, _ := g.Node("n:anchor")
	if metaBool(origAnchor.Meta, "inherited_anchor") {
		t.Fatalf("FilterSubgraph mutated original graph node meta")
	}

	// Legacy empty guard: filtering by unknown task on a non-empty target WITH unattributed nodes -> UnattributedLegacy=true.
	sub999, meta999 := g.FilterSubgraph(SubgraphFilter{TaskID: 999})
	if sub999.NodeCount() != 0 || sub999.EdgeCount() != 0 {
		t.Fatalf("expected empty subgraph for unmatched task 999, got %d nodes / %d edges", sub999.NodeCount(), sub999.EdgeCount())
	}
	if !meta999.UnattributedLegacy || meta999.TotalTargetNodes != 4 || meta999.MatchedNodes != 0 {
		t.Fatalf("expected UnattributedLegacy=true with TotalTargetNodes=4, got %+v", meta999)
	}

	// P2-02: Filtering by protection_category that returns 0 nodes MUST NOT set UnattributedLegacy=true!
	subCatEmpty, metaCatEmpty := g.FilterSubgraph(SubgraphFilter{TaskID: 101, ProtectionCategories: []string{ProtRiskReporting}})
	if subCatEmpty.NodeCount() != 0 || metaCatEmpty.UnattributedLegacy {
		t.Fatalf("expected empty category filter to keep UnattributedLegacy=false, got nodes=%d meta=%+v", subCatEmpty.NodeCount(), metaCatEmpty)
	}

	// P2-02: A graph whose nodes ALL belong to attributed tasks (no unattributed legacy nodes)
	// MUST NOT set UnattributedLegacy=true when queried for a different task!
	gAllAttributed := New("tgt-all-attributed")
	gAllAttributed.Merge([]Node{
		{ID: "n:a", Name: "a", Lang: LangJava, SourceTaskID: 10},
		{ID: "n:b", Name: "b", Lang: LangJava, SourceTaskID: 20},
	}, nil)
	subMissing, metaMissing := gAllAttributed.FilterSubgraph(SubgraphFilter{TaskID: 30})
	if subMissing.NodeCount() != 0 || metaMissing.UnattributedLegacy || metaMissing.TotalTargetNodes != 2 {
		t.Fatalf("expected UnattributedLegacy=false when graph has no unattributed nodes, got nodes=%d meta=%+v", subMissing.NodeCount(), metaMissing)
	}

	// Flow filtering by TaskID.
	flows := []FeatureFlow{
		{ID: "f1", Title: "T101 Flow", SourceTaskID: 101},
		{ID: "f2", Title: "T102 Flow", TaskIDs: []int64{102}},
		{ID: "f3", Title: "Unattributed Flow"},
	}
	filteredFlows := FilterFlowsForSubgraph(flows, SubgraphFilter{TaskID: 101}, sub101)
	if len(filteredFlows) != 1 || filteredFlows[0].ID != "f1" {
		t.Fatalf("expected only f1 for task 101, got %+v", filteredFlows)
	}

	// Placeholder endpoint nodes created by edges inherit edge TaskIDs.
	g2 := New("tgt-placeholder")
	g2.Merge(nil, []Edge{{SrcID: "p:src", DstID: "p:dst", Kind: EdgeStatic, SourceTaskID: 55, TaskIDs: []int64{55, 56}, IntentIDs: []int64{9}}})
	srcNode, ok := g2.Node("p:src")
	if !ok || srcNode.SourceTaskID != 55 || len(srcNode.TaskIDs) != 2 || len(srcNode.IntentIDs) != 1 {
		t.Fatalf("placeholder endpoint did not inherit edge attribution: %+v", srcNode)
	}
}

func TestSevenDimensionProtectionSummaryAndFourLensPrecision(t *testing.T) {
	// Generic commercial app graph (zero single-sample overfitting literals).
	g := New("tgt-generic-app")
	g.Merge([]Node{
		{
			ID: "native:libsec.so!ptrace_guard", Name: "ptrace_guard", Lang: LangNative, HitCount: 3,
			Meta: map[string]any{"layer": "native", "source": "static_extract"},
		},
		{
			ID: "native:libsec.so!check_frida_maps", Name: "check_frida_maps", Lang: LangNative,
			Meta: map[string]any{"layer": "native", "source": "ai", "inferred": true},
		},
		{
			ID: "native:libsec.so!decrypt_string_pool", Name: "decrypt_string_pool", Lang: LangNative,
			Meta: map[string]any{"layer": "native", "source": "static_extract"},
		},
		{
			ID: "java:com.acme.auth.SignatureVerifier.verifyCertSha256", Name: "verifyCertSha256", Lang: LangJava,
			Meta: map[string]any{"layer": "app", "source": "static_extract"},
		},
		// Disclaimer node: MUST NOT trigger anti_debug or anti_hook or commercial_packer!
		{
			ID: "native:libsec.so!plain_init", Name: "plain_init", Lang: LangNative,
			Meta: map[string]any{
				"layer":   "native",
				"summary": "未发现反调试或反 Hook，no evidence of anti-debug or packer.",
			},
		},
		// Unpacked node: MUST NOT trigger GapPacked!
		{
			ID: "dex:unpacked.dex", Name: "unpacked.dex", Lang: LangJava,
			Meta: map[string]any{"layer": "app", "summary": "already unpacked dex artifact"},
		},
		// Superseded node: MUST be downweighted across ALL 4 lenses!
		{
			ID: "java:com.acme.old.VerifyAuth", Name: "VerifyAuth", Lang: LangJava,
			Meta: map[string]any{"layer": "app", "tags": []string{"superseded"}, "is_server_rpc": true},
		},
		// Token-collision false-positive traps:
		{ID: "java:com.acme.Prefs.SharedPreferences", Name: "SharedPreferences", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		{ID: "java:com.acme.Store.assignValue", Name: "assignValue", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		{ID: "java:com.acme.Cache.invalidateCache", Name: "invalidateCache", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		{ID: "java:com.acme.UI.universalAdapter", Name: "universalAdapter", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		{ID: "java:com.acme.DB.oracleClient", Name: "oracleClient", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		// Sinks (must land in high_risk_sink / outcome_sink, NEVER attack_surface, and edges to them are MethodEdges):
		{ID: "sink:network", Name: "http_socket_sink", Lang: LangNative, Meta: map[string]any{"layer": "sink", "behavior": "network", "is_sink": true}},
		{ID: "sink:ipc", Name: "intent_service_sink", Lang: LangNative, Meta: map[string]any{"layer": "sink", "behavior": "ipc", "is_sink": true}},
		// Dynamic-verified bridge with stale unobserved=true -> GapUnobserved MUST be suppressed!
		{ID: "jni:libsec.so!Java_com_acme_Bridge_call", Name: "Java_com_acme_Bridge_call", Lang: LangNative, HitCount: 2,
			Meta: map[string]any{"layer": "bridge", "unobserved": true, "is_obfuscated": true}},
	}, []Edge{
		{SrcID: "java:com.acme.auth.SignatureVerifier.verifyCertSha256", DstID: "sink:network", Kind: EdgeNetwork},
	})

	proj := ProjectTopicGraphWithOptions(g, LensProtectionMap, TopicProjectionOptions{
		TargetIsPacked:  true,
		ObfuscationTags: []string{"ollvm-cff"},
	})
	if proj.ProtectionSummary == nil || len(proj.ProtectionSummary.Dimensions) != 7 {
		t.Fatalf("expected 7 protection dimensions, got %+v", proj.ProtectionSummary)
	}
	dimByCat := make(map[string]ProtectionDimension, 7)
	for _, d := range proj.ProtectionSummary.Dimensions {
		dimByCat[d.Category] = d
	}
	if dimByCat[ProtAntiDebug].Status != ProtectionStatusDetected || dimByCat[ProtAntiDebug].DynamicVerifiedCount != 1 {
		t.Fatalf("expected anti_debug detected with dyn=1, got %+v", dimByCat[ProtAntiDebug])
	}
	if dimByCat[ProtAntiHook].Status != ProtectionStatusSuspected {
		t.Fatalf("expected inferred-only anti_hook to be suspected (not detected), got %+v", dimByCat[ProtAntiHook])
	}
	if dimByCat[ProtCommercialPacker].Status != ProtectionStatusDetected {
		t.Fatalf("expected commercial_packer detected from TargetIsPacked, got %+v", dimByCat[ProtCommercialPacker])
	}
	if dimByCat[ProtOLLVMObfuscation].Status != ProtectionStatusDetected {
		t.Fatalf("expected ollvm_obfuscation detected from ObfuscationTags, got %+v", dimByCat[ProtOLLVMObfuscation])
	}
	if dimByCat[ProtStringEncryption].Status != ProtectionStatusDetected {
		t.Fatalf("expected string_encryption detected, got %+v", dimByCat[ProtStringEncryption])
	}
	if dimByCat[ProtIntegritySignature].Status != ProtectionStatusDetected {
		t.Fatalf("expected integrity_signature detected, got %+v", dimByCat[ProtIntegritySignature])
	}
	if dimByCat[ProtRiskReporting].Status != ProtectionStatusNotFound {
		t.Fatalf("expected risk_reporting not_found, got %+v", dimByCat[ProtRiskReporting])
	}

	// Verify sink:* edge is in MethodEdges, not ModuleEdges.
	if len(proj.MethodEdges) != 1 || len(proj.ModuleEdges) != 0 {
		t.Fatalf("expected function -> sink:network in MethodEdges, got method=%d module=%d", len(proj.MethodEdges), len(proj.ModuleEdges))
	}

	// Verify gap fixes: no GapPacked for "unpacked", no GapUnobserved for dynamically hit bridge, GapObfuscated + GapNativeBoundary present.
	hasObfGap, hasNativeGap := false, false
	for _, gap := range proj.Gaps {
		if gap.AnchorNodeID == "dex:unpacked.dex" && gap.Reason == GapPacked {
			t.Fatalf("unpacked node falsely triggered GapPacked: %+v", gap)
		}
		if gap.AnchorNodeID == "jni:libsec.so!Java_com_acme_Bridge_call" && gap.Reason == GapUnobserved {
			t.Fatalf("dynamic-verified bridge falsely triggered GapUnobserved: %+v", gap)
		}
		if gap.Reason == GapObfuscated {
			hasObfGap = true
		}
		if gap.Reason == GapNativeBoundary {
			hasNativeGap = true
		}
	}
	if !hasObfGap || !hasNativeGap {
		t.Fatalf("expected GapObfuscated (%v) and GapNativeBoundary (%v) in gaps: %+v", hasObfGap, hasNativeGap, proj.Gaps)
	}

	// Verify superseded node downweighted in ALL 4 lenses.
	for _, lens := range AllTopicLenses() {
		p := ProjectTopicGraph(g, lens, nil)
		for _, n := range p.Nodes {
			if n.ID == "java:com.acme.old.VerifyAuth" && (n.Highlight || n.Relevance >= 0.30) {
				t.Fatalf("lens %s failed to downweight superseded node: rel=%.2f hl=%v", lens, n.Relevance, n.Highlight)
			}
		}
	}

	// Verify SecurityAudit: sink:network & sink:ipc -> high_risk_sink, oracleClient != auth_boundary.
	sec := ProjectTopicGraph(g, LensSecurityAudit, nil)
	for _, n := range sec.Nodes {
		switch n.ID {
		case "sink:network", "sink:ipc":
			if n.Swimlane != "high_risk_sink" {
				t.Fatalf("security-audit misclassified %s as %q instead of high_risk_sink", n.ID, n.Swimlane)
			}
		case "java:com.acme.DB.oracleClient":
			if n.Highlight {
				t.Fatalf("oracleClient falsely matched 'acl' in security-audit: lane=%s rel=%.2f", n.Swimlane, n.Relevance)
			}
		}
	}

	// Verify DecisionFlow: sink:network -> outcome_sink; assignValue/invalidateCache/SharedPreferences/universalAdapter NOT highlighted!
	dec := ProjectTopicGraph(g, LensDecisionFlow, nil)
	for _, n := range dec.Nodes {
		switch n.ID {
		case "sink:network":
			if n.Swimlane != "outcome_sink" {
				t.Fatalf("decision-flow misclassified sink:network as %q", n.Swimlane)
			}
		case "java:com.acme.Prefs.SharedPreferences",
			"java:com.acme.Store.assignValue",
			"java:com.acme.Cache.invalidateCache",
			"java:com.acme.UI.universalAdapter":
			if n.Highlight {
				t.Fatalf("token-collision trap %s falsely highlighted in decision-flow: lane=%s rel=%.2f", n.ID, n.Swimlane, n.Relevance)
			}
		}
	}

	// Verify ConflictCount does NOT double-count edge conflicts propagated to source nodes.
	gc := New("tgt-conflict")
	gc.Merge([]Node{{ID: "a"}, {ID: "b"}, {ID: "c"}}, []Edge{
		{SrcID: "a", DstID: "b", Kind: EdgeStatic, HitCount: 0},
		{SrcID: "a", DstID: "c", Kind: EdgeDynamic, HitCount: 1},
	})
	cp := ProjectTopicGraph(gc, LensFeatureTrace, nil)
	if cp.ConflictCount != 1 {
		t.Fatalf("expected ConflictCount=1 (no double-counting edge->node conflict), got %d (stats=%+v)", cp.ConflictCount, cp.Stats)
	}
}

func TestDeepCopyMergeParityAndHitSemantics(t *testing.T) {
	// 1. Cycle-safe DeepCopyMap must not stack-overflow and must isolate nested mutations.
	cyclic := map[string]any{"nested": map[string]any{"k": "v"}, "list": []string{"a", "b"}}
	cyclic["self"] = cyclic
	copied := DeepCopyMap(cyclic)
	copied["nested"].(map[string]any)["k"] = "mutated"
	if cyclic["nested"].(map[string]any)["k"] != "v" {
		t.Fatalf("DeepCopyMap leaked nested map mutation")
	}

	// 2. Graph.Merge protects symbol_reviewed semantic_name from unreviewed overwrite.
	g := New("tgt-merge")
	g.Merge([]Node{{
		ID:   "fn:1",
		Name: "sub_1",
		Meta: map[string]any{
			"semantic_name":   "humanConfirmedName",
			"symbol_reviewed": true,
			"tags":            []string{"t1"},
		},
	}}, nil)
	g.Merge([]Node{{
		ID:   "fn:1",
		Meta: map[string]any{
			"semantic_name":   "aiHallucinatedName",
			"symbol_reviewed": false,
			"tags":            []string{"t2"},
		},
	}}, nil)
	n, _ := g.Node("fn:1")
	if metaString(n.Meta, "semantic_name") != "humanConfirmedName" || !metaBool(n.Meta, "symbol_reviewed") {
		t.Fatalf("Merge overwrote human-reviewed symbol: %+v", n.Meta)
	}

	// 3. findEdgeForHitLocked with explicit preferredKind must NOT hijack EdgeStatic.
	g.Merge(nil, []Edge{{SrcID: "a", DstID: "b", Kind: EdgeStatic}})
	g.ApplyDynamicHits([]DynamicHit{{SrcID: "a", DstID: "b", Kind: EdgeNetwork, Count: 2}})
	staticE, okS := g.Edge("a", "b", EdgeStatic)
	netE, okN := g.Edge("a", "b", EdgeNetwork)
	if !okS || !okN || staticE.HitCount != 0 || netE.HitCount != 2 {
		t.Fatalf("explicit kind hijacked EdgeStatic: static=%+v(%v) net=%+v(%v)", staticE, okS, netE, okN)
	}

	// 4. NormalizeHit trims whitespace before empty check.
	if _, err := NormalizeHit(DynamicHit{SrcID: "   ", DstID: "\t\n"}); err == nil {
		t.Fatalf("NormalizeHit should reject whitespace-only IDs")
	}
}

func TestStructsOverlapEndianDedupeAndAlignment(t *testing.T) {
	// 1. Overlapping fields + negative offset + duplicate sanitized identifiers + mixed endian (1 BE among 3 LE).
	def := StructDef{
		Name: "MixedPacket",
		Fields: []StructField{
			{Offset: -4, Name: "bad_neg", Type: "uint32"},
			{Offset: 0x00, Name: "hdr-val", Type: "uint64"},
			{Offset: 0x04, Name: "hdr_val", Type: "uint32"}, // overlaps [0,8) AND collides with sanitized "hdr_val"
			{Offset: 0x08, Name: "port_be", Type: "uint16", Endian: "big"},
			{Offset: 0x0a, Name: "flags_le", Type: "uint16", Endian: "little"},
			{Offset: 0x0c, Name: "len_le", Type: "uint32", Endian: "little"},
			{Offset: 0x10, Name: "tail", Type: "uint32"},
		},
	}

	cHeader := ExportCHeader(def)
	if strings.Contains(cHeader, "bad_neg") {
		t.Fatalf("negative offset field should be filtered out:\n%s", cHeader)
	}
	if !strings.Contains(cHeader, "union { // WARNING: overlapping fields") {
		t.Fatalf("overlapping fields should emit union warning in C header:\n%s", cHeader)
	}
	if !strings.Contains(cHeader, "hdr_val_2") {
		t.Fatalf("duplicate sanitized identifier should be deduplicated:\n%s", cHeader)
	}
	if !strings.Contains(cHeader, "uint32_t tail; // +0x10") {
		t.Fatalf("tail field drifted from +0x10:\n%s", cHeader)
	}

	pyStruct := ExportPythonStruct(def)
	if strings.Contains(pyStruct, "bad_neg") {
		t.Fatalf("negative offset field should be filtered out in Python:\n%s", pyStruct)
	}
	if !strings.Contains(pyStruct, "ctypes.LittleEndianStructure") {
		t.Fatalf("1 BE field among LE fields must NOT flip whole Python struct to BigEndian:\n%s", pyStruct)
	}
	if !strings.Contains(pyStruct, "ctypes.c_uint16.__ctype_be__") {
		t.Fatalf("expected per-field __ctype_be__ override for port_be:\n%s", pyStruct)
	}
	if !strings.Contains(pyStruct, "# WARNING: overlapping field") {
		t.Fatalf("expected overlap warning in Python struct:\n%s", pyStruct)
	}

	// 2. InferStructFields re-aligns after C string so 64-bit pointer at +0x8 is detected.
	var buf []byte
	buf = append(buf, []byte("hello\x00")...) // 6 bytes [0..5]
	buf = append(buf, 0x00, 0x00)             // 2 zero alignment pad bytes [6..7]
	ptr := make([]byte, 8)
	binary.LittleEndian.PutUint64(ptr, 0x00007f1234560000)
	buf = append(buf, ptr...) // 8-byte pointer at +0x8
	inferred := InferStructFields(hex.EncodeToString(buf))
	foundPtr := false
	for _, f := range inferred {
		if f.Offset == 8 && f.Type == "ptr" {
			foundPtr = true
		}
	}
	if !foundPtr {
		t.Fatalf("expected InferStructFields to align after cstring and detect ptr at +0x8, got %+v", inferred)
	}
}

func TestAdaptersLocatorAndStaticExtractEdgeCases(t *testing.T) {
	// 1. IL2CPP overloaded methods disambiguated + 0x0 abstract method skipped.
	g := New("tgt-il2cpp")
	ilJSON := []byte(`{
		"ScriptMethod": [
			{"Address": 4096, "Name": "Game.Shop$$Buy", "Signature": "void Buy(int)"},
			{"Address": 4352, "Name": "Game.Shop$$Buy", "Signature": "void Buy(string)"},
			{"Address": 0, "Name": "Game.Shop$$AbstractBuy", "Signature": "void AbstractBuy()"}
		]
	}`)
	if _, err := ImportUnityIL2CPP(g, ilJSON); err != nil {
		t.Fatalf("ImportUnityIL2CPP: %v", err)
	}
	if _, ok := g.Node("native:il2cpp!0x0"); ok {
		t.Fatalf("0x0 abstract IL2CPP node must be skipped")
	}
	buyCount := 0
	for _, n := range g.Nodes() {
		if n.Lang == LangCSharp && n.Name == "Game.Shop$$Buy" {
			buyCount++
		}
	}
	if buyCount != 2 {
		t.Fatalf("expected 2 disambiguated overloaded IL2CPP methods, got %d", buyCount)
	}

	// 2. Unreal SDK: AnimInstance & AudioComponent must NOT be misclassified as AActor.
	ueJSON := []byte(`{
		"classes": [
			{"name": "AnimInstance", "super": "UObject"},
			{"name": "AudioComponent", "super": "USceneComponent"},
			{"name": "APlayerController", "super": "AController"}
		]
	}`)
	if _, err := ImportUnrealSDK(g, ueJSON); err != nil {
		t.Fatalf("ImportUnrealSDK: %v", err)
	}
	for _, cls := range []struct {
		id   string
		role string
	}{
		{"class:ue:AnimInstance", "UObject"},
		{"class:ue:AudioComponent", "UObject"},
		{"class:ue:APlayerController", "AActor"},
	} {
		n, ok := g.Node(cls.id)
		if !ok || metaString(n.Meta, "ue_role") != cls.role {
			t.Fatalf("class %s: got role=%q ok=%v, want %q", cls.id, metaString(n.Meta, "ue_role"), ok, cls.role)
		}
	}

	// 3. IngestRuntimeDump does not leak /tmp/revlab-dump-* into node FilePath.
	elfBytes := buildTestELF(t, testELF{
		imports: []string{"connect"},
		exports: []string{"Java_com_demo_Foo_bar__I", "Java_com_demo_Foo_bar__Ljava_lang_String_2"},
	})
	if _, _, _, err := IngestRuntimeDump(g, RuntimeDumpSpec{Label: "libover.so", Format: "elf", RawBytes: elfBytes}); err != nil {
		t.Fatalf("IngestRuntimeDump: %v", err)
	}
	modNode, ok := g.Node("module:libover.so")
	if !ok {
		t.Fatalf("module:libover.so missing")
	}
	if strings.Contains(modNode.FilePath, "revlab-dump-") {
		t.Fatalf("IngestRuntimeDump leaked temp path into FilePath: %q", modNode.FilePath)
	}
	// Both overloaded JNI exports must be wired (javaBridges map[string][]string).
	if _, ok := g.Edge("java:com.demo.Foo.bar", "jni:libover.so!Java_com_demo_Foo_bar__I", EdgeJNI); !ok {
		t.Fatalf("missing first overloaded JNI edge")
	}
	if _, ok := g.Edge("java:com.demo.Foo.bar", "jni:libover.so!Java_com_demo_Foo_bar__Ljava_lang_String_2", EdgeJNI); !ok {
		t.Fatalf("missing second overloaded JNI edge")
	}

	// 4. resolveBlockOwner uses LastIndexByte('@') and normalizes JNI descriptors.
	nodeByID := map[string]Node{
		"mem@0x1000": {ID: "mem@0x1000"},
	}
	if owner := resolveBlockOwner("mem@0x1000@0x1004", nodeByID, nil); owner != "mem@0x1000" {
		t.Fatalf("resolveBlockOwner truncated '@': got %q", owner)
	}
}

func TestDynamicProtectionTaxonomyNoPackerFalsePositiveAndCustomPassThrough(t *testing.T) {
	// 1. Ordinary JNI_OnLoad / dlopen / dlsym / System.loadLibrary / DexClassLoader /
	//    nativeInit / NativeGuard / ELF init_array MUST produce 0 commercial_packer hits
	//    and 0 packer:* entries in DetectedTechniques (fixes the "商业加壳 138" false positive!).
	gPlain := New("tgt-unpacked-app")
	gPlain.Merge([]Node{
		{ID: "jni:libxt_guard.so!JNI_OnLoad", Name: "JNI_OnLoad", Lang: LangNative, Pkg: "libxt_guard.so", Meta: map[string]any{"layer": "bridge", "tags": []string{"jni"}}},
		{ID: "native:libxt_guard.so!dlopen", Name: "dlopen", Lang: LangNative, Pkg: "libxt_guard.so", Meta: map[string]any{"layer": "native"}},
		{ID: "native:libxt_guard.so!dlsym", Name: "dlsym", Lang: LangNative, Pkg: "libxt_guard.so", Meta: map[string]any{"layer": "native"}},
		{ID: "native:libxt_guard.so!dl_iterate_phdr", Name: "dl_iterate_phdr", Lang: LangNative, Pkg: "libxt_guard.so", Meta: map[string]any{"layer": "native"}},
		{ID: "native:libxt_guard.so!nativeInit", Name: "nativeInit", Lang: LangNative, Pkg: "libxt_guard.so", Meta: map[string]any{"layer": "native", "packer": "none"}},
		{ID: "native:libxt_guard.so!init_array_0", Name: ".init_array[0]", Lang: LangNative, Pkg: "libxt_guard.so", Meta: map[string]any{"layer": "native", "packer": "未加壳"}},
		{ID: "java:java.lang.System.loadLibrary", Name: "System.loadLibrary", Lang: LangJava, Meta: map[string]any{"layer": "bridge"}},
		{ID: "java:dalvik.system.DexClassLoader.loadClass", Name: "DexClassLoader.loadClass", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		{ID: "java:dalvik.system.InMemoryDexClassLoader.init", Name: "InMemoryDexClassLoader.<init>", Lang: LangJava, Meta: map[string]any{"layer": "app"}},
		{ID: "Lcom/xt/launcher/account/NativeGuard;-><clinit>()V", Name: "<clinit>", Lang: LangJava, Meta: map[string]any{"layer": "bridge", "semantic_name": "NativeGuard 静态初始化入口"}},
		{ID: "Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager;)Z", Name: "nativeExtractRtAsset", Lang: LangJava, Meta: map[string]any{"layer": "bridge", "semantic_name": "rt.pak 原生资源释放"}},
	}, nil)

	plainProj := ProjectTopicGraphWithOptions(gPlain, LensProtectionMap, TopicProjectionOptions{
		TargetIsPacked: false,
	})
	if plainProj.ProtectionSummary == nil {
		t.Fatalf("expected ProtectionSummary on plain projection")
	}
	for _, dim := range plainProj.ProtectionSummary.Dimensions {
		if dim.Category == ProtCommercialPacker {
			if dim.Status != ProtectionStatusNotFound || dim.EvidenceNodeCount != 0 {
				t.Fatalf("ordinary JNI/dlopen/loadLibrary/DexClassLoader/nativeInit falsely triggered commercial_packer: %+v", dim)
			}
		}
	}
	for _, tech := range plainProj.ProtectionSummary.DetectedTechniques {
		if tech.Group == TechGroupPacker || strings.HasPrefix(tech.ID, "packer:") {
			t.Fatalf("ordinary native/loader nodes falsely surfaced packer technique: %+v", tech)
		}
		if tech.Status == ProtectionStatusNotFound {
			t.Fatalf("DetectedTechniques must NEVER contain not_found entry: %+v", tech)
		}
	}
	if sub, _ := gPlain.FilterSubgraph(SubgraphFilter{ProtectionCategories: []string{ProtCommercialPacker}}); sub.NodeCount() != 0 {
		t.Fatalf("FilterSubgraph(commercial_packer) on unpacked app returned %d nodes, want 0", sub.NodeCount())
	}

	// 2. Sample with packer:ijiami + packer:vmprotect + obf:ollvm_cff + custom AI tag
	//    packer:custom_vmp_x86 MUST dynamically surface ALL 4 exact techniques in
	//    DetectedTechniques, populate TopicNode.DetectedTechniques, omit packer:generic
	//    & not_found entries, and support FilterSubgraph by any dynamic technique ID!
	gMulti := New("tgt-multi-tech")
	gMulti.Merge([]Node{
		{
			ID:       "native:libexec.so!ijiami_loader",
			Name:     "ijiami_loader",
			Lang:     LangNative,
			HitCount: 4,
			Meta: map[string]any{
				"layer":  "native",
				"source": "static_extract",
				"tags":   []string{"packer:ijiami"},
			},
		},
		{
			ID:   "pe:game.exe!vmp_entry",
			Name: "vmp_entry",
			Lang: LangPENative,
			Meta: map[string]any{
				"layer":  "native",
				"source": "static_extract",
				"packer": "vmprotect",
			},
		},
		{
			ID:   "native:libcore.so!dispatcher_cff",
			Name: "dispatcher_cff",
			Lang: LangNative,
			Meta: map[string]any{
				"layer":      "native",
				"source":     "static_extract",
				"obfuscator": "ollvm_cff",
			},
		},
		{
			ID:   "pe:game.exe!custom_vm_dispatch",
			Name: "custom_vm_dispatch",
			Lang: LangPENative,
			Meta: map[string]any{
				"layer":  "native",
				"source": "static_extract",
				"tags":   []string{"packer:custom_vmp_x86"},
			},
		},
		{
			ID:   "java:com.demo.PlainHelper.format",
			Name: "format",
			Lang: LangJava,
			Meta: map[string]any{"layer": "app", "source": "static_extract"},
		},
	}, nil)

	multiProj := ProjectTopicGraphWithOptions(gMulti, LensProtectionMap, TopicProjectionOptions{
		TargetIsPacked: true,
	})
	if multiProj.ProtectionSummary == nil {
		t.Fatalf("expected ProtectionSummary on multi-tech projection")
	}
	techByID := make(map[string]DetectedProtectionTechnique, len(multiProj.ProtectionSummary.DetectedTechniques))
	for _, tech := range multiProj.ProtectionSummary.DetectedTechniques {
		if tech.Status == ProtectionStatusNotFound {
			t.Fatalf("DetectedTechniques must never include not_found: %+v", tech)
		}
		if tech.ID == "packer:generic" {
			t.Fatalf("packer:generic must NOT be emitted when specific packers were detected: %+v", multiProj.ProtectionSummary.DetectedTechniques)
		}
		techByID[tech.ID] = tech
	}

	wantTechs := []struct {
		id      string
		label   string
		group   string
		wantDyn int
	}{
		{"packer:ijiami", "爱加密", TechGroupPacker, 1},
		{"packer:vmprotect", "VMProtect", TechGroupPacker, 0},
		{"obf:ollvm_cff", "OLLVM 控制流平坦化", TechGroupObfuscation, 0},
		{"packer:custom_vmp_x86", "custom_vmp_x86 (加壳)", TechGroupPacker, 0},
	}
	for _, want := range wantTechs {
		got, ok := techByID[want.id]
		if !ok {
			t.Fatalf("missing expected dynamic technique %q in %+v", want.id, multiProj.ProtectionSummary.DetectedTechniques)
		}
		if got.Label != want.label || got.Group != want.group || got.Status != ProtectionStatusDetected || got.EvidenceNodeCount != 1 || got.DynamicVerifiedCount != want.wantDyn {
			t.Fatalf("technique %q mismatch: got %+v, want label=%q group=%q status=detected count=1 dyn=%d", want.id, got, want.label, want.group, want.wantDyn)
		}
	}

	// Verify TopicNode.DetectedTechniques is populated on each node.
	nodeTechs := make(map[string][]string, len(multiProj.Nodes))
	for _, tn := range multiProj.Nodes {
		nodeTechs[tn.ID] = tn.DetectedTechniques
	}
	if strings.Join(nodeTechs["native:libexec.so!ijiami_loader"], ",") != "packer:ijiami" {
		t.Fatalf("unexpected TopicNode.DetectedTechniques for ijiami_loader: %v", nodeTechs["native:libexec.so!ijiami_loader"])
	}
	if strings.Join(nodeTechs["pe:game.exe!custom_vm_dispatch"], ",") != "packer:custom_vmp_x86" {
		t.Fatalf("unexpected TopicNode.DetectedTechniques for custom_vm_dispatch: %v", nodeTechs["pe:game.exe!custom_vm_dispatch"])
	}

	// Verify FilterSubgraph by specific dynamic technique IDs isolates ONLY matching nodes!
	subIjiami, _ := gMulti.FilterSubgraph(SubgraphFilter{ProtectionCategories: []string{"packer:ijiami"}})
	if subIjiami.NodeCount() != 1 {
		t.Fatalf("FilterSubgraph(packer:ijiami) expected 1 node, got %d (%v)", subIjiami.NodeCount(), subIjiami.Nodes())
	}
	if _, ok := subIjiami.Node("native:libexec.so!ijiami_loader"); !ok {
		t.Fatalf("FilterSubgraph(packer:ijiami) missing ijiami_loader")
	}

	subCustom, _ := gMulti.FilterSubgraph(SubgraphFilter{ProtectionCategories: []string{"packer:custom_vmp_x86"}})
	if subCustom.NodeCount() != 1 {
		t.Fatalf("FilterSubgraph(packer:custom_vmp_x86) expected 1 node, got %d (%v)", subCustom.NodeCount(), subCustom.Nodes())
	}
	if _, ok := subCustom.Node("pe:game.exe!custom_vm_dispatch"); !ok {
		t.Fatalf("FilterSubgraph(packer:custom_vmp_x86) missing custom_vm_dispatch")
	}

	subCFF, _ := gMulti.FilterSubgraph(SubgraphFilter{ProtectionCategories: []string{"obf:ollvm_cff"}})
	if subCFF.NodeCount() != 1 {
		t.Fatalf("FilterSubgraph(obf:ollvm_cff) expected 1 node, got %d", subCFF.NodeCount())
	}

	// Macro category commercial_packer still matches all 3 packer nodes (and excludes CFF & PlainHelper).
	subMacroPacker, _ := gMulti.FilterSubgraph(SubgraphFilter{ProtectionCategories: []string{ProtCommercialPacker}})
	if subMacroPacker.NodeCount() != 3 {
		t.Fatalf("FilterSubgraph(commercial_packer) expected 3 packer nodes, got %d", subMacroPacker.NodeCount())
	}
}
