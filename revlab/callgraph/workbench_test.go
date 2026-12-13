package callgraph

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"strings"
	"testing"
	"time"
)

func TestProjectTopicGraphLensesEvidenceConflictsAndGaps(t *testing.T) {
	g := New("tgt-topic")
	g.Merge([]Node{
		{
			ID:   "entry:app.apk",
			Name: "app.apk",
			Lang: LangJava,
			Meta: map[string]any{"layer": "entry", "source": "static_extract"},
		},
		{
			ID:   "dex:classes.dex",
			Name: "classes.dex",
			Lang: LangJava,
			Meta: map[string]any{
				"layer":     "app",
				"source":    "static_extract",
				"is_packed": true,
			},
		},
		{
			ID:       "java:com.demo.Auth.verifyToken",
			Name:     "com.demo.Auth.verifyToken",
			Lang:     LangJava,
			Pkg:      "com.demo",
			HitCount: 5,
			Meta: map[string]any{
				"layer":           "app",
				"source":          "static_extract",
				"semantic_name":   "verifyLoginToken",
				"seq_numbers":     []int64{3, 1, 3, 2},
				"async_boundary":  true,
				"static_evidence": []string{"Class.forName(com.demo.Hidden)"},
			},
		},
		{
			ID:   "jni:libguard.so!Java_com_demo_Auth_nativeCheck",
			Name: "Java_com_demo_Auth_nativeCheck",
			Lang: LangNative,
			Pkg:  "libguard.so",
			Addr: "0x1040",
			Meta: map[string]any{
				"layer":      "bridge",
				"source":     "static_extract",
				"truncated":  true,
				"tags":       []string{"anti_debug", "ptrace"},
				"unobserved": true,
			},
		},
		{
			ID:       "native:libguard.so!realDispatch",
			Name:     "realDispatch",
			Lang:     LangNative,
			Pkg:      "libguard.so",
			Addr:     "0x2080",
			HitCount: 5,
			Meta: map[string]any{
				"layer":              "native",
				"source":             "frida",
				"permission_blocked": true,
			},
		},
		{
			ID:   "ue:APlayer::ServerBuyItem",
			Name: "APlayer::ServerBuyItem",
			Lang: LangNative,
			Meta: map[string]any{
				"layer":           "bridge",
				"is_server_rpc":   true,
				"authority_audit": true,
				"source":          "ai",
				"conflict":        true,
				"conflict_reason": "client check differs from server RPC contract",
			},
		},
		{
			ID:   "sink:network",
			Name: "网络通信",
			Lang: LangNative,
			Meta: map[string]any{"layer": "sink", "behavior": "network", "is_sink": true},
		},
	}, []Edge{
		// Module-level edge
		{SrcID: "entry:app.apk", DstID: "dex:classes.dex", Kind: EdgeStatic},
		// Method-level static edge (never hit) + sibling dynamic edge (hit) -> static-vs-dynamic conflict!
		{SrcID: "java:com.demo.Auth.verifyToken", DstID: "jni:libguard.so!Java_com_demo_Auth_nativeCheck", Kind: EdgeStatic, HitCount: 0},
		{SrcID: "java:com.demo.Auth.verifyToken", DstID: "native:libguard.so!realDispatch", Kind: EdgeDynamic, HitCount: 5},
		// Reflection edge -> reflection gap
		{SrcID: "jni:libguard.so!Java_com_demo_Auth_nativeCheck", DstID: "sink:network", Kind: EdgeReflect},
	})

	reviewed := map[string]bool{
		"java:com.demo.Auth.verifyToken": true,
	}

	// Test all 4 lenses.
	for _, lens := range AllTopicLenses() {
		proj := ProjectTopicGraph(g, lens, reviewed)
		if proj.Lens != lens {
			t.Fatalf("expected lens %s, got %s", lens, proj.Lens)
		}
		if len(proj.Swimlanes) != 5 {
			t.Fatalf("lens %s: expected 5 swimlanes, got %v", lens, proj.Swimlanes)
		}
		if len(proj.ModuleEdges) == 0 || len(proj.MethodEdges) == 0 {
			t.Fatalf("lens %s: expected both module_edges (%d) and method_edges (%d) separated", lens, len(proj.ModuleEdges), len(proj.MethodEdges))
		}
		if len(proj.ModuleEdges)+len(proj.MethodEdges) != len(proj.Edges) {
			t.Fatalf("module+method edge counts do not sum to total edges")
		}
		if proj.ConflictCount == 0 {
			t.Fatalf("lens %s: expected conflicts detected", lens)
		}

		// Verify non-mutually-exclusive EvidenceFlags on verifyToken:
		// static_fact + dynamic_verified + human_reviewed + conflict (from sibling dynamic edge).
		var foundVerify *TopicNode
		for i := range proj.Nodes {
			if proj.Nodes[i].ID == "java:com.demo.Auth.verifyToken" {
				foundVerify = &proj.Nodes[i]
				break
			}
		}
		if foundVerify == nil {
			t.Fatalf("verifyToken node missing")
		}
		ev := foundVerify.Evidence
		if !ev.StaticFact || !ev.DynamicVerified || !ev.HumanReviewed || !ev.Conflict {
			t.Fatalf("expected non-mutually-exclusive flags (static+dynamic+reviewed+conflict), got %+v", ev)
		}
		if ev.DynamicHitCount != 5 {
			t.Fatalf("expected hit count 5, got %d", ev.DynamicHitCount)
		}
		if len(ev.SeqNumbers) != 3 || ev.SeqNumbers[0] != 1 || ev.SeqNumbers[2] != 3 {
			t.Fatalf("expected sorted deduplicated seq_numbers [1 2 3], got %v", ev.SeqNumbers)
		}

		// Verify HighlightedNodes (rel >= 0.7 || conflict) and LensCoreNodes (rel >= 0.7) are tracked separately.
		hlCount := 0
		coreCount := 0
		for _, tn := range proj.Nodes {
			if tn.Highlight {
				hlCount++
			}
			if tn.Relevance >= 0.7 {
				coreCount++
			}
		}
		if proj.Stats.HighlightedNodes != hlCount || proj.Stats.LensCoreNodes != coreCount {
			t.Fatalf("lens %s: expected highlighted_nodes=%d lens_core_nodes=%d, got %+v", lens, hlCount, coreCount, proj.Stats)
		}

		// Verify all 6 GapAnchor reasons are synthesized with structured localization hints
		// and lens-relevant gaps sorted before non-relevant gaps.
		gapReasons := make(map[string]bool)
		seenNonRelevant := false
		for _, gap := range proj.Gaps {
			gapReasons[gap.Reason] = true
			if gap.SuggestedAction == "" || gap.Summary == "" {
				t.Fatalf("gap %+v missing summary/action", gap)
			}
			if gap.TemplateKey == "" || gap.SourceLabel == "" {
				t.Fatalf("gap %+v missing template_key or source_label", gap)
			}
			if gap.TemplateKey == "reflection_dispatch" && gap.TargetLabel == "" {
				t.Fatalf("reflection_dispatch gap %+v missing target_label", gap)
			}
			if !gap.LensRelevant {
				seenNonRelevant = true
			} else if seenNonRelevant {
				t.Fatalf("lens %s: lens_relevant gap %+v appeared after non-relevant gap", lens, gap)
			}
		}
		for _, want := range []string{GapPacked, GapReflection, GapAsync, GapPermission, GapTruncated, GapUnobserved} {
			if !gapReasons[want] {
				t.Fatalf("lens %s: expected gap reason %q, got %v", lens, want, gapReasons)
			}
		}
	}

	// Verify lens-specific swimlane classification and gap ordering.
	secProj := ProjectTopicGraph(g, LensSecurityAudit, reviewed)
	for _, n := range secProj.Nodes {
		if n.ID == "ue:APlayer::ServerBuyItem" && n.Swimlane != "server_rpc" {
			t.Fatalf("expected ServerBuyItem in server_rpc swimlane, got %s", n.Swimlane)
		}
	}
	protProj := ProjectTopicGraph(g, LensProtectionMap, reviewed)
	for _, n := range protProj.Nodes {
		if n.ID == "jni:libguard.so!Java_com_demo_Auth_nativeCheck" && n.Swimlane != "anti_debug" {
			t.Fatalf("expected anti_debug node in anti_debug swimlane, got %s", n.Swimlane)
		}
	}
	if len(protProj.Gaps) == 0 || protProj.Gaps[0].Reason != GapPacked || !protProj.Gaps[0].LensRelevant {
		t.Fatalf("protection-map should prioritize packed gap first, got %+v", protProj.Gaps)
	}
	decProj := ProjectTopicGraph(g, LensDecisionFlow, reviewed)
	if len(decProj.Gaps) == 0 || decProj.Gaps[0].Reason != GapUnobserved || !decProj.Gaps[0].LensRelevant {
		t.Fatalf("decision-flow should prioritize unobserved gap first, got %+v", decProj.Gaps)
	}

	// Nil graph safety.
	empty := ProjectTopicGraph(nil, ParseTopicLens("invalid"), nil)
	if empty.Lens != LensFeatureTrace || len(empty.Nodes) != 0 {
		t.Fatalf("unexpected empty projection: %+v", empty)
	}
}

func TestLocatorActionDiffPacketWatchpointAndDump(t *testing.T) {
	g := New("tgt-locator")
	g.Merge([]Node{
		{ID: "java:com.app.Main.tick", Name: "com.app.Main.tick", Lang: LangJava},
		{ID: "java:com.app.Login.submit", Name: "com.app.Login.submit", Lang: LangJava},
		{ID: "jni:libsign.so!Java_com_app_Sign_sign", Name: "Java_com_app_Sign_sign", Lang: LangNative, Pkg: "libsign.so", Addr: "0x1200"},
		{ID: "native:libsign.so!hmac_sha256", Name: "hmac_sha256", Lang: LangNative, Pkg: "libsign.so", Addr: "0x1500"},
		{ID: "module:libsign.so", Name: "libsign.so", Lang: LangNative, Meta: map[string]any{"layer": "native", "is_packed": true}},
	}, nil)

	// 1. ComputeActionDiff: triggered \ baseline + high lift + exclusive blocks.
	baseline := TraceCapture{
		Phase: "baseline",
		Hits: []DynamicHit{
			{DstID: "java:com.app.Main.tick", Count: 50},
			{DstID: "java:com.app.Login.submit", Count: 1},
		},
		Blocks: []string{"java:com.app.Main.tick@0x100"},
	}
	triggered := TraceCapture{
		Phase: "triggered",
		Hits: []DynamicHit{
			{DstID: "java:com.app.Main.tick", Count: 55}, // lift 1.1x -> filtered out
			{DstID: "java:com.app.Login.submit", Count: 6}, // lift 6x -> kept
			{SrcID: "java:com.app.Login.submit", DstID: "jni:libsign.so!Java_com_app_Sign_sign", Count: 4}, // exclusive -> highest
		},
		Blocks: []string{
			"java:com.app.Main.tick@0x100",
			"jni:libsign.so!Java_com_app_Sign_sign@0x1204",
			"0x1500", // resolves to hmac_sha256 by Addr
		},
	}

	cands := ComputeActionDiff(g, baseline, triggered)
	if len(cands) < 3 {
		t.Fatalf("expected >= 3 diff candidates, got %+v", cands)
	}
	if cands[0].NodeID != "jni:libsign.so!Java_com_app_Sign_sign" {
		t.Fatalf("expected exclusive JNI bridge ranked #1, got %+v", cands[0])
	}
	if len(cands[0].ExclusiveBlocks) != 1 {
		t.Fatalf("expected 1 exclusive block on #1 candidate, got %+v", cands[0].ExclusiveBlocks)
	}
	for _, c := range cands {
		if c.NodeID == "java:com.app.Main.tick" {
			t.Fatalf("background noise tick should have been filtered out: %+v", c)
		}
	}

	// 2. CorrelatePacketBacktrace: connects matched + synthesized frames & creates EdgeDataFlow + EdgeNetwork.
	bt := PacketBacktrace{
		PacketID:       "pkt-99",
		Direction:      "outbound",
		Protocol:       "https",
		Endpoint:       "https://api.example.com/v1/login",
		PayloadPreview: `{"user":"alice","sig":"deadbeef"}`,
		ThreadID:       "tid-7",
		StackFrames: []string{
			"libsign.so!hmac_sha256+0x14",
			"Java_com_app_Sign_sign",
			"com.app.ui.LoginButton.onClick(LoginButton.java:88)",
		},
		Timestamp: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}
	matched, addedEdges := CorrelatePacketBacktrace(g, bt)
	if len(matched) != 4 {
		t.Fatalf("expected 4 correlated nodes (3 frames + sink), got %v", matched)
	}
	if addedEdges != 3 {
		t.Fatalf("expected 3 edges added (2 data_flow + 1 network), got %d", addedEdges)
	}
	if _, ok := g.Edge("jni:libsign.so!Java_com_app_Sign_sign", "native:libsign.so!hmac_sha256", EdgeDataFlow); !ok {
		t.Fatalf("expected EdgeDataFlow from Java_com_app_Sign_sign -> hmac_sha256")
	}
	foundNetEdge := false
	for _, e := range g.Edges() {
		if e.SrcID == "native:libsign.so!hmac_sha256" && e.Kind == EdgeNetwork {
			foundNetEdge = true
		}
	}
	if !foundNetEdge {
		t.Fatalf("expected EdgeNetwork from hmac_sha256 to network sink")
	}

	// 3. ApplyWatchpointHits: maps write watchpoint to owning function with EdgeMemRW.
	touched, wpEdges := ApplyWatchpointHits(g, []WatchpointHit{
		{
			Address:         "0x7f100040",
			Access:          "write",
			Size:            4,
			OldValueHex:     "00000000",
			NewValueHex:     "01000000",
			InstructionAddr: "0x1500",
			FunctionName:    "hmac_sha256",
			Module:          "libsign.so",
			ThreadID:        "tid-7",
		},
		{
			Address:         "0x7f100080",
			Access:          "read",
			Size:            8,
			InstructionAddr: "0x9999",
			FunctionName:    "unseen_reader",
			Module:          "libextra.so",
		},
	})
	if len(touched) != 4 || wpEdges != 2 {
		t.Fatalf("expected 4 touched nodes and 2 EdgeMemRW edges, got touched=%v edges=%d", touched, wpEdges)
	}
	if _, ok := g.Edge("native:libsign.so!hmac_sha256", "mem:0x7f100040", EdgeMemRW); !ok {
		t.Fatalf("expected EdgeMemRW edge from hmac_sha256 to mem:0x7f100040")
	}

	// 4. IngestRuntimeDump: unpacks raw ELF bytes, merges nodes/edges with runtime_dump_source, detects packed conflict.
	elfBytes := buildTestELF(t, testELF{
		imports: []string{"EVP_DigestInit_ex", "connect"},
		exports: []string{"Java_com_app_Sign_unpackedSign"},
		rodata:  "https://unpacked.example.com/auth\x00",
	})
	addedN, addedE, conflicts, err := IngestRuntimeDump(g, RuntimeDumpSpec{
		Label:      "libsign.so",
		Format:     "elf",
		RawBytes:   elfBytes,
		SourceNote: "frida-memdump-0x70000000",
	})
	if err != nil {
		t.Fatalf("IngestRuntimeDump: %v", err)
	}
	if addedN == 0 || addedE == 0 {
		t.Fatalf("expected runtime dump to add nodes (%d) and edges (%d)", addedN, addedE)
	}
	if conflicts == 0 {
		t.Fatalf("expected conflict on previously packed module:libsign.so")
	}
	modNode, ok := g.Node("module:libsign.so")
	if !ok {
		t.Fatalf("module:libsign.so missing")
	}
	if src := metaString(modNode.Meta, "runtime_dump_source"); !strings.Contains(src, "frida-memdump") {
		t.Fatalf("expected runtime_dump_source metadata, got %q", src)
	}
}

func TestStructsDecodeInferExportAndAnnotate(t *testing.T) {
	// Build a binary buffer covering all primitive types + ptr + cstring + protobuf + tlv.
	var buf []byte
	buf = append(buf, byte(0xfb))                           // +0x00 int8 = -5
	buf = append(buf, 0x01)                                 // +0x01 bool = true
	b16 := make([]byte, 2)
	binary.BigEndian.PutUint16(b16, 0x1234)                 // +0x02 uint16 big = 4660
	buf = append(buf, b16...)
	b32 := make([]byte, 4)
	binary.LittleEndian.PutUint32(b32, 0xdeadbeef)          // +0x04 uint32 little
	buf = append(buf, b32...)
	f32 := make([]byte, 4)
	binary.LittleEndian.PutUint32(f32, math.Float32bits(3.5)) // +0x08 float32 = 3.5
	buf = append(buf, f32...)
	f64 := make([]byte, 8)
	binary.LittleEndian.PutUint64(f64, math.Float64bits(42.25)) // +0x0c float64 = 42.25
	buf = append(buf, f64...)
	ptr := make([]byte, 8)
	binary.LittleEndian.PutUint64(ptr, 0x00007f1234567890)  // +0x14 ptr
	buf = append(buf, ptr...)
	buf = append(buf, []byte("hello\x00")...)               // +0x1c cstring (6 bytes)
	// Protobuf at +0x22: field 1 varint = 150 (08 96 01), field 2 string "ok" (12 02 6f 6b)
	pb := []byte{0x08, 0x96, 0x01, 0x12, 0x02, 'o', 'k'}    // 7 bytes
	buf = append(buf, pb...)
	// TLV at +0x29: T=0x01 L=0x03 V="abc", T=0x02 L=0x02 V=0xca 0xfe
	tlv := []byte{0x01, 0x03, 'a', 'b', 'c', 0x02, 0x02, 0xca, 0xfe}
	buf = append(buf, tlv...)

	def := StructDef{
		ID:           "st-session",
		TargetID:     "tgt-1",
		Name:         "SessionPacket",
		BaseAddr:     "0x7f100000",
		ProtocolHint: "custom_binary",
		Fields: []StructField{
			{Offset: 0x00, Name: "delta", Type: "int8", Verified: true},
			{Offset: 0x01, Name: "active", Type: "bool"},
			{Offset: 0x02, Name: "cmd_be", Type: "uint16", Endian: "big"},
			{Offset: 0x04, Name: "magic", Type: "uint32", Endian: "little"},
			{Offset: 0x08, Name: "ratio", Type: "float32"},
			{Offset: 0x0c, Name: "score", Type: "float64"},
			{Offset: 0x14, Name: "vtable", Type: "ptr"},
			{Offset: 0x1c, Name: "tag", Type: "cstring", Size: 6},
			{Offset: 0x22, Name: "pb_body", Type: "protobuf", Size: len(pb)},
			{Offset: 0x29, Name: "tlv_ext", Type: "tlv", Size: len(tlv)},
		},
	}

	// Format with 0x prefixes and spaces to verify tolerant hex parsing.
	hexStr := "0x" + strings.ToUpper(hex.EncodeToString(buf[:4])) + " " + hex.EncodeToString(buf[4:])
	decoded, err := DecodeHexBytes(def, hexStr)
	if err != nil {
		t.Fatalf("DecodeHexBytes: %v", err)
	}
	if len(decoded) != len(def.Fields) {
		t.Fatalf("expected %d decoded fields, got %d", len(def.Fields), len(decoded))
	}
	if decoded[0].Value != "-5" || decoded[1].Value != "true" {
		t.Fatalf("unexpected int8/bool decode: %+v %+v", decoded[0], decoded[1])
	}
	if !strings.Contains(decoded[2].Value, "4660") {
		t.Fatalf("expected big-endian uint16 4660, got %+v", decoded[2])
	}
	if !strings.Contains(decoded[3].Value, "0xdeadbeef") {
		t.Fatalf("expected little-endian 0xdeadbeef, got %+v", decoded[3])
	}
	if decoded[4].Value != "3.5" || decoded[5].Value != "42.25" {
		t.Fatalf("unexpected float32/float64: %+v %+v", decoded[4], decoded[5])
	}
	if decoded[6].Value != "0x00007f1234567890" {
		t.Fatalf("unexpected ptr: %+v", decoded[6])
	}
	if decoded[7].Value != `"hello"` {
		t.Fatalf("unexpected cstring: %+v", decoded[7])
	}
	if !strings.Contains(decoded[8].Value, "f1(varint)=150") || !strings.Contains(decoded[8].Value, `f2(str)="ok"`) {
		t.Fatalf("unexpected protobuf decode: %+v", decoded[8])
	}
	if !strings.Contains(decoded[9].Value, `T=0x01 L=3 V="abc"`) || !strings.Contains(decoded[9].Value, `T=0x02 L=2 V=0xcafe`) {
		t.Fatalf("unexpected tlv decode: %+v", decoded[9])
	}

	// Auto-inference on protobuf and on mixed struct bytes.
	pbInferred := InferStructFields(hex.EncodeToString(pb))
	if len(pbInferred) != 1 || pbInferred[0].Type != "protobuf" {
		t.Fatalf("expected auto-inferred protobuf field, got %+v", pbInferred)
	}
	mixedBuf := make([]byte, 0, 20)
	p64 := make([]byte, 8)
	binary.LittleEndian.PutUint64(p64, 0x00007f0012345000)
	mixedBuf = append(mixedBuf, p64...)
	mixedBuf = append(mixedBuf, []byte("token\x00")...)
	mixedInferred := InferStructFields(hex.EncodeToString(mixedBuf))
	if len(mixedInferred) < 2 || mixedInferred[0].Type != "ptr" || mixedInferred[1].Type != "cstring" {
		t.Fatalf("expected ptr + cstring inference, got %+v", mixedInferred)
	}

	// Export C header and Python ctypes struct (including gap padding check).
	gappedDef := StructDef{
		Name: "AuthCtx",
		Fields: []StructField{
			{Offset: 0x0, Name: "version", Type: "uint32"},
			{Offset: 0x10, Name: "is_vip", Type: "bool", Comment: "membership flag"},
		},
	}
	cHeader := ExportCHeader(gappedDef)
	if !strings.Contains(cHeader, "#pragma pack(push, 1)") || !strings.Contains(cHeader, "_pad_0x4[12]") || !strings.Contains(cHeader, "bool is_vip;") {
		t.Fatalf("unexpected C header:\n%s", cHeader)
	}
	pyStruct := ExportPythonStruct(gappedDef)
	if !strings.Contains(pyStruct, "class AuthCtx(ctypes.LittleEndianStructure):") || !strings.Contains(pyStruct, `"_pad_0x4"`) || !strings.Contains(pyStruct, "def decode(") {
		t.Fatalf("unexpected Python struct:\n%s", pyStruct)
	}

	// Annotate pseudocode offsets cleanly.
	code := "v1 = *(uint32_t *)(a1 + 0x04);\nv2 = [rax+0x14];\nv3 = *(float *)(ctx + 8);\n"
	annotated := AnnotatePseudocodeOffsets(code, []StructDef{def})
	if !strings.Contains(annotated, "/* SessionPacket.magic (uint32) */") ||
		!strings.Contains(annotated, "/* SessionPacket.vtable (ptr) */") ||
		!strings.Contains(annotated, "/* SessionPacket.ratio (float32) */") {
		t.Fatalf("unexpected annotated pseudocode:\n%s", annotated)
	}

	// Single-pass detailed annotation returns deduplicated matched struct names only.
	unmatchedDef := StructDef{
		ID:     "st-unmatched",
		Name:   "UnmatchedStruct",
		Fields: []StructField{{Offset: 0x99, Name: "unused", Type: "uint32"}},
	}
	secondMatchDef := StructDef{
		ID:     "st-second",
		Name:   "HeaderOverlay",
		Fields: []StructField{{Offset: 0x04, Name: "tag_id", Type: "uint32"}},
	}
	detailed, matchedNames := AnnotatePseudocodeOffsetsDetailed(code, []StructDef{def, unmatchedDef, secondMatchDef})
	if !strings.Contains(detailed, "SessionPacket.magic (uint32) | HeaderOverlay.tag_id (uint32)") {
		t.Fatalf("expected merged single-pass annotation, got:\n%s", detailed)
	}
	if len(matchedNames) != 2 || matchedNames[0] != "SessionPacket" || matchedNames[1] != "HeaderOverlay" {
		t.Fatalf("expected deduplicated matchedNames=[SessionPacket HeaderOverlay], got %v", matchedNames)
	}
	// Re-annotating already annotated lines must be idempotent and match nothing new.
	reannotated, matchedAgain := AnnotatePseudocodeOffsetsDetailed(detailed, []StructDef{def, secondMatchDef})
	if reannotated != detailed || len(matchedAgain) != 0 {
		t.Fatalf("expected idempotent re-annotation, matchedAgain=%v", matchedAgain)
	}
}

func TestAdaptersAndToolBridge(t *testing.T) {
	g := New("tgt-adapters")

	// 1. Unity IL2CPP script.json
	il2cppJSON := []byte(`{
		"ScriptMethod": [
			{"Address": 4660, "Name": "Game.Auth$$CheckLicense", "Signature": "bool CheckLicense(void*)", "TypeSignature": "i"}
		],
		"ScriptString": [
			{"Address": 8192, "Value": "https://license.game.example/verify"}
		],
		"ScriptMetadataMethod": [
			{"Address": 12288, "Name": "Metadata_CheckLicense", "MethodAddress": 4660}
		]
	}`)
	ilRes, err := ImportUnityIL2CPP(g, il2cppJSON)
	if err != nil {
		t.Fatalf("ImportUnityIL2CPP: %v", err)
	}
	if ilRes.SymbolsImported != 3 || ilRes.NodesAdded == 0 || ilRes.EdgesAdded == 0 {
		t.Fatalf("unexpected IL2CPP result: %+v", ilRes)
	}
	csNode, ok := g.Node("il2cpp:Game.Auth_CheckLicense")
	if !ok || csNode.Lang != LangCSharp {
		t.Fatalf("expected LangCSharp node for Game.Auth$$CheckLicense, got %+v ok=%v", csNode, ok)
	}

	// 2. Unreal SDK JSON with ServerRPC detection.
	ueJSON := []byte(`{
		"classes": [{
			"name": "APlayerCharacter",
			"super": "ACharacter",
			"is_actor": true,
			"functions": [
				{"name": "ServerGrantCurrency", "flags": ["Net", "NetServer", "NetReliable"], "rva": "0x54320", "params": "int32 Amount"},
				{"name": "ClientNotify", "flags": ["Net", "NetClient"], "rva": "0x54400"}
			]
		}]
	}`)
	ueRes, err := ImportUnrealSDK(g, ueJSON)
	if err != nil {
		t.Fatalf("ImportUnrealSDK: %v", err)
	}
	if len(ueRes.RPCFindings) != 1 || !strings.Contains(ueRes.RPCFindings[0], "ServerGrantCurrency") {
		t.Fatalf("expected 1 ServerRPC finding, got %+v", ueRes.RPCFindings)
	}
	rpcNode, ok := g.Node("ue:APlayerCharacter_ServerGrantCurrency")
	if !ok || !metaBool(rpcNode.Meta, "is_server_rpc") || !metaBool(rpcNode.Meta, "authority_audit") {
		t.Fatalf("expected ServerRPC authority_audit tags on node, got %+v", rpcNode)
	}

	// 3. Script VM (Lua / QuickJS / V8).
	luaJSON := []byte(`{
		"functions": [
			{"name": "calc_sign", "file": "auth.lua", "line": 42, "native_binding": "lua_hmac_sign", "calls": ["encode_hex"]}
		]
	}`)
	vmRes, err := ImportScriptVM(g, "lua", luaJSON)
	if err != nil {
		t.Fatalf("ImportScriptVM: %v", err)
	}
	if vmRes.SymbolsImported != 1 || vmRes.EdgesAdded < 2 {
		t.Fatalf("unexpected script VM result: %+v", vmRes)
	}
	if _, ok := g.Edge("vm:lua:calc_sign", "bridge:lua!lua_hmac_sign", EdgeVMHandler); !ok {
		t.Fatalf("expected EdgeVMHandler between Lua function and native binding")
	}

	// 4. Tool Bridge export for IDA, Ghidra, JADX.
	explicitSyms := []BridgeSymbol{
		{ID: "fn-1", Addr: "0x1234", OriginalName: "sub_1234", SemanticName: "decryptPayload", Comment: "AES-GCM", Reviewed: true, Source: "human"},
	}
	for _, tool := range []string{"ida", "ghidra", "jadx"} {
		bundle, script, err := ExportToolBridge(g, tool, explicitSyms)
		if err != nil {
			t.Fatalf("ExportToolBridge(%s): %v", tool, err)
		}
		if bundle.Tool != tool || len(bundle.Symbols) == 0 || !strings.Contains(script, "decryptPayload") {
			t.Fatalf("unexpected bridge export for %s: syms=%d script=%q", tool, len(bundle.Symbols), script)
		}
	}

	// 5. PreviewToolBridgeImport protects human-reviewed symbols!
	existing := []BridgeSymbol{
		{ID: "fn-1", Addr: "0x1234", OriginalName: "sub_1234", SemanticName: "decryptPayload", Reviewed: true, Source: "human"},
		{ID: "fn-2", Addr: "0x2000", OriginalName: "sub_2000", SemanticName: "aiGuessName", Reviewed: false, Source: "ai"},
		{ID: "fn-3", Addr: "0x3000", OriginalName: "sub_3000", SemanticName: "sameName", Reviewed: false, Source: "ai"},
	}
	incoming := ToolBridgeBundle{
		Tool: "ida",
		Symbols: []BridgeSymbol{
			{ID: "fn-1", Addr: "0x1234", OriginalName: "sub_1234", SemanticName: "idaAutoRename"}, // MUST conflict!
			{ID: "fn-2", Addr: "0x2000", OriginalName: "sub_2000", SemanticName: "betterIdaName"}, // updates AI guess
			{ID: "fn-3", Addr: "0x3000", OriginalName: "sub_3000", SemanticName: "sameName"},      // unchanged
			{ID: "fn-4", Addr: "0x4000", OriginalName: "sub_4000", SemanticName: "brandNewFunc"},  // added
		},
	}
	preview, err := PreviewToolBridgeImport(existing, incoming)
	if err != nil {
		t.Fatalf("PreviewToolBridgeImport: %v", err)
	}
	if len(preview.ToAdd) != 1 || preview.ToAdd[0].ID != "fn-4" {
		t.Fatalf("expected 1 ToAdd (fn-4), got %+v", preview.ToAdd)
	}
	if len(preview.ToUpdate) != 1 || preview.ToUpdate[0].ID != "fn-2" {
		t.Fatalf("expected 1 ToUpdate (fn-2), got %+v", preview.ToUpdate)
	}
	if preview.Unchanged != 1 {
		t.Fatalf("expected 1 Unchanged, got %d", preview.Unchanged)
	}
	if len(preview.Conflicts) != 1 || !preview.Conflicts[0].ProtectedReviewed || preview.Conflicts[0].Existing.ID != "fn-1" {
		t.Fatalf("expected protected conflict on fn-1, got %+v", preview.Conflicts)
	}
}

func TestFreezeBaselineAndDiffAgainstBaseline(t *testing.T) {
	g1 := New("tgt-v1")
	g1.Merge([]Node{
		{ID: "fn:keep", Name: "keepFunc", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1000"},
		{ID: "fn:change", Name: "signReq", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1100", Meta: map[string]any{"pseudocode": "return sha1(x);"}},
		{ID: "fn:remove", Name: "oldHelper", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1200"},
		{ID: "fn:v1_0x2000", Name: "verifyLicense", Lang: LangNative, Pkg: "libcore.so", Addr: "0x2000"},
	}, []Edge{
		{SrcID: "fn:keep", DstID: "fn:change", Kind: EdgeStatic},
		{SrcID: "fn:keep", DstID: "fn:remove", Kind: EdgeStatic},
	})
	flowsV1 := []FeatureFlow{
		{ID: "flow-login", Title: "Login"},
		{ID: "flow-legacy", Title: "Legacy"},
	}
	reviewed := map[string]string{
		"fn:v1_0x2000": "verifyLicense",
	}

	base := FreezeBaseline("base-v1", "v1.0.0", "aaaa", g1, flowsV1, reviewed)
	if base.NodeCount != 4 || base.EdgeCount != 2 || len(base.FlowIDs) != 2 {
		t.Fatalf("unexpected baseline: %+v", base)
	}

	g2 := New("tgt-v2")
	g2.Merge([]Node{
		{ID: "fn:keep", Name: "keepFunc", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1000"},
		{ID: "fn:change", Name: "signReq", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1100", Meta: map[string]any{"pseudocode": "return sha256(x);"}},
		{ID: "fn:add", Name: "newAntiTamper", Lang: LangNative, Pkg: "libcore.so", Addr: "0x1500"},
		// Same signature (native|libcore.so|verifyLicense), new ID & address -> migrated!
		{ID: "fn:v2_0x2400", Name: "verifyLicense", Lang: LangNative, Pkg: "libcore.so", Addr: "0x2400"},
	}, []Edge{
		{SrcID: "fn:keep", DstID: "fn:change", Kind: EdgeStatic},
		{SrcID: "fn:keep", DstID: "fn:add", Kind: EdgeStatic},
	})
	flowsV2 := []FeatureFlow{
		{ID: "flow-login", Title: "Login"},
		{ID: "flow-antitamper", Title: "AntiTamper"},
	}
	evidenceLinks := map[string][]string{
		"ev-keep":     {"fn:keep"},
		"ev-changed":  {"fn:change"},
		"ev-removed":  {"fn:remove"},
		"ev-migrated": {"fn:v1_0x2000"},
	}

	diff := DiffAgainstBaseline(base, "tgt-v2", "bbbb", g2, flowsV2, evidenceLinks)
	if len(diff.AddedNodes) != 1 || diff.AddedNodes[0] != "fn:add" {
		t.Fatalf("expected AddedNodes=[fn:add], got %v", diff.AddedNodes)
	}
	if len(diff.RemovedNodes) != 1 || diff.RemovedNodes[0] != "fn:remove" {
		t.Fatalf("expected RemovedNodes=[fn:remove], got %v", diff.RemovedNodes)
	}
	if len(diff.ChangedNodes) != 1 || diff.ChangedNodes[0] != "fn:change" {
		t.Fatalf("expected ChangedNodes=[fn:change], got %v", diff.ChangedNodes)
	}
	if len(diff.MigratedNodes) != 1 || diff.MigratedNodes[0].OldNodeID != "fn:v1_0x2000" || diff.MigratedNodes[0].NewNodeID != "fn:v2_0x2400" {
		t.Fatalf("expected MigratedNodes v1_0x2000->v2_0x2400, got %+v", diff.MigratedNodes)
	}
	if len(diff.AddedFlows) != 1 || diff.AddedFlows[0] != "flow-antitamper" {
		t.Fatalf("expected AddedFlows=[flow-antitamper], got %v", diff.AddedFlows)
	}
	if len(diff.RemovedFlows) != 1 || diff.RemovedFlows[0] != "flow-legacy" {
		t.Fatalf("expected RemovedFlows=[flow-legacy], got %v", diff.RemovedFlows)
	}
	wantStale := []string{"ev-changed", "ev-migrated", "ev-removed"}
	if strings.Join(diff.StaleEvidenceIDs, ",") != strings.Join(wantStale, ",") {
		t.Fatalf("expected StaleEvidenceIDs=%v, got %v", wantStale, diff.StaleEvidenceIDs)
	}
}

func TestProtectionMapCalibrationAndPrecision(t *testing.T) {
	g := New("tgt-prot-calibration")
	g.Merge([]Node{
		// --- Core Entry (Bootstrap) ---
		{
			ID: "entry:com.xt.launcher", Name: "com.xt.launcher", Lang: LangJava, Pkg: "com.xt.launcher",
			Meta: map[string]any{"layer": "ui", "semantic_name": "应用入口与 v2 签名身份"},
		},
		{
			ID: "Lcom/xt/launcher/MainActivity;->onCreate(Landroid/os/Bundle;)V", Name: "onCreate", Lang: LangJava, Pkg: "com.xt.launcher", HitCount: 1,
			Meta: map[string]any{"layer": "entry", "behavior": "ui_render", "semantic_name": "Compose 登录界面入口"},
		},
		{
			ID: "Lcom/xt/launcher/MainActivity;->onResume()V", Name: "onResume", Lang: LangJava, Pkg: "com.xt.launcher", HitCount: 1,
			Meta: map[string]any{"layer": "entry", "behavior": "ui_render", "semantic_name": "前台恢复触发本地卡密恢复"},
		},
		{
			ID: "Lcom/xt/launcher/App;->attachBaseContext(Landroid/content/Context;)V", Name: "attachBaseContext", Lang: LangJava, Pkg: "com.xt.launcher",
			Meta: map[string]any{"layer": "entry"},
		},

		// --- Core Anti-Debug ---
		{
			ID: "native:libxt_guard.so!__system_property_get", Name: "__system_property_get", Lang: LangNative, HitCount: 35,
			Meta: map[string]any{"layer": "native", "behavior": "device", "semantic_name": "Android 系统属性读取 Sink", "tags": []string{"protection-map", "environment-probe"}},
		},
		{
			ID: "native:libxt_guard.so!getauxval", Name: "getauxval", Lang: LangNative, HitCount: 21,
			Meta: map[string]any{"layer": "native", "behavior": "device", "semantic_name": "辅助向量硬件能力读取 Sink", "tags": []string{"protection-map", "environment-probe"}},
		},
		{
			ID: "native:libguard.so!check_ptrace_tracerpid", Name: "check_ptrace_tracerpid", Lang: LangNative,
			Meta: map[string]any{"layer": "native", "summary": "Reads /proc/self/status TracerPid and ro.kernel.qemu"},
		},
		{
			ID: "Ljava/lang/Process;->destroyForcibly()Ljava/lang/Process;", Name: "destroyForcibly", Lang: LangJava,
		},

		// --- Core Anti-Hook ---
		{
			ID: "jni:libxt_guard.so!RegisterNatives", Name: "RegisterNatives", Lang: LangNative,
			Meta: map[string]any{"layer": "bridge", "behavior": "process", "semantic_name": "JNI 原生方法动态注册 Sink", "tags": []string{"protection-map", "jni-register"}},
		},
		{
			ID: "native:libxt_guard.so!0xb0180", Name: "sub_B0180", Lang: LangNative,
			Meta: map[string]any{"layer": "bridge", "behavior": "process", "semantic_name": "JNI RegisterNatives 包装器（ARM64）", "tags": []string{"protection-map", "jni-register"}},
		},
		{
			ID: "native:libguard.so!scan_frida_maps", Name: "scan_frida_maps", Lang: LangNative,
			Meta: map[string]any{"layer": "native", "summary": "Scans /proc/self/maps for frida/xposed/dobby inline hook"},
		},

		// --- Core Packer / VM / Obfuscation / Guard Loader ---
		{
			ID: "jni:libxt_guard.so!JNI_OnLoad", Name: "JNI_OnLoad", Lang: LangNative, Pkg: "libxt_guard.so",
			Meta: map[string]any{"layer": "bridge", "tags": []string{"jni"}},
		},
		{
			ID: "Lcom/xt/launcher/account/NativeGuard;->b(Landroid/content/Context;)Z", Name: "b", Lang: LangJava, Pkg: "com.xt.launcher.account", HitCount: 1,
			Meta: map[string]any{"layer": "bridge", "semantic_name": "xt_guard 双重检查初始化"},
		},
		{
			ID: "Lcom/xt/launcher/account/NativeGuard;-><clinit>()V", Name: "<clinit>", Lang: LangJava, Pkg: "com.xt.launcher.account",
			Meta: map[string]any{"layer": "bridge", "semantic_name": "NativeGuard 静态初始化入口"},
		},
		{
			ID: "Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;)Z", Name: "nativeExtractRtAsset", Lang: LangJava,
			Meta: map[string]any{"layer": "bridge", "behavior": "storage", "semantic_name": "rt.pak 原生资源释放"},
		},
		{
			ID: "native:libxt_guard.so!dl_iterate_phdr", Name: "dl_iterate_phdr", Lang: LangNative,
			Meta: map[string]any{"layer": "native", "behavior": "process"},
		},
		{
			ID: "native:libguard.so!ollvm_cff_dispatcher", Name: "ollvm_cff_dispatcher", Lang: LangNative,
			Meta: map[string]any{"layer": "native", "summary": "OLLVM 控制流平坦化与字符串加密"},
		},
		{
			ID: "native:libxt_guard.so!0x9a934", Name: "sub_9A934", Lang: LangNative,
			Meta: map[string]any{
				"layer":         "native",
				"semantic_name": "ARM64 混淆初始化 thunk（语义未解析）",
				"summary":       ".init_array[2]；含不透明谓词与间接调用，静态证据支持控制流混淆，但不足以命名为反调试、反 Hook 或壳解密。",
			},
		},
		{
			ID: "java:java.lang.System.loadLibrary", Name: "System.loadLibrary", Lang: LangJava,
			Meta: map[string]any{"layer": "jni"},
		},

		// --- Core Integrity / Signature / Root / Crypto ---
		{
			ID: "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyAuthoritySig([B[B)Z", Name: "nativeVerifyAuthoritySig", Lang: LangJava,
			Meta: map[string]any{"layer": "bridge", "behavior": "crypto", "semantic_name": "授权签名原生验证"},
		},
		{
			ID: "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyReleaseSig([B[B)Z", Name: "nativeVerifyReleaseSig", Lang: LangJava,
			Meta: map[string]any{"layer": "bridge", "behavior": "crypto", "semantic_name": "release 签名原生验证"},
		},
		{
			ID: "Lcom/xt/launcher/account/NativeGuard;->nativeVerifyFileSha256(Ljava/lang/String;Ljava/lang/String;)Z", Name: "nativeVerifyFileSha256", Lang: LangJava,
			Meta: map[string]any{"layer": "bridge", "behavior": "crypto", "semantic_name": "文件 SHA-256 原生校验"},
		},
		{
			ID: "Lcom/jccnh/core/CardRecord;->decode([B)Lcom/jccnh/core/CardRecord;", Name: "CardRecord.decode", Lang: LangJava,
			Meta: map[string]any{"layer": "sink", "behavior": "crypto", "semantic_name": "HCR2 卡密记录解密与规范化校验"},
		},
		{
			ID: "Lx/ov0;->b(Landroid/content/Context;)Lx/sv0;", Name: "b", Lang: LangJava,
			Meta: map[string]any{"layer": "sink", "behavior": "device", "semantic_name": "Root 环境及 RT 驱动探测"},
		},
		{
			ID: "Lx/ib0;->B(Ljava/lang/String;Ljava/lang/String;)Lorg/json/JSONObject;", Name: "B", Lang: LangJava,
			Meta: map[string]any{"layer": "sink", "behavior": "crypto", "semantic_name": "verify 请求授权签名校验节点", "tags": []string{"protection-map", "integrity"}},
		},

		// --- Unrelated Business / UI / Compose / AndroidX Boilerplate (MUST NOT be highlighted!) ---
		{
			ID: "Lx/e;->h(Ljava/lang/Object;)Ljava/lang/Object;", Name: "h", Lang: LangJava,
			Meta: map[string]any{
				"layer":           "entry",
				"behavior":        "ui_render",
				"semantic_name":   "卡密输入框 onValueChange",
				"tags":            []string{"approved-dynamic-hook-candidate"},
				"static_evidence": []string{"reflection signature=edit(Ljava/lang/String;)V"},
			},
		},
		{
			ID: "Lx/x1;->a()Ljava/lang/Object;", Name: "a", Lang: LangJava,
			Meta: map[string]any{"layer": "app", "behavior": "ui_render", "semantic_name": "手动卡密提交回调", "tags": []string{"approved-dynamic-hook-candidate"}},
		},
		{
			ID: "Lx/o;->e(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", Name: "o.e", Lang: LangJava,
			Meta: map[string]any{"layer": "entry", "behavior": "ui_render", "semantic_name": "MainActivity Compose 内容分发"},
		},
		{
			ID: "Lx/u2;->d()Z", Name: "d", Lang: LangJava,
			Meta: map[string]any{
				"layer":         "app",
				"behavior":      "ui_render",
				"semantic_name": "进入按钮可用性门控",
				"summary":       "后续经审批可 Hook 观测返回值，但本轮未动态执行。",
				"tags":          []string{"approved-dynamic-hook-candidate"},
			},
		},
		{
			ID: "ui:com.xt.launcher.main_screen", Name: "登录成功主界面", Lang: LangJava,
			Meta: map[string]any{"layer": "entry", "behavior": "ui_render", "semantic_name": "登录态主界面 Sink"},
		},
		{
			ID: "ui:com.xt.launcher.login_error", Name: "卡密错误提示", Lang: LangJava,
			Meta: map[string]any{"layer": "entry", "behavior": "ui_render", "semantic_name": "登录错误文本 Sink"},
		},
		{
			ID: "manifest:androidx.profileinstaller.ProfileInstallReceiver", Name: "ProfileInstallReceiver",
			Meta: map[string]any{"layer": "business", "behavior": "ipc", "semantic_name": "AndroidX Profile 安装广播接收器"},
		},
		{
			ID: "manifest:androidx.startup.InitializationProvider", Name: "InitializationProvider",
			Meta: map[string]any{"layer": "business", "behavior": "ipc", "semantic_name": "AndroidX 启动初始化 Provider"},
		},
		{
			ID: "java:androidx.graphics.path.ConicConverter.internalConicToQuadratics", Name: "internalConicToQuadratics", Lang: LangJava, Pkg: "androidx.graphics.path",
			Meta: map[string]any{
				"layer":   "app",
				"summary": "DEX 中声明的 native 方法，推断经 JNI_OnLoad 中 RegisterNatives 动态注册",
				"tags":    []string{"java", "native_decl"},
			},
		},
		{
			ID: "jni:libandroidx.graphics.path.so!JNI_OnLoad", Name: "JNI_OnLoad", Lang: LangNative, Pkg: "libandroidx.graphics.path.so",
			Meta: map[string]any{
				"layer":   "bridge",
				"summary": "JNI_OnLoad 在 System.loadLibrary 时由 ART 调用，通常在此 RegisterNatives 动态注册本地方法、做反调试/完整性校验",
				"tags":    []string{"jni"},
			},
		},
		{
			ID: "java:androidx.graphics.path.PathIteratorPreApi34Impl.createInternalPathIterator", Name: "createInternalPathIterator", Lang: LangJava, Pkg: "androidx.graphics.path",
			Meta: map[string]any{"layer": "app", "tags": []string{"java", "native_decl"}},
		},
		{
			ID: "sink:XT_READY", Name: "XT_READY", Lang: LangJava,
			Meta: map[string]any{"layer": "app", "behavior": "process", "semantic_name": "主程序启动成功 Sink"},
		},
		{
			ID: "endpoint:https://www.xtpronew.com/verify", Name: "POST /verify",
			Meta: map[string]any{"layer": "sink", "behavior": "network", "semantic_name": "卡密验证服务端点"},
		},
		{
			ID: "Lx/ib0;->C(Ljava/lang/String;)Lx/y50;", Name: "C", Lang: LangJava,
			Meta: map[string]any{"layer": "app", "behavior": "network", "semantic_name": "卡密 verify 响应业务判定"},
		},
	}, nil)

	proj := ProjectTopicGraph(g, LensProtectionMap, nil)
	byID := make(map[string]TopicNode, len(proj.Nodes))
	coreByLane := make(map[string]int)
	dynCoreIDs := make(map[string]bool)
	for _, tn := range proj.Nodes {
		byID[tn.ID] = tn
		if tn.Highlight {
			coreByLane[tn.Swimlane]++
			if tn.Evidence.DynamicVerified {
				dynCoreIDs[tn.ID] = true
			}
		}
	}

	wantCore := map[string]struct {
		lane   string
		minRel float64
	}{
		"entry:com.xt.launcher":                                            {"entry", 0.75},
		"Lcom/xt/launcher/MainActivity;->onCreate(Landroid/os/Bundle;)V":   {"entry", 0.75},
		"Lcom/xt/launcher/MainActivity;->onResume()V":                      {"entry", 0.75},
		"Lcom/xt/launcher/App;->attachBaseContext(Landroid/content/Context;)V": {"entry", 0.75},
		"native:libxt_guard.so!__system_property_get":                      {"anti_debug", 0.80},
		"native:libxt_guard.so!getauxval":                                  {"anti_debug", 0.80},
		"native:libguard.so!check_ptrace_tracerpid":                        {"anti_debug", 0.80},
		"Ljava/lang/Process;->destroyForcibly()Ljava/lang/Process;":        {"anti_debug", 0.80},
		"jni:libxt_guard.so!RegisterNatives":                               {"anti_hook", 0.80},
		"native:libxt_guard.so!0xb0180":                                    {"anti_hook", 0.80},
		"native:libguard.so!scan_frida_maps":                               {"anti_hook", 0.80},
		"jni:libxt_guard.so!JNI_OnLoad":                                    {"packer_vm", 0.78},
		"Lcom/xt/launcher/account/NativeGuard;->b(Landroid/content/Context;)Z": {"packer_vm", 0.78},
		"Lcom/xt/launcher/account/NativeGuard;-><clinit>()V":               {"packer_vm", 0.78},
		"Lcom/xt/launcher/account/NativeGuard;->nativeExtractRtAsset(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;)Z": {"packer_vm", 0.78},
		"native:libxt_guard.so!dl_iterate_phdr":                            {"packer_vm", 0.78},
		"native:libguard.so!ollvm_cff_dispatcher":                          {"packer_vm", 0.78},
		"native:libxt_guard.so!0x9a934":                                    {"packer_vm", 0.78},
		"java:java.lang.System.loadLibrary":                                {"packer_vm", 0.78},
		"Lcom/xt/launcher/account/NativeGuard;->nativeVerifyAuthoritySig([B[B)Z": {"integrity_sink", 0.78},
		"Lcom/xt/launcher/account/NativeGuard;->nativeVerifyReleaseSig([B[B)Z":   {"integrity_sink", 0.78},
		"Lcom/xt/launcher/account/NativeGuard;->nativeVerifyFileSha256(Ljava/lang/String;Ljava/lang/String;)Z": {"integrity_sink", 0.78},
		"Lcom/jccnh/core/CardRecord;->decode([B)Lcom/jccnh/core/CardRecord;": {"integrity_sink", 0.78},
		"Lx/ov0;->b(Landroid/content/Context;)Lx/sv0;":                     {"integrity_sink", 0.78},
		"Lx/ib0;->B(Ljava/lang/String;Ljava/lang/String;)Lorg/json/JSONObject;": {"integrity_sink", 0.78},
	}
	for id, want := range wantCore {
		tn, ok := byID[id]
		if !ok {
			t.Fatalf("missing node %q in projection", id)
		}
		if tn.Swimlane != want.lane || !tn.Highlight || tn.Relevance < want.minRel {
			t.Errorf("core node %q: got lane=%q rel=%.2f hl=%v, want lane=%q rel>=%.2f hl=true",
				id, tn.Swimlane, tn.Relevance, tn.Highlight, want.lane, want.minRel)
		}
	}

	// All 5 swimlanes must have core highlighted nodes.
	for _, lane := range proj.Swimlanes {
		if coreByLane[lane] == 0 {
			t.Errorf("expected highlighted core nodes in swimlane %q, got 0", lane)
		}
	}

	// Unrelated UI / Compose / AndroidX / business nodes MUST NOT be highlighted.
	wantUnhighlighted := []string{
		"Lx/e;->h(Ljava/lang/Object;)Ljava/lang/Object;",
		"Lx/x1;->a()Ljava/lang/Object;",
		"Lx/o;->e(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;",
		"Lx/u2;->d()Z",
		"ui:com.xt.launcher.main_screen",
		"ui:com.xt.launcher.login_error",
		"manifest:androidx.profileinstaller.ProfileInstallReceiver",
		"manifest:androidx.startup.InitializationProvider",
		"java:androidx.graphics.path.ConicConverter.internalConicToQuadratics",
		"jni:libandroidx.graphics.path.so!JNI_OnLoad",
		"java:androidx.graphics.path.PathIteratorPreApi34Impl.createInternalPathIterator",
		"sink:XT_READY",
		"endpoint:https://www.xtpronew.com/verify",
		"Lx/ib0;->C(Ljava/lang/String;)Lx/y50;",
	}
	for _, id := range wantUnhighlighted {
		tn, ok := byID[id]
		if !ok {
			t.Fatalf("missing boilerplate node %q in projection", id)
		}
		if tn.Highlight || tn.Relevance > 0.35 {
			t.Errorf("boilerplate node %q should NOT be highlighted (got lane=%q rel=%.2f hl=%v)",
				id, tn.Swimlane, tn.Relevance, tn.Highlight)
		}
		if tn.Swimlane == "anti_hook" {
			t.Errorf("boilerplate node %q must not pollute anti_hook swimlane", id)
		}
	}

	// Dynamic-hit + core intersection must retain all 5 dynamically hit protection nodes.
	for _, id := range []string{
		"Lcom/xt/launcher/MainActivity;->onCreate(Landroid/os/Bundle;)V",
		"Lcom/xt/launcher/MainActivity;->onResume()V",
		"Lcom/xt/launcher/account/NativeGuard;->b(Landroid/content/Context;)Z",
		"native:libxt_guard.so!__system_property_get",
		"native:libxt_guard.so!getauxval",
	} {
		if !dynCoreIDs[id] {
			t.Errorf("expected dynamically hit protection node %q in dynamic+core set", id)
		}
	}
}
