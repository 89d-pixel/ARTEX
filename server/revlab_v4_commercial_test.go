package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabV4SearchNodeGetAndAITruthfulness(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	s := rs.s
	tgt := revlabCGUpload(t, rs, "app.exe", revlabTestELF(t))

	// 1. Upsert AI-only node AND an AI node attempting to forge tool_observed via
	//    string evidence_ref (P1-10: AI tool must NOT forge StaticFact!),
	//    plus custom layer (raw_layer) and custom slug edge kind.
	out, failed := revlabCallToolWithCtx(t, context.Background(), s, "revlab_callgraph_upsert", map[string]any{
		"target_id": tgt.ID,
		"nodes": []map[string]any{
			{
				"id":            "pe:app.exe!sub_140001000",
				"symbol":        "sub_140001000",
				"semantic_name": "AI猜测校验函数",
				"address":       "0x140001000",
				"language":      "pe_native",
				"layer":         "custom_auth_gate",
			},
			{
				"id":              "pe:app.exe!sub_140001500",
				"symbol":          "sub_140001500",
				"semantic_name":   "AI伪造evidence_ref",
				"address":         "0x140001500",
				"language":        "pe_native",
				"layer":           "native",
				"provenance_kind": "tool_observed",
				"evidence_ref":    "neverd:app.exe!0x140001500",
			},
			{
				"id":       "native:libc.so!memcpy",
				"symbol":   "memcpy",
				"pkg":      "libc.so",
				"language": "native",
				"layer":    "native",
			},
			{
				"id":       "native:libc.so!__memcpy_internal",
				"symbol":   "__memcpy_internal",
				"pkg":      "libc.so",
				"language": "native",
				"layer":    "native",
			},
		},
		"edges": []map[string]any{
			{"source": "pe:app.exe!sub_140001000", "target": "pe:app.exe!sub_140002000", "kind": "vtable_dispatch"},
		},
	})
	if failed {
		t.Fatalf("revlab_callgraph_upsert failed: %s", out)
	}
	// Server-issued tool_provenance via trusted deterministic HTTP ingest grants StaticFact.
	upCode, upBody := rs.do(t, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/upsert", map[string]any{
		"nodes": []map[string]any{
			{
				"id":              "pe:app.exe!sub_140002000",
				"symbol":          "sub_140002000",
				"semantic_name":   "真实反编译函数",
				"address":         "0x140002000",
				"language":        "pe_native",
				"layer":           "native",
				"provenance_kind": "tool_observed",
				"evidence_ref":    "neverd:app.exe!0x140002000",
			},
		},
		"edges": []map[string]any{
			{"source": "pe:app.exe!sub_140002000", "target": "native:libc.so!memcpy", "kind": "static", "provenance_kind": "tool_observed", "evidence_ref": "ida:xref"},
			{"source": "native:libc.so!memcpy", "target": "native:libc.so!__memcpy_internal", "kind": "static", "provenance_kind": "tool_observed", "evidence_ref": "ida:xref"},
		},
	})
	if upCode != http.StatusOK {
		t.Fatalf("POST /callgraph/upsert = %d: %s", upCode, upBody)
	}

	// Verify /topic surfaces AI-only node as Inferred=true, StaticFact=false, and tool_observed as StaticFact=true.
	code, body := rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=feature-trace", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /topic = %d: %s", code, body)
	}
	var topicResp revlabTopicProjectionResponse
	if err := json.Unmarshal(body, &topicResp); err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]callgraph.TopicNode, len(topicResp.Nodes))
	for _, n := range topicResp.Nodes {
		byID[n.ID] = n
	}
	aiNode := byID["pe:app.exe!sub_140001000"]
	if aiNode.Evidence.StaticFact || !aiNode.Evidence.Inferred {
		t.Fatalf("AI-inferred upserted node must have StaticFact=false, Inferred=true; got %+v", aiNode.Evidence)
	}
	if revlabMetaString(aiNode.Meta, "raw_layer") != "custom_auth_gate" {
		t.Fatalf("expected custom raw_layer preserved, got %+v", aiNode.Meta)
	}
	aiForgedNode := byID["pe:app.exe!sub_140001500"]
	if aiForgedNode.Evidence.StaticFact || !aiForgedNode.Evidence.Inferred {
		t.Fatalf("P1-10: AI tool node with forged evidence_ref/tool_observed must stay StaticFact=false, Inferred=true; got %+v", aiForgedNode.Evidence)
	}
	toolNode := byID["pe:app.exe!sub_140002000"]
	if !toolNode.Evidence.StaticFact || toolNode.Evidence.Inferred {
		t.Fatalf("server tool_provenance node must have StaticFact=true, Inferred=false; got %+v", toolNode.Evidence)
	}

	// Verify ?hide_noise=true folds deep internal libc node while keeping boundary call.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"/topic?lens=feature-trace&hide_noise=true", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /topic?hide_noise=true = %d: %s", code, body)
	}
	if strings.Contains(string(body), "__memcpy_internal") || !strings.Contains(string(body), "native:libc.so!memcpy") {
		t.Fatalf("hide_noise=true should keep boundary memcpy and drop __memcpy_internal: %s", body)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/callgraph/"+tgt.ID+"?hide_noise=true", nil)
	if code != http.StatusOK || strings.Contains(string(body), "__memcpy_internal") {
		t.Fatalf("GET /callgraph?hide_noise=true failed to prune deep noise: %d %s", code, body)
	}

	// 2. Test revlab_callgraph_search
	searchOut, failed := revlabCallToolWithCtx(t, context.Background(), s, "revlab_callgraph_search", map[string]any{
		"target_id": tgt.ID,
		"addr":      "140002000",
		"origin":    "app_code",
		"lang":      "pe_native",
	})
	if failed {
		t.Fatalf("revlab_callgraph_search failed: %s", searchOut)
	}
	var searchResp struct {
		TotalMatches int `json:"total_matches"`
		Nodes        []struct {
			NodeID       string `json:"node_id"`
			Name         string `json:"name"`
			SemanticName string `json:"semantic_name"`
			Addr         string `json:"addr"`
			Layer        string `json:"layer"`
			Origin       string `json:"origin"`
			Lang         string `json:"lang"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(searchOut), &searchResp); err != nil {
		t.Fatal(err)
	}
	if searchResp.TotalMatches != 1 || len(searchResp.Nodes) != 1 || searchResp.Nodes[0].NodeID != "pe:app.exe!sub_140002000" || searchResp.Nodes[0].Origin != "app_code" {
		t.Fatalf("unexpected revlab_callgraph_search result: %s", searchOut)
	}

	// 3. Test revlab_node_get (full node + 1-hop callers/callees + evidence)
	getOut, failed := revlabCallToolWithCtx(t, context.Background(), s, "revlab_node_get", map[string]any{
		"target_id": tgt.ID,
		"node_id":   "pe:app.exe!sub_140002000",
	})
	if failed {
		t.Fatalf("revlab_node_get failed: %s", getOut)
	}
	var getResp struct {
		NodeID  string `json:"node_id"`
		Callers []struct {
			NodeID   string `json:"node_id"`
			EdgeKind string `json:"edge_kind"`
		} `json:"callers"`
		Callees []struct {
			NodeID string `json:"node_id"`
		} `json:"callees"`
		Evidence struct {
			Flags callgraph.EvidenceFlags `json:"flags"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal([]byte(getOut), &getResp); err != nil {
		t.Fatal(err)
	}
	if getResp.NodeID != "pe:app.exe!sub_140002000" || len(getResp.Callers) != 1 || getResp.Callers[0].EdgeKind != "vtable_dispatch" || len(getResp.Callees) != 1 || !getResp.Evidence.Flags.StaticFact {
		t.Fatalf("unexpected revlab_node_get output: %s", getOut)
	}

	// 4. Test revlab_struct_upsert normalizes alias types (u32 -> uint32, cstr -> cstring)
	stOut, failed := revlabCallToolWithCtx(t, context.Background(), s, "revlab_struct_upsert", map[string]any{
		"target_id": tgt.ID,
		"name":      "WireHdr",
		"fields": []map[string]any{
			{"offset": 0, "name": "magic", "type": "u32", "endian": "big"},
			{"offset": 4, "name": "tag", "type": "cstr", "size": 4},
		},
		"sample_hex": "DEADBEEF 4F4B0000",
	})
	if failed {
		t.Fatalf("revlab_struct_upsert failed: %s", stOut)
	}
	if !strings.Contains(stOut, `"type":"uint32"`) || !strings.Contains(stOut, `"type":"cstring"`) {
		t.Fatalf("expected normalized canonical field types uint32/cstring, got: %s", stOut)
	}
}

func TestRevlabV4ReportsDetectedTechniquesZeroRowOmissionPlaybooksAndMultiPlatform(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	ctx := context.Background()
	st := rs.s.revlabSvc().store

	// Seed a Windows PE utility target (NON-game, 0 ServerRPCs) with VMProtect + OLLVM-CFF indicators.
	const tid = "tgt-pe-v4"
	if err := st.UpsertTarget(ctx, revlabstore.TargetRecord{
		ID:              tid,
		Kind:            revlab.TargetKind("pe"),
		Platform:        revlab.PlatformWindows,
		SHA256:          "sha256-pe-v4",
		Label:           "CorpTool.exe",
		IsPacked:        true,
		IsObfuscated:    true,
		ObfuscationTags: []string{"obf:ollvm_cff"},
		Meta: map[string]any{
			"arch":              "amd64",
			"static_indicators": []string{"packer:vmprotect"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	g := callgraph.New(tid)
	g.Merge([]callgraph.Node{
		{ID: "pe:CorpTool.exe!WinMain", Name: "WinMain", Lang: callgraph.LangPENative, Meta: map[string]any{"layer": "entry", "is_entry": true}},
		{ID: "swift:Helper.parse", Name: "Helper.parse", Lang: callgraph.LangSwift, Meta: map[string]any{"layer": "app"}},
	}, nil)
	if err := st.SaveCallGraph(ctx, tid, g); err != nil {
		t.Fatal(err)
	}

	// 1. All 4 report audiences include DetectedTechniques (from ProjectTopicGraphWithOptions),
	//    and executive report omits 0-count rows like ServerRPC Endpoints Requiring Audit | 0!
	for _, aud := range []string{"rd", "security", "executive", "ci"} {
		code, body := rs.do(t, http.MethodGet, "/api/revlab/targets/"+tid+"/export-report?audience="+aud+"&raw=1", nil)
		if code != http.StatusOK {
			t.Fatalf("export-report(%s) = %d: %s", aud, code, body)
		}
		text := string(body)
		if !strings.Contains(text, "packer:vmprotect") || !strings.Contains(text, "obf:ollvm_cff") {
			t.Fatalf("report audience=%s missing DetectedTechniques (packer:vmprotect / obf:ollvm_cff):\n%s", aud, text)
		}
		if aud == "executive" && strings.Contains(text, "ServerRPC Endpoints Requiring Audit") {
			t.Fatalf("executive report must omit 0-count ServerRPC row on non-game PE binary:\n%s", text)
		}
		if aud == "ci" && !strings.Contains(text, "REVLAB-007") {
			t.Fatalf("CI SARIF report missing REVLAB-007 for detected techniques:\n%s", text)
		}
	}

	// 2. Playbooks filtered & adapted for Windows PE target (no game-skill-audit, no jadx/adb).
	code, body := rs.do(t, http.MethodGet, "/api/revlab/playbooks?target_id="+tid, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /playbooks?target_id = %d: %s", code, body)
	}
	if strings.Contains(string(body), "game-skill-audit") {
		t.Fatalf("non-game PE target should not list game-skill-audit playbook: %s", body)
	}
	if strings.Contains(string(body), `"jadx"`) || strings.Contains(string(body), `"adb"`) {
		t.Fatalf("Windows PE playbooks must not require jadx/adb: %s", body)
	}
	if !strings.Contains(string(body), `"x64dbg"`) || !strings.Contains(string(body), `"neverd"`) {
		t.Fatalf("Windows PE playbooks should include x64dbg/neverd: %s", body)
	}

	// 3. Code file preserves actual node.Lang (swift) & classifies driver/firmware/plist/source extensions.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tid+"/code/file?kind=symbol&node_id=swift:Helper.parse", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"language":"swift"`) {
		t.Fatalf("code/file must preserve swift language: %d %s", code, body)
	}
	if got := classifyCodeFileCategory("drivers/net.sys"); got != "driver" {
		t.Fatalf("classifyCodeFileCategory(.sys) = %q, want driver", got)
	}
	if got := classifyCodeFileCategory("flash/boot.fw"); got != "firmware" {
		t.Fatalf("classifyCodeFileCategory(.fw) = %q, want firmware", got)
	}
	if got := classifyCodeFileCategory("Payload/App.app/Settings.plist"); got != "config" {
		t.Fatalf("classifyCodeFileCategory(.plist) = %q, want config", got)
	}
	if got := classifyCodeFileCategory("src/auth.rs"); got != "source" {
		t.Fatalf("classifyCodeFileCategory(.rs) = %q, want source", got)
	}

	// 4. Research custom slug kind accepted, invalid kind rejected.
	out, failed := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_research_append", map[string]any{
		"target_id": tid,
		"kind":      "crypto_key",
		"title":     "Recovered AES key schedule",
	})
	if failed || !strings.Contains(out, `"kind":"crypto_key"`) {
		t.Fatalf("expected custom research kind crypto_key accepted, got failed=%v out=%s", failed, out)
	}
	if _, failedBad := revlabCallToolWithCtx(t, ctx, rs.s, "revlab_research_append", map[string]any{
		"target_id": tid,
		"kind":      "Invalid Kind!",
		"title":     "Bad",
	}); !failedBad {
		t.Fatalf("expected invalid research kind rejected")
	}

	// 5. Verification default emulation arch inferred from target.Meta["arch"] / PE kind.
	peTarget, _, _ := st.GetTargetByID(ctx, tid)
	if arch := revlabInferDefaultEmulationArch(peTarget); arch != "x86_64" {
		t.Fatalf("revlabInferDefaultEmulationArch(PE/amd64) = %q, want x86_64", arch)
	}

	// 6. revlabBuildLaunchSpec generates PE-aware default goal (not hardcoded JNI/native).
	spec := revlabBuildLaunchSpec(peTarget, "", "", "", "revlab/CorpTool.exe", "", "", "")
	if strings.Contains(spec.Goal, "JNI/native") || !strings.Contains(spec.Goal, "Windows PE") {
		t.Fatalf("PE launch spec goal should be PE-aware without JNI/native: %q", spec.Goal)
	}
}
