package server

// Native ARTEX agent tools over the RevLab call graph. They call the same core
// functions as the HTTP API (revlab_callgraph.go) directly on the server's
// store, so task agents need no API token or MCP hop to read/write the graph.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	actool "github.com/Autumn-27/norma/tool"
)

// revlabAgentToolKeys are the tool keys appended to platformToolKeys.
var revlabAgentToolKeys = []string{
	"revlab_callgraph_analyze_static",
	"revlab_callgraph_summary",
	"revlab_callgraph_search",
	"revlab_node_get",
	"revlab_callgraph_upsert",
	"revlab_callgraph_paths",
	"revlab_research_append",
	"revlab_symbols_query",
	"revlab_struct_upsert",
	"revlab_structs_query",
}

func (s *Server) revlabAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolRevlabCallGraphAnalyzeStatic(),
		s.toolRevlabCallGraphSummary(),
		s.toolRevlabCallGraphSearch(),
		s.toolRevlabNodeGet(),
		s.toolRevlabCallGraphUpsert(),
		s.toolRevlabCallGraphPaths(),
		s.toolRevlabResearchAppend(),
		s.toolRevlabSymbolsQuery(),
		s.toolRevlabStructUpsert(),
		s.toolRevlabStructsQuery(),
	}
}

func revlabToolErr(err error) (actool.Result, error) {
	var apiErr *revlabAPIError
	if errors.As(err, &apiErr) {
		return actool.Errorf(apiErr.msg), nil
	}
	return actool.Errorf("revlab call graph: " + err.Error()), nil
}

func revlabIntParam(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

var revlabToolTargetParam = strParam("RevLab target id, e.g. tgt-3f2a9c01d4e5-ab12cd34 (from the RevLab sample list / upload response)")

func (s *Server) toolRevlabCallGraphAnalyzeStatic() actool.CoreTool {
	return wrTool("revlab_callgraph_analyze_static",
		"Run the built-in pure-Go static skeleton extractor on an uploaded/pulled RevLab sample (APK/DEX/ELF .so/Mach-O/PE) and persist the call graph.\n"+
			"Merges into the existing graph: semantic names, summaries and Frida/trace hit counts already written are kept.\n"+
			"Returns node/edge counts, detected native modules (.so), behavior-sink category counts and the initial feature flows. "+
			"Run this first, then refine nodes with revlab_callgraph_upsert and plan with revlab_callgraph_paths.",
		objSchema(map[string]any{
			"target_id": revlabToolTargetParam,
			"task_id":   revlabIntParam("optional task id the sample is bound to (only needed when the server runs without a database)"),
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string          `json:"target_id"`
				TaskID   revlabFlexInt64 `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			taskID, _ := revlabResolveTaskContext(ctx, int64(a.TaskID), nil)
			out, err := s.revlabAnalyzeStatic(ctx, strings.TrimSpace(a.TargetID), false, taskID)
			if err != nil {
				return revlabToolErr(err)
			}
			return jsonResult(revlabStaticSummary(out))
		})
}

func (s *Server) toolRevlabCallGraphSummary() actool.CoreTool {
	return roTool("revlab_callgraph_summary",
		"Read a compact summary of an existing RevLab call graph (node/edge/sink/flow counts, entry points, modules, indicators, and data-driven detected_techniques protection posture) without dumping every node or re-parsing the binary.\n"+
			"Call this first before revlab_callgraph_analyze_static; only run analyze_static if already_analyzed is false or total_nodes is 0. Use revlab_callgraph_search and revlab_node_get to inspect specific nodes.",
		objSchema(map[string]any{
			"target_id":           revlabToolTargetParam,
			"task_id":             revlabIntParam("optional ARTEX task id to scope the summary to one task's attributed subgraph"),
			"intent_id":           revlabIntParam("optional ARTEX intent id to scope the summary"),
			"protection_category": strParam("optional comma-separated protection techniques or categories to filter by (e.g. anti_debug,anti_hook,obf:ollvm_cff,packer:vmprotect)"),
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID           string          `json:"target_id"`
				TaskID             revlabFlexInt64 `json:"task_id"`
				IntentID           revlabFlexInt64 `json:"intent_id"`
				ProtectionCategory string          `json:"protection_category"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			targetID := strings.TrimSpace(a.TargetID)
			target, err := s.revlabFindTarget(ctx, targetID, int64(a.TaskID))
			if err != nil {
				return revlabToolErr(err)
			}
			fullGraph, err := s.revlabLoadCallGraph(ctx, target.ID)
			if err != nil {
				return revlabToolErr(err)
			}
			flows, err := s.revlabLoadFlows(ctx, target.ID)
			if err != nil {
				return revlabToolErr(err)
			}
			sf := callgraph.SubgraphFilter{
				TaskID:   max(int64(a.TaskID), 0),
				IntentID: max(int64(a.IntentID), 0),
			}
			if raw := strings.TrimSpace(a.ProtectionCategory); raw != "" {
				for _, part := range strings.Split(raw, ",") {
					if c := strings.ToLower(strings.TrimSpace(part)); c != "" {
						sf.ProtectionCategories = append(sf.ProtectionCategories, c)
					}
				}
			}

			taskScopedGraph := fullGraph
			var taskScope *callgraph.SubgraphMeta
			if sf.TaskID > 0 || sf.IntentID > 0 {
				sub, meta := fullGraph.FilterSubgraph(callgraph.SubgraphFilter{
					TaskID:   sf.TaskID,
					IntentID: sf.IntentID,
				})
				taskScopedGraph = sub
				taskScope = &meta
			}
			viewGraph := taskScopedGraph
			if len(sf.ProtectionCategories) > 0 {
				protSub, protMeta := taskScopedGraph.FilterSubgraph(callgraph.SubgraphFilter{
					ProtectionCategories: sf.ProtectionCategories,
				})
				viewGraph = protSub
				combined := callgraph.SubgraphMeta{
					TaskID:               sf.TaskID,
					IntentID:             sf.IntentID,
					ProtectionCategories: protMeta.ProtectionCategories,
					MatchedNodes:         protSub.NodeCount(),
					MatchedEdges:         protSub.EdgeCount(),
					TotalTargetNodes:     fullGraph.NodeCount(),
					TotalTargetEdges:     fullGraph.EdgeCount(),
					UnattributedLegacy:   false,
				}
				taskScope = &combined
			}
			if sf.TaskID > 0 || sf.IntentID > 0 || len(sf.ProtectionCategories) > 0 {
				flows = callgraph.FilterFlowsForSubgraph(flows, sf, viewGraph)
			}
			view := revlabBuildCallGraphView(viewGraph, flows, revlabGraphFilter{})
			view.TargetLabel = target.Label
			view.Modules = revlabNormalizeStringList(target.Meta["static_modules"])
			view.Indicators = revlabNormalizeStringList(target.Meta["static_indicators"])

			syms, _ := s.revlabSvc().store.ListSymbolMappings(ctx, target.ID)
			reviewed := make(map[string]bool, len(syms))
			for _, sym := range syms {
				if sym.Reviewed {
					reviewed[sym.SymbolID] = true
				}
			}
			opts := revlabTargetTopicOptions(target, true, reviewed)
			if (sf.TaskID > 0 || sf.IntentID > 0) && taskScopedGraph.NodeCount() == 0 {
				opts.TargetIsPacked = false
				opts.TargetIsObfuscated = false
				opts.ObfuscationTags = nil
				opts.StaticIndicators = nil
			}
			proj := callgraph.ProjectTopicGraphWithOptions(taskScopedGraph, callgraph.LensProtectionMap, opts)

			staticCached := revlabIsStaticAnalysisCached(&target, fullGraph)
			hasGraph := fullGraph.NodeCount() > 0
			summary := revlabStaticSummary(&revlabStaticOutcome{
				View:            view,
				AlreadyAnalyzed: staticCached,
				Cached:          staticCached,
			})
			summary["static_cached"] = staticCached
			summary["has_graph"] = hasGraph
			summary["protection_summary"] = proj.ProtectionSummary
			if taskScope != nil {
				summary["task_scope"] = taskScope
			}
			return jsonResult(summary)
		})
}

// revlabStaticSummary keeps the tool result small: the agent gets counts and
// flow headlines, not 5000 nodes.
func revlabStaticSummary(out *revlabStaticOutcome) map[string]any {
	sinkCategories := map[string]int{}
	for _, n := range out.View.Nodes {
		if b, _ := n["behavior"].(string); b != "" {
			sinkCategories[b]++
		}
	}
	flows := make([]map[string]any, 0, len(out.View.Flows))
	for _, f := range out.View.Flows {
		flows = append(flows, map[string]any{
			"id": f.ID, "title": f.Title, "category": f.Category,
			"entry_node_id": f.EntryNodeID, "sink_node_ids": f.SinkNodeIDs, "nodes": len(f.NodeIDs),
		})
	}
	entries := make([]string, 0)
	for _, n := range out.View.Nodes {
		if n["is_entry"] == true {
			if id, _ := n["id"].(string); id != "" {
				entries = append(entries, id)
			}
		}
	}
	sort.Strings(entries)
	if len(entries) > 30 {
		entries = entries[:30]
	}
	return map[string]any{
		"target_id":        out.View.TargetID,
		"target_label":     out.View.TargetLabel,
		"already_analyzed": out.AlreadyAnalyzed,
		"cached":           out.Cached,
		"nodes_added":      out.NodesAdded,
		"edges_added":      out.EdgesAdded,
		"stats":            out.View.Stats,
		"modules":          out.View.Modules,
		"indicators":       out.View.Indicators,
		"sink_categories":  sinkCategories,
		"entry_nodes":      entries,
		"flows":            flows,
		"next_step_advice": "Use revlab_callgraph_search / revlab_node_get to inspect existing symbols and revlab_callgraph_paths (mode sinks) to trace entry-to-sink chains; decompile hot nodes and write verified findings back with revlab_callgraph_upsert, and persist discovered protocol/struct layouts via revlab_struct_upsert.",
	}
}

func (s *Server) toolRevlabCallGraphSearch() actool.CoreTool {
	return roTool("revlab_callgraph_search",
		"Search nodes in a RevLab call graph by keyword, address, layer, origin (app_code | third_party_sdk | system_lib | compiler_stub), or language.\n"+
			"Returns canonical node_id, name, semantic_name, addr, layer, origin, and lang so you can inspect existing nodes via revlab_node_get or upsert without guessing IDs.",
		objSchema(map[string]any{
			"target_id": revlabToolTargetParam,
			"keyword":   strParam("optional case-insensitive keyword matching node id, symbol name, semantic_name, package, address, summary, or tags"),
			"query":     strParam("alias for keyword"),
			"addr":      strParam("optional address or hex RVA substring filter, e.g. 0x140001000 or 0x1a2b0"),
			"layer":     strParam("optional layer filter: entry | app | bridge | native | sink"),
			"origin":    strParam("optional origin filter: app_code | third_party_sdk | system_lib | compiler_stub"),
			"lang":      strParam("optional language filter: native | pe_native | objc | swift | java | kotlin | csharp | dart | js"),
			"limit":     revlabIntParam("max results to return (default 50, max 200)"),
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string `json:"target_id"`
				Keyword  string `json:"keyword"`
				Query    string `json:"query"`
				Addr     string `json:"addr"`
				Layer    string `json:"layer"`
				Origin   string `json:"origin"`
				Lang     string `json:"lang"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			targetID := strings.TrimSpace(a.TargetID)
			if _, err := s.revlabFindTarget(ctx, targetID, 0); err != nil {
				return revlabToolErr(err)
			}
			g, err := s.revlabLoadCallGraph(ctx, targetID)
			if err != nil {
				return revlabToolErr(err)
			}

			kw := strings.ToLower(strings.TrimSpace(firstNonEmpty(a.Keyword, a.Query)))
			addrQ := strings.ToLower(strings.TrimSpace(a.Addr))
			addrQNoPrefix := strings.TrimPrefix(addrQ, "0x")
			layerQ := strings.ToLower(strings.TrimSpace(a.Layer))
			if normLayer, _ := revlabNormalizeLayer(layerQ); normLayer != "" {
				layerQ = normLayer
			}
			originQ := strings.ToLower(strings.TrimSpace(a.Origin))
			langQ := strings.ToLower(strings.TrimSpace(a.Lang))
			limit := revlabClampInt(a.Limit, 50, 200)

			type searchItem struct {
				NodeID       string `json:"node_id"`
				Name         string `json:"name"`
				SemanticName string `json:"semantic_name,omitempty"`
				Addr         string `json:"addr,omitempty"`
				Layer        string `json:"layer"`
				Origin       string `json:"origin"`
				Lang         string `json:"lang,omitempty"`
				Pkg          string `json:"pkg,omitempty"`
				HitCount     int64  `json:"hit_count,omitempty"`
			}

			allNodes := g.Nodes()
			matches := make([]searchItem, 0, min(len(allNodes), limit))
			totalMatches := 0
			for _, n := range allNodes {
				layer, _ := revlabNodeLayerBehavior(n)
				origin := callgraph.ClassifyNodeOrigin(&n)
				if layerQ != "" && layer != layerQ && !strings.EqualFold(revlabMetaString(n.Meta, "raw_layer"), a.Layer) {
					continue
				}
				if originQ != "" && origin != originQ {
					continue
				}
				if langQ != "" && !strings.EqualFold(string(n.Lang), langQ) {
					continue
				}
				if addrQ != "" {
					nodeAddr := strings.ToLower(strings.TrimSpace(n.Addr))
					nodeIDLow := strings.ToLower(n.ID)
					if !strings.Contains(nodeAddr, addrQ) &&
						!(addrQNoPrefix != "" && (strings.Contains(strings.TrimPrefix(nodeAddr, "0x"), addrQNoPrefix) || strings.Contains(nodeIDLow, addrQNoPrefix))) {
						continue
					}
				}
				if kw != "" {
					matched := revlabNodeMatches(n, kw) || strings.Contains(strings.ToLower(n.Addr), kw)
					if !matched {
						for _, tag := range revlabNormalizeStringList(n.Meta["tags"]) {
							if strings.Contains(strings.ToLower(tag), kw) {
								matched = true
								break
							}
						}
					}
					if !matched {
						continue
					}
				}
				totalMatches++
				if len(matches) < limit {
					matches = append(matches, searchItem{
						NodeID:       n.ID,
						Name:         n.Name,
						SemanticName: revlabMetaString(n.Meta, "semantic_name"),
						Addr:         n.Addr,
						Layer:        layer,
						Origin:       origin,
						Lang:         string(n.Lang),
						Pkg:          n.Pkg,
						HitCount:     n.HitCount,
					})
				}
			}

			return jsonResult(map[string]any{
				"target_id":     targetID,
				"total_matches": totalMatches,
				"returned":      len(matches),
				"truncated":     totalMatches > len(matches),
				"nodes":         matches,
			})
		})
}

func (s *Server) toolRevlabNodeGet() actool.CoreTool {
	return roTool("revlab_node_get",
		"Get full details for a single call graph node (metadata, pseudocode, provenance/evidence flags, static/dynamic evidence) along with its 1-hop callers and callees.\n"+
			"Use after revlab_callgraph_search or revlab_callgraph_paths to inspect a node before decompiling or upserting.",
		objSchema(map[string]any{
			"target_id": revlabToolTargetParam,
			"node_id":   strParam("canonical node id, e.g. pe:app.exe!sub_140001000, macho:App!-[Auth verify], or elf:libcore.so!verify"),
		}, "target_id", "node_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string `json:"target_id"`
				NodeID   string `json:"node_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			targetID := strings.TrimSpace(a.TargetID)
			nodeID := callgraph.NormalizeNodeID(strings.TrimSpace(a.NodeID))
			if nodeID == "" {
				return actool.Errorf("node_id is required"), nil
			}
			target, err := s.revlabFindTarget(ctx, targetID, 0)
			if err != nil {
				return revlabToolErr(err)
			}
			g, err := s.revlabLoadCallGraph(ctx, target.ID)
			if err != nil {
				return revlabToolErr(err)
			}
			n, ok := g.Node(nodeID)
			if !ok {
				return actool.Errorf(fmt.Sprintf("node %q not found in call graph of %s", nodeID, target.ID)), nil
			}

			syms, _ := s.revlabSvc().store.ListSymbolMappings(ctx, target.ID)
			reviewed := make(map[string]bool, len(syms))
			for _, sym := range syms {
				if sym.Reviewed {
					reviewed[sym.SymbolID] = true
				}
			}
			sub1 := g.SubgraphAround(n.ID, 1)
			proj := callgraph.ProjectTopicGraphWithOptions(sub1, callgraph.LensFeatureTrace, revlabTargetTopicOptions(target, true, reviewed))
			var evFlags callgraph.EvidenceFlags
			for _, tn := range proj.Nodes {
				if tn.ID == n.ID {
					evFlags = tn.Evidence
					break
				}
			}

			type hopRef struct {
				NodeID       string `json:"node_id"`
				Name         string `json:"name"`
				SemanticName string `json:"semantic_name,omitempty"`
				Addr         string `json:"addr,omitempty"`
				Layer        string `json:"layer"`
				Origin       string `json:"origin"`
				EdgeKind     string `json:"edge_kind"`
				HitCount     int64  `json:"hit_count,omitempty"`
				SampleArgs   string `json:"sample_args,omitempty"`
			}
			callers := make([]hopRef, 0)
			callees := make([]hopRef, 0)
			for _, e := range sub1.Edges() {
				if e.DstID == n.ID {
					if src, ok := sub1.Node(e.SrcID); ok {
						sl, _ := revlabNodeLayerBehavior(src)
						callers = append(callers, hopRef{
							NodeID:       src.ID,
							Name:         src.Name,
							SemanticName: revlabMetaString(src.Meta, "semantic_name"),
							Addr:         src.Addr,
							Layer:        sl,
							Origin:       callgraph.ClassifyNodeOrigin(&src),
							EdgeKind:     string(e.Kind),
							HitCount:     e.HitCount,
							SampleArgs:   e.SampleArgs,
						})
					}
				}
				if e.SrcID == n.ID {
					if dst, ok := sub1.Node(e.DstID); ok {
						dl, _ := revlabNodeLayerBehavior(dst)
						callees = append(callees, hopRef{
							NodeID:       dst.ID,
							Name:         dst.Name,
							SemanticName: revlabMetaString(dst.Meta, "semantic_name"),
							Addr:         dst.Addr,
							Layer:        dl,
							Origin:       callgraph.ClassifyNodeOrigin(&dst),
							EdgeKind:     string(e.Kind),
							HitCount:     e.HitCount,
							SampleArgs:   e.SampleArgs,
						})
					}
				}
			}

			layer, behavior := revlabNodeLayerBehavior(n)
			nodeOut := revlabNodeJSON(n)
			nodeOut["node_id"] = n.ID
			nodeOut["name"] = n.Name
			nodeOut["addr"] = n.Addr
			nodeOut["lang"] = string(n.Lang)
			nodeOut["layer"] = layer
			if behavior != "" {
				nodeOut["behavior"] = behavior
			}
			nodeOut["origin"] = callgraph.ClassifyNodeOrigin(&n)

			return jsonResult(map[string]any{
				"target_id": target.ID,
				"node_id":   n.ID,
				"node":      nodeOut,
				"evidence": map[string]any{
					"flags":           evFlags,
					"provenance_kind": revlabMetaString(n.Meta, "provenance_kind"),
					"evidence_ref":    revlabMetaString(n.Meta, "evidence_ref"),
					"source":          revlabMetaString(n.Meta, "source"),
					"static_evidence": revlabNormalizeStringList(n.Meta["static_evidence"]),
					"trace_samples":   n.Meta["trace_samples"],
					"evidence_links":  n.Meta["evidence_links"],
				},
				"callers": callers,
				"callees": callees,
			})
		})
}

func (s *Server) toolRevlabCallGraphUpsert() actool.CoreTool {
	nodeItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":              strParam("stable node id (required), e.g. pe:app.exe!sub_140001000, macho:App!-[Auth verify], or elf:libcore.so!verify"),
			"symbol":          strParam("raw symbol / method name"),
			"label":           strParam("display label"),
			"semantic_name":   strParam("concise semantic name, e.g. 凭据校验 / verifyLicense"),
			"summary":         strParam("what the function does"),
			"layer":           strParam("entry | app | bridge | native | sink (custom labels are normalized while preserving raw_layer)"),
			"behavior":        strParam("behavior sink category, e.g. crypto, network, storage, process, memory, hook, ipc, device, kernel_driver"),
			"process_zone":    strParam("process/zone, e.g. main, kernel, worker, isolated"),
			"language":        strParam("java | kotlin | native | objc | swift | dart | csharp | js | pe_native"),
			"package_name":    strParam("package / namespace"),
			"class_name":      strParam("class name"),
			"module_name":     strParam("binary module, e.g. app.exe, libcore.so, or App"),
			"address":         strParam("address or RVA, e.g. 0x140001000 or 0x1a2b0"),
			"origin":          strParam("optional origin: app_code | third_party_sdk | system_lib | compiler_stub"),
			"provenance_kind": strParam("tool_observed | ai_inferred | human_reviewed (defaults to ai_inferred when no deterministic evidence_ref/tool backing is supplied)"),
			"evidence_ref":    strParam("deterministic tool/evidence reference (e.g. ida:sub_140001000, neverd:0x1a2b0, frida:seq#12)"),
			"is_entry":        map[string]any{"type": "boolean"},
			"is_jni_bridge":   map[string]any{"type": "boolean"},
			"is_obfuscated":   map[string]any{"type": "boolean"},
			"pseudocode":      strParam("IDA/Ghidra/NeverD/JADX pseudocode excerpt"),
			"decompiler":      strParam("ida | ghidra | neverd | jadx | blutter | r2 ..."),
			"static_evidence": map[string]any{"description": "string or JSON array of static evidence (strings, xrefs, constants)"},
			"trace_samples":   map[string]any{"description": "JSON array of Frida/Unicorn/debugger trace samples (args, return values)"},
			"evidence_links":  map[string]any{"description": "JSON array of related evidence links / file refs"},
			"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"hit_count":       revlabIntParam("dynamic hit count"),
		},
		"required": []any{"id"},
	}
	edgeItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"source":          strParam("caller node id"),
			"target":          strParam("callee node id"),
			"kind":            strParam("static | jni | reflect | dynamic | vm_handler | deobf_recovered | ipc | hook | mem_rw | syscall | network | data_flow or custom slug ^[a-z0-9_]{1,40}$ (default static)"),
			"hit_count":       revlabIntParam("dynamic hit count"),
			"sample_args":     strParam("one sample argument string"),
			"provenance_kind": strParam("tool_observed | ai_inferred | human_reviewed (defaults to ai_inferred without evidence_ref)"),
			"evidence_ref":    strParam("deterministic tool/xref reference"),
		},
		"required": []any{"source", "target"},
	}
	flowItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":            strParam("flow id, [A-Za-z0-9._:-], e.g. flow-auth-verify"),
			"title":         strParam("flow title, e.g. 认证校验链路"),
			"summary":       strParam("what this feature slice does end to end"),
			"category":      strParam("auth | payment | crypto | network | anti_analysis | ..."),
			"entry_node_id": strParam("entry node id"),
			"sink_node_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"node_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"steps": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string"},
				"description": "ordered steps of the flow as an array of plain STRINGS, one human-readable line per step, " +
					`e.g. ["1. 入口分发 — pe:app.exe!sub_140001000", "2. 核心校验 — elf:libcore.so!verify"]. ` +
					"Do not send objects; if you do, the server flattens step/order, title/name/action, detail/description/evidence and node_id into one line.",
			},
		},
		"required": []any{"title"},
	}
	return wrTool("revlab_callgraph_upsert",
		"Write analysis results back into a RevLab call graph in real time (shown live in the RevLab graph UI).\n"+
			"Use during IDA/Ghidra/NeverD/JADX/Frida/Unicorn/debugger work to add semantic_name/summary, layer, behavior, process_zone, pseudocode, static_evidence, trace_samples, new edges, and FeatureFlow slices.\n"+
			"Provide provenance_kind=\"tool_observed\" and evidence_ref when backed by deterministic disassembler/debugger output; AI-only inferences without deterministic tool backing default to provenance_kind=\"ai_inferred\" (source=\"ai\").\n"+
			"Nodes merge by id; fields you send update the node, omitted fields are kept. Limits per call: 5000 nodes, 10000 edges, 100 flows.\n"+
			"flows[].steps is an array of strings (one readable line per step), not objects.",
		objSchema(map[string]any{
			"target_id": revlabToolTargetParam,
			"task_id":   revlabIntParam("optional task id the sample is bound to (only needed when the server runs without a database)"),
			"nodes":     map[string]any{"type": "array", "items": nodeItem},
			"edges":     map[string]any{"type": "array", "items": edgeItem},
			"flows":     map[string]any{"type": "array", "items": flowItem},
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string          `json:"target_id"`
				TaskID   revlabFlexInt64 `json:"task_id"`
				revlabUpsertRequest
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			// Agents may not wipe a graph: replace is an operator-only HTTP option.
			a.Replace = false
			// P1-10: Mark this request as originating from the AI tool boundary so
			// LLM-supplied strings (evidence_ref, decompiler, provenance_kind) can
			// NEVER forge deterministic StaticFact or human_reviewed status.
			a.revlabUpsertRequest.fromAITool = true
			for i := range a.Nodes {
				a.Nodes[i].ProvenanceKind = "ai_inferred"
				a.Nodes[i].Source = "ai"
			}
			for i := range a.Edges {
				a.Edges[i].ProvenanceKind = "ai_inferred"
				a.Edges[i].EdgeSource = "ai"
			}
			explicitTaskID := int64(a.TaskID)
			if explicitTaskID <= 0 {
				explicitTaskID = int64(a.revlabUpsertRequest.TaskID)
			}
			taskID, _ := revlabResolveTaskContext(ctx, explicitTaskID, nil)
			res, err := s.revlabUpsertCallGraph(ctx, strings.TrimSpace(a.TargetID), a.revlabUpsertRequest, taskID)
			if err != nil {
				return revlabToolErr(err)
			}
			return jsonResult(res)
		})
}

func (s *Server) toolRevlabCallGraphPaths() actool.CoreTool {
	return roTool("revlab_callgraph_paths",
		"Query call chains in a RevLab call graph to decide what to analyze next.\n"+
			"- from + to: up to `limit` paths from A to B (mode pair).\n"+
			"- from only (or no to): paths from the entry to behavior sinks (crypto/network/anti-debug ...).\n"+
			"Each path lists node ids and edge kinds; JNI/dynamic edges show where Java crosses into native.",
		objSchema(map[string]any{
			"target_id": revlabToolTargetParam,
			"from":      strParam("start node id (entry), e.g. pe:app.exe!WinMain, macho:App!-[Auth verify], or elf:libcore.so!verify"),
			"to":        strParam("optional end node id; omit to search paths to all behavior sinks"),
			"max_depth": revlabIntParam("max path length in edges (default 12, max 20)"),
			"limit":     revlabIntParam("max paths returned (default 8, max 32)"),
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string `json:"target_id"`
				From     string `json:"from"`
				To       string `json:"to"`
				MaxDepth int    `json:"max_depth"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			res, err := s.revlabQueryPaths(ctx, strings.TrimSpace(a.TargetID), a.From, a.To, "", a.MaxDepth, a.Limit)
			if err != nil {
				return revlabToolErr(err)
			}
			return jsonResult(res)
		})
}

var revlabToolProjectID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func revlabResearchAppendProject(ctx context.Context, st *revlabstore.Store, targetID string, raw json.RawMessage) (string, error) {
	if raw != nil {
		var id string
		if err := json.Unmarshal(raw, &id); err != nil || !revlabToolProjectID.MatchString(strings.TrimSpace(id)) {
			return "", errors.New("invalid project_id")
		}
		return strings.TrimSpace(id), nil
	}
	objects, err := st.ListProjectObjects(ctx, "")
	if err != nil {
		return "", err
	}
	bound := make(map[string]bool)
	for _, obj := range objects {
		if obj.TargetID == targetID {
			bound[obj.ProjectID] = true
		}
	}
	if len(bound) == 0 {
		return "", nil
	}
	projects, err := st.ListBusinessProjects(ctx)
	if err != nil {
		return "", err
	}
	var projectID string
	for _, p := range projects {
		if !bound[p.ID] || p.Status == "archived" {
			continue
		}
		if projectID != "" {
			return "", nil // Shared target: never guess which project owns this entry.
		}
		projectID = p.ID
	}
	return projectID, nil
}

// Only server-attached task context can select a stored scope. An explicitly
// unscoped task must stay unscoped even when a single business project exists.
func revlabResearchWriteScope(ctx context.Context, st *revlabstore.Store, targetID string, raw json.RawMessage) (string, string, error) {
	taskID, _ := revlabResolveTaskContext(ctx, 0, nil)
	if taskID > 0 {
		links, err := st.ListEntities(ctx, targetID, revlabstore.ProjectTaskEntityKind)
		if err != nil {
			return "", "", err
		}
		for _, link := range links {
			if link.TargetID != targetID || link.Kind != revlabstore.ProjectTaskEntityKind || link.Name != fmt.Sprint(taskID) {
				continue
			}
			project, projectOK := link.Attrs["project_id"].(string)
			mode, modeOK := link.Attrs["analysis_mode"].(string)
			line, lineOK := link.Attrs["research_line_id"].(string)
			if !projectOK || !modeOK || !lineOK || (mode != "feature" && mode != "full") || (mode == "feature") != (line != "") {
				return "", "", errors.New("missing or inconsistent stored research scope")
			}
			if raw != nil {
				requested, err := revlabResearchAppendProject(ctx, st, targetID, raw)
				if err != nil || requested != project {
					return "", "", errors.New("project_id conflicts with task scope")
				}
			}
			if line != "" {
				record, ok, err := st.GetResearchLineByScope(ctx, targetID, project, line)
				if err != nil {
					return "", "", err
				}
				if !ok || record.ID != line || record.ProjectID != project || record.TargetID != targetID || record.Status != "active" {
					return "", "", errors.New("bound research line is unavailable")
				}
			}
			return project, line, nil
		}
		// Unlinked legacy task context is not authority to write into a project.
		if raw != nil {
			return "", "", errors.New("project_id requires a stored task association")
		}
		return "", "", nil
	}
	project, err := revlabResearchAppendProject(ctx, st, targetID, raw)
	return project, "", err
}

func (s *Server) toolRevlabResearchAppend() actool.CoreTool {
	return wrTool("revlab_research_append",
		"Append a verified fact, hypothesis, conflict, todo or checkpoint with evidence sources into a RevLab target's server-persisted research line.\n"+
			"Use to record milestones and evidence citations visible in the Research Studio / RevLab Research tab across Web, macOS and Windows.",
		objSchema(map[string]any{
			"target_id":  revlabToolTargetParam,
			"project_id": strParam("optional business project id (R02 isolation); auto-bound when target belongs to exactly one active business project"),
			"line_title": strParam("research line title (defaults to 主线; created if not present)"),
			"kind":       strParam("fact | hypothesis | conflict | todo | checkpoint or custom slug ^[a-z0-9_]{1,40}$ (default fact)"),
			"title":      strParam("concise Chinese entry headline"),
			"body":       strParam("detailed finding, address offsets, disassembly/decompile notes or runtime verification"),
			"source":     strParam("newline-separated evidence references (file paths, module!offset, traffic IDs)"),
			"task_id":    revlabIntParam("optional ARTEX task id producing this entry"),
		}, "target_id", "title"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID          string          `json:"target_id"`
				ProjectID         json.RawMessage `json:"project_id"`
				LineTitle         string          `json:"line_title"`
				Kind              string          `json:"kind"`
				Title             string          `json:"title"`
				Body              string          `json:"body"`
				Source            string          `json:"source"`
				TaskID            revlabFlexInt64 `json:"task_id"`
				LedgerStatus      string          `json:"ledger_status"`
				Verified          *bool           `json:"verified"`
				NodeID            string          `json:"node_id"`
				EvidenceRefs      []string        `json:"evidence_refs"`
				SupportingRefs    []string        `json:"supporting_refs"`
				ContradictingRefs []string        `json:"contradicting_refs"`
				Meta              map[string]any  `json:"meta"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			targetID := strings.TrimSpace(a.TargetID)
			if err := revlabValidateTargetID(targetID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			title := revlabCleanText(strings.TrimSpace(a.Title), revlabMaxResearchTitleBytes)
			if title == "" {
				return actool.Errorf("title is required and cannot be empty"), nil
			}
			st, err := s.revlabStore()
			if err != nil {
				return actool.Errorf("revlab storage unavailable: " + err.Error()), nil
			}
			target, ok, err := st.GetTargetByID(ctx, targetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			} else if !ok {
				return actool.Errorf(fmt.Sprintf("revlab target %q not found", targetID)), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			if kind == "" {
				kind = "fact"
			}
			if !revlabIsValidResearchKind(kind) {
				return actool.Errorf(fmt.Sprintf("invalid kind %q (allowed: fact, hypothesis, conflict, todo, checkpoint, or slug matching ^[a-z0-9_]{1,40}$)", kind)), nil
			}
			body := revlabCleanText(strings.TrimSpace(a.Body), revlabMaxResearchTextBytes)
			source := revlabCleanText(strings.TrimSpace(a.Source), revlabMaxResearchSourceBytes)
			supportingRefs := revlabCleanStringSlice(a.SupportingRefs, 128, 512)
			contradictingRefs := revlabCleanStringSlice(a.ContradictingRefs, 128, 512)
			evidenceRefs := revlabCleanStringSlice(a.EvidenceRefs, 128, 512)

			// Enforce P0-02 trust boundary: agents cannot forge reviewed/verified
			// entries or inject external meta["revisions"]/reviewed_by/reviewed_at.
			ledgerStatus, err := revlabResolveCreateLedgerStatus(a.LedgerStatus, a.Verified, a.Meta, source, supportingRefs, evidenceRefs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			lineTitle := revlabCleanText(strings.TrimSpace(a.LineTitle), revlabMaxResearchTitleBytes)
			if lineTitle == "" {
				lineTitle = "主线"
			}
			projectID, lineID, err := revlabResearchWriteScope(ctx, st, targetID, a.ProjectID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if projectID != "" {
				if err := revlabVerifyProjectTargetBinding(ctx, st, projectID, targetID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if lineID == "" {
				lines, err := st.ListResearchLinesByScope(ctx, targetID, projectID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				for _, l := range lines {
					if l.ProjectID == projectID && l.TargetID == targetID && l.Title == lineTitle && l.Status == "active" {
						if lineID != "" {
							return actool.Errorf("ambiguous research line title"), nil
						}
						lineID = l.ID
					}
				}
			}
			if lineID == "" {
				created, err := st.UpsertResearchLine(ctx, revlabstore.ResearchLineRecord{
					ID:        revlabNewResearchID("rline"),
					TargetID:  targetID,
					ProjectID: projectID,
					Title:     lineTitle,
					Status:    "active",
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				lineID = created.ID
			}
			taskID, _ := revlabResolveTaskContext(ctx, int64(a.TaskID), &target)
			entryRec := revlabstore.ResearchEntryRecord{
				ID:                 revlabNewResearchID("rent"),
				TargetID:           targetID,
				LineID:             lineID,
				Kind:               kind,
				Title:              title,
				Body:               body,
				Source:             source,
				TaskID:             max(taskID, 0),
				LedgerStatus:       ledgerStatus,
				ReviewedBy:         "",
				ReviewedAt:         nil,
				SupportingRefs:     supportingRefs,
				ContradictingRefs:  contradictingRefs,
				ApplicableTargetID: targetID,
				NodeID:             revlabCleanText(strings.TrimSpace(a.NodeID), revlabMaxNodeIDLen),
				EvidenceRefs:       evidenceRefs,
				Meta:               revlabSanitizeClientEntryMeta(a.Meta),
			}
			revlabstore.AppendEntryRevision(&entryRec, revlabstore.ResearchEntryRevision{
				Action:    "created",
				Actor:     "agent",
				ToState:   entryRec.LedgerStatus,
				Timestamp: time.Now().UTC(),
			})
			rec, err := st.UpsertResearchEntryByScope(ctx, projectID, entryRec)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rec)
		})
}

func (s *Server) toolRevlabStructUpsert() actool.CoreTool {
	fieldItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"offset":    revlabIntParam("byte offset from struct start (e.g. 0, 4, 8)"),
			"name":      strParam("field name, e.g. magic, version, payload_len"),
			"type":      strParam("uint8|uint16|uint32|uint64|int8|int16|int32|int64|float32|float64|bool|ptr|cstring|bytes|protobuf|tlv (short aliases u8..u64, i8..i64, f32, f64, cstr, str are also accepted and normalized)"),
			"size":      revlabIntParam("byte size (required for bytes/cstring/protobuf/tlv; optional for fixed-width primitives)"),
			"endian":    strParam("little | big (default little)"),
			"comment":   strParam("analyst explanation or meaning"),
			"verified":  map[string]any{"type": "boolean"},
			"node_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
		"required": []any{"name", "type"},
	}
	return wrTool("revlab_struct_upsert",
		"Create or update a ReClass-style binary struct or wire protocol layout for a RevLab target so it appears live in the Structs/Protocol workbench.\n"+
			"Optionally supply sample_hex to immediately decode and verify the layout against captured bytes (returns decoded_preview, c_header, python_struct, and warnings).",
		objSchema(map[string]any{
			"target_id":     revlabToolTargetParam,
			"id":            strParam("optional stable struct id; omit to auto-generate"),
			"name":          strParam("struct or protocol name, e.g. PacketHeader, LoginTLVFrame"),
			"base_addr":     strParam("optional base address or RVA, e.g. 0x7f120000"),
			"protocol_hint": strParam("optional protocol hint, e.g. custom_tlv, protobuf, aes_gcm_header"),
			"fields":        map[string]any{"type": "array", "items": fieldItem},
			"sample_hex":    strParam("optional hex bytes sample (spaces/0x allowed) to decode and validate the struct layout"),
			"task_id":       revlabIntParam("optional ARTEX task id producing this struct"),
		}, "target_id", "name"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID     string                  `json:"target_id"`
				ID           string                  `json:"id"`
				Name         string                  `json:"name"`
				BaseAddr     string                  `json:"base_addr"`
				ProtocolHint string                  `json:"protocol_hint"`
				Fields       []callgraph.StructField `json:"fields"`
				SampleHex    string                  `json:"sample_hex"`
				TaskID       revlabFlexInt64         `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			taskID, _ := revlabResolveTaskContext(ctx, int64(a.TaskID), nil)
			saved, err := s.revlabUpsertStructCore(ctx, strings.TrimSpace(a.TargetID), revlabstore.StructRecord{
				ID:           a.ID,
				Name:         a.Name,
				BaseAddr:     a.BaseAddr,
				ProtocolHint: a.ProtocolHint,
				Fields:       a.Fields,
			}, taskID)
			if err != nil {
				return revlabToolErr(err)
			}
			def := saved.ToStructDef()
			out := map[string]any{
				"ok":            true,
				"struct":        saved,
				"c_header":      callgraph.ExportCHeader(def),
				"python_struct": callgraph.ExportPythonStruct(def),
			}
			if hexSample := strings.TrimSpace(a.SampleHex); hexSample != "" {
				var warnings []string
				decoded, decErr := callgraph.DecodeHexBytes(def, hexSample)
				if decErr != nil {
					warnings = append(warnings, decErr.Error())
				} else {
					out["decoded_preview"] = decoded
					for _, df := range decoded {
						if df.Warning != "" {
							warnings = append(warnings, fmt.Sprintf("%s (+0x%x): %s", df.Name, df.Offset, df.Warning))
						}
					}
				}
				if len(warnings) > 0 {
					out["warnings"] = warnings
				}
			}
			return jsonResult(out)
		})
}

func (s *Server) toolRevlabStructsQuery() actool.CoreTool {
	return roTool("revlab_structs_query",
		"List persisted ReClass-style binary structs and protocol layouts for a RevLab target.",
		objSchema(map[string]any{
			"target_id": revlabToolTargetParam,
			"name":      strParam("optional case-insensitive name substring filter"),
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID string `json:"target_id"`
				Name     string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			targetID := strings.TrimSpace(a.TargetID)
			if err := revlabValidateTargetID(targetID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			st, err := s.revlabStore()
			if err != nil {
				return actool.Errorf("revlab storage unavailable: " + err.Error()), nil
			}
			list, err := st.ListStructs(ctx, targetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Name))
			out := make([]revlabstore.StructRecord, 0, len(list))
			for _, rec := range list {
				if q != "" && !strings.Contains(strings.ToLower(rec.Name), q) && !strings.Contains(strings.ToLower(rec.ProtocolHint), q) {
					continue
				}
				out = append(out, rec)
			}
			return jsonResult(map[string]any{"target_id": targetID, "count": len(out), "structs": out})
		})
}

func (s *Server) toolRevlabSymbolsQuery() actool.CoreTool {
	return roTool("revlab_symbols_query",
		"List persisted semantic symbol renames and human-reviewed annotations for a RevLab target so analysis respects analyst-confirmed names (R08).",
		objSchema(map[string]any{
			"target_id":     revlabToolTargetParam,
			"reviewed_only": map[string]any{"type": "boolean", "description": "if true, return only human-reviewed symbol mappings"},
		}, "target_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID     string `json:"target_id"`
				ReviewedOnly bool   `json:"reviewed_only"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			targetID := strings.TrimSpace(a.TargetID)
			if err := revlabValidateTargetID(targetID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			st, err := s.revlabStore()
			if err != nil {
				return actool.Errorf("revlab storage unavailable: " + err.Error()), nil
			}
			list, err := st.ListSymbolMappings(ctx, targetID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]revlabstore.SymbolMappingRecord, 0, len(list))
			for _, m := range list {
				if a.ReviewedOnly && !m.Reviewed {
					continue
				}
				out = append(out, m)
			}
			return jsonResult(map[string]any{"target_id": targetID, "count": len(out), "symbols": out})
		})
}
