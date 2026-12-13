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

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	actool "github.com/Autumn-27/norma/tool"
)

// revlabAgentToolKeys are the tool keys appended to platformToolKeys.
var revlabAgentToolKeys = []string{
	"revlab_callgraph_analyze_static",
	"revlab_callgraph_summary",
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
		"Read a compact summary of an existing RevLab call graph (node/edge/sink/flow counts, entry points, modules, indicators, and 7-category protection posture) without dumping every node or re-parsing the binary.\n"+
			"Call this first before revlab_callgraph_analyze_static; only run analyze_static if already_analyzed is false or total_nodes is 0.",
		objSchema(map[string]any{
			"target_id":           revlabToolTargetParam,
			"task_id":             revlabIntParam("optional ARTEX task id to scope the summary to one task's attributed subgraph"),
			"intent_id":           revlabIntParam("optional ARTEX intent id to scope the summary"),
			"protection_category": strParam("optional comma-separated protection categories to filter by (e.g. anti_debug,frida_detection,ollvm_obfuscation)"),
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
		"next_step_advice": "Pick an entry and call revlab_callgraph_paths (mode sinks) to see which sinks it reaches; decompile hot nodes and write results back with revlab_callgraph_upsert, and persist discovered protocol/header layouts via revlab_struct_upsert.",
	}
}

func (s *Server) toolRevlabCallGraphUpsert() actool.CoreTool {
	nodeItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":              strParam("stable node id (required), e.g. java:com.demo.Vip.isVip or native:libcore.so!0x1a2b0"),
			"symbol":          strParam("raw symbol / method name"),
			"label":           strParam("display label"),
			"semantic_name":   strParam("Chinese semantic name, e.g. 会员校验"),
			"summary":         strParam("what the function does (Chinese)"),
			"layer":           strParam("entry | app | bridge | native | sink (aliases ui/business/jni/crypto auto-normalized)"),
			"behavior":        strParam("behavior sink category, e.g. crypto, network, file_io, anti_debug, root_detect"),
			"process_zone":    strParam("process/zone, e.g. main, :remote, zygote, isolated"),
			"language":        strParam("java | kotlin | native | objc | swift | dart | csharp | js | pe_native"),
			"package_name":    strParam("package / namespace"),
			"class_name":      strParam("class name"),
			"module_name":     strParam("binary module, e.g. libcore.so"),
			"address":         strParam("address, e.g. 0x1a2b0"),
			"is_entry":        map[string]any{"type": "boolean"},
			"is_jni_bridge":   map[string]any{"type": "boolean"},
			"is_obfuscated":   map[string]any{"type": "boolean"},
			"pseudocode":      strParam("IDA/Ghidra/JADX pseudocode excerpt"),
			"decompiler":      strParam("ida | ghidra | jadx | blutter | r2 ..."),
			"static_evidence": map[string]any{"description": "string or JSON array of static evidence (strings, xrefs, constants)"},
			"trace_samples":   map[string]any{"description": "JSON array of Frida/Unicorn/Z3 trace samples (args, return values)"},
			"evidence_links":  map[string]any{"description": "JSON array of related evidence links / file refs"},
			"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"hit_count":       revlabIntParam("dynamic hit count"),
		},
		"required": []any{"id"},
	}
	edgeItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"source":      strParam("caller node id"),
			"target":      strParam("callee node id"),
			"kind":        strParam("static | jni | reflect | dynamic | vm_handler | deobf_recovered (default static)"),
			"hit_count":   revlabIntParam("dynamic hit count"),
			"sample_args": strParam("one sample argument string"),
		},
		"required": []any{"source", "target"},
	}
	flowItem := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":            strParam("flow id, [A-Za-z0-9._:-], e.g. flow-login-sign"),
			"title":         strParam("Chinese title, e.g. 登录签名生成"),
			"summary":       strParam("what this feature slice does end to end"),
			"category":      strParam("auth | payment | crypto | network | anti_analysis | ..."),
			"entry_node_id": strParam("entry node id"),
			"sink_node_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"node_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"steps": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string"},
				"description": "ordered steps of the flow as an array of plain STRINGS, one human-readable line per step, " +
					`e.g. ["1. 点击登录 — LoginActivity.onClick", "2. JNI 校验 — NativeGuard.nativeCheckCardPrefix"]. ` +
					"Do not send objects; if you do, the server flattens step/order, title/name/action, detail/description/evidence and node_id into one line.",
			},
		},
		"required": []any{"title"},
	}
	return wrTool("revlab_callgraph_upsert",
		"Write analysis results back into a RevLab call graph in real time (shown live in the RevLab graph UI).\n"+
			"Use during IDA/Ghidra/JADX/Frida/Unicorn/Z3 work to add Chinese semantic_name/summary, layer, behavior, process_zone, pseudocode, static_evidence, trace_samples, new edges, and FeatureFlow feature slices.\n"+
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
			"from":      strParam("start node id (entry), e.g. java:com.demo.LoginActivity.onClick"),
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

func (s *Server) toolRevlabResearchAppend() actool.CoreTool {
	return wrTool("revlab_research_append",
		"Append a verified fact, hypothesis, conflict, todo or checkpoint with evidence sources into a RevLab target's server-persisted research line.\n"+
			"Use to record milestones and evidence citations visible in the Research Studio / RevLab Research tab across Web, macOS and Windows.",
		objSchema(map[string]any{
			"target_id":  revlabToolTargetParam,
			"project_id": strParam("optional business project id (R02 isolation); auto-bound when target belongs to exactly one active business project"),
			"line_title": strParam("research line title (defaults to 主线; created if not present)"),
			"kind":       strParam("fact | hypothesis | conflict | todo | checkpoint (default fact)"),
			"title":      strParam("concise Chinese entry headline"),
			"body":       strParam("detailed finding, address offsets, disassembly/decompile notes or runtime verification"),
			"source":     strParam("newline-separated evidence references (file paths, module!offset, traffic IDs)"),
			"task_id":    revlabIntParam("optional ARTEX task id producing this entry"),
		}, "target_id", "title"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TargetID  string          `json:"target_id"`
				ProjectID json.RawMessage `json:"project_id"`
				LineTitle string          `json:"line_title"`
				Kind      string          `json:"kind"`
				Title     string          `json:"title"`
				Body      string          `json:"body"`
				Source    string          `json:"source"`
				TaskID    revlabFlexInt64 `json:"task_id"`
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
			kind := strings.TrimSpace(a.Kind)
			if kind == "" {
				kind = "fact"
			}
			if !revlabValidResearchKinds[kind] {
				return actool.Errorf(fmt.Sprintf("invalid kind %q (allowed: fact, hypothesis, conflict, todo, checkpoint)", kind)), nil
			}
			lineTitle := revlabCleanText(strings.TrimSpace(a.LineTitle), revlabMaxResearchTitleBytes)
			if lineTitle == "" {
				lineTitle = "主线"
			}
			projectID, err := revlabResearchAppendProject(ctx, st, targetID, a.ProjectID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if projectID != "" {
				if err := revlabVerifyProjectTargetBinding(ctx, st, projectID, targetID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			lines, err := st.ListResearchLinesByScope(ctx, targetID, projectID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			lineID := ""
			for _, l := range lines {
				if l.ProjectID == projectID && l.Title == lineTitle {
					lineID = l.ID
					break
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
			rec, err := st.UpsertResearchEntry(ctx, revlabstore.ResearchEntryRecord{
				ID:       revlabNewResearchID("rent"),
				TargetID: targetID,
				LineID:   lineID,
				Kind:     kind,
				Title:    title,
				Body:     revlabCleanText(strings.TrimSpace(a.Body), revlabMaxResearchTextBytes),
				Source:   revlabCleanText(strings.TrimSpace(a.Source), revlabMaxResearchSourceBytes),
				TaskID:   max(taskID, 0),
			})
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
			"type":      strParam("u8|u16|u32|u64|i8|i16|i32|i64|f32|f64|bool|ptr|cstr|bytes|protobuf|tlv"),
			"size":      revlabIntParam("byte size (required for bytes/cstr/protobuf/tlv; optional for fixed-width primitives)"),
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
