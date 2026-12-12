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

	revlabstore "github.com/Autumn-27/artex/revlab/store"
	actool "github.com/Autumn-27/norma/tool"
)

// revlabAgentToolKeys are the tool keys appended to platformToolKeys.
var revlabAgentToolKeys = []string{
	"revlab_callgraph_analyze_static",
	"revlab_callgraph_upsert",
	"revlab_callgraph_paths",
	"revlab_research_append",
	"revlab_symbols_query",
}

func (s *Server) revlabAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolRevlabCallGraphAnalyzeStatic(),
		s.toolRevlabCallGraphUpsert(),
		s.toolRevlabCallGraphPaths(),
		s.toolRevlabResearchAppend(),
		s.toolRevlabSymbolsQuery(),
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
				TargetID string `json:"target_id"`
				TaskID   int64  `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			out, err := s.revlabAnalyzeStatic(ctx, strings.TrimSpace(a.TargetID), false, a.TaskID)
			if err != nil {
				return revlabToolErr(err)
			}
			return jsonResult(revlabStaticSummary(out))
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
		"nodes_added":      out.NodesAdded,
		"edges_added":      out.EdgesAdded,
		"stats":            out.View.Stats,
		"modules":          out.View.Modules,
		"indicators":       out.View.Indicators,
		"sink_categories":  sinkCategories,
		"entry_nodes":      entries,
		"flows":            flows,
		"next_step_advice": "Pick an entry and call revlab_callgraph_paths (mode sinks) to see which sinks it reaches; decompile hot nodes and write results back with revlab_callgraph_upsert.",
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
				TargetID string `json:"target_id"`
				TaskID   int64  `json:"task_id"`
				revlabUpsertRequest
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			// Agents may not wipe a graph: replace is an operator-only HTTP option.
			a.Replace = false
			res, err := s.revlabUpsertCallGraph(ctx, strings.TrimSpace(a.TargetID), a.revlabUpsertRequest, a.TaskID)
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
				TaskID    int64           `json:"task_id"`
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
			if _, ok, err := st.GetTargetByID(ctx, targetID); err != nil {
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
			lines, err := st.ListResearchLinesByScope(ctx, targetID, projectID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			lineID := ""
			for _, l := range lines {
				// An empty query scope includes project lines as well as generic ones.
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
			rec, err := st.UpsertResearchEntry(ctx, revlabstore.ResearchEntryRecord{
				ID:       revlabNewResearchID("rent"),
				TargetID: targetID,
				LineID:   lineID,
				Kind:     kind,
				Title:    revlabCleanText(strings.TrimSpace(a.Title), revlabMaxResearchTitleBytes),
				Body:     revlabCleanText(strings.TrimSpace(a.Body), revlabMaxResearchTextBytes),
				Source:   revlabCleanText(strings.TrimSpace(a.Source), revlabMaxResearchSourceBytes),
				TaskID:   max(a.TaskID, 0),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rec)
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
