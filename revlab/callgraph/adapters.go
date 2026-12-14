package callgraph

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AdapterImportResult summarizes the symbols, nodes, edges, and findings
// ingested by a runtime/engine symbol adapter.
type AdapterImportResult struct {
	Adapter         string   `json:"adapter"`
	NodesAdded      int      `json:"nodes_added"`
	EdgesAdded      int      `json:"edges_added"`
	SymbolsImported int      `json:"symbols_imported"`
	Warnings        []string `json:"warnings,omitempty"`
	RPCFindings     []string `json:"rpc_findings,omitempty"`
}

// flexAddr unmarshals an address represented either as a JSON integer (Il2CppDumper
// script.json uses numeric RVAs) or as a string ("0x1234" / "4660").
type flexAddr string

func (a *flexAddr) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*a = ""
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		str = strings.TrimSpace(str)
		if str == "" {
			*a = ""
			return nil
		}
		if n, err := strconv.ParseUint(str, 0, 64); err == nil {
			*a = flexAddr(fmt.Sprintf("0x%x", n))
			return nil
		}
		*a = flexAddr(str)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(data, &num); err != nil {
		return err
	}
	if u, err := strconv.ParseUint(num.String(), 10, 64); err == nil {
		*a = flexAddr(fmt.Sprintf("0x%x", u))
		return nil
	}
	*a = flexAddr(num.String())
	return nil
}

type il2cppScript struct {
	ModuleName string `json:"module_name,omitempty"`
	Module     string `json:"module,omitempty"`
	Binary     string `json:"binary,omitempty"`
	Platform   string `json:"platform,omitempty"`
	ScriptMethod []struct {
		Address       flexAddr `json:"Address"`
		Name          string   `json:"Name"`
		Signature     string   `json:"Signature"`
		TypeSignature string   `json:"TypeSignature"`
	} `json:"ScriptMethod"`
	ScriptString []struct {
		Address flexAddr `json:"Address"`
		Value   string   `json:"Value"`
	} `json:"ScriptString"`
	ScriptMetadataMethod []struct {
		Address       flexAddr `json:"Address"`
		Name          string   `json:"Name"`
		MethodAddress flexAddr `json:"MethodAddress"`
	} `json:"ScriptMetadataMethod"`
}

// IL2CPPOptions configures optional module/platform hints for ImportUnityIL2CPPWithOptions.
type IL2CPPOptions struct {
	ModuleName string
	Platform   string
	TargetKind string
}

func resolveIL2CPPModuleName(g *Graph, payload il2cppScript, opts IL2CPPOptions) string {
	for _, cand := range []string{opts.ModuleName, payload.ModuleName, payload.Module, payload.Binary} {
		if s := strings.TrimSpace(cand); s != "" {
			return s
		}
	}
	hint := strings.ToLower(strings.TrimSpace(opts.Platform + " " + opts.TargetKind + " " + payload.Platform))
	switch {
	case strings.Contains(hint, "win") || strings.Contains(hint, "pe") || strings.Contains(hint, "dll") || strings.Contains(hint, "exe"):
		return "GameAssembly.dll"
	case strings.Contains(hint, "ios") || strings.Contains(hint, "macos") || strings.Contains(hint, "ipa") || strings.Contains(hint, "macho") || strings.Contains(hint, "darwin"):
		return "UnityFramework"
	}
	if g != nil {
		for _, known := range []string{"GameAssembly.dll", "UnityFramework", "libil2cpp.so"} {
			if _, ok := g.Node("module:" + known); ok {
				return known
			}
		}
	}
	return "libil2cpp.so"
}

// ImportUnityIL2CPP parses an Il2CppDumper script.json payload and populates
// LangCSharp managed method nodes, native RVA implementation nodes, metadata
// method bridges, and string evidence sinks inside g.
func ImportUnityIL2CPP(g *Graph, scriptJSON []byte) (*AdapterImportResult, error) {
	return ImportUnityIL2CPPWithOptions(g, scriptJSON, IL2CPPOptions{})
}

// ImportUnityIL2CPPWithOptions parses an Il2CppDumper script.json payload using
// dynamic module resolution (GameAssembly.dll / UnityFramework / libil2cpp.so).
func ImportUnityIL2CPPWithOptions(g *Graph, scriptJSON []byte, opts IL2CPPOptions) (*AdapterImportResult, error) {
	if g == nil {
		return nil, errors.New("target graph is required")
	}
	if len(strings.TrimSpace(string(scriptJSON))) == 0 {
		return nil, errors.New("il2cpp script.json payload is empty")
	}
	var payload il2cppScript
	if err := json.Unmarshal(scriptJSON, &payload); err != nil {
		return nil, fmt.Errorf("parse il2cpp script.json: %w", err)
	}

	res := &AdapterImportResult{Adapter: "unity_il2cpp"}
	var nodes []Node
	var edges []Edge

	moduleName := resolveIL2CPPModuleName(g, payload, opts)
	il2cppModuleID := "module:" + moduleName
	if len(payload.ScriptMethod) > 0 || len(payload.ScriptMetadataMethod) > 0 || len(payload.ScriptString) > 0 {
		nodes = append(nodes, Node{
			ID:   il2cppModuleID,
			Name: moduleName,
			Lang: LangNative,
			Pkg:  moduleName,
			Meta: map[string]any{
				"layer":   string(LayerNative),
				"source":  "adapter",
				"adapter": "unity_il2cpp",
			},
		})
	}

	methodNameCounts := make(map[string]int, len(payload.ScriptMethod))
	for _, m := range payload.ScriptMethod {
		name := strings.TrimSpace(m.Name)
		addr := string(m.Address)
		if name == "" && addr == "" {
			continue
		}
		if name == "" {
			name = "il2cpp_method_" + addr
		}
		methodNameCounts[sanitizeIDToken(name)]++
	}

	methodByAddr := make(map[string]string, len(payload.ScriptMethod))
	seenMethodIDs := make(map[string]int, len(payload.ScriptMethod))
	for idx, m := range payload.ScriptMethod {
		name := strings.TrimSpace(m.Name)
		addr := string(m.Address)
		if name == "" && addr == "" {
			continue
		}
		if name == "" {
			name = "il2cpp_method_" + addr
		}
		normAddr := normalizeHexAddr(addr)
		pkg := il2cppNamespace(name)
		baseTok := sanitizeIDToken(name)
		csID := "il2cpp:" + baseTok
		if methodNameCounts[baseTok] > 1 {
			disambig := normAddr
			if disambig == "" || disambig == "0x0" {
				if sig := strings.TrimSpace(m.Signature); sig != "" {
					disambig = sanitizeIDToken(sig)
				} else {
					disambig = fmt.Sprintf("ov%d", idx)
				}
			}
			csID = csID + "@" + disambig
		}
		seenMethodIDs[csID]++
		if seenMethodIDs[csID] > 1 {
			csID = fmt.Sprintf("%s#%d", csID, seenMethodIDs[csID])
		}
		csNode := Node{
			ID:   csID,
			Name: name,
			Lang: LangCSharp,
			Pkg:  pkg,
			Addr: addr,
			Meta: map[string]any{
				"layer":          string(LayerApp),
				"source":         "adapter",
				"adapter":        "unity_il2cpp",
				"signature":      strings.TrimSpace(m.Signature),
				"type_signature": strings.TrimSpace(m.TypeSignature),
				"rva":            addr,
			},
		}
		nodes = append(nodes, csNode)
		res.SymbolsImported++

		if normAddr != "" && normAddr != "0x0" {
			nativeID := fmt.Sprintf("native:il2cpp!%s", normAddr)
			nativeNode := Node{
				ID:   nativeID,
				Name: name,
				Lang: LangNative,
				Pkg:  moduleName,
				Addr: normAddr,
				Meta: map[string]any{
					"layer":     string(LayerNative),
					"source":    "adapter",
					"adapter":   "unity_il2cpp",
					"signature": strings.TrimSpace(m.Signature),
				},
			}
			nodes = append(nodes, nativeNode)
			edges = append(edges,
				Edge{
					SrcID:      csID,
					DstID:      nativeID,
					Kind:       EdgeStatic,
					SampleArgs: "il2cpp_rva=" + normAddr,
					Meta:       map[string]any{"link_kind": "il2cpp_rva"},
				},
				Edge{SrcID: nativeID, DstID: il2cppModuleID, Kind: EdgeStatic},
			)
			methodByAddr[normAddr] = nativeID
		}
	}

	// Metadata method thunks -> native RVA bridges.
	metaNameCounts := make(map[string]int, len(payload.ScriptMetadataMethod))
	for _, mm := range payload.ScriptMetadataMethod {
		name := strings.TrimSpace(mm.Name)
		addr := string(mm.Address)
		targetAddr := string(mm.MethodAddress)
		if name == "" && targetAddr == "" {
			continue
		}
		if name == "" {
			name = "meta_" + firstNonEmpty(addr, targetAddr)
		}
		metaNameCounts[sanitizeIDToken(name)]++
	}
	seenBridgeIDs := make(map[string]int, len(payload.ScriptMetadataMethod))
	for idx, mm := range payload.ScriptMetadataMethod {
		name := strings.TrimSpace(mm.Name)
		addr := string(mm.Address)
		targetAddr := string(mm.MethodAddress)
		if name == "" && targetAddr == "" {
			continue
		}
		if name == "" {
			name = "meta_" + firstNonEmpty(addr, targetAddr)
		}
		baseTok := sanitizeIDToken(name)
		bridgeID := "bridge:il2cpp!" + baseTok
		if metaNameCounts[baseTok] > 1 {
			disambig := firstNonEmpty(normalizeHexAddr(addr), normalizeHexAddr(targetAddr), fmt.Sprintf("ov%d", idx))
			bridgeID = bridgeID + "@" + disambig
		}
		seenBridgeIDs[bridgeID]++
		if seenBridgeIDs[bridgeID] > 1 {
			bridgeID = fmt.Sprintf("%s#%d", bridgeID, seenBridgeIDs[bridgeID])
		}
		nodes = append(nodes, Node{
			ID:   bridgeID,
			Name: name,
			Lang: LangCSharp,
			Pkg:  "il2cpp.metadata",
			Addr: addr,
			Meta: map[string]any{
				"layer":          string(LayerBridge),
				"source":         "adapter",
				"adapter":        "unity_il2cpp",
				"method_address": targetAddr,
			},
		})
		res.SymbolsImported++

		if norm := normalizeHexAddr(targetAddr); norm != "" && norm != "0x0" {
			if targetID, ok := methodByAddr[norm]; ok {
				edges = append(edges, Edge{
					SrcID:      bridgeID,
					DstID:      targetID,
					Kind:       EdgeStatic,
					SampleArgs: "il2cpp_rva=" + norm,
					Meta:       map[string]any{"link_kind": "il2cpp_rva"},
				})
			} else {
				nativeID := "native:il2cpp!" + norm
				nodes = append(nodes, Node{
					ID:   nativeID,
					Name: name,
					Lang: LangNative,
					Pkg:  moduleName,
					Addr: norm,
					Meta: map[string]any{
						"layer":   string(LayerNative),
						"source":  "adapter",
						"adapter": "unity_il2cpp",
					},
				})
				edges = append(edges, Edge{
					SrcID:      bridgeID,
					DstID:      nativeID,
					Kind:       EdgeStatic,
					SampleArgs: "il2cpp_rva=" + norm,
					Meta:       map[string]any{"link_kind": "il2cpp_rva"},
				})
			}
		}
	}

	// ScriptString evidence scan.
	stringEvidence := make(map[BehaviorKind][]string)
	for _, st := range payload.ScriptString {
		val := strings.TrimSpace(st.Value)
		if val == "" {
			continue
		}
		res.SymbolsImported++
		for _, hit := range classifyEvidenceString(val) {
			if len(stringEvidence[hit.kind]) < 16 {
				stringEvidence[hit.kind] = append(stringEvidence[hit.kind], hit.evidence)
			}
		}
	}
	for _, bk := range AllBehaviorKinds() {
		evs := stringEvidence[bk]
		if len(evs) == 0 {
			continue
		}
		sinkID := "sink:" + string(bk)
		bm := behaviorCatalog[bk]
		nodes = append(nodes, Node{
			ID:   sinkID,
			Name: BehaviorLabelZH(bk),
			Lang: LangNative,
			Meta: map[string]any{
				"layer":           string(LayerSink),
				"behavior":        string(bk),
				"is_sink":         true,
				"process_zone":    bm.zone,
				"source":          "adapter",
				"adapter":         "unity_il2cpp",
				"static_evidence": evs,
			},
		})
		kind := bm.edge
		if kind == "" {
			kind = EdgeDataFlow
		}
		edges = append(edges, Edge{SrcID: il2cppModuleID, DstID: sinkID, Kind: kind})
	}

	if res.SymbolsImported == 0 {
		res.Warnings = append(res.Warnings, "il2cpp script.json contained no ScriptMethod, ScriptMetadataMethod, or ScriptString entries")
	}

	res.NodesAdded, res.EdgesAdded = g.Merge(nodes, edges)
	return res, nil
}

func il2cppNamespace(name string) string {
	// Il2CppDumper formats methods like "Namespace.Class$$Method" or "Class__Method".
	if idx := strings.Index(name, "$$"); idx > 0 {
		return name[:idx]
	}
	if idx := strings.LastIndexByte(name, '.'); idx > 0 {
		return name[:idx]
	}
	return "il2cpp"
}

type unrealFunctionSpec struct {
	Name        string   `json:"name"`
	Class       string   `json:"class,omitempty"`
	RVA         flexAddr `json:"rva,omitempty"`
	Addr        flexAddr `json:"addr,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	Params      string   `json:"params,omitempty"`
	IsServerRPC bool     `json:"is_server_rpc,omitempty"`
	IsClientRPC bool     `json:"is_client_rpc,omitempty"`
}

type unrealClassSpec struct {
	Name      string               `json:"name"`
	Super     string               `json:"super,omitempty"`
	Package   string               `json:"package,omitempty"`
	IsActor   bool                 `json:"is_actor,omitempty"`
	IsObject  bool                 `json:"is_object,omitempty"`
	Functions []unrealFunctionSpec `json:"functions,omitempty"`
}

type unrealSDKPayload struct {
	Classes   []unrealClassSpec    `json:"classes"`
	Objects   []unrealClassSpec    `json:"objects"`
	Actors    []unrealClassSpec    `json:"actors"`
	Functions []unrealFunctionSpec `json:"functions"`
	ServerRPC []unrealFunctionSpec `json:"server_rpcs"`
}

// ImportUnrealSDK parses Unreal Engine UObject/AActor/UFunction/ServerRPC SDK
// dump JSON, populating native/bridge nodes and flagging ServerRPC methods with
// explicit authority audit indicators.
func ImportUnrealSDK(g *Graph, sdkJSON []byte) (*AdapterImportResult, error) {
	if g == nil {
		return nil, errors.New("target graph is required")
	}
	if len(strings.TrimSpace(string(sdkJSON))) == 0 {
		return nil, errors.New("unreal sdk json payload is empty")
	}
	var payload unrealSDKPayload
	if err := json.Unmarshal(sdkJSON, &payload); err != nil {
		return nil, fmt.Errorf("parse unreal sdk json: %w", err)
	}

	res := &AdapterImportResult{Adapter: "unreal_sdk"}
	var nodes []Node
	var edges []Edge

	allClasses := make([]unrealClassSpec, 0, len(payload.Classes)+len(payload.Objects)+len(payload.Actors))
	allClasses = append(allClasses, payload.Classes...)
	allClasses = append(allClasses, payload.Objects...)
	for _, a := range payload.Actors {
		a.IsActor = true
		allClasses = append(allClasses, a)
	}

	addFunction := func(clsName, pkg string, fn unrealFunctionSpec, forceServerRPC bool) {
		fnName := strings.TrimSpace(fn.Name)
		if fnName == "" {
			return
		}
		if clsName == "" {
			clsName = strings.TrimSpace(fn.Class)
		}
		fullName := fnName
		if clsName != "" {
			fullName = clsName + "::" + fnName
		}
		addr := firstNonEmpty(string(fn.RVA), string(fn.Addr))
		isServer := forceServerRPC || fn.IsServerRPC || isUnrealServerRPC(fnName, fn.Flags)
		isClient := fn.IsClientRPC || hasFlagCI(fn.Flags, "NetClient", "Client")

		layer := LayerNative
		tags := []string{"unreal_ufunction"}
		meta := map[string]any{
			"source":  "adapter",
			"adapter": "unreal_sdk",
			"flags":   fn.Flags,
			"params":  fn.Params,
		}
		if isServer {
			layer = LayerBridge
			tags = append(tags, "server_rpc", "authority_audit")
			meta["is_server_rpc"] = true
			meta["authority_audit"] = true
			meta["security_risk"] = "server_rpc_authority_check"
			meta["summary"] = fmt.Sprintf("Unreal ServerRPC %s — verify server-side authority/parameter validation", fullName)
			res.RPCFindings = append(res.RPCFindings, fmt.Sprintf("ServerRPC %s (%s)", fullName, firstNonEmpty(addr, "no-rva")))
		} else if isClient {
			tags = append(tags, "client_rpc")
			meta["is_client_rpc"] = true
		}
		meta["layer"] = string(layer)
		meta["tags"] = tags

		fnID := "ue:" + sanitizeIDToken(fullName)
		nodes = append(nodes, Node{
			ID:   fnID,
			Name: fullName,
			Lang: LangNative,
			Pkg:  firstNonEmpty(pkg, clsName, "UnrealEngine"),
			Addr: addr,
			Meta: meta,
		})
		res.SymbolsImported++

		if clsName != "" {
			clsID := "class:ue:" + sanitizeIDToken(clsName)
			edges = append(edges, Edge{SrcID: clsID, DstID: fnID, Kind: EdgeStatic})
		}
		if isServer {
			sinkID := "sink:network"
			nodes = append(nodes, Node{
				ID:   sinkID,
				Name: BehaviorLabelZH(BehaviorNetwork),
				Lang: LangNative,
				Meta: map[string]any{
					"layer":        string(LayerSink),
					"behavior":     string(BehaviorNetwork),
					"is_sink":      true,
					"process_zone": "remote_endpoint",
					"source":       "adapter",
				},
			})
			edges = append(edges, Edge{SrcID: fnID, DstID: sinkID, Kind: EdgeNetwork, SampleArgs: "ue_server_rpc=" + fullName})
		}
	}

	for _, cls := range allClasses {
		clsName := strings.TrimSpace(cls.Name)
		if clsName == "" {
			continue
		}
		clsID := "class:ue:" + sanitizeIDToken(clsName)
		role := "UObject"
		if cls.IsActor || isUnrealActorPrefix(clsName) || isUnrealActorPrefix(strings.TrimSpace(cls.Super)) {
			role = "AActor"
		}
		nodes = append(nodes, Node{
			ID:   clsID,
			Name: clsName,
			Lang: LangNative,
			Pkg:  firstNonEmpty(cls.Package, "UnrealEngine"),
			Meta: map[string]any{
				"layer":       string(LayerApp),
				"granularity": string(GranularityClass),
				"source":      "adapter",
				"adapter":     "unreal_sdk",
				"ue_role":     role,
				"super":       cls.Super,
			},
		})
		res.SymbolsImported++
		if super := strings.TrimSpace(cls.Super); super != "" {
			superID := "class:ue:" + sanitizeIDToken(super)
			nodes = append(nodes, Node{
				ID:   superID,
				Name: super,
				Lang: LangNative,
				Pkg:  "UnrealEngine",
				Meta: map[string]any{
					"layer":       string(LayerApp),
					"granularity": string(GranularityClass),
					"source":      "adapter",
					"adapter":     "unreal_sdk",
				},
			})
			edges = append(edges, Edge{SrcID: clsID, DstID: superID, Kind: EdgeStatic})
		}
		for _, fn := range cls.Functions {
			addFunction(clsName, cls.Package, fn, false)
		}
	}

	for _, fn := range payload.Functions {
		addFunction(fn.Class, "", fn, false)
	}
	for _, fn := range payload.ServerRPC {
		addFunction(fn.Class, "", fn, true)
	}

	sort.Strings(res.RPCFindings)
	if res.SymbolsImported == 0 {
		res.Warnings = append(res.Warnings, "unreal sdk json contained no classes, objects, actors, or functions")
	}

	res.NodesAdded, res.EdgesAdded = g.Merge(nodes, edges)
	return res, nil
}

func isUnrealActorPrefix(name string) bool {
	return len(name) >= 2 && name[0] == 'A' && name[1] >= 'A' && name[1] <= 'Z'
}

func isUnrealServerRPC(name string, flags []string) bool {
	if hasFlagCI(flags, "NetServer", "FUNC_NetServer", "ServerRPC") {
		return true
	}
	if hasFlagCI(flags, "Net", "FUNC_Net") && strings.HasPrefix(name, "Server") {
		return true
	}
	return false
}

func hasFlagCI(flags []string, targets ...string) bool {
	for _, f := range flags {
		fl := strings.ToLower(strings.TrimSpace(f))
		for _, t := range targets {
			if fl == strings.ToLower(t) {
				return true
			}
		}
	}
	return false
}

type scriptVMFunc struct {
	Name          string   `json:"name"`
	File          string   `json:"file,omitempty"`
	Line          int      `json:"line,omitempty"`
	Addr          flexAddr `json:"addr,omitempty"`
	NativeBinding string   `json:"native_binding,omitempty"`
	CFunction     string   `json:"c_function,omitempty"`
	Calls         []string `json:"calls,omitempty"`
}

type scriptVMPayload struct {
	Functions []scriptVMFunc `json:"functions"`
	Bridges   []struct {
		ScriptName string   `json:"script_name"`
		NativeName string   `json:"native_name"`
		Addr       flexAddr `json:"addr,omitempty"`
	} `json:"bridges"`
}

// ImportScriptVM imports Lua, QuickJS, or V8 script symbols and native C/C++
// VM binding bridges into g.
func ImportScriptVM(g *Graph, runtime string, symbolsJSON []byte) (*AdapterImportResult, error) {
	if g == nil {
		return nil, errors.New("target graph is required")
	}
	rt := strings.ToLower(strings.TrimSpace(runtime))
	if rt == "" {
		rt = "lua"
	}
	switch rt {
	case "lua", "quickjs", "v8":
	default:
		return nil, fmt.Errorf("unsupported script VM runtime %q (expected lua, quickjs, or v8)", runtime)
	}
	if len(strings.TrimSpace(string(symbolsJSON))) == 0 {
		return nil, errors.New("script VM symbols json payload is empty")
	}

	var payload scriptVMPayload
	trimmed := strings.TrimSpace(string(symbolsJSON))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(symbolsJSON, &payload.Functions); err != nil {
			return nil, fmt.Errorf("parse %s symbols array: %w", rt, err)
		}
	} else {
		if err := json.Unmarshal(symbolsJSON, &payload); err != nil {
			return nil, fmt.Errorf("parse %s symbols object: %w", rt, err)
		}
	}

	lang := LangJS
	if rt == "lua" {
		lang = MethodLang("lua")
	}

	res := &AdapterImportResult{Adapter: "script_vm:" + rt}
	var nodes []Node
	var edges []Edge

	for _, fn := range payload.Functions {
		name := strings.TrimSpace(fn.Name)
		if name == "" {
			continue
		}
		id := fmt.Sprintf("vm:%s:%s", rt, sanitizeIDToken(name))
		meta := map[string]any{
			"layer":      string(LayerApp),
			"source":     "adapter",
			"adapter":    "script_vm",
			"vm_runtime": rt,
		}
		if fn.Line > 0 {
			meta["line"] = fn.Line
		}
		nodes = append(nodes, Node{
			ID:       id,
			Name:     name,
			Lang:     lang,
			Pkg:      firstNonEmpty(fn.File, rt),
			Addr:     string(fn.Addr),
			FilePath: fn.File,
			Meta:     meta,
		})
		res.SymbolsImported++

		binding := firstNonEmpty(strings.TrimSpace(fn.NativeBinding), strings.TrimSpace(fn.CFunction))
		if binding != "" {
			bridgeID := fmt.Sprintf("bridge:%s!%s", rt, sanitizeIDToken(binding))
			nodes = append(nodes, Node{
				ID:   bridgeID,
				Name: binding,
				Lang: LangNative,
				Pkg:  rt + "_bridge",
				Addr: string(fn.Addr),
				Meta: map[string]any{
					"layer":      string(LayerBridge),
					"source":     "adapter",
					"adapter":    "script_vm",
					"vm_runtime": rt,
				},
			})
			edges = append(edges, Edge{SrcID: id, DstID: bridgeID, Kind: EdgeVMHandler, SampleArgs: rt + "_binding=" + binding})
		}

		for _, callee := range fn.Calls {
			callee = strings.TrimSpace(callee)
			if callee == "" {
				continue
			}
			calleeID := fmt.Sprintf("vm:%s:%s", rt, sanitizeIDToken(callee))
			nodes = append(nodes, Node{
				ID:   calleeID,
				Name: callee,
				Lang: lang,
				Pkg:  rt,
				Meta: map[string]any{
					"layer":      string(LayerApp),
					"source":     "adapter",
					"adapter":    "script_vm",
					"vm_runtime": rt,
				},
			})
			edges = append(edges, Edge{SrcID: id, DstID: calleeID, Kind: EdgeStatic})
		}
	}

	for _, br := range payload.Bridges {
		sn := strings.TrimSpace(br.ScriptName)
		nn := strings.TrimSpace(br.NativeName)
		if sn == "" || nn == "" {
			continue
		}
		scriptID := fmt.Sprintf("vm:%s:%s", rt, sanitizeIDToken(sn))
		nativeID := fmt.Sprintf("bridge:%s!%s", rt, sanitizeIDToken(nn))
		nodes = append(nodes,
			Node{
				ID:   scriptID,
				Name: sn,
				Lang: lang,
				Pkg:  rt,
				Meta: map[string]any{"layer": string(LayerApp), "source": "adapter", "vm_runtime": rt},
			},
			Node{
				ID:   nativeID,
				Name: nn,
				Lang: LangNative,
				Pkg:  rt + "_bridge",
				Addr: string(br.Addr),
				Meta: map[string]any{"layer": string(LayerBridge), "source": "adapter", "vm_runtime": rt},
			},
		)
		edges = append(edges, Edge{SrcID: scriptID, DstID: nativeID, Kind: EdgeVMHandler})
		res.SymbolsImported++
	}

	if res.SymbolsImported == 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s payload contained no functions or bridges", rt))
	}

	res.NodesAdded, res.EdgesAdded = g.Merge(nodes, edges)
	return res, nil
}

// BridgeSymbol represents one symbol rename/comment record exchanged with
// IDA Pro, Ghidra, or JADX.
type BridgeSymbol struct {
	ID           string `json:"id,omitempty"`
	Addr         string `json:"addr,omitempty"`
	OriginalName string `json:"original_name"`
	SemanticName string `json:"semantic_name"`
	Comment      string `json:"comment,omitempty"`
	Reviewed     bool   `json:"reviewed,omitempty"`
	Source       string `json:"source,omitempty"`
}

// BridgeBookmark represents an annotated address/function bookmark for external tools.
type BridgeBookmark struct {
	Addr     string `json:"addr"`
	Label    string `json:"label"`
	Comment  string `json:"comment,omitempty"`
	Category string `json:"category,omitempty"`
}

// ToolBridgeBundle is the bidirectional sync payload exchanged with IDA, Ghidra, or JADX.
type ToolBridgeBundle struct {
	Tool       string           `json:"tool"` // ida | ghidra | jadx
	TargetID   string           `json:"target_id"`
	ExportedAt time.Time        `json:"exported_at,omitempty"`
	Symbols    []BridgeSymbol   `json:"symbols"`
	Bookmarks  []BridgeBookmark `json:"bookmarks,omitempty"`
}

// BridgeConflict describes an incoming symbol that conflicts with an existing
// symbol (especially a protected human-reviewed mapping).
type BridgeConflict struct {
	Key               string       `json:"key"`
	Existing          BridgeSymbol `json:"existing"`
	Incoming          BridgeSymbol `json:"incoming"`
	Reason            string       `json:"reason"`
	ProtectedReviewed bool         `json:"protected_reviewed"`
}

// BridgeSyncPreview is the dry-run diff produced before applying an external
// tool bridge import.
type BridgeSyncPreview struct {
	Tool      string           `json:"tool"`
	ToAdd     []BridgeSymbol   `json:"to_add"`
	ToUpdate  []BridgeSymbol   `json:"to_update"`
	Conflicts []BridgeConflict `json:"conflicts"`
	Unchanged int              `json:"unchanged"`
}

// ExportToolBridge constructs a ToolBridgeBundle from g and explicit symbols,
// and generates a ready-to-run sync script for IDA Pro, Ghidra, or JADX.
func ExportToolBridge(g *Graph, tool string, symbols []BridgeSymbol) (*ToolBridgeBundle, string, error) {
	t := strings.ToLower(strings.TrimSpace(tool))
	switch t {
	case "ida", "ghidra", "jadx":
	default:
		return nil, "", fmt.Errorf("unsupported bridge tool %q (expected ida, ghidra, or jadx)", tool)
	}

	targetID := ""
	symMap := make(map[string]BridgeSymbol)
	var bookmarks []BridgeBookmark

	if g != nil {
		targetID = g.TargetID()
		for _, n := range g.Nodes() {
			sem := metaString(n.Meta, "semantic_name")
			sum := metaString(n.Meta, "summary")
			rev := metaBool(n.Meta, "symbol_reviewed") || metaBool(n.Meta, "human_reviewed")
			if sem != "" || rev {
				bs := BridgeSymbol{
					ID:           n.ID,
					Addr:         n.Addr,
					OriginalName: n.Name,
					SemanticName: firstNonEmpty(sem, n.Name),
					Comment:      sum,
					Reviewed:     rev,
					Source:       firstNonEmpty(metaString(n.Meta, "source"), "revlab"),
				}
				symMap[bridgeSymbolKey(bs)] = bs
			}
			if n.Addr != "" && (rev || n.HitCount > 0 || InferLayer(n) == LayerBridge || metaBool(n.Meta, "is_server_rpc")) {
				bookmarks = append(bookmarks, BridgeBookmark{
					Addr:     n.Addr,
					Label:    nodeDisplayName(n),
					Comment:  sum,
					Category: string(InferLayer(n)),
				})
			}
		}
	}

	for _, s := range symbols {
		if strings.TrimSpace(s.SemanticName) == "" && strings.TrimSpace(s.OriginalName) == "" && strings.TrimSpace(s.Addr) == "" {
			continue
		}
		symMap[bridgeSymbolKey(s)] = s
	}

	mergedSyms := make([]BridgeSymbol, 0, len(symMap))
	for _, s := range symMap {
		mergedSyms = append(mergedSyms, s)
	}
	sort.Slice(mergedSyms, func(i, j int) bool {
		return bridgeSymbolKey(mergedSyms[i]) < bridgeSymbolKey(mergedSyms[j])
	})
	sort.Slice(bookmarks, func(i, j int) bool {
		if bookmarks[i].Addr != bookmarks[j].Addr {
			return bookmarks[i].Addr < bookmarks[j].Addr
		}
		return bookmarks[i].Label < bookmarks[j].Label
	})

	bundle := &ToolBridgeBundle{
		Tool:       t,
		TargetID:   targetID,
		ExportedAt: time.Now().UTC(),
		Symbols:    mergedSyms,
		Bookmarks:  bookmarks,
	}

	script := renderToolBridgeScript(bundle)
	return bundle, script, nil
}

// bridgeSymbolIdentAndComment resolves a safe ASCII identifier for disassembler
// set_name / createLabel calls while preserving Unicode/Chinese semantic_name
// in repeatable/plate comments so non-ASCII labels are never mangled to "____".
func bridgeSymbolIdentAndComment(s BridgeSymbol, rvaHex string) (asciiIdent string, fullComment string) {
	rawSem := stripControlChars(s.SemanticName)
	rawCmt := stripControlChars(s.Comment)

	hasNonASCII := false
	for _, r := range rawSem {
		if r > 0x7f {
			hasNonASCII = true
			break
		}
	}

	if !hasNonASCII {
		cand := sanitizeCIdent(rawSem)
		if strings.Trim(cand, "_") != "" {
			asciiIdent = cand
		}
	} else {
		// Preserve full Unicode semantic_name in comment and synthesize a valid ASCII identifier.
		var slug strings.Builder
		lastUnderscore := false
		for _, r := range rawSem {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				slug.WriteRune(r)
				lastUnderscore = false
			} else if !lastUnderscore && slug.Len() > 0 {
				slug.WriteByte('_')
				lastUnderscore = true
			}
		}
		asciiSlug := strings.Trim(slug.String(), "_")
		if len(asciiSlug) > 32 {
			asciiSlug = asciiSlug[:32]
		}
		rvaTok := strings.TrimPrefix(strings.ToLower(rvaHex), "0x")
		if rvaTok == "" {
			rvaTok = "sym"
		}
		if asciiSlug != "" {
			asciiIdent = fmt.Sprintf("revlab_%s_%s", rvaTok, asciiSlug)
		} else {
			asciiIdent = fmt.Sprintf("revlab_%s", rvaTok)
		}
	}

	switch {
	case hasNonASCII && rawSem != "" && rawCmt != "":
		fullComment = rawSem + " | " + rawCmt
	case hasNonASCII && rawSem != "":
		fullComment = rawSem
	default:
		fullComment = rawCmt
	}
	return asciiIdent, fullComment
}

func renderToolBridgeScript(b *ToolBridgeBundle) string {
	var sb strings.Builder
	safeTargetID := stripControlChars(b.TargetID)
	switch b.Tool {
	case "ida":
		sb.WriteString("# ARTEX RevLab -> IDA Pro Sync Script\n")
		sb.WriteString("import idc\nimport ida_name\nimport ida_funcs\nimport ida_nalt\n\n")
		fmt.Fprintf(&sb, "TARGET_ID = %s\n\n", pyStringLiteral(safeTargetID))
		sb.WriteString("def apply_revlab_symbols():\n")
		emitted := false
		for _, s := range b.Symbols {
			origName := stripControlChars(s.OriginalName)
			if s.Addr != "" {
				addrExpr := pythonAddrExpr(s.Addr)
				if addrExpr == "" {
					fmt.Fprintf(&sb, "    # skipped invalid address for symbol %s\n", stripControlChars(firstNonEmpty(s.OriginalName, s.ID, s.SemanticName)))
					continue
				}
				semIdent, comment := bridgeSymbolIdentAndComment(s, addrExpr)
				emitted = true
				fmt.Fprintf(&sb, "    ea = ida_nalt.get_imagebase() + %s\n", addrExpr)
				if semIdent != "" {
					fmt.Fprintf(&sb, "    idc.set_name(ea, %s, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)\n", pyStringLiteral(semIdent))
				}
				if comment != "" {
					fmt.Fprintf(&sb, "    idc.set_func_cmt(ea, %s, 1)\n", pyStringLiteral(comment))
				}
			} else if origName != "" {
				semIdent, comment := bridgeSymbolIdentAndComment(s, "")
				if semIdent == "" && comment == "" {
					continue
				}
				emitted = true
				fmt.Fprintf(&sb, "    ea = idc.get_name_ea_simple(%s)\n", pyStringLiteral(origName))
				sb.WriteString("    if ea != idc.BADADDR:\n")
				if semIdent != "" {
					fmt.Fprintf(&sb, "        idc.set_name(ea, %s, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)\n", pyStringLiteral(semIdent))
				}
				if comment != "" {
					fmt.Fprintf(&sb, "        idc.set_func_cmt(ea, %s, 1)\n", pyStringLiteral(comment))
				}
			}
		}
		for _, bm := range b.Bookmarks {
			addrExpr := pythonAddrExpr(bm.Addr)
			if addrExpr == "" {
				fmt.Fprintf(&sb, "    # skipped invalid bookmark address for %s\n", stripControlChars(bm.Label))
				continue
			}
			emitted = true
			text := stripControlChars(fmt.Sprintf("[RevLab:%s] %s %s", bm.Category, bm.Label, bm.Comment))
			fmt.Fprintf(&sb, "    idc.set_cmt(ida_nalt.get_imagebase() + %s, %s, 1)\n", addrExpr, pyStringLiteral(text))
		}
		if !emitted {
			sb.WriteString("    pass\n")
		}
		sb.WriteString("\nif __name__ == '__main__':\n    apply_revlab_symbols()\n")

	case "ghidra":
		sb.WriteString("# ARTEX RevLab -> Ghidra Sync Script (Jython/PyGhidra)\n")
		sb.WriteString("from ghidra.program.model.symbol import SourceType\n\n")
		fmt.Fprintf(&sb, "# Target: %s\n", safeTargetID)
		sb.WriteString("sym_table = currentProgram.getSymbolTable()\n")
		sb.WriteString("bm_mgr = currentProgram.getBookmarkManager()\n\n")
		for _, s := range b.Symbols {
			if s.Addr != "" {
				addrExpr := pythonAddrExpr(s.Addr)
				if addrExpr == "" {
					fmt.Fprintf(&sb, "# skipped invalid address for symbol %s\n", stripControlChars(firstNonEmpty(s.OriginalName, s.ID, s.SemanticName)))
					continue
				}
				semIdent, comment := bridgeSymbolIdentAndComment(s, addrExpr)
				fmt.Fprintf(&sb, "addr = currentProgram.getImageBase().add(%s)\n", addrExpr)
				if semIdent != "" {
					fmt.Fprintf(&sb, "sym_table.createLabel(addr, %s, SourceType.USER_DEFINED)\n", pyStringLiteral(semIdent))
				}
				if comment != "" {
					fmt.Fprintf(&sb, "setPlateComment(addr, %s)\n", pyStringLiteral(comment))
				}
			}
		}
		for _, bm := range b.Bookmarks {
			addrExpr := pythonAddrExpr(bm.Addr)
			if addrExpr == "" {
				fmt.Fprintf(&sb, "# skipped invalid bookmark address for %s\n", stripControlChars(bm.Label))
				continue
			}
			cat := stripControlChars(firstNonEmpty(bm.Category, "RevLab"))
			desc := stripControlChars(firstNonEmpty(bm.Comment, bm.Label))
			fmt.Fprintf(&sb, "bm_mgr.setBookmark(currentProgram.getImageBase().add(%s), 'Analysis', %s, %s)\n",
				addrExpr, pyStringLiteral(cat), pyStringLiteral(desc))
		}

	case "jadx":
		sb.WriteString("# ARTEX RevLab -> JADX Rename Mapping (.jobf compatible)\n")
		fmt.Fprintf(&sb, "# Target: %s\n", safeTargetID)
		for _, s := range b.Symbols {
			orig := stripControlChars(firstNonEmpty(s.OriginalName, s.ID))
			semIdent, comment := bridgeSymbolIdentAndComment(s, pythonAddrExpr(s.Addr))
			if orig != "" && semIdent != "" {
				fmt.Fprintf(&sb, "m %s = %s\n", orig, semIdent)
			}
			if comment != "" {
				fmt.Fprintf(&sb, "# comment %s: %s\n", orig, comment)
			}
		}
	}
	return sb.String()
}

// stripControlChars removes CR/LF/NUL/control characters and Unicode line
// separators so untrusted metadata can never break out of single-line comments
// or mapping lines.
func stripControlChars(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			continue
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// pyStringLiteral safely quotes a string as a Python string literal with all
// control characters and quotes escaped.
func pyStringLiteral(s string) string {
	return strconv.Quote(stripControlChars(s))
}

func pythonAddrExpr(addr string) string {
	if norm := normalizeHexAddr(addr); norm != "" {
		return norm
	}
	trimmed := strings.TrimSpace(addr)
	if trimmed != "" {
		if v, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
			return fmt.Sprintf("0x%x", v)
		}
	}
	return ""
}

func bridgeSymbolKey(s BridgeSymbol) string {
	if id := NormalizeNodeID(s.ID); id != "" {
		return "id:" + id
	}
	if addr := normalizeHexAddr(s.Addr); addr != "" {
		return "addr:" + addr
	}
	return "name:" + NormalizeJNIDescriptor(strings.TrimSpace(s.OriginalName))
}

// PreviewToolBridgeImport compares incoming symbols against existing mappings
// without mutating state. Existing human-reviewed symbols (Reviewed == true)
// are ALWAYS routed to Conflicts with ProtectedReviewed=true and never placed
// in ToUpdate.
func PreviewToolBridgeImport(existing []BridgeSymbol, incoming ToolBridgeBundle) (*BridgeSyncPreview, error) {
	t := strings.ToLower(strings.TrimSpace(incoming.Tool))
	if t == "" {
		t = "unknown"
	}

	preview := &BridgeSyncPreview{
		Tool:      t,
		ToAdd:     []BridgeSymbol{},
		ToUpdate:  []BridgeSymbol{},
		Conflicts: []BridgeConflict{},
	}

	// Build multi-key lookup into existing symbols (ID, normalized Addr, OriginalName).
	byKey := make(map[string]BridgeSymbol, len(existing)*2)
	for _, ex := range existing {
		if id := NormalizeNodeID(ex.ID); id != "" {
			byKey["id:"+id] = ex
		}
		if addr := normalizeHexAddr(ex.Addr); addr != "" {
			byKey["addr:"+addr] = ex
		}
		if orig := NormalizeJNIDescriptor(strings.TrimSpace(ex.OriginalName)); orig != "" {
			byKey["name:"+orig] = ex
		}
	}

	findExisting := func(inc BridgeSymbol) (BridgeSymbol, string, bool) {
		if id := NormalizeNodeID(inc.ID); id != "" {
			if ex, ok := byKey["id:"+id]; ok {
				return ex, "id:" + id, true
			}
		}
		if addr := normalizeHexAddr(inc.Addr); addr != "" {
			if ex, ok := byKey["addr:"+addr]; ok {
				return ex, "addr:" + addr, true
			}
		}
		if orig := NormalizeJNIDescriptor(strings.TrimSpace(inc.OriginalName)); orig != "" {
			if ex, ok := byKey["name:"+orig]; ok {
				return ex, "name:" + orig, true
			}
		}
		return BridgeSymbol{}, bridgeSymbolKey(inc), false
	}

	for _, inc := range incoming.Symbols {
		if strings.TrimSpace(inc.ID) == "" && strings.TrimSpace(inc.Addr) == "" && strings.TrimSpace(inc.OriginalName) == "" {
			continue
		}
		ex, key, found := findExisting(inc)
		if !found {
			preview.ToAdd = append(preview.ToAdd, inc)
			continue
		}
		sameName := strings.TrimSpace(ex.SemanticName) == strings.TrimSpace(inc.SemanticName)
		sameComment := strings.TrimSpace(ex.Comment) == strings.TrimSpace(inc.Comment)
		if sameName && (sameComment || strings.TrimSpace(inc.Comment) == "") {
			preview.Unchanged++
			continue
		}

		// Hard rule: never overwrite human-reviewed symbols without explicit force.
		if ex.Reviewed {
			preview.Conflicts = append(preview.Conflicts, BridgeConflict{
				Key:               key,
				Existing:          ex,
				Incoming:          inc,
				Reason:            "existing symbol is human-reviewed and protected from overwrite",
				ProtectedReviewed: true,
			})
			continue
		}

		if strings.TrimSpace(ex.SemanticName) != "" &&
			strings.TrimSpace(inc.SemanticName) != "" &&
			!sameName &&
			strings.EqualFold(strings.TrimSpace(ex.Source), "human") {
			preview.Conflicts = append(preview.Conflicts, BridgeConflict{
				Key:               key,
				Existing:          ex,
				Incoming:          inc,
				Reason:            "existing human-authored symbol differs from incoming bridge symbol",
				ProtectedReviewed: false,
			})
			continue
		}

		preview.ToUpdate = append(preview.ToUpdate, inc)
	}

	return preview, nil
}

// ---------- Flutter / Dart Blutter AOT Adapter ----------

// BlutterOptions configures optional module and platform resolution hints for
// ImportFlutterBlutter.
type BlutterOptions struct {
	ModuleName string
	Platform   string
	TargetKind string
}

type blutterMethod struct {
	Name       string   `json:"name"`
	Class      string   `json:"class,omitempty"`
	Library    string   `json:"library,omitempty"`
	Package    string   `json:"package,omitempty"`
	Offset     flexAddr `json:"offset,omitempty"`
	Address    flexAddr `json:"address,omitempty"`
	CodeOffset flexAddr `json:"code_offset,omitempty"`
	Size       int      `json:"size,omitempty"`
	Signature  string   `json:"signature,omitempty"`
	Calls      []string `json:"calls,omitempty"`
	Callees    []string `json:"callees,omitempty"`
	Strings    []string `json:"strings,omitempty"`
}

type blutterClass struct {
	Name      string          `json:"name"`
	Library   string          `json:"library,omitempty"`
	Package   string          `json:"package,omitempty"`
	Super     string          `json:"super,omitempty"`
	Methods   []blutterMethod `json:"methods,omitempty"`
	Functions []blutterMethod `json:"functions,omitempty"`
}

type blutterPayload struct {
	ModuleName   string `json:"module_name,omitempty"`
	Module       string `json:"module,omitempty"`
	Binary       string `json:"binary,omitempty"`
	Platform     string `json:"platform,omitempty"`
	DartVersion  string `json:"dart_version,omitempty"`
	SnapshotHash string `json:"snapshot_hash,omitempty"`
	Libraries    []struct {
		URI       string          `json:"uri"`
		Name      string          `json:"name"`
		Classes   []blutterClass  `json:"classes,omitempty"`
		Functions []blutterMethod `json:"functions,omitempty"`
		Methods   []blutterMethod `json:"methods,omitempty"`
	} `json:"libraries,omitempty"`
	Classes    []blutterClass  `json:"classes,omitempty"`
	Methods    []blutterMethod `json:"methods,omitempty"`
	Functions  []blutterMethod `json:"functions,omitempty"`
	ObjectPool []struct {
		Offset flexAddr `json:"offset,omitempty"`
		Index  int      `json:"index,omitempty"`
		Type   string   `json:"type,omitempty"`
		Value  string   `json:"value,omitempty"`
	} `json:"object_pool,omitempty"`
}

func resolveBlutterModuleName(g *Graph, payload blutterPayload, opts BlutterOptions) string {
	for _, cand := range []string{opts.ModuleName, payload.ModuleName, payload.Module, payload.Binary} {
		if s := strings.TrimSpace(cand); s != "" {
			return s
		}
	}
	hint := strings.ToLower(strings.TrimSpace(opts.Platform + " " + opts.TargetKind + " " + payload.Platform))
	switch {
	case strings.Contains(hint, "ios") || strings.Contains(hint, "macos") || strings.Contains(hint, "ipa") || strings.Contains(hint, "macho") || strings.Contains(hint, "darwin"):
		return "App.framework/App"
	}
	if g != nil {
		for _, known := range []string{"App.framework/App", "libapp.so"} {
			if _, ok := g.Node("module:" + known); ok {
				return known
			}
		}
	}
	return "libapp.so"
}

func blutterMethodOffset(m blutterMethod) string {
	for _, cand := range []flexAddr{m.Offset, m.CodeOffset, m.Address} {
		if s := normalizeHexAddr(string(cand)); s != "" && s != "0x0" {
			return s
		}
	}
	return ""
}

// ImportFlutterBlutter imports Flutter AOT Dart classes, methods, code offsets,
// and object-pool strings produced by Blutter into g with LangDart nodes and
// dynamic libapp.so / App.framework/App native module attribution.
func ImportFlutterBlutter(g *Graph, jsonData []byte, opts BlutterOptions) (*AdapterImportResult, error) {
	if g == nil {
		return nil, errors.New("target graph is required")
	}
	if len(strings.TrimSpace(string(jsonData))) == 0 {
		return nil, errors.New("blutter JSON payload is empty")
	}
	var payload blutterPayload
	if err := json.Unmarshal(jsonData, &payload); err != nil {
		return nil, fmt.Errorf("parse blutter JSON: %w", err)
	}

	res := &AdapterImportResult{Adapter: "blutter"}
	moduleName := resolveBlutterModuleName(g, payload, opts)
	moduleID := "module:" + moduleName

	var allMethods []blutterMethod
	addClass := func(c blutterClass, defaultLib string) {
		clsName := strings.TrimSpace(c.Name)
		lib := strings.TrimSpace(c.Library)
		if lib == "" {
			lib = strings.TrimSpace(c.Package)
		}
		if lib == "" {
			lib = defaultLib
		}
		for _, m := range append(append([]blutterMethod(nil), c.Methods...), c.Functions...) {
			if strings.TrimSpace(m.Class) == "" {
				m.Class = clsName
			}
			if strings.TrimSpace(m.Library) == "" {
				m.Library = lib
			}
			allMethods = append(allMethods, m)
		}
	}
	for _, lib := range payload.Libraries {
		libName := strings.TrimSpace(lib.URI)
		if libName == "" {
			libName = strings.TrimSpace(lib.Name)
		}
		for _, c := range lib.Classes {
			addClass(c, libName)
		}
		for _, m := range append(append([]blutterMethod(nil), lib.Functions...), lib.Methods...) {
			if strings.TrimSpace(m.Library) == "" {
				m.Library = libName
			}
			allMethods = append(allMethods, m)
		}
	}
	for _, c := range payload.Classes {
		addClass(c, "")
	}
	allMethods = append(allMethods, payload.Methods...)
	allMethods = append(allMethods, payload.Functions...)

	var nodes []Node
	var edges []Edge
	if len(allMethods) > 0 || len(payload.ObjectPool) > 0 {
		modMeta := map[string]any{
			"layer":   string(LayerNative),
			"source":  "adapter",
			"adapter": "blutter",
		}
		if payload.DartVersion != "" {
			modMeta["dart_version"] = strings.TrimSpace(payload.DartVersion)
		}
		if payload.SnapshotHash != "" {
			modMeta["snapshot_hash"] = strings.TrimSpace(payload.SnapshotHash)
		}
		nodes = append(nodes, Node{
			ID:   moduleID,
			Name: moduleName,
			Lang: LangNative,
			Pkg:  moduleName,
			Meta: modMeta,
		})
	}

	methodIDByKey := make(map[string]string, len(allMethods)*2)
	seenIDs := make(map[string]int, len(allMethods))
	type pendingCall struct {
		srcID   string
		callees []string
	}
	var pendingCalls []pendingCall

	for idx, m := range allMethods {
		mName := strings.TrimSpace(m.Name)
		clsName := strings.TrimSpace(m.Class)
		libName := strings.TrimSpace(m.Library)
		if libName == "" {
			libName = strings.TrimSpace(m.Package)
		}
		off := blutterMethodOffset(m)
		if mName == "" && off == "" {
			continue
		}
		if mName == "" {
			mName = "dart_fn_" + off
		}
		displayName := mName
		if clsName != "" && !strings.HasPrefix(mName, clsName+".") {
			displayName = clsName + "." + mName
		}
		pkg := libName
		if pkg == "" {
			pkg = clsName
		}
		if pkg == "" {
			pkg = moduleName
		}
		baseTok := sanitizeIDToken(displayName)
		if libName != "" {
			baseTok = sanitizeIDToken(libName) + "::" + baseTok
		}
		dartID := "dart:" + baseTok
		seenIDs[dartID]++
		if seenIDs[dartID] > 1 {
			if off != "" {
				dartID = dartID + "@" + off
			} else {
				dartID = fmt.Sprintf("%s#%d", dartID, idx)
			}
		}

		meta := map[string]any{
			"layer":       string(LayerApp),
			"source":      "adapter",
			"adapter":     "blutter",
			"module_name": moduleName,
		}
		if clsName != "" {
			meta["class_name"] = clsName
		}
		if libName != "" {
			meta["library"] = libName
		}
		if sig := strings.TrimSpace(m.Signature); sig != "" {
			meta["signature"] = sig
		}
		if m.Size > 0 {
			meta["code_size"] = m.Size
		}
		if payload.DartVersion != "" {
			meta["dart_version"] = strings.TrimSpace(payload.DartVersion)
		}
		if len(m.Strings) > 0 {
			meta["string_xrefs"] = append([]string(nil), m.Strings...)
		}

		nodes = append(nodes, Node{
			ID:   dartID,
			Name: displayName,
			Lang: LangDart,
			Pkg:  pkg,
			Addr: off,
			Meta: meta,
		})
		res.SymbolsImported++

		methodIDByKey[displayName] = dartID
		methodIDByKey[mName] = dartID
		if off != "" {
			methodIDByKey[off] = dartID
			nativeID := fmt.Sprintf("native:%s!%s", sanitizeIDToken(moduleName), off)
			nodes = append(nodes, Node{
				ID:   nativeID,
				Name: displayName,
				Lang: LangNative,
				Pkg:  moduleName,
				Addr: off,
				Meta: map[string]any{
					"layer":       string(LayerNative),
					"source":      "adapter",
					"adapter":     "blutter",
					"module_name": moduleName,
					"dart_method": displayName,
				},
			})
			edges = append(edges,
				Edge{
					SrcID:      dartID,
					DstID:      nativeID,
					Kind:       EdgeStatic,
					SampleArgs: "blutter_offset=" + off,
					Meta:       map[string]any{"link_kind": "blutter_aot_offset", "module_name": moduleName},
				},
				Edge{SrcID: nativeID, DstID: moduleID, Kind: EdgeStatic},
			)
		} else {
			edges = append(edges, Edge{SrcID: dartID, DstID: moduleID, Kind: EdgeStatic})
		}

		callees := append(append([]string(nil), m.Calls...), m.Callees...)
		if len(callees) > 0 {
			pendingCalls = append(pendingCalls, pendingCall{srcID: dartID, callees: callees})
		}
	}

	// Wire intra-Dart call edges declared in Blutter output.
	for _, pc := range pendingCalls {
		for _, rawCallee := range pc.callees {
			c := strings.TrimSpace(rawCallee)
			if c == "" {
				continue
			}
			dstID := methodIDByKey[c]
			if dstID == "" {
				if norm := normalizeHexAddr(c); norm != "" {
					dstID = methodIDByKey[norm]
				}
			}
			if dstID == "" {
				dstID = "dart:" + sanitizeIDToken(c)
				nodes = append(nodes, Node{
					ID:   dstID,
					Name: c,
					Lang: LangDart,
					Pkg:  moduleName,
					Meta: map[string]any{
						"layer":       string(LayerApp),
						"source":      "adapter",
						"adapter":     "blutter",
						"module_name": moduleName,
					},
				})
			}
			if dstID != pc.srcID {
				edges = append(edges, Edge{SrcID: pc.srcID, DstID: dstID, Kind: EdgeStatic})
			}
		}
	}

	// Capture object-pool strings as static evidence on the module node.
	if len(payload.ObjectPool) > 0 {
		poolStrs := make([]string, 0, min(len(payload.ObjectPool), 64))
		for _, item := range payload.ObjectPool {
			v := strings.TrimSpace(item.Value)
			if v == "" {
				continue
			}
			if len(poolStrs) < 64 {
				poolStrs = append(poolStrs, v)
			}
		}
		if len(poolStrs) > 0 && len(nodes) > 0 {
			nodes[0].Meta["static_evidence"] = poolStrs
		}
	}

	beforeNodes := g.NodeCount()
	beforeEdges := g.EdgeCount()
	g.MergeStatic(nodes, edges)
	res.NodesAdded = g.NodeCount() - beforeNodes
	res.EdgesAdded = g.EdgeCount() - beforeEdges
	if res.NodesAdded < 0 {
		res.NodesAdded = 0
	}
	if res.EdgesAdded < 0 {
		res.EdgesAdded = 0
	}
	return res, nil
}
