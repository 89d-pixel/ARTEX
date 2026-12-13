package callgraph

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TraceCapture captures runtime execution hits and/or basic-block coverage
// during one observation phase ("baseline" or "triggered").
type TraceCapture struct {
	Phase      string       `json:"phase"` // baseline | triggered
	Hits       []DynamicHit `json:"hits,omitempty"`
	Blocks     []string     `json:"blocks,omitempty"`
	CapturedAt time.Time    `json:"captured_at,omitempty"`
	Note       string       `json:"note,omitempty"`
}

// DiffCandidate represents a ranked candidate function/node localized by
// comparing triggered execution against a baseline capture (T \ B + high lift).
type DiffCandidate struct {
	NodeID          string    `json:"node_id"`
	Name            string    `json:"name"`
	Layer           NodeLayer `json:"layer"`
	TriggeredHits   int64     `json:"triggered_hits"`
	BaselineHits    int64     `json:"baseline_hits"`
	LiftRatio       float64   `json:"lift_ratio"`
	Score           float64   `json:"score"`
	Reason          string    `json:"reason"`
	ExclusiveBlocks []string  `json:"exclusive_blocks,omitempty"`
}

// ComputeActionDiff computes triggered \ baseline (plus high-lift nodes seen
// sparsely in baseline) and ranks candidates by localization score.
func ComputeActionDiff(g *Graph, baseline, triggered TraceCapture) []DiffCandidate {
	type nodeAcc struct {
		triggeredHits int64
		baselineHits  int64
		fallbackName  string
		fallbackLang  MethodLang
		fallbackPkg   string
		blocks        []string
	}

	accs := make(map[string]*nodeAcc)
	getAcc := func(id string) *nodeAcc {
		a, ok := accs[id]
		if !ok {
			a = &nodeAcc{}
			accs[id] = a
		}
		return a
	}

	accumulate := func(hits []DynamicHit, isTriggered bool) {
		for _, h := range hits {
			srcID := NormalizeNodeID(h.SrcID)
			dstID := NormalizeNodeID(h.DstID)
			srcName := NormalizeJNIDescriptor(h.SrcName)
			dstName := NormalizeJNIDescriptor(h.DstName)
			c := clampHitCount(h.Count)
			if srcID != "" {
				a := getAcc(srcID)
				if isTriggered {
					a.triggeredHits = addHitCount(a.triggeredHits, c)
				} else {
					a.baselineHits = addHitCount(a.baselineHits, c)
				}
				if a.fallbackName == "" && srcName != "" {
					a.fallbackName = srcName
				}
				if a.fallbackLang == "" && h.SrcLang != "" {
					a.fallbackLang = h.SrcLang
				}
				if a.fallbackPkg == "" && h.SrcPkg != "" {
					a.fallbackPkg = h.SrcPkg
				}
			}
			if dstID != "" && dstID != srcID {
				a := getAcc(dstID)
				if isTriggered {
					a.triggeredHits = addHitCount(a.triggeredHits, c)
				} else {
					a.baselineHits = addHitCount(a.baselineHits, c)
				}
				if a.fallbackName == "" && dstName != "" {
					a.fallbackName = dstName
				}
				if a.fallbackLang == "" && h.DstLang != "" {
					a.fallbackLang = h.DstLang
				}
				if a.fallbackPkg == "" && h.DstPkg != "" {
					a.fallbackPkg = h.DstPkg
				}
			}
		}
	}

	accumulate(baseline.Hits, false)
	accumulate(triggered.Hits, true)

	// Index graph nodes by ID and address for block resolution & metadata enrichment.
	nodeByID := make(map[string]Node)
	nodeByAddr := make(map[string]Node)
	if g != nil {
		for _, n := range g.Nodes() {
			nodeByID[n.ID] = n
			if a := normalizeHexAddr(n.Addr); a != "" {
				nodeByAddr[a] = n
			}
		}
	}

	// Compute exclusive basic blocks: triggered.Blocks \ baseline.Blocks.
	baseBlocks := make(map[string]bool, len(baseline.Blocks))
	for _, b := range baseline.Blocks {
		if b = strings.TrimSpace(b); b != "" {
			baseBlocks[b] = true
		}
	}
	seenTrigBlock := make(map[string]bool, len(triggered.Blocks))
	for _, b := range triggered.Blocks {
		b = strings.TrimSpace(b)
		if b == "" || baseBlocks[b] || seenTrigBlock[b] {
			continue
		}
		seenTrigBlock[b] = true
		ownerID := resolveBlockOwner(b, nodeByID, nodeByAddr)
		a := getAcc(ownerID)
		a.blocks = append(a.blocks, b)
	}

	const minLiftRatio = 2.0
	candidates := make([]DiffCandidate, 0, len(accs))
	for id, a := range accs {
		if a.triggeredHits == 0 && len(a.blocks) == 0 {
			continue
		}
		sort.Strings(a.blocks)

		var (
			lift   float64
			score  float64
			reason string
		)

		switch {
		case a.baselineHits == 0 && a.triggeredHits > 0:
			// Strictly in triggered \ baseline.
			lift = float64(a.triggeredHits)
			score = 100.0 + 12.0*math.Log1p(float64(a.triggeredHits))
			reason = fmt.Sprintf("exclusive to triggered capture (%d hits, 0 baseline)", a.triggeredHits)
			if len(a.blocks) > 0 {
				score += 5.0 * float64(minInt(len(a.blocks), 10))
				reason += fmt.Sprintf(" + %d exclusive block(s)", len(a.blocks))
			}
		case a.baselineHits == 0 && len(a.blocks) > 0:
			// Exclusive coverage blocks even without explicit function-level hit.
			lift = float64(len(a.blocks))
			score = 75.0 + 6.0*float64(minInt(len(a.blocks), 10))
			reason = fmt.Sprintf("exclusive basic-block coverage (%d block(s))", len(a.blocks))
		default:
			lift = float64(a.triggeredHits) / float64(a.baselineHits)
			if lift < minLiftRatio && len(a.blocks) == 0 {
				continue
			}
			cappedLift := math.Min(lift, 20.0)
			delta := a.triggeredHits - a.baselineHits
			if delta < 0 {
				delta = 0
			}
			score = 35.0 + 25.0*(cappedLift/20.0) + 6.0*math.Log1p(float64(delta))
			if len(a.blocks) > 0 {
				score += 5.0 * float64(minInt(len(a.blocks), 10))
			}
			reason = fmt.Sprintf("high lift ratio %.2fx (%d triggered vs %d baseline)", lift, a.triggeredHits, a.baselineHits)
			if len(a.blocks) > 0 {
				reason += fmt.Sprintf(" + %d exclusive block(s)", len(a.blocks))
			}
		}

		// Enrich with graph node metadata and layer relevance boost.
		n, ok := nodeByID[id]
		name := a.fallbackName
		var layer NodeLayer
		if ok {
			name = nodeDisplayName(n)
			layer = InferLayer(n)
		} else {
			if name == "" {
				name = id
			}
			layer = InferLayer(Node{ID: id, Name: name, Lang: a.fallbackLang, Pkg: a.fallbackPkg})
		}

		switch layer {
		case LayerBridge, LayerNative:
			score += 6.0
		case LayerSink:
			score += 4.0
		case LayerApp:
			score += 3.0
		}

		candidates = append(candidates, DiffCandidate{
			NodeID:          id,
			Name:            name,
			Layer:           layer,
			TriggeredHits:   a.triggeredHits,
			BaselineHits:    a.baselineHits,
			LiftRatio:       math.Round(lift*100) / 100,
			Score:           math.Round(score*100) / 100,
			Reason:          reason,
			ExclusiveBlocks: a.blocks,
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Score != candidates[j].Score {
			return candidates[i].Score > candidates[j].Score
		}
		if candidates[i].TriggeredHits != candidates[j].TriggeredHits {
			return candidates[i].TriggeredHits > candidates[j].TriggeredHits
		}
		return candidates[i].NodeID < candidates[j].NodeID
	})
	return candidates
}

func resolveBlockOwner(block string, nodeByID, nodeByAddr map[string]Node) string {
	// Convention 1: "<nodeID>@<blockAddr>" (use LastIndexByte so node IDs
	// containing '@' do not truncate prematurely).
	if idx := strings.LastIndexByte(block, '@'); idx > 0 {
		prefix := NormalizeNodeID(block[:idx])
		if prefix != "" {
			if _, ok := nodeByID[prefix]; ok {
				return prefix
			}
			return prefix
		}
	}
	// Convention 2: exact node ID or address match.
	normBlock := NormalizeNodeID(block)
	if _, ok := nodeByID[normBlock]; ok {
		return normBlock
	}
	if norm := normalizeHexAddr(block); norm != "" {
		if n, ok := nodeByAddr[norm]; ok {
			return n.ID
		}
	}
	// Convention 3: "<module>+<offset>"
	if mod, _, ok := strings.Cut(block, "+"); ok && mod != "" {
		if _, exists := nodeByID["module:"+mod]; exists {
			return "module:" + mod
		}
		return "block:" + mod
	}
	return "block:" + block
}

// PacketBacktrace links an observed network packet back to the call stack
// frames that produced or handled it. StackFrames are ordered innermost-first
// (frame[0] closest to the socket/TLS call, frame[N-1] outermost caller).
type PacketBacktrace struct {
	PacketID       string    `json:"packet_id"`
	Direction      string    `json:"direction"` // outbound | inbound
	Protocol       string    `json:"protocol"`
	Endpoint       string    `json:"endpoint"`
	PayloadPreview string    `json:"payload_preview,omitempty"`
	ThreadID       string    `json:"thread_id,omitempty"`
	StackFrames    []string  `json:"stack_frames"`
	Timestamp      time.Time `json:"timestamp,omitempty"`
}

// CorrelatePacketBacktrace resolves stack frames against existing nodes in g
// (synthesizing missing frame nodes cleanly), connects adjacent caller -> callee
// frames with EdgeDataFlow, and connects the innermost frame to the network
// endpoint sink with EdgeNetwork.
func CorrelatePacketBacktrace(g *Graph, bt PacketBacktrace) (matchedNodeIDs []string, addedEdges int) {
	if g == nil || len(bt.StackFrames) == 0 {
		return nil, 0
	}
	ts := bt.Timestamp.UTC()
	if bt.Timestamp.IsZero() {
		ts = time.Now().UTC()
	}

	existing := g.Nodes()
	resolved := make([]string, 0, len(bt.StackFrames))
	seenFrame := make(map[string]bool)
	var newNodes []Node

	for _, rawFrame := range bt.StackFrames {
		frame := strings.TrimSpace(rawFrame)
		if frame == "" {
			continue
		}
		nodeID, found := matchFrameToNode(frame, existing)
		if !found {
			n := synthesizeFrameNode(frame, bt)
			nodeID = n.ID
			newNodes = append(newNodes, n)
			existing = append(existing, n)
		}
		if !seenFrame[nodeID] {
			seenFrame[nodeID] = true
			resolved = append(resolved, nodeID)
		}
	}
	if len(resolved) == 0 {
		return nil, 0
	}

	// Ensure network endpoint sink node.
	endpoint := strings.TrimSpace(bt.Endpoint)
	sinkID := "sink:network"
	if endpoint != "" {
		if _, ok := g.Node(sinkID); !ok {
			sinkID = "sink:network:" + sanitizeIDToken(endpoint)
		}
	}
	sample := formatPacketSample(bt)
	sinkNode := Node{
		ID:   sinkID,
		Name: "network:" + firstNonEmpty(endpoint, bt.Protocol, "endpoint"),
		Lang: LangNative,
		Meta: map[string]any{
			"layer":           string(LayerSink),
			"behavior":        string(BehaviorNetwork),
			"is_sink":         true,
			"process_zone":    "remote_endpoint",
			"source":          "packet_backtrace",
			"trace_samples":   []string{sample},
			"static_evidence": compactStrings([]string{endpoint}),
		},
	}
	newNodes = append(newNodes, sinkNode)

	if len(newNodes) > 0 {
		g.Merge(newNodes, nil)
	}

	// Build directed call edges: outermost -> ... -> innermost (EdgeDataFlow),
	// and innermost -> network sink (EdgeNetwork).
	var hits []DynamicHit
	for i := len(resolved) - 1; i > 0; i-- {
		hits = append(hits, DynamicHit{
			SrcID:      resolved[i],
			DstID:      resolved[i-1],
			Kind:       EdgeDataFlow,
			Count:      1,
			Timestamp:  ts,
			SampleArgs: sample,
		})
	}
	hits = append(hits, DynamicHit{
		SrcID:      resolved[0],
		DstID:      sinkID,
		Kind:       EdgeNetwork,
		Count:      1,
		Timestamp:  ts,
		SampleArgs: sample,
	})

	summary := g.ApplyDynamicHits(hits)
	addedEdges = summary.EdgesAdded

	// Record packet trace sample on the matched frame nodes.
	enrich := make([]Node, 0, len(resolved))
	for _, id := range resolved {
		enrich = append(enrich, Node{
			ID: id,
			Meta: map[string]any{
				"trace_samples": []string{sample},
			},
		})
	}
	g.Merge(enrich, nil)

	matched := make([]string, 0, len(resolved)+1)
	matched = append(matched, resolved...)
	if !seenFrame[sinkID] {
		matched = append(matched, sinkID)
	}
	return matched, addedEdges
}

func formatPacketSample(bt PacketBacktrace) string {
	parts := make([]string, 0, 5)
	if bt.PacketID != "" {
		parts = append(parts, "pkt="+bt.PacketID)
	}
	if bt.Direction != "" {
		parts = append(parts, bt.Direction)
	}
	if bt.Protocol != "" {
		parts = append(parts, bt.Protocol)
	}
	if bt.Endpoint != "" {
		parts = append(parts, bt.Endpoint)
	}
	if bt.ThreadID != "" {
		parts = append(parts, "tid="+bt.ThreadID)
	}
	if bt.PayloadPreview != "" {
		parts = append(parts, "payload="+truncateRunes(bt.PayloadPreview, 96))
	}
	return strings.Join(parts, " ")
}

func matchFrameToNode(frame string, nodes []Node) (string, bool) {
	// 1. Exact node ID or exact Name match.
	for _, n := range nodes {
		if n.ID == frame || (n.Name != "" && n.Name == frame) {
			return n.ID, true
		}
	}
	// 2. Strip Java "(File.java:123)" or native "+0x123" offset / "module!" prefix.
	clean := cleanFrameSymbol(frame)
	frameAddr := normalizeHexAddr(extractFrameAddr(frame))
	for _, n := range nodes {
		if clean != "" {
			if n.ID == clean || n.Name == clean || strings.HasSuffix(n.ID, ":"+clean) || strings.HasSuffix(n.Name, "."+clean) {
				return n.ID, true
			}
			if strings.Contains(clean, "!") {
				_, sym, _ := strings.Cut(clean, "!")
				if sym != "" && (n.Name == sym || strings.HasSuffix(n.ID, "!"+sym)) {
					return n.ID, true
				}
			}
		}
		if frameAddr != "" && normalizeHexAddr(n.Addr) == frameAddr {
			return n.ID, true
		}
	}
	return "", false
}

func synthesizeFrameNode(frame string, bt PacketBacktrace) Node {
	clean := cleanFrameSymbol(frame)
	addr := extractFrameAddr(frame)
	lang := LangNative
	layer := LayerNative
	pkg := ""
	name := clean
	if name == "" {
		name = frame
	}
	if strings.Contains(name, "!") {
		mod, sym, _ := strings.Cut(name, "!")
		pkg = mod
		if sym != "" {
			name = sym
		}
		if strings.HasPrefix(name, "Java_") || name == "JNI_OnLoad" {
			layer = LayerBridge
		}
	} else if strings.Contains(name, ".") && !strings.HasSuffix(name, ".so") && !strings.HasSuffix(name, ".dll") {
		lang = LangJava
		layer = LayerApp
		if idx := strings.LastIndexByte(name, '.'); idx > 0 {
			pkg = name[:idx]
		}
	}
	id := "frame:" + sanitizeIDToken(firstNonEmpty(clean, frame))
	return Node{
		ID:   id,
		Name: name,
		Lang: lang,
		Pkg:  pkg,
		Addr: addr,
		Meta: map[string]any{
			"layer":            string(layer),
			"source":           "packet_backtrace",
			"dynamic_verified": true,
			"raw_frame":        frame,
			"thread_id":        bt.ThreadID,
		},
	}
}

func cleanFrameSymbol(frame string) string {
	s := strings.TrimSpace(frame)
	if idx := strings.IndexByte(s, '('); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if idx := strings.Index(s, "+0x"); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

func extractFrameAddr(frame string) string {
	for _, tok := range strings.FieldsFunc(frame, func(r rune) bool {
		return r == ' ' || r == '(' || r == ')' || r == '[' || r == ']' || r == ','
	}) {
		if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0X") {
			return tok
		}
	}
	return ""
}

// WatchpointHit records one hardware or memory watchpoint observation (read,
// write, or execute) hitting a target address from an instruction/function.
type WatchpointHit struct {
	Address         string    `json:"address"`
	Access          string    `json:"access"` // read | write | exec
	Size            int       `json:"size,omitempty"`
	OldValueHex     string    `json:"old_value_hex,omitempty"`
	NewValueHex     string    `json:"new_value_hex,omitempty"`
	InstructionAddr string    `json:"instruction_addr,omitempty"`
	FunctionName    string    `json:"function_name,omitempty"`
	Module          string    `json:"module,omitempty"`
	ThreadID        string    `json:"thread_id,omitempty"`
	Timestamp       time.Time `json:"timestamp,omitempty"`
}

// ApplyWatchpointHits maps memory watchpoint hits onto owning function nodes
// and creates/updates EdgeMemRW edges toward the observed memory address nodes.
func ApplyWatchpointHits(g *Graph, hits []WatchpointHit) (touchedNodeIDs []string, addedEdges int) {
	if g == nil || len(hits) == 0 {
		return nil, 0
	}

	existing := g.Nodes()
	touched := make(map[string]bool)
	var dynHits []DynamicHit
	var toMerge []Node

	for _, h := range hits {
		addr := strings.TrimSpace(h.Address)
		if addr == "" {
			continue
		}
		ts := h.Timestamp.UTC()
		if h.Timestamp.IsZero() {
			ts = time.Now().UTC()
		}

		// Resolve or synthesize owning function node.
		fnID := resolveWatchpointFunction(h, existing)
		if fnID == "" {
			fnName := firstNonEmpty(strings.TrimSpace(h.FunctionName), strings.TrimSpace(h.InstructionAddr), "unknown_accessor")
			mod := strings.TrimSpace(h.Module)
			if mod != "" {
				fnID = fmt.Sprintf("watchfn:%s!%s", sanitizeIDToken(mod), sanitizeIDToken(fnName))
			} else {
				fnID = "watchfn:" + sanitizeIDToken(fnName)
			}
			fnNode := Node{
				ID:   fnID,
				Name: fnName,
				Lang: LangNative,
				Pkg:  mod,
				Addr: strings.TrimSpace(h.InstructionAddr),
				Meta: map[string]any{
					"layer":            string(LayerNative),
					"source":           "watchpoint",
					"dynamic_verified": true,
				},
			}
			toMerge = append(toMerge, fnNode)
			existing = append(existing, fnNode)
		}

		memID := "mem:" + normalizeHexAddrOrRaw(addr)
		sample := formatWatchpointSample(h)
		memNode := Node{
			ID:   memID,
			Name: "mem@" + addr,
			Lang: LangNative,
			Addr: addr,
			Meta: map[string]any{
				"layer":            string(LayerSink),
				"behavior":         string(BehaviorMemory),
				"is_sink":          true,
				"process_zone":     "target_process",
				"source":           "watchpoint",
				"dynamic_verified": true,
				"trace_samples":    []string{sample},
			},
		}
		toMerge = append(toMerge, memNode)
		toMerge = append(toMerge, Node{
			ID: fnID,
			Meta: map[string]any{
				"trace_samples": []string{sample},
			},
		})

		dynHits = append(dynHits, DynamicHit{
			SrcID:      fnID,
			DstID:      memID,
			Kind:       EdgeMemRW,
			Count:      1,
			Timestamp:  ts,
			SampleArgs: sample,
		})
		touched[fnID] = true
		touched[memID] = true
	}

	if len(toMerge) > 0 {
		g.Merge(toMerge, nil)
	}
	if len(dynHits) > 0 {
		summary := g.ApplyDynamicHits(dynHits)
		addedEdges = summary.EdgesAdded
	}

	out := make([]string, 0, len(touched))
	for id := range touched {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, addedEdges
}

func resolveWatchpointFunction(h WatchpointHit, nodes []Node) string {
	fn := strings.TrimSpace(h.FunctionName)
	mod := strings.TrimSpace(h.Module)
	instrAddr := normalizeHexAddr(h.InstructionAddr)

	if fn != "" {
		candidates := []string{fn}
		if mod != "" {
			candidates = append([]string{mod + "!" + fn, "jni:" + mod + "!" + fn, "bridge:" + mod + "!" + fn}, candidates...)
		}
		for _, cand := range candidates {
			if id, ok := matchFrameToNode(cand, nodes); ok {
				return id
			}
		}
	}
	if instrAddr != "" {
		for _, n := range nodes {
			if normalizeHexAddr(n.Addr) == instrAddr {
				return n.ID
			}
		}
	}
	return ""
}

func formatWatchpointSample(h WatchpointHit) string {
	access := strings.ToLower(strings.TrimSpace(h.Access))
	if access == "" {
		access = "rw"
	}
	parts := []string{fmt.Sprintf("access=%s", access), "addr=" + h.Address}
	if h.Size > 0 {
		parts = append(parts, fmt.Sprintf("size=%d", h.Size))
	}
	if h.OldValueHex != "" || h.NewValueHex != "" {
		parts = append(parts, fmt.Sprintf("%s->%s", h.OldValueHex, h.NewValueHex))
	}
	if h.InstructionAddr != "" {
		parts = append(parts, "pc="+h.InstructionAddr)
	}
	if h.ThreadID != "" {
		parts = append(parts, "tid="+h.ThreadID)
	}
	return strings.Join(parts, " ")
}

// RuntimeDumpSpec describes a runtime-unpacked or memory-dumped binary artifact
// (DEX, ELF, PE, Mach-O, APK/ZIP) to feed back into the static call graph.
type RuntimeDumpSpec struct {
	Label      string `json:"label"`
	Format     string `json:"format,omitempty"`
	RawBytes   []byte `json:"raw_bytes,omitempty"`
	FilePath   string `json:"file_path,omitempty"`
	SourceNote string `json:"source_note,omitempty"`
}

// IngestRuntimeDump extracts a static skeleton from a runtime-dumped artifact
// (writing RawBytes to a temporary file when provided) and merges the recovered
// nodes and edges back into g, tagging every recovered node with
// runtime_dump_source and reporting any static-vs-dump conflicts.
func IngestRuntimeDump(g *Graph, spec RuntimeDumpSpec) (addedNodes int, addedEdges int, conflicts int, err error) {
	if g == nil {
		return 0, 0, 0, errors.New("target graph is required")
	}
	origFilePath := strings.TrimSpace(spec.FilePath)
	filePath := origFilePath
	if len(spec.RawBytes) == 0 && filePath == "" {
		return 0, 0, 0, errors.New("runtime dump requires raw_bytes or file_path")
	}

	var tmpPath string
	if len(spec.RawBytes) > 0 {
		ext := ""
		if f := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(spec.Format)), "."); f != "" {
			ext = "." + sanitizeIDToken(f)
		}
		tmp, tmpErr := os.CreateTemp("", "revlab-dump-*"+ext)
		if tmpErr != nil {
			return 0, 0, 0, fmt.Errorf("create temp dump file: %w", tmpErr)
		}
		tmpPath = tmp.Name()
		defer os.Remove(tmpPath)
		if _, wErr := tmp.Write(spec.RawBytes); wErr != nil {
			_ = tmp.Close()
			return 0, 0, 0, fmt.Errorf("write temp dump file: %w", wErr)
		}
		if cErr := tmp.Close(); cErr != nil {
			return 0, 0, 0, fmt.Errorf("close temp dump file: %w", cErr)
		}
		filePath = tmpPath
	}

	label := strings.TrimSpace(spec.Label)
	if label == "" {
		if tmpPath != "" {
			label = firstNonEmpty(strings.TrimSpace(spec.Format), "runtime-dump")
		} else {
			label = filepath.Base(filePath)
		}
	}
	res, err := ExtractStaticSkeleton(g.TargetID(), filePath, label)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("extract runtime dump %q: %w", label, err)
	}

	dumpSource := label
	if note := strings.TrimSpace(spec.SourceNote); note != "" {
		dumpSource = fmt.Sprintf("%s (%s)", label, note)
	}

	extractedNodes := res.Graph.Nodes()
	extractedEdges := res.Graph.Edges()

	// Tag nodes with runtime_dump_source and check for conflicts with existing nodes.
	for i := range extractedNodes {
		n := &extractedNodes[i]
		// Never leak ephemeral /tmp/revlab-dump-* paths into persisted nodes.
		if tmpPath != "" && n.FilePath == tmpPath {
			n.FilePath = origFilePath
		}
		if n.Meta == nil {
			n.Meta = make(map[string]any)
		}
		n.Meta["runtime_dump_source"] = dumpSource
		n.Meta["from_runtime_dump"] = true
		n.Meta["static_evidence"] = append(metaStrings(n.Meta, "static_evidence"), "runtime_dump:"+dumpSource)

		if prev, exists := g.Node(n.ID); exists {
			var reasons []string
			if prev.Lang != "" && n.Lang != "" && prev.Lang != n.Lang {
				reasons = append(reasons, fmt.Sprintf("lang mismatch (static=%s vs dump=%s)", prev.Lang, n.Lang))
			}
			if prev.Addr != "" && n.Addr != "" && normalizeHexAddr(prev.Addr) != normalizeHexAddr(n.Addr) {
				reasons = append(reasons, fmt.Sprintf("address mismatch (static=%s vs dump=%s)", prev.Addr, n.Addr))
			}
			if metaBool(prev.Meta, "is_packed") {
				reasons = append(reasons, "node was statically packed before runtime dump recovery")
			}
			if len(reasons) > 0 {
				conflicts++
				n.Meta["dump_conflict"] = true
				n.Meta["conflict"] = true
				n.Meta["conflict_reason"] = strings.Join(reasons, "; ")
			}
		}
	}

	// Ensure edge provenance carries dump label in SampleArgs if empty.
	for i := range extractedEdges {
		if extractedEdges[i].SampleArgs == "" {
			extractedEdges[i].SampleArgs = "runtime_dump_source=" + dumpSource
		}
	}

	addedNodes, addedEdges = g.Merge(extractedNodes, extractedEdges)

	// Update existing nodes that conflicted so conflict/runtime_dump_source
	// override empty/previous values cleanly.
	g.mu.Lock()
	for _, n := range extractedNodes {
		if existing, ok := g.nodes[NormalizeNodeID(n.ID)]; ok {
			if existing.Meta == nil {
				existing.Meta = make(map[string]any)
			}
			existing.Meta["runtime_dump_source"] = dumpSource
			existing.Meta["from_runtime_dump"] = true
			if metaBool(n.Meta, "dump_conflict") {
				existing.Meta["dump_conflict"] = true
				existing.Meta["conflict"] = true
				existing.Meta["conflict_reason"] = n.Meta["conflict_reason"]
			}
		}
	}
	g.mu.Unlock()

	return addedNodes, addedEdges, conflicts, nil
}

func normalizeHexAddr(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.HasPrefix(s, "0x") || len(s) <= 2 {
		return ""
	}
	v, err := strconv.ParseUint(s[2:], 16, 64)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("0x%x", v)
}

func normalizeHexAddrOrRaw(s string) string {
	if norm := normalizeHexAddr(s); norm != "" {
		return norm
	}
	return sanitizeIDToken(s)
}

func sanitizeIDToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	b.Grow(len(s))
	lastUnderscore := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '/':
			b.WriteRune(r)
			lastUnderscore = false
		default:
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "unknown"
	}
	if len(res) > 120 {
		return res[:120]
	}
	return res
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func compactStrings(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
