package server

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabMaxCodeTreeFiles   = 500
	revlabMaxCodeReadBytes   = 256 << 10 // 256 KiB preview cap
	revlabMaxHexPreviewBytes = 4 << 10   // 4 KiB hex dump cap for binaries
	revlabMaxSymbolBodyBytes = 64 << 10
)

type revlabCodeFileItem struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`     // archive | workspace
	Category string `json:"category"` // manifest | dex | native_lib | source | config | resource | binary
	Size     int64  `json:"size"`
}

type revlabCodeSymbolItem struct {
	ID            string `json:"id"`
	OriginalName  string `json:"original_name"`
	SemanticName  string `json:"semantic_name,omitempty"`
	Comment       string `json:"comment,omitempty"`
	Reviewed      bool   `json:"reviewed"`
	MappingSource string `json:"mapping_source,omitempty"`
	Lang          string `json:"lang,omitempty"`
	Pkg           string `json:"pkg,omitempty"`
	Addr          string `json:"addr,omitempty"`
	Layer         string `json:"layer,omitempty"`
	Behavior      string `json:"behavior,omitempty"`
	HasPseudocode bool   `json:"has_pseudocode"`
	HitCount      int64  `json:"hit_count"`
	EvidenceCount int    `json:"evidence_count"`
}

func classifyCodeFileCategory(rel string) string {
	lower := strings.ToLower(rel)
	base := path.Base(lower)
	switch {
	case base == "androidmanifest.xml" || base == "info.plist" || strings.HasSuffix(lower, ".entitlements"):
		return "manifest"
	case strings.HasSuffix(lower, ".dex") || strings.HasSuffix(lower, ".smali"):
		return "dex"
	case strings.HasSuffix(lower, ".sys") || strings.HasSuffix(lower, ".drv") || strings.HasSuffix(lower, ".ko") || strings.HasSuffix(lower, ".kext"):
		return "driver"
	case strings.HasSuffix(lower, ".bin") || strings.HasSuffix(lower, ".img") || strings.HasSuffix(lower, ".fw") || strings.HasSuffix(lower, ".hex"):
		return "firmware"
	case strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".dylib") || strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".elf"):
		return "native_lib"
	case strings.HasSuffix(lower, ".java") || strings.HasSuffix(lower, ".kt") || strings.HasSuffix(lower, ".c") || strings.HasSuffix(lower, ".cc") || strings.HasSuffix(lower, ".cpp") || strings.HasSuffix(lower, ".h") || strings.HasSuffix(lower, ".m") || strings.HasSuffix(lower, ".swift") || strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".go") || strings.HasSuffix(lower, ".cs") || strings.HasSuffix(lower, ".dart") || strings.HasSuffix(lower, ".rs") || strings.HasSuffix(lower, ".lua"):
		return "source"
	case strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".xml") || strings.HasSuffix(lower, ".plist") || strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".properties") || strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".md"):
		return "config"
	case strings.HasPrefix(lower, "res/") || strings.HasPrefix(lower, "assets/"):
		return "resource"
	default:
		return "binary"
	}
}

func inferCodeLanguage(rel string) string {
	ext := strings.ToLower(path.Ext(rel))
	switch ext {
	case ".java":
		return "java"
	case ".kt":
		return "kotlin"
	case ".c", ".h":
		return "c"
	case ".cc", ".cpp", ".hpp":
		return "cpp"
	case ".m", ".mm":
		return "objc"
	case ".swift":
		return "swift"
	case ".cs":
		return "csharp"
	case ".dart":
		return "dart"
	case ".rs":
		return "rust"
	case ".go":
		return "go"
	case ".lua":
		return "lua"
	case ".js", ".mjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".json":
		return "json"
	case ".xml", ".plist":
		return "xml"
	case ".smali":
		return "smali"
	case ".md":
		return "markdown"
	default:
		return "text"
	}
}

func revlabSymbolCodeLanguage(lang callgraph.MethodLang) string {
	switch strings.ToLower(strings.TrimSpace(string(lang))) {
	case "", "native", "pe_native", "c":
		return "c"
	case "js":
		return "javascript"
	default:
		return strings.ToLower(strings.TrimSpace(string(lang)))
	}
}

func revlabEmptyDecompileHint(t revlabstore.TargetRecord, n callgraph.Node, hasNode bool) string {
	lang := ""
	if hasNode {
		lang = strings.ToLower(strings.TrimSpace(string(n.Lang)))
	}
	kind := strings.ToLower(strings.TrimSpace(string(t.Kind)))
	switch {
	case lang == "java" || lang == "kotlin" || (lang == "" && (kind == "apk" || kind == "dex")):
		return "JADX"
	case lang == "csharp":
		return "Il2CppDumper / IDA / Ghidra"
	case lang == "dart":
		return "Blutter / IDA / Ghidra"
	case lang == "objc" || lang == "swift" || kind == "ipa" || kind == "macho" || kind == "dylib":
		return "IDA / Ghidra / NeverD"
	case lang == "pe_native" || kind == "pe" || kind == "exe" || kind == "dll" || kind == "sys":
		return "IDA / Ghidra / NeverD"
	case kind == "elf" || kind == "so" || kind == "firmware" || lang == "native":
		return "IDA / Ghidra / NeverD"
	default:
		return "IDA / Ghidra / NeverD / JADX"
	}
}

func revlabDecompiledDir(dataDir, targetID string) string {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(targetID) == "" {
		return ""
	}
	return filepath.Join(dataDir, "revlab", "decompiled", targetID)
}

func revlabFormatHexDump(data []byte) string {
	var b strings.Builder
	for offset := 0; offset < len(data); offset += 16 {
		end := offset + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		fmt.Fprintf(&b, "%08x  ", offset)
		for i := 0; i < 16; i++ {
			if i < len(chunk) {
				fmt.Fprintf(&b, "%02x ", chunk[i])
			} else {
				b.WriteString("   ")
			}
			if i == 7 {
				b.WriteByte(' ')
			}
		}
		b.WriteString(" |")
		for _, c := range chunk {
			if c >= 0x20 && c <= 0x7e {
				b.WriteByte(c)
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	return b.String()
}

func isPrintableText(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if !utf8.Valid(data) {
		return false
	}
	control := 0
	for _, b := range data {
		if b == 0 {
			return false
		}
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
			control++
		}
	}
	return control*20 <= len(data)
}

// Query parameters are already URL-decoded. Never clean a noncanonical path
// into an alias for a different workspace file or ZIP entry.
func revlabCodePathOK(name string) bool {
	if name == "." || !fs.ValidPath(name) || len(name) > 4096 || strings.ContainsAny(name, "\\:\x00") {
		return false
	}
	lower := strings.ToLower(name)
	for _, escape := range []string{"%2e", "%2f", "%5c", "%00", "%25"} {
		if strings.Contains(lower, escape) {
			return false
		}
	}
	return true
}

// Pin each directory below the configured data directory. A symlink swap
// cannot redirect an opened root outside its parent or change its identity.
func revlabOpenCodeDir(dataDir, rel string) (*os.Root, error) {
	if dataDir == "" || !revlabCodePathOK(rel) {
		return nil, fs.ErrInvalid
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(rel, "/") {
		fi, err := root.Lstat(part)
		if err != nil || !fi.IsDir() {
			root.Close()
			return nil, fs.ErrNotExist
		}
		child, err := root.OpenRoot(part)
		root.Close()
		if err != nil {
			return nil, err
		}
		got, err := child.Stat(".")
		if err != nil || !os.SameFile(fi, got) {
			child.Close()
			return nil, fs.ErrNotExist
		}
		root = child
	}
	return root, nil
}

func revlabOpenCodeFile(dataDir, rel string) (*os.File, int64, error) {
	if !revlabCodePathOK(rel) {
		return nil, 0, fs.ErrInvalid
	}
	root, err := revlabOpenCodeDir(dataDir, path.Dir(rel))
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	name := path.Base(rel)
	fi, err := root.Lstat(name)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, 0, fs.ErrNotExist
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(fi, got) {
		f.Close()
		return nil, 0, fs.ErrNotExist
	}
	return f, got.Size(), nil
}

// Limit central directory parsing independently of decompressed preview size.
type revlabZipIndexReader struct {
	io.ReaderAt
	left int64
}

func (r *revlabZipIndexReader) ReadAt(p []byte, off int64) (int, error) {
	if int64(len(p)) > r.left {
		return 0, zip.ErrFormat
	}
	r.left -= int64(len(p))
	return r.ReaderAt.ReadAt(p, off)
}

func (svc *revlabService) openCodeSample(t revlabstore.TargetRecord) (*os.File, int64, *zip.Reader, error) {
	base, _ := svc.sampleBaseDir(t.TaskID)
	dir, err := filepath.Rel(svc.baseDataDir(), base)
	if err != nil || !revlabCodePathOK(t.RelPath) {
		return nil, 0, nil, fs.ErrInvalid
	}
	f, size, err := revlabOpenCodeFile(svc.baseDataDir(), filepath.ToSlash(dir)+"/"+t.RelPath)
	if err != nil {
		return nil, 0, nil, err
	}
	index := &revlabZipIndexReader{f, 16 << 20}
	zr, err := zip.NewReader(index, size)
	if err != nil && err != zip.ErrInsecurePath {
		zr = nil
	}
	// Bound compressed input too, including malformed streams with little output.
	index.left = 2 << 20
	return f, size, zr, nil
}

func revlabReadableEntry(f *zip.File) bool {
	return f.Mode().IsRegular() && revlabCodePathOK(f.Name) && f.UncompressedSize64 <= 1<<63-1
}

func (s *Server) revlabListTargetCodeFiles(t revlabstore.TargetRecord) ([]revlabCodeFileItem, bool) {
	svc := s.revlabSvc()
	var items []revlabCodeFileItem
	truncated := false
	add := func(rel, kind string, size int64) bool {
		if len(items) >= revlabMaxCodeTreeFiles {
			truncated = true
			return false
		}
		items = append(items, revlabCodeFileItem{Path: rel, Name: path.Base(rel), Kind: kind, Category: classifyCodeFileCategory(rel), Size: size})
		return true
	}
	if root, err := revlabOpenCodeDir(svc.baseDataDir(), "revlab/decompiled/"+t.ID); err == nil {
		defer root.Close()
		_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() || !revlabCodePathOK(rel) {
				return nil
			}
			if fi, err := d.Info(); err == nil && fi.Mode().IsRegular() && !add(rel, "workspace", fi.Size()) {
				return fs.SkipAll
			}
			return nil
		})
	}
	if f, size, zr, err := svc.openCodeSample(t); err == nil {
		defer f.Close()
		if zr == nil {
			add(path.Base(t.RelPath), "archive", size)
		} else {
			for _, entry := range zr.File {
				if revlabReadableEntry(entry) && !add(entry.Name, "archive", int64(entry.UncompressedSize64)) {
					break
				}
			}
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Kind != items[j].Kind {
			return items[i].Kind == "workspace"
		}
		return items[i].Path < items[j].Path
	})
	if items == nil {
		items = []revlabCodeFileItem{}
	}
	return items, truncated
}

// GET /api/revlab/targets/{id}/code/tree
func (s *Server) revlabCodeTree(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	svc := s.revlabSvc()

	files, truncated := s.revlabListTargetCodeFiles(t)
	g, err := s.revlabLoadCallGraph(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load callgraph: "+err.Error())
		return
	}
	mappings, err := svc.store.ListSymbolMappings(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load symbol mappings: "+err.Error())
		return
	}
	mapByID := make(map[string]revlabstore.SymbolMappingRecord, len(mappings))
	for _, m := range mappings {
		mapByID[m.SymbolID] = m
	}

	symbols := make([]revlabCodeSymbolItem, 0, g.NodeCount())
	seen := map[string]bool{}
	pseudocodeCount := 0
	reviewedCount := 0

	for _, n := range g.Nodes() {
		seen[n.ID] = true
		m, hasMap := mapByID[n.ID]
		sem := revlabNodeMetaStr(n, "semantic_name")
		comment := revlabNodeMetaStr(n, "summary")
		reviewed := false
		source := ""
		if hasMap {
			if m.SemanticName != "" {
				sem = m.SemanticName
			}
			if m.Comment != "" {
				comment = m.Comment
			}
			reviewed = m.Reviewed
			source = m.Source
		}
		pseudo := revlabNodeMetaStr(n, "pseudocode")
		if pseudo != "" {
			pseudocodeCount++
		}
		if reviewed {
			reviewedCount++
		}
		evCount := len(revlabNormalizeStringList(n.Meta["static_evidence"]))
		layer, behavior := revlabNodeLayerBehavior(n)
		symbols = append(symbols, revlabCodeSymbolItem{
			ID:            n.ID,
			OriginalName:  firstNonEmpty(m.OriginalName, n.Name, n.ID),
			SemanticName:  sem,
			Comment:       comment,
			Reviewed:      reviewed,
			MappingSource: source,
			Lang:          string(n.Lang),
			Pkg:           n.Pkg,
			Addr:          n.Addr,
			Layer:         layer,
			Behavior:      behavior,
			HasPseudocode: pseudo != "",
			HitCount:      n.HitCount,
			EvidenceCount: evCount,
		})
	}
	// Also include standalone symbol mappings that aren't in the call graph yet.
	for _, m := range mappings {
		if seen[m.SymbolID] {
			continue
		}
		if m.Reviewed {
			reviewedCount++
		}
		symbols = append(symbols, revlabCodeSymbolItem{
			ID:            m.SymbolID,
			OriginalName:  firstNonEmpty(m.OriginalName, m.SymbolID),
			SemanticName:  m.SemanticName,
			Comment:       m.Comment,
			Reviewed:      m.Reviewed,
			MappingSource: m.Source,
		})
	}
	sort.Slice(symbols, func(i, j int) bool {
		if symbols[i].HasPseudocode != symbols[j].HasPseudocode {
			return symbols[i].HasPseudocode
		}
		if symbols[i].Reviewed != symbols[j].Reviewed {
			return symbols[i].Reviewed
		}
		return symbols[i].OriginalName < symbols[j].OriginalName
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":       t.ID,
		"files":           files,
		"files_truncated": truncated,
		"symbols":         symbols,
		"stats": map[string]any{
			"file_count":       len(files),
			"symbol_count":     len(symbols),
			"pseudocode_count": pseudocodeCount,
			"reviewed_count":   reviewedCount,
		},
	})
}

func (s *Server) revlabAnnotateCodeWithStructs(ctx context.Context, targetID, content string) (string, int, int) {
	recs, err := s.revlabSvc().store.ListStructs(ctx, targetID)
	if err != nil || len(recs) == 0 {
		return content, 0, 0
	}
	defs := make([]callgraph.StructDef, 0, len(recs))
	for _, rec := range recs {
		defs = append(defs, rec.ToStructDef())
	}
	annotated, matchedNames := callgraph.AnnotatePseudocodeOffsetsDetailed(content, defs)
	return annotated, len(defs), len(matchedNames)
}

// GET /api/revlab/targets/{id}/code/file?kind=symbol|archive|workspace&node_id=...&path=...
func (s *Server) revlabCodeFile(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	svc := s.revlabSvc()
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = "symbol"
	}

	switch kind {
	case "symbol":
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			writeErr(w, http.StatusBadRequest, "missing node_id")
			return
		}
		g, err := s.revlabLoadCallGraph(ctx, t.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		node, hasNode := g.Node(nodeID)
		layer, behavior := revlabNodeLayerBehavior(node)
		evidence := revlabNormalizeStringList(node.Meta["static_evidence"])
		// The response includes the node snapshot even when pseudocode exists.
		if node.Meta != nil {
			if len(evidence) == 0 {
				delete(node.Meta, "static_evidence")
			} else {
				node.Meta["static_evidence"] = evidence
			}
			if _, ok := node.Meta["layer"]; ok {
				node.Meta["layer"] = layer
			}
			if behavior != "" {
				node.Meta["behavior"] = behavior
			}
		}
		mappings, err := svc.store.ListSymbolMappings(ctx, t.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "load symbol mappings: "+err.Error())
			return
		}
		var mapping *revlabstore.SymbolMappingRecord
		for i := range mappings {
			if mappings[i].SymbolID == nodeID {
				mapping = &mappings[i]
				break
			}
		}
		if !hasNode && mapping == nil {
			writeErr(w, http.StatusNotFound, "symbol not found")
			return
		}

		type xrefItem struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			SemanticName string `json:"semantic_name,omitempty"`
			EdgeKind     string `json:"edge_kind"`
			HitCount     int64  `json:"hit_count"`
		}
		var callers, callees []xrefItem
		if hasNode {
			for _, e := range g.Edges() {
				if e.DstID == nodeID {
					if src, ok := g.Node(e.SrcID); ok {
						callers = append(callers, xrefItem{
							ID:           src.ID,
							Name:         src.Name,
							SemanticName: revlabNodeMetaStr(src, "semantic_name"),
							EdgeKind:     string(e.Kind),
							HitCount:     e.HitCount,
						})
					}
				}
				if e.SrcID == nodeID {
					if dst, ok := g.Node(e.DstID); ok {
						callees = append(callees, xrefItem{
							ID:           dst.ID,
							Name:         dst.Name,
							SemanticName: revlabNodeMetaStr(dst, "semantic_name"),
							EdgeKind:     string(e.Kind),
							HitCount:     e.HitCount,
						})
					}
				}
			}
		}
		if callers == nil {
			callers = []xrefItem{}
		}
		if callees == nil {
			callees = []xrefItem{}
		}

		pseudo := ""
		if hasNode {
			pseudo = revlabNodeMetaStr(node, "pseudocode")
		}
		content := pseudo
		isSynthetic := false
		if content == "" {
			isSynthetic = true
			var b strings.Builder
			orig := nodeID
			if hasNode && node.Name != "" {
				orig = node.Name
			}
			sem := ""
			if mapping != nil && mapping.SemanticName != "" {
				sem = mapping.SemanticName
			} else if hasNode {
				sem = revlabNodeMetaStr(node, "semantic_name")
			}
			fmt.Fprintf(&b, "// 原始符号: %s\n", orig)
			if sem != "" {
				fmt.Fprintf(&b, "// 语义命名: %s\n", sem)
			}
			if hasNode {
				if node.Pkg != "" {
					fmt.Fprintf(&b, "// 包 / 模块: %s\n", node.Pkg)
				}
				if node.Addr != "" {
					fmt.Fprintf(&b, "// 地址偏移: %s\n", node.Addr)
				}
				fmt.Fprintf(&b, "// 分层 / 行为: %s / %s\n", layer, firstNonEmpty(behavior, "未标注"))
				if summary := revlabNodeMetaStr(node, "summary"); summary != "" {
					fmt.Fprintf(&b, "// 摘要: %s\n", summary)
				}
				if len(evidence) > 0 {
					b.WriteString("\n// 静态依据:\n")
					for _, item := range evidence {
						fmt.Fprintf(&b, "//   - %s\n", item)
					}
				}
			}
			fmt.Fprintf(&b, "\n// 尚未写入反编译伪代码。\n// 可在「启动 AI 分析」中让 %s 反编译此符号并经 revlab_callgraph_upsert 回写伪代码。\n", revlabEmptyDecompileHint(t, node, hasNode))
			content = b.String()
		}

		lang := "c"
		if hasNode {
			lang = revlabSymbolCodeLanguage(node.Lang)
		}
		content, structDefsCount, matchedStructs := s.revlabAnnotateCodeWithStructs(r.Context(), t.ID, content)
		writeJSON(w, http.StatusOK, map[string]any{
			"kind":              "symbol",
			"node_id":           nodeID,
			"title":             firstNonEmpty(node.Name, nodeID),
			"language":          lang,
			"content":           content,
			"is_synthetic":      isSynthetic,
			"is_binary":         false,
			"struct_defs_count": structDefsCount,
			"annotated_structs": matchedStructs,
			"node":              node,
			"mapping":           mapping,
			"callers":           callers,
			"callees":           callees,
		})

	case "workspace", "archive":
		rel := r.URL.Query().Get("path")
		if !revlabCodePathOK(rel) {
			writeErr(w, http.StatusBadRequest, "invalid code file path")
			return
		}
		var reader io.Reader
		var size int64
		rawSample := false
		if kind == "workspace" {
			f, n, err := revlabOpenCodeFile(svc.baseDataDir(), "revlab/decompiled/"+t.ID+"/"+rel)
			if err != nil {
				writeErr(w, http.StatusNotFound, "workspace file not found")
				return
			}
			defer f.Close()
			reader, size = f, n
		} else {
			f, n, zr, err := svc.openCodeSample(t)
			if err != nil {
				writeErr(w, http.StatusNotFound, "sample not available")
				return
			}
			defer f.Close()
			if zr == nil {
				if rel != path.Base(t.RelPath) {
					writeErr(w, http.StatusNotFound, "sample name mismatch")
					return
				}
				reader, size, rawSample = f, n, true
			} else {
				for _, entry := range zr.File {
					if entry.Name != rel || !revlabReadableEntry(entry) {
						continue
					}
					rc, err := entry.Open()
					if err != nil {
						writeErr(w, http.StatusUnprocessableEntity, "unreadable archive entry")
						return
					}
					defer rc.Close()
					reader, size = rc, int64(entry.UncompressedSize64)
					break
				}
				if reader == nil {
					writeErr(w, http.StatusNotFound, "archive entry not found")
					return
				}
			}
		}
		limit := revlabMaxCodeReadBytes
		binary := rawSample || classifyCodeFileCategory(rel) == "native_lib" || strings.EqualFold(path.Ext(rel), ".dex")
		if binary {
			limit = revlabMaxHexPreviewBytes
		}
		raw, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "unreadable file preview")
			return
		}
		binary = binary || !isPrintableText(raw)
		if binary {
			limit = revlabMaxHexPreviewBytes
		}
		truncated := len(raw) > limit
		if truncated {
			raw = raw[:limit]
		}
		content := string(raw)
		if binary {
			content = revlabFormatHexDump(raw)
			if kind == "archive" {
				sum := sha256.Sum256(raw)
				content = fmt.Sprintf("// 二进制文件只读十六进制预览（总大小 %d 字节，前 %d 字节）\n// 预览片 SHA-256: %s\n\n%s", size, len(raw), hex.EncodeToString(sum[:]), content)
			}
		}
		structDefsCount, matchedStructs := 0, 0
		if !binary {
			content, structDefsCount, matchedStructs = s.revlabAnnotateCodeWithStructs(r.Context(), t.ID, content)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind":              kind,
			"path":              rel,
			"title":             path.Base(rel),
			"language":          inferCodeLanguage(rel),
			"size":              size,
			"truncated":         truncated,
			"is_binary":         binary,
			"struct_defs_count": structDefsCount,
			"annotated_structs": matchedStructs,
			"content":           content,
		})

	default:
		writeErr(w, http.StatusBadRequest, "unsupported code file kind (allowed: symbol, archive, workspace)")
	}
}

// GET /api/revlab/targets/{id}/symbols
func (s *Server) revlabListSymbols(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	list, err := s.revlabSvc().store.ListSymbolMappings(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []revlabstore.SymbolMappingRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"target_id": t.ID, "symbols": list})
}

// PUT /api/revlab/targets/{id}/symbols
// Upserts a semantic symbol rename while preserving OriginalName, and syncs
// semantic_name into the call graph node so Call Graph and Code Reader match.
func (s *Server) revlabUpsertSymbol(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		SymbolID     string `json:"symbol_id"`
		OriginalName string `json:"original_name"`
		SemanticName string `json:"semantic_name"`
		Comment      string `json:"comment"`
		Reviewed     bool   `json:"reviewed"`
		Source       string `json:"source"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxSymbolBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid symbol mapping JSON: "+err.Error())
		return
	}
	symbolID := strings.TrimSpace(req.SymbolID)
	if symbolID == "" || strings.ContainsRune(symbolID, 0) || len(symbolID) > 1024 {
		writeErr(w, http.StatusBadRequest, "symbol_id is required")
		return
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "human"
	}
	if source != "human" && source != "ai" && source != "inherited" {
		writeErr(w, http.StatusBadRequest, "invalid source (allowed: human, ai, inherited)")
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	unlock := revlabLockGraph(t.ID)
	defer unlock()

	// Preserve original name from the call graph node if caller omitted it.
	origName := revlabCleanText(strings.TrimSpace(req.OriginalName), 512)
	g, err := s.revlabLoadCallGraph(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load callgraph: "+err.Error())
		return
	}
	node, hasNode := g.Node(symbolID)
	if hasNode && node.Name != "" {
		origName = node.Name
	}
	if origName == "" {
		origName = symbolID
	}

	rec, err := svc.store.UpsertSymbolMapping(ctx, revlabstore.SymbolMappingRecord{
		TargetID:     t.ID,
		SymbolID:     symbolID,
		OriginalName: origName,
		SemanticName: revlabCleanText(strings.TrimSpace(req.SemanticName), 256),
		Comment:      revlabCleanText(strings.TrimSpace(req.Comment), 4096),
		Reviewed:     req.Reviewed,
		Source:       source,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, rec)
}

// POST /api/revlab/targets/{id}/symbols/inherit
// Copies symbol mappings from an older target version without overwriting any
// human-reviewed mappings already confirmed on this target (R08).
func (s *Server) revlabInheritSymbols(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		FromTargetID string `json:"from_target_id"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxSymbolBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid inherit JSON: "+err.Error())
		return
	}
	fromID := strings.TrimSpace(req.FromTargetID)
	if err := revlabValidateTargetID(fromID); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid from_target_id: "+err.Error())
		return
	}
	if fromID == t.ID {
		writeErr(w, http.StatusBadRequest, "from_target_id must differ from target id")
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	if _, exists, err := svc.store.GetTargetByID(ctx, fromID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if !exists {
		writeErr(w, http.StatusNotFound, "source target not found")
		return
	}

	unlock := revlabLockGraph(t.ID)
	defer unlock()
	inherited, skippedReviewed, err := svc.store.InheritSymbolMappings(ctx, fromID, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"target_id":        t.ID,
		"from_target_id":   fromID,
		"inherited":        inherited,
		"skipped_reviewed": skippedReviewed,
	})
}
