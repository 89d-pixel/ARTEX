package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"text/scanner"
	"time"
	"unicode/utf8"
)

const (
	recoveryTextLimit     = 1 << 20
	recoveryBodyLimit     = 3 << 20
	recoveryManifestLimit = 256 << 10
	recoveryPageSize      = 50
)

type recoveryScope struct {
	TargetID  string `json:"target_id"`
	ProjectID string `json:"project_id"`
	TargetSHA string `json:"target_sha256"`
}

type recoveryOrigin struct {
	Kind       string `json:"kind"`
	Key        string `json:"key"`
	Language   string `json:"language"`
	SourceSHA  string `json:"source_sha256"`
	SourceTool string `json:"source_tool"`
}

type recoverySource struct {
	recoveryOrigin
	Original       string `json:"original"`
	CurrentVersion string `json:"current_version_id"`
}

type recoveryMapping struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type recoveryNotes struct {
	ExperimentRefs  []recoveryExperimentRef  `json:"experiment_refs,omitempty"`
	ObservationRefs []recoveryObservationRef `json:"observation_refs,omitempty"`
	Tool            string                   `json:"tool"`
	Steps           string                   `json:"steps"`
	Logic           string                   `json:"logic"`
	Inferred        string                   `json:"inferred"`
	Pending         string                   `json:"pending"`
	Nodes           []string                 `json:"nodes"`
	Mapping         *recoveryMapping         `json:"mapping,omitempty"`
}

type recoveryRequest struct {
	recoveryNotes
	Expected       *string `json:"expected_current_version_id,omitempty"`
	IdempotencyKey string  `json:"idempotency_key,omitempty"`
	SourceSHA      string  `json:"source_sha256"`
	Recovered      string  `json:"recovered"`
}

type recoveryManifest struct {
	recoveryScope
	recoveryOrigin
	recoveryNotes
	Parent       string    `json:"parent_version_id,omitempty"`
	RestoredFrom string    `json:"restored_from_version_id,omitempty"`
	RestoreNote  string    `json:"restore_note,omitempty"`
	EvidenceSHA  string    `json:"evidence_manifest_sha,omitempty"`
	IntentHash   string    `json:"intent_sha256,omitempty"`
	RequestHash  string    `json:"request_sha256,omitempty"`
	ManifestSHA  string    `json:"manifest_sha256,omitempty"`
	ID           string    `json:"id"`
	Created      time.Time `json:"created_at"`
	RecoveredSHA string    `json:"recovered_sha256"`
	Verification string    `json:"verification"`
	VM           string    `json:"vm_semantics"`
	Replacements int       `json:"replacements"`
}

type recoveryVersion struct {
	recoveryManifest
	CurrentVersion string `json:"current_version_id"`
	Original       string `json:"original"`
	Recovered      string `json:"recovered"`
}

func (s *Server) registerRevlabCodeRecovery(handle func(string, http.HandlerFunc)) {
	const base = "/api/revlab/targets/{id}/code/recovery"
	handle("GET "+base+"/source", s.recoveryInput)
	handle("POST "+base+"/preview", s.recoveryInput)
	handle("POST "+base, s.recoveryInput)
	handle("GET "+base, s.recoveryHistory)
	handle("GET "+base+"/{version}", s.recoveryHistory)
	handle("GET "+base+"/{version}/export", s.recoveryHistory)
	handle("POST "+base+"/{version}/restore", s.recoveryRestore)
}

func (s *Server) recoveryScopeFor(w http.ResponseWriter, r *http.Request) (recoveryScope, bool) {
	w.Header().Set("Cache-Control", "no-store")
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return recoveryScope{}, false
	}
	q := r.URL.Query()
	project := q.Get("project_id")
	// An explicit empty scope is distinct from every business project.
	if len(q["project_id"]) != 1 || project != "" && !revlabToolProjectID.MatchString(project) {
		writeErr(w, 400, "explicit project_id required")
		return recoveryScope{}, false
	}
	return recoveryScope{t.ID, project, t.SHA256}, s.revlabRequireProjectTargetBinding(w, r, project, t.ID)
}

func recoveryHash(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

// Read the same underlying data as code/file, never its annotated preview,
// generated symbol summary, hex dump, or a path into the sample store.
func (s *Server) recoveryReadSource(r *http.Request, target string) (recoverySource, error) {
	var src recoverySource
	q := r.URL.Query()
	src.Kind = q.Get("kind")
	switch src.Kind {
	case "workspace":
		src.Key = q.Get("path")
		if !revlabCodePathOK(src.Key) {
			return src, revlabErrf(400, "invalid workspace path")
		}
		f, n, err := revlabOpenCodeFile(s.revlabSvc().baseDataDir(), "revlab/decompiled/"+target+"/"+src.Key)
		if err != nil {
			return src, revlabErrf(404, "decompiled file unavailable")
		}
		defer f.Close()
		if n > recoveryTextLimit {
			return src, revlabErrf(413, "source exceeds 1 MiB")
		}
		raw, err := io.ReadAll(io.LimitReader(f, recoveryTextLimit+1))
		if err != nil || int64(len(raw)) != n {
			return src, revlabErrf(409, "source changed during read")
		}
		src.Original = string(raw)
		src.Language = inferCodeLanguage(src.Key)
		src.SourceTool = "workspace (unknown tool)"
	case "symbol":
		src.Key = q.Get("node_id")
		if src.Key == "" || len(src.Key) > 1024 || strings.ContainsRune(src.Key, 0) || !utf8.ValidString(src.Key) {
			return src, revlabErrf(400, "invalid node_id")
		}
		g, err := s.revlabLoadCallGraph(r.Context(), target)
		if err != nil {
			return src, err
		}
		node, ok := g.Node(src.Key)
		if !ok {
			return src, revlabErrf(404, "unknown node")
		}
		src.Original, _ = node.Meta["pseudocode"].(string)
		src.Language = revlabSymbolCodeLanguage(node.Lang)
		src.SourceTool = firstNonEmpty(revlabNodeMetaStr(node, "decompiler"), revlabNodeMetaStr(node, "tool"), "node.pseudocode (unknown tool)")
		if len(src.SourceTool) > 256 {
			src.SourceTool = "node.pseudocode (unknown tool)"
		}
	default:
		return src, revlabErrf(400, "expected workspace or symbol")
	}
	if len(src.Original) > recoveryTextLimit {
		return src, revlabErrf(413, "source exceeds 1 MiB")
	}
	if strings.TrimSpace(src.Original) == "" || !isPrintableText([]byte(src.Original)) {
		return src, revlabErrf(422, "nonempty UTF-8 source required")
	}
	src.SourceSHA = recoveryHash(src.Original)
	return src, nil
}

var recoveryIdent = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]{0,127}$`)

// A lexical edit, not a scope-aware refactor. Restrict the input dialect and
// reject ambiguous tokens rather than guessing at non-C literal boundaries.
func recoveryRename(src recoverySource, m recoveryMapping) (string, int, error) {
	if src.Language != "c" || !recoveryIdent.MatchString(m.From) || !recoveryIdent.MatchString(m.To) || m.From == m.To {
		return "", 0, errors.New("expected distinct C identifiers and C input")
	}
	const reserved = " auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while _Alignas _Alignof _Atomic _Bool _Complex _Generic _Imaginary _Noreturn _Static_assert _Thread_local L u U u8 "
	if strings.Contains(reserved, " "+m.From+" ") || strings.Contains(reserved, " "+m.To+" ") {
		return "", 0, errors.New("reserved identifier")
	}
	text := src.Original
	if strings.ContainsAny(text, "#`$") || strings.Contains(text, "??") || strings.Contains(text, "\\\n") || strings.Contains(text, "\\\r") || strings.Contains(text, `R"`) || strings.Contains(strings.ReplaceAll(text, "\r\n", ""), "\r") {
		return "", 0, errors.New("unsupported C syntax")
	}
	var scan scanner.Scanner
	scan.Init(strings.NewReader(text))
	scan.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanChars | scanner.ScanComments | scanner.SkipComments
	scan.Error = func(*scanner.Scanner, string) {}
	var out strings.Builder
	last, count := 0, 0
	for tok := scan.Scan(); tok != scanner.EOF; tok = scan.Scan() {
		if tok == '\\' || tok >= 128 || scan.ErrorCount != 0 {
			return "", 0, errors.New("unsupported token or literal")
		}
		if tok != scanner.Ident {
			continue
		}
		word := scan.TokenText()
		if word == m.To {
			return "", 0, errors.New("destination identifier already exists")
		}
		if word != m.From {
			continue
		}
		pos := scan.Offset
		if pos > 0 && text[pos-1] >= '0' && text[pos-1] <= '9' {
			continue
		}
		if len(text)+(count+1)*(len(m.To)-len(m.From)) > recoveryTextLimit {
			return "", 0, errors.New("result exceeds 1 MiB")
		}
		out.WriteString(text[last:pos])
		out.WriteString(m.To)
		last = pos + len(word)
		count++
	}
	if scan.ErrorCount != 0 || count == 0 {
		return "", 0, errors.New("invalid syntax or no matching identifiers")
	}
	out.WriteString(text[last:])
	return out.String(), count, nil
}

func (s *Server) recoveryInput(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.recoveryScopeFor(w, r)
	if !ok {
		return
	}
	var req recoveryRequest
	if r.Method == http.MethodPost {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, recoveryBodyLimit))
		if err != nil {
			writeErr(w, 413, "request exceeds 3 MiB")
			return
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if !utf8.Valid(data) || dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || len(req.SourceSHA) != 64 {
			writeErr(w, 400, "invalid recovery request or missing source_sha256")
			return
		}
	}
	src, err := s.recoveryReadSource(r, scope.TargetID)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	if r.Method != http.MethodPost {
		index, err := scope.recoveryIndex(s.revlabSvc().baseDataDir())
		if err != nil {
			writeErr(w, 409, "invalid recovery history")
			return
		}
		src.CurrentVersion = index.head(src.recoveryOrigin)
		writeJSON(w, 200, src)
		return
	}
	if req.SourceSHA != src.SourceSHA {
		writeErr(w, 409, "source changed; reload before saving")
		return
	}
	v := recoveryVersion{Original: src.Original, Recovered: req.Recovered, recoveryManifest: recoveryManifest{
		recoveryScope: scope, recoveryOrigin: src.recoveryOrigin, recoveryNotes: req.recoveryNotes, Verification: "pending", VM: "unknown",
	}}
	preview := strings.HasSuffix(r.URL.Path, "/preview")
	if req.Mapping != nil {
		result, count, err := recoveryRename(src, *req.Mapping)
		if err != nil {
			writeErr(w, 422, err.Error())
			return
		}
		if preview {
			writeJSON(w, 200, map[string]any{"recovered": result, "replacements": count})
			return
		}
		if result != v.Recovered {
			writeErr(w, 409, "result differs from deterministic rename")
			return
		}
		v.Tool = "revlab.c-ident/v1"
		v.Steps = req.Mapping.From + " -> " + req.Mapping.To
		v.Replacements = count
		v.Verification = "lexical_only"
	} else if preview {
		writeErr(w, 400, "mapping required")
		return
	}
	if len(v.Recovered) > recoveryTextLimit {
		writeErr(w, 413, "recovered text exceeds 1 MiB")
		return
	}
	if v.Recovered == v.Original || strings.TrimSpace(v.Recovered) == "" || !isPrintableText([]byte(v.Recovered)) {
		writeErr(w, 422, "changed UTF-8 text required")
		return
	}
	if strings.TrimSpace(v.Tool) == "" || strings.TrimSpace(v.Steps) == "" || strings.TrimSpace(v.Logic) == "" || len(v.Tool) > 256 || len(v.Steps)+len(v.Logic)+len(v.Pending)+len(v.Inferred) > 16384 || len(v.Nodes) > 32 {
		writeErr(w, 400, "invalid tool, steps, logic or annotations")
		return
	}
	if len(v.Nodes) > 0 {
		g, err := s.revlabLoadCallGraph(r.Context(), scope.TargetID)
		if err != nil {
			writeRevlabAPIErr(w, err)
			return
		}
		for _, id := range v.Nodes {
			if _, found := g.Node(id); !found || len(id) > 1024 {
				writeErr(w, 400, "unknown reference node")
				return
			}
		}
	}
	s.publishRecovery(w, r, v, req.Expected, req.IdempotencyKey, recoveryDigest(req))
}

func (sc recoveryScope) dir() string {
	return "revlab/code-recovery/" + recoveryHash(sc.TargetID+"\x00"+sc.ProjectID+"\x00"+sc.TargetSHA)
}

// Publish a complete snapshot with a no-replace link. Only the fixed manifest
// header is needed for browsing; the original and result never share sample paths.
func (v recoveryVersion) persist(base string) error {
	dir := v.dir()
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	prefix := ""
	for part := range strings.SplitSeq(dir, "/") {
		err = root.Mkdir(part, 0700)
		root.Close()
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		prefix += part
		root, err = revlabOpenCodeDir(base, prefix)
		if err != nil {
			return err
		}
		prefix += "/"
	}
	defer root.Close()
	tmp := "." + v.ID
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	err = enc.Encode(v.recoveryManifest)
	if err == nil {
		if pos, e := f.Seek(0, io.SeekCurrent); e != nil || pos > recoveryManifestLimit {
			err = fs.ErrInvalid
		}
	}
	if err == nil {
		err = enc.Encode([]string{v.Original, v.Recovered})
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := root.Link(tmp, v.ID); err != nil {
		return err
	}
	return syncRecoveryDir(root)
}

var recoveryID = regexp.MustCompile(`^[0-9]{19}-[A-Z2-7]{26,64}$`)

func (sc recoveryScope) read(base, id string, full bool) (recoveryVersion, error) {
	var v recoveryVersion
	if !recoveryID.MatchString(id) {
		return v, fs.ErrInvalid
	}
	f, n, err := revlabOpenCodeFile(base, sc.dir()+"/"+id)
	if err != nil {
		return v, err
	}
	defer f.Close()
	if n > recoveryManifestLimit+12*recoveryTextLimit {
		return v, fs.ErrInvalid
	}
	dec := json.NewDecoder(f)
	if dec.Decode(&v.recoveryManifest) != nil || dec.InputOffset() > recoveryManifestLimit || v.recoveryScope != sc || v.ID != id {
		return v, fs.ErrInvalid
	}
	if !v.validManifest() {
		return v, fs.ErrInvalid
	}
	if full {
		var bodies []string
		if dec.Decode(&bodies) != nil || dec.Decode(new(any)) != io.EOF || len(bodies) != 2 || recoveryHash(bodies[0]) != v.SourceSHA || recoveryHash(bodies[1]) != v.RecoveredSHA {
			return v, fs.ErrInvalid
		}
		v.Original, v.Recovered = bodies[0], bodies[1]
	}
	return v, nil
}

func (s *Server) recoveryHistory(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.recoveryScopeFor(w, r)
	if !ok {
		return
	}
	base := s.revlabSvc().baseDataDir()
	if id := r.PathValue("version"); id != "" {
		v, err := sc.read(base, id, true)
		if err != nil {
			writeErr(w, 404, "version unavailable")
			return
		}
		index, err := sc.recoveryIndex(base)
		if err != nil {
			writeErr(w, 409, "invalid recovery history")
			return
		}
		v.CurrentVersion = index.head(v.recoveryOrigin)
		if strings.HasSuffix(r.URL.Path, "/export") {
			if err := s.checkRecoveryRefs(r.Context(), &v.recoveryManifest, false); err != nil {
				writeRevlabAPIErr(w, err)
				return
			}
			chain, err := index.lineage(base, v)
			if err != nil {
				writeErr(w, 409, "version history integrity check failed")
				return
			}
			v.export(w, chain)
			return
		}
		writeJSON(w, 200, v)
		return
	}
	cursor := r.URL.Query().Get("before")
	if cursor != "" && !recoveryID.MatchString(cursor) {
		writeErr(w, 400, "invalid cursor")
		return
	}
	var ids []string
	root, err := revlabOpenCodeDir(base, sc.dir())
	if err == nil {
		defer root.Close()
		entries, err := fs.ReadDir(root.FS(), ".")
		if err != nil {
			writeErr(w, 500, "history unavailable")
			return
		}
		for _, entry := range slices.Backward(entries) {
			id := entry.Name()
			if entry.Type().IsRegular() && recoveryID.MatchString(id) && (cursor == "" || id < cursor) {
				ids = append(ids, id)
				if len(ids) > recoveryPageSize {
					break
				}
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		writeErr(w, 500, "history unavailable")
		return
	}
	next := ""
	if len(ids) > recoveryPageSize {
		ids = ids[:recoveryPageSize]
		next = ids[len(ids)-1]
	}
	versions := make([]recoveryManifest, 0, len(ids))
	for _, id := range ids {
		v, err := sc.read(base, id, false)
		if err != nil {
			writeErr(w, 500, "invalid version metadata")
			return
		}
		versions = append(versions, v.recoveryManifest)
	}
	writeJSON(w, 200, map[string]any{"versions": versions, "next": next})
}

func (v recoveryVersion) export(w http.ResponseWriter, chain []recoveryAncestor) {
	manifest, err := json.MarshalIndent(v.recoveryManifest, "", "  ")
	if err != nil {
		writeErr(w, 500, "invalid manifest")
		return
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	index, _ := json.Marshal(v.evidenceIndex())
	parents, _ := json.Marshal(chain)
	refs, _ := json.Marshal(v.ExperimentRefs)
	status, _ := json.Marshal(map[string]any{"reconstruction_only": true, "original_source_complete": false, "verification": v.Verification, "pending": v.Pending, "inferred": v.Inferred, "evidence_manifest_sha": v.EvidenceSHA, "legacy": v.ManifestSHA == "", "has_references": len(v.ExperimentRefs)+len(v.ObservationRefs) > 0})
	entries := []struct{ name, text string }{{"manifest.json", string(manifest)}, {"original.txt", v.Original}, {"recovered.txt", v.Recovered}, {"evidence-index.json", string(index)}, {"parents.json", string(parents)}, {"experiments.json", string(refs)}, {"completeness.json", string(status)}}
	sums := map[string]string{}
	for _, entry := range entries {
		sums[entry.name] = recoveryHash(entry.text)
	}
	checksums, _ := json.Marshal(sums)
	entries = append(entries, struct{ name, text string }{"checksums.json", string(checksums)})
	for _, entry := range entries {
		f, err := zw.Create(entry.name)
		if err == nil {
			_, err = io.WriteString(f, entry.text)
		}
		if err != nil {
			writeErr(w, 500, "cannot create archive")
			return
		}
	}
	if zw.Close() != nil {
		writeErr(w, 500, "cannot complete archive")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="recovery-`+v.ID+`.zip"`)
	_, _ = w.Write(buf.Bytes())
}
