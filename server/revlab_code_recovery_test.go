package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab/callgraph"
)

func TestRecoveryRename(t *testing.T) {
	src := recoverySource{recoveryOrigin: recoveryOrigin{Language: "c"}, Original: `int x = xx + x1 + _x + 0xFF; // x
/* x */ x = 'x'; char *s = "x \" x"; return x;`}
	want := `int total = xx + x1 + _x + 0xFF; // x
/* x */ total = 'x'; char *s = "x \" x"; return total;`
	got, n, err := recoveryRename(src, recoveryMapping{"x", "total"})
	if err != nil || got != want || n != 3 {
		t.Fatalf("rename: %q %d %v", got, n, err)
	}
	for _, m := range []recoveryMapping{{"int", "a"}, {"x", "return"}, {"x", "xx"}, {"x", "bad name"}, {"missing", "a"}, {"x", "x"}} {
		if _, _, err := recoveryRename(src, m); err == nil {
			t.Fatalf("accepted %v", m)
		}
	}
	for _, bad := range []string{"x /*", "x \"", "x // foo\\\nx", `x R"(str)"`, "x #define VALUE"} {
		src.Original = bad
		if _, _, err := recoveryRename(src, recoveryMapping{"x", "a"}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestRecoveryAPI(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	id := rs.codeSample(t, "fixture.apk", buildTestAPKBytes(t, "", ""))
	project := func(name string) string {
		return revlabDecode(t, rs.expectProjectStatus(t, "POST", "projects", map[string]any{"name": name, "target_ids": []string{id}}, 201))["id"].(string)
	}
	a, b := project("one"), project("two")
	graph := callgraph.New(id)
	graph.MergeStatic([]callgraph.Node{{ID: "f", Name: "example", Meta: map[string]any{"pseudocode": "  return value;\n", "decompiler": "test-tool"}}, {ID: "g", Name: "summary only"}}, nil)
	if err := rs.s.revlabSvc().store.SaveCallGraph(t.Context(), id, graph); err != nil {
		t.Fatal(err)
	}
	dir := revlabDecompiledDir(rs.dataDir, id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	original := "int v = 1;\r\nreturn v; // v\r\n"
	write("sample.c", original)
	write("big.c", strings.Repeat("a", recoveryTextLimit+1))
	write("binary.c", "abc\x00")
	base := "/api/revlab/targets/" + id + "/code/recovery"
	api := func(method, path string, body any, want int) []byte {
		t.Helper()
		code, raw := rs.do(t, method, base+path, body)
		if code != want {
			t.Fatalf("%s %s: got %d want %d: %.300s", method, path, code, want, raw)
		}
		return raw
	}
	response, err := http.Get(rs.ts.URL + base + "?project_id=" + a)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous recovery request: %d", response.StatusCode)
	}
	scope := "?project_id=" + a
	input := scope + "&kind=workspace&path="
	file := input + "sample.c"
	api("GET", "", nil, 400)
	api("GET", scope+"&project_id="+b, nil, 400)
	api("GET", "?project_id=unbound", nil, 403)
	api("GET", "/source"+input+"../sample.c", nil, 400)
	api("GET", "/source"+input+"big.c", nil, 413)
	api("GET", "/source"+input+"binary.c", nil, 422)
	if err := os.Symlink(filepath.Join(dir, "sample.c"), filepath.Join(dir, "link.c")); err == nil {
		api("GET", "/source"+input+"link.c", nil, 404)
	}
	if err := os.Symlink(dir, filepath.Join(dir, "alias")); err == nil {
		api("GET", "/source"+input+"alias/sample.c", nil, 404)
	}
	sym := scope + "&kind=symbol&node_id="
	api("GET", "/source"+sym+"g", nil, 422)
	node := revlabDecode(t, api("GET", "/source"+sym+"f", nil, 200))
	if node["original"] != "  return value;\n" || node["source_tool"] != "test-tool" {
		t.Fatal(node)
	}
	src := revlabDecode(t, api("GET", "/source"+file, nil, 200))
	if src["original"] != original || src["source_sha256"] != recoveryHash(original) {
		t.Fatal(src)
	}
	api("POST", file, map[string]any{"recovered": strings.Repeat("a", recoveryBodyLimit)}, 413)
	api("POST", file, map[string]any{"source_sha256": src["source_sha256"], "verification": "verified"}, 400)
	req := recoveryRequest{SourceSHA: recoveryHash(original), recoveryNotes: recoveryNotes{Mapping: &recoveryMapping{"v", "count"}, Logic: "count returned", Pending: "review types", Inferred: "count", Nodes: []string{"f"}}}
	preview := revlabDecode(t, api("POST", "/preview"+file, req, 200))
	if preview["recovered"] != "int count = 1;\r\nreturn count; // v\r\n" {
		t.Fatal(preview)
	}
	req.Recovered = "wrong"
	api("POST", file, req, 409)
	req.Recovered = preview["recovered"].(string)
	var first recoveryVersion
	if err := json.Unmarshal(api("POST", file, req, 201), &first); err != nil {
		t.Fatal(err)
	}
	if first.SourceSHA != req.SourceSHA || first.RecoveredSHA != recoveryHash(req.Recovered) || first.Verification != "lexical_only" || first.Replacements != 2 || first.VM != "unknown" || first.ProjectID != a {
		t.Fatalf("%+v", first)
	}
	if err := first.persist(rs.dataDir); err == nil {
		t.Fatal("overwrote existing version")
	}
	path := "/" + first.ID
	for _, project := range []string{b, ""} {
		q := "?project_id=" + project
		api("GET", path+q, nil, 404)
		api("GET", path+"/export"+q, nil, 404)
		if len(revlabDecode(t, api("GET", q, nil, 200))["versions"].([]any)) != 0 {
			t.Fatal("scope leak")
		}
	}
	req.Mapping = nil
	req.Tool = "researcher"
	req.Steps = "rewrite expression"
	req.Recovered = "return 1;\n"
	req.Nodes = []string{"missing"}
	api("POST", file, req, 400)
	req.Nodes = nil
	manual := revlabDecode(t, api("POST", file, req, 201))
	if manual["verification"] != "pending" || manual["id"] == first.ID {
		t.Fatal(manual)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "sample.c")); err != nil || string(raw) != original {
		t.Fatal("source overwritten")
	}
	write("sample.c", "changed")
	api("POST", file, req, 409)
	if err := os.Remove(filepath.Join(dir, "sample.c")); err != nil {
		t.Fatal(err)
	}
	list := revlabDecode(t, api("GET", scope, nil, 200))["versions"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["original"] != nil {
		t.Fatal(list)
	}
	snapshot := revlabDecode(t, api("GET", path+scope, nil, 200))
	if snapshot["original"] != original || snapshot["recovered"] != first.Recovered || snapshot["pending"] != req.Pending {
		t.Fatal(snapshot)
	}
	archive := api("GET", path+"/export"+scope, nil, 200)
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		reader, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(raw)
	}
	if len(files) != 8 || files["original.txt"] != original || files["recovered.txt"] != first.Recovered || revlabDecode(t, []byte(files["manifest.json"]))["source_sha256"] != first.SourceSHA {
		t.Fatal(files)
	}
	sums := revlabDecode(t, []byte(files["checksums.json"]))
	for name, data := range files {
		if name != "checksums.json" && sums[name] != recoveryHash(data) {
			t.Fatal("invalid export checksum", name)
		}
	}
	if recoveryHash(files["evidence-index.json"]) != first.EvidenceSHA {
		t.Fatal("evidence index differs from version")
	}
	disk := filepath.Join(rs.dataDir, first.dir(), first.ID)
	if err := os.Remove(disk); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "binary.c"), disk); err == nil {
		api("GET", path+scope, nil, 404)
	}
}
