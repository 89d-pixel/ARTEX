package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab/callgraph"
)

func buildTestAPKBytes(t *testing.T, extraFile, extraContent string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"AndroidManifest.xml":      "<manifest package=\"com.demo.login\"/>",
		"assets/config.json":       `{"api":"https://api.example.test/v1/login"}`,
		"lib/arm64-v8a/libsign.so": "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00",
	}
	if extraFile != "" {
		files[extraFile] = extraContent
	}
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func (rs *revlabTestServer) codeSample(t *testing.T, name string, data []byte) string {
	t.Helper()
	status, body := rs.upload(t, nil, name, data)
	if status != http.StatusCreated {
		t.Fatalf("upload %s: %d %s", name, status, body)
	}
	return revlabDecode(t, body)["id"].(string)
}

func (rs *revlabTestServer) expectProjectStatus(t *testing.T, method, route string, req any, want int) []byte {
	t.Helper()
	status, body := rs.do(t, method, "/api/revlab/"+route, req)
	if status != want {
		t.Fatalf("%s %s: got %d want %d: %.500s", method, route, status, want, body)
	}
	return body
}

func TestRevlabCodePathsAndPreviewLimits(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"valid.txt", "../secret", "/absolute", "folder/../alias", "bad\\file", "link"} {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		data := "unlisted"
		if name == "link" {
			h.SetMode(os.ModeSymlink | 0777)
		}
		if name == "valid.txt" {
			data = strings.Repeat("x", 4*revlabMaxCodeReadBytes)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	id := rs.codeSample(t, "test.apk", buf.Bytes())
	code := "targets/" + id + "/code/"
	root := revlabDecompiledDir(rs.dataDir, id)
	if err := os.MkdirAll(filepath.Join(root, "src"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	for _, file := range []string{filepath.Join(root, "src", "ok.go"), filepath.Join(outside, "secret")} {
		if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, dest := range map[string]string{"dir": outside, "link": filepath.Join(outside, "secret"), "local": filepath.Join(root, "src")} {
		if err := os.Symlink(dest, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{"workspace", "archive"} {
		for _, name := range []string{"../secret", "/etc/passwd", "..\\..\\secret", "..", ".", "", "src/../secret", "C:/secret", "%2e%2e%2fsecret", "a\x00b"} {
			rs.expectProjectStatus(t, "GET", code+"file?kind="+kind+"&path="+url.QueryEscape(name), nil, 400)
		}
		rs.expectProjectStatus(t, "GET", code+"file?kind="+kind+"&path=link", nil, 404)
	}
	for _, name := range []string{"dir/secret", "local/ok.go", "src"} {
		rs.expectProjectStatus(t, "GET", code+"file?kind=workspace&path="+name, nil, 404)
	}
	rs.expectProjectStatus(t, "GET", code+"file?kind=archive&path=alias", nil, 404)
	rs.expectProjectStatus(t, "GET", code+"file?kind=workspace&path=src/ok.go", nil, 200)
	tree := revlabDecode(t, rs.expectProjectStatus(t, "GET", code+"tree", nil, 200))
	files := tree["files"].([]any)
	if len(files) != 2 || files[0].(map[string]any)["path"] != "src/ok.go" || files[1].(map[string]any)["path"] != "valid.txt" {
		t.Fatalf("unexpected files: %v", files)
	}
	preview := revlabDecode(t, rs.expectProjectStatus(t, "GET", code+"file?kind=archive&path=valid.txt", nil, 200))
	if preview["truncated"] != true || len(preview["content"].(string)) != revlabMaxCodeReadBytes {
		t.Fatal("preview not capped")
	}
	if err := os.Rename(root, root+".orig"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, root); err != nil {
		t.Fatal(err)
	}
	rs.expectProjectStatus(t, "GET", code+"file?kind=workspace&path=secret", nil, 404)
	tree = revlabDecode(t, rs.expectProjectStatus(t, "GET", code+"tree", nil, 200))
	if len(tree["files"].([]any)) != 1 {
		t.Fatal("symlink root listed")
	}
}

func TestRevlabCodeSingleBinaryAndBrokenArchive(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	for name, magic := range map[string]string{"libdemo.so": "\x7fELF", "broken.apk": "PK\x03\x04"} {
		id := rs.codeSample(t, name, []byte(magic+strings.Repeat("Z", revlabMaxHexPreviewBytes)))
		prefix := "targets/" + id + "/code/"
		tree := revlabDecode(t, rs.expectProjectStatus(t, "GET", prefix+"tree", nil, 200))
		files := tree["files"].([]any)
		if len(files) != 1 || files[0].(map[string]any)["path"] != name || files[0].(map[string]any)["kind"] != "archive" {
			t.Fatalf("raw tree: %v", files)
		}
		route := prefix + "file?kind=archive&path="
		rs.expectProjectStatus(t, "GET", route+"unknown", nil, 404)
		file := revlabDecode(t, rs.expectProjectStatus(t, "GET", route+name, nil, 200))
		if file["is_binary"] != true || file["truncated"] != true || !strings.Contains(file["content"].(string), revlabFormatHexDump([]byte(magic))[:21]) {
			t.Errorf("bad hex preview: %s", name)
		}
	}
}

func TestRevlabProjectIsolationAndInvalidInput(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	id := rs.codeSample(t, "common.apk", buildTestAPKBytes(t, "", ""))
	other := rs.codeSample(t, "other.apk", buildTestAPKBytes(t, "v2", "2"))
	target := "targets/" + id
	create := func(name string) string {
		body := rs.expectProjectStatus(t, "POST", "projects", map[string]any{"name": name, "target_ids": []string{id}}, 201)
		return revlabDecode(t, body)["id"].(string)
	}
	a, b := create("A"), create("B")
	p := "projects/" + a
	rs.expectProjectStatus(t, "POST", "projects", map[string]string{"name": " "}, 400)
	rs.expectProjectStatus(t, "PATCH", p, map[string]string{"status": "unknown"}, 400)
	rs.expectProjectStatus(t, "POST", p+"/objects", map[string]string{"target_id": id, "role": "unknown"}, 400)
	rs.expectProjectStatus(t, "PUT", target+"/symbols", map[string]string{"symbol_id": "f", "source": "unknown"}, 400)
	rs.expectProjectStatus(t, "POST", target+"/research/lines", map[string]string{"title": "  "}, 400)
	rs.expectProjectStatus(t, "POST", target+"/research/lines", map[string]string{"title": "x", "status": "unknown"}, 400)
	rs.expectProjectStatus(t, "GET", p+"/diff?base="+id+"&head="+id, nil, 400)
	rs.expectProjectStatus(t, "GET", p+"/diff?base="+id+"&head="+other, nil, 404)
	rs.expectProjectStatus(t, "PUT", target+"/symbols", map[string]string{"symbol_id": "f", "semantic_name": "name"}, 200)
	rs.expectProjectStatus(t, "DELETE", p, nil, 200)
	store := rs.s.revlabSvc().store
	check := func(want int) {
		t.Helper()
		links, err := store.ListProjectObjects(t.Context(), "")
		if err != nil || len(links) != want || (want > 0 && (links[0].ProjectID != b || links[0].TargetID != id)) {
			t.Fatalf("links=%v err=%v", links, err)
		}
		maps, err := store.ListSymbolMappings(t.Context(), id)
		if err != nil || len(maps) != want {
			t.Fatalf("maps=%v err=%v", maps, err)
		}
		if _, ok, err := store.GetBusinessProject(t.Context(), b); err != nil || !ok {
			t.Fatalf("lost B: %v", err)
		}
	}
	check(1)
	rs.expectProjectStatus(t, "GET", target+"/code/file?kind=archive&path=assets/config.json", nil, 200)
	// Referenced by business project B -> refuse plain DELETE with 409 Conflict unless ?force=1.
	rs.expectProjectStatus(t, "DELETE", target, nil, 409)
	rs.expectProjectStatus(t, "DELETE", target+"?force=1", nil, 200)
	check(0)
	rs.expectProjectStatus(t, "GET", target+"/code/tree", nil, 404)
}

func TestRevlabSymbolSyncPreservesNodeMeta(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	src := rs.codeSample(t, "a.apk", []byte("a"))
	dst := rs.codeSample(t, "b.apk", []byte("b"))
	store := rs.s.revlabSvc().store
	meta := map[string]any{"summary": "original summary", "pseudocode": "return 1;", "static_evidence": []any{"a", "b"}, "trace_samples": []any{map[string]any{"x": "y"}}, "custom": "keep", "semantic_name": "old"}
	for _, id := range []string{src, dst} {
		g := callgraph.New(id)
		g.MergeStatic([]callgraph.Node{{ID: "f", Name: id, Meta: meta, HitCount: 7}}, nil)
		if err := store.SaveCallGraph(t.Context(), id, g); err != nil {
			t.Fatal(err)
		}
	}
	check := func(id, name string, reviewed bool) {
		t.Helper()
		g, err := store.LoadCallGraph(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		node, ok := g.Node("f")
		if !ok || node.HitCount != 7 || node.Name != id || node.Meta["semantic_name"] != name || node.Meta["symbol_reviewed"] != reviewed {
			t.Fatalf("bad synced node: %+v", node)
		}
		for k, v := range meta {
			if k != "semantic_name" && !reflect.DeepEqual(node.Meta[k], v) {
				t.Fatalf("changed %s: %v", k, node.Meta[k])
			}
		}
	}
	for _, name := range []string{"first", "second"} {
		rs.expectProjectStatus(t, "PUT", "targets/"+src+"/symbols", map[string]any{"symbol_id": "f", "semantic_name": name, "reviewed": true, "comment": "separate comment"}, 200)
		check(src, name, true)
	}
	rs.expectProjectStatus(t, "POST", "targets/"+dst+"/symbols/inherit", map[string]string{"from_target_id": src}, 200)
	check(dst, "second", false)
}

func TestRevlabBusinessProjectsDiffAndCodeReaderAPI(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")

	// Upload two APK versions.
	code, body := rs.upload(t, nil, "demo-v1.apk", buildTestAPKBytes(t, "assets/v1.txt", "v1"))
	if code != http.StatusCreated {
		t.Fatalf("upload v1: %d %s", code, body)
	}
	v1ID := revlabDecode(t, body)["id"].(string)

	code, body = rs.upload(t, nil, "demo-v2.apk", buildTestAPKBytes(t, "assets/v2.txt", "v2"))
	if code != http.StatusCreated {
		t.Fatalf("upload v2: %d %s", code, body)
	}
	v2ID := revlabDecode(t, body)["id"].(string)

	// Populate callgraph nodes on v1 & v2 (including pseudocode).
	code, body = rs.do(t, http.MethodPost, "/api/revlab/callgraph/"+v1ID+"/upsert", map[string]any{
		"nodes": []map[string]any{
			{"id": "com.demo.Sign.sign", "name": "a.b.c", "lang": "java", "pkg": "com.demo", "layer": "app", "pseudocode": "String a(String s) { return nativeSign(s); }"},
			{"id": "libsign!nativeSign", "name": "Java_com_demo_Sign_nativeSign", "lang": "native", "addr": "0x14a20", "layer": "native", "behavior": "crypto"},
		},
		"edges": []map[string]any{
			{"source": "com.demo.Sign.sign", "target": "libsign!nativeSign", "kind": "jni"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("upsert v1 graph: %d %s", code, body)
	}

	code, body = rs.do(t, http.MethodPost, "/api/revlab/callgraph/"+v2ID+"/upsert", map[string]any{
		"nodes": []map[string]any{
			{"id": "com.demo.Sign.sign", "name": "a.b.c", "lang": "java", "pkg": "com.demo", "layer": "app"},
			{"id": "libsign!nativeSign", "name": "Java_com_demo_Sign_nativeSign", "lang": "native", "addr": "0x15100", "layer": "native", "behavior": "crypto"},
			{"id": "libsign!deviceRisk", "name": "sub_18000", "lang": "native", "addr": "0x18000", "layer": "sink", "behavior": "device"},
		},
		"edges": []map[string]any{
			{"source": "com.demo.Sign.sign", "target": "libsign!nativeSign", "kind": "jni"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("upsert v2 graph: %d %s", code, body)
	}

	// 1. Create empty business project first (e.g. "登录姿势"), then attach both versions.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/projects", map[string]any{
		"name":          "登录姿势",
		"research_goal": "对比 v1 与 v2 登录签名变化",
	})
	if code != http.StatusCreated {
		t.Fatalf("POST business project: %d %s", code, body)
	}
	var proj revlabBusinessProjectDTO
	if err := json.Unmarshal(body, &proj); err != nil {
		t.Fatalf("decode project: %v", err)
	}
	if len(proj.Objects) != 0 {
		t.Fatalf("expected empty project initially, got %d objects", len(proj.Objects))
	}

	code, body = rs.do(t, http.MethodPost, "/api/revlab/projects/"+proj.ID+"/objects", map[string]any{
		"target_id":   v1ID,
		"role":        "primary",
		"version_tag": "v1.0",
	})
	if code != http.StatusOK {
		t.Fatalf("attach v1: %d %s", code, body)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/projects/"+proj.ID+"/objects", map[string]any{
		"target_id":   v2ID,
		"role":        "version",
		"version_tag": "v2.0",
	})
	if code != http.StatusOK {
		t.Fatalf("attach v2: %d %s", code, body)
	}

	// 2. Test Code Tree & File Reader (archive text, archive binary hex, symbol pseudocode + xrefs).
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+v1ID+"/code/tree", nil)
	if code != http.StatusOK {
		t.Fatalf("GET code tree: %d %s", code, body)
	}
	tree := revlabDecode(t, body)
	stats := tree["stats"].(map[string]any)
	if stats["file_count"].(float64) < 4 || stats["symbol_count"].(float64) != 2 || stats["pseudocode_count"].(float64) != 1 {
		t.Fatalf("unexpected code tree stats: %+v", stats)
	}

	// Read archive JSON text file.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+v1ID+"/code/file?kind=archive&path=assets/config.json", nil)
	if code != http.StatusOK {
		t.Fatalf("GET archive json: %d %s", code, body)
	}
	fileResp := revlabDecode(t, body)
	if fileResp["is_binary"].(bool) || !bytes.Contains(body, []byte("api.example.test")) {
		t.Fatalf("unexpected archive json preview: %s", body)
	}

	// Read archive binary .so -> hex dump preview.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+v1ID+"/code/file?kind=archive&path=lib/arm64-v8a/libsign.so", nil)
	if code != http.StatusOK {
		t.Fatalf("GET archive so: %d %s", code, body)
	}
	soResp := revlabDecode(t, body)
	if !soResp["is_binary"].(bool) || !bytes.Contains(body, []byte("7f 45 4c 46")) {
		t.Fatalf("expected ELF hex preview: %s", body)
	}

	// Read symbol with pseudocode and callees xref.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+v1ID+"/code/file?kind=symbol&node_id=com.demo.Sign.sign", nil)
	if code != http.StatusOK {
		t.Fatalf("GET symbol file: %d %s", code, body)
	}
	symResp := revlabDecode(t, body)
	if symResp["is_synthetic"].(bool) || len(symResp["callees"].([]any)) != 1 {
		t.Fatalf("expected real pseudocode + 1 callee: %s", body)
	}

	// 3. Semantic symbol rename on v1, reviewed override on v2, then inherit v1 -> v2 (R08).
	code, body = rs.do(t, http.MethodPut, "/api/revlab/targets/"+v1ID+"/symbols", map[string]any{
		"symbol_id":     "com.demo.Sign.sign",
		"semantic_name": "登录请求签名入口",
		"comment":       "调用 libsign.so",
		"reviewed":      true,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT v1 symbol 1: %d %s", code, body)
	}
	code, body = rs.do(t, http.MethodPut, "/api/revlab/targets/"+v1ID+"/symbols", map[string]any{
		"symbol_id":     "libsign!nativeSign",
		"semantic_name": "Native HMAC 签名核心",
		"reviewed":      true,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT v1 symbol 2: %d %s", code, body)
	}
	// Mark com.demo.Sign.sign as human-reviewed on v2 so inheritance must preserve it.
	code, body = rs.do(t, http.MethodPut, "/api/revlab/targets/"+v2ID+"/symbols", map[string]any{
		"symbol_id":     "com.demo.Sign.sign",
		"semantic_name": "v2 新版人工确认签名",
		"reviewed":      true,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT v2 symbol: %d %s", code, body)
	}

	// 4. Diff v1 -> v2.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/projects/"+proj.ID+"/diff?base="+v1ID+"&head="+v2ID, nil)
	if code != http.StatusOK {
		t.Fatalf("GET diff: %d %s", code, body)
	}
	diff := revlabDecode(t, body)
	diffSum := diff["summary"].(map[string]any)
	if diffSum["added_nodes"].(float64) != 1 || diffSum["added_sinks"].(float64) != 1 || diffSum["inheritable_syms"].(float64) != 1 || diffSum["protected_reviewed"].(float64) != 1 {
		t.Fatalf("unexpected diff summary: %+v", diffSum)
	}

	// 5. Inherit v1 -> v2 symbols and verify human-reviewed protection.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+v2ID+"/symbols/inherit", map[string]any{
		"from_target_id": v1ID,
	})
	if code != http.StatusOK {
		t.Fatalf("POST inherit: %d %s", code, body)
	}
	inh := revlabDecode(t, body)
	if inh["inherited"].(float64) != 1 || inh["skipped_reviewed"].(float64) != 1 {
		t.Fatalf("unexpected inherit response: %+v", inh)
	}
}
