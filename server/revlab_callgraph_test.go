package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	actool "github.com/Autumn-27/norma/tool"
)

// ---------- fixtures ----------

// revlabTestELF builds a minimal but well-formed ELF64 arm64 shared object
// with a .dynsym that exports two JNI symbols and imports network,
// anti-debug and crypto APIs, plus a .rodata holding a URL. It is what
// debug/elf (and therefore ExtractStaticSkeleton) sees in a real lib*.so.
func revlabTestELF(t *testing.T) []byte {
	t.Helper()
	type sym struct {
		name    string
		defined bool
	}
	syms := []sym{
		{"Java_com_demo_vip_VipChecker_check", true},
		{"JNI_OnLoad", true},
		{"connect", false},
		{"send", false},
		{"ptrace", false},
		{"AES_encrypt", false},
		{"fopen", false},
	}

	dynstr := []byte{0}
	nameOff := make([]uint32, len(syms))
	for i, s := range syms {
		nameOff[i] = uint32(len(dynstr))
		dynstr = append(dynstr, s.name...)
		dynstr = append(dynstr, 0)
	}
	rodata := []byte("https://api.demo-vip.example.com/v1/login\x00/proc/self/status\x00TracerPid\x00")
	text := bytes.Repeat([]byte{0x1f, 0x20, 0x03, 0xd5}, 8) // arm64 NOPs

	const (
		shText   = 4
		symSize  = 24
		shdrSize = 64
		ehdrSize = 64
	)
	var dynsym bytes.Buffer
	dynsym.Write(make([]byte, symSize)) // STN_UNDEF
	for i, s := range syms {
		var e [symSize]byte
		binary.LittleEndian.PutUint32(e[0:], nameOff[i])
		e[4] = byte(1<<4 | 2) // STB_GLOBAL | STT_FUNC
		if s.defined {
			binary.LittleEndian.PutUint16(e[6:], shText)
			binary.LittleEndian.PutUint64(e[8:], uint64(0x1000+i*16))
			binary.LittleEndian.PutUint64(e[16:], 16)
		}
		dynsym.Write(e[:])
	}

	shstr := []byte{0}
	shName := map[string]uint32{}
	for _, n := range []string{".dynstr", ".dynsym", ".rodata", ".text", ".shstrtab"} {
		shName[n] = uint32(len(shstr))
		shstr = append(shstr, n...)
		shstr = append(shstr, 0)
	}

	type section struct {
		name                  string
		typ                   uint32
		flags                 uint64
		data                  []byte
		link, info            uint32
		align, entsize, vaddr uint64
	}
	sections := []section{
		{name: ".dynstr", typ: 3, flags: 2, data: dynstr, align: 1, vaddr: 0x400},
		{name: ".dynsym", typ: 11, flags: 2, data: dynsym.Bytes(), link: 1, info: 1, align: 8, entsize: symSize, vaddr: 0x600},
		{name: ".rodata", typ: 1, flags: 2, data: rodata, align: 1, vaddr: 0x800},
		{name: ".text", typ: 1, flags: 6, data: text, align: 4, vaddr: 0x1000},
		{name: ".shstrtab", typ: 3, data: shstr, align: 1},
	}

	var body bytes.Buffer
	body.Write(make([]byte, ehdrSize))
	offsets := make([]uint64, len(sections))
	for i, s := range sections {
		for body.Len()%8 != 0 {
			body.WriteByte(0)
		}
		offsets[i] = uint64(body.Len())
		body.Write(s.data)
	}
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}
	shoff := uint64(body.Len())
	body.Write(make([]byte, shdrSize)) // SHN_UNDEF
	for i, s := range sections {
		var h [shdrSize]byte
		binary.LittleEndian.PutUint32(h[0:], shName[s.name])
		binary.LittleEndian.PutUint32(h[4:], s.typ)
		binary.LittleEndian.PutUint64(h[8:], s.flags)
		binary.LittleEndian.PutUint64(h[16:], s.vaddr)
		binary.LittleEndian.PutUint64(h[24:], offsets[i])
		binary.LittleEndian.PutUint64(h[32:], uint64(len(s.data)))
		binary.LittleEndian.PutUint32(h[40:], s.link)
		binary.LittleEndian.PutUint32(h[44:], s.info)
		binary.LittleEndian.PutUint64(h[48:], s.align)
		binary.LittleEndian.PutUint64(h[56:], s.entsize)
		body.Write(h[:])
	}

	out := body.Bytes()
	copy(out[0:], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	binary.LittleEndian.PutUint16(out[16:], 3)   // ET_DYN
	binary.LittleEndian.PutUint16(out[18:], 183) // EM_AARCH64
	binary.LittleEndian.PutUint32(out[20:], 1)
	binary.LittleEndian.PutUint64(out[24:], 0x1000) // e_entry
	binary.LittleEndian.PutUint64(out[40:], shoff)
	binary.LittleEndian.PutUint16(out[52:], ehdrSize)
	binary.LittleEndian.PutUint16(out[58:], shdrSize)
	binary.LittleEndian.PutUint16(out[60:], uint16(len(sections)+1))
	binary.LittleEndian.PutUint16(out[62:], uint16(len(sections))) // .shstrtab index
	return out
}

func revlabCGUpload(t *testing.T, rs *revlabTestServer, name string, content []byte) revlabstore.TargetRecord {
	t.Helper()
	code, body := rs.upload(t, map[string]string{"label": name}, name, content)
	if code != http.StatusCreated {
		t.Fatalf("upload %s = %d %s", name, code, body)
	}
	var out struct {
		ID      string `json:"id"`
		Label   string `json:"label"`
		RelPath string `json:"rel_path"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode upload: %v", err)
	}
	return revlabstore.TargetRecord{ID: out.ID, Label: out.Label, RelPath: out.RelPath}
}

type revlabCGView struct {
	TargetID    string                  `json:"target_id"`
	TargetLabel string                  `json:"target_label"`
	Nodes       []map[string]any        `json:"nodes"`
	Edges       []map[string]any        `json:"edges"`
	Flows       []callgraph.FeatureFlow `json:"flows"`
	Truncated   bool                    `json:"truncated"`
	Stats       map[string]float64      `json:"stats"`
	Modules     []string                `json:"modules"`
	Indicators  []string                `json:"indicators"`
}

func revlabCGGet(t *testing.T, rs *revlabTestServer, path string) revlabCGView {
	t.Helper()
	code, body := rs.do(t, http.MethodGet, path, nil)
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, code, body)
	}
	var v revlabCGView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decode %s: %v (%s)", path, err, body)
	}
	return v
}

func revlabCGNode(v revlabCGView, id string) map[string]any {
	for _, n := range v.Nodes {
		if n["id"] == id {
			return n
		}
	}
	return nil
}

func revlabExpectStatus(t *testing.T, rs *revlabTestServer, method, path string, body any, want int) []byte {
	t.Helper()
	code, raw := rs.do(t, method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, path, code, want, raw)
	}
	return raw
}

// revlabDemoGraph is a small app graph:
//
//	entry ─▶ login ─jni─▶ native_sign ─▶ net_send (network sink)
//	  │                       └────────▶ aes (crypto sink)
//	  └────▶ settings ─▶ prefs
func revlabDemoGraph() map[string]any {
	return map[string]any{
		"nodes": []map[string]any{
			{"id": "java:com.demo.MainActivity.onCreate", "symbol": "onCreate", "language": "java", "package_name": "com.demo", "is_entry": true, "semantic_name": "启动入口"},
			{"id": "java:com.demo.Login.submit", "symbol": "submit", "language": "java", "package_name": "com.demo", "class_name": "com.demo.Login"},
			{"id": "native:libdemo.so!Java_com_demo_Login_sign", "symbol": "Java_com_demo_Login_sign", "language": "native", "module_name": "libdemo.so", "address": "0x1a2b0"},
			{"id": "native:libdemo.so!net_send", "symbol": "net_send", "language": "native", "behavior": "network"},
			{"id": "native:libdemo.so!aes", "symbol": "aes_cbc", "language": "native", "behavior": "crypto"},
			{"id": "java:com.demo.Settings.open", "symbol": "open", "language": "java"},
			{"id": "java:com.demo.Prefs.read", "symbol": "read", "language": "java"},
		},
		"edges": []map[string]any{
			{"source": "java:com.demo.MainActivity.onCreate", "target": "java:com.demo.Login.submit"},
			{"source": "java:com.demo.Login.submit", "target": "native:libdemo.so!Java_com_demo_Login_sign", "kind": "jni"},
			{"src_id": "native:libdemo.so!Java_com_demo_Login_sign", "dst_id": "native:libdemo.so!net_send"},
			{"source": "native:libdemo.so!Java_com_demo_Login_sign", "target": "native:libdemo.so!aes", "kind": "static"},
			{"source": "java:com.demo.MainActivity.onCreate", "target": "java:com.demo.Settings.open"},
			{"source": "java:com.demo.Settings.open", "target": "java:com.demo.Prefs.read"},
		},
		"flows": []map[string]any{{
			"id": "flow-login-sign", "title": "登录签名", "category": "auth",
			"summary":       "登录时 native 层签名并发包",
			"entry_node_id": "java:com.demo.MainActivity.onCreate",
			"sink_node_ids": []string{"native:libdemo.so!net_send"},
			"node_ids":      []string{"java:com.demo.Login.submit", "native:libdemo.so!Java_com_demo_Login_sign"},
			"steps":         []string{"点击登录", "JNI 进入 native 签名", "发送请求"},
		}},
	}
}

func revlabCallTool(t *testing.T, s *Server, name string, input any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(input)
	for _, tool := range s.platformTools() {
		if tool.Name() != name {
			continue
		}
		res, err := tool.Call(context.Background(), raw, &actool.ToolContext{})
		if err != nil {
			t.Fatalf("%s returned a Go error: %v", name, err)
		}
		return res.Flatten(), res.IsError
	}
	t.Fatalf("tool %s not in platformTools()", name)
	return "", false
}

// ---------- 1. analyze-static on a real ELF + enhanced GET ----------

func TestRevlabCallGraphAnalyzeStaticELF(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "libdemo.so", revlabTestELF(t))

	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/analyze-static", nil, http.StatusOK)
	var v revlabCGView
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode analyze-static: %v", err)
	}
	if v.TargetID != tgt.ID || v.TargetLabel != "libdemo.so" {
		t.Fatalf("target_id/label = %q/%q", v.TargetID, v.TargetLabel)
	}
	if len(v.Nodes) < 3 || len(v.Edges) < 2 {
		t.Fatalf("static skeleton too small: %d nodes %d edges\n%s", len(v.Nodes), len(v.Edges), raw)
	}
	if len(v.Modules) == 0 {
		t.Fatalf("modules empty: %s", raw)
	}
	var sawJNI, sawSink bool
	for _, n := range v.Nodes {
		if _, ok := n["layer"].(string); !ok {
			t.Fatalf("node %v has no layer", n["id"])
		}
		if n["is_jni_bridge"] == true {
			sawJNI = true
		}
		if n["layer"] == string(callgraph.LayerSink) {
			sawSink = true
		}
	}
	if !sawJNI || !sawSink {
		t.Fatalf("expected a JNI bridge and a sink node (jni=%v sink=%v)\n%s", sawJNI, sawSink, raw)
	}
	if v.Stats["sink_nodes"] < 1 || int(v.Stats["flows_count"]) != len(v.Flows) {
		t.Fatalf("stats = %v, flows = %d", v.Stats, len(v.Flows))
	}

	// The new GET carries the same graph plus semantic fields and flows.
	got := revlabCGGet(t, rs, "/api/revlab/callgraph/"+tgt.ID)
	if len(got.Nodes) != len(v.Nodes) || len(got.Flows) != len(v.Flows) || got.TargetLabel != "libdemo.so" {
		t.Fatalf("GET = %d nodes/%d flows/label %q; analyze returned %d/%d", len(got.Nodes), len(got.Flows), got.TargetLabel, len(v.Nodes), len(v.Flows))
	}
	for _, k := range []string{"total_nodes", "total_edges", "dynamic_nodes", "dynamic_edges", "jni_bridges", "sink_nodes", "flows_count"} {
		if _, ok := got.Stats[k]; !ok {
			t.Fatalf("stats missing %q: %v", k, got.Stats)
		}
	}

	// Legacy route: same handler, every old field still present.
	code, legacyRaw := rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/callgraph", nil)
	if code != http.StatusOK {
		t.Fatalf("legacy GET = %d %s", code, legacyRaw)
	}
	var legacy map[string]any
	_ = json.Unmarshal(legacyRaw, &legacy)
	for _, k := range []string{"target_id", "target_label", "nodes", "edges", "stats", "truncated", "flows"} {
		if _, ok := legacy[k]; !ok {
			t.Fatalf("legacy response missing %q", k)
		}
	}
	for _, k := range []string{"id", "label", "symbol", "package_name", "address", "language", "hit_count", "is_jni_bridge"} {
		if _, ok := legacy["nodes"].([]any)[0].(map[string]any)[k]; !ok {
			t.Fatalf("legacy node missing %q", k)
		}
	}

	// An AI annotation must survive a static re-run. Fields the extractor also
	// sets (semantic_name/summary) are not used here: the in-memory store's
	// SaveCallGraph never overwrites existing meta keys, so overriding them is
	// only observable on Postgres.
	bridge := ""
	for _, n := range v.Nodes {
		if n["is_jni_bridge"] == true {
			bridge, _ = n["id"].(string)
			break
		}
	}
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/upsert", map[string]any{
		"nodes": []map[string]any{{"id": bridge, "pseudocode": "jint JNI_OnLoad(JavaVM *vm) { RegisterNatives(...); }", "decompiler": "ida", "hit_count": 4}},
	}, http.StatusOK)
	raw = revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/analyze-static", nil, http.StatusOK)
	_ = json.Unmarshal(raw, &v)
	if n := revlabCGNode(v, bridge); n == nil || n["decompiler"] != "ida" || n["pseudocode"] == nil || n["hit_count"] != float64(4) || n["semantic_name"] == nil {
		t.Fatalf("static re-run clobbered AI annotation on %s: %v", bridge, n)
	}

	// ?replace=1 on the in-memory store degrades to a merge, still 200.
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/analyze-static?replace=1", nil, http.StatusOK)
}

// ---------- 2. analyze-static guards: bad id, 404, traversal ----------

func TestRevlabCallGraphAnalyzeStaticGuards(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	ctx := context.Background()
	store := rs.s.revlab.store
	put := func(id, rel string) {
		t.Helper()
		if err := store.UpsertTarget(ctx, revlabstore.TargetRecord{
			ID: id, Kind: revlab.KindELF, Platform: revlab.PlatformFor(revlab.KindELF), SHA256: "00", Label: id, RelPath: rel, CreatedAt: time.Now(),
		}); err != nil {
			t.Fatalf("UpsertTarget %s: %v", id, err)
		}
	}

	// A secret right next to the data dir: traversal must not reach it.
	secret := filepath.Join(filepath.Dir(rs.dataDir), "secret.so")
	if err := os.WriteFile(secret, revlabTestELF(t), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(secret) })

	put("tgt-traversal", "../../secret.so")
	put("tgt-absolute", secret)
	put("tgt-missing", "uploads/deadbeef/gone.so")
	put("tgt-norel", "")

	// Symlink inside the sample dir pointing outside it.
	linkDir := filepath.Join(rs.dataDir, "revlab", "uploads", "link")
	if err := os.MkdirAll(linkDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(linkDir, "evil.so")); err != nil {
		t.Fatal(err)
	}
	put("tgt-symlink", "uploads/link/evil.so")

	notELF := revlabCGUpload(t, rs, "notes.so", []byte("just some text, not a binary"))

	cases := []struct {
		id   string
		want int
	}{
		{"bad..id", http.StatusBadRequest},
		{"-leading-dash", http.StatusBadRequest},
		{"tgt-never-uploaded", http.StatusNotFound},
		{"tgt-traversal", http.StatusBadRequest},
		{"tgt-absolute", http.StatusBadRequest},
		{"tgt-symlink", http.StatusBadRequest},
		{"tgt-missing", http.StatusNotFound},
		{"tgt-norel", http.StatusNotFound},
		{notELF.ID, http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+url.PathEscape(c.id)+"/analyze-static", nil, c.want)
		})
	}
	// URL-encoded traversal in the path never reaches a handler with "..".
	code, _ := rs.do(t, http.MethodPost, "/api/revlab/callgraph/..%2F..%2Fetc/analyze-static", nil)
	if code == http.StatusOK {
		t.Fatalf("encoded traversal answered 200")
	}
	// Nothing was written for refused targets.
	if g, _ := store.LoadCallGraph(ctx, "tgt-traversal"); g.NodeCount() != 0 {
		t.Fatalf("refused target got %d nodes", g.NodeCount())
	}
}

// ---------- 3. upsert merge, validation, limits ----------

func TestRevlabCallGraphUpsertMerge(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "app.apk", []byte("PK placeholder"))
	base := "/api/revlab/callgraph/" + tgt.ID

	raw := revlabExpectStatus(t, rs, http.MethodPost, base+"/upsert", revlabDemoGraph(), http.StatusOK)
	var res revlabUpsertResult
	_ = json.Unmarshal(raw, &res)
	if !res.OK || res.TargetID != tgt.ID || res.NodesAdded != 7 || res.EdgesAdded != 6 || res.FlowsSaved != 1 {
		t.Fatalf("first upsert = %+v", res)
	}

	// Second batch: enrich existing nodes, add a dynamic edge, refine the flow.
	second := map[string]any{
		"nodes": []map[string]any{{
			"id":              "native:libdemo.so!Java_com_demo_Login_sign",
			"semantic_name":   "登录签名\x00生成",
			"summary":         "HMAC-SHA256(uid|ts)",
			"layer":           "bridge",
			"process_zone":    "main",
			"pseudocode":      "int sign(char *a1) { return hmac(a1); }",
			"decompiler":      "ida",
			"static_evidence": []string{"xref: Login.submit"},
			"trace_samples":   []map[string]any{{"args": "uid=1001", "ret": "a1b2"}},
			"evidence_links":  []string{"frida://trace/1"},
			"tags":            []string{"sign", "jni"},
			"is_obfuscated":   true,
			"hit_count":       3,
		}},
		"edges": []map[string]any{{"source": "java:com.demo.Login.submit", "target": "java:com.demo.Prefs.read", "kind": "dynamic", "hit_count": 9, "sample_args": "key=token"}},
		"flows": []map[string]any{{"id": "flow-login-sign", "title": "登录签名（已确认）", "sink_node_ids": []string{"native:libdemo.so!net_send"}}},
	}
	raw = revlabExpectStatus(t, rs, http.MethodPost, base+"/upsert", second, http.StatusOK)
	res = revlabUpsertResult{}
	_ = json.Unmarshal(raw, &res)
	if res.NodesAdded != 0 || res.EdgesAdded != 1 || res.FlowsSaved != 1 {
		t.Fatalf("second upsert = %+v", res)
	}

	v := revlabCGGet(t, rs, base)
	n := revlabCGNode(v, "native:libdemo.so!Java_com_demo_Login_sign")
	if n == nil {
		t.Fatalf("enriched node missing")
	}
	want := map[string]any{
		"semantic_name": "登录签名生成", // NUL stripped
		"summary":       "HMAC-SHA256(uid|ts)",
		"layer":         "bridge",
		"process_zone":  "main",
		"decompiler":    "ida",
		"is_obfuscated": true,
		"is_jni_bridge": true,
		"module_name":   "libdemo.so",
		"address":       "0x1a2b0",
		"hit_count":     float64(3),
	}
	for k, w := range want {
		if n[k] != w {
			t.Errorf("node[%s] = %#v, want %#v", k, n[k], w)
		}
	}
	for _, k := range []string{"pseudocode", "static_evidence", "trace_samples", "evidence_links", "tags"} {
		if n[k] == nil {
			t.Errorf("node[%s] missing", k)
		}
	}
	if e := revlabCGNode(v, "java:com.demo.MainActivity.onCreate"); e["is_entry"] != true || e["layer"] != "entry" || e["semantic_name"] != "启动入口" {
		t.Errorf("entry node = %v", e)
	}
	if s := revlabCGNode(v, "native:libdemo.so!aes"); s["layer"] != "sink" || s["behavior"] != "crypto" {
		t.Errorf("sink node = %v", s)
	}
	if v.Stats["sink_nodes"] != 2 || v.Stats["flows_count"] != 1 || v.Stats["dynamic_edges"] != 1 || v.Stats["total_edges"] != 7 {
		t.Errorf("stats = %v", v.Stats)
	}
	if len(v.Flows) != 1 || v.Flows[0].Title != "登录签名（已确认）" {
		t.Errorf("flows = %+v (flow upsert must replace by id, not duplicate)", v.Flows)
	}
	var sawSample bool
	for _, e := range v.Edges {
		if e["kind"] == "dynamic" && e["sample_args"] == "key=token" {
			sawSample = true
		}
	}
	if !sawSample {
		t.Errorf("dynamic edge with sample_args missing: %v", v.Edges)
	}

	// Filters on the enhanced GET still work (q matches semantic names too).
	if f := revlabCGGet(t, rs, base+"?q="+url.QueryEscape("登录签名")); len(f.Nodes) != 1 {
		t.Errorf("q=登录签名 returned %d nodes", len(f.Nodes))
	}
	if f := revlabCGGet(t, rs, base+"?limit=2"); len(f.Nodes) != 2 || !f.Truncated {
		t.Errorf("limit=2 → %d nodes truncated=%v", len(f.Nodes), f.Truncated)
	}

	t.Run("validation", func(t *testing.T) {
		cases := []struct {
			name string
			path string
			body any
			want int
		}{
			{"bad target id", "/api/revlab/callgraph/bad..id/upsert", revlabDemoGraph(), http.StatusBadRequest},
			{"unknown target", "/api/revlab/callgraph/tgt-nope/upsert", revlabDemoGraph(), http.StatusNotFound},
			{"empty", base + "/upsert", map[string]any{}, http.StatusBadRequest},
			{"node without id", base + "/upsert", map[string]any{"nodes": []map[string]any{{"symbol": "x"}}}, http.StatusBadRequest},
			{"node id too long", base + "/upsert", map[string]any{"nodes": []map[string]any{{"id": strings.Repeat("a", revlabMaxNodeIDLen+1)}}}, http.StatusBadRequest},
			{"edge without target", base + "/upsert", map[string]any{"edges": []map[string]any{{"source": "a"}}}, http.StatusBadRequest},
			{"edge bad kind", base + "/upsert", map[string]any{"edges": []map[string]any{{"source": "a", "target": "b", "kind": "bad kind!"}}}, http.StatusBadRequest},
			{"flow bad id", base + "/upsert", map[string]any{"flows": []map[string]any{{"id": "../x", "title": "t"}}}, http.StatusBadRequest},
			{"bad evidence json type ok but huge", base + "/upsert", map[string]any{"nodes": []map[string]any{{"id": "n", "trace_samples": strings.Repeat("x", revlabMaxFreeformBytes+10)}}}, http.StatusRequestEntityTooLarge},
			{"too many nodes", base + "/upsert", map[string]any{"nodes": make([]map[string]any, revlabMaxUpsertNodes+1)}, http.StatusRequestEntityTooLarge},
			{"too many edges", base + "/upsert", map[string]any{"edges": make([]map[string]any, revlabMaxUpsertEdges+1)}, http.StatusRequestEntityTooLarge},
			{"too many flows", base + "/upsert", map[string]any{"flows": make([]map[string]any, revlabMaxUpsertFlows+1)}, http.StatusRequestEntityTooLarge},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) { revlabExpectStatus(t, rs, http.MethodPost, c.path, c.body, c.want) })
		}
		// Malformed JSON.
		req, _ := http.NewRequest(http.MethodPost, rs.ts.URL+base+"/upsert", strings.NewReader("{nodes:"))
		req.Header.Set("Authorization", "Bearer "+rs.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed JSON = %d", resp.StatusCode)
		}
	})

	t.Run("unauthenticated", func(t *testing.T) {
		resp, err := http.Post(rs.ts.URL+base+"/upsert", "application/json", strings.NewReader(`{"nodes":[{"id":"x"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("no token = %d, want 401", resp.StatusCode)
		}
	})
}

// Concurrent writers to one target must neither race (go test -race) nor
// lose nodes.
func TestRevlabNormalizeStringList(t *testing.T) {
	for _, tc := range []struct {
		raw  any
		want []string
	}{
		{"  xref  ", []string{"xref"}},
		{[]string{" b ", "", "a", "b"}, []string{"b", "a"}},
		{[]any{" b", 42, nil, "a ", "b", " "}, []string{"b", "a"}},
		{"  ", nil}, {false, nil}, {nil, nil},
	} {
		if got := revlabNormalizeStringList(tc.raw); !slices.Equal(got, tc.want) || (tc.want == nil && got != nil) {
			t.Errorf("normalize(%#v) = %#v, want %#v", tc.raw, got, tc.want)
		}
	}
}

func TestRevlabCallGraphLegacyMetadata(t *testing.T) {
	for _, tc := range []struct{ raw, layer, behavior string }{
		{"ui", "entry", ""}, {"business", "app", ""}, {" JNI ", "bridge", ""},
		{"cpp", "native", ""}, {"crypto", "sink", "crypto"}, {"system", "sink", ""},
		{"unknown-lane", "app", ""}, {"kernel_driver", "sink", "kernel_driver"},
	} {
		n := callgraph.Node{ID: "legacy", Meta: map[string]any{"layer": tc.raw, "static_evidence": "  ref  "}}
		obj := revlabNodeJSON(n)
		ev, ok := obj["static_evidence"].([]string)
		if !ok || !slices.Equal(ev, []string{"ref"}) || obj["layer"] != tc.layer || revlabMetaString(obj, "behavior") != tc.behavior {
			t.Errorf("legacy %q: %#v", tc.raw, obj)
		}
	}
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "legacy.so", revlabTestELF(t))
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	g := callgraph.New(tgt.ID)
	g.Merge([]callgraph.Node{{ID: "legacy", Meta: map[string]any{"layer": "crypto", "static_evidence": " ref "}}}, nil)
	if err := st.SaveCallGraph(ctx, tgt.ID, g); err != nil {
		t.Fatal(err)
	}
	base := "/api/revlab/targets/" + tgt.ID + "/code/"
	var tree struct {
		Symbols []revlabCodeSymbolItem `json:"symbols"`
	}
	raw := revlabExpectStatus(t, rs, http.MethodGet, base+"tree", nil, http.StatusOK)
	if err := json.Unmarshal(raw, &tree); err != nil || len(tree.Symbols) != 1 || tree.Symbols[0].EvidenceCount != 1 || tree.Symbols[0].Behavior != "crypto" {
		t.Fatalf("legacy tree: %v %s", err, raw)
	}
	raw = revlabExpectStatus(t, rs, http.MethodGet, base+"file?kind=symbol&node_id=legacy", nil, http.StatusOK)
	if !bytes.Contains(raw, []byte("//   - ref")) || !bytes.Contains(raw, []byte(`"static_evidence":["ref"]`)) {
		t.Fatalf("legacy symbol: %s", raw)
	}

	upsert := func(nodes ...revlabUpsertNode) {
		t.Helper()
		if _, err := rs.s.revlabUpsertCallGraph(ctx, tgt.ID, revlabUpsertRequest{Nodes: nodes}, 0); err != nil {
			t.Fatal(err)
		}
	}
	upsert(revlabUpsertNode{ID: "single", Layer: "crypto", StaticEvidence: json.RawMessage(`"  a "`)},
		revlabUpsertNode{ID: "explicit", Behavior: "storage"})
	upsert(revlabUpsertNode{ID: "explicit", Layer: "network", StaticEvidence: json.RawMessage(`[" b ","a",42,"b",""]`)})
	stored, err := st.LoadCallGraph(ctx, tgt.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, behavior string
		evidence     []string
	}{{"single", "crypto", []string{"a"}}, {"explicit", "storage", []string{"b", "a"}}} {
		n, _ := stored.Node(tc.id)
		ev, ok := n.Meta["static_evidence"].([]string)
		if !ok || !slices.Equal(ev, tc.evidence) || n.Meta["layer"] != "sink" || n.Meta["behavior"] != tc.behavior {
			t.Errorf("stored %s: %#v", tc.id, n.Meta)
		}
	}
}

func TestRevlabResearchAppendProjectScope(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "scope.so", revlabTestELF(t))
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	bind := func(id, status string) {
		t.Helper()
		if _, err := st.UpsertBusinessProject(ctx, revlabstore.BusinessProjectRecord{ID: id, Name: id, Status: status}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AttachProjectObject(ctx, revlabstore.ProjectObjectRecord{ProjectID: id, TargetID: tgt.ID}); err != nil {
			t.Fatal(err)
		}
	}
	appendEntry := func(title, project string) string {
		t.Helper()
		args := map[string]any{"target_id": tgt.ID, "title": title}
		if project != "" {
			args["project_id"] = project
		}
		out, failed := revlabCallTool(t, rs.s, "revlab_research_append", args)
		var rec revlabstore.ResearchEntryRecord
		if failed || json.Unmarshal([]byte(out), &rec) != nil || rec.LineID == "" {
			t.Fatalf("append %s: %s", title, out)
		}
		return rec.LineID
	}
	bind("bproj-old", "archived")
	bind("bproj-a", "active")
	a := appendEntry("single", "")
	bind("bproj-b", "active")
	generic := appendEntry("shared", "")
	b := appendEntry("explicit", " bproj-b ")
	if appendEntry("repeat generic", "") != generic || appendEntry("repeat a", "bproj-a") != a {
		t.Fatal("same-scope line was not reused")
	}
	lines, err := st.ListResearchLines(ctx, tgt.ID)
	if err != nil || len(lines) != 3 {
		t.Fatalf("lines: %+v, err: %v", lines, err)
	}
	want := map[string]string{"bproj-a": a, "bproj-b": b, "": generic}
	for _, line := range lines {
		if line.ID != want[line.ProjectID] {
			t.Errorf("unexpected line %+v, expected scopes %v", line, want)
		}
	}
	for _, bad := range []any{" ", "../bproj-a", nil} {
		if out, failed := revlabCallTool(t, rs.s, "revlab_research_append", map[string]any{"target_id": tgt.ID, "title": "invalid", "project_id": bad}); !failed {
			t.Errorf("accepted invalid project %v: %s", bad, out)
		}
	}
}

func TestRevlabCallGraphUpsertConcurrent(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "race.so", []byte("x"))
	const writers, perWriter = 8, 25
	var wg sync.WaitGroup
	errs := make(chan string, writers)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			nodes := make([]map[string]any, perWriter)
			edges := make([]map[string]any, 0, perWriter)
			for i := range nodes {
				id := fmt.Sprintf("n-%d-%d", w, i)
				nodes[i] = map[string]any{"id": id, "semantic_name": id}
				edges = append(edges, map[string]any{"source": "root", "target": id})
			}
			b, _ := json.Marshal(map[string]any{"nodes": nodes, "edges": edges})
			req, _ := http.NewRequest(http.MethodPost, rs.ts.URL+"/api/revlab/callgraph/"+tgt.ID+"/upsert", bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+rs.token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err.Error()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				errs <- fmt.Sprintf("writer %d: %d %s", w, resp.StatusCode, body)
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	v := revlabCGGet(t, rs, "/api/revlab/callgraph/"+tgt.ID)
	if len(v.Nodes) != writers*perWriter+1 || len(v.Edges) != writers*perWriter {
		t.Fatalf("after concurrent upserts: %d nodes %d edges, want %d/%d", len(v.Nodes), len(v.Edges), writers*perWriter+1, writers*perWriter)
	}
}

// ---------- 4. paths ----------

func TestRevlabCallGraphPaths(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "paths.apk", []byte("x"))
	base := "/api/revlab/callgraph/" + tgt.ID
	revlabExpectStatus(t, rs, http.MethodPost, base+"/upsert", revlabDemoGraph(), http.StatusOK)

	type pathsResp struct {
		Mode     string                 `json:"mode"`
		From     string                 `json:"from"`
		To       string                 `json:"to"`
		MaxDepth int                    `json:"max_depth"`
		Limit    int                    `json:"limit"`
		Paths    []callgraph.PathResult `json:"paths"`
	}
	get := func(q url.Values) pathsResp {
		t.Helper()
		raw := revlabExpectStatus(t, rs, http.MethodGet, base+"/paths?"+q.Encode(), nil, http.StatusOK)
		var p pathsResp
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("decode paths: %v", err)
		}
		return p
	}

	entry := "java:com.demo.MainActivity.onCreate"
	// A→B pair.
	p := get(url.Values{"from": {entry}, "to": {"native:libdemo.so!net_send"}})
	if p.Mode != "pair" || len(p.Paths) != 1 {
		t.Fatalf("pair = %+v", p)
	}
	wantIDs := []string{entry, "java:com.demo.Login.submit", "native:libdemo.so!Java_com_demo_Login_sign", "native:libdemo.so!net_send"}
	if !slices.Equal(p.Paths[0].NodeIDs, wantIDs) || p.Paths[0].Length != 3 {
		t.Fatalf("pair path = %+v", p.Paths[0])
	}
	if p.Paths[0].Edges[1].Kind != callgraph.EdgeJNI {
		t.Fatalf("second hop kind = %s, want jni", p.Paths[0].Edges[1].Kind)
	}
	// No path between unrelated nodes → empty list, not null.
	if p := get(url.Values{"from": {"java:com.demo.Prefs.read"}, "to": {entry}}); p.Paths == nil || len(p.Paths) != 0 {
		t.Fatalf("unreachable = %+v", p)
	}

	// to empty → sinks mode automatically; both sinks reached.
	p = get(url.Values{"from": {entry}})
	if p.Mode != "sinks" || len(p.Paths) != 2 {
		t.Fatalf("sinks = %+v", p)
	}
	sinks := map[string]bool{}
	for _, path := range p.Paths {
		sinks[path.NodeIDs[len(path.NodeIDs)-1]] = true
	}
	if !sinks["native:libdemo.so!net_send"] || !sinks["native:libdemo.so!aes"] {
		t.Fatalf("sink endpoints = %v", sinks)
	}
	// Bounds: defaults, clamping, depth cut-off.
	if p := get(url.Values{"from": {entry}}); p.MaxDepth != 12 || p.Limit != 8 {
		t.Fatalf("defaults = %d/%d", p.MaxDepth, p.Limit)
	}
	if p := get(url.Values{"from": {entry}, "max_depth": {"999"}, "limit": {"999"}}); p.MaxDepth != 20 || p.Limit != 32 {
		t.Fatalf("clamped = %d/%d", p.MaxDepth, p.Limit)
	}
	if p := get(url.Values{"from": {entry}, "limit": {"1"}}); len(p.Paths) != 1 {
		t.Fatalf("limit=1 → %d paths", len(p.Paths))
	}
	if p := get(url.Values{"from": {entry}, "max_depth": {"2"}}); len(p.Paths) != 0 {
		t.Fatalf("max_depth=2 should not reach depth-3 sinks: %+v", p.Paths)
	}

	for name, c := range map[string]struct {
		q    url.Values
		want int
	}{
		"pair without from": {url.Values{"to": {entry}, "mode": {"pair"}}, http.StatusBadRequest},
		"bad mode":          {url.Values{"from": {entry}, "to": {entry}, "mode": {"dfs"}}, http.StatusBadRequest},
		"unknown from":      {url.Values{"from": {"nope"}, "to": {entry}}, http.StatusNotFound},
		"unknown to":        {url.Values{"from": {entry}, "to": {"nope"}}, http.StatusNotFound},
		"from too long":     {url.Values{"from": {strings.Repeat("a", revlabMaxNodeIDLen+1)}}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			revlabExpectStatus(t, rs, http.MethodGet, base+"/paths?"+c.q.Encode(), nil, c.want)
		})
	}
	revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/callgraph/bad..id/paths?from=a", nil, http.StatusBadRequest)
}

// ---------- 5. Markdown report ----------

func TestRevlabCallGraphReport(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "Demo VIP.apk", []byte("x"))
	base := "/api/revlab/callgraph/" + tgt.ID
	revlabExpectStatus(t, rs, http.MethodPost, base+"/upsert", revlabDemoGraph(), http.StatusOK)

	var rep struct {
		TargetID string `json:"target_id"`
		Filename string `json:"filename"`
		Markdown string `json:"markdown"`
	}
	raw := revlabExpectStatus(t, rs, http.MethodGet, base+"/report", nil, http.StatusOK)
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.TargetID != tgt.ID || !strings.HasSuffix(rep.Filename, "-callgraph-report.md") || strings.ContainsAny(rep.Filename, " /\\\"") {
		t.Fatalf("report meta = %q %q", rep.TargetID, rep.Filename)
	}
	for _, want := range []string{"登录签名", "启动入口"} {
		if !strings.Contains(rep.Markdown, want) {
			t.Fatalf("full report lacks %q:\n%s", want, rep.Markdown)
		}
	}

	raw = revlabExpectStatus(t, rs, http.MethodGet, base+"/report?flow_id=flow-login-sign", nil, http.StatusOK)
	_ = json.Unmarshal(raw, &rep)
	if !strings.Contains(rep.Filename, "flow-login-sign") || !strings.Contains(rep.Markdown, "登录签名") {
		t.Fatalf("flow report = %q\n%s", rep.Filename, rep.Markdown)
	}

	req, _ := http.NewRequest(http.MethodGet, rs.ts.URL+base+"/report?raw=1", nil)
	req.Header.Set("Authorization", "Bearer "+rs.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/markdown") ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), "attachment; filename=") || !bytes.Contains(body, []byte("登录签名")) {
		t.Fatalf("raw report = %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"))
	}

	revlabExpectStatus(t, rs, http.MethodGet, base+"/report?flow_id=flow-missing", nil, http.StatusNotFound)
	revlabExpectStatus(t, rs, http.MethodGet, base+"/report?flow_id="+url.QueryEscape("../etc"), nil, http.StatusBadRequest)
	revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/callgraph/bad..id/report", nil, http.StatusBadRequest)
}

// ---------- 6. native agent tools ----------

func TestRevlabCallGraphAgentTools(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	s := rs.s
	tgt := revlabCGUpload(t, rs, "libdemo.so", revlabTestELF(t))

	names := map[string]bool{}
	for _, tool := range s.platformTools() {
		names[tool.Name()] = true
	}
	for _, k := range revlabAgentToolKeys {
		if !names[k] || !slices.Contains(platformToolKeys, k) {
			t.Fatalf("%s: in platformTools=%v, in platformToolKeys=%v", k, names[k], slices.Contains(platformToolKeys, k))
		}
	}

	// analyze_static
	out, isErr := revlabCallTool(t, s, "revlab_callgraph_analyze_static", map[string]any{"target_id": tgt.ID})
	if isErr {
		t.Fatalf("analyze_static error: %s", out)
	}
	var summary struct {
		TargetID       string             `json:"target_id"`
		NodesAdded     int                `json:"nodes_added"`
		Stats          map[string]float64 `json:"stats"`
		Modules        []string           `json:"modules"`
		SinkCategories map[string]int     `json:"sink_categories"`
		EntryNodes     []string           `json:"entry_nodes"`
		Flows          []map[string]any   `json:"flows"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode analyze_static: %v\n%s", err, out)
	}
	if summary.TargetID != tgt.ID || summary.NodesAdded < 3 || len(summary.Modules) == 0 || len(summary.SinkCategories) == 0 || len(summary.EntryNodes) == 0 {
		t.Fatalf("analyze_static summary = %s", out)
	}

	// upsert: AI writes back a semantic name and a flow.
	entry := summary.EntryNodes[0]
	out, isErr = revlabCallTool(t, s, "revlab_callgraph_upsert", map[string]any{
		"target_id": tgt.ID,
		"nodes":     []map[string]any{{"id": "native:ai!decrypt_cfg", "semantic_name": "解密配置", "behavior": "crypto", "language": "native"}},
		"edges":     []map[string]any{{"source": entry, "target": "native:ai!decrypt_cfg", "kind": "static"}},
		"flows":     []map[string]any{{"id": "flow-ai-cfg", "title": "配置解密", "entry_node_id": entry, "sink_node_ids": []string{"native:ai!decrypt_cfg"}}},
		"replace":   true, // ignored for agents
	})
	if isErr {
		t.Fatalf("upsert error: %s", out)
	}
	var up revlabUpsertResult
	_ = json.Unmarshal([]byte(out), &up)
	if up.NodesAdded != 1 || up.EdgesAdded != 1 || up.FlowsSaved != 1 || up.Replaced || up.Warning != "" {
		t.Fatalf("upsert result = %s", out)
	}
	v := revlabCGGet(t, rs, "/api/revlab/callgraph/"+tgt.ID)
	if n := revlabCGNode(v, "native:ai!decrypt_cfg"); n == nil || n["semantic_name"] != "解密配置" || n["layer"] != "sink" {
		t.Fatalf("tool write-back not visible over HTTP: %v", n)
	}
	if len(v.Nodes) < summary.NodesAdded+1 {
		t.Fatalf("agent upsert must not wipe the static graph: %d nodes", len(v.Nodes))
	}

	// paths: entry → AI node, and entry → all sinks.
	out, isErr = revlabCallTool(t, s, "revlab_callgraph_paths", map[string]any{"target_id": tgt.ID, "from": entry, "to": "native:ai!decrypt_cfg"})
	if isErr {
		t.Fatalf("paths error: %s", out)
	}
	var pr revlabPathsResult
	_ = json.Unmarshal([]byte(out), &pr)
	if pr.Mode != "pair" || len(pr.Paths) != 1 || pr.Paths[0].Length != 1 {
		t.Fatalf("pair paths = %s", out)
	}
	out, _ = revlabCallTool(t, s, "revlab_callgraph_paths", map[string]any{"target_id": tgt.ID, "from": entry, "limit": 32})
	pr = revlabPathsResult{}
	_ = json.Unmarshal([]byte(out), &pr)
	if pr.Mode != "sinks" || len(pr.Paths) < 2 {
		t.Fatalf("sink paths = %s", out)
	}

	// Errors come back as tool errors with a useful message, never Go errors.
	for name, in := range map[string]map[string]any{
		"revlab_callgraph_analyze_static": {"target_id": "../../etc"},
		"revlab_callgraph_upsert":         {"target_id": "tgt-nope", "nodes": []map[string]any{{"id": "x"}}},
		"revlab_callgraph_paths":          {"target_id": tgt.ID, "from": "no-such-node", "to": entry},
	} {
		out, isErr := revlabCallTool(t, s, name, in)
		if !isErr || out == "" {
			t.Fatalf("%s(%v) = %q isErr=%v, want a tool error", name, in, out, isErr)
		}
	}
	if out, isErr := revlabCallTool(t, s, "revlab_callgraph_upsert", map[string]any{"target_id": "tgt-nope", "nodes": []map[string]any{{"id": "x"}}}); !isErr || !strings.Contains(out, "not found") {
		t.Fatalf("unknown target message = %q", out)
	}
}

// ---------- Task #2 regression: flows[].steps as objects ----------

func TestRevlabCallGraphUpsertAcceptsObjectSteps(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "guard.apk", []byte("PK\x03\x04object-steps"))

	// Exactly the shape Kimi sent in Task #2 (8 failed upserts).
	body := map[string]any{
		"nodes": []map[string]any{{"id": "java:com.xt.Login.onClick", "is_entry": true}, {"id": "native:libguard.so!check", "behavior": "anti_debug"}},
		"flows": []map[string]any{{
			"id": "flow-card-check", "title": "卡号前缀校验",
			"sink_node_ids": []string{"native:libguard.so!check"},
			"steps": []any{
				map[string]any{"order": 1, "action": "点击登录", "detail": "调用 NativeGuard.nativeCheckCardPrefix"},
				map[string]any{"order": 2, "title": "native 校验", "node_id": "native:libguard.so!check"},
				"3. 返回校验结果",
			},
		}},
	}
	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/upsert", body, http.StatusOK)
	if !strings.Contains(string(raw), `"flows_saved":1`) {
		t.Fatalf("upsert with object steps: %s", raw)
	}
	v := revlabCGGet(t, rs, "/api/revlab/callgraph/"+tgt.ID)
	if len(v.Flows) != 1 {
		t.Fatalf("flows = %+v", v.Flows)
	}
	want := []string{"1. 点击登录 — 调用 NativeGuard.nativeCheckCardPrefix", "2. native 校验 — [native:libguard.so!check]", "3. 返回校验结果"}
	if !slices.Equal([]string(v.Flows[0].Steps), want) {
		t.Fatalf("stored steps = %q, want %q", []string(v.Flows[0].Steps), want)
	}

	// The agent tool path decodes the same struct.
	out, isErr := revlabCallTool(t, rs.s, "revlab_callgraph_upsert", map[string]any{
		"target_id": tgt.ID,
		"flows": []map[string]any{{
			"id": "flow-tool", "title": "工具写入",
			"steps": []any{map[string]any{"step": 1, "name": "取 token", "description": "SharedPreferences"}},
		}},
	})
	if isErr || !strings.Contains(out, `"flows_saved":1`) {
		t.Fatalf("tool upsert with object steps failed: %s", out)
	}
	v = revlabCGGet(t, rs, "/api/revlab/callgraph/"+tgt.ID)
	for _, f := range v.Flows {
		if f.ID == "flow-tool" && !slices.Equal([]string(f.Steps), []string{"1. 取 token — SharedPreferences"}) {
			t.Fatalf("tool-written steps = %q", []string(f.Steps))
		}
	}

	// The tool schema now tells the model to send strings.
	for _, tool := range rs.s.platformTools() {
		if tool.Name() != "revlab_callgraph_upsert" {
			continue
		}
		schemaJSON, _ := json.Marshal(tool.InputSchema())
		if !strings.Contains(string(schemaJSON), `"steps":{"description":`) ||
			!strings.Contains(string(schemaJSON), `"items":{"type":"string"}`) {
			t.Fatalf("steps schema does not declare a string array: %s", schemaJSON)
		}
	}
}

// ---------- Project card counts follow the call graph ----------

func TestRevlabTargetsListIncludesGraphCounts(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	tgt := revlabCGUpload(t, rs, "demo.apk", []byte("PK\x03\x04counts"))
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+tgt.ID+"/upsert", revlabDemoGraph(), http.StatusOK)

	code, body := rs.do(t, http.MethodGet, "/api/revlab/targets", nil)
	if code != http.StatusOK {
		t.Fatalf("list = %d %s", code, body)
	}
	var resp struct {
		Targets []map[string]any `json:"targets"`
	}
	_ = json.Unmarshal(body, &resp)
	if len(resp.Targets) != 1 {
		t.Fatalf("targets = %s", body)
	}
	card := resp.Targets[0]
	view := revlabCGGet(t, rs, "/api/revlab/callgraph/"+tgt.ID)
	// The card must agree with what the graph page shows.
	for key, want := range map[string]float64{
		"node_count": view.Stats["total_nodes"], "edge_count": view.Stats["total_edges"],
		"sink_count": view.Stats["sink_nodes"], "flow_count": view.Stats["flows_count"],
	} {
		if card[key] != want {
			t.Errorf("card %s = %v, graph view says %v", key, card[key], want)
		}
	}
	if card["node_count"] != float64(7) || card["sink_count"] != float64(2) || card["flow_count"] != float64(1) {
		t.Fatalf("card counts = %v", card)
	}
	// Backward compatible: the old fields are all still there.
	for _, k := range []string{"id", "kind", "platform", "sha256", "label", "rel_path", "created_at", "filename"} {
		if _, ok := card[k]; !ok {
			t.Errorf("legacy field %q missing from %v", k, card)
		}
	}
}
