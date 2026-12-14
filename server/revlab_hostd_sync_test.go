package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRevlabHostdAutoSyncWorkspaceArtifact(t *testing.T) {
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")

	dataDir := t.TempDir()
	relSO := "i36/work/apk/lib/arm64-v8a/libxt_guard.so"
	localSO := filepath.Join(dataDir, "tasks", "5", filepath.FromSlash(relSO))
	if err := os.MkdirAll(filepath.Dir(localSO), 0o755); err != nil {
		t.Fatal(err)
	}
	soBytes := []byte("\x7fELF\x02\x01\x01\x00libxt_guard_v1")
	if err := os.WriteFile(localSO, soBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink pointing outside the task directory must be rejected.
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dataDir, "tasks", "5", "i36", "escape.so")
	if err := os.Symlink(outsideFile, symPath); err != nil {
		t.Fatal(err)
	}

	const hostdToken = "test-hostd-bearer"
	var (
		mu          sync.Mutex
		uploaded    = map[string][]byte{}
		uploadCount atomic.Int32
		mcpCalls    atomic.Int32
		seenRelPath []string
	)
	// Pre-seed a hostd-local file (e.g., extracted by `neverd mobile`) that does
	// not exist on ARTEX's disk, to verify pass-through works too.
	uploaded["5/neverd-mobile/app-1/lib/arm64-v8a/libhostd.so"] = []byte("\x7fELFhostd")

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/workspace/upload", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+hostdToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		q := r.URL.Query()
		taskID := q.Get("task_id")
		relPath := q.Get("rel_path")
		wantSHA := q.Get("sha256")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, `{"error":"read failed"}`, http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256(body)
		gotSHA := hex.EncodeToString(sum[:])
		if wantSHA != "" && wantSHA != gotSHA {
			http.Error(w, `{"error":"sha256 mismatch"}`, http.StatusBadRequest)
			return
		}
		mu.Lock()
		uploaded[taskID+"/"+relPath] = body
		mu.Unlock()
		uploadCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"task_id":"` + taskID + `","rel_path":"` + relPath + `","sha256":"` + gotSHA + `"}`))
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+hostdToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if len(req.ID) == 0 || strings.HasPrefix(req.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"revlab-hostd","version":"test"}}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"revlab_neverd_analyze","description":"neverd","inputSchema":{"type":"object","properties":{"task_id":{"type":"string"},"rel_path":{"type":"string"}}}}]}}`))
		case "tools/call":
			mcpCalls.Add(1)
			var p struct {
				Name      string `json:"name"`
				Arguments struct {
					TaskID  string `json:"task_id"`
					RelPath string `json:"rel_path"`
				} `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			mu.Lock()
			seenRelPath = append(seenRelPath, p.Arguments.RelPath)
			data, ok := uploaded[p.Arguments.TaskID+"/"+p.Arguments.RelPath]
			mu.Unlock()
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      json.RawMessage(req.ID),
					"result": map[string]any{
						"isError": true,
						"content": []map[string]any{{"type": "text", "text": "artifact not accessible: stat workspace/" + p.Arguments.TaskID + "/" + p.Arguments.RelPath + ": no such file or directory"}},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      json.RawMessage(req.ID),
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": `{"ok":true,"size":` + json.Number(strings.TrimSpace(string(rune('0'+len(data)%10)))).String() + `,"rel_path":"` + p.Arguments.RelPath + `"}`}},
				},
			})
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	envRaw, _ := json.Marshal(map[string]string{"Authorization": "Bearer " + hostdToken})
	mcpRow := &db.MCPServer{
		Name:      "revlab-hostd",
		Transport: "http",
		URL:       ts.URL + "/mcp",
		Env:       envRaw,
		Enabled:   true,
	}
	client, err := mcphttp.New(context.Background(), mcpRow.Name, mcpRow.URL, jsonStrMap(mcpRow.Env), false, 30)
	if err != nil {
		t.Fatalf("mcphttp.New: %v", err)
	}
	defer client.Close()

	tools, err := client.Tools(context.Background())
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = %d, err=%v", len(tools), err)
	}
	if !isRevlabHostdArtifactTool(mcpRow, tools[0].Name()) {
		t.Fatalf("expected %q to match isRevlabHostdArtifactTool", tools[0].Name())
	}

	syncer := newRevlabHostdArtifactSyncer(dataDir, nil)
	wrapped := &revlabHostdSyncTool{CoreTool: tools[0], mcp: mcpRow, syncer: syncer}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 5, IntentID: 36})

	callTool := func(t *testing.T, args map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(args)
		res, err := wrapped.Call(ctx, raw, nil)
		if err != nil {
			t.Fatalf("wrapped.Call error: %v", err)
		}
		return res
	}

	// 1. Call with /workspace/... prefix: must strip prefix, auto-sync once, and succeed.
	res := callTool(t, map[string]any{
		"task_id":  "5",
		"rel_path": "/workspace/" + relSO,
		"action":   "info",
	})
	if res.IsError {
		t.Fatalf("expected /workspace/ call to succeed, got error: %s", revlabToolResultText(res))
	}
	if got := uploadCount.Load(); got != 1 {
		t.Fatalf("uploadCount = %d, want 1", got)
	}
	mu.Lock()
	gotUploaded := uploaded["5/"+relSO]
	lastRel := seenRelPath[len(seenRelPath)-1]
	mu.Unlock()
	if !bytes.Equal(gotUploaded, soBytes) {
		t.Fatalf("uploaded bytes mismatch: got %q, want %q", gotUploaded, soBytes)
	}
	if lastRel != relSO {
		t.Fatalf("hostd received rel_path = %q, want %q", lastRel, relSO)
	}

	// 2. Repeat call with relative path: size+mtime cache skips re-upload.
	res = callTool(t, map[string]any{
		"task_id":  "5",
		"rel_path": relSO,
		"action":   "funcs",
	})
	if res.IsError {
		t.Fatalf("expected relative rel_path call to succeed, got error: %s", revlabToolResultText(res))
	}
	if got := uploadCount.Load(); got != 1 {
		t.Fatalf("expected cache hit (uploadCount=1), got %d", got)
	}

	// 3. Intent-relative path (work/apk/lib/arm64-v8a/libxt_guard.so) resolves under i36/ and hits cache.
	res = callTool(t, map[string]any{
		"task_id":  "5",
		"rel_path": "work/apk/lib/arm64-v8a/libxt_guard.so",
		"action":   "info",
	})
	if res.IsError {
		t.Fatalf("expected intent-relative call to succeed, got error: %s", revlabToolResultText(res))
	}
	if got := uploadCount.Load(); got != 1 {
		t.Fatalf("expected intent-relative cache hit (uploadCount=1), got %d", got)
	}

	// 4. Modify file contents + mtime -> triggers fresh re-upload.
	updatedBytes := []byte("\x7fELF\x02\x01\x01\x00libxt_guard_v2_modified")
	if err := os.WriteFile(localSO, updatedBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(localSO, future, future)
	res = callTool(t, map[string]any{
		"task_id":  "5",
		"rel_path": relSO,
		"action":   "info",
	})
	if res.IsError {
		t.Fatalf("expected updated artifact call to succeed, got error: %s", revlabToolResultText(res))
	}
	if got := uploadCount.Load(); got != 2 {
		t.Fatalf("expected re-upload after file modification (uploadCount=2), got %d", got)
	}

	// 5. Simulate hostd losing its workspace while cache is warm -> self-heals on retry.
	mu.Lock()
	delete(uploaded, "5/"+relSO)
	mu.Unlock()
	res = callTool(t, map[string]any{
		"task_id":  "5",
		"rel_path": relSO,
		"action":   "info",
	})
	if res.IsError {
		t.Fatalf("expected cache-miss self-heal to succeed, got error: %s", revlabToolResultText(res))
	}
	if got := uploadCount.Load(); got != 3 {
		t.Fatalf("expected self-heal re-upload (uploadCount=3), got %d", got)
	}

	// 6. Hostd-local artifact (neverd-mobile output) passes through cleanly without failing.
	res = callTool(t, map[string]any{
		"task_id":  "5",
		"rel_path": "neverd-mobile/app-1/lib/arm64-v8a/libhostd.so",
		"action":   "info",
	})
	if res.IsError {
		t.Fatalf("expected hostd-local artifact to succeed, got error: %s", revlabToolResultText(res))
	}

	// 7. Traversal, absolute outside paths, cross-task mismatch, and symlink escapes MUST be rejected BEFORE hostd.
	beforeCalls := mcpCalls.Load()
	beforeUploads := uploadCount.Load()
	for _, bad := range []map[string]any{
		{"task_id": "5", "rel_path": "../../etc/passwd"},
		{"task_id": "5", "rel_path": "/workspace/../../etc/passwd"},
		{"task_id": "5", "rel_path": "/etc/passwd"},
		{"task_id": "5", "rel_path": "i36/escape.so"},
		{"task_id": "99", "rel_path": relSO},
	} {
		badRes := callTool(t, bad)
		if !badRes.IsError {
			t.Fatalf("expected rejection for %v, got ok: %s", bad, revlabToolResultText(badRes))
		}
	}
	if mcpCalls.Load() != beforeCalls || uploadCount.Load() != beforeUploads {
		t.Fatalf("rejected paths must not trigger uploads or hostd MCP calls (mcp=%d->%d, upload=%d->%d)",
			beforeCalls, mcpCalls.Load(), beforeUploads, uploadCount.Load())
	}

	// 8. Oversized file guard rejects files above maxBytes.
	syncer.maxBytes = 8
	oversized := filepath.Join(dataDir, "tasks", "5", "i36", "huge.so")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("A"), 32), 0o644); err != nil {
		t.Fatal(err)
	}
	res = callTool(t, map[string]any{"task_id": "5", "rel_path": "i36/huge.so"})
	if !res.IsError || !strings.Contains(revlabToolResultText(res), "auto-sync limit") {
		t.Fatalf("expected size limit error, got: %+v", res)
	}
	syncer.maxBytes = revlabHostdAutoSyncMaxBytes

	// 9. Concurrent calls under -race stay race-free.
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := callTool(t, map[string]any{"task_id": "5", "rel_path": "/workspace/" + relSO})
			if r.IsError {
				t.Errorf("concurrent call failed: %s", revlabToolResultText(r))
			}
		}()
	}
	wg.Wait()
}

func TestRevlabBuildLaunchSpecPathRules(t *testing.T) {
	tgt := revlabstore.TargetRecord{
		ID:       "tgt-path-rule-1",
		Kind:     "apk",
		Platform: "android",
		Label:    "com.xt.launcher",
		SHA256:   strings.Repeat("a", 64),
	}
	spec := revlabBuildLaunchSpec(tgt, "", "", "", "revlab/com.xt.launcher.apk", "127.0.0.1:26624", "mac-host", "com.xt.launcher")
	for _, want := range []string{
		"[路径规则]",
		"LS、Read、Write、Grep、Glob",
		"绝不要传 `/workspace/...`",
		"`Bash` 使用 `/workspace/...`",
		"`revlab-hostd` MCP 工具的 `rel_path`",
		"revlab/com.xt.launcher.apk",
	} {
		if !strings.Contains(spec.Description, want) {
			t.Errorf("launch spec description missing %q:\n%s", want, spec.Description)
		}
	}
}

func TestRevlabSeedIgnoresADBDeviceSerial(t *testing.T) {
	tgt := revlabstore.TargetRecord{
		ID:       "tgt-adb-seed-1",
		Kind:     "apk",
		Platform: "android",
		Label:    "com.xt.launcher",
		SHA256:   strings.Repeat("b", 64),
	}
	spec := revlabBuildLaunchSpec(tgt, "", "", "", "revlab/com.xt.launcher-2932fdf05c2b.apk", "127.0.0.1:26624", "mac-host", "com.xt.launcher")

	// RevLab launch descriptions carrying an ADB serial (127.0.0.1:26624) or
	// emulator serial must NOT parse as HTTP web targets.
	for _, text := range []string{
		spec.Description + " " + spec.Goal,
		"绑定设备: 127.0.0.1:26624（host: mac-host）",
		"device_id=127.0.0.1:26624",
		"adb -s 127.0.0.1:26624 shell pm list packages",
		"Inspect emulator-5554 logs",
		"Analyze sample on 127.0.0.1:26624 [targetless]",
	} {
		if scheme, host, port, ok := parseTarget(text); ok {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, true), want ok=false", text, scheme, host, port)
		}
	}

	// Explicit web API URL inside a RevLab task with an ADB serial MUST still parse as a web target.
	withURL := revlabBuildLaunchSpec(tgt, "", "", "抓包分析 https://api.example.com/v1/login 签名逻辑", "revlab/com.xt.launcher.apk", "127.0.0.1:26624", "mac-host", "com.xt.launcher")
	if scheme, host, port, ok := parseTarget(withURL.Description + " " + withURL.Goal); !ok || scheme != "https" || host != "api.example.com" || port != 443 {
		t.Fatalf("parseTarget(revlab with explicit URL) = (%q, %q, %d, %v), want https://api.example.com:443", scheme, host, port, ok)
	}

	// Normal HTTP/HTTPS and bare web targets must stay untouched.
	for _, tc := range []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess http://127.0.0.1:3000/login", "http", "127.0.0.1", 3000},
		{"Test 10.0.0.5:8080", "http", "10.0.0.5", 8080},
		{"Audit example.com", "https", "example.com", 443},
	} {
		if scheme, host, port, ok := parseTarget(tc.text); !ok || scheme != tc.scheme || host != tc.host || port != tc.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v), want (%q, %q, %d, true)",
				tc.text, scheme, host, port, ok, tc.scheme, tc.host, tc.port)
		}
	}

	// End-to-end check on POST /api/revlab/targets/{id}/launch-task seedText.
	rs := newRevlabTestServer(t, "", "")
	var (
		seedMu    sync.Mutex
		seenSeeds []string
		nextID    atomic.Int32
	)
	rs.s.revlab.tasks = revlabTaskBackend{
		create: func(_ context.Context, _ revlabTaskSpec) (string, error) {
			return json.Number(strings.TrimSpace(string(rune('0' + nextID.Add(1))))).String(), nil
		},
		start: func(_ string, seedText string) {
			seedMu.Lock()
			seenSeeds = append(seenSeeds, seedText)
			seedMu.Unlock()
		},
	}
	code, body := rs.upload(t, map[string]string{"label": "com.xt.launcher"}, "com.xt.launcher.apk", []byte("PK\x03\x04adb-seed"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	id := revlabDecode(t, body)["id"].(string)

	// Launch with ADB device serial and no web URL -> empty seedText (no http://127.0.0.1:26624).
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{
		"device_id": "127.0.0.1:26624",
		"host_id":   "mac-host",
	}, http.StatusCreated)
	// Launch with ADB device serial + explicit API URL -> seeds only that API URL.
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{
		"device_id": "127.0.0.1:26624",
		"goal":      "抓包分析 https://api.example.com/v1/login 签名并复现",
	}, http.StatusCreated)

	seedMu.Lock()
	defer seedMu.Unlock()
	if len(seenSeeds) != 2 {
		t.Fatalf("seenSeeds = %v, want 2 entries", seenSeeds)
	}
	if seenSeeds[0] != "" {
		t.Fatalf("revlab launch without explicit URL seeded %q, want empty string", seenSeeds[0])
	}
	if seenSeeds[1] != "https://api.example.com/v1/login" {
		t.Fatalf("revlab launch with explicit URL seeded %q, want https://api.example.com/v1/login", seenSeeds[1])
	}
}
