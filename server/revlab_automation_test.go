package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabLaunchTaskSyncsSampleToHostd(t *testing.T) {
	const hostToken = "sync-test-secret-0123456789"
	sampleBytes := []byte("PK\x03\x04revlab-auto-sync-sample")
	wantSum := sha256.Sum256(sampleBytes)
	wantSHA := hex.EncodeToString(wantSum[:])

	type uploadCapture struct {
		taskID  string
		relPath string
		sha256  string
		body    []byte
		ctype   string
	}
	var (
		mu          sync.Mutex
		syncReqs    []uploadCapture
		syncAuth    string
		failSync    atomic.Bool
		syncArrived atomic.Bool
	)
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/workspace/upload" {
			if failSync.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"disk full on hostd"}`))
				return
			}
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			q := r.URL.Query()
			mu.Lock()
			syncAuth = r.Header.Get("Authorization")
			syncReqs = append(syncReqs, uploadCapture{
				taskID:  q.Get("task_id"),
				relPath: q.Get("rel_path"),
				sha256:  q.Get("sha256"),
				body:    rawBody,
				ctype:   r.Header.Get("Content-Type"),
			})
			mu.Unlock()
			syncArrived.Store(true)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"task_id":"` + q.Get("task_id") + `","rel_path":"` + q.Get("rel_path") + `","sha256":"` + wantSHA + `","size":28}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	fake := newRevlabFakeTasks(rs)

	// Register the online hostd node.
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "auto-host-1",
		Name:     "Auto Host",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	code, body := rs.upload(t, map[string]string{"label": "com.demo.syncapp"}, "com.demo.syncapp.apk", sampleBytes)
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	tgtID := revlabDecode(t, body)["id"].(string)

	// Sync must complete before the AI task starts so hostd tools immediately see the sample.
	var syncedBeforeStart atomic.Bool
	fake.mu.Lock()
	fake.onStart = func(_ string) {
		syncedBeforeStart.Store(syncArrived.Load())
	}
	fake.mu.Unlock()

	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/launch-task", map[string]any{
		"host_id": "auto-host-1",
	}, http.StatusCreated)
	out := revlabDecode(t, raw)
	taskObj, _ := out["task"].(map[string]any)
	taskID, _ := taskObj["id"].(string)
	if taskID == "" {
		t.Fatalf("missing task id in response: %s", raw)
	}
	if _, hasWarn := out["warnings"]; hasWarn {
		t.Fatalf("unexpected warnings on successful sync: %s", raw)
	}
	if !syncedBeforeStart.Load() {
		t.Fatal("task was started before POST /v1/workspace/sync completed")
	}

	mu.Lock()
	if len(syncReqs) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 workspace sync request, got %d", len(syncReqs))
	}
	req := syncReqs[0]
	gotAuth := syncAuth
	mu.Unlock()

	if gotAuth != "Bearer "+hostToken {
		t.Fatalf("sync Authorization = %q, want Bearer token", gotAuth)
	}
	if req.ctype != "application/octet-stream" {
		t.Fatalf("sync Content-Type = %q, want application/octet-stream", req.ctype)
	}
	if req.taskID != taskID {
		t.Fatalf("sync task_id = %q, want %s", req.taskID, taskID)
	}
	if req.relPath != "revlab/com.demo.syncapp.apk" {
		t.Fatalf("sync rel_path = %q, want revlab/com.demo.syncapp.apk", req.relPath)
	}
	if req.sha256 != wantSHA {
		t.Fatalf("sync sha256 = %q, want %s", req.sha256, wantSHA)
	}
	if !bytes.Equal(req.body, sampleBytes) {
		t.Fatalf("sync streamed bytes mismatch: len=%d", len(req.body))
	}

	// Failure to sync must NOT block task creation; it surfaces in warnings.
	failSync.Store(true)
	rawFail := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/launch-task", map[string]any{}, http.StatusCreated)
	outFail := revlabDecode(t, rawFail)
	warns, _ := outFail["warnings"].([]any)
	if len(warns) == 0 || !strings.Contains(fmt.Sprint(warns[0]), "disk full on hostd") {
		t.Fatalf("expected sync failure warning, got %s", rawFail)
	}
}

func TestRevlabDeviceFridaEnsure(t *testing.T) {
	const hostToken = "frida-ensure-token-12345678"
	const deviceID = "127.0.0.1:26688"

	var (
		mu        sync.Mutex
		gotPath   string
		gotBody   map[string]any
		gotAuth   string
		return404 atomic.Bool
	)
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if return404.Load() {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		gotPath = r.URL.Path
		gotBody = body
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"device_id":"127.0.0.1:26688","running":true,"started":true,"pid":4321,"binary_path":"/data/local/tmp/frida-server","device_abi":"arm64-v8a","host_frida_version":"17.9.11"}`))
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "mac-frida",
		Name:     "Mac Frida",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		LastSeen: time.Now().UTC(),
		Devices: []revlab.DeviceSummary{
			{ID: deviceID, Name: "MuMu", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true},
		},
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// 1. Explicit host_id + auto_download=true.
	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/devices/"+deviceID+"/frida/ensure", map[string]any{
		"host_id":       "mac-frida",
		"auto_download": true,
	}, http.StatusOK)
	res := revlabDecode(t, raw)
	if res["ok"] != true || res["running"] != true || res["started"] != true || res["host_id"] != "mac-frida" {
		t.Fatalf("unexpected frida/ensure response: %s", raw)
	}
	mu.Lock()
	if gotPath != "/v1/devices/"+deviceID+"/frida/ensure" || gotBody["auto_download"] != true || gotAuth != "Bearer "+hostToken {
		mu.Unlock()
		t.Fatalf("hostd got path=%q body=%v auth=%q", gotPath, gotBody, gotAuth)
	}
	mu.Unlock()

	// 2. Empty body + omitted host_id auto-resolves host owning device_id.
	rawEmpty := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/devices/"+deviceID+"/frida/ensure", nil, http.StatusOK)
	resEmpty := revlabDecode(t, rawEmpty)
	if resEmpty["running"] != true || resEmpty["host_id"] != "mac-frida" {
		t.Fatalf("empty body frida/ensure = %s", rawEmpty)
	}

	// 3. Invalid device_id -> 400; unknown explicit host_id -> 404.
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/devices/bad;dev/frida/ensure", map[string]any{}, http.StatusBadRequest)
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/devices/"+deviceID+"/frida/ensure", map[string]any{"host_id": "missing-host"}, http.StatusNotFound)

	// 4. Legacy hostd returning 404 degrades to 501 with upgrade hint.
	return404.Store(true)
	raw501 := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/devices/"+deviceID+"/frida/ensure", map[string]any{"host_id": "mac-frida"}, http.StatusNotImplemented)
	if !strings.Contains(string(raw501), "upgrade revlab-hostd") {
		t.Fatalf("expected upgrade hint in 501 response, got: %s", raw501)
	}
}

func TestRevlabTargetDynamicTraceAutoResolveAndWriteBack(t *testing.T) {
	const hostToken = "dyn-trace-secret-987654321"
	const deviceID = "emulator-5556"
	const pkgName = "com.demo.autotraced"

	var (
		mu          sync.Mutex
		gotTraceReq revlabHostdTraceRequest
		gotPath     string
		callCount   int
		return404   atomic.Bool
	)
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if return404.Load() {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/devices/"+deviceID+"/frida/trace" {
			var req revlabHostdTraceRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotPath = r.URL.Path
			gotTraceReq = req
			callCount++
			n := callCount
			mu.Unlock()

			resp := map[string]any{
				"ok":            true,
				"device_id":     deviceID,
				"package":       req.Package,
				"pid":           9876,
				"frida_started": n == 1,
				"hooked_count":  len(req.Targets),
				"duration_ms":   2345,
				"hits": []map[string]any{
					{
						"node_id":   "n-bridge",
						"name":      "Java_com_demo_autotraced_Signer_sign",
						"lang":      "native",
						"pkg":       "libsign.so",
						"addr":      "0x1a20",
						"hit_count": 3,
						"samples":   []string{"args=(uid=1001, token=supersecret999) -> ok"},
					},
					{
						// Brand-new dynamic node not yet present in static call graph.
						"node_id":     "dyn-crypto-aes",
						"name":        "javax.crypto.Cipher.doFinal",
						"lang":        "java",
						"pkg":         "javax.crypto",
						"hit_count":   2,
						"sample_args": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig12345678",
					},
					{
						// Zero hits must be ignored (not counted as dynamic hit).
						"node_id":   "n-entry",
						"name":      "MainActivity.onCreate",
						"hit_count": 0,
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	// Register an online host with an offline iOS device first and an online Android device second.
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "mac-trace",
		Name:     "Mac Trace",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		LastSeen: time.Now().UTC(),
		Devices: []revlab.DeviceSummary{
			{ID: "ios-usb-1", Name: "iPhone", Platform: revlab.PlatformIOS, Online: true},
			{ID: deviceID, Name: "Android AVD", Kind: revlab.EmuAVD, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true},
		},
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// Upload sample whose label looks like a valid Android package name (no project_meta binding!).
	code, upBody := rs.upload(t, map[string]string{"label": pkgName}, "sample.apk", []byte("PK\x03\x04trace-apk"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, upBody)
	}
	tgtID := revlabDecode(t, upBody)["id"].(string)

	// Seed static call graph with > 64 nodes across all 5 layers to verify prioritization and 64-node cap.
	g := callgraph.New(tgtID)
	nodes := []callgraph.Node{
		{ID: "n-entry", Name: "MainActivity.onCreate", Lang: callgraph.LangJava, Pkg: pkgName, Meta: map[string]any{"layer": "entry", "is_entry": true}},
		{ID: "n-bridge", Name: "Java_com_demo_autotraced_Signer_sign", Lang: callgraph.LangNative, Pkg: "libsign.so", Addr: "0x1a20", Meta: map[string]any{"layer": "bridge", "is_jni_bridge": true}},
		{ID: "n-sink", Name: "HttpURLConnection.getOutputStream", Lang: callgraph.LangJava, Pkg: "java.net", Meta: map[string]any{"layer": "sink", "is_sink": true}},
		{ID: "n-native", Name: "hmac_sha256", Lang: callgraph.LangNative, Pkg: "libsign.so", Addr: "0x2040", Meta: map[string]any{"layer": "native"}},
	}
	for i := 0; i < 80; i++ {
		nodes = append(nodes, callgraph.Node{
			ID:   fmt.Sprintf("n-app-%02d", i),
			Name: fmt.Sprintf("Helper.step%02d", i),
			Lang: callgraph.LangJava,
			Pkg:  pkgName,
			Meta: map[string]any{"layer": "app"},
		})
	}
	g.MergeStatic(nodes, nil)
	if err := rs.s.revlab.store.SaveCallGraph(context.Background(), tgtID, g); err != nil {
		t.Fatalf("SaveCallGraph: %v", err)
	}

	// 1. Zero-config {} request: auto-picks Android device, auto-resolves package from target.Label,
	//    extracts <= 64 prioritized nodes, runs hostd trace, writes hits back into call graph.
	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/dynamic-trace", map[string]any{}, http.StatusOK)
	res := revlabDecode(t, raw)

	if res["ok"] != true || res["target_id"] != tgtID || res["host_id"] != "mac-trace" || res["device_id"] != deviceID || res["package"] != pkgName {
		t.Fatalf("unexpected dynamic-trace metadata: %s", raw)
	}
	if int(res["pid"].(float64)) != 9876 || res["frida_started"] != true {
		t.Fatalf("unexpected pid/frida_started: %s", raw)
	}
	if int(res["hit_nodes"].(float64)) != 2 || int(res["total_hits"].(float64)) != 5 || int(res["duration_ms"].(float64)) != 2345 {
		t.Fatalf("unexpected hit counts/duration: %s", raw)
	}

	mu.Lock()
	traceReq := gotTraceReq
	tracePath := gotPath
	mu.Unlock()

	if tracePath != "/v1/devices/"+deviceID+"/frida/trace" {
		t.Fatalf("hostd trace path = %q", tracePath)
	}
	if traceReq.Package != pkgName || traceReq.DurationSec != 10 || !traceReq.LaunchIfStopped {
		t.Fatalf("unexpected hostd trace req defaults: %+v", traceReq)
	}
	if len(traceReq.Targets) != 64 {
		t.Fatalf("expected 64 capped trace targets, got %d", len(traceReq.Targets))
	}
	sentIDs := map[string]bool{}
	for _, tt := range traceReq.Targets {
		sentIDs[tt.NodeID] = true
	}
	for _, mustHave := range []string{"n-entry", "n-bridge", "n-sink", "n-native"} {
		if !sentIDs[mustHave] {
			t.Fatalf("high-value node %q was not included in the 64 trace targets", mustHave)
		}
	}

	// 2. Verify GET /api/revlab/callgraph/{id}?dynamic_only=1 immediately lights up both hit nodes,
	//    with HitCount > 0 and redacted trace_samples.
	cgRaw := revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/callgraph/"+tgtID+"?dynamic_only=1", nil, http.StatusOK)
	cg := revlabDecode(t, cgRaw)
	cgNodes, _ := cg["nodes"].([]any)
	if len(cgNodes) != 2 {
		t.Fatalf("expected 2 dynamic nodes in callgraph?dynamic_only=1, got %d: %s", len(cgNodes), cgRaw)
	}
	byID := map[string]map[string]any{}
	for _, item := range cgNodes {
		m := item.(map[string]any)
		byID[m["id"].(string)] = m
	}
	bridgeNode := byID["n-bridge"]
	if bridgeNode == nil || int(bridgeNode["hit_count"].(float64)) != 3 {
		t.Fatalf("n-bridge missing or wrong hit_count: %v", bridgeNode)
	}
	// Secret token in trace_samples must be redacted!
	bridgeJSON, _ := json.Marshal(bridgeNode["trace_samples"])
	if strings.Contains(string(bridgeJSON), "supersecret999") || !strings.Contains(string(bridgeJSON), "[REDACTED]") {
		t.Fatalf("expected redacted trace_samples on n-bridge, got: %s", bridgeJSON)
	}
	dynNode := byID["dyn-crypto-aes"]
	if dynNode == nil || int(dynNode["hit_count"].(float64)) != 2 {
		t.Fatalf("dyn-crypto-aes missing or wrong hit_count: %v", dynNode)
	}
	dynJSON, _ := json.Marshal(dynNode["trace_samples"])
	if strings.Contains(string(dynJSON), "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
		t.Fatalf("expected JWT redacted in dyn-crypto-aes trace_samples, got: %s", dynJSON)
	}

	// 3. Second dynamic-trace run accumulates HitCount (3+3=6 and 2+2=4).
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/dynamic-trace", map[string]any{"duration_sec": 5}, http.StatusOK)
	cgRaw2 := revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/callgraph/"+tgtID+"?dynamic_only=1", nil, http.StatusOK)
	cg2 := revlabDecode(t, cgRaw2)
	for _, item := range cg2["nodes"].([]any) {
		m := item.(map[string]any)
		switch m["id"].(string) {
		case "n-bridge":
			if int(m["hit_count"].(float64)) != 6 {
				t.Fatalf("n-bridge accumulated hit_count = %v, want 6", m["hit_count"])
			}
		case "dyn-crypto-aes":
			if int(m["hit_count"].(float64)) != 4 {
				t.Fatalf("dyn-crypto-aes accumulated hit_count = %v, want 4", m["hit_count"])
			}
		}
	}

	// 4. Legacy hostd returning 404 -> 501.
	return404.Store(true)
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/dynamic-trace", map[string]any{}, http.StatusNotImplemented)
	return404.Store(false)

	// 5. Target whose label is a filename ("demo.apk") without package_name binding -> 400.
	code2, upBody2 := rs.upload(t, map[string]string{"label": "demo.apk"}, "demo.apk", []byte("PK\x03\x04no-pkg"))
	if code2 != http.StatusCreated {
		t.Fatalf("upload2 = %d %s", code2, upBody2)
	}
	noPkgID := revlabDecode(t, upBody2)["id"].(string)
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+noPkgID+"/dynamic-trace", map[string]any{}, http.StatusBadRequest)

	// 6. No online Android device -> 400.
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "mac-trace",
		Name:     "Mac Trace",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		LastSeen: time.Now().UTC(),
		Devices:  []revlab.DeviceSummary{{ID: "ios-usb-1", Platform: revlab.PlatformIOS, Online: true}},
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/dynamic-trace", map[string]any{}, http.StatusBadRequest)
}

func TestRevlabTargetDynamicTraceCrossFlowWriteBack(t *testing.T) {
	const hostToken = "cross-flow-secret-0123456789"
	const deviceID = "emulator-5560"
	const pkgName = "com.demo.crossflow"

	var traceCalls atomic.Int32
	mockHostd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/devices/"+deviceID+"/frida/trace" {
			n := traceCalls.Add(1)
			delta := int64(5)
			if n >= 2 {
				delta = 3
			}
			resp := map[string]any{
				"ok":           true,
				"device_id":    deviceID,
				"package":      pkgName,
				"pid":          4242,
				"hooked_count": 4,
				"duration_ms":  880,
				"hits": []map[string]any{
					{
						"node_id":   "n-callee",
						"name":      "__system_property_get",
						"lang":      "native",
						"pkg":       "libc.so",
						"addr":      "0x2000",
						"hit_count": delta,
						"samples":   []string{"prop=ro.build.fingerprint"},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockHostd.Close()

	rs := newRevlabTestServer(t, mockHostd.URL, hostToken)
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "mac-cross",
		Name:     "Mac Cross",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: mockHostd.URL,
		Online:   true,
		LastSeen: time.Now().UTC(),
		Devices: []revlab.DeviceSummary{
			{ID: deviceID, Name: "Android AVD", Kind: revlab.EmuAVD, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true},
		},
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	code, upBody := rs.upload(t, map[string]string{"label": pkgName}, "crossflow.apk", []byte("PK\x03\x04crossflow"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, upBody)
	}
	tgtID := revlabDecode(t, upBody)["id"].(string)

	// Seed static call graph:
	//   n-caller-1 (0x111620) -> n-callee (__system_property_get) -> n-subcallee
	//   n-caller-2 (0x111c54) -> n-callee
	//   n-far-caller -> n-caller-1 (2 hops away, must not be included)
	g := callgraph.New(tgtID)
	g.MergeStatic(
		[]callgraph.Node{
			{ID: "n-far-caller", Name: "farEntry", Lang: callgraph.LangNative, Pkg: "libapp.so", Addr: "0x100000"},
			{ID: "n-caller-1", Name: "0x111620", Lang: callgraph.LangNative, Pkg: "libapp.so", Addr: "0x111620"},
			{ID: "n-caller-2", Name: "0x111c54", Lang: callgraph.LangNative, Pkg: "libapp.so", Addr: "0x111c54"},
			{ID: "n-callee", Name: "__system_property_get", Lang: callgraph.LangNative, Pkg: "libc.so", Addr: "0x2000"},
			{ID: "n-subcallee", Name: "__system_property_read", Lang: callgraph.LangNative, Pkg: "libc.so", Addr: "0x2100"},
		},
		[]callgraph.Edge{
			{SrcID: "n-far-caller", DstID: "n-caller-1", Kind: callgraph.EdgeStatic},
			{SrcID: "n-caller-1", DstID: "n-callee", Kind: callgraph.EdgeStatic},
			{SrcID: "n-caller-2", DstID: "n-callee", Kind: callgraph.EdgeStatic},
			{SrcID: "n-callee", DstID: "n-subcallee", Kind: callgraph.EdgeStatic},
		},
	)
	if err := rs.s.revlab.store.SaveCallGraph(context.Background(), tgtID, g); err != nil {
		t.Fatalf("SaveCallGraph: %v", err)
	}

	// 1. Execute POST /api/revlab/targets/{id}/dynamic-trace hitting n-callee (×5).
	raw1 := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/dynamic-trace", map[string]any{}, http.StatusOK)
	res1 := revlabDecode(t, raw1)
	if res1["cross_flows_updated"] != true || res1["cross_flow_id"] != "flow-dynamic-verified" {
		t.Fatalf("expected cross_flows_updated=true and cross_flow_id=flow-dynamic-verified, got: %s", raw1)
	}

	assertCrossFlow := func(path string, wantHits int) {
		t.Helper()
		cgRaw := revlabExpectStatus(t, rs, http.MethodGet, path, nil, http.StatusOK)
		cg := revlabDecode(t, cgRaw)
		flows, _ := cg["flows"].([]any)
		var matched []map[string]any
		for _, item := range flows {
			m, _ := item.(map[string]any)
			if m["id"] == "flow-dynamic-verified" {
				matched = append(matched, m)
			}
		}
		if len(matched) != 1 {
			t.Fatalf("%s: expected exactly 1 flow-dynamic-verified, got %d in %s", path, len(matched), cgRaw)
		}
		fl := matched[0]
		if fl["title"] != "动静态交叉验证实测链路" || fl["category"] != "dynamic_verified" {
			t.Fatalf("%s: unexpected flow title/category: %v", path, fl)
		}
		if fl["entry_node_id"] != "n-caller-1" {
			t.Fatalf("%s: entry_node_id = %v, want n-caller-1", path, fl["entry_node_id"])
		}
		sinkSet := map[string]bool{}
		for _, s := range fl["sink_node_ids"].([]any) {
			sinkSet[s.(string)] = true
		}
		if !sinkSet["n-callee"] {
			t.Fatalf("%s: sink_node_ids missing n-callee: %v", path, fl["sink_node_ids"])
		}
		nodeSet := map[string]bool{}
		for _, id := range fl["node_ids"].([]any) {
			nodeSet[id.(string)] = true
		}
		for _, want := range []string{"n-caller-1", "n-caller-2", "n-callee", "n-subcallee"} {
			if !nodeSet[want] {
				t.Fatalf("%s: node_ids missing %q: %v", path, want, fl["node_ids"])
			}
		}
		if nodeSet["n-far-caller"] {
			t.Fatalf("%s: 2-hop node n-far-caller should not be in 1-hop node_ids: %v", path, fl["node_ids"])
		}
		steps, ok := fl["steps"].([]any)
		if !ok || len(steps) != 1 {
			t.Fatalf("%s: expected 1 string step, got: %#v", path, fl["steps"])
		}
		stepStr, ok := steps[0].(string)
		if !ok {
			t.Fatalf("%s: steps[0] must be a plain string, got %T", path, steps[0])
		}
		wantPrefix := fmt.Sprintf("动态实测命中 __system_property_get (×%d)", wantHits)
		if !strings.Contains(stepStr, wantPrefix) || !strings.Contains(stepStr, "← 静态调用方 0x111620, 0x111c54") || !strings.Contains(stepStr, "→ 静态被调用方 __system_property_read") {
			t.Fatalf("%s: unexpected step text: %q", path, stepStr)
		}
		summary, _ := fl["summary"].(string)
		if !strings.Contains(summary, fmt.Sprintf("%d 次命中", wantHits)) {
			t.Fatalf("%s: unexpected summary: %q", path, summary)
		}
	}

	// 2. Verify both full callgraph view and dynamic_only=1 view expose flow-dynamic-verified.
	assertCrossFlow("/api/revlab/callgraph/"+tgtID, 5)
	assertCrossFlow("/api/revlab/callgraph/"+tgtID+"?dynamic_only=1", 5)

	// 3. Run dynamic-trace a second time (3 more hits => total 8) and verify idempotent update without duplicate flows.
	raw2 := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+tgtID+"/dynamic-trace", map[string]any{}, http.StatusOK)
	res2 := revlabDecode(t, raw2)
	if res2["cross_flows_updated"] != true || res2["cross_flow_id"] != "flow-dynamic-verified" {
		t.Fatalf("second run expected cross_flows_updated=true, got: %s", raw2)
	}
	assertCrossFlow("/api/revlab/callgraph/"+tgtID, 8)
	assertCrossFlow("/api/revlab/callgraph/"+tgtID+"?dynamic_only=1", 8)

	// 4. Verify degradation protection: flow upsert failure returns an error to caller without panicking.
	if updated, err := revlabUpsertDynamicCrossFlow(context.Background(), rs.s.revlabSvc(), "missing-target-id", g, nil); err == nil && updated {
		// In-memory store rejects UpsertEntities for unknown target; verify empty-hit graph returns (false, nil).
		t.Fatalf("expected missing target or zero-hit graph not to report updated")
	}
	gWithHit := callgraph.New("missing-target-id")
	gWithHit.Merge([]callgraph.Node{{ID: "n1", Name: "fn", HitCount: 2}}, nil)
	if updated, err := revlabUpsertDynamicCrossFlow(context.Background(), rs.s.revlabSvc(), "missing-target-id", gWithHit, nil); err == nil || updated {
		t.Fatalf("expected error from UpsertEntities for missing target, got updated=%v err=%v", updated, err)
	}
}
