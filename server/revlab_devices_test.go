package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	e2eHostID     = "e2e-mac"
	e2eHostToken  = "hostd-e2e-secret-0123456789"
	e2eADB        = "/fake/platform-tools/adb"
	e2eMuMuCLI    = "/Applications/MuMuPlayer Pro.app/Contents/MacOS/mumu-cli"
	e2eEmulator   = "/fake/sdk/emulator/emulator"
	e2eAAPT2      = "/fake/build-tools/aapt2"
	e2eMuMuDevice = "127.0.0.1:26688"
)

// e2eTools stands in for adb / mumu-cli / aapt2 on the hostd side and records
// every argv hostd executes.
type e2eTools struct {
	mu    sync.Mutex
	calls [][]string
}

func (f *e2eTools) run(_ context.Context, req hostd.ToolExecRequest) (hostd.ToolExecResult, error) {
	argv := append([]string{req.Binary}, req.Args...)
	f.mu.Lock()
	f.calls = append(f.calls, argv)
	f.mu.Unlock()
	joined := strings.Join(req.Args, " ")
	switch {
	case req.Binary == e2eMuMuCLI && joined == "info all":
		return hostd.ToolExecResult{Stdout: `{"errcode":0,"return":{"count":2,"results":[` +
			`{"index":0,"name":"MuMu-0","state":"stopped","adb_port":0},` +
			`{"index":2,"name":"我的安卓(2)","state":"running","adb_port":26688}]}}`}, nil
	case req.Binary == e2eMuMuCLI:
		return hostd.ToolExecResult{Stdout: `{"errcode":0,"message":""}`}, nil
	case req.Binary == e2eADB && strings.HasPrefix(joined, "connect "):
		return hostd.ToolExecResult{Stdout: "connected to " + req.Args[1] + "\n"}, nil
	case req.Binary == e2eADB && strings.Contains(joined, " install -r "):
		return hostd.ToolExecResult{Stdout: "Performing Streamed Install\nSuccess\n"}, nil
	case req.Binary == e2eAAPT2:
		return hostd.ToolExecResult{Stdout: "package: name='com.demo.vip' versionCode='7'\n"}, nil
	}
	return hostd.ToolExecResult{}, nil
}

func (f *e2eTools) ran(argv ...string) bool {
	want := strings.Join(argv, "\x00")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Join(c, "\x00") == want {
			return true
		}
	}
	return false
}

// TestRevlabServerWithRealHostd drives the ARTEX RevLab API against a real
// revlab-hostd HTTP server (only subprocesses and screencap are faked):
// probe → emulators → devices → input → proxy → connect → install → SSE
// stream relay → CA download, plus /health disclosure and SSRF rejection.
func TestRevlabServerWithRealHostd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ---- real hostd ----
	tools := &e2eTools{}
	png := []byte("\x89PNG\r\n\x1a\n-e2e-frame")
	devices := []revlab.DeviceSummary{
		{ID: e2eMuMuDevice, Name: "MuMu", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: e2eMuMuDevice},
	}
	hostdSrv, err := hostd.NewServer(hostd.Config{
		HostID:         e2eHostID,
		HostName:       "E2E Mac",
		ListenAddr:     "127.0.0.1:0",
		Token:          e2eHostToken,
		WorkspaceRoot:  t.TempDir(),
		StreamInterval: 100 * time.Millisecond,
		Prober: func(_ context.Context, cfg hostd.Config) hostd.ProbeResult {
			return hostd.ProbeResult{
				Host: revlab.HostNode{
					ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
					Online: true, Tools: []string{"adb", "mumu", "avd", "aapt2"}, Devices: devices,
				},
				ToolPaths: map[string]string{"adb": e2eADB, "mumu": e2eMuMuCLI, "avd_emulator": e2eEmulator, "aapt2": e2eAAPT2},
				AVDNames:  []string{"Pixel_7_API_35"},
				Devices:   devices,
			}
		},
		FrameCapturer: func(context.Context, string) ([]byte, error) { return png, nil },
		CommandRunner: tools.run,
	})
	if err != nil {
		t.Fatalf("hostd.NewServer: %v", err)
	}
	hostdTS := httptest.NewServer(hostdSrv.Handler())
	defer hostdTS.Close()
	hostdRoot := hostdSrv.Config().WorkspaceRoot

	// ---- real ARTEX API mux with permission enforcement and a live session ----
	dataDir := t.TempDir()
	sessions := newMemSessions()
	s := &Server{ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: sessions}
	s.initRevlab(dataDir)
	svc := s.revlab
	svc.hostdToken = e2eHostToken
	svc.bridgeIdleCheck = 100 * time.Millisecond
	exp := time.Now().Add(time.Hour)
	if _, err := sessions.CreateSession("revlab-e2e", 1, exp, "go-test", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	session, err := signSessionJWT(s.jwtKey, 0, "revlab-e2e", artexUsername, exp)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	s.registerRevlabRoutes(mux)
	api := httptest.NewServer(s.requirePerm(mux))
	defer api.Close()
	// Runs before the Close calls above: httptest.Server.Close waits for open
	// connections, so a bridge that failed to exit would turn a failing
	// assertion into a 10-minute hang instead of a clear failure.
	defer func() {
		cancel()
		svc.close()
		hostdTS.CloseClientConnections()
		api.CloseClientConnections()
	}()

	call := func(method, path string, body any) (int, map[string]any, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, _ := http.NewRequestWithContext(ctx, method, api.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+session)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out, raw
	}

	// 0. Every RevLab route needs an ARTEX session.
	for _, p := range []string{"/api/revlab/emulators", "/api/revlab/devices", "/api/revlab/devices/" + e2eMuMuDevice + "/stream?host_id=" + e2eHostID} {
		resp, err := http.Get(api.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s without session = %d, want 401", p, resp.StatusCode)
		}
	}

	// 1. probeRemoteHost registers the real hostd.
	rec, err := svc.probeRemoteHost(ctx, hostdTS.URL)
	if err != nil {
		t.Fatalf("probeRemoteHost: %v", err)
	}
	if rec.ID != e2eHostID || rec.OS != revlab.HostDarwin || len(rec.Devices) != 1 {
		t.Fatalf("unexpected host record: %+v", rec)
	}

	// 2. Emulator inventory aggregated across hosts with host metadata.
	code, out, raw := call(http.MethodGet, "/api/revlab/emulators", nil)
	if code != http.StatusOK {
		t.Fatalf("emulators = %d (%s)", code, raw)
	}
	var emuResp struct {
		Emulators []revlabEmulatorJSON `json:"emulators"`
		Errors    []revlabHostError    `json:"errors"`
	}
	_ = json.Unmarshal(raw, &emuResp)
	if len(emuResp.Errors) != 0 {
		t.Fatalf("emulator errors: %+v", emuResp.Errors)
	}
	var mumu2, avd *revlabEmulatorJSON
	for i := range emuResp.Emulators {
		e := &emuResp.Emulators[i]
		if e.HostID != e2eHostID || e.HostName != "E2E Mac" || e.HostOS != "darwin" {
			t.Errorf("emulator %s missing host metadata: %+v", e.ID, e)
		}
		switch {
		case e.Kind == "mumu" && e.Name == "2":
			mumu2 = e
		case e.Kind == "avd":
			avd = e
		}
	}
	if mumu2 == nil || mumu2.State != "running" || !mumu2.Running || mumu2.DeviceID != e2eMuMuDevice || !mumu2.Controllable {
		t.Fatalf("running MuMu #2 not reported correctly: %s", raw)
	}
	if avd == nil || avd.State != "stopped" || avd.Name != "Pixel_7_API_35" {
		t.Fatalf("stopped AVD not reported: %s", raw)
	}

	// 3. Emulator start goes through the emulator package's argv builder.
	code, out, raw = call(http.MethodPost, "/api/revlab/emulators/action", map[string]any{"host_id": e2eHostID, "kind": "mumu", "name": "0", "action": "start"})
	if code != http.StatusOK || out["ok"] != true || out["state"] != "starting" || !tools.ran(e2eMuMuCLI, "open", "0") {
		t.Fatalf("emulator start = %d (%s)", code, raw)
	}
	for _, bad := range []map[string]any{
		{"host_id": e2eHostID, "kind": "mumu", "name": "0;id", "action": "start"},
		{"host_id": e2eHostID, "kind": "mumu", "name": "--help", "action": "start"},
		{"host_id": e2eHostID, "kind": "bluestacks", "name": "0", "action": "start"},
		{"kind": "mumu", "name": "0", "action": "start"},
		{"host_id": "../etc", "kind": "mumu", "name": "0", "action": "start"},
	} {
		if code, _, raw := call(http.MethodPost, "/api/revlab/emulators/action", bad); code != http.StatusBadRequest {
			t.Errorf("emulator action %v = %d (%s), want 400", bad, code, raw)
		}
	}
	if code, _, raw := call(http.MethodPost, "/api/revlab/emulators/action", map[string]any{"host_id": "ghost-host", "kind": "mumu", "name": "0", "action": "start"}); code != http.StatusNotFound {
		t.Errorf("unknown host = %d (%s), want 404 (no fallback to another host)", code, raw)
	}
	// A wrong hostd token must surface as 502, never 401 (which would log the operator out).
	svc.hostdToken = "wrong-token"
	code, out, raw = call(http.MethodPost, "/api/revlab/emulators/action", map[string]any{"host_id": e2eHostID, "kind": "mumu", "name": "0", "action": "stop"})
	svc.hostdToken = e2eHostToken
	if code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "ARTEX_REVLAB_HOSTD_TOKEN") {
		t.Fatalf("hostd 401 relay = %d (%s), want 502 with token hint", code, raw)
	}

	// 4. Device list from the registered host.
	code, out, raw = call(http.MethodGet, "/api/revlab/devices", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"host_id":"`+e2eHostID+`"`) || !strings.Contains(string(raw), e2eMuMuDevice) {
		t.Fatalf("devices = %d (%s)", code, raw)
	}

	// 5. Input injection reaches adb with exact argv.
	if code, _, raw := call(http.MethodPost, "/api/revlab/devices/"+e2eMuMuDevice+"/input", map[string]any{"host_id": e2eHostID, "kind": "tap", "x": 120, "y": 340}); code != http.StatusNoContent {
		t.Fatalf("input = %d (%s)", code, raw)
	}
	if !tools.ran(e2eADB, "-s", e2eMuMuDevice, "shell", "input", "tap", "120", "340") {
		t.Fatalf("adb tap argv not executed: %q", tools.calls)
	}

	// 6. Proxy toggle.
	if code, out, raw := call(http.MethodPost, "/api/revlab/devices/"+e2eMuMuDevice+"/proxy", map[string]any{"host_id": e2eHostID, "enable": true}); code != http.StatusOK || out["proxy_enabled"] != true {
		t.Fatalf("proxy = %d (%s)", code, raw)
	}
	if !tools.ran(e2eADB, "-s", e2eMuMuDevice, "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:8788") {
		t.Fatalf("adb proxy argv not executed: %q", tools.calls)
	}

	// 7. adb connect with strict address validation on both tiers.
	code, out, raw = call(http.MethodPost, "/api/revlab/devices/connect", map[string]any{"host_id": e2eHostID, "address": "192.168.50.7:5555"})
	if code != http.StatusOK || out["connected"] != true || !tools.ran(e2eADB, "connect", "192.168.50.7:5555") {
		t.Fatalf("connect = %d (%s)", code, raw)
	}
	for _, bad := range []string{"192.168.50.7:5555 -s x", "169.254.169.254:80", "[fd00:ec2::254]:80", "$(id):5555", "-H:5555"} {
		if code, _, raw := call(http.MethodPost, "/api/revlab/devices/connect", map[string]any{"host_id": e2eHostID, "address": bad}); code != http.StatusBadRequest {
			t.Errorf("connect %q = %d (%s), want 400", bad, code, raw)
		}
	}

	// 8. Upload a sample to ARTEX, then install it: streamed to hostd, sha-verified, adb install -r.
	apk := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("e2e-apk"), 4096)...)
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("task_id", "7")
	fw, _ := mw.CreateFormFile("file", "demo.apk")
	_, _ = fw.Write(apk)
	_ = mw.Close()
	upReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/api/revlab/targets/upload", &mp)
	upReq.Header.Set("Authorization", "Bearer "+session)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	upRaw, _ := io.ReadAll(upResp.Body)
	upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload = %d (%s)", upResp.StatusCode, upRaw)
	}
	var target struct {
		RelPath string `json:"rel_path"`
		SHA256  string `json:"sha256"`
	}
	_ = json.Unmarshal(upRaw, &target)
	if target.RelPath == "" {
		t.Fatalf("upload response must expose rel_path for install: %s", upRaw)
	}
	code, out, raw = call(http.MethodPost, "/api/revlab/devices/"+e2eMuMuDevice+"/install", map[string]any{"host_id": e2eHostID, "task_id": 7, "rel_path": target.RelPath})
	if code != http.StatusOK || out["installed"] != true || out["package"] != "com.demo.vip" || out["sha256"] != target.SHA256 {
		t.Fatalf("install = %d (%s)", code, raw)
	}
	synced := filepath.Join(hostdRoot, "7", filepath.FromSlash(target.RelPath))
	if got, err := os.ReadFile(synced); err != nil || !bytes.Equal(got, apk) {
		t.Fatalf("hostd workspace copy mismatch at %s: %v", synced, err)
	}
	if !tools.ran(e2eADB, "-s", e2eMuMuDevice, "install", "-r", synced) {
		t.Fatalf("adb install argv not executed: %q", tools.calls)
	}
	for _, bad := range []map[string]any{
		{"host_id": e2eHostID, "task_id": 7, "rel_path": "../../../etc/passwd"},
		{"host_id": e2eHostID, "task_id": 7, "rel_path": "/etc/passwd"},
		{"host_id": e2eHostID, "task_id": "x", "rel_path": target.RelPath},
	} {
		if code, _, raw := call(http.MethodPost, "/api/revlab/devices/"+e2eMuMuDevice+"/install", bad); code != http.StatusBadRequest {
			t.Errorf("install %v = %d (%s), want 400", bad, code, raw)
		}
	}
	if code, _, _ := call(http.MethodPost, "/api/revlab/devices/"+e2eMuMuDevice+"/install", map[string]any{"host_id": e2eHostID, "task_id": 7, "rel_path": "revlab/missing.apk"}); code != http.StatusNotFound {
		t.Errorf("install missing sample = %d, want 404", code)
	}

	// 9. SSE: a real frame travels hostd → bridge → hub → ARTEX client.
	streamCtx, stopStream := context.WithTimeout(ctx, 15*time.Second)
	sreq, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, api.URL+"/api/revlab/devices/"+e2eMuMuDevice+"/stream?host_id="+e2eHostID, nil)
	sreq.Header.Set("Authorization", "Bearer "+session)
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if sresp.StatusCode != http.StatusOK || !strings.HasPrefix(sresp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream status=%d content-type=%q", sresp.StatusCode, sresp.Header.Get("Content-Type"))
	}
	wantData := base64.StdEncoding.EncodeToString(png)
	gotFrame := false
	br := bufio.NewReader(sresp.Body)
	for !gotFrame {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended before a frame arrived: %v", err)
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var ev struct {
			Type     string `json:"type"`
			Data     string `json:"data"`
			DeviceID string `json:"device_id"`
			HostID   string `json:"host_id"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil && ev.Type == "frame" {
			if ev.Data != wantData || ev.DeviceID != e2eMuMuDevice || ev.HostID != e2eHostID {
				t.Fatalf("relayed frame mismatch: %+v", ev)
			}
			gotFrame = true
		}
	}
	if svc.bridgeCount() != 1 {
		t.Fatalf("bridgeCount = %d while streaming, want 1", svc.bridgeCount())
	}
	stopStream()
	sresp.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for svc.bridgeCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("hostd stream bridge still running %s after the last viewer left", 5*time.Second)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 10. CA certificate download.
	if code, _, _ := call(http.MethodGet, "/api/revlab/proxy/ca.pem", nil); code != http.StatusNotFound {
		t.Fatalf("ca.pem before generation = %d, want 404", code)
	}
	caPEM := []byte("-----BEGIN CERTIFICATE-----\nZTJl\n-----END CERTIFICATE-----\n")
	caPath := filepath.Join(dataDir, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	if err := os.MkdirAll(filepath.Dir(caPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, caPEM, 0o640); err != nil {
		t.Fatal(err)
	}
	code, _, raw = call(http.MethodGet, "/api/revlab/proxy/ca.pem", nil)
	if code != http.StatusOK || !bytes.Equal(raw, caPEM) {
		t.Fatalf("ca.pem = %d (%q)", code, raw)
	}

	// 11. Unauthenticated /health on hostd leaks nothing about the host.
	hresp, err := http.Get(hostdTS.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	hraw, _ := io.ReadAll(hresp.Body)
	hresp.Body.Close()
	var health map[string]any
	_ = json.Unmarshal(hraw, &health)
	if hresp.StatusCode != http.StatusOK || health["ok"] != true || len(health) != 3 {
		t.Fatalf("anonymous /health = %d %s, want exactly {ok,version,uptime_sec}", hresp.StatusCode, hraw)
	}
	for _, leak := range []string{"tool_paths", "workspace_root", "avd_names", "/fake/", hostdRoot, "MuMuPlayer"} {
		if strings.Contains(string(hraw), leak) {
			t.Fatalf("anonymous /health leaks %q: %s", leak, hraw)
		}
	}
	areq, _ := http.NewRequest(http.MethodGet, hostdTS.URL+"/health", nil)
	areq.Header.Set("Authorization", "Bearer "+e2eHostToken)
	aresp, err := http.DefaultClient.Do(areq)
	if err != nil {
		t.Fatal(err)
	}
	araw, _ := io.ReadAll(aresp.Body)
	aresp.Body.Close()
	if !strings.Contains(string(araw), "tool_paths") {
		t.Fatalf("authorized /health should carry the full probe: %s", araw)
	}

	// 12. SSRF: metadata / non-http / userinfo endpoints are refused at registration and probe time.
	for _, ep := range []string{
		"http://169.254.169.254",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fd00:ec2::254]/",
		"http://[fd00:ec2::254]:80",
		"http://admin:pw@127.0.0.1:9100",
		"ftp://127.0.0.1:9100",
		"file:///etc/passwd",
		"http://",
		"gopher://127.0.0.1:9100/_",
	} {
		if _, err := svc.probeRemoteHost(ctx, ep); err == nil || !errors.Is(err, errRevlabEndpointRejected) {
			t.Errorf("probeRemoteHost(%q) err=%v, want errRevlabEndpointRejected", ep, err)
		}
		hb, _ := json.Marshal(revlab.HostNode{ID: "ssrf-host", Name: "x", OS: revlab.HostLinux, Arch: revlab.ArchAMD64, Endpoint: ep, Online: true})
		w := httptest.NewRecorder()
		s.revlabHostHeartbeat(w, httptest.NewRequest(http.MethodPost, "/api/revlab/hosts/heartbeat", bytes.NewReader(hb)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("heartbeat endpoint %q = %d (%s), want 400", ep, w.Code, w.Body.String())
		}
	}
	for _, id := range []string{"../etc", "a/b", "host id", "", strings.Repeat("x", 300)} {
		hb, _ := json.Marshal(revlab.HostNode{ID: id, Endpoint: "http://127.0.0.1:9100", OS: revlab.HostLinux})
		w := httptest.NewRecorder()
		s.revlabHostHeartbeat(w, httptest.NewRequest(http.MethodPost, "/api/revlab/hosts/heartbeat", bytes.NewReader(hb)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("heartbeat host_id %q = %d, want 400", id, w.Code)
		}
	}
	if _, ok, _ := svc.store.GetHost(ctx, "ssrf-host"); ok {
		t.Fatal("a rejected heartbeat was still stored")
	}

	sum := sha256.Sum256(apk)
	if target.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("upload sha256 %s does not match content", target.SHA256)
	}
}

// TestRevlabListDevicesEmptyClearsCacheAndFallbackOffline verifies:
//  1. When an online hostd answers GET /v1/devices with an empty array [],
//     revlabListDevices uses that live empty result (never falling back to
//     stale cached devices) and writes [] back to svc.store so /hosts and
//     /status also clear the stopped device immediately.
//  2. When hostd is unreachable and revlabListDevices falls back to cached
//     devices, those stale devices are marked online=false (not online=true).
func TestRevlabListDevicesEmptyClearsCacheAndFallbackOffline(t *testing.T) {
	const (
		hostID = "cache-mac"
		token  = "cache-secret-token"
		devID  = "127.0.0.1:26624"
	)

	var (
		mu       sync.Mutex
		liveBody = []byte(`{"devices":[],"count":0}`)
	)
	hostdTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/devices" {
			mu.Lock()
			body := liveBody
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	defer hostdTS.Close()

	rs := newRevlabTestServer(t, hostdTS.URL, token)
	ctx := context.Background()
	staleDevice := revlab.DeviceSummary{
		ID:       devID,
		Name:     "MuMu-0",
		Kind:     revlab.EmuMuMu,
		Platform: revlab.PlatformAndroid,
		ABI:      "arm64-v8a",
		Online:   true,
		ADBAddr:  devID,
	}
	if err := rs.s.revlab.store.UpsertHost(ctx, revlabstore.HostRecord{
		ID:       hostID,
		Name:     "Cache Mac",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: hostdTS.URL,
		Online:   true,
		Tools:    []string{"adb", "mumu"},
		Devices:  []revlab.DeviceSummary{staleDevice},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// 1. Live empty array [] must clear cached device and update store, /hosts, /status.
	code, body := rs.do(t, http.MethodGet, "/api/revlab/devices", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/revlab/devices = %d (%s)", code, body)
	}
	var devResp struct {
		Devices []struct {
			ID     string `json:"id"`
			Online bool   `json:"online"`
			Live   bool   `json:"live"`
		} `json:"devices"`
		StaleHosts []string `json:"stale_hosts"`
	}
	if err := json.Unmarshal(body, &devResp); err != nil {
		t.Fatalf("decode devices: %v", err)
	}
	if len(devResp.Devices) != 0 || len(devResp.StaleHosts) != 0 {
		t.Fatalf("expected empty live device list and no stale hosts, got %s", body)
	}

	rec, ok, err := rs.s.revlab.store.GetHost(ctx, hostID)
	if err != nil || !ok {
		t.Fatalf("GetHost: ok=%v err=%v", ok, err)
	}
	if len(rec.Devices) != 0 {
		t.Fatalf("store cache not cleared after live empty list: %+v", rec.Devices)
	}

	code, body = rs.do(t, http.MethodGet, "/api/revlab/hosts", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/revlab/hosts = %d (%s)", code, body)
	}
	var hostsResp struct {
		Hosts []struct {
			ID      string                 `json:"id"`
			Devices []revlab.DeviceSummary `json:"devices"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(body, &hostsResp); err != nil || len(hostsResp.Hosts) != 1 || len(hostsResp.Hosts[0].Devices) != 0 {
		t.Fatalf("/api/revlab/hosts still reports stale devices: %s", body)
	}

	code, body = rs.do(t, http.MethodGet, "/api/revlab/status", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/revlab/status = %d (%s)", code, body)
	}
	var statusResp struct {
		DevicesOnline int `json:"devices_online"`
	}
	if err := json.Unmarshal(body, &statusResp); err != nil || statusResp.DevicesOnline != 0 {
		t.Fatalf("/api/revlab/status devices_online = %d (%s), want 0", statusResp.DevicesOnline, body)
	}

	// 2. Hostd unreachable fallback must NOT mark cached devices as online=true.
	rec.Devices = []revlab.DeviceSummary{staleDevice}
	if err := rs.s.revlab.store.UpsertHost(ctx, rec); err != nil {
		t.Fatalf("UpsertHost restore: %v", err)
	}
	hostdTS.Close()

	code, body = rs.do(t, http.MethodGet, "/api/revlab/devices", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/revlab/devices fallback = %d (%s)", code, body)
	}
	devResp = struct {
		Devices []struct {
			ID     string `json:"id"`
			Online bool   `json:"online"`
			Live   bool   `json:"live"`
		} `json:"devices"`
		StaleHosts []string `json:"stale_hosts"`
	}{}
	if err := json.Unmarshal(body, &devResp); err != nil {
		t.Fatalf("decode fallback devices: %v", err)
	}
	if len(devResp.Devices) != 1 || devResp.Devices[0].ID != devID {
		t.Fatalf("expected 1 cached device on fallback, got %s", body)
	}
	if devResp.Devices[0].Live || devResp.Devices[0].Online {
		t.Fatalf("unreachable host cached device must have live=false and online=false, got %s", body)
	}
	if len(devResp.StaleHosts) != 1 || devResp.StaleHosts[0] != hostID {
		t.Fatalf("expected stale_hosts=[%s], got %v", hostID, devResp.StaleHosts)
	}
}

// TestRevlabEmulatorActionSyncsHostDevices verifies that after POST
// /api/revlab/emulators/action (stop or start) succeeds, the server
// immediately refreshes the host's live device list and updates svc.store.
func TestRevlabEmulatorActionSyncsHostDevices(t *testing.T) {
	const (
		hostID = "emu-sync-mac"
		token  = "emu-sync-secret"
		devID  = "127.0.0.1:26624"
	)

	mumuDev := revlab.DeviceSummary{
		ID:       devID,
		Name:     "MuMu-0",
		Kind:     revlab.EmuMuMu,
		Platform: revlab.PlatformAndroid,
		ABI:      "arm64-v8a",
		Online:   true,
		ADBAddr:  devID,
	}

	var (
		mu          sync.Mutex
		liveDevices = []revlab.DeviceSummary{mumuDev}
		devicePolls int
	)
	hostdTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/emulators/action":
			var req struct {
				Kind   string `json:"kind"`
				Name   string `json:"name"`
				Action string `json:"action"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			if req.Action == "stop" {
				liveDevices = []revlab.DeviceSummary{}
			} else if req.Action == "start" {
				liveDevices = []revlab.DeviceSummary{mumuDev}
			}
			mu.Unlock()
			state := "stopped"
			if req.Action == "start" {
				state = "starting"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"kind":   req.Kind,
				"name":   req.Name,
				"action": req.Action,
				"state":  state,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/devices":
			mu.Lock()
			devicePolls++
			devs := append([]revlab.DeviceSummary(nil), liveDevices...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": devs,
				"count":   len(devs),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer hostdTS.Close()

	rs := newRevlabTestServer(t, hostdTS.URL, token)
	ctx := context.Background()
	if err := rs.s.revlab.store.UpsertHost(ctx, revlabstore.HostRecord{
		ID:       hostID,
		Name:     "Sync Mac",
		OS:       revlab.HostDarwin,
		Arch:     revlab.ArchARM64,
		Endpoint: hostdTS.URL,
		Online:   true,
		Tools:    []string{"adb", "mumu"},
		Devices:  []revlab.DeviceSummary{mumuDev},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// Stop emulator -> store must immediately drop the stopped device.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/emulators/action", map[string]any{
		"host_id": hostID,
		"kind":    "mumu",
		"name":    "0",
		"action":  "stop",
	})
	if code != http.StatusOK {
		t.Fatalf("stop action = %d (%s)", code, body)
	}

	rec, ok, err := rs.s.revlab.store.GetHost(ctx, hostID)
	if err != nil || !ok {
		t.Fatalf("GetHost after stop: ok=%v err=%v", ok, err)
	}
	if len(rec.Devices) != 0 {
		t.Fatalf("store devices after stop = %+v, want empty", rec.Devices)
	}
	mu.Lock()
	pollsAfterStop := devicePolls
	mu.Unlock()
	if pollsAfterStop != 1 {
		t.Fatalf("expected 1 live /v1/devices sync after stop, got %d", pollsAfterStop)
	}

	// Verify /api/revlab/hosts immediately reflects the empty device list.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/hosts", nil)
	if code != http.StatusOK || strings.Contains(string(body), devID) {
		t.Fatalf("GET /api/revlab/hosts after stop still has stopped device: %d (%s)", code, body)
	}

	// Start emulator -> store must immediately sync the started device.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/emulators/action", map[string]any{
		"host_id": hostID,
		"kind":    "mumu",
		"name":    "0",
		"action":  "start",
	})
	if code != http.StatusOK {
		t.Fatalf("start action = %d (%s)", code, body)
	}
	rec, ok, err = rs.s.revlab.store.GetHost(ctx, hostID)
	if err != nil || !ok || len(rec.Devices) != 1 || rec.Devices[0].ID != devID {
		t.Fatalf("store devices after start = %+v (ok=%v err=%v), want [%s]", rec.Devices, ok, err, devID)
	}
}

// TestRevlabDeviceDisconnect verifies POST /api/revlab/devices/disconnect:
//   - forwards validated host_id & address to hostd POST /v1/devices/disconnect
//   - refreshes svc.store from the response (and via /v1/devices fallback)
//   - returns a clear error when talking to an older hostd that returns 404
//   - rejects invalid host_id / address with 400 and unknown host_id with 404
func TestRevlabDeviceDisconnect(t *testing.T) {
	const (
		hostID = "disc-mac"
		token  = "disc-secret-token"
		devID  = "127.0.0.1:26624"
	)

	dev := revlab.DeviceSummary{
		ID:       devID,
		Name:     "MuMu-0",
		Kind:     revlab.EmuMuMu,
		Platform: revlab.PlatformAndroid,
		ABI:      "arm64-v8a",
		Online:   true,
		ADBAddr:  devID,
	}

	var (
		mu             sync.Mutex
		mode           = "inline_devices" // "inline_devices" | "no_devices_field" | "legacy_404"
		gotAddresses   []string
		liveDevices    = []revlab.DeviceSummary{dev}
		liveDeviceHits int
	)
	hostdTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/devices/disconnect":
			var req struct {
				Address string `json:"address"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			curMode := mode
			gotAddresses = append(gotAddresses, req.Address)
			if curMode != "legacy_404" {
				liveDevices = []revlab.DeviceSummary{}
			}
			mu.Unlock()

			switch curMode {
			case "legacy_404":
				http.NotFound(w, r)
			case "no_devices_field":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":           true,
					"disconnected": true,
					"address":      req.Address,
					"message":      "disconnected " + req.Address,
				})
			default:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":           true,
					"disconnected": true,
					"address":      req.Address,
					"message":      "disconnected " + req.Address,
					"devices":      []revlab.DeviceSummary{},
				})
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/devices":
			mu.Lock()
			liveDeviceHits++
			devs := append([]revlab.DeviceSummary(nil), liveDevices...)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"devices": devs,
				"count":   len(devs),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer hostdTS.Close()

	rs := newRevlabTestServer(t, hostdTS.URL, token)
	ctx := context.Background()
	seedHost := func() {
		t.Helper()
		if err := rs.s.revlab.store.UpsertHost(ctx, revlabstore.HostRecord{
			ID:       hostID,
			Name:     "Disconnect Mac",
			OS:       revlab.HostDarwin,
			Arch:     revlab.ArchARM64,
			Endpoint: hostdTS.URL,
			Online:   true,
			Tools:    []string{"adb"},
			Devices:  []revlab.DeviceSummary{dev},
			LastSeen: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("UpsertHost: %v", err)
		}
	}
	seedHost()

	// 1. Success with inline "devices": [] -> relays response & clears store cache.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/devices/disconnect", map[string]any{
		"host_id": hostID,
		"address": devID,
	})
	if code != http.StatusOK {
		t.Fatalf("disconnect = %d (%s)", code, body)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil || out["disconnected"] != true || out["address"] != devID {
		t.Fatalf("unexpected disconnect response: %s", body)
	}
	rec, ok, err := rs.s.revlab.store.GetHost(ctx, hostID)
	if err != nil || !ok || len(rec.Devices) != 0 {
		t.Fatalf("store devices not cleared after inline disconnect: %+v (ok=%v err=%v)", rec.Devices, ok, err)
	}

	// 2. Success when hostd omits "devices" -> falls back to GET /v1/devices and clears store cache.
	seedHost()
	mu.Lock()
	mode = "no_devices_field"
	liveDevices = []revlab.DeviceSummary{dev}
	mu.Unlock()
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/disconnect", map[string]any{
		"host_id": hostID,
		"address": devID,
	})
	if code != http.StatusOK {
		t.Fatalf("disconnect (no_devices_field) = %d (%s)", code, body)
	}
	rec, ok, err = rs.s.revlab.store.GetHost(ctx, hostID)
	if err != nil || !ok || len(rec.Devices) != 0 {
		t.Fatalf("store devices not synced after disconnect without devices field: %+v", rec.Devices)
	}
	mu.Lock()
	hits := liveDeviceHits
	addrs := append([]string(nil), gotAddresses...)
	mu.Unlock()
	if hits != 1 {
		t.Fatalf("expected 1 fallback GET /v1/devices call, got %d", hits)
	}
	if len(addrs) != 2 || addrs[0] != devID || addrs[1] != devID {
		t.Fatalf("unexpected forwarded addresses: %v", addrs)
	}

	// 3. Legacy hostd returning 404 -> clear upgrade hint error (501).
	mu.Lock()
	mode = "legacy_404"
	mu.Unlock()
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/disconnect", map[string]any{
		"host_id": hostID,
		"address": devID,
	})
	if code != http.StatusNotImplemented || !strings.Contains(string(body), "/v1/devices/disconnect") || !strings.Contains(string(body), "upgrade revlab-hostd") {
		t.Fatalf("legacy 404 disconnect = %d (%s), want 501 with upgrade hint", code, body)
	}

	// 4. Invalid parameters -> 400 Bad Request, never forwarded to hostd.
	badPayloads := []map[string]any{
		{"host_id": "", "address": devID},
		{"host_id": "../etc", "address": devID},
		{"host_id": hostID, "address": ""},
		{"host_id": hostID, "address": "127.0.0.1:26624 -s x"},
		{"host_id": hostID, "address": "169.254.169.254:80"},
		{"host_id": hostID, "address": "[fd00:ec2::254]:80"},
		{"host_id": hostID, "address": "-H:5555"},
		{"host_id": hostID, "address": "not-host-port"},
	}
	for _, p := range badPayloads {
		if code, body := rs.do(t, http.MethodPost, "/api/revlab/devices/disconnect", p); code != http.StatusBadRequest {
			t.Errorf("disconnect %v = %d (%s), want 400", p, code, body)
		}
	}

	// 5. Unknown host_id -> 404 Not Found.
	if code, body := rs.do(t, http.MethodPost, "/api/revlab/devices/disconnect", map[string]any{
		"host_id": "ghost-host",
		"address": devID,
	}); code != http.StatusNotFound {
		t.Errorf("disconnect unknown host = %d (%s), want 404", code, body)
	}

	// 6. Hostd 401 -> 502 Bad Gateway with token hint (never 401).
	rs.s.revlab.hostdToken = "wrong-token"
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/disconnect", map[string]any{
		"host_id": hostID,
		"address": devID,
	})
	rs.s.revlab.hostdToken = token
	if code != http.StatusBadGateway || !strings.Contains(string(body), "ARTEX_REVLAB_HOSTD_TOKEN") {
		t.Fatalf("disconnect hostd 401 = %d (%s), want 502 with token hint", code, body)
	}
}
