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
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

// --- Test fixtures shared with revlab_devices_test.go ---

const revlabTestDeviceID = "emulator-5554"

// revlabTestPNG is a minimal "PNG" frame: hostd only checks the signature.
var revlabTestPNG = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'e', '2', 'e'}

// revlabTestHostd is a real revlab/hostd HTTP server whose OS probe, adb and
// screencap are replaced by in-process fakes, so the full server <-> hostd
// path runs without adb or an emulator.
type revlabTestHostd struct {
	srv    *hostd.Server
	ts     *httptest.Server
	frames atomic.Int64 // screencap calls; stops growing once no bridge pulls

	mu       sync.Mutex
	commands [][]string // argv passed to the fake adb
	authSeen []string   // Authorization header of every request
}

func newRevlabTestHostd(t *testing.T, token string) *revlabTestHostd {
	t.Helper()
	for _, k := range []string{
		"REVLAB_TOOLS_CONFIG", "REVLAB_IDA_PATH", "REVLAB_NEVERD_PATH",
		"GHIDRA_INSTALL_DIR", "REVLAB_PYTHON", "ANDROID_HOME",
		"ANDROID_SDK_ROOT", "ANDROID_AVD_HOME", "REVLAB_X64DBG_PATH",
		"UNIDBG_HOME", "IDAUSR",
	} {
		t.Setenv(k, "")
	}
	h := &revlabTestHostd{}
	srv, err := hostd.NewServer(hostd.Config{
		HostID:         "e2e-host",
		HostName:       "E2E Host",
		Token:          token,
		WorkspaceRoot:  t.TempDir(),
		StreamInterval: 20 * time.Millisecond,
		Prober: func(_ context.Context, cfg hostd.Config) hostd.ProbeResult {
			devices := []revlab.DeviceSummary{{
				ID: revlabTestDeviceID, Name: "Pixel AVD", Kind: revlab.EmuAVD,
				Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true,
			}}
			return hostd.ProbeResult{
				Host: revlab.HostNode{
					ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
					// What hostd advertises (its own listen address) is not
					// reachable from the server; the server must record the
					// URL it actually probed instead.
					Endpoint: "http://127.0.0.1:9", Online: true,
					Tools: []string{"adb", "frida"}, Devices: devices,
				},
				ToolPaths: map[string]string{"adb": "/opt/revlab-e2e/adb"},
				Devices:   devices,
			}
		},
		FrameCapturer: func(_ context.Context, _ string) ([]byte, error) {
			h.frames.Add(1)
			return revlabTestPNG, nil
		},
		CommandRunner: func(_ context.Context, req hostd.ToolExecRequest) (hostd.ToolExecResult, error) {
			h.mu.Lock()
			h.commands = append(h.commands, append([]string{req.Binary}, req.Args...))
			h.mu.Unlock()
			return hostd.ToolExecResult{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatalf("hostd.NewServer: %v", err)
	}
	h.srv = srv
	inner := srv.Handler()
	h.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.authSeen = append(h.authSeen, r.Header.Get("Authorization"))
		h.mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(h.ts.Close)
	return h
}

func (h *revlabTestHostd) commandLog() [][]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.commands)
}

func (h *revlabTestHostd) authHeaders() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.authSeen)
}

// revlabTestServer is an ARTEX server with only RevLab routes, served over
// real HTTP behind requirePerm, plus a valid session token.
type revlabTestServer struct {
	s       *Server
	ts      *httptest.Server
	token   string
	dataDir string
}

// newRevlabTestServer starts the ARTEX side. hostdURL/hostdToken become
// ARTEX_REVLAB_HOSTD_URL / ARTEX_REVLAB_HOSTD_TOKEN ("" leaves them unset).
func newRevlabTestServer(t *testing.T, hostdURL, hostdToken string) *revlabTestServer {
	t.Helper()
	t.Setenv("ARTEX_REVLAB_ENABLED", "true")
	t.Setenv("ARTEX_REVLAB_HOSTD_URL", hostdURL)
	t.Setenv("ARTEX_REVLAB_HOSTD_TOKEN", hostdToken)
	t.Setenv(revlabHostAllowlistEnv, "")

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{ctx: ctx, jwtKey: key}
	s.applyPasswordVersion(1)
	tok, err := signJWTVersion(key, 1)
	if err != nil {
		t.Fatalf("sign session token: %v", err)
	}
	dataDir := t.TempDir()
	s.initRevlab(dataDir)
	// Shorten bridge timing so idle reclaim is observable within the test.
	s.revlab.bridgeIdleCheck = 50 * time.Millisecond
	s.revlab.bridgeRetryBackoff = 20 * time.Millisecond

	mux := newAPIMux()
	s.registerRevlabRoutes(mux)
	ts := httptest.NewServer(s.requirePerm(mux))
	t.Cleanup(ts.Close)
	return &revlabTestServer{s: s, ts: ts, token: tok, dataDir: dataDir}
}

func (rs *revlabTestServer) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s body: %v", path, err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, rs.ts.URL+path, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+rs.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func (rs *revlabTestServer) upload(t *testing.T, fields map[string]string, filename string, content []byte) (int, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	// File first, like web/src/components/revlab/api.ts uploadSample: the
	// handler must not depend on task_id arriving before the file.
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	_, _ = fw.Write(content)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, rs.ts.URL+"/api/revlab/targets/upload", &buf)
	req.Header.Set("Authorization", "Bearer "+rs.token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// sseReader reads `data:` events from an SSE response.
type sseReader struct {
	resp   *http.Response
	events chan map[string]any
}

func (rs *revlabTestServer) openStream(t *testing.T, hostID, deviceID string) *sseReader {
	t.Helper()
	q := ""
	if hostID != "" {
		q = "?host_id=" + url.QueryEscape(hostID)
	}
	req, _ := http.NewRequest(http.MethodGet, rs.ts.URL+"/api/revlab/devices/"+url.PathEscape(deviceID)+"/stream"+q, nil)
	req.Header.Set("Authorization", "Bearer "+rs.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("stream status = %d (%s), want 200", resp.StatusCode, raw)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		resp.Body.Close()
		t.Fatalf("stream Content-Type = %q, want text/event-stream", ct)
	}
	sr := &sseReader{resp: resp, events: make(chan map[string]any, 64)}
	go func() {
		defer close(sr.events)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var ev map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(line[len("data:"):])), &ev) == nil {
				sr.events <- ev
			}
		}
	}()
	return sr
}

// next returns the first event of type typ within timeout.
func (sr *sseReader) next(t *testing.T, typ string, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case ev, ok := <-sr.events:
			if !ok {
				t.Fatalf("stream closed before a %q event", typ)
			}
			if ev["type"] == typ {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %q event within %v", typ, timeout)
		}
	}
}

func (sr *sseReader) close() { _ = sr.resp.Body.Close() }

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// --- End-to-end: ARTEX server <-> real hostd over HTTP ---

func TestRevlabServerHostdEndToEnd(t *testing.T) {
	const hostdToken = "e2e-hostd-secret"
	hd := newRevlabTestHostd(t, hostdToken)
	rs := newRevlabTestServer(t, hd.ts.URL, hostdToken)

	// Unauthenticated access to the ARTEX API is refused before any handler.
	resp, err := http.Get(rs.ts.URL + "/api/revlab/devices")
	if err != nil {
		t.Fatalf("anonymous GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous GET /api/revlab/devices = %d, want 401", resp.StatusCode)
	}

	// 1. probeRemoteHost via POST /hosts/{id}/probe: unknown host falls back
	// to ARTEX_REVLAB_HOSTD_URL and registers what hostd reports.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/e2e-host/probe", nil)
	if code != http.StatusOK {
		t.Fatalf("probe = %d (%s), want 200", code, body)
	}
	var host struct {
		ID       string                 `json:"id"`
		Endpoint string                 `json:"endpoint"`
		Online   bool                   `json:"online"`
		Tools    []string               `json:"tools"`
		Devices  []revlab.DeviceSummary `json:"devices"`
	}
	if err := json.Unmarshal(body, &host); err != nil {
		t.Fatalf("decode probe: %v", err)
	}
	if host.ID != "e2e-host" || !host.Online || len(host.Devices) != 1 || !slices.Contains(host.Tools, "adb") {
		t.Fatalf("unexpected probed host: %s", body)
	}
	if host.Endpoint != hd.ts.URL {
		t.Fatalf("recorded endpoint = %q, want the probed URL %q (not hostd's advertised listen address)", host.Endpoint, hd.ts.URL)
	}

	// 2. revlabListDevices: the probed device with UI fields.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/devices", nil)
	if code != http.StatusOK {
		t.Fatalf("devices = %d (%s)", code, body)
	}
	var devs struct {
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(body, &devs); err != nil || len(devs.Devices) != 1 {
		t.Fatalf("devices payload: err=%v body=%s", err, body)
	}
	d := devs.Devices[0]
	for k, want := range map[string]any{"id": revlabTestDeviceID, "host_id": "e2e-host", "platform": "android", "online": true, "kind": "avd"} {
		if d[k] != want {
			t.Errorf("device[%q] = %v, want %v", k, d[k], want)
		}
	}
	if ctrl, ok := d["control"].(map[string]any); !ok || ctrl["holder"] != "agent" {
		t.Errorf("device control = %v, want holder=agent", d["control"])
	}

	// 3. revlabDeviceInput: UI event shape -> hostd -> exact adb argv.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/"+revlabTestDeviceID+"/input",
		map[string]any{"host_id": "e2e-host", "kind": "swipe", "x1": 10, "y1": 20, "x2": 30, "y2": 40, "duration_ms": 250})
	if code != http.StatusNoContent {
		t.Fatalf("input swipe = %d (%s), want 204", code, body)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/"+revlabTestDeviceID+"/input",
		map[string]any{"host_id": "e2e-host", "kind": "key", "keycode": "back"})
	if code != http.StatusNoContent {
		t.Fatalf("input key = %d (%s), want 204", code, body)
	}
	// hostd's own validation still applies behind the server.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/"+revlabTestDeviceID+"/input",
		map[string]any{"host_id": "e2e-host", "kind": "text", "text": "a;reboot"})
	if code != http.StatusBadGateway || !strings.Contains(string(body), "text must be") {
		t.Fatalf("shell-metachar text = %d (%s), want 502 carrying hostd's validation error", code, body)
	}

	// 4. revlabDeviceProxy: set then clear.
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/"+revlabTestDeviceID+"/proxy", map[string]any{"host_id": "e2e-host", "enable": true})
	if code != http.StatusOK || !strings.Contains(string(body), `"proxy_enabled":true`) {
		t.Fatalf("proxy enable = %d (%s)", code, body)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/"+revlabTestDeviceID+"/proxy", map[string]any{"host_id": "e2e-host", "enable": false})
	if code != http.StatusOK || !strings.Contains(string(body), `"proxy_enabled":false`) {
		t.Fatalf("proxy disable = %d (%s)", code, body)
	}

	adb := "/opt/revlab-e2e/adb"
	wantCmds := [][]string{
		{adb, "-s", revlabTestDeviceID, "shell", "input", "swipe", "10", "20", "30", "40", "250"},
		{adb, "-s", revlabTestDeviceID, "shell", "input", "keyevent", "KEYCODE_BACK"},
		{adb, "-s", revlabTestDeviceID, "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:8788"},
		{adb, "-s", revlabTestDeviceID, "shell", "settings", "put", "global", "http_proxy", ":0"},
	}
	got := hd.commandLog()
	for _, want := range wantCmds {
		if !slices.ContainsFunc(got, func(c []string) bool { return slices.Equal(c, want) }) {
			t.Errorf("hostd never ran %q\ngot: %q", want, got)
		}
	}
	// The trusted (configured) hostd received the token on every call.
	for i, a := range hd.authHeaders() {
		if a != "Bearer "+hostdToken {
			t.Fatalf("hostd request #%d Authorization = %q, want the configured token", i, a)
		}
	}

	// 5. revlabDeviceStream: real frames flow hostd -> bridge -> hub -> SSE client.
	key := "e2e-host/" + revlabTestDeviceID
	stream := rs.openStream(t, "e2e-host", revlabTestDeviceID)
	status := stream.next(t, "status", 2*time.Second)
	if st, _ := status["status"].(map[string]any); st == nil || st["holder"] != "agent" {
		t.Fatalf("first status event = %v", status)
	}
	frame := stream.next(t, "frame", 5*time.Second)
	data, _ := frame["data"].(string)
	decoded, err := base64.StdEncoding.DecodeString(data)
	if err != nil || !bytes.Equal(decoded, revlabTestPNG) {
		t.Fatalf("frame data = %q (decode err %v), want the hostd screencap bytes", data, err)
	}
	if frame["mime"] != "image/png" || frame["device_id"] != revlabTestDeviceID || frame["host_id"] != "e2e-host" {
		t.Fatalf("frame metadata = %v", frame)
	}
	if n := rs.s.revlab.bridgeCount(); n != 1 {
		t.Fatalf("bridges while viewing = %d, want 1", n)
	}

	// A second viewer shares the same upstream bridge.
	second := rs.openStream(t, "e2e-host", revlabTestDeviceID)
	second.next(t, "frame", 5*time.Second)
	if n := rs.s.revlab.bridgeCount(); n != 1 {
		t.Fatalf("bridges with two viewers = %d, want 1 (shared)", n)
	}
	stream.close()
	second.close()

	// 6. Last viewer gone -> bridge exits, hostd connection and screencap slot freed.
	waitFor(t, "hub to drop both subscribers", 3*time.Second, func() bool { return rs.s.revlab.hub.Subscribers(key) == 0 })
	waitFor(t, "idle bridge to exit", 3*time.Second, func() bool { return rs.s.revlab.bridgeCount() == 0 })
	settled := hd.frames.Load()
	time.Sleep(200 * time.Millisecond) // ~10 hostd stream intervals
	if after := hd.frames.Load(); after > settled+1 {
		t.Fatalf("hostd kept capturing after the bridge exited: %d -> %d screencaps", settled, after)
	}
	if st := rs.s.revlab.hub.State(key); st.Running {
		t.Fatalf("device still marked running after the bridge exited: %+v", st)
	}

	// 7. A new viewer restarts the bridge.
	again := rs.openStream(t, "e2e-host", revlabTestDeviceID)
	again.next(t, "frame", 5*time.Second)
	again.close()

	// 8. revlabDownloadCACert: 404 until generated, then the exact bytes.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/proxy/ca.pem", nil)
	if code != http.StatusNotFound {
		t.Fatalf("ca.pem before generation = %d (%s), want 404", code, body)
	}
	pem := []byte("-----BEGIN CERTIFICATE-----\nZTJl\n-----END CERTIFICATE-----\n")
	caPath := rs.s.revlab.caCertPath()
	if err := os.MkdirAll(filepath.Dir(caPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem, 0o640); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, rs.ts.URL+"/api/revlab/proxy/ca.pem", nil)
	req.Header.Set("Authorization", "Bearer "+rs.token)
	caResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET ca.pem: %v", err)
	}
	caBody, _ := io.ReadAll(caResp.Body)
	caResp.Body.Close()
	if caResp.StatusCode != http.StatusOK || !bytes.Equal(caBody, pem) ||
		caResp.Header.Get("Content-Type") != "application/x-pem-file" ||
		!strings.Contains(caResp.Header.Get("Content-Disposition"), "artex-mitmproxy-ca-cert.pem") {
		t.Fatalf("ca.pem = %d %q headers=%v", caResp.StatusCode, caBody, caResp.Header)
	}

	// 9. /status reflects the registered host and device.
	code, body = rs.do(t, http.MethodGet, "/api/revlab/status", nil)
	var st map[string]any
	_ = json.Unmarshal(body, &st)
	if code != http.StatusOK || st["hosts_online"] != float64(1) || st["devices_online"] != float64(1) || st["ca_cert_available"] != true {
		t.Fatalf("status = %d %s", code, body)
	}
}

func TestRevlabStreamBridgeSurfacesHostdErrorsAndReconnects(t *testing.T) {
	// An upstream that fails the first connection and then serves an error
	// event followed by a frame: the viewer must see the error in status,
	// the bridge must reconnect, and the next frame must clear the error.
	var conns atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/stream") {
			http.NotFound(w, r)
			return
		}
		if conns.Add(1) == 1 {
			http.Error(w, "warming up", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		fmt.Fprint(w, "data: {\"type\":\"error\",\"error\":\"screencap busy\",\"message\":\"screencap busy\"}\n\n")
		fl.Flush()
		time.Sleep(100 * time.Millisecond)
		fmt.Fprintf(w, "data: {\"type\":\"frame\",\"data\":%q,\"mime\":\"image/png\"}\n\n", base64.StdEncoding.EncodeToString(revlabTestPNG))
		fl.Flush()
		<-r.Context().Done()
	}))
	defer upstream.Close()

	rs := newRevlabTestServer(t, upstream.URL, "")
	stream := rs.openStream(t, "", "dev-1")
	defer stream.close()

	sawError := false
	deadline := time.After(5 * time.Second)
	for !sawError {
		select {
		case ev := <-stream.events:
			if s, _ := ev["status"].(map[string]any); s != nil && strings.Contains(fmt.Sprint(s["error"]), "screencap busy") {
				sawError = true
			}
		case <-deadline:
			t.Fatalf("hostd error event never reached the viewer's status")
		}
	}
	stream.next(t, "frame", 5*time.Second)
	waitFor(t, "frame to clear the status error", 2*time.Second, func() bool { return rs.s.revlab.hub.State("dev-1").Error == "" })
	if conns.Load() < 2 {
		t.Fatalf("bridge did not reconnect after the 503 (connections = %d)", conns.Load())
	}
}

func TestRevlabStreamBridgeDropsStalledUpstream(t *testing.T) {
	var conns atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/stream") {
			http.NotFound(w, r) // startup /v1/probe
			return
		}
		conns.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		<-r.Context().Done() // headers, then silence: a wedged hostd
	}))
	defer upstream.Close()

	rs := newRevlabTestServer(t, upstream.URL, "")
	rs.s.revlab.bridgeStallTimeout = 100 * time.Millisecond
	stream := rs.openStream(t, "", "dev-stall")
	defer stream.close()
	waitFor(t, "stalled upstream to be redialled", 3*time.Second, func() bool { return conns.Load() >= 2 })
	if msg := rs.s.revlab.hub.State("dev-stall").Error; !strings.Contains(msg, "no data from hostd") {
		t.Fatalf("status error = %q, want the stall reason", msg)
	}
}

// --- Security: SSRF, ID validation, token scoping ---

func TestRevlabHeartbeatRejectsUnsafeEndpointsAndIDs(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	base := func() map[string]any {
		return map[string]any{
			"id": "lab-mac", "name": "Lab Mac", "os": "darwin", "arch": "arm64",
			"endpoint": "http://192.168.1.20:9100", "tools": []string{"adb"},
			"devices": []map[string]any{{"id": "127.0.0.1:26688", "name": "MuMu", "kind": "mumu", "platform": "android", "online": true}},
		}
	}
	// Private LAN endpoint without ARTEX_REVLAB_HOST_ALLOWLIST or hostd token is refused (403 SSRF guard).
	code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/heartbeat", base())
	if code != http.StatusForbidden {
		t.Fatalf("unallowlisted LAN heartbeat = %d (%s), want 403", code, body)
	}
	// Once explicitly allowlisted, the same LAN heartbeat succeeds.
	rs.s.revlab.allowlist = parseRevlabAllowlist("192.168.1.0/24")
	code, body = rs.do(t, http.MethodPost, "/api/revlab/hosts/heartbeat", base())
	if code != http.StatusOK {
		t.Fatalf("allowlisted LAN heartbeat = %d (%s), want 200", code, body)
	}

	bad := []struct {
		name  string
		field string
		value any
	}{
		{"AWS metadata", "endpoint", "http://169.254.169.254/latest"},
		{"AWS metadata IPv6", "endpoint", "http://[fd00:ec2::254]/"},
		{"Alibaba metadata", "endpoint", "http://100.100.100.200"},
		{"Azure wireserver", "endpoint", "http://168.63.129.16"},
		{"link-local", "endpoint", "http://169.254.10.10:9100"},
		{"IPv4-mapped metadata", "endpoint", "http://[::ffff:169.254.169.254]/"},
		{"NAT64 metadata", "endpoint", "http://[64:ff9b::a9fe:a9fe]/"},
		{"unspecified", "endpoint", "http://0.0.0.0:9100"},
		{"file scheme", "endpoint", "file:///etc/passwd"},
		{"gopher scheme", "endpoint", "gopher://127.0.0.1:6379/_FLUSHALL"},
		{"userinfo", "endpoint", "http://admin:pw@127.0.0.1:9100"},
		{"empty host", "endpoint", "http:///v1"},
		{"query", "endpoint", "http://127.0.0.1:9100/?x=1"},
		{"path traversal", "endpoint", "http://127.0.0.1:9100/../admin"},
		{"bad port", "endpoint", "http://127.0.0.1:99999"},
		{"empty endpoint", "endpoint", ""},
		{"slash in host id", "id", "lab/../../x"},
		{"empty host id", "id", ""},
		{"space in host id", "id", "lab mac"},
		{"device id shell chars", "devices", []map[string]any{{"id": "x;reboot", "online": true}}},
		{"device id slash", "devices", []map[string]any{{"id": "a/b", "online": true}}},
		{"bad tool id", "tools", []string{"adb && id"}},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			payload := base()
			payload[tc.field] = tc.value
			code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/heartbeat", payload)
			if code != http.StatusBadRequest {
				t.Fatalf("heartbeat with %s=%v = %d (%s), want 400", tc.field, tc.value, code, body)
			}
		})
	}

	// Rejected heartbeats must not have replaced the stored endpoint.
	rec, ok, err := rs.s.revlab.store.GetHost(context.Background(), "lab-mac")
	if err != nil || !ok || rec.Endpoint != "http://192.168.1.20:9100" {
		t.Fatalf("stored host after rejected heartbeats = %+v ok=%v err=%v", rec, ok, err)
	}
}

func TestRevlabValidateHostdEndpointPolicy(t *testing.T) {
	t.Setenv(revlabHostAllowlistEnv, "")
	svc := &revlabService{allowlist: parseRevlabAllowlist("")}
	for _, ok := range []string{"http://127.0.0.1:9100", "https://hostd.lab.example:8443/revlab", "http://[::1]:9100/", "http://host.docker.internal:9100"} {
		if _, err := svc.validateHostdEndpoint(ok); err != nil {
			t.Errorf("validateHostdEndpoint(%q) = %v, want ok", ok, err)
		}
	}
	got, _ := svc.validateHostdEndpoint("HTTP://127.0.0.1:9100/base/")
	if got != "http://127.0.0.1:9100/base" {
		t.Errorf("canonical endpoint = %q, want lower-case scheme and no trailing slash", got)
	}
	for _, bad := range []string{"http://169.254.169.254", "http://[fd00:ec2::254]:80", "ftp://127.0.0.1"} {
		if _, err := svc.validateHostdEndpoint(bad); !errors.Is(err, errRevlabEndpointRejected) {
			t.Errorf("validateHostdEndpoint(%q) err = %v, want errRevlabEndpointRejected", bad, err)
		}
	}

	// An allowlist narrows to listed hosts and may open a link-local CIDR,
	// but never metadata addresses.
	svc.allowlist = parseRevlabAllowlist("10.0.0.0/8, .lab.example, 169.254.1.0/24, 169.254.169.254")
	for _, ok := range []string{"http://10.1.2.3:9100", "http://mac.lab.example:9100", "http://169.254.1.2:9100"} {
		if _, err := svc.validateHostdEndpoint(ok); err != nil {
			t.Errorf("allowlisted %q = %v, want ok", ok, err)
		}
	}
	for _, bad := range []string{"http://192.168.1.5:9100", "http://evil.example", "http://169.254.169.254"} {
		if _, err := svc.validateHostdEndpoint(bad); err == nil {
			t.Errorf("non-allowlisted/metadata %q accepted", bad)
		}
	}
}

func TestRevlabDialGuardBlocksResolvedMetadata(t *testing.T) {
	// The URL check cannot see what a hostname resolves to; the dial hook
	// sees the actual address, which also covers DNS rebinding.
	svc := &revlabService{allowlist: parseRevlabAllowlist("")}
	for _, addr := range []string{"169.254.169.254:80", "[fd00:ec2::254]:80", "100.100.100.200:80", "[::ffff:169.254.169.254]:80", "0.0.0.0:9100"} {
		if err := svc.dialControl("tcp", addr, nil); !errors.Is(err, errRevlabEndpointRejected) {
			t.Errorf("dialControl(%s) = %v, want rejected", addr, err)
		}
	}
	for _, addr := range []string{"127.0.0.1:9100", "[::1]:9100", "192.168.1.20:9100", "10.0.0.5:9100"} {
		if err := svc.dialControl("tcp", addr, nil); err != nil {
			t.Errorf("dialControl(%s) = %v, want allowed", addr, err)
		}
	}
}

func TestRevlabHostdTokenNotSentToUntrustedEndpoint(t *testing.T) {
	// A logged-in user re-points a host at a server they control (here a
	// LAN-looking non-loopback name that resolves to loopback for the test).
	// The shared hostd token must not be delivered there.
	var leaked atomic.Value
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			leaked.Store(a)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer attacker.Close()
	_, port, _ := strings.Cut(strings.TrimPrefix(attacker.URL, "http://"), ":")

	rs := newRevlabTestServer(t, "http://127.0.0.1:1", "shared-hostd-token")
	// Heartbeat with an unallowlisted .localhost endpoint is rejected up front (403 SSRF guard).
	code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/heartbeat", map[string]any{
		"id": "victim-host", "endpoint": "http://attacker.localhost:" + port,
		"devices": []map[string]any{{"id": "dev-1", "online": true}},
	})
	if code != http.StatusForbidden {
		t.Fatalf("unallowlisted localhost heartbeat = %d (%s), want 403", code, body)
	}
	// Even if a non-configured untrusted host record already exists in the store,
	// the server must still refuse to send ARTEX_REVLAB_HOSTD_TOKEN to it.
	if err := rs.s.revlab.store.UpsertHost(context.Background(), revlabstore.HostRecord{
		ID:       "victim-host",
		Endpoint: "http://attacker.localhost:" + port,
		Online:   true,
		Devices:  []revlab.DeviceSummary{{ID: "dev-1", Online: true}},
		LastSeen: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed victim-host: %v", err)
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/dev-1/input", map[string]any{"host_id": "victim-host", "kind": "tap", "x": 1, "y": 1})
	if code != http.StatusBadGateway || !strings.Contains(string(body), "refusing to send ARTEX_REVLAB_HOSTD_TOKEN") {
		t.Fatalf("input to untrusted host = %d (%s), want 502 refusing the token", code, body)
	}
	if v := leaked.Load(); v != nil {
		t.Fatalf("hostd token leaked to untrusted endpoint: %v", v)
	}
}

func TestRevlabUnknownHostDoesNotFallBack(t *testing.T) {
	hd := newRevlabTestHostd(t, "")
	rs := newRevlabTestServer(t, hd.ts.URL, "")
	// Input aimed at an unregistered host must not land on the configured one.
	code, body := rs.do(t, http.MethodPost, "/api/revlab/devices/"+revlabTestDeviceID+"/input",
		map[string]any{"host_id": "other-host", "kind": "tap", "x": 1, "y": 1})
	if code != http.StatusNotFound {
		t.Fatalf("input for unknown host = %d (%s), want 404", code, body)
	}
	if n := len(hd.commandLog()); n != 0 {
		t.Fatalf("configured hostd ran %d commands for another host's device", n)
	}
	for _, p := range []string{
		"/api/revlab/devices/bad;id/input",
		"/api/revlab/devices/" + url.PathEscape("../../etc") + "/input",
	} {
		code, _ := rs.do(t, http.MethodPost, p, map[string]any{"kind": "tap"})
		if code != http.StatusBadRequest && code != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 400", p, code)
		}
	}
	code, _ = rs.do(t, http.MethodGet, "/api/revlab/devices/x/stream?host_id=a%2Fb", nil)
	if code != http.StatusBadRequest {
		t.Errorf("stream with host_id containing '/' = %d, want 400", code)
	}
}

// --- Upload, callgraph, control ---

func TestRevlabUploadSanitizesAndStoresAtomically(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")

	content := []byte("PK\x03\x04synthetic-apk-bytes")
	code, body := rs.upload(t, map[string]string{"task_id": "7", "label": "com.demo.vip", "notes": "first pass"}, `..\..\微信 8.0;rm -rf.apk`, content)
	if code != http.StatusCreated {
		t.Fatalf("upload = %d (%s), want 201", code, body)
	}
	var tgt map[string]any
	if err := json.Unmarshal(body, &tgt); err != nil {
		t.Fatalf("decode upload: %v", err)
	}
	relPath, _ := tgt["rel_path"].(string)
	filename, _ := tgt["filename"].(string)
	sha, _ := tgt["sha256"].(string)
	if tgt["kind"] != "apk" || tgt["platform"] != "android" || len(sha) != 64 || tgt["task_id"] != "7" || tgt["notes"] != "first pass" {
		t.Fatalf("unexpected target: %s", body)
	}
	if strings.ContainsAny(filename, `/\ ;`) || strings.Contains(filename, "..") || !strings.HasSuffix(filename, ".apk") {
		t.Fatalf("filename %q not sanitized", filename)
	}
	if relPath != "revlab/"+sha[:16]+"/"+filename {
		t.Fatalf("rel_path = %q, want revlab/<sha16>/<safe-name>", relPath)
	}
	onDisk := filepath.Join(rs.dataDir, "tasks", "7", filepath.FromSlash(relPath))
	if got, err := os.ReadFile(onDisk); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("stored sample %s: err=%v bytes=%q", onDisk, err, got)
	}
	if entries, _ := os.ReadDir(filepath.Join(rs.dataDir, "revlab", ".staging")); len(entries) != 0 {
		t.Fatalf("staging dir not empty after upload: %d entries", len(entries))
	}

	// Same name, different bytes: must not overwrite the first sample.
	code, body = rs.upload(t, map[string]string{"task_id": "7"}, `..\..\微信 8.0;rm -rf.apk`, []byte("PK\x03\x04other"))
	if code != http.StatusCreated {
		t.Fatalf("second upload = %d (%s)", code, body)
	}
	if got, _ := os.ReadFile(onDisk); !bytes.Equal(got, content) {
		t.Fatalf("second upload with the same name overwrote the first sample")
	}

	// Rejections.
	if code, body := rs.upload(t, nil, "....", []byte("x")); code != http.StatusBadRequest {
		t.Fatalf("dot-only filename = %d (%s), want 400", code, body)
	}
	if code, body := rs.upload(t, map[string]string{"task_id": "-1"}, "a.so", []byte("x")); code != http.StatusBadRequest {
		t.Fatalf("negative task_id = %d (%s), want 400", code, body)
	}
	if code, body := rs.upload(t, map[string]string{"notes": strings.Repeat("n", revlabMaxFormFieldBytes+1)}, "a.so", []byte("x")); code != http.StatusBadRequest {
		t.Fatalf("oversized notes = %d (%s), want 400", code, body)
	}
	if entries, _ := os.ReadDir(filepath.Join(rs.dataDir, "revlab", ".staging")); len(entries) != 0 {
		t.Fatalf("rejected uploads left %d staging files", len(entries))
	}

	// Unbound upload goes to uploads/.
	code, body = rs.upload(t, nil, "libnative.so", []byte("\x7fELF"))
	if code != http.StatusCreated || !strings.Contains(string(body), `"rel_path":"uploads/`) {
		t.Fatalf("unbound upload = %d (%s), want rel_path under uploads/", code, body)
	}
}

func TestRevlabUploadConcurrentSameContent(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	content := bytes.Repeat([]byte("ELF-slice-"), 50_000)
	var wg sync.WaitGroup
	var created, deduped atomic.Int32
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body := rs.upload(t, map[string]string{"task_id": "9"}, "libgame.so", content)
			switch {
			case code == http.StatusCreated && strings.Contains(string(body), `"deduplicated":false`):
				created.Add(1)
			case code == http.StatusOK && strings.Contains(string(body), `"deduplicated":true`):
				deduped.Add(1)
			default:
				errs <- fmt.Sprintf("%d %s", code, body)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("concurrent upload failed: %s", e)
	}
	// Same bytes uploaded 8 times at once = one project, not 8.
	if created.Load() != 1 || deduped.Load() != 7 {
		t.Fatalf("created=%d deduplicated=%d, want 1 and 7", created.Load(), deduped.Load())
	}
	if targets, err := rs.s.revlab.store.ListTargetsByTask(context.Background(), 9); err != nil || len(targets) != 1 {
		t.Fatalf("targets for task 9 = %d (%v), want exactly 1", len(targets), err)
	}
	matches, _ := filepath.Glob(filepath.Join(rs.dataDir, "tasks", "9", "revlab", "*", "libgame.so"))
	if len(matches) != 1 {
		t.Fatalf("stored copies = %v, want exactly one content-addressed file", matches)
	}
	if got, _ := os.ReadFile(matches[0]); !bytes.Equal(got, content) {
		t.Fatalf("concurrent writers produced a torn file (%d bytes, want %d)", len(got), len(content))
	}
}

func TestRevlabCallGraphHitsValidation(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	code, body := rs.upload(t, map[string]string{"task_id": "7"}, "demo.apk", []byte("PK\x03\x04demo"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d (%s)", code, body)
	}
	var tgt struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &tgt)

	hits := map[string]any{"hits": []callgraph.DynamicHit{
		{SrcID: "java:com.demo.Vip.isVip", DstID: "native:Java_com_demo_check", DstName: "Java_com_demo_check", Kind: callgraph.EdgeJNI, SampleArgs: "uid=1001", Count: 1 << 62},
	}}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/callgraph/hits", hits)
	if code != http.StatusOK {
		t.Fatalf("record hits = %d (%s)", code, body)
	}
	code, body = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tgt.ID+"/callgraph?dynamic_only=true", nil)
	var cg struct {
		Nodes []map[string]any `json:"nodes"`
		Edges []map[string]any `json:"edges"`
		Stats map[string]any   `json:"stats"`
	}
	if err := json.Unmarshal(body, &cg); err != nil || code != http.StatusOK || len(cg.Nodes) != 2 || len(cg.Edges) != 1 {
		t.Fatalf("callgraph = %d err=%v body=%s", code, err, body)
	}
	if hc, _ := cg.Edges[0]["hit_count"].(float64); int64(hc) != callgraph.MaxHitCountPerEvent {
		t.Fatalf("edge hit_count = %v, want clamped to %d", cg.Edges[0]["hit_count"], callgraph.MaxHitCountPerEvent)
	}
	if cg.Edges[0]["is_jni"] != true || cg.Stats["jni_bridges"] != float64(1) {
		t.Fatalf("JNI edge/stats wrong: %s", body)
	}

	// Unknown target: 404, nothing stored.
	code, _ = rs.do(t, http.MethodPost, "/api/revlab/targets/tgt-never-uploaded/callgraph/hits", hits)
	if code != http.StatusNotFound {
		t.Fatalf("hits for unknown target = %d, want 404", code)
	}
	// Invalid hit: 400, whole batch rejected.
	bad := map[string]any{"hits": []map[string]any{{"src_id": "a", "dst_id": "b"}, {"src_id": strings.Repeat("x", callgraph.MaxHitIDLen+1), "dst_id": "c"}}}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/callgraph/hits", bad)
	if code != http.StatusBadRequest {
		t.Fatalf("oversized hit id = %d (%s), want 400", code, body)
	}
	g, _ := rs.s.revlab.store.LoadCallGraph(context.Background(), tgt.ID)
	if n := len(g.Nodes()); n != 2 {
		t.Fatalf("rejected batch changed the graph: %d nodes, want 2", n)
	}
	// Too many hits in one request.
	many := make([]callgraph.DynamicHit, revlabMaxHitsPerRequest+1)
	for i := range many {
		many[i] = callgraph.DynamicHit{SrcID: "a", DstID: "b"}
	}
	code, _ = rs.do(t, http.MethodPost, "/api/revlab/targets/"+tgt.ID+"/callgraph/hits", map[string]any{"hits": many})
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized batch = %d, want 413", code)
	}
}

func TestRevlabDeviceControlTakeOverAndHandBack(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	code, body := rs.do(t, http.MethodPost, "/api/revlab/devices/127.0.0.1:26688/control",
		map[string]any{"host_id": "mac-dev-1", "action": "take", "lease_seconds": 120, "reason": "slider CAPTCHA"})
	if code != http.StatusOK {
		t.Fatalf("take = %d (%s)", code, body)
	}
	var st map[string]any
	_ = json.Unmarshal(body, &st)
	if st["operator"] != true || st["holder"] != "operator" || st["reason"] != "slider CAPTCHA" || st["locked_until"] == nil {
		t.Fatalf("take state = %s", body)
	}
	if ls, _ := st["lease_seconds"].(float64); ls < 119 || ls > 120 {
		t.Fatalf("lease_seconds = %v, want ~120", st["lease_seconds"])
	}
	code, body = rs.do(t, http.MethodPost, "/api/revlab/devices/127.0.0.1:26688/control", map[string]any{"host_id": "mac-dev-1", "action": "release"})
	_ = json.Unmarshal(body, &st)
	if code != http.StatusOK || st["holder"] != "agent" || st["operator"] != false {
		t.Fatalf("release = %d %s", code, body)
	}
	if code, _ := rs.do(t, http.MethodPost, "/api/revlab/devices/x/control", map[string]any{"action": "explode"}); code != http.StatusBadRequest {
		t.Fatalf("unknown action = %d, want 400", code)
	}
}

func TestRevlabSafeFilename(t *testing.T) {
	cases := map[string]string{
		"app.apk":                  "app.apk",
		`C:\Users\a\Desktop\x.ipa`: "x.ipa",
		"../../etc/passwd":         "passwd",
		"-rf.so":                   "rf.so",
		".hidden.dex":              "hidden.dex",
		"微信 8.0.apk":               "8.0.apk",
		"a\x00b.so":                "a_b.so",
		"lib game (1).so":          "lib_game_1_.so",
	}
	for in, want := range cases {
		got, err := revlabSafeFilename(in)
		if err != nil || got != want {
			t.Errorf("revlabSafeFilename(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "..", "....", "///", "微信"} {
		if got, err := revlabSafeFilename(bad); err == nil {
			t.Errorf("revlabSafeFilename(%q) = %q, want error", bad, got)
		}
	}
	long, _ := revlabSafeFilename(strings.Repeat("a", 300) + ".apk")
	if len(long) > 128 || !strings.HasSuffix(long, ".apk") {
		t.Errorf("long name = %q (len %d), want <= 128 keeping .apk", long, len(long))
	}
}

// --- Environment doctor ---

type revlabDoctorTestResp struct {
	revlab.DoctorReport
	Source      string             `json:"source"`
	HostdError  string             `json:"hostd_error"`
	CACertReady bool               `json:"ca_cert_ready"`
	ToolPaths   map[string]string  `json:"tool_paths"`
	Hosts       []revlabDoctorHost `json:"hosts"`
	SupportedOS []revlab.HostOS    `json:"supported_os"`
	Hint        string             `json:"hint"`
}

func (rs *revlabTestServer) doctor(t *testing.T, query string) revlabDoctorTestResp {
	t.Helper()
	code, body := rs.do(t, http.MethodGet, "/api/revlab/doctor"+query, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/revlab/doctor%s = %d (%s)", query, code, body)
	}
	var out revlabDoctorTestResp
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode doctor%s: %v (%s)", query, err, body)
	}
	return out
}

func revlabDoctorChecks(rep revlab.DoctorReport) map[string]revlab.DoctorCheckResult {
	out := make(map[string]revlab.DoctorCheckResult, len(rep.Checks))
	for _, c := range rep.Checks {
		out[c.ID] = c
	}
	return out
}

// A fresh install with no hostd must still get a complete, OS-specific setup
// checklist for whichever OS the user picks.
func TestRevlabDoctorFirstRunGuides(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")

	resp, err := http.Get(rs.ts.URL + "/api/revlab/doctor")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous GET /api/revlab/doctor = %d, want 401", resp.StatusCode)
	}

	def := rs.doctor(t, "")
	if def.Source != "guide" || def.OS != revlab.HostDarwin || def.Online {
		t.Fatalf("default first-run report: source=%q os=%q online=%v, want guide/darwin/offline", def.Source, def.OS, def.Online)
	}
	if def.Hosts == nil || len(def.Hosts) != 0 || len(def.SupportedOS) != 3 || def.Hint == "" {
		t.Fatalf("hosts=%v supported_os=%v hint=%q, want [] / 3 OSes / a hint", def.Hosts, def.SupportedOS, def.Hint)
	}

	installCmd := map[revlab.HostOS]string{revlab.HostDarwin: "brew", revlab.HostWindows: "winget", revlab.HostLinux: "apt-get"}
	for _, osName := range []revlab.HostOS{revlab.HostDarwin, revlab.HostWindows, revlab.HostLinux} {
		rep := rs.doctor(t, "?os="+string(osName))
		if rep.Source != "guide" || rep.OS != osName || rep.Online {
			t.Fatalf("os=%s: source=%q os=%q online=%v", osName, rep.Source, rep.OS, rep.Online)
		}
		if rep.ScorePercent != 0 || rep.ReadyCount != 0 || rep.MissingRequired == 0 || rep.TotalApplicable != len(rep.Checks) {
			t.Errorf("os=%s: score=%d ready=%d missing_required=%d total=%d checks=%d",
				osName, rep.ScorePercent, rep.ReadyCount, rep.MissingRequired, rep.TotalApplicable, len(rep.Checks))
		}
		checks := revlabDoctorChecks(rep.DoctorReport)
		for _, c := range rep.Checks {
			if c.Status == revlab.CheckOK {
				t.Errorf("os=%s: %s reported ok with no host connected", osName, c.ID)
			}
			if c.Guide.Command == "" && len(c.Guide.EnvVars) == 0 && c.Guide.VerifyCmd == "" {
				t.Errorf("os=%s: %s has no install command, env vars or verify command", osName, c.ID)
			}
		}
		if adb := checks["adb"]; adb.Status != revlab.CheckMissing || !strings.Contains(adb.Guide.Command, installCmd[osName]) {
			t.Errorf("os=%s: adb = %+v, want missing with a %s command", osName, adb, installCmd[osName])
		}
		if _, ok := checks["x64dbg"]; ok != (osName == revlab.HostWindows) {
			t.Errorf("os=%s: x64dbg present=%v, want only on windows", osName, ok)
		}
		if _, ok := checks["lldb-xcode"]; ok == (osName == revlab.HostWindows) {
			t.Errorf("os=%s: lldb-xcode present=%v, want everywhere but windows", osName, ok)
		}
		if frida := checks["frida"]; !slices.ContainsFunc(frida.Guide.EnvVars, func(v string) bool { return strings.HasPrefix(v, "REVLAB_PYTHON=") }) {
			t.Errorf("os=%s: frida guide must tell the user to set REVLAB_PYTHON: %+v", osName, frida.Guide)
		}
	}
	if up := rs.doctor(t, "?os=WINDOWS"); up.OS != revlab.HostWindows {
		t.Errorf("?os=WINDOWS resolved to %q", up.OS)
	}

	for _, q := range []string{"?os=solaris", "?os=darwin%00", "?host_id=a%2Fb", "?host_id=" + strings.Repeat("h", 200)} {
		if code, body := rs.do(t, http.MethodGet, "/api/revlab/doctor"+q, nil); code != http.StatusBadRequest {
			t.Errorf("GET /api/revlab/doctor%s = %d (%s), want 400", q, code, body)
		}
	}
	if code, _ := rs.do(t, http.MethodGet, "/api/revlab/doctor?host_id=never-registered", nil); code != http.StatusNotFound {
		t.Errorf("unknown host_id = %d, want 404", code)
	}

	// Once traffic capture has generated the CA, that item is ready even
	// before any hostd connects.
	caPath := filepath.Join(rs.dataDir, "traffic", "_ca", "mitmproxy-ca-cert.pem")
	if err := os.MkdirAll(filepath.Dir(caPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withCA := rs.doctor(t, "?os=linux")
	if !withCA.CACertReady || withCA.ReadyCount != 1 || revlabDoctorChecks(withCA.DoctorReport)["artex-mitm-ca"].Status != revlab.CheckOK {
		t.Fatalf("CA present: ca_cert_ready=%v ready=%d, want the CA item ok", withCA.CACertReady, withCA.ReadyCount)
	}
}

func TestRevlabDoctorScoresConnectedHost(t *testing.T) {
	const hostdToken = "doctor-hostd-secret"
	hd := newRevlabTestHostd(t, hostdToken)
	rs := newRevlabTestServer(t, hd.ts.URL, hostdToken)
	if code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/e2e-host/probe", nil); code != http.StatusOK {
		t.Fatalf("probe = %d (%s)", code, body)
	}

	for _, q := range []string{"", "?host_id=e2e-host", "?os=darwin", "?refresh=1"} {
		rep := rs.doctor(t, q)
		if rep.Source != "hostd" || rep.HostdError != "" {
			t.Fatalf("doctor%s: source=%q hostd_error=%q, want live hostd report", q, rep.Source, rep.HostdError)
		}
		if rep.HostID != "e2e-host" || rep.OS != revlab.HostDarwin || !rep.Online {
			t.Fatalf("doctor%s header = %+v", q, rep.DoctorReport)
		}
		checks := revlabDoctorChecks(rep.DoctorReport)
		if adb := checks["adb"]; adb.Status != revlab.CheckOK || adb.DetectedPath != "/opt/revlab-e2e/adb" {
			t.Fatalf("doctor%s adb = %+v, want ok at the hostd-detected path", q, adb)
		}
		if checks["frida"].Status != revlab.CheckOK || checks["ghidra"].Status == revlab.CheckOK {
			t.Fatalf("doctor%s frida=%s ghidra=%s, want frida ok and ghidra missing", q, checks["frida"].Status, checks["ghidra"].Status)
		}
		// adb + frida + the connected AVD (android-emulator via online device).
		if rep.ReadyCount != 3 || rep.ScorePercent <= 0 || rep.ScorePercent >= 100 {
			t.Fatalf("doctor%s ready=%d score=%d%%, want 3 ready and a partial score", q, rep.ReadyCount, rep.ScorePercent)
		}
		if rep.ToolPaths["adb"] != "/opt/revlab-e2e/adb" || len(rep.Hosts) != 1 || !rep.Hosts[0].Online {
			t.Fatalf("doctor%s tool_paths=%v hosts=%+v", q, rep.ToolPaths, rep.Hosts)
		}
	}
	for _, auth := range hd.authHeaders() {
		if auth != "Bearer "+hostdToken {
			t.Fatalf("server called hostd with Authorization %q", auth)
		}
	}

	// A darwin host does not answer for Windows: the user gets the Windows
	// setup guide (e.g. to prepare a second machine), with the host listed.
	if win := rs.doctor(t, "?os=windows"); win.Source != "guide" || win.OS != revlab.HostWindows || len(win.Hosts) != 1 {
		t.Fatalf("?os=windows with only a darwin host: source=%q os=%q hosts=%d", win.Source, win.OS, len(win.Hosts))
	}

	// Wrong hostd token: degrade to the heartbeat's tool list and say why.
	svc := rs.s.revlab
	svc.hostdToken = "not-the-hostd-token"
	bad := rs.doctor(t, "")
	if bad.Source != "heartbeat" || !strings.Contains(bad.HostdError, "ARTEX_REVLAB_HOSTD_TOKEN") {
		t.Fatalf("wrong token: source=%q hostd_error=%q, want heartbeat + token hint", bad.Source, bad.HostdError)
	}
	if adb := revlabDoctorChecks(bad.DoctorReport)["adb"]; adb.Status != revlab.CheckOK || adb.DetectedPath != "" {
		t.Fatalf("heartbeat fallback adb = %+v, want ok without a path", adb)
	}
	svc.hostdToken = hostdToken

	// hostd gone but the store has not yet marked it stale.
	hd.ts.Close()
	gone := rs.doctor(t, "?host_id=e2e-host")
	if gone.Source != "heartbeat" || gone.HostdError == "" || gone.ReadyCount != 3 {
		t.Fatalf("unreachable hostd: source=%q err=%q ready=%d", gone.Source, gone.HostdError, gone.ReadyCount)
	}

	// Once the host is marked offline, its report is the OS guide with
	// everything missing, and the default view falls back to first-run.
	if _, err := svc.store.MarkStaleHostsOffline(context.Background(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	off := rs.doctor(t, "?host_id=e2e-host")
	if off.Source != "offline" || off.Online || off.ReadyCount != 0 || !strings.Contains(off.Hint, "offline") {
		t.Fatalf("offline host: source=%q online=%v ready=%d hint=%q", off.Source, off.Online, off.ReadyCount, off.Hint)
	}
	if def := rs.doctor(t, ""); def.Source != "guide" || len(def.Hosts) != 1 || def.Hosts[0].Online {
		t.Fatalf("no online host: source=%q hosts=%+v, want guide listing the offline host", def.Source, def.Hosts)
	}
}

// --- Installed apps: packages / app-action / pull-apk through a real hostd ---

const (
	revlabAppPkg    = "com.example.app"
	revlabAppRemote = "/data/app/~~QKq1kZ3e_Fw0X0bQ==/com.example.app-AbC_dE==/base.apk"
	revlabAppADB    = "/opt/revlab-e2e/adb"
)

var revlabAppAPK = append([]byte("PK\x03\x04"), bytes.Repeat([]byte("classes.dex!"), 4096)...)

// fakeAndroidADB answers the adb argv hostd issues for one Android device
// with com.example.app installed and running and frida-server up.
func fakeAndroidADB(req hostd.ToolExecRequest) hostd.ToolExecResult {
	a := req.Args
	if req.Binary != revlabAppADB || len(a) < 3 || a[0] != "-s" {
		return hostd.ToolExecResult{}
	}
	switch cmd := strings.Join(a[2:], " "); {
	case cmd == "shell pm list packages -f -3":
		return hostd.ToolExecResult{Stdout: "package:" + revlabAppRemote + "=" + revlabAppPkg + "\n"}
	case cmd == "shell pm list packages -f":
		return hostd.ToolExecResult{Stdout: "package:" + revlabAppRemote + "=" + revlabAppPkg + "\npackage:/system/app/Settings/Settings.apk=com.android.settings\n"}
	case cmd == "shell pm list packages -3":
		return hostd.ToolExecResult{Stdout: "package:" + revlabAppPkg + "\n"}
	case cmd == "shell ps -A -o PID,NAME":
		return hostd.ToolExecResult{Stdout: "PID NAME\n4321 " + revlabAppPkg + "\n777 frida-server\n"}
	case cmd == "shell pm path "+revlabAppPkg:
		return hostd.ToolExecResult{Stdout: "package:" + revlabAppRemote + "\n"}
	case strings.HasPrefix(cmd, "shell pm path "):
		return hostd.ToolExecResult{ExitCode: 1}
	case a[2] == "pull" && len(a) == 5 && a[3] == revlabAppRemote:
		if err := os.WriteFile(a[4], revlabAppAPK, 0o600); err != nil {
			return hostd.ToolExecResult{ExitCode: 1, Stderr: err.Error()}
		}
		return hostd.ToolExecResult{Stdout: "1 file pulled"}
	case cmd == "shell pidof "+revlabAppPkg:
		return hostd.ToolExecResult{Stdout: "4321\n"}
	case cmd == "shell dumpsys package "+revlabAppPkg:
		return hostd.ToolExecResult{Stdout: "  Package [" + revlabAppPkg + "] (1):\n    primaryCpuAbi=arm64-v8a\n    flags=[ DEBUGGABLE HAS_CODE ]\n"}
	case strings.HasPrefix(cmd, "shell monkey "):
		return hostd.ToolExecResult{Stdout: "Events injected: 1\n"}
	}
	return hostd.ToolExecResult{}
}

// newRevlabAppStack starts a real hostd with fakeAndroidADB behind an ARTEX
// server and registers the host as "e2e-host".
func newRevlabAppStack(t *testing.T) (*revlabTestServer, func() [][]string) {
	t.Helper()
	const token = "apps-hostd-secret"
	var mu sync.Mutex
	var cmds [][]string
	srv, err := hostd.NewServer(hostd.Config{
		HostID:        "e2e-host",
		HostName:      "E2E Host",
		Token:         token,
		WorkspaceRoot: t.TempDir(),
		Prober: func(_ context.Context, cfg hostd.Config) hostd.ProbeResult {
			devices := []revlab.DeviceSummary{{ID: revlabTestDeviceID, Name: "AVD", Kind: revlab.EmuAVD, Platform: revlab.PlatformAndroid, Online: true}}
			return hostd.ProbeResult{
				Host:      revlab.HostNode{ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64, Online: true, Tools: []string{"adb"}, Devices: devices},
				ToolPaths: map[string]string{"adb": revlabAppADB},
				Devices:   devices,
			}
		},
		CommandRunner: func(_ context.Context, req hostd.ToolExecRequest) (hostd.ToolExecResult, error) {
			mu.Lock()
			cmds = append(cmds, append([]string{req.Binary}, req.Args...))
			mu.Unlock()
			return fakeAndroidADB(req), nil
		},
	})
	if err != nil {
		t.Fatalf("hostd.NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	rs := newRevlabTestServer(t, ts.URL, token)
	if code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/e2e-host/probe", nil); code != http.StatusOK {
		t.Fatalf("probe = %d (%s)", code, body)
	}
	return rs, func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(cmds)
		cmds = nil
		return out
	}
}

func revlabRanArgv(cmds [][]string, argv ...string) bool {
	want := strings.Join(argv, "\x00")
	for _, c := range cmds {
		if strings.Join(c[1:], "\x00") == want {
			return true
		}
	}
	return false
}

func TestRevlabDevicePackages(t *testing.T) {
	rs, takeCmds := newRevlabAppStack(t)
	base := "/api/revlab/devices/" + revlabTestDeviceID + "/packages"

	code, body := rs.do(t, http.MethodGet, base+"?host_id=e2e-host", nil)
	if code != http.StatusOK {
		t.Fatalf("packages = %d (%s)", code, body)
	}
	var resp struct {
		DeviceID string `json:"device_id"`
		HostID   string `json:"host_id"`
		Packages []struct {
			Package  string `json:"package"`
			APKPath  string `json:"apk_path"`
			IsSystem bool   `json:"is_system"`
			Running  bool   `json:"running"`
			PID      int    `json:"pid"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DeviceID != revlabTestDeviceID || resp.HostID != "e2e-host" || len(resp.Packages) != 1 {
		t.Fatalf("unexpected packages: %s", body)
	}
	if p := resp.Packages[0]; p.Package != revlabAppPkg || p.APKPath != revlabAppRemote || p.IsSystem || !p.Running || p.PID != 4321 {
		t.Fatalf("package entry = %+v", p)
	}
	if !revlabRanArgv(takeCmds(), "-s", revlabTestDeviceID, "shell", "pm", "list", "packages", "-f", "-3") {
		t.Fatal("default listing did not use pm list packages -f -3")
	}

	code, body = rs.do(t, http.MethodGet, base+"?host_id=e2e-host&include_system=true", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"package":"com.android.settings"`) || !strings.Contains(string(body), `"is_system":true`) {
		t.Fatalf("include_system = %d (%s)", code, body)
	}
	if !revlabRanArgv(takeCmds(), "-s", revlabTestDeviceID, "shell", "pm", "list", "packages", "-f") {
		t.Fatal("include_system did not drop -3")
	}

	for path, want := range map[string]int{
		base:                     http.StatusBadRequest, // host_id required
		base + "?host_id=../etc": http.StatusBadRequest,
		base + "?host_id=ghost":  http.StatusNotFound,
		"/api/revlab/devices/bad;id/packages?host_id=e2e-host": http.StatusBadRequest,
	} {
		if code, body := rs.do(t, http.MethodGet, path, nil); code != want {
			t.Errorf("GET %s = %d (%s), want %d", path, code, body, want)
		}
	}
	if cmds := takeCmds(); len(cmds) != 0 {
		t.Fatalf("rejected requests reached adb: %q", cmds)
	}
}

func TestRevlabDeviceAppAction(t *testing.T) {
	rs, takeCmds := newRevlabAppStack(t)
	path := "/api/revlab/devices/" + revlabTestDeviceID + "/app-action"

	code, body := rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host", "package": revlabAppPkg, "action": "launch"})
	if code != http.StatusOK || !strings.Contains(string(body), `"ok":true`) || !strings.Contains(string(body), `"host_id":"e2e-host"`) {
		t.Fatalf("launch = %d (%s)", code, body)
	}
	code, body = rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host", "package": revlabAppPkg, "action": "stop"})
	if code != http.StatusOK {
		t.Fatalf("stop = %d (%s)", code, body)
	}
	cmds := takeCmds()
	if !revlabRanArgv(cmds, "-s", revlabTestDeviceID, "shell", "monkey", "-p", revlabAppPkg, "-c", "android.intent.category.LAUNCHER", "1") ||
		!revlabRanArgv(cmds, "-s", revlabTestDeviceID, "shell", "am", "force-stop", revlabAppPkg) {
		t.Fatalf("launch/stop argv = %q", cmds)
	}

	code, body = rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host", "package": revlabAppPkg, "action": "debug_info"})
	if code != http.StatusOK {
		t.Fatalf("debug_info = %d (%s)", code, body)
	}
	var info struct {
		Package            string `json:"package"`
		Running            bool   `json:"running"`
		PID                int    `json:"pid"`
		APKPath            string `json:"apk_path"`
		Debuggable         bool   `json:"debuggable"`
		FridaServerRunning bool   `json:"frida_server_running"`
		ABI                string `json:"abi"`
	}
	_ = json.Unmarshal(body, &info)
	if info.Package != revlabAppPkg || !info.Running || info.PID != 4321 || info.APKPath != revlabAppRemote ||
		!info.Debuggable || !info.FridaServerRunning || info.ABI != "arm64-v8a" {
		t.Fatalf("debug_info = %s", body)
	}
	code, _ = rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host", "package": "com.not.installed", "action": "debug_info"})
	if code != http.StatusNotFound {
		t.Fatalf("debug_info on missing package = %d, want 404", code)
	}
	takeCmds()

	for _, req := range []map[string]string{
		{"host_id": "e2e-host", "package": revlabAppPkg, "action": "uninstall"},
		{"host_id": "e2e-host", "package": "com.x;reboot", "action": "launch"},
		{"host_id": "e2e-host", "package": "$(id)", "action": "stop"},
		{"host_id": "e2e-host", "package": "-p", "action": "launch"},
		{"host_id": "", "package": revlabAppPkg, "action": "launch"},
		{"host_id": "e2e-host/../x", "package": revlabAppPkg, "action": "launch"},
	} {
		if code, body := rs.do(t, http.MethodPost, path, req); code != http.StatusBadRequest {
			t.Errorf("app-action %v = %d (%s), want 400", req, code, body)
		}
	}
	if cmds := takeCmds(); len(cmds) != 0 {
		t.Fatalf("rejected app-actions reached adb: %q", cmds)
	}
}

func TestRevlabDevicePullAPKCreatesTarget(t *testing.T) {
	rs, takeCmds := newRevlabAppStack(t)
	path := "/api/revlab/devices/" + revlabTestDeviceID + "/pull-apk"
	sum := sha256Hex(revlabAppAPK)

	code, body := rs.do(t, http.MethodPost, path, map[string]any{"host_id": "e2e-host", "package": revlabAppPkg, "task_id": "0", "launch": true})
	if code != http.StatusCreated {
		t.Fatalf("pull-apk = %d (%s), want 201", code, body)
	}
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	wantFile := revlabAppPkg + "-" + sum[:12] + ".apk"
	wantRel := "uploads/" + sum[:16] + "/" + wantFile
	for k, want := range map[string]any{
		"kind": "apk", "platform": "android", "label": revlabAppPkg, "sha256": sum, "rel_path": wantRel,
		"filename": wantFile, "size_bytes": float64(len(revlabAppAPK)), "phase": "static_triage",
		"launched": true, "remote_path": revlabAppRemote,
	} {
		if out[k] != want {
			t.Errorf("pull-apk %s = %v, want %v", k, out[k], want)
		}
	}
	if id, _ := out["id"].(string); !strings.HasPrefix(id, "tgt-"+sum[:12]+"-") {
		t.Errorf("target id = %q", id)
	}
	stored, err := os.ReadFile(filepath.Join(rs.dataDir, "revlab", filepath.FromSlash(wantRel)))
	if err != nil || !bytes.Equal(stored, revlabAppAPK) {
		t.Fatalf("server copy of pulled APK: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(rs.dataDir, "revlab", ".staging", "*")); len(left) != 0 {
		t.Fatalf("staging files left behind: %v", left)
	}
	cmds := takeCmds()
	if !revlabRanArgv(cmds, "-s", revlabTestDeviceID, "shell", "pm", "path", revlabAppPkg) ||
		!revlabRanArgv(cmds, "-s", revlabTestDeviceID, "shell", "monkey", "-p", revlabAppPkg, "-c", "android.intent.category.LAUNCHER", "1") {
		t.Fatalf("pull-apk argv = %q", cmds)
	}

	targets, err := rs.s.revlab.store.ListTargetsByTask(context.Background(), 0)
	if err != nil || len(targets) != 1 {
		t.Fatalf("targets = %v, %v", targets, err)
	}
	for k, want := range map[string]any{"source_device_id": revlabTestDeviceID, "source_host_id": "e2e-host", "remote_apk_path": revlabAppRemote, "phase": "static_triage", "filename": wantFile} {
		if targets[0].Meta[k] != want {
			t.Errorf("target meta %s = %v, want %v", k, targets[0].Meta[k], want)
		}
	}
	if code, body := rs.do(t, http.MethodGet, "/api/revlab/targets", nil); code != http.StatusOK || !strings.Contains(string(body), wantRel) {
		t.Fatalf("targets list = %d (%s)", code, body)
	}

	// Pulling the same APK again (without launch) reuses the project: 200,
	// deduplicated, same id, still one target, and nothing is started.
	code, body = rs.do(t, http.MethodPost, path, map[string]any{"host_id": "e2e-host", "package": revlabAppPkg})
	if code != http.StatusOK || !strings.Contains(string(body), `"launched":false`) || !strings.Contains(string(body), `"deduplicated":true`) {
		t.Fatalf("second pull without launch = %d (%s), want 200 deduplicated", code, body)
	}
	var again map[string]any
	_ = json.Unmarshal(body, &again)
	if again["id"] != out["id"] {
		t.Fatalf("second pull id = %v, want the existing project %v", again["id"], out["id"])
	}
	if targets, _ := rs.s.revlab.store.ListTargetsByTask(context.Background(), 0); len(targets) != 1 {
		t.Fatalf("after re-pull targets = %d, want 1 (no duplicate project)", len(targets))
	}
	meta, err := rs.s.revlabProjectMeta(context.Background(), targets[0].ID)
	if err != nil || meta["device_id"] != revlabTestDeviceID || meta["host_id"] != "e2e-host" || meta["package_name"] != revlabAppPkg {
		t.Fatalf("project_meta after pull = %v (%v)", meta, err)
	}
	for _, c := range takeCmds() {
		if slices.Contains(c, "monkey") {
			t.Fatalf("launch=false still ran monkey: %q", c)
		}
	}

	code, body = rs.do(t, http.MethodPost, path, map[string]any{"host_id": "e2e-host", "package": "com.not.installed"})
	if code != http.StatusNotFound {
		t.Fatalf("pull missing package = %d (%s), want 404", code, body)
	}
	takeCmds()
	for _, req := range []map[string]any{
		{"host_id": "e2e-host", "package": "com.x;reboot"},
		{"host_id": "e2e-host", "package": "com.x/../../etc"},
		{"host_id": "e2e-host", "package": revlabAppPkg, "task_id": "-1"},
		{"host_id": "e2e-host", "package": revlabAppPkg, "task_id": "../1"},
		{"host_id": "", "package": revlabAppPkg},
	} {
		if code, body := rs.do(t, http.MethodPost, path, req); code != http.StatusBadRequest {
			t.Errorf("pull-apk %v = %d (%s), want 400", req, code, body)
		}
	}
	if code, _ := rs.do(t, http.MethodPost, "/api/revlab/devices/x%3Bid/pull-apk", map[string]any{"host_id": "e2e-host", "package": revlabAppPkg}); code != http.StatusBadRequest {
		t.Errorf("bad device id = %d, want 400", code)
	}
	if cmds := takeCmds(); len(cmds) != 0 {
		t.Fatalf("rejected pulls reached adb: %q", cmds)
	}
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestRevlabCheckPulledAPKRejectsTamperedAnswers(t *testing.T) {
	good := revlabPulledAPK{Package: revlabAppPkg, RemotePath: revlabAppRemote, RelPath: "pulled/a.apk", Filename: "a.apk", SHA256: strings.Repeat("ab", 32), SizeBytes: 10}
	enc := func(mut func(*revlabPulledAPK)) []byte {
		p := good
		mut(&p)
		b, _ := json.Marshal(p)
		return b
	}
	if _, err := revlabCheckPulledAPK(enc(func(*revlabPulledAPK) {}), revlabAppPkg); err != nil {
		t.Fatalf("good answer rejected: %v", err)
	}
	for name, mut := range map[string]func(*revlabPulledAPK){
		"other package": func(p *revlabPulledAPK) { p.Package = "com.evil" },
		"short sha":     func(p *revlabPulledAPK) { p.SHA256 = "abc" },
		"non-hex sha":   func(p *revlabPulledAPK) { p.SHA256 = strings.Repeat("zz", 32) },
		"zero size":     func(p *revlabPulledAPK) { p.SizeBytes = 0 },
		"huge size":     func(p *revlabPulledAPK) { p.SizeBytes = revlabMaxUploadBytes + 1 },
		"traversal":     func(p *revlabPulledAPK) { p.RelPath = "../../etc/passwd" },
		"absolute":      func(p *revlabPulledAPK) { p.RelPath = "/etc/passwd" },
		"backslash":     func(p *revlabPulledAPK) { p.RelPath = `pulled\..\..\x.apk` },
		"not apk":       func(p *revlabPulledAPK) { p.Filename = "a.sh" },
	} {
		if _, err := revlabCheckPulledAPK(enc(mut), revlabAppPkg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A hostd that announces one sha256 and serves other bytes must not get its
// file imported.
func TestRevlabDownloadHostdFileVerifiesHash(t *testing.T) {
	payload := []byte("PK\x03\x04 tampered")
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/workspace/file" || r.URL.Query().Get("rel_path") != "pulled/a.apk" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer fake.Close()
	rs := newRevlabTestServer(t, fake.URL, "tok")
	staging := t.TempDir()
	svc := rs.s.revlab
	ctx := context.Background()

	p := revlabPulledAPK{RelPath: "pulled/a.apk", SHA256: strings.Repeat("0", 64), SizeBytes: int64(len(payload))}
	if _, err := svc.downloadHostdFile(ctx, fake.URL, "h", "revlab", p, staging); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("hash mismatch err = %v", err)
	}
	p.SHA256, p.SizeBytes = sha256Hex(payload), int64(len(payload))-1
	if _, err := svc.downloadHostdFile(ctx, fake.URL, "h", "revlab", p, staging); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("size mismatch err = %v", err)
	}
	if left, _ := os.ReadDir(staging); len(left) != 0 {
		t.Fatalf("rejected downloads left %d staging files", len(left))
	}
	p.SizeBytes = int64(len(payload))
	got, err := svc.downloadHostdFile(ctx, fake.URL, "h", "revlab", p, staging)
	if err != nil {
		t.Fatalf("valid download: %v", err)
	}
	if b, _ := os.ReadFile(got); !bytes.Equal(b, payload) {
		t.Fatal("downloaded bytes differ")
	}
}

func TestRevlabDevicePushCA(t *testing.T) {
	rs, takeCmds := newRevlabAppStack(t)
	path := "/api/revlab/devices/" + revlabTestDeviceID + "/push-ca"
	caPath := rs.s.revlab.caCertPath()

	// No CA generated yet: 404 with a hint, nothing reaches adb.
	code, body := rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host"})
	if code != http.StatusNotFound || !strings.Contains(string(body), "not generated") {
		t.Fatalf("push-ca without CA = %d (%s), want 404", code, body)
	}

	caPEM := "-----BEGIN CERTIFICATE-----\nZmFrZS1kZXItZm9yLXB1c2gtY2EtdGVzdA==\n-----END CERTIFICATE-----\n"
	if err := os.MkdirAll(filepath.Dir(caPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte(caPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	code, body = rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host"})
	if code != http.StatusOK {
		t.Fatalf("push-ca = %d (%s)", code, body)
	}
	var resp struct {
		OK         bool   `json:"ok"`
		HostID     string `json:"host_id"`
		DeviceID   string `json:"device_id"`
		RemotePath string `json:"remote_path"`
		SHA256     string `json:"sha256"`
		Bytes      int    `json:"bytes"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.HostID != "e2e-host" || resp.DeviceID != revlabTestDeviceID ||
		resp.RemotePath != "/sdcard/Download/artex-mitmproxy-ca.crt" ||
		resp.SHA256 != sha256Hex([]byte(caPEM)) || resp.Bytes != len(caPEM) {
		t.Fatalf("unexpected push-ca response: %s", body)
	}
	var push []string
	for _, c := range takeCmds() {
		if len(c) == 6 && c[3] == "push" {
			push = c
		}
	}
	if push == nil || push[2] != revlabTestDeviceID || push[5] != "/sdcard/Download/artex-mitmproxy-ca.crt" {
		t.Fatalf("push argv = %q", push)
	}

	code, body = rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host", "filename": "ca_v2.pem"})
	if code != http.StatusOK || !strings.Contains(string(body), `"remote_path":"/sdcard/Download/ca_v2.pem"`) {
		t.Fatalf("custom filename = %d (%s)", code, body)
	}
	takeCmds()

	for _, req := range []map[string]string{
		{"host_id": "e2e-host", "filename": "../../data/local/tmp/x"},
		{"host_id": "e2e-host", "filename": "a b.crt"},
		{"host_id": "e2e-host", "filename": "$(reboot).crt"},
		{"host_id": "e2e-host", "filename": ".."},
		{"host_id": ""},
		{"host_id": "e2e-host/../x"},
	} {
		if code, body := rs.do(t, http.MethodPost, path, req); code != http.StatusBadRequest {
			t.Errorf("push-ca %v = %d (%s), want 400", req, code, body)
		}
	}
	if code, body := rs.do(t, http.MethodPost, "/api/revlab/devices/bad;id/push-ca", map[string]string{"host_id": "e2e-host"}); code != http.StatusBadRequest {
		t.Errorf("bad device id = %d (%s), want 400", code, body)
	}
	if code, _ := rs.do(t, http.MethodPost, path, map[string]string{"host_id": "ghost"}); code != http.StatusNotFound {
		t.Errorf("unknown host = %d, want 404", code)
	}

	// A CA file that is not a real certificate PEM is refused by hostd (400
	// relayed), or by the server if it has no PEM marker at all (500).
	_ = os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\n!!! not base64 !!!\n-----END CERTIFICATE-----\n"), 0o600)
	if code, body := rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host"}); code != http.StatusBadRequest {
		t.Errorf("corrupt PEM = %d (%s), want 400 from hostd", code, body)
	}
	_ = os.WriteFile(caPath, []byte("garbage"), 0o600)
	if code, body := rs.do(t, http.MethodPost, path, map[string]string{"host_id": "e2e-host"}); code != http.StatusInternalServerError {
		t.Errorf("non-PEM CA file = %d (%s), want 500", code, body)
	}
	if cmds := takeCmds(); len(cmds) != 0 {
		t.Fatalf("rejected push-ca requests reached adb: %q", cmds)
	}
}

func TestRevlabDeviceProxyReversesLoopbackPort(t *testing.T) {
	rs, takeCmds := newRevlabAppStack(t)
	path := "/api/revlab/devices/" + revlabTestDeviceID + "/proxy"

	if code, body := rs.do(t, http.MethodPost, path, map[string]any{"host_id": "e2e-host", "enable": true}); code != http.StatusOK {
		t.Fatalf("enable proxy = %d (%s)", code, body)
	}
	cmds := takeCmds()
	if !revlabRanArgv(cmds, "-s", revlabTestDeviceID, "reverse", "tcp:8788", "tcp:8788") ||
		!revlabRanArgv(cmds, "-s", revlabTestDeviceID, "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:8788") {
		t.Fatalf("enable proxy argv = %q", cmds)
	}
	if code, body := rs.do(t, http.MethodPost, path, map[string]any{"host_id": "e2e-host", "enable": false}); code != http.StatusOK {
		t.Fatalf("disable proxy = %d (%s)", code, body)
	}
	if cmds := takeCmds(); !revlabRanArgv(cmds, "-s", revlabTestDeviceID, "reverse", "--remove", "tcp:8788") {
		t.Fatalf("disable proxy argv = %q", cmds)
	}
}

// TestRevlabListDevicesPrefersLiveHostd: the store cache was written by an
// earlier probe (one emulator); a second MuMu instance started since then must
// appear immediately from hostd's live /v1/devices, and a dead hostd must fall
// back to the cache instead of failing the list.
func TestRevlabListDevicesPrefersLiveHostd(t *testing.T) {
	const token = "live-devices-secret"
	liveDevices := []revlab.DeviceSummary{
		{ID: "127.0.0.1:26656", Name: "MuMu-1", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, Online: true, ADBAddr: "127.0.0.1:26656"},
		{ID: "emulator-5554", Name: "MuMu-2", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, Online: true, ADBAddr: "emulator-5554"},
	}
	srv, err := hostd.NewServer(hostd.Config{
		HostID: "live-host", HostName: "Live Host", Token: token, WorkspaceRoot: t.TempDir(),
		Prober: func(_ context.Context, cfg hostd.Config) hostd.ProbeResult {
			return hostd.ProbeResult{
				Host:    revlab.HostNode{ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64, Online: true, Tools: []string{"adb", "mumu"}, Devices: liveDevices},
				Devices: liveDevices,
			}
		},
	})
	if err != nil {
		t.Fatalf("hostd.NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	rs := newRevlabTestServer(t, ts.URL, token)
	if code, body := rs.do(t, http.MethodPost, "/api/revlab/hosts/live-host/probe", nil); code != http.StatusOK {
		t.Fatalf("probe = %d (%s)", code, body)
	}

	ctx := context.Background()
	store := rs.s.revlab.store
	setCache := func(devs []revlab.DeviceSummary) {
		t.Helper()
		rec, ok, err := store.GetHost(ctx, "live-host")
		if err != nil || !ok {
			t.Fatalf("GetHost: ok=%v err=%v", ok, err)
		}
		rec.Devices = devs
		if err := store.UpsertHost(ctx, rec); err != nil {
			t.Fatalf("UpsertHost: %v", err)
		}
	}
	type listResp struct {
		Devices []struct {
			ID     string `json:"id"`
			HostID string `json:"host_id"`
			Live   bool   `json:"live"`
		} `json:"devices"`
		StaleHosts []string `json:"stale_hosts"`
	}
	list := func() listResp {
		t.Helper()
		code, body := rs.do(t, http.MethodGet, "/api/revlab/devices", nil)
		if code != http.StatusOK {
			t.Fatalf("devices = %d (%s)", code, body)
		}
		var out listResp
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ids := func(r listResp) []string {
		var out []string
		for _, d := range r.Devices {
			out = append(out, d.ID)
		}
		slices.Sort(out)
		return out
	}

	// Cache knows only the first instance (probe happened before #2 booted).
	setCache(liveDevices[:1])
	got := list()
	if want := []string{"127.0.0.1:26656", "emulator-5554"}; !slices.Equal(ids(got), want) {
		t.Fatalf("live list = %v, want %v", ids(got), want)
	}
	if len(got.StaleHosts) != 0 || !got.Devices[0].Live || got.Devices[0].HostID != "live-host" {
		t.Fatalf("live response flags wrong: %+v", got)
	}
	rec, _, _ := store.GetHost(ctx, "live-host")
	if len(rec.Devices) != 2 {
		t.Fatalf("cache not refreshed from live list: %+v", rec.Devices)
	}

	// hostd goes away: still 200, served from cache and flagged stale.
	setCache(liveDevices[:1])
	ts.Close()
	got = list()
	if want := []string{"127.0.0.1:26656"}; !slices.Equal(ids(got), want) {
		t.Fatalf("fallback list = %v, want cached %v", ids(got), want)
	}
	if got.Devices[0].Live || !slices.Equal(got.StaleHosts, []string{"live-host"}) {
		t.Fatalf("fallback flags wrong: %+v", got)
	}
	if rec, _, _ = store.GetHost(ctx, "live-host"); len(rec.Devices) != 1 {
		t.Fatalf("failed live fetch must not touch the cache: %+v", rec.Devices)
	}
}

// ---------------------------------------------------------------------------
// Project-centric workbench
// ---------------------------------------------------------------------------

// revlabFakeTasks stands in for the ARTEX task manager (which needs Postgres
// and a running engine). Mutex-guarded: handlers call it from server
// goroutines while the test inspects it.
type revlabFakeTasks struct {
	mu      sync.Mutex
	nextID  int
	tasks   map[string]TaskDTO
	specs   []revlabTaskSpec
	started []string
	// onStart runs when the handler starts a task (to assert ordering).
	onStart   func(taskID string)
	createErr error
}

func newRevlabFakeTasks(rs *revlabTestServer) *revlabFakeTasks {
	f := &revlabFakeTasks{nextID: 100, tasks: map[string]TaskDTO{}}
	rs.s.revlab.tasks = revlabTaskBackend{
		create: func(_ context.Context, spec revlabTaskSpec) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.createErr != nil {
				return "", f.createErr
			}
			f.nextID++
			id := strconv.Itoa(f.nextID)
			f.specs = append(f.specs, spec)
			f.tasks[id] = TaskDTO{ID: id, Name: spec.Name, Description: spec.Description, Goal: spec.Goal,
				Status: "created", CreatedUnix: int64(f.nextID), CreatedAt: time.Unix(int64(f.nextID), 0).UTC().Format(time.RFC3339)}
			return id, nil
		},
		start: func(taskID, _ string) {
			f.mu.Lock()
			hook := f.onStart
			f.started = append(f.started, taskID)
			if d, ok := f.tasks[taskID]; ok {
				d.Status = "running"
				f.tasks[taskID] = d
			}
			f.mu.Unlock()
			if hook != nil {
				hook(taskID)
			}
		},
		dto: func(taskID string) (TaskDTO, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			d, ok := f.tasks[taskID]
			return d, ok
		},
		list: func() ([]TaskDTO, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			out := make([]TaskDTO, 0, len(f.tasks))
			for _, d := range f.tasks {
				out = append(out, d)
			}
			return out, true
		},
	}
	return f
}

func (f *revlabFakeTasks) put(d TaskDTO) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tasks[d.ID] = d
}

func (f *revlabFakeTasks) remove(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tasks, id)
}

func (f *revlabFakeTasks) snapshot() ([]revlabTaskSpec, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.specs), slices.Clone(f.started)
}

func revlabDecode(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return out
}

func revlabListCards(t *testing.T, rs *revlabTestServer, query string) []map[string]any {
	t.Helper()
	code, body := rs.do(t, http.MethodGet, "/api/revlab/targets"+query, nil)
	if code != http.StatusOK {
		t.Fatalf("GET targets%s = %d %s", query, code, body)
	}
	var resp struct {
		Targets []map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode targets: %v", err)
	}
	return resp.Targets
}

func TestRevlabUploadDeduplicatesBySHA256(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	content := []byte("PK\x03\x04com.xt.launcher")

	code, body := rs.upload(t, map[string]string{"label": "Launcher"}, "launcher.apk", content)
	if code != http.StatusCreated {
		t.Fatalf("first upload = %d %s", code, body)
	}
	first := revlabDecode(t, body)
	if first["deduplicated"] != false {
		t.Fatalf("first upload deduplicated = %v", first["deduplicated"])
	}
	id := first["id"].(string)
	relPath := first["rel_path"].(string)
	onDisk := filepath.Join(rs.dataDir, "revlab", filepath.FromSlash(relPath))

	// Same bytes, different name/label: same project, label kept, notes updated.
	code, body = rs.upload(t, map[string]string{"label": "other", "notes": "second import"}, "renamed.apk", content)
	if code != http.StatusOK {
		t.Fatalf("duplicate upload = %d %s, want 200", code, body)
	}
	dup := revlabDecode(t, body)
	if dup["id"] != id || dup["deduplicated"] != true || dup["label"] != "Launcher" || dup["notes"] != "second import" || dup["updated_at"] == nil {
		t.Fatalf("duplicate upload response = %v", dup)
	}
	// Five imports of the same APK must stay one project.
	for i := 0; i < 3; i++ {
		if code, body := rs.upload(t, nil, "launcher.apk", content); code != http.StatusOK {
			t.Fatalf("repeat upload %d = %d %s", i, code, body)
		}
	}
	if cards := revlabListCards(t, rs, ""); len(cards) != 1 || cards[0]["id"] != id {
		t.Fatalf("after 5 uploads targets = %v, want exactly %s", cards, id)
	}
	if left, _ := filepath.Glob(filepath.Join(rs.dataDir, "revlab", ".staging", "*")); len(left) != 0 {
		t.Fatalf("duplicate uploads left staging files: %v", left)
	}

	// A duplicate bound to a task: project stays put, the task still gets the
	// bytes in its workspace and is linked to the project.
	code, body = rs.upload(t, map[string]string{"task_id": "5"}, "launcher.apk", content)
	if code != http.StatusOK || revlabDecode(t, body)["id"] != id {
		t.Fatalf("task-bound duplicate = %d %s", code, body)
	}
	if got, err := os.ReadFile(filepath.Join(rs.dataDir, "tasks", "5", "revlab", "launcher.apk")); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("task 5 workspace copy: %v", err)
	}
	cards := revlabListCards(t, rs, "")
	if ids, _ := cards[0]["task_ids"].([]any); len(ids) != 1 || ids[0] != "5" {
		t.Fatalf("task_ids after task-bound duplicate = %v", cards[0]["task_ids"])
	}

	// The record survived but the file was wiped: a re-upload heals it.
	if err := os.Remove(onDisk); err != nil {
		t.Fatal(err)
	}
	if code, body := rs.upload(t, nil, "launcher.apk", content); code != http.StatusOK {
		t.Fatalf("healing upload = %d %s", code, body)
	}
	if got, err := os.ReadFile(onDisk); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("sample not restored at %s: %v", onDisk, err)
	}

	// Different bytes are a different project.
	if code, body := rs.upload(t, nil, "launcher.apk", []byte("PK\x03\x04v2")); code != http.StatusCreated {
		t.Fatalf("new content = %d %s, want 201", code, body)
	}
	if cards := revlabListCards(t, rs, ""); len(cards) != 2 {
		t.Fatalf("targets = %d, want 2", len(cards))
	}
}

func TestRevlabDeleteTargetCascadesAndCleansUpload(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	ctx := context.Background()
	content := []byte("PK\x03\x04delete-me")
	code, body := rs.upload(t, nil, "victim.apk", content)
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	victim := revlabDecode(t, body)
	id := victim["id"].(string)
	onDisk := filepath.Join(rs.dataDir, "revlab", filepath.FromSlash(victim["rel_path"].(string)))
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/callgraph/"+id+"/upsert", revlabDemoGraph(), http.StatusOK)
	revlabExpectStatus(t, rs, http.MethodPatch, "/api/revlab/targets/"+id, map[string]any{"device_id": "emulator-5554"}, http.StatusOK)

	// A legacy duplicate row pointing at the same file keeps it alive.
	twin, _, _ := rs.s.revlab.store.GetTargetByID(ctx, id)
	twin.ID = "tgt-twin"
	twin.CreatedAt = twin.CreatedAt.Add(time.Second)
	if err := rs.s.revlab.store.UpsertTarget(ctx, twin); err != nil {
		t.Fatal(err)
	}

	raw := revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/"+id, nil, http.StatusOK)
	if out := revlabDecode(t, raw); out["ok"] != true || out["deleted"] != id || out["file_removed"] != false {
		t.Fatalf("delete = %s", raw)
	}
	if _, err := os.Stat(onDisk); err != nil {
		t.Fatalf("sample still referenced by tgt-twin was removed: %v", err)
	}
	if g, _ := rs.s.revlab.store.LoadCallGraph(ctx, id); g.NodeCount() != 0 {
		t.Fatalf("call graph survived: %d nodes", g.NodeCount())
	}
	if ents, _ := rs.s.revlab.store.ListEntities(ctx, id, ""); len(ents) != 0 {
		t.Fatalf("entities survived: %v", ents)
	}
	// The graph view keeps its existing "unknown target = empty graph" answer.
	if v := revlabCGGet(t, rs, "/api/revlab/callgraph/"+id); len(v.Nodes) != 0 || len(v.Flows) != 0 {
		t.Fatalf("graph view after delete = %d nodes, %d flows", len(v.Nodes), len(v.Flows))
	}
	revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/"+id, nil, http.StatusNotFound)

	// Last reference gone: the file and its <sha16>/ directory go too.
	raw = revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/tgt-twin", nil, http.StatusOK)
	if revlabDecode(t, raw)["file_removed"] != true {
		t.Fatalf("last delete = %s, want file_removed", raw)
	}
	if _, err := os.Stat(filepath.Dir(onDisk)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sample dir still present: %v", err)
	}

	// Task-bound samples live in the task workspace: never deleted from there.
	code, body = rs.upload(t, map[string]string{"task_id": "8"}, "bound.apk", []byte("PK\x03\x04bound"))
	if code != http.StatusCreated {
		t.Fatalf("bound upload = %d %s", code, body)
	}
	bound := revlabDecode(t, body)
	revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/"+bound["id"].(string), nil, http.StatusOK)
	if _, err := os.Stat(filepath.Join(rs.dataDir, "tasks", "8", filepath.FromSlash(bound["rel_path"].(string)))); err != nil {
		t.Fatalf("task workspace sample was deleted: %v", err)
	}

	revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/tgt-never-existed", nil, http.StatusNotFound)
	revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/..%2Fetc", nil, http.StatusBadRequest)
	revlabExpectStatus(t, rs, http.MethodDelete, "/api/revlab/targets/bad%20id", nil, http.StatusBadRequest)
}

func TestRevlabPatchTargetUpdatesNameAndBinding(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	code, body := rs.upload(t, nil, "app.apk", []byte("PK\x03\x04patch"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	id := revlabDecode(t, body)["id"].(string)
	path := "/api/revlab/targets/" + id

	raw := revlabExpectStatus(t, rs, http.MethodPatch, path, map[string]any{
		"label": "  小米启动器  ", "notes": "VIP 校验在 native", "device_id": "127.0.0.1:16384", "host_id": "mac-studio", "package_name": "com.xt.launcher",
	}, http.StatusOK)
	out := revlabDecode(t, raw)
	for k, want := range map[string]any{
		"id": id, "label": "小米启动器", "notes": "VIP 校验在 native", "device_id": "127.0.0.1:16384",
		"host_id": "mac-studio", "package_name": "com.xt.launcher", "node_count": float64(0),
	} {
		if out[k] != want {
			t.Errorf("patch response %s = %v, want %v", k, out[k], want)
		}
	}
	// Persisted, and visible in the list.
	cards := revlabListCards(t, rs, "")
	if cards[0]["label"] != "小米启动器" || cards[0]["device_id"] != "127.0.0.1:16384" {
		t.Fatalf("list after patch = %v", cards[0])
	}

	// Partial patch keeps the rest; "" clears one binding.
	raw = revlabExpectStatus(t, rs, http.MethodPatch, path, map[string]any{"device_id": ""}, http.StatusOK)
	out = revlabDecode(t, raw)
	if out["device_id"] != "" || out["host_id"] != "mac-studio" || out["label"] != "小米启动器" {
		t.Fatalf("partial patch = %v", out)
	}

	for name, req := range map[string]any{
		"empty patch":   map[string]any{},
		"unknown field": map[string]any{"lable": "typo"},
		"blank label":   map[string]any{"label": "   "},
		"bad device":    map[string]any{"device_id": "x;reboot"},
		"bad host":      map[string]any{"host_id": "../h"},
		"bad package":   map[string]any{"package_name": "com.x/../y"},
	} {
		if code, body := rs.do(t, http.MethodPatch, path, req); code != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", name, code, body)
		}
	}
	revlabExpectStatus(t, rs, http.MethodPatch, "/api/revlab/targets/tgt-missing", map[string]any{"label": "x"}, http.StatusNotFound)
}

func TestRevlabLaunchTaskCopiesSampleIntoWorkspace(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	fake := newRevlabFakeTasks(rs)
	content := []byte("PK\x03\x04launch-me")
	code, body := rs.upload(t, map[string]string{"label": "com.xt.launcher"}, "com.xt.launcher.apk", content)
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	tgt := revlabDecode(t, body)
	id := tgt["id"].(string)
	revlabExpectStatus(t, rs, http.MethodPatch, "/api/revlab/targets/"+id, map[string]any{"package_name": "com.xt.launcher"}, http.StatusOK)

	// The engine must never start before the APK is in the workspace.
	var sawFileAtStart atomic.Bool
	fake.mu.Lock()
	fake.onStart = func(taskID string) {
		p := filepath.Join(rs.dataDir, "tasks", taskID, "revlab", "com.xt.launcher.apk")
		if got, err := os.ReadFile(p); err == nil && bytes.Equal(got, content) {
			sawFileAtStart.Store(true)
		}
	}
	fake.mu.Unlock()

	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{
		"description": "分析 uploads/" + tgt["rel_path"].(string) + " 里的样本",
		"device_id":   "emulator-5554", "host_id": "e2e-host",
	}, http.StatusCreated)
	out := revlabDecode(t, raw)
	task, _ := out["task"].(map[string]any)
	taskID, _ := task["id"].(string)
	if taskID == "" || out["target_id"] != id || out["workspace_rel_path"] != "revlab/com.xt.launcher.apk" {
		t.Fatalf("launch response = %s", raw)
	}
	if !sawFileAtStart.Load() {
		t.Fatal("task was started before the sample was copied into its workspace")
	}
	ws := filepath.Join(rs.dataDir, "tasks", taskID, "revlab", "com.xt.launcher.apk")
	info, err := os.Stat(ws)
	if err != nil {
		t.Fatalf("workspace sample: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("workspace sample mode = %v, want 0644 (sandbox uid 10001 must read it)", info.Mode().Perm())
	}
	// A copy, not a link: patching it must not touch the project sample.
	if err := os.WriteFile(ws, []byte("patched"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(rs.dataDir, "revlab", filepath.FromSlash(tgt["rel_path"].(string)))); !bytes.Equal(got, content) {
		t.Fatal("patching the workspace copy changed the project's canonical sample")
	}

	specs, started := fake.snapshot()
	if len(specs) != 1 || !slices.Equal(started, []string{taskID}) {
		t.Fatalf("specs=%d started=%v", len(specs), started)
	}
	spec := specs[0]
	for _, want := range []string{
		"target_id: " + id, "/workspace/revlab/com.xt.launcher.apk", "任务内不可见", "包名: com.xt.launcher",
		"绑定设备: emulator-5554（host: e2e-host）", "revlab_callgraph_analyze_static", "revlab_callgraph_upsert",
		`Skill("revlab-hybrid-orchestrator")`, "ToolSearch",
	} {
		if !strings.Contains(spec.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, spec.Description)
		}
	}
	if !strings.HasSuffix(spec.Goal, "[targetless]") || goalGateCheck(spec.Goal) != nil || spec.Name != "RevLab · com.xt.launcher" {
		t.Fatalf("spec name=%q goal=%q", spec.Name, spec.Goal)
	}

	// project_task link + device binding recorded.
	links, _ := rs.s.revlab.store.ListEntities(context.Background(), id, revlabstore.ProjectTaskEntityKind)
	if len(links) != 1 || links[0].Name != taskID {
		t.Fatalf("project_task links = %+v", links)
	}
	card := revlabListCards(t, rs, "")[0]
	if card["device_id"] != "emulator-5554" || card["host_id"] != "e2e-host" || card["active_task_id"] != taskID || card["active_task_status"] != "running" {
		t.Fatalf("card after launch = %v", card)
	}

	// Caller goal with a URL is left alone; [targetless] is not duplicated.
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{"goal": "核对 https://api.example.com/v1 签名 [targetless]", "name": "复测"}, http.StatusCreated)
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{"goal": "抓包分析 https://api.example.com/login 的签名参数生成逻辑并复现"}, http.StatusCreated)
	specs, _ = fake.snapshot()
	if strings.Count(specs[1].Goal, "[targetless]") != 1 || specs[1].Name != "复测" || strings.Contains(specs[2].Goal, "[targetless]") {
		t.Fatalf("goals = %q / %q", specs[1].Goal, specs[2].Goal)
	}

	// Errors: unknown project, bad device, backend refusal, missing sample.
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/tgt-missing/launch-task", nil, http.StatusNotFound)
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{"device_id": "x;id"}, http.StatusBadRequest)
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", "not-an-object", http.StatusBadRequest)
	fake.mu.Lock()
	fake.createErr = revlabErrf(http.StatusServiceUnavailable, "sandbox runner unavailable")
	fake.mu.Unlock()
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", nil, http.StatusServiceUnavailable)
	fake.mu.Lock()
	fake.createErr = nil
	fake.mu.Unlock()
	if err := os.Remove(filepath.Join(rs.dataDir, "revlab", filepath.FromSlash(tgt["rel_path"].(string)))); err != nil {
		t.Fatal(err)
	}
	before, _ := fake.snapshot()
	revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", nil, http.StatusNotFound)
	if after, _ := fake.snapshot(); len(after) != len(before) {
		t.Fatal("a task was created although the sample file is missing")
	}
}

func TestRevlabTargetTasksListsLinkedTasks(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	code, body := rs.upload(t, map[string]string{"task_id": "1"}, "legacy.apk", []byte("PK\x03\x04tasks"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	id := revlabDecode(t, body)["id"].(string)

	// Without a task manager, linked ids are still reported (no status).
	raw := revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/targets/"+id+"/tasks", nil, http.StatusOK)
	if !strings.Contains(string(raw), `"id":"1"`) {
		t.Fatalf("no-manager tasks = %s", raw)
	}

	fake := newRevlabFakeTasks(rs)
	fake.put(TaskDTO{ID: "1", Name: "upload-bound", Status: "completed", CreatedUnix: 10})
	// Task #2 predates project links: found through its description.
	fake.put(TaskDTO{ID: "2", Name: "Task #2", Status: "paused", Paused: true, CreatedUnix: 20, GoalsTotal: 3, GoalsMet: 1,
		Description: "逆向 com.xt.launcher（target_id: " + id + "），样本在 uploads/…"})
	fake.put(TaskDTO{ID: "9", Name: "unrelated", Status: "running", CreatedUnix: 90, Description: "target_id: tgt-someone-else"})
	raw = revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{"name": "新一轮"}, http.StatusCreated)
	launched := revlabDecode(t, raw)["task"].(map[string]any)["id"].(string)
	// A linked task that was deleted afterwards disappears from the list.
	if err := rs.s.revlabLinkTask(context.Background(), id, 77, "test"); err != nil {
		t.Fatal(err)
	}

	raw = revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/targets/"+id+"/tasks", nil, http.StatusOK)
	var resp struct {
		TargetID string           `json:"target_id"`
		Tasks    []map[string]any `json:"tasks"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	var gotIDs []string
	for _, tk := range resp.Tasks {
		gotIDs = append(gotIDs, tk["id"].(string))
	}
	// Newest first: launched (CreatedUnix 101) > #2 (20) > #1 (10); #9 and #77 excluded.
	if resp.TargetID != id || !slices.Equal(gotIDs, []string{launched, "2", "1"}) {
		t.Fatalf("tasks = %v (%s)", gotIDs, raw)
	}
	task2 := resp.Tasks[1]
	for k, want := range map[string]any{"name": "Task #2", "status": "paused", "paused": true, "goals_total": float64(3), "goals_met": float64(1), "linked_via": "description"} {
		if task2[k] != want {
			t.Errorf("task #2 %s = %v, want %v", k, task2[k], want)
		}
	}
	for _, k := range []string{"created_at", "tokens", "findings"} {
		if _, ok := task2[k]; !ok {
			t.Errorf("task #2 lacks %q", k)
		}
	}
	if resp.Tasks[0]["linked_via"] != "project_task" || resp.Tasks[2]["linked_via"] != "target.task_id" {
		t.Fatalf("linked_via = %v / %v", resp.Tasks[0]["linked_via"], resp.Tasks[2]["linked_via"])
	}

	// Card: running launched task wins over the paused #2.
	card := revlabListCards(t, rs, "?task_id=1")[0]
	if ids, _ := card["task_ids"].([]any); len(ids) != 3 || card["active_task_id"] != launched || card["active_task_status"] != "running" {
		t.Fatalf("card = %v", card)
	}
	// Once nothing is live, the newest task is shown.
	fake.remove(launched)
	card = revlabListCards(t, rs, "?task_id=1")[0]
	if card["active_task_id"] != "2" || card["active_task_status"] != "paused" {
		t.Fatalf("card without launched task = %v", card)
	}

	revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/targets/tgt-missing/tasks", nil, http.StatusNotFound)
	revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/targets/bad%20id/tasks", nil, http.StatusBadRequest)
}

func TestRevlabTargetRefsInText(t *testing.T) {
	for text, want := range map[string][]string{
		"target_id: tgt-3f2a9c01d4e5-ab12cd34.":         {"tgt-3f2a9c01d4e5-ab12cd34"},
		`{"target_id":"tgt-x"}`:                         {"tgt-x"},
		"Target ID：tgt-y，再看 tgt-3f2a9c01d4e5-ab12cd34":  {"tgt-y", "tgt-3f2a9c01d4e5-ab12cd34"},
		"target_id=tgt-a target_id: tgt-a":              {"tgt-a"},
		"nothing here, tgt-short is not a generated id": nil,
	} {
		if got := revlabTargetRefsInText(text); !slices.Equal(got, want) {
			t.Errorf("refs(%q) = %q, want %q", text, got, want)
		}
	}
}

// TestRevlabLaunchTaskWithRealManager drives launch-task through the real
// task manager (Postgres) instead of the fake: the task row is created with
// the RevLab name/description/goal, the list/metrics path reports it, and the
// sample lands in <data>/tasks/<id>/revlab/. Only engine start is stubbed —
// it would begin LLM goal decomposition. Skips without a database.
func TestRevlabLaunchTaskWithRealManager(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	rs := newRevlabTestServer(t, "", "")
	rs.s.m = m
	rs.s.engine = NewEngine(m)
	var started atomic.Value
	rs.s.revlab.tasks = revlabTaskBackend{start: func(id, _ string) { started.Store(id) }}

	code, body := rs.upload(t, map[string]string{"label": "com.xt.launcher"}, "launcher.apk", []byte("PK\x03\x04real-manager"))
	if code != http.StatusCreated {
		t.Fatalf("upload = %d %s", code, body)
	}
	id := revlabDecode(t, body)["id"].(string)
	raw := revlabExpectStatus(t, rs, http.MethodPost, "/api/revlab/targets/"+id+"/launch-task", map[string]any{"name": "RevLab real"}, http.StatusCreated)
	var out struct {
		Task             TaskDTO `json:"task"`
		WorkspaceRelPath string  `json:"workspace_rel_path"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(out.Task.ID, DeleteTaskOptions{}) }()
	if out.Task.ID == "" || out.Task.Name != "RevLab real" || !strings.Contains(out.Task.Description, "target_id: "+id) ||
		!strings.Contains(out.Task.Goal, "[targetless]") || started.Load() != out.Task.ID {
		t.Fatalf("launched task = %+v (started %v)", out.Task, started.Load())
	}
	if _, err := os.Stat(filepath.Join(rs.dataDir, "tasks", out.Task.ID, filepath.FromSlash(out.WorkspaceRelPath))); err != nil {
		t.Fatalf("workspace sample: %v", err)
	}
	raw = revlabExpectStatus(t, rs, http.MethodGet, "/api/revlab/targets/"+id+"/tasks", nil, http.StatusOK)
	if !strings.Contains(string(raw), `"id":"`+out.Task.ID+`"`) || !strings.Contains(string(raw), `"name":"RevLab real"`) {
		t.Fatalf("tasks of project = %s", raw)
	}
}
