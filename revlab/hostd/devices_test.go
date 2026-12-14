package hostd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// fakeTools records every argv hostd executes and answers from a script, so
// the tests assert the exact command line without real adb / emulator CLIs.
type fakeTools struct {
	mu    sync.Mutex
	calls [][]string
	reply func(argv []string) (ToolExecResult, error)
}

func (f *fakeTools) run(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
	argv := append([]string{req.Binary}, req.Args...)
	f.mu.Lock()
	f.calls = append(f.calls, argv)
	reply := f.reply
	f.mu.Unlock()
	if reply == nil {
		return ToolExecResult{}, nil
	}
	return reply(argv)
}

func (f *fakeTools) reset() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

func (f *fakeTools) find(pred func(argv []string) bool) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if pred(c) {
			return c
		}
	}
	return nil
}

func (f *fakeTools) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

const (
	fakeADB      = "/fake/platform-tools/adb"
	fakeMuMuCLI  = "/Applications/MuMuPlayer Pro.app/Contents/MacOS/mumu-cli"
	fakeEmulator = "/fake/sdk/emulator/emulator"
	fakeAAPT2    = "/fake/build-tools/aapt2"
	mumuInfoJSON = `{"errcode":0,"message":"","return":{"count":2,"results":[` +
		`{"index":0,"name":"MuMu-0","state":"stopped","adb_port":0},` +
		`{"index":2,"name":"我的安卓(2)","state":"running","adb_port":26688}]}}`
)

// defaultFakeReply emulates a macOS host with MuMuPlayer Pro, one booted AVD
// and a USB phone.
func defaultFakeReply(argv []string) (ToolExecResult, error) {
	joined := strings.Join(argv[1:], " ")
	switch {
	case argv[0] == fakeMuMuCLI && joined == "info all":
		return ToolExecResult{Stdout: mumuInfoJSON}, nil
	case argv[0] == fakeMuMuCLI:
		return ToolExecResult{Stdout: `{"errcode":0,"message":""}`}, nil
	case argv[0] == fakeADB && joined == "-s emulator-5554 emu avd name":
		return ToolExecResult{Stdout: "Pixel_7_API_35\r\nOK\r\n"}, nil
	case argv[0] == fakeADB && strings.HasPrefix(joined, "connect "):
		return ToolExecResult{Stdout: "connected to " + argv[2] + "\n"}, nil
	case argv[0] == fakeADB && strings.Contains(joined, " install -r "):
		return ToolExecResult{Stdout: "Performing Streamed Install\nSuccess\n"}, nil
	case argv[0] == fakeAAPT2:
		return ToolExecResult{Stdout: "package: name='com.demo.vip' versionCode='7'\n"}, nil
	}
	return ToolExecResult{}, nil
}

func newDeviceTestServer(t *testing.T, token string, tools *fakeTools) *Server {
	t.Helper()
	if tools.reply == nil {
		tools.reply = defaultFakeReply
	}
	devices := []revlab.DeviceSummary{
		{ID: "127.0.0.1:26688", Name: "MuMu", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "127.0.0.1:26688"},
		{ID: "emulator-5554", Name: "sdk_gphone64_arm64 (emulator-5554)", Kind: revlab.EmuAVD, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "emulator-5554"},
		{ID: "R58M12345", Name: "SM-G991B (R58M12345)", Kind: revlab.EmuUSBAndroid, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "R58M12345"},
	}
	srv, err := NewServer(Config{
		HostID:        "mac-studio",
		HostName:      "Mac Studio",
		ListenAddr:    "127.0.0.1:9100",
		Token:         token,
		WorkspaceRoot: t.TempDir(),
		Prober: func(_ context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host: revlab.HostNode{
					ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
					Online: true, Tools: []string{"adb", "mumu", "avd", "aapt2"}, Devices: devices,
				},
				ToolPaths: map[string]string{
					"adb":          fakeADB,
					"mumu":         fakeMuMuCLI,
					"avd_emulator": fakeEmulator,
					"aapt2":        fakeAAPT2,
					// Only a docker path would enable redroid; darwin has no redroid provider anyway.
				},
				AVDNames: []string{"Pixel_7_API_35", "Tablet_API_34"},
				Devices:  devices,
			}
		},
		CommandRunner: tools.run,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func doJSON(t *testing.T, srv *Server, method, path, token string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var rdr *bytes.Reader
	switch b := body.(type) {
	case nil:
		rdr = bytes.NewReader(nil)
	case string:
		rdr = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rdr)
	// Token-less hostd rejects non-loopback Host headers (DNS-rebinding guard).
	req.Host = "127.0.0.1:9100"
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestMuMuADBTransportAliases(t *testing.T) {
	const addr = "127.0.0.1:26624"
	const boot = "a2345678-1234-4abc-8123-123456789abc"
	for _, tc := range []struct {
		name, aliasBoot string
		want            int
	}{
		{"same VM", boot, 1},
		{"independent AVD", "b2345678-1234-4abc-8123-123456789abc", 2},
		{"unreadable", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := &fakeTools{reply: func(argv []string) (ToolExecResult, error) {
				switch strings.Join(argv[1:], " ") {
				case "devices -l":
					return ToolExecResult{Stdout: "List of devices attached\nemulator-5554 device model:23116PN5BC\n" + addr + " device model:23116PN5BC\n"}, nil
				case "-s " + addr + " shell cat /proc/sys/kernel/random/boot_id":
					return ToolExecResult{Stdout: boot + "\r\n"}, nil
				case "-s emulator-5554 shell cat /proc/sys/kernel/random/boot_id":
					return ToolExecResult{Stdout: tc.aliasBoot}, nil
				case "info all":
					return ToolExecResult{Stdout: `{"errcode":0,"return":{"results":[{"index":0,"name":"MuMu-0","state":"running","adb_port":26624}]}}`}, nil
				}
				return defaultFakeReply(argv)
			}}
			srv := newDeviceTestServer(t, "", tools)
			started := make(chan struct{}, 2)
			both := make(chan struct{})
			var once sync.Once
			run := func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
				if len(req.Args) == 5 && req.Args[3] == "cat" {
					if req.Timeout <= 0 || req.Timeout > 1500*time.Millisecond {
						t.Errorf("boot probe timeout: %s", req.Timeout)
					}
					started <- struct{}{}
					if len(started) == 2 {
						once.Do(func() { close(both) })
					}
					select {
					case <-both:
					case <-ctx.Done():
						t.Error("boot probes did not overlap")
						return ToolExecResult{}, ctx.Err()
					}
				}
				return tools.run(ctx, req)
			}
			devices := probeADBDevices(t.Context(), fakeADB, true, false, false, run)
			if len(started) != 2 || len(devices) != tc.want || devices[tc.want-1].ID != addr || devices[tc.want-1].Kind != revlab.EmuMuMu {
				t.Fatalf("unexpected devices: %+v, calls: %v", devices, tools.calls)
			}
			srv.probe.Devices, srv.probe.Host.Devices = devices, devices
			srv.probe.AVDNames = nil // exercise the unmanaged fallback row
			rec, _ := doJSON(t, srv, http.MethodGet, "/v1/emulators", "", nil)
			var list EmulatorListResponse
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list.Emulators) != tc.want {
				t.Fatalf("emulator inventory: %s", rec.Body.String())
			}
			for _, e := range list.Emulators {
				if e.DeviceID == addr && e.Kind == revlab.EmuMuMu && e.Controllable {
					continue
				}
				if tc.want == 2 && e.DeviceID == "emulator-5554" && e.Kind == revlab.EmuAVD {
					continue
				}
				t.Fatalf("unexpected emulator: %+v", e)
			}
		})
	}
}

func TestNonDeviceADBStatesAreOffline(t *testing.T) {
	devices := parseADBDevices("a offline\nb unauthorized\nc authorizing\nd device\n", false, false, false)
	if len(devices) != 4 || devices[0].Online || devices[1].Online || devices[2].Online || !devices[3].Online {
		t.Fatalf("wrong adb states: %+v", devices)
	}
}

func TestStopAndDisconnectRefreshDeviceCaches(t *testing.T) {
	const addr = "127.0.0.1:26688"
	for _, tc := range []struct{ path, body string }{
		{"/v1/emulators/action", `{"kind":"mumu","name":"2","action":"stop"}`},
		{"/v1/devices/disconnect", `{"address":"127.0.0.1:26688"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			tools := &fakeTools{}
			srv := newDeviceTestServer(t, "tok", tools)
			base := srv.cfg.Prober
			srv.cfg.Prober = func(ctx context.Context, cfg Config) ProbeResult {
				snap := base(ctx, cfg)
				snap.Devices = probeADBDevices(ctx, fakeADB, true, false, false, cfg.CommandRunner)
				snap.Host.Devices = snap.Devices
				return snap
			}
			rec, out := doJSON(t, srv, http.MethodPost, tc.path, "tok", tc.body)
			if rec.Code != http.StatusOK || out["ok"] != true {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var want []string
			if tc.path == "/v1/emulators/action" {
				want = append(want, fakeMuMuCLI+" info all", fakeMuMuCLI+" close 2")
			} else if devices, ok := out["devices"].([]any); !ok || len(devices) != 0 || out["address"] != addr {
				t.Fatalf("disconnect response: %s", rec.Body.String())
			}
			want = append(want, fakeADB+" disconnect "+addr, fakeADB+" devices -l")
			if len(tools.calls) != len(want) {
				t.Fatalf("calls=%q want=%q", tools.calls, want)
			}
			for i, cmd := range want {
				if strings.Join(tools.calls[i], " ") != cmd {
					t.Errorf("call %d=%q want=%q", i, tools.calls[i], cmd)
				}
			}
			snap := srv.Snapshot()
			if len(snap.Devices) != 0 || len(snap.Host.Devices) != 0 {
				t.Fatalf("stale devices: %+v / %+v", snap.Devices, snap.Host.Devices)
			}
		})
	}
}

func TestDeviceDisconnectRejectsInvalidAddress(t *testing.T) {
	tools := &fakeTools{}
	srv := newDeviceTestServer(t, "tok", tools)
	for _, addr := range []string{"", "emulator-5554", "-a:5555", "localhost:65536", "127.0.0.1:5555 -s x", "$(id):5555"} {
		rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/disconnect", "tok", map[string]string{"address": addr})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("disconnect %q: %d", addr, rec.Code)
		}
	}
	if tools.count() != 0 {
		t.Fatalf("invalid input reached adb: %q", tools.calls)
	}
}

func TestEmulatorsListMergesVendorAVDAndADB(t *testing.T) {
	tools := &fakeTools{}
	srv := newDeviceTestServer(t, "tok", tools)

	if rec, _ := doJSON(t, srv, http.MethodGet, "/v1/emulators", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/emulators without token = %d, want 401", rec.Code)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/emulators", nil)
	req.Header.Set("Authorization", "Bearer tok")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/emulators = %d (%s)", rec.Code, rec.Body.String())
	}
	var resp EmulatorListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.HostID != "mac-studio" || resp.HostOS != revlab.HostDarwin || resp.Count != len(resp.Emulators) || len(resp.Warnings) != 0 {
		t.Fatalf("unexpected envelope: %+v", resp)
	}
	byID := map[string]EmulatorInfo{}
	for _, e := range resp.Emulators {
		if e.HostID != "mac-studio" {
			t.Errorf("%s: host_id=%q", e.ID, e.HostID)
		}
		byID[e.ID] = e
	}
	want := map[string]struct {
		name, state, device string
		kind                revlab.EmulatorKind
		controllable        bool
	}{
		"mumu:0":            {"0", "stopped", "", revlab.EmuMuMu, true},
		"127.0.0.1:26688":   {"2", "running", "127.0.0.1:26688", revlab.EmuMuMu, true},
		"emulator-5554":     {"Pixel_7_API_35", "running", "emulator-5554", revlab.EmuAVD, true},
		"avd:Tablet_API_34": {"Tablet_API_34", "stopped", "", revlab.EmuAVD, true},
		"R58M12345":         {"R58M12345", "running", "R58M12345", revlab.EmuUSBAndroid, false},
	}
	if len(byID) != len(want) {
		t.Fatalf("got %d entries %v, want %d (duplicates mean the adb merge failed)", len(byID), keys(byID), len(want))
	}
	for id, w := range want {
		e, ok := byID[id]
		if !ok {
			t.Errorf("missing %s in %v", id, keys(byID))
			continue
		}
		if e.Name != w.name || e.State != w.state || e.DeviceID != w.device || e.Kind != w.kind || e.Controllable != w.controllable {
			t.Errorf("%s = %+v, want %+v", id, e, w)
		}
	}
	if byID["127.0.0.1:26688"].DisplayName != "我的安卓(2)" || byID["127.0.0.1:26688"].ABI != "arm64-v8a" {
		t.Errorf("MuMu display/abi not carried over: %+v", byID["127.0.0.1:26688"])
	}
	if resp.Emulators[len(resp.Emulators)-1].State != "stopped" {
		t.Errorf("running instances must sort before stopped ones: %+v", resp.Emulators)
	}
}

func TestEmulatorListSurvivesBrokenVendorCLI(t *testing.T) {
	tools := &fakeTools{reply: func(argv []string) (ToolExecResult, error) {
		if argv[0] == fakeMuMuCLI {
			return ToolExecResult{ExitCode: 1, Stderr: "MuMuPlayer Pro is not running"}, nil
		}
		return defaultFakeReply(argv)
	}}
	srv := newDeviceTestServer(t, "", tools)
	rec, out := doJSON(t, srv, http.MethodGet, "/v1/emulators", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	warnings, _ := out["warnings"].([]any)
	if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "MuMuPlayer Pro is not running") {
		t.Fatalf("want one mumu warning, got %v", out["warnings"])
	}
	// AVDs and adb devices are still listed; the running MuMu shows up as a plain adb device.
	if n, _ := out["count"].(float64); n != 4 {
		t.Fatalf("count = %v, want 4 (2 AVDs + mumu adb device + USB phone)", out["count"])
	}
}

func TestEmulatorActionUsesValidatedArgv(t *testing.T) {
	tools := &fakeTools{}
	srv := newDeviceTestServer(t, "tok", tools)

	if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "", map[string]any{"kind": "mumu", "name": "2", "action": "start"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated action = %d, want 401", rec.Code)
	}

	ok := []struct {
		body  map[string]any
		argv  []string
		state string
	}{
		{map[string]any{"kind": "mumu", "name": "2", "action": "start"}, []string{fakeMuMuCLI, "open", "2"}, "starting"},
		{map[string]any{"kind": "MuMu", "name": " 2 ", "action": "STOP"}, []string{fakeMuMuCLI, "close", "2"}, "stopping"},
		{map[string]any{"kind": "avd", "name": "Tablet_API_34", "action": "start", "headless": true},
			[]string{fakeEmulator, "-avd", "Tablet_API_34", "-no-snapshot-save", "-no-boot-anim", "-no-window"}, "starting"},
		// Stop by AVD name resolves the running serial through `adb emu avd name`.
		{map[string]any{"kind": "avd", "name": "Pixel_7_API_35", "action": "stop"}, []string{fakeADB, "-s", "emulator-5554", "emu", "kill"}, "stopping"},
		{map[string]any{"kind": "avd", "name": "emulator-5554", "action": "stop"}, []string{fakeADB, "-s", "emulator-5554", "emu", "kill"}, "stopping"},
	}
	for _, tc := range ok {
		tools.reset()
		rec, out := doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "tok", tc.body)
		if rec.Code != http.StatusOK || out["ok"] != true || out["state"] != tc.state {
			t.Errorf("%v: status=%d body=%s", tc.body, rec.Code, rec.Body.String())
			continue
		}
		if got := tools.find(func(a []string) bool { return strings.Join(a, "\x00") == strings.Join(tc.argv, "\x00") }); got == nil {
			t.Errorf("%v: argv %q never executed; calls=%q", tc.body, tc.argv, tools.calls)
		}
	}

	bad := []struct {
		body   map[string]any
		status int
		errHas string
	}{
		{map[string]any{"kind": "mumu", "name": "0; rm -rf ~", "action": "start"}, http.StatusBadRequest, "instance index"},
		{map[string]any{"kind": "mumu", "name": "--help", "action": "start"}, http.StatusBadRequest, "instance index"},
		{map[string]any{"kind": "mumu", "name": "$(id)", "action": "stop"}, http.StatusBadRequest, "instance index"},
		{map[string]any{"kind": "avd", "name": "Pixel -writable-system", "action": "start"}, http.StatusNotFound, "not found"},
		{map[string]any{"kind": "avd", "name": "Tablet_API_34", "action": "stop"}, http.StatusConflict, "not running"},
		{map[string]any{"kind": "avd", "name": "emulator-5555", "action": "stop"}, http.StatusBadRequest, "even number"},
		{map[string]any{"kind": "ldplayer", "name": "0", "action": "start"}, http.StatusBadRequest, "not supported on darwin"},
		{map[string]any{"kind": "redroid", "name": "0", "action": "start"}, http.StatusBadRequest, "not supported on darwin"},
		{map[string]any{"kind": "bluestacks", "name": "0", "action": "start"}, http.StatusBadRequest, "unsupported emulator kind"},
		{map[string]any{"kind": "mumu", "name": "0", "action": "reboot"}, http.StatusBadRequest, "unsupported emulator action"},
		{map[string]any{"kind": "mumu", "name": "", "action": "start"}, http.StatusBadRequest, "name is required"},
	}
	for _, tc := range bad {
		tools.reset()
		rec, out := doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "tok", tc.body)
		errMsg, _ := out["error"].(string)
		if rec.Code != tc.status || out["ok"] == true || !strings.Contains(errMsg, tc.errHas) {
			t.Errorf("%v: status=%d body=%s, want %d containing %q", tc.body, rec.Code, rec.Body.String(), tc.status, tc.errHas)
		}
		// Rejected requests must never reach a vendor CLI (adb lookups for AVD stop are fine).
		if got := tools.find(func(a []string) bool { return a[0] != fakeADB }); got != nil {
			t.Errorf("%v: rejected request still executed %q", tc.body, got)
		}
	}
}

func TestEmulatorActionReportsVendorAndTimeoutFailures(t *testing.T) {
	tools := &fakeTools{reply: func(argv []string) (ToolExecResult, error) {
		if argv[0] == fakeMuMuCLI && len(argv) > 1 && argv[1] == "open" {
			return ToolExecResult{Stdout: `{"errcode":-2,"message":"vm index not exist"}`}, nil
		}
		if argv[0] == fakeMuMuCLI && len(argv) > 1 && argv[1] == "close" {
			return ToolExecResult{ExitCode: -1, TimedOut: true}, context.DeadlineExceeded
		}
		return defaultFakeReply(argv)
	}}
	srv := newDeviceTestServer(t, "", tools)
	rec, out := doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "", map[string]any{"kind": "mumu", "name": "9", "action": "start"})
	if rec.Code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "vm index not exist") {
		t.Fatalf("vendor errcode: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "", map[string]any{"kind": "mumu", "name": "9", "action": "stop"})
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("timeout: status=%d body=%s, want 504", rec.Code, rec.Body.String())
	}
}

func TestEmulatorActionRejectsConcurrentSameInstance(t *testing.T) {
	srv := newDeviceTestServer(t, "", &fakeTools{})
	if !srv.beginEmulatorAction("mumu/2") {
		t.Fatal("first begin must succeed")
	}
	rec, out := doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "", map[string]any{"kind": "mumu", "name": "2", "action": "stop"})
	if rec.Code != http.StatusConflict || !strings.Contains(out["error"].(string), "still in progress") {
		t.Fatalf("concurrent action: status=%d body=%s", rec.Code, rec.Body.String())
	}
	srv.endEmulatorAction("mumu/2")
	if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/emulators/action", "", map[string]any{"kind": "mumu", "name": "2", "action": "stop"}); rec.Code != http.StatusOK {
		t.Fatalf("after release: status=%d", rec.Code)
	}
}

func TestValidateADBConnectAddress(t *testing.T) {
	good := map[string]string{
		"192.168.1.20:5555":  "192.168.1.20:5555",
		" 127.0.0.1:26688 ":  "127.0.0.1:26688",
		"[fd00::5]:5555":     "[fd00::5]:5555",
		"pixel-lab.lan:5555": "pixel-lab.lan:5555",
		"10.0.2.2:5037":      "10.0.2.2:5037",
	}
	for in, want := range good {
		got, err := validateADBConnectAddress(in)
		if err != nil || got != want {
			t.Errorf("validateADBConnectAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "1.2.3.4", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:65536", "1.2.3.4:+555", "1.2.3.4:0x15b3",
		"-s:5555", "--help", "1.2.3.4:5555;id", "$(id):5555", "`id`:5555", "a b:5555", "1.2.3.4:55\n55", "1.2.3.4:5555\x00",
		"1.2.3.4:5555 -s other", "host_name:5555", "user@1.2.3.4:5555", "phone.lan.:5555",
		"169.254.169.254:80", "169.254.10.1:5555", "[fd00:ec2::254]:80", "[fe80::1]:5555", "[fe80::1%en0]:5555",
		"0.0.0.0:5555", "[::]:5555", "255.255.255.255:5555", "224.0.0.1:5555",
		"metadata.google.internal:80", "METADATA:80", "测试.lan:5555",
	} {
		if got, err := validateADBConnectAddress(in); err == nil {
			t.Errorf("validateADBConnectAddress(%q) = %q, want rejection", in, got)
		}
	}
}

func TestDeviceConnect(t *testing.T) {
	tools := &fakeTools{}
	srv := newDeviceTestServer(t, "tok", tools)

	rec, out := doJSON(t, srv, http.MethodPost, "/v1/devices/connect", "tok", map[string]any{"address": "192.168.1.20:5555"})
	if rec.Code != http.StatusOK || out["ok"] != true || out["connected"] != true || out["address"] != "192.168.1.20:5555" {
		t.Fatalf("connect: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if devs, _ := out["devices"].([]any); len(devs) != 3 {
		t.Fatalf("connect must return the refreshed device list, got %v", out["devices"])
	}
	if tools.find(func(a []string) bool { return strings.Join(a, " ") == fakeADB+" connect 192.168.1.20:5555" }) == nil {
		t.Fatalf("adb connect argv not executed: %q", tools.calls)
	}

	// Already-connected MuMu port reports the matching device.
	_, out = doJSON(t, srv, http.MethodPost, "/v1/devices/connect", "tok", map[string]any{"address": "127.0.0.1:26688"})
	if dev, _ := out["device"].(map[string]any); dev == nil || dev["id"] != "127.0.0.1:26688" {
		t.Fatalf("expected matching device in response, got %v", out["device"])
	}

	// Older adb exits 0 on failure; the text decides.
	tools.reply = func(argv []string) (ToolExecResult, error) {
		if len(argv) > 1 && argv[1] == "connect" {
			return ToolExecResult{Stdout: "failed to connect to '10.9.9.9:5555': Connection refused\n"}, nil
		}
		return defaultFakeReply(argv)
	}
	rec, out = doJSON(t, srv, http.MethodPost, "/v1/devices/connect", "tok", map[string]any{"address": "10.9.9.9:5555"})
	if rec.Code != http.StatusBadGateway || out["ok"] == true || !strings.Contains(out["error"].(string), "Connection refused") {
		t.Fatalf("refused connect: status=%d body=%s", rec.Code, rec.Body.String())
	}

	tools.reset()
	for _, addr := range []string{"1.2.3.4:5555 -s x", "169.254.169.254:80", "$(reboot):5555"} {
		if rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/connect", "tok", map[string]any{"address": addr}); rec.Code != http.StatusBadRequest {
			t.Errorf("connect %q = %d, want 400", addr, rec.Code)
		}
	}
	if tools.count() != 0 {
		t.Fatalf("rejected addresses reached adb: %q", tools.calls)
	}
}

func uploadToWorkspace(t *testing.T, srv *Server, token, taskID, relPath string, data []byte, sha string) *httptest.ResponseRecorder {
	t.Helper()
	q := "task_id=" + taskID + "&rel_path=" + relPath
	if sha != "" {
		q += "&sha256=" + sha
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/workspace/upload?"+q, bytes.NewReader(data))
	req.Host = "127.0.0.1:9100"
	req.Header.Set("Content-Type", "application/octet-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestWorkspaceUploadAndInstall(t *testing.T) {
	tools := &fakeTools{}
	srv := newDeviceTestServer(t, "tok", tools)
	apk := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("apk-body"), 1024)...)
	sum := sha256.Sum256(apk)
	shaHex := hex.EncodeToString(sum[:])
	root := srv.Config().WorkspaceRoot

	if rec := uploadToWorkspace(t, srv, "", "7", "revlab/demo.apk", apk, shaHex); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated upload = %d, want 401", rec.Code)
	}
	// Wrong hash: rejected and no partial file or temp file left behind.
	if rec := uploadToWorkspace(t, srv, "tok", "7", "revlab/demo.apk", apk, strings.Repeat("0", 64)); rec.Code != http.StatusBadRequest {
		t.Fatalf("sha mismatch upload = %d, want 400", rec.Code)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "7", "revlab")); len(entries) != 0 {
		t.Fatalf("failed upload left files behind: %v", entries)
	}
	for _, bad := range []string{"../../etc/x.apk", "/etc/x.apk", "revlab/..%2F..%2Fx.apk"} {
		if rec := uploadToWorkspace(t, srv, "tok", "7", bad, apk, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("traversal upload %q = %d, want 400", bad, rec.Code)
		}
	}
	if rec := uploadToWorkspace(t, srv, "tok", "../7", "x.apk", apk, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad task id upload = %d, want 400", rec.Code)
	}
	big := httptest.NewRequest(http.MethodPost, "/v1/workspace/upload?task_id=7&rel_path=big.apk", bytes.NewReader(apk))
	big.Header.Set("Authorization", "Bearer tok")
	big.ContentLength = maxWorkspaceUploadBytes + 1
	bigRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bigRec, big)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized upload = %d, want 413", bigRec.Code)
	}

	rec := uploadToWorkspace(t, srv, "tok", "7", "revlab/demo.apk", apk, shaHex)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), shaHex) {
		t.Fatalf("upload = %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), root) {
		t.Errorf("upload response leaks the absolute workspace path: %s", rec.Body.String())
	}
	stored := filepath.Join(root, "7", "revlab", "demo.apk")
	if got, err := os.ReadFile(stored); err != nil || !bytes.Equal(got, apk) {
		t.Fatalf("stored file mismatch: err=%v", err)
	}

	tools.reset()
	rec, out := doJSON(t, srv, http.MethodPost, "/v1/devices/emulator-5554/install", "tok", map[string]any{"task_id": "7", "rel_path": "revlab/demo.apk"})
	if rec.Code != http.StatusOK || out["installed"] != true || out["package"] != "com.demo.vip" || out["message"] != "Success" {
		t.Fatalf("install: status=%d body=%s", rec.Code, rec.Body.String())
	}
	want := strings.Join([]string{fakeADB, "-s", "emulator-5554", "install", "-r", stored}, "\x00")
	if tools.find(func(a []string) bool { return strings.Join(a, "\x00") == want }) == nil {
		t.Fatalf("adb install argv not executed; calls=%q", tools.calls)
	}

	// Device-side rejection is a 422 with the PackageManager reason surfaced.
	tools.reply = func(argv []string) (ToolExecResult, error) {
		if len(argv) > 3 && argv[3] == "install" {
			return ToolExecResult{ExitCode: 1, Stdout: "Performing Streamed Install\n", Stderr: "adb: failed to install demo.apk: Failure [INSTALL_FAILED_NO_MATCHING_ABIS: Failed to extract native libraries, res=-113]\n"}, nil
		}
		return defaultFakeReply(argv)
	}
	rec, out = doJSON(t, srv, http.MethodPost, "/v1/devices/emulator-5554/install", "tok", map[string]any{"task_id": "7", "rel_path": "revlab/demo.apk"})
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(out["error"].(string), "INSTALL_FAILED_NO_MATCHING_ABIS") || out["installed"] == true {
		t.Fatalf("failed install: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Input validation never reaches adb.
	_ = os.WriteFile(filepath.Join(root, "7", "notes.txt"), []byte("hi"), 0o600)
	_ = os.WriteFile(filepath.Join(root, "7", "fake.apk"), []byte("not a zip"), 0o600)
	tools.reset()
	for _, tc := range []struct {
		path   string
		body   map[string]any
		status int
	}{
		{"/v1/devices/emulator-5554/install", map[string]any{"task_id": "7", "rel_path": "missing.apk"}, http.StatusNotFound},
		{"/v1/devices/emulator-5554/install", map[string]any{"task_id": "7", "rel_path": "notes.txt"}, http.StatusBadRequest},
		{"/v1/devices/emulator-5554/install", map[string]any{"task_id": "7", "rel_path": "fake.apk"}, http.StatusBadRequest},
		{"/v1/devices/emulator-5554/install", map[string]any{"task_id": "7", "rel_path": "../../../etc/passwd"}, http.StatusBadRequest},
		{"/v1/devices/emulator-5554/install", map[string]any{"task_id": "..", "rel_path": "demo.apk"}, http.StatusBadRequest},
		{"/v1/devices/-s/install", map[string]any{"task_id": "7", "rel_path": "revlab/demo.apk"}, http.StatusBadRequest},
		{"/v1/devices/a;reboot/install", map[string]any{"task_id": "7", "rel_path": "revlab/demo.apk"}, http.StatusBadRequest},
	} {
		if rec, _ := doJSON(t, srv, http.MethodPost, tc.path, "tok", tc.body); rec.Code != tc.status {
			t.Errorf("%s %v = %d (%s), want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.status)
		}
	}
	if got := tools.find(func(a []string) bool { return a[0] == fakeADB }); got != nil {
		t.Fatalf("invalid install request reached adb: %q", got)
	}
}

func TestParseHelpers(t *testing.T) {
	if got := parseAVDNameOutput("Pixel_7_API_35\r\nOK\r\n"); got != "Pixel_7_API_35" {
		t.Errorf("avd name = %q", got)
	}
	if got := parseAVDNameOutput("KO: unknown command\r\n"); got != "" {
		t.Errorf("KO must map to empty, got %q", got)
	}
	for out, want := range map[string]bool{
		"connected to 1.2.3.4:5555":                        true,
		"already connected to 1.2.3.4:5555":                true,
		"failed to connect to 1.2.3.4:5555":                false,
		"cannot connect to 1.2.3.4:5555: No route to host": false,
		"": false,
	} {
		if got, _ := parseADBConnectOutput(0, out); got != want {
			t.Errorf("parseADBConnectOutput(%q) = %v, want %v", out, got, want)
		}
	}
	if idx := mumuIndices(revlab.HostWindows, []byte(`{"1":{"index":"1","name":"b"},"0":{"name":"a"},"errcode":0}`)); strings.Join(idx, ",") != "0,1" {
		t.Errorf("windows mumu indices = %v", idx)
	}
	if idx := mumuIndices(revlab.HostWindows, []byte(`{"index":"3","name":"solo"}`)); strings.Join(idx, ",") != "3" {
		t.Errorf("windows single mumu = %v", idx)
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
