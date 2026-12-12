package hostd

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthHidesProbeDetailsWithoutToken(t *testing.T) {
	srv := newTestHostdServer(t, "health-secret")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unauthenticated /health = %d, want 200", rec.Code)
	}
	var minimal map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &minimal); err != nil {
		t.Fatalf("decode /health: %v", err)
	}
	for _, leaked := range []string{"host", "probe", "workspace_root", "tool_count", "device_count"} {
		if _, ok := minimal[leaked]; ok {
			t.Errorf("unauthenticated /health leaks %q: %s", leaked, rec.Body.String())
		}
	}
	if strings.Contains(rec.Body.String(), "tool_paths") || strings.Contains(rec.Body.String(), srv.Config().WorkspaceRoot) {
		t.Fatalf("unauthenticated /health leaks paths: %s", rec.Body.String())
	}
	if ok, _ := minimal["ok"].(bool); !ok || minimal["version"] != Version {
		t.Fatalf("minimal /health = %s, want ok=true and version", rec.Body.String())
	}
	if _, ok := minimal["uptime_sec"]; !ok {
		t.Fatalf("minimal /health missing uptime_sec: %s", rec.Body.String())
	}

	// A wrong token is treated like no token.
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), `"probe"`) {
		t.Fatalf("/health with wrong token leaks probe: %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Authorization", "Bearer health-secret")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var full HostStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &full); err != nil {
		t.Fatalf("decode authorized /health: %v", err)
	}
	if full.Host.ID != "test-mac-host" || full.WorkspaceRoot == "" || full.Probe.ToolPaths == nil {
		t.Fatalf("authorized /health lacks details: %s", rec.Body.String())
	}
}

func TestBrowserGuardRefusesOriginAndRebinding(t *testing.T) {
	open := newTestHostdServer(t, "") // token-less: the dangerous default for CLI users

	cases := []struct {
		name   string
		host   string
		origin string
		want   int
	}{
		{"loopback IP", "127.0.0.1:9100", "", http.StatusOK},
		{"localhost", "localhost:9100", "", http.StatusOK},
		{"docker host alias", "host.docker.internal:9100", "", http.StatusOK},
		{"rebinding hostname", "attacker.example:9100", "", http.StatusForbidden},
		{"cross-site page", "127.0.0.1:9100", "https://attacker.example", http.StatusForbidden},
		{"null origin (sandboxed iframe)", "127.0.0.1:9100", "null", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/probe", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			open.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("GET /v1/probe Host=%s Origin=%q = %d, want %d (%s)", tc.host, tc.origin, rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	// text/plain POST to /mcp is the classic CSRF vector: a browser always sends Origin with it.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Host = "127.0.0.1:9100"
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://attacker.example")
	rec := httptest.NewRecorder()
	open.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /mcp = %d, want 403", rec.Code)
	}

	// With a token the Host check is skipped (the browser cannot authenticate),
	// and an explicitly allowed origin passes.
	tokened := newTestHostdServer(t, "tok")
	tokened.cfg.AllowedOrigins = []string{"tauri://localhost"}
	req = httptest.NewRequest(http.MethodGet, "/v1/probe", nil)
	req.Host = "revlab.lan:9100"
	req.Header.Set("Origin", "tauri://localhost")
	req.Header.Set("Authorization", "Bearer tok")
	rec = httptest.NewRecorder()
	tokened.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed origin with token = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

func TestMCPSessionsExpireAndAreCapped(t *testing.T) {
	srv := newTestHostdServer(t, "")
	srv.cfg.MCPSessionIdleTTL = 50 * time.Millisecond
	srv.cfg.MCPMaxSessions = 3

	first := srv.newSession()
	if !srv.touchSession(first) {
		t.Fatalf("fresh session rejected")
	}
	time.Sleep(80 * time.Millisecond)
	if srv.touchSession(first) {
		t.Fatalf("idle session past TTL still accepted")
	}
	if n := srv.sessionCount(); n != 0 {
		t.Fatalf("expired session not removed, count = %d", n)
	}

	srv.cfg.MCPSessionIdleTTL = time.Hour
	var ids []string
	for i := 0; i < 10; i++ {
		ids = append(ids, srv.newSession())
		time.Sleep(time.Millisecond) // distinct last-seen times for LRU order
	}
	if n := srv.sessionCount(); n != 3 {
		t.Fatalf("session count = %d, want cap 3", n)
	}
	if srv.touchSession(ids[0]) {
		t.Fatalf("oldest session survived eviction")
	}
	if !srv.touchSession(ids[9]) {
		t.Fatalf("newest session was evicted")
	}
}

func TestValidateLLDBCommandPolicy(t *testing.T) {
	allowed := []string{
		"image list",
		"image lookup -n main",
		"disassemble -n main",
		"register read",
		"memory read -c 32 0x1000",
		"x/16xw 0x1000",
		"bt",
		"breakpoint set -n JNI_OnLoad",
		"breakpoint set -n check -c 'x == 1'", // -c is a condition here, not a shell
		"b main",
		"process launch --stop-at-entry -- --flag value",
		"run",
		"thread backtrace all",
		"frame variable",
		"p/x $pc",
	}
	for _, cmd := range allowed {
		if err := validateLLDBCommand(cmd); err != nil {
			t.Errorf("validateLLDBCommand(%q) = %v, want allowed", cmd, err)
		}
	}

	bypasses := []string{
		"script import os; os.system('id')",
		"scri import os", // unique-prefix abbreviation of script
		"pla sh id",      // platform shell, abbreviated
		"platform shell id",
		"shell id",
		"command source /tmp/evil.lldb", // sourced file could contain script
		"command alias x script",
		"target stop-hook add -o \"scri print(1)\"",
		"breakpoint command add -o bt 1",
		"breakpoint com add 1", // abbreviated subcommand
		"breakpoint set -n main -C bt",
		"breakpoint set -n main -oC bt",    // bundled short flags
		"breakpoint set -n main \"-C\" bt", // quoted option
		"breakpoint set -P mod.Resolver",
		"b -C bt main",
		"run $(touch /tmp/pwn)", // run expands args via a shell
		"process launch --shell=/bin/sh -- -c id",
		"process launch -c /bin/sh",
		"process launch -X true -- $(id)",
		"process launch -o /Users/x/.zshrc", // stdout redirected to a host file
		"memory read --outfile /tmp/x 0x0",
		"x -o /tmp/x 0x0",
		"settings set target.launch-shell true",
		"plugin load /tmp/evil.dylib",
		"thread step-scripted -C mod.Plan",
		"bt\nscript 1",
		"",
	}
	for _, cmd := range bypasses {
		if err := validateLLDBCommand(cmd); err == nil {
			t.Errorf("validateLLDBCommand(%q) allowed, want refused", cmd)
		} else if !errors.Is(err, errLLDBNotAllowed) {
			t.Errorf("validateLLDBCommand(%q) error %v does not wrap errLLDBNotAllowed", cmd, err)
		}
	}
}

func TestValidateBatchArgs(t *testing.T) {
	if err := validateBatchArgs(`C:\ghidra\support\analyzeHeadless.bat`, []string{`C:\ws\task-1\a&calc.exe`}); err == nil {
		t.Fatalf("batch wrapper accepted an argument containing '&'")
	}
	if err := validateBatchArgs(`C:\tools\jadx.CMD`, []string{"%PATH%"}); err == nil {
		t.Fatalf("batch wrapper accepted an argument containing '%%'")
	}
	if err := validateBatchArgs(`C:\ghidra\support\analyzeHeadless.bat`, []string{`C:\Users\John Doe\ws\app.apk`}); err != nil {
		t.Fatalf("plain path with a space rejected: %v", err)
	}
	if err := validateBatchArgs("/usr/bin/r2", []string{"a&b"}); err != nil {
		t.Fatalf("real executable args must not be filtered: %v", err)
	}
}
