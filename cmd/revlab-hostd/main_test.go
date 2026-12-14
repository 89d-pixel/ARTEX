package main

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/hostd"
)

func TestCheckListenSecurity(t *testing.T) {
	cases := []struct {
		listen   string
		token    string
		insecure bool
		wantErr  bool
	}{
		{"127.0.0.1:9100", "", false, false},
		{"localhost:9100", "", false, false},
		{"[::1]:9100", "", false, false},
		{"0.0.0.0:9100", "", false, true},
		{":9100", "", false, true}, // all interfaces
		{"[::]:9100", "", false, true},
		{"192.168.1.20:9100", "", false, true},
		{"0.0.0.0:9100", "s3cret", false, false},
		{"0.0.0.0:9100", "", true, false},
		{"not-an-addr", "", false, true},
	}
	for _, tc := range cases {
		err := checkListenSecurity(tc.listen, tc.token, tc.insecure)
		if (err != nil) != tc.wantErr {
			t.Errorf("checkListenSecurity(%q, token=%v, insecure=%v) = %v, wantErr %v", tc.listen, tc.token != "", tc.insecure, err, tc.wantErr)
		}
		if err != nil && !strings.Contains(err.Error(), "REVLAB_HOSTD_TOKEN") {
			t.Errorf("error for %q does not tell the operator how to fix it: %v", tc.listen, err)
		}
	}
}

func TestListensOnAllInterfaces(t *testing.T) {
	for addr, want := range map[string]bool{":9100": true, "0.0.0.0:9100": true, "[::]:9100": true, "127.0.0.1:9100": false, "10.0.0.2:9100": false} {
		if got := listensOnAllInterfaces(addr); got != want {
			t.Errorf("listensOnAllInterfaces(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" tauri://localhost, ,https://a.example ,")
	if len(got) != 2 || got[0] != "tauri://localhost" || got[1] != "https://a.example" {
		t.Fatalf("splitList = %q", got)
	}
}

type testClosingRunner struct {
	closed *atomic.Int32
}

func (r *testClosingRunner) InitialOutput() string { return "ready" }
func (r *testClosingRunner) Exec(context.Context, string) (string, bool, error) {
	return "ok", false, nil
}
func (r *testClosingRunner) Close() error {
	r.closed.Add(1)
	return nil
}

func TestShutdownHostdServerClosesDebugSessions(t *testing.T) {
	var closedCount atomic.Int32
	srv, err := hostd.NewServer(hostd.Config{
		HostID:        "shutdown-test",
		Token:         "tok",
		WorkspaceRoot: t.TempDir(),
		Prober: func(context.Context, hostd.Config) hostd.ProbeResult {
			return hostd.ProbeResult{
				Host:      revlab.HostNode{ID: "shutdown-test", OS: revlab.HostDarwin, Arch: "arm64", Tools: []string{"lldb"}},
				ToolPaths: map[string]string{"lldb": "/usr/bin/lldb"},
			}
		},
		DebugSessionFactory: func(context.Context, hostd.DebugSessionSpec) (hostd.DebugSessionRunner, error) {
			return &testClosingRunner{closed: &closedCount}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Open two debug sessions through HTTP API.
	httpSrv := &http.Server{Handler: srv.Handler()}
	for _, body := range []string{`{"pid":101}`, `{"pid":102}`} {
		req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/v1/debug/sessions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		rw := newNoopResponseWriter()
		srv.Handler().ServeHTTP(rw, req)
		if rw.status != http.StatusOK {
			t.Fatalf("create debug session status=%d body=%s", rw.status, rw.body.String())
		}
	}

	shutdownHostdServer(httpSrv, srv, 2*time.Second)

	if got := closedCount.Load(); got != 2 {
		t.Fatalf("shutdownHostdServer closed %d debug sessions, want 2", got)
	}
}

type noopResponseWriter struct {
	header http.Header
	status int
	body   strings.Builder
}

func newNoopResponseWriter() *noopResponseWriter {
	return &noopResponseWriter{header: make(http.Header), status: http.StatusOK}
}
func (w *noopResponseWriter) Header() http.Header         { return w.header }
func (w *noopResponseWriter) WriteHeader(code int)        { w.status = code }
func (w *noopResponseWriter) Write(p []byte) (int, error) { return w.body.Write(p) }
