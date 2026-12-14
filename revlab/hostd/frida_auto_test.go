package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

const (
	fakeFridaCLI = "/fake/venv/bin/frida"
	fakeFridaPy  = "/fake/venv/bin/python3"
)

type recordedExec struct {
	Req ToolExecRequest
}

type fridaFakeRunner struct {
	mu    sync.Mutex
	calls []recordedExec
	reply func(req ToolExecRequest) (ToolExecResult, error)
}

func (f *fridaFakeRunner) run(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedExec{Req: req})
	reply := f.reply
	f.mu.Unlock()
	if reply == nil {
		return ToolExecResult{}, nil
	}
	return reply(req)
}

func (f *fridaFakeRunner) snapshot() []recordedExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedExec, len(f.calls))
	copy(out, f.calls)
	return out
}

func newFridaTestServer(t *testing.T, runner *fridaFakeRunner, wsRoot string, pythonPath string, toolPaths map[string]string) *Server {
	t.Helper()
	if wsRoot == "" {
		wsRoot = t.TempDir()
	}
	if toolPaths == nil {
		toolPaths = map[string]string{
			"adb":   fakeADB,
			"frida": fakeFridaCLI,
		}
	}
	devices := []revlab.DeviceSummary{
		{ID: "127.0.0.1:26688", Name: "MuMu", Kind: revlab.EmuMuMu, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "127.0.0.1:26688"},
		{ID: "emulator-5554", Name: "AVD", Kind: revlab.EmuAVD, Platform: revlab.PlatformAndroid, ABI: "arm64-v8a", Online: true, ADBAddr: "emulator-5554"},
	}
	srv, err := NewServer(Config{
		HostID:        "test-host",
		HostName:      "Test Host",
		ListenAddr:    "127.0.0.1:9100",
		Token:         "test-tok",
		WorkspaceRoot: wsRoot,
		Prober: func(_ context.Context, cfg Config) ProbeResult {
			return ProbeResult{
				Host: revlab.HostNode{
					ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
					Online: true, Tools: []string{"adb", "frida", "python3"}, Devices: devices,
				},
				ToolPaths:     toolPaths,
				PythonPath:    pythonPath,
				PythonModules: map[string]bool{"frida": pythonPath != ""},
				Devices:       devices,
			}
		},
		CommandRunner: runner.run,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func shortenFridaTimersForTest(t *testing.T) {
	t.Helper()
	origStartT, origStartI := fridaStartPollTimeout, fridaStartPollInterval
	origLaunchT, origLaunchI := fridaLaunchPollTimeout, fridaLaunchPollInterval
	fridaStartPollTimeout = 80 * time.Millisecond
	fridaStartPollInterval = 10 * time.Millisecond
	fridaLaunchPollTimeout = 80 * time.Millisecond
	fridaLaunchPollInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		fridaStartPollTimeout, fridaStartPollInterval = origStartT, origStartI
		fridaLaunchPollTimeout, fridaLaunchPollInterval = origLaunchT, origLaunchI
	})
}

func TestEnsureFridaServerAlreadyRunning(t *testing.T) {
	t.Setenv(envFridaServerName, "")
	t.Setenv(envFridaServerDir, "")

	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			joined := strings.Join(req.Args, " ")
			switch {
			case req.Binary == fakeFridaCLI && joined == "--version":
				return ToolExecResult{Stdout: "16.5.9\n"}, nil
			case req.Binary == fakeADB && joined == "-s 127.0.0.1:26688 shell getprop ro.product.cpu.abi":
				return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
			case req.Binary == fakeADB && joined == "-s 127.0.0.1:26688 shell pidof frida-server":
				return ToolExecResult{Stdout: "2345\n"}, nil
			case req.Binary == fakeADB && joined == "-s 127.0.0.1:26688 shell readlink /proc/2345/exe":
				return ToolExecResult{Stdout: "/data/local/tmp/frida-server\n"}, nil
			default:
				return ToolExecResult{ExitCode: 1}, nil
			}
		},
	}

	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/ensure", "test-tok", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %v", body)
	}
	if running, _ := body["running"].(bool); !running {
		t.Fatalf("expected running=true, got %v", body)
	}
	if started, _ := body["started"].(bool); started {
		t.Fatalf("expected started=false, got %v", body)
	}
	if pid, _ := body["pid"].(float64); int(pid) != 2345 {
		t.Fatalf("pid = %v, want 2345", body["pid"])
	}
	if body["device_abi"] != "arm64-v8a" {
		t.Fatalf("device_abi = %v, want arm64-v8a", body["device_abi"])
	}
	if body["host_frida_version"] != "16.5.9" {
		t.Fatalf("host_frida_version = %v, want 16.5.9", body["host_frida_version"])
	}
	if body["binary_path"] != "/data/local/tmp/frida-server" {
		t.Fatalf("binary_path = %v, want /data/local/tmp/frida-server", body["binary_path"])
	}
	if body["message"] != "already running" {
		t.Fatalf("message = %v, want already running", body["message"])
	}
}

func TestEnsureFridaServerCustomNameEnv(t *testing.T) {
	t.Setenv(envFridaServerName, "custom-fsrv")

	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			joined := strings.Join(req.Args, " ")
			switch {
			case req.Binary == fakeFridaCLI && joined == "--version":
				return ToolExecResult{Stdout: "16.6.0\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
				return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof custom-fsrv"):
				return ToolExecResult{Stdout: "8899\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "readlink /proc/8899/exe"):
				return ToolExecResult{Stdout: "/data/local/tmp/custom-fsrv\n"}, nil
			default:
				return ToolExecResult{ExitCode: 1}, nil
			}
		},
	}

	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/emulator-5554/frida/ensure", "test-tok", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if int(body["pid"].(float64)) != 8899 || body["binary_path"] != "/data/local/tmp/custom-fsrv" {
		t.Fatalf("unexpected custom server response: %v", body)
	}
}

func TestEnsureFridaServerAutoStartDeviceBinaryRootAndSu(t *testing.T) {
	shortenFridaTimersForTest(t)
	t.Setenv(envFridaServerName, "")
	t.Setenv(envFridaServerDir, "")

	cases := []struct {
		name           string
		idOut          string
		suDashCFails   bool
		wantLaunchHint string
		wantPID        int
	}{
		{
			name:           "direct root uid=0",
			idOut:          "uid=0(root) gid=0(root)\n",
			wantLaunchHint: "sh -c 'nohup /data/local/tmp/frida-server-16.5.9-android-arm64 -D",
			wantPID:        5100,
		},
		{
			name:           "non-root su 0 fallback",
			idOut:          "uid=2000(shell) gid=2000(shell)\n",
			suDashCFails:   true,
			wantLaunchHint: "su 0 sh -c 'nohup /data/local/tmp/frida-server-16.5.9-android-arm64 -D",
			wantPID:        5200,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			started := false

			runner := &fridaFakeRunner{
				reply: func(req ToolExecRequest) (ToolExecResult, error) {
					joined := strings.Join(req.Args, " ")
					switch {
					case req.Binary == fakeFridaCLI && joined == "--version":
						return ToolExecResult{Stdout: "16.5.9\n"}, nil
					case req.Binary == fakeFridaPy && len(req.Args) >= 3 && req.Args[0] == "-c" && req.Args[2] == "127.0.0.1:26688":
						return ToolExecResult{Stdout: "ok\n"}, nil
					case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
						return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
					case req.Binary == fakeADB && strings.Contains(joined, " shell pidof "):
						mu.Lock()
						up := started
						mu.Unlock()
						if up && strings.Contains(joined, "frida-server-16.5.9-android-arm64") {
							return ToolExecResult{Stdout: itoa(tc.wantPID) + "\n"}, nil
						}
						return ToolExecResult{ExitCode: 1}, nil
					case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
						return ToolExecResult{Stdout: "  PID NAME\n    1 init\n"}, nil
					case req.Binary == fakeADB && strings.HasSuffix(joined, "ls -1 /data/local/tmp"):
						return ToolExecResult{Stdout: "frida-server.log\nfrida-server-16.5.9-android-x86_64\nfrida-server-16.5.9-android-arm64\n"}, nil
					case req.Binary == fakeADB && strings.Contains(joined, "chmod 0755 /data/local/tmp/frida-server-16.5.9-android-arm64"):
						return ToolExecResult{}, nil
					case req.Binary == fakeADB && strings.HasSuffix(joined, " shell id"):
						return ToolExecResult{Stdout: tc.idOut}, nil
					case req.Binary == fakeADB && strings.Contains(joined, " shell su -c "):
						if tc.suDashCFails {
							return ToolExecResult{ExitCode: 1, Stderr: "invalid uid"}, nil
						}
						mu.Lock()
						started = true
						mu.Unlock()
						return ToolExecResult{}, nil
					case req.Binary == fakeADB && (strings.Contains(joined, " shell sh -c 'nohup ") || strings.Contains(joined, " shell su 0 sh -c 'nohup ")):
						mu.Lock()
						started = true
						mu.Unlock()
						return ToolExecResult{}, nil
					default:
						return ToolExecResult{ExitCode: 1}, nil
					}
				},
			}

			srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
			rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/ensure", "test-tok", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if ok, _ := body["ok"].(bool); !ok {
				t.Fatalf("want ok=true, got %v", body)
			}
			if running, _ := body["running"].(bool); !running {
				t.Fatalf("want running=true, got %v", body)
			}
			if st, _ := body["started"].(bool); !st {
				t.Fatalf("want started=true, got %v", body)
			}
			if int(body["pid"].(float64)) != tc.wantPID {
				t.Fatalf("pid = %v, want %d", body["pid"], tc.wantPID)
			}
			if body["binary_path"] != "/data/local/tmp/frida-server-16.5.9-android-arm64" {
				t.Fatalf("binary_path = %v", body["binary_path"])
			}

			foundLaunch := false
			for _, c := range runner.snapshot() {
				if c.Req.Binary == fakeADB && strings.Contains(strings.Join(c.Req.Args, " "), tc.wantLaunchHint) {
					foundLaunch = true
					break
				}
			}
			if !foundLaunch {
				t.Fatalf("did not observe expected launch command containing %q", tc.wantLaunchHint)
			}
		})
	}
}

func TestEnsureFridaServerPushFromHostCache(t *testing.T) {
	shortenFridaTimersForTest(t)
	t.Setenv(envFridaServerName, "")

	t.Run("REVLAB_FRIDA_SERVER_DIR push and start", func(t *testing.T) {
		cacheDir := t.TempDir()
		armBin := filepath.Join(cacheDir, "frida-server-16.5.9-android-arm64")
		x86Bin := filepath.Join(cacheDir, "frida-server-16.5.9-android-x86_64")
		if err := os.WriteFile(armBin, []byte("ELF-arm64"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(x86Bin, []byte("ELF-x86_64"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv(envFridaServerDir, cacheDir)

		var mu sync.Mutex
		pushed := false
		started := false
		var pushedSrc string

		runner := &fridaFakeRunner{
			reply: func(req ToolExecRequest) (ToolExecResult, error) {
				joined := strings.Join(req.Args, " ")
				switch {
				case req.Binary == fakeFridaCLI && joined == "--version":
					return ToolExecResult{Stdout: "16.5.9\n"}, nil
				case req.Binary == fakeFridaPy && len(req.Args) >= 2 && req.Args[0] == "-c":
					return ToolExecResult{Stdout: "ok\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
					return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell pidof frida-server"):
					mu.Lock()
					up := started
					mu.Unlock()
					if up {
						return ToolExecResult{Stdout: "6100\n"}, nil
					}
					return ToolExecResult{ExitCode: 1}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
					return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "ls -1 /data/local/tmp"):
					return ToolExecResult{Stdout: ""}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "ls -1 /system/bin/"):
					return ToolExecResult{ExitCode: 1, Stderr: "No such file"}, nil
				case req.Binary == fakeADB && len(req.Args) == 5 && req.Args[2] == "push" && req.Args[4] == "/data/local/tmp/frida-server":
					mu.Lock()
					pushed = true
					pushedSrc = req.Args[3]
					mu.Unlock()
					return ToolExecResult{Stdout: "1 file pushed.\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "chmod 0755 /data/local/tmp/frida-server"):
					return ToolExecResult{}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, " shell id"):
					return ToolExecResult{Stdout: "uid=0(root)\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell sh -c 'nohup /data/local/tmp/frida-server -D"):
					mu.Lock()
					started = true
					mu.Unlock()
					return ToolExecResult{}, nil
				default:
					return ToolExecResult{ExitCode: 1}, nil
				}
			},
		}

		srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
		rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/ensure", "test-tok", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if !pushed || pushedSrc != armBin {
			t.Fatalf("pushed=%v src=%q, want %q", pushed, pushedSrc, armBin)
		}
		if int(body["pid"].(float64)) != 6100 || body["started"] != true || body["binary_path"] != "/data/local/tmp/frida-server" {
			t.Fatalf("unexpected response: %v", body)
		}
	})

	t.Run("workspace_root/frida-servers push", func(t *testing.T) {
		t.Setenv(envFridaServerDir, "")
		ws := t.TempDir()
		wsCacheDir := filepath.Join(ws, "frida-servers")
		if err := os.MkdirAll(wsCacheDir, 0o755); err != nil {
			t.Fatal(err)
		}
		wsBin := filepath.Join(wsCacheDir, "frida-server-16.5.9-android-arm64")
		if err := os.WriteFile(wsBin, []byte("ELF-ws"), 0o755); err != nil {
			t.Fatal(err)
		}

		var pushedSrc string
		var started bool
		runner := &fridaFakeRunner{
			reply: func(req ToolExecRequest) (ToolExecResult, error) {
				joined := strings.Join(req.Args, " ")
				switch {
				case req.Binary == fakeFridaCLI && joined == "--version":
					return ToolExecResult{Stdout: "16.5.9\n"}, nil
				case req.Binary == fakeFridaPy:
					return ToolExecResult{Stdout: "ok\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
					return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell pidof frida-server"):
					if started {
						return ToolExecResult{Stdout: "6150\n"}, nil
					}
					return ToolExecResult{ExitCode: 1}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
					return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "ls -1 /data/local/tmp"):
					return ToolExecResult{Stdout: ""}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "ls -1 /system/bin/"):
					return ToolExecResult{ExitCode: 1}, nil
				case req.Binary == fakeADB && len(req.Args) == 5 && req.Args[2] == "push":
					pushedSrc = req.Args[3]
					return ToolExecResult{Stdout: "1 file pushed.\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "chmod 0755"):
					return ToolExecResult{}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, " shell id"):
					return ToolExecResult{Stdout: "uid=0(root)\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "nohup"):
					started = true
					return ToolExecResult{}, nil
				default:
					return ToolExecResult{ExitCode: 1}, nil
				}
			},
		}

		srv := newFridaTestServer(t, runner, ws, fakeFridaPy, nil)
		rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/ensure", "test-tok", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		wantSrc := filepath.Join(srv.Config().WorkspaceRoot, "frida-servers", "frida-server-16.5.9-android-arm64")
		if pushedSrc != wantSrc {
			t.Fatalf("pushedSrc = %q, want %q", pushedSrc, wantSrc)
		}
		if int(body["pid"].(float64)) != 6150 {
			t.Fatalf("pid = %v, want 6150", body["pid"])
		}
	})

	t.Run("tools.json overrides.frida_server push", func(t *testing.T) {
		t.Setenv(envFridaServerDir, "")
		ws := t.TempDir()
		overrideBin := filepath.Join(t.TempDir(), "frida-server-custom")
		if err := os.WriteFile(overrideBin, []byte("ELF-override"), 0o755); err != nil {
			t.Fatal(err)
		}
		tc := ToolConfig{
			Overrides:   map[string]string{"frida_server": overrideBin},
			Env:         map[string]string{},
			CustomTools: []CustomToolSpec{},
		}
		if err := saveToolConfig(filepath.Join(ws, "tools.json"), tc); err != nil {
			t.Fatal(err)
		}

		var pushedSrc string
		var started bool
		runner := &fridaFakeRunner{
			reply: func(req ToolExecRequest) (ToolExecResult, error) {
				joined := strings.Join(req.Args, " ")
				switch {
				case req.Binary == fakeFridaCLI && joined == "--version":
					return ToolExecResult{Stdout: "16.5.9\n"}, nil
				case req.Binary == fakeFridaPy:
					return ToolExecResult{Stdout: "ok\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
					return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell pidof frida-server"):
					if started {
						return ToolExecResult{Stdout: "6200\n"}, nil
					}
					return ToolExecResult{ExitCode: 1}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
					return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "ls -1 /data/local/tmp"):
					return ToolExecResult{Stdout: ""}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "ls -1 /system/bin/"):
					return ToolExecResult{ExitCode: 1}, nil
				case req.Binary == fakeADB && len(req.Args) == 5 && req.Args[2] == "push":
					pushedSrc = req.Args[3]
					return ToolExecResult{Stdout: "1 file pushed.\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "chmod 0755"):
					return ToolExecResult{}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, " shell id"):
					return ToolExecResult{Stdout: "uid=0(root)\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, "nohup"):
					started = true
					return ToolExecResult{}, nil
				default:
					return ToolExecResult{ExitCode: 1}, nil
				}
			},
		}

		srv := newFridaTestServer(t, runner, ws, fakeFridaPy, nil)
		rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/ensure", "test-tok", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		if pushedSrc != overrideBin {
			t.Fatalf("pushedSrc = %q, want %q", pushedSrc, overrideBin)
		}
		if int(body["pid"].(float64)) != 6200 {
			t.Fatalf("pid = %v, want 6200", body["pid"])
		}
	})

	t.Run("missing binary returns structured error with version ABI and env guidance", func(t *testing.T) {
		t.Setenv(envFridaServerDir, "")
		runner := &fridaFakeRunner{
			reply: func(req ToolExecRequest) (ToolExecResult, error) {
				joined := strings.Join(req.Args, " ")
				switch {
				case req.Binary == fakeFridaCLI && joined == "--version":
					return ToolExecResult{Stdout: "16.5.9\n"}, nil
				case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
					return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
				case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
					return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
				default:
					return ToolExecResult{ExitCode: 1}, nil
				}
			},
		}

		srv := newFridaTestServer(t, runner, t.TempDir(), fakeFridaPy, nil)
		rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/ensure", "test-tok", nil)
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("status = %d, want 412; body=%s", rec.Code, rec.Body.String())
		}
		if ok, _ := body["ok"].(bool); ok {
			t.Fatalf("expected ok=false, got %v", body)
		}
		if body["device_abi"] != "arm64-v8a" || body["host_frida_version"] != "16.5.9" {
			t.Fatalf("missing structured metadata: %v", body)
		}
		errMsg, _ := body["error"].(string)
		for _, want := range []string{"16.5.9", "arm64-v8a", "REVLAB_FRIDA_SERVER_DIR"} {
			if !strings.Contains(errMsg, want) {
				t.Errorf("error %q missing expected guidance %q", errMsg, want)
			}
		}
	})
}

func TestDeviceFridaTraceValidation(t *testing.T) {
	srv := newFridaTestServer(t, &fridaFakeRunner{}, "", fakeFridaPy, nil)

	tooMany := make([]FridaTraceTarget, maxFridaTraceTargets+1)
	for i := range tooMany {
		tooMany[i] = FridaTraceTarget{Name: "com.demo.App.run", Lang: "java"}
	}

	cases := []struct {
		name     string
		deviceID string
		body     any
		wantCode int
	}{
		{
			name:     "invalid device id",
			deviceID: "bad;id",
			body:     FridaTraceRequest{Package: "com.demo.app"},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "invalid package name",
			deviceID: "emulator-5554",
			body:     FridaTraceRequest{Package: "com.demo;rm -rf /"},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "duration too short",
			deviceID: "emulator-5554",
			body:     FridaTraceRequest{Package: "com.demo.app", DurationSec: 2},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "duration too long",
			deviceID: "emulator-5554",
			body:     FridaTraceRequest{Package: "com.demo.app", DurationSec: 61},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "too many targets",
			deviceID: "emulator-5554",
			body:     FridaTraceRequest{Package: "com.demo.app", Targets: tooMany},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "js injection in java target name",
			deviceID: "emulator-5554",
			body: FridaTraceRequest{
				Package: "com.demo.app",
				Targets: []FridaTraceTarget{{
					NodeID: "n1",
					Name:   "com.demo.App.foo');eval('pwn')//",
					Lang:   "java",
				}},
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "injection in native module name",
			deviceID: "emulator-5554",
			body: FridaTraceRequest{
				Package: "com.demo.app",
				Targets: []FridaTraceTarget{{
					NodeID: "n2",
					Name:   "libfoo.so;id!JNI_OnLoad",
					Lang:   "native",
				}},
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "invalid hex addr",
			deviceID: "emulator-5554",
			body: FridaTraceRequest{
				Package: "com.demo.app",
				Targets: []FridaTraceTarget{{
					NodeID: "n3",
					Name:   "sub_1",
					Pkg:    "libfoo.so",
					Lang:   "native",
					Addr:   "0x1234;alert(1)",
				}},
			},
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "control char injection in lang",
			deviceID: "emulator-5554",
			body: FridaTraceRequest{
				Package: "com.demo.app",
				Targets: []FridaTraceTarget{{
					Name: "com.demo.App.run",
					Lang: "java\nscript",
				}},
			},
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/"+tc.deviceID+"/frida/trace", "test-tok", tc.body)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

func TestDeviceFridaTraceEndToEndAndLaunch(t *testing.T) {
	shortenFridaTimersForTest(t)
	t.Setenv(envFridaServerName, "")
	t.Setenv(envFridaServerDir, "")

	var mu sync.Mutex
	fridaUp := false
	appLaunched := false
	var capturedTraceCfg fridaTracePayload

	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			joined := strings.Join(req.Args, " ")
			switch {
			case req.Binary == fakeFridaCLI && joined == "--version":
				return ToolExecResult{Stdout: "16.5.9\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
				return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof frida-server"):
				mu.Lock()
				up := fridaUp
				mu.Unlock()
				if up {
					return ToolExecResult{Stdout: "3300\n"}, nil
				}
				return ToolExecResult{ExitCode: 1}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof com.xt.launcher"):
				mu.Lock()
				launched := appLaunched
				mu.Unlock()
				if launched {
					return ToolExecResult{Stdout: "4346\n"}, nil
				}
				return ToolExecResult{ExitCode: 1}, nil
			case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
				return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "ls -1 /data/local/tmp"):
				return ToolExecResult{Stdout: "frida-server\n"}, nil
			case req.Binary == fakeADB && strings.Contains(joined, "chmod 0755 /data/local/tmp/frida-server"):
				return ToolExecResult{}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, " shell id"):
				return ToolExecResult{Stdout: "uid=0(root)\n"}, nil
			case req.Binary == fakeADB && strings.Contains(joined, "nohup /data/local/tmp/frida-server -D"):
				mu.Lock()
				fridaUp = true
				mu.Unlock()
				return ToolExecResult{}, nil
			case req.Binary == fakeADB && strings.Contains(joined, "monkey -p com.xt.launcher -c android.intent.category.LAUNCHER 1"):
				mu.Lock()
				appLaunched = true
				mu.Unlock()
				return ToolExecResult{Stdout: "Events injected: 1\n"}, nil
			case req.Binary == fakeFridaPy && len(req.Args) >= 3 && req.Args[0] == "-c" && req.Args[2] == "127.0.0.1:26688":
				// Connectivity check from ensureFridaServer.
				return ToolExecResult{Stdout: "ok\n"}, nil
			case req.Binary == fakeFridaPy && len(req.Args) == 2 && req.Args[0] == "-c":
				// Trace execution: verify sanitized JSON passed via stdin.
				if err := json.Unmarshal(req.Stdin, &capturedTraceCfg); err != nil {
					t.Errorf("python stdin not valid JSON: %v", err)
				}
				return ToolExecResult{
					Stdout: `{"ok":true,"hooked_count":3,"hits":[` +
						`{"node_id":"java:com.xt.launcher.MainActivity.onResume","name":"com.xt.launcher.MainActivity.onResume","hit_count":3,"sample_args":"","sample_ret":""},` +
						`{"node_id":"jni:libxt_guard.so!Java_com_xt_sign","name":"libxt_guard.so!Java_com_xt_sign","hit_count":1,"sample_args":"a0=0x7f00, a1=0x1","sample_ret":"0x0"}` +
						`]}`,
				}, nil
			default:
				return ToolExecResult{ExitCode: 1}, nil
			}
		},
	}

	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	reqBody := FridaTraceRequest{
		Package: "com.xt.launcher",
		Targets: []FridaTraceTarget{
			{NodeID: "java:com.xt.launcher.MainActivity.onResume", Name: "com.xt.launcher.MainActivity.onResume", Lang: "java", Pkg: "com.xt.launcher"},
			{NodeID: "jni:libxt_guard.so!Java_com_xt_sign", Name: "libxt_guard.so!Java_com_xt_sign", Lang: "native", Pkg: "libxt_guard.so", Addr: "0x14a20"},
		},
		LaunchIfStopped: true,
	}

	rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/trace", "test-tok", reqBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %v", body)
	}
	if int(body["pid"].(float64)) != 4346 {
		t.Fatalf("pid = %v, want 4346", body["pid"])
	}
	if started, _ := body["frida_started"].(bool); !started {
		t.Fatalf("frida_started = %v, want true", body["frida_started"])
	}
	if int(body["hooked_count"].(float64)) != 3 {
		t.Fatalf("hooked_count = %v, want 3", body["hooked_count"])
	}
	hits, _ := body["hits"].([]any)
	if len(hits) != 2 {
		t.Fatalf("hits len = %d, want 2 (%v)", len(hits), body["hits"])
	}
	firstHit := hits[0].(map[string]any)
	if firstHit["node_id"] != "java:com.xt.launcher.MainActivity.onResume" || int(firstHit["hit_count"].(float64)) != 3 {
		t.Fatalf("unexpected first hit: %v", firstHit)
	}

	// Verify stdin config passed to controlled Python script.
	if capturedTraceCfg.DurationSec != defaultFridaTraceSec {
		t.Fatalf("default duration_sec = %d, want %d", capturedTraceCfg.DurationSec, defaultFridaTraceSec)
	}
	if capturedTraceCfg.PID != 4346 || len(capturedTraceCfg.Targets) != 2 {
		t.Fatalf("unexpected captured trace config: %+v", capturedTraceCfg)
	}
	if capturedTraceCfg.Targets[0].Class != "com.xt.launcher.MainActivity" || capturedTraceCfg.Targets[0].Method != "onResume" {
		t.Fatalf("unexpected parsed java target: %+v", capturedTraceCfg.Targets[0])
	}
	if capturedTraceCfg.Targets[1].Module != "libxt_guard.so" || capturedTraceCfg.Targets[1].Symbol != "Java_com_xt_sign" || capturedTraceCfg.Targets[1].Addr != "0x14a20" {
		t.Fatalf("unexpected parsed native target: %+v", capturedTraceCfg.Targets[1])
	}
}

func TestDeviceFridaTraceStoppedWithoutLaunchFlag(t *testing.T) {
	t.Setenv(envFridaServerName, "")

	monkeyCalled := false
	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			joined := strings.Join(req.Args, " ")
			switch {
			case req.Binary == fakeFridaCLI && joined == "--version":
				return ToolExecResult{Stdout: "16.5.9\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
				return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof frida-server"):
				return ToolExecResult{Stdout: "2100\n"}, nil
			case req.Binary == fakeADB && strings.Contains(joined, "monkey"):
				monkeyCalled = true
				return ToolExecResult{}, nil
			case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
				return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
			default:
				return ToolExecResult{ExitCode: 1}, nil
			}
		},
	}

	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/emulator-5554/frida/trace", "test-tok", FridaTraceRequest{
		Package:         "com.xt.launcher",
		DurationSec:     5,
		LaunchIfStopped: false,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if monkeyCalled {
		t.Fatalf("monkey should not be called when launch_if_stopped=false")
	}
	if ok, _ := body["ok"].(bool); ok {
		t.Fatalf("expected ok=false, got %v", body)
	}
}

func TestMCPToolFridaRunEnsuresServerBeforeAttach(t *testing.T) {
	shortenFridaTimersForTest(t)
	t.Setenv(envFridaServerName, "")
	t.Setenv(envFridaServerDir, "")

	ws := t.TempDir()
	scriptDir := filepath.Join(ws, "task-1")
	if err := os.MkdirAll(scriptDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptDir, "hook.js"), []byte("console.log('hi');"), 0o640); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var order []string
	fridaUp := false

	runner := &fridaFakeRunner{
		reply: func(req ToolExecRequest) (ToolExecResult, error) {
			if result, ok := runtimeLegacyIdentityReply(req, "com.xt.launcher", 12345); ok {
				return result, nil
			}
			joined := strings.Join(req.Args, " ")
			switch {
			case req.Binary == fakeFridaCLI && joined == "--version":
				return ToolExecResult{Stdout: "16.5.9\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
				return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof frida-server"):
				mu.Lock()
				up := fridaUp
				mu.Unlock()
				if up {
					return ToolExecResult{Stdout: "7777\n"}, nil
				}
				return ToolExecResult{ExitCode: 1}, nil
			case req.Binary == fakeADB && strings.Contains(joined, " shell ps"):
				return ToolExecResult{Stdout: "PID NAME\n1 init\n"}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, "ls -1 /data/local/tmp"):
				return ToolExecResult{Stdout: "frida-server\n"}, nil
			case req.Binary == fakeADB && strings.Contains(joined, "chmod 0755"):
				return ToolExecResult{}, nil
			case req.Binary == fakeADB && strings.HasSuffix(joined, " shell id"):
				return ToolExecResult{Stdout: "uid=0(root)\n"}, nil
			case req.Binary == fakeADB && strings.Contains(joined, "nohup /data/local/tmp/frida-server -D"):
				mu.Lock()
				fridaUp = true
				order = append(order, "start-frida-server")
				mu.Unlock()
				return ToolExecResult{}, nil
			case req.Binary == fakeFridaPy:
				return ToolExecResult{Stdout: "ok\n"}, nil
			case req.Binary == fakeFridaCLI && slices.Contains(req.Args, "-l"):
				mu.Lock()
				order = append(order, "frida-attach")
				mu.Unlock()
				return ToolExecResult{Stdout: "attached ok\n"}, nil
			default:
				return ToolExecResult{ExitCode: 1}, nil
			}
		},
	}

	srv := newFridaTestServer(t, runner, ws, fakeFridaPy, nil)
	rpcReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "revlab_frida_run",
			"arguments": map[string]any{
				"device_id":       "127.0.0.1:26688",
				"target":          "com.xt.launcher",
				"task_id":         "task-1",
				"script_rel_path": "hook.js",
				"timeout_sec":     5,
			},
		},
	}
	rec, body := doJSON(t, srv, http.MethodPost, "/mcp", "test-tok", rpcReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	resMap, _ := body["result"].(map[string]any)
	if isErr, _ := resMap["isError"].(bool); isErr {
		t.Fatalf("MCP revlab_frida_run returned error: %s", rec.Body.String())
	}
	if !slices.Equal(order, []string{"start-frida-server", "frida-attach"}) {
		t.Fatalf("execution order = %v, want [start-frida-server frida-attach]", order)
	}
	content := resMap["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var toolOut map[string]any
	if err := json.Unmarshal([]byte(text), &toolOut); err != nil {
		t.Fatalf("decode tool output: %v (%s)", err, text)
	}
	if started, _ := toolOut["frida_started"].(bool); !started {
		t.Fatalf("expected frida_started=true, got %v", toolOut)
	}
	if int(toolOut["frida_server_pid"].(float64)) != 7777 {
		t.Fatalf("expected frida_server_pid=7777, got %v", toolOut)
	}
}

// ---------- frida-java-bridge (Frida 17) ----------

// writeNonEmptyFile creates p (and parents) with content, failing the test on error.
func writeNonEmptyFile(t *testing.T, p, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeFridaVenv creates <tmp>/venv/bin/{python3,frida-pm,frida-compile} so the
// sibling lookup in findFridaNodeTool resolves real files without a real venv.
func fakeFridaVenv(t *testing.T) (pythonPath, pmPath, compilePath string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "venv", "bin")
	pythonPath = writeNonEmptyFile(t, filepath.Join(bin, "python3"), "#!/bin/sh\n")
	pmPath = writeNonEmptyFile(t, filepath.Join(bin, "frida-pm"), "#!/bin/sh\n")
	compilePath = writeNonEmptyFile(t, filepath.Join(bin, "frida-compile"), "#!/bin/sh\n")
	return
}

// argAfter returns the argument following flag, or "".
func argAfter(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

// fakeBridgeBuildReply simulates frida-pm/frida-compile side effects inside
// req.WorkDir, and answers the frida version probe with version.
func fakeBridgeBuildReply(t *testing.T, pythonPath, pmPath, compilePath, version string, pmFails bool) func(ToolExecRequest) (ToolExecResult, error) {
	return func(req ToolExecRequest) (ToolExecResult, error) {
		switch req.Binary {
		case pythonPath:
			if len(req.Args) == 2 && req.Args[1] == fridaVersionPyOneLiner {
				return ToolExecResult{Stdout: version + "\n"}, nil
			}
		case pmPath:
			if pmFails {
				return ToolExecResult{ExitCode: 1, Stderr: "npm error getaddrinfo ENOTFOUND registry.npmjs.org\n"}, nil
			}
			if err := os.MkdirAll(filepath.Join(req.WorkDir, "node_modules", "frida-java-bridge"), 0o750); err != nil {
				t.Errorf("fake frida-pm: %v", err)
			}
			return ToolExecResult{Stdout: "✓ frida-java-bridge@7.1.0\n"}, nil
		case compilePath:
			out := argAfter(req.Args, "-o")
			if out == "" {
				return ToolExecResult{ExitCode: 2, Stderr: "missing -o"}, nil
			}
			writeNonEmptyFile(t, filepath.Join(req.WorkDir, out), "(()=>{globalThis.Java={available:true};})();\n")
			return ToolExecResult{}, nil
		}
		return ToolExecResult{ExitCode: 1}, nil
	}
}

func callsTo(calls []recordedExec, binary string) []recordedExec {
	var out []recordedExec
	for _, c := range calls {
		if c.Req.Binary == binary {
			out = append(out, c)
		}
	}
	return out
}

func TestLookupJavaBridgeBundlePriority(t *testing.T) {
	ws := t.TempDir()
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	cfg := Config{WorkspaceRoot: ws}

	cached := writeNonEmptyFile(t, filepath.Join(ws, javaBridgeDirName, javaBridgeBundleName), "cached")
	envBundle := writeNonEmptyFile(t, filepath.Join(t.TempDir(), "env.bundle.js"), "env")
	overrideBundle := writeNonEmptyFile(t, filepath.Join(t.TempDir(), "override.bundle.js"), "override")
	empty := writeNonEmptyFile(t, filepath.Join(t.TempDir(), "empty.js"), "")

	// 3. workspace cache only.
	t.Setenv(envFridaJavaBridge, "")
	if got := lookupJavaBridgeBundle(cfg, ProbeResult{}); got != cached {
		t.Fatalf("cache only: got %q, want %q", got, cached)
	}
	// 2. env beats cache; empty / missing env files are ignored.
	t.Setenv(envFridaJavaBridge, empty)
	if got := lookupJavaBridgeBundle(cfg, ProbeResult{}); got != cached {
		t.Fatalf("empty env file must be ignored: got %q", got)
	}
	t.Setenv(envFridaJavaBridge, filepath.Join(ws, "missing.js"))
	if got := lookupJavaBridgeBundle(cfg, ProbeResult{}); got != cached {
		t.Fatalf("missing env file must be ignored: got %q", got)
	}
	t.Setenv(envFridaJavaBridge, envBundle)
	if got := lookupJavaBridgeBundle(cfg, ProbeResult{}); got != envBundle {
		t.Fatalf("env: got %q, want %q", got, envBundle)
	}
	// 1. tools.json override (read from disk) beats env.
	cfgPath, err := toolsConfigPath(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc := emptyToolConfig()
	tc.Overrides[javaBridgeOverrideKey] = overrideBundle
	if err := tc.validate(); err != nil {
		t.Fatalf("tools.json override must pass validation: %v", err)
	}
	if err := saveToolConfig(cfgPath, tc); err != nil {
		t.Fatal(err)
	}
	if got := lookupJavaBridgeBundle(cfg, ProbeResult{}); got != overrideBundle {
		t.Fatalf("tools.json override: got %q, want %q", got, overrideBundle)
	}
	// An override pointing at an empty file falls through to env.
	tc.Overrides[javaBridgeOverrideKey] = empty
	if err := saveToolConfig(cfgPath, tc); err != nil {
		t.Fatal(err)
	}
	if got := lookupJavaBridgeBundle(cfg, ProbeResult{}); got != envBundle {
		t.Fatalf("empty override must fall through to env: got %q, want %q", got, envBundle)
	}

	// An existing bundle is returned without running anything, even on Frida 17 with Java targets.
	runner := &fridaFakeRunner{}
	got, warn := resolveOrPrepareJavaBridge(context.Background(), cfg, runner.run, ProbeResult{}, "/nonexistent/python3",
		javaBridgeNeed{HostFridaVersion: "17.9.11", HasJavaTargets: true})
	if got != envBundle || warn != "" {
		t.Fatalf("resolve existing: got (%q, %q), want (%q, \"\")", got, warn, envBundle)
	}
	if n := len(runner.snapshot()); n != 0 {
		t.Fatalf("existing bundle must not trigger commands, got %d", n)
	}
}

func TestResolveJavaBridgeAutoBuildsOnceForFrida17(t *testing.T) {
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	cfg := Config{WorkspaceRoot: ws}
	py, pm, compile := fakeFridaVenv(t)
	runner := &fridaFakeRunner{reply: fakeBridgeBuildReply(t, py, pm, compile, "17.9.11", false)}

	// Concurrent requests must serialize on the build mutex: exactly one
	// install + compile, and every caller gets the same cached bundle.
	const callers = 4
	var wg sync.WaitGroup
	paths := make([]string, callers)
	warns := make([]string, callers)
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Empty HostFridaVersion exercises the python version probe.
			paths[i], warns[i] = resolveOrPrepareJavaBridge(context.Background(), cfg, runner.run, ProbeResult{}, py,
				javaBridgeNeed{HasJavaTargets: true})
		}()
	}
	wg.Wait()

	want := filepath.Join(ws, javaBridgeDirName, javaBridgeBundleName)
	for i := range callers {
		if paths[i] != want || warns[i] != "" {
			t.Fatalf("caller %d: got (%q, %q), want (%q, \"\")", i, paths[i], warns[i], want)
		}
	}
	calls := runner.snapshot()
	pmCalls, compileCalls := callsTo(calls, pm), callsTo(calls, compile)
	if len(pmCalls) != 1 || len(compileCalls) != 1 {
		t.Fatalf("want exactly 1 frida-pm and 1 frida-compile call, got %d and %d", len(pmCalls), len(compileCalls))
	}
	bridgeDir := filepath.Join(ws, javaBridgeDirName)
	if r := pmCalls[0].Req; !slices.Equal(r.Args, []string{"install", "frida-java-bridge"}) || r.WorkDir != bridgeDir {
		t.Fatalf("frida-pm argv/cwd = %v in %q", r.Args, r.WorkDir)
	}
	if r := compileCalls[0].Req; r.WorkDir != bridgeDir || r.Args[0] != javaBridgeEntryName ||
		argAfter(r.Args, "-B") != "iife" || !slices.Contains(r.Args, "-S") || argAfter(r.Args, "-o") == "" {
		t.Fatalf("frida-compile must build an iife bundle from %s in %q, got %v", javaBridgeEntryName, r.WorkDir, r.Args)
	}
	if r := pmCalls[0].Req; r.Timeout <= 0 || r.Timeout > javaBridgeBuildTimeout {
		t.Fatalf("frida-pm timeout %v must be within the %v build budget", r.Timeout, javaBridgeBuildTimeout)
	}
	entry, err := os.ReadFile(filepath.Join(bridgeDir, javaBridgeEntryName))
	if err != nil || string(entry) != "import Java from \"frida-java-bridge\";\nglobalThis.Java = Java;\n" {
		t.Fatalf("entry = %q, err = %v", entry, err)
	}
	if _, err := os.Stat(filepath.Join(bridgeDir, javaBridgeBundleName+".tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary compile output must be renamed away, stat err = %v", err)
	}

	// Later requests hit the cache with zero commands.
	before := len(runner.snapshot())
	got, warn := resolveOrPrepareJavaBridge(context.Background(), cfg, runner.run, ProbeResult{}, py,
		javaBridgeNeed{HostFridaVersion: "17.9.11", HasJavaTargets: true})
	if got != want || warn != "" || len(runner.snapshot()) != before {
		t.Fatalf("cached resolve: got (%q, %q) with %d new calls", got, warn, len(runner.snapshot())-before)
	}
}

func TestResolveJavaBridgeSkipsInstallWhenNodeModulesPresent(t *testing.T) {
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, javaBridgeDirName, "node_modules", "frida-java-bridge"), 0o750); err != nil {
		t.Fatal(err)
	}
	py, pm, compile := fakeFridaVenv(t)
	runner := &fridaFakeRunner{reply: fakeBridgeBuildReply(t, py, pm, compile, "17.9.11", false)}
	got, warn := resolveOrPrepareJavaBridge(context.Background(), Config{WorkspaceRoot: ws}, runner.run, ProbeResult{}, py,
		javaBridgeNeed{HostFridaVersion: "17.9.11", HasJavaTargets: true})
	if got == "" || warn != "" {
		t.Fatalf("got (%q, %q)", got, warn)
	}
	calls := runner.snapshot()
	if len(callsTo(calls, pm)) != 0 || len(callsTo(calls, compile)) != 1 {
		t.Fatalf("want compile only, got calls %+v", calls)
	}
}

func TestResolveJavaBridgeNoBuildWhenNotNeeded(t *testing.T) {
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	py, pm, compile := fakeFridaVenv(t)
	cases := []struct {
		name string
		need javaBridgeNeed
	}{
		{"frida16 has built-in Java", javaBridgeNeed{HostFridaVersion: "16.5.9", HasJavaTargets: true}},
		{"native-only trace", javaBridgeNeed{HostFridaVersion: "17.9.11", HasJavaTargets: false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			runner := &fridaFakeRunner{reply: fakeBridgeBuildReply(t, py, pm, compile, "17.9.11", false)}
			got, warn := resolveOrPrepareJavaBridge(context.Background(), Config{WorkspaceRoot: ws}, runner.run, ProbeResult{}, py, tc.need)
			if got != "" || warn != "" {
				t.Fatalf("got (%q, %q), want empty", got, warn)
			}
			if n := len(runner.snapshot()); n != 0 {
				t.Fatalf("no commands expected, got %d", n)
			}
			if dirExists(filepath.Join(ws, javaBridgeDirName)) {
				t.Fatalf("bridge dir must not be created")
			}
		})
	}
}

func TestResolveJavaBridgeOfflineDegradesWithHint(t *testing.T) {
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	cfg := Config{WorkspaceRoot: ws}
	py, pm, compile := fakeFridaVenv(t)
	runner := &fridaFakeRunner{reply: fakeBridgeBuildReply(t, py, pm, compile, "17.9.11", true)}
	need := javaBridgeNeed{HostFridaVersion: "17.9.11", HasJavaTargets: true}

	got, warn := resolveOrPrepareJavaBridge(context.Background(), cfg, runner.run, ProbeResult{}, py, need)
	if got != "" {
		t.Fatalf("offline build must not return a bundle, got %q", got)
	}
	for _, want := range []string{"auto-build failed", "ENOTFOUND", "native tracing continues", envFridaJavaBridge} {
		if !strings.Contains(warn, want) {
			t.Fatalf("warning %q missing %q", warn, want)
		}
	}
	if len(callsTo(runner.snapshot(), compile)) != 0 {
		t.Fatalf("frida-compile must not run after frida-pm failed")
	}
	// Within the cooldown no new network attempt is made, but the hint stays visible.
	before := len(runner.snapshot())
	_, warn2 := resolveOrPrepareJavaBridge(context.Background(), cfg, runner.run, ProbeResult{}, py, need)
	if len(runner.snapshot()) != before || !strings.Contains(warn2, "retry suppressed") || !strings.Contains(warn2, envFridaJavaBridge) {
		t.Fatalf("cooldown: %d new calls, warning %q", len(runner.snapshot())-before, warn2)
	}
}

func TestResolveJavaBridgeMissingTools(t *testing.T) {
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	t.Setenv("PATH", t.TempDir()) // ensure PATH lookup cannot find real frida-pm
	py := writeNonEmptyFile(t, filepath.Join(t.TempDir(), "bin", "python3"), "#!/bin/sh\n")
	runner := &fridaFakeRunner{}
	got, warn := resolveOrPrepareJavaBridge(context.Background(), Config{WorkspaceRoot: t.TempDir()}, runner.run, ProbeResult{}, py,
		javaBridgeNeed{HostFridaVersion: "17.0.0", HasJavaTargets: true})
	if got != "" || !strings.Contains(warn, "frida-pm and frida-compile not found") || !strings.Contains(warn, envFridaJavaBridge) {
		t.Fatalf("got (%q, %q)", got, warn)
	}
}

// fridaTraceFakeReply serves the ensure/launch/trace commands for an already
// running frida-server and app, delegating anything else to extra.
func fridaTraceFakeReply(t *testing.T, hostVer string, traceOut string, captured *fridaTracePayload, mu *sync.Mutex, extra func(ToolExecRequest) (ToolExecResult, error)) func(ToolExecRequest) (ToolExecResult, error) {
	return func(req ToolExecRequest) (ToolExecResult, error) {
		joined := strings.Join(req.Args, " ")
		switch {
		case req.Binary == fakeFridaCLI && joined == "--version":
			return ToolExecResult{Stdout: hostVer + "\n"}, nil
		case req.Binary == fakeADB && strings.HasSuffix(joined, "getprop ro.product.cpu.abi"):
			return ToolExecResult{Stdout: "arm64-v8a\n"}, nil
		case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof frida-server"):
			return ToolExecResult{Stdout: "3300\n"}, nil
		case req.Binary == fakeADB && strings.HasSuffix(joined, "pidof com.xt.launcher"):
			return ToolExecResult{Stdout: "4346\n"}, nil
		case req.Binary == fakeADB && strings.Contains(joined, "readlink"):
			return ToolExecResult{Stdout: "/data/local/tmp/frida-server\n"}, nil
		case len(req.Args) == 2 && req.Args[0] == "-c" && req.Args[1] == fridaTracePythonScript:
			mu.Lock()
			defer mu.Unlock()
			if err := json.Unmarshal(req.Stdin, captured); err != nil {
				t.Errorf("python stdin not valid JSON: %v", err)
			}
			return ToolExecResult{Stdout: traceOut}, nil
		}
		if extra != nil {
			return extra(req)
		}
		return ToolExecResult{ExitCode: 1}, nil
	}
}

var bridgeTraceTargets = []FridaTraceTarget{
	{NodeID: "java:com.xt.launcher.MainActivity.onResume", Name: "com.xt.launcher.MainActivity.onResume", Lang: "java", Pkg: "com.xt.launcher"},
	{NodeID: "jni:libxt_guard.so!Java_com_xt_sign", Name: "libxt_guard.so!Java_com_xt_sign", Lang: "native", Pkg: "libxt_guard.so"},
}

func TestDeviceFridaTraceFrida17OfflineContinuesNative(t *testing.T) {
	t.Setenv(envFridaServerName, "")
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	ws := t.TempDir()
	py, pm, compile := fakeFridaVenv(t)

	var mu sync.Mutex
	var captured fridaTracePayload
	traceOut := `{"ok":true,"hooked_count":4,"java_hooked_count":0,"java_bridge_ready":false,` +
		`"hits":[{"node_id":"jni:libxt_guard.so!Java_com_xt_sign","name":"libxt_guard.so!Java_com_xt_sign","hit_count":2}],` +
		`"warnings":["Java bridge not loaded (Frida 17 needs frida-java-bridge; set REVLAB_FRIDA_JAVA_BRIDGE); java targets skipped"]}`
	runner := &fridaFakeRunner{}
	runner.reply = fridaTraceFakeReply(t, "17.9.11", traceOut, &captured, &mu, fakeBridgeBuildReply(t, py, pm, compile, "17.9.11", true))
	toolPaths := map[string]string{"adb": fakeADB, "frida": fakeFridaCLI}
	srv := newFridaTestServer(t, runner, ws, py, toolPaths)

	rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/trace", "test-tok",
		FridaTraceRequest{Package: "com.xt.launcher", DurationSec: 3, Targets: bridgeTraceTargets})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (bridge failure must not block); body=%s", rec.Code, rec.Body.String())
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %v", body)
	}
	if ready, present := body["java_bridge_ready"]; !present || ready != false {
		t.Fatalf("java_bridge_ready = %v (present=%v), want explicit false", ready, present)
	}
	warnings, _ := body["warnings"].([]any)
	if len(warnings) < 2 || !strings.Contains(warnings[0].(string), "auto-build failed") || !strings.Contains(warnings[0].(string), envFridaJavaBridge) {
		t.Fatalf("host build warning must come first, got %v", warnings)
	}
	if len(callsTo(runner.snapshot(), pm)) != 1 {
		t.Fatalf("frida-pm should be attempted exactly once")
	}
	mu.Lock()
	defer mu.Unlock()
	if captured.JavaBridgePath != "" || len(captured.Targets) != 2 || captured.Targets[1].Lang != "native" {
		t.Fatalf("trace config must keep native target and omit bridge path: %+v", captured)
	}
}

func TestDeviceFridaTracePassesEnvBridgeAndReportsJavaHooks(t *testing.T) {
	t.Setenv(envFridaServerName, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	bundle := writeNonEmptyFile(t, filepath.Join(t.TempDir(), "jb.js"), "(()=>{})();\n")
	t.Setenv(envFridaJavaBridge, bundle)

	var mu sync.Mutex
	var captured fridaTracePayload
	traceOut := `{"ok":true,"hooked_count":5,"java_hooked_count":2,"java_bridge_ready":true,` +
		`"hits":[{"node_id":"java:com.xt.launcher.MainActivity.onResume","name":"com.xt.launcher.MainActivity.onResume","hit_count":1,"sample_args":"","sample_ret":""}]}`
	runner := &fridaFakeRunner{}
	runner.reply = fridaTraceFakeReply(t, "17.9.11", traceOut, &captured, &mu, nil)
	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)

	rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/trace", "test-tok",
		FridaTraceRequest{Package: "com.xt.launcher", DurationSec: 3, Targets: bridgeTraceTargets})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if ready, _ := body["java_bridge_ready"].(bool); !ready {
		t.Fatalf("java_bridge_ready = %v, want true", body["java_bridge_ready"])
	}
	if int(body["hooked_count"].(float64)) != 5 || int(body["java_hooked_count"].(float64)) != 2 {
		t.Fatalf("hooked_count/java_hooked_count = %v/%v, want 5/2", body["hooked_count"], body["java_hooked_count"])
	}
	if _, present := body["warnings"]; present {
		t.Fatalf("no warnings expected, got %v", body["warnings"])
	}
	mu.Lock()
	defer mu.Unlock()
	if captured.JavaBridgePath != bundle {
		t.Fatalf("java_bridge_path = %q, want %q", captured.JavaBridgePath, bundle)
	}
}

func TestTraceRejectsUnsupportedOptionsBeforeRunningTools(t *testing.T) {
	runner := &fridaFakeRunner{}
	srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
	for _, req := range []FridaTraceRequest{
		{Mode: "spawn"}, {Mode: "other"}, {DiffPhase: "other"},
	} {
		req.Package = "com.example.app"
		rec, _ := doJSON(t, srv, http.MethodPost, "/v1/devices/emulator-5554/frida/trace", "test-tok", req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%+v: got %d, want 400", req, rec.Code)
		}
	}
	if n := len(runner.snapshot()); n != 0 {
		t.Fatalf("ran %d commands for invalid options", n)
	}
}

func TestTracePhaseMetadata(t *testing.T) {
	t.Setenv(envFridaServerName, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	for _, tc := range []struct {
		mode, phase, output string
		status              int
	}{
		{"", "", `{"ok":true,"hits":[]}`, http.StatusOK},
		{"attach", "baseline", `{"ok":true,"hits":[]}`, http.StatusOK},
		{"", "triggered", `{"ok":false,"error":"test failure"}`, http.StatusBadGateway},
	} {
		var captured fridaTracePayload
		var mu sync.Mutex
		runner := &fridaFakeRunner{}
		runner.reply = fridaTraceFakeReply(t, "16.6.0", tc.output, &captured, &mu, nil)
		srv := newFridaTestServer(t, runner, "", fakeFridaPy, nil)
		req := FridaTraceRequest{Package: "com.xt.launcher", Mode: tc.mode, DiffPhase: tc.phase, DurationSec: 3}
		rec, body := doJSON(t, srv, http.MethodPost, "/v1/devices/127.0.0.1:26688/frida/trace", "test-tok", req)
		phase, present := body["diff_phase"]
		if rec.Code != tc.status || present != (tc.phase != "") || (present && phase != tc.phase) {
			t.Errorf("phase %q: got %d %s", tc.phase, rec.Code, rec.Body.String())
		}
	}
}

func TestParseFridaTraceOutputBackwardCompatible(t *testing.T) {
	// Output from an agent that predates the Java bridge fields still parses.
	out, err := parseFridaTraceOutput(`{"ok":true,"hooked_count":3,"hits":[]}`)
	if err != nil || !out.OK || out.HookedCount != 3 || out.JavaBridgeReady || out.JavaHookedCount != 0 {
		t.Fatalf("got %+v, %v", out, err)
	}
}

// hostPythonForTest finds a python3 for syntax checks; it never needs frida.
func hostPythonForTest(t *testing.T) string {
	t.Helper()
	if p := envValue(envRevlabPython); p != "" && fileExists(p) {
		return p
	}
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("python3 not available; embedded script AST check skipped")
	return ""
}

func TestEmbeddedFridaPythonScriptsParse(t *testing.T) {
	py := hostPythonForTest(t)
	for name, src := range map[string]string{
		"trace":        fridaTracePythonScript,
		"connectivity": fridaConnectivityPythonScript,
	} {
		cmd := exec.Command(py, "-I", "-c", "import ast, sys; ast.parse(sys.stdin.read())")
		cmd.Stdin = strings.NewReader(src)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s script failed ast.parse: %v\n%s", name, err, out)
		}
	}
	for _, needle := range []string{"java_bridge_path", "JAVA_BRIDGE_MAX_BYTES = 10 * 1024 * 1024", "java_hooked_count", "java_bridge_ready", "ov.apply(this, arguments)"} {
		if !strings.Contains(fridaTracePythonScript, needle) {
			t.Fatalf("trace script missing %q", needle)
		}
	}
}

// TestJavaBridgeLiveBuild runs the real frida-pm + frida-compile once when
// REVLAB_JAVA_BRIDGE_LIVE=1 and REVLAB_PYTHON points at a Frida 17 venv.
// It needs network access, so it is opt-in.
func TestJavaBridgeLiveBuild(t *testing.T) {
	if os.Getenv("REVLAB_JAVA_BRIDGE_LIVE") != "1" {
		t.Skip("set REVLAB_JAVA_BRIDGE_LIVE=1 and REVLAB_PYTHON=<frida17 venv python> to run")
	}
	t.Setenv(envFridaJavaBridge, "")
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	py := envValue(envRevlabPython)
	ws := t.TempDir()
	got, warn := resolveOrPrepareJavaBridge(context.Background(), Config{WorkspaceRoot: ws}, runCommand, ProbeResult{}, py,
		javaBridgeNeed{HasJavaTargets: true})
	if got == "" {
		t.Fatalf("live build failed: %s", warn)
	}
	head, err := readFileHead(got, 8)
	if err != nil || strings.HasPrefix(string(head), "📦") {
		t.Fatalf("bundle must be iife, head=%q err=%v", head, err)
	}
	t.Logf("built %s", got)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
