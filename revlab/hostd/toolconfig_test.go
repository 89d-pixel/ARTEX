package hostd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

func configTestBinary(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func configFixture(t *testing.T) Config {
	t.Helper()
	clearProbeEnv(t)
	t.Setenv("REVLAB_TOOLS_CONFIG", "")
	root := t.TempDir()
	auto := configTestBinary(t, root, "auto")
	return Config{WorkspaceRoot: root, Token: "test-token", Prober: func(context.Context, Config) ProbeResult {
		return ProbeResult{Host: revlab.HostNode{OS: hostOSValue(), Online: true, Tools: []string{"ida"}}, ToolPaths: map[string]string{"ida": auto}, ProbedAt: time.Now()}
	}}
}

func TestToolConfigPriority(t *testing.T) {
	cfg := configFixture(t)
	dir := cfg.WorkspaceRoot
	c := emptyToolConfig()
	check := func(source, path string) {
		t.Helper()
		res := probeWithConfig(t.Context(), cfg, c)
		if res.Sources["ida"] != source || res.ToolPaths["ida"] != path || res.Host.HasTool("ida") != (path != "") {
			t.Fatalf("want %s %q, got %+v", source, path, res)
		}
	}
	check("auto_probe", configTestBinary(t, dir, "auto"))
	process := configTestBinary(t, dir, "process")
	t.Setenv(envIDAPath, process)
	check("env", process)
	c.Env[envIDAPath] = configTestBinary(t, dir, "env")
	check("env", c.Env[envIDAPath])
	c.Overrides["ida"] = configTestBinary(t, dir, "override")
	check("override", c.Overrides["ida"])
	c.Overrides["ida"] = filepath.Join(dir, "missing")
	check("override", "")
	if os.Getenv(envIDAPath) != process {
		t.Fatal("process environment was mutated")
	}
	t.Setenv("REVLAB_TOOLS_CONFIG", process)
	if p, _ := toolsConfigPath(cfg); p != process {
		t.Fatal(p)
	}
	cfg.ToolsConfigPath = filepath.Join(dir, "explicit.json")
	if p, _ := toolsConfigPath(cfg); p != cfg.ToolsConfigPath {
		t.Fatal(p)
	}
}

func TestToolConfigOverrides(t *testing.T) {
	cfg := configFixture(t)
	c := emptyToolConfig()
	for _, id := range strings.Fields("ida neverd ghidra jadx apktool aapt2 adb scrcpy frida unicorn python3 r2 yara upx lldb x64dbg windbg mumu avd unidbg") {
		c.Overrides[id] = configTestBinary(t, cfg.WorkspaceRoot, id)
	}
	res := probeWithConfig(t.Context(), cfg, c)
	for id, p := range c.Overrides {
		if res.ToolPaths[id] != p || res.Sources[id] != "override" {
			t.Errorf("missing override %s: %+v", id, res)
		}
	}
	for alias, id := range toolAliases {
		if res.ToolPaths[id] != res.ToolPaths[alias] || !res.Host.HasTool(id) {
			t.Errorf("alias %s -> %s not resolved", alias, id)
		}
	}
	if res.PythonPath != c.Overrides["python3"] {
		t.Fatal(res.PythonPath)
	}
}

func configHTTP(s *Server, method, url, body, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestToolConfigPersistence(t *testing.T) {
	cfg := configFixture(t)
	bin := configTestBinary(t, cfg.WorkspaceRoot, "example")
	calls := 0
	cfg.CommandRunner = func(ctx context.Context, r ToolExecRequest) (ToolExecResult, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok || r.Timeout != 3*time.Second || r.Binary != bin || strings.Join(r.Args, " ") != "--version" {
			t.Fatalf("unexpected probe %+v", r)
		}
		return ToolExecResult{Stdout: "Example 2.0\r\nignored"}, nil
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const route = "/v1/config/tools"
	for _, method := range []string{"GET", "PUT"} {
		if w := configHTTP(s, method, route, "{}", "wrong"); w.Code != 401 {
			t.Fatalf("unauthorized %s: %d", method, w.Code)
		}
	}
	c := emptyToolConfig()
	c.Env[envNeverDPath] = bin
	c.CustomTools = []CustomToolSpec{{ID: "example", Name: "Example", Category: "custom", Binary: bin, VersionArgs: []string{"--version"}, ReadOnly: true}, {ID: "absent", Name: "Missing", Binary: filepath.Join(cfg.WorkspaceRoot, "missing"), Available: true, DetectedVersion: "forged"}}
	data, _ := json.Marshal(c)
	put := configHTTP(s, "PUT", route, string(data), cfg.Token)
	if put.Code != 200 {
		t.Fatalf("PUT: %d %s", put.Code, put.Body)
	}
	if get := configHTTP(s, "GET", route, "", cfg.Token); get.Body.String() != put.Body.String() || calls != 1 {
		t.Fatalf("GET: %s calls=%d", get.Body, calls)
	}
	snap := s.Snapshot()
	if !snap.Host.HasTool("example") || snap.ToolPaths["example"] != bin || snap.CustomTools[0].DetectedVersion != "Example 2.0" || snap.Host.HasTool("absent") || snap.CustomTools[1].Error == "" || snap.Sources["neverd"] != "env" {
		t.Fatalf("bad snapshot %+v", snap)
	}
	path := filepath.Join(cfg.WorkspaceRoot, "tools.json")
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
	disk, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(disk), "Example 2.0") || strings.Contains(string(disk), "forged") {
		t.Fatalf("disk: %s %v", disk, err)
	}
	s, err = NewServer(cfg)
	if err != nil || calls != 2 {
		t.Fatalf("reload: %v calls=%d", err, calls)
	}
	w := configHTTP(s, "GET", "/v1/doctor", "", cfg.Token)
	var report HostDoctorResponse
	if err = json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, ch := range report.Checks {
		switch ch.ID {
		case "example", "neverd":
			found[ch.ID] = ch.Status == revlab.CheckOK && ch.DetectedPath == bin
		case "absent":
			found[ch.ID] = ch.Status == revlab.CheckOptionalAbsent && strings.Contains(ch.Error, "missing")
		}
	}
	if !found["example"] || !found["absent"] || !found["neverd"] {
		t.Fatalf("doctor: %+v", found)
	}
	if err = os.WriteFile(path, []byte(`{"bad":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if snap := s.RefreshProbe(t.Context()); snap.ConfigError == "" || !s.Snapshot().Host.HasTool("example") {
		t.Fatal("bad refresh lost last good snapshot")
	}
	if err = os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if s.RefreshProbe(t.Context()).Host.HasTool("example") {
		t.Fatal("removed tool survived refresh")
	}
}

func TestToolConfigRejectsInvalid(t *testing.T) {
	cfg := configFixture(t)
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bad := []string{`null`, `{} {}`, `{"unexpected":0}`, `{"overrides":{"Bad/id":"/tmp/foo"}}`, `{"custom_tools":[{"name":"a","id":"bad/id","binary":"x"}]}`, `{"custom_tools":[{"name":"a","id":"x","binary":"x"},{"name":"a","id":"x","binary":"y"}]}`, `{"custom_tools":[{"name":"a","id":"x","binary":"x","version_args":["-c","echo"]}]}`, `{"custom_tools":[{"name":"a","id":"x","binary":"x","version_args":["--version;bad"]}]}`}
	for _, k := range strings.Fields("LD_PRELOAD DYLD_INSERT_LIBRARIES PATH REVLAB_HOSTD_TOKEN PYTHONPATH") {
		bad = append(bad, fmt.Sprintf(`{"env":{%q:%q}}`, k, cfg.WorkspaceRoot))
	}
	for _, p := range []string{"foo;bar", "foo|bar", "foo\nbar", "foo\x00bar", "foo\rbar", "../foo", "$(foo)"} {
		b, _ := json.Marshal(p)
		bad = append(bad, fmt.Sprintf(`{"custom_tools":[{"name":"a","id":"x","binary":%s}]}`, b))
	}
	for _, body := range bad {
		if w := configHTTP(s, "PUT", "/v1/config/tools", body, cfg.Token); w.Code != 400 {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	if w := configHTTP(s, "PUT", "/v1/config/tools", "{}"+strings.Repeat(" ", 256<<10), cfg.Token); w.Code != 413 {
		t.Fatal(w.Code)
	}
	if _, err := os.Stat(s.Config().ToolsConfigPath); !os.IsNotExist(err) {
		t.Fatal("invalid request persisted")
	}
}

func TestToolConfigConcurrentRefresh(t *testing.T) {
	cfg := configFixture(t)
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		p := configTestBinary(t, cfg.WorkspaceRoot, fmt.Sprint(i))
		wg.Go(func() {
			body := fmt.Sprintf(`{"overrides":{"ida":%q}}`, p)
			w := configHTTP(s, "PUT", "/v1/config/tools", body, cfg.Token)
			var res ProbeResult
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || res.ToolPaths["ida"] != p {
				t.Errorf("inconsistent PUT response: %s", w.Body)
			}
			s.RefreshProbe(t.Context())
		})
	}
	wg.Wait()
	c, err := loadToolConfig(s.Config().ToolsConfigPath)
	if err != nil || c.Overrides["ida"] != s.Snapshot().ToolPaths["ida"] {
		t.Fatalf("disk/cache mismatch: %v", err)
	}
}
