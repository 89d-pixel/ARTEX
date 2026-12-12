package hostd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

// clearProbeEnv blanks every variable the probe honours so the developer's
// own shell (an active venv, ANDROID_HOME, ...) cannot leak into a test.
func clearProbeEnv(t *testing.T) {
	t.Helper()
	for _, name := range probeEnvVars {
		t.Setenv(name, "")
	}
}

func touchFile(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func envBinDir(root string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(root, "Scripts")
	}
	return filepath.Join(root, "bin")
}

func TestSelectPythonPrecedence(t *testing.T) {
	clearProbeEnv(t)
	emptyPath := t.TempDir()
	t.Setenv("PATH", emptyPath) // no system python may win by accident
	root := t.TempDir()
	const py = "python3"

	explicit := touchFile(t, filepath.Join(root, "explicit", py))
	venv := filepath.Join(root, "venv")
	venvPy := touchFile(t, filepath.Join(envBinDir(venv), py))
	conda := filepath.Join(root, "conda")
	condaPy := touchFile(t, filepath.Join(envBinDir(conda), py))

	var probed []string
	noMods := func(p string) map[string]bool { probed = append(probed, p); return map[string]bool{} }

	t.Run("REVLAB_PYTHON beats active envs", func(t *testing.T) {
		t.Setenv(envRevlabPython, explicit)
		t.Setenv(envVirtualEnv, venv)
		t.Setenv(envCondaPrefix, conda)
		probed = nil
		if got, _ := selectPython(noMods, []string{py}, ""); got != explicit {
			t.Fatalf("selectPython = %q, want REVLAB_PYTHON %q", got, explicit)
		}
		if len(probed) != 1 {
			t.Fatalf("explicit choice must not probe other interpreters, probed %v", probed)
		}
	})
	t.Run("stale REVLAB_PYTHON falls through to VIRTUAL_ENV", func(t *testing.T) {
		t.Setenv(envRevlabPython, filepath.Join(root, "gone", py))
		t.Setenv(envVirtualEnv, venv)
		t.Setenv(envCondaPrefix, conda)
		if got, _ := selectPython(noMods, []string{py}, ""); got != venvPy {
			t.Fatalf("selectPython = %q, want VIRTUAL_ENV %q", got, venvPy)
		}
	})
	t.Run("CONDA_PREFIX used when it is the only active env", func(t *testing.T) {
		t.Setenv(envCondaPrefix, conda)
		if got, _ := selectPython(noMods, []string{py}, ""); got != condaPy {
			t.Fatalf("selectPython = %q, want CONDA_PREFIX %q", got, condaPy)
		}
	})

	home := t.TempDir()
	plain := touchFile(t, filepath.Join(root, "usr-local-bin", py))
	reEnv := touchFile(t, filepath.Join(envBinDir(filepath.Join(home, ".venvs", "a-reverse")), py))
	touchFile(t, filepath.Join(envBinDir(filepath.Join(home, ".venvs", "z-web")), py))
	fridaOnly := func(p string) map[string]bool { return map[string]bool{"frida": p == reEnv} }

	t.Run("discovered interpreter with RE modules wins over earlier plain ones", func(t *testing.T) {
		got, mods := selectPython(fridaOnly, []string{py}, home, filepath.Dir(plain))
		if got != reEnv || !mods["frida"] {
			t.Fatalf("selectPython = %q %v, want the ~/.venvs env with frida %q", got, mods, reEnv)
		}
	})
	t.Run("no RE modules anywhere: first candidate, standard dirs before ~/.venvs", func(t *testing.T) {
		if got, _ := selectPython(noMods, []string{py}, home, filepath.Dir(plain)); got != plain {
			t.Fatalf("selectPython = %q, want %q", got, plain)
		}
	})
	t.Run("nothing found", func(t *testing.T) {
		got, mods := selectPython(noMods, []string{py}, t.TempDir())
		if got != "" || mods == nil || len(mods) != 0 {
			t.Fatalf("selectPython = %q %v, want empty path and empty non-nil map", got, mods)
		}
	})
}

func TestIDAAndX64dbgFromEnv(t *testing.T) {
	clearProbeEnv(t)
	root := t.TempDir()
	idat := "idat64"
	if runtime.GOOS == "windows" {
		idat = "idat64.exe"
	}

	if got := idaFromEnv(); got != "" {
		t.Fatalf("idaFromEnv with REVLAB_IDA_PATH unset = %q", got)
	}
	bin := touchFile(t, filepath.Join(root, "bin-only", idat))
	installDir := filepath.Dir(touchFile(t, filepath.Join(root, "ida-9.1", idat)))
	app := filepath.Join(root, "IDA Professional 9.1.app")
	appBin := touchFile(t, filepath.Join(app, "Contents", "MacOS", idat))
	for name, tc := range map[string]struct{ env, want string }{
		"binary":      {bin, bin},
		"install dir": {installDir, filepath.Join(installDir, idat)},
		"app bundle":  {app, appBin},
		"missing":     {filepath.Join(root, "nope"), ""},
	} {
		t.Setenv(envIDAPath, tc.env)
		if got := idaFromEnv(); got != tc.want {
			t.Errorf("REVLAB_IDA_PATH=%s (%s): idaFromEnv = %q, want %q", tc.env, name, got, tc.want)
		}
	}

	x64root := filepath.Join(root, "x64dbg")
	x64 := touchFile(t, filepath.Join(x64root, "release", "x64", "x64dbg.exe"))
	t.Setenv(envX64dbgPath, x64root)
	if got := x64dbgFromEnv(); got != x64 {
		t.Fatalf("REVLAB_X64DBG_PATH=dir: x64dbgFromEnv = %q, want %q", got, x64)
	}
	t.Setenv(envX64dbgPath, x64)
	if got := x64dbgFromEnv(); got != x64 {
		t.Fatalf("REVLAB_X64DBG_PATH=exe: x64dbgFromEnv = %q, want %q", got, x64)
	}
	t.Setenv(envX64dbgPath, filepath.Join(root, "empty"))
	if got := x64dbgFromEnv(); got != "" {
		t.Fatalf("REVLAB_X64DBG_PATH=missing: x64dbgFromEnv = %q, want empty", got)
	}
}

func TestAndroidAndIDAUserDirsFromEnv(t *testing.T) {
	clearProbeEnv(t)
	if got := androidSDKRoot("/default/sdk"); got != "/default/sdk" {
		t.Fatalf("androidSDKRoot default = %q", got)
	}
	t.Setenv(envAndroidSDKRoot, "/legacy/sdk")
	if got := androidSDKRoot("/default/sdk"); got != "/legacy/sdk" {
		t.Fatalf("ANDROID_SDK_ROOT ignored: %q", got)
	}
	t.Setenv(envAndroidHome, "/preferred/sdk")
	if got := androidSDKRoot("/default/sdk"); got != "/preferred/sdk" {
		t.Fatalf("ANDROID_HOME must beat ANDROID_SDK_ROOT: %q", got)
	}

	home := t.TempDir()
	if got, want := androidAVDDir(home), filepath.Join(home, ".android", "avd"); got != want {
		t.Fatalf("androidAVDDir default = %q, want %q", got, want)
	}
	if got := androidAVDDir(""); got != "" {
		t.Fatalf("androidAVDDir without home = %q, want empty (never a relative path)", got)
	}
	t.Setenv(envAndroidUser, "/srv/android-user")
	if got, want := androidAVDDir(home), filepath.Join("/srv/android-user", "avd"); got != want {
		t.Fatalf("ANDROID_USER_HOME: %q, want %q", got, want)
	}
	t.Setenv(envAndroidAVDHome, "/srv/avds")
	if got := androidAVDDir(home); got != "/srv/avds" {
		t.Fatalf("ANDROID_AVD_HOME must win: %q", got)
	}

	if got := idaUserDir("/default/.idapro"); got != "/default/.idapro" {
		t.Fatalf("idaUserDir default = %q", got)
	}
	t.Setenv(envIDAUsr, "/first/idausr"+string(filepath.ListSeparator)+"/second")
	if got := idaUserDir("/default/.idapro"); got != "/first/idausr" {
		t.Fatalf("IDAUSR path list: idaUserDir = %q, want first entry", got)
	}
}

func TestGhidraHeadlessResolution(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	older := touchFile(t, filepath.Join(root, "ghidra_11.0_PUBLIC", "support", "analyzeHeadless"))
	newer := touchFile(t, filepath.Join(root, "ghidra_11.3_PUBLIC", "support", "analyzeHeadless"))
	glob := []string{filepath.Join(root, "ghidra_*", "support", "analyzeHeadless")}

	if got := ghidraHeadless("analyzeHeadless", glob); got != newer {
		t.Fatalf("glob: ghidraHeadless = %q, want newest %q", got, newer)
	}
	t.Setenv(envGhidraDir, filepath.Join(root, "ghidra_11.0_PUBLIC"))
	if got := ghidraHeadless("analyzeHeadless", glob); got != older {
		t.Fatalf("GHIDRA_INSTALL_DIR must beat globs: %q, want %q", got, older)
	}
	t.Setenv(envGhidraDir, filepath.Join(root, "not-installed"))
	if got := ghidraHeadless("analyzeHeadless", glob); got != newer {
		t.Fatalf("stale GHIDRA_INSTALL_DIR must fall back to globs: %q", got)
	}
	onPath := touchFile(t, filepath.Join(root, "pathdir", "analyzeHeadless"))
	if got := ghidraHeadless("analyzeHeadless", nil, filepath.Dir(onPath)); got != onPath {
		t.Fatalf("search dirs fallback: %q, want %q", got, onPath)
	}
}

func TestProbeEnvSnapshotListsOnlyPathVars(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv("REVLAB_HOSTD_TOKEN", "hostd-secret-token")
	t.Setenv("ARTEX_REVLAB_HOSTD_TOKEN", "server-secret-token")
	t.Setenv(envRevlabPython, "/opt/re/bin/python3")
	t.Setenv(envAndroidHome, "  /opt/android-sdk  ")

	snap := probeEnvSnapshot()
	if snap[envRevlabPython] != "/opt/re/bin/python3" || snap[envAndroidHome] != "/opt/android-sdk" {
		t.Fatalf("snapshot = %v, want trimmed REVLAB_PYTHON and ANDROID_HOME", snap)
	}
	if _, ok := snap[envVirtualEnv]; ok {
		t.Fatalf("unset vars must be omitted: %v", snap)
	}
	raw, _ := json.Marshal(snap)
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "TOKEN") {
		t.Fatalf("env snapshot leaked a token: %s", raw)
	}
}

func TestDoctorToolPathsKeyedByCatalogID(t *testing.T) {
	got := doctorToolPaths(ProbeResult{
		Host: revlab.HostNode{Tools: []string{"adb", "avd", "frida", "ida"}},
		ToolPaths: map[string]string{
			"adb":          "/sdk/platform-tools/adb",
			"avd_dir":      "/home/u/.android/avd",
			"avd_emulator": "/sdk/emulator/emulator",
			"frida_python": "/venv/bin/python3",
			"ida_lib":      "/ida/libidalib.dylib",
			"ida":          "/ida/idat",
		},
	})
	want := map[string]string{
		"adb":   "/sdk/platform-tools/adb",
		"avd":   "/sdk/emulator/emulator", // executable beats the AVD data dir
		"frida": "/venv/bin/python3",
		"ida":   "/ida/idat", // exact key is never overridden by ida_lib
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("doctorToolPaths[%q] = %q, want %q", k, got[k], v)
		}
	}
	if got["avd_dir"] == "" {
		t.Errorf("original fine-grained keys must be kept: %v", got)
	}
}

func TestDoctorEndpoint(t *testing.T) {
	clearProbeEnv(t)
	t.Setenv(envAndroidHome, "/opt/android-sdk")
	t.Setenv("REVLAB_HOSTD_TOKEN", "must-not-appear")
	var probes atomic.Int32
	srv, err := NewServer(Config{
		HostID: "doc-host", HostName: "Doctor Host", ListenAddr: "127.0.0.1:9100",
		Token: "tok", WorkspaceRoot: t.TempDir(),
		Prober: func(_ context.Context, cfg Config) ProbeResult {
			probes.Add(1)
			return ProbeResult{
				Host: revlab.HostNode{ID: cfg.HostID, Name: cfg.HostName, OS: revlab.HostDarwin, Arch: revlab.ArchARM64,
					Online: true, Tools: []string{"adb", "avd", "frida"}},
				ToolPaths: map[string]string{
					"adb": "/opt/android-sdk/platform-tools/adb", "avd_emulator": "/opt/android-sdk/emulator/emulator",
					"frida_python": "/venv/bin/python3",
				},
				PythonPath: "/venv/bin/python3",
				ProbedAt:   time.Now().UTC(),
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, token string) (*httptest.ResponseRecorder, HostDoctorResponse) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "127.0.0.1:9100"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		var out HostDoctorResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	if rec, _ := get("/v1/doctor", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/doctor without token = %d, want 401 (it lists install paths)", rec.Code)
	}
	if rec, _ := get("/v1/doctor", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/doctor with wrong token = %d, want 401", rec.Code)
	}

	rec, rep := get("/v1/doctor", "tok")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/doctor = %d %s", rec.Code, rec.Body.String())
	}
	if rep.HostID != "doc-host" || rep.OS != revlab.HostDarwin || !rep.Online {
		t.Fatalf("report header = %+v", rep.DoctorReport)
	}
	checks := map[string]revlab.DoctorCheckResult{}
	for _, c := range rep.Checks {
		checks[c.ID] = c
	}
	if c := checks["adb"]; c.Status != revlab.CheckOK || c.DetectedPath != "/opt/android-sdk/platform-tools/adb" {
		t.Errorf("adb check = %+v", c)
	}
	if c := checks["android-emulator"]; c.Status != revlab.CheckOK || c.DetectedPath != "/opt/android-sdk/emulator/emulator" {
		t.Errorf("android-emulator check = %+v (avd path must be resolved from avd_emulator)", c)
	}
	if c := checks["artex-mitm-ca"]; c.Status == revlab.CheckOK {
		t.Errorf("CA must not be ok unless the server vouches for it: %+v", c)
	}
	if _, ok := checks["x64dbg"]; ok {
		t.Errorf("x64dbg is Windows-only, must not be scored on darwin")
	}
	if rep.ScorePercent <= 0 || rep.ScorePercent >= 100 || rep.ReadyCount != 3 {
		t.Errorf("score = %d%% ready=%d, want 3 ready and a partial score", rep.ScorePercent, rep.ReadyCount)
	}
	if rep.Env[envAndroidHome] != "/opt/android-sdk" || len(rep.EnvVars) != len(probeEnvVars) {
		t.Errorf("env = %v vars = %v", rep.Env, rep.EnvVars)
	}
	if strings.Contains(rec.Body.String(), "must-not-appear") {
		t.Fatalf("doctor response leaked REVLAB_HOSTD_TOKEN")
	}

	_, withCA := get("/v1/doctor?ca_cert_ready=1", "tok")
	if withCA.ReadyCount != rep.ReadyCount+1 {
		t.Errorf("ca_cert_ready=1: ready %d, want %d", withCA.ReadyCount, rep.ReadyCount+1)
	}

	before := probes.Load()
	get("/v1/doctor", "tok")
	if probes.Load() != before {
		t.Errorf("plain GET must use the cached probe")
	}
	get("/v1/doctor?refresh=1", "tok")
	if probes.Load() != before+1 {
		t.Errorf("refresh=1 must re-probe once, probes %d -> %d", before, probes.Load())
	}
}
