package hostd

// Environment-first tool discovery shared by probe_darwin.go, probe_linux.go
// and probe_windows.go. Resolution order for every tool is:
//
//  1. an explicit environment variable (REVLAB_PYTHON, REVLAB_IDA_PATH, ...),
//  2. the active Python environment (VIRTUAL_ENV, then CONDA_PREFIX),
//  3. vendor-standard install locations and PATH,
//  4. legacy per-developer locations, kept only as last-resort fallbacks.
//
// Nothing here may assume a particular user's home directory layout.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	envRevlabPython   = "REVLAB_PYTHON"      // absolute path to the python interpreter with frida/unicorn/androguard
	envVirtualEnv     = "VIRTUAL_ENV"        // set by `source venv/bin/activate`
	envCondaPrefix    = "CONDA_PREFIX"       // set by `conda activate`
	envAndroidHome    = "ANDROID_HOME"       // Android SDK root (preferred)
	envAndroidSDKRoot = "ANDROID_SDK_ROOT"   // Android SDK root (deprecated alias)
	envAndroidAVDHome = "ANDROID_AVD_HOME"   // AVD profile dir override
	envAndroidUser    = "ANDROID_USER_HOME"  // replaces ~/.android when set
	envGhidraDir      = "GHIDRA_INSTALL_DIR" // Ghidra root containing support/analyzeHeadless
	envIDAPath        = "REVLAB_IDA_PATH"    // idat/idat64 binary, IDA install dir, or IDA .app bundle
	envX64dbgPath     = "REVLAB_X64DBG_PATH" // x64dbg.exe/x96dbg.exe or the x64dbg install dir
	envNeverDPath     = "REVLAB_NEVERD_PATH" // neverd CLI binary or NeverD build/install dir
	envUnidbgHome     = "UNIDBG_HOME"        // unidbg checkout
	envIDAUsr         = "IDAUSR"             // IDA user dir (plugins); may be a path list
)

// probeEnvVars are the variables the probe honours; GET /v1/doctor reports
// which of them are set so an operator can see why a tool was (not) found.
var probeEnvVars = []string{
	envRevlabPython, envVirtualEnv, envCondaPrefix,
	envAndroidHome, envAndroidSDKRoot, envAndroidAVDHome, envAndroidUser,
	envGhidraDir, envIDAPath, envX64dbgPath, envNeverDPath, envUnidbgHome, envIDAUsr,
}

func envValue(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

// idaUserDir returns the IDA user directory holding plugins/: the first entry
// of IDAUSR (IDA accepts a path list there), else the per-OS default.
func idaUserDir(defaultDir string) string {
	return probeEnv(nil).idaUserDir(defaultDir)
}

// Each probe has its own overlay. Never change the daemon's process environment.
type probeEnv map[string]string

func (e probeEnv) get(key string) string {
	if v, ok := e[key]; ok {
		return v
	}
	return envValue(key)
}

func (e probeEnv) idaUserDir(defaultDir string) string {
	for _, d := range filepath.SplitList(e.get(envIDAUsr)) {
		if d = strings.TrimSpace(d); d != "" {
			return d
		}
	}
	return defaultDir
}

// probeEnvSnapshot returns the honoured variables that are set. Only path
// variables are listed, so no secret (e.g. REVLAB_HOSTD_TOKEN) can appear.
func probeEnvSnapshot() map[string]string {
	out := make(map[string]string)
	for _, name := range probeEnvVars {
		if v := envValue(name); v != "" {
			out[name] = v
		}
	}
	return out
}

// pythonEnvBinDirs lists existing directories holding the explicit/active
// Python environment's interpreter and pip-installed CLIs (frida, objection,
// frida-dexdump), highest priority first.
func (e probeEnv) pythonEnvBinDirs() []string {
	var dirs []string
	if p := e.get(envRevlabPython); p != "" {
		dirs = append(dirs, filepath.Dir(p))
	}
	for _, root := range []string{envValue(envVirtualEnv), envValue(envCondaPrefix)} {
		if root == "" {
			continue
		}
		if runtime.GOOS == "windows" {
			// venv: <root>\Scripts\python.exe; conda: <root>\python.exe + <root>\Scripts\*.exe
			dirs = append(dirs, filepath.Join(root, "Scripts"), root)
		} else {
			dirs = append(dirs, filepath.Join(root, "bin"))
		}
	}
	return dedupeExistingDirs(dirs)
}

// maxPythonCandidates bounds how many discovered interpreters are probed for
// RE modules (each probe is one short `python -c` run).
const maxPythonCandidates = 6

// selectPython picks the analysis interpreter and returns its module map.
//
//  1. REVLAB_PYTHON, if it exists, always wins (explicit operator choice).
//  2. The active VIRTUAL_ENV / CONDA_PREFIX interpreter wins next.
//  3. Otherwise PATH (plus extraDirs, because a launchd/systemd/service PATH is
//     often just /usr/bin:/bin) and conventional env roots (~/.venvs/*,
//     ~/.virtualenvs/*) are probed, and the first one that can import an RE
//     module (frida, unicorn, androguard) is chosen; failing that, the first
//     one found.
func selectPython(probe func(path string) map[string]bool, names []string, home string, extraDirs ...string) (string, map[string]bool) {
	return probeEnv(nil).selectPython(probe, names, home, extraDirs...)
}

func (e probeEnv) selectPython(probe func(path string) map[string]bool, names []string, home string, extraDirs ...string) (string, map[string]bool) {
	if p := e.get(envRevlabPython); p != "" && fileExists(p) {
		return p, probe(p)
	}
	if e[envRevlabPython] != "" {
		return "", map[string]bool{}
	}
	for _, d := range e.pythonEnvBinDirs() {
		for _, n := range names {
			if c := filepath.Join(d, n); fileExists(c) {
				return c, probe(c)
			}
		}
	}
	// Candidate order: the user's PATH (reflects pyenv/asdf shims), then the
	// standard dirs, then conventional per-user env roots, newest first.
	var cands []string
	seen := map[string]bool{}
	addCand := func(c string) {
		// The Microsoft Store "python.exe" alias only opens the Store; it can
		// never import anything, so it must not become the fallback choice.
		if runtime.GOOS == "windows" && strings.Contains(strings.ToLower(c), `\microsoft\windowsapps\`) {
			return
		}
		if c != "" && !seen[c] && fileExists(c) {
			seen[c] = true
			cands = append(cands, c)
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			addCand(p)
		}
	}
	dirs := append([]string{}, extraDirs...)
	if home != "" {
		bin := "bin"
		if runtime.GOOS == "windows" {
			bin = "Scripts"
		}
		dirs = append(dirs, newestGlobDirs(filepath.Join(home, ".venvs", "*", bin), filepath.Join(home, ".virtualenvs", "*", bin))...)
	}
	for _, d := range dirs {
		for _, n := range names {
			addCand(filepath.Join(d, n))
		}
	}
	var first string
	var firstMods map[string]bool
	for i, c := range cands {
		if i >= maxPythonCandidates {
			break
		}
		mods := probe(c)
		if first == "" {
			first, firstMods = c, mods
		}
		if mods["frida"] || mods["unicorn"] || mods["androguard"] {
			return c, mods
		}
	}
	if firstMods == nil {
		firstMods = map[string]bool{}
	}
	return first, firstMods
}

// androidSDKRoot honours ANDROID_HOME, then ANDROID_SDK_ROOT, then the
// Android Studio default for the OS.
func androidSDKRoot(defaultRoot string) string {
	return probeEnv(nil).androidSDKRoot(defaultRoot)
}

func (e probeEnv) androidSDKRoot(defaultRoot string) string {
	return firstNonEmpty(e[envAndroidHome], e[envAndroidSDKRoot], envValue(envAndroidHome), envValue(envAndroidSDKRoot), defaultRoot)
}

// androidAVDDir honours ANDROID_AVD_HOME, then ANDROID_USER_HOME/avd, then ~/.android/avd.
func androidAVDDir(home string) string {
	return probeEnv(nil).androidAVDDir(home)
}

func (e probeEnv) androidAVDDir(home string) string {
	if v := e.get(envAndroidAVDHome); v != "" {
		return v
	}
	if v := envValue(envAndroidUser); v != "" {
		return filepath.Join(v, "avd")
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".android", "avd")
}

// ghidraHeadless resolves analyzeHeadless: GHIDRA_INSTALL_DIR first, then the
// newest match of each glob (vendor/package-manager layouts), then PATH.
func ghidraHeadless(script string, globs []string, extraDirs ...string) string {
	return probeEnv(nil).ghidraHeadless(script, globs, extraDirs...)
}

func (e probeEnv) ghidraHeadless(script string, globs []string, extraDirs ...string) string {
	if dir := e.get(envGhidraDir); dir != "" {
		if p := filepath.Join(dir, "support", script); fileExists(p) {
			return p
		}
	}
	for _, g := range globs {
		if p := newestGlobMatch(g); p != "" && fileExists(p) {
			return p
		}
	}
	return findExecutable([]string{script}, extraDirs...)
}

// idaFromEnv resolves REVLAB_IDA_PATH, which may name the idat/ida binary itself,
// an IDA install directory, or a macOS "IDA Professional x.y.app" bundle.
func idaFromEnv() string {
	return probeEnv(nil).idaFromEnv()
}

func (e probeEnv) idaFromEnv() string {
	p := e.get(envIDAPath)
	if p == "" {
		return ""
	}
	return resolveIDAPathCandidate(p)
}

// resolveIDAPathCandidate expands an IDA binary, install directory, or .app
// bundle into a usable headless IDA executable. If given a GUI binary
// (ida/ida64), it prefers a sibling headless idat/idat64 when present.
func resolveIDAPathCandidate(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if dirExists(p) {
		return idatIn(p)
	}
	if !fileExists(p) {
		return ""
	}
	base := strings.ToLower(filepath.Base(p))
	dir := filepath.Dir(p)
	switch base {
	case "ida", "ida64":
		for _, sib := range []string{"idat", "idat64"} {
			if cand := filepath.Join(dir, sib); fileExists(cand) {
				return cand
			}
		}
	case "ida.exe", "ida64.exe":
		for _, sib := range []string{"idat.exe", "idat64.exe"} {
			if cand := filepath.Join(dir, sib); fileExists(cand) {
				return cand
			}
		}
	}
	return p
}

// idatIn finds the headless IDA binary inside an install dir or .app bundle
// (preferring idat/idat64, falling back to ida/ida64 which run headless with TVHEADLESS=1).
func idatIn(dir string) string {
	names := []string{"idat", "idat64", "ida", "ida64"}
	if runtime.GOOS == "windows" {
		names = []string{"idat.exe", "idat64.exe", "ida.exe", "ida64.exe"}
	}
	for _, sub := range []string{"", filepath.Join("Contents", "MacOS")} {
		for _, n := range names {
			if c := filepath.Join(dir, sub, n); fileExists(c) {
				return c
			}
		}
	}
	return ""
}

// x64dbgFromEnv resolves REVLAB_X64DBG_PATH (the exe or the install root).
func x64dbgFromEnv() string {
	return probeEnv(nil).x64dbgFromEnv()
}

func (e probeEnv) x64dbgFromEnv() string {
	p := e.get(envX64dbgPath)
	if p == "" {
		return ""
	}
	if fileExists(p) {
		return p
	}
	if !dirExists(p) {
		return ""
	}
	return firstExistingFile(
		filepath.Join(p, "release", "x64", "x64dbg.exe"),
		filepath.Join(p, "x64", "x64dbg.exe"),
		filepath.Join(p, "x64dbg.exe"),
		filepath.Join(p, "release", "x96dbg.exe"),
		filepath.Join(p, "x96dbg.exe"),
	)
}

// neverdFromEnv resolves REVLAB_NEVERD_PATH (binary path or NeverD build/install root).
func neverdFromEnv() string {
	return probeEnv(nil).neverdFromEnv()
}

func (e probeEnv) neverdFromEnv() string {
	p := e.get(envNeverDPath)
	if p == "" {
		return ""
	}
	if fileExists(p) {
		return p
	}
	if !dirExists(p) {
		return ""
	}
	binName := "neverd"
	if runtime.GOOS == "windows" {
		binName = "neverd.exe"
	}
	return firstExistingFile(
		filepath.Join(p, binName),
		filepath.Join(p, "bin", binName),
		filepath.Join(p, "build", "bin", binName),
	)
}

// newestGlobDirs expands each glob and returns matching directories, newest
// (lexicographically largest) first.
func newestGlobDirs(globs ...string) []string {
	var out []string
	for _, g := range globs {
		matches, err := filepath.Glob(g)
		if err != nil {
			continue
		}
		sort.Sort(sort.Reverse(sort.StringSlice(matches)))
		for _, m := range matches {
			if dirExists(m) {
				out = append(out, m)
			}
		}
	}
	return out
}

func dedupeExistingDirs(dirs []string) []string {
	seen := make(map[string]bool, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d == "" || seen[d] || !dirExists(d) {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}
