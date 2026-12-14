package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/revlab"
)

const maxToolsConfigBytes = 256 << 10

type CustomToolSpec struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Category        string   `json:"category"`
	Binary          string   `json:"binary"`
	VersionArgs     []string `json:"version_args,omitempty"`
	Platforms       []string `json:"platforms,omitempty"`
	ReadOnly        bool     `json:"read_only"`
	Purpose         string   `json:"purpose,omitempty"`
	Available       bool     `json:"available"`
	ResolvedPath    string   `json:"resolved_path,omitempty"`
	DetectedVersion string   `json:"detected_version,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type ToolConfig struct {
	Overrides   map[string]string `json:"overrides"`
	Env         map[string]string `json:"env"`
	CustomTools []CustomToolSpec  `json:"custom_tools"`
}

func toolsConfigPath(cfg Config) (string, error) {
	root := firstNonEmpty(cfg.WorkspaceRoot, filepath.Join(os.TempDir(), "revlab-hostd-workspace"))
	return filepath.Abs(firstNonEmpty(strings.TrimSpace(cfg.ToolsConfigPath), envValue("REVLAB_TOOLS_CONFIG"), filepath.Join(root, "tools.json")))
}

func loadToolConfig(path string) (ToolConfig, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return emptyToolConfig(), nil
	}
	if err != nil {
		return ToolConfig{}, err
	}
	defer f.Close()
	return decodeToolConfig(f)
}

func emptyToolConfig() ToolConfig {
	return ToolConfig{Overrides: map[string]string{}, Env: map[string]string{}, CustomTools: []CustomToolSpec{}}
}

func decodeToolConfig(r io.Reader) (ToolConfig, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxToolsConfigBytes+1))
	if err != nil {
		return ToolConfig{}, err
	}
	if len(data) > maxToolsConfigBytes {
		return ToolConfig{}, errConfigSize
	}
	c := emptyToolConfig()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return ToolConfig{}, err
	}
	if d.Decode(new(any)) != io.EOF || bytes.Equal(bytes.TrimSpace(data), []byte("null")) || c.Env == nil || c.Overrides == nil || c.CustomTools == nil {
		return ToolConfig{}, errors.New("expected one tools configuration object without null fields")
	}
	return c, c.validate()
}

var errConfigSize = errors.New("tool configuration exceeds 256 KiB")
var toolIDPattern = regexp.MustCompile(`^[a-z0-9._-]+$`)

func validToolPath(p string) bool {
	return p != "" && strings.TrimSpace(p) == p && strings.IndexFunc(p, unicode.IsControl) < 0 && !strings.ContainsAny(p, ";&|<>`$\"'!*?{}^")
}

func allowedToolEnv(k string) bool {
	switch k {
	case envIDAPath, envNeverDPath, envGhidraDir, envRevlabPython, envAndroidHome, envAndroidSDKRoot, envAndroidAVDHome, envX64dbgPath, envUnidbgHome, envIDAUsr:
		return true
	}
	return false
}

func (c ToolConfig) validate() error {
	for id, p := range c.Overrides {
		if !toolIDPattern.MatchString(id) || !validToolPath(p) || !filepath.IsAbs(p) {
			return fmt.Errorf("invalid override %q: expected a tool ID and absolute path", id)
		}
	}
	for k, p := range c.Env {
		if !allowedToolEnv(k) {
			return fmt.Errorf("unsupported environment variable %q", k)
		}
		paths := []string{p}
		if k == envIDAUsr {
			paths = filepath.SplitList(p)
		}
		if len(paths) == 0 {
			return fmt.Errorf("empty %s", k)
		}
		for _, v := range paths {
			if !validToolPath(v) || !filepath.IsAbs(v) {
				return fmt.Errorf("invalid path for %s", k)
			}
		}
	}
	seen := map[string]bool{}
	for _, spec := range revlab.DependencySpecs() {
		seen[spec.ID] = true
		seen[spec.ToolID] = true
	}
	for _, tool := range revlab.Catalog() {
		seen[tool.ID] = true
	}
	for _, key := range strings.Fields("python python3 r2 apksigner cdb mumu_tool avd_dir avd_emulator docker frida_python ida_app ida_lib ida_mcp capstone mitmproxy otool nm lipo rea dsdump") {
		seen[key] = true
	}
	if c.Overrides["r2"] != "" && c.Overrides["radare2"] != "" {
		return errors.New("conflicting overrides: r2 and radare2")
	}
	for i := range c.CustomTools {
		t := &c.CustomTools[i]
		if !toolIDPattern.MatchString(t.ID) || seen[t.ID] || strings.TrimSpace(t.Name) == "" {
			return fmt.Errorf("invalid, reserved or duplicate custom tool %q", t.ID)
		}
		seen[t.ID] = true
		switch t.Category {
		case "":
			t.Category = "custom"
		case "core", "android", "ios", "native", "deobfuscate", "windows_pe", "traffic", "custom":
		default:
			return fmt.Errorf("invalid category for %s", t.ID)
		}
		for _, p := range t.Platforms {
			if p != "darwin" && p != "linux" && p != "windows" {
				return fmt.Errorf("invalid platform for %s", t.ID)
			}
		}
		if !validToolPath(t.Binary) || (!filepath.IsAbs(t.Binary) && strings.ContainsAny(t.Binary, "/\\: ()%")) || strings.ContainsRune(t.Binary, '%') {
			return fmt.Errorf("invalid binary for %s", t.ID)
		}
		// A version probe is not a general-purpose argument or script runner.
		if len(t.VersionArgs) > 1 || (len(t.VersionArgs) == 1 && !slices.Contains([]string{"--version", "-version", "version", "-v", "-V", "--Version", "--VERSION"}, t.VersionArgs[0])) {
			return fmt.Errorf("invalid version_args for %s", t.ID)
		}
		t.Available, t.ResolvedPath, t.DetectedVersion, t.Error = false, "", "", ""
	}
	return nil
}

func saveToolConfig(path string, c ToolConfig) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if len(data) > maxToolsConfigBytes {
		return errConfigSize
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tools-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func executablePath(p string) (string, error) {
	path, err := exec.LookPath(p)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("not an executable file: %s", p)
	}
	return filepath.Abs(path)
}

func (t *CustomToolSpec) probe(ctx context.Context, cfg Config, binary string) {
	if len(t.Platforms) > 0 && !slices.Contains(t.Platforms, runtime.GOOS) {
		t.Error = "unsupported platform: " + runtime.GOOS
		return
	}
	p, err := executablePath(binary)
	if err != nil {
		t.Error = err.Error()
		return
	}
	t.ResolvedPath = p
	if len(t.VersionArgs) > 0 {
		if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(p), ".exe") {
			t.Error = "version probe requires an executable, not a shell script"
			return
		}
		run := cfg.CommandRunner
		if run == nil {
			run = runCommand
		}
		const timeout = 3 * time.Second
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res, err := run(ctx, ToolExecRequest{Binary: p, Args: t.VersionArgs, Timeout: timeout})
		if err != nil {
			t.Error = err.Error()
			return
		}
		if res.ExitCode != 0 {
			t.Error = fmt.Sprintf("version probe exited with code %d", res.ExitCode)
			return
		}
		line, _, _ := strings.Cut(firstNonEmpty(strings.TrimSpace(res.Stdout), strings.TrimSpace(res.Stderr)), "\n")
		t.DetectedVersion = strings.TrimSpace(line[:min(len(line), 512)])
	}
	t.Available = true
}

// Canonical IDs are used by Doctor, while existing consumers also need the
// original OS-specific path keys.
var toolAliases = map[string]string{"r2": "radare2", "python": "python3", "avd_emulator": "avd", "cdb": "windbg"}
var directEnv = map[string]string{"ida": envIDAPath, "neverd": envNeverDPath, "python3": envRevlabPython, "ghidra": envGhidraDir, "unidbg": envUnidbgHome, "x64dbg": envX64dbgPath}

// resourceOverrideIDs are non-executable resource overrides (e.g. Android ELF
// binaries or JS bundles pushed/loaded rather than executed on the host).
var resourceOverrideIDs = map[string]bool{
	"frida_server":      true,
	"frida_java_bridge": true,
}

func (a *probeAcc) configure(c ToolConfig) {
	a.sources = map[string]string{}
	a.errors = map[string]string{}
	for k, v := range c.Env {
		a.env[k] = v
	}
	for id, key := range directEnv {
		if p := a.env.get(key); p != "" {
			a.paths[id] = p
			a.sources[id] = "env"
		}
	}
	if sdk := a.env.androidSDKRoot(""); sdk != "" {
		for id, rel := range map[string]string{"adb": "platform-tools/adb", "avd": "emulator/emulator", "aapt2": "build-tools/*/aapt2"} {
			if runtime.GOOS == "windows" {
				rel += ".exe"
			}
			p := filepath.Join(sdk, rel)
			if id == "aapt2" {
				p = newestGlobMatch(p)
			}
			if fileExists(p) {
				a.paths[id] = p
				a.sources[id] = "env"
			}
		}
	}
	for key, p := range c.Overrides {
		id := firstNonEmpty(toolAliases[key], key)
		a.paths[id] = p
		a.sources[id] = "override"
		if k := directEnv[id]; k != "" {
			a.env[k] = p
		}
	}
	for id := range a.sources {
		p := a.paths[id]
		if resourceOverrideIDs[id] {
			if !pathExists(p) {
				a.errors[id] = "resource path does not exist: " + p
				continue
			}
			if abs, err := filepath.Abs(p); err == nil {
				a.paths[id] = abs
			}
			continue
		}
		if dirExists(p) {
			switch id {
			case "ida":
				p = a.env.idaFromEnv()
			case "neverd":
				p = a.env.neverdFromEnv()
			case "x64dbg":
				p = a.env.x64dbgFromEnv()
			case "ghidra":
				p = filepath.Join(p, "support", "analyzeHeadless")
				if runtime.GOOS == "windows" {
					p += ".bat"
				}
			case "unidbg":
				continue
			}
		}
		if id == "ida" && p != "" {
			if resolvedIDA := resolveIDAPathCandidate(p); resolvedIDA != "" {
				p = resolvedIDA
			}
		}
		if p == "" {
			a.errors[id] = "no tool binary in " + a.paths[id]
			continue
		}
		resolved, err := executablePath(p)
		if err != nil {
			a.errors[id] = err.Error()
			continue
		}
		a.paths[id] = resolved
	}
}

func (a *probeAcc) finish(ctx context.Context, cfg Config, c ToolConfig) {
	for alias, id := range toolAliases {
		a.addPath(id, a.paths[alias])
	}
	a.addPath("python3", a.pythonPath)
	if a.paths["python3"] != "" {
		a.tools["python3"] = struct{}{}
	}
	for id := range a.sources {
		if a.errors[id] != "" {
			delete(a.paths, id)
			delete(a.tools, id)
			continue
		}
		if !resourceOverrideIDs[id] {
			a.tools[id] = struct{}{}
		}
	}
	a.pythonPath = a.paths["python3"]
	for alias, id := range toolAliases {
		if a.sources[id] != "" {
			if a.paths[id] == "" {
				delete(a.paths, alias)
			} else {
				a.paths[alias] = a.paths[id]
			}
			a.sources[alias] = a.sources[id]
		} else if a.paths[id] != "" {
			// Mirror auto-probed canonical tool paths (e.g. radare2 -> r2) so
			// callers looking up either key always find the detected binary.
			a.addPath(alias, a.paths[id])
		}
	}
	for i := range c.CustomTools {
		t := &c.CustomTools[i]
		t.probe(ctx, cfg, firstNonEmpty(c.Overrides[t.ID], t.Binary))
		if t.Available {
			a.addTool(t.ID, t.ID, t.ResolvedPath)
		} else {
			delete(a.paths, t.ID)
			delete(a.tools, t.ID)
			a.errors[t.ID] = t.Error
		}
	}
	for id := range a.tools {
		if a.sources[id] == "" {
			a.sources[id] = "auto_probe"
		}
	}
	for id, path := range a.paths {
		if a.sources[id] != "" && a.sources[id] != "auto_probe" {
			continue
		}
		a.sources[id] = "auto_probe"
		if (path == a.pythonPath && a.sources["python3"] == "env") || slices.Contains(a.env.pythonEnvBinDirs(), filepath.Dir(path)) || (id == "avd_dir" && a.env.get(envAndroidAVDHome) != "") || ((id == "ida_mcp" || id == "d810-ng") && a.env.get(envIDAUsr) != "") {
			a.sources[id] = "env"
		}
	}
}
