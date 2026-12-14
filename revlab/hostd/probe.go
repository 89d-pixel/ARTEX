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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab"
)

const maxCommandOutputBytes = 4 << 20 // 4 MiB cap on subprocess stdout/stderr

// Probe inspects the local host OS, reverse-engineering tools, Python
// environment, emulators, and online ADB devices.
func Probe(ctx context.Context, cfg Config) ProbeResult {
	path, err := toolsConfigPath(cfg)
	if err != nil {
		return ProbeResult{ConfigError: err.Error()}
	}
	c, err := loadToolConfig(path)
	if err != nil {
		return ProbeResult{ConfigError: err.Error()}
	}
	return probeWithConfig(ctx, cfg, c)
}

func probeWithConfig(ctx context.Context, cfg Config, c ToolConfig) ProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	acc := &probeAcc{
		env:           probeEnv{},
		tools:         make(map[string]struct{}),
		paths:         make(map[string]string),
		pythonModules: make(map[string]bool),
	}

	acc.configure(c)
	var base ProbeResult
	if cfg.Prober != nil {
		base = cfg.Prober(ctx, cfg)
		for id, p := range base.ToolPaths {
			acc.addPath(id, p)
		}
		for _, id := range base.Host.Tools {
			acc.addTool(id, id, base.ToolPaths[id])
		}
		acc.pythonPath = base.PythonPath
		acc.pythonModules = base.PythonModules
	} else {
		probeOS(ctx, acc)
		probeOptionalCLITools(acc)
		probeRevlabStaticImage(ctx, acc, firstNonEmpty(acc.paths["docker"], findDockerCLI()), runCommand)
	}
	acc.finish(ctx, cfg, c)

	toolList := make([]string, 0, len(acc.tools))
	for id := range acc.tools {
		toolList = append(toolList, id)
	}
	sort.Strings(toolList)
	sort.Strings(acc.avdNames)
	base.CustomTools = c.CustomTools
	base.config = c
	base.ToolPaths = acc.paths
	base.Host.Tools = toolList
	base.PythonPath = acc.pythonPath
	base.Sources = acc.sources
	base.ToolErrors = acc.errors
	if cfg.Prober != nil {
		return base
	}
	if p := acc.paths["adb"]; p != "" {
		acc.devices = probeADBDevices(ctx, p, base.Host.HasTool("mumu"), base.Host.HasTool("ldplayer"), base.Host.HasTool("redroid"), cfg.CommandRunner)
	}

	hostID := strings.TrimSpace(cfg.HostID)
	hostName := strings.TrimSpace(cfg.HostName)
	if hn, err := os.Hostname(); err == nil && hn != "" {
		if hostName == "" {
			hostName = hn
		}
		if hostID == "" {
			hostID = sanitizeHostID(hn + "-" + runtime.GOOS + "-" + runtime.GOARCH)
		}
	}
	if hostName == "" {
		hostName = "revlab-host-" + runtime.GOOS
	}
	if hostID == "" {
		hostID = "host-" + runtime.GOOS + "-" + runtime.GOARCH
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		addr := strings.TrimSpace(cfg.ListenAddr)
		if addr == "" {
			addr = "127.0.0.1:9100"
		}
		if strings.HasPrefix(addr, ":") {
			addr = "127.0.0.1" + addr
		}
		endpoint = "http://" + addr
	}

	node := revlab.HostNode{
		ID:       hostID,
		Name:     hostName,
		OS:       hostOSValue(),
		Arch:     hostArchValue(),
		Endpoint: endpoint,
		Online:   true,
		Tools:    toolList,
		Devices:  acc.devices,
	}

	base.Host = node
	base.PythonModules = acc.pythonModules
	base.AVDNames = acc.avdNames
	base.Devices = acc.devices
	base.ProbedAt = time.Now().UTC()
	return base
}

type probeAcc struct {
	env           probeEnv
	sources       map[string]string
	errors        map[string]string
	tools         map[string]struct{}
	paths         map[string]string
	pythonPath    string
	pythonModules map[string]bool
	avdNames      []string
	devices       []revlab.DeviceSummary
}

func (a *probeAcc) addTool(catalogID, pathKey, p string) {
	if catalogID != "" {
		a.tools[catalogID] = struct{}{}
	}
	if pathKey != "" && p != "" {
		if _, exists := a.paths[pathKey]; !exists {
			a.paths[pathKey] = p
		}
	}
}

func (a *probeAcc) addPath(pathKey, p string) {
	if pathKey != "" && p != "" {
		if _, exists := a.paths[pathKey]; !exists {
			a.paths[pathKey] = p
		}
	}
}

// revlabStaticImage is the offline deobfuscation sandbox built by
// docker-compose.revlab.yml (--profile build-only).
const revlabStaticImage = "artex-mcp-revlab-static:local"

// probeOptionalCLITools discovers optional cross-platform RE CLIs (such as
// Detect-It-Easy CLI `diec`) without executing any subprocesses. Missing tools
// are silently skipped.
func probeOptionalCLITools(acc *probeAcc) {
	if diec := findDIECBinary(); diec != "" {
		acc.addTool("diec", "diec", diec)
	}
}

func findDIECBinary() string {
	home, _ := os.UserHomeDir()
	names := []string{"diec"}
	var dirs []string
	switch runtime.GOOS {
	case "darwin":
		dirs = []string{
			"/opt/homebrew/bin",
			"/usr/local/bin",
			"/usr/bin",
			"/Applications/Detect It Easy.app/Contents/MacOS",
		}
		if home != "" {
			dirs = append(dirs,
				filepath.Join(home, ".local", "bin"),
				filepath.Join(home, "Applications", "Detect It Easy.app", "Contents", "MacOS"),
			)
		}
	case "windows":
		names = []string{"diec.exe"}
		progFiles := os.Getenv("ProgramFiles")
		if progFiles == "" {
			progFiles = `C:\Program Files`
		}
		dirs = []string{
			filepath.Join(progFiles, "Detect It Easy"),
			filepath.Join(progFiles, "die"),
		}
		if scoop := envValue("SCOOP"); scoop != "" {
			dirs = append(dirs, filepath.Join(scoop, "shims"))
		} else if home != "" {
			dirs = append(dirs, filepath.Join(home, "scoop", "shims"))
		}
		if choco := envValue("ChocolateyInstall"); choco != "" {
			dirs = append(dirs, filepath.Join(choco, "bin"))
		}
	default:
		dirs = []string{"/usr/local/bin", "/usr/bin", "/snap/bin"}
		if home != "" {
			dirs = append(dirs, filepath.Join(home, ".local", "bin"))
		}
	}
	return findExecutable(names, dirs...)
}

// findDockerCLI locates docker where the OS probes do not (macOS and Windows
// only record it on Linux, for redroid). Docker Desktop installs outside PATH
// when hostd runs from a GUI launcher.
func findDockerCLI() string {
	names := []string{"docker"}
	var dirs []string
	switch runtime.GOOS {
	case "darwin":
		dirs = []string{"/usr/local/bin", "/opt/homebrew/bin", "/Applications/Docker.app/Contents/Resources/bin"}
		if home, err := os.UserHomeDir(); err == nil {
			dirs = append(dirs, filepath.Join(home, ".docker", "bin"), filepath.Join(home, ".orbstack", "bin"))
		}
	case "windows":
		names = []string{"docker.exe"}
		dirs = []string{filepath.Join(os.Getenv("ProgramFiles"), "Docker", "Docker", "resources", "bin")}
	}
	return findExecutable(names, dirs...)
}

// probeRevlabStaticImage inspects the revlab-static sandbox image and its
// `org.artex.revlab.heavy` label. It only marks "angr" ready when the image
// was built with INSTALL_HEAVY=1 (label == "1"), preventing light images
// without angr/qiling/msynth from falsely claiming symbolic engine readiness.
//
// A stopped Docker daemon makes `image inspect` fail fast; the 3s timeout
// covers a hung daemon so the probe never stalls on it.
func probeRevlabStaticImage(ctx context.Context, acc *probeAcc, dockerPath string, run func(context.Context, ToolExecRequest) (ToolExecResult, error)) bool {
	if dockerPath == "" || run == nil {
		return false
	}
	res, err := run(ctx, ToolExecRequest{
		Binary:  dockerPath,
		Args:    []string{"image", "inspect", "--format", `{{.Id}}|{{index .Config.Labels "org.artex.revlab.heavy"}}`, revlabStaticImage},
		Timeout: 3 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		return false
	}
	idPart, heavyLabel, _ := strings.Cut(strings.TrimSpace(res.Stdout), "|")
	if !strings.HasPrefix(strings.TrimSpace(idPart), "sha256:") {
		return false
	}
	acc.addPath("revlab-static-docker", "docker://"+revlabStaticImage)
	if strings.TrimSpace(heavyLabel) != "1" {
		return false
	}
	acc.addTool("angr", "revlab-static-docker", "docker://"+revlabStaticImage)
	// EvaluateReadiness reports toolPaths[ToolID] as detected_path; angr
	// ships inside this heavy image, so the image URI is its location.
	acc.addPath("angr", "docker://"+revlabStaticImage)
	return true
}

func hostOSValue() revlab.HostOS {
	switch runtime.GOOS {
	case "darwin":
		return revlab.HostDarwin
	case "windows":
		return revlab.HostWindows
	default:
		return revlab.HostLinux
	}
}

func hostArchValue() revlab.HostArch {
	switch runtime.GOARCH {
	case "arm64":
		return revlab.ArchARM64
	default:
		return revlab.ArchAMD64
	}
}

func sanitizeHostID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == '.' || r == ' ':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "revlab-host"
	}
	return out
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func pathExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// findExecutable checks extraDirs first, then exec.LookPath.
func findExecutable(names []string, extraDirs ...string) string {
	for _, dir := range extraDirs {
		if dir == "" {
			continue
		}
		for _, name := range names {
			cand := filepath.Join(dir, name)
			if _, err := executablePath(cand); err == nil {
				return cand
			}
		}
	}
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p
		}
	}
	return ""
}

// firstExistingFile returns the first path that exists as a non-directory file.
func firstExistingFile(candidates ...string) string {
	for _, c := range candidates {
		if fileExists(c) {
			return c
		}
	}
	return ""
}

// newestGlobMatch returns the lexicographically largest match for pattern
// (useful for versioned directories such as build-tools/36.0.0 or IDA 9.5).
func newestGlobMatch(pattern string) string {
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return matches[len(matches)-1]
}

// probePythonModules checks whether each listed Python module is importable
// (via importlib.util.find_spec, without executing module top-level code).
func probePythonModules(ctx context.Context, pyPath string, modules []string) map[string]bool {
	out := make(map[string]bool, len(modules))
	if pyPath == "" || len(modules) == 0 {
		return out
	}
	script := `import importlib.util, json, sys
mods = sys.argv[1:]
print(json.dumps({m: (importlib.util.find_spec(m) is not None) for m in mods}))`
	args := append([]string{"-c", script}, modules...)
	res, err := runCommand(ctx, ToolExecRequest{
		Binary:  pyPath,
		Args:    args,
		Timeout: 5 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		return out
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &out)
	return out
}

type adbProbeRunner func(context.Context, ToolExecRequest) (ToolExecResult, error)

// probeADBDevices executes `adb devices -l` and enriches online devices with ABI.
func probeADBDevices(ctx context.Context, adbPath string, hasMuMu, hasLDPlayer, hasRedroid bool, runners ...adbProbeRunner) []revlab.DeviceSummary {
	if adbPath == "" {
		return nil
	}
	run := adbProbeRunner(runCommand)
	if len(runners) > 0 && runners[0] != nil {
		run = runners[0]
	}
	res, err := run(ctx, ToolExecRequest{
		Binary:  adbPath,
		Args:    []string{"devices", "-l"},
		Timeout: 5 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	devices, models := parseADBInventory(res.Stdout, hasMuMu, hasLDPlayer, hasRedroid)
	devices = dropADBAliases(ctx, run, adbPath, devices, models, hasMuMu || hasLDPlayer || hasRedroid)
	for i := range devices {
		if !devices[i].Online || devices[i].ID == "" {
			continue
		}
		abiRes, abiErr := run(ctx, ToolExecRequest{
			Binary:  adbPath,
			Args:    []string{"-s", devices[i].ID, "shell", "getprop", "ro.product.cpu.abi"},
			Timeout: 2 * time.Second,
		})
		if abiErr == nil && abiRes.ExitCode == 0 {
			if abi := strings.TrimSpace(abiRes.Stdout); abi != "" && !strings.ContainsAny(abi, "\r\n") {
				devices[i].ABI = abi
			}
		}
	}
	return devices
}

var reBootID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Model and vendor hints only select candidates. They never establish identity:
// independent AVDs can have identical models, and shell errors can be identical too.
func dropADBAliases(ctx context.Context, run adbProbeRunner, adbPath string, devices []revlab.DeviceSummary, models map[string]string, vendor bool) []revlab.DeviceSummary {
	var tcp, aliases []string
	for _, d := range devices {
		if !d.Online {
			continue
		}
		if strings.HasPrefix(d.ID, "emulator-") && validateDeviceID(d.ID) == nil {
			aliases = append(aliases, d.ID)
		} else if strings.Contains(d.ID, ":") {
			if _, err := validateADBConnectAddress(d.ID); err == nil {
				tcp = append(tcp, d.ID)
			}
		}
	}
	if len(tcp) == 0 || len(aliases) == 0 {
		return devices
	}
	candidates := make(map[string]bool)
	for _, addr := range tcp {
		for _, serial := range aliases {
			if vendor || (models[addr] != "" && models[addr] == models[serial]) {
				candidates[addr], candidates[serial] = true, true
			}
		}
	}
	const timeout = 1500 * time.Millisecond
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	boot := make(map[string]string)
	slots := make(chan struct{}, 8)
	for id := range candidates {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			res, err := run(ctx, ToolExecRequest{
				Binary: adbPath, Timeout: timeout,
				Args: []string{"-s", id, "shell", "cat", "/proc/sys/kernel/random/boot_id"},
			})
			value := strings.TrimSpace(res.Stdout)
			if err == nil && res.ExitCode == 0 && !res.TimedOut && reBootID.MatchString(value) {
				mu.Lock()
				boot[id] = strings.ToLower(value)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	tcpBoots := make(map[string]bool)
	for _, addr := range tcp {
		if boot[addr] != "" {
			tcpBoots[boot[addr]] = true
		}
	}
	return slices.DeleteFunc(devices, func(d revlab.DeviceSummary) bool {
		return strings.HasPrefix(d.ID, "emulator-") && tcpBoots[boot[d.ID]]
	})
}

// parseADBDevices parses the output of `adb devices -l` into typed DeviceSummary entries.
func parseADBDevices(output string, hasMuMu, hasLDPlayer, hasRedroid bool) []revlab.DeviceSummary {
	devices, _ := parseADBInventory(output, hasMuMu, hasLDPlayer, hasRedroid)
	return devices
}

func parseADBInventory(output string, hasMuMu, hasLDPlayer, hasRedroid bool) ([]revlab.DeviceSummary, map[string]string) {
	var devices []revlab.DeviceSummary
	models := make(map[string]string)
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		serial := fields[0]
		state := fields[1]
		kv := make(map[string]string)
		for _, f := range fields[2:] {
			if k, v, ok := strings.Cut(f, ":"); ok {
				kv[k] = v
			}
		}

		name := serial
		if model := kv["model"]; model != "" {
			models[serial] = model
			name = model + " (" + serial + ")"
		} else if dev := kv["device"]; dev != "" {
			name = dev + " (" + serial + ")"
		}

		kind := classifyADBDevice(serial, kv, hasMuMu, hasLDPlayer, hasRedroid)
		devices = append(devices, revlab.DeviceSummary{
			ID:       serial,
			Name:     name,
			Kind:     kind,
			Platform: revlab.PlatformAndroid,
			Online:   state == "device",
			ADBAddr:  serial,
		})
	}
	return devices, models
}

func classifyADBDevice(serial string, kv map[string]string, hasMuMu, hasLDPlayer, hasRedroid bool) revlab.EmulatorKind {
	if strings.HasPrefix(serial, "emulator-") {
		if hasLDPlayer && !hasMuMu {
			return revlab.EmuLDPlayer
		}
		return revlab.EmuAVD
	}
	if strings.HasPrefix(serial, "127.0.0.1:") || strings.HasPrefix(serial, "localhost:") {
		if hasMuMu {
			return revlab.EmuMuMu
		}
		if hasLDPlayer {
			return revlab.EmuLDPlayer
		}
		if hasRedroid {
			return revlab.EmuRedroid
		}
	}
	if strings.Contains(strings.ToLower(kv["product"]), "redroid") {
		return revlab.EmuRedroid
	}
	return revlab.EmuUSBAndroid
}

// probeAVDNames scans ~/.android/avd/*.ini (or custom dir) for AVD profile names.
func probeAVDNames(avdDir string) []string {
	if !dirExists(avdDir) {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(avdDir, "*.ini"))
	if err != nil {
		return nil
	}
	var names []string
	for _, m := range matches {
		base := filepath.Base(m)
		name := strings.TrimSuffix(base, ".ini")
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// probeUnidbg locates a local unidbg checkout via UNIDBG_HOME or common dirs.
func (e probeEnv) probeUnidbg(extraDirs ...string) string {
	if env := e.get(envUnidbgHome); env != "" && pathExists(env) {
		return env
	}
	for _, d := range extraDirs {
		if d != "" && pathExists(d) {
			return d
		}
	}
	return ""
}

// limitedBuffer caps buffered subprocess output so runaway tools cannot OOM hostd.
type limitedBuffer struct {
	total     int64
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.total += int64(len(p))
	if l.limit <= 0 {
		return len(p), nil
	}
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}

// commandWaitDelay bounds how long Wait lingers after a kill or after the
// child exits with its pipes still held by a descendant.
const commandWaitDelay = 2 * time.Second

// batchMetaChars are characters cmd.exe interprets even inside Go's quoted
// arguments. Go's os/exec documents that its quoting is not safe for .bat/.cmd
// targets, and Windows runs those through cmd.exe.
const batchMetaChars = "&|<>^%!\"\r\n"

// validateBatchArgs refuses arguments a .bat/.cmd wrapper would let cmd.exe
// execute: an artifact named "a&calc.exe" passed to analyzeHeadless.bat would
// otherwise run calc.exe. It is a no-op for real executables.
func validateBatchArgs(binary string, args []string) error {
	ext := strings.ToLower(filepath.Ext(binary))
	if ext != ".bat" && ext != ".cmd" {
		return nil
	}
	for _, a := range args {
		if i := strings.IndexAny(a, batchMetaChars); i >= 0 {
			return fmt.Errorf("refusing to pass argument %q to batch wrapper %s: character %q would be interpreted by cmd.exe; rename the file to drop it", a, filepath.Base(binary), a[i])
		}
	}
	return nil
}

// runCommand runs a subprocess strictly via exec.CommandContext (no shell
// interpolation) with bounded timeout and capped stdout/stderr buffers.
func runCommand(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
	if req.Binary == "" {
		return ToolExecResult{ExitCode: -1}, errors.New("empty command binary")
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if err := validateBatchArgs(req.Binary, req.Args); err != nil {
		return ToolExecResult{ExitCode: -1}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, req.Binary, req.Args...)
	configureProcessTree(cmd)
	// A grandchild that outlives the kill (or a daemon such as the adb server
	// inheriting our pipes) must not hold Wait open forever.
	cmd.WaitDelay = commandWaitDelay
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	if len(req.Env) > 0 {
		cmd.Env = append(os.Environ(), req.Env...)
	}
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	var stdout, stderr limitedBuffer
	stdout.limit = maxCommandOutputBytes
	stderr.limit = maxCommandOutputBytes
	if req.StdoutLimit > 0 {
		stdout.limit = req.StdoutLimit
	}
	if req.StderrLimit > 0 {
		stderr.limit = req.StderrLimit
	}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err := cmd.Run()
	dur := time.Since(start).Milliseconds()

	res := ToolExecResult{
		Stdout:      boundedUTF8(stdout.buf.String(), stdout.limit),
		Stderr:      boundedUTF8(stderr.buf.String(), stderr.limit),
		StdoutBytes: stdout.total, StderrBytes: stderr.total, StdoutTruncated: stdout.truncated, StderrTruncated: stderr.truncated,
		DurationMs: dur,
		Truncated:  stdout.truncated || stderr.truncated,
	}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res, context.DeadlineExceeded
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		res.ExitCode = -1
		return res, err
	}
	return res, nil
}

// runCommandRaw executes a command and returns bounded raw stdout bytes (used
// for binary outputs like `adb exec-out screencap -p`).
func runCommandRaw(ctx context.Context, binary string, args []string, timeout time.Duration, maxBytes int64) ([]byte, string, error) {
	if binary == "" {
		return nil, "", errors.New("empty command binary")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	if err := validateBatchArgs(binary, args); err != nil {
		return nil, "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binary, args...)
	configureProcessTree(cmd)
	cmd.WaitDelay = commandWaitDelay
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	var stderr limitedBuffer
	stderr.limit = 64 << 10
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, "", err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdoutPipe, maxBytes+1))
	overflow := int64(len(data)) > maxBytes
	if overflow {
		// We stopped reading, so the child is about to block on a full pipe;
		// kill it now instead of waiting out the whole timeout.
		cancel()
	}
	waitErr := cmd.Wait()
	if overflow {
		return nil, stderr.buf.String(), fmt.Errorf("command output exceeded %d byte limit", maxBytes)
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return nil, stderr.buf.String(), context.DeadlineExceeded
	}
	if readErr != nil {
		return nil, stderr.buf.String(), readErr
	}
	if waitErr != nil {
		return nil, stderr.buf.String(), waitErr
	}
	return data, stderr.buf.String(), nil
}
