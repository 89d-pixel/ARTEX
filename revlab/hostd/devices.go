package hostd

// Device management center: emulator inventory and lifecycle, `adb connect`,
// APK install, and a streaming workspace upload for samples too large for the
// base64 /v1/workspace/sync API.
//
// Every subprocess goes through runTool with an explicit argv. Emulator
// start/stop argv comes exclusively from revlab/emulator's validated builders;
// this file never concatenates user input into a command string.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/emulator"
)

const (
	emulatorListTimeout   = 8 * time.Second
	emulatorActionTimeout = 60 * time.Second
	// avdLaunchGrace is how long a detached `emulator -avd` launch is watched
	// for an immediate failure (bad AVD config, missing system image, HVF/KVM
	// unavailable) before it is reported as "starting".
	avdLaunchGrace     = 4 * time.Second
	adbConnectTimeout  = 15 * time.Second
	adbInstallTimeout  = 3 * time.Minute
	avdNameProbeLimit  = 16 // cap `adb emu avd name` round-trips per listing
	actionOutputMax    = 8 << 10
	installOutputMax   = 16 << 10
	connectOutputMax   = 4 << 10
	detachedOutputMax  = 64 << 10
	maxEmulatorNameLen = 128

	// maxWorkspaceUploadBytes bounds POST /v1/workspace/upload. ARTEX caps
	// sample uploads at 256 MiB; the headroom covers future server limits.
	maxWorkspaceUploadBytes = 512 << 20
)

var (
	reADBHostname    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$`)
	reDecimalPort    = regexp.MustCompile(`^[0-9]{1,5}$`)
	reInstanceIndex  = regexp.MustCompile(`^[0-9]{1,4}$`)
	reSHA256Hex      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reInstallFailure = regexp.MustCompile(`Failure \[([A-Za-z0-9_]+)(?::\s*([^\]]*))?\]`)
	reBadgingPackage = regexp.MustCompile(`package: name='([A-Za-z][A-Za-z0-9_.]*)'`)

	metadataHostnames = map[string]bool{
		"metadata":                   true,
		"metadata.google.internal":   true,
		"instance-data":              true,
		"instance-data.ec2.internal": true,
	}
	awsMetadataIPv6 = net.ParseIP("fd00:ec2::254")

	managedEmulatorKinds = map[revlab.EmulatorKind]bool{
		revlab.EmuMuMu:     true,
		revlab.EmuAVD:      true,
		revlab.EmuLDPlayer: true,
		revlab.EmuRedroid:  true,
	}
)

// runTool executes req through Config.CommandRunner when set (tests),
// otherwise through the shell-free, output-capped runCommand. Every hostd
// handler and MCP tool goes through here so tests can assert exact argv.
func (s *Server) runTool(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
	if s.cfg.CommandRunner != nil {
		result, err := s.cfg.CommandRunner(ctx, req)
		return boundToolResult(result, req), err
	}
	return runCommand(ctx, req)
}

// registerDeviceRoutes wires the device management center into s.mux.
func (s *Server) registerDeviceRoutes() {
	s.mux.HandleFunc("POST /v1/devices/{id}/frida/run", s.requireAuth(s.handleFridaRun))
	s.mux.HandleFunc("GET /v1/devices/{id}/frida/runs/{executionID}", s.requireAuth(s.handleFridaRunStatus))
	s.mux.HandleFunc("POST /v1/devices/{id}/frida/runs/{executionID}/stop", s.requireAuth(s.handleFridaRunStop))
	s.mux.HandleFunc("POST /v1/devices/{id}/frida/runs/{executionID}/reconcile", s.requireAuth(s.handleFridaRunReconcile))
	s.mux.HandleFunc("GET /v1/devices/{id}/runtime-identity", s.requireAuth(s.handleRuntimeIdentity))
	s.mux.HandleFunc("GET /v1/emulators", s.requireAuth(s.handleEmulators))
	s.mux.HandleFunc("POST /v1/emulators/action", s.requireAuth(s.handleEmulatorAction))
	s.mux.HandleFunc("POST /v1/devices/connect", s.requireAuth(s.handleDeviceConnect))
	s.mux.HandleFunc("POST /v1/devices/disconnect", s.requireAuth(s.handleDeviceDisconnect))
	s.mux.HandleFunc("POST /v1/devices/{id}/install", s.requireAuth(s.handleDeviceInstall))
	s.mux.HandleFunc("POST /v1/workspace/upload", s.requireAuth(s.handleWorkspaceUpload))
	s.mux.HandleFunc("GET /v1/workspace/file", s.requireAuth(s.handleWorkspaceFile))
	s.mux.HandleFunc("GET /v1/devices/{id}/packages", s.requireAuth(s.handleDevicePackages))
	s.mux.HandleFunc("POST /v1/devices/{id}/pull-apk", s.requireAuth(s.handleDevicePullAPK))
	s.mux.HandleFunc("POST /v1/devices/{id}/runtime-snapshots", s.requireAuth(s.handleRuntimeSnapshot))
	s.mux.HandleFunc("POST /v1/devices/{id}/runtime-evidence", s.requireAuth(s.handleRuntimeEvidence))
	s.mux.HandleFunc("POST /v1/devices/{id}/fixture-tests", s.requireAuth(s.handleFixtureTests))
	s.mux.HandleFunc("POST /v1/devices/{id}/package-versions", s.requireAuth(s.handlePackageVersions))
	s.mux.HandleFunc("POST /v1/devices/{id}/app-action", s.requireAuth(s.handleDeviceAppAction))
	s.mux.HandleFunc("POST /v1/devices/{id}/push-ca", s.requireAuth(s.handleDevicePushCA))
	s.mux.HandleFunc("POST /v1/devices/{id}/frida/ensure", s.requireAuth(s.handleDeviceFridaEnsure))
	s.mux.HandleFunc("POST /v1/devices/{id}/frida/trace", s.requireAuth(s.handleDeviceFridaTrace))
}

// ---------- GET /v1/emulators ----------

func (s *Server) handleEmulators(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	list, warnings := s.collectEmulators(ctx)
	snap := s.Snapshot()
	writeJSON(w, http.StatusOK, EmulatorListResponse{
		HostID:    snap.Host.ID,
		HostOS:    snap.Host.OS,
		Emulators: list,
		Count:     len(list),
		Warnings:  warnings,
	})
}

// collectEmulators merges three sources into one list:
//  1. vendor CLIs (mumu-cli / MuMuManager / dnconsole / docker) for instances
//     that exist whether or not they are booted;
//  2. AVD profiles found by the probe, with running ones mapped to their
//     emulator-NNNN serial via `adb emu avd name`;
//  3. every remaining adb device (USB phones, `adb connect`ed targets).
//
// A failing vendor CLI is reported in warnings instead of failing the request,
// so one broken emulator install does not hide the others.
func (s *Server) collectEmulators(ctx context.Context) ([]EmulatorInfo, []string) {
	devices := s.listLiveDevices(ctx)
	snap := s.Snapshot()
	reg := emulatorRegistry(snap)

	out := []EmulatorInfo{}
	var warnings []string
	for _, kind := range []revlab.EmulatorKind{revlab.EmuMuMu, revlab.EmuLDPlayer, revlab.EmuRedroid} {
		if emulatorBinary(snap, kind, "list") == "" {
			continue
		}
		p, ok := reg.Get(snap.Host.OS, kind)
		if !ok {
			continue
		}
		entries, err := s.listManagedInstances(ctx, p, snap.Host.OS)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", kind, err))
			continue
		}
		out = append(out, entries...)
	}
	out = append(out, s.avdInstances(ctx, snap, devices)...)
	out = mergeADBDevices(out, devices)

	for i := range out {
		out[i].HostID = snap.Host.ID
		if out[i].Platform == "" {
			out[i].Platform = revlab.PlatformAndroid
		}
	}
	stateRank := map[string]int{"running": 0, "unknown": 1, "stopped": 2}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if stateRank[a.State] != stateRank[b.State] {
			return stateRank[a.State] < stateRank[b.State]
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.DisplayName != b.DisplayName {
			return a.DisplayName < b.DisplayName
		}
		return a.ID < b.ID
	})
	return out, warnings
}

func (s *Server) listManagedInstances(ctx context.Context, p emulator.Provider, hostOS revlab.HostOS) ([]EmulatorInfo, error) {
	c, err := p.ListCommand()
	if err != nil {
		return nil, err
	}
	stdout, err := s.emulatorRunner(emulatorListTimeout)(ctx, c)
	if err != nil {
		return nil, err
	}
	devs, err := p.ParseList(stdout)
	if err != nil {
		return nil, err
	}
	handles := managedInstanceHandles(p.Kind(), hostOS, stdout, devs)
	out := make([]EmulatorInfo, 0, len(devs))
	for i, d := range devs {
		info := EmulatorInfo{
			ID:           d.ID,
			Name:         handles[i],
			DisplayName:  d.Name,
			Kind:         d.Kind,
			Platform:     d.Platform,
			ABI:          d.ABI,
			State:        "stopped",
			ADBAddr:      d.ADBAddr,
			Controllable: handles[i] != "",
		}
		if info.Kind == "" {
			info.Kind = p.Kind()
		}
		if d.Online {
			info.State = "running"
			info.DeviceID = d.ID
		} else if info.Name != "" {
			// A stopped instance has no adb serial yet; give it an id that
			// cannot collide with a real device id.
			info.ID = string(info.Kind) + ":" + info.Name
		}
		if info.Name == "" {
			info.Name = d.ID
		}
		out = append(out, info)
	}
	return out, nil
}

// managedInstanceHandles recovers the start/stop handle (instance index) for
// each parsed instance. The emulator package's DeviceSummary keeps the adb
// address but not the vendor index, so it is re-derived here per vendor. An
// empty handle marks the instance as not controllable rather than guessing.
func managedInstanceHandles(kind revlab.EmulatorKind, hostOS revlab.HostOS, stdout []byte, devs []revlab.DeviceSummary) []string {
	handles := make([]string, len(devs))
	switch kind {
	case revlab.EmuMuMu:
		if idx := mumuIndices(hostOS, stdout); len(idx) == len(devs) {
			copy(handles, idx)
		}
	case revlab.EmuLDPlayer:
		// dnconsole instance n listens for adb on 127.0.0.1:5555+2n.
		for i, d := range devs {
			if _, portStr, err := net.SplitHostPort(d.ADBAddr); err == nil {
				if port, err := strconv.Atoi(portStr); err == nil && port >= 5555 && (port-5555)%2 == 0 {
					handles[i] = strconv.Itoa((port - 5555) / 2)
				}
			}
		}
	case revlab.EmuRedroid:
		for i, d := range devs {
			handles[i] = strings.TrimPrefix(d.Name, "artex-redroid-")
		}
	}
	for i, h := range handles {
		if !reInstanceIndex.MatchString(h) {
			handles[i] = ""
		}
	}
	return handles
}

// mumuIndices extracts instance indices in the same order emulator.MuMuMac /
// emulator.MuMuWindows ParseList emit them.
func mumuIndices(hostOS revlab.HostOS, stdout []byte) []string {
	trimmed := bytes.TrimSpace(stdout)
	switch hostOS {
	case revlab.HostDarwin:
		var info struct {
			Return struct {
				Results []struct {
					Index json.Number `json:"index"`
				} `json:"results"`
			} `json:"return"`
		}
		if err := json.Unmarshal(trimmed, &info); err != nil {
			return nil
		}
		out := make([]string, 0, len(info.Return.Results))
		for _, r := range info.Return.Results {
			out = append(out, r.Index.String())
		}
		return out
	case revlab.HostWindows:
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return nil
		}
		type inst struct {
			Index json.Number `json:"index"`
		}
		if _, single := probe["index"]; single {
			var one inst
			if err := json.Unmarshal(trimmed, &one); err != nil {
				return nil
			}
			return []string{one.Index.String()}
		}
		keys := make([]string, 0, len(probe))
		for k := range probe {
			if _, err := strconv.Atoi(k); err == nil {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			a, _ := strconv.Atoi(keys[i])
			b, _ := strconv.Atoi(keys[j])
			return a < b
		})
		out := make([]string, 0, len(keys))
		for _, k := range keys {
			var one inst
			if err := json.Unmarshal(probe[k], &one); err != nil {
				return nil
			}
			if one.Index == "" {
				one.Index = json.Number(k)
			}
			out = append(out, one.Index.String())
		}
		return out
	}
	return nil
}

func (s *Server) avdInstances(ctx context.Context, snap ProbeResult, devices []revlab.DeviceSummary) []EmulatorInfo {
	if len(snap.AVDNames) == 0 {
		return nil
	}
	running := s.runningAVDs(ctx, snap, devices)
	out := make([]EmulatorInfo, 0, len(snap.AVDNames))
	for _, name := range snap.AVDNames {
		info := EmulatorInfo{
			ID:           "avd:" + name,
			Name:         name,
			DisplayName:  name,
			Kind:         revlab.EmuAVD,
			Platform:     revlab.PlatformAndroid,
			State:        "stopped",
			Controllable: snap.ToolPaths["avd_emulator"] != "",
		}
		if serial, ok := running[name]; ok {
			info.ID = serial
			info.State = "running"
			info.DeviceID = serial
			info.ADBAddr = serial
			info.Controllable = snap.ToolPaths["adb"] != ""
		}
		out = append(out, info)
	}
	return out
}

// runningAVDs maps AVD name -> adb serial for booted emulator-NNNN devices.
func (s *Server) runningAVDs(ctx context.Context, snap ProbeResult, devices []revlab.DeviceSummary) map[string]string {
	out := make(map[string]string)
	adbPath := snap.ToolPaths["adb"]
	if adbPath == "" {
		return out
	}
	probed := 0
	for _, d := range devices {
		// Probe all online emulator-* serials regardless of heuristic Kind
		// (e.g. when LDPlayer is also installed alongside Android Studio AVDs);
		// parseAVDNameOutput safely discards non-AVD "KO: ..." responses.
		if !d.Online || !strings.HasPrefix(d.ID, "emulator-") || validateDeviceID(d.ID) != nil {
			continue
		}
		if probed >= avdNameProbeLimit {
			break
		}
		probed++
		res, err := s.runTool(ctx, ToolExecRequest{
			Binary:  adbPath,
			Args:    []string{"-s", d.ID, "emu", "avd", "name"},
			Timeout: 3 * time.Second,
		})
		if err != nil || res.ExitCode != 0 {
			continue
		}
		if name := parseAVDNameOutput(res.Stdout); name != "" {
			out[name] = d.ID
		}
	}
	return out
}

// parseAVDNameOutput reads `adb emu avd name`: the AVD name, then "OK".
// LDPlayer and other non-AVD emulator-NNNN serials answer "KO: ...".
func parseAVDNameOutput(stdout string) string {
	for _, line := range strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line == "OK":
			continue
		case strings.HasPrefix(line, "KO"):
			return ""
		default:
			return line
		}
	}
	return ""
}

// mergeADBDevices attaches live adb devices to the instance they belong to
// (matched by serial or adb address) and appends the rest as unmanaged
// devices. adb is the source of truth for "running": an instance whose serial
// is online in adb is reachable regardless of what the vendor CLI said.
func mergeADBDevices(entries []EmulatorInfo, devices []revlab.DeviceSummary) []EmulatorInfo {
	match := func(d revlab.DeviceSummary) int {
		for i, e := range entries {
			for _, k := range []string{e.ID, e.ADBAddr, e.DeviceID} {
				if k != "" && (k == d.ID || (d.ADBAddr != "" && k == d.ADBAddr)) {
					return i
				}
			}
		}
		return -1
	}
	for _, d := range devices {
		if i := match(d); i >= 0 {
			e := &entries[i]
			e.DeviceID = d.ID
			if d.Online {
				e.State = "running"
				e.ID = d.ID
			}
			if e.ABI == "" {
				e.ABI = d.ABI
			}
			if e.ADBAddr == "" {
				e.ADBAddr = d.ADBAddr
			}
			continue
		}
		state := "unknown" // adb lists it, but offline / unauthorized
		if d.Online {
			state = "running"
		}
		entries = append(entries, EmulatorInfo{
			ID:          d.ID,
			Name:        d.ID,
			DisplayName: d.Name,
			Kind:        d.Kind,
			Platform:    d.Platform,
			ABI:         d.ABI,
			State:       state,
			ADBAddr:     d.ADBAddr,
			DeviceID:    d.ID,
		})
	}
	return entries
}

func emulatorRegistry(snap ProbeResult) *emulator.Registry {
	tp := snap.ToolPaths
	paths := emulator.Paths{
		LDConsole:        tp["ldplayer"],
		AVDEmulator:      tp["avd_emulator"],
		ADB:              tp["adb"],
		ContainerRuntime: firstNonEmpty(tp["docker"], tp["redroid"]),
	}
	switch snap.Host.OS {
	case revlab.HostDarwin:
		paths.MuMuCLIMac = tp["mumu"]
	case revlab.HostWindows:
		paths.MuMuManagerWin = tp["mumu"]
	}
	return emulator.DefaultRegistry(paths)
}

// emulatorBinary returns the detected binary a kind/action needs, or "".
// Gating on probe results keeps hostd from executing the emulator package's
// default install paths on hosts where the product was never detected.
func emulatorBinary(snap ProbeResult, kind revlab.EmulatorKind, action string) string {
	tp := snap.ToolPaths
	switch kind {
	case revlab.EmuMuMu:
		return tp["mumu"]
	case revlab.EmuLDPlayer:
		return tp["ldplayer"]
	case revlab.EmuRedroid:
		return firstNonEmpty(tp["docker"], tp["redroid"])
	case revlab.EmuAVD:
		if action == "stop" {
			return tp["adb"]
		}
		return tp["avd_emulator"]
	}
	return ""
}

func (s *Server) emulatorRunner(timeout time.Duration) emulator.Runner {
	return func(ctx context.Context, c emulator.Command) ([]byte, error) {
		res, err := s.runTool(ctx, ToolExecRequest{Binary: c.Path, Args: c.Args, Timeout: timeout})
		if err != nil {
			return []byte(res.Stdout), fmt.Errorf("%s: %w", c.String(), err)
		}
		if res.ExitCode != 0 {
			return []byte(res.Stdout), fmt.Errorf("%s exited %d: %s", c.String(), res.ExitCode, firstLine(res.Stderr, res.Stdout))
		}
		return []byte(res.Stdout), nil
	}
}

// ---------- POST /v1/emulators/action ----------

func (s *Server) handleEmulatorAction(w http.ResponseWriter, r *http.Request) {
	var req EmulatorActionRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	kind := revlab.EmulatorKind(strings.ToLower(strings.TrimSpace(req.Kind)))
	action := strings.ToLower(strings.TrimSpace(req.Action))
	name := strings.TrimSpace(req.Name)
	result := EmulatorActionResult{Kind: string(kind), Name: name, Action: action}
	fail := func(status int, msg string) {
		result.OK = false
		result.Error = msg
		writeJSON(w, status, result)
	}

	if !managedEmulatorKinds[kind] {
		fail(http.StatusBadRequest, fmt.Sprintf("unsupported emulator kind %q (want mumu, avd, ldplayer or redroid)", req.Kind))
		return
	}
	if action != "start" && action != "stop" {
		fail(http.StatusBadRequest, fmt.Sprintf("unsupported emulator action %q (want start or stop)", req.Action))
		return
	}
	if name == "" || len(name) > maxEmulatorNameLen {
		fail(http.StatusBadRequest, `name is required: the instance handle from GET /v1/emulators (MuMu/LDPlayer/redroid index such as "0", or an AVD name)`)
		return
	}

	snap := s.Snapshot()
	p, ok := emulatorRegistry(snap).Get(snap.Host.OS, kind)
	if !ok {
		fail(http.StatusBadRequest, fmt.Sprintf("%s emulators are not supported on %s hosts", kind, snap.Host.OS))
		return
	}
	if emulatorBinary(snap, kind, action) == "" {
		fail(http.StatusServiceUnavailable, fmt.Sprintf("%s tooling was not detected on this host; install it, then POST /v1/probe to rescan", kind))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), emulatorActionTimeout+10*time.Second)
	defer cancel()

	instance := name
	if kind == revlab.EmuAVD {
		if action == "start" {
			if len(snap.AVDNames) > 0 && !slices.Contains(snap.AVDNames, name) {
				fail(http.StatusNotFound, fmt.Sprintf("AVD %q not found on this host (known: %s)", name, strings.Join(snap.AVDNames, ", ")))
				return
			}
		} else {
			serial, err := s.resolveAVDSerial(ctx, snap, name)
			if err != nil {
				fail(http.StatusConflict, err.Error())
				return
			}
			instance = serial
		}
	}

	var (
		c   emulator.Command
		err error
	)
	if action == "start" {
		c, err = p.StartCommand(instance, emulator.StartOptions{Headless: req.Headless})
	} else {
		c, err = p.StopCommand(instance)
	}
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, emulator.ErrInvalidArgument) {
			status = http.StatusBadRequest
		}
		fail(status, err.Error())
		return
	}
	result.Command = c.String()

	lockKey := string(kind) + "/" + name
	if !s.beginEmulatorAction(lockKey) {
		fail(http.StatusConflict, fmt.Sprintf("another start/stop for %s %q is still in progress", kind, name))
		return
	}
	defer s.endEmulatorAction(lockKey)

	if kind == revlab.EmuAVD && action == "start" {
		res, pid, alive, err := s.launchDetached(ctx, c)
		result.DurationMs = res.DurationMs
		result.ExitCode = res.ExitCode
		result.Output = truncateStr(combinedOutput(res), actionOutputMax)
		if err != nil {
			fail(http.StatusBadGateway, "launch emulator: "+err.Error())
			return
		}
		if !alive {
			fail(http.StatusBadGateway, fmt.Sprintf("emulator exited during startup (exit %d): %s", res.ExitCode, firstLine(res.Stderr, res.Stdout)))
			return
		}
		result.OK, result.Detached, result.PID = true, true, pid
		result.State = "starting"
		result.Message = fmt.Sprintf("AVD %s is booting; it shows up in /v1/devices once adb sees it", name)
		writeJSON(w, http.StatusOK, result)
		return
	}

	// Some vendors clear adb_port as soon as close succeeds. Resolve the
	// validated handle first; never guess a port from the other live devices.
	var stopAddr string
	if action == "stop" && kind != revlab.EmuAVD && snap.ToolPaths["adb"] != "" {
		instances, _ := s.listManagedInstances(ctx, p, snap.Host.OS)
		for _, e := range instances {
			if e.Controllable && e.Name == name {
				stopAddr, _ = validateADBConnectAddress(e.ADBAddr)
				break
			}
		}
	}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: c.Path, Args: c.Args, Timeout: emulatorActionTimeout})
	result.ExitCode = res.ExitCode
	result.DurationMs = res.DurationMs
	result.Output = truncateStr(combinedOutput(res), actionOutputMax)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		fail(status, fmt.Sprintf("%s %s failed: %v", kind, action, err))
		return
	}
	if res.ExitCode != 0 {
		fail(http.StatusBadGateway, fmt.Sprintf("%s %s exited %d: %s", kind, action, res.ExitCode, firstLine(res.Stderr, res.Stdout)))
		return
	}
	// mumu-cli / MuMuManager exit 0 and report failures in a JSON errcode.
	if code, msg, ok := vendorErrcode(res.Stdout); ok && code != 0 {
		fail(http.StatusBadGateway, fmt.Sprintf("%s %s rejected by vendor CLI: errcode=%d %s", kind, action, code, msg))
		return
	}

	result.OK = true
	switch {
	case action == "start":
		result.State = "starting"
	case kind == revlab.EmuRedroid:
		result.State = "stopped" // `docker rm -f` returns after the container is gone
	default:
		result.State = "stopping"
	}
	result.Message = fmt.Sprintf("%s %s %s requested", kind, name, action)
	if action == "stop" {
		if stopAddr != "" {
			if err := s.disconnectADB(ctx, snap.ToolPaths["adb"], stopAddr); err != nil {
				result.Message += "; " + err.Error()
			}
		}
		s.refreshDeviceList(ctx)
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) beginEmulatorAction(key string) bool {
	s.emuMu.Lock()
	defer s.emuMu.Unlock()
	if s.emuInflight == nil {
		s.emuInflight = make(map[string]bool)
	}
	if s.emuInflight[key] {
		return false
	}
	s.emuInflight[key] = true
	return true
}

func (s *Server) endEmulatorAction(key string) {
	s.emuMu.Lock()
	delete(s.emuInflight, key)
	s.emuMu.Unlock()
}

// resolveAVDSerial accepts an adb serial ("emulator-5554") or an AVD name and
// returns the serial of the running instance.
func (s *Server) resolveAVDSerial(ctx context.Context, snap ProbeResult, name string) (string, error) {
	if strings.HasPrefix(name, "emulator-") {
		return name, nil
	}
	devices := s.listLiveDevices(ctx)
	if serial, ok := s.runningAVDs(ctx, snap, devices)[name]; ok {
		return serial, nil
	}
	return "", fmt.Errorf("AVD %q is not running (no emulator-NNNN adb device reports that name)", name)
}

// launchDetached starts a long-running emulator process without tying it to
// the HTTP request, watches it for avdLaunchGrace, and reports whether it is
// still alive. The background Wait reaps the child whenever it exits.
func (s *Server) launchDetached(ctx context.Context, c emulator.Command) (ToolExecResult, int, bool, error) {
	if s.cfg.CommandRunner != nil {
		res, err := s.cfg.CommandRunner(ctx, ToolExecRequest{Binary: c.Path, Args: c.Args, Timeout: avdLaunchGrace})
		return res, 0, err == nil && res.ExitCode == 0, err
	}
	// Outlive the request, but never the hostd that owns this process tree.
	s.ownedMu.Lock()
	if s.ownedClosed {
		s.ownedMu.Unlock()
		return ToolExecResult{ExitCode: -1}, 0, false, errors.New("hostd is shutting down")
	}
	cmd := exec.CommandContext(s.ownedCtx, c.Path, c.Args...)
	configureProcessTree(cmd)
	// Detach stdio completely (nil attaches os.DevNull) so long-lived emulator
	// processes never hold pipes open to hostd or receive SIGPIPE after launch.
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	start := time.Now()
	if err := cmd.Start(); err != nil {
		s.ownedMu.Unlock()
		return ToolExecResult{ExitCode: -1}, 0, false, err
	}
	pid := cmd.Process.Pid
	waitCh := make(chan error, 1)
	s.ownedCommands.Add(1)
	s.ownedMu.Unlock()
	go func() { defer s.ownedCommands.Done(); waitCh <- cmd.Wait() }()

	timer := time.NewTimer(avdLaunchGrace)
	defer timer.Stop()
	select {
	case werr := <-waitCh:
		res := ToolExecResult{DurationMs: time.Since(start).Milliseconds()}
		var ee *exec.ExitError
		switch {
		case errors.As(werr, &ee):
			res.ExitCode = ee.ExitCode()
		case werr != nil:
			res.ExitCode = -1
			return res, pid, false, werr
		}
		return res, pid, false, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	return ToolExecResult{DurationMs: time.Since(start).Milliseconds()}, pid, true, nil
}

// vendorErrcode reads {"errcode":N,"message"|"errmsg":...} from MuMu CLIs.
func vendorErrcode(stdout string) (int, string, bool) {
	var v struct {
		ErrCode *int   `json:"errcode"`
		Message string `json:"message"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &v); err != nil || v.ErrCode == nil {
		return 0, "", false
	}
	return *v.ErrCode, firstNonEmpty(v.Message, v.ErrMsg), true
}

// ---------- POST /v1/devices/connect ----------

func (s *Server) handleDeviceConnect(w http.ResponseWriter, r *http.Request) {
	var req ADBConnectRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	addr, err := validateADBConnectAddress(req.Address)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		writeJSONError(w, http.StatusServiceUnavailable, errADBNotFound.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), adbConnectTimeout+10*time.Second)
	defer cancel()

	result := ADBConnectResult{Address: addr, Devices: []revlab.DeviceSummary{}}
	res, err := s.runTool(ctx, ToolExecRequest{Binary: adbPath, Args: []string{"connect", addr}, Timeout: adbConnectTimeout})
	output := combinedOutput(res)
	result.Output = truncateStr(output, connectOutputMax)
	if err != nil {
		result.Error = fmt.Sprintf("adb connect %s failed: %v", addr, err)
		writeJSON(w, http.StatusBadGateway, result)
		return
	}
	connected, msg := parseADBConnectOutput(res.ExitCode, output)
	result.Message = msg
	result.Devices = s.listLiveDevices(ctx)
	if !connected {
		result.Error = fmt.Sprintf("adb connect %s failed: %s", addr, firstNonEmpty(msg, "no output from adb"))
		writeJSON(w, http.StatusBadGateway, result)
		return
	}
	for i := range result.Devices {
		if result.Devices[i].ID == addr {
			d := result.Devices[i]
			result.Device = &d
			break
		}
	}
	result.OK, result.Connected = true, true
	writeJSON(w, http.StatusOK, result)
}

// POST /v1/devices/disconnect requires a specific TCP endpoint. Bare
// `adb disconnect` would drop every TCP connection on the host.
func (s *Server) handleDeviceDisconnect(w http.ResponseWriter, r *http.Request) {
	var req ADBConnectRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	addr, err := validateADBConnectAddress(req.Address)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		writeJSONError(w, http.StatusServiceUnavailable, errADBNotFound.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), adbConnectTimeout+10*time.Second)
	defer cancel()
	if err := s.disconnectADB(ctx, adbPath, addr); err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "address": addr, "devices": s.refreshDeviceList(ctx),
	})
}

func (s *Server) disconnectADB(ctx context.Context, adbPath, addr string) error {
	res, err := s.runTool(ctx, ToolExecRequest{Binary: adbPath, Args: []string{"disconnect", addr}, Timeout: 5 * time.Second})
	if err != nil {
		return fmt.Errorf("adb disconnect %s failed: %w", addr, err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		return fmt.Errorf("adb disconnect %s exited %d: %s", addr, res.ExitCode, firstLine(res.Stderr, res.Stdout))
	}
	return nil
}

// listLiveDevices serves the cached snapshot for a custom Prober. Ask that
// source for a new snapshot after a mutation, just as we do for live adb.
func (s *Server) refreshDeviceList(ctx context.Context) []revlab.DeviceSummary {
	if s.cfg.Prober != nil {
		s.RefreshProbe(ctx)
	}
	return s.listLiveDevices(ctx)
}

// parseADBConnectOutput interprets `adb connect`. Older adb builds exit 0 even
// when the connection failed, so the text decides.
func parseADBConnectOutput(exitCode int, output string) (bool, string) {
	msg := firstLine(output)
	lower := strings.ToLower(output)
	if exitCode != 0 {
		return false, msg
	}
	for _, bad := range []string{"failed", "cannot", "unable", "refused", "no route", "timed out", "error"} {
		if strings.Contains(lower, bad) {
			return false, msg
		}
	}
	return strings.Contains(lower, "connected to"), msg
}

// validateADBConnectAddress accepts "host:port" (IPv6 as "[::1]:5555") and
// returns it normalized. It rejects anything adb could read as an option,
// shell metacharacters, IPv6 zones, and addresses that are never a device:
// unspecified, broadcast, multicast, link-local (incl. 169.254.169.254) and the
// AWS IPv6 metadata endpoint.
func validateADBConnectAddress(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" || len(addr) > 262 {
		return "", errors.New(`address must be host:port, e.g. "192.168.1.20:5555"`)
	}
	for _, r := range addr {
		if r <= 0x20 || r >= 0x7f {
			return "", fmt.Errorf("address %q contains whitespace, control or non-ASCII characters", addr)
		}
	}
	if strings.HasPrefix(addr, "-") {
		return "", fmt.Errorf("address %q must not start with '-'", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf(`address %q is not host:port (e.g. "192.168.1.20:5555", "[fd00::5]:5555")`, addr)
	}
	if !reDecimalPort.MatchString(port) {
		return "", fmt.Errorf("port %q must be 1-65535", port)
	}
	if n, _ := strconv.Atoi(port); n < 1 || n > 65535 {
		return "", fmt.Errorf("port %q must be 1-65535", port)
	}
	if strings.Contains(host, "%") {
		return "", fmt.Errorf("IPv6 zone identifiers are not supported in %q", addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if isNeverADBTarget(ip) {
			return "", fmt.Errorf("address %s is unspecified, broadcast, multicast, link-local or a cloud metadata endpoint; it cannot be an adb device", host)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	lower := strings.ToLower(host)
	if len(host) > 253 || !reADBHostname.MatchString(host) {
		return "", fmt.Errorf("host %q must be an IP address or DNS hostname", host)
	}
	if metadataHostnames[lower] {
		return "", fmt.Errorf("host %q is a cloud metadata endpoint", host)
	}
	return net.JoinHostPort(host, port), nil
}

func isNeverADBTarget(ip net.IP) bool {
	return ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.Equal(net.IPv4bcast) || ip.Equal(awsMetadataIPv6)
}

// ---------- POST /v1/devices/{id}/install ----------

func (s *Server) handleDeviceInstall(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req DeviceInstallRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	result := DeviceInstallResult{DeviceID: deviceID, TaskID: req.TaskID, RelPath: req.RelPath}
	fail := func(status int, msg string) {
		result.OK, result.Installed = false, false
		result.Error = msg
		writeJSON(w, status, result)
	}

	apkPath, err := s.resolveTaskArtifact(req.TaskID, req.RelPath)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, fs.ErrNotExist) {
			status = http.StatusNotFound
			err = fmt.Errorf("%s/%s is not in this host's workspace; sync it with POST /v1/workspace/upload first", req.TaskID, req.RelPath)
		}
		fail(status, err.Error())
		return
	}
	if !strings.EqualFold(filepath.Ext(apkPath), ".apk") {
		fail(http.StatusBadRequest, fmt.Sprintf("only .apk files can be installed (got %q); split bundles (.apks/.xapk) are not supported", filepath.Base(apkPath)))
		return
	}
	if ok, err := hasZIPHeader(apkPath); err != nil {
		fail(http.StatusInternalServerError, "read APK: "+err.Error())
		return
	} else if !ok {
		fail(http.StatusBadRequest, fmt.Sprintf("%s is not an APK (missing ZIP header)", req.RelPath))
		return
	}
	adbPath := s.toolPath("adb")
	if adbPath == "" {
		fail(http.StatusServiceUnavailable, errADBNotFound.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), adbInstallTimeout+30*time.Second)
	defer cancel()
	if aapt2 := s.toolPath("aapt2"); aapt2 != "" {
		if res, err := s.runTool(ctx, ToolExecRequest{Binary: aapt2, Args: []string{"dump", "badging", apkPath}, Timeout: 15 * time.Second}); err == nil && res.ExitCode == 0 {
			if m := reBadgingPackage.FindStringSubmatch(res.Stdout); m != nil {
				result.Package = m[1]
			}
		}
	}

	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  adbPath,
		Args:    []string{"-s", deviceID, "install", "-r", apkPath},
		Timeout: adbInstallTimeout,
	})
	output := combinedOutput(res)
	result.Output = truncateStr(output, installOutputMax)
	result.ExitCode = res.ExitCode
	result.DurationMs = res.DurationMs
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		fail(status, fmt.Sprintf("adb install on %s failed: %v", deviceID, err))
		return
	}
	if res.ExitCode != 0 || !hasLine(output, "Success") {
		reason := firstLine(res.Stderr, res.Stdout)
		if m := reInstallFailure.FindStringSubmatch(output); m != nil {
			reason = m[1]
			if strings.TrimSpace(m[2]) != "" {
				reason += ": " + strings.TrimSpace(m[2])
			}
		}
		// The device rejected the package (ABI, signature, downgrade, storage):
		// a client-visible outcome, not a hostd fault.
		fail(http.StatusUnprocessableEntity, fmt.Sprintf("adb install on %s failed: %s", deviceID, firstNonEmpty(reason, fmt.Sprintf("exit %d", res.ExitCode))))
		return
	}
	result.OK, result.Installed = true, true
	result.Message = "Success"
	writeJSON(w, http.StatusOK, result)
}

func hasZIPHeader(p string) (bool, error) {
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return magic == [4]byte{'P', 'K', 0x03, 0x04}, nil
}

// ---------- POST /v1/workspace/upload ----------

// handleWorkspaceUpload streams a raw request body into
// <workspace>/<task_id>/<rel_path> (query parameters), verifying sha256 when
// given, and commits with an atomic rename. Unlike /v1/workspace/sync it never
// holds the file (or a base64 copy of it) in memory.
func (s *Server) handleWorkspaceUpload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	taskID, relPath := q.Get("task_id"), q.Get("rel_path")
	if experimentNamespace(relPath) {
		if validateTaskID(taskID) != nil {
			writeJSONError(w, 400, "invalid task")
			return
		}
		s.handleRuntimeUpload(w, r, taskID, relPath, q.Get("sha256"))
		return
	}
	if err := validateTaskID(taskID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	want := strings.ToLower(strings.TrimSpace(q.Get("sha256")))
	if want != "" && !reSHA256Hex.MatchString(want) {
		writeJSONError(w, http.StatusBadRequest, "sha256 must be 64 lowercase hex characters")
		return
	}
	taskDir, err := safeJoin(s.cfg.WorkspaceRoot, taskID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	targetPath, err := safeJoin(taskDir, relPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.ContentLength > maxWorkspaceUploadBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload exceeds %d MiB limit", maxWorkspaceUploadBytes>>20))
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxWorkspaceUploadBytes)
	defer body.Close()

	if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create target directory: "+err.Error())
		return
	}
	// MkdirAll may have walked through a symlink planted after the first check.
	if _, err := safeJoin(taskDir, relPath); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".upload-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create temp file: "+err.Error())
		return
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hasher), body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload exceeds %d MiB limit", maxWorkspaceUploadBytes>>20))
			return
		}
		writeJSONError(w, http.StatusBadRequest, "read upload body: "+err.Error())
		return
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if want != "" && want != got {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("sha256 mismatch: got %s, want %s", got, want))
		return
	}
	if err := tmp.Sync(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "flush upload: "+err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "close upload: "+err.Error())
		return
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "commit upload: "+err.Error())
		return
	}
	committed = true
	writeJSON(w, http.StatusOK, WorkspaceSyncResponse{
		TaskID:  taskID,
		RelPath: relPath,
		SHA256:  got,
		Size:    size,
	})
}

// ---------- small helpers ----------

func combinedOutput(res ToolExecResult) string {
	return strings.TrimSpace(strings.TrimSpace(res.Stdout) + "\n" + strings.TrimSpace(res.Stderr))
}

// firstLine returns the first non-empty line across texts.
func firstLine(texts ...string) string {
	for _, t := range texts {
		for _, line := range strings.Split(strings.ReplaceAll(t, "\r\n", "\n"), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				return truncateStr(line, 512)
			}
		}
	}
	return ""
}

func hasLine(text, want string) bool {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ---------- installed apps: packages / pull-apk / app-action ----------

const (
	adbQueryTimeout   = 20 * time.Second
	adbPullTimeout    = 4 * time.Minute
	appActionTimeout  = 20 * time.Second
	maxListedPackages = 4096
	// maxPulledAPKBytes matches the ARTEX server's 256 MiB sample limit, so
	// anything hostd accepts the server can import.
	maxPulledAPKBytes = 256 << 20
	// maxWorkspaceFileBytes bounds GET /v1/workspace/file.
	maxWorkspaceFileBytes = 256 << 20
	pulledAPKDir          = "pulled"
	defaultPullTaskID     = "revlab" // same as the server's revlabNoTaskHostdTaskID
)

var (
	// Android install paths look like
	// /data/app/~~QKq1kZ3e_Fw0X0bQ==/com.example-AbC_dE==/base.apk. The
	// allowlist has no whitespace or shell metacharacters; adb pull receives
	// the path as one argv entry anyway.
	reRemoteAPKPath = regexp.MustCompile(`^/[A-Za-z0-9._/+=~@,-]+$`)
	reDumpsysFlags  = regexp.MustCompile(`(?m)^\s*(?:pkgFlags|flags)=\[([^\]]*)\]`)
	reDumpsysABI    = regexp.MustCompile(`(?m)^\s*primaryCpuAbi=(\S+)`)
	reDeviceABI     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
)

func validateRemoteAPKPath(p string) error {
	if len(p) > 1024 || !reRemoteAPKPath.MatchString(p) || strings.Contains(p, "..") || !strings.HasSuffix(p, ".apk") {
		return fmt.Errorf("unexpected remote APK path %q", p)
	}
	return nil
}

// adbForDevice validates the path id and returns it with the adb binary,
// writing the error response itself when either is unusable.
func (s *Server) adbForDevice(w http.ResponseWriter, r *http.Request) (deviceID, adbPath string, ok bool) {
	deviceID = r.PathValue("id")
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return "", "", false
	}
	adbPath = s.toolPath("adb")
	if adbPath == "" {
		writeJSONError(w, http.StatusServiceUnavailable, errADBNotFound.Error())
		return "", "", false
	}
	return deviceID, adbPath, true
}

// adbShell runs `adb -s <id> shell <args...>`. Every element of args is a
// validated constant or allowlisted token; nothing is joined into a string.
func (s *Server) adbShell(ctx context.Context, adbPath, deviceID string, timeout time.Duration, args ...string) (ToolExecResult, error) {
	argv := append([]string{"-s", deviceID, "shell"}, args...)
	return s.runTool(ctx, ToolExecRequest{Binary: adbPath, Args: argv, Timeout: timeout})
}

// ---------- GET /v1/devices/{id}/packages ----------

func (s *Server) handleDevicePackages(w http.ResponseWriter, r *http.Request) {
	deviceID, adbPath, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	includeSystem := queryFlag(r.URL.Query().Get("include_system"))
	ctx, cancel := context.WithTimeout(r.Context(), 2*adbQueryTimeout+10*time.Second)
	defer cancel()

	listArgs := []string{"pm", "list", "packages", "-f"}
	if !includeSystem {
		listArgs = append(listArgs, "-3")
	}
	res, err := s.adbShell(ctx, adbPath, deviceID, adbQueryTimeout, listArgs...)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb pm list packages on %s failed: %v", deviceID, err))
		return
	}
	if res.ExitCode != 0 {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb pm list packages on %s exited %d: %s", deviceID, res.ExitCode, firstLine(res.Stderr, res.Stdout)))
		return
	}
	pkgs := parsePMListPackages(res.Stdout)

	if includeSystem {
		// Updated system apps live under /data/app, so the install path alone
		// cannot tell system from third-party; `pm list packages -3` can.
		thirdParty := map[string]bool{}
		known := false
		if tp, err := s.adbShell(ctx, adbPath, deviceID, adbQueryTimeout, "pm", "list", "packages", "-3"); err == nil && tp.ExitCode == 0 {
			known = true
			for _, p := range parsePMListPackages(tp.Stdout) {
				thirdParty[p.Package] = true
			}
		}
		for i := range pkgs {
			if known {
				pkgs[i].IsSystem = !thirdParty[pkgs[i].Package]
			} else {
				pkgs[i].IsSystem = isSystemAPKPath(pkgs[i].APKPath)
			}
		}
	}

	// Running state is best effort: a device whose ps is broken still lists apps.
	if procs := s.deviceProcesses(ctx, adbPath, deviceID); len(procs) > 0 {
		for i := range pkgs {
			pkgs[i].PID, pkgs[i].Running = processPID(procs, pkgs[i].Package)
		}
	}
	writeJSON(w, http.StatusOK, DevicePackagesResponse{
		DeviceID: deviceID,
		HostID:   s.Snapshot().Host.ID,
		Packages: pkgs,
	})
}

// parsePMListPackages parses `pm list packages [-f]` lines:
//
//	package:/data/app/~~x==/com.a-y==/base.apk=com.a   (with -f)
//	package:com.a                                       (without -f)
//
// The path may itself contain '=', so the package is what follows the last
// '='. Lines whose package name fails validation are dropped; an odd path
// only blanks apk_path.
func parsePMListPackages(out string) []DevicePackage {
	seen := map[string]bool{}
	pkgs := []DevicePackage{}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "package:")
		if !ok {
			continue
		}
		apk, pkg := "", rest
		if i := strings.LastIndex(rest, "="); i >= 0 {
			apk, pkg = rest[:i], rest[i+1:]
		}
		if validatePackageName(pkg) != nil || seen[pkg] {
			continue
		}
		if apk != "" && validateRemoteAPKPath(apk) != nil {
			apk = ""
		}
		seen[pkg] = true
		pkgs = append(pkgs, DevicePackage{Package: pkg, APKPath: apk})
		if len(pkgs) >= maxListedPackages {
			break
		}
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Package < pkgs[j].Package })
	return pkgs
}

func isSystemAPKPath(p string) bool {
	for _, prefix := range []string{"/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/apex/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

type deviceProcess struct {
	PID  int
	Name string
}

// deviceProcesses lists device processes with `ps -A -o PID,NAME` (Android
// 8+), falling back to plain `ps` (Android <= 7, where `ps` already shows every
// process and rejects -A). nil means neither worked.
func (s *Server) deviceProcesses(ctx context.Context, adbPath, deviceID string) []deviceProcess {
	for _, args := range [][]string{{"ps", "-A", "-o", "PID,NAME"}, {"ps"}} {
		res, err := s.adbShell(ctx, adbPath, deviceID, adbQueryTimeout, args...)
		if err != nil || res.ExitCode != 0 {
			continue
		}
		if procs := parsePSOutput(res.Stdout); len(procs) > 0 {
			return procs
		}
	}
	return nil
}

// parsePSOutput reads any ps layout whose header names a PID column and whose
// last column is the process name ("PID NAME", or toybox/toolbox
// "USER PID PPID VSZ RSS WCHAN ADDR S NAME").
func parsePSOutput(out string) []deviceProcess {
	pidCol := -1
	var procs []deviceProcess
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if pidCol < 0 {
			if i := slices.Index(fields, "PID"); i >= 0 {
				pidCol = i
			}
			continue
		}
		if len(fields) <= pidCol+1 {
			continue
		}
		pid, err := strconv.Atoi(fields[pidCol])
		if err != nil || pid <= 0 {
			continue
		}
		procs = append(procs, deviceProcess{PID: pid, Name: fields[len(fields)-1]})
	}
	return procs
}

// processPID returns the main process of pkg. Apps may also run ":remote"
// style sub-processes; those count as running when the main one is gone.
func processPID(procs []deviceProcess, pkg string) (int, bool) {
	sub := 0
	for _, p := range procs {
		if p.Name == pkg {
			return p.PID, true
		}
		if sub == 0 && strings.HasPrefix(p.Name, pkg+":") {
			sub = p.PID
		}
	}
	return sub, sub > 0
}

func fridaServerRunning(procs []deviceProcess) bool {
	for _, p := range procs {
		if strings.Contains(strings.ToLower(p.Name), "frida") {
			return true
		}
	}
	return false
}

// remoteAPKPath resolves the base APK of pkg with `pm path`. errPackageMissing
// means the package is not installed on the device.
var errPackageMissing = errors.New("package is not installed on the device")

func (s *Server) remoteAPKPath(ctx context.Context, adbPath, deviceID, pkg string) (string, error) {
	res, err := s.adbShell(ctx, adbPath, deviceID, adbQueryTimeout, "pm", "path", pkg)
	if err != nil {
		return "", fmt.Errorf("adb pm path %s: %w", pkg, err)
	}
	p, perr := parsePMPath(res.Stdout)
	if perr != nil {
		if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
			return "", fmt.Errorf("%s: %w", pkg, errPackageMissing)
		}
		return "", perr
	}
	return p, nil
}

// parsePMPath picks base.apk from `pm path` (split installs list several
// APKs), else the first listed path.
func parsePMPath(out string) (string, error) {
	var paths []string
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "package:"); ok && p != "" {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return "", errors.New("pm path returned no package: lines")
	}
	chosen := paths[0]
	for _, p := range paths {
		if strings.HasSuffix(p, "/base.apk") {
			chosen = p
			break
		}
	}
	if err := validateRemoteAPKPath(chosen); err != nil {
		return "", err
	}
	return chosen, nil
}

// ---------- POST /v1/devices/{id}/pull-apk ----------

func (s *Server) handleDevicePullAPK(w http.ResponseWriter, r *http.Request) {
	deviceID, adbPath, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	var req PullAPKRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	pkg := strings.TrimSpace(req.Package)
	if err := validatePackageName(pkg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	taskID := strings.TrimSpace(string(req.TaskID))
	if taskID == "" {
		taskID = defaultPullTaskID
	}
	if err := validateTaskID(taskID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	taskDir, err := safeJoin(s.cfg.WorkspaceRoot, taskID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	pullDir, err := safeJoin(taskDir, pulledAPKDir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), adbQueryTimeout+adbPullTimeout+30*time.Second)
	defer cancel()

	remote, err := s.remoteAPKPath(ctx, adbPath, deviceID, pkg)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errPackageMissing) {
			status = http.StatusNotFound
		}
		writeJSONError(w, status, fmt.Sprintf("locate APK of %s on %s: %v", pkg, deviceID, err))
		return
	}

	if err := os.MkdirAll(pullDir, 0o750); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create pull directory: "+err.Error())
		return
	}
	// MkdirAll may have walked through a symlink planted after the first check.
	if _, err := safeJoin(taskDir, pulledAPKDir); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	tmp, err := os.CreateTemp(pullDir, ".pull-*.part")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create temp file: "+err.Error())
		return
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  adbPath,
		Args:    []string{"-s", deviceID, "pull", remote, tmpPath},
		Timeout: adbPullTimeout,
	})
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		writeJSONError(w, status, fmt.Sprintf("adb pull %s from %s failed: %v", remote, deviceID, err))
		return
	}
	if res.ExitCode != 0 {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb pull %s from %s exited %d: %s", remote, deviceID, res.ExitCode, firstLine(res.Stderr, res.Stdout)))
		return
	}

	sum, size, err := hashPulledAPK(tmpPath)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errPulledTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSONError(w, status, fmt.Sprintf("pulled %s: %v", remote, err))
		return
	}
	filename := fmt.Sprintf("%s-%s.apk", pkg, sum[:12])
	relPath := pulledAPKDir + "/" + filename
	finalPath, err := safeJoin(taskDir, relPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "chmod pulled APK: "+err.Error())
		return
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "commit pulled APK: "+err.Error())
		return
	}
	committed = true
	writeJSON(w, http.StatusOK, PullAPKResult{
		DeviceID:   deviceID,
		TaskID:     taskID,
		Package:    pkg,
		RemotePath: remote,
		RelPath:    relPath,
		Filename:   filename,
		SHA256:     sum,
		SizeBytes:  size,
		StoredPath: finalPath,
	})
}

var errPulledTooLarge = fmt.Errorf("APK exceeds the %d MiB limit", maxPulledAPKBytes>>20)

// hashPulledAPK checks size and the ZIP local-file header, then returns the
// sha256. adb pull exits 0 on some devices even when it wrote nothing useful,
// so an empty or non-ZIP file is an error, not a sample.
func hashPulledAPK(p string) (string, int64, error) {
	info, err := os.Stat(p)
	if err != nil {
		return "", 0, err
	}
	if info.Size() > maxPulledAPKBytes {
		return "", 0, errPulledTooLarge
	}
	if ok, err := hasZIPHeader(p); err != nil {
		return "", 0, err
	} else if !ok {
		return "", 0, errors.New("not an APK (missing ZIP header)")
	}
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ---------- GET /v1/workspace/file ----------

// handleWorkspaceFile streams <workspace>/<task_id>/<rel_path> back so an
// ARTEX server on another machine (or in a container) can import what hostd
// pulled. Symlinked leaves are refused; safeJoin rejects traversal.
func (s *Server) handleWorkspaceFile(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	taskID, relPath := q.Get("task_id"), q.Get("rel_path")
	if strings.HasPrefix(filepath.ToSlash(filepath.Clean(relPath)), "revlab/runtime-snapshots/") {
		s.serveRuntimeArtifact(w, taskID, relPath)
		return
	}
	if err := validateTaskID(taskID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	taskDir, err := safeJoin(s.cfg.WorkspaceRoot, taskID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	full, err := safeJoin(taskDir, relPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, fmt.Sprintf("%s/%s not found in this host's workspace", taskID, relPath))
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "stat file: "+err.Error())
		return
	}
	if !info.Mode().IsRegular() {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("%s/%s is not a regular file", taskID, relPath))
		return
	}
	if info.Size() > maxWorkspaceFileBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("file is %d MiB, above the %d MiB download limit", info.Size()>>20, maxWorkspaceFileBytes>>20))
		return
	}
	f, err := os.Open(full)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "open file: "+err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(full)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(f, info.Size()))
}

// ---------- POST /v1/devices/{id}/app-action ----------

func (s *Server) handleDeviceAppAction(w http.ResponseWriter, r *http.Request) {
	deviceID, adbPath, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	var req AppActionRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	pkg := strings.TrimSpace(req.Package)
	if err := validatePackageName(pkg); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	result := AppActionResult{DeviceID: deviceID, Package: pkg, Action: action}

	ctx, cancel := context.WithTimeout(r.Context(), 4*appActionTimeout)
	defer cancel()
	start := time.Now()

	switch action {
	case "launch", "stop":
		args := []string{"am", "force-stop", pkg}
		if action == "launch" {
			args = []string{"monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"}
		}
		res, err := s.adbShell(ctx, adbPath, deviceID, appActionTimeout, args...)
		output := combinedOutput(res)
		result.Output = truncateStr(output, actionOutputMax)
		result.DurationMs = res.DurationMs
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("%s %s on %s failed: %v", action, pkg, deviceID, err))
			return
		}
		// monkey exits 0 on several Android builds even when it found nothing
		// to start, so its text decides.
		if action == "launch" && (strings.Contains(output, "No activities found") || strings.Contains(output, "monkey aborted")) {
			writeJSONError(w, http.StatusUnprocessableEntity, fmt.Sprintf("cannot launch %s on %s: not installed or no LAUNCHER activity (%s)", pkg, deviceID, firstLine(output)))
			return
		}
		if res.ExitCode != 0 {
			writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("%s %s on %s exited %d: %s", action, pkg, deviceID, res.ExitCode, firstLine(res.Stderr, res.Stdout)))
			return
		}
	case "debug_info":
		info, err := s.appDebugInfo(ctx, adbPath, deviceID, pkg)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, errPackageMissing) {
				status = http.StatusNotFound
			}
			writeJSONError(w, status, fmt.Sprintf("debug_info %s on %s: %v", pkg, deviceID, err))
			return
		}
		result.AppDebugInfo = info
		result.DurationMs = time.Since(start).Milliseconds()
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported app action %q (want launch, stop or debug_info)", req.Action))
		return
	}
	result.OK = true
	writeJSON(w, http.StatusOK, result)
}

// appDebugInfo gathers what an operator needs before attaching a debugger or
// Frida: is the app up (pid), where its APK lives, android:debuggable, whether
// a frida-server is running, and the ABI the app was installed for.
func (s *Server) appDebugInfo(ctx context.Context, adbPath, deviceID, pkg string) (*AppDebugInfo, error) {
	apkPath, err := s.remoteAPKPath(ctx, adbPath, deviceID, pkg)
	if err != nil {
		return nil, err
	}
	info := &AppDebugInfo{APKPath: apkPath}

	if res, err := s.adbShell(ctx, adbPath, deviceID, appActionTimeout, "dumpsys", "package", pkg); err == nil && res.ExitCode == 0 {
		info.Debuggable, info.ABI = parseDumpsysPackage(res.Stdout, pkg)
	}
	if info.ABI == "" {
		if res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "getprop", "ro.product.cpu.abi"); err == nil && res.ExitCode == 0 {
			if abi := strings.TrimSpace(res.Stdout); reDeviceABI.MatchString(abi) {
				info.ABI = abi
			}
		}
	}

	procs := s.deviceProcesses(ctx, adbPath, deviceID)
	info.FridaServerRunning = fridaServerRunning(procs)
	// pidof (Android 7+) is exact for the main process; ps covers older builds.
	if res, err := s.adbShell(ctx, adbPath, deviceID, 5*time.Second, "pidof", pkg); err == nil && res.ExitCode == 0 {
		if f := strings.Fields(res.Stdout); len(f) > 0 {
			if pid, err := strconv.Atoi(f[0]); err == nil && pid > 0 {
				info.PID, info.Running = pid, true
			}
		}
	}
	if !info.Running {
		info.PID, info.Running = processPID(procs, pkg)
	}
	return info, nil
}

// parseDumpsysPackage extracts DEBUGGABLE and primaryCpuAbi from the
// "Package [pkg]" section of `dumpsys package <pkg>`. Other sections (shared
// users, other packages in the same output) are ignored.
func parseDumpsysPackage(out, pkg string) (debuggable bool, abi string) {
	marker := "Package [" + pkg + "]"
	start := strings.Index(out, marker)
	if start < 0 {
		return false, ""
	}
	section := out[start+len(marker):]
	if next := strings.Index(section, "Package ["); next >= 0 {
		section = section[:next]
	}
	for _, m := range reDumpsysFlags.FindAllStringSubmatch(section, -1) {
		if slices.Contains(strings.Fields(m[1]), "DEBUGGABLE") {
			debuggable = true
		}
	}
	if m := reDumpsysABI.FindStringSubmatch(section); m != nil && m[1] != "null" && reDeviceABI.MatchString(m[1]) {
		abi = m[1]
	}
	return debuggable, abi
}

// ---------- POST /v1/devices/{id}/push-ca ----------

const (
	// A CA PEM is ~1-2 KiB; 64 KiB leaves room for a chain without letting
	// the endpoint become a generic file-drop onto the device.
	maxPushCABodyBytes  = 64 << 10
	defaultCAFilename   = "artex-mitmproxy-ca.crt"
	pushCARemoteDir     = "/sdcard/Download/"
	adbPushCATimeout    = 30 * time.Second
	maxCAFilenameLength = 128
)

var reCAFilename = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// PushCARequest is the body of POST /v1/devices/{id}/push-ca.
type PushCARequest struct {
	PEM      string `json:"pem"`
	Filename string `json:"filename,omitempty"`
}

func validateCAFilename(name string) error {
	if len(name) > maxCAFilenameLength || !reCAFilename.MatchString(name) || strings.Trim(name, ".") == "" {
		return fmt.Errorf("invalid filename %q (allowed: A-Z a-z 0-9 . _ -, max %d chars)", name, maxCAFilenameLength)
	}
	return nil
}

// validateCAPEM accepts only PEM text whose first block is a CERTIFICATE, so
// a private key or arbitrary payload cannot be pushed under a .crt name.
func validateCAPEM(raw string) error {
	if !strings.Contains(raw, "-----BEGIN CERTIFICATE-----") || !strings.Contains(raw, "-----END CERTIFICATE-----") {
		return errors.New("pem must contain -----BEGIN CERTIFICATE----- and -----END CERTIFICATE-----")
	}
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return errors.New("pem does not decode to a CERTIFICATE block")
	}
	return nil
}

// handleDevicePushCA drops the ARTEX MITM CA into the device's Download
// folder so the user can install it from Settings. This replaces the browser
// blob: download, which the macOS desktop WKWebView silently swallows.
func (s *Server) handleDevicePushCA(w http.ResponseWriter, r *http.Request) {
	deviceID, adbPath, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPushCABodyBytes)
	var req PushCARequest
	// +1 so the MaxBytesReader (not the inner LimitReader) trips on oversize
	// bodies and we can answer 413 instead of a confusing "unexpected EOF".
	if err := decodeJSONBody(r, &req, maxPushCABodyBytes+1); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds %d bytes", maxPushCABodyBytes))
			return
		}
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := validateCAPEM(req.PEM); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = defaultCAFilename
	}
	if err := validateCAFilename(filename); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	data := []byte(req.PEM)
	tmp, err := os.CreateTemp("", "artex-ca-*.crt")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create temp file: "+err.Error())
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		writeJSONError(w, http.StatusInternalServerError, "chmod temp file: "+err.Error())
		return
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		writeJSONError(w, http.StatusInternalServerError, "write temp file: "+err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "close temp file: "+err.Error())
		return
	}

	remotePath := pushCARemoteDir + filename
	ctx, cancel := context.WithTimeout(r.Context(), adbPushCATimeout+5*time.Second)
	defer cancel()
	res, err := s.runTool(ctx, ToolExecRequest{
		Binary:  adbPath,
		Args:    []string{"-s", deviceID, "push", tmpPath, remotePath},
		Timeout: adbPushCATimeout,
	})
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		writeJSONError(w, status, fmt.Sprintf("adb push CA to %s:%s failed: %v", deviceID, remotePath, err))
		return
	}
	if res.ExitCode != 0 {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("adb push CA to %s:%s exited %d: %s", deviceID, remotePath, res.ExitCode, strings.TrimSpace(res.Stderr+" "+res.Stdout)))
		return
	}
	sum := sha256.Sum256(data)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"device_id":   deviceID,
		"remote_path": remotePath,
		"sha256":      hex.EncodeToString(sum[:]),
		"bytes":       len(data),
	})
}
