package server

// RevLab device management center (ARTEX side).
//
// Each handler validates its input, resolves the target hostd strictly by
// host_id, and relays the hostd JSON result. Endpoint validation, dial-time
// SSRF guards, redirect refusal and per-endpoint credential scoping live in
// revlab_routes.go (resolveHostEndpoint, newHostdRequest, httpClient /
// streamClient); every hostd call here goes through them.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/revlab"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabEmulatorFanout      = 8                // concurrent hostd queries for GET /api/revlab/emulators
	revlabEmulatorListTimeout = 15 * time.Second // per host; hostd itself bounds vendor CLIs at 8s
	revlabEmulatorsPerHostMax = 512
	revlabActionTimeout       = 90 * time.Second // hostd allows 60s for the vendor CLI
	revlabConnectTimeout      = 40 * time.Second
	revlabInstallTimeout      = 6 * time.Minute // upload up to 256 MiB + adb install (3 min on hostd)
	revlabRelayMaxBytes       = 1 << 20
	revlabNoTaskHostdTaskID   = "revlab" // hostd workspace task for samples uploaded without a task
)

var (
	reRevlabEmulatorName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	revlabEmulatorKinds  = map[string]bool{"mumu": true, "avd": true, "ldplayer": true, "redroid": true}
	revlabAWSMetadataV6  = net.ParseIP("fd00:ec2::254")
)

// revlabEmulatorJSON mirrors hostd.EmulatorInfo plus the host fields the UI
// needs to route actions back (web/src/components/revlab/types.ts RevlabEmulator).
type revlabEmulatorJSON struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DisplayName  string `json:"display_name,omitempty"`
	Kind         string `json:"kind"`
	Platform     string `json:"platform"`
	ABI          string `json:"abi"`
	State        string `json:"state"`
	Running      bool   `json:"running"`
	ADBAddr      string `json:"adb_addr"`
	DeviceID     string `json:"device_id,omitempty"`
	HostID       string `json:"host_id"`
	HostName     string `json:"host_name"`
	HostOS       string `json:"host_os"`
	Controllable bool   `json:"controllable"`
}

type revlabHostError struct {
	HostID   string `json:"host_id"`
	HostName string `json:"host_name,omitempty"`
	Error    string `json:"error"`
}

// GET /api/revlab/emulators
func (s *Server) revlabListEmulators(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	hosts, err := svc.store.ListHosts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list revlab hosts: "+err.Error())
		return
	}
	var targets []revlabstore.HostRecord
	for _, h := range hosts {
		if h.Online && h.Endpoint != "" {
			targets = append(targets, h)
		}
	}

	type hostResult struct {
		emulators []revlabEmulatorJSON
		errs      []revlabHostError
	}
	results := make([]hostResult, len(targets))
	sem := make(chan struct{}, revlabEmulatorFanout)
	var wg sync.WaitGroup
	for i, h := range targets {
		wg.Add(1)
		go func(i int, h revlabstore.HostRecord) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), revlabEmulatorListTimeout)
			defer cancel()
			emus, warnings, err := svc.fetchHostEmulators(ctx, h)
			if err != nil {
				results[i].errs = append(results[i].errs, revlabHostError{HostID: h.ID, HostName: h.Name, Error: err.Error()})
				return
			}
			for _, warn := range warnings {
				results[i].errs = append(results[i].errs, revlabHostError{HostID: h.ID, HostName: h.Name, Error: warn})
			}
			results[i].emulators = emus
		}(i, h)
	}
	wg.Wait()

	out := make([]revlabEmulatorJSON, 0)
	errs := make([]revlabHostError, 0)
	for _, res := range results {
		out = append(out, res.emulators...)
		errs = append(errs, res.errs...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"emulators":     out,
		"count":         len(out),
		"hosts_queried": len(targets),
		"errors":        errs,
	})
}

func (svc *revlabService) fetchHostEmulators(ctx context.Context, h revlabstore.HostRecord) ([]revlabEmulatorJSON, []string, error) {
	endpoint, err := svc.resolveHostEndpoint(ctx, h.ID)
	if err != nil {
		return nil, nil, err
	}
	status, body, err := svc.callHostd(ctx, svc.httpClient, http.MethodGet, endpoint, "/v1/emulators", nil, "", -1)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, nil, fmt.Errorf("hostd GET /v1/emulators returned %d: %s", status, revlabErrorText(body))
	}
	var resp struct {
		Emulators []revlabEmulatorJSON `json:"emulators"`
		Warnings  []string             `json:"warnings"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, fmt.Errorf("decode hostd emulator list: %w", err)
	}
	if len(resp.Emulators) > revlabEmulatorsPerHostMax {
		resp.Emulators = resp.Emulators[:revlabEmulatorsPerHostMax]
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("emulator list truncated to %d entries", revlabEmulatorsPerHostMax))
	}
	out := make([]revlabEmulatorJSON, 0, len(resp.Emulators))
	for _, e := range resp.Emulators {
		if strings.TrimSpace(e.ID) == "" {
			continue
		}
		// The store's host record is authoritative for routing; never trust a
		// host_id echoed back by the node.
		e.HostID, e.HostName, e.HostOS = h.ID, h.Name, string(h.OS)
		e.Running = e.State == "running"
		if e.Platform == "" {
			e.Platform = string(revlab.PlatformAndroid)
		}
		out = append(out, e)
	}
	return out, resp.Warnings, nil
}

// POST /api/revlab/emulators/action
func (s *Server) revlabEmulatorAction(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var req struct {
		HostID   string `json:"host_id"`
		Kind     string `json:"kind"`
		Name     string `json:"name"`
		Action   string `json:"action"`
		Headless bool   `json:"headless"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	action := strings.ToLower(strings.TrimSpace(req.Action))
	name := strings.TrimSpace(req.Name)
	switch {
	case !revlabEmulatorKinds[kind]:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unsupported emulator kind %q (want mumu, avd, ldplayer or redroid)", req.Kind))
		return
	case action != "start" && action != "stop":
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unsupported emulator action %q (want start or stop)", req.Action))
		return
	case !reRevlabEmulatorName.MatchString(name):
		writeErr(w, http.StatusBadRequest, `invalid emulator name: use the "name" from GET /api/revlab/emulators (index such as "0" or an AVD name)`)
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), revlabActionTimeout)
	defer cancel()
	payload, _ := json.Marshal(map[string]any{"kind": kind, "name": name, "action": action, "headless": req.Headless})
	status, body, err := svc.callHostd(ctx, svc.streamClient, http.MethodPost, endpoint, "/v1/emulators/action", bytes.NewReader(payload), "application/json", int64(len(payload)))
	if err == nil && status == http.StatusOK && (action == "start" || action == "stop") {
		if !svc.refreshHostDevices(ctx, req.HostID, body) {
			svc.syncHostDevices(r.Context(), req.HostID)
		}
	}
	revlabRelay(w, req.HostID, status, body, err)
}

// POST /api/revlab/devices/connect
func (s *Server) revlabDeviceConnect(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var req struct {
		HostID  string `json:"host_id"`
		Address string `json:"address"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	addr, err := revlabCheckADBAddress(req.Address)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), revlabConnectTimeout)
	defer cancel()
	payload, _ := json.Marshal(map[string]string{"address": addr})
	status, body, err := svc.callHostd(ctx, svc.httpClient, http.MethodPost, endpoint, "/v1/devices/connect", bytes.NewReader(payload), "application/json", int64(len(payload)))
	if err == nil && status == http.StatusOK {
		// Keep /api/revlab/devices current without waiting for the next heartbeat.
		if !svc.refreshHostDevices(ctx, req.HostID, body) {
			svc.syncHostDevices(r.Context(), req.HostID)
		}
	}
	revlabRelay(w, req.HostID, status, body, err)
}

// POST /api/revlab/devices/disconnect
func (s *Server) revlabDeviceDisconnect(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var req struct {
		HostID  string `json:"host_id"`
		Address string `json:"address"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	addr, err := revlabCheckADBAddress(req.Address)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), revlabConnectTimeout)
	defer cancel()
	payload, _ := json.Marshal(map[string]string{"address": addr})
	status, body, err := svc.callHostd(ctx, svc.httpClient, http.MethodPost, endpoint, "/v1/devices/disconnect", bytes.NewReader(payload), "application/json", int64(len(payload)))
	if err == nil && status == http.StatusNotFound {
		writeErr(w, http.StatusNotImplemented, fmt.Sprintf("host %s does not support POST /v1/devices/disconnect (HTTP 404): upgrade revlab-hostd", req.HostID))
		return
	}
	if err == nil && status == http.StatusOK {
		// Keep /api/revlab/devices, /api/revlab/hosts and /api/revlab/status current immediately.
		if !svc.refreshHostDevices(ctx, req.HostID, body) {
			svc.syncHostDevices(r.Context(), req.HostID)
		}
	}
	revlabRelay(w, req.HostID, status, body, err)
}

// refreshHostDevices replaces the stored device list of hostID with the
// "devices" array of a hostd response. Returns true when body carried a valid
// devices field (including an empty array); returns false otherwise so callers
// can fall back to syncHostDevices.
func (svc *revlabService) refreshHostDevices(ctx context.Context, hostID string, hostdBody []byte) bool {
	devices, err := parseHostdDeviceList(hostdBody)
	if err != nil {
		return false
	}
	svc.storeHostDevices(ctx, hostID, devices)
	return true
}

// syncHostDevices fetches the live device list from hostd GET /v1/devices and
// writes it back to the host's store record. Best effort: errors only cost freshness.
func (svc *revlabService) syncHostDevices(ctx context.Context, hostID string) {
	syncCtx, cancel := context.WithTimeout(ctx, revlabLiveDevicesTimeout)
	defer cancel()
	live, err := svc.fetchLiveHostDevices(syncCtx, hostID)
	if err != nil {
		return
	}
	svc.storeHostDevices(syncCtx, hostID, live)
}

// revlabFlexInt64 accepts 7, "7", null or absent. The UI sends numeric task
// ids while target JSON renders them as strings.
type revlabFlexInt64 int64

func (n *revlabFlexInt64) UnmarshalJSON(b []byte) error {
	raw := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if raw == "" || raw == "null" {
		*n = 0
		return nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 0 {
		return fmt.Errorf("task_id must be a non-negative integer, got %s", string(b))
	}
	*n = revlabFlexInt64(v)
	return nil
}

// POST /api/revlab/devices/{id}/install
//
// Streams an uploaded sample from ARTEX's data dir into the hostd workspace
// (sha256-verified, atomically committed on the host) and then runs
// `adb -s <id> install -r` there. The hostd workspace mirrors ARTEX's layout:
// task N -> hostd task "N", no task -> hostd task "revlab"; rel_path unchanged.
func (s *Server) revlabDeviceInstall(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	if err := revlabValidateDeviceID(deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		HostID  string          `json:"host_id"`
		TaskID  revlabFlexInt64 `json:"task_id"`
		RelPath string          `json:"rel_path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	localPath, relPath, err := svc.sampleLocalPath(int64(req.TaskID), req.RelPath)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), revlabInstallTimeout)
	defer cancel()

	hostdTask := revlabNoTaskHostdTaskID
	if req.TaskID > 0 {
		hostdTask = strconv.FormatInt(int64(req.TaskID), 10)
	}
	shaHex, size, err := revlabFileSHA256(localPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash sample: "+err.Error())
		return
	}
	f, err := os.Open(localPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open sample: "+err.Error())
		return
	}
	defer f.Close()
	q := url.Values{"task_id": {hostdTask}, "rel_path": {relPath}, "sha256": {shaHex}}
	status, body, err := svc.callHostd(ctx, svc.streamClient, http.MethodPost, endpoint, "/v1/workspace/upload?"+q.Encode(), f, "application/octet-stream", size)
	if err != nil || status != http.StatusOK {
		if err == nil {
			err = fmt.Errorf("hostd returned %d: %s", status, revlabErrorText(body))
		}
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("sync sample %s to host %s failed: %v", relPath, req.HostID, err))
		return
	}

	payload, _ := json.Marshal(map[string]string{"task_id": hostdTask, "rel_path": relPath})
	status, body, err = svc.callHostd(ctx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/install", bytes.NewReader(payload), "application/json", int64(len(payload)))
	if err == nil {
		// Annotate the hostd result so the UI can tell which sample/host it refers to.
		var obj map[string]any
		if json.Unmarshal(body, &obj) == nil && obj != nil {
			obj["host_id"] = req.HostID
			obj["sha256"] = shaHex
			obj["size_bytes"] = size
			if b, mErr := json.Marshal(obj); mErr == nil {
				body = b
			}
		}
	}
	revlabRelay(w, req.HostID, status, body, err)
}

// sampleLocalPath resolves an uploaded sample under ARTEX's data dir and
// returns its absolute path plus the normalized (slash-separated) rel_path.
// It rejects absolute paths, "..", Windows-reserved names and symlinks that
// leave the sample root.
func (svc *revlabService) sampleLocalPath(taskID int64, rawRel string) (string, string, error) {
	rel := strings.ReplaceAll(strings.TrimSpace(rawRel), `\`, "/")
	if rel == "" || len(rel) > 512 || strings.ContainsRune(rel, 0) {
		return "", "", errors.New(`rel_path is required (e.g. "revlab/demo.apk" from the target's rel_path)`)
	}
	native := filepath.FromSlash(rel)
	if !filepath.IsLocal(native) {
		return "", "", fmt.Errorf("rel_path %q must be a relative path inside the sample directory", rawRel)
	}
	// Same base revlabUploadSample writes to; target.rel_path is relative to it.
	root, _ := svc.sampleBaseDir(taskID)
	full := filepath.Join(root, native)
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", fmt.Errorf("sample %q not found for task %d: %w", rel, taskID, os.ErrNotExist)
		}
		return "", "", fmt.Errorf("stat sample: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("sample %q is not a regular file", rel)
	}
	// Lstat refused a symlinked leaf; an intermediate symlinked directory must
	// still resolve inside root.
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", fmt.Errorf("resolve sample root: %w", err)
	}
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", fmt.Errorf("resolve sample: %w", err)
	}
	if relCheck, err := filepath.Rel(realRoot, realFull); err != nil || !filepath.IsLocal(relCheck) {
		return "", "", fmt.Errorf("sample %q resolves outside the sample directory", rel)
	}
	if info.Size() > revlabMaxUploadBytes {
		return "", "", fmt.Errorf("sample %q is %d MiB, above the %d MiB limit", rel, info.Size()>>20, revlabMaxUploadBytes>>20)
	}
	return full, filepath.ToSlash(native), nil
}

func revlabFileSHA256(p string) (string, int64, error) {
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

// revlabRequireHostEndpoint resolves a mandatory host_id. Mutating device
// actions never fall back to "some online host": the operator picked a host.
func (s *Server) revlabRequireHostEndpoint(w http.ResponseWriter, ctx context.Context, hostID string) (string, bool) {
	if strings.TrimSpace(hostID) == "" {
		writeErr(w, http.StatusBadRequest, "host_id is required")
		return "", false
	}
	if err := revlabValidateHostID(hostID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	endpoint, err := s.revlabSvc().resolveHostEndpoint(ctx, hostID)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errRevlabHostUnknown) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return "", false
	}
	return endpoint, true
}

// callHostd performs one hostd request through newHostdRequest (which decides
// whether the endpoint may receive the hostd token) and returns the status and
// a bounded body. contentLength < 0 means unknown/none.
func (svc *revlabService) callHostd(ctx context.Context, client *http.Client, method, endpoint, pathAndQuery string, body io.Reader, contentType string, contentLength int64) (int, []byte, error) {
	req, err := svc.newHostdRequest(ctx, method, endpoint, pathAndQuery, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if contentLength >= 0 && body != nil {
		req.ContentLength = contentLength
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("hostd %s %s unreachable: %w", method, strings.SplitN(pathAndQuery, "?", 2)[0], err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, revlabRelayMaxBytes))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read hostd response: %w", err)
	}
	return resp.StatusCode, data, nil
}

// revlabRelay writes a hostd response back to the browser. hostd's own 401/403
// mean ARTEX's hostd token is wrong; passing them through would make the web
// console think the *user's* session expired and log them out, so they become
// 502 with a configuration hint.
func revlabRelay(w http.ResponseWriter, hostID string, status int, body []byte, err error) {
	switch {
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("host %s rejected ARTEX's credentials (HTTP %d); check ARTEX_REVLAB_HOSTD_TOKEN matches that hostd's --token", hostID, status))
	case !json.Valid(body):
		code := status
		if code < 400 {
			code = http.StatusBadGateway
		}
		writeErr(w, code, fmt.Sprintf("host %s returned HTTP %d with a non-JSON body: %s", hostID, status, revlabErrorText(body)))
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

// revlabErrorText extracts {"error": "..."} from a hostd body, else a short prefix.
func revlabErrorText(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	text := strings.TrimSpace(string(body))
	if len(text) > 300 {
		text = text[:300] + "…"
	}
	return text
}

// revlabCheckADBAddress is the server-side pre-check for adb connect targets;
// hostd re-validates authoritatively. It rejects option-looking values,
// whitespace/control characters, and link-local / metadata / unspecified /
// multicast IPs so obviously bad requests never reach a host.
func revlabCheckADBAddress(raw string) (string, error) {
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
	if err != nil || host == "" {
		return "", fmt.Errorf(`address %q is not host:port (e.g. "192.168.1.20:5555")`, addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", fmt.Errorf("port %q must be 1-65535", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.Equal(net.IPv4bcast) || ip.Equal(revlabAWSMetadataV6) {
			return "", fmt.Errorf("address %s is unspecified, multicast, link-local or a cloud metadata endpoint", host)
		}
	} else if strings.ContainsAny(host, "%@/") {
		return "", fmt.Errorf("host %q is not a plain IP or DNS name", host)
	}
	return addr, nil
}

// --- Installed apps on a device: list, pull into RevLab, launch/stop/debug ---

const (
	revlabPackagesTimeout  = 60 * time.Second
	revlabPullAPKTimeout   = 6 * time.Minute // hostd: 4 min adb pull + download of up to 256 MiB
	revlabAppActionTimeout = 90 * time.Second
)

var (
	// Mirrors revlab/hostd rePackage; hostd re-validates.
	revlabPackagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]*$`)
	revlabAppActions     = map[string]bool{"launch": true, "stop": true, "debug_info": true}
)

func revlabValidatePackage(pkg string) error {
	if len(pkg) == 0 || len(pkg) > 128 || !revlabPackagePattern.MatchString(pkg) || strings.Contains(pkg, "..") {
		return fmt.Errorf("invalid package name %q: want an Android application id such as com.example.app", pkg)
	}
	return nil
}

// revlabAnnotate adds fields to a hostd JSON object body; a body that is not
// a JSON object is returned unchanged for revlabRelay to judge.
func revlabAnnotate(body []byte, fields map[string]any) []byte {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil || obj == nil {
		return body
	}
	for k, v := range fields {
		obj[k] = v
	}
	if b, err := json.Marshal(obj); err == nil {
		return b
	}
	return body
}

// GET /api/revlab/devices/{id}/packages?host_id=...&include_system=0|1
func (s *Server) revlabDevicePackages(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	if err := revlabValidateDeviceID(deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	q := r.URL.Query()
	hostID := q.Get("host_id")
	includeSystem := "0"
	switch strings.ToLower(strings.TrimSpace(q.Get("include_system"))) {
	case "1", "true", "yes", "on":
		includeSystem = "1"
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), hostID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), revlabPackagesTimeout)
	defer cancel()
	status, body, err := svc.callHostd(ctx, svc.streamClient, http.MethodGet, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/packages?include_system="+includeSystem, nil, "", -1)
	if err == nil && status == http.StatusOK {
		// The store's host id is what the UI routes by, not what the node says.
		body = revlabAnnotate(body, map[string]any{"host_id": hostID})
	}
	revlabRelay(w, hostID, status, body, err)
}

// POST /api/revlab/devices/{id}/app-action
func (s *Server) revlabDeviceAppAction(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	if err := revlabValidateDeviceID(deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		HostID  string `json:"host_id"`
		Package string `json:"package"`
		Action  string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	pkg := strings.TrimSpace(req.Package)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if err := revlabValidatePackage(pkg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !revlabAppActions[action] {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unsupported app action %q (want launch, stop or debug_info)", req.Action))
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), revlabAppActionTimeout)
	defer cancel()
	status, body, err := svc.appAction(ctx, endpoint, deviceID, pkg, action)
	if err == nil && status == http.StatusOK {
		body = revlabAnnotate(body, map[string]any{"host_id": req.HostID})
	}
	revlabRelay(w, req.HostID, status, body, err)
}

func (svc *revlabService) appAction(ctx context.Context, endpoint, deviceID, pkg, action string) (int, []byte, error) {
	payload, _ := json.Marshal(map[string]string{"package": pkg, "action": action})
	return svc.callHostd(ctx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/app-action", bytes.NewReader(payload), "application/json", int64(len(payload)))
}

// revlabPulledAPK is the subset of hostd's PullAPKResult the server trusts
// after validating it.
type revlabPulledAPK struct {
	Package    string `json:"package"`
	RemotePath string `json:"remote_path"`
	RelPath    string `json:"rel_path"`
	Filename   string `json:"filename"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
}

// POST /api/revlab/devices/{id}/pull-apk
//
// hostd pulls the installed APK off the device into its workspace; the server
// then downloads it (sha256-verified) into the same place an upload would
// land (<sample base>/<relDir>/<sha16>/<file>) and records a RevLab target.
// Copying instead of pointing at the hostd workspace keeps static analysis,
// install-back and the target list working when hostd runs on another machine.
func (s *Server) revlabDevicePullAPK(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	if err := revlabValidateDeviceID(deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		HostID  string          `json:"host_id"`
		Package string          `json:"package"`
		TaskID  revlabFlexInt64 `json:"task_id"`
		Launch  bool            `json:"launch"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	pkg := strings.TrimSpace(req.Package)
	if err := revlabValidatePackage(pkg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	taskID := int64(req.TaskID)
	if taskID > 0 && s.m != nil && s.m.pg != nil {
		task, err := s.m.pg.GetTask(taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "look up task: "+err.Error())
			return
		}
		if task == nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("task %d not found (deleted or never existed)", taskID))
			return
		}
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), revlabPullAPKTimeout)
	defer cancel()

	hostdTask := revlabNoTaskHostdTaskID
	if taskID > 0 {
		hostdTask = strconv.FormatInt(taskID, 10)
	}
	payload, _ := json.Marshal(map[string]string{"package": pkg, "task_id": hostdTask})
	status, body, err := svc.callHostd(ctx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/pull-apk", bytes.NewReader(payload), "application/json", int64(len(payload)))
	if err != nil || status != http.StatusOK {
		revlabRelay(w, req.HostID, status, body, err)
		return
	}
	pulled, err := revlabCheckPulledAPK(body, pkg)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("host %s: %v", req.HostID, err))
		return
	}
	safeName, err := revlabSafeFilename(pulled.Filename)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("host %s: %v", req.HostID, err))
		return
	}

	// hostd already announced the hash, so a known APK is matched before any
	// bytes are downloaded. The lock makes concurrent pulls of the same APK
	// converge on one project.
	unlock := revlabLockSample(pulled.SHA256)
	defer unlock()
	existing, found, err := svc.store.FindTargetBySHA256(r.Context(), pulled.SHA256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "look up existing sample: "+err.Error())
		return
	}
	needBytes := !found
	if found {
		if _, err := svc.revlabTargetSamplePath(existing); err != nil {
			needBytes = true // record survived, file did not: heal it from this pull
		}
	}

	staged, relPath := "", ""
	if needBytes {
		stagingDir := filepath.Join(svc.baseDataDir(), "revlab", ".staging")
		if err := os.MkdirAll(stagingDir, 0o750); err != nil {
			writeErr(w, http.StatusInternalServerError, "create staging dir: "+err.Error())
			return
		}
		staged, err = svc.downloadHostdFile(ctx, endpoint, req.HostID, hostdTask, pulled, stagingDir)
		if err != nil {
			writeErr(w, http.StatusBadGateway, fmt.Sprintf("fetch pulled APK %s from host %s: %v", pulled.RelPath, req.HostID, err))
			return
		}
		defer func() {
			if staged != "" {
				_ = os.Remove(staged)
			}
		}()
	}
	if !found {
		baseDir, relDir := svc.sampleBaseDir(taskID)
		relPath = path.Join(relDir, pulled.SHA256[:16], safeName)
		if err := commitRevlabUpload(staged, filepath.Join(baseDir, filepath.FromSlash(relPath))); err != nil {
			writeErr(w, http.StatusInternalServerError, "store pulled APK: "+err.Error())
			return
		}
		staged = ""
	}

	// Launch is a convenience on top of the import: the target exists either
	// way, so a launch failure is reported, not turned into an error status.
	launched, launchErr := false, ""
	if req.Launch {
		lctx, lcancel := context.WithTimeout(r.Context(), revlabAppActionTimeout)
		lstatus, lbody, lerr := svc.appAction(lctx, endpoint, deviceID, pkg, "launch")
		lcancel()
		switch {
		case lerr != nil:
			launchErr = lerr.Error()
		case lstatus != http.StatusOK:
			launchErr = fmt.Sprintf("hostd returned %d: %s", lstatus, revlabErrorText(lbody))
		default:
			launched = true
		}
	}

	sourceMeta := map[string]any{
		"package":          pkg,
		"source_device_id": deviceID,
		"source_host_id":   req.HostID,
		"remote_apk_path":  pulled.RemotePath,
	}
	var (
		rec        revlabstore.TargetRecord
		respStatus = http.StatusCreated
	)
	if found {
		var consumed bool
		rec, consumed, err = s.revlabAdoptDuplicate(r.Context(), existing, revlabSampleImport{
			stagedPath: staged, filename: safeName, label: pkg, taskID: taskID, meta: sourceMeta,
		})
		if consumed {
			staged = ""
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "update existing project: "+err.Error())
			return
		}
		respStatus = http.StatusOK
	} else {
		meta := map[string]any{
			"filename":   safeName,
			"size_bytes": pulled.SizeBytes,
			"phase":      string(revlab.PhaseStaticTriage),
		}
		for k, v := range sourceMeta {
			meta[k] = v
		}
		rec = revlabstore.TargetRecord{
			ID:        "tgt-" + pulled.SHA256[:12] + "-" + randomHex(4),
			TaskID:    taskID,
			Kind:      revlab.KindAPK,
			Platform:  revlab.PlatformAndroid,
			SHA256:    pulled.SHA256,
			Label:     pkg,
			RelPath:   relPath,
			Meta:      meta,
			CreatedAt: time.Now().UTC(),
		}
		if err := svc.store.UpsertTarget(r.Context(), rec); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// The project remembers the device it came from, so launch-task and the
	// project card know where to run dynamic analysis.
	if _, err := s.revlabUpdateProjectMeta(r.Context(), rec.ID, map[string]string{
		"device_id": deviceID, "host_id": req.HostID, "package_name": pkg,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "store project binding: "+err.Error())
		return
	}
	out := revlabTargetJSON(rec)
	out["launched"] = launched
	out["remote_path"] = pulled.RemotePath
	out["deduplicated"] = found
	if launchErr != "" {
		out["launch_error"] = launchErr
	}
	writeJSON(w, respStatus, out)
}

// revlabCheckPulledAPK validates hostd's pull-apk answer before any of it is
// used as a path, hash or label.
func revlabCheckPulledAPK(body []byte, wantPkg string) (revlabPulledAPK, error) {
	var p revlabPulledAPK
	if err := json.Unmarshal(body, &p); err != nil {
		return p, fmt.Errorf("decode pull-apk response: %w", err)
	}
	p.SHA256 = strings.ToLower(strings.TrimSpace(p.SHA256))
	switch {
	case p.Package != wantPkg:
		return p, fmt.Errorf("pull-apk answered for package %q, asked for %q", p.Package, wantPkg)
	case len(p.SHA256) != 64 || strings.Trim(p.SHA256, "0123456789abcdef") != "":
		return p, fmt.Errorf("pull-apk returned an invalid sha256 %q", p.SHA256)
	case p.SizeBytes <= 0 || p.SizeBytes > revlabMaxUploadBytes:
		return p, fmt.Errorf("pull-apk size %d is outside 1..%d bytes", p.SizeBytes, int64(revlabMaxUploadBytes))
	case p.RelPath == "" || len(p.RelPath) > 512 || strings.ContainsAny(p.RelPath, "\\\x00") || !filepath.IsLocal(filepath.FromSlash(p.RelPath)):
		return p, fmt.Errorf("pull-apk returned an unsafe rel_path %q", p.RelPath)
	case !strings.HasSuffix(strings.ToLower(p.Filename), ".apk"):
		return p, fmt.Errorf("pull-apk returned a non-APK filename %q", p.Filename)
	}
	p.RemotePath = revlabCleanText(p.RemotePath, 1024)
	return p, nil
}

// downloadHostdFile streams GET /v1/workspace/file into a staging file,
// enforcing the announced size and sha256. Returns the staging path; the
// caller commits or removes it.
func (svc *revlabService) downloadHostdFile(ctx context.Context, endpoint, hostID, hostdTask string, p revlabPulledAPK, stagingDir string) (string, error) {
	q := url.Values{"task_id": {hostdTask}, "rel_path": {p.RelPath}}
	req, err := svc.newHostdRequest(ctx, http.MethodGet, endpoint, "/v1/workspace/file?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	resp, err := svc.streamClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("hostd GET /v1/workspace/file unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("host %s rejected ARTEX's credentials (HTTP %d); check ARTEX_REVLAB_HOSTD_TOKEN", hostID, resp.StatusCode)
		}
		return "", fmt.Errorf("hostd returned %d: %s", resp.StatusCode, revlabErrorText(body))
	}
	tmp, err := os.CreateTemp(stagingDir, "pull-*.part")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, p.SizeBytes+1))
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	fail := func(err error) (string, error) {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		return fail(err)
	}
	if n != p.SizeBytes {
		return fail(fmt.Errorf("size mismatch: got %d bytes, hostd announced %d", n, p.SizeBytes))
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != p.SHA256 {
		return fail(fmt.Errorf("sha256 mismatch: got %s, hostd announced %s", got, p.SHA256))
	}
	return tmp.Name(), nil
}

const (
	revlabPushCATimeout = 45 * time.Second
	// Mirrors hostd's request cap; a mitmproxy CA PEM is ~1.2 KiB.
	revlabMaxCAPEMBytes      = 48 << 10
	revlabDefaultCAFilename  = "artex-mitmproxy-ca.crt"
	revlabMaxCAFilenameBytes = 128
)

var revlabCAFilenameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// POST /api/revlab/devices/{id}/push-ca
//
// Pushes the recording proxy's CA to /sdcard/Download on the device so the
// user can install it from Android settings. The desktop shell (WKWebView)
// drops blob: downloads, so "download ca.pem then drag it in" does not work
// there; this path needs no browser download at all.
func (s *Server) revlabDevicePushCA(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	if err := revlabValidateDeviceID(deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		HostID   string `json:"host_id"`
		Filename string `json:"filename"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = revlabDefaultCAFilename
	}
	if len(filename) > revlabMaxCAFilenameBytes || !revlabCAFilenameRe.MatchString(filename) || strings.Trim(filename, ".") == "" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid filename %q (allowed: A-Z a-z 0-9 . _ -)", filename))
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), req.HostID)
	if !ok {
		return
	}

	caPath := svc.caCertPath()
	pemBytes, err := revlabReadCAPEM(caPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "recording proxy CA certificate not generated yet (enable traffic capture first)")
			return
		}
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("read CA certificate %s: %v", caPath, err))
		return
	}

	payload, _ := json.Marshal(map[string]string{"pem": string(pemBytes), "filename": filename})
	ctx, cancel := context.WithTimeout(r.Context(), revlabPushCATimeout)
	defer cancel()
	status, body, err := svc.callHostd(ctx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/push-ca", bytes.NewReader(payload), "application/json", int64(len(payload)))
	if err == nil && status == http.StatusOK {
		body = revlabAnnotate(body, map[string]any{"host_id": req.HostID})
	}
	revlabRelay(w, req.HostID, status, body, err)
}

// revlabReadCAPEM reads the CA file with a size cap so a corrupted or
// replaced file cannot balloon the hostd request.
func revlabReadCAPEM(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, revlabMaxCAPEMBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > revlabMaxCAPEMBytes {
		return nil, fmt.Errorf("file exceeds %d bytes, not a CA certificate", revlabMaxCAPEMBytes)
	}
	if !bytes.Contains(data, []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, errors.New("file does not contain a PEM certificate")
	}
	return data, nil
}
