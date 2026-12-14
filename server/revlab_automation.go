package server

// RevLab end-to-end automation orchestration:
//   - Automatic task sample synchronization to an online revlab-hostd node
//     right after revlabMaterializeSample so host-side analyzers (neverd, IDA,
//     Ghidra, static triage) can immediately read /tasks/<id>/<rel_path>.
//   - POST /api/revlab/devices/{id}/frida/ensure: idempotent proxy to hostd
//     to verify/start frida-server on an Android device.
//   - POST /api/revlab/targets/{id}/dynamic-trace: zero-config one-click
//     dynamic trace pipeline (resolve target/meta -> auto-pick online Android
//     device -> resolve package -> pick up to 64 high-value call-graph nodes ->
//     run hostd Frida trace -> merge hits & redacted trace_samples back into
//     the persisted call graph).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	// revlabHostdSyncMaxBytes caps automatic POST /v1/workspace/upload streams
	// (matching revlabMaxUploadBytes = 256 MiB without buffering/base64 OOM).
	revlabHostdSyncMaxBytes = revlabMaxUploadBytes
	revlabHostdSyncTimeout  = 2 * time.Minute

	revlabFridaEnsureTimeout    = 90 * time.Second
	revlabMinDynamicTraceS      = 3
	revlabDefaultDynamicTraceS  = 10
	revlabMaxDynamicTraceS      = 60
	revlabDynamicTraceOverheadS = 35
	revlabMaxTraceTargets       = 64
	revlabMaxNodeTraceSamples   = 32
	revlabMaxTraceSampleStrLen  = 256

	revlabDynamicCrossFlowID    = "flow-dynamic-verified"
	revlabDynamicCrossFlowTitle = "动静态交叉验证实测链路"
	revlabDynamicCrossFlowCat   = "dynamic_verified"
	revlabMaxCrossFlowSinks     = 64
	revlabMaxCrossFlowNodes     = 256
	revlabMaxCrossFlowStepPeers = 6
)

var (
	// Common sample file extensions that look superficially like dotted
	// Android package names (e.g. "demo.apk" or "libfoo.so").
	revlabNonPackageExts = map[string]bool{
		"apk": true, "apks": true, "xapk": true, "aab": true,
		"ipa": true, "so": true, "dex": true, "odex": true,
		"elf": true, "exe": true, "dll": true, "dylib": true,
		"jar": true, "zip": true, "bin": true, "o": true,
	}

	// Patterns redacted before dynamic trace samples are persisted to the graph.
	revlabRedactPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth|authorization|cookie|session[_-]?id|private[_-]?key)\s*([:=])\s*([^\s,;'"&}]{4,})`),
	}
)

// revlabSyncSampleToHostd best-effort streams a newly materialized task sample
// to the bound (or first online) revlab-hostd workspace via POST /v1/workspace/upload
// up to 256 MiB without base64 JSON memory amplification.
// Returns a non-empty warning string when a sync was attempted and skipped/failed;
// returns "" on success or when no online hostd node is available.
func (s *Server) revlabSyncSampleToHostd(ctx context.Context, hostID string, taskNum int64, relPath string) string {
	svc := s.revlabSvc()
	if svc == nil || svc.store == nil || taskNum <= 0 || strings.TrimSpace(relPath) == "" {
		return ""
	}
	resolvedHostID, endpoint, ok := svc.resolveOnlineHostd(ctx, strings.TrimSpace(hostID))
	if !ok {
		return ""
	}
	hostLabel := firstNonEmpty(resolvedHostID, endpoint)

	localPath, cleanRel, err := svc.sampleLocalPath(taskNum, relPath)
	if err != nil {
		log.Printf("[revlab] task #%d: skip hostd sample sync (%s): %v", taskNum, hostLabel, err)
		return fmt.Sprintf("hostd sample sync skipped (cannot locate local sample): %v", err)
	}
	f, info, err := revlabOpenRegularNoFollow(localPath)
	if err != nil {
		log.Printf("[revlab] task #%d: skip hostd sample sync (%s): open %s: %v", taskNum, hostLabel, localPath, err)
		return fmt.Sprintf("hostd sample sync skipped (open failed): %v", err)
	}
	defer f.Close()

	if info.Size() > revlabHostdSyncMaxBytes {
		msg := fmt.Sprintf("hostd sample sync skipped: %s is %.1f MiB (limit %d MiB); sync manually if hostd tools need it",
			cleanRel, float64(info.Size())/(1024*1024), revlabHostdSyncMaxBytes>>20)
		log.Printf("[revlab] task #%d: %s", taskNum, msg)
		return msg
	}

	h := sha256.New()
	actualSize, hashErr := io.Copy(h, io.LimitReader(f, revlabHostdSyncMaxBytes+1))
	if hashErr != nil {
		log.Printf("[revlab] task #%d: skip hostd sample sync (%s): hash %s: %v", taskNum, hostLabel, localPath, hashErr)
		return fmt.Sprintf("hostd sample sync skipped (hash failed): %v", hashErr)
	}
	if actualSize > revlabHostdSyncMaxBytes {
		msg := fmt.Sprintf("hostd sample sync skipped: %s exceeds %d MiB sync limit; sync manually if hostd tools need it", cleanRel, revlabHostdSyncMaxBytes>>20)
		log.Printf("[revlab] task #%d: %s", taskNum, msg)
		return msg
	}
	if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
		log.Printf("[revlab] task #%d: skip hostd sample sync (%s): seek %s: %v", taskNum, hostLabel, localPath, seekErr)
		return fmt.Sprintf("hostd sample sync skipped (seek failed): %v", seekErr)
	}
	shaHex := hex.EncodeToString(h.Sum(nil))
	q := url.Values{
		"task_id":  {strconv.FormatInt(taskNum, 10)},
		"rel_path": {cleanRel},
		"sha256":   {shaHex},
	}

	syncCtx, cancel := context.WithTimeout(ctx, revlabHostdSyncTimeout)
	defer cancel()
	status, body, err := svc.callHostd(
		syncCtx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/workspace/upload?"+q.Encode(), io.LimitReader(f, actualSize), "application/octet-stream", actualSize,
	)
	if err != nil {
		log.Printf("[revlab] task #%d: sync sample %s to hostd %s failed: %v", taskNum, cleanRel, hostLabel, err)
		return fmt.Sprintf("hostd sample sync to %s failed: %v", hostLabel, err)
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		errText := revlabErrorText(body)
		log.Printf("[revlab] task #%d: sync sample %s to hostd %s returned HTTP %d: %s", taskNum, cleanRel, hostLabel, status, errText)
		return fmt.Sprintf("hostd sample sync to %s failed (HTTP %d): %s", hostLabel, status, errText)
	}
	log.Printf("[revlab] task #%d: streamed sample %s (%d bytes, sha256=%s) to hostd %s", taskNum, cleanRel, actualSize, shaHex[:12], hostLabel)
	return ""
}

// resolveOnlineHostd picks a validated online hostd endpoint, preferring
// preferredHostID when registered and online, then any online registered host,
// then the configured ARTEX_REVLAB_HOSTD_URL.
func (svc *revlabService) resolveOnlineHostd(ctx context.Context, preferredHostID string) (string, string, bool) {
	if preferredHostID != "" && revlabValidateHostID(preferredHostID) == nil {
		if rec, ok, err := svc.store.GetHost(ctx, preferredHostID); err == nil && ok && rec.Online && rec.Endpoint != "" {
			if ep, err := svc.validateHostdEndpoint(rec.Endpoint); err == nil {
				return rec.ID, ep, true
			}
		}
	}
	if hosts, err := svc.store.ListHosts(ctx); err == nil {
		for _, h := range hosts {
			if !h.Online || h.Endpoint == "" {
				continue
			}
			if ep, err := svc.validateHostdEndpoint(h.Endpoint); err == nil {
				return h.ID, ep, true
			}
		}
	}
	if svc.hostdURL != "" {
		return "", svc.hostdURL, true
	}
	return "", "", false
}

// resolveHostForDevice locates the hostd endpoint for deviceID.
// When hostID is non-empty, it strictly resolves that host (no silent
// cross-host fallback). When hostID is empty, it finds the online host that
// owns deviceID (preferring online device entries), falling back to the
// default online hostd.
func (svc *revlabService) resolveHostForDevice(ctx context.Context, hostID, deviceID string) (string, string, error) {
	hostID = strings.TrimSpace(hostID)
	if hostID != "" {
		if err := revlabValidateHostID(hostID); err != nil {
			return "", "", revlabErrf(http.StatusBadRequest, "%s", err.Error())
		}
		ep, err := svc.resolveHostEndpoint(ctx, hostID)
		if err != nil {
			return "", "", err
		}
		return hostID, ep, nil
	}

	hosts, err := svc.store.ListHosts(ctx)
	if err != nil {
		return "", "", fmt.Errorf("list hosts: %w", err)
	}
	var (
		fallbackHostID string
		fallbackEP     string
		deviceMatchID  string
		deviceMatchEP  string
	)
	for _, h := range hosts {
		if !h.Online || h.Endpoint == "" {
			continue
		}
		ep, vErr := svc.validateHostdEndpoint(h.Endpoint)
		if vErr != nil {
			continue
		}
		if fallbackEP == "" {
			fallbackHostID, fallbackEP = h.ID, ep
		}
		for _, d := range h.Devices {
			if d.ID != deviceID {
				continue
			}
			if d.Online {
				return h.ID, ep, nil
			}
			if deviceMatchEP == "" {
				deviceMatchID, deviceMatchEP = h.ID, ep
			}
		}
	}
	if deviceMatchEP != "" {
		return deviceMatchID, deviceMatchEP, nil
	}
	if fallbackEP != "" {
		return fallbackHostID, fallbackEP, nil
	}
	if svc.hostdURL != "" {
		return "", svc.hostdURL, nil
	}
	return "", "", fmt.Errorf("%w: no online revlab-hostd node available", errRevlabHostUnknown)
}

// POST /api/revlab/devices/{id}/frida/ensure
func (s *Server) revlabDeviceFridaEnsure(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	if err := revlabValidateDeviceID(deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		HostID       string `json:"host_id"`
		AutoDownload bool   `json:"auto_download"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	req.HostID = strings.TrimSpace(req.HostID)
	if req.HostID != "" {
		if err := revlabValidateHostID(req.HostID); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	hostID, endpoint, err := svc.resolveHostForDevice(r.Context(), req.HostID, deviceID)
	if err != nil {
		var apiErr *revlabAPIError
		if errors.As(err, &apiErr) {
			writeErr(w, apiErr.status, apiErr.msg)
			return
		}
		writeErr(w, revlabHostErrStatus(err), err.Error())
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"auto_download": req.AutoDownload,
	})
	ctx, cancel := context.WithTimeout(r.Context(), revlabFridaEnsureTimeout)
	defer cancel()
	status, body, err := svc.callHostd(
		ctx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/frida/ensure",
		bytes.NewReader(payload), "application/json", int64(len(payload)),
	)
	hostLabel := firstNonEmpty(hostID, endpoint)
	if err == nil && status == http.StatusNotFound && !revlabIsStructuredJSONError(body) {
		writeErr(w, http.StatusNotImplemented, fmt.Sprintf("host %s does not support POST /v1/devices/%s/frida/ensure (HTTP 404): upgrade revlab-hostd", hostLabel, deviceID))
		return
	}
	if err == nil && status == http.StatusOK && hostID != "" {
		body = revlabAnnotate(body, map[string]any{"host_id": hostID})
	}
	revlabRelay(w, hostLabel, status, body, err)
}

// revlabIsStructuredJSONError reports whether body is a valid JSON object
// (e.g. hostd's structured {"error": ...} response), as opposed to Go
// ServeMux's plain-text "404 page not found" returned by an older hostd.
func revlabIsStructuredJSONError(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 2 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return false
	}
	var obj map[string]any
	return json.Unmarshal(trimmed, &obj) == nil && len(obj) > 0
}

// --- One-click dynamic trace + call-graph write-back ---

type revlabTraceTarget struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name"`
	Lang   string `json:"lang,omitempty"`
	Pkg    string `json:"pkg,omitempty"`
	Addr   string `json:"addr,omitempty"`
}

type revlabHostdTraceRequest struct {
	Mode            string              `json:"mode,omitempty"`
	DiffPhase       string              `json:"diff_phase,omitempty"`
	Package         string              `json:"package"`
	DurationSec     int                 `json:"duration_sec"`
	LaunchIfStopped bool                `json:"launch_if_stopped"`
	Targets         []revlabTraceTarget `json:"targets"`
}

type revlabHostdStackFrame struct {
	NodeID string `json:"node_id,omitempty"`
	Name   string `json:"name,omitempty"`
	Symbol string `json:"symbol,omitempty"`
	Module string `json:"module,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Lang   string `json:"lang,omitempty"`
}

func (f *revlabHostdStackFrame) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		raw = strings.TrimSpace(raw)
		f.Name = raw
		if bang := strings.IndexByte(raw, '!'); bang > 0 {
			f.Module = strings.TrimSpace(raw[:bang])
			rest := strings.TrimSpace(raw[bang+1:])
			if strings.HasPrefix(strings.ToLower(rest), "0x") {
				f.Addr = rest
			} else {
				f.Symbol = rest
			}
		}
		return nil
	}
	type alias revlabHostdStackFrame
	var a alias
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return err
	}
	*f = revlabHostdStackFrame(a)
	return nil
}

type revlabHostdJNIRegistration struct {
	JavaNodeID   string `json:"java_node_id,omitempty"`
	JavaClass    string `json:"java_class,omitempty"`
	JavaMethod   string `json:"java_method,omitempty"`
	MethodName   string `json:"method_name,omitempty"`
	Signature    string `json:"signature,omitempty"`
	NativeNodeID string `json:"native_node_id,omitempty"`
	NativeName   string `json:"native_name,omitempty"`
	NativeAddr   string `json:"native_addr,omitempty"`
	RVA          string `json:"rva,omitempty"`
	Module       string `json:"module,omitempty"`
	FnPtr        string `json:"fn_ptr,omitempty"`
}

type revlabHostdTraceHit struct {
	NodeID              string                  `json:"node_id"`
	Name                string                  `json:"name,omitempty"`
	Lang                string                  `json:"lang,omitempty"`
	Pkg                 string                  `json:"pkg,omitempty"`
	Addr                string                  `json:"addr,omitempty"`
	CallerID            string                  `json:"caller_id,omitempty"`
	CallerName          string                  `json:"caller_name,omitempty"`
	CallerAddr          string                  `json:"caller_addr,omitempty"`
	CallerCounts        map[string]int64        `json:"caller_counts,omitempty"`
	BacktraceConfidence any                     `json:"backtrace_confidence,omitempty"`
	StackFrames         []revlabHostdStackFrame `json:"stack_frames,omitempty"`
	HitCount            int64                   `json:"hit_count"`
	Count               int64                   `json:"count,omitempty"`
	Samples             []string                `json:"samples,omitempty"`
	SampleArgs          string                  `json:"sample_args,omitempty"`
	SampleRet           string                  `json:"sample_ret,omitempty"`
	TraceSamples        []any                   `json:"trace_samples,omitempty"`
	Args                []string                `json:"args,omitempty"`
	Ret                 string                  `json:"ret,omitempty"`
	Thread              string                  `json:"thread,omitempty"`
}

type revlabHostdTraceResponse struct {
	DiffPhase        string                       `json:"diff_phase,omitempty"`
	OK               bool                         `json:"ok"`
	DeviceID         string                       `json:"device_id,omitempty"`
	Package          string                       `json:"package,omitempty"`
	PID              int                          `json:"pid,omitempty"`
	FridaStarted     bool                         `json:"frida_started,omitempty"`
	HookedCount      int                          `json:"hooked_count,omitempty"`
	DurationMs       int64                        `json:"duration_ms,omitempty"`
	Hits             []revlabHostdTraceHit        `json:"hits"`
	JNIRegistrations []revlabHostdJNIRegistration `json:"jni_registrations,omitempty"`
	SkippedTargets   []any                        `json:"skipped_targets,omitempty"`
	Warnings         []string                     `json:"warnings,omitempty"`
	JavaBridgeReady  bool                         `json:"java_bridge_ready"`
	JavaHookedCount  int                          `json:"java_hooked_count,omitempty"`
	Error            string                       `json:"error,omitempty"`
	Message          string                       `json:"message,omitempty"`
}

type revlabDynamicTraceHitOut struct {
	NodeID   string `json:"node_id"`
	Name     string `json:"name,omitempty"`
	HitCount int64  `json:"hit_count"`
}

// POST /api/revlab/targets/{id}/dynamic-trace
func (s *Server) revlabTargetDynamicTrace(w http.ResponseWriter, r *http.Request) {
	startedAt := time.Now()
	svc := s.revlabSvc()

	var req struct {
		HostID          string          `json:"host_id"`
		DeviceID        string          `json:"device_id"`
		Package         string          `json:"package"`
		Mode            string          `json:"mode"`
		DiffPhase       string          `json:"diff_phase"`
		DurationSec     int             `json:"duration_sec"`
		LaunchIfStopped *bool           `json:"launch_if_stopped"`
		TaskID          revlabFlexInt64 `json:"task_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid dynamic-trace JSON: "+err.Error())
		return
	}
	req.HostID = strings.TrimSpace(req.HostID)
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.Package = strings.TrimSpace(req.Package)
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	req.DiffPhase = strings.ToLower(strings.TrimSpace(req.DiffPhase))
	if req.Mode != "" && req.Mode != "attach" && req.Mode != "spawn" {
		writeErr(w, http.StatusBadRequest, "invalid mode: want attach or spawn")
		return
	}
	if req.DiffPhase != "" && req.DiffPhase != "baseline" && req.DiffPhase != "triggered" {
		writeErr(w, http.StatusBadRequest, "invalid diff_phase: want baseline or triggered")
		return
	}
	if req.HostID != "" {
		if err := revlabValidateHostID(req.HostID); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.DeviceID != "" {
		if err := revlabValidateDeviceID(req.DeviceID); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.Package != "" {
		if err := revlabValidatePackage(req.Package); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	durationSec := req.DurationSec
	if durationSec == 0 {
		durationSec = revlabDefaultDynamicTraceS
	}
	if durationSec < revlabMinDynamicTraceS || durationSec > revlabMaxDynamicTraceS {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("duration_sec must be between %d and %d", revlabMinDynamicTraceS, revlabMaxDynamicTraceS))
		return
	}
	launchIfStopped := true
	if req.LaunchIfStopped != nil {
		launchIfStopped = *req.LaunchIfStopped
	}

	// (a) Load target and its project metadata.
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	meta, err := s.revlabProjectMeta(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load project metadata: "+err.Error())
		return
	}

	// (b) Resolve device_id & host_id: request -> project binding -> first online Android device.
	boundDevice := firstNonEmpty(revlabMetaString(meta, "device_id"), revlabMetaString(t.Meta, "source_device_id"))
	boundHost := firstNonEmpty(revlabMetaString(meta, "host_id"), revlabMetaString(t.Meta, "source_host_id"))
	deviceID, hostID, endpoint, err := svc.resolveDynamicTraceDevice(r.Context(), req.DeviceID, req.HostID, boundDevice, boundHost)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}

	// (c) Resolve Android package name: request -> meta["package_name"] -> target.Label if valid dotted package.
	pkg := req.Package
	if pkg == "" {
		pkg = strings.TrimSpace(firstNonEmpty(revlabMetaString(meta, "package_name"), revlabMetaString(t.Meta, "package")))
	}
	if pkg == "" {
		cand := strings.TrimSpace(t.Label)
		if revlabLooksLikeAndroidPackage(cand) {
			pkg = cand
		}
	}
	if pkg == "" {
		writeErr(w, http.StatusBadRequest, "cannot determine Android package name: set package_name on the project or pass \"package\" in the request (e.g. com.example.app)")
		return
	}
	if err := revlabValidatePackage(pkg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// (d) Load current call graph and extract up to 64 high-value hook targets.
	g, err := svc.store.LoadCallGraph(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load call graph: "+err.Error())
		return
	}
	traceTargets := revlabSelectTraceTargets(g, pkg, revlabMaxTraceTargets)

	// (e) Call hostd POST /v1/devices/{deviceId}/frida/trace with dedicated streamClient timeout.
	hostdReq := revlabHostdTraceRequest{
		Mode:            req.Mode,
		DiffPhase:       req.DiffPhase,
		Package:         pkg,
		DurationSec:     durationSec,
		LaunchIfStopped: launchIfStopped,
		Targets:         traceTargets,
	}
	payload, err := json.Marshal(hostdReq)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "encode trace request: "+err.Error())
		return
	}
	traceTimeout := time.Duration(durationSec+revlabDynamicTraceOverheadS) * time.Second
	traceCtx, cancel := context.WithTimeout(r.Context(), traceTimeout)
	defer cancel()

	hostLabel := firstNonEmpty(hostID, endpoint)
	status, body, err := svc.callHostd(
		traceCtx, svc.streamClient, http.MethodPost, endpoint,
		"/v1/devices/"+url.PathEscape(deviceID)+"/frida/trace",
		bytes.NewReader(payload), "application/json", int64(len(payload)),
	)
	if err == nil && status == http.StatusNotFound && !revlabIsStructuredJSONError(body) {
		writeErr(w, http.StatusNotImplemented, fmt.Sprintf("host %s does not support POST /v1/devices/%s/frida/trace (HTTP 404): upgrade revlab-hostd", hostLabel, deviceID))
		return
	}
	if err != nil || status != http.StatusOK {
		revlabRelay(w, hostLabel, status, body, err)
		return
	}

	var hostdResp revlabHostdTraceResponse
	if err := json.Unmarshal(body, &hostdResp); err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("decode hostd trace response from %s: %v", hostLabel, err))
		return
	}
	if !hostdResp.OK && hostdResp.Error != "" {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("host %s dynamic trace failed: %s", hostLabel, hostdResp.Error))
		return
	}

	explicitTaskID := int64(req.TaskID)
	if explicitTaskID <= 0 {
		explicitTaskID = revlabTaskHint(r)
	}
	traceTaskID, traceIntentID := revlabResolveTaskContext(r.Context(), explicitTaskID, &t)

	// (f) Persist dynamic hits, redacted trace_samples, backtrace caller edges,
	// and RegisterNatives JNI edges into the target call graph.
	hitsOut, totalHits, crossFlowUpdated, crossFlowID, err := s.revlabApplyDynamicTraceHits(r.Context(), t.ID, deviceID, traceTaskID, traceIntentID, hostdResp.Hits, hostdResp.JNIRegistrations...)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "persist dynamic trace hits: "+err.Error())
		return
	}

	durationMs := hostdResp.DurationMs
	if durationMs <= 0 {
		durationMs = time.Since(startedAt).Milliseconds()
	}

	// (g) Return structured summary.
	resp := map[string]any{
		"ok":                true,
		"target_id":         t.ID,
		"host_id":           hostID,
		"device_id":         deviceID,
		"package":           pkg,
		"pid":               hostdResp.PID,
		"frida_started":     hostdResp.FridaStarted,
		"hooked_count":      hostdResp.HookedCount,
		"java_bridge_ready": hostdResp.JavaBridgeReady,
		"java_hooked_count": hostdResp.JavaHookedCount,
		"hit_nodes":         len(hitsOut),
		"total_hits":        totalHits,
		"duration_ms":       durationMs,
		"hits":              hitsOut,
	}
	if traceTaskID > 0 {
		resp["task_id"] = traceTaskID
	}
	if len(hostdResp.Warnings) > 0 {
		resp["warnings"] = hostdResp.Warnings
	}
	if len(hostdResp.SkippedTargets) > 0 {
		resp["skipped_targets"] = hostdResp.SkippedTargets
	}
	if req.Mode != "" {
		resp["mode"] = req.Mode
	}
	if dp := firstNonEmpty(hostdResp.DiffPhase, req.DiffPhase); dp != "" {
		resp["diff_phase"] = dp
	}
	if crossFlowUpdated && crossFlowID != "" {
		resp["cross_flows_updated"] = true
		resp["cross_flow_id"] = crossFlowID
	}
	eventPayload := map[string]any{
		"device_id":         deviceID,
		"package":           pkg,
		"mode":              firstNonEmpty(req.Mode, "attach"),
		"diff_phase":        firstNonEmpty(hostdResp.DiffPhase, req.DiffPhase),
		"hit_nodes":         len(hitsOut),
		"total_hits":        totalHits,
		"duration_ms":       durationMs,
		"hooked_count":      hostdResp.HookedCount,
		"java_bridge_ready": hostdResp.JavaBridgeReady,
		"java_hooked_count": hostdResp.JavaHookedCount,
	}
	if traceTaskID > 0 {
		eventPayload["task_id"] = traceTaskID
	}
	if len(hostdResp.Warnings) > 0 {
		eventPayload["warnings"] = hostdResp.Warnings
	}
	if len(hostdResp.SkippedTargets) > 0 {
		eventPayload["skipped_targets"] = hostdResp.SkippedTargets
	}
	s.revlabEmitEvent(r.Context(), revlabstore.TimelineEvent{
		TargetID: t.ID,
		Kind:     "dynamic_trace",
		Title:    fmt.Sprintf("Dynamic trace completed on %s (%d hit nodes)", pkg, len(hitsOut)),
		Summary:  fmt.Sprintf("total_hits=%d duration_ms=%d mode=%s diff_phase=%s", totalHits, durationMs, firstNonEmpty(req.Mode, "attach"), firstNonEmpty(hostdResp.DiffPhase, req.DiffPhase, "none")),
		Payload:  eventPayload,
	})
	writeJSON(w, http.StatusOK, resp)
}

// resolveDynamicTraceDevice resolves (deviceID, hostID, endpoint) following:
// request params -> project binding -> first online Android device across online hosts.
func (svc *revlabService) resolveDynamicTraceDevice(ctx context.Context, reqDevice, reqHost, boundDevice, boundHost string) (string, string, string, error) {
	deviceID := firstNonEmpty(reqDevice, boundDevice)
	hostID := firstNonEmpty(reqHost, boundHost)

	if deviceID != "" {
		if err := revlabValidateDeviceID(deviceID); err != nil {
			return "", "", "", revlabErrf(http.StatusBadRequest, "%s", err.Error())
		}
		resolvedHost, ep, err := svc.resolveHostForDevice(ctx, hostID, deviceID)
		if err != nil && reqHost == "" && hostID != "" {
			// Bound host may be stale/removed; retry auto-lookup by device across online hosts.
			resolvedHost, ep, err = svc.resolveHostForDevice(ctx, "", deviceID)
		}
		if err != nil {
			var apiErr *revlabAPIError
			if errors.As(err, &apiErr) {
				return "", "", "", err
			}
			return "", "", "", revlabErrf(revlabHostErrStatus(err), "%s", err.Error())
		}
		return deviceID, resolvedHost, ep, nil
	}

	// No device specified or bound: discover the first online Android device.
	hosts, err := svc.store.ListHosts(ctx)
	if err != nil {
		return "", "", "", fmt.Errorf("list hosts: %w", err)
	}

	type candidateHost struct {
		rec      revlabstore.HostRecord
		endpoint string
	}
	var candidates []candidateHost
	if reqHost != "" {
		ep, err := svc.resolveHostEndpoint(ctx, reqHost)
		if err != nil {
			return "", "", "", revlabErrf(revlabHostErrStatus(err), "%s", err.Error())
		}
		rec, _, _ := svc.store.GetHost(ctx, reqHost)
		candidates = append(candidates, candidateHost{rec: rec, endpoint: ep})
	} else {
		// Put boundHost first if online, then all other online hosts.
		var rest []candidateHost
		for _, h := range hosts {
			if !h.Online || h.Endpoint == "" {
				continue
			}
			ep, vErr := svc.validateHostdEndpoint(h.Endpoint)
			if vErr != nil {
				continue
			}
			c := candidateHost{rec: h, endpoint: ep}
			if boundHost != "" && h.ID == boundHost {
				candidates = append([]candidateHost{c}, candidates...)
			} else {
				rest = append(rest, c)
			}
		}
		candidates = append(candidates, rest...)
	}

	// Pass 1: check cached device lists on online hosts.
	for _, c := range candidates {
		for _, d := range c.rec.Devices {
			if revlabIsAndroidDevice(d) {
				return d.ID, c.rec.ID, c.endpoint, nil
			}
		}
	}

	// Pass 2: query live /v1/devices on online hosts in case a device booted after the last heartbeat.
	for _, c := range candidates {
		liveCtx, cancel := context.WithTimeout(ctx, revlabLiveDevicesTimeout)
		live, liveErr := svc.fetchLiveHostDevices(liveCtx, c.rec.ID)
		cancel()
		if liveErr != nil {
			continue
		}
		for _, d := range live {
			if revlabIsAndroidDevice(d) {
				return d.ID, c.rec.ID, c.endpoint, nil
			}
		}
	}

	return "", "", "", revlabErrf(http.StatusBadRequest, "no online Android device found: start an emulator or connect an ADB device first, or pass device_id in the request")
}

func revlabIsAndroidDevice(d revlab.DeviceSummary) bool {
	if !d.Online || strings.TrimSpace(d.ID) == "" {
		return false
	}
	return d.Platform == "" || d.Platform == revlab.PlatformAndroid
}

func revlabLooksLikeAndroidPackage(s string) bool {
	if !strings.Contains(s, ".") || revlabValidatePackage(s) != nil {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	if revlabNonPackageExts[strings.ToLower(parts[len(parts)-1])] {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		c := p[0]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

var revlabNonHookableNodePrefixes = []string{
	"dex:", "entry:", "sink:", "ui:", "pkg:", "module:", "lib:", "apk:", "manifest:", "cluster:", "gap:", "container:", "file:", "asset:",
}

func revlabIsHookableTraceNode(n callgraph.Node) bool {
	id := strings.TrimSpace(n.ID)
	name := strings.TrimSpace(n.Name)
	if id == "" || name == "" {
		return false
	}
	lowID := strings.ToLower(id)
	for _, pref := range revlabNonHookableNodePrefixes {
		if strings.HasPrefix(lowID, pref) {
			return false
		}
	}
	if revlabMetaBool(n.Meta, "is_container") || revlabMetaBool(n.Meta, "synthetic") {
		return false
	}
	lowName := strings.ToLower(name)
	if lowName == "<clinit>" || strings.Contains(lowName, ".<clinit>") || strings.HasSuffix(lowName, "-><clinit>") {
		return false
	}
	if strings.HasSuffix(lowName, ".dex") || strings.HasSuffix(lowName, ".apk") || strings.HasSuffix(lowName, ".jar") || strings.HasSuffix(lowName, ".so") {
		return false
	}
	return true
}

func revlabIsNativeModuleName(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" || strings.HasPrefix(low, "l") && strings.HasSuffix(low, ";") {
		return false
	}
	return strings.HasSuffix(low, ".so") || strings.HasSuffix(low, ".dylib") || strings.HasSuffix(low, ".dll") || strings.HasSuffix(low, ".exe") || strings.HasSuffix(low, ".elf")
}

func revlabExtractNativeModule(n callgraph.Node) string {
	candidates := []string{
		revlabMetaString(n.Meta, "module_name"),
		n.Pkg,
		n.FilePath,
	}
	if lowID := strings.TrimPrefix(strings.TrimPrefix(n.ID, "native:"), "pe_native:"); lowID != n.ID {
		if bang := strings.IndexByte(lowID, '!'); bang > 0 {
			candidates = append(candidates, lowID[:bang])
		}
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		base := path.Base(strings.ReplaceAll(c, `\`, "/"))
		if revlabIsNativeModuleName(base) {
			return base
		}
	}
	return ""
}

func revlabNormalizeDalvikClassName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || revlabIsNativeModuleName(s) {
		return ""
	}
	if strings.HasPrefix(s, "L") && strings.HasSuffix(s, ";") && len(s) > 2 {
		s = strings.ReplaceAll(s[1:len(s)-1], "/", ".")
	} else if strings.Contains(s, "/") && !strings.Contains(s, " ") {
		s = strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(s, "L"), ";"), "/", ".")
	}
	return strings.TrimSpace(s)
}

func revlabIsNativeTraceNode(n callgraph.Node) bool {
	if n.Lang == callgraph.LangNative || n.Lang == callgraph.LangPENative {
		return true
	}
	if strings.HasPrefix(strings.ToLower(n.ID), "native:") || strings.HasPrefix(strings.ToLower(n.ID), "pe_native:") {
		return true
	}
	return strings.HasPrefix(n.Name, "Java_") || n.Name == "JNI_OnLoad"
}

// revlabSelectTraceTargets picks up to limit high-value nodes from g across
// entry / bridge / sink / native / app layers, giving each layer representation
// before filling remaining slots in priority order.
func revlabSelectTraceTargets(g *callgraph.Graph, appPkg string, limit int) []revlabTraceTarget {
	if g == nil || limit <= 0 {
		return []revlabTraceTarget{}
	}
	nodes := g.Nodes()
	if len(nodes) == 0 {
		return []revlabTraceTarget{}
	}

	layerOrder := []callgraph.NodeLayer{
		callgraph.LayerEntry,
		callgraph.LayerBridge,
		callgraph.LayerSink,
		callgraph.LayerNative,
		callgraph.LayerApp,
	}
	buckets := make(map[callgraph.NodeLayer][]callgraph.Node, len(layerOrder))
	for _, n := range nodes {
		if !revlabIsHookableTraceNode(n) {
			continue
		}
		layer := callgraph.InferLayer(n)
		buckets[layer] = append(buckets[layer], n)
	}

	appPrefix := strings.ToLower(strings.TrimSpace(appPkg))
	nodeInApp := func(n callgraph.Node) bool {
		if appPrefix == "" {
			return false
		}
		return strings.HasPrefix(strings.ToLower(n.Pkg), appPrefix) ||
			strings.HasPrefix(strings.ToLower(n.Name), appPrefix)
	}
	for _, l := range layerOrder {
		list := buckets[l]
		sort.SliceStable(list, func(i, j int) bool {
			inI, inJ := nodeInApp(list[i]), nodeInApp(list[j])
			if inI != inJ {
				return inI
			}
			if list[i].HitCount != list[j].HitCount {
				return list[i].HitCount > list[j].HitCount
			}
			return list[i].ID < list[j].ID
		})
		buckets[l] = list
	}

	// Pass 1: take up to perLayerQuota from each layer so no high-value layer
	// is starved by a huge app layer.
	perLayerQuota := max(1, limit/len(layerOrder))
	picked := make([]callgraph.Node, 0, min(len(nodes), limit))
	used := make(map[string]bool, limit)
	for _, l := range layerOrder {
		count := 0
		for _, n := range buckets[l] {
			if len(picked) >= limit || count >= perLayerQuota {
				break
			}
			if used[n.ID] {
				continue
			}
			used[n.ID] = true
			picked = append(picked, n)
			count++
		}
	}
	// Pass 2: fill remaining capacity in priority order.
	for _, l := range layerOrder {
		for _, n := range buckets[l] {
			if len(picked) >= limit {
				break
			}
			if used[n.ID] {
				continue
			}
			used[n.ID] = true
			picked = append(picked, n)
		}
	}

	out := make([]revlabTraceTarget, 0, len(picked))
	for _, n := range picked {
		isNative := revlabIsNativeTraceNode(n)
		lang := string(n.Lang)
		var pkg string
		if isNative {
			if lang == "" {
				lang = string(callgraph.LangNative)
			}
			pkg = revlabExtractNativeModule(n)
		} else {
			if lang == "" {
				lang = string(callgraph.LangJava)
			}
			pkg = revlabNormalizeDalvikClassName(firstNonEmpty(revlabMetaString(n.Meta, "class_name"), n.Pkg))
		}
		out = append(out, revlabTraceTarget{
			NodeID: n.ID,
			Name:   n.Name,
			Lang:   lang,
			Pkg:    pkg,
			Addr:   n.Addr,
		})
	}
	return out
}

// revlabApplyDynamicTraceHits merges Frida trace hits into the target's
// persisted call graph under the per-target graph lock:
//   - Existing nodes have HitCount incremented by hit_count and sanitized
//     trace_samples appended.
//   - Unknown dynamic nodes returned by hostd are safely upserted as dynamic
//     nodes with HitCount > 0 so "dynamic_only=1" immediately shows them.
//   - Best-effort upserts the cross-verification FeatureFlow entity linking
//     dynamic hits with their 1-hop static callers/callees.
func (s *Server) revlabApplyDynamicTraceHits(ctx context.Context, targetID, deviceID string, taskID, intentID int64, hits []revlabHostdTraceHit, jniRegs ...revlabHostdJNIRegistration) ([]revlabDynamicTraceHitOut, int64, bool, string, error) {
	if len(hits) == 0 && len(jniRegs) == 0 {
		return []revlabDynamicTraceHitOut{}, 0, false, "", nil
	}

	unlock := revlabLockGraph(targetID)
	defer unlock()

	svc := s.revlabSvc()
	g, err := svc.store.LoadCallGraph(ctx, targetID)
	if err != nil {
		return nil, 0, false, "", err
	}

	out, totalHits := revlabMapDynamicTraceHits(g, deviceID, taskID, intentID, hits, jniRegs...)
	if err := svc.store.SaveCallGraph(ctx, targetID, g); err != nil {
		return nil, 0, false, "", err
	}
	crossFlowUpdated := false
	crossFlowID := ""
	if updated, flowErr := revlabUpsertDynamicCrossFlow(ctx, svc, targetID, g, out); flowErr != nil {
		log.Printf("[revlab] target %s: upsert dynamic cross-verification flow failed: %v", targetID, flowErr)
	} else if updated {
		crossFlowUpdated = true
		crossFlowID = revlabDynamicCrossFlowID
	}

	return out, totalHits, crossFlowUpdated, crossFlowID, nil
}

// Map only supplied trace data; callers choose a per-observation graph or the
// historical projection. No persistence or verification decision happens here.
func revlabMapDynamicTraceHits(g *callgraph.Graph, deviceID string, taskID, intentID int64, hits []revlabHostdTraceHit, jniRegs ...revlabHostdJNIRegistration) ([]revlabDynamicTraceHitOut, int64) {
	// Build fallback lookup by (pkg, name), name, and addr for hits/frames/JNI registrations.
	byPkgName := make(map[string]string)
	byName := make(map[string]string)
	byAddr := make(map[string]string)
	for _, n := range g.Nodes() {
		if n.Name != "" {
			if n.Pkg != "" {
				byPkgName[n.Pkg+"\x00"+n.Name] = n.ID
			}
			if _, exists := byName[n.Name]; !exists {
				byName[n.Name] = n.ID
			}
		}
		if a := strings.ToLower(strings.TrimSpace(n.Addr)); a != "" {
			if _, exists := byAddr[a]; !exists {
				byAddr[a] = n.ID
			}
		}
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	nowUnixMs := now.UnixMilli()

	working := make(map[string]callgraph.Node)
	var dynamicEdges []callgraph.Edge
	hitSummary := make(map[string]*revlabDynamicTraceHitOut)
	var totalHits int64
	sampleSeq := 0

	ensureDynamicNode := func(id, name, pkg, addr string, lang callgraph.MethodLang, discoveredBy string) string {
		id = revlabCleanText(strings.TrimSpace(id), revlabMaxNodeIDLen)
		if id == "" {
			return ""
		}
		if _, inWorking := working[id]; inWorking {
			return id
		}
		if existing, exists := g.Node(id); exists {
			if existing.Meta == nil {
				existing.Meta = map[string]any{}
			} else {
				cp := make(map[string]any, len(existing.Meta)+2)
				maps.Copy(cp, existing.Meta)
				existing.Meta = cp
			}
			working[id] = existing
			return id
		}
		if lang == "" {
			if strings.HasPrefix(name, "Java_") || strings.HasSuffix(strings.ToLower(pkg), ".so") || strings.HasPrefix(strings.ToLower(addr), "0x") {
				lang = callgraph.LangNative
			} else {
				lang = callgraph.LangJava
			}
		}
		n := callgraph.Node{
			ID:   id,
			Name: firstNonEmpty(name, id),
			Lang: lang,
			Pkg:  pkg,
			Addr: addr,
			Meta: map[string]any{
				"discovered_by": discoveredBy,
			},
		}
		if taskID > 0 {
			n.SourceTaskID = taskID
			n.TaskIDs = callgraph.MergeInt64IDs(nil, nil, taskID)
		}
		if intentID > 0 {
			n.IntentIDs = callgraph.MergeInt64IDs(nil, nil, intentID)
		}
		working[id] = n
		return id
	}

	resolveFrameNodeID := func(fr revlabHostdStackFrame) string {
		if id := revlabCleanText(strings.TrimSpace(fr.NodeID), revlabMaxNodeIDLen); id != "" {
			return ensureDynamicNode(id, revlabCleanText(firstNonEmpty(fr.Symbol, fr.Name), revlabMaxShortText), revlabCleanText(fr.Module, revlabMaxShortText), revlabCleanText(fr.Addr, 64), callgraph.MethodLang(strings.ToLower(strings.TrimSpace(fr.Lang))), "frida_backtrace")
		}
		sym := revlabCleanText(strings.TrimSpace(firstNonEmpty(fr.Symbol, fr.Name)), revlabMaxShortText)
		mod := revlabCleanText(strings.TrimSpace(fr.Module), revlabMaxShortText)
		addr := revlabCleanText(strings.TrimSpace(fr.Addr), 64)
		if mod != "" && sym != "" {
			if id := byPkgName[mod+"\x00"+sym]; id != "" {
				return id
			}
		}
		if sym != "" {
			if id := byName[sym]; id != "" {
				return id
			}
		}
		if addr != "" {
			if id := byAddr[strings.ToLower(addr)]; id != "" {
				return id
			}
		}
		synth := revlabSynthDynamicNodeID(mod, sym, addr)
		if synth == "" {
			return ""
		}
		return ensureDynamicNode(synth, firstNonEmpty(sym, addr, synth), mod, addr, callgraph.MethodLang(strings.ToLower(strings.TrimSpace(fr.Lang))), "frida_backtrace")
	}

	addEdge := func(srcID, dstID string, kind callgraph.EdgeKind, count int64, meta map[string]any) {
		srcID = strings.TrimSpace(srcID)
		dstID = strings.TrimSpace(dstID)
		if srcID == "" || dstID == "" || srcID == dstID {
			return
		}
		if count <= 0 {
			count = 1
		}
		ts := now
		e := callgraph.Edge{
			SrcID:      srcID,
			DstID:      dstID,
			Kind:       kind,
			HitCount:   count,
			FirstHitAt: &ts,
			Meta:       meta,
		}
		if taskID > 0 {
			e.SourceTaskID = taskID
			e.TaskIDs = callgraph.MergeInt64IDs(nil, nil, taskID)
		}
		if intentID > 0 {
			e.IntentIDs = callgraph.MergeInt64IDs(nil, nil, intentID)
		}
		dynamicEdges = append(dynamicEdges, e)
	}

	for _, h := range hits {
		delta := h.HitCount
		if delta <= 0 {
			delta = h.Count
		}
		if delta <= 0 {
			continue
		}
		if delta > callgraph.MaxHitCountPerEvent {
			delta = callgraph.MaxHitCountPerEvent
		}

		cleanName := revlabCleanText(strings.TrimSpace(h.Name), revlabMaxShortText)
		cleanPkg := revlabCleanText(strings.TrimSpace(h.Pkg), revlabMaxShortText)
		cleanAddr := revlabCleanText(strings.TrimSpace(h.Addr), 64)
		cleanLang := callgraph.MethodLang(strings.ToLower(strings.TrimSpace(revlabCleanText(h.Lang, 32))))

		nodeID := revlabCleanText(strings.TrimSpace(h.NodeID), revlabMaxNodeIDLen)
		if nodeID == "" && cleanPkg != "" && cleanName != "" {
			nodeID = byPkgName[cleanPkg+"\x00"+cleanName]
		}
		if nodeID == "" && cleanName != "" {
			nodeID = byName[cleanName]
		}
		if nodeID == "" {
			nodeID = revlabSynthDynamicNodeID(cleanPkg, cleanName, cleanAddr)
		}
		if nodeID == "" {
			continue
		}

		node, inWorking := working[nodeID]
		if !inWorking {
			if existing, exists := g.Node(nodeID); exists {
				node = existing
				if node.Meta != nil {
					cp := make(map[string]any, len(node.Meta)+2)
					maps.Copy(cp, node.Meta)
					node.Meta = cp
				} else {
					node.Meta = map[string]any{}
				}
			} else {
				lang := cleanLang
				if lang == "" {
					if strings.HasPrefix(cleanName, "Java_") || strings.HasSuffix(strings.ToLower(cleanPkg), ".so") || strings.HasPrefix(cleanAddr, "0x") {
						lang = callgraph.LangNative
					} else {
						lang = callgraph.LangJava
					}
				}
				displayName := firstNonEmpty(cleanName, nodeID)
				node = callgraph.Node{
					ID:   nodeID,
					Name: displayName,
					Lang: lang,
					Pkg:  cleanPkg,
					Addr: cleanAddr,
					Meta: map[string]any{
						"discovered_by": "dynamic_trace",
					},
				}
			}
		}

		if node.HitCount >= callgraph.MaxHitCount-delta {
			node.HitCount = callgraph.MaxHitCount
		} else {
			node.HitCount += delta
		}
		if node.Name == "" && cleanName != "" {
			node.Name = cleanName
		}
		if node.Pkg == "" && cleanPkg != "" {
			node.Pkg = cleanPkg
		}
		if node.Addr == "" && cleanAddr != "" {
			node.Addr = cleanAddr
		}
		if node.Lang == "" && cleanLang != "" {
			node.Lang = cleanLang
		}
		if taskID > 0 {
			if node.SourceTaskID == 0 {
				node.SourceTaskID = taskID
			}
			node.TaskIDs = callgraph.MergeInt64IDs(node.TaskIDs, nil, taskID)
		}
		if intentID > 0 {
			node.IntentIDs = callgraph.MergeInt64IDs(node.IntentIDs, nil, intentID)
		}

		newSamples := revlabBuildTraceSamples(h, delta, deviceID, nowStr, nowUnixMs, &sampleSeq)
		if len(newSamples) > 0 {
			node.Meta["trace_samples"] = revlabAppendTraceSamples(node.Meta["trace_samples"], newSamples, revlabMaxNodeTraceSamples)
		}

		// P1-09: Normalize backtrace_confidence and prefer Hostd's exact
		// caller_counts per caller edge instead of inflating a single sampled
		// backtrace with the full accumulated hit delta.
		var btConf any
		if h.BacktraceConfidence != nil {
			switch v := h.BacktraceConfidence.(type) {
			case string:
				if clean := revlabCleanText(strings.TrimSpace(v), 64); clean != "" {
					btConf = clean
				}
			case float64, int, int64:
				btConf = v
			}
		}
		hasBacktrace := len(h.CallerCounts) > 0 || strings.TrimSpace(h.CallerID) != "" || len(h.StackFrames) > 0
		if btConf == nil && hasBacktrace {
			if len(h.CallerCounts) > 0 {
				btConf = "exact"
			} else {
				btConf = "sampled"
			}
		}
		if btConf != nil {
			node.Meta["backtrace_confidence"] = btConf
		}
		working[nodeID] = node

		resolveCallerKey := func(rawCaller, fallbackName string) string {
			rawCaller = revlabCleanText(strings.TrimSpace(rawCaller), revlabMaxNodeIDLen)
			if rawCaller == "" || rawCaller == nodeID {
				return ""
			}
			// Handle "module+0x1234" or "module!sym" strings returned by hostd.
			if !strings.Contains(rawCaller, ":") {
				if idx := strings.IndexByte(rawCaller, '+'); idx > 0 {
					mod := strings.TrimSpace(rawCaller[:idx])
					off := strings.TrimSpace(rawCaller[idx+1:])
					if synth := revlabSynthDynamicNodeID(mod, "", off); synth != "" {
						return ensureDynamicNode(synth, firstNonEmpty(fallbackName, rawCaller), mod, off, callgraph.LangNative, "frida_backtrace")
					}
				}
				if idx := strings.IndexByte(rawCaller, '!'); idx > 0 {
					mod := strings.TrimSpace(rawCaller[:idx])
					rest := strings.TrimSpace(rawCaller[idx+1:])
					if strings.HasPrefix(strings.ToLower(rest), "0x") {
						if synth := revlabSynthDynamicNodeID(mod, "", rest); synth != "" {
							return ensureDynamicNode(synth, firstNonEmpty(fallbackName, rawCaller), mod, rest, callgraph.LangNative, "frida_backtrace")
						}
					} else if synth := revlabSynthDynamicNodeID(mod, rest, ""); synth != "" {
						return ensureDynamicNode(synth, firstNonEmpty(fallbackName, rest, rawCaller), mod, "", callgraph.LangNative, "frida_backtrace")
					}
				}
			}
			return ensureDynamicNode(rawCaller, revlabCleanText(strings.TrimSpace(fallbackName), revlabMaxShortText), "", "", "", "frida_backtrace")
		}

		// 1. Authoritative per-caller counts from Hostd when available.
		countedCallers := make(map[string]int64, len(h.CallerCounts))
		if len(h.CallerCounts) > 0 {
			callerKeys := make([]string, 0, len(h.CallerCounts))
			for k := range h.CallerCounts {
				callerKeys = append(callerKeys, k)
			}
			sort.Strings(callerKeys)
			for _, rawCaller := range callerKeys {
				cnt := h.CallerCounts[rawCaller]
				if cnt <= 0 {
					continue
				}
				if cnt > callgraph.MaxHitCountPerEvent {
					cnt = callgraph.MaxHitCountPerEvent
				}
				resolvedCaller := resolveCallerKey(rawCaller, "")
				if resolvedCaller == "" || resolvedCaller == nodeID {
					continue
				}
				countedCallers[resolvedCaller] += cnt
				edgeMeta := map[string]any{
					"source":               "frida_caller_counts",
					"backtrace_confidence": btConf,
				}
				addEdge(resolvedCaller, nodeID, callgraph.EdgeDynamic, cnt, edgeMeta)
			}
		}

		// 2. Fallback sampled caller_id (only when not already covered by caller_counts).
		sampledWeight := int64(1)
		if delta == 1 || btConf == "exact" {
			sampledWeight = delta
		}
		if callerID := revlabCleanText(strings.TrimSpace(h.CallerID), revlabMaxNodeIDLen); callerID != "" && callerID != nodeID {
			resolvedCaller := resolveCallerKey(callerID, h.CallerName)
			if resolvedCaller != "" && resolvedCaller != nodeID {
				if _, alreadyCounted := countedCallers[resolvedCaller]; !alreadyCounted {
					edgeMeta := map[string]any{
						"source":               "frida_caller_id",
						"backtrace_confidence": btConf,
						"observed_node_hits":   delta,
					}
					addEdge(resolvedCaller, nodeID, callgraph.EdgeDynamic, sampledWeight, edgeMeta)
					countedCallers[resolvedCaller] = sampledWeight
				}
			}
		}

		// 3. Backtrace stack_frames: ordered innermost (top of stack) -> outermost caller.
		if len(h.StackFrames) > 0 {
			prevCallee := nodeID
			chainWeight := sampledWeight
			for idx, frame := range h.StackFrames {
				frameID := resolveFrameNodeID(frame)
				if frameID == "" || frameID == prevCallee {
					continue
				}
				if idx == 0 {
					if exactCnt, alreadyCounted := countedCallers[frameID]; alreadyCounted {
						// Do not duplicate or inflate the immediate caller edge already written via caller_counts/caller_id.
						chainWeight = exactCnt
						prevCallee = frameID
						continue
					}
				}
				edgeMeta := map[string]any{
					"source":               "frida_backtrace",
					"backtrace_confidence": btConf,
					"observed_node_hits":   delta,
				}
				addEdge(frameID, prevCallee, callgraph.EdgeDynamic, chainWeight, edgeMeta)
				prevCallee = frameID
			}
		}

		totalHits += delta
		if entry, ok := hitSummary[nodeID]; ok {
			entry.HitCount += delta
		} else {
			hitSummary[nodeID] = &revlabDynamicTraceHitOut{
				NodeID:   nodeID,
				Name:     firstNonEmpty(node.Name, cleanName, nodeID),
				HitCount: delta,
			}
		}
	}

	// Automatically ingest dynamic RegisterNatives JNI registrations as EdgeJNI.
	for _, reg := range jniRegs {
		javaCls := revlabNormalizeDalvikClassName(reg.JavaClass)
		javaMethod := revlabCleanText(strings.TrimSpace(firstNonEmpty(reg.JavaMethod, reg.MethodName)), revlabMaxShortText)
		javaID := revlabCleanText(strings.TrimSpace(reg.JavaNodeID), revlabMaxNodeIDLen)
		if javaID == "" && javaCls != "" && javaMethod != "" {
			if id := byPkgName[javaCls+"\x00"+javaMethod]; id != "" {
				javaID = id
			} else {
				javaID = "java:" + javaCls + "." + javaMethod
			}
		}
		if javaID == "" && javaMethod != "" {
			javaID = firstNonEmpty(byName[javaMethod], "java:"+javaMethod)
		}

		nativeMod := revlabCleanText(strings.TrimSpace(reg.Module), revlabMaxShortText)
		nativeAddr := revlabCleanText(strings.TrimSpace(firstNonEmpty(reg.NativeAddr, reg.RVA, reg.FnPtr)), 64)
		nativeName := revlabCleanText(strings.TrimSpace(reg.NativeName), revlabMaxShortText)
		nativeID := revlabCleanText(strings.TrimSpace(reg.NativeNodeID), revlabMaxNodeIDLen)
		if nativeID == "" && nativeAddr != "" {
			if id := byAddr[strings.ToLower(nativeAddr)]; id != "" {
				nativeID = id
			}
		}
		if nativeID == "" && nativeMod != "" && nativeName != "" {
			if id := byPkgName[nativeMod+"\x00"+nativeName]; id != "" {
				nativeID = id
			}
		}
		if nativeID == "" {
			switch {
			case nativeMod != "" && nativeAddr != "":
				nativeID = fmt.Sprintf("native:%s!%s", nativeMod, nativeAddr)
			case nativeMod != "" && nativeName != "":
				nativeID = fmt.Sprintf("native:%s!%s", nativeMod, nativeName)
			case nativeAddr != "":
				nativeID = "native:" + nativeAddr
			case nativeName != "":
				nativeID = "native:" + nativeName
			}
		}
		if javaID == "" || nativeID == "" {
			continue
		}

		resolvedJava := ensureDynamicNode(javaID, firstNonEmpty(javaMethod, javaID), javaCls, "", callgraph.LangJava, "frida_register_natives")
		resolvedNative := ensureDynamicNode(nativeID, firstNonEmpty(nativeName, nativeAddr, nativeID), nativeMod, nativeAddr, callgraph.LangNative, "frida_register_natives")

		jniMeta := map[string]any{
			"register_natives": true,
			"source":           "frida_register_natives",
		}
		if sig := revlabCleanText(strings.TrimSpace(reg.Signature), 256); sig != "" {
			jniMeta["signature"] = sig
		}
		if ptr := revlabCleanText(strings.TrimSpace(firstNonEmpty(reg.FnPtr, reg.NativeAddr)), 64); ptr != "" {
			jniMeta["fn_ptr"] = ptr
		}
		if nativeMod != "" {
			jniMeta["module"] = nativeMod
		}
		addEdge(resolvedJava, resolvedNative, callgraph.EdgeJNI, 1, jniMeta)
	}

	if len(working) == 0 && len(dynamicEdges) == 0 {
		return []revlabDynamicTraceHitOut{}, 0
	}

	toMerge := make([]callgraph.Node, 0, len(working))
	for _, n := range working {
		toMerge = append(toMerge, n)
	}
	g.Merge(toMerge, dynamicEdges)

	out := make([]revlabDynamicTraceHitOut, 0, len(hitSummary))
	for _, item := range hitSummary {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HitCount != out[j].HitCount {
			return out[i].HitCount > out[j].HitCount
		}
		return out[i].NodeID < out[j].NodeID
	})

	return out, totalHits
}

// revlabUpsertDynamicCrossFlow builds and idempotently persists the
// "flow-dynamic-verified" FeatureFlow entity linking dynamic hit nodes in g
// with their directly connected 1-hop static callers and callees.
func revlabUpsertDynamicCrossFlow(
	ctx context.Context,
	svc *revlabService,
	targetID string,
	g *callgraph.Graph,
	_ []revlabDynamicTraceHitOut,
) (bool, error) {
	if svc == nil || svc.store == nil || strings.TrimSpace(targetID) == "" || g == nil {
		return false, nil
	}
	flow, ok := revlabBuildDynamicCrossFlow(g)
	if !ok {
		return false, nil
	}
	cleaned, err := sanitizeRevlabFlow(flow, 0)
	if err != nil {
		return false, fmt.Errorf("sanitize dynamic cross flow: %w", err)
	}
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return false, fmt.Errorf("marshal dynamic cross flow: %w", err)
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return false, fmt.Errorf("encode dynamic cross flow attrs: %w", err)
	}
	ent := revlabstore.EntityRecord{
		ID:       revlabFlowEntityID(targetID, cleaned.ID),
		TargetID: targetID,
		Kind:     revlabFlowEntityKind,
		Name:     cleaned.Title,
		Attrs:    attrs,
	}
	if err := svc.store.UpsertEntities(ctx, []revlabstore.EntityRecord{ent}); err != nil {
		return false, err
	}
	return true, nil
}

// revlabBuildDynamicCrossFlow constructs a deterministic FeatureFlow that pairs
// dynamic hit nodes (HitCount > 0) with their 1-hop static callers and callees.
func revlabBuildDynamicCrossFlow(g *callgraph.Graph) (callgraph.FeatureFlow, bool) {
	if g == nil {
		return callgraph.FeatureFlow{}, false
	}
	nodes := g.Nodes()
	nodeByID := make(map[string]callgraph.Node, len(nodes))
	hitNodes := make([]callgraph.Node, 0)
	for _, n := range nodes {
		nodeByID[n.ID] = n
		if n.HitCount > 0 {
			hitNodes = append(hitNodes, n)
		}
	}
	if len(hitNodes) == 0 {
		return callgraph.FeatureFlow{}, false
	}

	sort.SliceStable(hitNodes, func(i, j int) bool {
		if hitNodes[i].HitCount != hitNodes[j].HitCount {
			return hitNodes[i].HitCount > hitNodes[j].HitCount
		}
		return hitNodes[i].ID < hitNodes[j].ID
	})

	hitSet := make(map[string]bool, len(hitNodes))
	var totalHits int64
	for _, n := range hitNodes {
		hitSet[n.ID] = true
		if math.MaxInt64-totalHits < n.HitCount {
			totalHits = math.MaxInt64
		} else {
			totalHits += n.HitCount
		}
	}

	callersByHit := make(map[string][]string)
	calleesByHit := make(map[string][]string)
	seenCallerEdge := make(map[string]map[string]bool)
	seenCalleeEdge := make(map[string]map[string]bool)

	for _, e := range g.Edges() {
		if e.SrcID == "" || e.DstID == "" || e.SrcID == e.DstID {
			continue
		}
		if hitSet[e.DstID] && !hitSet[e.SrcID] {
			if seenCallerEdge[e.DstID] == nil {
				seenCallerEdge[e.DstID] = make(map[string]bool)
			}
			if !seenCallerEdge[e.DstID][e.SrcID] {
				seenCallerEdge[e.DstID][e.SrcID] = true
				callersByHit[e.DstID] = append(callersByHit[e.DstID], e.SrcID)
			}
		}
		if hitSet[e.SrcID] && !hitSet[e.DstID] {
			if seenCalleeEdge[e.SrcID] == nil {
				seenCalleeEdge[e.SrcID] = make(map[string]bool)
			}
			if !seenCalleeEdge[e.SrcID][e.DstID] {
				seenCalleeEdge[e.SrcID][e.DstID] = true
				calleesByHit[e.SrcID] = append(calleesByHit[e.SrcID], e.DstID)
			}
		}
	}

	var staticCallers []string
	seenStaticCaller := make(map[string]bool)
	var staticCallees []string
	seenStaticCallee := make(map[string]bool)
	for _, n := range hitNodes {
		if list := callersByHit[n.ID]; len(list) > 0 {
			sort.Strings(list)
			callersByHit[n.ID] = list
			for _, id := range list {
				if !seenStaticCaller[id] {
					seenStaticCaller[id] = true
					staticCallers = append(staticCallers, id)
				}
			}
		}
		if list := calleesByHit[n.ID]; len(list) > 0 {
			sort.Strings(list)
			calleesByHit[n.ID] = list
			for _, id := range list {
				if !seenStaticCallee[id] {
					seenStaticCallee[id] = true
					staticCallees = append(staticCallees, id)
				}
			}
		}
	}

	entryNodeID := hitNodes[0].ID
	if len(staticCallers) > 0 {
		entryNodeID = staticCallers[0]
	}

	sinkLimit := min(len(hitNodes), revlabMaxCrossFlowSinks)
	sinkNodeIDs := make([]string, 0, sinkLimit)
	for i := 0; i < sinkLimit; i++ {
		sinkNodeIDs = append(sinkNodeIDs, hitNodes[i].ID)
	}

	nodeIDs := make([]string, 0, min(len(hitNodes)+len(staticCallers)+len(staticCallees), revlabMaxCrossFlowNodes))
	seenNodes := make(map[string]bool, revlabMaxCrossFlowNodes)
	appendNodeID := func(id string) {
		if id == "" || seenNodes[id] || len(nodeIDs) >= revlabMaxCrossFlowNodes {
			return
		}
		seenNodes[id] = true
		nodeIDs = append(nodeIDs, id)
	}
	for _, id := range sinkNodeIDs {
		appendNodeID(id)
	}
	for _, id := range staticCallers {
		appendNodeID(id)
	}
	for _, id := range staticCallees {
		appendNodeID(id)
	}
	for i := sinkLimit; i < len(hitNodes) && len(nodeIDs) < revlabMaxCrossFlowNodes; i++ {
		appendNodeID(hitNodes[i].ID)
	}

	formatPeers := func(ids []string) string {
		limit := min(len(ids), revlabMaxCrossFlowStepPeers)
		labels := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			id := ids[i]
			labels = append(labels, revlabCrossFlowNodeLabel(nodeByID[id], id))
		}
		text := strings.Join(labels, ", ")
		if len(ids) > limit {
			text += fmt.Sprintf(" 等 %d 个", len(ids))
		}
		return text
	}

	steps := make(callgraph.FlowSteps, 0, sinkLimit)
	for i := 0; i < sinkLimit; i++ {
		n := hitNodes[i]
		label := revlabCrossFlowNodeLabel(n, n.ID)
		step := fmt.Sprintf("动态实测命中 %s (×%d)", label, n.HitCount)
		if callers := callersByHit[n.ID]; len(callers) > 0 {
			step += " ← 静态调用方 " + formatPeers(callers)
		}
		if callees := calleesByHit[n.ID]; len(callees) > 0 {
			step += " → 静态被调用方 " + formatPeers(callees)
		}
		steps = append(steps, step)
	}

	summary := fmt.Sprintf(
		"已通过真机 Frida 动态追踪实测命中 %d 个节点（累计 %d 次命中），自动关联 %d 个静态调用方与 %d 个静态被调用方节点。",
		len(hitNodes), totalHits, len(staticCallers), len(staticCallees),
	)

	return callgraph.FeatureFlow{
		ID:          revlabDynamicCrossFlowID,
		Title:       revlabDynamicCrossFlowTitle,
		Summary:     summary,
		Category:    revlabDynamicCrossFlowCat,
		EntryNodeID: entryNodeID,
		SinkNodeIDs: sinkNodeIDs,
		NodeIDs:     nodeIDs,
		Steps:       steps,
	}, true
}

func revlabCrossFlowNodeLabel(n callgraph.Node, fallbackID string) string {
	name := strings.TrimSpace(n.Name)
	if name == "" || name == strings.TrimSpace(n.ID) {
		name = firstNonEmpty(
			strings.TrimSpace(revlabMetaString(n.Meta, "semantic_name")),
			strings.TrimSpace(revlabMetaString(n.Meta, "label")),
			strings.TrimSpace(n.Addr),
			name,
			strings.TrimSpace(fallbackID),
		)
	}
	return revlabCleanText(name, 128)
}

func revlabSynthDynamicNodeID(pkg, name, addr string) string {
	base := ""
	switch {
	case pkg != "" && name != "":
		base = "dyn:" + pkg + "." + name
	case name != "":
		base = "dyn:" + name
	case addr != "":
		base = "dyn:" + addr
	default:
		return ""
	}
	return revlabCleanText(base, revlabMaxNodeIDLen)
}

func revlabBuildTraceSamples(h revlabHostdTraceHit, delta int64, deviceID, nowStr string, nowUnixMs int64, seq *int) []any {
	nextID := func() string {
		*seq++
		return fmt.Sprintf("dt-%d-%d", nowUnixMs, *seq)
	}
	var out []any

	// Structured trace_samples from hostd if supplied.
	for _, raw := range h.TraceSamples {
		if len(out) >= 8 {
			break
		}
		cleaned := revlabRedactAny(revlabCleanAny(raw, 0))
		if cleaned != nil {
			out = append(out, cleaned)
		}
	}

	// String samples list from hostd.
	for _, s := range h.Samples {
		if len(out) >= 8 {
			break
		}
		s = revlabRedactTraceText(s, revlabMaxTraceSampleStrLen)
		if s == "" {
			continue
		}
		sample := map[string]any{
			"id":          nextID(),
			"timestamp":   nowStr,
			"hook_engine": "frida",
			"args":        []string{s},
		}
		if h.Thread != "" {
			sample["thread"] = revlabCleanText(h.Thread, 64)
		}
		out = append(out, sample)
	}

	// Single args/sample_args/sample_ret/ret observation.
	retRaw := firstNonEmpty(strings.TrimSpace(h.SampleRet), strings.TrimSpace(h.Ret))
	if len(out) == 0 && (len(h.Args) > 0 || strings.TrimSpace(h.SampleArgs) != "" || retRaw != "") {
		args := make([]string, 0, len(h.Args)+1)
		for _, a := range h.Args {
			if len(args) >= 8 {
				break
			}
			if cleaned := revlabRedactTraceText(a, revlabMaxTraceSampleStrLen); cleaned != "" {
				args = append(args, cleaned)
			}
		}
		if sa := revlabRedactTraceText(h.SampleArgs, revlabMaxTraceSampleStrLen); sa != "" {
			args = append(args, sa)
		}
		sample := map[string]any{
			"id":          nextID(),
			"timestamp":   nowStr,
			"hook_engine": "frida",
		}
		if len(args) > 0 {
			sample["args"] = args
		}
		if ret := revlabRedactTraceText(retRaw, revlabMaxTraceSampleStrLen); ret != "" {
			sample["ret"] = ret
		}
		if h.Thread != "" {
			sample["thread"] = revlabCleanText(h.Thread, 64)
		}
		out = append(out, sample)
	}

	// Always record at least one summary observation so the UI trace tab shows
	// when and on which device the hit occurred.
	if len(out) == 0 {
		out = append(out, map[string]any{
			"id":          nextID(),
			"timestamp":   nowStr,
			"hook_engine": "frida",
			"args":        []string{fmt.Sprintf("device=%s hits=%d", revlabCleanText(deviceID, 64), delta)},
		})
	}
	return out
}

func revlabAppendTraceSamples(existing any, added []any, capLen int) []any {
	var list []any
	switch cur := existing.(type) {
	case []any:
		list = append(list, cur...)
	case []map[string]any:
		for _, item := range cur {
			list = append(list, item)
		}
	case []string:
		for _, s := range cur {
			list = append(list, s)
		}
	}
	list = append(list, added...)
	if capLen > 0 && len(list) > capLen {
		list = list[len(list)-capLen:]
	}
	return list
}

// revlabRedactTraceText strips control chars, masks common credentials/tokens,
// and bounds length before persisting runtime samples.
func revlabRedactTraceText(raw string, maxLen int) string {
	s := strings.TrimSpace(revlabCleanText(raw, maxLen*2))
	if s == "" {
		return ""
	}
	s = revlabRedactPatterns[0].ReplaceAllString(s, "$1 [REDACTED]")
	s = revlabRedactPatterns[1].ReplaceAllString(s, "[REDACTED_JWT]")
	s = revlabRedactPatterns[2].ReplaceAllString(s, "$1$2[REDACTED]")
	if maxLen > 0 && len(s) > maxLen {
		s = revlabCleanText(s, maxLen)
	}
	return s
}

func revlabRedactAny(v any) any {
	switch t := v.(type) {
	case string:
		return revlabRedactTraceText(t, revlabMaxTraceSampleStrLen)
	case []any:
		out := make([]any, 0, len(t))
		for _, item := range t {
			out = append(out, revlabRedactAny(item))
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = revlabRedactAny(val)
		}
		return out
	default:
		return v
	}
}
