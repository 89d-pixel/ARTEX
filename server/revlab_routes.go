package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	revlabstream "github.com/Autumn-27/artex/revlab/stream"
	"github.com/Autumn-27/artex/server/perm"
)

const (
	revlabMaxUploadBytes = 256 << 20 // 256 MiB max mobile/native sample upload
	revlabDefaultLease   = 10 * time.Minute

	// revlabMaxFormFieldBytes bounds each non-file multipart field (task_id,
	// label, notes) so they cannot be used to buffer large bodies in memory.
	revlabMaxFormFieldBytes = 4 << 10
	// revlabMaxHitsPerRequest bounds one callgraph/hits batch; it is applied
	// atomically in one transaction.
	revlabMaxHitsPerRequest = 5000
	// revlabMaxCallGraphNodes caps one callgraph response when the client asks
	// for no limit; the response then carries truncated=true.
	revlabMaxCallGraphNodes = 20000
	// Heartbeat payload caps: a real host reports a few dozen tools/devices.
	revlabMaxHostTools   = 512
	revlabMaxHostDevices = 256

	// revlabHostAllowlistEnv optionally restricts which hostd endpoints the
	// server talks to. Comma-separated; each entry is a hostname, host:port,
	// IP, CIDR, or ".suffix" domain. ARTEX_REVLAB_HOSTD_URL is always allowed.
	// Listing a link-local address/CIDR here also lifts the default link-local
	// block (needed for e.g. Podman's 169.254.1.2 host alias); cloud metadata
	// addresses stay refused regardless.
	revlabHostAllowlistEnv = "ARTEX_REVLAB_HOST_ALLOWLIST"

	revlabDefaultBridgeIdleCheck    = 5 * time.Second
	revlabDefaultBridgeStallTimeout = 60 * time.Second // hostd pings every 20s
	revlabDefaultBridgeRetryBackoff = time.Second
	revlabMaxBridgeRetryBackoff     = 30 * time.Second
)

var (
	// errRevlabHostUnknown: the request named a host that is not registered
	// (or no hostd is available at all). Handlers answer 404.
	errRevlabHostUnknown = errors.New("revlab host not found")
	// errRevlabEndpointRejected: a hostd endpoint failed the SSRF policy
	// (scheme, credentials, metadata/link-local address, allowlist) or would
	// receive the hostd token while untrusted.
	errRevlabEndpointRejected = errors.New("revlab hostd endpoint rejected")

	// Host IDs end up in device keys ("host/device"), so no '/'.
	revlabHostIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// Mirrors revlab/hostd reDeviceID: adb serials such as emulator-5554,
	// 127.0.0.1:26688 or adb-XXXX._adb-tls-connect._tcp.
	revlabDeviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	revlabTargetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	revlabToolIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

	// revlabInitMu guards the lazy initRevlab in revlabSvc. New() initializes
	// RevLab before serving, so this only matters for handlers invoked on a
	// bare Server (tests), where concurrent first calls would race.
	revlabInitMu sync.Mutex
)

// revlabService holds the isolated RevLab runtime state attached to Server.
// Keeping all wiring inside server/revlab_routes.go minimizes upstream merge
// surface in server/server.go to 3 additive lines.
type revlabService struct {
	enabled    bool
	dataDir    string
	hostdURL   string // validated, no trailing slash; "" when unset or rejected
	hostdToken string
	allowlist  revlabAllowlist
	store      *revlabstore.Store
	hub        *revlabstream.Hub

	// httpClient is for request/response calls (probe, input, proxy): 20s
	// overall timeout. streamClient has no overall timeout and is for
	// long-lived or slow calls (SSE bridge, large uploads, adb install); the
	// caller's ctx bounds it. Both dial through dialControl, use no proxy and
	// never follow redirects.
	httpClient   *http.Client
	streamClient *http.Client

	// ctx is the parent of every bridge; cancelled when the server stops.
	ctx          context.Context
	analysisRuns revlabRunWorkers
	observations runtimeObservationWorkers
	experiments  runtimeExperimentWorkers

	// Bridge timing; tests shorten them. A bridge is reclaimed after two
	// consecutive idle checks with no subscriber, reconnects when upstream
	// sends nothing for bridgeStallTimeout, and backs off between retries.
	bridgeIdleCheck    time.Duration
	bridgeStallTimeout time.Duration
	bridgeRetryBackoff time.Duration

	bridgeMu sync.Mutex
	bridges  map[string]*revlabBridge
	closed   bool

	proxyStateMu sync.RWMutex
	proxyState   map[string]revlabDeviceProxyState

	eventBusMu sync.Mutex
	eventBus   *revlabEventBus

	debugSessionMu           sync.RWMutex
	revlabDebugSessionOwners map[string]revlabDebugSessionOwner

	inheritanceMu      sync.Mutex
	inheritanceIdemRes map[string][]byte
	inheritanceApplied map[string]string

	// tasks overrides the ARTEX task bridge (tests); zero fields fall back
	// to the real manager, see revlabTasks.
	tasks revlabTaskBackend
}

type revlabDeviceProxyState struct {
	Enabled bool
	Addr    string
}

type revlabControlStateJSON struct {
	revlabstream.ControlState
	ProxyEnabled bool   `json:"proxy_enabled,omitempty"`
	ProxyAddr    string `json:"proxy_addr,omitempty"`
}

func (svc *revlabService) setDeviceProxyState(key string, enabled bool, addr string) {
	svc.proxyStateMu.Lock()
	if svc.proxyState == nil {
		svc.proxyState = make(map[string]revlabDeviceProxyState)
	}
	svc.proxyState[key] = revlabDeviceProxyState{Enabled: enabled, Addr: addr}
	svc.proxyStateMu.Unlock()
}

func (svc *revlabService) getDeviceProxyState(key string) revlabDeviceProxyState {
	svc.proxyStateMu.RLock()
	st := svc.proxyState[key]
	svc.proxyStateMu.RUnlock()
	return st
}

func (svc *revlabService) controlStateJSON(key string, st revlabstream.ControlState) revlabControlStateJSON {
	ps := svc.getDeviceProxyState(key)
	return revlabControlStateJSON{
		ControlState: st,
		ProxyEnabled: ps.Enabled,
		ProxyAddr:    ps.Addr,
	}
}

func (svc *revlabService) stopHostStreamBridge(key string) {
	svc.bridgeMu.Lock()
	b, ok := svc.bridges[key]
	if ok {
		delete(svc.bridges, key)
	}
	svc.bridgeMu.Unlock()
	if ok && b != nil && b.cancel != nil {
		b.cancel()
	}
}

type revlabBridge struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *Server) initRevlab(dataDir string) {
	enabled := true
	if raw := strings.TrimSpace(os.Getenv("ARTEX_REVLAB_ENABLED")); raw != "" {
		enabled = raw != "0" && !strings.EqualFold(raw, "false")
	}

	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}

	st, err := s.openRevlabStore(parent)
	if err != nil {
		log.Printf("[revlab] storage initialization failed; RevLab unavailable: %v", err)
		// Publish a disabled service so lazy requests don't retry initialization.
		s.revlab = &revlabService{ctx: parent, dataDir: dataDir}
		return
	}

	svc := &revlabService{
		enabled:            enabled,
		dataDir:            dataDir,
		hostdToken:         strings.TrimSpace(os.Getenv("ARTEX_REVLAB_HOSTD_TOKEN")),
		allowlist:          parseRevlabAllowlist(os.Getenv(revlabHostAllowlistEnv)),
		store:              st,
		hub:                revlabstream.NewHub(revlabstream.Config{OperatorLockTimeout: revlabDefaultLease}),
		ctx:                parent,
		bridgeIdleCheck:    revlabDefaultBridgeIdleCheck,
		bridgeStallTimeout: revlabDefaultBridgeStallTimeout,
		bridgeRetryBackoff: revlabDefaultBridgeRetryBackoff,
		bridges:            make(map[string]*revlabBridge),
		eventBus:           newRevlabEventBus(),
	}
	svc.initHTTPClients()

	if raw := strings.TrimSpace(os.Getenv("ARTEX_REVLAB_HOSTD_URL")); raw != "" {
		// The configured URL is operator-trusted, but it still must not point
		// at metadata/link-local addresses or carry credentials.
		if u, err := svc.validateHostdEndpoint(raw); err != nil {
			log.Printf("[revlab] ignoring ARTEX_REVLAB_HOSTD_URL: %v", err)
		} else {
			svc.hostdURL = u
		}
	}
	s.revlab = svc

	svc.sweepStaleUploads()

	// If a hostd URL is configured, asynchronously probe and register it once at startup.
	if enabled && svc.hostdURL != "" {
		go func() {
			ctx, cancel := context.WithTimeout(parent, 8*time.Second)
			defer cancel()
			if _, err := svc.probeRemoteHost(ctx, svc.hostdURL); err != nil {
				log.Printf("[revlab] initial hostd probe (%s) skipped: %v", svc.hostdURL, err)
			}
		}()
	}

	// Shut down stream hub and upstream bridges cleanly when the server context ends.
	if s.ctx != nil {
		go func() {
			<-s.ctx.Done()
			svc.close()
		}()
	}
	if s.m != nil && s.m.PG() != nil {
		if err := s.seedRevlabPlatformConfig(); err != nil {
			log.Printf("[revlab] seed approval rule: %v", err)
		}
	}
}

func (svc *revlabService) close() {
	if svc == nil {
		return
	}
	svc.experiments.close()
	svc.observations.close()
	svc.analysisRuns.close()
	svc.bridgeMu.Lock()
	svc.closed = true
	for k, b := range svc.bridges {
		b.cancel()
		delete(svc.bridges, k)
	}
	svc.bridgeMu.Unlock()
	if svc.hub != nil {
		svc.hub.Close()
	}
	svc.eventBusMu.Lock()
	eb := svc.eventBus
	svc.eventBusMu.Unlock()
	if eb != nil {
		eb.close()
	}
}

func (s *Server) registerRevlabRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/revlab/status", perm.Authenticated, s.revlabStatus)
	handle := func(pattern string, h http.HandlerFunc) {
		s.handle(mux, pattern, perm.Authenticated, s.requireRevlabStorage(h))
	}
	handle("GET /api/revlab/hosts", s.revlabListHosts)
	handle("POST /api/revlab/hosts/heartbeat", s.revlabHostHeartbeat)
	handle("POST /api/revlab/hosts/{id}/probe", s.revlabProbeHost)
	handle("GET /api/revlab/hosts/{id}/tool-config", s.revlabGetHostToolConfig)
	handle("PUT /api/revlab/hosts/{id}/tool-config", s.revlabPutHostToolConfig)
	handle("GET /api/revlab/catalog", s.revlabCatalog)
	handle("GET /api/revlab/targets", s.revlabListTargets)
	handle("POST /api/revlab/targets/upload", s.revlabUploadSample)
	// Project workbench: inspect/edit/delete a project, launch tasks from it, list its tasks.
	handle("GET /api/revlab/targets/{id}", s.revlabGetTarget)
	handle("PATCH /api/revlab/targets/{id}", s.revlabPatchTarget)
	handle("GET /api/revlab/targets/{id}/delete-check", s.revlabDeleteCheck)
	handle("DELETE /api/revlab/targets/{id}", s.revlabDeleteTarget)
	handle("POST /api/revlab/targets/{id}/launch-task", s.revlabLaunchTask)
	handle("GET /api/revlab/targets/{id}/tasks", s.revlabTargetTasks)
	// Unified project research workspace: goal, research lines, structured evidence entries & snapshot import.
	handle("GET /api/revlab/targets/{id}/research", s.revlabGetResearch)
	handle("GET /api/revlab/targets/{id}/analysis-summary", s.revlabAnalysisSummary)
	// Archived evidence is available independently of device collection.
	s.registerRevlabRuntimeSnapshots(handle)
	s.registerRevlabRuntimeObservations(handle)
	s.registerRevlabRuntimeExperiments(handle)
	s.registerRevlabCodeRecovery(handle)
	s.registerRevlabPackageVersions(handle)
	handle("GET /api/revlab/targets/{id}/analysis-runs", s.revlabAnalysisRuns)
	handle("POST /api/revlab/targets/{id}/analysis-runs", s.revlabAnalysisRuns)
	for _, action := range []string{"pause", "resume", "cancel"} {
		handle("POST /api/revlab/targets/{id}/analysis-runs/{runID}/"+action, s.revlabAnalysisRuns)
	}
	handle("PUT /api/revlab/targets/{id}/research/goal", s.revlabUpdateResearchGoal)
	handle("POST /api/revlab/targets/{id}/research/lines", s.revlabCreateResearchLine)
	handle("PATCH /api/revlab/targets/{id}/research/lines/{lineId}", s.revlabUpdateResearchLine)
	handle("DELETE /api/revlab/targets/{id}/research/lines/{lineId}", s.revlabDeleteResearchLine)
	handle("POST /api/revlab/targets/{id}/research/lines/{lineId}/entries", s.revlabCreateResearchEntry)
	handle("PATCH /api/revlab/targets/{id}/research/entries/{entryId}", s.revlabUpdateResearchEntry)
	handle("PATCH /api/revlab/targets/{id}/research/entries/{entryId}/review", s.revlabReviewResearchEntry)
	handle("GET /api/revlab/targets/{id}/research/entries/{entryId}/replay", s.revlabReplayResearchEntry)
	handle("DELETE /api/revlab/targets/{id}/research/entries/{entryId}", s.revlabDeleteResearchEntry)
	handle("POST /api/revlab/targets/{id}/research/import", s.revlabImportResearch)
	// Multi-object business projects & version diff (revlab_projects.go).
	handle("GET /api/revlab/projects", s.revlabListBusinessProjects)
	handle("POST /api/revlab/projects", s.revlabCreateBusinessProject)
	handle("PATCH /api/revlab/projects/{id}", s.revlabPatchBusinessProject)
	handle("DELETE /api/revlab/projects/{id}", s.revlabDeleteBusinessProject)
	handle("POST /api/revlab/projects/{id}/objects", s.revlabAttachBusinessProjectObject)
	handle("DELETE /api/revlab/projects/{id}/objects/{targetId}", s.revlabDetachBusinessProjectObject)
	handle("GET /api/revlab/projects/{id}/diff", s.revlabDiffTargets)
	handle("GET /api/revlab/projects/{id}/inheritance", s.revlabGetVersionInheritance)
	handle("POST /api/revlab/projects/{id}/inheritance/apply", s.revlabApplyVersionInheritance)
	// Code & decompilation reader + semantic symbol mappings (revlab_code.go).
	handle("GET /api/revlab/targets/{id}/code/tree", s.revlabCodeTree)
	handle("GET /api/revlab/targets/{id}/code/file", s.revlabCodeFile)
	handle("GET /api/revlab/targets/{id}/symbols", s.revlabListSymbols)
	handle("PUT /api/revlab/targets/{id}/symbols", s.revlabUpsertSymbol)
	handle("POST /api/revlab/targets/{id}/symbols/inherit", s.revlabInheritSymbols)
	handle("GET /api/revlab/targets/{id}/callgraph", s.revlabGetCallGraph)
	handle("POST /api/revlab/targets/{id}/callgraph/hits", s.revlabRecordHits)
	// Semantic call graph: view, AI write-back, static skeleton, paths, report (revlab_callgraph.go).
	handle("GET /api/revlab/callgraph/{targetId}", s.revlabCallGraphGet)
	handle("POST /api/revlab/callgraph/{targetId}/upsert", s.revlabCallGraphUpsert)
	handle("POST /api/revlab/callgraph/{targetId}/analyze-static", s.revlabCallGraphAnalyzeStatic)
	handle("GET /api/revlab/callgraph/{targetId}/paths", s.revlabCallGraphPaths)
	handle("GET /api/revlab/callgraph/{targetId}/report", s.revlabCallGraphReport)
	handle("GET /api/revlab/devices", s.revlabListDevices)
	handle("POST /api/revlab/devices/{id}/control", s.revlabDeviceControl)
	handle("POST /api/revlab/devices/{id}/input", s.revlabDeviceInput)
	handle("POST /api/revlab/devices/{id}/proxy", s.revlabDeviceProxy)
	handle("GET /api/revlab/devices/{id}/stream", s.revlabDeviceStream)
	handle("GET /api/revlab/proxy/ca.pem", s.revlabDownloadCACert)

	// Device management center (revlab_devices.go).
	handle("GET /api/revlab/emulators", s.revlabListEmulators)
	handle("POST /api/revlab/emulators/action", s.revlabEmulatorAction)
	handle("POST /api/revlab/devices/connect", s.revlabDeviceConnect)
	handle("POST /api/revlab/devices/disconnect", s.revlabDeviceDisconnect)
	handle("POST /api/revlab/devices/{id}/install", s.revlabDeviceInstall)
	handle("GET /api/revlab/devices/{id}/packages", s.revlabDevicePackages)
	handle("POST /api/revlab/devices/{id}/pull-apk", s.revlabDevicePullAPK)
	handle("POST /api/revlab/devices/{id}/app-action", s.revlabDeviceAppAction)
	handle("POST /api/revlab/devices/{id}/push-ca", s.revlabDevicePushCA)
	// Full-automation workflows (revlab_automation.go).
	handle("POST /api/revlab/devices/{id}/frida/ensure", s.revlabDeviceFridaEnsure)
	handle("POST /api/revlab/targets/{id}/dynamic-trace", s.revlabTargetDynamicTrace)

	// Environment doctor (revlab_doctor.go).
	handle("GET /api/revlab/doctor", s.revlabDoctor)

	// RevLab 2.0 real-time incremental sync & unified timeline (revlab_sync.go).
	handle("GET /api/revlab/targets/{id}/events/stream", s.revlabTargetEventsStream)
	handle("GET /api/revlab/targets/{id}/timeline", s.revlabTargetTimeline)

	// RevLab 2.0 workbench: topic lens, locators, structs, adapters, bridge, search, capabilities, policy & AI context (revlab_workbench.go).
	handle("GET /api/revlab/callgraph/{targetId}/topic", s.revlabCallGraphTopic)
	handle("POST /api/revlab/targets/{id}/locate/diff", s.revlabLocateDiff)
	handle("POST /api/revlab/targets/{id}/locate/packet-backtrace", s.revlabLocatePacketBacktrace)
	handle("POST /api/revlab/targets/{id}/locate/watchpoint", s.revlabLocateWatchpoint)
	handle("POST /api/revlab/targets/{id}/ingest-dump", s.revlabIngestRuntimeDump)
	handle("GET /api/revlab/targets/{id}/structs", s.revlabListStructs)
	handle("POST /api/revlab/targets/{id}/structs", s.revlabUpsertStruct)
	handle("DELETE /api/revlab/targets/{id}/structs/{structId}", s.revlabDeleteStruct)
	handle("POST /api/revlab/targets/{id}/structs/decode", s.revlabDecodeStruct)
	handle("POST /api/revlab/targets/{id}/memory/read", s.revlabTargetMemoryRead)
	handle("GET /api/revlab/targets/{id}/debug/sessions", s.revlabTargetDebugListSessions)
	handle("POST /api/revlab/targets/{id}/debug/sessions", s.revlabTargetDebugCreateSession)
	handle("POST /api/revlab/targets/{id}/debug/sessions/{sessionId}/exec", s.revlabTargetDebugExecSession)
	handle("DELETE /api/revlab/targets/{id}/debug/sessions/{sessionId}", s.revlabTargetDebugDeleteSession)
	handle("POST /api/revlab/targets/{id}/adapters/import", s.revlabImportAdapter)
	handle("GET /api/revlab/targets/{id}/bridge/sync", s.revlabBridgeExport)
	handle("POST /api/revlab/targets/{id}/bridge/sync", s.revlabBridgeImport)
	handle("GET /api/revlab/targets/{id}/search", s.revlabTargetSearch)
	handle("GET /api/revlab/capabilities", s.revlabCapabilities)
	handle("GET /api/revlab/targets/{id}/policy", s.revlabGetTargetPolicy)
	handle("PUT /api/revlab/targets/{id}/policy", s.revlabPutTargetPolicy)
	handle("POST /api/revlab/targets/{id}/ai-context", s.revlabBuildAIContext)

	// RevLab 2.0 controlled verification & dual-side verdict engine (revlab_verification.go).
	handle("GET /api/revlab/targets/{id}/verifications", s.revlabListVerifications)
	handle("POST /api/revlab/targets/{id}/verifications", s.revlabCreateVerification)
	handle("POST /api/revlab/targets/{id}/verifications/{planId}/approve", s.revlabApproveVerification)
	handle("POST /api/revlab/targets/{id}/verifications/{planId}/run", s.revlabRunVerification)

	// RevLab 2.0 baselines, regression diff, multi-audience reports & playbooks (revlab_reports.go).
	handle("GET /api/revlab/targets/{id}/baselines", s.revlabListBaselines)
	handle("POST /api/revlab/targets/{id}/baselines", s.revlabCreateBaseline)
	handle("POST /api/revlab/targets/{id}/regression", s.revlabRunRegression)
	handle("GET /api/revlab/targets/{id}/export-report", s.revlabExportReport)
	handle("GET /api/revlab/playbooks", s.revlabListPlaybooks)
}

func (s *Server) revlabSvc() *revlabService {
	revlabInitMu.Lock()
	defer revlabInitMu.Unlock()
	if s.revlab == nil {
		s.initRevlab("")
	}
	return s.revlab
}

// --- Handlers ---

func (s *Server) revlabStatus(w http.ResponseWriter, r *http.Request) {
	const version = "0.2.0"
	unavailable := func() {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":           false,
			"version":           version,
			"storage_available": false,
			"storage_error":     revlabStorageUnavailable,
		})
	}
	svc := s.revlabSvc()
	if svc.store == nil {
		unavailable()
		return
	}
	hosts, err := svc.store.ListHosts(r.Context())
	if err != nil {
		unavailable()
		return
	}
	targets, err := svc.store.ListTargetsByTask(r.Context(), 0)
	if err != nil {
		unavailable()
		return
	}
	hostsOnline := 0
	devicesOnline := 0
	for _, h := range hosts {
		if h.Online {
			hostsOnline++
			for _, d := range h.Devices {
				if d.Online {
					devicesOnline++
				}
			}
		}
	}
	caPath := svc.caCertPath()
	_, caErr := os.Stat(caPath)

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":           svc.enabled,
		"version":           version,
		"storage_available": true,
		"hosts_online":      hostsOnline,
		"hosts_total":       len(hosts),
		"devices_online":    devicesOnline,
		"targets_count":     len(targets),
		"active_streams":    svc.hub.ActiveStreams(),
		"proxy_addr":        "127.0.0.1:8788",
		"ca_cert_available": caErr == nil,
		"ca_cert_url":       "/api/revlab/proxy/ca.pem",
	})
}

func (s *Server) revlabCatalog(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"tools": revlab.Catalog(),
	})
}

func (s *Server) revlabListHosts(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	hosts, err := svc.store.ListHosts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, revlabHostJSON(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

var revlabCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func revlabIsInternalHeartbeatEndpoint(u *url.URL) bool {
	host := strings.ToLower(strings.Trim(strings.TrimSpace(u.Hostname()), "[]"))
	if host == "" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || revlabCGNATPrefix.Contains(addr)
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		!strings.Contains(host, ".") {
		// Bare single-label names (e.g. "postgres", "redis", "artex", "revlab-static")
		// resolve to internal Docker/Kubernetes service containers.
		return true
	}
	return false
}

func (svc *revlabService) hasValidHostdTokenHeader(r *http.Request) bool {
	if svc.hostdToken == "" || r == nil {
		return false
	}
	for _, cand := range []string{
		strings.TrimSpace(r.Header.Get("X-Revlab-Hostd-Token")),
		strings.TrimSpace(r.Header.Get("X-Hostd-Token")),
	} {
		if cand != "" && subtle.ConstantTimeCompare([]byte(cand), []byte(svc.hostdToken)) == 1 {
			return true
		}
	}
	return false
}

func (svc *revlabService) checkHeartbeatEndpointAllowed(r *http.Request, endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return err
	}
	if !revlabIsInternalHeartbeatEndpoint(u) {
		return nil
	}
	if svc.isConfiguredOrigin(u) {
		return nil
	}
	if !svc.allowlist.empty() && svc.allowlist.matchesHost(u.Hostname(), revlabEffectivePort(u)) {
		return nil
	}
	if svc.hasValidHostdTokenHeader(r) {
		return nil
	}
	return fmt.Errorf("%w: internal/loopback/private/container heartbeat endpoint %q requires %s or registered hostd token", errRevlabEndpointRejected, u.Host, revlabHostAllowlistEnv)
}

func (s *Server) revlabHostHeartbeat(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var node revlab.HostNode
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&node); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid host heartbeat JSON: "+err.Error())
		return
	}
	// The endpoint is where this server will later send device input, proxy
	// changes and (when trusted) the hostd token, so it is validated here
	// rather than at use time only.
	rec, err := svc.hostRecordFromNode(node)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := svc.checkHeartbeatEndpointAllowed(r, rec.Endpoint); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if err := svc.store.UpsertHost(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, revlabHostJSON(rec))
}

func (s *Server) revlabProbeHost(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	hostID := r.PathValue("id")
	if err := revlabValidateHostID(hostID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rec, ok, err := svc.store.GetHost(r.Context(), hostID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok || strings.TrimSpace(rec.Endpoint) == "" {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("host %q not found", hostID))
		return
	}
	endpoint, err := svc.validateHostdEndpoint(rec.Endpoint)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	updated, err := svc.probeRemoteHost(r.Context(), endpoint)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "probe hostd failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, revlabHostJSON(updated))
}

func (s *Server) revlabListTargets(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var taskID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			taskID = parsed
		}
	}
	includeFixtures := queryTruthy(r.URL.Query().Get("include_fixtures"))
	targets, err := svc.store.ListTargetsByTask(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !includeFixtures {
		filtered := make([]revlabstore.TargetRecord, 0, len(targets))
		for _, t := range targets {
			if revlabIsE2EFixture(t) {
				continue
			}
			filtered = append(filtered, t)
		}
		targets = filtered
	}
	projectID := revlabResearchProjectID(r)
	if projectID != "" && !revlabToolProjectID.MatchString(projectID) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid project_id %q", projectID))
		return
	}
	// Same list and order as before; each entry gains the project card fields.
	out, err := s.revlabProjectSummariesScoped(r.Context(), targets, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

// GET /api/revlab/targets/{id}
func (s *Server) revlabGetTarget(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	projectID := revlabResearchProjectID(r)
	if !s.revlabRequireProjectTargetBinding(w, r, projectID, t.ID) {
		return
	}
	summaries, err := s.revlabProjectSummariesScoped(r.Context(), []revlabstore.TargetRecord{t}, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summaries[0])
}

// revlabUploadSample streams one multipart sample to disk.
//
// The file part is written to a temp file under the data dir while hashing,
// and only renamed into its final place after every field is read and the
// task is known to exist. A concurrent reader therefore never sees a
// half-written sample, and a failed upload leaves nothing behind. Samples are
// stored under their content hash (<base>/<sha16>/<safe-name>) so two different
// files with the same name no longer overwrite each other's bytes behind an
// existing target record.
func (s *Server) revlabUploadSample(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	r.Body = http.MaxBytesReader(w, r.Body, revlabMaxUploadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "expected a multipart/form-data upload: "+err.Error())
		return
	}

	stagingDir := filepath.Join(svc.baseDataDir(), "revlab", ".staging")
	if err := os.MkdirAll(stagingDir, 0o750); err != nil {
		writeErr(w, http.StatusInternalServerError, "create upload staging dir: "+err.Error())
		return
	}

	var (
		staged    *revlabStagedUpload
		committed bool
		fields    = map[string]string{}
	)
	defer func() {
		if staged != nil && !committed {
			_ = os.Remove(staged.path)
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeRevlabUploadErr(w, "read multipart upload", err)
			return
		}
		switch name := part.FormName(); name {
		case "file":
			if staged != nil {
				_ = part.Close()
				writeErr(w, http.StatusBadRequest, "only one multipart 'file' part is allowed")
				return
			}
			staged, err = stageRevlabUpload(stagingDir, part)
			if err != nil {
				_ = part.Close()
				writeRevlabUploadErr(w, "write sample", err)
				return
			}
		case "task_id", "label", "notes":
			raw, err := io.ReadAll(io.LimitReader(part, revlabMaxFormFieldBytes+1))
			if err != nil {
				_ = part.Close()
				writeRevlabUploadErr(w, "read field "+name, err)
				return
			}
			if len(raw) > revlabMaxFormFieldBytes {
				_ = part.Close()
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("multipart field %q exceeds %d bytes", name, revlabMaxFormFieldBytes))
				return
			}
			fields[name] = string(raw)
		default:
			// Unknown parts are skipped; NextPart drains them.
		}
		_ = part.Close()
	}
	if staged == nil {
		writeErr(w, http.StatusBadRequest, "missing multipart field 'file'")
		return
	}

	safeName, err := revlabSafeFilename(staged.originalName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var taskID int64
	if rawTask := strings.TrimSpace(fields["task_id"]); rawTask != "" {
		parsed, err := strconv.ParseInt(rawTask, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid task_id %q: want a non-negative integer", rawTask))
			return
		}
		taskID = parsed
	}
	// Binding a sample to a task that does not exist would create an orphan
	// tasks/<id>/ directory and a target nobody can see.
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

	label := revlabCleanText(strings.TrimSpace(fields["label"]), 256)
	if label == "" {
		label = revlabCleanText(staged.originalName, 256)
	}
	if label == "" {
		label = safeName
	}
	notes := revlabCleanText(strings.TrimSpace(fields["notes"]), revlabMaxFormFieldBytes)

	// Same bytes = same project. Held until the new target is stored so a
	// concurrent upload of the same file sees it.
	unlock := revlabLockSample(staged.sha256)
	defer unlock()
	existing, found, err := svc.store.FindTargetBySHA256(r.Context(), staged.sha256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "look up existing sample: "+err.Error())
		return
	}
	if found {
		if revlabIsTestModeRequest(r) && !revlabIsE2EFixture(existing) {
			writeErr(w, http.StatusForbidden, fmt.Sprintf("X-Revlab-Test-Mode: 1 refuses modifying non-fixture target %q", existing.ID))
			return
		}
		rec, consumed, err := s.revlabAdoptDuplicate(r.Context(), existing, revlabSampleImport{
			stagedPath: staged.path, filename: safeName, label: label, notes: notes, taskID: taskID,
		})
		committed = consumed
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "update existing project: "+err.Error())
			return
		}
		out := revlabTargetJSON(rec)
		out["deduplicated"] = true
		writeJSON(w, http.StatusOK, out)
		return
	}

	baseDir, relDir := svc.sampleBaseDir(taskID)
	relPath := path.Join(relDir, staged.sha256[:16], safeName)
	destPath := filepath.Join(baseDir, filepath.FromSlash(relPath))
	if err := commitRevlabUpload(staged.path, destPath); err != nil {
		writeErr(w, http.StatusInternalServerError, "store sample: "+err.Error())
		return
	}
	committed = true

	kind, ok := revlab.KindFromName(safeName)
	if !ok {
		kind = revlab.KindELF
	}

	meta := map[string]any{
		"filename":          safeName,
		"original_filename": revlabCleanText(staged.originalName, 256),
		"size_bytes":        staged.size,
		"notes":             notes,
		"phase":             string(revlab.PhaseStaticTriage),
	}
	if revlabIsTestModeRequest(r) {
		meta["is_e2e_fixture"] = true
	}
	rec := revlabstore.TargetRecord{
		ID:        "tgt-" + staged.sha256[:12] + "-" + randomHex(4),
		TaskID:    taskID,
		Kind:      kind,
		Platform:  revlab.PlatformFor(kind),
		SHA256:    staged.sha256,
		Label:     label,
		RelPath:   relPath,
		Meta:      meta,
		CreatedAt: time.Now().UTC(),
	}
	if err := svc.store.UpsertTarget(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	out := revlabTargetJSON(rec)
	out["deduplicated"] = false
	writeJSON(w, http.StatusCreated, out)
}

// revlabGetCallGraph serves the legacy /targets/{id}/callgraph route; the
// response is a superset of the old one (see revlab_callgraph.go).
func (s *Server) revlabGetCallGraph(w http.ResponseWriter, r *http.Request) {
	s.revlabCallGraphGet(w, r)
}

func (s *Server) revlabRecordHits(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	targetID := r.PathValue("id")
	if err := revlabValidateTargetID(targetID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		TaskID revlabFlexInt64        `json:"task_id"`
		Hits   []callgraph.DynamicHit `json:"hits"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid hits payload: "+err.Error())
		return
	}
	if len(req.Hits) > revlabMaxHitsPerRequest {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("%d hits in one request; send at most %d per batch", len(req.Hits), revlabMaxHitsPerRequest))
		return
	}
	// Hits for never-uploaded targets would grow callgraph rows without bound.
	tRec, exists, err := svc.store.GetTargetByID(r.Context(), targetID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !exists {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("target %q not found; upload the sample before reporting hits", targetID))
		return
	}
	explicitTaskID := int64(req.TaskID)
	if explicitTaskID <= 0 {
		explicitTaskID = revlabTaskHint(r)
	}
	hitTaskID, hitIntentID := revlabResolveTaskContext(r.Context(), explicitTaskID, &tRec)
	if hitTaskID > 0 || hitIntentID > 0 {
		for i := range req.Hits {
			if req.Hits[i].TaskID == 0 && hitTaskID > 0 {
				req.Hits[i].TaskID = hitTaskID
			}
			if req.Hits[i].IntentID == 0 && hitIntentID > 0 {
				req.Hits[i].IntentID = hitIntentID
			}
		}
	}
	if err := svc.store.RecordDynamicHits(r.Context(), targetID, req.Hits); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, callgraph.ErrInvalidHit) {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recorded": len(req.Hits)})
}

const (
	// GET /api/revlab/devices is polled by the UI; a slow or dead host must
	// not stall the list, it just falls back to its cached devices.
	revlabLiveDevicesTimeout = 4 * time.Second
	revlabLiveDevicesMax     = 256
)

// revlabListDevices asks every online host for its live adb device list so an
// emulator started after the last probe shows up immediately. Any host that
// cannot answer (offline, timeout, token mismatch, garbage) is served from the
// store's cached h.Devices instead of failing the whole request.
func (s *Server) revlabListDevices(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	hosts, err := svc.store.ListHosts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	type hostDevices struct {
		devices []revlab.DeviceSummary
		live    bool
	}
	results := make([]hostDevices, len(hosts))
	sem := make(chan struct{}, revlabEmulatorFanout)
	var wg sync.WaitGroup
	for i, h := range hosts {
		results[i] = hostDevices{devices: h.Devices}
		if !h.Online || h.Endpoint == "" {
			continue
		}
		wg.Add(1)
		go func(i int, h revlabstore.HostRecord) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), revlabLiveDevicesTimeout)
			defer cancel()
			live, err := svc.fetchLiveHostDevices(ctx, h.ID)
			if err != nil {
				log.Printf("[revlab] host %s live device list unavailable, using cached devices: %v", h.ID, err)
				return
			}
			results[i] = hostDevices{devices: live, live: true}
			if !slices.Equal(live, h.Devices) {
				storeCtx, storeCancel := context.WithTimeout(r.Context(), revlabLiveDevicesTimeout)
				defer storeCancel()
				svc.storeHostDevices(storeCtx, h.ID, live)
			}
		}(i, h)
	}
	wg.Wait()

	devices := make([]map[string]any, 0)
	staleHosts := make([]string, 0)
	for i, h := range hosts {
		if h.Online && !results[i].live {
			staleHosts = append(staleHosts, h.ID)
		}
		for _, d := range results[i].devices {
			key := revlabstream.DeviceKey(h.ID, d.ID)
			ctrl := svc.controlStateJSON(key, svc.hub.State(key))
			devices = append(devices, map[string]any{
				"id":            d.ID,
				"host_id":       h.ID,
				"host_name":     h.Name,
				"host_os":       h.OS,
				"name":          d.Name,
				"kind":          d.Kind,
				"platform":      d.Platform,
				"abi":           d.ABI,
				"online":        h.Online && results[i].live && d.Online,
				"adb_addr":      d.ADBAddr,
				"live":          results[i].live,
				"width":         ctrl.Width,
				"height":        ctrl.Height,
				"proxy_enabled": ctrl.ProxyEnabled,
				"control":       ctrl,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices, "stale_hosts": staleHosts})
}

// fetchLiveHostDevices calls hostd GET /v1/devices through the same endpoint
// resolution, token policy and dial guard as every other hostd call.
func (svc *revlabService) fetchLiveHostDevices(ctx context.Context, hostID string) ([]revlab.DeviceSummary, error) {
	endpoint, err := svc.resolveHostEndpoint(ctx, hostID)
	if err != nil {
		return nil, err
	}
	status, body, err := svc.callHostd(ctx, svc.httpClient, http.MethodGet, endpoint, "/v1/devices", nil, "", -1)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("hostd GET /v1/devices returned %d: %s", status, revlabErrorText(body))
	}
	return parseHostdDeviceList(body)
}

// parseHostdDeviceList extracts and validates the "devices" array from a hostd
// JSON response. An explicit empty array [] or null is accepted as 0 devices
// so stopped emulators clear the cache; a missing "devices" field is treated
// as a failure so a non-device-list response never wipes the cache.
func parseHostdDeviceList(body []byte) ([]revlab.DeviceSummary, error) {
	var resp struct {
		Devices json.RawMessage `json:"devices"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode hostd device list: %w", err)
	}
	raw := bytes.TrimSpace(resp.Devices)
	if len(raw) == 0 {
		return nil, errors.New("hostd GET /v1/devices response has no devices field")
	}
	var parsed []revlab.DeviceSummary
	if !bytes.Equal(raw, []byte("null")) {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("decode hostd device list: %w", err)
		}
	}
	out := make([]revlab.DeviceSummary, 0, len(parsed))
	for _, d := range parsed {
		if len(out) >= revlabLiveDevicesMax {
			break
		}
		// Device ids end up in adb argv and SSE keys later; drop anything the
		// rest of the API would refuse anyway.
		if revlabValidateDeviceID(d.ID) != nil {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// storeHostDevices writes the live list back to the host's cache. It re-reads
// the record so a heartbeat that landed meanwhile keeps its LastSeen/Online.
func (svc *revlabService) storeHostDevices(ctx context.Context, hostID string, devices []revlab.DeviceSummary) {
	rec, ok, err := svc.store.GetHost(ctx, hostID)
	if err != nil || !ok {
		return
	}
	if devices == nil {
		devices = []revlab.DeviceSummary{}
	}
	rec.Devices = devices
	rec.UpdatedAt = time.Now().UTC()
	if err := svc.store.UpsertHost(ctx, rec); err != nil {
		log.Printf("[revlab] host %s: cache live devices: %v", hostID, err)
	}
}

func (s *Server) revlabDeviceControl(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	var req struct {
		HostID       string `json:"host_id"`
		Action       string `json:"action"`
		LeaseSeconds int    `json:"lease_seconds"`
		Reason       string `json:"reason"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := revlabValidateDeviceRef(req.HostID, deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	key := revlabstream.DeviceKey(req.HostID, deviceID)
	lease := revlabDefaultLease
	if req.LeaseSeconds > 0 && req.LeaseSeconds <= 3600 {
		lease = time.Duration(req.LeaseSeconds) * time.Second
	}

	var (
		state revlabstream.ControlState
		err   error
	)
	switch req.Action {
	case "take":
		state, err = svc.hub.TakeControl(key, lease)
		if err == nil {
			// Shown in the live view so the agent/other viewers know why.
			reason := revlabCleanText(strings.TrimSpace(req.Reason), 512)
			state, err = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) { st.Reason = reason })
		}
	case "release":
		state, err = svc.hub.ReleaseControl(key)
	case "start":
		state, err = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) {
			st.Running = true
		})
	case "stop":
		svc.stopHostStreamBridge(key)
		state, err = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) {
			st.Running = false
		})
	case "screenshot":
		state = svc.hub.State(key)
	default:
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown device control action %q (want take, release, start, stop, screenshot)", req.Action))
		return
	}
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}

	var lockUntil time.Time
	if state.OperatorLockUntil != nil {
		lockUntil = *state.OperatorLockUntil
	}
	if err := svc.store.SetDeviceController(r.Context(), revlabstore.DeviceSession{
		ID:         key,
		HostID:     req.HostID,
		DeviceID:   deviceID,
		Controller: string(state.Holder),
		AgentName:  state.AgentName,
		LockUntil:  lockUntil,
		UpdatedAt:  time.Now().UTC(),
	}); err != nil {
		// The hub is authoritative for live control; persistence is an audit
		// trail, so a failure is logged rather than failing the take-over.
		log.Printf("[revlab] persist device controller for %s: %v", key, err)
	}

	writeJSON(w, http.StatusOK, svc.controlStateJSON(key, state))
}

func (s *Server) revlabDeviceInput(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	var req struct {
		HostID     string `json:"host_id"`
		Kind       string `json:"kind"`
		Action     string `json:"action"`
		X          int    `json:"x"`
		Y          int    `json:"y"`
		X1         int    `json:"x1"`
		Y1         int    `json:"y1"`
		X2         int    `json:"x2"`
		Y2         int    `json:"y2"`
		DurationMs int    `json:"duration_ms"`
		Text       string `json:"text"`
		KeyCode    string `json:"keycode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := revlabValidateDeviceRef(req.HostID, deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	endpoint, err := svc.resolveHostEndpoint(r.Context(), req.HostID)
	if err != nil {
		writeErr(w, revlabHostErrStatus(err), err.Error())
		return
	}

	// Normalize UI DeviceInputEvent (kind: tap|swipe|text|key) to hostd InputEvent (action: tap|swipe|text|keyevent).
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = strings.ToLower(strings.TrimSpace(req.Kind))
	}
	if action == "key" {
		action = "keyevent"
	}
	x, y := req.X, req.Y
	if action == "swipe" && x == 0 && y == 0 && (req.X1 != 0 || req.Y1 != 0) {
		x, y = req.X1, req.Y1
	}
	kc := req.KeyCode
	if action == "keyevent" && kc != "" && !strings.HasPrefix(kc, "KEYCODE_") && !isNumeric(kc) {
		kc = "KEYCODE_" + strings.ToUpper(kc)
	}

	payload := map[string]any{
		"action":      action,
		"x":           x,
		"y":           y,
		"x2":          req.X2,
		"y2":          req.Y2,
		"duration_ms": req.DurationMs,
		"text":        req.Text,
		"keycode":     kc,
	}
	targetURL := fmt.Sprintf("%s/v1/devices/%s/input", endpoint, url.PathEscape(deviceID))
	if err := svc.forwardJSON(r.Context(), http.MethodPost, targetURL, payload, nil); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) revlabDeviceProxy(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	var req struct {
		HostID string `json:"host_id"`
		Enable bool   `json:"enable"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := revlabValidateDeviceRef(req.HostID, deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint, err := svc.resolveHostEndpoint(r.Context(), req.HostID)
	if err != nil {
		writeErr(w, revlabHostErrStatus(err), err.Error())
		return
	}
	action := "clear"
	if req.Enable {
		action = "set"
	}
	targetURL := fmt.Sprintf("%s/v1/devices/%s/proxy", endpoint, url.PathEscape(deviceID))
	var hostdResp map[string]any
	if err := svc.forwardJSON(r.Context(), http.MethodPost, targetURL, map[string]any{
		"action": action,
		"host":   "127.0.0.1",
		"port":   8788,
	}, &hostdResp); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	effectiveAddr := "127.0.0.1:8788"
	if p, ok := hostdResp["proxy"].(string); ok && strings.TrimSpace(p) != "" && req.Enable {
		effectiveAddr = strings.TrimSpace(p)
	}
	key := revlabstream.DeviceKey(req.HostID, deviceID)
	if req.Enable {
		svc.setDeviceProxyState(key, true, effectiveAddr)
	} else {
		svc.setDeviceProxyState(key, false, "")
	}
	out := make(map[string]any, len(hostdResp)+2)
	for k, v := range hostdResp {
		out[k] = v
	}
	out["proxy_enabled"] = req.Enable
	out["proxy_addr"] = effectiveAddr
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revlabDeviceStream(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, http.StatusUnauthorized, "token is invalid or expired")
		return
	}
	svc := s.revlabSvc()
	deviceID := r.PathValue("id")
	hostID := strings.TrimSpace(r.URL.Query().Get("host_id"))
	if err := revlabValidateDeviceRef(hostID, deviceID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	key := revlabstream.DeviceKey(hostID, deviceID)

	endpoint, err := svc.resolveHostEndpoint(r.Context(), hostID)
	switch {
	case err == nil:
		svc.ensureHostStreamBridge(key, endpoint, deviceID)
	case hostID != "":
		writeErr(w, revlabHostErrStatus(err), err.Error())
		return
	default:
		// No hostd registered at all: still serve the hub so control status
		// (take over / hand back) works; frames start once a host appears.
	}

	svc.hub.ServeSSE(w, r, key, revlabstream.SSEOptions{
		PingInterval:    20 * time.Second,
		StillAuthorized: func() bool { return s.sessionOK(tok) },
	})
}

func (s *Server) revlabDownloadCACert(w http.ResponseWriter, _ *http.Request) {
	svc := s.revlabSvc()
	caPath := svc.caCertPath()
	data, err := os.ReadFile(caPath)
	if err != nil {
		writeErr(w, http.StatusNotFound, "recording proxy CA certificate not generated yet (enable traffic capture first)")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="artex-mitmproxy-ca-cert.pem"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// --- Paths & uploads ---

func (svc *revlabService) caCertPath() string {
	dir := svc.dataDir
	if dir == "" {
		dir = "./data"
	}
	return filepath.Join(dir, "traffic", "_ca", "mitmproxy-ca-cert.pem")
}

func (svc *revlabService) baseDataDir() string {
	if svc.dataDir != "" {
		return svc.dataDir
	}
	return filepath.Join(os.TempDir(), "artex-revlab-data")
}

// sampleBaseDir returns the directory a target's RelPath is relative to and
// the first path segment uploads use inside it:
//   - task-bound:  <data>/tasks/<id>  + "revlab"  -> revlab/<sha16>/<name>
//   - unbound:     <data>/revlab      + "uploads" -> uploads/<sha16>/<name>
func (svc *revlabService) sampleBaseDir(taskID int64) (baseDir, relDir string) {
	if taskID > 0 {
		return filepath.Join(svc.baseDataDir(), "tasks", strconv.FormatInt(taskID, 10)), "revlab"
	}
	return filepath.Join(svc.baseDataDir(), "revlab"), "uploads"
}

// sweepStaleUploads removes staging files a crashed upload left behind.
func (svc *revlabService) sweepStaleUploads() {
	dir := filepath.Join(svc.baseDataDir(), "revlab", ".staging")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-time.Hour)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && !e.IsDir() && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

type revlabStagedUpload struct {
	path         string
	originalName string
	sha256       string
	size         int64
}

func stageRevlabUpload(stagingDir string, part *multipart.Part) (*revlabStagedUpload, error) {
	tmp, err := os.CreateTemp(stagingDir, "upload-*.part")
	if err != nil {
		return nil, err
	}
	hasher := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(tmp, hasher), part)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmp.Name())
		return nil, err
	}
	return &revlabStagedUpload{
		path:         tmp.Name(),
		originalName: part.FileName(),
		sha256:       hex.EncodeToString(hasher.Sum(nil)),
		size:         size,
	}, nil
}

// commitRevlabUpload atomically publishes a staged file at dest. Rename is
// atomic on one filesystem; when tasks/ is a different mount (EXDEV) the file
// is first copied next to dest and then renamed, so dest is still never
// observable half-written.
func commitRevlabUpload(staged, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	if err := os.Chmod(staged, 0o640); err != nil {
		return err
	}
	if err := os.Rename(staged, dest); err == nil {
		return nil
	}
	src, err := os.Open(staged)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".upload-*.part")
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(tmp, src)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	_ = os.Remove(staged)
	return nil
}

func writeRevlabUploadErr(w http.ResponseWriter, what string, err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("upload exceeds the %d MiB limit", revlabMaxUploadBytes>>20))
		return
	}
	writeErr(w, http.StatusBadRequest, what+": "+err.Error())
}

// revlabSafeFilename maps a client-supplied filename to [A-Za-z0-9._-]. The
// browser sends a base name, but scripts can send "../../x", "C:\x", NUL
// bytes or names starting with '-' (read as flags by the CLI tools that later
// receive the path). Non-ASCII names ("微信 8.0.apk") are kept usable as
// "_8.0.apk" rather than rejected; the original goes into the target label.
func revlabSafeFilename(raw string) (string, error) {
	name := strings.ReplaceAll(raw, `\`, "/")
	name = path.Base(strings.TrimSpace(name))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_'
		if !ok {
			r = '_'
		}
		if r == '_' && lastUnderscore {
			continue
		}
		lastUnderscore = r == '_'
		b.WriteRune(r)
	}
	out := strings.TrimLeft(b.String(), ".-_")
	if len(out) > 128 {
		ext := filepath.Ext(out)
		if len(ext) > 16 {
			ext = ""
		}
		out = out[:128-len(ext)] + ext
	}
	if out == "" || strings.Trim(out, "._-") == "" {
		return "", fmt.Errorf("invalid sample filename %q: it must contain letters or digits", raw)
	}
	return out, nil
}

// revlabCleanText drops NUL bytes and invalid UTF-8 and cuts s to maxBytes on
// a rune boundary.
func revlabCleanText(s string, maxBytes int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// --- ID validation ---

func revlabValidateHostID(id string) error {
	if !revlabHostIDPattern.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid host_id %q: want 1-128 chars of [A-Za-z0-9._-] starting with a letter or digit", id)
	}
	return nil
}

func revlabValidateDeviceID(id string) error {
	if !revlabDeviceIDPattern.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid device id %q: want 1-128 chars of [A-Za-z0-9._:-] starting with a letter or digit", id)
	}
	return nil
}

func revlabValidateTargetID(id string) error {
	if !revlabTargetIDPattern.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid target id %q", id)
	}
	return nil
}

// revlabValidateDeviceRef validates a device ID and an optional host ID.
func revlabValidateDeviceRef(hostID, deviceID string) error {
	if hostID != "" {
		if err := revlabValidateHostID(hostID); err != nil {
			return err
		}
	}
	return revlabValidateDeviceID(deviceID)
}

// hostRecordFromNode validates a host report (heartbeat or probe response)
// and converts it to a store record. Strings are length-capped because they
// are stored and rendered verbatim.
func (svc *revlabService) hostRecordFromNode(node revlab.HostNode) (revlabstore.HostRecord, error) {
	if err := revlabValidateHostID(node.ID); err != nil {
		return revlabstore.HostRecord{}, err
	}
	if strings.TrimSpace(node.Endpoint) == "" {
		return revlabstore.HostRecord{}, errors.New("host endpoint is required (revlab-hostd base URL, e.g. http://127.0.0.1:9100)")
	}
	endpoint, err := svc.validateHostdEndpoint(node.Endpoint)
	if err != nil {
		return revlabstore.HostRecord{}, err
	}
	if len(node.Tools) > revlabMaxHostTools {
		return revlabstore.HostRecord{}, fmt.Errorf("host reports %d tools, max %d", len(node.Tools), revlabMaxHostTools)
	}
	tools := make([]string, 0, len(node.Tools))
	for _, t := range node.Tools {
		if !revlabToolIDPattern.MatchString(t) {
			return revlabstore.HostRecord{}, fmt.Errorf("invalid tool id %q", t)
		}
		tools = append(tools, t)
	}
	if len(node.Devices) > revlabMaxHostDevices {
		return revlabstore.HostRecord{}, fmt.Errorf("host reports %d devices, max %d", len(node.Devices), revlabMaxHostDevices)
	}
	devices := make([]revlab.DeviceSummary, 0, len(node.Devices))
	for _, d := range node.Devices {
		if err := revlabValidateDeviceID(d.ID); err != nil {
			return revlabstore.HostRecord{}, err
		}
		devices = append(devices, revlab.DeviceSummary{
			ID:       d.ID,
			Name:     revlabCleanText(d.Name, 256),
			Kind:     revlab.EmulatorKind(revlabCleanText(string(d.Kind), 64)),
			Platform: revlab.Platform(revlabCleanText(string(d.Platform), 64)),
			ABI:      revlabCleanText(d.ABI, 64),
			Online:   d.Online,
			ADBAddr:  revlabCleanText(d.ADBAddr, 256),
		})
	}
	now := time.Now().UTC()
	return revlabstore.HostRecord{
		ID:        node.ID,
		Name:      revlabCleanText(node.Name, 256),
		OS:        revlab.HostOS(revlabCleanText(string(node.OS), 32)),
		Arch:      revlab.HostArch(revlabCleanText(string(node.Arch), 32)),
		Endpoint:  endpoint,
		Online:    true,
		Tools:     tools,
		Devices:   devices,
		LastSeen:  now,
		UpdatedAt: now,
	}, nil
}

// --- hostd endpoint policy (SSRF) ---

// revlabAllowlist is the parsed ARTEX_REVLAB_HOST_ALLOWLIST.
type revlabAllowlist struct {
	hosts     map[string]bool // lower-case hostname or IP
	hostPorts map[string]bool // lower-case host:port
	suffixes  []string        // ".lan" style domain suffixes
	prefixes  []netip.Prefix
}

func parseRevlabAllowlist(raw string) revlabAllowlist {
	a := revlabAllowlist{hosts: map[string]bool{}, hostPorts: map[string]bool{}}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		switch {
		case entry == "":
		case strings.Contains(entry, "/"):
			if p, err := netip.ParsePrefix(entry); err == nil {
				a.prefixes = append(a.prefixes, p.Masked())
			} else {
				log.Printf("[revlab] %s: ignoring invalid CIDR %q: %v", revlabHostAllowlistEnv, entry, err)
			}
		case strings.HasPrefix(entry, "."):
			a.suffixes = append(a.suffixes, entry)
		default:
			if h, p, err := net.SplitHostPort(entry); err == nil {
				a.hostPorts[net.JoinHostPort(strings.Trim(h, "[]"), p)] = true
			} else {
				a.hosts[strings.Trim(entry, "[]")] = true
			}
		}
	}
	return a
}

func (a revlabAllowlist) empty() bool {
	return len(a.hosts) == 0 && len(a.hostPorts) == 0 && len(a.suffixes) == 0 && len(a.prefixes) == 0
}

func (a revlabAllowlist) matchesIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if a.hosts[addr.String()] {
		return true
	}
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (a revlabAllowlist) matchesHost(host, port string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if a.hosts[host] || a.hostPorts[net.JoinHostPort(host, port)] {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return a.matchesIP(addr)
	}
	for _, s := range a.suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// Cloud metadata endpoints. Refused even when allowlisted: they hand out
// instance credentials.
var revlabMetadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), // AWS/GCP/Azure/OpenStack IMDS
	netip.MustParseAddr("169.254.170.2"),   // AWS ECS task metadata
	netip.MustParseAddr("169.254.170.23"),  // AWS EKS pod identity
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
	netip.MustParseAddr("168.63.129.16"),   // Azure WireServer
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS IPv6
	netip.MustParseAddr("fd00:ec2::23"),    // AWS EKS pod identity IPv6
}

var (
	revlabNAT64Prefix      = netip.MustParsePrefix("64:ff9b::/96")
	revlabNAT64LocalPrefix = netip.MustParsePrefix("64:ff9b:1::/48")
)

// revlabAddrAlwaysBlocked: never a hostd. Loopback and RFC1918 stay allowed:
// hostd normally runs on the same machine or the operator's LAN.
func revlabAddrAlwaysBlocked(addr netip.Addr) bool {
	addr = addr.Unmap()
	if revlabNAT64Prefix.Contains(addr) {
		b := addr.As16()
		return revlabAddrAlwaysBlocked(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	for _, m := range revlabMetadataAddrs {
		if addr == m {
			return true
		}
	}
	return !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// revlabAddrBlockedByDefault: link-local space (where metadata services
// live) unless the operator allowlists it explicitly.
func revlabAddrBlockedByDefault(addr netip.Addr) bool {
	addr = addr.Unmap()
	if revlabNAT64Prefix.Contains(addr) {
		b := addr.As16()
		return revlabAddrBlockedByDefault(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	return addr.IsLinkLocalUnicast() || revlabNAT64LocalPrefix.Contains(addr)
}

func (svc *revlabService) addrAllowed(addr netip.Addr) error {
	addr = addr.WithZone("").Unmap()
	if revlabAddrAlwaysBlocked(addr) {
		return fmt.Errorf("%w: %s is a cloud-metadata, unspecified or multicast address", errRevlabEndpointRejected, addr)
	}
	if revlabAddrBlockedByDefault(addr) && !svc.allowlist.matchesIP(addr) {
		return fmt.Errorf("%w: %s is link-local; list it in %s if a hostd really lives there", errRevlabEndpointRejected, addr, revlabHostAllowlistEnv)
	}
	return nil
}

// dialControl runs on the address actually dialled, so it also covers DNS
// names that resolve (or are rebound) to a blocked address.
func (svc *revlabService) dialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: cannot parse dialled address %q", errRevlabEndpointRejected, host)
	}
	return svc.addrAllowed(addr)
}

func (svc *revlabService) initHTTPClients() {
	newTransport := func(responseHeaderTimeout time.Duration) *http.Transport {
		t, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			t = t.Clone()
		} else {
			t = &http.Transport{}
		}
		// With a proxy the dial guard would see the proxy's address, not
		// hostd's, so hostd traffic never goes through one.
		t.Proxy = nil
		t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: svc.dialControl}).DialContext
		t.ResponseHeaderTimeout = responseHeaderTimeout
		return t
	}
	// hostd never redirects; following one would let a hostd bounce the
	// server (and its token) somewhere else.
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	svc.httpClient = &http.Client{Timeout: 20 * time.Second, Transport: newTransport(15 * time.Second), CheckRedirect: noRedirect}
	// adb install of a large APK legitimately takes minutes before headers.
	svc.streamClient = &http.Client{Transport: newTransport(0), CheckRedirect: noRedirect}
}

// checkHostdOrigin applies the scheme/credential/address/allowlist policy to
// the origin part of u.
func (svc *revlabService) checkHostdOrigin(u *url.URL) error {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: scheme %q not allowed (want http or https)", errRevlabEndpointRejected, u.Scheme)
	}
	if u.Opaque != "" {
		return fmt.Errorf("%w: opaque URL %q", errRevlabEndpointRejected, u.String())
	}
	if u.User != nil {
		return fmt.Errorf("%w: endpoint must not embed credentials (user:pass@); hostd auth uses ARTEX_REVLAB_HOSTD_TOKEN", errRevlabEndpointRejected)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: endpoint %q has no host", errRevlabEndpointRejected, u.Redacted())
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: invalid port %q", errRevlabEndpointRejected, port)
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := svc.addrAllowed(addr); err != nil {
			return err
		}
	}
	if !svc.allowlist.empty() && !svc.isConfiguredOrigin(u) && !svc.allowlist.matchesHost(host, revlabEffectivePort(u)) {
		return fmt.Errorf("%w: %s is not listed in %s", errRevlabEndpointRejected, u.Host, revlabHostAllowlistEnv)
	}
	return nil
}

// validateHostdEndpoint checks a hostd base URL and returns it canonicalized
// (lower-case scheme, no trailing slash). A path prefix is kept for hostd
// behind a reverse proxy; queries, fragments and ".." are refused.
func (svc *revlabService) validateHostdEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: empty endpoint", errRevlabEndpointRejected)
	}
	if len(raw) > 2048 {
		return "", fmt.Errorf("%w: endpoint longer than 2048 bytes", errRevlabEndpointRejected)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errRevlabEndpointRejected, err)
	}
	if err := svc.checkHostdOrigin(u); err != nil {
		return "", err
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: endpoint must not contain a query or fragment", errRevlabEndpointRejected)
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, `\`) {
		return "", fmt.Errorf("%w: endpoint path %q contains '..' or '\\'", errRevlabEndpointRejected, u.Path)
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

func revlabEffectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func revlabSameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		revlabEffectivePort(a) == revlabEffectivePort(b)
}

func (svc *revlabService) isConfiguredOrigin(u *url.URL) bool {
	if svc.hostdURL == "" {
		return false
	}
	cfg, err := url.Parse(svc.hostdURL)
	return err == nil && revlabSameOrigin(cfg, u)
}

// hostdAuthorization returns the Authorization header for a request to u.
//
// ARTEX_REVLAB_HOSTD_TOKEN is one shared secret, while endpoints come from
// heartbeats any logged-in user can send. Without this check, re-pointing a
// registered host at an attacker URL made the server deliver the token there
// on the next device action. The token only goes to the configured hostd
// origin, loopback, or allowlisted hosts; anything else fails loudly instead
// of silently sending an unauthenticated request.
func (svc *revlabService) hostdAuthorization(u *url.URL) (string, error) {
	if svc.hostdToken == "" {
		return "", nil
	}
	host := strings.ToLower(u.Hostname())
	trusted := svc.isConfiguredOrigin(u) ||
		(!svc.allowlist.empty() && svc.allowlist.matchesHost(host, revlabEffectivePort(u))) ||
		host == "localhost"
	if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().IsLoopback() {
		trusted = true
	}
	if !trusted {
		return "", fmt.Errorf("%w: refusing to send ARTEX_REVLAB_HOSTD_TOKEN to %s://%s; it is not ARTEX_REVLAB_HOSTD_URL, loopback, or listed in %s",
			errRevlabEndpointRejected, u.Scheme, u.Host, revlabHostAllowlistEnv)
	}
	return "Bearer " + svc.hostdToken, nil
}

// newHostdRequest builds a request to endpoint+pathAndQuery with the hostd
// token attached only when the endpoint is trusted (see hostdAuthorization).
// pathAndQuery must start with '/' and is not validated further: callers build
// it from fixed strings and url.PathEscape'd IDs.
func (svc *revlabService) newHostdRequest(ctx context.Context, method, endpoint, pathAndQuery string, body io.Reader) (*http.Request, error) {
	base, err := svc.validateHostdEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(pathAndQuery, "/") {
		return nil, fmt.Errorf("hostd request path %q must start with '/'", pathAndQuery)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+pathAndQuery, body)
	if err != nil {
		return nil, err
	}
	auth, err := svc.hostdAuthorization(req.URL)
	if err != nil {
		return nil, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	return req, nil
}

// revlabHostErrStatus maps resolveHostEndpoint errors to HTTP statuses.
func revlabHostErrStatus(err error) int {
	switch {
	case errors.Is(err, errRevlabHostUnknown):
		return http.StatusNotFound
	case errors.Is(err, errRevlabEndpointRejected):
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

// resolveHostEndpoint returns the validated hostd base URL for hostID.
//
// A non-empty hostID must be registered: earlier code silently fell back to
// ARTEX_REVLAB_HOSTD_URL or to any online host, so input meant for a device on
// host A could be injected into a same-named device on host B. Only an empty
// hostID (single-host setups) falls back to the configured or first online
// hostd. Errors wrap errRevlabHostUnknown (404) or errRevlabEndpointRejected.
func (svc *revlabService) resolveHostEndpoint(ctx context.Context, hostID string) (string, error) {
	if hostID != "" {
		if err := revlabValidateHostID(hostID); err != nil {
			return "", fmt.Errorf("%w: %v", errRevlabHostUnknown, err)
		}
		rec, ok, err := svc.store.GetHost(ctx, hostID)
		if err != nil {
			return "", fmt.Errorf("look up host %q: %w", hostID, err)
		}
		if !ok {
			return "", fmt.Errorf("%w: host %q is not registered (heartbeat or probe it first)", errRevlabHostUnknown, hostID)
		}
		if rec.Endpoint == "" {
			return "", fmt.Errorf("%w: host %q has no endpoint", errRevlabHostUnknown, hostID)
		}
		// Re-validated at use: rows written before this policy existed, or
		// under a looser allowlist, must not bypass it.
		return svc.validateHostdEndpoint(rec.Endpoint)
	}
	if svc.hostdURL != "" {
		return svc.hostdURL, nil
	}
	hosts, err := svc.store.ListHosts(ctx)
	if err != nil {
		return "", fmt.Errorf("list hosts: %w", err)
	}
	for _, h := range hosts {
		if !h.Online || h.Endpoint == "" {
			continue
		}
		if endpoint, err := svc.validateHostdEndpoint(h.Endpoint); err == nil {
			return endpoint, nil
		}
	}
	return "", fmt.Errorf("%w: no online revlab-hostd node available", errRevlabHostUnknown)
}

func (svc *revlabService) probeRemoteHost(ctx context.Context, endpoint string) (revlabstore.HostRecord, error) {
	var probeResp struct {
		Host    revlab.HostNode        `json:"host"`
		Devices []revlab.DeviceSummary `json:"devices"`
	}
	req, err := svc.newHostdRequest(ctx, http.MethodGet, endpoint, "/v1/probe", nil)
	if err != nil {
		return revlabstore.HostRecord{}, err
	}
	resp, err := svc.httpClient.Do(req)
	if err != nil {
		return revlabstore.HostRecord{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return revlabstore.HostRecord{}, fmt.Errorf("hostd returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&probeResp); err != nil {
		return revlabstore.HostRecord{}, fmt.Errorf("decode hostd probe: %w", err)
	}
	node := probeResp.Host
	if len(node.Devices) == 0 {
		node.Devices = probeResp.Devices
	}
	// Record the endpoint we actually reached, not the one hostd advertises
	// (often its own listen address, e.g. 127.0.0.1 inside another machine).
	node.Endpoint = req.URL.Scheme + "://" + req.URL.Host + strings.TrimSuffix(req.URL.EscapedPath(), "/v1/probe")
	rec, err := svc.hostRecordFromNode(node)
	if err != nil {
		return revlabstore.HostRecord{}, fmt.Errorf("hostd at %s reported an invalid host: %w", endpoint, err)
	}
	if err := svc.store.UpsertHost(ctx, rec); err != nil {
		return revlabstore.HostRecord{}, err
	}
	return rec, nil
}

// forwardJSON sends payload to a full hostd URL built by the caller from a
// resolveHostEndpoint result. The origin is re-checked here so a caller
// cannot accidentally send the token to an unvalidated URL.
func (svc *revlabService) forwardJSON(ctx context.Context, method, targetURL string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if err := svc.checkHostdOrigin(req.URL); err != nil {
		return err
	}
	auth, err := svc.hostdAuthorization(req.URL)
	if err != nil {
		return err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := svc.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("hostd %s returned %d: %s", method, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
	}
	return nil
}

// --- hostd -> hub stream bridge ---

// ensureHostStreamBridge runs at most one upstream reader per device key,
// pulling hostd's SSE screen stream into the hub.
//
// Lifecycle: the bridge lives only while someone watches. Every hostd stream
// holds one of hostd's few screencap slots, and the old bridge ran forever
// after the last viewer left (and never came back after an upstream error
// while viewers were still attached). Now it exits after two consecutive
// idle checks without subscribers, reconnects with backoff while viewers
// remain, and treats an upstream silent for bridgeStallTimeout as dead.
func (svc *revlabService) ensureHostStreamBridge(key, endpoint, deviceID string) {
	svc.bridgeMu.Lock()
	defer svc.bridgeMu.Unlock()
	if svc.closed {
		return
	}
	// An entry whose ctx is done belongs to a bridge that is shutting down
	// (idle reclaim raced with this new viewer); replace it rather than
	// leaving the viewer without frames.
	if b, ok := svc.bridges[key]; ok && b.ctx.Err() == nil {
		return
	}
	ctx, cancel := context.WithCancel(svc.ctx)
	b := &revlabBridge{ctx: ctx, cancel: cancel}
	svc.bridges[key] = b
	go svc.runHostStreamBridge(b, key, endpoint, deviceID)
}

// bridgeCount reports live bridges (tests, diagnostics).
func (svc *revlabService) bridgeCount() int {
	svc.bridgeMu.Lock()
	defer svc.bridgeMu.Unlock()
	return len(svc.bridges)
}

func (svc *revlabService) runHostStreamBridge(b *revlabBridge, key, endpoint, deviceID string) {
	defer func() {
		b.cancel()
		svc.bridgeMu.Lock()
		owner := svc.bridges[key] == b
		if owner {
			delete(svc.bridges, key)
		}
		svc.bridgeMu.Unlock()
		if owner {
			// No upstream any more: drop the stale picture.
			_, _ = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) { st.Running = false })
		}
	}()
	go svc.reclaimIdleBridge(b, key)

	backoff := svc.bridgeRetryBackoff
	for {
		err := svc.pumpHostStream(b.ctx, key, endpoint, deviceID)
		if b.ctx.Err() != nil {
			return
		}
		msg := "hostd stream ended"
		if err != nil {
			msg = "hostd stream: " + err.Error()
		}
		_, _ = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) { st.Error = msg })
		select {
		case <-b.ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, revlabMaxBridgeRetryBackoff)
	}
}

func (svc *revlabService) reclaimIdleBridge(b *revlabBridge, key string) {
	ticker := time.NewTicker(svc.bridgeIdleCheck)
	defer ticker.Stop()
	idleChecks := 0
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			// Two checks, not one: the bridge starts just before the SSE
			// handler subscribes, so a single early check could see zero.
			if svc.hub.Subscribers(key) > 0 {
				idleChecks = 0
				continue
			}
			idleChecks++
			if idleChecks >= 2 {
				b.cancel()
				return
			}
		}
	}
}

// pumpHostStream copies one upstream SSE connection into the hub until it
// ends, stalls, or ctx is cancelled.
func (svc *revlabService) pumpHostStream(ctx context.Context, key, endpoint, deviceID string) error {
	reqCtx, cancelReq := context.WithCancel(ctx)
	defer cancelReq()
	// Armed before Do so a hostd that accepts the connection but never sends
	// headers is also dropped.
	var stalled atomic.Bool
	stall := time.AfterFunc(svc.bridgeStallTimeout, func() {
		stalled.Store(true)
		cancelReq()
	})
	defer stall.Stop()
	stallErr := func(err error) error {
		if stalled.Load() && ctx.Err() == nil {
			return fmt.Errorf("no data from hostd for %s", svc.bridgeStallTimeout)
		}
		return err
	}

	req, err := svc.newHostdRequest(reqCtx, http.MethodGet, endpoint, "/v1/devices/"+url.PathEscape(deviceID)+"/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := svc.streamClient.Do(req)
	if err != nil {
		return stallErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	hadError := false
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)
	for scanner.Scan() {
		stall.Reset(svc.bridgeStallTimeout)
		line := scanner.Bytes()
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue // ": ping" comments, blank separators
		}
		var ev struct {
			Type    string `json:"type"`
			Data    string `json:"data"`
			Mime    string `json:"mime"`
			Width   int    `json:"width"`
			Height  int    `json:"height"`
			TS      int64  `json:"ts"`
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(line[len("data:"):]), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "frame":
			if err := svc.hub.PublishFrame(key, revlabstream.FrameEvent{
				Data:   ev.Data,
				Mime:   ev.Mime,
				Width:  ev.Width,
				Height: ev.Height,
				TS:     ev.TS,
			}); errors.Is(err, revlabstream.ErrClosed) {
				return err
			}
			if hadError {
				hadError = false
				_, _ = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) { st.Error = "" })
			}
		case "error":
			// e.g. screencap failed / concurrency limit: surface it in the
			// status bar instead of dropping it; the next frame clears it.
			msg := ev.Message
			if msg == "" {
				msg = ev.Error
			}
			hadError = true
			_, _ = svc.hub.UpdateState(key, func(st *revlabstream.ControlState) { st.Error = revlabCleanText(msg, 512) })
		}
	}
	return stallErr(scanner.Err())
}

// --- JSON shapes (web/src/components/revlab/types.ts) ---

func revlabHostJSON(h revlabstore.HostRecord) map[string]any {
	devices := h.Devices
	if devices == nil {
		devices = []revlab.DeviceSummary{}
	}
	tools := h.Tools
	if tools == nil {
		tools = []string{}
	}
	return map[string]any{
		"id":        h.ID,
		"name":      h.Name,
		"os":        h.OS,
		"arch":      h.Arch,
		"endpoint":  h.Endpoint,
		"online":    h.Online,
		"last_seen": h.LastSeen,
		"tools":     tools,
		"devices":   devices,
	}
}

func revlabTargetJSON(t revlabstore.TargetRecord) map[string]any {
	out := map[string]any{
		"id":         t.ID,
		"kind":       t.Kind,
		"platform":   t.Platform,
		"sha256":     t.SHA256,
		"label":      t.Label,
		"is_packed":  t.IsPacked,
		"created_at": t.CreatedAt,
	}
	if t.RelPath != "" {
		out["rel_path"] = t.RelPath
	}
	if t.TaskID > 0 {
		out["task_id"] = strconv.FormatInt(t.TaskID, 10)
	}
	if t.AssetID > 0 {
		out["asset_id"] = strconv.FormatInt(t.AssetID, 10)
	}
	for _, k := range []string{"filename", "size_bytes", "phase", "notes", "updated_at"} {
		if v, ok := t.Meta[k]; ok {
			if s, isStr := v.(string); isStr && s == "" {
				continue
			}
			out[k] = v
		}
	}
	return out
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// Project-centric workbench: one RevLab target (one sample hash) is one
// project. Re-importing the same bytes converges on the existing project,
// tasks are launched from it with the sample already in their workspace, and
// the project card aggregates graph statistics and linked tasks.
// ---------------------------------------------------------------------------

const (
	revlabMaxPatchBodyBytes  = 16 << 10
	revlabMaxLaunchBodyBytes = 64 << 10
	revlabMaxTaskNameBytes   = 256
	revlabMaxTaskDescBytes   = 16 << 10
	revlabMaxTaskGoalBytes   = 4 << 10
)

// revlabSampleLocks serializes imports, edits and deletion per sample hash in
// this process. Without it, two concurrent uploads of the same APK both miss
// FindTargetBySHA256 and create two projects (the 5x com.xt.launcher bug).
var revlabSampleLocks sync.Map // lower-case sha256 -> *sync.Mutex

func revlabLockSample(sha string) func() {
	v, _ := revlabSampleLocks.LoadOrStore(strings.ToLower(strings.TrimSpace(sha)), &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func revlabProjectMetaEntityID(targetID string) string { return "pm:" + targetID }

func revlabProjectTaskEntityID(targetID, taskID string) string {
	return "pt:" + targetID + ":" + taskID
}

// revlabSampleImport is one upload/pull of a sample whose hash already
// matches an existing project.
type revlabSampleImport struct {
	stagedPath string // verified bytes; "" when the caller skipped the download
	filename   string // sanitized filename
	label      string
	notes      string
	taskID     int64
	meta       map[string]any // merged into TargetRecord.Meta (empty strings ignored)
}

// revlabAdoptDuplicate folds a re-import into the existing project instead of
// creating a new target. The stored sample is kept; the staged copy is only
// used to heal a record whose file vanished from disk. consumed reports
// whether stagedPath was moved into place (the caller must not delete it).
func (s *Server) revlabAdoptDuplicate(ctx context.Context, existing revlabstore.TargetRecord, in revlabSampleImport) (rec revlabstore.TargetRecord, consumed bool, err error) {
	svc := s.revlabSvc()
	rec = existing
	if _, pathErr := svc.revlabTargetSamplePath(existing); pathErr != nil {
		if in.stagedPath == "" {
			return rec, false, fmt.Errorf("sample file of project %s is unavailable (%v) and no fresh copy was fetched", existing.ID, pathErr)
		}
		if !filepath.IsLocal(filepath.FromSlash(strings.TrimSpace(rec.RelPath))) {
			_, relDir := svc.sampleBaseDir(rec.TaskID)
			rec.RelPath = path.Join(relDir, revlabSHA16(rec.SHA256), in.filename)
		}
		base, _ := svc.sampleBaseDir(rec.TaskID)
		if err := commitRevlabUpload(in.stagedPath, filepath.Join(base, filepath.FromSlash(rec.RelPath))); err != nil {
			return rec, false, fmt.Errorf("restore missing sample of project %s: %w", existing.ID, err)
		}
		consumed = true
	}
	if strings.TrimSpace(rec.Label) == "" {
		rec.Label = in.label
	}
	meta := make(map[string]any, len(rec.Meta)+len(in.meta)+2)
	for k, v := range rec.Meta {
		meta[k] = v
	}
	for k, v := range in.meta {
		if str, isStr := v.(string); isStr && str == "" {
			continue
		}
		meta[k] = v
	}
	if in.notes != "" {
		meta["notes"] = in.notes
	}
	if _, ok := meta["filename"]; !ok && in.filename != "" {
		meta["filename"] = in.filename
	}
	meta["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	rec.Meta = meta
	if err := svc.store.UpsertTarget(ctx, rec); err != nil {
		return rec, consumed, err
	}
	// A re-upload bound to another task keeps the project where it is, but
	// that task still gets the bytes in its own workspace, as a first upload
	// with task_id always did.
	if in.taskID > 0 && in.taskID != rec.TaskID {
		if _, err := svc.revlabMaterializeSample(rec, in.taskID); err != nil {
			return rec, consumed, fmt.Errorf("copy sample into task %d workspace: %w", in.taskID, err)
		}
		if err := s.revlabLinkTask(ctx, rec.ID, in.taskID, "import"); err != nil {
			return rec, consumed, err
		}
	}
	return rec, consumed, nil
}

func revlabSHA16(sha string) string {
	if len(sha) >= 16 {
		return sha[:16]
	}
	return "unknown"
}

// revlabLinkTask records that taskID works on this project.
func (s *Server) revlabLinkTask(ctx context.Context, targetID string, taskID int64, via string) error {
	return s.revlabLinkAnalysisTask(ctx, targetID, taskID, via, revlabAnalysisScope{})
}

func (s *Server) revlabLinkAnalysisTask(ctx context.Context, targetID string, taskID int64, via string, scope revlabAnalysisScope) error {
	svc := s.revlabSvc()
	svc.analysisRuns.bindingMu.Lock()
	defer svc.analysisRuns.bindingMu.Unlock()
	id := strconv.FormatInt(taskID, 10)
	links, err := svc.store.ListEntities(ctx, targetID, revlabstore.ProjectTaskEntityKind)
	if err != nil {
		return err
	}
	for _, link := range links {
		if link.ID != revlabProjectTaskEntityID(targetID, id) {
			continue
		}
		// Import is an attachment, never a change of ownership.
		if scope.Mode == "" || (link.Name == id && link.Attrs["via"] == via && link.Attrs["project_id"] == scope.ProjectID && link.Attrs["analysis_mode"] == scope.Mode && link.Attrs["research_line_id"] == scope.LineID) {
			return nil
		}
		return revlabErrf(http.StatusConflict, "task already bound to a different analysis")
	}
	attrs := map[string]any{"task_id": id, "via": via, "linked_at": time.Now().UTC().Format(time.RFC3339)}
	if scope.Mode != "" {
		attrs["project_id"], attrs["analysis_mode"], attrs["research_line_id"] = scope.ProjectID, scope.Mode, scope.LineID
	}
	return s.revlabSvc().store.UpsertEntities(ctx, []revlabstore.EntityRecord{{
		ID:       revlabProjectTaskEntityID(targetID, id),
		TargetID: targetID,
		Kind:     revlabstore.ProjectTaskEntityKind,
		Name:     id,
		Attrs:    attrs,
	}})
}

// revlabProjectMeta returns the project_meta attrs (device/host/package
// binding), or nil when the project has none yet.
func (s *Server) revlabProjectMeta(ctx context.Context, targetID string) (map[string]any, error) {
	ents, err := s.revlabSvc().store.ListEntities(ctx, targetID, revlabstore.ProjectMetaEntityKind)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.Name == revlabstore.ProjectMetaName {
			return e.Attrs, nil
		}
	}
	return nil, nil
}

// revlabReadResearchGoal resolves the target's research goal strictly scoped by
// projectID: non-empty projectID reads meta["research_goals_by_project"][projectID]
// (never leaking the unscoped goal or another project's goal), while empty
// projectID reads the legacy unscoped meta["research_goal"].
func revlabReadResearchGoal(meta, targetMeta map[string]any, projectID string) string {
	projectID = strings.TrimSpace(projectID)
	if projectID != "" {
		if byProj, ok := meta["research_goals_by_project"].(map[string]any); ok {
			if g, ok := byProj[projectID].(string); ok {
				return g
			}
		}
		if byProj, ok := targetMeta["research_goals_by_project"].(map[string]any); ok {
			if g, ok := byProj[projectID].(string); ok {
				return g
			}
		}
		return ""
	}
	if g, ok := meta["research_goal"].(string); ok && g != "" {
		return g
	}
	if g, ok := targetMeta["research_goal"].(string); ok && g != "" {
		return g
	}
	return ""
}

// revlabUpdateResearchGoalMeta persists a target's research goal scoped by
// projectID (using deep-cloned research_goals_by_project when projectID != ""
// and legacy research_goal when projectID == "").
func (s *Server) revlabUpdateResearchGoalMeta(ctx context.Context, targetID, projectID, goal string) (map[string]any, error) {
	projectID = strings.TrimSpace(projectID)
	unlock := revlabLockGraph("project-meta:" + targetID)
	defer unlock()
	cur, err := s.revlabProjectMeta(ctx, targetID)
	if err != nil {
		return nil, err
	}
	attrs := callgraph.DeepCopyMap(cur)
	if attrs == nil {
		attrs = make(map[string]any, 2)
	}
	changed := cur == nil
	if projectID == "" {
		if goal == "" {
			if _, ok := attrs["research_goal"]; ok {
				delete(attrs, "research_goal")
				changed = true
			}
		} else if prev, _ := attrs["research_goal"].(string); prev != goal {
			attrs["research_goal"] = goal
			changed = true
		}
	} else {
		var byProj map[string]any
		if raw, ok := attrs["research_goals_by_project"].(map[string]any); ok && raw != nil {
			byProj = callgraph.DeepCopyMap(raw)
		} else {
			byProj = make(map[string]any, 1)
		}
		if goal == "" {
			if _, ok := byProj[projectID]; ok {
				delete(byProj, projectID)
				changed = true
			}
		} else if prev, _ := byProj[projectID].(string); prev != goal {
			byProj[projectID] = goal
			changed = true
		}
		if len(byProj) == 0 {
			delete(attrs, "research_goals_by_project")
		} else {
			attrs["research_goals_by_project"] = byProj
		}
	}
	if !changed {
		return attrs, nil
	}
	attrs["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	err = s.revlabSvc().store.UpsertEntities(ctx, []revlabstore.EntityRecord{{
		ID:       revlabProjectMetaEntityID(targetID),
		TargetID: targetID,
		Kind:     revlabstore.ProjectMetaEntityKind,
		Name:     revlabstore.ProjectMetaName,
		Attrs:    attrs,
	}})
	return attrs, err
}

// revlabUpdateProjectMeta merges set into project_meta: a non-empty value
// overwrites, an empty value clears the key. Keys are device_id, host_id,
// package_name.
func (s *Server) revlabUpdateProjectMeta(ctx context.Context, targetID string, set map[string]string) (map[string]any, error) {
	unlock := revlabLockGraph("project-meta:" + targetID)
	defer unlock()
	cur, err := s.revlabProjectMeta(ctx, targetID)
	if err != nil {
		return nil, err
	}
	attrs := callgraph.DeepCopyMap(cur)
	if attrs == nil {
		attrs = make(map[string]any, len(set)+1)
	}
	changed := cur == nil
	for k, v := range set {
		if v == "" {
			if _, ok := attrs[k]; ok {
				delete(attrs, k)
				changed = true
			}
			continue
		}
		if prev, _ := attrs[k].(string); prev != v {
			attrs[k] = v
			changed = true
		}
	}
	if !changed {
		return attrs, nil
	}
	attrs["runtime_binding_generation"] = randomHex(16)
	attrs["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	err = s.revlabSvc().store.UpsertEntities(ctx, []revlabstore.EntityRecord{{
		ID:       revlabProjectMetaEntityID(targetID),
		TargetID: targetID,
		Kind:     revlabstore.ProjectMetaEntityKind,
		Name:     revlabstore.ProjectMetaName,
		Attrs:    attrs,
	}})
	return attrs, err
}

// revlabValidateProjectBinding checks optional device/host/package values;
// "" is valid (it means "clear" in PATCH and "unset" elsewhere).
func revlabValidateProjectBinding(deviceID, hostID, pkg string) error {
	if deviceID != "" {
		if err := revlabValidateDeviceID(deviceID); err != nil {
			return err
		}
	}
	if hostID != "" {
		if err := revlabValidateHostID(hostID); err != nil {
			return err
		}
	}
	if pkg != "" {
		if err := revlabValidatePackage(pkg); err != nil {
			return err
		}
	}
	return nil
}

// --- Sample files in task workspaces ---

// revlabWorkspaceFilename is the name a launched task sees the sample under.
func revlabWorkspaceFilename(t revlabstore.TargetRecord) (string, error) {
	name, _ := t.Meta["filename"].(string)
	if name == "" {
		name = path.Base(t.RelPath)
	}
	return revlabSafeFilename(name)
}

// revlabMaterializeSample copies the project's sample to
// <data>/tasks/<taskID>/revlab/<filename>, which the sandbox mounts at
// /workspace/revlab/<filename>. Uploads live under data/revlab/uploads/, a
// path no task can see; that is why Task #2's worker found an empty
// workspace. Returns the workspace-relative path.
func (svc *revlabService) revlabMaterializeSample(t revlabstore.TargetRecord, taskID int64) (string, error) {
	if taskID <= 0 {
		return "", fmt.Errorf("invalid task id %d", taskID)
	}
	src, err := svc.revlabTargetSamplePath(t)
	if err != nil {
		return "", err
	}
	name, err := revlabWorkspaceFilename(t)
	if err != nil {
		return "", err
	}
	rel := path.Join("revlab", name)
	dest := filepath.Join(svc.baseDataDir(), "tasks", strconv.FormatInt(taskID, 10), filepath.FromSlash(rel))
	if srcAbs, err := filepath.Abs(src); err == nil {
		if destAbs, err := filepath.Abs(dest); err == nil && srcAbs == destAbs {
			return rel, os.Chmod(dest, 0o644)
		}
	}
	if err := revlabCopySample(src, dest); err != nil {
		return "", err
	}
	return rel, nil
}

// revlabCopySample publishes a private copy of src at dest, mode 0644 so the
// sandbox user (uid 10001) can read it. It deliberately copies instead of
// hard-linking: agents patch and repack APKs in place, and a hard link would
// let one task's patch silently rewrite the project's canonical sample and
// every other task's copy. dest is written via temp file + rename, so a task
// never sees a torn APK.
func revlabCopySample(src, dest string) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o775); err != nil {
		return err
	}
	// MkdirAll is subject to umask; the sandbox user must be able to traverse.
	if err := os.Chmod(dir, 0o775); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, ".sample-*.part")
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(tmp, in)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

// revlabUnboundUploadPath returns the absolute sample path when it lies under
// <data>/revlab/uploads/ (the only place DELETE may remove files from), else "".
func (svc *revlabService) revlabUnboundUploadPath(t revlabstore.TargetRecord) string {
	if t.TaskID != 0 {
		return ""
	}
	abs, err := svc.revlabTargetSamplePath(t)
	if err != nil {
		return ""
	}
	uploads, err := filepath.Abs(filepath.Join(svc.baseDataDir(), "revlab", "uploads"))
	if err != nil || !revlabPathWithin(uploads, abs) {
		return ""
	}
	if info, err := os.Lstat(abs); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return abs
}

// --- ARTEX task bridge ---

type revlabTaskSpec struct {
	Name        string
	Description string
	Goal        string
}

// revlabTaskBackend is the slice of the ARTEX task manager the project routes
// need. Production uses the same internals as POST /api/tasks; tests swap in
// fakes because the real path needs Postgres and a running engine.
type revlabTaskBackend struct {
	create func(ctx context.Context, spec revlabTaskSpec) (taskID string, err error)
	start  func(taskID, seedText string)
	dto    func(taskID string) (TaskDTO, bool)
	// list returns every live task with metrics; ok=false means there is no
	// task manager at all (linked ids are then reported without status).
	list func() (tasks []TaskDTO, ok bool)
}

func (s *Server) revlabTasks() revlabTaskBackend {
	b := s.revlabSvc().tasks
	if b.create == nil {
		b.create = s.revlabCreateTask
	}
	if b.start == nil {
		b.start = s.revlabStartTask
	}
	if b.dto == nil {
		b.dto = s.revlabTaskDTO
	}
	if b.list == nil {
		b.list = s.revlabListTaskDTOs
	}
	return b
}

// revlabCreateTask mirrors createTask's validation and creation steps
// (goal gate, sandbox readiness, Manager.CreateTaskWithOptions) but does not
// start the task: launch-task must copy the sample into the workspace first,
// otherwise the planner's first LS races the copy.
func (s *Server) revlabCreateTask(ctx context.Context, spec revlabTaskSpec) (string, error) {
	if s.m == nil || s.m.pg == nil {
		return "", revlabErrf(http.StatusServiceUnavailable, "task manager unavailable: ARTEX is running without its database, so tasks cannot be created")
	}
	if err := goalGateCheck(spec.Goal); err != nil {
		return "", revlabErrf(http.StatusBadRequest, "%s", err.Error())
	}
	if err := s.checkSandboxReady(ctx); err != nil {
		return "", revlabErrf(http.StatusServiceUnavailable, "%s", err.Error())
	}
	t, err := s.m.CreateTaskWithOptions(spec.Description, spec.Goal, db.TaskCreateOptions{Name: spec.Name})
	if err != nil {
		return "", fmt.Errorf("create task: %w", err)
	}
	log.Printf("[revlab] created task #%s from project launch name=%q", t.ID, spec.Name)
	return t.ID, nil
}

// revlabStartTask runs the same post-create flow as POST /api/tasks.
func (s *Server) revlabStartTask(taskID, seedText string) {
	if s.m == nil {
		return
	}
	if t, ok := s.m.Task(taskID); ok {
		s.launchTask(t, seedText, false)
	}
}

func (s *Server) revlabTaskStatus(t *Task) string {
	if s.engine == nil {
		return t.lifecycleSnapshot().Status
	}
	return s.resolvedTaskStatus(t)
}

func (s *Server) revlabTaskDTO(taskID string) (TaskDTO, bool) {
	if s.m == nil {
		return TaskDTO{}, false
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		return TaskDTO{}, false
	}
	return taskDTO(t, s.revlabTaskStatus(t)), true
}

// revlabListTaskDTOs returns all tasks with list metrics, using the same
// single aggregate query as GET /api/tasks.
func (s *Server) revlabListTaskDTOs() ([]TaskDTO, bool) {
	if s.m == nil {
		return nil, false
	}
	var metrics map[int64]db.TaskListMetrics
	if pg := s.m.PG(); pg != nil {
		var err error
		if metrics, err = pg.TaskListMetricsAll(); err != nil {
			log.Printf("[revlab] task list metrics query failed — metrics zeroed: %v", err)
		}
	}
	list := s.m.List()
	out := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.revlabTaskStatus(t))
		if s.engine != nil {
			s.applyTaskMetrics(&dto, t, metrics[t.ExpID])
		}
		out = append(out, dto)
	}
	return out, true
}

var (
	// "target_id: tgt-…", "target_id=…", `"target_id":"…"` in task text.
	revlabTargetRefRe = regexp.MustCompile(`(?i)target[_ ]?id["']?\s*[:=：]\s*["']?([A-Za-z0-9][A-Za-z0-9._:-]{0,127})`)
	// Bare generated ids: tgt-<sha12>-<hex8>.
	revlabBareTargetIDRe = regexp.MustCompile(`\btgt-[0-9a-f]{12}-[0-9a-f]{8}\b`)
)

// revlabTargetRefsInText finds target ids a task description/goal mentions.
// This is how tasks created before project_task links existed (Task #2) are
// still attributed to their project.
func revlabTargetRefsInText(text string) []string {
	var out []string
	for _, m := range revlabTargetRefRe.FindAllStringSubmatch(text, -1) {
		id := strings.TrimRight(m[1], ".:")
		if id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	for _, id := range revlabBareTargetIDRe.FindAllString(text, -1) {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// revlabLinkedTask is one task attributed to a project and why.
type revlabLinkedTask struct {
	ID  string
	Via string // project_task | target.task_id | description
	DTO *TaskDTO
}

// revlabTaskIndex resolves task ids and description references once per
// request, so N project cards cost one task list, not N.
type revlabTaskIndex struct {
	have     bool
	byID     map[string]TaskDTO
	descRefs map[string][]string // target id -> task ids mentioning it
}

func (s *Server) revlabBuildTaskIndex() revlabTaskIndex {
	tasks, ok := s.revlabTasks().list()
	idx := revlabTaskIndex{have: ok, byID: make(map[string]TaskDTO, len(tasks)), descRefs: map[string][]string{}}
	for _, t := range tasks {
		idx.byID[t.ID] = t
		for _, ref := range revlabTargetRefsInText(t.Description + "\n" + t.Goal) {
			idx.descRefs[ref] = append(idx.descRefs[ref], t.ID)
		}
	}
	return idx
}

// linked merges explicit links, the legacy target.task_id binding and
// description references, newest task first. With a task manager present,
// ids of deleted tasks are dropped.
func (idx revlabTaskIndex) linked(t revlabstore.TargetRecord, links []revlabstore.EntityRecord) []revlabLinkedTask {
	seen := map[string]bool{}
	var out []revlabLinkedTask
	add := func(id, via string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		var dto *TaskDTO
		if idx.have {
			d, ok := idx.byID[id]
			if !ok {
				return
			}
			dto = &d
		}
		seen[id] = true
		out = append(out, revlabLinkedTask{ID: id, Via: via, DTO: dto})
	}
	for _, e := range links {
		if e.TargetID == t.ID && e.Kind == revlabstore.ProjectTaskEntityKind {
			add(e.Name, "project_task")
		}
	}
	if t.TaskID > 0 {
		add(strconv.FormatInt(t.TaskID, 10), "target.task_id")
	}
	for _, id := range idx.descRefs[t.ID] {
		add(id, "description")
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].DTO != nil && out[j].DTO != nil && out[i].DTO.CreatedUnix != out[j].DTO.CreatedUnix {
			return out[i].DTO.CreatedUnix > out[j].DTO.CreatedUnix
		}
		a, _ := strconv.ParseInt(out[i].ID, 10, 64)
		b, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return a > b
	})
	return out
}

// Paused and queued are manager overlays: the persisted status may still
// describe the preceding execution. Never mutate the manager's DTO.
func revlabTaskDisplayStatus(d *TaskDTO) string {
	if d == nil {
		return ""
	}
	if d.Paused {
		return "paused"
	}
	if d.Queued {
		return "queued"
	}
	return strings.ToLower(strings.TrimSpace(d.Status))
}

func revlabTaskDisplayRank(status string) int {
	switch status {
	case "running":
		return 0
	case "queued":
		return 1
	case "paused":
		return 2
	case "created":
		return 3
	default:
		return 4
	}
}

// revlabActiveTask picks the task a project card should highlight: a live
// one (running > queued > paused > created) before the newest finished one.
func revlabActiveTask(tasks []revlabLinkedTask) (string, string) {
	if len(tasks) == 0 {
		return "", ""
	}
	best, status := tasks[0].ID, revlabTaskDisplayStatus(tasks[0].DTO)
	for _, lt := range tasks[1:] {
		candidate := revlabTaskDisplayStatus(lt.DTO)
		if revlabTaskDisplayRank(candidate) < revlabTaskDisplayRank(status) {
			best, status = lt.ID, candidate
		}
	}
	return best, status
}

// --- Project summaries ---

// revlabProjectSummaries decorates targets with the project card fields using
// a constant number of store queries (entities, graph counts) plus one task
// list, whatever the number of targets.
func (s *Server) revlabProjectSummaries(ctx context.Context, targets []revlabstore.TargetRecord) ([]map[string]any, error) {
	return s.revlabProjectSummariesScoped(ctx, targets, "")
}

func (s *Server) revlabProjectSummariesScoped(ctx context.Context, targets []revlabstore.TargetRecord, projectID string) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(targets))
	if len(targets) == 0 {
		return out, nil
	}
	svc := s.revlabSvc()
	ids := make([]string, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.ID)
	}
	ents, err := svc.store.ListEntitiesForTargets(ctx, ids, revlabstore.ProjectMetaEntityKind, revlabstore.ProjectTaskEntityKind)
	if err != nil {
		return nil, fmt.Errorf("load project entities: %w", err)
	}
	counts, err := svc.store.TargetGraphCountsBatch(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("count call graphs: %w", err)
	}
	researchCounts, err := svc.store.TargetResearchCountsBatch(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("count research workspace: %w", err)
	}
	metaByTarget := map[string]map[string]any{}
	linksByTarget := map[string][]revlabstore.EntityRecord{}
	for _, e := range ents {
		switch e.Kind {
		case revlabstore.ProjectMetaEntityKind:
			if e.Name == revlabstore.ProjectMetaName {
				metaByTarget[e.TargetID] = e.Attrs
			}
		case revlabstore.ProjectTaskEntityKind:
			linksByTarget[e.TargetID] = append(linksByTarget[e.TargetID], e)
		}
	}
	idx := s.revlabBuildTaskIndex()
	for _, t := range targets {
		summary := revlabProjectSummaryScoped(t, metaByTarget[t.ID], counts[t.ID], idx.linked(t, linksByTarget[t.ID]), projectID)
		rc := researchCounts[t.ID]
		summary["research_line_count"] = rc.Lines
		summary["research_entry_count"] = rc.Entries
		summary["research_checkpoint_count"] = rc.Checkpoints
		out = append(out, summary)
	}
	return out, nil
}

func revlabProjectSummary(t revlabstore.TargetRecord, meta map[string]any, c revlabstore.GraphCounts, tasks []revlabLinkedTask) map[string]any {
	return revlabProjectSummaryScoped(t, meta, c, tasks, "")
}

func revlabProjectSummaryScoped(t revlabstore.TargetRecord, meta map[string]any, c revlabstore.GraphCounts, tasks []revlabLinkedTask, projectID string) map[string]any {
	out := revlabTargetJSON(t)
	pick := func(metaKey, legacyKey string) string {
		if v, _ := meta[metaKey].(string); v != "" {
			return v
		}
		v, _ := t.Meta[legacyKey].(string)
		return v
	}
	out["device_id"] = pick("device_id", "source_device_id")
	out["host_id"] = pick("host_id", "source_host_id")
	out["package_name"] = pick("package_name", "package")
	if goal := revlabReadResearchGoal(meta, t.Meta, projectID); goal != "" {
		out["research_goal"] = goal
	}
	out["node_count"] = c.Nodes
	out["edge_count"] = c.Edges
	out["sink_count"] = c.Sinks
	out["flow_count"] = c.Flows
	taskIDs := make([]string, 0, len(tasks))
	for _, lt := range tasks {
		taskIDs = append(taskIDs, lt.ID)
	}
	out["task_ids"] = taskIDs
	out["active_task_id"], out["active_task_status"] = revlabActiveTask(tasks)
	return out
}

func (s *Server) revlabLoadTargetOr404(w http.ResponseWriter, r *http.Request) (revlabstore.TargetRecord, bool) {
	id := r.PathValue("id")
	if err := revlabValidateTargetID(id); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return revlabstore.TargetRecord{}, false
	}
	t, ok, err := s.revlabSvc().store.GetTargetByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return revlabstore.TargetRecord{}, false
	}
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("project %q not found (deleted or never imported)", id))
		return revlabstore.TargetRecord{}, false
	}
	if revlabIsTestModeRequest(r) && revlabIsWriteMethod(r.Method) && !revlabIsE2EFixture(t) {
		writeErr(w, http.StatusForbidden, fmt.Sprintf("X-Revlab-Test-Mode: 1 refuses writes against non-fixture target %q", id))
		return revlabstore.TargetRecord{}, false
	}
	return t, true
}

// --- Handlers ---

// revlabDeleteTarget removes a project, its call graph and entities. Projects
// with a live linked task are kept. The sample file is removed too when it sits
// under data/revlab/uploads/ and no other target still points at it; task
// workspace copies are left alone because they belong to the task.
func (s *Server) revlabDeleteTarget(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	unlockSample := revlabLockSample(t.SHA256)
	defer unlockSample()
	unlockGraph := revlabLockGraph(t.ID)
	defer unlockGraph()

	snapshot, impact, ok := s.revlabDeletionImpact(w, r, t)
	if !ok {
		return
	}
	if reason := impact.conflict(r); reason != "" {
		writeErr(w, http.StatusConflict, reason)
		return
	}
	t = snapshot.Target
	samplePath := svc.revlabUnboundUploadPath(t)
	deleted, err := svc.store.DeleteTargetIfUnchanged(r.Context(), snapshot)
	if errors.Is(err, revlabstore.ErrTargetDeleteChanged) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("project %q not found (deleted concurrently)", t.ID))
		return
	}
	svc.cleanupTargetEvents(t.ID)
	if decompDir := revlabDecompiledDir(svc.baseDataDir(), t.ID); decompDir != "" {
		if rmErr := os.RemoveAll(decompDir); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			log.Printf("[revlab] target %s deleted but decompiled dir %s could not be removed: %v", t.ID, decompDir, rmErr)
		}
	}
	fileRemoved := false
	if samplePath != "" {
		stillUsed := false
		others, err := svc.store.ListTargetsBySHA256(r.Context(), t.SHA256)
		if err != nil {
			// Unknown is treated as "in use": losing a sample is worse than a stray file.
			stillUsed = true
			log.Printf("[revlab] keep sample %s after deleting %s: reference check failed: %v", samplePath, t.ID, err)
		}
		for _, o := range others {
			if p, err := svc.revlabTargetSamplePath(o); err == nil && p == samplePath {
				stillUsed = true
				break
			}
		}
		if !stillUsed {
			if err := os.Remove(samplePath); err == nil {
				fileRemoved = true
				_ = os.Remove(filepath.Dir(samplePath)) // the <sha16>/ dir, only if now empty
			} else if !errors.Is(err, os.ErrNotExist) {
				log.Printf("[revlab] project %s deleted but its sample %s could not be removed: %v", t.ID, samplePath, err)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": t.ID, "file_removed": fileRemoved})
}

// revlabPatchTarget edits the project name/notes and its device binding.
func (s *Server) revlabPatchTarget(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var req struct {
		Label       *string `json:"label"`
		Notes       *string `json:"notes"`
		DeviceID    *string `json:"device_id"`
		HostID      *string `json:"host_id"`
		PackageName *string `json:"package_name"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, revlabMaxPatchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid project patch (allowed fields: label, notes, device_id, host_id, package_name): "+err.Error())
		return
	}
	if req.Label == nil && req.Notes == nil && req.DeviceID == nil && req.HostID == nil && req.PackageName == nil {
		writeErr(w, http.StatusBadRequest, "empty patch: send at least one of label, notes, device_id, host_id, package_name")
		return
	}
	trim := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	var label string
	if req.Label != nil {
		if label = revlabCleanText(trim(req.Label), 256); label == "" {
			writeErr(w, http.StatusBadRequest, "label cannot be empty")
			return
		}
	}
	if err := revlabValidateProjectBinding(trim(req.DeviceID), trim(req.HostID), trim(req.PackageName)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	unlock := revlabLockSample(t.SHA256)
	defer unlock()
	// Re-read under the lock so a concurrent re-import's metadata survives.
	t, ok, err := svc.store.GetTargetByID(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("project %q not found (deleted concurrently)", r.PathValue("id")))
		return
	}
	if req.Label != nil || req.Notes != nil {
		meta := make(map[string]any, len(t.Meta)+2)
		for k, v := range t.Meta {
			meta[k] = v
		}
		if req.Label != nil {
			t.Label = label
		}
		if req.Notes != nil {
			meta["notes"] = revlabCleanText(trim(req.Notes), revlabMaxFormFieldBytes)
		}
		meta["updated_at"] = time.Now().UTC().Format(time.RFC3339)
		t.Meta = meta
		if err := svc.store.UpsertTarget(r.Context(), t); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	set := map[string]string{}
	for key, p := range map[string]*string{"device_id": req.DeviceID, "host_id": req.HostID, "package_name": req.PackageName} {
		if p != nil {
			set[key] = trim(p)
		}
	}
	if len(set) > 0 {
		if _, err := s.revlabUpdateProjectMeta(r.Context(), t.ID, set); err != nil {
			writeErr(w, http.StatusInternalServerError, "update project binding: "+err.Error())
			return
		}
	}
	summaries, err := s.revlabProjectSummaries(r.Context(), []revlabstore.TargetRecord{t})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summaries[0])
}

// revlabLaunchTask creates an ARTEX task for the project with the sample
// already in its workspace, then starts it.
func (s *Server) revlabLaunchTask(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	var req struct {
		revlabAnalysisScope
		Name        string `json:"name"`
		Description string `json:"description"`
		Goal        string `json:"goal"`
		DeviceID    string `json:"device_id"`
		HostID      string `json:"host_id"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, revlabMaxLaunchBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid launch-task JSON: "+err.Error())
		return
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "expected one launch-task request")
		return
	}
	req.DeviceID, req.HostID = strings.TrimSpace(req.DeviceID), strings.TrimSpace(req.HostID)
	if err := revlabValidateProjectBinding(req.DeviceID, req.HostID, ""); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	// Serialize preparation with project deletion, including the interval
	// between creating the task and publishing its project link, then release
	// the sample lock BEFORE any network upload to hostd.
	unlockSample := revlabLockSample(t.SHA256)
	sampleLocked := true
	releaseSampleLock := func() {
		if sampleLocked {
			sampleLocked = false
			unlockSample()
		}
	}
	defer releaseSampleLock()
	t, ok = s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	if !req.revlabAnalysisScope.validate(w, r, s, t.ID) {
		return
	}
	if req.Mode == "feature" {
		question := revlabCleanText(req.Goal, revlabMaxTaskGoalBytes)
		if strings.TrimSpace(goalTargetlessRE.ReplaceAllString(question, "")) == "" {
			writeErr(w, http.StatusBadRequest, "feature requires a specific question in goal")
			return
		}
		if _, ok := s.revlabAnalysisLine(w, r, t.ID, req.revlabAnalysisScope); !ok {
			return
		}
	}
	// Refuse before creating anything: a task without its sample is exactly
	// the failure this route exists to prevent.
	if _, err := svc.revlabTargetSamplePath(t); err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	filename, err := revlabWorkspaceFilename(t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "project sample has no usable filename: "+err.Error())
		return
	}
	meta, err := s.revlabProjectMeta(r.Context(), t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	binding := revlabProjectSummary(t, meta, revlabstore.GraphCounts{}, nil)
	bound := func(key string) string { v, _ := binding[key].(string); return v }
	deviceID := firstNonEmpty(req.DeviceID, bound("device_id"))
	hostID := firstNonEmpty(req.HostID, bound("host_id"))
	pkg := bound("package_name")

	rel := path.Join("revlab", filename)
	spec := revlabBuildLaunchSpec(t, req.Name, req.Description, req.Goal, rel, deviceID, hostID, pkg)
	spec.Description += req.revlabAnalysisScope.deliveryRequirements()
	tasks := s.revlabTasks()
	taskID, err := tasks.create(r.Context(), spec)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	taskNum, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || taskNum <= 0 {
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("task backend returned a non-numeric task id %q", taskID))
		return
	}
	failPreparation := func(stage string, cause error) {
		log.Printf("[revlab] task #%s: %s failed: %v", taskID, stage, cause)
		if s.m != nil && s.m.pg != nil {
			if _, statusErr := s.m.SetTaskStatusGuarded(taskID, "failed", ""); statusErr != nil {
				log.Printf("[revlab] task #%s: could not persist preparation failure: %v", taskID, statusErr)
			}
		}
		writeErr(w, http.StatusInternalServerError, fmt.Sprintf("task #%s was created but NOT started: %s failed", taskID, stage))
	}
	gotRel, err := svc.revlabMaterializeSample(t, taskNum)
	if err != nil {
		failPreparation("workspace preparation", err)
		return
	}
	if err := s.revlabLinkAnalysisTask(r.Context(), t.ID, taskNum, "launch-task", req.revlabAnalysisScope); err != nil {
		failPreparation("project association", err)
		return
	}
	// Release the per-sample mutex before network I/O so large hostd uploads
	// never block unrelated target mutations.
	releaseSampleLock()
	var warnings []string
	if warn := s.revlabSyncSampleToHostd(r.Context(), hostID, taskNum, gotRel); warn != "" {
		warnings = append(warnings, warn)
	}
	if req.DeviceID != "" || req.HostID != "" {
		set := map[string]string{}
		if req.DeviceID != "" {
			set["device_id"] = req.DeviceID
		}
		if req.HostID != "" {
			set["host_id"] = req.HostID
		}
		if _, err := s.revlabUpdateProjectMeta(r.Context(), t.ID, set); err != nil {
			warnings = append(warnings, "device binding not stored: "+err.Error())
		}
	}
	tasks.start(taskID, revlabLaunchSeedText(req.Description, req.Goal))

	var taskOut any = map[string]any{"id": taskID}
	if dto, ok := tasks.dto(taskID); ok {
		taskOut = dto
	}
	out := map[string]any{
		"task":               taskOut,
		"target_id":          t.ID,
		"workspace_rel_path": gotRel,
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
	writeJSON(w, http.StatusCreated, out)
}

// revlabBuildLaunchSpec writes the task text the planner reads first: where
// the sample really is inside the task, and which RevLab tools to reach for.
func revlabBuildLaunchSpec(t revlabstore.TargetRecord, name, desc, goal, rel, deviceID, hostID, pkg string) revlabTaskSpec {
	label := firstNonEmpty(strings.TrimSpace(t.Label), path.Base(rel))
	name = revlabCleanText(strings.TrimSpace(name), revlabMaxTaskNameBytes)
	if name == "" {
		name = revlabCleanText("RevLab · "+label, revlabMaxTaskNameBytes)
	}

	desc = revlabCleanText(strings.TrimSpace(desc), revlabMaxTaskDescBytes)
	if desc == "" {
		desc = "RevLab 逆向分析项目：" + label
	}
	var b strings.Builder
	b.WriteString(desc)
	if strings.Contains(desc, "uploads/") || (t.RelPath != "" && strings.Contains(desc, t.RelPath)) {
		fmt.Fprintf(&b, "\n\n注意：上文中的 uploads/... 是服务端存储路径，任务内不可见；样本在本任务工作区的真实路径是 %s（沙箱/Bash 内为 /workspace/%s）。", rel, rel)
	}
	b.WriteString("\n\n[RevLab 项目]")
	fmt.Fprintf(&b, "\ntarget_id: %s", t.ID)
	if t.SHA256 != "" {
		fmt.Fprintf(&b, "\nsha256: %s", t.SHA256)
	}
	fmt.Fprintf(&b, "\n样本路径（任务工作区相对路径）: %s\n沙箱/Bash/revlab-static 容器内绝对路径: /workspace/%s", rel, rel)
	if t.Kind != "" {
		fmt.Fprintf(&b, "\n样本类型: %s / %s", t.Kind, t.Platform)
	}
	if pkg != "" {
		fmt.Fprintf(&b, "\n包名: %s", pkg)
	}
	if deviceID != "" {
		if hostID != "" {
			fmt.Fprintf(&b, "\n绑定设备: %s（host: %s）", deviceID, hostID)
		} else {
			fmt.Fprintf(&b, "\n绑定设备: %s", deviceID)
		}
	}
	fmt.Fprintf(&b, "\n\n[执行提示] 先调用 revlab_callgraph_summary（target_id=%s）检查已有调用图、模块与防护态势；若尚未建立骨架再调用 revlab_callgraph_analyze_static，并用 revlab_symbols_query 读取人工已复核符号名、revlab_structs_query 读取已有结构体；"+
		"分析结论用 revlab_callgraph_upsert 实时回写（flows[].steps 传字符串数组），发现的二进制结构体/协议头/TLV/Protobuf 字段用 revlab_struct_upsert 持久化（可附 sample_hex 即时解码校验），关键事实/检查点用 revlab_research_append 记入研究线。"+
		"Native 汇编/反编译可优先使用 hostd 的 revlab_neverd_analyze（高速 disasm/decompile/funcs/callgraph）配合 IDA/Ghidra；"+
		"需要设备操作、Frida/动态调试或 revlab-static 容器工具时，先执行 Skill(\"revlab-hybrid-orchestrator\") 或用 ToolSearch 解锁 revlab-hostd 与 revlab-static 工具。", t.ID)
	b.WriteString("\n\n[路径规则]\n" +
		"- 内置文件工具（LS、Read、Write、Grep、Glob）以当前 intent 目录为根，始终传相对路径（如 `.`、`work/...`），绝不要传 `/workspace/...`。\n" +
		"- `Bash` 使用 `/workspace/...`；`revlab-hostd` MCP 工具的 `rel_path` 传任务根相对路径（如 `" + rel + "` 或 `i36/work/...`，服务端会自动从任务工作区同步）。")

	goal = revlabCleanText(strings.TrimSpace(goal), revlabMaxTaskGoalBytes)
	if goal == "" {
		goal = revlabDefaultAnalysisGoal(t, label, rel)
	}
	// Sample analysis has no network target; without the marker the goal
	// gate rejects it (or workers get dispatched at an unrelated host).
	if !goalTargetlessRE.MatchString(goal) && !goalURLRE.MatchString(goal) {
		goal += " [targetless]"
	}
	return revlabTaskSpec{Name: name, Description: b.String(), Goal: goal}
}

func revlabDefaultAnalysisGoal(t revlabstore.TargetRecord, label, rel string) string {
	kind := strings.ToLower(strings.TrimSpace(string(t.Kind)))
	plat := strings.ToLower(strings.TrimSpace(string(t.Platform)))
	ext := strings.ToLower(path.Ext(rel))
	switch {
	case kind == "apk" || kind == "dex" || plat == "android" || ext == ".apk" || ext == ".dex":
		return fmt.Sprintf("对 Android 样本 %s（target_id: %s，任务内路径 %s）完成静态与动态逆向分析：梳理应用入口、Java/Kotlin 逻辑、JNI/native 桥接和敏感行为 sink，把语义命名与功能切片回写到调用图，并整理关键发现与证据。", label, t.ID, rel)
	case kind == "pe" || kind == "exe" || kind == "dll" || kind == "sys" || plat == "windows" || ext == ".exe" || ext == ".dll" || ext == ".sys":
		return fmt.Sprintf("对 Windows PE 样本 %s（target_id: %s，任务内路径 %s）完成逆向分析：梳理入口点（WinMain/DllMain/TLS 回调）、导入/导出函数、核心业务与协议逻辑及敏感 Windows API sink，把语义命名与功能切片回写到调用图，并整理关键发现与证据。", label, t.ID, rel)
	case kind == "ipa" || kind == "macho" || kind == "dylib" || plat == "ios" || plat == "macos" || ext == ".ipa" || ext == ".dylib":
		return fmt.Sprintf("对 Apple Mach-O/IPA 样本 %s（target_id: %s，任务内路径 %s）完成逆向分析：梳理应用启动入口、ObjC/Swift 方法分发、导出符号和敏感系统框架调用 sink，把语义命名与功能切片回写到调用图，并整理关键发现与证据。", label, t.ID, rel)
	case kind == "firmware" || plat == "firmware" || plat == "embedded" || ext == ".bin" || ext == ".img" || ext == ".fw" || ext == ".hex":
		return fmt.Sprintf("对固件样本 %s（target_id: %s，任务内路径 %s）完成逆向分析：梳理向量表/复位入口、内存与外设映射、协议解析函数及关键控制路径，把语义命名与功能切片回写到调用图，并整理关键发现与证据。", label, t.ID, rel)
	case kind == "elf" || kind == "so" || plat == "linux" || ext == ".so" || ext == ".elf":
		return fmt.Sprintf("对 ELF 样本 %s（target_id: %s，任务内路径 %s）完成逆向分析：梳理入口点（_start/.init_array/main）、动态导入/导出符号、核心函数逻辑与敏感系统调用 sink，把语义命名与功能切片回写到调用图，并整理关键发现与证据。", label, t.ID, rel)
	default:
		return fmt.Sprintf("对 RevLab 样本 %s（target_id: %s，任务内路径 %s）完成逆向分析：梳理入口点、核心调用链和敏感行为 sink，把语义命名与功能切片回写到调用图，并整理关键发现与证据。", label, t.ID, rel)
	}
}

// revlabLaunchSeedText extracts only an explicit http(s):// web target URL from
// caller-supplied launch text so RevLab sample metadata (ADB device serials like
// 127.0.0.1:26624, Android package names, or APK filenames) is never seeded as
// an HTTP web target site.
func revlabLaunchSeedText(desc, goal string) string {
	combined := strings.TrimSpace(desc + " " + goal)
	if m := reURL.FindString(combined); m != "" {
		return trimURLTail(m)
	}
	return ""
}

// revlabTargetTasks lists the ARTEX tasks attributed to a project with live
// status, newest first.
func (s *Server) revlabTargetTasks(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	links, err := svc.store.ListEntities(r.Context(), t.ID, revlabstore.ProjectTaskEntityKind)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// An explicit empty project_id requests the unscoped workspace. Keep the
	// legacy target-wide response for clients that omitted the parameter.
	scope := revlabAnalysisScope{Mode: "full"}
	if !scope.validate(w, r, s, t.ID) {
		return
	}
	scoped := r.URL.Query().Has("project_id")
	var allowed map[string]revlabAnalysisTask
	if scoped {
		view := revlabAnalysisSummaryDTO{TargetID: t.ID, ProjectID: scope.ProjectID, Mode: "full"}
		allowed = view.scopedTaskLinks(t.TaskID, links)
	}
	linked := s.revlabBuildTaskIndex().linked(t, links)
	subgraphStats, _ := svc.store.CountTaskSubgraphStats(r.Context(), t.ID)
	out := make([]map[string]any, 0, len(linked))
	for _, lt := range linked {
		if _, ok := allowed[lt.ID]; scoped && !ok {
			continue
		}
		item := map[string]any{"id": lt.ID, "linked_via": lt.Via, "status": ""}
		if tid, pErr := strconv.ParseInt(lt.ID, 10, 64); pErr == nil && tid > 0 {
			st := subgraphStats[tid]
			item["subgraph_node_count"] = st.Nodes
			item["subgraph_edge_count"] = st.Edges
		} else {
			item["subgraph_node_count"] = 0
			item["subgraph_edge_count"] = 0
		}
		if d := lt.DTO; d != nil {
			item["name"] = d.Name
			item["status"] = revlabTaskDisplayStatus(d)
			item["created_at"] = d.CreatedAt
			item["tokens"] = d.Tokens
			item["goals_total"] = d.GoalsTotal
			item["goals_met"] = d.GoalsMet
			item["findings"] = d.Findings
			item["paused"] = d.Paused
			item["queued"] = d.Queued
		}
		out = append(out, item)
	}
	response := map[string]any{"target_id": t.ID, "tasks": out}
	if scoped {
		response["project_id"] = scope.ProjectID
	}
	writeJSON(w, http.StatusOK, response)
}
