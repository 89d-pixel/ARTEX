package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/revlab"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

// Where a doctor report's tool data came from, so the UI can say how much to
// trust it.
const (
	revlabDoctorSourceHostd     = "hostd"     // live GET /v1/doctor on the host: tools + detected paths
	revlabDoctorSourceHeartbeat = "heartbeat" // host online but unreachable now: last heartbeat's tool list, no paths
	revlabDoctorSourceOffline   = "offline"   // host registered but offline: everything missing, OS-specific guides
	revlabDoctorSourceGuide     = "guide"     // no hostd yet: synthesized first-run setup guide for ?os=
)

// revlabDoctorOS is the ?os= whitelist, in the order the UI's OS switcher shows it.
var revlabDoctorOS = []revlab.HostOS{revlab.HostDarwin, revlab.HostWindows, revlab.HostLinux}

type revlabDoctorHost struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	OS       revlab.HostOS `json:"os"`
	Online   bool          `json:"online"`
	LastSeen time.Time     `json:"last_seen"`
}

type revlabDoctorResponse struct {
	revlab.DoctorReport
	Source      string             `json:"source"`
	HostdError  string             `json:"hostd_error,omitempty"`
	CACertReady bool               `json:"ca_cert_ready"`
	ToolPaths   map[string]string  `json:"tool_paths,omitempty"`
	PythonPath  string             `json:"python_path,omitempty"`
	Env         map[string]string  `json:"env,omitempty"`      // probe path vars set on the host
	EnvVars     []string           `json:"env_vars,omitempty"` // every var the probe honours
	ProbedAt    *time.Time         `json:"probed_at,omitempty"`
	Hosts       []revlabDoctorHost `json:"hosts"`
	SupportedOS []revlab.HostOS    `json:"supported_os"`
	Hint        string             `json:"hint,omitempty"`
}

// revlabHostdDoctor is the subset of hostd's HostDoctorResponse the server
// uses. The server re-scores with revlab.EvaluateHost itself because the
// CA lives in the server's data dir and the store's host row is authoritative,
// while preserving custom tool checks and per-tool resolution errors reported
// by hostd.
type revlabHostdDoctor struct {
	Checks     []revlab.DoctorCheckResult `json:"checks,omitempty"`
	ToolPaths  map[string]string          `json:"tool_paths"`
	PythonPath string                     `json:"python_path"`
	Env        map[string]string          `json:"env"`
	EnvVars    []string                   `json:"env_vars"`
	ProbedAt   time.Time                  `json:"probed_at"`
}

// revlabDoctor serves GET /api/revlab/doctor.
//
//	?host_id=  score that registered host (404 if unknown)
//	?os=       darwin|windows|linux; without host_id, selects the first online
//	           host of that OS, or a first-run setup guide for that OS when
//	           none is connected (default darwin when nothing is connected)
//	?refresh=1 re-probe the host first (after the user installed something)
func (s *Server) revlabDoctor(w http.ResponseWriter, r *http.Request) {
	svc := s.revlabSvc()
	q := r.URL.Query()

	wantOS := revlab.HostOS(strings.ToLower(strings.TrimSpace(q.Get("os"))))
	if wantOS != "" && !revlabDoctorOSSupported(wantOS) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("os must be one of darwin, windows, linux (got %q)", q.Get("os")))
		return
	}
	hostID := strings.TrimSpace(q.Get("host_id"))
	if hostID != "" {
		if err := revlabValidateHostID(hostID); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	_, caErr := os.Stat(svc.caCertPath())
	resp := revlabDoctorResponse{CACertReady: caErr == nil, SupportedOS: revlabDoctorOS}

	hosts, err := svc.store.ListHosts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list revlab hosts: "+err.Error())
		return
	}
	resp.Hosts = make([]revlabDoctorHost, 0, len(hosts))
	for _, h := range hosts {
		resp.Hosts = append(resp.Hosts, revlabDoctorHost{ID: h.ID, Name: h.Name, OS: h.OS, Online: h.Online, LastSeen: h.LastSeen})
	}

	var target *revlabstore.HostRecord
	if hostID != "" {
		for i := range hosts {
			if hosts[i].ID == hostID {
				target = &hosts[i]
				break
			}
		}
		if target == nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("revlab host %q is not registered (start revlab-hostd on it, or probe it from the hosts page)", hostID))
			return
		}
	} else {
		// ListHosts is sorted by ID, so "first online host" is stable.
		for i := range hosts {
			if hosts[i].Online && (wantOS == "" || hosts[i].OS == wantOS) {
				target = &hosts[i]
				break
			}
		}
	}

	if target == nil {
		guideOS := wantOS
		if guideOS == "" {
			guideOS = revlab.HostDarwin
		}
		resp.DoctorReport = revlab.EvaluateReadiness(revlab.HostNode{OS: guideOS, Online: false}, nil, resp.CACertReady)
		resp.Source = revlabDoctorSourceGuide
		resp.Hint = revlabDoctorGuideHint(guideOS)
		writeJSON(w, http.StatusOK, resp)
		return
	}

	rec := *target
	resp.Source = revlabDoctorSourceOffline
	var customChecks []revlab.DoctorCheckResult
	var checkErrors map[string]string
	if rec.Online {
		live, refreshed, fetchErr := svc.fetchHostDoctor(r.Context(), rec.ID, queryTruthy(q.Get("refresh")))
		if refreshed != nil {
			rec = *refreshed
		}
		if fetchErr != nil {
			resp.Source = revlabDoctorSourceHeartbeat
			resp.HostdError = fetchErr.Error()
			resp.Hint = "hostd did not answer /v1/doctor; tool status comes from its last heartbeat and has no install paths. Check that revlab-hostd is running and ARTEX_REVLAB_HOSTD_TOKEN matches its -token."
		} else {
			resp.Source = revlabDoctorSourceHostd
			resp.ToolPaths = live.ToolPaths
			resp.PythonPath = live.PythonPath
			resp.Env = live.Env
			resp.EnvVars = live.EnvVars
			if !live.ProbedAt.IsZero() {
				probedAt := live.ProbedAt
				resp.ProbedAt = &probedAt
			}
			if len(live.Checks) > 0 {
				builtIn := make(map[string]bool)
				for _, spec := range revlab.DependencySpecs() {
					builtIn[spec.ID] = true
				}
				checkErrors = make(map[string]string)
				for _, chk := range live.Checks {
					if chk.Error != "" {
						checkErrors[chk.ID] = chk.Error
					}
					if !builtIn[chk.ID] {
						customChecks = append(customChecks, chk)
					}
				}
			}
		}
	} else {
		resp.Hint = fmt.Sprintf("host %q is offline (last seen %s); every tool is reported missing until revlab-hostd reconnects.", rec.ID, rec.LastSeen.UTC().Format(time.RFC3339))
	}
	resp.DoctorReport = revlab.EvaluateHost(rec.ToHostNode(), resp.ToolPaths, resp.CACertReady, customChecks...)
	if len(checkErrors) > 0 {
		for i := range resp.DoctorReport.Checks {
			if resp.DoctorReport.Checks[i].Status != revlab.CheckOK && resp.DoctorReport.Checks[i].Error == "" {
				if errMsg := checkErrors[resp.DoctorReport.Checks[i].ID]; errMsg != "" {
					resp.DoctorReport.Checks[i].Error = errMsg
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// fetchHostDoctor reads the host's detected tool paths. With refresh it first
// re-probes through /v1/probe, which also updates the stored host row, and
// returns that row so the score reflects the tools just installed.
func (svc *revlabService) fetchHostDoctor(ctx context.Context, hostID string, refresh bool) (revlabHostdDoctor, *revlabstore.HostRecord, error) {
	var out revlabHostdDoctor
	endpoint, err := svc.resolveHostEndpoint(ctx, hostID)
	if err != nil {
		return out, nil, err
	}
	var refreshed *revlabstore.HostRecord
	if refresh {
		rec, err := svc.probeRemoteHost(ctx, endpoint)
		if err != nil {
			return out, nil, fmt.Errorf("re-probe host: %w", err)
		}
		// The probe may report a different ID if hostd was restarted with
		// another -host-id; only trust it for the host that was asked for.
		if rec.ID == hostID {
			refreshed = &rec
		}
	}
	req, err := svc.newHostdRequest(ctx, http.MethodGet, endpoint, "/v1/doctor", nil)
	if err != nil {
		return out, refreshed, err
	}
	resp, err := svc.httpClient.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err // drop the repeated method+URL prefix
		}
		return out, refreshed, fmt.Errorf("GET %s/v1/doctor: %w", endpoint, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return out, refreshed, fmt.Errorf("hostd rejected the request (HTTP %d): ARTEX_REVLAB_HOSTD_TOKEN does not match the hostd -token", resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return out, refreshed, errors.New("hostd has no /v1/doctor (HTTP 404): upgrade revlab-hostd")
	case resp.StatusCode >= 300:
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return out, refreshed, fmt.Errorf("hostd returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return out, refreshed, fmt.Errorf("decode hostd doctor: %w", err)
	}
	return out, refreshed, nil
}

func revlabDoctorOSSupported(o revlab.HostOS) bool {
	for _, x := range revlabDoctorOS {
		if x == o {
			return true
		}
	}
	return false
}

// revlabDoctorGuideHint tells a first-run user how to get from the static
// guide to a live report on this OS.
func revlabDoctorGuideHint(o revlab.HostOS) string {
	run := "./revlab-hostd -token \"$REVLAB_HOSTD_TOKEN\""
	if o == revlab.HostWindows {
		run = `.\revlab-hostd.exe -token $env:REVLAB_HOSTD_TOKEN`
	}
	return fmt.Sprintf("No revlab-hostd is connected, so this is the %s setup checklist with every tool marked missing. "+
		"Install the tools below (each item lists the command and env vars), then start hostd on that machine (%s) "+
		"with ARTEX_REVLAB_HOSTD_URL / ARTEX_REVLAB_HOSTD_TOKEN set on the server, and reload for a live score.", o, run)
}

func queryTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

const revlabMaxToolConfigBodyBytes = 256 << 10

// GET /api/revlab/hosts/{id}/tool-config
func (s *Server) revlabGetHostToolConfig(w http.ResponseWriter, r *http.Request) {
	s.revlabProxyHostToolConfig(w, r, http.MethodGet)
}

// PUT /api/revlab/hosts/{id}/tool-config
func (s *Server) revlabPutHostToolConfig(w http.ResponseWriter, r *http.Request) {
	s.revlabProxyHostToolConfig(w, r, http.MethodPut)
}

func (s *Server) revlabProxyHostToolConfig(w http.ResponseWriter, r *http.Request, method string) {
	hostID := strings.TrimSpace(r.PathValue("id"))
	if err := revlabValidateHostID(hostID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	endpoint, ok := s.revlabRequireHostEndpoint(w, r.Context(), hostID)
	if !ok {
		return
	}
	var bodyReader io.Reader
	if method == http.MethodPut {
		raw, err := io.ReadAll(io.LimitReader(r.Body, revlabMaxToolConfigBodyBytes+1))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "read tool config body: "+err.Error())
			return
		}
		if len(raw) > revlabMaxToolConfigBodyBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, "tool config body exceeds 256 KiB limit")
			return
		}
		if !json.Valid(raw) {
			writeErr(w, http.StatusBadRequest, "invalid tool config JSON")
			return
		}
		bodyReader = bytes.NewReader(raw)
	}

	svc := s.revlabSvc()
	req, err := svc.newHostdRequest(r.Context(), method, endpoint, "/v1/config/tools", bodyReader)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := svc.httpClient.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("hostd %s /v1/config/tools failed: %v", method, err))
		return
	}
	defer resp.Body.Close()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "read hostd response: "+err.Error())
		return
	}
	if resp.StatusCode >= 300 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(payload)
		return
	}
	// After updating tool config on hostd, re-probe it so revlab_hosts reflects the new tools immediately.
	if method == http.MethodPut {
		if _, probeErr := svc.probeRemoteHost(r.Context(), endpoint); probeErr != nil {
			// Config is already saved on hostd; don't fail the response.
			_ = probeErr
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(payload)
}
