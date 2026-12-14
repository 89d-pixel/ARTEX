package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

var platformSessionID = regexp.MustCompile(`^dbg-[0-9a-f]{16}$`)
var ipaInfo = regexp.MustCompile(`^Payload/[^/]+[.]app/Info[.]plist$`)

type platformRequest struct {
	ProjectID string `json:"project_id"`
	RunID     string `json:"run_id"`
	HostID    string `json:"host_id"`
	Adapter   string `json:"adapter"`
	SessionID string `json:"session_id,omitempty"`
}

type platformSession struct {
	ID          string    `json:"session_id"`
	CreatedAt   time.Time `json:"created_at"`
	Backend     string    `json:"backend"`
	State       string    `json:"state"`
	Permission  string    `json:"permission_mode"`
	PID         int       `json:"pid,omitempty"`
	IdentitySHA string    `json:"session_sha256"`
}

type platformEvidence struct {
	Check          *hostd.PlatformCheck          `json:"check,omitempty"`
	CheckSHA       string                        `json:"check_sha256,omitempty"`
	Tools          []string                      `json:"detected_tools"`
	IOSOnline      bool                          `json:"ios_online"`
	Adapter        string                        `json:"adapter"`
	ExecutionPlane string                        `json:"execution_plane"`
	Operation      runtimeOperation              `json:"operation"`
	Format         string                        `json:"format"`
	SampleSHA      string                        `json:"sample_sha256"`
	Session        *platformSession              `json:"session,omitempty"`
	Process        *hostd.NativeProcessIdentity  `json:"process,omitempty"`
	RecoveryTrace  *hostd.NativeFridaTraceResult `json:"recovery_trace,omitempty"`
	Acceptance     string                        `json:"acceptance"`
	Verification   string                        `json:"verification"`
	Recovery       string                        `json:"recovery"`
	Reviews        []runtimeReview               `json:"reviews"`
	Restorations   []runtimeRestoration          `json:"restorations"`
}

// This interface cannot dispatch debugger commands, start a process or grant control.
type platformObserver interface {
	observe(context.Context, *Server, ResolvedRuntimeScope, string, *platformEvidence) error
}
type artifactObserver struct{}
type sessionObserver struct {
	id    string
	tools []string
}

func (artifactObserver) observe(_ context.Context, _ *Server, _ ResolvedRuntimeScope, _ string, e *platformEvidence) error {
	e.ExecutionPlane = "static"
	e.Operation.TargetKey = "read_artifact_identity"
	return nil
}

func (a sessionObserver) observe(ctx context.Context, s *Server, scope ResolvedRuntimeScope, actor string, e *platformEvidence) error {
	svc := s.revlabSvc()
	owner, exists := svc.getDebugSessionOwner(a.id)
	denied := revlabErrf(403, "session scope or permission mismatch")
	if !exists || owner.SessionID != a.id || owner.TargetID != scope.TargetID || owner.ProjectID != scope.ProjectID || owner.HostID != scope.HostID || actor == "" || owner.Actor != actor || owner.PermissionMode != "observe" && owner.PermissionMode != "control" {
		return denied
	}
	if owner.PermissionMode == "control" {
		if err := s.revlabCheckDebugControlAuth(ctx, scope.TargetID, scope.ProjectID); err != nil {
			return err
		}
	}
	q := url.Values{"owner_target_id": {scope.TargetID}, "owner_project_id": {scope.ProjectID}, "owner_actor": {actor}}
	var list hostd.DebugSessionListResponse
	if err := s.runtimeHostJSON(ctx, scope.HostID, "GET", "/v1/debug/sessions?"+q.Encode(), nil, &list); err != nil {
		return err
	}
	if !list.OK || list.Count != len(list.Sessions) {
		return revlabErrf(502, "invalid debugger session response")
	}
	for _, v := range list.Sessions {
		if v.SessionID != a.id {
			continue
		}
		if v.OwnerTargetID != scope.TargetID || v.OwnerProjectID != scope.ProjectID || v.OwnerActor != actor || v.PermissionMode != owner.PermissionMode {
			return denied
		}
		created, err := time.Parse(time.RFC3339, v.CreatedAt)
		if err != nil || created.IsZero() || v.Backend != "lldb" && v.Backend != "cdb" || !slices.Contains(a.tools, v.Backend) || !(v.State == "attached" && v.PID > 0 || v.State == "ready" && v.PID == 0) {
			return revlabErrf(502, "invalid debugger session metadata")
		}
		if now, ok := svc.getDebugSessionOwner(a.id); !ok || now != owner {
			return denied
		}
		e.Session = &platformSession{ID: v.SessionID, CreatedAt: created, Backend: v.Backend, State: v.State, Permission: v.PermissionMode, PID: v.PID, IdentitySHA: runtimeexp.JSONSHA([]any{scope.HostID, scope.TargetID, scope.ProjectID, v.SessionID, v.CreatedAt, v.Backend, v.PID})}
		e.ExecutionPlane = "session"
		e.Operation.TargetKey = "read_session_metadata"
		return nil
	}
	return revlabErrf(409, "session absent; detach and restoration unknown")
}

// Match a bounded header and the entire sample SHA, never a client path or a live installation.
func platformArtifact(svc *revlabService, t revlabstore.TargetRecord, adapter string) (string, error) {
	bad := revlabErrf(409, "sample identity or format mismatch")
	root, _ := svc.sampleBaseDir(t.TaskID)
	f, err := os.OpenInRoot(root, t.RelPath)
	if err != nil {
		return "", bad
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 64 || st.Size() > 512<<20 {
		return "", bad
	}
	var head [64]byte
	if _, err := io.ReadFull(f, head[:]); err != nil {
		return "", bad
	}
	format := ""
	switch string(head[:4]) {
	case "PK\x03\x04":
		if adapter == "ios" && t.Kind == revlab.KindIPA {
			z, err := zip.NewReader(f, st.Size())
			if err != nil || len(z.File) > 50000 {
				return "", bad
			}
			for _, entry := range z.File {
				if ipaInfo.MatchString(entry.Name) && entry.Mode().IsRegular() && entry.UncompressedSize64 > 0 {
					if format != "" {
						return "", bad
					}
					format = "ipa"
				}
			}
		}
	case "\x7fELF":
		if adapter == "native" && (t.Kind == revlab.KindELF || t.Kind == revlab.KindSO) {
			format = "elf"
		}
	case "\xfe\xed\xfa\xce", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xca\xfe\xba\xbf":
		if t.Kind == revlab.KindMachO || t.Kind == revlab.KindDylib {
			format = "macho"
		}
	default:
		if adapter == "native" && (t.Kind == revlab.KindPE || t.Kind == revlab.KindDLL) && string(head[:2]) == "MZ" {
			format = "pe"
		}
	}
	if format == "" {
		return "", revlabErrf(422, "unsupported platform or sample format")
	}
	h := sha256.New()
	h.Write(head[:])
	n, err := io.Copy(h, io.LimitReader(f, st.Size()-int64(len(head))+1))
	if err != nil || n+int64(len(head)) != st.Size() || fmt.Sprintf("%x", h.Sum(nil)) != t.SHA256 {
		return "", bad
	}
	return format, nil
}

// Preserve the distinction between an explicit false and a missing/null field.
func validPlatformWire(raw []byte, m *hostd.PlatformMatrix) bool {
	if !m.Valid() {
		return false
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return false
	}
	var actual, expected any
	return json.Unmarshal(raw, &actual) == nil && json.Unmarshal(encoded, &expected) == nil && reflect.DeepEqual(actual, expected)
}

func (s *Server) platformCapabilities(ctx context.Context, id string) (*platformHost, error) {
	var caps struct {
		Checks map[string]bool `json:"platform_checks_v1"`
		HostID string          `json:"host_id"`
		Matrix json.RawMessage `json:"platform_adapters_v1"`
	}
	if err := s.runtimeHostJSON(ctx, id, "GET", "/v1/capabilities", nil, &caps); err != nil {
		var api *revlabAPIError
		if errors.As(err, &api) && (api.status == 404 || api.status == 501) {
			return nil, nil
		}
		return nil, err
	}
	if caps.HostID != "" && caps.HostID != id {
		return nil, revlabErrf(502, "host identity mismatch")
	}
	if len(caps.Matrix) == 0 {
		return nil, nil
	}
	var m hostd.PlatformMatrix
	d := json.NewDecoder(bytes.NewReader(caps.Matrix))
	d.DisallowUnknownFields()
	if caps.HostID != id || d.Decode(&m) != nil || !validPlatformWire(caps.Matrix, &m) {
		return nil, revlabErrf(502, "invalid platform capability contract")
	}
	if caps.Checks != nil {
		_, n := caps.Checks["native"]
		_, u := caps.Checks["unidbg"]
		ios, i := caps.Checks["ios"]
		if len(caps.Checks) != 3 || !n || !u || !i || ios {
			return nil, revlabErrf(502, "invalid self-check declaration")
		}
	}
	return &platformHost{&m, caps.Checks}, nil
}

func (s *Server) revlabRuntimePlatforms(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	target, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req platformRequest
	if r.Method == "GET" {
		v := r.URL.Query()
		if len(v) != 3 || len(v["project_id"]) != 1 || len(v["run_id"]) != 1 || len(v["host_id"]) != 1 {
			runtimeWriteError(w, revlabErrf(400, "invalid platform query"))
			return
		}
		req = platformRequest{ProjectID: v.Get("project_id"), RunID: v.Get("run_id"), HostID: v.Get("host_id")}
	} else if err := runtimeDecode(w, r, &req, 4096); err != nil {
		runtimeWriteError(w, err)
		return
	}
	if !runtimeScopeText(req.HostID, true) || revlabValidateHostID(req.HostID) != nil || r.Method == "POST" && (req.Adapter != "native" && req.Adapter != "ios" || req.SessionID != "" && (req.Adapter != "native" || !platformSessionID.MatchString(req.SessionID))) {
		runtimeWriteError(w, revlabErrf(400, "invalid platform request"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	scope, err := s.resolveRuntimeScope(ctx, target.ID, RuntimeScopeInput{ProjectID: req.ProjectID, RunID: req.RunID, HostID: req.HostID}, RuntimeScopeRead)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	m, err := s.platformCapabilities(ctx, req.HostID)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	if r.Method == "GET" {
		var matrix *hostd.PlatformMatrix
		var checks map[string]bool
		if m != nil {
			matrix = m.PlatformMatrix
			checks = m.Checks
		}
		writeJSON(w, 200, map[string]any{"schema_version": 1, "target_id": target.ID, "run_id": scope.RunID, "project_id": scope.ProjectID, "host_id": scope.HostID, "kind": target.Kind, "target_sha256": scope.TargetSHA256, "legacy": m == nil, "platform_adapters_v1": matrix, "platform_checks_v1": checks})
		return
	}
	if m == nil {
		runtimeWriteError(w, revlabErrf(422, "legacy host: history only"))
		return
	}
	if scope.Run.State == "cancelled" || scope.Run.State == "failed" || scope.TargetSHA256 != target.SHA256 {
		runtimeWriteError(w, revlabErrf(409, "inactive or stale scope"))
		return
	}
	started := time.Now().UTC()
	format, err := platformArtifact(s.revlabSvc(), target, req.Adapter)
	if err != nil {
		runtimeWriteError(w, err)
		return
	}
	e := &platformEvidence{Tools: m.Tools, IOSOnline: m.IOSOnline, Adapter: req.Adapter, Format: format, SampleSHA: scope.TargetSHA256, Acceptance: "not_run", Verification: "unreviewed", Recovery: "not_applicable", Reviews: []runtimeReview{}, Restorations: []runtimeRestoration{}}
	var a platformObserver = artifactObserver{}
	gaps := []string{"installation_unverified", "process_instance_unverified"}
	if req.SessionID != "" {
		a = sessionObserver{req.SessionID, m.Tools}
		e.Recovery = "unknown"
		gaps = append(gaps, "session_not_binary_identity", "close_not_restore")
	}
	if err := a.observe(ctx, s, scope, s.revlabDebugActor(r), e); err != nil {
		runtimeWriteError(w, err)
		return
	}
	ended := time.Now().UTC()
	o := runtimeObservation{ID: "obs-" + randomHex(12), Revision: 1, SchemaVersion: 1, TargetID: scope.TargetID, Scope: scope, Purpose: "platform", State: "completed", CreatedAt: started, FinishedAt: &ended, DurationMs: ended.Sub(started).Milliseconds(), Platform: e, Gaps: gaps, NodeIDs: []string{}, Hits: []revlabDynamicTraceHitOut{}, Samples: []runtimeObservationSample{}, Warnings: []string{}, SkippedTargets: []any{}}
	if _, err := s.revlabSvc().store.SaveRuntimeObservation(ctx, o.entity(), 0, nil); err != nil {
		runtimeWriteError(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"schema_version": 1, "observation": o})
}
