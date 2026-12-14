package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

// Historical reads and cleanup use the resource's archived binding. Cleanup
// callers must additionally compare it to that resource, never a new UI binding.
type RuntimeScopeAccess uint8

const (
	RuntimeScopeRead RuntimeScopeAccess = iota
	RuntimeScopeWrite
	RuntimeScopeCleanup
)

type RuntimeScopeInput struct {
	ProjectID string `json:"project_id"`
	RunID     string `json:"run_id"`
	HostID    string `json:"host_id"`
	DeviceID  string `json:"device_id"`
	Package   string `json:"package"`
	Branch    string `json:"branch"`
}
type ResolvedRuntimeScope struct {
	RuntimeScopeInput
	TargetID        string                             `json:"target_id"`
	TargetSHA256    string                             `json:"target_sha256"`
	TaskID          string                             `json:"task_id"`
	AnalysisMode    string                             `json:"analysis_mode"`
	ResearchLineID  string                             `json:"research_line_id"`
	BindingVersion  string                             `json:"binding_version,omitempty"`
	ProcessIdentity *hostd.RuntimeProcessIdentity      `json:"process_identity,omitempty"`
	Installation    *hostd.RuntimeInstallationIdentity `json:"installation,omitempty"`
	Run             revlabAnalysisRun                  `json:"-"`
}

func runtimeScopeText(value string, required bool) bool {
	return (!required || value != "") && len(value) <= 128 && strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) < 0
}
func (q RuntimeScopeInput) validate(access RuntimeScopeAccess) error {
	if access > RuntimeScopeCleanup || !runtimeScopeText(q.ProjectID, true) || !runtimeScopeText(q.RunID, true) {
		return revlabErrf(400, "project_id and run_id are required canonical identifiers")
	}
	if access != RuntimeScopeRead && (q.HostID == "" || revlabValidateHostID(q.HostID) != nil || revlabValidateDeviceID(q.DeviceID) != nil || revlabValidatePackage(q.Package) != nil || !runtimeScopeText(q.Branch, true)) {
		return revlabErrf(400, "invalid runtime binding")
	}
	return nil
}
func runtimeReadScope(v url.Values) (RuntimeScopeInput, error) {
	q := RuntimeScopeInput{ProjectID: v.Get("project_id"), RunID: v.Get("run_id")}
	if len(v) != 2 || len(v["project_id"]) != 1 || len(v["run_id"]) != 1 {
		return q, revlabErrf(400, "expected one project_id and run_id")
	}
	return q, q.validate(RuntimeScopeRead)
}

// Keep upstream authentication failures separate from browser authentication.
func runtimeHostError(host string, status int, body []byte, err error) error {
	if err != nil {
		return revlabErrf(502, "host %s request failed; result may be unknown: %s", host, err)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return revlabErrf(502, "host %s rejected server credentials (HTTP %d)", host, status)
	}
	if status < 400 || status > 599 {
		status = 502
	}
	return revlabErrf(status, "host %s: %s", host, revlabErrorText(body))
}

func (s *Server) resolveRuntimeScope(ctx context.Context, targetID string, q RuntimeScopeInput, access RuntimeScopeAccess) (ResolvedRuntimeScope, error) {
	var resolved ResolvedRuntimeScope
	if err := q.validate(access); err != nil {
		return resolved, err
	}
	svc := s.revlabSvc()
	var run revlabAnalysisRun
	bad := revlabErrf(409, "runtime scope or task binding unavailable")
	if strings.TrimSpace(q.ProjectID) == "" || strings.TrimSpace(q.RunID) == "" {
		return resolved, revlabErrf(400, "project_id and run_id are required")
	}
	t, ok, err := svc.store.GetTargetByID(ctx, targetID)
	if err != nil || !ok || t.SHA256 == "" || revlabVerifyProjectTargetBinding(ctx, svc.store, q.ProjectID, targetID) != nil {
		return resolved, bad
	}
	rows, err := svc.loadRuns(ctx, targetID)
	if err != nil {
		return resolved, err
	}
	for _, row := range rows {
		if row.Run.ID == q.RunID && row.Run.ProjectID == q.ProjectID && row.SHA == t.SHA256 && !row.CreationPending {
			run = row.Run
			break
		}
	}
	task, err := strconv.ParseInt(run.TaskID, 10, 64)
	if err != nil || task <= 0 || task == t.TaskID || strconv.FormatInt(task, 10) != run.TaskID || run.Stages[runInventory].Status != "completed" {
		return resolved, bad
	}
	if run.Mode != "full" && run.Mode != "feature" || run.Mode == "full" && run.LineID != "" {
		return resolved, bad
	}
	if run.Mode == "feature" {
		line, ok, err := svc.store.GetResearchLineByScope(ctx, targetID, q.ProjectID, run.LineID)
		if err != nil || !ok || line.ProjectID != q.ProjectID || line.ID != run.LineID || line.TargetID != targetID {
			return resolved, bad
		}
	}
	if bound, err := svc.runTaskBinding(ctx, run); err != nil || !bound {
		return resolved, bad
	}
	dto, ok := s.revlabTasks().dto(run.TaskID)
	if !ok || dto.ID != run.TaskID || dto.Name != run.taskName() {
		return resolved, bad
	}
	if access == RuntimeScopeWrite {
		if run.State == "cancelled" || run.State == "failed" {
			return resolved, bad
		}
		meta, err := s.revlabProjectMeta(ctx, targetID)
		if err != nil {
			return resolved, err
		}
		binding := revlabProjectSummaryScoped(t, meta, revlabstore.GraphCounts{}, nil, q.ProjectID)
		for k, v := range map[string]string{"host_id": q.HostID, "device_id": q.DeviceID, "package_name": q.Package} {
			if current, _ := binding[k].(string); current == "" || current != v {
				return resolved, revlabErrf(409, "target %s mismatch", k)
			}
		}
		raw, _ := json.Marshal([]string{q.ProjectID, targetID, fmt.Sprint(binding["host_id"]), fmt.Sprint(binding["device_id"]), fmt.Sprint(binding["package_name"]), fmt.Sprint(meta["runtime_binding_generation"])})
		resolved.BindingVersion = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	resolved.RuntimeScopeInput = q
	resolved.TargetID, resolved.TargetSHA256, resolved.TaskID = targetID, t.SHA256, run.TaskID
	resolved.AnalysisMode, resolved.ResearchLineID, resolved.Run = run.Mode, run.LineID, run
	return resolved, nil
}
