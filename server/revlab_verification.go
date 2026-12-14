package server

// RevLab Controlled Verification & Dual-Side Verdict Engine:
//   - Strictly authorization-gated (non-readonly plans require auth_mode="authorized_test")
//   - Approval-gated with audit trail (status="approved" before execution when require_approval=true)
//   - Offline Unicorn boundary emulation via hostd POST /v1/emulate/boundary
//   - Strictly call-stack-attributed dual-side verdict classification (never attributing
//     unrelated concurrent network requests without stack_matched=true)

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabMaxVerifyBodyBytes = 4 << 20
	revlabEmulateTimeout     = 30 * time.Second
)

var revlabValidVerifyModes = map[string]bool{
	"differential_readonly": true,
	"emulate_boundary":      true,
	"controlled_arg_test":   true,
	"controlled_field_test": true,
	"controlled_fault_test": true,
}

func isReadOnlyVerificationMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "differential_readonly", "emulate_boundary", "offline_boundary":
		return true
	default:
		return false
	}
}

// GET /api/revlab/targets/{id}/verifications
func (s *Server) revlabListVerifications(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	svc := s.revlabSvc()
	policy, err := svc.store.GetTargetPolicy(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "get target policy: "+err.Error())
		return
	}
	plans, err := svc.store.ListVerificationPlans(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list verification plans: "+err.Error())
		return
	}
	if plans == nil {
		plans = []revlabstore.VerificationPlan{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id": t.ID,
		"policy":    revlabTargetPolicyResponse(policy),
		"plans":     plans,
	})
}

// POST /api/revlab/targets/{id}/verifications
func (s *Server) revlabCreateVerification(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		ID         string           `json:"id"`
		LineID     string           `json:"line_id"`
		NodeID     string           `json:"node_id"`
		Title      string           `json:"title"`
		Mode       string           `json:"mode"`
		TestKind   string           `json:"test_kind"`
		TestMatrix []map[string]any `json:"test_matrix"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, revlabMaxVerifyBodyBytes)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid verification plan JSON: "+err.Error())
		return
	}

	mode := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.TestKind, req.Mode)))
	if mode == "" {
		mode = "differential_readonly"
	}
	if mode == "offline_boundary" {
		mode = "emulate_boundary"
	}
	if !revlabValidVerifyModes[mode] {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unsupported verification test kind %q (want differential_readonly, emulate_boundary, controlled_arg_test, controlled_field_test, or controlled_fault_test)", mode))
		return
	}

	title := strings.TrimSpace(revlabCleanText(req.Title, 256))
	if title == "" {
		writeErr(w, http.StatusBadRequest, "title is required")
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	policy, err := svc.store.GetTargetPolicy(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target policy: "+err.Error())
		return
	}

	// Enforce authorization boundary: non-readonly tests require authorized_test policy.
	if !isReadOnlyVerificationMode(mode) && policy.AuthMode != "authorized_test" {
		writeErr(w, http.StatusForbidden,
			fmt.Sprintf("target %q is in %q mode; mark this asset as an authorized self-owned test target (PUT /api/revlab/targets/%s/policy with auth_mode=\"authorized_test\") before creating %s verification plans",
				t.ID, policy.AuthMode, t.ID, mode))
		return
	}

	// Always generate plan ID server-side (ignore client-supplied req.ID) so a
	// caller can never overwrite an existing verification plan's audit history.
	planID := "vplan-" + randomHex(6)
	status := "draft"
	restoreStatus := "not_needed"
	if !isReadOnlyVerificationMode(mode) {
		if policy.RequireApproval {
			status = "pending_approval"
		}
		restoreStatus = "pending"
	}

	plan := revlabstore.VerificationPlan{
		ID:            planID,
		TargetID:      t.ID,
		LineID:        strings.TrimSpace(revlabCleanText(req.LineID, 128)),
		NodeID:        strings.TrimSpace(revlabCleanText(req.NodeID, revlabMaxNodeIDLen)),
		Title:         title,
		Mode:          mode,
		Status:        status,
		TestMatrix:    req.TestMatrix,
		RestoreStatus: restoreStatus,
	}
	saved, err := svc.store.UpsertVerificationPlan(ctx, plan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "create verification plan: "+err.Error())
		return
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		LineID:   saved.LineID,
		Kind:     "verification_created",
		Title:    fmt.Sprintf("Verification plan created: %s (%s)", saved.Title, saved.Mode),
		Summary:  fmt.Sprintf("status=%s", saved.Status),
		NodeID:   saved.NodeID,
		Payload: map[string]any{
			"plan_id": saved.ID,
			"mode":    saved.Mode,
			"status":  saved.Status,
		},
	})

	writeJSON(w, http.StatusCreated, saved)
}

// POST /api/revlab/targets/{id}/verifications/{planId}/approve
func (s *Server) revlabApproveVerification(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	planID := strings.TrimSpace(r.PathValue("planId"))
	if planID == "" {
		writeErr(w, http.StatusBadRequest, "planId is required")
		return
	}

	var req struct {
		ApprovedBy   string `json:"approved_by"`
		ApprovalNote string `json:"approval_note"`
		Decision     string `json:"decision"` // approve (default) | reject
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid approval JSON: "+err.Error())
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	policy, err := svc.store.GetTargetPolicy(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target policy: "+err.Error())
		return
	}

	// Always derive ApprovedBy from the authenticated request session; never
	// trust a client-supplied req.ApprovedBy string.
	actor := strings.TrimSpace(s.approver(r))
	if actor == "" {
		actor = "operator"
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	isReject := decision == "reject" || decision == "rejected"
	eventKind := "verification_approved"
	if isReject {
		eventKind = "verification_rejected"
	}

	// Atomic CAS transition: pending_approval -> approved | rejected.
	// Rejecting a pending plan is ALWAYS permitted even if the target policy
	// has been downgraded back to read_only.
	saved, transitioned, err := svc.store.TransitionVerificationPlan(
		ctx, t.ID, planID, []string{"pending_approval"},
		func(plan *revlabstore.VerificationPlan) error {
			if !isReject && !isReadOnlyVerificationMode(plan.Mode) && policy.AuthMode != "authorized_test" {
				return revlabErrf(http.StatusForbidden,
					"target %q is in %q mode; cannot approve controlled verification without auth_mode=\"authorized_test\"",
					t.ID, policy.AuthMode)
			}
			now := time.Now().UTC()
			plan.ApprovedBy = revlabCleanText(actor, 128)
			plan.ApprovalNote = strings.TrimSpace(revlabCleanText(req.ApprovalNote, 1024))
			plan.ApprovedAt = &now
			if isReject {
				plan.Status = "rejected"
			} else {
				plan.Status = "approved"
			}
			return nil
		},
	)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	if !transitioned {
		if saved == nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("verification plan %q not found", planID))
			return
		}
		writeErr(w, http.StatusConflict,
			fmt.Sprintf("verification plan %q is in %q state; only pending_approval plans can be approved or rejected", saved.ID, saved.Status))
		return
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		LineID:   saved.LineID,
		Kind:     eventKind,
		Title:    fmt.Sprintf("Verification plan %s by %s", saved.Status, saved.ApprovedBy),
		Summary:  saved.ApprovalNote,
		NodeID:   saved.NodeID,
		Payload: map[string]any{
			"plan_id":       saved.ID,
			"mode":          saved.Mode,
			"status":        saved.Status,
			"approved_by":   saved.ApprovedBy,
			"approval_note": saved.ApprovalNote,
		},
	})

	writeJSON(w, http.StatusOK, saved)
}

type revlabVerificationTrial struct {
	CaseID              string         `json:"case_id"`
	Input               map[string]any `json:"input,omitempty"`
	ClientOutcome       string         `json:"client_outcome"` // allowed | blocked | mutated | crash | error
	ServerStatus        int            `json:"server_status"`
	ServerRejected      bool           `json:"server_rejected"`
	StackMatched        bool           `json:"stack_matched"`
	CallStack           []string       `json:"call_stack,omitempty"`
	ProtectionTriggered bool           `json:"protection_triggered"`
	CrashDetected       bool           `json:"crash_detected"`
	RestoredOK          *bool          `json:"restored_ok,omitempty"`
	Notes               string         `json:"notes,omitempty"`
}

// POST /api/revlab/targets/{id}/verifications/{planId}/run
func (s *Server) revlabRunVerification(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	planID := strings.TrimSpace(r.PathValue("planId"))
	if planID == "" {
		writeErr(w, http.StatusBadRequest, "planId is required")
		return
	}

	var req struct {
		HostID          string                    `json:"host_id"`
		Arch            string                    `json:"arch"`
		CodeHex         string                    `json:"code_hex"`
		EntryAddr       string                    `json:"entry_addr"`
		Inputs          []map[string]any          `json:"inputs"`
		MaxSteps        int                       `json:"max_steps"`
		TimeoutMs       int                       `json:"timeout_ms"`
		Trials          []revlabVerificationTrial `json:"trials"`
		RestoreVerified *bool                     `json:"restore_verified"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, revlabMaxVerifyBodyBytes)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid verification run JSON: "+err.Error())
		return
	}

	ctx := r.Context()
	svc := s.revlabSvc()
	policy, err := svc.store.GetTargetPolicy(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target policy: "+err.Error())
		return
	}

	// Step 1: Atomic CAS claim (approved | draft -> running).
	// Prevents concurrent /run requests from double-executing the same plan and
	// prevents terminal plans (completed / rejected / failed) from re-running.
	claimed, transitioned, err := svc.store.TransitionVerificationPlan(
		ctx, t.ID, planID, []string{"approved", "draft"},
		func(p *revlabstore.VerificationPlan) error {
			if !isReadOnlyVerificationMode(p.Mode) {
				if policy.AuthMode != "authorized_test" {
					return revlabErrf(http.StatusForbidden,
						"target %q is in %q mode; controlled verification requires auth_mode=\"authorized_test\"",
						t.ID, policy.AuthMode)
				}
				if policy.RequireApproval && p.Status != "approved" {
					return revlabErrf(http.StatusForbidden,
						"verification plan %q has status %q; explicit operator approval (POST /api/revlab/targets/%s/verifications/%s/approve) is required before execution",
						p.ID, p.Status, t.ID, p.ID)
				}
			}
			p.Status = "running"
			return nil
		},
	)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}
	if !transitioned {
		if claimed == nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("verification plan %q not found", planID))
			return
		}
		if claimed.Status == "pending_approval" {
			writeErr(w, http.StatusForbidden,
				fmt.Sprintf("verification plan %q has status %q; explicit operator approval (POST /api/revlab/targets/%s/verifications/%s/approve) is required before execution",
					claimed.ID, claimed.Status, t.ID, claimed.ID))
			return
		}
		writeErr(w, http.StatusConflict,
			fmt.Sprintf("verification plan %q is in %q state and cannot be executed", claimed.ID, claimed.Status))
		return
	}

	plan := *claimed
	readOnly := isReadOnlyVerificationMode(plan.Mode)

	finalizePlan := func(finalStatus string) (*revlabstore.VerificationPlan, error) {
		finCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		saved, ok, tErr := svc.store.TransitionVerificationPlan(
			finCtx, t.ID, planID, []string{"running"},
			func(cur *revlabstore.VerificationPlan) error {
				cur.Status = finalStatus
				cur.Verdict = plan.Verdict
				cur.RestoreStatus = plan.RestoreStatus
				cur.Results = plan.Results
				cur.Attribution = plan.Attribution
				return nil
			},
		)
		if tErr != nil {
			return nil, tErr
		}
		if !ok || saved == nil {
			return nil, revlabErrf(http.StatusConflict, "verification plan %q left running state before completion", planID)
		}
		return saved, nil
	}

	// Step 2: Execute outside the store lock.
	if plan.Mode == "emulate_boundary" && len(req.Trials) == 0 {
		if err := s.executeBoundaryEmulation(ctx, svc, t, &plan, req.HostID, req.Arch, req.CodeHex, req.EntryAddr, req.Inputs, req.MaxSteps, req.TimeoutMs); err != nil {
			plan.Status = "failed"
			plan.Verdict = "inconclusive"
			plan.Results = map[string]any{
				"mode":  plan.Mode,
				"error": err.Error(),
			}
			_, _ = finalizePlan("failed")
			writeRevlabAPIErr(w, err)
			return
		}
	} else {
		evaluateDualSideTrials(&plan, readOnly, req.Trials, req.RestoreVerified)
	}

	// Step 3: Atomic finalize (running -> completed | failed).
	finalStatus := plan.Status
	if finalStatus != "failed" {
		finalStatus = "completed"
	}
	saved, err := finalizePlan(finalStatus)
	if err != nil {
		writeRevlabAPIErr(w, err)
		return
	}

	eventKind := "verification_completed"
	if saved.Status == "failed" {
		eventKind = "verification_failed"
	}
	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		LineID:   saved.LineID,
		Kind:     eventKind,
		Title:    fmt.Sprintf("Verification %s %s: %s", saved.Title, saved.Status, saved.Verdict),
		Summary:  fmt.Sprintf("mode=%s verdict=%s restore=%s", saved.Mode, saved.Verdict, saved.RestoreStatus),
		NodeID:   saved.NodeID,
		Payload: map[string]any{
			"plan_id":        saved.ID,
			"mode":           saved.Mode,
			"verdict":        saved.Verdict,
			"restore_status": saved.RestoreStatus,
			"status":         saved.Status,
		},
	})

	writeJSON(w, http.StatusOK, saved)
}

func revlabNormalizeEmulationArch(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "em_")
	s = strings.TrimPrefix(s, "cpu")
	switch {
	case s == "x86_64" || s == "amd64" || s == "x64":
		return "x86_64"
	case s == "x86" || s == "i386" || s == "386" || s == "i686":
		return "x86"
	case s == "arm64" || s == "aarch64" || s == "arm64e":
		return "arm64"
	case s == "arm" || s == "armnt" || s == "armv7" || s == "armeabi" || s == "armeabi-v7a" || s == "thumb":
		return "arm"
	case strings.HasPrefix(s, "mips64"):
		return "mips64"
	case strings.HasPrefix(s, "mips"):
		return "mips"
	case strings.HasPrefix(s, "riscv64"):
		return "riscv64"
	case strings.HasPrefix(s, "riscv"):
		return "riscv32"
	default:
		return ""
	}
}

func revlabInferDefaultEmulationArch(t revlabstore.TargetRecord) string {
	for _, key := range []string{"arch", "static_arch", "cpu_arch", "abi"} {
		if norm := revlabNormalizeEmulationArch(revlabMetaString(t.Meta, key)); norm != "" {
			return norm
		}
	}
	kind := strings.ToLower(strings.TrimSpace(string(t.Kind)))
	plat := strings.ToLower(strings.TrimSpace(string(t.Platform)))
	if kind == "pe" || kind == "exe" || kind == "dll" || kind == "sys" || plat == "windows" {
		return "x86_64"
	}
	return "arm64"
}

func (s *Server) executeBoundaryEmulation(
	ctx context.Context,
	svc *revlabService,
	t revlabstore.TargetRecord,
	plan *revlabstore.VerificationPlan,
	hostID, arch, codeHex, entryAddr string,
	inputs []map[string]any,
	maxSteps, timeoutMs int,
) error {
	plan.RestoreStatus = "not_needed"
	defer func() {
		if plan.Results != nil {
			plan.Results["execution_plane"] = "emulated"
			plan.Results["device_evidence"] = false
		}
		if plan.Attribution != nil {
			plan.Attribution["execution_plane"] = "emulated"
		}
	}()
	codeHex = strings.TrimSpace(codeHex)
	explicitHost := strings.TrimSpace(hostID)

	var (
		resolvedHost string
		endpoint     string
		hasHost      bool
	)
	if explicitHost != "" {
		if err := revlabValidateHostID(explicitHost); err != nil {
			return revlabErrf(http.StatusBadRequest, "%s", err.Error())
		}
		// Never silently fall back to a different host when the caller pinned
		// an explicit host_id.
		rec, ok, err := svc.store.GetHost(ctx, explicitHost)
		if err != nil {
			return err
		}
		if !ok {
			return revlabErrf(http.StatusNotFound, "revlab host %q not found", explicitHost)
		}
		if !rec.Online || strings.TrimSpace(rec.Endpoint) == "" {
			return revlabErrf(http.StatusServiceUnavailable, "revlab host %q is offline; refusing cross-host fallback", explicitHost)
		}
		ep, vErr := svc.validateHostdEndpoint(rec.Endpoint)
		if vErr != nil {
			return revlabErrf(http.StatusBadGateway, "%s", vErr.Error())
		}
		resolvedHost, endpoint, hasHost = rec.ID, ep, true
	} else {
		resolvedHost, endpoint, hasHost = svc.resolveOnlineHostd(ctx, "")
	}

	if codeHex == "" || !hasHost {
		guidance := "Provide code_hex (function machine bytes) and ensure an online revlab-hostd with Unicorn support is registered to execute offline boundary emulation."
		if codeHex == "" {
			guidance = "code_hex is empty; extract the target function bytes from IDA/Ghidra/objdump and pass code_hex + arch to run offline Unicorn boundary emulation."
		} else if !hasHost {
			guidance = "No online revlab-hostd available; start revlab-hostd with Python unicorn installed or supply observed trials directly."
		}
		plan.Status = "completed"
		plan.Verdict = "inconclusive"
		plan.Results = map[string]any{
			"mode":             "emulate_boundary",
			"offline_guidance": true,
			"message":          guidance,
		}
		plan.Attribution = map[string]any{
			"method": "offline_unicorn_boundary",
			"host":   resolvedHost,
		}
		return nil
	}

	if strings.TrimSpace(arch) == "" {
		arch = revlabInferDefaultEmulationArch(t)
	}
	if maxSteps <= 0 {
		maxSteps = 10000
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	emulReq := map[string]any{
		"arch":       arch,
		"code_hex":   codeHex,
		"entry_addr": entryAddr,
		"inputs":     inputs,
		"max_steps":  maxSteps,
		"timeout_ms": timeoutMs,
	}
	payload, _ := json.Marshal(emulReq)
	callCtx, cancel := context.WithTimeout(ctx, revlabEmulateTimeout)
	defer cancel()

	status, body, err := svc.callHostd(
		callCtx, svc.httpClient, http.MethodPost, endpoint,
		"/v1/emulate/boundary", bytes.NewReader(payload), "application/json", int64(len(payload)),
	)
	if err != nil || status == http.StatusNotFound || status == http.StatusNotImplemented {
		reason := "hostd offline or does not expose POST /v1/emulate/boundary"
		if err != nil {
			reason = err.Error()
		}
		plan.Status = "completed"
		plan.Verdict = "inconclusive"
		plan.Results = map[string]any{
			"mode":             "emulate_boundary",
			"offline_guidance": true,
			"host_id":          resolvedHost,
			"status":           status,
			"message":          "Offline Unicorn boundary emulation endpoint unavailable on hostd (" + reason + "); upgrade revlab-hostd or run Unicorn sandbox locally.",
		}
		plan.Attribution = map[string]any{
			"method": "offline_unicorn_boundary",
			"host":   resolvedHost,
		}
		return nil
	}

	var emulResp map[string]any
	if err := json.Unmarshal(body, &emulResp); err != nil || emulResp == nil {
		plan.Status = "failed"
		plan.Verdict = "inconclusive"
		plan.Results = map[string]any{
			"mode":  "emulate_boundary",
			"error": "invalid JSON from hostd /v1/emulate/boundary",
		}
		return nil
	}

	if plane, ok := emulResp["execution_plane"]; ok && plane != "emulated" {
		plan.Status = "failed"
		plan.Verdict = "inconclusive"
		plan.Results = map[string]any{"mode": "emulate_boundary", "error": "invalid execution plane"}
		return nil
	}
	emulResp["execution_plane"] = "emulated"
	crashFound := status >= 200 && status < 300 && detectBoundaryCrash(emulResp)
	plan.Status = "completed"
	if crashFound {
		plan.Verdict = "stability-logic-bug"
	} else if status >= 200 && status < 300 && completedEmulatedCases(emulResp, len(inputs)) {
		plan.Verdict = "pass"
	} else {
		plan.Verdict = "inconclusive"
	}
	plan.Results = map[string]any{
		"mode":           "emulate_boundary",
		"host_id":        resolvedHost,
		"arch":           arch,
		"http_status":    status,
		"crash_detected": crashFound,
		"hostd_response": emulResp,
	}
	plan.Attribution = map[string]any{
		"method": "offline_unicorn_boundary",
		"host":   resolvedHost,
		"arch":   arch,
	}
	return nil
}

// A successful transport or an empty output is not evidence that a vector ran.
func completedEmulatedCases(resp map[string]any, expected int) bool {
	if resp["ok"] != true || resp["execution_plane"] != "emulated" {
		return false
	}
	cases, ok := resp["cases"].([]any)
	if !ok || len(cases) == 0 || expected > 0 && len(cases) != expected {
		return false
	}
	for _, raw := range cases {
		v, ok := raw.(map[string]any)
		if !ok || v["fault"] != false {
			return false
		}
		steps, ok := v["steps"].(float64)
		if !ok || steps <= 0 || steps != float64(int64(steps)) {
			return false
		}
		if err, ok := v["error"]; ok && err != "" {
			return false
		}
	}
	return true
}

func detectBoundaryCrash(resp map[string]any) bool {
	if b, _ := resp["crash_detected"].(bool); b {
		return true
	}
	if b, _ := resp["fault"].(bool); b {
		return true
	}
	checkStr := func(s string) bool {
		l := strings.ToLower(s)
		return strings.Contains(l, "unmapped") ||
			strings.Contains(l, "crash") ||
			strings.Contains(l, "sigsegv") ||
			strings.Contains(l, "div_zero") ||
			strings.Contains(l, "division by zero") ||
			strings.Contains(l, "uc_err_") ||
			strings.Contains(l, "exception") ||
			strings.Contains(l, "fault")
	}
	if errStr, _ := resp["error"].(string); checkStr(errStr) {
		return true
	}
	if cases, ok := resp["cases"].([]any); ok {
		for _, item := range cases {
			m, _ := item.(map[string]any)
			if m == nil {
				continue
			}
			if b, _ := m["crashed"].(bool); b {
				return true
			}
			if b, _ := m["crash_detected"].(bool); b {
				return true
			}
			if s, _ := m["error"].(string); checkStr(s) {
				return true
			}
			if s, _ := m["status"].(string); checkStr(s) {
				return true
			}
		}
	}
	if results, ok := resp["results"].([]any); ok {
		for _, item := range results {
			m, _ := item.(map[string]any)
			if m == nil {
				continue
			}
			if b, _ := m["crashed"].(bool); b {
				return true
			}
			if s, _ := m["error"].(string); checkStr(s) {
				return true
			}
		}
	}
	return false
}

// evaluateDualSideTrials computes a strictly call-stack-attributed dual-side
// verdict and verifies restoration state for controlled tests.
func evaluateDualSideTrials(
	plan *revlabstore.VerificationPlan,
	readOnly bool,
	trials []revlabVerificationTrial,
	restoreVerified *bool,
) {
	var (
		totalTrials         = len(trials)
		stackMatchedCount   = 0
		unmatchedCount      = 0
		crashCount          = 0
		protectionCount     = 0
		clientTrustFlaws    = 0
		serverRejectedCnt   = 0
		restoreAllConfirmed = true
		restoreAnyExplicit  = false
		restoreFailed       = false
		matchedCaseIDs      = make([]string, 0)
		unmatchedCaseIDs    = make([]string, 0)
	)

	for i, tr := range trials {
		caseID := firstNonEmpty(strings.TrimSpace(tr.CaseID), fmt.Sprintf("trial-%d", i+1))
		if tr.CrashDetected || strings.EqualFold(strings.TrimSpace(tr.ClientOutcome), "crash") {
			crashCount++
		}
		if tr.ProtectionTriggered {
			protectionCount++
		}
		if tr.RestoredOK != nil {
			restoreAnyExplicit = true
			if !*tr.RestoredOK {
				restoreFailed = true
				restoreAllConfirmed = false
			}
		} else {
			restoreAllConfirmed = false
		}

		// STRICT CALL-STACK ATTRIBUTION: never attribute a network response to
		// this verification path unless stack_matched == true.
		if !tr.StackMatched {
			unmatchedCount++
			unmatchedCaseIDs = append(unmatchedCaseIDs, caseID)
			continue
		}
		stackMatchedCount++
		matchedCaseIDs = append(matchedCaseIDs, caseID)

		rejected := tr.ServerRejected || tr.ServerStatus >= 400
		if rejected {
			serverRejectedCnt++
		} else {
			outcome := strings.ToLower(strings.TrimSpace(tr.ClientOutcome))
			acceptedByServer := tr.ServerStatus >= 200 && tr.ServerStatus < 300
			if acceptedByServer || (tr.ServerStatus == 0 && (outcome == "allowed" || outcome == "mutated" || outcome == "accepted")) {
				clientTrustFlaws++
			}
		}
	}

	if restoreVerified != nil {
		restoreAnyExplicit = true
		if !*restoreVerified {
			restoreFailed = true
		} else if !restoreFailed {
			restoreAllConfirmed = true
		}
	}

	verdict := "inconclusive"
	reason := "no trials recorded"
	switch {
	case crashCount > 0:
		verdict = "stability-logic-bug"
		reason = fmt.Sprintf("detected %d crash/fault trial(s) during verification", crashCount)
	case protectionCount > 0:
		verdict = "protection-triggered"
		reason = fmt.Sprintf("anti-tamper or runtime protection triggered in %d trial(s)", protectionCount)
	case totalTrials == 0:
		verdict = "inconclusive"
		reason = "no observed trials submitted"
	case stackMatchedCount == 0:
		verdict = "inconclusive"
		reason = fmt.Sprintf("all %d trial(s) lacked call-stack attribution (stack_matched=false); refusing to attribute concurrent network traffic", unmatchedCount)
	case clientTrustFlaws > 0:
		verdict = "client-trust-flaw"
		reason = fmt.Sprintf("%d call-stack-attributed trial(s) were accepted by server without rejection", clientTrustFlaws)
	case serverRejectedCnt == stackMatchedCount && stackMatchedCount > 0:
		verdict = "server-authoritative"
		reason = fmt.Sprintf("all %d call-stack-attributed trial(s) were rejected by server", serverRejectedCnt)
	default:
		verdict = "inconclusive"
		reason = "mixed or incomplete server outcomes across call-stack-attributed trials"
	}

	if readOnly {
		plan.RestoreStatus = "not_needed"
	} else {
		switch {
		case restoreFailed:
			plan.RestoreStatus = "failed"
		case restoreAnyExplicit && restoreAllConfirmed:
			plan.RestoreStatus = "verified"
		default:
			plan.RestoreStatus = "pending"
		}
	}

	plan.Status = "completed"
	plan.Verdict = verdict
	plan.Results = map[string]any{
		"total_trials":           totalTrials,
		"stack_matched_trials":   stackMatchedCount,
		"unmatched_trials":       unmatchedCount,
		"crash_count":            crashCount,
		"protection_count":       protectionCount,
		"client_trust_flaws":     clientTrustFlaws,
		"server_rejected_trials": serverRejectedCnt,
		"trials":                 trials,
	}
	plan.Attribution = map[string]any{
		"strict_call_stack_required": true,
		"matched_case_ids":           matchedCaseIDs,
		"unattributed_case_ids":      unmatchedCaseIDs,
		"reason":                     reason,
	}
}
