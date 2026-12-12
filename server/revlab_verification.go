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

	planID := strings.TrimSpace(revlabCleanText(req.ID, 128))
	if planID == "" {
		planID = "vplan-" + randomHex(6)
	}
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
	plan, found, err := svc.store.GetVerificationPlan(ctx, t.ID, planID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load verification plan: "+err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("verification plan %q not found", planID))
		return
	}

	policy, err := svc.store.GetTargetPolicy(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target policy: "+err.Error())
		return
	}
	if !isReadOnlyVerificationMode(plan.Mode) && policy.AuthMode != "authorized_test" {
		writeErr(w, http.StatusForbidden,
			fmt.Sprintf("target %q is in %q mode; cannot approve controlled verification without auth_mode=\"authorized_test\"", t.ID, policy.AuthMode))
		return
	}

	now := time.Now().UTC()
	plan.ApprovedBy = strings.TrimSpace(revlabCleanText(firstNonEmpty(req.ApprovedBy, "operator"), 128))
	plan.ApprovalNote = strings.TrimSpace(revlabCleanText(req.ApprovalNote, 1024))
	plan.ApprovedAt = &now

	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	eventKind := "verification_approved"
	if decision == "reject" || decision == "rejected" {
		plan.Status = "rejected"
		eventKind = "verification_rejected"
	} else {
		plan.Status = "approved"
	}

	saved, err := svc.store.UpsertVerificationPlan(ctx, plan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save verification approval: "+err.Error())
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
	plan, found, err := svc.store.GetVerificationPlan(ctx, t.ID, planID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load verification plan: "+err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("verification plan %q not found", planID))
		return
	}

	policy, err := svc.store.GetTargetPolicy(ctx, t.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load target policy: "+err.Error())
		return
	}

	readOnly := isReadOnlyVerificationMode(plan.Mode)
	if !readOnly {
		if policy.AuthMode != "authorized_test" {
			writeErr(w, http.StatusForbidden,
				fmt.Sprintf("target %q is in %q mode; controlled verification requires auth_mode=\"authorized_test\"", t.ID, policy.AuthMode))
			return
		}
		if policy.RequireApproval && plan.Status != "approved" {
			writeErr(w, http.StatusForbidden,
				fmt.Sprintf("verification plan %q has status %q; explicit operator approval (POST /api/revlab/targets/%s/verifications/%s/approve) is required before execution",
					plan.ID, plan.Status, t.ID, plan.ID))
			return
		}
	}

	if plan.Mode == "emulate_boundary" && len(req.Trials) == 0 {
		s.executeBoundaryEmulation(ctx, svc, &plan, req.HostID, req.Arch, req.CodeHex, req.EntryAddr, req.Inputs, req.MaxSteps, req.TimeoutMs)
	} else {
		evaluateDualSideTrials(&plan, readOnly, req.Trials, req.RestoreVerified)
	}

	saved, err := svc.store.UpsertVerificationPlan(ctx, plan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "persist verification result: "+err.Error())
		return
	}

	s.revlabEmitEvent(ctx, revlabstore.TimelineEvent{
		TargetID: t.ID,
		LineID:   saved.LineID,
		Kind:     "verification_completed",
		Title:    fmt.Sprintf("Verification %s completed: %s", saved.Title, saved.Verdict),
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

func (s *Server) executeBoundaryEmulation(
	ctx context.Context,
	svc *revlabService,
	plan *revlabstore.VerificationPlan,
	hostID, arch, codeHex, entryAddr string,
	inputs []map[string]any,
	maxSteps, timeoutMs int,
) {
	plan.RestoreStatus = "not_needed"
	codeHex = strings.TrimSpace(codeHex)
	resolvedHost, endpoint, hasHost := svc.resolveOnlineHostd(ctx, strings.TrimSpace(hostID))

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
		return
	}

	if strings.TrimSpace(arch) == "" {
		arch = "arm64"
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
		return
	}

	var emulResp map[string]any
	if err := json.Unmarshal(body, &emulResp); err != nil {
		plan.Status = "failed"
		plan.Verdict = "inconclusive"
		plan.Results = map[string]any{
			"mode":  "emulate_boundary",
			"error": "invalid JSON from hostd /v1/emulate/boundary: " + err.Error(),
		}
		return
	}

	crashFound := detectBoundaryCrash(emulResp)
	plan.Status = "completed"
	if crashFound {
		plan.Verdict = "stability-logic-bug"
	} else if status >= 200 && status < 300 {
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
