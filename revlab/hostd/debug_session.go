package hostd

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxDebugSessions    = 8
	defaultDebugSessionIdleTTL = 10 * time.Minute
	defaultDebugExecTimeout    = 15 * time.Second
	maxDebugExecTimeout        = 30 * time.Second
	maxDebugExecOutputBytes    = 64 << 10
	debugStartupTimeout        = 10 * time.Second

	headerRevlabTargetID  = "X-Revlab-Target-ID"
	headerRevlabProjectID = "X-Revlab-Project-ID"
	headerRevlabActor     = "X-Revlab-Actor"
)

var (
	errDebugSessionNotFound   = errors.New("debug session not found")
	errDebugSessionLimit      = errors.New("maximum concurrent debug sessions reached")
	errDebugSessionClosed     = errors.New("debug session is closed")
	errDebugOwnershipMismatch = errors.New("debug session ownership mismatch")
	errDebugSessionDesynced   = errors.New("debug session desynced and closed")

	reDebugSessionID = regexp.MustCompile(`^dbg-[0-9a-f]{16}$`)
	reLLDBRegLine    = regexp.MustCompile(`^\s*([a-zA-Z][a-zA-Z0-9_]{1,10})\s*=\s*(0x[0-9a-fA-F]+)`)
	reCDBRegPair     = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9]{1,7})=([0-9a-fA-F]{8,16})\b`)
	reFrameLine      = regexp.MustCompile(`^\s*\*?\s*(?:frame #\d+:|#\d+\s|[0-9a-fA-F]{2}\s+[0-9a-fA-F]{8,16})`)
)

// DebugSessionOwnership captures the immutable ownership tuple of a debug session.
type DebugSessionOwnership struct {
	TargetID  string
	ProjectID string
	Actor     string
}

func (o DebugSessionOwnership) normalized() DebugSessionOwnership {
	return DebugSessionOwnership{
		TargetID:  strings.TrimSpace(o.TargetID),
		ProjectID: strings.TrimSpace(o.ProjectID),
		Actor:     strings.TrimSpace(o.Actor),
	}
}

func (o DebugSessionOwnership) validate() error {
	for name, val := range map[string]string{
		"owner_target_id":  o.TargetID,
		"owner_project_id": o.ProjectID,
		"owner_actor":      o.Actor,
	} {
		if len(val) > 128 {
			return fmt.Errorf("%s exceeds maximum length of 128 characters", name)
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return fmt.Errorf("%s contains forbidden control characters", name)
		}
	}
	return nil
}

func (o DebugSessionOwnership) matchesFilter(filter DebugSessionOwnership) bool {
	if filter.TargetID != "" && o.TargetID != filter.TargetID {
		return false
	}
	if filter.ProjectID != "" && o.ProjectID != filter.ProjectID {
		return false
	}
	if filter.Actor != "" && o.Actor != filter.Actor {
		return false
	}
	return true
}

// DebugSessionSpec describes how to launch a managed debugger session.
type DebugSessionSpec struct {
	Backend        string // "lldb" | "cdb"
	DebuggerBin    string
	BinaryPath     string
	PID            int
	OwnerTargetID  string
	OwnerProjectID string
	OwnerActor     string
	PermissionMode string // "observe" (default) | "control"
}

// DebugSessionRunner is the backend process abstraction for an interactive
// debugger session. Production uses a persistent lldb/cdb child process;
// tests may inject a deterministic runner via Config.DebugSessionFactory.
type DebugSessionRunner interface {
	InitialOutput() string
	Exec(ctx context.Context, command string) (output string, truncated bool, err error)
	Close() error
}

// DebugSessionFactory creates an interactive DebugSessionRunner for spec.
type DebugSessionFactory func(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error)

// DebugSessionCreateRequest is the body of POST /v1/debug/sessions.
type DebugSessionCreateRequest struct {
	BinaryPath     string `json:"binary_path,omitempty"`
	TaskID         string `json:"task_id,omitempty"`
	RelPath        string `json:"rel_path,omitempty"`
	PID            int    `json:"pid,omitempty"`
	Backend        string `json:"backend,omitempty"` // "" (auto) | "lldb" | "cdb"
	OwnerTargetID  string `json:"owner_target_id,omitempty"`
	OwnerProjectID string `json:"owner_project_id,omitempty"`
	OwnerActor     string `json:"owner_actor,omitempty"`
	PermissionMode string `json:"permission_mode,omitempty"` // "observe" (default) | "control"
}

// CreateDebugSessionRequest aliases DebugSessionCreateRequest.
type CreateDebugSessionRequest = DebugSessionCreateRequest

// DebugSessionInfo summarizes one active managed debugger session.
type DebugSessionInfo struct {
	SessionID      string `json:"session_id"`
	Backend        string `json:"backend"`
	State          string `json:"state"`
	Target         string `json:"target,omitempty"`
	PID            int    `json:"pid,omitempty"`
	OwnerTargetID  string `json:"owner_target_id,omitempty"`
	OwnerProjectID string `json:"owner_project_id,omitempty"`
	OwnerActor     string `json:"owner_actor,omitempty"`
	PermissionMode string `json:"permission_mode,omitempty"`
	CreatedAt      string `json:"created_at"`
	LastUsedAt     string `json:"last_used_at"`
	InitialOutput  string `json:"initial_output,omitempty"`
}

// DebugSession aliases DebugSessionInfo.
type DebugSession = DebugSessionInfo

// DebugSessionCreateResponse is returned by POST /v1/debug/sessions.
type DebugSessionCreateResponse struct {
	OK bool `json:"ok"`
	DebugSessionInfo
}

// DebugSessionListResponse is returned by GET /v1/debug/sessions.
type DebugSessionListResponse struct {
	OK          bool               `json:"ok"`
	Sessions    []DebugSessionInfo `json:"sessions"`
	Count       int                `json:"count"`
	MaxSessions int                `json:"max_sessions"`
}

// DebugSessionExecRequest is the body of POST /v1/debug/sessions/{id}/exec.
type DebugSessionExecRequest struct {
	Command        string `json:"command"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`
	OwnerTargetID  string `json:"owner_target_id,omitempty"`
	OwnerProjectID string `json:"owner_project_id,omitempty"`
	OwnerActor     string `json:"owner_actor,omitempty"`
}

// DebugSessionExecResponse is returned by POST /v1/debug/sessions/{id}/exec.
type DebugSessionExecResponse struct {
	OK             bool              `json:"ok"`
	SessionID      string            `json:"session_id"`
	Backend        string            `json:"backend"`
	PermissionMode string            `json:"permission_mode,omitempty"`
	Command        string            `json:"command"`
	Output         string            `json:"output"`
	Truncated      bool              `json:"truncated,omitempty"`
	DurationMs     int64             `json:"duration_ms"`
	Registers      map[string]string `json:"registers,omitempty"`
	Frames         []string          `json:"frames,omitempty"`
	State          string            `json:"state"`
}

type managedDebugSession struct {
	// Immutable metadata set at creation time.
	id             string
	backend        string
	target         string
	pid            int
	owner          DebugSessionOwnership
	permissionMode string
	createdAt      time.Time
	initialOutput  string

	mu         sync.Mutex // serializes Exec/Close and protects state/lastUsedAt/closed
	state      string
	lastUsedAt time.Time
	closed     bool
	runner     DebugSessionRunner
}

func (ms *managedDebugSession) snapshotLocked() DebugSessionInfo {
	return DebugSessionInfo{
		SessionID:      ms.id,
		Backend:        ms.backend,
		State:          ms.state,
		Target:         ms.target,
		PID:            ms.pid,
		OwnerTargetID:  ms.owner.TargetID,
		OwnerProjectID: ms.owner.ProjectID,
		OwnerActor:     ms.owner.Actor,
		PermissionMode: ms.permissionMode,
		CreatedAt:      ms.createdAt.UTC().Format(time.RFC3339),
		LastUsedAt:     ms.lastUsedAt.UTC().Format(time.RFC3339),
	}
}

func (ms *managedDebugSession) matchesOwner(caller DebugSessionOwnership) bool {
	c := caller.normalized()
	return ms.owner.TargetID == c.TargetID &&
		ms.owner.ProjectID == c.ProjectID &&
		ms.owner.Actor == c.Actor
}

// DebugSessionManager manages bounded, thread-safe interactive read-only
// debugger sessions with an idle TTL auto-reaper and clean CloseAll shutdown.
type DebugSessionManager struct {
	maxSessions int
	idleTTL     time.Duration
	factory     DebugSessionFactory
	nowFn       func() time.Time

	mu       sync.Mutex
	sessions map[string]*managedDebugSession
	closed   bool

	stopOnce sync.Once
	stopCh   chan struct{}
	reaperWG sync.WaitGroup
}

// NewDebugSessionManager constructs a DebugSessionManager and starts its
// background idle-TTL reaper goroutine.
func NewDebugSessionManager(maxSessions int, idleTTL time.Duration, factory DebugSessionFactory) *DebugSessionManager {
	if maxSessions <= 0 {
		maxSessions = defaultMaxDebugSessions
	}
	if idleTTL <= 0 {
		idleTTL = defaultDebugSessionIdleTTL
	}
	if factory == nil {
		factory = startInteractiveDebugger
	}
	m := &DebugSessionManager{
		maxSessions: maxSessions,
		idleTTL:     idleTTL,
		factory:     factory,
		nowFn:       time.Now,
		sessions:    make(map[string]*managedDebugSession),
		stopCh:      make(chan struct{}),
	}
	interval := idleTTL / 2
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	m.reaperWG.Add(1)
	go m.reapLoop(interval)
	return m
}

func (m *DebugSessionManager) reapLoop(interval time.Duration) {
	defer m.reaperWG.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.ReapIdle(m.nowFn())
		}
	}
}

// ReapIdle closes and removes all sessions idle longer than idleTTL.
func (m *DebugSessionManager) ReapIdle(now time.Time) int {
	var expired []*managedDebugSession
	m.mu.Lock()
	for id, sess := range m.sessions {
		sess.mu.Lock()
		idle := now.Sub(sess.lastUsedAt)
		if idle >= m.idleTTL {
			sess.closed = true
			sess.state = "closed"
			delete(m.sessions, id)
			expired = append(expired, sess)
		}
		sess.mu.Unlock()
	}
	m.mu.Unlock()

	for _, sess := range expired {
		_ = sess.runner.Close()
	}
	return len(expired)
}

// Create spawns a new managed debugger session if under maxSessions.
func (m *DebugSessionManager) Create(ctx context.Context, spec DebugSessionSpec) (DebugSessionInfo, error) {
	m.ReapIdle(m.nowFn())

	permMode, err := NormalizeDebugPermissionMode(spec.PermissionMode)
	if err != nil {
		return DebugSessionInfo{}, err
	}
	owner := DebugSessionOwnership{
		TargetID:  spec.OwnerTargetID,
		ProjectID: spec.OwnerProjectID,
		Actor:     spec.OwnerActor,
	}.normalized()
	if err := owner.validate(); err != nil {
		return DebugSessionInfo{}, err
	}
	spec.PermissionMode = permMode
	spec.OwnerTargetID = owner.TargetID
	spec.OwnerProjectID = owner.ProjectID
	spec.OwnerActor = owner.Actor

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return DebugSessionInfo{}, errDebugSessionClosed
	}
	if len(m.sessions) >= m.maxSessions {
		m.mu.Unlock()
		return DebugSessionInfo{}, fmt.Errorf("%w (max %d)", errDebugSessionLimit, m.maxSessions)
	}
	m.mu.Unlock()

	runner, err := m.factory(ctx, spec)
	if err != nil {
		return DebugSessionInfo{}, err
	}

	now := m.nowFn()
	id := newDebugSessionID()
	state := "ready"
	target := spec.BinaryPath
	if spec.PID > 0 {
		state = "attached"
		if target == "" {
			target = "pid:" + strconv.Itoa(spec.PID)
		}
	}
	initOut := truncateStr(runner.InitialOutput(), 8192)

	sess := &managedDebugSession{
		id:             id,
		backend:        spec.Backend,
		target:         target,
		pid:            spec.PID,
		owner:          owner,
		permissionMode: permMode,
		createdAt:      now,
		lastUsedAt:     now,
		state:          state,
		initialOutput:  initOut,
		runner:         runner,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = runner.Close()
		return DebugSessionInfo{}, errDebugSessionClosed
	}
	if len(m.sessions) >= m.maxSessions {
		m.mu.Unlock()
		_ = runner.Close()
		return DebugSessionInfo{}, fmt.Errorf("%w (max %d)", errDebugSessionLimit, m.maxSessions)
	}
	m.sessions[id] = sess
	info := sess.snapshotLocked()
	info.InitialOutput = initOut
	m.mu.Unlock()

	return info, nil
}

// List returns active managed debugger sessions sorted by creation time.
func (m *DebugSessionManager) List() []DebugSessionInfo {
	return m.ListFiltered(DebugSessionOwnership{})
}

// ListFiltered returns active managed debugger sessions matching all non-empty
// ownership filter fields, sorted by creation time.
func (m *DebugSessionManager) ListFiltered(filter DebugSessionOwnership) []DebugSessionInfo {
	m.ReapIdle(m.nowFn())
	f := filter.normalized()
	m.mu.Lock()
	out := make([]DebugSessionInfo, 0, len(m.sessions))
	for _, sess := range m.sessions {
		if !sess.owner.matchesFilter(f) {
			continue
		}
		sess.mu.Lock()
		if !sess.closed {
			out = append(out, sess.snapshotLocked())
		}
		sess.mu.Unlock()
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].SessionID < out[j].SessionID
	})
	return out
}

// Exec validates command through the session's permission-mode allowlist and
// executes it inside the persistent session (for unscoped sessions).
func (m *DebugSessionManager) Exec(ctx context.Context, sessionID, command string) (DebugSessionExecResponse, error) {
	return m.ExecWithOwnership(ctx, sessionID, command, DebugSessionOwnership{})
}

// ExecWithOwnership verifies immutable session ownership, validates command
// against the session's permission mode ("observe" vs "control"), and executes
// it inside the persistent session. On timeout or context cancellation, the
// session is immediately marked desynced/closed and its underlying debugger
// process is terminated to prevent stale output from leaking into future calls.
func (m *DebugSessionManager) ExecWithOwnership(ctx context.Context, sessionID, command string, owner DebugSessionOwnership) (DebugSessionExecResponse, error) {
	m.ReapIdle(m.nowFn())

	m.mu.Lock()
	sess, ok := m.sessions[sessionID]
	m.mu.Unlock()
	if !ok {
		return DebugSessionExecResponse{}, errDebugSessionNotFound
	}
	if !sess.matchesOwner(owner) {
		return DebugSessionExecResponse{}, fmt.Errorf("%w: caller does not own debug session %s", errDebugOwnershipMismatch, sessionID)
	}

	if err := validateDebuggerCommandForMode(sess.backend, command, sess.permissionMode); err != nil {
		return DebugSessionExecResponse{}, err
	}

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return DebugSessionExecResponse{}, errDebugSessionNotFound
	}

	start := time.Now()
	out, truncated, err := sess.runner.Exec(ctx, command)
	durMs := time.Since(start).Milliseconds()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
			// Mark session desynced & closed while holding sess.mu, then unlock
			// before acquiring m.mu (preserves m.mu -> sess.mu lock hierarchy).
			sess.closed = true
			sess.state = "desynced"
			sess.mu.Unlock()

			m.mu.Lock()
			if cur, exists := m.sessions[sessionID]; exists && cur == sess {
				delete(m.sessions, sessionID)
			}
			m.mu.Unlock()

			_ = sess.runner.Close()
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return DebugSessionExecResponse{}, fmt.Errorf("debug command timed out; %w (session %s terminated to prevent stream desync): %w", errDebugSessionDesynced, sess.id, err)
			}
			return DebugSessionExecResponse{}, fmt.Errorf("debug command canceled; %w (session %s terminated to prevent stream desync): %w", errDebugSessionDesynced, sess.id, err)
		}
		sess.mu.Unlock()
		return DebugSessionExecResponse{}, err
	}

	sess.lastUsedAt = m.nowFn()
	if strings.HasPrefix(strings.TrimSpace(command), "process attach") {
		sess.state = "attached"
	}
	state := sess.state
	sess.mu.Unlock()

	regs, frames := parseDebugExecSummary(out)
	return DebugSessionExecResponse{
		OK:             true,
		SessionID:      sess.id,
		Backend:        sess.backend,
		PermissionMode: sess.permissionMode,
		Command:        command,
		Output:         out,
		Truncated:      truncated,
		DurationMs:     durMs,
		Registers:      regs,
		Frames:         frames,
		State:          state,
	}, nil
}

// Close terminates and removes a single debug session (for unscoped sessions).
func (m *DebugSessionManager) Close(sessionID string) error {
	return m.CloseWithOwnership(sessionID, DebugSessionOwnership{})
}

// CloseWithOwnership verifies immutable ownership and terminates/removes a
// single debug session.
func (m *DebugSessionManager) CloseWithOwnership(sessionID string, owner DebugSessionOwnership) error {
	m.mu.Lock()
	sess, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return errDebugSessionNotFound
	}
	if !sess.matchesOwner(owner) {
		m.mu.Unlock()
		return fmt.Errorf("%w: caller does not own debug session %s", errDebugOwnershipMismatch, sessionID)
	}
	delete(m.sessions, sessionID)
	m.mu.Unlock()

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return nil
	}
	sess.closed = true
	sess.state = "closed"
	sess.mu.Unlock()

	return sess.runner.Close()
}

// CloseAll stops the background reaper and cleanly terminates every active
// debug session. Safe to call multiple times.
func (m *DebugSessionManager) CloseAll() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	m.reaperWG.Wait()

	m.mu.Lock()
	m.closed = true
	all := make([]*managedDebugSession, 0, len(m.sessions))
	for id, sess := range m.sessions {
		delete(m.sessions, id)
		all = append(all, sess)
	}
	m.mu.Unlock()

	for _, sess := range all {
		sess.mu.Lock()
		already := sess.closed
		sess.closed = true
		sess.state = "closed"
		sess.mu.Unlock()
		if !already {
			_ = sess.runner.Close()
		}
	}
}

func validateDebuggerCommand(backend, command string) error {
	return validateDebuggerCommandForMode(backend, command, DebugPermissionControl)
}

func validateDebuggerCommandForMode(backend, command, permissionMode string) error {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "cdb":
		return ValidateCDBCommandForMode(command, permissionMode)
	default:
		return ValidateLLDBCommandForMode(command, permissionMode)
	}
}

func newDebugSessionID() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return "dbg-" + hex.EncodeToString(raw[:])
}

func parseDebugExecSummary(output string) (map[string]string, []string) {
	regs := make(map[string]string)
	var frames []string
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if len(frames) < 16 && reFrameLine.MatchString(line) {
			frames = append(frames, truncateStr(trimmed, 240))
		}
		if len(regs) < 32 {
			if m := reLLDBRegLine.FindStringSubmatch(line); len(m) == 3 {
				regs[m[1]] = m[2]
				continue
			}
			for _, m := range reCDBRegPair.FindAllStringSubmatch(line, -1) {
				if len(m) == 3 && len(regs) < 32 {
					regs[strings.ToLower(m[1])] = "0x" + strings.ToLower(m[2])
				}
			}
		}
	}
	if len(regs) == 0 {
		regs = nil
	}
	return regs, frames
}

// ---------- Interactive Subprocess Runner (LLDB / CDB) ----------

type interactiveDebuggerRunner struct {
	backend string
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	pipeR   *io.PipeReader
	lines   chan string
	initOut string

	closeOnce sync.Once
	stopCh    chan struct{}
	doneCh    chan struct{}
	scanDone  chan struct{}
}

func startInteractiveDebugger(ctx context.Context, spec DebugSessionSpec) (DebugSessionRunner, error) {
	if strings.TrimSpace(spec.DebuggerBin) == "" {
		return nil, fmt.Errorf("%s binary not configured", spec.Backend)
	}
	var args []string
	switch spec.Backend {
	case "cdb":
		if spec.PID > 0 {
			args = []string{"-p", strconv.Itoa(spec.PID)}
		} else if spec.BinaryPath != "" {
			args = []string{spec.BinaryPath}
		}
	default:
		args = []string{"--no-lldbinit"}
		if spec.BinaryPath != "" {
			args = append(args, spec.BinaryPath)
		}
	}

	// The session outlives the create request. Close owns termination;
	// configureProcessTree installs Cancel, which requires CommandContext.
	cmd := exec.CommandContext(context.WithoutCancel(ctx), spec.DebuggerBin, args...)
	configureProcessTree(cmd)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create debugger stdin pipe: %w", err)
	}
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("start %s: %w", spec.Backend, err)
	}

	r := &interactiveDebuggerRunner{
		backend:  spec.Backend,
		cmd:      cmd,
		stdin:    stdinPipe,
		pipeR:    pr,
		lines:    make(chan string, 256),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		scanDone: make(chan struct{}),
	}

	go func() {
		_ = cmd.Wait()
		_ = pw.Close()
		close(r.doneCh)
	}()

	go func() {
		defer close(r.scanDone)
		defer close(r.lines)
		defer pr.Close()
		scanLinesToChannel(pr, r.lines, r.stopCh, r.doneCh)
	}()

	// Synchronize startup banner with a read-only sentinel probe.
	startCtx, cancel := context.WithTimeout(ctx, debugStartupTimeout)
	defer cancel()
	initOut, _, err := r.sendSentinelOnly(startCtx)
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("%s failed during initialization: %w", spec.Backend, err)
	}
	r.initOut = initOut

	// If PID was requested on LLDB, attach immediately using the validated command.
	if spec.Backend == "lldb" && spec.PID > 0 {
		attachCmd := fmt.Sprintf("process attach --pid %d", spec.PID)
		attachOut, _, attachErr := r.Exec(startCtx, attachCmd)
		if attachErr != nil {
			_ = r.Close()
			return nil, fmt.Errorf("lldb attach pid %d failed: %w", spec.PID, attachErr)
		}
		if attachOut != "" {
			if r.initOut != "" {
				r.initOut += "\n"
			}
			r.initOut += attachOut
		}
	}

	return r, nil
}

func (r *interactiveDebuggerRunner) InitialOutput() string {
	return r.initOut
}

func (r *interactiveDebuggerRunner) sentinelCommand(marker string) string {
	if r.backend == "cdb" {
		return ".echo " + marker
	}
	return "help " + marker
}

func (r *interactiveDebuggerRunner) sendSentinelOnly(ctx context.Context) (string, bool, error) {
	marker := "__REVLAB_DBG_SYNC_" + newDebugSessionID() + "__"
	if _, err := io.WriteString(r.stdin, r.sentinelCommand(marker)+"\n"); err != nil {
		return "", false, err
	}
	return r.readUntilMarker(ctx, marker)
}

func (r *interactiveDebuggerRunner) Exec(ctx context.Context, command string) (string, bool, error) {
	marker := "__REVLAB_DBG_END_" + newDebugSessionID() + "__"
	wire := command + "\n" + r.sentinelCommand(marker) + "\n"
	if _, err := io.WriteString(r.stdin, wire); err != nil {
		return "", false, fmt.Errorf("write debugger command: %w", err)
	}
	return r.readUntilMarker(ctx, marker)
}

func (r *interactiveDebuggerRunner) readUntilMarker(ctx context.Context, marker string) (string, bool, error) {
	var buf strings.Builder
	truncated := false
	for {
		select {
		case <-ctx.Done():
			return buf.String(), truncated, ctx.Err()
		case line, ok := <-r.lines:
			if !ok {
				if buf.Len() > 0 {
					return strings.TrimSpace(buf.String()), truncated, nil
				}
				return "", truncated, errors.New("debugger process exited unexpectedly")
			}
			if strings.Contains(line, marker) {
				return strings.TrimSpace(buf.String()), truncated, nil
			}
			// Filter echoed LLDB prompt prefix if standalone.
			clean := strings.TrimPrefix(line, "(lldb) ")
			if strings.Contains(clean, marker) {
				return strings.TrimSpace(buf.String()), truncated, nil
			}
			if !truncated {
				if buf.Len()+len(clean)+1 > maxDebugExecOutputBytes {
					remaining := maxDebugExecOutputBytes - buf.Len()
					if remaining > 0 && remaining <= len(clean) {
						buf.WriteString(clean[:remaining])
					}
					truncated = true
				} else {
					if buf.Len() > 0 {
						buf.WriteByte('\n')
					}
					buf.WriteString(clean)
				}
			}
		}
	}
}

func scanLinesToChannel(r io.Reader, ch chan<- string, stopCh, doneCh <-chan struct{}) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 256*1024)
	for scanner.Scan() {
		line := scanner.Text()
		select {
		case ch <- line:
		case <-stopCh:
			return
		case <-doneCh:
			return
		}
	}
}

func (r *interactiveDebuggerRunner) Close() error {
	r.closeOnce.Do(func() {
		if r.stopCh != nil {
			close(r.stopCh)
		}
		if r.stdin != nil {
			quitCmd := "quit\n"
			if r.backend == "cdb" {
				quitCmd = "q\n"
			}
			_, _ = io.WriteString(r.stdin, quitCmd)
			_ = r.stdin.Close()
		}
		if r.pipeR != nil {
			_ = r.pipeR.Close()
		}
		select {
		case <-r.doneCh:
		case <-time.After(1500 * time.Millisecond):
			if r.cmd != nil && r.cmd.Cancel != nil {
				_ = r.cmd.Cancel()
			} else if r.cmd != nil && r.cmd.Process != nil {
				_ = r.cmd.Process.Kill()
			}
			select {
			case <-r.doneCh:
			case <-time.After(1500 * time.Millisecond):
			}
		}
		if r.scanDone != nil {
			select {
			case <-r.scanDone:
			case <-time.After(1500 * time.Millisecond):
			}
		}
	})
	return nil
}

// ---------- Server Integration & HTTP Handlers ----------

func (s *Server) resolveDebuggerBackend(requested string) (backend, binPath string, err error) {
	snap := s.Snapshot()
	req := strings.ToLower(strings.TrimSpace(requested))
	lldbBin := strings.TrimSpace(snap.ToolPaths["lldb"])
	cdbBin := firstNonEmpty(strings.TrimSpace(snap.ToolPaths["cdb"]), strings.TrimSpace(snap.ToolPaths["windbg"]))
	isWin := runtime.GOOS == "windows" || string(snap.Host.OS) == "windows"

	switch req {
	case "":
		if isWin {
			if cdbBin != "" {
				return "cdb", cdbBin, nil
			}
			if lldbBin != "" {
				return "lldb", lldbBin, nil
			}
			if s.cfg.DebugSessionFactory != nil {
				return "cdb", "", nil
			}
			return "", "", errors.New("no debugger detected on host (cdb or lldb required)")
		}
		if lldbBin != "" {
			return "lldb", lldbBin, nil
		}
		if cdbBin != "" {
			return "cdb", cdbBin, nil
		}
		if s.cfg.DebugSessionFactory != nil {
			return "lldb", "", nil
		}
		return "", "", errors.New("no debugger detected on host (lldb required)")
	case "lldb":
		if lldbBin != "" || s.cfg.DebugSessionFactory != nil {
			return "lldb", lldbBin, nil
		}
		return "", "", errors.New("lldb not detected on host")
	case "cdb":
		if cdbBin != "" || s.cfg.DebugSessionFactory != nil {
			return "cdb", cdbBin, nil
		}
		return "", "", errors.New("cdb/windbg not detected on host")
	default:
		return "", "", fmt.Errorf("unsupported debugger backend %q (want lldb or cdb)", requested)
	}
}

func (s *Server) resolveDebugBinaryPath(req DebugSessionCreateRequest) (string, error) {
	if strings.TrimSpace(req.TaskID) != "" || strings.TrimSpace(req.RelPath) != "" {
		return s.resolveTaskArtifact(strings.TrimSpace(req.TaskID), strings.TrimSpace(req.RelPath))
	}
	raw := strings.TrimSpace(req.BinaryPath)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\r\n\x00;|&$`<>\"'") {
		return "", fmt.Errorf("invalid binary_path %q: contains forbidden characters", raw)
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", errors.New("invalid binary_path: path traversal ('..') is not allowed")
		}
	}
	if !filepath.IsAbs(raw) {
		return safeJoin(s.cfg.WorkspaceRoot, raw)
	}
	cleaned := filepath.Clean(raw)
	// When launching a real debugger binary (no injected test factory), ensure
	// the file exists and is a regular file.
	if s.cfg.DebugSessionFactory == nil {
		info, err := os.Stat(cleaned)
		if err != nil {
			return "", fmt.Errorf("binary_path not accessible: %w", err)
		}
		if info.IsDir() {
			return "", errors.New("binary_path points to a directory")
		}
	}
	return cleaned, nil
}

func extractOwnershipHeaders(r *http.Request) DebugSessionOwnership {
	return DebugSessionOwnership{
		TargetID:  strings.TrimSpace(r.Header.Get(headerRevlabTargetID)),
		ProjectID: strings.TrimSpace(r.Header.Get(headerRevlabProjectID)),
		Actor:     strings.TrimSpace(r.Header.Get(headerRevlabActor)),
	}
}

func mergeOwnership(headerOwner, payloadOwner DebugSessionOwnership) (DebugSessionOwnership, error) {
	h := headerOwner.normalized()
	p := payloadOwner.normalized()
	if h.TargetID != "" && p.TargetID != "" && h.TargetID != p.TargetID {
		return DebugSessionOwnership{}, fmt.Errorf("%w: header %s conflicts with owner_target_id", errDebugOwnershipMismatch, headerRevlabTargetID)
	}
	if h.ProjectID != "" && p.ProjectID != "" && h.ProjectID != p.ProjectID {
		return DebugSessionOwnership{}, fmt.Errorf("%w: header %s conflicts with owner_project_id", errDebugOwnershipMismatch, headerRevlabProjectID)
	}
	if h.Actor != "" && p.Actor != "" && h.Actor != p.Actor {
		return DebugSessionOwnership{}, fmt.Errorf("%w: header %s conflicts with owner_actor", errDebugOwnershipMismatch, headerRevlabActor)
	}
	merged := DebugSessionOwnership{
		TargetID:  firstNonEmpty(h.TargetID, p.TargetID),
		ProjectID: firstNonEmpty(h.ProjectID, p.ProjectID),
		Actor:     firstNonEmpty(h.Actor, p.Actor),
	}
	if err := merged.validate(); err != nil {
		return DebugSessionOwnership{}, err
	}
	return merged, nil
}

func (s *Server) createDebugSession(ctx context.Context, req DebugSessionCreateRequest) (DebugSessionCreateResponse, int, error) {
	if req.PID < 0 {
		return DebugSessionCreateResponse{}, http.StatusBadRequest, errors.New("pid must be a positive integer")
	}
	permMode, err := NormalizeDebugPermissionMode(req.PermissionMode)
	if err != nil {
		return DebugSessionCreateResponse{}, http.StatusBadRequest, err
	}
	owner := DebugSessionOwnership{
		TargetID:  req.OwnerTargetID,
		ProjectID: req.OwnerProjectID,
		Actor:     req.OwnerActor,
	}.normalized()
	if err := owner.validate(); err != nil {
		return DebugSessionCreateResponse{}, http.StatusBadRequest, err
	}
	binPath, err := s.resolveDebugBinaryPath(req)
	if err != nil {
		return DebugSessionCreateResponse{}, http.StatusBadRequest, err
	}
	if binPath == "" && req.PID == 0 {
		return DebugSessionCreateResponse{}, http.StatusBadRequest, errors.New("binary_path (or task_id + rel_path) or pid is required")
	}
	backend, dbgBin, err := s.resolveDebuggerBackend(req.Backend)
	if err != nil {
		status := http.StatusServiceUnavailable
		if strings.Contains(err.Error(), "unsupported debugger backend") {
			status = http.StatusBadRequest
		}
		return DebugSessionCreateResponse{}, status, err
	}

	info, err := s.debugSessions.Create(ctx, DebugSessionSpec{
		Backend:        backend,
		DebuggerBin:    dbgBin,
		BinaryPath:     binPath,
		PID:            req.PID,
		OwnerTargetID:  owner.TargetID,
		OwnerProjectID: owner.ProjectID,
		OwnerActor:     owner.Actor,
		PermissionMode: permMode,
	})
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errDebugSessionLimit) {
			status = http.StatusTooManyRequests
		}
		return DebugSessionCreateResponse{}, status, err
	}
	return DebugSessionCreateResponse{OK: true, DebugSessionInfo: info}, http.StatusOK, nil
}

// handleDebugSessionCreate implements POST /v1/debug/sessions.
func (s *Server) handleDebugSessionCreate(w http.ResponseWriter, r *http.Request) {
	var req DebugSessionCreateRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	mergedOwner, err := mergeOwnership(extractOwnershipHeaders(r), DebugSessionOwnership{
		TargetID:  req.OwnerTargetID,
		ProjectID: req.OwnerProjectID,
		Actor:     req.OwnerActor,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errDebugOwnershipMismatch) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}
	req.OwnerTargetID = mergedOwner.TargetID
	req.OwnerProjectID = mergedOwner.ProjectID
	req.OwnerActor = mergedOwner.Actor

	ctx, cancel := context.WithTimeout(r.Context(), debugStartupTimeout+5*time.Second)
	defer cancel()

	res, status, err := s.createDebugSession(ctx, req)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, status, res)
}

// handleDebugSessionList implements GET /v1/debug/sessions.
func (s *Server) handleDebugSessionList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter, err := mergeOwnership(extractOwnershipHeaders(r), DebugSessionOwnership{
		TargetID:  q.Get("owner_target_id"),
		ProjectID: q.Get("owner_project_id"),
		Actor:     q.Get("owner_actor"),
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errDebugOwnershipMismatch) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}
	list := s.debugSessions.ListFiltered(filter)
	writeJSON(w, http.StatusOK, DebugSessionListResponse{
		OK:          true,
		Sessions:    list,
		Count:       len(list),
		MaxSessions: s.debugSessions.maxSessions,
	})
}

// handleDebugSessionExec implements POST /v1/debug/sessions/{id}/exec.
func (s *Server) handleDebugSessionExec(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if !reDebugSessionID.MatchString(sessionID) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid debug session id %q", sessionID))
		return
	}
	var req DebugSessionExecRequest
	if err := decodeJSONBody(r, &req, maxJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	owner, err := mergeOwnership(extractOwnershipHeaders(r), DebugSessionOwnership{
		TargetID:  req.OwnerTargetID,
		ProjectID: req.OwnerProjectID,
		Actor:     req.OwnerActor,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errDebugOwnershipMismatch) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}
	cmd := strings.TrimSpace(req.Command)
	if cmd == "" {
		writeJSONError(w, http.StatusBadRequest, "command is required")
		return
	}
	timeout := defaultDebugExecTimeout
	if req.TimeoutSec > 0 {
		if req.TimeoutSec > int(maxDebugExecTimeout/time.Second) {
			req.TimeoutSec = int(maxDebugExecTimeout / time.Second)
		}
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	res, err := s.debugSessions.ExecWithOwnership(ctx, sessionID, cmd, owner)
	if err != nil {
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, errDebugOwnershipMismatch), errors.Is(err, errDebugPermissionDenied):
			status = http.StatusForbidden
		case errors.Is(err, errLLDBNotAllowed):
			status = http.StatusBadRequest
		case errors.Is(err, errDebugSessionNotFound):
			status = http.StatusNotFound
		case errors.Is(err, context.DeadlineExceeded):
			status = http.StatusGatewayTimeout
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleDebugSessionDelete implements DELETE /v1/debug/sessions/{id}.
func (s *Server) handleDebugSessionDelete(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if !reDebugSessionID.MatchString(sessionID) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid debug session id %q", sessionID))
		return
	}
	q := r.URL.Query()
	queryOwner := DebugSessionOwnership{
		TargetID:  q.Get("owner_target_id"),
		ProjectID: q.Get("owner_project_id"),
		Actor:     q.Get("owner_actor"),
	}
	var bodyOwner DebugSessionOwnership
	if r.Body != nil {
		var bodyReq struct {
			OwnerTargetID  string `json:"owner_target_id,omitempty"`
			OwnerProjectID string `json:"owner_project_id,omitempty"`
			OwnerActor     string `json:"owner_actor,omitempty"`
		}
		if err := decodeJSONBody(r, &bodyReq, maxJSONBodyBytes); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		bodyOwner = DebugSessionOwnership{
			TargetID:  bodyReq.OwnerTargetID,
			ProjectID: bodyReq.OwnerProjectID,
			Actor:     bodyReq.OwnerActor,
		}
	}
	payloadOwner, err := mergeOwnership(queryOwner, bodyOwner)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errDebugOwnershipMismatch) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}
	owner, err := mergeOwnership(extractOwnershipHeaders(r), payloadOwner)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errDebugOwnershipMismatch) {
			status = http.StatusForbidden
		}
		writeJSONError(w, status, err.Error())
		return
	}

	if err := s.debugSessions.CloseWithOwnership(sessionID, owner); err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, errDebugOwnershipMismatch):
			status = http.StatusForbidden
		case errors.Is(err, errDebugSessionNotFound):
			status = http.StatusNotFound
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"session_id": sessionID,
		"closed":     true,
	})
}
