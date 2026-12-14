package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

type cleanupTestRunner struct {
	stubSandboxClient
	killed bool
	err    error
}

func (r *cleanupTestRunner) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{Killed: r.killed}, r.err
}

func TestPauseSandboxConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		client      SandboxClient
		wantWarning bool
	}{
		{"confirmed", &cleanupTestRunner{killed: true}, false},
		{"already-gone", &cleanupTestRunner{err: sandbox.ErrNotFound}, false},
		{"unconfirmed", &cleanupTestRunner{}, true},
		{"unavailable", &cleanupTestRunner{err: sandbox.ErrRunnerUnavailable}, true},
		{"missing-client", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewEngine(nil)
			e.SetSandbox(tc.client, sandbox.ModeRequired, t.TempDir())
			err := e.pauseWithCleanup("test", agent.AbortPausedByUser)
			if (err != nil) != tc.wantWarning || !e.IsPaused("test") {
				t.Fatalf("paused=%v cleanup=%v", e.IsPaused("test"), err)
			}
		})
	}
}

func TestPauseCleanupAndPersistenceFailureStaysPaused(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	s.engine.SetSandbox(&cleanupTestRunner{}, sandbox.ModeRequired, t.TempDir())
	chat, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	s.chatCancel[task.ID] = cancel
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyTaskControl(task, "pause"); err == nil {
		t.Fatal("missing persistence error")
	}
	if !s.engine.IsPaused(task.ID) || !errors.Is(context.Cause(chat), agent.AbortPausedByUser) {
		t.Fatal("failed pause reactivated work")
	}
}

func TestPauseCleanupUnconfirmedWarning(t *testing.T) {
	_, s, task := newSandboxPauseTestTask(t)
	s.engine.SetSandbox(&cleanupTestRunner{}, sandbox.ModeRequired, t.TempDir())
	result, err := s.applyTaskControl(task, "pause")
	if err != nil || !result.Paused || result.CleanupWarning == "" || !task.lifecycleSnapshot().Paused {
		t.Fatalf("pause: %+v %v", result, err)
	}
}

func TestPauseLocalCleanupStatus(t *testing.T) {
	skipWithoutDSN(t)
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)
	s.engine.SetKillSwitchConfig(dir, ExecPrivilege{})
	for _, mode := range []string{"single", "batch"} {
		t.Run(mode, func(t *testing.T) {
			task, err := m.CreateTask("local cleanup status", "test only", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
			var warning string
			if mode == "single" {
				result, err := s.applyTaskControl(task, "pause")
				if err != nil || !result.Paused || result.Status != "paused" {
					t.Fatalf("pause: %+v %v", result, err)
				}
				warning = result.CleanupWarning
			} else {
				body, err := json.Marshal(map[string]any{"task_ids": []string{task.ID}, "action": "pause"})
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				s.controlTasksBatch(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))))
				var reply struct{ Items []batchControlItem }
				if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusOK || len(reply.Items) != 1 || !reply.Items[0].OK || reply.Items[0].Status != "paused" {
					t.Fatalf("batch: %d %s", w.Code, w.Body)
				}
				warning = reply.Items[0].CleanupWarning
			}
			if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
				t.Fatal("pause not retained")
			}
			if (warning != "") != (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
				t.Fatalf("%s: unexpected warning %q", runtime.GOOS, warning)
			}
		})
	}
}
