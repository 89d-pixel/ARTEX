//go:build darwin

package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"golang.org/x/sys/unix"
)

func darwinHelperEnv(mode, task, file, endpoint string) []string {
	var env []string
	for _, v := range os.Environ() {
		if strings.HasPrefix(v, "ARTEX_KILL_TEST_") || strings.HasPrefix(v, agent.ExecTaskEnv+"=") {
			continue
		}
		env = append(env, v)
	}
	return append(env, "ARTEX_KILL_TEST_MODE="+mode, "ARTEX_KILL_TEST_FILE="+file, "ARTEX_KILL_TEST_URL="+endpoint, agent.ExecTaskEnv+"="+task)
}

func TestDarwinProcessHelper(t *testing.T) {
	mode := os.Getenv("ARTEX_KILL_TEST_MODE")
	if mode == "" {
		return
	}
	if mode == "fork" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessHelper$")
		cmd.Env = darwinHelperEnv("worker", os.Getenv(agent.ExecTaskEnv), os.Getenv("ARTEX_KILL_TEST_FILE"), os.Getenv("ARTEX_KILL_TEST_URL"))
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			os.Exit(71)
		}
		os.Exit(0)
	}
	// Deliberately leave the workspace and ignore TERM: ownership must survive
	// reparenting and cwd changes, and the bounded KILL fallback must work.
	if err := os.Chdir("/"); err != nil {
		os.Exit(72)
	}
	signal.Ignore(syscall.SIGTERM)
	if err := os.WriteFile(os.Getenv("ARTEX_KILL_TEST_FILE"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); err != nil {
		os.Exit(73)
	}
	client := http.Client{Timeout: 100 * time.Millisecond}
	for {
		if endpoint := os.Getenv("ARTEX_KILL_TEST_URL"); endpoint != "" {
			if resp, err := client.Get(endpoint); err == nil {
				resp.Body.Close()
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func darwinTestAlive(pid int) bool {
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && p.Proc.P_pid == int32(pid) && p.Proc.P_stat != 5
}

func TestDarwinCleanupOwnedDetachedProcesses(t *testing.T) {
	e := NewEngine(nil)
	root := t.TempDir()
	e.SetKillSwitchConfig(root, ExecPrivilege{})
	for _, mode := range []string{"worker", "session", "fork"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(http.StatusNoContent) }))
			defer srv.Close()
			launch := func(task string, own bool) int {
				file := filepath.Join(t.TempDir(), "pid")
				cmd := exec.Command(os.Args[0], "-test.run=^TestDarwinProcessHelper$")
				m := mode
				if m == "session" {
					m = "worker"
					cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
				}
				endpoint := ""
				if task == "owned" && own {
					endpoint = srv.URL
				}
				cmd.Env = darwinHelperEnv(m, task, file, endpoint)
				if !own {
					cmd.Env = append(cmd.Env, localTaskOwnerEnv+"=another-instance")
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				done := make(chan struct{})
				go func() { _ = cmd.Wait(); close(done) }()
				deadline := time.Now().Add(4 * time.Second)
				var pid int
				for time.Now().Before(deadline) {
					if b, err := os.ReadFile(file); err == nil {
						pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
						if pid > 1 {
							break
						}
					}
					time.Sleep(15 * time.Millisecond)
				}
				if pid <= 1 {
					_ = cmd.Process.Kill()
					t.Fatal("helper failed to start")
				}
				initial, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_ = signalDarwinOwned(*initial, unix.SIGKILL)
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Error("helper wait did not finish")
					}
				})
				return pid
			}
			owned := launch("owned", true)
			other := launch("other-task", true)
			foreign := launch("owned", false)
			deadline := time.Now().Add(3 * time.Second)
			for hits.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(15 * time.Millisecond)
			}
			if hits.Load() == 0 {
				t.Fatal("helper HTTP loop never ran")
			}
			if err := e.pauseWithCleanup("owned", context.Canceled); err != nil {
				t.Fatal(err)
			}
			if darwinTestAlive(owned) {
				t.Fatal("owned child survived pause")
			}
			if !darwinTestAlive(other) || !darwinTestAlive(foreign) {
				t.Fatal("unrelated process was stopped")
			}
			before := hits.Load()
			time.Sleep(150 * time.Millisecond)
			if hits.Load() != before {
				t.Fatal("HTTP activity continued after pause")
			}
		})
	}
}

func TestDarwinProcessIdentityRejectsReusedPID(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	p, err := unix.SysctlKinfoProc("kern.proc.pid", cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	p.Proc.P_starttime.Sec--
	if err := signalDarwinOwned(*p, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if !darwinTestAlive(cmd.Process.Pid) {
		t.Fatal("reused PID identity was signaled")
	}
}

func TestDarwinProcargsOwnership(t *testing.T) {
	makeRaw := func(args []string, env []string) []byte {
		raw := make([]byte, 4)
		binary.LittleEndian.PutUint32(raw, uint32(len(args)))
		return append(raw, []byte("/test\x00\x00"+strings.Join(args, "\x00")+"\x00"+strings.Join(env, "\x00")+"\x00\x00")...)
	}
	raw := makeRaw([]string{"program", "", "argument"}, []string{localTaskOwnerEnv + "=owner", agent.ExecTaskEnv + "=42", "UNRELATED=not-returned"})
	owner, task, ok := darwinProcOwnership(raw)
	if !ok || owner != "owner" || task != "42" {
		t.Fatal(fmt.Sprint(owner, task, ok))
	}
	for _, bad := range [][]byte{nil, {1, 0, 0}, {255, 255, 255, 127, 0}, raw[:9]} {
		if _, _, ok := darwinProcOwnership(bad); ok {
			t.Fatal("malformed procargs accepted")
		}
	}
}
