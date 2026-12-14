//go:build darwin

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"golang.org/x/sys/unix"
)

const localTaskOwnerEnv = "ARTEX_EXEC_OWNER"

// Darwin has no Linux-style subreaper. A per-server inherited marker retains
// ownership when a child is reparented to launchd. The existing task marker
// separates tasks; uid, PID and start time separate process identities.
// Markers are lifecycle metadata, not a security boundary against hostile code
// that deliberately removes them (the required sandbox provides that boundary).
var darwinTaskOwner struct {
	once  sync.Once
	token string
	err   error
}

func enableLocalTaskOwnership() {
	darwinTaskOwner.once.Do(func() {
		var raw [24]byte
		if _, err := rand.Read(raw[:]); err != nil {
			darwinTaskOwner.err = err
			return
		}
		darwinTaskOwner.token = hex.EncodeToString(raw[:])
		darwinTaskOwner.err = os.Setenv(localTaskOwnerEnv, darwinTaskOwner.token)
	})
}

// kern.procargs2: argc, executable path and padding, argv, then environment.
// Extract only ownership fields; never retain or log another process's secrets.
func darwinProcOwnership(raw []byte) (owner, task string, valid bool) {
	if len(raw) < 4 {
		return
	}
	argc := int(binary.LittleEndian.Uint32(raw[:4]))
	if argc < 1 || argc > len(raw)-4 {
		return
	}
	data := raw[4:]
	i := bytes.IndexByte(data, 0)
	if i < 0 {
		return
	}
	data = data[i+1:]
	for len(data) > 0 && data[0] == 0 {
		data = data[1:]
	}
	for n := 0; n < argc; n++ {
		i = bytes.IndexByte(data, 0)
		if i < 0 {
			return
		}
		data = data[i+1:]
	}
	for len(data) > 0 && data[0] != 0 {
		i = bytes.IndexByte(data, 0)
		if i < 0 {
			return "", "", false
		}
		item := data[:i]
		if bytes.HasPrefix(item, []byte(localTaskOwnerEnv+"=")) {
			owner = string(item[len(localTaskOwnerEnv)+1:])
		}
		if bytes.HasPrefix(item, []byte(agent.ExecTaskEnv+"=")) {
			task = string(item[len(agent.ExecTaskEnv)+1:])
		}
		data = data[i+1:]
	}
	return owner, task, true
}

func darwinTaskProcs(taskID string, priv ExecPrivilege) ([]unix.KinfoProc, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("read process identities: %w", err)
	}
	uid := uint32(os.Getuid())
	if priv.Enabled {
		uid = uint32(priv.UID)
	}
	var owned []unix.KinfoProc
	for _, p := range all {
		if p.Proc.P_pid <= 1 || int(p.Proc.P_pid) == os.Getpid() || p.Proc.P_stat == 5 || p.Eproc.Ucred.Uid != uid {
			continue
		}
		raw, err := unix.SysctlRaw("kern.procargs2", int(p.Proc.P_pid))
		if err != nil {
			continue
		} // exited or inaccessible; never infer ownership
		owner, task, ok := darwinProcOwnership(raw)
		if ok && owner == darwinTaskOwner.token && task == taskID {
			owned = append(owned, p)
		}
	}
	return owned, nil
}

func signalDarwinOwned(p unix.KinfoProc, sig unix.Signal) error {
	now, err := unix.SysctlKinfoProc("kern.proc.pid", int(p.Proc.P_pid))
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if err != nil {
		return err
	}
	// No process-group signals: an unrelated task can join a group. Verify
	// kernel identity immediately before signaling to avoid stale PID reuse.
	if now.Proc.P_pid != p.Proc.P_pid || now.Proc.P_starttime != p.Proc.P_starttime || now.Eproc.Ucred.Uid != p.Eproc.Ucred.Uid || now.Proc.P_stat == 5 {
		return nil
	}
	err = unix.Kill(int(p.Proc.P_pid), sig)
	if errors.Is(err, unix.ESRCH) {
		return nil
	}
	return err
}

func killDarwinTaskProcesses(taskDir string, priv ExecPrivilege) error {
	if strings.TrimSpace(taskDir) == "" {
		return nil
	}
	enableLocalTaskOwnership()
	if darwinTaskOwner.err != nil {
		return fmt.Errorf("initialize process ownership: %w", darwinTaskOwner.err)
	}
	taskID := filepath.Base(filepath.Clean(taskDir))
	start := time.Now()
	deadline := start.Add(3 * time.Second)
	for {
		procs, err := darwinTaskProcs(taskID, priv)
		if err != nil {
			return err
		}
		if len(procs) == 0 {
			if time.Since(start) < 80*time.Millisecond {
				time.Sleep(40 * time.Millisecond)
				continue
			}
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("local task processes did not exit before the cleanup deadline")
		}
		sig := unix.SIGTERM
		if time.Since(start) > 500*time.Millisecond {
			sig = unix.SIGKILL
		}
		for _, p := range procs {
			if err := signalDarwinOwned(p, sig); err != nil {
				return fmt.Errorf("stop task process: %w", err)
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
}
