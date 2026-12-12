//go:build !windows

package hostd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A wrapper script whose real worker is a grandchild (analyzeHeadless ->
// launch.sh -> java) must not survive the timeout or hold the call open.
func TestRunCommandTimeoutKillsProcessTree(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	script := "sleep 30 & echo $! > " + pidFile + "; wait"
	start := time.Now()
	res, err := runCommand(context.Background(), ToolExecRequest{
		Binary:  "/bin/sh",
		Args:    []string{"-c", script},
		Timeout: 300 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !res.TimedOut {
		t.Fatalf("runCommand err = %v timedOut = %v, want DeadlineExceeded", err, res.TimedOut)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("runCommand returned after %v; the grandchild kept the call open", elapsed)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read grandchild pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse pid %q: %v", raw, err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return // grandchild is gone
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild %d still alive after timeout", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRunCommandRawStopsOnOutputOverflow(t *testing.T) {
	start := time.Now()
	_, _, err := runCommandRaw(context.Background(), "/bin/sh", []string{"-c", "yes"}, 20*time.Second, 1024)
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("runCommandRaw err = %v, want size-limit error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("overflowing command ran %v; it should be killed right after the limit", elapsed)
	}
}
