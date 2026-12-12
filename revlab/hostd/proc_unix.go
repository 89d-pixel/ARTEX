//go:build !windows

package hostd

import (
	"errors"
	"os/exec"
	"syscall"
)

// configureProcessTree puts the child in its own process group so a timeout
// can kill everything it started. Without it, CommandContext killed only the
// direct child: Ghidra's analyzeHeadless (bash -> launch.sh -> java) kept the
// JVM running past CommandTimeout and the HTTP handler blocked on its pipes.
func configureProcessTree(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// A negative pid addresses the whole process group.
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == nil || errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return cmd.Process.Kill()
	}
}
