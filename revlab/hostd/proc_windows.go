//go:build windows

package hostd

import (
	"context"
	"os/exec"
	"strconv"
	"time"
)

// configureProcessTree makes a timeout kill the child's whole tree. Windows
// RE tools are mostly .bat wrappers (analyzeHeadless.bat, jadx.bat) that start
// java.exe as a grandchild; Process.Kill would only stop cmd.exe.
func configureProcessTree(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		pid := strconv.Itoa(cmd.Process.Pid)
		killCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := exec.CommandContext(killCtx, "taskkill", "/T", "/F", "/PID", pid).Run(); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}
