//go:build windows

package hostd

import (
	"os/exec"
	"strconv"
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
		if err := exec.Command("taskkill", "/T", "/F", "/PID", pid).Run(); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}
