package emulator

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/revlab"
)

// DefaultLDConsole is LDPlayer 9's console under its default install location.
const DefaultLDConsole = `C:\LDPlayer\LDPlayer9\dnconsole.exe`

// LDPlayer drives LDPlayer (雷电模拟器) on Windows through dnconsole.exe.
//
//	list:  dnconsole.exe list2
//	start: dnconsole.exe launch --index <n>
//	stop:  dnconsole.exe quit --index <n>
//
// `dnconsole adb --command "..."` and `runninglist`-style shell passthroughs
// are deliberately not exposed (they hand a string to a shell inside the VM).
type LDPlayer struct{ Path string }

// NewLDPlayer returns a provider; empty path uses DefaultLDConsole.
func NewLDPlayer(path string) *LDPlayer {
	if path == "" {
		path = DefaultLDConsole
	}
	return &LDPlayer{Path: path}
}

func (l *LDPlayer) Kind() revlab.EmulatorKind { return revlab.EmuLDPlayer }
func (l *LDPlayer) HostOS() revlab.HostOS     { return revlab.HostWindows }

func (l *LDPlayer) ListCommand() (Command, error) { return cmd(l.Path, "list2") }

func (l *LDPlayer) StartCommand(instance string, _ StartOptions) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(l.Path, "launch", "--index", instance)
}

func (l *LDPlayer) StopCommand(instance string) (Command, error) {
	if _, err := validateIndex(instance); err != nil {
		return Command{}, err
	}
	return cmd(l.Path, "quit", "--index", instance)
}

// ldADBPort: LDPlayer instance n listens for adb on 5555+2n (serial emulator-5554+2n).
func ldADBPort(index int) int { return 5555 + 2*index }

// ParseList parses `dnconsole list2`, one CSV line per instance:
//
//	index,title,top_hwnd,bind_hwnd,android_started,pid,vbox_pid[,width,height,dpi]
//	0,雷电模拟器,1312,1442,1,10724,10812,1280,720,240
//
// Titles may contain commas, so fields are taken from both ends.
func (l *LDPlayer) ParseList(stdout []byte) ([]revlab.DeviceSummary, error) {
	var out []revlab.DeviceSummary
	text := strings.ReplaceAll(string(stdout), "\r\n", "\n")
	for lineNo, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 7 {
			return nil, fmt.Errorf("dnconsole list2 line %d: want ≥7 comma-separated fields, got %d: %q", lineNo+1, len(f), line)
		}
		idx, err := strconv.Atoi(strings.TrimSpace(f[0]))
		if err != nil {
			return nil, fmt.Errorf("dnconsole list2 line %d: index %q is not a number", lineNo+1, f[0])
		}
		// Older builds end at vbox_pid; newer append width,height,dpi. A title
		// with commas shifts everything right, so locate the started flag by
		// counting back from the end.
		tail := 5 // top_hwnd,bind_hwnd,started,pid,vbox_pid
		if len(f) >= 10 && isInt(f[len(f)-1]) && isInt(f[len(f)-2]) && isInt(f[len(f)-3]) && isInt(f[len(f)-8]) {
			tail = 8
		}
		titleEnd := len(f) - tail
		if titleEnd < 2 {
			titleEnd = 2
		}
		title := strings.Join(f[1:titleEnd], ",")
		started := strings.TrimSpace(f[titleEnd+2]) == "1"

		port := ldADBPort(idx)
		out = append(out, revlab.DeviceSummary{
			ID:       "emulator-" + strconv.Itoa(port-1),
			Name:     title,
			Kind:     revlab.EmuLDPlayer,
			Platform: revlab.PlatformAndroid,
			ABI:      "x86_64",
			Online:   started,
			ADBAddr:  "127.0.0.1:" + strconv.Itoa(port),
		})
	}
	return out, nil
}

func isInt(s string) bool {
	_, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil
}
