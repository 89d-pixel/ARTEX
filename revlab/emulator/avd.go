package emulator

import (
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/revlab"
)

// AVD drives Android Studio virtual devices with the SDK `emulator` binary
// (macOS HVF, Windows WHPX/AEHD, Linux KVM).
//
//	list:  emulator -list-avds
//	start: emulator -avd <name> -no-snapshot-save -no-boot-anim [-no-window] [-http-proxy http://h:p] [-writable-system]
//	stop:  adb -s emulator-<port> emu kill        (StopCommand takes the adb serial)
//
// Defaults to bare "emulator"/"adb" (resolved via PATH by os/exec) because
// SDK locations differ per user; hostd passes the probed absolute paths.
type AVD struct {
	OS       revlab.HostOS
	Emulator string
	ADB      string
}

// NewAVD returns an AVD provider for os.
func NewAVD(os revlab.HostOS, emulatorPath, adbPath string) *AVD {
	exe := ""
	if os == revlab.HostWindows {
		exe = ".exe"
	}
	if emulatorPath == "" {
		emulatorPath = "emulator" + exe
	}
	if adbPath == "" {
		adbPath = "adb" + exe
	}
	return &AVD{OS: os, Emulator: emulatorPath, ADB: adbPath}
}

func (a *AVD) Kind() revlab.EmulatorKind { return revlab.EmuAVD }
func (a *AVD) HostOS() revlab.HostOS     { return a.OS }

func (a *AVD) ListCommand() (Command, error) { return cmd(a.Emulator, "-list-avds") }

// StartCommand boots AVD `instance`. -no-snapshot-save keeps each analysis run
// starting from the same clean snapshot (no sample residue between tasks).
func (a *AVD) StartCommand(instance string, opts StartOptions) (Command, error) {
	if err := validateAVDName(instance); err != nil {
		return Command{}, err
	}
	args := []string{"-avd", instance, "-no-snapshot-save", "-no-boot-anim"}
	if opts.Headless {
		args = append(args, "-no-window")
	}
	if opts.HTTPProxy != "" {
		hp, err := validateHostPort(opts.HTTPProxy)
		if err != nil {
			return Command{}, err
		}
		args = append(args, "-http-proxy", "http://"+hp)
	}
	if opts.WritableSystem {
		args = append(args, "-writable-system")
	}
	return cmd(a.Emulator, args...)
}

// StopCommand kills a running AVD by adb serial ("emulator-5554").
func (a *AVD) StopCommand(serial string) (Command, error) {
	if !strings.HasPrefix(serial, "emulator-") {
		return Command{}, invalid("AVD serial", serial, `must look like "emulator-5554" (see adb devices)`)
	}
	port, err := strconv.Atoi(strings.TrimPrefix(serial, "emulator-"))
	// Console ports are even numbers in 5554..5682.
	if err != nil || port < 5554 || port > 5682 || port%2 != 0 || strconv.Itoa(port) != strings.TrimPrefix(serial, "emulator-") {
		return Command{}, invalid("AVD serial", serial, "console port must be an even number in 5554-5682")
	}
	return cmd(a.ADB, "-s", serial, "emu", "kill")
}

// ParseList parses `emulator -list-avds`: one name per line. Newer emulator
// builds may prefix diagnostics such as "INFO    | ..." which are skipped.
// The list says nothing about running state; hostd marks Online from `adb devices`.
func (a *AVD) ParseList(stdout []byte) ([]revlab.DeviceSummary, error) {
	var out []revlab.DeviceSummary
	for _, line := range strings.Split(strings.ReplaceAll(string(stdout), "\r\n", "\n"), "\n") {
		name := strings.TrimSpace(line)
		if name == "" || validateAVDName(name) != nil {
			continue
		}
		out = append(out, revlab.DeviceSummary{
			ID:       "avd:" + name,
			Name:     name,
			Kind:     revlab.EmuAVD,
			Platform: revlab.PlatformAndroid,
		})
	}
	return out, nil
}
