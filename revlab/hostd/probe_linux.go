//go:build linux

package hostd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func probeOS(ctx context.Context, acc *probeAcc) {
	home, _ := os.UserHomeDir()
	extraDirs := append(acc.env.pythonEnvBinDirs(),
		filepath.Join(home, ".local", "bin"),
		"/usr/local/bin",
		"/usr/bin",
		"/snap/bin",
	)

	// Android SDK (ANDROID_HOME / ANDROID_SDK_ROOT / Android Studio default) and AVDs
	sdkRoot := acc.env.androidSDKRoot(filepath.Join(home, "Android", "Sdk"))
	if sdkRoot != "" {
		if pt := filepath.Join(sdkRoot, "platform-tools"); dirExists(pt) {
			extraDirs = append(extraDirs, pt)
		}
		if bt := newestGlobMatch(filepath.Join(sdkRoot, "build-tools", "*")); bt != "" {
			extraDirs = append(extraDirs, bt)
		}
		if emu := filepath.Join(sdkRoot, "emulator", "emulator"); fileExists(emu) {
			acc.addTool("avd", "avd_emulator", emu)
		}
	}
	if avdDir := acc.env.androidAVDDir(home); avdDir != "" {
		if avds := probeAVDNames(avdDir); len(avds) > 0 {
			acc.avdNames = avds
			acc.addPath("avd_dir", avdDir)
		}
	}

	// 1. Ghidra analyzeHeadless: GHIDRA_INSTALL_DIR, distro packages, /opt, ~, PATH
	if p := acc.env.ghidraHeadless("analyzeHeadless", []string{
		"/opt/ghidra*/support/analyzeHeadless",
		"/usr/share/ghidra/support/analyzeHeadless",
		"/usr/lib/ghidra/support/analyzeHeadless",
		filepath.Join(home, "ghidra*", "support", "analyzeHeadless"),
	}, extraDirs...); p != "" {
		acc.addTool("ghidra", "ghidra", p)
	}

	// 2. Python RE environment (REVLAB_PYTHON > VIRTUAL_ENV > CONDA_PREFIX > discovered)
	pyPath, mods := acc.env.selectPython(func(p string) map[string]bool {
		return probePythonModules(ctx, p, []string{"frida", "unicorn", "androguard", "uiautomator2", "capstone", "mitmproxy"})
	}, []string{"python3"}, home, extraDirs...)
	if pyPath != "" {
		acc.pythonPath = pyPath
		acc.addPath("python3", pyPath)
		acc.pythonModules = mods
		if mods["frida"] {
			acc.addTool("frida", "frida_python", pyPath)
		}
		if mods["unicorn"] {
			acc.addTool("unicorn", "unicorn", pyPath)
		}
		if mods["androguard"] {
			acc.addTool("androguard", "androguard", pyPath)
		}
		if mods["uiautomator2"] {
			acc.addTool("uiautomator2", "uiautomator2", pyPath)
		}
		extraDirs = append([]string{filepath.Dir(pyPath)}, extraDirs...)
	}

	// 3. CLI Tools
	probeCLI := func(catalogID, pathKey string, names ...string) string {
		p := findExecutable(names, extraDirs...)
		if p != "" {
			acc.addTool(catalogID, pathKey, p)
		}
		return p
	}

	probeCLI("adb", "adb", "adb")
	probeCLI("frida", "frida", "frida")
	probeCLI("radare2", "radare2", "r2", "radare2", "rizin")
	probeCLI("yara", "yara", "yara")
	probeCLI("upx", "upx", "upx")
	probeCLI("lldb", "lldb", "lldb")
	probeCLI("jadx", "jadx", "jadx")
	probeCLI("apktool", "apktool", "apktool")
	probeCLI("aapt2", "aapt2", "aapt2")
	probeCLI("scrcpy", "scrcpy", "scrcpy")
	probeCLI("frida-dexdump", "frida-dexdump", "frida-dexdump")
	probeCLI("pymobiledevice3", "pymobiledevice3", "pymobiledevice3")

	// IDA Pro: REVLAB_IDA_PATH, then /opt and ~ installs (newest first), then PATH.
	idat := acc.env.idaFromEnv()
	if idat == "" {
		for _, dir := range newestGlobDirs("/opt/ida*", filepath.Join(home, "ida*")) {
			if idat = idatIn(dir); idat != "" {
				break
			}
		}
	}
	if idat == "" {
		idat = findExecutable([]string{"idat", "idat64"}, extraDirs...)
	}
	if idat != "" {
		acc.addTool("ida", "ida", idat)
	}
	if neverd := acc.env.neverdFromEnv(); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	} else if neverd := findExecutable([]string{"neverd"}, extraDirs...); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	} else if neverd := firstExistingFile(
		"/opt/neverd/bin/neverd",
	); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	}
	if unidbgPath := acc.env.probeUnidbg(filepath.Join(home, "unidbg"), "/opt/unidbg"); unidbgPath != "" {
		acc.addTool("unidbg", "unidbg", unidbgPath)
	}

	// 4. redroid (Docker check)
	if dockerPath := findExecutable([]string{"docker"}, extraDirs...); dockerPath != "" {
		acc.addPath("docker", dockerPath)
		res, err := runCommand(ctx, ToolExecRequest{
			Binary:  dockerPath,
			Args:    []string{"ps", "-a", "--format", "{{.Image}}\t{{.Names}}"},
			Timeout: 3 * time.Second,
		})
		if err == nil && res.ExitCode == 0 && strings.Contains(strings.ToLower(res.Stdout), "redroid") {
			acc.addTool("redroid", "redroid", dockerPath)
		} else {
			imgRes, imgErr := runCommand(ctx, ToolExecRequest{
				Binary:  dockerPath,
				Args:    []string{"images", "--format", "{{.Repository}}"},
				Timeout: 3 * time.Second,
			})
			if imgErr == nil && imgRes.ExitCode == 0 && strings.Contains(strings.ToLower(imgRes.Stdout), "redroid") {
				acc.addTool("redroid", "redroid", dockerPath)
			}
		}
	}

}
