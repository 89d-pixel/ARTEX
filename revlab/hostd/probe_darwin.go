//go:build darwin

package hostd

import (
	"context"
	"os"
	"path/filepath"
)

func probeOS(ctx context.Context, acc *probeAcc) {
	home, _ := os.UserHomeDir()
	// pip-installed CLIs of the explicit/active Python env first, then the
	// user's local bin, Homebrew (Apple Silicon, then Intel) and system dirs.
	extraDirs := append(acc.env.pythonEnvBinDirs(),
		filepath.Join(home, ".local", "bin"),
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/usr/bin",
	)

	// 1. IDA Pro: REVLAB_IDA_PATH (binary, dir or .app), then any IDA*.app in
	// /Applications or ~/Applications, newest first.
	idaMacOSDir := ""
	if idat := acc.env.idaFromEnv(); idat != "" {
		acc.addTool("ida", "ida", idat)
		idaMacOSDir = filepath.Dir(idat)
	} else {
		for _, app := range newestGlobDirs(
			"/Applications/IDA Professional*.app",
			"/Applications/IDA*.app",
			filepath.Join(home, "Applications", "IDA*.app"),
		) {
			if idat := idatIn(app); idat != "" {
				acc.addTool("ida", "ida", idat)
				acc.addPath("ida_app", app)
				idaMacOSDir = filepath.Dir(idat)
				break
			}
		}
	}
	if idaMacOSDir != "" {
		if idalib := filepath.Join(idaMacOSDir, "libidalib.dylib"); fileExists(idalib) {
			acc.addTool("ida", "ida_lib", idalib)
		}
		if goomba := filepath.Join(idaMacOSDir, "plugins", "goomba.dylib"); fileExists(goomba) {
			acc.addTool("goomba", "goomba", goomba)
		}
	}
	idaUser := acc.env.idaUserDir(filepath.Join(home, ".idapro"))
	if idaMCP := filepath.Join(idaUser, "plugins", "ida-mcp"); pathExists(idaMCP) {
		acc.addPath("ida_mcp", idaMCP)
	}
	if d810 := newestGlobMatch(filepath.Join(idaUser, "plugins", "d810*")); d810 != "" {
		acc.addTool("d810-ng", "d810-ng", d810)
	}

	// Optional Hopper Disassembler
	if hopper := newestGlobMatch("/Applications/Hopper Disassembler*.app"); hopper != "" {
		acc.addTool("hopper", "hopper", hopper)
	}

	// NeverD CLI (fast native C++ disassembly, decompilation, CFG & callgraph):
	// REVLAB_NEVERD_PATH, PATH, then standard/local build paths.
	if neverd := acc.env.neverdFromEnv(); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	} else if neverd := findExecutable([]string{"neverd"}, extraDirs...); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	} else if neverd := firstExistingFile(
		"/Applications/NeverD.app/Contents/MacOS/neverd",
	); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	}

	// 2. Ghidra analyzeHeadless: GHIDRA_INSTALL_DIR, Homebrew cask, manual
	// installs, then PATH. The last glob covers the original developer layout.
	if p := acc.env.ghidraHeadless("analyzeHeadless", []string{
		"/opt/homebrew/Caskroom/ghidra/*/ghidra_*/support/analyzeHeadless",
		"/usr/local/Caskroom/ghidra/*/ghidra_*/support/analyzeHeadless",
		"/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless",
		"/Applications/ghidra_*/support/analyzeHeadless",
		filepath.Join(home, "Applications", "ghidra_*", "support", "analyzeHeadless"),
		filepath.Join(home, "ghidra_*", "support", "analyzeHeadless"),
	}, extraDirs...); p != "" {
		acc.addTool("ghidra", "ghidra", p)
	}

	// 3. MuMuPlayer Pro (system-wide or per-user install)
	hasMuMu := false
	for _, app := range []string{"/Applications/MuMuPlayer Pro.app", filepath.Join(home, "Applications", "MuMuPlayer Pro.app")} {
		if cli := filepath.Join(app, "Contents", "MacOS", "mumu-cli"); fileExists(cli) {
			acc.addTool("mumu", "mumu", cli)
			hasMuMu = true
		}
		if tool := filepath.Join(app, "Contents", "MacOS", "mumutool"); fileExists(tool) {
			acc.addTool("mumu", "mumu_tool", tool)
			hasMuMu = true
		}
		if hasMuMu {
			break
		}
	}

	// 4. Android SDK (ANDROID_HOME / ANDROID_SDK_ROOT / Android Studio default) and AVDs
	sdkRoot := acc.env.androidSDKRoot(filepath.Join(home, "Library", "Android", "sdk"))
	if emu := filepath.Join(sdkRoot, "emulator", "emulator"); fileExists(emu) {
		acc.addTool("avd", "avd_emulator", emu)
	}
	avdDir := acc.env.androidAVDDir(home)
	if avdNames := probeAVDNames(avdDir); len(avdNames) > 0 {
		acc.avdNames = avdNames
		acc.addPath("avd_dir", avdDir)
	}

	var buildToolsDirs []string
	if latestBT := newestGlobMatch(filepath.Join(sdkRoot, "build-tools", "*")); latestBT != "" {
		buildToolsDirs = append(buildToolsDirs, latestBT)
	}
	if platformTools := filepath.Join(sdkRoot, "platform-tools"); dirExists(platformTools) {
		extraDirs = append(extraDirs, platformTools)
	}

	// 5. Python RE environment: REVLAB_PYTHON > VIRTUAL_ENV > CONDA_PREFIX >
	// first interpreter on PATH / ~/.venvs/* / ~/.virtualenvs/* with RE modules.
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
		if mods["capstone"] {
			acc.addPath("capstone", pyPath)
		}
		if mods["mitmproxy"] {
			acc.addPath("mitmproxy", pyPath)
		}
		// The chosen env's pip CLIs (frida, objection) live next to it.
		extraDirs = append([]string{filepath.Dir(pyPath)}, extraDirs...)
	}

	// 6. CLI Tools
	cliSearch := append([]string{}, extraDirs...)
	cliSearch = append(cliSearch, buildToolsDirs...)

	probeCLI := func(catalogID, pathKey string, names ...string) string {
		p := findExecutable(names, cliSearch...)
		if p != "" {
			acc.addTool(catalogID, pathKey, p)
		}
		return p
	}

	probeCLI("adb", "adb", "adb")
	probeCLI("scrcpy", "scrcpy", "scrcpy")
	probeCLI("jadx", "jadx", "jadx")
	probeCLI("apktool", "apktool", "apktool")
	probeCLI("aapt2", "aapt2", "aapt2")
	if p := findExecutable([]string{"apksigner"}, cliSearch...); p != "" {
		acc.addPath("apksigner", p)
	}
	probeCLI("radare2", "radare2", "r2", "radare2", "rizin")
	probeCLI("yara", "yara", "yara")
	probeCLI("upx", "upx", "upx")
	probeCLI("lldb", "lldb", "lldb")
	if p := findExecutable([]string{"otool"}, cliSearch...); p != "" {
		acc.addTool("otool-nm", "otool", p)
	}
	if p := findExecutable([]string{"nm"}, cliSearch...); p != "" {
		acc.addTool("otool-nm", "nm", p)
	}
	if p := findExecutable([]string{"lipo"}, cliSearch...); p != "" {
		acc.addTool("otool-nm", "lipo", p)
	}
	if p := findExecutable([]string{"rea"}, cliSearch...); p != "" {
		acc.addPath("rea", p)
	}
	probeCLI("ipsw", "ipsw", "ipsw")
	probeCLI("class-dump", "dsdump", "dsdump", "class-dump")
	probeCLI("pymobiledevice3", "pymobiledevice3", "pymobiledevice3")
	probeCLI("frida", "frida", "frida")
	probeCLI("frida-dexdump", "frida-dexdump", "frida-dexdump")
	probeCLI("objection", "objection", "objection")
	probeCLI("apkinspector", "apkinspector", "apkInspector", "apkinspector")

	if unidbgPath := acc.env.probeUnidbg(
		filepath.Join(home, "unidbg"),
		"/opt/unidbg",
	); unidbgPath != "" {
		acc.addTool("unidbg", "unidbg", unidbgPath)
	}

}
