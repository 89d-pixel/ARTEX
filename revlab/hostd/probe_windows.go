//go:build windows

package hostd

import (
	"context"
	"os"
	"path/filepath"
)

func probeOS(ctx context.Context, acc *probeAcc) {
	home, _ := os.UserHomeDir()
	localAppData := os.Getenv("LOCALAPPDATA")
	appData := os.Getenv("APPDATA")
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	progFiles86 := os.Getenv("ProgramFiles(x86)")
	if progFiles86 == "" {
		progFiles86 = `C:\Program Files (x86)`
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	chocoRoot := envValue("ChocolateyInstall")
	if chocoRoot == "" {
		chocoRoot = filepath.Join(programData, "chocolatey")
	}
	scoopRoot := envValue("SCOOP")
	if scoopRoot == "" && home != "" {
		scoopRoot = filepath.Join(home, "scoop")
	}
	// Package-manager shim dirs are searched even when hostd runs as a service
	// whose PATH lacks the interactive user's additions.
	pkgDirs := dedupeExistingDirs([]string{
		filepath.Join(scoopRoot, "shims"),
		filepath.Join(chocoRoot, "bin"),
	})

	// 1. IDA Pro: REVLAB_IDA_PATH, then %ProgramFiles%\IDA Professional*\ / IDA*\
	idaDir := ""
	if idat := acc.env.idaFromEnv(); idat != "" {
		acc.addTool("ida", "ida", idat)
		idaDir = filepath.Dir(idat)
	} else {
		for _, dir := range newestGlobDirs(
			filepath.Join(progFiles, "IDA Professional*"),
			filepath.Join(progFiles, "IDA*"),
		) {
			if idat := firstExistingFile(filepath.Join(dir, "idat64.exe"), filepath.Join(dir, "idat.exe")); idat != "" {
				acc.addTool("ida", "ida", idat)
				idaDir = dir
				break
			}
		}
	}
	if idaDir != "" {
		if idalib := filepath.Join(idaDir, "libidalib.dll"); fileExists(idalib) {
			acc.addTool("ida", "ida_lib", idalib)
		}
		if goomba := filepath.Join(idaDir, "plugins", "goomba.dll"); fileExists(goomba) {
			acc.addTool("goomba", "goomba", goomba)
		}
	}
	idaUserDefault := ""
	if appData != "" {
		idaUserDefault = filepath.Join(appData, "Hex-Rays", "IDA Pro")
	}
	if idaUser := acc.env.idaUserDir(idaUserDefault); idaUser != "" {
		if idaMCP := filepath.Join(idaUser, "plugins", "ida-mcp"); pathExists(idaMCP) {
			acc.addPath("ida_mcp", idaMCP)
		}
	}

	// 2. x64dbg: REVLAB_X64DBG_PATH, scoop/choco/manual installs, PATH, then
	// the legacy C:\Tools layout. WinDbg CDB. Ghidra.
	x64dbgPath := acc.env.x64dbgFromEnv()
	if x64dbgPath == "" {
		x64dbgPath = firstExistingFile(
			filepath.Join(scoopRoot, "apps", "x64dbg", "current", "release", "x64", "x64dbg.exe"),
			filepath.Join(chocoRoot, "lib", "x64dbg.portable", "tools", "release", "x64", "x64dbg.exe"),
			filepath.Join(progFiles, "x64dbg", "release", "x64", "x64dbg.exe"),
			`C:\x64dbg\release\x64\x64dbg.exe`,
		)
	}
	if x64dbgPath == "" {
		x64dbgPath = findExecutable([]string{"x64dbg.exe", "x96dbg.exe"}, pkgDirs...)
	}
	if x64dbgPath == "" {
		x64dbgPath = firstExistingFile(
			`C:\Tools\x64dbg\release\x64\x64dbg.exe`,
			`C:\Tools\x64dbg\release\x96dbg.exe`,
		)
	}
	if x64dbgPath != "" {
		acc.addTool("x64dbg", "x64dbg", x64dbgPath)
	}

	// NeverD CLI (fast native disassembly & decompilation)
	if neverd := acc.env.neverdFromEnv(); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	} else if neverd := findExecutable([]string{"neverd.exe"}, pkgDirs...); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	} else if neverd := firstExistingFile(
		filepath.Join(progFiles, "NeverD", "neverd.exe"),
	); neverd != "" {
		acc.addTool("neverd", "neverd", neverd)
	}

	cdbCandidates := []string{
		filepath.Join(progFiles86, "Windows Kits", "10", "Debuggers", "x64", "cdb.exe"),
		filepath.Join(progFiles, "Windows Kits", "10", "Debuggers", "x64", "cdb.exe"),
	}
	if p := firstExistingFile(cdbCandidates...); p != "" {
		acc.addTool("windbg", "cdb", p)
	} else if p := findExecutable([]string{"cdb.exe"}); p != "" {
		acc.addTool("windbg", "cdb", p)
	}

	ghidraGlobs := []string{
		filepath.Join(scoopRoot, "apps", "ghidra", "current", "support", "analyzeHeadless.bat"),
		filepath.Join(chocoRoot, "lib", "ghidra", "tools", "ghidra_*", "support", "analyzeHeadless.bat"),
		filepath.Join(progFiles, "ghidra*", "support", "analyzeHeadless.bat"),
		`C:\ghidra*\support\analyzeHeadless.bat`,
	}
	if home != "" {
		ghidraGlobs = append(ghidraGlobs, filepath.Join(home, "ghidra*", "support", "analyzeHeadless.bat"))
	}
	if p := acc.env.ghidraHeadless("analyzeHeadless.bat", ghidraGlobs, pkgDirs...); p != "" {
		acc.addTool("ghidra", "ghidra", p)
	}

	// 3. Emulators: LDPlayer (dnconsole.exe), MuMu 12 (MuMuManager.exe), Android AVD
	ldCandidates := []string{
		`C:\LDPlayer\LDPlayer9\dnconsole.exe`,
		`C:\LDPlayer\LDPlayer4.0\dnconsole.exe`,
	}
	if m := newestGlobMatch(`C:\LDPlayer\LDPlayer*\dnconsole.exe`); m != "" {
		ldCandidates = append([]string{m}, ldCandidates...)
	}
	if p := firstExistingFile(ldCandidates...); p != "" {
		acc.addTool("ldplayer", "ldplayer", p)
	} else if p := findExecutable([]string{"dnconsole.exe"}); p != "" {
		acc.addTool("ldplayer", "ldplayer", p)
	}

	mumuCandidates := []string{
		filepath.Join(progFiles, "Netease", "MuMuPlayer-12.0", "shell", "MuMuManager.exe"),
		filepath.Join(progFiles, "Netease", "MuMu Player 12", "shell", "MuMuManager.exe"),
	}
	if m := newestGlobMatch(filepath.Join(progFiles, "Netease", "MuMu*", "shell", "MuMuManager.exe")); m != "" {
		mumuCandidates = append([]string{m}, mumuCandidates...)
	}
	if p := firstExistingFile(mumuCandidates...); p != "" {
		acc.addTool("mumu", "mumu", p)
	} else if p := findExecutable([]string{"MuMuManager.exe"}); p != "" {
		acc.addTool("mumu", "mumu", p)
	}

	defaultSDK := ""
	if localAppData != "" {
		defaultSDK = filepath.Join(localAppData, "Android", "Sdk")
	}
	sdkRoot := acc.env.androidSDKRoot(defaultSDK)
	extraDirs := append(acc.env.pythonEnvBinDirs(), pkgDirs...)
	if sdkRoot != "" {
		if emu := filepath.Join(sdkRoot, "emulator", "emulator.exe"); fileExists(emu) {
			acc.addTool("avd", "avd_emulator", emu)
		}
		if pt := filepath.Join(sdkRoot, "platform-tools"); dirExists(pt) {
			extraDirs = append(extraDirs, pt)
		}
		if bt := newestGlobMatch(filepath.Join(sdkRoot, "build-tools", "*")); bt != "" {
			extraDirs = append(extraDirs, bt)
		}
	}
	if avdDir := acc.env.androidAVDDir(home); avdDir != "" {
		if avds := probeAVDNames(avdDir); len(avds) > 0 {
			acc.avdNames = avds
			acc.addPath("avd_dir", avdDir)
		}
	}

	// 4. Python RE environment: REVLAB_PYTHON > VIRTUAL_ENV > CONDA_PREFIX >
	// PATH / python.org per-user installs / ~\.venvs\* with RE modules.
	pyDirs := append([]string{}, extraDirs...)
	if localAppData != "" {
		pyDirs = append(pyDirs, newestGlobDirs(filepath.Join(localAppData, "Programs", "Python", "Python3*"))...)
	}
	pyDirs = append(pyDirs, newestGlobDirs(filepath.Join(progFiles, "Python3*"))...)
	pyPath, mods := acc.env.selectPython(func(p string) map[string]bool {
		return probePythonModules(ctx, p, []string{"frida", "unicorn", "androguard", "uiautomator2", "capstone", "mitmproxy"})
	}, []string{"python.exe", "python3.exe"}, home, pyDirs...)
	if pyPath != "" {
		acc.pythonPath = pyPath
		acc.addPath("python", pyPath)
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
		// pip puts frida.exe/objection.exe in Scripts\ next to (or under) python.exe.
		pyHome := filepath.Dir(pyPath)
		extraDirs = append(dedupeExistingDirs([]string{pyHome, filepath.Join(pyHome, "Scripts")}), extraDirs...)
	}

	// 5. CLI Tools
	probeCLI := func(catalogID, pathKey string, names ...string) string {
		p := findExecutable(names, extraDirs...)
		if p != "" {
			acc.addTool(catalogID, pathKey, p)
		}
		return p
	}

	probeCLI("adb", "adb", "adb.exe")
	probeCLI("scrcpy", "scrcpy", "scrcpy.exe")
	probeCLI("frida", "frida", "frida.exe")
	probeCLI("radare2", "radare2", "r2.exe", "radare2.exe", "rizin.exe")
	probeCLI("yara", "yara", "yara64.exe", "yara.exe")
	probeCLI("upx", "upx", "upx.exe")
	probeCLI("de4dot", "de4dot", "de4dot.exe")
	probeCLI("novmp", "novmp", "NoVmp.exe")
	probeCLI("jadx", "jadx", "jadx.bat", "jadx.exe")
	probeCLI("apktool", "apktool", "apktool.bat", "apktool.exe")
	probeCLI("aapt2", "aapt2", "aapt2.exe")
	if p := findExecutable([]string{"apksigner.bat", "apksigner.exe"}, extraDirs...); p != "" {
		acc.addPath("apksigner", p)
	}
	probeCLI("frida-dexdump", "frida-dexdump", "frida-dexdump.exe")
	probeCLI("pymobiledevice3", "pymobiledevice3", "pymobiledevice3.exe")

	if unidbgPath := acc.env.probeUnidbg(filepath.Join(home, "unidbg"), `C:\Tools\unidbg` /* legacy fallback */); unidbgPath != "" {
		acc.addTool("unidbg", "unidbg", unidbgPath)
	}

}
