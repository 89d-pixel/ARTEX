package revlab

import "sort"

// RequirementTier tells any new user on any machine whether a dependency is
// mandatory for core workflows, recommended for a specific track, or optional.
type RequirementTier string

const (
	TierRequired    RequirementTier = "required"
	TierRecommended RequirementTier = "recommended"
	TierOptional    RequirementTier = "optional"
)

// DoctorCategory groups environment checks by user-facing workflow capability.
type DoctorCategory string

const (
	CatCore      DoctorCategory = "core"
	CatAndroid   DoctorCategory = "android"
	CatIOS       DoctorCategory = "ios"
	CatNative    DoctorCategory = "native"
	CatDeobf     DoctorCategory = "deobfuscate"
	CatWindowsPE DoctorCategory = "windows_pe"
	CatTraffic   DoctorCategory = "traffic"
	CatCustom    DoctorCategory = "custom"
)

// OSInstallGuide gives concrete, copy-pasteable installation and configuration
// instructions for a single operating system so any user on any machine can
// self-service missing dependencies without asking for help.
type OSInstallGuide struct {
	Command   string   `json:"command,omitempty"`    // copyable CLI install command (brew / winget / apt / pip)
	EnvVars   []string `json:"env_vars,omitempty"`   // relevant environment variables (e.g. ANDROID_HOME, REVLAB_IDA_PATH)
	VerifyCmd string   `json:"verify_cmd,omitempty"` // command to confirm installation works
	DocsURL   string   `json:"docs_url,omitempty"`   // official download / setup page
	Notes     string   `json:"notes,omitempty"`      // OS-specific caveats (PATH, license, rootfs, etc.)
}

// DependencySpec describes one environment prerequisite checked by Environment Doctor.
type DependencySpec struct {
	ID            string                    `json:"id"`
	ToolID        string                    `json:"tool_id,omitempty"` // matching Catalog Tool.ID when applicable
	Name          string                    `json:"name"`
	Category      DoctorCategory            `json:"category"`
	Tier          RequirementTier           `json:"tier"`
	ApplicableOS  []HostOS                  `json:"applicable_os,omitempty"` // empty = darwin, windows, linux
	ImpactMissing string                    `json:"impact_missing"`          // plain-language degraded behavior when missing
	Fallback      string                    `json:"fallback,omitempty"`      // automatic fallback when absent
	Guides        map[HostOS]OSInstallGuide `json:"guides"`
}

// CheckStatus is the evaluated state of one dependency on a specific host.
type CheckStatus string

const (
	CheckOK             CheckStatus = "ok"
	CheckMissing        CheckStatus = "missing"
	CheckOptionalAbsent CheckStatus = "optional_missing"
	CheckNotApplicable  CheckStatus = "not_applicable"
)

// DoctorCheckResult is one evaluated row returned by GET /api/revlab/doctor.
type DoctorCheckResult struct {
	Error         string          `json:"error,omitempty"`
	ID            string          `json:"id"`
	ToolID        string          `json:"tool_id,omitempty"`
	Name          string          `json:"name"`
	Category      DoctorCategory  `json:"category"`
	Tier          RequirementTier `json:"tier"`
	Status        CheckStatus     `json:"status"`
	DetectedPath  string          `json:"detected_path,omitempty"`
	ImpactMissing string          `json:"impact_missing"`
	Fallback      string          `json:"fallback,omitempty"`
	Guide         OSInstallGuide  `json:"guide"`
}

// DoctorReport summarizes environment readiness for one host (or a synthetic
// "no host connected" template for a chosen OS so first-time users immediately
// see what to install and how to start revlab-hostd).
type DoctorReport struct {
	HostID             string              `json:"host_id"`
	HostName           string              `json:"host_name"`
	OS                 HostOS              `json:"os"`
	Arch               HostArch            `json:"arch,omitempty"`
	Online             bool                `json:"online"`
	ReadyCount         int                 `json:"ready_count"`
	MissingRequired    int                 `json:"missing_required"`
	MissingRecommended int                 `json:"missing_recommended"`
	MissingOptional    int                 `json:"missing_optional"`
	TotalApplicable    int                 `json:"total_applicable"`
	ScorePercent       int                 `json:"score_percent"`
	Checks             []DoctorCheckResult `json:"checks"`
}

var dependencySpecs = []DependencySpec{
	{
		ID: "adb", ToolID: "adb", Name: "Android Debug Bridge (ADB)", Category: CatAndroid, Tier: TierRequired,
		ImpactMissing: "Cannot detect, control, screenshot, install APKs, or configure proxy on Android devices/emulators.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install --cask android-platform-tools", EnvVars: []string{"ANDROID_HOME"}, VerifyCmd: "adb version", DocsURL: "https://developer.android.com/tools/releases/platform-tools"},
			HostWindows: {Command: "winget install Google.PlatformTools", EnvVars: []string{"ANDROID_HOME"}, VerifyCmd: "adb version", DocsURL: "https://developer.android.com/tools/releases/platform-tools", Notes: "Ensure platform-tools directory is in User PATH."},
			HostLinux:   {Command: "sudo apt-get update && sudo apt-get install -y android-tools-adb", VerifyCmd: "adb version"},
		},
	},
	{
		ID: "scrcpy", ToolID: "scrcpy", Name: "scrcpy (Low-Latency Mirror)", Category: CatAndroid, Tier: TierRecommended,
		ImpactMissing: "Live screen falls back to ADB screencap frames (higher latency, lower FPS).",
		Fallback:      "ADB exec-out screencap fallback works out of the box.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install scrcpy", VerifyCmd: "scrcpy --version", DocsURL: "https://github.com/Genymobile/scrcpy"},
			HostWindows: {Command: "winget install Genymobile.scrcpy", VerifyCmd: "scrcpy --version", DocsURL: "https://github.com/Genymobile/scrcpy"},
			HostLinux:   {Command: "sudo apt-get install -y scrcpy", VerifyCmd: "scrcpy --version"},
		},
	},
	{
		ID: "android-emulator", ToolID: "avd", Name: "Android Emulator (MuMu / LDPlayer / AVD)", Category: CatAndroid, Tier: TierRecommended,
		ImpactMissing: "No local Android emulator available; dynamic testing requires a physical USB device or remote ADB.",
		Fallback:      "Connect a physical Android device via USB or remote ADB (adb connect host:port).",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install --cask android-studio", EnvVars: []string{"ANDROID_HOME=$HOME/Library/Android/sdk"}, VerifyCmd: "emulator -list-avds", DocsURL: "https://developer.android.com/studio", Notes: "Or install MuMuPlayer Pro for ARM64 rootable Android on Apple Silicon."},
			HostWindows: {Command: "winget install Google.AndroidStudio", EnvVars: []string{"ANDROID_HOME=%LOCALAPPDATA%\\Android\\Sdk"}, VerifyCmd: "emulator -list-avds", DocsURL: "https://developer.android.com/studio", Notes: "Also supports MuMu 12 (MuMuManager.exe) and LDPlayer (dnconsole.exe)."},
			HostLinux:   {Command: "docker compose -f docker-compose.yml -f docker-compose.revlab.yml --profile redroid up -d", VerifyCmd: "adb connect 127.0.0.1:5555", DocsURL: "https://github.com/remote-android/redroid-doc", Notes: "Requires Linux kernel binder/ashmem modules for redroid."},
		},
	},
	{
		ID: "frida", ToolID: "frida", Name: "Frida CLI & Python Runtime", Category: CatAndroid, Tier: TierRecommended,
		ImpactMissing: "Dynamic Java/Obj-C/Native method tracing and runtime call-graph hit recording unavailable.",
		Fallback:      "Static analysis + offline Unicorn/Qiling emulation remain fully available.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "python3 -m venv ~/.venvs/revlab && ~/.venvs/revlab/bin/pip install frida-tools unicorn capstone androguard uiautomator2", EnvVars: []string{"REVLAB_PYTHON=$HOME/.venvs/revlab/bin/python3"}, VerifyCmd: "frida --version", DocsURL: "https://frida.re/docs/installation/"},
			HostWindows: {Command: "py -3.12 -m venv %USERPROFILE%\\.venvs\\revlab && %USERPROFILE%\\.venvs\\revlab\\Scripts\\pip install frida-tools unicorn capstone androguard uiautomator2", EnvVars: []string{"REVLAB_PYTHON=%USERPROFILE%\\.venvs\\revlab\\Scripts\\python.exe"}, VerifyCmd: "frida --version", DocsURL: "https://frida.re/docs/installation/"},
			HostLinux:   {Command: "python3 -m venv ~/.venvs/revlab && ~/.venvs/revlab/bin/pip install frida-tools unicorn capstone androguard uiautomator2", EnvVars: []string{"REVLAB_PYTHON=$HOME/.venvs/revlab/bin/python3"}, VerifyCmd: "frida --version"},
		},
	},
	{
		ID: "jadx", ToolID: "jadx", Name: "JADX (APK/DEX Decompiler)", Category: CatAndroid, Tier: TierRecommended,
		ImpactMissing: "Host-side APK/DEX Java decompilation unavailable unless the rea MCP container is enabled.",
		Fallback:      "Use the bundled Dockerfile.mcp-rea container or revlab-static sandbox MCP.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install jadx apktool", VerifyCmd: "jadx --version", DocsURL: "https://github.com/skylot/jadx"},
			HostWindows: {Command: "winget install skylot.jadx", VerifyCmd: "jadx --version", DocsURL: "https://github.com/skylot/jadx", Notes: "Requires JDK 17+ in PATH."},
			HostLinux:   {Command: "docker build -f Dockerfile.mcp-rea --target rea -t artex-mcp-rea:local .", VerifyCmd: "jadx --version", DocsURL: "https://github.com/skylot/jadx/releases", Notes: "Either install the jadx release archive into PATH or use the bundled ARTEX rea MCP image."},
		},
	},
	{
		ID: "apktool", ToolID: "apktool", Name: "Apktool (Smali & Manifest Decoder)", Category: CatAndroid, Tier: TierRecommended,
		ImpactMissing: "Host-side smali decode and APK repackaging disabled unless revlab-static sandbox is active.",
		Fallback:      "Handled automatically by the revlab-static Docker MCP container.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install apktool", VerifyCmd: "apktool --version", DocsURL: "https://apktool.org"},
			HostWindows: {Command: "choco install apktool", VerifyCmd: "apktool --version", DocsURL: "https://apktool.org/docs/install"},
			HostLinux:   {Command: "sudo apt-get install -y apktool", VerifyCmd: "apktool --version"},
		},
	},
	{
		ID: "ghidra", ToolID: "ghidra", Name: "Ghidra (Headless Native Decompiler)", Category: CatNative, Tier: TierRecommended,
		ImpactMissing: "Host-native headless decompilation unavailable; falls back to ARTEX's Docker Ghidra sidecar or radare2.",
		Fallback:      "Enable docker-compose.ghidra.yml sidecar (ARTEX_GHIDRA_URL=http://ghidra:9090).",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install --cask ghidra", EnvVars: []string{"GHIDRA_INSTALL_DIR"}, VerifyCmd: "analyzeHeadless -help", DocsURL: "https://ghidra-sre.org", Notes: "Native ARM64 Ghidra is much faster than amd64 Docker emulation on Apple Silicon."},
			HostWindows: {Command: "winget install NationalSecurityAgency.Ghidra", EnvVars: []string{"GHIDRA_INSTALL_DIR"}, VerifyCmd: "analyzeHeadless.bat -help", DocsURL: "https://ghidra-sre.org"},
			HostLinux:   {Command: "docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d", EnvVars: []string{"ARTEX_GHIDRA_URL=http://ghidra:9090"}, DocsURL: "https://ghidra-sre.org"},
		},
	},
	{
		ID: "neverd", ToolID: "neverd", Name: "NeverD (Native C++ Engine)", Category: CatNative, Tier: TierRecommended,
		ImpactMissing: "High-speed native C++ disassembly, decompilation, CFG and call graph analysis unavailable.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --config Release", EnvVars: []string{"REVLAB_NEVERD_PATH"}, VerifyCmd: "neverd --version", Notes: "From the NeverD source directory, build with Xcode command line tools and CMake. Set REVLAB_NEVERD_PATH to the resulting neverd executable."},
			HostWindows: {Command: "cmake -S . -B build -A x64 && cmake --build build --config Release", EnvVars: []string{"REVLAB_NEVERD_PATH"}, VerifyCmd: "neverd.exe --version", Notes: "Run in a Visual Studio C++ developer command prompt from the NeverD sources. Set REVLAB_NEVERD_PATH to the built neverd.exe."},
			HostLinux:   {Command: "cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --config Release", EnvVars: []string{"REVLAB_NEVERD_PATH"}, VerifyCmd: "neverd --version", Notes: "Build from NeverD sources with CMake and a C++ compiler. Set REVLAB_NEVERD_PATH to the resulting neverd executable."},
		},
	}, {
		ID: "ida", ToolID: "ida", Name: "IDA Pro (Optional Licensed Native Engine)", Category: CatNative, Tier: TierOptional,
		ImpactMissing: "Headless IDA Pro / Hex-Rays batch analysis disabled; Ghidra and radare2 remain active.",
		Fallback:      "Ghidra + radare2 provide full open-source native decompilation and CFG export.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {EnvVars: []string{"REVLAB_IDA_PATH=/Applications/IDA Professional 9.x.app/Contents/MacOS/idat"}, VerifyCmd: "\"$REVLAB_IDA_PATH\" -?", DocsURL: "https://hex-rays.com", Notes: "Commercial software. Set REVLAB_IDA_PATH explicitly to opt in."},
			HostWindows: {EnvVars: []string{"REVLAB_IDA_PATH=C:\\Program Files\\IDA Professional 9.x\\idat64.exe"}, VerifyCmd: "\"%REVLAB_IDA_PATH%\" -?", DocsURL: "https://hex-rays.com", Notes: "Commercial software. Set REVLAB_IDA_PATH explicitly to opt in."},
			HostLinux:   {EnvVars: []string{"REVLAB_IDA_PATH=/opt/idapro/idat64"}, DocsURL: "https://hex-rays.com", Notes: "Commercial software. Set REVLAB_IDA_PATH explicitly to opt in."},
		},
	},
	{
		ID: "radare2", ToolID: "radare2", Name: "radare2 / Rizin + YARA", Category: CatNative, Tier: TierRecommended,
		ImpactMissing: "Fast scriptable disassembly, CFG stats, and YARA crypto/obfuscation fingerprinting degraded.",
		Fallback:      "Pure Python magic/constant scanning in revlab-static still runs.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "brew install radare2 yara upx", VerifyCmd: "r2 -v && yara --version", DocsURL: "https://rada.re"},
			HostWindows: {Command: "winget install radareorg.radare2 && winget install VirusTotal.YARA", VerifyCmd: "r2 -v", DocsURL: "https://rada.re"},
			HostLinux:   {Command: "sudo apt-get install -y radare2 yara upx-ucl", VerifyCmd: "r2 -v && yara --version"},
		},
	},
	{
		ID: "unicorn", ToolID: "unicorn", Name: "Unicorn Engine & Capstone (Offline Emulation)", Category: CatDeobf, Tier: TierRecommended,
		ImpactMissing: "Host-side CPU snippet emulation and differential algorithm verification unavailable.",
		Fallback:      "Run Unicorn / Qiling / angr / Z3 inside the revlab-static Docker MCP sandbox.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "~/.venvs/revlab/bin/pip install unicorn capstone z3-solver", VerifyCmd: "python3 -c \"import unicorn; print(unicorn.__version__)\"", DocsURL: "https://www.unicorn-engine.org"},
			HostWindows: {Command: "pip install unicorn capstone z3-solver", VerifyCmd: "python -c \"import unicorn; print(unicorn.__version__)\"", DocsURL: "https://www.unicorn-engine.org"},
			HostLinux:   {Command: "pip install unicorn capstone z3-solver", VerifyCmd: "python3 -c \"import unicorn; print(unicorn.__version__)\""},
		},
	},
	{
		ID: "revlab-static-docker", ToolID: "angr", Name: "revlab-static Sandbox Image (OLLVM/MBA/VM/Blutter/Il2Cpp)", Category: CatDeobf, Tier: TierOptional,
		ImpactMissing: "Heavy isolated Python 3.12 symbolic/deobf tools (angr, Triton, Qiling, msynth, Simplify, Blutter, Il2CppDumper) are not built yet.",
		Fallback:      "Host-native Unicorn, radare2, Ghidra, and IDA goomba continue working.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {Command: "docker compose -f docker-compose.yml -f docker-compose.revlab.yml --profile build-only build artex-mcp-revlab-static", VerifyCmd: "docker images artex-mcp-revlab-static:local", Notes: "Register as stdio MCP named revlab-static in ARTEX MCP management page."},
			HostWindows: {Command: "docker compose -f docker-compose.yml -f docker-compose.revlab.yml --profile build-only build artex-mcp-revlab-static", VerifyCmd: "docker images artex-mcp-revlab-static:local"},
			HostLinux:   {Command: "docker compose -f docker-compose.yml -f docker-compose.revlab.yml --profile build-only build artex-mcp-revlab-static", VerifyCmd: "docker images artex-mcp-revlab-static:local"},
		},
	},
	{
		ID: "lldb-xcode", ToolID: "lldb", Name: "LLDB / otool / Xcode CLI (macOS & iOS)", Category: CatIOS, Tier: TierOptional,
		ApplicableOS:  []HostOS{HostDarwin, HostLinux},
		ImpactMissing: "Mach-O load-command inspection and LLDB debugging unavailable on this host.",
		Fallback:      "Use ipsw/dsdump inside revlab-static for offline IPA/Mach-O inspection.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin: {Command: "xcode-select --install && sudo xcodebuild -license accept", VerifyCmd: "lldb --version && otool -V", Notes: "Accepting the Xcode license unlocks full iOS device support."},
			HostLinux:  {Command: "sudo apt-get install -y lldb", VerifyCmd: "lldb --version"},
		},
	},
	{
		ID: "x64dbg", ToolID: "x64dbg", Name: "x64dbg / WinDbg CDB (Windows PE Debugging)", Category: CatWindowsPE, Tier: TierOptional,
		ApplicableOS:  []HostOS{HostWindows},
		ImpactMissing: "Windows PE dynamic debugging and Scylla IAT dumping unavailable on this Windows host.",
		Fallback:      "Static PE analysis via Ghidra, IDA, radare2, and LIEF still works on any OS.",
		Guides: map[HostOS]OSInstallGuide{
			HostWindows: {Command: "winget install x64dbg.x64dbg && winget install Microsoft.WinDbg", EnvVars: []string{"REVLAB_X64DBG_PATH"}, VerifyCmd: "where cdb.exe", DocsURL: "https://x64dbg.com"},
		},
	},
	{
		ID: "artex-mitm-ca", ToolID: "artex-mitm", Name: "ARTEX Recording Proxy (:8788) & CA Cert", Category: CatTraffic, Tier: TierRecommended,
		ImpactMissing: "HTTPS traffic capture and evidence.Bind correlation for mobile apps are inactive until traffic capture is enabled.",
		Guides: map[HostOS]OSInstallGuide{
			HostDarwin:  {EnvVars: []string{"ARTEX_CAPTURE_UPSTREAM=artex:8788", "ARTEX_MCP_ALLOW_LOCAL=1"}, VerifyCmd: "ls -la data/traffic/_ca/mitmproxy-ca-cert.pem", Notes: "Download CA from /api/revlab/proxy/ca.pem and install on emulator."},
			HostWindows: {EnvVars: []string{"ARTEX_CAPTURE_UPSTREAM=artex:8788", "ARTEX_MCP_ALLOW_LOCAL=1"}, VerifyCmd: "dir data\\traffic\\_ca\\mitmproxy-ca-cert.pem", Notes: "Download CA from /api/revlab/proxy/ca.pem and install on emulator."},
			HostLinux:   {EnvVars: []string{"ARTEX_CAPTURE_UPSTREAM=artex:8788", "ARTEX_MCP_ALLOW_LOCAL=1"}, VerifyCmd: "ls -la data/traffic/_ca/mitmproxy-ca-cert.pem"},
		},
	},
}

// DependencySpecs returns a sorted copy of all Environment Doctor specs.
func DependencySpecs() []DependencySpec {
	out := make([]DependencySpec, len(dependencySpecs))
	copy(out, dependencySpecs)
	return out
}

// EvaluateReadiness scores a HostNode (with optional detected path map and CA
// availability flag) against all OS-applicable dependencies and attaches
// OS-specific install/config remediation guides for every missing item.
func EvaluateReadiness(host HostNode, toolPaths map[string]string, caCertReady bool) DoctorReport {
	return EvaluateHost(host, toolPaths, caCertReady)
}

// EvaluateHost includes locally registered tools without adding them to the global catalog.
func EvaluateHost(host HostNode, toolPaths map[string]string, caCertReady bool, custom ...DoctorCheckResult) DoctorReport {
	targetOS := host.OS
	if targetOS == "" {
		targetOS = HostDarwin
	}
	report := DoctorReport{
		HostID:   host.ID,
		HostName: host.Name,
		OS:       targetOS,
		Arch:     host.Arch,
		Online:   host.Online,
		Checks:   make([]DoctorCheckResult, 0, len(dependencySpecs)),
	}

	for _, spec := range dependencySpecs {
		if !specAppliesToOS(spec, targetOS) {
			continue
		}
		detected, path := isDependencyPresent(spec, host, toolPaths, caCertReady)
		guide := guideForOS(spec, targetOS)

		var st CheckStatus
		switch {
		case detected:
			st = CheckOK
		case spec.Tier != TierOptional:
			st = CheckMissing
		default:
			st = CheckOptionalAbsent
		}

		report.Checks = append(report.Checks, DoctorCheckResult{
			ID:            spec.ID,
			ToolID:        spec.ToolID,
			Name:          spec.Name,
			Category:      spec.Category,
			Tier:          spec.Tier,
			Status:        st,
			DetectedPath:  path,
			ImpactMissing: spec.ImpactMissing,
			Fallback:      spec.Fallback,
			Guide:         guide,
		})
	}

	for _, check := range custom {
		if check.Status == CheckNotApplicable {
			continue
		}
		if check.Category == "" {
			check.Category = CatCustom
		}
		if check.Tier == "" {
			check.Tier = TierOptional
		}
		if check.Status != CheckOK || !host.Online {
			check.Status = CheckMissing
			if check.Tier == TierOptional {
				check.Status = CheckOptionalAbsent
			}
		}
		report.Checks = append(report.Checks, check)
	}
	report.TotalApplicable = len(report.Checks)
	for _, check := range report.Checks {
		switch {
		case check.Status == CheckOK:
			report.ReadyCount++
		case check.Tier == TierRequired:
			report.MissingRequired++
		case check.Tier == TierRecommended:
			report.MissingRecommended++
		default:
			report.MissingOptional++
		}
	}
	if report.TotalApplicable > 0 {
		report.ScorePercent = (report.ReadyCount * 100) / report.TotalApplicable
	}
	sort.SliceStable(report.Checks, func(i, j int) bool {
		a, b := report.Checks[i], report.Checks[j]
		if a.Status == CheckMissing && b.Status == CheckMissing {
			return a.Tier == TierRequired && b.Tier != TierRequired
		}
		return statusSortRank(a.Status) < statusSortRank(b.Status)
	})
	return report
}

func specAppliesToOS(spec DependencySpec, os HostOS) bool {
	if len(spec.ApplicableOS) == 0 {
		return true
	}
	for _, x := range spec.ApplicableOS {
		if x == os {
			return true
		}
	}
	return false
}

func isDependencyPresent(spec DependencySpec, host HostNode, toolPaths map[string]string, caCertReady bool) (bool, string) {
	if !host.Online && spec.ID != "artex-mitm-ca" {
		return false, ""
	}
	switch spec.ID {
	case "artex-mitm-ca":
		if caCertReady {
			return true, "data/traffic/_ca/mitmproxy-ca-cert.pem"
		}
		return false, ""
	case "android-emulator":
		for _, id := range []string{"mumu", "ldplayer", "avd", "redroid"} {
			if host.HasTool(id) || toolPaths[id] != "" {
				return true, toolPaths[id]
			}
		}
		if host.HasOnlineDevice(PlatformAndroid) {
			return true, "connected-device"
		}
		return false, ""
	default:
		if p := toolPaths[spec.ToolID]; p != "" {
			return true, p
		}
		if spec.ToolID != "" && host.HasTool(spec.ToolID) {
			return true, toolPaths[spec.ToolID]
		}
		if p := toolPaths[spec.ID]; p != "" {
			return true, p
		}
		return false, ""
	}
}

func guideForOS(spec DependencySpec, os HostOS) OSInstallGuide {
	if g, ok := spec.Guides[os]; ok {
		return g
	}
	if g, ok := spec.Guides[HostLinux]; ok {
		return g
	}
	for _, g := range spec.Guides {
		return g
	}
	return OSInstallGuide{}
}

func statusSortRank(s CheckStatus) int {
	switch s {
	case CheckMissing:
		return 0
	case CheckOptionalAbsent:
		return 1
	case CheckOK:
		return 2
	default:
		return 3
	}
}
