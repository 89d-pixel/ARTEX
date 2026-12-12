package revlab

import "sort"

// ToolClass groups a tool by how it operates, which decides where it runs and
// what guardrails apply.
type ToolClass string

const (
	ClassStatic       ToolClass = "static"       // reads the artifact, never runs it
	ClassDeobfuscate  ToolClass = "deobfuscate"  // OLLVM, MBA, VM/VMP devirtualization, AST/DEX deobf
	ClassEmulation    ToolClass = "emulation"    // runs code in a CPU/OS emulator, no real device
	ClassDynamic      ToolClass = "dynamic"      // instruments or debugs a running process
	ClassUnpack       ToolClass = "unpack"       // defeats packing/encryption to recover clean code
	ClassProvisioning ToolClass = "provisioning" // creates/manages a device or emulator
	ClassNetwork      ToolClass = "network"      // intercepts or inspects traffic
)

// Availability says how a tool is provisioned relative to the task runtime.
type Availability string

const (
	// Bundled ships in an ARTEX image/sidecar (revlab-static, ghidra, redroid).
	Bundled Availability = "bundled"
	// HostNative runs on an operator macOS/Windows/Linux machine via revlab-hostd.
	HostNative Availability = "host_native"
	// HostMCP runs over an operator-managed MCP server (e.g. rea, ida-mcp).
	HostMCP Availability = "host_mcp"
	// External needs a commercial license or cloud credential (e.g. Corellium).
	External Availability = "external"
)

// Tool is one catalog entry. The catalog is the single source of truth the UI
// renders as the toolkit panel, hostd probes against, and the planner consults.
type Tool struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Class       ToolClass        `json:"class"`
	Plane       ExecutionPlane   `json:"plane"`
	Approval    ToolApprovalTier `json:"approval"`
	Platforms   []Platform       `json:"platforms"`
	HostOS      []HostOS         `json:"host_os,omitempty"` // empty = any OS / container
	Phases      []Phase          `json:"phases"`
	Avail       Availability     `json:"availability"`
	Skill       string           `json:"skill,omitempty"`
	Purpose     string           `json:"purpose"`
	Upstream    string           `json:"upstream,omitempty"`
	LicenseNote string           `json:"license_note,omitempty"`
}

// catalog is the registered cross-platform toolkit (macOS + Windows + Sandbox).
// Add new tools here; Catalog() returns a sorted copy so UI ordering is stable.
var catalog = []Tool{
	// ---- Static: Android ----
	{ID: "jadx", Name: "JADX / REA", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: HostMCP, Skill: "rea",
		Purpose: "DEX->Java decompile (with --deobf), class/method graph, string and endpoint extraction via rea/jadx MCP.", Upstream: "https://github.com/skylot/jadx"},
	{ID: "apktool", Name: "Apktool", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseStaticTriage}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Decode resources and smali, rebuild AndroidManifest and re-package patched APKs.", Upstream: "https://github.com/iBotPeaches/Apktool"},
	{ID: "aapt2", Name: "aapt2 / apksigner", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseStaticTriage}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Dump APK badging, permissions, exported components, SDK versions and sign rebuilt APKs."},
	{ID: "androguard", Name: "Androguard", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Programmatic DEX analysis: cross-references, method call graph, certificate and manifest parsing.", Upstream: "https://github.com/androguard/androguard"},
	{ID: "apkid", Name: "APKiD", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseStaticTriage}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Fingerprint Android compilers, packers (jiagu/secneo/bangcle), obfuscators and anti-VM/debug guards.", Upstream: "https://github.com/rednaga/APKiD"},
	{ID: "apkinspector", Name: "apkInspector", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseStaticTriage}, Avail: HostNative, Skill: "revlab-mobile-static",
		Purpose: "Inspect ZIP tampering, APK v1/v2/v3 signatures and tampered manifest headers.", Upstream: "https://github.com/erev0s/apkInspector"},
	{ID: "dex2jar", Name: "dex2jar", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Convert DEX to JAR for bytecode-level inspection when Java decompilation fails.", Upstream: "https://github.com/pxb1988/dex2jar"},

	// ---- Static: iOS / macOS ----
	{ID: "class-dump", Name: "dsdump / class-dump", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformIOS, PlatformMacOS}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Recover Objective-C class/protocol/method declarations and Swift type metadata from Mach-O.", Upstream: "https://github.com/DerekSelander/dsdump"},
	{ID: "ipsw", Name: "ipsw", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformIOS, PlatformMacOS}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-mobile-static",
		Purpose: "Parse IPA/Info.plist/entitlements, dyld_shared_cache extraction, Mach-O and Swift metadata dump.", Upstream: "https://github.com/blacktop/ipsw"},
	{ID: "otool-nm", Name: "otool / nm / lipo", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformIOS, PlatformMacOS, PlatformNative}, HostOS: []HostOS{HostDarwin}, Phases: []Phase{PhaseStaticTriage}, Avail: HostNative, Skill: "revlab-mobile-static",
		Purpose: "Inspect Mach-O load commands, cryptid, linked dylibs, symbols and fat-binary slices on macOS."},

	// ---- Static: native / cross-platform (Windows PE, ELF, Mach-O, .so) ----
	{ID: "ida", Name: "IDA Pro + Hex-Rays (idalib / ida-mcp)", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		HostOS:    []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-native-re",
		Purpose: "Headless batch analysis via idalib/idat and interactive queries via ida-mcp on operator macOS/Windows IDA Pro (9.5 verified locally).", Upstream: "https://hex-rays.com", LicenseNote: "uses operator's local IDA Pro installation when detected by revlab-hostd."},
	{ID: "ghidra", Name: "Ghidra (Native ARM64 / Sidecar)", Class: ClassStatic, Plane: PlaneSidecar, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		Phases:    []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "ghidra",
		Purpose: "Decompile native binaries, resolve JNI_OnLoad/exports, rank attack surface and export native call graphs (host ARM64 Ghidra preferred on macOS, sidecar fallback on Linux).", Upstream: "https://github.com/NationalSecurityAgency/ghidra"},
	{ID: "neverd", Name: "NeverD CLI (Fast Native Disasm / Decompile)", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		HostOS:    []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-native-re",
		Purpose: "High-speed native C++ binary engine: fast disassembly (disasm --annotate), C/Rust decompilation, CFG/callgraph extraction, strings/imports/exports and mobile recovery via revlab_neverd_analyze.", Upstream: "https://github.com/NeverSight/NeverD"},
	{ID: "radare2", Name: "radare2 / Rizin", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		HostOS:    []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-native-re",
		Purpose: "Scriptable disassembly, ESIL analysis, binary diffing and CFG export (compatible with local r2 and rizin).", Upstream: "https://github.com/radareorg/radare2"},
	{ID: "yara", Name: "YARA", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAny}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseStaticTriage}, Avail: HostNative, Skill: "revlab-native-re",
		Purpose: "Signature scanning for crypto constants, packers, VMProtect/OLLVM patterns and malware rules.", Upstream: "https://github.com/VirusTotal/yara"},
	{ID: "lief", Name: "LIEF / pyelftools", Class: ClassStatic, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		Phases:    []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-native-re",
		Purpose: "Parse and instrument ELF, PE and Mach-O headers, sections, imports/exports and relocations.", Upstream: "https://github.com/lief-project/LIEF"},
	{ID: "hopper", Name: "Hopper Disassembler", Class: ClassStatic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformIOS, PlatformMacOS}, HostOS: []HostOS{HostDarwin}, Phases: []Phase{PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-native-re",
		Purpose: "macOS/iOS Objective-C and Swift Mach-O decompilation fallback.", Upstream: "https://www.hopperapp.com", LicenseNote: "optional macOS app detected by hostd."},

	// ---- Deobfuscation & VM Devirtualization (OLLVM / MBA / VMP / DEX / JS / .NET) ----
	{ID: "goomba", Name: "Hex-Rays gooMBA", Class: ClassDeobfuscate, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		HostOS:    []HostOS{HostDarwin, HostWindows}, Phases: []Phase{PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-deobfuscate-vm",
		Purpose: "Simplify Mixed Boolean-Arithmetic (MBA) expressions inside Hex-Rays decompiler (ships natively with local IDA Pro 9.5 goomba.dylib).", Upstream: "https://hex-rays.com"},
	{ID: "d810-ng", Name: "D-810 ng (Microcode Deobfuscator)", Class: ClassDeobfuscate, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		HostOS:    []HostOS{HostDarwin, HostWindows}, Phases: []Phase{PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-deobfuscate-vm",
		Purpose: "IDA Hex-Rays microcode plugin that unflattens OLLVM control-flow flattening (CFF), eliminates opaque predicates and simplifies MBA with Z3.", Upstream: "https://github.com/w00tzenheimer/d810-ng"},
	{ID: "msynth", Name: "msynth (MBA Simplifier)", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		Phases:    []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "AST-based Mixed Boolean-Arithmetic expression synthesis and simplification using pre-computed simplification oracles.", Upstream: "https://github.com/mrphrazer/msynth"},
	{ID: "triton", Name: "Triton DBA (Symbolic + Taint + LLVM)", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformLinux},
		Phases:    []Phase{PhaseDeepStatic, PhaseHybrid}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "Dynamic binary analysis, taint tracking, symbolic execution and LLVM-IR lifting for trace-based VM devirtualization and OLLVM deflattening.", Upstream: "https://github.com/JonathanSalwan/Triton"},
	{ID: "angr", Name: "angr (Symbolic Execution)", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformWindows, PlatformLinux},
		Phases:    []Phase{PhaseDeepStatic, PhaseHybrid}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "Symbolic execution and CFG recovery for ARM64/x86_64 binaries: resolves OLLVM state dispatchers and opaque predicates via Z3.", Upstream: "https://github.com/angr/angr"},
	{ID: "miasm", Name: "Miasm (IR & Custom VM Analysis)", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformWindows, PlatformLinux},
		Phases:    []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "Python IR lifting, symbolic execution and custom VM bytecode handler analysis/devirtualization scripting.", Upstream: "https://github.com/cea-sec/miasm"},
	{ID: "vtil", Name: "VTIL (VM Translation IR)", Class: ClassDeobfuscate, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformWindows, PlatformNative}, HostOS: []HostOS{HostWindows, HostLinux}, Phases: []Phase{PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-deobfuscate-vm",
		Purpose: "Compiler optimization IR designed for lifting and devirtualizing virtualized native code (stack/register folding, DCE).", Upstream: "https://github.com/vtil-project/VTIL-Core"},
	{ID: "novmp", Name: "NoVmp (VMProtect x64 Devirtualizer)", Class: ClassDeobfuscate, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformWindows}, HostOS: []HostOS{HostWindows, HostLinux}, Phases: []Phase{PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-deobfuscate-vm",
		Purpose: "VTIL-powered static devirtualizer for VMProtect 3.x x64 binaries: lifts VM handlers to optimized IR and native CFG.", Upstream: "https://github.com/can1357/NoVmp"},
	{ID: "z3", Name: "Z3 SMT Solver", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAny}, Phases: []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "SMT constraint solver backing opaque-predicate resolution, MBA equivalence checking and keygen/check inversion.", Upstream: "https://github.com/Z3Prover/z3"},
	{ID: "simplify", Name: "Simplify (Android DEX Deobfuscator)", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "Dalvik VM virtual execution deobfuscator: decrypts DEX strings, resolves reflection and folds obfuscated constants.", Upstream: "https://github.com/CalebFenton/simplify"},
	{ID: "de4dot", Name: "de4dot (.NET Deobfuscator)", Class: ClassDeobfuscate, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformWindows, PlatformAndroid}, HostOS: []HostOS{HostWindows, HostLinux, HostDarwin}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: HostNative, Skill: "revlab-deobfuscate-vm",
		Purpose: "Deobfuscate and unpack .NET assemblies (Windows PE apps and Unity Mono DLLs).", Upstream: "https://github.com/de4dot/de4dot"},
	{ID: "webcrack", Name: "webcrack + synchrony (JS AST Deobf)", Class: ClassDeobfuscate, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAny}, Phases: []Phase{PhaseStaticTriage, PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-deobfuscate-vm",
		Purpose: "JavaScript AST deobfuscator and bundler unpacker for obfuscator.io, Webpack, hybrid WebView and Electron bundles.", Upstream: "https://github.com/j4k0xb/webcrack"},

	// ---- Emulation (CPU / JNI / OS level, no real device) ----
	{ID: "unidbg", Name: "Unidbg (Android/iOS Native Emulator)", Class: ClassEmulation, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid, PlatformIOS, PlatformNative}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDeepStatic, PhaseDynamic, PhaseHybrid}, Avail: HostNative, Skill: "revlab-emulate",
		Purpose: "Emulate Android JNI .so (and experimental iOS) libraries with full JNI/syscall shims to run or trace OLLVM/VMP-protected crypto and signing functions without a device.", Upstream: "https://github.com/zhkl0228/unidbg"},
	{ID: "unicorn", Name: "Unicorn Engine", Class: ClassEmulation, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux},
		HostOS:    []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDeepStatic, PhaseDynamic}, Avail: HostNative, Skill: "revlab-emulate",
		Purpose: "Emulate isolated ARM/ARM64/x86/x64 functions (crypto, string-mangling, anti-debug) to recover outputs without a device.", Upstream: "https://github.com/unicorn-engine/unicorn"},
	{ID: "qiling", Name: "Qiling Framework", Class: ClassEmulation, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformAndroid, PlatformWindows, PlatformLinux}, Phases: []Phase{PhaseDeepStatic, PhaseDynamic}, Avail: Bundled, Skill: "revlab-emulate",
		Purpose: "Full binary emulation with a faked OS layer (runs in Python 3.12 sandbox container to avoid host Python 3.15 incompatibilities).", Upstream: "https://github.com/qilingframework/qiling"},

	// ---- Dynamic: Android / Cross-platform ----
	{ID: "frida", Name: "Frida (Host Runtime)", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid, PlatformIOS, PlatformWindows, PlatformMacOS, PlatformLinux, PlatformNative},
		HostOS:    []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic, PhaseHybrid}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Attach/spawn instrumentation: hook Java/Obj-C/Swift/native/PE methods, log args/returns/stacks and feed Stalker instruction traces to callgraph & Triton.", Upstream: "https://frida.re"},
	{ID: "objection", Name: "Objection", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid, PlatformIOS}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Frida-backed runtime exploration (SSL-pin bypass, class enum, keystore/keychain dump); Frida 17 hosts prefer built-in script templates.", Upstream: "https://github.com/sensepost/objection"},
	{ID: "adb", Name: "Android Debug Bridge", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Install/launch/pull APKs, logcat, am/pm/dumpsys and shell execution on connected emulators or USB devices."},
	{ID: "uiautomator2", Name: "uiautomator2", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Drive and scrape Android UI trees to automatically walk screens and reach guarded code paths.", Upstream: "https://github.com/openatx/uiautomator2"},
	{ID: "scrcpy", Name: "scrcpy Stream & Input", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Async low-latency screen mirror + touch/key injection surfaced as the live emulator view in Web/Desktop UI.", Upstream: "https://github.com/Genymobile/scrcpy"},

	// ---- Dynamic: iOS / macOS ----
	{ID: "pymobiledevice3", Name: "pymobiledevice3 / libimobiledevice", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformIOS}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Cross-platform iOS USB pairing, IPA install, syslog, DDI mount and screenshot over usbmuxd.", Upstream: "https://github.com/doronz88/pymobiledevice3"},
	{ID: "lldb", Name: "LLDB (Xcode / debugserver)", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformIOS, PlatformMacOS, PlatformNative}, HostOS: []HostOS{HostDarwin, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Hardware/software breakpoints, register inspection and remote debugserver stepping on macOS and jailbroken iOS."},

	// ---- Dynamic: Windows PE ----
	{ID: "x64dbg", Name: "x64dbg (Windows Debugger)", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformWindows}, HostOS: []HostOS{HostWindows}, Phases: []Phase{PhaseDynamic, PhaseHybrid}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Interactive and scripted x86/x64 Windows PE debugging, Scylla IAT dump, hardware breakpoints and trace export on Windows hostd nodes.", Upstream: "https://github.com/x64dbg/x64dbg"},
	{ID: "windbg", Name: "WinDbg / CDB", Class: ClassDynamic, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformWindows}, HostOS: []HostOS{HostWindows}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Headless Windows user-mode/crash-dump debugging and symbol resolution via CDB on Windows hostd nodes."},

	// ---- Unpacking / Framework Reconstruction ----
	{ID: "upx", Name: "UPX", Class: ClassUnpack, Plane: PlaneHostDaemon, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformNative, PlatformWindows, PlatformLinux, PlatformAndroid, PlatformMacOS},
		HostOS:    []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseStaticTriage}, Avail: HostNative, Skill: "revlab-unpack-traffic",
		Purpose: "Detect and unpack standard/modified UPX-packed ELF, PE and Mach-O binaries.", Upstream: "https://github.com/upx/upx"},
	{ID: "frida-dexdump", Name: "frida-dexdump / BlackDex", Class: ClassUnpack, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic, PhaseHybrid}, Avail: HostNative, Skill: "revlab-unpack-traffic",
		Purpose: "Dump decrypted DEX files from runtime memory to defeat Android packers/shells.", Upstream: "https://github.com/hluwa/frida-dexdump"},
	{ID: "frida-ios-dump", Name: "frida-ios-dump", Class: ClassUnpack, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformIOS}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-unpack-traffic",
		Purpose: "Decrypt App Store FairPlay Mach-O (cryptid=1->0) from memory on a jailbroken iOS device.", Upstream: "https://github.com/AloneMonkey/frida-ios-dump"},
	{ID: "blutter", Name: "Blutter (Flutter AOT)", Class: ClassUnpack, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid, PlatformIOS}, Phases: []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-unpack-traffic",
		Purpose: "Reconstruct Dart/Flutter symbols, object pools and IDA scripts from libapp.so / App.framework AOT snapshots.", Upstream: "https://github.com/worawit/blutter"},
	{ID: "il2cppdumper", Name: "Il2CppDumper (Unity)", Class: ClassUnpack, Plane: PlaneSandboxMCP, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAndroid, PlatformIOS, PlatformWindows}, Phases: []Phase{PhaseDeepStatic}, Avail: Bundled, Skill: "revlab-unpack-traffic",
		Purpose: "Recover C# metadata, dummy DLLs and IDA/Ghidra method scripts from Unity IL2CPP global-metadata + binary.", Upstream: "https://github.com/Perfare/Il2CppDumper"},

	// ---- Provisioning: Emulators / Devices (macOS + Windows + Linux) ----
	{ID: "mumu", Name: "MuMuPlayer Pro / MuMu 12", Class: ClassProvisioning, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Primary ARM64/x86_64 Android emulator on macOS (mumu-cli) and Windows (MuMuManager.exe) with writable rootfs for CA/Frida.", Upstream: "https://www.mumuplayer.com"},
	{ID: "ldplayer", Name: "LDPlayer (dnconsole)", Class: ClassProvisioning, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostWindows}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Windows Android emulator automation via dnconsole.exe (boot, snapshot, ADB port, root)."},
	{ID: "avd", Name: "Android AVD (Host SDK)", Class: ClassProvisioning, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: HostNative, Skill: "revlab-dynamic-debug",
		Purpose: "Boot/snapshot local Android Studio AVDs (Apple Silicon HVF on macOS, WHPX on Windows)."},
	{ID: "redroid", Name: "redroid Container", Class: ClassProvisioning, Plane: PlaneSidecar, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformAndroid}, HostOS: []HostOS{HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: Bundled, Skill: "revlab-dynamic-debug",
		Purpose: "Containerized Android on Linux servers for disposable, scalable dynamic runs.", Upstream: "https://github.com/remote-android/redroid-doc"},
	{ID: "corellium", Name: "Corellium Virtual Devices", Class: ClassProvisioning, Plane: PlaneHostDaemon, Approval: ApprovalMutating,
		Platforms: []Platform{PlatformIOS, PlatformAndroid}, HostOS: []HostOS{HostDarwin, HostWindows, HostLinux}, Phases: []Phase{PhaseDynamic}, Avail: External, Skill: "revlab-dynamic-debug",
		Purpose: "Commercial cloud virtual iOS/Android devices via API when no jailbroken hardware is attached.", Upstream: "https://www.corellium.com", LicenseNote: "commercial API; configured on hostd, never inside task-scoped MCP env."},

	// ---- Network / Forensics ----
	{ID: "artex-mitm", Name: "ARTEX Recording Proxy (:8788)", Class: ClassNetwork, Plane: PlaneSidecar, Approval: ApprovalReadOnly,
		Platforms: []Platform{PlatformAny}, Phases: []Phase{PhaseDynamic, PhaseHybrid}, Avail: Bundled, Skill: "revlab-unpack-traffic",
		Purpose: "Point emulator/device proxy at native :8788 MITM, install CA (system cert or Magisk/Frida fallback) and bind filtered exchanges to evidence."},
}

// Catalog returns a copy of the full toolkit, sorted by ID.
func Catalog() []Tool {
	out := make([]Tool, len(catalog))
	copy(out, catalog)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ToolByID looks up one entry; ok is false when the id is unknown.
func ToolByID(id string) (Tool, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Tool{}, false
}

// ToolsFor returns the tools applicable to a platform and phase, sorted by ID.
// PlatformAny tools match every platform; a platform match is exact otherwise.
func ToolsFor(p Platform, phase Phase) []Tool {
	var out []Tool
	for _, t := range catalog {
		if !t.hasPhase(phase) {
			continue
		}
		if t.hasPlatform(p) || t.hasPlatform(PlatformAny) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ToolsForPlane returns all catalog tools assigned to a given execution plane.
func ToolsForPlane(plane ExecutionPlane) []Tool {
	var out []Tool
	for _, t := range catalog {
		if t.Plane == plane {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ToolsForHostOS returns tools that can execute on the specified host OS
// (tools with an empty HostOS slice are OS-agnostic and always included).
func ToolsForHostOS(os HostOS) []Tool {
	var out []Tool
	for _, t := range catalog {
		if len(t.HostOS) == 0 || t.hasHostOS(os) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ToolsByClass returns all catalog tools belonging to a given ToolClass.
func ToolsByClass(class ToolClass) []Tool {
	var out []Tool
	for _, t := range catalog {
		if t.Class == class {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// MutatingTools returns tools that require ARTEX intercept approval by default.
func MutatingTools() []Tool {
	var out []Tool
	for _, t := range catalog {
		if t.Approval == ApprovalMutating {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (t Tool) hasPhase(p Phase) bool {
	for _, x := range t.Phases {
		if x == p {
			return true
		}
	}
	return false
}

func (t Tool) hasPlatform(p Platform) bool {
	for _, x := range t.Platforms {
		if x == p {
			return true
		}
	}
	return false
}

func (t Tool) hasHostOS(os HostOS) bool {
	for _, x := range t.HostOS {
		if x == os {
			return true
		}
	}
	return false
}
