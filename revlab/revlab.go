// Package revlab is the reverse-engineering lab: a self-contained extension that
// turns ARTEX tasks into automated static/emulated/dynamic/hybrid reversing of
// mobile and native targets (Android APK/DEX/.so, iOS IPA/Mach-O, Windows PE,
// macOS Mach-O, and standalone ELF binaries) across macOS, Windows, and Web UI.
//
// Isolation is deliberate. This package depends only on the standard library and
// is NOT imported by server/ or cmd/ yet, so pulling upstream changes can never
// collide with it. Wiring (routes, DB migrator, hostd bridge, MCP) lands in
// later phases through thin glue files named revlab_* in their host packages.
//
// The four-stage workflow this package models:
//
//	StaticTriage  -> unpack, manifest/entitlements/PE headers, components, strings
//	DeepStatic    -> call graph (Java<->JNI / Obj-C<->native / PE xrefs), IDA/Ghidra
//	Dynamic       -> hostd device/emulator run, Frida/LLDB/x64dbg trace, traffic
//	Hybrid        -> dynamic hits replay onto the static graph; new edges feed back
//
// Nothing here executes a target. It describes targets, host capabilities,
// routing rules, phases, and the toolkit so the planner, hostd, and UI share one
// typed contract (see revlab/docs/REVLAB-DESIGN.md).
package revlab

import (
	"fmt"
	"strings"
)

// Platform is the target runtime family a tool or target belongs to.
type Platform string

const (
	PlatformAndroid Platform = "android"
	PlatformIOS     Platform = "ios"
	PlatformWindows Platform = "windows" // PE: .exe / .dll / .sys
	PlatformMacOS   Platform = "macos"   // macOS Mach-O / .dylib
	PlatformLinux   Platform = "linux"   // Linux ELF / .so
	PlatformNative  Platform = "native"  // bare ELF/PE/Mach-O, firmware, cross-platform binary
	PlatformAny     Platform = "any"
)

// Phase is one stage of the reversing workflow.
type Phase string

const (
	PhaseStaticTriage Phase = "static_triage"
	PhaseDeepStatic   Phase = "deep_static"
	PhaseDynamic      Phase = "dynamic"
	PhaseHybrid       Phase = "hybrid"
)

// OrderedPhases is the canonical left-to-right workflow order.
var OrderedPhases = []Phase{PhaseStaticTriage, PhaseDeepStatic, PhaseDynamic, PhaseHybrid}

// TargetKind narrows what the input artifact actually is.
type TargetKind string

const (
	KindAPK     TargetKind = "apk"
	KindAAB     TargetKind = "aab"
	KindDEX     TargetKind = "dex"
	KindIPA     TargetKind = "ipa"
	KindMachO   TargetKind = "macho"
	KindDylib   TargetKind = "dylib"
	KindELF     TargetKind = "elf"
	KindSO      TargetKind = "shared_object"
	KindPE      TargetKind = "pe"
	KindDLL     TargetKind = "dll"
	KindUnity   TargetKind = "unity_il2cpp"
	KindFlutter TargetKind = "flutter_aot"
)

// Target is one artifact under analysis. Hashes identify it across runs so the
// same artifact dropped into two tasks resolves to one native assets(type='app')
// entry and one revlab_targets record.
type Target struct {
	ID       string     `json:"id"`
	Kind     TargetKind `json:"kind"`
	Platform Platform   `json:"platform"`
	SHA256   string     `json:"sha256"`
	Label    string     `json:"label,omitempty"` // package name / bundle id / soname / filename
	Notes    string     `json:"notes,omitempty"`
}

// PlatformFor maps a target kind to its default platform. Cross-platform
// frameworks (Unity IL2CPP, Flutter AOT) map to PlatformAny because they ship
// inside both Android APKs and iOS IPAs; callers narrow them from container
// metadata when known.
func PlatformFor(k TargetKind) Platform {
	switch k {
	case KindAPK, KindAAB, KindDEX:
		return PlatformAndroid
	case KindIPA:
		return PlatformIOS
	case KindPE, KindDLL:
		return PlatformWindows
	case KindDylib, KindMachO:
		// Mach-O is shared by macOS and iOS; callers refine from LC_BUILD_VERSION.
		return PlatformNative
	case KindUnity, KindFlutter:
		return PlatformAny
	default:
		return PlatformNative
	}
}

// KindFromName guesses a target kind from a filename. It is a hint for the UI
// drop zone, not a trust boundary: the analysis plane re-sniffs magic bytes.
func KindFromName(name string) (TargetKind, bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasSuffix(lower, ".apk"):
		return KindAPK, true
	case strings.HasSuffix(lower, ".aab"):
		return KindAAB, true
	case strings.HasSuffix(lower, ".dex"):
		return KindDEX, true
	case strings.HasSuffix(lower, ".ipa"):
		return KindIPA, true
	case strings.HasSuffix(lower, ".so"):
		return KindSO, true
	case strings.HasSuffix(lower, ".dylib"):
		return KindDylib, true
	case strings.HasSuffix(lower, ".dll"):
		return KindDLL, true
	case strings.HasSuffix(lower, ".exe"), strings.HasSuffix(lower, ".sys"):
		return KindPE, true
	case strings.HasSuffix(lower, ".elf"):
		return KindELF, true
	case strings.HasSuffix(lower, ".macho"):
		return KindMachO, true
	default:
		return "", false
	}
}

// Describe renders a one-line human summary of a target for logs and chat.
func (t Target) Describe() string {
	label := t.Label
	if label == "" {
		label = "(unlabeled)"
	}
	return fmt.Sprintf("%s %s [%s] %s sha256:%s", t.Platform, t.Kind, label, t.ID, short(t.SHA256))
}

func short(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}
