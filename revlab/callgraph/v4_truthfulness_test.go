package callgraph

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHonestFactPlaneAIInferredVsStaticFact(t *testing.T) {
	g := New("tgt-truth-plane")
	g.Merge([]Node{
		{
			// AI node WITH address and jni prefix, but NO deterministic tool backing:
			// MUST surface as Inferred=true, StaticFact=false!
			ID:   "jni:libcore.so!ai_guessed_fn",
			Name: "ai_guessed_fn",
			Lang: LangNative,
			Addr: "0x1234",
			Meta: map[string]any{
				"source":          "ai",
				"provenance_kind": "ai_inferred",
			},
		},
		{
			// Node with evidence_flags containing "inferred" and no tool backing:
			ID:   "pe:app.exe!sub_140001000",
			Name: "sub_140001000",
			Lang: LangPENative,
			Addr: "0x140001000",
			Meta: map[string]any{
				"evidence_flags": []string{"inferred"},
			},
		},
		{
			// AI node WITH only string evidence_ref + provenance_kind="tool_observed"
			// (NO server-issued tool_provenance): MUST NOT forge StaticFact!
			ID:   "elf:libcore.so!ai_forged_ref",
			Name: "ai_forged_ref",
			Lang: LangNative,
			Addr: "0x4000",
			Meta: map[string]any{
				"source":          "ai",
				"provenance_kind": "tool_observed",
				"evidence_ref":    "neverd:libcore.so!0x4000",
			},
		},
		{
			// AI node WITH server-issued deterministic tool_provenance:
			ID:   "elf:libcore.so!verify",
			Name: "verify",
			Lang: LangNative,
			Addr: "0x4010",
			Meta: map[string]any{
				"source":          "ai",
				"provenance_kind": "tool_observed",
				"tool_provenance": "server_tool_observed",
				"evidence_ref":    "neverd:libcore.so!0x4010",
			},
		},
		{
			// Deterministic static_extract node:
			ID:   "elf:libcore.so!real_static",
			Name: "real_static",
			Lang: LangNative,
			Meta: map[string]any{"source": "static_extract"},
		},
		{
			// Legacy node without source="ai": backward-compatible StaticFact=true.
			ID:   "legacy:fn",
			Name: "legacy_fn",
			Lang: LangNative,
		},
	}, []Edge{
		{
			SrcID: "jni:libcore.so!ai_guessed_fn",
			DstID: "elf:libcore.so!verify",
			Kind:  EdgeStatic,
			Meta: map[string]any{
				"source":          "ai",
				"provenance_kind": "ai_inferred",
			},
		},
		{
			SrcID: "elf:libcore.so!real_static",
			DstID: "legacy:fn",
			Kind:  EdgeStatic,
		},
	})

	proj := ProjectTopicGraph(g, LensFeatureTrace, nil)
	byID := make(map[string]TopicNode, len(proj.Nodes))
	for _, tn := range proj.Nodes {
		byID[tn.ID] = tn
	}

	if ev := byID["jni:libcore.so!ai_guessed_fn"].Evidence; ev.StaticFact || !ev.Inferred {
		t.Fatalf("AI node without tool backing must be Inferred=true, StaticFact=false; got %+v", ev)
	}
	if ev := byID["pe:app.exe!sub_140001000"].Evidence; ev.StaticFact || !ev.Inferred {
		t.Fatalf("evidence_flags=[inferred] node must be Inferred=true, StaticFact=false; got %+v", ev)
	}
	if ev := byID["elf:libcore.so!ai_forged_ref"].Evidence; ev.StaticFact || !ev.Inferred {
		t.Fatalf("AI node with only string evidence_ref (no tool_provenance) must stay StaticFact=false, Inferred=true; got %+v", ev)
	}
	if ev := byID["elf:libcore.so!verify"].Evidence; !ev.StaticFact || ev.Inferred {
		t.Fatalf("server tool_provenance node must be StaticFact=true, Inferred=false; got %+v", ev)
	}
	if ev := byID["elf:libcore.so!real_static"].Evidence; !ev.StaticFact || ev.Inferred {
		t.Fatalf("static_extract node must be StaticFact=true, Inferred=false; got %+v", ev)
	}
	if ev := byID["legacy:fn"].Evidence; !ev.StaticFact || ev.Inferred {
		t.Fatalf("legacy node must remain StaticFact=true; got %+v", ev)
	}

	for _, te := range proj.Edges {
		if te.SrcID == "jni:libcore.so!ai_guessed_fn" {
			if te.Evidence.StaticFact || !te.Evidence.Inferred {
				t.Fatalf("AI inferred edge must be StaticFact=false, Inferred=true; got %+v", te.Evidence)
			}
		}
		if te.SrcID == "elf:libcore.so!real_static" {
			if !te.Evidence.StaticFact || te.Evidence.Inferred {
				t.Fatalf("deterministic static edge must be StaticFact=true, Inferred=false; got %+v", te.Evidence)
			}
		}
	}
}

func TestTighterProtectionClassificationAndMultiPlatformEntries(t *testing.T) {
	// 1. False-positive traps: sink:device, sink:crypto, ordinary sha256/aes/kill/got/plt/maps/dlopen/dlsym/JNI_OnLoad/.init_array
	gFP := New("tgt-clean-utility")
	gFP.Merge([]Node{
		{ID: "sink:device", Name: "设备/环境探测", Lang: LangNative, Meta: map[string]any{"layer": "sink", "behavior": "device", "is_sink": true}},
		{ID: "sink:crypto", Name: "加解密/摘要", Lang: LangNative, Meta: map[string]any{"layer": "sink", "behavior": "crypto", "is_sink": true}},
		{ID: "native:libutil.so!compute_sha256", Name: "compute_sha256", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "native:libutil.so!aes_encrypt_block", Name: "aes_encrypt_block", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "native:libutil.so!kill", Name: "kill", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "native:libutil.so!dlopen", Name: "dlopen", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "native:libutil.so!dlsym", Name: "dlsym", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "jni:libutil.so!JNI_OnLoad", Name: "JNI_OnLoad", Lang: LangNative, Meta: map[string]any{"layer": "bridge"}},
		{ID: "native:libutil.so!hash_maps_lookup", Name: "hash_maps_lookup", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "native:libutil.so!plt_resolver", Name: "plt_resolver", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
	}, nil)

	projFP := ProjectTopicGraph(gFP, LensProtectionMap, nil)
	if projFP.ProtectionSummary.DetectedCount != 0 {
		t.Fatalf("clean utility triggered false-positive detected protections: %+v (techs=%+v)",
			projFP.ProtectionSummary.Dimensions, projFP.ProtectionSummary.DetectedTechniques)
	}
	for _, tn := range projFP.Nodes {
		if tn.Swimlane == "packer_vm" && tn.Highlight {
			t.Fatalf("ordinary loader node %s falsely highlighted in packer_vm (rel=%.2f)", tn.ID, tn.Relevance)
		}
	}

	// 2. Genuine signals + multi-platform startup entrypoints
	gReal := New("tgt-multiplatform")
	gReal.Merge([]Node{
		// Multi-platform startup entrypoints
		{ID: "pe:app.exe!WinMain", Name: "WinMain", Lang: LangPENative, Meta: map[string]any{"layer": "native"}},
		{ID: "pe:mod.dll!DllMain", Name: "DllMain", Lang: LangPENative, Meta: map[string]any{"layer": "native"}},
		{ID: "pe:drv.sys!DriverEntry", Name: "DriverEntry", Lang: LangPENative, Meta: map[string]any{"layer": "native"}},
		{ID: "pe:app.exe!TlsCallback_0", Name: "TlsCallback_0", Lang: LangPENative, Meta: map[string]any{"layer": "native"}},
		{ID: "elf:app!_start", Name: "_start", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "elf:app!main", Name: "main", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "elf:app!.init_array[0]", Name: ".init_array[0]", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "fw:mcu.bin!Reset_Handler", Name: "Reset_Handler", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "macho:App!-[AppDelegate application:didFinishLaunchingWithOptions:]", Name: "-[AppDelegate application:didFinishLaunchingWithOptions:]", Lang: LangObjC, Meta: map[string]any{"layer": "app"}},
		{ID: "macho:App!+[Loader load]", Name: "+[Loader load]", Lang: LangObjC, Meta: map[string]any{"layer": "app"}},
		{ID: "macho:App!LC_MAIN", Name: "LC_MAIN", Lang: LangNative, Meta: map[string]any{"layer": "native"}},
		{ID: "custom:entry_fn", Name: "custom_boot", Lang: LangNative, Meta: map[string]any{"is_entry": true}},
		// Real protection checks
		{ID: "pe:app.exe!check_hypervisor_cpuid", Name: "check_hypervisor_cpuid", Lang: LangPENative},
		{ID: "pe:app.exe!WinVerifyTrust", Name: "WinVerifyTrust", Lang: LangPENative},
		{ID: "macho:App!SecCodeCheckValidity", Name: "SecCodeCheckValidity", Lang: LangObjC},
	}, nil)

	projReal := ProjectTopicGraph(gReal, LensProtectionMap, nil)
	byID := make(map[string]TopicNode, len(projReal.Nodes))
	for _, tn := range projReal.Nodes {
		byID[tn.ID] = tn
	}
	for _, entryID := range []string{
		"pe:app.exe!WinMain", "pe:mod.dll!DllMain", "pe:drv.sys!DriverEntry", "pe:app.exe!TlsCallback_0",
		"elf:app!_start", "elf:app!main", "elf:app!.init_array[0]", "fw:mcu.bin!Reset_Handler",
		"macho:App!-[AppDelegate application:didFinishLaunchingWithOptions:]", "macho:App!+[Loader load]",
		"macho:App!LC_MAIN", "custom:entry_fn",
	} {
		tn, ok := byID[entryID]
		if !ok || tn.Swimlane != "entry" || !tn.Highlight {
			t.Fatalf("multi-platform startup entry %s: got lane=%q hl=%v rel=%.2f, want lane=entry hl=true",
				entryID, tn.Swimlane, tn.Highlight, tn.Relevance)
		}
	}
	if byID["pe:app.exe!check_hypervisor_cpuid"].Swimlane != "anti_debug" {
		t.Fatalf("expected hypervisor/cpuid in anti_debug, got %+v", byID["pe:app.exe!check_hypervisor_cpuid"])
	}
	if byID["pe:app.exe!WinVerifyTrust"].Swimlane != "integrity_sink" {
		t.Fatalf("expected WinVerifyTrust in integrity_sink, got %+v", byID["pe:app.exe!WinVerifyTrust"])
	}
	if byID["macho:App!SecCodeCheckValidity"].Swimlane != "integrity_sink" {
		t.Fatalf("expected SecCodeCheckValidity in integrity_sink, got %+v", byID["macho:App!SecCodeCheckValidity"])
	}
}

func TestClassifyNodeOriginAndPruneNoise(t *testing.T) {
	cases := []struct {
		node Node
		want string
	}{
		{Node{ID: "java:com.acme.Auth.login", Name: "login", Pkg: "com.acme"}, OriginAppCode},
		{Node{ID: "java:androidx.core.app.ActivityCompat.check", Name: "check", Pkg: "androidx.core.app"}, OriginThirdPartySDK},
		{Node{ID: "java:okhttp3.OkHttpClient.newCall", Name: "newCall", Pkg: "okhttp3"}, OriginThirdPartySDK},
		{Node{ID: "native:libflutter.so!Dart_Invoke", Name: "Dart_Invoke", Pkg: "libflutter.so"}, OriginThirdPartySDK},
		{Node{ID: "native:libcrypto.so!EVP_EncryptInit", Name: "EVP_EncryptInit", Pkg: "libcrypto.so"}, OriginThirdPartySDK},
		{Node{ID: "native:libc.so!memcpy", Name: "memcpy", Pkg: "libc.so"}, OriginSystemLib},
		{Node{ID: "pe:msvcrt.dll!malloc", Name: "malloc", Pkg: "msvcrt.dll"}, OriginSystemLib},
		{Node{ID: "macho:Foundation.framework!NSLog", Name: "NSLog", Pkg: "Foundation.framework"}, OriginSystemLib},
		{Node{ID: "elf:app!printf@plt", Name: "printf@plt"}, OriginCompilerStub},
		{Node{ID: "pe:app.exe!j_free", Name: "j_free"}, OriginCompilerStub},
		{Node{ID: "native:app!custom_thunk", Name: "custom_thunk", Meta: map[string]any{"is_thunk": true}}, OriginCompilerStub},
		{Node{ID: "native:app!flirt_fn", Name: "flirt_fn", Meta: map[string]any{"is_lib": true}}, OriginThirdPartySDK},
		{Node{ID: "native:app!override", Name: "override", Meta: map[string]any{"origin": "app_code", "is_lib": true}}, OriginAppCode},
	}
	for _, tc := range cases {
		if got := ClassifyNodeOrigin(&tc.node); got != tc.want {
			t.Errorf("ClassifyNodeOrigin(%s) = %q, want %q", tc.node.ID, got, tc.want)
		}
	}

	g := New("tgt-prune")
	g.Merge([]Node{
		{ID: "app:login", Name: "login", Pkg: "com.acme", Lang: LangJava},
		{ID: "java:okhttp3.OkHttpClient.newCall", Name: "newCall", Pkg: "okhttp3", Lang: LangJava},
		{ID: "java:okhttp3.internal.Dispatcher.enqueue", Name: "enqueue", Pkg: "okhttp3.internal", Lang: LangJava},
		{ID: "native:libc.so!write", Name: "write", Pkg: "libc.so", Lang: LangNative},
	}, []Edge{
		{SrcID: "app:login", DstID: "java:okhttp3.OkHttpClient.newCall", Kind: EdgeStatic},
		{SrcID: "java:okhttp3.OkHttpClient.newCall", DstID: "java:okhttp3.internal.Dispatcher.enqueue", Kind: EdgeStatic},
		{SrcID: "java:okhttp3.internal.Dispatcher.enqueue", DstID: "native:libc.so!write", Kind: EdgeStatic},
	})

	// PruneNoise(true) keeps boundary SDK call (app:login -> okhttp3.newCall), folds deep internal SDK/libc nodes.
	pruned := g.PruneNoise(true)
	if pruned.NodeCount() != 2 {
		t.Fatalf("PruneNoise(true) expected 2 nodes (app:login + boundary newCall), got %d: %+v", pruned.NodeCount(), pruned.Nodes())
	}
	if bNode, ok := pruned.Node("java:okhttp3.OkHttpClient.newCall"); !ok || !metaBool(bNode.Meta, "pruned_boundary") {
		t.Fatalf("expected boundary node marked pruned_boundary=true, got %+v ok=%v", bNode, ok)
	}
	if _, ok := pruned.Node("java:okhttp3.internal.Dispatcher.enqueue"); ok {
		t.Fatalf("deep internal SDK node should be folded away")
	}

	// FilterSubgraph with HideNoise=true applies PruneNoise(true).
	sub, meta := g.FilterSubgraph(SubgraphFilter{HideNoise: true})
	if sub.NodeCount() != 2 || meta.MatchedNodes != 2 {
		t.Fatalf("FilterSubgraph(HideNoise=true) expected 2 nodes, got %d meta=%+v", sub.NodeCount(), meta)
	}

	// PruneNoise(false) drops all noise nodes.
	strict := g.PruneNoise(false)
	if strict.NodeCount() != 1 {
		t.Fatalf("PruneNoise(false) expected 1 app_code node, got %d", strict.NodeCount())
	}
}

func TestStaticTriageEntropyRWXInitArrayAndPETLSDelayImports(t *testing.T) {
	// 1. High-entropy ELF with RWX section + .init_array
	elfBytes := buildTriageELF64(t)
	tmpDir := t.TempDir()
	elfPath := filepath.Join(tmpDir, "triage.so")
	if err := os.WriteFile(elfPath, elfBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	resELF, err := ExtractStaticSkeleton("tgt-elf-triage", elfPath, "triage.so")
	if err != nil {
		t.Fatalf("ExtractStaticSkeleton(ELF): %v", err)
	}
	indBlob := strings.Join(resELF.Indicators, " ")
	for _, want := range []string{"rwx_section:.rwxblob", "high_entropy_section:.rwxblob:", "elf_init_array:2"} {
		if !strings.Contains(indBlob, want) {
			t.Fatalf("ELF indicators missing %q; got %v", want, resELF.Indicators)
		}
	}
	for _, ind := range resELF.Indicators {
		if strings.HasPrefix(ind, "packer:") {
			t.Fatalf("high entropy alone must NOT emit packer:* indicator; got %v", resELF.Indicators)
		}
	}

	// 2. PE64 with TLS callbacks + delay-load imports + RWX high-entropy section
	peBytes := buildTriagePE64(t)
	pePath := filepath.Join(tmpDir, "triage.exe")
	if err := os.WriteFile(pePath, peBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	resPE, err := ExtractStaticSkeleton("tgt-pe-triage", pePath, "triage.exe")
	if err != nil {
		t.Fatalf("ExtractStaticSkeleton(PE): %v", err)
	}
	peIndBlob := strings.Join(resPE.Indicators, " ")
	for _, want := range []string{
		"pe_tls_callback:0x140001234",
		"pe_delay_import:winhttp.dll",
		"rwx_section:.rwx",
		"high_entropy_section:.rwx:",
	} {
		if !strings.Contains(peIndBlob, want) {
			t.Fatalf("PE indicators missing %q; got %v", want, resPE.Indicators)
		}
	}
}

func buildTriageELF64(t *testing.T) []byte {
	t.Helper()
	// Deterministic high-entropy payload (all 256 byte values repeated 4x = 1024 bytes -> entropy 8.00)
	highEnt := make([]byte, 1024)
	for i := range highEnt {
		highEnt[i] = byte(i & 0xff)
	}
	// .init_array with two 64-bit constructor pointers
	initArr := make([]byte, 16)
	binary.LittleEndian.PutUint64(initArr[0:8], 0x1040)
	binary.LittleEndian.PutUint64(initArr[8:16], 0x1080)
	shstr := []byte("\x00.shstrtab\x00.rwxblob\x00.init_array\x00")

	var buf bytes.Buffer
	// 64-byte ELF64 header placeholder
	buf.Write(make([]byte, 64))
	rwxOff := uint64(buf.Len())
	buf.Write(highEnt)
	initOff := uint64(buf.Len())
	buf.Write(initArr)
	shstrOff := uint64(buf.Len())
	buf.Write(shstr)
	shOff := uint64(buf.Len())

	writeShdr := func(name, typ uint32, flags, addr, off, size uint64) {
		var h [64]byte
		binary.LittleEndian.PutUint32(h[0:], name)
		binary.LittleEndian.PutUint32(h[4:], typ)
		binary.LittleEndian.PutUint64(h[8:], flags)
		binary.LittleEndian.PutUint64(h[16:], addr)
		binary.LittleEndian.PutUint64(h[24:], off)
		binary.LittleEndian.PutUint64(h[32:], size)
		buf.Write(h[:])
	}
	writeShdr(0, 0, 0, 0, 0, 0)                                     // NULL
	writeShdr(1, 3, 0, 0, shstrOff, uint64(len(shstr)))             // .shstrtab
	writeShdr(11, 1, 0x7, 0x2000, rwxOff, uint64(len(highEnt)))     // .rwxblob (SHF_WRITE|ALLOC|EXECINSTR)
	writeShdr(20, 14, 0x3, 0x3000, initOff, uint64(len(initArr)))   // .init_array (SHT_INIT_ARRAY)

	raw := buf.Bytes()
	copy(raw[0:4], "\x7fELF")
	raw[4] = 2 // ELFCLASS64
	raw[5] = 1 // ELFDATA2LSB
	raw[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(raw[16:], 3)    // ET_DYN
	binary.LittleEndian.PutUint16(raw[18:], 183)  // EM_AARCH64
	binary.LittleEndian.PutUint32(raw[20:], 1)    // EV_CURRENT
	binary.LittleEndian.PutUint64(raw[24:], 0x1000)
	binary.LittleEndian.PutUint64(raw[40:], shOff)
	binary.LittleEndian.PutUint16(raw[52:], 64) // ehsize
	binary.LittleEndian.PutUint16(raw[58:], 64) // shentsize
	binary.LittleEndian.PutUint16(raw[60:], 4)  // shnum
	binary.LittleEndian.PutUint16(raw[62:], 1)  // shstrndx
	return raw
}

func buildTriagePE64(t *testing.T) []byte {
	t.Helper()
	// Construct a minimal valid PE32+ image with one .rwx section (RVA 0x1000, file offset 0x200)
	// containing:
	//  - +0x000: IMAGE_TLS_DIRECTORY64 (40 bytes) pointing AddressOfCallBacks to VA 0x140001040
	//  - +0x040: TLS callback array [0x140001234, 0]
	//  - +0x060: ImgDelayDescr (32 bytes, grAttrs=1 RVA mode) pointing to dllName at RVA 0x1080 & INT at RVA 0x10a0
	//  - +0x080: "winhttp.dll\x00"
	//  - +0x0a0: INT64 [RVA 0x10c0, 0]
	//  - +0x0c0: Hint(0) + "WinHttpOpen\x00"
	//  - +0x100..+0x500: 1024-byte high-entropy payload
	const (
		imageBase = uint64(0x140000000)
		secRVA    = uint32(0x1000)
		secOff    = uint32(0x200)
		secSize   = uint32(0x1200)
	)
	raw := make([]byte, secOff+secSize)
	raw[0], raw[1] = 'M', 'Z'
	const peOff = 0x80
	binary.LittleEndian.PutUint32(raw[0x3c:], peOff)
	copy(raw[peOff:], "PE\x00\x00")
	// COFF header (20 bytes at peOff+4)
	coff := peOff + 4
	binary.LittleEndian.PutUint16(raw[coff+0:], 0x8664) // AMD64
	binary.LittleEndian.PutUint16(raw[coff+2:], 1)      // NumberOfSections
	binary.LittleEndian.PutUint16(raw[coff+16:], 240)   // SizeOfOptionalHeader (PE32+)
	binary.LittleEndian.PutUint16(raw[coff+18:], 0x0022)
	// OptionalHeader64 (240 bytes at coff+20 = peOff+24)
	opt := coff + 20
	binary.LittleEndian.PutUint16(raw[opt+0:], 0x20b) // PE32+
	binary.LittleEndian.PutUint32(raw[opt+16:], secRVA)
	binary.LittleEndian.PutUint64(raw[opt+24:], imageBase)
	binary.LittleEndian.PutUint32(raw[opt+32:], 0x1000)
	binary.LittleEndian.PutUint32(raw[opt+36:], 0x200)
	binary.LittleEndian.PutUint32(raw[opt+56:], 0x3000)
	binary.LittleEndian.PutUint32(raw[opt+60:], secOff)
	binary.LittleEndian.PutUint32(raw[opt+108:], 16) // NumberOfRvaAndSizes
	// DataDirectory[9] = TLS at opt+112 + 9*8
	tlsDirOff := opt + 112 + 9*8
	binary.LittleEndian.PutUint32(raw[tlsDirOff+0:], secRVA+0x000)
	binary.LittleEndian.PutUint32(raw[tlsDirOff+4:], 40)
	// DataDirectory[13] = DELAY_IMPORT at opt+112 + 13*8
	delayDirOff := opt + 112 + 13*8
	binary.LittleEndian.PutUint32(raw[delayDirOff+0:], secRVA+0x060)
	binary.LittleEndian.PutUint32(raw[delayDirOff+4:], 32)

	// Section header (40 bytes at opt+240)
	sh := opt + 240
	copy(raw[sh:sh+8], ".rwx")
	binary.LittleEndian.PutUint32(raw[sh+8:], secSize)
	binary.LittleEndian.PutUint32(raw[sh+12:], secRVA)
	binary.LittleEndian.PutUint32(raw[sh+16:], secSize)
	binary.LittleEndian.PutUint32(raw[sh+20:], secOff)
	binary.LittleEndian.PutUint32(raw[sh+36:], 0xE0000020) // R|W|X

	// Populate section contents
	sec := raw[secOff:]
	// TLS directory: AddressOfCallBacks at +24
	binary.LittleEndian.PutUint64(sec[24:32], imageBase+uint64(secRVA+0x040))
	// TLS callbacks array
	binary.LittleEndian.PutUint64(sec[0x040:0x048], imageBase+0x1234)
	binary.LittleEndian.PutUint64(sec[0x048:0x050], 0)
	// Delay import descriptor
	binary.LittleEndian.PutUint32(sec[0x060:0x064], 1)             // grAttrs = dlattrRva
	binary.LittleEndian.PutUint32(sec[0x064:0x068], secRVA+0x080)  // rvaDLLName
	binary.LittleEndian.PutUint32(sec[0x070:0x074], secRVA+0x0a0)  // rvaINT
	copy(sec[0x080:], "winhttp.dll\x00")
	binary.LittleEndian.PutUint64(sec[0x0a0:0x0a8], uint64(secRVA+0x0c0))
	copy(sec[0x0c2:], "WinHttpOpen\x00")
	// High-entropy block (4096 uniform bytes -> section entropy ~7.82 >= 7.2)
	for i := 0; i < 4096; i++ {
		sec[0x100+i] = byte(i & 0xff)
	}
	return raw
}

func TestMarkdownReportCleanupAndLangFences(t *testing.T) {
	g := New("tgt-pe-2layer")
	g.Merge([]Node{
		{
			ID: "entry:app.exe", Name: "WinMain", Lang: LangPENative,
			Meta: map[string]any{"layer": "entry", "is_entry": true},
		},
		{
			ID: "swift:Auth.verify", Name: "Auth.verify", Lang: LangSwift,
			Meta: map[string]any{
				"layer":      "app",
				"pseudocode": "func verify() -> Bool { return true }",
			},
		},
	}, []Edge{{SrcID: "entry:app.exe", DstID: "swift:Auth.verify", Kind: EdgeStatic}})

	md := g.ToMarkdownReport("app.exe", nil, "")
	if strings.Contains(md, "五层泳道统计") {
		t.Fatalf("2-layer graph must not hardcode 五层泳道统计:\n%s", md)
	}
	if !strings.Contains(md, "## 2. 分层泳道统计") {
		t.Fatalf("expected 分层泳道统计 heading:\n%s", md)
	}
	if strings.Contains(md, "桥接层 (`bridge`)") || strings.Contains(md, "原生层 (`native`)") || strings.Contains(md, "行为 Sink 层 (`sink`)") {
		t.Fatalf("0-count layers should be omitted from Markdown report:\n%s", md)
	}
	if !strings.Contains(md, "```swift\nfunc verify()") {
		t.Fatalf("expected ```swift code fence for LangSwift node:\n%s", md)
	}
}

func TestStructTypeNormalizationAndInferOptions(t *testing.T) {
	normCases := map[string]string{
		"u8": "uint8", "u16": "uint16", "u32": "uint32", "u64": "uint64",
		"i8": "int8", "i16": "int16", "i32": "int32", "i64": "int64",
		"f32": "float32", "f64": "float64", "cstr": "cstring", "str": "cstring",
		"CustomVec3": "CustomVec3",
	}
	for in, want := range normCases {
		if got := NormalizeStructFieldType(in); got != want {
			t.Errorf("NormalizeStructFieldType(%q) = %q, want %q", in, got, want)
		}
	}

	def := StructDef{
		Name: "AliasTest",
		Fields: []StructField{
			{Offset: 0, Name: "magic", Type: "u32", Endian: "big"},
			{Offset: 4, Name: "tag", Type: "cstr", Size: 4},
		},
	}
	dec, err := DecodeHexBytes(def, "CAFEBABE 41424300")
	if err != nil {
		t.Fatalf("DecodeHexBytes with aliases failed: %v", err)
	}
	if len(dec) != 2 || dec[0].Type != "uint32" || dec[1].Type != "cstring" || dec[1].Value != `"ABC"` {
		t.Fatalf("unexpected decoded alias fields: %+v", dec)
	}

	// InferStructFieldsWithOptions: big-endian + 32-bit pointer
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:4], 0x00401200) // 32-bit pointer
	binary.BigEndian.PutUint32(buf[4:8], 42)         // big-endian uint32
	inferred := InferStructFieldsWithOptions(hex.EncodeToString(buf), InferStructOptions{
		Endianness: "big",
		PtrSize:    4,
	})
	if len(inferred) != 2 || inferred[0].Type != "ptr" || inferred[0].Size != 4 || inferred[0].Endian != "big" || inferred[1].Endian != "big" {
		t.Fatalf("unexpected big-endian 32-bit inferred fields: %+v", inferred)
	}
}

func TestIL2CPPDynamicModuleAndBridgeRebasingUnicode(t *testing.T) {
	g := New("tgt-win-unity")
	ilJSON := []byte(`{
		"ScriptMethod": [{"Address": 4660, "Name": "Shop$$Purchase", "Signature": "void Purchase(int)"}]
	}`)
	if _, err := ImportUnityIL2CPPWithOptions(g, ilJSON, IL2CPPOptions{Platform: "windows", TargetKind: "pe"}); err != nil {
		t.Fatalf("ImportUnityIL2CPPWithOptions: %v", err)
	}
	if _, ok := g.Node("module:GameAssembly.dll"); !ok {
		t.Fatalf("expected module:GameAssembly.dll for Windows Unity target, got %+v", g.Nodes())
	}
	if _, ok := g.Edge("il2cpp:Shop_Purchase", "native:il2cpp!0x1234", EdgeJNI); ok {
		t.Fatalf("IL2CPP edge must not use EdgeJNI")
	}
	e, ok := g.Edge("il2cpp:Shop_Purchase", "native:il2cpp!0x1234", EdgeStatic)
	if !ok || metaString(e.Meta, "link_kind") != "il2cpp_rva" {
		t.Fatalf("expected EdgeStatic with link_kind=il2cpp_rva, got ok=%v edge=%+v", ok, e)
	}

	// ExportToolBridge rebasing + Unicode semantic_name handling
	syms := []BridgeSymbol{
		{ID: "fn:cn", Addr: "0x1234", OriginalName: "sub_1234", SemanticName: "会员校验", Comment: "检查VIP到期时间"},
	}
	_, idaScript, err := ExportToolBridge(g, "ida", syms)
	if err != nil {
		t.Fatalf("ExportToolBridge(ida): %v", err)
	}
	if !strings.Contains(idaScript, "ida_nalt.get_imagebase() + 0x1234") {
		t.Fatalf("IDA script missing imagebase rebasing:\n%s", idaScript)
	}
	if !strings.Contains(idaScript, `idc.set_name(ea, "revlab_1234"`) {
		t.Fatalf("IDA script must use valid ASCII identifier for Unicode semantic_name:\n%s", idaScript)
	}
	if !strings.Contains(idaScript, "会员校验") {
		t.Fatalf("IDA script must preserve Unicode semantic_name in comment:\n%s", idaScript)
	}

	_, ghidraScript, err := ExportToolBridge(g, "ghidra", syms)
	if err != nil {
		t.Fatalf("ExportToolBridge(ghidra): %v", err)
	}
	if !strings.Contains(ghidraScript, "currentProgram.getImageBase().add(0x1234)") {
		t.Fatalf("Ghidra script missing imageBase().add rebasing:\n%s", ghidraScript)
	}
	if !strings.Contains(ghidraScript, `createLabel(addr, "revlab_1234"`) || !strings.Contains(ghidraScript, "会员校验") {
		t.Fatalf("Ghidra script failed ASCII label / Unicode plate comment:\n%s", ghidraScript)
	}
}
