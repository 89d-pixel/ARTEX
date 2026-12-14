package callgraph

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestV22StructuralBinDiffStrippedAndR8Renamed(t *testing.T) {
	from := New("tgt-v1")
	to := New("tgt-v2")

	// 1. High-confidence stripped native match: sub_14A20 -> sub_15B80
	//    Same CFG, strings, callees, and pseudocode (only hex literals, auto-names & local vars changed).
	from.MergeStatic([]Node{
		{
			ID:   "native:libsign.so!sub_14A20",
			Name: "sub_14A20",
			Lang: LangNative,
			Pkg:  "libsign.so",
			Addr: "0x14a20",
			Meta: map[string]any{
				"layer":         string(LayerNative),
				"semantic_name": "computeRequestHMAC",
				"reviewed":      true,
				"bb_count":      12,
				"edge_count":    16,
				"max_in_degree": 3,
				"string_xrefs":  []string{"X-Sign-V2", "hmac_key_salt", "EVP_sha256"},
				"pseudocode": `
int sub_14A20(char *a1, int a2) {
  int v1 = 0x14a20;
  if (a2 <= 0) return -1;
  EVP_DigestInit_ex(v1, "EVP_sha256", 0xdeadbeef);
  HMAC(v1, "hmac_key_salt", a1, a2, "X-Sign-V2");
  return sub_14900(v1, a2);
}`,
			},
		},
		{
			ID:   "native:libcrypto.so!HMAC",
			Name: "HMAC",
			Lang: LangNative,
			Pkg:  "libcrypto.so",
			Meta: map[string]any{"layer": string(LayerSink), "behavior": "crypto"},
		},
		{
			ID:   "native:libcrypto.so!EVP_DigestInit_ex",
			Name: "EVP_DigestInit_ex",
			Lang: LangNative,
			Pkg:  "libcrypto.so",
			Meta: map[string]any{"layer": string(LayerSink), "behavior": "crypto"},
		},
		// 2. Moderate-confidence R8-renamed Java match (NO pseudocode — matched via CFG + strings + callees, score in [0.72, 0.90) -> needs_review=true).
		{
			ID:   "java:a.b",
			Name: "b",
			Lang: LangJava,
			Pkg:  "a",
			Meta: map[string]any{
				"layer":         string(LayerApp),
				"semantic_name": "checkLicenseQuota",
				"bb_count":      10,
				"edge_count":    14,
				"max_in_degree": 2,
				"string_xrefs":  []string{"quota_exceeded", "vip_tier", "trial_v1"},
				"callees":       []string{"SharedPreferences.getInt", "LicenseApi.refresh", "Log.w"},
			},
		},
		// 3. Bare stub node (no CFG/strings/callees/pseudocode) must NOT false-positive match.
		{
			ID:   "native:libsign.so!sub_9000",
			Name: "sub_9000",
			Lang: LangNative,
			Pkg:  "libsign.so",
			Meta: map[string]any{"layer": string(LayerNative)},
		},
	}, []Edge{
		{SrcID: "native:libsign.so!sub_14A20", DstID: "native:libcrypto.so!HMAC", Kind: EdgeStatic},
		{SrcID: "native:libsign.so!sub_14A20", DstID: "native:libcrypto.so!EVP_DigestInit_ex", Kind: EdgeStatic},
		{SrcID: "native:libsign.so!sub_9000", DstID: "native:libsign.so!sub_14A20", Kind: EdgeStatic},
	})

	to.MergeStatic([]Node{
		{
			ID:   "native:libsign.so!sub_15B80",
			Name: "sub_15B80",
			Lang: LangNative,
			Pkg:  "libsign.so",
			Addr: "0x15b80",
			Meta: map[string]any{
				"layer":         string(LayerNative),
				"bb_count":      12,
				"edge_count":    16,
				"max_in_degree": 3,
				"string_xrefs":  []string{"X-Sign-V2", "hmac_key_salt", "EVP_sha256"},
				"pseudocode": `
int sub_15B80(char *a9, int a4) {
  int v7 = 0x15b80;
  if (a4 <= 0) return -1;
  EVP_DigestInit_ex(v7, "EVP_sha256", 0xcafebabe);
  HMAC(v7, "hmac_key_salt", a9, a4, "X-Sign-V2");
  return sub_15A10(v7, a4);
}`,
			},
		},
		{
			ID:   "native:libcrypto.so!HMAC",
			Name: "HMAC",
			Lang: LangNative,
			Pkg:  "libcrypto.so",
			Meta: map[string]any{"layer": string(LayerSink), "behavior": "crypto"},
		},
		{
			ID:   "native:libcrypto.so!EVP_DigestInit_ex",
			Name: "EVP_DigestInit_ex",
			Lang: LangNative,
			Pkg:  "libcrypto.so",
			Meta: map[string]any{"layer": string(LayerSink), "behavior": "crypto"},
		},
		// Moderate drift: 2/3 strings overlap + 2/3 callees overlap + slightly changed CFG (no pseudocode!).
		{
			ID:   "java:c.d",
			Name: "d",
			Lang: LangJava,
			Pkg:  "c",
			Meta: map[string]any{
				"layer":         string(LayerApp),
				"bb_count":      11,
				"edge_count":    15,
				"max_in_degree": 2,
				"string_xrefs":  []string{"quota_exceeded", "vip_tier", "trial_v2"},
				"callees":       []string{"SharedPreferences.getInt", "LicenseApi.refresh", "Telemetry.track"},
			},
		},
		// Unrelated bare stub node with same degree should NOT match sub_9000.
		{
			ID:   "native:libsign.so!sub_A100",
			Name: "sub_A100",
			Lang: LangNative,
			Pkg:  "libsign.so",
			Meta: map[string]any{"layer": string(LayerNative)},
		},
	}, []Edge{
		{SrcID: "native:libsign.so!sub_15B80", DstID: "native:libcrypto.so!HMAC", Kind: EdgeStatic},
		{SrcID: "native:libsign.so!sub_15B80", DstID: "native:libcrypto.so!EVP_DigestInit_ex", Kind: EdgeStatic},
		{SrcID: "native:libsign.so!sub_A100", DstID: "native:libsign.so!sub_15B80", Kind: EdgeStatic},
	})

	diff := DiffGraphs(from, to)
	if diff.Summary.Migrated != 2 {
		t.Fatalf("expected 2 structurally migrated nodes, got %d (nodes=%+v)", diff.Summary.Migrated, diff.Nodes)
	}

	byOld := make(map[string]DiffNode)
	for _, dn := range diff.Nodes {
		if dn.OldNodeID != "" {
			byOld[dn.OldNodeID] = dn
		}
	}

	// Verify high-confidence stripped match.
	mNative := byOld["native:libsign.so!sub_14A20"]
	if mNative.Status != DiffMigrated || mNative.NewNodeID != "native:libsign.so!sub_15B80" {
		t.Fatalf("expected sub_14A20 -> sub_15B80 migrated, got %+v", mNative)
	}
	if mNative.MatchScore < 0.95 {
		t.Fatalf("expected high confidence >= 0.95, got %.3f", mNative.MatchScore)
	}
	if mNative.NeedsReview {
		t.Fatalf("high-confidence match (>= 0.90) should have NeedsReview=false")
	}
	if mNative.OldSemanticName != "computeRequestHMAC" || !mNative.OldReviewed {
		t.Fatalf("expected OldSemanticName & OldReviewed preserved, got %+v", mNative)
	}
	for _, wantReason := range []string{"cfg_topology", "string_xrefs", "callee_signature", "pseudocode_simhash"} {
		if !slices.Contains(mNative.MatchReasons, wantReason) {
			t.Fatalf("expected reason %q in %v", wantReason, mNative.MatchReasons)
		}
	}

	// Verify moderate-confidence R8 match without pseudocode.
	mJava := byOld["java:a.b"]
	if mJava.Status != DiffMigrated || mJava.NewNodeID != "java:c.d" {
		t.Fatalf("expected java:a.b -> java:c.d migrated, got %+v", mJava)
	}
	if mJava.MatchScore < 0.72 || mJava.MatchScore >= 0.90 {
		t.Fatalf("expected moderate score in [0.72, 0.90), got %.3f (reasons=%v)", mJava.MatchScore, mJava.MatchReasons)
	}
	if !mJava.NeedsReview {
		t.Fatalf("moderate-confidence match must set NeedsReview=true")
	}
	if slices.Contains(mJava.MatchReasons, "pseudocode_simhash") {
		t.Fatalf("node without pseudocode should not report pseudocode_simhash reason: %v", mJava.MatchReasons)
	}

	// Verify bare stub node remained removed (no false positive).
	if byOld["native:libsign.so!sub_9000"].Status != DiffRemoved {
		t.Fatalf("bare stub node sub_9000 should not false-positive match, got %+v", byOld["native:libsign.so!sub_9000"])
	}
}

func TestV22ComputeVersionInheritanceFourBuckets(t *testing.T) {
	from := New("app-v1")
	to := New("app-v2")

	from.MergeStatic([]Node{
		{
			ID:   "native:libcore.so!sub_1000",
			Name: "sub_1000",
			Lang: LangNative,
			Pkg:  "libcore.so",
			Meta: map[string]any{
				"layer":         string(LayerNative),
				"semantic_name": "deriveSessionKey",
				"reviewed":      true,
				"bb_count":      9,
				"edge_count":    12,
				"string_xrefs":  []string{"session_hkdf_v1", "salt_99"},
				"callees":       []string{"HKDF_expand", "SHA256"},
			},
		},
		{
			ID:   "java:x.y",
			Name: "y",
			Lang: LangJava,
			Pkg:  "x",
			Meta: map[string]any{
				"layer":         string(LayerApp),
				"semantic_name": "verifyPin",
				"bb_count":      8,
				"edge_count":    11,
				"string_xrefs":  []string{"pin_mismatch", "sha256_pin", "old_pin_flag"},
				"callees":       []string{"X509TrustManager.checkServerTrusted", "MessageDigest.digest", "Log.e"},
			},
		},
		{
			ID:   "native:libcore.so!legacy_check",
			Name: "legacy_check",
			Lang: LangNative,
			Pkg:  "libcore.so",
			Meta: map[string]any{
				"layer":         string(LayerNative),
				"semantic_name": "legacyAntiDebug",
				"bb_count":      4,
				"string_xrefs":  []string{"TracerPid"},
			},
		},
	}, nil)

	to.MergeStatic([]Node{
		{
			ID:   "native:libcore.so!sub_2000",
			Name: "sub_2000",
			Lang: LangNative,
			Pkg:  "libcore.so",
			Meta: map[string]any{
				"layer":        string(LayerNative),
				"bb_count":     9,
				"edge_count":   12,
				"string_xrefs": []string{"session_hkdf_v1", "salt_99"},
				"callees":      []string{"HKDF_expand", "SHA256"},
			},
		},
		{
			ID:   "java:m.n",
			Name: "n",
			Lang: LangJava,
			Pkg:  "m",
			Meta: map[string]any{
				"layer":        string(LayerApp),
				"bb_count":     9,
				"edge_count":   12,
				"string_xrefs": []string{"pin_mismatch", "sha256_pin", "new_pin_flag"},
				"callees":      []string{"X509TrustManager.checkServerTrusted", "MessageDigest.digest", "Metrics.inc"},
			},
		},
		{
			ID:   "sink:integrity_new",
			Name: "IntegrityCheckV2",
			Lang: LangNative,
			Pkg:  "libcore.so",
			Meta: map[string]any{"layer": string(LayerSink), "behavior": "anti_tamper"},
		},
	}, nil)

	entries := []InheritanceEntryInput{
		{
			ID:           "ent-reusable",
			Title:        "HKDF session derivation",
			Body:         "Confirmed in native:libcore.so!sub_1000",
			LedgerStatus: "reviewed",
			NodeIDs:      []string{"native:libcore.so!sub_1000"},
		},
		{
			ID:           "ent-confirm",
			Title:        "SSL pinning verifier",
			Body:         "Located at java:x.y",
			LedgerStatus: "evidenced",
			NodeIDs:      []string{"java:x.y"},
		},
		{
			ID:           "ent-invalid",
			Title:        "Legacy TracerPid check",
			Body:         "Located at native:libcore.so!legacy_check",
			LedgerStatus: "reviewed",
			NodeIDs:      []string{"native:libcore.so!legacy_check"},
		},
	}
	structs := []StructDef{
		{
			ID:   "st-session",
			Name: "SessionHeader",
			Fields: []StructField{
				{Offset: 0, Name: "magic", Type: "uint32", NodeRefs: []string{"native:libcore.so!sub_1000"}},
			},
		},
	}

	report := ComputeVersionInheritance(from, to, nil, entries, structs)
	if report.Summary.Reusable < 3 {
		t.Fatalf("expected >=3 reusable items (sem+entry+struct), got %+v", report.Summary)
	}
	if report.Summary.NeedsConfirm < 2 {
		t.Fatalf("expected >=2 needs_confirm items (sem+entry), got %+v", report.Summary)
	}
	if report.Summary.Invalidated < 2 {
		t.Fatalf("expected >=2 invalidated items (sem+entry), got %+v", report.Summary)
	}
	if report.Summary.NewFindings != 1 {
		t.Fatalf("expected 1 new_findings item, got %d (%+v)", report.Summary.NewFindings, report.NewFindings)
	}
	for _, it := range report.NeedsConfirm {
		if it.RecommendedStatus == "verified" || it.RecommendedStatus == "reviewed" {
			t.Fatalf("needs_confirm item must never recommend verified/reviewed: %+v", it)
		}
	}
}

func TestV22ImportFlutterBlutterAndroidAndIOS(t *testing.T) {
	payload := []byte(`{
		"dart_version": "3.4.0",
		"libraries": [
			{
				"uri": "package:wallet/auth/signer.dart",
				"classes": [
					{
						"name": "TokenSigner",
						"methods": [
							{
								"name": "signPayload",
								"offset": "0x24a800",
								"signature": "String signPayload(Uint8List)",
								"strings": ["X-Wallet-Sig", "ed25519"],
								"calls": ["CryptoCore.digest"]
							},
							{
								"name": "CryptoCore.digest",
								"offset": "0x24aa40"
							}
						]
					}
				]
			}
		],
		"object_pool": [
			{"offset": "0x10", "type": "String", "value": "https://api.wallet.example/v2/sign"}
		]
	}`)

	// Android -> libapp.so
	gAndroid := New("flutter-android")
	resA, err := ImportFlutterBlutter(gAndroid, payload, BlutterOptions{Platform: "android", TargetKind: "apk"})
	if err != nil {
		t.Fatalf("ImportFlutterBlutter android: %v", err)
	}
	if resA.Adapter != "blutter" || resA.SymbolsImported != 2 {
		t.Fatalf("unexpected android blutter result: %+v", resA)
	}
	if _, ok := gAndroid.Node("module:libapp.so"); !ok {
		t.Fatalf("expected module:libapp.so for Android Flutter target")
	}
	foundDart := false
	for _, n := range gAndroid.Nodes() {
		if n.Lang == LangDart && n.Addr == "0x24a800" {
			foundDart = true
			if metaString(n.Meta, "module_name") != "libapp.so" {
				t.Fatalf("expected module_name=libapp.so, got %v", n.Meta)
			}
		}
	}
	if !foundDart {
		t.Fatalf("expected LangDart node at 0x24a800 in graph")
	}

	// iOS -> App.framework/App
	gIOS := New("flutter-ios")
	resI, err := ImportFlutterBlutter(gIOS, payload, BlutterOptions{Platform: "ios", TargetKind: "ipa"})
	if err != nil {
		t.Fatalf("ImportFlutterBlutter ios: %v", err)
	}
	if resI.SymbolsImported != 2 {
		t.Fatalf("unexpected ios blutter result: %+v", resI)
	}
	if _, ok := gIOS.Node("module:App.framework/App"); !ok {
		t.Fatalf("expected module:App.framework/App for iOS Flutter target")
	}
}

func TestV22SectionlessELFPTDynamicFallback(t *testing.T) {
	// Build a minimal valid 64-bit little-endian ELF with ZERO section headers
	// (e_shnum=0, e_shoff=0), 1 PT_LOAD segment + 1 PT_DYNAMIC segment carrying
	// DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT, DT_HASH, DT_INIT_ARRAY.
	const (
		baseVaddr     = 0x0
		ehdrSize      = 64
		phdrSize      = 56
		phdrCount     = 2
		dynOff        = 0x200
		strtabOff     = 0x400
		symtabOff     = 0x500
		hashOff       = 0x600
		initArrayOff  = 0x640
		totalFileSize = 0x700
	)
	buf := make([]byte, totalFileSize)
	le := binary.LittleEndian

	// ELF header
	copy(buf[0:4], "\x7fELF")
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	le.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	le.PutUint16(buf[18:20], uint16(elf.EM_AARCH64))
	le.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(buf[24:32], 0x1000)         // e_entry
	le.PutUint64(buf[32:40], ehdrSize)       // e_phoff
	le.PutUint64(buf[40:48], 0)              // e_shoff = 0 (stripped!)
	le.PutUint16(buf[52:54], ehdrSize)       // e_ehsize
	le.PutUint16(buf[54:56], phdrSize)       // e_phentsize
	le.PutUint16(buf[56:58], phdrCount)      // e_phnum
	le.PutUint16(buf[58:60], 64)             // e_shentsize
	le.PutUint16(buf[60:62], 0)              // e_shnum = 0 (stripped!)
	le.PutUint16(buf[62:64], 0)              // e_shstrndx = 0

	putPhdr := func(idx int, typ elf.ProgType, flags elf.ProgFlag, off, vaddr, filesz, memsz uint64) {
		p := ehdrSize + idx*phdrSize
		le.PutUint32(buf[p:p+4], uint32(typ))
		le.PutUint32(buf[p+4:p+8], uint32(flags))
		le.PutUint64(buf[p+8:p+16], off)
		le.PutUint64(buf[p+16:p+24], vaddr)
		le.PutUint64(buf[p+24:p+32], vaddr)
		le.PutUint64(buf[p+32:p+40], filesz)
		le.PutUint64(buf[p+40:p+48], memsz)
		le.PutUint64(buf[p+48:p+56], 0x1000)
	}
	putPhdr(0, elf.PT_LOAD, elf.PF_R|elf.PF_X, 0, baseVaddr, totalFileSize, totalFileSize)
	putPhdr(1, elf.PT_DYNAMIC, elf.PF_R|elf.PF_W, dynOff, baseVaddr+dynOff, 10*16, 10*16)

	// String table at strtabOff
	strtab := []byte("\x00libc.so\x00ptrace\x00Java_com_demo_Vault_verify\x00")
	copy(buf[strtabOff:], strtab)
	offLibc := uint64(bytes.Index(strtab, []byte("libc.so")))
	offPtrace := uint64(bytes.Index(strtab, []byte("ptrace")))
	offJavaExport := uint64(bytes.Index(strtab, []byte("Java_com_demo_Vault_verify")))

	// Dynamic entries at dynOff
	dynIdx := 0
	putDyn := func(tag elf.DynTag, val uint64) {
		p := dynOff + dynIdx*16
		le.PutUint64(buf[p:p+8], uint64(tag))
		le.PutUint64(buf[p+8:p+16], val)
		dynIdx++
	}
	putDyn(elf.DT_NEEDED, offLibc)
	putDyn(elf.DT_STRTAB, baseVaddr+strtabOff)
	putDyn(elf.DT_STRSZ, uint64(len(strtab)))
	putDyn(elf.DT_SYMTAB, baseVaddr+symtabOff)
	putDyn(elf.DT_SYMENT, 24)
	putDyn(elf.DT_HASH, baseVaddr+hashOff)
	putDyn(elf.DT_INIT_ARRAY, baseVaddr+initArrayOff)
	putDyn(elf.DT_INIT_ARRAYSZ, 8)
	putDyn(elf.DT_NULL, 0)

	// DT_HASH: nbucket=1, nchain=3 (0=null, 1=ptrace, 2=Java_com_demo_Vault_verify)
	le.PutUint32(buf[hashOff:hashOff+4], 1)
	le.PutUint32(buf[hashOff+4:hashOff+8], 3)

	// DT_SYMTAB entries (24 bytes each):
	// [1] undefined import: ptrace
	s1 := symtabOff + 24
	le.PutUint32(buf[s1:s1+4], uint32(offPtrace))
	buf[s1+4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)
	le.PutUint16(buf[s1+6:s1+8], uint16(elf.SHN_UNDEF))
	// [2] defined export: Java_com_demo_Vault_verify
	s2 := symtabOff + 48
	le.PutUint32(buf[s2:s2+4], uint32(offJavaExport))
	buf[s2+4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)
	le.PutUint16(buf[s2+6:s2+8], 1)
	le.PutUint64(buf[s2+8:s2+16], 0x1234)

	// DT_INIT_ARRAY entry
	le.PutUint64(buf[initArrayOff:initArrayOff+8], 0x1180)

	elfPath := filepath.Join(t.TempDir(), "libstripped.so")
	if err := os.WriteFile(elfPath, buf, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ExtractStaticSkeleton("tgt-elf-stripped", elfPath, "libstripped.so")
	if err != nil {
		t.Fatalf("ExtractStaticSkeleton(sectionless ELF): %v", err)
	}
	for _, want := range []string{"elf_stripped_sections", "elf_pt_dynamic_fallback", "elf_init_array:1"} {
		if !slices.Contains(res.Indicators, want) {
			t.Fatalf("expected indicator %q in %v", want, res.Indicators)
		}
	}
	if _, ok := res.Graph.Node("jni:libstripped.so!Java_com_demo_Vault_verify"); !ok {
		t.Fatalf("expected JNI export recovered via PT_DYNAMIC DT_SYMTAB")
	}
	mod, ok := res.Graph.Node("module:libstripped.so")
	if !ok {
		t.Fatalf("expected module:libstripped.so node")
	}
	if !metaBool(mod.Meta, "pt_dynamic_fallback") {
		t.Fatalf("expected pt_dynamic_fallback=true in module meta: %+v", mod.Meta)
	}
	libs := metaStrings(mod.Meta, "imported_libraries")
	if !slices.Contains(libs, "libc.so") {
		t.Fatalf("expected libc.so recovered via DT_NEEDED, got %v", libs)
	}
}

func TestV22MachOLCMainDyldChainedFixupsAndObjCClasslist(t *testing.T) {
	// Build a minimal valid 64-bit little-endian Mach-O containing:
	// - LC_SEGMENT_64 (__TEXT, vmaddr=0x100000000)
	// - LC_SEGMENT_64 (__DATA with 1 section __objc_classlist containing 2 class pointers)
	// - LC_MAIN (entryoff=0x4200 -> 0x100004200)
	// - LC_DYLD_CHAINED_FIXUPS (0x80000034)
	const (
		hdrSize         = 32
		segCmdSize      = 72
		secSize         = 80
		lcMainSize      = 24
		lcChainedSize   = 16
		dataSegCmdSize  = segCmdSize + secSize
		totalCmdsSize   = segCmdSize + dataSegCmdSize + lcMainSize + lcChainedSize
		classlistOffset = 0x200
		totalSize       = 0x280
	)
	buf := make([]byte, totalSize)
	le := binary.LittleEndian

	// Mach-O 64 header
	le.PutUint32(buf[0:4], macho.Magic64)
	le.PutUint32(buf[4:8], uint32(macho.CpuArm64))
	le.PutUint32(buf[8:12], 0)
	le.PutUint32(buf[12:16], uint32(macho.TypeExec))
	le.PutUint32(buf[16:20], 4) // ncmds
	le.PutUint32(buf[20:24], totalCmdsSize)
	le.PutUint32(buf[24:28], 0)
	le.PutUint32(buf[28:32], 0)

	off := hdrSize
	// 1. LC_SEGMENT_64 __TEXT
	le.PutUint32(buf[off:off+4], uint32(macho.LoadCmdSegment64))
	le.PutUint32(buf[off+4:off+8], segCmdSize)
	copy(buf[off+8:off+24], "__TEXT")
	le.PutUint64(buf[off+24:off+32], 0x100000000) // vmaddr
	le.PutUint64(buf[off+32:off+40], 0x10000)     // vmsize
	le.PutUint64(buf[off+40:off+48], 0)           // fileoff
	le.PutUint64(buf[off+48:off+56], totalSize)   // filesize
	le.PutUint32(buf[off+56:off+60], 5)           // maxprot r-x
	le.PutUint32(buf[off+60:off+64], 5)           // initprot r-x
	le.PutUint32(buf[off+64:off+68], 0)           // nsects
	off += segCmdSize

	// 2. LC_SEGMENT_64 __DATA + __objc_classlist section
	le.PutUint32(buf[off:off+4], uint32(macho.LoadCmdSegment64))
	le.PutUint32(buf[off+4:off+8], dataSegCmdSize)
	copy(buf[off+8:off+24], "__DATA")
	le.PutUint64(buf[off+24:off+32], 0x100010000)
	le.PutUint64(buf[off+32:off+40], 0x4000)
	le.PutUint64(buf[off+40:off+48], classlistOffset)
	le.PutUint64(buf[off+48:off+56], 16)
	le.PutUint32(buf[off+56:off+60], 3)
	le.PutUint32(buf[off+60:off+64], 3)
	le.PutUint32(buf[off+64:off+68], 1) // nsects
	sec := off + segCmdSize
	copy(buf[sec:sec+16], "__objc_classlist")
	copy(buf[sec+16:sec+32], "__DATA")
	le.PutUint64(buf[sec+32:sec+40], 0x100010000)
	le.PutUint64(buf[sec+40:sec+48], 16) // 2 pointers * 8 bytes
	le.PutUint32(buf[sec+48:sec+52], classlistOffset)
	off += dataSegCmdSize

	// 3. LC_MAIN (0x80000028)
	le.PutUint32(buf[off:off+4], 0x80000028)
	le.PutUint32(buf[off+4:off+8], lcMainSize)
	le.PutUint64(buf[off+8:off+16], 0x4200) // entryoff
	le.PutUint64(buf[off+16:off+24], 0)     // stacksize
	off += lcMainSize

	// 4. LC_DYLD_CHAINED_FIXUPS (0x80000034)
	le.PutUint32(buf[off:off+4], 0x80000034)
	le.PutUint32(buf[off+4:off+8], lcChainedSize)
	le.PutUint32(buf[off+8:off+12], 0x220)
	le.PutUint32(buf[off+12:off+16], 0x20)

	// 2 non-zero Objective-C class pointers in __objc_classlist
	le.PutUint64(buf[classlistOffset:classlistOffset+8], 0x100011000)
	le.PutUint64(buf[classlistOffset+8:classlistOffset+16], 0x100011080)

	machoPath := filepath.Join(t.TempDir(), "SampleApp")
	if err := os.WriteFile(machoPath, buf, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ExtractStaticSkeleton("tgt-macho-v22", machoPath, "SampleApp")
	if err != nil {
		t.Fatalf("ExtractStaticSkeleton(Mach-O): %v", err)
	}
	for _, want := range []string{"macho_lc_main:0x100004200", "macho_dyld_chained_fixups", "objc_classlist:2"} {
		if !slices.Contains(res.Indicators, want) {
			t.Fatalf("expected indicator %q in %v", want, res.Indicators)
		}
	}
	mod, ok := res.Graph.Node("module:SampleApp")
	if !ok {
		t.Fatalf("expected module:SampleApp node")
	}
	if !metaBool(mod.Meta, "dyld_chained_fixups") {
		t.Fatalf("expected dyld_chained_fixups=true in module meta: %+v", mod.Meta)
	}
	if cnt, ok := metaInt(mod.Meta, "objc_classlist_count"); !ok || cnt != 2 {
		t.Fatalf("expected objc_classlist_count=2, got %v (ok=%v)", cnt, ok)
	}
}

func TestV22DecodeStructHexEndianAndPtrSize(t *testing.T) {
	def := StructDef{
		ID:   "st-hdr",
		Name: "PacketHeader",
		Fields: []StructField{
			{Offset: 0, Name: "magic", Type: "u32"},
			{Offset: 4, Name: "ctx", Type: "ptr"},
		},
	}
	// Big-endian 0xdeadbeef + 4-byte ptr 0x12345678
	decoded, err := DecodeStructHex(def, "deadbeef12345678", "big", 4)
	if err != nil {
		t.Fatalf("DecodeStructHex: %v", err)
	}
	if len(decoded) != 2 {
		t.Fatalf("expected 2 decoded fields, got %d", len(decoded))
	}
	if decoded[0].RawHex != "deadbeef" || decoded[1].RawHex != "12345678" {
		t.Fatalf("unexpected decoded fields: %+v", decoded)
	}
}
