package callgraph

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Minimal binary builders. They emit just enough structure for Go's
// debug/elf, debug/pe and debug/macho to parse — real tool output is far
// larger but goes through the same code paths.
// ---------------------------------------------------------------------------

type testELF struct {
	imports []string
	exports []string
	needed  []string
	rodata  string
}

func buildTestELF(t *testing.T, spec testELF) []byte {
	t.Helper()
	le := binary.LittleEndian

	dynstr := []byte{0}
	strOff := map[string]uint32{}
	addStr := func(s string) uint32 {
		if off, ok := strOff[s]; ok {
			return off
		}
		off := uint32(len(dynstr))
		dynstr = append(append(dynstr, s...), 0)
		strOff[s] = off
		return off
	}
	var dynsym bytes.Buffer
	dynsym.Write(make([]byte, 24)) // STN_UNDEF
	writeSym := func(name string, shndx uint16, value uint64) {
		binary.Write(&dynsym, le, elf.Sym64{
			Name:  addStr(name),
			Info:  byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC),
			Shndx: shndx,
			Value: value,
			Size:  4,
		})
	}
	for _, s := range spec.imports {
		writeSym(s, uint16(elf.SHN_UNDEF), 0)
	}
	for i, s := range spec.exports {
		writeSym(s, 4, 0x1000+uint64(i)*4) // section 4 = .text
	}
	var dynamic bytes.Buffer
	for _, n := range spec.needed {
		binary.Write(&dynamic, le, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(addStr(n))})
	}
	binary.Write(&dynamic, le, elf.Dyn64{Tag: int64(elf.DT_NULL)})

	shstr := []byte{0}
	shName := func(s string) uint32 {
		off := uint32(len(shstr))
		shstr = append(append(shstr, s...), 0)
		return off
	}
	type sec struct {
		hdr  elf.Section64
		data []byte
	}
	secs := []sec{
		{hdr: elf.Section64{}},
		{hdr: elf.Section64{Name: shName(".dynstr"), Type: uint32(elf.SHT_STRTAB), Flags: uint64(elf.SHF_ALLOC), Addralign: 1}},
		{hdr: elf.Section64{Name: shName(".dynsym"), Type: uint32(elf.SHT_DYNSYM), Flags: uint64(elf.SHF_ALLOC), Link: 1, Info: 1, Addralign: 8, Entsize: 24}, data: dynsym.Bytes()},
		{hdr: elf.Section64{Name: shName(".dynamic"), Type: uint32(elf.SHT_DYNAMIC), Flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE), Link: 1, Addralign: 8, Entsize: 16}, data: dynamic.Bytes()},
		{hdr: elf.Section64{Name: shName(".text"), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR), Addr: 0x1000, Addralign: 4}, data: make([]byte, 64)},
		{hdr: elf.Section64{Name: shName(".rodata"), Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC), Addralign: 1}, data: []byte(spec.rodata)},
		{hdr: elf.Section64{Name: shName(".shstrtab"), Type: uint32(elf.SHT_STRTAB), Addralign: 1}},
	}
	secs[1].data = dynstr // final dynstr after all symbol names were added
	secs[6].data = shstr

	var body bytes.Buffer
	body.Write(make([]byte, 64)) // header placeholder
	for i := 1; i < len(secs); i++ {
		for body.Len()%8 != 0 {
			body.WriteByte(0)
		}
		secs[i].hdr.Off = uint64(body.Len())
		secs[i].hdr.Size = uint64(len(secs[i].data))
		body.Write(secs[i].data)
	}
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}
	shoff := body.Len()
	for _, s := range secs {
		binary.Write(&body, le, s.hdr)
	}
	out := body.Bytes()
	var ident [16]byte
	copy(ident[:], "\x7fELF")
	ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var hdr bytes.Buffer
	binary.Write(&hdr, le, elf.Header64{
		Ident: ident, Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_AARCH64), Version: uint32(elf.EV_CURRENT),
		Entry: 0x1000, Shoff: uint64(shoff), Ehsize: 64, Shentsize: 64, Shnum: uint16(len(secs)), Shstrndx: 6,
	})
	copy(out, hdr.Bytes())

	if _, err := elf.NewFile(bytes.NewReader(out)); err != nil {
		t.Fatalf("test ELF builder produced unparsable file: %v", err)
	}
	return out
}

type testDexClass struct {
	desc    string // Lcom/demo/Vip;
	super   string
	natives []string
	methods []string
}

// buildTestDEX writes a DEX with string/type/method ids, class_defs and
// class_data — the parts parseDex reads. Checksums are not computed.
func buildTestDEX(classes []testDexClass, extraStrings []string) []byte {
	le := binary.LittleEndian
	var strs []string
	strIdx := map[string]uint32{}
	str := func(s string) uint32 {
		if i, ok := strIdx[s]; ok {
			return i
		}
		strIdx[s] = uint32(len(strs))
		strs = append(strs, s)
		return strIdx[s]
	}
	var types []uint32
	typeIdx := map[string]uint32{}
	typ := func(d string) uint32 {
		if i, ok := typeIdx[d]; ok {
			return i
		}
		typeIdx[d] = uint32(len(types))
		types = append(types, str(d))
		return typeIdx[d]
	}
	type mref struct {
		class uint16
		name  uint32
		flags uint32
	}
	var methods []mref
	type cdef struct {
		class, super uint32
		first, count int
	}
	var defs []cdef
	for _, c := range classes {
		ci := typ(c.desc)
		si := uint32(0xffffffff)
		if c.super != "" {
			si = typ(c.super)
		}
		first := len(methods)
		for _, n := range c.natives {
			methods = append(methods, mref{uint16(ci), str(n), 0x0101})
		}
		for _, n := range c.methods {
			methods = append(methods, mref{uint16(ci), str(n), 0x0001})
		}
		defs = append(defs, cdef{ci, si, first, len(methods) - first})
	}
	for _, s := range extraStrings {
		// Descriptors referenced by code live in type_ids, not just strings.
		if strings.HasPrefix(s, "L") && strings.HasSuffix(s, ";") {
			typ(s)
			continue
		}
		str(s)
	}

	stringIdsOff := 0x70
	typeIdsOff := stringIdsOff + 4*len(strs)
	methodIdsOff := typeIdsOff + 4*len(types)
	classDefsOff := methodIdsOff + 8*len(methods)
	dataOff := classDefsOff + 32*len(defs)

	var data bytes.Buffer
	uleb := func(v uint32) {
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				data.WriteByte(b | 0x80)
				continue
			}
			data.WriteByte(b)
			return
		}
	}
	strOffs := make([]uint32, len(strs))
	for i, s := range strs {
		strOffs[i] = uint32(dataOff + data.Len())
		uleb(uint32(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}
	classDataOffs := make([]uint32, len(defs))
	for i, d := range defs {
		classDataOffs[i] = uint32(dataOff + data.Len())
		uleb(0)
		uleb(0)
		uleb(uint32(d.count))
		uleb(0)
		for j := 0; j < d.count; j++ {
			diff := uint32(1)
			if j == 0 {
				diff = uint32(d.first)
			}
			uleb(diff)
			uleb(methods[d.first+j].flags)
			uleb(0)
		}
	}

	out := make([]byte, dataOff+data.Len())
	copy(out, "dex\n035\x00")
	le.PutUint32(out[0x20:], uint32(len(out)))
	le.PutUint32(out[0x24:], 0x70)
	le.PutUint32(out[0x28:], 0x12345678)
	le.PutUint32(out[0x38:], uint32(len(strs)))
	le.PutUint32(out[0x3C:], uint32(stringIdsOff))
	le.PutUint32(out[0x40:], uint32(len(types)))
	le.PutUint32(out[0x44:], uint32(typeIdsOff))
	le.PutUint32(out[0x58:], uint32(len(methods)))
	le.PutUint32(out[0x5C:], uint32(methodIdsOff))
	le.PutUint32(out[0x60:], uint32(len(defs)))
	le.PutUint32(out[0x64:], uint32(classDefsOff))
	for i, o := range strOffs {
		le.PutUint32(out[stringIdsOff+4*i:], o)
	}
	for i, s := range types {
		le.PutUint32(out[typeIdsOff+4*i:], s)
	}
	for i, m := range methods {
		le.PutUint16(out[methodIdsOff+8*i:], m.class)
		le.PutUint32(out[methodIdsOff+8*i+4:], m.name)
	}
	for i, d := range defs {
		base := classDefsOff + 32*i
		le.PutUint32(out[base:], d.class)
		le.PutUint32(out[base+4:], 1)
		le.PutUint32(out[base+8:], d.super)
		le.PutUint32(out[base+16:], 0xffffffff)
		le.PutUint32(out[base+24:], classDataOffs[i])
	}
	copy(out[dataOff:], data.Bytes())
	return out
}

type testPE struct {
	imports map[string][]string // dll -> functions
	exports []string
	strings []string
	wide    []string
	dll     bool
}

func buildTestPE(t *testing.T, spec testPE) []byte {
	t.Helper()
	le := binary.LittleEndian
	const secRVA, secRaw = 0x1000, 0x200

	var sd bytes.Buffer // section data; offsets are RVA - secRVA
	rva := func() uint32 { return secRVA + uint32(sd.Len()) }
	align := func(n int) {
		for sd.Len()%n != 0 {
			sd.WriteByte(0)
		}
	}
	dlls := make([]string, 0, len(spec.imports))
	for d := range spec.imports {
		dlls = append(dlls, d)
	}
	slices.Sort(dlls)

	descOff := sd.Len()
	sd.Write(make([]byte, 20*(len(dlls)+1)))
	type desc struct{ ilt, name uint32 }
	descs := make([]desc, len(dlls))
	for i, d := range dlls {
		align(8)
		iltOff := sd.Len()
		descs[i].ilt = rva()
		sd.Write(make([]byte, 8*(len(spec.imports[d])+1)))
		descs[i].name = rva()
		sd.WriteString(d + "\x00")
		for j, fn := range spec.imports[d] {
			align(2)
			le.PutUint64(sd.Bytes()[iltOff+8*j:], uint64(rva()))
			sd.Write([]byte{0, 0})
			sd.WriteString(fn + "\x00")
		}
	}
	for i, d := range descs {
		b := sd.Bytes()[descOff+20*i:]
		le.PutUint32(b[0:], d.ilt)
		le.PutUint32(b[12:], d.name)
		le.PutUint32(b[16:], d.ilt)
	}
	importDir := pe.DataDirectory{VirtualAddress: secRVA + uint32(descOff), Size: uint32(20 * (len(dlls) + 1))}

	var exportDir pe.DataDirectory
	if len(spec.exports) > 0 {
		align(4)
		expOff := sd.Len()
		sd.Write(make([]byte, 40))
		namesOff := sd.Len()
		sd.Write(make([]byte, 4*len(spec.exports)))
		for i, e := range spec.exports {
			le.PutUint32(sd.Bytes()[namesOff+4*i:], rva())
			sd.WriteString(e + "\x00")
		}
		hdr := sd.Bytes()[expOff:]
		le.PutUint32(hdr[20:], uint32(len(spec.exports)))
		le.PutUint32(hdr[24:], uint32(len(spec.exports)))
		le.PutUint32(hdr[32:], secRVA+uint32(namesOff))
		exportDir = pe.DataDirectory{VirtualAddress: secRVA + uint32(expOff), Size: uint32(sd.Len() - expOff)}
	}
	for _, s := range spec.strings {
		sd.WriteString(s + "\x00")
	}
	for _, s := range spec.wide {
		for _, c := range s {
			sd.Write([]byte{byte(c), 0})
		}
		sd.Write([]byte{0, 0})
	}
	align(0x200)

	var out bytes.Buffer
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	le.PutUint32(dos[0x3c:], 0x40)
	out.Write(dos)
	out.WriteString("PE\x00\x00")
	chars := uint16(0x0022)
	if spec.dll {
		chars |= pe.IMAGE_FILE_DLL
	}
	binary.Write(&out, le, pe.FileHeader{
		Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1,
		SizeOfOptionalHeader: uint16(binary.Size(pe.OptionalHeader64{})), Characteristics: chars,
	})
	oh := pe.OptionalHeader64{
		Magic: 0x20b, AddressOfEntryPoint: secRVA, ImageBase: 0x180000000, SectionAlignment: 0x1000,
		FileAlignment: 0x200, SizeOfImage: 0x1000 + uint32(sd.Len()), SizeOfHeaders: secRaw, NumberOfRvaAndSizes: 16,
	}
	oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_EXPORT] = exportDir
	oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = importDir
	binary.Write(&out, le, oh)
	var name [8]byte
	copy(name[:], ".rdata")
	binary.Write(&out, le, pe.SectionHeader32{
		Name: name, VirtualSize: uint32(sd.Len()), VirtualAddress: secRVA, SizeOfRawData: uint32(sd.Len()),
		PointerToRawData: secRaw, Characteristics: 0x40000040,
	})
	for out.Len() < secRaw {
		out.WriteByte(0)
	}
	out.Write(sd.Bytes())
	if _, err := pe.NewFile(bytes.NewReader(out.Bytes())); err != nil {
		t.Fatalf("test PE builder produced unparsable file: %v", err)
	}
	return out.Bytes()
}

type testMachO struct {
	imports     []string // with leading underscore, as the toolchain emits
	exports     []string
	dylibs      []string
	cstrings    []string
	objcClasses []string
}

func buildTestMachO(t *testing.T, spec testMachO) []byte {
	t.Helper()
	le := binary.LittleEndian
	cstr := []byte(strings.Join(spec.cstrings, "\x00") + "\x00")
	objc := []byte(strings.Join(spec.objcClasses, "\x00") + "\x00")

	var cmds bytes.Buffer
	ncmds := 0
	// Layout: header(32) + cmds + data. Offsets are patched after sizing.
	segSize := 72 + 80*2
	symtabSize := 24
	dysymSize := 80
	dylibSizes := make([]int, len(spec.dylibs))
	sizeofcmds := segSize + symtabSize + dysymSize
	for i, d := range spec.dylibs {
		dylibSizes[i] = (24 + len(d) + 1 + 7) &^ 7
		sizeofcmds += dylibSizes[i]
	}
	dataStart := 32 + sizeofcmds
	cstrOff := dataStart
	objcOff := cstrOff + len(cstr)
	symOff := (objcOff + len(objc) + 7) &^ 7
	nsyms := len(spec.exports) + len(spec.imports)
	strTab := []byte{' ', 0}
	var syms bytes.Buffer
	addSym := func(name string, typ, sect uint8) {
		off := uint32(len(strTab))
		strTab = append(append(strTab, name...), 0)
		binary.Write(&syms, le, struct {
			Strx  uint32
			Type  uint8
			Sect  uint8
			Desc  uint16
			Value uint64
		}{off, typ, sect, 0, 0x100000000})
	}
	for _, e := range spec.exports {
		addSym(e, 0x0f, 1) // N_SECT|N_EXT
	}
	for _, i := range spec.imports {
		addSym(i, 0x01, 0) // N_UNDF|N_EXT
	}
	strOff := symOff + nsyms*16

	seg := func(name string) [16]byte {
		var b [16]byte
		copy(b[:], name)
		return b
	}
	binary.Write(&cmds, le, struct {
		Cmd, Len                    uint32
		Name                        [16]byte
		Addr, Memsz, Offset, Filesz uint64
		Maxprot, Prot, Nsect, Flag  uint32
	}{0x19, uint32(segSize), seg("__TEXT"), 0x100000000, 0x4000, 0, uint64(symOff), 5, 5, 2, 0})
	for _, s := range []struct {
		name string
		off  int
		size int
	}{{"__cstring", cstrOff, len(cstr)}, {"__objc_classname", objcOff, len(objc)}} {
		binary.Write(&cmds, le, struct {
			Name, Seg                            [16]byte
			Addr, Size                           uint64
			Offset, Align, Reloff, Nreloc, Flags uint32
			Reserved1, Reserved2, Reserved3      uint32
		}{seg(s.name), seg("__TEXT"), 0x100000000 + uint64(s.off), uint64(s.size), uint32(s.off), 0, 0, 0, 2, 0, 0, 0})
	}
	ncmds++
	binary.Write(&cmds, le, [6]uint32{0x2, uint32(symtabSize), uint32(symOff), uint32(nsyms), uint32(strOff), uint32(len(strTab))})
	ncmds++
	var dys [20]uint32
	dys[0], dys[1] = 0xb, uint32(dysymSize)
	dys[4], dys[5] = 0, uint32(len(spec.exports))                         // iextdefsym, nextdefsym
	dys[6], dys[7] = uint32(len(spec.exports)), uint32(len(spec.imports)) // iundefsym, nundefsym
	binary.Write(&cmds, le, dys)
	ncmds++
	for i, d := range spec.dylibs {
		b := make([]byte, dylibSizes[i])
		le.PutUint32(b[0:], 0xc)
		le.PutUint32(b[4:], uint32(dylibSizes[i]))
		le.PutUint32(b[8:], 24)
		copy(b[24:], d)
		cmds.Write(b)
		ncmds++
	}

	var out bytes.Buffer
	binary.Write(&out, le, [8]uint32{0xfeedfacf, 0x0100000c, 0, 2, uint32(ncmds), uint32(cmds.Len()), 0, 0})
	out.Write(cmds.Bytes())
	out.Write(cstr)
	out.Write(objc)
	for out.Len() < symOff {
		out.WriteByte(0)
	}
	out.Write(syms.Bytes())
	out.Write(strTab)
	return out.Bytes()
}

type zipEntry struct {
	name string
	data []byte
}

func writeZip(t *testing.T, path string, entries []zipEntry) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// assertSkeletonNodeFields checks the semantic contract every generated node
// must satisfy for the UI/report.
func assertSkeletonNodeFields(t *testing.T, g *Graph) {
	t.Helper()
	for _, n := range g.Nodes() {
		for _, k := range []string{"semantic_name", "summary", "layer", "process_zone"} {
			if metaString(n.Meta, k) == "" {
				t.Errorf("node %s missing meta %q: %#v", n.ID, k, n.Meta)
			}
		}
		if l, ok := ParseNodeLayer(metaString(n.Meta, "layer")); !ok || InferLayer(n) != l {
			t.Errorf("node %s layer %q not canonical/inferred (%s)", n.ID, n.Meta["layer"], InferLayer(n))
		}
		if InferLayer(n) == LayerSink {
			if _, ok := NodeBehavior(n); !ok {
				t.Errorf("sink %s has no valid behavior", n.ID)
			}
			if len(metaStrings(n.Meta, "static_evidence")) == 0 {
				t.Errorf("sink %s has no static_evidence", n.ID)
			}
		}
	}
}

func hasIndicatorPrefix(ind []string, prefix string) bool {
	for _, s := range ind {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func assertEdge(t *testing.T, g *Graph, src, dst string, kind EdgeKind) {
	t.Helper()
	if _, ok := g.Edge(src, dst, kind); !ok {
		t.Fatalf("missing edge %s -%s-> %s", src, kind, dst)
	}
}

// ---------------------------------------------------------------------------
// Unit tests for helpers
// ---------------------------------------------------------------------------

func TestDetectFormat(t *testing.T) {
	cases := []struct {
		head []byte
		want string
	}{
		{[]byte("PK\x03\x04rest"), "zip"},
		{[]byte("PK\x05\x06"), "zip"},
		{[]byte("\x7fELF\x02\x01"), "elf"},
		{[]byte("MZ\x90\x00"), "pe"},
		{[]byte("dex\n035\x00"), "dex"},
		{[]byte{0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0}, "macho"},
		{[]byte{0xce, 0xfa, 0xed, 0xfe}, "macho"},
		{[]byte{0xfe, 0xed, 0xfa, 0xcf}, "macho"},
		{[]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2}, "macho_fat"},
		{[]byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52}, ""}, // Java class file v52
		{[]byte("#!/bin/sh"), ""},
		{nil, ""},
		{[]byte("M"), ""},
	}
	for _, c := range cases {
		if got := detectFormat(c.head); got != c.want {
			t.Errorf("detectFormat(% x) = %q, want %q", c.head, got, c.want)
		}
	}
}

func TestDecodeJNIName(t *testing.T) {
	cases := []struct {
		sym, cls, method string
		ok               bool
	}{
		{"Java_com_demo_Vip_isVip", "com.demo.Vip", "isVip", true},
		{"Java_com_demo_Vip_1Util_check_1sign", "com.demo.Vip_Util", "check_sign", true},
		{"Java_com_demo_Vip_isVip__ILjava_lang_String_2", "com.demo.Vip", "isVip", true},
		{"Java_com_demo_Caf_000e9_run", "com.demo.Café", "run", true},
		{"Java_com_demo_Bad_0zzzz_run", "", "", false},
		{"Java_Main_run", "Main", "run", true},
		{"Java_run", "", "", false},
		{"Java_", "", "", false},
		{"JNI_OnLoad", "", "", false},
		{"Java_com__x", "", "", false},
	}
	for _, c := range cases {
		cls, m, ok := decodeJNIName(c.sym)
		if ok != c.ok || cls != c.cls || m != c.method {
			t.Errorf("decodeJNIName(%q) = (%q,%q,%v), want (%q,%q,%v)", c.sym, cls, m, ok, c.cls, c.method, c.ok)
		}
	}
}

func TestClassifyAPI(t *testing.T) {
	cases := []struct {
		name  string
		machO bool
		want  BehaviorKind
	}{
		{"ptrace", false, BehaviorProcess},
		{"dlopen", false, BehaviorProcess},
		{"execve", false, BehaviorProcess},
		{"mprotect", false, BehaviorMemory},
		{"process_vm_readv", false, BehaviorMemory},
		{"pread64", false, BehaviorMemory},
		{"connect@LIBC", false, BehaviorNetwork},
		{"SSL_write", false, BehaviorNetwork},
		{"getaddrinfo", false, BehaviorNetwork},
		{"EVP_EncryptInit_ex", false, BehaviorCrypto},
		{"AES_encrypt", false, BehaviorCrypto},
		{"SHA256", false, BehaviorCrypto},
		{"HMAC", false, BehaviorCrypto},
		{"MD5", false, BehaviorCrypto},
		{"openat", false, BehaviorStorage},
		{"sqlite3_open", false, BehaviorStorage},
		{"ioctl", false, BehaviorKernelDriver},
		{"syscall", false, BehaviorKernelDriver},
		{"prctl", false, BehaviorKernelDriver},
		{"eglSwapBuffers", false, BehaviorUIRender},
		{"ANativeWindow_lock", false, BehaviorUIRender},
		{"shmget", false, BehaviorIPC},
		{"socketpair", false, BehaviorIPC},
		{"AIBinder_new", false, BehaviorIPC},
		{"__system_property_get", false, BehaviorDevice},
		{"DobbyHook", false, BehaviorHook},
		{"MSHookFunction", false, BehaviorHook},
		{"shadowhook_hook_sym_name", false, BehaviorHook},
		// Windows A/W and Ex variants.
		{"VirtualAllocEx", false, BehaviorMemory},
		{"ReadProcessMemory", false, BehaviorMemory},
		{"CreateRemoteThread", false, BehaviorProcess},
		{"LoadLibraryA", false, BehaviorProcess},
		{"LoadLibraryExW", false, BehaviorProcess},
		{"OpenProcess", false, BehaviorProcess},
		{"WinHttpSendRequest", false, BehaviorNetwork},
		{"InternetOpenA", false, BehaviorNetwork},
		{"WSAStartup", false, BehaviorNetwork},
		{"CryptEncrypt", false, BehaviorCrypto},
		{"BCryptEncrypt", false, BehaviorCrypto},
		{"RegOpenKeyExW", false, BehaviorStorage},
		{"CreateFileW", false, BehaviorStorage},
		{"DeviceIoControl", false, BehaviorKernelDriver},
		{"SetWindowsHookExW", false, BehaviorHook},
		{"CreateNamedPipeA", false, BehaviorIPC},
		// Mach-O.
		{"_vm_read", true, BehaviorMemory},
		{"_mach_vm_write", true, BehaviorMemory},
		{"_task_for_pid", true, BehaviorProcess},
		{"_CCCrypt", true, BehaviorCrypto},
		{"_SecItemCopyMatching", true, BehaviorStorage},
		{"_SecKeychainFindGenericPassword", true, BehaviorStorage},
		{"_OBJC_CLASS_$_NSURLSession", true, BehaviorNetwork},
		{"_connect", true, BehaviorNetwork},
		{"_IOConnectCallMethod", true, BehaviorKernelDriver},
		{"_xpc_connection_create", true, BehaviorIPC},
	}
	for _, c := range cases {
		got, _, ok := classifyAPI(c.name, c.machO)
		if !ok || got != c.want {
			t.Errorf("classifyAPI(%q, %v) = %q,%v want %q", c.name, c.machO, got, ok, c.want)
		}
	}
	for _, neg := range []string{"strlen", "malloc", "SHAppBarMessage", "_ZN3foo3barEv", "", "pthread_create", "GetLastError"} {
		if got, _, ok := classifyAPI(neg, false); ok {
			t.Errorf("classifyAPI(%q) = %q, want no behavior", neg, got)
		}
	}
	// Without the machO flag a leading underscore is part of the name.
	if _, _, ok := classifyAPI("_task_for_pid", false); ok {
		t.Error("ELF/PE symbol _task_for_pid must not be stripped")
	}
}

func TestClassifyEvidenceString(t *testing.T) {
	cases := []struct {
		in        string
		kind      BehaviorKind
		indicator string
	}{
		{"connecting to https://api.demo.com/v1/check?x=1", BehaviorNetwork, "url:https://api.demo.com/v1/check?x=1"},
		{"wss://push.demo.com/ws", BehaviorNetwork, "url:wss://push.demo.com/ws"},
		{"/proc/self/maps", BehaviorMemory, "path:/proc/self/maps"},
		{"/proc/%d/mem", BehaviorMemory, "path:/proc/%d/mem"},
		{"/proc/self/status", BehaviorProcess, "path:/proc/self/status"},
		{"/proc/net/tcp", BehaviorNetwork, "path:/proc/net/tcp"},
		{"/dev/binder", BehaviorIPC, "path:/dev/binder"},
		{"/dev/input/event0", BehaviorDevice, "path:/dev/input/event0"},
		{"/dev/graphics/fb0", BehaviorUIRender, "path:/dev/graphics/fb0"},
		{"/dev/xt_driver", BehaviorKernelDriver, "path:/dev/xt_driver"},
		{"/dev/urandom", BehaviorCrypto, "path:/dev/urandom"},
		{"/system/xbin/su", BehaviorDevice, "path:/system/xbin/su"},
		{"/system/bin/sh", BehaviorProcess, "path:/system/bin/sh"},
		{"/data/local/tmp/re.frida.server", BehaviorHook, "anti_hook:frida"},
		{`\\.\PhysicalDrive0`, BehaviorKernelDriver, `device_path:\\.\PhysicalDrive0`},
	}
	for _, c := range cases {
		hits := classifyEvidenceString(c.in)
		found := false
		for _, h := range hits {
			if h.kind == c.kind && h.indicator == c.indicator {
				found = true
			}
		}
		if !found {
			t.Errorf("classifyEvidenceString(%q) = %+v, want kind %s indicator %q", c.in, hits, c.kind, c.indicator)
		}
	}
	for _, noise := range []string{"http://schemas.android.com/apk/res/android", "http://www.w3.org/2000/svg", "/dev/null", "hello world"} {
		if hits := classifyEvidenceString(noise); len(hits) != 0 {
			t.Errorf("classifyEvidenceString(%q) = %+v, want no hits", noise, hits)
		}
	}
}

func TestScanPrintableASCIIAndWide(t *testing.T) {
	data := append([]byte("ab\x00hello\x00\x00\x00"), []byte("w\x00i\x00d\x00e\x00s\x00t\x00r\x00\x00\x00")...)
	var narrow, wide []string
	scanPrintable(data, 5, false, func(s string) { narrow = append(narrow, s) })
	scanPrintable(data, 5, true, func(s string) { wide = append(wide, s) })
	if !slices.Contains(narrow, "hello") || slices.Contains(narrow, "ab") {
		t.Fatalf("narrow = %q", narrow)
	}
	if !slices.Contains(wide, "widestr") {
		t.Fatalf("wide scan missed UTF-16 string: %q", wide)
	}
}

func TestMatchOnLoadByName(t *testing.T) {
	onLoads := []string{"jni:libandroidx.graphics.path.so!JNI_OnLoad", "jni:libxt_guard.so!JNI_OnLoad"}
	if got := matchOnLoadByName("androidx.graphics.path.PathIterator.next", onLoads); got != onLoads[0] {
		t.Fatalf("androidx class matched %q", got)
	}
	if got := matchOnLoadByName("com.xt.guard.Native.init", onLoads); got != onLoads[1] {
		t.Fatalf("guard class matched %q", got)
	}
	if got := matchOnLoadByName("com.other.Foo.bar", onLoads); got != "" {
		t.Fatalf("unrelated class must stay unresolved with 2 candidates, got %q", got)
	}
	if got := matchOnLoadByName("com.other.Foo.bar", onLoads[:1]); got != onLoads[0] {
		t.Fatalf("single JNI_OnLoad should be the fallback, got %q", got)
	}
	if got := matchOnLoadByName("com.other.Foo.bar", nil); got != "" {
		t.Fatalf("no candidates must return empty, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// ExtractStaticSkeleton: ELF
// ---------------------------------------------------------------------------

func demoELF(t *testing.T) []byte {
	return buildTestELF(t, testELF{
		imports: []string{"ptrace", "dlopen", "mmap", "mprotect", "process_vm_readv", "connect", "SSL_write",
			"getaddrinfo", "EVP_EncryptInit_ex", "SHA256", "openat", "fopen", "ioctl", "syscall", "eglSwapBuffers",
			"shmget", "__system_property_get", "strlen", "malloc"},
		exports: []string{"JNI_OnLoad", "Java_com_demo_Vip_isVip", "Java_com_demo_Vip_1Util_sign__I", "DobbyHook", "helper_fn"},
		needed:  []string{"libc.so", "libssl.so", "libdl.so"},
		rodata:  "\x00https://api.demo.com/v1/check\x00/proc/self/maps\x00/proc/%d/mem\x00/dev/null\x00frida-agent\x00",
	})
}

func TestExtractStaticSkeletonELF(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "libdemo.so", demoELF(t))
	res, err := ExtractStaticSkeleton("t-elf", p, "")
	if err != nil {
		t.Fatal(err)
	}
	g := res.Graph
	if res.TargetKind != "elf" || g.TargetID() != "t-elf" {
		t.Fatalf("kind=%q target=%q", res.TargetKind, g.TargetID())
	}
	if !slices.Equal(res.Modules, []string{"libdemo.so"}) {
		t.Fatalf("modules = %v", res.Modules)
	}
	assertSkeletonNodeFields(t, g)

	for _, bk := range AllBehaviorKinds() {
		if _, ok := g.Node("sink:" + string(bk)); !ok {
			t.Errorf("missing sink for behavior %s", bk)
		}
	}
	mod, ok := g.Node("module:libdemo.so")
	if !ok {
		t.Fatal("missing module node")
	}
	if libs := metaStrings(mod.Meta, "imported_libraries"); !slices.Contains(libs, "libssl.so") {
		t.Fatalf("imported_libraries = %v", libs)
	}
	ib, _ := mod.Meta["imports_by_behavior"].(map[string]any)
	if net, _ := ib["network"].([]string); !slices.Contains(net, "SSL_write") || !slices.Contains(net, "connect") {
		t.Fatalf("imports_by_behavior[network] = %v", ib["network"])
	}
	if hook, _ := ib["hook"].([]string); !slices.Contains(hook, "DobbyHook(内置)") {
		t.Fatalf("statically linked DobbyHook export not classified as hook: %v", ib["hook"])
	}

	// JNI bridges with derived Java side.
	bridge, ok := g.Node("jni:libdemo.so!Java_com_demo_Vip_1Util_sign__I")
	if !ok || bridge.Meta["java_class"] != "com.demo.Vip_Util" || bridge.Meta["java_method"] != "sign" || InferLayer(bridge) != LayerBridge {
		t.Fatalf("bad overloaded JNI bridge: %+v ok=%v", bridge, ok)
	}
	assertEdge(t, g, "java:com.demo.Vip.isVip", "jni:libdemo.so!Java_com_demo_Vip_isVip", EdgeJNI)
	assertEdge(t, g, "entry:libdemo.so", "jni:libdemo.so!JNI_OnLoad", EdgeJNI)
	assertEdge(t, g, "jni:libdemo.so!Java_com_demo_Vip_isVip", "module:libdemo.so", EdgeStatic)
	assertEdge(t, g, "module:libdemo.so", "sink:network", EdgeNetwork)
	assertEdge(t, g, "module:libdemo.so", "sink:memory", EdgeMemRW)
	assertEdge(t, g, "module:libdemo.so", "sink:hook", EdgeHook)
	assertEdge(t, g, "module:libdemo.so", "sink:ipc", EdgeIPC)
	if _, ok := g.Node("bridge:libdemo.so!helper_fn"); ok {
		t.Fatal("plain .so exports must not become bridge nodes")
	}

	// Full five-layer chain is reachable.
	paths := g.FindPaths("entry:libdemo.so", "sink:network", 0, 0)
	foundFive := false
	for _, p := range paths {
		layers := map[NodeLayer]bool{}
		for _, id := range p.NodeIDs {
			n, _ := g.Node(id)
			layers[InferLayer(n)] = true
		}
		if len(layers) == 5 {
			foundFive = true
		}
	}
	if !foundFive {
		t.Fatalf("no entry->app->bridge->native->sink path: %+v", paths)
	}

	// String evidence.
	net, _ := g.Node("sink:network")
	if ev := strings.Join(metaStrings(net.Meta, "static_evidence"), "\n"); !strings.Contains(ev, "https://api.demo.com/v1/check") || !strings.Contains(ev, "SSL_write") {
		t.Fatalf("network evidence = %s", ev)
	}
	for _, want := range []string{"url:https://api.demo.com/v1/check", "path:/proc/self/maps", "path:/proc/%d/mem", "anti_hook:frida"} {
		if !slices.Contains(res.Indicators, want) {
			t.Errorf("missing indicator %q in %v", want, res.Indicators)
		}
	}
	if slices.Contains(res.Indicators, "path:/dev/null") {
		t.Error("/dev/null should be filtered as noise")
	}

	// Flows.
	if len(res.Flows) < 1 || len(res.Flows) > maxAutoFlows {
		t.Fatalf("flows = %d, want 1..%d", len(res.Flows), maxAutoFlows)
	}
	for _, f := range res.Flows {
		if f.ID == "" || f.Title == "" || f.Summary == "" || f.EntryNodeID != "entry:libdemo.so" ||
			len(f.SinkNodeIDs) != 1 || len(f.NodeIDs) < 3 || len(f.Steps) < 3 {
			t.Fatalf("incomplete flow: %+v", f)
		}
		if _, ok := ParseBehaviorKind(f.Category); !ok {
			t.Fatalf("flow category %q is not a behavior", f.Category)
		}
		if f.NodeIDs[0] != f.EntryNodeID || !slices.Contains(f.NodeIDs, f.SinkNodeIDs[0]) {
			t.Fatalf("flow node_ids do not span entry..sink: %+v", f)
		}
	}
	if res.Flows[0].Category != string(BehaviorHook) {
		t.Fatalf("highest-priority flow = %s, want hook", res.Flows[0].Category)
	}

	// JSON contract: graph excluded, flows included.
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), `"Graph"`) || !strings.Contains(string(b), `"flows"`) || !strings.Contains(string(b), `"target_kind":"elf"`) {
		t.Fatalf("unexpected JSON: %s", b)
	}
}

// ---------------------------------------------------------------------------
// ExtractStaticSkeleton: APK
// ---------------------------------------------------------------------------

func demoAPK(t *testing.T, dir string) string {
	dex := buildTestDEX([]testDexClass{
		{desc: "Lcom/demo/MainActivity;", super: "Landroid/app/Activity;", methods: []string{"onCreate"}},
		{desc: "Lcom/demo/Vip;", natives: []string{"isVip"}, methods: []string{"<init>"}},
		{desc: "Lcom/demo/guard/GuardNative;", natives: []string{"init", "check"}},
		{desc: "Lcom/other/Orphan;", natives: []string{"nobody"}},
	}, []string{"demo", "guard", "loadLibrary", "https://api.demo.com/login", "Ljavax/crypto/Cipher;", "Lokhttp3/OkHttpClient;"})
	libDemo := buildTestELF(t, testELF{
		imports: []string{"connect", "SSL_write", "strlen"},
		exports: []string{"Java_com_demo_Vip_isVip", "Java_com_packed_Hidden_run"},
		needed:  []string{"libc.so", "libcrypto_helper.so"},
		rodata:  "https://api.demo.com/v2/vip\x00",
	})
	libGuard := buildTestELF(t, testELF{
		imports: []string{"ptrace", "mprotect", "process_vm_readv", "inotify_init"},
		exports: []string{"JNI_OnLoad"},
		rodata:  "/proc/self/maps\x00/data/local/tmp/re.frida.server\x00",
	})
	libHelper := buildTestELF(t, testELF{imports: []string{"EVP_EncryptInit_ex", "HMAC"}})
	p := filepath.Join(dir, "demo.apk")
	writeZip(t, p, []zipEntry{
		{"AndroidManifest.xml", []byte{0x03, 0x00, 0x08, 0x00}},
		{"classes.dex", dex},
		{"lib/arm64-v8a/libdemo.so", libDemo},
		{"lib/arm64-v8a/libguard.so", libGuard},
		{"lib/arm64-v8a/libcrypto_helper.so", libHelper},
		{"lib/armeabi-v7a/libdemo.so", libDemo},
		{"lib/arm64-v8a/libjiagu.so", []byte("not really an elf but named like a packer")},
		{"assets/payload.so", libHelper},
		{"res/raw/readme.txt", []byte("hello")},
	})
	return p
}

func TestExtractStaticSkeletonAPK(t *testing.T) {
	p := demoAPK(t, t.TempDir())
	res, err := ExtractStaticSkeleton("t-apk", p, "Demo App")
	if err != nil {
		t.Fatal(err)
	}
	g := res.Graph
	if res.TargetKind != "apk" {
		t.Fatalf("kind = %q", res.TargetKind)
	}
	assertSkeletonNodeFields(t, g)
	for _, m := range []string{"classes.dex", "libdemo.so", "libguard.so", "libcrypto_helper.so", "assets/payload.so"} {
		if !slices.Contains(res.Modules, m) {
			t.Errorf("modules %v missing %s", res.Modules, m)
		}
	}
	if slices.Contains(res.Modules, "lib/armeabi-v7a/libdemo.so") || len(res.Modules) != 5 {
		t.Fatalf("only the preferred ABI must be scanned: %v", res.Modules)
	}
	for _, want := range []string{"abi:arm64-v8a", "abi:armeabi-v7a", "packer:360jiagu", "hidden_native:assets/payload.so",
		"url:https://api.demo.com/login", "url:https://api.demo.com/v2/vip", "anti_hook:frida"} {
		if !slices.Contains(res.Indicators, want) {
			t.Errorf("indicators %v missing %q", res.Indicators, want)
		}
	}

	entry := "entry:Demo App"
	if n, ok := g.Node(entry); !ok || InferLayer(n) != LayerEntry {
		t.Fatalf("entry node missing: %+v", n)
	}
	dexNode, _ := g.Node("dex:classes.dex")
	if dexNode.Meta["native_method_count"] != 4 {
		t.Fatalf("native_method_count = %v", dexNode.Meta["native_method_count"])
	}
	if comps := metaStrings(dexNode.Meta, "components"); !slices.Contains(comps, "Activity:com.demo.MainActivity") {
		t.Fatalf("components = %v", comps)
	}

	// Static registration: entry -> dex -> java -> Java_ bridge -> module -> sink.
	wantChain := []string{entry, "dex:classes.dex", "java:com.demo.Vip.isVip", "jni:libdemo.so!Java_com_demo_Vip_isVip", "module:libdemo.so", "sink:network"}
	wantKinds := []EdgeKind{EdgeStatic, EdgeStatic, EdgeJNI, EdgeStatic, EdgeNetwork}
	paths := g.FindPaths(entry, "sink:network", 0, 32)
	var chain *PathResult
	for i := range paths {
		if slices.Equal(paths[i].NodeIDs, wantChain) {
			chain = &paths[i]
		}
	}
	if chain == nil {
		t.Fatalf("static JNI chain not found among %d paths: %+v", len(paths), paths)
	}
	for i, e := range chain.Edges {
		if e.Kind != wantKinds[i] {
			t.Fatalf("edge %d kind = %s, want %s", i, e.Kind, wantKinds[i])
		}
	}

	// Dynamic registration inferred by package/library name.
	assertEdge(t, g, "java:com.demo.guard.GuardNative.init", "jni:libguard.so!JNI_OnLoad", EdgeJNI)
	assertEdge(t, g, "dex:classes.dex", "jni:libguard.so!JNI_OnLoad", EdgeJNI)
	assertEdge(t, g, "module:libguard.so", "sink:memory", EdgeMemRW)
	if _, ok := g.Node("java:com.other.Orphan.nobody"); !ok {
		// With a single JNI_OnLoad candidate the fallback links it.
		t.Fatal("orphan native should fall back to the only JNI_OnLoad")
	}
	// Java_ export without a DEX declaration (packed class) is still bridged.
	assertEdge(t, g, "java:com.packed.Hidden.run", "jni:libdemo.so!Java_com_packed_Hidden_run", EdgeJNI)
	// DT_NEEDED dependency links modules.
	assertEdge(t, g, "module:libdemo.so", "module:libcrypto_helper.so", EdgeStatic)
	assertEdge(t, g, "module:libcrypto_helper.so", "sink:crypto", EdgeDataFlow)
	// App-layer sinks from DEX type references.
	assertEdge(t, g, "dex:classes.dex", "sink:crypto", EdgeDataFlow)

	// Every node is reachable from the entry (no dangling modules).
	for _, n := range g.Nodes() {
		if n.ID == entry {
			continue
		}
		if _, _, ok := g.ShortestPath(entry, n.ID); !ok {
			t.Errorf("node %s unreachable from entry", n.ID)
		}
	}

	// Flows: native-crossing chains are preferred and carry 5 layers.
	if len(res.Flows) == 0 || len(res.Flows) > maxAutoFlows {
		t.Fatalf("flows = %d", len(res.Flows))
	}
	five := false
	for _, f := range res.Flows {
		layers := map[NodeLayer]bool{}
		for _, id := range f.NodeIDs {
			n, _ := g.Node(id)
			layers[InferLayer(n)] = true
		}
		if len(layers) == 5 {
			five = true
		}
	}
	if !five {
		t.Fatalf("no flow spans all five layers: %+v", res.Flows)
	}

	sinkPaths := g.FindPathsToSinks("", 0, 32)
	if len(sinkPaths) == 0 {
		t.Fatal("FindPathsToSinks found nothing on APK skeleton")
	}
	md := g.ToMarkdownReport("Demo App", res.Flows, "")
	for _, want := range []string{"# 调用图分析报告：Demo App", "```mermaid", "flowchart LR", "libdemo.so"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}

func TestExtractStaticSkeletonStandaloneDEX(t *testing.T) {
	dex := buildTestDEX([]testDexClass{{desc: "Lcom/demo/Vip;", natives: []string{"isVip"}}},
		[]string{"https://api.demo.com/x", "Ldalvik/system/DexClassLoader;"})
	p := writeFile(t, t.TempDir(), "payload.bin", dex) // no .dex suffix: detection is magic-based
	res, err := ExtractStaticSkeleton("t-dex", p, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.TargetKind != "dex" {
		t.Fatalf("kind = %q", res.TargetKind)
	}
	assertEdge(t, res.Graph, "dex:payload.bin", "java:com.demo.Vip.isVip", EdgeStatic)
	assertEdge(t, res.Graph, "dex:payload.bin", "sink:network", EdgeNetwork)
	assertSkeletonNodeFields(t, res.Graph)
}

func TestParseDexCorruptionNeverPanics(t *testing.T) {
	base := buildTestDEX([]testDexClass{
		{desc: "Lcom/demo/Vip;", natives: []string{"isVip", "sign"}, methods: []string{"a", "b"}},
		{desc: "Lcom/demo/B;", super: "Landroid/app/Application;", natives: []string{"x"}},
	}, []string{"https://api.demo.com/q", "/proc/self/maps"})
	di := parseDex(base, nil)
	if !di.parsed || len(di.nativeMethods) != 3 || len(di.entryClasses) != 1 {
		t.Fatalf("baseline parse: %+v", di)
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		buf := append([]byte(nil), base...)
		for j := 0; j < 1+rng.Intn(8); j++ {
			buf[rng.Intn(len(buf))] = byte(rng.Intn(256))
		}
		if rng.Intn(4) == 0 {
			buf = buf[:rng.Intn(len(buf))]
		}
		_ = parseDex(buf, map[string]string{"demo": "libdemo.so"})
	}
	// Garbage falls back to the printable-string scan.
	g := parseDex([]byte("dex\n035\x00garbage https://fallback.example.org/x"), nil)
	if g.parsed || len(g.strHits) == 0 {
		t.Fatalf("fallback scan: %+v", g)
	}
}

// ---------------------------------------------------------------------------
// ExtractStaticSkeleton: ZIP bomb guards
// ---------------------------------------------------------------------------

func TestExtractZipBombGuards(t *testing.T) {
	dir := t.TempDir()
	small := extractLimits{
		maxEntryBytes: 64 << 10, maxTotalBytes: 96 << 10, maxDexFiles: 4, maxNativeLibs: 8,
		maxStringScan: 1 << 20, maxZipEntries: 1000, maxJavaBridges: 16, maxExportNodes: 4,
	}
	okELF := buildTestELF(t, testELF{imports: []string{"connect"}, exports: []string{"JNI_OnLoad"}})

	t.Run("declared_too_large", func(t *testing.T) {
		big := append(append([]byte(nil), okELF...), make([]byte, 200<<10)...) // valid ELF + padding, compresses tiny
		p := filepath.Join(dir, "big.apk")
		writeZip(t, p, []zipEntry{
			{"AndroidManifest.xml", []byte{0}},
			{"lib/arm64-v8a/libbig.so", big},
			{"lib/arm64-v8a/libok.so", okELF},
		})
		res, err := extractStaticSkeleton("t", p, "", small)
		if err != nil {
			t.Fatal(err)
		}
		if !hasIndicatorPrefix(res.Indicators, "limit:entry_too_large:lib/arm64-v8a/libbig.so") {
			t.Fatalf("indicators = %v", res.Indicators)
		}
		if slices.Contains(res.Modules, "libbig.so") || !slices.Contains(res.Modules, "libok.so") {
			t.Fatalf("modules = %v", res.Modules)
		}
	})

	t.Run("lying_header", func(t *testing.T) {
		// Header claims 100 bytes, stream inflates to 1 MiB. archive/zip
		// itself fails with ErrFormat once output exceeds the declared size
		// (zip_read_error); our LimitReader (zip_bomb_guard) is the second
		// layer. Either way the entry is dropped and memory stays bounded.
		var comp bytes.Buffer
		fw, _ := flate.NewWriter(&comp, flate.BestCompression)
		fw.Write(okELF)
		fw.Write(make([]byte, 1<<20))
		fw.Close()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create("AndroidManifest.xml")
		w.Write([]byte{0})
		rw, err := zw.CreateRaw(&zip.FileHeader{
			Name: "lib/arm64-v8a/libbomb.so", Method: zip.Deflate,
			CompressedSize64: uint64(comp.Len()), UncompressedSize64: 100, CRC32: 0xdeadbeef,
		})
		if err != nil {
			t.Fatal(err)
		}
		rw.Write(comp.Bytes())
		zw.Close()
		p := writeFile(t, dir, "bomb.apk", buf.Bytes())
		res, err := extractStaticSkeleton("t", p, "", small)
		if err != nil {
			t.Fatal(err)
		}
		if !hasIndicatorPrefix(res.Indicators, "limit:zip_bomb_guard:lib/arm64-v8a/libbomb.so") &&
			!hasIndicatorPrefix(res.Indicators, "zip_read_error:lib/arm64-v8a/libbomb.so") {
			t.Fatalf("lying header not caught: %v", res.Indicators)
		}
		if slices.Contains(res.Modules, "libbomb.so") {
			t.Fatal("bomb entry must not be parsed")
		}
	})

	t.Run("total_budget", func(t *testing.T) {
		pad := func(n int) []byte { return append(append([]byte(nil), okELF...), make([]byte, n)...) }
		p := filepath.Join(dir, "budget.apk")
		writeZip(t, p, []zipEntry{
			{"AndroidManifest.xml", []byte{0}},
			{"lib/arm64-v8a/liba.so", pad(40 << 10)},
			{"lib/arm64-v8a/libb.so", pad(40 << 10)},
			{"lib/arm64-v8a/libc.so", pad(40 << 10)},
		})
		res, err := extractStaticSkeleton("t", p, "", small)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(res.Modules, "liba.so") || !slices.Contains(res.Modules, "libb.so") || slices.Contains(res.Modules, "libc.so") {
			t.Fatalf("budget should admit exactly 2 libs: %v", res.Modules)
		}
		if !hasIndicatorPrefix(res.Indicators, "limit:total_budget_exhausted:lib/arm64-v8a/libc.so") {
			t.Fatalf("indicators = %v", res.Indicators)
		}
	})

	t.Run("dex_cannot_starve_native", func(t *testing.T) {
		bigDex := append(buildTestDEX(nil, nil), make([]byte, 60<<10)...)
		p := filepath.Join(dir, "starve.apk")
		writeZip(t, p, []zipEntry{
			{"classes.dex", bigDex},
			{"classes2.dex", bigDex},
			{"lib/arm64-v8a/libok.so", okELF},
		})
		res, err := extractStaticSkeleton("t", p, "", small)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(res.Modules, "libok.so") {
			t.Fatalf("native lib starved by DEX: modules=%v indicators=%v", res.Modules, res.Indicators)
		}
	})
}

// ---------------------------------------------------------------------------
// ExtractStaticSkeleton: PE and Mach-O
// ---------------------------------------------------------------------------

func TestExtractStaticSkeletonPE(t *testing.T) {
	data := buildTestPE(t, testPE{
		dll: true,
		imports: map[string][]string{
			"KERNEL32.dll": {"VirtualAllocEx", "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
				"OpenProcess", "LoadLibraryA", "CreateFileW", "DeviceIoControl", "CreateNamedPipeA", "GetLastError"},
			"WININET.dll":  {"InternetOpenA", "HttpSendRequestA"},
			"ADVAPI32.dll": {"CryptEncrypt", "RegOpenKeyExW"},
			"USER32.dll":   {"SetWindowsHookExW", "GetAsyncKeyState", "BitBlt"},
		},
		exports: []string{"DllRegisterServer", "InstallHook", "Zeta"},
		strings: []string{"https://c2.example.net/beacon", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		wide:    []string{`\\.\PhysicalDrive0`},
	})
	p := writeFile(t, t.TempDir(), "sample.bin", data)
	res, err := ExtractStaticSkeleton("t-pe", p, "inject.dll")
	if err != nil {
		t.Fatal(err)
	}
	g := res.Graph
	if res.TargetKind != "pe" {
		t.Fatalf("kind = %q", res.TargetKind)
	}
	assertSkeletonNodeFields(t, g)
	mod, ok := g.Node("module:inject.dll")
	if !ok || mod.Lang != LangPENative || mod.Meta["file_type"] != "dll" || mod.Meta["arch"] != "amd64" {
		t.Fatalf("module = %+v", mod)
	}
	if libs := metaStrings(mod.Meta, "imported_libraries"); !slices.Contains(libs, "wininet.dll") {
		t.Fatalf("libs = %v", libs)
	}
	for _, bk := range AllBehaviorKinds() {
		if _, ok := g.Node("sink:" + string(bk)); !ok {
			t.Errorf("missing sink %s", bk)
		}
	}
	// Exports become bridges, interesting names first.
	for _, e := range []string{"DllRegisterServer", "InstallHook", "Zeta"} {
		assertEdge(t, g, "entry:inject.dll", "bridge:inject.dll!"+e, EdgeStatic)
		assertEdge(t, g, "bridge:inject.dll!"+e, "module:inject.dll", EdgeStatic)
	}
	for _, want := range []string{"url:https://c2.example.net/beacon", `device_path:\\.\PhysicalDrive0`} {
		if !slices.Contains(res.Indicators, want) {
			t.Errorf("indicators %v missing %q", res.Indicators, want)
		}
	}
	ib := mod.Meta["imports_by_behavior"].(map[string]any)
	if mem, _ := ib["memory"].([]string); !slices.Contains(mem, "VirtualAllocEx") || !slices.Contains(mem, "WriteProcessMemory") {
		t.Fatalf("memory imports = %v", ib["memory"])
	}
	if len(res.Flows) == 0 || res.Flows[0].Category != string(BehaviorHook) {
		t.Fatalf("flows = %+v", res.Flows)
	}
}

func TestExtractStaticSkeletonMachO(t *testing.T) {
	data := buildTestMachO(t, testMachO{
		imports: []string{"_task_for_pid", "_mach_vm_write", "_vm_read", "_CCCrypt", "_SecItemCopyMatching",
			"_OBJC_CLASS_$_NSURLSession", "_objc_msgSend", "_MSHookFunction", "_IOConnectCallMethod", "_xpc_connection_create", "_strlen"},
		exports:     []string{"_tweak_init"},
		dylibs:      []string{"/System/Library/Frameworks/Security.framework/Security", "/usr/lib/libobjc.A.dylib"},
		cstrings:    []string{"https://api.ios-demo.com/v1/receipt", "/Applications/Cydia.app", "hello"},
		objcClasses: []string{"DemoViewController", "DemoVIPManager"},
	})
	p := writeFile(t, t.TempDir(), "Demo", data)
	res, err := ExtractStaticSkeleton("t-macho", p, "")
	if err != nil {
		t.Fatal(err)
	}
	g := res.Graph
	if res.TargetKind != "macho" {
		t.Fatalf("kind = %q", res.TargetKind)
	}
	assertSkeletonNodeFields(t, g)
	app, ok := g.Node("app:Demo")
	if !ok || app.Lang != LangObjC || InferLayer(app) != LayerApp {
		t.Fatalf("app node = %+v", app)
	}
	assertEdge(t, g, "entry:Demo", "app:Demo", EdgeStatic)
	assertEdge(t, g, "app:Demo", "bridge:Demo!objc_msgSend", EdgeReflect)
	assertEdge(t, g, "bridge:Demo!objc_msgSend", "module:Demo", EdgeStatic)
	for _, bk := range []BehaviorKind{BehaviorMemory, BehaviorProcess, BehaviorCrypto, BehaviorStorage, BehaviorNetwork,
		BehaviorHook, BehaviorKernelDriver, BehaviorIPC, BehaviorDevice} {
		if _, ok := g.Node("sink:" + string(bk)); !ok {
			t.Errorf("missing sink %s", bk)
		}
	}
	mod, _ := g.Node("module:Demo")
	if libs := metaStrings(mod.Meta, "imported_libraries"); len(libs) != 2 {
		t.Fatalf("dylibs = %v", libs)
	}
	if !slices.Contains(res.Indicators, "url:https://api.ios-demo.com/v1/receipt") {
		t.Fatalf("indicators = %v", res.Indicators)
	}
	paths := g.FindPaths("entry:Demo", "sink:network", 0, 0)
	if len(paths) == 0 || paths[0].Length != 4 {
		t.Fatalf("entry->app->bridge->module->sink expected, got %+v", paths)
	}
}

func TestExtractStaticSkeletonGenericZipAndIPA(t *testing.T) {
	dir := t.TempDir()
	macho := buildTestMachO(t, testMachO{imports: []string{"_connect", "_objc_msgSend"}, objcClasses: []string{"AppDelegate"}})
	p := filepath.Join(dir, "demo.ipa")
	writeZip(t, p, []zipEntry{
		{"Payload/Demo.app/Info.plist", []byte("<plist/>")},
		{"Payload/Demo.app/Demo", macho},
		{"Payload/Demo.app/Frameworks/Kit.framework/Kit", macho},
		{"Payload/Demo.app/logo.png", []byte("png")},
	})
	res, err := ExtractStaticSkeleton("t-ipa", p, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.TargetKind != "ipa" || len(res.Modules) != 2 {
		t.Fatalf("kind=%q modules=%v", res.TargetKind, res.Modules)
	}
	assertSkeletonNodeFields(t, res.Graph)

	pe := buildTestPE(t, testPE{imports: map[string][]string{"WS2_32.dll": {"connect"}}})
	p2 := filepath.Join(dir, "tools.zip")
	writeZip(t, p2, []zipEntry{{"bin/tool.exe", pe}, {"bin/notes.txt", []byte("x")}, {"bin/fake.dll", []byte("MZ but too short")}})
	res2, err := ExtractStaticSkeleton("t-zip", p2, "")
	if err != nil {
		t.Fatal(err)
	}
	if res2.TargetKind != "zip" || !slices.Equal(res2.Modules, []string{"bin/tool.exe"}) {
		t.Fatalf("kind=%q modules=%v", res2.TargetKind, res2.Modules)
	}
	assertEdge(t, res2.Graph, "module:bin/tool.exe", "sink:network", EdgeNetwork)

	// Empty archive -> structural flow only.
	p3 := filepath.Join(dir, "empty.zip")
	writeZip(t, p3, []zipEntry{{"readme.txt", []byte("nothing")}})
	res3, err := ExtractStaticSkeleton("t-empty", p3, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res3.Flows) != 1 || res3.Flows[0].ID != "flow-structure" {
		t.Fatalf("flows = %+v", res3.Flows)
	}
}

func TestExtractStaticSkeletonErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := ExtractStaticSkeleton("t", filepath.Join(dir, "missing.apk"), ""); err == nil || !strings.Contains(err.Error(), "missing.apk") {
		t.Fatalf("missing file err = %v", err)
	}
	if _, err := ExtractStaticSkeleton("t", dir, ""); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("directory err = %v", err)
	}
	txt := writeFile(t, dir, "a.txt", []byte("just text"))
	if _, err := ExtractStaticSkeleton("t", txt, ""); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("text err = %v", err)
	}
	empty := writeFile(t, dir, "empty", nil)
	if _, err := ExtractStaticSkeleton("t", empty, ""); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("empty err = %v", err)
	}
	// Truncated/corrupt binaries return errors, never panic.
	elfData := demoELF(t)
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"trunc.so", elfData[:80]},
		{"badpe.exe", []byte("MZ" + strings.Repeat("\xff", 200))},
		{"badmacho", []byte{0xcf, 0xfa, 0xed, 0xfe, 1, 2, 3}},
		{"badzip.apk", []byte("PK\x03\x04garbage")},
	} {
		p := writeFile(t, dir, c.name, c.data)
		if _, err := ExtractStaticSkeleton("t", p, ""); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
	// Random corruption of a valid ELF must not panic (errors are fine).
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 300; i++ {
		buf := append([]byte(nil), elfData...)
		for j := 0; j < 1+rng.Intn(16); j++ {
			buf[4+rng.Intn(len(buf)-4)] = byte(rng.Intn(256))
		}
		p := writeFile(t, dir, "fuzz.so", buf)
		_, _ = ExtractStaticSkeleton("t", p, "")
	}
}

// TestExtractRealTargetFromEnv validates against a real sample without
// committing it: REVLAB_REAL_TARGET=/path/app.apk go test -run RealTarget -v
func TestExtractRealTargetFromEnv(t *testing.T) {
	p := os.Getenv("REVLAB_REAL_TARGET")
	if p == "" {
		t.Skip("set REVLAB_REAL_TARGET=/path/to/app.apk to run against a real sample")
	}
	start := time.Now()
	res, err := ExtractStaticSkeleton("real", p, "")
	if err != nil {
		t.Fatal(err)
	}
	g := res.Graph
	layers := map[NodeLayer]int{}
	for _, n := range g.Nodes() {
		layers[InferLayer(n)]++
	}
	t.Logf("kind=%s nodes=%d edges=%d modules=%d layers=%v elapsed=%s", res.TargetKind, g.NodeCount(), g.EdgeCount(),
		len(res.Modules), layers, time.Since(start))
	t.Logf("modules=%v", res.Modules)
	for _, f := range res.Flows {
		t.Logf("flow %s: %s\n  steps=%q", f.ID, f.Title, f.Steps)
	}
	t.Logf("indicators(%d)=%v", len(res.Indicators), res.Indicators)
	t.Logf("paths-to-sinks=%d", len(g.FindPathsToSinks("", 0, 0)))
	if out := os.Getenv("REVLAB_REAL_REPORT"); out != "" {
		if err := os.WriteFile(out, []byte(g.ToMarkdownReport(filepath.Base(p), res.Flows, "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assertSkeletonNodeFields(t, g)
}
