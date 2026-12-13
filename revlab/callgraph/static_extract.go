package callgraph

// Pure-Go static skeleton extractor.
//
// Given an APK/ZIP/IPA, ELF (.so), PE (.exe/.dll), Mach-O (.dylib/exe) or raw
// DEX file, it builds a coarse 5-layer call graph without any external tool:
//
//	entry -> app (DEX / ObjC / .NET) -> bridge (JNI / exports / ObjC runtime)
//	      -> native module -> behavior sink (10 categories)
//
// The skeleton is deliberately module-granular: imports are attributed to the
// module that imports them, not to individual functions (that needs a
// disassembler). Later passes (IDA/Ghidra/JADX, Frida hits) refine it through
// Graph.Merge / ApplyDynamicHits; node IDs are therefore stable and
// documented:
//
//	entry:<file>              target entry
//	dex:<classesN.dex>        DEX module
//	java:<pkg.Class>.<method> Java method (native declaration)
//	app:<module>              managed / ObjC application layer
//	jni:<module>!<symbol>     JNI bridge (Java_* / JNI_OnLoad)
//	bridge:<module>!<symbol>  other bridges (DLL/dylib exports, objc_msgSend)
//	module:<module>           native module (.so/.dll/.dylib/exe)
//	sink:<behavior>           behavior sink, one per category per target
//
// All input is treated as hostile: ZIP entries are size-capped (zip bomb),
// parsers run under recover, string scans are bounded.

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// ExtractResult is the output of ExtractStaticSkeleton.
type ExtractResult struct {
	Graph      *Graph        `json:"-"`
	Flows      []FeatureFlow `json:"flows"`
	TargetKind string        `json:"target_kind"`
	Modules    []string      `json:"modules"`
	Indicators []string      `json:"indicators,omitempty"`
}

var (
	// ErrUnsupportedFormat is returned when magic bytes match no known format.
	ErrUnsupportedFormat = errors.New("unsupported target format")
	// ErrArchiveLimit marks an archive entry skipped by the zip-bomb guard.
	ErrArchiveLimit = errors.New("archive extraction limit exceeded")
)

// extractLimits bounds work on untrusted input. Tests shrink them.
type extractLimits struct {
	maxEntryBytes  int64 // one decompressed ZIP entry
	maxTotalBytes  int64 // all decompressed ZIP entries combined
	maxDexFiles    int
	maxNativeLibs  int
	maxStringScan  int64 // bytes of data sections scanned for strings per binary
	maxZipEntries  int   // central-directory entries inspected
	maxJavaBridges int   // Java_* bridge nodes per module
	maxExportNodes int   // bridge nodes for plain DLL/dylib exports
}

var defaultExtractLimits = extractLimits{
	maxEntryBytes:  64 << 20,
	maxTotalBytes:  128 << 20,
	maxDexFiles:    32,
	maxNativeLibs:  48,
	maxStringScan:  16 << 20,
	maxZipEntries:  200_000,
	maxJavaBridges: 256,
	maxExportNodes: 24,
}

// ExtractStaticSkeleton detects the format of filePath by magic bytes and
// builds a static 5-layer skeleton graph plus initial feature flows.
// targetID scopes the graph; label is the display name (defaults to the file
// base name).
func ExtractStaticSkeleton(targetID, filePath, label string) (*ExtractResult, error) {
	return extractStaticSkeleton(targetID, filePath, label, defaultExtractLimits)
}

func extractStaticSkeleton(targetID, filePath, label string, lim extractLimits) (res *ExtractResult, err error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open target %q: %w", filePath, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat target %q: %w", filePath, err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("target %q is a directory, expected a file", filePath)
	}
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	format := detectFormat(head)
	if format == "" {
		return nil, fmt.Errorf("%w: %q starts with % x (expected ZIP/APK, ELF, PE, Mach-O or DEX magic)",
			ErrUnsupportedFormat, filePath, head)
	}
	base := filepath.Base(filePath)
	if strings.TrimSpace(label) == "" {
		label = base
	}

	defer func() {
		if r := recover(); r != nil {
			res, err = nil, fmt.Errorf("parse %s target %q: malformed input: %v", format, filePath, r)
		}
	}()

	b := newSkeletonBuilder(targetID, label, lim)
	switch format {
	case "zip":
		err = b.extractArchive(f, st.Size())
	case "elf", "pe", "macho", "macho_fat":
		err = b.extractStandaloneBinary(f, format)
	case "dex":
		err = b.extractStandaloneDex(f, st.Size())
	}
	if err != nil {
		return nil, fmt.Errorf("extract %s skeleton from %q: %w", format, filePath, err)
	}
	return b.finish(), nil
}

// detectFormat maps magic bytes to an internal format name ("" = unknown).
func detectFormat(h []byte) string {
	switch {
	case len(h) >= 4 && (bytes.Equal(h[:4], []byte("PK\x03\x04")) || bytes.Equal(h[:4], []byte("PK\x05\x06"))):
		return "zip"
	case len(h) >= 4 && bytes.Equal(h[:4], []byte("\x7fELF")):
		return "elf"
	case len(h) >= 2 && h[0] == 'M' && h[1] == 'Z':
		return "pe"
	case len(h) >= 4 && bytes.Equal(h[:4], []byte("dex\n")):
		return "dex"
	case len(h) >= 4:
		le := binary.LittleEndian.Uint32(h)
		be := binary.BigEndian.Uint32(h)
		if le == macho.Magic32 || le == macho.Magic64 || be == macho.Magic32 || be == macho.Magic64 {
			return "macho"
		}
		// 0xcafebabe is shared with Java .class files; a fat header has a
		// small arch count where a class file has its version (>= 45).
		if (be == macho.MagicFat || be == 0xcafebabf) && len(h) >= 8 {
			if nfat := binary.BigEndian.Uint32(h[4:]); nfat > 0 && nfat < 20 {
				return "macho_fat"
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

type skeletonBuilder struct {
	g          *Graph
	label      string
	lim        extractLimits
	budget     int64
	kind       string
	entryID    string
	modules    []string
	indicators map[string]struct{}
	// sinkAPIs[behavior][module] = APIs/strings observed, for flow summaries.
	sinkAPIs map[BehaviorKind]map[string][]string
}

func newSkeletonBuilder(targetID, label string, lim extractLimits) *skeletonBuilder {
	return &skeletonBuilder{
		g:          New(targetID),
		label:      label,
		lim:        lim,
		budget:     lim.maxTotalBytes,
		indicators: make(map[string]struct{}),
		sinkAPIs:   make(map[BehaviorKind]map[string][]string),
	}
}

func (b *skeletonBuilder) indicator(s string) {
	if s == "" || len(b.indicators) >= 512 {
		return
	}
	b.indicators[truncateRunes(s, 240)] = struct{}{}
}

func (b *skeletonBuilder) addNode(n Node) { b.g.Merge([]Node{n}, nil) }

func (b *skeletonBuilder) addEdge(src, dst string, kind EdgeKind) {
	if src == "" || dst == "" || src == dst {
		return
	}
	b.g.Merge(nil, []Edge{{SrcID: src, DstID: dst, Kind: kind}})
}

func (b *skeletonBuilder) hasNode(id string) bool {
	_, ok := b.g.Node(id)
	return ok
}

// skeletonNode builds a node carrying the semantic fields the UI and report
// expect on every generated node.
func skeletonNode(id, name string, lang MethodLang, pkg string, layer NodeLayer, semantic, summary string, evidence []string, extra map[string]any) Node {
	meta := map[string]any{
		"layer":         string(layer),
		"semantic_name": semantic,
		"summary":       summary,
		"process_zone":  zoneForLayer(layer),
		"source":        "static_extract",
	}
	if len(evidence) > 0 {
		meta["static_evidence"] = evidence
	}
	switch layer {
	case LayerEntry:
		meta["is_entry"] = true
	case LayerBridge:
		meta["is_jni_bridge"] = strings.HasPrefix(id, "jni:")
	}
	for k, v := range extra {
		meta[k] = v
	}
	n := Node{ID: id, Name: name, Lang: lang, Pkg: pkg, Meta: meta}
	if _, hasOrigin := meta["origin"]; !hasOrigin {
		meta["origin"] = ClassifyNodeOrigin(&n)
	}
	return n
}

func zoneForLayer(l NodeLayer) string {
	switch l {
	case LayerEntry, LayerApp:
		return "app_runtime"
	case LayerBridge:
		return "runtime_boundary"
	case LayerNative:
		return "native_userland"
	}
	return "native_userland"
}

func (b *skeletonBuilder) setEntry(kind, semantic, summary string, lang MethodLang, extra map[string]any) {
	b.kind = kind
	b.entryID = "entry:" + b.label
	b.addNode(skeletonNode(b.entryID, b.label, lang, "", LayerEntry, semantic, summary, nil, extra))
}

// ---------------------------------------------------------------------------
// Behavior catalog
// ---------------------------------------------------------------------------

type behaviorMeta struct {
	zone     string
	edge     EdgeKind
	summary  string
	priority int
}

var behaviorCatalog = map[BehaviorKind]behaviorMeta{
	BehaviorHook:         {"target_process", EdgeHook, "函数 Hook/注入框架或反 Hook 检测（Dobby/Substrate/ShadowHook/SetWindowsHookEx/Frida 特征等）", 0},
	BehaviorMemory:       {"target_process", EdgeMemRW, "进程内存映射、读写与保护属性修改（mmap/mprotect/process_vm_*/ReadProcessMemory/vm_read 等）", 1},
	BehaviorProcess:      {"target_process", EdgeSyscall, "进程控制、调试对抗与动态加载（ptrace/fork/execve/dlopen/CreateRemoteThread/task_for_pid 等）", 2},
	BehaviorKernelDriver: {"kernel", EdgeSyscall, "直接系统调用、ioctl 与驱动交互（syscall/ioctl/prctl/DeviceIoControl/IOConnectCallMethod 等）", 3},
	BehaviorNetwork:      {"remote_endpoint", EdgeNetwork, "网络连接、TLS 与 HTTP 通信（socket/connect/SSL_write/WinHttp/NSURLSession 等）", 4},
	BehaviorCrypto:       {"native_userland", EdgeDataFlow, "加解密、哈希与签名（EVP/AES/SHA/MD5/HMAC/BCrypt/CCCrypt 等）", 5},
	BehaviorIPC:          {"cross_process", EdgeIPC, "进程间通信（Binder/共享内存/socketpair/命名管道/XPC/mach_msg 等）", 6},
	BehaviorStorage:      {"filesystem", EdgeDataFlow, "文件、数据库、注册表与钥匙串存储（open/fopen/sqlite3/RegOpenKeyEx/SecItem 等）", 7},
	BehaviorDevice:       {"device_hal", EdgeSyscall, "设备指纹与环境探测（系统属性/网卡/root 与越狱检测等）", 8},
	BehaviorUIRender:     {"gpu_display", EdgeStatic, "UI 与图形渲染/截屏（EGL/ANativeWindow/Direct3D/Metal 等）", 9},
}

var apiBehaviorExact = buildAPIMap(map[BehaviorKind][]string{
	BehaviorMemory: {
		"mmap", "mmap64", "munmap", "mprotect", "mremap", "madvise", "process_vm_readv", "process_vm_writev",
		"pread64", "pwrite64", "memfd_create",
		"VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "VirtualQueryEx", "VirtualFreeEx",
		"ReadProcessMemory", "WriteProcessMemory", "NtReadVirtualMemory", "NtWriteVirtualMemory",
		"NtAllocateVirtualMemory", "NtProtectVirtualMemory", "ZwReadVirtualMemory", "ZwWriteVirtualMemory",
		"vm_read", "vm_read_overwrite", "vm_write", "vm_protect", "vm_allocate", "vm_region", "vm_region_64",
		"mach_vm_read", "mach_vm_read_overwrite", "mach_vm_write", "mach_vm_protect", "mach_vm_allocate", "mach_vm_region",
	},
	BehaviorProcess: {
		"ptrace", "fork", "vfork", "clone", "execve", "execv", "execvp", "execl", "execlp", "system", "popen",
		"kill", "tgkill", "waitpid", "dlopen", "android_dlopen_ext", "dlsym", "dladdr", "posix_spawn", "posix_spawnp",
		"task_for_pid", "pid_for_task", "task_threads", "thread_get_state", "thread_set_state", "sysctl", "csops",
		"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
		"CreateProcess", "CreateProcessAsUser", "OpenProcess", "OpenThread", "TerminateProcess", "LoadLibrary",
		"LoadLibraryEx", "LdrLoadDll", "GetProcAddress", "ShellExecute", "ShellExecuteEx", "WinExec",
		"SuspendThread", "ResumeThread", "SetThreadContext", "GetThreadContext", "IsDebuggerPresent",
		"CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread",
		"CreateToolhelp32Snapshot", "Process32First", "Process32Next", "Module32First", "Module32Next",
		"DebugActiveProcess", "OutputDebugString",
	},
	BehaviorNetwork: {
		"socket", "connect", "bind", "listen", "accept", "accept4", "send", "sendto", "sendmsg", "recv", "recvfrom",
		"recvmsg", "getaddrinfo", "gethostbyname", "gethostbyname2", "inet_addr", "inet_pton", "inet_aton",
		"closesocket", "WSAStartup", "WSASocket", "WSAConnect", "WSASend", "WSARecv", "WSAIoctl",
		"URLDownloadToFile", "HttpOpenRequest", "HttpSendRequest", "HttpQueryInfo",
		"NSURLSession", "NSURLConnection", "NSURLRequest", "NSMutableURLRequest", "CFNetworkCopySystemProxySettings",
		"nw_connection_create", "SCNetworkReachabilityCreateWithName",
	},
	BehaviorCrypto: {
		"HMAC", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "MD5", "MD4", "RC4", "RAND_bytes",
		"CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "CryptHashData", "CryptCreateHash",
		"CryptProtectData", "CryptUnprotectData", "CryptGenKey", "CryptImportKey",
		"CCCrypt", "CCCryptorCreate", "CCCryptorUpdate", "CCHmac", "CCKeyDerivationPBKDF",
		"SecRandomCopyBytes",
	},
	BehaviorStorage: {
		"open", "open64", "openat", "openat64", "fopen", "fopen64", "freopen", "creat", "unlink", "unlinkat",
		"rename", "renameat", "opendir", "remove", "truncate", "ftruncate",
		"CreateFile", "CreateFile2", "WriteFile", "DeleteFile", "CopyFile", "MoveFile", "MoveFileEx",
		"FindFirstFile", "FindNextFile", "GetTempPath", "NSFileManager", "NSUserDefaults", "NSKeyedArchiver",
	},
	BehaviorIPC: {
		"shmget", "shmat", "shmdt", "shm_open", "socketpair", "pipe", "pipe2", "mkfifo", "msgget", "msgsnd",
		"CreateNamedPipe", "ConnectNamedPipe", "CallNamedPipe", "CreateFileMapping", "OpenFileMapping",
		"MapViewOfFile", "CreateMailslot", "mach_msg", "mach_port_allocate", "NSXPCConnection",
		"NSDistributedNotificationCenter", "CFNotificationCenterGetDarwinNotifyCenter",
	},
	BehaviorDevice: {
		"getifaddrs", "uname", "android_get_device_api_level", "GetAdaptersInfo", "GetAdaptersAddresses",
		"GetVolumeInformation", "GetComputerName", "GetUserName", "GetAsyncKeyState", "GetKeyboardState",
		"GetRawInputData", "sysctlbyname", "UIDevice", "ASIdentifierManager", "CTTelephonyNetworkInfo",
		"MGCopyAnswer",
	},
	BehaviorKernelDriver: {
		"ioctl", "syscall", "prctl", "seccomp", "bpf", "init_module", "finit_module", "delete_module",
		"DeviceIoControl", "NtDeviceIoControlFile", "NtLoadDriver", "ZwLoadDriver", "CreateService",
		"StartService", "OpenSCManager", "NtSystemDebugControl",
	},
	BehaviorUIRender: {
		"BitBlt", "GetDC", "GetWindowDC", "PrintWindow", "CreateWindow", "CreateWindowEx",
		"UIGraphicsGetImageFromCurrentImageContext", "CGWindowListCreateImage", "CGDisplayCreateImage",
		"CAMetalLayer", "MTLCreateSystemDefaultDevice", "UIWindow",
	},
	BehaviorHook: {
		"SetWindowsHookEx", "UnhookWindowsHookEx", "MH_CreateHook", "MH_EnableHook", "MH_Initialize",
		"rebind_symbols", "method_exchangeImplementations", "class_replaceMethod", "method_setImplementation",
		"registerInlineHook", "inlineHookAll", "hook_function",
	},
})

func buildAPIMap(m map[BehaviorKind][]string) map[string]BehaviorKind {
	out := make(map[string]BehaviorKind)
	for bk, names := range m {
		for _, n := range names {
			out[n] = bk
		}
	}
	return out
}

// apiBehaviorPrefixes is ordered: specific prefixes precede generic ones
// ("mbedtls_ssl_" before "mbedtls_").
var apiBehaviorPrefixes = []struct {
	prefix string
	kind   BehaviorKind
}{
	{"mbedtls_ssl_", BehaviorNetwork}, {"mbedtls_net_", BehaviorNetwork}, {"mbedtls_", BehaviorCrypto},
	{"SSL_", BehaviorNetwork}, {"curl_", BehaviorNetwork}, {"WinHttp", BehaviorNetwork},
	{"Internet", BehaviorNetwork}, {"WSA", BehaviorNetwork}, {"nw_connection", BehaviorNetwork},
	{"CFSocket", BehaviorNetwork}, {"CFHTTP", BehaviorNetwork}, {"CFStreamCreatePairWithSocket", BehaviorNetwork},
	{"EVP_", BehaviorCrypto}, {"AES_", BehaviorCrypto}, {"RSA_", BehaviorCrypto}, {"HMAC_", BehaviorCrypto},
	{"SHA1_", BehaviorCrypto}, {"SHA256_", BehaviorCrypto}, {"SHA512_", BehaviorCrypto}, {"MD5_", BehaviorCrypto},
	{"CC_", BehaviorCrypto}, {"CCCrypt", BehaviorCrypto}, {"BCrypt", BehaviorCrypto}, {"NCrypt", BehaviorCrypto},
	{"Crypt", BehaviorCrypto}, {"SecKeychain", BehaviorStorage}, {"SecKey", BehaviorCrypto},
	{"sqlite3_", BehaviorStorage}, {"AAsset", BehaviorStorage}, {"SecItem", BehaviorStorage},
	{"RegOpenKey", BehaviorStorage}, {"RegCreateKey", BehaviorStorage},
	{"RegSetValue", BehaviorStorage}, {"RegQueryValue", BehaviorStorage}, {"RegDeleteKey", BehaviorStorage},
	{"RegDeleteValue", BehaviorStorage}, {"RegEnumKey", BehaviorStorage}, {"RegEnumValue", BehaviorStorage},
	{"egl", BehaviorUIRender}, {"ANativeWindow", BehaviorUIRender}, {"glDraw", BehaviorUIRender},
	{"glReadPixels", BehaviorUIRender}, {"vkQueuePresent", BehaviorUIRender}, {"vkCreateSwapchain", BehaviorUIRender},
	{"D3D", BehaviorUIRender}, {"Direct3DCreate", BehaviorUIRender}, {"CreateDXGIFactory", BehaviorUIRender},
	{"__system_property_", BehaviorDevice}, {"ASensor", BehaviorDevice}, {"ACamera", BehaviorDevice},
	{"IORegistry", BehaviorDevice}, {"SetupDi", BehaviorDevice},
	{"AIBinder", BehaviorIPC}, {"ABinder", BehaviorIPC}, {"AParcel", BehaviorIPC}, {"xpc_", BehaviorIPC},
	{"CFMessagePort", BehaviorIPC}, {"bootstrap_look_up", BehaviorIPC}, {"ASharedMemory", BehaviorIPC},
	{"ashmem_", BehaviorIPC},
	{"IOService", BehaviorKernelDriver}, {"IOConnect", BehaviorKernelDriver},
	{"Dobby", BehaviorHook}, {"MSHook", BehaviorHook}, {"MSGetImageByName", BehaviorHook},
	{"MSFindSymbol", BehaviorHook}, {"shadowhook_", BehaviorHook}, {"xhook_", BehaviorHook},
	{"bytehook_", BehaviorHook}, {"A64Hook", BehaviorHook}, {"Detour", BehaviorHook},
	{"gum_interceptor", BehaviorHook}, {"frida_", BehaviorHook}, {"SetWindowsHook", BehaviorHook},
	{"mach_vm_", BehaviorMemory}, {"process_vm_", BehaviorMemory},
}

// classifyAPI maps an imported/exported symbol to a behavior. machO strips
// the Mach-O leading underscore and ObjC class-ref prefix first.
func classifyAPI(raw string, machO bool) (BehaviorKind, string, bool) {
	name := raw
	if i := strings.IndexByte(name, '@'); i > 0 {
		name = name[:i]
	}
	if machO {
		name = strings.TrimPrefix(name, "_")
		name = strings.TrimPrefix(name, "OBJC_CLASS_$_")
	}
	if name == "" || strings.HasPrefix(name, "_Z") {
		return "", "", false
	}
	candidates := []string{name}
	if l := len(name); l > 3 && (name[l-1] == 'A' || name[l-1] == 'W') && unicode.IsLower(rune(name[l-2])) {
		candidates = append(candidates, name[:l-1])
	}
	for _, c := range candidates {
		if bk, ok := apiBehaviorExact[c]; ok {
			return bk, name, true
		}
	}
	for _, c := range candidates {
		if trimmed := strings.TrimSuffix(c, "Ex"); trimmed != c {
			if bk, ok := apiBehaviorExact[trimmed]; ok {
				return bk, name, true
			}
		}
	}
	for _, p := range apiBehaviorPrefixes {
		if strings.HasPrefix(name, p.prefix) {
			return p.kind, name, true
		}
	}
	return "", "", false
}

// Java framework type descriptors referenced from DEX type_ids that signal a
// behavior at the app layer.
var javaTypeBehaviors = []struct {
	prefix string
	kind   BehaviorKind
}{
	{"Ljava/net/HttpURLConnection;", BehaviorNetwork}, {"Ljavax/net/ssl/", BehaviorNetwork},
	{"Lokhttp3/OkHttpClient;", BehaviorNetwork}, {"Ljava/net/Socket;", BehaviorNetwork},
	{"Lorg/apache/http/client/", BehaviorNetwork}, {"Landroid/webkit/WebView;", BehaviorNetwork},
	{"Ljavax/crypto/Cipher;", BehaviorCrypto}, {"Ljava/security/MessageDigest;", BehaviorCrypto},
	{"Ljavax/crypto/Mac;", BehaviorCrypto}, {"Ljava/security/Signature;", BehaviorCrypto},
	{"Landroid/database/sqlite/SQLiteDatabase;", BehaviorStorage}, {"Landroid/content/SharedPreferences;", BehaviorStorage},
	{"Ldalvik/system/DexClassLoader;", BehaviorProcess}, {"Ldalvik/system/InMemoryDexClassLoader;", BehaviorProcess},
	{"Ldalvik/system/PathClassLoader;", BehaviorProcess}, {"Ljava/lang/ProcessBuilder;", BehaviorProcess},
	{"Landroid/telephony/TelephonyManager;", BehaviorDevice}, {"Landroid/provider/Settings$Secure;", BehaviorDevice},
	{"Landroid/net/wifi/WifiManager;", BehaviorDevice}, {"Landroid/hardware/", BehaviorDevice},
	{"Landroid/os/Messenger;", BehaviorIPC}, {"Landroid/os/IBinder;", BehaviorIPC},
	{"Landroid/accessibilityservice/AccessibilityService;", BehaviorUIRender},
	{"Landroid/media/projection/MediaProjection;", BehaviorUIRender}, {"Landroid/opengl/GLSurfaceView;", BehaviorUIRender},
	{"Lde/robv/android/xposed/", BehaviorHook}, {"Lcom/swift/sandhook/", BehaviorHook},
	{"Lme/weishu/epic/", BehaviorHook}, {"Lcom/saurik/substrate/", BehaviorHook},
}

var (
	urlRe  = regexp.MustCompile(`(?:https?|wss?)://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{3,}`)
	pathRe = regexp.MustCompile(`/proc/[A-Za-z0-9_%./\-]+|/dev/[A-Za-z0-9_./\-]+|/system/(?:bin|xbin)/[A-Za-z0-9_.\-]+|/sbin/[A-Za-z0-9_.\-]+|/data/local/tmp[A-Za-z0-9_./\-]*|/data/data/[A-Za-z0-9_./\-]*|/sdcard/[A-Za-z0-9_./\-]*`)
	// URLs that are XML namespaces / license boilerplate, not endpoints.
	urlNoise = []string{"schemas.android.com", "www.w3.org", "ns.adobe.com", "xmlpull.org", "www.apache.org/licenses",
		"json-schema.org", "purl.org", "schemas.microsoft.com", "schemas.xmlsoap.org", "www.xml.org", "apple.com/DTDs",
		"xml.apache.org", "ocsp.", "crl.", "www.digicert.com", "www.verisign.com"}
)

type stringHit struct {
	kind      BehaviorKind
	evidence  string
	indicator string
}

// classifyEvidenceString extracts behavior evidence from one printable string.
func classifyEvidenceString(s string) []stringHit {
	var hits []stringHit
	if strings.Contains(s, "://") {
		for _, u := range urlRe.FindAllString(s, 4) {
			noisy := false
			for _, n := range urlNoise {
				if strings.Contains(u, n) {
					noisy = true
					break
				}
			}
			if !noisy {
				u = truncateRunes(u, 200)
				hits = append(hits, stringHit{BehaviorNetwork, u, "url:" + u})
			}
		}
	}
	if strings.Contains(s, "/") {
		for _, p := range pathRe.FindAllString(s, 4) {
			if bk, ok := classifyPath(p); ok {
				hits = append(hits, stringHit{bk, p, "path:" + p})
			}
		}
	}
	lower := strings.ToLower(s)
	for _, kw := range []string{"frida", "gum-js-loop", "gmain", "linjector", "xposed", "substrate", "sandhook", "lsposed", "zygisk", "riru"} {
		if strings.Contains(lower, kw) && len(s) <= 128 {
			hits = append(hits, stringHit{BehaviorHook, s, "anti_hook:" + kw})
			break
		}
	}
	if strings.Contains(lower, "magisk") || strings.Contains(lower, "supersu") || strings.Contains(lower, "cydia") ||
		strings.Contains(lower, "/applications/sileo") {
		hits = append(hits, stringHit{BehaviorDevice, truncateRunes(s, 128), "root_jailbreak_check:" + truncateRunes(s, 64)})
	}
	// Contains, not HasPrefix: the UTF-16 scan may glue a preceding ASCII
	// terminator's last byte onto the run.
	if i := strings.Index(s, `\\.\`); i >= 0 {
		dev := truncateRunes(s[i:], 128)
		hits = append(hits, stringHit{BehaviorKernelDriver, dev, "device_path:" + dev})
	}
	if strings.Contains(s, `CurrentVersion\Run`) {
		hits = append(hits, stringHit{BehaviorStorage, s, "persistence:" + s})
	}
	return hits
}

// classifyPath maps a hard-coded filesystem path to a behavior; ok=false for
// ubiquitous paths (/dev/null, std streams) that carry no signal.
func classifyPath(p string) (BehaviorKind, bool) {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/tty", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/", "/proc/":
		return "", false
	case "/dev/urandom", "/dev/random":
		return BehaviorCrypto, true
	case "/dev/kmem", "/dev/mem":
		return BehaviorMemory, true
	}
	switch {
	case strings.Contains(p, "/maps"), strings.HasSuffix(p, "/mem"), strings.Contains(p, "/pagemap"):
		return BehaviorMemory, true
	case strings.HasPrefix(p, "/proc/net/"):
		return BehaviorNetwork, true
	case strings.HasPrefix(p, "/proc/"):
		return BehaviorProcess, true
	case strings.Contains(p, "binder"), strings.Contains(p, "ashmem"):
		return BehaviorIPC, true
	case strings.HasPrefix(p, "/dev/graphics"), strings.HasPrefix(p, "/dev/fb"), strings.HasPrefix(p, "/dev/dri"):
		return BehaviorUIRender, true
	case strings.HasPrefix(p, "/dev/input"), strings.HasPrefix(p, "/dev/video"), strings.HasPrefix(p, "/dev/snd"):
		return BehaviorDevice, true
	case strings.HasPrefix(p, "/dev/"):
		return BehaviorKernelDriver, true
	case strings.HasSuffix(p, "/su"), strings.Contains(p, "magisk"), strings.Contains(p, "busybox"):
		return BehaviorDevice, true // root detection
	case strings.HasPrefix(p, "/system/"), strings.HasPrefix(p, "/sbin/"):
		return BehaviorProcess, true // shell / app_process execution
	}
	return BehaviorStorage, true
}

// scanPrintable calls fn for every printable ASCII run of at least minLen
// bytes (and, when wide is set, UTF-16LE runs as used by Windows binaries).
func scanPrintable(data []byte, minLen int, wide bool, fn func(string)) {
	const maxRun = 2048
	start := -1
	for i := 0; i <= len(data); i++ {
		printable := i < len(data) && data[i] >= 0x20 && data[i] < 0x7f
		if printable {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= minLen {
			end := i
			if end-start > maxRun {
				end = start + maxRun
			}
			fn(string(data[start:end]))
		}
		start = -1
	}
	if !wide {
		return
	}
	// UTF-16 strings are 2-byte aligned only relative to their own start, so
	// scan both byte phases.
	var run []byte
	for phase := 0; phase < 2; phase++ {
		run = run[:0]
		for i := phase; i+1 < len(data); i += 2 {
			if data[i] >= 0x20 && data[i] < 0x7f && data[i+1] == 0 {
				if len(run) < maxRun {
					run = append(run, data[i])
				}
				continue
			}
			if len(run) >= minLen {
				fn(string(run))
			}
			run = run[:0]
		}
		if len(run) >= minLen {
			fn(string(run))
		}
	}
}

// ---------------------------------------------------------------------------
// Binary parsing (ELF / PE / Mach-O) into a common shape
// ---------------------------------------------------------------------------

type sectionInfo struct {
	Name    string  `json:"name"`
	Size    uint64  `json:"size"`
	Entropy float64 `json:"entropy"`
	RWX     bool    `json:"rwx,omitempty"`
}

type binaryInfo struct {
	format         string // elf / pe / macho
	arch           string
	lang           MethodLang
	fileType       string // shared_object / executable / dll / dylib ...
	entry          string
	imports        []string
	libraries      []string
	exports        []string
	strHits        []stringHit
	machO          bool
	isCLR          bool
	objcClasses    []string
	swift          bool
	notes          []string // indicators (packers, encryption, frameworks, triage findings)
	sections       []sectionInfo
	rwxSections    []string
	maxEntropy     float64
	tlsCallbacks       []string
	delayImports       []string
	initArrayAddrs     []string
	ptDynamicFallback  bool
	dyldChainedFixups  bool
	objcClasslistCount int
}

const (
	highEntropyThreshold = 7.2
	minEntropyBytes      = 512
	maxEntropyReadBytes  = 4 << 20
)

// shannonEntropy computes the Shannon entropy in bits per byte [0.0, 8.0].
func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}

func (bi *binaryInfo) recordSection(name string, size uint64, data []byte, rwx bool) {
	ent := shannonEntropy(data)
	if ent > bi.maxEntropy {
		bi.maxEntropy = ent
	}
	if len(bi.sections) < 64 {
		bi.sections = append(bi.sections, sectionInfo{
			Name:    name,
			Size:    size,
			Entropy: ent,
			RWX:     rwx,
		})
	}
	if rwx && name != "" {
		bi.rwxSections = append(bi.rwxSections, name)
		bi.notes = append(bi.notes, "rwx_section:"+name)
	}
	if len(data) >= minEntropyBytes && ent >= highEntropyThreshold && name != "" {
		bi.notes = append(bi.notes, fmt.Sprintf("high_entropy_section:%s:%.2f", name, ent))
	}
}

func (bi *binaryInfo) scanStrings(data []byte, wide bool) {
	seen := make(map[string]struct{})
	scanPrintable(data, 5, wide, func(s string) {
		if len(bi.strHits) >= 400 {
			return
		}
		for _, h := range classifyEvidenceString(s) {
			if _, dup := seen[h.indicator]; dup {
				continue
			}
			seen[h.indicator] = struct{}{}
			bi.strHits = append(bi.strHits, h)
		}
	})
}

// readCapped reads at most max bytes from r.
func readCapped(r io.Reader, max int64) []byte {
	if max <= 0 {
		return nil
	}
	data, _ := io.ReadAll(io.LimitReader(r, max))
	return data
}

func parseELF(r io.ReaderAt, scanLimit int64) (*binaryInfo, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("parse ELF: %w", err)
	}
	defer f.Close()
	bi := &binaryInfo{format: "elf", arch: f.Machine.String(), lang: LangNative, entry: fmt.Sprintf("0x%x", f.Entry)}
	switch f.Type {
	case elf.ET_DYN:
		bi.fileType = "shared_object"
	case elf.ET_EXEC:
		bi.fileType = "executable"
	default:
		bi.fileType = f.Type.String()
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		for _, s := range syms {
			bi.imports = append(bi.imports, s.Name)
		}
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		bi.libraries = libs
	}
	syms, err := f.DynamicSymbols()
	if err != nil || len(syms) == 0 {
		// Statically linked or stripped dynsym: fall back to .symtab.
		syms, _ = f.Symbols()
	}
	for _, s := range syms {
		if s.Section == elf.SHN_UNDEF || s.Name == "" {
			continue
		}
		bind := elf.ST_BIND(s.Info)
		symType := elf.ST_TYPE(s.Info)
		if (symType == elf.STT_FUNC || symType == elf.STT_NOTYPE || symType == elf.STT_GNU_IFUNC) &&
			(bind == elf.STB_GLOBAL || bind == elf.STB_WEAK) {
			bi.exports = append(bi.exports, s.Name)
		}
	}
	remaining := scanLimit
	entropyBudget := int64(maxEntropyReadBytes)
	upxNoted := false
	ptrWidth := 8
	if f.Class == elf.ELFCLASS32 {
		ptrWidth = 4
	}
	for _, sec := range f.Sections {
		if !upxNoted && strings.HasPrefix(sec.Name, "UPX") {
			bi.notes = append(bi.notes, "packer:upx")
			upxNoted = true
		}
		if sec.Name == ".init_array" || sec.Type == elf.SHT_INIT_ARRAY {
			if sec.Size >= uint64(ptrWidth) {
				rawInit := readCapped(sec.Open(), min(int64(sec.Size), int64(32*ptrWidth)))
				for off := 0; off+ptrWidth <= len(rawInit); off += ptrWidth {
					var addr uint64
					if ptrWidth == 8 {
						addr = f.ByteOrder.Uint64(rawInit[off : off+8])
					} else {
						addr = uint64(f.ByteOrder.Uint32(rawInit[off : off+4]))
					}
					if addr != 0 && addr != ^uint64(0) && addr != 0xffffffff {
						bi.initArrayAddrs = append(bi.initArrayAddrs, fmt.Sprintf("0x%x", addr))
					}
				}
				count := int(sec.Size / uint64(ptrWidth))
				if len(bi.initArrayAddrs) > 0 {
					count = len(bi.initArrayAddrs)
				}
				if count > 0 {
					bi.notes = append(bi.notes, fmt.Sprintf("elf_init_array:%d", count))
				}
			}
		}

		isAlloc := sec.Flags&elf.SHF_ALLOC != 0
		isRWX := isAlloc && sec.Flags&(elf.SHF_WRITE|elf.SHF_EXECINSTR) == (elf.SHF_WRITE|elf.SHF_EXECINSTR)
		isStringSec := sec.Type == elf.SHT_PROGBITS && isAlloc && sec.Flags&elf.SHF_EXECINSTR == 0 &&
			(sec.Name == ".rodata" || strings.HasPrefix(sec.Name, ".rodata.") || sec.Name == ".data" || sec.Name == ".data.rel.ro")

		var data []byte
		if isStringSec && remaining > 0 {
			data = readCapped(sec.Open(), remaining)
			remaining -= int64(len(data))
			bi.scanStrings(data, false)
		} else if isAlloc && sec.Type != elf.SHT_NOBITS && sec.Size > 0 && entropyBudget > 0 {
			readMax := min(entropyBudget, min(int64(sec.Size), 1<<20))
			data = readCapped(sec.Open(), readMax)
			entropyBudget -= int64(len(data))
		}
		if isAlloc && sec.Name != "" && (len(data) > 0 || isRWX) {
			bi.recordSection(sec.Name, sec.Size, data, isRWX)
		}
	}
	if len(f.Sections) == 0 {
		parseELFPTDynamicFallback(f, r, bi, scanLimit)
	}
	return bi, nil
}

func elfVaddrToFileOffset(progs []*elf.Prog, vaddr uint64) (int64, bool) {
	for _, p := range progs {
		if p.Type != elf.PT_LOAD || p.Filesz == 0 {
			continue
		}
		if vaddr >= p.Vaddr && vaddr < p.Vaddr+p.Filesz {
			return int64(p.Off + (vaddr - p.Vaddr)), true
		}
	}
	return 0, false
}

func readELFAt(r io.ReaderAt, off int64, size int64) []byte {
	if off < 0 || size <= 0 {
		return nil
	}
	const maxBuf = 2 << 20
	if size > maxBuf {
		size = maxBuf
	}
	buf := make([]byte, size)
	n, _ := r.ReadAt(buf, off)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

func readCStringAt(buf []byte, off uint64) string {
	if off >= uint64(len(buf)) {
		return ""
	}
	end := bytes.IndexByte(buf[off:], 0)
	if end < 0 {
		if len(buf)-int(off) > 256 {
			return string(buf[off : off+256])
		}
		return string(buf[off:])
	}
	return string(buf[off : off+uint64(end)])
}

// parseELFPTDynamicFallback recovers libraries (DT_NEEDED), dynamic symbols
// (DT_STRTAB / DT_SYMTAB), and constructors (DT_INIT_ARRAY) from program
// headers when an ELF binary has stripped section headers (len(f.Sections) == 0).
func parseELFPTDynamicFallback(f *elf.File, r io.ReaderAt, bi *binaryInfo, scanLimit int64) {
	bi.notes = append(bi.notes, "elf_stripped_sections")
	ptrWidth := 8
	entSize := 16
	defaultSymEnt := 24
	if f.Class == elf.ELFCLASS32 {
		ptrWidth = 4
		entSize = 8
		defaultSymEnt = 16
	}

	remaining := scanLimit
	var dynProg *elf.Prog
	for i, p := range f.Progs {
		if p.Type == elf.PT_DYNAMIC {
			dynProg = p
		}
		if p.Type == elf.PT_LOAD && p.Filesz > 0 {
			isRWX := p.Flags&(elf.PF_R|elf.PF_W|elf.PF_X) == (elf.PF_R | elf.PF_W | elf.PF_X)
			var data []byte
			if remaining > 0 {
				readMax := min(remaining, min(int64(p.Filesz), 1<<20))
				data = readELFAt(r, int64(p.Off), readMax)
				remaining -= int64(len(data))
				if len(data) > 0 && p.Flags&elf.PF_X == 0 {
					bi.scanStrings(data, false)
				}
			}
			if len(data) > 0 || isRWX {
				bi.recordSection(fmt.Sprintf("PT_LOAD[%d]", i), p.Filesz, data, isRWX)
			}
		}
	}
	if dynProg == nil || dynProg.Filesz == 0 {
		return
	}

	dynBytes := readELFAt(r, int64(dynProg.Off), min(int64(dynProg.Filesz), 256<<10))
	if len(dynBytes) < entSize {
		return
	}

	var (
		strtabAddr    uint64
		strtabSize    uint64
		symtabAddr    uint64
		symentSize    uint64
		hashAddr      uint64
		initArrayAddr uint64
		initArraySize uint64
		neededOffsets []uint64
	)
	for off := 0; off+entSize <= len(dynBytes); off += entSize {
		var tag int64
		var val uint64
		if f.Class == elf.ELFCLASS64 {
			tag = int64(f.ByteOrder.Uint64(dynBytes[off : off+8]))
			val = f.ByteOrder.Uint64(dynBytes[off+8 : off+16])
		} else {
			tag = int64(int32(f.ByteOrder.Uint32(dynBytes[off : off+4])))
			val = uint64(f.ByteOrder.Uint32(dynBytes[off+4 : off+8]))
		}
		if elf.DynTag(tag) == elf.DT_NULL {
			break
		}
		switch elf.DynTag(tag) {
		case elf.DT_NEEDED:
			neededOffsets = append(neededOffsets, val)
		case elf.DT_STRTAB:
			strtabAddr = val
		case elf.DT_STRSZ:
			strtabSize = val
		case elf.DT_SYMTAB:
			symtabAddr = val
		case elf.DT_SYMENT:
			symentSize = val
		case elf.DT_HASH:
			hashAddr = val
		case elf.DT_INIT_ARRAY:
			initArrayAddr = val
		case elf.DT_INIT_ARRAYSZ:
			initArraySize = val
		}
	}

	bi.ptDynamicFallback = true
	bi.notes = append(bi.notes, "elf_pt_dynamic_fallback")

	var strtab []byte
	if strtabAddr != 0 {
		if strOff, ok := elfVaddrToFileOffset(f.Progs, strtabAddr); ok {
			sz := int64(strtabSize)
			if sz <= 0 || sz > 2<<20 {
				sz = 256 << 10
			}
			strtab = readELFAt(r, strOff, sz)
		}
	}

	if len(strtab) > 0 {
		seenLib := make(map[string]bool)
		for _, noff := range neededOffsets {
			lib := strings.TrimSpace(readCStringAt(strtab, noff))
			if lib != "" && !seenLib[lib] {
				seenLib[lib] = true
				bi.libraries = append(bi.libraries, lib)
			}
		}
	}

	if initArrayAddr != 0 && initArraySize >= uint64(ptrWidth) {
		if initOff, ok := elfVaddrToFileOffset(f.Progs, initArrayAddr); ok {
			rawInit := readELFAt(r, initOff, min(int64(initArraySize), int64(32*ptrWidth)))
			for off := 0; off+ptrWidth <= len(rawInit); off += ptrWidth {
				var addr uint64
				if ptrWidth == 8 {
					addr = f.ByteOrder.Uint64(rawInit[off : off+8])
				} else {
					addr = uint64(f.ByteOrder.Uint32(rawInit[off : off+4]))
				}
				if addr != 0 && addr != ^uint64(0) && addr != 0xffffffff {
					bi.initArrayAddrs = append(bi.initArrayAddrs, fmt.Sprintf("0x%x", addr))
				}
			}
			count := len(bi.initArrayAddrs)
			if count == 0 {
				count = int(initArraySize / uint64(ptrWidth))
			}
			if count > 0 {
				bi.notes = append(bi.notes, fmt.Sprintf("elf_init_array:%d", count))
			}
		}
	}

	if symtabAddr != 0 && len(strtab) > 0 {
		if symOff, ok := elfVaddrToFileOffset(f.Progs, symtabAddr); ok {
			symEnt := int(symentSize)
			if symEnt < defaultSymEnt {
				symEnt = defaultSymEnt
			}
			maxSyms := 0
			if hashAddr != 0 {
				if hashOff, ok := elfVaddrToFileOffset(f.Progs, hashAddr); ok {
					hdr := readELFAt(r, hashOff, 8)
					if len(hdr) == 8 {
						nchain := int(f.ByteOrder.Uint32(hdr[4:8]))
						if nchain > 0 && nchain <= 4096 {
							maxSyms = nchain
						}
					}
				}
			}
			if maxSyms == 0 && strtabAddr > symtabAddr {
				maxSyms = int((strtabAddr - symtabAddr) / uint64(symEnt))
			}
			if maxSyms <= 0 || maxSyms > 4096 {
				maxSyms = 256
			}
			symBytes := readELFAt(r, symOff, int64(maxSyms*symEnt))
			seenImp := make(map[string]bool)
			seenExp := make(map[string]bool)
			for off := symEnt; off+symEnt <= len(symBytes); off += symEnt {
				var stName uint32
				var stInfo uint8
				var stShndx uint16
				if f.Class == elf.ELFCLASS64 {
					stName = f.ByteOrder.Uint32(symBytes[off : off+4])
					stInfo = symBytes[off+4]
					stShndx = f.ByteOrder.Uint16(symBytes[off+6 : off+8])
				} else {
					stName = f.ByteOrder.Uint32(symBytes[off : off+4])
					stInfo = symBytes[off+12]
					stShndx = f.ByteOrder.Uint16(symBytes[off+14 : off+16])
				}
				if uint64(stName) >= uint64(len(strtab)) {
					continue
				}
				name := strings.TrimSpace(readCStringAt(strtab, uint64(stName)))
				if name == "" {
					continue
				}
				bind := elf.ST_BIND(stInfo)
				symType := elf.ST_TYPE(stInfo)
				if elf.SectionIndex(stShndx) == elf.SHN_UNDEF {
					if !seenImp[name] {
						seenImp[name] = true
						bi.imports = append(bi.imports, name)
					}
				} else if (symType == elf.STT_FUNC || symType == elf.STT_NOTYPE || symType == elf.STT_GNU_IFUNC) &&
					(bind == elf.STB_GLOBAL || bind == elf.STB_WEAK) {
					if !seenExp[name] {
						seenExp[name] = true
						bi.exports = append(bi.exports, name)
					}
				}
			}
		}
	}
}

var peMachines = map[uint16]string{0x14c: "i386", 0x8664: "amd64", 0xaa64: "arm64", 0x1c0: "arm", 0x1c4: "armnt"}

var pePackerSections = map[string]string{
	"UPX0": "upx", "UPX1": "upx", ".vmp0": "vmprotect", ".vmp1": "vmprotect", ".themida": "themida",
	".enigma1": "enigma", ".aspack": "aspack", ".petite": "petite", ".mpress1": "mpress", ".nsp0": "nspack",
}

func parsePE(r io.ReaderAt, scanLimit int64) (*binaryInfo, error) {
	f, err := pe.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("parse PE: %w", err)
	}
	defer f.Close()
	bi := &binaryInfo{format: "pe", lang: LangPENative, arch: peMachines[f.Machine]}
	if bi.arch == "" {
		bi.arch = fmt.Sprintf("machine_0x%x", f.Machine)
	}
	bi.fileType = "executable"
	if f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		bi.fileType = "dll"
	}
	var (
		dirs      []pe.DataDirectory
		imageBase uint64
		isPE64    bool
	)
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		imageBase = uint64(oh.ImageBase)
		bi.entry = fmt.Sprintf("0x%x", imageBase+uint64(oh.AddressOfEntryPoint))
		dirs = oh.DataDirectory[:min(oh.NumberOfRvaAndSizes, uint32(len(oh.DataDirectory)))]
	case *pe.OptionalHeader64:
		imageBase = oh.ImageBase
		isPE64 = true
		bi.entry = fmt.Sprintf("0x%x", imageBase+uint64(oh.AddressOfEntryPoint))
		dirs = oh.DataDirectory[:min(oh.NumberOfRvaAndSizes, uint32(len(oh.DataDirectory)))]
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR && dirs[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0 {
		bi.isCLR = true
		bi.notes = append(bi.notes, "framework:dotnet_clr")
	}
	libSet := make(map[string]struct{})
	if syms, err := f.ImportedSymbols(); err == nil {
		for _, s := range syms {
			name, lib, _ := strings.Cut(s, ":")
			bi.imports = append(bi.imports, name)
			if lib != "" {
				libSet[strings.ToLower(lib)] = struct{}{}
			}
		}
	}
	rvaCache := make(map[*pe.Section][]byte)
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_EXPORT {
		bi.exports = peExportNames(f, rvaCache, dirs[pe.IMAGE_DIRECTORY_ENTRY_EXPORT], scanLimit)
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_TLS && dirs[pe.IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0 {
		cbs := peTLSCallbacks(f, rvaCache, dirs[pe.IMAGE_DIRECTORY_ENTRY_TLS], imageBase, isPE64, scanLimit)
		for _, cb := range cbs {
			addr := fmt.Sprintf("0x%x", cb)
			bi.tlsCallbacks = append(bi.tlsCallbacks, addr)
			bi.notes = append(bi.notes, "pe_tls_callback:"+addr)
		}
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT && dirs[pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0 {
		delayDLLs, delayFuncs := peDelayLoadImports(f, rvaCache, dirs[pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT], imageBase, isPE64, scanLimit)
		for _, dll := range delayDLLs {
			bi.delayImports = append(bi.delayImports, dll)
			bi.notes = append(bi.notes, "pe_delay_import:"+dll)
			libSet[strings.ToLower(dll)] = struct{}{}
		}
		bi.imports = append(bi.imports, delayFuncs...)
	}
	for l := range libSet {
		bi.libraries = append(bi.libraries, l)
	}
	sort.Strings(bi.libraries)
	remaining := scanLimit
	entropyBudget := int64(maxEntropyReadBytes)
	const (
		scnExec  = 0x20000000
		scnRead  = 0x40000000
		scnWrite = 0x80000000
	)
	for _, s := range f.Sections {
		if p, ok := pePackerSections[s.Name]; ok {
			bi.notes = append(bi.notes, "packer:"+p)
		}
		isRWX := s.Characteristics&(scnWrite|scnExec) == (scnWrite | scnExec)
		var data []byte
		if s.Characteristics&scnExec == 0 && remaining > 0 && s.Size > 0 {
			data = readCapped(s.Open(), min(remaining, int64(s.Size)))
			remaining -= int64(len(data))
			bi.scanStrings(data, true)
		} else if s.Size > 0 && entropyBudget > 0 {
			readMax := min(entropyBudget, min(int64(s.Size), 1<<20))
			data = readCapped(s.Open(), readMax)
			entropyBudget -= int64(len(data))
		}
		if s.Name != "" && (len(data) > 0 || isRWX) {
			bi.recordSection(s.Name, uint64(s.Size), data, isRWX)
		}
	}
	return bi, nil
}

func peReadRVA(f *pe.File, cache map[*pe.Section][]byte, rva uint32, n uint32, scanLimit int64) []byte {
	for _, s := range f.Sections {
		size := max(s.VirtualSize, s.Size)
		secStart := uint64(s.VirtualAddress)
		secEnd := secStart + uint64(size)
		if uint64(rva) < secStart || uint64(rva) >= secEnd {
			continue
		}
		data, ok := cache[s]
		if !ok {
			if int64(s.Size) > scanLimit {
				return nil
			}
			data, _ = s.Data()
			cache[s] = data
		}
		off := rva - s.VirtualAddress
		if uint64(off) >= uint64(len(data)) {
			return nil
		}
		end := uint64(off) + uint64(n)
		if end > uint64(len(data)) {
			end = uint64(len(data))
		}
		return data[off:end]
	}
	return nil
}

// peExportNames parses the export directory names (debug/pe has no API for
// it). Malformed RVAs simply end the walk.
func peExportNames(f *pe.File, cache map[*pe.Section][]byte, dir pe.DataDirectory, scanLimit int64) []string {
	if dir.VirtualAddress == 0 || dir.Size < 40 {
		return nil
	}
	read := func(rva uint32, n uint32) []byte {
		return peReadRVA(f, cache, rva, n, scanLimit)
	}
	hdr := read(dir.VirtualAddress, 40)
	if len(hdr) < 40 {
		return nil
	}
	numNames := binary.LittleEndian.Uint32(hdr[24:])
	namesRVA := binary.LittleEndian.Uint32(hdr[32:])
	if numNames > 4096 {
		numNames = 4096
	}
	arr := read(namesRVA, numNames*4)
	var out []string
	for i := uint32(0); i+4 <= uint32(len(arr)); i += 4 {
		raw := read(binary.LittleEndian.Uint32(arr[i:]), 256)
		if j := bytes.IndexByte(raw, 0); j > 0 {
			out = append(out, string(raw[:j]))
		}
	}
	return out
}

// peTLSCallbacks parses IMAGE_TLS_DIRECTORY32/64 AddressOfCallBacks array.
func peTLSCallbacks(f *pe.File, cache map[*pe.Section][]byte, dir pe.DataDirectory, imageBase uint64, isPE64 bool, scanLimit int64) []uint64 {
	if dir.VirtualAddress == 0 {
		return nil
	}
	ptrWidth := uint32(4)
	cbOff := uint32(12)
	dirSize := uint32(24)
	if isPE64 {
		ptrWidth = 8
		cbOff = 24
		dirSize = 40
	}
	hdr := peReadRVA(f, cache, dir.VirtualAddress, dirSize, scanLimit)
	if uint32(len(hdr)) < cbOff+ptrWidth {
		return nil
	}
	var cbArrayVA uint64
	if isPE64 {
		cbArrayVA = binary.LittleEndian.Uint64(hdr[cbOff : cbOff+8])
	} else {
		cbArrayVA = uint64(binary.LittleEndian.Uint32(hdr[cbOff : cbOff+4]))
	}
	if cbArrayVA == 0 || cbArrayVA <= imageBase || cbArrayVA-imageBase > 0xffffffff {
		return nil
	}
	cbRVA := uint32(cbArrayVA - imageBase)
	const maxCallbacks = 32
	raw := peReadRVA(f, cache, cbRVA, maxCallbacks*ptrWidth, scanLimit)
	var out []uint64
	for off := uint32(0); off+ptrWidth <= uint32(len(raw)); off += ptrWidth {
		var va uint64
		if isPE64 {
			va = binary.LittleEndian.Uint64(raw[off : off+8])
		} else {
			va = uint64(binary.LittleEndian.Uint32(raw[off : off+4]))
		}
		if va == 0 {
			break
		}
		out = append(out, va)
	}
	return out
}

// peDelayLoadImports parses IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT descriptors and
// their delay-loaded DLL names and import-name-table symbols.
func peDelayLoadImports(f *pe.File, cache map[*pe.Section][]byte, dir pe.DataDirectory, imageBase uint64, isPE64 bool, scanLimit int64) (dlls []string, funcs []string) {
	if dir.VirtualAddress == 0 {
		return nil, nil
	}
	const descSize = 32
	const maxDescs = 64
	maxBytes := dir.Size
	if maxBytes == 0 || maxBytes > maxDescs*descSize {
		maxBytes = maxDescs * descSize
	}
	table := peReadRVA(f, cache, dir.VirtualAddress, maxBytes, scanLimit)
	toRVA := func(val uint32, isRVA bool) (uint32, bool) {
		if val == 0 {
			return 0, false
		}
		if isRVA {
			return val, true
		}
		if uint64(val) <= imageBase {
			return 0, false
		}
		return uint32(uint64(val) - imageBase), true
	}
	seenDLL := make(map[string]bool)
	ptrWidth := uint32(4)
	if isPE64 {
		ptrWidth = 8
	}
	for off := uint32(0); off+descSize <= uint32(len(table)); off += descSize {
		attrs := binary.LittleEndian.Uint32(table[off:])
		rawDLL := binary.LittleEndian.Uint32(table[off+4:])
		rawINT := binary.LittleEndian.Uint32(table[off+16:])
		if rawDLL == 0 && rawINT == 0 {
			break
		}
		isRVA := attrs&1 != 0
		dllRVA, ok := toRVA(rawDLL, isRVA)
		if !ok {
			continue
		}
		rawName := peReadRVA(f, cache, dllRVA, 256, scanLimit)
		if j := bytes.IndexByte(rawName, 0); j > 0 {
			dll := string(rawName[:j])
			low := strings.ToLower(dll)
			if !seenDLL[low] {
				seenDLL[low] = true
				dlls = append(dlls, dll)
			}
		}
		intRVA, ok := toRVA(rawINT, isRVA)
		if !ok {
			continue
		}
		intData := peReadRVA(f, cache, intRVA, 128*ptrWidth, scanLimit)
		for ioff := uint32(0); ioff+ptrWidth <= uint32(len(intData)) && len(funcs) < 512; ioff += ptrWidth {
			var entry uint64
			var isOrdinal bool
			if isPE64 {
				entry = binary.LittleEndian.Uint64(intData[ioff : ioff+8])
				isOrdinal = entry&(1<<63) != 0
			} else {
				entry = uint64(binary.LittleEndian.Uint32(intData[ioff : ioff+4]))
				isOrdinal = entry&(1<<31) != 0
			}
			if entry == 0 {
				break
			}
			if isOrdinal {
				continue
			}
			var hintRVA uint32
			if isRVA {
				hintRVA = uint32(entry)
			} else if entry > imageBase && entry-imageBase <= 0xffffffff {
				hintRVA = uint32(entry - imageBase)
			} else {
				continue
			}
			hintName := peReadRVA(f, cache, hintRVA, 258, scanLimit)
			if len(hintName) > 2 {
				if j := bytes.IndexByte(hintName[2:], 0); j > 0 {
					funcs = append(funcs, string(hintName[2:2+j]))
				}
			}
		}
	}
	return dlls, funcs
}

func parseMachO(r io.ReaderAt, fat bool, scanLimit int64) (*binaryInfo, error) {
	var f *macho.File
	if fat {
		ff, err := macho.NewFatFile(r)
		if err != nil {
			return nil, fmt.Errorf("parse fat Mach-O: %w", err)
		}
		defer ff.Close()
		if len(ff.Arches) == 0 {
			return nil, errors.New("parse fat Mach-O: no architectures")
		}
		f = ff.Arches[0].File
		for _, a := range ff.Arches {
			if a.Cpu == macho.CpuArm64 {
				f = a.File
				break
			}
		}
	} else {
		var err error
		f, err = macho.NewFile(r)
		if err != nil {
			return nil, fmt.Errorf("parse Mach-O: %w", err)
		}
		defer f.Close()
	}
	bi := &binaryInfo{format: "macho", lang: LangNative, machO: true, arch: f.Cpu.String()}
	switch f.Type {
	case macho.TypeDylib:
		bi.fileType = "dylib"
	case macho.TypeExec:
		bi.fileType = "executable"
	case macho.TypeBundle:
		bi.fileType = "bundle"
	default:
		bi.fileType = f.Type.String()
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		bi.imports = syms
	} else if f.Symtab != nil {
		for _, s := range f.Symtab.Syms {
			if s.Type&0x0e == 0 && s.Type&0x01 != 0 && s.Name != "" { // N_UNDF | N_EXT
				bi.imports = append(bi.imports, s.Name)
			}
		}
	}
	if libs, err := f.ImportedLibraries(); err == nil {
		bi.libraries = libs
	}
	if f.Symtab != nil {
		for _, s := range f.Symtab.Syms {
			if s.Type&0x0e == 0x0e && s.Type&0x01 != 0 && s.Name != "" { // N_SECT | N_EXT
				bi.exports = append(bi.exports, strings.TrimPrefix(s.Name, "_"))
				if len(bi.exports) >= 8192 {
					break
				}
			}
		}
	}
	rwxSegments := make(map[string]bool)
	var textVmAddr uint64
	for _, l := range f.Loads {
		if seg, ok := l.(*macho.Segment); ok {
			if seg.Name == "__TEXT" && textVmAddr == 0 {
				textVmAddr = seg.Addr
			}
			// VM_PROT_READ (1) | VM_PROT_WRITE (2) | VM_PROT_EXECUTE (4)
			if seg.Prot&0x7 == 0x7 && seg.Name != "" {
				rwxSegments[seg.Name] = true
				bi.rwxSections = append(bi.rwxSections, seg.Name)
				bi.notes = append(bi.notes, "rwx_section:"+seg.Name)
			}
		}
		raw := l.Raw()
		if len(raw) >= 8 {
			cmd := f.ByteOrder.Uint32(raw)
			switch cmd {
			case 0x21, 0x2C: // LC_ENCRYPTION_INFO(_64)
				if len(raw) >= 20 && f.ByteOrder.Uint32(raw[16:]) != 0 {
					bi.notes = append(bi.notes, "encrypted:fairplay")
				}
			case 0x80000028: // LC_MAIN
				if len(raw) >= 16 {
					entryOff := f.ByteOrder.Uint64(raw[8:16])
					entryAddr := entryOff
					if textVmAddr > 0 {
						entryAddr = textVmAddr + entryOff
					}
					bi.entry = fmt.Sprintf("0x%x", entryAddr)
					bi.notes = append(bi.notes, "macho_lc_main:"+bi.entry)
				}
			case 0x80000034: // LC_DYLD_CHAINED_FIXUPS
				bi.dyldChainedFixups = true
				bi.notes = append(bi.notes, "macho_dyld_chained_fixups")
			}
		}
	}
	machOPtrWidth := uint64(4)
	if f.Magic == macho.Magic64 {
		machOPtrWidth = 8
	}
	remaining := scanLimit
	entropyBudget := int64(maxEntropyReadBytes)
	for _, s := range f.Sections {
		if strings.HasPrefix(s.Name, "__swift5") {
			bi.swift = true
		}
		var data []byte
		switch s.Name {
		case "__objc_classname":
			data = readCapped(s.Open(), min(remaining, int64(s.Size)))
			remaining -= int64(len(data))
			for _, c := range bytes.Split(data, []byte{0}) {
				if len(c) > 0 && len(bi.objcClasses) < 4096 {
					bi.objcClasses = append(bi.objcClasses, string(c))
				}
			}
		case "__objc_classlist":
			data = readCapped(s.Open(), min(remaining, min(int64(s.Size), 256<<10)))
			remaining -= int64(len(data))
			count := int(s.Size / machOPtrWidth)
			if len(data) >= int(machOPtrWidth) {
				nonZero := 0
				for off := 0; off+int(machOPtrWidth) <= len(data); off += int(machOPtrWidth) {
					var ptr uint64
					if machOPtrWidth == 8 {
						ptr = f.ByteOrder.Uint64(data[off : off+8])
					} else {
						ptr = uint64(f.ByteOrder.Uint32(data[off : off+4]))
					}
					if ptr != 0 {
						nonZero++
					}
				}
				if nonZero > 0 {
					count = nonZero
				}
			}
			if count > 0 {
				bi.objcClasslistCount += count
				bi.notes = append(bi.notes, fmt.Sprintf("objc_classlist:%d", count))
			}
		case "__cstring", "__const", "__data", "__cfstring", "__ustring":
			if remaining > 0 && s.Flags&0x80000000 == 0 { // S_ATTR_PURE_INSTRUCTIONS
				data = readCapped(s.Open(), min(remaining, int64(s.Size)))
				remaining -= int64(len(data))
				bi.scanStrings(data, s.Name == "__ustring")
			}
		default:
			if s.Size > 0 && entropyBudget > 0 {
				readMax := min(entropyBudget, min(int64(s.Size), 1<<20))
				data = readCapped(s.Open(), readMax)
				entropyBudget -= int64(len(data))
			}
		}
		if s.Name != "" && len(data) > 0 {
			bi.recordSection(s.Seg+","+s.Name, s.Size, data, false)
		}
	}
	_ = rwxSegments
	if bi.swift {
		bi.notes = append(bi.notes, "framework:swift")
	}
	return bi, nil
}

func parseBinary(r io.ReaderAt, format string, scanLimit int64) (bi *binaryInfo, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			bi, err = nil, fmt.Errorf("parse %s: malformed binary: %v", format, rec)
		}
	}()
	switch format {
	case "elf":
		return parseELF(r, scanLimit)
	case "pe":
		return parsePE(r, scanLimit)
	case "macho":
		return parseMachO(r, false, scanLimit)
	case "macho_fat":
		return parseMachO(r, true, scanLimit)
	}
	return nil, fmt.Errorf("%w: %s", ErrUnsupportedFormat, format)
}

// ---------------------------------------------------------------------------
// JNI name decoding
// ---------------------------------------------------------------------------

// decodeJNIName reverses JNI short/long name mangling:
// Java_com_demo_Vip_1Util_isVip__I -> ("com.demo.Vip_Util", "isVip").
func decodeJNIName(sym string) (class, method string, ok bool) {
	rest, found := strings.CutPrefix(sym, "Java_")
	if !found || rest == "" {
		return "", "", false
	}
	if i := strings.Index(rest, "__"); i > 0 {
		rest = rest[:i] // overloaded signature suffix
	}
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c != '_' {
			cur.WriteByte(c)
			continue
		}
		if i+1 < len(rest) {
			switch rest[i+1] {
			case '1':
				cur.WriteByte('_')
				i++
				continue
			case '2':
				cur.WriteByte(';')
				i++
				continue
			case '3':
				cur.WriteByte('[')
				i++
				continue
			case '0':
				if i+5 < len(rest) {
					if r, err := strconv.ParseUint(rest[i+2:i+6], 16, 16); err == nil {
						cur.WriteRune(rune(r))
						i += 5
						continue
					}
				}
			}
		}
		parts = append(parts, cur.String())
		cur.Reset()
	}
	parts = append(parts, cur.String())
	if len(parts) < 2 {
		return "", "", false
	}
	for _, p := range parts {
		// Java identifiers cannot be empty or start with a digit; such a
		// symbol is not a javac-mangled name (or uses an invalid escape).
		if p == "" || (p[0] >= '0' && p[0] <= '9') {
			return "", "", false
		}
	}
	return strings.Join(parts[:len(parts)-1], "."), parts[len(parts)-1], true
}

// ---------------------------------------------------------------------------
// Native module wiring
// ---------------------------------------------------------------------------

type moduleResult struct {
	moduleID    string
	name        string
	javaBridges map[string][]string // "pkg.Class.method" -> bridge node IDs (supports JNI overloads)
	onLoadID    string
	exportIDs   []string // non-JNI bridge nodes
	libraries   []string
	behaviors   map[BehaviorKind][]string
}

// addBinaryModule creates the native module node, its bridge nodes and its
// behavior sink edges. Callers connect upstream nodes to the returned bridges
// (or to the module itself).
func (b *skeletonBuilder) addBinaryModule(name, filePath string, bi *binaryInfo) *moduleResult {
	mr := &moduleResult{
		moduleID:    "module:" + name,
		name:        name,
		javaBridges: make(map[string][]string),
		libraries:   bi.libraries,
		behaviors:   make(map[BehaviorKind][]string),
	}
	b.modules = append(b.modules, name)
	for _, n := range bi.notes {
		b.indicator(n)
	}

	apiSet := make(map[BehaviorKind]map[string]struct{})
	addAPI := func(bk BehaviorKind, api string) {
		if apiSet[bk] == nil {
			apiSet[bk] = make(map[string]struct{})
		}
		apiSet[bk][api] = struct{}{}
	}
	for _, imp := range bi.imports {
		if bk, api, ok := classifyAPI(imp, bi.machO); ok {
			addAPI(bk, api)
		}
	}
	// Hook engines are frequently statically linked, so their entry points
	// show up as exports rather than imports.
	for _, exp := range bi.exports {
		if bk, api, ok := classifyAPI(exp, false); ok && bk == BehaviorHook {
			addAPI(bk, api+"(内置)")
		}
	}
	importsByBehavior := make(map[string]any)
	for bk, set := range apiSet {
		apis := sortedKeys(set)
		mr.behaviors[bk] = apis
		importsByBehavior[string(bk)] = capStrings(apis, 24)
	}
	strEvidence := make(map[BehaviorKind][]string)
	for _, h := range bi.strHits {
		b.indicator(h.indicator)
		if len(strEvidence[h.kind]) < 6 {
			strEvidence[h.kind] = append(strEvidence[h.kind], h.evidence)
		}
	}

	exportSample := capStrings(bi.exports, 30)
	summary := fmt.Sprintf("%s %s 模块（%s），导入 %d 个符号、依赖 %d 个库、导出 %d 个函数",
		strings.ToUpper(bi.format), bi.fileType, bi.arch, len(bi.imports), len(bi.libraries), len(bi.exports))
	var evidence []string
	if len(bi.libraries) > 0 {
		evidence = append(evidence, "依赖库: "+strings.Join(capStrings(bi.libraries, 12), ", "))
	}
	for _, bk := range AllBehaviorKinds() {
		if apis := mr.behaviors[bk]; len(apis) > 0 {
			evidence = append(evidence, fmt.Sprintf("%s 导入: %s", BehaviorLabelZH(bk), strings.Join(capStrings(apis, 8), ", ")))
		}
	}
	extra := map[string]any{
		"format":       bi.format,
		"arch":         bi.arch,
		"file_type":    bi.fileType,
		"export_count": len(bi.exports),
		"import_count": len(bi.imports),
		"tags":         []string{"module", bi.format},
	}
	if bi.entry != "" {
		extra["entry_addr"] = bi.entry
	}
	if len(bi.libraries) > 0 {
		extra["imported_libraries"] = capStrings(bi.libraries, 64)
	}
	if len(exportSample) > 0 {
		extra["exports_sample"] = exportSample
	}
	if len(importsByBehavior) > 0 {
		extra["imports_by_behavior"] = importsByBehavior
	}
	if len(bi.notes) > 0 {
		extra["notes"] = bi.notes
	}
	if len(bi.sections) > 0 {
		extra["sections"] = bi.sections
		extra["max_section_entropy"] = bi.maxEntropy
	}
	if len(bi.rwxSections) > 0 {
		extra["rwx_sections"] = bi.rwxSections
	}
	if len(bi.tlsCallbacks) > 0 {
		extra["tls_callbacks"] = bi.tlsCallbacks
	}
	if len(bi.delayImports) > 0 {
		extra["delay_load_imports"] = bi.delayImports
	}
	if len(bi.initArrayAddrs) > 0 {
		extra["init_array_addrs"] = bi.initArrayAddrs
		extra["init_array_count"] = len(bi.initArrayAddrs)
	}
	if bi.ptDynamicFallback {
		extra["pt_dynamic_fallback"] = true
	}
	if bi.dyldChainedFixups {
		extra["dyld_chained_fixups"] = true
	}
	if bi.objcClasslistCount > 0 {
		extra["objc_classlist_count"] = bi.objcClasslistCount
	}
	mod := skeletonNode(mr.moduleID, name, bi.lang, name, LayerNative,
		fmt.Sprintf("原生模块 %s", name), summary, evidence, extra)
	mod.FilePath = filePath
	b.addNode(mod)

	// Bridges: JNI exports first, then a capped number of plain exports.
	javaCount := 0
	var plainExports []string
	for _, exp := range bi.exports {
		switch {
		case exp == "JNI_OnLoad" || exp == "JNI_OnUnload":
			id := fmt.Sprintf("jni:%s!%s", name, exp)
			semantic := "JNI 动态注册入口"
			sum := fmt.Sprintf("%s 在 System.loadLibrary 时由 ART 调用，通常在此 RegisterNatives 动态注册本地方法、做反调试/完整性校验", exp)
			if exp == "JNI_OnUnload" {
				semantic, sum = "JNI 卸载回调", "库卸载时由 ART 调用"
			}
			b.addNode(skeletonNode(id, exp, LangNative, name, LayerBridge, semantic+"（"+name+"）", sum,
				[]string{name + " 导出 " + exp}, map[string]any{"is_jni_bridge": true, "tags": []string{"jni"}}))
			b.addEdge(id, mr.moduleID, EdgeStatic)
			if exp == "JNI_OnLoad" {
				mr.onLoadID = id
			}
		case strings.HasPrefix(exp, "Java_"):
			cls, method, ok := decodeJNIName(exp)
			if !ok {
				continue
			}
			javaCount++
			if javaCount > b.lim.maxJavaBridges {
				continue
			}
			id := fmt.Sprintf("jni:%s!%s", name, exp)
			b.addNode(skeletonNode(id, exp, LangNative, name, LayerBridge,
				fmt.Sprintf("JNI 静态注册：%s.%s", shortClass(cls), method),
				fmt.Sprintf("Java 层 native 方法 %s.%s 在 %s 中的静态注册实现", cls, method, name),
				[]string{name + " 导出 " + exp},
				map[string]any{"is_jni_bridge": true, "java_class": cls, "java_method": method, "tags": []string{"jni"}}))
			b.addEdge(id, mr.moduleID, EdgeStatic)
			key := cls + "." + method
			if !containsString(mr.javaBridges[key], id) {
				mr.javaBridges[key] = append(mr.javaBridges[key], id)
			}
		default:
			plainExports = append(plainExports, exp)
		}
	}
	if javaCount > b.lim.maxJavaBridges {
		b.indicator(fmt.Sprintf("limit:jni_bridges_truncated:%s:%d", name, javaCount))
	}
	// Plain exports are the external interface of DLLs/dylibs; for .so files
	// they are usually just library API, so only surface them for PE/Mach-O.
	if bi.format != "elf" && (bi.fileType == "dll" || bi.fileType == "dylib") {
		sort.SliceStable(plainExports, func(i, j int) bool {
			return exportInterest(plainExports[i]) > exportInterest(plainExports[j])
		})
		for i, exp := range plainExports {
			if i >= b.lim.maxExportNodes {
				break
			}
			id := fmt.Sprintf("bridge:%s!%s", name, exp)
			b.addNode(skeletonNode(id, exp, bi.lang, name, LayerBridge,
				fmt.Sprintf("导出接口 %s", exp), fmt.Sprintf("%s 对外导出的函数，宿主进程/注入方通过它进入模块", name),
				[]string{name + " 导出 " + exp}, map[string]any{"tags": []string{"export"}}))
			b.addEdge(id, mr.moduleID, EdgeStatic)
			mr.exportIDs = append(mr.exportIDs, id)
		}
	}

	// Sinks.
	for _, bk := range AllBehaviorKinds() {
		apis := mr.behaviors[bk]
		strs := strEvidence[bk]
		if len(apis) == 0 && len(strs) == 0 {
			continue
		}
		var ev []string
		if len(apis) > 0 {
			ev = append(ev, fmt.Sprintf("%s → %s", name, strings.Join(capStrings(apis, 12), ", ")))
		}
		if len(strs) > 0 {
			ev = append(ev, fmt.Sprintf("%s 字符串 → %s", name, strings.Join(strs, " | ")))
		}
		b.addSink(bk, mr.moduleID, name, append(capStrings(apis, 12), strs...), ev)
	}
	return mr
}

func exportInterest(name string) int {
	l := strings.ToLower(name)
	for _, kw := range []string{"hook", "inject", "reflectiveloader", "servicemain", "dllregisterserver", "init", "start", "run", "main"} {
		if strings.Contains(l, kw) {
			return 1
		}
	}
	return 0
}

func shortClass(cls string) string {
	if i := strings.LastIndexByte(cls, '.'); i >= 0 {
		return cls[i+1:]
	}
	return cls
}

func (b *skeletonBuilder) addSink(bk BehaviorKind, fromID, fromName string, apis, evidence []string) {
	meta := behaviorCatalog[bk]
	id := "sink:" + string(bk)
	n := skeletonNode(id, BehaviorLabelZH(bk), LangNative, "sink", LayerSink,
		fmt.Sprintf("%s Sink", BehaviorLabelZH(bk)), meta.summary, evidence,
		map[string]any{"behavior": string(bk), "is_sink": true, "tags": []string{"sink", string(bk)}})
	n.Meta["process_zone"] = meta.zone
	b.addNode(n)
	b.addEdge(fromID, id, meta.edge)
	if b.sinkAPIs[bk] == nil {
		b.sinkAPIs[bk] = make(map[string][]string)
	}
	b.sinkAPIs[bk][fromName] = append(b.sinkAPIs[bk][fromName], apis...)
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capStrings(s []string, n int) []string {
	if len(s) <= n {
		return append([]string(nil), s...)
	}
	return append([]string(nil), s[:n]...)
}

// ---------------------------------------------------------------------------
// Standalone binaries and DEX
// ---------------------------------------------------------------------------

func (b *skeletonBuilder) extractStandaloneBinary(f *os.File, format string) error {
	bi, err := parseBinary(f, format, b.lim.maxStringScan)
	if err != nil {
		return err
	}
	b.wireStandaloneBinary(bi, b.label, f.Name())
	return nil
}

// wireStandaloneBinary builds entry -> [app] -> [bridge] -> module -> sinks
// for one binary that is the whole target.
func (b *skeletonBuilder) wireStandaloneBinary(bi *binaryInfo, name, filePath string) {
	kindZH := map[string]string{"elf": "ELF", "pe": "PE", "macho": "Mach-O"}[bi.format]
	b.setEntry(bi.format, fmt.Sprintf("%s 加载入口", kindZH),
		fmt.Sprintf("%s %s（%s）由加载器映射后从入口 %s 开始执行", kindZH, bi.fileType, bi.arch, bi.entry),
		bi.lang, map[string]any{"format": bi.format, "arch": bi.arch, "entry_addr": bi.entry})
	mr := b.addBinaryModule(name, filePath, bi)

	upstream := b.entryID
	if appID := b.addAppLayerForBinary(bi, name); appID != "" {
		b.addEdge(b.entryID, appID, EdgeStatic)
		upstream = appID
	}
	linked := false
	bridgeKeys := make([]string, 0, len(mr.javaBridges))
	for key := range mr.javaBridges {
		bridgeKeys = append(bridgeKeys, key)
	}
	sort.Strings(bridgeKeys)
	for _, key := range bridgeKeys {
		javaID := b.addJavaMethodNode(key, "", "由 JNI 导出符号反推的 Java native 方法声明")
		b.addEdge(upstream, javaID, EdgeStatic)
		for _, bridgeID := range mr.javaBridges[key] {
			b.addEdge(javaID, bridgeID, EdgeJNI)
		}
		linked = true
	}
	if mr.onLoadID != "" {
		b.addEdge(upstream, mr.onLoadID, EdgeJNI)
		linked = true
	}
	if bi.machO && containsAPI(bi.imports, "objc_msgSend") {
		id := "bridge:" + name + "!objc_msgSend"
		b.addNode(skeletonNode(id, "objc_msgSend", LangObjC, name, LayerBridge, "ObjC 运行时消息分发",
			"Objective-C/Swift 代码经 objc_msgSend 动态派发进入原生实现", nil, map[string]any{"tags": []string{"objc"}}))
		b.addEdge(upstream, id, EdgeReflect)
		b.addEdge(id, mr.moduleID, EdgeStatic)
		linked = true
	}
	for _, id := range mr.exportIDs {
		b.addEdge(upstream, id, EdgeStatic)
		linked = true
	}
	if !linked {
		b.addEdge(upstream, mr.moduleID, EdgeStatic)
	}
}

// addAppLayerForBinary adds an application-layer node for managed (.NET) or
// ObjC/Swift code inside a native container, returning its ID or "".
func (b *skeletonBuilder) addAppLayerForBinary(bi *binaryInfo, name string) string {
	switch {
	case bi.isCLR:
		id := "app:" + name
		b.addNode(skeletonNode(id, name+" (.NET)", LangCSharp, name, LayerApp, ".NET 托管代码",
			"CLR 托管程序集：IL 代码经 P/Invoke 调用原生导入", []string{"PE CLR 头存在"}, map[string]any{"tags": []string{"dotnet"}}))
		return id
	case len(bi.objcClasses) > 0 || bi.swift:
		id := "app:" + name
		lang := LangObjC
		if bi.swift {
			lang = LangSwift
		}
		var ev []string
		if len(bi.objcClasses) > 0 {
			ev = append(ev, "ObjC 类: "+strings.Join(capStrings(bi.objcClasses, 12), ", "))
		}
		b.addNode(skeletonNode(id, name+" (ObjC/Swift)", lang, name, LayerApp, "Objective-C/Swift 应用代码",
			fmt.Sprintf("包含 %d 个 ObjC 类%s", len(bi.objcClasses), map[bool]string{true: "，含 Swift 元数据", false: ""}[bi.swift]),
			ev, map[string]any{"objc_class_count": len(bi.objcClasses), "tags": []string{"objc"}}))
		return id
	}
	return ""
}

func containsAPI(imports []string, name string) bool {
	for _, s := range imports {
		if strings.TrimPrefix(s, "_") == name {
			return true
		}
	}
	return false
}

func (b *skeletonBuilder) addJavaMethodNode(key, dexName, summary string) string {
	id := "java:" + key
	cls, method := key, ""
	if i := strings.LastIndexByte(key, '.'); i > 0 {
		cls, method = key[:i], key[i+1:]
	}
	pkg := ""
	if i := strings.LastIndexByte(cls, '.'); i > 0 {
		pkg = cls[:i]
	}
	var ev []string
	if dexName != "" {
		ev = append(ev, dexName+" 中声明为 native")
	}
	b.addNode(skeletonNode(id, method, LangJava, pkg, LayerApp,
		fmt.Sprintf("Java native 方法 %s.%s", shortClass(cls), method), summary, ev,
		map[string]any{"java_class": cls, "is_native_decl": true, "tags": []string{"java", "native_decl"}}))
	return id
}

func (b *skeletonBuilder) extractStandaloneDex(f *os.File, size int64) error {
	if size > b.lim.maxEntryBytes {
		return fmt.Errorf("%w: DEX is %d bytes, limit %d", ErrArchiveLimit, size, b.lim.maxEntryBytes)
	}
	data, err := io.ReadAll(io.NewSectionReader(f, 0, size))
	if err != nil {
		return fmt.Errorf("read DEX: %w", err)
	}
	b.setEntry("dex", "DEX 字节码入口", "独立 DEX 文件，由 ART/Dalvik 类加载器加载", LangJava, nil)
	di := parseDex(data, nil)
	dexID := b.addDexModule(b.label, di)
	b.addEdge(b.entryID, dexID, EdgeStatic)
	for _, m := range capDexMethods(di.nativeMethods, 300) {
		javaID := b.addJavaMethodNode(m, b.label, "DEX 中声明的 native 方法（实现位于未提供的 .so）")
		b.addEdge(dexID, javaID, EdgeStatic)
	}
	return nil
}

func capDexMethods(m []string, n int) []string {
	if len(m) > n {
		return m[:n]
	}
	return m
}

// ---------------------------------------------------------------------------
// DEX parsing (header, string/type/method ids, class_defs, class_data)
// ---------------------------------------------------------------------------

type dexInfo struct {
	parsed        bool
	err           string
	classCount    int
	packages      map[string]int
	nativeMethods []string // "pkg.Class.method"
	nativeClasses map[string]bool
	entryClasses  []string
	strHits       []stringHit
	typeBehaviors map[BehaviorKind][]string
	loadedLibs    map[string]bool // lib module names whose short name appears as a string
	hasLoadLib    bool
}

const accNative = 0x100

var dexEntrySupers = map[string]string{
	"Landroid/app/Application;":                           "Application",
	"Landroid/app/Activity;":                              "Activity",
	"Landroidx/appcompat/app/AppCompatActivity;":          "Activity",
	"Landroidx/fragment/app/FragmentActivity;":            "Activity",
	"Landroid/app/Service;":                               "Service",
	"Landroid/content/BroadcastReceiver;":                 "Receiver",
	"Landroid/content/ContentProvider;":                   "Provider",
	"Landroid/accessibilityservice/AccessibilityService;": "AccessibilityService",
}

var frameworkPkgPrefixes = []string{"android.", "androidx.", "kotlin.", "kotlinx.", "java.", "javax.", "com.google.",
	"dalvik.", "org.intellij.", "org.jetbrains.", "_COROUTINE", "org.json.", "org.xmlpull.", "okhttp3.", "okio.", "retrofit2."}

// parseDex extracts what the skeleton needs. libNames maps the short name
// used by System.loadLibrary ("foo") to the module name ("libfoo.so").
// Malformed DEX data degrades to a printable-string scan.
func parseDex(data []byte, libNames map[string]string) (di *dexInfo) {
	di = &dexInfo{
		packages:      make(map[string]int),
		nativeClasses: make(map[string]bool),
		typeBehaviors: make(map[BehaviorKind][]string),
		loadedLibs:    make(map[string]bool),
	}
	seenHit := make(map[string]bool)
	onString := func(s string) {
		if s == "loadLibrary" || s == "load" {
			di.hasLoadLib = true
		}
		if mod, ok := libNames[s]; ok {
			di.loadedLibs[mod] = true
		}
		if len(di.strHits) < 200 {
			for _, h := range classifyEvidenceString(s) {
				if !seenHit[h.indicator] {
					seenHit[h.indicator] = true
					di.strHits = append(di.strHits, h)
				}
			}
		}
	}
	defer func() {
		if r := recover(); r != nil {
			di.parsed = false
			di.err = fmt.Sprint(r)
		}
		if !di.parsed {
			scanPrintable(data, 4, false, onString)
		}
	}()

	if len(data) < 0x70 || !bytes.HasPrefix(data, []byte("dex\n")) {
		di.err = "not a DEX header"
		return di
	}
	u32 := func(off uint64) (uint32, bool) {
		if off+4 > uint64(len(data)) {
			return 0, false
		}
		return binary.LittleEndian.Uint32(data[off:]), true
	}
	u16 := func(off uint64) (uint16, bool) {
		if off+2 > uint64(len(data)) {
			return 0, false
		}
		return binary.LittleEndian.Uint16(data[off:]), true
	}
	uleb := func(off uint64) (uint32, uint64, bool) {
		var v uint32
		for i := 0; i < 5; i++ {
			if off >= uint64(len(data)) {
				return 0, off, false
			}
			c := data[off]
			off++
			v |= uint32(c&0x7f) << (7 * i)
			if c&0x80 == 0 {
				return v, off, true
			}
		}
		return 0, off, false
	}
	hdr := func(off uint64) uint32 { v, _ := u32(off); return v }
	stringIdsSize, stringIdsOff := hdr(0x38), hdr(0x3C)
	typeIdsSize, typeIdsOff := hdr(0x40), hdr(0x44)
	methodIdsSize, methodIdsOff := hdr(0x58), hdr(0x5C)
	classDefsSize, classDefsOff := hdr(0x60), hdr(0x64)
	fits := func(off, count, width uint32) bool {
		return uint64(off)+uint64(count)*uint64(width) <= uint64(len(data))
	}
	if !fits(stringIdsOff, stringIdsSize, 4) || !fits(typeIdsOff, typeIdsSize, 4) ||
		!fits(methodIdsOff, methodIdsSize, 8) || !fits(classDefsOff, classDefsSize, 32) {
		di.err = "DEX id tables out of bounds"
		return di
	}
	str := func(idx uint32) string {
		if idx >= stringIdsSize {
			return ""
		}
		off, ok := u32(uint64(stringIdsOff) + uint64(idx)*4)
		if !ok {
			return ""
		}
		_, p, ok := uleb(uint64(off))
		if !ok {
			return ""
		}
		end := p
		for end < uint64(len(data)) && data[end] != 0 && end-p < 4096 {
			end++
		}
		return string(data[p:end])
	}
	typeDesc := func(idx uint32) string {
		if idx >= typeIdsSize {
			return ""
		}
		v, _ := u32(uint64(typeIdsOff) + uint64(idx)*4)
		return str(v)
	}
	for i := uint32(0); i < stringIdsSize; i++ {
		onString(str(i))
	}
	for i := uint32(0); i < typeIdsSize; i++ {
		d := typeDesc(i)
		for _, tb := range javaTypeBehaviors {
			if strings.HasPrefix(d, tb.prefix) && len(di.typeBehaviors[tb.kind]) < 8 {
				di.typeBehaviors[tb.kind] = append(di.typeBehaviors[tb.kind], dexDescToJava(d))
				break
			}
		}
	}
	for i := uint32(0); i < classDefsSize; i++ {
		base := uint64(classDefsOff) + uint64(i)*32
		classIdx, _ := u32(base)
		superIdx, _ := u32(base + 8)
		classDataOff, _ := u32(base + 24)
		cls := dexDescToJava(typeDesc(classIdx))
		if cls == "" {
			continue
		}
		di.classCount++
		if pkg := javaPackage(cls, 3); pkg != "" && !isFrameworkPkg(cls) {
			di.packages[pkg]++
		}
		if role, ok := dexEntrySupers[typeDesc(superIdx)]; ok && len(di.entryClasses) < 64 && !isFrameworkPkg(cls) {
			di.entryClasses = append(di.entryClasses, role+":"+cls)
		}
		if classDataOff == 0 || len(di.nativeMethods) >= 4096 {
			continue
		}
		p := uint64(classDataOff)
		var sf, inf, dm, vm uint32
		var ok bool
		if sf, p, ok = uleb(p); !ok {
			continue
		}
		if inf, p, ok = uleb(p); !ok {
			continue
		}
		if dm, p, ok = uleb(p); !ok {
			continue
		}
		if vm, p, ok = uleb(p); !ok {
			continue
		}
		if uint64(sf)+uint64(inf)+uint64(dm)+uint64(vm) > uint64(len(data)) {
			continue
		}
		for j := uint32(0); j < (sf+inf)*2 && ok; j++ {
			_, p, ok = uleb(p)
		}
		for _, count := range []uint32{dm, vm} {
			var methodIdx uint32
			for j := uint32(0); j < count && ok; j++ {
				var diff, flags uint32
				if diff, p, ok = uleb(p); !ok {
					break
				}
				if flags, p, ok = uleb(p); !ok {
					break
				}
				if _, p, ok = uleb(p); !ok { // code_off
					break
				}
				methodIdx += diff
				if flags&accNative == 0 || methodIdx >= methodIdsSize {
					continue
				}
				nameIdx, _ := u32(uint64(methodIdsOff) + uint64(methodIdx)*8 + 4)
				if _, okc := u16(uint64(methodIdsOff) + uint64(methodIdx)*8); !okc {
					continue
				}
				if name := str(nameIdx); name != "" {
					di.nativeMethods = append(di.nativeMethods, cls+"."+name)
					di.nativeClasses[cls] = true
				}
			}
		}
	}
	di.parsed = true
	return di
}

func dexDescToJava(d string) string {
	if !strings.HasPrefix(d, "L") || !strings.HasSuffix(d, ";") {
		return ""
	}
	return strings.ReplaceAll(d[1:len(d)-1], "/", ".")
}

func javaPackage(cls string, depth int) string {
	parts := strings.Split(cls, ".")
	if len(parts) <= 1 {
		return ""
	}
	parts = parts[:len(parts)-1]
	if len(parts) > depth {
		parts = parts[:depth]
	}
	return strings.Join(parts, ".")
}

func isFrameworkPkg(cls string) bool {
	for _, p := range frameworkPkgPrefixes {
		if strings.HasPrefix(cls, p) {
			return true
		}
	}
	return false
}

func topPackages(m map[string]int, n int) []string {
	type kv struct {
		k string
		v int
	}
	list := make([]kv, 0, len(m))
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	out := make([]string, 0, n)
	for i := 0; i < len(list) && i < n; i++ {
		out = append(out, fmt.Sprintf("%s(%d)", list[i].k, list[i].v))
	}
	return out
}

// addDexModule creates the DEX app-layer node and its app-level sinks.
func (b *skeletonBuilder) addDexModule(name string, di *dexInfo) string {
	id := "dex:" + name
	b.modules = append(b.modules, name)
	var ev []string
	if pk := topPackages(di.packages, 8); len(pk) > 0 {
		ev = append(ev, "主要包: "+strings.Join(pk, ", "))
	}
	if len(di.entryClasses) > 0 {
		ev = append(ev, "组件: "+strings.Join(capStrings(di.entryClasses, 8), ", "))
	}
	if len(di.nativeMethods) > 0 {
		ev = append(ev, fmt.Sprintf("native 方法 %d 个，例: %s", len(di.nativeMethods), strings.Join(capStrings(di.nativeMethods, 5), ", ")))
	}
	extra := map[string]any{
		"class_count":         di.classCount,
		"native_method_count": len(di.nativeMethods),
		"top_packages":        topPackages(di.packages, 12),
		"tags":                []string{"dex", "java"},
	}
	if len(di.entryClasses) > 0 {
		extra["components"] = capStrings(di.entryClasses, 32)
	}
	if !di.parsed {
		extra["parse_error"] = di.err
		b.indicator("dex_parse_fallback:" + name)
	}
	summary := fmt.Sprintf("DEX 字节码模块：%d 个类，%d 个 native 方法声明", di.classCount, len(di.nativeMethods))
	b.addNode(skeletonNode(id, name, LangJava, name, LayerApp, "Java/DEX 代码 "+name, summary, ev, extra))

	strEvidence := make(map[BehaviorKind][]string)
	for _, h := range di.strHits {
		b.indicator(h.indicator)
		if len(strEvidence[h.kind]) < 6 {
			strEvidence[h.kind] = append(strEvidence[h.kind], h.evidence)
		}
	}
	for _, bk := range AllBehaviorKinds() {
		types, strs := di.typeBehaviors[bk], strEvidence[bk]
		if len(types) == 0 && len(strs) == 0 {
			continue
		}
		var ev []string
		if len(types) > 0 {
			ev = append(ev, fmt.Sprintf("%s 引用 → %s", name, strings.Join(types, ", ")))
		}
		if len(strs) > 0 {
			ev = append(ev, fmt.Sprintf("%s 字符串 → %s", name, strings.Join(strs, " | ")))
		}
		b.addSink(bk, id, name, append(append([]string(nil), types...), strs...), ev)
	}
	return id
}

// ---------------------------------------------------------------------------
// Archives (APK / IPA / generic ZIP)
// ---------------------------------------------------------------------------

var abiPriority = []string{"arm64-v8a", "armeabi-v7a", "x86_64", "x86", "armeabi", "mips64", "mips"}

// knownLibIndicators flags packers / cross-platform runtimes by library name.
var knownLibIndicators = map[string]string{
	"libjiagu.so": "packer:360jiagu", "libjiagu_64.so": "packer:360jiagu", "libjiagu_x86.so": "packer:360jiagu",
	"libshella.so": "packer:tencent_legu", "libshellx.so": "packer:tencent_legu", "libtup.so": "packer:tencent_legu",
	"libsecexe.so": "packer:bangcle", "libsecmain.so": "packer:bangcle", "libDexHelper.so": "packer:bangcle",
	"libexec.so": "packer:ijiami", "libexecmain.so": "packer:ijiami", "libnqshield.so": "packer:netqin",
	"libprotectClass.so": "packer:qihoo", "libbaiduprotect.so": "packer:baidu", "libmobisec.so": "packer:alibaba",
	"libsgmain.so": "security_sdk:alibaba_sgmain", "libnesec.so": "packer:netease_yidun",
	"libflutter.so": "framework:flutter", "libapp.so": "framework:flutter_aot",
	"libil2cpp.so": "framework:unity_il2cpp", "libunity.so": "framework:unity", "libmonodroid.so": "framework:xamarin",
	"libreactnativejni.so": "framework:react_native", "libhermes.so": "framework:react_native_hermes",
	"libcocos2dcpp.so": "framework:cocos2dx", "libcocos2djs.so": "framework:cocos2dx_js",
	"libfrida-gadget.so": "hook:frida_gadget",
}

type zipBinary struct {
	file *zip.File
	name string // display/module name
}

func (b *skeletonBuilder) readZipEntry(zf *zip.File) ([]byte, error) {
	declared := zf.UncompressedSize64
	if declared > uint64(b.lim.maxEntryBytes) {
		b.indicator(fmt.Sprintf("limit:entry_too_large:%s:%d", zf.Name, declared))
		return nil, fmt.Errorf("%w: %s declares %d bytes (limit %d)", ErrArchiveLimit, zf.Name, declared, b.lim.maxEntryBytes)
	}
	if b.budget <= 0 || declared > uint64(b.budget) {
		b.indicator("limit:total_budget_exhausted:" + zf.Name)
		return nil, fmt.Errorf("%w: total decompression budget exhausted at %s", ErrArchiveLimit, zf.Name)
	}
	rc, err := zf.Open()
	if err != nil {
		b.indicator("zip_read_error:" + zf.Name)
		return nil, fmt.Errorf("open zip entry %s: %w", zf.Name, err)
	}
	defer rc.Close()
	// Declared sizes are attacker-controlled; the LimitReader is the real
	// guard. Reading one byte past the cap detects a lying header.
	capBytes := min(b.lim.maxEntryBytes, b.budget)
	data, err := io.ReadAll(io.LimitReader(rc, capBytes+1))
	b.budget -= int64(len(data))
	if int64(len(data)) > capBytes {
		b.indicator("limit:zip_bomb_guard:" + zf.Name)
		return nil, fmt.Errorf("%w: %s inflates beyond %d bytes", ErrArchiveLimit, zf.Name, capBytes)
	}
	if err != nil {
		b.indicator("zip_read_error:" + zf.Name)
		return nil, fmt.Errorf("read zip entry %s: %w", zf.Name, err)
	}
	return data, nil
}

func (b *skeletonBuilder) extractArchive(f *os.File, size int64) error {
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return fmt.Errorf("open ZIP central directory: %w", err)
	}
	files := zr.File
	if len(files) > b.lim.maxZipEntries {
		b.indicator(fmt.Sprintf("limit:zip_entries_truncated:%d", len(files)))
		files = files[:b.lim.maxZipEntries]
	}
	var dexFiles []*zip.File
	libsByABI := make(map[string][]*zip.File)
	var otherBins []*zip.File
	isAPK, isIPA := false, false
	for _, zf := range files {
		name := zf.Name
		switch {
		case name == "AndroidManifest.xml":
			isAPK = true
		case strings.HasPrefix(name, "Payload/") && strings.Contains(name, ".app/"):
			isIPA = true
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		base := path.Base(name)
		switch {
		case !strings.Contains(name, "/") && strings.HasPrefix(base, "classes") && strings.HasSuffix(base, ".dex"):
			dexFiles = append(dexFiles, zf)
		case strings.HasPrefix(name, "lib/") && strings.HasSuffix(base, ".so") && strings.Count(name, "/") == 2:
			abi := strings.Split(name, "/")[1]
			libsByABI[abi] = append(libsByABI[abi], zf)
		case isCandidateBinaryName(name):
			otherBins = append(otherBins, zf)
		}
	}
	if len(dexFiles) > 0 {
		isAPK = true
	}
	sort.Slice(dexFiles, func(i, j int) bool { return dexOrder(dexFiles[i].Name) < dexOrder(dexFiles[j].Name) })

	switch {
	case isAPK:
		return b.extractAPK(dexFiles, libsByABI, otherBins)
	case isIPA:
		b.setEntry("ipa", "IPA 安装包入口", "iOS 应用包：SpringBoard 启动 Payload/*.app 主程序", LangObjC, nil)
	default:
		b.setEntry("zip", "压缩包入口", "通用 ZIP 归档，扫描其中的 ELF/PE/Mach-O 二进制", "", nil)
		for _, l := range libsByABI {
			otherBins = append(otherBins, l...)
		}
	}
	for _, zb := range b.pickBinaries(otherBins) {
		bi := b.parseZipBinary(zb)
		if bi == nil {
			continue
		}
		mr := b.addBinaryModule(zb.name, zb.file.Name, bi)
		upstream := b.entryID
		if appID := b.addAppLayerForBinary(bi, zb.name); appID != "" {
			b.addEdge(b.entryID, appID, EdgeStatic)
			upstream = appID
		}
		linked := false
		for _, id := range mr.exportIDs {
			b.addEdge(upstream, id, EdgeStatic)
			linked = true
		}
		if bi.machO && containsAPI(bi.imports, "objc_msgSend") {
			id := "bridge:" + zb.name + "!objc_msgSend"
			b.addNode(skeletonNode(id, "objc_msgSend", LangObjC, zb.name, LayerBridge, "ObjC 运行时消息分发",
				"Objective-C/Swift 代码经 objc_msgSend 动态派发进入原生实现", nil, map[string]any{"tags": []string{"objc"}}))
			b.addEdge(upstream, id, EdgeReflect)
			b.addEdge(id, mr.moduleID, EdgeStatic)
			linked = true
		}
		if !linked {
			b.addEdge(upstream, mr.moduleID, EdgeStatic)
		}
	}
	return nil
}

func dexOrder(name string) int {
	n := strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex")
	if n == "" {
		return 1
	}
	v := 0
	for _, c := range n {
		if c < '0' || c > '9' {
			return 1 << 20
		}
		v = v*10 + int(c-'0')
	}
	return v
}

func isCandidateBinaryName(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".so", ".dylib", ".dll", ".exe", ".sys", ".node", ".bin", ".elf"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	// IPA main executable: Payload/X.app/X and Frameworks/Y.framework/Y.
	parts := strings.Split(name, "/")
	if len(parts) >= 2 && !strings.Contains(parts[len(parts)-1], ".") {
		dir := parts[len(parts)-2]
		if strings.HasSuffix(dir, ".app") || strings.HasSuffix(dir, ".framework") || strings.HasSuffix(dir, ".appex") {
			return strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(dir, ".app"), ".framework"), ".appex") == parts[len(parts)-1]
		}
	}
	return false
}

// pickBinaries keeps entries whose magic is a supported binary, up to the
// native-lib cap.
func (b *skeletonBuilder) pickBinaries(cands []*zip.File) []zipBinary {
	var out []zipBinary
	for _, zf := range cands {
		if len(out) >= b.lim.maxNativeLibs {
			b.indicator(fmt.Sprintf("limit:native_libs_truncated:%d", len(cands)))
			break
		}
		if zf.UncompressedSize64 < 64 {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		head := make([]byte, 16)
		n, _ := io.ReadFull(rc, head)
		rc.Close()
		switch detectFormat(head[:n]) {
		case "elf", "pe", "macho", "macho_fat":
			out = append(out, zipBinary{file: zf, name: moduleNameFor(zf.Name)})
		}
	}
	return out
}

func moduleNameFor(entry string) string {
	if strings.HasPrefix(entry, "lib/") {
		return path.Base(entry)
	}
	return entry
}

func (b *skeletonBuilder) parseZipBinary(zb zipBinary) *binaryInfo {
	data, err := b.readZipEntry(zb.file)
	if err != nil {
		return nil
	}
	format := detectFormat(data)
	bi, err := parseBinary(bytes.NewReader(data), format, b.lim.maxStringScan)
	if err != nil {
		b.indicator("binary_parse_error:" + zb.file.Name)
		return nil
	}
	return bi
}

func (b *skeletonBuilder) extractAPK(dexFiles []*zip.File, libsByABI map[string][]*zip.File, otherBins []*zip.File) error {
	var abis []string
	for abi := range libsByABI {
		abis = append(abis, abi)
	}
	sort.Strings(abis)
	chosenABI := ""
	for _, a := range abiPriority {
		if len(libsByABI[a]) > 0 {
			chosenABI = a
			break
		}
	}
	if chosenABI == "" && len(abis) > 0 {
		chosenABI = abis[0]
	}
	for _, a := range abis {
		b.indicator("abi:" + a)
	}

	var libs []*zip.File
	if chosenABI != "" {
		libs = append(libs, libsByABI[chosenABI]...)
		sort.Slice(libs, func(i, j int) bool { return libs[i].Name < libs[j].Name })
	}
	libNames := make(map[string]string) // "foo" -> "libfoo.so"
	for _, zf := range libs {
		base := path.Base(zf.Name)
		short := strings.TrimSuffix(strings.TrimPrefix(base, "lib"), ".so")
		libNames[short] = base
		if ind, ok := knownLibIndicators[base]; ok {
			b.indicator(ind)
		}
	}

	b.setEntry("apk", "APK 安装包入口",
		fmt.Sprintf("Android 应用：%d 个 DEX，选用 ABI %s 的 %d 个原生库", len(dexFiles), orDash(chosenABI), len(libs)),
		LangJava, map[string]any{"abis": abis, "chosen_abi": chosenABI, "dex_count": len(dexFiles)})

	// 1. DEX modules.
	var dexIDs []string
	nativeOwner := make(map[string]string) // class -> dex node ID
	loadedLibs := make(map[string]bool)
	var nativeMethods []struct{ key, dexID, dexName string }
	// Large apps (18 DEX files) would otherwise spend the whole decompression
	// budget on bytecode and never reach the native layer, which is the
	// point of the skeleton. DEX may use at most half when libs exist; any
	// unused part is handed back afterwards.
	reserved := int64(0)
	if len(libs)+len(otherBins) > 0 {
		reserved = b.budget / 2
		b.budget -= reserved
	}
	for i, zf := range dexFiles {
		if i >= b.lim.maxDexFiles {
			b.indicator(fmt.Sprintf("limit:dex_files_truncated:%d", len(dexFiles)))
			break
		}
		data, err := b.readZipEntry(zf)
		if err != nil {
			continue
		}
		di := parseDex(data, libNames)
		dexID := b.addDexModule(zf.Name, di)
		b.addEdge(b.entryID, dexID, EdgeStatic)
		dexIDs = append(dexIDs, dexID)
		for c := range di.nativeClasses {
			nativeOwner[c] = dexID
		}
		for l := range di.loadedLibs {
			loadedLibs[l] = true
		}
		for _, m := range di.nativeMethods {
			nativeMethods = append(nativeMethods, struct{ key, dexID, dexName string }{m, dexID, zf.Name})
		}
	}
	b.budget += reserved
	defaultApp := b.entryID
	if len(dexIDs) > 0 {
		defaultApp = dexIDs[0]
	}

	// 2. Native libraries (chosen ABI + stray .so in assets etc.).
	var bins []zipBinary
	for _, zf := range libs {
		bins = append(bins, zipBinary{file: zf, name: path.Base(zf.Name)})
	}
	if len(bins) > b.lim.maxNativeLibs {
		b.indicator(fmt.Sprintf("limit:native_libs_truncated:%d", len(bins)))
		bins = bins[:b.lim.maxNativeLibs]
	}
	for _, zb := range b.pickBinaries(otherBins) {
		if len(bins) >= b.lim.maxNativeLibs {
			break
		}
		b.indicator("hidden_native:" + zb.file.Name)
		bins = append(bins, zb)
	}
	results := make(map[string]*moduleResult)
	var order []string
	javaBridge := make(map[string][]string)
	var onLoads []string
	for _, zb := range bins {
		bi := b.parseZipBinary(zb)
		if bi == nil {
			continue
		}
		mr := b.addBinaryModule(zb.name, zb.file.Name, bi)
		results[zb.name] = mr
		order = append(order, zb.name)
		for k, ids := range mr.javaBridges {
			for _, id := range ids {
				if !containsString(javaBridge[k], id) {
					javaBridge[k] = append(javaBridge[k], id)
				}
			}
		}
		if mr.onLoadID != "" && loadedOrUnknown(loadedLibs, zb.name) {
			onLoads = append(onLoads, mr.onLoadID)
		}
	}

	// 3. Java native declarations <-> JNI bridges.
	declared := make(map[string]bool)
	linkedDynamic, unlinked := 0, 0
	for _, m := range nativeMethods {
		declared[m.key] = true
		summary := "DEX 中声明的 native 方法，经 JNI 静态注册进入原生实现"
		bridgeIDs := javaBridge[m.key]
		if len(bridgeIDs) == 0 {
			// Dynamically registered (RegisterNatives) natives. Without
			// bytecode analysis the best static guess is the JNI_OnLoad of
			// the library whose name shares tokens with the class package
			// (androidx.graphics.path.* -> libandroidx.graphics.path.so), or
			// the only JNI_OnLoad if there is exactly one.
			onLoadBridge := matchOnLoadByName(m.key, onLoads)
			if onLoadBridge == "" || linkedDynamic >= 300 {
				unlinked++
				continue
			}
			linkedDynamic++
			summary = "DEX 中声明的 native 方法，推断经 JNI_OnLoad 中 RegisterNatives 动态注册（按库名/包名匹配，需动态确认）"
			bridgeIDs = []string{onLoadBridge}
		}
		javaID := b.addJavaMethodNode(m.key, m.dexName, summary)
		b.addEdge(m.dexID, javaID, EdgeStatic)
		for _, bridgeID := range bridgeIDs {
			b.addEdge(javaID, bridgeID, EdgeJNI)
		}
	}
	if linkedDynamic > 0 {
		b.indicator(fmt.Sprintf("jni_dynamic_register_inferred:%d", linkedDynamic))
	}
	if unlinked > 0 {
		b.indicator(fmt.Sprintf("jni_dynamic_register_unresolved:%d", unlinked))
	}
	// Java_* exports whose declaring DEX is encrypted/packed: derive the
	// Java side from the symbol itself.
	undeclaredKeys := make([]string, 0, len(javaBridge))
	for key := range javaBridge {
		if !declared[key] {
			undeclaredKeys = append(undeclaredKeys, key)
		}
	}
	sort.Strings(undeclaredKeys)
	for _, key := range undeclaredKeys {
		owner := defaultApp
		if i := strings.LastIndexByte(key, '.'); i > 0 {
			if o, ok := nativeOwner[key[:i]]; ok {
				owner = o
			}
		}
		javaID := b.addJavaMethodNode(key, "", "由 JNI 导出符号反推的 Java native 方法（DEX 中未找到声明，可能被加固/动态加载）")
		b.addEdge(owner, javaID, EdgeStatic)
		for _, bridgeID := range javaBridge[key] {
			b.addEdge(javaID, bridgeID, EdgeJNI)
		}
	}

	// 4. Module reachability: JNI_OnLoad, DT_NEEDED, loadLibrary strings.
	needed := make(map[string]bool)
	for _, name := range order {
		for _, lib := range results[name].libraries {
			if dep, ok := results[path.Base(lib)]; ok && dep.name != name {
				b.addEdge(results[name].moduleID, dep.moduleID, EdgeStatic)
				needed[dep.name] = true
			}
		}
	}
	for _, name := range order {
		mr := results[name]
		hasJava := len(mr.javaBridges) > 0
		if mr.onLoadID != "" {
			b.addEdge(defaultApp, mr.onLoadID, EdgeJNI)
			if !loadedLibs[name] {
				b.g.Merge([]Node{{ID: mr.onLoadID, Meta: map[string]any{
					"static_evidence": []string{"DEX 明文中未找到 loadLibrary 名称（可能加密字符串/反射/壳加载）"}}}}, nil)
			}
			continue
		}
		if hasJava || needed[name] {
			continue
		}
		if loadedLibs[name] {
			b.addEdge(defaultApp, mr.moduleID, EdgeStatic)
		} else {
			b.addEdge(b.entryID, mr.moduleID, EdgeStatic)
		}
	}
	return nil
}

// matchOnLoadByName picks the JNI_OnLoad bridge ("jni:libfoo_bar.so!JNI_OnLoad")
// whose library-name tokens best overlap the Java class name tokens. Returns
// "" when ambiguous.
func matchOnLoadByName(javaKey string, onLoads []string) string {
	if len(onLoads) == 0 {
		return ""
	}
	classTokens := make(map[string]bool)
	for _, t := range splitNameTokens(javaKey) {
		classTokens[t] = true
	}
	best, bestScore, tie := "", 0, false
	for _, id := range onLoads {
		lib := strings.TrimSuffix(strings.TrimPrefix(id, "jni:"), "!JNI_OnLoad")
		lib = strings.TrimSuffix(strings.TrimPrefix(path.Base(lib), "lib"), ".so")
		score := 0
		for _, t := range splitNameTokens(lib) {
			if classTokens[t] {
				score++
			}
		}
		switch {
		case score > bestScore:
			best, bestScore, tie = id, score, false
		case score == bestScore && score > 0:
			tie = true
		}
	}
	if bestScore > 0 && !tie {
		return best
	}
	if len(onLoads) == 1 {
		return onLoads[0]
	}
	return ""
}

var genericNameTokens = map[string]bool{"com": true, "org": true, "net": true, "cn": true, "io": true, "android": true,
	"app": true, "lib": true, "jni": true, "native": true, "so": true, "core": true, "main": true}

func splitNameTokens(s string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == '$' || r == '/'
	}) {
		if len(t) >= 2 && !genericNameTokens[t] {
			out = append(out, t)
		}
	}
	return out
}

func loadedOrUnknown(loaded map[string]bool, name string) bool {
	return len(loaded) == 0 || loaded[name]
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------------------------------------------------------------------------
// Finish: feature flows and result
// ---------------------------------------------------------------------------

const maxAutoFlows = 6

func (b *skeletonBuilder) finish() *ExtractResult {
	res := &ExtractResult{
		Graph:      b.g,
		TargetKind: b.kind,
		Modules:    append([]string{}, b.modules...),
	}
	for s := range b.indicators {
		res.Indicators = append(res.Indicators, s)
	}
	sort.Strings(res.Indicators)
	if len(res.Indicators) > 256 {
		res.Indicators = res.Indicators[:256]
	}
	res.Flows = b.buildFlows()
	return res
}

func (b *skeletonBuilder) buildFlows() []FeatureFlow {
	type candidate struct {
		flow     FeatureFlow
		span     int
		priority int
	}
	var cands []candidate
	for _, bk := range AllBehaviorKinds() {
		sinkID := "sink:" + string(bk)
		if !b.hasNode(sinkID) {
			continue
		}
		paths := b.g.FindPaths(b.entryID, sinkID, 12, 8)
		if len(paths) == 0 {
			continue
		}
		// Prefer the chain that crosses the most layers (entry -> app ->
		// bridge -> native -> sink beats entry -> native -> sink).
		sort.SliceStable(paths, func(i, j int) bool {
			return b.layerSpan(paths[i]) > b.layerSpan(paths[j])
		})
		seen := make(map[string]bool)
		var nodeIDs []string
		for i, p := range paths {
			if i >= 4 {
				break
			}
			for _, id := range p.NodeIDs {
				if !seen[id] {
					seen[id] = true
					nodeIDs = append(nodeIDs, id)
				}
			}
		}
		steps := make([]string, 0, len(paths[0].NodeIDs)+1)
		for i, id := range paths[0].NodeIDs {
			n, _ := b.g.Node(id)
			step := fmt.Sprintf("[%s] %s", layerLabelZH[InferLayer(n)], nodeDisplayName(n))
			if i > 0 {
				step += fmt.Sprintf("（经 %s 边）", paths[0].Edges[i-1].Kind)
			}
			steps = append(steps, step)
		}
		modules := sortedModuleNames(b.sinkAPIs[bk])
		var apis []string
		for _, m := range modules {
			apis = append(apis, b.sinkAPIs[bk][m]...)
		}
		apis = dedupeStrings(apis)
		if len(apis) > 0 {
			steps = append(steps, "[证据] "+strings.Join(capStrings(apis, 10), ", "))
		}
		cands = append(cands, candidate{span: b.layerSpan(paths[0]), priority: behaviorCatalog[bk].priority, flow: FeatureFlow{
			ID:    "flow-" + string(bk),
			Title: fmt.Sprintf("%s链路（%s）", BehaviorLabelZH(bk), strings.Join(capStrings(modules, 3), "、")+moreSuffix(len(modules), 3)),
			Summary: fmt.Sprintf("从入口经 %d 条静态路径到达「%s」Sink，涉及模块：%s；关键证据：%s。该切片为静态推断，需结合动态命中确认。",
				len(paths), BehaviorLabelZH(bk), strings.Join(capStrings(modules, 6), "、"), strings.Join(capStrings(apis, 8), ", ")),
			Category:    string(bk),
			EntryNodeID: b.entryID,
			SinkNodeIDs: []string{sinkID},
			NodeIDs:     nodeIDs,
			Steps:       steps,
		}})
	}
	// Chains that cross into native code are the interesting ones for RE;
	// app-only chains (DEX -> sink) only fill remaining slots.
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].span != cands[j].span {
			return cands[i].span > cands[j].span
		}
		return cands[i].priority < cands[j].priority
	})
	if len(cands) > maxAutoFlows {
		cands = cands[:maxAutoFlows]
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].priority < cands[j].priority })
	flows := make([]FeatureFlow, 0, len(cands))
	for _, c := range cands {
		flows = append(flows, c.flow)
	}
	if len(flows) == 0 && b.entryID != "" {
		// No behavior evidence at all: still return the structural skeleton.
		var ids []string
		for _, n := range b.g.Nodes() {
			ids = append(ids, n.ID)
			if len(ids) >= 24 {
				break
			}
		}
		flows = append(flows, FeatureFlow{
			ID:          "flow-structure",
			Title:       "模块结构骨架",
			Summary:     "未识别到行为 Sink，仅给出入口与模块结构，建议结合反编译或动态跟踪补全。",
			Category:    "structure",
			EntryNodeID: b.entryID,
			NodeIDs:     ids,
			Steps:       []string{"[入口层] " + b.label, fmt.Sprintf("[模块] %s", strings.Join(capStrings(b.modules, 8), "、"))},
		})
	}
	return flows
}

func (b *skeletonBuilder) layerSpan(p PathResult) int {
	seen := make(map[NodeLayer]bool)
	for _, id := range p.NodeIDs {
		if n, ok := b.g.Node(id); ok {
			seen[InferLayer(n)] = true
		}
	}
	return len(seen)
}

func sortedModuleNames(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func moreSuffix(total, shown int) string {
	if total > shown {
		return fmt.Sprintf(" 等 %d 个", total)
	}
	return ""
}
