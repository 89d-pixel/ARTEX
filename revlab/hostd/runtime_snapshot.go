package hostd

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	RuntimeMaxModules = 64
	RuntimeMaxFile    = 32 << 20
	RuntimeMaxTotal   = 128 << 20
)

type RuntimeCaptureRequest struct {
	ID      string `json:"id"`
	TaskID  string `json:"task_id"`
	Package string `json:"package"`
	Consent bool   `json:"consent"`
}

// Schema 1 proves a process instance and base APK digest, not a complete
// installation set or signing identity. Missing fields remain explicit gaps.
type RuntimeProcessIdentity struct {
	Package         string `json:"package"`
	PID             int    `json:"pid"`
	UID             uint64 `json:"uid"`
	StartTicks      string `json:"start_ticks"`
	BootID          string `json:"boot_id"`
	HostEpoch       string `json:"host_epoch"`
	ProcessInstance string `json:"process_instance"`
}
type RuntimeInstallationIdentity struct {
	ABI                   string   `json:"abi,omitempty"`
	Package               string   `json:"package"`
	BaseAPKPath           string   `json:"base_apk_path"`
	BaseAPKSHA256         string   `json:"base_apk_sha256"`
	VersionCode           string   `json:"version_code,omitempty"`
	CertificateSHA256     []string `json:"certificate_sha256,omitempty"`
	InstallationSetSHA256 string   `json:"installation_set_sha256,omitempty"`
	Status                string   `json:"status"`
	Missing               []string `json:"missing"`
}
type RuntimeCapture struct {
	SchemaVersion   int                          `json:"schema_version,omitempty"`
	ProcessIdentity *RuntimeProcessIdentity      `json:"process_identity,omitempty"`
	Installation    *RuntimeInstallationIdentity `json:"installation,omitempty"`
	ID              string                       `json:"id"`
	TaskID          string                       `json:"task_id"`
	DeviceID        string                       `json:"device_id"`
	HostID          string                       `json:"host_id"`
	Package         string                       `json:"package"`
	Modules         []RuntimeModule              `json:"modules"`
	Warnings        []string                     `json:"warnings"`
}

type RuntimeModule struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Path              string `json:"path"`
	Size              int64  `json:"size"`
	Base              string `json:"base,omitempty"`
	SHA256            string `json:"sha256,omitempty"`
	ArtifactRelPath   string `json:"artifact_rel_path,omitempty"`
	Status            string `json:"status"`
	IsNew             bool   `json:"is_new"`
	Error             string `json:"error,omitempty"`
	ComponentTargetID string `json:"component_target_id,omitempty"`
}

var runtimeID = regexp.MustCompile(`^snap-[0-9a-f]{24}$`)
var runtimeDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var runtimeTask = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

func runtimeExt(name string) string {
	switch ext := strings.ToLower(path.Ext(name)); ext {
	case ".apk", ".dex", ".jar", ".so", ".elf":
		return ext
	}
	return ""
}

func (m RuntimeModule) ArtifactPath(id string) string {
	return path.Join("revlab/runtime-snapshots", id, m.SHA256+runtimeExt(m.Name))
}

func validRuntimePath(p string) bool {
	return len(p) <= 1024 && reRemoteAPKPath.MatchString(p) && path.Clean(p) == p && !strings.Contains(p, "..") && runtimeExt(p) != ""
}

func runtimeModuleID(p string) string { return fmt.Sprintf("mod-%x", sha256.Sum256([]byte(p)))[:28] }

// Check the manifest again at the receiving end before any file requests.
func (c RuntimeCapture) Validate(req RuntimeCaptureRequest, hostID, deviceID string) error {
	invalid := errors.New("invalid runtime capture manifest")
	if c.ID != req.ID || !runtimeID.MatchString(c.ID) || c.TaskID != req.TaskID || !runtimeTask.MatchString(c.TaskID) || c.Package != req.Package || c.HostID != hostID || c.DeviceID != deviceID || len(c.Modules) == 0 || len(c.Modules) > RuntimeMaxModules {
		return invalid
	}
	seen := map[string]bool{}
	var total int64
	for _, m := range c.Modules {
		if !validRuntimePath(m.Path) || m.Name != path.Base(m.Path) || m.ID != runtimeModuleID(m.Path) || seen[m.ID] || m.Size < 0 || m.ComponentTargetID != "" || m.IsNew {
			return invalid
		}
		seen[m.ID] = true
		switch m.Status {
		case "captured":
			if m.Size <= 0 || m.Size > RuntimeMaxFile || !runtimeDigest.MatchString(m.SHA256) || m.ArtifactRelPath != m.ArtifactPath(c.ID) || m.Error != "" {
				return invalid
			}
			total += m.Size
			if total > RuntimeMaxTotal {
				return invalid
			}
		case "metadata_only", "unreadable":
			if m.SHA256 != "" || m.ArtifactRelPath != "" || m.Error == "" {
				return invalid
			}
		default:
			return invalid
		}
	}
	return c.validateIdentity()
}

func (p RuntimeProcessIdentity) instanceDigest() string {
	raw, _ := json.Marshal([]any{p.Package, p.PID, p.UID, p.StartTicks, p.BootID, p.HostEpoch})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}
func (c RuntimeCapture) validateIdentity() error {
	bad := errors.New("invalid runtime capture identity")
	if c.SchemaVersion == 0 {
		if c.ProcessIdentity != nil || c.Installation != nil {
			return bad
		}
		return nil // Legacy archive only; new collections use ValidateForCollection.
	}
	if c.SchemaVersion != 1 || c.ProcessIdentity == nil || c.Installation == nil {
		return bad
	}
	p, i := c.ProcessIdentity, c.Installation
	ticks, err := strconv.ParseUint(p.StartTicks, 10, 64)
	epoch, epochErr := time.Parse(time.RFC3339Nano, p.HostEpoch)
	if p.Package != c.Package || p.PID < 2 || p.PID > 2147483647 || p.UID > 4294967295 || p.UID%100000 < 10000 || err != nil || ticks == 0 || strconv.FormatUint(ticks, 10) != p.StartTicks || !runtimeBootID.MatchString(p.BootID) || epochErr != nil || epoch.IsZero() || p.ProcessInstance != p.instanceDigest() {
		return bad
	}
	if i.Package != c.Package || !validRuntimePath(i.BaseAPKPath) || path.Base(i.BaseAPKPath) != "base.apk" || !runtimeDigest.MatchString(i.BaseAPKSHA256) || i.Status != "partial" {
		return bad
	}
	dir := path.Dir(i.BaseAPKPath)
	if !strings.HasPrefix(dir, "/data/app/") || !(path.Base(dir) == c.Package || strings.HasPrefix(path.Base(dir), c.Package+"-")) {
		return bad
	}
	for _, module := range c.Modules {
		if !strings.HasPrefix(module.Path, dir+"/") {
			return bad
		}
	}
	// P0 cannot attest certificates/version/split sets. Do not accept a claim
	// of full identity from an unimplemented capability protocol.
	if i.VersionCode != "" || len(i.CertificateSHA256) != 0 || i.InstallationSetSHA256 != "" || strings.Join(i.Missing, ",") != "version_code,certificate_sha256,installation_set_sha256" {
		return bad
	}
	return nil
}
func (c RuntimeCapture) ValidateForCollection(req RuntimeCaptureRequest, hostID, deviceID string) error {
	if c.SchemaVersion != 1 {
		return errors.New("runtime snapshot identity capability unavailable")
	}
	return c.Validate(req, hostID, deviceID)
}

var runtimeBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// /proc/stat's comm may contain spaces and parentheses; field 22 follows the
// final closing parenthesis, not the second whitespace token.
func runtimeStartTicks(stat, pid string) (string, error) {
	end := strings.LastIndex(stat, ")")
	if end < 0 || !strings.HasPrefix(stat, pid+" (") {
		return "", errors.New("invalid process stat")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return "", errors.New("missing process start ticks")
	}
	n, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || n == 0 {
		return "", errors.New("invalid process start ticks")
	}
	return strconv.FormatUint(n, 10), nil
}

func runtimeFormat(name string, b []byte) bool {
	switch runtimeExt(name) {
	case ".so", ".elf":
		return len(b) >= 52 && bytes.HasPrefix(b, []byte("\x7fELF")) && (b[4] == 1 || b[4] == 2)
	case ".dex":
		return len(b) >= 112 && bytes.HasPrefix(b, []byte("dex\n")) && b[7] == 0
	case ".apk", ".jar":
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return false
		}
		for _, f := range z.File {
			if runtimeExt(name) == ".apk" && f.Name == "AndroidManifest.xml" || runtimeExt(name) == ".jar" && (strings.HasSuffix(f.Name, ".class") || strings.HasSuffix(f.Name, ".dex")) {
				return true
			}
		}
	}
	return false
}

// Descend one directory at a time. Pin each verified directory, including the
// task itself, rather than checking a path and reopening it by absolute name.
func runtimeDir(root string, dir string, create bool) (*os.Root, error) {
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() {
		return nil, errors.New("unsafe runtime root")
	}
	d, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	if pinned, err := d.Stat("."); err != nil || !os.SameFile(rootInfo, pinned) {
		d.Close()
		return nil, errors.New("runtime root changed")
	}
	for _, part := range strings.Split(dir, "/") {
		if part == "" || part == "." || part == ".." || strings.Contains(part, `\`) {
			d.Close()
			return nil, errors.New("unsafe runtime directory")
		}
		if create {
			if err = d.Mkdir(part, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				d.Close()
				return nil, err
			}
		}
		st, e := d.Lstat(part)
		if e != nil || !st.IsDir() {
			d.Close()
			return nil, errors.New("unsafe runtime directory")
		}
		child, e := d.OpenRoot(part)
		d.Close()
		if e != nil {
			return nil, e
		}
		pinned, e := child.Stat(".")
		if e != nil || !os.SameFile(st, pinned) {
			child.Close()
			return nil, errors.New("runtime directory changed")
		}
		d = child
	}
	return d, nil
}

// SaveRuntimeArtifact is shared by hostd and the receiving server. The caller
// supplies a trusted workspace root, never a path supplied by the device.
func SaveRuntimeArtifact(ctx context.Context, root, task, id string, m RuntimeModule, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !runtimeTask.MatchString(task) || !runtimeID.MatchString(id) || int64(len(b)) != m.Size || len(b) > RuntimeMaxFile || fmt.Sprintf("%x", sha256.Sum256(b)) != m.SHA256 || m.ArtifactRelPath != m.ArtifactPath(id) || !runtimeFormat(m.Name, b) {
		return errors.New("invalid runtime binary or SHA-256")
	}
	d, err := runtimeDir(root, path.Join(task, path.Dir(m.ArtifactRelPath)), true)
	if err != nil {
		return err
	}
	defer d.Close()
	name := path.Base(m.ArtifactRelPath)
	f, err := d.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close(), ctx.Err())
	if err != nil {
		_ = d.Remove(name)
	}
	return err
}

// Read through the same pinned directories as the writer. The digest in the
// filename also guards against replacing a regular file between requests.
func (s *Server) serveRuntimeArtifact(w http.ResponseWriter, task, rel string) {
	parts := strings.Split(rel, "/")
	name := path.Base(rel)
	ext := runtimeExt(name)
	digest := strings.TrimSuffix(name, ext)
	if !runtimeTask.MatchString(task) || len(parts) != 4 || !runtimeID.MatchString(parts[2]) || ext == "" || !runtimeDigest.MatchString(digest) {
		writeJSONError(w, 400, "invalid runtime artifact path")
		return
	}
	d, err := runtimeDir(s.cfg.WorkspaceRoot, path.Join(task, path.Dir(rel)), false)
	if err != nil {
		writeJSONError(w, 404, "runtime artifact unavailable")
		return
	}
	defer d.Close()
	st, err := d.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > RuntimeMaxFile {
		writeJSONError(w, 404, "runtime artifact unavailable")
		return
	}
	f, err := d.Open(name)
	if err != nil {
		writeJSONError(w, 404, "runtime artifact unavailable")
		return
	}
	defer f.Close()
	if pinned, err := f.Stat(); err != nil || !os.SameFile(st, pinned) {
		writeJSONError(w, 409, "runtime artifact changed")
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, RuntimeMaxFile+1))
	if err != nil || int64(len(b)) != st.Size() || fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
		writeJSONError(w, 409, "runtime artifact integrity error")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

type runtimeDevice struct {
	s                *Server
	adb, device, pkg string
}

func (d runtimeDevice) query(ctx context.Context, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	res, err := d.s.adbShell(ctx, d.adb, d.device, adbQueryTimeout, args...)
	if err != nil || res.TimedOut || res.Truncated || res.ExitCode != 0 || ctx.Err() != nil {
		return "", errors.New("device query unavailable")
	}
	return strings.TrimSpace(res.Stdout), nil
}

func (d runtimeDevice) app(ctx context.Context, args ...string) (string, error) {
	return d.query(ctx, append([]string{"run-as", d.pkg}, args...)...)
}

type runtimeProcess struct{ pid, uid, instance, install, startTicks, bootID, apk, apkSHA string }

// Only the package's main process is eligible. run-as must grant the app's
// own debug UID; never retry an unsuccessful query under another identity.
func (d runtimeDevice) identify(ctx context.Context) (runtimeProcess, error) {
	var p runtimeProcess
	pid, err := d.query(ctx, "pidof", d.pkg)
	n, e := strconv.ParseUint(pid, 10, 31)
	if err != nil || e != nil || n < 2 {
		return p, errors.New("start a single debuggable application process")
	}
	uid, err := d.app(ctx, "id", "-u")
	u, e := strconv.ParseUint(uid, 10, 32)
	if err != nil || e != nil || u%100000 < 10000 {
		return p, errors.New("application debug access unavailable")
	}
	proc := "/proc/" + pid
	stat, err := d.app(ctx, "stat", "-c", "%u:%i", proc)
	if err != nil || !strings.HasPrefix(stat, uid+":") {
		return p, errors.New("process owner mismatch")
	}
	apk, err := d.s.remoteAPKPath(ctx, d.adb, d.device, d.pkg)
	dir := path.Dir(apk)
	if err != nil || !validRuntimePath(apk) || !strings.HasPrefix(dir, "/data/app/") || !(path.Base(dir) == d.pkg || strings.HasPrefix(path.Base(dir), d.pkg+"-")) {
		return p, errors.New("package install identity unavailable")
	}
	startStat, err := d.app(ctx, "cat", proc+"/stat")
	if err != nil {
		return p, err
	}
	ticks, err := runtimeStartTicks(startStat, pid)
	if err != nil {
		return p, err
	}
	boot, err := d.query(ctx, "cat", "/proc/sys/kernel/random/boot_id")
	if err != nil || !runtimeBootID.MatchString(boot) {
		return p, errors.New("boot identity unavailable")
	}
	hash, err := d.app(ctx, "sha256sum", apk)
	f := strings.Fields(hash)
	if err != nil || len(f) != 2 || !runtimeDigest.MatchString(f[0]) || f[1] != apk {
		return p, errors.New("installed base APK digest unavailable")
	}
	return runtimeProcess{pid: pid, uid: uid, instance: stat, install: dir, startTicks: ticks, bootID: boot, apk: apk, apkSHA: f[0]}, nil
}

type runtimeMapping struct {
	RuntimeModule
	inode string
}

func runtimeMappings(maps, install string) ([]runtimeMapping, bool) {
	seen := map[string]bool{}
	var out []runtimeMapping
	for line := range strings.SplitSeq(maps, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || !validRuntimePath(f[5]) || !strings.HasPrefix(f[5], install+"/") || seen[f[5]] {
			continue
		}
		base, end, ok := strings.Cut(f[0], "-")
		lo, e1 := strconv.ParseUint(base, 16, 64)
		hi, e2 := strconv.ParseUint(end, 16, 64)
		ino, e3 := strconv.ParseUint(f[4], 10, 64)
		if !ok || e1 != nil || e2 != nil || e3 != nil || hi <= lo || ino == 0 {
			continue
		}
		if len(out) == RuntimeMaxModules {
			return out, true
		}
		p := f[5]
		seen[p] = true
		out = append(out, runtimeMapping{RuntimeModule{ID: runtimeModuleID(p), Name: path.Base(p), Path: p, Base: "0x" + base, Status: "unreadable", Error: "mapped file unavailable"}, f[4]})
	}
	return out, false
}

func (d runtimeDevice) read(ctx context.Context, m *runtimeMapping, remaining int64) []byte {
	// The package manager's install tree is not writable by the app. Decline
	// symlinks, replaced mappings, non-regular files and private data paths.
	canonical, err := d.app(ctx, "readlink", "-f", m.Path)
	if err != nil || canonical != m.Path {
		return nil
	}
	stat, err := d.app(ctx, "stat", "-c", "%i:%s:%f", m.Path)
	parts := strings.Split(stat, ":")
	if err != nil || len(parts) != 3 || parts[0] != m.inode {
		return nil
	}
	mode, e := strconv.ParseUint(parts[2], 16, 32)
	size, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || size <= 0 || e != nil || mode&0170000 != 0100000 {
		return nil
	}
	m.Size = size
	if size > RuntimeMaxFile || size > remaining {
		m.Status = "metadata_only"
		m.Error = "capture size limit"
		return nil
	}
	args := []string{"-s", d.device, "exec-out", "run-as", d.pkg, "cat", m.Path}
	var data []byte
	if d.s.cfg.CommandRunner != nil {
		res, err := d.s.runTool(ctx, ToolExecRequest{Binary: d.adb, Args: args, Timeout: 20 * time.Second})
		if err != nil || res.Truncated || res.TimedOut || res.ExitCode != 0 {
			return nil
		}
		data = []byte(res.Stdout)
	} else {
		data, _, err = runCommandRaw(ctx, d.adb, args, 20*time.Second, size)
	}
	if err != nil || int64(len(data)) != size || !runtimeFormat(m.Name, data) {
		return nil
	}
	after, err := d.app(ctx, "stat", "-c", "%i:%s:%f", m.Path)
	if err != nil || after != stat {
		return nil
	}
	return data
}

func (s *Server) handleRuntimeSnapshot(w http.ResponseWriter, r *http.Request) {
	var req RuntimeCaptureRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !req.Consent || !runtimeID.MatchString(req.ID) || !runtimeTask.MatchString(req.TaskID) || validatePackageName(req.Package) != nil {
		writeJSONError(w, 400, "invalid snapshot request or consent")
		return
	}
	device, adb, ok := s.adbForDevice(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	d := runtimeDevice{s, adb, device, req.Package}
	p, err := d.identify(ctx)
	if err != nil {
		writeJSONError(w, 409, err.Error())
		return
	}
	maps, err := d.app(ctx, "cat", "/proc/"+p.pid+"/maps")
	if err != nil {
		writeJSONError(w, 409, "application mappings unreadable")
		return
	}
	entries, truncated := runtimeMappings(maps, p.install)
	if len(entries) == 0 {
		writeJSONError(w, 409, "no mapped package install components")
		return
	}
	result := RuntimeCapture{ID: req.ID, TaskID: req.TaskID, HostID: s.cfg.HostID, DeviceID: device, Package: req.Package, Warnings: []string{"Only mapped package-install files are eligible; private data and anonymous mappings are excluded."}}
	pid, _ := strconv.Atoi(p.pid)
	uid, _ := strconv.ParseUint(p.uid, 10, 64)
	identity := RuntimeProcessIdentity{Package: req.Package, PID: pid, UID: uid, StartTicks: p.startTicks, BootID: p.bootID, HostEpoch: s.startedAt.UTC().Format(time.RFC3339Nano)}
	identity.ProcessInstance = identity.instanceDigest()
	result.SchemaVersion, result.ProcessIdentity = 1, &identity
	result.Installation = &RuntimeInstallationIdentity{Package: req.Package, BaseAPKPath: p.apk, BaseAPKSHA256: p.apkSHA, Status: "partial", Missing: []string{"version_code", "certificate_sha256", "installation_set_sha256"}}
	result.Warnings = append(result.Warnings, "Installation identity is partial: version, signing certificate and split set attestation require a later capability protocol.")
	if truncated {
		result.Warnings = append(result.Warnings, "module count limit reached")
	}
	remaining := int64(RuntimeMaxTotal)
	pending := map[string][]byte{}
	for _, m := range entries {
		if ctx.Err() != nil {
			writeJSONError(w, 408, "snapshot cancelled")
			return
		}
		data := d.read(ctx, &m, remaining)
		if data != nil {
			m.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			m.ArtifactRelPath = m.ArtifactPath(req.ID)
			pending[m.ArtifactRelPath] = data
			remaining -= m.Size
			m.Status = "captured"
			m.Error = ""
		}
		result.Modules = append(result.Modules, m.RuntimeModule)
	}
	if ctx.Err() != nil {
		writeJSONError(w, 408, "snapshot cancelled")
		return
	}
	if after, err := d.identify(ctx); err != nil || after != p {
		writeJSONError(w, 409, "application process changed")
		return
	}
	if err := result.ValidateForCollection(req, s.cfg.HostID, device); err != nil {
		writeJSONError(w, 502, err.Error())
		return
	}
	for _, m := range result.Modules {
		if data := pending[m.ArtifactRelPath]; data != nil {
			if err := SaveRuntimeArtifact(ctx, s.cfg.WorkspaceRoot, req.TaskID, req.ID, m, data); err != nil {
				writeJSONError(w, 500, "cannot save runtime artifact")
				return
			}
			delete(pending, m.ArtifactRelPath)
		}
	}
	writeJSON(w, 200, result)
}
