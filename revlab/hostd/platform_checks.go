package hostd

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

//go:embed fixtures/UnidbgCheck.java
var unidbgSource []byte

const NativeCheckArg = "--revlab-owned-fixture-v1"
const fixtureName = "revlab.native.selfcheck"

// NativeFixtureMain is a fixed child protocol, not a process selector. Its only
// input is an EOF from the parent, and it never opens a socket or a user file.
func NativeFixtureMain() error {
	out := json.NewEncoder(os.Stdout)
	if err := out.Encode(fixtureHello{PID: os.Getpid(), Started: time.Now().UTC()}); err != nil {
		return err
	}
	for i := 1; i <= 3; i++ {
		if err := out.Encode(FixtureEvent{Sequence: i, Value: i * i, At: time.Now().UTC()}); err != nil {
			return err
		}
	}
	var b [1]byte
	if n, err := os.Stdin.Read(b[:]); n != 0 || err != io.EOF {
		return errors.New("expected end of observation")
	}
	return out.Encode("stopped")
}

type fixtureHello struct {
	PID     int
	Started time.Time
}
type FixtureEvent struct {
	Sequence int       `json:"sequence"`
	Value    int       `json:"value"`
	At       time.Time `json:"at"`
}
type FixtureRun struct {
	Identity  RuntimeProcessIdentity `json:"identity"`
	Events    []FixtureEvent         `json:"events"`
	StoppedAt time.Time              `json:"stopped_at"`
}
type PlatformCheck struct {
	Adapter        string       `json:"adapter"`
	Plane          string       `json:"execution_plane"`
	Status         string       `json:"status"`
	Reason         string       `json:"reason"`
	DeviceEvidence bool         `json:"device_evidence"`
	SHA            string       `json:"fixture_sha256,omitempty"`
	Runs           []FixtureRun `json:"runs,omitempty"`
}

func (c PlatformCheck) Valid(adapter string) bool {
	if c.Adapter != adapter || c.DeviceEvidence {
		return false
	}
	if c.Status != "completed" {
		return c.SHA == "" && len(c.Runs) == 0 && ((adapter == "ios" && c.Plane == "device" && c.Status == "not_run" && (c.Reason == "no_device" || c.Reason == "identity_unavailable" || c.Reason == "tool_missing")) || (adapter == "unidbg" && c.Plane == "emulated" && c.Status == "unsupported" && c.Reason == "runtime_unconfigured") || (adapter == "native" && c.Plane == "fixture" && c.Status == "unsupported" && c.Reason == "fixture_disabled"))
	}
	if adapter == "unidbg" {
		return c.Plane == "emulated" && len(c.Runs) == 0 && c.Reason == "arm64_closed" && c.SHA == fmt.Sprintf("%x", sha256.Sum256(unidbgSource))
	}
	raw, err := hex.DecodeString(c.SHA)
	if adapter != "native" || c.Plane != "fixture" || c.Reason != "baseline_retested" || err != nil || len(raw) != 32 || len(c.Runs) != 2 {
		return false
	}
	var last time.Time
	for _, r := range c.Runs {
		p := r.Identity
		start, err := time.Parse(time.RFC3339Nano, p.StartTicks)
		epoch, e := time.Parse(time.RFC3339Nano, p.HostEpoch)
		if err != nil || e != nil || epoch.IsZero() || start.Before(epoch) || !start.After(last) || p.HostEpoch != c.Runs[0].Identity.HostEpoch || p.PID <= 0 || p.Package != fixtureName || p.ProcessInstance != p.instanceDigest() || len(r.Events) != 3 {
			return false
		}
		last = start
		for i, v := range r.Events {
			if v.Sequence != i+1 || v.Value != v.Sequence*v.Sequence || v.At.Before(last) {
				return false
			}
			last = v.At
		}
		if r.StoppedAt.Before(last) {
			return false
		}
		last = r.StoppedAt
	}
	return c.Runs[0].Identity.ProcessInstance != c.Runs[1].Identity.ProcessInstance
}

func runOwnedFixture(ctx context.Context, exe, epoch string) (FixtureRun, error) {
	var r FixtureRun
	cmd := exec.CommandContext(ctx, exe, NativeCheckArg)
	in, err := cmd.StdinPipe()
	if err != nil {
		return r, err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return r, err
	}
	defer out.Close()
	if err = cmd.Start(); err != nil {
		return r, err
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	d := json.NewDecoder(io.LimitReader(out, 4096))
	d.DisallowUnknownFields()
	var hello fixtureHello
	if d.Decode(&hello) != nil || hello.PID != cmd.Process.Pid || hello.Started.IsZero() {
		return r, errors.New("fixture identity mismatch")
	}
	p := RuntimeProcessIdentity{Package: fixtureName, PID: hello.PID, HostEpoch: epoch, StartTicks: hello.Started.UTC().Format(time.RFC3339Nano)}
	// Only this child is observed; it inherits our uid. The host epoch is
	// always recorded even where the OS has no readable boot identifier.
	if uid := os.Getuid(); uid >= 0 {
		p.UID = uint64(uid)
	}
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
			p.BootID = strings.TrimSpace(string(raw))
		}
	}
	p.ProcessInstance = p.instanceDigest()
	r.Identity = p
	for i := 0; i < 3; i++ {
		var v FixtureEvent
		if err = d.Decode(&v); err != nil {
			return r, err
		}
		r.Events = append(r.Events, v)
	}
	if err = in.Close(); err != nil {
		return r, err
	}
	var ack string
	if d.Decode(&ack) != nil || ack != "stopped" || d.Decode(new(any)) != io.EOF {
		return r, errors.New("stop not acknowledged")
	}
	if err = cmd.Wait(); err != nil {
		return r, err
	}
	r.StoppedAt = time.Now().UTC()
	return r, nil
}

func selfDigest(exe string) (string, error) {
	f, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) nativeCheck(ctx context.Context) (PlatformCheck, error) {
	c := PlatformCheck{Adapter: "native", Plane: "fixture", Status: "unsupported", Reason: "fixture_disabled"}
	if !s.cfg.OwnedNativeCheck || runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return c, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return c, err
	}
	sha, err := selfDigest(exe)
	if err != nil {
		return c, err
	}
	for i := 0; i < 2; i++ {
		v, err := runOwnedFixture(ctx, exe, s.startedAt.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return c, err
		}
		c.Runs = append(c.Runs, v)
		if after, err := selfDigest(exe); err != nil || after != sha {
			return c, errors.New("fixture changed")
		}
	}
	c.SHA = sha
	c.Status = "completed"
	c.Reason = "baseline_retested"
	return c, nil
}

func unidbgRuntime() (string, string) {
	cp := os.Getenv("REVLAB_UNIDBG_CHECK_CLASSPATH")
	if cp == "" {
		return "", ""
	}
	for _, p := range filepath.SplitList(cp) {
		if !filepath.IsAbs(p) || filepath.Ext(p) != ".jar" {
			return "", ""
		}
		st, e := os.Stat(p)
		if e != nil || !st.Mode().IsRegular() {
			return "", ""
		}
	}
	java, err := exec.LookPath("java")
	if err != nil {
		return "", ""
	}
	return java, cp
}
func unidbgCheck(ctx context.Context) (PlatformCheck, error) {
	c := PlatformCheck{Adapter: "unidbg", Plane: "emulated", Status: "unsupported", Reason: "runtime_unconfigured"}
	java, cp := unidbgRuntime()
	if java == "" {
		return c, nil
	}
	dir, err := os.MkdirTemp("", "revlab-unidbg-*")
	if err != nil {
		return c, err
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "UnidbgCheck.java")
	if err = os.WriteFile(src, unidbgSource, 0600); err != nil {
		return c, err
	}
	cmd := exec.CommandContext(ctx, java, "-Xmx192m", "-Djava.io.tmpdir="+dir, "-Duser.home="+dir, "-cp", cp, src)
	cmd.Dir = dir
	configureProcessTree(cmd)
	data, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(data)) != "revlab-unidbg-arm64-closed-v1" {
		return c, errors.New("unidbg self-check failed")
	}
	c.Status = "completed"
	c.Reason = "arm64_closed"
	c.SHA = fmt.Sprintf("%x", sha256.Sum256(unidbgSource))
	return c, nil
}

func (s *Server) platformChecks() map[string]bool {
	java, _ := unidbgRuntime()
	return map[string]bool{"native": s.cfg.OwnedNativeCheck && (runtime.GOOS == "darwin" || runtime.GOOS == "linux"), "unidbg": java != "", "ios": false}
}
func (s *Server) handlePlatformCheck(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("adapter")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), []byte("{}")) || r.URL.RawQuery != "" {
		writeJSONError(w, 400, "expected empty object")
		return
	}
	if !s.platformCheckBusy.CompareAndSwap(false, true) {
		writeJSONError(w, 409, "check in progress")
		return
	}
	defer s.platformCheckBusy.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var c PlatformCheck
	switch id {
	case "native":
		c, err = s.nativeCheck(ctx)
	case "unidbg":
		c, err = unidbgCheck(ctx)
	case "ios":
		m := BuildCapabilityMatrix(s.Snapshot()).PlatformAdapters
		c = PlatformCheck{Adapter: id, Plane: "device", Status: "not_run", Reason: "no_device"}
		if m.IOSOnline {
			c.Reason = "tool_missing"
			if slices.Contains(m.Tools, "pymobiledevice3") && slices.Contains(m.Tools, "frida_python") {
				c.Reason = "identity_unavailable"
			}
		}
	default:
		writeJSONError(w, 404, "unknown check")
		return
	}
	if err != nil || !c.Valid(id) {
		writeJSONError(w, 502, "incomplete self-check; no verdict")
		return
	}
	writeJSON(w, 200, c)
}
