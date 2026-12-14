package hostd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const runtimeTestID = "snap-0123456789abcdef01234567"
const runtimeTestInstall = "/data/app/~~token/com.example.demo-abc"

func TestRuntimeSnapshotDevice(t *testing.T) {
	root := t.TempDir()
	data := "dex\n035\x00" + strings.Repeat("\x00", 104)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mode := ""
	reads := 0
	s, err := NewServer(Config{HostID: "local", Token: "test-token-1234567890123456", WorkspaceRoot: root, Prober: func(context.Context, Config) ProbeResult {
		return ProbeResult{ToolPaths: map[string]string{"adb": "/fake/adb"}}
	}, CommandRunner: func(_ context.Context, req ToolExecRequest) (ToolExecResult, error) {
		var res ToolExecResult
		cmd := strings.Join(req.Args, " ")
		switch strings.TrimPrefix(cmd, "-s emulator-1 ") {
		case "shell pidof com.example.demo":
			res.Stdout = "123"
		case "shell run-as com.example.demo id -u":
			res.Stdout = "10088"
		case "shell run-as com.example.demo stat -c %u:%i /proc/123":
			res.Stdout = "10088:78"
			if mode == "wrong uid" {
				res.Stdout = "10089:78"
			}
		case "shell run-as com.example.demo cat /proc/123/stat":
			res.Stdout = "123 (fixture (main)) S " + strings.Repeat("0 ", 18) + "12345"
		case "shell cat /proc/sys/kernel/random/boot_id":
			res.Stdout = "01234567-89ab-cdef-0123-456789abcdef"
		case "shell run-as com.example.demo sha256sum " + runtimeTestInstall + "/base.apk":
			res.Stdout = strings.Repeat("a", 64) + "  " + runtimeTestInstall + "/base.apk"
		case "shell pm path com.example.demo":
			res.Stdout = "package:" + runtimeTestInstall + "/base.apk"
		case "shell run-as com.example.demo cat /proc/123/maps":
			res.Stdout = "1000-2000 r--p 0 08:00 1 " + runtimeTestInstall + "/a.dex\n2000-3000 r-xp 0 08:00 1 " + runtimeTestInstall + "/a.dex\n3000-4000 r-xp 0 08:00 2 " + runtimeTestInstall + "/b.so\n4000-5000 r--p 0 08:00 3 /data/data/com.example.demo/secret.dex\n5000-6000 r--p 0 08:00 4 " + runtimeTestInstall + "/../other/base.apk"
		case "shell run-as com.example.demo readlink -f " + runtimeTestInstall + "/a.dex":
			res.Stdout = runtimeTestInstall + "/a.dex"
		case "shell run-as com.example.demo readlink -f " + runtimeTestInstall + "/b.so":
			res.ExitCode = 1
		case "shell run-as com.example.demo stat -c %i:%s:%f " + runtimeTestInstall + "/a.dex":
			res.Stdout = "1:112:81a4"
			if mode == "oversize" {
				res.Stdout = "1:33554433:81a4"
			}
		case "exec-out run-as com.example.demo cat " + runtimeTestInstall + "/a.dex":
			reads++
			res.Stdout = data
			if mode == "cancel" {
				cancel()
				return ToolExecResult{}, context.Canceled
			}
		default:
			t.Fatalf("unexpected command %q", cmd)
		}
		return res, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	req := RuntimeCaptureRequest{ID: runtimeTestID, TaskID: "123", Package: "com.example.demo", Consent: true}
	capture := func() *httptest.ResponseRecorder {
		body, _ := json.Marshal(req)
		r := httptest.NewRequestWithContext(ctx, "POST", "/v1/devices/emulator-1/runtime-snapshots", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer test-token-1234567890123456")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	w := capture()
	var result RuntimeCapture
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Validate(req, "local", "emulator-1") != nil || len(result.Modules) != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	m := result.Modules[0]
	if m.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(data))) || m.Status != "captured" || result.Modules[1].Status != "unreadable" {
		t.Fatal(result.Modules)
	}
	file := filepath.Join(root, "123", m.ArtifactRelPath)
	get := httptest.NewRequest("GET", "/v1/workspace/file?task_id=123&rel_path="+m.ArtifactRelPath, nil)
	get.Header.Set("Authorization", "Bearer test-token-1234567890123456")
	download := httptest.NewRecorder()
	s.Handler().ServeHTTP(download, get)
	if download.Code != 200 || download.Body.String() != data {
		t.Fatalf("download: %d %s", download.Code, download.Body)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != data {
		t.Fatal(err)
	}
	if err := SaveRuntimeArtifact(ctx, root, "123", req.ID, m, []byte(data)); err == nil {
		t.Fatal("overwrote existing file")
	}
	mode = "wrong uid"
	if w = capture(); w.Code != 409 {
		t.Fatal(w.Code)
	}
	mode = "oversize"
	if w = capture(); w.Code != 200 || !strings.Contains(w.Body.String(), "metadata_only") || reads != 1 {
		t.Fatal(w.Body)
	}
	mode = "cancel"
	if w = capture(); w.Code != 408 {
		t.Fatal(w.Code)
	}
}

func TestRuntimeSnapshotIdentityCompatibility(t *testing.T) {
	req := RuntimeCaptureRequest{ID: runtimeTestID, TaskID: "42", Package: "com.example.demo", Consent: true}
	file := runtimeTestInstall + "/a.dex"
	c := RuntimeCapture{ID: req.ID, TaskID: req.TaskID, Package: req.Package, HostID: "local", DeviceID: "dev", Modules: []RuntimeModule{{ID: runtimeModuleID(file), Name: "a.dex", Path: file, Status: "unreadable", Error: "not readable"}}}
	if err := c.Validate(req, "local", "dev"); err != nil {
		t.Fatal("legacy read", err)
	}
	if c.ValidateForCollection(req, "local", "dev") == nil {
		t.Fatal("legacy manifest accepted as new identity")
	}
	c.SchemaVersion = 1
	c.ProcessIdentity = &RuntimeProcessIdentity{Package: req.Package, PID: 123, UID: 10088, StartTicks: "12345", BootID: "01234567-89ab-cdef-0123-456789abcdef", HostEpoch: time.Now().UTC().Format(time.RFC3339Nano)}
	c.ProcessIdentity.ProcessInstance = c.ProcessIdentity.instanceDigest()
	c.Installation = &RuntimeInstallationIdentity{Package: req.Package, BaseAPKPath: runtimeTestInstall + "/base.apk", BaseAPKSHA256: strings.Repeat("a", 64), Status: "partial", Missing: []string{"version_code", "certificate_sha256", "installation_set_sha256"}}
	if err := c.ValidateForCollection(req, "local", "dev"); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*RuntimeCapture){
		func(c *RuntimeCapture) { c.SchemaVersion = 2 },
		func(c *RuntimeCapture) { c.ProcessIdentity = nil },
		func(c *RuntimeCapture) { c.ProcessIdentity.PID++ },
		func(c *RuntimeCapture) { c.ProcessIdentity.StartTicks = "0" },
		func(c *RuntimeCapture) { c.ProcessIdentity.BootID = "unknown" },
		func(c *RuntimeCapture) { c.ProcessIdentity.HostEpoch = "bad" },
		func(c *RuntimeCapture) { c.Installation.BaseAPKSHA256 = "bad" },
		func(c *RuntimeCapture) { c.Installation.Package = "com.other.app" },
		func(c *RuntimeCapture) { c.Installation.BaseAPKPath = "/data/app/com.other.app-abc/base.apk" },
		func(c *RuntimeCapture) { c.Installation.Status = "verified" },
		func(c *RuntimeCapture) { c.Installation.Missing = nil },
	} {
		raw, _ := json.Marshal(c)
		var changed RuntimeCapture
		_ = json.Unmarshal(raw, &changed)
		mutate(&changed)
		if changed.ValidateForCollection(req, "local", "dev") == nil {
			t.Fatalf("invalid identity accepted %+v", changed)
		}
	}
	for _, stat := range []string{"123 (truncated)", "124 (wrong) S " + strings.Repeat("0 ", 18) + "12345", "123 (test) S " + strings.Repeat("0 ", 19)} {
		if _, err := runtimeStartTicks(stat, "123"); err == nil {
			t.Fatal("invalid stat accepted", stat)
		}
	}
}

func TestRuntimeSnapshotEscapeAndLimits(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	if err := os.Symlink(out, filepath.Join(root, "42")); err != nil {
		t.Skip(err)
	}
	b := append([]byte("dex\n035\x00"), make([]byte, 104)...)
	m := RuntimeModule{Path: runtimeTestInstall + "/a.dex", Name: "a.dex", Size: 112, SHA256: fmt.Sprintf("%x", sha256.Sum256(b)), Status: "captured"}
	m.ID = runtimeModuleID(m.Path)
	m.ArtifactRelPath = m.ArtifactPath(runtimeTestID)
	if SaveRuntimeArtifact(t.Context(), root, "42", runtimeTestID, m, b) == nil {
		t.Fatal("followed task symlink")
	}
	if files, _ := os.ReadDir(out); len(files) != 0 {
		t.Fatal("outside write")
	}
	req := RuntimeCaptureRequest{ID: runtimeTestID, TaskID: "42", Package: "com.example.demo", Consent: true}
	c := RuntimeCapture{ID: req.ID, TaskID: req.TaskID, Package: req.Package, HostID: "local", DeviceID: "dev"}
	var maps strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&maps, "1000-2000 r--p 0 08:00 1 %s/%d.dex\n", runtimeTestInstall, i)
		if i < 5 {
			m.Path = fmt.Sprintf("%s/%d.dex", runtimeTestInstall, i)
			m.Name = filepath.Base(m.Path)
			m.ID = runtimeModuleID(m.Path)
			m.Size = RuntimeMaxFile
			c.Modules = append(c.Modules, m)
		}
	}
	if rows, truncated := runtimeMappings(maps.String(), runtimeTestInstall); len(rows) != 64 || !truncated {
		t.Fatal("module cap")
	}
	if c.Validate(req, "local", "dev") == nil {
		t.Fatal("total cap")
	}
	c.Modules = c.Modules[:4]
	if err := c.Validate(req, "local", "dev"); err != nil {
		t.Fatal(err)
	}
	c.Modules[0].ArtifactRelPath = "../bad.dex"
	if c.Validate(req, "local", "dev") == nil {
		t.Fatal("escape")
	}
}
