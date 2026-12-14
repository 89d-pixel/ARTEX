package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

func TestPackageSplitAVD(t *testing.T) {
	if os.Getenv("ARTEX_P4_SPLIT_BUILD") != "1" {
		t.Skip("offline split build not requested")
	}
	tools, e := packageToolchain()
	if e != nil {
		t.Fatal(e)
	}
	s := &Server{cfg: Config{WorkspaceRoot: t.TempDir(), CommandRunner: func(ctx context.Context, req ToolExecRequest) (ToolExecResult, error) {
		out, err := runCommand(ctx, req)
		if (err != nil || out.ExitCode != 0) && filepath.Base(req.Binary) != "adb" {
			t.Logf("%s: exit %d", filepath.Base(req.Binary), out.ExitCode)
		}
		return out, err
	}}}
	keytool := exec.CommandContext(t.Context(), filepath.Join(filepath.Dir(tools.java), "keytool"), "-exportcert", "-keystore", tools.key, "-alias", "androiddebugkey")
	keytool.Stdin = strings.NewReader("android\n")
	cert, err := keytool.Output()
	if err != nil || len(cert) == 0 {
		t.Fatal("debug certificate unavailable", err)
	}
	q := PackageRequest{Protocol: 1, Profile: fixtures.SplitProfile, TaskID: "1", VersionID: "apk-seed", ApprovalID: "approval-avd", OperationID: "op-build", Action: "build", Certificate: runtimeexp.SHA(cert)}
	// This bootstrap produces the original registered fixture, not a deployment.
	build := func(seed string) packageJob {
		q.SourcePatchVersion = runtimeexp.SHA([]byte(seed))
		files, e := fixtures.ProfileProject(q.SourcePatchVersion, q.Profile)
		if e != nil {
			t.Fatal(e)
		}
		q.TreeSHA = fixtures.TreeSHA(files)
		j := packageJob{s, t.Context(), t.TempDir(), "offline", tools, q, &PackageResult{}}
		e = j.build()
		if e != nil || j.result.Stage != "ready" {
			t.Fatalf("%s: %v", j.result.Stage, e)
		}
		return j
	}
	original := build("p4-original")
	q.OriginalSet = original.result.CandidateSet
	q.VersionID = "apk-split"
	q.TargetSHA = q.OriginalSet.Base.SHA
	f := runtimeexp.Fixture{ID: "p4-split", Package: runtimeexp.Package, SourceSHA256: q.TreeSHA, BuildStatus: "compiled", InstallationSet: q.OriginalSet}
	f.APK.SHA256 = q.TargetSHA
	f.APK.CertificateSHA256 = q.OriginalSet.Certificates
	raw, _ := json.MarshalIndent(f, "", "  ")
	dir := t.TempDir()
	if output := os.Getenv("ARTEX_P4_FIXTURE_OUT"); output != "" {
		if !filepath.IsAbs(output) || os.Mkdir(output, 0700) != nil {
			t.Fatal("output must be a new absolute directory")
		}
		dir = output
	}
	for i, m := range q.OriginalSet.Files() {
		data, e := os.ReadFile(filepath.Join(original.dir, partFile("candidate", i)))
		name := "base.apk"
		if i > 0 {
			name = "split_" + m.Split + ".apk"
		}
		if e != nil || runtimeexp.SHA(data) != m.SHA || os.WriteFile(filepath.Join(dir, name), data, 0600) != nil {
			t.Fatal("invalid seed")
		}
	}
	path := filepath.Join(dir, "split-manifest.json")
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("manifest write failed")
	}
	registry, e := runtimeexp.Load(path)
	if e != nil || !q.valid(registry) {
		t.Fatal("registration failed", e)
	}
	s.fridaRuns.fixtures = registry
	bad := q
	bad.Profile, bad.OriginalSet = fixtures.Profile, nil
	if bad.valid(registry) {
		t.Fatal("split registration downgraded to single APK")
	}
	candidate := build("p4-candidate")
	q.CandidateSet = candidate.result.CandidateSet
	q.CandidateSHA = q.CandidateSet.Base.SHA
	if !q.CandidateSet.CandidateFor(q.OriginalSet) {
		t.Fatal("invalid candidate")
	}
	t.Logf("tree=%s cert=%s", q.TreeSHA, q.Certificate)
	if os.Getenv("ARTEX_P4_ISOLATED_AVD") != "1" {
		return
	}
	candidate.dir = dir
	withPackageAVD(t, candidate, func(t *testing.T, j packageJob) {
		cap := s.packageCapabilities()
		if cap["split"] != true || cap["split_profile"] != q.Profile || !slices.Equal(cap["split_set_sha256"].([]string), []string{q.OriginalSet.SHA}) {
			t.Fatal("no split capability", cap)
		}
		if out, e := j.adb("shell", "pm", "list", "packages", runtimeexp.Package); e != nil || slicesContainsPackage(out) {
			t.Fatalf("isolated AVD must have no installed fixture: %s", out)
		}
		if out, e := j.adb("install-multiple", "base.apk", "split_config.en.apk", "split_config.fr.apk"); e != nil || !strings.Contains(out, "Success") {
			t.Fatal("seed failed", out, e)
		}
		defer func() {
			out, e := j.adb("uninstall", runtimeexp.Package)
			list, e2 := j.adb("shell", "pm", "list", "packages", runtimeexp.Package)
			if e != nil || e2 != nil || !strings.Contains(out, "Success") || slicesContainsPackage(list) {
				t.Error("test package cleanup failed")
			} else {
				t.Log("test package absent after cleanup")
			}
		}()
		q.BackupID = "backup-split"
		q.ExpectedSHA = q.OriginalSet.SHA
		for _, action := range []string{"backup", "install", "verify", "rollback"} {
			q.Action = action
			q.OperationID = "op-" + action
			if action == "verify" || action == "rollback" {
				q.ExpectedSHA = q.CandidateSet.SHA
			}
			if !q.valid(registry) {
				t.Fatal("invalid request", action)
			}
			wire, _ := json.Marshal(q)
			req := httptest.NewRequestWithContext(t.Context(), "POST", "/v1/devices/"+j.device+"/package-versions", bytes.NewReader(wire))
			req.SetPathValue("id", j.device)
			res := httptest.NewRecorder()
			s.handlePackageVersions(res, req)
			var receipt PackageResult
			stage := map[string]string{"backup": "backed_up", "install": "installed_unverified", "verify": "verified", "rollback": "rolled_back"}[action]
			if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &receipt) != nil || receipt.Stage != stage || receipt.Error != "" || receipt.RequestSHA != runtimeexp.JSONSHA(q) || receipt.OperationID != q.OperationID || receipt.Device != j.device || receipt.Attempted != (action == "install" || action == "rollback") {
				t.Fatalf("%s: %d %s", action, res.Code, res.Body.String())
			}
			if action == "backup" && (receipt.Backup == nil || !receipt.Backup.Valid(q, j.device)) {
				t.Fatal("incomplete backup receipt")
			}
			current := receipt.CurrentSet
			want := q.CandidateSet
			if action == "backup" || action == "rollback" {
				want = q.OriginalSet
			}
			if !current.Matches(want) || receipt.CurrentSHA != want.SHA {
				t.Fatal("identity mismatch", action)
			}
			t.Logf("%s %s set=%s base=%s en=%s fr=%s", j.device, receipt.Stage, current.SHA, current.Base.SHA, current.Splits[0].SHA, current.Splits[1].SHA)
		}
	})
}

func slicesContainsPackage(list string) bool {
	for _, line := range strings.Split(list, "\n") {
		if line == "package:"+runtimeexp.Package {
			return true
		}
	}
	return false
}

func TestPackageSplitPaths(t *testing.T) {
	const dir = "package:/data/app/~~dir/fixture-123/"
	base, en, fr := dir+"base.apk", dir+"split_config.en.apk", dir+"split_config.fr.apk"
	if _, e := setPaths(strings.Join([]string{base, en, fr}, "\n")); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]string{{base}, {base, en}, {base, en, en}, {base, fr, en}, {base, en, fr, fr}, {base, en, strings.Replace(fr, "fixture", "other", 1)}} {
		if _, e := setPaths(strings.Join(bad, "\n")); e == nil {
			t.Fatal(bad)
		}
	}
}
