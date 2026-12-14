package server

import (
	"archive/zip"
	"bytes"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

func TestPackageStateMachine(t *testing.T) {
	a, b := runtimeexp.SHA([]byte("original")), runtimeexp.SHA([]byte("candidate"))
	v := packageVersion{ID: "apk-one", TargetSHA: a, CandidateSHA: b, InstalledSHA: a, State: "backed_up"}
	v.Approval = &packageApproval{"approval-id", "install", "operator", time.Now().Add(time.Minute)}
	if _, e := v.start("install", "operator", packageChange{Expected: a, Approval: "approval-id"}); e == nil {
		t.Fatal("install without backup")
	}
	q := hostd.PackageRequest{Action: "install"}
	r := hostd.PackageResult{Stage: "installed_unverified", Attempted: true, CurrentSHA: a}
	if v.finish(q, r) || v.State != "rollback_required" {
		t.Fatal("adb success alone accepted")
	}
	r.CurrentSHA = b
	if v.finish(q, r) || v.State != "installed_unverified" || !v.allowed("verify") {
		t.Fatal(v.State)
	}
	q.Action = "verify"
	r.Stage = "verified"
	if v.finish(q, r) || v.State != "verified" || !v.allowed("rollback") {
		t.Fatal(v.State)
	}
	q.Action = "rollback"
	r.Stage = "rolled_back"
	if v.finish(q, r) || v.State != "rollback_failed" || v.allowed("install") {
		t.Fatal("lost lease")
	}
	r.CurrentSHA = a
	if !v.finish(q, r) || v.State != "rolled_back" {
		t.Fatal(v.State)
	}
}
func TestPackageSplitFailedReceiptsKeepLease(t *testing.T) {
	cert := runtimeexp.SHA([]byte("cert"))
	original, next := mockPackageSet(runtimeexp.SHA([]byte("base")), cert), mockPackageSet(runtimeexp.SHA([]byte("next")), cert)
	for _, tc := range []struct{ action, stage, state string }{{"backup", "backed_up", "failed"}, {"install", "preflight", "failed"}, {"install", "installed_unverified", "rollback_required"}, {"verify", "verified", "rollback_required"}, {"rollback", "rolled_back", "rollback_failed"}} {
		v := packageVersion{Profile: fixtures.SplitProfile, OriginalSet: original, CandidateSet: next, Signature: cert, TargetSHA: original.Base.SHA, CandidateSHA: next.Base.SHA}
		want := next
		if tc.action == "rollback" || tc.action == "backup" {
			want = original
		}
		r := hostd.PackageResult{Stage: tc.stage, CurrentSHA: want.SHA, Attempted: tc.stage != "preflight"}
		if v.finish(hostd.PackageRequest{Action: tc.action}, r) || v.Result == nil || v.State != tc.state || v.InstalledSHA != "" {
			t.Fatal(tc, v.State)
		}
	}
}

func TestPackageReconstructionArchive(t *testing.T) {
	files, e := fixtures.Project(runtimeexp.SHA([]byte("fixture")))
	if e != nil {
		t.Fatal(e)
	}
	m := reconstructionManifest{Tree: fixtures.TreeSHA(files), Status: "not_run", Missing: []string{"TODO function"}}
	b, e := reconstructionZip(m, files)
	if e != nil {
		t.Fatal(e)
	}
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"app/src/main/AndroidManifest.xml", "app/src/main/res/values/ids.xml", "app/build.gradle", "app/gradle.lockfile", "tests/BuildTest.java", "README.md", "TODO.txt", "reconstruction-manifest.json"} {
		if _, e = z.Open(name); e != nil {
			t.Fatal(name, e)
		}
	}
	if _, e := fixtures.Project("/tmp/untrusted"); e == nil {
		t.Fatal("untrusted patch")
	}
}
