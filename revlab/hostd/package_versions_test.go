package hostd

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
)

func TestPackagePreflight(t *testing.T) {
	a := PackageAPK{Package: runtimeexp.Package, Version: 1, Certificate: strings.Repeat("a", 64), SHA: strings.Repeat("b", 64), Bytes: 320, ABIs: []string{"arm64-v8a"}}
	const good = "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev 4000000 20000 3980000 1% /data"
	if compatibleAPK(a, a, "arm64-v8a", good) != nil {
		t.Fatal("valid pair blocked")
	}
	for _, fail := range []string{"signer", "downgrade", "abi", "storage", "unknown"} {
		b, df := a, good
		switch fail {
		case "signer":
			b.Certificate = "wrong"
		case "downgrade":
			b.Version = 0
		case "abi":
			b.ABIs = []string{"x86"}
		case "storage":
			df = strings.Replace(good, "3980000", "1", 1)
		case "unknown":
			df = ""
		}
		if compatibleAPK(a, b, "arm64-v8a", df) == nil {
			t.Fatal(fail)
		}
	}
	q := PackageRequest{VersionID: "apk-one", BackupID: "backup-one", TargetSHA: a.SHA, Certificate: a.Certificate}
	b := BackupManifest{ID: q.BackupID, Device: "dev", VersionID: q.VersionID, Complete: true, Files: []PackageAPK{a}}
	b.InstallationSetSHA = runtimeexp.JSONSHA(b.Files)
	if !b.Valid(q, "dev") || b.Valid(q, "other") {
		t.Fatal("backup scope")
	}
	b.Files = append(b.Files, a)
	if b.Valid(q, "dev") {
		t.Fatal("split accepted")
	}
}

func TestPackageIsolatedBuild(t *testing.T) {
	if os.Getenv("ARTEX_P3_OFFLINE_BUILD") != "1" {
		t.Skip("offline Android tools not requested")
	}
	tools, e := packageToolchain()
	if e != nil {
		t.Fatal(e)
	}
	q := PackageRequest{VersionID: "apk-build", TaskID: "1", SourcePatchVersion: runtimeexp.SHA([]byte("isolated-build"))}
	files, e := fixtures.Project(q.SourcePatchVersion)
	if e != nil {
		t.Fatal(e)
	}
	q.TreeSHA = fixtures.TreeSHA(files)
	s := &Server{cfg: Config{WorkspaceRoot: t.TempDir(), CommandRunner: func(ctx context.Context, q ToolExecRequest) (ToolExecResult, error) {
		out, err := runCommand(ctx, q)
		if err != nil || out.ExitCode != 0 {
			t.Logf("fixed task exited with code %d", out.ExitCode)
		}
		return out, err
	}}}
	var r PackageResult
	j := packageJob{s, t.Context(), t.TempDir(), "offline", tools, q, &r}
	if e := j.build(); e == nil || r.Candidate == nil || !strings.Contains(e.Error(), "signature conflict") {
		t.Fatalf("stage=%s err=%v", r.Stage, e)
	}
	q.Certificate = r.Candidate.Certificate
	j.q = q
	j.dir = t.TempDir()
	if err := j.build(); err != nil {
		t.Fatalf("stage=%s err=%v", r.Stage, err)
	}
	t.Logf("tree=%s apk=%s certificate=%s tools=%v", q.TreeSHA, r.Candidate.SHA, r.Candidate.Certificate, r.Toolchain)
	if os.Getenv("ARTEX_P3_ISOLATED_AVD") == "1" {
		testPackageAVD(t, j)
	}
}
