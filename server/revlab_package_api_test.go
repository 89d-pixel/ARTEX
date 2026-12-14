package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/fixtures"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	"github.com/Autumn-27/artex/revlab/store"
)

func TestPackageMuxLifecycle(t *testing.T) {
	t.Run("single", func(t *testing.T) { testPackageMux(t, false) })
	t.Run("split", func(t *testing.T) { testPackageMux(t, true) })
}

func mockPackageSet(base, cert string) *runtimeexp.InstallationSet {
	m := runtimeexp.PackageAPK{Package: runtimeexp.Package, Version: 1, Certificate: cert, SHA: base, Bytes: 512, ABIs: []string{"arm64-v8a", "x86_64"}, Config: "base"}
	s := &runtimeexp.InstallationSet{Package: m.Package, Version: 1, Certificates: []string{cert}, Base: m}
	for _, lang := range []string{"en", "fr"} {
		m.Config, m.Split, m.ABIs, m.SHA = lang, "config."+lang, []string{}, runtimeexp.SHA([]byte(base+lang))
		s.Splits = append(s.Splits, m)
	}
	s.SHA = s.Digest()
	return s
}

func testPackageMux(t *testing.T, split bool) {
	rs, _, target := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	ctx := t.Context()
	base := "/api/revlab/targets/" + target
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Owned fixture build", Strategy: "static", Key: "p3"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	bindRuntimeTestTarget(t, rs, target, "local", "dev", runtimeexp.Package)
	scope := RuntimeScopeInput{ProjectID: "p1", RunID: run.ID, HostID: "local", DeviceID: "dev", Package: runtimeexp.Package, Branch: "test"}
	tr, _, e := svc.store.GetTargetByID(ctx, target)
	t.Logf("sample task=%d, run task=%s", tr.TaskID, run.TaskID)
	if e != nil {
		t.Fatal(e)
	}
	cert := strings.Repeat("c", 64)
	candidate := runtimeexp.SHA([]byte("candidate"))
	selector := runtimeexp.Catalog()["score_delta_java"]
	raw, _ := json.Marshal(map[string]any{"fixture_id": "fixture-test", "package": runtimeexp.Package, "build_status": "compiled", "source_sha256": strings.Repeat("a", 64), "apk": map[string]any{"sha256": tr.SHA256, "certificate_sha256": []string{cert}}, "runtime_targets": map[string]runtimeexp.Target{selector.Key: selector}})
	original, next := mockPackageSet(tr.SHA256, cert), mockPackageSet(candidate, cert)
	profile := fixtures.Profile
	if split {
		profile = fixtures.SplitProfile
		var f runtimeexp.Fixture
		if json.Unmarshal(raw, &f) != nil {
			t.Fatal("fixture")
		}
		f.Targets = nil
		f.InstallationSet = original
		raw, _ = json.Marshal(f)
	}
	manifest := filepath.Join(t.TempDir(), "mock.json")
	if e = os.WriteFile(manifest, raw, 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS", manifest)
	var calls atomic.Int32
	var supported atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/capabilities" {
			cap := map[string]any{"protocol": 1, "available": true, "profile": fixtures.Profile}
			if supported.Load() {
				cap["split"] = true
				cap["split_profile"] = profile
				cap["split_order"] = []string{"base", "config.en", "config.fr"}
				cap["split_package"] = runtimeexp.Package
				cap["split_set_sha256"] = []string{original.SHA}
			}
			writeJSON(w, 200, map[string]any{"package_versions_v1": cap})
			return
		}
		if r.URL.Path != "/v1/devices/dev/package-versions" {
			w.WriteHeader(404)
			return
		}
		calls.Add(1)
		var q hostd.PackageRequest
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			w.WriteHeader(400)
			return
		}
		meta := hostd.PackageAPK{Package: runtimeexp.Package, Version: 1, Certificate: cert, SHA: candidate, Bytes: 512, ABIs: []string{"x86_64"}}
		v := hostd.PackageResult{OperationID: q.OperationID, RequestSHA: runtimeexp.JSONSHA(q), Device: "dev"}
		switch q.Action {
		case "build":
			v.Stage = "ready"
			v.Compiled = true
			v.Aligned = true
			v.Candidate = &meta
		case "backup":
			meta.SHA = tr.SHA256
			v.Stage = "backed_up"
			v.CurrentSHA = meta.SHA
			v.Backup = &hostd.BackupManifest{ID: q.BackupID, Device: "dev", VersionID: q.VersionID, Complete: true, Files: []hostd.PackageAPK{meta}}
			v.Backup.InstallationSetSHA = runtimeexp.JSONSHA(v.Backup.Files)
		case "install":
			v.Stage = "installed_unverified"
			v.Attempted = true
			v.CurrentSHA = candidate
		case "verify":
			v.Stage = "verified"
			v.CurrentSHA = candidate
		case "rollback":
			v.Stage = "rolled_back"
			v.Attempted = true
			v.CurrentSHA = tr.SHA256
		}
		if split {
			if q.Profile != profile || !original.Matches(q.OriginalSet) || (q.Action != "build" && !next.Matches(q.CandidateSet)) {
				t.Error("missing split manifests")
			}
			switch q.Action {
			case "build":
				v.CandidateSet = next
				v.Candidate = &next.Base
			case "backup":
				v.Backup.Files = original.Files()
				v.Backup.InstallationSetSHA = original.SHA
				v.CurrentSet = original
			case "rollback":
				v.CurrentSet = original
			default:
				v.CurrentSet = next
			}
			if v.CurrentSet != nil {
				v.CurrentSHA = v.CurrentSet.SHA
			}
		}
		writeJSON(w, 200, v)
	}))
	defer fake.Close()
	if e = svc.store.UpsertHost(ctx, store.HostRecord{ID: "local", Endpoint: fake.URL, Online: true}); e != nil {
		t.Fatal(e)
	}
	id := "1234567890123456789-" + strings.Repeat("A", 26)
	src := recoveryVersion{Original: "original", Recovered: "reconstruction"}
	src.ID = id
	src.recoveryScope = recoveryScope{target, "p1", tr.SHA256}
	src.SourceSHA = recoveryHash(src.Original)
	src.RecoveredSHA = recoveryHash(src.Recovered)
	src.Pending = "missing function"
	if e = src.persist(svc.baseDataDir()); e != nil {
		t.Fatal(e)
	}
	exportURL := base + "/code/recovery/project-exports"
	body := reconstructionRequest{"p1", []string{id}, profile, "key-export"}
	var ex reconstructionExport
	if json.Unmarshal(revlabExpectStatus(t, rs, "POST", exportURL, body, 201), &ex) != nil || ex.Status != "not_run" || len(ex.Missing) != 1 {
		t.Fatal(ex)
	}
	zip := revlabExpectStatus(t, rs, "GET", exportURL+"/"+ex.ID+"/download?project_id=p1", nil, 200)
	if runtimeexp.SHA(zip) != ex.Artifact {
		t.Fatal("archive SHA")
	}
	root := base + "/package-versions"
	query := "?project_id=p1&run_id=" + run.ID
	q := packageChange{Scope: scope, Versions: body.Versions, Export: ex.ID, Original: tr.SHA256, Profile: profile, Key: "key-create", Confirm: true}
	if split {
		if !ex.OriginalSet.Matches(original) {
			t.Fatal("missing export set")
		}
		for _, bad := range []string{tr.SHA256, ex.Artifact} {
			q.Original = bad
			revlabExpectStatus(t, rs, "POST", root+"/candidates", q, 409)
		}
		q.Original = original.SHA
	}
	var v packageVersion
	read := func(method, path string, body any, status int) packageVersion {
		var p packageVersion
		data := revlabExpectStatus(t, rs, method, path, body, status)
		if json.Unmarshal(data, &p) != nil || p.ID == "" {
			t.Fatal(string(data))
		}
		return p
	}
	v = read("POST", root+"/candidates", q, 201)
	path := root + "/" + v.ID
	if read("POST", root+"/candidates", q, 200).ID != v.ID {
		t.Fatal("replay")
	}
	q.Original = candidate
	revlabExpectStatus(t, rs, "POST", root+"/candidates", q, 409)
	revlabExpectStatus(t, rs, "POST", path+"/approve", packageChange{Scope: scope, Confirm: true, Key: "stale-cas", Action: "build"}, 409)
	for i, action := range []string{"build", "backup", "install", "verify", "rollback"} {
		a := read("POST", path+"/approve", packageChange{Scope: scope, Confirm: true, Key: "approve-" + action, Action: action, Revision: v.Revision}, 201)
		cmd := packageChange{Scope: scope, Key: "execute-" + action, Approval: a.Approval.ID, Revision: a.Revision, Expected: v.InstalledSHA}
		if v.Backup != nil {
			cmd.Backup = v.Backup.ID
		}
		if split && action == "build" {
			revlabExpectStatus(t, rs, "POST", path+"/build", cmd, 409)
			supported.Store(true)
		}
		if split && action == "install" {
			bad := cmd
			bad.Expected = tr.SHA256
			revlabExpectStatus(t, rs, "POST", path+"/install", bad, 409)
		}
		started := read("POST", path+"/"+action, cmd, 202)
		if read("POST", path+"/"+action, cmd, 200).Operation != started.Operation {
			t.Fatal("operation replay")
		}
		for until := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			v = read("GET", path+query, nil, 200)
			if v.Revision > started.Revision {
				break
			}
			if time.Now().After(until) {
				t.Fatal("operation stuck", action)
			}
		}
		if v.State != []string{"ready", "backed_up", "installed_unverified", "verified", "rolled_back"}[i] {
			t.Fatal(v.State)
		}
	}
	if calls.Load() != 5 {
		t.Fatal("replayed request executed twice")
	}
	if split && (!v.CurrentSet.Matches(original) || !v.CandidateSet.Matches(next) || v.InstalledSHA != original.SHA || v.Rollback != "rolled_back") {
		t.Fatal("incomplete rollback")
	}
	if rows, e := svc.store.RuntimeExperiments(ctx, target, "p1", run.ID); e != nil || len(rows) != 0 {
		t.Fatal("APK listed as experiment")
	}
	body.Key = "export-after-build"
	if json.Unmarshal(revlabExpectStatus(t, rs, "POST", exportURL, body, 201), &ex) != nil || ex.Status != "compiled" || ex.Tree != v.Tree {
		t.Fatal(ex)
	}
}
