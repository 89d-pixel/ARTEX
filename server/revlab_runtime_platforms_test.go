package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/hostd"
	"github.com/Autumn-27/artex/revlab/runtimeexp"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestPlatformWireRequiredFields(t *testing.T) {
	m := hostd.BuildCapabilityMatrix(hostd.ProbeResult{}).PlatformAdapters
	raw, _ := json.Marshal(m)
	if !validPlatformWire(raw, m) {
		t.Fatal("canonical matrix rejected")
	}
	if validPlatformWire(bytes.Replace(raw, []byte(`"spawn":false,`), nil, 1), m) || validPlatformWire(bytes.Replace(raw, []byte(`"ios_online":false`), []byte(`"ios_online":null`), 1), m) {
		t.Fatal("missing/null capability accepted")
	}
}

func TestPlatformObservationMux(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	base := "/api/revlab/targets/" + id
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Read fixture identity", Strategy: "static", Key: "one"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	for _, host := range []string{"local", "legacy", "forged", "absent"} {
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/v1/capabilities" {
				t.Errorf("unexpected dispatch %s", r.URL)
				http.NotFound(w, r)
				return
			}
			if host == "absent" {
				http.NotFound(w, r)
				return
			}
			m := hostd.BuildCapabilityMatrix(hostd.ProbeResult{Host: revlab.HostNode{ID: host}})
			if host == "legacy" {
				m.PlatformAdapters = nil
			}
			if host == "forged" {
				m.PlatformAdapters.Adapters[0].Modify = true
			}
			_ = json.NewEncoder(w).Encode(m)
		}))
		defer fake.Close()
		if err := svc.store.UpsertHost(t.Context(), revlabstore.HostRecord{ID: host, Endpoint: fake.URL, Online: true}); err != nil {
			t.Fatal(err)
		}
	}
	query := "?project_id=p1&run_id=" + run.ID
	get := base + "/runtime-platforms" + query + "&host_id="
	post := base + "/runtime-observations/platform"
	revlabExpectStatus(t, rs, "GET", get+"local", nil, 200)
	revlabExpectStatus(t, rs, "GET", get+"local&run_id=x", nil, 400)
	revlabExpectStatus(t, rs, "GET", get+"forged", nil, 502)
	if b := revlabExpectStatus(t, rs, "GET", get+"absent", nil, 200); !bytes.Contains(b, []byte(`"legacy":true`)) {
		t.Fatal(string(b))
	}
	if b := revlabExpectStatus(t, rs, "GET", get+"legacy", nil, 200); !bytes.Contains(b, []byte(`"legacy":true`)) {
		t.Fatal(string(b))
	}
	q := platformRequest{ProjectID: "p1", RunID: run.ID, HostID: "legacy", Adapter: "native"}
	revlabExpectStatus(t, rs, "POST", post, q, 422)
	q.HostID = "local"
	q.ProjectID = "p2"
	revlabExpectStatus(t, rs, "POST", post, q, 409)
	q.ProjectID = "p1"
	revlabExpectStatus(t, rs, "POST", post, map[string]any{"adapter": "native", "spawn": true}, 400)
	q.SessionID = "dbg-0123456789abcdef"
	revlabExpectStatus(t, rs, "POST", post, q, 403)
	q.SessionID = ""
	q.Adapter = "ios"
	revlabExpectStatus(t, rs, "POST", post, q, 422)
	q.Adapter = "native"
	b := revlabExpectStatus(t, rs, "POST", post, q, 201)
	var got struct {
		O runtimeObservation `json:"observation"`
	}
	if json.Unmarshal(b, &got) != nil || got.O.Platform == nil || got.O.Platform.Format != "elf" || got.O.Platform.Acceptance != "not_run" || got.O.Projected || got.O.Scope.ProcessIdentity != nil || got.O.Platform.SampleSHA != got.O.Scope.TargetSHA256 || got.O.Platform.ExecutionPlane != "static" {
		t.Fatal(string(b))
	}
	saved := revlabExpectStatus(t, rs, "GET", base+"/runtime-observations/"+got.O.ID+query, nil, 200)
	if !bytes.Contains(saved, []byte(got.O.Platform.SampleSHA)) {
		t.Fatal(string(saved))
	}
}

func TestPlatformIPA(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	svc := rs.s.revlabSvc()
	for i, name := range []string{"Payload/Example.app/Info.plist", "not-an-app/Info.plist"} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		entry, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = entry.Write([]byte("<plist><dict/></plist>")); err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		rec := revlabCGUpload(t, rs, "example.ipa", buf.Bytes())
		target, ok, err := svc.store.GetTargetByID(t.Context(), rec.ID)
		if err != nil || !ok {
			t.Fatal(err)
		}
		kind, err := platformArtifact(svc, target, "ios")
		if (err == nil) != (i == 0) || i == 0 && kind != "ipa" {
			t.Fatalf("%s %s %v", name, kind, err)
		}
		if _, err := platformArtifact(svc, target, "native"); err == nil {
			t.Fatal("ipa accepted as desktop")
		}
	}
}

func TestPlatformNativeFile(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("not_run: Mach-O/ELF only")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	rs := newRevlabTestServer(t, "", "")
	name := "current.elf"
	want := "elf"
	if runtime.GOOS == "darwin" {
		name = "current.macho"
		want = "macho"
	}
	target := revlabCGUpload(t, rs, name, data)
	target, ok, err := rs.s.revlabSvc().store.GetTargetByID(t.Context(), target.ID)
	if err != nil || !ok {
		t.Fatalf("read target: %v", err)
	}
	format, err := platformArtifact(rs.s.revlabSvc(), target, "native")
	if err != nil || format != want || target.SHA256 != runtimeexp.SHA(data) {
		t.Fatalf("%v format=%s kind=%s", err, format, target.Kind)
	}
	t.Logf("%s sample=%s bytes=%d", format, target.SHA256, len(data))
	target.SHA256 = "changed"
	if _, err := platformArtifact(rs.s.revlabSvc(), target, "native"); err == nil {
		t.Fatal("accepted stale hash")
	}
}

func TestPlatformSessionScope(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	svc := rs.s.revlabSvc()
	id := "dbg-1234567890abcdef"
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/debug/sessions" || r.URL.Query().Get("owner_actor") != "alice" {
			t.Errorf("unexpected request %s", r.URL)
		}
		_ = json.NewEncoder(w).Encode(hostd.DebugSessionListResponse{OK: true, Count: 1, Sessions: []hostd.DebugSessionInfo{{SessionID: id, State: "attached", PID: 42, Backend: "cdb", OwnerTargetID: "target", OwnerProjectID: "p1", OwnerActor: "alice", PermissionMode: "observe", InitialOutput: "not for storage", CreatedAt: time.Now().UTC().Format(time.RFC3339)}}})
	}))
	defer fake.Close()
	if err := svc.store.UpsertHost(t.Context(), revlabstore.HostRecord{ID: "local", Endpoint: fake.URL, Online: true}); err != nil {
		t.Fatal(err)
	}
	owner := revlabDebugSessionOwner{SessionID: id, TargetID: "target", ProjectID: "p1", Actor: "alice", HostID: "local", PermissionMode: "observe"}
	svc.setDebugSessionOwner(owner)
	scope := ResolvedRuntimeScope{TargetID: "target", RuntimeScopeInput: RuntimeScopeInput{ProjectID: "p1", HostID: "local"}}
	a := sessionObserver{id, []string{"cdb"}}
	e := &platformEvidence{}
	if err := a.observe(t.Context(), rs.s, scope, "other", e); err == nil {
		t.Fatal("cross actor session")
	}
	if err := a.observe(t.Context(), rs.s, scope, "alice", e); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(e)
	if e.Session == nil || e.Session.PID != 42 || e.ExecutionPlane != "session" || bytes.Contains(data, []byte("not for storage")) {
		t.Fatal(string(data))
	}
	svc.deleteDebugSessionOwner(id)
	if err := a.observe(t.Context(), rs.s, scope, "alice", e); err == nil {
		t.Fatal("closed session")
	}
}

func TestPlatformBoundaryAttribution(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{}`, "inconclusive"}, {`{"ok":false,"cases":[{}]}`, "inconclusive"}, {`{"ok":true,"execution_plane":"device"}`, "inconclusive"}, {`{"ok":true,"cases":[]}`, "inconclusive"}, {`{"ok":true,"cases":[{"steps":2,"fault":false}],"execution_plane":"emulated"}`, "pass"},
	} {
		t.Run(tc.body, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/emulate/boundary" {
					t.Errorf("unexpected %s", r.URL)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			rs := newRevlabTestServer(t, "", "")
			svc := rs.s.revlabSvc()
			if err := svc.store.UpsertHost(t.Context(), revlabstore.HostRecord{ID: "local", Endpoint: srv.URL, Online: true}); err != nil {
				t.Fatal(err)
			}
			plan := &revlabstore.VerificationPlan{}
			err := rs.s.executeBoundaryEmulation(t.Context(), svc, revlabstore.TargetRecord{}, plan, "local", "arm64", "00", "", nil, 1, 1)
			if err != nil || plan.Results["device_evidence"] != false || plan.Results["execution_plane"] != "emulated" || plan.Verdict != tc.want {
				t.Fatalf("%v %+v", err, plan)
			}
		})
	}
}

func TestPlatformTrafficWindow(t *testing.T) {
	now := time.Now()
	o := runtimeObservation{Scope: ResolvedRuntimeScope{TaskID: "11"}, CreatedAt: now, FinishedAt: &now, NodeIDs: []string{"a"}, Hits: []revlabDynamicTraceHitOut{{NodeID: "a", HitCount: 2}, {NodeID: "b", HitCount: 3}}}
	for _, tc := range []struct {
		domain string
		offset int
		want   bool
	}{{"example.org", 5, true}, {"example.org", -5, true}, {"org", 0, false}, {"example.org", 6, false}, {"other.org", 0, false}} {
		v := correlateTraffic(o, "https://EXAMPLE.org/private?secret", tc.domain, now.Add(time.Duration(tc.offset)*time.Second), true)
		if (v != nil) != tc.want || v != nil && (v.Gap != "no_invocation_id" || len(v.NodeCandidates) != 1 || v.NodeCandidates[0] != "a" || v.TaskID != "11" || !v.Rewritten) {
			t.Fatal(tc, v)
		}
	}
	o.Hits = nil
	v := correlateTraffic(o, "https://example.org/", "example.org", now, false)
	if v == nil || v.Gap == "" || len(v.NodeCandidates) != 0 {
		t.Fatal("time-only upgraded")
	}
}
