package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
)

func bindRuntimeTestTarget(t *testing.T, rs *revlabTestServer, id, host, device, pkg string) {
	t.Helper()
	st := rs.s.revlabSvc().store
	target, ok, err := st.GetTargetByID(t.Context(), id)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if target.Meta == nil {
		target.Meta = map[string]any{}
	}
	target.Meta["source_host_id"], target.Meta["source_device_id"], target.Meta["package"] = host, device, pkg
	if err = st.UpsertTarget(t.Context(), target); err != nil {
		t.Fatal(err)
	}
}
func runtimeTestIdentity(c *hostd.RuntimeCapture) {
	c.SchemaVersion = 1
	p := &hostd.RuntimeProcessIdentity{Package: c.Package, PID: 123, UID: 10088, StartTicks: "12345", BootID: "01234567-89ab-cdef-0123-456789abcdef", HostEpoch: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)}
	raw, _ := json.Marshal([]any{p.Package, p.PID, p.UID, p.StartTicks, p.BootID, p.HostEpoch})
	p.ProcessInstance = fmt.Sprintf("%x", sha256.Sum256(raw))
	c.ProcessIdentity = p
	c.Installation = &hostd.RuntimeInstallationIdentity{Package: c.Package, BaseAPKPath: "/data/app/" + c.Package + "-abc/base.apk", BaseAPKSHA256: fmt.Sprintf("%064x", 1), Status: "partial", Missing: []string{"version_code", "certificate_sha256", "installation_set_sha256"}}
}
func TestRuntimeScopeAccess(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	base := "/api/revlab/targets/" + id + "/analysis-runs"
	runResponse(t, rs, base, revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Scope fixture", Strategy: "static", Key: "scope"})
	run := waitAnalysisRun(t, rs, base+"?project_id=p1&mode=feature&line_id=one", "waiting")
	q := RuntimeScopeInput{ProjectID: "p1", RunID: run.ID, HostID: "local", DeviceID: "dev", Package: "com.example.demo", Branch: "main"}
	if _, err := rs.s.resolveRuntimeScope(t.Context(), id, q, RuntimeScopeWrite); err == nil {
		t.Fatal("unbound write")
	}
	bindRuntimeTestTarget(t, rs, id, q.HostID, q.DeviceID, q.Package)
	resolved, err := rs.s.resolveRuntimeScope(t.Context(), id, q, RuntimeScopeWrite)
	if err != nil || resolved.TaskID != run.TaskID || resolved.AnalysisMode != "feature" || resolved.ResearchLineID != "one" || resolved.BindingVersion == "" {
		t.Fatal(resolved, err)
	}
	for _, change := range []func(*RuntimeScopeInput){func(q *RuntimeScopeInput) { q.ProjectID = "p2" }, func(q *RuntimeScopeInput) { q.RunID = "missing" }, func(q *RuntimeScopeInput) { q.DeviceID = "other" }, func(q *RuntimeScopeInput) { q.Branch = "bad\nbranch" }, func(q *RuntimeScopeInput) { q.HostID = "other" }, func(q *RuntimeScopeInput) { q.Package = "com.other.app" }} {
		next := q
		change(&next)
		if _, err := rs.s.resolveRuntimeScope(t.Context(), id, next, RuntimeScopeWrite); err == nil {
			t.Fatalf("accepted %+v", next)
		}
	}
	// Returning to the same binding must not revive an earlier approval digest.
	if _, err := rs.s.revlabUpdateProjectMeta(t.Context(), id, map[string]string{"device_id": "temporary-device"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.s.revlabUpdateProjectMeta(t.Context(), id, map[string]string{"device_id": q.DeviceID}); err != nil {
		t.Fatal(err)
	}
	rebound, err := rs.s.resolveRuntimeScope(t.Context(), id, q, RuntimeScopeWrite)
	if err != nil || rebound.BindingVersion == resolved.BindingVersion {
		t.Fatal("binding generation did not change", err)
	}
	runResponse(t, rs, base+"/"+run.ID+"/cancel", run.revlabAnalysisScope)
	bindRuntimeTestTarget(t, rs, id, "new-host", "new-device", "com.other.app")
	for _, access := range []RuntimeScopeAccess{RuntimeScopeRead, RuntimeScopeCleanup} {
		if _, err := rs.s.resolveRuntimeScope(t.Context(), id, q, access); err != nil {
			t.Fatal("historical read/cleanup blocked", err)
		}
	}
	if _, err := rs.s.resolveRuntimeScope(t.Context(), id, q, RuntimeScopeWrite); err == nil {
		t.Fatal("cancelled run allowed write")
	}
	svc := rs.s.revlabSvc()
	records, err := svc.loadRuns(t.Context(), id)
	if err != nil || len(records) != 1 {
		t.Fatal(records, err)
	}
	saved := records[0]
	for _, mutate := range []func(*revlabRunRecord){
		func(r *revlabRunRecord) { r.Run.TaskID = "999999" },
		func(r *revlabRunRecord) { r.Run.TaskID = "0101" },
		func(r *revlabRunRecord) { r.Run.Stages[runInventory].Status = "pending" },
		func(r *revlabRunRecord) { r.Run.LineID = "missing" },
		func(r *revlabRunRecord) { r.SHA = "wrong" },
	} {
		changed := saved
		mutate(&changed)
		if err := changed.save(t.Context(), svc); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.s.resolveRuntimeScope(t.Context(), id, q, RuntimeScopeRead); err == nil {
			t.Fatal("bad persisted scope accepted", changed)
		}
	}
	if err := saved.save(t.Context(), svc); err != nil {
		t.Fatal(err)
	}
	target, _, _ := rs.s.revlabSvc().store.GetTargetByID(t.Context(), id)
	target.SHA256 = fmt.Sprintf("%064x", 5)
	_ = rs.s.revlabSvc().store.UpsertTarget(t.Context(), target)
	if _, err := rs.s.resolveRuntimeScope(t.Context(), id, q, RuntimeScopeRead); err == nil {
		t.Fatal("changed target SHA accepted")
	}
}
