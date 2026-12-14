package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRuntimeObservationsScopedAndNoReplay(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	svc := rs.s.revlabSvc()
	t.Cleanup(svc.observations.close)
	base := "/api/revlab/targets/" + id
	makeRun := func(line string) revlabAnalysisRun {
		runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: line}, Goal: "Observe local fixture", Strategy: "static", Key: line})
		return waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id="+line, "waiting")
	}
	a, b := makeRun("one"), makeRun("two")
	bindRuntimeTestTarget(t, rs, id, "local", "dev", "com.example.demo")
	graph := callgraph.New(id)
	graph.Merge([]callgraph.Node{{ID: "java:fixture.currentState", Name: "currentState", Pkg: "com.example.demo.Fixture", Lang: callgraph.LangJava}}, nil)
	if err := svc.store.SaveCallGraph(t.Context(), id, graph); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var fail atomic.Bool
	var zero atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req revlabHostdTraceRequest
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Mode != "attach" || req.LaunchIfStopped || len(req.Targets) != 1 || req.Targets[0].NodeID != "java:fixture.currentState" {
			t.Error("invalid scoped trace", req)
			w.WriteHeader(400)
			return
		}
		if fail.Load() {
			w.WriteHeader(502)
			return
		}
		hits := []revlabHostdTraceHit{}
		if !zero.Load() {
			hits = append(hits, revlabHostdTraceHit{NodeID: req.Targets[0].NodeID, HitCount: 3, SampleArgs: "token=topsecret", SampleRet: "false"})
		}
		_ = json.NewEncoder(w).Encode(revlabHostdTraceResponse{OK: true, DeviceID: "dev", Package: req.Package, PID: 123, Hits: hits, DurationMs: 3000})
	}))
	defer fake.Close()
	if err := svc.store.UpsertHost(t.Context(), revlabstore.HostRecord{ID: "local", Endpoint: fake.URL, Online: true}); err != nil {
		t.Fatal(err)
	}
	query := func(run revlabAnalysisRun) string { return "?project_id=p1&run_id=" + run.ID }
	endpoint := base + "/runtime-observations"
	request := func(run revlabAnalysisRun) runtimeObservationRequest {
		return runtimeObservationRequest{Scope: RuntimeScopeInput{ProjectID: "p1", RunID: run.ID, HostID: "local", DeviceID: "dev", Package: "com.example.demo", Branch: "main"}, NodeIDs: []string{"java:fixture.currentState"}, Purpose: "before", DurationSec: 3, SetupConsent: true}
	}
	submit := func(run revlabAnalysisRun) runtimeObservation {
		raw := revlabExpectStatus(t, rs, "POST", endpoint, request(run), 202)
		var admitted struct {
			ID string `json:"observation_id"`
		}
		if json.Unmarshal(raw, &admitted) != nil || admitted.ID == "" {
			t.Fatal(string(raw))
		}
		var result struct {
			Observation runtimeObservation `json:"observation"`
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond * 5) {
			raw = revlabExpectStatus(t, rs, "GET", endpoint+"/"+admitted.ID+query(run), nil, 200)
			if json.Unmarshal(raw, &result) != nil {
				t.Fatal(string(raw))
			}
			if result.Observation.State != "collecting" {
				return result.Observation
			}
		}
		t.Fatal("observation did not complete")
		return runtimeObservation{}
	}
	one, two := submit(a), submit(b)
	if one.TotalHits != 3 || two.TotalHits != 3 || !one.Projected || one.Scope.TaskID == two.Scope.TaskID || one.State != "completed" || len(one.Samples) != 1 {
		t.Fatal(one, two)
	}
	raw, _ := json.Marshal(one)
	if strings.Contains(string(raw), "topsecret") || strings.Contains(string(raw), `"verified"`) {
		t.Fatal(string(raw))
	}
	stored, err := svc.store.LoadCallGraph(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	node, _ := stored.Node("java:fixture.currentState")
	if node.HitCount != 6 {
		t.Fatal(node)
	}
	if changed, err := svc.store.SaveRuntimeObservation(t.Context(), two.entity(), 1, stored); err != nil || changed {
		t.Fatal("duplicate completion", changed, err)
	}
	again, _ := svc.store.LoadCallGraph(t.Context(), id)
	node, _ = again.Node(node.ID)
	if node.HitCount != 6 {
		t.Fatal("duplicated hits")
	}
	revlabExpectStatus(t, rs, "GET", endpoint+"/"+one.ID+query(b), nil, 404)
	list := revlabExpectStatus(t, rs, "GET", endpoint+query(a), nil, 200)
	if strings.Contains(string(list), two.ID) {
		t.Fatal("cross run leak")
	}
	bad := request(a)
	bad.SetupConsent = false
	revlabExpectStatus(t, rs, "POST", endpoint, bad, 400)
	bad = request(a)
	bad.ExperimentID = "p1-experiment"
	revlabExpectStatus(t, rs, "POST", endpoint, bad, 404)
	bad = request(a)
	bad.Scope.DeviceID = "other"
	revlabExpectStatus(t, rs, "POST", endpoint, bad, 409)
	if calls.Load() != 2 {
		t.Fatal("invalid request dispatched")
	}
	zero.Store(true)
	empty := submit(a)
	if empty.TotalHits != 0 || len(empty.Hits) != 0 || empty.State != "completed" {
		t.Fatal(empty)
	}
	fail.Store(true)
	unknown := submit(a)
	if unknown.State != "reconciliation_required" || unknown.Projected {
		t.Fatal(unknown)
	}
	for i := 0; i < 3; i++ {
		revlabExpectStatus(t, rs, "GET", endpoint+"/"+unknown.ID+query(a), nil, 200)
	}
	if calls.Load() != 4 {
		t.Fatal("replayed unknown trace")
	}
	// Durable admission left by a restart becomes unknown without dispatch.
	stale := one
	stale.ID = "obs-stale"
	stale.State = "collecting"
	stale.Revision = 1
	stale.Projected = false
	if _, err := svc.store.SaveRuntimeObservation(t.Context(), stale.entity(), 0, nil); err != nil {
		t.Fatal(err)
	}
	row := revlabExpectStatus(t, rs, "GET", endpoint+"/obs-stale"+query(a), nil, 200)
	if !strings.Contains(string(row), "reconciliation_required") || calls.Load() != 4 {
		t.Fatal(string(row))
	}
	deps, err := svc.store.ReadTargetDeleteSnapshot(t.Context(), id, revlabRunKind)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, dependency := range deps.Entities {
		if dependency.ID == unknown.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("pending observation absent from deletion dependencies")
	}
	impact := revlabDeleteImpact{RuntimeObservations: []string{unknown.ID}}
	if impact.blocker() == "" {
		t.Fatal("pending observation does not block deletion")
	}
	resp, err := http.Get(rs.ts.URL + endpoint + query(a))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatal(resp.StatusCode)
	}
}
