package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	"github.com/Autumn-27/artex/revlab/callgraph"
	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestNativeFridaObservationAndRecoveryMux(t *testing.T) {
	var mu sync.Mutex
	nodeID := ""
	sha := ""
	zeroRecoveryHits := false
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/capabilities":
			m := hostd.BuildCapabilityMatrix(hostd.ProbeResult{Host: revlab.HostNode{ID: "local"}, PythonPath: "/python", PythonModules: map[string]bool{"frida": true}})
			_ = json.NewEncoder(w).Encode(m)
		case "/v1/native/frida/trace":
			var q hostd.NativeFridaTraceRequest
			if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.Targets) != 1 || q.Targets[0].NodeID != nodeID {
				t.Errorf("invalid native trace request: %+v", q)
				http.Error(w, "bad request", 400)
				return
			}
			hits := int64(3)
			if zeroRecoveryHits && q.PID%10 == 3 {
				hits = 0
			}
			_ = json.NewEncoder(w).Encode(hostd.NativeFridaTraceResult{OK: true, DeviceID: "local", PID: q.PID, Package: "fixture.so", ProcessSHA256: sha, ProcessInstance: fmt.Sprintf("process-%d", q.PID), DurationMs: 5, HookedCount: 1, Hits: []hostd.FridaTraceHit{{NodeID: nodeID, Name: q.Targets[0].Name, HitCount: hits}}})
		case "/v1/native/process/action":
			var q hostd.NativeProcessActionRequest
			if json.NewDecoder(r.Body).Decode(&q) != nil || q.Action != "restart" {
				t.Errorf("invalid native action: %+v", q)
				http.Error(w, "bad request", 400)
				return
			}
			previous := hostd.NativeProcessIdentity{PID: q.PID, Path: "/fixture.so", SHA256: sha, Started: "Mon Dec 14 10:00:00 2026", ProcessInstance: fmt.Sprintf("process-%d", q.PID)}
			current := hostd.NativeProcessIdentity{PID: q.PID + 1, Path: "/fixture.so", SHA256: sha, Started: "Mon Dec 14 10:01:00 2026", ProcessInstance: fmt.Sprintf("process-%d", q.PID+1)}
			_ = json.NewEncoder(w).Encode(hostd.NativeProcessActionResult{OK: true, Action: "restart", Previous: previous, Current: current})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	rs, _, id := analysisRunFixtureWithHost(t, fake.URL, "")
	svc := rs.s.revlabSvc()
	if err := svc.store.UpsertHost(t.Context(), revlabstore.HostRecord{ID: "local", Endpoint: fake.URL, Online: true}); err != nil {
		t.Fatal(err)
	}
	target, ok, err := svc.store.GetTargetByID(t.Context(), id)
	if err != nil || !ok {
		t.Fatal(err)
	}
	sha = target.SHA256
	base := "/api/revlab/targets/" + id
	run := runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Native trace", Strategy: "static", Key: "native"})
	run = waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	graph, err := svc.store.LoadCallGraph(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range graph.Nodes() {
		candidate := callgraph.New(id)
		candidate.Merge([]callgraph.Node{n}, nil)
		if len(revlabSelectTraceTargets(candidate, "", 1)) == 1 {
			nodeID = n.ID
			break
		}
	}
	if nodeID == "" {
		t.Fatal("fixture has no native trace target")
	}
	admit := func(pid int) string {
		body := nativeFridaObservationRequest{Scope: RuntimeScopeInput{ProjectID: "p1", RunID: run.ID, HostID: "local"}, NodeIDs: []string{nodeID}, PID: pid, DurationSec: 3, SetupConsent: true}
		raw := revlabExpectStatus(t, rs, "POST", base+"/runtime-observations/native-frida", body, 202)
		var response struct {
			ID string `json:"observation_id"`
		}
		if json.Unmarshal(raw, &response) != nil || response.ID == "" {
			t.Fatal(string(raw))
		}
		path := base + "/runtime-observations/" + response.ID + "?project_id=p1&run_id=" + run.ID
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var detail struct {
				Observation runtimeObservation `json:"observation"`
			}
			if json.Unmarshal(revlabExpectStatus(t, rs, "GET", path, nil, 200), &detail) != nil {
				t.Fatal("invalid observation")
			}
			if detail.Observation.State == "completed" {
				if detail.Observation.TotalHits != 3 || detail.Observation.Platform.Process == nil || detail.Observation.Scope.DeviceID != "local" {
					t.Fatalf("bad native observation: %+v", detail.Observation)
				}
				return response.ID
			}
			if detail.Observation.State != "collecting" || time.Now().After(deadline) {
				t.Fatalf("native observation did not complete: %+v", detail.Observation)
			}
		}
	}
	restore := func(observationID string, revision int64, expected int) runtimeObservation {
		body := map[string]any{"scope": RuntimeScopeInput{ProjectID: "p1", RunID: run.ID, HostID: "local"}, "expected_revision": revision, "confirm_restart": true}
		raw := revlabExpectStatus(t, rs, "POST", base+"/runtime-observations/"+observationID+"/native-restore", body, expected)
		var detail struct {
			Observation runtimeObservation `json:"observation"`
		}
		if expected == 200 && (json.Unmarshal(raw, &detail) != nil || detail.Observation.Platform.RecoveryTrace == nil) {
			t.Fatal(string(raw))
		}
		if expected == 200 {
			return detail.Observation
		}
		path := base + "/runtime-observations/" + observationID + "?project_id=p1&run_id=" + run.ID
		if json.Unmarshal(revlabExpectStatus(t, rs, "GET", path, nil, 200), &detail) != nil {
			t.Fatal("invalid stored recovery")
		}
		return detail.Observation
	}
	first := admit(42)
	recovered := restore(first, 2, 200)
	if recovered.Revision != 3 || recovered.PID != 43 || recovered.Platform.Recovery != "restart_trace_verified" || len(recovered.Platform.Restorations) != 1 || recovered.Platform.Restorations[0].AutomatedVerdict != "passed" || recovered.Platform.Restorations[0].After == nil || recovered.Platform.Restorations[0].After.PID != 43 {
		t.Fatalf("bad recovery: %+v", recovered)
	}
	restore(first, 2, 409)
	second := admit(52)
	zeroRecoveryHits = true
	failed := restore(second, 2, 422)
	if failed.Revision != 3 || failed.PID != 53 || failed.Platform.Recovery != "restart_trace_inconclusive" || len(failed.Platform.Restorations) != 1 || failed.Platform.Restorations[0].State != "inconclusive" || failed.Platform.Process == nil || failed.Platform.Process.PID != 53 {
		t.Fatalf("recovery failure was not durably recorded: %+v", failed)
	}
}
