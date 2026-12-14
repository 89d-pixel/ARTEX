package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab/hostd"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabRuntimeHistoryMainRoutes(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	base := "/api/revlab/targets/" + id
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Read fixture metadata", Strategy: "static", Key: "history"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	endpoint := base + "/runtime-snapshots"
	query := "?project_id=p1&run_id=" + run.ID
	raw := revlabExpectStatus(t, rs, "GET", endpoint+query, nil, 200)
	if len(revlabDecode(t, raw)["snapshots"].([]any)) != 0 {
		t.Fatal("unexpected history")
	}
	snap := revlabRuntimeSnapshot{
		RuntimeCapture: hostd.RuntimeCapture{ID: "history-one", HostID: "local", DeviceID: "fixture", Package: "test.fixture", TaskID: run.TaskID, Modules: []hostd.RuntimeModule{{ID: "module-one", Name: "fixture", Path: "/fixture/lib.so", Status: "metadata_only", ComponentTargetID: "component-one"}}, Warnings: []string{}},
		TargetID:       id, ProjectID: "p1", RunID: run.ID, Phase: "baseline", Branch: "main", CreatedAt: time.Now().UTC(),
	}
	record, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := rs.s.revlabSvc().store.UpsertEntities(t.Context(), []revlabstore.EntityRecord{{ID: snap.ID, TargetID: id, Kind: runtimeSnapshotKind, Attrs: map[string]any{"record": string(record)}}}); err != nil {
		t.Fatal(err)
	}
	raw = revlabExpectStatus(t, rs, "GET", endpoint+query, nil, 200)
	snapshots := revlabDecode(t, raw)["snapshots"].([]any)
	if len(snapshots) != 1 || snapshots[0].(map[string]any)["modules"].([]any)[0].(map[string]any)["component_target_id"] != "component-one" {
		t.Fatalf("history contract: %s", raw)
	}
	revlabExpectStatus(t, rs, "GET", endpoint, nil, 400)
	revlabExpectStatus(t, rs, "GET", endpoint+query+"&project_id=p2", nil, 400)
	revlabExpectStatus(t, rs, "GET", endpoint+"?project_id=p2&run_id="+run.ID, nil, 409)
	response, err := http.Get(rs.ts.URL + endpoint + query)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatalf("anonymous history request: %d", response.StatusCode)
	}
	code, _ := rs.do(t, "POST", endpoint, map[string]any{})
	if code != 400 {
		t.Fatalf("main mux did not route POST to collection validation: %d", code)
	}
}
