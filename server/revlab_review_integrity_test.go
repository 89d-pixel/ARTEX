package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestArchiveConflictExcludesUnverifiedClaims(t *testing.T) {
	for _, tc := range []struct {
		auto, manual string
		want         bool
	}{{"failed", "verified", true}, {"passed", "rejected", true}, {"not_run", "verified", false}, {"passed", "unverified", false}} {
		if reviewConflict(tc.auto, tc.manual) != tc.want {
			t.Fatal(tc)
		}
	}
	rs, _, id := analysisRunFixture(t)
	st := rs.s.revlabSvc().store
	target, _, _ := st.GetTargetByID(t.Context(), id)
	for i, auto := range []string{"failed", "passed", "not_run"} {
		e := runtimeExperiment{ID: fmt.Sprintf("audit-%d", i), SchemaVersion: 1, Revision: 1, Scope: ResolvedRuntimeScope{RuntimeScopeInput: RuntimeScopeInput{RunID: "missing", ProjectID: "p1", HostID: "h", DeviceID: "d", Package: "example.test"}, TargetID: id, TargetSHA256: target.SHA256}, CreatedAt: time.Now().UTC(), SpecSHA256: strings.Repeat("b", 64), Lifecycle: "finished", Verification: "verified", Recovery: "pending", AutomatedVerdict: auto}
		if i == 2 {
			e.Verification = "unverified"
		}
		if _, _, err := rs.s.saveRuntimeChange(t.Context(), e, 0, "tester", "archive_import", "", "", false, false, struct{}{}); err != nil {
			t.Fatal(err)
		}
	}
	a, err := rs.s.runtimeAudit(t.Context(), recoveryScope{id, "p1", target.SHA256})
	if err != nil || a.Conflicts != 1 || a.Verified != 0 || a.Gaps != 1 || a.Experiments != 3 {
		t.Fatal(a, err)
	}
	path := "/api/revlab/targets/" + id + "/export-report?project_id=p1&audience=security&allow_partial=1"
	report := revlabDecode(t, revlabExpectStatus(t, rs, "GET", path, nil, 200))
	if report["assessment"].(map[string]any)["clean_verified"] != false || report["runtime_audit"].(map[string]any)["verified"] != float64(0) {
		t.Fatal("unverified summary")
	}
}

func TestArchiveTimelineScopeResumeAndDedup(t *testing.T) {
	rs, _, id := analysisRunFixture(t)
	st := rs.s.revlabSvc().store
	base := "/api/revlab/targets/" + id
	runResponse(t, rs, base+"/analysis-runs", revlabRunRequest{revlabAnalysisScope: revlabAnalysisScope{ProjectID: "p1", Mode: "feature", LineID: "one"}, Goal: "Archive checks", Strategy: "static", Key: "archive"})
	run := waitAnalysisRun(t, rs, base+"/analysis-runs?project_id=p1&mode=feature&line_id=one", "waiting")
	appendEvent := func(runID, key string) int64 {
		t.Helper()
		ev, err := st.AppendTimelineEvent(t.Context(), revlabstore.TimelineEvent{TargetID: id, Kind: "archive", SourceEventID: key, Title: key, Payload: map[string]any{"project_id": "p1", "run_id": runID}})
		if err != nil {
			t.Fatal(err)
		}
		return ev.Seq
	}
	first := appendEvent(run.ID, "visible-1")
	if appendEvent(run.ID, "visible-1") != first {
		t.Fatal("duplicate source ID")
	}
	appendEvent("another-run", "hidden")
	last := appendEvent(run.ID, "visible-2")
	appendEvent("another-run", "hidden-tail")
	q := "?project_id=p1&run_id=" + run.ID
	raw := revlabExpectStatus(t, rs, "GET", base+"/timeline"+q+"&limit=1", nil, 200)
	if strings.Contains(string(raw), "hidden") || !strings.Contains(string(raw), "visible-2") {
		t.Fatal(string(raw))
	}
	revlabExpectStatus(t, rs, "GET", base+"/timeline"+q+"&run_id=other", nil, 400)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", rs.ts.URL+base+"/events/stream"+q, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+rs.token)
	req.Header.Set("Last-Event-ID", fmt.Sprint(first))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	scan := bufio.NewScanner(res.Body)
	for scan.Scan() {
		data, ok := strings.CutPrefix(scan.Text(), "data: ")
		if !ok {
			continue
		}
		var ev revlabstore.TimelineEvent
		if json.Unmarshal([]byte(data), &ev) != nil || ev.Seq != last || ev.SourceEventID != "visible-2" {
			t.Fatal(data)
		}
		return
	}
	t.Fatal("no resumed event", scan.Err())
}
