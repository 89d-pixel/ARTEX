package server

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestPlatformTrafficPostgres(t *testing.T) {
	if os.Getenv("ARTEX_P4B_ISOLATED_PG") != "1" {
		t.Skip("not_run: isolated database required")
	}
	s, f, req := trafficEvidenceServer(t)
	const id = "p4b-owned-exchange"
	seedServerEvidenceFlow(t, s, id, []byte("fixture"))
	path := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	response := req("POST", path, `{"traffic_refs":[{"traffic_id":"p4b-owned-exchange","role":"baseline"}]}`)
	if response.Code/100 != 2 {
		t.Fatalf("bind: %d %s", response.Code, response.Body.String())
	}
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal("missing task", err)
	}
	refs, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil || len(refs.Bindings) != 1 {
		t.Fatal("missing snapshot", err)
	}
	at := time.Unix(refs.Bindings[0].Snapshot.CapturedAt, 0).UTC()
	task := strconv.FormatInt(*finding.TaskID, 10)
	for _, tc := range []struct {
		name, task, domain string
		offset             int
		match              bool
	}{
		{"time_only", task, "evidence.local", 0, true}, {"other_task", task + "0", "evidence.local", 0, false}, {"wrong_domain", task, "wrong.local", 0, false}, {"before_window", task, "evidence.local", 6, false}, {"after_window", task, "evidence.local", -6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := at.Add(time.Duration(tc.offset) * time.Second)
			o := runtimeObservation{Scope: ResolvedRuntimeScope{TaskID: tc.task}, CreatedAt: now, FinishedAt: &now}
			q := runtimeControl{FindingID: f.FindingID, Domain: tc.domain, TrafficID: id}
			var a runtimeAttachment
			err := s.trafficAttachment(t.Context(), q, o, &a)
			if (err == nil) != tc.match {
				t.Fatal("unexpected match", err)
			}
			if tc.match && (!a.Candidate || a.SnapshotID != refs.Bindings[0].SnapshotID || a.Traffic == nil || a.Traffic.TaskID != task || len(a.Traffic.NodeCandidates) != 0 || a.Traffic.Gap != "no_invocation_id") {
				t.Fatal("bad evidence", a)
			}
		})
	}
}
