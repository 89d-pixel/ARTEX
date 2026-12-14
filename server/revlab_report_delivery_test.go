package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/revlab/callgraph"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabDeliverySnapshot(t *testing.T) {
	g := callgraph.New("t")
	g.MergeStatic([]callgraph.Node{{ID: "alpha"}}, nil)
	line := revlabstore.ResearchLineRecord{ID: "l", TargetID: "t", ProjectID: "p"}
	fact := revlabstore.ResearchEntryRecord{ID: "f", TargetID: "t", LineID: "l", Title: "fact", Kind: "fact", LedgerStatus: "reviewed", NodeID: "alpha"}
	a := revlabReportAssessment{CleanVerified: true, Manifest: ReportIntegrityManifest{Completeness: "complete", SnapshotConsistent: true}}
	data := revlabReportData{Graph: g, Lines: []revlabstore.ResearchLineRecord{line}, Entries: []revlabstore.ResearchEntryRecord{fact}}
	ready := func() bool { return revlabReportDeliveryReady("t", "p", data, a) }
	if !ready() || revlabReportDeliveryReady("t", "other", data, a) {
		t.Fatal("delivery did not respect project scope")
	}
	for _, change := range []func(*revlabstore.ResearchEntryRecord){
		func(e *revlabstore.ResearchEntryRecord) { e.LedgerStatus = "conflicted" },
		func(e *revlabstore.ResearchEntryRecord) { e.LedgerStatus = "draft" },
		func(e *revlabstore.ResearchEntryRecord) { e.LedgerStatus = "stale" },
		func(e *revlabstore.ResearchEntryRecord) { e.LineID = "other" },
		func(e *revlabstore.ResearchEntryRecord) { e.ApplicableTargetID = "other" },
		func(e *revlabstore.ResearchEntryRecord) { e.Kind = "todo" },
		func(e *revlabstore.ResearchEntryRecord) { e.Kind = "checkpoint" },
		func(e *revlabstore.ResearchEntryRecord) { e.NodeID = "missing" },
	} {
		e := fact
		change(&e)
		data.Entries[0] = e
		if ready() {
			t.Fatalf("ineligible record: %+v", e)
		}
	}
	data.Entries[0] = fact
	a.Manifest.SnapshotConsistent = false
	if ready() {
		t.Fatal("drifting snapshot accepted")
	}
}

func TestRevlabDeliveryPreviewAndFormal(t *testing.T) {
	rs, _, id := revlabSummaryFixture(t)
	path := "/api/revlab/targets/" + id + "/export-report?project_id=p1&audience="
	preview := revlabDecode(t, revlabExpectStatus(t, rs, http.MethodGet, path+"security", nil, http.StatusOK))
	if preview["project_id"] != "p1" || preview["delivery_ready"] != false {
		t.Fatalf("unexpected preview scope or gate: %v", preview["delivery_ready"])
	}
	for _, audience := range []string{"rd", "security", "executive", "ci"} {
		revlabExpectStatus(t, rs, http.MethodGet, path+audience+"&delivery=formal&raw=1&allow_partial=1", nil, http.StatusConflict)
	}
	revlabExpectStatus(t, rs, http.MethodGet, path+"security&delivery=preview&delivery=formal", nil, http.StatusBadRequest)
}

func TestRevlabDeliveryFormalSuccessAndRevocation(t *testing.T) {
	rs, _, id := revlabSummaryFixture(t)
	ctx := context.Background()
	st := rs.s.revlabSvc().store
	entry, err := st.UpsertResearchEntry(ctx, revlabstore.ResearchEntryRecord{
		ID: "delivery-fact", TargetID: id, LineID: "one", Kind: "fact", Title: "Reviewed result", Body: "Current snapshot", NodeID: "alpha", LedgerStatus: "reviewed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertVerificationPlan(ctx, revlabstore.VerificationPlan{
		ID: "delivery-verification", TargetID: id, NodeID: "alpha", Title: "Fixture check", Mode: "controlled_field_test", Status: "completed", Verdict: "pass", RestoreStatus: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	base := "/api/revlab/targets/" + id + "/export-report?project_id=p1&delivery=formal&raw=1&audience="
	for _, audience := range []string{"rd", "security", "executive", "ci"} {
		status, headers, body := doReportHTTP(t, rs, base+audience)
		if status != http.StatusOK || headers.Get("X-Revlab-Report-Delivery") != "formal" || headers.Get("Cache-Control") != "no-store" || len(body) == 0 {
			t.Fatalf("formal %s: %d %v %s", audience, status, headers, body)
		}
		if audience == "rd" && !strings.Contains(string(body), "Current snapshot") {
			t.Fatal("formal document omitted current ledger")
		}
	}
	entry.LedgerStatus = "stale"
	if _, err := st.UpsertResearchEntry(ctx, entry); err != nil {
		t.Fatal(err)
	}
	revlabExpectStatus(t, rs, http.MethodGet, base+"rd", nil, http.StatusConflict)
}
