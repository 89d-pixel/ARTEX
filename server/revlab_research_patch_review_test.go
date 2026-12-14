package server

import (
	"context"
	"net/http"
	"testing"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

func TestRevlabPatchReviewOwnership(t *testing.T) {
	rs, _, target := revlabSummaryFixture(t)
	st := rs.s.revlabSvc().store
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		patch  map[string]any
		line   string
		task   int64
		status string
	}{
		{"line", map[string]any{"line_id": "two"}, "two", 7, "stale"},
		{"task", map[string]any{"task_id": 8}, "one", 8, "stale"},
		{"detach", map[string]any{"task_id": 0}, "one", 0, "stale"},
		{"both", map[string]any{"line_id": "two", "task_id": 8, "ledger_status": "draft"}, "two", 8, "draft"},
		{"body", map[string]any{"body": "new claim"}, "one", 7, "stale"},
		{"refs", map[string]any{"evidence_refs": []string{"beta"}}, "one", 7, "stale"},
		{"unchanged", map[string]any{"line_id": " one ", "task_id": 7, "title": " Claim "}, "one", 7, "reviewed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := st.UpsertResearchEntry(ctx, revlabstore.ResearchEntryRecord{
				ID: "patch-" + tc.name, TargetID: target, LineID: "one", TaskID: 7,
				Kind: "fact", Title: "Claim", NodeID: "alpha", LedgerStatus: "evidenced",
			})
			if err != nil {
				t.Fatal(err)
			}
			read := func() revlabstore.ResearchEntryRecord {
				t.Helper()
				got, ok, err := st.GetResearchEntryByScope(ctx, target, "p1", e.ID)
				if err != nil || !ok {
					t.Fatalf("load entry: found=%v err=%v", ok, err)
				}
				return got
			}
			path := "/api/revlab/targets/" + target + "/research/entries/" + e.ID
			const query = "?project_id=p1"
			revlabExpectStatus(t, rs, http.MethodPatch, path+"/review"+query, map[string]any{
				"ledger_status": "reviewed", "expected_version": e.Version,
			}, http.StatusOK)
			prev := read()
			if prev.ReviewedAt == nil || prev.ReviewedBy == "" || prev.LedgerStatus != "reviewed" {
				t.Fatalf("review missing: %+v", prev)
			}
			tc.patch["expected_version"] = prev.Version
			revlabExpectStatus(t, rs, http.MethodPatch, path+query, tc.patch, http.StatusOK)
			revlabExpectStatus(t, rs, http.MethodPatch, path+query, map[string]any{
				"task_id": 99, "expected_version": prev.Version,
			}, http.StatusConflict)
			got := read()
			if got.Version != prev.Version+1 || got.LineID != tc.line || got.TaskID != tc.task || revlabstore.DeriveLedgerStatus(got) != tc.status {
				t.Fatalf("wrong persisted version, scope or status: %+v", got)
			}
			revs := revlabstore.ReadEntryRevisions(got)
			if len(revs) != len(revlabstore.ReadEntryRevisions(prev))+1 || len(revs) < 2 || revs[len(revs)-2].Action != "reviewed" {
				t.Fatalf("review history changed: %+v", revs)
			}
			last := revs[len(revs)-1]
			if last.Action != "updated" || last.Actor == "" || last.FromState != "reviewed" || last.ToState != tc.status {
				t.Fatalf("bad update revision: %+v", last)
			}
			if tc.status == "reviewed" {
				if got.ReviewedAt == nil || !got.ReviewedAt.Equal(*prev.ReviewedAt) || got.ReviewedBy != prev.ReviewedBy {
					t.Fatal("normalized no-op invalidated review")
				}
			} else if got.ReviewedAt != nil || got.ReviewedBy != "" || last.Note == "" {
				t.Fatalf("review stamps retained or no audit note: %+v", got)
			}
		})
	}
}
