package store

import (
	"context"
	"fmt"
	"testing"
)

func TestSearchTimelineEventsBeyond500AndOrdering(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, nil)
	if err != nil {
		t.Fatalf("Open memory store: %v", err)
	}

	const tid = "tgt-search-600"
	for i := 1; i <= 620; i++ {
		ev := TimelineEvent{
			TargetID: tid,
			Kind:     "graph_delta",
			Title:    fmt.Sprintf("Event #%d", i),
			Summary:  fmt.Sprintf("generic update %d", i),
			NodeID:   fmt.Sprintf("fn_%04d", i),
		}
		switch i {
		case 12:
			ev.Summary = "SharedKeyword early hit"
		case 585:
			ev.Summary = "SharedKeyword unique_seq585_marker"
		case 605:
			ev.Payload = map[string]any{"secret_token": "Payload_Needle_605"}
		}
		if _, err := st.AppendTimelineEvent(ctx, ev); err != nil {
			t.Fatalf("AppendTimelineEvent %d: %v", i, err)
		}
	}

	// Unique keyword beyond 500 must be found.
	hits, err := st.SearchTimelineEvents(ctx, tid, "UNIQUE_SEQ585_MARKER", 50)
	if err != nil {
		t.Fatalf("SearchTimelineEvents unique: %v", err)
	}
	if len(hits) != 1 || hits[0].Seq != 585 {
		t.Fatalf("expected single hit at seq=585, got %+v", hits)
	}

	// Payload match beyond 500 must be found case-insensitively and isolated by clone.
	payloadHits, err := st.SearchTimelineEvents(ctx, tid, "payload_needle_605", 50)
	if err != nil {
		t.Fatalf("SearchTimelineEvents payload: %v", err)
	}
	if len(payloadHits) != 1 || payloadHits[0].Seq != 605 {
		t.Fatalf("expected single payload hit at seq=605, got %+v", payloadHits)
	}
	payloadHits[0].Payload["secret_token"] = "mutated"
	recheck, err := st.SearchTimelineEvents(ctx, tid, "payload_needle_605", 50)
	if err != nil || len(recheck) != 1 || recheck[0].Payload["secret_token"] != "Payload_Needle_605" {
		t.Fatalf("expected deep-cloned payload isolation, got %+v err=%v", recheck, err)
	}

	// Shared keyword must return newest first (seq DESC: 585 before 12).
	shared, err := st.SearchTimelineEvents(ctx, tid, "sharedkeyword", 10)
	if err != nil {
		t.Fatalf("SearchTimelineEvents shared: %v", err)
	}
	if len(shared) != 2 || shared[0].Seq != 585 || shared[1].Seq != 12 {
		t.Fatalf("expected newest-first [585, 12], got %+v", shared)
	}

	// ListTimelineEventsAfter helper returns strictly seq > sinceSeq ascending.
	tail, err := st.ListTimelineEventsAfter(ctx, tid, 617, 10)
	if err != nil {
		t.Fatalf("ListTimelineEventsAfter: %v", err)
	}
	if len(tail) != 3 || tail[0].Seq != 618 || tail[1].Seq != 619 || tail[2].Seq != 620 {
		t.Fatalf("expected [618, 619, 620], got %+v", tail)
	}
}
