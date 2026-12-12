package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/revlab"
	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

// gatedSSEWriter is a thread-safe http.ResponseWriter + http.Flusher that lets
// tests deterministically pause an SSE handler on a specific frame and observe
// every emitted frame without sleeps or timing assumptions.
type gatedSSEWriter struct {
	mu           sync.Mutex
	header       http.Header
	statusCode   int
	buf          bytes.Buffer
	connectedCh  chan struct{}
	connected    bool
	pauseMatch   string
	pausedCh     chan struct{}
	releaseCh    chan struct{}
	pausedOnce   bool
	notifyMatch  string
	notifiedCh   chan struct{}
	notifiedOnce bool
}

func newGatedSSEWriter(pauseMatch, notifyMatch string) *gatedSSEWriter {
	return &gatedSSEWriter{
		header:      make(http.Header),
		connectedCh: make(chan struct{}),
		pauseMatch:  pauseMatch,
		pausedCh:    make(chan struct{}),
		releaseCh:   make(chan struct{}),
		notifyMatch: notifyMatch,
		notifiedCh:  make(chan struct{}),
	}
}

func (g *gatedSSEWriter) Header() http.Header {
	return g.header
}

func (g *gatedSSEWriter) WriteHeader(code int) {
	g.mu.Lock()
	g.statusCode = code
	g.mu.Unlock()
}

func (g *gatedSSEWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	n, err := g.buf.Write(p)
	chunk := string(p)
	shouldPause := false
	if g.pauseMatch != "" && !g.pausedOnce && strings.Contains(chunk, g.pauseMatch) {
		g.pausedOnce = true
		shouldPause = true
	}
	if g.notifyMatch != "" && !g.notifiedOnce && strings.Contains(chunk, g.notifyMatch) {
		g.notifiedOnce = true
		close(g.notifiedCh)
	}
	g.mu.Unlock()

	if shouldPause {
		close(g.pausedCh)
		<-g.releaseCh
	}
	return n, err
}

func (g *gatedSSEWriter) Flush() {
	g.mu.Lock()
	if !g.connected && strings.Contains(g.buf.String(), ": connected") {
		g.connected = true
		close(g.connectedCh)
	}
	g.mu.Unlock()
}

func (g *gatedSSEWriter) BodyString() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.String()
}

type parsedSSEFrame struct {
	ID    int64
	Event revlabstore.TimelineEvent
}

func parseSSEFrames(t *testing.T, body string) ([]parsedSSEFrame, []string) {
	t.Helper()
	var frames []parsedSSEFrame
	var comments []string

	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var curID int64
	hasID := false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, ":"):
			comments = append(comments, strings.TrimSpace(strings.TrimPrefix(line, ":")))
		case strings.HasPrefix(line, "id:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				t.Fatalf("invalid SSE id %q: %v", raw, err)
			}
			curID = id
			hasID = true
		case strings.HasPrefix(line, "data:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var ev revlabstore.TimelineEvent
			if err := json.Unmarshal([]byte(raw), &ev); err != nil {
				t.Fatalf("invalid SSE data JSON %q: %v", raw, err)
			}
			if !hasID {
				t.Fatalf("received data frame without id: %q", raw)
			}
			frames = append(frames, parsedSSEFrame{ID: curID, Event: ev})
			hasID = false
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan SSE body: %v", err)
	}
	return frames, comments
}

func seedSyncTarget(t *testing.T, rs *revlabTestServer, id string) {
	t.Helper()
	if err := rs.s.revlabSvc().store.UpsertTarget(context.Background(), revlabstore.TargetRecord{
		ID:       id,
		Kind:     revlab.TargetKind("apk"),
		Platform: revlab.PlatformAndroid,
		SHA256:   "sha256-" + id,
		Label:    "SyncTest-" + id,
	}); err != nil {
		t.Fatalf("UpsertTarget %s: %v", id, err)
	}
}

func newSSERequest(ctx context.Context, token, targetID, lastEventID string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/revlab/targets/"+targetID+"/events/stream", nil).WithContext(ctx)
	req.SetPathValue("id", targetID)
	req.Header.Set("Authorization", "Bearer "+token)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	return req
}

func TestRevlabSSE_DeterministicSlowConsumerTailOverflowRecovery(t *testing.T) {
	t.Run("overflow_wakeup_recovers_all_tail_events_without_future_writes", func(t *testing.T) {
		rs := newRevlabTestServer(t, "", "")
		const tid = "tgt-sse-overflow"
		const totalEvents = 120 // > revlabEventSubBuffer (64)
		seedSyncTarget(t, rs, tid)

		bus := rs.s.revlabSvc().events()
		// Set an hour-long heartbeat so recovery MUST happen via overflow wakeup, not heartbeat.
		bus.setHeartbeatPeriod(time.Hour)

		reqCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		gw := newGatedSSEWriter("id: 1\n", fmt.Sprintf("id: %d\n", totalEvents))
		req := newSSERequest(reqCtx, rs.token, tid, "0")

		done := make(chan struct{})
		go func() {
			defer close(done)
			rs.s.revlabTargetEventsStream(gw, req)
		}()

		select {
		case <-gw.connectedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE connected comment")
		}

		// Publish event #1 and wait until the SSE handler goroutine is deterministically
		// paused inside writeEvent(ev #1), unable to drain sub.ch.
		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "burst",
			Title:    "event-1",
			Summary:  "seq=1",
		}); err != nil {
			t.Fatalf("publish event 1: %v", err)
		}

		select {
		case <-gw.pausedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE writer gate on event #1")
		}

		// Burst events 2..120 while consumer is frozen; channel capacity (64) MUST overflow.
		for seq := 2; seq <= totalEvents; seq++ {
			if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
				TargetID: tid,
				Kind:     "burst",
				Title:    fmt.Sprintf("event-%d", seq),
				Summary:  fmt.Sprintf("seq=%d", seq),
			}); err != nil {
				t.Fatalf("publish event %d: %v", seq, err)
			}
		}

		// Prove deterministically that queue overflow occurred on the live subscriber.
		if !bus.anySubscriberOverflowed(tid) {
			t.Fatal("expected subscriber overflowed flag to be true after bursting 119 events into cap-64 queue")
		}

		// STOP producing any further events, then unfreeze the slow consumer.
		close(gw.releaseCh)

		select {
		case <-gw.notifiedCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for tail event #%d after overflow recovery; body len=%d", totalEvents, len(gw.BodyString()))
		}

		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE handler to exit")
		}

		frames, _ := parseSSEFrames(t, gw.BodyString())
		if len(frames) != totalEvents {
			t.Fatalf("expected exactly %d SSE frames, got %d", totalEvents, len(frames))
		}
		for i, f := range frames {
			wantSeq := int64(i + 1)
			if f.ID != wantSeq || f.Event.Seq != wantSeq {
				t.Fatalf("frame[%d] = (id=%d, seq=%d), want %d (strict ascending, zero gaps/duplicates)", i, f.ID, f.Event.Seq, wantSeq)
			}
		}
	})

	t.Run("heartbeat_catchup_recovers_persisted_tail_without_bus_publish", func(t *testing.T) {
		rs := newRevlabTestServer(t, "", "")
		const tid = "tgt-sse-hb-catchup"
		seedSyncTarget(t, rs, tid)

		bus := rs.s.revlabSvc().events()
		bus.setHeartbeatPeriod(25 * time.Millisecond)

		reqCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		gw := newGatedSSEWriter("", "id: 2\n")
		req := newSSERequest(reqCtx, rs.token, tid, "0")

		done := make(chan struct{})
		go func() {
			defer close(done)
			rs.s.revlabTargetEventsStream(gw, req)
		}()

		select {
		case <-gw.connectedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE connected")
		}

		// Persist two events directly in the store (bypassing bus.publish) to verify
		// heartbeat catch-up delivers persisted tail events automatically.
		for i := 1; i <= 2; i++ {
			if _, err := rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
				TargetID: tid,
				Kind:     "out_of_band",
				Title:    fmt.Sprintf("oob-%d", i),
			}); err != nil {
				t.Fatalf("AppendTimelineEvent %d: %v", i, err)
			}
		}

		select {
		case <-gw.notifiedCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for heartbeat catch-up of out-of-band events; body=%q", gw.BodyString())
		}

		cancel()
		<-done

		frames, _ := parseSSEFrames(t, gw.BodyString())
		if len(frames) != 2 || frames[0].ID != 1 || frames[1].ID != 2 {
			t.Fatalf("expected frames [1, 2], got %+v", frames)
		}
	})
}

func TestRevlabSSE_BackfillFailureNeverSkipsGap(t *testing.T) {
	t.Run("store_error_during_gap_backfill_closes_stream_without_advancing_cursor", func(t *testing.T) {
		rs := newRevlabTestServer(t, "", "")
		const tid = "tgt-sse-gap-err"
		seedSyncTarget(t, rs, tid)

		bus := rs.s.revlabSvc().events()
		bus.setHeartbeatPeriod(time.Hour)

		reqCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		gw := newGatedSSEWriter("", "id: 1\n")
		req := newSSERequest(reqCtx, rs.token, tid, "0")

		done := make(chan struct{})
		go func() {
			defer close(done)
			rs.s.revlabTargetEventsStream(gw, req)
		}()

		select {
		case <-gw.connectedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE connected")
		}

		// Deliver event #1 normally so lastSentSeq = 1.
		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-1",
		}); err != nil {
			t.Fatalf("publish ev-1: %v", err)
		}
		select {
		case <-gw.notifiedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for id: 1")
		}

		// Persist #2 and #3 directly without bus publish so #4 creates a gap (4 > 1+1).
		for _, seq := range []int{2, 3} {
			if _, err := rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
				TargetID: tid,
				Kind:     "step",
				Title:    fmt.Sprintf("ev-%d", seq),
			}); err != nil {
				t.Fatalf("append ev-%d: %v", seq, err)
			}
		}

		// Inject backfill store error.
		bus.mu.Lock()
		bus.listAfterFn = func(ctx context.Context, targetID string, sinceSeq int64, limit int) ([]revlabstore.TimelineEvent, error) {
			return nil, errors.New("simulated timeline db failure")
		}
		bus.mu.Unlock()

		// Publish #4 on the live bus -> triggers backfillTimelineGap for [2..3].
		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-4-must-not-emit",
		}); err != nil {
			t.Fatalf("publish ev-4: %v", err)
		}

		// Stream MUST close on its own without emitting ev-4.
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("expected SSE handler to close stream on unrecoverable backfill error")
		}

		body := gw.BodyString()
		frames, comments := parseSSEFrames(t, body)
		if len(frames) != 1 || frames[0].ID != 1 {
			t.Fatalf("expected ONLY frame id=1 before resync close, got %+v (body=%q)", frames, body)
		}
		if strings.Contains(body, "ev-4-must-not-emit") {
			t.Fatalf("stream emitted event #4 across unrecovered gap: %q", body)
		}
		foundResync := false
		for _, c := range comments {
			if strings.Contains(c, "resync required last_seq=1") {
				foundResync = true
			}
		}
		if !foundResync {
			t.Fatalf("expected resync required comment for last_seq=1, got comments=%v", comments)
		}
	})

	t.Run("incomplete_gap_fill_never_emits_future_event_or_advances_cursor", func(t *testing.T) {
		rs := newRevlabTestServer(t, "", "")
		const tid = "tgt-sse-gap-incomplete"
		seedSyncTarget(t, rs, tid)

		bus := rs.s.revlabSvc().events()
		bus.setHeartbeatPeriod(time.Hour)

		reqCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		gw := newGatedSSEWriter("", "id: 1\n")
		req := newSSERequest(reqCtx, rs.token, tid, "0")

		done := make(chan struct{})
		go func() {
			defer close(done)
			rs.s.revlabTargetEventsStream(gw, req)
		}()

		<-gw.connectedCh

		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-1",
		}); err != nil {
			t.Fatalf("publish ev-1: %v", err)
		}
		<-gw.notifiedCh

		ev2, err := rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-2",
		})
		if err != nil {
			t.Fatalf("append ev-2: %v", err)
		}
		if _, err := rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-3-missing-in-backfill",
		}); err != nil {
			t.Fatalf("append ev-3: %v", err)
		}

		// Simulate a backfill query that returns event #2 but omits #3 (incomplete gap).
		bus.mu.Lock()
		bus.listAfterFn = func(ctx context.Context, targetID string, sinceSeq int64, limit int) ([]revlabstore.TimelineEvent, error) {
			if sinceSeq < 2 {
				return []revlabstore.TimelineEvent{ev2}, nil
			}
			return nil, nil
		}
		bus.mu.Unlock()

		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-4-must-not-emit",
		}); err != nil {
			t.Fatalf("publish ev-4: %v", err)
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("expected SSE handler to close stream on incomplete gap backfill")
		}

		body := gw.BodyString()
		frames, comments := parseSSEFrames(t, body)
		if len(frames) != 2 || frames[0].ID != 1 || frames[1].ID != 2 {
			t.Fatalf("expected ONLY contiguous frames [1, 2], got %+v (body=%q)", frames, body)
		}
		if strings.Contains(body, "ev-4-must-not-emit") {
			t.Fatalf("stream emitted event #4 across missing event #3: %q", body)
		}
		foundResync := false
		for _, c := range comments {
			if strings.Contains(c, "resync required last_seq=2") {
				foundResync = true
			}
		}
		if !foundResync {
			t.Fatalf("expected resync required comment for last_seq=2, got comments=%v", comments)
		}
	})

	t.Run("hole_inside_backfill_batch_stops_before_hole", func(t *testing.T) {
		rs := newRevlabTestServer(t, "", "")
		const tid = "tgt-sse-gap-hole"
		seedSyncTarget(t, rs, tid)

		bus := rs.s.revlabSvc().events()
		bus.setHeartbeatPeriod(time.Hour)

		reqCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		gw := newGatedSSEWriter("", "id: 1\n")
		req := newSSERequest(reqCtx, rs.token, tid, "0")

		done := make(chan struct{})
		go func() {
			defer close(done)
			rs.s.revlabTargetEventsStream(gw, req)
		}()

		<-gw.connectedCh

		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-1",
		}); err != nil {
			t.Fatalf("publish ev-1: %v", err)
		}
		<-gw.notifiedCh

		ev2, _ := rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid, Kind: "step", Title: "ev-2",
		})
		_, _ = rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid, Kind: "step", Title: "ev-3",
		})
		ev4, _ := rs.s.revlabSvc().store.AppendTimelineEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid, Kind: "step", Title: "ev-4-after-hole",
		})

		// Return [ev2, ev4] (missing seq 3!) from backfill.
		bus.mu.Lock()
		bus.listAfterFn = func(ctx context.Context, targetID string, sinceSeq int64, limit int) ([]revlabstore.TimelineEvent, error) {
			return []revlabstore.TimelineEvent{ev2, ev4}, nil
		}
		bus.mu.Unlock()

		if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "step",
			Title:    "ev-5-must-not-emit",
		}); err != nil {
			t.Fatalf("publish ev-5: %v", err)
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("expected SSE handler to close stream when backfill batch contains a hole")
		}

		body := gw.BodyString()
		frames, _ := parseSSEFrames(t, body)
		if len(frames) != 2 || frames[0].ID != 1 || frames[1].ID != 2 {
			t.Fatalf("expected ONLY frames [1, 2], got %+v", frames)
		}
		if strings.Contains(body, "ev-4-after-hole") || strings.Contains(body, "ev-5-must-not-emit") {
			t.Fatalf("stream advanced past missing seq #3: %q", body)
		}
	})
}

func TestRevlabSyncHub_CleanupTargetReleasesPublishLock(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	const tid = "tgt-cleanup-lock"
	seedSyncTarget(t, rs, tid)

	bus := rs.s.revlabSvc().events()
	if _, err := rs.s.revlabPublishEvent(context.Background(), revlabstore.TimelineEvent{
		TargetID: tid,
		Kind:     "init",
		Title:    "seed",
	}); err != nil {
		t.Fatalf("revlabPublishEvent: %v", err)
	}

	if !bus.hasPublishLock(tid) {
		t.Fatal("expected publish lock to exist after publishing event")
	}

	sub, unsub := bus.subscribe(tid)
	defer unsub()
	if bus.subscriberCount(tid) != 1 {
		t.Fatalf("expected 1 active subscriber, got %d", bus.subscriberCount(tid))
	}

	// Delete target via HTTP handler -> must clean up publish lock and close subscribers.
	code, raw := rs.do(t, http.MethodDelete, "/api/revlab/targets/"+tid, nil)
	if code != http.StatusOK {
		t.Fatalf("DELETE /api/revlab/targets/%s = %d (%s)", tid, code, raw)
	}

	if bus.hasPublishLock(tid) {
		t.Fatal("expected CleanupTarget to remove publish lock entry after target deletion")
	}
	if bus.subscriberCount(tid) != 0 {
		t.Fatalf("expected 0 subscribers after target deletion, got %d", bus.subscriberCount(tid))
	}
	select {
	case _, open := <-sub.ch:
		if open {
			t.Fatal("expected subscriber channel to be closed on target deletion")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subscriber channel close on CleanupTarget")
	}
}

func TestRevlabGlobalSearch_FindsTimelineEventsBeyond500(t *testing.T) {
	rs := newRevlabTestServer(t, "", "")
	const tid = "tgt-search-beyond-500"
	seedSyncTarget(t, rs, tid)

	ctx := context.Background()
	for i := 1; i <= 600; i++ {
		ev := revlabstore.TimelineEvent{
			TargetID: tid,
			Kind:     "trace_hit",
			Title:    fmt.Sprintf("Trace event #%d", i),
			Summary:  fmt.Sprintf("routine telemetry #%d", i),
			NodeID:   fmt.Sprintf("node_%04d", i),
		}
		if i == 585 {
			ev.Title = "Critical bypass marker"
			ev.Summary = "observed unique_keyword_seq585_found in anti-cheat hook"
		}
		if i == 590 {
			ev.Payload = map[string]any{"signature": "payload_token_seq590_deep"}
		}
		if _, err := rs.s.revlabSvc().store.AppendTimelineEvent(ctx, ev); err != nil {
			t.Fatalf("AppendTimelineEvent %d: %v", i, err)
		}
	}

	// 1. Search with scope=all must find event #585 (beyond old 500 ascending cap).
	code, raw := rs.do(t, http.MethodGet, "/api/revlab/targets/"+tid+"/search?q=unique_keyword_seq585_found&scope=all", nil)
	if code != http.StatusOK {
		t.Fatalf("search scope=all status=%d body=%s", code, raw)
	}
	var resp struct {
		Total   int                  `json:"total"`
		Results []revlabSearchResult `json:"results"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode search response: %v", err)
	}
	found585 := false
	for _, r := range resp.Results {
		if r.ID == "timeline:585" && r.Kind == "evidence" {
			found585 = true
			break
		}
	}
	if !found585 {
		t.Fatalf("expected global search to find timeline:585 beyond 500 events, got %+v", resp.Results)
	}

	// 2. Search with scope=evidence must also find payload-only keyword at event #590.
	code, raw = rs.do(t, http.MethodGet, "/api/revlab/targets/"+tid+"/search?q=payload_token_seq590_deep&scope=evidence", nil)
	if code != http.StatusOK {
		t.Fatalf("search scope=evidence status=%d body=%s", code, raw)
	}
	resp.Results = nil
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode payload search response: %v", err)
	}
	found590 := false
	for _, r := range resp.Results {
		if r.ID == "timeline:590" && r.Kind == "evidence" {
			found590 = true
			break
		}
	}
	if !found590 {
		t.Fatalf("expected evidence search to find payload match timeline:590, got %+v", resp.Results)
	}
}
