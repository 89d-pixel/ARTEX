package server

// RevLab real-time target event bus, SSE incremental sync stream (with
// Last-Event-ID / since_seq gap-free replay), and unified timeline API.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	revlabstore "github.com/Autumn-27/artex/revlab/store"
)

const (
	revlabEventSubBuffer     = 64
	revlabSSEHeartbeatPeriod = 15 * time.Second
	revlabSSEWriteTimeout    = 15 * time.Second
	revlabTimelineMaxLimit   = 1000
	revlabTimelineDefLimit   = 200
)

type timelineListAfterFunc func(ctx context.Context, targetID string, sinceSeq int64, limit int) ([]revlabstore.TimelineEvent, error)
type timelineWriteEventFunc func(ev revlabstore.TimelineEvent) error

// revlabEventSub represents one SSE subscriber queue with explicit overflow
// tracking so slow consumers immediately self-heal from persistent storage
// even if no further events are produced after a burst (G2 / R2-P1-01).
type revlabEventSub struct {
	ch         chan revlabstore.TimelineEvent
	wakeup     chan struct{}
	overflowed atomic.Bool
}

// revlabEventBus is an in-process per-target fan-out hub for TimelineEvents.
type revlabEventBus struct {
	mu              sync.RWMutex
	subs            map[string]map[*revlabEventSub]struct{}
	closed          bool
	heartbeatPeriod time.Duration
	subBuffer       int
	listAfterFn     timelineListAfterFunc
	publishLockMu   sync.Mutex
	publishLocks    map[string]*sync.Mutex
}

func newRevlabEventBus() *revlabEventBus {
	return &revlabEventBus{
		subs:            make(map[string]map[*revlabEventSub]struct{}),
		heartbeatPeriod: revlabSSEHeartbeatPeriod,
		subBuffer:       revlabEventSubBuffer,
		publishLocks:    make(map[string]*sync.Mutex),
	}
}

func (b *revlabEventBus) getHeartbeatPeriod() time.Duration {
	b.mu.RLock()
	d := b.heartbeatPeriod
	b.mu.RUnlock()
	if d <= 0 {
		return revlabSSEHeartbeatPeriod
	}
	return d
}

func (b *revlabEventBus) setHeartbeatPeriod(d time.Duration) {
	b.mu.Lock()
	b.heartbeatPeriod = d
	b.mu.Unlock()
}

func (b *revlabEventBus) getSubBuffer() int {
	b.mu.RLock()
	n := b.subBuffer
	b.mu.RUnlock()
	if n <= 0 {
		return revlabEventSubBuffer
	}
	return n
}

func (b *revlabEventBus) getListAfterFn(store *revlabstore.Store) timelineListAfterFunc {
	b.mu.RLock()
	fn := b.listAfterFn
	b.mu.RUnlock()
	if fn != nil {
		return fn
	}
	return store.ListTimelineEventsAfter
}

func (b *revlabEventBus) targetPublishLock(targetID string) *sync.Mutex {
	b.publishLockMu.Lock()
	defer b.publishLockMu.Unlock()
	m, ok := b.publishLocks[targetID]
	if !ok {
		m = &sync.Mutex{}
		b.publishLocks[targetID] = m
	}
	return m
}

func (b *revlabEventBus) hasPublishLock(targetID string) bool {
	targetID = strings.TrimSpace(targetID)
	b.publishLockMu.Lock()
	defer b.publishLockMu.Unlock()
	_, ok := b.publishLocks[targetID]
	return ok
}

func (b *revlabEventBus) subscriberCount(targetID string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs[targetID])
}

func (b *revlabEventBus) anySubscriberOverflowed(targetID string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for sub := range b.subs[targetID] {
		if sub.overflowed.Load() {
			return true
		}
	}
	return false
}

// CleanupTarget closes any active SSE subscribers for a deleted target and
// releases its per-target publish mutex entry to prevent unbounded map growth
// across target create/delete cycles (R2-P2-05).
func (b *revlabEventBus) CleanupTarget(targetID string) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return
	}
	b.mu.Lock()
	if set := b.subs[targetID]; set != nil {
		for sub := range set {
			close(sub.ch)
		}
		delete(b.subs, targetID)
	}
	b.mu.Unlock()

	b.publishLockMu.Lock()
	m, ok := b.publishLocks[targetID]
	b.publishLockMu.Unlock()
	if !ok {
		return
	}
	// Wait for any in-flight revlabPublishEvent holding m to finish before
	// removing the entry from publishLocks so two writers can never lock
	// different mutex instances for the same target concurrently.
	m.Lock()
	b.publishLockMu.Lock()
	if b.publishLocks[targetID] == m {
		delete(b.publishLocks, targetID)
	}
	b.publishLockMu.Unlock()
	m.Unlock()
}

func (b *revlabEventBus) subscribe(targetID string) (*revlabEventSub, func()) {
	sub := &revlabEventSub{
		ch:     make(chan revlabstore.TimelineEvent, b.getSubBuffer()),
		wakeup: make(chan struct{}, 1),
	}
	b.mu.Lock()
	if b.closed {
		close(sub.ch)
		b.mu.Unlock()
		return sub, func() {}
	}
	if b.subs == nil {
		b.subs = make(map[string]map[*revlabEventSub]struct{})
	}
	set := b.subs[targetID]
	if set == nil {
		set = make(map[*revlabEventSub]struct{})
		b.subs[targetID] = set
	}
	set[sub] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if set := b.subs[targetID]; set != nil {
				if _, ok := set[sub]; ok {
					delete(set, sub)
					close(sub.ch)
				}
				if len(set) == 0 {
					delete(b.subs, targetID)
				}
			}
			b.mu.Unlock()
		})
	}
	return sub, unsub
}

func (b *revlabEventBus) publish(ev revlabstore.TimelineEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed || len(b.subs) == 0 {
		return
	}
	for sub := range b.subs[ev.TargetID] {
		select {
		case sub.ch <- ev:
		default:
			// Slow subscriber queue overflow: mark overflowed and wake the SSE loop
			// so it immediately catches up from persistent storage even if no new
			// events arrive afterward (G2 / R2-P1-01).
			sub.overflowed.Store(true)
			select {
			case sub.wakeup <- struct{}{}:
			default:
			}
		}
	}
}

func (b *revlabEventBus) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for targetID, set := range b.subs {
		for sub := range set {
			close(sub.ch)
		}
		delete(b.subs, targetID)
	}
}

// events returns the lazily-initialized per-service event bus safely under mutex.
func (svc *revlabService) events() *revlabEventBus {
	svc.eventBusMu.Lock()
	defer svc.eventBusMu.Unlock()
	if svc.eventBus == nil {
		svc.eventBus = newRevlabEventBus()
	}
	return svc.eventBus
}

// cleanupTargetEvents releases event bus state (subscribers + publish lock) for targetID.
func (svc *revlabService) cleanupTargetEvents(targetID string) {
	if svc == nil {
		return
	}
	svc.eventBusMu.Lock()
	bus := svc.eventBus
	svc.eventBusMu.Unlock()
	if bus != nil {
		bus.CleanupTarget(targetID)
	}
}

// backfillTimelineGap loads and emits all persisted timeline events in
// (lastSentSeq .. targetSeq-1] in strict contiguous ascending order.
// It returns ok=false on any store error, write error, sequence hole, or
// incomplete fill so callers never advance the client cursor past a gap (R2-P1-02).
func backfillTimelineGap(
	ctx context.Context,
	targetID string,
	lastSentSeq int64,
	targetSeq int64,
	listAfter timelineListAfterFunc,
	writeEvent timelineWriteEventFunc,
) (int64, bool) {
	for targetSeq > lastSentSeq+1 {
		batch, err := listAfter(ctx, targetID, lastSentSeq, revlabTimelineDefLimit)
		if err != nil || len(batch) == 0 {
			return lastSentSeq, false
		}
		progressed := false
		reachedTarget := false
		for _, m := range batch {
			if m.Seq <= lastSentSeq {
				continue
			}
			if m.Seq >= targetSeq {
				reachedTarget = true
				break
			}
			if m.Seq > lastSentSeq+1 {
				// Persisted sequence hole before targetSeq; never skip past it.
				return lastSentSeq, false
			}
			if err := writeEvent(m); err != nil {
				return lastSentSeq, false
			}
			lastSentSeq = m.Seq
			progressed = true
		}
		if lastSentSeq >= targetSeq-1 {
			return lastSentSeq, true
		}
		if reachedTarget || !progressed || len(batch) < revlabTimelineDefLimit {
			return lastSentSeq, false
		}
	}
	return lastSentSeq, true
}

// catchUpTimelineEvents drains all persisted timeline events after lastSentSeq
// in 200-event batches until caught up with the persisted high-water mark,
// refusing to skip across any missing sequence hole.
func catchUpTimelineEvents(
	ctx context.Context,
	targetID string,
	lastSentSeq int64,
	listAfter timelineListAfterFunc,
	writeEvent timelineWriteEventFunc,
) (int64, bool) {
	for {
		batch, err := listAfter(ctx, targetID, lastSentSeq, revlabTimelineDefLimit)
		if err != nil {
			return lastSentSeq, false
		}
		if len(batch) == 0 {
			return lastSentSeq, true
		}
		progressed := false
		for _, m := range batch {
			if m.Seq <= lastSentSeq {
				continue
			}
			if m.Seq > lastSentSeq+1 {
				return lastSentSeq, false
			}
			if err := writeEvent(m); err != nil {
				return lastSentSeq, false
			}
			lastSentSeq = m.Seq
			progressed = true
		}
		if !progressed || len(batch) < revlabTimelineDefLimit {
			return lastSentSeq, true
		}
	}
}

// revlabPublishEvent persists ev to the monotonic per-target timeline store and
// fans it out immediately to all active SSE subscribers for ev.TargetID.
// A per-target publish lock ensures broadcast order matches persisted seq order (P1-02).
func (s *Server) revlabPublishEvent(ctx context.Context, ev revlabstore.TimelineEvent) (revlabstore.TimelineEvent, error) {
	svc := s.revlabSvc()
	if svc == nil || svc.store == nil {
		return revlabstore.TimelineEvent{}, fmt.Errorf("revlab store unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bus := svc.events()
	mu := bus.targetPublishLock(strings.TrimSpace(ev.TargetID))
	mu.Lock()
	defer mu.Unlock()

	saved, err := svc.store.AppendTimelineEvent(ctx, ev)
	if err != nil {
		return revlabstore.TimelineEvent{}, err
	}
	bus.publish(saved)
	return saved, nil
}

// revlabEmitEvent is a best-effort wrapper around revlabPublishEvent used by
// existing handlers so timeline emission never fails a primary mutation.
func (s *Server) revlabEmitEvent(ctx context.Context, ev revlabstore.TimelineEvent) {
	if _, err := s.revlabPublishEvent(ctx, ev); err != nil {
		log.Printf("[revlab] emit timeline event (%s/%s): %v", ev.TargetID, ev.Kind, err)
	}
}

// GET /api/revlab/targets/{id}/timeline
func (s *Server) revlabTargetTimeline(w http.ResponseWriter, r *http.Request) {
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	filter, ok := s.timelineScope(w, r, t.ID)
	if !ok {
		return
	}
	var sinceSeq int64
	if raw := strings.TrimSpace(q.Get("since_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, "invalid since_seq: want non-negative integer")
			return
		}
		sinceSeq = parsed
	}
	var fromSeq int64
	if raw := strings.TrimSpace(q.Get("from_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 1 {
			writeErr(w, http.StatusBadRequest, "invalid from_seq: want positive integer >= 1")
			return
		}
		fromSeq = parsed
	}
	limit := revlabTimelineDefLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid limit: want positive integer")
			return
		}
		if parsed > revlabTimelineMaxLimit {
			parsed = revlabTimelineMaxLimit
		}
		limit = parsed
	}
	kind := strings.TrimSpace(q.Get("kind"))
	store := s.revlabSvc().store

	var (
		events    []revlabstore.TimelineEvent
		latestSeq int64
		err       error
	)
	switch {
	case filter != nil:
		latestSeq, err = store.LatestTimelineSeq(r.Context(), t.ID)
		cursor := max(sinceSeq, fromSeq-1)
		latestPage := sinceSeq == 0 && fromSeq == 0
		for err == nil && cursor < latestSeq {
			page, readErr := store.ListTimelineEvents(r.Context(), t.ID, cursor, kind, 500)
			if readErr != nil {
				err = readErr
				break
			}
			if len(page) == 0 {
				break
			}
			for _, ev := range page {
				cursor = ev.Seq
				if cursor > latestSeq {
					break
				}
				if !filter(ev) {
					continue
				}
				events = append(events, ev)
				if len(events) == limit && !latestPage {
					latestSeq = cursor
					break
				}
			}
			if len(events) > limit {
				events = events[len(events)-limit:]
			}
		}
	case fromSeq > 0:
		effectiveFrom := fromSeq
		if sinceSeq+1 > effectiveFrom {
			effectiveFrom = sinceSeq + 1
		}
		events, err = store.ListTimelineEventsFrom(r.Context(), t.ID, effectiveFrom, kind, limit)
		if err == nil {
			latestSeq, err = store.LatestTimelineSeq(r.Context(), t.ID)
		}
	case sinceSeq > 0:
		events, err = store.ListTimelineEvents(r.Context(), t.ID, sinceSeq, kind, limit)
		if err == nil {
			latestSeq, err = store.LatestTimelineSeq(r.Context(), t.ID)
		}
	default:
		// Atomic snapshot + cursor read prevents any gap between initial fetch and SSE subscribe (P1-01).
		events, latestSeq, err = store.ListLatestTimelineWithCursor(r.Context(), t.ID, kind, limit)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list timeline events: "+err.Error())
		return
	}
	if events == nil {
		events = []revlabstore.TimelineEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_id":  t.ID,
		"events":     events,
		"latest_seq": latestSeq,
	})
}

// GET /api/revlab/targets/{id}/events/stream
func (s *Server) revlabTargetEventsStream(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, http.StatusUnauthorized, "token is invalid or expired")
		return
	}
	t, ok := s.revlabLoadTargetOr404(w, r)
	if !ok {
		return
	}

	filter, ok := s.timelineScope(w, r, t.ID)
	if !ok {
		return
	}
	var sinceSeq int64
	if rawHeader := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawHeader != "" {
		parsed, err := strconv.ParseInt(rawHeader, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, "invalid Last-Event-ID: want non-negative integer")
			return
		}
		sinceSeq = parsed
	}
	if rawQuery := strings.TrimSpace(r.URL.Query().Get("since_seq")); rawQuery != "" {
		parsed, err := strconv.ParseInt(rawQuery, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, "invalid since_seq: want non-negative integer")
			return
		}
		if parsed > sinceSeq {
			sinceSeq = parsed
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported by response writer")
		return
	}
	rc := http.NewResponseController(w)
	writeFramed := func(format string, args ...any) error {
		_ = rc.SetWriteDeadline(time.Now().Add(revlabSSEWriteTimeout))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return err
		}
		flusher.Flush()
		_ = rc.SetWriteDeadline(time.Time{})
		return nil
	}

	svc := s.revlabSvc()
	bus := svc.events()
	// Subscribe BEFORE loading backlog so events published during replay are never lost.
	sub, unsub := bus.subscribe(t.ID)
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func(ev revlabstore.TimelineEvent) error {
		if filter != nil && !filter(ev) {
			return nil
		}
		payload, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		// Use standard SSE message events (carrying ev.Kind in JSON payload) so
		// browser EventSource / SSEStream.onmessage receives every timeline event
		// without needing per-kind listener registration.
		return writeFramed("id: %d\ndata: %s\n\n", ev.Seq, payload)
	}

	listAfter := func(ctx context.Context, targetID string, sinceSeq int64, limit int) ([]revlabstore.TimelineEvent, error) {
		return bus.getListAfterFn(svc.store)(ctx, targetID, sinceSeq, limit)
	}

	// Send initial comment so HTTP clients receive headers immediately.
	if err := writeFramed(": connected target=%s\n\n", t.ID); err != nil {
		return
	}

	lastSentSeq := sinceSeq
	emitResyncAndClose := func() {
		_ = writeFramed(": resync required last_seq=%d\n\n", lastSentSeq)
	}

	if nextSeq, ok := catchUpTimelineEvents(r.Context(), t.ID, lastSentSeq, listAfter, writeEvent); !ok {
		lastSentSeq = nextSeq
		emitResyncAndClose()
		return
	} else {
		lastSentSeq = nextSeq
	}

	heartbeat := time.NewTicker(bus.getHeartbeatPeriod())
	defer heartbeat.Stop()

	var svcDone <-chan struct{}
	if svc.ctx != nil {
		svcDone = svc.ctx.Done()
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-svcDone:
			return
		case ev, open := <-sub.ch:
			if !open {
				return
			}
			if ev.Seq <= lastSentSeq {
				continue
			}
			// Gap recovery: if a slow-consumer drop or burst left a sequence hole,
			// backfill missing persisted events [lastSentSeq+1 .. ev.Seq-1] before emitting ev.
			// Never emit ev or advance lastSentSeq if the gap cannot be completely recovered (R2-P1-02).
			if ev.Seq > lastSentSeq+1 {
				nextSeq, ok := backfillTimelineGap(r.Context(), t.ID, lastSentSeq, ev.Seq, listAfter, writeEvent)
				lastSentSeq = nextSeq
				if !ok || lastSentSeq < ev.Seq-1 {
					emitResyncAndClose()
					return
				}
			}
			if ev.Seq <= lastSentSeq {
				continue
			}
			if err := writeEvent(ev); err != nil {
				return
			}
			lastSentSeq = ev.Seq
		case <-sub.wakeup:
			// Immediate overflow recovery: clear overflowed BEFORE reading the store so
			// any concurrent drop re-arms overflowed+wakeup, ensuring zero tail loss even
			// when event production stops completely (G2 / R2-P1-01).
			sub.overflowed.Swap(false)
			nextSeq, ok := catchUpTimelineEvents(r.Context(), t.ID, lastSentSeq, listAfter, writeEvent)
			lastSentSeq = nextSeq
			if !ok {
				emitResyncAndClose()
				return
			}
		case <-heartbeat.C:
			if !s.sessionOK(tok) {
				return
			}
			// Catch up from persistent storage on every heartbeat tick as well, so
			// overflowed subscribers or out-of-band writes self-heal automatically.
			sub.overflowed.Swap(false)
			nextSeq, ok := catchUpTimelineEvents(r.Context(), t.ID, lastSentSeq, listAfter, writeEvent)
			lastSentSeq = nextSeq
			if !ok {
				emitResyncAndClose()
				return
			}
			if err := writeFramed(": heartbeat\n\n"); err != nil {
				return
			}
		}
	}
}
