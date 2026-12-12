package stream

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is a goroutine-safe manual clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type anyEvent struct {
	Type   string       `json:"type"`
	Status ControlState `json:"status"`
	FrameEvent
}

func decode(t *testing.T, raw []byte) anyEvent {
	t.Helper()
	var ev anyEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatalf("bad event JSON %q: %v", raw, err)
	}
	return ev
}

func recv(t *testing.T, ch <-chan []byte) anyEvent {
	t.Helper()
	select {
	case raw, ok := <-ch:
		if !ok {
			t.Fatal("channel closed unexpectedly")
		}
		return decode(t, raw)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
	return anyEvent{}
}

// recvUntil drains events until pred matches (status events may interleave).
func recvUntil(t *testing.T, ch <-chan []byte, pred func(anyEvent) bool) anyEvent {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case raw, ok := <-ch:
			if !ok {
				t.Fatal("channel closed before expected event")
			}
			if ev := decode(t, raw); pred(ev) {
				return ev
			}
		case <-deadline:
			t.Fatal("timed out waiting for matching event")
		}
	}
}

func TestDeviceKeyRoundTrip(t *testing.T) {
	cases := []struct{ host, dev, key string }{
		{"mac-1", "127.0.0.1:26688", "mac-1/127.0.0.1:26688"},
		{"", "emulator-5554", "emulator-5554"},
	}
	for _, c := range cases {
		if got := DeviceKey(c.host, c.dev); got != c.key {
			t.Errorf("DeviceKey(%q,%q)=%q want %q", c.host, c.dev, got, c.key)
		}
		h, d := SplitDeviceKey(c.key)
		if h != c.host || d != c.dev {
			t.Errorf("SplitDeviceKey(%q)=(%q,%q)", c.key, h, d)
		}
	}
}

func TestSubscribeGetsStatusThenLatestFrame(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := DeviceKey("mac-1", "127.0.0.1:26688")

	if err := hub.PublishFrame(key, FrameEvent{Data: "AAA", Mime: "image/jpeg", Width: 1080, Height: 2400}); err != nil {
		t.Fatal(err)
	}
	ch, cancel, err := hub.Subscribe(key)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	st := recv(t, ch)
	if st.Type != "status" || st.Status.Holder != HolderAgent || st.Status.Operator {
		t.Fatalf("first event should be agent status, got %+v", st)
	}
	if st.Status.HostID != "mac-1" || st.Status.DeviceID != "127.0.0.1:26688" {
		t.Fatalf("ids not derived from key: %+v", st.Status)
	}
	if st.Status.Width != 1080 || st.Status.Height != 2400 || !st.Status.Running {
		t.Fatalf("frame dims/running not reflected in status: %+v", st.Status)
	}
	fr := recv(t, ch)
	if fr.Type != "frame" || fr.Data != "AAA" || fr.Seq != 1 || fr.DeviceID != "127.0.0.1:26688" || fr.TS == 0 {
		t.Fatalf("expected replayed latest frame, got %+v", fr)
	}
}

func TestEmptyKeyRejected(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	if _, _, err := hub.Subscribe(""); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("Subscribe(\"\") err=%v", err)
	}
	if err := hub.PublishFrame("", FrameEvent{}); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("PublishFrame(\"\") err=%v", err)
	}
	if _, err := hub.TakeControl("", time.Second); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("TakeControl(\"\") err=%v", err)
	}
}

func TestMultiSubscriberBroadcastConcurrent(t *testing.T) {
	hub := NewHub(Config{SubscriberBuffer: 1024})
	defer hub.Close()
	keys := []string{"h1/devA", "h1/devB", "h2/devA"}
	const subsPerKey = 5
	const framesPerKey = 200

	type sub struct {
		key string
		ch  <-chan []byte
	}
	var subs []sub
	var cancels []func()
	for _, k := range keys {
		for i := 0; i < subsPerKey; i++ {
			ch, cancel, err := hub.Subscribe(k)
			if err != nil {
				t.Fatal(err)
			}
			subs = append(subs, sub{k, ch})
			cancels = append(cancels, cancel)
		}
	}

	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		go func(k string) {
			defer wg.Done()
			for i := 0; i < framesPerKey; i++ {
				if err := hub.PublishFrame(k, FrameEvent{Data: k, Width: 720, Height: 1280}); err != nil {
					t.Error(err)
					return
				}
			}
		}(k)
	}
	wg.Wait()

	// Buffer is large enough that nothing is dropped: every subscriber must see
	// exactly framesPerKey frames, in order, and only its own device's frames.
	for _, s := range subs {
		var lastSeq uint64
		frames := 0
		for frames < framesPerKey {
			ev := recv(t, s.ch)
			if ev.Type != "frame" {
				continue
			}
			if ev.Data != s.key {
				t.Fatalf("subscriber of %s got frame of %s", s.key, ev.Data)
			}
			if ev.Seq <= lastSeq {
				t.Fatalf("frames out of order on %s: %d after %d", s.key, ev.Seq, lastSeq)
			}
			lastSeq = ev.Seq
			frames++
		}
	}
	if n := hub.ActiveStreams(); n != len(keys)*subsPerKey {
		t.Fatalf("ActiveStreams=%d want %d", n, len(keys)*subsPerKey)
	}
	for _, c := range cancels {
		c()
		c() // idempotent
	}
	if n := hub.ActiveStreams(); n != 0 {
		t.Fatalf("ActiveStreams after cancel=%d", n)
	}
}

func TestSlowConsumerDoesNotBlockAndGetsNewestFrame(t *testing.T) {
	hub := NewHub(Config{SubscriberBuffer: 2})
	defer hub.Close()
	key := "h/slow"

	slow, cancelSlow, _ := hub.Subscribe(key) // never read during publishing
	defer cancelSlow()
	fast, cancelFast, _ := hub.Subscribe(key)
	defer cancelFast()

	var fastFrames atomic.Int64
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		for raw := range fast {
			var ev anyEvent
			_ = json.Unmarshal(raw, &ev)
			if ev.Type == "frame" {
				fastFrames.Add(1)
			}
		}
	}()

	const n = 5000
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; i <= n; i++ {
			_ = hub.PublishFrame(key, FrameEvent{Data: "f"})
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("producer blocked by a slow consumer (deadlock)")
	}

	// The slow buffer holds at most 2 events; the newest of them must be the
	// final frame — older ones were dropped, not the latest.
	var last anyEvent
	for len(slow) > 0 {
		last = decode(t, <-slow)
	}
	if last.Type != "frame" || last.Seq != n {
		t.Fatalf("slow consumer should end on newest frame seq=%d, got %+v", n, last)
	}

	cancelFast()
	<-fastDone
	if fastFrames.Load() == 0 {
		t.Fatal("fast consumer received no frames")
	}
}

func TestTakeOverHandBack(t *testing.T) {
	clk := newFakeClock()
	hub := NewHub(Config{Now: clk.Now})
	defer hub.Close()
	key := "mac/mumu-0"

	ch, cancel, _ := hub.Subscribe(key)
	defer cancel()
	recv(t, ch) // initial status

	if err := hub.AgentGate(key, "worker-1"); err != nil {
		t.Fatalf("agent should be allowed initially: %v", err)
	}
	recvUntil(t, ch, func(e anyEvent) bool { return e.Type == "status" && e.Status.AgentName == "worker-1" })

	st, err := hub.TakeControl(key, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if st.Holder != HolderOperator || !st.Operator || st.OperatorLockUntil == nil || st.LeaseSeconds != 120 {
		t.Fatalf("bad take-over state: %+v", st)
	}
	ev := recvUntil(t, ch, func(e anyEvent) bool { return e.Type == "status" && e.Status.Operator })
	if !ev.Status.OperatorLockUntil.Equal(clk.Now().Add(2 * time.Minute)) {
		t.Fatalf("locked_until=%v", ev.Status.OperatorLockUntil)
	}
	if !hub.IsOperatorControlling(key) {
		t.Fatal("operator should be controlling")
	}
	if err := hub.AgentGate(key, "worker-1"); !errors.Is(err, ErrOperatorInControl) {
		t.Fatalf("agent input must be refused during take-over, got %v", err)
	}

	// Re-take extends the lock (UI heartbeat).
	clk.Advance(time.Minute)
	st, _ = hub.TakeControl(key, 2*time.Minute)
	if st.LeaseSeconds != 120 {
		t.Fatalf("re-take should extend lease, got %d", st.LeaseSeconds)
	}

	st, err = hub.ReleaseControl(key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Holder != HolderAgent || st.Operator || st.OperatorLockUntil != nil {
		t.Fatalf("bad hand-back state: %+v", st)
	}
	recvUntil(t, ch, func(e anyEvent) bool { return e.Type == "status" && !e.Status.Operator })
	if hub.IsOperatorControlling(key) {
		t.Fatal("operator still controlling after release")
	}
	if err := hub.AgentGate(key, "worker-1"); err != nil {
		t.Fatalf("agent should be allowed after hand-back: %v", err)
	}
	// Releasing again is a no-op.
	if st, _ := hub.ReleaseControl(key); st.Holder != HolderAgent {
		t.Fatalf("double release changed holder: %+v", st)
	}
}

func TestOperatorLockExpiresLazilyWithFakeClock(t *testing.T) {
	clk := newFakeClock()
	hub := NewHub(Config{Now: clk.Now})
	defer hub.Close()
	key := "win/ld-1"

	ch, cancel, _ := hub.Subscribe(key)
	defer cancel()
	if _, err := hub.TakeControl(key, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	clk.Advance(29 * time.Second)
	if !hub.IsOperatorControlling(key) {
		t.Fatal("lock expired too early")
	}
	clk.Advance(time.Second) // exactly at the deadline → expired
	if hub.IsOperatorControlling(key) {
		t.Fatal("lock should have expired at deadline")
	}
	recvUntil(t, ch, func(e anyEvent) bool {
		return e.Type == "status" && e.Status.Holder == HolderAgent && e.Status.OperatorLockUntil == nil
	})
	if err := hub.AgentGate(key, "w"); err != nil {
		t.Fatalf("agent refused after expiry: %v", err)
	}
}

func TestOperatorLockExpiresProactivelyWithRealTimer(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := "mac/avd-pixel_6"
	ch, cancel, _ := hub.Subscribe(key)
	defer cancel()

	if _, err := hub.TakeControl(key, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	recvUntil(t, ch, func(e anyEvent) bool { return e.Type == "status" && e.Status.Operator })
	// Nobody polls: the hub's own timer must broadcast the hand-back.
	recvUntil(t, ch, func(e anyEvent) bool { return e.Type == "status" && !e.Status.Operator })
}

func TestStaleTimerDoesNotReleaseNewLock(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := "k"
	if _, err := hub.TakeControl(key, 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.ReleaseControl(key); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.TakeControl(key, time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // first timer would have fired by now
	if !hub.IsOperatorControlling(key) {
		t.Fatal("stale timer from the first take-over released the second lock")
	}
}

func TestConcurrentControlAndPublishRace(t *testing.T) {
	hub := NewHub(Config{SubscriberBuffer: 4})
	key := "race/dev"
	var wg sync.WaitGroup
	ctx, stop := context.WithCancel(context.Background())

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				_ = hub.PublishFrame(key, FrameEvent{Data: "x", Width: 100, Height: 200})
			}
		}()
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for ctx.Err() == nil {
				switch i {
				case 0:
					_, _ = hub.TakeControl(key, time.Millisecond)
				case 1:
					_, _ = hub.ReleaseControl(key)
				case 2:
					_ = hub.IsOperatorControlling(key)
					_ = hub.AgentGate(key, "w")
					_ = hub.State(key)
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				ch, cancel, err := hub.Subscribe(key)
				if err != nil {
					return
				}
				for j := 0; j < 3; j++ {
					select {
					case <-ch:
					case <-time.After(10 * time.Millisecond):
					}
				}
				cancel()
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	// Close while everything is still running: must not panic on send-to-closed.
	hub.Close()
	stop()
	wg.Wait()
}

func TestCloseClosesSubscribersAndRejectsCalls(t *testing.T) {
	hub := NewHub(Config{})
	ch, cancel, _ := hub.Subscribe("a/b")
	_, _ = hub.TakeControl("a/b", time.Hour)
	hub.Close()
	hub.Close() // idempotent

	timeout := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				goto closed
			}
		case <-timeout:
			t.Fatal("subscriber channel not closed by Close")
		}
	}
closed:
	cancel() // cancel after Close must not panic (double close)
	if err := hub.PublishFrame("a/b", FrameEvent{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("PublishFrame after Close err=%v", err)
	}
	if _, _, err := hub.Subscribe("a/b"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Subscribe after Close err=%v", err)
	}
	if _, err := hub.TakeControl("a/b", time.Second); !errors.Is(err, ErrClosed) {
		t.Fatalf("TakeControl after Close err=%v", err)
	}
	if hub.IsOperatorControlling("a/b") {
		t.Fatal("closed hub reports operator control")
	}
}

func TestUpdateStateCannotForgeHolderAndClearsFrameOnStop(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := "h/d"
	_ = hub.PublishFrame(key, FrameEvent{Data: "old"})
	st, _ := hub.UpdateState(key, func(s *ControlState) {
		s.Holder = HolderOperator // must be ignored
		s.HostID = "evil"         // must be ignored
		s.Running = false
		s.Reason = "emulator stopped"
	})
	if st.Holder != HolderAgent || st.HostID != "h" || st.Running || st.Reason != "emulator stopped" {
		t.Fatalf("UpdateState result %+v", st)
	}
	ch, cancel, _ := hub.Subscribe(key)
	defer cancel()
	recv(t, ch)
	select {
	case raw := <-ch:
		t.Fatalf("stopped device replayed a stale frame: %s", raw)
	default:
	}
}

func TestFPSMeasured(t *testing.T) {
	clk := newFakeClock()
	hub := NewHub(Config{Now: clk.Now})
	defer hub.Close()
	for i := 0; i < 32; i++ { // 31 intervals: 30×(1s/30) truncates to just under 1s
		_ = hub.PublishFrame("h/d", FrameEvent{Data: "x"})
		clk.Advance(time.Second / 30)
	}
	if fps := hub.State("h/d").FPS; fps < 29 || fps > 31 {
		t.Fatalf("FPS=%v want ~30", fps)
	}
}

func TestServeSSE(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := "mac/mumu-0"
	_ = hub.PublishFrame(key, FrameEvent{Data: "QUJD", Mime: "image/png"})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeSSE(w, r, key, SSEOptions{PingInterval: 20 * time.Millisecond})
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type=%q", ct)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var gotStatus, gotFrame, gotPing bool
	for sc.Scan() && !(gotStatus && gotFrame && gotPing) {
		line := sc.Text()
		switch {
		case line == ": ping":
			gotPing = true
		case strings.HasPrefix(line, "data: "):
			ev := decode(t, []byte(strings.TrimPrefix(line, "data: ")))
			gotStatus = gotStatus || ev.Type == "status"
			gotFrame = gotFrame || (ev.Type == "frame" && ev.Data == "QUJD")
		}
	}
	if !(gotStatus && gotFrame && gotPing) {
		t.Fatalf("status=%v frame=%v ping=%v err=%v", gotStatus, gotFrame, gotPing, sc.Err())
	}
}

func TestServeSSEStopsWhenUnauthorized(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	var allowed atomic.Bool
	allowed.Store(true)
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		hub.ServeSSE(w, r, "k", SSEOptions{PingInterval: 10 * time.Millisecond, StillAuthorized: allowed.Load})
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	allowed.Store(false)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream kept running after authorization was revoked")
	}
	if n := hub.ActiveStreams(); n != 0 {
		t.Fatalf("subscriber leaked: ActiveStreams=%d", n)
	}
}

func TestSubscribersTracksAttachAndDetach(t *testing.T) {
	h := NewHub(Config{})
	const key = "host-a/emulator-5554"
	if n := h.Subscribers(key); n != 0 {
		t.Fatalf("unknown key Subscribers = %d, want 0", n)
	}
	_, cancelA, err := h.Subscribe(key)
	if err != nil {
		t.Fatalf("Subscribe A: %v", err)
	}
	_, cancelB, err := h.Subscribe(key)
	if err != nil {
		t.Fatalf("Subscribe B: %v", err)
	}
	if n := h.Subscribers(key); n != 2 {
		t.Fatalf("Subscribers after two subscribes = %d, want 2", n)
	}
	cancelA()
	cancelA() // idempotent cancel must not double-decrement
	if n := h.Subscribers(key); n != 1 {
		t.Fatalf("Subscribers after one cancel = %d, want 1", n)
	}
	cancelB()
	if n := h.Subscribers(key); n != 0 {
		t.Fatalf("Subscribers after all cancels = %d, want 0", n)
	}
	h.Close()
	if n := h.Subscribers(key); n != 0 {
		t.Fatalf("Subscribers on closed hub = %d, want 0", n)
	}
}
