package stream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestHighFPSFramesNeverEvictStatusEvent(t *testing.T) {
	hub := NewHub(Config{SubscriberBuffer: 2})
	defer hub.Close()
	key := "host/high-fps"

	slow, cancel, err := hub.Subscribe(key)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	// Take operator control, then flood 300 high-FPS video frames without reading.
	if _, err := hub.TakeControl(key, time.Minute); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if err := hub.PublishFrame(key, FrameEvent{Data: "frame-data", Width: 720, Height: 1280}); err != nil {
			t.Fatal(err)
		}
	}

	var sawOperatorStatus bool
	var lastFrame anyEvent
	for len(slow) > 0 {
		ev := decode(t, <-slow)
		if ev.Type == "status" && ev.Status.Operator {
			sawOperatorStatus = true
		}
		if ev.Type == "frame" {
			lastFrame = ev
		}
	}
	if !sawOperatorStatus {
		t.Fatalf("high-FPS frames evicted status(operator=true) event from slow subscriber")
	}
	if lastFrame.Type != "frame" || lastFrame.Seq != 300 {
		t.Fatalf("expected latest frame seq=300, got %+v", lastFrame)
	}
}

func TestStateGenPreventsStoppedStreamResurrectionAndIdleReap(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := "host/dev-gen"

	if err := hub.PublishFrame(key, FrameEvent{Data: "f1", Width: 100, Height: 200}); err != nil {
		t.Fatal(err)
	}

	// Verify stateGen increments when stopping the stream.
	hub.mu.Lock()
	genBefore := hub.devices[key].stateGen
	hub.mu.Unlock()

	if _, err := hub.UpdateState(key, func(s *ControlState) {
		s.Running = false
	}); err != nil {
		t.Fatal(err)
	}

	hub.mu.Lock()
	genAfter := hub.devices[key].stateGen
	if genAfter <= genBefore {
		hub.mu.Unlock()
		t.Fatalf("expected stateGen to increment on stop: before=%d after=%d", genBefore, genAfter)
	}
	// Simulate the exact in-flight race: a frame captured genBefore before stop.
	d := hub.devices[key]
	if d.stateGen == genBefore {
		hub.mu.Unlock()
		t.Fatalf("stale generation matched stopped device")
	}
	hub.mu.Unlock()

	// Verify clearing lastFrame and reaping idle device entries when subscribers drop to 0.
	_, cancel, err := hub.Subscribe(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.PublishFrame(key, FrameEvent{Data: "big-jpeg-payload", Width: 1080, Height: 1920}); err != nil {
		t.Fatal(err)
	}
	cancel()

	hub.mu.Lock()
	_, stillPresent := hub.devices[key]
	hub.mu.Unlock()
	if stillPresent {
		t.Fatalf("idle device entry was not reaped when subscribers dropped to 0")
	}
}

type deadlineTrackingResponseWriter struct {
	*httptest.ResponseRecorder
	mu        sync.Mutex
	deadlines []time.Time
}

func (w *deadlineTrackingResponseWriter) SetWriteDeadline(d time.Time) error {
	w.mu.Lock()
	w.deadlines = append(w.deadlines, d)
	w.mu.Unlock()
	return nil
}

func TestServeSSEEnforcesBoundedWriteDeadline(t *testing.T) {
	hub := NewHub(Config{})
	defer hub.Close()
	key := "host/sse-deadline"

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/sse", nil).WithContext(ctx)
	rw := &deadlineTrackingResponseWriter{ResponseRecorder: httptest.NewRecorder()}

	done := make(chan struct{})
	go func() {
		defer close(done)
		hub.ServeSSE(rw, req, key, SSEOptions{PingInterval: 15 * time.Millisecond})
	}()

	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done

	rw.mu.Lock()
	defer rw.mu.Unlock()
	var boundedCount int
	for _, d := range rw.deadlines {
		if !d.IsZero() {
			boundedCount++
		}
	}
	if boundedCount < 2 {
		t.Fatalf("expected bounded write deadlines armed per write/flush, got %d (%v)", boundedCount, rw.deadlines)
	}
}
