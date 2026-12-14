package stream

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// DefaultPingInterval matches server/sharedbrowser_api.go browserStream.
const DefaultPingInterval = 20 * time.Second

// DefaultWriteTimeout bounds each SSE write+flush so a dead or half-open TCP
// client cannot stall a handler goroutine indefinitely.
const DefaultWriteTimeout = 15 * time.Second

// SSEOptions tunes ServeSSE.
type SSEOptions struct {
	PingInterval time.Duration
	// WriteTimeout bounds each write and flush operation (defaults to 15s).
	WriteTimeout time.Duration
	// StillAuthorized is re-checked on every ping so a revoked session/token
	// drops an open stream within one ping interval. Nil means always allowed.
	StillAuthorized func() bool
}

// ServeSSE streams key's events to w as text/event-stream until the client
// disconnects, the hub closes, or StillAuthorized returns false. The caller is
// responsible for authenticating the request before calling it.
func (h *Hub) ServeSSE(w http.ResponseWriter, r *http.Request, key string, opts SSEOptions) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported by this ResponseWriter", http.StatusInternalServerError)
		return
	}
	ch, cancel, err := h.Subscribe(key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer cancel()

	writeTimeout := opts.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultWriteTimeout
	}
	rc := http.NewResponseController(w)
	writeAndFlush := func(fn func() error) error {
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		if fn != nil {
			if err := fn(); err != nil {
				return err
			}
		}
		if err := rc.Flush(); err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				flusher.Flush()
			} else {
				return err
			}
		}
		// Clear deadline while idle between events so long-lived streams are
		// not cut during quiet periods; the next write arms a fresh 15s bound.
		_ = rc.SetWriteDeadline(time.Time{})
		return nil
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: do not buffer frames
	w.WriteHeader(http.StatusOK)
	if err := writeAndFlush(nil); err != nil {
		return
	}

	interval := opts.PingInterval
	if interval <= 0 {
		interval = DefaultPingInterval
	}
	ping := time.NewTicker(interval)
	defer ping.Stop()
	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if err := writeAndFlush(func() error {
				_, err := fmt.Fprintf(w, "data: %s\n\n", ev)
				return err
			}); err != nil {
				return
			}
		case <-ping.C:
			if opts.StillAuthorized != nil && !opts.StillAuthorized() {
				return
			}
			if err := writeAndFlush(func() error {
				_, err := fmt.Fprint(w, ": ping\n\n")
				return err
			}); err != nil {
				return
			}
		}
	}
}
