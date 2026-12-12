package stream

import (
	"fmt"
	"net/http"
	"time"
)

// DefaultPingInterval matches server/sharedbrowser_api.go browserStream.
const DefaultPingInterval = 20 * time.Second

// SSEOptions tunes ServeSSE.
type SSEOptions struct {
	PingInterval time.Duration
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

	// A long-lived stream must not be cut by the server's WriteTimeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: do not buffer frames
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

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
			if _, err := fmt.Fprintf(w, "data: %s\n\n", ev); err != nil {
				return
			}
			flusher.Flush()
		case <-ping.C:
			if opts.StillAuthorized != nil && !opts.StillAuthorized() {
				return
			}
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
