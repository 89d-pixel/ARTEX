// Package stream is the async device screen-cast hub for revlab.
//
// It mirrors the live-view protocol of server/sharedbrowser.go so the same
// front-end <canvas> code can render emulator/real-device screens:
//
//   - every SSE event is one JSON object, either
//     {"type":"status","status":{...ControlState...}} or
//     {"type":"frame","data":"<base64>","mime":"image/jpeg",...};
//   - a new subscriber immediately gets the current status and the latest frame;
//   - a slow subscriber never stalls the producer (revlab-hostd's scrcpy/adb
//     reader) — it just skips stale events;
//   - the human operator can "Take over" a device for a bounded time; the lock
//     expires on its own so a forgotten browser tab cannot block the agent forever.
//
// Devices are addressed by a deviceKey (see DeviceKey) so one hub can serve
// many hosts and devices at once. The package depends only on the Go stdlib.
package stream

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// Holder says who currently drives a device's input.
type Holder string

const (
	// HolderAgent is the default: the AI worker may inject input.
	HolderAgent Holder = "agent"
	// HolderOperator means a human took over (CAPTCHA, login, slider…); agent
	// input must be refused until the operator hands back or the lock expires.
	HolderOperator Holder = "operator"
)

const (
	// DefaultOperatorLockTimeout matches server.DefaultSharedBrowserLockTimeout.
	DefaultOperatorLockTimeout = 15 * time.Minute
	// DefaultSubscriberBuffer is the per-subscriber channel depth. Small on
	// purpose: a viewer that falls behind should see the newest frame, not a
	// backlog of seconds-old ones.
	DefaultSubscriberBuffer = 8
	// fpsWindow is how often the measured FPS is recomputed.
	fpsWindow = time.Second
)

var (
	// ErrClosed is returned after Hub.Close.
	ErrClosed = errors.New("stream: hub is closed")
	// ErrEmptyKey is returned when a device key is blank.
	ErrEmptyKey = errors.New("stream: device key must not be empty")
	// ErrOperatorInControl is returned by AgentGate while a human holds the device.
	ErrOperatorInControl = errors.New("stream: the human operator has taken over this device; " +
		"do not retry input in a loop — continue with work that does not need the device or ask the operator to hand it back")
)

// ControlState is the status snapshot rendered by the live view. JSON names
// line up with web/src/components/revlab/types.ts DeviceControlState.
type ControlState struct {
	Holder            Holder     `json:"holder"`
	Operator          bool       `json:"operator"` // == (Holder == HolderOperator); kept for sharedbrowser-compatible UIs
	AgentName         string     `json:"agent,omitempty"`
	OperatorLockUntil *time.Time `json:"locked_until,omitempty"`
	LeaseSeconds      int        `json:"lease_seconds,omitempty"` // remaining operator lock, rounded up
	Reason            string     `json:"reason,omitempty"`
	DeviceID          string     `json:"device_id,omitempty"`
	HostID            string     `json:"host_id,omitempty"`
	Width             int        `json:"width"`
	Height            int        `json:"height"`
	Running           bool       `json:"running"`
	FPS               float64    `json:"fps"`
	Subscribers       int        `json:"subscribers"`
	Error             string     `json:"error,omitempty"`
}

// FrameEvent is one screen frame. Data is base64 (as produced by
// `adb exec-out screencap` / scrcpy JPEG re-encode in revlab-hostd).
type FrameEvent struct {
	Type     string `json:"type"` // always "frame"
	Data     string `json:"data"`
	Mime     string `json:"mime,omitempty"`
	Width    int    `json:"width,omitempty"`
	Height   int    `json:"height,omitempty"`
	TS       int64  `json:"ts"` // unix milliseconds
	Seq      uint64 `json:"seq"`
	DeviceID string `json:"device_id,omitempty"`
	HostID   string `json:"host_id,omitempty"`
}

// StatusEvent wraps a ControlState for the SSE stream.
type StatusEvent struct {
	Type   string       `json:"type"` // always "status"
	Status ControlState `json:"status"`
}

// Config tunes a Hub. Zero values pick the defaults.
type Config struct {
	OperatorLockTimeout time.Duration
	SubscriberBuffer    int
	// Now is the clock; tests inject a fake one to drive lock expiry.
	Now func() time.Time
}

// DeviceKey builds the canonical key for a device on a host: "host/device".
// The host part is optional for single-host setups.
func DeviceKey(hostID, deviceID string) string {
	if hostID == "" {
		return deviceID
	}
	return hostID + "/" + deviceID
}

// SplitDeviceKey is the inverse of DeviceKey. Device IDs like
// "127.0.0.1:26688" contain ':' but never '/', so the first '/' splits.
func SplitDeviceKey(key string) (hostID, deviceID string) {
	if i := strings.IndexByte(key, '/'); i >= 0 {
		return key[:i], key[i+1:]
	}
	return "", key
}

type subscriber struct {
	ch       chan []byte
	frameCap int
}

type device struct {
	state ControlState
	// lockUntil is the authoritative operator expiry; state.OperatorLockUntil
	// is only materialised in snapshots.
	lockUntil time.Time
	// lockGen invalidates expiry timers armed for an earlier TakeControl.
	lockGen   uint64
	lockTimer *time.Timer
	// stateGen increments whenever the device stream is stopped so in-flight
	// frames marshalling outside h.mu can never resurrect a stopped stream.
	stateGen uint64

	subs map[*subscriber]struct{}

	lastFrame []byte // marshalled FrameEvent replayed to new subscribers
	lastSeq   uint64
	seq       uint64

	fpsWindowStart time.Time
	fpsCount       int
}

// Hub fans out frames and control status per device key.
type Hub struct {
	cfg Config

	mu      sync.Mutex
	devices map[string]*device
	closed  bool
}

// NewHub creates a hub. It starts no goroutines; lock-expiry timers are armed
// lazily by TakeControl.
func NewHub(cfg Config) *Hub {
	if cfg.OperatorLockTimeout <= 0 {
		cfg.OperatorLockTimeout = DefaultOperatorLockTimeout
	}
	if cfg.SubscriberBuffer <= 0 {
		cfg.SubscriberBuffer = DefaultSubscriberBuffer
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Hub{cfg: cfg, devices: make(map[string]*device)}
}

// deviceLocked returns (creating if needed) the device for key. Caller holds h.mu.
func (h *Hub) deviceLocked(key string) *device {
	d, ok := h.devices[key]
	if !ok {
		hostID, deviceID := SplitDeviceKey(key)
		d = &device{
			state: ControlState{Holder: HolderAgent, HostID: hostID, DeviceID: deviceID},
			subs:  make(map[*subscriber]struct{}),
		}
		h.devices[key] = d
	}
	return d
}

// expireIfDueLocked releases an operator lock whose deadline has passed and
// broadcasts the hand-back. Every public entry point calls it first, so the
// lock is honoured even if the AfterFunc timer has not fired yet (or the
// clock is fake). Returns whether the operator still holds the device.
func (h *Hub) expireIfDueLocked(d *device, now time.Time) (operatorActive bool) {
	if d.state.Holder != HolderOperator {
		return false
	}
	if !d.lockUntil.IsZero() && !now.Before(d.lockUntil) {
		h.releaseLocked(d)
		h.broadcastStatusLocked(d, now)
		return false
	}
	return true
}

func (h *Hub) releaseLocked(d *device) {
	d.state.Holder = HolderAgent
	d.state.Reason = ""
	d.lockUntil = time.Time{}
	d.lockGen++
	if d.lockTimer != nil {
		d.lockTimer.Stop()
		d.lockTimer = nil
	}
}

// snapshotLocked is pure; callers run expireIfDueLocked first.
func (h *Hub) snapshotLocked(d *device, now time.Time) ControlState {
	st := d.state
	st.Operator = st.Holder == HolderOperator
	st.Subscribers = len(d.subs)
	if st.Operator && !d.lockUntil.IsZero() {
		until := d.lockUntil
		st.OperatorLockUntil = &until
		if remaining := d.lockUntil.Sub(now); remaining > 0 {
			st.LeaseSeconds = int((remaining + time.Second - 1) / time.Second)
		}
	}
	return st
}

func marshalStatus(st ControlState) []byte {
	b, err := json.Marshal(StatusEvent{Type: "status", Status: st})
	if err != nil {
		// ControlState holds only plain fields; Marshal cannot fail. Keep a
		// visible fallback rather than silently sending nothing.
		return []byte(`{"type":"error","message":"stream: status marshal failed"}`)
	}
	return b
}

func isStatusPayload(ev []byte) bool {
	return bytes.HasPrefix(ev, []byte(`{"type":"status"`)) || bytes.HasPrefix(ev, []byte(`{"type":"error"`))
}

// fanoutLocked delivers ev to every subscriber without blocking.
//
// Status events and video frames are managed in separate logical lanes:
// high-FPS video frames drop only older video frames when a subscriber's ring
// is full and NEVER evict a pending status event. When a newer status event
// arrives while full, it replaces any older queued status snapshot and keeps
// the newest frames intact.
func (h *Hub) fanoutLocked(d *device, ev []byte, isStatus bool, skip *subscriber) {
	for s := range d.subs {
		if s == skip {
			continue
		}
		// Fast path: room available in channel without eviction.
		select {
		case s.ch <- ev:
			continue
		default:
		}

		// Slow consumer path: drain currently buffered items non-blockingly,
		// preserve the latest status separately from the bounded video-frame
		// ring, and re-enqueue so frames NEVER evict status events.
		var latestStatus []byte
		frames := make([][]byte, 0, s.frameCap+1)
	drain:
		for {
			select {
			case queued := <-s.ch:
				if isStatusPayload(queued) {
					latestStatus = queued
				} else {
					frames = append(frames, queued)
				}
			default:
				break drain
			}
		}

		if isStatus {
			latestStatus = ev
			if len(frames) > s.frameCap {
				frames = frames[len(frames)-s.frameCap:]
			}
		} else {
			frames = append(frames, ev)
			if len(frames) > s.frameCap {
				frames = frames[len(frames)-s.frameCap:]
			}
		}

		if latestStatus != nil {
			select {
			case s.ch <- latestStatus:
			default:
			}
		}
		for _, fr := range frames {
			select {
			case s.ch <- fr:
			default:
			}
		}
	}
}

func (h *Hub) broadcastStatusLocked(d *device, now time.Time) {
	h.fanoutLocked(d, marshalStatus(h.snapshotLocked(d, now)), true, nil)
}

func (h *Hub) reapDeviceIfIdleLocked(key string, d *device) {
	if len(d.subs) > 0 {
		return
	}
	d.lastFrame = nil
	if d.state.Holder != HolderOperator && d.lockTimer == nil {
		delete(h.devices, key)
	}
}

// Subscribe registers a live-view client for key. The channel first receives
// the current status, then the latest frame (if any), then every subsequent
// status/frame event. It is closed by cancel or Hub.Close. cancel is idempotent.
func (h *Hub) Subscribe(key string) (<-chan []byte, func(), error) {
	if key == "" {
		return nil, nil, ErrEmptyKey
	}
	frameCap := h.cfg.SubscriberBuffer
	if frameCap < 1 {
		frameCap = 1
	}
	// Allocate 1 dedicated slot for the status lane + frameCap slots for the
	// video-frame ring so a pending status event can always coexist with full
	// frame buffering.
	s := &subscriber{
		ch:       make(chan []byte, frameCap+1),
		frameCap: frameCap,
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, nil, ErrClosed
	}
	now := h.cfg.Now()
	d := h.deviceLocked(key)
	h.expireIfDueLocked(d, now)
	d.subs[s] = struct{}{}
	// Status first so the UI knows dimensions/holder before painting a frame.
	// The channel is new and private with capacity frameCap+1 >= 2, so neither
	// initial send can block.
	status := marshalStatus(h.snapshotLocked(d, now))
	s.ch <- status
	if d.lastFrame != nil {
		s.ch <- d.lastFrame
	}
	// Existing viewers see the subscriber count change.
	h.fanoutLocked(d, status, true, s)
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if dd, ok := h.devices[key]; ok {
				if _, still := dd.subs[s]; still {
					delete(dd.subs, s)
					close(s.ch)
					if len(dd.subs) > 0 {
						h.broadcastStatusLocked(dd, h.cfg.Now())
					} else {
						h.reapDeviceIfIdleLocked(key, dd)
					}
				}
			}
		})
	}
	return s.ch, cancel, nil
}

// PublishFrame broadcasts one frame for key. Type, TS (if zero), Seq and the
// host/device IDs are filled in by the hub. Frame dimensions update the
// device's status; a size change (e.g. rotation) is broadcast as a status event.
func (h *Hub) PublishFrame(key string, f FrameEvent) error {
	if key == "" {
		return ErrEmptyKey
	}
	now := h.cfg.Now()

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return ErrClosed
	}
	d := h.deviceLocked(key)
	gen := d.stateGen
	d.seq++
	f.Seq = d.seq
	f.Type = "frame"
	if f.TS == 0 {
		f.TS = now.UnixMilli()
	}
	f.HostID, f.DeviceID = d.state.HostID, d.state.DeviceID
	h.mu.Unlock()

	// Marshal outside the lock: base64 frames are hundreds of KB and other
	// devices must not wait on this one's encoding.
	ev, err := json.Marshal(f)
	if err != nil {
		return err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrClosed
	}
	cur, ok := h.devices[key]
	if !ok || cur != d || cur.stateGen != gen {
		// Device was stopped or reaped while this frame was marshalling; drop
		// the stale frame so it never resurrects a stopped stream.
		return nil
	}
	h.expireIfDueLocked(cur, now)
	if f.Seq < cur.lastSeq {
		// A concurrent publisher already delivered a newer frame; showing this
		// one now would make the screen jump backwards.
		return nil
	}
	cur.lastSeq = f.Seq
	cur.lastFrame = ev

	statusChanged := false
	if !cur.state.Running {
		cur.state.Running = true
		statusChanged = true
	}
	if f.Width > 0 && f.Height > 0 && (f.Width != cur.state.Width || f.Height != cur.state.Height) {
		cur.state.Width, cur.state.Height = f.Width, f.Height
		statusChanged = true
	}
	if cur.fpsWindowStart.IsZero() {
		cur.fpsWindowStart = now
	}
	cur.fpsCount++
	if elapsed := now.Sub(cur.fpsWindowStart); elapsed >= fpsWindow {
		cur.state.FPS = float64(int(float64(cur.fpsCount)/elapsed.Seconds()*10+0.5)) / 10
		cur.fpsWindowStart = now
		cur.fpsCount = 0
	}
	if statusChanged {
		h.broadcastStatusLocked(cur, now)
	}
	h.fanoutLocked(cur, ev, false, nil)
	return nil
}

// TakeControl gives the device to the human operator until timeout elapses
// (timeout <= 0 uses Config.OperatorLockTimeout). Calling it again while held
// extends the lock — the UI uses that as a heartbeat while the operator is
// still interacting.
func (h *Hub) TakeControl(key string, timeout time.Duration) (ControlState, error) {
	if key == "" {
		return ControlState{}, ErrEmptyKey
	}
	if timeout <= 0 {
		timeout = h.cfg.OperatorLockTimeout
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ControlState{}, ErrClosed
	}
	d := h.deviceLocked(key)
	now := h.cfg.Now()
	d.state.Holder = HolderOperator
	d.lockUntil = now.Add(timeout)
	d.lockGen++
	if d.lockTimer != nil {
		d.lockTimer.Stop()
	}
	gen := d.lockGen
	// Proactive expiry so viewers see the hand-back even when nobody polls.
	// The callback re-checks with the (possibly fake) clock and the generation,
	// so a stale timer from an earlier TakeControl can never release a new lock.
	d.lockTimer = time.AfterFunc(timeout, func() { h.expire(key, gen) })
	h.broadcastStatusLocked(d, now)
	return h.snapshotLocked(d, now), nil
}

func (h *Hub) expire(key string, gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	d, ok := h.devices[key]
	if !ok || d.lockGen != gen {
		return
	}
	h.expireIfDueLocked(d, h.cfg.Now())
	if !d.state.Running {
		h.reapDeviceIfIdleLocked(key, d)
	}
}

// ReleaseControl hands the device back to the agent. Releasing a device that
// the agent already holds is a no-op that still returns the current state.
func (h *Hub) ReleaseControl(key string) (ControlState, error) {
	if key == "" {
		return ControlState{}, ErrEmptyKey
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ControlState{}, ErrClosed
	}
	now := h.cfg.Now()
	d := h.deviceLocked(key)
	if h.expireIfDueLocked(d, now) {
		h.releaseLocked(d)
		h.broadcastStatusLocked(d, now)
	}
	snap := h.snapshotLocked(d, now)
	if !d.state.Running {
		h.reapDeviceIfIdleLocked(key, d)
	}
	return snap, nil
}

// IsOperatorControlling reports whether a human currently holds key. An
// expired lock is released (and broadcast) as a side effect.
func (h *Hub) IsOperatorControlling(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	d, ok := h.devices[key]
	if !ok || h.closed {
		return false
	}
	return h.expireIfDueLocked(d, h.cfg.Now())
}

// AgentGate is called before injecting agent input. It records agentName as the
// current agent and returns ErrOperatorInControl while a human holds the device.
func (h *Hub) AgentGate(key, agentName string) error {
	if key == "" {
		return ErrEmptyKey
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrClosed
	}
	now := h.cfg.Now()
	d := h.deviceLocked(key)
	if h.expireIfDueLocked(d, now) {
		return ErrOperatorInControl
	}
	if agentName != "" && d.state.AgentName != agentName {
		d.state.AgentName = agentName
		h.broadcastStatusLocked(d, now)
	}
	return nil
}

// UpdateState mutates descriptive fields (Running, Reason, Error, AgentName,
// Width/Height…) and broadcasts the result. Holder and the lock are owned by
// TakeControl/ReleaseControl; changes fn makes to them are ignored.
func (h *Hub) UpdateState(key string, fn func(*ControlState)) (ControlState, error) {
	if key == "" {
		return ControlState{}, ErrEmptyKey
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ControlState{}, ErrClosed
	}
	now := h.cfg.Now()
	d := h.deviceLocked(key)
	h.expireIfDueLocked(d, now)
	holder := d.state.Holder
	hostID, deviceID := d.state.HostID, d.state.DeviceID
	fn(&d.state)
	d.state.Holder = holder
	d.state.HostID, d.state.DeviceID = hostID, deviceID
	if !d.state.Running {
		// A stopped device has no current picture; don't replay a stale frame
		// and bump stateGen so in-flight frames cannot resurrect Running=true.
		d.stateGen++
		d.lastFrame = nil
		d.state.FPS = 0
		d.fpsWindowStart, d.fpsCount = time.Time{}, 0
	}
	h.broadcastStatusLocked(d, now)
	return h.snapshotLocked(d, now), nil
}

// State returns the current snapshot for key (zero-value agent state for an
// unknown key).
func (h *Hub) State(key string) ControlState {
	h.mu.Lock()
	defer h.mu.Unlock()
	if d, ok := h.devices[key]; ok && !h.closed {
		now := h.cfg.Now()
		h.expireIfDueLocked(d, now)
		return h.snapshotLocked(d, now)
	}
	hostID, deviceID := SplitDeviceKey(key)
	return ControlState{Holder: HolderAgent, HostID: hostID, DeviceID: deviceID}
}

// Subscribers reports how many live-view clients are attached to key. Upstream
// frame pumps (server's hostd bridge) poll it so they can stop pulling — and
// free hostd's screencap slots — once the last viewer has gone.
func (h *Hub) Subscribers(key string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if d, ok := h.devices[key]; ok && !h.closed {
		return len(d.subs)
	}
	return 0
}

// ActiveStreams counts live subscribers across all devices (RevlabStatus.active_streams).
func (h *Hub) ActiveStreams() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, d := range h.devices {
		n += len(d.subs)
	}
	return n
}

// Close stops all expiry timers and closes every subscriber channel so SSE
// handlers return. It is idempotent; later calls on the hub return ErrClosed.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for _, d := range h.devices {
		if d.lockTimer != nil {
			d.lockTimer.Stop()
			d.lockTimer = nil
		}
		for s := range d.subs {
			close(s.ch)
		}
		d.subs = nil
	}
}
