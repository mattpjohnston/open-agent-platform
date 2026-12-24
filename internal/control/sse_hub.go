package control

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultSSEKeepaliveInterval     = 15 * time.Second
	defaultSSEClientQueueCap        = 256
	defaultSSEPublishCoalesceWindow = 50 * time.Millisecond
	defaultDataVersionPollInterval  = 1 * time.Second
)

type sseFrame struct {
	seq int64
	raw string
}

type sseSubscriber struct {
	ch        chan sseFrame
	done      chan struct{}
	closeOnce sync.Once
	evicted   atomic.Bool
}

func newSSESubscriber(queueCap int) *sseSubscriber {
	if queueCap <= 0 {
		queueCap = defaultSSEClientQueueCap
	}
	return &sseSubscriber{
		ch:   make(chan sseFrame, queueCap),
		done: make(chan struct{}),
	}
}

func (sub *sseSubscriber) closeDone(evicted bool) {
	if evicted {
		sub.evicted.Store(true)
	}
	sub.closeOnce.Do(func() {
		close(sub.done)
	})
}

// sseHub performs single-encode SSE fan-out into independent bounded per-client queues.
// Slow subscribers exceeding their finite queue cap are disconnected independently without
// stalling publication or fast subscribers. Zero encoding work occurs with zero subscribers.
type sseHub struct {
	mu                sync.RWMutex
	globalSubs        map[*sseSubscriber]struct{}
	sessionSubs       map[string]map[*sseSubscriber]struct{}
	globalSeq         atomic.Int64
	closed            bool
	keepaliveInterval time.Duration
	queueCap          int
	subWake           chan struct{}
}

func newSSEHub(keepalive time.Duration, queueCap int) *sseHub {
	if keepalive <= 0 {
		keepalive = defaultSSEKeepaliveInterval
	}
	if queueCap <= 0 {
		queueCap = defaultSSEClientQueueCap
	}
	return &sseHub{
		globalSubs:        make(map[*sseSubscriber]struct{}),
		sessionSubs:       make(map[string]map[*sseSubscriber]struct{}),
		keepaliveInterval: keepalive,
		queueCap:          queueCap,
		subWake:           make(chan struct{}, 1),
	}
}

func (h *sseHub) signalSubscriberAdded() {
	if h == nil || h.subWake == nil {
		return
	}
	select {
	case h.subWake <- struct{}{}:
	default:
	}
}

func (h *sseHub) subscriberCount() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return 0
	}
	total := len(h.globalSubs)
	for _, subs := range h.sessionSubs {
		total += len(subs)
	}
	return total
}

func formatSSEFrame(id int64, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if id > 0 {
		return "id: " + strconv.FormatInt(id, 10) + "\nevent: oap-event\ndata: " + string(raw) + "\n\n", nil
	}
	return "event: oap-event\ndata: " + string(raw) + "\n\n", nil
}

func (h *sseHub) subscribeGlobal() (*sseSubscriber, bool) {
	if h == nil {
		return nil, false
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, false
	}
	sub := newSSESubscriber(h.queueCap)
	h.globalSubs[sub] = struct{}{}
	h.mu.Unlock()
	h.signalSubscriberAdded()
	return sub, true
}

func (h *sseHub) unsubscribeGlobal(sub *sseSubscriber) {
	if h == nil || sub == nil {
		return
	}
	h.mu.Lock()
	delete(h.globalSubs, sub)
	h.mu.Unlock()
	sub.closeDone(false)
}

func (h *sseHub) subscribeSession(sessionID string) (*sseSubscriber, bool) {
	if h == nil || sessionID == "" {
		return nil, false
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, false
	}
	sub := newSSESubscriber(h.queueCap)
	if h.sessionSubs[sessionID] == nil {
		h.sessionSubs[sessionID] = make(map[*sseSubscriber]struct{})
	}
	h.sessionSubs[sessionID][sub] = struct{}{}
	h.mu.Unlock()
	h.signalSubscriberAdded()
	return sub, true
}

func (h *sseHub) unsubscribeSession(sessionID string, sub *sseSubscriber) {
	if h == nil || sub == nil {
		return
	}
	h.mu.Lock()
	if subs, ok := h.sessionSubs[sessionID]; ok {
		delete(subs, sub)
		if len(subs) == 0 {
			delete(h.sessionSubs, sessionID)
		}
	}
	h.mu.Unlock()
	sub.closeDone(false)
}

// publishGlobal encodes payload at most once when global subscribers exist and fans it out
// non-blockingly, evicting only subscribers whose bounded queue is full.
func (h *sseHub) publishGlobal(payload any) int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	if h.closed || len(h.globalSubs) == 0 {
		h.mu.RUnlock()
		return 0
	}
	h.mu.RUnlock()

	id := h.globalSeq.Add(1)
	raw, err := formatSSEFrame(id, payload)
	if err != nil {
		return 0
	}
	frame := sseFrame{seq: id, raw: raw}

	h.mu.RLock()
	if h.closed || len(h.globalSubs) == 0 {
		h.mu.RUnlock()
		return 0
	}
	delivered := 0
	var slow []*sseSubscriber
	for sub := range h.globalSubs {
		select {
		case sub.ch <- frame:
			delivered++
		default:
			slow = append(slow, sub)
		}
	}
	h.mu.RUnlock()

	if len(slow) > 0 {
		h.mu.Lock()
		for _, sub := range slow {
			delete(h.globalSubs, sub)
			sub.closeDone(true)
		}
		h.mu.Unlock()
	}
	return delivered
}

// publishSession encodes payload at most once when session subscribers exist and fans it out
// non-blockingly, evicting only slow subscribers.
func (h *sseHub) publishSession(sessionID string, seq int64, payload any) {
	if h == nil || sessionID == "" {
		return
	}
	h.mu.RLock()
	if h.closed || len(h.sessionSubs[sessionID]) == 0 {
		h.mu.RUnlock()
		return
	}
	h.mu.RUnlock()

	raw, err := formatSSEFrame(seq, payload)
	if err != nil {
		return
	}
	frame := sseFrame{seq: seq, raw: raw}

	h.mu.RLock()
	subs := h.sessionSubs[sessionID]
	if h.closed || len(subs) == 0 {
		h.mu.RUnlock()
		return
	}
	var slow []*sseSubscriber
	for sub := range subs {
		select {
		case sub.ch <- frame:
		default:
			slow = append(slow, sub)
		}
	}
	h.mu.RUnlock()

	if len(slow) > 0 {
		h.mu.Lock()
		if cur := h.sessionSubs[sessionID]; cur != nil {
			for _, sub := range slow {
				delete(cur, sub)
				sub.closeDone(true)
			}
			if len(cur) == 0 {
				delete(h.sessionSubs, sessionID)
			}
		}
		h.mu.Unlock()
	}
}

func (h *sseHub) close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for sub := range h.globalSubs {
		sub.closeDone(false)
	}
	h.globalSubs = make(map[*sseSubscriber]struct{})
	for _, subs := range h.sessionSubs {
		for sub := range subs {
			sub.closeDone(false)
		}
	}
	h.sessionSubs = make(map[string]map[*sseSubscriber]struct{})
	h.mu.Unlock()
}

func (h *sseHub) hasGlobalSubscribers() bool {
	if h == nil {
		return false
	}
	h.mu.RLock()
	n := len(h.globalSubs)
	closed := h.closed
	h.mu.RUnlock()
	return !closed && n > 0
}

func (h *sseHub) hasSessionSubscribers(sessionID string) bool {
	if h == nil || sessionID == "" {
		return false
	}
	h.mu.RLock()
	n := len(h.sessionSubs[sessionID])
	closed := h.closed
	h.mu.RUnlock()
	return !closed && n > 0
}

type ssePublishCoalescer struct {
	mu        sync.Mutex
	wg        sync.WaitGroup
	closed    bool
	pending   bool
	sessionID string
	reason    string
	timer     *time.Timer
	window    time.Duration
}

func newSSEPublishCoalescer(window time.Duration) *ssePublishCoalescer {
	if window <= 0 {
		window = defaultSSEPublishCoalesceWindow
	}
	return &ssePublishCoalescer{window: window}
}

func (c *ssePublishCoalescer) stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	c.pending = false
	t := c.timer
	c.timer = nil
	c.mu.Unlock()
	if t != nil && t.Stop() {
		c.wg.Done()
	}
	c.wg.Wait()
}

func (s *Server) publishSessionUpdated(sessionID, reason string) {
	if s == nil || s.sseHub == nil || !s.sseHub.hasGlobalSubscribers() {
		return
	}
	c := s.sseCoalescer
	if c == nil {
		s.emitSessionUpdatedNow(sessionID, reason)
		return
	}
	c.mu.Lock()
	if c.closed || s.baseCtx.Err() != nil {
		c.mu.Unlock()
		return
	}
	if !c.pending {
		c.pending = true
		c.sessionID = sessionID
		c.reason = reason
		window := c.window
		c.wg.Add(1)
		c.timer = time.AfterFunc(window, func() {
			defer c.wg.Done()
			s.flushCoalescedSessionUpdated()
		})
	} else {
		if c.sessionID != sessionID {
			// Multiple sessions changed during the coalescing window -> broadcast wildcard refresh.
			c.sessionID = ""
		}
		if reason != "" {
			c.reason = reason
		}
	}
	c.mu.Unlock()
}

func (s *Server) flushCoalescedSessionUpdated() {
	c := s.sseCoalescer
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed || !c.pending {
		c.timer = nil
		c.mu.Unlock()
		return
	}
	sid := c.sessionID
	reason := c.reason
	c.pending = false
	c.sessionID = ""
	c.reason = ""
	c.timer = nil
	c.mu.Unlock()

	if s.baseCtx.Err() != nil {
		return
	}
	s.emitSessionUpdatedNow(sid, reason)
}

func (s *Server) emitSessionUpdatedNow(sessionID, reason string) {
	if s == nil || s.sseHub == nil || !s.sseHub.hasGlobalSubscribers() {
		return
	}
	payload := map[string]any{
		"type":       "session/updated",
		"session_id": sessionID,
		"reason":     reason,
		"updated_at": s.now().UTC().Format(time.RFC3339Nano),
	}
	if counts, err := s.computeStreamTriageCounts(s.baseCtx); err == nil {
		payload["counts"] = counts
	}
	s.sseHub.publishGlobal(payload)
}

func (s *Server) publishServerRequestResolved(sessionID, requestKind, requestID, decision, actor string) {
	if s == nil || s.sseHub == nil {
		return
	}
	hasGlobal := s.sseHub.hasGlobalSubscribers()
	hasSess := s.sseHub.hasSessionSubscribers(sessionID)
	if !hasGlobal && !hasSess {
		return
	}
	payload := map[string]any{
		"type":         "serverRequest/resolved",
		"session_id":   sessionID,
		"request_kind": requestKind,
		"request_id":   requestID,
		"decision":     decision,
		"actor":        actor,
		"resolved_at":  s.now().UTC().Format(time.RFC3339Nano),
	}
	if hasGlobal {
		if counts, err := s.computeStreamTriageCounts(s.baseCtx); err == nil {
			payload["counts"] = counts
		}
	}
	if hasSess {
		s.sseHub.publishSession(sessionID, 0, payload)
	}
	if hasGlobal {
		s.sseHub.publishGlobal(payload)
	}
}

func (s *Server) startDataVersionWatcher() {
	if s == nil || s.sseHub == nil || s.store == nil {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			// Zero timers and zero SQLite queries when idle (no active SSE subscribers).
			for s.sseHub.subscriberCount() == 0 && s.sseWakeCount() == 0 {
				select {
				case <-s.baseCtx.Done():
					return
				case <-s.sseHub.subWake:
				}
			}

			lastVer, err := s.store.DataVersion(s.baseCtx)
			hasBaseline := err == nil

			pollInterval := s.dataVersionPollInterval
			if pollInterval <= 0 {
				pollInterval = defaultDataVersionPollInterval
			}
			ticker := time.NewTicker(pollInterval)
			active := true
			for active {
				select {
				case <-s.baseCtx.Done():
					ticker.Stop()
					return
				case <-ticker.C:
					if s.sseHub.subscriberCount() == 0 && s.sseWakeCount() == 0 {
						active = false
						continue
					}
					ver, verr := s.store.DataVersion(s.baseCtx)
					if verr != nil {
						continue
					}
					if !hasBaseline {
						lastVer = ver
						hasBaseline = true
						continue
					}
					if ver != lastVer {
						lastVer = ver
						s.notifyAllSSE()
						s.publishSessionUpdated("", "external.db_change")
					}
				}
			}
			ticker.Stop()
		}
	}()
}

// handleGlobalEventsStream streams global cockpit notifications (server.connected, session/updated,
// and serverRequest/resolved) using single-encode SSE fan-out and periodic keepalive heartbeats.
func (s *Server) handleGlobalEventsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeControlError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming")
		return
	}
	sub, ok := s.sseHub.subscribeGlobal()
	if !ok {
		writeControlError(w, http.StatusServiceUnavailable, "server_shutting_down", "control server shutting down")
		return
	}
	defer s.sseHub.unsubscribeGlobal(sub)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	counts, _ := s.computeStreamTriageCounts(r.Context())
	handshake, merr := formatSSEFrame(0, map[string]any{
		"type":         "server.connected",
		"connected_at": s.now().UTC().Format(time.RFC3339Nano),
		"counts":       counts,
	})
	if merr != nil {
		return
	}
	if _, err := io.WriteString(w, handshake); err != nil {
		return
	}
	flusher.Flush()

	keepalive := time.NewTicker(s.sseHub.keepaliveInterval)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.baseCtx.Done():
			return
		case <-sub.done:
			return
		case frame := <-sub.ch:
			if _, err := io.WriteString(w, frame.raw); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
