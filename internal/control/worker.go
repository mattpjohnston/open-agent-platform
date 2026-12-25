package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const (
	defaultWorkerHeartbeat    = 10 * time.Second
	maxWorkerHeartbeat        = 10 * time.Second
	defaultWorkerReconnect    = 200 * time.Millisecond
	defaultChoreTimeout       = 10 * time.Minute
	defaultChoreMaxRequests   = 200
	maxCancelledLeaseCacheLen = 256
	maxPendingWorkerEvents    = 2048
	connectedBackpressureWait = 500 * time.Millisecond
	forcedShutdownJobWait     = 7 * time.Second
	forcedSandboxDestroyWait  = 5 * time.Second
)

var errWorkerForcedShutdown = errors.New("worker forced shutdown")

// JobExecution represents a single running job managed on an outbound worker.
type JobExecution interface {
	Events() <-chan domain.Event
	SendSteer(ctx context.Context, msg domain.SteerMessage) error
	Wait() (exitCode int, summary string, patch []byte, err error)
}

// JobExecutor launches execution of assigned control-plane jobs on a worker.
type JobExecutor interface {
	StartJob(ctx context.Context, job QueuedJob) (JobExecution, error)
}

// WorkerConfig configures an outbound-only oap worker that connects outward via HTTPS/WebSocket
// without binding any inbound network listening port.
type WorkerConfig struct {
	ID                string
	ServerURL         string
	AuthToken         string
	Labels            map[string]string
	MaxConcurrent     int
	HeartbeatInterval time.Duration
	ReconnectDelay    time.Duration
	DrainTimeout      time.Duration
	ExitOnDrain       bool
	ForceStop         <-chan struct{}
	Executor          JobExecutor
	Backstop          *security.SecretBackstop
	HTTPClient        *http.Client
	PairClient        *pairclient.Client
	PairHelperManager *pairclient.HelperManager
	Supervisor        *pairclient.Supervisor
	ErrorLog          io.Writer
}

type bufferedWorkerEvent struct {
	seq   int64
	event domain.Event
}

type workerLease struct {
	runID   string
	leaseID string
	cancel  context.CancelFunc
	steerCh chan domain.SteerMessage

	running                     bool
	resumed                     bool
	started                     bool
	sentStart                   bool
	startAcked                  bool
	startAckedCh                chan struct{}
	acceptedSteerEpoch          map[int64]uint64
	deliveredSteers             map[int64]bool
	steerEpoch                  uint64
	contiguousDeliveredSteerSeq int64
	pendingSteerAcks            []JobAck
	nextEventSeq                int64
	ackedEventSeq               int64
	sentEventSeq                int64
	droppedEvents               int64
	pendingEvents               []bufferedWorkerEvent
	pendingResult               *JobResult
	sentResult                  bool
}

// Worker connects outbound over WebSocket to ServerURL, executes jobs concurrently,
// streams events & verified diffs back to the server, and relays incoming steer commands.
type Worker struct {
	cfg                 WorkerConfig
	wsURL               string
	backstop            *security.SecretBackstop
	supervisor          *pairclient.Supervisor
	sem                 chan struct{}
	jobsWG              sync.WaitGroup
	outboxCh            chan struct{}
	outboxSpaceCh       chan struct{}
	drainDoneCh         chan struct{}
	serverDrainChangeCh chan struct{}

	mu                  sync.Mutex
	connected           bool
	localDraining       bool
	serverDraining      bool
	serverDrainRev      int64
	drainNotifyPending  bool
	activeJobGoroutines int
	inFlightRejects     int
	pendingRejects      []WSMessage
	leases              map[string]*workerLease
	activeByRun         map[string]*workerLease
	cancelledLeases     map[string]time.Time
}

// NewWorker validates cfg and constructs an outbound-only Worker (never listens on any port).
func NewWorker(cfg WorkerConfig) (*Worker, error) {
	if _, err := domain.NewWorkerID(cfg.ID); err != nil {
		return nil, security.InvalidInputError("invalid worker id")
	}
	if cfg.PairClient != nil && cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Transport: &http.Transport{
				DialContext:       cfg.PairClient.DialContext,
				ForceAttemptHTTP2: false,
			},
		}
	}
	hasPairTransport := cfg.PairClient != nil || (cfg.HTTPClient != nil && cfg.HTTPClient.Transport != nil)
	wsURL, err := normalizeWorkerWSURL(cfg.ServerURL, cfg.AuthToken, hasPairTransport)
	if err != nil {
		return nil, err
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 1
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultWorkerHeartbeat
	}
	if cfg.HeartbeatInterval > maxWorkerHeartbeat {
		return nil, security.InvalidInputError("worker heartbeat interval must not exceed 10s")
	}
	if cfg.ReconnectDelay <= 0 {
		cfg.ReconnectDelay = defaultWorkerReconnect
	}
	if cfg.DrainTimeout < 0 {
		return nil, security.InvalidInputError("worker drain timeout must be non-negative")
	}
	if cfg.Executor == nil {
		return nil, security.InvalidInputError("worker job executor must not be nil")
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	sup := cfg.Supervisor
	if sup == nil && cfg.PairClient != nil {
		sup = pairclient.NewSupervisor(pairclient.DefaultSupervisorConfig())
	}

	return &Worker{
		cfg:                 cfg,
		wsURL:               wsURL,
		backstop:            backstop,
		supervisor:          sup,
		sem:                 make(chan struct{}, cfg.MaxConcurrent),
		outboxCh:            make(chan struct{}, 1),
		outboxSpaceCh:       make(chan struct{}, 1),
		drainDoneCh:         make(chan struct{}, 1),
		serverDrainChangeCh: make(chan struct{}, 1),
		leases:              make(map[string]*workerLease),
		activeByRun:         make(map[string]*workerLease),
		cancelledLeases:     make(map[string]time.Time),
	}, nil
}

func (w *Worker) isDrainCompleteLocked() bool {
	return len(w.leases) == 0 && w.activeJobGoroutines == 0 && len(w.pendingRejects) == 0 && w.inFlightRejects == 0
}

func (w *Worker) signalDrainCheck() {
	select {
	case w.drainDoneCh <- struct{}{}:
	default:
	}
}

func workerLeaseKey(runID, leaseID string) string {
	if leaseID != "" {
		return leaseID
	}
	return runID
}

func (w *Worker) signalOutbox() {
	select {
	case w.outboxCh <- struct{}{}:
	default:
	}
}

func (w *Worker) signalOutboxSpace() {
	select {
	case w.outboxSpaceCh <- struct{}{}:
	default:
	}
}

func (w *Worker) enqueueLeaseEvent(ctx context.Context, lease *workerLease, ev domain.Event, allowBackpressure bool) {
	if lease == nil {
		return
	}
	key := workerLeaseKey(lease.runID, lease.leaseID)
	deadline := time.Now().Add(connectedBackpressureWait)

	for {
		w.mu.Lock()
		if w.leases[key] != lease {
			w.mu.Unlock()
			return
		}
		realCount := len(lease.pendingEvents)
		if realCount > 0 && lease.pendingEvents[0].event.Type == "events.dropped" {
			realCount--
		}
		if allowBackpressure && w.connected && ctx.Err() == nil && realCount >= maxPendingWorkerEvents && time.Now().Before(deadline) {
			w.mu.Unlock()
			w.signalOutbox()
			wait := time.Until(deadline)
			if wait > 25*time.Millisecond {
				wait = 25 * time.Millisecond
			}
			timer := time.NewTimer(wait)
			select {
			case <-w.outboxSpaceCh:
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
			continue
		}

		lease.nextEventSeq++
		if realCount >= maxPendingWorkerEvents {
			lease.droppedEvents++
			var evictedSeq int64
			if len(lease.pendingEvents) > 0 && lease.pendingEvents[0].event.Type == "events.dropped" {
				if len(lease.pendingEvents) > 1 {
					evictedSeq = lease.pendingEvents[1].seq
					lease.pendingEvents = append(lease.pendingEvents[:1], lease.pendingEvents[2:]...)
				} else {
					evictedSeq = lease.pendingEvents[0].seq
				}
				lease.pendingEvents[0] = bufferedWorkerEvent{
					seq: evictedSeq,
					event: domain.Event{
						RunID:     lease.runID,
						Type:      "events.dropped",
						Timestamp: time.Now().UTC(),
						Summary:   fmt.Sprintf("%d worker events dropped due to outbox backpressure", lease.droppedEvents),
						Metadata:  map[string]string{"dropped": strconv.FormatInt(lease.droppedEvents, 10)},
					},
				}
			} else if len(lease.pendingEvents) > 0 {
				evictedSeq = lease.pendingEvents[0].seq
				marker := bufferedWorkerEvent{
					seq: evictedSeq,
					event: domain.Event{
						RunID:     lease.runID,
						Type:      "events.dropped",
						Timestamp: time.Now().UTC(),
						Summary:   fmt.Sprintf("%d worker events dropped due to outbox backpressure", lease.droppedEvents),
						Metadata:  map[string]string{"dropped": strconv.FormatInt(lease.droppedEvents, 10)},
					},
				}
				lease.pendingEvents[0] = marker
			}
			if evictedSeq > 0 && lease.sentEventSeq >= evictedSeq && evictedSeq > lease.ackedEventSeq {
				lease.sentEventSeq = evictedSeq - 1
			}
		}
		lease.pendingEvents = append(lease.pendingEvents, bufferedWorkerEvent{
			seq:   lease.nextEventSeq,
			event: ev,
		})
		w.mu.Unlock()
		w.signalOutbox()
		return
	}
}

func (w *Worker) markLeaseStarted(lease *workerLease) {
	w.mu.Lock()
	if lease != nil && w.leases[workerLeaseKey(lease.runID, lease.leaseID)] == lease {
		lease.started = true
	}
	w.mu.Unlock()
	w.signalOutbox()
}

func (w *Worker) completeLease(lease *workerLease, res JobResult) {
	w.mu.Lock()
	if lease != nil && w.leases[workerLeaseKey(lease.runID, lease.leaseID)] == lease {
		resCopy := res
		lease.running = false
		lease.pendingResult = &resCopy
		lease.sentResult = false
	}
	w.mu.Unlock()
	w.signalOutbox()
}

func (w *Worker) drainOutboxBatch() ([]WSMessage, int) {
	w.mu.Lock()
	defer w.mu.Unlock()

	var msgs []WSMessage
	if w.drainNotifyPending {
		drainTrue := true
		msgs = append(msgs, WSMessage{
			Type:     wsMsgWorkerDrain,
			Draining: &drainTrue,
		})
		w.drainNotifyPending = false
	}
	rejectCount := len(w.pendingRejects)
	if rejectCount > 0 {
		msgs = append(msgs, w.pendingRejects...)
		w.pendingRejects = nil
		w.inFlightRejects += rejectCount
	}

	if len(w.leases) == 0 {
		return msgs, rejectCount
	}
	keys := make([]string, 0, len(w.leases))
	for k := range w.leases {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		l := w.leases[k]
		if !l.resumed {
			continue
		}
		if l.started && !l.sentStart {
			msgs = append(msgs, WSMessage{
				Type:    wsMsgJobStart,
				RunID:   l.runID,
				LeaseID: l.leaseID,
			})
			l.sentStart = true
		}
		if len(l.pendingSteerAcks) > 0 {
			for i := range l.pendingSteerAcks {
				ackCopy := l.pendingSteerAcks[i]
				msgs = append(msgs, WSMessage{
					Type:    wsMsgJobAck,
					LeaseID: l.leaseID,
					Ack:     &ackCopy,
				})
			}
			l.pendingSteerAcks = nil
		}
		for i := range l.pendingEvents {
			be := l.pendingEvents[i]
			if be.seq <= l.sentEventSeq {
				continue
			}
			evCopy := be.event
			msgs = append(msgs, WSMessage{
				Type:     wsMsgJobEvent,
				LeaseID:  l.leaseID,
				EventSeq: be.seq,
				Event:    &evCopy,
			})
			l.sentEventSeq = be.seq
		}
		if l.pendingResult != nil && !l.sentResult {
			resCopy := *l.pendingResult
			msgs = append(msgs, WSMessage{
				Type:    wsMsgJobResult,
				LeaseID: l.leaseID,
				Result:  &resCopy,
			})
			l.sentResult = true
		}
	}
	return msgs, rejectCount
}

func cancelledLeaseKey(runID, leaseID string) string {
	return runID + "\x00" + leaseID
}

func (w *Worker) recordPreCancelled(runID, leaseID string) {
	if runID == "" {
		return
	}
	if len(w.cancelledLeases) >= maxCancelledLeaseCacheLen {
		var (
			oldestKey string
			oldestAt  time.Time
		)
		for k, ts := range w.cancelledLeases {
			if oldestKey == "" || ts.Before(oldestAt) {
				oldestKey = k
				oldestAt = ts
			}
		}
		if oldestKey != "" {
			delete(w.cancelledLeases, oldestKey)
		}
	}
	w.cancelledLeases[cancelledLeaseKey(runID, leaseID)] = time.Now().UTC()
}

func (w *Worker) consumePreCancelled(runID, leaseID string) bool {
	if leaseID != "" {
		k := cancelledLeaseKey(runID, leaseID)
		if _, ok := w.cancelledLeases[k]; ok {
			delete(w.cancelledLeases, k)
			return true
		}
	}
	anyKey := cancelledLeaseKey(runID, "")
	if _, ok := w.cancelledLeases[anyKey]; ok {
		delete(w.cancelledLeases, anyKey)
		return true
	}
	return false
}

func normalizeWorkerWSURL(raw, authToken string, hasPairTransport bool) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "", security.InvalidInputError("worker server URL must include scheme and host")
	}
	if parsed.User != nil {
		return "", security.InvalidInputError("worker server URL must not contain userinfo")
	}
	isPair := false
	switch parsed.Scheme {
	case "http":
		parsed.Scheme = "ws"
	case "https":
		parsed.Scheme = "wss"
	case "ws", "wss":
	case "pair":
		if !hasPairTransport {
			return "", security.InvalidInputError("pair:// worker server URL requires pair transport client")
		}
		isPair = true
		parsed.Scheme = "ws"
		parsed.Path = "/ws/worker"
	default:
		return "", security.InvalidInputError("worker server URL must use http, https, ws, wss, or pair")
	}
	if !isPair && strings.TrimSpace(authToken) != "" && parsed.Scheme == "ws" && !isLoopbackHostname(parsed.Hostname()) {
		return "", security.AuthDeniedError("refusing to send worker bearer token over non-loopback plain ws URL")
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/ws/worker"
	} else if !strings.HasSuffix(parsed.Path, "/ws/worker") {
		parsed.Path = strings.TrimRight(parsed.Path, "/") + "/ws/worker"
	}
	return parsed.String(), nil
}

func isLoopbackHostname(host string) bool {
	trimmed := strings.TrimSpace(host)
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func (w *Worker) dialHTTPClient() *http.Client {
	var client http.Client
	if w.cfg.HTTPClient != nil {
		client = *w.cfg.HTTPClient
	}
	origCheck := client.CheckRedirect
	hasAuth := strings.TrimSpace(w.cfg.AuthToken) != ""
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if hasAuth {
			if req.URL == nil {
				return security.AuthDeniedError("refusing invalid redirect for authenticated worker")
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "https" && scheme != "wss" && !isLoopbackHostname(req.URL.Hostname()) {
				return security.AuthDeniedError("refusing insecure redirect for authenticated worker")
			}
			if len(via) > 0 && via[0].URL != nil {
				origScheme := strings.ToLower(via[0].URL.Scheme)
				if scheme != origScheme || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					return security.AuthDeniedError("refusing scheme or origin redirect for authenticated worker")
				}
			}
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return http.ErrUseLastResponse
	}
	return &client
}

// Start maintains an outbound WebSocket session with the control server until ctx cancels.
// In-flight jobs survive transient WebSocket disconnects and server restarts within the
// server's lease grace window, and drain cleanly within DrainTimeout when ctx cancels.
func (w *Worker) Start(ctx context.Context) error {
	runCtx, runCancel := context.WithCancelCause(context.Background())
	stopCoord := make(chan struct{})
	var forcedShutdown atomic.Bool
	var coordWG sync.WaitGroup
	coordWG.Add(1)
	go func() {
		defer coordWG.Done()
		var cancelCause error
		defer func() {
			if cancelCause != nil {
				forcedShutdown.Store(true)
			}
			runCancel(cancelCause)
		}()

		// Phase 1: wait for SIGTERM/SIGINT (ctx.Done), ForceStop, or --exit-on-drain completion.
		// Server-initiated --exit-on-drain waits indefinitely for active leases to finish cleanly
		// (never cancelling long-running Craft jobs after DrainTimeout) and automatically resumes
		// if an operator undrains the worker before active leases finish.
		for {
			select {
			case <-stopCoord:
				return
			case <-w.cfg.ForceStop:
				cancelCause = errWorkerForcedShutdown
				return
			case <-w.serverDrainChangeCh:
				if w.cfg.ExitOnDrain {
					w.mu.Lock()
					exitNow := w.serverDraining && w.isDrainCompleteLocked()
					w.mu.Unlock()
					if exitNow {
						return
					}
				}
			case <-w.drainDoneCh:
				if w.cfg.ExitOnDrain {
					w.mu.Lock()
					exitNow := w.serverDraining && w.isDrainCompleteLocked()
					w.mu.Unlock()
					if exitNow {
						return
					}
				}
			case <-ctx.Done():
				if w.cfg.DrainTimeout <= 0 {
					cancelCause = errWorkerForcedShutdown
					return
				}
				w.mu.Lock()
				w.localDraining = true
				w.drainNotifyPending = true
				doneNow := w.isDrainCompleteLocked()
				w.mu.Unlock()
				if doneNow {
					return
				}
				w.signalOutbox()

				// Phase 2: signal-driven graceful drain bounded by DrainTimeout / ForceStop.
				timer := time.NewTimer(w.cfg.DrainTimeout)
				defer timer.Stop()
				for {
					select {
					case <-stopCoord:
						return
					case <-w.cfg.ForceStop:
						cancelCause = errWorkerForcedShutdown
						return
					case <-timer.C:
						cancelCause = errWorkerForcedShutdown
						return
					case <-w.drainDoneCh:
						w.mu.Lock()
						done := w.isDrainCompleteLocked()
						w.mu.Unlock()
						if done {
							return
						}
					}
				}
			}
		}
	}()

	defer func() {
		close(stopCoord)
		coordWG.Wait()
		if !forcedShutdown.Load() {
			w.jobsWG.Wait()
			return
		}
		// Bound forced shutdown so a hung executor or post-cancel cleanup cannot blow past
		// DrainTimeout + systemd TimeoutStopSec.
		jobsDone := make(chan struct{})
		go func() {
			w.jobsWG.Wait()
			close(jobsDone)
		}()
		waitTimer := time.NewTimer(forcedShutdownJobWait)
		defer waitTimer.Stop()
		select {
		case <-jobsDone:
		case <-waitTimer.C:
		}
	}()

	if w.supervisor != nil {
		w.mu.Lock()
		w.supervisor.Step(pairclient.SupervisorEvent{Kind: pairclient.EventStart, Now: time.Now().UTC()})
		w.mu.Unlock()
		defer func() {
			w.mu.Lock()
			w.supervisor.Step(pairclient.SupervisorEvent{Kind: pairclient.EventStop, Now: time.Now().UTC()})
			w.mu.Unlock()
		}()
	}

	delay := w.cfg.ReconnectDelay
	for runCtx.Err() == nil {
		if w.cfg.PairHelperManager != nil {
			if _, _, herr := w.cfg.PairHelperManager.EnsureStarted(runCtx); herr != nil && runCtx.Err() == nil {
				if w.cfg.ErrorLog != nil {
					_, _ = fmt.Fprintf(w.cfg.ErrorLog, "[worker] oap-net-pair unavailable (%v); retrying\n", herr)
				}
				timer := time.NewTimer(delay)
				select {
				case <-runCtx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
		}
		if w.supervisor != nil {
			w.mu.Lock()
			if w.supervisor.State() == pairclient.StateProbing || w.supervisor.State() == pairclient.StateReconnecting {
				routes := w.supervisor.OrderedProbeRoutes()
				route := pairclient.RoutePairRelay
				if len(routes) > 0 {
					for _, r := range routes {
						if r == pairclient.RoutePairRelay {
							route = r
							break
						}
					}
				}
				w.supervisor.Step(pairclient.SupervisorEvent{
					Kind:      pairclient.EventProbeResult,
					Now:       time.Now().UTC(),
					Route:     route,
					Reachable: true,
				})
			}
			_, _ = w.supervisor.ActiveRoute()
			_, _ = w.supervisor.StandbyRoute()
			_ = w.supervisor.Cursor()
			w.mu.Unlock()
		}
		connected, sessionErr := w.runSession(runCtx)
		if w.supervisor != nil && runCtx.Err() == nil {
			w.mu.Lock()
			w.supervisor.Step(pairclient.SupervisorEvent{
				Kind: pairclient.EventConnectionLost,
				Now:  time.Now().UTC(),
			})
			w.mu.Unlock()
			if w.cfg.PairClient != nil && sessionErr != nil {
				notifyCtx, ncancel := context.WithTimeout(runCtx, 2*time.Second)
				_ = w.cfg.PairClient.NotifyNetworkChange(notifyCtx)
				ncancel()
			}
		}
		if sessionErr != nil && runCtx.Err() == nil && w.cfg.ErrorLog != nil {
			_, _ = fmt.Fprintf(w.cfg.ErrorLog, "[worker] control session disconnected (%v); reconnecting in %s\n", sessionErr, delay)
		}
		if sessionErr == nil || connected {
			delay = w.cfg.ReconnectDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-runCtx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if delay < 3*time.Second {
			delay *= 2
			if delay > 3*time.Second {
				delay = 3 * time.Second
			}
		}
	}
	return nil
}

func (w *Worker) runSession(workerCtx context.Context) (bool, error) {
	dialOpts := &websocket.DialOptions{
		HTTPClient: w.dialHTTPClient(),
	}
	if w.cfg.AuthToken != "" {
		dialOpts.HTTPHeader = http.Header{
			"Authorization": {"Bearer " + w.cfg.AuthToken},
		}
	}

	conn, resp, err := websocket.Dial(workerCtx, w.wsURL, dialOpts)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return false, err
	}
	conn.SetReadLimit(MaxWSFrameBytes)
	defer func() {
		_ = conn.Close(websocket.StatusNormalClosure, "worker stopping")
	}()

	sessCtx, sessCancel := context.WithCancel(workerCtx)
	defer sessCancel()

	var writeMu sync.Mutex
	sendMsg := func(msg WSMessage) error {
		raw, merr := json.Marshal(msg)
		if merr != nil {
			return merr
		}
		writeCtx, cancel := context.WithTimeout(sessCtx, 10*time.Second)
		defer cancel()
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.Write(writeCtx, websocket.MessageText, raw)
	}

	w.mu.Lock()
	claims := make([]ActiveLeaseClaim, 0, len(w.leases))
	activeRuns := 0
	for _, l := range w.leases {
		l.resumed = false
		if l.leaseID != "" {
			claims = append(claims, ActiveLeaseClaim{RunID: l.runID, LeaseID: l.leaseID})
		}
		if l.running || l.pendingResult != nil {
			activeRuns++
		}
	}
	// Reset cached server-side drain state on every new WebSocket session so an offline
	// undrain never leaves a reconnecting worker rejecting newly dispatched jobs; if the
	// worker is still durably draining, the server pushes wsMsgWorkerDrain before dispatch.
	w.serverDraining = false
	w.serverDrainRev = 0
	localDraining := w.localDraining
	effectiveDraining := w.localDraining
	w.drainNotifyPending = false
	w.pendingRejects = nil
	w.inFlightRejects = 0
	w.mu.Unlock()
	sort.Slice(claims, func(i, j int) bool { return claims[i].LeaseID < claims[j].LeaseID })

	regStatus := "online"
	if effectiveDraining {
		regStatus = "draining"
	}
	info := domain.WorkerInfo{
		ID:            w.cfg.ID,
		Labels:        maps.Clone(w.cfg.Labels),
		Status:        regStatus,
		Draining:      localDraining,
		ActiveRuns:    activeRuns,
		MaxConcurrent: w.cfg.MaxConcurrent,
		ConnectedAt:   time.Now().UTC(),
	}
	if err := sendMsg(WSMessage{
		Type:         wsMsgWorkerRegister,
		Worker:       &info,
		ActiveLeases: claims,
	}); err != nil {
		return false, err
	}

	w.mu.Lock()
	w.connected = true
	if w.supervisor != nil {
		w.supervisor.Step(pairclient.SupervisorEvent{
			Kind:  pairclient.EventConnected,
			Now:   time.Now().UTC(),
			Route: pairclient.RoutePairRelay,
		})
	}
	drainCompleteNow := w.localDraining && w.isDrainCompleteLocked()
	w.mu.Unlock()
	if drainCompleteNow {
		w.signalDrainCheck()
	}
	defer func() {
		w.mu.Lock()
		w.connected = false
		w.mu.Unlock()
		w.signalOutboxSpace()
	}()

	var sessWG sync.WaitGroup
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		ticker := time.NewTicker(w.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case now := <-ticker.C:
				w.mu.Lock()
				activeCount := len(w.leases)
				hbLocalDraining := w.localDraining
				hbStatus := "online"
				if w.localDraining || w.serverDraining {
					hbStatus = "draining"
				}
				w.mu.Unlock()
				hb := domain.WorkerInfo{
					ID:              w.cfg.ID,
					Labels:          maps.Clone(w.cfg.Labels),
					Status:          hbStatus,
					Draining:        hbLocalDraining,
					ActiveRuns:      activeCount,
					MaxConcurrent:   w.cfg.MaxConcurrent,
					LastHeartbeatAt: now.UTC(),
				}
				if err := sendMsg(WSMessage{Type: wsMsgHeartbeat, Worker: &hb}); err != nil {
					sessCancel()
					return
				}
			}
		}
	}()

	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		flush := func() bool {
			for {
				batch, rejectCount := w.drainOutboxBatch()
				if len(batch) == 0 {
					return true
				}
				ok := true
				for _, m := range batch {
					if serr := sendMsg(m); serr != nil {
						sessCancel()
						ok = false
						break
					}
				}
				if rejectCount > 0 {
					w.mu.Lock()
					w.inFlightRejects -= rejectCount
					if w.inFlightRejects < 0 {
						w.inFlightRejects = 0
					}
					drainDone := w.isDrainCompleteLocked()
					w.mu.Unlock()
					if drainDone {
						w.signalDrainCheck()
					}
				}
				if !ok {
					return false
				}
			}
		}
		if !flush() {
			return
		}
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-w.outboxCh:
				if !flush() {
					return
				}
			}
		}
	}()

	defer sessWG.Wait()

	for {
		raw, rerr := readWSText(sessCtx, conn)
		if rerr != nil {
			sessCancel()
			if websocket.CloseStatus(rerr) == websocket.StatusPolicyViolation {
				return false, rerr
			}
			return true, rerr
		}
		if berr := w.backstop.Check(raw); berr != nil {
			continue
		}
		var msg WSMessage
		if uerr := json.Unmarshal(raw, &msg); uerr != nil {
			continue
		}
		switch msg.Type {
		case wsMsgWorkerDrain:
			draining := true
			if msg.Draining != nil {
				draining = *msg.Draining
			}
			w.mu.Lock()
			if msg.DrainRev > 0 && msg.DrainRev < w.serverDrainRev {
				w.mu.Unlock()
				continue
			}
			if msg.DrainRev > 0 {
				w.serverDrainRev = msg.DrainRev
			}
			w.serverDraining = draining
			w.mu.Unlock()
			select {
			case w.serverDrainChangeCh <- struct{}{}:
			default:
			}

		case wsMsgLeaseResumeAck:
			if msg.ResumeAck == nil {
				continue
			}
			var toCancel []context.CancelFunc
			var drainDone bool
			w.mu.Lock()
			for _, lid := range msg.ResumeAck.Accepted {
				if l, ok := w.leases[lid]; ok {
					l.resumed = true
					if l.started {
						l.sentStart = false
					}
					// Advance steerEpoch and drop stale per-connection SteerDoneSeq acks from prior
					// sockets so an in-flight SendSteer finishing before the new connection's replay
					// arrives can never prematurely evict the new connection's in-flight window.
					l.steerEpoch++
					l.pendingSteerAcks = nil
					if l.contiguousDeliveredSteerSeq > 0 {
						l.pendingSteerAcks = append(l.pendingSteerAcks, JobAck{
							RunID:    l.runID,
							LeaseID:  l.leaseID,
							SteerSeq: l.contiguousDeliveredSteerSeq,
						})
					}
					l.sentEventSeq = l.ackedEventSeq
					l.sentResult = false
				}
			}
			for _, lid := range msg.ResumeAck.Rejected {
				if l, ok := w.leases[lid]; ok {
					if l.cancel != nil {
						toCancel = append(toCancel, l.cancel)
					}
					delete(w.leases, lid)
					if w.activeByRun[l.runID] == l {
						delete(w.activeByRun, l.runID)
					}
				}
			}
			drainDone = w.isDrainCompleteLocked()
			w.mu.Unlock()
			for _, fn := range toCancel {
				fn()
			}
			if drainDone {
				w.signalDrainCheck()
			}
			w.signalOutbox()

		case wsMsgJobAck:
			if msg.Ack == nil {
				continue
			}
			key := workerLeaseKey(msg.Ack.RunID, msg.Ack.LeaseID)
			freedSpace := false
			drainDone := false
			w.mu.Lock()
			if l, ok := w.leases[key]; ok {
				if msg.Ack.StartAcked && !l.startAcked {
					l.startAcked = true
					if l.startAckedCh != nil {
						close(l.startAckedCh)
					}
				}
				if msg.Ack.EventSeq > l.ackedEventSeq {
					l.ackedEventSeq = msg.Ack.EventSeq
					if w.supervisor != nil && msg.Ack.EventSeq > 0 {
						w.supervisor.Step(pairclient.SupervisorEvent{
							Kind:       pairclient.EventFrameReceived,
							Seq:        uint64(msg.Ack.EventSeq),
							EventLogID: l.runID,
						})
					}
					before := len(l.pendingEvents)
					kept := l.pendingEvents[:0]
					for _, be := range l.pendingEvents {
						if be.seq > l.ackedEventSeq {
							kept = append(kept, be)
						} else if be.event.Type == "events.dropped" {
							l.droppedEvents = 0
						}
					}
					l.pendingEvents = kept
					if len(kept) < before {
						freedSpace = true
					}
				}
				if msg.Ack.ResultAcked {
					delete(w.leases, key)
					if w.activeByRun[l.runID] == l {
						delete(w.activeByRun, l.runID)
					}
					freedSpace = true
					drainDone = w.isDrainCompleteLocked()
				}
			}
			w.mu.Unlock()
			if freedSpace {
				w.signalOutboxSpace()
			}
			if drainDone {
				w.signalDrainCheck()
			}

		case wsMsgJobAssign:
			if msg.Job == nil {
				continue
			}
			job := cloneJob(*msg.Job)
			if job.LeaseID == "" {
				job.LeaseID = msg.LeaseID
			}
			key := workerLeaseKey(job.RunID, job.LeaseID)
			jobCtx, jobCancel := context.WithCancel(workerCtx)
			steerCh := make(chan domain.SteerMessage, 16)
			w.mu.Lock()
			if w.localDraining || w.serverDraining {
				w.pendingRejects = append(w.pendingRejects, WSMessage{
					Type:    wsMsgJobReject,
					RunID:   job.RunID,
					LeaseID: job.LeaseID,
				})
				w.mu.Unlock()
				jobCancel()
				w.signalOutbox()
				continue
			}
			if w.consumePreCancelled(job.RunID, job.LeaseID) {
				lease := &workerLease{
					runID:   job.RunID,
					leaseID: job.LeaseID,
					cancel:  jobCancel,
					steerCh: steerCh,
					running: false,
					resumed: true,
					pendingResult: &JobResult{
						RunID:      job.RunID,
						LeaseID:    job.LeaseID,
						Status:     domain.RunStatusCancelled,
						ExitCode:   0,
						Summary:    "cancelled",
						FinishedAt: time.Now().UTC(),
					},
				}
				w.leases[key] = lease
				w.mu.Unlock()
				jobCancel()
				w.signalOutbox()
				continue
			}
			if _, exists := w.activeByRun[job.RunID]; exists {
				w.mu.Unlock()
				jobCancel()
				continue
			}
			lease := &workerLease{
				runID:              job.RunID,
				leaseID:            job.LeaseID,
				cancel:             jobCancel,
				steerCh:            steerCh,
				startAckedCh:       make(chan struct{}),
				acceptedSteerEpoch: make(map[int64]uint64),
				deliveredSteers:    make(map[int64]bool),
				running:            true,
				resumed:            true,
			}
			w.leases[key] = lease
			w.activeByRun[job.RunID] = lease
			w.activeJobGoroutines++
			w.mu.Unlock()
			w.jobsWG.Add(1)
			go func() {
				defer func() {
					w.mu.Lock()
					w.activeJobGoroutines--
					done := w.isDrainCompleteLocked()
					w.mu.Unlock()
					if done {
						w.signalDrainCheck()
					}
					w.jobsWG.Done()
				}()
				w.executeAssignedJob(jobCtx, lease, job)
			}()

		case wsMsgJobSteer:
			if msg.Steer == nil {
				continue
			}
			var (
				shouldEnqueue bool
				sendAck       bool
			)
			w.mu.Lock()
			lease, exists := w.activeByRun[msg.Steer.RunID]
			running := exists && lease.running
			leaseMatches := running && (msg.LeaseID == "" || lease.leaseID == "" || msg.LeaseID == lease.leaseID)
			if leaseMatches {
				if msg.Steer.Seq > 0 {
					if lease.deliveredSteers[msg.Steer.Seq] || msg.Steer.Seq <= lease.contiguousDeliveredSteerSeq {
						lease.pendingSteerAcks = append(lease.pendingSteerAcks, JobAck{
							RunID:        lease.runID,
							LeaseID:      lease.leaseID,
							SteerSeq:     lease.contiguousDeliveredSteerSeq,
							SteerDoneSeq: msg.Steer.Seq,
						})
						sendAck = true
					} else if _, inFlight := lease.acceptedSteerEpoch[msg.Steer.Seq]; inFlight {
						// Already queued/executing in steerCh from a prior connection; bind its
						// completion to the current steerEpoch so SteerDoneSeq settles this connection.
						lease.acceptedSteerEpoch[msg.Steer.Seq] = lease.steerEpoch
					} else {
						lease.acceptedSteerEpoch[msg.Steer.Seq] = lease.steerEpoch
						shouldEnqueue = true
					}
				} else {
					shouldEnqueue = true
				}
			}
			w.mu.Unlock()
			if sendAck {
				w.signalOutbox()
				continue
			}
			if shouldEnqueue {
				select {
				case lease.steerCh <- *msg.Steer:
				default:
					if msg.Steer.Seq > 0 {
						w.mu.Lock()
						ep, tracked := lease.acceptedSteerEpoch[msg.Steer.Seq]
						delete(lease.acceptedSteerEpoch, msg.Steer.Seq)
						emitDone := tracked && ep == lease.steerEpoch
						if emitDone {
							lease.pendingSteerAcks = append(lease.pendingSteerAcks, JobAck{
								RunID:        lease.runID,
								LeaseID:      lease.leaseID,
								SteerSeq:     lease.contiguousDeliveredSteerSeq,
								SteerDoneSeq: msg.Steer.Seq,
							})
						}
						w.mu.Unlock()
						if emitDone {
							w.signalOutbox()
						}
					}
					summary, meta := steerEventSummaryAndMetadata("steer input queue full", *msg.Steer)
					w.enqueueLeaseEvent(sessCtx, lease, domain.Event{
						RunID:    msg.Steer.RunID,
						Type:     "steer.failed",
						Summary:  summary,
						Metadata: meta,
					}, false)
				}
			}

		case wsMsgJobCancel:
			w.mu.Lock()
			lease, exists := w.activeByRun[msg.RunID]
			if !exists {
				w.recordPreCancelled(msg.RunID, msg.LeaseID)
			}
			w.mu.Unlock()
			if exists && (msg.LeaseID == "" || lease.leaseID == "" || msg.LeaseID == lease.leaseID) {
				if lease.cancel != nil {
					lease.cancel()
				}
			}
		}
	}
}

func steerEventSummaryAndMetadata(base string, msg domain.SteerMessage) (string, map[string]string) {
	summary := base
	var meta map[string]string
	if msg.Seq > 0 {
		summary = fmt.Sprintf("%s (steer_seq=%d)", base, msg.Seq)
		meta = map[string]string{
			"steer_seq": strconv.FormatInt(msg.Seq, 10),
		}
	}
	if id := strings.TrimSpace(msg.ID); id != "" {
		if meta == nil {
			meta = map[string]string{}
		}
		meta["steer_id"] = id
	}
	return summary, meta
}

func (w *Worker) executeAssignedJob(
	jobCtx context.Context,
	lease *workerLease,
	job QueuedJob,
) {
	defer func() {
		if lease.cancel != nil {
			lease.cancel()
		}
	}()

	sendCancelled := func() {
		w.completeLease(lease, JobResult{
			RunID:      job.RunID,
			LeaseID:    job.LeaseID,
			Status:     domain.RunStatusCancelled,
			ExitCode:   0,
			Summary:    "cancelled",
			FinishedAt: time.Now().UTC(),
		})
	}

	select {
	case w.sem <- struct{}{}:
		defer func() { <-w.sem }()
	case <-jobCtx.Done():
		sendCancelled()
		return
	}

	if jobCtx.Err() != nil {
		sendCancelled()
		return
	}

	// Require durable server acknowledgment of job_start (pending -> running) before
	// launching execution so a lost start frame + lease expiry can never cause duplicate execution.
	w.markLeaseStarted(lease)
	if lease.startAckedCh != nil {
		select {
		case <-lease.startAckedCh:
		case <-jobCtx.Done():
			sendCancelled()
			return
		}
	}

	exec, err := w.cfg.Executor.StartJob(jobCtx, job)
	if err != nil {
		status, summary := classifyJobFailure(0, jobCtx.Err(), err, "worker failed to start job")
		startExitCode := 1
		if status == domain.RunStatusCancelled {
			startExitCode = 0
		}
		w.completeLease(lease, JobResult{
			RunID:      job.RunID,
			LeaseID:    job.LeaseID,
			Status:     status,
			ExitCode:   startExitCode,
			Summary:    summary,
			FinishedAt: time.Now().UTC(),
		})
		return
	}

	steerCtx, steerCancel := context.WithCancel(jobCtx)
	steerStop := make(chan struct{})
	var steerWG sync.WaitGroup
	steerWG.Add(1)
	go func() {
		defer steerWG.Done()
		for {
			select {
			case msg := <-lease.steerCh:
				serr := exec.SendSteer(steerCtx, msg)
				if serr != nil {
					if msg.Seq > 0 {
						w.mu.Lock()
						ep, tracked := lease.acceptedSteerEpoch[msg.Seq]
						delete(lease.acceptedSteerEpoch, msg.Seq)
						emitDone := tracked && ep == lease.steerEpoch
						if emitDone {
							lease.pendingSteerAcks = append(lease.pendingSteerAcks, JobAck{
								RunID:        lease.runID,
								LeaseID:      lease.leaseID,
								SteerSeq:     lease.contiguousDeliveredSteerSeq,
								SteerDoneSeq: msg.Seq,
							})
						}
						w.mu.Unlock()
						if emitDone {
							w.signalOutbox()
						}
					}
					if steerCtx.Err() == nil {
						summary, meta := steerEventSummaryAndMetadata("failed delivering steer input", msg)
						w.enqueueLeaseEvent(jobCtx, lease, domain.Event{
							RunID:    job.RunID,
							Type:     "steer.failed",
							Summary:  summary,
							Metadata: meta,
						}, true)
					}
				} else {
					if msg.Seq > 0 {
						w.mu.Lock()
						ep, tracked := lease.acceptedSteerEpoch[msg.Seq]
						delete(lease.acceptedSteerEpoch, msg.Seq)
						prevWatermark := lease.contiguousDeliveredSteerSeq
						if msg.Seq > lease.contiguousDeliveredSteerSeq {
							lease.deliveredSteers[msg.Seq] = true
							for lease.deliveredSteers[lease.contiguousDeliveredSteerSeq+1] {
								lease.contiguousDeliveredSteerSeq++
								delete(lease.deliveredSteers, lease.contiguousDeliveredSteerSeq)
							}
						}
						var doneSeq int64
						if tracked && ep == lease.steerEpoch {
							doneSeq = msg.Seq
						}
						shouldSignal := doneSeq > 0 || lease.contiguousDeliveredSteerSeq > prevWatermark
						if shouldSignal {
							lease.pendingSteerAcks = append(lease.pendingSteerAcks, JobAck{
								RunID:        lease.runID,
								LeaseID:      lease.leaseID,
								SteerSeq:     lease.contiguousDeliveredSteerSeq,
								SteerDoneSeq: doneSeq,
							})
						}
						w.mu.Unlock()
						if shouldSignal {
							w.signalOutbox()
						}
					}
					summary, meta := steerEventSummaryAndMetadata("delivered steer input to stdin", msg)
					w.enqueueLeaseEvent(jobCtx, lease, domain.Event{
						RunID:    job.RunID,
						Type:     "steer.delivered",
						Summary:  summary,
						Metadata: meta,
					}, true)
				}
			case <-steerCtx.Done():
				return
			case <-steerStop:
				return
			}
		}
	}()

	var forwardWG sync.WaitGroup
	if evCh := exec.Events(); evCh != nil {
		forwardWG.Add(1)
		go func() {
			defer forwardWG.Done()
			for ev := range evCh {
				w.enqueueLeaseEvent(jobCtx, lease, ev, true)
			}
		}()
	}

	exitCode, summary, patch, waitErr := exec.Wait()
	steerCancel()
	close(steerStop)
	steerWG.Wait()
	forwardWG.Wait()

	finalStatus := domain.RunStatusSucceeded
	if waitErr != nil || exitCode != 0 || errors.Is(jobCtx.Err(), context.Canceled) {
		finalStatus, summary = classifyJobFailure(exitCode, jobCtx.Err(), waitErr, summary)
		if exitCode == 0 {
			exitCode = 1
		}
		if finalStatus == domain.RunStatusBlocked {
			patch = nil
		}
		if finalStatus == domain.RunStatusCancelled && errors.Is(jobCtx.Err(), context.Canceled) {
			exitCode = 130
		}
	}

	if len(patch) > store.MaxDiffBytes {
		finalStatus = domain.RunStatusFailed
		exitCode = 1
		summary = "diff patch exceeds size limit"
		patch = nil
	} else if len(patch) > 0 {
		if berr := w.backstop.Check(patch); berr != nil {
			finalStatus = domain.RunStatusBlocked
			summary = berr.Error()
			patch = nil
		}
	}

	var (
		snap  *domain.RunSnapshot
		usage *domain.UsageSummary
	)
	if mp, ok := exec.(jobMetadataProvider); ok {
		snap, usage = mp.jobMetadata()
	}

	w.completeLease(lease, JobResult{
		RunID:      job.RunID,
		LeaseID:    job.LeaseID,
		Status:     finalStatus,
		ExitCode:   exitCode,
		Summary:    summary,
		DiffPatch:  patch,
		Snapshot:   snap,
		Usage:      usage,
		FinishedAt: time.Now().UTC(),
	})
}

type jobMetadataProvider interface {
	jobMetadata() (*domain.RunSnapshot, *domain.UsageSummary)
}

func classifyJobFailure(exitCode int, ctxErr, err error, fallbackSummary string) (domain.RunStatus, string) {
	switch {
	case errors.Is(err, security.ErrCanaryLeak) || errors.Is(err, security.ErrSecretDetected) || errors.Is(err, security.ErrMCPDenied) || errors.Is(err, security.ErrSymlinkEscape) || errors.Is(err, security.ErrPathDenied):
		return domain.RunStatusBlocked, err.Error()
	case errors.Is(ctxErr, context.Canceled) || errors.Is(err, context.Canceled):
		return domain.RunStatusCancelled, "cancelled"
	case errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, security.ErrCircuitTripped):
		return domain.RunStatusFailed, "chore execution timeout exceeded"
	default:
		if fallbackSummary != "" {
			return domain.RunStatusFailed, fallbackSummary
		}
		if err != nil {
			return domain.RunStatusFailed, "execution failed"
		}
		_ = exitCode
		return domain.RunStatusFailed, "non-zero exit code"
	}
}

// WorkerProxySpec configures a lazily launched host UDS proxy for an individual worker job.
type WorkerProxySpec struct {
	RunID            string
	Mode             domain.RunMode
	PlaceholderToken string
	ProviderKinds    map[string]string
	ChoreTimeout     time.Duration
	ChoreMaxRequests int
	ChoreMaxSpendUSD float64
	Canary           *security.Canary
	UsageOutPath     string
}

// LocalSandboxExecutor executes control-plane jobs through internal/sandbox + internal/harness
// with strict .mcp.json blocklist enforcement, repo-root containment, canary propagation, and Chore limits.
type LocalSandboxExecutor struct {
	WorkRoot         string
	RepoRoot         string
	AllowedRepos     []string
	AllowAnyRepo     bool
	ProxySocketPath  string
	ProviderKinds    map[string]string
	ProxyStarter     func(ctx context.Context, spec WorkerProxySpec) (sockPath string, cleanup func(), err error)
	PricingEstimator *proxy.PricingEstimator
	ShimBinaryPath   string
	PlaceholderToken string
	Runner           sandbox.Runner
	Backstop         *security.SecretBackstop
	ResourceCeilings domain.SandboxResourceCaps
	ChoreTimeout     time.Duration
	ChoreMaxRequests int
	ChoreMaxSpendUSD float64
}

type localJobExec struct {
	runID               string
	runner              sandbox.Runner
	inst                *sandbox.Instance
	adapter             harness.Adapter
	sess                *harness.Session
	runCtx              context.Context
	verifyCmd           string
	verifyTimeout       time.Duration
	backstop            *security.SecretBackstop
	canary              *security.Canary
	eventsCh            chan domain.Event
	runDone             chan struct{}
	eventsAttached      atomic.Bool
	droppedBeforeAttach atomic.Int64
	runExitCode         int
	runSummary          string
	runErr              error
	runPatch            []byte
	runDiffErr          error
	stopWatch           chan struct{}
	watchDone           chan struct{}
	cleanupFunc         func()
	readUsage           func() domain.UsageSummary
	snapshot            *domain.RunSnapshot
	usageMu             sync.Mutex
	usage               *domain.UsageSummary
}

// StartJob resolves the repo path safely, refuses any .mcp.json file, loads repo policy,
// prepares the sandbox with canary & mode breaker guarantees, and starts the harness session.
func (e *LocalSandboxExecutor) StartJob(ctx context.Context, job QueuedJob) (JobExecution, error) {
	backstop := e.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	runner := e.Runner
	if runner == nil {
		runner = &sandbox.DockerRunner{DefaultImage: "alpine:latest"}
	}

	repoDir, err := e.resolveRepoDir(job.Repo)
	if err != nil {
		return nil, err
	}
	if err := proxy.CheckRepoMCPBlocked(repoDir); err != nil {
		return nil, err
	}
	repoCfg, _, err := sandbox.LoadRepoConfig(repoDir, backstop)
	if err != nil {
		return nil, err
	}
	repoCaps, err := repoCfg.ResourceCaps()
	if err != nil {
		return nil, security.InvalidInputError("invalid repo sandbox resource caps")
	}
	effectiveCaps, err := domain.TightenSandboxResourceCaps(e.ResourceCeilings, repoCaps)
	if err != nil {
		return nil, security.InvalidInputError("invalid sandbox resource ceilings")
	}
	canary, err := security.GenerateCanary()
	if err != nil {
		return nil, err
	}

	placeholder := strings.TrimSpace(e.PlaceholderToken)
	if placeholder == "" {
		placeholder = proxy.DefaultPlaceholderToken
	}

	cleanupFns := make([]func(), 0, 3)
	runCleanup := func() {
		for i := len(cleanupFns) - 1; i >= 0; i-- {
			cleanupFns[i]()
		}
	}

	choreTimeout := e.ChoreTimeout
	if choreTimeout <= 0 {
		choreTimeout = defaultChoreTimeout
	}
	choreMaxReqs := e.ChoreMaxRequests
	if choreMaxReqs <= 0 {
		choreMaxReqs = defaultChoreMaxRequests
	}

	jobRunCtx := ctx
	var cancelTimeout context.CancelFunc
	var breaker *proxy.Breaker
	if job.Mode == domain.RunModeChore {
		jobRunCtx, cancelTimeout = context.WithTimeout(ctx, choreTimeout)
		cleanupFns = append(cleanupFns, cancelTimeout)
		var berr error
		breaker, berr = proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{
			MaxDuration: choreTimeout,
			MaxRequests: choreMaxReqs,
			MaxSpendUSD: e.ChoreMaxSpendUSD,
		})
		if berr != nil {
			runCleanup()
			return nil, berr
		}
	} else {
		var berr error
		breaker, berr = proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{})
		if berr != nil {
			runCleanup()
			return nil, berr
		}
	}

	shimBin := strings.TrimSpace(e.ShimBinaryPath)
	if runner.Name() == "docker" && shimBin == "" {
		var serr error
		shimBin, serr = proxy.ResolveCurrentContainerShimPath()
		if serr != nil {
			runCleanup()
			return nil, serr
		}
	}

	extSock := strings.TrimSpace(e.ProxySocketPath)
	var (
		sockPath     string
		readUsage    func() domain.UsageSummary
		keepUsageDir bool
	)
	if extSock == "" && e.ProxyStarter != nil {
		usageDir, uerr := os.MkdirTemp("", "oapw-usage-")
		if uerr != nil {
			runCleanup()
			return nil, security.InvalidInputError("cannot create worker usage directory")
		}
		var usageDirOnce sync.Once
		cleanUsageDir := func() {
			usageDirOnce.Do(func() {
				_ = os.RemoveAll(usageDir)
			})
		}
		usageFile := filepath.Join(usageDir, "usage.json")
		startedSock, stopProxy, serr := e.ProxyStarter(jobRunCtx, WorkerProxySpec{
			RunID:            job.RunID,
			Mode:             job.Mode,
			PlaceholderToken: placeholder,
			ProviderKinds:    maps.Clone(e.ProviderKinds),
			ChoreTimeout:     choreTimeout,
			ChoreMaxRequests: choreMaxReqs,
			ChoreMaxSpendUSD: e.ChoreMaxSpendUSD,
			Canary:           canary,
			UsageOutPath:     usageFile,
		})
		if serr != nil {
			cleanUsageDir()
			runCleanup()
			return nil, serr
		}
		if strings.TrimSpace(startedSock) == "" {
			if stopProxy != nil {
				stopProxy()
			}
			cleanUsageDir()
			runCleanup()
			return nil, security.InvalidInputError("worker proxy starter returned empty socket path")
		}
		defer func() {
			if !keepUsageDir {
				cleanUsageDir()
			}
		}()
		if stopProxy != nil {
			cleanupFns = append(cleanupFns, stopProxy)
		}
		readUsage = func() domain.UsageSummary {
			u, _ := proxy.ReadUsageSummaryFile(usageFile, backstop)
			cleanUsageDir()
			return u
		}
		sockPath = startedSock
	} else {
		sockDir, merr := os.MkdirTemp("", "oapw-")
		if merr == nil && len(filepath.Join(sockDir, "p.sock")) > 96 {
			_ = os.RemoveAll(sockDir)
			sockDir, merr = os.MkdirTemp("/tmp", "oapw-")
		}
		if merr != nil {
			runCleanup()
			return nil, security.InvalidInputError("cannot create worker proxy socket directory")
		}
		cleanupFns = append(cleanupFns, func() { _ = os.RemoveAll(sockDir) })
		sockPath = filepath.Join(sockDir, "p.sock")

		proxyCfg := proxy.ServerConfig{
			SocketPath:       sockPath,
			PlaceholderToken: placeholder,
			ProviderKinds:    maps.Clone(e.ProviderKinds),
			Breaker:          breaker,
			PricingEstimator: e.PricingEstimator,
			Backstop:         backstop,
			Canary:           canary,
		}
		if extSock != "" {
			proxyCfg.UpstreamSocketPath = extSock
		} else {
			reg, rerr := proxy.BuildDefaultRegistry(os.Getenv)
			if rerr != nil {
				runCleanup()
				return nil, rerr
			}
			proxyCfg.Registry = reg
		}
		psrv, perr := proxy.NewServer(proxyCfg)
		if perr != nil {
			runCleanup()
			return nil, perr
		}
		waitProxy, lerr := psrv.ListenAndServeInBackground()
		if lerr != nil {
			runCleanup()
			return nil, lerr
		}
		readUsage = psrv.Usage
		cleanupFns = append(cleanupFns, func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = psrv.Shutdown(shutCtx)
			_ = waitProxy()
		})
	}

	baseCommit := captureWorkerGitHead(jobRunCtx, repoDir)
	prep, err := runner.Prepare(jobRunCtx, sandbox.SandboxSpec{
		RunID:            job.RunID,
		RepoDir:          repoDir,
		BaseRef:          baseCommit,
		RepoConfig:       repoCfg,
		ResourceCeilings: e.ResourceCeilings,
		WorkRoot:         e.WorkRoot,
		ProxySocketPath:  sockPath,
		ShimBinaryPath:   shimBin,
		PlaceholderToken: placeholder,
		Backstop:         backstop,
		Canary:           canary,
	})
	if err != nil {
		runCleanup()
		return nil, err
	}
	effectiveCaps, err = domain.TightenSandboxResourceCaps(effectiveCaps, prep.ResourceCaps)
	if err != nil {
		runCleanup()
		return nil, security.InvalidInputError("invalid prepared sandbox resource caps")
	}
	inst, err := runner.Start(jobRunCtx, prep)
	if err != nil {
		runCleanup()
		return nil, err
	}

	hName := job.Harness
	if hName == "" {
		hName = strings.TrimSpace(repoCfg.Harness)
	}
	if hName == "" {
		hName = "exec"
	}
	adapter, ok := harness.DefaultRegistry().Get(hName)
	if !ok {
		adapter = &harness.ExecAdapter{}
	}

	var env []string
	for k, v := range job.Env {
		env = append(env, k+"="+v)
	}
	sess, err := adapter.Start(jobRunCtx, harness.StartConfig{
		RunID:       job.RunID,
		Runner:      runner,
		Instance:    inst,
		Command:     job.Command,
		Prompt:      job.Prompt,
		Env:         env,
		Interactive: true,
		Backstop:    backstop,
		Canary:      canary,
	})
	if err != nil {
		_ = runner.Destroy(context.Background(), inst)
		runCleanup()
		return nil, err
	}

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-jobRunCtx.Done():
			stopCtx, stopCancel := context.WithTimeout(context.WithoutCancel(jobRunCtx), 3*time.Second)
			_ = adapter.Stop(stopCtx, sess)
			stopCancel()
		case <-stopWatch:
		}
	}()

	var snapshot *domain.RunSnapshot
	if baseCommit != "" {
		cand := domain.RunSnapshot{
			RunID:      job.RunID,
			Repo:       repoDir,
			BaseCommit: baseCommit,
			Mode:       job.Mode,
			Harness:    hName,
			Runner:     runner.Name(),
			Command:    append([]string(nil), job.Command...),
			Prompt:     job.Prompt,
			VerifyCmd:  strings.TrimSpace(repoCfg.Verify),
			RepoConfig: repoCfg,
			RecordedAt: time.Now().UTC(),
		}
		if cand.Validate() == nil {
			snapshot = &cand
		}
	}

	eventsCh := make(chan domain.Event, 512)
	runDone := make(chan struct{})
	keepUsageDir = true
	execHandle := &localJobExec{
		runID:         job.RunID,
		runner:        runner,
		inst:          inst,
		adapter:       adapter,
		sess:          sess,
		runCtx:        jobRunCtx,
		verifyCmd:     strings.TrimSpace(repoCfg.Verify),
		verifyTimeout: effectiveCaps.VerifyTimeout,
		backstop:      backstop,
		canary:        canary,
		eventsCh:      eventsCh,
		runDone:       runDone,
		stopWatch:     stopWatch,
		watchDone:     watchDone,
		cleanupFunc:   runCleanup,
		readUsage:     readUsage,
		snapshot:      snapshot,
	}
	diffBaseCtx, diffBaseCancel := context.WithCancel(context.WithoutCancel(jobRunCtx))
	stopForceWatch := context.AfterFunc(jobRunCtx, func() {
		if errors.Is(context.Cause(jobRunCtx), errWorkerForcedShutdown) {
			diffBaseCancel()
		}
	})
	go func() {
		defer stopForceWatch()
		defer diffBaseCancel()
		defer close(runDone)
		defer close(eventsCh)
		if src := adapter.Events(sess); src != nil {
			for ev := range src {
				execHandle.emitEvent(ev)
			}
		}
		exitCode, waitErr := sess.Wait()
		if jobRunCtx != nil && jobRunCtx.Err() != nil {
			waitErr = errors.Join(waitErr, jobRunCtx.Err())
		}
		// Extract the agent's diff and pre-verification integrity fingerprint inside one quiesced
		// window before running verify so untracked verification side effects never pollute the patch,
		// while failing closed if concurrent writers or verify mutate protected files or violate hygiene.
		var (
			patch       []byte
			verifyState *sandbox.VerifyIntegrityState
			diffErr     error
		)
		willVerify := exitCode == 0 && waitErr == nil && execHandle.verifyCmd != ""
		forcedStop := jobRunCtx != nil && errors.Is(context.Cause(jobRunCtx), errWorkerForcedShutdown)
		if !isLocalSecurityBlockErr(waitErr) && !forcedStop {
			diffCtx, diffCancel := context.WithTimeout(diffBaseCtx, 30*time.Second)
			patch, verifyState, diffErr = sandbox.ExtractDiffAndCaptureVerifyIntegrity(diffCtx, execHandle.runner, execHandle.inst, willVerify)
			diffCancel()
		}
		summary := ""
		if exitCode == 0 && waitErr == nil && diffErr == nil {
			summary = "completed"
			if willVerify {
				vCode, vErr := execHandle.runSandboxedVerify()
				if vErr != nil || vCode != 0 {
					if vCode != 0 {
						exitCode = vCode
					} else {
						exitCode = 1
					}
					waitErr = vErr
					if errors.Is(vErr, security.ErrVerifyFailed) && strings.Contains(vErr.Error(), "timed out") {
						summary = "verification timed out"
					} else {
						summary = "verification failed"
					}
				}
				if jobRunCtx != nil && jobRunCtx.Err() != nil && !isLocalSecurityBlockErr(waitErr) {
					waitErr = errors.Join(waitErr, jobRunCtx.Err())
					if exitCode == 0 {
						exitCode = 1
					}
					summary = ""
				}
				postCtx, postCancel := context.WithTimeout(diffBaseCtx, 15*time.Second)
				postErr := sandbox.VerifyPostVerifyWorkspace(postCtx, execHandle.runner, execHandle.inst, verifyState, waitErr == nil && exitCode == 0)
				postCancel()
				if postErr != nil {
					if isLocalSecurityBlockErr(postErr) || waitErr == nil {
						waitErr = postErr
					}
					exitCode = 1
					if isLocalSecurityBlockErr(postErr) {
						summary = "verification violated workspace security policy"
					} else {
						summary = "verification modified tracked files"
					}
					execHandle.emitEvent(domain.Event{
						RunID:     execHandle.runID,
						Type:      "verify.failed",
						Timestamp: time.Now().UTC(),
						Summary:   summary,
					})
				}
			}
		}
		execHandle.runExitCode = exitCode
		execHandle.runSummary = summary
		execHandle.runErr = waitErr
		execHandle.runPatch = patch
		execHandle.runDiffErr = diffErr
		// Flush any pre-attach drop counter before closing eventsCh so callers that attach
		// late or after completion still observe an explicit events.dropped marker.
		if dropped := execHandle.droppedBeforeAttach.Swap(0); dropped > 0 {
			marker := domain.Event{
				RunID:     execHandle.runID,
				Type:      "events.dropped",
				Timestamp: time.Now().UTC(),
				Summary:   fmt.Sprintf("%d events dropped before subscriber attached", dropped),
				Metadata:  map[string]string{"dropped": strconv.FormatInt(dropped, 10)},
			}
			select {
			case eventsCh <- marker:
			default:
				select {
				case <-eventsCh:
					dropped++
					marker.Summary = fmt.Sprintf("%d events dropped before subscriber attached", dropped)
					marker.Metadata["dropped"] = strconv.FormatInt(dropped, 10)
				default:
				}
				select {
				case eventsCh <- marker:
				default:
				}
			}
		}
	}()
	return execHandle, nil
}

func captureWorkerGitHead(ctx context.Context, repoDir string) string {
	cmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "-C", repoDir, "rev-parse", "HEAD") //nolint:gosec // isolated git rev-parse on validated worker repoDir (2026-12-16)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (e *LocalSandboxExecutor) resolveRepoDir(repo string) (string, error) {
	cleaned := strings.TrimSpace(repo)
	if cleaned == "" || strings.ContainsRune(cleaned, '\x00') {
		return "", security.InvalidInputError("invalid repository target")
	}
	switch {
	case strings.TrimSpace(e.RepoRoot) != "":
		if filepath.IsAbs(cleaned) {
			return "", security.PathDeniedError("absolute repository paths are disallowed with configured repo root")
		}
		if err := security.VerifyPathWithinRoot(e.RepoRoot, cleaned); err != nil {
			return "", security.PathDeniedError("repository path escapes worker repo root")
		}
		canonicalRoot, err := filepath.EvalSymlinks(e.RepoRoot)
		if err != nil {
			return "", security.PathDeniedError("cannot resolve repo root")
		}
		joined := filepath.Join(canonicalRoot, filepath.FromSlash(cleaned))
		canonicalTarget, err := filepath.EvalSymlinks(joined)
		if err != nil {
			return "", security.InvalidInputError("repository directory does not exist on worker")
		}
		rel, err := filepath.Rel(canonicalRoot, canonicalTarget)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return "", security.PathDeniedError("repository path escapes worker repo root")
		}
		cleaned = canonicalTarget
	case len(e.AllowedRepos) > 0:
		matched := ""
		var baseMatches []string
		for _, allowed := range e.AllowedRepos {
			canonAllowed, cerr := filepath.EvalSymlinks(allowed)
			if cerr != nil {
				continue
			}
			if cleaned == allowed || cleaned == canonAllowed {
				matched = canonAllowed
				break
			}
			if !filepath.IsAbs(cleaned) && !strings.ContainsAny(cleaned, "/\\") && filepath.Base(canonAllowed) == cleaned {
				baseMatches = append(baseMatches, canonAllowed)
			}
		}
		if matched == "" && len(baseMatches) == 1 {
			matched = baseMatches[0]
		}
		if matched == "" {
			return "", security.PathDeniedError("repository path is not in worker discovered allowlist")
		}
		cleaned = matched
	case !e.AllowAnyRepo:
		return "", security.PathDeniedError("worker requires configured repo root unless allow-any-repo is enabled")
	}
	info, err := os.Stat(cleaned)
	if err != nil || !info.IsDir() {
		return "", security.InvalidInputError("repository directory does not exist on worker")
	}
	return cleaned, nil
}

func (l *localJobExec) emitEvent(ev domain.Event) {
	if l.eventsAttached.Load() {
		if dropped := l.droppedBeforeAttach.Swap(0); dropped > 0 {
			l.eventsCh <- domain.Event{
				RunID:     l.runID,
				Type:      "events.dropped",
				Timestamp: time.Now().UTC(),
				Summary:   fmt.Sprintf("%d events dropped before subscriber attached", dropped),
				Metadata:  map[string]string{"dropped": strconv.FormatInt(dropped, 10)},
			}
		}
		l.eventsCh <- ev
		return
	}
	select {
	case l.eventsCh <- ev:
	default:
		l.droppedBeforeAttach.Add(1)
	}
}

func (l *localJobExec) Events() <-chan domain.Event {
	l.eventsAttached.Store(true)
	return l.eventsCh
}

func (l *localJobExec) SendSteer(ctx context.Context, msg domain.SteerMessage) error {
	return l.adapter.SendInput(ctx, l.sess, msg.Content)
}

func (l *localJobExec) jobMetadata() (*domain.RunSnapshot, *domain.UsageSummary) {
	l.usageMu.Lock()
	defer l.usageMu.Unlock()
	var uCopy *domain.UsageSummary
	if l.usage != nil {
		cp := *l.usage
		if len(cp.Providers) > 0 {
			cp.Providers = append([]string(nil), cp.Providers...)
		}
		uCopy = &cp
	}
	return l.snapshot, uCopy
}

func (l *localJobExec) Wait() (int, string, []byte, error) {
	defer func() {
		close(l.stopWatch)
		<-l.watchDone
		destroyCtx := context.Background()
		var destroyCancel context.CancelFunc
		if l.runCtx != nil && errors.Is(context.Cause(l.runCtx), errWorkerForcedShutdown) {
			destroyCtx, destroyCancel = context.WithTimeout(context.Background(), forcedSandboxDestroyWait)
		}
		_ = l.runner.Destroy(destroyCtx, l.inst)
		if destroyCancel != nil {
			destroyCancel()
		}
		if l.cleanupFunc != nil {
			l.cleanupFunc()
		}
		if l.readUsage != nil {
			if u := l.readUsage(); !u.IsEmpty() {
				l.usageMu.Lock()
				l.usage = &u
				l.usageMu.Unlock()
			}
		}
	}()
	<-l.runDone
	if isLocalSecurityBlockErr(l.runErr) {
		// Never overwrite a definitive security-blocked outcome with diff extraction errors
		// and never extract a diff for a blocked execution.
		return l.runExitCode, l.runSummary, nil, l.runErr
	}
	if l.runDiffErr != nil {
		return l.runExitCode, "", nil, errors.Join(l.runErr, l.runDiffErr)
	}
	return l.runExitCode, l.runSummary, l.runPatch, l.runErr
}

func isLocalSecurityBlockErr(err error) bool {
	return errors.Is(err, security.ErrCanaryLeak) ||
		errors.Is(err, security.ErrSecretDetected) ||
		errors.Is(err, security.ErrMCPDenied) ||
		errors.Is(err, security.ErrSymlinkEscape) ||
		errors.Is(err, security.ErrPathDenied)
}

func (l *localJobExec) runSandboxedVerify() (int, error) {
	if l.backstop != nil {
		if err := l.backstop.Check([]byte(l.verifyCmd)); err != nil {
			return 1, err
		}
	}
	l.emitEvent(domain.Event{
		RunID:     l.runID,
		Type:      "verify.started",
		Timestamp: time.Now().UTC(),
		Summary:   "running sandboxed verify",
	})
	parentCtx := l.runCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	verifyCtx := parentCtx
	if l.verifyTimeout > 0 {
		var cancel context.CancelFunc
		verifyCtx, cancel = context.WithTimeout(parentCtx, l.verifyTimeout)
		defer cancel()
	}
	execAdapter := &harness.ExecAdapter{}
	sess, err := execAdapter.Start(verifyCtx, harness.StartConfig{
		RunID:    l.runID,
		Runner:   l.runner,
		Instance: l.inst,
		Command:  []string{"sh", "-c", l.verifyCmd},
		Backstop: l.backstop,
		Canary:   l.canary,
	})
	if err != nil {
		return 1, err
	}
	var blockErr error
	for ev := range execAdapter.Events(sess) {
		if ev.Type == "security.redacted" || strings.HasPrefix(ev.Type, "security.") {
			if blockErr == nil {
				blockErr = security.SecretBlockedError("verify_output", "raw")
			}
			l.emitEvent(ev)
			continue
		}
		if l.backstop != nil {
			if err := l.backstop.Check([]byte(ev.Summary)); err != nil && blockErr == nil {
				blockErr = err
			}
		}
		if l.canary != nil {
			if err := l.canary.Scan([]byte(ev.Summary)); err != nil && blockErr == nil {
				blockErr = err
			}
		}
		if blockErr == nil {
			ev.Type = "verify.output"
			l.emitEvent(ev)
		}
	}
	code, waitErr := sess.Wait()
	if blockErr != nil {
		return 1, blockErr
	}
	if l.verifyTimeout > 0 && errors.Is(verifyCtx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil {
		l.emitEvent(domain.Event{
			RunID:     l.runID,
			Type:      "verify.finished",
			Timestamp: time.Now().UTC(),
			Summary:   "verify timed out",
		})
		return 124, security.VerifyFailedError("verification command timed out")
	}
	finishSummary := fmt.Sprintf("verify exited with code %d", code)
	l.emitEvent(domain.Event{
		RunID:     l.runID,
		Type:      "verify.finished",
		Timestamp: time.Now().UTC(),
		Summary:   finishSummary,
	})
	return code, waitErr
}
