package control

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/ui"
)

const (
	maxControlBodyBytes = 1 << 20
	maxWSDiffBytes      = 16 << 20
	spawnJobLabelKey    = "_spawn_job"
)

// ServerConfig configures the self-hosted oap control-plane server.
type ServerConfig struct {
	Store                store.Store
	AuthToken            string
	GitHubWebhookSecret  string
	GenericWebhookSecret string
	SpawnPolicy          *domain.SpawnPolicy
	GateQueue            *gate.Queue
	UIHandler            http.Handler
	Backstop             *security.SecretBackstop
	AuditLog             *security.AuditLog
	Now                  func() time.Time
}

type workerConn struct {
	info         domain.WorkerInfo
	conn         *websocket.Conn
	ctx          context.Context
	cancel       context.CancelFunc
	writeMu      sync.Mutex
	assignedRuns map[string]bool
}

func (wc *workerConn) send(ctx context.Context, msg WSMessage) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	wc.writeMu.Lock()
	defer wc.writeMu.Unlock()
	return wc.conn.Write(sendCtx, websocket.MessageText, raw)
}

func (wc *workerConn) close(code websocket.StatusCode, reason string) {
	wc.cancel()
	if wc.conn != nil {
		_ = wc.conn.Close(code, reason)
	}
}

// Server provides the control-plane REST/SSE API, embedded session UI, priority queue,
// outbound worker WebSocket hub, signed webhook receivers, and cron scheduler.
type Server struct {
	cfg         ServerConfig
	store       store.Store
	queue       *PriorityQueue
	gates       *gate.Queue
	scheduler   *CronScheduler
	spawnPolicy domain.SpawnPolicy
	backstop    *security.SecretBackstop
	now         func() time.Time
	uiHandler   http.Handler
	handler     http.Handler

	baseCtx    context.Context
	baseCancel context.CancelFunc
	stopOnce   sync.Once
	wg         sync.WaitGroup

	mu            sync.Mutex
	workers       map[string]*workerConn
	runWorker     map[string]string
	pendingSpawns map[string]QueuedJob
	sseSubs       map[string]map[chan domain.Event]struct{}
	eventSeq      map[string]int64
	steerMu       sync.Mutex
	httpServer    *http.Server
}

// NewServer validates cfg and constructs a Server ready to serve HTTP, SSE, and WebSockets.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Store == nil {
		return nil, security.InvalidInputError("control server requires non-nil store")
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	spawnPol := domain.DefaultSpawnPolicy()
	if cfg.SpawnPolicy != nil {
		if err := cfg.SpawnPolicy.Validate(); err != nil {
			return nil, security.InvalidInputError("invalid spawn policy")
		}
		spawnPol = *cfg.SpawnPolicy
	}
	gateQueue := cfg.GateQueue
	if gateQueue == nil {
		gateQueue = gate.NewQueue(cfg.Store, backstop, nowFn)
	}
	uiHandler := cfg.UIHandler
	if uiHandler == nil {
		uiHandler = ui.NewHandler()
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	q := NewPriorityQueue()
	srv := &Server{
		cfg:           cfg,
		store:         cfg.Store,
		queue:         q,
		gates:         gateQueue,
		spawnPolicy:   spawnPol,
		backstop:      backstop,
		now:           nowFn,
		uiHandler:     uiHandler,
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
		workers:       make(map[string]*workerConn),
		runWorker:     make(map[string]string),
		pendingSpawns: make(map[string]QueuedJob),
		sseSubs:       make(map[string]map[chan domain.Event]struct{}),
		eventSeq:      make(map[string]int64),
	}
	srv.scheduler = NewCronScheduler(cfg.Store, q, backstop, nowFn, srv.tryDispatch)
	srv.handler = srv.buildMux()
	srv.httpServer = &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return srv.baseCtx
		},
	}
	return srv, nil
}

// ServeHTTP dispatches HTTP, SSE, WebSocket, and embedded UI traffic cleanly.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// Start binds ln, starts periodic cron ticks until ctx cancels, and drains connections cleanly.
func (s *Server) Start(ctx context.Context, ln net.Listener, tickInterval time.Duration) error {
	if ln == nil {
		return security.InvalidInputError("server listener must not be nil")
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.httpServer.Serve(ln)
	}()

	if tickInterval > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-s.baseCtx.Done():
					return
				case now := <-ticker.C:
					_, _ = s.scheduler.Tick(s.baseCtx, now)
				}
			}
		}()
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Shutdown closes active worker WebSockets, SSE streams, and the HTTP listener cleanly.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopOnce.Do(func() {
		s.baseCancel()
		s.mu.Lock()
		workers := make([]*workerConn, 0, len(s.workers))
		for _, wc := range s.workers {
			workers = append(workers, wc)
		}
		for runID, subs := range s.sseSubs {
			for ch := range subs {
				close(ch)
			}
			delete(s.sseSubs, runID)
		}
		s.mu.Unlock()
		for _, wc := range workers {
			wc.close(websocket.StatusGoingAway, "server shutting down")
		}
	})
	var err error
	if s.httpServer != nil {
		if serr := s.httpServer.Shutdown(ctx); serr != nil {
			err = errors.Join(err, serr, s.httpServer.Close())
		}
	}
	s.wg.Wait()
	return err
}

func (s *Server) buildMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.withAPIAuth(s.handleHealth))
	mux.HandleFunc("POST /api/v1/runs", s.withAPIAuth(s.handleCreateRuns))
	mux.HandleFunc("GET /api/v1/runs", s.withAPIAuth(s.handleListRuns))
	mux.HandleFunc("GET /api/v1/runs/{id}", s.withAPIAuth(s.handleGetRun))
	mux.HandleFunc("GET /api/v1/runs/{id}/events", s.withAPIAuth(s.handleRunEvents))
	mux.HandleFunc("GET /api/v1/runs/{id}/diff", s.withAPIAuth(s.handleGetDiff))
	mux.HandleFunc("POST /api/v1/runs/{id}/steer", s.withAPIAuth(s.handleSteerRun))
	mux.HandleFunc("POST /api/v1/runs/{id}/spawn", s.withAPIAuth(s.handleSpawnRun))
	mux.HandleFunc("POST /api/v1/runs/{id}/cancel", s.withAPIAuth(s.handleCancelRun))
	mux.HandleFunc("GET /api/v1/gates", s.withAPIAuth(s.handleListGates))
	mux.HandleFunc("GET /api/v1/gates/stats", s.withAPIAuth(s.handleGateStats))
	mux.HandleFunc("POST /api/v1/gates/{id}/approve", s.withAPIAuth(s.handleGateApprove))
	mux.HandleFunc("POST /api/v1/gates/{id}/reject", s.withAPIAuth(s.handleGateReject))
	mux.HandleFunc("GET /api/v1/workers", s.withAPIAuth(s.handleListWorkers))
	mux.HandleFunc("GET /api/v1/schedules", s.withAPIAuth(s.handleListSchedules))
	mux.HandleFunc("POST /api/v1/schedules", s.withAPIAuth(s.handleUpsertSchedule))
	mux.HandleFunc("POST /api/v1/schedules/run-due", s.withAPIAuth(s.handleRunDueSchedules))
	mux.HandleFunc("DELETE /api/v1/schedules/{id}", s.withAPIAuth(s.handleDeleteSchedule))
	mux.HandleFunc("POST /api/v1/webhooks/github", s.handleGitHubWebhook)
	mux.HandleFunc("POST /api/v1/webhooks/generic", s.handleGenericWebhook)
	mux.HandleFunc("GET /ws/worker", s.withAPIAuth(s.handleWorkerWS))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
			writeControlError(w, http.StatusNotFound, "not_found", "unknown control endpoint")
			return
		}
		s.uiHandler.ServeHTTP(w, r)
	}))
	return mux
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if expected := s.cfg.AuthToken; expected != "" {
			if !validBearerToken(r.Header.Get("Authorization"), expected) {
				writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing control token")
				return
			}
		}
		next(w, r)
	}
}

func validBearerToken(header, expected string) bool {
	if expected == "" {
		return true
	}
	trimmed := strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(trimmed), "bearer ") {
		return false
	}
	tok := strings.TrimSpace(trimmed[len("bearer "):])
	return len(tok) == len(expected) && subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	workerCount := len(s.workers)
	s.mu.Unlock()
	writeControlJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"queue":          s.queue.Stats(),
		"workers_online": workerCount,
	})
}

func (s *Server) handleCreateRuns(w http.ResponseWriter, r *http.Request) {
	var body FanOutRequest
	if err := readJSONBody(w, r, &body); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed run request")
		return
	}
	batchID, runs, err := FanOutRepos(r.Context(), s.store, s.queue, s.backstop, body, s.now())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit(runs[0].ID, "control", "control.runs.create", "allow", "enqueued")
	s.tryDispatch()
	if len(runs) == 1 && batchID == "" {
		writeControlJSON(w, http.StatusCreated, map[string]any{"run": runs[0], "runs": runs})
		return
	}
	writeControlJSON(w, http.StatusCreated, map[string]any{"batch_id": batchID, "runs": runs})
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > 500 {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid runs limit")
			return
		}
		limit = parsed
	}
	runs, err := s.store.ListRuns(r.Context(), limit)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if runs == nil {
		runs = []domain.Run{}
	}
	writeControlJSON(w, http.StatusOK, runs)
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	run, found, err := s.store.GetRun(r.Context(), runID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}
	writeControlJSON(w, http.StatusOK, run)
}

func (s *Server) handleRunEvents(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, found, err := s.store.GetRun(r.Context(), runID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}

	var afterSeq int64
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid after_seq parameter")
			return
		}
		afterSeq = parsed
	}

	wantsStream := r.URL.Query().Get("stream") == "1" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
	if !wantsStream {
		events, err := s.store.ListEvents(r.Context(), runID, afterSeq)
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		if events == nil {
			events = []domain.Event{}
		}
		writeControlJSON(w, http.StatusOK, events)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeControlError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming")
		return
	}

	subCh := s.subscribeSSE(runID)
	defer s.unsubscribeSSE(runID, subCh)

	backlog, err := s.store.ListEvents(r.Context(), runID, afterSeq)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	lastSent := afterSeq
	writeSSE := func(ev domain.Event) bool {
		if ev.Seq <= lastSent {
			return true
		}
		raw, merr := json.Marshal(ev)
		if merr != nil {
			return false
		}
		if _, werr := io.WriteString(w, "id: "+strconv.FormatInt(ev.Seq, 10)+"\nevent: oap-event\ndata: "+string(raw)+"\n\n"); werr != nil {
			return false
		}
		flusher.Flush()
		lastSent = ev.Seq
		return true
	}

	for _, ev := range backlog {
		if !writeSSE(ev) {
			return
		}
	}
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.baseCtx.Done():
			return
		case ev, open := <-subCh:
			if !open {
				return
			}
			if !writeSSE(ev) {
				return
			}
		}
	}
}

func (s *Server) handleGetDiff(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	patch, found, err := s.store.GetDiff(r.Context(), runID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "diff not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(patch)
}

func (s *Server) handleSteerRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	var req struct {
		Author  string `json:"author"`
		Content string `json:"content"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed steer request")
		return
	}
	author := strings.TrimSpace(req.Author)
	if author == "" {
		author = "operator"
	}
	if err := s.backstop.Check([]byte(author)); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.backstop.Check([]byte(req.Content)); err != nil {
		writeBoundaryError(w, err)
		return
	}

	run, found, err := s.store.GetRun(r.Context(), runID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}
	if run.Status.IsTerminal() {
		writeControlError(w, http.StatusConflict, "invalid_state", "cannot steer a finished run")
		return
	}

	s.steerMu.Lock()
	existingSteers, err := s.store.ListSteer(r.Context(), runID, 0)
	if err != nil {
		s.steerMu.Unlock()
		writeBoundaryError(w, err)
		return
	}
	var maxSteerSeq int64
	for _, m := range existingSteers {
		if m.Seq > maxSteerSeq {
			maxSteerSeq = m.Seq
		}
	}
	steerID, err := randomHexID("steer-")
	if err != nil {
		s.steerMu.Unlock()
		writeBoundaryError(w, err)
		return
	}
	msg := domain.SteerMessage{
		ID:        steerID,
		RunID:     runID,
		Seq:       maxSteerSeq + 1,
		Author:    author,
		Content:   req.Content,
		CreatedAt: s.now(),
	}
	if err := s.store.AppendSteer(r.Context(), msg); err != nil {
		s.steerMu.Unlock()
		writeBoundaryError(w, err)
		return
	}
	evID, err := randomHexID("ev-")
	if err != nil {
		s.steerMu.Unlock()
		writeBoundaryError(w, err)
		return
	}
	ev, evErr := s.appendSequentialEventLocked(r.Context(), domain.Event{
		ID:        evID,
		RunID:     runID,
		Type:      "steer",
		Timestamp: s.now(),
		Summary:   author + ": " + req.Content,
		Metadata:  map[string]string{"steer_id": steerID},
	})
	s.steerMu.Unlock()
	if evErr == nil {
		s.publishSSE(ev)
	}

	s.mu.Lock()
	workerID := s.runWorker[runID]
	wc := s.workers[workerID]
	s.mu.Unlock()
	if wc != nil {
		_ = wc.send(r.Context(), WSMessage{Type: wsMsgJobSteer, Steer: &msg})
	}
	s.recordAudit(runID, author, "control.run.steer", "allow", "delivered")
	writeControlJSON(w, http.StatusOK, msg)
}

func (s *Server) handleSpawnRun(w http.ResponseWriter, r *http.Request) {
	parentID := r.PathValue("id")
	var req struct {
		Mode           domain.RunMode    `json:"mode,omitempty"`
		Repo           string            `json:"repo,omitempty"`
		Harness        string            `json:"harness,omitempty"`
		Command        []string          `json:"command"`
		Prompt         string            `json:"prompt,omitempty"`
		RequiredLabels map[string]string `json:"required_labels,omitempty"`
		Assignee       string            `json:"assignee,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed spawn request")
		return
	}

	parent, found, err := s.store.GetRun(r.Context(), parentID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "parent run not found")
		return
	}
	if parent.Status.IsTerminal() {
		writeControlError(w, http.StatusConflict, "spawn_blocked", "cannot spawn child under finished parent run")
		return
	}

	children, err := s.store.ListChildRuns(r.Context(), parentID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	boundCheck := s.spawnPolicy
	boundCheck.RequireApproval = false
	if err := boundCheck.CanSpawn(parent.Depth, len(children), true); err != nil {
		writeControlError(w, http.StatusForbidden, "spawn_blocked", "spawn depth or fanout limit exceeded")
		return
	}

	if err := s.backstop.Check([]byte(req.Repo)); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.backstop.Check([]byte(req.Harness)); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.backstop.Check([]byte(req.Prompt)); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.backstop.Check([]byte(req.Assignee)); err != nil {
		writeBoundaryError(w, err)
		return
	}
	for _, arg := range req.Command {
		if err := s.backstop.Check([]byte(arg)); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}
	if err := checkMapSecrets(s.backstop, req.RequiredLabels); err != nil {
		writeBoundaryError(w, err)
		return
	}

	mode := req.Mode
	if mode == "" {
		mode = parent.Mode
	}
	if !mode.Valid() {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid child run mode")
		return
	}
	repo := strings.TrimSpace(req.Repo)
	if repo == "" {
		repo = parent.Repo
	}
	harnessName := strings.TrimSpace(req.Harness)
	if harnessName == "" {
		harnessName = parent.Harness
	}
	if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "child run command must not be empty")
		return
	}

	now := s.now()
	childID, err := randomHexID("run-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	job := QueuedJob{
		RunID:          childID,
		Mode:           mode,
		Repo:           repo,
		Harness:        harnessName,
		Command:        append([]string(nil), req.Command...),
		Prompt:         req.Prompt,
		RequiredLabels: maps.Clone(req.RequiredLabels),
		EnqueuedAt:     now,
	}

	labels := make(map[string]string)
	var gateID string
	if s.spawnPolicy.RequireApproval {
		gateID, err = randomHexID("gate-")
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		jobRaw, jerr := json.Marshal(job)
		if jerr != nil {
			writeControlError(w, http.StatusInternalServerError, "internal_error", "cannot prepare spawn job")
			return
		}
		labels["spawn_paused"] = "true"
		labels["spawn_gate_id"] = gateID
		labels[spawnJobLabelKey] = string(jobRaw)
	}

	child := domain.Run{
		ID:          childID,
		ParentRunID: parentID,
		Depth:       parent.Depth + 1,
		Mode:        mode,
		Status:      domain.RunStatusPending,
		Repo:        repo,
		Harness:     harnessName,
		CreatedAt:   now,
		UpdatedAt:   now,
		Labels:      labels,
	}
	if err := s.store.CreateRun(r.Context(), child); err != nil {
		writeBoundaryError(w, err)
		return
	}

	if s.spawnPolicy.RequireApproval {
		s.mu.Lock()
		s.pendingSpawns[childID] = job
		s.mu.Unlock()

		g, gerr := s.gates.Enqueue(r.Context(), gate.EnqueueRequest{
			ID:       gateID,
			RunID:    child.ID,
			Kind:     domain.GateKindAccountability,
			Assignee: req.Assignee,
			Channel:  "control",
			Reason:   "approve spawned child run execution",
			Metadata: map[string]string{
				"action":        "spawn",
				"parent_run_id": parentID,
				"child_run_id":  child.ID,
			},
			Mode: mode,
		})
		if gerr != nil {
			child.Status = domain.RunStatusCancelled
			child.Summary = "spawn gate enqueue failed"
			child.UpdatedAt = s.now()
			_ = s.store.UpdateRun(r.Context(), child)
			s.mu.Lock()
			delete(s.pendingSpawns, childID)
			s.mu.Unlock()
			writeBoundaryError(w, gerr)
			return
		}
		s.recordAudit(child.ID, "control", "control.run.spawn", "pause", "awaiting_gate")
		writeControlJSON(w, http.StatusAccepted, map[string]any{
			"run":    child,
			"gate":   g,
			"paused": true,
		})
		return
	}

	if err := s.queue.Enqueue(job); err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.tryDispatch()
	s.recordAudit(child.ID, "control", "control.run.spawn", "allow", "enqueued")
	writeControlJSON(w, http.StatusCreated, map[string]any{
		"run":    child,
		"paused": false,
	})
}

func (s *Server) handleCancelRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	run, found, err := s.store.GetRun(r.Context(), runID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}
	if run.Status.IsTerminal() {
		writeControlJSON(w, http.StatusOK, run)
		return
	}
	_ = s.queue.Cancel(runID)

	s.mu.Lock()
	delete(s.pendingSpawns, runID)
	workerID := s.runWorker[runID]
	wc := s.workers[workerID]
	s.mu.Unlock()
	if wc != nil {
		_ = wc.send(r.Context(), WSMessage{Type: wsMsgJobCancel, RunID: runID})
	}

	run.Status = domain.RunStatusCancelled
	run.Summary = "cancelled by operator"
	run.UpdatedAt = s.now()
	if err := s.store.UpdateRun(r.Context(), run); err != nil {
		writeBoundaryError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, run)
}

func (s *Server) handleListGates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := store.GateFilter{
		RunID:    strings.TrimSpace(q.Get("run_id")),
		Kind:     domain.GateKind(strings.TrimSpace(q.Get("kind"))),
		Decision: domain.GateDecision(strings.TrimSpace(q.Get("decision"))),
		Assignee: strings.TrimSpace(q.Get("assignee")),
	}
	gates, err := s.gates.List(r.Context(), filter)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if gates == nil {
		gates = []domain.Gate{}
	}
	writeControlJSON(w, http.StatusOK, gates)
}

func (s *Server) handleGateStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.gates.Stats(r.Context(), strings.TrimSpace(r.URL.Query().Get("run_id")))
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGateApprove(w http.ResponseWriter, r *http.Request) {
	s.handleGateResolve(w, r, true)
}

func (s *Server) handleGateReject(w http.ResponseWriter, r *http.Request) {
	s.handleGateResolve(w, r, false)
}

func (s *Server) handleGateResolve(w http.ResponseWriter, r *http.Request, approve bool) {
	gateID := r.PathValue("id")
	var req struct {
		Actor string `json:"actor"`
		Note  string `json:"note"`
	}
	if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed gate resolution body")
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "operator"
	}

	var (
		resolved domain.Gate
		err      error
	)
	if approve {
		resolved, err = s.gates.Approve(r.Context(), gateID, actor, req.Note)
	} else {
		resolved, err = s.gates.Reject(r.Context(), gateID, actor, req.Note)
	}
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	if resolved.Metadata["action"] == "spawn" {
		childID := resolved.Metadata["child_run_id"]
		if childID == "" {
			childID = resolved.RunID
		}
		if err := s.applySpawnGateDecision(r.Context(), childID, approve); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}
	writeControlJSON(w, http.StatusOK, resolved)
}

func (s *Server) applySpawnGateDecision(ctx context.Context, childID string, approve bool) error {
	s.mu.Lock()
	job, hasCached := s.pendingSpawns[childID]
	delete(s.pendingSpawns, childID)
	s.mu.Unlock()

	child, found, err := s.store.GetRun(ctx, childID)
	if err != nil {
		return err
	}
	if !found || child.Status.IsTerminal() {
		return nil
	}
	if !approve {
		child.Status = domain.RunStatusCancelled
		child.Summary = "spawn rejected at gate"
		child.UpdatedAt = s.now()
		return s.store.UpdateRun(ctx, child)
	}

	if !hasCached {
		if raw := child.Labels[spawnJobLabelKey]; raw != "" {
			if err := json.Unmarshal([]byte(raw), &job); err != nil {
				return security.InvalidInputError("corrupt paused spawn job")
			}
		} else {
			return security.InvalidInputError("paused spawn job specification missing")
		}
	}
	if err := s.spawnPolicy.CanSpawn(child.Depth-1, 0, true); err != nil {
		return security.SpawnBlockedError("spawn policy blocked approval resume")
	}
	delete(child.Labels, "spawn_paused")
	delete(child.Labels, spawnJobLabelKey)
	child.UpdatedAt = s.now()
	if err := s.store.UpdateRun(ctx, child); err != nil {
		return err
	}
	if err := s.queue.Enqueue(job); err != nil {
		return err
	}
	s.tryDispatch()
	return nil
}

func (s *Server) handleListWorkers(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	out := make([]domain.WorkerInfo, 0, len(s.workers))
	for _, wc := range s.workers {
		cp := wc.info
		cp.Labels = maps.Clone(wc.info.Labels)
		out = append(out, cp)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	writeControlJSON(w, http.StatusOK, out)
}

func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSchedules(r.Context())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if list == nil {
		list = []domain.Schedule{}
	}
	writeControlJSON(w, http.StatusOK, list)
}

func (s *Server) handleUpsertSchedule(w http.ResponseWriter, r *http.Request) {
	var sched domain.Schedule
	if err := readJSONBody(w, r, &sched); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed schedule payload")
		return
	}
	if sched.Mode == "" {
		sched.Mode = domain.RunModeChore
	}
	if sched.CreatedAt.IsZero() {
		sched.CreatedAt = s.now()
	}
	if err := s.store.UpsertSchedule(r.Context(), sched); err != nil {
		writeBoundaryError(w, err)
		return
	}
	writeControlJSON(w, http.StatusCreated, sched)
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	schedID := r.PathValue("id")
	if err := s.store.DeleteSchedule(r.Context(), schedID); err != nil {
		writeBoundaryError(w, err)
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]string{"deleted": schedID})
}

func (s *Server) handleRunDueSchedules(w http.ResponseWriter, r *http.Request) {
	at := s.now()
	var req struct {
		At string `json:"at,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed schedule trigger body")
		return
	}
	if strings.TrimSpace(req.At) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.At))
		if err != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid RFC3339 timestamp")
			return
		}
		at = parsed.UTC()
	}
	runs, err := s.scheduler.Tick(r.Context(), at)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if runs == nil {
		runs = []domain.Run{}
	}
	writeControlJSON(w, http.StatusOK, runs)
}

func (s *Server) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	s.handleSignedWebhook(w, r, "github", "X-Hub-Signature-256", "X-GitHub-Delivery", s.cfg.GitHubWebhookSecret, true)
}

func (s *Server) handleGenericWebhook(w http.ResponseWriter, r *http.Request) {
	s.handleSignedWebhook(w, r, "generic", "X-OAP-Signature-256", "X-OAP-Delivery", s.cfg.GenericWebhookSecret, false)
}

func (s *Server) handleSignedWebhook(
	w http.ResponseWriter,
	r *http.Request,
	source string,
	sigHeaderName string,
	deliveryHeaderName string,
	secret string,
	isGitHub bool,
) {
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "webhook_denied", "cannot read webhook payload")
		return
	}
	if isGitHub {
		err = VerifyGitHubSignature([]byte(secret), r.Header.Get(sigHeaderName), rawBody)
	} else {
		err = VerifyGenericSignature([]byte(secret), r.Header.Get(sigHeaderName), rawBody)
	}
	if err != nil {
		writeControlError(w, http.StatusUnauthorized, "webhook_denied", "webhook signature rejected")
		return
	}
	if serr := s.backstop.Check(rawBody); serr != nil {
		writeControlError(w, http.StatusForbidden, "secret_detected", "webhook payload blocked by secret guard")
		return
	}

	deliveryID := strings.TrimSpace(r.Header.Get(deliveryHeaderName))
	if _, err := domain.NewTriggerID(deliveryID); err != nil {
		writeControlError(w, http.StatusBadRequest, "webhook_denied", "missing or invalid webhook delivery id")
		return
	}
	isNew, err := s.store.RecordDeliveryIfNew(r.Context(), source, deliveryID, s.now())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !isNew {
		writeControlError(w, http.StatusConflict, "webhook_denied", "duplicate webhook delivery rejected")
		return
	}

	var payload struct {
		Repo           string            `json:"repo"`
		Repos          []string          `json:"repos"`
		Harness        string            `json:"harness"`
		Command        []string          `json:"command"`
		Prompt         string            `json:"prompt"`
		RequiredLabels map[string]string `json:"required_labels"`
		Repository     struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(rawBody), &payload); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid webhook JSON payload")
		return
	}

	repos := payload.Repos
	if len(repos) == 0 {
		if target := strings.TrimSpace(payload.Repo); target != "" {
			repos = []string{target}
		} else if target := strings.TrimSpace(payload.Repository.FullName); target != "" {
			repos = []string{target}
		}
	}
	cmd := payload.Command
	if len(cmd) == 0 {
		cmd = []string{"true"}
	}
	_, runs, err := FanOutRepos(r.Context(), s.store, s.queue, s.backstop, FanOutRequest{
		Repos:          repos,
		Mode:           domain.RunModeChore,
		Harness:        payload.Harness,
		Command:        cmd,
		Prompt:         payload.Prompt,
		RequiredLabels: payload.RequiredLabels,
		TriggerSource:  "webhook-" + source,
		TriggerID:      deliveryID,
	}, s.now())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.tryDispatch()
	s.recordAudit(runs[0].ID, "webhook-"+source, "control.webhook.trigger", "allow", "enqueued")
	writeControlJSON(w, http.StatusAccepted, map[string]any{"delivery_id": deliveryID, "runs": runs})
}

func (s *Server) handleWorkerWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxWSDiffBytes + (1 << 20))

	connCtx, connCancel := context.WithCancel(s.baseCtx)
	defer connCancel()

	regRaw, err := readWSText(connCtx, conn)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "missing registration")
		return
	}
	if berr := s.backstop.Check(regRaw); berr != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "secret rejected")
		return
	}
	var regMsg WSMessage
	if err := json.Unmarshal(regRaw, &regMsg); err != nil || regMsg.Type != wsMsgWorkerRegister || regMsg.Worker == nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid worker registration")
		return
	}
	info := *regMsg.Worker
	if info.MaxConcurrent <= 0 {
		info.MaxConcurrent = 1
	}
	now := s.now()
	info.Status = "online"
	info.ActiveRuns = 0
	info.ConnectedAt = now
	info.LastHeartbeatAt = now
	if err := info.Validate(); err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid worker identity")
		return
	}

	wc := &workerConn{
		info:         info,
		conn:         conn,
		ctx:          connCtx,
		cancel:       connCancel,
		assignedRuns: make(map[string]bool),
	}

	s.mu.Lock()
	if prev, exists := s.workers[info.ID]; exists {
		prev.close(websocket.StatusNormalClosure, "worker reconnected")
		delete(s.workers, info.ID)
	}
	s.workers[info.ID] = wc
	s.mu.Unlock()

	defer func() {
		s.cleanupDisconnectedWorker(info.ID, wc)
	}()

	s.tryDispatch()

	for {
		raw, rerr := readWSText(connCtx, conn)
		if rerr != nil {
			return
		}
		if berr := s.backstop.Check(raw); berr != nil {
			continue
		}
		var msg WSMessage
		if uerr := json.Unmarshal(raw, &msg); uerr != nil {
			continue
		}
		s.handleWorkerMessage(connCtx, wc, msg)
	}
}

func (s *Server) handleWorkerMessage(ctx context.Context, wc *workerConn, msg WSMessage) {
	switch msg.Type {
	case wsMsgHeartbeat:
		if msg.Worker == nil {
			return
		}
		s.mu.Lock()
		wc.info.LastHeartbeatAt = s.now()
		if msg.Worker.Labels != nil {
			wc.info.Labels = maps.Clone(msg.Worker.Labels)
		}
		if msg.Worker.MaxConcurrent > 0 {
			wc.info.MaxConcurrent = msg.Worker.MaxConcurrent
		}
		s.mu.Unlock()
		s.tryDispatch()

	case wsMsgJobEvent:
		if msg.Event == nil {
			return
		}
		ev := *msg.Event
		s.steerMu.Lock()
		saved, err := s.appendSequentialEventLocked(ctx, ev)
		s.steerMu.Unlock()
		if err == nil {
			s.publishSSE(saved)
		}

	case wsMsgJobResult:
		if msg.Result == nil {
			return
		}
		res := *msg.Result
		s.mu.Lock()
		delete(wc.assignedRuns, res.RunID)
		wc.info.ActiveRuns = len(wc.assignedRuns)
		delete(s.runWorker, res.RunID)
		s.mu.Unlock()

		if len(res.DiffPatch) > 0 {
			_ = s.store.SaveDiff(ctx, res.RunID, res.DiffPatch)
		}
		run, found, gerr := s.store.GetRun(ctx, res.RunID)
		if gerr == nil && found && !run.Status.IsTerminal() {
			if res.Status.IsTerminal() && run.Status.CanTransitionTo(res.Status) {
				run.Status = res.Status
			} else {
				run.Status = domain.RunStatusFailed
			}
			run.ExitCode = res.ExitCode
			run.Summary = res.Summary
			run.WorkerID = wc.info.ID
			if res.FinishedAt.IsZero() {
				run.UpdatedAt = s.now()
			} else {
				run.UpdatedAt = res.FinishedAt.UTC()
			}
			_ = s.store.UpdateRun(ctx, run)
		}
		s.tryDispatch()
	}
}

func (s *Server) cleanupDisconnectedWorker(workerID string, wc *workerConn) {
	s.mu.Lock()
	if cur, ok := s.workers[workerID]; ok && cur == wc {
		delete(s.workers, workerID)
	}
	orphaned := make([]string, 0, len(wc.assignedRuns))
	for runID := range wc.assignedRuns {
		orphaned = append(orphaned, runID)
		delete(s.runWorker, runID)
	}
	s.mu.Unlock()

	for _, runID := range orphaned {
		run, found, err := s.store.GetRun(context.Background(), runID)
		if err == nil && found && !run.Status.IsTerminal() {
			run.Status = domain.RunStatusFailed
			run.Summary = "assigned worker disconnected"
			run.UpdatedAt = s.now()
			_ = s.store.UpdateRun(context.Background(), run)
		}
	}
}

func (s *Server) tryDispatch() {
	type dispatchAssignment struct {
		wc  *workerConn
		job QueuedJob
	}
	var assigned []dispatchAssignment

	s.mu.Lock()
	workerIDs := make([]string, 0, len(s.workers))
	for id := range s.workers {
		workerIDs = append(workerIDs, id)
	}
	sort.Strings(workerIDs)

	for _, id := range workerIDs {
		wc := s.workers[id]
		for wc.info.ActiveRuns < wc.info.MaxConcurrent {
			job, ok := s.queue.DequeueFor(wc.info)
			if !ok {
				break
			}
			wc.assignedRuns[job.RunID] = true
			wc.info.ActiveRuns = len(wc.assignedRuns)
			s.runWorker[job.RunID] = wc.info.ID
			assigned = append(assigned, dispatchAssignment{wc: wc, job: job})
		}
	}
	s.mu.Unlock()

	for _, a := range assigned {
		run, found, err := s.store.GetRun(s.baseCtx, a.job.RunID)
		if err == nil && found && run.Status == domain.RunStatusPending {
			run.Status = domain.RunStatusRunning
			run.WorkerID = a.wc.info.ID
			run.UpdatedAt = s.now()
			_ = s.store.UpdateRun(s.baseCtx, run)
		}
		if err := a.wc.send(a.wc.ctx, WSMessage{Type: wsMsgJobAssign, Job: &a.job}); err != nil {
			s.mu.Lock()
			delete(a.wc.assignedRuns, a.job.RunID)
			a.wc.info.ActiveRuns = len(a.wc.assignedRuns)
			delete(s.runWorker, a.job.RunID)
			s.mu.Unlock()
			_ = s.queue.Enqueue(a.job)
		}
	}
}

func (s *Server) appendSequentialEventLocked(ctx context.Context, ev domain.Event) (domain.Event, error) {
	maxSeq, ok := s.eventSeq[ev.RunID]
	if !ok {
		evs, err := s.store.ListEvents(ctx, ev.RunID, 0)
		if err != nil {
			return domain.Event{}, err
		}
		for _, existing := range evs {
			if existing.Seq > maxSeq {
				maxSeq = existing.Seq
			}
		}
	}
	ev.Seq = maxSeq + 1
	if strings.TrimSpace(ev.ID) == "" {
		id, err := randomHexID("ev-")
		if err != nil {
			return domain.Event{}, err
		}
		ev.ID = id
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = s.now()
	}
	if err := s.store.AppendEvent(ctx, ev); err != nil {
		return domain.Event{}, err
	}
	s.eventSeq[ev.RunID] = ev.Seq
	return ev, nil
}

func (s *Server) subscribeSSE(runID string) chan domain.Event {
	ch := make(chan domain.Event, 64)
	s.mu.Lock()
	if s.sseSubs[runID] == nil {
		s.sseSubs[runID] = make(map[chan domain.Event]struct{})
	}
	s.sseSubs[runID][ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

func (s *Server) unsubscribeSSE(runID string, ch chan domain.Event) {
	s.mu.Lock()
	if subs, ok := s.sseSubs[runID]; ok {
		delete(subs, ch)
		if len(subs) == 0 {
			delete(s.sseSubs, runID)
		}
	}
	s.mu.Unlock()
}

func (s *Server) publishSSE(ev domain.Event) {
	s.mu.Lock()
	subs := make([]chan domain.Event, 0, len(s.sseSubs[ev.RunID]))
	for ch := range s.sseSubs[ev.RunID] {
		subs = append(subs, ch)
	}
	s.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *Server) recordAudit(runID, actor, action, outcome, detail string) {
	if s.cfg.AuditLog == nil {
		return
	}
	_ = s.cfg.AuditLog.Append(domain.AuditEntry{
		Timestamp: s.now(),
		RunID:     runID,
		Actor:     actor,
		Action:    action,
		Outcome:   outcome,
		Detail:    detail,
	})
}

func readWSText(ctx context.Context, conn *websocket.Conn) ([]byte, error) {
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText {
		return nil, security.InvalidInputError("unexpected non-text websocket message")
	}
	return data, nil
}

func readJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return io.EOF
	}
	return json.Unmarshal(trimmed, dst)
}

func writeControlJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeControlError(w http.ResponseWriter, status int, code, msg string) {
	writeControlJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}

func writeBoundaryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, security.ErrUnauthorized):
		writeControlError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
	case errors.Is(err, security.ErrSecretDetected):
		writeControlError(w, http.StatusForbidden, "secret_detected", "request blocked by host secret guard")
	case errors.Is(err, security.ErrPathDenied):
		writeControlError(w, http.StatusForbidden, "path_denied", "path denied by policy")
	case errors.Is(err, security.ErrSpawnBlocked):
		writeControlError(w, http.StatusForbidden, "spawn_blocked", "spawn denied by policy")
	case errors.Is(err, security.ErrMCPDenied):
		writeControlError(w, http.StatusForbidden, "mcp_denied", "mcp access denied by host policy")
	case errors.Is(err, security.ErrWebhookDenied):
		writeControlError(w, http.StatusUnauthorized, "webhook_denied", "webhook verification failed")
	case errors.Is(err, security.ErrGateBlocked):
		writeControlError(w, http.StatusTooManyRequests, "gate_blocked", "gate blocked by pacing policy")
	default:
		writeControlError(w, http.StatusBadRequest, "invalid_input", "request rejected")
	}
}
