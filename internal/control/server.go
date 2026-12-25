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
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
	"github.com/mattpjohnston/open-agent-platform/internal/ui"
)

const (
	maxControlBodyBytes         = 1 << 20
	webhookMaxClockSkew         = 5 * time.Minute
	cancelAckWaitTimeout        = 5 * time.Second
	defaultWorkerHeartbeatGrace = 35 * time.Second
	defaultWorkerLeaseGrace     = 2 * time.Minute
	maxInFlightSteersPerRun     = 8
)

type workerAuthContextKey struct{}
type apiPrincipalContextKey struct{}

const (
	oapFlowCookieName    = "oap_oidc_flow"
	oapReturnCookieName  = "oap_oidc_return"
	oapSessionCookieName = "oap_session"
	oapCSRFHeaderName    = "X-OAP-CSRF"
	maxViewerAnchorSeq   = 1_000_000_000
)

// TokenVerifier validates an inbound operator bearer JWT and returns the authenticated principal.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, rawToken string) (domain.Principal, error)
}

// BrowserAuthenticator manages OIDC Authorization Code + PKCE browser logins and HttpOnly sessions.
type BrowserAuthenticator interface {
	StartLogin(ctx context.Context) (authURL, flowCookie string, err error)
	CompleteLogin(ctx context.Context, code, state, flowCookie string) (principal domain.Principal, sessionCookie, csrfToken string, err error)
	AuthenticateSession(sessionCookie string) (principal domain.Principal, csrfToken string, ok bool)
	AuthenticateSessionForLogout(sessionCookie string) (principal domain.Principal, csrfToken string, ok bool)
	RevokeSession(sessionCookie string) error
	SecureCookies() bool
	RedirectOrigin() string
	SessionMaxAgeSeconds() int
}

func withAPIPrincipal(ctx context.Context, p domain.Principal) context.Context {
	return context.WithValue(ctx, apiPrincipalContextKey{}, p)
}

func apiPrincipalFromContext(ctx context.Context) (domain.Principal, bool) {
	v, ok := ctx.Value(apiPrincipalContextKey{}).(domain.Principal)
	return v, ok
}

func withBoundWorkerID(ctx context.Context, workerID string) context.Context {
	return context.WithValue(ctx, workerAuthContextKey{}, workerID)
}

func boundWorkerIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(workerAuthContextKey{}).(string)
	return v
}

// ServerConfig configures the self-hosted oap control-plane server.
type ServerConfig struct {
	Store                  store.Store
	AuthToken              string
	MetricsAuthToken       string
	OIDCVerifier           TokenVerifier
	BrowserAuth            BrowserAuthenticator
	WorkerAuthToken        string
	WorkerTokens           map[string]string
	WorkerLabels           map[string]map[string]string
	GitHubWebhookSecret    string
	GitHubWebhookPolicy    *domain.WebhookRoutingPolicy
	GenericWebhookSecret   string
	SpawnPolicy            *domain.SpawnPolicy
	RoutingPolicy          *domain.RoleRoutingPolicy
	PaceReader             *routing.PaceReader
	CompanionInspector     *routing.CompanionInspector
	RoutingAvailability    routing.AvailabilityChecker
	PaceCacheTTL           time.Duration
	GateQueue              *gate.Queue
	UIHandler              http.Handler
	Backstop               *security.SecretBackstop
	Canary                 *security.Canary
	AuditLog               *security.AuditLog
	Telemetry              *telemetry.OTLPExporter
	SecretConsumer         func(sessionID, secretID, keyName string, value []byte)
	UserSkillsDir          string
	AllowedMCPServers      []string
	HandoffSynthesizer     HandoffDraftSynthesizer
	WorkerHeartbeatTimeout time.Duration
	WorkerLeaseGrace       time.Duration
	AllowLocalShutdown     bool
	Now                    func() time.Time
}

type workerSteerWindow struct {
	sentSeq  int64
	inFlight map[int64]struct{}
}

func newWorkerSteerWindow(startSeq int64) *workerSteerWindow {
	return &workerSteerWindow{
		sentSeq:  startSeq,
		inFlight: make(map[int64]struct{}),
	}
}

type workerConn struct {
	info            domain.WorkerInfo
	conn            *websocket.Conn
	ctx             context.Context
	cancel          context.CancelFunc
	writeMu         sync.Mutex
	assignedRuns    map[string]string             // runID -> leaseID
	failedEventRuns map[string]bool               // guarded by Server.steerMu
	steerWindow     map[string]*workerSteerWindow // guarded by Server.steerMu
	ready           bool
	closing         bool
	serverDraining  bool
	workerDraining  bool
	drainRev        int64
}

func (wc *workerConn) syncDrainingInfo() {
	draining := wc.serverDraining || wc.workerDraining
	wc.info.Draining = draining
	if draining {
		wc.info.Status = "draining"
	} else {
		wc.info.Status = "online"
	}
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

type workerTimerHandle struct {
	cancel context.CancelFunc
}

// Server provides the control-plane REST/SSE API, embedded session UI, priority queue,
// outbound worker WebSocket hub, signed webhook receivers, and cron scheduler.
type Server struct {
	cfg                 ServerConfig
	store               store.Store
	queue               *PriorityQueue
	gates               *gate.Queue
	scheduler           *CronScheduler
	router              *routing.Router
	companions          *routing.CompanionInspector
	spawnPolicy         domain.SpawnPolicy
	githubWebhookPolicy *domain.WebhookRoutingPolicy
	backstop            *security.SecretBackstop
	now                 func() time.Time
	startedAt           time.Time
	uiHandler           http.Handler
	handler             http.Handler
	telemetry           *telemetry.OTLPExporter

	paceCacheMu    sync.Mutex
	paceCacheSnap  domain.PaceAllowanceSnapshot
	paceCacheAt    time.Time
	paceCacheValid bool
	paceCacheTTL   time.Duration
	paceInFlight   *paceFlight
	sysStatusCache companionStatusCache

	baseCtx      context.Context
	baseCancel   context.CancelFunc
	stopOnce     sync.Once
	shutdownDone chan struct{}
	shutdownMu   sync.Mutex
	shutdownErr  error
	wg           sync.WaitGroup
	wsWG         sync.WaitGroup

	mu                      sync.Mutex
	wsShuttingDown          bool
	workers                 map[string]*workerConn
	runWorker               map[string]string
	finalizingRuns          map[string]int
	eventWriters            map[string]int
	leaseTimerCancel        map[string]*workerTimerHandle
	expiryCancel            map[string]*workerTimerHandle
	sseWake                 map[string]map[chan struct{}]struct{}
	sseHub                  *sseHub
	sseCoalescer            *ssePublishCoalescer
	dataVersionPollInterval time.Duration
	cancelWaiters           map[string]map[chan struct{}]struct{}
	eventSeq                map[string]int64
	ephemeralSecrets        *ephemeralSecretSink
	portalAuth              *scopedIframeAuthStore
	portalTransport         *http.Transport
	ownedPorts              map[string]struct{}
	steerMu                 sync.Mutex
	leaseStoreMu            sync.Mutex
	workerDrainMu           sync.Mutex
	httpServer              *http.Server
}

func hasDistinctWorkerCreds(cfg ServerConfig) (bool, error) {
	opTok := strings.TrimSpace(cfg.AuthToken)
	metricsTok := strings.TrimSpace(cfg.MetricsAuthToken)
	workerTok := strings.TrimSpace(cfg.WorkerAuthToken)
	ghWebhookSecret := strings.TrimSpace(cfg.GitHubWebhookSecret)
	genWebhookSecret := strings.TrimSpace(cfg.GenericWebhookSecret)
	if opTok != "" && workerTok != "" && opTok == workerTok {
		return false, security.InvalidInputError("worker credentials must differ from operator token")
	}
	if opTok != "" && metricsTok != "" && opTok == metricsTok {
		return false, security.InvalidInputError("metrics token must differ from operator token")
	}
	if metricsTok != "" && workerTok != "" && metricsTok == workerTok {
		return false, security.InvalidInputError("metrics token must differ from worker credentials")
	}
	if (metricsTok != "" && ghWebhookSecret != "" && metricsTok == ghWebhookSecret) ||
		(metricsTok != "" && genWebhookSecret != "" && metricsTok == genWebhookSecret) {
		return false, security.InvalidInputError("metrics token must differ from webhook secrets")
	}
	hasWorker := workerTok != ""
	seenTokens := make(map[string]struct{}, len(cfg.WorkerTokens))
	for workerID, tok := range cfg.WorkerTokens {
		if _, err := domain.NewWorkerID(workerID); err != nil {
			return false, security.InvalidInputError("invalid worker id in worker token configuration")
		}
		t := strings.TrimSpace(tok)
		if t == "" {
			return false, security.InvalidInputError("worker token must not be empty")
		}
		if opTok != "" && t == opTok {
			return false, security.InvalidInputError("worker credentials must differ from operator token")
		}
		if metricsTok != "" && t == metricsTok {
			return false, security.InvalidInputError("metrics token must differ from worker credentials")
		}
		if _, dup := seenTokens[t]; dup {
			return false, security.InvalidInputError("worker tokens must be distinct per worker id")
		}
		seenTokens[t] = struct{}{}
		hasWorker = true
	}
	return hasWorker, nil
}

// NewServer validates cfg and constructs a Server ready to serve HTTP, SSE, and WebSockets.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Store == nil {
		return nil, security.InvalidInputError("control server requires non-nil store")
	}
	if cfg.WorkerHeartbeatTimeout < 0 {
		return nil, security.InvalidInputError("worker heartbeat timeout must be non-negative")
	}
	if cfg.WorkerLeaseGrace < 0 {
		return nil, security.InvalidInputError("worker lease grace must be non-negative")
	}
	if _, err := hasDistinctWorkerCreds(cfg); err != nil {
		return nil, err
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
	var ghWebhookPol *domain.WebhookRoutingPolicy
	if cfg.GitHubWebhookPolicy != nil {
		if strings.TrimSpace(cfg.GitHubWebhookSecret) == "" {
			return nil, security.InvalidInputError("github webhook routing policy requires github webhook secret")
		}
		if err := validateWebhookPolicySecrets(cfg.GitHubWebhookPolicy, backstop); err != nil {
			return nil, err
		}
		if err := cfg.GitHubWebhookPolicy.Validate(); err != nil {
			return nil, security.InvalidInputError("invalid github webhook routing policy")
		}
		ghWebhookPol = cloneWebhookPolicy(cfg.GitHubWebhookPolicy)
	}
	routingPol := domain.DefaultRoleRoutingPolicy()
	if cfg.RoutingPolicy != nil && !cfg.RoutingPolicy.IsEmpty() {
		if err := cfg.RoutingPolicy.Validate(); err != nil {
			return nil, security.InvalidInputError("invalid routing policy")
		}
		routingPol = cfg.RoutingPolicy.Clone()
	}
	paceReader := cfg.PaceReader
	if paceReader == nil {
		paceReader = routing.NewPaceReader(routingPol.EffectivePaceMaxAge(), backstop)
	}
	availChecker := cfg.RoutingAvailability
	if availChecker == nil {
		availChecker = defaultControlAvailability
	}
	roleRouter, err := routing.NewRouter(routingPol, cfg.Store, paceReader, availChecker)
	if err != nil {
		return nil, err
	}
	roleRouter.Now = nowFn
	companions := cfg.CompanionInspector
	if companions == nil {
		companions = routing.NewCompanionInspector(paceReader, backstop)
		companions.Now = nowFn
	}
	paceCacheTTL := cfg.PaceCacheTTL
	if paceCacheTTL == 0 {
		paceCacheTTL = defaultControlPaceCacheTTL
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
	bootGrace := cfg.WorkerLeaseGrace
	if bootGrace <= 0 {
		bootGrace = defaultWorkerLeaseGrace
	}
	if err := cfg.Store.ArmUnboundedLeases(baseCtx, nowFn().Add(bootGrace)); err != nil {
		baseCancel()
		return nil, err
	}
	_, _, _ = cfg.Store.ExpireStaleLeases(baseCtx, nowFn())
	q := NewPriorityQueue()
	recoverable, err := cfg.Store.ListRecoverableJobs(baseCtx)
	if err != nil {
		baseCancel()
		return nil, err
	}
	for _, rec := range recoverable {
		_ = q.Enqueue(recordToQueuedJob(rec))
	}

	srv := &Server{
		cfg:                     cfg,
		store:                   cfg.Store,
		queue:                   q,
		gates:                   gateQueue,
		router:                  roleRouter,
		companions:              companions,
		paceCacheTTL:            paceCacheTTL,
		spawnPolicy:             spawnPol,
		githubWebhookPolicy:     ghWebhookPol,
		backstop:                backstop,
		telemetry:               cfg.Telemetry,
		now:                     nowFn,
		startedAt:               nowFn(),
		uiHandler:               uiHandler,
		baseCtx:                 baseCtx,
		baseCancel:              baseCancel,
		shutdownDone:            make(chan struct{}),
		workers:                 make(map[string]*workerConn),
		runWorker:               make(map[string]string),
		finalizingRuns:          make(map[string]int),
		eventWriters:            make(map[string]int),
		leaseTimerCancel:        make(map[string]*workerTimerHandle),
		expiryCancel:            make(map[string]*workerTimerHandle),
		sseWake:                 make(map[string]map[chan struct{}]struct{}),
		sseHub:                  newSSEHub(defaultSSEKeepaliveInterval, defaultSSEClientQueueCap),
		sseCoalescer:            newSSEPublishCoalescer(defaultSSEPublishCoalesceWindow),
		dataVersionPollInterval: defaultDataVersionPollInterval,
		cancelWaiters:           make(map[string]map[chan struct{}]struct{}),
		eventSeq:                make(map[string]int64),
		ephemeralSecrets:        newEphemeralSecretSink(defaultEphemeralSecretTTL, maxEphemeralSecrets),
		portalAuth:              newScopedIframeAuthStore(),
		portalTransport:         NewLoopbackPortalTransport(),
		ownedPorts:              make(map[string]struct{}),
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
	srv.startDataVersionWatcher()
	return srv, nil
}

func (s *Server) registerOwnedPort(addr net.Addr) {
	if s == nil || addr == nil {
		return
	}
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil || strings.TrimSpace(port) == "" {
		return
	}
	s.mu.Lock()
	if s.ownedPorts == nil {
		s.ownedPorts = make(map[string]struct{})
	}
	s.ownedPorts[strings.TrimSpace(port)] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) isOwnedPort(port string) bool {
	p := strings.TrimSpace(port)
	if s == nil || p == "" {
		return false
	}
	s.mu.Lock()
	_, ok := s.ownedPorts[p]
	s.mu.Unlock()
	return ok
}

// ServeHTTP dispatches HTTP, SSE, WebSocket, and embedded UI traffic cleanly.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get(portalLoopHeaderName)) != "" {
		writeControlError(w, http.StatusLoopDetected, "path_denied", "portal proxy loop detected")
		return
	}
	s.handler.ServeHTTP(w, r)
}

func isLoopbackNetAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP != nil && tcp.IP.IsLoopback()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Start binds ln, starts periodic cron ticks until ctx cancels, and drains connections cleanly.
func (s *Server) Start(ctx context.Context, ln net.Listener, tickInterval time.Duration) error {
	if ln == nil {
		return security.InvalidInputError("server listener must not be nil")
	}
	if !isLoopbackNetAddr(ln.Addr()) {
		if s.cfg.AllowLocalShutdown {
			_ = ln.Close()
			return security.AuthDeniedError("local shutdown endpoint is only permitted on loopback listeners")
		}
		hasWorker, _ := hasDistinctWorkerCreds(s.cfg)
		hasOperatorAuth := strings.TrimSpace(s.cfg.AuthToken) != "" || s.cfg.OIDCVerifier != nil || s.cfg.BrowserAuth != nil
		if !hasOperatorAuth || !hasWorker {
			_ = ln.Close()
			return security.AuthDeniedError("non-loopback control server requires operator and worker authentication tokens")
		}
		if s.cfg.BrowserAuth != nil && !s.cfg.BrowserAuth.SecureCookies() {
			_ = ln.Close()
			return security.AuthDeniedError("non-loopback control server browser oidc login requires https --oidc-redirect-url")
		}
	}
	s.registerOwnedPort(ln.Addr())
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
					if triggered, terr := s.scheduler.Tick(s.baseCtx, now); terr == nil && len(triggered) > 0 {
						s.publishSessionUpdated(triggered[0].ID, "schedule.triggered")
					}
				}
			}
		}()
	}

	reapInterval := s.workerLeaseGrace() / 2
	if reapInterval < 50*time.Millisecond {
		reapInterval = 50 * time.Millisecond
	}
	if reapInterval > 5*time.Second {
		reapInterval = 5 * time.Second
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(reapInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.baseCtx.Done():
				return
			case <-ticker.C:
				s.reapExpiredLeases()
			}
		}
	}()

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
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.Shutdown(shutCtx)
			return nil
		}
		return err
	}
}

// Shutdown closes active worker WebSockets and the HTTP listener cleanly.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopOnce.Do(func() {
		defer close(s.shutdownDone)
		s.baseCancel()
		if s.sseCoalescer != nil {
			s.sseCoalescer.stop()
		}
		if s.sseHub != nil {
			s.sseHub.close()
		}
		s.mu.Lock()
		s.wsShuttingDown = true
		for wid, h := range s.leaseTimerCancel {
			h.cancel()
			delete(s.leaseTimerCancel, wid)
		}
		for wid, h := range s.expiryCancel {
			h.cancel()
			delete(s.expiryCancel, wid)
		}
		workers := make([]*workerConn, 0, len(s.workers))
		for _, wc := range s.workers {
			workers = append(workers, wc)
		}
		s.mu.Unlock()
		if len(workers) > 0 {
			var closeWG sync.WaitGroup
			for _, wc := range workers {
				closeWG.Add(1)
				go func(c *workerConn) {
					defer closeWG.Done()
					c.close(websocket.StatusGoingAway, "server shutting down")
				}(wc)
			}
			closed := make(chan struct{})
			go func() {
				closeWG.Wait()
				close(closed)
			}()
			select {
			case <-closed:
			case <-ctx.Done():
			}
		}
		var err error
		if s.httpServer != nil {
			if serr := s.httpServer.Shutdown(ctx); serr != nil {
				err = errors.Join(err, serr, s.httpServer.Close())
			}
		}
		s.wsWG.Wait()
		s.wg.Wait()
		if s.ephemeralSecrets != nil {
			s.ephemeralSecrets.close()
		}
		if s.telemetry != nil {
			_ = s.telemetry.Flush(ctx)
		}
		s.shutdownMu.Lock()
		s.shutdownErr = err
		s.shutdownMu.Unlock()
	})
	<-s.shutdownDone
	s.shutdownMu.Lock()
	err := s.shutdownErr
	s.shutdownMu.Unlock()
	return err
}

func (s *Server) workerHeartbeatTimeout() time.Duration {
	if s != nil && s.cfg.WorkerHeartbeatTimeout > 0 {
		return s.cfg.WorkerHeartbeatTimeout
	}
	return defaultWorkerHeartbeatGrace
}

func (s *Server) workerLeaseGrace() time.Duration {
	if s != nil && s.cfg.WorkerLeaseGrace > 0 {
		return s.cfg.WorkerLeaseGrace
	}
	return defaultWorkerLeaseGrace
}

func (s *Server) pruneEventSeq(runID string) {
	if runID == "" {
		return
	}
	s.steerMu.Lock()
	delete(s.eventSeq, runID)
	s.steerMu.Unlock()
}

func (s *Server) buildMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", s.withMetricsAuth(s.handleMetrics))
	mux.HandleFunc("GET /api/v1/health", s.withAPIAuth(s.handleHealth))
	mux.HandleFunc("GET /api/v1/routing/status", s.withAPIAuth(s.handleRoutingStatus))
	mux.HandleFunc("GET /api/v1/routing/options", s.withAPIAuth(s.handleRoutingOptions))
	mux.HandleFunc("GET /api/v1/events/stream", s.withAPIAuth(s.handleGlobalEventsStream))
	mux.HandleFunc("GET /api/v1/system/status", s.withAPIAuth(s.handleSystemStatus))
	mux.HandleFunc("POST /api/v1/system/shutdown", s.withOperatorAPIAuth(s.handleSystemShutdown))
	mux.HandleFunc("GET /api/v1/sessions", s.withAPIAuth(s.handleListSessions))
	mux.HandleFunc("POST /api/v1/sessions", s.withOperatorAPIAuth(s.handleCreateSession))
	mux.HandleFunc("POST /api/v1/sessions/fanout", s.withOperatorAPIAuth(s.handleSessionFanOut))
	mux.HandleFunc("GET /api/v1/sessions/{id}", s.withAPIAuth(s.handleGetSession))
	mux.HandleFunc("GET /api/v1/sessions/{id}/events", s.withAPIAuth(s.handleSessionEvents))
	mux.HandleFunc("GET /api/v1/sessions/{id}/diff", s.withAPIAuth(s.handleSessionDiff))
	mux.HandleFunc("POST /api/v1/sessions/{id}/turns", s.withOperatorAPIAuth(s.handleSessionTurn))
	mux.HandleFunc("POST /api/v1/sessions/{id}/config", s.withOperatorAPIAuth(s.handleSessionConfig))
	mux.HandleFunc("POST /api/v1/sessions/{id}/interrupt", s.withOperatorAPIAuth(s.handleSessionInterrupt))
	mux.HandleFunc("POST /api/v1/sessions/{id}/queue/{qid}", s.withOperatorAPIAuth(s.handleSessionQueueAction))
	mux.HandleFunc("POST /api/v1/sessions/{id}/restack", s.withOperatorAPIAuth(s.handleSessionRestack))
	mux.HandleFunc("POST /api/v1/sessions/{id}/triage", s.withOperatorAPIAuth(s.handleSessionTriage))
	mux.HandleFunc("POST /api/v1/sessions/{id}/comments", s.withOperatorAPIAuth(s.handleCreateSessionComment))
	mux.HandleFunc("DELETE /api/v1/sessions/{id}/comments/{cid}", s.withOperatorAPIAuth(s.handleDeleteSessionComment))
	mux.HandleFunc("POST /api/v1/sessions/{id}/permissions", s.withOperatorAPIAuth(s.handleCreateSessionPermission))
	mux.HandleFunc("POST /api/v1/sessions/{id}/permissions/{pid}/approve", s.withOperatorAPIAuth(s.handleApproveSessionPermission))
	mux.HandleFunc("POST /api/v1/sessions/{id}/permissions/{pid}/reject", s.withOperatorAPIAuth(s.handleRejectSessionPermission))
	mux.HandleFunc("POST /api/v1/sessions/{id}/secrets", s.withOperatorAPIAuth(s.handleCreateSessionSecretPrompt))
	mux.HandleFunc("POST /api/v1/sessions/{id}/secrets/{sid}", s.withOperatorAPIAuth(s.handleResolveSessionSecret))
	mux.HandleFunc("GET /api/v1/sessions/{id}/prompts", s.withAPIAuth(s.handleListSessionPrompts))
	mux.HandleFunc("POST /api/v1/sessions/{id}/prompts", s.withOperatorAPIAuth(s.handleCreateSessionPrompt))
	mux.HandleFunc("POST /api/v1/sessions/{id}/prompts/{pid}/respond", s.withOperatorAPIAuth(s.handleRespondSessionPrompt))
	mux.HandleFunc("GET /api/v1/sessions/{id}/artifacts", s.withAPIAuth(s.handleListSessionArtifacts))
	mux.HandleFunc("POST /api/v1/sessions/{id}/artifacts", s.withOperatorAPIAuth(s.handleCreateSessionArtifact))
	mux.HandleFunc("GET /api/v1/sessions/{id}/artifacts/{aid}", s.withAPIAuth(s.handleGetSessionArtifact))
	mux.HandleFunc("PUT /api/v1/sessions/{id}/artifacts/{aid}", s.withOperatorAPIAuth(s.handleUpdateSessionArtifact))
	mux.HandleFunc("GET /api/v1/sessions/{id}/artifacts/{aid}/comments", s.withAPIAuth(s.handleListArtifactComments))
	mux.HandleFunc("POST /api/v1/sessions/{id}/artifacts/{aid}/comments", s.withOperatorAPIAuth(s.handleCreateArtifactComment))
	mux.HandleFunc("GET /api/v1/sessions/{id}/artifacts/{aid}/preview-session", s.withAPIAuth(s.handleArtifactPreviewSession))
	mux.HandleFunc("GET /api/v1/sessions/{id}/artifacts/{aid}/preview", s.handleArtifactPreview)
	mux.HandleFunc("GET /api/v1/sessions/{id}/portals", s.withAPIAuth(s.handleListSessionPortals))
	mux.HandleFunc("GET /api/v1/sessions/{id}/portals/{service}/session", s.withAPIAuth(s.handlePortalSessionCookie))
	mux.HandleFunc("/api/v1/sessions/{id}/portals/{service}", s.handlePortalProxy)
	mux.HandleFunc("/api/v1/sessions/{id}/portals/{service}/{rest...}", s.handlePortalProxy)
	mux.HandleFunc("POST /api/v1/sessions/{id}/handoff", s.withOperatorAPIAuth(s.handleSessionHandoff))
	mux.HandleFunc("POST /api/v1/sessions/{id}/handoff/draft", s.withOperatorAPIAuth(s.handleSessionHandoffDraft))
	mux.HandleFunc("POST /api/v1/sessions/{id}/handoff/launch", s.withOperatorAPIAuth(s.handleSessionHandoffLaunch))
	mux.HandleFunc("GET /api/v1/sessions/{id}/guidance", s.withAPIAuth(s.handleSessionGuidance))
	mux.HandleFunc("POST /api/v1/sessions/{id}/publish", s.withOperatorAPIAuth(s.handleSessionPublish))
	mux.HandleFunc("POST /api/v1/sessions/{id}/attachments/baro", s.withOperatorAPIAuth(s.handleAttachSessionBaro))
	mux.HandleFunc("GET /api/v1/push/subscriptions", s.withAPIAuth(s.handleListPushSubscriptions))
	mux.HandleFunc("POST /api/v1/push/subscribe", s.withOperatorAPIAuth(s.handleSubscribePush))
	mux.HandleFunc("DELETE /api/v1/push/subscribe", s.withOperatorAPIAuth(s.handleUnsubscribePush))
	mux.HandleFunc("GET /api/v1/auth/me", s.handleAuthMe)
	mux.HandleFunc("GET /auth/login", s.handleAuthLogin)
	mux.HandleFunc("GET /auth/callback", s.handleAuthCallback)
	mux.HandleFunc("POST /auth/logout", s.withLogoutAuth(s.handleAuthLogout))
	mux.HandleFunc("POST /api/v1/runs", s.withOperatorAPIAuth(s.handleCreateRuns))
	mux.HandleFunc("GET /api/v1/runs", s.withAPIAuth(s.handleListRuns))
	mux.HandleFunc("GET /api/v1/runs/{id}", s.withAPIAuth(s.handleGetRun))
	mux.HandleFunc("GET /api/v1/runs/{id}/events", s.withAPIAuth(s.handleRunEvents))
	mux.HandleFunc("GET /api/v1/runs/{id}/diff", s.withAPIAuth(s.handleGetDiff))
	mux.HandleFunc("GET /api/v1/runs/{id}/snapshot", s.withAPIAuth(s.handleGetRunSnapshot))
	mux.HandleFunc("GET /api/v1/runs/{id}/publications", s.withAPIAuth(s.handleListRunPublications))
	mux.HandleFunc("POST /api/v1/runs/{id}/steer", s.withOperatorAPIAuth(s.handleSteerRun))
	mux.HandleFunc("POST /api/v1/runs/{id}/spawn", s.withOperatorAPIAuth(s.handleSpawnRun))
	mux.HandleFunc("POST /api/v1/runs/{id}/cancel", s.withOperatorAPIAuth(s.handleCancelRun))
	mux.HandleFunc("GET /api/v1/publications", s.withAPIAuth(s.handleListPublications))
	mux.HandleFunc("POST /api/v1/publications", s.withOperatorAPIAuth(s.handleRecordPublication))
	mux.HandleFunc("GET /api/v1/gates", s.withAPIAuth(s.handleListGates))
	mux.HandleFunc("GET /api/v1/gates/stats", s.withAPIAuth(s.handleGateStats))
	mux.HandleFunc("POST /api/v1/gates/{id}/approve", s.withOperatorAPIAuth(s.handleGateApprove))
	mux.HandleFunc("POST /api/v1/gates/{id}/reject", s.withOperatorAPIAuth(s.handleGateReject))
	mux.HandleFunc("GET /api/v1/benchmarks", s.withAPIAuth(s.handleListBenchmarks))
	mux.HandleFunc("POST /api/v1/benchmarks", s.withOperatorAPIAuth(s.handleUploadBenchmark))
	mux.HandleFunc("GET /api/v1/benchmarks/{id}", s.withAPIAuth(s.handleGetBenchmark))
	mux.HandleFunc("GET /api/v1/benchmarks/{id}/variants/{variant}/diff", s.withAPIAuth(s.handleGetBenchVariantDiff))
	mux.HandleFunc("GET /api/v1/workers", s.withAPIAuth(s.handleListWorkers))
	mux.HandleFunc("POST /api/v1/workers/{id}/drain", s.withOperatorAPIAuth(s.handleDrainWorker))
	mux.HandleFunc("POST /api/v1/workers/{id}/undrain", s.withOperatorAPIAuth(s.handleUndrainWorker))
	mux.HandleFunc("GET /api/v1/schedules", s.withAPIAuth(s.handleListSchedules))
	mux.HandleFunc("POST /api/v1/schedules", s.withOperatorAPIAuth(s.handleUpsertSchedule))
	mux.HandleFunc("POST /api/v1/schedules/run-due", s.withOperatorAPIAuth(s.handleRunDueSchedules))
	mux.HandleFunc("DELETE /api/v1/schedules/{id}", s.withOperatorAPIAuth(s.handleDeleteSchedule))
	mux.HandleFunc("POST /api/v1/schedules/{id}/enabled", s.withOperatorAPIAuth(s.handleSetScheduleEnabled))
	mux.HandleFunc("POST /api/v1/webhooks/github", s.handleGitHubWebhook)
	mux.HandleFunc("POST /api/v1/webhooks/generic", s.handleGenericWebhook)
	mux.HandleFunc("/api/v1/pairing", s.handleRemotePairingForbidden)
	mux.HandleFunc("/api/v1/pairing/", s.handleRemotePairingForbidden)
	mux.HandleFunc("GET /ws/worker", s.withWorkerAuth(s.handleWorkerWS))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			writeControlError(w, http.StatusNotFound, "not_found", "unknown control endpoint")
			return
		}
		s.uiHandler.ServeHTTP(w, r)
	}))
	return mux
}

func (s *Server) authenticateAPIRequest(r *http.Request) (principal domain.Principal, authMethod, csrfToken string, ok bool) {
	return s.authenticateRequest(r, false)
}

func (s *Server) authenticateRequest(r *http.Request, allowRevokedLogout bool) (principal domain.Principal, authMethod, csrfToken string, ok bool) {
	if scope, hasPairScope := pairScopeFromContext(r.Context()); hasPairScope {
		switch scope {
		case PairScopeViewer:
			return domain.Principal{Subject: "pair:viewer", Role: domain.PrincipalRoleViewer}, "pair", "", true
		case PairScopeOperator:
			return domain.Principal{Subject: "pair:operator", Role: domain.PrincipalRoleOperator}, "pair", "", true
		case PairScopeWorker:
			return domain.Principal{}, "", "", false
		default:
			return domain.Principal{}, "", "", false
		}
	}
	hdr := r.Header.Get("Authorization")
	if strings.TrimSpace(hdr) != "" {
		if metricsTok := strings.TrimSpace(s.cfg.MetricsAuthToken); metricsTok != "" && validBearerToken(hdr, metricsTok) {
			return domain.Principal{}, "", "", false
		}
		expected := strings.TrimSpace(s.cfg.AuthToken)
		if expected != "" && validBearerToken(hdr, expected) {
			return domain.Principal{}, "bearer", "", true
		}
		if s.cfg.OIDCVerifier != nil {
			if rawTok, hasTok := extractBearerToken(hdr); hasTok {
				if p, err := s.cfg.OIDCVerifier.VerifyToken(r.Context(), rawTok); err == nil {
					return p, "bearer", "", true
				}
			}
		}
		return domain.Principal{}, "", "", false
	}
	if s.cfg.BrowserAuth != nil {
		if c, err := r.Cookie(oapSessionCookieName); err == nil && c.Value != "" {
			if allowRevokedLogout {
				if p, csrf, valid := s.cfg.BrowserAuth.AuthenticateSessionForLogout(c.Value); valid {
					return p, "session", csrf, true
				}
			} else if p, csrf, valid := s.cfg.BrowserAuth.AuthenticateSession(c.Value); valid {
				return p, "session", csrf, true
			}
		}
	}
	return domain.Principal{}, "", "", false
}

func isMutatingHTTPMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func effectivePrincipalRole(principal domain.Principal, authMethod string) domain.PrincipalRole {
	if authMethod == "bearer" && principal.Subject == "" {
		return domain.PrincipalRoleOperator
	}
	switch principal.Role {
	case domain.PrincipalRoleOperator:
		return domain.PrincipalRoleOperator
	case domain.PrincipalRoleViewer:
		return domain.PrincipalRoleViewer
	case "":
		return domain.PrincipalRoleOperator
	default:
		return domain.PrincipalRoleViewer
	}
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.withAuthMiddleware(next, false, false)
}

func (s *Server) withOperatorAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.withAuthMiddleware(next, false, true)
}

func (s *Server) withLogoutAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.withAuthMiddleware(next, true, false)
}

func (s *Server) withAuthMiddleware(next http.HandlerFunc, allowRevokedLogout, requireOperator bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, authMethod, csrfToken, ok := s.authenticateRequest(r, allowRevokedLogout)
		if !ok {
			if isMutatingHTTPMethod(r.Method) {
				s.recordAudit("", "anonymous", "control.auth.deny", "deny", "unauthorized")
			}
			writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing control token")
			return
		}
		if authMethod == "session" && isMutatingHTTPMethod(r.Method) {
			if secSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); secSite != "" {
				if !strings.EqualFold(secSite, "same-origin") && !strings.EqualFold(secSite, "none") {
					s.recordAudit("", principal.Subject, "control.auth.deny", "deny", "cross_site_rejected")
					writeControlError(w, http.StatusForbidden, "csrf_denied", "cross-site mutation request rejected")
					return
				}
			}
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !s.isTrustedMutationOrigin(r, origin) {
					s.recordAudit("", principal.Subject, "control.auth.deny", "deny", "untrusted_origin")
					writeControlError(w, http.StatusForbidden, "csrf_denied", "untrusted origin on session mutation request")
					return
				}
			}
			gotCSRF := r.Header.Get(oapCSRFHeaderName)
			if len(gotCSRF) != len(csrfToken) || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(csrfToken)) != 1 {
				s.recordAudit("", principal.Subject, "control.auth.deny", "deny", "csrf_mismatch")
				writeControlError(w, http.StatusForbidden, "csrf_denied", "missing or invalid csrf token")
				return
			}
		}
		if !allowRevokedLogout && (requireOperator || isMutatingHTTPMethod(r.Method)) && !effectivePrincipalRole(principal, authMethod).CanMutate() {
			actor := strings.TrimSpace(principal.Subject)
			if actor == "" {
				actor = "control"
			}
			s.recordAudit("", actor, "control.auth.rbac_deny", "deny", "viewer_mutation_denied")
			writeControlError(w, http.StatusForbidden, "forbidden", "read-only viewer role cannot perform mutating operations")
			return
		}
		if principal.Subject != "" {
			r = r.WithContext(withAPIPrincipal(r.Context(), principal))
		}
		next(w, r)
	}
}

func (s *Server) isTrustedMutationOrigin(r *http.Request, rawOrigin string) bool {
	u, err := url.Parse(strings.TrimSpace(rawOrigin))
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	canon := scheme + "://" + strings.ToLower(u.Host)
	if s.cfg.BrowserAuth != nil {
		if redirOrigin := strings.TrimSpace(s.cfg.BrowserAuth.RedirectOrigin()); redirOrigin != "" && strings.EqualFold(canon, redirOrigin) {
			return true
		}
	}
	if host := strings.TrimSpace(r.Host); host != "" {
		reqScheme := "http"
		if r.TLS != nil || (s.cfg.BrowserAuth != nil && s.cfg.BrowserAuth.SecureCookies()) {
			reqScheme = "https"
		}
		if strings.EqualFold(canon, reqScheme+"://"+host) {
			return true
		}
	}
	return false
}

func (s *Server) cookieSecure(r *http.Request) bool {
	return r.TLS != nil || (s.cfg.BrowserAuth != nil && s.cfg.BrowserAuth.SecureCookies())
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	oidcEnabled := s.cfg.BrowserAuth != nil
	principal, authMethod, csrfToken, ok := s.authenticateAPIRequest(r)
	if !ok {
		writeControlJSON(w, http.StatusOK, map[string]any{
			"authenticated":      false,
			"auth_method":        "none",
			"oidc_login_enabled": oidcEnabled,
		})
		return
	}
	subject := principal.Subject
	if subject == "" {
		subject = "control"
	}
	resp := map[string]any{
		"authenticated":      true,
		"auth_method":        authMethod,
		"oidc_login_enabled": oidcEnabled,
		"subject":            subject,
		"groups":             principal.Groups,
		"role":               string(effectivePrincipalRole(principal, authMethod)),
	}
	if authMethod == "session" {
		resp["csrf_token"] = csrfToken
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (s *Server) setOIDCCookie(w http.ResponseWriter, r *http.Request, name, value, path string, maxAge int) {
	cookie := &http.Cookie{ //nolint:gosec // HttpOnly and SameSite=Lax enforced; Secure dynamically enabled for TLS/HTTPS and false only on local HTTP loopback UI sessions (2026-12-15)
		Name:     name,
		Value:    value,
		Path:     path,
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	}
	http.SetCookie(w, cookie)
}

func sanitizeViewerReturnTarget(rawNext, rawSeq string) string {
	candidate := strings.TrimSpace(rawNext)
	if candidate == "" || !strings.HasPrefix(candidate, "/") || strings.HasPrefix(candidate, "//") || strings.ContainsRune(candidate, '\\') {
		return "/"
	}
	pathPart := candidate
	fragSeq := ""
	if idx := strings.IndexByte(candidate, '#'); idx >= 0 {
		pathPart = candidate[:idx]
		frag := candidate[idx+1:]
		if strings.HasPrefix(frag, "seq=") {
			fragSeq = strings.TrimPrefix(frag, "seq=")
		} else if frag != "" {
			return "/"
		}
	}
	if strings.ContainsRune(pathPart, '?') {
		return "/"
	}
	switch {
	case strings.HasPrefix(pathPart, "/runs/"):
		id := strings.TrimPrefix(pathPart, "/runs/")
		rid, err := domain.NewRunID(id)
		if err != nil {
			return "/"
		}
		seqRaw := strings.TrimSpace(rawSeq)
		if seqRaw == "" {
			seqRaw = strings.TrimSpace(fragSeq)
		}
		if seqRaw != "" {
			seq, perr := strconv.ParseInt(seqRaw, 10, 64)
			if perr == nil && seq > 0 && seq <= maxViewerAnchorSeq {
				return "/runs/" + rid.String() + "#seq=" + strconv.FormatInt(seq, 10)
			}
		}
		return "/runs/" + rid.String()
	case strings.HasPrefix(pathPart, "/sessions/"):
		id := strings.TrimPrefix(pathPart, "/sessions/")
		sid, err := domain.NewCraftSessionID(id)
		if err != nil {
			return "/"
		}
		return "/sessions/" + sid.String()
	case strings.HasPrefix(pathPart, "/benchmarks/"):
		id := strings.TrimPrefix(pathPart, "/benchmarks/")
		bid, err := domain.NewBenchID(id)
		if err != nil {
			return "/"
		}
		return "/benchmarks/" + bid.String()
	default:
		return "/"
	}
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.cfg.BrowserAuth == nil {
		writeControlError(w, http.StatusNotFound, "not_found", "browser oidc login is disabled")
		return
	}
	authURL, flowCookie, err := s.cfg.BrowserAuth.StartLogin(r.Context())
	if err != nil {
		writeControlError(w, http.StatusBadGateway, "upstream_failed", "cannot initiate oidc browser login")
		return
	}
	s.setOIDCCookie(w, r, oapFlowCookieName, flowCookie, "/auth/callback", 600)
	if ret := sanitizeViewerReturnTarget(r.URL.Query().Get("next"), r.URL.Query().Get("seq")); ret != "/" {
		s.setOIDCCookie(w, r, oapReturnCookieName, url.QueryEscape(ret), "/auth/callback", 600)
	} else {
		s.setOIDCCookie(w, r, oapReturnCookieName, "", "/auth/callback", -1)
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.cfg.BrowserAuth == nil {
		writeControlError(w, http.StatusNotFound, "not_found", "browser oidc login is disabled")
		return
	}
	s.setOIDCCookie(w, r, oapFlowCookieName, "", "/auth/callback", -1)
	returnTarget := "/"
	if rc, err := r.Cookie(oapReturnCookieName); err == nil && rc.Value != "" {
		if decoded, uerr := url.QueryUnescape(rc.Value); uerr == nil {
			returnTarget = sanitizeViewerReturnTarget(decoded, "")
		}
	}
	s.setOIDCCookie(w, r, oapReturnCookieName, "", "/auth/callback", -1)

	flowVal := ""
	if c, err := r.Cookie(oapFlowCookieName); err == nil {
		flowVal = c.Value
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	principal, sessCookie, _, err := s.cfg.BrowserAuth.CompleteLogin(r.Context(), code, state, flowVal)
	if err != nil {
		s.recordAudit("", "oidc-browser", "control.auth.login", "deny", "oidc login failed")
		writeControlError(w, http.StatusUnauthorized, "unauthorized", "oidc authentication failed")
		return
	}
	s.setOIDCCookie(w, r, oapSessionCookieName, sessCookie, "/", s.cfg.BrowserAuth.SessionMaxAgeSeconds())
	s.recordAudit("", principal.Subject, "control.auth.login", "allow", "oidc browser session established")
	http.Redirect(w, r, returnTarget, http.StatusFound)
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var revokeErr error
	if s.cfg.BrowserAuth != nil {
		if c, err := r.Cookie(oapSessionCookieName); err == nil && c.Value != "" {
			revokeErr = s.cfg.BrowserAuth.RevokeSession(c.Value)
		}
	}
	if revokeErr != nil {
		// Retain the browser cookie on durable persistence failure so the client can retry
		// /auth/logout idempotently while ordinary API endpoints remain rejected in memory.
		s.recordAudit("", auditActorForRequest(r), "control.auth.logout", "deny", "browser session revocation failed")
		writeControlError(w, http.StatusInternalServerError, "revocation_failed", "cannot persist session revocation")
		return
	}
	s.portalAuth.revokeBySubject(auditActorForRequest(r))
	s.setOIDCCookie(w, r, oapSessionCookieName, "", "/", -1)
	s.recordAudit("", auditActorForRequest(r), "control.auth.logout", "allow", "browser session revoked")
	writeControlJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) withWorkerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if scope, hasPairScope := pairScopeFromContext(r.Context()); hasPairScope {
			if scope != PairScopeWorker {
				s.recordAudit("", "pair:"+string(scope), "control.worker.auth_deny", "deny", "paired_scope_not_worker")
				writeControlError(w, http.StatusForbidden, "forbidden", "paired scope cannot connect to worker endpoint")
				return
			}
			next(w, r)
			return
		}
		hdr := r.Header.Get("Authorization")
		if len(s.cfg.WorkerTokens) > 0 {
			matchedWorker := ""
			matched := false
			for workerID, tok := range s.cfg.WorkerTokens {
				if strings.TrimSpace(tok) != "" && validBearerToken(hdr, tok) {
					matchedWorker = workerID
					matched = true
				}
			}
			if !matched {
				writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing worker token")
				return
			}
			next(w, r.WithContext(withBoundWorkerID(r.Context(), matchedWorker)))
			return
		}
		expected := strings.TrimSpace(s.cfg.WorkerAuthToken)
		if expected == "" || !validBearerToken(hdr, expected) {
			writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing worker token")
			return
		}
		next(w, r)
	}
}

func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(trimmed), "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(trimmed[len("bearer "):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func validBearerToken(header, expected string) bool {
	if expected == "" {
		return false
	}
	tok, ok := extractBearerToken(header)
	if !ok {
		return false
	}
	return len(tok) == len(expected) && subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	workerCount := len(s.workers)
	drainingCount := 0
	for _, wc := range s.workers {
		if wc.info.Draining {
			drainingCount++
		}
	}
	s.mu.Unlock()
	writeControlJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"queue":            s.queue.Stats(),
		"workers_online":   workerCount,
		"workers_draining": drainingCount,
	})
}

func auditActorForRequest(r *http.Request) string {
	if principal, ok := apiPrincipalFromContext(r.Context()); ok && strings.TrimSpace(principal.Subject) != "" {
		return strings.TrimSpace(principal.Subject)
	}
	return "control"
}

func (s *Server) handleCreateRuns(w http.ResponseWriter, r *http.Request) {
	var body FanOutRequest
	if err := readJSONBody(w, r, &body); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed run request")
		return
	}
	batchID, runs, err := s.fanOutWithRouting(r.Context(), body)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit(runs[0].ID, auditActorForRequest(r), "control.runs.create", "allow", "enqueued")
	s.tryDispatch()
	s.publishSessionUpdated(runs[0].ID, "run.created")
	if len(runs) == 1 && batchID == "" {
		writeControlJSON(w, http.StatusCreated, map[string]any{"run": runs[0], "runs": runs})
		return
	}
	writeControlJSON(w, http.StatusCreated, map[string]any{"batch_id": batchID, "runs": runs})
}

func parsePaginatedFlag(q url.Values) (bool, error) {
	if !q.Has("paginated") {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("paginated"))) {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, security.InvalidInputError("invalid paginated query flag")
	}
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	paginated, perr := parsePaginatedFlag(q)
	if perr != nil {
		writeBoundaryError(w, perr)
		return
	}

	var statusFilter domain.RunStatus
	if raw := strings.TrimSpace(q.Get("status")); raw != "" {
		st := domain.RunStatus(raw)
		if !st.Valid() {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid run status filter")
			return
		}
		statusFilter = st
	}

	var modeFilter domain.RunMode
	if raw := strings.TrimSpace(q.Get("mode")); raw != "" {
		m := domain.RunMode(raw)
		if !m.Valid() {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid run mode filter")
			return
		}
		modeFilter = m
	}

	repoFilter := strings.TrimSpace(q.Get("repo"))

	var (
		hasCursor         bool
		beforeCreatedAtNs int64
		beforeID          string
	)
	if q.Has("cursor") {
		ns, cid, cerr := DecodeKeysetCursor(strings.TrimSpace(q.Get("cursor")))
		if cerr != nil {
			writeBoundaryError(w, cerr)
			return
		}
		hasCursor = true
		beforeCreatedAtNs = ns
		beforeID = cid
	}

	isPaginatedOrFiltered := paginated || hasCursor || statusFilter != "" || modeFilter != "" || repoFilter != ""

	limit := 50
	if q.Has("limit") {
		raw := strings.TrimSpace(q.Get("limit"))
		parsed, err := strconv.Atoi(raw)
		minLimit := 1
		if !isPaginatedOrFiltered {
			minLimit = 0
		}
		if err != nil || parsed < minLimit || parsed > 500 {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid runs limit")
			return
		}
		limit = parsed
	}

	// Preserve legacy unpaginated limit=0 semantics (return all runs).
	if !isPaginatedOrFiltered && limit == 0 {
		runs, err := s.store.ListRuns(r.Context(), 0)
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		if runs == nil {
			runs = []domain.Run{}
		}
		w.Header().Set("X-OAP-Has-More", "false")
		writeControlJSON(w, http.StatusOK, runs)
		return
	}

	runs, hasMore, err := s.store.ListRunsPage(r.Context(), store.RunFilter{
		Status:            statusFilter,
		Mode:              modeFilter,
		Repo:              repoFilter,
		Limit:             limit,
		HasCursor:         hasCursor,
		BeforeCreatedAtNs: beforeCreatedAtNs,
		BeforeID:          beforeID,
	})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if runs == nil {
		runs = []domain.Run{}
	}
	nextCursor := ""
	if hasMore && len(runs) > 0 {
		last := runs[len(runs)-1]
		nextCursor = EncodeKeysetCursor(last.CreatedAt.UTC().UnixNano(), last.ID)
	}
	w.Header().Set("X-OAP-Has-More", strconv.FormatBool(hasMore))
	if nextCursor != "" {
		w.Header().Set("X-OAP-Next-Cursor", nextCursor)
	}
	if paginated {
		writeControlJSON(w, http.StatusOK, map[string]any{
			"runs":        runs,
			"next_cursor": nextCursor,
			"has_more":    hasMore,
		})
		return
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

// BenchmarkUploadRequest persists a clean-room benchmark report and lossless variant diffs over HTTP.
type BenchmarkUploadRequest struct {
	Report       domain.BenchReport `json:"report"`
	VariantDiffs map[string][]byte  `json:"variant_diffs,omitempty"`
}

const (
	maxBenchmarkUploadBytes      = 16 << 20
	maxBenchmarkVariantDiffBytes = 4 << 20
	maxBenchmarkUploadVariants   = 32
)

func (s *Server) handleGetRunSnapshot(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.PathValue("id"))
	if _, err := domain.NewRunID(runID); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid run id")
		return
	}
	snap, found, err := s.store.GetSnapshot(r.Context(), runID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "run snapshot not found")
		return
	}
	if !s.checkJSONPayloadBackstop(w, snap) {
		return
	}
	writeControlJSON(w, http.StatusOK, snap)
}

func scrubPublicationsForAPI(pubs []domain.Publication) []domain.Publication {
	if pubs == nil {
		return []domain.Publication{}
	}
	out := make([]domain.Publication, len(pubs))
	for i, pub := range pubs {
		pub.ReservationID = ""
		pub.RecordsDir = ""
		pub.RedactUnsafeReceiptTargets()
		out[i] = pub
	}
	return out
}

func parsePublicationPageQuery(r *http.Request) (usePage, paginated bool, limit int, hasCursor bool, beforeCreatedAtNs int64, beforeID string, err error) {
	q := r.URL.Query()
	paginated, perr := parsePaginatedFlag(q)
	if perr != nil {
		return false, false, 0, false, 0, "", perr
	}
	hasLimit := q.Has("limit")
	hasOpaqueCursor := q.Has("cursor")
	rawLimit := strings.TrimSpace(q.Get("limit"))
	rawCursor := strings.TrimSpace(q.Get("cursor"))
	rawBeforeNs := strings.TrimSpace(q.Get("before_created_at_ns"))
	rawBeforeID := strings.TrimSpace(q.Get("before_id"))
	hasLegacyCursor := q.Has("before_created_at_ns") || q.Has("before_id")
	if !hasLimit && !hasOpaqueCursor && !hasLegacyCursor && !paginated {
		return false, false, 0, false, 0, "", nil
	}
	if hasOpaqueCursor && hasLegacyCursor {
		return false, false, 0, false, 0, "", security.InvalidInputError("cannot combine cursor with before_created_at_ns or before_id")
	}
	usePage = true
	limit = 100
	if hasLimit {
		parsed, lerr := strconv.Atoi(rawLimit)
		if lerr != nil || parsed < 1 || parsed > 100 {
			return false, false, 0, false, 0, "", security.InvalidInputError("publication page limit must be between 1 and 100")
		}
		limit = parsed
	}
	if hasOpaqueCursor {
		ns, cid, cerr := DecodeKeysetCursor(rawCursor)
		if cerr != nil {
			return false, false, 0, false, 0, "", cerr
		}
		hasCursor = true
		beforeCreatedAtNs = ns
		beforeID = cid
	} else if hasLegacyCursor {
		if rawBeforeNs == "" || rawBeforeID == "" {
			return false, false, 0, false, 0, "", security.InvalidInputError("publication cursor requires both before_created_at_ns and before_id")
		}
		parsedNs, nerr := strconv.ParseInt(rawBeforeNs, 10, 64)
		if nerr != nil || parsedNs <= 0 {
			return false, false, 0, false, 0, "", security.InvalidInputError("invalid before_created_at_ns cursor")
		}
		if _, rerr := domain.NewRunID(rawBeforeID); rerr != nil {
			return false, false, 0, false, 0, "", security.InvalidInputError("invalid before_id cursor")
		}
		hasCursor = true
		beforeCreatedAtNs = parsedNs
		beforeID = rawBeforeID
	}
	return usePage, paginated, limit, hasCursor, beforeCreatedAtNs, beforeID, nil
}

func (s *Server) servePublicationsList(w http.ResponseWriter, r *http.Request, runID string, requireRunExists bool) {
	usePage, paginated, limit, hasCursor, beforeNs, beforeID, perr := parsePublicationPageQuery(r)
	if perr != nil {
		writeBoundaryError(w, perr)
		return
	}
	if requireRunExists {
		_, found, err := s.store.GetRun(r.Context(), runID)
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		if !found {
			writeControlError(w, http.StatusNotFound, "not_found", "run not found")
			return
		}
	}
	var (
		pubs    []domain.Publication
		hasMore bool
		err     error
	)
	if usePage {
		pubs, hasMore, err = s.store.ListPublicationsKeyset(r.Context(), runID, limit, hasCursor, beforeNs, beforeID)
	} else {
		pubs, err = s.store.ListPublications(r.Context(), runID)
	}
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	pubs = scrubPublicationsForAPI(pubs)
	if !s.checkJSONPayloadBackstop(w, pubs) {
		return
	}
	nextCursor := ""
	if usePage {
		if hasMore && len(pubs) > 0 {
			last := pubs[len(pubs)-1]
			nextCursor = EncodeKeysetCursor(last.CreatedAt.UTC().UnixNano(), last.ID)
		}
		w.Header().Set("X-OAP-Has-More", strconv.FormatBool(hasMore))
		if nextCursor != "" {
			w.Header().Set("X-OAP-Next-Cursor", nextCursor)
		}
	}
	if paginated {
		writeControlJSON(w, http.StatusOK, map[string]any{
			"publications": pubs,
			"next_cursor":  nextCursor,
			"has_more":     hasMore,
		})
		return
	}
	writeControlJSON(w, http.StatusOK, pubs)
}

func (s *Server) handleListPublications(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if runID != "" {
		if _, err := domain.NewRunID(runID); err != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid run id")
			return
		}
	}
	s.servePublicationsList(w, r, runID, false)
}

func (s *Server) handleListRunPublications(w http.ResponseWriter, r *http.Request) {
	runID := strings.TrimSpace(r.PathValue("id"))
	if _, err := domain.NewRunID(runID); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid run id")
		return
	}
	s.servePublicationsList(w, r, runID, true)
}

func (s *Server) handleRecordPublication(w http.ResponseWriter, r *http.Request) {
	var pub domain.Publication
	if err := readJSONBody(w, r, &pub); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed publication receipt payload")
		return
	}
	if err := pub.Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid publication receipt")
		return
	}
	if err := pub.ValidateReceiptTargets(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "publication receipt target or URL is invalid")
		return
	}

	run, found, err := s.store.GetRun(r.Context(), pub.RunID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}
	if run.Status != domain.RunStatusSucceeded {
		writeControlError(w, http.StatusConflict, "gate_blocked", "only succeeded runs may record publications")
		return
	}
	if pub.Mode != run.Mode {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "publication mode does not match persisted run mode")
		return
	}

	pub.ReservationID = ""
	pub.RecordsDir = ""
	stored, created, err := s.store.RecordPublicationReceipt(r.Context(), pub)
	if err != nil {
		if errors.Is(err, security.ErrGateBlocked) {
			writeControlError(w, http.StatusConflict, "invalid_state", "publication receipt conflict or immutable published state")
			return
		}
		writeBoundaryError(w, err)
		return
	}
	stored.ReservationID = ""
	stored.RecordsDir = ""
	stored.RedactUnsafeReceiptTargets()
	if !s.checkJSONPayloadBackstop(w, stored) {
		return
	}
	s.notifySSE(stored.RunID)
	s.publishSessionUpdated(stored.RunID, "publication.recorded")
	s.recordAudit(stored.RunID, auditActorForRequest(r), "control.publications.record", "allow", string(stored.State))
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeControlJSON(w, status, stored)
}

func (s *Server) handleUploadBenchmark(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxBenchmarkUploadBytes+1))
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "cannot read benchmark upload body")
		return
	}
	if len(rawBody) > maxBenchmarkUploadBytes {
		writeControlError(w, http.StatusRequestEntityTooLarge, "invalid_input", "benchmark upload exceeds size limit")
		return
	}
	if s.backstop != nil {
		if berr := s.backstop.Check(rawBody); berr != nil {
			writeBoundaryError(w, berr)
			return
		}
	}
	var req BenchmarkUploadRequest
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed benchmark upload request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "unexpected trailing benchmark upload content")
		return
	}
	if req.Report.CreatedAt.IsZero() {
		req.Report.CreatedAt = s.now().UTC()
	}
	if err := req.Report.Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid benchmark report payload")
		return
	}
	if len(req.Report.Variants) > maxBenchmarkUploadVariants {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "benchmark report exceeds maximum variant count")
		return
	}
	// Re-scan decoded JSON so unicode-escaped secrets (\u0067hp_...) fail before any DB mutation.
	if s.backstop != nil {
		decodedJSON, merr := json.Marshal(req.Report)
		if merr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "cannot validate benchmark report encoding")
			return
		}
		if berr := s.backstop.Check(decodedJSON); berr != nil {
			writeBoundaryError(w, berr)
			return
		}
	}

	sourceRun, found, err := s.store.GetRun(r.Context(), req.Report.SourceRunID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "source run not found")
		return
	}
	snap, snapFound, err := s.store.GetSnapshot(r.Context(), sourceRun.ID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !snapFound {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "source run has no recorded snapshot")
		return
	}
	if req.Report.BaseCommit != snap.BaseCommit || req.Report.Repo != snap.Repo {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "benchmark report repo or base_commit does not match recorded snapshot")
		return
	}

	variantByName := make(map[string]*domain.BenchVariantResult, len(req.Report.Variants))
	for i := range req.Report.Variants {
		v := &req.Report.Variants[i]
		if _, dup := variantByName[v.Variant]; dup {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "duplicate benchmark variant")
			return
		}
		variantByName[v.Variant] = v
		// Server owns benchmark gate creation; ignore untrusted client-supplied gate IDs.
		v.GateID = ""
	}

	diffMap := make(map[string][]byte, len(req.VariantDiffs))
	for vName, diffBytes := range req.VariantDiffs {
		v, ok := variantByName[vName]
		if !ok {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "variant diff references unknown benchmark variant")
			return
		}
		if v.Status == domain.RunStatusBlocked {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "blocked benchmark variant cannot persist a diff")
			return
		}
		if len(diffBytes) > maxBenchmarkVariantDiffBytes {
			writeControlError(w, http.StatusRequestEntityTooLarge, "invalid_input", "benchmark variant diff exceeds size limit")
			return
		}
		if len(diffBytes) > 0 {
			if s.backstop != nil {
				if berr := s.backstop.Check(diffBytes); berr != nil {
					writeBoundaryError(w, berr)
					return
				}
			}
			diffMap[vName] = diffBytes
		}
	}

	// Recompute and enforce authoritative verdicts, blocked-variant invariants, and diff_bytes consistency.
	overallInputs := make([]domain.ScorerResult, 0, len(req.Report.Variants))
	var pendingGates []domain.Gate
	now := s.now().UTC()
	for i := range req.Report.Variants {
		v := &req.Report.Variants[i]
		actualDiffLen := len(diffMap[v.Variant])
		if v.DiffBytes != actualDiffLen {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "variant diff_bytes does not match uploaded diff size")
			return
		}
		if !v.Status.IsTerminal() {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "benchmark variant status must be terminal")
			return
		}
		switch v.Status {
		case domain.RunStatusPending, domain.RunStatusRunning:
			writeControlError(w, http.StatusBadRequest, "invalid_input", "benchmark variant status must be terminal")
			return
		case domain.RunStatusBlocked:
			if v.Verdict != domain.VerdictFail || v.DiffBytes != 0 {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "blocked benchmark variant must have FAIL verdict and zero diff_bytes")
				return
			}
		case domain.RunStatusFailed, domain.RunStatusCancelled:
			if v.Verdict != domain.VerdictFail {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "failed or cancelled benchmark variant must have FAIL verdict")
				return
			}
		case domain.RunStatusSucceeded:
			if v.ExitCode != 0 {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "succeeded benchmark variant must have exit_code 0")
				return
			}
			expectedVerdict, _ := domain.AggregateVerdicts(v.Scorers)
			if v.Verdict != expectedVerdict {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "variant verdict disagrees with scorer results")
				return
			}
		default:
			writeControlError(w, http.StatusBadRequest, "invalid_input", "unsupported benchmark variant status")
			return
		}

		needsGate := v.Verdict == domain.VerdictAmbiguous
		for _, sc := range v.Scorers {
			if sc.NeedsHumanGate || sc.Verdict == domain.VerdictAmbiguous {
				if v.Verdict == domain.VerdictPass {
					writeControlError(w, http.StatusBadRequest, "invalid_input", "variant with human-gate scorer cannot declare PASS verdict")
					return
				}
			}
		}
		overallInputs = append(overallInputs, domain.ScorerResult{
			Scorer:         v.Variant,
			Verdict:        v.Verdict,
			NeedsHumanGate: needsGate,
		})

		if needsGate && v.Status != domain.RunStatusBlocked {
			gateID, idErr := randomHexID("gate-")
			if idErr != nil {
				writeControlError(w, http.StatusInternalServerError, "internal_error", "cannot generate benchmark gate id")
				return
			}
			v.GateID = gateID
			pendingGates = append(pendingGates, domain.Gate{
				ID:       gateID,
				RunID:    sourceRun.ID,
				Kind:     domain.GateKindAccountability,
				Decision: domain.GateDecisionPending,
				Reason:   "bench " + req.Report.ID + " variant " + v.Variant + " returned AMBIGUOUS verdict requiring human adjudication",
				Metadata: map[string]string{
					"action":   string(domain.GateActionBench),
					"bench_id": req.Report.ID,
					"variant":  v.Variant,
				},
				CreatedAt: now,
			})
		}
	}

	expectedOverall, _ := domain.AggregateVerdicts(overallInputs)
	if req.Report.OverallVerdict != expectedOverall {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "overall benchmark verdict disagrees with variant verdicts")
		return
	}

	created, err := s.store.CreateBenchReportWithDiffsAndGates(r.Context(), req.Report, diffMap, pendingGates)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !created {
		writeControlError(w, http.StatusConflict, "invalid_state", "benchmark report already exists")
		return
	}

	actor := "operator"
	if p, ok := apiPrincipalFromContext(r.Context()); ok && strings.TrimSpace(p.Subject) != "" {
		actor = p.Subject
	}
	if len(pendingGates) > 0 {
		s.notifySSE(sourceRun.ID)
		s.publishSessionUpdated(sourceRun.ID, "benchmark.gates")
	}
	s.recordAudit(req.Report.SourceRunID, actor, "control.benchmarks.create", "allow", req.Report.ID)
	writeControlJSON(w, http.StatusCreated, req.Report)
}

func (s *Server) handleListBenchmarks(w http.ResponseWriter, r *http.Request) {
	sourceRunID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	if sourceRunID != "" {
		if _, err := domain.NewRunID(sourceRunID); err != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid source run id")
			return
		}
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 || parsed > 500 {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid benchmarks limit")
			return
		}
		limit = parsed
	}
	reports, err := s.store.ListBenchReports(r.Context(), sourceRunID, limit)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if reports == nil {
		reports = []domain.BenchReport{}
	}
	if !s.checkJSONPayloadBackstop(w, reports) {
		return
	}
	writeControlJSON(w, http.StatusOK, reports)
}

func (s *Server) handleGetBenchmark(w http.ResponseWriter, r *http.Request) {
	benchID := strings.TrimSpace(r.PathValue("id"))
	if _, err := domain.NewBenchID(benchID); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid benchmark id")
		return
	}
	report, found, err := s.store.GetBenchReport(r.Context(), benchID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "benchmark not found")
		return
	}
	if !s.checkJSONPayloadBackstop(w, report) {
		return
	}
	writeControlJSON(w, http.StatusOK, report)
}

func (s *Server) handleGetBenchVariantDiff(w http.ResponseWriter, r *http.Request) {
	benchID := strings.TrimSpace(r.PathValue("id"))
	variant := strings.TrimSpace(r.PathValue("variant"))
	if _, err := domain.NewBenchID(benchID); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid benchmark id")
		return
	}
	if err := (domain.BenchVariant{Name: variant}).Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid benchmark variant")
		return
	}
	patch, found, err := s.store.GetBenchVariantDiff(r.Context(), benchID, variant)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "benchmark variant diff not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(patch)
}

func (s *Server) checkJSONPayloadBackstop(w http.ResponseWriter, v any) bool {
	if s.backstop == nil && s.cfg.Canary == nil {
		return true
	}
	raw, err := json.Marshal(v)
	if err != nil {
		writeControlError(w, http.StatusInternalServerError, "encode_failed", "cannot encode control response")
		return false
	}
	if s.cfg.Canary != nil {
		if err := s.cfg.Canary.Scan(raw); err != nil {
			writeBoundaryError(w, err)
			return false
		}
	}
	if s.backstop != nil {
		if err := s.backstop.Check(raw); err != nil {
			writeBoundaryError(w, err)
			return false
		}
	}
	return true
}

func (s *Server) handleRunEvents(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	run, found, err := s.store.GetRun(r.Context(), runID)
	if err != nil {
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
	} else if lastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastID != "" {
		if parsed, err := strconv.ParseInt(lastID, 10, 64); err == nil && parsed > 0 {
			afterSeq = parsed
		}
	}

	wantsStream := r.URL.Query().Get("stream") == "1" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
	if !wantsStream {
		limit := 0
		if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
			parsed, err := strconv.Atoi(rawLimit)
			if err != nil || parsed <= 0 || parsed > 1000 {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid events limit parameter")
				return
			}
			limit = parsed
		}
		if run.Status.IsTerminal() {
			if !s.waitForRunEventsSettled(r.Context(), runID) {
				if s.baseCtx.Err() != nil && r.Context().Err() == nil {
					writeControlError(w, http.StatusServiceUnavailable, "server_shutting_down", "control server shutting down")
				}
				return
			}
		}
		// Read latestSeq before the page so a concurrent append cannot push X-OAP-Latest-Seq past a short page.
		latestSeq, err := s.store.LatestEventSeq(r.Context(), runID)
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		events, err := s.store.ListEventsPage(r.Context(), runID, afterSeq, limit)
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		if len(events) > 0 && events[len(events)-1].Seq > latestSeq {
			latestSeq = events[len(events)-1].Seq
		}
		if events == nil {
			events = []domain.Event{}
		}
		w.Header().Set("X-OAP-Latest-Seq", strconv.FormatInt(latestSeq, 10))
		writeControlJSON(w, http.StatusOK, events)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeControlError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming")
		return
	}

	wakeCh := s.subscribeSSEWake(runID)
	defer s.unsubscribeSSEWake(runID, wakeCh)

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

	drainEvents := func() bool {
		pending, lerr := s.store.ListEvents(r.Context(), runID, lastSent)
		if lerr != nil {
			return false
		}
		for _, ev := range pending {
			if !writeSSE(ev) {
				return false
			}
		}
		return true
	}

	isRunTerminal := func() (bool, error) {
		curRun, found, gerr := s.store.GetRun(r.Context(), runID)
		if gerr != nil {
			return false, gerr
		}
		if !found {
			return true, nil
		}
		if !curRun.Status.IsTerminal() {
			return false, nil
		}
		if s.isRunSettling(runID) {
			return false, nil
		}
		return true, nil
	}
	term, terr := isRunTerminal()
	if terr != nil {
		return
	}
	if term {
		// Perform one final catch-up drain after observing terminal status so events
		// committed while streaming the initial backlog are never omitted before EOF.
		_ = drainEvents()
		return
	}

	keepaliveInterval := defaultSSEKeepaliveInterval
	if s.sseHub != nil && s.sseHub.keepaliveInterval > 0 {
		keepaliveInterval = s.sseHub.keepaliveInterval
	}
	keepalive := time.NewTicker(keepaliveInterval)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.baseCtx.Done():
			return
		case <-keepalive.C:
			if _, werr := io.WriteString(w, ": keepalive\n\n"); werr != nil {
				return
			}
			flusher.Flush()
		case <-wakeCh:
			if !drainEvents() {
				return
			}
			term, terr := isRunTerminal()
			if terr != nil {
				return
			}
			if term {
				_ = drainEvents()
				return
			}
		}
	}
}

func (s *Server) handleGetDiff(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	run, runFound, rerr := s.store.GetRun(r.Context(), runID)
	if rerr != nil {
		writeBoundaryError(w, rerr)
		return
	}
	if !runFound {
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}
	if run.Status == domain.RunStatusBlocked {
		writeControlError(w, http.StatusForbidden, "path_denied", "diff blocked by host security guard")
		return
	}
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
	if principal, ok := apiPrincipalFromContext(r.Context()); ok && strings.TrimSpace(principal.Subject) != "" {
		// Always bind authenticated OIDC steers to the verified token subject.
		author = strings.TrimSpace(principal.Subject)
	} else if author == "" {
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

	msg, auditDetail, statusCode, code, errMsg, boundaryErr := s.appendAndPumpRunSteer(r.Context(), runID, author, req.Content, nil)
	if boundaryErr != nil {
		writeBoundaryError(w, boundaryErr)
		return
	}
	if statusCode != 0 {
		writeControlError(w, statusCode, code, errMsg)
		return
	}
	s.recordAudit(runID, author, "control.run.steer", "allow", auditDetail)
	writeControlJSON(w, http.StatusOK, msg)
}

func (s *Server) appendAndPumpRunSteer(
	ctx context.Context,
	runID, author, content string,
	extraMeta map[string]string,
) (msg domain.SteerMessage, auditDetail string, errStatus int, errCode, errMsg string, boundaryErr error) {
	s.steerMu.Lock()
	s.beginRunEventWrite(runID)
	unlockSteer := func() {
		done := s.endRunEventWrite(runID)
		s.steerMu.Unlock()
		if done {
			s.notifySSE(runID)
		}
	}
	run, found, err := s.store.GetRun(ctx, runID)
	if err != nil {
		unlockSteer()
		return domain.SteerMessage{}, "", 0, "", "", err
	}
	if !found {
		unlockSteer()
		return domain.SteerMessage{}, "", http.StatusNotFound, "not_found", "run not found", nil
	}
	if run.Status.IsTerminal() {
		unlockSteer()
		return domain.SteerMessage{}, "", http.StatusConflict, "invalid_state", "cannot steer a finished run", nil
	}

	existingSteers, err := s.store.ListSteer(ctx, runID, 0)
	if err != nil {
		unlockSteer()
		return domain.SteerMessage{}, "", 0, "", "", err
	}
	var maxSteerSeq int64
	for _, m := range existingSteers {
		if m.Seq > maxSteerSeq {
			maxSteerSeq = m.Seq
		}
	}
	steerID, err := randomHexID("steer-")
	if err != nil {
		unlockSteer()
		return domain.SteerMessage{}, "", 0, "", "", err
	}
	msg = domain.SteerMessage{
		ID:        steerID,
		RunID:     runID,
		Seq:       maxSteerSeq + 1,
		Author:    author,
		Content:   content,
		CreatedAt: s.now(),
	}
	if err := s.store.AppendSteer(ctx, msg); err != nil {
		unlockSteer()
		return domain.SteerMessage{}, "", 0, "", "", err
	}
	evID, err := randomHexID("ev-")
	if err != nil {
		unlockSteer()
		return domain.SteerMessage{}, "", 0, "", "", err
	}
	meta := map[string]string{"steer_id": steerID}
	for k, v := range extraMeta {
		meta[k] = v
	}
	evErr := s.appendSequentialEventLocked(ctx, domain.Event{
		ID:        evID,
		RunID:     runID,
		Type:      "steer",
		Timestamp: s.now(),
		Summary:   author + ": " + content,
		Metadata:  meta,
	})
	s.mu.Lock()
	workerID := s.runWorker[runID]
	wc := s.workers[workerID]
	leaseID := ""
	closing := false
	if wc != nil {
		leaseID = wc.assignedRuns[runID]
		closing = wc.closing
	}
	s.mu.Unlock()
	auditDetail = "queued_offline"
	var closeOnPumpErr *workerConn
	if wc != nil && !closing && leaseID != "" && leaseID != "reserving" {
		if perr := s.pumpWorkerSteersLocked(wc.ctx, wc, runID, leaseID); perr == nil {
			if win := wc.steerWindow[runID]; win != nil && win.sentSeq >= msg.Seq {
				auditDetail = "sent_to_worker"
			} else {
				auditDetail = "queued_backpressure"
			}
		} else {
			closeOnPumpErr = wc
		}
	}
	unlockSteer()
	if closeOnPumpErr != nil {
		closeOnPumpErr.close(websocket.StatusTryAgainLater, "steer pump failed")
	}
	if evErr == nil {
		s.notifySSE(runID)
		s.publishSessionUpdated(runID, "run.steered")
	}
	return msg, auditDetail, 0, "", "", nil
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
	var gateObj *domain.Gate
	if s.spawnPolicy.RequireApproval {
		gateID, gerr := randomHexID("gate-")
		if gerr != nil {
			writeBoundaryError(w, gerr)
			return
		}
		assignee := strings.TrimSpace(req.Assignee)
		if assignee == "" {
			assignee = "operator"
		}
		labels["spawn_paused"] = "true"
		labels["spawn_gate_id"] = gateID
		gateObj = &domain.Gate{
			ID:       gateID,
			RunID:    childID,
			Kind:     domain.GateKindAccountability,
			Decision: domain.GateDecisionPending,
			Assignee: assignee,
			Channel:  "control",
			Reason:   "approve spawned child run execution",
			Metadata: map[string]string{
				"action":        "spawn",
				"parent_run_id": parentID,
				"child_run_id":  childID,
			},
			CreatedAt: now,
		}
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
	jobState := "queued"
	if gateObj != nil {
		jobState = "paused"
	}
	jobRec := queuedJobToRecord(job, jobState)
	if err := s.store.CreateSpawnChild(r.Context(), parentID, s.spawnPolicy, child, jobRec, gateObj); err != nil {
		writeBoundaryError(w, err)
		return
	}

	actor := auditActorForRequest(r)
	if gateObj != nil {
		s.notifySSE(child.ID)
		s.publishSessionUpdated(child.ID, "run.spawn_paused")
		s.recordAudit(child.ID, actor, "control.run.spawn", "pause", "awaiting_gate")
		writeControlJSON(w, http.StatusAccepted, map[string]any{
			"run":    child,
			"gate":   *gateObj,
			"paused": true,
		})
		return
	}

	if err := s.queue.Enqueue(job); err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.tryDispatch()
	s.notifySSE(child.ID)
	s.publishSessionUpdated(child.ID, "run.spawned")
	s.recordAudit(child.ID, actor, "control.run.spawn", "allow", "enqueued")
	writeControlJSON(w, http.StatusCreated, map[string]any{
		"run":    child,
		"paused": false,
	})
}

func (s *Server) handleCancelRun(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	actor := auditActorForRequest(r)
	s.beginRunFinalization(runID)
	cancelled, activeWorkerID, activeLeaseID, run, found, err := s.store.CancelRunIfUnleased(r.Context(), runID, "cancelled by operator", s.now())
	if err == nil && found && (cancelled || run.Status.IsTerminal()) {
		_ = s.queue.Cancel(runID)
		s.pruneEventSeq(runID)
	}
	s.endRunFinalization(runID)
	if err != nil {
		s.recordAudit(runID, actor, "control.run.cancel", "deny", "cancel_failed")
		writeBoundaryError(w, err)
		return
	}
	if !found {
		s.recordAudit(runID, actor, "control.run.cancel", "deny", "not_found")
		writeControlError(w, http.StatusNotFound, "not_found", "run not found")
		return
	}
	if cancelled || run.Status.IsTerminal() {
		s.notifySSE(runID)
		s.publishSessionUpdated(runID, "run.cancelled")
		s.recordAudit(runID, actor, "control.run.cancel", "allow", string(run.Status))
		writeControlJSON(w, http.StatusOK, run)
		return
	}

	waitCh := s.registerCancelWaiter(runID)
	defer s.unregisterCancelWaiter(runID, waitCh)

	s.mu.Lock()
	wc := s.workers[activeWorkerID]
	s.mu.Unlock()
	if wc != nil && activeLeaseID != "" {
		_ = wc.send(r.Context(), WSMessage{Type: wsMsgJobCancel, RunID: runID, LeaseID: activeLeaseID})
	}

	timer := time.NewTimer(cancelAckWaitTimeout)
	defer timer.Stop()
	select {
	case <-waitCh:
	case <-timer.C:
	case <-r.Context().Done():
	case <-s.baseCtx.Done():
	}

	cur, curFound, gerr := s.store.GetRun(context.Background(), runID)
	if gerr != nil || !curFound {
		s.publishSessionUpdated(runID, "run.cancel_requested")
		s.recordAudit(runID, actor, "control.run.cancel", "allow", "cancel_requested")
		writeControlJSON(w, http.StatusAccepted, run)
		return
	}
	if cur.Status.IsTerminal() {
		s.pruneEventSeq(runID)
		s.notifySSE(runID)
		s.publishSessionUpdated(runID, "run.cancelled")
		s.recordAudit(runID, actor, "control.run.cancel", "allow", string(cur.Status))
		writeControlJSON(w, http.StatusOK, cur)
		return
	}
	s.publishSessionUpdated(runID, "run.cancel_pending")
	s.recordAudit(runID, actor, "control.run.cancel", "allow", "cancel_pending")
	writeControlJSON(w, http.StatusAccepted, cur)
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
	if principal, ok := apiPrincipalFromContext(r.Context()); ok && strings.TrimSpace(principal.Subject) != "" {
		// Always bind authenticated OIDC gate resolutions to the verified token subject.
		actor = strings.TrimSpace(principal.Subject)
	} else if actor == "" {
		actor = "operator"
	}
	decision := domain.GateDecisionApproved
	auditAction := "control.gate.approve"
	if !approve {
		decision = domain.GateDecisionRejected
		auditAction = "control.gate.reject"
	}

	resolved, resumedRec, err := s.store.ResolveGateAndResumeSpawn(r.Context(), gateID, decision, actor, req.Note, s.now())
	if err != nil {
		s.recordAudit("", actor, auditAction, "deny", "resolve_failed")
		writeBoundaryError(w, err)
		return
	}
	if resumedRec != nil {
		if qerr := s.queue.EnqueueIdempotent(recordToQueuedJob(*resumedRec)); qerr != nil {
			s.recordAudit(resolved.RunID, actor, auditAction, "error", "resume_enqueue_failed")
			writeBoundaryError(w, qerr)
			return
		}
		s.tryDispatch()
	} else if !approve && resolved.RunID != "" {
		s.pruneEventSeq(resolved.RunID)
		s.notifyCancelWaiters(resolved.RunID)
	}
	s.notifySSE(resolved.RunID)
	s.publishServerRequestResolved(resolved.RunID, "gate", resolved.ID, string(decision), actor)
	detail := resolved.ID
	if digest := strings.TrimSpace(resolved.Metadata["intent_digest"]); len(digest) >= 12 {
		detail = resolved.ID + ":" + digest[:12]
	}
	s.recordAudit(resolved.RunID, actor, auditAction, "allow", detail)
	writeControlJSON(w, http.StatusOK, resolved)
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

func (s *Server) handleDrainWorker(w http.ResponseWriter, r *http.Request) {
	s.handleSetWorkerDrain(w, r, true)
}

func (s *Server) handleUndrainWorker(w http.ResponseWriter, r *http.Request) {
	s.handleSetWorkerDrain(w, r, false)
}

func (s *Server) handleSetWorkerDrain(w http.ResponseWriter, r *http.Request, draining bool) {
	actor := auditActorForRequest(r)
	action := "control.worker.drain"
	if !draining {
		action = "control.worker.undrain"
	}
	workerID := strings.TrimSpace(r.PathValue("id"))
	if _, err := domain.NewWorkerID(workerID); err != nil {
		s.recordAudit("", actor, action, "deny", "invalid_worker_id")
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid worker id")
		return
	}

	s.workerDrainMu.Lock()
	s.mu.Lock()
	onlineBefore := s.workers[workerID] != nil
	s.mu.Unlock()

	found, err := s.store.SetWorkerDraining(r.Context(), workerID, draining, onlineBefore, s.now())
	if err != nil {
		s.workerDrainMu.Unlock()
		s.recordAudit("", actor, action, "deny", "store_failed")
		writeBoundaryError(w, err)
		return
	}
	if !found {
		s.workerDrainMu.Unlock()
		s.recordAudit("", actor, action, "deny", "not_found")
		writeControlError(w, http.StatusNotFound, "not_found", "worker not found")
		return
	}

	var (
		wc       *workerConn
		respInfo domain.WorkerInfo
		drainRev int64
	)
	s.mu.Lock()
	wc = s.workers[workerID]
	if wc != nil {
		wc.serverDraining = draining
		wc.drainRev++
		drainRev = wc.drainRev
		wc.syncDrainingInfo()
		respInfo = wc.info
		respInfo.Labels = maps.Clone(wc.info.Labels)
	} else {
		status := "offline"
		if draining {
			status = "draining"
		}
		respInfo = domain.WorkerInfo{
			ID:       workerID,
			Status:   status,
			Draining: draining,
		}
	}
	s.mu.Unlock()
	s.workerDrainMu.Unlock()

	if wc != nil {
		drainCopy := draining
		notifyCtx, notifyCancel := context.WithTimeout(r.Context(), 3*time.Second)
		serr := wc.send(notifyCtx, WSMessage{
			Type:     wsMsgWorkerDrain,
			Draining: &drainCopy,
			DrainRev: drainRev,
		})
		notifyCancel()
		if serr != nil {
			// Force reconnect so the worker synchronizes authoritative drain state on registration.
			wc.close(websocket.StatusGoingAway, "drain state notification failed")
		}
	}
	if !draining {
		s.tryDispatch()
	}
	s.recordAudit("", actor, action, "allow", workerID)
	writeControlJSON(w, http.StatusOK, respInfo)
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
	actor := auditActorForRequest(r)
	var sched domain.Schedule
	if err := readJSONBody(w, r, &sched); err != nil {
		s.recordAudit("", actor, "control.schedule.upsert", "deny", "malformed_body")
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
		s.recordAudit("", actor, "control.schedule.upsert", "deny", "store_rejected")
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit("", actor, "control.schedule.upsert", "allow", sched.ID)
	writeControlJSON(w, http.StatusCreated, sched)
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	actor := auditActorForRequest(r)
	schedID := r.PathValue("id")
	if err := s.store.DeleteSchedule(r.Context(), schedID); err != nil {
		s.recordAudit("", actor, "control.schedule.delete", "deny", "delete_failed")
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit("", actor, "control.schedule.delete", "allow", schedID)
	writeControlJSON(w, http.StatusOK, map[string]string{"deleted": schedID})
}

func (s *Server) handleSetScheduleEnabled(w http.ResponseWriter, r *http.Request) {
	actor := auditActorForRequest(r)
	schedID := strings.TrimSpace(r.PathValue("id"))
	if _, err := domain.NewScheduleID(schedID); err != nil {
		s.recordAudit("", actor, "control.schedule.enabled", "deny", "invalid_schedule_id")
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid schedule id")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSONBody(w, r, &req); err != nil || req.Enabled == nil {
		s.recordAudit("", actor, "control.schedule.enabled", "deny", "malformed_body")
		writeControlError(w, http.StatusBadRequest, "invalid_input", "schedule enabled toggle requires boolean enabled field")
		return
	}
	updated, found, err := s.store.SetScheduleEnabled(r.Context(), schedID, *req.Enabled)
	if err != nil {
		s.recordAudit("", actor, "control.schedule.enabled", "deny", "store_failed")
		writeBoundaryError(w, err)
		return
	}
	if !found {
		s.recordAudit("", actor, "control.schedule.enabled", "deny", "not_found")
		writeControlError(w, http.StatusNotFound, "not_found", "schedule not found")
		return
	}
	s.recordAudit("", actor, "control.schedule.enabled", "allow", schedID+"="+strconv.FormatBool(*req.Enabled))
	writeControlJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRunDueSchedules(w http.ResponseWriter, r *http.Request) {
	actor := auditActorForRequest(r)
	at := s.now()
	var req struct {
		At string `json:"at,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		s.recordAudit("", actor, "control.schedule.run_due", "deny", "malformed_body")
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed schedule trigger body")
		return
	}
	if strings.TrimSpace(req.At) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.At))
		if err != nil {
			s.recordAudit("", actor, "control.schedule.run_due", "deny", "invalid_timestamp")
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid RFC3339 timestamp")
			return
		}
		at = parsed.UTC()
	}
	runs, err := s.scheduler.Tick(r.Context(), at)
	if err != nil {
		s.recordAudit("", actor, "control.schedule.run_due", "error", "tick_failed")
		writeBoundaryError(w, err)
		return
	}
	if runs == nil {
		runs = []domain.Run{}
	}
	if len(runs) > 0 {
		s.publishSessionUpdated(runs[0].ID, "schedule.triggered")
	}
	s.recordAudit("", actor, "control.schedule.run_due", "allow", "triggered="+strconv.Itoa(len(runs)))
	writeControlJSON(w, http.StatusOK, runs)
}

func (s *Server) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	if s.githubWebhookPolicy != nil {
		s.handleDeclarativeGitHubWebhook(w, r)
		return
	}
	s.handleSignedWebhook(w, r, "github", "X-Hub-Signature-256", "X-GitHub-Delivery", s.cfg.GitHubWebhookSecret, true)
}

func (s *Server) handleDeclarativeGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "webhook_denied", "cannot read webhook payload")
		return
	}

	if verr := VerifyGitHubSignature([]byte(s.cfg.GitHubWebhookSecret), r.Header.Get("X-Hub-Signature-256"), rawBody); verr != nil {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", "signature_rejected")
		writeControlError(w, http.StatusUnauthorized, "webhook_denied", "webhook signature rejected")
		return
	}

	deliveryID := strings.TrimSpace(r.Header.Get("X-GitHub-Delivery"))
	deliveryKey, derr := GitHubDeliveryKey(deliveryID)
	if derr != nil {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", "invalid_delivery_id")
		writeControlError(w, http.StatusBadRequest, "webhook_denied", "missing or invalid webhook delivery id")
		return
	}

	if serr := s.backstop.Check(rawBody); serr != nil {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", "secret_detected")
		writeControlError(w, http.StatusForbidden, "secret_detected", "webhook payload blocked by secret guard")
		return
	}

	ev, denyCode, perr := parseGitHubEventPayload(r.Header.Get("X-GitHub-Event"), deliveryID, rawBody)
	if perr != nil {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", denyCode)
		if errors.Is(perr, security.ErrInvalidInput) {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid webhook JSON payload")
			return
		}
		writeControlError(w, http.StatusForbidden, "webhook_denied", "webhook event denied by routing policy")
		return
	}

	decision := s.githubWebhookPolicy.Evaluate(ev)
	if !decision.Allowed {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", decision.DenyReason)
		writeControlError(w, http.StatusForbidden, "webhook_denied", "webhook event denied by routing policy")
		return
	}

	now := s.now()
	_, runs, jobs, records, err := prepareFanOutBatch(s.backstop, FanOutRequest{
		Repos:          []string{decision.TargetRepo},
		Mode:           decision.Mode,
		Harness:        decision.Harness,
		Command:        decision.Command,
		Prompt:         decision.Prompt,
		RequiredLabels: decision.WorkerLabels,
		Labels:         decision.RunLabels,
		TriggerSource:  "webhook-github",
		TriggerID:      deliveryID,
	}, now)
	if err != nil {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", "prepare_failed")
		writeBoundaryError(w, err)
		return
	}

	bodyReplayKey := GitHubReplayKey(rawBody)
	accepted, err := s.store.CreateWebhookRuns(r.Context(), "github", deliveryKey, now, runs, records, bodyReplayKey)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !accepted {
		s.recordAudit("", "webhook-github", "control.webhook.deny", "deny", "duplicate_delivery")
		writeControlError(w, http.StatusConflict, "webhook_denied", "duplicate webhook delivery rejected")
		return
	}
	for _, job := range jobs {
		_ = s.queue.Enqueue(job)
	}
	s.tryDispatch()
	s.publishSessionUpdated(runs[0].ID, "webhook.triggered")
	s.recordAudit(runs[0].ID, "webhook-github", "control.webhook.trigger", "allow", "rule="+decision.RuleID)
	writeControlJSON(w, http.StatusAccepted, map[string]any{
		"delivery_id": deliveryID,
		"rule_id":     decision.RuleID,
		"event":       string(ev.Event),
		"action":      ev.Action,
		"runs":        runs,
	})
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

	deliveryID := strings.TrimSpace(r.Header.Get(deliveryHeaderName))
	var (
		replayKey   string
		extraKeyArg []string
	)
	if isGitHub {
		if verr := VerifyGitHubSignature([]byte(secret), r.Header.Get(sigHeaderName), rawBody); verr != nil {
			s.recordAudit("", "webhook-"+source, "control.webhook.deny", "deny", "signature_rejected")
			writeControlError(w, http.StatusUnauthorized, "webhook_denied", "webhook signature rejected")
			return
		}
		if deliveryID != "" {
			delivKey, derr := GitHubDeliveryKey(deliveryID)
			if derr != nil {
				writeControlError(w, http.StatusBadRequest, "webhook_denied", "invalid webhook delivery id")
				return
			}
			extraKeyArg = []string{delivKey}
		}
		replayKey = GitHubReplayKey(rawBody)
	} else {
		var verr error
		replayKey, verr = VerifyGenericSignedEnvelope(
			[]byte(secret),
			r.Header.Get(sigHeaderName),
			r.Header.Get("X-OAP-Timestamp"),
			deliveryID,
			rawBody,
			s.now(),
			webhookMaxClockSkew,
		)
		if verr != nil {
			writeControlError(w, http.StatusUnauthorized, "webhook_denied", "webhook signature rejected")
			return
		}
	}

	if serr := s.backstop.Check(rawBody); serr != nil {
		writeControlError(w, http.StatusForbidden, "secret_detected", "webhook payload blocked by secret guard")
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
	triggerID := deliveryID
	if triggerID == "" {
		triggerID = replayKey
	}
	now := s.now()
	_, runs, jobs, records, err := prepareFanOutBatch(s.backstop, FanOutRequest{
		Repos:          repos,
		Mode:           domain.RunModeChore,
		Harness:        payload.Harness,
		Command:        cmd,
		Prompt:         payload.Prompt,
		RequiredLabels: payload.RequiredLabels,
		TriggerSource:  "webhook-" + source,
		TriggerID:      triggerID,
	}, now)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	accepted, err := s.store.CreateWebhookRuns(r.Context(), source, replayKey, now, runs, records, extraKeyArg...)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !accepted {
		writeControlError(w, http.StatusConflict, "webhook_denied", "duplicate webhook delivery rejected")
		return
	}
	for _, job := range jobs {
		_ = s.queue.Enqueue(job)
	}
	s.tryDispatch()
	s.publishSessionUpdated(runs[0].ID, "webhook.triggered")
	s.recordAudit(runs[0].ID, "webhook-"+source, "control.webhook.trigger", "allow", "enqueued")
	writeControlJSON(w, http.StatusAccepted, map[string]any{"delivery_id": triggerID, "runs": runs})
}

func (s *Server) resolvedWorkerLabels(workerID string, advertised map[string]string) map[string]string {
	if len(s.cfg.WorkerLabels) > 0 {
		if policyLabels, ok := s.cfg.WorkerLabels[workerID]; ok {
			return maps.Clone(policyLabels)
		}
		return nil
	}
	return maps.Clone(advertised)
}

func (s *Server) handleWorkerWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(MaxWSFrameBytes)

	s.mu.Lock()
	if s.wsShuttingDown {
		s.mu.Unlock()
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
		return
	}
	s.wsWG.Add(1)
	s.mu.Unlock()
	defer s.wsWG.Done()

	connCtx, connCancel := context.WithCancel(s.baseCtx)
	defer connCancel()

	hbTimeout := s.workerHeartbeatTimeout()
	regCtx, regCancel := context.WithTimeout(connCtx, hbTimeout)
	regRaw, err := readWSText(regCtx, conn)
	regCancel()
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
	if boundID := boundWorkerIDFromContext(r.Context()); boundID != "" && info.ID != boundID {
		_ = conn.Close(websocket.StatusPolicyViolation, "worker identity does not match credential")
		return
	}
	if pairScope, hasPair := pairScopeFromContext(r.Context()); hasPair && pairScope == PairScopeWorker {
		if _, reservedTok := s.cfg.WorkerTokens[info.ID]; reservedTok {
			s.recordAudit("", "pair:worker", "control.worker.id_denied", "deny", "reserved_worker_token_id")
			_ = conn.Close(websocket.StatusPolicyViolation, "paired worker cannot claim reserved worker identity")
			return
		}
		if _, reservedLbl := s.cfg.WorkerLabels[info.ID]; reservedLbl {
			s.recordAudit("", "pair:worker", "control.worker.id_denied", "deny", "reserved_worker_label_id")
			_ = conn.Close(websocket.StatusPolicyViolation, "paired worker cannot claim reserved worker label identity")
			return
		}
	}
	info.Labels = s.resolvedWorkerLabels(info.ID, info.Labels)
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
		info:            info,
		conn:            conn,
		ctx:             connCtx,
		cancel:          connCancel,
		assignedRuns:    make(map[string]string),
		failedEventRuns: make(map[string]bool),
		steerWindow:     make(map[string]*workerSteerWindow),
		workerDraining:  regMsg.Worker.Draining,
	}

	s.workerDrainMu.Lock()
	persistedDraining, serr := s.store.RecordWorkerSeen(connCtx, info.ID, now)
	if serr != nil {
		s.workerDrainMu.Unlock()
		_ = conn.Close(websocket.StatusInternalError, "worker registration failed")
		return
	}
	s.mu.Lock()
	if _, exists := s.workers[info.ID]; exists {
		s.mu.Unlock()
		s.workerDrainMu.Unlock()
		_ = conn.Close(websocket.StatusPolicyViolation, "duplicate active worker id")
		return
	}
	wc.serverDraining = persistedDraining
	wc.syncDrainingInfo()
	s.workers[info.ID] = wc
	s.mu.Unlock()
	s.workerDrainMu.Unlock()

	defer func() {
		s.cleanupDisconnectedWorker(info.ID, wc)
	}()

	claimed := extractClaimedLeaseIDs(regMsg.ActiveLeases)
	if err := s.reconcileWorkerLeases(connCtx, wc, claimed, len(claimed) > 0); err != nil {
		_ = conn.Close(websocket.StatusInternalError, "lease reconciliation failed")
		return
	}

	// Synchronize server drain state BEFORE enabling dispatch whenever the worker is
	// durably draining or raced with an operator drain/undrain toggle during registration.
	// Workers reset cached serverDraining=false at the start of every new WebSocket session,
	// so clean non-draining registrations omit an extra frame for raw-client wire compatibility.
	s.mu.Lock()
	notifyServerDraining := wc.serverDraining
	needDrainSync := notifyServerDraining || wc.drainRev > 0
	var initDrainRev int64
	if needDrainSync {
		wc.drainRev++
		initDrainRev = wc.drainRev
	}
	s.mu.Unlock()
	if needDrainSync {
		if serr := wc.send(connCtx, WSMessage{
			Type:     wsMsgWorkerDrain,
			Draining: &notifyServerDraining,
			DrainRev: initDrainRev,
		}); serr != nil {
			_ = conn.Close(websocket.StatusGoingAway, "drain state synchronization failed")
			return
		}
	}
	s.mu.Lock()
	wc.ready = true
	s.mu.Unlock()
	if s.baseCtx.Err() == nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.tryDispatch()
		}()
	}

	for {
		readCtx, readCancel := context.WithTimeout(connCtx, hbTimeout)
		raw, rerr := readWSText(readCtx, conn)
		readCancel()
		if rerr != nil {
			if errors.Is(rerr, context.DeadlineExceeded) && connCtx.Err() == nil {
				_ = conn.Close(websocket.StatusGoingAway, "worker heartbeat timeout")
			}
			return
		}
		if berr := s.backstop.Check(raw); berr != nil {
			s.handleSecretBlockedWorkerFrame(connCtx, wc, raw)
			continue
		}
		var msg WSMessage
		if uerr := json.Unmarshal(raw, &msg); uerr != nil {
			continue
		}
		s.handleWorkerMessage(connCtx, wc, msg)
	}
}

func extractClaimedLeaseIDs(claims []ActiveLeaseClaim) []string {
	if len(claims) == 0 {
		return nil
	}
	out := make([]string, 0, len(claims))
	for _, c := range claims {
		if lid := strings.TrimSpace(c.LeaseID); lid != "" {
			out = append(out, lid)
		}
	}
	return out
}

func (s *Server) cancelWorkerLeaseTimers(workerID string) {
	s.mu.Lock()
	if h, ok := s.leaseTimerCancel[workerID]; ok {
		h.cancel()
		delete(s.leaseTimerCancel, workerID)
	}
	if h, ok := s.expiryCancel[workerID]; ok {
		h.cancel()
		delete(s.expiryCancel, workerID)
	}
	s.mu.Unlock()
}

func (s *Server) reconcileWorkerLeases(ctx context.Context, wc *workerConn, claimedLeaseIDs []string, sendAck bool) error {
	s.leaseStoreMu.Lock()
	accepted, rejected, requeued, finalizedRunIDs, err := s.store.ResumeWorkerLeases(ctx, wc.info.ID, claimedLeaseIDs, time.Time{}, s.now())
	if err == nil {
		// Cancel superseded disconnect expiry retries / reaper timers strictly before releasing
		// leaseStoreMu so an in-flight retry cannot re-arm freshly resumed leases.
		s.cancelWorkerLeaseTimers(wc.info.ID)
	}
	s.leaseStoreMu.Unlock()
	if err != nil {
		return err
	}

	acceptedIDs := make([]string, 0, len(accepted))
	if len(accepted) > 0 {
		s.mu.Lock()
		for _, job := range accepted {
			wc.assignedRuns[job.RunID] = job.LeaseID
			acceptedIDs = append(acceptedIDs, job.LeaseID)
		}
		wc.info.ActiveRuns = len(wc.assignedRuns)
		s.mu.Unlock()
	}
	for _, rec := range requeued {
		_ = s.queue.EnqueueIdempotent(recordToQueuedJob(rec))
	}
	for _, runID := range finalizedRunIDs {
		s.pruneEventSeq(runID)
		s.notifySSE(runID)
		s.publishSessionUpdated(runID, "lease.finalized")
		s.notifyCancelWaiters(runID)
	}
	if sendAck {
		if serr := wc.send(ctx, WSMessage{
			Type: wsMsgLeaseResumeAck,
			ResumeAck: &LeaseResumeAck{
				Accepted: acceptedIDs,
				Rejected: rejected,
			},
		}); serr != nil {
			return serr
		}
	}
	// Replay unacknowledged steers through the bounded ack-driven window before exposing
	// s.runWorker so live handleSteerRun traffic stays strictly ordered and never overflows steerCh.
	for _, job := range accepted {
		s.steerMu.Lock()
		s.mu.Lock()
		stillAssigned := !wc.closing && s.workers[wc.info.ID] == wc && wc.assignedRuns[job.RunID] == job.LeaseID
		s.mu.Unlock()
		if !stillAssigned {
			s.steerMu.Unlock()
			continue
		}
		afterSeq, gerr := s.store.GetLeasedDeliveredSteerSeq(ctx, job.RunID, wc.info.ID, job.LeaseID)
		if gerr != nil {
			s.steerMu.Unlock()
			return gerr
		}
		wc.steerWindow[job.RunID] = newWorkerSteerWindow(afterSeq)
		if perr := s.pumpWorkerSteersLocked(ctx, wc, job.RunID, job.LeaseID); perr != nil {
			s.steerMu.Unlock()
			return perr
		}
		s.mu.Lock()
		if !wc.closing && s.workers[wc.info.ID] == wc && wc.assignedRuns[job.RunID] == job.LeaseID {
			s.runWorker[job.RunID] = wc.info.ID
		} else {
			delete(wc.steerWindow, job.RunID)
		}
		s.mu.Unlock()
		s.steerMu.Unlock()
	}
	return nil
}

// pumpWorkerSteersLocked sends pending steers for (runID, leaseID) in strict Seq order while
// bounding exact in-flight unacknowledged sequences to maxInFlightSteersPerRun so the worker's
// steerCh can never overflow and reconnect watermark jumps never create phantom credit.
// Caller MUST hold s.steerMu.
func (s *Server) pumpWorkerSteersLocked(ctx context.Context, wc *workerConn, runID, leaseID string) error {
	win := wc.steerWindow[runID]
	if win == nil {
		win = newWorkerSteerWindow(0)
		wc.steerWindow[runID] = win
	}
	if len(win.inFlight) >= maxInFlightSteersPerRun {
		return nil
	}
	budget := maxInFlightSteersPerRun - len(win.inFlight)
	pending, err := s.store.ListSteer(ctx, runID, win.sentSeq)
	if err != nil {
		return err
	}
	if len(pending) > budget {
		pending = pending[:budget]
	}
	for i := range pending {
		stMsg := pending[i]
		if serr := wc.send(ctx, WSMessage{Type: wsMsgJobSteer, LeaseID: leaseID, Steer: &stMsg}); serr != nil {
			return serr
		}
		win.sentSeq = stMsg.Seq
		win.inFlight[stMsg.Seq] = struct{}{}
	}
	return nil
}

func (s *Server) handleSecretBlockedWorkerFrame(ctx context.Context, wc *workerConn, raw []byte) {
	// Parse strictly structural routing identifiers; never read, log, or echo untrusted payloads.
	var meta struct {
		Type    string `json:"type"`
		RunID   string `json:"run_id"`
		LeaseID string `json:"lease_id"`
		Event   *struct {
			RunID string `json:"run_id"`
		} `json:"event"`
		Result *struct {
			RunID   string `json:"run_id"`
			LeaseID string `json:"lease_id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &meta)
	runID := strings.TrimSpace(meta.RunID)
	if runID == "" && meta.Result != nil {
		runID = strings.TrimSpace(meta.Result.RunID)
	}
	if runID == "" && meta.Event != nil {
		runID = strings.TrimSpace(meta.Event.RunID)
	}
	leaseID := strings.TrimSpace(meta.LeaseID)
	if leaseID == "" && meta.Result != nil {
		leaseID = strings.TrimSpace(meta.Result.LeaseID)
	}
	if _, err := domain.NewRunID(runID); err != nil {
		s.recordAudit("", wc.info.ID, "control.worker.secret_blocked", "deny", "unattributed_frame")
		return
	}

	s.mu.Lock()
	heldLease, assigned := wc.assignedRuns[runID]
	s.mu.Unlock()
	if !assigned || heldLease == "" || heldLease == "reserving" || (leaseID != "" && leaseID != heldLease) {
		s.recordAudit(runID, wc.info.ID, "control.worker.secret_blocked", "deny", "unowned_lease")
		return
	}
	s.blockLeasedWorkerRun(ctx, wc, runID, heldLease, "worker output blocked by host secret guard", "secret_detected")
}

func (s *Server) handleWorkerMessage(ctx context.Context, wc *workerConn, msg WSMessage) {
	switch msg.Type {
	case wsMsgHeartbeat:
		if msg.Worker == nil {
			return
		}
		s.mu.Lock()
		wc.info.LastHeartbeatAt = s.now()
		if len(s.cfg.WorkerLabels) > 0 {
			wc.info.Labels = s.resolvedWorkerLabels(wc.info.ID, nil)
		} else if msg.Worker.Labels != nil {
			wc.info.Labels = maps.Clone(msg.Worker.Labels)
		}
		if msg.Worker.MaxConcurrent > 0 {
			wc.info.MaxConcurrent = msg.Worker.MaxConcurrent
		}
		if msg.Worker.Draining {
			wc.workerDraining = true
		}
		wc.syncDrainingInfo()
		canDispatch := !wc.info.Draining
		s.mu.Unlock()
		if canDispatch {
			s.tryDispatch()
		}

	case wsMsgWorkerDrain:
		draining := true
		if msg.Draining != nil {
			draining = *msg.Draining
		}
		s.mu.Lock()
		wc.workerDraining = draining
		wc.syncDrainingInfo()
		canDispatch := !wc.info.Draining
		s.mu.Unlock()
		if canDispatch {
			s.tryDispatch()
		}

	case wsMsgJobReject:
		runID := strings.TrimSpace(msg.RunID)
		leaseID := strings.TrimSpace(msg.LeaseID)
		if runID == "" || leaseID == "" {
			return
		}
		s.mu.Lock()
		heldLease := wc.assignedRuns[runID]
		s.mu.Unlock()
		if heldLease == "" || heldLease != leaseID {
			return
		}
		// Retain assignment ownership until durable lease release succeeds so a transient
		// SQLite error cannot strand the job with lease_expires_at_ns=0; close the socket
		// on failure so disconnect cleanup arms lease expiry recovery.
		if err := s.releaseDispatchedLease(runID, wc.info.ID, leaseID); err != nil {
			wc.close(websocket.StatusTryAgainLater, "transient reject lease release failure")
			return
		}
		s.steerMu.Lock()
		s.mu.Lock()
		if wc.assignedRuns[runID] == leaseID {
			delete(wc.assignedRuns, runID)
			wc.info.ActiveRuns = len(wc.assignedRuns)
			if s.runWorker[runID] == wc.info.ID {
				delete(s.runWorker, runID)
			}
			delete(wc.failedEventRuns, runID)
			delete(wc.steerWindow, runID)
		}
		s.mu.Unlock()
		s.steerMu.Unlock()
		s.tryDispatch()

	case wsMsgJobStart:
		if strings.TrimSpace(msg.RunID) == "" || strings.TrimSpace(msg.LeaseID) == "" {
			return
		}
		s.mu.Lock()
		heldLease := wc.assignedRuns[msg.RunID]
		s.mu.Unlock()
		if heldLease == "" || heldLease != msg.LeaseID {
			return
		}
		if err := s.store.MarkLeasedRunRunning(ctx, msg.RunID, wc.info.ID, msg.LeaseID, s.now()); err != nil {
			if isTransientStoreError(err) {
				wc.close(websocket.StatusTryAgainLater, "transient start persistence failure")
				return
			}
			_ = wc.send(ctx, WSMessage{Type: wsMsgJobCancel, RunID: msg.RunID, LeaseID: msg.LeaseID})
			return
		}
		_ = wc.send(ctx, WSMessage{
			Type:    wsMsgJobAck,
			LeaseID: msg.LeaseID,
			Ack:     &JobAck{RunID: msg.RunID, LeaseID: msg.LeaseID, StartAcked: true},
		})
		s.notifySSE(msg.RunID)
		s.publishSessionUpdated(msg.RunID, "run.started")

	case wsMsgJobAck:
		if msg.Ack == nil || (msg.Ack.SteerSeq <= 0 && msg.Ack.SteerDoneSeq <= 0) {
			return
		}
		leaseID := strings.TrimSpace(msg.Ack.LeaseID)
		if leaseID == "" {
			leaseID = strings.TrimSpace(msg.LeaseID)
		}
		s.mu.Lock()
		heldLease := wc.assignedRuns[msg.Ack.RunID]
		s.mu.Unlock()
		if leaseID == "" || heldLease != leaseID {
			return
		}
		if msg.Ack.SteerSeq > 0 {
			if err := s.store.AckWorkerSteer(ctx, msg.Ack.RunID, wc.info.ID, leaseID, msg.Ack.SteerSeq); err != nil {
				if isTransientStoreError(err) {
					wc.close(websocket.StatusTryAgainLater, "transient steer ack persistence failure")
				}
				return
			}
		}
		s.steerMu.Lock()
		s.mu.Lock()
		stillAssigned := !wc.closing && s.workers[wc.info.ID] == wc && wc.assignedRuns[msg.Ack.RunID] == leaseID
		s.mu.Unlock()
		var perr error
		if stillAssigned {
			win := wc.steerWindow[msg.Ack.RunID]
			if win == nil {
				win = newWorkerSteerWindow(0)
				wc.steerWindow[msg.Ack.RunID] = win
			}
			if msg.Ack.SteerSeq > 0 {
				for seq := range win.inFlight {
					if seq <= msg.Ack.SteerSeq {
						delete(win.inFlight, seq)
					}
				}
				if msg.Ack.SteerSeq > win.sentSeq {
					win.sentSeq = msg.Ack.SteerSeq
				}
			}
			if msg.Ack.SteerDoneSeq > 0 {
				delete(win.inFlight, msg.Ack.SteerDoneSeq)
			}
			perr = s.pumpWorkerSteersLocked(ctx, wc, msg.Ack.RunID, leaseID)
		}
		s.steerMu.Unlock()
		if perr != nil {
			wc.close(websocket.StatusTryAgainLater, "steer pump failed")
		}

	case wsMsgJobEvent:
		if msg.Event == nil {
			return
		}
		ev := *msg.Event
		leaseID := strings.TrimSpace(msg.LeaseID)
		s.mu.Lock()
		heldLease := wc.assignedRuns[ev.RunID]
		s.mu.Unlock()
		if leaseID == "" || heldLease != leaseID {
			return
		}
		if strings.TrimSpace(ev.ID) == "" {
			id, err := randomHexID("ev-")
			if err != nil {
				return
			}
			ev.ID = id
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = s.now()
		}
		s.steerMu.Lock()
		s.beginRunEventWrite(ev.RunID)
		priorFailed := wc.failedEventRuns[ev.RunID]
		var (
			applied bool
			err     error
		)
		if !priorFailed {
			applied, err = s.store.AppendWorkerEventDedup(ctx, ev.RunID, wc.info.ID, leaseID, msg.EventSeq, ev)
			if err == nil && applied {
				delete(s.eventSeq, ev.RunID)
			}
		}
		if err != nil && !errors.Is(err, security.ErrUnauthorized) && !isSecurityRejectionError(err) {
			wc.failedEventRuns[ev.RunID] = true
		}
		doneWrite := s.endRunEventWrite(ev.RunID)
		s.steerMu.Unlock()
		if doneWrite {
			s.notifySSE(ev.RunID)
		}
		if priorFailed {
			return
		}
		if err != nil {
			if isSecurityRejectionError(err) {
				s.blockLeasedWorkerRun(ctx, wc, ev.RunID, leaseID, "worker event blocked by host security guard", "event_security_blocked")
				return
			}
			if !errors.Is(err, security.ErrUnauthorized) {
				wc.close(websocket.StatusTryAgainLater, "transient event persistence failure")
			}
			return
		}
		if applied {
			s.notifySSE(ev.RunID)
		}
		if msg.EventSeq > 0 {
			_ = wc.send(ctx, WSMessage{
				Type:    wsMsgJobAck,
				LeaseID: leaseID,
				Ack:     &JobAck{RunID: ev.RunID, LeaseID: leaseID, EventSeq: msg.EventSeq},
			})
		}

	case wsMsgJobResult:
		if msg.Result == nil {
			return
		}
		res := *msg.Result
		leaseID := strings.TrimSpace(res.LeaseID)
		if leaseID == "" {
			leaseID = strings.TrimSpace(msg.LeaseID)
		}
		s.mu.Lock()
		heldLease, assigned := wc.assignedRuns[res.RunID]
		s.mu.Unlock()
		if !assigned || leaseID == "" || heldLease != leaseID {
			return
		}

		finishedAt := res.FinishedAt
		if finishedAt.IsZero() {
			finishedAt = s.now()
		} else {
			finishedAt = finishedAt.UTC()
		}
		finalStatus := res.Status
		if !finalStatus.IsTerminal() {
			finalStatus = domain.RunStatusFailed
		}
		summary := res.Summary
		diff := res.DiffPatch
		if finalStatus == domain.RunStatusBlocked {
			diff = nil
		} else if len(diff) > store.MaxDiffBytes {
			finalStatus = domain.RunStatusFailed
			res.ExitCode = 1
			summary = "diff patch exceeds size limit"
			diff = nil
		}

		var usageArg *domain.UsageSummary
		if res.Usage != nil && !res.Usage.IsEmpty() {
			usageArg = res.Usage
		}
		var snapArg *domain.RunSnapshot
		if res.Snapshot != nil && res.Snapshot.RunID == res.RunID {
			snapArg = res.Snapshot
		}

		s.beginRunFinalization(res.RunID)
		finalizing := true
		defer func() {
			if finalizing {
				s.endRunFinalization(res.RunID)
			}
		}()

		cerr := s.store.CompleteLeasedJob(ctx, res.RunID, wc.info.ID, leaseID, finalStatus, res.ExitCode, summary, diff, usageArg, snapArg, finishedAt)
		committed := cerr == nil
		leaseGone := errors.Is(cerr, security.ErrUnauthorized)
		if cerr != nil && !leaseGone {
			if isTransientStoreError(cerr) {
				// Preserve worker assignment and omit ResultAcked so the worker keeps
				// its buffered result/diff/snapshot/usage and retries cleanly after reconnecting.
				wc.close(websocket.StatusTryAgainLater, "transient result persistence failure")
				return
			}
			fallbackStatus := domain.RunStatusFailed
			if isSecurityRejectionError(cerr) {
				fallbackStatus = domain.RunStatusBlocked
			}
			fbErr := s.store.CompleteLeasedJob(ctx, res.RunID, wc.info.ID, leaseID, fallbackStatus, 1, "artifact persistence failed or blocked", nil, nil, nil, finishedAt)
			switch {
			case fbErr == nil:
				committed = true
			case errors.Is(fbErr, security.ErrUnauthorized):
				// Lease already closed or expired; still ack so worker stops retrying.
			default:
				wc.close(websocket.StatusTryAgainLater, "transient fallback persistence failure")
				return
			}
		}

		if committed && s.telemetry != nil {
			if completedRun, found, gerr := s.store.GetRun(ctx, res.RunID); gerr == nil && found {
				verdict := domain.VerdictFail
				if completedRun.Status == domain.RunStatusSucceeded {
					verdict = domain.VerdictPass
				}
				var (
					prov   string
					model  string
					inTok  int64
					outTok int64
				)
				if completedRun.Usage != nil {
					if len(completedRun.Usage.Providers) > 0 {
						prov = completedRun.Usage.Providers[0]
					}
					model = completedRun.Usage.LastModel
					inTok = completedRun.Usage.InputTokens
					outTok = completedRun.Usage.OutputTokens
				}
				s.telemetry.RecordSpan(telemetry.GenAIRunSpan(completedRun, telemetry.NewTraceID(), "", prov, model, inTok, outTok, "", "", verdict, nil))
			}
		}

		// Acquire steerMu before mu (matching global lock order) so any in-flight steer
		// or initial tryDispatch replay completes before clearing assignment and lowering
		// the finalization barrier.
		s.steerMu.Lock()
		delete(wc.failedEventRuns, res.RunID)
		delete(wc.steerWindow, res.RunID)
		delete(s.eventSeq, res.RunID)
		s.mu.Lock()
		if wc.assignedRuns[res.RunID] == leaseID {
			delete(wc.assignedRuns, res.RunID)
			wc.info.ActiveRuns = len(wc.assignedRuns)
		}
		if s.runWorker[res.RunID] == wc.info.ID {
			delete(s.runWorker, res.RunID)
		}
		s.endRunFinalizationLocked(res.RunID)
		finalizing = false
		s.mu.Unlock()
		s.steerMu.Unlock()
		s.notifySSE(res.RunID)
		s.publishSessionUpdated(res.RunID, "run.finished")

		_ = wc.send(ctx, WSMessage{
			Type:    wsMsgJobAck,
			LeaseID: leaseID,
			Ack:     &JobAck{RunID: res.RunID, LeaseID: leaseID, ResultAcked: true},
		})
		s.notifyCancelWaiters(res.RunID)
		s.tryDispatch()
	}
}

func isSecurityRejectionError(err error) bool {
	return errors.Is(err, security.ErrSecretDetected) ||
		errors.Is(err, security.ErrCanaryLeak) ||
		errors.Is(err, security.ErrPathDenied) ||
		errors.Is(err, security.ErrSymlinkEscape)
}

func isTransientStoreError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var be *security.BoundaryError
	if errors.As(err, &be) {
		return be.Code() == "store_write_failed" || be.Code() == "store_read_failed"
	}
	return false
}

func (s *Server) blockLeasedWorkerRun(ctx context.Context, wc *workerConn, runID, leaseID, summary, auditReason string) {
	s.beginRunFinalization(runID)
	finalizing := true
	defer func() {
		if finalizing {
			s.endRunFinalization(runID)
		}
	}()
	if err := s.store.BlockLeasedRun(ctx, runID, wc.info.ID, leaseID, summary, s.now()); err != nil && !errors.Is(err, security.ErrUnauthorized) {
		wc.close(websocket.StatusTryAgainLater, "transient block persistence failure")
		return
	}
	s.steerMu.Lock()
	delete(wc.failedEventRuns, runID)
	delete(wc.steerWindow, runID)
	delete(s.eventSeq, runID)
	s.mu.Lock()
	if wc.assignedRuns[runID] == leaseID {
		delete(wc.assignedRuns, runID)
		wc.info.ActiveRuns = len(wc.assignedRuns)
	}
	if s.runWorker[runID] == wc.info.ID {
		delete(s.runWorker, runID)
	}
	s.endRunFinalizationLocked(runID)
	finalizing = false
	s.mu.Unlock()
	s.steerMu.Unlock()
	s.notifySSE(runID)
	s.publishSessionUpdated(runID, "run.blocked")
	s.recordAudit(runID, wc.info.ID, "control.worker.secret_blocked", "deny", auditReason)
	_ = wc.send(ctx, WSMessage{Type: wsMsgJobCancel, RunID: runID, LeaseID: leaseID})
	_ = wc.send(ctx, WSMessage{
		Type:    wsMsgJobAck,
		LeaseID: leaseID,
		Ack:     &JobAck{RunID: runID, LeaseID: leaseID, ResultAcked: true},
	})
	s.notifyCancelWaiters(runID)
	s.tryDispatch()
}

func (s *Server) cleanupDisconnectedWorker(workerID string, wc *workerConn) {
	// Mark closing while keeping wc registered so SetWorkerLeasesExpiry strictly
	// happens-before any reconnect registration for the same workerID.
	s.mu.Lock()
	wc.closing = true
	leaseIDs := make([]string, 0, len(wc.assignedRuns))
	runIDs := make([]string, 0, len(wc.assignedRuns))
	for runID, leaseID := range wc.assignedRuns {
		runIDs = append(runIDs, runID)
		if leaseID != "" && leaseID != "reserving" {
			leaseIDs = append(leaseIDs, leaseID)
		}
	}
	s.mu.Unlock()
	wc.cancel()

	grace := s.workerLeaseGrace()
	var armErr error
	expiresAt := s.now().Add(grace)
	if len(leaseIDs) > 0 {
		armErr = s.store.SetWorkerLeasesExpiry(context.Background(), workerID, leaseIDs, expiresAt)
	}

	s.mu.Lock()
	if cur, ok := s.workers[workerID]; ok && cur == wc {
		delete(s.workers, workerID)
	}
	for _, runID := range runIDs {
		if s.runWorker[runID] == workerID {
			delete(s.runWorker, runID)
		}
	}
	if len(leaseIDs) > 0 && s.baseCtx.Err() == nil {
		if armErr != nil {
			// Retry failed lease-expiry arming asynchronously until durable or superseded by reconnect.
			if prev, ok := s.expiryCancel[workerID]; ok {
				prev.cancel()
			}
			retryCtx, retryCancel := context.WithCancel(s.baseCtx)
			retryHandle := &workerTimerHandle{cancel: retryCancel}
			s.expiryCancel[workerID] = retryHandle
			leasesCopy := append([]string(nil), leaseIDs...)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() {
					retryCancel()
					s.mu.Lock()
					if s.expiryCancel[workerID] == retryHandle {
						delete(s.expiryCancel, workerID)
					}
					s.mu.Unlock()
				}()
				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-retryCtx.Done():
						return
					case <-ticker.C:
						s.leaseStoreMu.Lock()
						if retryCtx.Err() != nil {
							s.leaseStoreMu.Unlock()
							return
						}
						err := s.store.SetWorkerLeasesExpiry(retryCtx, workerID, leasesCopy, expiresAt)
						s.leaseStoreMu.Unlock()
						if err == nil {
							s.reapExpiredLeases()
							return
						}
					}
				}
			}()
		}
		if prev, ok := s.leaseTimerCancel[workerID]; ok {
			prev.cancel()
		}
		reapCtx, reapCancel := context.WithCancel(s.baseCtx)
		reapHandle := &workerTimerHandle{cancel: reapCancel}
		s.leaseTimerCancel[workerID] = reapHandle
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				reapCancel()
				s.mu.Lock()
				if s.leaseTimerCancel[workerID] == reapHandle {
					delete(s.leaseTimerCancel, workerID)
				}
				s.mu.Unlock()
			}()
			timer := time.NewTimer(grace + 15*time.Millisecond)
			defer timer.Stop()
			select {
			case <-reapCtx.Done():
				return
			case <-timer.C:
				if s.baseCtx.Err() != nil {
					return
				}
				s.reapExpiredLeases()
			}
		}()
	}
	s.mu.Unlock()
}

func (s *Server) reapExpiredLeases() {
	if s.baseCtx.Err() != nil {
		return
	}
	requeued, expiredRunIDs, err := s.store.ExpireStaleLeases(s.baseCtx, s.now())
	if err != nil {
		return
	}
	for _, rec := range requeued {
		_ = s.queue.EnqueueIdempotent(recordToQueuedJob(rec))
	}
	for _, runID := range expiredRunIDs {
		s.pruneEventSeq(runID)
		s.notifySSE(runID)
		s.publishSessionUpdated(runID, "lease.expired")
		s.notifyCancelWaiters(runID)
	}
	if len(requeued) > 0 {
		s.publishSessionUpdated(requeued[0].RunID, "lease.requeued")
		s.tryDispatch()
	}
}

func (s *Server) releaseDispatchedLease(runID, workerID, leaseID string) error {
	released, rok, rerr := s.store.ReleaseJobLease(context.Background(), runID, workerID, leaseID, s.now())
	if rerr != nil {
		return rerr
	}
	if rok {
		_ = s.queue.Enqueue(recordToQueuedJob(released))
		s.publishSessionUpdated(runID, "lease.released")
		return nil
	}
	// ReleaseJobLease returns rok=false without error when cancel_requested finalized the run
	// as cancelled (or the run already reached a terminal state); wake SSE & cancel waiters
	// directly without depending on a follow-up GetRun lookup.
	s.pruneEventSeq(runID)
	s.notifySSE(runID)
	s.publishSessionUpdated(runID, "lease.released")
	s.notifyCancelWaiters(runID)
	return nil
}

func (s *Server) recoverFailedDispatchLease(wc *workerConn, runID, workerID, leaseID string, closeOnErr bool) {
	if rerr := s.releaseDispatchedLease(runID, workerID, leaseID); rerr == nil {
		s.mu.Lock()
		if cur, exists := wc.assignedRuns[runID]; exists && cur == leaseID {
			delete(wc.assignedRuns, runID)
			wc.info.ActiveRuns = len(wc.assignedRuns)
		}
		if s.runWorker[runID] == workerID {
			delete(s.runWorker, runID)
		}
		s.mu.Unlock()
		return
	}
	if closeOnErr {
		wc.close(websocket.StatusTryAgainLater, "transient dispatch recovery failure")
	}
	// Retry release asynchronously under s.wg until durable or server shutdown so transient
	// SQLite failures can never strand a lease with lease_expires_at_ns=0.
	if s.baseCtx.Err() != nil {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.baseCtx.Done():
				return
			case <-ticker.C:
				if rerr := s.releaseDispatchedLease(runID, workerID, leaseID); rerr == nil {
					s.mu.Lock()
					if cur, exists := wc.assignedRuns[runID]; exists && cur == leaseID {
						delete(wc.assignedRuns, runID)
						wc.info.ActiveRuns = len(wc.assignedRuns)
					}
					if s.runWorker[runID] == workerID {
						delete(s.runWorker, runID)
					}
					s.mu.Unlock()
					s.tryDispatch()
					return
				}
			}
		}
	}()
}

func (s *Server) tryDispatch() {
	type dispatchCandidate struct {
		wc  *workerConn
		job QueuedJob
	}
	var candidates []dispatchCandidate

	s.mu.Lock()
	workerIDs := make([]string, 0, len(s.workers))
	for id := range s.workers {
		workerIDs = append(workerIDs, id)
	}
	sort.Strings(workerIDs)

	for _, id := range workerIDs {
		wc := s.workers[id]
		if !wc.ready || wc.closing || wc.info.Draining {
			continue
		}
		for len(wc.assignedRuns) < wc.info.MaxConcurrent {
			job, ok := s.queue.DequeueFor(wc.info)
			if !ok {
				break
			}
			wc.assignedRuns[job.RunID] = "reserving"
			wc.info.ActiveRuns = len(wc.assignedRuns)
			candidates = append(candidates, dispatchCandidate{wc: wc, job: job})
		}
	}
	s.mu.Unlock()

	for _, cand := range candidates {
		unreserve := func(requeue bool) {
			s.mu.Lock()
			if cur, ok := cand.wc.assignedRuns[cand.job.RunID]; ok && cur == "reserving" {
				delete(cand.wc.assignedRuns, cand.job.RunID)
				cand.wc.info.ActiveRuns = len(cand.wc.assignedRuns)
			}
			s.mu.Unlock()
			if requeue {
				_ = s.queue.Enqueue(cand.job)
			}
		}

		leaseID, err := randomHexID("lease-")
		if err != nil {
			unreserve(true)
			continue
		}
		_, ok, lerr := s.store.LeaseQueuedJob(s.baseCtx, cand.job.RunID, cand.wc.info.ID, leaseID, s.now())
		if lerr != nil {
			unreserve(true)
			continue
		}
		if !ok {
			unreserve(false)
			continue
		}

		s.mu.Lock()
		curWC := s.workers[cand.wc.info.ID]
		if curWC != cand.wc || cand.wc.closing || cand.wc.info.Draining {
			// Replace the "reserving" placeholder with the concrete leaseID until durable release
			// succeeds so disconnect cleanup and retry recovery retain full lease ownership.
			cand.wc.assignedRuns[cand.job.RunID] = leaseID
			cand.wc.info.ActiveRuns = len(cand.wc.assignedRuns)
			s.mu.Unlock()
			s.recoverFailedDispatchLease(cand.wc, cand.job.RunID, cand.wc.info.ID, leaseID, false)
			continue
		}
		cand.wc.assignedRuns[cand.job.RunID] = leaseID
		cand.wc.info.ActiveRuns = len(cand.wc.assignedRuns)
		s.mu.Unlock()

		cand.job.LeaseID = leaseID
		if err := cand.wc.send(cand.wc.ctx, WSMessage{Type: wsMsgJobAssign, LeaseID: leaseID, Job: &cand.job}); err != nil {
			s.recoverFailedDispatchLease(cand.wc, cand.job.RunID, cand.wc.info.ID, leaseID, true)
			continue
		}

		// Replay pre-assignment offline steers through the bounded ack-driven window before exposing s.runWorker.
		s.steerMu.Lock()
		s.mu.Lock()
		stillAssigned := !cand.wc.closing && s.workers[cand.wc.info.ID] == cand.wc && cand.wc.assignedRuns[cand.job.RunID] == leaseID
		s.mu.Unlock()
		if !stillAssigned {
			s.steerMu.Unlock()
			continue
		}
		cand.wc.steerWindow[cand.job.RunID] = newWorkerSteerWindow(0)
		replayOK := s.pumpWorkerSteersLocked(cand.wc.ctx, cand.wc, cand.job.RunID, leaseID) == nil
		if replayOK {
			s.mu.Lock()
			if !cand.wc.closing && s.workers[cand.wc.info.ID] == cand.wc && cand.wc.assignedRuns[cand.job.RunID] == leaseID {
				s.runWorker[cand.job.RunID] = cand.wc.info.ID
			} else {
				delete(cand.wc.steerWindow, cand.job.RunID)
			}
			s.mu.Unlock()
		}
		s.steerMu.Unlock()
		if !replayOK {
			cand.wc.close(websocket.StatusTryAgainLater, "initial steer replay failed")
		}
	}
}

func (s *Server) appendSequentialEventLocked(ctx context.Context, ev domain.Event) error {
	maxSeq, ok := s.eventSeq[ev.RunID]
	if !ok {
		evs, err := s.store.ListEvents(ctx, ev.RunID, 0)
		if err != nil {
			return err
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
			return err
		}
		ev.ID = id
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = s.now()
	}
	if err := s.store.AppendEvent(ctx, ev); err != nil {
		return err
	}
	s.eventSeq[ev.RunID] = ev.Seq
	return nil
}

func (s *Server) beginRunFinalization(runID string) {
	s.mu.Lock()
	s.finalizingRuns[runID]++
	s.mu.Unlock()
}

func (s *Server) endRunFinalizationLocked(runID string) bool {
	if n := s.finalizingRuns[runID]; n <= 1 {
		delete(s.finalizingRuns, runID)
		return true
	}
	s.finalizingRuns[runID]--
	return false
}

func (s *Server) endRunFinalization(runID string) {
	s.mu.Lock()
	done := s.endRunFinalizationLocked(runID)
	s.mu.Unlock()
	if done {
		s.notifySSE(runID)
	}
}

func (s *Server) beginRunEventWrite(runID string) {
	s.mu.Lock()
	s.eventWriters[runID]++
	s.mu.Unlock()
}

func (s *Server) endRunEventWrite(runID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.eventWriters[runID]; n <= 1 {
		delete(s.eventWriters, runID)
		return true
	}
	s.eventWriters[runID]--
	return false
}

func (s *Server) isRunSettling(runID string) bool {
	s.mu.Lock()
	active := s.finalizingRuns[runID] > 0 || s.eventWriters[runID] > 0
	s.mu.Unlock()
	return active
}

func (s *Server) waitForRunEventsSettled(ctx context.Context, runID string) bool {
	if !s.isRunSettling(runID) {
		return true
	}
	wakeCh := s.subscribeSSEWake(runID)
	defer s.unsubscribeSSEWake(runID, wakeCh)
	for s.isRunSettling(runID) {
		select {
		case <-wakeCh:
		case <-ctx.Done():
			return false
		case <-s.baseCtx.Done():
			return false
		}
	}
	return true
}

func (s *Server) subscribeSSEWake(runID string) chan struct{} {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if s.sseWake[runID] == nil {
		s.sseWake[runID] = make(map[chan struct{}]struct{})
	}
	s.sseWake[runID][ch] = struct{}{}
	s.mu.Unlock()
	if s.sseHub != nil {
		s.sseHub.signalSubscriberAdded()
	}
	return ch
}

func (s *Server) sseWakeCount() int {
	s.mu.Lock()
	total := 0
	for _, subs := range s.sseWake {
		total += len(subs)
	}
	s.mu.Unlock()
	return total
}

func (s *Server) unsubscribeSSEWake(runID string, ch chan struct{}) {
	s.mu.Lock()
	if subs, ok := s.sseWake[runID]; ok {
		delete(subs, ch)
		if len(subs) == 0 {
			delete(s.sseWake, runID)
		}
	}
	s.mu.Unlock()
}

func (s *Server) notifySSE(runID string) {
	s.mu.Lock()
	for ch := range s.sseWake[runID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
}

func (s *Server) notifyAllSSE() {
	s.mu.Lock()
	for _, subs := range s.sseWake {
		for ch := range subs {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
	s.mu.Unlock()
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func hasProxyForwardingHeaders(r *http.Request) bool {
	for _, hdr := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return true
		}
	}
	return false
}

func (s *Server) handleSystemShutdown(w http.ResponseWriter, r *http.Request) {
	actor := auditActorForRequest(r)
	if !s.cfg.AllowLocalShutdown {
		s.recordAudit("", actor, "control.system.shutdown", "deny", "disabled")
		writeControlError(w, http.StatusForbidden, "shutdown_disabled", "local shutdown endpoint is disabled")
		return
	}
	if _, hasPairScope := pairScopeFromContext(r.Context()); hasPairScope {
		s.recordAudit("", actor, "control.system.shutdown", "deny", "pair_bridge_rejected")
		writeControlError(w, http.StatusForbidden, "forbidden", "shutdown requires direct loopback operator request")
		return
	}
	if hasProxyForwardingHeaders(r) || !isLoopbackRemoteAddr(r.RemoteAddr) {
		s.recordAudit("", actor, "control.system.shutdown", "deny", "non_loopback_or_proxied")
		writeControlError(w, http.StatusForbidden, "forbidden", "shutdown is restricted to direct loopback requests")
		return
	}

	s.recordAudit("", actor, "control.system.shutdown", "allow", "loopback_requested")
	writeControlJSON(w, http.StatusAccepted, map[string]any{
		"status": "shutting_down",
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	shutdownParent := context.WithoutCancel(r.Context())
	go func(parent context.Context) {
		shutCtx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		_ = s.Shutdown(shutCtx)
	}(shutdownParent)
}

func (s *Server) registerCancelWaiter(runID string) chan struct{} {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if s.cancelWaiters[runID] == nil {
		s.cancelWaiters[runID] = make(map[chan struct{}]struct{})
	}
	s.cancelWaiters[runID][ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

func (s *Server) unregisterCancelWaiter(runID string, ch chan struct{}) {
	s.mu.Lock()
	if waiters, ok := s.cancelWaiters[runID]; ok {
		delete(waiters, ch)
		if len(waiters) == 0 {
			delete(s.cancelWaiters, runID)
		}
	}
	s.mu.Unlock()
}

func (s *Server) notifyCancelWaiters(runID string) {
	s.mu.Lock()
	for ch := range s.cancelWaiters[runID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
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
	case errors.Is(err, security.ErrCanaryLeak):
		writeControlError(w, http.StatusForbidden, "canary_leak", "request blocked by host canary guard")
	case errors.Is(err, security.ErrSymlinkEscape):
		writeControlError(w, http.StatusForbidden, "symlink_escape", "path blocked by symlink confinement guard")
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
