package control

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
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
)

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
	Executor          JobExecutor
	Backstop          *security.SecretBackstop
	HTTPClient        *http.Client
}

type activeWorkerJob struct {
	leaseID string
	cancel  context.CancelFunc
	steerCh chan domain.SteerMessage
}

// Worker connects outbound over WebSocket to ServerURL, executes jobs concurrently,
// streams events & verified diffs back to the server, and relays incoming steer commands.
type Worker struct {
	cfg      WorkerConfig
	wsURL    string
	backstop *security.SecretBackstop
	sem      chan struct{}

	mu              sync.Mutex
	activeJobs      map[string]activeWorkerJob
	cancelledLeases map[string]time.Time
}

// NewWorker validates cfg and constructs an outbound-only Worker (never listens on any port).
func NewWorker(cfg WorkerConfig) (*Worker, error) {
	if _, err := domain.NewWorkerID(cfg.ID); err != nil {
		return nil, security.InvalidInputError("invalid worker id")
	}
	wsURL, err := normalizeWorkerWSURL(cfg.ServerURL)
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
	if cfg.Executor == nil {
		return nil, security.InvalidInputError("worker job executor must not be nil")
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	return &Worker{
		cfg:             cfg,
		wsURL:           wsURL,
		backstop:        backstop,
		sem:             make(chan struct{}, cfg.MaxConcurrent),
		activeJobs:      make(map[string]activeWorkerJob),
		cancelledLeases: make(map[string]time.Time),
	}, nil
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

func normalizeWorkerWSURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "", security.InvalidInputError("worker server URL must include scheme and host")
	}
	if parsed.User != nil {
		return "", security.InvalidInputError("worker server URL must not contain userinfo")
	}
	switch parsed.Scheme {
	case "http":
		parsed.Scheme = "ws"
	case "https":
		parsed.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", security.InvalidInputError("worker server URL must use http, https, ws, or wss")
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/ws/worker"
	} else if !strings.HasSuffix(parsed.Path, "/ws/worker") {
		parsed.Path = strings.TrimRight(parsed.Path, "/") + "/ws/worker"
	}
	return parsed.String(), nil
}

// Start maintains an outbound WebSocket session with the control server until ctx cancels.
func (w *Worker) Start(ctx context.Context) error {
	delay := w.cfg.ReconnectDelay
	for ctx.Err() == nil {
		if sessionErr := w.runSession(ctx); sessionErr == nil {
			delay = w.cfg.ReconnectDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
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

func (w *Worker) runSession(ctx context.Context) error {
	dialOpts := &websocket.DialOptions{
		HTTPClient: w.cfg.HTTPClient,
	}
	if w.cfg.AuthToken != "" {
		dialOpts.HTTPHeader = http.Header{
			"Authorization": {"Bearer " + w.cfg.AuthToken},
		}
	}

	conn, resp, err := websocket.Dial(ctx, w.wsURL, dialOpts)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return err
	}
	conn.SetReadLimit(MaxWSFrameBytes)
	defer func() {
		_ = conn.Close(websocket.StatusNormalClosure, "worker stopping")
	}()

	sessCtx, sessCancel := context.WithCancel(ctx)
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

	info := domain.WorkerInfo{
		ID:            w.cfg.ID,
		Labels:        maps.Clone(w.cfg.Labels),
		Status:        "online",
		MaxConcurrent: w.cfg.MaxConcurrent,
		ConnectedAt:   time.Now().UTC(),
	}
	if err := sendMsg(WSMessage{Type: wsMsgWorkerRegister, Worker: &info}); err != nil {
		return err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(w.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case now := <-ticker.C:
				w.mu.Lock()
				activeCount := len(w.activeJobs)
				w.mu.Unlock()
				hb := domain.WorkerInfo{
					ID:              w.cfg.ID,
					Labels:          maps.Clone(w.cfg.Labels),
					Status:          "online",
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

	defer wg.Wait()

	for {
		raw, rerr := readWSText(sessCtx, conn)
		if rerr != nil {
			sessCancel()
			return rerr
		}
		if berr := w.backstop.Check(raw); berr != nil {
			continue
		}
		var msg WSMessage
		if uerr := json.Unmarshal(raw, &msg); uerr != nil {
			continue
		}
		switch msg.Type {
		case wsMsgJobAssign:
			if msg.Job == nil {
				continue
			}
			job := cloneJob(*msg.Job)
			if job.LeaseID == "" {
				job.LeaseID = msg.LeaseID
			}
			jobCtx, jobCancel := context.WithCancel(sessCtx)
			steerCh := make(chan domain.SteerMessage, 16)
			w.mu.Lock()
			if w.consumePreCancelled(job.RunID, job.LeaseID) {
				w.mu.Unlock()
				jobCancel()
				wg.Add(1)
				go func(j QueuedJob) {
					defer wg.Done()
					_ = sendMsg(WSMessage{
						Type:    wsMsgJobResult,
						LeaseID: j.LeaseID,
						Result: &JobResult{
							RunID:      j.RunID,
							LeaseID:    j.LeaseID,
							Status:     domain.RunStatusCancelled,
							ExitCode:   130,
							Summary:    "cancelled",
							FinishedAt: time.Now().UTC(),
						},
					})
				}(job)
				continue
			}
			if _, exists := w.activeJobs[job.RunID]; exists {
				w.mu.Unlock()
				jobCancel()
				continue
			}
			w.activeJobs[job.RunID] = activeWorkerJob{
				leaseID: job.LeaseID,
				cancel:  jobCancel,
				steerCh: steerCh,
			}
			w.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				w.executeAssignedJob(jobCtx, jobCancel, job, steerCh, sendMsg)
			}()
		case wsMsgJobSteer:
			if msg.Steer == nil {
				continue
			}
			w.mu.Lock()
			active, exists := w.activeJobs[msg.Steer.RunID]
			w.mu.Unlock()
			if exists && (msg.LeaseID == "" || active.leaseID == "" || msg.LeaseID == active.leaseID) {
				select {
				case active.steerCh <- *msg.Steer:
				default:
					runID := msg.Steer.RunID
					leaseID := msg.LeaseID
					wg.Add(1)
					go func() {
						defer wg.Done()
						_ = sendMsg(WSMessage{
							Type:    wsMsgJobEvent,
							LeaseID: leaseID,
							Event: &domain.Event{
								RunID:   runID,
								Type:    "steer.failed",
								Summary: "steer input queue full",
							},
						})
					}()
				}
			}
		case wsMsgJobCancel:
			w.mu.Lock()
			active, exists := w.activeJobs[msg.RunID]
			if !exists {
				w.recordPreCancelled(msg.RunID, msg.LeaseID)
			}
			w.mu.Unlock()
			if exists && (msg.LeaseID == "" || active.leaseID == "" || msg.LeaseID == active.leaseID) {
				active.cancel()
			}
		}
	}
}

func (w *Worker) executeAssignedJob(
	jobCtx context.Context,
	jobCancel context.CancelFunc,
	job QueuedJob,
	steerCh <-chan domain.SteerMessage,
	sendMsg func(WSMessage) error,
) {
	defer func() {
		jobCancel()
		w.mu.Lock()
		delete(w.activeJobs, job.RunID)
		w.mu.Unlock()
	}()

	sendCancelled := func() {
		_ = sendMsg(WSMessage{
			Type:    wsMsgJobResult,
			LeaseID: job.LeaseID,
			Result: &JobResult{
				RunID:      job.RunID,
				LeaseID:    job.LeaseID,
				Status:     domain.RunStatusCancelled,
				ExitCode:   130,
				Summary:    "cancelled",
				FinishedAt: time.Now().UTC(),
			},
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

	_ = sendMsg(WSMessage{
		Type:    wsMsgJobStart,
		RunID:   job.RunID,
		LeaseID: job.LeaseID,
	})

	exec, err := w.cfg.Executor.StartJob(jobCtx, job)
	if err != nil {
		status, summary := classifyJobFailure(0, jobCtx.Err(), err, "worker failed to start job")
		_ = sendMsg(WSMessage{
			Type:    wsMsgJobResult,
			LeaseID: job.LeaseID,
			Result: &JobResult{
				RunID:      job.RunID,
				LeaseID:    job.LeaseID,
				Status:     status,
				ExitCode:   1,
				Summary:    summary,
				FinishedAt: time.Now().UTC(),
			},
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
			case msg := <-steerCh:
				serr := exec.SendSteer(steerCtx, msg)
				if serr != nil {
					if steerCtx.Err() == nil {
						_ = sendMsg(WSMessage{
							Type:    wsMsgJobEvent,
							LeaseID: job.LeaseID,
							Event: &domain.Event{
								RunID:   job.RunID,
								Type:    "steer.failed",
								Summary: "failed delivering steer input",
							},
						})
					}
				} else {
					_ = sendMsg(WSMessage{
						Type:    wsMsgJobEvent,
						LeaseID: job.LeaseID,
						Event: &domain.Event{
							RunID:   job.RunID,
							Type:    "steer.delivered",
							Summary: "delivered steer input to stdin",
						},
					})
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
				evCopy := ev
				_ = sendMsg(WSMessage{Type: wsMsgJobEvent, LeaseID: job.LeaseID, Event: &evCopy})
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

	_ = sendMsg(WSMessage{
		Type:    wsMsgJobResult,
		LeaseID: job.LeaseID,
		Result: &JobResult{
			RunID:      job.RunID,
			LeaseID:    job.LeaseID,
			Status:     finalStatus,
			ExitCode:   exitCode,
			Summary:    summary,
			DiffPatch:  patch,
			FinishedAt: time.Now().UTC(),
		},
	})
}

func classifyJobFailure(exitCode int, ctxErr, err error, fallbackSummary string) (domain.RunStatus, string) {
	switch {
	case errors.Is(err, security.ErrCanaryLeak) || errors.Is(err, security.ErrSecretDetected) || errors.Is(err, security.ErrMCPDenied) || errors.Is(err, security.ErrSymlinkEscape):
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
	ChoreTimeout     time.Duration
	ChoreMaxRequests int
	ChoreMaxSpendUSD float64
	Canary           *security.Canary
}

// LocalSandboxExecutor executes control-plane jobs through internal/sandbox + internal/harness
// with strict .mcp.json blocklist enforcement, repo-root containment, canary propagation, and Chore limits.
type LocalSandboxExecutor struct {
	WorkRoot         string
	RepoRoot         string
	AllowAnyRepo     bool
	ProxySocketPath  string
	ProxyStarter     func(ctx context.Context, spec WorkerProxySpec) (sockPath string, cleanup func(), err error)
	ShimBinaryPath   string
	PlaceholderToken string
	Runner           sandbox.Runner
	Backstop         *security.SecretBackstop
	ChoreTimeout     time.Duration
	ChoreMaxRequests int
	ChoreMaxSpendUSD float64
}

type localJobExec struct {
	runner      sandbox.Runner
	inst        *sandbox.Instance
	adapter     harness.Adapter
	sess        *harness.Session
	runCtx      context.Context
	stopWatch   chan struct{}
	watchDone   chan struct{}
	cleanupFunc func()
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
	var sockPath string
	if extSock == "" && e.ProxyStarter != nil {
		startedSock, stopProxy, serr := e.ProxyStarter(jobRunCtx, WorkerProxySpec{
			RunID:            job.RunID,
			Mode:             job.Mode,
			PlaceholderToken: placeholder,
			ChoreTimeout:     choreTimeout,
			ChoreMaxRequests: choreMaxReqs,
			ChoreMaxSpendUSD: e.ChoreMaxSpendUSD,
			Canary:           canary,
		})
		if serr != nil {
			runCleanup()
			return nil, serr
		}
		if strings.TrimSpace(startedSock) == "" {
			if stopProxy != nil {
				stopProxy()
			}
			runCleanup()
			return nil, security.InvalidInputError("worker proxy starter returned empty socket path")
		}
		if stopProxy != nil {
			cleanupFns = append(cleanupFns, stopProxy)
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
			Breaker:          breaker,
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
		cleanupFns = append(cleanupFns, func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = psrv.Shutdown(shutCtx)
			_ = waitProxy()
		})
	}

	prep, err := runner.Prepare(jobRunCtx, sandbox.SandboxSpec{
		RunID:            job.RunID,
		RepoDir:          repoDir,
		RepoConfig:       repoCfg,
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

	return &localJobExec{
		runner:      runner,
		inst:        inst,
		adapter:     adapter,
		sess:        sess,
		runCtx:      jobRunCtx,
		stopWatch:   stopWatch,
		watchDone:   watchDone,
		cleanupFunc: runCleanup,
	}, nil
}

func (e *LocalSandboxExecutor) resolveRepoDir(repo string) (string, error) {
	cleaned := strings.TrimSpace(repo)
	if cleaned == "" || strings.ContainsRune(cleaned, '\x00') {
		return "", security.InvalidInputError("invalid repository target")
	}
	if strings.TrimSpace(e.RepoRoot) != "" {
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
	} else if !e.AllowAnyRepo {
		return "", security.PathDeniedError("worker requires configured repo root unless allow-any-repo is enabled")
	}
	info, err := os.Stat(cleaned)
	if err != nil || !info.IsDir() {
		return "", security.InvalidInputError("repository directory does not exist on worker")
	}
	return cleaned, nil
}

func (l *localJobExec) Events() <-chan domain.Event {
	return l.adapter.Events(l.sess)
}

func (l *localJobExec) SendSteer(ctx context.Context, msg domain.SteerMessage) error {
	return l.adapter.SendInput(ctx, l.sess, msg.Content)
}

func (l *localJobExec) Wait() (int, string, []byte, error) {
	defer func() {
		close(l.stopWatch)
		<-l.watchDone
		_ = l.runner.Destroy(context.Background(), l.inst)
		if l.cleanupFunc != nil {
			l.cleanupFunc()
		}
	}()
	exitCode, waitErr := l.sess.Wait()
	if l.runCtx != nil && l.runCtx.Err() != nil {
		waitErr = errors.Join(waitErr, l.runCtx.Err())
	}
	patch, diffErr := l.runner.ExtractDiff(context.Background(), l.inst)
	if diffErr != nil {
		return exitCode, "", nil, diffErr
	}
	return exitCode, "completed", patch, waitErr
}
