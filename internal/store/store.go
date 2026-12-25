// Package store persists local oap run metadata, transcripts, and verified diffs.
package store

import (
	"context"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

// GateFilter narrows Gate queue queries across runs, kinds, decisions, and assignees.
type GateFilter struct {
	RunID    string
	Kind     domain.GateKind
	Decision domain.GateDecision
	Assignee string
	Limit    int
}

// RunFilter narrows keyset-paginated run queries by status, mode, repo, and cursor.
type RunFilter struct {
	Status            domain.RunStatus
	Mode              domain.RunMode
	Repo              string
	Limit             int
	HasCursor         bool
	BeforeCreatedAtNs int64
	BeforeID          string
}

// GateReservationExclusion identifies an unexpired reservation held by a recovering
// publication so Chore gate admission does not double-count that publication's own slot.
type GateReservationExclusion struct {
	ReservationID string
	IntentDigest  string
}

// BeginPublicationOptions carries optional atomic eligibility constraints checked inside
// BeginPublicationAttempt's IMMEDIATE transaction.
type BeginPublicationOptions struct {
	// RequireExistingRecoverable fails closed unless the target intent row already exists
	// in a recoverable state (reserved, push_pending, pushed, pr_pending, reconciliation_required, or published).
	RequireExistingRecoverable bool
	// ConflictingIntentDigest fails closed if a conflicting publication row already exists
	// under this alternate intent digest (any row when RequireExistingRecoverable is set,
	// or any non-prepared/non-failed row otherwise).
	ConflictingIntentDigest string
}

// MaxDiffBytes caps persisted and transmitted diff patch size at 16 MiB.
const MaxDiffBytes = 16 << 20

// SessionTouchedFile records a repository-relative file touched during a Craft session.
type SessionTouchedFile struct {
	SessionID string    `json:"session_id"`
	RepoRoot  string    `json:"repo_root"`
	FilePath  string    `json:"file_path"`
	CommitSHA string    `json:"commit_sha,omitempty"`
	TouchedAt time.Time `json:"touched_at"`
}

// MemorySearchQuery configures cross-session FTS5 keyword and file-blame lookups.
type MemorySearchQuery struct {
	RepoRoot         string
	Keyword          string
	FilePath         string
	ExcludeSessionID string
	AllowCrossRepo   bool
	Limit            int
}

// SessionMemoryHit summarizes one compact redacted historical session match.
type SessionMemoryHit struct {
	SessionID      string    `json:"session_id"`
	RepoRoot       string    `json:"repo_root"`
	Harness        string    `json:"harness"`
	Model          string    `json:"model,omitempty"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	MatchedFiles   []string  `json:"matched_files,omitempty"`
	CommitSHAs     []string  `json:"commit_shas,omitempty"`
	Snippet        string    `json:"snippet,omitempty"`
	MatchedEntryID string    `json:"matched_entry_id,omitempty"`
	MatchReason    string    `json:"match_reason"`
	Score          float64   `json:"score"`
}

// QueuedJobRecord persists a queued, paused, or leased job spec across restarts.
type QueuedJobRecord struct {
	RunID          string
	Mode           domain.RunMode
	Repo           string
	Harness        string
	Command        []string
	Prompt         string
	RequiredLabels map[string]string
	Env            map[string]string
	State          string
	LeaseID        string
	WorkerID       string
	EnqueuedAt     time.Time
	LeasedAt       time.Time
}

// Store defines the persistence contract for local Craft Mode, worker runs, and governance gates.
type Store interface {
	CreateRun(ctx context.Context, run domain.Run) error
	UpdateRun(ctx context.Context, run domain.Run) error
	SaveRunUsage(ctx context.Context, runID string, usage domain.UsageSummary) error
	GetRun(ctx context.Context, runID string) (domain.Run, bool, error)
	ListRuns(ctx context.Context, limit int) ([]domain.Run, error)
	ListRunsPage(ctx context.Context, filter RunFilter) ([]domain.Run, bool, error)
	AppendEvent(ctx context.Context, event domain.Event) error
	ListEvents(ctx context.Context, runID string, afterSeq int64) ([]domain.Event, error)
	ListEventsPage(ctx context.Context, runID string, afterSeq int64, limit int) ([]domain.Event, error)
	ListRunControlMetaEvents(ctx context.Context, runIDs []string) (map[string][]domain.Event, error)
	LatestEventSeq(ctx context.Context, runID string) (int64, error)
	DataVersion(ctx context.Context) (int64, error)
	SaveDiff(ctx context.Context, runID string, patch []byte) error
	GetDiff(ctx context.Context, runID string) ([]byte, bool, error)
	CreateGate(ctx context.Context, gate domain.Gate) error
	CreateGateIfCapacity(ctx context.Context, gate domain.Gate, mode domain.RunMode, budget *domain.PacingBudget, now time.Time, exclude *GateReservationExclusion) (domain.Gate, error)
	GetGate(ctx context.Context, gateID string) (domain.Gate, bool, error)
	ListGates(ctx context.Context, filter GateFilter) ([]domain.Gate, error)
	ResolveGate(ctx context.Context, gateID string, decision domain.GateDecision, actor, note string, at time.Time) (domain.Gate, error)
	CountPendingGates(ctx context.Context, assignee string) (int, error)
	RecordOutboundEvent(ctx context.Context, channel, kind, runID string, at time.Time) error
	CountOutboundEventsSince(ctx context.Context, channel string, since time.Time) (int, error)
	ReservePublish(ctx context.Context, reservationID, runID, channel, intentDigest string, mode domain.RunMode, budget *domain.PacingBudget, now time.Time) error
	FinalizePublishReservation(ctx context.Context, reservationID string, committed bool, at time.Time) error
	UpsertPublication(ctx context.Context, pub domain.Publication) error
	RecordPublicationReceipt(ctx context.Context, pub domain.Publication) (stored domain.Publication, created bool, err error)
	BeginPublicationAttempt(ctx context.Context, pub domain.Publication, candidateReservationID, ownerID string, lockTTL time.Duration, budget *domain.PacingBudget, now time.Time, opts ...BeginPublicationOptions) (domain.Publication, bool, error)
	TransitionPublication(ctx context.Context, pub domain.Publication, ownerID string, expectedState domain.PublicationState, lockTTL time.Duration, now time.Time) error
	RenewPublicationLock(ctx context.Context, pubID, ownerID string, lockTTL time.Duration, now time.Time) error
	ReleasePublicationLock(ctx context.Context, pubID, ownerID string) error
	GetPublicationByID(ctx context.Context, pubID string) (domain.Publication, bool, error)
	GetPublicationByIntent(ctx context.Context, intentDigest string) (domain.Publication, bool, error)
	ListPublications(ctx context.Context, runID string) ([]domain.Publication, error)
	ListPublicationsPage(ctx context.Context, runID string, limit int, hasCursor bool, beforeCreatedAtNs int64, beforeID string) ([]domain.Publication, error)
	ListPublicationsKeyset(ctx context.Context, runID string, limit int, hasCursor bool, beforeCreatedAtNs int64, beforeID string) ([]domain.Publication, bool, error)
	GetGateStats(ctx context.Context, runID string) (domain.GateStats, error)
	ListChildRuns(ctx context.Context, parentRunID string) ([]domain.Run, error)
	UpsertSchedule(ctx context.Context, sched domain.Schedule) error
	SetScheduleEnabled(ctx context.Context, scheduleID string, enabled bool) (domain.Schedule, bool, error)
	GetSchedule(ctx context.Context, scheduleID string) (domain.Schedule, bool, error)
	ListSchedules(ctx context.Context) ([]domain.Schedule, error)
	DeleteSchedule(ctx context.Context, scheduleID string) error
	AppendSteer(ctx context.Context, msg domain.SteerMessage) error
	ListSteer(ctx context.Context, runID string, afterSeq int64) ([]domain.SteerMessage, error)
	RecordDeliveryIfNew(ctx context.Context, source, deliveryID string, at time.Time) (bool, error)
	CreateQueuedRuns(ctx context.Context, runs []domain.Run, jobs []QueuedJobRecord) error
	CreateWebhookRuns(ctx context.Context, source, deliveryKey string, receivedAt time.Time, runs []domain.Run, jobs []QueuedJobRecord, extraReplayKeys ...string) (bool, error)
	ClaimScheduleRuns(ctx context.Context, scheduleID string, minute time.Time, runs []domain.Run, jobs []QueuedJobRecord) (bool, error)
	CreateSpawnChild(ctx context.Context, parentRunID string, pol domain.SpawnPolicy, child domain.Run, job QueuedJobRecord, approvalGate *domain.Gate) error
	ResolveGateAndResumeSpawn(ctx context.Context, gateID string, decision domain.GateDecision, actor, note string, at time.Time) (domain.Gate, *QueuedJobRecord, error)
	ListRecoverableJobs(ctx context.Context) ([]QueuedJobRecord, error)
	LeaseQueuedJob(ctx context.Context, runID, workerID, leaseID string, at time.Time) (QueuedJobRecord, bool, error)
	ReleaseJobLease(ctx context.Context, runID, workerID, leaseID string, at time.Time) (QueuedJobRecord, bool, error)
	MarkLeasedRunRunning(ctx context.Context, runID, workerID, leaseID string, at time.Time) error
	VerifyWorkerLease(ctx context.Context, runID, workerID, leaseID string) (bool, error)
	CompleteLeasedJob(ctx context.Context, runID, workerID, leaseID string, status domain.RunStatus, exitCode int, summary string, diff []byte, usage *domain.UsageSummary, snap *domain.RunSnapshot, at time.Time) error
	AckWorkerSteer(ctx context.Context, runID, workerID, leaseID string, steerSeq int64) error
	GetLeasedDeliveredSteerSeq(ctx context.Context, runID, workerID, leaseID string) (int64, error)
	CancelRunIfUnleased(ctx context.Context, runID, summary string, at time.Time) (bool, string, string, domain.Run, bool, error)
	CleanupWorkerLeases(ctx context.Context, workerID string, leaseIDs []string, at time.Time) ([]QueuedJobRecord, error)
	ArmUnboundedLeases(ctx context.Context, expiresAt time.Time) error
	SetWorkerLeasesExpiry(ctx context.Context, workerID string, leaseIDs []string, expiresAt time.Time) error
	ResumeWorkerLeases(ctx context.Context, workerID string, claimedLeaseIDs []string, newExpiresAt, now time.Time) (accepted []QueuedJobRecord, rejected []string, requeued []QueuedJobRecord, finalizedRunIDs []string, err error)
	ExpireStaleLeases(ctx context.Context, now time.Time) (requeued []QueuedJobRecord, expiredRunIDs []string, err error)
	AppendWorkerEventDedup(ctx context.Context, runID, workerID, leaseID string, workerSeq int64, event domain.Event) (applied bool, err error)
	BlockLeasedRun(ctx context.Context, runID, workerID, leaseID, summary string, at time.Time) error
	RecordWorkerSeen(ctx context.Context, workerID string, at time.Time) (draining bool, err error)
	SetWorkerDraining(ctx context.Context, workerID string, draining bool, createIfMissing bool, at time.Time) (found bool, err error)
	SaveSnapshot(ctx context.Context, snap domain.RunSnapshot) error
	GetSnapshot(ctx context.Context, runID string) (domain.RunSnapshot, bool, error)
	SaveBenchReport(ctx context.Context, report domain.BenchReport) error
	SaveBenchReportWithDiffs(ctx context.Context, report domain.BenchReport, variantDiffs map[string][]byte) error
	CreateBenchReportWithDiffsAndGates(ctx context.Context, report domain.BenchReport, variantDiffs map[string][]byte, gates []domain.Gate) (created bool, err error)
	GetBenchReport(ctx context.Context, benchID string) (domain.BenchReport, bool, error)
	ListBenchReports(ctx context.Context, sourceRunID string, limit int) ([]domain.BenchReport, error)
	SaveBenchVariantDiff(ctx context.Context, benchID, variant string, patch []byte) error
	GetBenchVariantDiff(ctx context.Context, benchID, variant string) ([]byte, bool, error)
	GetMetricsSnapshot(ctx context.Context) (domain.MetricsSnapshot, error)
	CreateCraftSession(ctx context.Context, sess domain.CraftSession) error
	UpdateCraftSession(ctx context.Context, sess domain.CraftSession) error
	GetCraftSession(ctx context.Context, sessionID string) (domain.CraftSession, bool, error)
	ListCraftSessions(ctx context.Context, limit int) ([]domain.CraftSession, error)
	AppendCraftEntry(ctx context.Context, entry domain.CraftEntry) (domain.CraftEntry, error)
	ListCraftEntries(ctx context.Context, sessionID string) ([]domain.CraftEntry, error)
	GetCraftBranch(ctx context.Context, sessionID, leafEntryID string) ([]domain.CraftEntry, error)
	ForkCraftSession(ctx context.Context, sourceSessionID, atEntryID, newSessionID string, at time.Time) (domain.CraftSession, error)
	RewindCraftSession(ctx context.Context, sessionID, toEntryID string, at time.Time) (domain.CraftSession, error)
	SaveCraftCheckpoint(ctx context.Context, cp domain.CraftCheckpoint) error
	ListCraftCheckpoints(ctx context.Context, sessionID string) ([]domain.CraftCheckpoint, error)
	AcquireRoutingClaim(ctx context.Context, claim domain.RoutingClaim, maxActive int, now time.Time) (acquired bool, activeCount int, err error)
	ReleaseRoutingClaim(ctx context.Context, claimID string) error
	ReleaseRunRoutingClaims(ctx context.Context, runID string) error
	ListActiveRoutingClaims(ctx context.Context, now time.Time) ([]domain.RoutingClaim, error)
	UpsertSessionTriage(ctx context.Context, state domain.SessionTriageState) error
	UpdateSessionTriageFields(ctx context.Context, sessionID string, manualBucket *domain.TriageBucket, pinnedSkills *[]string, at time.Time) (domain.SessionTriageState, error)
	UpdateSessionBaroReport(ctx context.Context, sessionID string, report domain.BaroIncidentSummary, at time.Time) (domain.SessionTriageState, error)
	GetSessionTriage(ctx context.Context, sessionID string) (domain.SessionTriageState, bool, error)
	ListSessionTriages(ctx context.Context) (map[string]domain.SessionTriageState, error)
	AppendCraftTurnAtomic(ctx context.Context, entry domain.CraftEntry, consumeCommentIDs []string, cp *domain.CraftCheckpoint) (domain.CraftEntry, error)
	CreateSessionReviewComment(ctx context.Context, comment domain.SessionReviewComment) error
	ListSessionReviewComments(ctx context.Context, sessionID string) ([]domain.SessionReviewComment, error)
	DeleteSessionReviewComment(ctx context.Context, sessionID, commentID string) (bool, error)
	MarkSessionReviewCommentsConsumed(ctx context.Context, sessionID string, commentIDs []string, entryID string) error
	CreateToolPermission(ctx context.Context, req domain.ToolPermissionRequest) error
	ListToolPermissions(ctx context.Context, sessionID string) ([]domain.ToolPermissionRequest, error)
	ResolveToolPermission(ctx context.Context, sessionID, permID string, decision domain.ToolPermissionDecision, decidedBy string, at time.Time) (domain.ToolPermissionRequest, bool, error)
	CreateSecretPrompt(ctx context.Context, req domain.SecretPromptRequest) error
	ListSecretPrompts(ctx context.Context, sessionID string) ([]domain.SecretPromptRequest, error)
	ResolveSecretPrompt(ctx context.Context, sessionID, secretID string, status domain.SecretPromptStatus, at time.Time) (domain.SecretPromptRequest, bool, error)
	UpsertPushSubscription(ctx context.Context, sub domain.PushSubscriptionRecord) error
	ListPushSubscriptions(ctx context.Context) ([]domain.PushSubscriptionRecord, error)
	DeletePushSubscriptionByHash(ctx context.Context, endpointHash string) (bool, error)
	RecordCraftEngineHeartbeat(ctx context.Context, sessionID string, active bool, at time.Time) error
	IsCraftEngineActive(ctx context.Context, sessionID string, since time.Time) (bool, error)
	ListActiveCraftEngineSessions(ctx context.Context, since time.Time) (map[string]bool, error)
	ListActiveLeasedRunIDs(ctx context.Context, now time.Time) (map[string]bool, error)
	RecordSessionTouchedFiles(ctx context.Context, sessionID, repoRoot, commitSHA string, files []string, at time.Time) error
	ListSessionTouchedFiles(ctx context.Context, sessionID string) ([]SessionTouchedFile, error)
	SearchSessionMemory(ctx context.Context, query MemorySearchQuery) ([]SessionMemoryHit, error)
	CreateCraftSessionWithEntriesAtomic(ctx context.Context, sess domain.CraftSession, entries []domain.CraftEntry, pinnedSkills []string, touchedFiles []string, commitSHA string) (domain.CraftSession, []domain.CraftEntry, error)
	Close() error
}
