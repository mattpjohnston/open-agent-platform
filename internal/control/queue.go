// Package control implements the self-hosted oap server, outbound worker,
// two-lane priority scheduler, signed webhooks, cron scheduling, fan-out, and spawn/steer.
package control

import (
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// QueuedJob represents an execution queued for an eligible outbound worker.
type QueuedJob struct {
	RunID          string            `json:"run_id"`
	LeaseID        string            `json:"lease_id,omitempty"`
	Mode           domain.RunMode    `json:"mode"`
	Repo           string            `json:"repo"`
	Harness        string            `json:"harness"`
	Command        []string          `json:"command"`
	Prompt         string            `json:"prompt,omitempty"`
	RequiredLabels map[string]string `json:"required_labels,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	EnqueuedAt     time.Time         `json:"enqueued_at"`
}

func cloneJob(job QueuedJob) QueuedJob {
	cp := job
	if job.Command != nil {
		cp.Command = append([]string(nil), job.Command...)
	}
	if job.RequiredLabels != nil {
		cp.RequiredLabels = maps.Clone(job.RequiredLabels)
	}
	if job.Env != nil {
		cp.Env = maps.Clone(job.Env)
	}
	return cp
}

// QueueStats reports pending queue depth across Craft and Chore priority lanes.
type QueueStats struct {
	CraftQueued int `json:"craft_queued"`
	ChoreQueued int `json:"chore_queued"`
}

// PriorityQueue schedules jobs across two strict FIFO lanes where Craft Mode always preempts Chore Mode.
type PriorityQueue struct {
	mu     sync.Mutex
	craft  []QueuedJob
	chore  []QueuedJob
	seen   map[string]domain.RunMode
	notify chan struct{}
}

// NewPriorityQueue constructs an initialized two-lane PriorityQueue.
func NewPriorityQueue() *PriorityQueue {
	return &PriorityQueue{
		seen:   make(map[string]domain.RunMode),
		notify: make(chan struct{}, 1),
	}
}

// Enqueue validates job and inserts it into the Craft or Chore priority lane.
func (q *PriorityQueue) Enqueue(job QueuedJob) error {
	return q.enqueue(job, false)
}

// EnqueueIdempotent validates job and inserts it into the priority queue,
// ignoring duplicate runs that are already queued.
func (q *PriorityQueue) EnqueueIdempotent(job QueuedJob) error {
	return q.enqueue(job, true)
}

func (q *PriorityQueue) enqueue(job QueuedJob, ignoreDuplicate bool) error {
	if q == nil {
		return security.InvalidInputError("priority queue is nil")
	}
	if _, err := domain.NewRunID(job.RunID); err != nil {
		return security.InvalidInputError("queued job run_id is invalid")
	}
	if !job.Mode.Valid() {
		return security.InvalidInputError("queued job mode must be craft or chore")
	}
	if strings.TrimSpace(job.Repo) == "" {
		return security.InvalidInputError("queued job repo must not be empty")
	}
	if len(job.Command) == 0 || strings.TrimSpace(job.Command[0]) == "" {
		return security.InvalidInputError("queued job command must not be empty")
	}

	cp := cloneJob(job)
	if cp.EnqueuedAt.IsZero() {
		cp.EnqueuedAt = time.Now().UTC()
	}

	q.mu.Lock()
	if _, exists := q.seen[cp.RunID]; exists {
		q.mu.Unlock()
		if ignoreDuplicate {
			return nil
		}
		return security.InvalidInputError("run is already queued")
	}
	q.seen[cp.RunID] = cp.Mode
	if cp.Mode == domain.RunModeCraft {
		q.craft = append(q.craft, cp)
	} else {
		q.chore = append(q.chore, cp)
	}
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
	return nil
}

// DequeueFor pops the oldest runnable job matching worker's capability labels,
// always selecting any matching Craft job ahead of every Chore job.
func (q *PriorityQueue) DequeueFor(worker domain.WorkerInfo) (QueuedJob, bool) {
	if q == nil {
		return QueuedJob{}, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	if idx := firstMatchingJob(q.craft, worker); idx >= 0 {
		job := q.craft[idx]
		q.craft = append(q.craft[:idx], q.craft[idx+1:]...)
		delete(q.seen, job.RunID)
		return cloneJob(job), true
	}
	if idx := firstMatchingJob(q.chore, worker); idx >= 0 {
		job := q.chore[idx]
		q.chore = append(q.chore[:idx], q.chore[idx+1:]...)
		delete(q.seen, job.RunID)
		return cloneJob(job), true
	}
	return QueuedJob{}, false
}

func firstMatchingJob(lane []QueuedJob, worker domain.WorkerInfo) int {
	for i := range lane {
		if worker.MatchesLabels(lane[i].RequiredLabels) {
			return i
		}
	}
	return -1
}

// Cancel removes runID from either queue lane if still waiting.
func (q *PriorityQueue) Cancel(runID string) bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	mode, ok := q.seen[runID]
	if !ok {
		return false
	}
	delete(q.seen, runID)
	if mode == domain.RunModeCraft {
		q.craft = removeJobByID(q.craft, runID)
	} else {
		q.chore = removeJobByID(q.chore, runID)
	}
	return true
}

func removeJobByID(lane []QueuedJob, runID string) []QueuedJob {
	for i := range lane {
		if lane[i].RunID == runID {
			return append(lane[:i], lane[i+1:]...)
		}
	}
	return lane
}

// Stats returns the current count of queued Craft and Chore jobs.
func (q *PriorityQueue) Stats() QueueStats {
	if q == nil {
		return QueueStats{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return QueueStats{
		CraftQueued: len(q.craft),
		ChoreQueued: len(q.chore),
	}
}
