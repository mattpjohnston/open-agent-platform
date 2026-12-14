package control

import (
	"context"
	"maps"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// CronScheduler evaluates persisted recurring Chore schedules against an injectable clock.
type CronScheduler struct {
	st         store.Store
	queue      *PriorityQueue
	backstop   *security.SecretBackstop
	now        func() time.Time
	onEnqueued func()
}

// NewCronScheduler constructs a CronScheduler using an optional clock and dispatch callback.
func NewCronScheduler(st store.Store, q *PriorityQueue, backstop *security.SecretBackstop, nowFn func() time.Time, onEnqueued func()) *CronScheduler {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &CronScheduler{
		st:         st,
		queue:      q,
		backstop:   backstop,
		now:        nowFn,
		onEnqueued: onEnqueued,
	}
}

// Tick evaluates all enabled schedules at now (truncated to UTC minute) and atomically claims
// and persists due multi-repo chore runs once per matching minute.
func (cs *CronScheduler) Tick(ctx context.Context, now time.Time) ([]domain.Run, error) {
	if cs == nil || cs.st == nil {
		return nil, security.InvalidInputError("scheduler is not initialized")
	}
	if now.IsZero() {
		now = cs.now()
	}
	minSlot := now.UTC().Truncate(time.Minute)

	schedules, err := cs.st.ListSchedules(ctx)
	if err != nil {
		return nil, err
	}

	var triggered []domain.Run
	for _, sched := range schedules {
		if !sched.Enabled {
			continue
		}
		spec, perr := domain.ParseCron(sched.Cron)
		if perr != nil || !spec.Matches(minSlot) {
			continue
		}
		if !sched.LastRunAt.IsZero() && sched.LastRunAt.UTC().Truncate(time.Minute).Equal(minSlot) {
			continue
		}

		req := FanOutRequest{
			Repos:         sched.Repos,
			Mode:          domain.RunModeChore,
			Harness:       sched.Harness,
			Command:       sched.Command,
			Labels:        maps.Clone(sched.Labels),
			TriggerSource: "cron",
			TriggerID:     sched.ID,
		}
		_, runs, jobs, records, berr := prepareFanOutBatch(cs.backstop, req, minSlot)
		if berr != nil {
			return triggered, berr
		}
		claimed, cerr := cs.st.ClaimScheduleRuns(ctx, sched.ID, minSlot, runs, records)
		if cerr != nil {
			return triggered, cerr
		}
		if !claimed {
			continue
		}
		if cs.queue != nil {
			for _, job := range jobs {
				_ = cs.queue.Enqueue(job)
			}
		}
		triggered = append(triggered, runs...)
	}

	if len(triggered) > 0 && cs.onEnqueued != nil {
		cs.onEnqueued()
	}
	return triggered, nil
}
