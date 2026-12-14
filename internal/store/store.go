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

// Store defines the persistence contract for local Craft Mode, worker runs, and governance gates.
type Store interface {
	CreateRun(ctx context.Context, run domain.Run) error
	UpdateRun(ctx context.Context, run domain.Run) error
	GetRun(ctx context.Context, runID string) (domain.Run, bool, error)
	ListRuns(ctx context.Context, limit int) ([]domain.Run, error)
	AppendEvent(ctx context.Context, event domain.Event) error
	ListEvents(ctx context.Context, runID string, afterSeq int64) ([]domain.Event, error)
	SaveDiff(ctx context.Context, runID string, patch []byte) error
	GetDiff(ctx context.Context, runID string) ([]byte, bool, error)
	CreateGate(ctx context.Context, gate domain.Gate) error
	GetGate(ctx context.Context, gateID string) (domain.Gate, bool, error)
	ListGates(ctx context.Context, filter GateFilter) ([]domain.Gate, error)
	ResolveGate(ctx context.Context, gateID string, decision domain.GateDecision, actor, note string, at time.Time) (domain.Gate, error)
	CountPendingGates(ctx context.Context, assignee string) (int, error)
	RecordOutboundEvent(ctx context.Context, channel, kind, runID string, at time.Time) error
	CountOutboundEventsSince(ctx context.Context, channel string, since time.Time) (int, error)
	GetGateStats(ctx context.Context, runID string) (domain.GateStats, error)
	ListChildRuns(ctx context.Context, parentRunID string) ([]domain.Run, error)
	UpsertSchedule(ctx context.Context, sched domain.Schedule) error
	GetSchedule(ctx context.Context, scheduleID string) (domain.Schedule, bool, error)
	ListSchedules(ctx context.Context) ([]domain.Schedule, error)
	DeleteSchedule(ctx context.Context, scheduleID string) error
	AppendSteer(ctx context.Context, msg domain.SteerMessage) error
	ListSteer(ctx context.Context, runID string, afterSeq int64) ([]domain.SteerMessage, error)
	RecordDeliveryIfNew(ctx context.Context, source, deliveryID string, at time.Time) (bool, error)
	Close() error
}
