// Package store persists local oap run metadata, transcripts, and verified diffs.
package store

import (
	"context"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

// Store defines the persistence contract for local Craft Mode and worker runs.
type Store interface {
	CreateRun(ctx context.Context, run domain.Run) error
	UpdateRun(ctx context.Context, run domain.Run) error
	GetRun(ctx context.Context, runID string) (domain.Run, bool, error)
	ListRuns(ctx context.Context, limit int) ([]domain.Run, error)
	AppendEvent(ctx context.Context, event domain.Event) error
	ListEvents(ctx context.Context, runID string, afterSeq int64) ([]domain.Event, error)
	SaveDiff(ctx context.Context, runID string, patch []byte) error
	GetDiff(ctx context.Context, runID string) ([]byte, bool, error)
	Close() error
}
