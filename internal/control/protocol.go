package control

import (
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

const (
	wsMsgWorkerRegister = "worker_register"
	wsMsgHeartbeat      = "heartbeat"
	wsMsgJobAssign      = "job_assign"
	wsMsgJobStart       = "job_start"
	wsMsgJobEvent       = "job_event"
	wsMsgJobSteer       = "job_steer"
	wsMsgJobCancel      = "job_cancel"
	wsMsgJobResult      = "job_result"

	// MaxWSFrameBytes accommodates base64-encoded store.MaxDiffBytes (16 MiB) plus envelope overhead.
	MaxWSFrameBytes = 24 << 20
)

// JobResult carries terminal run status and verified diff artifact from worker to server.
type JobResult struct {
	RunID      string           `json:"run_id"`
	LeaseID    string           `json:"lease_id,omitempty"`
	Status     domain.RunStatus `json:"status"`
	ExitCode   int              `json:"exit_code,omitempty"`
	Summary    string           `json:"summary,omitempty"`
	DiffPatch  []byte           `json:"diff_patch,omitempty"`
	FinishedAt time.Time        `json:"finished_at"`
}

// WSMessage frames control-plane WebSocket messages over the outbound worker channel.
type WSMessage struct {
	Type    string               `json:"type"`
	LeaseID string               `json:"lease_id,omitempty"`
	Worker  *domain.WorkerInfo   `json:"worker,omitempty"`
	Job     *QueuedJob           `json:"job,omitempty"`
	Event   *domain.Event        `json:"event,omitempty"`
	Steer   *domain.SteerMessage `json:"steer,omitempty"`
	Result  *JobResult           `json:"result,omitempty"`
	RunID   string               `json:"run_id,omitempty"`
}
