package control

import (
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

const (
	wsMsgWorkerRegister = "worker_register"
	wsMsgHeartbeat      = "heartbeat"
	wsMsgLeaseResumeAck = "lease_resume_ack"
	wsMsgJobAssign      = "job_assign"
	wsMsgJobStart       = "job_start"
	wsMsgJobEvent       = "job_event"
	wsMsgJobAck         = "job_ack"
	wsMsgJobSteer       = "job_steer"
	wsMsgJobCancel      = "job_cancel"
	wsMsgJobResult      = "job_result"

	// MaxWSFrameBytes accommodates base64-encoded store.MaxDiffBytes (16 MiB) plus envelope overhead.
	MaxWSFrameBytes = 24 << 20
)

// ActiveLeaseClaim identifies a running or unacknowledged job lease held by a reconnecting worker.
type ActiveLeaseClaim struct {
	RunID   string `json:"run_id"`
	LeaseID string `json:"lease_id"`
}

// LeaseResumeAck reports which claimed leases the control server accepted or rejected.
type LeaseResumeAck struct {
	Accepted []string `json:"accepted,omitempty"`
	Rejected []string `json:"rejected,omitempty"`
}

// JobAck acknowledges durable persistence of start transitions, worker event sequences,
// accepted steer sequences, per-connection settled steer sequences, or terminal job results.
type JobAck struct {
	RunID        string `json:"run_id"`
	LeaseID      string `json:"lease_id"`
	StartAcked   bool   `json:"start_acked,omitempty"`
	EventSeq     int64  `json:"event_seq,omitempty"`
	SteerSeq     int64  `json:"steer_seq,omitempty"`
	SteerDoneSeq int64  `json:"steer_done_seq,omitempty"`
	ResultAcked  bool   `json:"result_acked,omitempty"`
}

// JobResult carries terminal run status, verified diff artifact, reproducible snapshot,
// and read-only proxy usage telemetry from worker to server.
type JobResult struct {
	RunID      string               `json:"run_id"`
	LeaseID    string               `json:"lease_id,omitempty"`
	Status     domain.RunStatus     `json:"status"`
	ExitCode   int                  `json:"exit_code,omitempty"`
	Summary    string               `json:"summary,omitempty"`
	DiffPatch  []byte               `json:"diff_patch,omitempty"`
	Snapshot   *domain.RunSnapshot  `json:"snapshot,omitempty"`
	Usage      *domain.UsageSummary `json:"usage,omitempty"`
	FinishedAt time.Time            `json:"finished_at"`
}

// WSMessage frames control-plane WebSocket messages over the outbound worker channel.
type WSMessage struct {
	Type         string               `json:"type"`
	LeaseID      string               `json:"lease_id,omitempty"`
	EventSeq     int64                `json:"event_seq,omitempty"`
	Worker       *domain.WorkerInfo   `json:"worker,omitempty"`
	ActiveLeases []ActiveLeaseClaim   `json:"active_leases,omitempty"`
	ResumeAck    *LeaseResumeAck      `json:"resume_ack,omitempty"`
	Ack          *JobAck              `json:"ack,omitempty"`
	Job          *QueuedJob           `json:"job,omitempty"`
	Event        *domain.Event        `json:"event,omitempty"`
	Steer        *domain.SteerMessage `json:"steer,omitempty"`
	Result       *JobResult           `json:"result,omitempty"`
	RunID        string               `json:"run_id,omitempty"`
}
