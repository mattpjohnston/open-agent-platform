package control

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	wsMsgWorkerRegister = "worker_register"
	wsMsgWorkerDrain    = "worker_drain"
	wsMsgHeartbeat      = "heartbeat"
	wsMsgLeaseResumeAck = "lease_resume_ack"
	wsMsgJobAssign      = "job_assign"
	wsMsgJobReject      = "job_reject"
	wsMsgJobStart       = "job_start"
	wsMsgJobEvent       = "job_event"
	wsMsgJobAck         = "job_ack"
	wsMsgJobSteer       = "job_steer"
	wsMsgJobCancel      = "job_cancel"
	wsMsgJobResult      = "job_result"

	// MaxWSFrameBytes accommodates base64-encoded store.MaxDiffBytes (16 MiB) plus envelope overhead.
	MaxWSFrameBytes = 24 << 20

	maxKeysetCursorLen = 256
)

// EncodeKeysetCursor encodes an immutable (created_at_ns, id) tuple into an opaque URL-safe cursor.
func EncodeKeysetCursor(createdAtNs int64, id string) string {
	raw := strconv.FormatInt(createdAtNs, 10) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeKeysetCursor strictly decodes and validates a keyset pagination cursor.
func DecodeKeysetCursor(raw string) (createdAtNs int64, id string, err error) {
	if raw == "" || len(raw) > maxKeysetCursorLen || strings.TrimSpace(raw) != raw {
		return 0, "", security.InvalidInputError("invalid pagination cursor")
	}
	decoded, derr := base64.RawURLEncoding.Strict().DecodeString(raw)
	if derr != nil || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return 0, "", security.InvalidInputError("invalid pagination cursor")
	}
	nsPart, idPart, ok := strings.Cut(string(decoded), "|")
	if !ok || nsPart == "" || idPart == "" || strings.ContainsRune(idPart, '|') {
		return 0, "", security.InvalidInputError("invalid pagination cursor")
	}
	ns, perr := strconv.ParseInt(nsPart, 10, 64)
	if perr != nil || ns <= 0 || strconv.FormatInt(ns, 10) != nsPart {
		return 0, "", security.InvalidInputError("invalid pagination cursor")
	}
	rid, rerr := domain.NewRunID(idPart)
	if rerr != nil || rid.String() != idPart {
		return 0, "", security.InvalidInputError("invalid pagination cursor")
	}
	return ns, idPart, nil
}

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
	Draining     *bool                `json:"draining,omitempty"`
	DrainRev     int64                `json:"drain_rev,omitempty"`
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
