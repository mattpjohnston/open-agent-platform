package control

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"maps"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// MaxFanOutRepos bounds single multi-repo fleet submissions.
const MaxFanOutRepos = 64

// FanOutRequest configures one single-repo or multi-repo (--repos) control-plane submission.
type FanOutRequest struct {
	Repos          []string          `json:"repos"`
	Mode           domain.RunMode    `json:"mode"`
	Harness        string            `json:"harness"`
	Command        []string          `json:"command"`
	Prompt         string            `json:"prompt,omitempty"`
	RequiredLabels map[string]string `json:"required_labels,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	TriggerSource  string            `json:"trigger_source,omitempty"`
	TriggerID      string            `json:"trigger_id,omitempty"`
}

// FanOutRepos validates req, persists one pending Run per target repository, and enqueues each
// into q while rejecting secrets, duplicate repos, or oversized fleet fan-outs.
func FanOutRepos(
	ctx context.Context,
	st store.Store,
	q *PriorityQueue,
	backstop *security.SecretBackstop,
	req FanOutRequest,
	now time.Time,
) (string, []domain.Run, error) {
	if st == nil || q == nil {
		return "", nil, security.InvalidInputError("control store and priority queue must be initialized")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if len(req.Repos) == 0 {
		return "", nil, security.InvalidInputError("at least one repository must be specified")
	}
	if len(req.Repos) > MaxFanOutRepos {
		return "", nil, security.InvalidInputError("repository fan-out exceeds maximum batch size")
	}

	mode := req.Mode
	if mode == "" {
		mode = domain.RunModeChore
	}
	if !mode.Valid() {
		return "", nil, security.InvalidInputError("invalid run mode for fleet submission")
	}
	harnessName := strings.TrimSpace(req.Harness)
	if harnessName == "" {
		harnessName = "exec"
	}
	if len(req.Command) == 0 || strings.TrimSpace(req.Command[0]) == "" {
		return "", nil, security.InvalidInputError("run command must not be empty")
	}

	seenRepos := make(map[string]bool, len(req.Repos))
	cleanRepos := make([]string, 0, len(req.Repos))
	for _, raw := range req.Repos {
		repo := strings.TrimSpace(raw)
		if repo == "" || strings.ContainsAny(repo, "\r\n\x00") {
			return "", nil, security.InvalidInputError("invalid repository target in fleet request")
		}
		if err := backstop.Check([]byte(repo)); err != nil {
			return "", nil, err
		}
		if seenRepos[repo] {
			return "", nil, security.InvalidInputError("duplicate repository target in fleet request")
		}
		seenRepos[repo] = true
		cleanRepos = append(cleanRepos, repo)
	}

	for _, arg := range req.Command {
		if err := backstop.Check([]byte(arg)); err != nil {
			return "", nil, err
		}
	}
	if err := backstop.Check([]byte(req.Prompt)); err != nil {
		return "", nil, err
	}
	if err := checkMapSecrets(backstop, req.Labels); err != nil {
		return "", nil, err
	}
	if err := checkMapSecrets(backstop, req.RequiredLabels); err != nil {
		return "", nil, err
	}
	if req.TriggerID != "" {
		if _, err := domain.NewTriggerID(req.TriggerID); err != nil {
			return "", nil, security.InvalidInputError("invalid trigger id")
		}
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	batchID := ""
	if len(cleanRepos) > 1 {
		id, err := randomHexID("batch-")
		if err != nil {
			return "", nil, err
		}
		batchID = id
	}

	runs := make([]domain.Run, 0, len(cleanRepos))
	for _, repo := range cleanRepos {
		runID, err := randomHexID("run-")
		if err != nil {
			return "", nil, err
		}
		labels := maps.Clone(req.Labels)
		if labels == nil {
			labels = make(map[string]string)
		}
		if batchID != "" {
			labels["batch_id"] = batchID
		}
		if req.TriggerSource != "" {
			labels["trigger_source"] = req.TriggerSource
		}
		if req.TriggerID != "" {
			labels["trigger_id"] = req.TriggerID
		}

		run := domain.Run{
			ID:        runID,
			Mode:      mode,
			Status:    domain.RunStatusPending,
			Repo:      repo,
			Harness:   harnessName,
			CreatedAt: now,
			UpdatedAt: now,
			Labels:    labels,
		}
		if err := st.CreateRun(ctx, run); err != nil {
			return "", nil, err
		}
		job := QueuedJob{
			RunID:          run.ID,
			Mode:           run.Mode,
			Repo:           run.Repo,
			Harness:        run.Harness,
			Command:        append([]string(nil), req.Command...),
			Prompt:         req.Prompt,
			RequiredLabels: maps.Clone(req.RequiredLabels),
			EnqueuedAt:     now,
		}
		if err := q.Enqueue(job); err != nil {
			run.Status = domain.RunStatusFailed
			run.Summary = "enqueue failed"
			run.UpdatedAt = now
			_ = st.UpdateRun(ctx, run)
			return "", nil, err
		}
		runs = append(runs, run)
	}
	return batchID, runs, nil
}

func checkMapSecrets(backstop *security.SecretBackstop, m map[string]string) error {
	for k, v := range m {
		if err := backstop.Check([]byte(k)); err != nil {
			return err
		}
		if err := backstop.Check([]byte(v)); err != nil {
			return err
		}
	}
	return nil
}

func randomHexID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", security.InvalidInputError("cannot generate random identifier")
	}
	return prefix + hex.EncodeToString(buf), nil
}
