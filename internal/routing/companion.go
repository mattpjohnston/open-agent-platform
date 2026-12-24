package routing

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultCompanionTimeout = 2 * time.Second
	maxVersionOutputBytes   = 4096
)

// CompanionInspector performs strictly read-only availability checks for optional local
// companion CLIs (pace, baro, cede) with bounded timeouts and SecretBackstop scrubbing.
type CompanionInspector struct {
	Pace       *PaceReader
	BaroBinary string
	CedeBinary string
	Timeout    time.Duration
	Now        func() time.Time
	Backstop   *security.SecretBackstop
}

// NewCompanionInspector returns a read-only CompanionInspector with safe defaults.
func NewCompanionInspector(pace *PaceReader, backstop *security.SecretBackstop) *CompanionInspector {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if pace == nil {
		pace = NewPaceReader(0, backstop)
	}
	return &CompanionInspector{
		Pace:       pace,
		BaroBinary: "baro",
		CedeBinary: "cede",
		Timeout:    defaultCompanionTimeout,
		Backstop:   backstop,
	}
}

// Inspect returns a read-only SystemCompanionStatus snapshot without mutating any local state.
func (ci *CompanionInspector) Inspect(ctx context.Context) domain.SystemCompanionStatus {
	now := time.Now().UTC()
	if ci != nil && ci.Now != nil {
		now = ci.Now().UTC()
	}
	bs := security.NewSecretBackstop()
	timeout := defaultCompanionTimeout
	baroBin := "baro"
	cedeBin := "cede"
	var paceReader *PaceReader
	if ci != nil {
		if ci.Backstop != nil {
			bs = ci.Backstop
		}
		if ci.Timeout > 0 {
			timeout = ci.Timeout
		}
		if strings.TrimSpace(ci.BaroBinary) != "" {
			baroBin = strings.TrimSpace(ci.BaroBinary)
		}
		if strings.TrimSpace(ci.CedeBinary) != "" {
			cedeBin = strings.TrimSpace(ci.CedeBinary)
		}
		paceReader = ci.Pace
	}
	if paceReader == nil {
		paceReader = NewPaceReader(0, bs)
	}

	paceSnap := paceReader.Read(ctx)
	paceTool := domain.CompanionToolStatus{Name: "pace"}
	switch {
	case paceSnap.Available:
		liveCount := 0
		for _, p := range paceSnap.Providers {
			if p.Status == domain.PaceStatusHealthy || p.Status == domain.PaceStatusExhausted {
				liveCount++
			}
		}
		paceTool.Status = "available"
		paceTool.Detail = fmt.Sprintf("%d/%d providers live", liveCount, len(paceSnap.Providers))
	case paceSnap.Reason == "pace_unavailable":
		paceTool.Status = "unavailable"
	default:
		paceTool.Status = "degraded"
		paceTool.Detail = sanitizeText(paceSnap.Reason, 128, bs)
	}

	var paceData *domain.PaceAllowanceSnapshot
	if paceSnap.Available {
		snapCopy := paceSnap
		paceData = &snapCopy
	}

	return domain.SystemCompanionStatus{
		CheckedAt:     now,
		Pace:          paceTool,
		PaceAllowance: paceData,
		Baro:          probeVersionCLI(ctx, "baro", baroBin, timeout, bs),
		Cede:          probeVersionCLI(ctx, "cede", cedeBin, timeout, bs),
	}
}

func probeVersionCLI(ctx context.Context, name, binary string, timeout time.Duration, bs *security.SecretBackstop) domain.CompanionToolStatus {
	st := domain.CompanionToolStatus{Name: name}
	path, err := exec.LookPath(binary)
	if err != nil {
		st.Status = "unavailable"
		return st
	}

	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, path, "--version") //nolint:gosec // read-only --version probe on resolved companion binary (2026-12-24)
	stdout := &limitedBuffer{limit: maxVersionOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		st.Status = "degraded"
		st.Detail = "version_probe_failed"
		return st
	}

	firstLine := ""
	for _, line := range strings.Split(stdout.buf.String(), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			firstLine = trimmed
			break
		}
	}
	st.Status = "available"
	st.Version = sanitizeText(firstLine, 128, bs)
	return st
}
