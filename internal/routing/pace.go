// Package routing implements ordered role-table routing, read-only Pace allowance
// inspection, companion tool status probing, and atomic concurrent allowance claims.
package routing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultPaceTimeout  = 3 * time.Second
	maxPaceStdoutBytes  = 1 << 20
	maxPaceFutureSkew   = 5 * time.Minute
	paceExpectedSchema  = 2
	redactedPlaceholder = "[redacted]"
)

// PaceReader probes `pace status --format json` strictly read-only on stdout with a bounded
// timeout. It never reads provider credential/session directories directly and never proxies tokens.
type PaceReader struct {
	Binary     string
	FixtureDir string
	FixedNow   *int64
	Timeout    time.Duration
	MaxAge     time.Duration
	Now        func() time.Time
	Backstop   *security.SecretBackstop
}

// NewPaceReader creates a PaceReader with safe defaults (3s timeout, maxAge freshness window).
func NewPaceReader(maxAge time.Duration, backstop *security.SecretBackstop) *PaceReader {
	if maxAge <= 0 {
		maxAge = domain.DefaultPaceMaxAgeSec * time.Second
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &PaceReader{
		Binary:   "pace",
		Timeout:  defaultPaceTimeout,
		MaxAge:   maxAge,
		Backstop: backstop,
	}
}

type paceRawSnapshot struct {
	SchemaVersion      int               `json:"schema_version"`
	CapturedAtUnixSecs int64             `json:"captured_at_unix_secs"`
	Providers          []paceRawProvider `json:"providers"`
}

type paceRawProvider struct {
	ID           string       `json:"id"`
	DisplayName  string       `json:"display_name"`
	ShortCode    string       `json:"short_code"`
	SourceHealth string       `json:"source_health"`
	State        paceRawState `json:"state"`
}

type paceRawState struct {
	Status    string          `json:"status"`
	Reason    string          `json:"reason"`
	Hint      string          `json:"hint"`
	PlanLabel string          `json:"plan_label"`
	Windows   []paceRawWindow `json:"windows"`
}

type paceRawWindow struct {
	Kind               string      `json:"kind"`
	Used               float64     `json:"used"`
	Elapsed            float64     `json:"elapsed"`
	WindowSecs         int64       `json:"window_secs"`
	ResetsInSecs       int64       `json:"resets_in_secs"`
	Pace               paceRawPace `json:"pace"`
	ObservedAtUnixSecs int64       `json:"observed_at_unix_secs"`
}

type paceRawPace struct {
	Kind     string   `json:"kind"`
	Headroom *float64 `json:"headroom"`
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() >= l.limit {
		l.overflow = true
		return len(p), nil
	}
	rem := l.limit - l.buf.Len()
	if len(p) > rem {
		l.overflow = true
		_, _ = l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (r *PaceReader) effectiveNow() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	if r != nil && r.FixedNow != nil {
		return time.Unix(*r.FixedNow, 0).UTC()
	}
	return time.Now().UTC()
}

func (r *PaceReader) effectiveMaxAge() time.Duration {
	if r != nil && r.MaxAge > 0 {
		return r.MaxAge
	}
	return domain.DefaultPaceMaxAgeSec * time.Second
}

func (r *PaceReader) effectiveTimeout() time.Duration {
	if r != nil && r.Timeout > 0 {
		return r.Timeout
	}
	return defaultPaceTimeout
}

func (r *PaceReader) backstop() *security.SecretBackstop {
	if r != nil && r.Backstop != nil {
		return r.Backstop
	}
	return security.NewSecretBackstop()
}

func sanitizeText(raw string, maxLen int, bs *security.SecretBackstop) string {
	cleaned := strings.Map(func(ch rune) rune {
		if ch < 0x20 || ch == 0x7f {
			return -1
		}
		return ch
	}, strings.TrimSpace(raw))
	if cleaned == "" {
		return ""
	}
	// Scan full text BEFORE truncation so a secret near maxLen cannot be sliced below regex bounds.
	if bs != nil && bs.Check([]byte(cleaned)) != nil {
		return redactedPlaceholder
	}
	if maxLen > 0 {
		runes := []rune(cleaned)
		if len(runes) > maxLen {
			cleaned = string(runes[:maxLen])
		}
	}
	return cleaned
}

// Read executes `pace status --format json` (stdout only) and parses a sanitized
// PaceAllowanceSnapshot. Missing binaries, non-zero exits, malformed JSON, non-live_local
// sources, degraded providers, and stale windows degrade safely to `unknown`.
func (r *PaceReader) Read(ctx context.Context) domain.PaceAllowanceSnapshot {
	now := r.effectiveNow()
	maxAge := r.effectiveMaxAge()
	maxAgeSec := int(maxAge / time.Second)
	snap := domain.PaceAllowanceSnapshot{
		CheckedAt: now,
		MaxAgeSec: maxAgeSec,
		Providers: make(map[string]domain.PaceProviderReading),
	}

	if r == nil {
		snap.Reason = "pace_unavailable"
		return snap
	}

	bin := strings.TrimSpace(r.Binary)
	if bin == "" {
		bin = "pace"
	}
	if _, err := exec.LookPath(bin); err != nil {
		snap.Reason = "pace_unavailable"
		return snap
	}

	args := []string{"status", "--format", "json"}
	if strings.TrimSpace(r.FixtureDir) != "" {
		args = append(args, "--fixture-dir", strings.TrimSpace(r.FixtureDir))
		if r.FixedNow != nil {
			args = append(args, "--now", strconv.FormatInt(*r.FixedNow, 10))
		}
	}

	tctx, cancel := context.WithTimeout(ctx, r.effectiveTimeout())
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, args...) //nolint:gosec // invokes operator-configured read-only pace CLI with fixed status args (2026-12-24)
	stdout := &limitedBuffer{limit: maxPaceStdoutBytes}
	cmd.Stdout = stdout
	// Strictly discard stderr: Pace emits warnings to stderr and pure JSON to stdout.
	cmd.Stderr = io.Discard

	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			snap.Reason = "pace_unavailable"
		} else {
			snap.Reason = "pace_exec_failed"
		}
		return snap
	}
	if stdout.overflow {
		snap.Reason = "pace_malformed_json"
		return snap
	}

	return parsePaceJSON(stdout.buf.Bytes(), now, maxAge, r.backstop())
}

func parsePaceJSON(raw []byte, now time.Time, maxAge time.Duration, bs *security.SecretBackstop) domain.PaceAllowanceSnapshot {
	maxAgeSec := int(maxAge / time.Second)
	snap := domain.PaceAllowanceSnapshot{
		CheckedAt: now,
		MaxAgeSec: maxAgeSec,
		Providers: make(map[string]domain.PaceProviderReading),
	}

	var parsed paceRawSnapshot
	if err := json.Unmarshal(raw, &parsed); err != nil {
		snap.Reason = "pace_malformed_json"
		return snap
	}
	if parsed.SchemaVersion != paceExpectedSchema {
		snap.Reason = "pace_unsupported_schema"
		return snap
	}

	snap.Available = true
	snap.SchemaVersion = parsed.SchemaVersion
	if parsed.CapturedAtUnixSecs > 0 {
		ts := time.Unix(parsed.CapturedAtUnixSecs, 0).UTC()
		snap.CapturedAt = &ts
	}

	for _, p := range parsed.Providers {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			continue
		}
		if _, rerr := domain.NewRoleName(id); rerr != nil {
			continue
		}
		if bs != nil && bs.Check([]byte(id)) != nil {
			continue
		}
		reading := evaluateRawProvider(p, now, maxAge, bs)
		snap.Providers[id] = reading
	}
	return snap
}

func evaluateRawProvider(p paceRawProvider, now time.Time, maxAge time.Duration, bs *security.SecretBackstop) domain.PaceProviderReading {
	reading := domain.PaceProviderReading{
		ProviderID:   strings.TrimSpace(p.ID),
		DisplayName:  sanitizeText(p.DisplayName, 128, bs),
		ShortCode:    sanitizeText(p.ShortCode, 64, bs),
		SourceHealth: sanitizeText(p.SourceHealth, 64, bs),
		StateStatus:  sanitizeText(p.State.Status, 64, bs),
		PlanLabel:    sanitizeText(p.State.PlanLabel, 128, bs),
		Status:       domain.PaceStatusUnknown,
	}

	if strings.TrimSpace(p.SourceHealth) != "live_local" {
		reading.Reason = "source_not_live_local"
		return reading
	}
	if strings.TrimSpace(p.State.Status) != "active" {
		reading.Reason = "state_not_active"
		return reading
	}
	if len(p.State.Windows) == 0 {
		reading.Reason = "no_windows"
		return reading
	}

	var (
		anyInvalid  bool
		anyStale    bool
		anyExhaust  bool
		minRem      float64
		hasMinRem   bool
		minHeadroom float64
		hasMinHead  bool
		oldestObs   *time.Time
		windowsOut  = make([]domain.PaceWindowReading, 0, len(p.State.Windows))
	)

	for _, w := range p.State.Windows {
		used := w.Used
		elapsed := w.Elapsed
		if math.IsNaN(used) || math.IsInf(used, 0) || used < 0 ||
			math.IsNaN(elapsed) || math.IsInf(elapsed, 0) || elapsed < 0 ||
			w.WindowSecs < 0 || w.ResetsInSecs < 0 {
			anyInvalid = true
			continue
		}
		if w.Pace.Headroom != nil && (math.IsNaN(*w.Pace.Headroom) || math.IsInf(*w.Pace.Headroom, 0)) {
			anyInvalid = true
			continue
		}

		rem := 1.0 - used
		if rem < 0 {
			rem = 0
		} else if rem > 1 {
			rem = 1
		}

		var obsPtr *time.Time
		wStale := true
		if w.ObservedAtUnixSecs > 0 {
			obs := time.Unix(w.ObservedAtUnixSecs, 0).UTC()
			obsPtr = &obs
			age := now.Sub(obs)
			if age <= maxAge && obs.Sub(now) <= maxPaceFutureSkew {
				wStale = false
			}
			if oldestObs == nil || obs.Before(*oldestObs) {
				obsCopy := obs
				oldestObs = &obsCopy
			}
		}
		if wStale {
			anyStale = true
		}

		paceKind := sanitizeText(w.Pace.Kind, 64, bs)
		if used >= 1.0 || strings.EqualFold(paceKind, "exhausted") {
			anyExhaust = true
		}

		effHeadroom := rem
		var headroomCopy *float64
		if w.Pace.Headroom != nil {
			hVal := *w.Pace.Headroom
			headroomCopy = &hVal
			if hVal < effHeadroom {
				effHeadroom = hVal
			}
		}

		if !hasMinRem || rem < minRem {
			minRem = rem
			hasMinRem = true
		}
		if !hasMinHead || effHeadroom < minHeadroom {
			minHeadroom = effHeadroom
			hasMinHead = true
		}

		windowsOut = append(windowsOut, domain.PaceWindowReading{
			Kind:         sanitizeText(w.Kind, 64, bs),
			Used:         used,
			Elapsed:      elapsed,
			WindowSecs:   w.WindowSecs,
			ResetsInSecs: w.ResetsInSecs,
			PaceKind:     paceKind,
			Headroom:     headroomCopy,
			Remaining:    rem,
			ObservedAt:   obsPtr,
			Stale:        wStale,
		})
	}

	reading.Windows = windowsOut
	reading.ObservedAt = oldestObs
	if hasMinRem {
		v := minRem
		reading.MinRemaining = &v
	}
	if hasMinHead {
		v := minHeadroom
		reading.MinHeadroom = &v
	}

	if anyInvalid {
		reading.Status = domain.PaceStatusUnknown
		reading.Reason = "invalid_reading"
		return reading
	}
	if anyStale {
		reading.Stale = true
		reading.Status = domain.PaceStatusUnknown
		reading.Reason = "stale_reading"
		return reading
	}
	if anyExhaust {
		reading.Exhausted = true
		reading.Status = domain.PaceStatusExhausted
		reading.Reason = "pace_exhausted"
		return reading
	}
	reading.Status = domain.PaceStatusHealthy
	return reading
}
