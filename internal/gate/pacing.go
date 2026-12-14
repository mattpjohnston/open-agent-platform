package gate

import (
	"context"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// PacingDecision reports pending human-attention queue and hourly channel saturation.
type PacingDecision struct {
	Allowed            bool   `json:"allowed"`
	PendingForHuman    int    `json:"pending_for_human"`
	MaxPendingPerHuman int    `json:"max_pending_per_human"`
	OutboundInLastHour int    `json:"outbound_in_last_hour"`
	MaxOutboundPerHour int    `json:"max_outbound_per_channel_hour"`
	Reason             string `json:"reason,omitempty"`
}

// CheckPacing enforces PacingBudget caps against persisted pending gates and recent outbound events.
func CheckPacing(
	ctx context.Context,
	st store.Store,
	budget domain.PacingBudget,
	assignee string,
	channel string,
	now time.Time,
) (PacingDecision, error) {
	if st == nil {
		return PacingDecision{}, security.InvalidInputError("store is required for pacing check")
	}
	if err := budget.Validate(); err != nil {
		return PacingDecision{}, security.InvalidInputError("invalid pacing_budget configuration")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	dec := PacingDecision{
		Allowed:            true,
		MaxPendingPerHuman: budget.MaxPendingPerHuman,
		MaxOutboundPerHour: budget.MaxOutboundPerChannelHour,
	}

	if budget.MaxPendingPerHuman > 0 {
		pending, err := st.CountPendingGates(ctx, strings.TrimSpace(assignee))
		if err != nil {
			return PacingDecision{}, err
		}
		dec.PendingForHuman = pending
		if pending >= budget.MaxPendingPerHuman {
			dec.Allowed = false
			dec.Reason = "pending_per_human_saturated"
			return dec, security.GateBlockedError("pending human gates reached pacing_budget limit")
		}
	}

	if budget.MaxOutboundPerChannelHour > 0 {
		effectiveChannel := strings.TrimSpace(channel)
		if effectiveChannel == "" {
			effectiveChannel = "default"
		}
		count, err := st.CountOutboundEventsSince(ctx, effectiveChannel, now.UTC().Add(-time.Hour))
		if err != nil {
			return PacingDecision{}, err
		}
		dec.OutboundInLastHour = count
		if count >= budget.MaxOutboundPerChannelHour {
			dec.Allowed = false
			dec.Reason = "outbound_channel_rate_saturated"
			return dec, security.GateBlockedError("hourly outbound channel rate reached pacing_budget limit")
		}
	}

	return dec, nil
}
