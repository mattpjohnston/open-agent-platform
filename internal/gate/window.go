package gate

import (
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// WindowDecision reports whether a timestamp falls inside an active publish_window.
type WindowDecision struct {
	Allowed    bool      `json:"allowed"`
	Now        time.Time `json:"now"`
	Timezone   string    `json:"timezone"`
	NextOpenAt time.Time `json:"next_open_at,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

// EvaluatePublishWindow evaluates win at instant now and computes NextOpenAt when closed.
func EvaluatePublishWindow(win domain.PublishWindow, now time.Time) (WindowDecision, error) {
	if err := win.Validate(); err != nil {
		return WindowDecision{}, security.InvalidInputError("invalid publish_window configuration")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	loc, tzName, err := resolveWindowLocation(strings.TrimSpace(win.Timezone))
	if err != nil {
		return WindowDecision{}, err
	}

	allowedDays, hasDayFilter := buildWeekdaySet(win.Days)
	startStr := strings.TrimSpace(win.Start)
	endStr := strings.TrimSpace(win.End)
	hasHours := startStr != ""
	var startMin, endMin int
	if hasHours {
		startMin, _ = domain.ParseClockMinutes(startStr)
		endMin, _ = domain.ParseClockMinutes(endStr)
	}

	isOpenAt := func(candidate time.Time) bool {
		lt := candidate.In(loc)
		min := lt.Hour()*60 + lt.Minute()
		if !hasHours {
			return !hasDayFilter || allowedDays[lt.Weekday()]
		}
		if startMin < endMin {
			if min < startMin || min >= endMin {
				return false
			}
			return !hasDayFilter || allowedDays[lt.Weekday()]
		}
		// Overnight interval [startMin, 1440) on day D continues into [0, endMin) on D+1.
		if min >= startMin {
			return !hasDayFilter || allowedDays[lt.Weekday()]
		}
		if min < endMin {
			prevDay := (lt.Weekday() + 6) % 7
			return !hasDayFilter || allowedDays[prevDay]
		}
		return false
	}

	nowUTC := now.UTC()
	if isOpenAt(nowUTC) {
		return WindowDecision{
			Allowed:  true,
			Now:      nowUTC,
			Timezone: tzName,
		}, nil
	}

	nextOpen := findNextOpenInstant(nowUTC, loc, startMin, hasHours, isOpenAt)
	return WindowDecision{
		Allowed:    false,
		Now:        nowUTC,
		Timezone:   tzName,
		NextOpenAt: nextOpen,
		Reason:     "outside configured publish_window",
	}, nil
}

func resolveWindowLocation(spec string) (*time.Location, string, error) {
	if spec == "" || spec == "UTC" {
		return time.UTC, "UTC", nil
	}
	if spec == "Local" {
		return time.Local, "Local", nil
	}
	offsetSpec := spec
	if strings.HasPrefix(offsetSpec, "UTC") && len(offsetSpec) == 9 {
		offsetSpec = offsetSpec[3:]
	}
	if len(offsetSpec) == 6 && (offsetSpec[0] == '+' || offsetSpec[0] == '-') && offsetSpec[3] == ':' {
		mins, ok := domain.ParseClockMinutes(offsetSpec[1:])
		if ok {
			sec := mins * 60
			if offsetSpec[0] == '-' {
				sec = -sec
			}
			return time.FixedZone(spec, sec), spec, nil
		}
	}
	loc, err := time.LoadLocation(spec)
	if err != nil {
		return nil, "", security.InvalidInputError("unknown publish_window timezone")
	}
	return loc, spec, nil
}

func buildWeekdaySet(days []string) ([7]bool, bool) {
	var set [7]bool
	if len(days) == 0 {
		return set, false
	}
	for _, raw := range days {
		wd, ok := domain.ParseWeekday(raw)
		if ok {
			set[wd] = true
		}
	}
	return set, true
}

func findNextOpenInstant(now time.Time, loc *time.Location, startMin int, hasHours bool, isOpenAt func(time.Time) bool) time.Time {
	localNow := now.In(loc)
	baseDay := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, loc)
	startHour, startMinute := startMin/60, startMin%60

	var earliest time.Time
	for dayOffset := 0; dayOffset <= 8; dayOffset++ {
		dayStart := baseDay.AddDate(0, 0, dayOffset)
		candidates := []time.Time{dayStart}
		if hasHours {
			candidates = append(candidates, time.Date(dayStart.Year(), dayStart.Month(), dayStart.Day(), startHour, startMinute, 0, 0, loc))
		}
		for _, cand := range candidates {
			if !cand.After(now) {
				continue
			}
			if isOpenAt(cand) && (earliest.IsZero() || cand.Before(earliest)) {
				earliest = cand.UTC()
			}
		}
	}
	return earliest
}
