package gate

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func propSeed(t *testing.T) uint64 {
	t.Helper()
	if raw := strings.TrimSpace(os.Getenv("OAP_PROP_SEED")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("invalid OAP_PROP_SEED %q: %v", raw, err)
		}
		return v
	}
	return 73
}

func TestPropertyGateScopeDominanceAndWindowNextOpen(t *testing.T) {
	t.Parallel()
	seed := propSeed(t)
	rng := rand.New(rand.NewPCG(seed, seed^0x7a11)) //nolint:gosec // deterministic seeded RNG in property test (2026-12-11)

	dirs := []string{"internal", "cmd", "docs", "pkg"}
	files := []string{"a.go", "b.md", "secret.txt", "sub/x.go"}
	days := []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	zones := []string{"UTC", "America/Los_Angeles", "UTC+05:30", "UTC-04:00"}

	const iterations = 600
	for i := range iterations {
		d := dirs[rng.IntN(len(dirs))]
		f := files[rng.IntN(len(files))]
		target := d + "/" + f
		patch := fmt.Sprintf("diff --git a/%s b/%s\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+x\n", target, target, target)

		// Denied paths MUST always override wildcard allowed_paths.
		rep, err := EvaluateDiffScope([]byte(patch), []string{"**"}, []string{"**/" + f})
		if err == nil || rep.Allowed || len(rep.Denied) != 1 {
			t.Fatalf("seed=%d iter=%d: denied path failed to override allowlist ** for %s: rep=%+v err=%v", seed, i, target, rep, err)
		}

		// PublishWindow NextOpenAt, when non-zero, must always evaluate Allowed == true.
		d1 := days[rng.IntN(len(days))]
		d2 := days[rng.IntN(len(days))]
		sh := rng.IntN(24)
		eh := (sh + 1 + rng.IntN(16)) % 24
		win := domain.PublishWindow{
			Timezone: zones[rng.IntN(len(zones))],
			Days:     []string{d1, d2},
			Start:    fmt.Sprintf("%02d:00", sh),
			End:      fmt.Sprintf("%02d:30", eh),
		}
		now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rng.IntN(200)) * time.Hour)
		dec, werr := EvaluatePublishWindow(win, now)
		if werr != nil {
			t.Fatalf("seed=%d iter=%d: valid PublishWindow %+v errored: %v", seed, i, win, werr)
		}
		if !dec.Allowed && !dec.NextOpenAt.IsZero() {
			nextDec, nerr := EvaluatePublishWindow(win, dec.NextOpenAt)
			if nerr != nil || !nextDec.Allowed {
				t.Fatalf("seed=%d iter=%d: NextOpenAt %v was not open (%+v err=%v) for win=%+v", seed, i, dec.NextOpenAt, nextDec, nerr, win)
			}
		}
	}
}
