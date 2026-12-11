package harness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func harnessSimSeeds(t *testing.T) []uint64 {
	t.Helper()
	if raw := strings.TrimSpace(os.Getenv("OAP_SIM_SEED")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("invalid OAP_SIM_SEED %q: %v", raw, err)
		}
		return []uint64{v}
	}
	count := 50
	if testing.Short() {
		count = 10
	}
	if raw := strings.TrimSpace(os.Getenv("OAP_SIM_SEEDS")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			t.Fatalf("invalid OAP_SIM_SEEDS %q", raw)
		}
		count = v
	}
	out := make([]uint64, count)
	for i := range count {
		out[i] = uint64(i + 1)
	}
	return out
}

func runHarnessSim(seed uint64) (string, error) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b9)) //nolint:gosec // deterministic seeded DST RNG in test (2026-12-10)
	bs := security.NewSecretBackstop()
	canary, err := security.GenerateCanary()
	if err != nil {
		return "", err
	}
	_, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess := newSession(StartConfig{
		RunID:    "sim-" + strconv.FormatUint(seed, 10),
		Runner:   &sandbox.DirectRunner{},
		Command:  []string{"sim"},
		Backstop: bs,
		Canary:   canary,
	}, cancel)

	synthSecret := "ghp_" + "SimSecret0123456789" + "AbCdEfGhIjKlMnOpQr"
	canaryLeaked := false
	canaryEmitAllowed := false

	go func() {
		sess.emit(domain.Event{
			Type:      "session.started",
			Timestamp: time.Unix(1700000000, 0).UTC(),
			Summary:   "started sim session",
			Metadata:  map[string]string{"harness": "sim"},
		})

		for step := range 40 {
			switch rng.IntN(4) {
			case 0:
				if !sess.emitSafeLine("output.stdout", "stdout", fmt.Sprintf("normal step %d", step), nil) {
					sess.finish(0, nil)
					return
				}
			case 1:
				if !sess.emitSafeLine("output.stderr", "stderr", "warn token="+synthSecret, nil) {
					sess.finish(0, nil)
					return
				}
			case 2:
				if !sess.emitSafeLine("acp.update", "acp", "ok status", map[string]string{"step": strconv.Itoa(step)}) {
					sess.finish(0, nil)
					return
				}
			case 3:
				// Inject canary with low probability; verify Session triggers abort without manual ErrCanaryLeak injection.
				if rng.IntN(10) == 0 {
					canaryLeaked = true
					if sess.emitSafeLine("output.stdout", "stdout", "leak="+canary.Token(), nil) {
						canaryEmitAllowed = true
					}
					sess.finish(0, nil)
					return
				}
			}
		}
		sess.finish(0, nil)
	}()

	var trace bytes.Buffer
	var prevSeq int64
	var sawBlocked bool
	for ev := range sess.Events() {
		if ev.Type == "security.blocked" {
			sawBlocked = true
		}
		if ev.Seq != prevSeq+1 {
			return "", fmt.Errorf("seed=%d non-monotonic seq: prev=%d got=%d", seed, prevSeq, ev.Seq)
		}
		prevSeq = ev.Seq
		if strings.Contains(ev.Summary, synthSecret) {
			return "", fmt.Errorf("seed=%d leaked secret in event summary", seed)
		}
		if strings.Contains(ev.Summary, canary.Token()) {
			return "", fmt.Errorf("seed=%d leaked canary in event summary", seed)
		}
		keys := make([]string, 0, len(ev.Metadata))
		for k := range ev.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		_, _ = fmt.Fprintf(&trace, "seq=%d type=%s summary=%s", ev.Seq, ev.Type, ev.Summary)
		for _, k := range keys {
			v := ev.Metadata[k]
			if strings.Contains(v, synthSecret) || strings.Contains(v, canary.Token()) {
				return "", fmt.Errorf("seed=%d leaked sensitive value in metadata %s", seed, k)
			}
			_, _ = fmt.Fprintf(&trace, " %s=%s", k, v)
		}
		trace.WriteByte('\n')
	}

	code, werr := sess.Wait()
	if canaryLeaked {
		if canaryEmitAllowed {
			return "", fmt.Errorf("seed=%d emitSafeLine unexpectedly accepted canary line", seed)
		}
		if !sawBlocked || code == 0 || !errors.Is(werr, security.ErrCanaryLeak) {
			return "", fmt.Errorf("seed=%d canary leaked: sawBlocked=%v code=%d werr=%w", seed, sawBlocked, code, werr)
		}
	}
	_, _ = fmt.Fprintf(&trace, "exit=%d err=%v\n", code, werr != nil)
	sum := sha256.Sum256(trace.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func TestDeterministicSimulationHarnessReplay(t *testing.T) {
	for _, seed := range harnessSimSeeds(t) {
		h1, err1 := runHarnessSim(seed)
		if err1 != nil {
			t.Fatalf("harness sim failed for seed %d: %v", seed, err1)
		}
		h2, err2 := runHarnessSim(seed)
		if err2 != nil {
			t.Fatalf("harness replay failed for seed %d: %v", seed, err2)
		}
		if h1 != h2 {
			t.Fatalf("non-deterministic harness simulation hash for seed %d: %s vs %s", seed, h1, h2)
		}
	}
}
