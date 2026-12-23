package domain

import (
	"math"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func float64Ptr(v float64) *float64 {
	return &v
}

func TestSandboxResourceCapsValidationAndFormatting(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name    string
		caps    SandboxResourceCaps
		wantMem string
		wantCPU string
	}{
		{
			name:    "zero_unset",
			caps:    SandboxResourceCaps{},
			wantMem: "",
			wantCPU: "",
		},
		{
			name: "min_bounds",
			caps: SandboxResourceCaps{
				MemoryMB:      MinSandboxMemoryMB,
				CPUs:          MinSandboxCPUs,
				VerifyTimeout: time.Millisecond,
			},
			wantMem: "6m",
			wantCPU: "0.01",
		},
		{
			name: "fractional_cpus_and_typical_memory",
			caps: SandboxResourceCaps{
				MemoryMB:      512,
				CPUs:          1.5,
				VerifyTimeout: 5 * time.Minute,
			},
			wantMem: "512m",
			wantCPU: "1.5",
		},
		{
			name: "nanocpu_exact_9_decimals",
			caps: SandboxResourceCaps{
				MemoryMB:      256,
				CPUs:          0.123456789,
				VerifyTimeout: 90 * time.Second,
			},
			wantMem: "256m",
			wantCPU: "0.123456789",
		},
		{
			name: "max_bounds",
			caps: SandboxResourceCaps{
				MemoryMB:      MaxSandboxMemoryMB,
				CPUs:          MaxSandboxCPUs,
				VerifyTimeout: MaxSandboxVerifyTimeout,
			},
			wantMem: "1048576m",
			wantCPU: "1024",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.caps.Validate(); err != nil {
				t.Fatalf("expected valid caps %+v, got err=%v", tc.caps, err)
			}
			if got := tc.caps.FormatDockerMemory(); got != tc.wantMem {
				t.Fatalf("FormatDockerMemory() = %q, want %q", got, tc.wantMem)
			}
			if got := tc.caps.FormatDockerCPUs(); got != tc.wantCPU {
				t.Fatalf("FormatDockerCPUs() = %q, want %q", got, tc.wantCPU)
			}
		})
	}

	invalidCases := []struct {
		name string
		caps SandboxResourceCaps
	}{
		{"negative_memory", SandboxResourceCaps{MemoryMB: -1}},
		{"below_min_memory_1", SandboxResourceCaps{MemoryMB: 1}},
		{"below_min_memory_5", SandboxResourceCaps{MemoryMB: MinSandboxMemoryMB - 1}},
		{"overflow_memory", SandboxResourceCaps{MemoryMB: MaxSandboxMemoryMB + 1}},
		{"negative_cpus", SandboxResourceCaps{CPUs: -0.5}},
		{"negative_zero_cpus", SandboxResourceCaps{CPUs: math.Copysign(0, -1)}},
		{"nan_cpus", SandboxResourceCaps{CPUs: math.NaN()}},
		{"pos_inf_cpus", SandboxResourceCaps{CPUs: math.Inf(1)}},
		{"neg_inf_cpus", SandboxResourceCaps{CPUs: math.Inf(-1)}},
		{"below_min_cpus", SandboxResourceCaps{CPUs: 0.009}},
		{"tiny_underflow_cpus", SandboxResourceCaps{CPUs: 1e-12}},
		{"excess_precision_cpus_10_decimals", SandboxResourceCaps{CPUs: 0.1234567895}},
		{"excess_precision_one_third", SandboxResourceCaps{CPUs: 1.0 / 3.0}},
		{"overflow_cpus", SandboxResourceCaps{CPUs: MaxSandboxCPUs + 0.01}},
		{"negative_verify_timeout", SandboxResourceCaps{VerifyTimeout: -time.Second}},
		{"overflow_verify_timeout", SandboxResourceCaps{VerifyTimeout: MaxSandboxVerifyTimeout + time.Nanosecond}},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.caps.Validate(); err == nil {
				t.Fatalf("expected invalid caps %+v to fail validation", tc.caps)
			}
		})
	}

	if got := (SandboxResourceCaps{MemoryMB: -10}).FormatDockerMemory(); got != "" {
		t.Fatalf("expected empty memory format for negative value, got %q", got)
	}
	for _, badCPU := range []float64{-1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := (SandboxResourceCaps{CPUs: badCPU}).FormatDockerCPUs(); got != "" {
			t.Fatalf("expected empty cpu format for %v, got %q", badCPU, got)
		}
	}
}

func TestParseVerifyTimeoutAndRepoConfigResourceCaps(t *testing.T) {
	t.Parallel()

	valid := []struct {
		raw  string
		want time.Duration
	}{
		{"", 0},
		{"250ms", 250 * time.Millisecond},
		{"90s", 90 * time.Second},
		{" 5m ", 5 * time.Minute},
		{"24h", 24 * time.Hour},
	}
	for _, tc := range valid {
		got, err := ParseVerifyTimeout(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParseVerifyTimeout(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
		}
	}

	invalid := []string{
		"   ",
		"0",
		"0s",
		"-5s",
		"300",
		"forever",
		"25h",
		"9999999999h",
		"5m\n",
		"5m\x00",
	}
	for _, raw := range invalid {
		if got, err := ParseVerifyTimeout(raw); err == nil {
			t.Fatalf("ParseVerifyTimeout(%q) succeeded with %v; want error", raw, got)
		}
	}

	rc := RepoConfig{
		Image:         "alpine:latest",
		MemoryMB:      512,
		CPUs:          1.5,
		VerifyTimeout: "2m30s",
	}
	if err := rc.Validate(); err != nil {
		t.Fatalf("valid RepoConfig failed: %v", err)
	}
	caps, err := rc.ResourceCaps()
	if err != nil {
		t.Fatalf("ResourceCaps failed: %v", err)
	}
	if caps.MemoryMB != 512 || caps.CPUs != 1.5 || caps.VerifyTimeout != 150*time.Second {
		t.Fatalf("unexpected ResourceCaps: %+v", caps)
	}

	for _, bad := range []RepoConfig{
		{MemoryMB: -1},
		{MemoryMB: 4},
		{CPUs: math.NaN()},
		{CPUs: -1},
		{CPUs: 0.1234567895},
		{VerifyTimeout: "0s"},
		{VerifyTimeout: "bad"},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid RepoConfig %+v to fail Validate", bad)
		}
	}
}

func TestTightenSandboxResourceCapsMonotonicAndProperty(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		ceiling   SandboxResourceCaps
		requested SandboxResourceCaps
		want      SandboxResourceCaps
		wantErr   bool
	}{
		{
			name:      "both_unset",
			ceiling:   SandboxResourceCaps{},
			requested: SandboxResourceCaps{},
			want:      SandboxResourceCaps{},
		},
		{
			name:      "repo_tightens_below_ceiling",
			ceiling:   SandboxResourceCaps{MemoryMB: 2048, CPUs: 4.0, VerifyTimeout: 10 * time.Minute},
			requested: SandboxResourceCaps{MemoryMB: 512, CPUs: 1.5, VerifyTimeout: 2 * time.Minute},
			want:      SandboxResourceCaps{MemoryMB: 512, CPUs: 1.5, VerifyTimeout: 2 * time.Minute},
		},
		{
			name:      "repo_exceeds_ceiling_clamped_monotonically",
			ceiling:   SandboxResourceCaps{MemoryMB: 1024, CPUs: 2.0, VerifyTimeout: 3 * time.Minute},
			requested: SandboxResourceCaps{MemoryMB: 4096, CPUs: 8.0, VerifyTimeout: 15 * time.Minute},
			want:      SandboxResourceCaps{MemoryMB: 1024, CPUs: 2.0, VerifyTimeout: 3 * time.Minute},
		},
		{
			name:      "mixed_per_dimension_clamping_and_tightening",
			ceiling:   SandboxResourceCaps{MemoryMB: 1024, CPUs: 2.0, VerifyTimeout: 5 * time.Minute},
			requested: SandboxResourceCaps{MemoryMB: 2048, CPUs: 0.5, VerifyTimeout: 0},
			want:      SandboxResourceCaps{MemoryMB: 1024, CPUs: 0.5, VerifyTimeout: 5 * time.Minute},
		},
		{
			name:      "ceiling_unset_uses_repo_caps",
			ceiling:   SandboxResourceCaps{},
			requested: SandboxResourceCaps{MemoryMB: 256, CPUs: 0.5, VerifyTimeout: time.Minute},
			want:      SandboxResourceCaps{MemoryMB: 256, CPUs: 0.5, VerifyTimeout: time.Minute},
		},
		{
			name:      "invalid_ceiling_rejected",
			ceiling:   SandboxResourceCaps{MemoryMB: -1},
			requested: SandboxResourceCaps{MemoryMB: 512},
			wantErr:   true,
		},
		{
			name:      "invalid_requested_rejected",
			ceiling:   SandboxResourceCaps{CPUs: 2.0},
			requested: SandboxResourceCaps{CPUs: math.NaN()},
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TightenSandboxResourceCaps(tc.ceiling, tc.requested)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("TightenSandboxResourceCaps(%+v, %+v) = %+v, want %+v", tc.ceiling, tc.requested, got, tc.want)
			}
		})
	}

	// Property test: monotonic meet-semilattice invariants.
	seed := propSeed(t)
	rng := rand.New(rand.NewPCG(seed^0x51a9, seed^0xcafebabe))
	sampleCap := func() SandboxResourceCaps {
		var c SandboxResourceCaps
		if rng.IntN(4) != 0 {
			c.MemoryMB = MinSandboxMemoryMB + rng.IntN(16384)
		}
		if rng.IntN(4) != 0 {
			c.CPUs = float64(1+rng.IntN(6400)) / 100.0
		}
		if rng.IntN(4) != 0 {
			c.VerifyTimeout = time.Duration(1+rng.IntN(3600)) * time.Second
		}
		return c
	}

	for i := range 1500 {
		a := sampleCap()
		b := sampleCap()
		c := sampleCap()

		ab, err := TightenSandboxResourceCaps(a, b)
		if err != nil {
			t.Fatalf("iter=%d valid inputs failed: %v", i, err)
		}
		ba, err := TightenSandboxResourceCaps(b, a)
		if err != nil || ab != ba {
			t.Fatalf("iter=%d commutativity violated: ab=%+v ba=%+v err=%v", i, ab, ba, err)
		}
		abc1, err1 := TightenSandboxResourceCaps(ab, c)
		bc, err2 := TightenSandboxResourceCaps(b, c)
		abc2, err3 := TightenSandboxResourceCaps(a, bc)
		if err1 != nil || err2 != nil || err3 != nil || abc1 != abc2 {
			t.Fatalf("iter=%d associativity violated: %+v vs %+v", i, abc1, abc2)
		}
		aa, err := TightenSandboxResourceCaps(a, a)
		if err != nil || aa != a {
			t.Fatalf("iter=%d idempotence violated: %+v vs %+v", i, aa, a)
		}
		a0, err := TightenSandboxResourceCaps(a, SandboxResourceCaps{})
		if err != nil || a0 != a {
			t.Fatalf("iter=%d identity violated: %+v vs %+v", i, a0, a)
		}

		if a.MemoryMB > 0 && (ab.MemoryMB <= 0 || ab.MemoryMB > a.MemoryMB) {
			t.Fatalf("iter=%d memory escaped ceiling %d -> %d", i, a.MemoryMB, ab.MemoryMB)
		}
		if a.CPUs > 0 && (ab.CPUs <= 0 || ab.CPUs > a.CPUs) {
			t.Fatalf("iter=%d cpus escaped ceiling %v -> %v", i, a.CPUs, ab.CPUs)
		}
		if a.VerifyTimeout > 0 && (ab.VerifyTimeout <= 0 || ab.VerifyTimeout > a.VerifyTimeout) {
			t.Fatalf("iter=%d verify_timeout escaped ceiling %v -> %v", i, a.VerifyTimeout, ab.VerifyTimeout)
		}
		// Any attempt to attach VerifyTimeout into Craft Mode Policy.MaxDuration must fail validation.
		if ab.VerifyTimeout > 0 {
			if err := (Policy{Mode: RunModeCraft, MaxDuration: ab.VerifyTimeout}).Validate(); err == nil {
				t.Fatalf("iter=%d craft policy accepted positive MaxDuration=%v", i, ab.VerifyTimeout)
			}
		}
	}
}

func TestPricingTableValidationResolutionAndCostEstimation(t *testing.T) {
	t.Parallel()

	table := PricingTable{
		Default: &ModelPricing{
			InputPer1M:  2.0,
			OutputPer1M: 10.0,
		},
		Models: map[string]ModelPricing{
			"claude-sonnet-4-5": {
				InputPer1M:           3.0,
				OutputPer1M:          15.0,
				CachedInputPer1M:     float64Ptr(0.30),
				CacheWriteInputPer1M: float64Ptr(3.75),
			},
			"claude-sonnet-*": {
				InputPer1M:  4.0,
				OutputPer1M: 18.0,
			},
			"claude-*": {
				InputPer1M:  5.0,
				OutputPer1M: 20.0,
			},
			"openai/gpt-4o": {
				InputPer1M:       2.5,
				OutputPer1M:      10.0,
				CachedInputPer1M: float64Ptr(1.25),
			},
			"gpt-4o": {
				InputPer1M:  5.0,
				OutputPer1M: 15.0,
			},
			"openai/gpt-4o-*": {
				InputPer1M:  2.0,
				OutputPer1M: 8.0,
			},
			"gpt-4o-*": {
				InputPer1M:  6.0,
				OutputPer1M: 12.0,
			},
			"local/llama3.2:latest": {
				InputPer1M:           0,
				OutputPer1M:          0,
				CachedInputPer1M:     float64Ptr(0),
				CacheWriteInputPer1M: float64Ptr(0),
			},
			"gemini-2.5-flash-?": {
				InputPer1M:  0.15,
				OutputPer1M: 0.60,
			},
			// Boundary provider names ('0', '9', 'a', 'z', '_', '-', max len 64) and max model len 128.
			"0prov_z-9/m*": {
				InputPer1M:  MaxModelPricePer1MUSD,
				OutputPer1M: MaxModelPricePer1MUSD,
			},
			"a" + strings.Repeat("b", 63) + "/exact": {
				InputPer1M:  1.0,
				OutputPer1M: 2.0,
			},
			"9edge/m": {
				InputPer1M:  1.0,
				OutputPer1M: 2.0,
			},
			"zedge/m": {
				InputPer1M:  1.0,
				OutputPer1M: 2.0,
			},
			"a0/0a-z9@._:*": {
				InputPer1M:  1.0,
				OutputPer1M: 2.0,
			},
			strings.Repeat("m", 128): {
				InputPer1M:  1.0,
				OutputPer1M: 2.0,
			},
			// Tie-breaker rules: same tier, same literalCount (2), different prefixLen (2 vs 1).
			"ab*": {
				InputPer1M:  11.0,
				OutputPer1M: 11.0,
			},
			"a*b": {
				InputPer1M:  22.0,
				OutputPer1M: 22.0,
			},
			// Tie-breaker rules: same tier, same literalCount (1), same prefixLen (1), lexical key ("g*?" < "g?*").
			"g*?": {
				InputPer1M:  33.0,
				OutputPer1M: 33.0,
			},
			"g?*": {
				InputPer1M:  44.0,
				OutputPer1M: 44.0,
			},
			// Trailing wildcard matching zero trailing characters.
			"trail*": {
				InputPer1M:  7.0,
				OutputPer1M: 14.0,
			},
			// Namespaced model IDs inside provider-qualified patterns.
			"gateway/org/model": {
				InputPer1M:  1.25,
				OutputPer1M: 5.0,
			},
			"gateway/org/*": {
				InputPer1M:  2.25,
				OutputPer1M: 9.0,
			},
			"fireworks/accounts/fireworks/models/deepseek-r1": {
				InputPer1M:  0.55,
				OutputPer1M: 2.19,
			},
		},
	}

	if err := table.Validate(); err != nil {
		t.Fatalf("valid PricingTable rejected: %v", err)
	}
	if table.IsEmpty() {
		t.Fatal("non-empty PricingTable reported IsEmpty=true")
	}
	if (PricingTable{Default: &ModelPricing{InputPer1M: 1, OutputPer1M: 2}}).IsEmpty() {
		t.Fatal("default-only PricingTable reported IsEmpty=true")
	}
	if (PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: 2}}}).IsEmpty() {
		t.Fatal("models-only PricingTable reported IsEmpty=true")
	}
	if !(PricingTable{}).IsEmpty() {
		t.Fatal("empty PricingTable reported IsEmpty=false")
	}

	// Verify deterministic precedence & tie-breakers across repeated resolutions.
	for range 200 {
		r, ok := table.Resolve("openai", "gpt-4o")
		if !ok || r.InputPer1M != 2.5 {
			t.Fatalf("expected exact provider/model openai/gpt-4o (2.5), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("corp-gw", "GPT-4O")
		if !ok || r.InputPer1M != 5.0 {
			t.Fatalf("expected exact model gpt-4o (5.0), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("openai", "gpt-4o-mini")
		if !ok || r.InputPer1M != 2.0 {
			t.Fatalf("expected provider glob openai/gpt-4o-* (2.0), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("anthropic", "claude-sonnet-4-20250514")
		if !ok || r.InputPer1M != 4.0 {
			t.Fatalf("expected claude-sonnet-* (4.0) over claude-* (5.0), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("anthropic", "claude-sonnet-4-5")
		if !ok || r.InputPer1M != 3.0 || r.CachedInputPer1M == nil || *r.CachedInputPer1M != 0.30 || r.CacheWriteInputPer1M == nil || *r.CacheWriteInputPer1M != 3.75 {
			t.Fatalf("expected exact claude-sonnet-4-5, got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("gemini", "gemini-2.5-flash-1")
		if !ok || r.InputPer1M != 0.15 {
			t.Fatalf("expected gemini-2.5-flash-? (0.15), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("openai", "ab")
		if !ok || r.InputPer1M != 11.0 {
			t.Fatalf("expected longer prefix ab* (11.0) over a*b (22.0), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("openai", "g12")
		if !ok || r.InputPer1M != 33.0 {
			t.Fatalf("expected lexical tie-breaker g*? (33.0) over g?* (44.0), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("openai", "trail")
		if !ok || r.InputPer1M != 7.0 {
			t.Fatalf("expected trailing * glob to match exact prefix 'trail', got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("gateway", "org/model")
		if !ok || r.InputPer1M != 1.25 {
			t.Fatalf("expected exact provider/namespaced-model gateway/org/model (1.25), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("gateway", "org/other-v2")
		if !ok || r.InputPer1M != 2.25 {
			t.Fatalf("expected provider/namespaced-glob gateway/org/* (2.25), got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("fireworks", "accounts/fireworks/models/deepseek-r1")
		if !ok || r.InputPer1M != 0.55 || r.OutputPer1M != 2.19 {
			t.Fatalf("expected multi-segment namespaced model fireworks/accounts/fireworks/models/deepseek-r1, got (%+v, %v)", r, ok)
		}
		r, ok = table.Resolve("openai", "unknown-model-xyz")
		if !ok || r.InputPer1M != 2.0 || r.OutputPer1M != 10.0 {
			t.Fatalf("expected table.Default (2/10), got (%+v, %v)", r, ok)
		}
		// Empty model name bypasses model lookup and uses table.Default.
		r, ok = table.Resolve("openai", "")
		if !ok || r.InputPer1M != 2.0 {
			t.Fatalf("expected empty model name to use table.Default, got (%+v, %v)", r, ok)
		}
	}

	// Empty table falls back to built-in $3/$15 and returns matched=false.
	fallbackRate, matched := (PricingTable{}).Resolve("openai", "anything")
	if matched || fallbackRate.InputPer1M != DefaultInputPer1MUSD || fallbackRate.OutputPer1M != DefaultOutputPer1MUSD {
		t.Fatalf("unexpected built-in fallback: (%+v, %v)", fallbackRate, matched)
	}
	// Resolve with malformed key in unvalidated table skips malformed key cleanly.
	unvalidated := PricingTable{Models: map[string]ModelPricing{"bad[key]": {InputPer1M: 99, OutputPer1M: 99}}}
	if r, ok := unvalidated.Resolve("openai", "bad[key]"); ok || r.InputPer1M != DefaultInputPer1MUSD {
		t.Fatalf("expected malformed key in unvalidated table to be ignored, got (%+v, %v)", r, ok)
	}

	// Exact token bucket normalization with uncached + cache-read + cache-write + output tokens:
	sonnetRate, ok := table.Resolve("anthropic", "claude-sonnet-4-5")
	if !ok {
		t.Fatal("expected claude-sonnet-4-5 to resolve")
	}
	b, ok := sonnetRate.Billing(1_000_000, 700_000, 200_000, 100_000)
	if !ok || b.UncachedInputTokens != 100_000 || b.CachedInputTokens != 700_000 || b.CacheWriteInputTokens != 200_000 || b.OutputTokens != 100_000 ||
		b.InputPer1M != 3.0 || b.CachedInputPer1M != 0.30 || b.CacheWriteInputPer1M != 3.75 || b.OutputPer1M != 15.0 {
		t.Fatalf("unexpected claude-sonnet-4-5 Billing: ok=%v %+v", ok, b)
	}
	// Input-only and output-only non-zero token paths.
	if bOut, ok := (ModelPricing{InputPer1M: 2, OutputPer1M: 4}).Billing(0, 0, 0, 1_000_000); !ok || bOut.OutputTokens != 1_000_000 || bOut.UncachedInputTokens != 0 || bOut.OutputPer1M != 4 {
		t.Fatalf("output-only Billing = (%+v, %v)", bOut, ok)
	}
	if bIn, ok := (ModelPricing{InputPer1M: 2, OutputPer1M: 4}).Billing(1_000_000, 0, 0, 0); !ok || bIn.UncachedInputTokens != 1_000_000 || bIn.OutputTokens != 0 || bIn.InputPer1M != 2 {
		t.Fatalf("input-only Billing = (%+v, %v)", bIn, ok)
	}
	if _, ok := (ModelPricing{InputPer1M: 2, OutputPer1M: 4}).Billing(0, 0, 0, 0); ok {
		t.Fatal("expected zero-token Billing to return false")
	}
	if _, ok := (ModelPricing{InputPer1M: -1, OutputPer1M: 4}).Billing(1_000_000, 0, 0, 1_000_000); ok {
		t.Fatal("expected invalid ModelPricing Billing to return false")
	}
	// Model without CachedInputPer1M / CacheWriteInputPer1M falls back both cache rates to InputPer1M.
	legacyRate, _ := table.Resolve("anthropic", "claude-sonnet-legacy")
	if bLeg, ok := legacyRate.Billing(1_000_000, 600_000, 300_000, 500_000); !ok ||
		bLeg.UncachedInputTokens != 100_000 || bLeg.CachedInputTokens != 600_000 || bLeg.CacheWriteInputTokens != 300_000 ||
		bLeg.CachedInputPer1M != legacyRate.InputPer1M || bLeg.CacheWriteInputPer1M != legacyRate.InputPer1M {
		t.Fatalf("claude-sonnet-legacy Billing = (%+v, %v)", bLeg, ok)
	}
	if _, ok := sonnetRate.Billing(-500, -100, -50, -200); ok {
		t.Fatal("expected negative tokens Billing to return false")
	}
	// Negative cached / cacheWrite clamp to 0 cleanly while preserving valid input tokens.
	if bNegCache, ok := sonnetRate.Billing(1_000_000, -100, -50, 0); !ok || bNegCache.UncachedInputTokens != 1_000_000 || bNegCache.CachedInputTokens != 0 || bNegCache.CacheWriteInputTokens != 0 {
		t.Fatalf("negative cache tokens Billing = (%+v, %v)", bNegCache, ok)
	}
	// Clamping: cached + cacheWrite exceeding totalIn clamps cacheWrite to remainder and never produces negative uncached.
	if bClampCached, ok := sonnetRate.Billing(1_000_000, 5_000_000, 500_000, 0); !ok || bClampCached.UncachedInputTokens != 0 || bClampCached.CachedInputTokens != 1_000_000 || bClampCached.CacheWriteInputTokens != 0 {
		t.Fatalf("expected cached clamped to total input, got (%+v, %v)", bClampCached, ok)
	}
	if bClampWrite, ok := sonnetRate.Billing(1_000_000, 400_000, 900_000, 0); !ok || bClampWrite.UncachedInputTokens != 0 || bClampWrite.CachedInputTokens != 400_000 || bClampWrite.CacheWriteInputTokens != 600_000 {
		t.Fatalf("expected cache write clamped to remaining 600k, got (%+v, %v)", bClampWrite, ok)
	}

	// Clone isolation including CacheWriteInputPer1M and empty Models.
	emptyClone := (PricingTable{}).Clone()
	if !emptyClone.IsEmpty() {
		t.Fatal("empty PricingTable Clone should remain empty")
	}
	cloned := table.Clone()
	*table.Models["claude-sonnet-4-5"].CachedInputPer1M = 999.0
	*table.Models["claude-sonnet-4-5"].CacheWriteInputPer1M = 777.0
	table.Default.InputPer1M = 888.0
	delete(table.Models, "openai/gpt-4o")
	if r, _ := cloned.Resolve("anthropic", "claude-sonnet-4-5"); *r.CachedInputPer1M != 0.30 || *r.CacheWriteInputPer1M != 3.75 {
		t.Fatalf("Clone aliased cache rates: got %+v", r)
	}
	if r, _ := cloned.Resolve("openai", "gpt-4o"); r.InputPer1M != 2.5 {
		t.Fatalf("Clone aliased Models map: got %+v", r)
	}
	if r, _ := cloned.Resolve("openai", "unknown"); r.InputPer1M != 2.0 {
		t.Fatalf("Clone aliased Default: got %+v", r)
	}

	// Fail-closed validation cases.
	badTables := []struct {
		name string
		tbl  PricingTable
	}{
		{"negative_input", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: -0.01, OutputPer1M: 1}}}},
		{"negative_output", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: -1}}}},
		{"negative_zero_input", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: math.Copysign(0, -1), OutputPer1M: 1}}}},
		{"nan_input", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: math.NaN(), OutputPer1M: 1}}}},
		{"inf_output", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: math.Inf(1)}}}},
		{"neg_inf_cached", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: 1, CachedInputPer1M: float64Ptr(math.Inf(-1))}}}},
		{"negative_cached", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: 1, CachedInputPer1M: float64Ptr(-0.1)}}}},
		{"negative_cache_write", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: 1, CacheWriteInputPer1M: float64Ptr(-0.1)}}}},
		{"nan_cache_write", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: 1, OutputPer1M: 1, CacheWriteInputPer1M: float64Ptr(math.NaN())}}}},
		{"overflow_rate", PricingTable{Models: map[string]ModelPricing{"m": {InputPer1M: MaxModelPricePer1MUSD + 1, OutputPer1M: 1}}}},
		{"bad_default", PricingTable{Default: &ModelPricing{InputPer1M: math.NaN(), OutputPer1M: 1}}},
		{"empty_pattern", PricingTable{Models: map[string]ModelPricing{"": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"too_long_pattern", PricingTable{Models: map[string]ModelPricing{strings.Repeat("a", 129): {InputPer1M: 1, OutputPer1M: 1}}}},
		{"too_long_provider", PricingTable{Models: map[string]ModelPricing{strings.Repeat("p", 65) + "/m": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"bad_provider_first_char", PricingTable{Models: map[string]ModelPricing{"-bad/m": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"bad_provider_inner_char", PricingTable{Models: map[string]ModelPricing{"bad.prov/m": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"whitespace_pattern", PricingTable{Models: map[string]ModelPricing{" gpt-4 ": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"control_char_pattern", PricingTable{Models: map[string]ModelPricing{"gpt-4\n": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"traversal_pattern", PricingTable{Models: map[string]ModelPricing{"gpt..4": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"bracket_pattern", PricingTable{Models: map[string]ModelPricing{"gpt-[4]": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"empty_segment_after_provider", PricingTable{Models: map[string]ModelPricing{"openai//gpt-4": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"trailing_slash_namespaced", PricingTable{Models: map[string]ModelPricing{"gateway/org/": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"empty_mid_segment_namespaced", PricingTable{Models: map[string]ModelPricing{"gateway/org//model": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"empty_provider_prefix", PricingTable{Models: map[string]ModelPricing{"/gpt-4": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"empty_model_suffix", PricingTable{Models: map[string]ModelPricing{"openai/": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"wildcard_provider", PricingTable{Models: map[string]ModelPricing{"open*/gpt-4": {InputPer1M: 1, OutputPer1M: 1}}}},
		{"case_duplicate_namespaced_keys", PricingTable{Models: map[string]ModelPricing{
			"GATEWAY/ORG/MODEL": {InputPer1M: 1, OutputPer1M: 2},
			"gateway/org/model": {InputPer1M: 3, OutputPer1M: 4},
		}}},
		{"case_duplicate_keys", PricingTable{Models: map[string]ModelPricing{
			"GPT-4o": {InputPer1M: 1, OutputPer1M: 2},
			"gpt-4o": {InputPer1M: 3, OutputPer1M: 4},
		}}},
	}
	for _, tc := range badTables {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if err := tc.tbl.Validate(); err == nil {
				t.Fatalf("expected invalid PricingTable (%s) to fail Validate", tc.name)
			}
		})
	}
}
