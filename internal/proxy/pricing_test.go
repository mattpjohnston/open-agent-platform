package proxy_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestParseConfigPricingValidationAndPricingOnlyConfig(t *testing.T) {
	t.Parallel()

	// Pricing-only oap.yaml is accepted cleanly.
	pricingOnly := []byte(`pricing:
  default:
    input_per_1m: 1.5
    output_per_1m: 6.0
  models:
    claude-sonnet-4-5:
      input_per_1m: 3.0
      output_per_1m: 15.0
      cached_input_per_1m: 0.30
      cache_write_input_per_1m: 3.75
    gpt-4o-mini*:
      input_per_1m: 0.15
      output_per_1m: 0.60
      cached_input_per_1m: 0.075
`)
	cfg, err := proxy.ParseConfig(pricingOnly)
	if err != nil {
		t.Fatalf("ParseConfig(pricingOnly) failed: %v", err)
	}
	est, err := proxy.BuildPricingEstimator(cfg)
	if err != nil {
		t.Fatalf("BuildPricingEstimator failed: %v", err)
	}
	// 1M input (500k cached @ 0.30 + 500k uncached @ 3.00) + 100k output @ 15.00 = 1.50 + 0.15 + 1.50 = 3.15
	got, _ := est.Estimate("anthropic", proxy.Usage{
		Model:             "claude-sonnet-4-5",
		InputTokens:       1_000_000,
		CachedInputTokens: 500_000,
		OutputTokens:      100_000,
	})
	if math.Abs(got-3.15) > 1e-9 {
		t.Fatalf("estimated cost = %.12f, want 3.15", got)
	}
	// Fallback to pricing.default (1.5 / 6.0)
	gotDef, _ := est.Estimate("openai", proxy.Usage{
		Model:        "unlisted-model",
		InputTokens:  1_000_000,
		OutputTokens: 1_000_000,
	})
	if math.Abs(gotDef-7.5) > 1e-9 {
		t.Fatalf("default fallback cost = %.12f, want 7.5", gotDef)
	}

	// Single document with leading --- and trailing ... markers is valid.
	if _, err := proxy.ParseConfig([]byte("---\n" + string(pricingOnly) + "...\n")); err != nil {
		t.Fatalf("single-document YAML with ---/... markers rejected: %v", err)
	}

	// Nil/unconfigured pricing falls back safely to $3/$15 per 1M.
	defEst, err := proxy.BuildPricingEstimator(nil)
	if err != nil {
		t.Fatalf("BuildPricingEstimator(nil) failed: %v", err)
	}
	if d, _ := defEst.Estimate("openai", proxy.Usage{Model: "gpt-4o", InputTokens: 1_000_000, OutputTokens: 1_000_000}); math.Abs(d-18.0) > 1e-9 {
		t.Fatalf("built-in default cost = %.12f, want 18.0", d)
	}

	// Fail-closed invalid YAML pricing cases.
	badConfigs := []struct {
		name string
		yaml string
	}{
		{"empty_pricing_only", "pricing: {}\n"},
		{"null_pricing", "pricing: null\n"},
		{"null_default", "pricing:\n  default: null\n"},
		{"null_models", "pricing:\n  models: null\n"},
		{"null_model_entry", "pricing:\n  models:\n    gpt-4o: null\n"},
		{"empty_model_entry", "pricing:\n  models:\n    gpt-4o: {}\n"},
		{"missing_output_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n"},
		{"missing_input_rate", "pricing:\n  models:\n    gpt-4o:\n      output_per_1m: 2\n"},
		{"missing_default_output_rate", "pricing:\n  default:\n    input_per_1m: 1\n"},
		{"null_cached_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n      cached_input_per_1m: null\n"},
		{"null_cache_write_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n      cache_write_input_per_1m: null\n"},
		{"merge_key_pricing_null", "pricing:\n  models:\n    gpt-4o:\n      <<: {input_per_1m: 1, output_per_1m: 2, cached_input_per_1m: null}\n"},
		{"merge_key_root", "<<: {pricing: {models: {gpt-4o: {input_per_1m: 1, output_per_1m: 2}}}}\n"},
		{"multi_document_pricing_dropped", "providers:\n  openai:\n    kind: openai\n    base_url: https://api.openai.com\n    api_key_env: OPENAI_API_KEY\n---\npricing:\n  models:\n    gpt-4o:\n      input_per_1m: 5\n      output_per_1m: 20\n"},
		{"multi_document_empty_second", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n---\n"},
		{"unknown_pricing_field", "pricing:\n  unknown_key: 1\n"},
		{"unknown_model_rate_field", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n      typo_field: 3\n"},
		{"negative_input_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: -1\n      output_per_1m: 2\n"},
		{"negative_output_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: -0.5\n"},
		{"negative_cached_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n      cached_input_per_1m: -0.01\n"},
		{"negative_cache_write_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n      cache_write_input_per_1m: -0.01\n"},
		{"nan_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: .nan\n      output_per_1m: 2\n"},
		{"inf_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 1\n      output_per_1m: .inf\n"},
		{"neg_inf_default", "pricing:\n  default:\n    input_per_1m: -.inf\n    output_per_1m: 1\n"},
		{"overflow_rate", "pricing:\n  models:\n    gpt-4o:\n      input_per_1m: 2000000\n      output_per_1m: 1\n"},
		{"duplicate_case_pattern", "pricing:\n  models:\n    GPT-4o:\n      input_per_1m: 1\n      output_per_1m: 2\n    gpt-4o:\n      input_per_1m: 3\n      output_per_1m: 4\n"},
		{"invalid_pattern_chars", "pricing:\n  models:\n    \"gpt-[4]\":\n      input_per_1m: 1\n      output_per_1m: 2\n"},
	}
	for _, tc := range badConfigs {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			if _, err := proxy.ParseConfig([]byte(tc.yaml)); !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s, got %v", tc.name, err)
			}
		})
	}

	// Explicit zero-cost local model is allowed cleanly.
	zeroCfg, err := proxy.ParseConfig([]byte("pricing:\n  models:\n    ollama-local:\n      input_per_1m: 0\n      output_per_1m: 0\n      cached_input_per_1m: 0\n      cache_write_input_per_1m: 0\n"))
	if err != nil {
		t.Fatalf("explicit zero-cost model rejected: %v", err)
	}
	zeroEst, err := proxy.BuildPricingEstimator(zeroCfg)
	if err != nil {
		t.Fatal(err)
	}
	if cost, exact := zeroEst.Estimate("openai-compat", proxy.Usage{Model: "ollama-local", InputTokens: 50000, OutputTokens: 10000}); cost != 0 || exact != nil {
		t.Fatalf("expected 0 cost for explicit zero-cost model, got %v / %v", cost, exact)
	}

	// BuildRegistryForConfig shares identical semantics: pricing-only -> env defaults, MCP-only -> empty registry.
	keyMap := map[string]string{"OPENAI_API_KEY": synthKey(t, "sk", "-proj-")}
	regPricingOnly, err := proxy.BuildRegistryForConfig(zeroCfg, func(k string) string { return keyMap[k] })
	if err != nil || len(regPricingOnly.Names()) != 1 || regPricingOnly.Names()[0] != "openai" {
		t.Fatalf("expected pricing-only BuildRegistryForConfig to load env default providers, got names=%v err=%v", regPricingOnly.Names(), err)
	}
	mcpOnlyCfg, err := proxy.ParseConfig([]byte("mcp_servers:\n  docs:\n    transport: stdio\n    command: [\"/bin/true\"]\n    allowed_tools: [\"search\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	regMCPOnly, err := proxy.BuildRegistryForConfig(mcpOnlyCfg, func(k string) string { return keyMap[k] })
	if err != nil || len(regMCPOnly.Names()) != 0 {
		t.Fatalf("expected MCP-only BuildRegistryForConfig to remain provider-free, got names=%v err=%v", regMCPOnly.Names(), err)
	}
}

func TestPerModelPricingAcrossProvidersCachedTokensChoreCapAndCraftUnlimited(t *testing.T) {
	t.Parallel()

	anthKey := synthKey(t, "sk", "-ant-")
	openAIKey := synthKey(t, "sk", "-proj-")
	geminiKey := synthKey(t, "AI", "za")

	var modeSeq atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/messages":
			if r.Header.Get("X-Test-SSE") == "truncated" {
				// Anthropic SSE that drops after message_start before delivering final message_delta.
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":0}}}\n\n")
				return
			}
			if r.Header.Get("X-Test-SSE") == "truncated_misleading_usage" {
				// Anthropic SSE with message_start + content_block_delta mentioning "usage" + clean EOF (no message_delta!).
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":1000,\"output_tokens\":0}}}\n\n")
				_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"inspect usage metrics\"}}\n\n")
				return
			}
			if r.Header.Get("X-Test-SSE") == "1" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":100000,\"cache_creation_input_tokens\":100000,\"cache_read_input_tokens\":800000,\"output_tokens\":0}}}\n\n")
				_, _ = io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":100000}}\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"model":"claude-sonnet-4-5","usage":{"input_tokens":100000,"cache_creation_input_tokens":100000,"cache_read_input_tokens":800000,"output_tokens":100000}}`)
		case r.URL.Path == "/v1/chat/completions":
			if r.Header.Get("X-Test-SSE") == "openai_mentions_message_start" {
				// Non-Anthropic OpenAI SSE stream mentioning "message_start" in content/tool text
				// MUST NOT enter Anthropic SSE handling or discard final usage.
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"delta\":{\"content\":\"inspect \\\"message_start\\\" event\"}}]}\n\n")
				_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-1\",\"model\":\"cheap-mini-2026\",\"choices\":[],\"usage\":{\"prompt_tokens\":100000,\"completion_tokens\":20000,\"prompt_tokens_details\":{\"cached_tokens\":80000}}}\n\n")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			model := r.Header.Get("X-Test-Model")
			if model == "" {
				model = "cheap-mini"
			}
			switch model {
			case "cheap-mini":
				// 100k prompt tokens (80k cached), 20k completion tokens
				_, _ = io.WriteString(w, `{"model":"cheap-mini-2026","usage":{"prompt_tokens":100000,"completion_tokens":20000,"prompt_tokens_details":{"cached_tokens":80000}}}`)
			case "exact-rat-1":
				// $0.70/1M in * 5130 + $2.00/1M out * 150 = exact $0.003891 (float64 gives 0.0038909999999999995).
				_, _ = io.WriteString(w, `{"model":"exact-rat-model","usage":{"prompt_tokens":5130,"completion_tokens":150}}`)
			case "exact-rat-2":
				// $0.70/1M in * 5870 + $2.00/1M out * 1000 = exact $0.006109 (sum with exact-rat-1 == exact $0.01).
				_, _ = io.WriteString(w, `{"model":"exact-rat-model","usage":{"prompt_tokens":5870,"completion_tokens":1000}}`)
			case "expensive-pro":
				// 10k prompt tokens, 5k completion tokens -> $1.00 + $1.00 = $2.00 at $100/$200
				_, _ = io.WriteString(w, `{"model":"expensive-pro","usage":{"prompt_tokens":10000,"completion_tokens":5000}}`)
			case "namespaced-exact":
				// Gateway-returned namespaced model ID org/deep-model:
				// 100k in * $5/1M + 50k out * $20/1M = $0.50 + $1.00 = $1.50
				_, _ = io.WriteString(w, `{"model":"org/deep-model","usage":{"prompt_tokens":100000,"completion_tokens":50000}}`)
			case "namespaced-glob":
				// Gateway-returned namespaced model ID org/lite-v2 matching gateway/org/*:
				// 100k in * $0.50/1M + 50k out * $1.00/1M = $0.05 + $0.05 = $0.10
				_, _ = io.WriteString(w, `{"model":"org/lite-v2","usage":{"prompt_tokens":100000,"completion_tokens":50000}}`)
			default:
				// Unlisted model -> falls back to built-in $3/$15 (or default)
				_, _ = io.WriteString(w, `{"model":"unlisted-v1","usage":{"prompt_tokens":10000,"completion_tokens":1000}}`)
			}
		case r.URL.Path == "/v1/responses":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"response":{"model":"gpt-4o-mini-2026","usage":{"input_tokens":100000,"output_tokens":50000,"input_tokens_details":{"cached_tokens":60000}}}}`)
		case strings.Contains(r.URL.Path, "generateContent"):
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("X-Test-Gemini-Array") == "1" {
				_, _ = io.WriteString(w, `[{"usageMetadata":{"promptTokenCount":200000,"cachedContentTokenCount":150000,"candidatesTokenCount":30000,"thoughtsTokenCount":20000}}]`)
				return
			}
			// Intentionally omit modelVersion to verify URL path model extraction AND thoughtsTokenCount billing.
			_, _ = io.WriteString(w, `{"usageMetadata":{"promptTokenCount":200000,"cachedContentTokenCount":150000,"candidatesTokenCount":30000,"thoughtsTokenCount":20000}}`)
		default:
			modeSeq.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	yamlCfg := fmt.Sprintf(`providers:
  anthropic:
    kind: anthropic
    base_url: %s
    api_key_env: P_ANTH
  openai:
    kind: openai
    base_url: %s
    api_key_env: P_OAI
  gemini:
    kind: gemini
    base_url: %s
    api_key_env: P_GEM
  gateway:
    kind: openai
    base_url: %s
    api_key_env: P_OAI
pricing:
  models:
    claude-sonnet-4-5:
      input_per_1m: 3.0
      output_per_1m: 15.0
      cached_input_per_1m: 0.30
      cache_write_input_per_1m: 3.75
    cheap-mini*:
      input_per_1m: 0.10
      output_per_1m: 0.20
      cached_input_per_1m: 0.01
    gpt-4o-mini*:
      input_per_1m: 0.20
      output_per_1m: 0.80
      cached_input_per_1m: 0.05
    expensive-pro:
      input_per_1m: 100.0
      output_per_1m: 200.0
    exact-rat-model:
      input_per_1m: 0.70
      output_per_1m: 2.00
    gateway/org/deep-model:
      input_per_1m: 5.0
      output_per_1m: 20.0
    gateway/org/*:
      input_per_1m: 0.50
      output_per_1m: 1.00
    gemini-2.5-flash*:
      input_per_1m: 0.40
      output_per_1m: 1.20
      cached_input_per_1m: 0.04
`, upstream.URL, upstream.URL, upstream.URL, upstream.URL)

	cfg, err := proxy.ParseConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	reg, err := proxy.BuildRegistryWithLookup(cfg, func(k string) string {
		switch k {
		case "P_ANTH":
			return anthKey
		case "P_OAI":
			return openAIKey
		case "P_GEM":
			return geminiKey
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("BuildRegistryWithLookup failed: %v", err)
	}
	est, err := proxy.BuildPricingEstimator(cfg)
	if err != nil {
		t.Fatalf("BuildPricingEstimator failed: %v", err)
	}

	// 1. Craft Mode: exact multi-provider + cached token accounting, strictly uncapped even past huge spend.
	t.Run("craft_mode_exact_multi_provider_and_uncapped", func(t *testing.T) {
		sockPath := shortSockPath(t)
		srv, err := proxy.NewServer(proxy.ServerConfig{
			SocketPath:       sockPath,
			Registry:         reg,
			PricingEstimator: est,
		})
		if err != nil {
			t.Fatal(err)
		}
		wait, err := srv.ListenAndServeInBackground()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = srv.Shutdown(context.Background())
			_ = wait()
		})
		client := newUnixHTTPClient(sockPath)

		doCall := func(path, hdrName, hdrVal string, extra map[string]string) {
			t.Helper()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy"+path, strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(hdrName, hdrVal)
			for k, v := range extra {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("request %s returned %d, want 200", path, resp.StatusCode)
			}
		}

		// Anthropic SSE (split message_start + message_delta preserving cache_read + cache_creation):
		// 100k uncached * $3/1M + 100k cache_write * $3.75/1M + 800k cached * $0.30/1M + 100k out * $15/1M
		// = 0.30 + 0.375 + 0.24 + 1.50 = $2.415
		doCall("/anthropic/v1/messages", "x-api-key", proxy.DefaultPlaceholderToken, map[string]string{"X-Test-SSE": "1"})

		// OpenAI Responses API with input_tokens_details.cached_tokens:
		// 40k uncached * $0.20/1M + 60k cached * $0.05/1M + 50k out * $0.80/1M = 0.008 + 0.003 + 0.04 = $0.051
		doCall("/openai/v1/responses", "Authorization", "Bearer "+proxy.DefaultPlaceholderToken, nil)

		// Gemini JSON object AND JSON array with cachedContentTokenCount + thoughtsTokenCount (30k candidates + 20k thoughts = 50k output) & path model fallback:
		// Each = 50k uncached * $0.40/1M + 150k cached * $0.04/1M + 50k out * $1.20/1M = 0.02 + 0.006 + 0.06 = $0.086
		doCall("/gemini/v1beta/models/gemini-2.5-flash:generateContent", "x-goog-api-key", proxy.DefaultPlaceholderToken, nil)
		doCall("/gemini/v1beta/models/gemini-2.5-flash:generateContent", "x-goog-api-key", proxy.DefaultPlaceholderToken, map[string]string{"X-Test-Gemini-Array": "1"})

		// Unlisted model falls back to built-in $3/$15:
		// 10k * $3/1M + 1k * $15/1M = 0.03 + 0.015 = $0.045
		doCall("/openai/v1/chat/completions", "Authorization", "Bearer "+proxy.DefaultPlaceholderToken, map[string]string{"X-Test-Model": "unlisted"})

		// Expensive pro model called 5 times in Craft Mode ($2.00 each = $10.00): NEVER trips!
		for range 5 {
			doCall("/openai/v1/chat/completions", "Authorization", "Bearer "+proxy.DefaultPlaceholderToken, map[string]string{"X-Test-Model": "expensive-pro"})
		}

		// Gateway provider returning namespaced model IDs org/deep-model ($1.50) and org/lite-v2 ($0.10).
		doCall("/gateway/v1/chat/completions", "Authorization", "Bearer "+proxy.DefaultPlaceholderToken, map[string]string{"X-Test-Model": "namespaced-exact"})
		doCall("/gateway/v1/chat/completions", "Authorization", "Bearer "+proxy.DefaultPlaceholderToken, map[string]string{"X-Test-Model": "namespaced-glob"})

		wantTotalUSD := 2.415 + 0.051 + 0.086 + 0.086 + 0.045 + 10.0 + 1.50 + 0.10
		gotUsage := srv.Usage()
		if gotUsage.Requests != 12 {
			t.Fatalf("expected 12 craft requests, got %d", gotUsage.Requests)
		}
		if math.Abs(gotUsage.EstimatedUSD-wantTotalUSD) > 1e-9 {
			t.Fatalf("Craft Usage.EstimatedUSD = %.9f, want %.9f", gotUsage.EstimatedUSD, wantTotalUSD)
		}
	})

	// 2. Chore Mode: cheap-mini stays under $0.05 cap across multiple calls (whereas $3/$15 would trip on call 1),
	// while expensive-pro ($2.00/call) immediately trips the $0.05 cap!
	t.Run("chore_mode_max_spend_usd_enforces_custom_rates", func(t *testing.T) {
		breaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.05})
		if err != nil {
			t.Fatal(err)
		}
		sockPath := startTestProxy(t, proxy.ServerConfig{
			Registry:         reg,
			Breaker:          breaker,
			PricingEstimator: est,
		})
		client := newUnixHTTPClient(sockPath)

		callOpenAI := func(model string) int {
			t.Helper()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
			req.Header.Set("X-Test-Model", model)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp.StatusCode
		}

		// cheap-mini: 20k uncached * $0.10/1M + 80k cached * $0.01/1M + 20k out * $0.20/1M = $0.002 + $0.0008 + $0.004 = $0.0068/call.
		// Three calls = $0.0204 < $0.05 -> all 3 succeed!
		for i := range 3 {
			if code := callOpenAI("cheap-mini"); code != http.StatusOK {
				t.Fatalf("cheap-mini call %d unexpectedly failed with %d", i+1, code)
			}
		}

		// One call to expensive-pro costs $2.00 -> crosses $0.05 cap and latches breaker.
		if code := callOpenAI("expensive-pro"); code != http.StatusOK {
			t.Fatalf("first expensive-pro call returned %d, want 200", code)
		}
		// Next request MUST be blocked with 429 circuit_tripped!
		if code := callOpenAI("cheap-mini"); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after custom-rate spend cap exceeded, got %d", code)
		}
	})

	// 3. Interrupted Anthropic SSE streams (both bare message_start and misleading content_block_delta
	// containing "usage" without a real message_delta) fail closed in Chore spend-cap mode across
	// both direct and forwarded proxy paths.
	for _, sseMode := range []string{"truncated", "truncated_misleading_usage"} {
		t.Run("chore_mode_trips_on_"+sseMode+"_anthropic_sse", func(t *testing.T) {
			breaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 10.0})
			if err != nil {
				t.Fatal(err)
			}
			sockPath := startTestProxy(t, proxy.ServerConfig{
				Registry:         reg,
				Breaker:          breaker,
				PricingEstimator: est,
			})
			client := newUnixHTTPClient(sockPath)

			req1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
			req1.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
			req1.Header.Set("X-Test-SSE", sseMode)
			resp1, err := client.Do(req1)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp1.Body)
			_ = resp1.Body.Close()
			if resp1.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 on first truncated SSE call, got %d", resp1.StatusCode)
			}

			req2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
			req2.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
			resp2, err := client.Do(req2)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp2.Body)
			_ = resp2.Body.Close()
			if resp2.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("expected 429 after incomplete Anthropic SSE (%s) under spend cap, got %d", sseMode, resp2.StatusCode)
			}
		})
	}

	// 3b. Forwarded proxy path: misleading content_block_delta AND early-blocked 200 response both fail closed under spend cap.
	t.Run("forwarded_proxy_trips_on_misleading_sse_and_early_blocked_200", func(t *testing.T) {
		upSock := startTestProxy(t, proxy.ServerConfig{
			Registry:         reg,
			PricingEstimator: est,
		})

		// Sub-case A: misleading content_block_delta with "usage" over forwarded UDS.
		fwdBreakerA, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 10.0})
		if err != nil {
			t.Fatal(err)
		}
		fwdSockA := startTestProxy(t, proxy.ServerConfig{
			UpstreamSocketPath: upSock,
			ProviderKinds:      map[string]string{"anthropic": "anthropic"},
			Breaker:            fwdBreakerA,
			PricingEstimator:   est,
		})
		clientA := newUnixHTTPClient(fwdSockA)
		r1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
		r1.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
		r1.Header.Set("X-Test-SSE", "truncated_misleading_usage")
		resp1, err := clientA.Do(r1)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()

		r2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/anthropic/v1/messages", strings.NewReader(`{}`))
		r2.Header.Set("x-api-key", proxy.DefaultPlaceholderToken)
		resp2, err := clientA.Do(r2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on forwarded misleading SSE under spend cap, got %d", resp2.StatusCode)
		}

		// Sub-case B: immediate upstream 200 body-read failure (truncated before first chunk) trips Chore spend cap fail-closed.
		truncUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, rw, herr := hj.Hijack()
			if herr != nil {
				return
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		defer truncUpstream.Close()
		truncProv, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{BaseURL: truncUpstream.URL, APIKey: openAIKey})
		if err != nil {
			t.Fatal(err)
		}
		truncReg := proxy.NewRegistry()
		_ = truncReg.Register(truncProv)
		truncUpSock := startTestProxy(t, proxy.ServerConfig{Registry: truncReg})

		fwdBreakerB, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 10.0})
		if err != nil {
			t.Fatal(err)
		}
		fwdSockB := startTestProxy(t, proxy.ServerConfig{
			UpstreamSocketPath: truncUpSock,
			ProviderKinds:      map[string]string{"openai": "openai"},
			Breaker:            fwdBreakerB,
			PricingEstimator:   est,
		})
		clientB := newUnixHTTPClient(fwdSockB)
		rb1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
		rb1.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		resB1, err := clientB.Do(rb1)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resB1.Body)
		_ = resB1.Body.Close()
		if resB1.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 for immediately truncated upstream 200 body, got %d", resB1.StatusCode)
		}
		rb2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
		rb2.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		resB2, err := clientB.Do(rb2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resB2.Body)
		_ = resB2.Body.Close()
		if resB2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after immediately truncated 200 response under spend cap, got %d", resB2.StatusCode)
		}
		// Sub-case C: OpenAI SSE mentioning "message_start" in content must NOT enter Anthropic SSE path,
		// must record full OpenAI usage ($0.0068), and must NOT falsely trip a $0.05 Chore spend cap.
		oaiBreaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.05})
		if err != nil {
			t.Fatal(err)
		}
		oaiSock := shortSockPath(t)
		oaiSrv, err := proxy.NewServer(proxy.ServerConfig{
			SocketPath:       oaiSock,
			Registry:         reg,
			Breaker:          oaiBreaker,
			PricingEstimator: est,
		})
		if err != nil {
			t.Fatal(err)
		}
		oaiWait, err := oaiSrv.ListenAndServeInBackground()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = oaiSrv.Shutdown(context.Background())
			_ = oaiWait()
		})
		oaiClient := newUnixHTTPClient(oaiSock)
		for i := range 2 {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
			req.Header.Set("X-Test-SSE", "openai_mentions_message_start")
			resp, err := oaiClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("OpenAI SSE mentioning message_start call %d unexpectedly failed with %d", i+1, resp.StatusCode)
			}
		}
		if gotOAI := oaiSrv.Usage(); gotOAI.InputTokens != 200_000 || gotOAI.OutputTokens != 40_000 || math.Abs(gotOAI.EstimatedUSD-0.0136) > 1e-9 {
			t.Fatalf("expected full OpenAI SSE usage (200k in / 40k out / $0.0136), got %+v", gotOAI)
		}

		// Sub-case D: End-to-end exact rational threshold through proxy Server & Breaker:
		// $0.70/1M in + $2.00/1M out across (5130 in, 150 out) + (5870 in, 1000 out) == exact $0.01
		// (where float64 intermediate arithmetic gave 0.0038909999999999995 + 0.006109 < 0.01).
		exactBreaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.01})
		if err != nil {
			t.Fatal(err)
		}
		exactSock := startTestProxy(t, proxy.ServerConfig{
			Registry:         reg,
			Breaker:          exactBreaker,
			PricingEstimator: est,
		})
		exactClient := newUnixHTTPClient(exactSock)
		for _, tag := range []string{"exact-rat-1", "exact-rat-2"} {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
			req.Header.Set("X-Test-Model", tag)
			resp, err := exactClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("exact rational call %s returned %d, want 200", tag, resp.StatusCode)
			}
		}
		reqExact3, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
		reqExact3.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		reqExact3.Header.Set("X-Test-Model", "exact-rat-1")
		respExact3, err := exactClient.Do(reqExact3)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(respExact3.Body)
		_ = respExact3.Body.Close()
		if respExact3.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after exact rational $0.01 spend ($0.003891 + $0.006109), got %d", respExact3.StatusCode)
		}

		// Sub-case E: Namespaced model ID resolution through gateway provider enforces exact rule ($1.50)
		// rather than falling back to $3/$15 ($1.05): a $1.40 Chore cap trips after 1 call to org/deep-model.
		nsBreaker, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 1.40})
		if err != nil {
			t.Fatal(err)
		}
		nsSock := startTestProxy(t, proxy.ServerConfig{
			Registry:         reg,
			Breaker:          nsBreaker,
			PricingEstimator: est,
		})
		nsClient := newUnixHTTPClient(nsSock)
		nsReq1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/gateway/v1/chat/completions", strings.NewReader(`{}`))
		nsReq1.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		nsReq1.Header.Set("X-Test-Model", "namespaced-exact")
		nsResp1, err := nsClient.Do(nsReq1)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(nsResp1.Body)
		_ = nsResp1.Body.Close()
		if nsResp1.StatusCode != http.StatusOK {
			t.Fatalf("namespaced gateway call 1 returned %d, want 200", nsResp1.StatusCode)
		}
		nsReq2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/gateway/v1/chat/completions", strings.NewReader(`{}`))
		nsReq2.Header.Set("Authorization", "Bearer "+proxy.DefaultPlaceholderToken)
		nsReq2.Header.Set("X-Test-Model", "namespaced-glob")
		nsResp2, err := nsClient.Do(nsReq2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(nsResp2.Body)
		_ = nsResp2.Body.Close()
		if nsResp2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after gateway/org/deep-model ($1.50 > $1.40 cap), got %d", nsResp2.StatusCode)
		}
	})

	// 4. Exact rational decimal spend accumulation: ten $0.10 charges trip $1.00 AND
	// fractional sub-nanodollar charges ($0.03125/1M across 8001, 8001, 8001, 7997 tokens == $0.001)
	// trip a $0.001 cap exactly without rounding loss.
	t.Run("breaker_exact_rational_spend_thresholds", func(t *testing.T) {
		b, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 1.00})
		if err != nil {
			t.Fatal(err)
		}
		for i := range 10 {
			if err := b.Allow(); err != nil {
				t.Fatalf("request %d unexpectedly rejected before $1.00 threshold: %v", i+1, err)
			}
			b.RecordUsage(proxy.Usage{InputTokens: 100, OutputTokens: 50, EstimatedUSD: 0.10})
		}
		if err := b.Allow(); !errors.Is(err, security.ErrCircuitTripped) {
			t.Fatalf("expected ErrCircuitTripped after 10 x $0.10 == $1.00 exact cap, got %v", err)
		}

		fracEst, err := proxy.NewPricingEstimator(domain.PricingTable{
			Models: map[string]domain.ModelPricing{
				"micro-model": {InputPer1M: 0.03125, OutputPer1M: 0},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		bFrac, err := proxy.NewBreaker(domain.RunModeChore, proxy.BreakerConfig{MaxSpendUSD: 0.001})
		if err != nil {
			t.Fatal(err)
		}
		for i, toks := range []int64{8001, 8001, 8001, 7997} {
			if err := bFrac.Allow(); err != nil {
				t.Fatalf("fractional request %d rejected early: %v", i+1, err)
			}
			u := proxy.Usage{Model: "micro-model", InputTokens: toks}
			u.EstimatedUSD, _ = fracEst.Estimate("openai", u)
			bFrac.RecordUsage(u)
		}
		if err := bFrac.Allow(); !errors.Is(err, security.ErrCircuitTripped) {
			t.Fatalf("expected ErrCircuitTripped after exact $0.001 fractional sum (32000 * $0.03125/1M), got %v", err)
		}
	})
}
