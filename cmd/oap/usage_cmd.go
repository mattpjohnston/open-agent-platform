package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type modelUsageExplanation struct {
	Model                   string  `json:"model"`
	Runs                    int     `json:"runs"`
	Requests                int     `json:"requests"`
	InputTokens             int64   `json:"input_tokens"`
	CachedInputTokens       int64   `json:"cached_input_tokens"`
	CacheTelemetryAvailable bool    `json:"cache_telemetry_available"`
	OutputTokens            int64   `json:"output_tokens"`
	CacheHitRatio           float64 `json:"cache_hit_ratio"`
	InputPer1MUSD           float64 `json:"input_per_1m_usd"`
	CachedInputPer1MUSD     float64 `json:"cached_input_per_1m_usd"`
	OutputPer1MUSD          float64 `json:"output_per_1m_usd"`
	EstimatedUSD            float64 `json:"estimated_usd"`
	EstimatedCacheSavingUSD float64 `json:"estimated_cache_saving_usd"`
}

type usageExplainReport struct {
	Scope                   string                       `json:"scope"`
	SessionID               string                       `json:"session_id,omitempty"`
	Explain                 bool                         `json:"explain"`
	TotalRuns               int                          `json:"total_runs"`
	TotalRequests           int                          `json:"total_requests"`
	InputTokens             int64                        `json:"input_tokens"`
	CachedInputTokens       int64                        `json:"cached_input_tokens"`
	CacheTelemetryAvailable bool                         `json:"cache_telemetry_available"`
	OutputTokens            int64                        `json:"output_tokens"`
	CacheHitRatio           float64                      `json:"cache_hit_ratio"`
	EstimatedUSD            float64                      `json:"estimated_usd"`
	EstimatedCacheSavingUSD float64                      `json:"estimated_cache_saving_usd"`
	PricingSource           string                       `json:"pricing_source"`
	Models                  []modelUsageExplanation      `json:"models"`
	PaceStatus              string                       `json:"pace_status"`
	Pace                    domain.PaceAllowanceSnapshot `json:"pace"`
	Explanation             []string                     `json:"explanation,omitempty"`
}

func newUsageCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		explain        bool
		sessionID      string
		stateDir       string
		configPath     string
		paceBin        string
		paceFixtureDir string
		paceNow        int64
	)
	cmd := &cobra.Command{
		Use:   "usage",
		Short: "Inspect token usage, prompt-cache hit ratio & savings, model pricing tiers, and Pace allowance status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pricingSource := "catalog_default"
			var cfg *proxy.Config
			if strings.TrimSpace(configPath) != "" {
				loaded, err := proxy.LoadConfig(configPath)
				if err != nil {
					return err
				}
				cfg = loaded
				if cfg.Pricing != nil && !cfg.Pricing.IsEmpty() {
					pricingSource = "config"
				}
			}
			estimator, err := proxy.BuildPricingEstimator(cfg)
			if err != nil {
				return err
			}

			backstop := security.NewSecretBackstop()
			paceReader := routing.NewPaceReader(time.Duration(domain.DefaultPaceMaxAgeSec)*time.Second, backstop)
			if strings.TrimSpace(paceBin) != "" {
				paceReader.Binary = strings.TrimSpace(paceBin)
			}
			if strings.TrimSpace(paceFixtureDir) != "" {
				paceReader.FixtureDir = strings.TrimSpace(paceFixtureDir)
				if cmd.Flags().Changed("pace-now") {
					ts := paceNow
					paceReader.FixedNow = &ts
				}
			}
			paceSnap := paceReader.Read(cmd.Context())
			paceStatus := classifyPaceSnapshotStatus(paceSnap)

			var records []store.UsageQueryRecord
			roStore, roErr := openOptionalReadOnlyStore(stateDir)
			if roErr != nil {
				return roErr
			}
			if roStore != nil {
				defer func() { _ = roStore.Close() }()
				list, found, qerr := roStore.ListUsageRecordsReadOnly(cmd.Context(), sessionID)
				if qerr != nil {
					return qerr
				}
				if strings.TrimSpace(sessionID) != "" && !found {
					return security.InvalidInputError("session or run id not found")
				}
				records = list
			} else if strings.TrimSpace(sessionID) != "" {
				return security.InvalidInputError("session or run id not found")
			}

			var customPricing *domain.PricingTable
			if cfg != nil && cfg.Pricing != nil && !cfg.Pricing.IsEmpty() {
				customPricing = cfg.Pricing
			}
			report := buildUsageExplainReport(records, sessionID, explain, pricingSource, customPricing, estimator, paceStatus, paceSnap)
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), report)
			}

			cachedSummary := fmt.Sprintf("%d (%.1f%% hit)", report.CachedInputTokens, report.CacheHitRatio*100.0)
			if !report.CacheTelemetryAvailable && report.CachedInputTokens == 0 {
				cachedSummary = "unknown"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Usage (%s): runs=%d requests=%d input=%d cached=%s output=%d est=$%.4f cache_saved=$%.4f pace=%s\n",
				report.Scope, report.TotalRuns, report.TotalRequests, report.InputTokens, cachedSummary,
				report.OutputTokens, report.EstimatedUSD, report.EstimatedCacheSavingUSD, report.PaceStatus)
			for _, m := range report.Models {
				modelCached := fmt.Sprintf("%d (%.1f%%)", m.CachedInputTokens, m.CacheHitRatio*100.0)
				if !m.CacheTelemetryAvailable && m.CachedInputTokens == 0 {
					modelCached = "unknown"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-28s req=%d in=%d cached=%s out=%d rates=$%.2f/$%.2f/$%.2f est=$%.4f saved=$%.4f\n",
					m.Model, m.Requests, m.InputTokens, modelCached,
					m.OutputTokens, m.InputPer1MUSD, m.CachedInputPer1MUSD, m.OutputPer1MUSD, m.EstimatedUSD, m.EstimatedCacheSavingUSD)
			}
			if explain {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nExplanation:")
				for _, line := range report.Explanation {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  - %s\n", line)
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&explain, "explain", false, "include transparent breakdown of token math, prompt-cache savings, pricing tiers, and Pace status")
	cmd.Flags().StringVar(&sessionID, "session", "", "optional run or session id to inspect")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&configPath, "config", "", "optional oap.yaml with custom pricing tiers")
	cmd.Flags().StringVar(&paceBin, "pace-bin", "pace", "optional pace binary path")
	cmd.Flags().StringVar(&paceFixtureDir, "pace-fixture-dir", "", "optional synthetic Pace fixture directory")
	cmd.Flags().Int64Var(&paceNow, "pace-now", 0, "optional deterministic UNIX timestamp for --pace-fixture-dir")
	return cmd
}

func classifyPaceSnapshotStatus(snap domain.PaceAllowanceSnapshot) string {
	if !snap.Available || len(snap.Providers) == 0 {
		return "unknown"
	}
	hasHealthy := false
	for _, p := range snap.Providers {
		if p.Stale {
			continue
		}
		if p.Exhausted {
			return "exhausted"
		}
		hasHealthy = true
	}
	if !hasHealthy {
		return "unknown"
	}
	return "healthy"
}

func resolveModelUsageRates(provider, modelName string, customPricing *domain.PricingTable) (inRate, cachedRate, outRate float64) {
	if customPricing != nil {
		if rate, matched := customPricing.Resolve(provider, modelName); matched {
			inRate = rate.InputPer1M
			outRate = rate.OutputPer1M
			if rate.CachedInputPer1M != nil {
				cachedRate = *rate.CachedInputPer1M
			} else {
				cachedRate = inRate
			}
			return inRate, cachedRate, outRate
		}
	}
	caps := nativeagent.LookupModelCapabilities(modelName)
	inRate = caps.InputPer1M
	outRate = caps.OutputPer1M
	cachedRate = caps.CachedInputPer1M
	if inRate <= 0 {
		inRate = 3.0
	}
	if outRate <= 0 {
		outRate = 15.0
	}
	if cachedRate <= 0 {
		cachedRate = inRate * 0.1
	}
	return inRate, cachedRate, outRate
}

func buildUsageExplainReport(
	records []store.UsageQueryRecord,
	sessionID string,
	explain bool,
	pricingSource string,
	customPricing *domain.PricingTable,
	estimator *proxy.PricingEstimator,
	paceStatus string,
	paceSnap domain.PaceAllowanceSnapshot,
) usageExplainReport {
	scope := "workspace"
	if strings.TrimSpace(sessionID) != "" {
		scope = "session"
	}

	byModel := make(map[string]*modelUsageExplanation)
	var totalReqs int
	var totalIn, totalCached, totalOut int64
	var totalUSD, totalSavedUSD float64
	anyCacheTelemetry := false

	for _, r := range records {
		if r.Requests == 0 && r.InputTokens == 0 && r.OutputTokens == 0 && r.EstimatedUSD == 0 {
			continue
		}
		modelName := strings.TrimSpace(r.Model)
		if modelName == "" {
			modelName = "default"
		}
		cachedTok := r.CachedInputTokens
		if cachedTok < 0 {
			cachedTok = 0
		}
		if cachedTok > r.InputTokens {
			cachedTok = r.InputTokens
		}
		hasCache := r.HasCacheTelemetry || cachedTok > 0 || r.CacheWriteInputTokens > 0
		if hasCache {
			anyCacheTelemetry = true
		}

		inRate, cachedRate, outRate := resolveModelUsageRates(r.Provider, modelName, customPricing)

		estUSD := r.EstimatedUSD
		if estUSD <= 0 && customPricing != nil && estimator != nil {
			estUSD, _ = estimator.Estimate(r.Provider, proxy.Usage{
				Model:             modelName,
				InputTokens:       r.InputTokens,
				CachedInputTokens: cachedTok,
				OutputTokens:      r.OutputTokens,
			})
		}
		if estUSD <= 0 {
			uncached := r.InputTokens - cachedTok
			estUSD = (float64(uncached)*inRate + float64(cachedTok)*cachedRate + float64(r.OutputTokens)*outRate) / 1_000_000.0
		}
		savedUSD := 0.0
		if cachedTok > 0 && inRate > cachedRate {
			savedUSD = (float64(cachedTok) * (inRate - cachedRate)) / 1_000_000.0
		}

		agg := byModel[modelName]
		if agg == nil {
			agg = &modelUsageExplanation{
				Model:               modelName,
				InputPer1MUSD:       inRate,
				CachedInputPer1MUSD: cachedRate,
				OutputPer1MUSD:      outRate,
			}
			byModel[modelName] = agg
		}
		agg.Runs++
		agg.Requests += r.Requests
		agg.InputTokens += r.InputTokens
		agg.CachedInputTokens += cachedTok
		if hasCache {
			agg.CacheTelemetryAvailable = true
		}
		agg.OutputTokens += r.OutputTokens
		agg.EstimatedUSD += estUSD
		agg.EstimatedCacheSavingUSD += savedUSD

		totalReqs += r.Requests
		totalIn += r.InputTokens
		totalCached += cachedTok
		totalOut += r.OutputTokens
		totalUSD += estUSD
		totalSavedUSD += savedUSD
	}

	models := make([]modelUsageExplanation, 0, len(byModel))
	for _, m := range byModel {
		if m.InputTokens > 0 {
			m.CacheHitRatio = round4(float64(m.CachedInputTokens) / float64(m.InputTokens))
		}
		m.EstimatedUSD = round6(m.EstimatedUSD)
		m.EstimatedCacheSavingUSD = round6(m.EstimatedCacheSavingUSD)
		models = append(models, *m)
	}
	sort.Slice(models, func(i, j int) bool { return models[i].Model < models[j].Model })

	overallHit := 0.0
	if totalIn > 0 {
		overallHit = round4(float64(totalCached) / float64(totalIn))
	}

	rep := usageExplainReport{
		Scope:                   scope,
		SessionID:               strings.TrimSpace(sessionID),
		Explain:                 explain,
		TotalRuns:               len(records),
		TotalRequests:           totalReqs,
		InputTokens:             totalIn,
		CachedInputTokens:       totalCached,
		CacheTelemetryAvailable: anyCacheTelemetry,
		OutputTokens:            totalOut,
		CacheHitRatio:           overallHit,
		EstimatedUSD:            round6(totalUSD),
		EstimatedCacheSavingUSD: round6(totalSavedUSD),
		PricingSource:           pricingSource,
		Models:                  models,
		PaceStatus:              paceStatus,
		Pace:                    paceSnap,
	}

	if explain {
		var lines []string
		if !rep.CacheTelemetryAvailable && rep.CachedInputTokens == 0 {
			lines = []string{
				fmt.Sprintf("Token accounting across %d run(s): %d input (cached=unknown) + %d output across %d request(s).",
					rep.TotalRuns, rep.InputTokens, rep.OutputTokens, rep.TotalRequests),
				"Prompt-cache hit ratio: unknown (no cached-token telemetry recorded).",
			}
		} else {
			lines = []string{
				fmt.Sprintf("Token accounting across %d run(s): %d input (%d cached, %.1f%% prompt-cache hit ratio) + %d output across %d request(s).",
					rep.TotalRuns, rep.InputTokens, rep.CachedInputTokens, rep.CacheHitRatio*100.0, rep.OutputTokens, rep.TotalRequests),
				fmt.Sprintf("Prompt-cache savings: cached input tokens billed at discounted cached rate saved ~$%.4f compared to full input token pricing (source=%s).",
					rep.EstimatedCacheSavingUSD, pricingSource),
			}
		}
		if paceStatus == "unknown" {
			lines = append(lines, "Pace allowance status: unknown (pace binary unavailable or snapshot stale; Chore routing treats unknown conservatively while Craft Mode remains unlimited).")
		} else {
			lines = append(lines, fmt.Sprintf("Pace allowance status: %s (%d provider reading(s)).", paceStatus, len(paceSnap.Providers)))
		}
		rep.Explanation = lines
	}
	return rep
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

func round6(v float64) float64 {
	return math.Round(v*1000000) / 1000000
}
