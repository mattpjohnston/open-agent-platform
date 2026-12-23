package domain

import (
	"errors"
	"math"
	"strings"
)

const (
	// DefaultInputPer1MUSD is the conservative fallback input token price per 1M tokens.
	DefaultInputPer1MUSD = 3.0
	// DefaultOutputPer1MUSD is the conservative fallback output token price per 1M tokens.
	DefaultOutputPer1MUSD = 15.0
	// MaxModelPricePer1MUSD bounds per-1M token rates to prevent floating-point overflow.
	MaxModelPricePer1MUSD = 1_000_000.0

	maxPricingPatternLen = 128
)

// ModelPricing defines per-1M-token USD pricing for a model or fallback rule.
// CachedInputPer1M and CacheWriteInputPer1M are optional; when nil, cached read
// and cache write input tokens are billed at InputPer1M.
type ModelPricing struct {
	InputPer1M           float64  `json:"input_per_1m" yaml:"input_per_1m"`
	OutputPer1M          float64  `json:"output_per_1m" yaml:"output_per_1m"`
	CachedInputPer1M     *float64 `json:"cached_input_per_1m,omitempty" yaml:"cached_input_per_1m,omitempty"`
	CacheWriteInputPer1M *float64 `json:"cache_write_input_per_1m,omitempty" yaml:"cache_write_input_per_1m,omitempty"`
}

// DefaultModelPricing returns the conservative built-in fallback rate ($3/$15 per 1M tokens).
func DefaultModelPricing() ModelPricing {
	return ModelPricing{
		InputPer1M:  DefaultInputPer1MUSD,
		OutputPer1M: DefaultOutputPer1MUSD,
	}
}

func validatePricePer1M(v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || math.Signbit(v) || v > MaxModelPricePer1MUSD {
		return errors.New("pricing rate must be finite, non-negative, and within bounds")
	}
	return nil
}

// Validate checks finiteness, non-negativity, and overflow bounds for ModelPricing.
func (p ModelPricing) Validate() error {
	if err := validatePricePer1M(p.InputPer1M); err != nil {
		return err
	}
	if err := validatePricePer1M(p.OutputPer1M); err != nil {
		return err
	}
	if p.CachedInputPer1M != nil {
		if err := validatePricePer1M(*p.CachedInputPer1M); err != nil {
			return err
		}
	}
	if p.CacheWriteInputPer1M != nil {
		if err := validatePricePer1M(*p.CacheWriteInputPer1M); err != nil {
			return err
		}
	}
	return nil
}

// TokenBilling holds normalized non-negative token buckets and their resolved
// per-1M-token USD rates for exact spend computation.
type TokenBilling struct {
	UncachedInputTokens   int64
	CachedInputTokens     int64
	CacheWriteInputTokens int64
	OutputTokens          int64
	InputPer1M            float64
	CachedInputPer1M      float64
	CacheWriteInputPer1M  float64
	OutputPer1M           float64
}

// Billing normalizes total inputTokens, cachedInputTokens (cache reads, subset of
// inputTokens), cacheWriteInputTokens (cache creation, disjoint subset of inputTokens),
// and outputTokens into bounded non-negative token buckets paired with p's effective
// per-1M-token USD rates. Returns false when p is invalid or all billable tokens are zero.
func (p ModelPricing) Billing(inputTokens, cachedInputTokens, cacheWriteInputTokens, outputTokens int64) (TokenBilling, bool) {
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	if inputTokens == 0 && outputTokens == 0 {
		return TokenBilling{}, false
	}
	if p.Validate() != nil {
		return TokenBilling{}, false
	}
	if cachedInputTokens < 0 {
		cachedInputTokens = 0
	}
	if cachedInputTokens > inputTokens {
		cachedInputTokens = inputTokens
	}
	if cacheWriteInputTokens < 0 {
		cacheWriteInputTokens = 0
	}
	remInput := inputTokens - cachedInputTokens
	if cacheWriteInputTokens > remInput {
		cacheWriteInputTokens = remInput
	}
	uncached := remInput - cacheWriteInputTokens

	cachedRate := p.InputPer1M
	if p.CachedInputPer1M != nil {
		cachedRate = *p.CachedInputPer1M
	}
	cacheWriteRate := p.InputPer1M
	if p.CacheWriteInputPer1M != nil {
		cacheWriteRate = *p.CacheWriteInputPer1M
	}

	return TokenBilling{
		UncachedInputTokens:   uncached,
		CachedInputTokens:     cachedInputTokens,
		CacheWriteInputTokens: cacheWriteInputTokens,
		OutputTokens:          outputTokens,
		InputPer1M:            p.InputPer1M,
		CachedInputPer1M:      cachedRate,
		CacheWriteInputPer1M:  cacheWriteRate,
		OutputPer1M:           p.OutputPer1M,
	}, true
}

// PricingTable holds optional declarative per-model pricing rules loaded from oap.yaml.
// Keys in Models may be exact model names ("claude-sonnet-4-5"), wildcard globs
// ("claude-haiku-*", "gpt-4o-mini*"), or provider-scoped patterns ("openai/gpt-4.1*",
// including namespaced model IDs such as "openrouter/anthropic/claude-3.5-sonnet").
type PricingTable struct {
	Default *ModelPricing           `json:"default,omitempty" yaml:"default,omitempty"`
	Models  map[string]ModelPricing `json:"models,omitempty" yaml:"models,omitempty"`
}

// IsEmpty reports whether t configures neither a default rate nor any per-model rates.
func (t PricingTable) IsEmpty() bool {
	return t.Default == nil && len(t.Models) == 0
}

// Clone returns a deep copy of t safe for concurrent read-only use.
func (t PricingTable) Clone() PricingTable {
	var cp PricingTable
	if t.Default != nil {
		d := cloneModelPricing(*t.Default)
		cp.Default = &d
	}
	if len(t.Models) > 0 {
		cp.Models = make(map[string]ModelPricing, len(t.Models))
		for k, v := range t.Models {
			cp.Models[k] = cloneModelPricing(v)
		}
	}
	return cp
}

func cloneModelPricing(p ModelPricing) ModelPricing {
	cp := ModelPricing{
		InputPer1M:  p.InputPer1M,
		OutputPer1M: p.OutputPer1M,
	}
	if p.CachedInputPer1M != nil {
		v := *p.CachedInputPer1M
		cp.CachedInputPer1M = &v
	}
	if p.CacheWriteInputPer1M != nil {
		v := *p.CacheWriteInputPer1M
		cp.CacheWriteInputPer1M = &v
	}
	return cp
}

// Validate checks every configured pricing entry and pattern fail-closed.
func (t PricingTable) Validate() error {
	if t.Default != nil {
		if err := t.Default.Validate(); err != nil {
			return err
		}
	}
	seen := make(map[string]struct{}, len(t.Models))
	for rawKey, rate := range t.Models {
		prov, modelPat, err := parsePricingPattern(rawKey)
		if err != nil {
			return err
		}
		normKey := modelPat
		if prov != "" {
			normKey = prov + "/" + modelPat
		}
		if _, dup := seen[normKey]; dup {
			return errors.New("pricing models contains duplicate normalized pattern")
		}
		seen[normKey] = struct{}{}
		if err := rate.Validate(); err != nil {
			return err
		}
	}
	return nil
}

type pricingMatchCandidate struct {
	tier         int
	literalCount int
	prefixLen    int
	normKey      string
	rate         ModelPricing
}

// Resolve selects the highest-precedence ModelPricing for (provider, model).
// Precedence order (100% deterministic):
//  1. Exact provider/model
//  2. Exact model (any provider)
//  3. Most specific matching provider/<glob>
//  4. Most specific matching <glob>
//  5. Table Default (if set)
//  6. Built-in DefaultModelPricing ($3/$15 per 1M tokens)
//
// The boolean result reports whether a configured rule or Default matched (false means built-in fallback).
func (t PricingTable) Resolve(provider, model string) (ModelPricing, bool) {
	prov := strings.ToLower(strings.TrimSpace(provider))
	mod := strings.ToLower(strings.TrimSpace(model))

	if mod != "" && len(t.Models) > 0 {
		var (
			best    pricingMatchCandidate
			matched bool
		)
		for rawKey, rate := range t.Models {
			patProv, patModel, err := parsePricingPattern(rawKey)
			if err != nil {
				continue
			}
			if patProv != "" && patProv != prov {
				continue
			}
			isGlob := strings.ContainsAny(patModel, "*?")
			if !isGlob {
				if patModel != mod {
					continue
				}
			} else if !matchModelGlob(patModel, mod) {
				continue
			}

			var tier int
			switch {
			case patProv != "" && !isGlob:
				tier = 4
			case patProv == "" && !isGlob:
				tier = 3
			case patProv != "" && isGlob:
				tier = 2
			default:
				tier = 1
			}
			litCount, prefixLen := patternSpecificity(patModel)
			normKey := patModel
			if patProv != "" {
				normKey = patProv + "/" + patModel
			}
			cand := pricingMatchCandidate{
				tier:         tier,
				literalCount: litCount,
				prefixLen:    prefixLen,
				normKey:      normKey,
				rate:         rate,
			}
			if !matched || betterPricingCandidate(cand, best) {
				best = cand
				matched = true
			}
		}
		if matched {
			return cloneModelPricing(best.rate), true
		}
	}

	if t.Default != nil {
		return cloneModelPricing(*t.Default), true
	}
	return DefaultModelPricing(), false
}

func betterPricingCandidate(a, b pricingMatchCandidate) bool {
	if a.tier != b.tier {
		return a.tier > b.tier
	}
	if a.literalCount != b.literalCount {
		return a.literalCount > b.literalCount
	}
	if a.prefixLen != b.prefixLen {
		return a.prefixLen > b.prefixLen
	}
	return a.normKey < b.normKey
}

func parsePricingPattern(raw string) (prov, modelPat string, err error) {
	if raw == "" || len(raw) > maxPricingPatternLen || hasASCIIControlChars(raw) || strings.TrimSpace(raw) != raw {
		return "", "", errors.New("pricing model pattern is empty or contains invalid characters")
	}
	if strings.ContainsAny(raw, " \t\\") || strings.Contains(raw, "..") {
		return "", "", errors.New("pricing model pattern contains forbidden characters")
	}
	lower := strings.ToLower(raw)
	if p, m, hasSlash := strings.Cut(lower, "/"); hasSlash {
		if p == "" || m == "" || strings.HasPrefix(m, "/") || strings.HasSuffix(m, "/") || strings.Contains(m, "//") {
			return "", "", errors.New("pricing provider/model pattern is malformed")
		}
		if !isValidPricingProviderName(p) {
			return "", "", errors.New("pricing provider prefix is invalid")
		}
		prov = p
		modelPat = m
	} else {
		modelPat = lower
	}
	if !isValidModelPattern(modelPat) {
		return "", "", errors.New("pricing model pattern contains unsupported characters")
	}
	return prov, modelPat, nil
}

func isValidPricingProviderName(p string) bool {
	if len(p) == 0 || len(p) > 64 {
		return false
	}
	first := p[0]
	if (first < 'a' || first > 'z') && (first < '0' || first > '9') {
		return false
	}
	for i := 1; i < len(p); i++ {
		b := p[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if !isAlnum && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func isValidModelPattern(pat string) bool {
	for i := 0; i < len(pat); i++ {
		b := pat[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		switch {
		case isAlnum, b == '-', b == '_', b == '.', b == ':', b == '@', b == '/', b == '*', b == '?':
		default:
			return false
		}
	}
	return true
}

func patternSpecificity(pat string) (literalCount, prefixLen int) {
	prefixDone := false
	for i := 0; i < len(pat); i++ {
		if pat[i] == '*' || pat[i] == '?' {
			prefixDone = true
			continue
		}
		literalCount++
		if !prefixDone {
			prefixLen++
		}
	}
	return literalCount, prefixLen
}

// matchModelGlob matches pattern (supporting '*' for 0+ chars and '?' for 1 char) against s
// in O(len(pattern)*len(s)) time and O(1) space.
func matchModelGlob(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
			continue
		}
		if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
