package nativeagent

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed model_catalog.json
var embeddedModelCatalogJSON []byte

// ModelCapabilities describes declarative model-specific capability, caching, and tiered
// pricing metadata loaded from the embedded catalog (with optional caller overrides).
type ModelCapabilities struct {
	Pattern              string  `json:"pattern"`
	Tier                 string  `json:"tier"` // "frontier" | "assisted"
	ContextWindow        int     `json:"context_window"`
	MaxOutputTokens      int     `json:"max_output_tokens"`
	LongContextAbove     int     `json:"long_context_above,omitempty"`
	AdaptiveThinking     bool    `json:"adaptive_thinking,omitempty"`
	ThinkingAlwaysOn     bool    `json:"thinking_always_on,omitempty"`
	CacheTTLS            int     `json:"cache_ttl_s,omitempty"`
	SupportsSystemNotes  bool    `json:"supports_system_notes,omitempty"`
	InputPer1M           float64 `json:"input_per_1m,omitempty"`
	CachedInputPer1M     float64 `json:"cached_input_per_1m,omitempty"`
	CacheWriteInputPer1M float64 `json:"cache_write_input_per_1m,omitempty"`
	OutputPer1M          float64 `json:"output_per_1m,omitempty"`
	LongContextInputMul  float64 `json:"long_context_input_mul,omitempty"`
	LongContextOutputMul float64 `json:"long_context_output_mul,omitempty"`
}

type embeddedCatalogFile struct {
	Default ModelCapabilities   `json:"default"`
	Models  []ModelCapabilities `json:"models"`
}

var (
	catalogOnce sync.Once
	catalogData embeddedCatalogFile
)

func loadEmbeddedCatalog() embeddedCatalogFile {
	catalogOnce.Do(func() {
		if err := json.Unmarshal(embeddedModelCatalogJSON, &catalogData); err != nil {
			catalogData = embeddedCatalogFile{
				Default: ModelCapabilities{
					Pattern:              "*",
					Tier:                 "assisted",
					ContextWindow:        defaultAssistedContextWindow,
					MaxOutputTokens:      32768,
					CacheTTLS:            300,
					InputPer1M:           3.0,
					CachedInputPer1M:     0.30,
					CacheWriteInputPer1M: 3.75,
					OutputPer1M:          15.0,
				},
			}
		}
	})
	return catalogData
}

func normalizeModelSlug(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if idx := strings.LastIndexByte(m, '/'); idx >= 0 && idx+1 < len(m) {
		m = m[idx+1:]
	}
	if strings.HasPrefix(m, "claude-") {
		m = strings.ReplaceAll(m, ".", "-")
	}
	return m
}

// LookupModelCapabilities resolves capability metadata for model from optional explicit
// overrides first, falling back to the embedded declarative model catalog.
func LookupModelCapabilities(model string, overrides ...map[string]ModelCapabilities) ModelCapabilities {
	cat := loadEmbeddedCatalog()
	slug := normalizeModelSlug(model)
	if slug == "" {
		return cat.Default
	}

	// Explicit overrides take precedence over built-in catalog rules.
	for _, ov := range overrides {
		if len(ov) == 0 {
			continue
		}
		if matched, ok := matchCatalogOverride(slug, ov); ok {
			return fillCatalogDefaults(matched, cat.Default)
		}
	}

	if matched, ok := matchCatalogEntries(slug, cat.Models); ok {
		return fillCatalogDefaults(matched, cat.Default)
	}
	return cat.Default
}

func fillCatalogDefaults(c, def ModelCapabilities) ModelCapabilities {
	if c.Tier == "" {
		c.Tier = def.Tier
	}
	if c.ContextWindow <= 0 {
		c.ContextWindow = def.ContextWindow
	}
	if c.MaxOutputTokens <= 0 {
		c.MaxOutputTokens = def.MaxOutputTokens
	}
	if c.CacheTTLS <= 0 {
		c.CacheTTLS = def.CacheTTLS
	}
	if c.InputPer1M <= 0 {
		c.InputPer1M = def.InputPer1M
	}
	if c.CachedInputPer1M <= 0 {
		c.CachedInputPer1M = def.CachedInputPer1M
	}
	if c.CacheWriteInputPer1M <= 0 {
		c.CacheWriteInputPer1M = c.InputPer1M
	}
	if c.OutputPer1M <= 0 {
		c.OutputPer1M = def.OutputPer1M
	}
	return c
}

type catalogMatch struct {
	exact     bool
	litCount  int
	prefixLen int
	pattern   string
	caps      ModelCapabilities
}

func betterCatalogMatch(a, b catalogMatch) bool {
	if a.exact != b.exact {
		return a.exact
	}
	if a.litCount != b.litCount {
		return a.litCount > b.litCount
	}
	if a.prefixLen != b.prefixLen {
		return a.prefixLen > b.prefixLen
	}
	return a.pattern < b.pattern
}

func matchCatalogOverride(slug string, ov map[string]ModelCapabilities) (ModelCapabilities, bool) {
	entries := make([]ModelCapabilities, 0, len(ov))
	for k, v := range ov {
		if v.Pattern == "" {
			v.Pattern = k
		}
		entries = append(entries, v)
	}
	return matchCatalogEntries(slug, entries)
}

func matchCatalogEntries(slug string, entries []ModelCapabilities) (ModelCapabilities, bool) {
	var (
		best    catalogMatch
		matched bool
	)
	for _, entry := range entries {
		pat := normalizeModelSlug(entry.Pattern)
		if pat == "" {
			continue
		}
		isGlob := strings.ContainsAny(pat, "*?")
		if !isGlob {
			if pat != slug {
				continue
			}
		} else if !globMatchesModel(pat, slug) {
			continue
		}
		lit, pref := globSpecificity(pat)
		cand := catalogMatch{
			exact:     !isGlob,
			litCount:  lit,
			prefixLen: pref,
			pattern:   pat,
			caps:      entry,
		}
		if !matched || betterCatalogMatch(cand, best) {
			best = cand
			matched = true
		}
	}
	return best.caps, matched
}

func globSpecificity(pat string) (lit, pref int) {
	firstWild := strings.IndexAny(pat, "*?")
	if firstWild < 0 {
		return len(pat), len(pat)
	}
	pref = firstWild
	for _, r := range pat {
		if r != '*' && r != '?' {
			lit++
		}
	}
	return lit, pref
}

func globMatchesModel(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return matchQuestionOnly(pat, s)
	}
	// Prefix before first '*' must match at start.
	if len(s) < len(parts[0]) || !matchQuestionOnly(parts[0], s[:len(parts[0])]) {
		return false
	}
	pos := len(parts[0])
	// Suffix after last '*' must match at end.
	last := parts[len(parts)-1]
	if len(s)-pos < len(last) || !matchQuestionOnly(last, s[len(s)-len(last):]) {
		return false
	}
	end := len(s) - len(last)
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := findQuestionSubstr(s[pos:end], mid)
		if idx < 0 {
			return false
		}
		pos += idx + len(mid)
	}
	return true
}

func matchQuestionOnly(pat, s string) bool {
	if len(pat) != len(s) {
		return false
	}
	for i := 0; i < len(pat); i++ {
		if pat[i] != '?' && pat[i] != s[i] {
			return false
		}
	}
	return true
}

func findQuestionSubstr(haystack, needle string) int {
	if len(needle) == 0 {
		return 0
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if matchQuestionOnly(needle, haystack[i:i+len(needle)]) {
			return i
		}
	}
	return -1
}

func estimateCatalogCostUSD(caps ModelCapabilities, u ProviderUsage) float64 {
	inTok := max(u.InputTokens, 0)
	cachedTok := min(max(u.CachedInputTokens, 0), inTok)
	writeTok := min(max(u.CacheWriteInputTokens, 0), inTok-cachedTok)
	uncachedTok := max(inTok-cachedTok-writeTok, 0)
	outTok := max(u.OutputTokens, 0)

	inMul := 1.0
	outMul := 1.0
	if caps.LongContextAbove > 0 && inTok > int64(caps.LongContextAbove) {
		if caps.LongContextInputMul > 0 {
			inMul = caps.LongContextInputMul
		}
		if caps.LongContextOutputMul > 0 {
			outMul = caps.LongContextOutputMul
		}
	}
	usd := (float64(uncachedTok)*caps.InputPer1M*inMul +
		float64(cachedTok)*caps.CachedInputPer1M*inMul +
		float64(writeTok)*caps.CacheWriteInputPer1M*inMul +
		float64(outTok)*caps.OutputPer1M*outMul) / 1_000_000.0
	return usd
}
