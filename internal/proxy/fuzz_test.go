package proxy

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func FuzzProxyPathAllowlist(f *testing.F) {
	f.Add("POST", "/v1/chat/completions")
	f.Add("POST", "/v1/messages")
	f.Add("POST", "/v1beta/models/gemini-2.5-flash:generateContent")
	f.Add("GET", "/v1beta/models/gemini-2.5-flash")
	f.Add("GET", "/v1beta/models/.")
	f.Add("GET", "/v1beta/models/..")
	f.Add("POST", "/v1beta/models/..:generateContent")
	f.Add("POST", "/v1/../admin")
	f.Add("POST", "/v1/%2e%2e")
	f.Add("POST", "/v1/%2e%2e/secrets")
	f.Add("POST", "/v1/a..b")
	f.Add("POST", "/v1/a\\b")
	f.Add("POST", "v1/%")
	f.Add("POST", "/v1/a b")
	f.Add("POST", "/v1/a#frag")
	f.Add("GET", "/v1/models")
	f.Add("POST", "/v1/custom/ok")
	f.Add("DELETE", "/v1/files/abc")
	f.Add("POST", "//evil.com/v1/chat/completions")

	fuzzCred := strings.Repeat("x", 16)
	openaiProv, err := NewOpenAIProvider(BuiltinConfig{
		BaseURL: "https://api.openai.example",
		APIKey:  fuzzCred,
	})
	if err != nil {
		f.Fatal(err)
	}
	anthropicProv, err := NewAnthropicProvider(BuiltinConfig{
		BaseURL: "https://api.anthropic.example",
		APIKey:  fuzzCred,
	})
	if err != nil {
		f.Fatal(err)
	}
	geminiProv, err := NewGeminiProvider(BuiltinConfig{
		BaseURL: "https://generativelanguage.example",
		APIKey:  fuzzCred,
	})
	if err != nil {
		f.Fatal(err)
	}
	compatProv, err := NewOpenAICompatProvider(BuiltinConfig{
		Name:         "compat",
		BaseURL:      "https://vllm.internal.example",
		APIKey:       fuzzCred,
		AllowedPaths: []string{"POST /v1/chat/completions", "GET /v1/models"},
	})
	if err != nil {
		f.Fatal(err)
	}
	wildcardProv, err := NewCustomProvider(CustomProviderConfig{
		Name:         "custom-wc",
		BaseURL:      "https://custom.internal.example",
		AllowedPaths: []string{"POST /v1/*", "GET /v1/models"},
		APIKey:       fuzzCred,
	})
	if err != nil {
		f.Fatal(err)
	}

	providers := []Provider{openaiProv, anthropicProv, geminiProv, compatProv, wildcardProv}

	f.Fuzz(func(t *testing.T, method, rawPath string) {
		if len(method) > 32 || len(rawPath) > 512 {
			return
		}
		lower := strings.ToLower(rawPath)
		for _, prov := range providers {
			// Direct AllowedPath contract: AllowedPath itself must never admit traversal, encoded dot/slash,
			// backslash, trailing ".", or unsafe HTTP path syntax regardless of caller pre-checks.
			if prov.AllowedPath(method, rawPath) {
				if hasUnsafePathSyntax(rawPath) || strings.Contains(lower, "..") || strings.Contains(lower, "%2e") || strings.Contains(lower, "\\") || strings.HasSuffix(rawPath, "/.") {
					t.Fatalf("%s AllowedPath accepted unsafe path (%q, %q)", prov.Name(), method, rawPath)
				}
				if method == "DELETE" {
					t.Fatalf("%s AllowedPath permitted disallowed method DELETE on %q", prov.Name(), rawPath)
				}
			}

			// Full proxy routing pipeline check: prefixed URL -> hasUnsafePathSyntax -> splitProviderPath -> AllowedPath.
			prefixed := "/" + prov.Name() + rawPath
			if !strings.HasPrefix(rawPath, "/") {
				prefixed = "/" + prov.Name() + "/" + rawPath
			}
			if hasUnsafePathSyntax(prefixed) {
				continue
			}
			name, upstreamPath, ok := splitProviderPath(prefixed)
			if !ok || name != prov.Name() {
				continue
			}
			if prov.AllowedPath(method, upstreamPath) {
				if parsed, perr := url.ParseRequestURI("https://upstream.example" + upstreamPath); perr != nil || parsed.Host != "upstream.example" {
					t.Fatalf("%s upstream route %q escaped host or failed URI parse: %v", prov.Name(), upstreamPath, perr)
				}
			}
		}
	})
}

func FuzzForwardHoldTailBytes(f *testing.F) {
	canary, err := security.GenerateCanary()
	if err != nil {
		f.Fatal(err)
	}
	canaryVars := canaryPrefixVariants(canary)

	f.Add([]byte("data: ok prefix -----BEGIN RSA "))
	f.Add([]byte("data: prefix eyJ" + strings.Repeat("A", 600)))
	f.Add([]byte("data: %2565%2579%254A" + strings.Repeat("B", 600)))
	f.Add([]byte("hello " + canary.Token()[:10]))
	f.Add([]byte(`{"pct":"50%","items":"` + strings.Repeat("?>~", 200) + `"}`))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, buf []byte) {
		if len(buf) > maxForwardTokenHoldBytes+2048 {
			buf = buf[:maxForwardTokenHoldBytes+2048]
		}
		hold, exceeded := forwardHoldTailBytes(buf, canaryVars)
		if exceeded {
			if hold != 0 {
				t.Fatalf("exceeded=true must return hold=0, got %d", hold)
			}
			return
		}
		if hold < 0 || hold > len(buf) {
			t.Fatalf("hold %d out of bounds [0, %d]", hold, len(buf))
		}
		if hold > maxForwardTokenHoldBytes {
			t.Fatalf("hold %d exceeded maxForwardTokenHoldBytes (%d)", hold, maxForwardTokenHoldBytes)
		}
		// Any trailing partial canary prefix variant (every matching length 1..len(v)-1)
		// must never be released into the safe prefix.
		for _, v := range canaryVars {
			maxL := min(len(buf), len(v)-1)
			for l := maxL; l >= 1; l-- {
				if bytes.HasSuffix(buf, v[:l]) {
					wantMinHold := min(l, forwardScanOverlapByte)
					if hold < wantMinHold {
						t.Fatalf("safe prefix leaked %d-byte canary prefix variant (hold=%d, want>=%d, len=%d)", l, hold, wantMinHold, len(buf))
					}
					break
				}
			}
		}
	})
}
