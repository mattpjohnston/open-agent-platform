package proxy

import (
	"strings"
	"testing"
)

func FuzzProxyPathAllowlist(f *testing.F) {
	f.Add("POST", "/v1/chat/completions")
	f.Add("POST", "/v1/messages")
	f.Add("POST", "/v1beta/models/gemini-2.5-flash:generateContent")
	f.Add("GET", "/v1beta/models/gemini-2.5-flash")
	f.Add("GET", "/v1beta/models/..:generateContent")
	f.Add("POST", "/v1/../admin")
	f.Add("POST", "/v1/%2e%2e/secrets")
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

	f.Fuzz(func(t *testing.T, method, reqPath string) {
		if len(method) > 32 || len(reqPath) > 512 {
			return
		}
		lower := strings.ToLower(reqPath)
		unsafeSyntax := hasUnsafePathSyntax(reqPath)
		for _, prov := range providers {
			allowed := prov.AllowedPath(method, reqPath)
			if allowed && !unsafeSyntax {
				if strings.Contains(lower, "..") || strings.Contains(lower, "%2e") || strings.Contains(lower, "\\") {
					t.Fatalf("%s proxy gate accepted traversal/encoded path (%q, %q)", prov.Name(), method, reqPath)
				}
			}
		}
	})
}
