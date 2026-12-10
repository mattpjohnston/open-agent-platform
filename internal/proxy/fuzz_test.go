package proxy

import (
	"strings"
	"testing"
)

func FuzzProxyPathAllowlist(f *testing.F) {
	f.Add("POST", "/v1/chat/completions")
	f.Add("POST", "/v1/messages")
	f.Add("POST", "/v1/../admin")
	f.Add("POST", "/v1/%2e%2e/secrets")
	f.Add("GET", "/v1/models")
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

	f.Fuzz(func(t *testing.T, method, reqPath string) {
		if len(method) > 32 || len(reqPath) > 512 {
			return
		}
		for _, prov := range []Provider{openaiProv, anthropicProv} {
			allowed := prov.AllowedPath(method, reqPath)
			lower := strings.ToLower(reqPath)
			if allowed {
				if strings.Contains(lower, "..") || strings.Contains(lower, "%2e") || strings.Contains(lower, "\\") {
					t.Fatalf("%s AllowedPath accepted traversal/encoded path (%q, %q)", prov.Name(), method, reqPath)
				}
			}
		}
	})
}
