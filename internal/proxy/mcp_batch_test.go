package proxy_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestMCPBatchConcurrencyOrderingPerToolPolicyAndElicitation(t *testing.T) {
	t.Parallel()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	var active, peak, deniedCalled atomic.Int32
	exec := &proxy.MCPBatchExecutor{
		SessionID:      "craft-batch-1",
		MaxConcurrency: 2,
		DefaultTimeout: 3 * time.Second,
		Backstop:       security.NewSecretBackstop(),
		Canary:         canary,
		Policy: proxy.MCPToolPolicy{
			DefaultDecision: domain.MCPToolPolicyAsk,
			Rules: map[string]map[string]domain.MCPToolPolicyDecision{
				"docs": {
					"search":  domain.MCPToolPolicyAllow,
					"elicit":  domain.MCPToolPolicyAllow,
					"destroy": domain.MCPToolPolicyDeny,
					"leak":    domain.MCPToolPolicyAllow,
				},
			},
		},
		InvokeFn: func(_ context.Context, server, tool string, argsJSON []byte) ([]byte, error) {
			if tool == "destroy" {
				deniedCalled.Add(1)
			}
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			defer active.Add(-1)
			time.Sleep(25 * time.Millisecond)

			switch tool {
			case "elicit":
				return []byte(`{
					"jsonrpc": "2.0",
					"id": 1,
					"method": "elicitation/create",
					"params": {
						"message": "Confirm database migration target",
						"requestedSchema": {
							"type": "object",
							"properties": {
								"target": {"type": "string", "title": "Target Env", "enum": ["dev", "staging"]},
								"backup": {"type": "boolean", "title": "Take Backup", "default": true}
							},
							"required": ["target"]
						}
					}
				}`), nil
			case "leak":
				return []byte(`{"result":"` + canary.Token() + `"}`), nil
			default:
				var m map[string]any
				_ = json.Unmarshal(argsJSON, &m)
				return json.Marshal(map[string]any{"server": server, "tool": tool, "args": m})
			}
		},
	}

	calls := []proxy.MCPBatchCall{
		{ID: "c0", Server: "docs", Tool: "search", Arguments: []byte(`{"q":"first"}`)},
		{ID: "c1", Server: "docs", Tool: "destroy", Arguments: []byte(`{}`)},
		{ID: "c2", Server: "docs", Tool: "unknown_tool", Arguments: []byte(`{}`)},
		{ID: "c3", Server: "docs", Tool: "elicit", Arguments: []byte(`{}`)},
		{ID: "c4", Server: "docs", Tool: "search", Arguments: []byte(`{"q":"second"}`)},
		{ID: "c5", Server: "docs", Tool: "leak", Arguments: []byte(`{}`)},
	}

	resp, err := exec.Execute(context.Background(), calls)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(resp.Results) != len(calls) {
		t.Fatalf("expected %d results, got %d", len(calls), len(resp.Results))
	}
	if deniedCalled.Load() != 0 {
		t.Fatalf("denied tool must never be invoked, called %d times", deniedCalled.Load())
	}
	if peak.Load() > 2 {
		t.Fatalf("concurrency exceeded cap of 2: peak=%d", peak.Load())
	}

	// Deterministic order matches input indices 0..5.
	if resp.Results[0].ID != "c0" || resp.Results[0].Status != "ok" || !strings.Contains(string(resp.Results[0].Result), "first") {
		t.Fatalf("unexpected c0 result: %+v", resp.Results[0])
	}
	if resp.Results[1].ID != "c1" || resp.Results[1].Status != "denied" || resp.Results[1].Policy != domain.MCPToolPolicyDeny {
		t.Fatalf("unexpected c1 denied result: %+v", resp.Results[1])
	}
	if resp.Results[2].ID != "c2" || resp.Results[2].Status != "elicitation_required" || resp.Results[2].Policy != domain.MCPToolPolicyAsk || resp.Results[2].Elicitation == nil {
		t.Fatalf("unexpected c2 ask result: %+v", resp.Results[2])
	}
	if resp.Results[3].ID != "c3" || resp.Results[3].Status != "elicitation_required" || resp.Results[3].Elicitation == nil ||
		resp.Results[3].Elicitation.Kind != domain.HumanPromptKindMCPElicitation || len(resp.Results[3].Elicitation.Fields) != 2 {
		t.Fatalf("unexpected c3 MCP elicitation translation: %+v", resp.Results[3])
	}
	if resp.Results[4].ID != "c4" || resp.Results[4].Status != "ok" || !strings.Contains(string(resp.Results[4].Result), "second") {
		t.Fatalf("unexpected c4 result: %+v", resp.Results[4])
	}
	if resp.Results[5].ID != "c5" || resp.Results[5].Status != "error" || !strings.Contains(resp.Results[5].Error, "canary") {
		t.Fatalf("expected c5 canary block, got %+v", resp.Results[5])
	}
}

func TestMCPProxyHostSidePolicyEnforcementOnDirectAndBatchBridge(t *testing.T) {
	t.Parallel()
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	pol := proxy.MCPToolPolicy{
		DefaultDecision: domain.MCPToolPolicyAsk,
		Rules: map[string]map[string]domain.MCPToolPolicyDecision{
			"docs": {
				"search":  domain.MCPToolPolicyAllow,
				"confirm": domain.MCPToolPolicyAsk,
				"drop":    domain.MCPToolPolicyDeny,
			},
		},
	}
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	p, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: "tok-host-policy",
		Servers: []domain.MCPServerSpec{
			{
				Name:         "docs",
				Transport:    "http",
				BaseURL:      upstream.URL,
				AllowedTools: []string{"search", "confirm", "drop"},
			},
		},
		ToolPolicy: &pol,
		Backstop:   security.NewSecretBackstop(),
		Canary:     canary,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	cfg := proxy.MCPClientConfig{BaseURL: proxySrv.URL + "/mcp", PlaceholderToken: "tok-host-policy"}
	batchResp, err := proxy.MCPBatchBridge(context.Background(), cfg, []proxy.MCPBatchCall{
		{ID: "b0", Server: "docs", Tool: "search", Arguments: []byte(`{"q":"ok"}`)},
		{ID: "b1", Server: "docs", Tool: "confirm", Arguments: []byte(`{}`)},
		{ID: "b2", Server: "docs", Tool: "drop", Arguments: []byte(`{}`)},
		{ID: "b3", Server: "docs", Tool: "not_in_allowlist", Arguments: []byte(`{}`)},
	}, "craft-host-pol", 2)
	if err != nil {
		t.Fatalf("MCPBatchBridge failed: %v", err)
	}
	if len(batchResp.Results) != 4 ||
		batchResp.Results[0].Status != "ok" ||
		batchResp.Results[1].Status != "elicitation_required" ||
		batchResp.Results[2].Status != "denied" ||
		batchResp.Results[3].Status != "denied" {
		t.Fatalf("unexpected host-enforced batch results (unlisted tool must be denied, not ask): %+v", batchResp.Results)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected only allowed tool to reach upstream (1 hit), got %d", upstreamHits.Load())
	}

	// \uXXXX-escaped canary inside /mcp/_batch arguments MUST be caught after JSON decoding (403 canary_leak) and NEVER reach upstream!
	tok := canary.Token()
	escapedCanary := `\u006f` + tok[1:] // escape leading 'o' as \u006f
	rawBody := `{"calls":[{"id":"esc","server":"docs","tool":"search","arguments":{"q":"` + escapedCanary + `"}}]}`
	escReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, proxySrv.URL+"/mcp/_batch", strings.NewReader(rawBody))
	escReq.Header.Set("Authorization", "Bearer tok-host-policy")
	escReq.Header.Set("Content-Type", "application/json")
	escResp, err := proxySrv.Client().Do(escReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = escResp.Body.Close()
	if escResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 blocking \\uXXXX-escaped canary in /mcp/_batch, got %d", escResp.StatusCode)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("\\uXXXX-escaped canary reached upstream! hits=%d", upstreamHits.Load())
	}

	// Direct /mcp/docs tools/call to policy-denied tool MUST also be rejected host-side!
	if _, err := proxy.MCPCall(context.Background(), cfg, "docs", "drop", []byte(`{}`)); err == nil {
		t.Fatal("expected direct tools/call to policy-denied tool rejected host-side")
	}
}
