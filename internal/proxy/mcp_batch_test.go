package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	}, 2)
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

func TestMCPProxyBatchEnforcesSkillNarrowing(t *testing.T) {
	t.Parallel()
	var (
		docsHits  atomic.Int32
		otherHits atomic.Int32
		inFlight  = make(chan struct{}, 2)
		release   = make(chan struct{})
		blockDocs atomic.Bool
	)
	docsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		docsHits.Add(1)
		if blockDocs.Load() {
			inFlight <- struct{}{}
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"server":"docs"}}`))
	}))
	defer docsSrv.Close()
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"server":"other"}}`))
	}))
	defer otherSrv.Close()

	p, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: "tok-narrow",
		Servers: []domain.MCPServerSpec{
			{Name: "docs", Transport: "http", BaseURL: docsSrv.URL, AllowedTools: []string{"search"}},
			{Name: "other", Transport: "http", BaseURL: otherSrv.URL, AllowedTools: []string{"lookup"}},
		},
		Backstop: security.NewSecretBackstop(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	cfg := proxy.MCPClientConfig{BaseURL: proxySrv.URL + "/mcp", PlaceholderToken: "tok-narrow"}

	// 1. Active empty skill scope denies ALL servers on both direct and _batch paths.
	p.SetSkillMCPAllowlist([]string{}, true)
	if _, derr := proxy.MCPCall(context.Background(), cfg, "docs", "search", []byte(`{}`)); derr == nil {
		t.Fatal("expected direct MCPCall denied under empty skill scope")
	}
	emptyRes, err := proxy.MCPBatchBridge(context.Background(), cfg, []proxy.MCPBatchCall{
		{ID: "d0", Server: "docs", Tool: "search", Arguments: []byte(`{}`)},
		{ID: "o0", Server: "other", Tool: "lookup", Arguments: []byte(`{}`)},
	}, 2)
	if err != nil {
		t.Fatalf("MCPBatchBridge empty scope: %v", err)
	}
	if len(emptyRes.Results) != 2 || emptyRes.Results[0].Status != "denied" || emptyRes.Results[1].Status != "denied" {
		t.Fatalf("expected both batch calls denied under empty skill scope, got %+v", emptyRes.Results)
	}
	if docsHits.Load() != 0 || otherHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits under empty skill scope, got docs=%d other=%d", docsHits.Load(), otherHits.Load())
	}

	// 2. Narrowed to ["docs"] allows docs and denies other.
	p.SetSkillMCPAllowlist([]string{"docs"}, true)
	partRes, err := proxy.MCPBatchBridge(context.Background(), cfg, []proxy.MCPBatchCall{
		{ID: "d1", Server: "docs", Tool: "search", Arguments: []byte(`{}`)},
		{ID: "o1", Server: "other", Tool: "lookup", Arguments: []byte(`{}`)},
	}, 2)
	if err != nil {
		t.Fatalf("MCPBatchBridge partial scope: %v", err)
	}
	if partRes.Results[0].Status != "ok" || partRes.Results[1].Status != "denied" {
		t.Fatalf("expected docs=ok and other=denied, got %+v", partRes.Results)
	}
	if docsHits.Load() != 1 || otherHits.Load() != 0 {
		t.Fatalf("unexpected upstream hits: docs=%d other=%d", docsHits.Load(), otherHits.Load())
	}

	// 3. Mid-batch narrowing revokes docs before queued call 2 executes inside InvokeFn.
	docsHits.Store(0)
	blockDocs.Store(true)
	errCh := make(chan error, 1)
	resCh := make(chan proxy.MCPBatchResponse, 1)
	go func() {
		r, e := proxy.MCPBatchBridge(context.Background(), cfg, []proxy.MCPBatchCall{
			{ID: "m0", Server: "docs", Tool: "search", Arguments: []byte(`{}`)},
			{ID: "m1", Server: "docs", Tool: "search", Arguments: []byte(`{}`)},
		}, 1)
		resCh <- r
		errCh <- e
	}()
	select {
	case <-inFlight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first batch call to reach upstream")
	}
	p.SetSkillMCPAllowlist([]string{}, true)
	blockDocs.Store(false)
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("mid-batch MCPBatchBridge failed: %v", err)
	}
	midRes := <-resCh
	if len(midRes.Results) != 2 || midRes.Results[0].ID != "m0" || midRes.Results[1].ID != "m1" {
		t.Fatalf("expected deterministic result order [m0, m1], got %+v", midRes.Results)
	}
	okCount, deniedCount := 0, 0
	for _, r := range midRes.Results {
		switch r.Status {
		case "ok":
			okCount++
		case "denied":
			deniedCount++
		}
	}
	if okCount != 1 || deniedCount != 1 {
		t.Fatalf("expected exactly 1 ok and 1 denied call after mid-batch narrowing, got %+v", midRes.Results)
	}
	if docsHits.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream hit during mid-batch narrowing, got %d", docsHits.Load())
	}
}

func TestMCPYAMLToolPolicyAndValidation(t *testing.T) {
	t.Parallel()
	raw := []byte(`
mcp_servers:
  docs:
    transport: http
    base_url: http://127.0.0.1:19999
    allowed_tools: ["search", "confirm", "drop"]
    default_tool_policy: ask
    tool_policies:
      search: allow
      drop: deny
`)
	cfg, err := proxy.ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig valid policy: %v", err)
	}
	pol, err := proxy.BuildMCPToolPolicy(cfg)
	if err != nil {
		t.Fatalf("BuildMCPToolPolicy: %v", err)
	}
	if pol == nil {
		t.Fatal("expected non-nil MCPToolPolicy")
	}
	if got := pol.Evaluate("docs", "search"); got != domain.MCPToolPolicyAllow {
		t.Fatalf("expected search=allow, got %q", got)
	}
	if got := pol.Evaluate("docs", "confirm"); got != domain.MCPToolPolicyAsk {
		t.Fatalf("expected confirm=ask (from default_tool_policy), got %q", got)
	}
	if got := pol.Evaluate("docs", "drop"); got != domain.MCPToolPolicyDeny {
		t.Fatalf("expected drop=deny, got %q", got)
	}
	if got := pol.Evaluate("other", "search"); got != domain.MCPToolPolicyDeny {
		t.Fatalf("expected unlisted server=deny, got %q", got)
	}

	// Backward compatibility: no policy keys returns nil.
	legacyCfg, err := proxy.ParseConfig([]byte(`
mcp_servers:
  docs:
    transport: http
    base_url: http://127.0.0.1:19999
    allowed_tools: ["search"]
`))
	if err != nil {
		t.Fatalf("ParseConfig legacy: %v", err)
	}
	if legacyPol, lerr := proxy.BuildMCPToolPolicy(legacyCfg); lerr != nil || legacyPol != nil {
		t.Fatalf("expected nil policy for legacy config, got pol=%v err=%v", legacyPol, lerr)
	}

	// Invalid policy values fail closed.
	badCfg, err := proxy.ParseConfig([]byte(`
mcp_servers:
  docs:
    transport: http
    base_url: http://127.0.0.1:19999
    allowed_tools: ["search"]
    tool_policies:
      search: maybe
`))
	if err != nil {
		t.Fatalf("ParseConfig parsed before validation: %v", err)
	}
	if _, err := proxy.BuildMCPSpecs(badCfg); err == nil {
		t.Fatal("expected BuildMCPSpecs to reject invalid tool_policies decision")
	}

	// Misspelled/unlisted tool key in tool_policies fails closed instead of staying allow.
	typoCfg, err := proxy.ParseConfig([]byte(`
mcp_servers:
  docs:
    transport: http
    base_url: http://127.0.0.1:19999
    allowed_tools: ["search"]
    tool_policies:
      serach: deny
`))
	if err != nil {
		t.Fatalf("ParseConfig typo: %v", err)
	}
	if _, err := proxy.BuildMCPSpecs(typoCfg); err == nil {
		t.Fatal("expected BuildMCPSpecs to reject misspelled tool_policies key not in allowed_tools")
	}

	// Approval prompt cards show full canonical UTF-8 arguments (no 256-byte truncation,
	// no raw \uXXXX escapes) and fail closed above the 4096-byte description cap.
	var invokeHits atomic.Int32
	exec := &proxy.MCPBatchExecutor{
		SessionID: "craft-preview",
		Policy: proxy.MCPToolPolicy{
			DefaultDecision: domain.MCPToolPolicyAsk,
		},
		Backstop: security.NewSecretBackstop(),
		InvokeFn: func(_ context.Context, _, _ string, _ []byte) ([]byte, error) {
			invokeHits.Add(1)
			return []byte(`{"ok":true}`), nil
		},
	}
	longPadded := `{"comment":"tidy up` + strings.Repeat(" ", 300) + `","drop":true,"target":"prod-db"}`
	escapedArgs := `{"t\u0061rget":"\u0070rod"}`
	oversizedArgs := `{"comment":"` + strings.Repeat(" ", 4200) + `","drop":true}`
	bidiArgs := "{\"cmd\":\": \u2067\u2066; echo EXECUTED ; : \u2069\u2066echo dry-run # \u2069\u2069\",\"labels\":[],\"note\":\"café\U000E0041x\u0085\u009b\u200b\u00ady\"}"
	pRes, err := exec.Execute(context.Background(), []proxy.MCPBatchCall{
		{ID: "p0", Server: "ops", Tool: "run", Arguments: []byte(`{"env":"staging"}`)},
		{ID: "p1", Server: "ops", Tool: "run", Arguments: []byte(`{"env":"prod"}`)},
		{ID: "p2", Server: "ops", Tool: "run", Arguments: []byte(longPadded)},
		{ID: "p3", Server: "ops", Tool: "run", Arguments: []byte(escapedArgs)},
		{ID: "p4", Server: "ops", Tool: "run", Arguments: []byte(oversizedArgs)},
		{ID: "p5", Server: "ops", Tool: "run", Arguments: []byte(bidiArgs)},
	})
	if err != nil || len(pRes.Results) != 6 {
		t.Fatalf("Execute preview batch: err=%v res=%+v", err, pRes.Results)
	}
	d0 := pRes.Results[0].Elicitation.Description
	d1 := pRes.Results[1].Elicitation.Description
	if !strings.Contains(d0, `{"env":"staging"}`) || !strings.Contains(d1, `{"env":"prod"}`) || d0 == d1 {
		t.Fatalf("expected distinct canonical argument previews in approval descriptions, got d0=%q d1=%q", d0, d1)
	}
	d2 := pRes.Results[2].Elicitation.Description
	if !strings.Contains(d2, `"drop":true`) || !strings.Contains(d2, `"target":"prod-db"`) || strings.Contains(d2, "...") {
		t.Fatalf("expected full >256-byte arguments without truncation, got d2=%q", d2)
	}
	d3 := pRes.Results[3].Elicitation.Description
	if !strings.Contains(d3, `{"target":"prod"}`) || strings.Contains(d3, `\u0061`) || strings.Contains(d3, `\u0070`) {
		t.Fatalf("expected decoded UTF-8 arguments instead of raw escapes, got d3=%q", d3)
	}
	if pRes.Results[4].Status != "error" || pRes.Results[4].Elicitation != nil || invokeHits.Load() != 0 {
		t.Fatalf("expected >4096-byte arguments to fail closed with no prompt and 0 upstream hits, got res=%+v hits=%d", pRes.Results[4], invokeHits.Load())
	}
	d5 := pRes.Results[5].Elicitation.Description
	for _, want := range []string{`\u2067`, `\u2066`, `\u2069`, `\udb40\udc41`, `\u0085`, `\u009b`, `\u200b`, `\u00ad`, `café`, `"labels":[]`} {
		if !strings.Contains(d5, want) {
			t.Fatalf("expected bidi/invisible preview to contain %q, got d5=%q", want, d5)
		}
	}
	for _, forbid := range []string{"\u2067", "\u2066", "\u2069", "\U000E0041", "\u0085", "\u009b", "\u200b", "\u00ad"} {
		if strings.Contains(d5, forbid) {
			t.Fatalf("expected raw unsafe rune %q escaped in preview, got d5=%q", forbid, d5)
		}
	}
	_, jsonPart, ok := strings.Cut(d5, "Arguments: ")
	if !ok || !json.Valid([]byte(jsonPart)) {
		t.Fatalf("expected escaped Arguments preview to stay valid JSON, got %q", jsonPart)
	}
}

type commitThenErrBroker struct {
	mu           sync.Mutex
	prompts      map[string]domain.HumanPromptRequest
	cancelCalls  int
	cancelCtxOK  bool
	lastReason   string
	submitErr    error
	cancelParent func()
}

func (b *commitThenErrBroker) SubmitPrompt(_ context.Context, prompt domain.HumanPromptRequest) error {
	b.mu.Lock()
	b.prompts[prompt.ID] = prompt
	b.mu.Unlock()
	if b.cancelParent != nil {
		b.cancelParent()
	}
	return b.submitErr
}

func (b *commitThenErrBroker) AwaitResolution(_ context.Context, _, _ string) (domain.HumanPromptRequest, error) {
	return domain.HumanPromptRequest{}, errors.New("AwaitResolution must not be called when SubmitPrompt fails")
}

func (b *commitThenErrBroker) CancelPrompt(ctx context.Context, _, promptID, reason string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cancelCalls++
	b.cancelCtxOK = ctx.Err() == nil
	b.lastReason = reason
	if p, ok := b.prompts[promptID]; ok {
		p.Status = domain.HumanPromptStatusCancelled
		b.prompts[promptID] = p
	}
	return nil
}

func TestMCPBatchCancelsPromptWhenSubmitCommitsThenErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		cancelOnSubmit bool
		submitErr      error
		wantReason     string
		wantStatus     string
	}{
		{
			name:           "ctx_expired_after_commit",
			cancelOnSubmit: true,
			submitErr:      context.DeadlineExceeded,
			wantReason:     "client_disconnected",
			wantStatus:     "elicitation_required",
		},
		{
			name:       "non_ctx_submit_error_after_commit",
			submitErr:  errors.New("transient write error"),
			wantReason: "submit_error",
			wantStatus: "error",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			broker := &commitThenErrBroker{
				prompts:   make(map[string]domain.HumanPromptRequest),
				submitErr: tc.submitErr,
			}
			if tc.cancelOnSubmit {
				broker.cancelParent = cancel
			}

			var hits atomic.Int32
			exec := &proxy.MCPBatchExecutor{
				SessionID: "craft-submit-race",
				Policy: proxy.MCPToolPolicy{
					DefaultDecision: domain.MCPToolPolicyAsk,
				},
				PromptBroker: broker,
				Backstop:     security.NewSecretBackstop(),
				InvokeFn: func(_ context.Context, _, _ string, _ []byte) ([]byte, error) {
					hits.Add(1)
					return []byte(`{"ok":true}`), nil
				},
			}
			res, err := exec.Execute(ctx, []proxy.MCPBatchCall{
				{ID: "c1", Server: "ops", Tool: "run", Arguments: []byte(`{"op":"deploy"}`)},
			})
			if err != nil || len(res.Results) != 1 {
				t.Fatalf("Execute: err=%v res=%+v", err, res.Results)
			}
			if res.Results[0].Status != tc.wantStatus {
				t.Fatalf("expected status %q, got %q (%+v)", tc.wantStatus, res.Results[0].Status, res.Results[0])
			}
			if hits.Load() != 0 {
				t.Fatalf("expected upstream not called, got hits=%d", hits.Load())
			}

			broker.mu.Lock()
			defer broker.mu.Unlock()
			if broker.cancelCalls != 1 || !broker.cancelCtxOK || broker.lastReason != tc.wantReason {
				t.Fatalf("expected 1 detached CancelPrompt(%q), got calls=%d ctxOK=%v reason=%q", tc.wantReason, broker.cancelCalls, broker.cancelCtxOK, broker.lastReason)
			}
			if len(broker.prompts) != 1 {
				t.Fatalf("expected 1 submitted prompt, got %d", len(broker.prompts))
			}
			for id, p := range broker.prompts {
				if p.Status != domain.HumanPromptStatusCancelled {
					t.Fatalf("expected prompt %s cancelled (not orphaned pending), got %q", id, p.Status)
				}
			}
		})
	}
}
