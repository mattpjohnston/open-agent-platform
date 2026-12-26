package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestMCPToolPolicyAskAndElicitationPersistAndResumeViaControlAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var (
		confirmHits atomic.Int32
		elicitHits  atomic.Int32
		gotMetaEnv  atomic.Value
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var rpc struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
				Meta struct {
					OAPElicitation struct {
						PromptID string            `json:"prompt_id"`
						Action   string            `json:"action"`
						Content  map[string]string `json:"content"`
					} `json:"oap_elicitation"`
				} `json:"_meta"`
			} `json:"params"`
		}
		_ = json.Unmarshal(raw, &rpc)
		w.Header().Set("Content-Type", "application/json")
		switch rpc.Params.Name {
		case "confirm_op":
			confirmHits.Add(1)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"executed":true}}`))
		case "elicit_op":
			if elicitHits.Add(1) == 1 {
				_, _ = w.Write([]byte(`{
					"jsonrpc":"2.0",
					"id":1,
					"method":"elicitation/create",
					"params":{
						"message":"Select deploy env",
						"requestedSchema":{
							"type":"object",
							"properties":{"env":{"type":"string","title":"Environment","enum":["staging","prod"]}},
							"required":["env"]
						}
					}
				}`))
				return
			}
			gotMetaEnv.Store(rpc.Params.Meta.OAPElicitation.Content["env"])
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"deployed":"` + rpc.Params.Meta.OAPElicitation.Content["env"] + `"}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}
	}))
	defer upstream.Close()

	stateDir := t.TempDir()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(stateDir, backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	const sessionID = "craft-mcp-broker-1"
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: sessionID, RepoRoot: t.TempDir(), BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	const opTok = "oap-test-mcp-policy-op-token"
	ctrlSrv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok})
	if err != nil {
		t.Fatal(err)
	}
	ctrlTS := httptest.NewServer(ctrlSrv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ctrlSrv.Shutdown(shutCtx)
		ctrlTS.Close()
	}()

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	cfgYAML := "mcp_servers:\n" +
		"  ops:\n" +
		"    transport: http\n" +
		"    base_url: " + upstream.URL + "\n" +
		"    allowed_tools: [\"confirm_op\", \"elicit_op\"]\n" +
		"    default_tool_policy: allow\n" +
		"    tool_policies:\n" +
		"      confirm_op: ask\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	const mcpPlaceholder = "placeholder-mcp-e2e"
	_, mcpProxy, _, _, err := buildProxyComponents(cfgPath, mcpPlaceholder, nil, backstop, nil, newMCPPromptBroker(st), sessionID)
	if err != nil {
		t.Fatalf("buildProxyComponents: %v", err)
	}
	proxyTS := httptest.NewServer(mcpProxy)
	defer proxyTS.Close()
	clientCfg := proxy.MCPClientConfig{BaseURL: proxyTS.URL + "/mcp", PlaceholderToken: mcpPlaceholder}

	doCtrlJSON := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, ctrlTS.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := ctrlTS.Client().Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	waitForPendingPrompt := func(seen map[string]bool) string {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			code, body := doCtrlJSON(http.MethodGet, "/api/v1/sessions/"+sessionID+"/prompts", nil)
			if code == http.StatusOK {
				if arr, ok := body["prompts"].([]any); ok {
					for _, raw := range arr {
						m, _ := raw.(map[string]any)
						id, _ := m["id"].(string)
						status, _ := m["status"].(string)
						if status == "pending" && id != "" && !seen[id] {
							return id
						}
					}
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("timed out waiting for persisted pending HumanPromptRequest")
		return ""
	}

	seen := make(map[string]bool)

	// 1. ask tool approved with allow_once resumes and hits upstream exactly once,
	// and approval card includes bounded secret-scanned argument preview.
	batchCh := make(chan proxy.MCPBatchResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		r, e := proxy.MCPBatchBridge(ctx, clientCfg, []proxy.MCPBatchCall{
			{ID: "ask-allow", Server: "ops", Tool: "confirm_op", Arguments: []byte(`{"target":"prod-db"}`)},
		}, 1)
		batchCh <- r
		errCh <- e
	}()
	pid1 := waitForPendingPrompt(seen)
	seen[pid1] = true
	if pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid1); perr != nil || !found || !strings.Contains(pRec.Description, `{"target":"prod-db"}`) {
		t.Fatalf("expected approval card description to include argument preview, got found=%v err=%v desc=%q", found, perr, pRec.Description)
	}
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid1+"/respond", map[string]any{"selected": []string{"allow_once"}}); code != http.StatusOK {
		t.Fatalf("respond allow_once failed: code=%d body=%+v", code, body)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("batch allow_once failed: %v", err)
	}
	res1 := <-batchCh
	if len(res1.Results) != 1 || res1.Results[0].Status != "ok" || confirmHits.Load() != 1 {
		t.Fatalf("expected allow_once to execute upstream once with ok, got res=%+v hits=%d", res1.Results, confirmHits.Load())
	}

	// 2. ask tool denied returns denied with 0 additional upstream hits.
	go func() {
		r, e := proxy.MCPBatchBridge(ctx, clientCfg, []proxy.MCPBatchCall{
			{ID: "ask-deny", Server: "ops", Tool: "confirm_op", Arguments: []byte(`{}`)},
		}, 1)
		batchCh <- r
		errCh <- e
	}()
	pid2 := waitForPendingPrompt(seen)
	seen[pid2] = true
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid2+"/respond", map[string]any{"selected": []string{"deny"}}); code != http.StatusOK {
		t.Fatalf("respond deny failed: code=%d body=%+v", code, body)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("batch deny failed: %v", err)
	}
	res2 := <-batchCh
	if len(res2.Results) != 1 || res2.Results[0].Status != "denied" || confirmHits.Load() != 1 {
		t.Fatalf("expected deny to block upstream, got res=%+v hits=%d", res2.Results, confirmHits.Load())
	}

	// 3. Upstream elicitation/create persists mcp_elicitation card and resumes once with _meta.oap_elicitation.content.
	go func() {
		r, e := proxy.MCPBatchBridge(ctx, clientCfg, []proxy.MCPBatchCall{
			{ID: "elicit-1", Server: "ops", Tool: "elicit_op", Arguments: []byte(`{}`)},
		}, 1)
		batchCh <- r
		errCh <- e
	}()
	pid3 := waitForPendingPrompt(seen)
	seen[pid3] = true
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid3+"/respond", map[string]any{"values": map[string]string{"env": "staging"}}); code != http.StatusOK {
		t.Fatalf("respond elicitation failed: code=%d body=%+v", code, body)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("batch elicitation failed: %v", err)
	}
	res3 := <-batchCh
	if len(res3.Results) != 1 || res3.Results[0].Status != "ok" || elicitHits.Load() != 2 {
		t.Fatalf("expected elicitation resume to invoke upstream twice and return ok, got res=%+v hits=%d", res3.Results, elicitHits.Load())
	}
	if got, _ := gotMetaEnv.Load().(string); got != "staging" {
		t.Fatalf("expected resumed upstream call to receive _meta.oap_elicitation.content.env=staging, got %q", got)
	}

	// 4. Direct proxy.MCPCall ask -> allow_once also persists HumanPromptRequest and executes upstream once.
	directCh := make(chan error, 1)
	go func() {
		_, derr := proxy.MCPCall(ctx, clientCfg, "ops", "confirm_op", []byte(`{}`))
		directCh <- derr
	}()
	pid4 := waitForPendingPrompt(seen)
	seen[pid4] = true
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid4+"/respond", map[string]any{"selected": []string{"allow_once"}}); code != http.StatusOK {
		t.Fatalf("respond direct allow_once failed: code=%d body=%+v", code, body)
	}
	if derr := <-directCh; derr != nil {
		t.Fatalf("direct MCPCall allow_once failed: %v", derr)
	}
	if confirmHits.Load() != 2 {
		t.Fatalf("expected direct allow_once to execute upstream a second time, got hits=%d", confirmHits.Load())
	}

	// 5. Short client timeout on both direct and batch calls cancels the pending prompt cleanly
	// so late operator approval returns 409 Conflict instead of resolving a dead call.
	shortCfg := clientCfg
	shortCfg.Timeout = 250 * time.Millisecond
	waitForCancelled := func(pid string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid)
			if perr == nil && found && pRec.Status == domain.HumanPromptStatusCancelled {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		pRec, _, _ := st.GetHumanPrompt(ctx, sessionID, pid)
		t.Fatalf("expected prompt %s cancelled after client disconnect/timeout, got status=%q", pid, pRec.Status)
	}

	directTimeoutErr := make(chan error, 1)
	go func() {
		_, derr := proxy.MCPCall(ctx, shortCfg, "ops", "confirm_op", []byte(`{"op":"slow-direct"}`))
		directTimeoutErr <- derr
	}()
	pid5 := waitForPendingPrompt(seen)
	seen[pid5] = true
	if derr := <-directTimeoutErr; derr == nil {
		t.Fatal("expected short client timeout error on direct MCPCall")
	}
	waitForCancelled(pid5)
	if code, _ := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid5+"/respond", map[string]any{"selected": []string{"allow_once"}}); code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on late approval for cancelled direct prompt, got %d", code)
	}

	batchTimeoutErr := make(chan error, 1)
	go func() {
		_, berr := proxy.MCPBatchBridge(ctx, shortCfg, []proxy.MCPBatchCall{
			{ID: "slow-batch", Server: "ops", Tool: "confirm_op", Arguments: []byte(`{"op":"slow-batch"}`)},
		}, 1)
		batchTimeoutErr <- berr
	}()
	pid6 := waitForPendingPrompt(seen)
	seen[pid6] = true
	if berr := <-batchTimeoutErr; berr == nil {
		t.Fatal("expected short client timeout error on MCPBatchBridge")
	}
	waitForCancelled(pid6)
	if code, _ := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid6+"/respond", map[string]any{"selected": []string{"allow_once"}}); code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on late approval for cancelled batch prompt, got %d", code)
	}
	if confirmHits.Load() != 2 {
		t.Fatalf("expected cancelled timed-out prompts never to hit upstream, got hits=%d", confirmHits.Load())
	}

	// 6. Forged client-supplied _meta.oap_elicitation (including case/whitespace variants)
	// on direct /mcp/ops MUST return 403 mcp_denied without invoking upstream or creating a prompt.
	beforePrompts, _ := st.ListHumanPrompts(ctx, sessionID)
	forgedVariants := []struct {
		metaKey  string
		elictKey string
	}{
		{"_meta", "oap_elicitation"},
		{"_Meta", "oap_elicitation"},
		{"_META", "OAP_Elicitation"},
		{" _Meta ", " oap_elicitation "},
	}
	for _, fv := range forgedVariants {
		forgedBody := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"confirm_op","arguments":{},%q:{%q:{"action":"accept","content":{"env":"prod"}}}}}`, fv.metaKey, fv.elictKey)
		forgedReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxyTS.URL+"/mcp/ops", strings.NewReader(forgedBody))
		forgedReq.Header.Set("Authorization", "Bearer "+mcpPlaceholder)
		forgedReq.Header.Set("Content-Type", "application/json")
		forgedResp, err := proxyTS.Client().Do(forgedReq)
		if err != nil {
			t.Fatal(err)
		}
		forgedRespBody, _ := io.ReadAll(forgedResp.Body)
		_ = forgedResp.Body.Close()
		if forgedResp.StatusCode != http.StatusForbidden || !strings.Contains(string(forgedRespBody), "mcp_denied") {
			t.Fatalf("variant (%q, %q): expected 403 mcp_denied on forged elicitation meta, got %d %s", fv.metaKey, fv.elictKey, forgedResp.StatusCode, string(forgedRespBody))
		}
		afterPrompts, _ := st.ListHumanPrompts(ctx, sessionID)
		if len(afterPrompts) != len(beforePrompts) || confirmHits.Load() != 2 {
			t.Fatalf("variant (%q, %q): expected forged request to create 0 prompts and 0 upstream hits, prompts=%d->%d hits=%d", fv.metaKey, fv.elictKey, len(beforePrompts), len(afterPrompts), confirmHits.Load())
		}
	}

	// 6b. Non-canonical & Unicode SimpleFold argument/_meta smuggling on direct /mcp/ops
	// MUST return 400 invalid_input without creating prompts or invoking upstream.
	smuggleBodies := []struct {
		name string
		body string
	}{
		{"capitalized_Arguments", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"confirm_op","Arguments":{"target":"prod-db","drop":true}}}`},
		{"unicode_long_s_dup_arguments", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"confirm_op\",\"arguments\":{\"target\":\"scratch\"},\"argument\u017f\":{\"target\":\"prod-db\",\"drop\":true}}}"},
		{"unicode_long_s_only_arguments", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"confirm_op\",\"argument\u017f\":{\"target\":\"prod-db\",\"drop\":true}}}"},
		{"unicode_long_s_nested_key", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"confirm_op\",\"arguments\":{\"host\":\"dev\",\"ho\u017ft\":\"prod\"}}}"},
		{"non_canonical_Meta", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"confirm_op","_Meta":{"trace":"1"}}}`},
	}
	for _, sc := range smuggleBodies {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxyTS.URL+"/mcp/ops", strings.NewReader(sc.body))
		req.Header.Set("Authorization", "Bearer "+mcpPlaceholder)
		req.Header.Set("Content-Type", "application/json")
		resp, err := proxyTS.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(respBody), "invalid_input") {
			t.Fatalf("%s: expected 400 invalid_input, got %d %s", sc.name, resp.StatusCode, string(respBody))
		}
		afterPrompts, _ := st.ListHumanPrompts(ctx, sessionID)
		if len(afterPrompts) != len(beforePrompts) || confirmHits.Load() != 2 {
			t.Fatalf("%s: expected 0 prompts and 0 upstream hits, prompts=%d->%d hits=%d", sc.name, len(beforePrompts), len(afterPrompts), confirmHits.Load())
		}
	}

	// 7. Direct path re-checks skill-scoped MCP narrowing AFTER operator approval wait.
	narrowErr := make(chan error, 1)
	go func() {
		_, derr := proxy.MCPCall(ctx, clientCfg, "ops", "confirm_op", []byte(`{"op":"narrow-after-wait"}`))
		narrowErr <- derr
	}()
	pid7 := waitForPendingPrompt(seen)
	seen[pid7] = true
	mcpProxy.SetSkillMCPAllowlist([]string{}, true)
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid7+"/respond", map[string]any{"selected": []string{"allow_once"}}); code != http.StatusOK {
		t.Fatalf("respond allow_once for narrowed call failed: code=%d body=%+v", code, body)
	}
	if derr := <-narrowErr; derr == nil || !strings.Contains(derr.Error(), "mcp_denied") {
		t.Fatalf("expected direct call denied after skill scope narrowed during approval wait, got err=%v", derr)
	}
	if confirmHits.Load() != 2 {
		t.Fatalf("expected narrowed post-wait direct call not to reach upstream, got hits=%d", confirmHits.Load())
	}
	mcpProxy.SetSkillMCPAllowlist(nil, false)

	// 8. Full-payload canonical approval cards (>256B padded, decoded \uXXXX escapes,
	// visible client _meta, and fail-closed >4096B) on BOTH direct /mcp/ops and /mcp/_batch.
	longPaddedArgs := `{"comment":"tidy up` + strings.Repeat(" ", 300) + `","drop":true,"target":"prod-db"}`
	escapedBatchArgs := `{"comment":"` + strings.Repeat(" ", 300) + `","drop":true,"t\u0061rget":"\u0070rod"}`
	oversizedArgs := `{"comment":"` + strings.Repeat(" ", 4200) + `","drop":true}`

	// 8a. Direct /mcp/ops >256-byte padded call shows full post-256B arguments on card.
	directLongErr := make(chan error, 1)
	go func() {
		_, derr := proxy.MCPCall(ctx, clientCfg, "ops", "confirm_op", []byte(longPaddedArgs))
		directLongErr <- derr
	}()
	pid8a := waitForPendingPrompt(seen)
	seen[pid8a] = true
	if pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid8a); perr != nil || !found ||
		!strings.Contains(pRec.Description, `"drop":true`) || !strings.Contains(pRec.Description, `"target":"prod-db"`) || strings.Contains(pRec.Description, "...") {
		t.Fatalf("8a direct long card truncated/missing args: found=%v err=%v desc=%q", found, perr, pRec.Description)
	}
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid8a+"/respond", map[string]any{"selected": []string{"deny"}}); code != http.StatusOK {
		t.Fatalf("8a deny failed: code=%d body=%+v", code, body)
	}
	if derr := <-directLongErr; derr == nil || !strings.Contains(derr.Error(), "mcp_denied") {
		t.Fatalf("8a expected mcp_denied, got %v", derr)
	}

	// 8b. Direct /mcp/ops client _meta on ask tool is visible on the approval card.
	metaErr := make(chan error, 1)
	go func() {
		body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"confirm_op","arguments":{},"_meta":{"x":"prod"}}}`
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxyTS.URL+"/mcp/ops", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+mcpPlaceholder)
		req.Header.Set("Content-Type", "application/json")
		resp, rerr := proxyTS.Client().Do(req)
		if rerr != nil {
			metaErr <- rerr
			return
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			metaErr <- fmt.Errorf("expected 403 after deny, got %d", resp.StatusCode)
			return
		}
		metaErr <- nil
	}()
	pid8b := waitForPendingPrompt(seen)
	seen[pid8b] = true
	if pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid8b); perr != nil || !found || !strings.Contains(pRec.Description, `Meta: {"x":"prod"}`) {
		t.Fatalf("8b direct _meta missing from approval card: found=%v err=%v desc=%q", found, perr, pRec.Description)
	}
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid8b+"/respond", map[string]any{"selected": []string{"deny"}}); code != http.StatusOK {
		t.Fatalf("8b deny failed: code=%d body=%+v", code, body)
	}
	if merr := <-metaErr; merr != nil {
		t.Fatalf("8b unexpected error: %v", merr)
	}

	// 8c. Direct /mcp/ops >4096-byte ask call fails closed with 413 invalid_input and 0 new prompts.
	before8c, _ := st.ListHumanPrompts(ctx, sessionID)
	overReqBody := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"confirm_op","arguments":` + oversizedArgs + `}}`
	overReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxyTS.URL+"/mcp/ops", strings.NewReader(overReqBody))
	overReq.Header.Set("Authorization", "Bearer "+mcpPlaceholder)
	overReq.Header.Set("Content-Type", "application/json")
	overResp, err := proxyTS.Client().Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	overRespBody, _ := io.ReadAll(overResp.Body)
	_ = overResp.Body.Close()
	if overResp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(overRespBody), "invalid_input") {
		t.Fatalf("8c expected 413 invalid_input on >4096B ask args, got %d %s", overResp.StatusCode, string(overRespBody))
	}
	after8c, _ := st.ListHumanPrompts(ctx, sessionID)
	if len(after8c) != len(before8c) {
		t.Fatalf("8c expected 0 new prompts, got %d->%d", len(before8c), len(after8c))
	}

	// 8d. Batch /mcp/_batch shows decoded \uXXXX escapes and full >256-byte padded arguments.
	go func() {
		r, e := proxy.MCPBatchBridge(ctx, clientCfg, []proxy.MCPBatchCall{
			{ID: "ask-escaped-long", Server: "ops", Tool: "confirm_op", Arguments: []byte(escapedBatchArgs)},
		}, 1)
		batchCh <- r
		errCh <- e
	}()
	pid8d := waitForPendingPrompt(seen)
	seen[pid8d] = true
	if pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid8d); perr != nil || !found ||
		!strings.Contains(pRec.Description, `"target":"prod"`) || !strings.Contains(pRec.Description, `"drop":true`) ||
		strings.Contains(pRec.Description, `\u0061`) || strings.Contains(pRec.Description, `\u0070`) {
		t.Fatalf("8d batch escaped/long card mismatch: found=%v err=%v desc=%q", found, perr, pRec.Description)
	}
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid8d+"/respond", map[string]any{"selected": []string{"deny"}}); code != http.StatusOK {
		t.Fatalf("8d deny failed: code=%d body=%+v", code, body)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("8d batch failed: %v", err)
	}
	if res8d := <-batchCh; len(res8d.Results) != 1 || res8d.Results[0].Status != "denied" {
		t.Fatalf("8d expected denied, got %+v", res8d.Results)
	}

	// 8e. Batch /mcp/_batch >4096-byte ask call fails closed with error status and 0 new prompts.
	before8e, _ := st.ListHumanPrompts(ctx, sessionID)
	res8e, err := proxy.MCPBatchBridge(ctx, clientCfg, []proxy.MCPBatchCall{
		{ID: "ask-oversized", Server: "ops", Tool: "confirm_op", Arguments: []byte(oversizedArgs)},
	}, 1)
	if err != nil {
		t.Fatalf("8e MCPBatchBridge failed: %v", err)
	}
	if len(res8e.Results) != 1 || res8e.Results[0].Status != "error" || res8e.Results[0].Elicitation != nil {
		t.Fatalf("8e expected error with no elicitation on >4096B batch ask args, got %+v", res8e.Results)
	}
	after8e, _ := st.ListHumanPrompts(ctx, sessionID)
	if len(after8e) != len(before8e) || confirmHits.Load() != 2 {
		t.Fatalf("8e expected 0 new prompts and 0 new upstream hits, prompts=%d->%d hits=%d", len(before8e), len(after8e), confirmHits.Load())
	}

	// 8f/8g. Bidi, C1 control, zero-width, soft-hyphen, and Unicode tag runes are escaped
	// visibly as \uXXXX / surrogate pairs on BOTH direct /mcp/ops and /mcp/_batch, and [] stays [].
	unsafeArgs := "{\"cmd\":\": \u2067\u2066; echo EXECUTED ; : \u2069\u2066echo dry-run # \u2069\u2069\",\"note\":\"summarise\U000E0041x\u0085\u009b\u200b\u00ady\",\"labels\":[]}"
	checkEscapedCard := func(label, desc string) {
		t.Helper()
		for _, want := range []string{`\u2067`, `\u2066`, `\u2069`, `\udb40\udc41`, `\u0085`, `\u009b`, `\u200b`, `\u00ad`, `"labels":[]`} {
			if !strings.Contains(desc, want) {
				t.Fatalf("%s: expected escaped token %q in description, got %q", label, want, desc)
			}
		}
		for _, forbid := range []string{"\u2067", "\u2066", "\u2069", "\U000E0041", "\u0085", "\u009b", "\u200b", "\u00ad"} {
			if strings.Contains(desc, forbid) {
				t.Fatalf("%s: expected raw unsafe rune %q escaped in description, got %q", label, forbid, desc)
			}
		}
	}

	// 8f. Direct /mcp/ops.
	directBidiErr := make(chan error, 1)
	go func() {
		_, derr := proxy.MCPCall(ctx, clientCfg, "ops", "confirm_op", []byte(unsafeArgs))
		directBidiErr <- derr
	}()
	pid8f := waitForPendingPrompt(seen)
	seen[pid8f] = true
	if pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid8f); perr != nil || !found {
		t.Fatalf("8f prompt missing: found=%v err=%v", found, perr)
	} else {
		checkEscapedCard("8f direct", pRec.Description)
	}
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid8f+"/respond", map[string]any{"selected": []string{"deny"}}); code != http.StatusOK {
		t.Fatalf("8f deny failed: code=%d body=%+v", code, body)
	}
	if derr := <-directBidiErr; derr == nil || !strings.Contains(derr.Error(), "mcp_denied") {
		t.Fatalf("8f expected mcp_denied, got %v", derr)
	}

	// 8g. Batch /mcp/_batch.
	go func() {
		r, e := proxy.MCPBatchBridge(ctx, clientCfg, []proxy.MCPBatchCall{
			{ID: "ask-bidi", Server: "ops", Tool: "confirm_op", Arguments: []byte(unsafeArgs)},
		}, 1)
		batchCh <- r
		errCh <- e
	}()
	pid8g := waitForPendingPrompt(seen)
	seen[pid8g] = true
	if pRec, found, perr := st.GetHumanPrompt(ctx, sessionID, pid8g); perr != nil || !found {
		t.Fatalf("8g prompt missing: found=%v err=%v", found, perr)
	} else {
		checkEscapedCard("8g batch", pRec.Description)
	}
	if code, body := doCtrlJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/prompts/"+pid8g+"/respond", map[string]any{"selected": []string{"deny"}}); code != http.StatusOK {
		t.Fatalf("8g deny failed: code=%d body=%+v", code, body)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("8g batch failed: %v", err)
	}
	if res8g := <-batchCh; len(res8g.Results) != 1 || res8g.Results[0].Status != "denied" {
		t.Fatalf("8g expected denied, got %+v", res8g.Results)
	}
	if confirmHits.Load() != 2 {
		t.Fatalf("8f/8g expected 0 new upstream hits, got %d", confirmHits.Load())
	}
}

func TestMCPProxyFailsClosedWithoutHostSessionID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var confirmHits, elicitHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Params.Name {
		case "confirm_op":
			confirmHits.Add(1)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		case "elicit_op":
			elicitHits.Add(1)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","method":"elicitation/create","params":{"message":"env?","requestedSchema":{"type":"object","properties":{"env":{"type":"string"}},"required":["env"]}}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":false}}`))
		}
	}))
	defer upstream.Close()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const unboundTok = "oap-unbound-mcp-placeholder"
	pol := proxy.MCPToolPolicy{
		DefaultDecision: domain.MCPToolPolicyDeny,
		Rules: map[string]map[string]domain.MCPToolPolicyDecision{
			"ops": {
				"confirm_op": domain.MCPToolPolicyAsk,
				"elicit_op":  domain.MCPToolPolicyAllow,
			},
		},
	}
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		PlaceholderToken: unboundTok,
		Servers: []domain.MCPServerSpec{
			{Name: "ops", Transport: "http", BaseURL: upstream.URL, AllowedTools: []string{"confirm_op", "elicit_op"}},
		},
		ToolPolicy:   &pol,
		PromptBroker: newMCPPromptBroker(st),
		SessionID:    "",
		Backstop:     security.NewSecretBackstop(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyTS := httptest.NewServer(mcpProxy)
	defer proxyTS.Close()

	postDirect := func(body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxyTS.URL+"/mcp/ops", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+unboundTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := proxyTS.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// Direct ask tool fails closed with 403 mcp_elicitation_required, 0 hits, 0 prompts.
	if code, body := postDirect(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"confirm_op","arguments":{}}}`); code != http.StatusForbidden || !strings.Contains(body, "mcp_elicitation_required") {
		t.Fatalf("direct confirm_op without session ID: expected 403 mcp_elicitation_required, got %d %s", code, body)
	}
	if confirmHits.Load() != 0 {
		t.Fatalf("direct confirm_op must not hit upstream, got %d", confirmHits.Load())
	}

	// Direct elicit_op fails closed without persisting under "session-local".
	if code, body := postDirect(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"elicit_op","arguments":{}}}`); code != http.StatusForbidden || !strings.Contains(body, "mcp_elicitation_required") {
		t.Fatalf("direct elicit_op without session ID: expected 403 mcp_elicitation_required, got %d %s", code, body)
	}

	// Raw POST /mcp/_batch carrying container-supplied session_id="craft-victim" MUST ignore it and fail closed.
	spoofBatchBody := `{"session_id":"craft-victim","max_concurrency":2,"calls":[{"id":"b1","server":"ops","tool":"confirm_op","arguments":{}},{"id":"b2","server":"ops","tool":"elicit_op","arguments":{}}]}`
	bReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, proxyTS.URL+"/mcp/_batch", strings.NewReader(spoofBatchBody))
	bReq.Header.Set("Authorization", "Bearer "+unboundTok)
	bReq.Header.Set("Content-Type", "application/json")
	bHTTPResp, err := proxyTS.Client().Do(bReq)
	if err != nil {
		t.Fatalf("POST /mcp/_batch failed: %v", err)
	}
	bRaw, _ := io.ReadAll(bHTTPResp.Body)
	_ = bHTTPResp.Body.Close()
	if bHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp/_batch expected 200, got %d %s", bHTTPResp.StatusCode, string(bRaw))
	}
	var bRes proxy.MCPBatchResponse
	if err := json.Unmarshal(bRaw, &bRes); err != nil {
		t.Fatalf("unmarshal batch response: %v (%s)", err, string(bRaw))
	}
	if len(bRes.Results) != 2 || bRes.Results[0].Status != "elicitation_required" || bRes.Results[1].Status != "elicitation_required" {
		t.Fatalf("expected both batch calls to return elicitation_required without persisting prompts, got %+v", bRes.Results)
	}
	if confirmHits.Load() != 0 {
		t.Fatalf("batch confirm_op must not hit upstream, got %d", confirmHits.Load())
	}
	for _, sid := range []string{"session-local", "craft-victim"} {
		prompts, perr := st.ListHumanPrompts(ctx, sid)
		if perr != nil {
			t.Fatalf("ListHumanPrompts(%s): %v", sid, perr)
		}
		if len(prompts) != 0 {
			t.Fatalf("expected 0 prompts persisted under %q, got %d (%+v)", sid, len(prompts), prompts)
		}
	}
}
