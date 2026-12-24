package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestM10RoutingCLICheckRunAndCraftStartE2E(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	nowUnix := time.Now().UTC().Unix()

	// Write a fake pace binary emitting noisy stderr + valid v2 JSON on stdout.
	paceJSONPath := filepath.Join(t.TempDir(), "pace.json")
	if err := os.WriteFile(paceJSONPath, []byte(fmt.Sprintf(`{
  "schema_version": 2,
  "captured_at_unix_secs": %d,
  "providers": [
    {
      "id": "claude_pro",
      "display_name": "Claude Pro",
      "short_code": "Claude",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [{"kind":"weekly_7d","used":1.0,"elapsed":0.6,"pace":{"kind":"exhausted"},"observed_at_unix_secs":%d}]
      }
    },
    {
      "id": "chat_gpt_plus",
      "display_name": "ChatGPT Plus",
      "short_code": "Codex",
      "source_health": "live_local",
      "state": {
        "status": "active",
        "windows": [{"kind":"rolling_5h","used":0.25,"elapsed":0.70,"pace":{"kind":"on_pace","headroom":0.45},"observed_at_unix_secs":%d}]
      }
    }
  ]
}`, nowUnix, nowUnix-10, nowUnix-10)), 0o600); err != nil {
		t.Fatal(err)
	}
	fakePace := filepath.Join(t.TempDir(), "fake-pace")
	if err := os.WriteFile(fakePace, []byte(fmt.Sprintf("#!/bin/sh\necho 'WARN: pace stderr' >&2\ncat %q\n", paceJSONPath)), 0o700); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(t.TempDir(), "oap.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
routing:
  pace_max_age_sec: 300
  claim_ttl_sec: 600
  roles:
    author:
      choices:
        - id: author-exec-claude
          harness: exec
          model: claude-sonnet-4-6
          model_family: claude
          pace_provider_id: claude_pro
          trust_mode: native_local
          billing_source: local_auth
    reviewer:
      require_different_family: true
      choices:
        - id: rev-claude-same
          harness: exec
          model: claude-sonnet-4-6
          model_family: claude
          pace_provider_id: claude_pro
          trust_mode: native_local
          billing_source: local_auth
        - id: rev-openai-diff
          harness: exec
          model: gpt-5-codex
          model_family: openai
          pace_provider_id: chat_gpt_plus
          trust_mode: native_local
          billing_source: local_auth
    chore:
      min_headroom: 0.10
      choices:
        - id: chore-exhausted
          harness: exec
          model: claude-sonnet-4-6
          model_family: claude
          pace_provider_id: claude_pro
          trust_mode: vault_sandbox
          billing_source: vault_proxy
        - id: chore-healthy
          harness: exec
          model: gpt-5-codex
          model_family: openai
          pace_provider_id: chat_gpt_plus
          trust_mode: vault_sandbox
          billing_source: vault_proxy
`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. `oap routing check --role chore --mode chore --config oap.yaml --pace-bin fake-pace --json`
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "routing", "check",
		"--role", "chore",
		"--mode", "chore",
		"--config", cfgPath,
		"--state-dir", t.TempDir(),
		"--pace-bin", fakePace,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap routing check chore failed (code=%d): out=%s err=%s", code, out.String(), errOut.String())
	}
	var checkOut routingCheckOutput
	if err := json.Unmarshal(out.Bytes(), &checkOut); err != nil {
		t.Fatalf("decode routing check output: %v\n%s", err, out.String())
	}
	if checkOut.Decision == nil || checkOut.Decision.Selected.ID != "chore-healthy" {
		t.Fatalf("expected chore-healthy selected, got %+v", checkOut.Decision)
	}
	if len(checkOut.Decision.Skipped) != 1 || checkOut.Decision.Skipped[0].Reason != domain.SkipReasonPaceExhausted {
		t.Fatalf("expected chore-exhausted skipped with pace_exhausted, got %+v", checkOut.Decision.Skipped)
	}

	// 2. `oap routing check --role author --mode craft` proves Craft Mode is NEVER capped even when exhausted!
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "routing", "check",
		"--role", "author",
		"--mode", "craft",
		"--config", cfgPath,
		"--state-dir", t.TempDir(),
		"--pace-bin", fakePace,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap routing check craft failed (code=%d): out=%s err=%s", code, out.String(), errOut.String())
	}
	var craftCheck routingCheckOutput
	if err := json.Unmarshal(out.Bytes(), &craftCheck); err != nil {
		t.Fatal(err)
	}
	if craftCheck.Decision == nil || craftCheck.Decision.Selected.ID != "author-exec-claude" || craftCheck.Decision.Note != domain.CraftAllowanceBypassNote {
		t.Fatalf("expected Craft uncapped bypass note, got %+v", craftCheck.Decision)
	}

	// 3. `oap routing check --role reviewer --exclude-family claude --model claude-sonnet-4-6` fails closed!
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "routing", "check",
		"--role", "reviewer",
		"--exclude-family", "claude",
		"--model", "claude-sonnet-4-6",
		"--config", cfgPath,
		"--state-dir", t.TempDir(),
		"--pace-bin", fakePace,
	}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected same-family manual override to fail closed, got code=0 out=%s", out.String())
	}

	// 4. `oap run --role chore --chore-mode --config oap.yaml --runner direct --json -- sh -c ...`
	repo := initCraftE2ERepo(t, map[string]string{
		"file.txt":          "v0\n",
		"scripts/test-fast": "#!/bin/sh\nexit 0\n",
	})
	runState := t.TempDir()
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "run",
		"--repo", repo,
		"--state-dir", runState,
		"--config", cfgPath,
		"--role", "chore",
		"--chore-mode",
		"--runner", "direct",
		"--",
		"sh", "-c", "echo routed-ok",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap run --role failed (code=%d): out=%s err=%s", code, out.String(), errOut.String())
	}
	var runRes runResultInfo
	if err := json.Unmarshal(out.Bytes(), &runRes); err != nil {
		t.Fatalf("decode oap run output: %v\n%s", err, out.String())
	}
	if runRes.RoutingDecision == nil || runRes.RoutingDecision.Role != "chore" {
		t.Fatalf("expected routing_decision on oap run output, got %+v", runRes)
	}
	stRun, err := store.OpenSQLite(runState, nil)
	if err != nil {
		t.Fatal(err)
	}
	persistedRun, found, err := stRun.GetRun(ctx, runRes.RunID)
	if err != nil || !found || persistedRun.RoutingDecision == nil || persistedRun.RoutingDecision.Role != "chore" {
		t.Fatalf("expected persisted run routing_decision in SQLite: found=%v err=%v dec=%+v", found, err, persistedRun.RoutingDecision)
	}
	if activeClaims, cerr := stRun.ListActiveRoutingClaims(ctx, time.Now().UTC()); cerr != nil || len(activeClaims) != 0 {
		t.Fatalf("expected oap run routing claim released on completion, got claims=%+v err=%v", activeClaims, cerr)
	}
	_ = stRun.Close()

	// 5. `oap craft start --role author --review-role reviewer` persists routing_decision & enforces cross-family review!
	craftState := t.TempDir()
	authorScript := filepath.Join(t.TempDir(), "author.sh")
	if err := os.WriteFile(authorScript, []byte("#!/bin/sh\necho 'v1' > file.txt\necho 'done'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	reviewScript := filepath.Join(t.TempDir(), "reviewer.sh")
	if err := os.WriteFile(reviewScript, []byte("#!/bin/sh\necho 'VERDICT: CLEAN'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{
		"--json", "craft", "start", "edit file.txt",
		"--repo", repo,
		"--state-dir", craftState,
		"--config", cfgPath,
		"--mode", "native-local",
		"--role", "author",
		"--review-role", "reviewer",
		"--harness-cmd", authorScript,
		"--review-cmd", reviewScript,
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("oap craft start --role --review-role failed (code=%d): out=%s err=%s", code, out.String(), errOut.String())
	}
	var craftOut craft.RunOutcome
	if err := json.Unmarshal(out.Bytes(), &craftOut); err != nil {
		t.Fatalf("decode craft start output: %v\n%s", err, out.String())
	}
	if craftOut.Session.RoutingDecision == nil || craftOut.Session.RoutingDecision.Selected.ID != "author-exec-claude" {
		t.Fatalf("expected author routing decision persisted, got %+v", craftOut.Session.RoutingDecision)
	}
	if craftOut.Review == nil || !craftOut.Review.Clean || craftOut.Review.RoutingDecision == nil || craftOut.Review.RoutingDecision.Selected.ID != "rev-openai-diff" {
		t.Fatalf("expected cross-family reviewer rev-openai-diff, got %+v", craftOut.Review)
	}
	if len(craftOut.Review.RoutingDecision.Skipped) != 1 || craftOut.Review.RoutingDecision.Skipped[0].Reason != domain.SkipReasonSameModelFamily {
		t.Fatalf("expected rev-claude-same skipped with same_model_family, got %+v", craftOut.Review.RoutingDecision.Skipped)
	}
	stCraft, err := store.OpenSQLite(craftState, nil)
	if err != nil {
		t.Fatal(err)
	}
	if activeClaims, cerr := stCraft.ListActiveRoutingClaims(ctx, time.Now().UTC()); cerr != nil || len(activeClaims) != 0 {
		t.Fatalf("expected craft routing claims released after completion, got claims=%+v err=%v", activeClaims, cerr)
	}
	_ = stCraft.Close()

	// 6. Regression (Finding 10): `oap craft resume` rejects --review-role instead of silently ignoring it.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"craft", "resume", craftOut.Session.ID, "next", "--state-dir", craftState, "--review-role", "reviewer"}, &out, &errOut); code == 0 {
		t.Fatalf("expected craft resume to reject unsupported --review-role flag, got exit 0")
	}

	// 7. Regression (Finding 11): pace_max_age_sec-only routing config preserves tuning and inherits built-in roles.
	tuningCfg := filepath.Join(t.TempDir(), "tuning-only.yaml")
	if err := os.WriteFile(tuningCfg, []byte("routing:\n  pace_max_age_sec: 120\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "routing", "check", "--role", "author", "--mode", "craft", "--trust-mode", "vault-sandbox", "--config", tuningCfg, "--state-dir", t.TempDir(), "--pace-bin", fakePace}, &out, &errOut); code != 0 {
		t.Fatalf("expected pace_max_age_sec-only config to inherit default roles (code=%d): out=%s err=%s", code, out.String(), errOut.String())
	}
	var tuningOut routingCheckOutput
	if err := json.Unmarshal(out.Bytes(), &tuningOut); err != nil {
		t.Fatal(err)
	}
	if tuningOut.Pace.MaxAgeSec != 120 || tuningOut.Decision == nil {
		t.Fatalf("expected max_age_sec=120 with resolved built-in author decision, got %+v", tuningOut)
	}

	// 8. Regression (Round 2 Finding 1): malformed --exclude-family fails closed on oap routing check.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"routing", "check", "--role", "author", "--exclude-family", "claude sonnet", "--state-dir", t.TempDir(), "--pace-bin", fakePace}, &out, &errOut); code == 0 {
		t.Fatalf("expected malformed --exclude-family to fail closed, got exit 0")
	}
}

func TestM10ServerConfigRoutingEndpointsAndRemoteRunE2E(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stateDir := t.TempDir()
	ctrlToken := requireStaticTestToken(t, "OAP_M4_CTRL_TOKEN")
	cfgPath := filepath.Join(t.TempDir(), "server-routing.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
routing:
  pace_max_age_sec: 120
  claim_ttl_sec: 600
  roles:
    custom_chore:
      choices:
        - id: srv-chore-1
          harness: exec
          model_family: local
          max_concurrent_claims: 2
`), 0o600); err != nil {
		t.Fatal(err)
	}

	srvOutR, srvOutW := io.Pipe()
	var srvErr bytes.Buffer
	srvCtx, srvCancel := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() {
		defer func() { _ = srvOutW.Close() }()
		cmd := newRootCmd(srvOutW, &srvErr)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--auth-token-env", "OAP_M4_CTRL_TOKEN",
			"--config", cfgPath,
			"--tick-interval", "0s",
		})
		srvDone <- cmd.ExecuteContext(srvCtx)
	}()
	defer func() {
		srvCancel()
		if err := <-srvDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("server returned unexpected error: %v", err)
		}
	}()

	var srvStart struct {
		Listen string `json:"listen"`
	}
	if err := json.NewDecoder(srvOutR).Decode(&srvStart); err != nil {
		t.Fatalf("server failed to start: %v (stderr=%s)", err, srvErr.String())
	}
	baseURL := "http://" + srvStart.Listen

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. GET /api/v1/routing/status returns loaded custom_chore role from --config.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/routing/status", nil)
	req.Header.Set("Authorization", "Bearer "+ctrlToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rStatus struct {
		Policy domain.RoleRoutingPolicy `json:"policy"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rStatus); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/routing/status, got %d", resp.StatusCode)
	}
	if _, ok := rStatus.Policy.Roles["custom_chore"]; !ok || rStatus.Policy.PaceMaxAgeSec != 120 {
		t.Fatalf("expected custom_chore policy loaded from --config, got %+v", rStatus.Policy)
	}

	// 2. GET /api/v1/system/status returns read-only companion status without errors.
	sysReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/system/status", nil)
	sysReq.Header.Set("Authorization", "Bearer "+ctrlToken)
	sysResp, err := client.Do(sysReq)
	if err != nil {
		t.Fatal(err)
	}
	var sysStatus domain.SystemCompanionStatus
	if err := json.NewDecoder(sysResp.Body).Decode(&sysStatus); err != nil {
		_ = sysResp.Body.Close()
		t.Fatal(err)
	}
	_ = sysResp.Body.Close()
	if sysResp.StatusCode != http.StatusOK || sysStatus.Pace.Name != "pace" || sysStatus.Baro.Name != "baro" || sysStatus.Cede.Name != "cede" {
		t.Fatalf("unexpected /api/v1/system/status response: code=%d body=%+v", sysResp.StatusCode, sysStatus)
	}

	// 3. `oap run --server <url> --role custom_chore --chore-mode` submits routed run cleanly.
	var out, errOut bytes.Buffer
	code := run([]string{
		"--json", "run",
		"--server", baseURL,
		"--token-env", "OAP_M4_CTRL_TOKEN",
		"--repo", "org/routed-demo",
		"--role", "custom_chore",
		"--chore-mode",
		"--",
		"echo", "ok",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("remote oap run --role failed (code=%d): out=%s err=%s", code, out.String(), errOut.String())
	}
	var submitOut struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &submitOut); err != nil {
		t.Fatalf("decode remote run output: %v\n%s", err, out.String())
	}
	if len(submitOut.Runs) != 1 || submitOut.Runs[0].RoutingDecision == nil || submitOut.Runs[0].RoutingDecision.Selected.ID != "srv-chore-1" {
		t.Fatalf("expected routed remote run with srv-chore-1 decision, got %+v", submitOut.Runs)
	}
}
