package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type staticRoleVerifier struct {
	tokens map[string]domain.Principal
}

func (v staticRoleVerifier) VerifyToken(_ context.Context, raw string) (domain.Principal, error) {
	if p, ok := v.tokens[raw]; ok {
		return p, nil
	}
	return domain.Principal{}, security.OIDCDeniedError("unknown token")
}

// dup-ok: isolated black-box executable fixture in internal/control tests
func writeFakeControlScript(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestControlRoutingEndpointsRBACAndClaimRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	nowUnix := int64(1798118907)
	now := time.Unix(nowUnix, 0).UTC()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	paceJSONFile := filepath.Join(t.TempDir(), "pace.json")
	if err := os.WriteFile(paceJSONFile, []byte(fmt.Sprintf(`{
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
        "windows": [{"kind":"weekly_7d","used":0.25,"elapsed":0.60,"pace":{"kind":"on_pace","headroom":0.35},"observed_at_unix_secs":%d}]
      }
    }
  ]
}`, nowUnix, nowUnix-15)), 0o600); err != nil {
		t.Fatal(err)
	}
	fakePace := writeFakeControlScript(t, "pace", fmt.Sprintf("#!/bin/sh\necho 'warn: stderr' >&2\ncat %q\n", paceJSONFile))
	fakeBaro := writeFakeControlScript(t, "baro", "#!/bin/sh\necho 'baro 0.1.0'\n")

	pr := routing.NewPaceReader(300*time.Second, security.NewSecretBackstop())
	pr.Binary = fakePace
	pr.Now = func() time.Time { return now }

	ci := routing.NewCompanionInspector(pr, security.NewSecretBackstop())
	ci.BaroBinary = fakeBaro
	ci.CedeBinary = filepath.Join(t.TempDir(), "missing-cede")
	ci.Now = func() time.Time { return now }

	pol := domain.RoleRoutingPolicy{
		PaceMaxAgeSec: 300,
		ClaimTTLSec:   900,
		Roles: map[string]domain.RoleConfig{
			"chore": {
				MinHeadroom: 0.10,
				Choices: []domain.RoleChoice{
					{ID: "chore-a", Harness: "exec", ModelFamily: domain.ModelFamilyClaude, PaceProviderID: "claude_pro", MaxConcurrentClaims: 1},
					{ID: "chore-b", Harness: "acp", ModelFamily: domain.ModelFamilyOpenAI, MaxConcurrentClaims: 1},
				},
			},
			"reviewer": {
				RequireDifferentFamily: true,
				Choices: []domain.RoleChoice{
					{ID: "rev-exec-claude", Harness: "exec", Model: "claude-sonnet-4-6", ModelFamily: domain.ModelFamilyClaude, TrustMode: domain.CraftTrustModeVaultSandbox, BillingSource: "vault_proxy"},
					{ID: "rev-acp-openai", Harness: "acp", Model: "gpt-5-codex", ModelFamily: domain.ModelFamilyOpenAI, TrustMode: domain.CraftTrustModeVaultSandbox, BillingSource: "vault_proxy"},
				},
			},
		},
	}

	srv, err := control.NewServer(control.ServerConfig{
		Store:              st,
		RoutingPolicy:      &pol,
		PaceReader:         pr,
		CompanionInspector: ci,
		OIDCVerifier: staticRoleVerifier{
			tokens: map[string]domain.Principal{
				"viewer-jwt":   {Subject: "viewer@example.com", Role: domain.PrincipalRoleViewer},
				"operator-jwt": {Subject: "op@example.com", Role: domain.PrincipalRoleOperator},
			},
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Unauthenticated requests rejected with 401.
	for _, ep := range []string{"/api/v1/routing/status", "/api/v1/system/status"} {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+ep, nil)
		if rerr != nil {
			t.Fatal(rerr)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 unauthenticated for %s, got %d", ep, resp.StatusCode)
		}
	}

	// 2. Viewer can read GET /api/v1/routing/status and GET /api/v1/system/status.
	doAuthReq := func(method, path, tok string, body any) *http.Response {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			raw, merr := json.Marshal(body)
			if merr != nil {
				t.Fatal(merr)
			}
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, rerr := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, herr := http.DefaultClient.Do(req)
		if herr != nil {
			t.Fatal(herr)
		}
		return resp
	}

	sysResp := doAuthReq("GET", "/api/v1/system/status", "viewer-jwt", nil)
	if sysResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/system/status for viewer, got %d", sysResp.StatusCode)
	}
	var sysStatus domain.SystemCompanionStatus
	if err := json.NewDecoder(sysResp.Body).Decode(&sysStatus); err != nil {
		t.Fatal(err)
	}
	_ = sysResp.Body.Close()
	if sysStatus.Pace.Status != "available" || sysStatus.Baro.Status != "available" || sysStatus.Cede.Status != "unavailable" {
		t.Fatalf("unexpected system companion status: %+v", sysStatus)
	}

	// 3. POST /api/v1/runs with role routes across choices, records RoutingDecision, and holds claims!
	createResp := doAuthReq("POST", "/api/v1/runs", "operator-jwt", control.FanOutRequest{
		Repos:   []string{"org/repo-1", "org/repo-2"},
		Mode:    domain.RunModeChore,
		Role:    "chore",
		Command: []string{"echo", "ok"},
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating routed runs, got %d", createResp.StatusCode)
	}
	var created struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	_ = createResp.Body.Close()
	if len(created.Runs) != 2 {
		t.Fatalf("expected 2 runs, got %d", len(created.Runs))
	}
	if created.Runs[0].RoutingDecision == nil || created.Runs[0].RoutingDecision.Selected.ID != "chore-a" {
		t.Fatalf("expected run 0 routed to chore-a, got %+v", created.Runs[0].RoutingDecision)
	}
	if created.Runs[1].RoutingDecision == nil || created.Runs[1].RoutingDecision.Selected.ID != "chore-b" {
		t.Fatalf("expected run 1 routed to chore-b after chore-a claimed, got %+v", created.Runs[1].RoutingDecision)
	}
	if len(created.Runs[1].RoutingDecision.Skipped) != 1 || created.Runs[1].RoutingDecision.Skipped[0].Reason != domain.SkipReasonAllowanceClaimed {
		t.Fatalf("expected run 1 skipped chore-a with allowance_claimed, got %+v", created.Runs[1].RoutingDecision.Skipped)
	}

	// 4. GET /api/v1/routing/status reports 2 active claims and live Pace snapshot.
	routeResp := doAuthReq("GET", "/api/v1/routing/status", "viewer-jwt", nil)
	if routeResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/routing/status, got %d", routeResp.StatusCode)
	}
	var routeBody struct {
		Policy       domain.RoleRoutingPolicy     `json:"policy"`
		Pace         domain.PaceAllowanceSnapshot `json:"pace"`
		ActiveClaims []domain.RoutingClaim        `json:"active_claims"`
	}
	if err := json.NewDecoder(routeResp.Body).Decode(&routeBody); err != nil {
		t.Fatal(err)
	}
	_ = routeResp.Body.Close()
	if len(routeBody.ActiveClaims) != 2 || !routeBody.Pace.Available {
		t.Fatalf("expected 2 active claims and available pace, got claims=%d pace=%+v", len(routeBody.ActiveClaims), routeBody.Pace)
	}

	// 5. Third Chore run fails with 429/gate_blocked because both slots are claimed!
	thirdResp := doAuthReq("POST", "/api/v1/runs", "operator-jwt", control.FanOutRequest{
		Repos:   []string{"org/repo-3"},
		Mode:    domain.RunModeChore,
		Role:    "chore",
		Command: []string{"echo", "blocked"},
	})
	_ = thirdResp.Body.Close()
	if thirdResp.StatusCode == http.StatusCreated {
		t.Fatalf("expected third chore run to fail when all slots claimed, got %d", thirdResp.StatusCode)
	}

	// 6. Cancelling run 0 atomically releases its routing claim in SQLite!
	cancelResp := doAuthReq("POST", "/api/v1/runs/"+created.Runs[0].ID+"/cancel", "operator-jwt", nil)
	_ = cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 cancelling run 0, got %d", cancelResp.StatusCode)
	}
	claimsAfterCancel, err := st.ListActiveRoutingClaims(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimsAfterCancel) != 1 || claimsAfterCancel[0].RunID != created.Runs[1].ID {
		t.Fatalf("expected run 0 routing claim released on cancel, remaining=%+v", claimsAfterCancel)
	}

	// 7. Cross-family manual override violation and malformed exclude_family on POST /api/v1/runs fail closed with 400!
	badOverride := doAuthReq("POST", "/api/v1/runs", "operator-jwt", control.FanOutRequest{
		Repos:         []string{"org/repo-rev"},
		Mode:          domain.RunModeCraft,
		Role:          "reviewer",
		Harness:       "claude",
		ExcludeFamily: "claude",
		Command:       []string{"echo", "rev"},
	})
	_ = badOverride.Body.Close()
	if badOverride.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on same-family manual override, got %d", badOverride.StatusCode)
	}
	badExclFamily := doAuthReq("POST", "/api/v1/runs", "operator-jwt", control.FanOutRequest{
		Repos:         []string{"org/repo-bad-fam"},
		Mode:          domain.RunModeCraft,
		Role:          "chore",
		ExcludeFamily: "../bad",
		Command:       []string{"echo", "bad"},
	})
	_ = badExclFamily.Body.Close()
	if badExclFamily.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed exclude_family, got %d", badExclFamily.StatusCode)
	}

	// 8. Regression (Finding 4): Mode A harness override rejected on Mode B fleet worker submission,
	// and default policy skips Mode A choices and routes remote runs strictly to vault_sandbox exec.
	modeAOverride := doAuthReq("POST", "/api/v1/runs", "operator-jwt", control.FanOutRequest{
		Repos:   []string{"org/repo-mode-a"},
		Mode:    domain.RunModeCraft,
		Role:    "chore",
		Harness: "claude",
		Command: []string{"echo", "bad"},
	})
	_ = modeAOverride.Body.Close()
	if modeAOverride.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting Mode A harness claude on remote control run, got %d", modeAOverride.StatusCode)
	}

	defSrv, err := control.NewServer(control.ServerConfig{
		Store:              st,
		PaceReader:         pr,
		CompanionInspector: ci,
		AuthToken:          "op-tok",
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defTS := httptest.NewServer(defSrv)
	defer defTS.Close()

	// Regression (Finding 7): Viewer cancelling GET /api/v1/routing/status?fresh=1 does NOT poison the Pace cache.
	cancelledCtx, cancelReq := context.WithCancel(ctx)
	cancelReq()
	cReq, _ := http.NewRequestWithContext(cancelledCtx, http.MethodGet, defTS.URL+"/api/v1/routing/status?fresh=1", nil)
	cReq.Header.Set("Authorization", "Bearer op-tok")
	if resp, err := http.DefaultClient.Do(cReq); err == nil {
		_ = resp.Body.Close()
	}

	// Next uncancelled request MUST still observe Available: true (cache was never poisoned!).
	goodReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, defTS.URL+"/api/v1/routing/status", nil)
	goodReq.Header.Set("Authorization", "Bearer op-tok")
	goodResp, err := http.DefaultClient.Do(goodReq)
	if err != nil {
		t.Fatal(err)
	}
	var defRouteStatus struct {
		Pace domain.PaceAllowanceSnapshot `json:"pace"`
	}
	if err := json.NewDecoder(goodResp.Body).Decode(&defRouteStatus); err != nil {
		_ = goodResp.Body.Close()
		t.Fatal(err)
	}
	_ = goodResp.Body.Close()
	if !defRouteStatus.Pace.Available {
		t.Fatalf("expected Pace cache not poisoned after cancelled caller request, got %+v", defRouteStatus.Pace)
	}

	// DefaultRoleRoutingPolicy remote chore run routes strictly to vault_sandbox exec (never Mode A codex/claude!).
	defBody, _ := json.Marshal(control.FanOutRequest{
		Repos:   []string{"org/repo-default"},
		Mode:    domain.RunModeChore,
		Role:    "chore",
		Command: []string{"echo", "ok"},
	})
	dReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, defTS.URL+"/api/v1/runs", bytes.NewReader(defBody))
	dReq.Header.Set("Authorization", "Bearer op-tok")
	dReq.Header.Set("Content-Type", "application/json")
	dResp, err := http.DefaultClient.Do(dReq)
	if err != nil {
		t.Fatal(err)
	}
	var defCreated struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.NewDecoder(dResp.Body).Decode(&defCreated); err != nil {
		_ = dResp.Body.Close()
		t.Fatal(err)
	}
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusCreated || len(defCreated.Runs) != 1 {
		t.Fatalf("expected 201 for default policy remote chore run, got %d %+v", dResp.StatusCode, defCreated)
	}
	if defCreated.Runs[0].Harness != "exec" || defCreated.Runs[0].RoutingDecision.Selected.TrustMode != domain.CraftTrustModeVaultSandbox {
		t.Fatalf("expected vault_sandbox exec choice on default remote run, got %+v", defCreated.Runs[0])
	}

	// Regression (Round 4 Finding 2): uppercase YAML Harness ("EXEC") accepted by RoleChoice.Validate
	// works consistently in oap server defaultControlAvailability and canonicalizes to "exec".
	upperPol := domain.RoleRoutingPolicy{
		Roles: map[string]domain.RoleConfig{
			"chore": {
				Choices: []domain.RoleChoice{
					{ID: "upper-exec", Harness: "EXEC", TrustMode: domain.CraftTrustModeVaultSandbox, BillingSource: "vault_proxy"},
				},
			},
		},
	}
	upperSrv, err := control.NewServer(control.ServerConfig{
		Store:              st,
		RoutingPolicy:      &upperPol,
		PaceReader:         pr,
		CompanionInspector: ci,
		AuthToken:          "op-tok",
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	upperTS := httptest.NewServer(upperSrv)
	defer upperTS.Close()

	upBody, _ := json.Marshal(control.FanOutRequest{
		Repos:   []string{"org/repo-upper"},
		Mode:    domain.RunModeCraft,
		Role:    "chore",
		Command: []string{"echo", "ok"},
	})
	upReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, upperTS.URL+"/api/v1/runs", bytes.NewReader(upBody))
	upReq.Header.Set("Authorization", "Bearer op-tok")
	upReq.Header.Set("Content-Type", "application/json")
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	var upCreated struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.NewDecoder(upResp.Body).Decode(&upCreated); err != nil {
		_ = upResp.Body.Close()
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated || len(upCreated.Runs) != 1 || upCreated.Runs[0].Harness != "exec" {
		t.Fatalf("expected 201 with canonical lowercase exec harness for uppercase YAML config, got %d %+v", upResp.StatusCode, upCreated)
	}
}
