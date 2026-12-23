package scm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func writeFakeGHStub(t *testing.T, logPath string, failExit bool) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "gh")
	exitCode := "0"
	if failExit {
		exitCode = "1"
	}
	script := `#!/usr/bin/env python3
import json, os, sys
rec = {
    "args": sys.argv[1:],
    "stdin": sys.stdin.read(),
    "has_unrelated_env": "OAP_UNRELATED_HOST_SECRET" in os.environ,
    "gh_token": os.environ.get("GH_TOKEN", ""),
    "gh_enterprise_token": os.environ.get("GH_ENTERPRISE_TOKEN", ""),
    "gh_host": os.environ.get("GH_HOST", ""),
}
with open(` + `"` + logPath + `"` + `, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")
sys.exit(` + exitCode + `)
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

type fakeGHCall struct {
	Args              []string `json:"args"`
	Stdin             string   `json:"stdin"`
	HasUnrelatedEnv   bool     `json:"has_unrelated_env"`
	GHToken           string   `json:"gh_token"`
	GHEnterpriseToken string   `json:"gh_enterprise_token"`
	GHHost            string   `json:"gh_host"`
}

func readFakeGHCalls(t *testing.T, logPath string) []fakeGHCall {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var calls []fakeGHCall
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var c fakeGHCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatal(err)
		}
		calls = append(calls, c)
	}
	return calls
}

func TestGHCLICommenterAndExecuteFeedback(t *testing.T) {
	t.Setenv("OAP_UNRELATED_HOST_SECRET", "must-not-leak-to-gh")
	t.Setenv("GH_HOST", "")
	t.Setenv("GITHUB_HOST", "")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_ENTERPRISE_TOKEN", "")
	t.Setenv("GITHUB_ENTERPRISE_TOKEN", "")

	logPath := filepath.Join(t.TempDir(), "gh-calls.jsonl")
	ghBin := writeFakeGHStub(t, logPath, false)
	ghTok := synthTestToken(t, "ghp_", 28)
	backstop := security.NewSecretBackstop()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, backstop)
	if err != nil {
		t.Fatal(err)
	}

	commenter := &GHCLICommenter{
		GHBin:    ghBin,
		Token:    ghTok,
		Backstop: backstop,
	}

	// 1. Direct GHCLICommenter.Comment fails closed on raw secret without invoking gh.
	leaked := synthTestToken(t, "ghp_", 28)
	if err := commenter.Comment(context.Background(), CommentRequest{
		Repo:     "mattpjohnston/open-agent-platform",
		PRNumber: 81,
		Body:     "leaked " + leaked,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected from GHCLICommenter.Comment, got %v", err)
	}
	if calls := readFakeGHCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("expected 0 gh invocations on blocked secret, got %d", len(calls))
	}

	// 2. ExecuteFeedback with DryRun=true + RedactSecrets=true redacts secret and invokes gh ZERO times.
	sha := strings.Repeat("abcdef01", 5)
	dryRes, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:        commenter,
		RunID:         "run-m12-1",
		Repo:          "mattpjohnston/open-agent-platform",
		TargetKind:    "pr",
		PRNumber:      81,
		Body:          "Verify summary with accidental " + leaked + " inside.",
		Status:        &CommitStatusRequest{CommitSHA: sha, State: domain.CommitStatusSuccess, Context: "oap/verify", Description: "clean " + leaked},
		RedactSecrets: true,
		DryRun:        true,
		Backstop:      backstop,
		AuditLog:      auditLog,
	})
	if err != nil {
		t.Fatalf("dry-run ExecuteFeedback failed: %v", err)
	}
	if !dryRes.DryRun || !dryRes.Redacted || dryRes.CommentPosted || dryRes.StatusPosted {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if strings.Contains(dryRes.Body, leaked) || !strings.Contains(dryRes.Body, "[REDACTED]") {
		t.Fatalf("expected redacted dry-run body, got %q", dryRes.Body)
	}
	if dryRes.Status == nil || strings.Contains(dryRes.Status.Description, leaked) || !strings.Contains(dryRes.Status.Description, "[REDACTED]") {
		t.Fatalf("expected redacted dry-run status description, got %+v", dryRes.Status)
	}
	if calls := readFakeGHCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("expected 0 gh invocations on dry-run, got %d", len(calls))
	}
	// DryRun must also perform zero audit log writes.
	if auditRaw, aerr := os.ReadFile(auditPath); aerr == nil && len(strings.TrimSpace(string(auditRaw))) > 0 {
		t.Fatalf("expected dry-run not to write audit records, got:\n%s", string(auditRaw))
	}

	// 3. ExecuteFeedback with RedactSecrets=false rejects secret fail-closed.
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:        commenter,
		Repo:          "mattpjohnston/open-agent-platform",
		PRNumber:      81,
		Body:          "secret=" + leaked,
		RedactSecrets: false,
		Backstop:      backstop,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected when RedactSecrets=false, got %v", err)
	}

	// 4. Live ExecuteFeedback posts redacted issue comment + commit status via gh stub with isolated env.
	liveRes, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:        commenter,
		RunID:         "run-m12-1",
		Repo:          "mattpjohnston/open-agent-platform",
		TargetKind:    "issue",
		PRNumber:      81,
		Body:          "Status update; token=" + leaked + " scrubbed.",
		Status:        &CommitStatusRequest{CommitSHA: sha, State: domain.CommitStatusSuccess, Context: "oap/verify", Description: "all 13 gates green", TargetURL: "https://oap.local/runs/run-m12-1"},
		RedactSecrets: true,
		DryRun:        false,
		Backstop:      backstop,
		AuditLog:      auditLog,
	})
	if err != nil {
		t.Fatalf("live ExecuteFeedback failed: %v", err)
	}
	if !liveRes.CommentPosted || !liveRes.StatusPosted || !liveRes.Redacted {
		t.Fatalf("unexpected live result: %+v", liveRes)
	}

	calls := readFakeGHCalls(t, logPath)
	if len(calls) != 2 {
		t.Fatalf("expected 2 gh calls (comment + status), got %d", len(calls))
	}
	if strings.Join(calls[0].Args, " ") != "issue comment 81 --repo mattpjohnston/open-agent-platform --body-file -" {
		t.Fatalf("unexpected gh comment args: %v", calls[0].Args)
	}
	if strings.Contains(calls[0].Stdin, leaked) || !strings.Contains(calls[0].Stdin, "[REDACTED]") {
		t.Fatalf("expected redacted stdin body, got %q", calls[0].Stdin)
	}
	if calls[0].HasUnrelatedEnv || calls[0].GHToken != ghTok {
		t.Fatalf("unexpected gh subprocess env isolation: unrelated=%v tokenMatch=%v", calls[0].HasUnrelatedEnv, calls[0].GHToken == ghTok)
	}
	if strings.Join(calls[1].Args, " ") != "api repos/mattpjohnston/open-agent-platform/statuses/"+sha+" --method POST --input -" {
		t.Fatalf("unexpected gh status args: %v", calls[1].Args)
	}
	var statusPayload map[string]string
	if err := json.Unmarshal([]byte(calls[1].Stdin), &statusPayload); err != nil || statusPayload["state"] != "success" || statusPayload["context"] != "oap/verify" {
		t.Fatalf("unexpected gh status stdin payload: %q (err=%v)", calls[1].Stdin, err)
	}

	// 5. Failing gh stub returns value-free ErrUpstreamFailed.
	failLog := filepath.Join(t.TempDir(), "gh-fail.jsonl")
	failCommenter := &GHCLICommenter{GHBin: writeFakeGHStub(t, failLog, true), Backstop: backstop}
	if err := failCommenter.Comment(context.Background(), CommentRequest{
		Repo:     "mattpjohnston/open-agent-platform",
		PRNumber: 81,
		Body:     "hello",
	}); !errors.Is(err, security.ErrUpstreamFailed) {
		t.Fatalf("expected ErrUpstreamFailed on failing gh stub, got %v", err)
	}

	// 6. GitHubPublisher & GitLocalPublisher PostCommitStatus contracts.
	var mu sync.Mutex
	var gotStatusPath string
	var gotStatusState string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			State string `json:"state"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		gotStatusPath = r.URL.Path
		gotStatusState = p.State
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":1}`))
	}))
	defer srv.Close()

	ghPub := &GitHubPublisher{APIBaseURL: srv.URL, Token: ghTok, DefaultRepo: "mattpjohnston/open-agent-platform", Backstop: backstop}
	if err := ghPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		CommitSHA:   sha,
		State:       domain.CommitStatusPending,
		Context:     "oap/verify",
		Description: "running checks",
	}); err != nil {
		t.Fatalf("GitHubPublisher.PostCommitStatus failed: %v", err)
	}
	mu.Lock()
	if gotStatusPath != "/repos/mattpjohnston/open-agent-platform/statuses/"+sha || gotStatusState != "pending" {
		mu.Unlock()
		t.Fatalf("unexpected GitHub status API call: path=%q state=%q", gotStatusPath, gotStatusState)
	}
	mu.Unlock()

	recDir := filepath.Join(t.TempDir(), "records")
	localPub := &GitLocalPublisher{RecordsDir: recDir, Backstop: backstop}
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo:        "local/repo",
		CommitSHA:   sha,
		State:       domain.CommitStatusFailure,
		Context:     "oap/verify",
		Description: "verify failed",
	}); err != nil {
		t.Fatalf("GitLocalPublisher.PostCommitStatus verify failed: %v", err)
	}
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo:        "local/repo",
		CommitSHA:   sha,
		State:       domain.CommitStatusSuccess,
		Context:     "oap/review",
		Description: "review passed",
	}); err != nil {
		t.Fatalf("GitLocalPublisher.PostCommitStatus review failed: %v", err)
	}
	entries, err := os.ReadDir(recDir)
	if err != nil {
		t.Fatal(err)
	}
	statusFiles := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "status-") && strings.Contains(e.Name(), sha) && strings.HasSuffix(e.Name(), ".json") {
			statusFiles++
		}
	}
	if statusFiles != 2 {
		t.Fatalf("expected 2 independent status context files for same commit SHA, got %d", statusFiles)
	}
	// Another repo sharing the same RecordsDir with the same commit SHA + context gets its own scoped file.
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo:        "local/other-repo",
		CommitSHA:   sha,
		State:       domain.CommitStatusSuccess,
		Context:     "oap/verify",
		Description: "other repo verify",
	}); err != nil {
		t.Fatalf("GitLocalPublisher.PostCommitStatus other repo failed: %v", err)
	}
	entries, err = os.ReadDir(recDir)
	if err != nil {
		t.Fatal(err)
	}
	statusFiles = 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "status-") && strings.Contains(e.Name(), sha) && strings.HasSuffix(e.Name(), ".json") {
			statusFiles++
		}
	}
	if statusFiles != 3 {
		t.Fatalf("expected 3 repo+context-scoped status files sharing commit SHA, got %d", statusFiles)
	}

	// Concurrent local status/comment writers must never corrupt JSON files under atomic replacement.
	var concWG sync.WaitGroup
	for i := range 8 {
		concWG.Add(1)
		go func(idx int) {
			defer concWG.Done()
			st := domain.CommitStatusPending
			if idx%2 == 0 {
				st = domain.CommitStatusSuccess
			}
			if cerr := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
				Repo:        "local/repo",
				CommitSHA:   sha,
				State:       st,
				Context:     "oap/verify",
				Description: "concurrent write",
			}); cerr != nil {
				t.Errorf("concurrent PostCommitStatus failed: %v", cerr)
			}
		}(i)
	}
	concWG.Wait()
	entries, err = os.ReadDir(recDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(recDir, e.Name()))
		if rerr != nil {
			t.Fatal(rerr)
		}
		var parsed map[string]any
		if uerr := json.Unmarshal(raw, &parsed); uerr != nil {
			t.Fatalf("corrupted local record %s after concurrent writes: %v", e.Name(), uerr)
		}
	}

	// ExecuteFeedback rejects git-local with empty RecordsDir AND rejects untargeted comments (no PRNumber/PRID).
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:   &GitLocalPublisher{Backstop: backstop},
		Repo:     "local/repo",
		PRNumber: 1,
		Body:     "must fail without records dir",
		Backstop: backstop,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when git-local RecordsDir is empty, got %v", err)
	}
	for _, dry := range []bool{false, true} {
		if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
			Poster:   localPub,
			Repo:     "local/repo",
			Body:     "untargeted comment must fail",
			DryRun:   dry,
			Backstop: backstop,
		}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for untargeted local comment (dry=%v), got %v", dry, err)
		}
	}

	// GHCLICommenter pins GHES hostname, --hostname, GH_HOST, and GH_ENTERPRISE_TOKEN,
	// uses GH_TOKEN for *.ghe.com data-residency tenants, and respects ambient GH_HOST for GHES tokens.
	t.Setenv("GH_HOST", "ambient.other.example")
	ghesLog := filepath.Join(t.TempDir(), "ghes-calls.jsonl")
	ghesCommenter := &GHCLICommenter{
		GHBin:    writeFakeGHStub(t, ghesLog, false),
		Host:     "https://ghes.corp.internal/api/v3",
		Token:    ghTok,
		Backstop: backstop,
	}
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:     ghesCommenter,
		Repo:       "mattpjohnston/open-agent-platform",
		TargetKind: "pr",
		PRNumber:   81,
		Body:       "enterprise comment",
		Status:     &CommitStatusRequest{CommitSHA: sha, State: domain.CommitStatusSuccess, Context: "oap/verify", Description: "ok"},
		Backstop:   backstop,
	}); err != nil {
		t.Fatalf("GHES ExecuteFeedback failed: %v", err)
	}
	ghesCalls := readFakeGHCalls(t, ghesLog)
	if len(ghesCalls) != 2 {
		t.Fatalf("expected 2 GHES gh calls, got %d", len(ghesCalls))
	}
	if strings.Join(ghesCalls[0].Args, " ") != "pr comment 81 --repo ghes.corp.internal/mattpjohnston/open-agent-platform --body-file -" {
		t.Fatalf("unexpected GHES comment args: %v", ghesCalls[0].Args)
	}
	if ghesCalls[0].GHHost != "ghes.corp.internal" || ghesCalls[0].GHEnterpriseToken != ghTok || ghesCalls[0].GHToken != "" {
		t.Fatalf("unexpected GHES comment env: host=%q entTok=%v ghTok=%q", ghesCalls[0].GHHost, ghesCalls[0].GHEnterpriseToken == ghTok, ghesCalls[0].GHToken)
	}
	if strings.Join(ghesCalls[1].Args, " ") != "api --hostname ghes.corp.internal repos/mattpjohnston/open-agent-platform/statuses/"+sha+" --method POST --input -" {
		t.Fatalf("unexpected GHES status args: %v", ghesCalls[1].Args)
	}

	// *.ghe.com uses GH_TOKEN (NOT GH_ENTERPRISE_TOKEN), per official gh CLI environment contract.
	gheCloudLog := filepath.Join(t.TempDir(), "ghe-cloud.jsonl")
	gheCloudCommenter := &GHCLICommenter{
		GHBin:    writeFakeGHStub(t, gheCloudLog, false),
		Host:     "https://api.acme.ghe.com",
		Token:    ghTok,
		Backstop: backstop,
	}
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:     gheCloudCommenter,
		Repo:       "acme/service",
		TargetKind: "pr",
		PRNumber:   9,
		Body:       "ghe.com comment",
		Backstop:   backstop,
	}); err != nil {
		t.Fatalf("ghe.com ExecuteFeedback failed: %v", err)
	}
	gheCloudCalls := readFakeGHCalls(t, gheCloudLog)
	if len(gheCloudCalls) != 1 || gheCloudCalls[0].GHHost != "acme.ghe.com" || gheCloudCalls[0].GHToken != ghTok || gheCloudCalls[0].GHEnterpriseToken != "" {
		t.Fatalf("expected *.ghe.com to use GH_TOKEN and host acme.ghe.com, got %+v", gheCloudCalls)
	}

	// Explicit Token without Host respects ambient GH_HOST (GHES -> GH_ENTERPRISE_TOKEN).
	t.Setenv("GH_HOST", "ghes.ambient.internal")
	t.Setenv("GITHUB_ENTERPRISE_TOKEN", "ambient-ent-tok-must-be-suppressed")
	ambientLog := filepath.Join(t.TempDir(), "ambient-ghes.jsonl")
	ambientCommenter := &GHCLICommenter{
		GHBin:    writeFakeGHStub(t, ambientLog, false),
		Token:    ghTok,
		Backstop: backstop,
	}
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:     ambientCommenter,
		Repo:       "acme/service",
		TargetKind: "pr",
		PRNumber:   10,
		Body:       "ambient ghes comment",
		Backstop:   backstop,
	}); err != nil {
		t.Fatalf("ambient GH_HOST ExecuteFeedback failed: %v", err)
	}
	ambientCalls := readFakeGHCalls(t, ambientLog)
	if len(ambientCalls) != 1 || ambientCalls[0].GHEnterpriseToken != ghTok || ambientCalls[0].GHToken != "" {
		t.Fatalf("expected explicit Token with ambient GHES GH_HOST to set GH_ENTERPRISE_TOKEN, got %+v", ambientCalls)
	}

	// Verify GitLocalPublisher separates issue vs PR comments AND separates different repos sharing RecordsDir.
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: "local/repo", TargetKind: "pr", PRNumber: 42, Body: "pr body"}); err != nil {
		t.Fatalf("local PR comment failed: %v", err)
	}
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: "local/repo", TargetKind: "issue", PRNumber: 42, Body: "issue body"}); err != nil {
		t.Fatalf("local issue comment failed: %v", err)
	}
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: "local/other-repo", TargetKind: "issue", PRNumber: 42, Body: "other repo issue"}); err != nil {
		t.Fatalf("local other-repo issue comment failed: %v", err)
	}
	commentEntries, err := os.ReadDir(recDir)
	if err != nil {
		t.Fatal(err)
	}
	commentFiles := 0
	for _, e := range commentEntries {
		if strings.HasPrefix(e.Name(), "comment-") && strings.HasSuffix(e.Name(), ".json") {
			commentFiles++
		}
	}
	if commentFiles != 3 {
		t.Fatalf("expected 3 distinct comment files (pr#42, issue#42, other-repo issue#42), got %d", commentFiles)
	}

	// Verify CommandPublisher preserves target_kind ("pr" vs "issue") for identical numeric IDs.
	pluginLog := filepath.Join(t.TempDir(), "plugin-calls.jsonl")
	pluginScript := filepath.Join(t.TempDir(), "comment_plugin.py")
	pluginCode := `#!/usr/bin/env python3
import json, sys
req = json.load(sys.stdin)
with open(` + `"` + pluginLog + `"` + `, "a", encoding="utf-8") as f:
    f.write(json.dumps(req) + "\n")
print(json.dumps({"protocol": "oap.plugin.v1"}))
`
	if err := os.WriteFile(pluginScript, []byte(pluginCode), 0o700); err != nil {
		t.Fatal(err)
	}
	cmdPub := &CommandPublisher{Command: []string{"python3", pluginScript}, Backstop: backstop}
	if err := cmdPub.Comment(context.Background(), CommentRequest{Repo: "org/repo", TargetKind: "pr", PRNumber: 42, Body: "on pr"}); err != nil {
		t.Fatalf("CommandPublisher pr comment failed: %v", err)
	}
	if err := cmdPub.Comment(context.Background(), CommentRequest{Repo: "org/repo", TargetKind: "issue", PRNumber: 42, Body: "on issue"}); err != nil {
		t.Fatalf("CommandPublisher issue comment failed: %v", err)
	}
	rawPlug, err := os.ReadFile(pluginLog)
	if err != nil {
		t.Fatal(err)
	}
	plugLines := strings.Split(strings.TrimSpace(string(rawPlug)), "\n")
	if len(plugLines) != 2 {
		t.Fatalf("expected 2 plugin comment calls, got %d", len(plugLines))
	}
	var req0, req1 map[string]any
	_ = json.Unmarshal([]byte(plugLines[0]), &req0)
	_ = json.Unmarshal([]byte(plugLines[1]), &req1)
	if req0["target_kind"] != "pr" || req1["target_kind"] != "issue" {
		t.Fatalf("expected distinct target_kind in plugin requests, got %v and %v", req0["target_kind"], req1["target_kind"])
	}

	// Verify Unicode rune count (not UTF-8 byte count) governs the 140-char commit status description limit.
	jp48 := strings.Repeat("あ", 48) // 144 UTF-8 bytes, 48 runes <= 140
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo:        "local/repo",
		CommitSHA:   sha,
		State:       domain.CommitStatusSuccess,
		Context:     "oap/unicode",
		Description: jp48,
	}); err != nil {
		t.Fatalf("expected 48-rune (144-byte) UTF-8 description to pass, got %v", err)
	}
	jp141 := strings.Repeat("あ", 141) // 141 runes > 140
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo:        "local/repo",
		CommitSHA:   sha,
		State:       domain.CommitStatusSuccess,
		Context:     "oap/unicode",
		Description: jp141,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected 141-rune description to fail with ErrInvalidInput, got %v", err)
	}

	// Verify DryRun scans Repo/Remote/PRID metadata for secrets and credential-bearing URLs!
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:   localPub,
		Repo:     "https://user:" + leaked + "@git.example.com/org/repo.git",
		PRNumber: 1,
		Body:     "dry-run metadata check",
		DryRun:   true,
		Backstop: backstop,
	}); err == nil {
		t.Fatal("expected dry-run with credential-bearing repo URL to fail closed")
	}
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:   localPub,
		Repo:     "local/repo",
		PRID:     "pr-" + leaked,
		Body:     "dry-run pr_id secret check",
		DryRun:   true,
		Backstop: backstop,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in PRID during dry-run, got %v", err)
	}

	// Verify unwritable audit log surfaces error on BOTH allow AND deny paths!
	roDir := t.TempDir()
	roAuditPath := filepath.Join(roDir, "audit.jsonl")
	roAudit, err := security.OpenAuditLog(roAuditPath, backstop)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roDir, 0o700) }()
	resAuditFail, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:   localPub,
		RunID:    "run-audit-fail",
		Repo:     "local/repo",
		PRNumber: 99,
		Body:     "comment with unwritable audit log",
		Backstop: backstop,
		AuditLog: roAudit,
	})
	if err == nil || !resAuditFail.CommentPosted {
		t.Fatalf("expected unwritable audit log to surface error alongside CommentPosted=true, got res=%+v err=%v", resAuditFail, err)
	}
	_, denyAuditErr := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:        localPub,
		RunID:         "run-audit-deny",
		Repo:          "local/repo",
		PRNumber:      99,
		Body:          "secret=" + leaked,
		RedactSecrets: false,
		Backstop:      backstop,
		AuditLog:      roAudit,
	})
	if denyAuditErr == nil || !errors.Is(denyAuditErr, security.ErrSecretDetected) || !strings.Contains(denyAuditErr.Error(), "audit") {
		t.Fatalf("expected denial with unwritable audit log to join ErrSecretDetected + audit error, got %v", denyAuditErr)
	}

	// Verify GitHubPublisher dry-run validates APIBaseURL with the same rules as live REST calls.
	for _, badAPI := range []string{"ghes.example.com", "/", "///"} {
		if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
			Poster:   &GitHubPublisher{APIBaseURL: badAPI, Backstop: backstop},
			Repo:     "org/repo",
			PRNumber: 42,
			Body:     "dry-run invalid APIBaseURL must fail for REST publisher",
			DryRun:   true,
			Backstop: backstop,
		}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for GitHubPublisher APIBaseURL=%q during dry-run, got %v", badAPI, err)
		}
	}
	if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:   &GitHubPublisher{APIBaseURL: "http://ghes.example.com/api/v3", Backstop: backstop},
		Repo:     "org/repo",
		PRNumber: 42,
		Body:     "dry-run non-https must fail",
		DryRun:   true,
		Backstop: backstop,
	}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-loopback http GitHubPublisher APIBaseURL during dry-run, got %v", err)
	}

	// Verify FormatRunFeedbackBody produces deterministic summary and never leaks host filesystem paths.
	now := time.Now().UTC()
	formatted := FormatRunFeedbackBody(domain.Run{
		ID: "run-fmt-1", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "/home/privateuser/secret-checkout", Harness: "exec", Summary: "done",
		CreatedAt: now, UpdatedAt: now,
	}, &domain.Publication{
		Repo: "mattpjohnston/open-agent-platform", HeadBranch: "oap/run-fmt-1", CommitSHA: sha, PRURL: "https://github.com/mattpjohnston/open-agent-platform/pull/81", Verified: true,
	})
	if !strings.Contains(formatted, "run-fmt-1") || !strings.Contains(formatted, sha) || !strings.Contains(formatted, "pull/81") || !strings.Contains(formatted, "mattpjohnston/open-agent-platform") {
		t.Fatalf("unexpected formatted feedback body:\n%s", formatted)
	}
	if strings.Contains(formatted, "privateuser") || strings.Contains(formatted, "secret-checkout") {
		t.Fatalf("FormatRunFeedbackBody leaked host filesystem path:\n%s", formatted)
	}
	noPubFormatted := FormatRunFeedbackBody(domain.Run{
		ID: "run-fmt-2", Mode: domain.RunModeChore, Status: domain.RunStatusSucceeded,
		Repo: "/home/privateuser/secret-checkout", Harness: "exec",
		CreatedAt: now, UpdatedAt: now,
	}, nil)
	if strings.Contains(noPubFormatted, "Repository") || strings.Contains(noPubFormatted, "privateuser") {
		t.Fatalf("expected host filesystem repo path to be omitted when no public slug exists:\n%s", noPubFormatted)
	}
}

func TestGitLocalFeedbackRelativeRepoIsolation(t *testing.T) {
	backstop := security.NewSecretBackstop()
	sharedRecDir := t.TempDir()
	repoA := t.TempDir()
	repoB := t.TempDir()
	sha := strings.Repeat("e", 40)
	localPub := &GitLocalPublisher{RecordsDir: sharedRecDir, Backstop: backstop}

	t.Chdir(repoA)
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: ".", TargetKind: "pr", PRNumber: 1, Body: "repo-a comment"}); err != nil {
		t.Fatalf("repoA comment failed: %v", err)
	}
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo: ".", CommitSHA: sha, State: domain.CommitStatusSuccess, Context: "oap/verify", Description: "repo-a ok",
	}); err != nil {
		t.Fatalf("repoA status failed: %v", err)
	}

	t.Chdir(repoB)
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: ".", TargetKind: "pr", PRNumber: 1, Body: "repo-b comment"}); err != nil {
		t.Fatalf("repoB comment failed: %v", err)
	}
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo: ".", CommitSHA: sha, State: domain.CommitStatusFailure, Context: "oap/verify", Description: "repo-b fail",
	}); err != nil {
		t.Fatalf("repoB status failed: %v", err)
	}

	entries, err := os.ReadDir(sharedRecDir)
	if err != nil {
		t.Fatal(err)
	}
	var comments, statuses int
	for _, e := range entries {
		switch {
		case strings.HasPrefix(e.Name(), "comment-") && strings.HasSuffix(e.Name(), ".json"):
			comments++
		case strings.HasPrefix(e.Name(), "status-") && strings.HasSuffix(e.Name(), ".json"):
			statuses++
		}
	}
	if comments != 2 || statuses != 2 {
		t.Fatalf("expected 2 comment files and 2 status files across distinct cwd '.' repos, got comments=%d statuses=%d", comments, statuses)
	}

	// Relative CI workspace directories containing '@' (e.g. "checkout@2") are local paths, NOT SCP remotes,
	// whereas Git SCP remotes with or without username (e.g. "forge:acme/service.git") ARE remotes.
	if IsRemoteURLOrSCP("checkout@2") || IsRemoteURLOrSCP("dir/checkout@2") || IsRemoteURLOrSCP("./forge:repo") || IsRemoteURLOrSCP("ext::sh -c id") || IsRemoteURLOrSCP(`C:\repo`) ||
		!IsRemoteURLOrSCP("git@github.com:org/repo.git") || !IsRemoteURLOrSCP("forge:acme/service.git") || !IsRemoteURLOrSCP("https://github.com/org/repo.git") {
		t.Fatal("IsRemoteURLOrSCP misclassified local path or URL/SCP remote")
	}
	// Verify username-less SCP remote ("forge:acme/service.git") resolves identically across working directories.
	scpRecDir := t.TempDir()
	scpPub := &GitLocalPublisher{RecordsDir: scpRecDir, Backstop: backstop}
	t.Chdir(repoA)
	if err := scpPub.Comment(context.Background(), CommentRequest{Repo: repoA, Remote: "forge:acme/service.git", TargetKind: "pr", PRNumber: 3, Body: "scp 1"}); err != nil {
		t.Fatalf("scp comment 1 failed: %v", err)
	}
	t.Chdir(repoB)
	if err := scpPub.Comment(context.Background(), CommentRequest{Repo: repoA, Remote: "forge:acme/service.git", TargetKind: "pr", PRNumber: 3, Body: "scp 2"}); err != nil {
		t.Fatalf("scp comment 2 failed: %v", err)
	}
	scpEntries, err := os.ReadDir(scpRecDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(scpEntries) != 1 {
		t.Fatalf("expected username-less SCP remote to produce 1 stable record across cwds, got %d", len(scpEntries))
	}
	// Do NOT create checkout@2 directories on disk (simulating post-cleanup CI workspaces).
	t.Chdir(repoA)
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: "checkout@2", TargetKind: "pr", PRNumber: 2, Body: "repoA checkout@2"}); err != nil {
		t.Fatalf("repoA checkout@2 comment failed: %v", err)
	}
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo: "checkout@2", CommitSHA: sha, State: domain.CommitStatusSuccess, Context: "oap/verify", Description: "repoA post-cleanup",
	}); err != nil {
		t.Fatalf("repoA checkout@2 status failed: %v", err)
	}
	t.Chdir(repoB)
	if err := localPub.Comment(context.Background(), CommentRequest{Repo: "checkout@2", TargetKind: "pr", PRNumber: 2, Body: "repoB checkout@2"}); err != nil {
		t.Fatalf("repoB checkout@2 comment failed: %v", err)
	}
	if err := localPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo: "checkout@2", CommitSHA: sha, State: domain.CommitStatusFailure, Context: "oap/verify", Description: "repoB post-cleanup",
	}); err != nil {
		t.Fatalf("repoB checkout@2 status failed: %v", err)
	}
	entries2, err := os.ReadDir(sharedRecDir)
	if err != nil {
		t.Fatal(err)
	}
	var comments2, statuses2 int
	for _, e := range entries2 {
		switch {
		case strings.HasPrefix(e.Name(), "comment-") && strings.HasSuffix(e.Name(), ".json"):
			comments2++
		case strings.HasPrefix(e.Name(), "status-") && strings.HasSuffix(e.Name(), ".json"):
			statuses2++
		}
	}
	if comments2 != 4 || statuses2 != 4 {
		t.Fatalf("expected 4 distinct comment files and 4 distinct status files (including removed checkout@2 dirs), got comments=%d statuses=%d", comments2, statuses2)
	}

	// Conflicting PRNumber and PRID fail closed on git-local (both dry-run and live).
	for _, dry := range []bool{true, false} {
		if _, err := ExecuteFeedback(context.Background(), FeedbackRequest{
			Poster:   localPub,
			Repo:     ".",
			PRNumber: 81,
			PRID:     "local-pr-82",
			Body:     "conflicting selectors",
			DryRun:   dry,
			Backstop: backstop,
		}); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for conflicting PRNumber=81 & PRID=local-pr-82 (dry=%v), got %v", dry, err)
		}
	}

	// CommandPublisher accepts slash-containing forge global PRIDs (e.g. GitLab GraphQL GID) during dry-run and live execution.
	cmdLog := filepath.Join(t.TempDir(), "cmd-gid.json")
	cmdScript := filepath.Join(t.TempDir(), "cmd-gid-plugin.py")
	if err := os.WriteFile(cmdScript, []byte("#!/usr/bin/env python3\nimport json, sys\nreq = json.loads(sys.stdin.read())\nwith open('"+cmdLog+"', 'w') as f: json.dump(req, f)\nprint(json.dumps({'protocol':'oap.plugin.v1','ok':True}))\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmdPub := &CommandPublisher{Command: []string{cmdScript}, Backstop: backstop}
	const gitlabGID = "gid://gitlab/MergeRequest/123"
	if res, err := ExecuteFeedback(context.Background(), FeedbackRequest{
		Poster:   cmdPub,
		Repo:     "acme/service",
		PRID:     gitlabGID,
		Body:     "gitlab gid comment",
		DryRun:   false,
		Backstop: backstop,
	}); err != nil || !res.CommentPosted || res.PRID != gitlabGID {
		t.Fatalf("expected CommandPublisher with GitLab GID PRID to succeed, res=%+v err=%v", res, err)
	}
	rawCmdReq, err := os.ReadFile(cmdLog)
	if err != nil || !strings.Contains(string(rawCmdReq), gitlabGID) {
		t.Fatalf("expected CommandPublisher plugin request to contain %s, err=%v raw=%s", gitlabGID, err, string(rawCmdReq))
	}

	// GitHubPublisher treats 201 Created with truncated response body as success for Comment and PostCommitStatus (avoiding duplicate retries).
	truncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id": 1`))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, herr := hj.Hijack(); herr == nil {
				_ = conn.Close()
			}
		}
	}))
	defer truncSrv.Close()
	truncPub := &GitHubPublisher{APIBaseURL: truncSrv.URL, Token: "tok-trunc", Backstop: backstop}
	if err := truncPub.Comment(context.Background(), CommentRequest{Repo: "acme/service", PRNumber: 1, Body: "created before drop"}); err != nil {
		t.Fatalf("expected truncated 201 Created comment response to succeed, got %v", err)
	}
	if err := truncPub.PostCommitStatus(context.Background(), CommitStatusRequest{
		Repo: "acme/service", CommitSHA: sha, State: domain.CommitStatusSuccess, Context: "oap/verify", Description: "ok",
	}); err != nil {
		t.Fatalf("expected truncated 201 Created commit status response to succeed, got %v", err)
	}
}
