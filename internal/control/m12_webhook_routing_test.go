package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const testDeclarativeWebhookYAML = `rules:
  - id: issues-triage
    event: issues
    actions: [opened, labeled]
    repos: [mattpjohnston/open-agent-platform]
    allowed_author_associations: [OWNER, MEMBER, COLLABORATOR]
    labels: [oap-fix]
    mode: chore
    profile: triage
    harness: exec
    repo_template: /srv/repos/{{repo_name}}
    prompt_template: "Issue #{{number}} ({{action}}/{{label}}) by {{sender}}: {{title}} -- {{body}}"
    command: ["/bin/sh", "-c", "echo issue-ok"]
    worker_labels:
      tier: chore

  - id: comment-oap
    event: issue_comment
    actions: [created]
    repos: [mattpjohnston/open-agent-platform]
    allowed_senders: [mattpjohnston, mona-cat_octo]
    command_prefix: /oap
    allowed_commands: [fix, review]
    mode: craft
    profile: steward
    harness: exec
    prompt_template: "Run /oap {{command}} {{command_args}} on {{repo}}#{{number}} by {{sender}}"
    command: ["/bin/sh", "-c", "echo comment-ok"]

  - id: pr-review
    event: pull_request_review_comment
    actions: [created]
    repos: [mattpjohnston/open-agent-platform]
    allowed_author_associations: [OWNER, MEMBER]
    command_prefix: /oap
    allowed_commands: [address]
    mode: chore
    profile: reviewer
    harness: exec
    prompt_template: "Review {{path}}@{{commit_id}} on #{{number}}: {{command_args}}"
    command: ["/bin/sh", "-c", "echo review-ok"]
`

func TestParseAndLoadGitHubWebhookPolicyStrictYAML(t *testing.T) {
	t.Parallel()
	backstop := security.NewSecretBackstop()

	pol, err := control.ParseGitHubWebhookPolicy([]byte(testDeclarativeWebhookYAML), backstop)
	if err != nil {
		t.Fatalf("expected valid YAML policy to parse, got %v", err)
	}
	if len(pol.Rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(pol.Rules))
	}

	// Reject unknown fields, YAML merge keys, aliases, null fields, multi-doc YAML, empty config, and secrets.
	badYAMLs := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: "   \n"},
		{name: "empty rules", raw: "rules: []\n"},
		{name: "unknown top-level field", raw: testDeclarativeWebhookYAML + "\nextra_field: true\n"},
		{name: "unknown rule field", raw: strings.Replace(testDeclarativeWebhookYAML, "profile: triage", "profile: triage\n    bogus: 1", 1)},
		{name: "yaml merge key", raw: "defaults: &def\n  mode: chore\nrules:\n  - <<: *def\n    id: r1\n"},
		{name: "yaml alias rejected", raw: "rules:\n  - id: r1\n    event: issues\n    actions: &acts [opened]\n    repos: [o/r]\n    allowed_author_associations: [OWNER]\n    prompt_template: hi\n    command: [true]\n  - id: r2\n    event: issues\n    actions: *acts\n    repos: [o/r]\n    allowed_author_associations: [OWNER]\n    prompt_template: hi\n    command: [true]\n"},
		{name: "null scalar value", raw: "rules:\n  - id: r1\n    event: issues\n    actions: [opened]\n    repos: [o/r]\n    allowed_author_associations: [OWNER]\n    profile: null\n    prompt_template: hi\n    command: [true]\n"},
		{name: "multi-document yaml", raw: testDeclarativeWebhookYAML + "\n---\nrules: []\n"},
		{name: "empty worker_label value", raw: "rules:\n  - id: r1\n    event: issues\n    actions: [opened]\n    repos: [o/r]\n    allowed_author_associations: [OWNER]\n    worker_labels:\n      tier: \"\"\n    prompt_template: hi\n    command: [true]\n"},
		{name: "explicit empty allowed_senders", raw: "rules:\n  - id: r1\n    event: issues\n    actions: [opened]\n    repos: [o/r]\n    allowed_senders: []\n    allowed_author_associations: [OWNER]\n    prompt_template: hi\n    command: [true]\n"},
		{name: "explicit empty allowed_author_associations", raw: "rules:\n  - id: r1\n    event: issues\n    actions: [opened]\n    repos: [o/r]\n    allowed_senders: [alice]\n    allowed_author_associations: []\n    prompt_template: hi\n    command: [true]\n"},
		{name: "explicit empty labels", raw: "rules:\n  - id: r1\n    event: issues\n    actions: [opened]\n    repos: [o/r]\n    allowed_author_associations: [OWNER]\n    labels: []\n    prompt_template: hi\n    command: [true]\n"},
		{name: "explicit empty allowed_commands", raw: "rules:\n  - id: r1\n    event: issue_comment\n    actions: [created]\n    repos: [o/r]\n    allowed_author_associations: [OWNER]\n    command_prefix: /oap\n    allowed_commands: []\n    prompt_template: hi\n    command: [true]\n"},
		{name: "secret in yaml", raw: strings.Replace(testDeclarativeWebhookYAML, "echo issue-ok", "echo "+synthControlSecret(t, "ghp_"), 1)},
	}
	for _, tc := range badYAMLs {
		t.Run(tc.name, func(t *testing.T) {
			if _, perr := control.ParseGitHubWebhookPolicy([]byte(tc.raw), backstop); perr == nil {
				t.Fatalf("expected %q YAML to fail closed", tc.name)
			}
		})
	}

	// LoadGitHubWebhookPolicy loads regular file and rejects symlink escape.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "webhooks.yaml")
	if err := os.WriteFile(cfgPath, []byte(testDeclarativeWebhookYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := control.LoadGitHubWebhookPolicy(cfgPath, backstop); err != nil {
		t.Fatalf("LoadGitHubWebhookPolicy valid file failed: %v", err)
	}
	otherDir := t.TempDir()
	outsideFile := filepath.Join(otherDir, "outside.yaml")
	if err := os.WriteFile(outsideFile, []byte(testDeclarativeWebhookYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "escape.yaml")
	if err := os.Symlink(outsideFile, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := control.LoadGitHubWebhookPolicy(symPath, backstop); !errors.Is(err, security.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for symlink webhook config, got %v", err)
	}

	// NewServer fails closed if GitHubWebhookPolicy is set without GitHubWebhookSecret.
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := control.NewServer(control.ServerConfig{
		Store:               st,
		GitHubWebhookPolicy: pol,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected NewServer to require GitHubWebhookSecret when policy is set, got %v", err)
	}
}

func TestDeclarativeGitHubWebhookRoutingHTTPAndDedup(t *testing.T) {
	t.Parallel()

	backstop := security.NewSecretBackstop()
	pol, err := control.ParseGitHubWebhookPolicy([]byte(testDeclarativeWebhookYAML), backstop)
	if err != nil {
		t.Fatal(err)
	}

	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, backstop)
	if err != nil {
		t.Fatal(err)
	}

	ghSecret := synthControlSecret(t, "oapgh_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:               st,
		AuthToken:           synthControlSecret(t, "oapop_"),
		WorkerAuthToken:     synthControlSecret(t, "oapwrk_"),
		GitHubWebhookSecret: ghSecret,
		GitHubWebhookPolicy: pol,
		Backstop:            backstop,
		AuditLog:            auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	sendWH := func(event, delivery string, body []byte, sigOverride string) (int, []byte) {
		t.Helper()
		req, rerr := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/github", bytes.NewReader(body))
		if rerr != nil {
			t.Fatal(rerr)
		}
		sig := sigOverride
		if sig == "" {
			sig = signHex(ghSecret, body, true)
		}
		if sig != "OMIT" {
			req.Header.Set("X-Hub-Signature-256", sig)
		}
		if event != "" {
			req.Header.Set("X-GitHub-Event", event)
		}
		if delivery != "" {
			req.Header.Set("X-GitHub-Delivery", delivery)
		}
		resp, derr := ts.Client().Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// 1. Bad/missing signature -> 401.
	issueBody := []byte(`{"action":"labeled","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"label":{"name":"oap-fix"},"issue":{"number":81,"title":"Webhook routing","body":"Implement M12","author_association":"OWNER","user":{"login":"mattpjohnston"},"labels":[{"name":"oap-fix"}]}}`)
	if code, _ := sendWH("issues", "deliv-bad-sig", issueBody, "sha256=0000"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad signature, got %d", code)
	}
	if code, _ := sendWH("issues", "deliv-no-sig", issueBody, "OMIT"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing signature, got %d", code)
	}

	// 2. Missing X-GitHub-Delivery -> 400.
	if code, _ := sendWH("issues", "", issueBody, ""); code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing X-GitHub-Delivery, got %d", code)
	}

	// 3. Legacy custom JSON trigger payload is DENIED fail-closed when declarative policy is configured!
	legacyBody := []byte(`{"repo":"mattpjohnston/open-agent-platform","command":["echo","pwn"]}`)
	if code, _ := sendWH("", "deliv-legacy", legacyBody, ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 rejecting legacy webhook payload under declarative policy, got %d", code)
	}

	// 4. Secret embedded in webhook body -> 403 secret_detected.
	secretBody := []byte(`{"action":"opened","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":82,"title":"Leak","body":"` + synthControlSecret(t, "ghp_") + `","author_association":"OWNER","labels":[{"name":"oap-fix"}]}}`)
	if code, raw := sendWH("issues", "deliv-secret", secretBody, ""); code != http.StatusForbidden || !strings.Contains(string(raw), "secret_detected") {
		t.Fatalf("expected 403 secret_detected, got %d (%s)", code, raw)
	}

	// 5. Valid `issues` labeled delivery -> 202 Accepted with rendered repo, prompt, mode, profile, labels!
	code, raw := sendWH("issues", "deliv-issue-1", issueBody, "")
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid labeled issue, got %d (%s)", code, raw)
	}
	var whResp struct {
		DeliveryID string       `json:"delivery_id"`
		RuleID     string       `json:"rule_id"`
		Event      string       `json:"event"`
		Action     string       `json:"action"`
		Runs       []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(raw, &whResp); err != nil || len(whResp.Runs) != 1 || whResp.RuleID != "issues-triage" {
		t.Fatalf("unexpected issue webhook response: %s (err=%v)", raw, err)
	}
	if whResp.Runs[0].Repo != "/srv/repos/open-agent-platform" || whResp.Runs[0].Mode != domain.RunModeChore || whResp.Runs[0].Labels["webhook_profile"] != "triage" {
		t.Fatalf("unexpected enqueued run metadata: %+v", whResp.Runs[0])
	}

	// 6. Deduplication:
	//   a) Exact retry (same delivery ID + same body) -> 409 Conflict.
	if code, _ := sendWH("issues", "deliv-issue-1", issueBody, ""); code != http.StatusConflict {
		t.Fatalf("expected 409 on exact duplicate delivery, got %d", code)
	}
	//   b) Same delivery ID + DIFFERENT body -> 409 Conflict.
	issueBody2 := bytes.Replace(issueBody, []byte("Implement M12"), []byte("Different body"), 1)
	if code, _ := sendWH("issues", "deliv-issue-1", issueBody2, ""); code != http.StatusConflict {
		t.Fatalf("expected 409 on reused X-GitHub-Delivery with modified body, got %d", code)
	}
	//   c) DIFFERENT delivery ID + SAME body (header-swapped replay attack) -> 409 Conflict.
	if code, _ := sendWH("issues", "deliv-issue-forged-new-id", issueBody, ""); code != http.StatusConflict {
		t.Fatalf("expected 409 on replayed body with different X-GitHub-Delivery, got %d", code)
	}

	// 7. Valid `issue_comment` with `/oap fix` -> 202 Craft Mode; unauthorized/non-prefix/sender-mismatch -> 403!
	commentBody := []byte(`{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":81,"title":"Webhook routing"},"comment":{"body":"/oap fix add z3 proofs","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`)
	code, raw = sendWH("issue_comment", "deliv-comment-1", commentBody, "")
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid /oap issue_comment, got %d (%s)", code, raw)
	}
	var commResp struct {
		RuleID string       `json:"rule_id"`
		Runs   []domain.Run `json:"runs"`
	}
	_ = json.Unmarshal(raw, &commResp)
	if commResp.RuleID != "comment-oap" || len(commResp.Runs) != 1 || commResp.Runs[0].Mode != domain.RunModeCraft || commResp.Runs[0].Labels["webhook_command"] != "fix" {
		t.Fatalf("unexpected comment webhook response: %s", raw)
	}

	// 7b. Enterprise Managed User (EMU) login containing underscore shortcode passes end-to-end HTTP routing.
	emuCommentBody := []byte(`{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mona-cat_octo"},"issue":{"number":81,"title":"Webhook routing"},"comment":{"body":"/oap review emu account","author_association":"MEMBER","user":{"login":"mona-cat_octo"}}}`)
	if code, emuRaw := sendWH("issue_comment", "deliv-comment-emu-1", emuCommentBody, ""); code != http.StatusAccepted || !strings.Contains(string(emuRaw), `"rule_id":"comment-oap"`) {
		t.Fatalf("expected 202 for valid EMU /oap issue_comment, got %d (%s)", code, emuRaw)
	}

	// Negative authorization matrix: ALL must return 403 and spawn ZERO runs.
	denyCases := []struct {
		name  string
		event string
		body  string
	}{
		{
			name:  "unsupported event push",
			event: "push",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"}}`,
		},
		{
			name:  "unlisted repo",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"evil/other-repo"},"sender":{"login":"mattpjohnston"},"issue":{"number":1,"title":"t"},"comment":{"body":"/oap fix","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "unauthorized sender",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"outsider"},"issue":{"number":1,"title":"t"},"comment":{"body":"/oap fix","author_association":"OWNER","user":{"login":"outsider"}}}`,
		},
		{
			name:  "untrusted association NONE",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":1,"title":"t"},"comment":{"body":"/oap fix","author_association":"NONE","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "untrusted association FIRST_TIME_CONTRIBUTOR",
			event: "issues",
			body:  `{"action":"opened","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"newbie"},"issue":{"number":2,"title":"t","body":"b","author_association":"FIRST_TIME_CONTRIBUTOR","user":{"login":"newbie"},"labels":[{"name":"oap-fix"}]}}`,
		},
		{
			name:  "missing author_association",
			event: "issues",
			body:  `{"action":"opened","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":2,"title":"t","body":"b","user":{"login":"mattpjohnston"},"labels":[{"name":"oap-fix"}]}}`,
		},
		{
			name:  "missing /oap prefix",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":1,"title":"t"},"comment":{"body":"looks good to me","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "disallowed subcommand",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":1,"title":"t"},"comment":{"body":"/oap deploy prod","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "sender and comment author mismatch on created",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":1,"title":"t"},"comment":{"body":"/oap fix","author_association":"OWNER","user":{"login":"spoofed"}}}`,
		},
		{
			name:  "labeled by different sender cannot borrow author association",
			event: "issues",
			body:  `{"action":"labeled","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"other-labeler"},"label":{"name":"oap-fix"},"issue":{"number":81,"title":"Issue","body":"Body","author_association":"OWNER","user":{"login":"mattpjohnston"},"labels":[{"name":"oap-fix"}]}}`,
		},
		{
			name:  "review comment path traversal",
			event: "pull_request_review_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"pull_request":{"number":9,"title":"PR"},"comment":{"body":"/oap address fix","author_association":"OWNER","path":"../../etc/passwd","commit_id":"` + strings.Repeat("a", 40) + `","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "comment payload mislabeled as issues event",
			event: "issues",
			body:  `{"action":"opened","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":81,"title":"Issue","body":"Body","author_association":"OWNER","user":{"login":"mattpjohnston"},"labels":[{"name":"oap-fix"}]},"comment":{"body":"edited comment","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "issue_comment payload with unexpected top-level pull_request",
			event: "issue_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":81,"title":"Issue"},"pull_request":{"number":81,"title":"PR"},"comment":{"body":"/oap fix","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`,
		},
		{
			name:  "pull_request_review_comment payload with unexpected top-level issue",
			event: "pull_request_review_comment",
			body:  `{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":9,"title":"Issue"},"pull_request":{"number":9,"title":"PR"},"comment":{"body":"/oap address fix","author_association":"OWNER","path":"a.go","commit_id":"` + strings.Repeat("a", 40) + `","user":{"login":"mattpjohnston"}}}`,
		},
	}
	for i, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			deliv := "deliv-deny-" + string(rune('a'+i))
			if code, rawResp := sendWH(tc.event, deliv, []byte(tc.body), ""); code != http.StatusForbidden {
				t.Fatalf("%s: expected 403 Forbidden, got %d (%s)", tc.name, code, rawResp)
			}
		})
	}

	// 8. Valid `pull_request_review_comment` -> 202 Accepted + concurrent duplicate race -> strictly 1 succeeds!
	commitSHA := strings.Repeat("01234567", 5)
	reviewBody := []byte(`{"action":"created","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"pull_request":{"number":99,"title":"Add routing"},"comment":{"body":"/oap address check nil err","author_association":"MEMBER","path":"internal/control/server.go","commit_id":"` + commitSHA + `","user":{"login":"mattpjohnston"}}}`)
	var (
		wg        sync.WaitGroup
		acceptedN atomic.Int32
		conflictN atomic.Int32
		startCh   = make(chan struct{})
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			c, _ := sendWH("pull_request_review_comment", "deliv-race-review-1", reviewBody, "")
			switch c {
			case http.StatusAccepted:
				acceptedN.Add(1)
			case http.StatusConflict:
				conflictN.Add(1)
			default:
				t.Errorf("unexpected race status code %d", c)
			}
		}()
	}
	close(startCh)
	wg.Wait()
	if acceptedN.Load() != 1 || conflictN.Load() != 7 {
		t.Fatalf("expected strictly 1 accepted and 7 conflict under concurrent replay, got accepted=%d conflict=%d",
			acceptedN.Load(), conflictN.Load())
	}

	// Verify strictly 4 runs total persisted (1 issues, 2 issue_comment incl. EMU, 1 pull_request_review_comment).
	allRuns, err := st.ListRuns(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(allRuns) != 4 {
		t.Fatalf("expected strictly 4 authorized runs persisted, got %d", len(allRuns))
	}

	// Verify audit log contains allow & deny records without leaking webhook secret.
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditRaw), ghSecret) || !strings.Contains(string(auditRaw), "control.webhook.trigger") || !strings.Contains(string(auditRaw), "control.webhook.deny") {
		t.Fatalf("unexpected audit log contents (secret leaked or missing entries)")
	}
}

func TestDeclarativeWebhookMultilinePromptExecutesOnWorker(t *testing.T) {
	t.Parallel()
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cleanRepo := initTempGitRepo(t, false)
	// Multiline YAML block scalar template combined with a multiline GitHub issue body
	// must render into a single-line OAP_PROMPT accepted by sandbox runners on a live worker.
	multilineYAML := `rules:
  - id: multiline-issue
    event: issues
    actions: [opened]
    repos: [mattpjohnston/open-agent-platform]
    allowed_author_associations: [OWNER]
    mode: chore
    harness: exec
    repo_template: "` + cleanRepo + `"
    prompt_template: |
      Handle issue #{{number}}
      Title: {{title}}
      Body: {{body}}
    command: ["/bin/sh", "-c", "test -n \"$OAP_PROMPT\" && printf '%s\\n' \"$OAP_PROMPT\" > prompt_seen.txt"]
`
	pol, err := control.ParseGitHubWebhookPolicy([]byte(multilineYAML), backstop)
	if err != nil {
		t.Fatalf("ParseGitHubWebhookPolicy failed: %v", err)
	}

	ghSecret := synthControlSecret(t, "oapghm_")
	authTok := synthControlSecret(t, "oapopm_")
	workerTok := synthControlSecret(t, "oapwrkm_")
	srv, err := control.NewServer(control.ServerConfig{
		Store:               st,
		AuthToken:           authTok,
		WorkerAuthToken:     workerTok,
		GitHubWebhookSecret: ghSecret,
		GitHubWebhookPolicy: pol,
		Backstop:            backstop,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	workerCtx, workerCancel := context.WithCancel(context.Background())
	worker, err := control.NewWorker(control.WorkerConfig{
		ID:                "worker-m12-multiline",
		ServerURL:         ts.URL,
		AuthToken:         workerTok,
		MaxConcurrent:     1,
		HeartbeatInterval: 200 * time.Millisecond,
		Executor:          &control.LocalSandboxExecutor{WorkRoot: t.TempDir(), AllowAnyRepo: true, Runner: &sandbox.DirectRunner{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	workerDone := make(chan error, 1)
	go func() {
		workerDone <- worker.Start(workerCtx)
	}()
	defer func() {
		workerCancel()
		if werr := <-workerDone; werr != nil {
			t.Errorf("worker exited with error: %v", werr)
		}
	}()

	issueBody := []byte(`{"action":"opened","repository":{"full_name":"mattpjohnston/open-agent-platform"},"sender":{"login":"mattpjohnston"},"issue":{"number":81,"title":"Multiline\ntitle","body":"First line\nSecond line\r\nThird line","author_association":"OWNER","user":{"login":"mattpjohnston"}}}`)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/api/v1/webhooks/github", bytes.NewReader(issueBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Hub-Signature-256", signHex(ghSecret, issueBody, true))
	req.Header.Set("X-GitHub-Event", "issues")
	req.Header.Set("X-GitHub-Delivery", "deliv-multiline-exec-1")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rawResp, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 webhook, got %d (%s)", resp.StatusCode, rawResp)
	}
	var out struct {
		Runs []domain.Run `json:"runs"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil || len(out.Runs) != 1 {
		t.Fatalf("unexpected webhook response: %s (err=%v)", rawResp, err)
	}
	runID := out.Runs[0].ID

	deadline := time.Now().Add(10 * time.Second)
	var finalRun domain.Run
	for time.Now().Before(deadline) {
		r, found, gerr := st.GetRun(context.Background(), runID)
		if gerr != nil {
			t.Fatal(gerr)
		}
		if found && r.Status.IsTerminal() {
			finalRun = r
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalRun.Status != domain.RunStatusSucceeded {
		t.Fatalf("expected multiline webhook run to succeed on worker, got status=%s summary=%q", finalRun.Status, finalRun.Summary)
	}
	diff, hasDiff, err := st.GetDiff(context.Background(), runID)
	if err != nil || !hasDiff || !strings.Contains(string(diff), "First line Second line Third line") {
		t.Fatalf("expected worker diff to capture single-line normalized OAP_PROMPT, hasDiff=%v err=%v diff=%s", hasDiff, err, string(diff))
	}
}
