package scm

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func synthTestToken(t *testing.T, prefix string, n int) string {
	t.Helper()
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	limit := big.NewInt(int64(len(chars)))
	for i := range buf {
		idx, err := rand.Int(rand.Reader, limit)
		if err != nil {
			t.Fatal(err)
		}
		buf[i] = chars[idx.Int64()]
	}
	return prefix + string(buf)
}

func initSeededOriginRepo(t *testing.T) (bareRemote string) {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "seed")
	bare := filepath.Join(root, "origin.git")

	if _, err := runIsolatedGitCmd(context.Background(), "", nil, "init", "-q", "-b", "main", work); err != nil {
		t.Fatalf("git init seed failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(work, "internal", "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "internal", "app", "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("# seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(context.Background(), work, nil, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(context.Background(), work, nil, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-q", "-m", "init"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(context.Background(), "", nil, "clone", "--bare", "-q", work, bare); err != nil {
		t.Fatalf("git clone --bare failed: %v", err)
	}
	return bare
}

func runPublisherContract(t *testing.T, name string, pub Publisher, repo, remote string) {
	t.Helper()
	ctx := context.Background()
	if pub.Name() != name {
		t.Fatalf("expected Name()=%q, got %q", name, pub.Name())
	}

	// Validation rejects option-injection refs and embedded URL credentials.
	if err := validateRefName("-bad-branch"); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput on leading hyphen ref, got %v", err)
	}
	if err := validateRemoteTarget("https://user:pass@github.com/a/b.git"); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on userinfo remote URL, got %v", err)
	}

	mirror, err := pub.FetchMirror(ctx, FetchMirrorRequest{
		Repo:    repo,
		Remote:  remote,
		BaseRef: "main",
	})
	if err != nil {
		t.Fatalf("%s: FetchMirror failed: %v", name, err)
	}
	defer func() { _ = mirror.Cleanup() }()

	if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "checkout", "-q", "-B", "oap/contract-branch"); err != nil {
		t.Fatalf("%s: checkout failed: %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(mirror.Dir, "internal", "app", "app.go"), []byte("package app\nfunc Hello() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, mirror.Dir, nil, "-c", "user.name=oap", "-c", "user.email=oap@local", "commit", "-q", "-m", "contract change"); err != nil {
		t.Fatal(err)
	}

	pushRes, err := pub.PushBranch(ctx, PushBranchRequest{
		WorkDir:    mirror.Dir,
		Remote:     mirror.Remote,
		Branch:     "oap/contract-branch",
		BaseBranch: mirror.BaseBranch,
	})
	if err != nil {
		t.Fatalf("%s: PushBranch failed: %v", name, err)
	}
	if pushRes.Branch != "oap/contract-branch" || strings.TrimSpace(pushRes.CommitSHA) == "" {
		t.Fatalf("%s: unexpected PushResult: %+v", name, pushRes)
	}

	prRes, err := pub.OpenPR(ctx, OpenPRRequest{
		Repo:       repo,
		Remote:     mirror.Remote,
		HeadBranch: "oap/contract-branch",
		BaseBranch: "main",
		Title:      "contract pr title",
		Body:       "contract pr body",
		Draft:      true,
	})
	if err != nil {
		t.Fatalf("%s: OpenPR failed: %v", name, err)
	}
	if !prRes.Draft || prRes.URL == "" || prRes.HeadBranch != "oap/contract-branch" {
		t.Fatalf("%s: unexpected PRResult: %+v", name, prRes)
	}

	if err := pub.Comment(ctx, CommentRequest{
		Repo:     repo,
		Remote:   mirror.Remote,
		PRNumber: prRes.Number,
		PRID:     prRes.ID,
		Body:     "verification green",
	}); err != nil {
		t.Fatalf("%s: Comment failed: %v", name, err)
	}

	// SecretBackstop blocks secrets in PR metadata & comments before reaching SCM.
	tok := synthTestToken(t, "ghp_", 32)
	if _, err := pub.OpenPR(ctx, OpenPRRequest{
		Repo:       repo,
		Remote:     mirror.Remote,
		HeadBranch: "oap/contract-branch",
		BaseBranch: "main",
		Title:      "leak " + tok,
		Draft:      true,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("%s: expected ErrSecretDetected in OpenPR title, got %v", name, err)
	}
	if err := pub.Comment(ctx, CommentRequest{
		Repo:     repo,
		Remote:   mirror.Remote,
		PRNumber: prRes.Number,
		PRID:     prRes.ID,
		Body:     "token=" + tok,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("%s: expected ErrSecretDetected in Comment body, got %v", name, err)
	}
}

func TestPublisherContractSuite(t *testing.T) {
	t.Run("git-local", func(t *testing.T) {
		bare := initSeededOriginRepo(t)
		recDir := filepath.Join(t.TempDir(), "records")
		pub := &GitLocalPublisher{RecordsDir: recDir}
		runPublisherContract(t, "git-local", pub, bare, bare)

		if _, err := os.Stat(filepath.Join(recDir, "local-pr-1.json")); err != nil {
			t.Fatalf("expected persisted local PR record: %v", err)
		}
	})

	t.Run("github", func(t *testing.T) {
		bare := initSeededOriginRepo(t)
		tok := synthTestToken(t, "github_pat_", 32)

		var mu sync.Mutex
		var gotAuth, gotPath string
		var gotDraft bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotAuth = r.Header.Get("Authorization")
			gotPath = r.URL.Path
			mu.Unlock()

			switch r.URL.Path {
			case "/repos/mattpjohnston/open-agent-platform/pulls":
				var payload struct {
					Draft bool `json:"draft"`
				}
				_ = json.NewDecoder(r.Body).Decode(&payload)
				mu.Lock()
				gotDraft = payload.Draft
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":99,"number":42,"html_url":"https://github.com/mattpjohnston/open-agent-platform/pull/42","draft":true}`))
			case "/repos/mattpjohnston/open-agent-platform/issues/42/comments":
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":1}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		pub := &GitHubPublisher{
			APIBaseURL:  srv.URL,
			Token:       tok,
			DefaultRepo: "mattpjohnston/open-agent-platform",
		}
		runPublisherContract(t, "github", pub, "mattpjohnston/open-agent-platform", bare)

		mu.Lock()
		defer mu.Unlock()
		if gotAuth != "Bearer "+tok || !gotDraft || gotPath == "" {
			t.Fatalf("unexpected GitHub API interaction authOK=%v draft=%v path=%q", gotAuth == "Bearer "+tok, gotDraft, gotPath)
		}
	})

	t.Run("command-plugin", func(t *testing.T) {
		bare := initSeededOriginRepo(t)
		scriptPath := filepath.Join(t.TempDir(), "mock_scm_plugin.py")
		script := `#!/usr/bin/env python3
import json, os, subprocess, sys
req = json.load(sys.stdin)
op = req["op"]
if op == "fetch_mirror":
    dest = req["dest_dir"]
    subprocess.run(["git", "clone", "--no-local", "-q", req["remote"], dest], check=True)
    print(json.dumps({"protocol": "oap.plugin.v1", "work_dir": dest, "remote": req["remote"], "base_branch": "main"}))
elif op == "push_branch":
    wd = req["work_dir"]
    subprocess.run(["git", "push", "-q", req["remote"], f"HEAD:refs/heads/{req['branch']}"], cwd=wd, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=wd, text=True).strip()
    print(json.dumps({"protocol": "oap.plugin.v1", "remote": req["remote"], "branch": req["branch"], "commit_sha": sha}))
elif op == "open_pr":
    print(json.dumps({"protocol": "oap.plugin.v1", "id": "plug-7", "number": 7, "url": "local://plugin-pr/7", "draft": req.get("draft", True)}))
elif op == "comment":
    print(json.dumps({"protocol": "oap.plugin.v1"}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "error": "unknown op"}))
`
		if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil { //nolint:gosec // test fixture plugin script requires 0700 (2026-12-11)
			t.Fatal(err)
		}
		pub := &CommandPublisher{
			PublisherName: "mock-plugin",
			Command:       []string{"python3", scriptPath},
		}
		runPublisherContract(t, "mock-plugin", pub, bare, bare)
	})
}

func TestGitHubAskpassLoopbackAndHTTPSGuard(t *testing.T) {
	bare := initSeededOriginRepo(t)
	tok := synthTestToken(t, "ghs_", 28)

	// Refuses non-loopback plain HTTP remotes so credentials never traverse cleartext HTTP.
	pub := &GitHubPublisher{
		APIBaseURL: "https://api.github.com",
		Token:      tok,
	}
	err := pub.runGitWithHostAskpass(context.Background(), "", "http://git.example.com/org/repo.git", "status")
	if !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-loopback http git remote, got %v", err)
	}
	// Swap APIBaseURL to non-loopback http:// and verify blocked fail-closed without network request.
	pubHTTP := &GitHubPublisher{APIBaseURL: "http://api.example.com", Token: tok}
	errAPI := pubHTTP.postJSON(context.Background(), "/repos/o/r/pulls", map[string]any{}, nil)
	if !errors.Is(errAPI, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-loopback http APIBaseURL, got %v", errAPI)
	}

	// Verify GIT_ASKPASS sends Basic header over loopback HTTP challenge and leaves token absent from mirror git config.
	var mu sync.Mutex
	var sawAskpassAuth bool
	chalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || pass != tok {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if user == "x-access-token" && pass == tok {
			mu.Lock()
			sawAskpassAuth = true
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer chalSrv.Close()

	_ = pub.runGitWithHostAskpass(context.Background(), "", chalSrv.URL+"/org/repo.git", "ls-remote", chalSrv.URL+"/org/repo.git")
	mu.Lock()
	defer mu.Unlock()
	if !sawAskpassAuth {
		t.Fatal("expected GIT_ASKPASS to provide host token on loopback Basic auth challenge")
	}

	// Refuse 3xx HTTP redirects even when caller provides a custom Client with nil CheckRedirect.
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("redirect downgrade target must never be requested")
	}))
	defer plainTarget.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()
	pubRedir := &GitHubPublisher{APIBaseURL: redirSrv.URL, Token: tok, DefaultRepo: "mattpjohnston/open-agent-platform"}
	if err := pubRedir.postJSON(context.Background(), "/repos/o/r/pulls", map[string]any{}, nil); !errors.Is(err, security.ErrUpstreamFailed) {
		t.Fatalf("expected 3xx redirect refusal, got %v", err)
	}
	pubCustomRedir := &GitHubPublisher{APIBaseURL: redirSrv.URL, Token: tok, DefaultRepo: "mattpjohnston/open-agent-platform", Client: &http.Client{}}
	if err := pubCustomRedir.postJSON(context.Background(), "/repos/o/r/pulls", map[string]any{}, nil); !errors.Is(err, security.ErrUpstreamFailed) {
		t.Fatalf("expected 3xx redirect refusal with custom client, got %v", err)
	}
	// Git askpass helper refuses 3xx HTTP redirects via http.followRedirects=false.
	if err := pub.runGitWithHostAskpass(context.Background(), "", redirSrv.URL+"/org/repo.git", "ls-remote", redirSrv.URL+"/org/repo.git"); err == nil {
		t.Fatal("expected runGitWithHostAskpass to abort on HTTP redirect target")
	}

	// Case-insensitive scheme checks, hostless file:// URLs, SCP userinfo, and <helper>::<arg> refusal.
	if err := pub.runGitWithHostAskpass(context.Background(), "", "HTTP://git.example.com/org/repo.git", "status"); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on uppercase HTTP:// remote, got %v", err)
	}
	if err := validateRemoteTarget("file://" + bare); err != nil {
		t.Fatalf("expected hostless file:// remote URL to be allowed, got %v", err)
	}
	if err := validateRemoteTarget("user:" + synthTestToken(t, "", 8) + "@github.com:org/repo.git"); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on SCP userinfo remote, got %v", err)
	}
	if err := validateRemoteTarget("git@github.com:org/repo.git"); err != nil {
		t.Fatalf("expected valid SSH SCP remote without password to pass, got %v", err)
	}
	for _, helperRemote := range []string{"ftp::evil.example/repo", "dummyhelper::arg"} {
		if err := validateRemoteTarget(helperRemote); !errors.Is(err, security.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput for remote helper syntax %q, got %v", helperRemote, err)
		}
	}

	// Reject PRID traversal in GitLocalPublisher.Comment regardless of whether RecordsDir is configured.
	localPub := &GitLocalPublisher{RecordsDir: filepath.Join(t.TempDir(), "rec")}
	if err := localPub.Comment(context.Background(), CommentRequest{PRID: "../other", Body: "ok"}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for PRID traversal, got %v", err)
	}
	if err := (&GitLocalPublisher{}).Comment(context.Background(), CommentRequest{PRID: "../other", Body: "ok"}); !errors.Is(err, security.ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for PRID traversal even without RecordsDir, got %v", err)
	}

	// CommandPublisher rejects symlink work_dir (even with trailing / or /.) and validates remotes/secrets/env.
	symTarget := t.TempDir()
	for _, suffix := range []string{"", "/", "/."} {
		symScript := filepath.Join(t.TempDir(), "sym_plugin.py")
		symCode := fmt.Sprintf("#!/usr/bin/env python3\nimport json, os, sys\nreq = json.load(sys.stdin)\ndest = req[\"dest_dir\"]\nos.symlink(%q, dest)\nprint(json.dumps({\"protocol\": \"oap.plugin.v1\", \"work_dir\": dest + %q}))\n", symTarget, suffix)
		if err := os.WriteFile(symScript, []byte(symCode), 0o700); err != nil { //nolint:gosec // temp plugin script in test (2026-12-11)
			t.Fatal(err)
		}
		symPub := &CommandPublisher{Command: []string{"python3", symScript}}
		if _, err := symPub.FetchMirror(context.Background(), FetchMirrorRequest{Repo: "o/r"}); !errors.Is(err, security.ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape when plugin returns symlink work_dir with suffix %q, got %v", suffix, err)
		}
	}

	envScript := filepath.Join(t.TempDir(), "env_plugin.py")
	envCode := "#!/usr/bin/env python3\nimport json, os, sys\n_ = json.load(sys.stdin)\nif os.environ.get('OAP_TEST_ALLOWED') != 'yes' or os.environ.get('OAP_TEST_EXPLICIT') != 'v1' or 'OAP_TEST_UNRELATED' in os.environ or '' in os.environ:\n    print(json.dumps({'protocol': 'oap.plugin.v1', 'error': 'unexpected env'}))\nelse:\n    print(json.dumps({'protocol': 'oap.plugin.v1'}))\n"
	if err := os.WriteFile(envScript, []byte(envCode), 0o700); err != nil { //nolint:gosec // temp plugin env test script (2026-12-13)
		t.Fatal(err)
	}
	t.Setenv("OAP_TEST_ALLOWED", "yes")
	t.Setenv("OAP_TEST_UNRELATED", "secret_val")
	envPub := &CommandPublisher{
		Command: []string{"python3", envScript},
		PassEnv: []string{"OAP_TEST_ALLOWED"},
		Env:     []string{"=dropped_empty_key", "OAP_TEST_EXPLICIT=v1"},
	}
	if err := envPub.Comment(context.Background(), CommentRequest{PRID: "pr-1", Body: "ok"}); err != nil {
		t.Fatalf("expected selective PassEnv/Env in CommandPublisher, got %v", err)
	}

	cmdPub := &CommandPublisher{Command: []string{"true"}}
	credRemote := "https://user:" + synthTestToken(t, "", 8) + "@github.com/o/r.git"
	if _, err := cmdPub.PushBranch(context.Background(), PushBranchRequest{
		WorkDir: t.TempDir(),
		Remote:  credRemote,
		Branch:  "oap/test",
	}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected CommandPublisher.PushBranch to reject credentialed URL, got %v", err)
	}
	if _, err := cmdPub.PushBranch(context.Background(), PushBranchRequest{
		WorkDir:       t.TempDir(),
		Remote:        bare,
		Branch:        "oap/test",
		CommitMessage: "leak " + tok,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected CommandPublisher.PushBranch to scan commit message for secrets, got %v", err)
	}
	if _, err := cmdPub.FetchMirror(context.Background(), FetchMirrorRequest{
		Repo: "o/r-" + tok,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected CommandPublisher.FetchMirror to scan repo for secrets, got %v", err)
	}
	if _, err := cmdPub.OpenPR(context.Background(), OpenPRRequest{
		Repo:       "o/r",
		HeadBranch: "feat/" + tok,
		BaseBranch: "main",
		Title:      "valid",
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected CommandPublisher.OpenPR to scan HeadBranch for secrets, got %v", err)
	}
	_ = bare
}

func TestGitHubPublisherDynamicTokenProvider(t *testing.T) {
	var rotCounter atomic.Int32
	tok1 := synthTestToken(t, "ghs_", 24)
	tok2 := synthTestToken(t, "ghs_", 24)
	tok3 := synthTestToken(t, "ghs_", 24)
	tokens := []string{tok1, tok2, tok3}

	var mu sync.Mutex
	var gotAuths []string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		switch r.URL.Path {
		case "/repos/org/repo/pulls":
			_, _ = w.Write([]byte(`{"id":101,"number":7,"html_url":"https://github.com/org/repo/pull/7","draft":true}`))
		case "/repos/org/repo/issues/7/comments":
			_, _ = w.Write([]byte(`{"id":202}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	pub := &GitHubPublisher{
		APIBaseURL:  apiSrv.URL,
		DefaultRepo: "org/repo",
		Token:       "stale-static-token-must-not-be-used",
		TokenProvider: func(context.Context) (string, error) {
			idx := int(rotCounter.Add(1) - 1)
			if idx >= len(tokens) {
				idx = len(tokens) - 1
			}
			return tokens[idx], nil
		},
	}

	pr, err := pub.OpenPR(context.Background(), OpenPRRequest{
		Repo:       "org/repo",
		HeadBranch: "ws/test",
		BaseBranch: "main",
		Title:      "Test Draft PR",
		Draft:      true,
	})
	if err != nil {
		t.Fatalf("OpenPR: %v", err)
	}
	if err := pub.Comment(context.Background(), CommentRequest{Repo: "org/repo", PRID: pr.ID, PRNumber: pr.Number, Body: "verified"}); err != nil {
		t.Fatalf("Comment: %v", err)
	}

	mu.Lock()
	if len(gotAuths) != 2 || gotAuths[0] != "Bearer "+tok1 || gotAuths[1] != "Bearer "+tok2 {
		mu.Unlock()
		t.Fatalf("expected rotated Bearer tokens [%q, %q], got %v", tok1, tok2, gotAuths)
	}
	mu.Unlock()

	var askMu sync.Mutex
	var sawRotatedAskpass bool
	chalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if user == "x-access-token" && pass == tok3 {
			askMu.Lock()
			sawRotatedAskpass = true
			askMu.Unlock()
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer chalSrv.Close()

	_ = pub.runGitWithHostAskpass(context.Background(), "", chalSrv.URL+"/org/repo.git", "ls-remote", chalSrv.URL+"/org/repo.git")
	askMu.Lock()
	if !sawRotatedAskpass {
		askMu.Unlock()
		t.Fatal("expected GIT_ASKPASS to use dynamic third token on HTTP challenge")
	}
	askMu.Unlock()

	// Verify failing TokenProvider fails closed without falling back to static Token.
	failPub := &GitHubPublisher{
		APIBaseURL: apiSrv.URL,
		Token:      "stale-fallback",
		TokenProvider: func(context.Context) (string, error) {
			return "", security.AuthDeniedError("delegated token refresh failed")
		},
	}
	if err := failPub.Comment(context.Background(), CommentRequest{Repo: "org/repo", PRID: "7", PRNumber: 7, Body: "x"}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on failing TokenProvider, got %v", err)
	}
	emptyPub := &GitHubPublisher{
		APIBaseURL:    apiSrv.URL,
		Token:         "stale-fallback",
		TokenProvider: func(context.Context) (string, error) { return "   ", nil },
	}
	if err := emptyPub.Comment(context.Background(), CommentRequest{Repo: "org/repo", PRID: "7", PRNumber: 7, Body: "x"}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on empty dynamic token, got %v", err)
	}
}
