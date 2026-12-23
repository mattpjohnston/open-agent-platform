package scm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultGitHubAPIURL     = "https://api.github.com"
	maxGitHubAPIResponseLen = 2 << 20
)

// GitHubPublisher publishes branches, Draft PRs, and comments against GitHub.com or GHES
// while isolating tokens exclusively inside host-only ephemeral GIT_ASKPASS helpers.
type GitHubPublisher struct {
	APIBaseURL    string
	Token         string
	TokenProvider func(ctx context.Context) (string, error)
	DefaultRepo   string
	GitRemoteBase string
	Client        *http.Client
	Backstop      *security.SecretBackstop
}

func (g *GitHubPublisher) resolveToken(ctx context.Context) (string, error) {
	if g == nil {
		return "", nil
	}
	if g.TokenProvider != nil {
		tok, err := g.TokenProvider(ctx)
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimSpace(tok)
		if trimmed == "" {
			return "", security.AuthDeniedError("github token provider returned empty token")
		}
		return trimmed, nil
	}
	return strings.TrimSpace(g.Token), nil
}

var (
	_ Publisher           = (*GitHubPublisher)(nil)
	_ PublisherReconciler = (*GitHubPublisher)(nil)
	_ BranchPairInspector = (*GitHubPublisher)(nil)
	_ StatusPoster        = (*GitHubPublisher)(nil)
)

// Name returns "github".
func (g *GitHubPublisher) Name() string {
	return "github"
}

// FetchMirror clones a clean host-side checkout from GitHub/GHES or a configured local remote.
func (g *GitHubPublisher) FetchMirror(ctx context.Context, req FetchMirrorRequest) (*MirrorWorkspace, error) {
	remote, err := g.resolveRemote(req.Repo, req.Remote)
	if err != nil {
		return nil, err
	}
	if req.BaseRef != "" {
		if err := validateRefName(req.BaseRef); err != nil {
			return nil, err
		}
	}

	destDir := strings.TrimSpace(req.DestDir)
	createdTemp := ""
	if destDir == "" {
		tmp, err := os.MkdirTemp("", "oap-gh-mirror-")
		if err != nil {
			return nil, security.InvalidInputError("cannot create github mirror workspace")
		}
		createdTemp = tmp
		destDir = filepath.Join(tmp, "work")
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr && createdTemp != "" {
			_ = os.RemoveAll(createdTemp)
		}
	}()

	args := []string{"clone", "-q"}
	if req.BaseRef != "" {
		args = append(args, "--branch", req.BaseRef)
	}
	args = append(args, remote, destDir)

	if err := g.runGitWithHostAskpass(ctx, "", remote, args...); err != nil {
		return nil, security.UpstreamFailedError("failed to clone repository mirror")
	}
	if ref := strings.TrimSpace(req.BaseRef); ref != "" {
		// git clone --branch accepts tags; require HEAD to stay attached to refs/heads/<ref>.
		symOut, serr := runIsolatedGitCmd(ctx, destDir, nil, "symbolic-ref", "-q", "HEAD")
		if serr != nil || strings.TrimSpace(string(symOut)) != "refs/heads/"+ref {
			return nil, security.GateBlockedError("base ref is not a branch")
		}
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(destDir); err != nil {
		return nil, err
	}
	if err := sandbox.VerifyCleanWorkspaceTree(destDir); err != nil {
		return nil, err
	}

	baseBranch := strings.TrimSpace(req.BaseRef)
	if baseBranch == "" {
		baseBranch = detectHeadBranch(ctx, destDir)
	}
	_, _ = runIsolatedGitCmd(ctx, destDir, nil, "config", "user.name", "oap")
	_, _ = runIsolatedGitCmd(ctx, destDir, nil, "config", "user.email", "oap@local")

	cleanupOnErr = false
	return &MirrorWorkspace{
		Dir:        destDir,
		Remote:     remote,
		BaseBranch: baseBranch,
		cleanupDir: createdTemp,
	}, nil
}

// PushBranch pushes the verified commit to req.Branch using host-only credentials.
func (g *GitHubPublisher) PushBranch(ctx context.Context, req PushBranchRequest) (PushResult, error) {
	if strings.TrimSpace(req.WorkDir) == "" {
		return PushResult{}, security.InvalidInputError("push work_dir must not be empty")
	}
	if err := validateRemoteTarget(req.Remote); err != nil {
		return PushResult{}, err
	}
	if err := validateRefName(req.Branch); err != nil {
		return PushResult{}, err
	}
	if base := strings.TrimSpace(req.BaseBranch); base != "" && strings.TrimSpace(req.Branch) == base {
		return PushResult{}, security.InvalidInputError("head branch must not equal base branch")
	}
	sha, err := headCommitSHA(ctx, req.WorkDir)
	if err != nil {
		return PushResult{}, err
	}
	// Push HEAD (never a raw SHA refspec, which Git resolves against refs/tags/<sha> first)
	// while capturing the commit SHA before push so post-push rev-parse failures cannot lose it.
	if err := g.runGitWithHostAskpass(ctx, req.WorkDir, req.Remote, "push", "--no-verify", "-q", req.Remote, "HEAD:refs/heads/"+req.Branch); err != nil {
		return PushResult{}, security.UpstreamFailedError("failed to push branch to remote")
	}
	return PushResult{
		Remote:    req.Remote,
		Branch:    req.Branch,
		CommitSHA: sha,
	}, nil
}

// OpenPR creates a pull request via the GitHub/GHES REST API after scanning text for secrets.
func (g *GitHubPublisher) OpenPR(ctx context.Context, req OpenPRRequest) (PRResult, error) {
	owner, repoName, err := validateGitHubRepoSlug(g.pickRepo(req.Repo))
	if err != nil {
		return PRResult{}, err
	}
	if err := validateRefName(req.HeadBranch); err != nil {
		return PRResult{}, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return PRResult{}, err
	}
	if strings.TrimSpace(req.Title) == "" {
		return PRResult{}, security.InvalidInputError("pr title must not be empty")
	}
	backstop := g.effectiveBackstop()
	for _, s := range []string{req.Title, req.Body, req.HeadBranch, req.BaseBranch} {
		if err := backstop.Check([]byte(s)); err != nil {
			return PRResult{}, err
		}
	}

	payload := struct {
		Title string `json:"title"`
		Body  string `json:"body"`
		Head  string `json:"head"`
		Base  string `json:"base"`
		Draft bool   `json:"draft"`
	}{
		Title: req.Title,
		Body:  req.Body,
		Head:  req.HeadBranch,
		Base:  req.BaseBranch,
		Draft: req.Draft,
	}

	var apiResp struct {
		ID      int64  `json:"id"`
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		Draft   bool   `json:"draft"`
		Head    struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	endpointPath := fmt.Sprintf("/repos/%s/%s/pulls", owner, repoName)
	if err := g.postJSON(ctx, endpointPath, payload, &apiResp); err != nil {
		return PRResult{}, err
	}
	if err := backstop.Check([]byte(apiResp.HTMLURL)); err != nil {
		return PRResult{}, err
	}

	return PRResult{
		ID:         fmt.Sprintf("%d", apiResp.Number),
		Number:     apiResp.Number,
		URL:        apiResp.HTMLURL,
		Draft:      apiResp.Draft,
		HeadBranch: req.HeadBranch,
		BaseBranch: req.BaseBranch,
		HeadSHA:    strings.TrimSpace(apiResp.Head.SHA),
		BaseSHA:    strings.TrimSpace(apiResp.Base.SHA),
	}, nil
}

// Comment posts an issue/PR comment via the GitHub/GHES REST API after SecretBackstop checks.
func (g *GitHubPublisher) Comment(ctx context.Context, req CommentRequest) error {
	owner, repoName, err := validateGitHubRepoSlug(g.pickRepo(req.Repo))
	if err != nil {
		return err
	}
	if req.PRNumber <= 0 {
		return security.InvalidInputError("pr_number must be positive for github comments")
	}
	if strings.TrimSpace(req.Body) == "" {
		return security.InvalidInputError("comment body must not be empty")
	}
	if err := g.effectiveBackstop().Check([]byte(req.Body)); err != nil {
		return err
	}

	payload := struct {
		Body string `json:"body"`
	}{Body: req.Body}
	endpointPath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", owner, repoName, req.PRNumber)
	return g.postJSON(ctx, endpointPath, payload, nil)
}

// PostCommitStatus creates a GitHub/GHES commit status via the REST API after SecretBackstop checks.
func (g *GitHubPublisher) PostCommitStatus(ctx context.Context, req CommitStatusRequest) error {
	req.Repo = g.pickRepo(req.Repo)
	clean, owner, repoName, err := validateCommitStatusRequest(req, true, g.effectiveBackstop())
	if err != nil {
		return err
	}
	payload := struct {
		State       string `json:"state"`
		Context     string `json:"context"`
		Description string `json:"description,omitempty"`
		TargetURL   string `json:"target_url,omitempty"`
	}{
		State:       string(clean.State),
		Context:     clean.Context,
		Description: clean.Description,
		TargetURL:   clean.TargetURL,
	}
	endpointPath := fmt.Sprintf("/repos/%s/%s/statuses/%s", owner, repoName, clean.CommitSHA)
	return g.postJSON(ctx, endpointPath, payload, nil)
}

// InspectBranch observes refs/heads/<branch> on the remote via host-only GIT_ASKPASS ls-remote.
func (g *GitHubPublisher) InspectBranch(ctx context.Context, req PushBranchRequest) (RemoteBranchState, error) {
	if err := validateRemoteTarget(req.Remote); err != nil {
		return RemoteBranchState{}, err
	}
	if err := validateRefName(req.Branch); err != nil {
		return RemoteBranchState{}, err
	}
	out, err := g.runGitWithHostAskpassOutput(ctx, req.WorkDir, req.Remote, "ls-remote", "--heads", req.Remote, "refs/heads/"+req.Branch)
	if err != nil {
		return RemoteBranchState{}, security.UpstreamFailedError("failed to inspect remote branch state")
	}
	return parseLsRemoteBranch(out, req.Branch), nil
}

// InspectBranches observes refs/heads/<base_branch> and refs/heads/<branch> in one host-only GIT_ASKPASS ls-remote call.
func (g *GitHubPublisher) InspectBranches(ctx context.Context, req PushBranchRequest) (BranchPairState, error) {
	if err := validateRemoteTarget(req.Remote); err != nil {
		return BranchPairState{}, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return BranchPairState{}, err
	}
	if err := validateRefName(req.Branch); err != nil {
		return BranchPairState{}, err
	}
	out, err := g.runGitWithHostAskpassOutput(ctx, req.WorkDir, req.Remote, "ls-remote", "--heads", req.Remote, "refs/heads/"+req.BaseBranch, "refs/heads/"+req.Branch)
	if err != nil {
		return BranchPairState{}, security.UpstreamFailedError("failed to inspect remote branch pair state")
	}
	return BranchPairState{
		Base: parseLsRemoteBranch(out, req.BaseBranch),
		Head: parseLsRemoteBranch(out, req.Branch),
	}, nil
}

// FindOpenPR queries GitHub/GHES for an existing open pull request matching head and base branches.
func (g *GitHubPublisher) FindOpenPR(ctx context.Context, req OpenPRRequest) (PRResult, bool, error) {
	owner, repoName, err := validateGitHubRepoSlug(g.pickRepo(req.Repo))
	if err != nil {
		return PRResult{}, false, err
	}
	if err := validateRefName(req.HeadBranch); err != nil {
		return PRResult{}, false, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return PRResult{}, false, err
	}
	q := url.Values{}
	q.Set("head", owner+":"+req.HeadBranch)
	q.Set("base", req.BaseBranch)
	q.Set("state", "open")
	endpointPath := fmt.Sprintf("/repos/%s/%s/pulls?%s", owner, repoName, q.Encode())

	var apiResp []struct {
		ID      int64  `json:"id"`
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		Draft   bool   `json:"draft"`
		Head    struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	if err := g.doJSON(ctx, http.MethodGet, endpointPath, nil, &apiResp); err != nil {
		return PRResult{}, false, err
	}
	if len(apiResp) == 0 {
		return PRResult{}, false, nil
	}
	backstop := g.effectiveBackstop()
	if err := backstop.Check([]byte(apiResp[0].HTMLURL)); err != nil {
		return PRResult{}, false, err
	}
	return PRResult{
		ID:         fmt.Sprintf("%d", apiResp[0].Number),
		Number:     apiResp[0].Number,
		URL:        apiResp[0].HTMLURL,
		Draft:      apiResp[0].Draft,
		HeadBranch: req.HeadBranch,
		BaseBranch: req.BaseBranch,
		HeadSHA:    strings.TrimSpace(apiResp[0].Head.SHA),
		BaseSHA:    strings.TrimSpace(apiResp[0].Base.SHA),
	}, true, nil
}

func (g *GitHubPublisher) pickRepo(repo string) string {
	if strings.TrimSpace(repo) != "" {
		return strings.TrimSpace(repo)
	}
	if g != nil {
		return strings.TrimSpace(g.DefaultRepo)
	}
	return ""
}

func (g *GitHubPublisher) resolveRemote(repo, remote string) (string, error) {
	if r := strings.TrimSpace(remote); r != "" {
		if err := validateRemoteTarget(r); err != nil {
			return "", err
		}
		return r, nil
	}
	slug := g.pickRepo(repo)
	owner, repoName, err := validateGitHubRepoSlug(slug)
	if err != nil {
		return "", err
	}
	base := ""
	if g != nil {
		base = strings.TrimRight(strings.TrimSpace(g.GitRemoteBase), "/")
	}
	if base == "" {
		base = "https://github.com"
	}
	candidate := fmt.Sprintf("%s/%s/%s.git", base, owner, repoName)
	if err := validateRemoteTarget(candidate); err != nil {
		return "", err
	}
	return candidate, nil
}

func (g *GitHubPublisher) runGitWithHostAskpass(ctx context.Context, dir, remote string, args ...string) error {
	_, err := g.runGitWithHostAskpassOutput(ctx, dir, remote, args...)
	return err
}

func (g *GitHubPublisher) runGitWithHostAskpassOutput(ctx context.Context, dir, remote string, args ...string) ([]byte, error) {
	var extraEnv []string
	gitArgs := append([]string{"-c", "http.followRedirects=false"}, args...)
	lowerRemote := strings.ToLower(remote)
	if strings.HasPrefix(lowerRemote, "https://") || strings.HasPrefix(lowerRemote, "http://") {
		token, err := g.resolveToken(ctx)
		if err != nil {
			return nil, err
		}
		if token != "" {
			if strings.HasPrefix(lowerRemote, "http://") && !isLoopbackHTTPURL(remote) {
				return nil, security.AuthDeniedError("refusing credential injection over non-loopback http remote")
			}
			askDir, err := os.MkdirTemp("", "oap-askpass-")
			if err != nil {
				return nil, security.InvalidInputError("cannot create askpass helper directory")
			}
			defer func() { _ = os.RemoveAll(askDir) }()
			scriptPath := filepath.Join(askDir, "askpass.sh")
			const scriptBody = "#!/bin/sh\ncase \"$1\" in\n  *Username*|*username*) printf '%s\\n' \"x-access-token\" ;;\n  *) printf '%s\\n' \"$OAP_GIT_ASKPASS_TOKEN\" ;;\nesac\n"
			if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o700); err != nil { //nolint:gosec // owner-only temporary GIT_ASKPASS helper script (2026-12-11)
				return nil, security.InvalidInputError("cannot write askpass helper")
			}
			extraEnv = []string{
				"GIT_ASKPASS=" + scriptPath,
				"GIT_ASKPASS_REQUIRE=force",
				"OAP_GIT_ASKPASS_TOKEN=" + token,
			}
		}
	}
	return runIsolatedGitCmd(ctx, dir, extraEnv, gitArgs...)
}

func (g *GitHubPublisher) postJSON(ctx context.Context, relPath string, reqBody, out any) error {
	return g.doJSON(ctx, http.MethodPost, relPath, reqBody, out)
}

// ValidateGitHubAPIBaseURL validates and normalizes a GitHub or GHES REST API base URL.
// An empty value defaults to https://api.github.com.
func ValidateGitHubAPIBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	rawBase := defaultGitHubAPIURL
	if trimmed != "" {
		rawBase = strings.TrimRight(trimmed, "/")
		if rawBase == "" {
			return "", security.InvalidInputError("invalid github api_base_url")
		}
	}
	if hasASCIIControl(rawBase) {
		return "", security.InvalidInputError("invalid github api_base_url")
	}
	parsedBase, err := url.Parse(rawBase)
	if err != nil || parsedBase.Scheme == "" || parsedBase.Host == "" {
		return "", security.InvalidInputError("invalid github api_base_url")
	}
	if parsedBase.User != nil {
		return "", security.AuthDeniedError("github api_base_url must not contain userinfo")
	}
	if parsedBase.RawQuery != "" || parsedBase.Fragment != "" {
		return "", security.InvalidInputError("github api_base_url must not include query or fragment")
	}
	if parsedBase.Scheme != "https" && (parsedBase.Scheme != "http" || !isLoopbackHost(parsedBase.Hostname())) {
		return "", security.AuthDeniedError("github api_base_url requires https outside loopback tests")
	}
	return rawBase, nil
}

func (g *GitHubPublisher) doJSON(ctx context.Context, method, relPath string, reqBody, out any) error {
	rawInput := ""
	if g != nil {
		rawInput = g.APIBaseURL
	}
	rawBase, err := ValidateGitHubAPIBaseURL(rawInput)
	if err != nil {
		return err
	}

	var bodyReader io.Reader
	if reqBody != nil {
		rawJSON, merr := json.Marshal(reqBody)
		if merr != nil {
			return security.InvalidInputError("cannot marshal github api payload")
		}
		bodyReader = bytes.NewReader(rawJSON)
	}

	targetURL := rawBase + relPath
	httpReq, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return security.InvalidInputError("cannot construct github api request")
	}
	httpReq.Header.Set("Accept", "application/vnd.github+json")
	if reqBody != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	httpReq.Header.Set("User-Agent", "oap-scm")
	tok, err := g.resolveToken(ctx)
	if err != nil {
		return err
	}
	if tok != "" {
		httpReq.Header.Set("Authorization", "Bearer "+tok)
	}

	refuseRedirect := func(*http.Request, []*http.Request) error {
		// Refuse 3xx redirects so https->http or cross-host responses cannot leak Bearer credentials.
		return http.ErrUseLastResponse
	}
	client := http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: refuseRedirect,
	}
	if g != nil && g.Client != nil {
		client = *g.Client
		if client.CheckRedirect == nil {
			client.CheckRedirect = refuseRedirect
		}
	}
	resp, err := client.Do(httpReq) //nolint:gosec // intentional outbound request to host-configured GitHub API URL (2026-12-11)
	if err != nil {
		return security.UpstreamFailedError("github api request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGitHubAPIResponseLen))
		return security.UpstreamFailedError("github api returned non-success status")
	}
	if out == nil {
		// Mutation endpoints that ignore the response body (e.g. comments and commit statuses)
		// succeed once a 2xx status is received; drain best-effort so a late connection drop
		// does not report a false failure that induces duplicate retries.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGitHubAPIResponseLen))
		return nil
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubAPIResponseLen+1))
	if err != nil {
		return security.UpstreamFailedError("failed reading github api response")
	}
	if len(respBytes) > maxGitHubAPIResponseLen {
		return security.UpstreamFailedError("github api response exceeded size limit")
	}
	if len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return security.UpstreamFailedError("github api returned malformed json")
		}
	}
	return nil
}

func (g *GitHubPublisher) effectiveBackstop() *security.SecretBackstop {
	if g != nil && g.Backstop != nil {
		return g.Backstop
	}
	return security.NewSecretBackstop()
}

func isLoopbackHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}
