// Package scm implements pluggable host-side SCM publishers (git-local, GitHub/GHES,
// and oap.plugin.v1 command plugins) and the split-credential publish pipeline.
package scm

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"os/exec"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// FetchMirrorRequest configures creation of a clean host-side workspace mirror.
type FetchMirrorRequest struct {
	Repo    string `json:"repo,omitempty"`
	Remote  string `json:"remote,omitempty"`
	BaseRef string `json:"base_ref,omitempty"`
	DestDir string `json:"dest_dir,omitempty"`
}

// MirrorWorkspace holds an isolated host checkout used for patch application and verify.
type MirrorWorkspace struct {
	Dir        string
	Remote     string
	BaseBranch string
	cleanupDir string
}

// Cleanup removes any temporary host mirror directory created during FetchMirror.
func (w *MirrorWorkspace) Cleanup() error {
	if w == nil || w.cleanupDir == "" {
		return nil
	}
	dir := w.cleanupDir
	w.cleanupDir = ""
	return os.RemoveAll(dir)
}

// PushBranchRequest identifies a verified branch push using host credentials.
type PushBranchRequest struct {
	WorkDir       string `json:"work_dir"`
	Remote        string `json:"remote"`
	Branch        string `json:"branch"`
	BaseBranch    string `json:"base_branch,omitempty"`
	CommitMessage string `json:"commit_message,omitempty"`
}

// PushResult describes the pushed commit and branch reference.
type PushResult struct {
	Remote    string `json:"remote"`
	Branch    string `json:"branch"`
	CommitSHA string `json:"commit_sha"`
}

// OpenPRRequest describes pull/merge request metadata sent to the host SCM.
type OpenPRRequest struct {
	Repo       string `json:"repo,omitempty"`
	Remote     string `json:"remote,omitempty"`
	HeadBranch string `json:"head_branch"`
	BaseBranch string `json:"base_branch"`
	Title      string `json:"title"`
	Body       string `json:"body,omitempty"`
	Draft      bool   `json:"draft"`
}

// PRResult describes a created or proposed pull request.
type PRResult struct {
	ID         string `json:"id"`
	Number     int    `json:"number,omitempty"`
	URL        string `json:"url"`
	Draft      bool   `json:"draft"`
	HeadBranch string `json:"head_branch"`
	BaseBranch string `json:"base_branch"`
	HeadSHA    string `json:"head_sha,omitempty"`
	BaseSHA    string `json:"base_sha,omitempty"`
}

// CommentRequest posts a follow-up comment on an existing pull request.
type CommentRequest struct {
	Repo     string `json:"repo,omitempty"`
	Remote   string `json:"remote,omitempty"`
	PRNumber int    `json:"pr_number,omitempty"`
	PRID     string `json:"pr_id,omitempty"`
	Body     string `json:"body"`
}

// RemoteBranchState reports the observed remote branch tip commit SHA during crash recovery.
type RemoteBranchState struct {
	Exists    bool   `json:"exists"`
	CommitSHA string `json:"commit_sha,omitempty"`
}

// BranchPairState reports both base and head branch tips observed in a single remote ref query.
type BranchPairState struct {
	Base RemoteBranchState `json:"base"`
	Head RemoteBranchState `json:"head"`
}

// BranchPairInspector is optionally implemented by reconcilers that can inspect both base and
// head branches in a single remote ref snapshot to avoid races between sequential checks.
type BranchPairInspector interface {
	InspectBranches(ctx context.Context, req PushBranchRequest) (BranchPairState, error)
}

// PublisherReconciler is optionally implemented by publishers that can inspect observed remote
// branch and PR state before repeating external side effects after a crash.
type PublisherReconciler interface {
	InspectBranch(ctx context.Context, req PushBranchRequest) (RemoteBranchState, error)
	FindOpenPR(ctx context.Context, req OpenPRRequest) (PRResult, bool, error)
}

// Publisher abstracts host-only git mirrors, branch pushes, PR creation, and comments.
type Publisher interface {
	Name() string
	FetchMirror(ctx context.Context, req FetchMirrorRequest) (*MirrorWorkspace, error)
	PushBranch(ctx context.Context, req PushBranchRequest) (PushResult, error)
	OpenPR(ctx context.Context, req OpenPRRequest) (PRResult, error)
	Comment(ctx context.Context, req CommentRequest) error
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateRefName(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || trimmed != ref || hasASCIIControl(trimmed) {
		return security.InvalidInputError("git ref must not be empty or contain control characters")
	}
	if strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, ".") {
		return security.InvalidInputError("git ref uses forbidden prefix or suffix")
	}
	if strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") || strings.Contains(trimmed, "@{") || strings.HasSuffix(trimmed, ".lock") {
		return security.InvalidInputError("git ref contains unsafe sequence")
	}
	if strings.ContainsAny(trimmed, " ~^:?*[\\") {
		return security.InvalidInputError("git ref contains unsafe character")
	}
	return nil
}

func validateRemoteTarget(remote string) error {
	trimmed := strings.TrimSpace(remote)
	if trimmed == "" || trimmed != remote || hasASCIIControl(trimmed) {
		return security.InvalidInputError("git remote must not be empty or contain control characters")
	}
	if strings.HasPrefix(trimmed, "-") {
		return security.InvalidInputError("git remote must not start with option hyphen")
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme == "" {
			return security.InvalidInputError("invalid git remote URL")
		}
		if u.User != nil {
			return security.AuthDeniedError("git remote URL must not embed credentials")
		}
		switch u.Scheme {
		case "https", "http", "ssh":
			if u.Host == "" {
				return security.InvalidInputError("invalid git remote URL")
			}
		case "file":
			if u.Path == "" {
				return security.InvalidInputError("invalid file git remote URL")
			}
		default:
			return security.InvalidInputError("unsupported git remote scheme")
		}
		return nil
	}
	// Reject SCP-style ssh remotes embedding passwords (user:pass@host:repo.git) and
	// Git external remote-helper specs (<helper>::<arg>) before url-free fallback.
	if atIdx := strings.IndexByte(trimmed, '@'); atIdx >= 0 {
		colonIdx := strings.IndexByte(trimmed, ':')
		slashIdx := strings.IndexByte(trimmed, '/')
		if colonIdx >= 0 && colonIdx < atIdx && (slashIdx < 0 || atIdx < slashIdx) {
			return security.AuthDeniedError("git remote must not embed credentials")
		}
	}
	if !strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "./") && !strings.HasPrefix(trimmed, "../") {
		if helperIdx := strings.Index(trimmed, "::"); helperIdx >= 0 {
			slashIdx := strings.IndexByte(trimmed, '/')
			if slashIdx < 0 || helperIdx < slashIdx {
				return security.InvalidInputError("git remote must not invoke external remote helper")
			}
		}
	}
	return nil
}

func validateGitHubRepoSlug(repo string) (string, string, error) {
	trimmed := strings.TrimSpace(repo)
	if trimmed == "" || hasASCIIControl(trimmed) || strings.Contains(trimmed, "..") {
		return "", "", security.InvalidInputError("github repo slug is invalid")
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", security.InvalidInputError("github repo slug must match owner/repo")
	}
	for _, seg := range parts {
		if strings.HasPrefix(seg, "-") || strings.HasPrefix(seg, ".") {
			return "", "", security.InvalidInputError("github repo segment is invalid")
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			isOK := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-'
			if !isOK {
				return "", "", security.InvalidInputError("github repo contains invalid characters")
			}
		}
	}
	return parts[0], parts[1], nil
}

func isolatedGitEnv(extraEnv []string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	return append(env, extraEnv...)
}

func runIsolatedGitCmd(ctx context.Context, dir string, extraEnv []string, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "credential.helper=", "-c", "protocol.ext.allow=never"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...) //nolint:gosec // explicit isolated git invocation on host side (2026-12-11)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = isolatedGitEnv(extraEnv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), err
}

func detectHeadBranch(ctx context.Context, dir string) string {
	out, err := runIsolatedGitCmd(ctx, dir, nil, "symbolic-ref", "-q", "HEAD")
	if err != nil {
		return "main"
	}
	ref := strings.TrimSpace(string(out))
	if branch, ok := strings.CutPrefix(ref, "refs/heads/"); ok && branch != "" {
		return branch
	}
	return "main"
}

func headCommitSHA(ctx context.Context, dir string) (string, error) {
	out, err := runIsolatedGitCmd(ctx, dir, nil, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return "", security.UpstreamFailedError("cannot inspect mirror HEAD commit")
	}
	return strings.TrimSpace(string(out)), nil
}
