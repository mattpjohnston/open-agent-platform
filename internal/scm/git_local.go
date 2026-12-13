package scm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// GitLocalPublisher publishes branches and PR metadata to a local git remote without network calls.
type GitLocalPublisher struct {
	RecordsDir string
	Backstop   *security.SecretBackstop
	mu         sync.Mutex
	nextPRNum  int
}

var _ Publisher = (*GitLocalPublisher)(nil)

// Name returns "git-local".
func (p *GitLocalPublisher) Name() string {
	return "git-local"
}

// FetchMirror clones a clean detached host mirror workspace from a local repository or remote.
func (p *GitLocalPublisher) FetchMirror(ctx context.Context, req FetchMirrorRequest) (*MirrorWorkspace, error) {
	src := strings.TrimSpace(req.Remote)
	if src == "" {
		src = strings.TrimSpace(req.Repo)
	}
	if err := validateRemoteTarget(src); err != nil {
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
		tmp, err := os.MkdirTemp("", "oap-scm-mirror-")
		if err != nil {
			return nil, security.InvalidInputError("cannot create mirror workspace")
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

	args := []string{"clone", "--no-local", "-q"}
	if req.BaseRef != "" {
		args = append(args, "--branch", req.BaseRef)
	}
	args = append(args, src, destDir)
	if _, err := runIsolatedGitCmd(ctx, "", nil, args...); err != nil {
		return nil, security.UpstreamFailedError("failed to clone local git mirror")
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
		Remote:     src,
		BaseBranch: baseBranch,
		cleanupDir: createdTemp,
	}, nil
}

// PushBranch pushes the mirror HEAD commit to req.Branch on the configured local remote.
func (p *GitLocalPublisher) PushBranch(ctx context.Context, req PushBranchRequest) (PushResult, error) {
	if strings.TrimSpace(req.WorkDir) == "" {
		return PushResult{}, security.InvalidInputError("push work_dir must not be empty")
	}
	if err := validateRemoteTarget(req.Remote); err != nil {
		return PushResult{}, err
	}
	if err := validateRefName(req.Branch); err != nil {
		return PushResult{}, err
	}
	if _, err := runIsolatedGitCmd(ctx, req.WorkDir, nil, "push", "--no-verify", "-q", req.Remote, "HEAD:refs/heads/"+req.Branch); err != nil {
		return PushResult{}, security.UpstreamFailedError("failed to push branch to local remote")
	}
	sha, err := headCommitSHA(ctx, req.WorkDir)
	if err != nil {
		return PushResult{}, err
	}
	return PushResult{
		Remote:    req.Remote,
		Branch:    req.Branch,
		CommitSHA: sha,
	}, nil
}

// OpenPR validates PR metadata with SecretBackstop and records a local PR proposal JSON artifact.
func (p *GitLocalPublisher) OpenPR(_ context.Context, req OpenPRRequest) (PRResult, error) {
	if err := validateRefName(req.HeadBranch); err != nil {
		return PRResult{}, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return PRResult{}, err
	}
	if strings.TrimSpace(req.Title) == "" {
		return PRResult{}, security.InvalidInputError("pr title must not be empty")
	}
	backstop := p.effectiveBackstop()
	for _, s := range []string{req.Repo, req.Remote, req.HeadBranch, req.BaseBranch, req.Title, req.Body} {
		if err := backstop.Check([]byte(s)); err != nil {
			return PRResult{}, err
		}
	}

	p.mu.Lock()
	p.nextPRNum++
	num := p.nextPRNum
	p.mu.Unlock()

	id := fmt.Sprintf("local-pr-%d", num)
	res := PRResult{
		ID:         id,
		Number:     num,
		URL:        fmt.Sprintf("local://pr/%d", num),
		Draft:      req.Draft,
		HeadBranch: req.HeadBranch,
		BaseBranch: req.BaseBranch,
	}

	if dir := strings.TrimSpace(p.RecordsDir); dir != "" {
		if err := p.writeRecord(dir, id+".json", res, backstop); err != nil {
			return PRResult{}, err
		}
	}
	return res, nil
}

// Comment validates the comment body and PRID with SecretBackstop/path rules and stores a local comment record when configured.
func (p *GitLocalPublisher) Comment(_ context.Context, req CommentRequest) error {
	if strings.TrimSpace(req.Body) == "" {
		return security.InvalidInputError("comment body must not be empty")
	}
	if err := p.effectiveBackstop().Check([]byte(req.Body)); err != nil {
		return err
	}
	var cleanID string
	if req.PRID != "" {
		cleanID = strings.TrimSpace(req.PRID)
		if cleanID == "" || cleanID == "." || cleanID == ".." || strings.ContainsAny(cleanID, "/\\") || hasASCIIControl(cleanID) {
			return security.PathDeniedError("invalid local pr_id for comment")
		}
	}
	if dir := strings.TrimSpace(p.RecordsDir); dir != "" {
		name := fmt.Sprintf("comment-%d.json", req.PRNumber)
		if cleanID != "" {
			name = "comment-" + cleanID + ".json"
		}
		return p.writeRecord(dir, name, req, p.effectiveBackstop())
	}
	return nil
}

func (p *GitLocalPublisher) effectiveBackstop() *security.SecretBackstop {
	if p != nil && p.Backstop != nil {
		return p.Backstop
	}
	return security.NewSecretBackstop()
}

func (p *GitLocalPublisher) writeRecord(dir, fileName string, payload any, backstop *security.SecretBackstop) error {
	cleanName := filepath.Base(fileName)
	if cleanName == "." || cleanName == ".." || strings.Contains(cleanName, "/") || strings.ContainsRune(cleanName, '\\') {
		return security.PathDeniedError("invalid local pr record filename")
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return security.InvalidInputError("cannot encode local pr record")
	}
	if err := backstop.Check(raw); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return security.InvalidInputError("cannot prepare local pr records directory")
	}
	if err := os.WriteFile(filepath.Join(dir, cleanName), append(raw, '\n'), 0o600); err != nil {
		return security.InvalidInputError("cannot write local pr record")
	}
	return nil
}
