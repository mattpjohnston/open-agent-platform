package scm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultCommandPublisherTimeout = 2 * time.Minute
	maxCommandPublisherRespSize    = 8 << 20
)

// CommandPublisher delegates SCM operations to an external executable implementing domain.PluginProtocol ("oap.plugin.v1").
type CommandPublisher struct {
	PublisherName string
	Command       []string
	Env           []string
	PassEnv       []string
	Timeout       time.Duration
	Backstop      *security.SecretBackstop
}

var _ Publisher = (*CommandPublisher)(nil)

type publisherPluginRequest struct {
	Protocol      string `json:"protocol"`
	Op            string `json:"op"`
	Repo          string `json:"repo,omitempty"`
	Remote        string `json:"remote,omitempty"`
	BaseRef       string `json:"base_ref,omitempty"`
	DestDir       string `json:"dest_dir,omitempty"`
	WorkDir       string `json:"work_dir,omitempty"`
	Branch        string `json:"branch,omitempty"`
	HeadBranch    string `json:"head_branch,omitempty"`
	BaseBranch    string `json:"base_branch,omitempty"`
	CommitMessage string `json:"commit_message,omitempty"`
	Title         string `json:"title,omitempty"`
	Body          string `json:"body,omitempty"`
	Draft         bool   `json:"draft,omitempty"`
	TargetKind    string `json:"target_kind,omitempty"`
	PRNumber      int    `json:"pr_number,omitempty"`
	PRID          string `json:"pr_id,omitempty"`
}

type publisherPluginResponse struct {
	Protocol   string `json:"protocol"`
	WorkDir    string `json:"work_dir,omitempty"`
	Remote     string `json:"remote,omitempty"`
	BaseBranch string `json:"base_branch,omitempty"`
	Branch     string `json:"branch,omitempty"`
	CommitSHA  string `json:"commit_sha,omitempty"`
	ID         string `json:"id,omitempty"`
	Number     int    `json:"number,omitempty"`
	URL        string `json:"url,omitempty"`
	Draft      bool   `json:"draft,omitempty"`
	HeadSHA    string `json:"head_sha,omitempty"`
	BaseSHA    string `json:"base_sha,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Name returns the configured publisher name or "command".
func (c *CommandPublisher) Name() string {
	if c != nil && strings.TrimSpace(c.PublisherName) != "" {
		return strings.TrimSpace(c.PublisherName)
	}
	return "command"
}

// FetchMirror invokes the external publisher "fetch_mirror" op and verifies the workspace tree.
func (c *CommandPublisher) FetchMirror(ctx context.Context, req FetchMirrorRequest) (*MirrorWorkspace, error) {
	if req.Remote != "" {
		if err := validateRemoteTarget(req.Remote); err != nil {
			return nil, err
		}
	}
	if req.BaseRef != "" {
		if err := validateRefName(req.BaseRef); err != nil {
			return nil, err
		}
	}
	backstop := c.effectiveBackstop()
	for _, s := range []string{req.Repo, req.Remote, req.BaseRef} {
		if err := backstop.Check([]byte(s)); err != nil {
			return nil, err
		}
	}
	destDir := strings.TrimSpace(req.DestDir)
	createdTemp := ""
	if destDir == "" {
		tmp, err := os.MkdirTemp("", "oap-scm-cmd-")
		if err != nil {
			return nil, security.InvalidInputError("cannot create scm plugin workspace")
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

	resp, err := c.invoke(ctx, publisherPluginRequest{
		Op:      "fetch_mirror",
		Repo:    req.Repo,
		Remote:  req.Remote,
		BaseRef: req.BaseRef,
		DestDir: destDir,
	})
	if err != nil {
		return nil, err
	}
	workDir := strings.TrimSpace(resp.WorkDir)
	if workDir == "" {
		workDir = filepath.Clean(destDir)
	} else {
		workDir = filepath.Clean(workDir)
		if workDir != filepath.Clean(destDir) {
			return nil, security.PluginFailedError("scm plugin returned unexpected work_dir")
		}
	}
	if linfo, lerr := os.Lstat(workDir); lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
		return nil, security.SymlinkBlockedError("workspace_root_symlink")
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(workDir); err != nil {
		return nil, err
	}
	if err := sandbox.VerifyCleanWorkspaceTree(workDir); err != nil {
		return nil, err
	}
	if err := backstop.Check([]byte(resp.Remote)); err != nil {
		return nil, err
	}
	if err := backstop.Check([]byte(resp.BaseBranch)); err != nil {
		return nil, err
	}
	if resp.Remote != "" {
		if err := validateRemoteTarget(resp.Remote); err != nil {
			return nil, err
		}
	}
	baseBranch := strings.TrimSpace(resp.BaseBranch)
	if baseBranch == "" {
		baseBranch = strings.TrimSpace(req.BaseRef)
	}
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := validateRefName(baseBranch); err != nil {
		return nil, err
	}
	cleanupOnErr = false
	return &MirrorWorkspace{
		Dir:        workDir,
		Remote:     resp.Remote,
		BaseBranch: baseBranch,
		cleanupDir: createdTemp,
	}, nil
}

// PushBranch invokes the external publisher "push_branch" op.
func (c *CommandPublisher) PushBranch(ctx context.Context, req PushBranchRequest) (PushResult, error) {
	if strings.TrimSpace(req.WorkDir) == "" {
		return PushResult{}, security.InvalidInputError("push work_dir must not be empty")
	}
	if req.Remote != "" {
		if err := validateRemoteTarget(req.Remote); err != nil {
			return PushResult{}, err
		}
	}
	if err := validateRefName(req.Branch); err != nil {
		return PushResult{}, err
	}
	backstop := c.effectiveBackstop()
	for _, s := range []string{req.Remote, req.Branch, req.BaseBranch, req.CommitMessage} {
		if err := backstop.Check([]byte(s)); err != nil {
			return PushResult{}, err
		}
	}
	resp, err := c.invoke(ctx, publisherPluginRequest{
		Op:            "push_branch",
		WorkDir:       req.WorkDir,
		Remote:        req.Remote,
		Branch:        req.Branch,
		BaseBranch:    req.BaseBranch,
		CommitMessage: req.CommitMessage,
	})
	if err != nil {
		return PushResult{}, err
	}
	for _, s := range []string{resp.CommitSHA, resp.Branch, resp.Remote} {
		if err := backstop.Check([]byte(s)); err != nil {
			return PushResult{}, err
		}
	}
	branch := resp.Branch
	if branch == "" {
		branch = req.Branch
	}
	return PushResult{
		Remote:    resp.Remote,
		Branch:    branch,
		CommitSHA: resp.CommitSHA,
	}, nil
}

// OpenPR invokes the external publisher "open_pr" op after checking title/body/repo/remote secrets.
func (c *CommandPublisher) OpenPR(ctx context.Context, req OpenPRRequest) (PRResult, error) {
	if err := validateRefName(req.HeadBranch); err != nil {
		return PRResult{}, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return PRResult{}, err
	}
	if req.Remote != "" {
		if err := validateRemoteTarget(req.Remote); err != nil {
			return PRResult{}, err
		}
	}
	if strings.TrimSpace(req.Title) == "" {
		return PRResult{}, security.InvalidInputError("pr title must not be empty")
	}
	backstop := c.effectiveBackstop()
	for _, s := range []string{req.Repo, req.Remote, req.HeadBranch, req.BaseBranch, req.Title, req.Body} {
		if err := backstop.Check([]byte(s)); err != nil {
			return PRResult{}, err
		}
	}

	resp, err := c.invoke(ctx, publisherPluginRequest{
		Op:         "open_pr",
		Repo:       req.Repo,
		Remote:     req.Remote,
		HeadBranch: req.HeadBranch,
		BaseBranch: req.BaseBranch,
		Title:      req.Title,
		Body:       req.Body,
		Draft:      req.Draft,
	})
	if err != nil {
		return PRResult{}, err
	}
	for _, s := range []string{resp.ID, resp.URL, resp.HeadSHA, resp.BaseSHA} {
		if err := backstop.Check([]byte(s)); err != nil {
			return PRResult{}, err
		}
	}
	return PRResult{
		ID:         resp.ID,
		Number:     resp.Number,
		URL:        resp.URL,
		Draft:      resp.Draft,
		HeadBranch: req.HeadBranch,
		BaseBranch: req.BaseBranch,
		HeadSHA:    strings.TrimSpace(resp.HeadSHA),
		BaseSHA:    strings.TrimSpace(resp.BaseSHA),
	}, nil
}

// Comment invokes the external publisher "comment" op after checking body/repo/remote secrets.
func (c *CommandPublisher) Comment(ctx context.Context, req CommentRequest) error {
	if strings.TrimSpace(req.Body) == "" {
		return security.InvalidInputError("comment body must not be empty")
	}
	targetKind := strings.ToLower(strings.TrimSpace(req.TargetKind))
	if targetKind != "" && targetKind != "pr" && targetKind != "issue" {
		return security.InvalidInputError("comment target_kind must be pr or issue")
	}
	if req.Remote != "" {
		if err := validateRemoteTarget(req.Remote); err != nil {
			return err
		}
	}
	backstop := c.effectiveBackstop()
	for _, s := range []string{req.Repo, req.Remote, req.PRID, req.Body} {
		if err := backstop.Check([]byte(s)); err != nil {
			return err
		}
	}
	_, err := c.invoke(ctx, publisherPluginRequest{
		Op:         "comment",
		Repo:       req.Repo,
		Remote:     req.Remote,
		TargetKind: targetKind,
		PRNumber:   req.PRNumber,
		PRID:       req.PRID,
		Body:       req.Body,
	})
	return err
}

func (c *CommandPublisher) invoke(ctx context.Context, req publisherPluginRequest) (*publisherPluginResponse, error) {
	if c == nil || len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return nil, security.PluginFailedError("scm plugin command is not configured")
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultCommandPublisherTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req.Protocol = domain.PluginProtocol
	rawIn, err := json.Marshal(req)
	if err != nil {
		return nil, security.PluginFailedError("cannot encode scm plugin request")
	}
	rawIn = append(rawIn, '\n')

	cmd := exec.CommandContext(runCtx, c.Command[0], c.Command[1:]...) //nolint:gosec // intentional host-configured scm plugin command (2026-12-11)
	configurePluginProcessGroup(cmd)
	defer killPluginProcessGroup(cmd)
	cmd.Env = c.buildEnv()
	cmd.Stdin = bytes.NewReader(rawIn)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedBuffer{buf: &stdout, max: maxCommandPublisherRespSize + 1}
	cmd.Stderr = &boundedBuffer{buf: &stderr, max: 4 << 10}

	err = cmd.Run()
	killPluginProcessGroup(cmd)
	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, security.PluginFailedError("scm plugin timed out")
		}
		return nil, security.PluginFailedError("scm plugin exited with error")
	}
	if stdout.Len() > maxCommandPublisherRespSize {
		return nil, security.PluginFailedError("scm plugin response exceeded size limit")
	}

	var resp publisherPluginResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return nil, security.PluginFailedError("scm plugin emitted invalid json")
	}
	if resp.Protocol != domain.PluginProtocol {
		return nil, security.PluginFailedError("scm plugin protocol mismatch")
	}
	if strings.TrimSpace(resp.Error) != "" {
		return nil, security.PluginFailedError("scm plugin reported an error")
	}
	return &resp, nil
}

func (c *CommandPublisher) buildEnv() []string {
	env := []string{"PATH=" + os.Getenv("PATH")}
	if c == nil {
		return env
	}
	for _, key := range c.PassEnv {
		trimmed := strings.TrimSpace(key)
		if trimmed == "" || strings.ContainsAny(trimmed, "=\x00") {
			continue
		}
		if val, ok := os.LookupEnv(trimmed); ok {
			env = append(env, trimmed+"="+val)
		}
	}
	for _, kv := range c.Env {
		if eqIdx := strings.IndexByte(kv, '='); eqIdx <= 0 || strings.ContainsRune(kv, '\x00') {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func (c *CommandPublisher) effectiveBackstop() *security.SecretBackstop {
	if c != nil && c.Backstop != nil {
		return c.Backstop
	}
	return security.NewSecretBackstop()
}

type boundedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() < b.max {
		rem := b.max - b.buf.Len()
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}
