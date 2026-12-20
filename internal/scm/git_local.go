package scm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type localPRRecord struct {
	PRResult
	Repo   string `json:"repo,omitempty"`
	Remote string `json:"remote,omitempty"`
}

// GitLocalPublisher publishes branches and PR metadata to a local git remote without network calls.
type GitLocalPublisher struct {
	RecordsDir string
	Backstop   *security.SecretBackstop
	mu         sync.Mutex
	nextPRNum  int
	openedPRs  []localPRRecord
}

var (
	_ Publisher           = (*GitLocalPublisher)(nil)
	_ PublisherReconciler = (*GitLocalPublisher)(nil)
	_ BranchPairInspector = (*GitLocalPublisher)(nil)
)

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
	if base := strings.TrimSpace(req.BaseBranch); base != "" && strings.TrimSpace(req.Branch) == base {
		return PushResult{}, security.InvalidInputError("head branch must not equal base branch")
	}
	sha, err := headCommitSHA(ctx, req.WorkDir)
	if err != nil {
		return PushResult{}, err
	}
	// Push HEAD (never a raw SHA refspec, which Git resolves against refs/tags/<sha> first)
	// while capturing the commit SHA before push so post-push rev-parse failures cannot lose it.
	if _, err := runIsolatedGitCmd(ctx, req.WorkDir, nil, "push", "--no-verify", "-q", req.Remote, "HEAD:refs/heads/"+req.Branch); err != nil {
		return PushResult{}, security.UpstreamFailedError("failed to push branch to local remote")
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
	defer p.mu.Unlock()

	dir := strings.TrimSpace(p.RecordsDir)
	normRepo := normalizeLocalTarget(req.Repo)
	normRemote := normalizeLocalTarget(req.Remote)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return PRResult{}, security.InvalidInputError("cannot prepare local pr records directory")
		}
		// Idempotent cross-process intent deduplication: if an intent receipt already exists
		// for this exact (repo, remote, head, base), return it without allocating a duplicate PR.
		intentFile := localPRIntentFileName(normRepo, normRemote, req.HeadBranch, req.BaseBranch)
		if existing, found, rerr := p.readIntentRecord(dir, intentFile, backstop); rerr != nil {
			return PRResult{}, rerr
		} else if found {
			return existing.PRResult, nil
		}
		if maxDisk := scanMaxLocalPRNumber(dir); maxDisk > p.nextPRNum {
			p.nextPRNum = maxDisk
		}
		for attempt := 0; attempt < 1024; attempt++ {
			p.nextPRNum++
			num := p.nextPRNum
			id := fmt.Sprintf("local-pr-%d", num)
			allocName := fmt.Sprintf(".alloc-%d", num)
			// Reserve unique PR number with a hidden file before publishing any visible receipt,
			// so concurrent readers never observe provisional numbered records.
			if aerr := p.writeBytesExclusive(dir, allocName, []byte(id+"\n")); errors.Is(aerr, os.ErrExist) {
				continue
			} else if aerr != nil {
				return PRResult{}, aerr
			}
			allocPath := filepath.Join(dir, allocName)
			// While exclusively holding .alloc-<num>, verify local-pr-<num>.json does not already
			// exist from a completed concurrent publisher whose .alloc-<num> was already removed.
			if _, serr := os.Lstat(filepath.Join(dir, id+".json")); serr == nil {
				_ = os.Remove(allocPath)
				continue
			} else if !errors.Is(serr, os.ErrNotExist) {
				_ = os.Remove(allocPath)
				return PRResult{}, security.InvalidInputError("cannot inspect local pr record")
			}

			rec := localPRRecord{
				PRResult: PRResult{
					ID:         id,
					Number:     num,
					URL:        fmt.Sprintf("local://pr/%d", num),
					Draft:      req.Draft,
					HeadBranch: req.HeadBranch,
					BaseBranch: req.BaseBranch,
				},
				Repo:   normRepo,
				Remote: normRemote,
			}
			// Atomically install the fully-written canonical intent receipt via hard-link
			// before exposing local-pr-<num>.json; losers clean up their hidden .alloc file
			// and return the winner's completed receipt cleanly.
			ierr := p.writeRecordExclusive(dir, intentFile, rec, backstop)
			if errors.Is(ierr, os.ErrExist) {
				_ = os.Remove(allocPath)
				if existing, found, rerr := p.readIntentRecord(dir, intentFile, backstop); rerr == nil && found {
					return existing.PRResult, nil
				} else if rerr != nil {
					return PRResult{}, rerr
				}
				return PRResult{}, security.InvalidInputError("concurrent local pr record conflict")
			}
			if ierr != nil {
				_ = os.Remove(allocPath)
				return PRResult{}, ierr
			}
			werr := p.writeRecordExclusive(dir, id+".json", rec, backstop)
			if werr != nil {
				// Keep .alloc-<num> reserved because intentFile already claimed num;
				// removing it would let a concurrent publisher reuse the same PR number.
				return PRResult{}, werr
			}
			_ = os.Remove(allocPath)
			p.openedPRs = append(p.openedPRs, rec)
			return rec.PRResult, nil
		}
		return PRResult{}, security.InvalidInputError("cannot allocate unique local pr record number")
	}

	for _, existing := range p.openedPRs {
		if localPRMatches(existing, req) {
			return existing.PRResult, nil
		}
	}
	p.nextPRNum++
	num := p.nextPRNum
	id := fmt.Sprintf("local-pr-%d", num)
	rec := localPRRecord{
		PRResult: PRResult{
			ID:         id,
			Number:     num,
			URL:        fmt.Sprintf("local://pr/%d", num),
			Draft:      req.Draft,
			HeadBranch: req.HeadBranch,
			BaseBranch: req.BaseBranch,
		},
		Repo:   normRepo,
		Remote: normRemote,
	}
	p.openedPRs = append(p.openedPRs, rec)
	return rec.PRResult, nil
}

// InspectBranch queries refs/heads/<branch> on the local remote via isolated git ls-remote.
func (p *GitLocalPublisher) InspectBranch(ctx context.Context, req PushBranchRequest) (RemoteBranchState, error) {
	if err := validateRemoteTarget(req.Remote); err != nil {
		return RemoteBranchState{}, err
	}
	if err := validateRefName(req.Branch); err != nil {
		return RemoteBranchState{}, err
	}
	out, err := runIsolatedGitCmd(ctx, req.WorkDir, nil, "ls-remote", "--heads", req.Remote, "refs/heads/"+req.Branch)
	if err != nil {
		return RemoteBranchState{}, security.UpstreamFailedError("failed to inspect remote branch state")
	}
	return parseLsRemoteBranch(out, req.Branch), nil
}

// InspectBranches queries refs/heads/<base_branch> and refs/heads/<branch> in one isolated git ls-remote call.
func (p *GitLocalPublisher) InspectBranches(ctx context.Context, req PushBranchRequest) (BranchPairState, error) {
	if err := validateRemoteTarget(req.Remote); err != nil {
		return BranchPairState{}, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return BranchPairState{}, err
	}
	if err := validateRefName(req.Branch); err != nil {
		return BranchPairState{}, err
	}
	out, err := runIsolatedGitCmd(ctx, req.WorkDir, nil, "ls-remote", "--heads", req.Remote, "refs/heads/"+req.BaseBranch, "refs/heads/"+req.Branch)
	if err != nil {
		return BranchPairState{}, security.UpstreamFailedError("failed to inspect remote branch pair state")
	}
	return BranchPairState{
		Base: parseLsRemoteBranch(out, req.BaseBranch),
		Head: parseLsRemoteBranch(out, req.Branch),
	}, nil
}

// FindOpenPR inspects persisted local PR records (and in-memory session PRs) for an existing PR matching head/base.
func (p *GitLocalPublisher) FindOpenPR(_ context.Context, req OpenPRRequest) (PRResult, bool, error) {
	if err := validateRefName(req.HeadBranch); err != nil {
		return PRResult{}, false, err
	}
	if err := validateRefName(req.BaseBranch); err != nil {
		return PRResult{}, false, err
	}
	if dir := strings.TrimSpace(p.RecordsDir); dir != "" {
		backstop := p.effectiveBackstop()
		// Check canonical intent receipt first (atomically published & authoritative).
		intentFile := localPRIntentFileName(normalizeLocalTarget(req.Repo), normalizeLocalTarget(req.Remote), req.HeadBranch, req.BaseBranch)
		if rec, found, ierr := p.readIntentRecord(dir, intentFile, backstop); ierr != nil {
			return PRResult{}, false, ierr
		} else if found && localPRMatches(rec, req) {
			return rec.PRResult, true, nil
		}
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return PRResult{}, false, security.InvalidInputError("cannot inspect local pr records")
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasPrefix(entry.Name(), "local-pr-") || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			if err := security.VerifyPathWithinRoot(dir, entry.Name()); err != nil {
				return PRResult{}, false, err
			}
			raw, rerr := os.ReadFile(filepath.Join(dir, entry.Name())) //nolint:gosec // symlink-verified local PR record file (2026-12-16)
			if rerr != nil {
				continue
			}
			if err := backstop.Check(raw); err != nil {
				return PRResult{}, false, err
			}
			var rec localPRRecord
			if json.Unmarshal(raw, &rec) == nil && localPRMatches(rec, req) {
				return rec.PRResult, true, nil
			}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, rec := range p.openedPRs {
		if localPRMatches(rec, req) {
			return rec.PRResult, true, nil
		}
	}
	return PRResult{}, false, nil
}

func normalizeLocalTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		return trimmed
	}
	return filepath.Clean(trimmed)
}

func localPRMatches(rec localPRRecord, req OpenPRRequest) bool {
	if rec.HeadBranch != req.HeadBranch || rec.BaseBranch != req.BaseBranch {
		return false
	}
	wantRemote := normalizeLocalTarget(req.Remote)
	wantRepo := normalizeLocalTarget(req.Repo)
	recRemote := normalizeLocalTarget(rec.Remote)
	recRepo := normalizeLocalTarget(rec.Repo)
	// Require exact repository/remote target match; never let legacy records with missing
	// target identity act as wildcards across unrelated repositories.
	if wantRemote != "" && recRemote != wantRemote {
		return false
	}
	if wantRepo != "" && recRepo != wantRepo {
		return false
	}
	return true
}

func localPRIntentFileName(normRepo, normRemote, headBranch, baseBranch string) string {
	sum := sha256.Sum256([]byte(normRepo + "\x00" + normRemote + "\x00" + headBranch + "\x00" + baseBranch))
	return "intent-" + hex.EncodeToString(sum[:12]) + ".json"
}

func (p *GitLocalPublisher) readIntentRecord(dir, fileName string, backstop *security.SecretBackstop) (localPRRecord, bool, error) {
	fullPath := filepath.Join(dir, fileName)
	if _, lerr := os.Lstat(fullPath); lerr != nil {
		if os.IsNotExist(lerr) {
			return localPRRecord{}, false, nil
		}
		return localPRRecord{}, false, security.InvalidInputError("cannot inspect local pr intent record")
	}
	if err := security.VerifyPathWithinRoot(dir, fileName); err != nil {
		return localPRRecord{}, false, err
	}
	raw, err := os.ReadFile(fullPath) //nolint:gosec // symlink-verified local intent PR record (2026-12-16)
	if err != nil {
		if os.IsNotExist(err) {
			return localPRRecord{}, false, nil
		}
		return localPRRecord{}, false, security.InvalidInputError("cannot read local pr intent record")
	}
	if err := backstop.Check(raw); err != nil {
		return localPRRecord{}, false, err
	}
	var rec localPRRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return localPRRecord{}, false, security.InvalidInputError("corrupt local pr intent record")
	}
	return rec, true, nil
}

func scanMaxLocalPRNumber(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	maxNum := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		var numStr string
		switch {
		case strings.HasPrefix(name, "local-pr-") && strings.HasSuffix(name, ".json"):
			numStr = strings.TrimSuffix(strings.TrimPrefix(name, "local-pr-"), ".json")
		case strings.HasPrefix(name, ".alloc-"):
			numStr = strings.TrimPrefix(name, ".alloc-")
		default:
			continue
		}
		if n, perr := strconv.Atoi(numStr); perr == nil && n > maxNum {
			maxNum = n
		}
	}
	return maxNum
}

func parseLsRemoteBranch(out []byte, branch string) RemoteBranchState {
	wantRef := "refs/heads/" + branch
	for _, line := range strings.Split(string(out), "\n") {
		sha, ref, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "\t")
		if ok && ref == wantRef && len(sha) >= 40 {
			return RemoteBranchState{Exists: true, CommitSHA: sha}
		}
	}
	return RemoteBranchState{}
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

func (p *GitLocalPublisher) writeRecordExclusive(dir, fileName string, payload any, backstop *security.SecretBackstop) error {
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return security.InvalidInputError("cannot encode local pr record")
	}
	if err := backstop.Check(raw); err != nil {
		return err
	}
	return p.writeBytesExclusive(dir, fileName, append(raw, '\n'))
}

// writeBytesExclusive writes and syncs a hidden temp file, then atomically installs it at
// fileName using os.Link so concurrent readers never observe partial or empty files and
// existing records are never overwritten.
func (p *GitLocalPublisher) writeBytesExclusive(dir, fileName string, data []byte) error {
	cleanName := filepath.Base(fileName)
	if cleanName == "." || cleanName == ".." || strings.Contains(cleanName, "/") || strings.ContainsRune(cleanName, '\\') {
		return security.PathDeniedError("invalid local pr record filename")
	}
	tmp, err := os.CreateTemp(dir, ".oap-pr-*.tmp")
	if err != nil {
		return security.InvalidInputError("cannot create temporary local pr record")
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if cerr := tmp.Chmod(0o600); cerr != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot restrict temporary local pr record")
	}
	if _, werr := tmp.Write(data); werr != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot write temporary local pr record")
	}
	if serr := tmp.Sync(); serr != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot sync temporary local pr record")
	}
	if cerr := tmp.Close(); cerr != nil {
		return security.InvalidInputError("cannot close temporary local pr record")
	}
	if err := os.Link(tmpPath, filepath.Join(dir, cleanName)); err != nil {
		if os.IsExist(err) {
			return os.ErrExist
		}
		return security.InvalidInputError("cannot install local pr record")
	}
	return nil
}
