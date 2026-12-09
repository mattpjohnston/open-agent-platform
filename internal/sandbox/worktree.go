package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxSnapshotDiffBytes  = 16 << 20
	maxChangedFileScanLen = 8 << 20
)

// Snapshot holds a host-trusted baseline tree and an isolated agent-writable work directory.
// Host diff extraction never trusts any .git metadata created or modified inside WorkDir.
type Snapshot struct {
	RootDir    string
	BaseDir    string
	HostGitDir string
	WorkDir    string
}

func isolatedGitEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
}

func runIsolatedGit(ctx context.Context, extraEnv []string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // explicit git invocation with isolated config env (2026-12-09)
	cmd.Env = append(isolatedGitEnv(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), err
}

// CreateSnapshot exports the committed HEAD tree of repoDir via git archive into
// both a host-owned immutable baseline (BaseDir + HostGitDir) and an isolated
// agent-writable WorkDir. Host remotes, hooks, and credentials are never copied.
func CreateSnapshot(ctx context.Context, runID, repoDir, workRoot string) (*Snapshot, error) {
	if err := validateSandboxID(runID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(repoDir) == "" {
		return nil, security.InvalidInputError("repository path must not be empty")
	}
	if _, err := runIsolatedGit(ctx, nil, "-C", repoDir, "rev-parse", "--verify", "HEAD"); err != nil {
		return nil, security.InvalidInputError("repository must be a git repository with a valid HEAD commit")
	}

	parent := workRoot
	if strings.TrimSpace(parent) == "" {
		parent = os.TempDir()
	}
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return nil, security.InvalidInputError("cannot prepare snapshot root directory")
	}
	rootDir, err := os.MkdirTemp(parent, "oap-snap-"+runID+"-")
	if err != nil {
		return nil, security.InvalidInputError("cannot create snapshot directory")
	}

	snap := &Snapshot{
		RootDir:    rootDir,
		BaseDir:    filepath.Join(rootDir, "base"),
		HostGitDir: filepath.Join(rootDir, "hostgit"),
		WorkDir:    filepath.Join(rootDir, "work"),
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(rootDir)
		}
	}()

	for _, dir := range []string{snap.BaseDir, snap.WorkDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, security.InvalidInputError("cannot initialize snapshot subdirectories")
		}
	}

	archiveBytes, err := runIsolatedGit(ctx, nil, "-C", repoDir, "archive", "--format=tar", "HEAD")
	if err != nil {
		return nil, security.InvalidInputError("cannot archive repository HEAD commit")
	}
	if err := extractTarArchiveSafe(archiveBytes, snap.BaseDir); err != nil {
		return nil, err
	}
	if err := extractTarArchiveSafe(archiveBytes, snap.WorkDir); err != nil {
		return nil, err
	}

	// Verify baseline tree contains zero escaping symlinks and zero banned .mcp.json files.
	if err := VerifyCleanWorkspaceTree(snap.BaseDir); err != nil {
		return nil, err
	}

	// Build a trusted host-only baseline git history detached from WorkDir.
	if err := os.MkdirAll(snap.HostGitDir, 0o700); err != nil {
		return nil, security.InvalidInputError("cannot create host baseline git dir")
	}
	hostGitEnv := []string{"GIT_DIR=" + snap.HostGitDir, "GIT_WORK_TREE=" + snap.BaseDir}
	if _, err := runIsolatedGit(ctx, hostGitEnv, "init", "-q"); err != nil {
		return nil, security.InvalidInputError("cannot initialize host baseline index")
	}
	if _, err := runIsolatedGit(ctx, hostGitEnv, "add", "-A"); err != nil {
		return nil, security.InvalidInputError("cannot index host baseline tree")
	}
	if _, err := runIsolatedGit(ctx, hostGitEnv,
		"-c", "user.name=oap", "-c", "user.email=oap@local",
		"commit", "-q", "--allow-empty", "-m", "baseline",
	); err != nil {
		return nil, security.InvalidInputError("cannot commit host baseline tree")
	}

	// Create a local credential-free .git inside WorkDir so sandbox tools can run git diff/status.
	workGitEnv := []string{"GIT_DIR=" + filepath.Join(snap.WorkDir, ".git"), "GIT_WORK_TREE=" + snap.WorkDir}
	if _, err := runIsolatedGit(ctx, workGitEnv, "init", "-q"); err == nil {
		_, _ = runIsolatedGit(ctx, workGitEnv, "add", "-A")
		_, _ = runIsolatedGit(ctx, workGitEnv,
			"-c", "user.name=oap", "-c", "user.email=oap@local",
			"commit", "-q", "--allow-empty", "-m", "baseline",
		)
	}

	cleanupOnErr = false
	return snap, nil
}

// Cleanup removes all temporary host snapshot directories.
func (s *Snapshot) Cleanup() error {
	if s == nil || s.RootDir == "" {
		return nil
	}
	return os.RemoveAll(s.RootDir)
}

func extractTarArchiveSafe(archive []byte, dstRoot string) error {
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return security.InvalidInputError("corrupt git archive stream")
		}
		if hdr.Name == "" || hdr.Name == "." || hdr.Name == "./" || hdr.Name == "pax_global_header" {
			continue
		}
		rel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsRune(hdr.Name, '\x00') {
			return security.PathDeniedError("unsafe archive member path")
		}
		target := filepath.Join(dstRoot, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o750); err != nil {
				return security.InvalidInputError("cannot create snapshot directory")
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return security.InvalidInputError("cannot create snapshot parent directory")
			}
			perm := hdr.FileInfo().Mode().Perm()
			if perm&0o600 == 0 {
				perm |= 0o600
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm) //nolint:gosec // extracted path verified strictly inside dstRoot (2026-12-09)
			if err != nil {
				return security.InvalidInputError("cannot write snapshot file")
			}
			_, copyErr := io.Copy(f, io.LimitReader(tr, maxChangedFileScanLen))
			closeErr := f.Close()
			if copyErr != nil || closeErr != nil {
				return security.InvalidInputError("cannot populate snapshot file")
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return security.InvalidInputError("cannot create snapshot symlink parent")
			}
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return security.InvalidInputError("cannot write snapshot symlink")
			}
		}
	}
	return nil
}

// VerifyCleanWorkspaceTree verifies tree has no banned .mcp.json files and no escaping/looping/broken symlinks outside .git.
func VerifyCleanWorkspaceTree(root string) error {
	return walkNonGitTree(root, func(_ string, d fs.DirEntry, fullPath string) error {
		if d.Name() == ".mcp.json" {
			return security.PathDeniedError("workspace contains banned .mcp.json")
		}
		if d.Type()&os.ModeSymlink != 0 {
			rel, err := filepath.Rel(root, fullPath)
			if err != nil {
				return security.SymlinkBlockedError("invalid_symlink")
			}
			return security.VerifyPathWithinRoot(root, rel)
		}
		return nil
	})
}

func walkNonGitTree(root string, fn func(rel string, d fs.DirEntry, fullPath string) error) error {
	topGit := filepath.Join(root, ".git")
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return security.SymlinkBlockedError("unreadable_entry")
		}
		if p == topGit {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return security.SymlinkBlockedError("invalid_path")
		}
		return fn(rel, d, p)
	})
}

// ExtractSnapshotDiff verifies WorkDir hygiene (.mcp.json ban, non-.git symlink escapes,
// regular/symlink-only tree copy), diffs strictly against the host-owned HostGitDir
// baseline (never reading WorkDir/.git), and scans changed files and the patch with
// SecretBackstop and optional Canary.
func ExtractSnapshotDiff(ctx context.Context, snap *Snapshot, backstop *security.SecretBackstop, canary *security.Canary) ([]byte, error) {
	if snap == nil || snap.WorkDir == "" || snap.HostGitDir == "" {
		return nil, security.InvalidInputError("sandbox snapshot is not initialized")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	if err := VerifyCleanWorkspaceTree(snap.WorkDir); err != nil {
		return nil, err
	}

	// Copy only verified non-.git regular files and internal symlinks into a temporary stage
	// directory so untrusted WorkDir/.git metadata or FIFOs/devices can never interfere with host git.
	stageDir, err := os.MkdirTemp(snap.RootDir, "stage-")
	if err != nil {
		return nil, security.InvalidInputError("cannot create diff staging directory")
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	if err := stageCleanTree(snap.WorkDir, stageDir); err != nil {
		return nil, err
	}

	// Reuse a cloned temporary host git index so ExtractDiff never mutates HostGitDir across calls.
	indexDir, err := os.MkdirTemp(snap.RootDir, "idx-")
	if err != nil {
		return nil, security.InvalidInputError("cannot create host index copy")
	}
	defer func() { _ = os.RemoveAll(indexDir) }()
	if err := os.CopyFS(indexDir, os.DirFS(snap.HostGitDir)); err != nil {
		return nil, security.InvalidInputError("cannot clone host baseline git dir")
	}

	gitEnv := []string{
		"GIT_DIR=" + indexDir,
		"GIT_WORK_TREE=" + stageDir,
	}
	if _, err := runIsolatedGit(ctx, gitEnv, "add", "-A"); err != nil {
		return nil, security.InvalidInputError("cannot stage workspace diff on host")
	}

	changedRaw, err := runIsolatedGit(ctx, gitEnv, "diff", "--cached", "--name-only", "-z", "HEAD")
	if err != nil {
		return nil, security.InvalidInputError("cannot inspect changed workspace paths")
	}
	for _, relBytes := range bytes.Split(changedRaw, []byte{0}) {
		if len(relBytes) == 0 {
			continue
		}
		rel := string(relBytes)
		candidate := filepath.Join(stageDir, filepath.FromSlash(rel))
		info, lerr := os.Lstat(candidate)
		if lerr != nil || !info.Mode().IsRegular() {
			continue
		}
		rawFile, rerr := readFileBounded(candidate, maxChangedFileScanLen)
		if rerr != nil {
			return nil, security.InvalidInputError("changed workspace file exceeds scan limit")
		}
		if err := backstop.Check(rawFile); err != nil {
			return nil, err
		}
		if canary != nil {
			if err := canary.Scan(rawFile); err != nil {
				return nil, err
			}
		}
	}

	patch, err := runIsolatedGit(ctx, gitEnv,
		"-c", "diff.external=",
		"-c", "core.fsmonitor=false",
		"-c", "core.quotepath=false",
		"diff", "--cached", "--binary", "--no-ext-diff", "HEAD",
	)
	if err != nil {
		return nil, security.InvalidInputError("cannot extract verified workspace diff")
	}
	if len(patch) > maxSnapshotDiffBytes {
		return nil, security.InvalidInputError("extracted diff exceeds size limit")
	}
	if err := backstop.Check(patch); err != nil {
		return nil, err
	}
	if canary != nil {
		if err := canary.Scan(patch); err != nil {
			return nil, err
		}
	}
	return patch, nil
}

func stageCleanTree(srcRoot, dstRoot string) error {
	return walkNonGitTree(srcRoot, func(rel string, d fs.DirEntry, fullPath string) error {
		dstPath := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(fullPath)
		if err != nil {
			return security.SymlinkBlockedError("unreadable_entry")
		}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			target, rerr := os.Readlink(fullPath)
			if rerr != nil {
				return security.SymlinkBlockedError("broken_symlink")
			}
			if err := os.Symlink(target, dstPath); err != nil {
				return security.InvalidInputError("cannot stage verified symlink")
			}
			return nil
		case mode.IsDir():
			return os.MkdirAll(dstPath, 0o750)
		case mode.IsRegular():
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o750); err != nil {
				return security.InvalidInputError("cannot stage file directory")
			}
			raw, rerr := readFileBounded(fullPath, maxChangedFileScanLen)
			if rerr != nil {
				return security.InvalidInputError("workspace file exceeds size limit")
			}
			return os.WriteFile(dstPath, raw, mode.Perm()|0o600)
		default:
			_ = d
			return security.PathDeniedError("workspace contains unsupported special file")
		}
	})
}

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // path is within verified host snapshot tree (2026-12-09)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, security.InvalidInputError("file exceeds size limit")
	}
	return raw, nil
}
