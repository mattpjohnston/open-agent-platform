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
	maxSnapshotFileBytes  = 64 << 20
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
	fullArgs := append([]string{"-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...) //nolint:gosec // explicit git invocation with isolated config env (2026-12-09)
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
	return createSnapshotAtRef(ctx, runID, repoDir, "HEAD", workRoot)
}

// CreateSnapshotAtCommit exports the specified commit ref of repoDir into an
// isolated host-trusted Snapshot without copying host remotes, hooks, or credentials.
func CreateSnapshotAtCommit(ctx context.Context, runID, repoDir, ref, workRoot string) (*Snapshot, error) {
	return createSnapshotForRef(ctx, runID, repoDir, ref, workRoot)
}

// OpenExistingSnapshot re-attaches to a previously created host-owned Snapshot root
// directory after verifying base, hostgit, and work subdirectories are real non-symlink dirs.
// Returns os.ErrNotExist when the snapshot directory has been removed so callers can
// distinguish missing ephemeral workspaces from symlink/security violations.
func OpenExistingSnapshot(rootDir string) (*Snapshot, error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(rootDir))
	if cleanRoot == "" || cleanRoot == "." {
		return nil, security.InvalidInputError("snapshot root directory must not be empty")
	}
	snap := &Snapshot{
		RootDir:    cleanRoot,
		BaseDir:    filepath.Join(cleanRoot, "base"),
		HostGitDir: filepath.Join(cleanRoot, "hostgit"),
		WorkDir:    filepath.Join(cleanRoot, "work"),
	}
	for _, dir := range []string{snap.RootDir, snap.BaseDir, snap.HostGitDir, snap.WorkDir} {
		info, err := os.Lstat(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, os.ErrNotExist
			}
			return nil, security.SymlinkBlockedError("snapshot directory unreadable")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, security.SymlinkBlockedError("snapshot directory is a symlink or non-directory")
		}
	}
	return snap, nil
}

// ApplyPatchToSnapshot validates patch paths and applies a verified unified diff cleanly
// onto snap.WorkDir using a host-private isolated GIT_DIR (never reading untrusted WorkDir/.git)
// without modifying snap.BaseDir or snap.HostGitDir.
func ApplyPatchToSnapshot(ctx context.Context, snap *Snapshot, patch []byte) error {
	if snap == nil || strings.TrimSpace(snap.WorkDir) == "" || strings.TrimSpace(snap.RootDir) == "" {
		return security.InvalidInputError("sandbox snapshot is not initialized")
	}
	if len(patch) == 0 {
		return nil
	}
	if _, err := security.ExtractSafeDiffFiles(string(patch)); err != nil {
		return err
	}
	if err := VerifyCleanWorkspaceTree(snap.WorkDir); err != nil {
		return err
	}
	tmpGitDir, err := os.MkdirTemp(snap.RootDir, "applygit-")
	if err != nil {
		return security.InvalidInputError("cannot create isolated git dir for patch apply")
	}
	defer func() { _ = os.RemoveAll(tmpGitDir) }()

	applyEnv := []string{
		"GIT_DIR=" + tmpGitDir,
		"GIT_WORK_TREE=" + snap.WorkDir,
	}
	if _, err := runIsolatedGit(ctx, applyEnv, "init", "-q"); err != nil {
		return security.InvalidInputError("cannot initialize isolated git metadata for patch apply")
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "core.fsmonitor=false", "apply", "--binary", "--whitespace=nowarn", "-") //nolint:gosec // isolated git apply using host-private GIT_DIR (2026-12-23)
	cmd.Dir = snap.WorkDir
	cmd.Env = append(isolatedGitEnv(), applyEnv...)
	cmd.Stdin = bytes.NewReader(patch)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return security.UpstreamFailedError("failed to apply verified diff onto snapshot")
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(snap.WorkDir); err != nil {
		return err
	}
	return VerifyCleanWorkspaceTree(snap.WorkDir)
}

func createSnapshotForRef(ctx context.Context, runID, repoDir, ref, workRoot string) (*Snapshot, error) {
	if strings.TrimSpace(ref) == "" {
		return CreateSnapshot(ctx, runID, repoDir, workRoot)
	}
	return createSnapshotAtRef(ctx, runID, repoDir, ref, workRoot)
}

func createSnapshotAtRef(ctx context.Context, runID, repoDir, ref, workRoot string) (*Snapshot, error) {
	if err := validateSandboxID(runID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(repoDir) == "" {
		return nil, security.InvalidInputError("repository path must not be empty")
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		ref = "HEAD"
	}
	if strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\r\n\x00 \t") {
		return nil, security.InvalidInputError("invalid snapshot git ref")
	}
	if _, err := runIsolatedGit(ctx, nil, "-C", repoDir, "rev-parse", "--verify", ref+"^{commit}"); err != nil {
		return nil, security.InvalidInputError("repository must be a git repository with a valid target commit")
	}

	parent := workRoot
	if strings.TrimSpace(parent) == "" {
		parent = os.TempDir()
	}
	absParent, err := filepath.Abs(parent)
	if err != nil {
		return nil, security.InvalidInputError("cannot resolve snapshot root directory")
	}
	parent = absParent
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

	archiveBytes, err := runIsolatedGit(ctx, nil, "-C", repoDir, "archive", "--format=tar", ref)
	if err != nil {
		return nil, security.InvalidInputError("cannot archive repository target commit")
	}
	if err := ExtractTarArchiveSafe(archiveBytes, snap.BaseDir); err != nil {
		return nil, err
	}
	if err := ExtractTarArchiveSafe(archiveBytes, snap.WorkDir); err != nil {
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
	if _, err := runIsolatedGit(ctx, hostGitEnv, "add", "-A", "-f"); err != nil {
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
		_, _ = runIsolatedGit(ctx, workGitEnv, "add", "-A", "-f")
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

// ExtractTarArchiveSafe unpacks a tar stream strictly beneath dstRoot using os.Root,
// rejecting path traversal, escaping or overwritten symlinks, hardlinks, special files,
// and oversized regular file entries.
func ExtractTarArchiveSafe(archive []byte, dstRoot string) error {
	if err := os.MkdirAll(dstRoot, 0o750); err != nil {
		return security.InvalidInputError("cannot create snapshot root directory")
	}
	root, err := os.OpenRoot(dstRoot)
	if err != nil {
		return security.InvalidInputError("cannot open snapshot root directory")
	}
	defer func() { _ = root.Close() }()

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
		if strings.ContainsRune(hdr.Name, '\x00') || strings.ContainsRune(hdr.Name, '\\') {
			return security.PathDeniedError("unsafe archive member path")
		}
		rel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if rel == "." {
			continue
		}
		if filepath.IsAbs(rel) || strings.HasPrefix(hdr.Name, "/") || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return security.PathDeniedError("unsafe archive member path")
		}
		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		case tar.TypeDir:
			if err := root.MkdirAll(rel, 0o750); err != nil {
				if isRootEscapeErr(err) {
					return security.SymlinkBlockedError("archive_symlink_escape")
				}
				return security.InvalidInputError("cannot create snapshot directory")
			}
		case tar.TypeReg:
			if hdr.Size < 0 || hdr.Size > maxSnapshotFileBytes {
				return security.InvalidInputError("archive file exceeds size limit")
			}
			if parent := filepath.Dir(rel); parent != "." {
				if err := root.MkdirAll(parent, 0o750); err != nil {
					if isRootEscapeErr(err) {
						return security.SymlinkBlockedError("archive_symlink_escape")
					}
					return security.InvalidInputError("cannot create snapshot parent directory")
				}
			}
			if info, statErr := root.Lstat(rel); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
				return security.SymlinkBlockedError("archive_symlink_overwrite")
			}
			perm := hdr.FileInfo().Mode().Perm()
			if perm&0o600 == 0 {
				perm |= 0o600
			}
			f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if err != nil {
				if isRootEscapeErr(err) {
					return security.SymlinkBlockedError("archive_symlink_escape")
				}
				return security.InvalidInputError("cannot write snapshot file")
			}
			written, copyErr := io.Copy(f, io.LimitReader(tr, maxSnapshotFileBytes+1))
			closeErr := f.Close()
			if copyErr != nil || closeErr != nil {
				return security.InvalidInputError("cannot populate snapshot file")
			}
			if written > maxSnapshotFileBytes {
				return security.InvalidInputError("archive file exceeds size limit")
			}
		case tar.TypeSymlink:
			linkTarget := hdr.Linkname
			if linkTarget == "" || strings.ContainsRune(linkTarget, '\x00') || strings.ContainsRune(linkTarget, '\\') ||
				filepath.IsAbs(linkTarget) || strings.HasPrefix(linkTarget, "/") {
				return security.SymlinkBlockedError("archive_symlink_escape")
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(rel), filepath.FromSlash(linkTarget)))
			if filepath.IsAbs(resolved) || resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
				return security.SymlinkBlockedError("archive_symlink_escape")
			}
			if parent := filepath.Dir(rel); parent != "." {
				if err := root.MkdirAll(parent, 0o750); err != nil {
					if isRootEscapeErr(err) {
						return security.SymlinkBlockedError("archive_symlink_escape")
					}
					return security.InvalidInputError("cannot create snapshot symlink parent")
				}
			}
			if err := root.Symlink(linkTarget, rel); err != nil {
				if isRootEscapeErr(err) {
					return security.SymlinkBlockedError("archive_symlink_escape")
				}
				return security.InvalidInputError("cannot write snapshot symlink")
			}
		case tar.TypeLink:
			return security.PathDeniedError("hardlinks are not permitted in archive")
		default:
			return security.PathDeniedError("unsupported archive entry type")
		}
	}
	return nil
}

func isRootEscapeErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "escapes from parent")
}

// VerifyCleanWorkspaceTree verifies tree has no banned .mcp.json files,
// no nested .git files/directories, and no escaping/looping/broken symlinks outside top-level .git.
func VerifyCleanWorkspaceTree(root string) error {
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil {
		return security.SymlinkBlockedError("unreadable_workspace")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return security.SymlinkBlockedError("workspace_root_symlink")
	}
	return walkNonGitTree(root, func(_ string, d fs.DirEntry, fullPath string) error {
		if strings.EqualFold(d.Name(), ".mcp.json") {
			return security.PathDeniedError("workspace contains banned .mcp.json")
		}
		if strings.EqualFold(d.Name(), ".git") {
			return security.PathDeniedError("workspace contains restricted nested .git entry")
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
	patch, _, err := extractSnapshotDiffWithVerifyState(ctx, snap, backstop, canary, false)
	return patch, err
}

func extractSnapshotDiffWithVerifyState(
	ctx context.Context,
	snap *Snapshot,
	backstop *security.SecretBackstop,
	canary *security.Canary,
	captureVerifyState bool,
) ([]byte, *VerifyIntegrityState, error) {
	if snap == nil || snap.WorkDir == "" || snap.HostGitDir == "" {
		return nil, nil, security.InvalidInputError("sandbox snapshot is not initialized")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	// Stage regular files and verified internal symlinks in a single root-confined pass
	// using os.OpenRoot so untrusted .git metadata, escaping symlinks, or special files
	// can never be followed or exposed to host git. Both the patch and optional pre-verify
	// integrity state are derived from this same immutable staged snapshot.
	stageDir, err := os.MkdirTemp(snap.RootDir, "stage-")
	if err != nil {
		return nil, nil, security.InvalidInputError("cannot create diff staging directory")
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	if err := stageCleanTree(snap.WorkDir, stageDir); err != nil {
		return nil, nil, err
	}
	if err := VerifyCleanWorkspaceTree(stageDir); err != nil {
		return nil, nil, err
	}
	if err := security.VerifyWorkspaceNoSymlinkEscape(stageDir); err != nil {
		return nil, nil, err
	}

	// Reuse a cloned temporary host git index so ExtractDiff never mutates HostGitDir across calls.
	indexDir, err := os.MkdirTemp(snap.RootDir, "idx-")
	if err != nil {
		return nil, nil, security.InvalidInputError("cannot create host index copy")
	}
	defer func() { _ = os.RemoveAll(indexDir) }()
	if err := os.CopyFS(indexDir, os.DirFS(snap.HostGitDir)); err != nil {
		return nil, nil, security.InvalidInputError("cannot clone host baseline git dir")
	}

	gitEnv := []string{
		"GIT_DIR=" + indexDir,
		"GIT_WORK_TREE=" + stageDir,
	}
	if _, err := runIsolatedGit(ctx, gitEnv, "add", "-A"); err != nil {
		return nil, nil, security.InvalidInputError("cannot stage workspace diff on host")
	}

	changedRaw, err := runIsolatedGit(ctx, gitEnv, "diff", "--cached", "--name-only", "-z", "HEAD")
	if err != nil {
		return nil, nil, security.InvalidInputError("cannot inspect changed workspace paths")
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
			return nil, nil, security.InvalidInputError("changed workspace file exceeds scan limit")
		}
		if err := backstop.Check(rawFile); err != nil {
			return nil, nil, err
		}
		if canary != nil {
			if err := canary.Scan(rawFile); err != nil {
				return nil, nil, err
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
		return nil, nil, security.InvalidInputError("cannot extract verified workspace diff")
	}
	if len(patch) > maxSnapshotDiffBytes {
		return nil, nil, security.InvalidInputError("extracted diff exceeds size limit")
	}
	if err := backstop.Check(patch); err != nil {
		return nil, nil, err
	}
	if canary != nil {
		if err := canary.Scan(patch); err != nil {
			return nil, nil, err
		}
	}

	var verifyState *VerifyIntegrityState
	if captureVerifyState {
		var serr error
		verifyState, serr = captureVerifyIntegrityStateFromStagedDir(ctx, snap.BaseDir, stageDir)
		if serr != nil {
			return nil, nil, serr
		}
	}
	return patch, verifyState, nil
}

func stageCleanTree(srcRoot, dstRoot string) error {
	srcRootObj, err := os.OpenRoot(srcRoot)
	if err != nil {
		return security.SymlinkBlockedError("invalid_root")
	}
	defer func() { _ = srcRootObj.Close() }()

	return stageDirWithinRoot(srcRoot, srcRootObj, dstRoot, ".")
}

func stageDirWithinRoot(srcRootPath string, srcObj *os.Root, dstRoot, relDir string) error {
	dirFile, err := srcObj.Open(relDir)
	if err != nil {
		return security.SymlinkBlockedError("unreadable_entry")
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return security.SymlinkBlockedError("unreadable_entry")
	}

	for _, d := range entries {
		name := d.Name()
		if strings.EqualFold(name, ".mcp.json") {
			return security.PathDeniedError("workspace contains banned .mcp.json")
		}
		if strings.EqualFold(name, ".git") {
			if relDir == "." {
				continue
			}
			return security.PathDeniedError("workspace contains restricted nested .git entry")
		}

		relSlash := name
		if relDir != "." {
			relSlash = relDir + "/" + name
		}
		dstPath := filepath.Join(dstRoot, filepath.FromSlash(relSlash))

		info, lerr := srcObj.Lstat(relSlash)
		if lerr != nil {
			return security.SymlinkBlockedError("unreadable_entry")
		}
		mode := info.Mode()

		switch {
		case mode&os.ModeSymlink != 0:
			if err := security.VerifyPathWithinRoot(srcRootPath, filepath.FromSlash(relSlash)); err != nil {
				return err
			}
			target, rerr := srcObj.Readlink(relSlash)
			if rerr != nil {
				return security.SymlinkBlockedError("broken_symlink")
			}
			if err := os.Symlink(target, dstPath); err != nil {
				return security.InvalidInputError("cannot stage verified symlink")
			}
		case mode.IsDir():
			if err := os.MkdirAll(dstPath, 0o750); err != nil {
				return security.InvalidInputError("cannot stage directory")
			}
			if err := stageDirWithinRoot(srcRootPath, srcObj, dstRoot, relSlash); err != nil {
				return err
			}
		case mode.IsRegular():
			if err := copyRegularFileWithinRoot(srcObj, relSlash, dstPath, info); err != nil {
				return err
			}
		default:
			return security.PathDeniedError("workspace contains unsupported special file")
		}
	}
	return nil
}

func clearNonGitWorkspaceEntries(workDir string) error {
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return security.InvalidInputError("cannot inspect sandbox work directory")
	}
	for _, entry := range entries {
		if entry.Name() == ".git" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(workDir, entry.Name())); err != nil {
			return security.InvalidInputError("cannot reset sandbox work directory for setup overlay")
		}
	}
	return nil
}

func copyRegularFileWithinRoot(srcObj *os.Root, relSlash, dstPath string, expectedInfo fs.FileInfo) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o750); err != nil {
		return security.InvalidInputError("cannot stage file directory")
	}
	srcFile, err := srcObj.Open(relSlash)
	if err != nil {
		return security.SymlinkBlockedError("unreadable_entry")
	}
	defer func() { _ = srcFile.Close() }()

	actualInfo, err := srcFile.Stat()
	if err != nil || !actualInfo.Mode().IsRegular() || !os.SameFile(expectedInfo, actualInfo) {
		return security.SymlinkBlockedError("concurrent_workspace_mutation")
	}
	if actualInfo.Size() > maxSnapshotFileBytes {
		return security.InvalidInputError("workspace file exceeds size limit")
	}

	wantPerm := actualInfo.Mode().Perm() | 0o600
	dstFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, wantPerm) //nolint:gosec // dstPath inside host-private stageDir (2026-12-10)
	if err != nil {
		return security.InvalidInputError("cannot create staged workspace file")
	}
	written, copyErr := io.Copy(dstFile, io.LimitReader(srcFile, maxSnapshotFileBytes+1))
	closeErr := dstFile.Close()
	if copyErr != nil || closeErr != nil {
		return security.InvalidInputError("cannot copy staged workspace file")
	}
	if written > maxSnapshotFileBytes {
		return security.InvalidInputError("workspace file exceeds size limit")
	}
	// Restore exact permission bits (including execute bits under restrictive umasks like 0077)
	// so staged-tree fingerprints match post-verify workspace modes accurately.
	if err := os.Chmod(dstPath, wantPerm); err != nil {
		return security.InvalidInputError("cannot preserve staged workspace file permissions")
	}
	return nil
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
