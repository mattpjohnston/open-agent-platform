package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// Quiescer optionally freezes/unfreezes a running sandbox instance around host-side
// diff extraction and workspace integrity inspection so background sandbox processes
// cannot mutate files across capture boundaries or during hygiene scans.
type Quiescer interface {
	WithQuiesced(ctx context.Context, inst *Instance, fn func() error) error
}

// VerifyIntegrityState holds the host-trusted pre-verification inventory of baseline-tracked
// and agent-created paths together with their deterministic SHA-256 fingerprint.
type VerifyIntegrityState struct {
	protectedPaths []string
	digest         string
}

func withRunnerQuiesced(ctx context.Context, runner Runner, inst *Instance, fn func() error) error {
	if q, ok := runner.(Quiescer); ok && inst != nil {
		return q.WithQuiesced(ctx, inst, fn)
	}
	return fn()
}

type atomicDiffIntegrityExtractor interface {
	extractDiffAndVerifyState(ctx context.Context, inst *Instance, captureVerifyState bool) ([]byte, *VerifyIntegrityState, error)
}

func isIntegritySecurityErr(err error) bool {
	return errors.Is(err, security.ErrPathDenied) ||
		errors.Is(err, security.ErrSymlinkEscape) ||
		errors.Is(err, security.ErrMCPDenied) ||
		errors.Is(err, security.ErrCanaryLeak) ||
		errors.Is(err, security.ErrSecretDetected)
}

// ExtractDiffAndCaptureVerifyIntegrity atomically extracts the verified agent diff and,
// when captureVerifyState is true, derives the pre-verification integrity fingerprint from
// the exact same immutable staged snapshot (and inside a single quiesced window for
// Quiescer runners such as DockerRunner) so zero concurrent writes can intervene between
// diff extraction and baseline fingerprinting on any runner backend.
func ExtractDiffAndCaptureVerifyIntegrity(
	ctx context.Context,
	runner Runner,
	inst *Instance,
	captureVerifyState bool,
) ([]byte, *VerifyIntegrityState, error) {
	if runner == nil || inst == nil {
		return nil, nil, security.InvalidInputError("sandbox runner and instance are required")
	}
	if atomicExt, ok := runner.(atomicDiffIntegrityExtractor); ok {
		return atomicExt.extractDiffAndVerifyState(ctx, inst, captureVerifyState)
	}
	var (
		patch []byte
		state *VerifyIntegrityState
	)
	err := withRunnerQuiesced(ctx, runner, inst, func() error {
		var derr error
		patch, derr = runner.ExtractDiff(ctx, inst)
		if derr != nil {
			return derr
		}
		if captureVerifyState {
			var serr error
			state, serr = CaptureVerifyIntegrityState(ctx, inst.Workspace)
			if serr != nil {
				return serr
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return patch, state, nil
}

// CaptureVerifyIntegrityState derives the protected file inventory strictly from the
// host-owned immutable baseline (snap.BaseDir) and a root-confined walk of snap.WorkDir
// (never invoking host git against sandbox-controlled WorkDir/.git), enforces full
// workspace hygiene, and computes a deterministic pre-verification fingerprint.
func CaptureVerifyIntegrityState(ctx context.Context, snap *Snapshot) (*VerifyIntegrityState, error) {
	if snap == nil || strings.TrimSpace(snap.BaseDir) == "" || strings.TrimSpace(snap.WorkDir) == "" {
		return nil, security.VerifyFailedError("sandbox snapshot unavailable for verification integrity check")
	}
	return captureVerifyIntegrityStateFromStagedDir(ctx, snap.BaseDir, snap.WorkDir)
}

func captureVerifyIntegrityStateFromStagedDir(ctx context.Context, baseDir, targetDir string) (*VerifyIntegrityState, error) {
	if err := ctx.Err(); err != nil {
		return nil, security.PathDeniedError("workspace hygiene check incomplete")
	}
	if strings.TrimSpace(baseDir) == "" || strings.TrimSpace(targetDir) == "" {
		return nil, security.VerifyFailedError("sandbox snapshot unavailable for verification integrity check")
	}

	basePaths, err := collectHostBasePaths(ctx, baseDir)
	if err != nil {
		return nil, err
	}
	workPaths, err := verifyAndCollectWorkspacePaths(ctx, targetDir)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(basePaths)+len(workPaths))
	for _, p := range basePaths {
		seen[p] = struct{}{}
	}
	for _, p := range workPaths {
		seen[p] = struct{}{}
	}
	protected := make([]string, 0, len(seen))
	for p := range seen {
		protected = append(protected, p)
	}
	sort.Strings(protected)

	digest, err := fingerprintWorkspacePaths(ctx, targetDir, protected)
	if err != nil {
		return nil, err
	}
	return &VerifyIntegrityState{
		protectedPaths: protected,
		digest:         digest,
	}, nil
}

// VerifyPostVerifyWorkspace quiesces the sandbox (when supported), enforces full
// post-verification workspace hygiene (banned .mcp.json, nested .git, escaping/broken/
// git-targeting symlinks, and forbidden special files), and when checkMutations is true,
// verifies that no baseline-tracked or agent-patched file was mutated by verify while
// allowing ordinary untracked build/test artifacts to remain excluded from the patch.
// Any failure that prevents post-verification hygiene from completing (including
// quiescence inspect/pause timeouts or failures) fails closed as PathDeniedError so
// callers discard patches rather than retaining unverified output.
func VerifyPostVerifyWorkspace(
	ctx context.Context,
	runner Runner,
	inst *Instance,
	state *VerifyIntegrityState,
	checkMutations bool,
) error {
	if err := ctx.Err(); err != nil {
		return security.PathDeniedError("workspace hygiene check incomplete")
	}
	if inst == nil || inst.Workspace == nil || strings.TrimSpace(inst.Workspace.WorkDir) == "" {
		return security.PathDeniedError("sandbox snapshot unavailable for post-verification security check")
	}

	hygieneCompleted := false
	err := withRunnerQuiesced(ctx, runner, inst, func() error {
		// Always enforce workspace security hygiene after verify, even if verify exited non-zero.
		if _, err := verifyAndCollectWorkspacePaths(ctx, inst.Workspace.WorkDir); err != nil {
			return err
		}
		hygieneCompleted = true
		if !checkMutations {
			return nil
		}
		if state == nil {
			return security.VerifyFailedError("missing pre-verification integrity state")
		}

		postDigest, err := fingerprintWorkspacePaths(ctx, inst.Workspace.WorkDir, state.protectedPaths)
		if err != nil {
			return err
		}
		if postDigest != state.digest {
			return security.NewBoundaryError(security.ErrVerifyFailed, "verify_mutated_tracked_files", "verification modified tracked or patched files after diff capture")
		}
		return nil
	})
	if err != nil && !hygieneCompleted && !isIntegritySecurityErr(err) {
		return security.PathDeniedError("workspace hygiene check incomplete: sandbox quiesce failed")
	}
	return err
}

func collectHostBasePaths(ctx context.Context, baseDir string) ([]string, error) {
	info, err := os.Lstat(baseDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, security.VerifyFailedError("host baseline directory is invalid")
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, security.VerifyFailedError("cannot open host baseline directory")
	}
	defer func() { _ = root.Close() }()

	var out []string
	var walk func(relDir string) error
	walk = func(relDir string) error {
		if err := ctx.Err(); err != nil {
			return security.PathDeniedError("workspace hygiene check incomplete")
		}
		dirFile, err := root.Open(relDir)
		if err != nil {
			return security.VerifyFailedError("cannot inspect host baseline directory")
		}
		entries, readErr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if readErr != nil {
			return security.VerifyFailedError("cannot list host baseline directory")
		}
		for _, d := range entries {
			name := d.Name()
			if relDir == "." && strings.EqualFold(name, ".git") {
				continue
			}
			relSlash := name
			if relDir != "." {
				relSlash = relDir + "/" + name
			}
			entryInfo, lerr := root.Lstat(relSlash)
			if lerr != nil {
				return security.VerifyFailedError("cannot stat host baseline entry")
			}
			mode := entryInfo.Mode()
			switch {
			case mode.IsDir():
				if err := walk(relSlash); err != nil {
					return err
				}
			case mode&os.ModeSymlink != 0, mode.IsRegular():
				out = append(out, relSlash)
			default:
				return security.PathDeniedError("workspace contains unsupported special file")
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	return out, nil
}

func verifyAndCollectWorkspacePaths(ctx context.Context, workDir string) ([]string, error) {
	cleanDir := filepath.Clean(workDir)
	info, err := os.Lstat(cleanDir)
	if err != nil {
		return nil, security.SymlinkBlockedError("unreadable_workspace")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, security.SymlinkBlockedError("workspace_root_symlink")
	}
	absWorkDir, err := filepath.Abs(cleanDir)
	if err != nil {
		return nil, security.SymlinkBlockedError("invalid_root")
	}
	canonicalWorkDir, err := filepath.EvalSymlinks(absWorkDir)
	if err != nil {
		return nil, security.SymlinkBlockedError("missing_root")
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, security.SymlinkBlockedError("invalid_root")
	}
	defer func() { _ = root.Close() }()

	var out []string
	var walk func(relDir string) error
	walk = func(relDir string) error {
		if err := ctx.Err(); err != nil {
			return security.PathDeniedError("workspace hygiene check incomplete")
		}
		dirFile, err := root.Open(relDir)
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
			entryInfo, lerr := root.Lstat(relSlash)
			if lerr != nil {
				return security.SymlinkBlockedError("unreadable_entry")
			}
			mode := entryInfo.Mode()
			switch {
			case mode&os.ModeSymlink != 0:
				if err := security.VerifyPathWithinRoot(cleanDir, filepath.FromSlash(relSlash)); err != nil {
					return err
				}
				if _, rerr := root.Readlink(relSlash); rerr != nil {
					return security.SymlinkBlockedError("broken_symlink")
				}
				resolved, rerr := filepath.EvalSymlinks(filepath.Join(canonicalWorkDir, filepath.FromSlash(relSlash)))
				if rerr != nil {
					return security.SymlinkBlockedError("broken_symlink")
				}
				relResolved, relErr := filepath.Rel(canonicalWorkDir, resolved)
				if relErr != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
					return security.SymlinkBlockedError("escaping_symlink")
				}
				for _, seg := range strings.Split(filepath.ToSlash(relResolved), "/") {
					if strings.EqualFold(seg, ".git") {
						return security.SymlinkBlockedError("symlink_to_git")
					}
				}
				out = append(out, relSlash)
			case mode.IsDir():
				if err := walk(relSlash); err != nil {
					return err
				}
			case mode.IsRegular():
				out = append(out, relSlash)
			default:
				return security.PathDeniedError("workspace contains unsupported special file")
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	return out, nil
}

func fingerprintWorkspacePaths(ctx context.Context, workDir string, protectedPaths []string) (string, error) {
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return "", security.SymlinkBlockedError("invalid_root")
	}
	defer func() { _ = root.Close() }()

	h := sha256.New()
	for _, rel := range protectedPaths {
		if err := ctx.Err(); err != nil {
			return "", security.PathDeniedError("workspace hygiene check incomplete")
		}
		_, _ = fmt.Fprintf(h, "path:%d:%s\x00", len(rel), rel)
		info, lerr := root.Lstat(rel)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) || hasNonDirAncestor(root, rel) {
				_, _ = io.WriteString(h, "missing\x00")
				continue
			}
			return "", security.VerifyFailedError("cannot inspect workspace file for verification integrity")
		}
		mode := info.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			target, rerr := root.Readlink(rel)
			if rerr != nil {
				return "", security.SymlinkBlockedError("broken_symlink")
			}
			_, _ = fmt.Fprintf(h, "symlink:%d:%s\x00", len(target), target)
		case mode.IsRegular():
			f, oerr := openRegularNonBlocking(root, rel)
			if oerr != nil {
				return "", security.VerifyFailedError("cannot open workspace file for verification integrity")
			}
			actualInfo, serr := f.Stat()
			if serr != nil || !actualInfo.Mode().IsRegular() || !os.SameFile(info, actualInfo) {
				_ = f.Close()
				return "", security.SymlinkBlockedError("concurrent_workspace_mutation")
			}
			if actualInfo.Size() > maxSnapshotFileBytes {
				_ = f.Close()
				return "", security.InvalidInputError("workspace file exceeds size limit")
			}
			_, _ = fmt.Fprintf(h, "regular:%o:%d:", actualInfo.Mode().Perm()&0o111, actualInfo.Size())
			n, copyErr := io.Copy(h, io.LimitReader(f, maxSnapshotFileBytes+1))
			closeErr := f.Close()
			if copyErr != nil || closeErr != nil || n != actualInfo.Size() {
				return "", security.VerifyFailedError("cannot read workspace file for verification integrity")
			}
			_, _ = io.WriteString(h, "\x00")
		case mode.IsDir():
			_, _ = io.WriteString(h, "dir\x00")
		default:
			return "", security.PathDeniedError("workspace contains unsupported special file")
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hasNonDirAncestor(root *os.Root, relSlash string) bool {
	parts := strings.Split(relSlash, "/")
	for i := 1; i < len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		info, err := root.Lstat(prefix)
		if err != nil {
			return errors.Is(err, os.ErrNotExist)
		}
		if !info.IsDir() {
			return true
		}
	}
	return false
}
