package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultDiscoverMaxDepth = 3
	maxDiscoverMaxDepth     = 8
	maxDiscoveredRepos      = 256
)

// DiscoveredRepo summarizes one local git repository discovered via oap worker --discover-dirs.
type DiscoveredRepo struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// discoverLocalGitRepos safely scans comma-separated or repeatable root directories up to
// maxDepth, skipping symlinks, deduplicating canonical repository roots, and ignoring heavy
// dependency trees (node_modules, target, vendor, .git).
func discoverLocalGitRepos(rawDirs []string, maxDepth int) ([]DiscoveredRepo, error) {
	if maxDepth <= 0 {
		maxDepth = defaultDiscoverMaxDepth
	}
	if maxDepth > maxDiscoverMaxDepth {
		maxDepth = maxDiscoverMaxDepth
	}

	roots := make([]string, 0, len(rawDirs))
	for _, entry := range rawDirs {
		for _, part := range strings.Split(entry, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				roots = append(roots, trimmed)
			}
		}
	}
	if len(roots) == 0 {
		return nil, nil
	}

	seen := make(map[string]bool)
	discovered := make([]DiscoveredRepo, 0)

	for _, rootDir := range roots {
		absRoot, err := filepath.Abs(rootDir)
		if err != nil {
			return nil, security.InvalidInputError("cannot resolve --discover-dirs path")
		}
		linfo, lerr := os.Lstat(absRoot)
		if lerr != nil {
			return nil, security.PathDeniedError("discover directory does not exist")
		}
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.IsDir() {
			return nil, security.SymlinkBlockedError("--discover-dirs entry must be a non-symlink directory")
		}
		canonRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			return nil, security.InvalidInputError("cannot canonicalize --discover-dirs path")
		}

		walkErr := filepath.WalkDir(canonRoot, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return werr
			}
			if len(discovered) >= maxDiscoveredRepos {
				return fs.SkipAll
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			name := d.Name()
			if p != canonRoot && isIgnoredDiscoverDir(name) {
				return filepath.SkipDir
			}

			depth := relativeDirDepth(canonRoot, p)
			if depth > maxDepth {
				return filepath.SkipDir
			}

			// Detect non-symlink .git directory or git worktree pointer file.
			gitInfo, gerr := os.Lstat(filepath.Join(p, ".git"))
			if gerr == nil && gitInfo.Mode()&os.ModeSymlink == 0 && (gitInfo.IsDir() || gitInfo.Mode().IsRegular()) {
				canonRepo, cerr := filepath.EvalSymlinks(p)
				if cerr != nil {
					canonRepo = p
				}
				if !seen[canonRepo] {
					seen[canonRepo] = true
					discovered = append(discovered, DiscoveredRepo{
						Name: filepath.Base(canonRepo),
						Path: canonRepo,
					})
				}
				// Stop descending into nested directories of a discovered git repo.
				return filepath.SkipDir
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
			return nil, security.PathDeniedError("failed scanning --discover-dirs root")
		}
	}

	sort.Slice(discovered, func(i, j int) bool {
		if discovered[i].Path != discovered[j].Path {
			return discovered[i].Path < discovered[j].Path
		}
		return discovered[i].Name < discovered[j].Name
	})
	return discovered, nil
}

func relativeDirDepth(root, target string) int {
	if root == target {
		return 0
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." {
		return 0
	}
	return len(strings.Split(filepath.ToSlash(rel), "/"))
}

func isIgnoredDiscoverDir(name string) bool {
	switch name {
	case ".git", "node_modules", "target", "vendor", ".venv", "__pycache__", ".cache":
		return true
	default:
		return strings.HasPrefix(name, ".")
	}
}
