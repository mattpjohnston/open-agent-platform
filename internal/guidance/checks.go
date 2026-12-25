package guidance

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// CheckDoc defines one scoped repository review invariant loaded from .agents/checks/*.md.
type CheckDoc struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Path        string   `json:"path"`
	Globs       []string `json:"globs,omitempty"`
	Severity    string   `json:"severity"` // "low" | "medium" | "high" | "critical"
	Harness     string   `json:"harness,omitempty"`
	Model       string   `json:"model,omitempty"`
	Prompt      string   `json:"prompt"`
	Redacted    bool     `json:"redacted,omitempty"`
}

// DiscoverChecks loads all non-symlink regular .agents/checks/*.md review checks inside
// repoRoot via os.OpenRoot confinement, enforcing SecretBackstop, Canary, and .mcp.json bans.
func DiscoverChecks(repoRoot string, backstop *security.SecretBackstop, canary *security.Canary) ([]CheckDoc, error) {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	root, canonical, err := openConfinedRoot(repoRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	if err := checkDirHasNoMCPJSON(root, "."); err != nil {
		return nil, err
	}
	if err := checkNoMCPJSONInAgentsTree(root); err != nil {
		return nil, err
	}
	return discoverChecksFromRoot(root, canonical, DefaultMaxFileBytes, backstop, canary)
}

func discoverChecksFromRoot(
	root *os.Root,
	_ string,
	maxFile int,
	backstop *security.SecretBackstop,
	canary *security.Canary,
) ([]CheckDoc, error) {
	const checksDir = ".agents/checks"
	if err := checkNoSymlinkPathSegments(root, checksDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	f, err := root.Open(checksDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, security.PathDeniedError("cannot open checks directory")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.IsDir() {
		return nil, nil
	}
	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, security.PathDeniedError("cannot list checks directory")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var checks []CheckDoc
	for _, entry := range entries {
		name := entry.Name()
		if strings.EqualFold(name, ".mcp.json") {
			return nil, security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
		}
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".md") {
			continue
		}
		rel := checksDir + "/" + name
		raw, found, _, fileRed, rerr := readRegularFileConfined(root, rel, maxFile, backstop, canary)
		if rerr != nil {
			return nil, rerr
		}
		if !found {
			continue
		}
		fm, body, perr := parseFrontmatterAndBody(raw)
		if perr != nil {
			return nil, perr
		}
		sev, err := normalizeCheckSeverity(string(fm.Severity))
		if err != nil {
			return nil, err
		}
		harnessName := strings.ToLower(strings.TrimSpace(string(fm.Harness)))
		if harnessName != "" && !domain.ValidCraftHarnessName(harnessName) {
			return nil, security.InvalidInputError("check frontmatter specifies unsupported harness")
		}
		checkName := strings.TrimSpace(string(fm.Name))
		if checkName == "" {
			checkName = strings.TrimSuffix(name, filepath.Ext(name))
		}
		cleanName, nameRed, err := scrubGuidanceText(checkName, backstop, canary)
		if err != nil {
			return nil, err
		}
		cleanDesc, descRed, err := scrubGuidanceText(strings.TrimSpace(string(fm.Description)), backstop, canary)
		if err != nil {
			return nil, err
		}
		cleanModel, modelRed, err := scrubGuidanceText(strings.TrimSpace(string(fm.Model)), backstop, canary)
		if err != nil {
			return nil, err
		}
		cleanPrompt, promptRed, err := scrubGuidanceText(strings.TrimSpace(body), backstop, canary)
		if err != nil {
			return nil, err
		}
		if cleanPrompt == "" {
			continue
		}
		globs := mergeGlobs(fm.Globs, fm.Paths)
		cleanGlobs, globRed, err := scrubStringList(globs, backstop, canary)
		if err != nil {
			return nil, err
		}
		checks = append(checks, CheckDoc{
			Name:        cleanName,
			Description: cleanDesc,
			Path:        rel,
			Globs:       cleanGlobs,
			Severity:    sev,
			Harness:     harnessName,
			Model:       cleanModel,
			Prompt:      cleanPrompt,
			Redacted:    fileRed || nameRed || descRed || modelRed || promptRed || globRed,
		})
		if len(checks) >= maxChecksPerRepo {
			break
		}
	}
	return checks, nil
}

// MatchChecks returns checks whose globs intersect changedFiles (or global checks with
// empty or universal wildcard globs) in deterministic order.
func MatchChecks(checks []CheckDoc, changedFiles []string) []CheckDoc {
	if len(checks) == 0 || len(changedFiles) == 0 {
		return nil
	}
	var matched []CheckDoc
	for _, chk := range checks {
		if checkMatchesFiles(chk.Globs, changedFiles) {
			matched = append(matched, chk)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Path != matched[j].Path {
			return matched[i].Path < matched[j].Path
		}
		return matched[i].Name < matched[j].Name
	})
	return matched
}

func checkMatchesFiles(globs, changedFiles []string) bool {
	if len(globs) == 0 {
		return true
	}
	for _, g := range globs {
		for _, f := range changedFiles {
			if matchGlob(g, f) {
				return true
			}
		}
	}
	return false
}

func normalizeCheckSeverity(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "medium":
		return "medium", nil
	case "low":
		return "low", nil
	case "high":
		return "high", nil
	case "critical":
		return "critical", nil
	default:
		return "", security.InvalidInputError("check severity must be low, medium, high, or critical")
	}
}
