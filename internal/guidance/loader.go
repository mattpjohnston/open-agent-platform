// Package guidance provides progressive, security-hardened loading of hierarchical
// AGENTS.md / CLAUDE.md instructions, YAML glob-scoped SKILL.md definitions,
// scoped .agents/checks/*.md review invariants, cache-safe tail formatting, and
// fail-closed skill-scoped MCP server allowlist narrowing.
package guidance

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// DefaultMaxFileBytes caps any single guidance, skill, or check file at 64 KiB.
	DefaultMaxFileBytes = 64 << 10
	// DefaultMaxTotalBytes caps total injected guidance + active skill content at 192 KiB.
	DefaultMaxTotalBytes = 192 << 10

	maxFrontmatterBytes      = 16 << 10
	boundaryScanOverlapBytes = 4 << 10
	maxSkillsPerSource       = 256
	maxChecksPerRepo         = 128
	maxPatternRunes          = 256
)

// GuidanceDoc represents one hierarchical AGENTS.md (or fallback CLAUDE.md) instruction file.
type GuidanceDoc struct {
	Path        string   `json:"path"`
	ScopeDir    string   `json:"scope_dir"`
	Source      string   `json:"source"` // "agents_md" | "claude_md"
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Globs       []string `json:"globs,omitempty"`
	AlwaysApply bool     `json:"always_apply,omitempty"`
	Content     string   `json:"content"`
	Bytes       int      `json:"bytes"`
	Truncated   bool     `json:"truncated,omitempty"`
	Redacted    bool     `json:"redacted,omitempty"`
}

// SkillDoc represents one discovered SKILL.md from repo .agents/skills/ or optional host user dir.
type SkillDoc struct {
	Name                string   `json:"name"`
	Description         string   `json:"description,omitempty"`
	Path                string   `json:"path"`
	Origin              string   `json:"origin"` // "repo" | "user"
	Globs               []string `json:"globs,omitempty"`
	MCPServers          []string `json:"mcp_servers,omitempty"`
	MCPServersSpecified bool     `json:"mcp_servers_specified,omitempty"`
	AllowedTools        []string `json:"allowed_tools,omitempty"`
	AlwaysApply         bool     `json:"always_apply,omitempty"`
	Pinned              bool     `json:"pinned,omitempty"`
	Active              bool     `json:"active"`
	Content             string   `json:"content,omitempty"`
	Bytes               int      `json:"bytes"`
	Truncated           bool     `json:"truncated,omitempty"`
	Redacted            bool     `json:"redacted,omitempty"`
}

// LoadOptions configures progressive discovery of guidance docs, skills, and checks.
type LoadOptions struct {
	RepoRoot      string
	TargetDir     string
	TouchedPaths  []string
	PinnedSkills  []string
	UserSkillsDir string
	MaxFileBytes  int
	MaxTotalBytes int
	Backstop      *security.SecretBackstop
	Canary        *security.Canary
}

// Bundle contains deterministically ordered, scanned, and budgeted guidance artifacts.
type Bundle struct {
	Docs            []GuidanceDoc `json:"guidance_docs"`
	AvailableSkills []SkillDoc    `json:"available_skills"`
	ActiveSkills    []SkillDoc    `json:"active_skills"`
	Checks          []CheckDoc    `json:"checks"`
	MatchedChecks   []CheckDoc    `json:"matched_checks"`
	Warnings        []string      `json:"warnings,omitempty"`
	MCPFailClosed   bool          `json:"mcp_fail_closed,omitempty"`
	TotalBytes      int           `json:"total_bytes"`
	Redacted        bool          `json:"redacted,omitempty"`
}

type stringOrList []string

func (s *stringOrList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		var one string
		if err := value.Decode(&one); err != nil {
			return err
		}
		trimmed := strings.TrimSpace(one)
		if trimmed != "" {
			*s = []string{trimmed}
		} else {
			*s = []string{}
		}
		return nil
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		out := make([]string, 0, len(list))
		for _, item := range list {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		*s = out
		return nil
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
		return errors.New("frontmatter list field must be string or string list")
	default:
		return errors.New("frontmatter list field must be string or string list")
	}
}

type frontmatterScalar string

func (s *frontmatterScalar) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		var out string
		if err := value.Decode(&out); err != nil {
			return err
		}
		*s = frontmatterScalar(out)
		return nil
	case yaml.SequenceNode:
		// SecretBackstop.Redact replaces bare YAML scalar secrets ("description: ghp_...")
		// with "[REDACTED]", which YAML parses as a single-element flow sequence ["REDACTED"].
		if len(value.Content) == 1 && value.Content[0].Kind == yaml.ScalarNode && value.Content[0].Value == "REDACTED" {
			*s = "[REDACTED]"
			return nil
		}
		return errors.New("frontmatter scalar field must be a string")
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
		return errors.New("frontmatter scalar field must be a string")
	default:
		return errors.New("frontmatter scalar field must be a string")
	}
}

type docFrontmatter struct {
	Name         frontmatterScalar `yaml:"name"`
	Description  frontmatterScalar `yaml:"description"`
	Globs        stringOrList      `yaml:"globs"`
	Paths        stringOrList      `yaml:"paths"`
	MCPServers   *stringOrList     `yaml:"mcp_servers"`
	AllowedTools stringOrList      `yaml:"allowed_tools"`
	AlwaysApply  bool              `yaml:"always_apply"`
	Severity     frontmatterScalar `yaml:"severity"`
	Harness      frontmatterScalar `yaml:"harness"`
	Model        frontmatterScalar `yaml:"model"`
}

// Load discovers hierarchical AGENTS.md/CLAUDE.md files, repo & optional user SKILL.md files,
// and repo .agents/checks/*.md invariants strictly inside os.OpenRoot-confined boundaries.
// Any .mcp.json file, symlink inside repo roots, or canary leak fails closed.
func Load(opts LoadOptions) (Bundle, error) {
	backstop := opts.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	maxFile := opts.MaxFileBytes
	if maxFile <= 0 {
		maxFile = DefaultMaxFileBytes
	}
	maxTotal := opts.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = DefaultMaxTotalBytes
	}

	root, canonicalRepo, err := openConfinedRoot(opts.RepoRoot)
	if err != nil {
		return Bundle{}, err
	}
	defer func() { _ = root.Close() }()

	normTargetDir, err := normalizeScopeDir(opts.TargetDir)
	if err != nil {
		return Bundle{}, err
	}
	normTouched, err := normalizeTouchedPaths(opts.TouchedPaths)
	if err != nil {
		return Bundle{}, err
	}

	pinnedSet := make(map[string]bool, len(opts.PinnedSkills))
	for _, rawPin := range opts.PinnedSkills {
		trimmed := strings.TrimSpace(rawPin)
		if trimmed == "" {
			continue
		}
		if opts.Canary != nil {
			if cerr := opts.Canary.Scan([]byte(trimmed)); cerr != nil {
				return Bundle{}, cerr
			}
		}
		if err := backstop.Check([]byte(trimmed)); err != nil {
			return Bundle{}, err
		}
		pinnedSet[strings.ToLower(trimmed)] = true
	}

	dirs, err := safeGuidanceDirs(root, normTargetDir, normTouched)
	if err != nil {
		return Bundle{}, err
	}
	if err := checkNoMCPJSONInDirs(root, dirs); err != nil {
		return Bundle{}, err
	}
	if err := checkNoMCPJSONInAgentsTree(root); err != nil {
		return Bundle{}, err
	}

	var bundle Bundle
	remaining := maxTotal

	for _, dir := range dirs {
		doc, found, derr := loadDirGuidanceDoc(root, dir, normTargetDir, normTouched, maxFile, backstop, opts.Canary)
		if derr != nil {
			return Bundle{}, derr
		}
		if !found {
			continue
		}
		if doc.Redacted {
			bundle.Redacted = true
		}
		if remaining <= 0 {
			continue
		}
		if len(doc.Content) > remaining {
			doc.Content = TruncateUTF8(doc.Content, remaining)
			doc.Truncated = true
			doc.Bytes = len(doc.Content)
		}
		remaining -= doc.Bytes
		bundle.TotalBytes += doc.Bytes
		bundle.Docs = append(bundle.Docs, doc)
	}

	repoSkillRes, err := loadSkillsFromRoot(root, ".agents/skills", "repo", pinnedSet, maxFile, backstop, opts.Canary)
	if err != nil {
		return Bundle{}, err
	}
	repoSkills := repoSkillRes.skills
	if repoSkillRes.redacted {
		bundle.Redacted = true
	}
	bundle.Warnings = append(bundle.Warnings, repoSkillRes.warnings...)
	if repoSkillRes.mcpFailClosed {
		bundle.MCPFailClosed = true
	}

	allSkillsByKey := make(map[string]SkillDoc, len(repoSkills))
	for _, sk := range repoSkills {
		allSkillsByKey[strings.ToLower(sk.Name)] = sk
	}

	if userDir := strings.TrimSpace(opts.UserSkillsDir); userDir != "" {
		userSkillRes, uerr := loadUserSkills(userDir, pinnedSet, maxFile, backstop, opts.Canary)
		if uerr != nil {
			return Bundle{}, uerr
		}
		if userSkillRes.redacted {
			bundle.Redacted = true
		}
		bundle.Warnings = append(bundle.Warnings, userSkillRes.warnings...)
		if userSkillRes.mcpFailClosed {
			bundle.MCPFailClosed = true
		}
		for _, sk := range userSkillRes.skills {
			key := strings.ToLower(sk.Name)
			if _, exists := allSkillsByKey[key]; !exists {
				allSkillsByKey[key] = sk
			}
		}
	}

	available := make([]SkillDoc, 0, len(allSkillsByKey))
	for _, sk := range allSkillsByKey {
		key := strings.ToLower(sk.Name)
		sk.Pinned = pinnedSet[key]
		sk.Active = sk.Pinned || sk.AlwaysApply || matchesAnyTarget(sk.Globs, normTargetDir, normTouched)
		available = append(available, sk)
	}
	sort.Slice(available, func(i, j int) bool {
		if available[i].Origin != available[j].Origin {
			return available[i].Origin < available[j].Origin
		}
		return strings.ToLower(available[i].Name) < strings.ToLower(available[j].Name)
	})

	activeCandidates := make([]SkillDoc, 0)
	for _, sk := range available {
		if sk.Active {
			activeCandidates = append(activeCandidates, sk)
		}
	}
	sort.Slice(activeCandidates, func(i, j int) bool {
		if activeCandidates[i].Pinned != activeCandidates[j].Pinned {
			return activeCandidates[i].Pinned
		}
		if activeCandidates[i].AlwaysApply != activeCandidates[j].AlwaysApply {
			return activeCandidates[i].AlwaysApply
		}
		return strings.ToLower(activeCandidates[i].Name) < strings.ToLower(activeCandidates[j].Name)
	})

	activeOut := make([]SkillDoc, 0, len(activeCandidates))
	for _, sk := range activeCandidates {
		if remaining <= 0 {
			if len(sk.Content) > 0 {
				sk.Content = ""
				sk.Bytes = 0
				sk.Truncated = true
			}
			activeOut = append(activeOut, sk)
			continue
		}
		if len(sk.Content) > remaining {
			sk.Content = TruncateUTF8(sk.Content, remaining)
			sk.Truncated = true
			sk.Bytes = len(sk.Content)
		}
		remaining -= sk.Bytes
		bundle.TotalBytes += sk.Bytes
		activeOut = append(activeOut, sk)
	}

	// Clear full body from AvailableSkills metadata list so callers inspecting available
	// skills do not accidentally dump inactive skill bodies into prompts.
	availMeta := make([]SkillDoc, len(available))
	for i, sk := range available {
		sk.Content = ""
		availMeta[i] = sk
	}
	bundle.AvailableSkills = availMeta
	bundle.ActiveSkills = activeOut

	checks, err := discoverChecksFromRoot(root, canonicalRepo, maxFile, backstop, opts.Canary)
	if err != nil {
		return Bundle{}, err
	}
	for _, chk := range checks {
		if chk.Redacted {
			bundle.Redacted = true
		}
	}
	bundle.Checks = checks
	bundle.MatchedChecks = MatchChecks(checks, normTouched)

	return bundle, nil
}

// FormatGuidanceTail renders active hierarchical guidance docs and triggered/pinned skills
// into a deterministic [guidance] tail block suitable for injection AFTER the immutable
// system prompt prefix without invalidating prompt caches.
func FormatGuidanceTail(b Bundle) string {
	if len(b.Docs) == 0 && len(b.ActiveSkills) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("[guidance]\n")
	for _, doc := range b.Docs {
		body := strings.TrimSpace(doc.Content)
		if body == "" {
			continue
		}
		_, _ = fmt.Fprintf(&out, "## %s (%s)\n%s\n\n", doc.Path, doc.Source, body)
	}
	for _, sk := range b.ActiveSkills {
		body := strings.TrimSpace(sk.Content)
		if body == "" {
			continue
		}
		reason := "glob"
		switch {
		case sk.Pinned:
			reason = "pinned"
		case sk.AlwaysApply:
			reason = "always_apply"
		}
		_, _ = fmt.Fprintf(&out, "## skill:%s (%s, %s)\n%s\n\n", sk.Name, sk.Origin, reason, body)
	}
	trimmed := strings.TrimSpace(out.String())
	if trimmed == "[guidance]" {
		return ""
	}
	return trimmed
}

// HasExplicitMCPScope reports whether any active skill explicitly declares mcp_servers
// (including an explicit empty list mcp_servers: []).
func (b Bundle) HasExplicitMCPScope() bool {
	for _, sk := range b.ActiveSkills {
		if sk.Active && (sk.MCPServersSpecified || len(sk.MCPServers) > 0) {
			return true
		}
	}
	return false
}

// FilterBundleMCPServers narrows hostAllowlist for a loaded Bundle, failing closed
// (returning empty slice = deny all) when any malformed skill required MCP fail-closed.
func FilterBundleMCPServers(hostAllowlist []string, b Bundle) []string {
	if b.MCPFailClosed {
		return []string{}
	}
	return FilterAllowedMCPServers(hostAllowlist, b.ActiveSkills)
}

// FilterAllowedMCPServers narrows the host oap.yaml MCP server allowlist according to
// active skill declarations. A skill may ONLY narrow servers already present in
// hostAllowlist (effective ⊆ hostAllowlist) and can NEVER grant new servers or load .mcp.json.
func FilterAllowedMCPServers(hostAllowlist []string, activeSkills []SkillDoc) []string {
	hostSet := make(map[string]string, len(hostAllowlist))
	for _, raw := range hostAllowlist {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.EqualFold(trimmed, ".mcp.json") {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, exists := hostSet[key]; !exists {
			hostSet[key] = trimmed
		}
	}
	if len(hostSet) == 0 {
		return nil
	}

	anySkillSpecified := false
	requested := make(map[string]bool)
	for _, sk := range activeSkills {
		if !sk.Active {
			continue
		}
		if sk.MCPServersSpecified || len(sk.MCPServers) > 0 {
			anySkillSpecified = true
			for _, srv := range sk.MCPServers {
				key := strings.ToLower(strings.TrimSpace(srv))
				if key != "" {
					requested[key] = true
				}
			}
		}
	}

	out := make([]string, 0, len(hostSet))
	for key, canonical := range hostSet {
		if !anySkillSpecified || requested[key] {
			out = append(out, canonical)
		}
	}
	sort.Strings(out)
	return out
}

func openConfinedRoot(dir string) (*os.Root, string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || security.HasASCIIControlBytes(trimmed) {
		return nil, "", security.InvalidInputError("guidance root directory must not be empty")
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot resolve guidance root directory")
	}
	canonical, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return nil, "", security.PathDeniedError("guidance root directory does not exist")
	}
	info, err := os.Stat(canonical)
	if err != nil || !info.IsDir() {
		return nil, "", security.PathDeniedError("guidance root path is not a directory")
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return nil, "", security.SymlinkBlockedError("cannot open confined guidance root")
	}
	return root, canonical, nil
}

func normalizeScopeDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." {
		return ".", nil
	}
	if security.HasASCIIControlBytes(trimmed) || strings.ContainsRune(trimmed, '\\') {
		return "", security.PathDeniedError("invalid guidance target directory")
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", security.PathDeniedError("guidance target directory must be repo-relative")
	}
	cleaned := path.Clean(strings.TrimPrefix(trimmed, "./"))
	if cleaned == "." {
		return ".", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", security.PathDeniedError("guidance target directory escapes repository root")
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if strings.EqualFold(seg, ".mcp.json") {
			return "", security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
		}
		if strings.EqualFold(seg, ".git") || seg == ".." {
			return "", security.PathDeniedError("guidance target directory references forbidden path")
		}
	}
	return cleaned, nil
}

func normalizeTouchedPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		for _, seg := range strings.Split(strings.ReplaceAll(trimmed, "\\", "/"), "/") {
			if strings.EqualFold(seg, ".mcp.json") {
				return nil, security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
			}
		}
		safe, err := domain.NewSafeRelPath(trimmed)
		if err != nil {
			return nil, security.PathDeniedError("touched path must be a safe repository-relative path")
		}
		p := safe.String()
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// safeGuidanceDirs walks downward segment-by-segment for directories derived from targetDir
// and touched paths. It stops gracefully at the first symlink or non-directory (ENOTDIR) so
// symlinked monorepo subtrees or accidental "README.md/foo.go" touched paths never brick a
// session, while preserving strict fail-closed checks on root, .agents/**, guidance files,
// and .mcp.json.
func safeGuidanceDirs(root *os.Root, targetDir string, touched []string) ([]string, error) {
	dirSet := map[string]bool{".": true}
	walkChain := func(relDir string) error {
		if relDir == "" || relDir == "." {
			return nil
		}
		parts := strings.Split(relDir, "/")
		cur := ""
		for _, seg := range parts {
			if seg == "" || seg == "." {
				continue
			}
			if seg == ".." {
				return security.PathDeniedError("path traversal segment forbidden")
			}
			if strings.EqualFold(seg, ".mcp.json") {
				return security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
			}
			if cur == "" {
				cur = seg
			} else {
				cur = cur + "/" + seg
			}
			info, err := root.Lstat(cur)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
					return nil
				}
				return security.SymlinkBlockedError("cannot inspect path inside confined guidance root")
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return nil
			}
			dirSet[cur] = true
		}
		return nil
	}
	if err := walkChain(targetDir); err != nil {
		return nil, err
	}
	for _, f := range touched {
		parent := path.Dir(f)
		if parent != "." && parent != "" {
			if err := walkChain(parent); err != nil {
				return nil, err
			}
		}
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool {
		di := dirDepth(dirs[i])
		dj := dirDepth(dirs[j])
		if di != dj {
			return di < dj
		}
		return dirs[i] < dirs[j]
	})
	return dirs, nil
}

func dirDepth(d string) int {
	if d == "." || d == "" {
		return 0
	}
	return strings.Count(d, "/") + 1
}

func checkNoSymlinkPathSegments(root *os.Root, rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return security.PathDeniedError("path traversal segment forbidden")
		}
		if strings.EqualFold(seg, ".mcp.json") {
			return security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return err
			}
			return security.SymlinkBlockedError("cannot inspect path inside confined root")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return security.SymlinkBlockedError("symlink rejected inside confined guidance root")
		}
	}
	return nil
}

func checkDirHasNoMCPJSON(root *os.Root, dirRel string) error {
	if dirRel != "." && dirRel != "" {
		if err := checkNoSymlinkPathSegments(root, dirRel); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
	}
	f, err := root.Open(dirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return security.PathDeniedError("cannot inspect repository directory")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.IsDir() {
		return nil
	}
	entries, err := f.ReadDir(-1)
	if err != nil {
		return security.PathDeniedError("cannot list repository directory")
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.Name(), ".mcp.json") {
			return security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
		}
	}
	return nil
}

func checkNoMCPJSONInDirs(root *os.Root, dirs []string) error {
	for _, d := range dirs {
		if err := checkDirHasNoMCPJSON(root, d); err != nil {
			return err
		}
	}
	return nil
}

func checkNoMCPJSONInAgentsTree(root *os.Root) error {
	return walkDirNoMCPJSONConfined(root, ".agents", 0)
}

func walkDirNoMCPJSONConfined(root *os.Root, dirRel string, depth int) error {
	const maxAgentsWalkDepth = 16
	if depth > maxAgentsWalkDepth {
		return security.PathDeniedError("agents directory nesting exceeds maximum depth")
	}
	if err := checkNoSymlinkPathSegments(root, dirRel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	f, err := root.Open(dirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return security.PathDeniedError("cannot inspect agents directory")
	}
	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return security.PathDeniedError("cannot stat agents directory")
	}
	if !info.IsDir() {
		_ = f.Close()
		return nil
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return security.PathDeniedError("cannot list agents directory")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.EqualFold(name, ".mcp.json") {
			return security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
		}
		childRel := dirRel + "/" + name
		linfo, lerr := root.Lstat(childRel)
		if lerr != nil {
			return security.PathDeniedError("cannot inspect agents entry")
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return security.SymlinkBlockedError("symlink rejected inside agents directory")
		}
		if linfo.IsDir() {
			if err := walkDirNoMCPJSONConfined(root, childRel, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func readRegularFileConfined(
	root *os.Root,
	rel string,
	maxBytes int,
	backstop *security.SecretBackstop,
	canary *security.Canary,
) ([]byte, bool, bool, bool, error) {
	if err := checkNoSymlinkPathSegments(root, rel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, false, false, nil
		}
		return nil, false, false, false, err
	}
	info, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, false, false, nil
		}
		return nil, false, false, false, security.PathDeniedError("cannot stat guidance file")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, false, false, security.SymlinkBlockedError("symlink file rejected inside confined root")
	}
	if !info.Mode().IsRegular() {
		return nil, false, false, false, security.PathDeniedError("guidance target must be a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, false, false, false, security.PathDeniedError("cannot open confined guidance file")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(info, fi) {
		return nil, false, false, false, security.SymlinkBlockedError("guidance file changed during confined read")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	// Read a bounded lookahead overlap past maxBytes so canaries and secrets straddling
	// the truncation boundary are detected and redacted in full before truncation.
	readCap := int64(maxBytes) + boundaryScanOverlapBytes
	limited, err := io.ReadAll(io.LimitReader(f, readCap+1))
	if err != nil {
		return nil, false, false, false, security.PathDeniedError("cannot read confined guidance file")
	}
	hitReadCap := int64(len(limited)) > readCap

	if canary != nil {
		if cerr := canary.Scan(limited); cerr != nil {
			return nil, true, false, false, cerr
		}
	}
	cleanText, redacted, rerr := backstop.Redact(string(limited))
	if rerr != nil {
		return nil, true, false, redacted, rerr
	}
	if canary != nil {
		if cerr := canary.Scan([]byte(cleanText)); cerr != nil {
			return nil, true, false, redacted, cerr
		}
	}

	truncated := hitReadCap
	if len(cleanText) > maxBytes {
		cleanText = TruncateUTF8(cleanText, maxBytes)
		truncated = true
	}
	return []byte(cleanText), true, truncated, redacted, nil
}

func parseFrontmatterAndBody(raw []byte) (docFrontmatter, string, error) {
	text := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return docFrontmatter{}, norm, nil
	}
	rest := norm[4:]
	endIdx := -1
	offset := 0
	for {
		nl := strings.IndexByte(rest[offset:], '\n')
		var line string
		var nextOff int
		if nl < 0 {
			line = rest[offset:]
			nextOff = len(rest)
		} else {
			line = rest[offset : offset+nl]
			nextOff = offset + nl + 1
		}
		if strings.TrimSpace(line) == "---" {
			endIdx = offset
			rest = rest[nextOff:]
			break
		}
		if nl < 0 {
			break
		}
		offset = nextOff
	}
	if endIdx < 0 {
		return docFrontmatter{}, "", security.InvalidInputError("unterminated yaml frontmatter delimiter")
	}
	fmRaw := norm[4 : 4+endIdx]
	if len(fmRaw) > maxFrontmatterBytes {
		return docFrontmatter{}, "", security.InvalidInputError("yaml frontmatter exceeds maximum size")
	}
	var fm docFrontmatter
	dec := yaml.NewDecoder(bytes.NewReader([]byte(fmRaw)))
	if err := dec.Decode(&fm); err != nil && !errors.Is(err, io.EOF) {
		return docFrontmatter{}, "", security.InvalidInputError("malformed yaml frontmatter")
	}
	return fm, strings.TrimLeft(rest, "\n"), nil
}

func scrubGuidanceText(raw string, backstop *security.SecretBackstop, canary *security.Canary) (string, bool, error) {
	if canary != nil {
		if err := canary.Scan([]byte(raw)); err != nil {
			return "", false, err
		}
	}
	clean, redacted, err := backstop.Redact(raw)
	if err != nil {
		return "", redacted, err
	}
	if canary != nil {
		if err := canary.Scan([]byte(clean)); err != nil {
			return "", redacted, err
		}
	}
	return clean, redacted, nil
}

func scrubStringList(items []string, backstop *security.SecretBackstop, canary *security.Canary) ([]string, bool, error) {
	if len(items) == 0 {
		return nil, false, nil
	}
	out := make([]string, 0, len(items))
	anyRedacted := false
	for _, it := range items {
		clean, red, err := scrubGuidanceText(strings.TrimSpace(it), backstop, canary)
		if err != nil {
			return nil, anyRedacted, err
		}
		if red {
			anyRedacted = true
		}
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out, anyRedacted, nil
}

func mergeGlobs(globs, paths []string) []string {
	seen := make(map[string]bool, len(globs)+len(paths))
	out := make([]string, 0, len(globs)+len(paths))
	for _, list := range [][]string{globs, paths} {
		for _, g := range list {
			trimmed := strings.TrimSpace(g)
			if trimmed == "" || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func loadDirGuidanceDoc(
	root *os.Root,
	dirRel string,
	targetDir string,
	touched []string,
	maxFile int,
	backstop *security.SecretBackstop,
	canary *security.Canary,
) (GuidanceDoc, bool, error) {
	candidates := []struct {
		file   string
		source string
	}{
		{file: "AGENTS.md", source: "agents_md"},
		{file: "CLAUDE.md", source: "claude_md"},
	}

	for _, cand := range candidates {
		rel := cand.file
		if dirRel != "." && dirRel != "" {
			rel = dirRel + "/" + cand.file
		}
		raw, found, truncated, fileRed, err := readRegularFileConfined(root, rel, maxFile, backstop, canary)
		if err != nil {
			return GuidanceDoc{}, false, err
		}
		if !found {
			continue
		}
		fm, body, err := parseFrontmatterAndBody(raw)
		if err != nil {
			return GuidanceDoc{}, false, err
		}
		globs := mergeGlobs(fm.Globs, fm.Paths)
		if len(globs) > 0 && !fm.AlwaysApply {
			if !matchesScopedGlobs(dirRel, globs, targetDir, touched) {
				return GuidanceDoc{}, false, nil
			}
		}
		cleanBody, bodyRed, err := scrubGuidanceText(body, backstop, canary)
		if err != nil {
			return GuidanceDoc{}, false, err
		}
		cleanName, nameRed, err := scrubGuidanceText(strings.TrimSpace(string(fm.Name)), backstop, canary)
		if err != nil {
			return GuidanceDoc{}, false, err
		}
		cleanDesc, descRed, err := scrubGuidanceText(strings.TrimSpace(string(fm.Description)), backstop, canary)
		if err != nil {
			return GuidanceDoc{}, false, err
		}
		cleanGlobs, globRed, err := scrubStringList(globs, backstop, canary)
		if err != nil {
			return GuidanceDoc{}, false, err
		}
		return GuidanceDoc{
			Path:        rel,
			ScopeDir:    dirRel,
			Source:      cand.source,
			Name:        cleanName,
			Description: cleanDesc,
			Globs:       cleanGlobs,
			AlwaysApply: fm.AlwaysApply,
			Content:     cleanBody,
			Bytes:       len(cleanBody),
			Truncated:   truncated,
			Redacted:    fileRed || bodyRed || nameRed || descRed || globRed,
		}, true, nil
	}
	return GuidanceDoc{}, false, nil
}

type loadedSkillsResult struct {
	skills        []SkillDoc
	redacted      bool
	warnings      []string
	mcpFailClosed bool
}

func malformedSkillTriggersMCPFailClosed(raw []byte, dirName string, pinnedSet map[string]bool) bool {
	if pinnedSet[strings.ToLower(strings.TrimSpace(dirName))] {
		return true
	}
	low := strings.ToLower(string(raw))
	return strings.Contains(low, "mcp_servers") ||
		strings.Contains(low, "allowed_tools") ||
		strings.Contains(low, "always_apply")
}

func loadUserSkills(userSkillsDir string, pinnedSet map[string]bool, maxFile int, backstop *security.SecretBackstop, canary *security.Canary) (loadedSkillsResult, error) {
	trimmed := strings.TrimSpace(userSkillsDir)
	if trimmed == "" {
		return loadedSkillsResult{}, nil
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return loadedSkillsResult{}, security.PathDeniedError("cannot resolve user skills directory")
	}
	if _, serr := os.Stat(absDir); errors.Is(serr, os.ErrNotExist) {
		return loadedSkillsResult{}, nil
	}
	root, _, err := openConfinedRoot(absDir)
	if err != nil {
		return loadedSkillsResult{}, err
	}
	defer func() { _ = root.Close() }()
	if err := checkDirHasNoMCPJSON(root, "."); err != nil {
		return loadedSkillsResult{}, err
	}
	return loadSkillsFromRoot(root, ".", "user", pinnedSet, maxFile, backstop, canary)
}

func loadSkillsFromRoot(
	root *os.Root,
	skillsDirRel string,
	origin string,
	pinnedSet map[string]bool,
	maxFile int,
	backstop *security.SecretBackstop,
	canary *security.Canary,
) (loadedSkillsResult, error) {
	var res loadedSkillsResult
	if skillsDirRel != "." && skillsDirRel != "" {
		if err := checkNoSymlinkPathSegments(root, skillsDirRel); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return res, nil
			}
			return res, err
		}
	}
	f, err := root.Open(skillsDirRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, security.PathDeniedError("cannot open skills directory")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.IsDir() {
		return res, nil
	}
	entries, err := f.ReadDir(-1)
	if err != nil {
		return res, security.PathDeniedError("cannot list skills directory")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, entry := range entries {
		name := entry.Name()
		if strings.EqualFold(name, ".mcp.json") {
			return res, security.MCPDeniedError("repository .mcp.json configuration is blocked by host policy")
		}
		if strings.HasPrefix(name, ".") {
			continue
		}
		entryRel := name
		if skillsDirRel != "." && skillsDirRel != "" {
			entryRel = skillsDirRel + "/" + name
		}
		linfo, lerr := root.Lstat(entryRel)
		if lerr != nil {
			return res, security.PathDeniedError("cannot inspect skill entry")
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return res, security.SymlinkBlockedError("symlink rejected inside skills directory")
		}
		if !linfo.IsDir() {
			continue
		}
		if err := checkDirHasNoMCPJSON(root, entryRel); err != nil {
			return res, err
		}
		skillRel := entryRel + "/SKILL.md"
		raw, found, truncated, fileRed, rerr := readRegularFileConfined(root, skillRel, maxFile, backstop, canary)
		if rerr != nil {
			return res, rerr
		}
		if !found {
			continue
		}
		if fileRed {
			res.redacted = true
		}
		displayPath := skillRel
		if origin == "user" {
			displayPath = "user:" + name + "/SKILL.md"
		}
		fm, body, perr := parseFrontmatterAndBody(raw)
		if perr != nil {
			cleanWarnPath, pathRed, werr := scrubGuidanceText(displayPath, backstop, canary)
			if werr != nil {
				return res, werr
			}
			if pathRed {
				res.redacted = true
			}
			res.warnings = append(res.warnings, fmt.Sprintf("skipped malformed skill %s: %s", cleanWarnPath, perr.Error()))
			if malformedSkillTriggersMCPFailClosed(raw, name, pinnedSet) {
				res.mcpFailClosed = true
			}
			continue
		}
		skillName := strings.TrimSpace(string(fm.Name))
		if skillName == "" {
			skillName = name
		}
		cleanName, nameRed, err := scrubGuidanceText(skillName, backstop, canary)
		if err != nil {
			return res, err
		}
		cleanDesc, descRed, err := scrubGuidanceText(strings.TrimSpace(string(fm.Description)), backstop, canary)
		if err != nil {
			return res, err
		}
		cleanBody, bodyRed, err := scrubGuidanceText(body, backstop, canary)
		if err != nil {
			return res, err
		}
		globs := mergeGlobs(fm.Globs, fm.Paths)
		cleanGlobs, globRed, err := scrubStringList(globs, backstop, canary)
		if err != nil {
			return res, err
		}
		var mcpServers []string
		mcpSpecified := fm.MCPServers != nil
		var mcpRed bool
		if fm.MCPServers != nil {
			mcpServers, mcpRed, err = scrubStringList(*fm.MCPServers, backstop, canary)
			if err != nil {
				return res, err
			}
		}
		cleanTools, toolsRed, err := scrubStringList(fm.AllowedTools, backstop, canary)
		if err != nil {
			return res, err
		}
		red := fileRed || nameRed || descRed || bodyRed || globRed || mcpRed || toolsRed
		if red {
			res.redacted = true
		}

		res.skills = append(res.skills, SkillDoc{
			Name:                cleanName,
			Description:         cleanDesc,
			Path:                displayPath,
			Origin:              origin,
			Globs:               cleanGlobs,
			MCPServers:          mcpServers,
			MCPServersSpecified: mcpSpecified,
			AllowedTools:        cleanTools,
			AlwaysApply:         fm.AlwaysApply,
			Content:             cleanBody,
			Bytes:               len(cleanBody),
			Truncated:           truncated,
			Redacted:            red,
		})
		if len(res.skills) >= maxSkillsPerSource {
			break
		}
	}
	return res, nil
}

func matchesScopedGlobs(scopeDir string, globs []string, targetDir string, touched []string) bool {
	var candidates []string
	for _, f := range touched {
		candidates = append(candidates, f)
		if scopeDir != "." && scopeDir != "" && strings.HasPrefix(f, scopeDir+"/") {
			candidates = append(candidates, strings.TrimPrefix(f, scopeDir+"/"))
		}
	}
	if targetDir != "" && targetDir != "." {
		candidates = append(candidates, targetDir, targetDir+"/")
	}
	for _, cand := range candidates {
		for _, g := range globs {
			if matchGlob(g, cand) {
				return true
			}
		}
	}
	return false
}

func matchesAnyTarget(globs []string, targetDir string, touched []string) bool {
	if len(globs) == 0 {
		return false
	}
	for _, g := range globs {
		for _, f := range touched {
			if matchGlob(g, f) {
				return true
			}
		}
		if targetDir != "" && targetDir != "." {
			if matchGlob(g, targetDir) || matchGlob(g, targetDir+"/file") {
				return true
			}
		}
	}
	return false
}

// matchGlob matches filePath against pattern supporting '*', '?', and recursive '**'
// in strictly O(len(pattern) * len(filePath)) DP time without backtracking DoS.
func matchGlob(pattern, filePath string) bool {
	p := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/")), "./")
	s := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(filePath), "\\", "/")), "./")
	if p == "" || p == "." {
		return false
	}
	if p == "*" || p == "**" || p == "**/*" {
		return true
	}
	pr := []rune(p)
	sr := []rune(s)
	if len(pr) > maxPatternRunes {
		return false
	}
	// Segment-aware DP for ** combined with per-segment wildcard matching.
	pSegs := strings.Split(p, "/")
	sSegs := strings.Split(s, "/")
	m, n := len(pSegs), len(sSegs)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 1; i <= m; i++ {
		if pSegs[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}
	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if pSegs[i-1] == "**" {
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if dp[i-1][j-1] && matchSegment(pSegs[i-1], sSegs[j-1]) {
				dp[i][j] = true
			}
		}
	}
	_ = sr
	return dp[m][n]
}

func matchSegment(pat, seg string) bool {
	pr := []rune(pat)
	sr := []rune(seg)
	m, n := len(pr), len(sr)
	prev := make([]bool, n+1)
	curr := make([]bool, n+1)
	prev[0] = true
	for i := 1; i <= m; i++ {
		curr[0] = prev[0] && pr[i-1] == '*'
		for j := 1; j <= n; j++ {
			switch pr[i-1] {
			case '*':
				curr[j] = prev[j] || curr[j-1]
			case '?':
				curr[j] = prev[j-1]
			default:
				curr[j] = prev[j-1] && pr[i-1] == sr[j-1]
			}
		}
		prev, curr = curr, prev
		clear(curr)
	}
	return prev[n]
}

// TruncateUTF8 shortens s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && (s[i]&0xC0) == 0x80 {
		i--
	}
	return s[:i]
}
