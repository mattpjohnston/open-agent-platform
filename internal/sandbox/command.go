package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultCommandRunnerTimeout  = 2 * time.Minute
	maxCommandPluginResponseSize = 16 << 20
	maxCommandPluginStdinSize    = 4 << 20
)

// CommandRunner delegates sandbox lifecycle operations to an external executable speaking
// the out-of-process JSON-over-stdio domain.PluginProtocol ("oap.plugin.v1").
type CommandRunner struct {
	RunnerName string
	Command    []string
	Timeout    time.Duration
}

type runnerPluginRequest struct {
	Protocol         string            `json:"protocol"`
	Op               string            `json:"op"`
	RunID            string            `json:"run_id"`
	RepoDir          string            `json:"repo_dir,omitempty"`
	Image            string            `json:"image,omitempty"`
	Dockerfile       string            `json:"dockerfile,omitempty"`
	Setup            []string          `json:"setup,omitempty"`
	ProxySocketPath  string            `json:"proxy_socket_path,omitempty"`
	PlaceholderToken string            `json:"placeholder_token,omitempty"`
	WorkDir          string            `json:"work_dir,omitempty"`
	Meta             map[string]string `json:"meta,omitempty"`
	Argv             []string          `json:"argv,omitempty"`
	Env              []string          `json:"env,omitempty"`
	Dir              string            `json:"dir,omitempty"`
	Stdin            string            `json:"stdin,omitempty"`
}

type runnerPluginResponse struct {
	Protocol string            `json:"protocol"`
	Image    string            `json:"image,omitempty"`
	WorkDir  string            `json:"work_dir,omitempty"`
	ExitCode int               `json:"exit_code,omitempty"`
	Stdout   string            `json:"stdout,omitempty"`
	Stderr   string            `json:"stderr,omitempty"`
	Diff     string            `json:"diff,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// Name returns the configured runner name or "command".
func (c *CommandRunner) Name() string {
	if strings.TrimSpace(c.RunnerName) != "" {
		return strings.TrimSpace(c.RunnerName)
	}
	return "command"
}

// Prepare invokes the plugin "prepare" op.
func (c *CommandRunner) Prepare(ctx context.Context, spec SandboxSpec) (*PreparedEnv, error) {
	if err := validateSandboxID(spec.RunID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(spec.RepoDir) == "" {
		return nil, security.InvalidInputError("repository path must not be empty")
	}
	backstop := spec.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:               "prepare",
		RunID:            spec.RunID,
		RepoDir:          spec.RepoDir,
		Image:            spec.RepoConfig.Image,
		Dockerfile:       spec.RepoConfig.Dockerfile,
		Setup:            append([]string(nil), spec.RepoConfig.Setup...),
		ProxySocketPath:  spec.ProxySocketPath,
		PlaceholderToken: spec.PlaceholderToken,
	})
	if err != nil {
		return nil, err
	}
	return &PreparedEnv{
		RunID:            spec.RunID,
		Runner:           c.Name(),
		Image:            resp.Image,
		RepoDir:          spec.RepoDir,
		WorkRoot:         spec.WorkRoot,
		ProxySocketPath:  spec.ProxySocketPath,
		ShimBinaryPath:   spec.ShimBinaryPath,
		PlaceholderToken: spec.PlaceholderToken,
		Backstop:         backstop,
		Canary:           spec.Canary,
		Meta:             cloneStringMap(resp.Meta),
	}, nil
}

// Start creates a host workspace snapshot and invokes the plugin "start" op.
func (c *CommandRunner) Start(ctx context.Context, env *PreparedEnv) (*Instance, error) {
	if env == nil {
		return nil, security.InvalidInputError("prepared environment must not be nil")
	}
	if err := validateSandboxID(env.RunID); err != nil {
		return nil, err
	}
	snap, err := CreateSnapshot(ctx, env.RunID, env.RepoDir, env.WorkRoot)
	if err != nil {
		return nil, err
	}
	cleanupSnap := true
	defer func() {
		if cleanupSnap {
			_ = snap.Cleanup()
		}
	}()

	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:               "start",
		RunID:            env.RunID,
		RepoDir:          env.RepoDir,
		Image:            env.Image,
		ProxySocketPath:  env.ProxySocketPath,
		PlaceholderToken: env.PlaceholderToken,
		WorkDir:          snap.WorkDir,
		Meta:             cloneStringMap(env.Meta),
	})
	if err != nil {
		return nil, err
	}

	workDir := snap.WorkDir
	if strings.TrimSpace(resp.WorkDir) != "" && resp.WorkDir != snap.WorkDir {
		return nil, security.PluginFailedError("sandbox plugin returned unexpected work directory")
	}

	backstop := env.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	cleanupSnap = false
	return &Instance{
		RunID:     env.RunID,
		Runner:    c.Name(),
		WorkDir:   workDir,
		Workspace: snap,
		Prepared:  env,
		Backstop:  backstop,
		Canary:    env.Canary,
		Meta:      mergeStringMaps(env.Meta, resp.Meta),
	}, nil
}

// Exec delegates command execution to the plugin "exec" op with checked env vars.
func (c *CommandRunner) Exec(ctx context.Context, inst *Instance, req ExecRequest) (int, error) {
	if inst == nil || inst.Prepared == nil {
		return 1, security.InvalidInputError("command sandbox instance is not running")
	}
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return 1, security.InvalidInputError("exec command must not be empty")
	}

	if strings.TrimSpace(req.Dir) != "" {
		if err := security.VerifyPathWithinRoot(inst.WorkDir, req.Dir); err != nil {
			return 1, err
		}
	}

	backstop := inst.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	for _, kv := range req.Env {
		if err := validateSafeExecEnvKV(kv, backstop); err != nil {
			return 1, err
		}
	}

	var stdinStr string
	if req.Stdin != nil {
		if _, isPipeReader := req.Stdin.(*io.PipeReader); isPipeReader {
			return 1, security.InvalidInputError("command runner does not support interactive streaming stdin pipes")
		}
		if f, ok := req.Stdin.(*os.File); ok {
			if fi, serr := f.Stat(); serr == nil && fi.Mode()&os.ModeNamedPipe != 0 {
				return 1, security.InvalidInputError("command runner does not support interactive streaming stdin pipes")
			}
		}
		rawStdin, rerr := io.ReadAll(io.LimitReader(req.Stdin, maxCommandPluginStdinSize+1))
		if rerr != nil {
			return 1, security.InvalidInputError("cannot read exec stdin")
		}
		if len(rawStdin) > maxCommandPluginStdinSize {
			return 1, security.InvalidInputError("exec stdin exceeds plugin limit")
		}
		stdinStr = string(rawStdin)
	}

	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:      "exec",
		RunID:   inst.RunID,
		WorkDir: inst.WorkDir,
		Meta:    cloneStringMap(inst.Meta),
		Argv:    req.Argv,
		Env:     req.Env,
		Dir:     req.Dir,
		Stdin:   stdinStr,
	})
	if err != nil {
		return 1, err
	}
	if req.Stdout != nil && resp.Stdout != "" {
		_, _ = io.WriteString(req.Stdout, resp.Stdout)
	}
	if req.Stderr != nil && resp.Stderr != "" {
		_, _ = io.WriteString(req.Stderr, resp.Stderr)
	}
	return resp.ExitCode, nil
}

// ExtractDiff invokes the plugin "extract_diff" op and enforces workspace symlink,
// .mcp.json, SecretBackstop, and Canary checks on both local files and returned patches.
func (c *CommandRunner) ExtractDiff(ctx context.Context, inst *Instance) ([]byte, error) {
	if inst == nil || inst.Workspace == nil {
		return nil, security.InvalidInputError("command sandbox workspace is unavailable")
	}
	backstop := inst.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	if err := VerifyCleanWorkspaceTree(inst.Workspace.WorkDir); err != nil {
		return nil, err
	}

	resp, err := c.invoke(ctx, runnerPluginRequest{
		Op:      "extract_diff",
		RunID:   inst.RunID,
		WorkDir: inst.WorkDir,
		Meta:    cloneStringMap(inst.Meta),
	})
	if err != nil {
		return nil, err
	}

	if resp.Diff != "" {
		patch := []byte(resp.Diff)
		if len(patch) > maxSnapshotDiffBytes {
			return nil, security.InvalidInputError("plugin diff exceeds size limit")
		}
		if err := backstop.Check(patch); err != nil {
			return nil, err
		}
		if inst.Canary != nil {
			if err := inst.Canary.Scan(patch); err != nil {
				return nil, err
			}
		}
		if err := validatePluginDiffSafe(resp.Diff); err != nil {
			return nil, err
		}
		return patch, nil
	}
	return ExtractSnapshotDiff(ctx, inst.Workspace, backstop, inst.Canary)
}

func validatePluginDiffSafe(diffText string) error {
	if strings.ContainsRune(diffText, '\x00') {
		return security.PathDeniedError("plugin diff contains NUL byte")
	}
	var oldRem, newRem int
	var sawOldHeader, hunkAllowed bool
	for _, line := range strings.Split(diffText, "\n") {
		line = strings.TrimRight(line, "\r")
		if oldRem > 0 || newRem > 0 {
			if strings.HasPrefix(line, "diff --git ") {
				return security.PathDeniedError("plugin diff contains truncated hunk")
			}
			switch {
			case line == "" || strings.HasPrefix(line, " "):
				if oldRem == 0 || newRem == 0 {
					return security.PathDeniedError("plugin diff contains malformed hunk context line")
				}
				oldRem--
				newRem--
				continue
			case strings.HasPrefix(line, "-"):
				if oldRem == 0 {
					return security.PathDeniedError("plugin diff contains extra removal line in hunk")
				}
				oldRem--
				continue
			case strings.HasPrefix(line, "+"):
				if newRem == 0 {
					return security.PathDeniedError("plugin diff contains extra addition line in hunk")
				}
				newRem--
				continue
			case strings.HasPrefix(line, "\\ "):
				continue
			default:
				return security.PathDeniedError("plugin diff contains malformed hunk line")
			}
		}

		// Outside hunks, enforce a strict column-0 allowlist of canonical git/unified diff headers.
		switch {
		case line == "":
			sawOldHeader, hunkAllowed = false, false
		case hunkAllowed && strings.HasPrefix(line, "\\ "):
			if hasASCIIControlBytes(line) {
				return security.PathDeniedError("plugin diff contains control characters")
			}
			continue
		case strings.HasPrefix(line, "diff --git "):
			sawOldHeader, hunkAllowed = false, false
			if err := checkDiffGitLine(strings.TrimPrefix(line, "diff --git ")); err != nil {
				return err
			}
		case strings.HasPrefix(line, "@@ "):
			if !hunkAllowed {
				return security.PathDeniedError("plugin diff contains invalid hunk header")
			}
			oc, nc, ok := parseUnifiedHunkCounts(line)
			if !ok {
				return security.PathDeniedError("plugin diff contains invalid hunk header")
			}
			oldRem, newRem = oc, nc
		case line == "GIT binary patch" || strings.HasPrefix(line, "Binary files "):
			return security.PathDeniedError("plugin diff contains unscannable binary patch")
		case hasDiffModePrefix(line):
			if hasForbiddenDiffModeLine(line) {
				return security.SymlinkBlockedError("plugin_diff_forbidden_mode")
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "index "):
			if hasForbiddenDiffModeLine(line) {
				return security.SymlinkBlockedError("plugin_diff_forbidden_mode")
			}
			if !isValidGitIndexLine(line) {
				return security.PathDeniedError("plugin diff contains invalid index header")
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "similarity index ") || strings.HasPrefix(line, "dissimilarity index "):
			if !isValidSimilarityLine(line) {
				return security.PathDeniedError("plugin diff contains invalid similarity header")
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "rename from "):
			if err := checkPluginDiffPath(strings.TrimPrefix(line, "rename from ")); err != nil {
				return err
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "rename to "):
			if err := checkPluginDiffPath(strings.TrimPrefix(line, "rename to ")); err != nil {
				return err
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "copy from "):
			if err := checkPluginDiffPath(strings.TrimPrefix(line, "copy from ")); err != nil {
				return err
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "copy to "):
			if err := checkPluginDiffPath(strings.TrimPrefix(line, "copy to ")); err != nil {
				return err
			}
			sawOldHeader, hunkAllowed = false, false
		case strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "---\t"):
			if err := checkUnifiedHeaderPath(line[3:]); err != nil {
				return err
			}
			sawOldHeader = true
			hunkAllowed = false
		case strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "+++\t"):
			if err := checkUnifiedHeaderPath(line[3:]); err != nil {
				return err
			}
			hunkAllowed = sawOldHeader
			sawOldHeader = false
		default:
			return security.PathDeniedError("plugin diff contains unsupported header line")
		}
	}
	if oldRem > 0 || newRem > 0 {
		return security.PathDeniedError("plugin diff contains truncated hunk")
	}
	return nil
}

func parseUnifiedHunkCounts(line string) (int, int, bool) {
	if !strings.HasPrefix(line, "@@ -") {
		return 0, 0, false
	}
	rest := strings.TrimPrefix(line, "@@ -")
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, false
	}
	afterClose := rest[endIdx+len(" @@"):]
	if afterClose != "" && afterClose[0] != ' ' {
		return 0, 0, false
	}
	oldSpec, newSpec, hasPlus := strings.Cut(rest[:endIdx], " +")
	if !hasPlus {
		return 0, 0, false
	}
	oldCount, ok := parseHunkRangeCount(oldSpec)
	if !ok {
		return 0, 0, false
	}
	newCount, ok := parseHunkRangeCount(newSpec)
	if !ok {
		return 0, 0, false
	}
	return oldCount, newCount, true
}

func parseHunkRangeCount(spec string) (int, bool) {
	if spec == "" {
		return 0, false
	}
	startStr, countStr, hasComma := strings.Cut(spec, ",")
	if _, ok := parseStrictASCIIUint(startStr); !ok {
		return 0, false
	}
	if !hasComma {
		return 1, true
	}
	return parseStrictASCIIUint(countStr)
}

func parseStrictASCIIUint(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func isAllowedRegularDiffMode(mode string) bool {
	if mode == "" {
		return false
	}
	for i := 0; i < len(mode); i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return false
		}
	}
	parsed, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return false
	}
	// Restrict strictly to regular-file modes (0100000..0100777), rejecting symlinks,
	// gitlinks, FIFOs, directories, and setuid/setgid/sticky bits.
	return (parsed &^ 0o777) == 0o100000
}

func hasDiffModePrefix(line string) bool {
	for _, prefix := range []string{"new file mode ", "new mode ", "deleted file mode ", "old mode "} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func isValidGitIndexLine(line string) bool {
	if hasASCIIControlBytes(line) || !strings.HasPrefix(line, "index ") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) != 2 && len(fields) != 3 {
		return false
	}
	if !strings.Contains(fields[1], "..") {
		return false
	}
	for i := 0; i < len(fields[1]); i++ {
		b := fields[1][i]
		isHex := (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
		if !isHex && b != '.' && b != ',' {
			return false
		}
	}
	return true
}

func isValidSimilarityLine(line string) bool {
	if hasASCIIControlBytes(line) {
		return false
	}
	var rest string
	switch {
	case strings.HasPrefix(line, "similarity index "):
		rest = strings.TrimPrefix(line, "similarity index ")
	case strings.HasPrefix(line, "dissimilarity index "):
		rest = strings.TrimPrefix(line, "dissimilarity index ")
	default:
		return false
	}
	if !strings.HasSuffix(rest, "%") {
		return false
	}
	pct, ok := parseStrictASCIIUint(strings.TrimSuffix(rest, "%"))
	return ok && pct <= 100
}

func hasForbiddenDiffModeLine(line string) bool {
	if hasASCIIControlBytes(line) {
		return true
	}
	for _, prefix := range []string{"new file mode ", "new mode ", "deleted file mode ", "old mode "} {
		if strings.HasPrefix(line, prefix) {
			mode := strings.Trim(strings.TrimPrefix(line, prefix), " ")
			return !isAllowedRegularDiffMode(mode)
		}
	}
	if strings.HasPrefix(line, "index ") {
		fields := strings.Fields(line)
		if len(fields) > 3 {
			return true
		}
		if len(fields) == 3 && !isAllowedRegularDiffMode(fields[2]) {
			return true
		}
	}
	return false
}

func hasASCIIControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func checkDiffGitLine(rest string) error {
	if hasASCIIControlBytes(rest) {
		return security.PathDeniedError("plugin diff header contains control characters")
	}
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" {
		return security.PathDeniedError("plugin diff header missing paths")
	}
	if strings.HasPrefix(trimmed, "\"") {
		p1, after, ok := readDiffToken(trimmed)
		if !ok {
			return security.PathDeniedError("plugin diff contains malformed git header")
		}
		after = strings.TrimSpace(after)
		if after == "" {
			return security.PathDeniedError("plugin diff contains malformed git header")
		}
		p2 := after
		if strings.HasPrefix(after, "\"") {
			tok2, rem, ok2 := readDiffToken(after)
			if !ok2 || strings.TrimSpace(rem) != "" {
				return security.PathDeniedError("plugin diff contains malformed git header")
			}
			p2 = tok2
		}
		if err := checkPluginDiffPath(p1); err != nil {
			return err
		}
		return checkPluginDiffPath(p2)
	}
	// Check every mixed-quote split (" \"") and every unquoted " b/" split so
	// multi-space or mixed-quote paths cannot hide restricted targets.
	validatedAny := false
	for i := 0; i < len(trimmed); i++ {
		if i > 0 && trimmed[i] == ' ' && strings.HasPrefix(trimmed[i+1:], "\"") {
			p1 := trimmed[:i]
			p2, rem, ok := readDiffToken(trimmed[i+1:])
			if ok && strings.TrimSpace(rem) == "" {
				if err := checkPluginDiffPath(p1); err != nil {
					return err
				}
				if err := checkPluginDiffPath(p2); err != nil {
					return err
				}
				validatedAny = true
			}
		}
	}
	if !strings.ContainsRune(trimmed, '"') {
		for i := 0; i < len(trimmed); i++ {
			if i > 0 && trimmed[i] == ' ' && strings.HasPrefix(trimmed[i+1:], "b/") {
				p1 := trimmed[:i]
				p2 := trimmed[i+1:]
				if strings.HasPrefix(p1, "a/") {
					if err := checkPluginDiffPath(p1); err != nil {
						return err
					}
					if err := checkPluginDiffPath(p2); err != nil {
						return err
					}
					validatedAny = true
				}
			}
		}
	}
	if validatedAny {
		return nil
	}
	p1, p2, rem, ok := splitQuotedOrSimplePair(trimmed)
	if !ok || strings.TrimSpace(rem) != "" {
		return security.PathDeniedError("plugin diff contains malformed git header")
	}
	if err := checkPluginDiffPath(p1); err != nil {
		return err
	}
	return checkPluginDiffPath(p2)
}

func splitQuotedOrSimplePair(rest string) (string, string, string, bool) {
	rest = strings.TrimSpace(rest)
	first, after, ok := readDiffToken(rest)
	if !ok {
		return "", "", "", false
	}
	second, rem, ok := readDiffToken(strings.TrimSpace(after))
	if !ok {
		return "", "", "", false
	}
	return first, second, rem, true
}

func readDiffToken(s string) (string, string, bool) {
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				return s[:i+1], s[i+1:], true
			}
		}
		return "", "", false
	}
	if idx := strings.IndexByte(s, ' '); idx >= 0 {
		return s[:idx], s[idx:], true
	}
	return s, "", true
}

func checkUnifiedHeaderPath(raw string) error {
	for i := 0; i < len(raw); i++ {
		if (raw[i] < 0x20 && raw[i] != '\t') || raw[i] == 0x7f {
			return security.PathDeniedError("plugin diff header contains control characters")
		}
	}
	// Strip leading horizontal whitespace before splitting on \t timestamp delimiter.
	trimmed := strings.TrimLeft(raw, " \t")
	if before, _, hasTab := strings.Cut(trimmed, "\t"); hasTab {
		trimmed = before
	}
	trimmed = strings.TrimRight(trimmed, " ")
	if trimmed == "" {
		return security.PathDeniedError("plugin diff header missing path")
	}
	if trimmed == "/dev/null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		tok, _, ok := readDiffToken(trimmed)
		if !ok {
			return security.PathDeniedError("plugin diff contains malformed quoted path")
		}
		return checkPluginDiffPath(tok)
	}
	if err := checkPluginDiffPath(trimmed); err != nil {
		return err
	}
	// Traditional unified headers use space-delimited dates/timestamps accepted by
	// git apply/patch; validate every space-delimited prefix as well.
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == ' ' {
			prefix := strings.TrimSpace(trimmed[:i])
			if prefix != "" {
				if err := checkPluginDiffPath(prefix); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func checkPluginDiffPath(raw string) error {
	// Trim only ASCII space so embedded/trailing control characters (\r, \t, \v, \f)
	// are rejected explicitly rather than hidden from path inspection.
	trimmed := strings.Trim(raw, " ")
	if trimmed == "" {
		return security.PathDeniedError("plugin diff header missing path")
	}
	if trimmed == "/dev/null" {
		return nil
	}
	if hasASCIIControlBytes(trimmed) {
		return security.PathDeniedError("plugin diff references forbidden path syntax")
	}
	if !strings.HasPrefix(trimmed, "\"") {
		if strings.ContainsRune(trimmed, '\\') || strings.ContainsRune(trimmed, '"') {
			return security.PathDeniedError("plugin diff references forbidden path syntax")
		}
	} else {
		unq, err := strconv.Unquote(trimmed)
		if err != nil {
			return security.PathDeniedError("plugin diff contains malformed quoted path")
		}
		trimmed = unq
	}
	if hasASCIIControlBytes(trimmed) || strings.ContainsRune(trimmed, '\\') {
		return security.PathDeniedError("plugin diff references forbidden path syntax")
	}
	trimmed = strings.TrimPrefix(trimmed, "a/")
	trimmed = strings.TrimPrefix(trimmed, "b/")
	if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "//") {
		return security.PathDeniedError("plugin diff references absolute path")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if strings.EqualFold(seg, ".mcp.json") || strings.EqualFold(seg, ".git") || seg == ".." {
			return security.PathDeniedError("plugin diff references forbidden path")
		}
	}
	for _, seg := range strings.Split(path.Clean(trimmed), "/") {
		if strings.EqualFold(seg, ".mcp.json") || strings.EqualFold(seg, ".git") || seg == ".." {
			return security.PathDeniedError("plugin diff references forbidden path")
		}
	}
	return nil
}

// Destroy invokes the plugin "destroy" op and cleans up the host snapshot.
func (c *CommandRunner) Destroy(ctx context.Context, inst *Instance) error {
	if inst == nil {
		return nil
	}
	var errs []error
	if _, err := c.invoke(ctx, runnerPluginRequest{
		Op:      "destroy",
		RunID:   inst.RunID,
		WorkDir: inst.WorkDir,
		Meta:    cloneStringMap(inst.Meta),
	}); err != nil {
		errs = append(errs, err)
	}
	if inst.Workspace != nil {
		if err := inst.Workspace.Cleanup(); err != nil {
			errs = append(errs, security.InvalidInputError("failed to cleanup sandbox snapshot"))
		}
	}
	return errors.Join(errs...)
}

func (c *CommandRunner) invoke(ctx context.Context, req runnerPluginRequest) (*runnerPluginResponse, error) {
	if c == nil || len(c.Command) == 0 || strings.TrimSpace(c.Command[0]) == "" {
		return nil, security.PluginFailedError("sandbox plugin command is not configured")
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultCommandRunnerTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req.Protocol = domain.PluginProtocol
	rawIn, err := json.Marshal(req)
	if err != nil {
		return nil, security.PluginFailedError("cannot encode sandbox plugin request")
	}
	rawIn = append(rawIn, '\n')

	cmd := exec.CommandContext(runCtx, c.Command[0], c.Command[1:]...) //nolint:gosec // intentional host-configured sandbox plugin command (2026-12-09)
	configureRunnerProcessGroup(cmd)
	cmd.Stdin = bytes.NewReader(rawIn)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxCommandPluginResponseSize + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4 << 10}

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, security.PluginFailedError("sandbox plugin timed out")
		}
		return nil, security.PluginFailedError("sandbox plugin exited with error")
	}
	if stdout.Len() > maxCommandPluginResponseSize {
		return nil, security.PluginFailedError("sandbox plugin response exceeded size limit")
	}

	var resp runnerPluginResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return nil, security.PluginFailedError("sandbox plugin emitted invalid json")
	}
	if resp.Protocol != domain.PluginProtocol {
		return nil, security.PluginFailedError("sandbox plugin protocol mismatch")
	}
	if strings.TrimSpace(resp.Error) != "" {
		return nil, security.PluginFailedError("sandbox plugin reported an error")
	}
	return &resp, nil
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mergeStringMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
