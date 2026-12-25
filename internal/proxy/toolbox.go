package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	// ToolboxProtocolV1 identifies the executable toolbox stdio protocol.
	ToolboxProtocolV1 = "oap.toolbox.v1"

	defaultToolboxTimeout      = 15 * time.Second
	maxToolboxScriptBytes      = 1 << 20
	maxToolboxOutputBytes      = 512 << 10
	maxToolboxStderrBytes      = 32 << 10
	maxToolboxDescribeAttempts = 1
)

// ToolboxApprovalStore persists operator SHA-256 hash-pinned approvals for toolbox scripts.
type ToolboxApprovalStore interface {
	GetToolboxApproval(ctx context.Context, name string) (domain.ToolboxApproval, bool, error)
	UpsertToolboxApproval(ctx context.Context, approval domain.ToolboxApproval) error
	ListToolboxApprovals(ctx context.Context) ([]domain.ToolboxApproval, error)
}

// ToolboxSpec is the JSON contract emitted when a verified script runs with TOOLBOX_ACTION=describe.
type ToolboxSpec struct {
	Protocol    string          `json:"protocol"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	ArgsSchema  json.RawMessage `json:"args_schema,omitempty"`
}

// ToolboxInfo summarizes one executable script inside the allowlisted host toolbox directory.
type ToolboxInfo struct {
	Name        string       `json:"name"`
	Path        string       `json:"path"`
	SHA256      string       `json:"sha256"`
	Approved    bool         `json:"approved"`
	HashMatches bool         `json:"hash_matches"`
	ApprovedSHA string       `json:"approved_sha256,omitempty"`
	ApprovedBy  string       `json:"approved_by,omitempty"`
	ApprovedAt  *time.Time   `json:"approved_at,omitempty"`
	Spec        *ToolboxSpec `json:"spec,omitempty"`
}

// ToolboxExecResult captures scrubbed output from executing a hash-verified toolbox script.
type ToolboxExecResult struct {
	Name       string          `json:"name"`
	SHA256     string          `json:"sha256"`
	Stdout     string          `json:"stdout"`
	Stderr     string          `json:"stderr,omitempty"`
	OutputJSON json.RawMessage `json:"output_json,omitempty"`
	DurationMS int64           `json:"duration_ms"`
}

// ToolboxManager enforces allowlisted directory confinement, SHA-256 hash-pinned operator
// approval, process-group timeout teardown, minimal sanitized env, and secret/canary scanning
// for oap.toolbox.v1 scripts.
type ToolboxManager struct {
	Dir      string
	Store    ToolboxApprovalStore
	Timeout  time.Duration
	Backstop *security.SecretBackstop
	Canary   *security.Canary
	Now      func() time.Time
}

func (m *ToolboxManager) backstop() *security.SecretBackstop {
	if m != nil && m.Backstop != nil {
		return m.Backstop
	}
	return security.NewSecretBackstop()
}

func (m *ToolboxManager) timeout() time.Duration {
	if m != nil && m.Timeout > 0 {
		return m.Timeout
	}
	return defaultToolboxTimeout
}

func (m *ToolboxManager) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func validateToolboxName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 64 || strings.ContainsAny(trimmed, "/\\ \t\r\n") || strings.Contains(trimmed, "..") {
		return "", security.InvalidInputError("invalid toolbox script name")
	}
	if _, err := domain.NewRunID(trimmed); err != nil {
		return "", security.InvalidInputError("invalid toolbox script name")
	}
	return trimmed, nil
}

func (m *ToolboxManager) openDirRoot() (*os.Root, string, error) {
	if m == nil || strings.TrimSpace(m.Dir) == "" {
		return nil, "", security.InvalidInputError("toolbox directory is not configured")
	}
	absDir, err := filepath.Abs(strings.TrimSpace(m.Dir))
	if err != nil {
		return nil, "", security.InvalidInputError("cannot resolve toolbox directory")
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return nil, "", security.PathDeniedError("toolbox directory does not exist")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, "", security.SymlinkBlockedError("toolbox directory must be a non-symlink directory")
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot confine toolbox directory")
	}
	return root, absDir, nil
}

// readRegularScript reads exact script bytes strictly through root so symlink swaps and
// non-regular files fail closed before hashing or execution.
func readRegularScript(root *os.Root, name string) (scriptBytes []byte, shaHex string, err error) {
	info, err := root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", security.PathDeniedError("toolbox script not found")
		}
		return nil, "", security.PathDeniedError("cannot inspect toolbox script")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "", security.SymlinkBlockedError("toolbox script must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, "", security.PathDeniedError("toolbox script must be a regular file")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return nil, "", security.PathDeniedError("toolbox script must be executable")
	}
	if info.Size() == 0 || info.Size() > maxToolboxScriptBytes {
		return nil, "", security.InvalidInputError("toolbox script size out of bounds")
	}

	f, err := root.Open(name)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot open toolbox script")
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, "", security.SymlinkBlockedError("toolbox script changed during open")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxToolboxScriptBytes+1))
	if err != nil {
		return nil, "", security.PathDeniedError("cannot read toolbox script")
	}
	if len(raw) == 0 || len(raw) > maxToolboxScriptBytes {
		return nil, "", security.InvalidInputError("toolbox script size out of bounds")
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// CreateTemplate creates a new executable oap.toolbox.v1 starter script inside the allowlisted
// toolbox directory (unapproved until explicitly approved via Approve).
func (m *ToolboxManager) CreateTemplate(name string) (string, string, error) {
	cleanName, err := validateToolboxName(name)
	if err != nil {
		return "", "", err
	}
	if m == nil || strings.TrimSpace(m.Dir) == "" {
		return "", "", security.InvalidInputError("toolbox directory is not configured")
	}
	absDir, err := filepath.Abs(strings.TrimSpace(m.Dir))
	if err != nil {
		return "", "", security.InvalidInputError("cannot resolve toolbox directory")
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return "", "", security.PathDeniedError("cannot prepare toolbox directory")
	}
	root, _, err := m.openDirRoot()
	if err != nil {
		return "", "", err
	}
	defer func() { _ = root.Close() }()

	if _, lerr := root.Lstat(cleanName); lerr == nil {
		return "", "", security.InvalidInputError("toolbox script already exists")
	}

	tpl := fmt.Sprintf(`#!/bin/sh
set -eu
if [ "${TOOLBOX_ACTION:-}" = "describe" ]; then
  printf '%%s\n' '{"protocol":"oap.toolbox.v1","name":"%s","description":"Local %s toolbox script","args_schema":{"type":"object","properties":{"input":{"type":"string"}},"additionalProperties":true}}'
  exit 0
fi
if [ "${TOOLBOX_ACTION:-}" = "execute" ]; then
  ARGS="$(cat)"
  [ -n "$ARGS" ] || ARGS='{}'
  printf '{"ok":true,"tool":"%s","echo":%%s}\n' "$ARGS"
  exit 0
fi
echo "unsupported TOOLBOX_ACTION" >&2
exit 2
`, cleanName, cleanName, cleanName)

	f, err := root.OpenFile(cleanName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return "", "", security.PathDeniedError("cannot create toolbox script")
	}
	if _, werr := f.WriteString(tpl); werr != nil {
		_ = f.Close()
		_ = root.Remove(cleanName)
		return "", "", security.PathDeniedError("cannot write toolbox script")
	}
	if cerr := f.Close(); cerr != nil {
		return "", "", security.PathDeniedError("cannot close toolbox script")
	}
	sum := sha256.Sum256([]byte(tpl))
	return filepath.Join(absDir, cleanName), hex.EncodeToString(sum[:]), nil
}

// Approve hashes the regular non-symlink script in Dir and records operator approval in Store.
func (m *ToolboxManager) Approve(ctx context.Context, name, actor string) (domain.ToolboxApproval, error) {
	if m == nil || m.Store == nil {
		return domain.ToolboxApproval{}, security.InvalidInputError("toolbox approval store is not configured")
	}
	cleanName, err := validateToolboxName(name)
	if err != nil {
		return domain.ToolboxApproval{}, err
	}
	root, absDir, err := m.openDirRoot()
	if err != nil {
		return domain.ToolboxApproval{}, err
	}
	defer func() { _ = root.Close() }()

	_, shaHex, err := readRegularScript(root, cleanName)
	if err != nil {
		return domain.ToolboxApproval{}, err
	}
	approver := strings.TrimSpace(actor)
	if approver == "" {
		approver = "operator"
	}
	app := domain.ToolboxApproval{
		Name:       cleanName,
		ScriptPath: filepath.Join(absDir, cleanName),
		SHA256:     shaHex,
		ApprovedBy: approver,
		ApprovedAt: m.now(),
	}
	if err := m.Store.UpsertToolboxApproval(ctx, app); err != nil {
		return domain.ToolboxApproval{}, err
	}
	return app, nil
}

// List inspects every regular executable script inside Dir along with its SHA-256 approval state.
// Unapproved scripts are NEVER executed.
func (m *ToolboxManager) List(ctx context.Context) ([]ToolboxInfo, error) {
	root, absDir, err := m.openDirRoot()
	if err != nil {
		if errors.Is(err, security.ErrPathDenied) {
			return []ToolboxInfo{}, nil
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()

	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil, security.PathDeniedError("cannot list toolbox directory")
	}
	approvalsByName := make(map[string]domain.ToolboxApproval)
	if m.Store != nil {
		if list, lerr := m.Store.ListToolboxApprovals(ctx); lerr == nil {
			for _, a := range list {
				approvalsByName[a.Name] = a
			}
		}
	}

	out := make([]ToolboxInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		if _, verr := validateToolboxName(name); verr != nil {
			continue
		}
		_, shaHex, rerr := readRegularScript(root, name)
		if rerr != nil {
			continue
		}
		info := ToolboxInfo{
			Name:   name,
			Path:   filepath.Join(absDir, name),
			SHA256: shaHex,
		}
		if app, ok := approvalsByName[name]; ok {
			t := app.ApprovedAt
			info.Approved = true
			info.ApprovedSHA = app.SHA256
			info.HashMatches = app.SHA256 == shaHex
			info.ApprovedBy = app.ApprovedBy
			info.ApprovedAt = &t
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Show inspects one script's SHA-256 approval state and, strictly when approved and hash-matched,
// invokes TOOLBOX_ACTION=describe to obtain its oap.toolbox.v1 JSON schema.
func (m *ToolboxManager) Show(ctx context.Context, name string) (ToolboxInfo, error) {
	cleanName, err := validateToolboxName(name)
	if err != nil {
		return ToolboxInfo{}, err
	}
	root, absDir, err := m.openDirRoot()
	if err != nil {
		return ToolboxInfo{}, err
	}
	defer func() { _ = root.Close() }()

	scriptBytes, shaHex, err := readRegularScript(root, cleanName)
	if err != nil {
		return ToolboxInfo{}, err
	}
	info := ToolboxInfo{
		Name:   cleanName,
		Path:   filepath.Join(absDir, cleanName),
		SHA256: shaHex,
	}
	if m.Store != nil {
		app, ok, gerr := m.Store.GetToolboxApproval(ctx, cleanName)
		if gerr != nil {
			return ToolboxInfo{}, gerr
		}
		if ok {
			t := app.ApprovedAt
			info.Approved = true
			info.ApprovedSHA = app.SHA256
			info.HashMatches = app.SHA256 == shaHex
			info.ApprovedBy = app.ApprovedBy
			info.ApprovedAt = &t
		}
	}

	// Never execute unapproved or hash-mismatched scripts (even for describe).
	if info.Approved && info.HashMatches {
		spec, derr := m.runDescribeVerified(ctx, cleanName, scriptBytes)
		if derr != nil {
			return info, derr
		}
		info.Spec = spec
	}
	return info, nil
}

// Execute verifies SHA-256 hash-pinned operator approval fail-closed, runs the verified script
// bytes with TOOLBOX_ACTION=execute under PGID timeout teardown and a minimal sanitized env,
// and scans arguments, stdout, and stderr with SecretBackstop + Canary.
func (m *ToolboxManager) Execute(ctx context.Context, name string, argsJSON []byte) (ToolboxExecResult, error) {
	if m == nil || m.Store == nil {
		return ToolboxExecResult{}, security.GateBlockedError("toolbox approval store is required for execution")
	}
	cleanName, err := validateToolboxName(name)
	if err != nil {
		return ToolboxExecResult{}, err
	}

	trimmedArgs := bytes.TrimSpace(argsJSON)
	if len(trimmedArgs) == 0 {
		trimmedArgs = []byte("{}")
	}
	var argObj map[string]any
	if err := json.Unmarshal(trimmedArgs, &argObj); err != nil || argObj == nil {
		return ToolboxExecResult{}, security.InvalidInputError("toolbox arguments must be a valid json object")
	}
	if err := m.scanBytes(trimmedArgs); err != nil {
		return ToolboxExecResult{}, err
	}

	root, _, err := m.openDirRoot()
	if err != nil {
		return ToolboxExecResult{}, err
	}
	defer func() { _ = root.Close() }()

	scriptBytes, shaHex, err := readRegularScript(root, cleanName)
	if err != nil {
		return ToolboxExecResult{}, err
	}

	app, ok, err := m.Store.GetToolboxApproval(ctx, cleanName)
	if err != nil {
		return ToolboxExecResult{}, err
	}
	if !ok {
		return ToolboxExecResult{}, security.GateBlockedError("toolbox script requires explicit operator approval before execution")
	}
	if app.SHA256 != shaHex {
		return ToolboxExecResult{}, security.GateBlockedError("toolbox script sha256 changed since operator approval; re-approval required")
	}

	start := time.Now()
	stdoutBytes, stderrBytes, err := m.runVerifiedBytes(ctx, cleanName, "execute", scriptBytes, trimmedArgs)
	if err != nil {
		return ToolboxExecResult{}, err
	}

	res := ToolboxExecResult{
		Name:       cleanName,
		SHA256:     shaHex,
		Stdout:     string(stdoutBytes),
		Stderr:     string(stderrBytes),
		DurationMS: time.Since(start).Milliseconds(),
	}
	trimmedOut := bytes.TrimSpace(stdoutBytes)
	if len(trimmedOut) > 0 && json.Valid(trimmedOut) {
		res.OutputJSON = append(json.RawMessage(nil), trimmedOut...)
	}
	return res, nil
}

func (m *ToolboxManager) runDescribeVerified(ctx context.Context, name string, verifiedBytes []byte) (*ToolboxSpec, error) {
	stdoutBytes, _, err := m.runVerifiedBytes(ctx, name, "describe", verifiedBytes, nil)
	if err != nil {
		return nil, err
	}
	var spec ToolboxSpec
	if err := json.Unmarshal(bytes.TrimSpace(stdoutBytes), &spec); err != nil {
		return nil, security.PluginFailedError("toolbox describe returned invalid json")
	}
	if spec.Protocol != ToolboxProtocolV1 {
		return nil, security.PluginFailedError("toolbox describe protocol must be oap.toolbox.v1")
	}
	if strings.TrimSpace(spec.Name) == "" {
		spec.Name = name
	}
	return &spec, nil
}

// runVerifiedBytes materializes the exact SHA-256 verified bytes into a private 0700 temp dir
// so concurrent on-disk mutations cannot race between hash verification and execve.
func (m *ToolboxManager) runVerifiedBytes(ctx context.Context, name, action string, verifiedBytes, stdinBytes []byte) ([]byte, []byte, error) {
	tmpDir, err := os.MkdirTemp("", "oap-toolbox-*")
	if err != nil {
		return nil, nil, security.PluginFailedError("cannot allocate isolated toolbox runtime directory")
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700) //nolint:gosec // owner-only runtime directory requires execute bit (2026-12-24)

	execPath := filepath.Join(tmpDir, name)
	f, err := os.OpenFile(execPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) //nolint:gosec // isolated owner-only executable script inside private tempdir (2026-12-24)
	if err != nil {
		return nil, nil, security.PluginFailedError("cannot materialize verified toolbox script")
	}
	if _, werr := f.Write(verifiedBytes); werr != nil {
		_ = f.Close()
		return nil, nil, security.PluginFailedError("cannot write verified toolbox script")
	}
	if cerr := f.Close(); cerr != nil {
		return nil, nil, security.PluginFailedError("cannot finalize verified toolbox script")
	}

	runCtx, cancel := context.WithTimeout(ctx, m.timeout())
	defer cancel()

	cmd := exec.CommandContext(runCtx, execPath) //nolint:gosec // executes strictly SHA-256 hash-verified toolbox bytes (2026-12-24)
	configureSignerProcessGroup(cmd)
	cmd.Dir = tmpDir
	// Minimal sanitized env: zero host API keys, cloud secrets, or bearer tokens leak to scripts.
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"TOOLBOX_PROTOCOL=" + ToolboxProtocolV1,
		"TOOLBOX_ACTION=" + action,
		"TOOLBOX_NAME=" + name,
	}
	if len(stdinBytes) > 0 {
		cmd.Stdin = bytes.NewReader(stdinBytes)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxToolboxOutputBytes + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: maxToolboxStderrBytes + 1}

	if err := cmd.Start(); err != nil {
		return nil, nil, security.PluginFailedError("toolbox script failed to start")
	}
	defer killSignerProcessGroup(cmd)

	waitErr := cmd.Wait()
	if stdout.Len() > maxToolboxOutputBytes || stderr.Len() > maxToolboxStderrBytes {
		return nil, nil, security.PluginFailedError("toolbox script output exceeded size limit")
	}
	if err := m.scanBytes(stdout.Bytes()); err != nil {
		return nil, nil, err
	}
	if err := m.scanBytes(stderr.Bytes()); err != nil {
		return nil, nil, err
	}
	if waitErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, nil, security.PluginFailedError("toolbox script timed out and process group was terminated")
		}
		return nil, nil, security.PluginFailedError("toolbox script exited with non-zero status")
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}

func (m *ToolboxManager) scanBytes(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	if m.Canary != nil {
		if err := m.Canary.Scan(raw); err != nil {
			return err
		}
	}
	return m.backstop().Check(raw)
}
