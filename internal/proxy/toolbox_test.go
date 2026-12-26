package proxy_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type memToolboxStore struct {
	mu    sync.Mutex
	items map[string]domain.ToolboxApproval
}

func newMemToolboxStore() *memToolboxStore {
	return &memToolboxStore{items: make(map[string]domain.ToolboxApproval)}
}

func (s *memToolboxStore) GetToolboxApproval(_ context.Context, name string) (domain.ToolboxApproval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.items[name]
	return v, ok, nil
}

func (s *memToolboxStore) UpsertToolboxApproval(_ context.Context, app domain.ToolboxApproval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[app.Name] = app
	return nil
}

func (s *memToolboxStore) ListToolboxApprovals(_ context.Context) ([]domain.ToolboxApproval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.ToolboxApproval, 0, len(s.items))
	for _, v := range s.items {
		out = append(out, v)
	}
	return out, nil
}

func TestToolboxApprovalHashPinningFailClosedAndSanitizedEnv(t *testing.T) {
	ctx := context.Background()
	tbDir := t.TempDir()
	st := newMemToolboxStore()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	// Host secret in process env MUST NOT leak into executed toolbox scripts.
	t.Setenv("ANTHROPIC_API_KEY", strings.Join([]string{"sk", "ant-api03-secretvalue1234567890abcdef"}, "-"))

	mgr := &proxy.ToolboxManager{
		Dir:      tbDir,
		Store:    st,
		Timeout:  2 * time.Second,
		Backstop: security.NewSecretBackstop(),
		Canary:   canary,
	}

	scriptPath, sha1, err := mgr.CreateTemplate("echo-tool")
	if err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	// Unapproved execution MUST fail closed!
	if _, err := mgr.Execute(ctx, "echo-tool", []byte(`{"input":"hi"}`)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked for unapproved toolbox, got %v", err)
	}
	// Show on unapproved script must report approved=false and not run describe.
	infoUnapproved, err := mgr.Show(ctx, "echo-tool")
	if err != nil || infoUnapproved.Approved || infoUnapproved.Spec != nil {
		t.Fatalf("expected unapproved show without spec, got %+v err=%v", infoUnapproved, err)
	}

	// Approve script -> Show runs describe, Execute runs with minimal sanitized env.
	app, err := mgr.Approve(ctx, "echo-tool", "operator")
	if err != nil || app.SHA256 != sha1 {
		t.Fatalf("Approve failed: %+v err=%v", app, err)
	}
	infoApproved, err := mgr.Show(ctx, "echo-tool")
	if err != nil || !infoApproved.Approved || !infoApproved.HashMatches || infoApproved.Spec == nil || infoApproved.Spec.Protocol != proxy.ToolboxProtocolV1 {
		t.Fatalf("expected approved show with spec, got %+v err=%v", infoApproved, err)
	}
	res, err := mgr.Execute(ctx, "echo-tool", []byte(`{"input":"hello"}`))
	if err != nil || !strings.Contains(res.Stdout, `"hello"`) {
		t.Fatalf("Execute failed: %+v err=%v", res, err)
	}

	// Mutating even a single byte MUST invalidate approval fail-closed!
	orig, _ := os.ReadFile(scriptPath)
	if err := os.WriteFile(scriptPath, append(orig, []byte("\n# edited\n")...), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Execute(ctx, "echo-tool", []byte(`{"input":"hello"}`)); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked after single-byte edit, got %v", err)
	}

	// Verify env sanitization + SecretBackstop + Canary + PGID timeout teardown.
	envCheck := filepath.Join(tbDir, "env-check")
	if err := os.WriteFile(envCheck, []byte("#!/bin/sh\nprintf '{\"has_key\":%s}\\n' \"$([ -n \"${ANTHROPIC_API_KEY:-}\" ] && echo true || echo false)\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, "env-check", "operator"); err != nil {
		t.Fatal(err)
	}
	envRes, err := mgr.Execute(ctx, "env-check", nil)
	if err != nil || !strings.Contains(envRes.Stdout, `"has_key":false`) {
		t.Fatalf("expected host API key stripped from toolbox env, got %+v err=%v", envRes, err)
	}

	// Canary leak in toolbox stdout MUST be blocked fail-closed.
	leakScript := filepath.Join(tbDir, "leak-tool")
	if err := os.WriteFile(leakScript, []byte("#!/bin/sh\necho '"+canary.Token()+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, "leak-tool", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Execute(ctx, "leak-tool", nil); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak on canary output, got %v", err)
	}

	// Symlink inside toolbox directory MUST fail closed.
	linkPath := filepath.Join(tbDir, "sym-tool")
	if err := os.Symlink(envCheck, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, "sym-tool", "operator"); !errors.Is(err, security.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape on symlink script, got %v", err)
	}

	// Slow script spawning grandchild must terminate promptly via PGID teardown.
	slowScript := filepath.Join(tbDir, "slow-tool")
	if err := os.WriteFile(slowScript, []byte("#!/bin/sh\n(sleep 30) &\nsleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, "slow-tool", "operator"); err != nil {
		t.Fatal(err)
	}
	mgr.Timeout = 200 * time.Millisecond
	start := time.Now()
	_, err = mgr.Execute(ctx, "slow-tool", nil)
	if !errors.Is(err, security.ErrPluginFailed) {
		t.Fatalf("expected timeout plugin error, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("PGID teardown took too long: %v", time.Since(start))
	}
}
