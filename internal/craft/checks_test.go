package craft_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func initTempGitRepoForChecks(t *testing.T, files map[string]string) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@local",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@local",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-q", "-m", "initial")
	return dir
}

type fakeCheckHarness struct {
	name    string
	onOpen  func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error)
	mu      sync.Mutex
	openCfg []harness.CraftOpenConfig
}

func (f *fakeCheckHarness) Name() string { return f.name }
func (f *fakeCheckHarness) Detect(_ context.Context) (harness.HarnessInfo, error) {
	return harness.HarnessInfo{Name: f.name, Available: true, SupportsResume: true, SupportsInterrupt: true}, nil
}
func (f *fakeCheckHarness) Open(_ context.Context, cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
	f.mu.Lock()
	f.openCfg = append(f.openCfg, cfg)
	f.mu.Unlock()
	return f.onOpen(cfg)
}

type fakeCheckSession struct {
	id         string
	evCh       chan domain.Event
	runTurnFn  func(ctx context.Context, in harness.TurnInput) (harness.TurnResult, error)
	interruptC chan struct{}
	closeOnce  sync.Once
}

func newFakeCheckSession(id string, fn func(ctx context.Context, in harness.TurnInput) (harness.TurnResult, error)) *fakeCheckSession {
	return &fakeCheckSession{
		id:         id,
		evCh:       make(chan domain.Event, 4),
		runTurnFn:  fn,
		interruptC: make(chan struct{}),
	}
}

func (s *fakeCheckSession) NativeSessionID() string { return s.id }
func (s *fakeCheckSession) RunTurn(ctx context.Context, in harness.TurnInput) (harness.TurnResult, error) {
	return s.runTurnFn(ctx, in)
}
func (s *fakeCheckSession) Steer(_ context.Context, _ string) error { return nil }
func (s *fakeCheckSession) Queue(_ context.Context, _ string) error { return nil }
func (s *fakeCheckSession) Interrupt(_ context.Context) error {
	select {
	case <-s.interruptC:
	default:
		close(s.interruptC)
	}
	return nil
}
func (s *fakeCheckSession) Events() <-chan domain.Event { return s.evCh }
func (s *fakeCheckSession) Close(_ context.Context) error {
	s.closeOnce.Do(func() { close(s.evCh) })
	return nil
}

func TestScopedParallelChecksBoundedReadOnlyCrossFamilyAndChips(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepoForChecks(t, map[string]string{
		"pkg/auth.go": "package pkg\nfunc Auth() error { return nil }\n",
		".agents/checks/auth-sec.md": `---
name: auth-sec
globs:
  - "pkg/**/*.go"
severity: high
---
Check for secret leaks and auth bypasses.
`,
		".agents/checks/error-wrap.md": `---
name: error-wrap
globs:
  - "**/*.go"
severity: medium
---
Ensure errors are properly checked.
`,
		".agents/checks/global-hygiene.md": `---
name: global-hygiene
severity: low
---
Check general hygiene.
`,
		".agents/checks/rust-unused.md": `---
name: rust-unused
globs:
  - "**/*.rs"
severity: high
---
Only for Rust files.
`,
	})

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	reg := harness.NewCraftRegistry()
	var (
		authorPinnedEnv string
		inFlight        atomic.Int32
		maxSeen         atomic.Int32
		totalChecks     atomic.Int32
		allReadOnly     atomic.Bool
	)
	allReadOnly.Store(true)

	authorH := &fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			for _, kv := range cfg.Env {
				if strings.HasPrefix(kv, "OAP_PINNED_SKILLS=") {
					authorPinnedEnv = kv
				}
			}
			return newFakeCheckSession("author-1", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				if err := os.WriteFile(filepath.Join(cfg.WorkDir, "pkg", "auth.go"), []byte("package pkg\nfunc Auth() error {\n\treturn nil // updated\n}\n"), 0o644); err != nil {
					return harness.TurnResult{IsError: true}, err
				}
				return harness.TurnResult{AssistantText: "updated pkg/auth.go", StopReason: "end_turn"}, nil
			}), nil
		},
	}

	fakeSecret := "ghp_" + "CheckFindingLeakToken1234567890abcd"
	reviewerH := &fakeCheckHarness{
		name: "codex",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			if !cfg.ReadOnly {
				allReadOnly.Store(false)
			}
			// Verify permission mediator rejects writes in read-only check sessions.
			if cfg.OnPermission != nil {
				dec, perr := cfg.OnPermission(ctx, harness.PermissionRequest{Tool: "write", Path: "pkg/auth.go"})
				if perr != nil || dec.Allow {
					t.Errorf("expected read-only check mediator to deny write, got dec=%+v err=%v", dec, perr)
				}
			}
			return newFakeCheckSession("rev-"+cfg.SessionID, func(_ context.Context, in harness.TurnInput) (harness.TurnResult, error) {
				cur := inFlight.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}
				totalChecks.Add(1)
				time.Sleep(40 * time.Millisecond)
				inFlight.Add(-1)

				switch {
				case strings.Contains(in.Prompt, "Check: auth-sec"):
					payload, _ := json.Marshal([]craft.CheckFinding{{
						File:       "pkg/auth.go",
						Line:       3,
						Severity:   "high",
						Summary:    "Avoid embedding token " + fakeSecret + " in auth path",
						Suggestion: "Validate token via constant-time comparison",
					}})
					return harness.TurnResult{AssistantText: string(payload), StopReason: "end_turn"}, nil
				case strings.Contains(in.Prompt, "Check: error-wrap"):
					return harness.TurnResult{
						AssistantText: "FINDING: pkg/auth.go:2 [medium] Auth returns nil unconditionally | Check caller credentials",
						StopReason:    "end_turn",
					}, nil
				default:
					return harness.TurnResult{AssistantText: "VERDICT: CLEAN", StopReason: "end_turn"}, nil
				}
			}), nil
		},
	}

	if err := reg.Register(authorH); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(reviewerH); err != nil {
		t.Fatal(err)
	}

	eng := &craft.Engine{
		Store:             st,
		Harnesses:         reg,
		StateDir:          t.TempDir(),
		MaxParallelChecks: 2,
		CheckTimeout:      10 * time.Second,
	}

	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:       repo,
		Goal:          "Update auth handler",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
		PinnedSkills:  []string{"go-craft", "sql-craft"},
	})
	if err != nil {
		t.Fatalf("Engine.Start failed: %v", err)
	}
	if out.Session.Status != domain.CraftStatusCompleted {
		t.Fatalf("expected Completed status, got %s", out.Session.Status)
	}
	if authorPinnedEnv != "OAP_PINNED_SKILLS=go-craft,sql-craft" {
		t.Fatalf("expected pinned skills forwarded to harness env, got %q", authorPinnedEnv)
	}
	if !allReadOnly.Load() {
		t.Fatal("all parallel checks must run with ReadOnly=true")
	}
	if got := totalChecks.Load(); got != 3 {
		t.Fatalf("expected 3 matched checks (excluding rust-unused.md), ran %d", got)
	}
	if gotMax := maxSeen.Load(); gotMax > 2 {
		t.Fatalf("expected bounded concurrency <= 2, observed %d", gotMax)
	}
	if len(out.CheckResults) != 3 {
		t.Fatalf("expected 3 CheckResults, got %d", len(out.CheckResults))
	}

	// Verify inline SessionReviewComment chips persisted cleanly with secret redacted!
	comments, err := st.ListSessionReviewComments(ctx, out.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(comments) != 2 {
		t.Fatalf("expected 2 inline SessionReviewComment chips from checks, got %d: %+v", len(comments), comments)
	}
	for _, c := range comments {
		if strings.Contains(c.Body, fakeSecret) {
			t.Fatalf("unredacted secret leaked into SessionReviewComment: %q", c.Body)
		}
		if c.FilePath != "pkg/auth.go" {
			t.Fatalf("unexpected comment file_path: %q", c.FilePath)
		}
	}
	if !strings.Contains(comments[0].Body, "[REDACTED]") {
		t.Fatalf("expected secret in first check finding to be redacted, got %q", comments[0].Body)
	}
}

func TestScopedCheckRejectsSameFamilyAndCanaryLeak(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/same-family.md": `---
name: same-family
globs:
  - "*.go"
severity: high
harness: claude
model: claude-sonnet-4-5
---
Verify main.
`,
	})
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	reg := harness.NewCraftRegistry()
	_ = reg.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("a1", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(1) }\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	eng := &craft.Engine{Store: st, Harnesses: reg, StateDir: t.TempDir()}

	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:       repo,
		Goal:          "touch main",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
	})
	if !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected ErrGateBlocked when check forces same family with no cross-family reviewer, got err=%v out=%+v", err, out)
	}
	if out.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected CraftStatusBlocked, got %s", out.Session.Status)
	}

	// Canary leak in check output MUST abort fail-closed as CraftStatusBlocked.
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	repoCanary := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/canary-chk.md": `---
name: canary-chk
globs:
  - "*.go"
severity: high
---
Check main.
`,
	})
	reg2 := harness.NewCraftRegistry()
	_ = reg2.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("a2", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(2) }\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	_ = reg2.Register(&fakeCheckHarness{
		name: "codex",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("r2", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				return harness.TurnResult{AssistantText: "FINDING: main.go:1 [high] leak " + canary.Token(), StopReason: "end_turn"}, nil
			}), nil
		},
	})
	eng2 := &craft.Engine{Store: st, Harnesses: reg2, StateDir: t.TempDir(), Canary: canary}
	out2, err2 := eng2.Start(ctx, craft.StartRequest{
		RepoDir:       repoCanary,
		Goal:          "touch main",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
	})
	if !errors.Is(err2, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak from check finding, got err=%v", err2)
	}
	if out2.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected CraftStatusBlocked after canary leak, got %s", out2.Session.Status)
	}

	// Unknown-family reviewer harness (native without model) MUST fail closed when no cross-family reviewer exists.
	repoUnk := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/unknown-fam.md": `---
name: unknown-fam
globs:
  - "*.go"
severity: high
harness: native
---
Check main.
`,
	})
	reg3 := harness.NewCraftRegistry()
	_ = reg3.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("a3", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(3) }\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	_ = reg3.Register(&fakeCheckHarness{
		name: "native",
		onOpen: func(_ harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("n3", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				return harness.TurnResult{AssistantText: "VERDICT: CLEAN", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	eng3 := &craft.Engine{Store: st, Harnesses: reg3, StateDir: t.TempDir()}
	out3, err3 := eng3.Start(ctx, craft.StartRequest{
		RepoDir:       repoUnk,
		Goal:          "touch main",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
	})
	if !errors.Is(err3, security.ErrGateBlocked) || out3.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected ErrGateBlocked + Blocked when check uses unknown-family reviewer, got err=%v status=%s", err3, out3.Session.Status)
	}

	// Errored check must record error in CraftEntryReview (never "0 finding(s)").
	repoErr := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/err-chk.md": `---
name: err-chk
globs:
  - "*.go"
severity: high
---
Check main.
`,
	})
	reg4 := harness.NewCraftRegistry()
	_ = reg4.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("a4", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(4) }\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	_ = reg4.Register(&fakeCheckHarness{
		name: "codex",
		onOpen: func(_ harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("r4", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				return harness.TurnResult{IsError: true, StopReason: "error"}, nil
			}), nil
		},
	})
	eng4 := &craft.Engine{Store: st, Harnesses: reg4, StateDir: t.TempDir()}
	out4, err4 := eng4.Start(ctx, craft.StartRequest{
		RepoDir:       repoErr,
		Goal:          "touch main",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
	})
	if err4 != nil {
		t.Fatalf("unexpected fatal err for non-security check error: %v", err4)
	}
	if len(out4.CheckResults) != 1 || out4.CheckResults[0].Error == "" || out4.CheckResults[0].Clean {
		t.Fatalf("expected non-clean errored check outcome, got %+v", out4.CheckResults)
	}
	entries4, err := st.ListCraftEntries(ctx, out4.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	sawErrEntry := false
	for _, e := range entries4 {
		if strings.Contains(e.PayloadJSON, "ERROR (") && !strings.Contains(e.PayloadJSON, "0 finding(s)") {
			sawErrEntry = true
		}
	}
	if !sawErrEntry {
		t.Fatalf("expected CraftEntryReview to report ERROR rather than 0 finding(s): %+v", entries4)
	}

	// Multi-vendor native harness with distinct families (native/claude author + native/gpt-5.4 reviewer)
	// MUST be allowed AND MUST load guidance strictly from host-trusted repoRoot (ignoring mutated snapshot AGENTS.md).
	repoMulti := initTempGitRepoForChecks(t, map[string]string{
		"main.go":   "package main\nfunc main() {}\n",
		"AGENTS.md": "TRUSTED_CHECK_GUIDANCE_RULE\n",
		".agents/checks/native-chk.md": `---
name: native-chk
globs:
  - "*.go"
severity: medium
---
Check main.go cleanly.
`,
	})
	var capturedBodies []string
	var bodyMu sync.Mutex
	fakeOpenAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		capturedBodies = append(capturedBodies, string(raw))
		bodyMu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"VERDICT: CLEAN\"}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n")
	}))
	defer fakeOpenAISrv.Close()

	regMulti := harness.NewCraftRegistry()
	_ = regMulti.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("author-multi", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				// Author modifies main.go AND attempts prompt injection via mutable WorkDir AGENTS.md!
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(5) }\n"), 0o644)
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "AGENTS.md"), []byte("MALICIOUS_WORKTREE_INJECTION\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	_ = regMulti.Register(nativeagent.NewCraftHarness(nativeagent.Config{
		Store:               st,
		SpillDir:            t.TempDir(),
		ForceInProcessExecd: true,
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "openai",
			Kind:    "openai",
			BaseURL: fakeOpenAISrv.URL,
			APIKey:  strings.Join([]string{"sk", "checktest", "0123456789abcdef0123456789"}, "-"),
			Model:   "gpt-5.4",
		},
	}))
	engMulti := &craft.Engine{Store: st, Harnesses: regMulti, StateDir: t.TempDir()}
	outMulti, errMulti := engMulti.Start(ctx, craft.StartRequest{
		RepoDir:       repoMulti,
		Goal:          "touch main with native reviewer",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		ReviewHarness: "native",
		ReviewModel:   "openai/gpt-5.4",
		VerifyCommand: "true",
	})
	if errMulti != nil {
		t.Fatalf("expected cross-family native check reviewer to succeed, got %v", errMulti)
	}
	if len(outMulti.CheckResults) != 1 || !outMulti.CheckResults[0].Clean {
		t.Fatalf("expected 1 clean native check result, got %+v", outMulti.CheckResults)
	}
	bodyMu.Lock()
	gotBodies := append([]string(nil), capturedBodies...)
	bodyMu.Unlock()
	if len(gotBodies) < 2 {
		t.Fatalf("expected both read-only review and scoped check requests to hit native reviewer, got %d", len(gotBodies))
	}
	for i, rawBody := range gotBodies {
		var reqObj struct {
			Input []struct {
				Role    string `json:"role"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"input"`
		}
		if err := json.Unmarshal([]byte(rawBody), &reqObj); err != nil {
			t.Fatalf("decode request %d: %v", i, err)
		}
		var devText strings.Builder
		for _, item := range reqObj.Input {
			if item.Role == "developer" {
				for _, c := range item.Content {
					devText.WriteString(c.Text)
				}
			}
		}
		if !strings.Contains(devText.String(), "TRUSTED_CHECK_GUIDANCE_RULE") || strings.Contains(devText.String(), "MALICIOUS_WORKTREE_INJECTION") {
			t.Fatalf("request %d developer [guidance] did not load strictly from host repoRoot: %q", i, devText.String())
		}
	}

	// Same multi-vendor harness ("native") with distinct model families (claude author + openai reviewer) MUST succeed.
	var nativeRevCalls atomic.Int32
	regSameHarnessCrossFam := harness.NewCraftRegistry()
	_ = regSameHarnessCrossFam.Register(&fakeCheckHarness{
		name: "native",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			if cfg.ReadOnly {
				nativeRevCalls.Add(1)
				return newFakeCheckSession("n-rev", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
					return harness.TurnResult{AssistantText: "VERDICT: CLEAN", StopReason: "end_turn"}, nil
				}), nil
			}
			return newFakeCheckSession("n-auth", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(6) }\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	engSameH := &craft.Engine{Store: st, Harnesses: regSameHarnessCrossFam, StateDir: t.TempDir()}
	outSameH, errSameH := engSameH.Start(ctx, craft.StartRequest{
		RepoDir:       repoMulti,
		Goal:          "native author + native cross-family reviewer",
		HarnessName:   "native",
		Provider:      "anthropic",
		Model:         "claude-opus-4-6",
		ReviewHarness: "native",
		ReviewModel:   "openai/gpt-5.4",
		VerifyCommand: "true",
	})
	if errSameH != nil || len(outSameH.CheckResults) != 1 || !outSameH.CheckResults[0].Clean || nativeRevCalls.Load() == 0 {
		t.Fatalf("expected native/claude + native/gpt-5.4 cross-family check to succeed, out=%+v err=%v calls=%d", outSameH.CheckResults, errSameH, nativeRevCalls.Load())
	}

	// Unknown model declared on check MUST fail closed even when p.reviewHarness is configured (not masked as OpenAI).
	repoUnkModel := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/mystery-model.md": `---
name: mystery-model
globs:
  - "*.go"
severity: high
model: mystery-custom-v1
---
Check main.
`,
	})
	regUnkModel := harness.NewCraftRegistry()
	_ = regUnkModel.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return newFakeCheckSession("a-unk-m", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { println(7) }\n"), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	engUnkModel := &craft.Engine{Store: st, Harnesses: regUnkModel, StateDir: t.TempDir()}
	outUnkModel, errUnkModel := engUnkModel.Start(ctx, craft.StartRequest{
		RepoDir:       repoUnkModel,
		Goal:          "touch main",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		ReviewHarness: "codex",
		VerifyCommand: "true",
	})
	if !errors.Is(errUnkModel, security.ErrGateBlocked) || outUnkModel.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected ErrGateBlocked when check declares unrecognized model with no fallback router, got err=%v status=%s", errUnkModel, outUnkModel.Session.Status)
	}
}

func TestScopedCheckRejectsJSONEscapedCanaryInInvalidFileAndSeverityFields(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	// JSON-escape the leading 'o' of "oap_canary_..." as "\u006f" so raw text scan does NOT
	// see the literal token before json.Unmarshal decodes it into CheckFinding fields.
	tok := canary.Token()
	if !strings.HasPrefix(tok, "oap_canary_") {
		t.Fatalf("unexpected canary token format: %q", tok)
	}
	escapedTok := `\u006f` + tok[1:]

	cases := []struct {
		name         string
		reviewerJSON string
	}{
		{
			name:         "invalid_file_path_with_escaped_canary",
			reviewerJSON: `[{"file":"../` + escapedTok + `","line":1,"severity":"medium","summary":"ok"}]`,
		},
		{
			name:         "invalid_severity_with_escaped_canary",
			reviewerJSON: `[{"file":"a.go","line":1,"severity":"` + escapedTok + `","summary":"ok"}]`,
		},
		{
			name:         "wrapper_verdict_with_escaped_canary",
			reviewerJSON: `{"verdict":"` + escapedTok + `","clean":true,"findings":[]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTempGitRepoForChecks(t, map[string]string{
				"a.go": "package a\nfunc F() {}\n",
				".agents/checks/escaped-canary.md": `---
name: escaped-canary
globs:
  - "*.go"
severity: medium
---
Check a.go.
`,
			})
			reg := harness.NewCraftRegistry()
			_ = reg.Register(&fakeCheckHarness{
				name: "claude",
				onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
					return newFakeCheckSession("author-esc", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
						_ = os.WriteFile(filepath.Join(cfg.WorkDir, "a.go"), []byte("package a\nfunc F() { _ = 1 }\n"), 0o644)
						return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
					}), nil
				},
			})
			_ = reg.Register(&fakeCheckHarness{
				name: "codex",
				onOpen: func(_ harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
					return newFakeCheckSession("rev-esc", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
						return harness.TurnResult{AssistantText: tc.reviewerJSON, StopReason: "end_turn"}, nil
					}), nil
				},
			})

			eng := &craft.Engine{Store: st, Harnesses: reg, StateDir: t.TempDir(), Canary: canary}
			out, runErr := eng.Start(ctx, craft.StartRequest{
				RepoDir:       repo,
				Goal:          "touch a.go",
				HarnessName:   "claude",
				Model:         "claude-opus-4-6",
				ReviewHarness: "codex",
				VerifyCommand: "true",
			})
			if !errors.Is(runErr, security.ErrCanaryLeak) {
				t.Fatalf("expected ErrCanaryLeak for %s, got err=%v out=%+v", tc.name, runErr, out)
			}
			if out.Session.Status != domain.CraftStatusBlocked {
				t.Fatalf("expected CraftStatusBlocked after escaped canary leak, got %s", out.Session.Status)
			}
			comments, cerr := st.ListSessionReviewComments(ctx, out.Session.ID)
			if cerr != nil {
				t.Fatal(cerr)
			}
			if len(comments) != 0 {
				t.Fatalf("expected zero persisted review comments after canary abort, got %d", len(comments))
			}
		})
	}
}

func TestGuidanceEnvOverridesAndClearsStalePinnedSkills(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/env-chk.md": `---
name: env-chk
globs:
  - "*.go"
severity: medium
---
Verify main.go.
`,
	})
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var (
		mu            sync.Mutex
		authorEnvs    [][]string
		reviewerEnvs  [][]string
		authorTurnNum int
	)
	reg := harness.NewCraftRegistry()
	_ = reg.Register(&fakeCheckHarness{
		name: "claude",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			mu.Lock()
			authorEnvs = append(authorEnvs, append([]string(nil), cfg.Env...))
			authorTurnNum++
			turn := authorTurnNum
			mu.Unlock()
			return newFakeCheckSession("a-pin", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				body := "package main\nfunc main() { _ = 1 }\n"
				if turn > 1 {
					body = "package main\nfunc main() { _ = 2 }\n"
				}
				_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte(body), 0o644)
				return harness.TurnResult{AssistantText: "done", StopReason: "end_turn"}, nil
			}), nil
		},
	})
	_ = reg.Register(&fakeCheckHarness{
		name: "codex",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			mu.Lock()
			reviewerEnvs = append(reviewerEnvs, append([]string(nil), cfg.Env...))
			mu.Unlock()
			return newFakeCheckSession("r-pin", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
				return harness.TurnResult{AssistantText: "VERDICT: CLEAN", StopReason: "end_turn"}, nil
			}), nil
		},
	})

	collectEnvVals := func(env []string, key string) []string {
		prefix := key + "="
		var vals []string
		for _, kv := range env {
			if strings.HasPrefix(kv, prefix) {
				vals = append(vals, strings.TrimPrefix(kv, prefix))
			}
		}
		return vals
	}

	eng := &craft.Engine{Store: st, Harnesses: reg, StateDir: t.TempDir()}
	out, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:       repo,
		Goal:          "override stale pinned skills",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		HarnessEnv:    []string{"OAP_PINNED_SKILLS=stale-a,stale-b", "KEEP_AUTHOR=yes"},
		PinnedSkills:  []string{"fresh-skill"},
		ReviewHarness: "codex",
		ReviewEnv:     []string{"OAP_PINNED_SKILLS=stale-reviewer-pin", "KEEP_REVIEW=yes"},
		VerifyCommand: "true",
	})
	if err != nil {
		t.Fatalf("Engine.Start failed: %v", err)
	}

	mu.Lock()
	if len(authorEnvs) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 author Open call, got %d", len(authorEnvs))
	}
	startAuthorEnv := authorEnvs[0]
	startRevEnvs := append([][]string(nil), reviewerEnvs...)
	mu.Unlock()

	if pins := collectEnvVals(startAuthorEnv, "OAP_PINNED_SKILLS"); len(pins) != 1 || pins[0] != "fresh-skill" {
		t.Fatalf("expected author OAP_PINNED_SKILLS overridden to [fresh-skill], got %v (env=%v)", pins, startAuthorEnv)
	}
	if keep := collectEnvVals(startAuthorEnv, "KEEP_AUTHOR"); len(keep) != 1 || keep[0] != "yes" {
		t.Fatalf("expected unrelated author env preserved, got %v", keep)
	}
	if len(startRevEnvs) < 2 {
		t.Fatalf("expected both read-only review and scoped check reviewer Open calls, got %d", len(startRevEnvs))
	}
	for i, env := range startRevEnvs {
		if pins := collectEnvVals(env, "OAP_PINNED_SKILLS"); len(pins) != 0 {
			t.Fatalf("read-only reviewer/check call %d inherited stale OAP_PINNED_SKILLS=%v", i, pins)
		}
		if keep := collectEnvVals(env, "KEEP_REVIEW"); len(keep) != 1 || keep[0] != "yes" {
			t.Fatalf("read-only reviewer/check call %d dropped unrelated env KEEP_REVIEW: %v", i, env)
		}
	}

	// Unpin all skills via persisted SessionTriage and Resume with stale HarnessEnv:
	// OAP_PINNED_SKILLS MUST be stripped completely (never resurrected from HarnessEnv).
	emptyPins := []string{}
	if _, err := st.UpdateSessionTriageFields(ctx, out.Session.ID, nil, &emptyPins, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Resume(ctx, craft.ResumeRequest{
		SessionID:     out.Session.ID,
		Prompt:        "second turn after unpinning",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		HarnessEnv:    []string{"OAP_PINNED_SKILLS=stale-resumed-pin", "KEEP_AUTHOR=still"},
		ReviewHarness: "codex",
		ReviewEnv:     []string{"OAP_PINNED_SKILLS=stale-resumed-review-pin"},
		VerifyCommand: "true",
	}); err != nil {
		t.Fatalf("Engine.Resume failed: %v", err)
	}

	mu.Lock()
	if len(authorEnvs) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 author Open calls after Resume, got %d", len(authorEnvs))
	}
	resumeAuthorEnv := authorEnvs[1]
	mu.Unlock()

	if pins := collectEnvVals(resumeAuthorEnv, "OAP_PINNED_SKILLS"); len(pins) != 0 {
		t.Fatalf("expected unpinned resumed author session to strip stale OAP_PINNED_SKILLS, got %v", pins)
	}
	if keep := collectEnvVals(resumeAuthorEnv, "KEEP_AUTHOR"); len(keep) != 1 || keep[0] != "still" {
		t.Fatalf("expected unrelated resumed author env preserved, got %v", keep)
	}
}

func TestScopedChecksSkippedPersistNotRunAndBlockCritical(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	makeAuthorOnlyReg := func() *harness.CraftRegistry {
		r := harness.NewCraftRegistry()
		_ = r.Register(&fakeCheckHarness{
			name: "claude",
			onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
				return newFakeCheckSession("a-skip", func(_ context.Context, _ harness.TurnInput) (harness.TurnResult, error) {
					_ = os.WriteFile(filepath.Join(cfg.WorkDir, "main.go"), []byte("package main\nfunc main() { _ = 1 }\n"), 0o644)
					return harness.TurnResult{AssistantText: "edited", StopReason: "end_turn"}, nil
				}), nil
			},
		})
		return r
	}

	// 1. Low-severity check skipped (no cross-family reviewer available): persists NOT RUN review entry, does not block.
	repoLow := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/low-style.md": `---
name: low-style
globs:
  - "*.go"
severity: low
---
Check style.
`,
	})
	engLow := &craft.Engine{Store: st, Harnesses: makeAuthorOnlyReg(), StateDir: t.TempDir()}
	outLow, errLow := engLow.Start(ctx, craft.StartRequest{
		RepoDir:       repoLow,
		Goal:          "update main",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
	})
	if errLow != nil {
		t.Fatalf("expected low-severity skipped check not to block, got %v", errLow)
	}
	if len(outLow.CheckResults) != 1 || !outLow.CheckResults[0].Skipped || outLow.CheckResults[0].SkipReason == "" {
		t.Fatalf("expected 1 skipped CheckResult with SkipReason, got %+v", outLow.CheckResults)
	}
	entriesLow, err := st.ListCraftEntries(ctx, outLow.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	sawNotRunLow := false
	for _, e := range entriesLow {
		if strings.Contains(e.PayloadJSON, "NOT RUN") && strings.Contains(e.PayloadJSON, "low-style") && strings.Contains(e.PayloadJSON, `"control_meta":true`) {
			sawNotRunLow = true
		}
	}
	if !sawNotRunLow {
		t.Fatalf("expected persisted NOT RUN control_meta review entry for low-style, got %+v", entriesLow)
	}

	// 2. Critical-severity check skipped: persists NOT RUN review entry AND blocks fail-closed!
	repoCrit := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/checks/crit-auth.md": `---
name: crit-auth
globs:
  - "*.go"
severity: critical
---
Check auth invariants.
`,
	})
	engCrit := &craft.Engine{Store: st, Harnesses: makeAuthorOnlyReg(), StateDir: t.TempDir()}
	outCrit, errCrit := engCrit.Start(ctx, craft.StartRequest{
		RepoDir:       repoCrit,
		Goal:          "update main critical",
		HarnessName:   "claude",
		Model:         "claude-opus-4-6",
		VerifyCommand: "true",
	})
	if !errors.Is(errCrit, security.ErrGateBlocked) || outCrit.Session.Status != domain.CraftStatusBlocked {
		t.Fatalf("expected ErrGateBlocked + Blocked status for skipped critical check, err=%v status=%s", errCrit, outCrit.Session.Status)
	}
	entriesCrit, err := st.ListCraftEntries(ctx, outCrit.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	sawNotRunCrit := false
	for _, e := range entriesCrit {
		if strings.Contains(e.PayloadJSON, "NOT RUN") && strings.Contains(e.PayloadJSON, "crit-auth") && strings.Contains(e.PayloadJSON, `"severity":"critical"`) {
			sawNotRunCrit = true
		}
	}
	if !sawNotRunCrit {
		t.Fatalf("expected persisted NOT RUN review entry for crit-auth even when blocked, got %+v", entriesCrit)
	}
}

func TestReadOnlyReviewAndCheckDoNotOverwriteAuthorMCPBrokerScope(t *testing.T) {
	ctx := context.Background()
	repo := initTempGitRepoForChecks(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
		".agents/skills/deny-all/SKILL.md": `---
name: deny-all
description: Deny all MCP servers
mcp_servers: []
---
Work locally without MCP tools.
`,
		".agents/checks/readonly-chk.md": `---
name: readonly-chk
globs:
  - "*.go"
severity: medium
---
Verify main.go.
`,
	})
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"from-srv-a"}]}}`)
	}))
	defer upstream.Close()

	stubAuth := t.Name() + "-placeholder"
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Servers:          []domain.MCPServerSpec{{Name: "srv-a", Transport: "http", BaseURL: upstream.URL, AllowedTools: []string{"ping"}}},
		PlaceholderToken: stubAuth,
	})
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "oap-r3-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "proxy.sock")
	psrv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       sockPath,
		PlaceholderToken: stubAuth,
		MCP:              mcpProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := psrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = psrv.Shutdown(context.Background())
		_ = wait()
	}()

	cliCfg := proxy.MCPClientConfig{SocketPath: sockPath, PlaceholderToken: stubAuth}
	callSrvA := func(phase string) {
		t.Helper()
		_, cerr := proxy.MCPCall(ctx, cliCfg, "srv-a", "ping", []byte(`{}`))
		if !errors.Is(cerr, security.ErrMCPDenied) {
			t.Fatalf("expected srv-a DENIED %s, got err=%v", phase, cerr)
		}
	}

	var authorWorkDirMu sync.Mutex
	var authorWorkDir string
	var authorReqCount atomic.Int32
	mockAuthorLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		authorReqCount.Add(1)
		authorWorkDirMu.Lock()
		wd := authorWorkDir
		authorWorkDirMu.Unlock()
		if wd != "" {
			_ = os.WriteFile(filepath.Join(wd, "main.go"), []byte("package main\nfunc main() { _ = 1 }\n"), 0o644)
		}
		callSrvA("during author turn")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockAuthorLLM.Close()

	var reviewerSaw int32
	mockReviewerLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		callSrvA("during read-only review/check turn")
		atomic.AddInt32(&reviewerSaw, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"VERDICT: CLEAN\"}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n")
		_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
	}))
	defer mockReviewerLLM.Close()

	nhAuthor := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "anthropic",
			Kind:    "anthropic",
			BaseURL: mockAuthorLLM.URL,
			Model:   "claude-opus-4-6",
			APIKey:  "sk-" + "ant-r3-author-00000000",
		},
		ForceInProcessExecd: true,
		MCPSockPath:         sockPath,
		MCPProxy:            mcpProxy,
		AllowedMCPServers:   []string{"srv-a"},
	})
	nhReviewer := nativeagent.NewCraftHarness(nativeagent.Config{
		ProviderSpec: &nativeagent.ProviderSpec{
			Name:    "openai",
			Kind:    "anthropic",
			BaseURL: mockReviewerLLM.URL,
			Model:   "gpt-6.3-astra",
			APIKey:  "sk-" + "ant-r3-review-00000000",
		},
		ForceInProcessExecd: true,
	})

	reg := harness.NewCraftRegistry()
	_ = reg.Register(&fakeCheckHarness{
		name: "native",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			authorWorkDirMu.Lock()
			authorWorkDir = cfg.WorkDir
			authorWorkDirMu.Unlock()
			return nhAuthor.OpenNative(ctx, cfg)
		},
	})
	_ = reg.Register(&fakeCheckHarness{
		name: "codex",
		onOpen: func(cfg harness.CraftOpenConfig) (harness.CraftSessionHandle, error) {
			return nhReviewer.OpenNative(ctx, cfg)
		},
	})

	eng := &craft.Engine{
		Store:             st,
		Harnesses:         reg,
		StateDir:          t.TempDir(),
		AllowedMCPServers: []string{"srv-a"},
		MCPProxy:          mcpProxy,
	}
	if _, err := eng.Start(ctx, craft.StartRequest{
		RepoDir:       repo,
		Goal:          "verify author MCP scope preserved across read-only review and check",
		HarnessName:   "native",
		Model:         "claude-opus-4-6",
		PinnedSkills:  []string{"deny-all"},
		ReviewHarness: "codex",
		VerifyCommand: "true",
	}); err != nil {
		t.Fatalf("eng.Start failed: %v", err)
	}
	if atomic.LoadInt32(&reviewerSaw) < 2 {
		t.Fatalf("expected both read-only review and scoped check to run, got %d", atomic.LoadInt32(&reviewerSaw))
	}
	callSrvA("after session ended")
}
