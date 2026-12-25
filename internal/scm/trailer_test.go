package scm_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func initBareRepoWithPatch(t *testing.T) (bareRemote string, patch []byte) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	bare := filepath.Join(root, "origin.git")
	work := filepath.Join(root, "work")

	runGit := func(dir string, args ...string) string {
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
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}

	runGit(root, "init", "--bare", "-b", "main", bare)
	runGit(root, "clone", "-q", bare, work)
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(work, "add", "hello.txt")
	runGit(work, "commit", "-q", "-m", "init")
	runGit(work, "push", "-q", "origin", "HEAD:refs/heads/main")

	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hello\nworld\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diffText := runGit(work, "diff")
	return bare, []byte(diffText)
}

func TestFormatCommitMessageWithSessionTrailer(t *testing.T) {
	t.Run("subject_only_adds_blank_line", func(t *testing.T) {
		got := scm.FormatCommitMessageWithSessionTrailer("feat(auth): tighten OIDC check", "craft-abc123", false)
		want := "feat(auth): tighten OIDC check\n\nOAP-Session-ID: craft-abc123"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("scopeless_conventional_commit_and_default_oap_title_add_blank_line", func(t *testing.T) {
		for _, subj := range []string{"feat: add session trailer", "fix: handle nil", "oap: changes from run-123"} {
			got := scm.FormatCommitMessageWithSessionTrailer(subj, "craft-abc123", false)
			want := subj + "\n\nOAP-Session-ID: craft-abc123"
			if got != want {
				t.Fatalf("FormatCommitMessageWithSessionTrailer(%q) = %q, want %q", subj, got, want)
			}
		}
	})

	t.Run("existing_trailer_block_appends_without_extra_blank_line", func(t *testing.T) {
		msg := "fix(store): compact WAL\n\nSigned-off-by: Dev <dev@example.com>"
		got := scm.FormatCommitMessageWithSessionTrailer(msg, "craft-xyz789", false)
		want := "fix(store): compact WAL\n\nSigned-off-by: Dev <dev@example.com>\nOAP-Session-ID: craft-xyz789"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("idempotent_when_already_present", func(t *testing.T) {
		msg := "feat(core): add checks\n\noap-session-id: craft-existing"
		got := scm.FormatCommitMessageWithSessionTrailer(msg, "craft-new", false)
		if got != msg {
			t.Fatalf("expected idempotent unchanged message, got %q", got)
		}
	})

	t.Run("disabled_and_invalid_session_id_noop", func(t *testing.T) {
		msg := "chore: bump"
		if got := scm.FormatCommitMessageWithSessionTrailer(msg, "craft-1", true); got != msg {
			t.Fatalf("expected disabled to leave message unchanged, got %q", got)
		}
		if got := scm.FormatCommitMessageWithSessionTrailer(msg, "craft-1\nInjected: bad", false); got != msg {
			t.Fatalf("expected newline injection in session id to be rejected, got %q", got)
		}
	})

	t.Run("scissor_and_patch_divider_preserved_with_idempotency", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "scissor_after_trailers",
				in:   "feat: x\n\nSigned-off-by: A <a@b>\n\n# ------------------------ >8 ------------------------\n# Do not modify\ndiff --git a/a.go b/a.go",
				want: "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-42\n\n# ------------------------ >8 ------------------------\n# Do not modify\ndiff --git a/a.go b/a.go",
			},
			{
				name: "short_scissor_after_body",
				in:   "feat: x\n\nBody text.\n# --- >8 ---\ndiff --git a/a.go b/a.go",
				want: "feat: x\n\nBody text.\n\nOAP-Session-ID: craft-42\n# --- >8 ---\ndiff --git a/a.go b/a.go",
			},
			{
				name: "patch_divider_immediately_after_trailers",
				in:   "feat: x\n\nSigned-off-by: A <a@b>\n---\n a.go | 2 +-",
				want: "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-42\n---\n a.go | 2 +-",
			},
			{
				name: "patch_divider_after_subject_and_blank_line",
				in:   "feat: x\n\n---\n a.go | 2 +-",
				want: "feat: x\n\nOAP-Session-ID: craft-42\n\n---\n a.go | 2 +-",
			},
			{
				name: "already_has_session_trailer_before_divider",
				in:   "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-existing\n---\n a.go | 1 +",
				want: "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-existing\n---\n a.go | 1 +",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := scm.FormatCommitMessageWithSessionTrailer(tc.in, "craft-42", false)
				if got != tc.want {
					t.Fatalf("first pass:\ngot:  %q\nwant: %q", got, tc.want)
				}
				again := scm.FormatCommitMessageWithSessionTrailer(got, "craft-other", false)
				if again != got {
					t.Fatalf("expected idempotency:\nfirst:  %q\nsecond: %q", got, again)
				}
			})
		}
	})

	t.Run("trailing_hash_comments_after_trailers_preserved_with_idempotency", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "comments_directly_after_trailer",
				in:   "feat: x\n\nSigned-off-by: A <a@b>\n# Please enter the commit message\n# On branch main",
				want: "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-42\n# Please enter the commit message\n# On branch main",
			},
			{
				name: "comments_after_blank_line_following_trailer",
				in:   "feat: x\n\nSigned-off-by: A <a@b>\n\n# comment",
				want: "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-42\n\n# comment",
			},
			{
				name: "comments_before_scissor_line",
				in:   "feat: x\n\nSigned-off-by: A <a@b>\n# comment before cut\n# --- >8 ---\ndiff --git a/a b/a",
				want: "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-42\n# comment before cut\n# --- >8 ---\ndiff --git a/a b/a",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := scm.FormatCommitMessageWithSessionTrailer(tc.in, "craft-42", false)
				if got != tc.want {
					t.Fatalf("first pass:\ngot:  %q\nwant: %q", got, tc.want)
				}
				again := scm.FormatCommitMessageWithSessionTrailer(got, "craft-other", false)
				if again != got {
					t.Fatalf("expected idempotency:\nfirst:  %q\nsecond: %q", got, again)
				}
			})
		}
	})

	t.Run("folded_multiline_trailers_stay_grouped_and_idempotent", func(t *testing.T) {
		in := "feat: x\n\nCo-authored-by: A <a@b>\n  continued with spaces\n\tcontinued with tab\nSigned-off-by: B <b@c>"
		want := in + "\nOAP-Session-ID: craft-42"
		got := scm.FormatCommitMessageWithSessionTrailer(in, "craft-42", false)
		if got != want {
			t.Fatalf("got:\n%q\nwant:\n%q", got, want)
		}
		again := scm.FormatCommitMessageWithSessionTrailer(got, "craft-other", false)
		if again != got {
			t.Fatalf("expected idempotency with folded trailers:\nfirst:  %q\nsecond: %q", got, again)
		}

		// Folded trailer AFTER an existing OAP-Session-ID must still be detected as idempotent.
		existing := "feat: x\n\nOAP-Session-ID: craft-orig\nNotes: multi-line\n  continuation"
		if gotExisting := scm.FormatCommitMessageWithSessionTrailer(existing, "craft-new", false); gotExisting != existing {
			t.Fatalf("expected idempotent result when folded trailer follows OAP-Session-ID, got %q", gotExisting)
		}

		// Leading indented paragraph with no preceding trailer header is NOT a trailer block.
		indentedBody := "feat: x\n\n  indented code sample\n  second line"
		wantIndented := indentedBody + "\n\nOAP-Session-ID: craft-42"
		if gotIndented := scm.FormatCommitMessageWithSessionTrailer(indentedBody, "craft-42", false); gotIndented != wantIndented {
			t.Fatalf("indented non-trailer paragraph should add blank line:\ngot:  %q\nwant: %q", gotIndented, wantIndented)
		}
	})

	t.Run("trailing_whitespace_only_lines_trimmed_before_trailer_scan", func(t *testing.T) {
		in := "feat: x\n\nSigned-off-by: A <a@b>\n   \n\t \n"
		want := "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-42"
		got := scm.FormatCommitMessageWithSessionTrailer(in, "craft-42", false)
		if got != want {
			t.Fatalf("got:\n%q\nwant:\n%q", got, want)
		}
		again := scm.FormatCommitMessageWithSessionTrailer(got, "craft-other", false)
		if again != got {
			t.Fatalf("expected idempotency:\nfirst:  %q\nsecond: %q", got, again)
		}

		// Existing OAP-Session-ID followed by whitespace-only lines must remain idempotent.
		already := "feat: x\n\nSigned-off-by: A <a@b>\nOAP-Session-ID: craft-keep\n   \n"
		gotAlready := scm.FormatCommitMessageWithSessionTrailer(already, "craft-new", false)
		if strings.Count(gotAlready, "OAP-Session-ID:") != 1 {
			t.Fatalf("expected single OAP-Session-ID trailer, got %q", gotAlready)
		}
	})

	t.Run("subject_starting_with_hash_preserved_and_parsed_by_git", func(t *testing.T) {
		got := scm.FormatCommitMessageWithSessionTrailer("#122: fix retry race", "run-1", false)
		want := "#122: fix retry race\n\nOAP-Session-ID: run-1"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		again := scm.FormatCommitMessageWithSessionTrailer(got, "run-other", false)
		if again != got {
			t.Fatalf("expected idempotency:\nfirst:  %q\nsecond: %q", got, again)
		}
		if gitBin, err := exec.LookPath("git"); err == nil {
			cmd := exec.CommandContext(context.Background(), gitBin, "interpret-trailers", "--parse")
			cmd.Stdin = strings.NewReader(got + "\n")
			out, cerr := cmd.CombinedOutput()
			if cerr != nil {
				t.Fatalf("git interpret-trailers --parse failed: %v\n%s", cerr, string(out))
			}
			if strings.TrimSpace(string(out)) != "OAP-Session-ID: run-1" {
				t.Fatalf("expected git interpret-trailers to parse 'OAP-Session-ID: run-1', got %q", string(out))
			}
		}
	})

	t.Run("env_opt_out", func(t *testing.T) {
		if !scm.IsSessionTrailerDisabled(true, nil) {
			t.Fatal("expected explicitDisabled=true to disable trailer")
		}
		if !scm.IsSessionTrailerDisabled(false, func(k string) string {
			if k == scm.DisableSessionTrailerEnv {
				return "1"
			}
			return ""
		}) {
			t.Fatal("expected OAP_DISABLE_SESSION_TRAILER=1 to disable trailer")
		}
		if scm.IsSessionTrailerDisabled(false, func(string) string { return "0" }) {
			t.Fatal("expected OAP_DISABLE_SESSION_TRAILER=0 to keep trailer enabled")
		}
	})
}

func TestPublishPipelineIncludesAndOptOutsSessionTrailer(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	bareRemote, patch := initBareRepoWithPatch(t)
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	seedRun := func(runID string) {
		if err := st.CreateRun(ctx, domain.Run{
			ID: runID, Mode: domain.RunModeCraft, Status: domain.RunStatusSucceeded,
			Repo: bareRemote, Harness: "native", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			t.Fatal(err)
		}
	}

	pub := &scm.GitLocalPublisher{RecordsDir: t.TempDir()}
	pipe := &scm.PublishPipeline{
		Store:     st,
		Publisher: pub,
		Now:       func() time.Time { return now },
	}

	// 1. Default enabled: commit carries OAP-Session-ID trailer.
	seedRun("run-trailer-on")
	resOn, err := pipe.Execute(ctx, scm.PublishRequest{
		RunID:      "run-trailer-on",
		SessionID:  "craft-sess-42",
		Repo:       bareRemote,
		Remote:     bareRemote,
		Branch:     "oap/trailer-on",
		BaseBranch: "main",
		Title:      "feat: add session trailer",
		Draft:      true,
	})
	if err != nil {
		t.Fatalf("publish with trailer enabled failed: %v", err)
	}
	msgOn, err := exec.CommandContext(ctx, "git", "--git-dir", bareRemote, "log", "-1", "--format=%B", resOn.CommitSHA).CombinedOutput()
	if err != nil {
		t.Fatalf("git log failed: %v (%s)", err, string(msgOn))
	}
	if !strings.Contains(string(msgOn), "feat: add session trailer\n\nOAP-Session-ID: craft-sess-42") {
		t.Fatalf("expected blank-line-separated OAP-Session-ID trailer in commit message, got:\n%q", string(msgOn))
	}
	trailersOn, err := exec.CommandContext(ctx, "git", "--git-dir", bareRemote, "log", "-1", "--format=%(trailers)", resOn.CommitSHA).CombinedOutput()
	if err != nil {
		t.Fatalf("git trailers parse failed: %v (%s)", err, string(trailersOn))
	}
	if strings.TrimSpace(string(trailersOn)) != "OAP-Session-ID: craft-sess-42" {
		t.Fatalf("git did not recognize OAP-Session-ID as a real trailer; got %q", string(trailersOn))
	}

	// Reject malformed SessionID with spaces fail-closed.
	seedRun("run-trailer-bad-id")
	if _, err := pipe.Execute(ctx, scm.PublishRequest{
		RunID:      "run-trailer-bad-id",
		SessionID:  "bad session id",
		Repo:       bareRemote,
		Remote:     bareRemote,
		Branch:     "oap/trailer-bad",
		BaseBranch: "main",
		Title:      "feat: invalid session id",
		Draft:      true,
	}); err == nil {
		t.Fatal("expected publish to reject whitespace SessionID fail-closed")
	}

	// 2. Opt-out via DisableSessionTrailer: commit omits trailer cleanly.
	seedRun("run-trailer-off")
	resOff, err := pipe.Execute(ctx, scm.PublishRequest{
		RunID:                 "run-trailer-off",
		SessionID:             "craft-sess-99",
		DisableSessionTrailer: true,
		Repo:                  bareRemote,
		Remote:                bareRemote,
		Branch:                "oap/trailer-off",
		BaseBranch:            "main",
		Title:                 "feat: omit session trailer",
		Draft:                 true,
	})
	if err != nil {
		t.Fatalf("publish with trailer disabled failed: %v", err)
	}
	msgOff, err := exec.CommandContext(ctx, "git", "--git-dir", bareRemote, "log", "-1", "--format=%B", resOff.CommitSHA).CombinedOutput()
	if err != nil {
		t.Fatalf("git log failed: %v (%s)", err, string(msgOff))
	}
	if strings.Contains(string(msgOff), "OAP-Session-ID:") {
		t.Fatalf("expected OAP-Session-ID trailer omitted when disabled, got:\n%s", string(msgOff))
	}

	// 3. Changing SessionID or DisableSessionTrailer changes IntentDigest and blocks mismatched resume.
	seedRun("run-trailer-intent")
	baseReq := scm.PublishRequest{
		RunID:               "run-trailer-intent",
		SessionID:           "craft-sess-original",
		Repo:                bareRemote,
		Remote:              bareRemote,
		Branch:              "oap/trailer-intent",
		BaseBranch:          "main",
		Title:               "feat: bind trailer policy",
		Draft:               true,
		RequireApprovedGate: true,
		GateKind:            domain.GateKindAccountability,
	}
	blockedOrig, err := pipe.Execute(ctx, baseReq)
	if !errors.Is(err, security.ErrGateBlocked) || blockedOrig.BlockedGateID == "" {
		t.Fatalf("expected gate blocked for original trailer intent, res=%+v err=%v", blockedOrig, err)
	}
	if _, err := st.ResolveGate(ctx, blockedOrig.BlockedGateID, domain.GateDecisionApproved, "reviewer", "approved", now); err != nil {
		t.Fatal(err)
	}
	// Changing SessionID or opting out must invalidate the approved gate.
	mutatedSessionReq := baseReq
	mutatedSessionReq.SessionID = "craft-sess-tampered"
	blockedMut, err := pipe.Execute(ctx, mutatedSessionReq)
	if !errors.Is(err, security.ErrGateBlocked) || blockedMut.IntentDigest == blockedOrig.IntentDigest {
		t.Fatalf("expected changed SessionID to change intent digest and reject gate, orig=%s mut=%s err=%v", blockedOrig.IntentDigest, blockedMut.IntentDigest, err)
	}
	mutatedDisableReq := baseReq
	mutatedDisableReq.DisableSessionTrailer = true
	blockedDis, err := pipe.Execute(ctx, mutatedDisableReq)
	if !errors.Is(err, security.ErrGateBlocked) || blockedDis.IntentDigest == blockedOrig.IntentDigest {
		t.Fatalf("expected DisableSessionTrailer change to change intent digest and reject gate, orig=%s dis=%s err=%v", blockedOrig.IntentDigest, blockedDis.IntentDigest, err)
	}
	// Original approved request succeeds and its publication rejects mismatched resume.
	resOrig, err := pipe.Execute(ctx, baseReq)
	if err != nil {
		t.Fatalf("expected approved original trailer publish to succeed: %v", err)
	}
	// 4. Pre-M11.1 upgrade recovery: an interrupted pr_pending publication whose remote
	// commit was created with raw title (no trailer) recovers cleanly under default M11.1.
	seedRun("run-pre-m11-recover")
	preTitle := "feat: pre-m11 commit"
	preBranch := "oap/pre-m11-recover"
	prePubID := "pub-pre-m11-recover"
	commitTS := now.UTC().Format(time.RFC3339)

	// Push a real commit with raw title (no trailer) using DisableSessionTrailer=true in a scratch repo,
	// then seed a pre-M11.1 pr_pending row with the canonical (default) policy digest.
	scratchDir := filepath.Join(t.TempDir(), "wt")
	runGit := func(dir string, env []string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), append([]string{
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=oap",
			"GIT_AUTHOR_EMAIL=oap@local",
			"GIT_COMMITTER_NAME=oap",
			"GIT_COMMITTER_EMAIL=oap@local",
		}, env...)...)
		out, cerr := cmd.CombinedOutput()
		if cerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, cerr, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit(filepath.Dir(scratchDir), nil, "clone", "-q", bareRemote, scratchDir)
	baseCommit := runGit(scratchDir, nil, "rev-parse", "HEAD")
	runGit(scratchDir, nil, "checkout", "-q", "-B", preBranch)
	applyCmd := exec.CommandContext(ctx, "git", "apply", "--whitespace=nowarn", "-")
	applyCmd.Dir = scratchDir
	applyCmd.Stdin = strings.NewReader(string(patch))
	if out, aerr := applyCmd.CombinedOutput(); aerr != nil {
		t.Fatalf("git apply failed: %v (%s)", aerr, string(out))
	}
	runGit(scratchDir, nil, "add", "-A")
	runGit(scratchDir, []string{"GIT_AUTHOR_DATE=" + commitTS, "GIT_COMMITTER_DATE=" + commitTS}, "commit", "-q", "--no-verify", "-m", preTitle)
	preRemoteSHA := runGit(scratchDir, nil, "rev-parse", "HEAD")
	runGit(scratchDir, nil, "push", "-q", "origin", "HEAD:refs/heads/"+preBranch)

	patchSum := sha256.Sum256(patch)
	patchSHA := hex.EncodeToString(patchSum[:])
	policyCanon := domain.CanonicalPublishPolicyString(domain.RunModeCraft, nil, nil, nil, nil, nil)
	policySum := sha256.Sum256([]byte(policyCanon))
	policyDigest := hex.EncodeToString(policySum[:])
	canonTarget := "remote=" + filepath.Clean(bareRemote) + "|repo=" + filepath.Clean(bareRemote)
	preIntent := domain.PublishIntent{
		RunID: "run-pre-m11-recover", Action: domain.GateActionPublish,
		PatchSHA256: patchSHA, BaseCommit: baseCommit,
		Publisher: "git-local", CanonicalTarget: canonTarget,
		HeadBranch: preBranch, BaseBranch: "main",
		Title: preTitle, Draft: true, PolicyDigest: policyDigest,
	}
	preIntentSum := sha256.Sum256([]byte(preIntent.CanonicalString()))
	if err := st.UpsertPublication(ctx, domain.Publication{
		ID: prePubID, RunID: "run-pre-m11-recover",
		IntentDigest: hex.EncodeToString(preIntentSum[:]),
		State:        domain.PublicationStatePRPending, Mode: domain.RunModeCraft,
		PolicyDigest: policyDigest, CanonicalTarget: canonTarget,
		Publisher: "git-local", RecordsDir: pub.RecordsDir,
		Repo: bareRemote, Remote: bareRemote,
		HeadBranch: preBranch, BaseBranch: "main", BaseCommit: baseCommit,
		PatchSHA256: patchSHA, ExpectedCommitSHA: preRemoteSHA, CommitSHA: preRemoteSHA,
		CommitTimestamp: commitTS, Title: preTitle, Draft: true,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Mismatched opt-out on resume MUST fail closed with ErrGateBlocked.
	if _, err := pipe.Execute(ctx, scm.PublishRequest{
		RunID: "run-pre-m11-recover", ResumePublicationID: prePubID,
		DisableSessionTrailer: true,
		Repo:                  bareRemote, Remote: bareRemote, Branch: preBranch, BaseBranch: "main",
		Title: preTitle, Draft: true, Mode: domain.RunModeCraft,
	}); !errors.Is(err, security.ErrGateBlocked) {
		t.Fatalf("expected mismatched DisableSessionTrailer resume to fail closed, got %v", err)
	}
	// Default M11.1 resume MUST recover the pre-M11.1 commit cleanly and finish opening PR.
	resPre, err := pipe.Execute(ctx, scm.PublishRequest{
		RunID: "run-pre-m11-recover", ResumePublicationID: prePubID,
		Repo: bareRemote, Remote: bareRemote, Branch: preBranch, BaseBranch: "main",
		Title: preTitle, Draft: true, Mode: domain.RunModeCraft,
	})
	if err != nil || resPre.State != domain.PublicationStatePublished || resPre.CommitSHA != preRemoteSHA {
		t.Fatalf("expected pre-M11.1 pr_pending recovery to succeed cleanly (want SHA %s), res=%+v err=%v", preRemoteSHA, resPre, err)
	}
	_ = resOrig

	// 5. Secret in commit title/message MUST still emit an AuditLog "deny" entry.
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	pipeAudit := &scm.PublishPipeline{
		Store:     st,
		Publisher: pub,
		AuditLog:  auditLog,
		Now:       func() time.Time { return now },
	}
	seedRun("run-trailer-secret-audit")
	secretTitle := "fix: " + "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	if _, err := pipeAudit.Execute(ctx, scm.PublishRequest{
		RunID:      "run-trailer-secret-audit",
		Repo:       bareRemote,
		Remote:     bareRemote,
		Branch:     "oap/trailer-secret",
		BaseBranch: "main",
		Title:      secretTitle,
		Draft:      true,
	}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in title, got %v", err)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), `"run_id":"run-trailer-secret-audit"`) || !strings.Contains(string(auditBytes), `"outcome":"deny"`) {
		t.Fatalf("expected AuditLog deny entry for secret-in-title publish rejection, got:\n%s", string(auditBytes))
	}
}
