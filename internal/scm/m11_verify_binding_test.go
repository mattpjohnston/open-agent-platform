package scm

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestPublishVerifyPolicyBindingIncludesEffectiveResourceCaps(t *testing.T) {
	t.Parallel()

	runner := &sandbox.DockerRunner{
		DefaultImage:     "alpine:latest",
		ResourceCeilings: domain.SandboxResourceCaps{MemoryMB: 512, CPUs: 2.0, VerifyTimeout: 5 * time.Minute},
	}
	prepCfg := domain.RepoConfig{
		Image:         "alpine:latest",
		MemoryMB:      1024,
		CPUs:          1.0,
		VerifyTimeout: "10m",
	}

	capsA, err := resolvePublishVerifyCaps(runner, prepCfg, domain.SandboxResourceCaps{}, 0)
	if err != nil {
		t.Fatalf("resolvePublishVerifyCaps A failed: %v", err)
	}
	if capsA.MemoryMB != 512 || capsA.CPUs != 1.0 || capsA.VerifyTimeout != 5*time.Minute {
		t.Fatalf("unexpected effective verify caps A: %+v", capsA)
	}

	// Unset ceiling, 1h host ceiling, and explicit 5m default all execute with 5m and MUST
	// canonicalize to the exact same policy binding (preserving legacy receipt compatibility
	// and preventing non-tightening host ceiling changes from blocking publication resume).
	baseImgCfg := domain.RepoConfig{Image: "alpine:latest"}
	capsUnset, err := resolvePublishVerifyCaps(&sandbox.DirectRunner{}, baseImgCfg, domain.SandboxResourceCaps{}, 0)
	if err != nil {
		t.Fatalf("resolvePublishVerifyCaps unset failed: %v", err)
	}
	capsHighHost, err := resolvePublishVerifyCaps(&sandbox.DirectRunner{}, baseImgCfg, domain.SandboxResourceCaps{VerifyTimeout: time.Hour}, 0)
	if err != nil {
		t.Fatalf("resolvePublishVerifyCaps high host failed: %v", err)
	}
	capsDefaultHost, err := resolvePublishVerifyCaps(&sandbox.DirectRunner{}, baseImgCfg, domain.SandboxResourceCaps{VerifyTimeout: sandbox.DefaultVerifyPatchTimeout}, 0)
	if err != nil {
		t.Fatalf("resolvePublishVerifyCaps 5m host failed: %v", err)
	}
	if capsUnset.VerifyTimeout != sandbox.DefaultVerifyPatchTimeout || capsHighHost.VerifyTimeout != sandbox.DefaultVerifyPatchTimeout || capsDefaultHost.VerifyTimeout != sandbox.DefaultVerifyPatchTimeout {
		t.Fatalf("expected all equivalent 5m deadlines to resolve to %v, got unset=%v high=%v def=%v", sandbox.DefaultVerifyPatchTimeout, capsUnset.VerifyTimeout, capsHighHost.VerifyTimeout, capsDefaultHost.VerifyTimeout)
	}
	bindUnset, _ := verifyRunnerPolicyBinding(&sandbox.DirectRunner{}, baseImgCfg, capsUnset)
	bindHighHost, _ := verifyRunnerPolicyBinding(&sandbox.DirectRunner{}, baseImgCfg, capsHighHost)
	bindDefaultHost, _ := verifyRunnerPolicyBinding(&sandbox.DirectRunner{}, baseImgCfg, capsDefaultHost)
	bindZeroLegacy, _ := verifyRunnerPolicyBinding(&sandbox.DirectRunner{}, baseImgCfg, domain.SandboxResourceCaps{})
	if bindUnset != bindHighHost || bindUnset != bindDefaultHost || bindUnset != bindZeroLegacy {
		t.Fatalf("equivalent 5m deadlines produced diverging policy bindings:\nunset=%q\nhigh=%q\ndef=%q\nlegacy=%q", bindUnset, bindHighHost, bindDefaultHost, bindZeroLegacy)
	}
	// A non-default effective timeout (2m or 10m) MUST produce a distinct policy binding.
	capsTightHost, err := resolvePublishVerifyCaps(&sandbox.DirectRunner{}, baseImgCfg, domain.SandboxResourceCaps{VerifyTimeout: 2 * time.Minute}, 0)
	if err != nil {
		t.Fatalf("resolvePublishVerifyCaps 2m host failed: %v", err)
	}
	bindTightHost, _ := verifyRunnerPolicyBinding(&sandbox.DirectRunner{}, baseImgCfg, capsTightHost)
	if bindTightHost == bindUnset {
		t.Fatalf("expected tightened 2m timeout to change policy binding, got identical %q", bindTightHost)
	}

	// Tightening host ceiling (or req.VerifyTimeout) MUST change the verify policy binding digest input.
	capsB, err := resolvePublishVerifyCaps(runner, prepCfg, domain.SandboxResourceCaps{MemoryMB: 256}, 2*time.Minute)
	if err != nil {
		t.Fatalf("resolvePublishVerifyCaps B failed: %v", err)
	}
	if capsB.MemoryMB != 256 || capsB.CPUs != 1.0 || capsB.VerifyTimeout != 2*time.Minute {
		t.Fatalf("unexpected effective verify caps B: %+v", capsB)
	}

	bindA, stableA := verifyRunnerPolicyBinding(runner, prepCfg, capsA)
	bindB, stableB := verifyRunnerPolicyBinding(runner, prepCfg, capsB)
	if !stableA || !stableB {
		t.Fatalf("expected docker runner policy binding to be stable, got %v / %v", stableA, stableB)
	}
	if bindA == bindB {
		t.Fatalf("expected tightened resource caps to produce distinct policy bindings:\nA=%s\nB=%s", bindA, bindB)
	}

	// Unset caps produce zero extra resource lines (preserving existing legacy receipt compatibility).
	bindZero, _ := verifyRunnerPolicyBinding(&sandbox.DirectRunner{}, domain.RepoConfig{Image: "alpine:latest"}, domain.SandboxResourceCaps{})
	if bindZero == "" || bindA == bindZero {
		t.Fatalf("unexpected zero-cap binding: %q", bindZero)
	}
}

type spyVerifyCapsRunner struct {
	inner     sandbox.Runner
	lastSpecs []sandbox.SandboxSpec
}

func (s *spyVerifyCapsRunner) Name() string { return "spy-verify-caps" }
func (s *spyVerifyCapsRunner) Prepare(ctx context.Context, spec sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	s.lastSpecs = append(s.lastSpecs, spec)
	return s.inner.Prepare(ctx, spec)
}
func (s *spyVerifyCapsRunner) Start(ctx context.Context, env *sandbox.PreparedEnv) (*sandbox.Instance, error) {
	return s.inner.Start(ctx, env)
}
func (s *spyVerifyCapsRunner) Exec(ctx context.Context, inst *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	return s.inner.Exec(ctx, inst, req)
}
func (s *spyVerifyCapsRunner) ExtractDiff(ctx context.Context, inst *sandbox.Instance) ([]byte, error) {
	return s.inner.ExtractDiff(ctx, inst)
}
func (s *spyVerifyCapsRunner) Destroy(ctx context.Context, inst *sandbox.Instance) error {
	return s.inner.Destroy(ctx, inst)
}

func TestPublishComposesLocalAndBaseResourceCapsMonotonically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	seedDir := filepath.Join(t.TempDir(), "seed")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "init", "-q", "-b", "main", seedDir); err != nil {
		t.Fatal(err)
	}
	baseYAML := "image: alpine:latest\nsetup:\n  - echo base-setup\nverify: \"true\"\nmemory_mb: 1024\ncpus: 2.0\nverify_timeout: 5m\n"
	if err := os.WriteFile(filepath.Join(seedDir, ".oap.yaml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "app.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, seedDir, nil, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := runIsolatedGitCmd(ctx, seedDir, nil, "-c", "user.name=t", "-c", "user.email=t@local", "commit", "-q", "-m", "base"); err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(t.TempDir(), "origin.git")
	if _, err := runIsolatedGitCmd(ctx, "", nil, "clone", "--bare", "-q", seedDir, bare); err != nil {
		t.Fatal(err)
	}

	patch := []byte("diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1,2 @@\n v1\n+v2\n")
	seedRunAndDiff(t, st, "run-pub-tight", domain.RunModeCraft, domain.RunStatusSucceeded, bare, patch)
	seedRunAndDiff(t, st, "run-pub-loose", domain.RunModeCraft, domain.RunStatusSucceeded, bare, patch)

	spy := &spyVerifyCapsRunner{inner: &sandbox.DirectRunner{}}
	pipe := &PublishPipeline{
		Store:     st,
		Publisher: &GitLocalPublisher{RecordsDir: t.TempDir()},
		Verifier:  spy,
	}

	// Case 1: Stricter local RepoConfig (256 MB, 0.5 CPUs, 30s) tightens base (1024 MB, 2.0 CPUs, 5m),
	// while setup remains anchored to trusted base ("echo base-setup").
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:      "run-pub-tight",
		Remote:     bare,
		BaseBranch: "main",
		Branch:     "oap/tight-caps",
		Title:      "Tight local caps",
		RepoConfig: domain.RepoConfig{
			Setup:         []string{"echo untrusted-local-setup"},
			MemoryMB:      256,
			CPUs:          0.5,
			VerifyTimeout: "30s",
		},
	}); err != nil {
		t.Fatalf("Publish(tight) failed: %v", err)
	}
	if len(spy.lastSpecs) != 1 {
		t.Fatalf("expected 1 verify Prepare call, got %d", len(spy.lastSpecs))
	}
	spec1 := spy.lastSpecs[0]
	if spec1.ResourceCeilings.MemoryMB != 256 || spec1.ResourceCeilings.CPUs != 0.5 || spec1.ResourceCeilings.VerifyTimeout != 30*time.Second {
		t.Fatalf("expected stricter local caps (256MB, 0.5 CPU, 30s), got %+v", spec1.ResourceCeilings)
	}
	if !slices.Equal(spec1.RepoConfig.Setup, []string{"echo base-setup"}) {
		t.Fatalf("expected trusted base setup preserved, got %v", spec1.RepoConfig.Setup)
	}

	// Case 2: Looser local RepoConfig (4096 MB, 8.0 CPUs, 20m) CANNOT loosen base (1024 MB, 2.0 CPUs, 5m).
	if _, err := pipe.Execute(ctx, PublishRequest{
		RunID:      "run-pub-loose",
		Remote:     bare,
		BaseBranch: "main",
		Branch:     "oap/loose-caps",
		Title:      "Loose local caps",
		RepoConfig: domain.RepoConfig{
			MemoryMB:      4096,
			CPUs:          8.0,
			VerifyTimeout: "20m",
		},
	}); err != nil {
		t.Fatalf("Publish(loose) failed: %v", err)
	}
	if len(spy.lastSpecs) != 2 {
		t.Fatalf("expected 2 verify Prepare calls, got %d", len(spy.lastSpecs))
	}
	spec2 := spy.lastSpecs[1]
	if spec2.ResourceCeilings.MemoryMB != 1024 || spec2.ResourceCeilings.CPUs != 2.0 || spec2.ResourceCeilings.VerifyTimeout != 5*time.Minute {
		t.Fatalf("expected base caps (1024MB, 2.0 CPU, 5m) to hold against looser local caps, got %+v", spec2.ResourceCeilings)
	}
}
