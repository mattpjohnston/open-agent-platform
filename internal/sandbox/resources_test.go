package sandbox_test

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestRepoConfigResourceCapsParsingAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("valid resource caps decode cleanly", func(t *testing.T) {
		raw := []byte(`image: alpine:latest
verify: echo ok
memory_mb: 512
cpus: 1.5
verify_timeout: 2m30s
`)
		cfg, err := sandbox.ParseRepoConfig(raw, nil)
		if err != nil {
			t.Fatalf("ParseRepoConfig failed: %v", err)
		}
		caps, err := cfg.ResourceCaps()
		if err != nil {
			t.Fatalf("ResourceCaps failed: %v", err)
		}
		if caps.MemoryMB != 512 || caps.CPUs != 1.5 || caps.VerifyTimeout != 150*time.Second {
			t.Fatalf("unexpected caps: %+v", caps)
		}
		// Single document with leading --- and trailing ... markers is valid.
		if _, err := sandbox.ParseRepoConfig([]byte("---\n"+string(raw)+"...\n"), nil); err != nil {
			t.Fatalf("single-document .oap.yaml with ---/... markers rejected: %v", err)
		}
	})

	badYamls := []struct {
		name string
		body string
	}{
		{"negative_memory", "memory_mb: -64\n"},
		{"fractional_memory", "memory_mb: 512.5\n"},
		{"sub_one_fractional_memory", "memory_mb: 0.5\n"},
		{"merge_key_fractional_memory", "<<: {memory_mb: 0.5, verify_timeout: null}\n"},
		{"multi_document_caps_dropped", "image: alpine:latest\n---\nmemory_mb: 256\nverify_timeout: 30s\n"},
		{"multi_document_empty_second", "memory_mb: 256\n---\n"},
		{"null_memory", "memory_mb: null\n"},
		{"under_min_memory", "memory_mb: 4\n"},
		{"overflow_memory", "memory_mb: 99999999\n"},
		{"negative_cpus", "cpus: -0.5\n"},
		{"null_cpus", "cpus: null\n"},
		{"excess_precision_cpus", "cpus: 0.1234567895\n"},
		{"nan_cpus", "cpus: .nan\n"},
		{"inf_cpus", "cpus: .inf\n"},
		{"under_min_cpus", "cpus: 0.001\n"},
		{"overflow_cpus", "cpus: 2048\n"},
		{"zero_verify_timeout", "verify_timeout: 0s\n"},
		{"negative_verify_timeout", "verify_timeout: -5s\n"},
		{"null_verify_timeout", "verify_timeout: null\n"},
		{"bare_int_verify_timeout", "verify_timeout: 300\n"},
		{"unitless_verify_timeout", "verify_timeout: \"300\"\n"},
		{"invalid_verify_timeout", "verify_timeout: forever\n"},
		{"overflow_verify_timeout", "verify_timeout: 999999999h\n"},
	}

	for _, tc := range badYamls {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			if _, err := sandbox.ParseRepoConfig([]byte(tc.body), nil); !errors.Is(err, security.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for %s (%q), got %v", tc.name, tc.body, err)
			}
		})
	}
}

func TestDockerResourceCapArgvGenerationAndProperty(t *testing.T) {
	t.Parallel()

	findFlagValue := func(args []string, flag string) (string, int) {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == flag {
				return args[i+1], i
			}
		}
		return "", -1
	}

	// Unset caps emit neither --memory nor --cpus.
	unsetRun := sandbox.BuildDockerRunArgs("oap-run-1", "1000:1000", "alpine:latest", "/w:/workspace", "/s:/opt/oap/oap:ro", "/p:/run/oap-proxy:ro", domain.SandboxResourceCaps{})
	if slices.Contains(unsetRun, "--memory") || slices.Contains(unsetRun, "--cpus") {
		t.Fatalf("expected no resource cap flags for unset caps, got %v", unsetRun)
	}
	unsetSetup := sandbox.BuildDockerSetupCreateArgs("oap-setup-1", "alpine:latest", "echo hi", domain.SandboxResourceCaps{})
	if slices.Contains(unsetSetup, "--memory") || slices.Contains(unsetSetup, "--cpus") {
		t.Fatalf("expected no resource cap flags on setup container for unset caps, got %v", unsetSetup)
	}

	// Configured caps emit exact --memory and fractional --cpus strictly before "--".
	caps := domain.SandboxResourceCaps{MemoryMB: 512, CPUs: 1.5, VerifyTimeout: 2 * time.Minute}
	runArgs := sandbox.BuildDockerRunArgs("oap-run-2", "1000:1000", "alpine:latest", "/w:/workspace", "", "", caps)
	sepIdx := slices.Index(runArgs, "--")
	if sepIdx < 0 {
		t.Fatalf("missing -- separator in %v", runArgs)
	}
	memVal, memIdx := findFlagValue(runArgs, "--memory")
	cpuVal, cpuIdx := findFlagValue(runArgs, "--cpus")
	if memVal != "512m" || memIdx < 0 || memIdx >= sepIdx {
		t.Fatalf("unexpected --memory in %v (val=%q idx=%d sep=%d)", runArgs, memVal, memIdx, sepIdx)
	}
	if cpuVal != "1.5" || cpuIdx < 0 || cpuIdx >= sepIdx {
		t.Fatalf("unexpected --cpus in %v (val=%q idx=%d sep=%d)", runArgs, cpuVal, cpuIdx, sepIdx)
	}
	for _, required := range []string{"--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--pids-limit", "256"} {
		if idx := slices.Index(runArgs, required); idx < 0 || idx >= sepIdx {
			t.Fatalf("hardening flag %q missing before -- in %v", required, runArgs)
		}
	}

	setupArgs := sandbox.BuildDockerSetupCreateArgs("oap-setup-2", "alpine:latest", "echo setup", caps)
	setupSep := slices.Index(setupArgs, "--")
	smem, smemIdx := findFlagValue(setupArgs, "--memory")
	scpu, scpuIdx := findFlagValue(setupArgs, "--cpus")
	if smem != "512m" || smemIdx < 0 || smemIdx >= setupSep || scpu != "1.5" || scpuIdx < 0 || scpuIdx >= setupSep {
		t.Fatalf("unexpected setup args: %v", setupArgs)
	}

	// Property test: randomized monotonic clamping always produces valid Docker argv bounded by ceiling.
	rng := rand.New(rand.NewPCG(82, 0x11c0ffee))
	for i := range 200 {
		host := domain.SandboxResourceCaps{
			MemoryMB: domain.MinSandboxMemoryMB + rng.IntN(4096),
			CPUs:     float64(1+rng.IntN(800)) / 100.0,
		}
		repo := domain.SandboxResourceCaps{
			MemoryMB: domain.MinSandboxMemoryMB + rng.IntN(8192),
			CPUs:     float64(1+rng.IntN(1600)) / 100.0,
		}
		eff, err := domain.TightenSandboxResourceCaps(host, repo)
		if err != nil {
			t.Fatalf("iter=%d tighten failed: %v", i, err)
		}
		argv := sandbox.BuildDockerRunArgs("oap-run-prop", "1000:1000", "alpine:latest", "/w:/workspace", "", "", eff)
		sep := slices.Index(argv, "--")
		mv, mi := findFlagValue(argv, "--memory")
		cv, ci := findFlagValue(argv, "--cpus")
		if mi < 0 || mi >= sep || ci < 0 || ci >= sep {
			t.Fatalf("iter=%d caps not before --: %v", i, argv)
		}
		parsedMem, perr := strconv.Atoi(strings.TrimSuffix(mv, "m"))
		if perr != nil || parsedMem > host.MemoryMB || parsedMem > repo.MemoryMB {
			t.Fatalf("iter=%d memory %q exceeded min(%d, %d)", i, mv, host.MemoryMB, repo.MemoryMB)
		}
		parsedCPU, cerr := strconv.ParseFloat(cv, 64)
		if cerr != nil || parsedCPU > host.CPUs || parsedCPU > repo.CPUs || strings.ContainsAny(cv, "eE") {
			t.Fatalf("iter=%d cpus %q invalid or exceeded min(%v, %v)", i, cv, host.CPUs, repo.CPUs)
		}
	}
}

func TestMonotonicCapsInDirectRunnerAndVerifyPatchTimeout(t *testing.T) {
	t.Parallel()

	repoDir := initTestGitRepo(t, map[string]string{
		"hello.txt": "hello\n",
	})
	headOut, err := exec.CommandContext(context.Background(), "git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	baseCommit := strings.TrimSpace(string(headOut))

	runner := &sandbox.DirectRunner{}

	// 1. DirectRunner.Prepare clamps repo > host ceiling and preserves repo < host ceiling.
	envClamped, err := runner.Prepare(context.Background(), sandbox.SandboxSpec{
		RunID:   "cap-clamp-1",
		RepoDir: repoDir,
		NoProxy: true,
		ResourceCeilings: domain.SandboxResourceCaps{
			MemoryMB:      256,
			CPUs:          1.0,
			VerifyTimeout: 2 * time.Minute,
		},
		RepoConfig: domain.RepoConfig{
			MemoryMB:      1024,
			CPUs:          0.5,
			VerifyTimeout: "10m",
		},
	})
	if err != nil {
		t.Fatalf("DirectRunner.Prepare failed: %v", err)
	}
	if envClamped.ResourceCaps.MemoryMB != 256 || envClamped.ResourceCaps.CPUs != 0.5 || envClamped.ResourceCaps.VerifyTimeout != 2*time.Minute {
		t.Fatalf("unexpected effective caps: %+v", envClamped.ResourceCaps)
	}

	// Invalid host ceiling fails closed.
	if _, err := runner.Prepare(context.Background(), sandbox.SandboxSpec{
		RunID:            "cap-bad-1",
		RepoDir:          repoDir,
		NoProxy:          true,
		ResourceCeilings: domain.SandboxResourceCaps{CPUs: math.NaN()},
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for NaN host ceiling, got %v", err)
	}

	// 2. VerifyPatch honors repo .oap.yaml verify_timeout and monotonically clamps via host ceiling.
	patch := []byte("diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1,2 @@\n hello\n+world\n")

	// Repo declares verify_timeout: 200ms -> kills slow verify command.
	start := time.Now()
	_, err = sandbox.VerifyPatch(context.Background(), runner, sandbox.VerifyPatchSpec{
		RunID:       "vp-timeout-repo",
		BaseRepoDir: repoDir,
		BaseCommit:  baseCommit,
		RepoConfig:  domain.RepoConfig{VerifyTimeout: "200ms"},
		Patch:       patch,
		Commands:    []string{"sleep 10"},
	})
	if !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected ErrVerifyFailed when repo verify_timeout expires, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("verify_timeout took too long to terminate: %v", elapsed)
	}

	// Repo asks for 30s, but host ResourceCeilings caps verify_timeout at 200ms -> clamped!
	start = time.Now()
	_, err = sandbox.VerifyPatch(context.Background(), runner, sandbox.VerifyPatchSpec{
		RunID:            "vp-timeout-ceiling",
		BaseRepoDir:      repoDir,
		BaseCommit:       baseCommit,
		RepoConfig:       domain.RepoConfig{VerifyTimeout: "30s"},
		ResourceCeilings: domain.SandboxResourceCaps{VerifyTimeout: 200 * time.Millisecond},
		Patch:            patch,
		Commands:         []string{"sleep 10"},
	})
	if !errors.Is(err, security.ErrVerifyFailed) {
		t.Fatalf("expected ErrVerifyFailed when host ceiling clamps verify_timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("clamped verify_timeout took too long to terminate: %v", elapsed)
	}

	// Negative explicit Timeout fails closed.
	if _, err := sandbox.VerifyPatch(context.Background(), runner, sandbox.VerifyPatchSpec{
		RunID:       "vp-neg-timeout",
		BaseRepoDir: repoDir,
		BaseCommit:  baseCommit,
		Patch:       patch,
		Commands:    []string{"true"},
		Timeout:     -time.Second,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for negative VerifyPatch Timeout, got %v", err)
	}

	// Host ceiling > 5m (e.g., 1h) must NOT extend VerifyPatch's built-in 5m default when
	// neither .oap.yaml nor spec.Timeout sets an explicit verify_timeout.
	spyRunner := &deadlineSpyRunner{Runner: runner}
	if _, err := sandbox.VerifyPatch(context.Background(), spyRunner, sandbox.VerifyPatchSpec{
		RunID:            "vp-default-not-extended",
		BaseRepoDir:      repoDir,
		BaseCommit:       baseCommit,
		ResourceCeilings: domain.SandboxResourceCaps{VerifyTimeout: time.Hour},
		Patch:            patch,
		Commands:         []string{"true"},
	}); err != nil {
		t.Fatalf("VerifyPatch with 1h ceiling failed: %v", err)
	}
	if spyRunner.lastPrepSpec.ResourceCeilings.VerifyTimeout != sandbox.DefaultVerifyPatchTimeout {
		t.Fatalf("expected VerifyPatch default timeout %v preserved under 1h ceiling, got %v", sandbox.DefaultVerifyPatchTimeout, spyRunner.lastPrepSpec.ResourceCeilings.VerifyTimeout)
	}
	if spyRunner.lastExecRemaining < sandbox.DefaultVerifyPatchTimeout-30*time.Second || spyRunner.lastExecRemaining > sandbox.DefaultVerifyPatchTimeout+time.Second {
		t.Fatalf("expected VerifyPatch exec deadline ~%v, got %v", sandbox.DefaultVerifyPatchTimeout, spyRunner.lastExecRemaining)
	}

	// 3. CommandRunner forwards monotonically clamped memory_mb, cpus, and verify_timeout in prepare & start requests.
	captureLog := t.TempDir() + "/plugin-reqs.jsonl"
	pluginScript := t.TempDir() + "/cap-plugin.sh"
	scriptBody := `#!/bin/sh
set -e
line=$(cat)
printf '%s\n' "$line" >> "$1"
printf '{"protocol":"oap.plugin.v1","exit_code":0}\n'
`
	if err := os.WriteFile(pluginScript, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}
	cmdRunner := &sandbox.CommandRunner{
		RunnerName: "cap-plugin",
		Command:    []string{pluginScript, captureLog},
	}
	pEnv, err := cmdRunner.Prepare(context.Background(), sandbox.SandboxSpec{
		RunID:   "cmdcap1",
		RepoDir: repoDir,
		NoProxy: true,
		ResourceCeilings: domain.SandboxResourceCaps{
			MemoryMB:      256,
			CPUs:          1.0,
			VerifyTimeout: 30 * time.Second,
		},
		RepoConfig: domain.RepoConfig{
			MemoryMB:      1024,
			CPUs:          0.5,
			VerifyTimeout: "2m",
		},
	})
	if err != nil {
		t.Fatalf("CommandRunner.Prepare failed: %v", err)
	}
	pInst, err := cmdRunner.Start(context.Background(), pEnv)
	if err != nil {
		t.Fatalf("CommandRunner.Start failed: %v", err)
	}
	_ = cmdRunner.Destroy(context.Background(), pInst)
	rawLog, err := os.ReadFile(captureLog)
	if err != nil {
		t.Fatal(err)
	}
	logStr := string(rawLog)
	if !strings.Contains(logStr, `"memory_mb":256`) || !strings.Contains(logStr, `"cpus":0.5`) || !strings.Contains(logStr, `"verify_timeout":"30s"`) {
		t.Fatalf("expected CommandRunner plugin to receive clamped caps (256MB, 0.5 CPU, 30s), got:\n%s", logStr)
	}
}

func TestDockerRunnerLiveContainerMonotonicResourceCaps(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping real docker container test in -short mode")
	}
	if err := exec.CommandContext(context.Background(), "docker", "info").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("docker daemon unavailable in CI: %v", err)
		}
		t.Skipf("docker daemon unavailable: %v", err)
	}
	if err := exec.CommandContext(context.Background(), "docker", "image", "inspect", "alpine:latest").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("alpine:latest image missing in CI: %v", err)
		}
		t.Skipf("alpine:latest image not cached locally: %v", err)
	}

	repoDir := initTestGitRepo(t, map[string]string{"app.txt": "ok\n"})
	runner := &sandbox.DockerRunner{
		DefaultImage: "alpine:latest",
		ResourceCeilings: domain.SandboxResourceCaps{
			MemoryMB: 128,
			CPUs:     0.75,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	var nonce [4]byte
	if _, err := crand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	runID := "dkcaps-" + hex.EncodeToString(nonce[:])

	// Repo requests 512 MB (> 128 MB host ceiling -> clamped to 128 MB) and 0.25 CPUs (< 0.75 ceiling -> tightened to 0.25 CPUs).
	env, err := runner.Prepare(ctx, sandbox.SandboxSpec{
		RunID:   runID,
		RepoDir: repoDir,
		NoProxy: true,
		RepoConfig: domain.RepoConfig{
			Image:    "alpine:latest",
			MemoryMB: 512,
			CPUs:     0.25,
		},
	})
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	inst, err := runner.Start(ctx, env)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = runner.Destroy(context.Background(), inst) }()

	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}", inst.ContainerID).Output()
	if err != nil {
		t.Fatalf("docker inspect failed: %v", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		t.Fatalf("unexpected docker inspect output: %q", string(out))
	}
	gotMem, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		t.Fatalf("parse memory %q: %v", fields[0], err)
	}
	gotNanoCPUs, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		t.Fatalf("parse nanocpus %q: %v", fields[1], err)
	}
	wantMem := int64(128 * 1024 * 1024)
	wantNanoCPUs := int64(250_000_000)
	if gotMem != wantMem {
		t.Fatalf("live container HostConfig.Memory = %d, want %d (clamped to host ceiling 128MB)", gotMem, wantMem)
	}
	if gotNanoCPUs != wantNanoCPUs {
		t.Fatalf("live container HostConfig.NanoCpus = %d, want %d (tightened by repo 0.25 CPUs)", gotNanoCPUs, wantNanoCPUs)
	}
}

type deadlineSpyRunner struct {
	sandbox.Runner
	lastPrepSpec      sandbox.SandboxSpec
	lastExecRemaining time.Duration
}

func (r *deadlineSpyRunner) Prepare(ctx context.Context, spec sandbox.SandboxSpec) (*sandbox.PreparedEnv, error) {
	r.lastPrepSpec = spec
	return r.Runner.Prepare(ctx, spec)
}

func (r *deadlineSpyRunner) Exec(ctx context.Context, inst *sandbox.Instance, req sandbox.ExecRequest) (int, error) {
	if dl, ok := ctx.Deadline(); ok {
		r.lastExecRemaining = time.Until(dl)
	}
	return r.Runner.Exec(ctx, inst, req)
}
