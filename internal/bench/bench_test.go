package bench_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/bench"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/gate"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

func initTestRepoWithTwoCommits(t *testing.T) (repo string, baseSHA string) {
	t.Helper()
	repo = t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture git repo init (2026-12-15)
		cmd.Dir = repo
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"GIT_AUTHOR_NAME=OAP Bench",
			"GIT_AUTHOR_EMAIL=bench@example.com",
			"GIT_COMMITTER_NAME=OAP Bench",
			"GIT_COMMITTER_EMAIL=bench@example.com",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "version.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "version.txt")
	runGit("commit", "--no-gpg-sign", "-m", "base v1")
	baseSHA = runGit("rev-parse", "HEAD")

	// Advance HEAD beyond baseSHA to verify replay checks out pinned BaseCommit, not live main HEAD.
	if err := os.WriteFile(filepath.Join(repo, "version.txt"), []byte("v2-moved-head\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "version.txt")
	runGit("commit", "--no-gpg-sign", "-m", "newer v2")
	_ = runGit("rev-parse", "HEAD")
	return repo, baseSHA
}

func seedRunAndSnapshot(t *testing.T, st store.Store, snap domain.RunSnapshot) {
	t.Helper()
	now := snap.RecordedAt
	if err := st.CreateRun(context.Background(), domain.Run{
		ID:        snap.RunID,
		Repo:      snap.Repo,
		Mode:      snap.Mode,
		Status:    domain.RunStatusSucceeded,
		Harness:   snap.Harness,
		Runner:    snap.Runner,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
}

func TestReplayABIsolationThreeWayScorersAndGates(t *testing.T) {
	repo, baseSHA := initTestRepoWithTwoCommits(t)
	now := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "bench.db"), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	snap := domain.RunSnapshot{
		RunID:      "run-src-1",
		Repo:       repo,
		BaseCommit: baseSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Runner:     "direct",
		Command:    []string{"cat", "version.txt"},
		Prompt:     "verify pinned v1 checkout",
		VerifyCmd:  "grep -qx v1 version.txt",
		RecordedAt: now,
	}
	seedRunAndSnapshot(t, st, snap)

	var otlpMu sync.Mutex
	var otlpBodies [][]byte
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(r.Body)
		otlpMu.Lock()
		otlpBodies = append(otlpBodies, b.Bytes())
		otlpMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	exp, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{
		Endpoint:      otlpSrv.URL + "/v1/traces",
		ServiceName:   "oap-bench-test",
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = exp.Shutdown(shutCtx)
	}()

	// External oap.plugin.v1 scorer returning PASS, AMBIGUOUS, or FAIL by variant name.
	scorerScript := filepath.Join(t.TempDir(), "scorer.py")
	scriptBody := `#!/usr/bin/env python3
import json, sys
req = json.load(sys.stdin)
vname = req["variant"]["name"]
if vname == "arm-pass":
    print(json.dumps({"protocol": "oap.plugin.v1", "scorer": "ext", "verdict": "PASS", "score": 1.0, "summary": "clean"}))
elif vname == "arm-ambig":
    print(json.dumps({"protocol": "oap.plugin.v1", "scorer": "ext", "verdict": "AMBIGUOUS", "score": 0.5, "summary": "needs human", "needs_human_gate": True}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "scorer": "ext", "verdict": "FAIL", "score": 0.0, "summary": "rejected"}))
`
	if err := os.WriteFile(scorerScript, []byte(scriptBody), 0o700); err != nil { //nolint:gosec // test fixture external scorer script (2026-12-15)
		t.Fatal(err)
	}

	// Config YAML for variants testing LoadVariantsFile, env, and unified repo_patch.
	variantsYAML := filepath.Join(t.TempDir(), "variants.yaml")
	yamlContent := `variants:
  - name: arm-pass
    harness: exec
    provider: openai
    model: test-model-a
    command: ["sh", "-c", "grep -qx v1 version.txt && echo arm-a > marker.txt"]
  - name: arm-ambig
    harness: exec
    provider: anthropic
    model: test-model-b
    command: ["sh", "-c", "grep -qx v1 version.txt && echo arm-b > marker.txt"]
  - name: arm-patched-fail
    harness: exec
    command: ["sh", "-c", "grep -qx v1-patched version.txt"]
    repo_patch: |
      diff --git a/version.txt b/version.txt
      --- a/version.txt
      +++ b/version.txt
      @@ -1 +1 @@
      -v1
      +v1-patched
`
	if err := os.WriteFile(variantsYAML, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	variants, err := bench.LoadVariantsFile(variantsYAML, nil)
	if err != nil {
		t.Fatalf("LoadVariantsFile: %v", err)
	}

	gq := gate.NewQueue(st, nil, func() time.Time { return now })
	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store:     st,
		Gates:     gq,
		Telemetry: exp,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	report, err := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-src-1",
		Variants:    variants,
		Scorers: []bench.Scorer{
			&bench.CommandScorer{
				ScorerName: "ext",
				Command:    []string{"python3", scorerScript},
			},
		},
	})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if len(report.Variants) != 3 {
		t.Fatalf("expected 3 variants in report, got %d", len(report.Variants))
	}
	if report.BaseCommit != baseSHA {
		t.Fatalf("expected report BaseCommit %s, got %s", baseSHA, report.BaseCommit)
	}
	if report.Variants[0].Verdict != domain.VerdictPass {
		t.Fatalf("expected arm-pass PASS, got %+v", report.Variants[0])
	}
	if report.Variants[1].Verdict != domain.VerdictAmbiguous || report.Variants[1].GateID == "" {
		t.Fatalf("expected arm-ambig AMBIGUOUS with accountability gate, got %+v", report.Variants[1])
	}
	// arm-patched-fail modified version.txt via RepoPatch from v1 -> v1-patched so VerifyScorer (expects v1) FAILs.
	if report.Variants[2].Verdict != domain.VerdictFail {
		t.Fatalf("expected arm-patched-fail FAIL, got %+v", report.Variants[2])
	}
	if report.OverallVerdict != domain.VerdictFail {
		t.Fatalf("expected OverallVerdict FAIL because one variant failed, got %s", report.OverallVerdict)
	}

	// Verify accountability gate persisted as pending Kind=accountability.
	g, found, err := st.GetGate(context.Background(), report.Variants[1].GateID)
	if err != nil || !found || g.Kind != domain.GateKindAccountability || g.Decision != domain.GateDecisionPending {
		t.Fatalf("expected persisted pending accountability gate, found=%v err=%v gate=%+v", found, err, g)
	}

	// Verify report round-trips from store.
	loaded, found, err := st.GetBenchReport(context.Background(), report.ID)
	if err != nil || !found || loaded.ID != report.ID {
		t.Fatalf("GetBenchReport mismatch: found=%v err=%v", found, err)
	}

	// Verify OTLP GenAI spans include bench attributes.
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	otlpMu.Lock()
	defer otlpMu.Unlock()
	if len(otlpBodies) == 0 {
		t.Fatal("expected OTLP GenAI spans recorded for replay variants")
	}
	joined := string(bytes.Join(otlpBodies, []byte("\n")))
	if !strings.Contains(joined, report.ID) || !strings.Contains(joined, "arm-pass") || !strings.Contains(joined, "test-model-a") {
		t.Fatalf("expected OTLP payload to include bench ID and variant attrs, got %s", joined)
	}

	// Also verify AMBIGUOUS overall verdict when only PASS and AMBIGUOUS arms run.
	ambigReport, err := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-src-1",
		Variants:    variants[:2],
		Scorers: []bench.Scorer{
			&bench.CommandScorer{
				ScorerName: "ext",
				Command:    []string{"python3", scorerScript},
			},
		},
	})
	if err != nil {
		t.Fatalf("Replay PASS+AMBIGUOUS: %v", err)
	}
	if ambigReport.OverallVerdict != domain.VerdictAmbiguous {
		t.Fatalf("expected OverallVerdict AMBIGUOUS, got %s", ambigReport.OverallVerdict)
	}
}

func TestCommandScorerFailClosedContracts(t *testing.T) {
	workDir := t.TempDir()
	baseInput := bench.ScoreInput{
		BenchID: "bench-err",
		Variant: domain.BenchVariant{Name: "v1"},
		Snapshot: domain.RunSnapshot{
			RunID:      "run-err",
			Repo:       workDir,
			BaseCommit: "0123456789abcdef0123456789abcdef01234567",
			Mode:       domain.RunModeCraft,
			Harness:    "exec",
			Command:    []string{"true"},
			RecordedAt: time.Now().UTC(),
		},
		WorkDir: workDir,
	}

	// 1. Secret leak in plugin stdout fails closed with ErrSecretDetected.
	leakScript := filepath.Join(t.TempDir(), "leak.py")
	leakBody := "#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\nprint(json.dumps({'protocol': 'oap.plugin.v1', 'verdict': 'PASS', 'score': 1.0, 'summary': 'ghp_' + 'A'*36}))\n"
	if err := os.WriteFile(leakScript, []byte(leakBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	scLeak := &bench.CommandScorer{Command: []string{"python3", leakScript}}
	if _, err := scLeak.Score(context.Background(), baseInput); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for secret in plugin output, got %v", err)
	}

	// Oversized output > 2 MiB fails closed quickly with ErrScorerFailed without stalling pipe write.
	bigScript := filepath.Join(t.TempDir(), "big.py")
	bigBody := "#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\nsys.stdout.write('x' * (3*1024*1024 + 32))\n"
	if err := os.WriteFile(bigScript, []byte(bigBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	scBig := &bench.CommandScorer{Command: []string{"python3", bigScript}, Timeout: 10 * time.Second}
	bigStart := time.Now()
	if _, err := scBig.Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
		t.Fatalf("expected ErrScorerFailed for oversized plugin output, got %v", err)
	}
	if time.Since(bigStart) > 3*time.Second {
		t.Fatalf("oversized scorer output blocked instead of draining quickly")
	}

	// 3. Wrong protocol fails closed with ErrScorerFailed.
	badProto := filepath.Join(t.TempDir(), "proto.py")
	badProtoBody := "#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\nprint(json.dumps({'protocol': 'oap.plugin.v0', 'verdict': 'PASS', 'score': 1.0}))\n"
	if err := os.WriteFile(badProto, []byte(badProtoBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	scProto := &bench.CommandScorer{Command: []string{"python3", badProto}}
	if _, err := scProto.Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
		t.Fatalf("expected ErrScorerFailed for protocol mismatch, got %v", err)
	}

	// 4. Environment scrubbing removes host secrets from external scorer child env.
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	envScript := filepath.Join(t.TempDir(), "envcheck.py")
	envBody := `#!/usr/bin/env python3
import json, os, sys
_ = json.load(sys.stdin)
if 'ANTHROPIC_API_KEY' in os.environ or 'OAP_SECRET_PASS' in os.environ:
    print(json.dumps({'protocol': 'oap.plugin.v1', 'error': 'host secret leaked to scorer'}))
elif os.environ.get('OAP_SAFE_PASS') != 'safe-val' or os.environ.get('OAP_EXPLICIT') != 'ok':
    print(json.dumps({'protocol': 'oap.plugin.v1', 'error': 'expected safe PassEnv/Env missing'}))
else:
    print(json.dumps({'protocol': 'oap.plugin.v1', 'verdict': 'PASS', 'score': 1.0}))
`
	if err := os.WriteFile(envScript, []byte(envBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	scEnv := &bench.CommandScorer{
		Command: []string{"python3", envScript},
		PassEnv: []string{" ", "OAP_SAFE_PASS", "OAP_SECRET_PASS", "OAP_UNSET"},
		Env:     []string{"NOEQUALS", "=bad", "OAP_EXPLICIT=ok"},
	}
	t.Setenv("OAP_SAFE_PASS", "safe-val")
	t.Setenv("OAP_SECRET_PASS", "ghp_"+strings.Repeat("B", 36))
	res, err := scEnv.Score(context.Background(), baseInput)
	if err != nil || res.Verdict != domain.VerdictPass {
		t.Fatalf("expected env-scrubbed scorer to PASS cleanly, res=%+v err=%v", res, err)
	}

	// 5. Additional fail-closed checks: empty command, Name(), canary leak in diff/output, error field, non-zero exit, invalid verdict, timeout.
	var nilScorer *bench.CommandScorer
	if nilScorer.Name() != "command" {
		t.Fatalf("expected nil CommandScorer Name 'command', got %q", nilScorer.Name())
	}
	if _, err := nilScorer.Score(context.Background(), baseInput); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil CommandScorer, got %v", err)
	}
	unnamed := &bench.CommandScorer{Command: []string{"python3", envScript}}
	if unnamed.Name() != "python3" {
		t.Fatalf("expected executable basename as default scorer name, got %q", unnamed.Name())
	}

	canary, cerr := security.GenerateCanary()
	if cerr != nil {
		t.Fatal(cerr)
	}
	scCanary := &bench.CommandScorer{Command: []string{"python3", envScript}, Canary: canary}
	canaryDiffIn := baseInput
	canaryDiffIn.DiffPatch = []byte("diff leak " + canary.Token())
	if _, err := scCanary.Score(context.Background(), canaryDiffIn); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for canary in diff input, got %v", err)
	}

	canaryOutScript := filepath.Join(t.TempDir(), "canary_out.py")
	canaryOutBody := "#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\nprint(json.dumps({'protocol': 'oap.plugin.v1', 'verdict': 'PASS', 'score': 1.0, 'summary': " + strconvQuote(canary.Token()) + "}))\n"
	if err := os.WriteFile(canaryOutScript, []byte(canaryOutBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	if _, err := (&bench.CommandScorer{Command: []string{"python3", canaryOutScript}, Canary: canary}).Score(context.Background(), baseInput); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for canary in scorer stdout, got %v", err)
	}

	errPlugin := filepath.Join(t.TempDir(), "err_field.py")
	if err := os.WriteFile(errPlugin, []byte("#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\nprint(json.dumps({'protocol': 'oap.plugin.v1', 'error': 'boom'}))\n"), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	if _, err := (&bench.CommandScorer{Command: []string{"python3", errPlugin}}).Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
		t.Fatalf("expected ErrScorerFailed for error field, got %v", err)
	}

	exitFailPlugin := filepath.Join(t.TempDir(), "exit_fail.py")
	if err := os.WriteFile(exitFailPlugin, []byte("#!/usr/bin/env python3\nimport sys\nsys.exit(2)\n"), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	if _, err := (&bench.CommandScorer{Command: []string{"python3", exitFailPlugin}}).Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
		t.Fatalf("expected ErrScorerFailed on non-zero exit, got %v", err)
	}

	timeoutPlugin := filepath.Join(t.TempDir(), "slow.py")
	if err := os.WriteFile(timeoutPlugin, []byte("#!/usr/bin/env python3\nimport time\ntime.sleep(2)\n"), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	if _, err := (&bench.CommandScorer{Command: []string{"python3", timeoutPlugin}, Timeout: 50 * time.Millisecond}).Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
		t.Fatalf("expected ErrScorerFailed on scorer timeout, got %v", err)
	}

	// Grandchildren inheriting stdout/stderr in the same process group must be killed on timeout without hanging.
	grandchildPlugin := filepath.Join(t.TempDir(), "grandchild_hang.py")
	grandchildBody := "#!/usr/bin/env python3\nimport subprocess, sys, time\nsubprocess.Popen(['sleep', '10'], stdout=sys.stdout, stderr=sys.stderr)\ntime.sleep(10)\n"
	if err := os.WriteFile(grandchildPlugin, []byte(grandchildBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	gcStart := time.Now()
	if _, err := (&bench.CommandScorer{Command: []string{"python3", grandchildPlugin}, Timeout: 50 * time.Millisecond}).Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
		t.Fatalf("expected ErrScorerFailed on grandchild hang timeout, got %v", err)
	}
	if elapsed := time.Since(gcStart); elapsed > 2*time.Second {
		t.Fatalf("scorer timeout with grandchild pipe took too long (%v)", elapsed)
	}

	// Plugin exiting 0 cleanly while a lingering child holds stdout open must succeed quickly (WaitDelay reap) instead of timing out.
	exitZeroChildPlugin := filepath.Join(t.TempDir(), "exit0_child.py")
	exitZeroBody := "#!/usr/bin/env python3\nimport json, subprocess, sys\n_ = json.load(sys.stdin)\nsubprocess.Popen(['sleep', '10'], stdout=sys.stdout, stderr=sys.stderr)\nprint(json.dumps({'protocol': 'oap.plugin.v1', 'verdict': 'PASS', 'score': 1.0}))\n"
	if err := os.WriteFile(exitZeroChildPlugin, []byte(exitZeroBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	zStart := time.Now()
	zRes, err := (&bench.CommandScorer{Command: []string{"python3", exitZeroChildPlugin}, Timeout: 10 * time.Second}).Score(context.Background(), baseInput)
	if err != nil || zRes.Verdict != domain.VerdictPass || time.Since(zStart) > 3*time.Second {
		t.Fatalf("expected exit-0 scorer with lingering stdout child to PASS promptly, res=%+v err=%v elapsed=%v", zRes, err, time.Since(zStart))
	}

	// LoadVariantsFile must reject misspelled/unknown YAML keys cleanly.
	typoVariants := filepath.Join(t.TempDir(), "typo.yaml")
	if err := os.WriteFile(typoVariants, []byte("variants:\n  - name: a\n    repo_pach: nope\n    command: ['true']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, lerr := bench.LoadVariantsFile(typoVariants, nil); !errors.Is(lerr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for misspelled repo_pach field, got %v", lerr)
	}

	// CommandScorer must isolate HOME, TMPDIR, and working directory away from untrusted agent WorkDir.
	isoPlugin := filepath.Join(t.TempDir(), "iso_check.py")
	isoBody := `#!/usr/bin/env python3
import json, os, sys
req = json.load(sys.stdin)
wd = os.path.realpath(req["work_dir"])
if wd in (os.path.realpath(os.environ.get("HOME", "")), os.path.realpath(os.environ.get("TMPDIR", "")), os.path.realpath(os.getcwd())):
    print(json.dumps({"protocol": "oap.plugin.v1", "error": "scorer shared agent work_dir"}))
else:
    print(json.dumps({"protocol": "oap.plugin.v1", "verdict": "PASS", "score": 1.0}))
`
	if err := os.WriteFile(isoPlugin, []byte(isoBody), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	if res, err := (&bench.CommandScorer{Command: []string{"python3", isoPlugin}}).Score(context.Background(), baseInput); err != nil || res.Verdict != domain.VerdictPass {
		t.Fatalf("expected isolated HOME/TMPDIR/Dir to PASS, got res=%+v err=%v", res, err)
	}

	// 6. Empty output, malformed JSON, invalid verdict, and ambiguous plugin result defaulting.
	for _, badOut := range []string{
		"sys.stdout.write('')",
		"sys.stdout.write('{malformed')",
		"print(json.dumps({'protocol': 'oap.plugin.v1', 'verdict': 'NOPE', 'score': 1.0}))",
	} {
		badScript := filepath.Join(t.TempDir(), "bad_out.py")
		if err := os.WriteFile(badScript, []byte("#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\n"+badOut+"\n"), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
			t.Fatal(err)
		}
		if _, err := (&bench.CommandScorer{Command: []string{"python3", badScript}}).Score(context.Background(), baseInput); !errors.Is(err, security.ErrScorerFailed) {
			t.Fatalf("expected ErrScorerFailed for %s, got %v", badOut, err)
		}
	}
	ambScript := filepath.Join(t.TempDir(), "amb.py")
	if err := os.WriteFile(ambScript, []byte("#!/usr/bin/env python3\nimport json, sys\n_ = json.load(sys.stdin)\nprint(json.dumps({'protocol': 'oap.plugin.v1', 'verdict': 'AMBIGUOUS', 'score': 0.5}))\n"), 0o700); err != nil { //nolint:gosec // test fixture script (2026-12-15)
		t.Fatal(err)
	}
	ambRes, err := (&bench.CommandScorer{Command: []string{"python3", ambScript}}).Score(context.Background(), baseInput)
	if err != nil || !ambRes.NeedsHumanGate || ambRes.Scorer != "python3" {
		t.Fatalf("expected AMBIGUOUS plugin result to set NeedsHumanGate=true and default Scorer, got res=%+v err=%v", ambRes, err)
	}

	// 7. Oversized diff > 4 MiB degrades fail-closed to AMBIGUOUS + NeedsHumanGate rather than silent truncation.
	bigDiffIn := baseInput
	bigDiffIn.DiffPatch = bytes.Repeat([]byte("a"), 4*1024*1024+1)
	truncRes, err := (&bench.CommandScorer{ScorerName: "big-diff", Command: []string{"true"}}).Score(context.Background(), bigDiffIn)
	if err != nil || truncRes.Verdict != domain.VerdictAmbiguous || !truncRes.NeedsHumanGate || truncRes.Metadata["diff_truncated"] != "true" {
		t.Fatalf("expected oversized diff to degrade to AMBIGUOUS + NeedsHumanGate, got res=%+v err=%v", truncRes, err)
	}
	_ = json.Marshal
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestVerifyScorerContracts(t *testing.T) {
	workDir, baseSHA := initTestRepoWithTwoCommits(t)

	// Start an isolated proxy + DirectRunner sandbox instance so VerifyScorer executes through runner.Exec/RunShim.
	reg, err := proxy.BuildDefaultRegistry(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("/tmp", "oap-vtest-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "proxy.sock")
	psrv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:       sockPath,
		Registry:         reg,
		PlaceholderToken: "oap-verify-placeholder",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitProxy, err := psrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		sCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = psrv.Shutdown(sCtx)
		_ = waitProxy()
	}()

	runner := &sandbox.DirectRunner{}
	prep, err := runner.Prepare(context.Background(), sandbox.SandboxSpec{
		RunID:            "run-v-1",
		RepoDir:          workDir,
		ProxySocketPath:  sockPath,
		PlaceholderToken: "oap-verify-placeholder",
		WorkRoot:         t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := runner.Start(context.Background(), prep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runner.Destroy(context.Background(), inst) }()

	baseSnap := domain.RunSnapshot{
		RunID:      "run-v-1",
		Repo:       workDir,
		BaseCommit: baseSHA,
		Mode:       domain.RunModeCraft,
		Harness:    "exec",
		Command:    []string{"true"},
		RecordedAt: time.Now().UTC(),
	}

	// Empty verify_cmd returns AMBIGUOUS + NeedsHumanGate=true.
	vs := bench.VerifyScorer{}
	if vs.Name() != "verify" {
		t.Fatalf("expected verify scorer name 'verify', got %q", vs.Name())
	}
	emptyRes, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: baseSnap, Runner: runner, Instance: inst, WorkDir: inst.WorkDir})
	if err != nil || emptyRes.Verdict != domain.VerdictAmbiguous || !emptyRes.NeedsHumanGate {
		t.Fatalf("expected AMBIGUOUS + NeedsHumanGate for empty verify_cmd, got res=%+v err=%v", emptyRes, err)
	}

	// Missing WorkDir or Runner/Instance -> ErrInvalidInput (never bypasses sandbox to run on host).
	withCmd := baseSnap
	withCmd.VerifyCmd = "true"
	if _, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: withCmd, WorkDir: workDir}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when Runner/Instance missing, got %v", err)
	}
	if _, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: withCmd, Runner: runner, Instance: &sandbox.Instance{}, WorkDir: ""}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty workdir, got %v", err)
	}

	// Secret in verify_cmd -> ErrSecretDetected.
	secCmd := baseSnap
	secCmd.VerifyCmd = "echo ghp_" + strings.Repeat("A", 36)
	if _, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: secCmd, Runner: runner, Instance: inst, WorkDir: inst.WorkDir}); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for verify_cmd secret, got %v", err)
	}

	// Escaping symlink in WorkDir -> ErrSymlinkEscape.
	symWork := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(symWork, "esc")); err != nil {
		t.Fatal(err)
	}
	if _, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: withCmd, Runner: runner, Instance: inst, WorkDir: symWork}); !errors.Is(err, security.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for escaping symlink, got %v", err)
	}

	// Canary printed to verify output -> ErrCanaryLeak.
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	canCmd := baseSnap
	canCmd.VerifyCmd = "printf '%s' " + canary.Token()
	if _, err := (bench.VerifyScorer{Canary: canary}).Score(context.Background(), bench.ScoreInput{Snapshot: canCmd, Runner: runner, Instance: inst, WorkDir: inst.WorkDir}); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak for canary output, got %v", err)
	}

	// Passing (verifies sandboxed env via proxy.RunShim: placeholder replaces real key & host secrets stripped), failing, and timing-out verify commands.
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-api03-"+strings.Repeat("Z", 44))
	t.Setenv("OAP_HOST_SECRET_CHECK", "must-not-leak-to-sandbox")
	envIsolatedCmd := baseSnap
	envIsolatedCmd.VerifyCmd = `test "${ANTHROPIC_API_KEY:-}" = "oap-verify-placeholder" && test -z "${OAP_HOST_SECRET_CHECK:-}"`
	passRes, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: envIsolatedCmd, Runner: runner, Instance: inst, WorkDir: inst.WorkDir})
	if err != nil || passRes.Verdict != domain.VerdictPass || passRes.Score != 1.0 {
		t.Fatalf("expected sandboxed VerifyScorer PASS with shim placeholder and stripped host secret env, got res=%+v err=%v", passRes, err)
	}
	failCmd := baseSnap
	failCmd.VerifyCmd = "exit 3"
	failRes, err := vs.Score(context.Background(), bench.ScoreInput{Snapshot: failCmd, Runner: runner, Instance: inst, WorkDir: inst.WorkDir})
	if err != nil || failRes.Verdict != domain.VerdictFail || failRes.Score != 0.0 {
		t.Fatalf("expected VerifyScorer FAIL, got res=%+v err=%v", failRes, err)
	}
	toCmd := baseSnap
	toCmd.VerifyCmd = "sleep 2"
	toRes, err := (bench.VerifyScorer{Timeout: 40 * time.Millisecond}).Score(context.Background(), bench.ScoreInput{Snapshot: toCmd, Runner: runner, Instance: inst, WorkDir: inst.WorkDir})
	if err != nil || toRes.Verdict != domain.VerdictFail || !strings.Contains(toRes.Summary, "timed out") {
		t.Fatalf("expected VerifyScorer timeout FAIL, got res=%+v err=%v", toRes, err)
	}
}

func TestReplaySubdirUntrackedSymlinkAndDeferredGates(t *testing.T) {
	rootRepo, _ := initTestRepoWithTwoCommits(t)
	// Add a subdirectory commit as baseSHA plus an untracked escaping symlink in live root.
	subdir := filepath.Join(rootRepo, "services", "api")
	if err := os.MkdirAll(subdir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subdir, "svc.txt"), []byte("svc-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_NAME=OAP Bench",
		"GIT_AUTHOR_EMAIL=bench@example.com",
		"GIT_COMMITTER_NAME=OAP Bench",
		"GIT_COMMITTER_EMAIL=bench@example.com",
	}
	for _, args := range [][]string{{"add", "services/api/svc.txt"}, {"commit", "--no-gpg-sign", "-m", "add subdir"}} {
		gc := exec.CommandContext(context.Background(), "git", args...) //nolint:gosec // test fixture subdir commit (2026-12-15)
		gc.Dir = rootRepo
		gc.Env = gitEnv
		if out, err := gc.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	revCmd := exec.CommandContext(context.Background(), "git", "-C", rootRepo, "rev-parse", "HEAD") //nolint:gosec // test fixture HEAD read (2026-12-15)
	revOut, err := revCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rev-parse HEAD: %v", err)
	}
	subBaseSHA := strings.TrimSpace(string(revOut))

	// Simulate untracked live .venv escaping symlink outside repo root: clean detached checkout must still succeed.
	if err := os.Symlink(t.TempDir(), filepath.Join(rootRepo, ".venv-host")); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 15, 4, 45, 0, 0, time.UTC)
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "sub.db"), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	snap := domain.RunSnapshot{
		RunID:      "run-subdir-1",
		Repo:       subdir,
		BaseCommit: subBaseSHA,
		Mode:       domain.RunModeChore,
		Harness:    "exec",
		Runner:     "direct",
		Command:    []string{"grep", "-qx", "svc-v1", "svc.txt"},
		VerifyCmd:  "grep -qx svc-v1 svc.txt",
		RecordedAt: now,
	}
	seedRunAndSnapshot(t, st, snap)

	replayer, err := bench.NewReplayer(bench.ReplayerConfig{
		Store: st,
		Gates: gate.NewQueue(st, nil, func() time.Time { return now }),
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Subdirectory checkout with PASS + AMBIGUOUS succeeds even with untracked host symlink in live repo root.
	rep, err := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-subdir-1",
		Variants: []domain.BenchVariant{
			{Name: "sub-ok", Harness: "exec", Command: []string{"grep", "-qx", "svc-v1", "svc.txt"}},
		},
	})
	if err != nil || rep.OverallVerdict != domain.VerdictPass {
		t.Fatalf("expected subdir replay PASS despite untracked live symlink, got rep=%+v err=%v", rep, err)
	}

	// If a variant fails post-prep runtime/scorer security check, sibling variants still complete,
	// whereas a fatal variant error (unapplicable patch) aborts Replay and persists zero gates.
	secScorer := &bench.CommandScorer{
		ScorerName: "sec",
		Command:    []string{"python3", "-c", `import json, sys; r = json.load(sys.stdin); print(json.dumps({"protocol":"oap.plugin.v1","verdict":"PASS","score":1.0,"summary":("ghp_" + "Q"*36) if r["variant"]["name"] == "arm-leak" else "ok"}))`},
	}
	secRep, secErr := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-subdir-1",
		Scorers:     []bench.Scorer{secScorer},
		Variants: []domain.BenchVariant{
			{Name: "arm-ok", Harness: "exec", Command: []string{"grep", "-qx", "svc-v1", "svc.txt"}},
			{Name: "arm-leak", Harness: "exec", Command: []string{"grep", "-qx", "svc-v1", "svc.txt"}},
		},
	})
	if secErr != nil || len(secRep.Variants) != 2 || secRep.Variants[0].Verdict != domain.VerdictPass || secRep.Variants[1].Status != domain.RunStatusBlocked || secRep.Variants[1].Verdict != domain.VerdictFail {
		t.Fatalf("expected sibling PASS and leaked scorer variant Blocked/FAIL, got rep=%+v err=%v", secRep, secErr)
	}

	ambigScorer := &bench.CommandScorer{
		ScorerName: "amb",
		Command:    []string{"python3", "-c", `import json, sys; _ = json.load(sys.stdin); print(json.dumps({"protocol":"oap.plugin.v1","verdict":"AMBIGUOUS","score":0.5,"needs_human_gate":True}))`},
	}
	_, failErr := replayer.Replay(context.Background(), bench.ReplayRequest{
		SourceRunID: "run-subdir-1",
		Scorers:     []bench.Scorer{ambigScorer},
		Variants: []domain.BenchVariant{
			{Name: "arm-1", Harness: "exec", Command: []string{"grep", "-qx", "svc-v1", "svc.txt"}},
			{Name: "arm-2", Harness: "exec", Command: []string{"true"}, RepoPatch: "diff --git a/no-such.txt b/no-such.txt\n--- a/no-such.txt\n+++ b/no-such.txt\n@@ -1 +1 @@\n-x\n+y\n"},
		},
	})
	if failErr == nil {
		t.Fatal("expected variant 2 unapplicable repo_patch to abort Replay")
	}
	gates, gerr := st.ListGates(context.Background(), store.GateFilter{Limit: 20})
	if gerr != nil || len(gates) != 0 {
		t.Fatalf("expected zero orphaned gates after failed replay, got len=%d err=%v", len(gates), gerr)
	}
}
