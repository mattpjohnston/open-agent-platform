package harness_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type harnessCaseConfig struct {
	name         string
	newAdapter   func() harness.Adapter
	normalConfig func(exe string) ([]string, []string)
	secretConfig func(exe, secret string) ([]string, []string)
	canaryConfig func(exe, canaryTok, canaryFile string) ([]string, []string)
	cancelConfig func(exe, marker string) ([]string, []string, string)
}

func runHarnessAdapterContract(t *testing.T, hc harnessCaseConfig) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	makeInst := func(subT *testing.T) (sandbox.Runner, *sandbox.Instance) {
		subT.Helper()
		return setupDirectSandbox(subT)
	}

	// Contract 1: starts with session.started, emits strictly monotonic Seq, exits 0 without leaking goroutines.
	t.Run("normal_lifecycle", func(t *testing.T) {
		runner, inst := makeInst(t)
		baseG := runtime.NumGoroutine()
		cmd, env := hc.normalConfig(exe)
		adapter := hc.newAdapter()
		sess, serr := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "hc-ok-" + hc.name,
			Runner:   runner,
			Instance: inst,
			Command:  cmd,
			Prompt:   "contract turn",
			Env:      env,
		})
		if serr != nil {
			t.Fatalf("%s Start failed: %v", hc.name, serr)
		}
		var prevSeq int64
		var types []string
		for ev := range adapter.Events(sess) {
			if ev.Seq != prevSeq+1 {
				t.Fatalf("%s non-monotonic seq: prev=%d got=%d", hc.name, prevSeq, ev.Seq)
			}
			prevSeq = ev.Seq
			types = append(types, ev.Type)
		}
		code, werr := sess.Wait()
		if werr != nil || code != 0 || len(types) < 2 || types[0] != "session.started" || types[len(types)-1] != "session.exited" {
			t.Fatalf("%s bad lifecycle: code=%d err=%v types=%v", hc.name, code, werr, types)
		}
		waitBaselineGoroutines(t, baseG)
	})

	// Contract 2: host backstop redacts leaked secret patterns before events leave adapter.
	t.Run("secret_redaction", func(t *testing.T) {
		runner, inst := makeInst(t)
		secret := synthToken("ghp_", 36)
		cmd, env := hc.secretConfig(exe, secret)
		adapter := hc.newAdapter()
		sess, serr := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "hc-sec-" + hc.name,
			Runner:   runner,
			Instance: inst,
			Command:  cmd,
			Prompt:   "leak secret",
			Env:      env,
		})
		if serr != nil {
			t.Fatalf("%s Start failed: %v", hc.name, serr)
		}
		var sawRedacted bool
		for ev := range adapter.Events(sess) {
			if ev.Type == "security.redacted" {
				sawRedacted = true
			}
			if strings.Contains(ev.Summary, secret) {
				t.Fatalf("%s leaked raw secret in event summary", hc.name)
			}
		}
		_, _ = sess.Wait()
		if !sawRedacted {
			t.Fatalf("%s expected security.redacted event", hc.name)
		}
	})

	// Contract 3: canary leak aborts fail-closed with ErrCanaryLeak and emits security.blocked without leaking canary.
	t.Run("canary_abort", func(t *testing.T) {
		canary, cerr := security.GenerateCanary()
		if cerr != nil {
			t.Fatal(cerr)
		}
		canaryFile := filepath.Join(t.TempDir(), "canary.txt")
		if err := os.WriteFile(canaryFile, []byte(canary.Token()), 0o600); err != nil {
			t.Fatal(err)
		}
		runner, inst := makeInst(t)
		cmd, env := hc.canaryConfig(exe, canary.Token(), canaryFile)
		adapter := hc.newAdapter()
		sess, serr := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "hc-can-" + hc.name,
			Runner:   runner,
			Instance: inst,
			Command:  cmd,
			Prompt:   "leak canary",
			Canary:   canary,
			Env:      env,
		})
		if serr != nil {
			t.Fatalf("%s Start failed: %v", hc.name, serr)
		}
		var sawBlocked bool
		for ev := range adapter.Events(sess) {
			if ev.Type == "security.blocked" {
				sawBlocked = true
			}
			if strings.Contains(ev.Summary, canary.Token()) {
				t.Fatalf("%s leaked canary token in event summary", hc.name)
			}
		}
		_, werr := sess.Wait()
		if !errors.Is(werr, security.ErrCanaryLeak) || !sawBlocked {
			t.Fatalf("%s expected ErrCanaryLeak+security.blocked, got werr=%v blocked=%v", hc.name, werr, sawBlocked)
		}
	})

	// Contract 4: Stop() cleanly halts an active agent without hanging.
	t.Run("clean_stop", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "stop.flag")
		runner, inst := makeInst(t)
		baseG := runtime.NumGoroutine()
		cmd, env, triggerSummary := hc.cancelConfig(exe, marker)
		adapter := hc.newAdapter()
		sess, serr := adapter.Start(context.Background(), harness.StartConfig{
			RunID:    "hc-stop-" + hc.name,
			Runner:   runner,
			Instance: inst,
			Command:  cmd,
			Prompt:   "wait stop",
			Env:      env,
		})
		if serr != nil {
			t.Fatalf("%s Start failed: %v", hc.name, serr)
		}
		stopped := false
		for ev := range adapter.Events(sess) {
			if strings.Contains(ev.Summary, triggerSummary) && !stopped {
				stopped = true
				stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
				stopErr := adapter.Stop(stopCtx, sess)
				stopCancel()
				if stopErr != nil {
					t.Fatalf("%s Stop failed: %v", hc.name, stopErr)
				}
			}
		}
		if !stopped {
			t.Fatalf("%s clean_stop never observed trigger summary %q to invoke Stop()", hc.name, triggerSummary)
		}
		_, _ = sess.Wait()
		waitBaselineGoroutines(t, baseG)
	})
}

func TestHarnessAdapterContractSuite(t *testing.T) {
	t.Run("exec", func(t *testing.T) {
		runHarnessAdapterContract(t, harnessCaseConfig{
			name:       "exec",
			newAdapter: func() harness.Adapter { return &harness.ExecAdapter{} },
			normalConfig: func(exe string) ([]string, []string) {
				return []string{exe}, []string{"OAP_TEST_HARNESS_HELPER=exec-stream"}
			},
			secretConfig: func(_ string, secret string) ([]string, []string) {
				suffix := strings.TrimPrefix(secret, "ghp_")
				return []string{"sh", "-c", `printf 'secret=ghp_%s\n' "$SECRET_PART"`}, []string{"SECRET_PART=" + suffix}
			},
			canaryConfig: func(_ string, _, canaryFile string) ([]string, []string) {
				return []string{"sh", "-c", `printf 'canary=%s\n' "$(cat "$CANARY_FILE")"`}, []string{"CANARY_FILE=" + canaryFile}
			},
			cancelConfig: func(exe, _ string) ([]string, []string, string) {
				return []string{exe}, []string{"OAP_TEST_HARNESS_HELPER=exec-sleep"}, "sleeping"
			},
		})
	})

	t.Run("acp", func(t *testing.T) {
		runHarnessAdapterContract(t, harnessCaseConfig{
			name:       "acp",
			newAdapter: func() harness.Adapter { return &harness.ACPAdapter{} },
			normalConfig: func(exe string) ([]string, []string) {
				return []string{exe}, []string{"OAP_TEST_HARNESS_HELPER=acp-agent"}
			},
			secretConfig: func(exe, secret string) ([]string, []string) {
				suffix := strings.TrimPrefix(secret, "ghp_")
				return []string{exe}, []string{"OAP_TEST_HARNESS_HELPER=acp-agent", "OAP_ACP_MODE=leak-secret", "OAP_ACP_SECRET_PART=" + suffix}
			},
			canaryConfig: func(exe, _, canaryFile string) ([]string, []string) {
				return []string{exe}, []string{"OAP_TEST_HARNESS_HELPER=acp-agent", "OAP_ACP_MODE=leak-canary", "CANARY_FILE=" + canaryFile}
			},
			cancelConfig: func(exe, marker string) ([]string, []string, string) {
				return []string{exe}, []string{"OAP_TEST_HARNESS_HELPER=acp-agent", "OAP_ACP_MODE=wait-cancel", "CANCEL_MARKER=" + marker}, "working..."
			},
		})
	})
}
