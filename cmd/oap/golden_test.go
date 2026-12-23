package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

var updateGolden = flag.Bool("update", false, "update golden snapshot files")

func assertGolden(t *testing.T, name string, actual []byte) {
	t.Helper()
	goldenPath := filepath.Join("testdata", name+".golden")
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, actual, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath) //nolint:gosec // test compares snapshot against checked-in golden fixture (2026-12-10)
	if err != nil {
		t.Fatalf("missing golden file %s (run with -update to generate): %v", goldenPath, err)
	}
	if !bytes.Equal(want, actual) {
		t.Fatalf("golden mismatch for %s:\n--- want ---\n%s\n--- got ---\n%s", name, string(want), string(actual))
	}
}

func TestGoldenCLIOutputs(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	st, err := store.OpenSQLite(stateDir, security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ts := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	if err := st.CreateRun(ctx, domain.Run{
		ID:        "run-golden-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusRunning,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		Runner:    "direct",
		CreatedAt: ts,
		UpdatedAt: ts,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendEvent(ctx, domain.Event{
		ID:        "ev-1",
		RunID:     "run-golden-1",
		Seq:       1,
		Type:      "session.started",
		Timestamp: ts,
		Summary:   "started exec session",
		Metadata:  map[string]string{"harness": "exec"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendEvent(ctx, domain.Event{
		ID:        "ev-2",
		RunID:     "run-golden-1",
		Seq:       2,
		Type:      "session.exited",
		Timestamp: ts.Add(time.Second),
		Summary:   "session exited with code 0",
		Metadata:  map[string]string{"exit_code": "0"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDiff(ctx, "run-golden-1", []byte("diff --git a/hello.txt b/hello.txt\nnew file mode 100644\n--- /dev/null\n+++ b/hello.txt\n@@ -0,0 +1 @@\n+hello golden\n")); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateRun(ctx, domain.Run{
		ID:        "run-golden-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      "mattpjohnston/open-agent-platform",
		Harness:   "exec",
		Runner:    "direct",
		ExitCode:  0,
		Summary:   "run succeeded",
		CreatedAt: ts,
		UpdatedAt: ts.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID:         "gate-golden-1",
		RunID:      "run-golden-1",
		Kind:       domain.GateKindTaste,
		Decision:   domain.GateDecisionApproved,
		Assignee:   "matt",
		Channel:    "pr",
		Reason:     "review api surface",
		CreatedAt:  ts.Add(2 * time.Second),
		ResolvedAt: ts.Add(3 * time.Second),
		ResolvedBy: "matt",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGate(ctx, domain.Gate{
		ID:        "gate-golden-2",
		RunID:     "run-golden-1",
		Kind:      domain.GateKindMeatProxy,
		Decision:  domain.GateDecisionPending,
		Assignee:  "matt",
		Channel:   "slack",
		Reason:    "manual env setup gap",
		CreatedAt: ts.Add(4 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. version --json (normalize runtime.Version so golden stays stable across Go patch updates)
	var out, errOut bytes.Buffer
	if code := run([]string{"--json", "version"}, &out, &errOut); code != 0 {
		t.Fatalf("version --json exited %d: %s", code, errOut.String())
	}
	var ver versionInfo
	if err := json.Unmarshal(out.Bytes(), &ver); err != nil {
		t.Fatal(err)
	}
	ver.Go = "GO_VERSION"
	ver.OS = "OS"
	ver.Arch = "ARCH"
	normVer, err := json.MarshalIndent(ver, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	assertGolden(t, "version.json", append(normVer, '\n'))

	// 2. runs --json
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "runs", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("runs --json exited %d: %s", code, errOut.String())
	}
	assertGolden(t, "runs.json", out.Bytes())

	// 3. logs --json
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "logs", "--state-dir", stateDir, "run-golden-1"}, &out, &errOut); code != 0 {
		t.Fatalf("logs --json exited %d: %s", code, errOut.String())
	}
	assertGolden(t, "logs.json", out.Bytes())

	// 4. diff (raw patch)
	out.Reset()
	errOut.Reset()
	if code := run([]string{"diff", "--state-dir", stateDir, "run-golden-1"}, &out, &errOut); code != 0 {
		t.Fatalf("diff exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "+hello golden") {
		t.Fatalf("unexpected diff output: %q", out.String())
	}
	assertGolden(t, "diff.patch", out.Bytes())

	// 5. gate list --json
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "gate", "list", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("gate list --json exited %d: %s", code, errOut.String())
	}
	assertGolden(t, "gate_list.json", out.Bytes())

	// 6. gate stats --json
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "gate", "stats", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("gate stats --json exited %d: %s", code, errOut.String())
	}
	assertGolden(t, "gate_stats.json", out.Bytes())
}
