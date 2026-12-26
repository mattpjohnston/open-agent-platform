package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncCLIPlanApplyAndToolboxNoAutoApprove(t *testing.T) {
	t.Parallel()
	repoDir := t.TempDir()
	stateDir := t.TempDir()
	tbDir := filepath.Join(t.TempDir(), "toolboxes")

	// Dry-run reports missing .oap.yaml and missing toolbox dir without mutating disk.
	var out, errOut bytes.Buffer
	if code := run([]string{
		"--json", "sync",
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--toolbox-dir", tbDir,
		"--pace-bin", "nonexistent-pace-bin",
		"--baro-bin", "nonexistent-baro-bin",
		"--pair-bin", "nonexistent-pair-bin",
	}, &out, &errOut); code != 0 {
		t.Fatalf("sync dry-run failed (code=%d): %s", code, errOut.String())
	}
	var dry syncReport
	if err := json.Unmarshal(out.Bytes(), &dry); err != nil {
		t.Fatalf("decode sync dry-run: %v", err)
	}
	if dry.DriftCount < 2 {
		t.Fatalf("expected >=2 drift items on fresh repo, got %+v", dry)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".oap.yaml")); !os.IsNotExist(err) {
		t.Fatal("dry-run sync must not create .oap.yaml")
	}

	// --apply creates safe non-secret defaults (.oap.yaml + host toolbox dir).
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "sync", "--apply",
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--toolbox-dir", tbDir,
		"--pace-bin", "nonexistent-pace-bin",
		"--baro-bin", "nonexistent-baro-bin",
		"--pair-bin", "nonexistent-pair-bin",
	}, &out, &errOut); code != 0 {
		t.Fatalf("sync --apply failed (code=%d): %s", code, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".oap.yaml")); err != nil {
		t.Fatalf("expected .oap.yaml created by --apply: %v", err)
	}
	if _, err := os.Stat(tbDir); err != nil {
		t.Fatalf("expected toolbox dir created by --apply: %v", err)
	}

	// Add an unapproved toolbox script -> sync --apply MUST still flag drift and NEVER auto-approve!
	if err := os.WriteFile(filepath.Join(tbDir, "custom-check"), []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{
		"--json", "sync", "--apply",
		"--repo", repoDir,
		"--state-dir", stateDir,
		"--toolbox-dir", tbDir,
		"--pace-bin", "nonexistent-pace-bin",
		"--baro-bin", "nonexistent-baro-bin",
		"--pair-bin", "nonexistent-pair-bin",
	}, &out, &errOut); code != 0 {
		t.Fatalf("sync --apply with unapproved toolbox failed: %s", errOut.String())
	}
	var after syncReport
	if err := json.Unmarshal(out.Bytes(), &after); err != nil {
		t.Fatal(err)
	}
	if after.DriftCount != 1 {
		t.Fatalf("expected unapproved toolbox to remain drift=1 (never auto-approved), got %+v", after)
	}
}
