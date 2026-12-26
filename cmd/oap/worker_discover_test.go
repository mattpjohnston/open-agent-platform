package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerDiscoverDirsBoundsSymlinksAndDeduplicates(t *testing.T) {
	t.Parallel()
	rootA := t.TempDir()
	rootB := t.TempDir()

	repo1 := filepath.Join(rootA, "alpha")
	repo2 := filepath.Join(rootA, "team", "beta")
	tooDeep := filepath.Join(rootA, "a", "b", "c", "d", "deep-repo")
	repo3 := filepath.Join(rootB, "gamma")
	symlinkRepo := filepath.Join(rootA, "sym-link-repo")

	for _, d := range []string{repo1, repo2, tooDeep, repo3} {
		if err := os.MkdirAll(filepath.Join(d, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(repo3, symlinkRepo); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	args := []string{
		"--json", "worker",
		"--discover-dirs", rootA + "," + rootB,
		"--discover-dirs", rootA, // duplicate root should deduplicate cleanly
		"--discover-max-depth", "2",
		"--discover-only",
	}
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("worker --discover-dirs failed (code=%d): %s", code, errOut.String())
	}

	var parsed struct {
		Count int              `json:"count"`
		Repos []DiscoveredRepo `json:"repos"`
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode discover output: %v (%s)", err, out.String())
	}
	if parsed.Count != 3 {
		t.Fatalf("expected 3 discovered repos (alpha, beta, gamma; skipping deep & symlink), got %d: %+v", parsed.Count, parsed.Repos)
	}
	names := map[string]bool{}
	for _, r := range parsed.Repos {
		names[r.Name] = true
	}
	if !names["alpha"] || !names["beta"] || !names["gamma"] || names["deep-repo"] || names["sym-link-repo"] {
		t.Fatalf("unexpected discovered repo set: %+v", parsed.Repos)
	}

	// Empty --discover-dirs (without --discover-only) MUST fail closed!
	emptyDir := t.TempDir()
	out.Reset()
	errOut.Reset()
	if code := run([]string{"worker", "--discover-dirs", emptyDir, "--server", "http://127.0.0.1:1"}, &out, &errOut); code == 0 || !strings.Contains(errOut.String(), "found no git repositories") {
		t.Fatalf("expected fail-closed error when --discover-dirs finds 0 repos, got code=%d stderr=%s", code, errOut.String())
	}

	// Non-empty --discover-dirs without --repo-root MUST pass repo-root validation (reaching auth/connection check, NOT PathDenied repo-root error!).
	out.Reset()
	errOut.Reset()
	_ = run([]string{"worker", "--discover-dirs", rootA, "--server", "http://127.0.0.1:1", "--token-env", "OAP_NONEXISTENT_TOKEN_ENV_TEST"}, &out, &errOut)
	if strings.Contains(errOut.String(), "worker requires --repo-root") {
		t.Fatalf("worker --discover-dirs with valid repos must not fail --repo-root validation: %s", errOut.String())
	}
}
