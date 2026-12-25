package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
)

func TestCraftImportCLICommandJSONAndReadOnly(t *testing.T) {
	stateDir := t.TempDir()
	repoDir := t.TempDir()
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "claude.jsonl")
	raw := `{"type":"user","sessionId":"cli-cl-1","cwd":"` + repoDir + `","message":{"role":"user","content":"Add z3 proofs for guidance"}}` + "\n" +
		`{"type":"assistant","sessionId":"cli-cl-1","message":{"role":"assistant","model":"claude-opus-4-6","content":[{"type":"text","text":"Added formal/smt/guidance_memory.smt2"}]}}` + "\n"
	if err := os.WriteFile(srcPath, []byte(raw), 0o400); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := newRootCmd(&stdout, &stderr)
	cmd.SetArgs([]string{
		"--json",
		"craft", "import",
		"--from", "claude",
		"--repo", repoDir,
		"--state-dir", stateDir,
		srcPath,
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("oap craft import failed: %v (stderr=%s)", err, stderr.String())
	}

	var out craft.ImportOutcome
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("failed to decode JSON output %q: %v", stdout.String(), err)
	}
	if out.SourceFormat != "claude" || out.EntriesImported != 2 || !strings.HasPrefix(out.Session.ID, "craft-") {
		t.Fatalf("unexpected CLI import outcome: %+v", out)
	}
}
