package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolsCLIMakeListShowApproveUseAndDriftGuard(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	tbDir := filepath.Join(t.TempDir(), "toolboxes")

	// 1. oap tools make
	var out, errOut bytes.Buffer
	if code := run([]string{"--json", "tools", "make", "greet", "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("tools make failed (code=%d): %s", code, errOut.String())
	}
	var made map[string]any
	if err := json.Unmarshal(out.Bytes(), &made); err != nil || made["approved"] != false {
		t.Fatalf("unexpected make output: %s", out.String())
	}

	// 2. oap tools use BEFORE approval MUST fail closed!
	out.Reset()
	errOut.Reset()
	if code := run([]string{"tools", "use", "greet", "--args-json", `{"input":"world"}`, "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code == 0 {
		t.Fatal("expected unapproved tools use to fail closed")
	}

	// 3. oap tools approve -> oap tools show -> oap tools use
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "tools", "approve", "greet", "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("tools approve failed (code=%d): %s", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "tools", "show", "greet", "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("tools show failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"oap.toolbox.v1"`) {
		t.Fatalf("expected protocol in tools show output: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"--json", "tools", "use", "greet", "--args-json", `{"input":"world"}`, "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("tools use failed (code=%d): %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"world"`) {
		t.Fatalf("expected echoed arg in tools use output: %s", out.String())
	}

	// 4. Edit script -> oap tools list shows drift & oap tools use fails closed!
	scriptPath := filepath.Join(tbDir, "greet")
	orig, _ := os.ReadFile(scriptPath)
	if err := os.WriteFile(scriptPath, append(orig, []byte("\n# tampered\n")...), 0o700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"tools", "list", "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("tools list failed: %s", errOut.String())
	}
	if !strings.Contains(out.String(), "drift") {
		t.Fatalf("expected drift indicator in tools list, got %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"tools", "use", "greet", "--toolbox-dir", tbDir, "--state-dir", stateDir}, &out, &errOut); code == 0 {
		t.Fatal("expected tampered toolbox execution to fail closed")
	}
}
