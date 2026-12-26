package proxy_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// TestHelperLSPServer acts as a deterministic in-repo JSON-RPC LSP test double when invoked
// with GO_WANT_LSP_HELPER=1.
func TestHelperLSPServer(t *testing.T) {
	if os.Getenv("GO_WANT_LSP_HELPER") != "1" {
		return
	}
	mode := os.Getenv("LSP_HELPER_MODE")
	r := bufio.NewReader(os.Stdin)
	writeMsg := func(v any) {
		raw, _ := json.Marshal(v)
		_, _ = fmt.Fprintf(os.Stdout, "Content-Length: %d\r\n\r\n%s", len(raw), raw)
	}
	readMsg := func() (map[string]any, error) {
		clen := -1
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return nil, err
			}
			tr := strings.TrimRight(line, "\r\n")
			if tr == "" {
				break
			}
			if k, v, ok := strings.Cut(tr, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
				clen, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
		buf := make([]byte, clen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		var m map[string]any
		_ = json.Unmarshal(buf, &m)
		return m, nil
	}

	for {
		msg, err := readMsg()
		if err != nil {
			os.Exit(0)
		}
		method, _ := msg["method"].(string)
		id := msg["id"]
		switch method {
		case "initialize":
			if mode == "server_req" {
				// Emit a server-to-client request with matching id=1 BEFORE the initialize response!
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "method": "client/registerCapability", "params": map[string]any{}})
				_, _ = readMsg() // consume client reply
			}
			writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"capabilities": map[string]any{}}})
		case "textDocument/didOpen":
			params, _ := msg["params"].(map[string]any)
			td, _ := params["textDocument"].(map[string]any)
			uri, _ := td["uri"].(string)
			diagMsg := "undefined: missingSymbol"
			diagSource := "fake-gopls"
			switch {
			case mode == "secret":
				diagMsg = "token=" + strings.Join([]string{"ghp", "1234567890abcdef1234567890abcdef1234"}, "_")
				diagSource = "src=" + strings.Join([]string{"ghp", "1234567890abcdef1234567890abcdef1234"}, "_")
			case strings.HasPrefix(mode, "canary:"):
				diagMsg = "leaked " + strings.TrimPrefix(mode, "canary:")
			case mode == "outside_uri":
				uri = "file:///etc/passwd"
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"method":  "textDocument/publishDiagnostics",
				"params": map[string]any{
					"uri": uri,
					"diagnostics": []map[string]any{{
						"range":    map[string]any{"start": map[string]any{"line": 2, "character": 4}},
						"severity": 1,
						"code":     "UndeclaredName",
						"source":   diagSource,
						"message":  diagMsg,
					}},
				},
			})
		case "textDocument/diagnostic":
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"kind": "full",
					"items": []map[string]any{{
						"range":    map[string]any{"start": map[string]any{"line": 4, "character": 1}},
						"severity": 2,
						"source":   "fake-gopls",
						"message":  "unused variable x",
					}},
				},
			})
		case "shutdown":
			writeMsg(map[string]any{"jsonrpc": "2.0", "id": id, "result": nil})
		case "exit":
			os.Exit(0)
		}
	}
}

func TestRunLSPDiagnosticsSkipCollectAndScrub(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clean skip when no LSP server is configured.
	skipped, err := proxy.RunLSPDiagnostics(context.Background(), nil, workDir, []string{"main.go"}, nil, nil)
	if err != nil || skipped.Configured || len(skipped.Diagnostics) != 0 {
		t.Fatalf("expected clean skip when unconfigured, got %+v err=%v", skipped, err)
	}

	// Build tiny wrapper script invoking current test binary in LSP helper mode.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "fake-lsp")
	script := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_LSP_HELPER=1\nexec %q -test.run=^TestHelperLSPServer$\n", exe)
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	report, err := proxy.RunLSPDiagnostics(context.Background(), []proxy.LSPServerConfig{{
		Language:   "go",
		Binary:     wrapper,
		Extensions: []string{".go"},
		Timeout:    5 * time.Second,
	}}, workDir, []string{"main.go"}, security.NewSecretBackstop(), nil)
	if err != nil {
		t.Fatalf("RunLSPDiagnostics failed: %v", err)
	}
	if !report.Configured || len(report.Diagnostics) != 2 {
		t.Fatalf("expected 2 diagnostics (publish + pull), got %+v", report)
	}
	if report.Diagnostics[0].Line != 3 || report.Diagnostics[0].Severity != "error" || !strings.Contains(report.Diagnostics[0].Message, "missingSymbol") {
		t.Fatalf("unexpected first diagnostic: %+v", report.Diagnostics[0])
	}
	if report.Diagnostics[1].Line != 5 || report.Diagnostics[1].Severity != "warning" {
		t.Fatalf("unexpected second diagnostic: %+v", report.Diagnostics[1])
	}

	// Secret emitted in LSP diagnostic message MUST be scrubbed by SecretBackstop.
	secretWrapper := filepath.Join(t.TempDir(), "secret-lsp")
	secretScript := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_LSP_HELPER=1\nexport LSP_HELPER_MODE=secret\nexec %q -test.run=^TestHelperLSPServer$\n", exe)
	if err := os.WriteFile(secretWrapper, []byte(secretScript), 0o700); err != nil {
		t.Fatal(err)
	}
	secretRep, err := proxy.RunLSPDiagnostics(context.Background(), []proxy.LSPServerConfig{{
		Language:   "go",
		Binary:     secretWrapper,
		Extensions: []string{".go"},
		Timeout:    5 * time.Second,
	}}, workDir, []string{"main.go"}, security.NewSecretBackstop(), nil)
	if err != nil {
		t.Fatalf("RunLSPDiagnostics secret case failed: %v", err)
	}
	if len(secretRep.Diagnostics) == 0 || secretRep.Diagnostics[0].Message != "[REDACTED_BY_SECRET_BACKSTOP]" ||
		!strings.Contains(secretRep.Diagnostics[0].Source, "REDACTED") || strings.Contains(secretRep.Diagnostics[0].Source, "ghp_") {
		t.Fatalf("expected SecretBackstop redaction on diagnostic message and source, got %+v", secretRep.Diagnostics)
	}

	// Server-to-client request (client/registerCapability with colliding id=1) MUST be answered without confusing initialize response.
	srvReqWrapper := filepath.Join(t.TempDir(), "srvreq-lsp")
	srvReqScript := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_LSP_HELPER=1\nexport LSP_HELPER_MODE=server_req\nexec %q -test.run=^TestHelperLSPServer$\n", exe)
	if err := os.WriteFile(srvReqWrapper, []byte(srvReqScript), 0o700); err != nil {
		t.Fatal(err)
	}
	srvReqRep, err := proxy.RunLSPDiagnostics(context.Background(), []proxy.LSPServerConfig{{
		Language:   "go",
		Binary:     srvReqWrapper,
		Extensions: []string{".go"},
		Timeout:    5 * time.Second,
	}}, workDir, []string{"main.go"}, security.NewSecretBackstop(), nil)
	if err != nil || len(srvReqRep.Diagnostics) != 2 {
		t.Fatalf("expected diagnostics despite server-to-client request id collision, got %+v err=%v", srvReqRep, err)
	}

	// Out-of-workspace publishDiagnostics URI (/etc/passwd) MUST be dropped!
	outWrapper := filepath.Join(t.TempDir(), "outside-lsp")
	outScript := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_LSP_HELPER=1\nexport LSP_HELPER_MODE=outside_uri\nexec %q -test.run=^TestHelperLSPServer$\n", exe)
	if err := os.WriteFile(outWrapper, []byte(outScript), 0o700); err != nil {
		t.Fatal(err)
	}
	outRep, err := proxy.RunLSPDiagnostics(context.Background(), []proxy.LSPServerConfig{{
		Language:   "go",
		Binary:     outWrapper,
		Extensions: []string{".go"},
		Timeout:    5 * time.Second,
	}}, workDir, []string{"main.go"}, security.NewSecretBackstop(), nil)
	if err != nil {
		t.Fatalf("outside_uri diagnostics failed: %v", err)
	}
	for _, d := range outRep.Diagnostics {
		if strings.Contains(d.File, "passwd") || strings.HasPrefix(d.File, "..") {
			t.Fatalf("out-of-workspace diagnostic URI leaked: %+v", d)
		}
	}

	// Canary leak in diagnostic MUST fail closed.
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	canaryWrapper := filepath.Join(t.TempDir(), "canary-lsp")
	canaryScript := fmt.Sprintf("#!/bin/sh\nexport GO_WANT_LSP_HELPER=1\nexport LSP_HELPER_MODE='canary:%s'\nexec %q -test.run=^TestHelperLSPServer$\n", canary.Token(), exe)
	if err := os.WriteFile(canaryWrapper, []byte(canaryScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.RunLSPDiagnostics(context.Background(), []proxy.LSPServerConfig{{
		Language:   "go",
		Binary:     canaryWrapper,
		Extensions: []string{".go"},
		Timeout:    5 * time.Second,
	}}, workDir, []string{"main.go"}, security.NewSecretBackstop(), canary); !errors.Is(err, security.ErrCanaryLeak) {
		t.Fatalf("expected ErrCanaryLeak on canary diagnostic, got %v", err)
	}

	// Non-matching extension cleanly skips without error.
	nonMatch, err := proxy.RunLSPDiagnostics(context.Background(), []proxy.LSPServerConfig{{
		Language:   "rust",
		Binary:     wrapper,
		Extensions: []string{".rs"},
	}}, workDir, []string{"main.go"}, nil, nil)
	if err != nil || nonMatch.Configured {
		t.Fatalf("expected non-matching extension to skip cleanly, got %+v err=%v", nonMatch, err)
	}
}
