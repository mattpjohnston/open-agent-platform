package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func TestVersionCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("version exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "oap ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"--json", "version"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("--json version exited %d: %s", code, errOut.String())
	}
	var parsed versionInfo
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json version output: %v", err)
	}
	if parsed.Version == "" || parsed.Go == "" {
		t.Fatalf("incomplete version json: %+v", parsed)
	}
}

func TestProxyRejectsChoreCapsInCraftMode(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"proxy", "--max-requests", "5"}, &out, &errOut)
	if code == 0 {
		t.Fatal("expected proxy without --chore-mode to reject --max-requests")
	}
	if !strings.Contains(errOut.String(), "craft mode") {
		t.Fatalf("unexpected error output: %q", errOut.String())
	}
}

func TestShimCLIExitCodePropagation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	sockDir, err := os.MkdirTemp("/tmp", "oapcli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	prov, err := proxy.NewOpenAIProvider(proxy.BuiltinConfig{
		BaseURL: upstream.URL,
		APIKey:  "test-key-not-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := proxy.NewRegistry()
	if err := reg.Register(prov); err != nil {
		t.Fatal(err)
	}
	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath: sockPath,
		Registry:   reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(t.Context())
		_ = wait()
	}()

	var out, errOut bytes.Buffer
	code := run([]string{
		"shim",
		"--sock", sockPath,
		"--listen", "127.0.0.1:0",
		"--",
		"sh", "-c", "exit 42",
	}, &out, &errOut)
	if code != 42 {
		t.Fatalf("expected child exit code 42, got %d (stderr=%q)", code, errOut.String())
	}
}
