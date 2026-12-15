package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

func TestMain(m *testing.M) {
	if os.Getenv("OAP_TEST_SHIM_CHILD") == "1" {
		os.Exit(runTestShimChild())
	}
	if os.Getenv("OAP_TEST_RUN_CMD") == "1" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
	code := m.Run()
	cleanupCachedTestOAPBinary()
	os.Exit(code)
}

func runTestShimChild() int {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	_, _ = fmt.Fprintln(os.Stdout, "READY")
	sig := <-ch
	switch sig {
	case syscall.SIGINT:
		_, _ = fmt.Fprintln(os.Stdout, "GOT_SIGINT")
		return 77
	case syscall.SIGUSR1:
		_, _ = fmt.Fprintln(os.Stdout, "GOT_SIGUSR1")
		return 79
	default:
		_, _ = fmt.Fprintln(os.Stdout, "GOT_SIGTERM")
		return 88
	}
}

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

	for _, args := range [][]string{
		{"proxy", "--max-spend-usd", "NaN"},
		{"proxy", "--chore-mode", "--max-spend-usd", "NaN"},
		{"proxy", "--chore-mode", "--max-spend-usd", "Inf"},
	} {
		out.Reset()
		errOut.Reset()
		if badCode := run(args, &out, &errOut); badCode == 0 {
			t.Fatalf("expected non-zero exit for %v", args)
		}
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

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestShimPreservesSIGINTForChild(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "oapsig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	reg := proxy.NewRegistry()
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	}()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	ready := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		code, runErr := proxy.RunShim(context.Background(), proxy.ShimConfig{
			SocketPath: sockPath,
			ListenAddr: "127.0.0.1:0",
			Command:    []string{exePath},
			Env:        []string{"PATH=" + os.Getenv("PATH"), "OAP_TEST_SHIM_CHILD=1"},
			Stdout:     &out,
			OnReady:    func(string) { close(ready) },
		})
		if runErr != nil {
			t.Errorf("RunShim error: %v", runErr)
		}
		done <- code
	}()

	<-ready
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "READY") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)

	select {
	case code := <-done:
		if code != 77 || !strings.Contains(out.String(), "GOT_SIGINT") {
			t.Fatalf("expected child trap on SIGINT (code 77, GOT_SIGINT), got code=%d out=%q", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shim child to receive SIGINT")
	}
}

func TestShimPreservesSIGUSR1ForChild(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "oapusr1-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	reg := proxy.NewRegistry()
	srv, err := proxy.NewServer(proxy.ServerConfig{SocketPath: sockPath, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Shutdown(context.Background())
		_ = wait()
	}()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out syncBuffer
	ready := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		code, runErr := proxy.RunShim(context.Background(), proxy.ShimConfig{
			SocketPath: sockPath,
			ListenAddr: "127.0.0.1:0",
			Command:    []string{exePath},
			Env:        []string{"PATH=" + os.Getenv("PATH"), "OAP_TEST_SHIM_CHILD=1"},
			Stdout:     &out,
			OnReady:    func(string) { close(ready) },
		})
		if runErr != nil {
			t.Errorf("RunShim error: %v", runErr)
		}
		done <- code
	}()

	<-ready
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(out.String(), "READY") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGUSR1)

	select {
	case code := <-done:
		if code != 79 || !strings.Contains(out.String(), "GOT_SIGUSR1") {
			t.Fatalf("expected child trap on SIGUSR1 (code 79, GOT_SIGUSR1), got code=%d out=%q", code, out.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shim child to receive SIGUSR1")
	}
}
