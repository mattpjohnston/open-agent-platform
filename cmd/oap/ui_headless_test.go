//go:build headless

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestControlServerHeadlessDisablesWASMUIAssets(t *testing.T) {
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: synthCLIToken(t, "oaphl_", 20),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/assets/viewer.wasm", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ts.Client().Do(req) //nolint:gosec // test loopback server URL (2026-12-14)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on /assets/viewer.wasm in headless build, got %d", resp.StatusCode)
	}
}
