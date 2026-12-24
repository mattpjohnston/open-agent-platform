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

func TestControlServerHeadlessDisablesUIAssets(t *testing.T) {
	t.Parallel()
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

	for _, assetPath := range []string{"/assets/cockpit.js", "/assets/paper.woff2", "/assets/sans.woff2", "/manifest.webmanifest", "/sw.js"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+assetPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 on %s in headless build, got %d", assetPath, resp.StatusCode)
		}
	}
}
