//go:build !headless

package ui_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/ui"
)

func TestEmbeddedUIServesViewerAssetsAndSecurityHeaders(t *testing.T) {
	handler := ui.NewHandler()

	// Root HTML and shareable /runs/<id> deep link both serve index.html.
	for _, route := range []string{"/", "/runs/run-123"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", route, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("%s unexpected Content-Type %q", route, ct)
		}
		if !strings.Contains(rec.Body.String(), "/assets/app.js") {
			t.Fatalf("%s missing app.js reference", route)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("X-Frame-Options") != "DENY" ||
			!strings.Contains(csp, "script-src 'self'") ||
			!strings.Contains(csp, "font-src 'self'") ||
			strings.Contains(csp, "wasm-unsafe-eval") {
			t.Fatalf("%s missing required security headers: %v", route, rec.Header())
		}
	}

	// Retired WASM assets must return 404.
	for _, retired := range []string{"/assets/viewer.wasm", "/assets/wasm.js"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, retired, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for retired asset %s, got %d", retired, rec.Code)
		}
	}

	// Self-hosted Paper Mono WOFF2 font and SIL OFL license are served from 'self'.
	fontReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/assets/paper.woff2", nil)
	fontRec := httptest.NewRecorder()
	handler.ServeHTTP(fontRec, fontReq)
	if fontRec.Code != http.StatusOK || fontRec.Header().Get("Content-Type") != "font/woff2" || !bytes.HasPrefix(fontRec.Body.Bytes(), []byte("wOF2")) {
		t.Fatalf("unexpected paper.woff2 response: code=%d ct=%q len=%d", fontRec.Code, fontRec.Header().Get("Content-Type"), fontRec.Body.Len())
	}

	oflReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/assets/OFL.txt", nil)
	oflRec := httptest.NewRecorder()
	handler.ServeHTTP(oflRec, oflReq)
	if oflRec.Code != http.StatusOK || !strings.Contains(oflRec.Header().Get("Content-Type"), "text/plain") || !strings.Contains(oflRec.Body.String(), "SIL OPEN FONT LICENSE") {
		t.Fatalf("unexpected OFL.txt response: code=%d ct=%q", oflRec.Code, oflRec.Header().Get("Content-Type"))
	}

	// Compiled JS & CSS assets resolve cleanly.
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/assets/app.js", "application/javascript"},
		{"/assets/pair.js", "application/javascript"},
		{"/assets/text.js", "application/javascript"},
		{"/assets/api.js", "application/javascript"},
		{"/assets/styles.css", "text/css"},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, asset.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), asset.ct) {
			t.Fatalf("%s failed: code=%d ct=%q", asset.path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// Path traversal and unsupported HTTP methods fail closed.
	for _, bad := range []string{"/assets/../index.html", "/assets/%2e%2e/index.html", "/runs/../secrets"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, bad, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %q, got %d", bad, rec.Code)
		}
	}

	postReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil)
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /, got %d", postRec.Code)
	}
}
