//go:build !headless

package ui_test

import (
	"bytes"
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/ui"
)

func TestEmbeddedUIServesCockpitAssetsPWAManifestAndStrictCSP(t *testing.T) {
	handler := ui.NewHandler()

	// Root HTML and shareable /sessions/<id>, /runs/<id>, /benchmarks/<id> deep links serve index.html.
	for _, route := range []string{"/", "/sessions/craft-123", "/runs/run-123", "/benchmarks/bench-1"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", route, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("%s unexpected Content-Type %q", route, ct)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "/assets/cockpit.js") || !strings.Contains(body, "/manifest.webmanifest") {
			t.Fatalf("%s missing cockpit.js or manifest reference", route)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("X-Frame-Options") != "DENY" ||
			!strings.Contains(csp, "script-src 'self'") ||
			!strings.Contains(csp, "style-src 'self'") ||
			!strings.Contains(csp, "font-src 'self'") ||
			!strings.Contains(csp, "manifest-src 'self'") ||
			!strings.Contains(csp, "worker-src 'self'") ||
			strings.Contains(csp, "unsafe-eval") ||
			strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("%s missing required strict security headers: %v", route, rec.Header())
		}
	}

	// Retired WASM and legacy imperative assets must return 404.
	for _, retired := range []string{"/assets/viewer.wasm", "/assets/wasm.js", "/assets/app.js"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, retired, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for retired asset %s, got %d", retired, rec.Code)
		}
	}

	// Self-hosted Paper Mono & Instrument Sans WOFF2 fonts and licenses are served from 'self'.
	for _, fontPath := range []string{"/assets/paper.woff2", "/assets/sans.woff2"} {
		fontReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, fontPath, nil)
		fontRec := httptest.NewRecorder()
		handler.ServeHTTP(fontRec, fontReq)
		if fontRec.Code != http.StatusOK || fontRec.Header().Get("Content-Type") != "font/woff2" || !bytes.HasPrefix(fontRec.Body.Bytes(), []byte("wOF2")) {
			t.Fatalf("unexpected %s response: code=%d ct=%q len=%d", fontPath, fontRec.Code, fontRec.Header().Get("Content-Type"), fontRec.Body.Len())
		}
	}

	for _, licPath := range []string{"/assets/OFL.txt", "/assets/sans-license.txt"} {
		licReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, licPath, nil)
		licRec := httptest.NewRecorder()
		handler.ServeHTTP(licRec, licReq)
		if licRec.Code != http.StatusOK || !strings.Contains(licRec.Header().Get("Content-Type"), "text/plain") || !strings.Contains(licRec.Body.String(), "SIL OPEN FONT LICENSE") {
			t.Fatalf("unexpected %s response: code=%d ct=%q", licPath, licRec.Code, licRec.Header().Get("Content-Type"))
		}
	}

	// Compiled JS, CSS, SVG icon, PWA manifest, and service worker resolve cleanly.
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/assets/cockpit.js", "application/javascript"},
		{"/assets/cockpit.css", "text/css"},
		{"/assets/icon.svg", "image/svg+xml"},
		{"/manifest.webmanifest", "application/manifest+json"},
		{"/sw.js", "application/javascript"},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, asset.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), asset.ct) {
			t.Fatalf("%s failed: code=%d ct=%q", asset.path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// Path traversal and unsupported HTTP methods fail closed.
	for _, bad := range []string{"/assets/../index.html", "/assets/%2e%2e/index.html", "/sessions/../secrets", "/runs/../secrets"} {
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

func TestEmbeddedUIDistHasZeroSourceMapsAndLeanFootprint(t *testing.T) {
	t.Parallel()
	var totalBytes int64
	err := fs.WalkDir(os.DirFS("dist"), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(p), ".map") {
			t.Errorf("production internal/ui/dist must not contain source map file: %s", p)
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		totalBytes += info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/ui/dist: %v", err)
	}
	const maxDistBytes = 2 << 20 // 2 MiB budget for embedded cockpit + fonts
	if totalBytes <= 0 || totalBytes > maxDistBytes {
		t.Fatalf("embedded dist footprint %d bytes outside expected (0, %d]", totalBytes, maxDistBytes)
	}
}
