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
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("X-Frame-Options") != "DENY" ||
			!strings.Contains(rec.Header().Get("Content-Security-Policy"), "'wasm-unsafe-eval'") {
			t.Fatalf("%s missing required security headers: %v", route, rec.Header())
		}
	}

	// WASM binary starts with \x00asm magic bytes and uses application/wasm MIME type.
	wasmReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/assets/viewer.wasm", nil)
	wasmRec := httptest.NewRecorder()
	handler.ServeHTTP(wasmRec, wasmReq)
	if wasmRec.Code != http.StatusOK {
		t.Fatalf("/assets/viewer.wasm returned %d", wasmRec.Code)
	}
	if ct := wasmRec.Header().Get("Content-Type"); ct != "application/wasm" {
		t.Fatalf("unexpected wasm Content-Type: %q", ct)
	}
	if !bytes.HasPrefix(wasmRec.Body.Bytes(), []byte("\x00asm")) {
		t.Fatalf("viewer.wasm missing WASM magic header")
	}

	// Compiled JS & CSS assets resolve cleanly.
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/assets/app.js", "application/javascript"},
		{"/assets/wasm.js", "application/javascript"},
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
