//go:build !headless

// Package ui embeds the compiled Solid 2.0 coding cockpit, PWA assets, and self-hosted fonts into the oap binary.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed dist
var embeddedAssets embed.FS

// NewHandler serves the embedded coding cockpit UI assets with strict security headers.
func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w.Header())
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		rawURI := r.RequestURI
		if hasUnsafeAssetPath(rawURI) || hasUnsafeAssetPath(r.URL.Path) {
			http.Error(w, "forbidden path", http.StatusForbidden)
			return
		}

		reqPath := r.URL.Path
		switch {
		case reqPath == "" || reqPath == "/" || reqPath == "/index.html":
			serveEmbeddedFile(w, r, "dist/index.html", "text/html; charset=utf-8")
		case reqPath == "/manifest.webmanifest":
			serveEmbeddedFile(w, r, "dist/manifest.webmanifest", "application/manifest+json; charset=utf-8")
		case reqPath == "/sw.js":
			serveEmbeddedFile(w, r, "dist/sw.js", "application/javascript; charset=utf-8")
		case strings.HasPrefix(reqPath, "/sessions/"):
			sessID := strings.TrimPrefix(reqPath, "/sessions/")
			if !isSafeSingleSegment(sessID) {
				http.NotFound(w, r)
				return
			}
			serveEmbeddedFile(w, r, "dist/index.html", "text/html; charset=utf-8")
		case strings.HasPrefix(reqPath, "/runs/"):
			runID := strings.TrimPrefix(reqPath, "/runs/")
			if !isSafeSingleSegment(runID) {
				http.NotFound(w, r)
				return
			}
			serveEmbeddedFile(w, r, "dist/index.html", "text/html; charset=utf-8")
		case strings.HasPrefix(reqPath, "/benchmarks/"):
			benchID := strings.TrimPrefix(reqPath, "/benchmarks/")
			if !isSafeSingleSegment(benchID) {
				http.NotFound(w, r)
				return
			}
			serveEmbeddedFile(w, r, "dist/index.html", "text/html; charset=utf-8")
		case strings.HasPrefix(reqPath, "/assets/"):
			rel := strings.TrimPrefix(reqPath, "/")
			cleaned := path.Clean(rel)
			if cleaned == "." || !strings.HasPrefix(cleaned, "assets/") || strings.Contains(cleaned, "..") {
				http.Error(w, "forbidden path", http.StatusForbidden)
				return
			}
			serveEmbeddedFile(w, r, "dist/"+cleaned, contentTypeForAsset(cleaned))
		default:
			http.NotFound(w, r)
		}
	})
}

func serveEmbeddedFile(w http.ResponseWriter, r *http.Request, embeddedPath, contentType string) {
	data, err := fs.ReadFile(embeddedAssets, embeddedPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data) //nolint:gosec // serves compile-time embedded static UI assets with strict CSP and nosniff headers (2026-12-14)
}

func contentTypeForAsset(assetPath string) string {
	switch path.Ext(assetPath) {
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".json":
		return "application/json"
	case ".svg":
		return "image/svg+xml"
	case ".webmanifest":
		return "application/manifest+json; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

func setSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func hasUnsafeAssetPath(p string) bool {
	if p == "" {
		return false
	}
	lower := strings.ToLower(p)
	return strings.Contains(p, "..") || strings.ContainsRune(p, '\\') || strings.Contains(lower, "%2e") || strings.Contains(lower, "%5c") || strings.ContainsRune(p, '\x00')
}

func isSafeSingleSegment(seg string) bool {
	if seg == "" || len(seg) > 64 || strings.Contains(seg, "/") || strings.Contains(seg, "..") {
		return false
	}
	for i := 0; i < len(seg); i++ {
		b := seg[i]
		isAlnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlnum && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}
