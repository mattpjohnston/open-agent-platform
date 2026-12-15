//go:build !headless

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestControlServerServesEmbeddedWASMUI(t *testing.T) {
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := control.NewServer(control.ServerConfig{
		Store:     st,
		AuthToken: synthCLIToken(t, "oapui_", 20),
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
	wasmBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/wasm" || !bytes.HasPrefix(wasmBytes, []byte("\x00asm")) {
		t.Fatalf("expected embedded WASM binary, got status=%d ct=%q len=%d", resp.StatusCode, resp.Header.Get("Content-Type"), len(wasmBytes))
	}

	for _, tc := range []struct {
		path   string
		wantCT string
		needle string
	}{
		{path: "/", wantCT: "text/html", needle: "oidc-login-link"},
		{path: "/benchmarks/bench-1", wantCT: "text/html", needle: "bench-compare"},
		{path: "/assets/api.js", wantCT: "application/javascript", needle: "/api/v1/auth/me"},
		{path: "/assets/api.js", wantCT: "application/javascript", needle: "/api/v1/benchmarks"},
		{path: "/assets/app.js", wantCT: "application/javascript", needle: "selectBenchmark"},
	} {
		greq, gerr := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+tc.path, nil)
		if gerr != nil {
			t.Fatal(gerr)
		}
		gresp, derr := ts.Client().Do(greq) //nolint:gosec // test loopback server URL (2026-12-15)
		if derr != nil {
			t.Fatal(derr)
		}
		body, _ := io.ReadAll(gresp.Body)
		_ = gresp.Body.Close()
		if gresp.StatusCode != http.StatusOK || !strings.Contains(gresp.Header.Get("Content-Type"), tc.wantCT) || !strings.Contains(string(body), tc.needle) {
			t.Fatalf("unexpected UI response for %s: status=%d ct=%q body_len=%d", tc.path, gresp.StatusCode, gresp.Header.Get("Content-Type"), len(body))
		}
	}

	badReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/benchmarks/..%2Fbad", nil)
	if err != nil {
		t.Fatal(err)
	}
	badResp, err := ts.Client().Do(badReq) //nolint:gosec // test loopback server URL (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden && badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 403 or 404 on traversal benchmark route, got %d", badResp.StatusCode)
	}
}

func TestServerCLIBrowserOIDCLoginStartup(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuerURL string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 issuerURL,
				"jwks_uri":               issuerURL + "/jwks",
				"authorization_endpoint": issuerURL + "/authorize",
				"token_endpoint":         issuerURL + "/token",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": "k-cli-browser",
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	stateDir := t.TempDir()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		cmd := newRootCmd(outW, io.Discard)
		cmd.SetArgs([]string{
			"--json", "server",
			"--listen", "127.0.0.1:0",
			"--state-dir", stateDir,
			"--oidc-issuer", issuerURL,
			"--oidc-audience", "oap-cli-browser",
			"--oidc-allow-any-authenticated",
			"--oidc-client-id", "oap-cli-browser",
			"--tick-interval", "0s",
		})
		done <- cmd.ExecuteContext(ctx)
	}()

	var startup struct {
		Listen string `json:"listen"`
	}
	if err := json.NewDecoder(outR).Decode(&startup); err != nil {
		t.Fatalf("server startup decode failed: %v", err)
	}
	_ = outR.Close()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server exit error: %v", err)
		}
	}()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+startup.Listen+"/api/v1/auth/me", nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req) //nolint:gosec // test loopback control server (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	var me struct {
		OIDCLoginEnabled bool `json:"oidc_login_enabled"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&me)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !me.OIDCLoginEnabled {
		t.Fatalf("expected OIDC browser login enabled via CLI flags, got status=%d me=%+v", resp.StatusCode, me)
	}
}
