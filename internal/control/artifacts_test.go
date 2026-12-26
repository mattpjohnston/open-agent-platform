package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestArtifactsCRUDCASConflictCommentsAndSandboxedPrototypePreview(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.OpenSQLite(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	const opTok = "oap-test-artifacts-op-token"
	srv, err := control.NewServer(control.ServerConfig{Store: st, AuthToken: opTok})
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

	now := time.Now().UTC()
	if err := st.CreateCraftSession(ctx, domain.CraftSession{
		ID: "craft-art-1", RepoRoot: t.TempDir(), BaseCommit: "abc123", Mode: domain.CraftTrustModeNativeLocal,
		Harness: "native", BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		Status: domain.CraftStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	reqJSON := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		return resp.StatusCode, out
	}

	// 1. Create Markdown artifact.
	statusCode, created := reqJSON(http.MethodPost, "/api/v1/sessions/craft-art-1/artifacts", map[string]any{
		"title":   "API Plan",
		"kind":    "markdown",
		"content": "# Plan\nline A\nline B",
	})
	if statusCode != http.StatusCreated {
		t.Fatalf("create artifact status=%d body=%+v", statusCode, created)
	}
	artID, _ := created["id"].(string)

	// 2. Clean revision 1 -> 2 update.
	statusCode, upd := reqJSON(http.MethodPut, "/api/v1/sessions/craft-art-1/artifacts/"+artID, map[string]any{
		"content":           "# Plan\nline A server\nline B",
		"expected_revision": 1,
	})
	if statusCode != http.StatusOK || upd["revision"].(float64) != 2 {
		t.Fatalf("expected rev 2, got status=%d body=%+v", statusCode, upd)
	}

	// 3. Stale revision 1 edit -> 409 Conflict with 3-way merge payload!
	statusCode, conflict := reqJSON(http.MethodPut, "/api/v1/sessions/craft-art-1/artifacts/"+artID, map[string]any{
		"content":           "# Plan\nline A\nline B client",
		"expected_revision": 1,
	})
	if statusCode != http.StatusConflict || conflict["server_revision"].(float64) != 2 ||
		conflict["has_conflict"].(bool) || conflict["merged_content"] != "# Plan\nline A server\nline B client" {
		t.Fatalf("unexpected 409 merge payload: status=%d body=%+v", statusCode, conflict)
	}

	// 4. Selection comment creation & listing.
	statusCode, comment := reqJSON(http.MethodPost, "/api/v1/sessions/craft-art-1/artifacts/"+artID+"/comments", map[string]any{
		"start_line": 2,
		"end_line":   2,
		"quote":      "line A server",
		"body":       "Verify edge case",
	})
	if statusCode != http.StatusCreated || comment["body"] != "Verify edge case" {
		t.Fatalf("create comment failed: status=%d body=%+v", statusCode, comment)
	}

	// 5. HTML prototype artifact preview: unauthenticated -> 401; scoped cookie -> 200 with strict zero-egress CSP!
	statusCode, proto := reqJSON(http.MethodPost, "/api/v1/sessions/craft-art-1/artifacts", map[string]any{
		"title":   "Mockup",
		"kind":    "html_prototype",
		"content": "<button id='ok'>Click</button><script>document.getElementById('ok').textContent='Ran'</script>",
	})
	if statusCode != http.StatusCreated {
		t.Fatalf("create prototype failed: %d", statusCode)
	}
	protoID, _ := proto["id"].(string)

	// Unauthenticated request MUST return 401.
	unauthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-art-1/artifacts/"+protoID+"/preview", nil)
	unauthResp, err := ts.Client().Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated prototype preview, got %d", unauthResp.StatusCode)
	}

	// Mint scoped preview cookie -> fetch preview using cookie only!
	mintReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-art-1/artifacts/"+protoID+"/preview-session", nil)
	mintReq.Header.Set("Authorization", "Bearer "+opTok)
	mintResp, err := ts.Client().Do(mintReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = mintResp.Body.Close()
	if mintResp.StatusCode != http.StatusOK || len(mintResp.Cookies()) == 0 {
		t.Fatalf("expected 200 + cookie from preview-session, got %d cookies=%d", mintResp.StatusCode, len(mintResp.Cookies()))
	}

	prevReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-art-1/artifacts/"+protoID+"/preview", nil)
	prevReq.AddCookie(mintResp.Cookies()[0])
	prevResp, err := ts.Client().Do(prevReq)
	if err != nil {
		t.Fatal(err)
	}
	rawHTML, _ := io.ReadAll(prevResp.Body)
	_ = prevResp.Body.Close()
	if prevResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for cookie-authenticated prototype preview, got %d", prevResp.StatusCode)
	}
	if prevResp.Header.Get("Content-Security-Policy") != control.SandboxedPrototypeHTTPCSP {
		t.Fatalf("unexpected prototype CSP header: %q", prevResp.Header.Get("Content-Security-Policy"))
	}
	if prevResp.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("expected X-Frame-Options SAMEORIGIN, got %q", prevResp.Header.Get("X-Frame-Options"))
	}
	if !strings.Contains(string(rawHTML), control.SandboxedPrototypeCSP) {
		t.Fatalf("expected meta CSP inside prototype html, got %q", string(rawHTML))
	}

	// 6. UTF-8 multi-byte Unicode (Turkish İ / Ⱥ whose lowercase changes byte length) + <!DOCTYPE html><html lang="en">
	// MUST inject meta CSP without panicking or corrupting <!DOCTYPE html>!
	statusCode, utf8Proto := reqJSON(http.MethodPost, "/api/v1/sessions/craft-art-1/artifacts", map[string]any{
		"title":   "Unicode Mockup",
		"kind":    "html_prototype",
		"content": "<!-- İİİȺȺȺ --><!DOCTYPE html><html lang=\"en\"><body><p>İstanbul</p></body></html>",
	})
	if statusCode != http.StatusCreated {
		t.Fatalf("create unicode prototype failed: %d", statusCode)
	}
	utf8ID, _ := utf8Proto["id"].(string)
	uPrevReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-art-1/artifacts/"+utf8ID+"/preview", nil)
	uPrevReq.Header.Set("Authorization", "Bearer "+opTok)
	uPrevResp, err := ts.Client().Do(uPrevReq)
	if err != nil {
		t.Fatal(err)
	}
	uHTMLBytes, _ := io.ReadAll(uPrevResp.Body)
	_ = uPrevResp.Body.Close()
	uHTML := string(uHTMLBytes)
	if uPrevResp.StatusCode != http.StatusOK || !strings.Contains(uHTML, "<!DOCTYPE html><html lang=\"en\"><head><meta http-equiv=\"Content-Security-Policy\"") {
		t.Fatalf("expected clean meta CSP injection after <html lang=\"en\"> without corrupting DOCTYPE, got status=%d html=%q", uPrevResp.StatusCode, uHTML)
	}

	// 7. HTML5 fragment beginning with <header> MUST NOT be mistaken for <head> (must wrap cleanly in <!doctype html><html><head>...).
	statusCode, hdrProto := reqJSON(http.MethodPost, "/api/v1/sessions/craft-art-1/artifacts", map[string]any{
		"title":   "Header Fragment",
		"kind":    "html_prototype",
		"content": "<header><h1>Pricing €10</h1></header><main>Body</main>",
	})
	if statusCode != http.StatusCreated {
		t.Fatalf("create header-fragment prototype failed: %d", statusCode)
	}
	hdrID, _ := hdrProto["id"].(string)
	hPrevReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/sessions/craft-art-1/artifacts/"+hdrID+"/preview", nil)
	hPrevReq.Header.Set("Authorization", "Bearer "+opTok)
	hPrevResp, err := ts.Client().Do(hPrevReq)
	if err != nil {
		t.Fatal(err)
	}
	hHTMLBytes, _ := io.ReadAll(hPrevResp.Body)
	_ = hPrevResp.Body.Close()
	hHTML := string(hHTMLBytes)
	if hPrevResp.StatusCode != http.StatusOK || !strings.HasPrefix(hHTML, "<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\"") || !strings.Contains(hHTML, "<body><header><h1>Pricing €10</h1></header>") {
		t.Fatalf("<header> fragment corrupted or unwrapped: status=%d html=%q", hPrevResp.StatusCode, hHTML)
	}
}
