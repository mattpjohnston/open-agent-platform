//go:build headless

package ui_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/ui"
)

func TestHeadlessUIFallback(t *testing.T) {
	h := ui.NewHandler()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"headless"`) {
		t.Fatalf("unexpected headless response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	postReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST, got %d", postRec.Code)
	}
}
