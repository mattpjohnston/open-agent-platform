package control

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func TestMetricsHelpersAndBoundaryGuards(t *testing.T) {
	t.Parallel()

	// Exact int64 overflow/underflow and zero-delta boundaries for addInt64Metric.
	for _, tc := range []struct {
		name   string
		acc    int64
		delta  int64
		want   int64
		wantOK bool
	}{
		{"zero_plus_zero", 0, 0, 0, true},
		{"exact_max", math.MaxInt64 - 5, 5, math.MaxInt64, true},
		{"overflow_by_one", math.MaxInt64 - 5, 6, 0, false},
		{"max_plus_zero", math.MaxInt64, 0, math.MaxInt64, true},
		{"exact_min", math.MinInt64 + 5, -5, math.MinInt64, true},
		{"underflow_by_one", math.MinInt64 + 5, -6, 0, false},
		{"min_plus_zero", math.MinInt64, 0, math.MinInt64, true},
		{"min_plus_pos", math.MinInt64, 1, math.MinInt64 + 1, true},
		{"max_plus_neg", math.MaxInt64, -1, math.MaxInt64 - 1, true},
	} {
		got, ok := addInt64Metric(tc.acc, tc.delta)
		if ok != tc.wantOK || (ok && got != tc.want) {
			t.Fatalf("%s: addInt64Metric(%d, %d) = (%d, %v), want (%d, %v)", tc.name, tc.acc, tc.delta, got, ok, tc.want, tc.wantOK)
		}
	}

	// Verify /metrics auth boundaries, negative clock-skew uptime clamping, and workersActive overflow.
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(t.TempDir(), backstop)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	baseTime := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	curTime := baseTime
	metricsTok := "metrics_token_1234567890"
	opTok := "operator_token_1234567890"
	srv, err := NewServer(ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  "worker_token_1234567890",
		MetricsAuthToken: metricsTok,
		Backstop:         backstop,
		Now:              func() time.Time { return curTime },
	})
	if err != nil {
		t.Fatal(err)
	}

	reqMetrics := func(authHdr string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Missing header, non-Bearer scheme, wrong-length token, and same-length wrong token must return 401.
	for _, hdr := range []string{
		"",
		metricsTok,
		"Basic " + metricsTok,
		"Bearer short",
		"Bearer " + strings.Repeat("x", len(metricsTok)),
	} {
		if rec := reqMetrics(hdr); rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q: expected 401 on /metrics, got %d", hdr, rec.Code)
		}
	}

	// Clock stepping backward (now < startedAt) clamps uptime strictly to 0.000.
	curTime = baseTime.Add(-15 * time.Second)
	rec := reqMetrics("Bearer " + metricsTok)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oap_server_uptime_seconds 0.000\n") {
		t.Fatalf("expected clamped 0.000 uptime on negative clock skew, status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Exact zero elapsed uptime also renders 0.000 cleanly.
	curTime = baseTime
	rec = reqMetrics("Bearer " + metricsTok)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oap_server_uptime_seconds 0.000\n") {
		t.Fatalf("expected 0.000 uptime at start time, status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Empty MetricsAuthToken must NOT accept empty Authorization or arbitrary bearer token.
	noTokSrv, err := NewServer(ServerConfig{
		Store:           st,
		AuthToken:       opTok,
		WorkerAuthToken: "worker_token_1234567890",
		Backstop:        backstop,
		Now:             func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	reqNoTok := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	reqNoTok.Header.Set("Authorization", "Bearer wrong-token")
	recNoTok := httptest.NewRecorder()
	noTokSrv.ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when MetricsAuthToken is unset and bearer is invalid, got %d", recNoTok.Code)
	}

	// Active-run overflow detection (second worker pushing workersActive past math.MaxInt64) fails closed with 500.
	// Simulate directly via server worker map with synthetic MaxInt64-boundary entry without allocating 2^63 entries:
	// First verify normal non-overflow leased run counting works, then verify overflow on MaxConcurrent.
	srv.mu.Lock()
	srv.workers["w-1"] = &workerConn{
		info:         domain.WorkerInfo{ID: "w-1", MaxConcurrent: 2},
		assignedRuns: map[string]string{"r1": "lease-1", "r2": "reserving"},
	}
	srv.mu.Unlock()
	rec = reqMetrics("Bearer " + metricsTok)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oap_workers_active_runs 1\n") {
		t.Fatalf("expected oap_workers_active_runs 1 (excluding reserving), status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Worker MaxConcurrent overflow must fail closed with 500 metrics_overflow.
	srv.mu.Lock()
	srv.workers["w-2"] = &workerConn{
		info: domain.WorkerInfo{ID: "w-2", MaxConcurrent: math.MaxInt},
	}
	srv.mu.Unlock()
	rec = reqMetrics("Bearer " + metricsTok)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "metrics_overflow") {
		t.Fatalf("expected 500 metrics_overflow when worker MaxConcurrent sums past MaxInt64, status=%d body=%s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	delete(srv.workers, "w-2")
	srv.mu.Unlock()

	// Backstop check runs on rendered metrics when non-nil; nil backstop also serves cleanly.
	nilBSSrv, err := NewServer(ServerConfig{
		Store:            st,
		AuthToken:        opTok,
		WorkerAuthToken:  "worker_token_1234567890",
		MetricsAuthToken: metricsTok,
		Now:              func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	nilBSSrv.backstop = nil
	reqNilBS := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	reqNilBS.Header.Set("Authorization", "Bearer "+metricsTok)
	recNilBS := httptest.NewRecorder()
	nilBSSrv.ServeHTTP(recNilBS, reqNilBS)
	if recNilBS.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics with nil backstop, got %d", recNilBS.Code)
	}
}
