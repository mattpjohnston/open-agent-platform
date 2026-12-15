package telemetry_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

func synthSecret(t *testing.T, prefix string) string {
	t.Helper()
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, 32)
	lim := big.NewInt(int64(len(chars)))
	for i := range out {
		n, err := rand.Int(rand.Reader, lim)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = chars[n.Int64()]
	}
	return prefix + string(out)
}

func TestOTLPExporterConfigValidation(t *testing.T) {
	if _, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for empty endpoint, got %v", err)
	}
	if _, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{Endpoint: "http://collector.example.com:4318"}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for non-loopback http endpoint, got %v", err)
	}
	badUserinfoURL := "https://" + synthSecret(t, "u_") + ":" + synthSecret(t, "p_") + "@collector.example.com:4318"
	if _, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{Endpoint: badUserinfoURL}); !errors.Is(err, security.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for URL userinfo, got %v", err)
	}
	if _, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{
		Endpoint: "http://127.0.0.1:4318",
		Headers:  map[string]string{"X-Bad": "val\r\ninject"},
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for CRLF in OTLP header, got %v", err)
	}
}

func TestOTLPExporterGenAISpansRedactionAndShutdown(t *testing.T) {
	baseG := runtime.NumGoroutine()
	var (
		mu       sync.Mutex
		payloads []string
		paths    []string
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.URL.Path)
		payloads = append(payloads, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	leakedKey := synthSecret(t, "gh"+"p_")

	exp, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{
		Endpoint:      collector.URL,
		Headers:       map[string]string{"X-OAP-Collector": "local-test"},
		ServiceName:   "oap-test-svc",
		Canary:        canary,
		FlushInterval: 30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewOTLPExporter failed: %v", err)
	}

	now := time.Now().UTC()
	run := domain.Run{
		ID:        "run-otel-1",
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusSucceeded,
		Repo:      "/tmp/repo",
		Harness:   "acp",
		Summary:   "completed with key=" + leakedKey,
		CreatedAt: now,
		UpdatedAt: now.Add(250 * time.Millisecond),
	}
	sp := telemetry.GenAIRunSpan(run, telemetry.NewTraceID(), "", "anthropic", "claude-mock", 120, 45, "bench-42", "arm-a", domain.VerdictPass, map[string]any{
		"canary_probe": "prefix " + canary.Token() + " suffix",
		"tags":         []string{"clean", leakedKey},
		"custom_bool":  true,
	})
	exp.RecordSpan(sp)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := exp.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	if err := exp.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) == 0 || paths[0] != "/v1/traces" {
		t.Fatalf("expected OTLP POST to /v1/traces, got paths=%v payloads=%d", paths, len(payloads))
	}
	body := payloads[0]
	for _, want := range []string{
		`"service.name"`,
		`"oap-test-svc"`,
		`"gen_ai.operation.name"`,
		`"gen_ai.system"`,
		`"anthropic"`,
		`"gen_ai.request.model"`,
		`"claude-mock"`,
		`"gen_ai.usage.input_tokens"`,
		`"120"`,
		`"gen_ai.usage.output_tokens"`,
		`"45"`,
		`"oap.bench.id"`,
		`"bench-42"`,
		`"oap.bench.verdict"`,
		`"PASS"`,
		`"[REDACTED]"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("OTLP payload missing %s:\n%s", want, body)
		}
	}
	if strings.Contains(body, leakedKey) || strings.Contains(body, canary.Token()) {
		t.Fatalf("OTLP payload leaked raw secret or canary:\n%s", body)
	}

	collector.Close()
	if runtime.NumGoroutine() > baseG+2 {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if runtime.NumGoroutine() <= baseG+1 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	if runtime.NumGoroutine() > baseG+2 {
		t.Fatalf("OTLPExporter leaked goroutines: base=%d now=%d", baseG, runtime.NumGoroutine())
	}
}

func TestOTLPExporterRefusesRedirectsAndDropsCleanlyOnFailure(t *testing.T) {
	hitTarget := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitTarget = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/traces", http.StatusFound)
	}))
	defer redir.Close()

	exp, err := telemetry.NewOTLPExporter(telemetry.OTLPConfig{
		Endpoint: redir.URL,
		Headers:  map[string]string{"Authorization": "Bearer local-otlp-hdr"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exp.Shutdown(context.Background()) }()

	exp.RecordSpan(telemetry.Span{Name: "redir-check", Kind: 1})
	if ferr := exp.Flush(context.Background()); !errors.Is(ferr, security.ErrUpstreamFailed) {
		t.Fatalf("expected ErrUpstreamFailed on rejected 3xx redirect, got %v", ferr)
	}
	if hitTarget || exp.DropCount() == 0 {
		t.Fatalf("expected OTLP exporter to refuse redirect without hitting target and count drop: hit=%v drops=%d", hitTarget, exp.DropCount())
	}

	beforeClosed := exp.DropCount()
	_ = exp.Shutdown(context.Background())
	// Calling Flush repeatedly after Shutdown must return cleanly without deadlocking.
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer flushCancel()
	if ferr := exp.Flush(flushCtx); ferr != nil {
		t.Fatalf("Flush after Shutdown must return nil immediately, got %v", ferr)
	}
	exp.RecordSpan(telemetry.Span{Name: "after-shutdown", Kind: 1})
	if exp.DropCount() <= beforeClosed {
		t.Fatalf("expected DropCount to increment for spans recorded after Shutdown (%d -> %d)", beforeClosed, exp.DropCount())
	}
}
