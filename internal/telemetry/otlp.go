// Package telemetry exports sanitized OpenTelemetry GenAI OTLP/HTTP trace spans.
package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultOTLPQueueSize     = 256
	defaultOTLPBatchSize     = 16
	defaultOTLPFlushInterval = 200 * time.Millisecond
	defaultOTLPSendTimeout   = 5 * time.Second
)

// OTLPConfig configures a zero-dependency OpenTelemetry OTLP/HTTP JSON trace exporter.
type OTLPConfig struct {
	Endpoint      string
	Headers       map[string]string
	ServiceName   string
	Backstop      *security.SecretBackstop
	Canary        *security.Canary
	Client        *http.Client
	MaxBatchSize  int
	FlushInterval time.Duration
}

// Span captures one trace span ready for OTLP JSON export after boundary scrubbing.
type Span struct {
	TraceID       string
	SpanID        string
	ParentSpanID  string
	Name          string
	Kind          int
	StartTime     time.Time
	EndTime       time.Time
	StatusCode    int
	StatusMessage string
	Attributes    map[string]any
}

type otlpFlushSignal struct {
	done chan error
}

// OTLPExporter asynchronously batches and exports sanitized OTLP/HTTP trace spans.
type OTLPExporter struct {
	tracesURL     string
	headers       map[string]string
	serviceName   string
	backstop      *security.SecretBackstop
	canary        *security.Canary
	client        *http.Client
	maxBatchSize  int
	flushInterval time.Duration

	queue   chan Span
	flushCh chan otlpFlushSignal
	stopCh  chan struct{}
	wg      sync.WaitGroup

	mu       sync.Mutex
	stopped  bool
	drops    atomic.Int64
	stopOnce sync.Once
}

// NewOTLPExporter validates cfg, enforces HTTPS outside loopback, and starts a background batch worker.
func NewOTLPExporter(cfg OTLPConfig) (*OTLPExporter, error) {
	rawEP := strings.TrimSpace(cfg.Endpoint)
	if rawEP == "" {
		return nil, security.InvalidInputError("otlp endpoint must not be empty")
	}
	parsed, err := url.Parse(rawEP)
	if err != nil || parsed.Host == "" {
		return nil, security.InvalidInputError("otlp endpoint must include scheme and host")
	}
	if parsed.User != nil {
		return nil, security.AuthDeniedError("otlp endpoint must not contain userinfo")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !isLoopbackEndpointHost(parsed.Hostname()) {
			return nil, security.AuthDeniedError("otlp endpoint requires https outside loopback")
		}
	default:
		return nil, security.InvalidInputError("otlp endpoint scheme must be http or https")
	}

	tracesURL := strings.TrimRight(parsed.String(), "/")
	if !strings.HasSuffix(tracesURL, "/v1/traces") {
		tracesURL += "/v1/traces"
	}

	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		if strings.TrimSpace(k) == "" || hasHeaderControlChars(k) || hasHeaderControlChars(v) {
			return nil, security.InvalidInputError("otlp header contains empty key or control characters")
		}
		headers[k] = v
	}

	svc := strings.TrimSpace(cfg.ServiceName)
	if svc == "" {
		svc = "oap"
	}
	backstop := cfg.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	batchSz := cfg.MaxBatchSize
	if batchSz <= 0 {
		batchSz = defaultOTLPBatchSize
	}
	flushInt := cfg.FlushInterval
	if flushInt <= 0 {
		flushInt = defaultOTLPFlushInterval
	}

	refuseRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client := &http.Client{
		Timeout:       defaultOTLPSendTimeout,
		CheckRedirect: refuseRedirect,
	}
	if cfg.Client != nil {
		copied := *cfg.Client
		if copied.Timeout <= 0 {
			copied.Timeout = defaultOTLPSendTimeout
		}
		copied.CheckRedirect = refuseRedirect
		client = &copied
	}

	exp := &OTLPExporter{
		tracesURL:     tracesURL,
		headers:       headers,
		serviceName:   svc,
		backstop:      backstop,
		canary:        cfg.Canary,
		client:        client,
		maxBatchSize:  batchSz,
		flushInterval: flushInt,
		queue:         make(chan Span, defaultOTLPQueueSize),
		flushCh:       make(chan otlpFlushSignal, 8),
		stopCh:        make(chan struct{}),
	}
	exp.wg.Add(1)
	go exp.loop()
	return exp, nil
}

// NewTraceID returns a cryptographically random 16-byte lowercase hex trace identifier.
func NewTraceID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newSpanID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// GenAIRunSpan constructs a standardized OpenTelemetry GenAI span for an oap agent execution or bench replay arm.
func GenAIRunSpan(
	run domain.Run,
	traceID, parentSpanID, provider, model string,
	inputTokens, outputTokens int64,
	benchID, variant string,
	verdict domain.Verdict,
	extra map[string]any,
) Span {
	if strings.TrimSpace(traceID) == "" {
		traceID = NewTraceID()
	}
	start := run.CreatedAt
	if start.IsZero() {
		start = time.Now().UTC()
	}
	end := run.UpdatedAt
	if end.Before(start) {
		end = time.Now().UTC()
	}
	if end.Before(start) {
		end = start
	}

	attrs := make(map[string]any, 12+len(extra))
	for k, v := range extra {
		attrs[k] = v
	}
	sysName := strings.TrimSpace(provider)
	if sysName == "" {
		sysName = "oap"
	}
	attrs["gen_ai.operation.name"] = "agent.run"
	attrs["gen_ai.system"] = sysName
	if strings.TrimSpace(model) != "" {
		attrs["gen_ai.request.model"] = model
	}
	if inputTokens > 0 {
		attrs["gen_ai.usage.input_tokens"] = inputTokens
	}
	if outputTokens > 0 {
		attrs["gen_ai.usage.output_tokens"] = outputTokens
	}
	attrs["oap.run.id"] = run.ID
	attrs["oap.run.mode"] = string(run.Mode)
	attrs["oap.run.harness"] = run.Harness
	attrs["oap.run.status"] = string(run.Status)
	if strings.TrimSpace(benchID) != "" {
		attrs["oap.bench.id"] = benchID
	}
	if strings.TrimSpace(variant) != "" {
		attrs["oap.bench.variant"] = variant
	}
	if verdict.Valid() {
		attrs["oap.bench.verdict"] = string(verdict)
	}

	statusCode := 1 // OK
	if run.Status == domain.RunStatusFailed || run.Status == domain.RunStatusBlocked || verdict == domain.VerdictFail {
		statusCode = 2 // ERROR
	}
	name := "oap.run"
	if strings.TrimSpace(variant) != "" {
		name = "oap.bench.variant"
	}
	return Span{
		TraceID:       traceID,
		SpanID:        newSpanID(),
		ParentSpanID:  strings.TrimSpace(parentSpanID),
		Name:          name,
		Kind:          3, // CLIENT
		StartTime:     start,
		EndTime:       end,
		StatusCode:    statusCode,
		StatusMessage: run.Summary,
		Attributes:    attrs,
	}
}

// RecordSpan scrubs secrets/canaries synchronously and enqueues span without blocking callers.
func (e *OTLPExporter) RecordSpan(span Span) {
	if e == nil {
		return
	}
	clean := e.sanitizeSpan(span)

	e.mu.Lock()
	closed := e.stopped
	if closed {
		e.drops.Add(1)
	} else {
		select {
		case e.queue <- clean:
		default:
			e.drops.Add(1)
		}
	}
	e.mu.Unlock()
}

// DropCount returns the number of spans dropped due to queue saturation or closed exporter state.
func (e *OTLPExporter) DropCount() int64 {
	if e == nil {
		return 0
	}
	return e.drops.Load()
}

// Flush blocks until all currently queued spans have been exported (best-effort) or ctx expires.
func (e *OTLPExporter) Flush(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	stopped := e.stopped
	e.mu.Unlock()
	if stopped {
		return nil
	}
	sig := otlpFlushSignal{done: make(chan error, 1)}
	select {
	case e.flushCh <- sig:
	case <-e.stopCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-sig.done:
		return err
	case <-e.stopCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown stops accepting new spans, flushes queued spans up to ctx, and exits the worker cleanly.
func (e *OTLPExporter) Shutdown(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.stopOnce.Do(func() {
		e.mu.Lock()
		e.stopped = true
		close(e.stopCh)
		e.mu.Unlock()
	})
	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		e.client.CloseIdleConnections()
		return nil
	case <-ctx.Done():
		e.client.CloseIdleConnections()
		return ctx.Err()
	}
}

func (e *OTLPExporter) loop() {
	defer e.wg.Done()
	ticker := time.NewTicker(e.flushInterval)
	defer ticker.Stop()

	batch := make([]Span, 0, e.maxBatchSize)
	flushBatch := func() error {
		if len(batch) == 0 {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultOTLPSendTimeout)
		err := e.exportBatch(ctx, batch)
		cancel()
		batch = batch[:0]
		return err
	}

	for {
		select {
		case sp := <-e.queue:
			batch = append(batch, sp)
			if len(batch) >= e.maxBatchSize {
				_ = flushBatch()
			}
		case sig := <-e.flushCh:
		drainFlush:
			for {
				select {
				case sp := <-e.queue:
					batch = append(batch, sp)
				default:
					break drainFlush
				}
			}
			sig.done <- flushBatch()
		case <-ticker.C:
			_ = flushBatch()
		case <-e.stopCh:
		drainStop:
			for {
				select {
				case sp := <-e.queue:
					batch = append(batch, sp)
				default:
					break drainStop
				}
			}
			for len(batch) > 0 {
				n := min(len(batch), e.maxBatchSize)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = e.exportBatch(ctx, batch[:n])
				cancel()
				batch = batch[n:]
			}
			return
		}
	}
}

func (e *OTLPExporter) sanitizeText(raw string) string {
	if raw == "" {
		return ""
	}
	if e.canary != nil && e.canary.Scan([]byte(raw)) != nil {
		return "[REDACTED]"
	}
	if e.backstop != nil && e.backstop.HasSecret([]byte(raw)) {
		return "[REDACTED]"
	}
	return raw
}

func (e *OTLPExporter) sanitizeSpan(in Span) Span {
	out := in
	if strings.TrimSpace(out.TraceID) == "" {
		out.TraceID = NewTraceID()
	}
	if strings.TrimSpace(out.SpanID) == "" {
		out.SpanID = newSpanID()
	}
	if out.StartTime.IsZero() {
		out.StartTime = time.Now().UTC()
	}
	if out.EndTime.Before(out.StartTime) {
		out.EndTime = out.StartTime
	}
	out.Name = e.sanitizeText(out.Name)
	out.StatusMessage = e.sanitizeText(out.StatusMessage)
	if len(in.Attributes) > 0 {
		out.Attributes = make(map[string]any, len(in.Attributes))
		for k, v := range in.Attributes {
			cleanKey := e.sanitizeText(k)
			switch tv := v.(type) {
			case string:
				out.Attributes[cleanKey] = e.sanitizeText(tv)
			case []string:
				cp := make([]string, len(tv))
				for i, elem := range tv {
					cp[i] = e.sanitizeText(elem)
				}
				out.Attributes[cleanKey] = cp
			default:
				out.Attributes[cleanKey] = tv
			}
		}
	}
	return out
}

type otlpAnyValue struct {
	StringValue *string        `json:"stringValue,omitempty"`
	BoolValue   *bool          `json:"boolValue,omitempty"`
	IntValue    *string        `json:"intValue,omitempty"`
	DoubleValue *float64       `json:"doubleValue,omitempty"`
	ArrayValue  *otlpArrayVals `json:"arrayValue,omitempty"`
}

type otlpArrayVals struct {
	Values []otlpAnyValue `json:"values"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

func encodeOTLPAttributes(attrs map[string]any) []otlpKeyValue {
	if len(attrs) == 0 {
		return nil
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]otlpKeyValue, 0, len(keys))
	for _, k := range keys {
		if av, ok := encodeOTLPAnyValue(attrs[k]); ok {
			out = append(out, otlpKeyValue{Key: k, Value: av})
		}
	}
	return out
}

func encodeOTLPAnyValue(v any) (otlpAnyValue, bool) {
	switch tv := v.(type) {
	case string:
		s := tv
		return otlpAnyValue{StringValue: &s}, true
	case bool:
		b := tv
		return otlpAnyValue{BoolValue: &b}, true
	case int:
		s := strconv.Itoa(tv)
		return otlpAnyValue{IntValue: &s}, true
	case int64:
		s := strconv.FormatInt(tv, 10)
		return otlpAnyValue{IntValue: &s}, true
	case float64:
		f := tv
		return otlpAnyValue{DoubleValue: &f}, true
	case []string:
		vals := make([]otlpAnyValue, len(tv))
		for i, item := range tv {
			s := item
			vals[i] = otlpAnyValue{StringValue: &s}
		}
		return otlpAnyValue{ArrayValue: &otlpArrayVals{Values: vals}}, true
	default:
		return otlpAnyValue{}, false
	}
}

func (e *OTLPExporter) exportBatch(ctx context.Context, spans []Span) error {
	type otlpSpanStatus struct {
		Code    int    `json:"code"`
		Message string `json:"message,omitempty"`
	}
	type otlpSpan struct {
		TraceID           string         `json:"traceId"`
		SpanID            string         `json:"spanId"`
		ParentSpanID      string         `json:"parentSpanId,omitempty"`
		Name              string         `json:"name"`
		Kind              int            `json:"kind"`
		StartTimeUnixNano string         `json:"startTimeUnixNano"`
		EndTimeUnixNano   string         `json:"endTimeUnixNano"`
		Attributes        []otlpKeyValue `json:"attributes,omitempty"`
		Status            otlpSpanStatus `json:"status"`
	}
	type otlpScopeSpans struct {
		Scope struct {
			Name string `json:"name"`
		} `json:"scope"`
		Spans []otlpSpan `json:"spans"`
	}
	type otlpResourceSpans struct {
		Resource struct {
			Attributes []otlpKeyValue `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
	}

	encodedSpans := make([]otlpSpan, 0, len(spans))
	for _, sp := range spans {
		clean := e.sanitizeSpan(sp)
		encodedSpans = append(encodedSpans, otlpSpan{
			TraceID:           clean.TraceID,
			SpanID:            clean.SpanID,
			ParentSpanID:      clean.ParentSpanID,
			Name:              clean.Name,
			Kind:              clean.Kind,
			StartTimeUnixNano: strconv.FormatInt(clean.StartTime.UTC().UnixNano(), 10),
			EndTimeUnixNano:   strconv.FormatInt(clean.EndTime.UTC().UnixNano(), 10),
			Attributes:        encodeOTLPAttributes(clean.Attributes),
			Status: otlpSpanStatus{
				Code:    clean.StatusCode,
				Message: clean.StatusMessage,
			},
		})
	}

	var scope otlpScopeSpans
	scope.Scope.Name = "github.com/mattpjohnston/open-agent-platform"
	scope.Spans = encodedSpans

	var rs otlpResourceSpans
	svc := e.serviceName
	rs.Resource.Attributes = []otlpKeyValue{{Key: "service.name", Value: otlpAnyValue{StringValue: &svc}}}
	rs.ScopeSpans = []otlpScopeSpans{scope}

	payload, err := json.Marshal(struct {
		ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
	}{
		ResourceSpans: []otlpResourceSpans{rs},
	})
	if err != nil {
		e.drops.Add(int64(len(spans)))
		return err
	}
	// Fail closed if serialized payload still triggers backstop/canary somehow.
	if e.canary != nil && e.canary.Scan(payload) != nil {
		e.drops.Add(int64(len(spans)))
		return security.CanaryBlockedError("raw")
	}
	if e.backstop != nil && e.backstop.HasSecret(payload) {
		e.drops.Add(int64(len(spans)))
		return security.SecretBlockedError("otlp_payload", "raw")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.tracesURL, bytes.NewReader(payload))
	if err != nil {
		e.drops.Add(int64(len(spans)))
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req) //nolint:gosec // intentional user-configured OTLP exporter endpoint (2026-12-15)
	if err != nil {
		e.drops.Add(int64(len(spans)))
		return security.UpstreamFailedError("otlp export request failed")
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e.drops.Add(int64(len(spans)))
		return security.UpstreamFailedError("otlp receiver rejected batch")
	}
	return nil
}

func isLoopbackEndpointHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func hasHeaderControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
