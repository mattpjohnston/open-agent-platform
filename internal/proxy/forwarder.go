package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
)

const (
	maxForwardBodyBytes    = 4 << 20
	forwardScanOverlapByte = 512
)

func (s *Server) serveUnixForward(w http.ResponseWriter, r *http.Request, routePath string) {
	if !s.validPlaceholder(r, nil) {
		s.writeErrorAndAudit(w, http.StatusUnauthorized, "unauthorized", "invalid or missing placeholder token", "forward", routePath, "deny")
		return
	}
	if err := s.breaker.Allow(); err != nil {
		s.writeErrorAndAudit(w, http.StatusTooManyRequests, "circuit_tripped", "chore mode circuit breaker tripped", "forward", routePath, "deny")
		return
	}

	var reqBody []byte
	if r.Body != nil {
		rawReq, err := io.ReadAll(io.LimitReader(r.Body, maxForwardBodyBytes+1))
		_ = r.Body.Close()
		if err != nil {
			s.writeErrorAndAudit(w, http.StatusBadRequest, "invalid_input", "cannot read forwarded request body", "forward", routePath, "deny")
			return
		}
		if len(rawReq) > maxForwardBodyBytes {
			s.writeErrorAndAudit(w, http.StatusRequestEntityTooLarge, "invalid_input", "forwarded request exceeds size limit", "forward", routePath, "deny")
			return
		}
		if code, msg, blocked := s.scanSecurityPayload(rawReq); blocked {
			s.writeErrorAndAudit(w, http.StatusForbidden, code, msg, "forward", routePath, "deny")
			return
		}
		reqBody = rawReq
	}

	reqCtx := r.Context()
	reqTimeout := s.cfg.UpstreamTimeout
	if rem := s.breaker.RemainingDuration(); rem > 0 && (reqTimeout <= 0 || rem < reqTimeout) {
		reqTimeout = rem
	}
	if reqTimeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(reqCtx, reqTimeout)
		defer cancel()
	}

	outReq := r.Clone(reqCtx)
	outReq.RequestURI = ""
	outReq.URL = cloneURL(r.URL)
	outReq.URL.Scheme = "http"
	outReq.URL.Host = "oap-upstream.local"
	outReq.Host = "oap-upstream.local"
	if len(reqBody) > 0 {
		outReq.Body = io.NopCloser(bytes.NewReader(reqBody))
		outReq.ContentLength = int64(len(reqBody))
		outReq.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(reqBody)), nil
		}
	} else {
		outReq.Body = nil
		outReq.ContentLength = 0
		outReq.GetBody = nil
	}
	stripForwardControlHeaders(outReq.Header)

	resp, err := s.client.Do(outReq) //nolint:gosec // intentional UDS-to-UDS forwarding to worker-configured upstream socket (2026-12-14)
	if err != nil {
		if isTimeoutErr(err) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			s.writeErrorAndAudit(w, http.StatusGatewayTimeout, "upstream_timeout", "upstream request timed out", "forward", routePath, "error")
			return
		}
		s.writeErrorAndAudit(w, http.StatusBadGateway, "upstream_failed", "upstream request failed", "forward", routePath, "error")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if s.cfg.Canary != nil {
		for _, vals := range resp.Header {
			for _, v := range vals {
				if cerr := s.cfg.Canary.Scan([]byte(v)); cerr != nil {
					s.writeErrorAndAudit(w, http.StatusForbidden, "canary_leak", "upstream response header blocked by canary guard", "forward", routePath, "deny")
					return
				}
			}
		}
	}

	// Read the initial chunk before writing headers so small blocked JSON payloads fail cleanly with 403.
	buf := make([]byte, 32*1024)
	firstN, firstErr := resp.Body.Read(buf)
	if firstN == 0 && firstErr != nil && !errors.Is(firstErr, io.EOF) {
		s.writeErrorAndAudit(w, http.StatusBadGateway, "upstream_failed", "upstream response read failed", "forward", routePath, "error")
		return
	}
	if firstN > 0 {
		if code, msg, blocked := s.scanSecurityPayload(buf[:firstN]); blocked {
			s.writeErrorAndAudit(w, http.StatusForbidden, code, msg, "forward", routePath, "deny")
			return
		}
	}

	copySafeResponseHeaders(w.Header(), resp.Header, nil, s.backstop)
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	flusher, _ := w.(http.Flusher)
	capture := newUsageCapture(isSSE)
	auditDecision := "allow"
	auditReason := ""
	defer func() {
		s.recordForwardedBreakerUsage(r.Method, routePath, resp.StatusCode, capture.Bytes())
		s.recordAudit("forward", routePath, resp.StatusCode, auditDecision, auditReason)
	}()

	var overlap []byte
	writeChunk := func(chunk []byte) bool {
		if len(chunk) == 0 {
			return true
		}
		combined := make([]byte, len(overlap)+len(chunk))
		copy(combined, overlap)
		copy(combined[len(overlap):], chunk)
		if code, _, blocked := s.scanSecurityPayload(combined); blocked {
			auditDecision = "deny"
			auditReason = code
			return false
		}
		overlap = updateOverlapTail(combined, forwardScanOverlapByte)
		capture.Write(chunk)
		if _, werr := w.Write(chunk); werr != nil {
			auditDecision = "error"
			auditReason = "client_write_failed"
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}

	if firstN > 0 {
		overlap = updateOverlapTail(buf[:firstN], forwardScanOverlapByte)
		capture.Write(buf[:firstN])
		if _, werr := w.Write(buf[:firstN]); werr != nil {
			auditDecision = "error"
			auditReason = "client_write_failed"
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	if firstErr == nil {
		for {
			n, readErr := resp.Body.Read(buf)
			if n > 0 && !writeChunk(buf[:n]) {
				return
			}
			if readErr != nil {
				break
			}
		}
	}
}

func (s *Server) scanSecurityPayload(raw []byte) (code, msg string, blocked bool) {
	if s.cfg.Canary != nil {
		if err := s.cfg.Canary.Scan(raw); err != nil {
			return "canary_leak", "payload blocked by canary guard", true
		}
	}
	if s.backstop != nil {
		if err := s.backstop.Check(raw); err != nil {
			return "secret_detected", "payload blocked by host secret guard", true
		}
	}
	return "", "", false
}

func (s *Server) recordForwardedBreakerUsage(method, routePath string, statusCode int, captured []byte) {
	if routePath == "/mcp" || strings.HasPrefix(routePath, "/mcp/") {
		return
	}
	providerName, upstreamPath, ok := splitProviderPath(routePath)
	if !ok {
		return
	}
	usage, uerr := s.parseUsageForForwardedProvider(providerName, captured)
	if uerr == nil {
		usage.EstimatedUSD = s.costEstimator(providerName, usage)
		s.breaker.RecordUsage(usage)
		s.recordObservedUsage(providerName, usage)
	} else {
		s.recordObservedUsage(providerName, Usage{})
	}
	if statusCode >= 200 && statusCode < 300 && s.breaker.HasSpendCap() {
		switch {
		case uerr != nil:
			s.breaker.Trip("chore mode usage parse failed")
		case method == http.MethodPost && !isNonBillablePath(upstreamPath) && usage.InputTokens == 0 && usage.OutputTokens == 0 && usage.EstimatedUSD <= 0:
			s.breaker.Trip("chore mode inference response missing usage")
		}
	}
}

func (s *Server) parseUsageForForwardedProvider(providerName string, body []byte) (Usage, error) {
	if s.cfg.Registry != nil {
		if prov, ok := s.cfg.Registry.Get(providerName); ok {
			return prov.ParseUsage(body)
		}
	}
	kind := strings.ToLower(strings.TrimSpace(providerName))
	if len(s.cfg.ProviderKinds) > 0 {
		if mapped, ok := s.cfg.ProviderKinds[providerName]; ok && strings.TrimSpace(mapped) != "" {
			kind = strings.ToLower(strings.TrimSpace(mapped))
		} else if mapped, ok := s.cfg.ProviderKinds[kind]; ok && strings.TrimSpace(mapped) != "" {
			kind = strings.ToLower(strings.TrimSpace(mapped))
		}
	}
	switch kind {
	case "anthropic":
		return parseAnthropicUsage(body)
	case "gemini":
		return parseGeminiUsage(body)
	default:
		return parseOpenAIUsage(body)
	}
}

func stripForwardControlHeaders(hdr http.Header) {
	for _, k := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
		"Upgrade",
		"Accept-Encoding",
		"X-HTTP-Method-Override",
		"X-Method-Override",
		"X-Http-Method",
		"X-Original-Method",
	} {
		hdr.Del(k)
	}
}

func updateOverlapTail(b []byte, maxKeep int) []byte {
	if len(b) <= maxKeep {
		out := make([]byte, len(b))
		copy(out, b)
		return out
	}
	out := make([]byte, maxKeep)
	copy(out, b[len(b)-maxKeep:])
	return out
}
