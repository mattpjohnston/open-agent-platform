package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxForwardBodyBytes      = 4 << 20
	forwardScanOverlapByte   = 512
	maxForwardTokenHoldBytes = 64 << 10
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
		if r.Context().Err() != nil {
			s.recordAudit("forward", routePath, 0, "error", "client_write_failed")
			return
		}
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
		if r.Context().Err() != nil {
			s.recordAudit("forward", routePath, resp.StatusCode, "error", "client_write_failed")
			return
		}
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
	rc := http.NewResponseController(w)
	capture := newUsageCapture(isSSE)
	auditDecision := "allow"
	auditReason := ""
	var (
		streamReadErr    error
		clientWriteErr   error
		midStreamBlocked bool
	)
	flush := func() bool {
		if ferr := rc.Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
			clientWriteErr = ferr
			auditDecision = "error"
			auditReason = "client_write_failed"
			return false
		}
		return true
	}
	defer func() {
		s.recordForwardedBreakerUsage(r.Method, routePath, resp.StatusCode, capture.Bytes())
		s.recordAudit("forward", routePath, resp.StatusCode, auditDecision, auditReason)
	}()
	flushedHeaders := false

	canaryVariants := canaryPrefixVariants(s.cfg.Canary)
	var (
		flushedTail []byte
		pending     []byte
	)
	writeSafe := func(unflushed []byte, flushAll bool) bool {
		if len(unflushed) == 0 {
			return true
		}
		hold := 0
		if !flushAll {
			var exceeded bool
			hold, exceeded = forwardHoldTailBytes(unflushed, canaryVariants)
			if exceeded {
				auditDecision = "deny"
				auditReason = "secret_detected"
				midStreamBlocked = true
				pending = pending[:0]
				return false
			}
		}
		safeLen := len(unflushed) - hold
		if safeLen > 0 {
			safe := unflushed[:safeLen]
			capture.Write(safe)
			if _, werr := w.Write(safe); werr != nil {
				clientWriteErr = werr
				auditDecision = "error"
				auditReason = "client_write_failed"
				if hold > 0 {
					capture.Write(unflushed[safeLen:])
				}
				pending = pending[:0]
				return false
			}
			combinedTail := make([]byte, len(flushedTail)+len(safe))
			copy(combinedTail, flushedTail)
			copy(combinedTail[len(flushedTail):], safe)
			flushedTail = updateOverlapTail(combinedTail, forwardScanOverlapByte)
			if !flush() {
				if hold > 0 {
					capture.Write(unflushed[safeLen:])
				}
				pending = pending[:0]
				return false
			}
			flushedHeaders = true
		} else if !flushAll && !flushedHeaders {
			// Flush response headers when the initial safe chunk is entirely held
			// (e.g. "[1,") so downstream client.Do() never stalls waiting for bytes.
			if !flush() {
				capture.Write(unflushed)
				pending = pending[:0]
				return false
			}
			flushedHeaders = true
		}
		if hold > 0 {
			pending = append(pending[:0], unflushed[safeLen:]...)
		} else {
			pending = pending[:0]
		}
		return true
	}
	writeChunk := func(chunk []byte) bool {
		if len(chunk) == 0 {
			return true
		}
		scanBuf := make([]byte, len(flushedTail)+len(pending)+len(chunk))
		n := copy(scanBuf, flushedTail)
		n += copy(scanBuf[n:], pending)
		copy(scanBuf[n:], chunk)
		if code, _, blocked := s.scanSecurityPayload(scanBuf); blocked {
			auditDecision = "deny"
			auditReason = code
			midStreamBlocked = true
			pending = pending[:0]
			return false
		}
		unflushed := make([]byte, len(pending)+len(chunk))
		copy(unflushed, pending)
		copy(unflushed[len(pending):], chunk)
		return writeSafe(unflushed, false)
	}

	if firstN > 0 {
		switch {
		case errors.Is(firstErr, io.EOF):
			if !writeSafe(buf[:firstN], true) {
				return
			}
		case firstErr != nil:
			// Do not release held/unverified bytes from a truncated initial read,
			// but still account usage from the already-scanned non-secret bytes.
			capture.Write(buf[:firstN])
			if r.Context().Err() != nil {
				clientWriteErr = r.Context().Err()
				auditDecision = "error"
				auditReason = "client_write_failed"
			} else {
				streamReadErr = firstErr
			}
		default:
			writeSafe(buf[:firstN], false)
		}
	}
	if firstErr == nil && clientWriteErr == nil && !midStreamBlocked {
		for {
			n, readErr := resp.Body.Read(buf)
			if n > 0 && !writeChunk(buf[:n]) {
				break
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					if r.Context().Err() != nil {
						clientWriteErr = r.Context().Err()
						auditDecision = "error"
						auditReason = "client_write_failed"
					} else {
						streamReadErr = readErr
					}
				}
				break
			}
		}
	}

	if streamReadErr == nil && !midStreamBlocked && clientWriteErr == nil && len(pending) > 0 {
		_ = writeSafe(pending, true)
	} else if !midStreamBlocked && len(pending) > 0 {
		// Account already-scanned non-secret pending bytes even on upstream error
		// or downstream disconnect/cancellation without flushing them to the client.
		capture.Write(pending)
	}
	if streamReadErr != nil && !midStreamBlocked && clientWriteErr == nil {
		auditDecision = "error"
		auditReason = "upstream_stream_failed"
	}
	if (streamReadErr != nil || midStreamBlocked) && r.Context().Value(http.ServerContextKey) != nil {
		// Discard any held potentially-sensitive tail and abort downstream chunked framing
		// so clients observe a broken stream rather than a clean 200 EOF or secret prefix.
		pending = pending[:0]
		panic(http.ErrAbortHandler)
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

func canaryPrefixVariants(c *security.Canary) [][]byte {
	if c == nil {
		return nil
	}
	raw := []byte(c.Token())
	return [][]byte{
		raw,
		[]byte(base64.StdEncoding.EncodeToString(raw)),
		[]byte(base64.RawStdEncoding.EncodeToString(raw)),
		[]byte(base64.URLEncoding.EncodeToString(raw)),
		[]byte(base64.RawURLEncoding.EncodeToString(raw)),
		[]byte(url.QueryEscape(c.Token())),
	}
}

func isJWTCandidateChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '.' || b == '-' || b == '%'
}

func isBase64CandidateChar(b byte) bool {
	return isJWTCandidateChar(b) || b == '+' || b == '/' || b == '='
}

func isStdB64PayloadChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '+' || b == '/'
}

func isURLB64PayloadChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '_'
}

func decodedHasLongSecretAnchor(dec []byte) bool {
	return hasJWTStartAnchor(dec) || bytes.Contains(dec, []byte("-----BEGIN"))
}

func hasBase64LongSecretAnchorInRuns(cand []byte, enc *base64.Encoding, urlSafe bool) bool {
	var dst []byte
	for i := 0; i < len(cand); {
		matchChar := isStdB64PayloadChar
		if urlSafe {
			matchChar = isURLB64PayloadChar
		}
		if !matchChar(cand[i]) {
			i++
			continue
		}
		start := i
		hasSep := false
		for i < len(cand) && matchChar(cand[i]) {
			if urlSafe && (cand[i] == '-' || cand[i] == '_') {
				hasSep = true
			}
			i++
		}
		run := cand[start:i]
		if len(run) < 4 || (urlSafe && !hasSep) {
			continue
		}
		// Check all 4 byte alignments so unseparated prefixes and mid-chunk truncation
		// cannot shift a base64-encoded JWT or PEM header past detection.
		for shift := 0; shift < 4 && len(run)-shift >= 4; shift++ {
			sub := run[shift:]
			if len(sub)%4 == 1 {
				sub = sub[:len(sub)-1]
			}
			if len(sub) < 4 {
				continue
			}
			need := enc.DecodedLen(len(sub))
			if cap(dst) < need {
				dst = make([]byte, need)
			}
			n, err := enc.Decode(dst[:need], sub)
			if err == nil && n > 0 && decodedHasLongSecretAnchor(dst[:n]) {
				return true
			}
		}
	}
	return false
}

func hasBase64LongSecretAnchor(cand []byte) bool {
	if hasBase64LongSecretAnchorInRuns(cand, base64.RawStdEncoding, false) {
		return true
	}
	return hasBase64LongSecretAnchorInRuns(cand, base64.RawURLEncoding, true)
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func decodePercentOnce(src []byte) ([]byte, bool) {
	var out []byte
	changed := false
	for i := 0; i < len(src); i++ {
		if src[i] == '%' && i+2 < len(src) {
			if hi, ok1 := hexNibble(src[i+1]); ok1 {
				if lo, ok2 := hexNibble(src[i+2]); ok2 {
					if !changed {
						out = make([]byte, i, len(src))
						copy(out, src[:i])
						changed = true
					}
					out = append(out, (hi<<4)|lo)
					i += 2
					continue
				}
			}
		}
		if changed {
			out = append(out, src[i])
		}
	}
	if !changed {
		return src, false
	}
	return out, true
}

func isURLSafeBase64Char(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

func hasJWTStartAnchor(buf []byte) bool {
	offset := 0
	for {
		rel := bytes.Index(buf[offset:], []byte("eyJ"))
		if rel < 0 {
			return false
		}
		pos := offset + rel
		if pos == 0 || buf[pos-1] == '-' || buf[pos-1] == '.' || !isURLSafeBase64Char(buf[pos-1]) {
			return true
		}
		offset = pos + 1
	}
}

func matchesAnchorWithPercentDecode(cand []byte, match func([]byte) bool) bool {
	if match(cand) {
		return true
	}
	if bytes.IndexByte(cand, '%') < 0 {
		return false
	}
	d1, changed1 := decodePercentOnce(cand)
	if !changed1 {
		return false
	}
	if match(d1) {
		return true
	}
	if bytes.IndexByte(d1, '%') < 0 {
		return false
	}
	d2, changed2 := decodePercentOnce(d1)
	return changed2 && match(d2)
}

func isPossibleLongJWTCandidate(cand []byte) bool {
	return matchesAnchorWithPercentDecode(cand, hasJWTStartAnchor)
}

func isPossibleLongBase64SecretCandidate(cand []byte) bool {
	return matchesAnchorWithPercentDecode(cand, hasBase64LongSecretAnchor)
}

func forwardHoldTailBytes(buf []byte, canaryVariants [][]byte) (hold int, exceeded bool) {
	if len(buf) == 0 {
		return 0, false
	}
	hold = longestSecretPrefixOverlap(buf, canaryVariants)
	if pemHold := longestSecretPrefixOverlap(buf, [][]byte{[]byte("-----BEGIN")}); pemHold > hold {
		hold = pemHold
	}
	if beginIdx := bytes.LastIndex(buf, []byte("-----BEGIN")); beginIdx >= 0 {
		afterBegin := buf[beginIdx+len("-----BEGIN"):]
		if len(buf)-beginIdx <= forwardScanOverlapByte &&
			!bytes.ContainsAny(afterBegin, "\r\n") &&
			!bytes.Contains(afterBegin, []byte("-----")) {
			if pemSpan := len(buf) - beginIdx; pemSpan > hold {
				hold = pemSpan
			}
		}
	}
	jwtStart := len(buf)
	for i := len(buf) - 1; i >= 0; i-- {
		if !isJWTCandidateChar(buf[i]) {
			break
		}
		jwtStart = i
	}
	jwtCand := buf[jwtStart:]
	// Fail closed once an unbroken JWT-alphabet candidate starting with an "eyJ" anchor
	// exceeds maxForwardTokenHoldBytes: flushing earlier would leak prefixes and bypass
	// SecretBackstop's unbounded JWT scanner across chunk boundaries, while holding
	// unboundedly would allow upstream memory exhaustion.
	if len(jwtCand) > forwardScanOverlapByte && isPossibleLongJWTCandidate(jwtCand) {
		if len(jwtCand) > maxForwardTokenHoldBytes {
			return 0, true
		}
		if len(jwtCand) > hold {
			hold = len(jwtCand)
		}
		return min(hold, len(buf)), false
	}
	b64Start := len(buf)
	for i := len(buf) - 1; i >= 0; i-- {
		if !isBase64CandidateChar(buf[i]) {
			break
		}
		b64Start = i
	}
	b64Cand := buf[b64Start:]
	if len(b64Cand) > forwardScanOverlapByte && isPossibleLongBase64SecretCandidate(b64Cand) {
		if len(b64Cand) > maxForwardTokenHoldBytes {
			return 0, true
		}
		if len(b64Cand) > hold {
			hold = len(b64Cand)
		}
		return min(hold, len(buf)), false
	}
	tailStart := 0
	if len(buf) > forwardScanOverlapByte {
		tailStart = len(buf) - forwardScanOverlapByte
	}
	wsHold := 0
	for i := len(buf) - 1; i >= tailStart; i-- {
		switch buf[i] {
		case ' ', '\t', '\r', '\n':
			i = tailStart - 1
		default:
			wsHold++
		}
	}
	if wsHold > hold {
		hold = wsHold
	}
	return min(hold, len(buf), forwardScanOverlapByte), false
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
