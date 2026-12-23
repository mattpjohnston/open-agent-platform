package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestForwarderPureScannerAndTailHoldContracts(t *testing.T) {
	t.Parallel()

	// Character classifier exact ASCII boundaries.
	for _, b := range []byte{'A', 'Z', 'a', 'z', '0', '9', '_', '.', '-', '%'} {
		if !isJWTCandidateChar(b) {
			t.Fatalf("expected isJWTCandidateChar(%q) = true", b)
		}
		if !isBase64CandidateChar(b) {
			t.Fatalf("expected isBase64CandidateChar(%q) = true", b)
		}
	}
	for _, b := range []byte{'+', '/', '='} {
		if isJWTCandidateChar(b) {
			t.Fatalf("expected isJWTCandidateChar(%q) = false", b)
		}
		if !isBase64CandidateChar(b) {
			t.Fatalf("expected isBase64CandidateChar(%q) = true", b)
		}
	}
	for _, b := range []byte{'@', '[', '`', '{', ':', ' '} {
		if isJWTCandidateChar(b) || isBase64CandidateChar(b) {
			t.Fatalf("expected non-candidate char %q rejected", b)
		}
	}
	for _, b := range []byte{'A', 'Z', 'a', 'z', '0', '9', '+', '/'} {
		if !isStdB64PayloadChar(b) {
			t.Fatalf("expected isStdB64PayloadChar(%q) = true", b)
		}
	}
	for _, b := range []byte{'@', '[', '`', '{', ':', '-', '_', '='} {
		if isStdB64PayloadChar(b) {
			t.Fatalf("expected isStdB64PayloadChar(%q) = false", b)
		}
	}
	for _, b := range []byte{'A', 'Z', 'a', 'z', '0', '9', '-', '_'} {
		if !isURLB64PayloadChar(b) || !isURLSafeBase64Char(b) {
			t.Fatalf("expected URL-safe b64 char %q = true", b)
		}
	}
	for _, b := range []byte{'@', '[', '`', '{', ':', '+', '/', '.'} {
		if isURLB64PayloadChar(b) || isURLSafeBase64Char(b) {
			t.Fatalf("expected non-URL-safe char %q = false", b)
		}
	}

	// hexNibble exact boundaries.
	for _, tc := range []struct {
		b    byte
		want byte
		ok   bool
	}{
		{'0', 0, true}, {'9', 9, true}, {'a', 10, true}, {'f', 15, true}, {'A', 10, true}, {'F', 15, true},
		{'/', 0, false}, {':', 0, false}, {'`', 0, false}, {'g', 0, false}, {'@', 0, false}, {'G', 0, false},
	} {
		got, ok := hexNibble(tc.b)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("hexNibble(%q) = (%d, %v), want (%d, %v)", tc.b, got, ok, tc.want, tc.ok)
		}
	}

	// decodePercentOnce boundaries (no %, truncated %, bad hex, valid uppercase/lowercase hex, mixed).
	if out, changed := decodePercentOnce([]byte("plain")); changed || string(out) != "plain" {
		t.Fatalf("unexpected plain decodePercentOnce: %q changed=%v", out, changed)
	}
	if out, changed := decodePercentOnce([]byte("end%6")); changed || string(out) != "end%6" {
		t.Fatalf("unexpected truncated decodePercentOnce: %q changed=%v", out, changed)
	}
	if out, changed := decodePercentOnce([]byte("bad%zz")); changed || string(out) != "bad%zz" {
		t.Fatalf("unexpected invalid decodePercentOnce: %q changed=%v", out, changed)
	}
	if out, changed := decodePercentOnce([]byte("x%65%79%4A%zz")); !changed || string(out) != "xeyJ%zz" {
		t.Fatalf("unexpected mixed decodePercentOnce: %q changed=%v", out, changed)
	}

	// hasJWTStartAnchor boundary prefixes.
	for _, s := range []string{"eyJabc", "-eyJabc", ".eyJabc", " eyJabc", "AeyJ!eyJ"} {
		if !hasJWTStartAnchor([]byte(s)) {
			t.Fatalf("expected hasJWTStartAnchor(%q) = true", s)
		}
	}
	for _, s := range []string{"", "noanchor", "AeyJ", "0eyJ", "_eyJ"} {
		if hasJWTStartAnchor([]byte(s)) {
			t.Fatalf("expected hasJWTStartAnchor(%q) = false", s)
		}
	}

	// matchesAnchorWithPercentDecode: direct, 1x, 2x, non-match with/without %.
	if !isPossibleLongJWTCandidate([]byte("eyJabc")) {
		t.Fatal("expected direct eyJ match")
	}
	if !isPossibleLongJWTCandidate([]byte("%65yJabc")) {
		t.Fatal("expected single percent-encoded eyJ match")
	}
	if !isPossibleLongJWTCandidate([]byte("%2565yJabc")) {
		t.Fatal("expected double percent-encoded eyJ match")
	}
	for _, neg := range []string{"plain", "bad%zz", "%61bc", "%2561bc"} {
		if isPossibleLongJWTCandidate([]byte(neg)) {
			t.Fatalf("expected non-JWT candidate %q rejected", neg)
		}
	}

	// hasBase64LongSecretAnchor: std + urlsafe, JWT + PEM anchors, all 4 alignments,
	// short runs (<4) skipped, len%4==1 trimmed, urlsafe requires '-' or '_'.
	pemB64 := base64.RawStdEncoding.EncodeToString([]byte("-----BEGIN RSA PRIVATE KEY-----"))
	jwtB64 := base64.RawStdEncoding.EncodeToString([]byte("eyJhbGciOiJSUzI1NiJ9"))
	urlJWTB64 := base64.RawURLEncoding.EncodeToString([]byte("?>? eyJhbGciOiJSUzI1NiJ9"))
	if !strings.ContainsAny(urlJWTB64, "-_") {
		t.Fatalf("expected url-safe base64 fixture to include - or _: %q", urlJWTB64)
	}
	for _, pos := range []string{
		pemB64,
		jwtB64,
		"Q" + jwtB64 + "A", // shift=1 and len%4==1 handling
		"QQ" + jwtB64,      // shift=2
		"QQQ" + jwtB64,     // shift=3
		"!!!" + urlJWTB64,  // URL-safe run with '-' or '_'
		"!" + base64.RawStdEncoding.EncodeToString([]byte("eyJ")), // exact 4-char run
	} {
		if !hasBase64LongSecretAnchor([]byte(pos)) {
			t.Fatalf("expected hasBase64LongSecretAnchor(%q) = true", pos)
		}
	}
	for _, neg := range []string{
		"",
		"abc", // len 3 < 4
		"AAAA",
		base64.RawStdEncoding.EncodeToString([]byte("benign payload text")),
		"abc-def", // url-safe with sep, no secret anchor
	} {
		if hasBase64LongSecretAnchor([]byte(neg)) {
			t.Fatalf("expected hasBase64LongSecretAnchor(%q) = false", neg)
		}
	}

	// canaryPrefixVariants nil vs non-nil.
	if vars := canaryPrefixVariants(nil); vars != nil {
		t.Fatalf("expected nil variants for nil canary, got %v", vars)
	}
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}
	vars := canaryPrefixVariants(canary)
	if len(vars) != 6 {
		t.Fatalf("expected 6 canary prefix variants, got %d", len(vars))
	}

	// forwardHoldTailBytes exact boundaries: empty, canary prefix, PEM prefix/header span,
	// JWT 512/513/65536/65537, base64 512/513/65536/65537, whitespace termination.
	if h, ex := forwardHoldTailBytes(nil, vars); h != 0 || ex {
		t.Fatalf("empty buf: got (%d, %v), want (0, false)", h, ex)
	}
	canaryPrefix := canary.Token()[:8]
	if h, ex := forwardHoldTailBytes([]byte("hello "+canaryPrefix), vars); h != len(canaryPrefix) || ex {
		t.Fatalf("canary prefix: got (%d, %v), want (%d, false)", h, ex, len(canaryPrefix))
	}
	if h, ex := forwardHoldTailBytes([]byte("ok -----BEG"), nil); h != len("-----BEG") || ex {
		t.Fatalf("partial PEM prefix: got (%d, %v), want (%d, false)", h, ex, len("-----BEG"))
	}
	pemOpen := []byte("ok -----BEGIN RSA ")
	if h, ex := forwardHoldTailBytes(pemOpen, nil); h != len("-----BEGIN RSA ") || ex {
		t.Fatalf("open PEM span: got (%d, %v), want (%d, false)", h, ex, len("-----BEGIN RSA "))
	}
	// PEM header already closed with "-----" or newline or > 512 bytes must NOT hold the whole header span.
	pemClosed := []byte("-----BEGIN CERTIFICATE----- ")
	if h, ex := forwardHoldTailBytes(pemClosed, nil); h != 0 || ex {
		t.Fatalf("closed PEM followed by space: got (%d, %v), want (0, false)", h, ex)
	}
	pemNewline := []byte("-----BEGIN RSA\n ")
	if h, ex := forwardHoldTailBytes(pemNewline, nil); h != 0 || ex {
		t.Fatalf("PEM with newline + space: got (%d, %v), want (0, false)", h, ex)
	}
	pemExact512 := []byte("x " + "-----BEGIN " + strings.Repeat("A", forwardScanOverlapByte-len("-----BEGIN ")))
	if h, ex := forwardHoldTailBytes(pemExact512, nil); h != forwardScanOverlapByte || ex {
		t.Fatalf("exact 512 PEM span: got (%d, %v), want (%d, false)", h, ex, forwardScanOverlapByte)
	}
	pemOver512 := []byte("x " + "-----BEGIN " + strings.Repeat("A", forwardScanOverlapByte-len("-----BEGIN ")+1) + " ")
	if h, ex := forwardHoldTailBytes(pemOver512, nil); h != 0 || ex {
		t.Fatalf(">512 PEM span followed by space: got (%d, %v), want (0, false)", h, ex)
	}

	// JWT hold exact boundaries: 512 (normal cap), 513 (>512 held), 65536 (held), 65537 (exceeded!).
	jwt512 := []byte(" " + "eyJ" + strings.Repeat("a", forwardScanOverlapByte-3))
	if h, ex := forwardHoldTailBytes(jwt512, nil); h != forwardScanOverlapByte || ex {
		t.Fatalf("jwt512: got (%d, %v), want (%d, false)", h, ex, forwardScanOverlapByte)
	}
	jwt513 := []byte(" " + "eyJ" + strings.Repeat("a", forwardScanOverlapByte-2))
	if h, ex := forwardHoldTailBytes(jwt513, nil); h != forwardScanOverlapByte+1 || ex {
		t.Fatalf("jwt513: got (%d, %v), want (%d, false)", h, ex, forwardScanOverlapByte+1)
	}
	jwtMax := []byte(" " + "eyJ" + strings.Repeat("a", maxForwardTokenHoldBytes-3))
	if h, ex := forwardHoldTailBytes(jwtMax, nil); h != maxForwardTokenHoldBytes || ex {
		t.Fatalf("jwtMax: got (%d, %v), want (%d, false)", h, ex, maxForwardTokenHoldBytes)
	}
	jwtOver := []byte(" " + "eyJ" + strings.Repeat("a", maxForwardTokenHoldBytes-2))
	if h, ex := forwardHoldTailBytes(jwtOver, nil); h != 0 || !ex {
		t.Fatalf("jwtOver: got (%d, %v), want (0, true)", h, ex)
	}

	// Base64 secret hold exact boundaries: 513 (held), 65536 (held), 65537 (exceeded!).
	b64Prefix := base64.RawStdEncoding.EncodeToString([]byte("eyJhbGciOiJSUzI1NiJ9")) + "+"
	b64513 := []byte(" " + b64Prefix + strings.Repeat("A", forwardScanOverlapByte+1-len(b64Prefix)))
	if h, ex := forwardHoldTailBytes(b64513, nil); h != forwardScanOverlapByte+1 || ex {
		t.Fatalf("b64513: got (%d, %v), want (%d, false)", h, ex, forwardScanOverlapByte+1)
	}
	b64Max := []byte(" " + b64Prefix + strings.Repeat("A", maxForwardTokenHoldBytes-len(b64Prefix)))
	if h, ex := forwardHoldTailBytes(b64Max, nil); h != maxForwardTokenHoldBytes || ex {
		t.Fatalf("b64Max: got (%d, %v), want (%d, false)", h, ex, maxForwardTokenHoldBytes)
	}
	b64Over := []byte(" " + b64Prefix + strings.Repeat("A", maxForwardTokenHoldBytes+1-len(b64Prefix)))
	if h, ex := forwardHoldTailBytes(b64Over, nil); h != 0 || !ex {
		t.Fatalf("b64Over: got (%d, %v), want (0, true)", h, ex)
	}

	// Whitespace stop chars and 512-byte cap on benign non-secret runs.
	for _, ws := range []string{" ", "\t", "\r", "\n"} {
		if h, ex := forwardHoldTailBytes([]byte("abc"+ws+"xy"), nil); h != 2 || ex {
			t.Fatalf("ws=%q: got (%d, %v), want (2, false)", ws, h, ex)
		}
	}
	if h, ex := forwardHoldTailBytes([]byte(strings.Repeat("z", forwardScanOverlapByte+100)), nil); h != forwardScanOverlapByte || ex {
		t.Fatalf("long benign run: got (%d, %v), want (%d, false)", h, ex, forwardScanOverlapByte)
	}

	// updateOverlapTail exact boundary (<= vs >).
	orig := []byte("abcdef")
	if got := updateOverlapTail(orig, 6); string(got) != "abcdef" {
		t.Fatalf("updateOverlapTail exact len: got %q", got)
	}
	if got := updateOverlapTail(orig, 4); string(got) != "cdef" {
		t.Fatalf("updateOverlapTail trimmed: got %q", got)
	}

	// stripForwardControlHeaders strips hop-by-hop and override headers, keeps safe headers.
	hdr := http.Header{
		"Connection":             {"keep-alive"},
		"X-Http-Method-Override": {"DELETE"},
		"Accept-Encoding":        {"gzip"},
		"Content-Type":           {"application/json"},
	}
	stripForwardControlHeaders(hdr)
	if hdr.Get("Connection") != "" || hdr.Get("X-HTTP-Method-Override") != "" || hdr.Get("Accept-Encoding") != "" {
		t.Fatalf("expected control headers stripped, got %+v", hdr)
	}
	if hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("expected safe Content-Type preserved, got %+v", hdr)
	}
}

func TestForwarderHTTPForwardingBoundariesAndBreakerContracts(t *testing.T) {
	t.Parallel()
	canary, err := security.GenerateCanary()
	if err != nil {
		t.Fatal(err)
	}

	var (
		upstreamStatus  atomic.Int32
		upstreamBody    atomic.Value
		upstreamHdr     atomic.Value
		upstreamDelayMs atomic.Int32
		seenMethod      atomic.Value
		seenBodyLen     atomic.Int64
	)
	upstreamStatus.Store(http.StatusOK)
	upstreamBody.Store(`{"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	upstreamHdr.Store("")

	dir, err := os.MkdirTemp("/tmp", "oap-fw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	upstreamSock := filepath.Join(dir, "up.sock")
	upLn, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", upstreamSock)
	if err != nil {
		t.Fatal(err)
	}
	upSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenMethod.Store(r.Method)
			raw, _ := io.ReadAll(r.Body)
			seenBodyLen.Store(int64(len(raw)))
			if d := upstreamDelayMs.Load(); d > 0 {
				select {
				case <-time.After(time.Duration(d) * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			if hv := upstreamHdr.Load().(string); hv != "" {
				w.Header().Set("X-Upstream-Note", hv)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(int(upstreamStatus.Load()))
			_, _ = io.WriteString(w, upstreamBody.Load().(string))
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = upSrv.Shutdown(shutCtx)
		_ = upLn.Close()
	})

	sockPath := filepath.Join(dir, "fw.sock")
	auditPath := filepath.Join(t.TempDir(), "fw-audit.jsonl")
	auditLog, err := security.OpenAuditLog(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	brk, err := NewBreaker(domain.RunModeChore, BreakerConfig{
		MaxSpendUSD: 10.0,
		MaxDuration: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		SocketPath:         sockPath,
		UpstreamSocketPath: upstreamSock,
		Breaker:            brk,
		Canary:             canary,
		AuditLog:           auditLog,
		UpstreamTimeout:    2 * time.Second,
		ProviderKinds: map[string]string{
			"MyAnt":  "anthropic",
			"mygem":  "GEMINI",
			"custom": "openai",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if werr := wait(); werr != nil {
			t.Errorf("forwarder server shutdown error: %v", werr)
		}
	})

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	doReq := func(method, reqPath, tok string, body []byte) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, rerr := http.NewRequestWithContext(context.Background(), method, "http://oap.proxy"+reqPath, rdr)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, derr := client.Do(req)
		if derr != nil {
			t.Fatalf("%s %s failed: %v", method, reqPath, derr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// 1. Unauthorized placeholder returns 401.
	if st, _ := doReq(http.MethodPost, "/openai/v1/chat/completions", "bad-tok", []byte(`{}`)); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad placeholder, got %d", st)
	}

	// 2. Request body size boundary: exact 4 MiB accepted, 4 MiB + 1 -> 413.
	exact4M := bytes.Repeat([]byte("a"), maxForwardBodyBytes)
	if st, _ := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, exact4M); st != http.StatusOK || seenBodyLen.Load() != maxForwardBodyBytes {
		t.Fatalf("expected exact 4 MiB request accepted, status=%d seen=%d", st, seenBodyLen.Load())
	}
	over4M := bytes.Repeat([]byte("a"), maxForwardBodyBytes+1)
	if st, _ := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, over4M); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on 4 MiB + 1 request, got %d", st)
	}

	// 3. Request body containing canary returns 403.
	if st, body := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, []byte(`{"q":"`+canary.Token()+`"}`)); st != http.StatusForbidden || strings.Contains(body, canary.Token()) {
		t.Fatalf("expected 403 value-free canary request block, got %d (%s)", st, body)
	}

	// 4. Empty-body GET on non-billable /models succeeds and does NOT trip spend cap despite zero usage.
	upstreamBody.Store(`{"data":[]}`)
	if st, _ := doReq(http.MethodGet, "/openai/v1/models", DefaultPlaceholderToken, nil); st != http.StatusOK || seenMethod.Load().(string) != http.MethodGet || seenBodyLen.Load() != 0 {
		t.Fatalf("expected 200 on GET /models with zero body, got %d", st)
	}

	// 4b. Empty 200 response body (firstN == 0, firstErr == io.EOF) forwards cleanly under default timeout.
	upstreamBody.Store("")
	if st, body := doReq(http.MethodGet, "/openai/v1/models", DefaultPlaceholderToken, nil); st != http.StatusOK || len(body) != 0 {
		t.Fatalf("expected 200 empty response body, got status=%d len=%d", st, len(body))
	}

	// 5. ProviderKinds mapping parses Anthropic (exact case key) and Gemini (lowercase key) usage.
	upstreamBody.Store(`{"usage":{"input_tokens":11,"output_tokens":7}}`)
	if st, _ := doReq(http.MethodPost, "/MyAnt/v1/messages", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusOK {
		t.Fatalf("expected 200 on MyAnt anthropic route, got %d", st)
	}
	upstreamBody.Store(`{"usageMetadata":{"promptTokenCount":13,"candidatesTokenCount":9}}`)
	if st, _ := doReq(http.MethodPost, "/MYGEM/v1beta/models/g:generateContent", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusOK {
		t.Fatalf("expected 200 on MYGEM gemini route, got %d", st)
	}
	usageDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(usageDeadline) && srv.Usage().InputTokens < 10+11+13 {
		time.Sleep(5 * time.Millisecond)
	}
	u := srv.Usage()
	if u.InputTokens != 10+11+13 || u.OutputTokens != 5+7+9 {
		t.Fatalf("expected combined openai+anthropic+gemini usage (in=34 out=21), got %+v", u)
	}

	// 6. Canary in response header returns 403 canary_leak.
	upstreamBody.Store(`{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	upstreamHdr.Store("leak-" + canary.Token())
	if st, body := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusForbidden || strings.Contains(body, canary.Token()) {
		t.Fatalf("expected 403 blocking canary in response header, got %d (%s)", st, body)
	}
	upstreamHdr.Store("")

	// 7. Canary in initial response chunk returns 403 before headers flush.
	upstreamBody.Store(`{"msg":"` + canary.Token() + `"}`)
	if st, body := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusForbidden || strings.Contains(body, canary.Token()) {
		t.Fatalf("expected 403 blocking canary in initial response chunk, got %d (%s)", st, body)
	}

	// 8. Non-2xx status (500 and 300) with missing usage must NOT trip Chore spend-cap breaker.
	upstreamBody.Store(`{}`)
	for _, stCode := range []int32{300, 500} {
		upstreamStatus.Store(stCode)
		if st, _ := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, []byte(`{}`)); st != int(stCode) {
			t.Fatalf("expected status %d forwarded, got %d", stCode, st)
		}
	}
	upstreamStatus.Store(http.StatusOK)

	// 9. /mcp/ route skips breaker usage accounting (does not trip spend cap on missing LLM usage).
	upstreamBody.Store(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	if st, _ := doReq(http.MethodPost, "/mcp/docs", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusOK {
		t.Fatalf("expected 200 on forwarded /mcp/docs, got %d", st)
	}

	waitForBreakerTrip := func(target *Breaker, label string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			target.mu.Lock()
			tripped := target.tripped
			target.mu.Unlock()
			if tripped {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s breaker deferred trip", label)
	}

	// 10. Billable POST 2xx with missing usage trips spend-cap breaker so next call returns 429.
	upstreamBody.Store(`{"choices":[]}`)
	if st, _ := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusOK {
		t.Fatalf("expected 200 on billable POST with missing usage before trip, got %d", st)
	}
	waitForBreakerTrip(brk, "missing-usage")
	if st, _ := doReq(http.MethodPost, "/openai/v1/chat/completions", DefaultPlaceholderToken, []byte(`{}`)); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after Chore spend-cap breaker tripped on missing usage, got %d", st)
	}

	// 11. Breaker RemainingDuration clamps UpstreamTimeout (with UpstreamTimeout == 0) -> 504,
	// using an injectable clock so breaker duration never expires during setup.
	fixedNow := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	shortBrk, err := NewBreaker(domain.RunModeChore, BreakerConfig{
		MaxSpendUSD: 10.0,
		MaxDuration: 150 * time.Millisecond,
		Now:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	shortSock := filepath.Join(dir, "fw-short.sock")
	shortSrv, err := NewServer(ServerConfig{
		SocketPath:         shortSock,
		UpstreamSocketPath: upstreamSock,
		Breaker:            shortBrk,
		UpstreamTimeout:    0, // exercises reqTimeout <= 0 branch
	})
	if err != nil {
		t.Fatal(err)
	}
	shortWait, err := shortSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = shortSrv.Shutdown(shutCtx)
		_ = shortWait()
	})
	shortClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", shortSock)
			},
		},
	}
	upstreamDelayMs.Store(500)
	tReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	tReq.Header.Set("Authorization", "Bearer "+DefaultPlaceholderToken)
	tResp, tErr := shortClient.Do(tReq)
	if tErr != nil {
		t.Fatalf("timeout test request failed: %v", tErr)
	}
	_, _ = io.Copy(io.Discard, tResp.Body)
	_ = tResp.Body.Close()
	if tResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 when breaker RemainingDuration clamps timeout, got %d", tResp.StatusCode)
	}

	// UpstreamTimeout shorter than breaker RemainingDuration must NOT be expanded to rem.
	longRemBrk, err := NewBreaker(domain.RunModeChore, BreakerConfig{
		MaxDuration: 10 * time.Second,
		Now:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	shortUpSock := filepath.Join(dir, "fw-shortup.sock")
	shortUpSrv, err := NewServer(ServerConfig{
		SocketPath:         shortUpSock,
		UpstreamSocketPath: upstreamSock,
		Breaker:            longRemBrk,
		UpstreamTimeout:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	shortUpWait, err := shortUpSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = shortUpSrv.Shutdown(shutCtx)
		_ = shortUpWait()
	})
	shortUpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", shortUpSock)
			},
		},
	}

	upstreamDelayMs.Store(500)
	upstreamBody.Store(`{"ok":true}`)
	suReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	suReq.Header.Set("Authorization", "Bearer "+DefaultPlaceholderToken)
	suResp, suErr := shortUpClient.Do(suReq)
	if suErr != nil {
		t.Fatalf("short UpstreamTimeout request failed: %v", suErr)
	}
	_, _ = io.Copy(io.Discard, suResp.Body)
	_ = suResp.Body.Close()
	if suResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 when UpstreamTimeout < breaker RemainingDuration, got %d", suResp.StatusCode)
	}
	upstreamDelayMs.Store(0)

	// Malformed usage JSON on 2xx with spend cap trips breaker cleanly.
	parseBrk, err := NewBreaker(domain.RunModeChore, BreakerConfig{
		MaxSpendUSD: 10.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	parseSock := filepath.Join(dir, "fw-parse.sock")
	parseSrv, err := NewServer(ServerConfig{
		SocketPath:         parseSock,
		UpstreamSocketPath: upstreamSock,
		Breaker:            parseBrk,
	})
	if err != nil {
		t.Fatal(err)
	}
	parseWait, err := parseSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = parseSrv.Shutdown(shutCtx)
		_ = parseWait()
	})
	parseClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", parseSock)
			},
		},
	}
	upstreamBody.Store(`{"usage": "not-an-object"`) // invalid JSON
	pReq1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	pReq1.Header.Set("Authorization", "Bearer "+DefaultPlaceholderToken)
	pResp1, err := parseClient.Do(pReq1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, pResp1.Body)
	_ = pResp1.Body.Close()
	if pResp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on malformed usage JSON response before breaker trip, got %d", pResp1.StatusCode)
	}
	waitForBreakerTrip(parseBrk, "malformed-usage")
	pReq2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	pReq2.Header.Set("Authorization", "Bearer "+DefaultPlaceholderToken)
	pResp2, err := parseClient.Do(pReq2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, pResp2.Body)
	_ = pResp2.Body.Close()
	if pResp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after malformed usage JSON tripped spend-cap breaker, got %d", pResp2.StatusCode)
	}

	// Upstream dial failure returns 502 upstream_failed.
	deadSock := filepath.Join(dir, "dead-up.sock")
	deadProxySock := filepath.Join(dir, "fw-dead.sock")
	deadSrv, err := NewServer(ServerConfig{
		SocketPath:         deadProxySock,
		UpstreamSocketPath: deadSock,
	})
	if err != nil {
		t.Fatal(err)
	}
	deadWait, err := deadSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = deadSrv.Shutdown(shutCtx)
		_ = deadWait()
	})
	deadClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", deadProxySock)
			},
		},
	}
	dReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	dReq.Header.Set("Authorization", "Bearer "+DefaultPlaceholderToken)
	dResp, err := deadClient.Do(dReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = dResp.Body.Close()
	if dResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on dead upstream socket, got %d", dResp.StatusCode)
	}

	// Non-EOF initial chunk read error (upstream closes immediately mid-headers/body) returns 502.
	eofLn, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", filepath.Join(dir, "eof.sock"))
	if err != nil {
		t.Fatal(err)
	}
	eofDone := make(chan struct{})
	go func() {
		defer close(eofDone)
		conn, aerr := eofLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
	}()
	t.Cleanup(func() {
		_ = eofLn.Close()
		<-eofDone
	})
	eofProxySock := filepath.Join(dir, "fw-eof.sock")
	eofSrv, err := NewServer(ServerConfig{
		SocketPath:         eofProxySock,
		UpstreamSocketPath: filepath.Join(dir, "eof.sock"),
	})
	if err != nil {
		t.Fatal(err)
	}
	eofWait, err := eofSrv.ListenAndServeInBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = eofSrv.Shutdown(shutCtx)
		_ = eofWait()
	})
	eofClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", eofProxySock)
			},
		},
	}
	eReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://oap.proxy/openai/v1/chat/completions", strings.NewReader(`{}`))
	eReq.Header.Set("Authorization", "Bearer "+DefaultPlaceholderToken)
	eResp, err := eofClient.Do(eReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = eResp.Body.Close()
	if eResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on initial chunk read error, got %d", eResp.StatusCode)
	}
}
