package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultSignerTimeout   = 5 * time.Second
	maxSignerResponseBytes = 64 << 10
	maxSignBodyBytes       = 4 << 20
)

var signBodySem = make(chan struct{}, 8)

// Signer produces upstream authentication headers on the host for a provider request.
type Signer interface {
	Sign(ctx context.Context, req *http.Request, bodySHA256 string) (http.Header, error)
}

// CommandSigner invokes an out-of-process JSON-over-stdio auth-signer plugin
// implementing domain.PluginProtocol ("oap.plugin.v1").
type CommandSigner struct {
	Command      []string
	Timeout      time.Duration
	ProviderName string
}

type signPluginRequest struct {
	Protocol   string              `json:"protocol"`
	Op         string              `json:"op"`
	Provider   string              `json:"provider"`
	Method     string              `json:"method"`
	URL        string              `json:"url"`
	Headers    map[string][]string `json:"headers,omitempty"`
	BodySHA256 string              `json:"body_sha256,omitempty"`
}

type signPluginResponse struct {
	Protocol string            `json:"protocol"`
	Headers  map[string]string `json:"headers,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// Sign executes the configured plugin command with a bounded timeout and JSON stdio contract.
func (s *CommandSigner) Sign(ctx context.Context, req *http.Request, bodySHA256 string) (http.Header, error) {
	if s == nil || len(s.Command) == 0 || strings.TrimSpace(s.Command[0]) == "" {
		return nil, security.PluginFailedError("signer command is not configured")
	}
	if req == nil || req.URL == nil {
		return nil, security.InvalidInputError("cannot sign nil request")
	}

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = defaultSignerTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	safeHeaders := make(map[string][]string)
	for k, vals := range req.Header {
		if strings.EqualFold(k, "Content-Type") || strings.EqualFold(k, "Accept") {
			safeHeaders[k] = append([]string(nil), vals...)
		}
	}

	payload := signPluginRequest{
		Protocol:   domain.PluginProtocol,
		Op:         "sign_request",
		Provider:   s.ProviderName,
		Method:     req.Method,
		URL:        req.URL.String(),
		Headers:    safeHeaders,
		BodySHA256: bodySHA256,
	}
	inBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, security.PluginFailedError("cannot encode signer request")
	}
	inBytes = append(inBytes, '\n')

	cmd := exec.CommandContext(runCtx, s.Command[0], s.Command[1:]...) //nolint:gosec // intentional host-configured signer plugin command (2026-12-08)
	configureSignerProcessGroup(cmd)
	cmd.Stdin = bytes.NewReader(inBytes)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxSignerResponseBytes + 1}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4 << 10}

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, security.PluginFailedError("signer plugin timed out")
		}
		return nil, security.PluginFailedError("signer plugin exited with error")
	}
	if stdout.Len() > maxSignerResponseBytes {
		return nil, security.PluginFailedError("signer plugin response exceeded size limit")
	}

	var resp signPluginResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return nil, security.PluginFailedError("signer plugin emitted invalid json")
	}
	if resp.Protocol != domain.PluginProtocol {
		return nil, security.PluginFailedError("signer plugin protocol mismatch")
	}
	if strings.TrimSpace(resp.Error) != "" {
		return nil, security.PluginFailedError("signer plugin reported an error")
	}

	out := make(http.Header, len(resp.Headers))
	for k, v := range resp.Headers {
		if !isValidHeaderName(k) || hasForbiddenHeader(k) || hasControlOrCRLF(v) {
			return nil, security.PluginFailedError("signer plugin returned invalid header")
		}
		out.Set(k, v)
	}
	return out, nil
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func hasControlOrCRLF(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' || s[i] == 0 {
			return true
		}
	}
	return false
}

func hasForbiddenHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "proxy-authorization", "cookie":
		return true
	default:
		return false
	}
}

type releaseOnCloseReader struct {
	rc       io.ReadCloser
	mu       sync.Mutex
	detached bool
	release  func()
}

func (r *releaseOnCloseReader) Read(p []byte) (int, error) {
	return r.rc.Read(p)
}

func (r *releaseOnCloseReader) Close() error {
	err := r.rc.Close()
	r.mu.Lock()
	detached := r.detached
	r.mu.Unlock()
	if !detached {
		r.release()
	}
	return err
}

func detachDeferredRelease(rc io.ReadCloser) func() {
	r, ok := rc.(*releaseOnCloseReader)
	if !ok || r == nil {
		return func() {}
	}
	r.mu.Lock()
	r.detached = true
	r.mu.Unlock()
	return r.release
}

func computeAndRewindBodySHA256(ctx context.Context, req *http.Request) (string, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", nil
	}
	select {
	case signBodySem <- struct{}{}:
	case <-ctx.Done():
		return "", security.PluginFailedError("request cancelled before signing body")
	}

	var relOnce sync.Once
	release := func() {
		relOnce.Do(func() { <-signBodySem })
	}

	raw, err := io.ReadAll(io.LimitReader(req.Body, maxSignBodyBytes+1))
	_ = req.Body.Close()
	if err != nil {
		release()
		return "", security.InvalidInputError("cannot read request body for signing")
	}
	if len(raw) > maxSignBodyBytes {
		release()
		return "", security.InvalidInputError("request body exceeds signing size limit")
	}
	req.Body = &releaseOnCloseReader{
		rc:      io.NopCloser(bytes.NewReader(raw)),
		release: release,
	}
	req.ContentLength = int64(len(raw))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
	return sha256Hex(raw), nil
}
