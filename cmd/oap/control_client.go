package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const maxControlResponseBytes = 16 << 20

var errControlResponseTooLarge = errors.New("control server response exceeds size limit")

func readOptionalEnvToken(envVar string) (string, error) {
	trimmed := strings.TrimSpace(envVar)
	if trimmed == "" {
		return "", nil
	}
	val := strings.TrimSpace(os.Getenv(trimmed))
	if val == "" {
		return "", security.AuthDeniedError("control API token env var is unset")
	}
	return val, nil
}

func parseKeyValuePairs(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, raw := range items {
		k, v, ok := strings.Cut(raw, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, security.InvalidInputError("label entries must use key=value format")
		}
		out[k] = v
	}
	return out, nil
}

func isValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func parseWorkerTokenEnvs(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, raw := range items {
		workerID, envName, ok := strings.Cut(raw, "=")
		workerID = strings.TrimSpace(workerID)
		envName = strings.TrimSpace(envName)
		if !ok || workerID == "" || envName == "" {
			return nil, security.InvalidInputError("worker-token-env entries must use workerID=ENV_VAR format")
		}
		if _, err := domain.NewWorkerID(workerID); err != nil {
			return nil, security.InvalidInputError("invalid worker id in worker-token-env")
		}
		if !isValidEnvVarName(envName) {
			return nil, security.InvalidInputError("invalid environment variable name in worker-token-env")
		}
		if _, dup := out[workerID]; dup {
			return nil, security.InvalidInputError("duplicate worker id in worker-token-env")
		}
		out[workerID] = envName
	}
	return out, nil
}

func parseWorkerLabels(items []string) (map[string]map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]map[string]string)
	for _, raw := range items {
		workerID, kv, ok := strings.Cut(raw, "=")
		k, v, ok2 := strings.Cut(kv, "=")
		workerID = strings.TrimSpace(workerID)
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || !ok2 || workerID == "" || k == "" || v == "" {
			return nil, security.InvalidInputError("worker label entries must use workerID=key=value format")
		}
		if out[workerID] == nil {
			out[workerID] = make(map[string]string)
		}
		out[workerID][k] = v
	}
	return out, nil
}

func parseControlServerURL(serverURL, token string) (*url.URL, error) {
	base, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, security.InvalidInputError("server URL must use http or https with host")
	}
	if strings.TrimSpace(token) != "" && base.Scheme == "http" && !isLoopbackHostname(base.Hostname()) {
		return nil, security.AuthDeniedError("refusing to send bearer token over non-loopback plain http URL")
	}
	// Strip embedded userinfo so Go's HTTP client never transmits Basic auth credentials from URLs.
	base.User = nil
	base.RawQuery = ""
	base.Fragment = ""
	base.RawPath = ""
	base.Path = strings.TrimRight(base.Path, "/")
	return base, nil
}

func isLoopbackHostname(host string) bool {
	trimmed := strings.TrimSpace(host)
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func doControlRequest(ctx context.Context, serverURL, token, method, apiPath string, reqBody, outDest any) error {
	_, err := doControlRequestWithHeaders(ctx, serverURL, token, method, apiPath, reqBody, outDest)
	return err
}

func doControlRequestWithHeaders(ctx context.Context, serverURL, token, method, apiPath string, reqBody, outDest any) (http.Header, error) {
	base, err := parseControlServerURL(serverURL, token)
	if err != nil {
		return nil, err
	}
	target := strings.TrimRight(base.String(), "/") + apiPath

	var bodyRdr io.Reader
	if reqBody != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		// Avoid 6x HTML-escaping expansion (&, <, >) on application/json API payloads.
		enc.SetEscapeHTML(false)
		if merr := enc.Encode(reqBody); merr != nil {
			return nil, merr
		}
		bodyRdr = bytes.NewReader(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	}

	req, err := http.NewRequestWithContext(ctx, method, target, bodyRdr)
	if err != nil {
		return nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) //nolint:gosec // user-configured control plane HTTP URL (2026-12-14)
	if err != nil {
		return nil, security.UpstreamFailedError("cannot connect to control server")
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxControlResponseBytes+1))
	if err != nil {
		return nil, security.UpstreamFailedError("failed reading control server response")
	}
	if len(rawResp) > maxControlResponseBytes {
		return nil, errControlResponseTooLarge
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(rawResp, &errEnv) == nil && errEnv.Error.Code != "" {
			return nil, mapControlErrorCode(errEnv.Error.Code, resp.StatusCode)
		}
		return nil, fmt.Errorf("control server returned HTTP %d", resp.StatusCode)
	}
	if outDest != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, outDest); err != nil {
			return nil, err
		}
	}
	return resp.Header.Clone(), nil
}

func doControlRawRequest(ctx context.Context, serverURL, token, method, apiPath string) (statusCode int, body []byte, err error) {
	base, err := parseControlServerURL(serverURL, token)
	if err != nil {
		return 0, nil, err
	}
	target := strings.TrimRight(base.String(), "/") + apiPath

	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) //nolint:gosec // user-configured control plane HTTP URL (2026-12-16)
	if err != nil {
		return 0, nil, security.UpstreamFailedError("cannot connect to control server")
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, int64(store.MaxDiffBytes)+1))
	if err != nil {
		return resp.StatusCode, nil, security.UpstreamFailedError("failed reading control server response")
	}
	if len(rawResp) > store.MaxDiffBytes {
		return resp.StatusCode, nil, security.InvalidInputError("control server response exceeds size limit")
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(rawResp, &errEnv) == nil && errEnv.Error.Code != "" {
			return resp.StatusCode, nil, mapControlErrorCode(errEnv.Error.Code, resp.StatusCode)
		}
		return resp.StatusCode, nil, fmt.Errorf("control server returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, rawResp, nil
}

func streamControlEvents(
	ctx context.Context,
	serverURL, token, runID string,
	afterSeq int64,
	onEvent func(domain.Event) error,
) (int64, error) {
	base, err := parseControlServerURL(serverURL, token)
	if err != nil {
		return afterSeq, err
	}
	apiPath := "/api/v1/runs/" + url.PathEscape(runID) + "/events?stream=1&after_seq=" + strconv.FormatInt(afterSeq, 10)
	target := strings.TrimRight(base.String(), "/") + apiPath

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return afterSeq, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) //nolint:gosec // user-configured control plane SSE URL (2026-12-16)
	if err != nil {
		if ctx.Err() != nil {
			return afterSeq, nil
		}
		return afterSeq, security.UpstreamFailedError("cannot connect to control server event stream")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var errEnv struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(rawResp, &errEnv) == nil && errEnv.Error.Code != "" {
			return afterSeq, mapControlErrorCode(errEnv.Error.Code, resp.StatusCode)
		}
		return afterSeq, fmt.Errorf("control server returned HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)

	var (
		eventName string
		dataLines []string
		lastSeq   = afterSeq
	)
	flushBlock := func() error {
		if eventName == "oap-event" && len(dataLines) > 0 {
			var ev domain.Event
			if uerr := json.Unmarshal([]byte(strings.Join(dataLines, "\n")), &ev); uerr == nil {
				if ev.Seq > lastSeq {
					if cbErr := onEvent(ev); cbErr != nil {
						return cbErr
					}
					lastSeq = ev.Seq
				}
			}
		}
		eventName = ""
		dataLines = dataLines[:0]
		return nil
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if ferr := flushBlock(); ferr != nil {
				return lastSeq, ferr
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "event:"); ok {
			eventName = strings.TrimSpace(after)
		} else if after, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimLeft(after, " "))
		}
	}
	if ferr := flushBlock(); ferr != nil {
		return lastSeq, ferr
	}
	if serr := scanner.Err(); serr != nil && !errors.Is(serr, context.Canceled) && ctx.Err() == nil {
		return lastSeq, serr
	}
	return lastSeq, nil
}

func mapControlErrorCode(code string, statusCode int) error {
	switch code {
	case "unauthorized":
		return security.AuthDeniedError("authentication required or denied")
	case "forbidden":
		return security.AuthDeniedError("operation denied for current role")
	case "secret_detected":
		return security.SecretBlockedError("control_plane", "redacted")
	case "path_denied":
		return security.PathDeniedError("path denied by control policy")
	case "spawn_blocked":
		return security.SpawnBlockedError("spawn denied by policy")
	case "mcp_denied":
		return security.MCPDeniedError("mcp request denied by host policy")
	case "webhook_denied":
		return security.WebhookDeniedError("webhook rejected")
	case "gate_blocked":
		return security.GateBlockedError("gate blocked by pacing policy")
	case "not_found":
		return security.InvalidInputError("requested control resource was not found")
	case "invalid_state":
		return security.InvalidInputError("control resource is in an incompatible state")
	case "invalid_input":
		return security.InvalidInputError("control request was rejected")
	default:
		return fmt.Errorf("control server returned HTTP %d", statusCode)
	}
}
