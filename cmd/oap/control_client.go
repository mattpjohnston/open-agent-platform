package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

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

func doControlRequest(ctx context.Context, serverURL, token, method, apiPath string, reqBody, outDest any) error {
	base, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return security.InvalidInputError("server URL must use http or https with host")
	}
	target := strings.TrimRight(base.String(), "/") + apiPath

	var bodyRdr io.Reader
	if reqBody != nil {
		raw, merr := json.Marshal(reqBody)
		if merr != nil {
			return merr
		}
		bodyRdr = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, bodyRdr)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req) //nolint:gosec // user-configured control plane HTTP URL (2026-12-14)
	if err != nil {
		return security.UpstreamFailedError("cannot connect to control server")
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return security.UpstreamFailedError("failed reading control server response")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(rawResp, &errEnv) == nil && errEnv.Error.Code != "" {
			return fmt.Errorf("control server %s: %s", errEnv.Error.Code, errEnv.Error.Message)
		}
		return fmt.Errorf("control server returned HTTP %d", resp.StatusCode)
	}
	if outDest != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, outDest); err != nil {
			return err
		}
	}
	return nil
}
