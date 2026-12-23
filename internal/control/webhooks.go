package control

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// VerifyGitHubSignature validates GitHub X-Hub-Signature-256 HMAC-SHA256 headers in constant time.
func VerifyGitHubSignature(secret []byte, sigHeader string, body []byte) error {
	return verifyHMACSHA256Signature(secret, sigHeader, body, true)
}

// GitHubReplayKey derives a bounded replay key strictly from authenticated GitHub webhook payload bytes.
func GitHubReplayKey(body []byte) string {
	sum := sha256.Sum256(body)
	return "gh-" + hex.EncodeToString(sum[:28])
}

// GitHubDeliveryKey derives a bounded deduplication key from a validated X-GitHub-Delivery header.
func GitHubDeliveryKey(deliveryID string) (string, error) {
	cleanID := strings.TrimSpace(deliveryID)
	if cleanID == "" {
		return "", security.WebhookDeniedError("missing webhook delivery id")
	}
	if _, err := domain.NewTriggerID(cleanID); err != nil {
		return "", security.WebhookDeniedError("invalid webhook delivery id")
	}
	sum := sha256.Sum256([]byte(cleanID))
	return "ghd-" + hex.EncodeToString(sum[:28]), nil
}

// VerifyGenericSignedEnvelope validates generic webhook timestamp freshness (X-OAP-Timestamp),
// delivery identifier (X-OAP-Delivery), and HMAC-SHA256 over "<ts>.<deliveryID>.<body>".
func VerifyGenericSignedEnvelope(
	secret []byte,
	sigHeader string,
	tsHeader string,
	deliveryID string,
	body []byte,
	now time.Time,
	maxSkew time.Duration,
) (string, error) {
	cleanTS := strings.TrimSpace(tsHeader)
	cleanID := strings.TrimSpace(deliveryID)
	if cleanTS == "" || cleanID == "" {
		return "", security.WebhookDeniedError("missing webhook timestamp or delivery header")
	}
	if _, err := domain.NewTriggerID(cleanID); err != nil {
		return "", security.WebhookDeniedError("invalid webhook delivery id")
	}
	ts, ok := parseWebhookTimestamp(cleanTS)
	if !ok {
		return "", security.WebhookDeniedError("invalid webhook timestamp header")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if maxSkew <= 0 {
		maxSkew = 5 * time.Minute
	}
	diff := now.Sub(ts)
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return "", security.WebhookDeniedError("webhook timestamp outside freshness window")
	}

	signedPayload := make([]byte, 0, len(cleanTS)+1+len(cleanID)+1+len(body))
	signedPayload = append(signedPayload, cleanTS...)
	signedPayload = append(signedPayload, '.')
	signedPayload = append(signedPayload, cleanID...)
	signedPayload = append(signedPayload, '.')
	signedPayload = append(signedPayload, body...)

	if err := verifyHMACSHA256Signature(secret, sigHeader, signedPayload, false); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(cleanID + "\n" + cleanTS))
	return "gen-" + hex.EncodeToString(sum[:28]), nil
}

func parseWebhookTimestamp(raw string) (time.Time, bool) {
	if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil && unixSec > 0 {
		return time.Unix(unixSec, 0).UTC(), true
	}
	if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
		return parsed.UTC(), true
	}
	return time.Time{}, false
}

func verifyHMACSHA256Signature(secret []byte, sigHeader string, body []byte, requirePrefix bool) error {
	if len(secret) == 0 {
		return security.WebhookDeniedError("webhook secret is not configured")
	}
	trimmed := strings.TrimSpace(sigHeader)
	if trimmed == "" {
		return security.WebhookDeniedError("missing webhook signature")
	}

	hexPart := trimmed
	if strings.HasPrefix(strings.ToLower(trimmed), "sha256=") {
		hexPart = trimmed[len("sha256="):]
	} else if requirePrefix {
		return security.WebhookDeniedError("invalid webhook signature format")
	}

	gotMAC, err := hex.DecodeString(strings.TrimSpace(hexPart))
	if err != nil || len(gotMAC) != sha256.Size {
		return security.WebhookDeniedError("invalid webhook signature")
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	wantMAC := mac.Sum(nil)
	if !hmac.Equal(gotMAC, wantMAC) {
		return security.WebhookDeniedError("webhook signature mismatch")
	}
	return nil
}
