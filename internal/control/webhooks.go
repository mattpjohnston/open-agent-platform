package control

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// VerifyGitHubSignature validates GitHub X-Hub-Signature-256 HMAC-SHA256 headers in constant time.
func VerifyGitHubSignature(secret []byte, sigHeader string, body []byte) error {
	return verifyHMACSHA256Signature(secret, sigHeader, body, true)
}

// VerifyGenericSignature validates X-OAP-Signature-256 HMAC-SHA256 headers in constant time.
func VerifyGenericSignature(secret []byte, sigHeader string, body []byte) error {
	return verifyHMACSHA256Signature(secret, sigHeader, body, false)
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
