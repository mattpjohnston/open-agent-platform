package security_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func TestAuditLogAppendReadAndFailClosedOnSecrets(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := security.OpenAuditLog(logPath, nil)
	if err != nil {
		t.Fatalf("OpenAuditLog failed: %v", err)
	}

	good := domain.AuditEntry{
		Timestamp:  time.Now().UTC(),
		RunID:      "run-42",
		Actor:      "proxy",
		Action:     "proxy.forward",
		Resource:   "anthropic",
		Outcome:    "allow",
		Provider:   "anthropic",
		Path:       "/v1/messages",
		StatusCode: 200,
	}
	if err := log.Append(good); err != nil {
		t.Fatalf("Append valid entry failed: %v", err)
	}

	// Synthesize an entry carrying a runtime secret; Append must fail closed before writing.
	badToken := "gh" + "p_" + synthChars(t, charsetAlphaNum, 36)
	bad := good
	bad.Detail = "Authorization: Bearer " + badToken
	err = log.Append(bad)
	if !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on Append, got %v", err)
	}
	if strings.Contains(err.Error(), badToken) {
		t.Fatalf("AuditLog Append error leaked secret: %q", err.Error())
	}

	// JSON-escaped payload and valid-key nested KV inside Detail must fail closed before disk write.
	escapedKV := good
	escapedKV.Detail = `{"api_key":"` + synthChars(t, charsetAlphaNum, 32) + `"}`
	if err := log.Append(escapedKV); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for JSON-escaped KV in Detail, got %v", err)
	}

	nestedQuotedKV := good
	nestedQuotedKV.Detail = `invalid token: api_key="` + synthChars(t, charsetAlphaNum, 24) + `"`
	if err := log.Append(nestedQuotedKV); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected for nested quoted KV in Detail, got %v", err)
	}

	entries, err := log.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(entries) != 1 || entries[0].RunID != "run-42" {
		t.Fatalf("unexpected audit entries: %+v", entries)
	}

	// Simulate an out-of-band tampered line containing a secret; ReadAll must fail closed.
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // intentional test tampering of temp log path (2026-12-08)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"timestamp":"2026-12-08T00:00:00Z","actor":"x","action":"y","outcome":"z","detail":"` + badToken + `"}` + "\n")
	_ = f.Close()

	_, err = log.ReadAll()
	if !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected ReadAll to fail closed with ErrSecretDetected on tampered log, got %v", err)
	}
}
