package craft

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const maxRepairFeedbackBytes = 8 * 1024

var (
	ansiEscapeRe   = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	isoTimestampRe = regexp.MustCompile(`\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b`)
	clockTimeRe    = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	durationRe     = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s)\b`)
	tempPathRe     = regexp.MustCompile(`/(?:tmp|var/tmp)/oap-[A-Za-z0-9._/-]+`)
	multiSpaceRe   = regexp.MustCompile(`[ \t]+`)
)

// NormalizeVerifyFailure strips volatile timestamps, durations, ANSI sequences, and
// temporary sandbox paths so identical verification failures yield identical fingerprints.
func NormalizeVerifyFailure(raw string) string {
	s := ansiEscapeRe.ReplaceAllString(raw, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = isoTimestampRe.ReplaceAllString(s, "<TS>")
	s = clockTimeRe.ReplaceAllString(s, "<TIME>")
	s = durationRe.ReplaceAllString(s, "<DUR>")
	s = tempPathRe.ReplaceAllString(s, "<TMP>")

	lines := strings.Split(s, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(multiSpaceRe.ReplaceAllString(ln, " "))
		if ln == "" {
			continue
		}
		cleaned = append(cleaned, ln)
	}
	out := strings.Join(cleaned, "\n")
	if len(out) > maxRepairFeedbackBytes {
		out = out[len(out)-maxRepairFeedbackBytes:]
	}
	return out
}

// ComputeStagnationFingerprint returns sha256(diffSHA256 + "\n" + NormalizeVerifyFailure(rawFailure)).
func ComputeStagnationFingerprint(diffSHA256, rawFailure string) string {
	normalized := NormalizeVerifyFailure(rawFailure)
	sum := sha256.Sum256([]byte(strings.TrimSpace(diffSHA256) + "\n" + normalized))
	return hex.EncodeToString(sum[:])
}

// FormatRepairFeedback produces a concise, secret-redacted verification failure summary
// for the next repair turn. Any Canary match fails closed immediately with ErrCanaryLeak.
func FormatRepairFeedback(verifyCmd string, exitCode int, rawOutput string, backstop *security.SecretBackstop, canary *security.Canary) (feedback string, redacted bool, err error) {
	if canary != nil {
		if cerr := canary.Scan([]byte(rawOutput)); cerr != nil {
			return "", false, cerr
		}
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	lines := strings.Split(strings.ReplaceAll(rawOutput, "\r\n", "\n"), "\n")
	safeLines := make([]string, 0, len(lines))
	for _, ln := range lines {
		if backstop.HasSecret([]byte(ln)) {
			redacted = true
			safeLines = append(safeLines, "[REDACTED: secret pattern detected]")
			continue
		}
		safeLines = append(safeLines, ln)
	}
	body := strings.TrimSpace(strings.Join(safeLines, "\n"))
	if len(body) > maxRepairFeedbackBytes {
		body = "...[truncated]\n" + body[len(body)-maxRepairFeedbackBytes:]
	}
	if body == "" {
		body = "(no verification output captured)"
	}

	msg := fmt.Sprintf(
		"Offline verification failed (command: %s, exit code: %d).\nFix the root cause and ensure verification passes without weakening checks:\n\n%s",
		verifyCmd, exitCode, body,
	)
	if canary != nil {
		if cerr := canary.Scan([]byte(msg)); cerr != nil {
			return "", redacted, cerr
		}
	}
	if backstop.HasSecret([]byte(msg)) {
		redacted = true
		msg = fmt.Sprintf("Offline verification failed (command: %s, exit code: %d). Output redacted due to secret pattern detection.", verifyCmd, exitCode)
	}
	return msg, redacted, nil
}
