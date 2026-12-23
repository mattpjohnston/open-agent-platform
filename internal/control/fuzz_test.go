package control_test

import (
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func FuzzCronAndWebhookParser(f *testing.F) {
	f.Add("*/15 9-17 * 1,6 1-5", "sha256=deadbeef", "1780000000", "deliv-1", []byte(`{"repo":"org/repo"}`))
	f.Add("0 0 29 2 *", "bad", "not-ts", "../bad", []byte{})
	fixedNow := time.Unix(1780000000, 0).UTC()
	f.Fuzz(func(_ *testing.T, cronExpr, sigHeader, tsHeader, delivID string, body []byte) {
		_, _ = domain.ParseCron(cronExpr)
		_, _, _ = domain.ParseWebhookCommand(string(body), "/oap")
		_ = control.VerifyGitHubSignature([]byte("fuzz-secret"), sigHeader, body)
		_, _ = control.GitHubDeliveryKey(delivID)
		_, _ = control.ParseGitHubWebhookPolicy(body, nil)
		_, _ = control.VerifyGenericSignedEnvelope([]byte("fuzz-secret"), sigHeader, tsHeader, delivID, body, fixedNow, 5*time.Minute)
	})
}
