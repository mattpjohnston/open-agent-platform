package control_test

import (
	"testing"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func FuzzCronAndWebhookParser(f *testing.F) {
	f.Add("*/15 9-17 * 1,6 1-5", "sha256=deadbeef", []byte(`{"repo":"org/repo"}`))
	f.Add("0 0 29 2 *", "bad", []byte{})
	f.Fuzz(func(_ *testing.T, cronExpr, sigHeader string, body []byte) {
		_, _ = domain.ParseCron(cronExpr)
		_ = control.VerifyGitHubSignature([]byte("fuzz-secret"), sigHeader, body)
		_ = control.VerifyGenericSignature([]byte("fuzz-secret"), sigHeader, body)
	})
}
