package security

import (
	"errors"
	"strings"
	"testing"
)

func FuzzSecretBackstop(f *testing.F) {
	f.Add([]byte("normal build log line with ok status 200"))
	f.Add([]byte("https://user:pass@api.example.com/v1/chat"))
	f.Add([]byte("Authorization: Bearer header_payload_sig"))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n"))
	f.Add([]byte("api_key=runtime_synthetic_value_1234567890"))

	bs := NewSecretBackstop()
	synthGhp := "ghp_" + "AbCdEf0123456789" + "GhIjKlMnOpQrStUvWx"

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		err := bs.Check(data)
		if err != nil && !errors.Is(err, ErrSecretDetected) {
			t.Fatalf("unexpected non-secret error from Check: %v", err)
		}

		// Property: appending a runtime-synthesized GitHub PAT separated by whitespace
		// must always be caught by SecretBackstop.
		augmented := append(append([]byte{}, data...), []byte(" token="+synthGhp+" ")...)
		aerr := bs.Check(augmented)
		if !errors.Is(aerr, ErrSecretDetected) {
			t.Fatalf("failed to detect appended token: err=%v", aerr)
		}
		if strings.Contains(aerr.Error(), synthGhp) {
			t.Fatal("BoundaryError echoed raw secret token")
		}
	})
}
