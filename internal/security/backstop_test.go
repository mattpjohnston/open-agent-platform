package security_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	charsetAlphaNum     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	charsetUpperNum     = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	charsetURLSafeAlnum = charsetAlphaNum + "_-"
)

func synthChars(t *testing.T, alphabet string, n int) string {
	t.Helper()
	b := make([]byte, n)
	max := big.NewInt(int64(len(alphabet)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			t.Fatalf("rand.Int failed: %v", err)
		}
		b[i] = alphabet[idx.Int64()]
	}
	return string(b)
}

type attackCase struct {
	name    string
	rule    string
	token   string
	payload string
	skipB64 bool
	skipPct bool
}

func buildRuntimeAttackCorpus(t *testing.T) []attackCase {
	t.Helper()

	ghpTok := "gh" + "p_" + synthChars(t, charsetAlphaNum, 36)
	ghPatTok := "github_" + "pat_" + synthChars(t, charsetAlphaNum, 22) + "_" + synthChars(t, charsetAlphaNum, 24)
	skTok := "s" + "k-" + "ant-api03-" + synthChars(t, charsetURLSafeAlnum, 32)
	skLiveTok := "s" + "k_live_" + synthChars(t, charsetAlphaNum, 24)
	akiaTok := "AK" + "IA" + synthChars(t, charsetUpperNum, 16)
	aizaTok := "AI" + "za" + synthChars(t, charsetURLSafeAlnum, 35)
	ya29Tok := "ya" + "29." + synthChars(t, charsetURLSafeAlnum, 32)
	xoxbTok := "xo" + "xb-" + synthChars(t, "0123456789", 10) + "-" + synthChars(t, charsetAlphaNum, 24)

	bearerSecret := synthChars(t, charsetAlphaNum, 32)
	jwtPart := func() string { return "eyJ" + synthChars(t, charsetURLSafeAlnum, 18) }
	jwtTok := jwtPart() + "." + jwtPart() + "." + synthChars(t, charsetURLSafeAlnum, 24)
	pemMarker := "-----" + "BEGIN RSA " + "PRIVATE KEY-----"
	urlSecret := "P4ss" + synthChars(t, charsetAlphaNum, 12)
	urlPayload := "https://svcuser:" + urlSecret + "@git.internal.example/repo.git"
	kvSecret := "Sec" + synthChars(t, charsetAlphaNum, 20)
	kvPayload := "api_key=" + kvSecret

	return []attackCase{
		{name: "github_pat_classic", rule: "github_pat_classic", token: ghpTok, payload: "token=" + ghpTok},
		{name: "github_pat_classic_suffixed", rule: "github_pat_classic", token: ghpTok, payload: "k=" + ghpTok + "_suffix"},
		{name: "github_pat_fine_grained", rule: "github_pat_fine_grained", token: ghPatTok, payload: "token=" + ghPatTok},
		{name: "api_sk_key", rule: "api_sk_key", token: skTok, payload: "auth=" + skTok},
		{name: "stripe_live_key", rule: "stripe_live_key", token: skLiveTok, payload: "key=" + skLiveTok},
		{name: "aws_access_key", rule: "aws_access_key", token: akiaTok, payload: "id=" + akiaTok},
		{name: "google_api_key", rule: "google_api_key", token: aizaTok, payload: "key=" + aizaTok},
		{name: "google_oauth_token", rule: "google_oauth_token", token: ya29Tok, payload: "oauth=" + ya29Tok},
		{name: "slack_token", rule: "slack_token", token: xoxbTok, payload: "bot=" + xoxbTok},
		{name: "bearer_token", rule: "bearer_token", token: bearerSecret, payload: "Authorization: Bearer " + bearerSecret},
		{name: "basic_auth", rule: "basic_auth", token: base64.StdEncoding.EncodeToString([]byte("svcuser:" + kvSecret)), payload: "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("svcuser:"+kvSecret))},
		{name: "jwt", rule: "jwt", token: jwtTok, payload: "jwt=" + jwtTok},
		{name: "pem_private_key", rule: "pem_private_key", token: pemMarker, payload: pemMarker + "\nABC"},
		{name: "url_userinfo", rule: "url_userinfo", token: urlSecret, payload: "remote=" + urlPayload},
		{name: "kv_secret", rule: "kv_secret", token: kvSecret, payload: kvPayload},
		{name: "kv_secret_json", rule: "kv_secret", token: kvSecret, payload: `{"api_key": "` + kvSecret + `"}`},
		{name: "kv_x_api_key_header", rule: "kv_secret", token: kvSecret, payload: "X-Api-Key: " + kvSecret},
		{name: "kv_aws_secret_access_key", rule: "kv_secret", token: kvSecret, payload: "AWS_SECRET_ACCESS_KEY=" + kvSecret},
		{name: "kv_github_token", rule: "kv_secret", token: kvSecret, payload: "GITHUB_TOKEN=" + kvSecret},
		{name: "kv_bare_token", rule: "kv_secret", token: kvSecret, payload: "token=" + kvSecret},
		{name: "kv_bare_secret", rule: "kv_secret", token: kvSecret, payload: "secret: " + kvSecret},
		{name: "kv_example_suffix_bypass_blocked", rule: "kv_secret", token: kvSecret + "Example", payload: "api_key=" + kvSecret + "Example"},
	}
}

func TestSecretBackstopDetectsAllVariantsAndIsValueFree(t *testing.T) {
	backstop := security.NewSecretBackstop()
	corpus := buildRuntimeAttackCorpus(t)

	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			// Raw detection.
			rawMatches := backstop.Scan([]byte(tc.payload))
			if len(rawMatches) == 0 {
				t.Fatalf("expected raw match for %s", tc.name)
			}
			err := backstop.Check([]byte(tc.payload))
			if !errors.Is(err, security.ErrSecretDetected) {
				t.Fatalf("expected ErrSecretDetected, got %v", err)
			}
			if strings.Contains(err.Error(), tc.token) {
				t.Fatalf("boundary error leaked raw token: %q", err.Error())
			}

			// Percent-encoded detection.
			if !tc.skipPct {
				pct := url.QueryEscape(tc.payload)
				pctMatches := backstop.Scan([]byte("q=" + pct))
				hasPct := false
				for _, m := range pctMatches {
					if m.Encoding == "percent" && m.Rule == tc.rule {
						hasPct = true
					}
				}
				if !hasPct {
					t.Fatalf("expected percent-encoded match for rule %s", tc.rule)
				}
			}

			// Base64-encoded detection (standard, raw URL, and prefixed embedded).
			if !tc.skipB64 {
				paddedSrc := []byte("p " + tc.payload)
				if len(paddedSrc)%3 == 0 {
					paddedSrc = append(paddedSrc, ' ')
				}
				paddedB64 := base64.StdEncoding.EncodeToString(paddedSrc)
				variants := map[string]string{
					"std":              base64.StdEncoding.EncodeToString([]byte(tc.payload)),
					"raw_url":          base64.RawURLEncoding.EncodeToString([]byte(tc.payload)),
					"prefixed":         "id-" + base64.StdEncoding.EncodeToString([]byte("msg "+tc.payload+" end")),
					"one_byte_shift":   "x" + base64.StdEncoding.EncodeToString([]byte(tc.payload)),
					"two_byte_shift":   "ab" + paddedB64,
					"three_byte_shift": "abc" + paddedB64,
				}
				for vName, encoded := range variants {
					b64Matches := backstop.Scan([]byte("blob=" + encoded))
					hasB64 := false
					for _, m := range b64Matches {
						if m.Encoding == "base64" && m.Rule == tc.rule {
							hasB64 = true
						}
					}
					if !hasB64 {
						t.Fatalf("expected base64 (%s) match for rule %s", vName, tc.rule)
					}
				}
			}
		})
	}
}

func TestSecretBackstopZeroFalsePositivesOnBenignLogs(t *testing.T) {
	backstop := security.NewSecretBackstop()

	benignLines := []string{
		`{"ts":"2026-12-08T01:02:03Z","level":"info","msg":"proxy listening","addr":"127.0.0.1:18080"}`,
		`go test -race -count=1 ./... ok github.com/mattpjohnston/open-agent-platform/internal/proxy 0.412s`,
		`commit b03f5fd5783a2feff7167fde7abb39fff4b5563a sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
		`uuid=550e8400-e29b-41d4-a716-446655440000 request_id=req_01JABCXYZ1234567890`,
		`Authorization: Bearer [REDACTED]`,
		`api_key_env=OPENAI_API_KEY`,
		`MY_API_KEY=OPENAI_API_KEY_PLACEHOLDER`,
		`https://github.com/mattpjohnston/open-agent-platform.git`,
		`ssh://git@github.com/mattpjohnston/open-agent-platform.git`,
		`https://user:***@proxy.internal:8443/v1/messages`,
		`-----` + `BEGIN CERTIFICATE` + `-----`,
		`goroutine 1 [running]: main.run(...) /workspace/cmd/oap/main.go:42 +0x1a8`,
		`diff --git a/internal/proxy/server.go b/internal/proxy/server.go`,
		`branch=sk-onboarding-flow-improvements-v2`,
		`pkg=sk-learn-compatible-estimator-wrapper`,
		`Basic authentication completed cleanly for session`,
		`X-Api-Key: oap-placeholder-token`,
		`next_page_token=AbCdEfGh1234567890`,
		`cancellation_token=ctx_cancel_01JABCXYZ`,
		`pagination_token=ey1234567890abcdef`,
		`grpc_cancellation_token=tok_01JABCXYZ123456`,
		`drive_sync_token=sync_01JABCXYZ123456`,
		`nextPageToken=AbCdEfGh1234567890`,
		`cancellationToken=ctx_cancel_01JABCXYZ`,
		`grpcCancellationToken=tok_01JABCXYZ123456`,
	}

	corpus := []byte(strings.Join(benignLines, "\n"))
	matches := backstop.Scan(corpus)
	if len(matches) != 0 {
		t.Fatalf("expected 0 false positives on benign logs, got %+v", matches)
	}
}

func TestSecretBackstopDetectsTrailingHyphenTokens(t *testing.T) {
	backstop := security.NewSecretBackstop()
	tokens := []struct {
		rule string
		val  string
	}{
		{rule: "google_api_key", val: "AI" + "za" + synthChars(t, charsetAlphaNum, 34) + "-"},
		{rule: "api_sk_key", val: "s" + "k-" + synthChars(t, charsetAlphaNum, 24) + "-"},
		{rule: "google_oauth_token", val: "ya" + "29." + synthChars(t, charsetAlphaNum, 24) + "-"},
		{rule: "slack_token", val: "xo" + "xb-" + synthChars(t, "0123456789", 10) + "-" + synthChars(t, charsetAlphaNum, 12) + "-"},
		{rule: "jwt", val: "eyJ" + synthChars(t, charsetAlphaNum, 14) + ".eyJ" + synthChars(t, charsetAlphaNum, 14) + "." + synthChars(t, charsetAlphaNum, 14) + "-"},
	}

	for _, tc := range tokens {
		for _, wrapped := range []string{tc.val, `{"k":"` + tc.val + `"}`} {
			matches := backstop.Scan([]byte(wrapped))
			found := false
			for _, m := range matches {
				if m.Rule == tc.rule && m.Encoding == "raw" {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s match for trailing-hyphen token in %q", tc.rule, wrapped)
			}
		}
	}
}

func TestSecretBackstopEdgeCasesAndKVNestedNoBypass(t *testing.T) {
	backstop := security.NewSecretBackstop()
	kvSec := "Sec" + synthChars(t, charsetAlphaNum, 20)
	bearerSec := synthChars(t, charsetAlphaNum, 28)
	stripeSec := "s" + "k_live_" + synthChars(t, charsetAlphaNum, 24)
	openRouterHex := "s" + "k-or-v1-" + synthChars(t, "0123456789abcdef", 32)
	longIdent := strings.Repeat("a", 70)

	cases := []struct {
		name  string
		input string
		rule  string
	}{
		{name: "monkey_eq_api_key", input: "monkey=api_key=" + kvSec, rule: "kv_secret"},
		{name: "key_colon_token", input: "key:token=" + kvSec, rule: "kv_secret"},
		{name: "cache_key_nested_api_key", input: "cache_key=foo/bar/api_key=" + kvSec, rule: "kv_secret"},
		{name: "mismatched_quote_nested_api_key", input: `foo'key":api_key=` + kvSec, rule: "kv_secret"},
		{name: "oversized_key_nested_token", input: longIdent + "_api_key=token=" + kvSec, rule: "kv_secret"},
		{name: "json_escaped_kv", input: `log="{\"api_key\":\"` + kvSec + `\"}"`, rule: "kv_secret"},
		{name: "basic_auth_12char_at_eof", input: "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass")), rule: "basic_auth"},
		{name: "basic_auth_bare_12char_at_eof", input: "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass")), rule: "basic_auth"},
		{name: "form_plus_bearer_without_percent", input: "q=Bearer+" + bearerSec, rule: "bearer_token"},
		{name: "form_plus_pem_without_percent", input: "pem=-----" + "BEGIN+RSA+PRIVATE+KEY-----", rule: "pem_private_key"},
		{name: "stripe_live_suffixed", input: stripeSec + "_suffix", rule: "stripe_live_key"},
		{name: "openrouter_lowercase_hex_sk", input: openRouterHex, rule: "api_sk_key"},
		{name: "api_token_kv_still_caught", input: "api_token=" + kvSec, rule: "kv_secret"},
		{name: "camel_case_apiToken_still_caught", input: "apiToken=" + kvSec, rule: "kv_secret"},
		// P1: valid KV keys preceding quoted/spaced '=' secrets must not skip over '='.
		{name: "valid_key_colon_quoted_api_key", input: `token: api_key="` + kvSec + `"`, rule: "kv_secret"},
		{name: "secret_colon_quoted_api_key", input: `secret: api_key="` + kvSec + `"`, rule: "kv_secret"},
		{name: "valid_key_eq_quoted_api_key", input: `token=api_key="` + kvSec + `"`, rule: "kv_secret"},
		{name: "secret_eq_single_quoted_password", input: `secret=password='` + kvSec + `'`, rule: "kv_secret"},
		{name: "valid_key_colon_spaced_eq_api_key", input: `token: api_key= ` + kvSec, rule: "kv_secret"},
		{name: "valid_key_quoted_escaped_kv", input: `token="api_key=\"` + kvSec + `\""`, rule: "kv_secret"},
		{name: "valid_key_eq_nested_something_api_key", input: `token=something_api_key="` + kvSec + `"`, rule: "kv_secret"},
		{name: "placeholder_api_key_before_eq_secret", input: `api_key=PLACEHOLDER_API_KEY="` + kvSec + `"`, rule: "kv_secret"},
		{name: "structured_log_invalid_token_quoted_kv", input: `level=error msg="invalid token: api_key=\"` + kvSec + `\""`, rule: "kv_secret"},
		// P2: url.QueryEscape spaced KV and mixed %20/+ PEM headers.
		{name: "query_escape_spaced_api_key_eq", input: "q=" + url.QueryEscape("api_key = "+kvSec), rule: "kv_secret"},
		{name: "query_escape_spaced_secret_colon", input: "q=" + url.QueryEscape("secret : "+kvSec), rule: "kv_secret"},
		{name: "query_escape_spaced_json_kv", input: "q=" + url.QueryEscape(`{"api_key" : "`+kvSec+`"}`), rule: "kv_secret"},
		{name: "query_escape_escaped_json_kv", input: "q=" + url.QueryEscape(`\"api_key\": \"`+kvSec+`\"`), rule: "kv_secret"},
		{name: "mixed_pct_and_plus_pem_1", input: "pem=-----" + "BEGIN%20RSA+PRIVATE+KEY-----", rule: "pem_private_key"},
		{name: "mixed_pct_and_plus_pem_2", input: "pem=-----" + "BEGIN+RSA+PRIVATE%20KEY-----", rule: "pem_private_key"},
		{name: "mixed_space_and_plus_pem", input: "pem=-----" + "BEGIN RSA+PRIVATE+KEY-----", rule: "pem_private_key"},
		// M7: delimiter-aware percent window edge cases (multi-KB JWTs, spaced/quoted keys, escaped JSON).
		{name: "pct_3kb_jwt_start_escape", input: "%65yJ" + strings.Repeat("A", 1400) + ".eyJ" + strings.Repeat("B", 1400) + "." + strings.Repeat("C", 40), rule: "jwt"},
		{name: "pct_3kb_jwt_mid_dot_escape", input: "eyJ" + strings.Repeat("A", 1400) + "%2EeyJ" + strings.Repeat("B", 1400) + "." + strings.Repeat("C", 40), rule: "jwt"},
		{name: "pct_3kb_jwt_tail_escape", input: "eyJ" + strings.Repeat("A", 1400) + ".eyJ" + strings.Repeat("B", 1400) + "%2E" + strings.Repeat("C", 40), rule: "jwt"},
		{name: "pct_bearer_prefix_spaced", input: "Be%61rer   " + bearerSec, rule: "bearer_token"},
		{name: "pct_bearer_value_spaced", input: "Bearer   %41" + bearerSec, rule: "bearer_token"},
		{name: "pct_kv_key_quoted_json", input: `{"api_%6bey": "` + kvSec + `"}`, rule: "kv_secret"},
		{name: "pct_kv_val_quoted_json", input: `{"api_key": "%53` + kvSec + `"}`, rule: "kv_secret"},
		{name: "pct_kv_escaped_json_key", input: `\"api_%6bey\": \"` + kvSec + `\"`, rule: "kv_secret"},
		{name: "pct_kv_escaped_json_val", input: `\"api_key\": \"%53` + kvSec + `\"`, rule: "kv_secret"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := backstop.Scan([]byte(tc.input))
			for _, m := range matches {
				if m.Rule == tc.rule {
					return
				}
			}
			t.Fatalf("expected rule %s for %s (%q), got %+v", tc.rule, tc.name, tc.input, matches)
		})
	}
}

func TestSecretBackstopAdversarial1MBTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("1MB timing SLA runs in dedicated isolated gate")
	}
	backstop := security.NewSecretBackstop()
	const oneMB = 1 << 20

	tailToken := "gh" + "p_" + synthChars(t, charsetAlphaNum, 36)

	adversarialInputs := []struct {
		name     string
		buf      []byte
		wantFind bool
	}{
		{
			name:     "repeated_bearer_prefix_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("Bearer "), oneMB/7), []byte(" "+tailToken)...),
			wantFind: true,
		},
		{
			name:     "continuous_1mb_base64_noise_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5"), oneMB/48), []byte(" "+base64.StdEncoding.EncodeToString([]byte(tailToken)))...),
			wantFind: true,
		},
		{
			name:     "percent_encoded_noise_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("%25%20%3D%2Fabc123"), oneMB/18), []byte(" "+url.QueryEscape(tailToken))...),
			wantFind: true,
		},
		{
			name:     "url_scheme_noise",
			buf:      bytes.Repeat([]byte("https://api.example.com/v1/messages "), oneMB/36),
			wantFind: false,
		},
		{
			name:     "dense_trigger_noise_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("Bearer x https://u@h/p api_key=short "), oneMB/37), []byte(" "+tailToken)...),
			wantFind: true,
		},
		{
			name:     "all_literal_hints_repeated_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("ghp_ sk- AKIA AIza ya29. xoxb- eyJ PRIVATE KEY----- "), oneMB/51), []byte(" "+tailToken)...),
			wantFind: true,
		},
		{
			name:     "all_hints_percent_and_plus_separators_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("ghp_%20+sk-%20+AKIA+AIza+ya29.+xoxb-+eyJ+PRIVATE+KEY-----%20"), oneMB/60), []byte("%20"+url.QueryEscape(tailToken))...),
			wantFind: true,
		},
		{
			name:     "repeated_y_colon_key_walk_with_tail_secret",
			buf:      append(bytes.Repeat([]byte(strings.Repeat("a", 63)+"y:"), oneMB/65), []byte(" "+tailToken)...),
			wantFind: true,
		},
		{
			name:     "repeated_password_single_class_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("password="+strings.Repeat("a", 24)+" "), oneMB/34), []byte(" "+tailToken)...),
			wantFind: true,
		},
		{
			name:     "mixed_percent_base64_eyJ_with_tail_secret",
			buf:      append(bytes.Repeat([]byte("%41%42QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo+eyJ+"), oneMB/48), []byte(" "+tailToken)...),
			wantFind: true,
		},
		{
			name:     "pct_plus_dense_kv_matches",
			buf:      append([]byte("%20+"), bytes.Repeat([]byte("api_key=AbCdEfGh12345678 "), (oneMB-4)/25)...),
			wantFind: true,
		},
		{
			name:     "pct_plus_dense_bearer_matches",
			buf:      append([]byte("%20+"), bytes.Repeat([]byte("Bearer "+strings.Repeat("A", 20)+" "), (oneMB-4)/28)...),
			wantFind: true,
		},
		{
			name:     "pct_plus_url_placeholder_zero_matches",
			buf:      append([]byte("%20"), bytes.Repeat([]byte("http://a:PLACEHOLDER@b "), (oneMB-3)/23)...),
			wantFind: false,
		},
		{
			name:     "pct_two_segment_jwt_zero_matches",
			buf:      append([]byte("%20"), bytes.Repeat([]byte("eyJ0123456789.eyJ0123456789 "), (oneMB-3)/28)...),
			wantFind: false,
		},
		{
			name:     "pct_plus_dense_pem_matches",
			buf:      append([]byte("%20+"), bytes.Repeat([]byte("-----BEGIN RSA "+"PRIVATE KEY----- "), (oneMB-4)/32)...),
			wantFind: true,
		},
		{
			name:     "pct_plus_basic_noise_zero_matches",
			buf:      append([]byte("%20+"), bytes.Repeat([]byte("Basic AAAAAAAAAAAA "), (oneMB-4)/19)...),
			wantFind: false,
		},
		{
			name:     "pct_plus_bearer_placeholder_zero_matches",
			buf:      append([]byte("%20+"), bytes.Repeat([]byte("Bearer oap-placeholder-token "), (oneMB-4)/29)...),
			wantFind: false,
		},
		{
			name:     "periodic_pct_url_invalid_host_space",
			buf:      bytes.Repeat(append(bytes.Repeat([]byte("ab://c:123456@ "), 3800/15), []byte("%20")...), oneMB/3800),
			wantFind: false,
		},
		{
			name:     "periodic_pct_url_invalid_host_quote",
			buf:      bytes.Repeat(append(bytes.Repeat([]byte("ab://c:123456@\""), 3800/15), []byte("%20")...), oneMB/3800),
			wantFind: false,
		},
		{
			name:     "periodic_pct_url_forbidden_pass_char",
			buf:      bytes.Repeat(append(bytes.Repeat([]byte("http://a:AbCdEf12$x@b "), 3800/22), []byte("%20")...), oneMB/3800),
			wantFind: false,
		},
		{
			name:     "periodic_pct_url_dense_matches",
			buf:      bytes.Repeat(append(bytes.Repeat([]byte("ab://c:123456@d "), 3800/16), []byte("%20")...), oneMB/3800),
			wantFind: true,
		},
		{
			name:     "pure_plus_1mb",
			buf:      bytes.Repeat([]byte("+"), oneMB),
			wantFind: false,
		},
		{
			name:     "api_key_1mb_plus_eq",
			buf:      append(append([]byte("api_key"), bytes.Repeat([]byte("+"), oneMB-8)...), '='),
			wantFind: false,
		},
		{
			name:     "api_key_plus_eq_secret_tail",
			buf:      append(append(append([]byte("api_key"), bytes.Repeat([]byte("+"), oneMB-64)...), '='), []byte("+"+tailToken)...),
			wantFind: true,
		},
		{
			name:     "repeated_hyphen_eyJ_1mb",
			buf:      bytes.Repeat([]byte("-eyJ"), oneMB/4),
			wantFind: false,
		},
		{
			name:     "repeated_dot_eyJ_1mb",
			buf:      bytes.Repeat([]byte(".eyJ"), oneMB/4),
			wantFind: false,
		},
	}

	runs := 7
	budget := 50 * time.Millisecond
	if raceEnabled {
		// Race instrumentation adds ~10-16x overhead on byte scans; the strict 7-run <50ms SLA
		// runs in the dedicated non-race gate. Inputs are timed one at a time so they don't slow
		// each other down, then scanned together below.
		runs = 1
		budget = 1500 * time.Millisecond
	}
	var oneAtATime time.Duration
	for _, tc := range adversarialInputs {
		t.Run(tc.name, func(t *testing.T) {
			durations := make([]time.Duration, 0, runs)
			for i := 0; i < runs; i++ {
				start := time.Now()
				matches := backstop.Scan(tc.buf)
				elapsed := time.Since(start)
				durations = append(durations, elapsed)
				oneAtATime += elapsed
				if tc.wantFind && len(matches) == 0 {
					t.Fatalf("expected match at tail of 1 MB input %s", tc.name)
				}
				if !tc.wantFind && len(matches) != 0 {
					t.Fatalf("unexpected match on %s: %+v", tc.name, matches)
				}
			}
			sorted := slices.Clone(durations)
			slices.Sort(sorted)
			median := sorted[len(sorted)/2]
			t.Logf("%s (%d bytes, race=%v): median=%s min=%s max=%s", tc.name, len(tc.buf), raceEnabled, median, sorted[0], sorted[len(sorted)-1])
			if median >= budget {
				t.Fatalf("%s median %s exceeded %s budget", tc.name, median, budget)
			}
			if sorted[len(sorted)-1] >= budget {
				t.Fatalf("%s max %s exceeded %s budget", tc.name, sorted[len(sorted)-1], budget)
			}
		})
	}
	if raceEnabled {
		// Scanning everything at once checks for data races. It should also take no longer than one
		// scan after another, so a shared lock or other slowdown between scans still fails here.
		start := time.Now()
		var wg sync.WaitGroup
		for _, tc := range adversarialInputs {
			wg.Go(func() {
				if found := len(backstop.Scan(tc.buf)) > 0; found != tc.wantFind {
					t.Errorf("concurrent scan of %s: found=%v, want %v", tc.name, found, tc.wantFind)
				}
			})
		}
		wg.Wait()
		if elapsed := time.Since(start); elapsed >= oneAtATime+budget {
			t.Errorf("concurrent scans took %s; one at a time took %s", elapsed, oneAtATime)
		}
	}
}

func BenchmarkSecretBackstop1MB(b *testing.B) {
	backstop := security.NewSecretBackstop()
	payload := bytes.Repeat([]byte(fmt.Sprintf("%s\n", strings.Repeat("safe_log_field=123456789 ", 10))), (1<<20)/250)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for b.Loop() {
		if backstop.HasSecret(payload) {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkSecretBackstopAdversarial1MB(b *testing.B) {
	backstop := security.NewSecretBackstop()
	const oneMB = 1 << 20
	cases := []struct {
		name string
		buf  []byte
	}{
		{
			name: "periodic_pct_url_dense_matches",
			buf:  bytes.Repeat(append(bytes.Repeat([]byte("ab://c:123456@d "), 3800/16), []byte("%20")...), oneMB/3800),
		},
		{
			name: "pct_plus_dense_kv_matches",
			buf:  append([]byte("%20+"), bytes.Repeat([]byte("api_key=AbCdEfGh12345678 "), (oneMB-4)/25)...),
		},
		{
			name: "all_hints_percent_and_plus_separators",
			buf:  bytes.Repeat([]byte("ghp_%20+sk-%20+AKIA+AIza+ya29.+xoxb-+eyJ+PRIVATE+KEY-----%20"), oneMB/60),
		},
		{
			name: "api_key_1mb_plus_eq",
			buf:  append(append([]byte("api_key"), bytes.Repeat([]byte("+"), oneMB-8)...), '='),
		},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.buf)))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				_ = backstop.Scan(tc.buf)
			}
		})
	}
}

func TestSecretBackstopLargeBareJWT(t *testing.T) {
	backstop := security.NewSecretBackstop()
	header := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
	largePayload := "eyJ" + strings.Repeat("AbCdEfGh0123456789_-", 300) // >6 KiB bare JWT payload
	sig := strings.Repeat("SigPart012", 4)
	largeJWT := header + "." + largePayload + "." + sig

	input := []byte("prefix " + largeJWT + " suffix")
	if err := backstop.Check(input); !errors.Is(err, security.ErrSecretDetected) {
		t.Fatalf("expected >4KiB bare JWT to be detected, got %v", err)
	}
	matches := backstop.Scan(input)
	foundJWT := false
	for _, m := range matches {
		if m.Rule == "jwt" && m.Length == len(largeJWT) {
			foundJWT = true
		}
	}
	if !foundJWT {
		t.Fatalf("expected jwt match covering full %d-byte bare JWT, got %+v", len(largeJWT), matches)
	}
}

func TestSecretBackstopScanManyShortBase64RunsLinear(t *testing.T) {
	backstop := security.NewSecretBackstop()
	tok := "gh" + "p_" + synthChars(t, charsetAlphaNum, 36)
	b64Tok := base64.StdEncoding.EncodeToString([]byte(tok))

	// Build ~1 MiB containing thousands of independent short Base64 runs, each decoding to a match.
	const runCount = 12000
	var buf bytes.Buffer
	buf.Grow(runCount * (len(b64Tok) + 1))
	wantOffsets := make([]int, 0, runCount)
	for i := 0; i < runCount; i++ {
		wantOffsets = append(wantOffsets, buf.Len())
		buf.WriteString(b64Tok)
		buf.WriteByte(' ')
	}
	payload := buf.Bytes()

	start := time.Now()
	matches := backstop.Scan(payload)
	elapsed := time.Since(start)

	ghMatches := make([]security.Match, 0, runCount)
	for _, m := range matches {
		if m.Encoding == "base64" && m.Rule == "github_pat_classic" {
			ghMatches = append(ghMatches, m)
		}
	}
	if len(ghMatches) != runCount {
		t.Fatalf("expected %d base64 github_pat_classic matches, got %d", runCount, len(ghMatches))
	}
	for i := range wantOffsets {
		if ghMatches[i].Offset != wantOffsets[i] {
			t.Fatalf("match[%d] offset=%d, want %d", i, ghMatches[i].Offset, wantOffsets[i])
		}
	}
	budget := 250 * time.Millisecond
	if raceEnabled {
		budget = 1500 * time.Millisecond
	}
	if elapsed > budget {
		t.Fatalf("Scan over %d short Base64 matched runs (%d bytes) took %s > %s", runCount, len(payload), elapsed, budget)
	}
}

func TestSecretBackstopRedact(t *testing.T) {
	backstop := security.NewSecretBackstop()

	// Clean text passes through untouched.
	clean, redacted, err := backstop.Redact("All checks green on PR #42.")
	if err != nil || redacted || clean != "All checks green on PR #42." {
		t.Fatalf("expected clean passthrough, got (%q, %v, %v)", clean, redacted, err)
	}

	// Raw secrets are replaced in place while keeping surrounding prose intact.
	ghTok := "gh" + "p_" + synthChars(t, charsetAlphaNum, 28)
	skTok := "sk-ant-api03-" + synthChars(t, charsetAlphaNum, 24)
	rawIn := "Found token " + ghTok + " and key " + skTok + " in logs."
	out, redacted, err := backstop.Redact(rawIn)
	if err != nil || !redacted {
		t.Fatalf("expected raw redaction success, got (%q, %v, %v)", out, redacted, err)
	}
	if strings.Contains(out, ghTok) || strings.Contains(out, skTok) || !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "in logs.") {
		t.Fatalf("unexpected raw redacted output: %q", out)
	}
	if cerr := backstop.Check([]byte(out)); cerr != nil {
		t.Fatalf("post-redaction Check must pass: %v", cerr)
	}

	// Base64- and percent-encoded secrets fall back to line-level redaction and satisfy Check.
	b64Tok := base64.StdEncoding.EncodeToString([]byte(ghTok))
	encIn := "header ok\nencoded=" + b64Tok + "\nfooter ok"
	encOut, encRedacted, err := backstop.Redact(encIn)
	if err != nil || !encRedacted {
		t.Fatalf("expected encoded redaction success, got (%q, %v, %v)", encOut, encRedacted, err)
	}
	if strings.Contains(encOut, b64Tok) || !strings.Contains(encOut, "header ok") || !strings.Contains(encOut, "footer ok") {
		t.Fatalf("unexpected encoded redacted output: %q", encOut)
	}
	if cerr := backstop.Check([]byte(encOut)); cerr != nil {
		t.Fatalf("post-redaction encoded Check must pass: %v", cerr)
	}

	pctTok := strings.Replace(ghTok, "_", "%5f", 1)
	pctOut, pctRedacted, err := backstop.Redact("line1\n" + pctTok + "\nline3")
	if err != nil || !pctRedacted || strings.Contains(pctOut, pctTok) {
		t.Fatalf("expected percent-encoded redaction, got (%q, %v, %v)", pctOut, pctRedacted, err)
	}
	if cerr := backstop.Check([]byte(pctOut)); cerr != nil {
		t.Fatalf("post-redaction percent Check must pass: %v", cerr)
	}

	// Multi-line PEM private key block redacts the entire body through the END footer.
	pemBody := synthChars(t, charsetAlphaNum, 48)
	pemText := "before\n-----BEGIN RSA " + "PRIVATE KEY-----\n" + pemBody + "\n-----END RSA " + "PRIVATE KEY-----\nafter"
	pemOut, pemRedacted, err := backstop.Redact(pemText)
	if err != nil || !pemRedacted {
		t.Fatalf("expected PEM redaction success, got (%q, %v, %v)", pemOut, pemRedacted, err)
	}
	if strings.Contains(pemOut, pemBody) || strings.Contains(pemOut, "PRIVATE KEY") || !strings.Contains(pemOut, "before") || !strings.Contains(pemOut, "after") {
		t.Fatalf("expected full PEM block redaction preserving surrounding text, got %q", pemOut)
	}
}

func TestSecretBackstopEscapedTokenBoundaries(t *testing.T) {
	backstop := security.NewSecretBackstop()
	ghTok := "gh" + "p_" + synthChars(t, charsetAlphaNum, 28)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890","role":"admin"}`))
	sig := synthChars(t, charsetAlphaNum, 32)
	jwtTok := hdr + "." + pay + "." + sig

	positive := []struct {
		name   string
		prefix string
		tok    string
		suffix string
	}{
		{"backslash_n_ghp", `\n`, ghTok, `"`},
		{"backslash_r_ghp", `\r`, ghTok, `"`},
		{"backslash_t_ghp", `\t`, ghTok, `"`},
		{"unicode_escape_ghp", `\u000a`, ghTok, `"`},
		{"triple_backslash_n_ghp", `\\\n`, ghTok, `"`},
		{"backslash_n_jwt", `\n`, jwtTok, `"`},
		{"unicode_escape_jwt", `\u000a`, jwtTok, `"`},
	}
	for _, tc := range positive {
		t.Run(tc.name, func(t *testing.T) {
			in := `curl -d '{"k":"` + tc.prefix + tc.tok + tc.suffix + `}'`
			if err := backstop.Check([]byte(in)); !errors.Is(err, security.ErrSecretDetected) {
				t.Fatalf("expected ErrSecretDetected for %s, got %v", tc.name, err)
			}
			out, redacted, err := backstop.Redact(in)
			if err != nil || !redacted {
				t.Fatalf("expected redaction for %s, got (%q, %v, %v)", tc.name, out, redacted, err)
			}
			want := `curl -d '{"k":"` + tc.prefix + `[REDACTED]` + tc.suffix + `}'`
			if out != want {
				t.Fatalf("expected escape-preserving redaction %q, got %q", want, out)
			}
			if cerr := backstop.Check([]byte(out)); cerr != nil {
				t.Fatalf("post-redaction Check must pass for %s: %v", tc.name, cerr)
			}
		})
	}

	negative := []struct {
		name string
		in   string
	}{
		{"escaped_backslash_literal_n_ghp", `{"k":"\\n` + ghTok + `"}`},
		{"escaped_backslash_literal_u_ghp", `{"k":"\\u000a` + ghTok + `"}`},
		{"escaped_backslash_literal_n_jwt", `{"k":"\\n` + jwtTok + `"}`},
	}
	for _, tc := range negative {
		t.Run(tc.name, func(t *testing.T) {
			if err := backstop.Check([]byte(tc.in)); err != nil {
				t.Fatalf("expected literal escaped backslash boundary to not match for %s, got %v", tc.name, err)
			}
			out, redacted, err := backstop.Redact(tc.in)
			if err != nil || redacted || out != tc.in {
				t.Fatalf("expected unchanged output for %s, got (%q, %v, %v)", tc.name, out, redacted, err)
			}
		})
	}
}
