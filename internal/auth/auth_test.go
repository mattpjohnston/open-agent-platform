package auth_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func synthAuthToken(t *testing.T, prefix string) string {
	t.Helper()
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, 24)
	lim := big.NewInt(int64(len(chars)))
	for i := range out {
		n, err := rand.Int(rand.Reader, lim)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = chars[n.Int64()]
	}
	return prefix + string(out)
}

func signJWTWithAlg(t *testing.T, alg, kid string, claims map[string]any, key any) string {
	t.Helper()
	hdrRaw, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT", "kid": kid})
	claimsRaw, _ := json.Marshal(claims)
	input := b64u(hdrRaw) + "." + b64u(claimsRaw)

	var sig []byte
	switch alg {
	case "RS256":
		priv := key.(*rsa.PrivateKey)
		h := sha256.Sum256([]byte(input))
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
	case "ES256":
		priv := key.(*ecdsa.PrivateKey)
		h := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		rb := r.Bytes()
		sb := s.Bytes()
		copy(sig[32-len(rb):32], rb)
		copy(sig[64-len(sb):64], sb)
	case "EdDSA":
		priv := key.(ed25519.PrivateKey)
		sig = ed25519.Sign(priv, []byte(input))
	case "none":
		sig = []byte("unsigned")
	default:
		sig = []byte("bad")
	}
	return input + "." + b64u(sig)
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

var (
	sharedTestRSAOnce sync.Once
	sharedTestRSAKey  *rsa.PrivateKey
	errSharedTestRSA  error
)

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	sharedTestRSAOnce.Do(func() {
		sharedTestRSAKey, errSharedTestRSA = rsa.GenerateKey(rand.Reader, 2048)
	})
	if errSharedTestRSA != nil {
		t.Fatal(errSharedTestRSA)
	}
	return sharedTestRSAKey
}

func TestOIDCVerifierAllAlgorithmsAndRejections(t *testing.T) {
	t.Parallel()
	rsaKey := testRSAKey(t)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // intentionally weak 1024-bit RSA key testing verifier rejection (2026-12-15)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var (
		jwksHits atomic.Int32
		srvURL   string
	)
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   srvURL,
				"jwks_uri": srvURL + "/jwks.json",
			})
		case "/jwks.json":
			jwksHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{
					map[string]any{
						"kty": "RSA",
						"use": "sig",
						"alg": "RS256",
						"kid": "k-rsa",
						"n":   b64u(rsaKey.N.Bytes()),
						"e":   b64u(big.NewInt(int64(rsaKey.E)).Bytes()),
					},
					map[string]any{
						"kty": "RSA",
						"use": "sig",
						"alg": "RS256",
						"kid": "k-weak",
						"n":   b64u(weakRSA.N.Bytes()),
						"e":   b64u(big.NewInt(int64(weakRSA.E)).Bytes()),
					},
					map[string]any{
						"kty": "EC",
						"use": "sig",
						"alg": "ES256",
						"kid": "k-ec",
						"crv": "P-256",
						"x":   b64u(pad32(ecKey.X.Bytes())),
						"y":   b64u(pad32(ecKey.Y.Bytes())),
					},
					map[string]any{
						"kty": "OKP",
						"use": "sig",
						"alg": "EdDSA",
						"kid": "k-ed",
						"crv": "Ed25519",
						"x":   b64u(edPub),
					},
					map[string]any{
						"kty": "RSA",
						"use": "enc",
						"alg": "RS256",
						"kid": "k-enc",
						"n":   b64u(rsaKey.N.Bytes()),
						"e":   b64u(big.NewInt(int64(rsaKey.E)).Bytes()),
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer oidcSrv.Close()
	srvURL = oidcSrv.URL

	fixedNow := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     srvURL,
		Audience:      "oap-control",
		AllowedGroups: []string{"platform-eng"},
		Now:           func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}

	validClaims := func() map[string]any {
		return map[string]any{
			"iss":    srvURL,
			"aud":    []string{"other", "oap-control"},
			"sub":    "alice@example.com",
			"email":  "alice@example.com",
			"groups": []string{"platform-eng"},
			"iat":    fixedNow.Unix() - 10,
			"exp":    fixedNow.Unix() + 300,
		}
	}

	ctx := context.Background()
	for _, tc := range []struct {
		alg string
		kid string
		key any
	}{
		{"RS256", "k-rsa", rsaKey},
		{"ES256", "k-ec", ecKey},
		{"EdDSA", "k-ed", edPriv},
	} {
		tok := signJWTWithAlg(t, tc.alg, tc.kid, validClaims(), tc.key)
		pr, verr := verifier.VerifyToken(ctx, tok)
		if verr != nil || pr.Subject != "alice@example.com" || pr.Issuer != srvURL {
			t.Fatalf("%s valid JWT failed: principal=%+v err=%v", tc.alg, pr, verr)
		}
	}

	// Verify JWKS caching + unknown-kid cooldown prevented repeated JWKS hits on valid checks & unknown kid spam.
	if hits := jwksHits.Load(); hits != 1 {
		t.Fatalf("expected 1 cached JWKS fetch across 3 algorithms, got %d", hits)
	}
	for range 5 {
		tokUnknown := signJWTWithAlg(t, "RS256", "k-missing", validClaims(), rsaKey)
		if _, verr := verifier.VerifyToken(ctx, tokUnknown); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("expected ErrOIDCDenied for missing kid, got %v", verr)
		}
	}
	if hits := jwksHits.Load(); hits != 1 {
		t.Fatalf("expected cooldown to prevent JWKS spam on unknown kid, got %d fetches", hits)
	}

	// Exhaustive negative security checks.
	tampered := signJWTWithAlg(t, "RS256", "k-rsa", validClaims(), rsaKey)
	tampered = tampered[:len(tampered)-4] + "AAAA"
	cases := []struct {
		name string
		tok  string
	}{
		{"alg_none", signJWTWithAlg(t, "none", "k-rsa", validClaims(), nil)},
		{"tampered_sig", tampered},
		{"weak_rsa_1024", signJWTWithAlg(t, "RS256", "k-weak", validClaims(), weakRSA)},
		{"enc_key_use", signJWTWithAlg(t, "RS256", "k-enc", validClaims(), rsaKey)},
		{"alg_confusion", signJWTWithAlg(t, "ES256", "k-rsa", validClaims(), ecKey)},
		{"expired", func() string {
			c := validClaims()
			c["exp"] = fixedNow.Unix() - 120
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"not_before_future", func() string {
			c := validClaims()
			c["nbf"] = fixedNow.Unix() + 180
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"wrong_issuer", func() string {
			c := validClaims()
			c["iss"] = "https://evil.example.com"
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"wrong_audience", func() string {
			c := validClaims()
			c["aud"] = "wrong-aud"
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"wrong_audience_array", func() string {
			c := validClaims()
			c["aud"] = []string{"wrong-aud"}
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"null_exp", func() string {
			c := validClaims()
			c["exp"] = nil
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"disallowed_group", func() string {
			c := validClaims()
			c["groups"] = []string{"guests"}
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
		{"missing_exp", func() string {
			c := validClaims()
			delete(c, "exp")
			return signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)
		}()},
	}
	for _, tc := range cases {
		if _, verr := verifier.VerifyToken(ctx, tc.tok); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("%s expected ErrOIDCDenied, got %v", tc.name, verr)
		}
	}

	if _, nerr := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: "http://oidc.example.com", Audience: "a", AllowAnyAuthenticated: true}); !errors.Is(nerr, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied for non-loopback HTTP OIDC issuer, got %v", nerr)
	}
	if _, zerr := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: srvURL, Audience: "oap-control"}); !errors.Is(zerr, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when AllowedGroups, AllowedSubjects, and AllowAnyAuthenticated are all unset, got %v", zerr)
	}

	// Constructor validation boundaries, subjects allowlist, JWKS TTL expiry, discovery errors, and JWK bounds.
	for _, badCfg := range []auth.OIDCConfig{
		{IssuerURL: "", Audience: "a", AllowAnyAuthenticated: true},
		{IssuerURL: "ftp://issuer.example.com", Audience: "a", AllowAnyAuthenticated: true},
		{IssuerURL: "https://" + synthAuthToken(t, "u_") + "@issuer.example.com", Audience: "a", AllowAnyAuthenticated: true},
		{IssuerURL: srvURL, Audience: "", AllowAnyAuthenticated: true},
		{IssuerURL: srvURL, Audience: "a", JWKSURL: "http://evil.example.com/keys", AllowAnyAuthenticated: true},
		{IssuerURL: srvURL, Audience: "a", ClockSkew: -time.Second, AllowAnyAuthenticated: true},
		{IssuerURL: srvURL, Audience: "a", ClockSkew: 5*time.Minute + time.Second, AllowAnyAuthenticated: true},
		{IssuerURL: srvURL, Audience: "a", JWKSTTL: -time.Second, AllowAnyAuthenticated: true},
	} {
		if _, cerr := auth.NewOIDCVerifier(badCfg); cerr == nil {
			t.Fatalf("expected invalid OIDCConfig %+v to fail", badCfg)
		}
	}

	// Exact boundary ClockSkew=5m, explicit JWKSURL, AllowedSubjects, and TTL expiry refresh.
	curNow := fixedNow
	strictSubV, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:       srvURL,
		Audience:        "oap-control",
		JWKSURL:         srvURL + "/jwks.json",
		AllowedSubjects: []string{"alice@example.com"},
		AllowedGroups:   []string{"platform-eng"},
		ClockSkew:       5 * time.Minute,
		JWKSTTL:         2 * time.Minute,
		Now:             func() time.Time { return curNow },
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier with explicit JWKSURL and 5m skew failed: %v", err)
	}
	// Exact exp + skew equality accepted; exp + skew + 1 rejected.
	skewClaims := validClaims()
	skewClaims["aud"] = "oap-control"
	skewClaims["exp"] = curNow.Unix() - 300
	skewClaims["nbf"] = curNow.Unix() + 300
	skewClaims["iat"] = curNow.Unix() + 300
	if _, verr := strictSubV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa", skewClaims, rsaKey)); verr != nil {
		t.Fatalf("expected exact skew boundary claims to succeed, got %v", verr)
	}
	for _, tweak := range []func(map[string]any){
		func(c map[string]any) { c["exp"] = curNow.Unix() - 301 },
		func(c map[string]any) { c["nbf"] = curNow.Unix() + 301 },
		func(c map[string]any) { c["iat"] = curNow.Unix() + 301 },
		func(c map[string]any) { c["exp"] = -1 },
		func(c map[string]any) { c["exp"] = "not-a-num" },
		func(c map[string]any) { c["nbf"] = "bad" },
		func(c map[string]any) { c["iat"] = "bad" },
		func(c map[string]any) { c["sub"] = "bob@example.com" },
		func(c map[string]any) { c["sub"] = "bob\n" },
		func(c map[string]any) { delete(c, "aud") },
	} {
		c := validClaims()
		tweak(c)
		if _, verr := strictSubV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa", c, rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("expected ErrOIDCDenied for tweaked claims, got %v", verr)
		}
	}

	// Advancing clock past JWKSTTL + cooldown refreshes JWKS again.
	beforeHits := jwksHits.Load()
	curNow = curNow.Add(3 * time.Minute)
	if _, verr := strictSubV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa", validClaims(), rsaKey)); verr != nil {
		t.Fatalf("expected token verification after TTL refresh to pass, got %v", verr)
	}
	if jwksHits.Load() <= beforeHits {
		t.Fatalf("expected JWKS refresh after JWKSTTL expiry")
	}

	// Malformed tokens, nil receiver, crit header, and mismatched sig shapes.
	var nilVerifier *auth.OIDCVerifier
	if _, verr := nilVerifier.VerifyToken(ctx, "a.b.c"); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("nil verifier must fail with ErrOIDCDenied, got %v", verr)
	}
	critHdr := b64u([]byte(`{"alg":"RS256","kid":"k-rsa","crit":["exp"]}`))
	critPay := b64u([]byte(`{"iss":"x"}`))
	for _, badTok := range []string{
		"",
		strings.Repeat("a", 16*1024+1),
		"bad token.b.c",
		"a.b",
		".b.c",
		"a..c",
		"a.b.",
		"???.bbb.ccc",
		b64u([]byte(`{"alg":"RS256"}`)) + ".???.ccc",
		b64u([]byte(`{"alg":"RS256","kid":"k-rsa"}`)) + "." + critPay + ".???",
		b64u([]byte(`not-json`)) + "." + critPay + "." + b64u([]byte("sig")),
		critHdr + "." + critPay + "." + b64u([]byte("sig")),
		b64u([]byte(`{"alg":"RS256"}`)) + "." + critPay + "." + b64u([]byte("sig")),
		b64u([]byte(`{"alg":"EdDSA","kid":"k-ed"}`)) + "." + critPay + "." + b64u([]byte("short")),
		b64u([]byte(`{"alg":"ES256","kid":"k-ec"}`)) + "." + critPay + "." + b64u([]byte("short")),
		b64u([]byte(`{"alg":"ES256","kid":"k-rsa"}`)) + "." + critPay + "." + b64u(make([]byte, 64)),
		b64u([]byte(`{"alg":"RS256","kid":"k-ed"}`)) + "." + critPay + "." + b64u([]byte("sig")),
	} {
		if _, verr := strictSubV.VerifyToken(ctx, badTok); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("expected ErrOIDCDenied for malformed token %q, got %v", badTok, verr)
		}
	}

	// Discovery failure modes: HTTP non-200, malformed JSON, wrong issuer, bad jwks_uri, and trailing slash issuer match.
	if _, herr := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: "http://192.0.2.10/issuer", Audience: "a", AllowAnyAuthenticated: true}); !errors.Is(herr, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied for non-loopback literal IP issuer, got %v", herr)
	}
	noGroupV, err := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: srvURL, Audience: "oap-control", AllowAnyAuthenticated: true, Now: func() time.Time { return curNow }})
	if err != nil {
		t.Fatal(err)
	}
	noGroupClaims := validClaims()
	delete(noGroupClaims, "groups")
	if pr, verr := noGroupV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa", noGroupClaims, rsaKey)); verr != nil || pr.Subject != "alice@example.com" {
		t.Fatalf("expected verifier with AllowAnyAuthenticated to accept token without groups claim, pr=%+v err=%v", pr, verr)
	}

	// Trailing-slash discovery issuer normalization + JWK alg mismatch rejection + exact TTL boundary.
	var tsSrvURL string
	tsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": tsSrvURL + "/", "jwks_uri": tsSrvURL + "/keys"})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{
					map[string]any{"kty": "RSA", "use": "sig", "alg": "PS256", "kid": "k-ps256", "n": b64u(rsaKey.N.Bytes()), "e": b64u(big.NewInt(int64(rsaKey.E)).Bytes())},
					map[string]any{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k-rs-ok", "n": b64u(rsaKey.N.Bytes()), "e": b64u(big.NewInt(int64(rsaKey.E)).Bytes())},
				},
			})
		}
	}))
	tsSrvURL = tsSrv.URL
	tsV, terr := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: tsSrvURL, Audience: "oap-control", AllowAnyAuthenticated: true, Now: func() time.Time { return curNow }})
	if terr != nil {
		tsSrv.Close()
		t.Fatal(terr)
	}
	slashClaims := validClaims()
	slashClaims["iss"] = tsSrvURL
	if _, verr := tsV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rs-ok", slashClaims, rsaKey)); verr != nil {
		tsSrv.Close()
		t.Fatalf("expected discovery issuer with trailing slash to normalize and accept token: %v", verr)
	}
	if _, verr := tsV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-ps256", slashClaims, rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
		tsSrv.Close()
		t.Fatalf("expected ErrOIDCDenied for JWK alg mismatch, got %v", verr)
	}
	tsSrv.Close()

	for _, discMode := range []string{"http_500", "bad_json", "iss_mismatch", "bad_jwks_uri", "bad_jwks_keys"} {
		var mURL string
		mSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if discMode == "http_500" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				switch discMode {
				case "bad_json":
					_, _ = w.Write([]byte("{bad"))
				case "iss_mismatch":
					_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://wrong.example.com", "jwks_uri": mURL + "/keys"})
				case "bad_jwks_uri":
					_ = json.NewEncoder(w).Encode(map[string]any{"issuer": mURL, "jwks_uri": "http://remote.example.com/keys"})
				case "bad_jwks_keys":
					_ = json.NewEncoder(w).Encode(map[string]any{"issuer": mURL, "jwks_uri": mURL + "/keys"})
				}
			case "/keys":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"keys": []any{
						map[string]any{"kty": "RSA", "use": "sig", "kid": ""},
						map[string]any{"kty": "RSA", "use": "sig", "kid": "bad-rsa-e", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{2})},
						map[string]any{"kty": "RSA", "use": "sig", "kid": "bad-rsa-e5", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{1, 0, 0, 0, 1})},
						map[string]any{"kty": "EC", "use": "sig", "kid": "bad-ec-crv", "crv": "P-384"},
						map[string]any{"kty": "EC", "use": "sig", "kid": "bad-ec-pt", "crv": "P-256", "x": b64u(make([]byte, 32)), "y": b64u(make([]byte, 32))},
						map[string]any{"kty": "EC", "use": "sig", "kid": "bad-ec-len", "crv": "P-256", "x": b64u([]byte{1}), "y": b64u([]byte{2})},
						map[string]any{"kty": "OKP", "use": "sig", "kid": "bad-okp-crv", "crv": "Ed448"},
						map[string]any{"kty": "OKP", "use": "sig", "kid": "bad-okp-len", "crv": "Ed25519", "x": b64u([]byte{1, 2, 3})},
					},
				})
			}
		}))
		mURL = mSrv.URL
		badV, verr := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: mURL, Audience: "oap", AllowAnyAuthenticated: true, Now: func() time.Time { return fixedNow }})
		if verr == nil {
			tok := signJWTWithAlg(t, "RS256", "bad-rsa-e", validClaims(), rsaKey)
			if _, verifyErr := badV.VerifyToken(ctx, tok); verifyErr == nil {
				mSrv.Close()
				t.Fatalf("expected discovery mode %s to fail", discMode)
			}
		}
		mSrv.Close()
	}

	// Failing JWKS refresh triggers 10s cooldown so outage does not flood upstream IdP.
	var outageHits atomic.Int32
	outageClock := fixedNow
	outageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outageHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer outageSrv.Close()
	outageV, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             outageSrv.URL,
		Audience:              "oap",
		JWKSURL:               outageSrv.URL + "/keys",
		AllowAnyAuthenticated: true,
		Now:                   func() time.Time { return outageClock },
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		_, _ = outageV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-outage", validClaims(), rsaKey))
	}
	if outageHits.Load() != 1 {
		t.Fatalf("expected failed JWKS refresh to trigger cooldown and limit hits to 1, got %d", outageHits.Load())
	}
	outageClock = outageClock.Add(11 * time.Second)
	_, _ = outageV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-outage", validClaims(), rsaKey))
	if outageHits.Load() != 2 {
		t.Fatalf("expected JWKS retry after 10s cooldown elapsed, got %d hits", outageHits.Load())
	}

	// Localhost case-insensitive HTTP issuer allowed cleanly.
	if _, err := auth.NewOIDCVerifier(auth.OIDCConfig{IssuerURL: "http://LOCALHOST:8080/", Audience: "a", AllowAnyAuthenticated: true}); err != nil {
		t.Fatalf("expected loopback LOCALHOST HTTP issuer to be allowed, got %v", err)
	}
}

func TestGitHubUserAndAppTokenProviders(t *testing.T) {
	t.Parallel()
	appPriv := testRSAKey(t)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(appPriv),
	})

	now := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	var oauthCalls atomic.Int32
	var appCalls atomic.Int32
	initRefresh := synthAuthToken(t, "ghr_")
	rotatedAccess := synthAuthToken(t, "ghu_")
	rotatedRefresh := synthAuthToken(t, "ghr_")
	clientSec := synthAuthToken(t, "csec_")
	instTok := synthAuthToken(t, "ghs_")

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/login/oauth/access_token":
			oauthCalls.Add(1)
			if !strings.Contains(string(body), "refresh_token="+initRefresh) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  rotatedAccess,
				"refresh_token": rotatedRefresh,
				"expires_in":    3600,
			})
		case "/app/installations/77/access_tokens":
			appCalls.Add(1)
			authHdr := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			parts := strings.Split(authHdr, ".")
			if len(parts) != 3 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			if rsa.VerifyPKCS1v15(&appPriv.PublicKey, crypto.SHA256, h[:], sig) != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      instTok,
				"expires_at": now.Add(30 * time.Minute).Format(time.RFC3339),
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	// 1. Delegated user-to-server token refreshes via OAuth refresh_token and caches until expiry.
	userProv, err := auth.NewGitHubUserTokenProvider(auth.GitHubUserTokenConfig{
		ClientID:     "Iv1.client",
		ClientSecret: clientSec,
		RefreshToken: initRefresh,
		OAuthBaseURL: ghSrv.URL,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	tok1, err := userProv.Token(context.Background())
	if err != nil || tok1 != rotatedAccess {
		t.Fatalf("expected rotated ghu token, got %q err=%v", tok1, err)
	}
	tok2, err := userProv.Token(context.Background())
	if err != nil || tok2 != tok1 || oauthCalls.Load() != 1 {
		t.Fatalf("expected cached user token with 1 HTTP call, got tok=%q calls=%d err=%v", tok2, oauthCalls.Load(), err)
	}

	// 2. GitHub App signs RS256 JWT and mints cached installation token.
	appProv, err := auth.NewGitHubAppTokenProvider(auth.GitHubAppConfig{
		AppID:          42,
		InstallationID: 77,
		PrivateKeyPEM:  pemBytes,
		APIBaseURL:     ghSrv.URL,
		Repositories:   []string{"open-agent-platform"},
		Permissions:    map[string]string{"pull_requests": "write"},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	itok1, err := appProv.Token(context.Background())
	if err != nil || itok1 != instTok {
		t.Fatalf("expected installation token, got %q err=%v", itok1, err)
	}
	itok2, err := appProv.Token(context.Background())
	if err != nil || itok2 != itok1 || appCalls.Load() != 1 {
		t.Fatalf("expected cached installation token with 1 HTTP call, got tok=%q calls=%d err=%v", itok2, appCalls.Load(), err)
	}
}

func TestOIDCCanceledCallerDoesNotPoisonJWKSCooldown(t *testing.T) {
	t.Parallel()
	rsaKey := testRSAKey(t)
	jwksStarted := make(chan struct{})
	releaseJWKS := make(chan struct{})
	var jwksOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks.json":
			jwksOnce.Do(func() { close(jwksStarted) })
			<-releaseJWKS
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": "k-live",
					"n":   b64u(rsaKey.N.Bytes()),
					"e":   b64u(big.NewInt(int64(rsaKey.E)).Bytes()),
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 15, 4, 30, 0, 0, time.UTC)
	v, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             srv.URL,
		Audience:              "oap-control",
		JWKSURL:               srv.URL + "/jwks.json",
		AllowAnyAuthenticated: true,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	malCtx, malCancel := context.WithCancel(context.Background())
	badTok := signJWTWithAlg(t, "RS256", "k-rogue", map[string]any{
		"iss": srv.URL,
		"aud": "oap-control",
		"sub": "rogue",
		"iat": now.Unix() - 10,
		"exp": now.Unix() + 60,
	}, rsaKey)

	malDone := make(chan error, 1)
	go func() {
		_, verr := v.VerifyToken(malCtx, badTok)
		malDone <- verr
	}()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseJWKS) }) }
	defer release()
	select {
	case <-jwksStarted:
		malCancel()
		release()
	case verr := <-malDone:
		t.Fatalf("VerifyToken returned before starting JWKS fetch: %v", verr)
	}

	if err := <-malDone; !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied for rogue kid, got %v", err)
	}

	// Legitimate caller with valid kid right after (without waiting cooldown) must succeed cleanly.
	goodTok := signJWTWithAlg(t, "RS256", "k-live", map[string]any{
		"iss": srv.URL,
		"aud": "oap-control",
		"sub": "alice@example.com",
		"iat": now.Unix() - 10,
		"exp": now.Unix() + 60,
	}, rsaKey)
	princ, err := v.VerifyToken(context.Background(), goodTok)
	if err != nil || princ.Subject != "alice@example.com" {
		t.Fatalf("legitimate OIDC verification failed after caller cancel: princ=%+v err=%v", princ, err)
	}
}

func TestGitHubUserTokenOnRefreshAndHangingIdPCooldown(t *testing.T) {
	t.Parallel()
	// 1. OnTokenRefresh receives rotated refresh token before returning access token, and error fails closed.
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "gho_access_1",
			"refresh_token": "rft_rotated_1",
			"expires_in":    3600,
		})
	}))
	defer ghSrv.Close()

	var savedRefresh string
	failProv, err := auth.NewGitHubUserTokenProvider(auth.GitHubUserTokenConfig{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rft_init",
		OAuthBaseURL: ghSrv.URL,
		OnTokenRefresh: func(_, refresh string, _ time.Time) error {
			return errors.New("disk full")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failProv.Token(context.Background()); err == nil {
		t.Fatal("expected OnTokenRefresh error to fail closed before returning access token")
	}

	okProv, err := auth.NewGitHubUserTokenProvider(auth.GitHubUserTokenConfig{
		ClientID:     "cid",
		ClientSecret: "csec",
		RefreshToken: "rft_init",
		OAuthBaseURL: ghSrv.URL,
		OnTokenRefresh: func(_, refresh string, _ time.Time) error {
			savedRefresh = refresh
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := okProv.Token(context.Background())
	if err != nil || tok != "gho_access_1" || savedRefresh != "rft_rotated_1" {
		t.Fatalf("expected rotated refresh callback persistence, got tok=%q saved=%q err=%v", tok, savedRefresh, err)
	}

	// 2. Hanging IdP fetch advancing mock clock >10s refreshes cooldown upon completion so next request hits cooldown immediately.
	rsaKey := testRSAKey(t)
	now := time.Date(2026, 12, 15, 5, 0, 0, 0, time.UTC)
	var jwksCalls atomic.Int32
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jwksCalls.Add(1)
		// Simulate a 15s hang > 10s cooldown before returning HTTP 500.
		now = now.Add(15 * time.Second)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer slowSrv.Close()

	v, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             slowSrv.URL,
		Audience:              "oap",
		JWKSURL:               slowSrv.URL + "/jwks.json",
		AllowAnyAuthenticated: true,
		Now:                   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	jwtTok := signJWTWithAlg(t, "RS256", "k1", map[string]any{
		"iss": slowSrv.URL,
		"aud": "oap",
		"sub": "alice",
		"iat": now.Unix() - 5,
		"exp": now.Unix() + 120,
	}, rsaKey)

	if _, verr := v.VerifyToken(context.Background(), jwtTok); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("expected first failing IdP call to return ErrOIDCDenied, got %v", verr)
	}
	now = now.Add(2 * time.Second)
	if _, verr := v.VerifyToken(context.Background(), jwtTok); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("expected immediate second call within post-finish cooldown to fail denied, got %v", verr)
	}
	if jwksCalls.Load() != 1 {
		t.Fatalf("expected post-finish cooldown to prevent second IdP fetch, got %d calls", jwksCalls.Load())
	}
}

func FuzzOIDCVerifyToken(f *testing.F) {
	f.Add("")
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.sig")
	f.Fuzz(func(_ *testing.T, tok string) {
		v, err := auth.NewOIDCVerifier(auth.OIDCConfig{
			IssuerURL:             "https://issuer.example.com",
			Audience:              "oap",
			JWKSURL:               "https://127.0.0.1:0/jwks",
			AllowAnyAuthenticated: true,
		})
		if err != nil {
			return
		}
		_, _ = v.VerifyToken(context.Background(), tok)
	})
}

func TestOIDCBrowserFlowPKCESessionsAndRevocation(t *testing.T) {
	t.Parallel()
	priv := testRSAKey(t)
	const kid = "k-browser-1"
	nowTime := time.Now().UTC().Truncate(time.Second)
	var mu sync.Mutex
	curTime := nowTime
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	var issuerURL string
	var codeMeta = make(map[string]struct {
		challenge string
		nonce     string
		redirect  string
	})
	var returnBadNonce atomic.Bool

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 issuerURL,
				"jwks_uri":               issuerURL + "/jwks",
				"authorization_endpoint": issuerURL + "/authorize",
				"token_endpoint":         issuerURL + "/token",
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			eBytes := big.NewInt(int64(priv.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   b64u(priv.N.Bytes()),
					"e":   b64u(eBytes),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			code := r.FormValue("code")
			verifierStr := r.FormValue("code_verifier")
			mu.Lock()
			entry, ok := codeMeta[code]
			mu.Unlock()
			if !ok {
				http.Error(w, "bad code", http.StatusBadRequest)
				return
			}
			sum := sha256.Sum256([]byte(verifierStr))
			if b64u(sum[:]) != entry.challenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			nonce := entry.nonce
			if returnBadNonce.Load() {
				nonce = "wrong-nonce"
			}
			idTok := signJWTWithAlg(t, "RS256", kid, map[string]any{
				"iss":    issuerURL,
				"aud":    "oap-ui",
				"sub":    "bob@example.com",
				"email":  "bob@example.com",
				"groups": []string{"ops"},
				"nonce":  nonce,
				"iat":    nowFn().Unix(),
				"exp":    nowFn().Add(5 * time.Minute).Unix(),
			}, priv)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token_type": "Bearer",
				"id_token":   idTok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuerURL = idp.URL

	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     issuerURL,
		Audience:      "oap-ui",
		AllowedGroups: []string{"ops"},
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{IssuerURL: issuerURL, ClientID: "oap-ui", RedirectURL: "http://127.0.0.1:8080/auth/callback"}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput without verifier, got %v", err)
	}
	if _, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{IssuerURL: issuerURL, ClientID: "oap-ui", RedirectURL: "http://127.0.0.1:8080/auth/callback", SessionSecret: []byte("too-short"), Verifier: verifier}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for short session secret, got %v", err)
	}
	if _, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{IssuerURL: issuerURL, ClientID: "oap-ui", RedirectURL: "http://example.com/auth/callback", Verifier: verifier}); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied for non-HTTPS non-loopback redirect URL, got %v", err)
	}

	secretBytes := []byte(synthAuthToken(t, "oap-sess-secret-") + synthAuthToken(t, "pad-"))
	flow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:     issuerURL,
		ClientID:      "oap-ui",
		RedirectURL:   "http://127.0.0.1:9090/auth/callback",
		SessionTTL:    2 * time.Hour,
		SessionSecret: secretBytes,
		Verifier:      verifier,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if flow.SecureCookies() || flow.SessionMaxAgeSeconds() != 7200 || flow.RedirectOrigin() != "http://127.0.0.1:9090" {
		t.Fatalf("unexpected cookie metadata: secure=%v maxAge=%d origin=%q", flow.SecureCookies(), flow.SessionMaxAgeSeconds(), flow.RedirectOrigin())
	}

	ctx := context.Background()
	startFlow := func(code string) (string, string) {
		t.Helper()
		authURL, fc, serr := flow.StartLogin(ctx)
		if serr != nil {
			t.Fatal(serr)
		}
		if _, _, ok := flow.AuthenticateSession(fc); ok {
			t.Fatal("flow cookie must not be accepted as a session cookie")
		}
		parsedAuth, perr := url.Parse(authURL)
		if perr != nil {
			t.Fatal(perr)
		}
		q := parsedAuth.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
			t.Fatalf("unexpected OIDC auth URL parameters: %s", authURL)
		}
		mu.Lock()
		codeMeta[code] = struct {
			challenge string
			nonce     string
			redirect  string
		}{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), redirect: q.Get("redirect_uri")}
		mu.Unlock()
		return q.Get("state"), fc
	}

	state1, flowCookie1 := startFlow("code-bad-nonce")
	if _, _, _, err := flow.CompleteLogin(ctx, "code-bad-nonce", "tampered-state", flowCookie1); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on state mismatch, got %v", err)
	}

	returnBadNonce.Store(true)
	if _, _, _, err := flow.CompleteLogin(ctx, "code-bad-nonce", state1, flowCookie1); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on nonce mismatch, got %v", err)
	}
	returnBadNonce.Store(false)

	// Consumed flow cookie must not be replayable even with valid nonce.
	if _, _, _, err := flow.CompleteLogin(ctx, "code-bad-nonce", state1, flowCookie1); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied when replaying consumed flow cookie, got %v", err)
	}

	state2, flowCookie2 := startFlow("code-valid-1")
	principal, sessCookie, csrfTok, err := flow.CompleteLogin(ctx, "code-valid-1", state2, flowCookie2)
	if err != nil {
		t.Fatalf("CompleteLogin failed: %v", err)
	}
	if principal.Subject != "bob@example.com" || csrfTok == "" || sessCookie == "" {
		t.Fatalf("unexpected session result: principal=%+v csrf=%q", principal, csrfTok)
	}
	if _, _, _, err := flow.CompleteLogin(ctx, "code-valid-1", state2, flowCookie2); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied when replaying succeeded flow cookie, got %v", err)
	}

	gotP, gotCSRF, ok := flow.AuthenticateSession(sessCookie)
	if !ok || gotP.Subject != "bob@example.com" || gotCSRF != csrfTok {
		t.Fatalf("AuthenticateSession failed: ok=%v p=%+v csrf=%q", ok, gotP, gotCSRF)
	}

	// Revoking session cookie must invalidate it immediately.
	if err := flow.RevokeSession(sessCookie); err != nil {
		t.Fatalf("RevokeSession failed: %v", err)
	}
	if _, _, ok := flow.AuthenticateSession(sessCookie); ok {
		t.Fatal("expected revoked session cookie to fail authentication")
	}

	// Second login becomes invalid once SessionTTL expires.
	state3, flowCookie3 := startFlow("code-valid-2")
	_, sess2, _, err := flow.CompleteLogin(ctx, "code-valid-2", state3, flowCookie3)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	curTime = curTime.Add(3 * time.Hour)
	mu.Unlock()
	if _, _, ok := flow.AuthenticateSession(sess2); ok {
		t.Fatal("expected expired session cookie to fail authentication")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func jsonHTTPResponse(status int, payload any) *http.Response {
	raw, _ := json.Marshal(payload)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(string(raw))),
	}
}

func TestOIDCBrowserFlowSecurityHardening(t *testing.T) {
	t.Parallel()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		issuerHTTPS = "https://idp.example.com"
		kid         = "k-ed-hardening"
	)

	var (
		mu            sync.Mutex
		curTime       = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		nonces        = make(map[string]string)
		audOverride   any
		azpOverride   string
		downgrade     atomic.Bool
		blockExchange chan struct{}
		exchangeHit   chan struct{}
	)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	httpClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				if downgrade.Load() {
					httpLoopback := "http://127.0.0.1:8080"
					return jsonHTTPResponse(http.StatusOK, map[string]any{
						"issuer":                 issuerHTTPS,
						"jwks_uri":               httpLoopback + "/jwks",
						"authorization_endpoint": httpLoopback + "/authorize",
						"token_endpoint":         httpLoopback + "/token",
					}), nil
				}
				return jsonHTTPResponse(http.StatusOK, map[string]any{
					"issuer":                 issuerHTTPS,
					"jwks_uri":               issuerHTTPS + "/jwks",
					"authorization_endpoint": issuerHTTPS + "/authorize",
					"token_endpoint":         issuerHTTPS + "/token",
				}), nil
			case "/jwks":
				return jsonHTTPResponse(http.StatusOK, map[string]any{
					"keys": []map[string]any{{
						"kty": "OKP",
						"crv": "Ed25519",
						"use": "sig",
						"alg": "EdDSA",
						"kid": kid,
						"x":   b64u(edPub),
					}},
				}), nil
			case "/token":
				bodyBytes, _ := io.ReadAll(r.Body)
				form, _ := url.ParseQuery(string(bodyBytes))
				code := form.Get("code")
				mu.Lock()
				nonce, knownCode := nonces[code]
				aud := audOverride
				azp := azpOverride
				blk := blockExchange
				hit := exchangeHit
				mu.Unlock()
				if !knownCode {
					return jsonHTTPResponse(http.StatusBadRequest, map[string]string{"error": "invalid_grant"}), nil
				}
				if blk != nil {
					if hit != nil {
						select {
						case hit <- struct{}{}:
						default:
						}
					}
					<-blk
				}
				if aud == nil {
					aud = "oap-browser-client"
				}
				claims := map[string]any{
					"iss":    issuerHTTPS,
					"aud":    aud,
					"sub":    "carol@example.com",
					"groups": []string{"ops"},
					"nonce":  nonce,
					"iat":    nowFn().Unix(),
					"exp":    nowFn().Add(5 * time.Minute).Unix(),
				}
				if azp != "" {
					claims["azp"] = azp
				}
				idTok := signJWTWithAlg(t, "EdDSA", kid, claims, edPriv)
				return jsonHTTPResponse(http.StatusOK, map[string]any{
					"token_type": "Bearer",
					"id_token":   idTok,
				}), nil
			default:
				return jsonHTTPResponse(http.StatusNotFound, map[string]string{"error": "not_found"}), nil
			}
		}),
	}

	// 1. HTTPS issuer must reject HTTP loopback downgrade in discovery endpoints (jwks_uri, authorize, token).
	downgrade.Store(true)
	downVerifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     issuerHTTPS,
		Audience:      "oap-api-audience",
		AllowedGroups: []string{"ops"},
		Client:        httpClient,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	probeTok := signJWTWithAlg(t, "EdDSA", kid, map[string]any{
		"iss": issuerHTTPS, "aud": "oap-api-audience", "sub": "carol@example.com",
		"groups": []string{"ops"}, "iat": nowFn().Unix(), "exp": nowFn().Add(5 * time.Minute).Unix(),
	}, edPriv)
	if _, err := downVerifier.VerifyToken(context.Background(), probeTok); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on HTTP jwks_uri downgrade from HTTPS issuer, got %v", err)
	}
	downFlow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:   issuerHTTPS,
		ClientID:    "oap-browser-client",
		RedirectURL: "https://oap.example.com/auth/callback",
		Verifier:    downVerifier,
		Client:      httpClient,
		Now:         nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := downFlow.StartLogin(context.Background()); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on HTTP authorize/token downgrade from HTTPS issuer, got %v", err)
	}
	downgrade.Store(false)

	// 2. Decoupled API audience ("oap-api-audience") vs browser client ID ("oap-browser-client") + azp enforcement.
	verifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     issuerHTTPS,
		Audience:      "oap-api-audience",
		AllowedGroups: []string{"ops"},
		Client:        httpClient,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	sharedSecret := []byte(synthAuthToken(t, "oap-hard-sec-") + synthAuthToken(t, "pad2-"))
	flow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:     issuerHTTPS,
		ClientID:      "oap-browser-client",
		RedirectURL:   "https://oap.example.com/auth/callback",
		SessionTTL:    2 * time.Hour,
		SessionSecret: sharedSecret,
		Verifier:      verifier,
		Client:        httpClient,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !flow.SecureCookies() || flow.RedirectOrigin() != "https://oap.example.com" {
		t.Fatalf("expected secure HTTPS redirect metadata, got secure=%v origin=%q", flow.SecureCookies(), flow.RedirectOrigin())
	}

	ctx := context.Background()
	runLogin := func(code string) (string, error) {
		authURL, fc, serr := flow.StartLogin(ctx)
		if serr != nil {
			return "", serr
		}
		parsed, _ := url.Parse(authURL)
		q := parsed.Query()
		mu.Lock()
		nonces[code] = q.Get("nonce")
		mu.Unlock()
		_, sess, _, cerr := flow.CompleteLogin(ctx, code, q.Get("state"), fc)
		return sess, cerr
	}

	// Token minted for API audience instead of browser client_id must be rejected.
	mu.Lock()
	audOverride = "oap-api-audience"
	azpOverride = ""
	mu.Unlock()
	if _, err := runLogin("c-wrong-aud"); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied when id_token aud != client_id, got %v", err)
	}

	// Multi-audience token missing azp must be rejected (OIDC Core 3.1.3.7).
	mu.Lock()
	audOverride = []string{"oap-browser-client", "oap-api-audience"}
	azpOverride = ""
	mu.Unlock()
	if _, err := runLogin("c-multi-no-azp"); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on multi-aud id_token without azp, got %v", err)
	}

	// Multi-audience token with wrong azp must be rejected.
	mu.Lock()
	azpOverride = "other-client"
	mu.Unlock()
	if _, err := runLogin("c-multi-wrong-azp"); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on wrong azp, got %v", err)
	}

	// Multi-audience token with matching azp == client_id succeeds.
	mu.Lock()
	azpOverride = "oap-browser-client"
	mu.Unlock()
	earlySess, err := runLogin("c-multi-ok")
	if err != nil {
		t.Fatalf("expected valid multi-aud+azp login to succeed, got %v", err)
	}

	// 3. AuthenticateSession must re-enforce verifier policy (AllowedSubjects / AllowedGroups) on existing cookies.
	strictVerifier, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:       issuerHTTPS,
		Audience:        "oap-api-audience",
		AllowedSubjects: []string{"admin@example.com"},
		Client:          httpClient,
		Now:             nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	strictFlow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:     issuerHTTPS,
		ClientID:      "oap-browser-client",
		RedirectURL:   "https://oap.example.com/auth/callback",
		SessionTTL:    2 * time.Hour,
		SessionSecret: sharedSecret,
		Verifier:      strictVerifier,
		Client:        httpClient,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := strictFlow.AuthenticateSession(earlySess); ok {
		t.Fatal("expected AuthenticateSession to reject sealed cookie whose subject is no longer allowlisted")
	}

	// 4. RevokeSession capacity eviction advances minValidExp watermark so evicted revoked sessions stay denied,
	// while re-revoking an already-revoked/below-watermark session at capacity does NOT evict newer active sessions.
	if err := flow.RevokeSession(earlySess); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	curTime = curTime.Add(time.Minute)
	audOverride = "oap-browser-client"
	azpOverride = ""
	mu.Unlock()
	for i := range 4097 {
		if i == 4096 {
			mu.Lock()
			curTime = curTime.Add(time.Minute)
			mu.Unlock()
		}
		s, lerr := runLogin("c-evict-" + strconv.Itoa(i))
		if lerr != nil {
			t.Fatalf("eviction fill login %d failed: %v", i, lerr)
		}
		if rerr := flow.RevokeSession(s); rerr != nil {
			t.Fatal(rerr)
		}
	}
	if _, _, ok := flow.AuthenticateSession(earlySess); ok {
		t.Fatal("expected evicted revoked session to remain rejected via minValidExp watermark")
	}
	mu.Lock()
	curTime = curTime.Add(5 * time.Minute)
	mu.Unlock()
	freshSess, err := runLogin("c-post-watermark")
	if err != nil {
		t.Fatalf("post-watermark login failed: %v", err)
	}
	// Re-revoking already-below-watermark earlySess must be a no-op and must not advance minValidExp.
	for range 16 {
		if rerr := flow.RevokeSession(earlySess); rerr != nil {
			t.Fatal(rerr)
		}
	}
	if _, _, ok := flow.AuthenticateSession(freshSess); !ok {
		t.Fatal("expected newer session above minValidExp watermark to authenticate")
	}

	// 5. Unauthenticated bogus-code floods (IdP HTTP 400) must NOT advance minFlowExp or deny legitimate logins.
	legitAuthURL, legitFlowCookie, err := flow.StartLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legitParsed, _ := url.Parse(legitAuthURL)
	legitQ := legitParsed.Query()
	mu.Lock()
	nonces["c-legit-after-flood"] = legitQ.Get("nonce")
	curTime = curTime.Add(time.Minute)
	mu.Unlock()
	for range 4150 {
		bogusURL, bogusFC, serr := flow.StartLogin(ctx)
		if serr != nil {
			t.Fatal(serr)
		}
		bq, _ := url.Parse(bogusURL)
		if _, _, _, cerr := flow.CompleteLogin(ctx, "bogus-unauth-code", bq.Query().Get("state"), bogusFC); !errors.Is(cerr, security.ErrOIDCDenied) {
			t.Fatalf("expected ErrOIDCDenied on bogus code, got %v", cerr)
		}
	}
	if _, _, _, err := flow.CompleteLogin(ctx, "c-legit-after-flood", legitQ.Get("state"), legitFlowCookie); err != nil {
		t.Fatalf("expected legitimate in-flight OIDC login to survive bogus-code flood, got %v", err)
	}

	// 6. Concurrent duplicate callbacks on the same flow cookie must be rejected while first exchange is in flight.
	concAuthURL, concFC, err := flow.StartLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	concParsed, _ := url.Parse(concAuthURL)
	concQ := concParsed.Query()
	blk := make(chan struct{})
	hit := make(chan struct{}, 1)
	mu.Lock()
	nonces["c-conc"] = concQ.Get("nonce")
	blockExchange = blk
	exchangeHit = hit
	mu.Unlock()
	firstDone := make(chan error, 1)
	go func() {
		_, _, _, cerr := flow.CompleteLogin(ctx, "c-conc", concQ.Get("state"), concFC)
		firstDone <- cerr
	}()
	<-hit
	if _, _, _, cerr := flow.CompleteLogin(ctx, "c-conc", concQ.Get("state"), concFC); !errors.Is(cerr, security.ErrOIDCDenied) {
		close(blk)
		t.Fatalf("expected concurrent duplicate callback to fail with ErrOIDCDenied, got %v", cerr)
	}
	close(blk)
	mu.Lock()
	blockExchange = nil
	exchangeHit = nil
	mu.Unlock()
	if cerr := <-firstDone; cerr != nil {
		t.Fatalf("expected primary callback to succeed, got %v", cerr)
	}
}

func TestOIDCViewerVsOperatorRBACAndSessionDemotion(t *testing.T) {
	t.Parallel()
	key := testRSAKey(t)
	pubJWK := map[string]any{
		"kty": "RSA",
		"kid": "k-rbac",
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
	fixedNow := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	var (
		mu      sync.Mutex
		nonces  = map[string]string{}
		codeSub = map[string]string{}
		codeGrp = map[string][]string{}
	)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"jwks_uri":               srv.URL + "/jwks",
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{pubJWK}})
		case "/token":
			_ = r.ParseForm()
			code := r.FormValue("code")
			mu.Lock()
			nonce := nonces[code]
			sub := codeSub[code]
			groups := append([]string(nil), codeGrp[code]...)
			mu.Unlock()
			idTok := signJWTWithAlg(t, "RS256", "k-rbac", map[string]any{
				"iss":    srv.URL,
				"sub":    sub,
				"aud":    "oap-ui",
				"nonce":  nonce,
				"groups": groups,
				"iat":    fixedNow.Unix(),
				"exp":    fixedNow.Add(time.Hour).Unix(),
			}, key)
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": idTok})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// AllowAnyAuthenticated + viewer lists must fail closed.
	if _, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             srv.URL,
		Audience:              "oap-api",
		ViewerGroups:          []string{"viewers"},
		AllowAnyAuthenticated: true,
		Now:                   nowFn,
	}); !errors.Is(err, security.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput combining AllowAnyAuthenticated with viewer role lists, got %v", err)
	}

	// Viewer-only config accepts listed viewer and rejects unlisted user (never grants operator).
	viewerOnlyV, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:      srv.URL,
		Audience:       "oap-api",
		ViewerGroups:   []string{"viewers"},
		ViewerSubjects: []string{"auditor@example.com"},
		Now:            nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	makeTok := func(sub string, groups []string) string {
		return signJWTWithAlg(t, "RS256", "k-rbac", map[string]any{
			"iss":    srv.URL,
			"sub":    sub,
			"aud":    "oap-api",
			"groups": groups,
			"iat":    fixedNow.Unix(),
			"exp":    fixedNow.Add(time.Hour).Unix(),
		}, key)
	}
	ctx := context.Background()
	p, err := viewerOnlyV.VerifyToken(ctx, makeTok("bob@example.com", []string{"viewers"}))
	if err != nil || p.Role != domain.PrincipalRoleViewer {
		t.Fatalf("expected viewer role for viewer group member, got role=%q err=%v", p.Role, err)
	}
	p2, err := viewerOnlyV.VerifyToken(ctx, makeTok("auditor@example.com", nil))
	if err != nil || p2.Role != domain.PrincipalRoleViewer {
		t.Fatalf("expected viewer role for viewer subject, got role=%q err=%v", p2.Role, err)
	}
	if _, err := viewerOnlyV.VerifyToken(ctx, makeTok("stranger@example.com", []string{"other"})); !errors.Is(err, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied for unlisted user on viewer-only verifier, got %v", err)
	}

	// Combined operator + viewer verifier: dual-member gets operator precedence.
	combinedV, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:     srv.URL,
		Audience:      "oap-api",
		AllowedGroups: []string{"operators"},
		ViewerGroups:  []string{"viewers"},
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	opP, err := combinedV.VerifyToken(ctx, makeTok("alice@example.com", []string{"operators"}))
	if err != nil || opP.Role != domain.PrincipalRoleOperator {
		t.Fatalf("expected operator role, got %q err=%v", opP.Role, err)
	}
	dualP, err := combinedV.VerifyToken(ctx, makeTok("lead@example.com", []string{"viewers", "operators"}))
	if err != nil || dualP.Role != domain.PrincipalRoleOperator {
		t.Fatalf("expected operator precedence for dual member, got %q err=%v", dualP.Role, err)
	}
	vwP, err := combinedV.VerifyToken(ctx, makeTok("bob@example.com", []string{"viewers"}))
	if err != nil || vwP.Role != domain.PrincipalRoleViewer {
		t.Fatalf("expected viewer role, got %q err=%v", vwP.Role, err)
	}

	// Browser cookie minted as operator must demote immediately when verifier policy changes.
	sharedSecret := bytes.Repeat([]byte{0x5a}, 32)
	opFlow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:     srv.URL,
		ClientID:      "oap-ui",
		RedirectURL:   "http://127.0.0.1:8080/auth/callback",
		SessionSecret: sharedSecret,
		Verifier:      combinedV,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	authURL, fc, err := opFlow.StartLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(authURL)
	q := parsed.Query()
	mu.Lock()
	nonces["c-demote"] = q.Get("nonce")
	codeSub["c-demote"] = "lead@example.com"
	codeGrp["c-demote"] = []string{"operators", "viewers"}
	mu.Unlock()
	loginP, sessCookie, _, err := opFlow.CompleteLogin(ctx, "c-demote", q.Get("state"), fc)
	if err != nil || loginP.Role != domain.PrincipalRoleOperator {
		t.Fatalf("expected operator login, got role=%q err=%v", loginP.Role, err)
	}

	demotedFlow, err := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
		IssuerURL:     srv.URL,
		ClientID:      "oap-ui",
		RedirectURL:   "http://127.0.0.1:8080/auth/callback",
		SessionSecret: sharedSecret,
		Verifier:      viewerOnlyV,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	demotedP, _, ok := demotedFlow.AuthenticateSession(sessCookie)
	if !ok || demotedP.Role != domain.PrincipalRoleViewer {
		t.Fatalf("expected existing cookie to demote immediately to viewer, got ok=%v role=%q", ok, demotedP.Role)
	}
	logoutP, _, ok := demotedFlow.AuthenticateSessionForLogout(sessCookie)
	if !ok || logoutP.Role != domain.PrincipalRoleViewer {
		t.Fatalf("expected logout auth to reflect demoted viewer role, got ok=%v role=%q", ok, logoutP.Role)
	}
}

func TestOIDCVerifierBoundaryContractsAndJWKValidation(t *testing.T) {
	t.Parallel()
	rsaKey := testRSAKey(t)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // intentionally weak 1024-bit RSA key for verifier boundary test (2026-12-23)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Trailing-slash IssuerURL and JWKSURL must be preserved verbatim (not stripped),
	// and malformed duplicate-kid JWKs must NEVER overwrite an already-valid key.
	var jwksHits atomic.Int32
	var metadataPadBytes atomic.Int64
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks/":
			jwksHits.Add(1)
			payload := map[string]any{
				"keys": []any{
					// Valid RSA key with empty alg (tests signature key-type checks directly).
					map[string]any{
						"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg",
						"n": b64u(rsaKey.N.Bytes()),
						"e": b64u(big.NewInt(int64(rsaKey.E)).Bytes()),
					},
					// Valid EC key with empty alg.
					map[string]any{
						"kty": "EC", "use": "sig", "crv": "P-256", "kid": "k-ec-noalg",
						"x": b64u(pad32(ecKey.X.Bytes())),
						"y": b64u(pad32(ecKey.Y.Bytes())),
					},
					// Valid Ed25519 key with empty alg.
					map[string]any{
						"kty": "OKP", "use": "sig", "crv": "Ed25519", "kid": "k-ed-noalg",
						"x": b64u(edPub),
					},
					// Malformed RSA duplicates reusing "k-rsa-noalg" must be ignored (not clobber!).
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": "???", "e": b64u([]byte{1, 0, 1})},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": "", "e": b64u([]byte{1, 0, 1})},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(rsaKey.N.Bytes()), "e": "???"},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(rsaKey.N.Bytes()), "e": ""},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{1, 0, 0, 0, 1})},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(weakRSA.N.Bytes()), "e": b64u(big.NewInt(int64(weakRSA.E)).Bytes())},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{1})},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{2})},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-noalg", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{4})},
					// Valid small odd exponent e=3 and 4-byte odd exponent (accepted by parseRSAJWK).
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-e3", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{3})},
					map[string]any{"kty": "RSA", "use": "sig", "kid": "k-rsa-e4", "n": b64u(rsaKey.N.Bytes()), "e": b64u([]byte{0x01, 0x00, 0x00, 0x01})},
					// Malformed P-256 duplicates reusing "k-ec-noalg" must be ignored (not clobber!).
					map[string]any{"kty": "EC", "use": "sig", "crv": "P-256", "kid": "k-ec-noalg", "x": "???", "y": b64u(pad32(ecKey.Y.Bytes()))},
					map[string]any{"kty": "EC", "use": "sig", "crv": "P-256", "kid": "k-ec-noalg", "x": b64u([]byte{1}), "y": b64u(pad32(ecKey.Y.Bytes()))},
					map[string]any{"kty": "EC", "use": "sig", "crv": "P-256", "kid": "k-ec-noalg", "x": b64u(pad32(ecKey.X.Bytes())), "y": "???"},
					map[string]any{"kty": "EC", "use": "sig", "crv": "P-256", "kid": "k-ec-noalg", "x": b64u(pad32(ecKey.X.Bytes())), "y": b64u([]byte{1})},
					map[string]any{"kty": "EC", "use": "sig", "crv": "P-256", "kid": "k-ec-noalg", "x": b64u(make([]byte, 32)), "y": b64u(make([]byte, 32))},
				},
			}
			raw, _ := json.Marshal(payload)
			if pad := metadataPadBytes.Load(); pad > 0 {
				need := int(pad) - len(raw)
				if need > 0 {
					raw = append(raw, bytes.Repeat([]byte(" "), need)...)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	curNow := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	customClient := &http.Client{Transport: srv.Client().Transport} // Timeout == 0 gets default timeout
	v, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             srvURL + "/",
		JWKSURL:               srvURL + "/jwks/",
		Audience:              "oap-control",
		AllowAnyAuthenticated: true,
		JWKSTTL:               2 * time.Minute,
		Client:                customClient,
		Now:                   func() time.Time { return curNow },
	})
	if err != nil {
		t.Fatalf("NewOIDCVerifier trailing-slash failed: %v", err)
	}
	baseClaims := func() map[string]any {
		return map[string]any{
			"iss": srvURL + "/",
			"aud": "oap-control",
			"sub": "alice@example.com",
			"iat": curNow.Unix() - 5,
			"exp": curNow.Unix() + 60,
		}
	}

	// Pre-canceled context returns ErrOIDCDenied before hitting JWKS.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, verr := v.VerifyToken(canceledCtx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", baseClaims(), rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("expected ErrOIDCDenied on canceled ctx, got %v", verr)
	}
	if jwksHits.Load() != 0 {
		t.Fatalf("expected 0 JWKS fetches on canceled ctx, got %d", jwksHits.Load())
	}

	// Valid RSA, EC, and Ed25519 keys survive malformed duplicate-kid entries in JWKS.
	ctx := context.Background()
	for _, tc := range []struct {
		alg, kid string
		key      any
	}{
		{"RS256", "k-rsa-noalg", rsaKey},
		{"ES256", "k-ec-noalg", ecKey},
		{"EdDSA", "k-ed-noalg", edPriv},
	} {
		if _, verr := v.VerifyToken(ctx, signJWTWithAlg(t, tc.alg, tc.kid, baseClaims(), tc.key)); verr != nil {
			t.Fatalf("%s/%s unexpectedly failed (clobbered by malformed duplicate JWK?): %v", tc.alg, tc.kid, verr)
		}
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", jwksHits.Load())
	}

	// Cross-algorithm key-type mismatches with empty JWK alg must fail closed in verifyJWSSignature.
	for _, mismatch := range []struct {
		name, alg, kid string
		sig            []byte
	}{
		{"rs256_on_ec_key", "RS256", "k-ec-noalg", make([]byte, 256)},
		{"es256_on_rsa_key", "ES256", "k-rsa-noalg", make([]byte, 64)},
		{"es256_wrong_sig_len", "ES256", "k-ec-noalg", make([]byte, 63)},
		{"eddsa_on_rsa_key", "EdDSA", "k-rsa-noalg", make([]byte, ed25519.SignatureSize)},
		{"eddsa_wrong_sig_len", "EdDSA", "k-ed-noalg", make([]byte, ed25519.SignatureSize-1)},
	} {
		hdr := b64u([]byte(`{"alg":"` + mismatch.alg + `","kid":"` + mismatch.kid + `"}`))
		payRaw, _ := json.Marshal(baseClaims())
		tok := hdr + "." + b64u(payRaw) + "." + b64u(mismatch.sig)
		if _, verr := v.VerifyToken(ctx, tok); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("%s expected ErrOIDCDenied, got %v", mismatch.name, verr)
		}
	}

	// Exact JWKSTTL boundary (now - fetchedAt == jwksTTL) must NOT refetch JWKS.
	curNow = curNow.Add(2 * time.Minute)
	if _, verr := v.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", baseClaims(), rsaKey)); verr != nil {
		t.Fatalf("token at exact JWKSTTL boundary failed: %v", verr)
	}
	if jwksHits.Load() != 1 {
		t.Fatalf("expected exact JWKSTTL boundary to stay cached (hits=1), got %d", jwksHits.Load())
	}

	// Exact 16 KiB token boundary: len == 16384 accepted, len == 16385 rejected.
	const maxTokLen = 16 << 10
	makeSizedTok := func(targetLen int) string {
		c := baseClaims()
		c["pad"] = ""
		baseTok := signJWTWithAlg(t, "EdDSA", "k-ed-noalg", c, edPriv)
		// Binary search padding length to hit exact compact JWS length.
		lo, hi := 0, maxTokLen
		for lo <= hi {
			mid := (lo + hi) / 2
			c["pad"] = strings.Repeat("a", mid)
			cand := signJWTWithAlg(t, "EdDSA", "k-ed-noalg", c, edPriv)
			if len(cand) == targetLen {
				return cand
			}
			if len(cand) < targetLen {
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		// Fine-tune by adjusting sub length by 0..2 chars to hit exact base64 length.
		for subExtra := 0; subExtra < 4; subExtra++ {
			c["sub"] = "alice@example.com" + strings.Repeat("x", subExtra)
			for padLen := max(0, lo-4); padLen <= lo+4; padLen++ {
				c["pad"] = strings.Repeat("a", padLen)
				cand := signJWTWithAlg(t, "EdDSA", "k-ed-noalg", c, edPriv)
				if len(cand) == targetLen {
					return cand
				}
			}
		}
		t.Fatalf("could not construct JWT of exact length %d (base=%d)", targetLen, len(baseTok))
		return ""
	}
	exactMaxTok := makeSizedTok(maxTokLen)
	if _, verr := v.VerifyToken(ctx, exactMaxTok); verr != nil {
		t.Fatalf("expected valid JWT of exact length %d to pass, got %v", maxTokLen, verr)
	}
	overMaxTok := makeSizedTok(maxTokLen + 1)
	if _, verr := v.VerifyToken(ctx, overMaxTok); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("expected JWT of length %d to fail ErrOIDCDenied, got %v", maxTokLen+1, verr)
	}

	// Exact metadata size boundary (1 MiB accepted, 1 MiB + 1 rejected) and exact 10s cooldown boundary.
	metadataPadBytes.Store(1 << 20)
	curNow = curNow.Add(1 * time.Second) // now - fetchedAt > jwksTTL -> triggers refresh
	if _, verr := v.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", baseClaims(), rsaKey)); verr != nil {
		t.Fatalf("expected 1 MiB exact JWKS response to succeed, got %v", verr)
	}
	if jwksHits.Load() != 2 {
		t.Fatalf("expected JWKS refresh after JWKSTTL+1s, got %d hits", jwksHits.Load())
	}
	metadataPadBytes.Store((1 << 20) + 1)
	curNow = curNow.Add(2*time.Minute + time.Second)
	if _, verr := v.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", baseClaims(), rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("expected 1 MiB + 1 JWKS response to fail ErrOIDCDenied, got %v", verr)
	}
	if jwksHits.Load() != 3 {
		t.Fatalf("expected 3rd JWKS hit on oversized refresh, got %d", jwksHits.Load())
	}
	// Exact 10s cooldown boundary: now == lastAttempt + 10s MUST NOT be blocked by cooldown!
	metadataPadBytes.Store(0)
	curNow = curNow.Add(10 * time.Second)
	if _, verr := v.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", baseClaims(), rsaKey)); verr != nil {
		t.Fatalf("expected retry at exact 10s cooldown boundary to succeed, got %v", verr)
	}
	if jwksHits.Load() != 4 {
		t.Fatalf("expected 4th JWKS hit at exact 10s cooldown boundary, got %d", jwksHits.Load())
	}

	// Verify parseRSAJWK accepts e=3 and 4-byte odd exponent (keys actually present in parsedKeys,
	// so VerifyToken reaches signature verification instead of triggering unknown-kid JWKS refresh).
	hitsBeforeE := jwksHits.Load()
	curNow = curNow.Add(11 * time.Second) // cooldown clear, within JWKSTTL
	for _, kid := range []string{"k-rsa-e3", "k-rsa-e4"} {
		if _, verr := v.VerifyToken(ctx, signJWTWithAlg(t, "RS256", kid, baseClaims(), rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("expected ErrOIDCDenied for mismatched sig on %s, got %v", kid, verr)
		}
	}
	if jwksHits.Load() != hitsBeforeE {
		t.Fatalf("expected k-rsa-e3 and k-rsa-e4 to be loaded in JWKS cache without refetch, hits %d -> %d", hitsBeforeE, jwksHits.Load())
	}

	// Numeric date boundaries (exp=0 at Unix epoch accepted, exp=1e30 rejected, non-string/array aud rejected).
	epochNow := time.Unix(0, 0).UTC()
	epochV, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             srvURL + "/",
		JWKSURL:               srvURL + "/jwks/",
		Audience:              "oap-control",
		AllowAnyAuthenticated: true,
		Now:                   func() time.Time { return epochNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, verr := epochV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", map[string]any{
		"iss": srvURL + "/",
		"aud": "oap-control",
		"sub": "alice",
		"exp": 0,
	}, rsaKey)); verr != nil {
		t.Fatalf("expected exp=0 at Unix epoch to succeed, got %v", verr)
	}
	for _, bad := range []map[string]any{
		{"iss": srvURL + "/", "aud": 12345, "sub": "alice", "exp": 10},
		{"iss": srvURL + "/", "aud": "oap-control", "sub": "alice", "exp": 1e30},
		{"iss": srvURL + "/", "aud": "oap-control", "sub": "alice", "exp": 10, "nbf": -1},
		{"iss": srvURL + "/", "aud": "oap-control", "sub": "alice", "exp": 10, "iat": 1e30},
		{"iss": srvURL + "/", "aud": "oap-control", "sub": "alice"}, // missing exp at epoch!
	} {
		if _, verr := epochV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", bad, rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
			t.Fatalf("expected ErrOIDCDenied for bad epoch claims %+v, got %v", bad, verr)
		}
	}

	// HTTPS issuer must reject HTTP loopback jwks_uri during discovery (normalizeDiscoveredOIDCURL).
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   "https://" + r.Host,
				"jwks_uri": "http://127.0.0.1:9999/jwks",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tlsSrv.Close()
	httpsV, err := auth.NewOIDCVerifier(auth.OIDCConfig{
		IssuerURL:             tlsSrv.URL,
		Audience:              "oap-control",
		AllowAnyAuthenticated: true,
		Client:                tlsSrv.Client(),
		Now:                   func() time.Time { return curNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, verr := httpsV.VerifyToken(ctx, signJWTWithAlg(t, "RS256", "k-rsa-noalg", map[string]any{
		"iss": tlsSrv.URL, "aud": "oap-control", "sub": "alice", "exp": curNow.Unix() + 60,
	}, rsaKey)); !errors.Is(verr, security.ErrOIDCDenied) {
		t.Fatalf("expected https issuer to reject http loopback discovered jwks_uri, got %v", verr)
	}
}
