// Package auth implements zero-dependency OIDC JWT/JWKS authentication and
// delegated GitHub App / OAuth token exchange providers.
package auth

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxOIDCTokenBytes   = 16 << 10
	maxOIDCMetadataSize = 1 << 20
	defaultOIDCSkew     = 60 * time.Second
	maxOIDCSkew         = 5 * time.Minute
	defaultJWKSTTL      = 10 * time.Minute
	jwksRefreshCooldown = 10 * time.Second
	jwksRefreshTimeout  = 15 * time.Second
	minRSAModulusBits   = 2048
)

// OIDCConfig configures strict RS256/ES256/EdDSA OpenID Connect JWT validation.
type OIDCConfig struct {
	IssuerURL             string
	Audience              string
	JWKSURL               string
	AllowedGroups         []string
	AllowedSubjects       []string
	ViewerGroups          []string
	ViewerSubjects        []string
	AllowAnyAuthenticated bool
	ClockSkew             time.Duration
	JWKSTTL               time.Duration
	Client                *http.Client
	Now                   func() time.Time
}

type jwkVerifyKey struct {
	kid   string
	alg   string
	kty   string
	rsa   *rsa.PublicKey
	ecdsa *ecdsa.PublicKey
	ed    ed25519.PublicKey
}

// OIDCVerifier validates OIDC bearer JWTs against cached JWKS keys without external JWT deps.
type OIDCVerifier struct {
	issuer                string
	audience              string
	jwksURL               string
	allowedGroups         map[string]struct{}
	allowedSubjects       map[string]struct{}
	viewerGroups          map[string]struct{}
	viewerSubjects        map[string]struct{}
	allowAnyAuthenticated bool
	skew                  time.Duration
	jwksTTL               time.Duration
	client                *http.Client
	now                   func() time.Time

	refreshMu          sync.Mutex
	mu                 sync.RWMutex
	keys               map[string]jwkVerifyKey
	fetchedAt          time.Time
	lastRefreshAttempt time.Time
}

// NewOIDCVerifier validates cfg and constructs a fail-closed OIDC JWT verifier.
func NewOIDCVerifier(cfg OIDCConfig) (*OIDCVerifier, error) {
	issuer, err := normalizeOIDCURL(cfg.IssuerURL, false)
	if err != nil {
		return nil, err
	}
	aud := strings.TrimSpace(cfg.Audience)
	if aud == "" {
		return nil, security.InvalidInputError("oidc audience must not be empty")
	}
	var jwksURL string
	if strings.TrimSpace(cfg.JWKSURL) != "" {
		jwksURL, err = normalizeOIDCURL(cfg.JWKSURL, false)
		if err != nil {
			return nil, err
		}
	}
	skew := cfg.ClockSkew
	if skew < 0 || skew > maxOIDCSkew {
		return nil, security.InvalidInputError("oidc clock skew must be between 0s and 5m")
	}
	if skew == 0 {
		skew = defaultOIDCSkew
	}
	ttl := cfg.JWKSTTL
	if ttl < 0 {
		return nil, security.InvalidInputError("oidc jwks ttl must be non-negative")
	}
	if ttl == 0 {
		ttl = defaultJWKSTTL
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	client := secureNoRedirectClient(cfg.Client)

	groups := make(map[string]struct{}, len(cfg.AllowedGroups))
	for _, g := range cfg.AllowedGroups {
		if t := strings.TrimSpace(g); t != "" {
			groups[t] = struct{}{}
		}
	}
	subjects := make(map[string]struct{}, len(cfg.AllowedSubjects))
	for _, s := range cfg.AllowedSubjects {
		if t := strings.TrimSpace(s); t != "" {
			subjects[t] = struct{}{}
		}
	}
	viewerGroups := make(map[string]struct{}, len(cfg.ViewerGroups))
	for _, g := range cfg.ViewerGroups {
		if t := strings.TrimSpace(g); t != "" {
			viewerGroups[t] = struct{}{}
		}
	}
	viewerSubjects := make(map[string]struct{}, len(cfg.ViewerSubjects))
	for _, s := range cfg.ViewerSubjects {
		if t := strings.TrimSpace(s); t != "" {
			viewerSubjects[t] = struct{}{}
		}
	}
	if cfg.AllowAnyAuthenticated && (len(viewerGroups) > 0 || len(viewerSubjects) > 0) {
		return nil, security.InvalidInputError("oidc AllowAnyAuthenticated cannot be combined with viewer role lists")
	}
	if len(groups) == 0 && len(subjects) == 0 && len(viewerGroups) == 0 && len(viewerSubjects) == 0 && !cfg.AllowAnyAuthenticated {
		return nil, security.InvalidInputError("oidc verifier requires allowed_groups, allowed_subjects, viewer role lists, or AllowAnyAuthenticated")
	}

	return &OIDCVerifier{
		issuer:                issuer,
		audience:              aud,
		jwksURL:               jwksURL,
		allowedGroups:         groups,
		allowedSubjects:       subjects,
		viewerGroups:          viewerGroups,
		viewerSubjects:        viewerSubjects,
		allowAnyAuthenticated: cfg.AllowAnyAuthenticated,
		skew:                  skew,
		jwksTTL:               ttl,
		client:                client,
		now:                   nowFn,
		keys:                  make(map[string]jwkVerifyKey),
	}, nil
}

// VerifyToken cryptographically validates rawToken (compact JWS) and returns the authenticated Principal.
func (v *OIDCVerifier) VerifyToken(ctx context.Context, rawToken string) (domain.Principal, error) {
	if v == nil {
		return domain.Principal{}, security.OIDCDeniedError("oidc verifier is not initialized")
	}
	return v.verifyTokenForAudience(ctx, rawToken, v.audience, "", false)
}

func (v *OIDCVerifier) verifyTokenForAudience(ctx context.Context, rawToken, expectedAud, expectedNonce string, enforceAZP bool) (domain.Principal, error) {
	if v == nil {
		return domain.Principal{}, security.OIDCDeniedError("oidc verifier is not initialized")
	}
	if strings.TrimSpace(expectedAud) == "" {
		return domain.Principal{}, security.OIDCDeniedError("oidc expected audience must not be empty")
	}
	if len(rawToken) == 0 || len(rawToken) > maxOIDCTokenBytes {
		return domain.Principal{}, security.OIDCDeniedError("oidc token length invalid")
	}
	if strings.ContainsAny(rawToken, " \t\r\n") {
		return domain.Principal{}, security.OIDCDeniedError("oidc token contains whitespace")
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return domain.Principal{}, security.OIDCDeniedError("malformed jwt format")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return domain.Principal{}, security.OIDCDeniedError("malformed jwt header encoding")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return domain.Principal{}, security.OIDCDeniedError("malformed jwt payload encoding")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return domain.Principal{}, security.OIDCDeniedError("malformed jwt signature encoding")
	}

	var hdr struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return domain.Principal{}, security.OIDCDeniedError("malformed jwt header json")
	}
	if len(hdr.Crit) > 0 {
		return domain.Principal{}, security.OIDCDeniedError("unsupported critical jwt header")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" && hdr.Alg != "EdDSA" {
		return domain.Principal{}, security.OIDCDeniedError("unsupported jwt signing algorithm")
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return domain.Principal{}, security.OIDCDeniedError("jwt missing key id")
	}

	key, err := v.lookupKey(ctx, hdr.Kid)
	if err != nil {
		return domain.Principal{}, err
	}
	if key.alg != "" && key.alg != hdr.Alg {
		return domain.Principal{}, security.OIDCDeniedError("jwt algorithm does not match jwk")
	}

	signingInput := parts[0] + "." + parts[1]
	if !verifyJWSSignature(hdr.Alg, key, signingInput, sigBytes) {
		return domain.Principal{}, security.OIDCDeniedError("invalid jwt signature")
	}

	var claims struct {
		Iss    string          `json:"iss"`
		Sub    string          `json:"sub"`
		Aud    json.RawMessage `json:"aud"`
		Azp    string          `json:"azp"`
		Nonce  string          `json:"nonce"`
		Exp    json.RawMessage `json:"exp"`
		Nbf    json.RawMessage `json:"nbf"`
		Iat    json.RawMessage `json:"iat"`
		Email  string          `json:"email"`
		Groups []string        `json:"groups"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return domain.Principal{}, security.OIDCDeniedError("malformed jwt claims json")
	}
	if claims.Iss != v.issuer {
		return domain.Principal{}, security.OIDCDeniedError("jwt issuer mismatch")
	}
	audiences, ok := parseAudienceClaim(claims.Aud)
	if !ok || !slices.Contains(audiences, expectedAud) {
		return domain.Principal{}, security.OIDCDeniedError("jwt audience mismatch")
	}
	if enforceAZP {
		if len(audiences) > 1 && strings.TrimSpace(claims.Azp) == "" {
			return domain.Principal{}, security.OIDCDeniedError("jwt missing azp for multi-audience id_token")
		}
		if strings.TrimSpace(claims.Azp) != "" && claims.Azp != expectedAud {
			return domain.Principal{}, security.OIDCDeniedError("jwt azp mismatch")
		}
	}
	if expectedNonce != "" {
		if len(claims.Nonce) != len(expectedNonce) || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
			return domain.Principal{}, security.OIDCDeniedError("jwt nonce mismatch")
		}
	}

	nowSec := v.now().UTC().Unix()
	skewSec := int64(v.skew / time.Second)
	exp, hasExp, err := parseJWTNumericTime(claims.Exp)
	if err != nil || !hasExp {
		return domain.Principal{}, security.OIDCDeniedError("jwt missing valid exp claim")
	}
	if nowSec > exp+skewSec {
		return domain.Principal{}, security.OIDCDeniedError("jwt expired")
	}
	nbf, hasNbf, err := parseJWTNumericTime(claims.Nbf)
	if err != nil {
		return domain.Principal{}, security.OIDCDeniedError("invalid jwt nbf claim")
	}
	if hasNbf && nowSec+skewSec < nbf {
		return domain.Principal{}, security.OIDCDeniedError("jwt not yet valid")
	}
	iat, hasIat, err := parseJWTNumericTime(claims.Iat)
	if err != nil {
		return domain.Principal{}, security.OIDCDeniedError("invalid jwt iat claim")
	}
	if hasIat && iat > nowSec+skewSec {
		return domain.Principal{}, security.OIDCDeniedError("jwt issued in the future")
	}

	principal := domain.Principal{
		Subject: claims.Sub,
		Email:   claims.Email,
		Groups:  append([]string(nil), claims.Groups...),
		Issuer:  claims.Iss,
	}
	role, err := v.authorizePrincipal(principal)
	if err != nil {
		return domain.Principal{}, err
	}
	principal.Role = role
	return principal, nil
}

func (v *OIDCVerifier) authorizePrincipal(principal domain.Principal) (domain.PrincipalRole, error) {
	if v == nil {
		return "", security.OIDCDeniedError("oidc verifier is not initialized")
	}
	if err := principal.Validate(); err != nil {
		return "", security.OIDCDeniedError("jwt principal claims invalid")
	}
	if principal.Issuer != v.issuer {
		return "", security.OIDCDeniedError("jwt issuer mismatch")
	}
	hasOperatorPolicy := len(v.allowedSubjects) > 0 || len(v.allowedGroups) > 0
	hasViewerPolicy := len(v.viewerSubjects) > 0 || len(v.viewerGroups) > 0
	if hasOperatorPolicy {
		subjOK := true
		if len(v.allowedSubjects) > 0 {
			_, subjOK = v.allowedSubjects[principal.Subject]
		}
		groupOK := true
		if len(v.allowedGroups) > 0 {
			groupOK = matchesAnyGroup(v.allowedGroups, principal.Groups)
		}
		if subjOK && groupOK {
			return domain.PrincipalRoleOperator, nil
		}
		if !hasViewerPolicy {
			if !subjOK {
				return "", security.OIDCDeniedError("jwt subject not allowlisted")
			}
			return "", security.OIDCDeniedError("jwt groups not allowlisted")
		}
	} else if v.allowAnyAuthenticated {
		return domain.PrincipalRoleOperator, nil
	}
	if hasViewerPolicy {
		if _, ok := v.viewerSubjects[principal.Subject]; ok || matchesAnyGroup(v.viewerGroups, principal.Groups) {
			return domain.PrincipalRoleViewer, nil
		}
		return "", security.OIDCDeniedError("jwt principal not allowlisted for operator or viewer role")
	}
	return "", security.OIDCDeniedError("jwt principal not allowlisted")
}

func matchesAnyGroup(allowSet map[string]struct{}, groups []string) bool {
	for _, g := range groups {
		if _, ok := allowSet[g]; ok {
			return true
		}
	}
	return false
}

func verifyJWSSignature(alg string, key jwkVerifyKey, signingInput string, sig []byte) bool {
	switch alg {
	case "RS256":
		if key.rsa == nil {
			return false
		}
		h := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(key.rsa, crypto.SHA256, h[:], sig) == nil
	case "ES256":
		if key.ecdsa == nil || len(sig) != 64 {
			return false
		}
		h := sha256.Sum256([]byte(signingInput))
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(key.ecdsa, h[:], r, s)
	case "EdDSA":
		if len(key.ed) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(key.ed, []byte(signingInput), sig)
	default:
		return false
	}
}

func (v *OIDCVerifier) lookupKey(ctx context.Context, kid string) (jwkVerifyKey, error) {
	if ctx != nil && ctx.Err() != nil {
		return jwkVerifyKey{}, security.OIDCDeniedError("oidc verification canceled")
	}
	now := v.now()
	v.mu.RLock()
	expired := v.fetchedAt.IsZero() || now.Sub(v.fetchedAt) > v.jwksTTL
	key, found := v.keys[kid]
	v.mu.RUnlock()
	if found && !expired {
		return key, nil
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now = v.now()
	v.mu.RLock()
	expired = v.fetchedAt.IsZero() || now.Sub(v.fetchedAt) > v.jwksTTL
	key, found = v.keys[kid]
	lastAttempt := v.lastRefreshAttempt
	v.mu.RUnlock()
	if found && !expired {
		return key, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return jwkVerifyKey{}, security.OIDCDeniedError("oidc verification canceled")
	}
	if !lastAttempt.IsZero() && now.Sub(lastAttempt) < jwksRefreshCooldown {
		return jwkVerifyKey{}, security.OIDCDeniedError("jwks refresh cooldown active")
	}

	v.mu.Lock()
	v.lastRefreshAttempt = now
	v.mu.Unlock()
	// Run JWKS discovery/fetch on an independent bounded background context so an
	// unauthenticated caller aborting mid-handshake cannot cancel the shared refresh
	// and trigger cooldown denial for legitimate callers.
	fetchCtx, cancel := context.WithTimeout(context.Background(), jwksRefreshTimeout)
	defer cancel()
	err := v.refreshJWKS(fetchCtx, now)
	// Refresh timestamp on completion too so a hanging IdP (15s fetch > 10s cooldown)
	// cannot leave waiting requests immediately re-triggering fetches without cooldown.
	v.mu.Lock()
	v.lastRefreshAttempt = v.now()
	v.mu.Unlock()
	if err != nil {
		return jwkVerifyKey{}, err
	}
	v.mu.RLock()
	key, found = v.keys[kid]
	v.mu.RUnlock()
	if !found {
		return jwkVerifyKey{}, security.OIDCDeniedError("jwt signing key id not found in jwks")
	}
	return key, nil
}

func (v *OIDCVerifier) refreshJWKS(ctx context.Context, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	jwksEndpoint := v.jwksURL
	if jwksEndpoint == "" {
		discURL := strings.TrimRight(v.issuer, "/") + "/.well-known/openid-configuration"
		body, err := v.fetchMetadataJSON(ctx, discURL)
		if err != nil {
			return err
		}
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if json.Unmarshal(body, &doc) != nil {
			return security.OIDCDeniedError("malformed oidc discovery document")
		}
		normDocIss, err := normalizeOIDCURL(doc.Issuer, true)
		if err != nil || normDocIss != strings.TrimRight(v.issuer, "/") {
			return security.OIDCDeniedError("oidc discovery issuer mismatch")
		}
		jwksEndpoint, err = normalizeDiscoveredOIDCURL(v.issuer, doc.JWKSURI, false)
		if err != nil {
			return security.OIDCDeniedError("invalid oidc discovery jwks_uri")
		}
	}

	rawJWKS, err := v.fetchMetadataJSON(ctx, jwksEndpoint)
	if err != nil {
		return err
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			Crv string `json:"crv"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if json.Unmarshal(rawJWKS, &set) != nil {
		return security.OIDCDeniedError("malformed jwks payload")
	}

	parsedKeys := make(map[string]jwkVerifyKey, len(set.Keys))
	for _, rawKey := range set.Keys {
		kid := strings.TrimSpace(rawKey.Kid)
		if kid == "" {
			continue
		}
		if rawKey.Use != "" && rawKey.Use != "sig" {
			continue
		}
		switch rawKey.Kty {
		case "RSA":
			pub, ok := parseRSAJWK(rawKey.N, rawKey.E)
			if !ok {
				continue
			}
			parsedKeys[kid] = jwkVerifyKey{kid: kid, alg: rawKey.Alg, kty: "RSA", rsa: pub}
		case "EC":
			if rawKey.Crv != "P-256" {
				continue
			}
			pub, ok := parseP256JWK(rawKey.X, rawKey.Y)
			if !ok {
				continue
			}
			parsedKeys[kid] = jwkVerifyKey{kid: kid, alg: rawKey.Alg, kty: "EC", ecdsa: pub}
		case "OKP":
			if rawKey.Crv != "Ed25519" {
				continue
			}
			pubBytes, derr := base64.RawURLEncoding.DecodeString(rawKey.X)
			if derr != nil || len(pubBytes) != ed25519.PublicKeySize {
				continue
			}
			parsedKeys[kid] = jwkVerifyKey{kid: kid, alg: rawKey.Alg, kty: "OKP", ed: ed25519.PublicKey(pubBytes)}
		}
	}

	v.mu.Lock()
	v.keys = parsedKeys
	v.fetchedAt = now
	v.mu.Unlock()
	return nil
}

func (v *OIDCVerifier) fetchMetadataJSON(ctx context.Context, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, security.OIDCDeniedError("cannot build oidc metadata request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req) //nolint:gosec // operator-configured OIDC issuer/JWKS HTTPS endpoint (2026-12-15)
	if err != nil {
		return nil, security.UpstreamFailedError("oidc metadata fetch failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, security.OIDCDeniedError("oidc metadata fetch rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOIDCMetadataSize+1))
	if err != nil {
		return nil, security.UpstreamFailedError("failed reading oidc metadata")
	}
	if len(raw) > maxOIDCMetadataSize {
		return nil, security.OIDCDeniedError("oidc metadata exceeds size limit")
	}
	return raw, nil
}

func parseRSAJWK(nB64, eB64 string) (*rsa.PublicKey, bool) {
	nBytes, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil || len(nBytes) == 0 {
		return nil, false
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
		return nil, false
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < minRSAModulusBits {
		return nil, false
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, false
	}
	e := int(eBig.Int64())
	if e < 3 || e%2 == 0 {
		return nil, false
	}
	return &rsa.PublicKey{N: n, E: e}, true
}

func parseP256JWK(xB64, yB64 string) (*ecdsa.PublicKey, bool) {
	xBytes, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil || len(xBytes) != 32 {
		return nil, false
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil || len(yBytes) != 32 {
		return nil, false
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], xBytes)
	copy(uncompressed[33:65], yBytes)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return nil, false
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, false
	}
	return pub, true
}

func parseAudienceClaim(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return []string{single}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many, true
	}
	return nil, false
}

func parseJWTNumericTime(raw json.RawMessage) (val int64, present bool, err error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0, false, nil
	}
	var f float64
	if uerr := json.Unmarshal(raw, &f); uerr != nil {
		return 0, false, uerr
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f > float64(math.MaxInt64/2) || f < 0 {
		return 0, false, security.OIDCDeniedError("invalid jwt numeric date")
	}
	return int64(f), true, nil
}

func normalizeDiscoveredOIDCURL(issuer, raw string, trimTrailingSlash bool) (string, error) {
	u, err := normalizeOIDCURL(raw, trimTrailingSlash)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(issuer)), "https://") && !strings.HasPrefix(strings.ToLower(u), "https://") {
		return "", security.OIDCDeniedError("https issuer discovery endpoint must use https")
	}
	return u, nil
}

func normalizeOIDCURL(raw string, trimTrailingSlash bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", security.InvalidInputError("auth URL must not be empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", security.InvalidInputError("auth URL must include scheme and host")
	}
	if parsed.User != nil {
		return "", security.OIDCDeniedError("auth URL must not contain userinfo")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !isLoopbackAuthHost(parsed.Hostname()) {
			return "", security.OIDCDeniedError("auth URL requires https outside loopback")
		}
	default:
		return "", security.InvalidInputError("auth URL scheme must be http or https")
	}
	out := parsed.String()
	if trimTrailingSlash {
		out = strings.TrimRight(out, "/")
	}
	return out, nil
}

func isLoopbackAuthHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func secureNoRedirectClient(in *http.Client) *http.Client {
	refuse := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if in == nil {
		return &http.Client{
			Timeout:       15 * time.Second,
			CheckRedirect: refuse,
		}
	}
	copied := *in
	if copied.Timeout <= 0 {
		copied.Timeout = 15 * time.Second
	}
	copied.CheckRedirect = refuse
	return &copied
}
