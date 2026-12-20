package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultBrowserSessionTTL = 8 * time.Hour
	maxBrowserSessionTTL     = 24 * time.Hour
	browserFlowTTL           = 10 * time.Minute
	maxRevokedSessions       = 4096
	maxConsumedFlows         = 4096
	maxTokenResponseBytes    = 1 << 20
	maxSealedCookieBytes     = 8192
	minSessionSecretBytes    = 32
)

// RevocationStore persists OIDC browser session revocations and consumed PKCE flows
// across server restarts so logged-out cookies and replayed callbacks remain rejected.
type RevocationStore interface {
	IsAuthRevoked(ctx context.Context, namespace, tokenKey string, nowUnix int64) (bool, error)
	RecordAuthRevocation(ctx context.Context, namespace, tokenKey string, expUnix, nowUnix int64) error
	ConsumeAuthOnce(ctx context.Context, namespace, tokenKey string, expUnix, nowUnix int64) (bool, error)
}

// OIDCBrowserConfig configures stdlib OAuth2 Authorization Code + PKCE (S256)
// browser login and authenticated HttpOnly session cookies for oap server.
type OIDCBrowserConfig struct {
	IssuerURL             string
	ClientID              string
	ClientSecret          string
	RedirectURL           string
	Scopes                []string
	AuthorizationEndpoint string
	TokenEndpoint         string
	SessionTTL            time.Duration
	SessionSecret         []byte
	Verifier              *OIDCVerifier
	RevocationStore       RevocationStore
	Client                *http.Client
	Now                   func() time.Time
}

type oidcFlowCookie struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	ExpUnix      int64  `json:"exp"`
}

type oidcSessionCookie struct {
	SID       string           `json:"sid"`
	Principal domain.Principal `json:"principal"`
	CSRFToken string           `json:"csrf_token"`
	ExpUnix   int64            `json:"exp"`
}

// OIDCBrowserFlow manages OIDC PKCE login state and sealed HttpOnly session cookies.
type OIDCBrowserFlow struct {
	issuer         string
	clientID       string
	clientSecret   string
	redirectURL    string
	redirectOrigin string
	secureCookies  bool
	scopes         string
	sessionTTL     time.Duration
	verifier       *OIDCVerifier
	revStore       RevocationStore
	client         *http.Client
	now            func() time.Time

	flowKey    [32]byte
	sessionKey [32]byte

	epMu         sync.Mutex
	authEndpoint string
	tokEndpoint  string

	flowMu        sync.Mutex
	inFlightFlows map[string]struct{}
	consumedFlows map[string]int64 // state -> exp unix seconds
	minFlowExp    int64

	revMu       sync.Mutex
	revoked     map[string]int64 // sid -> exp unix seconds
	minValidExp int64
}

// NewOIDCBrowserFlow validates cfg and initializes a browser OIDC PKCE authenticator.
func NewOIDCBrowserFlow(cfg OIDCBrowserConfig) (*OIDCBrowserFlow, error) {
	if cfg.Verifier == nil {
		return nil, security.InvalidInputError("oidc browser flow requires an OIDC verifier")
	}
	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, security.InvalidInputError("oidc client id must not be empty")
	}
	issuer, err := normalizeOIDCURL(cfg.IssuerURL, true)
	if err != nil {
		return nil, err
	}
	redirectURL, err := normalizeOIDCURL(cfg.RedirectURL, false)
	if err != nil {
		return nil, err
	}
	parsedRedirect, err := url.Parse(redirectURL)
	if err != nil {
		return nil, security.InvalidInputError("invalid oidc redirect URL")
	}

	var authEP, tokEP string
	if strings.TrimSpace(cfg.AuthorizationEndpoint) != "" {
		authEP, err = normalizeOIDCURL(cfg.AuthorizationEndpoint, false)
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.TokenEndpoint) != "" {
		tokEP, err = normalizeOIDCURL(cfg.TokenEndpoint, false)
		if err != nil {
			return nil, err
		}
	}

	ttl := cfg.SessionTTL
	if ttl < 0 || ttl > maxBrowserSessionTTL {
		return nil, security.InvalidInputError("oidc session ttl must be between 0s and 24h")
	}
	if ttl == 0 {
		ttl = defaultBrowserSessionTTL
	}

	var masterSecret []byte
	if len(cfg.SessionSecret) > 0 {
		if len(cfg.SessionSecret) < minSessionSecretBytes {
			return nil, security.InvalidInputError("oidc session secret must be at least 32 bytes")
		}
		masterSecret = append([]byte(nil), cfg.SessionSecret...)
	} else {
		masterSecret = make([]byte, minSessionSecretBytes)
		if _, rerr := rand.Read(masterSecret); rerr != nil {
			return nil, security.InvalidInputError("failed generating oidc session key")
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	scopes := normalizeOIDCScopes(cfg.Scopes)

	return &OIDCBrowserFlow{
		issuer:         issuer,
		clientID:       clientID,
		clientSecret:   cfg.ClientSecret,
		redirectURL:    redirectURL,
		redirectOrigin: strings.ToLower(parsedRedirect.Scheme) + "://" + strings.ToLower(parsedRedirect.Host),
		secureCookies:  strings.EqualFold(parsedRedirect.Scheme, "https"),
		scopes:         scopes,
		sessionTTL:     ttl,
		verifier:       cfg.Verifier,
		revStore:       cfg.RevocationStore,
		client:         secureNoRedirectClient(cfg.Client),
		now:            nowFn,
		flowKey:        deriveDomainAEADKey("oap-oidc-flow-v1:", masterSecret),
		sessionKey:     deriveDomainAEADKey("oap-oidc-session-v1:", masterSecret),
		authEndpoint:   authEP,
		tokEndpoint:    tokEP,
		inFlightFlows:  make(map[string]struct{}),
		consumedFlows:  make(map[string]int64),
		revoked:        make(map[string]int64),
	}, nil
}

// StartLogin initiates an OIDC Authorization Code + PKCE (S256) flow.
func (f *OIDCBrowserFlow) StartLogin(ctx context.Context) (authURL, flowCookie string, err error) {
	if f == nil {
		return "", "", security.OIDCDeniedError("oidc browser flow is not configured")
	}
	authEP, _, err := f.resolveEndpoints(ctx)
	if err != nil {
		return "", "", err
	}

	state, err := randomURLToken(32)
	if err != nil {
		return "", "", security.OIDCDeniedError("failed generating oidc state")
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return "", "", security.OIDCDeniedError("failed generating oidc nonce")
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		return "", "", security.OIDCDeniedError("failed generating pkce verifier")
	}
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	sealedFlow, err := sealAESGCMJSON(f.flowKey, oidcFlowCookie{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ExpUnix:      f.now().UTC().Add(browserFlowTTL).Unix(),
	})
	if err != nil {
		return "", "", security.OIDCDeniedError("failed sealing oidc flow cookie")
	}

	parsed, err := url.Parse(authEP)
	if err != nil {
		return "", "", security.InvalidInputError("invalid authorization endpoint")
	}
	q := parsed.Query()
	q.Set("response_type", "code")
	q.Set("client_id", f.clientID)
	q.Set("redirect_uri", f.redirectURL)
	q.Set("scope", f.scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	parsed.RawQuery = q.Encode()

	return parsed.String(), sealedFlow, nil
}

// CompleteLogin verifies the authorization callback, exchanges the code with PKCE,
// validates the ID token and nonce, and seals an authenticated HttpOnly session cookie.
func (f *OIDCBrowserFlow) CompleteLogin(ctx context.Context, code, state, flowCookie string) (domain.Principal, string, string, error) {
	if f == nil {
		return domain.Principal{}, "", "", security.OIDCDeniedError("oidc browser flow is not configured")
	}
	code = strings.TrimSpace(code)
	state = strings.TrimSpace(state)
	flowCookie = strings.TrimSpace(flowCookie)
	if code == "" || state == "" || flowCookie == "" {
		return domain.Principal{}, "", "", security.OIDCDeniedError("missing oidc callback parameters")
	}

	var flow oidcFlowCookie
	if err := openAESGCMJSON(f.flowKey, flowCookie, &flow); err != nil {
		return domain.Principal{}, "", "", security.OIDCDeniedError("invalid oidc flow cookie")
	}
	now := f.now().UTC()
	if now.Unix() >= flow.ExpUnix {
		return domain.Principal{}, "", "", security.OIDCDeniedError("oidc login flow expired")
	}
	if len(state) != len(flow.State) || subtle.ConstantTimeCompare([]byte(state), []byte(flow.State)) != 1 {
		return domain.Principal{}, "", "", security.OIDCDeniedError("oidc state mismatch")
	}
	if strings.TrimSpace(flow.Nonce) == "" || strings.TrimSpace(flow.CodeVerifier) == "" {
		return domain.Principal{}, "", "", security.OIDCDeniedError("corrupt oidc flow cookie")
	}
	releaseFlow, err := f.beginFlowExchange(ctx, flow.State, flow.ExpUnix, now.Unix())
	if err != nil {
		return domain.Principal{}, "", "", err
	}
	defer releaseFlow()

	_, tokEP, err := f.resolveEndpoints(ctx)
	if err != nil {
		return domain.Principal{}, "", "", err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", f.redirectURL)
	form.Set("client_id", f.clientID)
	form.Set("code_verifier", flow.CodeVerifier)
	if f.clientSecret != "" {
		form.Set("client_secret", f.clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokEP, strings.NewReader(form.Encode()))
	if err != nil {
		return domain.Principal{}, "", "", security.OIDCDeniedError("cannot build token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := f.client.Do(req) //nolint:gosec // operator-configured OIDC token endpoint checked via normalizeOIDCURL (2026-12-15)
	if err != nil {
		return domain.Principal{}, "", "", security.UpstreamFailedError("oidc token exchange failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return domain.Principal{}, "", "", security.OIDCDeniedError("oidc token endpoint rejected code exchange")
	}
	if cerr := f.markFlowConsumed(ctx, flow.State, flow.ExpUnix, f.now().UTC().Unix()); cerr != nil {
		return domain.Principal{}, "", "", cerr
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil || len(rawBody) > maxTokenResponseBytes {
		return domain.Principal{}, "", "", security.OIDCDeniedError("invalid oidc token response size")
	}

	var tokResp struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(rawBody, &tokResp) != nil || strings.TrimSpace(tokResp.IDToken) == "" {
		return domain.Principal{}, "", "", security.OIDCDeniedError("oidc token response missing id_token")
	}

	principal, err := f.verifier.verifyTokenForAudience(ctx, tokResp.IDToken, f.clientID, flow.Nonce, true)
	if err != nil {
		return domain.Principal{}, "", "", err
	}

	sid, err := randomURLToken(16)
	if err != nil {
		return domain.Principal{}, "", "", security.OIDCDeniedError("failed generating session id")
	}
	csrfToken, err := randomURLToken(32)
	if err != nil {
		return domain.Principal{}, "", "", security.OIDCDeniedError("failed generating csrf token")
	}

	sealedSession, err := sealAESGCMJSON(f.sessionKey, oidcSessionCookie{
		SID:       sid,
		Principal: principal,
		CSRFToken: csrfToken,
		ExpUnix:   now.Add(f.sessionTTL).Unix(),
	})
	if err != nil {
		return domain.Principal{}, "", "", security.OIDCDeniedError("failed sealing session cookie")
	}
	return principal, sealedSession, csrfToken, nil
}

// AuthenticateSession validates a sealed HttpOnly session cookie, checking signature,
// expiration, principal validity, and revocation status.
func (f *OIDCBrowserFlow) AuthenticateSession(sessionCookie string) (domain.Principal, string, bool) {
	if f == nil || strings.TrimSpace(sessionCookie) == "" {
		return domain.Principal{}, "", false
	}
	var payload oidcSessionCookie
	if err := openAESGCMJSON(f.sessionKey, sessionCookie, &payload); err != nil {
		return domain.Principal{}, "", false
	}
	nowUnix := f.now().UTC().Unix()
	if payload.SID == "" || payload.CSRFToken == "" || nowUnix >= payload.ExpUnix {
		return domain.Principal{}, "", false
	}
	if f.verifier == nil {
		return domain.Principal{}, "", false
	}
	role, rerr := f.verifier.authorizePrincipal(payload.Principal)
	if rerr != nil {
		return domain.Principal{}, "", false
	}
	payload.Principal.Role = role
	if f.isRevoked(payload.SID, payload.ExpUnix, nowUnix) {
		return domain.Principal{}, "", false
	}
	return payload.Principal, payload.CSRFToken, true
}

// AuthenticateSessionForLogout verifies a sealed session cookie's cryptographic integrity,
// expiry, and principal allowlist without rejecting sessions already marked revoked in memory,
// enabling idempotent logout retries when durable revocation persistence transiently fails.
func (f *OIDCBrowserFlow) AuthenticateSessionForLogout(sessionCookie string) (domain.Principal, string, bool) {
	if f == nil || strings.TrimSpace(sessionCookie) == "" {
		return domain.Principal{}, "", false
	}
	var payload oidcSessionCookie
	if err := openAESGCMJSON(f.sessionKey, sessionCookie, &payload); err != nil {
		return domain.Principal{}, "", false
	}
	nowUnix := f.now().UTC().Unix()
	if payload.SID == "" || payload.CSRFToken == "" || nowUnix >= payload.ExpUnix {
		return domain.Principal{}, "", false
	}
	if f.verifier == nil {
		return domain.Principal{}, "", false
	}
	role, rerr := f.verifier.authorizePrincipal(payload.Principal)
	if rerr != nil {
		return domain.Principal{}, "", false
	}
	payload.Principal.Role = role
	return payload.Principal, payload.CSRFToken, true
}

// RevokeSession invalidates a sealed session cookie ID until its expiration time,
// persisting the revocation digest to RevocationStore when configured.
func (f *OIDCBrowserFlow) RevokeSession(sessionCookie string) error {
	if f == nil || strings.TrimSpace(sessionCookie) == "" {
		return nil
	}
	var payload oidcSessionCookie
	if openErr := openAESGCMJSON(f.sessionKey, sessionCookie, &payload); openErr != nil {
		//nolint:nilerr // unsealing a malformed/wrong-key logout cookie is an idempotent no-op (2026-12-16)
		return nil
	}
	nowUnix := f.now().UTC().Unix()
	if payload.SID == "" || payload.ExpUnix <= nowUnix {
		return nil
	}
	f.revMu.Lock()
	if payload.ExpUnix > f.minValidExp {
		if _, exists := f.revoked[payload.SID]; !exists {
			pruneAndEvictExpiringMap(f.revoked, &f.minValidExp, nowUnix, maxRevokedSessions)
			if payload.ExpUnix > f.minValidExp {
				f.revoked[payload.SID] = payload.ExpUnix
			}
		}
	}
	f.revMu.Unlock()
	if f.revStore != nil {
		revCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := f.revStore.RecordAuthRevocation(revCtx, "oidc_session", hashRevocationKey(payload.SID), payload.ExpUnix, nowUnix)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

// SecureCookies reports whether cookies must carry the Secure attribute.
func (f *OIDCBrowserFlow) SecureCookies() bool {
	return f != nil && f.secureCookies
}

// RedirectOrigin returns the canonical scheme://host origin of the configured redirect URL.
func (f *OIDCBrowserFlow) RedirectOrigin() string {
	if f == nil {
		return ""
	}
	return f.redirectOrigin
}

// SessionMaxAgeSeconds returns the browser session cookie Max-Age in seconds.
func (f *OIDCBrowserFlow) SessionMaxAgeSeconds() int {
	if f == nil {
		return 0
	}
	return int(f.sessionTTL.Seconds())
}

func (f *OIDCBrowserFlow) beginFlowExchange(ctx context.Context, state string, expUnix, nowUnix int64) (func(), error) {
	if f.revStore != nil {
		replayed, err := f.revStore.IsAuthRevoked(ctx, "oidc_flow", hashRevocationKey(state), nowUnix)
		if err != nil {
			return nil, security.OIDCDeniedError("cannot verify oidc flow replay state")
		}
		if replayed {
			return nil, security.OIDCDeniedError("oidc login flow already consumed")
		}
	}
	f.flowMu.Lock()
	defer f.flowMu.Unlock()
	if expUnix <= f.minFlowExp {
		return nil, security.OIDCDeniedError("oidc login flow expired")
	}
	if _, seen := f.consumedFlows[state]; seen {
		return nil, security.OIDCDeniedError("oidc login flow already consumed")
	}
	if _, busy := f.inFlightFlows[state]; busy {
		return nil, security.OIDCDeniedError("oidc login flow already in progress")
	}
	f.inFlightFlows[state] = struct{}{}
	return func() {
		f.flowMu.Lock()
		delete(f.inFlightFlows, state)
		f.flowMu.Unlock()
	}, nil
}

func (f *OIDCBrowserFlow) markFlowConsumed(ctx context.Context, state string, expUnix, nowUnix int64) error {
	if f.revStore != nil {
		fresh, err := f.revStore.ConsumeAuthOnce(ctx, "oidc_flow", hashRevocationKey(state), expUnix, nowUnix)
		if err != nil {
			return security.OIDCDeniedError("cannot verify oidc flow replay state")
		}
		if !fresh {
			return security.OIDCDeniedError("oidc login flow already consumed")
		}
	}
	f.flowMu.Lock()
	defer f.flowMu.Unlock()
	if expUnix <= f.minFlowExp {
		return security.OIDCDeniedError("oidc login flow expired")
	}
	if _, seen := f.consumedFlows[state]; seen {
		return security.OIDCDeniedError("oidc login flow already consumed")
	}
	pruneAndEvictExpiringMap(f.consumedFlows, &f.minFlowExp, nowUnix, maxConsumedFlows)
	if expUnix <= f.minFlowExp {
		return security.OIDCDeniedError("oidc login flow expired")
	}
	f.consumedFlows[state] = expUnix
	return nil
}

func (f *OIDCBrowserFlow) isRevoked(sid string, expUnix, nowUnix int64) bool {
	if f.revStore != nil {
		revCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		revoked, err := f.revStore.IsAuthRevoked(revCtx, "oidc_session", hashRevocationKey(sid), nowUnix)
		cancel()
		if err != nil || revoked {
			return true
		}
	}
	f.revMu.Lock()
	defer f.revMu.Unlock()
	if expUnix <= f.minValidExp {
		return true
	}
	exp, exists := f.revoked[sid]
	if !exists {
		return false
	}
	if exp <= nowUnix {
		delete(f.revoked, sid)
		return false
	}
	return true
}

func hashRevocationKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func pruneAndEvictExpiringMap(entries map[string]int64, minExp *int64, nowUnix int64, maxEntries int) {
	cutoff := nowUnix
	if minExp != nil && *minExp > cutoff {
		cutoff = *minExp
	}
	for k, exp := range entries {
		if exp <= cutoff {
			delete(entries, k)
		}
	}
	for len(entries) >= maxEntries {
		var oldestKey string
		var earliestExp int64
		first := true
		for k, exp := range entries {
			if first || exp < earliestExp {
				oldestKey = k
				earliestExp = exp
				first = false
			}
		}
		if oldestKey == "" {
			return
		}
		delete(entries, oldestKey)
		if minExp != nil && earliestExp > *minExp {
			*minExp = earliestExp
			for k, exp := range entries {
				if exp <= *minExp {
					delete(entries, k)
				}
			}
		}
	}
}

func (f *OIDCBrowserFlow) resolveEndpoints(ctx context.Context) (string, string, error) {
	f.epMu.Lock()
	authEP, tokEP := f.authEndpoint, f.tokEndpoint
	f.epMu.Unlock()
	if authEP != "" && tokEP != "" {
		return authEP, tokEP, nil
	}

	discURL := strings.TrimRight(f.issuer, "/") + "/.well-known/openid-configuration"
	body, err := f.verifier.fetchMetadataJSON(ctx, discURL)
	if err != nil {
		return "", "", err
	}
	var doc struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return "", "", security.OIDCDeniedError("malformed oidc discovery document")
	}
	normIss, err := normalizeOIDCURL(doc.Issuer, true)
	if err != nil || normIss != strings.TrimRight(f.issuer, "/") {
		return "", "", security.OIDCDeniedError("oidc discovery issuer mismatch")
	}
	if authEP == "" {
		authEP, err = normalizeDiscoveredOIDCURL(f.issuer, doc.AuthorizationEndpoint, false)
		if err != nil {
			return "", "", security.OIDCDeniedError("invalid oidc discovery authorization_endpoint")
		}
	}
	if tokEP == "" {
		tokEP, err = normalizeDiscoveredOIDCURL(f.issuer, doc.TokenEndpoint, false)
		if err != nil {
			return "", "", security.OIDCDeniedError("invalid oidc discovery token_endpoint")
		}
	}

	f.epMu.Lock()
	if f.authEndpoint == "" {
		f.authEndpoint = authEP
	}
	if f.tokEndpoint == "" {
		f.tokEndpoint = tokEP
	}
	f.epMu.Unlock()
	return authEP, tokEP, nil
}

func normalizeOIDCScopes(in []string) string {
	seen := map[string]bool{"openid": true}
	out := []string{"openid"}
	if len(in) == 0 {
		out = append(out, "profile", "email")
		return strings.Join(out, " ")
	}
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return strings.Join(out, " ")
}

func deriveDomainAEADKey(domainLabel string, masterSecret []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(domainLabel))
	_, _ = h.Write(masterSecret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func sealAESGCMJSON(key [32]byte, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, rerr := rand.Read(nonce); rerr != nil {
		return "", rerr
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	encoded := base64.RawURLEncoding.EncodeToString(sealed)
	if len(encoded) > maxSealedCookieBytes {
		return "", security.InvalidInputError("sealed cookie exceeds max length")
	}
	return encoded, nil
}

func openAESGCMJSON(key [32]byte, token string, dst any) error {
	if len(token) == 0 || len(token) > maxSealedCookieBytes {
		return security.OIDCDeniedError("invalid cookie length")
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return security.OIDCDeniedError("malformed cookie encoding")
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	ns := gcm.NonceSize()
	if len(raw) <= ns {
		return security.OIDCDeniedError("malformed cookie ciphertext")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return security.OIDCDeniedError("cookie authentication failed")
	}
	return json.Unmarshal(plain, dst)
}

func randomURLToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
