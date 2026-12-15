package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultGitHubOAuthBaseURL = "https://github.com"
	defaultGitHubAPIBaseURL   = "https://api.github.com"
	defaultUserTokenTTL       = 8 * time.Hour
	tokenRefreshMargin        = 60 * time.Second
	maxGitHubAuthRespBytes    = 1 << 20
)

// GitHubUserTokenConfig configures delegated GitHub App / OAuth user-to-server token refresh.
type GitHubUserTokenConfig struct {
	ClientID       string
	ClientSecret   string
	InitialToken   string
	RefreshToken   string
	OAuthBaseURL   string
	TokenTTL       time.Duration
	Client         *http.Client
	Now            func() time.Time
	OnTokenRefresh func(accessToken, refreshToken string, expiresAt time.Time) error
}

// GitHubUserTokenProvider manages and refreshes delegated user-to-server GitHub tokens.
type GitHubUserTokenProvider struct {
	clientID       string
	clientSecret   string
	oauthBaseURL   string
	defaultTTL     time.Duration
	client         *http.Client
	now            func() time.Time
	onTokenRefresh func(accessToken, refreshToken string, expiresAt time.Time) error

	mu           sync.Mutex
	accessToken  string
	refreshToken string
	expiresAt    time.Time
}

// NewGitHubUserTokenProvider constructs a delegated user-to-server GitHub token provider.
func NewGitHubUserTokenProvider(cfg GitHubUserTokenConfig) (*GitHubUserTokenProvider, error) {
	baseRaw := strings.TrimSpace(cfg.OAuthBaseURL)
	if baseRaw == "" {
		baseRaw = defaultGitHubOAuthBaseURL
	}
	oauthBase, err := normalizeOIDCURL(baseRaw, true)
	if err != nil {
		return nil, err
	}
	initTok := strings.TrimSpace(cfg.InitialToken)
	refTok := strings.TrimSpace(cfg.RefreshToken)
	cid := strings.TrimSpace(cfg.ClientID)
	csec := strings.TrimSpace(cfg.ClientSecret)
	if initTok == "" && refTok == "" {
		return nil, security.InvalidInputError("github user token provider requires initial or refresh token")
	}
	if refTok != "" && (cid == "" || csec == "") {
		return nil, security.InvalidInputError("github user token refresh requires client_id and client_secret")
	}
	ttl := cfg.TokenTTL
	if ttl <= 0 {
		ttl = defaultUserTokenTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var expAt time.Time
	if initTok != "" {
		expAt = nowFn().Add(ttl)
	}
	return &GitHubUserTokenProvider{
		clientID:       cid,
		clientSecret:   csec,
		oauthBaseURL:   oauthBase,
		defaultTTL:     ttl,
		client:         secureNoRedirectClient(cfg.Client),
		now:            nowFn,
		onTokenRefresh: cfg.OnTokenRefresh,
		accessToken:    initTok,
		refreshToken:   refTok,
		expiresAt:      expAt,
	}, nil
}

// Token returns a valid delegated user-to-server access token, refreshing when close to expiry.
func (p *GitHubUserTokenProvider) Token(ctx context.Context) (string, error) {
	if p == nil {
		return "", security.InvalidInputError("github user token provider is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	if p.accessToken != "" && now.Add(tokenRefreshMargin).Before(p.expiresAt) {
		return p.accessToken, nil
	}
	if p.refreshToken == "" {
		return "", security.OIDCDeniedError("github user access token expired without refresh token")
	}

	form := url.Values{
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
		"grant_type":    {"refresh_token"},
		"refresh_token": {p.refreshToken},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.oauthBaseURL+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", security.InvalidInputError("cannot create github oauth refresh request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req) //nolint:gosec // host-configured GitHub OAuth refresh endpoint (2026-12-15)
	if err != nil {
		return "", security.UpstreamFailedError("github oauth refresh request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubAuthRespBytes+1))
	if err != nil || len(raw) > maxGitHubAuthRespBytes {
		return "", security.UpstreamFailedError("github oauth refresh response invalid")
	}
	if resp.StatusCode != http.StatusOK {
		return "", security.OIDCDeniedError("github oauth refresh rejected")
	}

	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Error != "" || strings.TrimSpace(out.AccessToken) == "" {
		return "", security.OIDCDeniedError("github oauth refresh returned invalid payload")
	}

	ttl := p.defaultTTL
	if out.ExpiresIn > 0 {
		ttl = time.Duration(out.ExpiresIn) * time.Second
	}
	newAccess := strings.TrimSpace(out.AccessToken)
	newRefresh := p.refreshToken
	if strings.TrimSpace(out.RefreshToken) != "" {
		newRefresh = strings.TrimSpace(out.RefreshToken)
	}
	newExp := now.Add(ttl)
	if p.onTokenRefresh != nil {
		if err := p.onTokenRefresh(newAccess, newRefresh, newExp); err != nil {
			return "", err
		}
	}
	p.accessToken = newAccess
	p.refreshToken = newRefresh
	p.expiresAt = newExp
	return p.accessToken, nil
}

// GitHubAppConfig configures RS256 GitHub App JWT signing and installation token minting.
type GitHubAppConfig struct {
	AppID          int64
	InstallationID int64
	PrivateKeyPEM  []byte
	APIBaseURL     string
	Repositories   []string
	Permissions    map[string]string
	Client         *http.Client
	Now            func() time.Time
}

// GitHubAppTokenProvider mints and caches scoped short-lived GitHub App installation tokens.
type GitHubAppTokenProvider struct {
	appID          int64
	installationID int64
	key            *rsa.PrivateKey
	apiBaseURL     string
	repositories   []string
	permissions    map[string]string
	client         *http.Client
	now            func() time.Time

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

// NewGitHubAppTokenProvider parses the host RSA PEM key and configures installation token minting.
func NewGitHubAppTokenProvider(cfg GitHubAppConfig) (*GitHubAppTokenProvider, error) {
	if cfg.AppID <= 0 {
		return nil, security.InvalidInputError("github app id must be positive")
	}
	if cfg.InstallationID <= 0 {
		return nil, security.InvalidInputError("github installation id must be positive")
	}
	baseRaw := strings.TrimSpace(cfg.APIBaseURL)
	if baseRaw == "" {
		baseRaw = defaultGitHubAPIBaseURL
	}
	apiBase, err := normalizeOIDCURL(baseRaw, true)
	if err != nil {
		return nil, err
	}
	rsaKey, err := parseRSAPrivateKeyPEM(cfg.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var perms map[string]string
	if len(cfg.Permissions) > 0 {
		perms = make(map[string]string, len(cfg.Permissions))
		for k, v := range cfg.Permissions {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				return nil, security.InvalidInputError("github app permissions must be non-empty key/value")
			}
			perms[k] = v
		}
	}
	repos := make([]string, 0, len(cfg.Repositories))
	for _, r := range cfg.Repositories {
		if t := strings.TrimSpace(r); t != "" {
			repos = append(repos, t)
		}
	}
	return &GitHubAppTokenProvider{
		appID:          cfg.AppID,
		installationID: cfg.InstallationID,
		key:            rsaKey,
		apiBaseURL:     apiBase,
		repositories:   repos,
		permissions:    perms,
		client:         secureNoRedirectClient(cfg.Client),
		now:            nowFn,
	}, nil
}

func (p *GitHubAppTokenProvider) signAppJWT(now time.Time) (string, error) {
	if p == nil || p.key == nil {
		return "", security.InvalidInputError("github app token provider is not initialized")
	}
	hdrRaw, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{Alg: "RS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	claimsRaw, err := json.Marshal(struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}{
		Iat: now.UTC().Unix() - 60,
		Exp: now.UTC().Unix() + 540,
		Iss: strconv.FormatInt(p.appID, 10),
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrRaw) + "." + base64.RawURLEncoding.EncodeToString(claimsRaw)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", security.PluginFailedError("cannot sign github app jwt")
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Token returns a valid cached or freshly minted GitHub App installation token.
func (p *GitHubAppTokenProvider) Token(ctx context.Context) (string, error) {
	if p == nil {
		return "", security.InvalidInputError("github app token provider is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	if p.token != "" && now.Add(tokenRefreshMargin).Before(p.expiresAt) {
		return p.token, nil
	}

	appJWT, err := p.signAppJWT(now)
	if err != nil {
		return "", err
	}
	reqBody := struct {
		Repositories []string          `json:"repositories,omitempty"`
		Permissions  map[string]string `json:"permissions,omitempty"`
	}{
		Repositories: p.repositories,
		Permissions:  p.permissions,
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return "", security.InvalidInputError("cannot encode github installation token request")
	}

	endpoint := fmt.Sprintf("%s/app/installations/%d/access_tokens", p.apiBaseURL, p.installationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", security.InvalidInputError("cannot create github installation token request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+appJWT)
	req.Header.Set("User-Agent", "oap-auth")

	resp, err := p.client.Do(req) //nolint:gosec // configured GitHub App installation token endpoint (2026-12-15)
	if err != nil {
		return "", security.UpstreamFailedError("github installation token request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubAuthRespBytes+1))
	if err != nil || len(rawResp) > maxGitHubAuthRespBytes {
		return "", security.UpstreamFailedError("github installation token response invalid")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", security.OIDCDeniedError("github installation token request rejected")
	}

	var out struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if json.Unmarshal(rawResp, &out) != nil || strings.TrimSpace(out.Token) == "" {
		return "", security.OIDCDeniedError("github installation token response malformed")
	}
	expAt := now.Add(time.Hour)
	if parsed, perr := time.Parse(time.RFC3339, strings.TrimSpace(out.ExpiresAt)); perr == nil {
		expAt = parsed.UTC()
	}
	p.token = strings.TrimSpace(out.Token)
	p.expiresAt = expAt
	return p.token, nil
}

func parseRSAPrivateKeyPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, security.InvalidInputError("invalid github app private key pem")
	}
	var rsaKey *rsa.PrivateKey
	if k1, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		rsaKey = k1
	} else if k8, err8 := x509.ParsePKCS8PrivateKey(block.Bytes); err8 == nil {
		if cast, ok := k8.(*rsa.PrivateKey); ok {
			rsaKey = cast
		}
	}
	if rsaKey == nil || rsaKey.N.BitLen() < minRSAModulusBits {
		return nil, security.InvalidInputError("github app requires >=2048-bit RSA private key")
	}
	return rsaKey, nil
}
