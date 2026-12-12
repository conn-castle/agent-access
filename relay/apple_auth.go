package relay

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAppleJWKSURL     = "https://appleid.apple.com/auth/keys"
	defaultAppleTokenURL    = "https://appleid.apple.com/auth/token"
	defaultAppleRevokeURL   = "https://appleid.apple.com/auth/revoke"
	appleIssuerURL          = "https://appleid.apple.com"
	defaultAppleJWKSTTL     = 15 * time.Minute
	minAppleJWKSTTL         = 15 * time.Minute
	maxAppleJWKSTTL         = 60 * time.Minute
	unknownKidFetchCooldown = 60 * time.Second
	jwksFailureCooldown     = 15 * time.Second
	appleTokenClockSkew     = 60 * time.Second
	maxAppleHTTPBodyBytes   = 1 * 1024 * 1024
)

// ErrUpstreamApple indicates a transient failure communicating with upstream
// Apple identity or App Store services.
var ErrUpstreamApple = errors.New("upstream apple service unavailable")

// AppleAuthConfig configures Sign in with Apple JWKS identity verification and
// authorization-code revocation.
type AppleAuthConfig struct {
	ClientID      string
	TeamID        string
	KeyID         string
	PrivateKeyPEM []byte
	JWKSURL       string
	TokenURL      string
	RevokeURL     string
	HTTPClient    *http.Client
	Clock         Clock
}

// RealAppleAuthVerifier verifies Sign in with Apple identity tokens against
// Apple's JWKS endpoint and revokes authorization codes via Apple's token
// exchange and revocation endpoints.
type RealAppleAuthVerifier struct {
	cfg        AppleAuthConfig
	privateKey *ecdsa.PrivateKey
	httpClient *http.Client
	clock      Clock

	fetchMu          sync.Mutex
	cacheMu          sync.RWMutex
	keys             map[string]*rsa.PublicKey
	expiresAt        time.Time
	lastUnknownFetch time.Time
	lastFailedFetch  time.Time
}

var _ AppleAuthVerifier = (*RealAppleAuthVerifier)(nil)

// NewRealAppleAuthVerifier creates a Sign in with Apple verifier.
func NewRealAppleAuthVerifier(cfg AppleAuthConfig) (*RealAppleAuthVerifier, error) {
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.TeamID = strings.TrimSpace(cfg.TeamID)
	cfg.KeyID = strings.TrimSpace(cfg.KeyID)
	if cfg.ClientID == "" {
		return nil, errors.New("apple auth client_id is required")
	}
	if strings.TrimSpace(cfg.JWKSURL) == "" {
		cfg.JWKSURL = defaultAppleJWKSURL
	}
	if strings.TrimSpace(cfg.TokenURL) == "" {
		cfg.TokenURL = defaultAppleTokenURL
	}
	if strings.TrimSpace(cfg.RevokeURL) == "" {
		cfg.RevokeURL = defaultAppleRevokeURL
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = RealClock{}
	}

	var privKey *ecdsa.PrivateKey
	if len(bytes.TrimSpace(cfg.PrivateKeyPEM)) > 0 {
		var err error
		privKey, err = parseES256PrivateKey(cfg.PrivateKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse apple auth private key: %w", err)
		}
	}

	return &RealAppleAuthVerifier{
		cfg:        cfg,
		privateKey: privKey,
		httpClient: httpClient,
		clock:      clock,
		keys:       make(map[string]*rsa.PublicKey),
	}, nil
}

// VerifyIdentityToken verifies a Sign in with Apple RS256 identity token JWT
// and returns the verified Apple subject (`sub`).
func (v *RealAppleAuthVerifier) VerifyIdentityToken(ctx context.Context, identityToken string) (string, error) {
	parts := strings.Split(strings.TrimSpace(identityToken), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", fmt.Errorf("%w: malformed apple identity token", ErrUnauthorized)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", fmt.Errorf("%w: invalid apple token header encoding", ErrUnauthorized)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return "", fmt.Errorf("%w: invalid apple token header json", ErrUnauthorized)
	}
	if header.Alg != "RS256" {
		return "", fmt.Errorf("%w: unsupported apple token alg %q", ErrUnauthorized, header.Alg)
	}
	if strings.TrimSpace(header.Kid) == "" {
		return "", fmt.Errorf("%w: missing apple token kid", ErrUnauthorized)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: invalid apple token payload encoding", ErrUnauthorized)
	}
	var claims struct {
		Iss string `json:"iss"`
		Aud string `json:"aud"`
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
		Nbf int64  `json:"nbf"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", fmt.Errorf("%w: invalid apple token payload json", ErrUnauthorized)
	}
	if claims.Iss != appleIssuerURL {
		return "", fmt.Errorf("%w: unexpected apple token issuer", ErrUnauthorized)
	}
	if claims.Aud != v.cfg.ClientID {
		return "", fmt.Errorf("%w: unexpected apple token audience", ErrUnauthorized)
	}
	sub := strings.TrimSpace(claims.Sub)
	if sub == "" {
		return "", fmt.Errorf("%w: missing apple token subject", ErrUnauthorized)
	}
	if claims.Exp <= 0 {
		return "", fmt.Errorf("%w: missing apple token expiration", ErrUnauthorized)
	}

	now := v.clock.Now()
	expTime := time.Unix(claims.Exp, 0).UTC()
	if now.After(expTime.Add(appleTokenClockSkew)) {
		return "", fmt.Errorf("%w: apple identity token expired", ErrUnauthorized)
	}
	if claims.Nbf > 0 {
		nbfTime := time.Unix(claims.Nbf, 0).UTC()
		if now.Add(appleTokenClockSkew).Before(nbfTime) {
			return "", fmt.Errorf("%w: apple identity token not yet valid", ErrUnauthorized)
		}
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("%w: invalid apple token signature encoding", ErrUnauthorized)
	}

	pubKey, err := v.getSigningKey(ctx, header.Kid)
	if err != nil {
		return "", err
	}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return "", fmt.Errorf("%w: apple token signature verification failed", ErrUnauthorized)
	}

	return sub, nil
}

// RevokeAuthorizationCode exchanges an authorization code with Apple's token
// endpoint, verifies that the returned id_token belongs to expectedAppleSubject,
// and revokes the resulting refresh or access token via Apple's revoke endpoint.
func (v *RealAppleAuthVerifier) RevokeAuthorizationCode(ctx context.Context, expectedAppleSubject, authorizationCode string) error {
	expectedSub := strings.TrimSpace(expectedAppleSubject)
	code := strings.TrimSpace(authorizationCode)
	if expectedSub == "" || code == "" {
		return fmt.Errorf("%w: expected subject and authorization code are required", ErrUnauthorized)
	}
	if v.privateKey == nil || v.cfg.TeamID == "" || v.cfg.KeyID == "" {
		return errors.New("apple auth signing credentials are not configured")
	}

	clientSecret, err := v.mintClientSecret()
	if err != nil {
		return err
	}

	form := url.Values{}
	form.Set("client_id", v.cfg.ClientID)
	form.Set("client_secret", clientSecret)
	form.Set("code", code)
	form.Set("grant_type", "authorization_code")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: apple token exchange request failed: %w", ErrUpstreamApple, err)
	}
	body, readErr := readBoundedBody(resp.Body, maxAppleHTTPBodyBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("%w: read apple token exchange response: %w", ErrUpstreamApple, readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return classifyAppleHTTPError("token exchange", resp.StatusCode, body)
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return fmt.Errorf("%w: decode apple token exchange response: %w", ErrUpstreamApple, err)
	}
	if strings.TrimSpace(tokenResp.IDToken) == "" {
		return fmt.Errorf("%w: apple token exchange response missing id_token", ErrUnauthorized)
	}

	subject, err := v.VerifyIdentityToken(ctx, tokenResp.IDToken)
	if err != nil {
		if errors.Is(err, ErrUpstreamApple) {
			return err
		}
		return fmt.Errorf("%w: verify exchanged apple id_token: %v", ErrUnauthorized, err)
	}
	if subject != expectedSub {
		return fmt.Errorf("%w: apple subject mismatch on authorization code", ErrUnauthorized)
	}

	revokeToken := strings.TrimSpace(tokenResp.RefreshToken)
	tokenHint := "refresh_token"
	if revokeToken == "" {
		revokeToken = strings.TrimSpace(tokenResp.AccessToken)
		tokenHint = "access_token"
	}
	if revokeToken == "" {
		return errors.New("apple token exchange response missing revocable token")
	}

	revokeForm := url.Values{}
	revokeForm.Set("client_id", v.cfg.ClientID)
	revokeForm.Set("client_secret", clientSecret)
	revokeForm.Set("token", revokeToken)
	revokeForm.Set("token_type_hint", tokenHint)

	revokeReq, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.RevokeURL, strings.NewReader(revokeForm.Encode()))
	if err != nil {
		return err
	}
	revokeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	revokeResp, err := v.httpClient.Do(revokeReq)
	if err != nil {
		return fmt.Errorf("%w: apple revoke request failed: %w", ErrUpstreamApple, err)
	}
	revokeBody, readErr := readBoundedBody(revokeResp.Body, maxAppleHTTPBodyBytes)
	_ = revokeResp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("%w: read apple revoke response: %w", ErrUpstreamApple, readErr)
	}
	if revokeResp.StatusCode < 200 || revokeResp.StatusCode >= 300 {
		return classifyAppleHTTPError("token revocation", revokeResp.StatusCode, revokeBody)
	}
	return nil
}

func (v *RealAppleAuthVerifier) mintClientSecret() (string, error) {
	now := v.clock.Now()
	header := struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}{
		Alg: "ES256",
		Kid: v.cfg.KeyID,
		Typ: "JWT",
	}
	claims := struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Aud string `json:"aud"`
		Sub string `json:"sub"`
	}{
		Iss: v.cfg.TeamID,
		Iat: now.Unix(),
		Exp: now.Add(5 * time.Minute).Unix(),
		Aud: appleIssuerURL,
		Sub: v.cfg.ClientID,
	}
	return signES256JWT(v.privateKey, header, claims)
}

func (v *RealAppleAuthVerifier) getSigningKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	now := v.clock.Now()

	v.cacheMu.RLock()
	key, found := v.keys[kid]
	fresh := now.Before(v.expiresAt)
	hasKeys := len(v.keys) > 0
	withinCooldown := !v.lastUnknownFetch.IsZero() && now.Before(v.lastUnknownFetch.Add(unknownKidFetchCooldown))
	withinFailureCooldown := hasKeys && !v.lastFailedFetch.IsZero() && now.Before(v.lastFailedFetch.Add(jwksFailureCooldown))
	v.cacheMu.RUnlock()

	if found && (fresh || withinFailureCooldown) {
		return key, nil
	}
	if !found && withinFailureCooldown {
		return nil, fmt.Errorf("%w: apple jwks refresh temporarily unavailable", ErrUpstreamApple)
	}
	if !found && fresh && hasKeys && withinCooldown {
		return nil, fmt.Errorf("%w: unknown apple jwks key id %q", ErrUnauthorized, kid)
	}

	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()

	// Re-check cache and cooldowns in case a concurrent caller already refreshed or recorded a failure.
	now = v.clock.Now()
	v.cacheMu.RLock()
	key, found = v.keys[kid]
	fresh = now.Before(v.expiresAt)
	hasKeys = len(v.keys) > 0
	withinCooldown = !v.lastUnknownFetch.IsZero() && now.Before(v.lastUnknownFetch.Add(unknownKidFetchCooldown))
	withinFailureCooldown = hasKeys && !v.lastFailedFetch.IsZero() && now.Before(v.lastFailedFetch.Add(jwksFailureCooldown))
	v.cacheMu.RUnlock()

	if found && (fresh || withinFailureCooldown) {
		return key, nil
	}
	if !found && withinFailureCooldown {
		return nil, fmt.Errorf("%w: apple jwks refresh temporarily unavailable", ErrUpstreamApple)
	}
	if !found && fresh && hasKeys && withinCooldown {
		return nil, fmt.Errorf("%w: unknown apple jwks key id %q", ErrUnauthorized, kid)
	}

	if !found && fresh && hasKeys {
		v.cacheMu.Lock()
		v.lastUnknownFetch = now
		v.cacheMu.Unlock()
	}

	// Refetch JWKS once (either cache expired or unknown kid outside cooldown).
	keys, ttl, err := v.fetchJWKS(ctx)
	if err != nil {
		// Retain previously cached keys if available so transient Apple outages
		// do not break sign-ins for already-cached keys, and record a short
		// failure cooldown so concurrent callers do not pile onto Apple.
		var staleKey *rsa.PublicKey
		var staleFound bool
		v.cacheMu.Lock()
		if len(v.keys) > 0 {
			v.lastFailedFetch = v.clock.Now()
			staleKey, staleFound = v.keys[kid]
		}
		v.cacheMu.Unlock()
		if staleFound {
			return staleKey, nil
		}
		return nil, err
	}

	v.cacheMu.Lock()
	v.keys = keys
	v.expiresAt = v.clock.Now().Add(ttl)
	v.lastFailedFetch = time.Time{}
	key, found = v.keys[kid]
	v.cacheMu.Unlock()

	if !found {
		return nil, fmt.Errorf("%w: unknown apple jwks key id %q", ErrUnauthorized, kid)
	}
	return key, nil
}

func (v *RealAppleAuthVerifier) fetchJWKS(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: build apple jwks request: %w", ErrUpstreamApple, err)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: fetch apple jwks: %w", ErrUpstreamApple, err)
	}
	body, readErr := readBoundedBody(resp.Body, maxAppleHTTPBodyBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, 0, fmt.Errorf("%w: read apple jwks: %w", ErrUpstreamApple, readErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, fmt.Errorf("%w: fetch apple jwks: unexpected status %d", ErrUpstreamApple, resp.StatusCode)
	}

	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: decode apple jwks: %w", ErrUpstreamApple, err)
	}

	parsed := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || strings.TrimSpace(k.Kid) == "" {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) == 0 {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 {
			continue
		}
		n := new(big.Int).SetBytes(nBytes)
		eBig := new(big.Int).SetBytes(eBytes)
		if n.BitLen() < 2048 || !eBig.IsInt64() {
			continue
		}
		eVal := eBig.Int64()
		if eVal < 3 || eVal > 1<<31-1 {
			continue
		}
		parsed[k.Kid] = &rsa.PublicKey{
			N: n,
			E: int(eVal),
		}
	}
	if len(parsed) == 0 {
		return nil, 0, fmt.Errorf("%w: apple jwks contained no valid RS256 keys", ErrUpstreamApple)
	}

	ttl := defaultAppleJWKSTTL
	if ccTTL, ok := parseCacheControlMaxAge(resp.Header.Get("Cache-Control")); ok {
		ttl = ccTTL
	}
	return parsed, ttl, nil
}

func parseCacheControlMaxAge(header string) (time.Duration, bool) {
	if strings.TrimSpace(header) == "" {
		return 0, false
	}
	parts := strings.Split(header, ",")
	for _, part := range parts {
		directive := strings.ToLower(strings.TrimSpace(part))
		// Ignore no-store / no-cache so Apple JWKS responses remain cached for
		// at least minAppleJWKSTTL.
		if directive == "no-store" || directive == "no-cache" {
			continue
		}
		if strings.HasPrefix(directive, "max-age=") {
			valStr := strings.TrimSpace(strings.TrimPrefix(directive, "max-age="))
			valStr = strings.Trim(valStr, "\"")
			sec, err := strconv.Atoi(valStr)
			if err == nil {
				ttl := time.Duration(sec) * time.Second
				if ttl < minAppleJWKSTTL {
					ttl = minAppleJWKSTTL
				}
				if ttl > maxAppleJWKSTTL {
					ttl = maxAppleJWKSTTL
				}
				return ttl, true
			}
		}
	}
	return 0, false
}

func classifyAppleHTTPError(op string, statusCode int, body []byte) error {
	var appleErr struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &appleErr)
	errCode := strings.TrimSpace(appleErr.Error)
	if statusCode >= 400 && statusCode < 500 {
		if errCode != "" {
			return fmt.Errorf("%w: apple %s failed (status=%d error=%s)", ErrUnauthorized, op, statusCode, errCode)
		}
		return fmt.Errorf("%w: apple %s failed (status=%d)", ErrUnauthorized, op, statusCode)
	}
	if errCode != "" {
		return fmt.Errorf("%w: apple %s failed (status=%d error=%s)", ErrUpstreamApple, op, statusCode, errCode)
	}
	return fmt.Errorf("%w: apple %s failed (status=%d)", ErrUpstreamApple, op, statusCode)
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("response body exceeds maximum allowed size")
	}
	return data, nil
}

func parseES256PrivateKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(bytes.TrimSpace(pemBytes))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ECDSA")
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, errors.New("ECDSA private key must use curve P-256")
	}
	return ecKey, nil
}

func signES256JWT(key *ecdsa.PrivateKey, header any, claims any) (string, error) {
	if key == nil {
		return "", errors.New("missing ES256 signing key")
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:]), nil
}
