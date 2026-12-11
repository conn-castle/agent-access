package relay

import (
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
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time {
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

func generateTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

func generateTestES256PEM(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ES256 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS8 key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})
	return key, pemBytes
}

func signRS256JWT(t *testing.T, key *rsa.PrivateKey, header map[string]any, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal jwt header: %v", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jwt claims: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256 jwt: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaPublicKeyToJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func verifyES256JWT(t *testing.T, pub *ecdsa.PublicKey, token string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT parts, got %d", len(parts))
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT claims: %v", err)
	}
	sb, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode JWT signature: %v", err)
	}
	if len(sb) != 64 {
		t.Fatalf("expected 64-byte ES256 raw signature, got %d", len(sb))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sb[:32])
	s := new(big.Int).SetBytes(sb[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatalf("ES256 JWT signature invalid")
	}
	var hdr, claims map[string]any
	if err := json.Unmarshal(hb, &hdr); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if err := json.Unmarshal(cb, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return hdr, claims
}

func TestRealAppleAuthVerifier_VerifyIdentityToken(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	rsaKey1 := generateTestRSAKey(t)
	rsaKey2 := generateTestRSAKey(t)

	var jwksFetches atomic.Int32
	var activeKid atomic.Value
	activeKid.Store("kid-1")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/keys" {
			http.NotFound(w, r)
			return
		}
		jwksFetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=300")
		var keys []map[string]any
		if activeKid.Load().(string) == "kid-1" {
			keys = append(keys, rsaPublicKeyToJWK("kid-1", &rsaKey1.PublicKey))
		} else {
			keys = append(keys, rsaPublicKeyToJWK("kid-2", &rsaKey2.PublicKey))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer srv.Close()

	verifier, err := NewRealAppleAuthVerifier(AppleAuthConfig{
		ClientID:   "dev.agent-access.AgentAccess",
		JWKSURL:    srv.URL + "/auth/keys",
		HTTPClient: srv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppleAuthVerifier: %v", err)
	}

	ctx := context.Background()
	validTok1 := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "001234.abcdef.5678",
			"exp": clk.Now().Add(10 * time.Minute).Unix(),
		},
	)

	// 1. Valid token fetches JWKS once and caches across repeated verifications.
	sub, err := verifier.VerifyIdentityToken(ctx, validTok1)
	if err != nil {
		t.Fatalf("VerifyIdentityToken: %v", err)
	}
	if sub != "001234.abcdef.5678" {
		t.Fatalf("unexpected subject: %q", sub)
	}
	sub2, err := verifier.VerifyIdentityToken(ctx, validTok1)
	if err != nil || sub2 != sub {
		t.Fatalf("cached VerifyIdentityToken failed: sub=%q err=%v", sub2, err)
	}
	if got := jwksFetches.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS fetch while cached, got %d", got)
	}

	// 2. Clock skew <= 60s allowed; > 60s rejected.
	skewTok := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-skew",
			"exp": clk.Now().Add(-30 * time.Second).Unix(),
		},
	)
	if sub, err := verifier.VerifyIdentityToken(ctx, skewTok); err != nil || sub != "sub-skew" {
		t.Fatalf("expected token within 60s skew to pass, got sub=%q err=%v", sub, err)
	}

	expiredTok := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-expired",
			"exp": clk.Now().Add(-61 * time.Second).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, expiredTok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}

	// 3. Invalid aud, iss, alg, empty sub, tampered signature.
	wrongAud := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "com.other.App",
			"sub": "sub-1",
			"exp": clk.Now().Add(5 * time.Minute).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, wrongAud); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong aud, got %v", err)
	}

	wrongIss := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://evil.example.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-1",
			"exp": clk.Now().Add(5 * time.Minute).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, wrongIss); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong iss, got %v", err)
	}

	wrongAlg := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "HS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-1",
			"exp": clk.Now().Add(5 * time.Minute).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, wrongAlg); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong alg, got %v", err)
	}

	emptySub := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "   ",
			"exp": clk.Now().Add(5 * time.Minute).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, emptySub); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for empty sub, got %v", err)
	}

	parts := strings.Split(validTok1, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://appleid.apple.com","aud":"dev.agent-access.AgentAccess","sub":"attacker","exp":` + "2000000000" + `}`))
	tamperedTok := parts[0] + "." + tamperedPayload + "." + parts[2]
	if _, err := verifier.VerifyIdentityToken(ctx, tamperedTok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for tampered token, got %v", err)
	}

	// 4. Kid rotation triggers refetch once even before Cache-Control expiry.
	activeKid.Store("kid-2")
	tokKid2 := signRS256JWT(t, rsaKey2,
		map[string]any{"alg": "RS256", "kid": "kid-2"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-rotated",
			"exp": clk.Now().Add(10 * time.Minute).Unix(),
		},
	)
	subRot, err := verifier.VerifyIdentityToken(ctx, tokKid2)
	if err != nil || subRot != "sub-rotated" {
		t.Fatalf("expected rotated kid-2 to verify after refetch, got sub=%q err=%v", subRot, err)
	}
	if got := jwksFetches.Load(); got != 2 {
		t.Fatalf("expected 2 JWKS fetches after kid rotation, got %d", got)
	}

	// Advance past the 60s unknown-kid cooldown, then test unknown kid refetch.
	clk.Advance(61 * time.Second)
	tokUnknown := signRS256JWT(t, rsaKey2,
		map[string]any{"alg": "RS256", "kid": "kid-missing"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-missing",
			"exp": clk.Now().Add(10 * time.Minute).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, tokUnknown); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for missing kid, got %v", err)
	}
	if got := jwksFetches.Load(); got != 3 {
		t.Fatalf("expected 3 JWKS fetches after unknown kid attempt, got %d", got)
	}

	// 5. max-age=300 is clamped to 15m minimum; advancing past 15m triggers fresh JWKS fetch.
	clk.Advance(15*time.Minute + time.Second)
	tokKid2Fresh := signRS256JWT(t, rsaKey2,
		map[string]any{"alg": "RS256", "kid": "kid-2"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-fresh",
			"exp": clk.Now().Add(10 * time.Minute).Unix(),
		},
	)
	if sub, err := verifier.VerifyIdentityToken(ctx, tokKid2Fresh); err != nil || sub != "sub-fresh" {
		t.Fatalf("expected verify after cache expiry, got sub=%q err=%v", sub, err)
	}
	if got := jwksFetches.Load(); got != 4 {
		t.Fatalf("expected 4 JWKS fetches after clamped 15m TTL expiry, got %d", got)
	}
}

func TestRealAppleAuthVerifier_JWKSCacheControl_Cooldown_StaleFallback_And_UpstreamError(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	rsaKey1 := generateTestRSAKey(t)
	rsaKey2 := generateTestRSAKey(t)

	var fetches atomic.Int32
	var cacheControl atomic.Value
	cacheControl.Store("no-store, no-cache")
	var return500 atomic.Bool
	var includeKey2 atomic.Bool
	fetchStarted := make(chan struct{}, 10)
	releaseFetch := make(chan struct{})
	var gateEnabled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if gateEnabled.Load() {
			fetchStarted <- struct{}{}
			<-releaseFetch
		}
		if return500.Load() {
			http.Error(w, "upstream outage", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", cacheControl.Load().(string))
		keys := []map[string]any{rsaPublicKeyToJWK("kid-1", &rsaKey1.PublicKey)}
		if includeKey2.Load() {
			keys = append(keys, rsaPublicKeyToJWK("kid-2", &rsaKey2.PublicKey))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer srv.Close()

	ctx := context.Background()

	// 1. Cold start failure wraps ErrUpstreamApple.
	return500.Store(true)
	coldVerifier, err := NewRealAppleAuthVerifier(AppleAuthConfig{
		ClientID:   "dev.agent-access.AgentAccess",
		JWKSURL:    srv.URL + "/auth/keys",
		HTTPClient: srv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppleAuthVerifier: %v", err)
	}
	tok1 := signRS256JWT(t, rsaKey1,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-1",
			"exp": clk.Now().Add(4 * time.Hour).Unix(),
		},
	)
	if _, err := coldVerifier.VerifyIdentityToken(ctx, tok1); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on cold-start JWKS outage, got %v", err)
	}

	// 2. Cache-Control: no-store, no-cache still caches for 15m.
	return500.Store(false)
	fetches.Store(0)
	verifier, err := NewRealAppleAuthVerifier(AppleAuthConfig{
		ClientID:   "dev.agent-access.AgentAccess",
		JWKSURL:    srv.URL + "/auth/keys",
		HTTPClient: srv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppleAuthVerifier: %v", err)
	}
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("VerifyIdentityToken: sub=%q err=%v", sub, err)
	}
	clk.Advance(14 * time.Minute)
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("cached VerifyIdentityToken under no-store failed: sub=%q err=%v", sub, err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS fetch within 15m despite no-store, got %d", got)
	}

	// 3. Unknown-kid refetch enforces 60s cooldown.
	tokUnknown := signRS256JWT(t, rsaKey2,
		map[string]any{"alg": "RS256", "kid": "kid-2"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-2",
			"exp": clk.Now().Add(4 * time.Hour).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, tokUnknown); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for unknown kid-2, got %v", err)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("expected 2 fetches after first unknown kid, got %d", got)
	}
	// Within 60s cooldown, another unknown kid does NOT refetch JWKS.
	clk.Advance(30 * time.Second)
	includeKey2.Store(true)
	if _, err := verifier.VerifyIdentityToken(ctx, tokUnknown); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized during 60s unknown-kid cooldown, got %v", err)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("expected fetches to remain 2 during 60s cooldown, got %d", got)
	}
	// After 60s cooldown expires, unknown kid triggers refetch and succeeds.
	clk.Advance(31 * time.Second)
	if sub, err := verifier.VerifyIdentityToken(ctx, tokUnknown); err != nil || sub != "sub-2" {
		t.Fatalf("expected kid-2 to verify after cooldown, got sub=%q err=%v", sub, err)
	}
	if got := fetches.Load(); got != 3 {
		t.Fatalf("expected 3 fetches after cooldown expiry, got %d", got)
	}

	// 4. Stale-cache resilience + 15s failure cooldown: when TTL expires and JWKS fails, cached keys are retained and subsequent calls do not hammer Apple for 15s.
	clk.Advance(16 * time.Minute)
	return500.Store(true)
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("expected stale cached key kid-1 to verify during JWKS outage, got sub=%q err=%v", sub, err)
	}
	if got := fetches.Load(); got != 4 {
		t.Fatalf("expected 4 fetches (attempted refresh on TTL expiry), got %d", got)
	}
	// Within 15s failure cooldown, cached kid succeeds with 0 fetches and uncached kid fails fast with ErrUpstreamApple and 0 fetches.
	clk.Advance(10 * time.Second)
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("expected cached kid-1 during failure cooldown, got sub=%q err=%v", sub, err)
	}
	tokMissing3 := signRS256JWT(t, rsaKey2,
		map[string]any{"alg": "RS256", "kid": "kid-3"},
		map[string]any{
			"iss": "https://appleid.apple.com",
			"aud": "dev.agent-access.AgentAccess",
			"sub": "sub-3",
			"exp": clk.Now().Add(4 * time.Hour).Unix(),
		},
	)
	if _, err := verifier.VerifyIdentityToken(ctx, tokMissing3); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple for uncached kid during outage, got %v", err)
	}
	if got := fetches.Load(); got != 4 {
		t.Fatalf("expected fetches to remain 4 during 15s failure cooldown, got %d", got)
	}

	// 5. Explicit max-age=7200 clamps to 60m maximum (after 15s failure cooldown expires).
	clk.Advance(6 * time.Second)
	return500.Store(false)
	cacheControl.Store("max-age=7200")
	fetches.Store(0)
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("refresh after outage: sub=%q err=%v", sub, err)
	}
	clk.Advance(59 * time.Minute)
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("within clamped 60m max-age: sub=%q err=%v", sub, err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected 1 fetch within clamped 60m max-age, got %d", got)
	}
	clk.Advance(2 * time.Minute)
	if sub, err := verifier.VerifyIdentityToken(ctx, tok1); err != nil || sub != "sub-1" {
		t.Fatalf("after clamped 60m max-age: sub=%q err=%v", sub, err)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("expected 2 fetches after clamped 60m max-age, got %d", got)
	}

	// 6. Concurrent fetches coalesce under fetchMu.
	coalesceVerifier, err := NewRealAppleAuthVerifier(AppleAuthConfig{
		ClientID:   "dev.agent-access.AgentAccess",
		JWKSURL:    srv.URL + "/auth/keys",
		HTTPClient: srv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppleAuthVerifier: %v", err)
	}
	fetches.Store(0)
	gateEnabled.Store(true)
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, verifyErr := coalesceVerifier.VerifyIdentityToken(ctx, tok1)
			errs <- verifyErr
		}()
	}
	<-fetchStarted
	close(releaseFetch)
	wg.Wait()
	gateEnabled.Store(false)
	close(errs)
	for verifyErr := range errs {
		if verifyErr != nil {
			t.Fatalf("concurrent VerifyIdentityToken failed: %v", verifyErr)
		}
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected 5 concurrent cold-start calls to coalesce into 1 JWKS fetch, got %d", got)
	}

	// 7. Concurrent sign-ins during an outage coalesce on failure cooldown and fall back to stale cache without repeated outbound requests.
	clk.Advance(16 * time.Minute)
	return500.Store(true)
	fetches.Store(0)
	releaseOutage := make(chan struct{})
	outageStarted := make(chan struct{}, 10)
	outageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if gateEnabled.Load() {
			outageStarted <- struct{}{}
			<-releaseOutage
		}
		if return500.Load() {
			http.Error(w, "outage", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{rsaPublicKeyToJWK("kid-1", &rsaKey1.PublicKey)},
		})
	}))
	defer outageSrv.Close()

	cooldownVerifier, err := NewRealAppleAuthVerifier(AppleAuthConfig{
		ClientID:   "dev.agent-access.AgentAccess",
		JWKSURL:    outageSrv.URL + "/auth/keys",
		HTTPClient: outageSrv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppleAuthVerifier(cooldown): %v", err)
	}
	return500.Store(false)
	if _, err := cooldownVerifier.VerifyIdentityToken(ctx, tok1); err != nil {
		t.Fatalf("prime cache failed: %v", err)
	}
	clk.Advance(16 * time.Minute)
	return500.Store(true)
	fetches.Store(0)
	gateEnabled.Store(true)
	var outageWG sync.WaitGroup
	outageErrs := make(chan error, 5)
	for range 5 {
		outageWG.Add(1)
		go func() {
			defer outageWG.Done()
			_, verifyErr := cooldownVerifier.VerifyIdentityToken(ctx, tok1)
			outageErrs <- verifyErr
		}()
	}
	<-outageStarted
	close(releaseOutage)
	outageWG.Wait()
	gateEnabled.Store(false)
	close(outageErrs)
	for verifyErr := range outageErrs {
		if verifyErr != nil {
			t.Fatalf("concurrent stale-fallback VerifyIdentityToken failed: %v", verifyErr)
		}
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected 5 concurrent calls during outage to make only 1 JWKS request, got %d", got)
	}
	// Subsequent calls within 15s do not make outbound requests; after 15s, refresh succeeds.
	clk.Advance(14 * time.Second)
	if _, err := cooldownVerifier.VerifyIdentityToken(ctx, tok1); err != nil {
		t.Fatalf("stale fallback within 15s failed: %v", err)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected 0 additional fetches during 15s failure cooldown, got %d", got)
	}
	clk.Advance(2 * time.Second)
	return500.Store(false)
	if _, err := cooldownVerifier.VerifyIdentityToken(ctx, tok1); err != nil {
		t.Fatalf("refresh after 15s failure cooldown failed: %v", err)
	}
	if got := fetches.Load(); got != 2 {
		t.Fatalf("expected 2nd fetch after 15s failure cooldown expired, got %d", got)
	}
}

func TestRealAppleAuthVerifier_RevokeAuthorizationCode(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	rsaKey := generateTestRSAKey(t)
	esKey, esPEM := generateTestES256PEM(t)

	type mode struct {
		tokenStatus   int
		tokenResp     map[string]any
		revokeStatus  int
		revokeCalls   int
		lastRevokeReq url.Values
	}
	var cur mode
	resetMode := func(sub string) {
		cur = mode{
			tokenStatus: http.StatusOK,
			tokenResp: map[string]any{
				"access_token":  "acc-tok-123",
				"refresh_token": "ref-tok-456",
				"id_token": signRS256JWT(t, rsaKey,
					map[string]any{"alg": "RS256", "kid": "kid-1"},
					map[string]any{
						"iss": "https://appleid.apple.com",
						"aud": "dev.agent-access.AgentAccess",
						"sub": sub,
						"exp": clk.Now().Add(5 * time.Minute).Unix(),
					},
				),
			},
			revokeStatus: http.StatusOK,
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/keys":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{rsaPublicKeyToJWK("kid-1", &rsaKey.PublicKey)},
			})
		case "/auth/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.Form.Get("grant_type") != "authorization_code" ||
				r.Form.Get("client_id") != "dev.agent-access.AgentAccess" ||
				r.Form.Get("code") == "" {
				http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
				return
			}
			hdr, claims := verifyES256JWT(t, &esKey.PublicKey, r.Form.Get("client_secret"))
			if hdr["alg"] != "ES256" || hdr["kid"] != "KEY1234567" {
				t.Fatalf("unexpected client_secret header: %+v", hdr)
			}
			if claims["iss"] != "TEAM123456" || claims["sub"] != "dev.agent-access.AgentAccess" || claims["aud"] != "https://appleid.apple.com" {
				t.Fatalf("unexpected client_secret claims: %+v", claims)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(cur.tokenStatus)
			_ = json.NewEncoder(w).Encode(cur.tokenResp)
		case "/auth/revoke":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			verifyES256JWT(t, &esKey.PublicKey, r.Form.Get("client_secret"))
			cur.revokeCalls++
			cur.lastRevokeReq = r.Form
			w.WriteHeader(cur.revokeStatus)
			if cur.revokeStatus >= 400 {
				_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	verifier, err := NewRealAppleAuthVerifier(AppleAuthConfig{
		ClientID:      "dev.agent-access.AgentAccess",
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		PrivateKeyPEM: esPEM,
		JWKSURL:       srv.URL + "/auth/keys",
		TokenURL:      srv.URL + "/auth/token",
		RevokeURL:     srv.URL + "/auth/revoke",
		HTTPClient:    srv.Client(),
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppleAuthVerifier: %v", err)
	}

	ctx := context.Background()

	// 1. Matching subject succeeds and revokes refresh_token.
	resetMode("apple-sub-1")
	if err := verifier.RevokeAuthorizationCode(ctx, "apple-sub-1", "auth-code-1"); err != nil {
		t.Fatalf("RevokeAuthorizationCode: %v", err)
	}
	if cur.revokeCalls != 1 {
		t.Fatalf("expected 1 revoke call, got %d", cur.revokeCalls)
	}
	if cur.lastRevokeReq.Get("token") != "ref-tok-456" || cur.lastRevokeReq.Get("token_type_hint") != "refresh_token" {
		t.Fatalf("unexpected revoke form: %+v", cur.lastRevokeReq)
	}

	// 2. Falls back to access_token when refresh_token is absent.
	resetMode("apple-sub-1")
	delete(cur.tokenResp, "refresh_token")
	if err := verifier.RevokeAuthorizationCode(ctx, "apple-sub-1", "auth-code-2"); err != nil {
		t.Fatalf("RevokeAuthorizationCode access_token fallback: %v", err)
	}
	if cur.lastRevokeReq.Get("token") != "acc-tok-123" || cur.lastRevokeReq.Get("token_type_hint") != "access_token" {
		t.Fatalf("unexpected fallback revoke form: %+v", cur.lastRevokeReq)
	}

	// 3. Mismatched subject fails with ErrUnauthorized and does NOT call /auth/revoke.
	resetMode("apple-sub-other")
	err = verifier.RevokeAuthorizationCode(ctx, "apple-sub-1", "auth-code-3")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on subject mismatch, got %v", err)
	}
	if cur.revokeCalls != 0 {
		t.Fatalf("expected 0 revoke calls on subject mismatch, got %d", cur.revokeCalls)
	}

	// 4. Missing id_token fails with ErrUnauthorized and does NOT call /auth/revoke.
	resetMode("apple-sub-1")
	delete(cur.tokenResp, "id_token")
	err = verifier.RevokeAuthorizationCode(ctx, "apple-sub-1", "auth-code-4")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on missing id_token, got %v", err)
	}
	if cur.revokeCalls != 0 {
		t.Fatalf("expected 0 revoke calls on missing id_token, got %d", cur.revokeCalls)
	}

	// 5. Apple /auth/token 400 invalid_grant returns ErrUnauthorized.
	resetMode("apple-sub-1")
	cur.tokenStatus = http.StatusBadRequest
	cur.tokenResp = map[string]any{"error": "invalid_grant"}
	err = verifier.RevokeAuthorizationCode(ctx, "apple-sub-1", "bad-code")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on 400 invalid_grant, got %v", err)
	}

	// 6. Apple /auth/revoke 500 propagates ErrUpstreamApple (not ErrUnauthorized).
	resetMode("apple-sub-1")
	cur.revokeStatus = http.StatusInternalServerError
	err = verifier.RevokeAuthorizationCode(ctx, "apple-sub-1", "auth-code-5")
	if !errors.Is(err, ErrUpstreamApple) || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUpstreamApple (not ErrUnauthorized) on 500, got %v", err)
	}
}
