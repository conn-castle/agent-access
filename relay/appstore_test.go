package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testAppleCertChain struct {
	rootCert         *x509.Certificate
	rootPool         *x509.CertPool
	intermediateCert *x509.Certificate
	leafCert         *x509.Certificate
	leafKey          *ecdsa.PrivateKey
}

type testAppleChainOptions struct {
	includeLeafOID         bool
	includeIntermediateOID bool
	leafNotAfter           time.Time
	interNotAfter          time.Time
}

func generateTestAppleCertChain(t *testing.T, now time.Time) *testAppleCertChain {
	t.Helper()
	return generateTestAppleCertChainWithOpts(t, now, testAppleChainOptions{
		includeLeafOID:         true,
		includeIntermediateOID: true,
		leafNotAfter:           now.Add(30 * 24 * time.Hour),
		interNotAfter:          now.Add(365 * 24 * time.Hour),
	})
}

func generateTestAppleCertChainWithOpts(t *testing.T, now time.Time, opts testAppleChainOptions) *testAppleCertChain {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Apple Root CA - G3"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate intermediate key: %v", err)
	}
	var interExts []pkix.Extension
	if opts.includeIntermediateOID {
		interExts = append(interExts, pkix.Extension{
			Id:    asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1},
			Value: []byte{0x05, 0x00},
		})
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Apple Worldwide Developer Relations CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              opts.interNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions:       interExts,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create intermediate cert: %v", err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("parse intermediate cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	var leafExts []pkix.Extension
	if opts.includeLeafOID {
		leafExts = append(leafExts, pkix.Extension{
			Id:    asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1},
			Value: []byte{0x05, 0x00},
		})
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Test StoreKit Leaf"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              opts.leafNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtraExtensions:       leafExts,
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)

	return &testAppleCertChain{
		rootCert:         rootCert,
		rootPool:         pool,
		intermediateCert: interCert,
		leafCert:         leafCert,
		leafKey:          leafKey,
	}
}

func (c *testAppleCertChain) signJWSWithX5C(t *testing.T, payload any, x5c []string) string {
	t.Helper()
	header := map[string]any{
		"alg": "ES256",
		"x5c": x5c,
	}
	jws, err := signES256JWT(c.leafKey, header, payload)
	if err != nil {
		t.Fatalf("sign apple JWS: %v", err)
	}
	return jws
}

func (c *testAppleCertChain) signJWS(t *testing.T, payload any) string {
	t.Helper()
	header := map[string]any{
		"alg": "ES256",
		"x5c": []string{
			base64.StdEncoding.EncodeToString(c.leafCert.Raw),
			base64.StdEncoding.EncodeToString(c.intermediateCert.Raw),
			base64.StdEncoding.EncodeToString(c.rootCert.Raw),
		},
	}
	jws, err := signES256JWT(c.leafKey, header, payload)
	if err != nil {
		t.Fatalf("sign apple JWS: %v", err)
	}
	return jws
}

func TestDefaultAppleRootCAPool_EmbeddedFingerprint(t *testing.T) {
	block, _ := pem.Decode([]byte(appleRootCAG3PEM))
	if block == nil {
		t.Fatal("failed to decode embedded Apple Root CA - G3 PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse embedded Apple Root CA - G3: %v", err)
	}
	if cert.Subject.CommonName != "Apple Root CA - G3" {
		t.Fatalf("unexpected root CN: %q", cert.Subject.CommonName)
	}
	sum := sha256.Sum256(cert.Raw)
	gotFP := hex.EncodeToString(sum[:])
	const wantFP = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
	if gotFP != wantFP {
		t.Fatalf("Apple Root CA - G3 SHA-256 fingerprint mismatch: got %s want %s", gotFP, wantFP)
	}
	pool, err := defaultAppleRootCAPool()
	if err != nil || pool == nil {
		t.Fatalf("defaultAppleRootCAPool failed: %v", err)
	}
}

func TestRealAppStoreVerifier_VerifySignedTransaction(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	chain := generateTestAppleCertChain(t, clk.Now())
	untrustedChain := generateTestAppleCertChain(t, clk.Now())

	verifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID: "com.conncastle.agentaccess",
		RootCAs:  chain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	ctx := context.Background()
	signedAt := clk.Now().Truncate(time.Millisecond)
	exp := clk.Now().Add(30 * 24 * time.Hour).Truncate(time.Millisecond)
	grace := clk.Now().Add(40 * 24 * time.Hour).Truncate(time.Millisecond)

	// 1. Production transaction succeeds.
	prodJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-prod",
		"transactionId":         "tx-prod-1",
		"appAccountToken":       "acct-uuid-1",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	})
	tx, err := verifier.VerifySignedTransaction(ctx, prodJWS)
	if err != nil {
		t.Fatalf("VerifySignedTransaction(Production): %v", err)
	}
	if tx.OriginalTransactionID != "orig-tx-prod" ||
		tx.AppAccountToken != "acct-uuid-1" ||
		tx.ProductID != "com.conncastle.agentaccess.pro.yearly" ||
		!tx.EntitledUntil.Equal(exp) ||
		!tx.SignedDate.Equal(signedAt) ||
		tx.Revoked ||
		!tx.Active ||
		tx.Environment != "Production" {
		t.Fatalf("unexpected verified production tx: %+v", tx)
	}

	// 2. Sandbox transaction succeeds and gracePeriodExpiresDate extends EntitledUntil, revocationDate sets Revoked and Active=false.
	sbxJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId":  "orig-tx-sbx",
		"transactionId":          "tx-sbx-1",
		"appAccountToken":        "acct-uuid-2",
		"bundleId":               "com.conncastle.agentaccess",
		"productId":              "com.conncastle.agentaccess.pro.yearly",
		"environment":            "Sandbox",
		"signedDate":             signedAt.UnixMilli(),
		"expiresDate":            exp.UnixMilli(),
		"gracePeriodExpiresDate": grace.UnixMilli(),
		"revocationDate":         clk.Now().UnixMilli(),
	})
	sbxTx, err := verifier.VerifySignedTransaction(ctx, sbxJWS)
	if err != nil {
		t.Fatalf("VerifySignedTransaction(Sandbox): %v", err)
	}
	if !sbxTx.EntitledUntil.Equal(grace) || !sbxTx.Revoked || sbxTx.Active || sbxTx.Environment != "Sandbox" {
		t.Fatalf("unexpected verified sandbox tx: %+v", sbxTx)
	}

	// 2b. Expired non-revoked transaction sets Active=false.
	expiredJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-exp",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           clk.Now().Add(-time.Minute).UnixMilli(),
	})
	expTx, err := verifier.VerifySignedTransaction(ctx, expiredJWS)
	if err != nil {
		t.Fatalf("VerifySignedTransaction(expired): %v", err)
	}
	if expTx.Revoked || expTx.Active {
		t.Fatalf("expected expired tx Active=false Revoked=false, got %+v", expTx)
	}

	// 2c. Future signedDate > now + 5m is rejected; within 5m skew is accepted.
	skewAcceptedJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-skew-ok",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            clk.Now().Add(5 * time.Minute).UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, skewAcceptedJWS); err != nil {
		t.Fatalf("expected signedDate within 5m skew to pass, got %v", err)
	}
	futureSignedDateJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-future-signed",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            clk.Now().Add(5*time.Minute + time.Second).UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, futureSignedDateJWS); err == nil {
		t.Fatal("expected error for future signedDate > now + 5m")
	}

	// 3. Untrusted x5c root CA rejected.
	untrustedJWS := untrustedChain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-evil",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, untrustedJWS); err == nil {
		t.Fatal("expected error for untrusted x5c root CA")
	}

	// 4. Wrong bundleId rejected.
	wrongBundleJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-wrong-bundle",
		"bundleId":              "com.evil.OtherApp",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, wrongBundleJWS); err == nil {
		t.Fatal("expected error for wrong bundleId")
	}

	// 5. Missing signedDate rejected.
	noSignedDateJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-no-signed-date",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, noSignedDateJWS); err == nil {
		t.Fatal("expected error for missing signedDate")
	}

	// 6. Tampered signature rejected.
	parts := strings.Split(prodJWS, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"originalTransactionId":"hack","bundleId":"com.conncastle.agentaccess","productId":"p","environment":"Production","signedDate":1700000000000}`)) + "." + parts[2]
	if _, err := verifier.VerifySignedTransaction(ctx, tampered); err == nil {
		t.Fatal("expected error for tampered JWS")
	}

	// 7. x5c length != 3 rejected (2 certs and 4 certs).
	validPayload := map[string]any{
		"originalTransactionId": "orig-tx-x5c",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	}
	twoCertsJWS := chain.signJWSWithX5C(t, validPayload, []string{
		base64.StdEncoding.EncodeToString(chain.leafCert.Raw),
		base64.StdEncoding.EncodeToString(chain.intermediateCert.Raw),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, twoCertsJWS); err == nil {
		t.Fatal("expected error when len(x5c) == 2")
	}
	fourCertsJWS := chain.signJWSWithX5C(t, validPayload, []string{
		base64.StdEncoding.EncodeToString(chain.leafCert.Raw),
		base64.StdEncoding.EncodeToString(chain.intermediateCert.Raw),
		base64.StdEncoding.EncodeToString(chain.rootCert.Raw),
		base64.StdEncoding.EncodeToString(chain.rootCert.Raw),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, fourCertsJWS); err == nil {
		t.Fatal("expected error when len(x5c) == 4")
	}

	// 8. Missing leaf OID (1.2.840.113635.100.6.11.1) rejected.
	noLeafOIDChain := generateTestAppleCertChainWithOpts(t, clk.Now(), testAppleChainOptions{
		includeLeafOID:         false,
		includeIntermediateOID: true,
		leafNotAfter:           clk.Now().Add(30 * 24 * time.Hour),
		interNotAfter:          clk.Now().Add(365 * 24 * time.Hour),
	})
	noLeafOIDVerifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID: "com.conncastle.agentaccess",
		RootCAs:  noLeafOIDChain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}
	if _, err := noLeafOIDVerifier.VerifySignedTransaction(ctx, noLeafOIDChain.signJWS(t, validPayload)); err == nil {
		t.Fatal("expected error when leaf cert lacks App Store signing OID")
	}

	// 9. Missing intermediate OID (1.2.840.113635.100.6.2.1) rejected.
	noInterOIDChain := generateTestAppleCertChainWithOpts(t, clk.Now(), testAppleChainOptions{
		includeLeafOID:         true,
		includeIntermediateOID: false,
		leafNotAfter:           clk.Now().Add(30 * 24 * time.Hour),
		interNotAfter:          clk.Now().Add(365 * 24 * time.Hour),
	})
	noInterOIDVerifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID: "com.conncastle.agentaccess",
		RootCAs:  noInterOIDChain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}
	if _, err := noInterOIDVerifier.VerifySignedTransaction(ctx, noInterOIDChain.signJWS(t, validPayload)); err == nil {
		t.Fatal("expected error when intermediate cert lacks Apple WWDR OID")
	}

	// 10. Historical signedDate verifies against certificate chain valid at signedDate even after cert expiry.
	histTime := clk.Now().Add(-60 * 24 * time.Hour).Truncate(time.Millisecond)
	histChain := generateTestAppleCertChainWithOpts(t, histTime, testAppleChainOptions{
		includeLeafOID:         true,
		includeIntermediateOID: true,
		leafNotAfter:           histTime.Add(30 * 24 * time.Hour), // Expired 30 days before clk.Now()
		interNotAfter:          histTime.Add(365 * 24 * time.Hour),
	})
	histVerifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID: "com.conncastle.agentaccess",
		RootCAs:  histChain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}
	histJWS := histChain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-hist",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            histTime.UnixMilli(),
		"expiresDate":           exp.UnixMilli(),
	})
	histTx, err := histVerifier.VerifySignedTransaction(ctx, histJWS)
	if err != nil {
		t.Fatalf("expected historical signedDate transaction to verify despite rotated/expired cert: %v", err)
	}
	if !histTx.SignedDate.Equal(histTime) {
		t.Fatalf("expected SignedDate=%v, got %v", histTime, histTx.SignedDate)
	}
}

func TestRealAppStoreVerifier_QueryLatestTransaction_FallbackAndRenewal(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	chain := generateTestAppleCertChain(t, clk.Now())
	apiKey, apiPEM := generateTestES256PEM(t)

	signedAt := clk.Now().Truncate(time.Millisecond)
	pastExp := clk.Now().Add(-24 * time.Hour).Truncate(time.Millisecond)
	exp := clk.Now().Add(10 * 24 * time.Hour).Truncate(time.Millisecond)
	grace := clk.Now().Add(26 * 24 * time.Hour).Truncate(time.Millisecond)

	var prodCalls, sbxCalls atomic.Int32

	prodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prodCalls.Add(1)
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		hdr, claims := verifyES256JWT(t, &apiKey.PublicKey, auth)
		if hdr["alg"] != "ES256" || hdr["kid"] != "STOREKEY1" {
			t.Fatalf("unexpected App Store API JWT header: %+v", hdr)
		}
		if claims["iss"] != "ISSUER-UUID" || claims["aud"] != "appstoreconnect-v1" || claims["bid"] != "com.conncastle.agentaccess" {
			t.Fatalf("unexpected App Store API JWT claims: %+v", claims)
		}

		switch r.URL.Path {
		case "/inApps/v1/subscriptions/orig-prod-1":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId":  "orig-prod-1",
				"appAccountToken":        "acct-prod-1",
				"bundleId":               "com.conncastle.agentaccess",
				"productId":              "com.conncastle.agentaccess.pro.yearly",
				"environment":            "Production",
				"signedDate":             signedAt.UnixMilli(),
				"expiresDate":            exp.UnixMilli(),
				"gracePeriodExpiresDate": grace.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-prod-1",
								"status":                1,
								"signedTransactionInfo": txJWS,
							},
						},
					},
				},
			})
			return
		case "/inApps/v1/subscriptions/orig-expired":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-expired",
				"bundleId":              "com.conncastle.agentaccess",
				"productId":             "com.conncastle.agentaccess.pro.yearly",
				"environment":           "Production",
				"signedDate":            signedAt.UnixMilli(),
				"expiresDate":           pastExp.UnixMilli(),
			})
			renewalJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId":  "orig-expired",
				"environment":            "Production",
				"gracePeriodExpiresDate": grace.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-expired",
								"status":                2,
								"signedTransactionInfo": txJWS,
								"signedRenewalInfo":     renewalJWS,
							},
						},
					},
				},
			})
			return
		case "/inApps/v1/subscriptions/orig-retry":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-retry",
				"bundleId":              "com.conncastle.agentaccess",
				"productId":             "com.conncastle.agentaccess.pro.yearly",
				"environment":           "Production",
				"signedDate":            signedAt.UnixMilli(),
				"expiresDate":           pastExp.UnixMilli(),
			})
			renewalJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId":  "orig-retry",
				"environment":            "Production",
				"gracePeriodExpiresDate": grace.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-retry",
								"status":                3,
								"signedTransactionInfo": txJWS,
								"signedRenewalInfo":     renewalJWS,
							},
						},
					},
				},
			})
			return
		case "/inApps/v1/subscriptions/orig-grace-expired":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-grace-expired",
				"bundleId":              "com.conncastle.agentaccess",
				"productId":             "com.conncastle.agentaccess.pro.yearly",
				"environment":           "Production",
				"signedDate":            signedAt.UnixMilli(),
				"expiresDate":           pastExp.UnixMilli(),
			})
			renewalJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId":  "orig-grace-expired",
				"environment":            "Production",
				"gracePeriodExpiresDate": pastExp.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-grace-expired",
								"status":                4,
								"signedTransactionInfo": txJWS,
								"signedRenewalInfo":     renewalJWS,
							},
						},
					},
				},
			})
			return
		case "/inApps/v1/subscriptions/orig-revoked":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-revoked",
				"bundleId":              "com.conncastle.agentaccess",
				"productId":             "com.conncastle.agentaccess.pro.yearly",
				"environment":           "Production",
				"signedDate":            signedAt.UnixMilli(),
				"expiresDate":           exp.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-revoked",
								"status":                5,
								"signedTransactionInfo": txJWS,
							},
						},
					},
				},
			})
			return
		case "/inApps/v1/subscriptions/orig-env-mismatch":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-env-mismatch",
				"bundleId":              "com.conncastle.agentaccess",
				"productId":             "com.conncastle.agentaccess.pro.yearly",
				"environment":           "Production",
				"signedDate":            signedAt.UnixMilli(),
				"expiresDate":           exp.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Sandbox",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-env-mismatch",
								"status":                1,
								"signedTransactionInfo": txJWS,
							},
						},
					},
				},
			})
			return
		case "/inApps/v1/subscriptions/orig-renewal-env-mismatch":
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-renewal-env-mismatch",
				"bundleId":              "com.conncastle.agentaccess",
				"productId":             "com.conncastle.agentaccess.pro.yearly",
				"environment":           "Production",
				"signedDate":            signedAt.UnixMilli(),
				"expiresDate":           exp.UnixMilli(),
			})
			renewalJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-renewal-env-mismatch",
				"environment":           "Sandbox",
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "com.conncastle.agentaccess",
				"data": []map[string]any{
					{
						"lastTransactions": []map[string]any{
							{
								"originalTransactionId": "orig-renewal-env-mismatch",
								"status":                1,
								"signedTransactionInfo": txJWS,
								"signedRenewalInfo":     renewalJWS,
							},
						},
					},
				},
			})
			return
		}
		// Return App Store 4040010 to trigger Sandbox fallback.
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"errorCode":    4040010,
			"errorMessage": "Transaction id not found.",
		})
	}))
	defer prodSrv.Close()

	sbxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sbxCalls.Add(1)
		if r.URL.Path != "/inApps/v1/subscriptions/orig-sbx-1" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": 4040010})
			return
		}
		txJWS := chain.signJWS(t, map[string]any{
			"originalTransactionId": "orig-sbx-1",
			"appAccountToken":       "acct-sbx-1",
			"bundleId":              "com.conncastle.agentaccess",
			"productId":             "com.conncastle.agentaccess.pro.yearly",
			"environment":           "Sandbox",
			"signedDate":            signedAt.UnixMilli(),
			"expiresDate":           pastExp.UnixMilli(),
		})
		renewalJWS := chain.signJWS(t, map[string]any{
			"originalTransactionId":  "orig-sbx-1",
			"environment":            "Sandbox",
			"gracePeriodExpiresDate": grace.UnixMilli(),
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"environment": "Sandbox",
			"bundleId":    "com.conncastle.agentaccess",
			"data": []map[string]any{
				{
					"lastTransactions": []map[string]any{
						{
							"originalTransactionId": "orig-sbx-1",
							"status":                4,
							"signedTransactionInfo": txJWS,
							"signedRenewalInfo":     renewalJWS,
						},
					},
				},
			},
		})
	}))
	defer sbxSrv.Close()

	verifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID:      "com.conncastle.agentaccess",
		IssuerID:      "ISSUER-UUID",
		KeyID:         "STOREKEY1",
		PrivateKeyPEM: apiPEM,
		ProductionURL: prodSrv.URL,
		SandboxURL:    sbxSrv.URL,
		RootCAs:       chain.rootPool,
		HTTPClient:    prodSrv.Client(),
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	ctx := context.Background()

	// 1. Production status=1 (Active) does not touch Sandbox and ignores gracePeriodExpiresDate.
	txProd, err := verifier.QueryLatestTransaction(ctx, "orig-prod-1")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(prod): %v", err)
	}
	if txProd.Environment != "Production" || !txProd.EntitledUntil.Equal(exp) || txProd.Revoked || !txProd.Active {
		t.Fatalf("unexpected prod tx: %+v", txProd)
	}
	if sbxCalls.Load() != 0 {
		t.Fatalf("expected 0 sandbox calls when prod succeeds, got %d", sbxCalls.Load())
	}

	// 2. Production 404 falls back to Sandbox; status=4 (Billing Grace Period) applies future gracePeriodExpiresDate.
	txSbx, err := verifier.QueryLatestTransaction(ctx, "orig-sbx-1")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(sbx fallback): %v", err)
	}
	if txSbx.Environment != "Sandbox" || !txSbx.EntitledUntil.Equal(grace) || txSbx.Revoked || !txSbx.Active {
		t.Fatalf("unexpected sbx fallback tx: %+v", txSbx)
	}
	if sbxCalls.Load() != 1 {
		t.Fatalf("expected 1 sandbox fallback call, got %d", sbxCalls.Load())
	}

	// 2b. status=4 with expired grace period sets Active=false.
	txGraceExpired, err := verifier.QueryLatestTransaction(ctx, "orig-grace-expired")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(grace expired): %v", err)
	}
	if txGraceExpired.Revoked || txGraceExpired.Active {
		t.Fatalf("expected status=4 with expired grace Active=false, got %+v", txGraceExpired)
	}

	// 3. status=2 (Expired) and status=3 (Billing Retry) do NOT grant future grace expiry, keep Revoked=false, and set Active=false.
	txExpired, err := verifier.QueryLatestTransaction(ctx, "orig-expired")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(expired): %v", err)
	}
	if !txExpired.EntitledUntil.Equal(pastExp) || txExpired.Revoked || txExpired.Active {
		t.Fatalf("expected status=2 EntitledUntil=%v Revoked=false Active=false, got %+v", pastExp, txExpired)
	}
	txRetry, err := verifier.QueryLatestTransaction(ctx, "orig-retry")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(retry): %v", err)
	}
	if !txRetry.EntitledUntil.Equal(pastExp) || txRetry.Revoked || txRetry.Active {
		t.Fatalf("expected status=3 EntitledUntil=%v Revoked=false Active=false, got %+v", pastExp, txRetry)
	}

	// 4. status=5 (Revoked) sets Revoked=true, Active=false, and zero EntitledUntil.
	txRevoked, err := verifier.QueryLatestTransaction(ctx, "orig-revoked")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(revoked): %v", err)
	}
	if !txRevoked.Revoked || txRevoked.Active || !txRevoked.EntitledUntil.IsZero() {
		t.Fatalf("expected status=5 Revoked=true Active=false and zero EntitledUntil, got %+v", txRevoked)
	}

	// 5. Mismatched environment between queried endpoint, response, and renewal info is rejected.
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-env-mismatch"); err == nil {
		t.Fatal("expected error for mismatched response environment")
	}
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-renewal-env-mismatch"); err == nil {
		t.Fatal("expected error for mismatched renewal environment")
	}

	// 6. Unknown in both Production and Sandbox returns ErrNotFound.
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing tx, got %v", err)
	}
}

func TestRealAppStoreVerifier_VerifyNotificationV2(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	chain := generateTestAppleCertChain(t, clk.Now())

	verifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID: "com.conncastle.agentaccess",
		RootCAs:  chain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	ctx := context.Background()
	signedAt := clk.Now().Truncate(time.Millisecond)
	pastExp := clk.Now().Add(-1 * time.Hour).Truncate(time.Millisecond)
	futureGrace := clk.Now().Add(7 * 24 * time.Hour).Truncate(time.Millisecond)
	pastGrace := clk.Now().Add(-10 * time.Minute).Truncate(time.Millisecond)

	// 1. DID_FAIL_TO_RENEW with GRACE_PERIOD sets EntitledUntil from signedRenewalInfo and is NOT revoked.
	txGraceJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-notif-1",
		"appAccountToken":       "acct-1",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Sandbox",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           pastExp.UnixMilli(),
	})
	renewalGraceJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId":  "orig-notif-1",
		"environment":            "Sandbox",
		"gracePeriodExpiresDate": futureGrace.UnixMilli(),
	})
	graceNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "DID_FAIL_TO_RENEW",
		"subtype":          "GRACE_PERIOD",
		"notificationUUID": "uuid-grace-1",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":              "com.conncastle.agentaccess",
			"environment":           "Sandbox",
			"signedTransactionInfo": txGraceJWS,
			"signedRenewalInfo":     renewalGraceJWS,
		},
	})
	notif, err := verifier.VerifyNotificationV2(ctx, graceNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(grace): %v", err)
	}
	if notif.NotificationType != "DID_FAIL_TO_RENEW" || notif.Subtype != "GRACE_PERIOD" || notif.Environment != "Sandbox" || !notif.SignedDate.Equal(signedAt) || notif.Ignored {
		t.Fatalf("unexpected notification metadata: %+v", notif)
	}
	if notif.Transaction == nil || !notif.Transaction.EntitledUntil.Equal(futureGrace) || notif.Transaction.Revoked || !notif.Transaction.Active {
		t.Fatalf("expected active grace period tx, got %+v", notif.Transaction)
	}

	// 2. DID_FAIL_TO_RENEW without GRACE_PERIOD subtype does NOT grant gracePeriodExpiresDate.
	retryNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "DID_FAIL_TO_RENEW",
		"notificationUUID": "uuid-retry-1",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":              "com.conncastle.agentaccess",
			"environment":           "Sandbox",
			"signedTransactionInfo": txGraceJWS,
			"signedRenewalInfo":     renewalGraceJWS,
		},
	})
	retryNotif, err := verifier.VerifyNotificationV2(ctx, retryNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(retry): %v", err)
	}
	if !retryNotif.Transaction.EntitledUntil.Equal(pastExp) || retryNotif.Transaction.Revoked || retryNotif.Transaction.Active {
		t.Fatalf("expected pastExp, Revoked=false, Active=false for DID_FAIL_TO_RENEW without GRACE_PERIOD, got %+v", retryNotif.Transaction)
	}

	// 3. REFUND marks Revoked = true and clears EntitledUntil even if expiresDate is in the future.
	futureExp := clk.Now().Add(30 * 24 * time.Hour).Truncate(time.Millisecond)
	txRefundJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-notif-2",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            signedAt.UnixMilli(),
		"expiresDate":           futureExp.UnixMilli(),
	})
	refundNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "REFUND",
		"notificationUUID": "uuid-refund-1",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":              "com.conncastle.agentaccess",
			"environment":           "Production",
			"signedTransactionInfo": txRefundJWS,
		},
	})
	refundNotif, err := verifier.VerifyNotificationV2(ctx, refundNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(REFUND): %v", err)
	}
	if !refundNotif.Transaction.Revoked || refundNotif.Transaction.Active || !refundNotif.Transaction.EntitledUntil.IsZero() {
		t.Fatalf("expected Revoked=true, Active=false, and zero EntitledUntil for REFUND, got %+v", refundNotif.Transaction)
	}

	// 4. EXPIRED and GRACE_PERIOD_EXPIRED keep Revoked=false and set EntitledUntil to past expiry timestamp.
	renewalExpiredGraceJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId":  "orig-notif-1",
		"environment":            "Sandbox",
		"gracePeriodExpiresDate": pastGrace.UnixMilli(),
	})
	graceExpiredNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "EXPIRED",
		"subtype":          "GRACE_PERIOD",
		"notificationUUID": "uuid-expired-1",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":              "com.conncastle.agentaccess",
			"environment":           "Sandbox",
			"signedTransactionInfo": txGraceJWS,
			"signedRenewalInfo":     renewalExpiredGraceJWS,
		},
	})
	expiredNotif, err := verifier.VerifyNotificationV2(ctx, graceExpiredNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(EXPIRED): %v", err)
	}
	if expiredNotif.Transaction.Revoked || expiredNotif.Transaction.Active {
		t.Fatal("expected Revoked=false and Active=false for EXPIRED so one-time re-query remains possible")
	}
	if !expiredNotif.Transaction.EntitledUntil.Equal(pastGrace) {
		t.Fatalf("expected EntitledUntil=%v for EXPIRED, got %v", pastGrace, expiredNotif.Transaction.EntitledUntil)
	}

	// 5. REVOKE marks Revoked = true.
	revokeNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "REVOKE",
		"notificationUUID": "uuid-revoke-1",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":              "com.conncastle.agentaccess",
			"environment":           "Production",
			"signedTransactionInfo": txRefundJWS,
		},
	})
	revokeNotif, err := verifier.VerifyNotificationV2(ctx, revokeNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(REVOKE): %v", err)
	}
	if !revokeNotif.Transaction.Revoked || revokeNotif.Transaction.Active || !revokeNotif.Transaction.EntitledUntil.IsZero() {
		t.Fatalf("expected Revoked=true, Active=false, and zero EntitledUntil for REVOKE, got %+v", revokeNotif.Transaction)
	}

	// 6. Informational notification (TEST) returns Ignored=true without requiring signedTransactionInfo.
	testNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "TEST",
		"notificationUUID": "uuid-test-1",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":    "com.conncastle.agentaccess",
			"environment": "Sandbox",
		},
	})
	testNotif, err := verifier.VerifyNotificationV2(ctx, testNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(TEST): %v", err)
	}
	if !testNotif.Ignored || testNotif.NotificationType != "TEST" || testNotif.Transaction != nil || !testNotif.SignedDate.Equal(signedAt) {
		t.Fatalf("unexpected TEST notification result: %+v", testNotif)
	}

	// 7. Missing outer signedDate rejected.
	missingSignedDateNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "TEST",
		"notificationUUID": "uuid-test-2",
		"data": map[string]any{
			"bundleId":    "com.conncastle.agentaccess",
			"environment": "Sandbox",
		},
	})
	if _, err := verifier.VerifyNotificationV2(ctx, missingSignedDateNotifJWS); err == nil {
		t.Fatal("expected error for notification missing outer signedDate")
	}

	// 8. Future outer signedDate > now + 5m rejected.
	futureNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "TEST",
		"notificationUUID": "uuid-test-future",
		"signedDate":       clk.Now().Add(6 * time.Minute).UnixMilli(),
		"data": map[string]any{
			"bundleId":    "com.conncastle.agentaccess",
			"environment": "Sandbox",
		},
	})
	if _, err := verifier.VerifyNotificationV2(ctx, futureNotifJWS); err == nil {
		t.Fatal("expected error for notification with future outer signedDate")
	}

	// 9. Future nested signedTransactionInfo signedDate > now + 5m rejected.
	futureInnerTxJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-notif-future",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Production",
		"signedDate":            clk.Now().Add(6 * time.Minute).UnixMilli(),
		"expiresDate":           futureExp.UnixMilli(),
	})
	futureInnerNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "SUBSCRIBED",
		"notificationUUID": "uuid-sub-future",
		"signedDate":       signedAt.UnixMilli(),
		"data": map[string]any{
			"bundleId":              "com.conncastle.agentaccess",
			"environment":           "Production",
			"signedTransactionInfo": futureInnerTxJWS,
		},
	})
	if _, err := verifier.VerifyNotificationV2(ctx, futureInnerNotifJWS); err == nil {
		t.Fatal("expected error for notification with future nested transaction signedDate")
	}
}

type failingReadCloser struct{}

func (failingReadCloser) Read(_ []byte) (int, error) {
	return 0, errors.New("read boom")
}

func (failingReadCloser) Close() error {
	return nil
}

func TestRealAppStoreVerifier_QueryLatestTransaction_UpstreamErrors(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	chain := generateTestAppleCertChain(t, clk.Now())
	_, apiPEM := generateTestES256PEM(t)

	var prodStatus atomic.Int32
	var sbxStatus atomic.Int32
	var sbxCalls atomic.Int32

	prodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := int(prodStatus.Load())
		w.WriteHeader(status)
		if status == http.StatusNotFound {
			_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": 4040010})
		}
	}))
	defer prodSrv.Close()

	sbxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sbxCalls.Add(1)
		w.WriteHeader(int(sbxStatus.Load()))
	}))
	defer sbxSrv.Close()

	verifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID:      "com.conncastle.agentaccess",
		IssuerID:      "ISSUER-UUID",
		KeyID:         "STOREKEY1",
		PrivateKeyPEM: apiPEM,
		ProductionURL: prodSrv.URL,
		SandboxURL:    sbxSrv.URL,
		RootCAs:       chain.rootPool,
		HTTPClient:    prodSrv.Client(),
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	ctx := context.Background()

	// 1. Production 503 returns ErrUpstreamApple and does not fall back to Sandbox.
	prodStatus.Store(http.StatusServiceUnavailable)
	sbxCalls.Store(0)
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-503"); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on 503, got %v", err)
	}
	if sbxCalls.Load() != 0 {
		t.Fatalf("expected 0 sandbox calls after production 503, got %d", sbxCalls.Load())
	}

	// 2. Production 429 returns ErrUpstreamApple.
	prodStatus.Store(http.StatusTooManyRequests)
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-429"); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on 429, got %v", err)
	}

	// 3. Production 404 -> Sandbox 503 returns ErrUpstreamApple.
	prodStatus.Store(http.StatusNotFound)
	sbxStatus.Store(http.StatusServiceUnavailable)
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-sbx-503"); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on sandbox 503, got %v", err)
	}

	// 4. Transport error returns ErrUpstreamApple.
	transportVerifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID:      "com.conncastle.agentaccess",
		IssuerID:      "ISSUER-UUID",
		KeyID:         "STOREKEY1",
		PrivateKeyPEM: apiPEM,
		ProductionURL: prodSrv.URL,
		SandboxURL:    sbxSrv.URL,
		RootCAs:       chain.rootPool,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp timeout")
			}),
		},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier(transport): %v", err)
	}
	if _, err := transportVerifier.QueryLatestTransaction(ctx, "orig-transport"); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on transport error, got %v", err)
	}

	// 5. Response body read error returns ErrUpstreamApple.
	readErrVerifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID:      "com.conncastle.agentaccess",
		IssuerID:      "ISSUER-UUID",
		KeyID:         "STOREKEY1",
		PrivateKeyPEM: apiPEM,
		ProductionURL: prodSrv.URL,
		SandboxURL:    sbxSrv.URL,
		RootCAs:       chain.rootPool,
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       failingReadCloser{},
				}, nil
			}),
		},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier(readErr): %v", err)
	}
	if _, err := readErrVerifier.QueryLatestTransaction(ctx, "orig-read-err"); !errors.Is(err, ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on body read error, got %v", err)
	}
}

func TestRealAppStoreVerifierDefaultSandboxURLAndPreReleaseProduction401Fallback(t *testing.T) {
	if defaultAppStoreSandboxURL != "https://api.storekit-sandbox.itunes.apple.com" {
		t.Fatalf("unexpected defaultAppStoreSandboxURL %q", defaultAppStoreSandboxURL)
	}

	now := time.Date(2026, 12, 12, 19, 0, 0, 0, time.UTC)
	clk := &testClock{now: now}
	chain := generateTestAppleCertChain(t, now)
	_, apiPEM := generateTestES256PEM(t)

	sbxTxJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-prerelease-1",
		"bundleId":              "com.conncastle.agentaccess",
		"productId":             "com.conncastle.agentaccess.pro.yearly",
		"environment":           "Sandbox",
		"signedDate":            now.UnixMilli(),
		"expiresDate":           now.Add(14 * 24 * time.Hour).UnixMilli(),
	})

	var sbxUnauthorized atomic.Bool
	prodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer prodSrv.Close()

	sbxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if sbxUnauthorized.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"environment": "Sandbox",
			"bundleId":    "com.conncastle.agentaccess",
			"data": []map[string]any{
				{
					"lastTransactions": []map[string]any{
						{
							"originalTransactionId": "orig-prerelease-1",
							"status":                1,
							"signedTransactionInfo": sbxTxJWS,
						},
					},
				},
			},
		})
	}))
	defer sbxSrv.Close()

	verifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID:      "com.conncastle.agentaccess",
		IssuerID:      "ISSUER-UUID",
		KeyID:         "STOREKEY1",
		PrivateKeyPEM: apiPEM,
		ProductionURL: prodSrv.URL,
		SandboxURL:    sbxSrv.URL,
		RootCAs:       chain.rootPool,
		HTTPClient:    prodSrv.Client(),
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	// Production 401 (pre-release app) falls back to Sandbox and verifies cleanly.
	tx, err := verifier.QueryLatestTransaction(context.Background(), "orig-prerelease-1")
	if err != nil {
		t.Fatalf("expected sandbox fallback to succeed after production 401, got %v", err)
	}
	if !tx.Active || tx.Environment != "Sandbox" || tx.OriginalTransactionID != "orig-prerelease-1" {
		t.Fatalf("unexpected verified sandbox tx: %+v", tx)
	}

	// If Sandbox ALSO returns 401 (invalid credentials), return ErrUnauthorized.
	sbxUnauthorized.Store(true)
	if _, err := verifier.QueryLatestTransaction(context.Background(), "orig-prerelease-1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized when both production and sandbox return 401, got %v", err)
	}
}
