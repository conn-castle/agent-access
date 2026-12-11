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

func generateTestAppleCertChain(t *testing.T, now time.Time) *testAppleCertChain {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Apple Root CA - G3"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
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
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Apple Worldwide Developer Relations CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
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
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Test StoreKit Leaf"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 2, 840, 113635, 100, 6, 11, 1}},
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
		BundleID: "dev.agent-access.AgentAccess",
		RootCAs:  chain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	ctx := context.Background()
	exp := clk.Now().Add(30 * 24 * time.Hour).Truncate(time.Millisecond)
	grace := clk.Now().Add(40 * 24 * time.Hour).Truncate(time.Millisecond)

	// 1. Production transaction succeeds.
	prodJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-prod",
		"transactionId":         "tx-prod-1",
		"appAccountToken":       "acct-uuid-1",
		"bundleId":              "dev.agent-access.AgentAccess",
		"productId":             "dev.agentaccess.pro.yearly",
		"environment":           "Production",
		"expiresDate":           exp.UnixMilli(),
	})
	tx, err := verifier.VerifySignedTransaction(ctx, prodJWS)
	if err != nil {
		t.Fatalf("VerifySignedTransaction(Production): %v", err)
	}
	if tx.OriginalTransactionID != "orig-tx-prod" ||
		tx.AppAccountToken != "acct-uuid-1" ||
		tx.ProductID != "dev.agentaccess.pro.yearly" ||
		!tx.EntitledUntil.Equal(exp) ||
		tx.Revoked ||
		tx.Environment != "Production" {
		t.Fatalf("unexpected verified production tx: %+v", tx)
	}

	// 2. Sandbox transaction succeeds and gracePeriodExpiresDate extends EntitledUntil, revocationDate sets Revoked.
	sbxJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId":  "orig-tx-sbx",
		"transactionId":          "tx-sbx-1",
		"appAccountToken":        "acct-uuid-2",
		"bundleId":               "dev.agent-access.AgentAccess",
		"productId":              "dev.agentaccess.pro.yearly",
		"environment":            "Sandbox",
		"expiresDate":            exp.UnixMilli(),
		"gracePeriodExpiresDate": grace.UnixMilli(),
		"revocationDate":         clk.Now().UnixMilli(),
	})
	sbxTx, err := verifier.VerifySignedTransaction(ctx, sbxJWS)
	if err != nil {
		t.Fatalf("VerifySignedTransaction(Sandbox): %v", err)
	}
	if !sbxTx.EntitledUntil.Equal(grace) || !sbxTx.Revoked || sbxTx.Environment != "Sandbox" {
		t.Fatalf("unexpected verified sandbox tx: %+v", sbxTx)
	}

	// 3. Untrusted x5c root CA rejected.
	untrustedJWS := untrustedChain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-evil",
		"bundleId":              "dev.agent-access.AgentAccess",
		"productId":             "dev.agentaccess.pro.yearly",
		"environment":           "Production",
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, untrustedJWS); err == nil {
		t.Fatal("expected error for untrusted x5c root CA")
	}

	// 4. Wrong bundleId rejected.
	wrongBundleJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-tx-wrong-bundle",
		"bundleId":              "com.evil.OtherApp",
		"productId":             "dev.agentaccess.pro.yearly",
		"environment":           "Production",
		"expiresDate":           exp.UnixMilli(),
	})
	if _, err := verifier.VerifySignedTransaction(ctx, wrongBundleJWS); err == nil {
		t.Fatal("expected error for wrong bundleId")
	}

	// 5. Tampered signature rejected.
	parts := strings.Split(prodJWS, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"originalTransactionId":"hack","bundleId":"dev.agent-access.AgentAccess","productId":"p","environment":"Production"}`)) + "." + parts[2]
	if _, err := verifier.VerifySignedTransaction(ctx, tampered); err == nil {
		t.Fatal("expected error for tampered JWS")
	}
}

func TestRealAppStoreVerifier_QueryLatestTransaction_FallbackAndRenewal(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	chain := generateTestAppleCertChain(t, clk.Now())
	apiKey, apiPEM := generateTestES256PEM(t)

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
		if claims["iss"] != "ISSUER-UUID" || claims["aud"] != "appstoreconnect-v1" || claims["bid"] != "dev.agent-access.AgentAccess" {
			t.Fatalf("unexpected App Store API JWT claims: %+v", claims)
		}

		if r.URL.Path == "/inApps/v1/subscriptions/orig-prod-1" {
			txJWS := chain.signJWS(t, map[string]any{
				"originalTransactionId": "orig-prod-1",
				"appAccountToken":       "acct-prod-1",
				"bundleId":              "dev.agent-access.AgentAccess",
				"productId":             "dev.agentaccess.pro.yearly",
				"environment":           "Production",
				"expiresDate":           exp.UnixMilli(),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"environment": "Production",
				"bundleId":    "dev.agent-access.AgentAccess",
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
			"bundleId":              "dev.agent-access.AgentAccess",
			"productId":             "dev.agentaccess.pro.yearly",
			"environment":           "Sandbox",
			"expiresDate":           exp.UnixMilli(),
		})
		renewalJWS := chain.signJWS(t, map[string]any{
			"originalTransactionId":  "orig-sbx-1",
			"environment":            "Sandbox",
			"gracePeriodExpiresDate": grace.UnixMilli(),
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"environment": "Sandbox",
			"bundleId":    "dev.agent-access.AgentAccess",
			"data": []map[string]any{
				{
					"lastTransactions": []map[string]any{
						{
							"originalTransactionId": "orig-sbx-1",
							"status":                3,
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
		BundleID:      "dev.agent-access.AgentAccess",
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

	// 1. Production hit does not touch Sandbox.
	txProd, err := verifier.QueryLatestTransaction(ctx, "orig-prod-1")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(prod): %v", err)
	}
	if txProd.Environment != "Production" || !txProd.EntitledUntil.Equal(exp) {
		t.Fatalf("unexpected prod tx: %+v", txProd)
	}
	if sbxCalls.Load() != 0 {
		t.Fatalf("expected 0 sandbox calls when prod succeeds, got %d", sbxCalls.Load())
	}

	// 2. Production 404 falls back to Sandbox and merges gracePeriodExpiresDate from signedRenewalInfo.
	txSbx, err := verifier.QueryLatestTransaction(ctx, "orig-sbx-1")
	if err != nil {
		t.Fatalf("QueryLatestTransaction(sbx fallback): %v", err)
	}
	if txSbx.Environment != "Sandbox" || !txSbx.EntitledUntil.Equal(grace) {
		t.Fatalf("unexpected sbx fallback tx: %+v", txSbx)
	}
	if sbxCalls.Load() != 1 {
		t.Fatalf("expected 1 sandbox fallback call, got %d", sbxCalls.Load())
	}

	// 3. Unknown in both Production and Sandbox returns ErrNotFound.
	if _, err := verifier.QueryLatestTransaction(ctx, "orig-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing tx, got %v", err)
	}
}

func TestRealAppStoreVerifier_VerifyNotificationV2(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	chain := generateTestAppleCertChain(t, clk.Now())

	verifier, err := NewRealAppStoreVerifier(AppStoreConfig{
		BundleID: "dev.agent-access.AgentAccess",
		RootCAs:  chain.rootPool,
		Clock:    clk,
	})
	if err != nil {
		t.Fatalf("NewRealAppStoreVerifier: %v", err)
	}

	ctx := context.Background()
	pastExp := clk.Now().Add(-1 * time.Hour).Truncate(time.Millisecond)
	futureGrace := clk.Now().Add(7 * 24 * time.Hour).Truncate(time.Millisecond)
	pastGrace := clk.Now().Add(-10 * time.Minute).Truncate(time.Millisecond)

	// 1. DID_FAIL_TO_RENEW with GRACE_PERIOD sets EntitledUntil from signedRenewalInfo and is NOT revoked.
	txGraceJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-notif-1",
		"appAccountToken":       "acct-1",
		"bundleId":              "dev.agent-access.AgentAccess",
		"productId":             "dev.agentaccess.pro.yearly",
		"environment":           "Sandbox",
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
		"data": map[string]any{
			"bundleId":              "dev.agent-access.AgentAccess",
			"environment":           "Sandbox",
			"signedTransactionInfo": txGraceJWS,
			"signedRenewalInfo":     renewalGraceJWS,
		},
	})
	notif, err := verifier.VerifyNotificationV2(ctx, graceNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(grace): %v", err)
	}
	if notif.NotificationType != "DID_FAIL_TO_RENEW" || notif.Subtype != "GRACE_PERIOD" || notif.Environment != "Sandbox" {
		t.Fatalf("unexpected notification metadata: %+v", notif)
	}
	if notif.Transaction == nil || !notif.Transaction.EntitledUntil.Equal(futureGrace) || notif.Transaction.Revoked {
		t.Fatalf("expected active grace period tx, got %+v", notif.Transaction)
	}

	// 2. REFUND marks Revoked = true even if expiresDate is in the future.
	futureExp := clk.Now().Add(30 * 24 * time.Hour).Truncate(time.Millisecond)
	txRefundJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId": "orig-notif-2",
		"bundleId":              "dev.agent-access.AgentAccess",
		"productId":             "dev.agentaccess.pro.yearly",
		"environment":           "Production",
		"expiresDate":           futureExp.UnixMilli(),
	})
	refundNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "REFUND",
		"notificationUUID": "uuid-refund-1",
		"data": map[string]any{
			"bundleId":              "dev.agent-access.AgentAccess",
			"environment":           "Production",
			"signedTransactionInfo": txRefundJWS,
		},
	})
	refundNotif, err := verifier.VerifyNotificationV2(ctx, refundNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(REFUND): %v", err)
	}
	if !refundNotif.Transaction.Revoked {
		t.Fatal("expected Revoked=true for REFUND notification")
	}

	// 3. GRACE_PERIOD_EXPIRED marks Revoked = true when expired.
	renewalExpiredGraceJWS := chain.signJWS(t, map[string]any{
		"originalTransactionId":  "orig-notif-1",
		"environment":            "Sandbox",
		"gracePeriodExpiresDate": pastGrace.UnixMilli(),
	})
	graceExpiredNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "EXPIRED",
		"subtype":          "GRACE_PERIOD",
		"notificationUUID": "uuid-expired-1",
		"data": map[string]any{
			"bundleId":              "dev.agent-access.AgentAccess",
			"environment":           "Sandbox",
			"signedTransactionInfo": txGraceJWS,
			"signedRenewalInfo":     renewalExpiredGraceJWS,
		},
	})
	expiredNotif, err := verifier.VerifyNotificationV2(ctx, graceExpiredNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(EXPIRED): %v", err)
	}
	if !expiredNotif.Transaction.Revoked {
		t.Fatal("expected Revoked=true when EXPIRED and past gracePeriodExpiresDate")
	}

	// 4. REVOKE marks Revoked = true.
	revokeNotifJWS := chain.signJWS(t, map[string]any{
		"notificationType": "REVOKE",
		"notificationUUID": "uuid-revoke-1",
		"data": map[string]any{
			"bundleId":              "dev.agent-access.AgentAccess",
			"environment":           "Production",
			"signedTransactionInfo": txRefundJWS,
		},
	})
	revokeNotif, err := verifier.VerifyNotificationV2(ctx, revokeNotifJWS)
	if err != nil {
		t.Fatalf("VerifyNotificationV2(REVOKE): %v", err)
	}
	if !revokeNotif.Transaction.Revoked {
		t.Fatal("expected Revoked=true for REVOKE notification")
	}
}
