package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultAppStoreProductionURL = "https://api.storekit.itunes.apple.com"
	defaultAppStoreSandboxURL    = "https://api.storekit.sandbox.itunes.apple.com"
	appStoreJWTAudience          = "appstoreconnect-v1"
	appStoreNotFoundErrorCode    = 4040010
)

// appleRootCAG3PEM is Apple's official public "Apple Root CA - G3" root
// certificate used to verify StoreKit 2 and App Store Server Notifications v2
// JWS x5c certificate chains.
const appleRootCAG3PEM = `-----BEGIN CERTIFICATE-----
MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwS
QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9u
IEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN
MTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBS
b290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y
aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49
AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtf
TjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517
IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySr
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gA
MGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4
at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM
6BgD56KyKA==
-----END CERTIFICATE-----`

// AppStoreConfig configures direct StoreKit 2 JWS verification, App Store
// Server API queries, and App Store Server Notifications v2 verification.
type AppStoreConfig struct {
	BundleID      string
	IssuerID      string
	KeyID         string
	PrivateKeyPEM []byte
	ProductionURL string
	SandboxURL    string
	RootCAs       *x509.CertPool
	HTTPClient    *http.Client
	Clock         Clock
}

// RealAppStoreVerifier verifies StoreKit 2 signed transactions, queries the
// App Store Server API, and verifies App Store Server Notifications v2.
type RealAppStoreVerifier struct {
	cfg        AppStoreConfig
	privateKey *ecdsa.PrivateKey
	rootCAs    *x509.CertPool
	httpClient *http.Client
	clock      Clock
}

var _ AppStoreVerifier = (*RealAppStoreVerifier)(nil)

// NewRealAppStoreVerifier constructs a direct Apple App Store verifier.
func NewRealAppStoreVerifier(cfg AppStoreConfig) (*RealAppStoreVerifier, error) {
	cfg.BundleID = strings.TrimSpace(cfg.BundleID)
	cfg.IssuerID = strings.TrimSpace(cfg.IssuerID)
	cfg.KeyID = strings.TrimSpace(cfg.KeyID)
	if cfg.BundleID == "" {
		return nil, errors.New("app store bundle_id is required")
	}
	if strings.TrimSpace(cfg.ProductionURL) == "" {
		cfg.ProductionURL = defaultAppStoreProductionURL
	} else {
		cfg.ProductionURL = strings.TrimRight(strings.TrimSpace(cfg.ProductionURL), "/")
	}
	if strings.TrimSpace(cfg.SandboxURL) == "" {
		cfg.SandboxURL = defaultAppStoreSandboxURL
	} else {
		cfg.SandboxURL = strings.TrimRight(strings.TrimSpace(cfg.SandboxURL), "/")
	}

	rootCAs := cfg.RootCAs
	if rootCAs == nil {
		var err error
		rootCAs, err = defaultAppleRootCAPool()
		if err != nil {
			return nil, fmt.Errorf("load default Apple Root CA - G3: %w", err)
		}
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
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
			return nil, fmt.Errorf("parse app store private key: %w", err)
		}
	}

	return &RealAppStoreVerifier{
		cfg:        cfg,
		privateKey: privKey,
		rootCAs:    rootCAs,
		httpClient: httpClient,
		clock:      clock,
	}, nil
}

func defaultAppleRootCAPool() (*x509.CertPool, error) {
	block, _ := pem.Decode([]byte(appleRootCAG3PEM))
	if block == nil {
		return nil, errors.New("failed to decode embedded Apple Root CA - G3 PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

// VerifySignedTransaction verifies a StoreKit 2 compact JWS transaction payload.
// It accepts both "Production" and "Sandbox" environments.
func (v *RealAppStoreVerifier) VerifySignedTransaction(_ context.Context, signedJWS string) (*VerifiedTransaction, error) {
	payloadBytes, err := v.verifyAppleJWS(signedJWS)
	if err != nil {
		return nil, err
	}
	var claims struct {
		OriginalTransactionID  string `json:"originalTransactionId"`
		TransactionID          string `json:"transactionId"`
		AppAccountToken        string `json:"appAccountToken"`
		BundleID               string `json:"bundleId"`
		ProductID              string `json:"productId"`
		Environment            string `json:"environment"`
		ExpiresDate            int64  `json:"expiresDate"`
		GracePeriodExpiresDate int64  `json:"gracePeriodExpiresDate"`
		RevocationDate         int64  `json:"revocationDate"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("decode app store transaction payload: %w", err)
	}
	if strings.TrimSpace(claims.BundleID) != v.cfg.BundleID {
		return nil, fmt.Errorf("unexpected app store bundleId %q", claims.BundleID)
	}
	env := strings.TrimSpace(claims.Environment)
	if env != "Production" && env != "Sandbox" {
		return nil, fmt.Errorf("unsupported app store environment %q", claims.Environment)
	}
	origTxID := strings.TrimSpace(claims.OriginalTransactionID)
	if origTxID == "" {
		origTxID = strings.TrimSpace(claims.TransactionID)
	}
	if origTxID == "" {
		return nil, errors.New("app store transaction missing originalTransactionId")
	}
	productID := strings.TrimSpace(claims.ProductID)
	if productID == "" {
		return nil, errors.New("app store transaction missing productId")
	}

	entitledMS := claims.ExpiresDate
	if claims.GracePeriodExpiresDate > entitledMS {
		entitledMS = claims.GracePeriodExpiresDate
	}
	var entitledUntil time.Time
	if entitledMS > 0 {
		entitledUntil = time.UnixMilli(entitledMS).UTC()
	}

	return &VerifiedTransaction{
		OriginalTransactionID: origTxID,
		AppAccountToken:       strings.TrimSpace(claims.AppAccountToken),
		EntitledUntil:         entitledUntil,
		ProductID:             productID,
		Revoked:               claims.RevocationDate > 0,
		Environment:           env,
	}, nil
}

// QueryLatestTransaction queries the App Store Server API
// (/inApps/v1/subscriptions/{originalTransactionId}) on Production and falls
// back to Sandbox when Production returns 404 / App Store errorCode 4040010.
func (v *RealAppStoreVerifier) QueryLatestTransaction(ctx context.Context, originalTransactionID string) (*VerifiedTransaction, error) {
	origTxID := strings.TrimSpace(originalTransactionID)
	if origTxID == "" {
		return nil, errors.New("originalTransactionID is required")
	}
	if v.privateKey == nil || v.cfg.IssuerID == "" || v.cfg.KeyID == "" {
		return nil, errors.New("app store server API credentials are not configured")
	}

	token, err := v.mintServerAPIJWT()
	if err != nil {
		return nil, err
	}

	statusResp, found, err := v.fetchSubscriptionStatus(ctx, v.cfg.ProductionURL, token, origTxID)
	if err != nil {
		return nil, err
	}
	if !found {
		statusResp, found, err = v.fetchSubscriptionStatus(ctx, v.cfg.SandboxURL, token, origTxID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: app store transaction %q not found", ErrNotFound, origTxID)
		}
	}

	if strings.TrimSpace(statusResp.BundleID) != "" && strings.TrimSpace(statusResp.BundleID) != v.cfg.BundleID {
		return nil, fmt.Errorf("unexpected app store status bundleId %q", statusResp.BundleID)
	}
	if env := strings.TrimSpace(statusResp.Environment); env != "" && env != "Production" && env != "Sandbox" {
		return nil, fmt.Errorf("unsupported app store status environment %q", env)
	}

	var latest *VerifiedTransaction
	for _, group := range statusResp.Data {
		for _, item := range group.LastTransactions {
			if strings.TrimSpace(item.OriginalTransactionID) != "" && strings.TrimSpace(item.OriginalTransactionID) != origTxID {
				continue
			}
			if strings.TrimSpace(item.SignedTransactionInfo) == "" {
				continue
			}
			tx, err := v.VerifySignedTransaction(ctx, item.SignedTransactionInfo)
			if err != nil {
				return nil, err
			}
			if tx.OriginalTransactionID != origTxID {
				continue
			}
			if strings.TrimSpace(item.SignedRenewalInfo) != "" {
				graceUntil, renewalOrigTxID, err := v.verifyRenewalInfo(item.SignedRenewalInfo)
				if err != nil {
					return nil, err
				}
				if renewalOrigTxID != "" && renewalOrigTxID != origTxID {
					return nil, errors.New("app store renewal info originalTransactionId mismatch")
				}
				if graceUntil.After(tx.EntitledUntil) {
					tx.EntitledUntil = graceUntil
				}
			}
			if latest == nil || tx.EntitledUntil.After(latest.EntitledUntil) {
				latest = tx
			}
		}
	}
	if latest == nil {
		return nil, fmt.Errorf("%w: no matching signedTransactionInfo for %q", ErrNotFound, origTxID)
	}
	return latest, nil
}

// VerifyNotificationV2 verifies an App Store Server Notifications v2
// signedPayload JWS along with its nested signedTransactionInfo and
// signedRenewalInfo JWS payloads.
func (v *RealAppStoreVerifier) VerifyNotificationV2(ctx context.Context, signedPayload string) (*AppStoreNotification, error) {
	outerBytes, err := v.verifyAppleJWS(signedPayload)
	if err != nil {
		return nil, err
	}

	var outer struct {
		NotificationType string `json:"notificationType"`
		Subtype          string `json:"subtype"`
		NotificationUUID string `json:"notificationUUID"`
		Data             struct {
			BundleID              string `json:"bundleId"`
			Environment           string `json:"environment"`
			SignedTransactionInfo string `json:"signedTransactionInfo"`
			SignedRenewalInfo     string `json:"signedRenewalInfo"`
		} `json:"data"`
	}
	if err := json.Unmarshal(outerBytes, &outer); err != nil {
		return nil, fmt.Errorf("decode app store notification v2 payload: %w", err)
	}

	notifType := strings.TrimSpace(outer.NotificationType)
	notifUUID := strings.TrimSpace(outer.NotificationUUID)
	if notifType == "" || notifUUID == "" {
		return nil, errors.New("app store notification v2 missing notificationType or notificationUUID")
	}
	if strings.TrimSpace(outer.Data.BundleID) != v.cfg.BundleID {
		return nil, fmt.Errorf("unexpected app store notification bundleId %q", outer.Data.BundleID)
	}
	env := strings.TrimSpace(outer.Data.Environment)
	if env != "Production" && env != "Sandbox" {
		return nil, fmt.Errorf("unsupported app store notification environment %q", outer.Data.Environment)
	}

	var tx *VerifiedTransaction
	if strings.TrimSpace(outer.Data.SignedTransactionInfo) != "" {
		tx, err = v.VerifySignedTransaction(ctx, outer.Data.SignedTransactionInfo)
		if err != nil {
			return nil, fmt.Errorf("verify notification signedTransactionInfo: %w", err)
		}
		if tx.Environment != env {
			return nil, errors.New("app store notification environment mismatch with transaction")
		}
	}

	if strings.TrimSpace(outer.Data.SignedRenewalInfo) != "" {
		graceUntil, renewalOrigTxID, err := v.verifyRenewalInfo(outer.Data.SignedRenewalInfo)
		if err != nil {
			return nil, fmt.Errorf("verify notification signedRenewalInfo: %w", err)
		}
		if tx != nil {
			if renewalOrigTxID != "" && renewalOrigTxID != tx.OriginalTransactionID {
				return nil, errors.New("app store notification renewal originalTransactionId mismatch")
			}
			if graceUntil.After(tx.EntitledUntil) {
				tx.EntitledUntil = graceUntil
			}
		}
	}

	if tx != nil {
		now := v.clock.Now()
		switch notifType {
		case "REFUND", "REVOKE":
			tx.Revoked = true
		case "EXPIRED", "GRACE_PERIOD_EXPIRED":
			if tx.EntitledUntil.IsZero() || !now.Before(tx.EntitledUntil) {
				tx.Revoked = true
			}
		}
	}

	return &AppStoreNotification{
		NotificationType: notifType,
		Subtype:          strings.TrimSpace(outer.Subtype),
		NotificationUUID: notifUUID,
		Environment:      env,
		Transaction:      tx,
	}, nil
}

type appStoreStatusResponse struct {
	Environment string `json:"environment"`
	BundleID    string `json:"bundleId"`
	Data        []struct {
		LastTransactions []struct {
			OriginalTransactionID string `json:"originalTransactionId"`
			Status                int    `json:"status"`
			SignedTransactionInfo string `json:"signedTransactionInfo"`
			SignedRenewalInfo     string `json:"signedRenewalInfo"`
		} `json:"lastTransactions"`
	} `json:"data"`
}

func (v *RealAppStoreVerifier) fetchSubscriptionStatus(
	ctx context.Context,
	baseURL string,
	bearerJWT string,
	originalTransactionID string,
) (*appStoreStatusResponse, bool, error) {
	reqURL := baseURL + "/inApps/v1/subscriptions/" + url.PathEscape(originalTransactionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerJWT)
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("app store server API request failed: %w", err)
	}
	body, readErr := readBoundedBody(resp.Body, maxAppleHTTPBodyBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, false, fmt.Errorf("read app store server API response: %w", readErr)
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			ErrorCode    int64  `json:"errorCode"`
			ErrorMessage string `json:"errorMessage"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.ErrorCode == appStoreNotFoundErrorCode {
			return nil, false, nil
		}
		if apiErr.ErrorCode != 0 {
			return nil, false, fmt.Errorf("app store server API failed (status=%d errorCode=%d)", resp.StatusCode, apiErr.ErrorCode)
		}
		return nil, false, fmt.Errorf("app store server API failed (status=%d)", resp.StatusCode)
	}

	var parsed appStoreStatusResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, false, fmt.Errorf("decode app store server API response: %w", err)
	}
	return &parsed, true, nil
}

func (v *RealAppStoreVerifier) verifyRenewalInfo(signedRenewalJWS string) (time.Time, string, error) {
	payloadBytes, err := v.verifyAppleJWS(signedRenewalJWS)
	if err != nil {
		return time.Time{}, "", err
	}
	var claims struct {
		OriginalTransactionID  string `json:"originalTransactionId"`
		Environment            string `json:"environment"`
		GracePeriodExpiresDate int64  `json:"gracePeriodExpiresDate"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return time.Time{}, "", fmt.Errorf("decode app store renewal info: %w", err)
	}
	env := strings.TrimSpace(claims.Environment)
	if env != "" && env != "Production" && env != "Sandbox" {
		return time.Time{}, "", fmt.Errorf("unsupported app store renewal environment %q", claims.Environment)
	}
	var graceUntil time.Time
	if claims.GracePeriodExpiresDate > 0 {
		graceUntil = time.UnixMilli(claims.GracePeriodExpiresDate).UTC()
	}
	return graceUntil, strings.TrimSpace(claims.OriginalTransactionID), nil
}

func (v *RealAppStoreVerifier) mintServerAPIJWT() (string, error) {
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
		Bid string `json:"bid"`
	}{
		Iss: v.cfg.IssuerID,
		Iat: now.Unix(),
		Exp: now.Add(5 * time.Minute).Unix(),
		Aud: appStoreJWTAudience,
		Bid: v.cfg.BundleID,
	}
	return signES256JWT(v.privateKey, header, claims)
}

func (v *RealAppStoreVerifier) verifyAppleJWS(signedJWS string) ([]byte, error) {
	parts := strings.Split(strings.TrimSpace(signedJWS), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, errors.New("malformed apple JWS")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid apple JWS header encoding: %w", err)
	}
	var header struct {
		Alg string   `json:"alg"`
		X5c []string `json:"x5c"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid apple JWS header json: %w", err)
	}
	if header.Alg != "ES256" {
		return nil, fmt.Errorf("unsupported apple JWS alg %q", header.Alg)
	}
	if len(header.X5c) == 0 {
		return nil, errors.New("missing apple JWS x5c certificate chain")
	}

	certs := make([]*x509.Certificate, 0, len(header.X5c))
	for i, b64Cert := range header.X5c {
		der, err := base64.StdEncoding.DecodeString(b64Cert)
		if err != nil {
			return nil, fmt.Errorf("decode apple JWS x5c[%d]: %w", i, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parse apple JWS x5c[%d]: %w", i, err)
		}
		certs = append(certs, cert)
	}

	leaf := certs[0]
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.rootCAs,
		Intermediates: intermediates,
		CurrentTime:   v.clock.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("verify apple JWS x5c chain: %w", err)
	}

	ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P256() {
		return nil, errors.New("apple JWS leaf certificate must use ECDSA P-256")
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode apple JWS signature: %w", err)
	}
	if len(sigBytes) != 64 {
		return nil, fmt.Errorf("invalid ES256 JWS signature length %d", len(sigBytes))
	}

	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(ecPub, digest[:], r, s) {
		return nil, errors.New("apple JWS signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode apple JWS payload: %w", err)
	}
	return payloadBytes, nil
}
