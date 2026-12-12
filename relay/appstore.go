package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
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
	defaultAppStoreSandboxURL    = "https://api.storekit-sandbox.itunes.apple.com"
	appStoreJWTAudience          = "appstoreconnect-v1"
	appStoreNotFoundErrorCode    = 4040010
	maxAppStoreSignedDateSkew    = 5 * time.Minute
)

var (
	appleAppStoreSigningOID = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	appleWWDROID            = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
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
	tx, _, _, err := v.verifySignedTransactionDetails(signedJWS)
	return tx, err
}

func (v *RealAppStoreVerifier) verifySignedTransactionDetails(signedJWS string) (*VerifiedTransaction, time.Time, time.Time, error) {
	payloadBytes, err := v.verifyAppleJWS(signedJWS)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	var claims struct {
		OriginalTransactionID  string `json:"originalTransactionId"`
		TransactionID          string `json:"transactionId"`
		AppAccountToken        string `json:"appAccountToken"`
		BundleID               string `json:"bundleId"`
		ProductID              string `json:"productId"`
		Environment            string `json:"environment"`
		SignedDate             int64  `json:"signedDate"`
		ExpiresDate            int64  `json:"expiresDate"`
		GracePeriodExpiresDate int64  `json:"gracePeriodExpiresDate"`
		RevocationDate         int64  `json:"revocationDate"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("decode app store transaction payload: %w", err)
	}
	if claims.SignedDate <= 0 {
		return nil, time.Time{}, time.Time{}, errors.New("app store transaction missing signedDate")
	}
	now := v.clock.Now()
	signedDate := msToTime(claims.SignedDate)
	if signedDate.After(now.Add(maxAppStoreSignedDateSkew)) {
		return nil, time.Time{}, time.Time{}, errors.New("app store transaction signedDate is in the future")
	}
	if strings.TrimSpace(claims.BundleID) != v.cfg.BundleID {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("unexpected app store bundleId %q", claims.BundleID)
	}
	env := strings.TrimSpace(claims.Environment)
	if env != "Production" && env != "Sandbox" {
		return nil, time.Time{}, time.Time{}, fmt.Errorf("unsupported app store environment %q", claims.Environment)
	}
	origTxID := strings.TrimSpace(claims.OriginalTransactionID)
	if origTxID == "" {
		origTxID = strings.TrimSpace(claims.TransactionID)
	}
	if origTxID == "" {
		return nil, time.Time{}, time.Time{}, errors.New("app store transaction missing originalTransactionId")
	}
	productID := strings.TrimSpace(claims.ProductID)
	if productID == "" {
		return nil, time.Time{}, time.Time{}, errors.New("app store transaction missing productId")
	}

	expiresAt := msToTime(claims.ExpiresDate)
	graceAt := msToTime(claims.GracePeriodExpiresDate)
	entitledUntil := maxTime(expiresAt, graceAt)
	revoked := claims.RevocationDate > 0

	tx := &VerifiedTransaction{
		OriginalTransactionID: origTxID,
		AppAccountToken:       strings.TrimSpace(claims.AppAccountToken),
		EntitledUntil:         entitledUntil,
		ProductID:             productID,
		Revoked:               revoked,
		Active:                !revoked && entitledUntil.After(now),
		Environment:           env,
		SignedDate:            signedDate,
	}
	return tx, expiresAt, graceAt, nil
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

	expectedEnv := "Production"
	statusResp, found, err := v.fetchSubscriptionStatus(ctx, v.cfg.ProductionURL, token, origTxID)
	prodUnauthorized := false
	if err != nil {
		// Pre-release apps not yet published on the Production App Store return
		// HTTP 401 on the Production gateway while authenticating normally on
		// Sandbox. Fall back to Sandbox and require a valid Sandbox response.
		if errors.Is(err, ErrUnauthorized) {
			prodUnauthorized = true
			found = false
		} else {
			return nil, err
		}
	}
	if !found {
		expectedEnv = "Sandbox"
		statusResp, found, err = v.fetchSubscriptionStatus(ctx, v.cfg.SandboxURL, token, origTxID)
		if err != nil {
			return nil, err
		}
		if !found {
			if prodUnauthorized {
				return nil, fmt.Errorf("%w: app store transaction %q not found in sandbox after production unauthorized", ErrNotFound, origTxID)
			}
			return nil, fmt.Errorf("%w: app store transaction %q not found", ErrNotFound, origTxID)
		}
	}

	if strings.TrimSpace(statusResp.BundleID) != "" && strings.TrimSpace(statusResp.BundleID) != v.cfg.BundleID {
		return nil, fmt.Errorf("unexpected app store status bundleId %q", statusResp.BundleID)
	}
	respEnv := strings.TrimSpace(statusResp.Environment)
	if respEnv != expectedEnv {
		return nil, fmt.Errorf("app store status environment %q does not match queried %s endpoint", statusResp.Environment, expectedEnv)
	}

	now := v.clock.Now()
	var latest *VerifiedTransaction
	for _, group := range statusResp.Data {
		for _, item := range group.LastTransactions {
			if strings.TrimSpace(item.OriginalTransactionID) != "" && strings.TrimSpace(item.OriginalTransactionID) != origTxID {
				continue
			}
			if strings.TrimSpace(item.SignedTransactionInfo) == "" {
				continue
			}
			if item.Status < 1 || item.Status > 5 {
				return nil, fmt.Errorf("unsupported app store subscription status %d", item.Status)
			}
			tx, expiresAt, txGraceAt, err := v.verifySignedTransactionDetails(item.SignedTransactionInfo)
			if err != nil {
				return nil, err
			}
			if tx.OriginalTransactionID != origTxID {
				continue
			}
			if tx.Environment != expectedEnv {
				return nil, fmt.Errorf("app store transaction environment %q does not match %s", tx.Environment, expectedEnv)
			}

			var renewalGrace time.Time
			if strings.TrimSpace(item.SignedRenewalInfo) != "" {
				var renewalOrigTxID, renewalEnv string
				renewalGrace, renewalOrigTxID, renewalEnv, err = v.verifyRenewalInfo(item.SignedRenewalInfo)
				if err != nil {
					return nil, err
				}
				if renewalOrigTxID != "" && renewalOrigTxID != origTxID {
					return nil, errors.New("app store renewal info originalTransactionId mismatch")
				}
				if renewalEnv != expectedEnv {
					return nil, fmt.Errorf("app store renewal environment %q does not match %s", renewalEnv, expectedEnv)
				}
			}

			switch {
			case item.Status == 5 || tx.Revoked:
				tx.Revoked = true
				tx.Active = false
				tx.EntitledUntil = time.Time{}
			case item.Status == 4:
				tx.Revoked = false
				tx.EntitledUntil = expiresAt
				grace := maxTime(txGraceAt, renewalGrace)
				if grace.After(now) && grace.After(tx.EntitledUntil) {
					tx.EntitledUntil = grace
				}
				tx.Active = tx.EntitledUntil.After(now)
			case item.Status == 2 || item.Status == 3:
				tx.Revoked = false
				tx.Active = false
				tx.EntitledUntil = expiresAt
				if tx.EntitledUntil.After(now) {
					tx.EntitledUntil = now
				}
			case item.Status == 1:
				tx.Revoked = false
				tx.Active = true
				tx.EntitledUntil = expiresAt
			}

			if latest == nil ||
				tx.SignedDate.After(latest.SignedDate) ||
				(tx.SignedDate.Equal(latest.SignedDate) && tx.EntitledUntil.After(latest.EntitledUntil)) {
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
func (v *RealAppStoreVerifier) VerifyNotificationV2(_ context.Context, signedPayload string) (*AppStoreNotification, error) {
	outerBytes, err := v.verifyAppleJWS(signedPayload)
	if err != nil {
		return nil, err
	}

	var outer struct {
		NotificationType string `json:"notificationType"`
		Subtype          string `json:"subtype"`
		NotificationUUID string `json:"notificationUUID"`
		SignedDate       int64  `json:"signedDate"`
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
	if outer.SignedDate <= 0 {
		return nil, errors.New("app store notification v2 missing signedDate")
	}
	now := v.clock.Now()
	signedDate := msToTime(outer.SignedDate)
	if signedDate.After(now.Add(maxAppStoreSignedDateSkew)) {
		return nil, errors.New("app store notification v2 signedDate is in the future")
	}
	subtype := strings.TrimSpace(outer.Subtype)

	if !isSupportedEntitlementNotificationType(notifType) {
		if b := strings.TrimSpace(outer.Data.BundleID); b != "" && b != v.cfg.BundleID {
			return nil, fmt.Errorf("unexpected app store notification bundleId %q", outer.Data.BundleID)
		}
		env := strings.TrimSpace(outer.Data.Environment)
		if env != "" && env != "Production" && env != "Sandbox" {
			return nil, fmt.Errorf("unsupported app store notification environment %q", outer.Data.Environment)
		}
		return &AppStoreNotification{
			NotificationType: notifType,
			Subtype:          subtype,
			NotificationUUID: notifUUID,
			Environment:      env,
			SignedDate:       signedDate,
			Ignored:          true,
		}, nil
	}

	if strings.TrimSpace(outer.Data.BundleID) != v.cfg.BundleID {
		return nil, fmt.Errorf("unexpected app store notification bundleId %q", outer.Data.BundleID)
	}
	env := strings.TrimSpace(outer.Data.Environment)
	if env != "Production" && env != "Sandbox" {
		return nil, fmt.Errorf("unsupported app store notification environment %q", outer.Data.Environment)
	}
	if strings.TrimSpace(outer.Data.SignedTransactionInfo) == "" {
		return nil, errors.New("app store notification v2 missing signedTransactionInfo")
	}

	tx, expiresAt, txGraceAt, err := v.verifySignedTransactionDetails(outer.Data.SignedTransactionInfo)
	if err != nil {
		return nil, fmt.Errorf("verify notification signedTransactionInfo: %w", err)
	}
	if tx.Environment != env {
		return nil, errors.New("app store notification environment mismatch with transaction")
	}

	var renewalGrace time.Time
	if strings.TrimSpace(outer.Data.SignedRenewalInfo) != "" {
		var renewalOrigTxID, renewalEnv string
		renewalGrace, renewalOrigTxID, renewalEnv, err = v.verifyRenewalInfo(outer.Data.SignedRenewalInfo)
		if err != nil {
			return nil, fmt.Errorf("verify notification signedRenewalInfo: %w", err)
		}
		if renewalOrigTxID != "" && renewalOrigTxID != tx.OriginalTransactionID {
			return nil, errors.New("app store notification renewal originalTransactionId mismatch")
		}
		if renewalEnv != env {
			return nil, errors.New("app store notification environment mismatch with renewal info")
		}
	}

	now = v.clock.Now()
	switch {
	case notifType == "REFUND" || notifType == "REVOKE" || tx.Revoked:
		tx.Revoked = true
		tx.Active = false
		tx.EntitledUntil = time.Time{}
	case notifType == "EXPIRED" || notifType == "GRACE_PERIOD_EXPIRED":
		expiry := maxTime(expiresAt, maxTime(txGraceAt, renewalGrace))
		if expiry.After(now) {
			expiry = now
		}
		tx.EntitledUntil = expiry
		tx.Revoked = false
		tx.Active = false
	case notifType == "DID_FAIL_TO_RENEW":
		tx.EntitledUntil = expiresAt
		if subtype == "GRACE_PERIOD" {
			grace := maxTime(txGraceAt, renewalGrace)
			if grace.After(now) && grace.After(tx.EntitledUntil) {
				tx.EntitledUntil = grace
			}
		}
		tx.Revoked = false
		tx.Active = subtype == "GRACE_PERIOD" && tx.EntitledUntil.After(now)
	default:
		tx.EntitledUntil = expiresAt
		grace := maxTime(txGraceAt, renewalGrace)
		if grace.After(now) && grace.After(tx.EntitledUntil) {
			tx.EntitledUntil = grace
		}
		tx.Revoked = false
		tx.Active = tx.EntitledUntil.After(now)
	}

	return &AppStoreNotification{
		NotificationType: notifType,
		Subtype:          subtype,
		NotificationUUID: notifUUID,
		Environment:      env,
		SignedDate:       signedDate,
		Transaction:      tx,
	}, nil
}

func isSupportedEntitlementNotificationType(notifType string) bool {
	switch notifType {
	case "SUBSCRIBED",
		"DID_RENEW",
		"DID_CHANGE_RENEWAL_STATUS",
		"DID_FAIL_TO_RENEW",
		"GRACE_PERIOD_EXPIRED",
		"EXPIRED",
		"REVOKE",
		"REFUND",
		"OFFER_REDEEMED",
		"RENEWAL_EXTENDED",
		"REFUND_REVERSED":
		return true
	default:
		return false
	}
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
		return nil, false, fmt.Errorf("%w: app store server API request failed: %w", ErrUpstreamApple, err)
	}
	body, readErr := readBoundedBody(resp.Body, maxAppleHTTPBodyBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, false, fmt.Errorf("%w: read app store server API response: %w", ErrUpstreamApple, readErr)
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
		if resp.StatusCode == http.StatusUnauthorized {
			if apiErr.ErrorCode != 0 {
				return nil, false, fmt.Errorf("%w: app store server API failed (status=%d errorCode=%d)", ErrUnauthorized, resp.StatusCode, apiErr.ErrorCode)
			}
			return nil, false, fmt.Errorf("%w: app store server API failed (status=%d)", ErrUnauthorized, resp.StatusCode)
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if apiErr.ErrorCode != 0 {
				return nil, false, fmt.Errorf("%w: app store server API failed (status=%d errorCode=%d)", ErrUpstreamApple, resp.StatusCode, apiErr.ErrorCode)
			}
			return nil, false, fmt.Errorf("%w: app store server API failed (status=%d)", ErrUpstreamApple, resp.StatusCode)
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

func (v *RealAppStoreVerifier) verifyRenewalInfo(signedRenewalJWS string) (time.Time, string, string, error) {
	payloadBytes, err := v.verifyAppleJWS(signedRenewalJWS)
	if err != nil {
		return time.Time{}, "", "", err
	}
	var claims struct {
		OriginalTransactionID  string `json:"originalTransactionId"`
		Environment            string `json:"environment"`
		GracePeriodExpiresDate int64  `json:"gracePeriodExpiresDate"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return time.Time{}, "", "", fmt.Errorf("decode app store renewal info: %w", err)
	}
	env := strings.TrimSpace(claims.Environment)
	if env != "Production" && env != "Sandbox" {
		return time.Time{}, "", "", fmt.Errorf("unsupported app store renewal environment %q", claims.Environment)
	}
	return msToTime(claims.GracePeriodExpiresDate), strings.TrimSpace(claims.OriginalTransactionID), env, nil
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
	if len(header.X5c) != 3 {
		return nil, fmt.Errorf("expected 3 apple JWS x5c certificates, got %d", len(header.X5c))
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
	intermediate := certs[1]
	if !certHasExtensionOID(leaf, appleAppStoreSigningOID) {
		return nil, errors.New("apple JWS leaf certificate missing App Store signing extension OID")
	}
	if !certHasExtensionOID(intermediate, appleWWDROID) {
		return nil, errors.New("apple JWS intermediate certificate missing Apple WWDR extension OID")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode apple JWS payload: %w", err)
	}
	verifyTime := v.clock.Now()
	var dateClaim struct {
		SignedDate int64 `json:"signedDate"`
	}
	if json.Unmarshal(payloadBytes, &dateClaim) == nil && dateClaim.SignedDate > 0 {
		verifyTime = msToTime(dateClaim.SignedDate)
	}

	intermediates := x509.NewCertPool()
	intermediates.AddCert(certs[1])
	intermediates.AddCert(certs[2])
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.rootCAs,
		Intermediates: intermediates,
		CurrentTime:   verifyTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("verify apple JWS x5c chain: %w", err)
	}
	verifiedViaIntermediate := false
	for _, chain := range chains {
		if len(chain) >= 2 && bytes.Equal(chain[1].Raw, intermediate.Raw) {
			verifiedViaIntermediate = true
			break
		}
	}
	if !verifiedViaIntermediate {
		return nil, errors.New("apple JWS x5c leaf did not verify through intermediate certificate")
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

	return payloadBytes, nil
}

func certHasExtensionOID(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return true
		}
	}
	return false
}

func msToTime(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
