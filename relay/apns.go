package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	apnsProductionEndpoint = "https://api.push.apple.com"
	apnsSandboxEndpoint    = "https://api.sandbox.push.apple.com"
	defaultAPNsTokenTTL    = 40 * time.Minute
	minAPNsTokenTTL        = 20 * time.Minute
	maxAPNsTokenTTL        = 60 * time.Minute
	apnsRequestTimeout     = 5 * time.Second
	apnsFanoutTimeout      = 5 * time.Second
)

func apnsAlertPayload(collapseID string) []byte {
	return []byte(`{"aps":{"alert":{"title":"Agent Access","body":"An AI agent is waiting for authentication."},"sound":"default","interruption-level":"time-sensitive","thread-id":"auth-requests"},"collapse_id":"` + collapseID + `"}`)
}

func apnsClearPayload(collapseID string) []byte {
	return []byte(`{"aps":{"content-available":1},"collapse_id":"` + collapseID + `"}`)
}

// MobilePushResult summarizes concurrent APNs push outcomes by device ID across
// a user's mobile devices so EvaluateRequest can distinguish success/permanent errors
// from all-transient delivery failures requiring persisted retry backoff.
type MobilePushResult struct {
	Sent         []string
	PermanentErr []string
	TransientErr []string
}

// DeviceIDs lists devs' IDs in order.
func DeviceIDs(devs []*StoredDevice) []string {
	ids := make([]string, 0, len(devs))
	for _, d := range devs {
		ids = append(ids, d.ID)
	}
	return ids
}

// APNsJWTStore persists the shared APNs ES256 provider JWT across Lambda
// instances (implemented by Store).
type APNsJWTStore interface {
	GetAPNsJWT(ctx context.Context) (*APNsJWTRecord, error)
	PutAPNsJWT(ctx context.Context, prevIssuedAt time.Time, rec *APNsJWTRecord) (bool, error)
}

// APNsConfig configures the HTTP/2 APNs notifier.
type APNsConfig struct {
	Topic            string
	TeamID           string
	KeyID            string
	PrivateKeyPEM    []byte
	UseSandbox       bool
	EndpointOverride string
	TokenTTL         time.Duration
	Clock            Clock
	Logger           *slog.Logger
	TLSClientConfig  *tls.Config
	HTTPClient       *http.Client
	JWTStore         APNsJWTStore
	OnUnregistered   func(ctx context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64)
}

type apnsTarget struct {
	userID   string
	deviceID string
	token    string
	apnsGen  uint64
}

type apnsPushErrKind int

const (
	apnsErrNone apnsPushErrKind = iota
	apnsErrPermanent
	apnsErrTransient
)

// APNsNotifier implements relay.Notifier over HTTP/2 to Apple Push Notification
// service with optional shared DynamoDB provider JWT caching and concurrent
// fan-out under a 5-second overall timeout.
type APNsNotifier struct {
	topic          string
	teamID         string
	keyID          string
	privateKey     *ecdsa.PrivateKey
	endpoint       string
	tokenTTL       time.Duration
	clock          Clock
	logger         *slog.Logger
	httpClient     *http.Client
	jwtStore       APNsJWTStore
	onUnregistered func(ctx context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64)

	jwtMu          sync.Mutex
	cachedJWT      string
	jwtIssuedAt    time.Time
	invalidatedJWT string
}

var _ Notifier = (*APNsNotifier)(nil)

// NewAPNsNotifier constructs an HTTP/2 APNs notifier.
func NewAPNsNotifier(cfg APNsConfig) (*APNsNotifier, error) {
	topic := strings.TrimSpace(cfg.Topic)
	teamID := strings.TrimSpace(cfg.TeamID)
	keyID := strings.TrimSpace(cfg.KeyID)
	if topic == "" {
		return nil, errors.New("apns topic is required")
	}
	if teamID == "" {
		return nil, errors.New("apns team_id is required")
	}
	if keyID == "" {
		return nil, errors.New("apns key_id is required")
	}
	privKey, err := parseES256PrivateKey(cfg.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}

	endpoint := apnsProductionEndpoint
	if cfg.UseSandbox {
		endpoint = apnsSandboxEndpoint
	}
	if strings.TrimSpace(cfg.EndpointOverride) != "" {
		endpoint = strings.TrimRight(strings.TrimSpace(cfg.EndpointOverride), "/")
	}

	ttl := cfg.TokenTTL
	if ttl <= 0 {
		ttl = defaultAPNsTokenTTL
	}
	if ttl < minAPNsTokenTTL {
		ttl = minAPNsTokenTTL
	}
	if ttl > maxAPNsTokenTTL {
		ttl = maxAPNsTokenTTL
	}

	clock := cfg.Clock
	if clock == nil {
		clock = RealClock{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		transport := &http.Transport{
			ForceAttemptHTTP2: true,
			MaxIdleConns:      10,
			IdleConnTimeout:   90 * time.Second,
		}
		if cfg.TLSClientConfig != nil {
			transport.TLSClientConfig = cfg.TLSClientConfig.Clone()
		}
		httpClient = &http.Client{
			Timeout:   apnsRequestTimeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &APNsNotifier{
		topic:          topic,
		teamID:         teamID,
		keyID:          keyID,
		privateKey:     privKey,
		endpoint:       endpoint,
		tokenTTL:       ttl,
		clock:          clock,
		logger:         logger,
		httpClient:     httpClient,
		jwtStore:       cfg.JWTStore,
		onUnregistered: cfg.OnUnregistered,
	}, nil
}

func extractAPNsTargets(userID string, mobileDevices []*StoredDevice) []apnsTarget {
	var targets []apnsTarget
	for _, dev := range mobileDevices {
		if dev == nil {
			continue
		}
		tok := strings.TrimSpace(dev.APNSToken)
		if tok == "" {
			continue
		}
		targets = append(targets, apnsTarget{
			userID:   userID,
			deviceID: dev.ID,
			token:    tok,
			apnsGen:  dev.APNsGeneration,
		})
	}
	return targets
}

// NotifyMobilePush sends generic Time-Sensitive APNs alert notifications
// concurrently to registered iOS/iPadOS and offline macOS devices under a 5s
// overall timeout, with zero request/host/command/URL metadata.
func (n *APNsNotifier) NotifyMobilePush(ctx context.Context, userID, requestID string, mobileDevices []*StoredDevice) MobilePushResult {
	targets := extractAPNsTargets(userID, mobileDevices)
	if len(targets) == 0 {
		n.logger.Info("apns push skipped; no mobile tokens",
			slog.String("event", "apns_skipped"),
			slog.String("user_id", userID),
			slog.String("collapse_id", apnsCollapseID(requestID)),
			slog.Int("mobile_count", len(mobileDevices)),
		)
		return MobilePushResult{}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	fanCtx, cancel := context.WithTimeout(ctx, apnsFanoutTimeout)
	defer cancel()

	collapseID := apnsCollapseID(requestID)
	payload := apnsAlertPayload(collapseID)
	var mu sync.Mutex
	var res MobilePushResult
	var wg sync.WaitGroup

	for _, target := range targets {
		wg.Add(1)
		go func(t apnsTarget) {
			defer wg.Done()
			start := time.Now()
			kind, err := n.sendPush(fanCtx, t, "alert", "10", collapseID, payload)
			durationMs := time.Since(start).Milliseconds()

			mu.Lock()
			switch kind {
			case apnsErrNone:
				res.Sent = append(res.Sent, t.deviceID)
			case apnsErrPermanent:
				res.PermanentErr = append(res.PermanentErr, t.deviceID)
			default:
				res.TransientErr = append(res.TransientErr, t.deviceID)
			}
			mu.Unlock()

			if err != nil {
				n.logger.Warn("apns push failed",
					slog.String("event", "apns_error"),
					slog.String("user_id", userID),
					slog.String("collapse_id", collapseID),
					slog.String("device_id", t.deviceID),
					slog.Int64("duration_ms", durationMs),
					slog.String("error", err.Error()),
				)
			} else {
				n.logger.Info("apns push sent",
					slog.String("event", "apns_sent"),
					slog.String("user_id", userID),
					slog.String("collapse_id", collapseID),
					slog.String("device_id", t.deviceID),
					slog.Int64("duration_ms", durationMs),
				)
			}
		}(target)
	}
	wg.Wait()
	return res
}

// ClearNotifications sends a silent background collapse notification
// concurrently to all APNs-registered devices (iOS, iPadOS, and macOS) under a
// 5s overall timeout.
func (n *APNsNotifier) ClearNotifications(ctx context.Context, userID, requestID string, mobileDevices []*StoredDevice) {
	targets := extractAPNsTargets(userID, mobileDevices)
	if len(targets) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fanCtx, cancel := context.WithTimeout(ctx, apnsFanoutTimeout)
	defer cancel()

	collapseID := apnsCollapseID(requestID)
	payload := apnsClearPayload(collapseID)
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(t apnsTarget) {
			defer wg.Done()
			start := time.Now()
			_, err := n.sendPush(fanCtx, t, "background", "5", collapseID, payload)
			durationMs := time.Since(start).Milliseconds()
			if err != nil {
				n.logger.Warn("apns clear notification failed",
					slog.String("event", "apns_error"),
					slog.String("user_id", userID),
					slog.String("collapse_id", collapseID),
					slog.String("device_id", t.deviceID),
					slog.Int64("duration_ms", durationMs),
					slog.String("error", err.Error()),
				)
			} else {
				n.logger.Info("apns clear notification sent",
					slog.String("event", "apns_clear_sent"),
					slog.String("user_id", userID),
					slog.String("collapse_id", collapseID),
					slog.String("device_id", t.deviceID),
					slog.Int64("duration_ms", durationMs),
				)
			}
		}(target)
	}
	wg.Wait()
}

func (n *APNsNotifier) sendPush(
	ctx context.Context,
	target apnsTarget,
	pushType string,
	priority string,
	collapseID string,
	payload []byte,
) (apnsPushErrKind, error) {
	if strings.ContainsAny(target.token, "/?# \t\r\n") {
		n.logger.Warn("apns invalid device token format",
			slog.String("event", "apns_error"),
			slog.String("reason", "invalid_token_format"),
			slog.String("device_id", target.deviceID),
		)
		return apnsErrPermanent, errors.New("invalid apns device token format")
	}

	reqURL := n.endpoint + "/3/device/" + url.PathEscape(target.token)
	forceRefresh := false
	for attempt := 0; attempt < 2; attempt++ {
		jwtToken, err := n.providerJWT(ctx, forceRefresh)
		forceRefresh = false
		if err != nil {
			return apnsErrTransient, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
		if err != nil {
			return apnsErrTransient, sanitizeAPNsRequestError(err, target.token)
		}
		req.Header.Set("authorization", "bearer "+jwtToken)
		req.Header.Set("apns-topic", n.topic)
		req.Header.Set("apns-push-type", pushType)
		req.Header.Set("apns-priority", priority)
		req.Header.Set("apns-collapse-id", collapseID)
		req.Header.Set("content-type", "application/json")

		resp, err := n.httpClient.Do(req)
		if err != nil {
			if attempt == 0 && ctx.Err() == nil {
				n.httpClient.CloseIdleConnections()
				continue
			}
			return apnsErrTransient, sanitizeAPNsRequestError(err, target.token)
		}
		body, readErr := readBoundedBody(resp.Body, maxAppleHTTPBodyBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			return apnsErrTransient, sanitizeAPNsRequestError(readErr, target.token)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return apnsErrNone, nil
		}

		var apnsErr struct {
			Reason    string `json:"reason"`
			Timestamp int64  `json:"timestamp"`
		}
		_ = json.Unmarshal(body, &apnsErr)
		reason := strings.TrimSpace(apnsErr.Reason)

		errKind := apnsErrTransient
		switch {
		case resp.StatusCode == http.StatusGone:
			errKind = apnsErrPermanent
			if n.onUnregistered != nil {
				n.onUnregistered(ctx, target.userID, target.deviceID, target.token, target.apnsGen, apnsErr.Timestamp)
			}
		case resp.StatusCode == http.StatusBadRequest && reason == "BadDeviceToken":
			errKind = apnsErrPermanent
			n.logger.Warn("apns rejected device token",
				slog.String("event", "apns_error"),
				slog.String("reason", "bad_device_token"),
				slog.Int("status", resp.StatusCode),
				slog.String("device_id", target.deviceID),
			)
		case resp.StatusCode == http.StatusForbidden && reason == "ExpiredProviderToken":
			n.invalidateJWT(jwtToken, 0)
			if attempt == 0 && ctx.Err() == nil {
				forceRefresh = true
				continue
			}
		case resp.StatusCode == http.StatusForbidden && reason == "InvalidProviderToken":
			n.invalidateJWT(jwtToken, minAPNsTokenTTL)
		}

		if reason != "" {
			return errKind, errors.New("apns status " + http.StatusText(resp.StatusCode) + ": " + reason)
		}
		return errKind, errors.New("apns status " + http.StatusText(resp.StatusCode))
	}
	return apnsErrTransient, errors.New("apns send failed")
}

func (n *APNsNotifier) isFresh(issuedAt, now time.Time) bool {
	return !issuedAt.IsZero() && !now.Before(issuedAt) && now.Before(issuedAt.Add(n.tokenTTL))
}

func (n *APNsNotifier) providerJWT(ctx context.Context, forceRefresh bool) (string, error) {
	now := n.clock.Now()

	n.jwtMu.Lock()
	defer n.jwtMu.Unlock()

	if !forceRefresh && n.cachedJWT != "" && n.isFresh(n.jwtIssuedAt, now) {
		return n.cachedJWT, nil
	}

	var prevIssuedAt time.Time
	if n.jwtStore != nil {
		shared, err := n.jwtStore.GetAPNsJWT(ctx)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return "", fmt.Errorf("read shared apns jwt: %w", err)
		}
		if err == nil && shared != nil && shared.JWT != "" {
			prevIssuedAt = shared.IssuedAt
			if !forceRefresh && shared.JWT != n.invalidatedJWT && n.isFresh(shared.IssuedAt, now) {
				n.cachedJWT = shared.JWT
				n.jwtIssuedAt = shared.IssuedAt
				n.invalidatedJWT = ""
				return shared.JWT, nil
			}
		}
	}

	header := struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{
		Alg: "ES256",
		Kid: n.keyID,
	}
	claims := struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}{
		Iss: n.teamID,
		Iat: now.Unix(),
	}
	tok, err := signES256JWT(n.privateKey, header, claims)
	if err != nil {
		return "", err
	}

	if n.jwtStore != nil {
		won, putErr := n.jwtStore.PutAPNsJWT(ctx, prevIssuedAt, &APNsJWTRecord{
			JWT:      tok,
			IssuedAt: now,
		})
		if putErr != nil {
			return "", fmt.Errorf("write shared apns jwt: %w", putErr)
		}
		if !won {
			winner, getErr := n.jwtStore.GetAPNsJWT(ctx)
			if getErr != nil {
				return "", fmt.Errorf("reread shared apns jwt winner: %w", getErr)
			}
			if winner == nil || winner.JWT == "" || winner.JWT == n.invalidatedJWT || !n.isFresh(winner.IssuedAt, now) {
				return "", errors.New("shared apns jwt winner unavailable or stale")
			}
			n.cachedJWT = winner.JWT
			n.jwtIssuedAt = winner.IssuedAt
			n.invalidatedJWT = ""
			return winner.JWT, nil
		}
	}

	n.cachedJWT = tok
	n.jwtIssuedAt = now
	n.invalidatedJWT = ""
	return tok, nil
}

func (n *APNsNotifier) invalidateJWT(sentJWT string, minAge time.Duration) {
	now := n.clock.Now()
	n.jwtMu.Lock()
	defer n.jwtMu.Unlock()
	if n.cachedJWT == "" || n.cachedJWT != sentJWT {
		return
	}
	if minAge > 0 && !now.Before(n.jwtIssuedAt) && now.Before(n.jwtIssuedAt.Add(minAge)) {
		return
	}
	n.cachedJWT = ""
	n.jwtIssuedAt = time.Time{}
	n.invalidatedJWT = sentJWT
}

func apnsCollapseID(requestID string) string {
	sum := sha256.Sum256([]byte("agent-access/v1/apns-collapse|" + requestID))
	return hex.EncodeToString(sum[:])
}

func sanitizeAPNsRequestError(err error, token string) error {
	if err == nil {
		return nil
	}
	var op string
	inner := err
	for {
		var urlErr *url.Error
		if !errors.As(inner, &urlErr) || urlErr.Err == nil {
			break
		}
		if op == "" {
			op = urlErr.Op
		}
		inner = urlErr.Err
	}
	msg := inner.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[redacted]")
	}
	if op != "" {
		return fmt.Errorf("apns %s request failed: %s", op, msg)
	}
	return fmt.Errorf("apns request failed: %s", msg)
}
