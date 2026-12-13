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
	defaultAPNsTokenTTL    = 45 * time.Minute
	minAPNsTokenTTL        = 20 * time.Minute
	maxAPNsTokenTTL        = 60 * time.Minute
	apnsRequestTimeout     = 10 * time.Second
	maxTrackedPushRequests = 10000
	trackedPushTTL         = 24 * time.Hour
)

var (
	apnsAlertPayloadBytes = []byte(`{"aps":{"alert":{"title":"Agent Access","body":"An AI agent is waiting for authentication."},"sound":"default","interruption-level":"time-sensitive","thread-id":"auth-requests"}}`)
	apnsClearPayloadBytes = []byte(`{"aps":{"content-available":1}}`)
)

// APNsConfig configures the persistent HTTP/2 APNs notifier.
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
	OnUnregistered   func(ctx context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64)
}

type apnsTarget struct {
	userID   string
	deviceID string
	token    string
	apnsGen  uint64
}

type trackedPushEntry struct {
	recordedAt time.Time
	targets    []apnsTarget
}

// APNsNotifier implements relay.Notifier over a persistent HTTP/2 connection
// to Apple Push Notification service.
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
	onUnregistered func(ctx context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64)

	jwtMu       sync.Mutex
	cachedJWT   string
	jwtIssuedAt time.Time

	targetsMu sync.Mutex
	targets   map[string]trackedPushEntry
}

var _ Notifier = (*APNsNotifier)(nil)

// NewAPNsNotifier constructs a persistent HTTP/2 APNs notifier.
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
		onUnregistered: cfg.OnUnregistered,
		targets:        make(map[string]trackedPushEntry),
	}, nil
}

// NotifyMac is a no-op for APNs (macOS devices receive requests over relay polling/WebSocket).
func (n *APNsNotifier) NotifyMac(userID, requestID string, macDeviceIDs []string) {
	n.logger.Debug("apns mac notification skipped",
		slog.String("user_id", userID),
		slog.String("collapse_id", apnsCollapseID(requestID)),
		slog.Int("mac_count", len(macDeviceIDs)),
	)
}

// NotifyMobilePush sends generic Time-Sensitive APNs alert notifications to
// registered iOS/iPadOS devices with zero request/host/command/URL metadata.
func (n *APNsNotifier) NotifyMobilePush(userID, requestID string, mobileDevices []*StoredDevice) {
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
	if len(targets) == 0 {
		n.logger.Info("apns push skipped; no mobile tokens",
			slog.String("event", "apns_skipped"),
			slog.String("user_id", userID),
			slog.String("collapse_id", apnsCollapseID(requestID)),
			slog.Int("mobile_count", len(mobileDevices)),
		)
		return
	}

	n.recordTargets(requestID, targets)

	collapseID := apnsCollapseID(requestID)
	for _, target := range targets {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), apnsRequestTimeout)
		err := n.sendPush(ctx, target, "alert", "10", collapseID, apnsAlertPayloadBytes)
		cancel()
		durationMs := time.Since(start).Milliseconds()
		if err != nil {
			n.logger.Warn("apns push failed",
				slog.String("event", "apns_error"),
				slog.String("user_id", userID),
				slog.String("collapse_id", collapseID),
				slog.String("device_id", target.deviceID),
				slog.Int64("duration_ms", durationMs),
				slog.String("error", err.Error()),
			)
		} else {
			n.logger.Info("apns push sent",
				slog.String("event", "apns_sent"),
				slog.String("user_id", userID),
				slog.String("collapse_id", collapseID),
				slog.String("device_id", target.deviceID),
				slog.Int64("duration_ms", durationMs),
			)
		}
	}
}

// ClearNotifications sends a silent background collapse notification for any
// targets previously pushed for requestID.
func (n *APNsNotifier) ClearNotifications(userID, requestID string) {
	targets := n.popTargets(requestID)
	if len(targets) == 0 {
		return
	}

	collapseID := apnsCollapseID(requestID)
	for _, target := range targets {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), apnsRequestTimeout)
		err := n.sendPush(ctx, target, "background", "5", collapseID, apnsClearPayloadBytes)
		cancel()
		durationMs := time.Since(start).Milliseconds()
		if err != nil {
			n.logger.Warn("apns clear notification failed",
				slog.String("event", "apns_error"),
				slog.String("user_id", userID),
				slog.String("collapse_id", collapseID),
				slog.String("device_id", target.deviceID),
				slog.Int64("duration_ms", durationMs),
				slog.String("error", err.Error()),
			)
		} else {
			n.logger.Info("apns clear notification sent",
				slog.String("event", "apns_clear_sent"),
				slog.String("user_id", userID),
				slog.String("collapse_id", collapseID),
				slog.String("device_id", target.deviceID),
				slog.Int64("duration_ms", durationMs),
			)
		}
	}
}

func (n *APNsNotifier) sendPush(
	ctx context.Context,
	target apnsTarget,
	pushType string,
	priority string,
	collapseID string,
	payload []byte,
) error {
	if strings.ContainsAny(target.token, "/?# \t\r\n") {
		n.logger.Warn("apns invalid device token format",
			slog.String("event", "apns_error"),
			slog.String("reason", "invalid_token_format"),
			slog.String("device_id", target.deviceID),
		)
		return errors.New("invalid apns device token format")
	}

	reqURL := n.endpoint + "/3/device/" + url.PathEscape(target.token)
	for attempt := 0; attempt < 2; attempt++ {
		jwtToken, err := n.providerJWT()
		if err != nil {
			return err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
		if err != nil {
			return sanitizeAPNsRequestError(err, target.token)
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
			return sanitizeAPNsRequestError(err, target.token)
		}
		body, readErr := readBoundedBody(resp.Body, maxAppleHTTPBodyBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			return sanitizeAPNsRequestError(readErr, target.token)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		var apnsErr struct {
			Reason    string `json:"reason"`
			Timestamp int64  `json:"timestamp"`
		}
		_ = json.Unmarshal(body, &apnsErr)
		reason := strings.TrimSpace(apnsErr.Reason)

		switch {
		case resp.StatusCode == http.StatusGone:
			if n.onUnregistered != nil {
				n.onUnregistered(ctx, target.userID, target.deviceID, target.token, target.apnsGen, apnsErr.Timestamp)
			}
		case resp.StatusCode == http.StatusBadRequest && reason == "BadDeviceToken":
			n.logger.Warn("apns rejected device token",
				slog.String("event", "apns_error"),
				slog.String("reason", "bad_device_token"),
				slog.Int("status", resp.StatusCode),
				slog.String("device_id", target.deviceID),
			)
		case resp.StatusCode == http.StatusForbidden && reason == "ExpiredProviderToken":
			n.invalidateJWT(jwtToken, 0)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
		case resp.StatusCode == http.StatusForbidden && reason == "InvalidProviderToken":
			n.invalidateJWT(jwtToken, minAPNsTokenTTL)
		}

		if reason != "" {
			return errors.New("apns status " + http.StatusText(resp.StatusCode) + ": " + reason)
		}
		return errors.New("apns status " + http.StatusText(resp.StatusCode))
	}
	return errors.New("apns send failed")
}

func (n *APNsNotifier) providerJWT() (string, error) {
	now := n.clock.Now()

	n.jwtMu.Lock()
	defer n.jwtMu.Unlock()

	if n.cachedJWT != "" && !now.Before(n.jwtIssuedAt) && now.Before(n.jwtIssuedAt.Add(n.tokenTTL)) {
		return n.cachedJWT, nil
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
	n.cachedJWT = tok
	n.jwtIssuedAt = now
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
}

func (n *APNsNotifier) recordTargets(requestID string, targets []apnsTarget) {
	now := n.clock.Now()
	copied := append([]apnsTarget(nil), targets...)

	n.targetsMu.Lock()
	defer n.targetsMu.Unlock()

	for reqID, entry := range n.targets {
		if now.Sub(entry.recordedAt) > trackedPushTTL {
			delete(n.targets, reqID)
		}
	}
	if len(n.targets) >= maxTrackedPushRequests {
		for reqID := range n.targets {
			delete(n.targets, reqID)
			if len(n.targets) < maxTrackedPushRequests {
				break
			}
		}
	}
	n.targets[requestID] = trackedPushEntry{
		recordedAt: now,
		targets:    copied,
	}
}

func (n *APNsNotifier) popTargets(requestID string) []apnsTarget {
	n.targetsMu.Lock()
	defer n.targetsMu.Unlock()

	entry, ok := n.targets[requestID]
	if !ok {
		return nil
	}
	delete(n.targets, requestID)
	return entry.targets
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
