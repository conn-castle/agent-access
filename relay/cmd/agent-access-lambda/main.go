package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/apigatewaymanagementapi"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/conn-castle/agent-access/relay"
)

// SSMAPI defines the subset of AWS SSM Parameter Store client used for lazy
// Apple secret loading.
type SSMAPI interface {
	GetParameters(ctx context.Context, params *ssm.GetParametersInput, optFns ...func(*ssm.Options)) (*ssm.GetParametersOutput, error)
}

var _ SSMAPI = (*ssm.Client)(nil)

// lazySSMStore fetches SSM SecureString parameters on demand and caches only
// successful reads. Errors and missing parameters are NEVER cached so transient
// SSM failures recover automatically on the next invocation.
type lazySSMStore struct {
	client SSMAPI
	prefix string

	mu     sync.Mutex
	values map[string]string
}

func newLazySSMStore(client SSMAPI, prefix string) *lazySSMStore {
	prefix = strings.TrimRight(strings.TrimSpace(prefix), "/")
	if prefix == "" {
		prefix = "/agent-access/prod"
	}
	return &lazySSMStore{
		client: client,
		prefix: prefix,
		values: make(map[string]string),
	}
}

func (s *lazySSMStore) get(ctx context.Context, names ...string) (map[string]string, error) {
	result := make(map[string]string, len(names))
	var missing []string

	s.mu.Lock()
	for _, short := range names {
		full := s.prefix + "/" + strings.TrimLeft(short, "/")
		if v, ok := s.values[full]; ok {
			result[short] = v
		} else {
			missing = append(missing, full)
		}
	}
	s.mu.Unlock()

	if len(missing) == 0 {
		return result, nil
	}
	if s.client == nil {
		return nil, errors.New("ssm client is not configured")
	}

	out, err := s.client.GetParameters(ctx, &ssm.GetParametersInput{
		Names:          missing,
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.InvalidParameters) > 0 {
		return nil, fmt.Errorf("missing ssm parameters: %s", strings.Join(out.InvalidParameters, ", "))
	}

	fetched := make(map[string]string, len(out.Parameters))
	for _, p := range out.Parameters {
		name := aws.ToString(p.Name)
		val := strings.TrimSpace(aws.ToString(p.Value))
		if name != "" && val != "" {
			fetched[name] = val
		}
	}

	s.mu.Lock()
	for _, full := range missing {
		v, ok := fetched[full]
		if !ok {
			s.mu.Unlock()
			return nil, fmt.Errorf("empty ssm parameter %s", full)
		}
		s.values[full] = v
	}
	for _, short := range names {
		full := s.prefix + "/" + strings.TrimLeft(short, "/")
		result[short] = s.values[full]
	}
	s.mu.Unlock()
	return result, nil
}

func normalizePEM(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if !strings.Contains(trimmed, "\n") && strings.Contains(trimmed, `\n`) {
		trimmed = strings.ReplaceAll(trimmed, `\n`, "\n")
	}
	return []byte(trimmed)
}

type lazyAppleAuthVerifier struct {
	ssm      *lazySSMStore
	bundleID string

	mu       sync.Mutex
	verifier relay.AppleAuthVerifier
}

func (l *lazyAppleAuthVerifier) get(ctx context.Context) (relay.AppleAuthVerifier, error) {
	l.mu.Lock()
	v := l.verifier
	l.mu.Unlock()
	if v != nil {
		return v, nil
	}
	params, err := l.ssm.get(ctx, "apple-team-id", "siwa-key-id", "siwa-key-p8")
	if err != nil {
		return nil, fmt.Errorf("%w: load siwa secrets: %v", relay.ErrUpstreamApple, err)
	}
	built, err := relay.NewRealAppleAuthVerifier(relay.AppleAuthConfig{
		ClientID:      l.bundleID,
		TeamID:        params["apple-team-id"],
		KeyID:         params["siwa-key-id"],
		PrivateKeyPEM: normalizePEM(params["siwa-key-p8"]),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: init siwa verifier: %v", relay.ErrUpstreamApple, err)
	}
	l.mu.Lock()
	if l.verifier == nil {
		l.verifier = built
	}
	v = l.verifier
	l.mu.Unlock()
	return v, nil
}

func (l *lazyAppleAuthVerifier) VerifyIdentityToken(ctx context.Context, token string) (string, error) {
	v, err := l.get(ctx)
	if err != nil {
		return "", err
	}
	return v.VerifyIdentityToken(ctx, token)
}

func (l *lazyAppleAuthVerifier) RevokeAuthorizationCode(ctx context.Context, expectedAppleSubject, authorizationCode string) error {
	v, err := l.get(ctx)
	if err != nil {
		return err
	}
	return v.RevokeAuthorizationCode(ctx, expectedAppleSubject, authorizationCode)
}

type lazyAppStoreVerifier struct {
	ssm      *lazySSMStore
	bundleID string

	mu       sync.Mutex
	verifier relay.AppStoreVerifier
}

func (l *lazyAppStoreVerifier) get(ctx context.Context) (relay.AppStoreVerifier, error) {
	l.mu.Lock()
	v := l.verifier
	l.mu.Unlock()
	if v != nil {
		return v, nil
	}
	params, err := l.ssm.get(ctx, "appstore-issuer-id", "appstore-key-id", "appstore-key-p8")
	if err != nil {
		return nil, fmt.Errorf("%w: load appstore secrets: %v", relay.ErrUpstreamApple, err)
	}
	built, err := relay.NewRealAppStoreVerifier(relay.AppStoreConfig{
		BundleID:      l.bundleID,
		IssuerID:      params["appstore-issuer-id"],
		KeyID:         params["appstore-key-id"],
		PrivateKeyPEM: normalizePEM(params["appstore-key-p8"]),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: init appstore verifier: %v", relay.ErrUpstreamApple, err)
	}
	l.mu.Lock()
	if l.verifier == nil {
		l.verifier = built
	}
	v = l.verifier
	l.mu.Unlock()
	return v, nil
}

func (l *lazyAppStoreVerifier) VerifySignedTransaction(ctx context.Context, signedJWS string) (*relay.VerifiedTransaction, error) {
	v, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return v.VerifySignedTransaction(ctx, signedJWS)
}

func (l *lazyAppStoreVerifier) QueryLatestTransaction(ctx context.Context, originalTransactionID string) (*relay.VerifiedTransaction, error) {
	v, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return v.QueryLatestTransaction(ctx, originalTransactionID)
}

func (l *lazyAppStoreVerifier) VerifyNotificationV2(ctx context.Context, signedPayload string) (*relay.AppStoreNotification, error) {
	v, err := l.get(ctx)
	if err != nil {
		return nil, err
	}
	return v.VerifyNotificationV2(ctx, signedPayload)
}

type lazyAPNsNotifier struct {
	ssm        *lazySSMStore
	bundleID   string
	useSandbox bool
	store      relay.Store
	clock      relay.Clock
	logger     *slog.Logger

	mu       sync.Mutex
	notifier relay.Notifier
}

func (l *lazyAPNsNotifier) get(ctx context.Context) (relay.Notifier, error) {
	l.mu.Lock()
	n := l.notifier
	l.mu.Unlock()
	if n != nil {
		return n, nil
	}
	params, err := l.ssm.get(ctx, "apple-team-id", "apns-key-id", "apns-key-p8")
	if err != nil {
		return nil, err
	}
	built, err := relay.NewAPNsNotifier(relay.APNsConfig{
		Topic:         l.bundleID,
		TeamID:        params["apple-team-id"],
		KeyID:         params["apns-key-id"],
		PrivateKeyPEM: normalizePEM(params["apns-key-p8"]),
		UseSandbox:    l.useSandbox,
		Clock:         l.clock,
		Logger:        l.logger,
		JWTStore:      l.store,
		OnUnregistered: func(cbCtx context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64) {
			if clearErr := l.store.ClearDeviceAPNsToken(cbCtx, userID, deviceID, sentToken, apnsGen, apns410TimestampMs); clearErr != nil && l.logger != nil {
				l.logger.Warn("failed clearing unregistered apns token",
					slog.String("device_id", deviceID),
					slog.String("error", clearErr.Error()),
				)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.notifier == nil {
		l.notifier = built
	}
	n = l.notifier
	l.mu.Unlock()
	return n, nil
}

func (l *lazyAPNsNotifier) NotifyMobilePush(ctx context.Context, userID, requestID string, mobileDevices []*relay.StoredDevice) relay.MobilePushResult {
	n, err := l.get(ctx)
	if err != nil {
		if l.logger != nil {
			l.logger.Warn("apns lazy secret load failed",
				slog.String("event", "apns_error"),
				slog.String("error", err.Error()),
			)
		}
		return relay.MobilePushResult{TransientErr: len(mobileDevices)}
	}
	return n.NotifyMobilePush(ctx, userID, requestID, mobileDevices)
}

func (l *lazyAPNsNotifier) ClearNotifications(ctx context.Context, userID, requestID string, mobileDevices []*relay.StoredDevice) {
	n, err := l.get(ctx)
	if err != nil {
		if l.logger != nil {
			l.logger.Warn("apns lazy secret load failed during clear",
				slog.String("event", "apns_error"),
				slog.String("error", err.Error()),
			)
		}
		return
	}
	n.ClearNotifications(ctx, userID, requestID, mobileDevices)
}

// dispatcher routes HTTP API v2, WebSocket API, and Step Functions timer events
// into a single relay.Server instance.
type dispatcher struct {
	server *relay.Server
	clock  relay.Clock
	logger *slog.Logger
}

type eventProbe struct {
	Source         string `json:"source"`
	Version        string `json:"version"`
	RequestContext struct {
		RouteKey     string `json:"routeKey"`
		ConnectionID string `json:"connectionId"`
		HTTP         struct {
			Method string `json:"method"`
		} `json:"http"`
	} `json:"requestContext"`
}

func (d *dispatcher) Handle(ctx context.Context, raw json.RawMessage) (any, error) {
	var probe eventProbe
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("decode lambda event: %w", err)
	}

	switch {
	case probe.Source == "timer":
		return d.handleTimer(ctx, raw)
	case probe.RequestContext.ConnectionID != "":
		return d.handleWebSocket(ctx, raw)
	case probe.Version == "2.0" || probe.RequestContext.HTTP.Method != "":
		return d.handleHTTPv2(ctx, raw)
	default:
		return nil, errors.New("unsupported lambda event shape")
	}
}

func (d *dispatcher) handleTimer(ctx context.Context, raw json.RawMessage) (any, error) {
	var ev relay.TimerEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("decode timer event: %w", err)
	}
	evalTime := d.clock.Now()
	if strings.TrimSpace(ev.FireAt) != "" {
		if parsed, err := time.Parse(time.RFC3339, ev.FireAt); err == nil && parsed.After(evalTime) {
			evalTime = parsed.UTC()
		}
	}
	if err := d.server.EvaluateRequest(ctx, ev.RequestID, evalTime); err != nil {
		return nil, err
	}
	return map[string]string{"status": "ok"}, nil
}

func (d *dispatcher) handleWebSocket(ctx context.Context, raw json.RawMessage) (events.APIGatewayProxyResponse, error) {
	var req events.APIGatewayWebsocketProxyRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return events.APIGatewayProxyResponse{StatusCode: http.StatusBadRequest}, nil
	}
	connID := req.RequestContext.ConnectionID
	switch req.RequestContext.RouteKey {
	case "$connect":
		q := url.Values{}
		for k, v := range req.QueryStringParameters {
			q.Set(k, v)
		}
		for k, vs := range req.MultiValueQueryStringParameters {
			for _, v := range vs {
				q.Set(k, v)
			}
		}
		var authHeader string
		for k, v := range req.Headers {
			if strings.EqualFold(k, "authorization") {
				authHeader = v
				break
			}
		}
		var originHeader string
		for k, v := range req.Headers {
			if strings.EqualFold(k, "origin") {
				originHeader = v
				break
			}
		}
		status := d.server.HandleWSConnect(ctx, relay.WSConnectRequest{
			ConnID:       connID,
			Query:        q,
			AuthHeader:   authHeader,
			OriginHeader: originHeader,
		})
		return events.APIGatewayProxyResponse{StatusCode: status}, nil

	case "$default":
		var body []byte
		if req.IsBase64Encoded {
			decoded, err := base64.StdEncoding.DecodeString(req.Body)
			if err != nil {
				return events.APIGatewayProxyResponse{StatusCode: http.StatusBadRequest}, nil
			}
			body = decoded
		} else {
			body = []byte(req.Body)
		}
		status := d.server.HandleWSMessage(ctx, connID, body)
		return events.APIGatewayProxyResponse{StatusCode: status}, nil

	case "$disconnect":
		d.server.HandleWSDisconnect(ctx, connID)
		return events.APIGatewayProxyResponse{StatusCode: http.StatusOK}, nil

	default:
		return events.APIGatewayProxyResponse{StatusCode: http.StatusBadRequest}, nil
	}
}

func (d *dispatcher) handleHTTPv2(ctx context.Context, raw json.RawMessage) (events.APIGatewayV2HTTPResponse, error) {
	var req events.APIGatewayV2HTTPRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return events.APIGatewayV2HTTPResponse{StatusCode: http.StatusBadRequest}, nil
	}

	var bodyBytes []byte
	if req.Body != "" {
		if req.IsBase64Encoded {
			decoded, err := base64.StdEncoding.DecodeString(req.Body)
			if err != nil {
				return events.APIGatewayV2HTTPResponse{StatusCode: http.StatusBadRequest}, nil
			}
			bodyBytes = decoded
		} else {
			bodyBytes = []byte(req.Body)
		}
	}

	path := req.RawPath
	if path == "" {
		path = req.RequestContext.HTTP.Path
	}
	if path == "" {
		path = "/"
	}
	target := path
	if req.RawQueryString != "" {
		target += "?" + req.RawQueryString
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.RequestContext.HTTP.Method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		return events.APIGatewayV2HTTPResponse{StatusCode: http.StatusBadRequest}, nil
	}
	for k, v := range req.Headers {
		httpReq.Header.Add(k, v)
	}
	if len(req.Cookies) > 0 && httpReq.Header.Get("Cookie") == "" {
		httpReq.Header.Set("Cookie", strings.Join(req.Cookies, "; "))
	}
	if req.RequestContext.DomainName != "" {
		httpReq.Host = req.RequestContext.DomainName
	}

	rec := httptest.NewRecorder()
	d.server.Handler().ServeHTTP(rec, httpReq)

	headers := make(map[string]string, len(rec.Header()))
	for k, vals := range rec.Header() {
		if len(vals) > 0 {
			headers[k] = strings.Join(vals, ", ")
		}
	}

	respBody := rec.Body.Bytes()
	ct := strings.ToLower(rec.Header().Get("Content-Type"))
	isBinary := len(respBody) > 0 &&
		(strings.HasPrefix(ct, "application/x-protobuf") || strings.HasPrefix(ct, "application/octet-stream"))

	resp := events.APIGatewayV2HTTPResponse{
		StatusCode: rec.Code,
		Headers:    headers,
	}
	if isBinary {
		resp.Body = base64.StdEncoding.EncodeToString(respBody)
		resp.IsBase64Encoded = true
	} else {
		resp.Body = string(respBody)
	}
	return resp, nil
}

func buildLambdaDispatcher(ctx context.Context, lookupEnv func(string) string, logger *slog.Logger) (*dispatcher, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	tableName := strings.TrimSpace(lookupEnv("RELAY_DYNAMODB_TABLE"))
	blobBucket := strings.TrimSpace(lookupEnv("RELAY_BLOB_BUCKET"))
	wsEndpoint := strings.TrimSpace(lookupEnv("RELAY_WS_ENDPOINT"))
	timerARN := strings.TrimSpace(lookupEnv("RELAY_TIMER_STATE_MACHINE_ARN"))
	bundleID := strings.TrimSpace(lookupEnv("APPLE_BUNDLE_ID"))

	var missing []string
	for _, kv := range []struct{ k, v string }{
		{"RELAY_DYNAMODB_TABLE", tableName},
		{"RELAY_BLOB_BUCKET", blobBucket},
		{"RELAY_WS_ENDPOINT", wsEndpoint},
		{"RELAY_TIMER_STATE_MACHINE_ARN", timerARN},
		{"APPLE_BUNDLE_ID", bundleID},
	} {
		if kv.v == "" {
			missing = append(missing, kv.k)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required lambda environment variables: %s", strings.Join(missing, ", "))
	}

	apnsUseSandbox := false
	if raw := strings.TrimSpace(lookupEnv("APNS_USE_SANDBOX")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid APNS_USE_SANDBOX: %w", err)
		}
		apnsUseSandbox = v
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	store, err := relay.NewDynamoDBStore(dynamodb.NewFromConfig(awsCfg), tableName)
	if err != nil {
		return nil, err
	}
	blobStore, err := relay.NewS3BlobStore(s3.NewFromConfig(awsCfg), blobBucket)
	if err != nil {
		return nil, err
	}
	wsClient := apigatewaymanagementapi.NewFromConfig(awsCfg, func(o *apigatewaymanagementapi.Options) {
		o.BaseEndpoint = aws.String(wsEndpoint)
	})
	gw, err := relay.NewAPIGatewaySocketGateway(wsClient)
	if err != nil {
		return nil, err
	}
	timerScheduler, err := relay.NewSFNTimerScheduler(sfn.NewFromConfig(awsCfg), timerARN)
	if err != nil {
		return nil, err
	}

	ssmStore := newLazySSMStore(ssm.NewFromConfig(awsCfg), lookupEnv("SSM_PARAM_PREFIX"))
	clock := relay.RealClock{}

	cfg := relay.DefaultConfig()
	cfg.EnableDevAuth = false
	cfg.RequireSealedReader = true
	if productID := strings.TrimSpace(lookupEnv("APPLE_PRODUCT_ID")); productID != "" {
		cfg.ExpectedProductID = productID
	}
	cfg.ReleaseRevision = strings.TrimSpace(lookupEnv("RELEASE_REVISION"))
	cfg.MinCLIVersion = strings.TrimSpace(lookupEnv("MIN_CLI_VERSION"))
	cfg.LatestCLIVersion = strings.TrimSpace(lookupEnv("LATEST_CLI_VERSION"))
	if relURL := strings.TrimSpace(lookupEnv("CLI_RELEASES_LATEST_URL")); relURL != "" {
		cfg.CLIReleasesLatestURL = relURL
	} else {
		cfg.CLIReleasesLatestURL = relay.DefaultCLIReleasesLatestURL
	}
	cfg.Gateway = gw
	cfg.BlobStore = blobStore
	cfg.TimerScheduler = timerScheduler
	cfg.AppleAuthVerifier = &lazyAppleAuthVerifier{ssm: ssmStore, bundleID: bundleID}
	cfg.AppStoreVerifier = &lazyAppStoreVerifier{ssm: ssmStore, bundleID: bundleID}

	notifier := &lazyAPNsNotifier{
		ssm:        ssmStore,
		bundleID:   bundleID,
		useSandbox: apnsUseSandbox,
		store:      store,
		clock:      clock,
		logger:     logger,
	}

	srv := relay.NewServer(store, clock, notifier, logger, cfg)
	return &dispatcher{
		server: srv,
		clock:  clock,
		logger: logger,
	}, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	d, err := buildLambdaDispatcher(context.Background(), os.Getenv, logger)
	if err != nil {
		logger.Error("lambda startup failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	lambda.Start(d.Handle)
}
