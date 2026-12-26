package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

type recordedAPNsRequest struct {
	protoMajor int
	path       string
	authHeader string
	topic      string
	pushType   string
	priority   string
	collapseID string
	body       string
}

func testTLSConfigForServer(t *testing.T, ts *httptest.Server) *tls.Config {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	return &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}
}

func TestAPNsNotifier_HTTP2_JWTCaching_Payload_And_Clear(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	esKey, esPEM := generateTestES256PEM(t)

	var mu sync.Mutex
	var reqs []recordedAPNsRequest

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		reqs = append(reqs, recordedAPNsRequest{
			protoMajor: r.ProtoMajor,
			path:       r.URL.Path,
			authHeader: r.Header.Get("authorization"),
			topic:      r.Header.Get("apns-topic"),
			pushType:   r.Header.Get("apns-push-type"),
			priority:   r.Header.Get("apns-priority"),
			collapseID: r.Header.Get("apns-collapse-id"),
			body:       string(body),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	notifier, err := NewAPNsNotifier(APNsConfig{
		Topic:            "com.conncastle.agentaccess",
		TeamID:           "TEAM123456",
		KeyID:            "APNSKEY123",
		PrivateKeyPEM:    esPEM,
		EndpointOverride: ts.URL,
		TLSClientConfig:  testTLSConfigForServer(t, ts),
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier: %v", err)
	}

	devs := []*StoredDevice{
		{
			ID:        "dev-ios-1",
			UserID:    "user-1",
			Name:      "iPhone",
			Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
			APNSToken: "abcdef0123456789",
		},
		{
			ID:        "dev-ios-notok",
			UserID:    "user-1",
			Name:      "iPad",
			Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IPADOS,
			APNSToken: "",
		},
	}

	// 1. First push + second push within 40m must reuse cached JWT.
	res1 := notifier.NotifyMobilePush(context.Background(), "user-1", "req-secret-host-cmd", devs)
	if len(res1.Sent) != 1 || len(res1.TransientErr) != 0 || len(res1.PermanentErr) != 0 {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	clk.Advance(39 * time.Minute)
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-other", devs)

	// 2. Advance past 40m -> must rotate JWT.
	clk.Advance(1 * time.Minute)
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-rotated", devs)

	// 3. ClearNotifications sends silent background collapse for req-secret-host-cmd.
	notifier.ClearNotifications(context.Background(), "user-1", "req-secret-host-cmd", devs)

	mu.Lock()
	got := append([]recordedAPNsRequest(nil), reqs...)
	mu.Unlock()

	if len(got) != 4 {
		t.Fatalf("expected 4 APNs requests, got %d", len(got))
	}

	for i, r := range got {
		if r.protoMajor != 2 {
			t.Fatalf("request %d expected HTTP/2, got HTTP/%d", i, r.protoMajor)
		}
		if r.path != "/3/device/abcdef0123456789" {
			t.Fatalf("request %d unexpected path %q", i, r.path)
		}
		if r.topic != "com.conncastle.agentaccess" {
			t.Fatalf("request %d unexpected apns-topic %q", i, r.topic)
		}
		if !strings.HasPrefix(r.authHeader, "bearer ") {
			t.Fatalf("request %d missing bearer auth header", i)
		}
		jwtTok := strings.TrimPrefix(r.authHeader, "bearer ")
		hdr, claims := verifyES256JWT(t, &esKey.PublicKey, jwtTok)
		if hdr["alg"] != "ES256" || hdr["kid"] != "APNSKEY123" {
			t.Fatalf("request %d unexpected JWT header: %+v", i, hdr)
		}
		if claims["iss"] != "TEAM123456" {
			t.Fatalf("request %d unexpected JWT iss: %+v", i, claims)
		}
	}

	// Verify JWT caching vs rotation.
	if got[0].authHeader != got[1].authHeader {
		t.Fatalf("expected identical cached JWT within 45m TTL")
	}
	if got[1].authHeader == got[2].authHeader {
		t.Fatalf("expected new rotated JWT after 45m TTL")
	}

	// Verify generic Time-Sensitive alert payload, hashed collapse-id, and zero leaked metadata.
	sum := sha256.Sum256([]byte("agent-access/v1/apns-collapse|req-secret-host-cmd"))
	wantCollapseID := hex.EncodeToString(sum[:])

	r0 := got[0]
	if r0.pushType != "alert" || r0.priority != "10" || r0.collapseID != wantCollapseID {
		t.Fatalf("unexpected alert headers: %+v (want collapseID=%s)", r0, wantCollapseID)
	}
	if strings.Contains(r0.collapseID, "req-secret-host-cmd") {
		t.Fatalf("apns-collapse-id leaked raw requestID: %s", r0.collapseID)
	}
	if strings.Contains(r0.body, "user-1") || strings.Contains(r0.body, "req-secret-host-cmd") || strings.Contains(r0.body, "dev-ios-1") {
		t.Fatalf("APNs payload leaked metadata: %s", r0.body)
	}
	var payload struct {
		APS struct {
			Alert struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			} `json:"alert"`
			Sound             string `json:"sound"`
			InterruptionLevel string `json:"interruption-level"`
			ThreadID          string `json:"thread-id"`
		} `json:"aps"`
		CollapseID string `json:"collapse_id"`
	}
	if err := json.Unmarshal([]byte(r0.body), &payload); err != nil {
		t.Fatalf("decode alert payload: %v", err)
	}
	if payload.APS.Alert.Title != "Agent Access" ||
		payload.APS.Alert.Body != "An AI agent is waiting for authentication." ||
		payload.APS.Sound != "default" ||
		payload.APS.InterruptionLevel != "time-sensitive" ||
		payload.APS.ThreadID != "auth-requests" ||
		payload.CollapseID != wantCollapseID {
		t.Fatalf("unexpected alert payload: %+v", payload)
	}

	// Verify ClearNotifications silent background collapse uses hashed collapse-id.
	rClear := got[3]
	if rClear.pushType != "background" || rClear.priority != "5" || rClear.collapseID != wantCollapseID {
		t.Fatalf("unexpected clear headers: %+v (want collapseID=%s)", rClear, wantCollapseID)
	}
	if rClear.body != `{"aps":{"content-available":1},"collapse_id":"`+wantCollapseID+`"}` {
		t.Fatalf("unexpected clear payload: %s", rClear.body)
	}
}

func TestAPNsNotifier_410_PassesSentToken_And_400_BadDeviceToken_LogsWithoutDeleting(t *testing.T) {
	_, esPEM := generateTestES256PEM(t)

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/3/device/gone-token-secret":
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"reason":"Unregistered","timestamp":1700000000000}`))
		case "/3/device/gone-token-notimestamp":
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"reason":"Unregistered"}`))
		case "/3/device/bad-token-secret":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"reason":"BadDeviceToken"}`))
		case "/3/device/other-400":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"reason":"PayloadTooLarge"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	type unregEvent struct {
		userID      string
		deviceID    string
		sentToken   string
		apnsGen     uint64
		timestampMs int64
	}
	var mu sync.Mutex
	var unregistered []unregEvent

	notifier, err := NewAPNsNotifier(APNsConfig{
		Topic:            "com.conncastle.agentaccess",
		TeamID:           "TEAM123456",
		KeyID:            "APNSKEY123",
		PrivateKeyPEM:    esPEM,
		EndpointOverride: ts.URL,
		Logger:           logger,
		TLSClientConfig:  testTLSConfigForServer(t, ts),
		OnUnregistered: func(_ context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64) {
			mu.Lock()
			unregistered = append(unregistered, unregEvent{
				userID:      userID,
				deviceID:    deviceID,
				sentToken:   sentToken,
				apnsGen:     apnsGen,
				timestampMs: apns410TimestampMs,
			})
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier: %v", err)
	}

	const rawReqID = "req-raw-sensitive-id"
	res := notifier.NotifyMobilePush(context.Background(), "user-1", rawReqID, []*StoredDevice{
		{ID: "dev-gone", APNSToken: "gone-token-secret", APNsGeneration: 42},
		{ID: "dev-gone-no-ts", APNSToken: "gone-token-notimestamp", APNsGeneration: 7},
		{ID: "dev-bad", APNSToken: "bad-token-secret"},
		{ID: "dev-other", APNSToken: "other-400"},
		{ID: "dev-ok", APNSToken: "ok-token"},
	})
	if len(res.Sent) != 1 || len(res.PermanentErr) != 3 || len(res.TransientErr) != 1 {
		t.Fatalf("unexpected MobilePushResult: %+v", res)
	}

	mu.Lock()
	got := append([]unregEvent(nil), unregistered...)
	mu.Unlock()

	if len(got) != 2 {
		t.Fatalf("expected 2 unregistered events, got %+v", got)
	}
	seenGone := make(map[unregEvent]bool)
	for _, ev := range got {
		seenGone[ev] = true
	}
	want1 := unregEvent{userID: "user-1", deviceID: "dev-gone", sentToken: "gone-token-secret", apnsGen: 42, timestampMs: 1700000000000}
	want2 := unregEvent{userID: "user-1", deviceID: "dev-gone-no-ts", sentToken: "gone-token-notimestamp", apnsGen: 7, timestampMs: 0}
	if !seenGone[want1] || !seenGone[want2] {
		t.Fatalf("unexpected unregistered events: %+v", got)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"event":"apns_error"`) {
		t.Fatalf("expected event=apns_error in logs, got: %s", logs)
	}
	if !strings.Contains(logs, `"reason":"bad_device_token"`) {
		t.Fatalf("expected reason=bad_device_token in logs, got: %s", logs)
	}
	for _, secret := range []string{rawReqID, "gone-token-secret", "gone-token-notimestamp", "bad-token-secret", "other-400", "ok-token"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("logs leaked sensitive value %q: %s", secret, logs)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestAPNsNotifier_SanitizesTransportErrorLogs(t *testing.T) {
	_, esPEM := generateTestES256PEM(t)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, &url.Error{
				Op:  "Post",
				URL: r.URL.String(),
				Err: errors.New("dial tcp: connection refused"),
			}
		}),
	}

	notifier, err := NewAPNsNotifier(APNsConfig{
		Topic:         "com.conncastle.agentaccess",
		TeamID:        "TEAM123456",
		KeyID:         "APNSKEY123",
		PrivateKeyPEM: esPEM,
		Logger:        logger,
		HTTPClient:    client,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier: %v", err)
	}

	const rawReqID = "req-secret-transport-id"
	const secretToken = "deadbeefcafebabe0123456789"
	devs := []*StoredDevice{{ID: "dev-1", APNSToken: secretToken}}
	notifier.NotifyMobilePush(context.Background(), "user-1", rawReqID, devs)
	notifier.ClearNotifications(context.Background(), "user-1", rawReqID, devs)

	logs := logBuf.String()
	if !strings.Contains(logs, `"event":"apns_error"`) {
		t.Fatalf("expected event=apns_error in logs, got: %s", logs)
	}
	if !strings.Contains(logs, "connection refused") {
		t.Fatalf("expected inner error reason in logs, got: %s", logs)
	}
	if strings.Contains(logs, secretToken) || strings.Contains(logs, "/3/device/") || strings.Contains(logs, rawReqID) {
		t.Fatalf("logs leaked URL, device token, or raw requestID: %s", logs)
	}
}

func TestAPNsNotifier_403_InvalidProviderToken_RotationGuard(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	_, esPEM := generateTestES256PEM(t)

	var mu sync.Mutex
	var authHeaders []string
	var statusCode int = http.StatusForbidden

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("authorization"))
		code := statusCode
		mu.Unlock()
		w.WriteHeader(code)
		if code == http.StatusForbidden {
			_, _ = w.Write([]byte(`{"reason":"InvalidProviderToken"}`))
		}
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	notifier, err := NewAPNsNotifier(APNsConfig{
		Topic:            "com.conncastle.agentaccess",
		TeamID:           "TEAM123456",
		KeyID:            "APNSKEY123",
		PrivateKeyPEM:    esPEM,
		EndpointOverride: ts.URL,
		TLSClientConfig:  testTLSConfigForServer(t, ts),
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier: %v", err)
	}

	devs := []*StoredDevice{{ID: "dev-1", APNSToken: "token-1"}}

	// 1. At t=0, 403 InvalidProviderToken must NOT invalidate JWT (too fresh).
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-1", devs)
	clk.Advance(10 * time.Minute)
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-2", devs)

	// 2. At t=21m (> 20m), 403 InvalidProviderToken invalidates cached JWT so next push rotates.
	clk.Advance(11 * time.Minute)
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-3", devs)

	mu.Lock()
	statusCode = http.StatusOK
	mu.Unlock()

	notifier.NotifyMobilePush(context.Background(), "user-1", "req-4", devs)

	mu.Lock()
	got := append([]string(nil), authHeaders...)
	mu.Unlock()

	if len(got) != 4 {
		t.Fatalf("expected 4 requests, got %d", len(got))
	}
	if got[0] != got[1] || got[1] != got[2] {
		t.Fatalf("expected JWT NOT to rotate on 403 InvalidProviderToken before 20m")
	}
	if got[2] == got[3] {
		t.Fatalf("expected JWT to rotate after 403 InvalidProviderToken when > 20m old")
	}
}

func TestAPNsNotifier_TokenTTLClamping(t *testing.T) {
	_, esPEM := generateTestES256PEM(t)

	low, err := NewAPNsNotifier(APNsConfig{
		Topic:         "com.conncastle.agentaccess",
		TeamID:        "TEAM123456",
		KeyID:         "APNSKEY123",
		PrivateKeyPEM: esPEM,
		TokenTTL:      5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier low: %v", err)
	}
	if low.tokenTTL != 20*time.Minute {
		t.Fatalf("expected TokenTTL clamped to 20m, got %v", low.tokenTTL)
	}

	high, err := NewAPNsNotifier(APNsConfig{
		Topic:         "com.conncastle.agentaccess",
		TeamID:        "TEAM123456",
		KeyID:         "APNSKEY123",
		PrivateKeyPEM: esPEM,
		TokenTTL:      90 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier high: %v", err)
	}
	if high.tokenTTL != 60*time.Minute {
		t.Fatalf("expected TokenTTL clamped to 60m, got %v", high.tokenTTL)
	}
}

func TestAPNsNotifier_RetriesExpiredProviderTokenTransientTransportErrorAndClockStepBack(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)}
	_, esPEM := generateTestES256PEM(t)

	// 1. 403 ExpiredProviderToken immediately rotates JWT and retries once to succeed.
	var mu sync.Mutex
	var authHeaders []string
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("authorization"))
		attempt := len(authHeaders)
		mu.Unlock()
		if attempt == 1 {
			clk.Advance(time.Second) // Ensure rotated JWT gets a distinct iat.
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"reason":"ExpiredProviderToken"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	notifier, err := NewAPNsNotifier(APNsConfig{
		Topic:            "com.conncastle.agentaccess",
		TeamID:           "TEAM123456",
		KeyID:            "APNSKEY123",
		PrivateKeyPEM:    esPEM,
		EndpointOverride: ts.URL,
		TLSClientConfig:  testTLSConfigForServer(t, ts),
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier: %v", err)
	}

	devs := []*StoredDevice{{ID: "dev-1", APNSToken: "token-retry"}}
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-expired-jwt", devs)

	mu.Lock()
	gotHeaders := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(gotHeaders) != 2 {
		t.Fatalf("expected single push to retry once on 403 ExpiredProviderToken, got %d requests", len(gotHeaders))
	}
	if gotHeaders[0] == gotHeaders[1] {
		t.Fatal("expected rotated JWT on ExpiredProviderToken retry")
	}

	// 2. Backward NTP clock jump forces fresh JWT instead of reusing future-dated iat.
	clk.Advance(-5 * time.Minute)
	notifier.NotifyMobilePush(context.Background(), "user-1", "req-clock-back", devs)
	mu.Lock()
	gotAfterClockBack := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(gotAfterClockBack) != 3 {
		t.Fatalf("expected 3 total requests, got %d", len(gotAfterClockBack))
	}
	if gotAfterClockBack[2] == gotAfterClockBack[1] {
		t.Fatal("expected backward clock jump to mint fresh JWT")
	}

	// 3. Transient transport error (e.g. stale HTTP/2 EOF) retries once and reuses cached JWT (no forced refresh).
	var rtMu sync.Mutex
	var rtAuths []string
	rtStore := NewMemoryStore()
	rtClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rtMu.Lock()
			rtAuths = append(rtAuths, r.Header.Get("authorization"))
			attempt := len(rtAuths)
			rtMu.Unlock()
			if attempt == 1 {
				return nil, io.ErrUnexpectedEOF
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	rtNotifier, err := NewAPNsNotifier(APNsConfig{
		Topic:         "com.conncastle.agentaccess",
		TeamID:        "TEAM123456",
		KeyID:         "APNSKEY123",
		PrivateKeyPEM: esPEM,
		HTTPClient:    rtClient,
		Clock:         clk,
		JWTStore:      rtStore,
	})
	if err != nil {
		t.Fatalf("NewAPNsNotifier rt: %v", err)
	}
	rtNotifier.NotifyMobilePush(context.Background(), "user-1", "req-eof-retry", devs)
	if len(rtAuths) != 2 {
		t.Fatalf("expected 2 transport attempts (1 transient EOF + 1 successful retry), got %d", len(rtAuths))
	}
	if rtAuths[0] != rtAuths[1] {
		t.Fatalf("expected transport retry to reuse cached JWT, got %q then %q", rtAuths[0], rtAuths[1])
	}
}

func TestAPNsNotifier_SharedJWTStoreAdoptionAndAgeCheck(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	_, esPEM := generateTestES256PEM(t)
	store := NewMemoryStore()

	var mu sync.Mutex
	var authHeaders []string
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	makeNotifier := func() *APNsNotifier {
		n, err := NewAPNsNotifier(APNsConfig{
			Topic:            "com.conncastle.agentaccess",
			TeamID:           "TEAM123456",
			KeyID:            "APNSKEY123",
			PrivateKeyPEM:    esPEM,
			EndpointOverride: ts.URL,
			TLSClientConfig:  testTLSConfigForServer(t, ts),
			Clock:            clk,
			JWTStore:         store,
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	devs := []*StoredDevice{{ID: "dev-1", APNSToken: "token-shared"}}
	// Cold instance A mints JWT and persists it into shared store.
	nA := makeNotifier()
	nA.NotifyMobilePush(context.Background(), "user-1", "req-1", devs)

	// Cold instance B starts 10m later and adopts A's JWT from shared store (no second mint).
	clk.Advance(10 * time.Minute)
	nB := makeNotifier()
	nB.NotifyMobilePush(context.Background(), "user-1", "req-2", devs)

	// Advance past 40m explicit age limit -> cold instance C rejects stale shared JWT and rotates!
	clk.Advance(30 * time.Minute)
	nC := makeNotifier()
	nC.NotifyMobilePush(context.Background(), "user-1", "req-3", devs)

	mu.Lock()
	got := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("expected 3 pushes, got %d", len(got))
	}
	if got[0] != got[1] {
		t.Fatal("expected cold instance B to adopt shared JWT from instance A")
	}
	if got[1] == got[2] {
		t.Fatal("expected instance C to rotate JWT once shared token reached 40m age")
	}
}

func TestAPNsNotifier_InvalidProviderTokenRotatesSharedCacheAfterMinAge(t *testing.T) {
	clk := &testClock{now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	_, esPEM := generateTestES256PEM(t)
	store := NewMemoryStore()

	var mu sync.Mutex
	var authHeaders []string
	rejectFirstToken := ""
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("authorization")
		mu.Lock()
		authHeaders = append(authHeaders, auth)
		reject := rejectFirstToken
		mu.Unlock()
		if reject != "" && auth == reject {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"reason":"InvalidProviderToken"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	makeNotifier := func() *APNsNotifier {
		n, err := NewAPNsNotifier(APNsConfig{
			Topic:            "com.conncastle.agentaccess",
			TeamID:           "TEAM123456",
			KeyID:            "APNSKEY123",
			PrivateKeyPEM:    esPEM,
			EndpointOverride: ts.URL,
			TLSClientConfig:  testTLSConfigForServer(t, ts),
			Clock:            clk,
			JWTStore:         store,
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	devs := []*StoredDevice{{ID: "dev-1", APNSToken: "token-invalid-shared"}}
	n := makeNotifier()
	// 1. Initial push mints and stores T1 in shared cache.
	res1 := n.NotifyMobilePush(context.Background(), "user-1", "req-1", devs)
	if len(res1.Sent) != 1 {
		t.Fatalf("expected initial send to succeed, got %+v", res1)
	}
	mu.Lock()
	rejectFirstToken = authHeaders[0]
	mu.Unlock()

	// 2. Before 20m minAPNsTokenTTL, InvalidProviderToken does NOT rotate T1 (protects against TooManyProviderTokenUpdates).
	clk.Advance(10 * time.Minute)
	res2 := n.NotifyMobilePush(context.Background(), "user-1", "req-2", devs)
	if len(res2.TransientErr) != 1 {
		t.Fatalf("expected InvalidProviderToken transient error, got %+v", res2)
	}
	res3 := n.NotifyMobilePush(context.Background(), "user-1", "req-3", devs)
	if len(res3.TransientErr) != 1 {
		t.Fatalf("expected T1 still reused under 20m min age, got %+v", res3)
	}

	// 3. Past 20m minAPNsTokenTTL (still < 40m tokenTTL), InvalidProviderToken invalidates T1;
	// next push MUST NOT re-adopt rejected T1 from shared store and must conditionally replace it with T2!
	clk.Advance(11 * time.Minute) // total age 21m
	res4 := n.NotifyMobilePush(context.Background(), "user-1", "req-4", devs)
	if len(res4.TransientErr) != 1 {
		t.Fatalf("expected InvalidProviderToken at 21m, got %+v", res4)
	}
	res5 := n.NotifyMobilePush(context.Background(), "user-1", "req-5", devs)
	if len(res5.Sent) != 1 || len(res5.TransientErr) != 0 {
		t.Fatalf("expected next push after 21m InvalidProviderToken to rotate shared JWT and succeed, got %+v", res5)
	}

	// Cold instance B now adopts rotated T2 from shared store (never T1).
	nB := makeNotifier()
	res6 := nB.NotifyMobilePush(context.Background(), "user-1", "req-6", devs)
	if len(res6.Sent) != 1 {
		t.Fatalf("expected cold instance to adopt rotated shared T2, got %+v", res6)
	}

	mu.Lock()
	got := append([]string(nil), authHeaders...)
	mu.Unlock()
	if len(got) != 6 {
		t.Fatalf("expected 6 APNs attempts, got %d", len(got))
	}
	if got[0] != got[1] || got[1] != got[2] || got[2] != got[3] {
		t.Fatalf("expected T1 reused through age 21m rejection, got %v", got[:4])
	}
	if got[4] == got[0] {
		t.Fatal("expected rotated T2 after InvalidProviderToken past 20m, not re-adopted T1 from shared store")
	}
	if got[5] != got[4] {
		t.Fatal("expected cold instance to adopt rotated T2 from shared store")
	}
}

type faultAPNsJWTStore struct {
	getFn func(ctx context.Context) (*APNsJWTRecord, error)
	putFn func(ctx context.Context, prev time.Time, rec *APNsJWTRecord) (bool, error)
}

func (f *faultAPNsJWTStore) GetAPNsJWT(ctx context.Context) (*APNsJWTRecord, error) {
	return f.getFn(ctx)
}

func (f *faultAPNsJWTStore) PutAPNsJWT(ctx context.Context, prev time.Time, rec *APNsJWTRecord) (bool, error) {
	return f.putFn(ctx, prev, rec)
}

func TestAPNsNotifier_SharedJWTFailClosedOnStoreErrorsAndContention(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	_, esPEM := generateTestES256PEM(t)

	cases := []struct {
		name      string
		jwtStore  func(now time.Time) APNsJWTStore
		wantSent  int
		wantTrans int
		wantAuth  string
	}{
		{
			name: "get_store_error_fails_transiently_without_sending",
			jwtStore: func(time.Time) APNsJWTStore {
				return &faultAPNsJWTStore{
					getFn: func(context.Context) (*APNsJWTRecord, error) { return nil, errors.New("ddb throttled") },
					putFn: func(context.Context, time.Time, *APNsJWTRecord) (bool, error) {
						t.Fatal("put must not be called on GetAPNsJWT error")
						return false, nil
					},
				}
			},
			wantSent:  0,
			wantTrans: 1,
		},
		{
			name: "put_store_error_fails_transiently_without_caching_loser",
			jwtStore: func(time.Time) APNsJWTStore {
				return &faultAPNsJWTStore{
					getFn: func(context.Context) (*APNsJWTRecord, error) { return nil, ErrNotFound },
					putFn: func(context.Context, time.Time, *APNsJWTRecord) (bool, error) {
						return false, errors.New("ddb write failed")
					},
				}
			},
			wantSent:  0,
			wantTrans: 1,
		},
		{
			name: "lost_contention_adopts_fresh_winner",
			jwtStore: func(now time.Time) APNsJWTStore {
				calls := 0
				return &faultAPNsJWTStore{
					getFn: func(context.Context) (*APNsJWTRecord, error) {
						calls++
						if calls == 1 {
							return nil, ErrNotFound
						}
						return &APNsJWTRecord{JWT: "winner.jwt.token", IssuedAt: now}, nil
					},
					putFn: func(context.Context, time.Time, *APNsJWTRecord) (bool, error) { return false, nil },
				}
			},
			wantSent:  1,
			wantTrans: 0,
			wantAuth:  "bearer winner.jwt.token",
		},
		{
			name: "lost_contention_with_failed_or_stale_reread_fails_transiently",
			jwtStore: func(now time.Time) APNsJWTStore {
				calls := 0
				return &faultAPNsJWTStore{
					getFn: func(context.Context) (*APNsJWTRecord, error) {
						calls++
						if calls == 1 {
							return nil, ErrNotFound
						}
						return &APNsJWTRecord{JWT: "stale.winner", IssuedAt: now.Add(-50 * time.Minute)}, nil
					},
					putFn: func(context.Context, time.Time, *APNsJWTRecord) (bool, error) { return false, nil },
				}
			},
			wantSent:  0,
			wantTrans: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var auths []string
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				auths = append(auths, r.Header.Get("authorization"))
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			ts.EnableHTTP2 = true
			ts.StartTLS()
			defer ts.Close()

			n, err := NewAPNsNotifier(APNsConfig{
				Topic:            "com.conncastle.agentaccess",
				TeamID:           "TEAM123456",
				KeyID:            "APNSKEY123",
				PrivateKeyPEM:    esPEM,
				EndpointOverride: ts.URL,
				TLSClientConfig:  testTLSConfigForServer(t, ts),
				Clock:            &testClock{now: now},
				JWTStore:         tc.jwtStore(now),
			})
			if err != nil {
				t.Fatal(err)
			}
			res := n.NotifyMobilePush(context.Background(), "user-1", "req-jwt-test", []*StoredDevice{
				{ID: "dev-1", APNSToken: "tok-1"},
			})
			if len(res.Sent) != tc.wantSent || len(res.TransientErr) != tc.wantTrans {
				t.Fatalf("got MobilePushResult=%+v, want Sent=%d TransientErr=%d", res, tc.wantSent, tc.wantTrans)
			}
			mu.Lock()
			gotAuths := append([]string(nil), auths...)
			mu.Unlock()
			if tc.wantSent == 0 && len(gotAuths) != 0 {
				t.Fatalf("expected 0 APNs HTTP sends on JWT failure, got %v", gotAuths)
			}
			if tc.wantAuth != "" && (len(gotAuths) != 1 || gotAuths[0] != tc.wantAuth) {
				t.Fatalf("expected auth %q, got %v", tc.wantAuth, gotAuths)
			}
			// Verify locally signed loser was NOT cached on failure.
			if tc.wantSent == 0 && n.cachedJWT != "" {
				t.Fatalf("expected empty cachedJWT after shared store failure, got %q", n.cachedJWT)
			}
		})
	}
}
