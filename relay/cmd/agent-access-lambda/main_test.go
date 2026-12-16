package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"github.com/conn-castle/agent-access/relay"
	"google.golang.org/protobuf/proto"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

type fakeGateway struct {
	mu     sync.Mutex
	posted map[string][][]byte
}

func newFakeGateway() *fakeGateway {
	return &fakeGateway{posted: make(map[string][][]byte)}
}

func (g *fakeGateway) PostToConnection(_ context.Context, connID string, payload []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.posted[connID] = append(g.posted[connID], bytes.Clone(payload))
	return nil
}

func (g *fakeGateway) DeleteConnection(context.Context, string) error { return nil }

type fakeSSM struct {
	mu      sync.Mutex
	params  map[string]string
	failErr error
	calls   int
}

func (f *fakeSSM) GetParameters(_ context.Context, in *ssm.GetParametersInput, _ ...func(*ssm.Options)) (*ssm.GetParametersOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failErr != nil {
		err := f.failErr
		f.failErr = nil
		return nil, err
	}
	out := &ssm.GetParametersOutput{}
	for _, name := range in.Names {
		if v, ok := f.params[name]; ok {
			out.Parameters = append(out.Parameters, ssmtypes.Parameter{
				Name:  aws.String(name),
				Value: aws.String(v),
			})
		} else {
			out.InvalidParameters = append(out.InvalidParameters, name)
		}
	}
	return out, nil
}

func testP8PEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestLambdaDispatcherRoutesHTTPWSAndTimerWithZeroSSMOnHotPath(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: now}
	store := relay.NewMemoryStore()
	gw := newFakeGateway()
	ssmClient := &fakeSSM{
		params: map[string]string{
			"/agent-access/prod/apple-team-id":      "TEAM123456",
			"/agent-access/prod/siwa-key-id":        "SIWAKEY1",
			"/agent-access/prod/siwa-key-p8":        testP8PEM(t),
			"/agent-access/prod/appstore-issuer-id": "11111111-2222-3333-4444-555555555555",
			"/agent-access/prod/appstore-key-id":    "ASKEY1",
			"/agent-access/prod/appstore-key-p8":    testP8PEM(t),
			"/agent-access/prod/apns-key-id":        "APNSKEY1",
			"/agent-access/prod/apns-key-p8":        testP8PEM(t),
		},
	}
	ssmStore := newLazySSMStore(ssmClient, "/agent-access/prod")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	cfg := relay.DefaultConfig()
	cfg.ReleaseRevision = "rev-lambda-1"
	cfg.Gateway = gw
	cfg.AppleAuthVerifier = &lazyAppleAuthVerifier{ssm: ssmStore, bundleID: "com.conncastle.agentaccess"}
	cfg.AppStoreVerifier = &lazyAppStoreVerifier{ssm: ssmStore, bundleID: "com.conncastle.agentaccess"}
	srv := relay.NewServer(store, clk, nil, logger, cfg)
	disp := &dispatcher{server: srv, clock: clk, logger: logger}

	// 1. HTTP API v2 GET /healthz
	healthEv, _ := json.Marshal(events.APIGatewayV2HTTPRequest{
		Version: "2.0",
		RawPath: "/healthz",
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet, Path: "/healthz"},
		},
	})
	rawResp, err := disp.Handle(ctx, healthEv)
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	httpResp := rawResp.(events.APIGatewayV2HTTPResponse)
	if httpResp.StatusCode != http.StatusOK || httpResp.IsBase64Encoded || strings.TrimSpace(httpResp.Body) != "ok" {
		t.Fatalf("unexpected healthz response: %+v", httpResp)
	}

	// 2. HTTP API v2 binary Protobuf round-trip (GET /v1/requests with 1 active request)
	if err := store.EnsureAccount(ctx, "user-1", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	devTok, devHash, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreateDevice(ctx, &relay.StoredDevice{
		ID:        "dev-mac",
		UserID:    "user-1",
		Name:      "Mac",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		CreatedAt: now,
	}, devHash); err != nil {
		t.Fatal(err)
	}
	const listReqID = "req_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
		Id:         listReqID,
		UserId:     "user-1",
		HostId:     "host-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(time.Hour).Unix(),
		Payload: &pb.SealedEnvelope{
			Version:    1,
			Salt:       bytes.Repeat([]byte{0x11}, protocol.KeySize),
			Ciphertext: bytes.Repeat([]byte{0x22}, protocol.AESGCMTagSize+4),
		},
	}); err != nil {
		t.Fatal(err)
	}
	listEv, _ := json.Marshal(events.APIGatewayV2HTTPRequest{
		Version: "2.0",
		RawPath: "/v1/requests",
		Headers: map[string]string{"authorization": "Bearer " + devTok},
		RequestContext: events.APIGatewayV2HTTPRequestContext{
			HTTP: events.APIGatewayV2HTTPRequestContextHTTPDescription{Method: http.MethodGet, Path: "/v1/requests"},
		},
	})
	rawListResp, err := disp.Handle(ctx, listEv)
	if err != nil {
		t.Fatalf("list requests: %v", err)
	}
	listResp := rawListResp.(events.APIGatewayV2HTTPResponse)
	if listResp.StatusCode != http.StatusOK || !listResp.IsBase64Encoded {
		t.Fatalf("expected 200 base64 protobuf response, got %+v", listResp)
	}
	rawBody, err := base64.StdEncoding.DecodeString(listResp.Body)
	if err != nil {
		t.Fatalf("decode protobuf base64: %v", err)
	}
	var decodedList pb.ListRequestsResponse
	if err := protocol.UnmarshalStrict(rawBody, &decodedList, protocol.ValidateListRequestsResponse); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(decodedList.Requests) != 1 || decodedList.Requests[0].Id != listReqID {
		t.Fatalf("unexpected decoded requests: %+v", decodedList.Requests)
	}

	// 3. WebSocket $connect -> $default (MacPresenceUpdate) -> $disconnect
	connectEv, _ := json.Marshal(events.APIGatewayWebsocketProxyRequest{
		QueryStringParameters: map[string]string{"role": "mac"},
		Headers:               map[string]string{"Authorization": "Bearer " + devTok},
		RequestContext: events.APIGatewayWebsocketProxyRequestContext{
			RouteKey:     "$connect",
			ConnectionID: "conn-mac-1",
		},
	})
	wsConnResp, err := disp.Handle(ctx, connectEv)
	if err != nil || wsConnResp.(events.APIGatewayProxyResponse).StatusCode != http.StatusOK {
		t.Fatalf("ws $connect: resp=%+v err=%v", wsConnResp, err)
	}

	presBytes, err := protocol.EncodeRelaySocketFrame(&pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
			MacPresenceUpdate: &pb.MacPresenceUpdate{
				Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	msgEv, _ := json.Marshal(events.APIGatewayWebsocketProxyRequest{
		Body: string(presBytes),
		RequestContext: events.APIGatewayWebsocketProxyRequestContext{
			RouteKey:     "$default",
			ConnectionID: "conn-mac-1",
		},
	})
	wsMsgResp, err := disp.Handle(ctx, msgEv)
	if err != nil || wsMsgResp.(events.APIGatewayProxyResponse).StatusCode != http.StatusOK {
		t.Fatalf("ws $default presence: resp=%+v err=%v", wsMsgResp, err)
	}
	if len(gw.posted["conn-mac-1"]) != 1 {
		t.Fatalf("expected 1 SocketPong reply from MacPresenceUpdate, got %d", len(gw.posted["conn-mac-1"]))
	}

	// Verify ZERO SSM calls occurred during HTTP/WS hot path!
	if ssmClient.calls != 0 {
		t.Fatalf("expected 0 SSM calls on HTTP/WS hot path, got %d", ssmClient.calls)
	}

	// 4. Step Functions timer event uses evalTime = max(clock.Now(), fire_at)
	const reqID = "req_0123456789abcdef0123456789abcdef"
	if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
		Id:         reqID,
		UserId:     "user-1",
		HostId:     "host-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(10 * time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	timerEv, _ := json.Marshal(relay.TimerEvent{
		Source:    "timer",
		RequestID: reqID,
		FireAt:    now.Add(10 * time.Minute).Format(time.RFC3339),
	})
	if _, err := disp.Handle(ctx, timerEv); err != nil {
		t.Fatalf("timer event: %v", err)
	}
	meta, err := store.GetRequestMeta(ctx, reqID)
	if err != nil || meta.Record.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected timer event with future fire_at to expire request, got meta=%+v err=%v", meta, err)
	}

	// 5. Lazy SSM never caches transient load failures, then caches on success.
	ssmClient.failErr = errors.New("ssm throttled")
	lazy := &lazyAppleAuthVerifier{ssm: ssmStore, bundleID: "com.conncastle.agentaccess"}
	if _, err := lazy.get(ctx); !errors.Is(err, relay.ErrUpstreamApple) {
		t.Fatalf("expected ErrUpstreamApple on transient SSM error, got %v", err)
	}
	// Retry succeeds and caches.
	if _, err := lazy.get(ctx); err != nil {
		t.Fatalf("expected retry after transient SSM failure to succeed, got %v", err)
	}
	callsAfterSuccess := ssmClient.calls
	if _, err := lazy.get(ctx); err != nil {
		t.Fatalf("cached get: %v", err)
	}
	if ssmClient.calls != callsAfterSuccess {
		t.Fatalf("expected cached verifier without additional SSM call, calls=%d vs %d", ssmClient.calls, callsAfterSuccess)
	}
}

func TestLambdaDispatcherDisconnectAndMissingEnv(t *testing.T) {
	if _, err := buildLambdaDispatcher(context.Background(), func(string) string { return "" }, slog.New(slog.NewJSONHandler(io.Discard, nil))); err == nil {
		t.Fatal("expected error when required lambda env vars are missing")
	}

	// Verify $disconnect cleans up WS_CONN cleanly.
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: now}
	store := relay.NewMemoryStore()
	_ = store.PutWSConn(ctx, &relay.WSConnRecord{
		ConnID:    "conn-d1",
		Role:      relay.WSRoleMac,
		UserID:    "u1",
		DeviceID:  "d1",
		ExpiresAt: now.Add(time.Hour),
	})
	cfg := relay.DefaultConfig()
	cfg.Gateway = newFakeGateway()
	srv := relay.NewServer(store, clk, nil, nil, cfg)
	disp := &dispatcher{server: srv, clock: clk}

	discEv, _ := json.Marshal(events.APIGatewayWebsocketProxyRequest{
		RequestContext: events.APIGatewayWebsocketProxyRequestContext{
			RouteKey:     "$disconnect",
			ConnectionID: "conn-d1",
		},
	})
	resp, err := disp.Handle(ctx, discEv)
	if err != nil || resp.(events.APIGatewayProxyResponse).StatusCode != http.StatusOK {
		t.Fatalf("$disconnect: resp=%+v err=%v", resp, err)
	}
	if _, err := store.GetWSConn(ctx, "conn-d1"); !errors.Is(err, relay.ErrNotFound) {
		t.Fatalf("expected WS_CONN deleted on $disconnect, got %v", err)
	}
	// Verify empty protobuf body encoding helper doesn't fail on marshal.
	rawEmpty, _ := proto.Marshal(&pb.ListRequestsResponse{})
	if len(rawEmpty) != 0 {
		t.Fatalf("unexpected non-empty marshaled empty ListRequestsResponse")
	}
}

type failingTimerStore struct {
	*relay.MemoryStore
	getErr error
}

func (f *failingTimerStore) GetRequestMeta(ctx context.Context, requestID string) (*relay.RequestMeta, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.MemoryStore.GetRequestMeta(ctx, requestID)
}

func TestLambdaTimerPropagatesOperationalErrors(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: now}
	store := &failingTimerStore{
		MemoryStore: relay.NewMemoryStore(),
		getErr:      errors.New("dynamodb transient timeout"),
	}
	cfg := relay.DefaultConfig()
	cfg.Gateway = newFakeGateway()
	srv := relay.NewServer(store, clk, nil, nil, cfg)
	disp := &dispatcher{server: srv, clock: clk}

	timerEv, _ := json.Marshal(relay.TimerEvent{
		Source:    "timer",
		RequestID: "req_0123456789abcdef0123456789abcdef",
		FireAt:    now.Format(time.RFC3339),
	})
	if _, err := disp.Handle(ctx, timerEv); err == nil {
		t.Fatal("expected handleTimer to return error on transient store failure so Step Functions retries")
	}

	// Missing request must still succeed idempotently.
	store.getErr = nil
	if _, err := disp.Handle(ctx, timerEv); err != nil {
		t.Fatalf("expected nil on missing request timer event, got %v", err)
	}
}
