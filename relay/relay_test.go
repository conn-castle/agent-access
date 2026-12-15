package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t.UTC()} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type recordingNotifier struct {
	mu          sync.Mutex
	macEvents   []string
	pushEvents  []string
	clearEvents []string
}

func (n *recordingNotifier) NotifyMac(_, reqID string, _ []string) {
	n.mu.Lock()
	n.macEvents = append(n.macEvents, reqID)
	n.mu.Unlock()
}
func (n *recordingNotifier) NotifyMobilePush(_, reqID string, _ []*StoredDevice) {
	n.mu.Lock()
	n.pushEvents = append(n.pushEvents, reqID)
	n.mu.Unlock()
}
func (n *recordingNotifier) ClearNotifications(_, reqID string) {
	n.mu.Lock()
	n.clearEvents = append(n.clearEvents, reqID)
	n.mu.Unlock()
}
func (n *recordingNotifier) counts() (mac, push, clear int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.macEvents), len(n.pushEvents), len(n.clearEvents)
}

func doProto(t *testing.T, handler http.Handler, method, path, bearer string, reqMsg, respMsg proto.Message) int {
	t.Helper()
	var body *bytes.Reader
	if reqMsg != nil {
		raw, err := proto.Marshal(reqMsg)
		if err != nil {
			t.Fatalf("marshal %T: %v", reqMsg, err)
		}
		body = bytes.NewReader(raw)
	} else {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, body)
	if reqMsg != nil {
		req.Header.Set("Content-Type", ContentTypeProtobuf)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if respMsg != nil && rec.Body.Len() > 0 {
		if err := proto.Unmarshal(rec.Body.Bytes(), respMsg); err != nil {
			t.Fatalf("unmarshal %T from status %d: %v", respMsg, rec.Code, err)
		}
	}
	return rec.Code
}

func setupTestEnv(t *testing.T) (srv *Server, store *MemoryStore, clk *fakeClock, notif *recordingNotifier, userToken, macID, macToken, iosID, iosToken, hostID, hostToken string, hostKey []byte) {
	t.Helper()
	clk = newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store = NewMemoryStore()
	notif = &recordingNotifier{}
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv = NewServer(store, clk, notif, nil, cfg)

	var devResp pb.DevSessionResponse
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-1",
		ActiveSubscription: true,
	}, &devResp)
	if code != http.StatusOK {
		t.Fatalf("dev session status %d", code)
	}
	userToken = devResp.SessionToken

	// Register Mac and iPhone.
	var macResp pb.RegisterDeviceResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", userToken, &pb.RegisterDeviceRequest{
		Name:     "Nick MacBook",
		Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &macResp)
	if code != http.StatusCreated {
		t.Fatalf("register mac status %d", code)
	}
	macID, macToken = macResp.Device.Id, macResp.DeviceToken

	apns := "apns-token-iphone"
	var iosResp pb.RegisterDeviceResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", userToken, &pb.RegisterDeviceRequest{
		Name:      "Nick iPhone",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		ApnsToken: &apns,
	}, &iosResp)
	if code != http.StatusCreated {
		t.Fatalf("register ios status %d", code)
	}
	iosID, iosToken = iosResp.Device.Id, iosResp.DeviceToken

	// Pair a host using real E2EE pairing flow.
	acctKey, _ := e2ee.GenerateAccountKey()
	hostPair, err := e2ee.StartHostPairing("devbox")
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}
	var initResp pb.PairingInitResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
		LookupId:         hostPair.LookupID,
		HostEphemeralPub: hostPair.PublicKey,
		PubMac:           hostPair.PubMAC,
		HostName:         hostPair.HostName,
	}, &initResp)
	if code != http.StatusCreated {
		t.Fatalf("pairing init status %d", code)
	}

	var view pb.PairingSessionView
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPair.LookupID, macToken, nil, &view)
	if code != http.StatusOK {
		t.Fatalf("pairing get status %d", code)
	}
	hostID = "host-devbox"
	hostKey, _ = e2ee.DeriveHostKey(acctKey, hostID)
	rawHostToken, hostTokenHash, _ := e2ee.GenerateOpaqueToken()
	enc, ct, err := e2ee.SealPairingSecret(hostPair.Code, &view, &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   hostKey,
		HostToken: rawHostToken,
		UserId:    "user-1",
	})
	if err != nil {
		t.Fatalf("SealPairingSecret: %v", err)
	}
	var approveResp pb.PairingApproveResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPair.LookupID+"/approve", macToken, &pb.PairingApproveRequest{
		HostId:         hostID,
		HpkeEnc:        enc,
		HpkeCiphertext: ct,
		HostName:       view.HostName,
		HostTokenHash:  hostTokenHash,
	}, &approveResp)
	if code != http.StatusOK {
		t.Fatalf("pairing approve status %d", code)
	}

	// Host polls and opens secret.
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/pairings/"+hostPair.LookupID+"/status", nil)
	pollReq.Header.Set("X-Pairing-Poll-Token", initResp.PollToken)
	pollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("pairing poll status %d", pollRec.Code)
	}
	var pollResp pb.PairingPollResponse
	if err := proto.Unmarshal(pollRec.Body.Bytes(), &pollResp); err != nil {
		t.Fatalf("unmarshal poll: %v", err)
	}
	opened, err := hostPair.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
	if err != nil {
		t.Fatalf("OpenPairingSecret: %v", err)
	}
	hostToken = opened.HostToken
	return
}

func dummyEnvelope(t *testing.T, hostKey []byte, reqID, hostID string) *pb.SealedEnvelope {
	t.Helper()
	env, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command: []string{"gh", "auth", "login"},
		Reason:  "Authenticate GitHub CLI",
		Project: &pb.Project{Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: "agent-access"}}},
		Requester: &pb.Requester{
			Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}},
		},
		HostName: "devbox",
	})
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}
	return env
}

func TestAccountKeyRaceGuard(t *testing.T) {
	srv, _, _, _, _, _, macToken, _, iosToken, _, _, _ := setupTestEnv(t)

	keyA := strings.Repeat("a", 64)
	keyB := strings.Repeat("b", 64)

	var resp1 pb.RegisterAccountKeyResponse
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/key", macToken, &pb.RegisterAccountKeyRequest{KeyId: keyA}, &resp1)
	if code != http.StatusOK || !resp1.Created || resp1.KeyId != keyA {
		t.Fatalf("expected first key registration to create %s, got status=%d resp=%+v", keyA, code, &resp1)
	}

	// Second device with same key succeeds idempotently.
	var resp2 pb.RegisterAccountKeyResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/account/key", iosToken, &pb.RegisterAccountKeyRequest{KeyId: keyA}, &resp2)
	if code != http.StatusOK || resp2.Created || resp2.KeyId != keyA {
		t.Fatalf("expected idempotent match, got status=%d resp=%+v", code, &resp2)
	}

	// Second device attempting to mint a different key gets 409 Conflict with existing key_id.
	var resp3 pb.RegisterAccountKeyResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/account/key", iosToken, &pb.RegisterAccountKeyRequest{KeyId: keyB}, &resp3)
	if code != http.StatusConflict || resp3.Created || resp3.KeyId != keyA {
		t.Fatalf("expected 409 conflict returning existing %s, got status=%d resp=%+v", keyA, code, &resp3)
	}
}

func TestAtomicFirstReadyWinsLock(t *testing.T) {
	srv, _, _, _, _, macID, macToken, iosID, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)

	var created pb.AuthRequestRecord
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-race",
		Payload: dummyEnvelope(t, hostKey, "req-race", hostID),
	}, &created)
	if code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	var wg sync.WaitGroup
	results := make(chan int, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		results <- doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-race/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil)
	}()
	go func() {
		defer wg.Done()
		results <- doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-race/ready", iosToken, &pb.ReadyRequest{DeviceId: iosID}, nil)
	}()
	wg.Wait()
	close(results)

	wins, conflicts := 0, 0
	for c := range results {
		switch c {
		case http.StatusOK:
			wins++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("unexpected ready status %d", c)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("expected exactly 1 win and 1 conflict, got wins=%d conflicts=%d", wins, conflicts)
	}
}

func TestPresenceAckEscalationSnoozeAndExpiry(t *testing.T) {
	srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	// 1. Online unlocked Mac -> notifies Mac first, NO mobile push yet.
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
	}, nil)
	if code != http.StatusNoContent {
		t.Fatalf("presence status %d", code)
	}

	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-1",
		Payload: dummyEnvelope(t, hostKey, "req-1", hostID),
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create req-1 status %d", code)
	}
	macC, pushC, _ := notif.counts()
	if macC != 1 || pushC != 0 {
		t.Fatalf("expected mac=1 push=0, got mac=%d push=%d", macC, pushC)
	}

	// 2. Mac acks shown within 10s -> stays Mac-only past 10s!
	clk.Advance(5 * time.Second)
	doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		ShownRequestIds: []string{"req-1"},
	}, nil)
	clk.Advance(15 * time.Second)
	srv.StepScheduler(ctx)
	_, pushC, _ = notif.counts()
	if pushC != 0 {
		t.Fatalf("expected no mobile push after Mac ack at +20s, got push=%d", pushC)
	}

	// Renew Mac presence lease across the 5-minute window so lease doesn't expire early.
	for i := 0; i < 9; i++ {
		clk.Advance(30 * time.Second)
		doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
			Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		}, nil)
	}
	// Now at 5s + 15s + 270s = 290s (< 5m): still no mobile push.
	_, pushC, _ = notif.counts()
	if pushC != 0 {
		t.Fatalf("expected no mobile push before 5m (290s), got push=%d", pushC)
	}

	// Cross 5 minutes -> escalates to mobile push!
	clk.Advance(15 * time.Second)
	srv.StepScheduler(ctx)
	_, pushC, _ = notif.counts()
	if pushC != 1 {
		t.Fatalf("expected mobile push at +5m, got push=%d", pushC)
	}

	// 3. Snooze for 15 minutes -> clears notifications, reports snoozed, then runs a FRESH Mac-first +5m cycle!
	var snoozed pb.AuthRequestRecord
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-1/snooze", macToken, &pb.SnoozeRequest{
		DurationSeconds: 15 * 60,
	}, &snoozed)
	if code != http.StatusOK || snoozed.State != pb.RequestState_REQUEST_STATE_SNOOZED || snoozed.SnoozeUntil == nil {
		t.Fatalf("unexpected snooze response: code=%d rec=%+v", code, &snoozed)
	}
	_, _, clearC := notif.counts()
	if clearC != 1 {
		t.Fatalf("expected clear notification on snooze, got %d", clearC)
	}

	// Advance 15 minutes with Mac online -> wakes back to pending and notifies Mac first (no immediate push!).
	clk.Advance(15 * time.Minute)
	doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
	}, nil)
	macC, pushC, _ = notif.counts()
	if macC != 2 || pushC != 1 {
		t.Fatalf("expected fresh Mac notify on snooze wake (mac=2, push=1), got mac=%d push=%d", macC, pushC)
	}

	// Now do NOT ack shown -> 10s ack timeout escalates immediately!
	clk.Advance(10 * time.Second)
	srv.StepScheduler(ctx)
	_, pushC, _ = notif.counts()
	if pushC != 2 {
		t.Fatalf("expected immediate mobile escalation on 10s Mac ack timeout, got push=%d", pushC)
	}

	// 4. Advance past 24 hours -> expires cleanly!
	clk.Advance(24 * time.Hour)
	srv.StepScheduler(ctx)
	var afterExpiry pb.AuthRequestRecord
	doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-1", hostToken, nil, &afterExpiry)
	if afterExpiry.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected EXPIRED after 24h, got %v", afterExpiry.State)
	}
}

func TestImmediateMobileEscalationOnMacLockAndNoMac(t *testing.T) {
	srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)

	// Case A: No Mac online -> immediate mobile escalation.
	doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-nomac",
		Payload: dummyEnvelope(t, hostKey, "req-nomac", hostID),
	}, nil)
	macC, pushC, _ := notif.counts()
	if macC != 0 || pushC != 1 {
		t.Fatalf("expected immediate mobile push with no Mac online, got mac=%d push=%d", macC, pushC)
	}

	// Case B: Mac online & acks shown, then Mac locks -> immediate mobile escalation!
	doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
	}, nil)
	doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-lock",
		Payload: dummyEnvelope(t, hostKey, "req-lock", hostID),
	}, nil)
	doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		ShownRequestIds: []string{"req-lock"},
	}, nil)
	_, pushC, _ = notif.counts()
	if pushC != 1 {
		t.Fatalf("expected no push yet while Mac unlocked, got %d", pushC)
	}

	clk.Advance(2 * time.Second)
	doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED,
	}, nil)
	_, pushC, _ = notif.counts()
	if pushC != 2 {
		t.Fatalf("expected immediate push when last Mac locks, got push=%d", pushC)
	}
}

func TestSubscriptionInactiveAndHostRevocation(t *testing.T) {
	srv, store, clk, _, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)

	// Create one active request while entitled.
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-active",
		Payload: dummyEnvelope(t, hostKey, "req-active", hostID),
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create req-active: %d", code)
	}

	// Lapse subscription: new requests fail with 402 SUBSCRIPTION_INACTIVE,
	// while existing pending request can still be queried/denied.
	if err := store.SetAccountEntitlement(context.Background(), "user-1", clk.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("SetAccountEntitlement: %v", err)
	}
	var errResp pb.ErrorResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-lapsed",
		Payload: dummyEnvelope(t, hostKey, "req-lapsed", hostID),
	}, &errResp)
	if code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
		t.Fatalf("expected 402 SUBSCRIPTION_INACTIVE, got code=%d err=%+v", code, &errResp)
	}
	var existing pb.AuthRequestRecord
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-active", hostToken, nil, &existing)
	if code != http.StatusOK || existing.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected existing request to stay accessible, got %d %v", code, existing.State)
	}

	// Revoke host -> host token immediately rejected with 401.
	code = doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+hostID, macToken, nil, nil)
	if code != http.StatusNoContent {
		t.Fatalf("revoke host status %d", code)
	}
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-active", hostToken, nil, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("expected revoked host token to fail with 401, got %d", code)
	}
	// Verify state string helper coverage.
	if protocol.FormatRequestState(pb.RequestState_REQUEST_STATE_IN_PROGRESS) != "in-progress" {
		t.Fatal("unexpected format state")
	}
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func randomSessionNonce(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, protocol.SessionNonceSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func dialTestWSWithHeader(t *testing.T, httpBaseURL, path, bearer string, extra http.Header) (*websocket.Conn, *http.Response) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(httpBaseURL, "http") + path
	hdr := http.Header{
		"Authorization": []string{"Bearer " + bearer},
	}
	for k, vals := range extra {
		hdr[k] = vals
	}
	if strings.HasSuffix(path, "/host") && hdr.Get(protocol.HostNonceHeader) == "" {
		hdr.Set(protocol.HostNonceHeader, base64.RawURLEncoding.EncodeToString(randomSessionNonce(t)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: hdr,
	})
	if err != nil {
		t.Fatalf("dial ws %s: %v", path, err)
	}
	return conn, resp
}

func dialTestWS(t *testing.T, httpBaseURL, path, bearer string) *websocket.Conn {
	t.Helper()
	conn, _ := dialTestWSWithHeader(t, httpBaseURL, path, bearer, nil)
	return conn
}

func waitForHostAttached(t *testing.T, srv *Server, reqID string) {
	t.Helper()
	waitUntil(t, 2*time.Second, "host attached for "+reqID, func() bool {
		return srv.hub.hasOnlineHost(reqID)
	})
}

func waitForAppAttached(t *testing.T, srv *Server, reqID string, attempt uint32) {
	t.Helper()
	waitUntil(t, 2*time.Second, "app attached for "+reqID, func() bool {
		srv.hub.mu.Lock()
		sess := srv.hub.sessions[reqID]
		srv.hub.mu.Unlock()
		if sess == nil {
			return false
		}
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return sess.app != nil && sess.attempt == attempt
	})
}

func TestDeleteAccountRevokesSessionsHostsAndRequests(t *testing.T) {
	srv, store, _, _, userToken, _, macToken, _, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	// Create a second user to verify deletion is strictly scoped to the caller's userID.
	var otherSession pb.DevSessionResponse
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-2",
		ActiveSubscription: true,
	}, &otherSession)
	if code != http.StatusOK {
		t.Fatalf("user-2 dev session status %d", code)
	}

	// Create a request for user-1.
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-del-acct",
		Payload: dummyEnvelope(t, hostKey, "req-del-acct", hostID),
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// Host token cannot delete an account.
	code = doProto(t, srv.Handler(), http.MethodDelete, "/v1/account", hostToken, nil, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for host token deleting account, got %d", code)
	}

	// User token deletes account -> 204 No Content.
	code = doProto(t, srv.Handler(), http.MethodDelete, "/v1/account", userToken, nil, nil)
	if code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting account, got %d", code)
	}

	// All tokens belonging to user-1 (user, mac, ios, host) must now be rejected with 401.
	for name, tok := range map[string]string{
		"user": userToken,
		"mac":  macToken,
		"ios":  iosToken,
		"host": hostToken,
	} {
		code = doProto(t, srv.Handler(), http.MethodGet, "/v1/requests", tok, nil, nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for deleted user's %s token, got %d", name, code)
		}
	}

	// Account, devices, hosts, and requests for user-1 must be removed from store.
	if _, err := store.GetAccount(ctx, "user-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for deleted account, got %v", err)
	}
	if _, err := store.GetRequest(ctx, "req-del-acct", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for deleted user's request, got %v", err)
	}
	devs, hosts, err := store.ListDevicesAndHosts(ctx, "user-1")
	if err != nil {
		t.Fatalf("ListDevicesAndHosts: %v", err)
	}
	if len(devs) != 0 || len(hosts) != 0 {
		t.Fatalf("expected 0 devices and 0 hosts after account deletion, got devs=%d hosts=%d", len(devs), len(hosts))
	}

	// user-2 remains unaffected.
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", otherSession.SessionToken, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("expected user-2 session to remain valid (200), got %d", code)
	}
}

func TestListDevices(t *testing.T) {
	srv, _, _, _, userToken, macID, _, iosID, _, hostID, hostToken, _ := setupTestEnv(t)

	// Host token cannot list devices.
	code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", hostToken, nil, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for host token on GET /v1/devices, got %d", code)
	}

	var resp pb.ListDevicesResponse
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", userToken, nil, &resp)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on GET /v1/devices, got %d", code)
	}
	if len(resp.Devices) != 2 || len(resp.Hosts) != 1 {
		t.Fatalf("expected 2 devices and 1 host, got devices=%d hosts=%d", len(resp.Devices), len(resp.Hosts))
	}
	byID := make(map[string]*pb.DeviceRecord, len(resp.Devices))
	for _, d := range resp.Devices {
		byID[d.Id] = d
	}
	if d, ok := byID[macID]; !ok || d.Platform != pb.DevicePlatform_DEVICE_PLATFORM_MACOS {
		t.Fatalf("unexpected or missing mac device: %+v", byID)
	}
	if d, ok := byID[iosID]; !ok || d.Platform != pb.DevicePlatform_DEVICE_PLATFORM_IOS {
		t.Fatalf("unexpected or missing ios device: %+v", byID)
	}
	if resp.Hosts[0].Id != hostID || resp.Hosts[0].Name != "devbox" {
		t.Fatalf("unexpected host: %+v", resp.Hosts[0])
	}

	// Revoke iOS device and confirm GET /v1/devices reflects removal.
	code = doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+iosID, userToken, nil, nil)
	if code != http.StatusNoContent {
		t.Fatalf("revoke ios status %d", code)
	}
	var respAfter pb.ListDevicesResponse
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", userToken, nil, &respAfter)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/devices after revoke status %d", code)
	}
	if len(respAfter.Devices) != 1 || respAfter.Devices[0].Id != macID {
		t.Fatalf("expected only mac device remaining, got %+v", respAfter.Devices)
	}
}

func TestSilentMacLeaseExpirationTriggersMobileEscalation(t *testing.T) {
	srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	// Mac comes online unlocked (45s lease).
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
	}, nil)
	if code != http.StatusNoContent {
		t.Fatalf("presence status %d", code)
	}

	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-lease-exp",
		Payload: dummyEnvelope(t, hostKey, "req-lease-exp", hostID),
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// Ack shown within 5s so the 10s ack timeout does not fire.
	clk.Advance(5 * time.Second)
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		ShownRequestIds: []string{"req-lease-exp"},
	}, nil)
	if code != http.StatusNoContent {
		t.Fatalf("presence ack status %d", code)
	}
	_, pushC, _ := notif.counts()
	if pushC != 0 {
		t.Fatalf("expected no mobile push yet, got %d", pushC)
	}

	// Advance 44s from the ack (still < 45s lease TTL) -> no escalation yet.
	clk.Advance(44 * time.Second)
	srv.StepScheduler(ctx)
	_, pushC, _ = notif.counts()
	if pushC != 0 {
		t.Fatalf("expected no mobile push before 45s lease expiry, got %d", pushC)
	}

	// Cross 45s lease TTL without sending LOCKED/OFFLINE -> silent lease expiration triggers mobile escalation!
	clk.Advance(1 * time.Second)
	srv.StepScheduler(ctx)
	_, pushC, _ = notif.counts()
	if pushC != 1 {
		t.Fatalf("expected mobile push upon silent 45s Mac lease expiration, got %d", pushC)
	}
}

func TestImmediateMobileEscalationOnMacSleepingAndOffline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reqID  string
		status pb.MacPresenceStatus
	}{
		{
			name:   "sleeping",
			reqID:  "req-sleep",
			status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_SLEEPING,
		},
		{
			name:   "offline",
			reqID:  "req-offline-status",
			status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_OFFLINE,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)

			code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
				Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
			}, nil)
			if code != http.StatusNoContent {
				t.Fatalf("presence online status %d", code)
			}

			code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
				Id:      tc.reqID,
				Payload: dummyEnvelope(t, hostKey, tc.reqID, hostID),
			}, nil)
			if code != http.StatusCreated {
				t.Fatalf("create request status %d", code)
			}

			code = doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
				Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
				ShownRequestIds: []string{tc.reqID},
			}, nil)
			if code != http.StatusNoContent {
				t.Fatalf("presence ack status %d", code)
			}
			_, pushC, _ := notif.counts()
			if pushC != 0 {
				t.Fatalf("expected no mobile push while unlocked, got %d", pushC)
			}

			clk.Advance(2 * time.Second)
			code = doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
				Status: tc.status,
			}, nil)
			if code != http.StatusNoContent {
				t.Fatalf("presence %s status %d", tc.name, code)
			}
			_, pushC, _ = notif.counts()
			if pushC != 1 {
				t.Fatalf("expected immediate mobile push on %s, got %d", tc.name, pushC)
			}
		})
	}
}

func TestSnoozeClampedTo24hExpiresAt(t *testing.T) {
	srv, _, clk, _, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)

	var created pb.AuthRequestRecord
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-snooze-clamp",
		Payload: dummyEnvelope(t, hostKey, "req-snooze-clamp", hostID),
	}, &created)
	if code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// Advance to 10 minutes before 24h expiry.
	clk.Advance(24*time.Hour - 10*time.Minute)

	var snoozed pb.AuthRequestRecord
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-snooze-clamp/snooze", macToken, &pb.SnoozeRequest{
		DurationSeconds: 30 * 60, // 30m > 10m remaining
	}, &snoozed)
	if code != http.StatusOK {
		t.Fatalf("snooze status %d", code)
	}
	if snoozed.State != pb.RequestState_REQUEST_STATE_SNOOZED {
		t.Fatalf("expected SNOOZED, got %v", snoozed.State)
	}
	if snoozed.TriggerAt != created.ExpiresAt {
		t.Fatalf("expected TriggerAt clamped to ExpiresAt (%d), got %d", created.ExpiresAt, snoozed.TriggerAt)
	}
	if snoozed.SnoozeUntil == nil || *snoozed.SnoozeUntil != created.ExpiresAt {
		t.Fatalf("expected SnoozeUntil clamped to ExpiresAt (%d), got %v", created.ExpiresAt, snoozed.SnoozeUntil)
	}
	if snoozed.EscalateAt != created.ExpiresAt {
		t.Fatalf("expected EscalateAt clamped to ExpiresAt (%d), got %d", created.ExpiresAt, snoozed.EscalateAt)
	}

	// Advancing to expires_at expires the request instead of resuming snooze.
	clk.Advance(10 * time.Minute)
	srv.StepScheduler(context.Background())
	var after pb.AuthRequestRecord
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-snooze-clamp", hostToken, nil, &after)
	if code != http.StatusOK || after.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected EXPIRED at expires_at, got code=%d state=%v", code, after.State)
	}
}

func TestPairingExpirationBadPollTokenAndDoubleApproveConflict(t *testing.T) {
	srv, _, clk, _, _, _, macToken, _, _, _, _, _ := setupTestEnv(t)

	startPairing := func(name string) (*e2ee.PairingHostSession, string) {
		hp, err := e2ee.StartHostPairing(name)
		if err != nil {
			t.Fatalf("StartHostPairing: %v", err)
		}
		var initResp pb.PairingInitResponse
		code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
			LookupId:         hp.LookupID,
			HostEphemeralPub: hp.PublicKey,
			PubMac:           hp.PubMAC,
			HostName:         hp.HostName,
		}, &initResp)
		if code != http.StatusCreated {
			t.Fatalf("pairing init status %d", code)
		}
		return hp, initResp.PollToken
	}

	pollWithToken := func(lookupID, pollToken string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/pairings/"+lookupID+"/status", nil)
		if pollToken != "" {
			req.Header.Set("X-Pairing-Poll-Token", pollToken)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Bad or missing X-Pairing-Poll-Token -> 401.
	hp1, pollTok1 := startPairing("host-1")
	if code := pollWithToken(hp1.LookupID, ""); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing X-Pairing-Poll-Token, got %d", code)
	}
	if code := pollWithToken(hp1.LookupID, "wrong-poll-token"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad X-Pairing-Poll-Token, got %d", code)
	}

	// 2. Double-approve conflict -> 409.
	var view1 pb.PairingSessionView
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hp1.LookupID, macToken, nil, &view1); code != http.StatusOK {
		t.Fatalf("pairing get status %d", code)
	}
	acctKey, _ := e2ee.GenerateAccountKey()
	hk, _ := e2ee.DeriveHostKey(acctKey, "host-1")
	rawTok, tokHash, _ := e2ee.GenerateOpaqueToken()
	enc, ct, err := e2ee.SealPairingSecret(hp1.Code, &view1, &pb.PairingSecretPayload{
		HostId:    "host-1",
		HostKey:   hk,
		HostToken: rawTok,
		UserId:    "user-1",
	})
	if err != nil {
		t.Fatalf("SealPairingSecret: %v", err)
	}
	approveReq := &pb.PairingApproveRequest{
		HostId:         "host-1",
		HpkeEnc:        enc,
		HpkeCiphertext: ct,
		HostName:       view1.HostName,
		HostTokenHash:  tokHash,
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hp1.LookupID+"/approve", macToken, approveReq, nil); code != http.StatusOK {
		t.Fatalf("first pairing approve status %d", code)
	}
	// GET after approve -> 409 Conflict.
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hp1.LookupID, macToken, nil, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 on GET after approve, got %d", code)
	}
	// Second approve -> 409 Conflict.
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hp1.LookupID+"/approve", macToken, approveReq, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 on double approve, got %d", code)
	}
	// Valid poll succeeds once, then pairing is consumed (404 on second poll).
	if code := pollWithToken(hp1.LookupID, pollTok1); code != http.StatusOK {
		t.Fatalf("expected 200 on valid poll, got %d", code)
	}
	if code := pollWithToken(hp1.LookupID, pollTok1); code != http.StatusNotFound {
		t.Fatalf("expected 404 after one-time poll consumption, got %d", code)
	}

	// 3. Pairing expiration on Get, Approve, and Poll -> 410 Gone.
	hpGet, _ := startPairing("host-exp-get")
	hpApprove, _ := startPairing("host-exp-approve")
	hpPoll, pollTokExp := startPairing("host-exp-poll")

	clk.Advance(DefaultConfig().PairingLifetime)

	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hpGet.LookupID, macToken, nil, &errResp); code != http.StatusGone || errResp.Code != pb.ErrorCode_ERROR_CODE_EXPIRED {
		t.Fatalf("expected 410 EXPIRED on GET expired pairing, got code=%d err=%+v", code, &errResp)
	}
	errResp.Reset()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hpApprove.LookupID+"/approve", macToken, approveReq, &errResp); code != http.StatusGone || errResp.Code != pb.ErrorCode_ERROR_CODE_EXPIRED {
		t.Fatalf("expected 410 EXPIRED on approve expired pairing, got code=%d err=%+v", code, &errResp)
	}
	if code := pollWithToken(hpPoll.LookupID, pollTokExp); code != http.StatusGone {
		t.Fatalf("expected 410 on poll expired pairing, got %d", code)
	}
}

func TestAppSessionHostOfflineReturns503AndReleasesLock(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)

	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-host-offline",
		Payload: dummyEnvelope(t, hostKey, "req-host-offline", hostID),
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	var readyResp pb.ReadyResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-host-offline/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, &readyResp)
	if code != http.StatusOK || readyResp.Request.Attempt != 1 {
		t.Fatalf("ready status %d resp=%+v", code, &readyResp)
	}

	// Host has not connected /v1/sessions/{id}/host -> /app must return 503 and release lock.
	var errResp pb.ErrorResponse
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/sessions/req-host-offline/app?attempt=1", macToken, nil, &errResp)
	if code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
		t.Fatalf("expected 503 SERVICE_UNREACHABLE, got code=%d err=%+v", code, &errResp)
	}

	var cur pb.AuthRequestRecord
	code = doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-host-offline", hostToken, nil, &cur)
	if code != http.StatusOK || cur.State != pb.RequestState_REQUEST_STATE_PENDING || cur.ActiveDeviceId != nil {
		t.Fatalf("expected lock released back to PENDING, got code=%d rec=%+v", code, &cur)
	}

	srv.hub.mu.Lock()
	sessionCount := len(srv.hub.sessions)
	srv.hub.mu.Unlock()
	if sessionCount != 0 {
		t.Fatalf("expected 0 hub sessions after 503 host-offline, got %d", sessionCount)
	}
}

type spyReleaseStore struct {
	*MemoryStore
	releaseCalls atomic.Int32
}

func (s *spyReleaseStore) ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	s.releaseCalls.Add(1)
	return s.MemoryStore.ReleaseReadyLock(ctx, requestID, attempt, now)
}

func TestSessionHubCleanupOnCompletedOutcome(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	memStore := NewMemoryStore()
	spy := &spyReleaseStore{MemoryStore: memStore}
	notif := &recordingNotifier{}
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv := NewServer(spy, clk, notif, nil, cfg)

	// Setup user, device, and paired host against the spy store server.
	var devResp pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-1",
		ActiveSubscription: true,
	}, &devResp); code != http.StatusOK {
		t.Fatalf("dev session status %d", code)
	}
	var macResp pb.RegisterDeviceResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", devResp.SessionToken, &pb.RegisterDeviceRequest{
		Name:     "Mac",
		Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &macResp); code != http.StatusCreated {
		t.Fatalf("register mac status %d", code)
	}
	macID, macToken := macResp.Device.Id, macResp.DeviceToken

	acctKey, _ := e2ee.GenerateAccountKey()
	hostPair, _ := e2ee.StartHostPairing("devbox")
	var initResp pb.PairingInitResponse
	doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
		LookupId:         hostPair.LookupID,
		HostEphemeralPub: hostPair.PublicKey,
		PubMac:           hostPair.PubMAC,
		HostName:         hostPair.HostName,
	}, &initResp)
	var view pb.PairingSessionView
	doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPair.LookupID, macToken, nil, &view)
	hostID := "host-ws"
	hostKey, _ := e2ee.DeriveHostKey(acctKey, hostID)
	rawHostToken, hostTokenHash, _ := e2ee.GenerateOpaqueToken()
	enc, ct, _ := e2ee.SealPairingSecret(hostPair.Code, &view, &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   hostKey,
		HostToken: rawHostToken,
		UserId:    "user-1",
	})
	doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPair.LookupID+"/approve", macToken, &pb.PairingApproveRequest{
		HostId:         hostID,
		HpkeEnc:        enc,
		HpkeCiphertext: ct,
		HostName:       view.HostName,
		HostTokenHash:  hostTokenHash,
	}, nil)
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/pairings/"+hostPair.LookupID+"/status", nil)
	pollReq.Header.Set("X-Pairing-Poll-Token", initResp.PollToken)
	pollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pollRec, pollReq)
	var pollResp pb.PairingPollResponse
	_ = proto.Unmarshal(pollRec.Body.Bytes(), &pollResp)
	opened, _ := hostPair.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
	hostToken := opened.HostToken

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create request and connect host WS.
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-complete-ws",
		Payload: dummyEnvelope(t, hostKey, "req-complete-ws", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}
	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-complete-ws/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-complete-ws")

	// Acquire ready lock and connect app WS.
	var readyResp pb.ReadyResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-complete-ws/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, &readyResp); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-complete-ws/app?attempt=1", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-complete-ws", 1)

	// Send terminal completed frame from host -> app.
	wfBytes, err := proto.Marshal(&pb.WireFrame{
		RequestId:       "req-complete-ws",
		Attempt:         1,
		Direction:       pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:        &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		TerminalOutcome: pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED,
		HostNonce:       randomSessionNonce(t),
		AppNonce:        randomSessionNonce(t),
	})
	if err != nil {
		t.Fatalf("marshal WireFrame: %v", err)
	}
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelWrite()
	if err := hostConn.Write(writeCtx, websocket.MessageBinary, wfBytes); err != nil {
		t.Fatalf("host write: %v", err)
	}

	// App reads the forwarded frame, then observes clean StatusNormalClosure (NOT CloseCodeAttemptAborted).
	readCtx, cancelRead := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRead()
	msgType, _, err := appConn.Read(readCtx)
	if err != nil || msgType != websocket.MessageBinary {
		t.Fatalf("expected forwarded binary frame on app WS, got type=%v err=%v", msgType, err)
	}
	_, _, appCloseErr := appConn.Read(readCtx)
	if websocket.CloseStatus(appCloseErr) != websocket.StatusNormalClosure {
		t.Fatalf("expected app WS close StatusNormalClosure, got status=%v err=%v", websocket.CloseStatus(appCloseErr), appCloseErr)
	}

	// Host WS should also close cleanly.
	_, _, hostCloseErr := hostConn.Read(readCtx)
	if websocket.CloseStatus(hostCloseErr) != websocket.StatusNormalClosure {
		t.Fatalf("expected host WS close StatusNormalClosure, got status=%v err=%v", websocket.CloseStatus(hostCloseErr), hostCloseErr)
	}

	// Verify sessionHub.sessions entry is removed and no spurious ReleaseReadyLock occurred.
	waitUntil(t, 2*time.Second, "sessionHub.sessions empty", func() bool {
		srv.hub.mu.Lock()
		defer srv.hub.mu.Unlock()
		return len(srv.hub.sessions) == 0
	})
	if calls := spy.releaseCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 ReleaseReadyLock calls on COMMAND_OUTCOME_COMPLETED, got %d", calls)
	}
	var final pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-complete-ws", hostToken, nil, &final); code != http.StatusOK || final.State != pb.RequestState_REQUEST_STATE_COMPLETED {
		t.Fatalf("expected COMPLETED state, got code=%d state=%v", code, final.State)
	}
}

func TestSessionHubCleanupOnHostDisconnect(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-disc-ws",
		Payload: dummyEnvelope(t, hostKey, "req-disc-ws", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-disc-ws/host", hostToken)
	waitForHostAttached(t, srv, "req-disc-ws")
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-disc-ws/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-disc-ws/app?attempt=1", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-disc-ws", 1)

	appErrCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, err := appConn.Read(ctx)
		appErrCh <- err
	}()

	// Close host WS abruptly without completion -> app sees CloseCodeAttemptAborted, lock released, hub entry cleaned up.
	_ = hostConn.Close(websocket.StatusNormalClosure, "bye")

	select {
	case err := <-appErrCh:
		if websocket.CloseStatus(err) != CloseCodeAttemptAborted {
			t.Fatalf("expected app close code CloseCodeAttemptAborted (%d), got %v (err=%v)", CloseCodeAttemptAborted, websocket.CloseStatus(err), err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for app WS close after host disconnect")
	}

	waitUntil(t, 2*time.Second, "sessionHub.sessions empty after disconnect", func() bool {
		srv.hub.mu.Lock()
		defer srv.hub.mu.Unlock()
		return len(srv.hub.sessions) == 0
	})
}

func TestExpiryAfterGetRequestStillRunsSchedulerCleanupAndWaiters(t *testing.T) {
	srv, store, clk, notif, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-exp-cleanup",
		Payload: dummyEnvelope(t, hostKey, "req-exp-cleanup", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// Connect an open host WebSocket for the request.
	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-exp-cleanup/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-exp-cleanup")

	// Start a long-polling GET waiter on the request.
	waiterStatus := make(chan int, 1)
	waiterState := make(chan pb.RequestState, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/requests/req-exp-cleanup?wait_seconds=30", nil)
		req.Header.Set("Authorization", "Bearer "+macToken)
		resp, err := ts.Client().Do(req)
		if err != nil {
			waiterStatus <- -1
			return
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		var rec pb.AuthRequestRecord
		_ = proto.Unmarshal(buf.Bytes(), &rec)
		waiterStatus <- resp.StatusCode
		waiterState <- rec.State
	}()

	waitUntil(t, 2*time.Second, "long-poll waiter registered", func() bool {
		srv.hub.mu.Lock()
		defer srv.hub.mu.Unlock()
		return len(srv.hub.waiters["req-exp-cleanup"]) == 1
	})

	// Advance clock past 24h expiry, then call GetRequest and store.ListActiveRequests BEFORE Scheduler.Step.
	clk.Advance(24 * time.Hour)
	var getResp pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-exp-cleanup", hostToken, nil, &getResp); code != http.StatusOK || getResp.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected GetRequest to return EXPIRED view, got code=%d state=%v", code, getResp.State)
	}
	activeList, err := store.ListActiveRequests(ctx, "user-1", clk.Now())
	if err != nil {
		t.Fatalf("ListActiveRequests: %v", err)
	}
	if len(activeList) != 0 {
		t.Fatalf("expected ListActiveRequests to omit expired record, got len=%d", len(activeList))
	}

	// Stored record must STILL be non-terminal and ClearNotifications must NOT have fired yet.
	_, _, clearBefore := notif.counts()
	if clearBefore != 0 {
		t.Fatalf("expected 0 ClearNotifications before Scheduler.Step, got %d", clearBefore)
	}
	nonTerm, err := store.ListAllNonTerminalRequests(ctx, clk.Now())
	if err != nil {
		t.Fatalf("ListAllNonTerminalRequests: %v", err)
	}
	if len(nonTerm) != 1 || nonTerm[0].Id != "req-exp-cleanup" {
		t.Fatalf("expected stored record to remain non-terminal before Scheduler.Step, got %+v", nonTerm)
	}

	// Start reading host WS so the WebSocket close handshake completes immediately.
	wsErrCh := make(chan error, 1)
	go func() {
		readCtx, cancelRead := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelRead()
		_, _, err := hostConn.Read(readCtx)
		wsErrCh <- err
	}()

	// Run Scheduler.Step -> must call ClearNotifications, close open WS, and wake long-poll waiter.
	srv.StepScheduler(ctx)

	_, _, clearC := notif.counts()
	if clearC != 1 {
		t.Fatalf("expected ClearNotifications count=1 on expiry Step, got %d", clearC)
	}

	select {
	case wsErr := <-wsErrCh:
		if websocket.CloseStatus(wsErr) != CloseCodeRequestTerminal {
			t.Fatalf("expected host WS closed with CloseCodeRequestTerminal (%d), got %v (err=%v)", CloseCodeRequestTerminal, websocket.CloseStatus(wsErr), wsErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for host WS close")
	}

	select {
	case st := <-waiterStatus:
		if st != http.StatusOK {
			t.Fatalf("expected waiter status 200, got %d", st)
		}
		gotState := <-waiterState
		if gotState != pb.RequestState_REQUEST_STATE_EXPIRED {
			t.Fatalf("expected waiter state EXPIRED, got %v", gotState)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for long-poll waiter to wake on Scheduler.Step expiry")
	}

	srv.hub.mu.Lock()
	remaining := len(srv.hub.sessions)
	srv.hub.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 hub sessions after expiry cleanup, got %d", remaining)
	}
}

func TestDenyRequestStoresAndReturnsOpaqueDenyReason(t *testing.T) {
	srv, _, _, _, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	const reason = "Wrong AWS account; retry with the prod profile."

	create := func(reqID string) {
		t.Helper()
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqID,
			Payload: dummyEnvelope(t, hostKey, reqID, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create %s status %d", reqID, code)
		}
	}
	sealReason := func(reqID, text string) *pb.SealedEnvelope {
		t.Helper()
		env, err := e2ee.SealDenyReason(hostKey, reqID, hostID, &pb.DenyReasonPayload{Reason: text})
		if err != nil {
			t.Fatalf("SealDenyReason: %v", err)
		}
		return env
	}
	hostGet := func(reqID string) *pb.AuthRequestRecord {
		t.Helper()
		var rec pb.AuthRequestRecord
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &rec); code != http.StatusOK {
			t.Fatalf("get %s status %d", reqID, code)
		}
		if err := protocol.ValidateAuthRequestRecord(&rec); err != nil {
			t.Fatalf("get %s returned invalid record: %v", reqID, err)
		}
		return &rec
	}

	// With a reason: the envelope round-trips untouched and only the host key opens it.
	create("req-deny-reason")
	sent := sealReason("req-deny-reason", reason)
	var denied pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-deny-reason/deny", macToken, &pb.DenyRequestRequest{DenyReason: sent}, &denied); code != http.StatusOK {
		t.Fatalf("deny with reason status %d", code)
	}
	if denied.State != pb.RequestState_REQUEST_STATE_DENIED || !proto.Equal(denied.DenyReason, sent) {
		t.Fatalf("deny response: state=%v deny_reason=%v", denied.State, denied.DenyReason)
	}
	got := hostGet("req-deny-reason")
	opened, err := e2ee.OpenDenyReason(hostKey, got.Id, hostID, got.DenyReason)
	if err != nil || opened.Reason != reason {
		t.Fatalf("host OpenDenyReason: payload=%v err=%v", opened, err)
	}

	// A second denial conflicts and cannot replace the stored reason.
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-deny-reason/deny", macToken, &pb.DenyRequestRequest{
		DenyReason: sealReason("req-deny-reason", "a different reason"),
	}, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 for repeated deny, got %d", code)
	}
	if got := hostGet("req-deny-reason"); !proto.Equal(got.DenyReason, sent) {
		t.Fatalf("repeated deny replaced stored deny reason: %v", got.DenyReason)
	}

	// Empty body: bare denial without a reason.
	create("req-deny-bare")
	denied.Reset()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-deny-bare/deny", macToken, nil, &denied); code != http.StatusOK {
		t.Fatalf("bare deny status %d", code)
	}
	if denied.State != pb.RequestState_REQUEST_STATE_DENIED || denied.DenyReason != nil || hostGet("req-deny-bare").DenyReason != nil {
		t.Fatalf("bare deny must not carry a deny reason: %+v", &denied)
	}

	// Malformed envelope: rejected before any state change.
	create("req-deny-malformed")
	malformed := sealReason("req-deny-malformed", reason)
	malformed.Salt = malformed.Salt[:protocol.KeySize-1]
	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-deny-malformed/deny", macToken, &pb.DenyRequestRequest{DenyReason: malformed}, &errResp); code != http.StatusBadRequest || errResp.Code != pb.ErrorCode_ERROR_CODE_INVALID_REQUEST {
		t.Fatalf("expected 400 INVALID_REQUEST for malformed deny reason, got %d %+v", code, &errResp)
	}
	if got := hostGet("req-deny-malformed"); got.State != pb.RequestState_REQUEST_STATE_PENDING || got.DenyReason != nil {
		t.Fatalf("malformed deny changed request: state=%v deny_reason=%v", got.State, got.DenyReason)
	}
}

func TestMutatingEndpointsOnExpiredRequestCloseWSAndNotifyWaiters(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(t *testing.T, srv *Server, reqID, macID, macToken, hostToken string) int
	}{
		{
			name: "ready",
			call: func(t *testing.T, srv *Server, reqID, macID, macToken, _ string) int {
				return doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil)
			},
		},
		{
			name: "snooze",
			call: func(t *testing.T, srv *Server, reqID, _, macToken, _ string) int {
				return doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/snooze", macToken, &pb.SnoozeRequest{DurationSeconds: 60}, nil)
			},
		},
		{
			name: "deny",
			call: func(t *testing.T, srv *Server, reqID, _, macToken, _ string) int {
				return doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/deny", macToken, nil, nil)
			},
		},
		{
			name: "cancel",
			call: func(t *testing.T, srv *Server, reqID, _, _, hostToken string) int {
				return doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/cancel", hostToken, nil, nil)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			reqID := "req-mut-exp-" + tc.name
			if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
				Id:      reqID,
				Payload: dummyEnvelope(t, hostKey, reqID, hostID),
			}, nil); code != http.StatusCreated {
				t.Fatalf("create request status %d", code)
			}

			hostConn := dialTestWS(t, ts.URL, "/v1/sessions/"+reqID+"/host", hostToken)
			defer hostConn.CloseNow()
			waitForHostAttached(t, srv, reqID)

			waiterDone := make(chan pb.RequestState, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/requests/"+reqID+"?wait_seconds=30", nil)
				req.Header.Set("Authorization", "Bearer "+macToken)
				resp, err := ts.Client().Do(req)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				var buf bytes.Buffer
				_, _ = buf.ReadFrom(resp.Body)
				var rec pb.AuthRequestRecord
				_ = proto.Unmarshal(buf.Bytes(), &rec)
				waiterDone <- rec.State
			}()

			waitUntil(t, 2*time.Second, "waiter registered", func() bool {
				srv.hub.mu.Lock()
				defer srv.hub.mu.Unlock()
				return len(srv.hub.waiters[reqID]) == 1
			})

			wsErrCh := make(chan error, 1)
			go func() {
				readCtx, cancelRead := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancelRead()
				_, _, err := hostConn.Read(readCtx)
				wsErrCh <- err
			}()

			clk.Advance(24 * time.Hour)
			code := tc.call(t, srv, reqID, macID, macToken, hostToken)
			if code != http.StatusGone {
				t.Fatalf("expected 410 Gone on %s after expiry, got %d", tc.name, code)
			}

			_, _, clearC := notif.counts()
			if clearC != 1 {
				t.Fatalf("expected ClearNotifications count=1 on %s ErrExpired, got %d", tc.name, clearC)
			}

			select {
			case wsErr := <-wsErrCh:
				if websocket.CloseStatus(wsErr) != CloseCodeRequestTerminal {
					t.Fatalf("expected host WS closed with CloseCodeRequestTerminal, got %v (err=%v)", websocket.CloseStatus(wsErr), wsErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for host WS close on ErrExpired")
			}

			select {
			case st := <-waiterDone:
				if st != pb.RequestState_REQUEST_STATE_EXPIRED {
					t.Fatalf("expected waiter state EXPIRED, got %v", st)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for long-poll waiter on ErrExpired")
			}
		})
	}
}

func TestUnattachedReadyClaimLeaseReleasesAfter30s(t *testing.T) {
	srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create two requests: one unattached, one with an attached app WS.
	for _, id := range []string{"req-unattached", "req-attached"} {
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      id,
			Payload: dummyEnvelope(t, hostKey, id, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create %s status %d", id, code)
		}
	}

	// Connect host WS for req-attached so app WS can attach.
	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-attached/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-attached")

	// Claim both requests.
	for _, id := range []string{"req-unattached", "req-attached"} {
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+id+"/ready", macToken, &pb.ReadyRequest{
			DeviceId: macID,
		}, nil); code != http.StatusOK {
			t.Fatalf("ready %s status %d", id, code)
		}
	}

	// Attach app WS ONLY to req-attached.
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-attached/app?attempt=1", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-attached", 1)

	// Start a waiter on req-unattached to verify it wakes on lease expiry.
	waiterState := make(chan pb.RequestState, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/requests/req-unattached?wait_seconds=30", nil)
		req.Header.Set("Authorization", "Bearer "+hostToken)
		resp, err := ts.Client().Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		var rec pb.AuthRequestRecord
		_ = proto.Unmarshal(buf.Bytes(), &rec)
		waiterState <- rec.State
	}()
	waitUntil(t, 2*time.Second, "waiter registered for unattached request", func() bool {
		srv.hub.mu.Lock()
		defer srv.hub.mu.Unlock()
		return len(srv.hub.waiters["req-unattached"]) == 1
	})

	_, pushBefore, _ := notif.counts()

	// Advance 29s: neither should be released.
	clk.Advance(29 * time.Second)
	srv.StepScheduler(ctx)

	var curUnattached pb.AuthRequestRecord
	doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-unattached", hostToken, nil, &curUnattached)
	if curUnattached.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		t.Fatalf("expected req-unattached still IN_PROGRESS at 29s, got %v", curUnattached.State)
	}

	// Advance 1s (30s total): unattached claim MUST release back to PENDING and notify; attached stays IN_PROGRESS!
	clk.Advance(1 * time.Second)
	srv.StepScheduler(ctx)

	doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-unattached", hostToken, nil, &curUnattached)
	if curUnattached.State != pb.RequestState_REQUEST_STATE_PENDING || curUnattached.ActiveDeviceId != nil {
		t.Fatalf("expected req-unattached released to PENDING at 30s, got state=%v active=%v", curUnattached.State, curUnattached.ActiveDeviceId)
	}
	select {
	case st := <-waiterState:
		if st != pb.RequestState_REQUEST_STATE_PENDING {
			t.Fatalf("expected waiter woken with PENDING, got %v", st)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for waiter on stale ready lease release")
	}

	// Re-evaluation should have triggered mobile escalation (since ack wasn't sent and 30s >= 10s, and no Mac lease is online).
	_, pushAfter, _ := notif.counts()
	if pushAfter <= pushBefore {
		t.Fatalf("expected notification re-evaluation after lease release (pushBefore=%d pushAfter=%d)", pushBefore, pushAfter)
	}

	// Advance another 60s: req-attached MUST remain IN_PROGRESS because app WS is attached.
	clk.Advance(60 * time.Second)
	srv.StepScheduler(ctx)
	var curAttached pb.AuthRequestRecord
	doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-attached", hostToken, nil, &curAttached)
	if curAttached.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		t.Fatalf("expected req-attached to stay IN_PROGRESS while app WS is attached, got %v", curAttached.State)
	}
}

func TestSecondAppWebSocketForSameAttemptRejected409(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-dup-app",
		Payload: dummyEnvelope(t, hostKey, "req-dup-app", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-dup-app/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-dup-app")

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-dup-app/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}

	// First app WS succeeds.
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-dup-app/app?attempt=1", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-dup-app", 1)

	// Second app WS for the same attempt must be rejected with 409 Conflict (ERROR_CODE_ALREADY_IN_PROGRESS).
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/sessions/req-dup-app/app?attempt=1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + macToken},
		},
	})
	if err == nil {
		t.Fatal("expected second app WS dial for same attempt to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate app WS attempt, got resp=%+v err=%v", resp, err)
	}
	var errResp pb.ErrorResponse
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if err := proto.Unmarshal(body.Bytes(), &errResp); err != nil {
		t.Fatalf("unmarshal 409 body: %v", err)
	}
	if errResp.Code != pb.ErrorCode_ERROR_CODE_ALREADY_IN_PROGRESS {
		t.Fatalf("expected ERROR_CODE_ALREADY_IN_PROGRESS, got %v", errResp.Code)
	}
}

func TestRevokeHostAndDeviceImmediatelyCloseLiveWebSockets(t *testing.T) {
	t.Run("revoke_host", func(t *testing.T) {
		srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-rev-host",
			Payload: dummyEnvelope(t, hostKey, "req-rev-host", hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create request status %d", code)
		}
		hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-rev-host/host", hostToken)
		defer hostConn.CloseNow()
		waitForHostAttached(t, srv, "req-rev-host")

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-rev-host/ready", macToken, &pb.ReadyRequest{
			DeviceId: macID,
		}, nil); code != http.StatusOK {
			t.Fatalf("ready status %d", code)
		}
		appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-rev-host/app?attempt=1", macToken)
		defer appConn.CloseNow()
		waitForAppAttached(t, srv, "req-rev-host", 1)

		hostClosed := make(chan error, 1)
		appClosed := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, err := hostConn.Read(ctx)
			hostClosed <- err
		}()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, err := appConn.Read(ctx)
			appClosed <- err
		}()

		if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+hostID, macToken, nil, nil); code != http.StatusNoContent {
			t.Fatalf("revoke host status %d", code)
		}

		select {
		case err := <-hostClosed:
			if err == nil {
				t.Fatal("expected host WS closed on host revocation")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for host WS close on host revocation")
		}
		select {
		case err := <-appClosed:
			if err == nil {
				t.Fatal("expected app WS closed on host revocation")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for app WS close on host revocation")
		}

		waitUntil(t, 2*time.Second, "hub sessions cleaned after host revocation", func() bool {
			srv.hub.mu.Lock()
			defer srv.hub.mu.Unlock()
			return len(srv.hub.sessions) == 0
		})
	})

	t.Run("revoke_device", func(t *testing.T) {
		srv, _, _, _, userToken, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-rev-dev",
			Payload: dummyEnvelope(t, hostKey, "req-rev-dev", hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create request status %d", code)
		}
		hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-rev-dev/host", hostToken)
		defer hostConn.CloseNow()
		waitForHostAttached(t, srv, "req-rev-dev")

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-rev-dev/ready", macToken, &pb.ReadyRequest{
			DeviceId: macID,
		}, nil); code != http.StatusOK {
			t.Fatalf("ready status %d", code)
		}
		appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-rev-dev/app?attempt=1", macToken)
		defer appConn.CloseNow()
		waitForAppAttached(t, srv, "req-rev-dev", 1)

		hostClosed := make(chan error, 1)
		appClosed := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, err := hostConn.Read(ctx)
			hostClosed <- err
		}()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, err := appConn.Read(ctx)
			appClosed <- err
		}()

		if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+macID, userToken, nil, nil); code != http.StatusNoContent {
			t.Fatalf("revoke device status %d", code)
		}

		select {
		case err := <-appClosed:
			if err == nil {
				t.Fatal("expected app WS closed on device revocation")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for app WS close on device revocation")
		}
		select {
		case err := <-hostClosed:
			if websocket.CloseStatus(err) != CloseCodeAttemptAborted {
				t.Fatalf("expected host WS closed with CloseCodeAttemptAborted, got %v (%v)", websocket.CloseStatus(err), err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for host WS abort on device revocation")
		}

		// Lock should be released back to PENDING.
		var cur pb.AuthRequestRecord
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-rev-dev", hostToken, nil, &cur); code != http.StatusOK || cur.State != pb.RequestState_REQUEST_STATE_PENDING {
			t.Fatalf("expected PENDING after device revocation, got code=%d state=%v", code, cur.State)
		}
		waitUntil(t, 2*time.Second, "hub sessions cleaned after device revocation", func() bool {
			srv.hub.mu.Lock()
			defer srv.hub.mu.Unlock()
			return len(srv.hub.sessions) == 0
		})
	})
}

func TestDeleteAccountImmediatelyClosesLiveWebSockets(t *testing.T) {
	srv, _, _, _, userToken, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-del-ws",
		Payload: dummyEnvelope(t, hostKey, "req-del-ws", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}
	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-del-ws/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-del-ws")

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-del-ws/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-del-ws/app?attempt=1", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-del-ws", 1)

	hostClosed := make(chan error, 1)
	appClosed := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, err := hostConn.Read(ctx)
		hostClosed <- err
	}()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, err := appConn.Read(ctx)
		appClosed <- err
	}()

	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/account", userToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("delete account status %d", code)
	}

	for name, ch := range map[string]chan error{"host": hostClosed, "app": appClosed} {
		select {
		case err := <-ch:
			if websocket.CloseStatus(err) != CloseCodeRequestTerminal {
				t.Fatalf("expected %s WS closed with CloseCodeRequestTerminal, got %v (%v)", name, websocket.CloseStatus(err), err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s WS close on account deletion", name)
		}
	}

	srv.hub.mu.Lock()
	remainingSessions := len(srv.hub.sessions)
	srv.hub.mu.Unlock()
	if remainingSessions != 0 {
		t.Fatalf("expected 0 hub sessions after account deletion, got %d", remainingSessions)
	}
	srv.scheduler.mu.Lock()
	remainingLeases := len(srv.scheduler.leases)
	remainingDelivery := len(srv.scheduler.delivery)
	srv.scheduler.mu.Unlock()
	if remainingLeases != 0 || remainingDelivery != 0 {
		t.Fatalf("expected scheduler state cleared for deleted user, got leases=%d delivery=%d", remainingLeases, remainingDelivery)
	}
}

func TestCompleteRequestRejectsExpiredRequests(t *testing.T) {
	srv, store, clk, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-comp-exp",
		Payload: dummyEnvelope(t, hostKey, "req-comp-exp", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-comp-exp/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}

	// Advance past 24h expiry.
	clk.Advance(24 * time.Hour)

	if _, err := store.CompleteRequest(ctx, "req-comp-exp", 1, clk.Now()); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired from CompleteRequest on expired request, got %v", err)
	}
	rec, err := store.GetRequest(ctx, "req-comp-exp", clk.Now())
	if err != nil || rec.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected EXPIRED state after CompleteRequest expiry, got rec=%+v err=%v", rec, err)
	}
}

type snoozeRaceStore struct {
	*MemoryStore
	onGetRequest func(reqID string)
}

func (s *snoozeRaceStore) GetRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	if s.onGetRequest != nil {
		s.onGetRequest(requestID)
	}
	return s.MemoryStore.GetRequest(ctx, requestID, now)
}

func TestSchedulerSnoozeRaceDoesNotNotifyOrOverwriteSnooze(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	memStore := NewMemoryStore()
	raceStore := &snoozeRaceStore{MemoryStore: memStore}
	notif := &recordingNotifier{}
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv := NewServer(raceStore, clk, notif, nil, cfg)

	var devResp pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-1",
		ActiveSubscription: true,
	}, &devResp); code != http.StatusOK {
		t.Fatalf("dev session status %d", code)
	}
	var iosResp pb.RegisterDeviceResponse
	apns := "apns-tok"
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", devResp.SessionToken, &pb.RegisterDeviceRequest{
		Name:      "iPhone",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		ApnsToken: &apns,
	}, &iosResp); code != http.StatusCreated {
		t.Fatalf("register ios status %d", code)
	}
	now := clk.Now()
	if err := memStore.CreateRequest(context.Background(), &pb.AuthRequestRecord{
		Id:         "req-snooze-race",
		UserId:     "user-1",
		HostId:     "host-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(24 * time.Hour).Unix(),
		Payload:    &pb.SealedEnvelope{Version: protocol.EnvelopeVersionV1, Salt: make([]byte, protocol.KeySize), Ciphertext: make([]byte, 16)},
	}); err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}

	// Simulate a concurrent Snooze + ClearDelivery occurring right during Step's
	// pre-notify GetRequest re-check (after ListAllNonTerminalRequests returned PENDING).
	var triggered atomic.Bool
	raceStore.onGetRequest = func(reqID string) {
		if reqID == "req-snooze-race" && triggered.CompareAndSwap(false, true) {
			trig := clk.Now().Add(15 * time.Minute)
			_, _ = memStore.SnoozeRequest(context.Background(), "user-1", reqID, trig, trig.Add(5*time.Minute), clk.Now())
			srv.scheduler.ClearDelivery("user-1", reqID)
		}
	}

	srv.StepScheduler(context.Background())

	macC, pushC, _ := notif.counts()
	if macC != 0 || pushC != 0 {
		t.Fatalf("expected 0 notifications when request concurrently snoozed, got mac=%d push=%d", macC, pushC)
	}
	srv.scheduler.mu.Lock()
	_, stillTracked := srv.scheduler.delivery["req-snooze-race"]
	srv.scheduler.mu.Unlock()
	if stillTracked {
		t.Fatal("expected delivery map entry not to persist after concurrent snooze")
	}
}

func TestPresenceAckAuthorizationIgnoresOtherUserRequest(t *testing.T) {
	srv, _, clk, notif, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	// Create user-2 with their own macOS device.
	var devResp2 pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-2",
		ActiveSubscription: true,
	}, &devResp2); code != http.StatusOK {
		t.Fatalf("user-2 dev session status %d", code)
	}
	var mac2Resp pb.RegisterDeviceResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", devResp2.SessionToken, &pb.RegisterDeviceRequest{
		Name:     "User2 Mac",
		Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &mac2Resp); code != http.StatusCreated {
		t.Fatalf("register mac2 status %d", code)
	}

	// user-1's Mac comes online unlocked and receives notification for req-authz.
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, &pb.UpdatePresenceRequest{
		Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
	}, nil); code != http.StatusNoContent {
		t.Fatalf("presence status %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-authz",
		Payload: dummyEnvelope(t, hostKey, "req-authz", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// user-2's Mac attempts to ack user-1's request ID.
	clk.Advance(5 * time.Second)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+mac2Resp.Device.Id+"/presence", mac2Resp.DeviceToken, &pb.UpdatePresenceRequest{
		Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		ShownRequestIds: []string{"req-authz"},
	}, nil); code != http.StatusNoContent {
		t.Fatalf("user-2 presence status %d", code)
	}

	// Advance past 10s MacAckTimeout: because user-2 cannot ack user-1's request, mobile escalation MUST fire!
	clk.Advance(6 * time.Second)
	srv.StepScheduler(ctx)
	_, pushC, _ := notif.counts()
	if pushC != 1 {
		t.Fatalf("expected mobile push escalation because cross-user ack must be ignored, got push=%d", pushC)
	}
}

func TestMemoryStoreRejectsTokenCollisionsAndBadPollTokenLength(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := store.EnsureAccount(ctx, "user-1", now.Add(time.Hour), now); err != nil {
		t.Fatalf("EnsureAccount user-1: %v", err)
	}
	if err := store.EnsureAccount(ctx, "user-2", now.Add(time.Hour), now); err != nil {
		t.Fatalf("EnsureAccount user-2: %v", err)
	}

	_, sharedHash, err := e2ee.GenerateOpaqueToken()
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	if err := store.CreateUserSession(ctx, "user-1", sharedHash); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	if err := store.CreateUserSession(ctx, "user-2", sharedHash); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate user session token hash, got %v", err)
	}
	if err := store.CreateDevice(ctx, &StoredDevice{ID: "dev-col", UserID: "user-2", Name: "Mac", Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS}, sharedHash); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate device token hash, got %v", err)
	}
	// Verify original principal wasn't overwritten.
	p, err := store.LookupToken(ctx, sharedHash)
	if err != nil || p.UserID != "user-1" || p.Kind != PrincipalUser {
		t.Fatalf("expected user-1 principal preserved, got %+v err=%v", p, err)
	}

	// Pairing poll rejects wrong-length or mismatched poll token hashes.
	validPollHash := sha256.Sum256([]byte("secret-poll-token"))
	if err := store.CreatePairingSession(ctx, &PairingSession{
		LookupID:      "pair-ct",
		PollTokenHash: validPollHash[:],
		ExpiresAt:     now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}
	if _, err := store.PollPairingSession(ctx, "pair-ct", []byte("short"), now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for short poll token hash, got %v", err)
	}
	wrongHash := sha256.Sum256([]byte("wrong-poll-token"))
	if _, err := store.PollPairingSession(ctx, "pair-ct", wrongHash[:], now); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong poll token hash, got %v", err)
	}
	if sess, err := store.PollPairingSession(ctx, "pair-ct", validPollHash[:], now); err != nil || sess.LookupID != "pair-ct" {
		t.Fatalf("expected valid poll token hash to succeed, got sess=%+v err=%v", sess, err)
	}
}

func TestWebSocketRejectsCrossOrigin(t *testing.T) {
	srv, _, _, _, _, _, _, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-origin",
		Payload: dummyEnvelope(t, hostKey, "req-origin", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/sessions/req-origin/host"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization":          []string{"Bearer " + hostToken},
			"Origin":                 []string{"https://evil.example"},
			protocol.HostNonceHeader: []string{base64.RawURLEncoding.EncodeToString(randomSessionNonce(t))},
		},
	})
	if err == nil {
		t.Fatal("expected cross-origin WebSocket dial to be rejected")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-origin WebSocket, got resp=%+v err=%v", resp, err)
	}
}

func TestHostNonceHandshakeValidationAndRelay(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-nonce-ws",
		Payload: dummyEnvelope(t, hostKey, "req-nonce-ws", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// Missing, malformed, padded, or wrong-length X-Host-Nonce must return 400 INVALID_REQUEST.
	for _, tc := range []struct {
		name   string
		header string
	}{
		{name: "missing", header: ""},
		{name: "bad_base64", header: "not!valid!base64"},
		{name: "padded_base64", header: base64.URLEncoding.EncodeToString(make([]byte, protocol.SessionNonceSize))},
		{name: "short_16", header: base64.RawURLEncoding.EncodeToString(make([]byte, 16))},
		{name: "long_33", header: base64.RawURLEncoding.EncodeToString(make([]byte, 33))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/sessions/req-nonce-ws/host", nil)
			req.Header.Set("Authorization", "Bearer "+hostToken)
			if tc.header != "" {
				req.Header.Set(protocol.HostNonceHeader, tc.header)
			}
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s X-Host-Nonce, got %d", tc.name, rec.Code)
			}
			var errResp pb.ErrorResponse
			if err := proto.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("unmarshal error response: %v", err)
			}
			if errResp.Code != pb.ErrorCode_ERROR_CODE_INVALID_REQUEST {
				t.Fatalf("expected ERROR_CODE_INVALID_REQUEST, got %v", errResp.Code)
			}
		})
	}

	// Valid 32-byte X-Host-Nonce succeeds and is forwarded in /app upgrade response header.
	hostNonce := randomSessionNonce(t)
	encodedHostNonce := base64.RawURLEncoding.EncodeToString(hostNonce)
	hostConn, _ := dialTestWSWithHeader(t, ts.URL, "/v1/sessions/req-nonce-ws/host", hostToken, http.Header{
		protocol.HostNonceHeader: []string{encodedHostNonce},
	})
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-nonce-ws")

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-nonce-ws/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn, appResp := dialTestWSWithHeader(t, ts.URL, "/v1/sessions/req-nonce-ws/app?attempt=1", macToken, nil)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-nonce-ws", 1)

	if got := appResp.Header.Get(protocol.HostNonceHeader); got != encodedHostNonce {
		t.Fatalf("expected app upgrade %s=%q, got %q", protocol.HostNonceHeader, encodedHostNonce, got)
	}

	// If an online host session somehow lacks a valid hostNonce, /app must return 503 and release lock.
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-missing-host-nonce",
		Payload: dummyEnvelope(t, hostKey, "req-missing-host-nonce", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create req-missing-host-nonce status %d", code)
	}
	hostConn2 := dialTestWS(t, ts.URL, "/v1/sessions/req-missing-host-nonce/host", hostToken)
	defer hostConn2.CloseNow()
	waitForHostAttached(t, srv, "req-missing-host-nonce")
	srv.hub.mu.Lock()
	sess2 := srv.hub.sessions["req-missing-host-nonce"]
	srv.hub.mu.Unlock()
	sess2.mu.Lock()
	sess2.hostNonce = nil
	sess2.mu.Unlock()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-missing-host-nonce/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	var errResp pb.ErrorResponse
	code := doProto(t, srv.Handler(), http.MethodGet, "/v1/sessions/req-missing-host-nonce/app?attempt=1", macToken, nil, &errResp)
	if code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
		t.Fatalf("expected 503 SERVICE_UNREACHABLE when hostNonce empty, got code=%d err=%+v", code, &errResp)
	}
}

func TestScopedRevocationDoesNotAffectOtherUserWithSameID(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create User A and User B sessions.
	var userASess, userBSess pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-a",
		ActiveSubscription: true,
	}, &userASess); code != http.StatusOK {
		t.Fatalf("user-a session status %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-b",
		ActiveSubscription: true,
	}, &userBSess); code != http.StatusOK {
		t.Fatalf("user-b session status %d", code)
	}

	const sharedID = "shared-id"

	// User A pairs host "shared-id".
	acctKeyA, _ := e2ee.GenerateAccountKey()
	hostPairA, _ := e2ee.StartHostPairing("host-a")
	var initA pb.PairingInitResponse
	doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
		LookupId:         hostPairA.LookupID,
		HostEphemeralPub: hostPairA.PublicKey,
		PubMac:           hostPairA.PubMAC,
		HostName:         hostPairA.HostName,
	}, &initA)
	var viewA pb.PairingSessionView
	doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPairA.LookupID, userASess.SessionToken, nil, &viewA)
	hostKeyA, _ := e2ee.DeriveHostKey(acctKeyA, sharedID)
	rawHostTokenA, hashHostTokenA, _ := e2ee.GenerateOpaqueToken()
	encA, ctA, _ := e2ee.SealPairingSecret(hostPairA.Code, &viewA, &pb.PairingSecretPayload{
		HostId:    sharedID,
		HostKey:   hostKeyA,
		HostToken: rawHostTokenA,
		UserId:    "user-a",
	})
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPairA.LookupID+"/approve", userASess.SessionToken, &pb.PairingApproveRequest{
		HostId:         sharedID,
		HpkeEnc:        encA,
		HpkeCiphertext: ctA,
		HostName:       viewA.HostName,
		HostTokenHash:  hashHostTokenA,
	}, nil); code != http.StatusOK {
		t.Fatalf("approve host A status %d", code)
	}

	// User B pairs host "host-b" and registers device "shared-id".
	acctKeyB, _ := e2ee.GenerateAccountKey()
	hostPairB, _ := e2ee.StartHostPairing("host-b")
	var initB pb.PairingInitResponse
	doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
		LookupId:         hostPairB.LookupID,
		HostEphemeralPub: hostPairB.PublicKey,
		PubMac:           hostPairB.PubMAC,
		HostName:         hostPairB.HostName,
	}, &initB)
	var viewB pb.PairingSessionView
	doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPairB.LookupID, userBSess.SessionToken, nil, &viewB)
	hostKeyB, _ := e2ee.DeriveHostKey(acctKeyB, "host-b")
	rawHostTokenB, hashHostTokenB, _ := e2ee.GenerateOpaqueToken()
	encB, ctB, _ := e2ee.SealPairingSecret(hostPairB.Code, &viewB, &pb.PairingSecretPayload{
		HostId:    "host-b",
		HostKey:   hostKeyB,
		HostToken: rawHostTokenB,
		UserId:    "user-b",
	})
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPairB.LookupID+"/approve", userBSess.SessionToken, &pb.PairingApproveRequest{
		HostId:         "host-b",
		HpkeEnc:        encB,
		HpkeCiphertext: ctB,
		HostName:       viewB.HostName,
		HostTokenHash:  hashHostTokenB,
	}, nil); code != http.StatusOK {
		t.Fatalf("approve host B status %d", code)
	}

	devTokenB, devHashB, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreateDevice(ctx, &StoredDevice{
		ID:        sharedID,
		UserID:    "user-b",
		Name:      "User B Mac",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		CreatedAt: clk.Now(),
	}, devHashB); err != nil {
		t.Fatalf("CreateDevice user-b shared-id: %v", err)
	}

	// Start active sessions for both User A (host="shared-id") and User B (host="host-b", device="shared-id").
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", rawHostTokenA, &pb.CreateRequestRequest{
		Id:      "req-a",
		Payload: dummyEnvelope(t, hostKeyA, "req-a", sharedID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create req-a status %d", code)
	}
	hostConnA := dialTestWS(t, ts.URL, "/v1/sessions/req-a/host", rawHostTokenA)
	defer hostConnA.CloseNow()
	waitForHostAttached(t, srv, "req-a")

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", rawHostTokenB, &pb.CreateRequestRequest{
		Id:      "req-b",
		Payload: dummyEnvelope(t, hostKeyB, "req-b", "host-b"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create req-b status %d", code)
	}
	hostConnB := dialTestWS(t, ts.URL, "/v1/sessions/req-b/host", rawHostTokenB)
	defer hostConnB.CloseNow()
	waitForHostAttached(t, srv, "req-b")
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-b/ready", devTokenB, &pb.ReadyRequest{
		DeviceId: sharedID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready req-b status %d", code)
	}
	appConnB := dialTestWS(t, ts.URL, "/v1/sessions/req-b/app?attempt=1", devTokenB)
	defer appConnB.CloseNow()
	waitForAppAttached(t, srv, "req-b", 1)

	hostAClosed := make(chan error, 1)
	go func() {
		readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, _, err := hostConnA.Read(readCtx)
		hostAClosed <- err
	}()

	// User A revokes "shared-id".
	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+sharedID, userASess.SessionToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("user-a revoke shared-id status %d", code)
	}

	// User A's host WS must be closed and host token revoked.
	select {
	case err := <-hostAClosed:
		if websocket.CloseStatus(err) != CloseCodeRequestTerminal {
			t.Fatalf("expected user-a host WS closed with CloseCodeRequestTerminal, got %v (err=%v)", websocket.CloseStatus(err), err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for user-a host WS close")
	}
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-a", rawHostTokenA, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected user-a host token 401 after revocation, got %d", code)
	}

	// User B's device token and active WS session MUST remain completely untouched!
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-b", devTokenB, nil, nil); code != http.StatusOK {
		t.Fatalf("expected user-b device token still valid (200), got %d", code)
	}
	wfBytes, err := proto.Marshal(&pb.WireFrame{
		RequestId: "req-b",
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: randomSessionNonce(t),
		AppNonce:  randomSessionNonce(t),
	})
	if err != nil {
		t.Fatalf("marshal WireFrame: %v", err)
	}
	ioCtx, cancelIO := context.WithTimeout(ctx, 2*time.Second)
	defer cancelIO()
	if err := appConnB.Write(ioCtx, websocket.MessageBinary, wfBytes); err != nil {
		t.Fatalf("expected user-b appConnB write to succeed after user-a revocation, got %v", err)
	}
	if msgType, gotBytes, err := hostConnB.Read(ioCtx); err != nil || msgType != websocket.MessageBinary || !bytes.Equal(gotBytes, wfBytes) {
		t.Fatalf("expected user-b hostConnB to receive forwarded frame, got type=%v err=%v", msgType, err)
	}
}

type revokeRaceStore struct {
	*MemoryStore
	onIsHostActive   func(ctx context.Context, userID, hostID string, active bool)
	onIsDeviceActive func(ctx context.Context, userID, deviceID string, active bool)
}

func (s *revokeRaceStore) IsHostActive(ctx context.Context, userID, hostID string) (bool, error) {
	active, err := s.MemoryStore.IsHostActive(ctx, userID, hostID)
	if err == nil && s.onIsHostActive != nil {
		s.onIsHostActive(ctx, userID, hostID, active)
	}
	return active, err
}

func (s *revokeRaceStore) IsDeviceActive(ctx context.Context, userID, deviceID string) (bool, error) {
	active, err := s.MemoryStore.IsDeviceActive(ctx, userID, deviceID)
	if err == nil && s.onIsDeviceActive != nil {
		s.onIsDeviceActive(ctx, userID, deviceID, active)
	}
	return active, err
}

func setupEnvWithStore(t *testing.T, customStore Store) (srv *Server, userToken, macID, macToken, hostID, hostToken string, hostKey []byte) {
	t.Helper()
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv = NewServer(customStore, clk, &recordingNotifier{}, nil, cfg)

	var devResp pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-1",
		ActiveSubscription: true,
	}, &devResp); code != http.StatusOK {
		t.Fatalf("dev session status %d", code)
	}
	userToken = devResp.SessionToken

	var macResp pb.RegisterDeviceResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", userToken, &pb.RegisterDeviceRequest{
		Name:     "Nick Mac",
		Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &macResp); code != http.StatusCreated {
		t.Fatalf("register mac status %d", code)
	}
	macID, macToken = macResp.Device.Id, macResp.DeviceToken

	acctKey, _ := e2ee.GenerateAccountKey()
	hostPair, _ := e2ee.StartHostPairing("devbox")
	var initResp pb.PairingInitResponse
	doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
		LookupId:         hostPair.LookupID,
		HostEphemeralPub: hostPair.PublicKey,
		PubMac:           hostPair.PubMAC,
		HostName:         hostPair.HostName,
	}, &initResp)
	var view pb.PairingSessionView
	doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPair.LookupID, macToken, nil, &view)
	hostID = "host-race"
	hostKey, _ = e2ee.DeriveHostKey(acctKey, hostID)
	rawHostToken, hostTokenHash, _ := e2ee.GenerateOpaqueToken()
	enc, ct, _ := e2ee.SealPairingSecret(hostPair.Code, &view, &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   hostKey,
		HostToken: rawHostToken,
		UserId:    "user-1",
	})
	doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPair.LookupID+"/approve", macToken, &pb.PairingApproveRequest{
		HostId:         hostID,
		HpkeEnc:        enc,
		HpkeCiphertext: ct,
		HostName:       view.HostName,
		HostTokenHash:  hostTokenHash,
	}, nil)
	hostToken = rawHostToken
	return
}

func TestInFlightRevocationDuringWebSocketUpgradePreventsAttachment(t *testing.T) {
	t.Run("host_revoked_during_upgrade", func(t *testing.T) {
		memStore := NewMemoryStore()
		raceStore := &revokeRaceStore{MemoryStore: memStore}
		srv, userToken, _, _, hostID, hostToken, hostKey := setupEnvWithStore(t, raceStore)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-host-race",
			Payload: dummyEnvelope(t, hostKey, "req-host-race", hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create request status %d", code)
		}

		// Trigger revocation right after the post-upgrade IsHostActive returns true
		// (while the reservation is registered in sessionHub and before attachHost).
		var calls atomic.Int32
		raceStore.onIsHostActive = func(_ context.Context, _ string, targetHostID string, active bool) {
			if targetHostID == hostID && active && calls.Add(1) == 2 {
				if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+hostID, userToken, nil, nil); code != http.StatusNoContent {
					t.Errorf("concurrent host revoke status %d", code)
				}
			}
		}

		hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-host-race/host", hostToken)
		defer hostConn.CloseNow()

		readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, err := hostConn.Read(readCtx)
		if websocket.CloseStatus(err) != CloseCodeRequestTerminal {
			t.Fatalf("expected accepted host WS closed with CloseCodeRequestTerminal after in-flight revocation, got %v (err=%v)", websocket.CloseStatus(err), err)
		}

		if srv.hub.hasOnlineHost("req-host-race") {
			t.Fatal("expected host NOT to be attached after in-flight revocation")
		}
		srv.hub.mu.Lock()
		sessionsLen := len(srv.hub.sessions)
		reservationsLen := len(srv.hub.reservations)
		srv.hub.mu.Unlock()
		if sessionsLen != 0 || reservationsLen != 0 {
			t.Fatalf("expected clean hub after aborted host attach, got sessions=%d reservations=%d", sessionsLen, reservationsLen)
		}
	})

	t.Run("device_revoked_during_upgrade", func(t *testing.T) {
		memStore := NewMemoryStore()
		raceStore := &revokeRaceStore{MemoryStore: memStore}
		srv, userToken, macID, macToken, hostID, hostToken, hostKey := setupEnvWithStore(t, raceStore)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-dev-race",
			Payload: dummyEnvelope(t, hostKey, "req-dev-race", hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create request status %d", code)
		}
		hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-dev-race/host", hostToken)
		defer hostConn.CloseNow()
		waitForHostAttached(t, srv, "req-dev-race")

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-dev-race/ready", macToken, &pb.ReadyRequest{
			DeviceId: macID,
		}, nil); code != http.StatusOK {
			t.Fatalf("ready status %d", code)
		}

		// Trigger device revocation right after the post-upgrade IsDeviceActive returns true
		// (while the app reservation is in-flight and before completeAppAttach).
		var calls atomic.Int32
		raceStore.onIsDeviceActive = func(_ context.Context, _ string, targetDevID string, active bool) {
			if targetDevID == macID && active && calls.Add(1) == 2 {
				if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+macID, userToken, nil, nil); code != http.StatusNoContent {
					t.Errorf("concurrent device revoke status %d", code)
				}
			}
		}

		appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-dev-race/app?attempt=1", macToken)
		defer appConn.CloseNow()

		readCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, err := appConn.Read(readCtx)
		if websocket.CloseStatus(err) != CloseCodeAttemptAborted {
			t.Fatalf("expected accepted app WS closed with CloseCodeAttemptAborted after in-flight revocation, got %v (err=%v)", websocket.CloseStatus(err), err)
		}

		srv.hub.mu.Lock()
		sess := srv.hub.sessions["req-dev-race"]
		reservationsLen := len(srv.hub.reservations)
		srv.hub.mu.Unlock()
		if sess == nil {
			t.Fatal("expected host session to remain online after device revocation before attach")
		}
		sess.mu.Lock()
		appAttached := sess.app != nil
		reserving := sess.appReservingAttempt
		sess.mu.Unlock()
		if appAttached || reserving != 0 || reservationsLen != 0 {
			t.Fatalf("expected no app attached and reservations cleared, got appAttached=%v reserving=%d reservations=%d", appAttached, reserving, reservationsLen)
		}

		var cur pb.AuthRequestRecord
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-dev-race", hostToken, nil, &cur); code != http.StatusOK || cur.State != pb.RequestState_REQUEST_STATE_PENDING {
			t.Fatalf("expected request returned to PENDING after revoked app attach aborted, got code=%d state=%v", code, cur.State)
		}
	})
}

func TestTryReleaseStaleAttemptMutualExclusionAndForwardingGuards(t *testing.T) {
	srv, _, clk, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-lease-mutex",
		Payload: dummyEnvelope(t, hostKey, "req-lease-mutex", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}
	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-lease-mutex/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-lease-mutex")

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-lease-mutex/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}

	// 1. While app handshake reservation is in-flight, TryReleaseStaleAttempt MUST refuse to release.
	sess, res, _, hostOnline, ok := srv.hub.reserveAppAttempt("req-lease-mutex", "user-1", macID, 1)
	if !hostOnline || !ok {
		t.Fatalf("expected reserveAppAttempt to succeed, got hostOnline=%v ok=%v", hostOnline, ok)
	}
	var releaseCalled atomic.Int32
	if srv.hub.TryReleaseStaleAttempt("req-lease-mutex", 1, func() error {
		releaseCalled.Add(1)
		return nil
	}) {
		t.Fatal("expected TryReleaseStaleAttempt to refuse release while app handshake is reserving")
	}
	if releaseCalled.Load() != 0 {
		t.Fatalf("expected releaseFn not called while reserving, got %d", releaseCalled.Load())
	}

	// Advance 30s and run Scheduler.Step while reserving -> still must NOT release!
	clk.Advance(30 * time.Second)
	srv.StepScheduler(context.Background())
	var cur pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-lease-mutex", hostToken, nil, &cur); code != http.StatusOK || cur.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		t.Fatalf("expected IN_PROGRESS while app reserving, got code=%d state=%v", code, cur.State)
	}

	// Roll back reservation (simulating aborted upgrade), then Scheduler.Step releases via TryReleaseStaleAttempt.
	srv.hub.rollbackAppAttempt("req-lease-mutex", sess, 1, res)
	srv.StepScheduler(context.Background())

	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-lease-mutex", hostToken, nil, &cur); code != http.StatusOK || cur.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected PENDING after stale release, got code=%d state=%v", code, cur.State)
	}

	// 2. Late attach for attempt 1 MUST be blocked by sess.attachedAttempt == 1.
	_, _, _, hostOnline, ok = srv.hub.reserveAppAttempt("req-lease-mutex", "user-1", macID, 1)
	if !hostOnline || ok {
		t.Fatalf("expected late reserveAppAttempt(attempt=1) to be rejected after release, got hostOnline=%v ok=%v", hostOnline, ok)
	}

	// 3. Re-acquire ready (attempt 2), attach real app WS, and verify TryReleaseStaleAttempt refuses while attached.
	var ready2 pb.ReadyResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-lease-mutex/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, &ready2); code != http.StatusOK || ready2.Request.Attempt != 2 {
		t.Fatalf("ready2 status %d resp=%+v", code, &ready2)
	}
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-lease-mutex/app?attempt=2", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-lease-mutex", 2)

	if srv.hub.TryReleaseStaleAttempt("req-lease-mutex", 2, func() error {
		releaseCalled.Add(1)
		return nil
	}) {
		t.Fatal("expected TryReleaseStaleAttempt to refuse release while app WS is attached")
	}
	if releaseCalled.Load() != 0 {
		t.Fatalf("expected releaseFn not called while attached, got %d", releaseCalled.Load())
	}

	// 4. Forwarding guard: if sess.attempt advances (or sess.app is no longer this socket),
	// sending a frame on the stale app WS closes it with CloseCodeAttemptAborted instead of forwarding to host.
	sess.mu.Lock()
	sess.attempt = 3
	sess.mu.Unlock()

	wfBytes, err := proto.Marshal(&pb.WireFrame{
		RequestId: "req-lease-mutex",
		Attempt:   2,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: randomSessionNonce(t),
		AppNonce:  randomSessionNonce(t),
	})
	if err != nil {
		t.Fatalf("marshal WireFrame: %v", err)
	}
	ioCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := appConn.Write(ioCtx, websocket.MessageBinary, wfBytes); err != nil {
		t.Fatalf("appConn write: %v", err)
	}
	_, _, readErr := appConn.Read(ioCtx)
	if websocket.CloseStatus(readErr) != CloseCodeAttemptAborted {
		t.Fatalf("expected CloseCodeAttemptAborted on stale attempt forward, got %v (err=%v)", websocket.CloseStatus(readErr), readErr)
	}
}

func isCanonicalUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	return true
}

type revokedCodeCall struct {
	expectedSubject string
	code            string
}

type mockAppleVerifier struct {
	mu           sync.Mutex
	subjects     map[string]string
	revokeErr    error
	revokedCodes []revokedCodeCall
}

func (m *mockAppleVerifier) VerifyIdentityToken(_ context.Context, token string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sub, ok := m.subjects[token]; ok {
		return sub, nil
	}
	return "", ErrUnauthorized
}

func (m *mockAppleVerifier) RevokeAuthorizationCode(_ context.Context, expectedAppleSubject, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedCodes = append(m.revokedCodes, revokedCodeCall{
		expectedSubject: expectedAppleSubject,
		code:            code,
	})
	return m.revokeErr
}

func TestSignInWithAppleAndUnconfiguredVerifier503(t *testing.T) {
	t.Run("unconfigured_prod_returns_503_and_gates_dev_delete", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		cfg := DefaultConfig() // EnableDevAuth=false, verifiers nil
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

		var errResp pb.ErrorResponse
		code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:apple-sub-1",
			DeviceName:    "iPhone 16",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &errResp)
		if code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
			t.Fatalf("expected 503 SERVICE_UNREACHABLE on unconfigured POST /v1/auth/apple, got code=%d err=%+v", code, &errResp)
		}

		// DELETE /v1/account must be 404 when !EnableDevAuth.
		if err := store.EnsureAccount(context.Background(), "user-prod", clk.Now().Add(time.Hour), clk.Now()); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		tok, hash, err := e2ee.GenerateOpaqueToken()
		if err != nil {
			t.Fatalf("GenerateOpaqueToken: %v", err)
		}
		if err := store.CreateUserSession(context.Background(), "user-prod", hash); err != nil {
			t.Fatalf("CreateUserSession: %v", err)
		}
		if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/account", tok, nil, nil); code != http.StatusNotFound {
			t.Fatalf("expected 404 for DELETE /v1/account when !EnableDevAuth, got %d", code)
		}
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
			UserId:             "user-prod",
			ActiveSubscription: true,
		}, nil); code != http.StatusNotFound {
			t.Fatalf("expected 404 for POST /v1/dev/session when !EnableDevAuth, got %d", code)
		}
	})

	t.Run("dev_auth_subject_uuid_and_distinct_devices_on_signin", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		cfg := DefaultConfig()
		cfg.EnableDevAuth = true
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

		// Invalid token fails with 401.
		var errResp pb.ErrorResponse
		code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "not-a-valid-dev-token",
			DeviceName:    "iPhone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &errResp)
		if code != http.StatusUnauthorized || errResp.Code != pb.ErrorCode_ERROR_CODE_UNAUTHORIZED {
			t.Fatalf("expected 401 UNAUTHORIZED for invalid dev token, got code=%d err=%+v", code, &errResp)
		}

		// First sign-in mints canonical UUID v4 user_id and registers device.
		var resp1 pb.AppleAuthResponse
		code = doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:apple-subject-001",
			DeviceName:    "iPhone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &resp1)
		if code != http.StatusOK {
			t.Fatalf("first apple sign-in status %d", code)
		}
		if !isCanonicalUUIDv4(resp1.UserId) {
			t.Fatalf("expected canonical UUID v4 user_id, got %q", resp1.UserId)
		}
		if resp1.Device == nil || resp1.Device.Id == "" || resp1.DeviceToken == "" {
			t.Fatalf("unexpected device response: %+v", &resp1)
		}
		if resp1.Entitlement == nil || resp1.Entitlement.Active || resp1.Entitlement.EntitledUntil != 0 {
			t.Fatalf("expected inactive zero entitlement on new account, got %+v", resp1.Entitlement)
		}

		// Second sign-in with the same name ("iPhone") and platform under the same Apple subject
		// mints a distinct device_id and device_token so both devices remain active!
		var resp2 pb.AppleAuthResponse
		code = doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:apple-subject-001",
			DeviceName:    "iPhone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &resp2)
		if code != http.StatusOK {
			t.Fatalf("second iPhone apple sign-in status %d", code)
		}
		if resp2.UserId != resp1.UserId {
			t.Fatalf("expected same user_id=%s, got %s", resp1.UserId, resp2.UserId)
		}
		if resp2.Device == nil || resp2.Device.Id == "" || resp2.Device.Id == resp1.Device.Id {
			t.Fatalf("expected distinct device_id for second iPhone, got resp1=%s resp2=%+v", resp1.Device.Id, resp2.Device)
		}
		if resp2.DeviceToken == "" || resp2.DeviceToken == resp1.DeviceToken {
			t.Fatal("expected distinct device_token for second iPhone")
		}
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", resp1.DeviceToken, nil, nil); code != http.StatusOK {
			t.Fatalf("expected first iPhone token to stay active (200), got %d", code)
		}
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", resp2.DeviceToken, nil, nil); code != http.StatusOK {
			t.Fatalf("expected second iPhone token to be active (200), got %d", code)
		}

		// Sign-in on third device (Mac) under same Apple subject keeps same user_id and adds third device.
		var resp3 pb.AppleAuthResponse
		code = doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:apple-subject-001",
			DeviceName:    "Nick MacBook",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		}, &resp3)
		if code != http.StatusOK {
			t.Fatalf("third device sign-in status %d", code)
		}
		if resp3.UserId != resp1.UserId || resp3.Device.Id == resp1.Device.Id || resp3.Device.Id == resp2.Device.Id {
			t.Fatalf("expected same user_id and distinct mac device_id, got resp3=%+v", &resp3)
		}
		var listResp pb.ListDevicesResponse
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", resp3.DeviceToken, nil, &listResp); code != http.StatusOK {
			t.Fatalf("list devices status %d", code)
		}
		if len(listResp.Devices) != 3 {
			t.Fatalf("expected 3 active devices on account (two iPhones + Mac), got %d", len(listResp.Devices))
		}
	})
}

func TestUpdateDeviceAPNsTokenUniqueness(t *testing.T) {
	srv, store, _, _, userToken, macID, macToken, iosID, iosToken, _, hostToken, _ := setupTestEnv(t)
	ctx := context.Background()

	// Host token rejected.
	if code := doProto(t, srv.Handler(), http.MethodPut, "/v1/devices/"+iosID+"/apns-token", hostToken, &pb.UpdateAPNsTokenRequest{
		ApnsToken: "apns-tok-1",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for host token updating APNs token, got %d", code)
	}

	// Mismatched device ID rejected.
	if code := doProto(t, srv.Handler(), http.MethodPut, "/v1/devices/"+macID+"/apns-token", iosToken, &pb.UpdateAPNsTokenRequest{
		ApnsToken: "apns-tok-1",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched device ID, got %d", code)
	}

	// User token (not PrincipalDevice) rejected.
	if code := doProto(t, srv.Handler(), http.MethodPut, "/v1/devices/"+iosID+"/apns-token", userToken, &pb.UpdateAPNsTokenRequest{
		ApnsToken: "apns-tok-1",
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for user token updating APNs token, got %d", code)
	}

	// Register a second iOS device on user-1 and verify APNs token uniqueness per account.
	var ios2Resp pb.RegisterDeviceResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", userToken, &pb.RegisterDeviceRequest{
		Name:     "Nick iPad",
		Platform: pb.DevicePlatform_DEVICE_PLATFORM_IPADOS,
	}, &ios2Resp); code != http.StatusCreated {
		t.Fatalf("register ipad status %d", code)
	}

	const rotatedToken = "apns-rotated-token-xyz"
	if code := doProto(t, srv.Handler(), http.MethodPut, "/v1/devices/"+iosID+"/apns-token", iosToken, &pb.UpdateAPNsTokenRequest{
		ApnsToken: rotatedToken,
	}, nil); code != http.StatusNoContent {
		t.Fatalf("update ios1 apns token status %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPut, "/v1/devices/"+ios2Resp.Device.Id+"/apns-token", ios2Resp.DeviceToken, &pb.UpdateAPNsTokenRequest{
		ApnsToken: rotatedToken,
	}, nil); code != http.StatusNoContent {
		t.Fatalf("update ipad apns token status %d", code)
	}

	devs, _, err := store.ListDevicesAndHosts(ctx, "user-1")
	if err != nil {
		t.Fatalf("ListDevicesAndHosts: %v", err)
	}
	byID := make(map[string]*StoredDevice, len(devs))
	for _, d := range devs {
		byID[d.ID] = d
	}
	if byID[iosID].APNSToken != "" {
		t.Fatalf("expected duplicate APNs token cleared on older device %s, got %q", iosID, byID[iosID].APNSToken)
	}
	if byID[ios2Resp.Device.Id].APNSToken != rotatedToken {
		t.Fatalf("expected new device %s to hold %q, got %q", ios2Resp.Device.Id, rotatedToken, byID[ios2Resp.Device.Id].APNSToken)
	}
	_ = macToken
}

func TestAppStoreVerifyRestoreAndBillingStatus(t *testing.T) {
	t.Run("unconfigured_appstore_verifier_returns_503", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		cfg := DefaultConfig()
		cfg.AppleAuthVerifier = &mockAppleVerifier{subjects: map[string]string{"tok-a": "sub-a"}}
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

		var authResp pb.AppleAuthResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "tok-a",
			DeviceName:    "iPhone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &authResp); code != http.StatusOK {
			t.Fatalf("apple sign-in status %d", code)
		}

		for _, path := range []string{"/v1/billing/appstore/verify", "/v1/billing/appstore/restore"} {
			var errResp pb.ErrorResponse
			code := doProto(t, srv.Handler(), http.MethodPost, path, authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
				SignedTransactionJws: "dev-jws:tx-1",
			}, &errResp)
			if code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
				t.Fatalf("expected 503 SERVICE_UNREACHABLE on %s, got code=%d err=%+v", path, code, &errResp)
			}
		}
	})

	t.Run("verify_rejects_cross_account_and_restore_transfers_atomically", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		cfg := DefaultConfig()
		cfg.EnableDevAuth = true
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

		var authA, authB pb.AppleAuthResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:sub-a",
			DeviceName:    "A-Phone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &authA); code != http.StatusOK {
			t.Fatalf("authA status %d", code)
		}
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:sub-b",
			DeviceName:    "B-Phone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &authB); code != http.StatusOK {
			t.Fatalf("authB status %d", code)
		}

		// Initial billing status is inactive.
		var statusA pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &statusA); code != http.StatusOK {
			t.Fatalf("billing status A: %d", code)
		}
		if statusA.Active || statusA.EntitledUntil != 0 {
			t.Fatalf("expected inactive initial entitlement, got %+v", &statusA)
		}

		// Mismatched ProductID is rejected with 400 Bad Request (ERROR_CODE_INVALID_REQUEST).
		futureSec := clk.Now().Add(365 * 24 * time.Hour).Unix()
		var errResp pb.ErrorResponse
		for _, path := range []string{"/v1/billing/appstore/verify", "/v1/billing/appstore/restore"} {
			errResp.Reset()
			if code := doProto(t, srv.Handler(), http.MethodPost, path, authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
				SignedTransactionJws: "dev-jws:tx-bad-prod:" + authA.UserId + ":" + formatInt64(futureSec) + ":com.wrong.product",
			}, &errResp); code != http.StatusBadRequest || errResp.Code != pb.ErrorCode_ERROR_CODE_INVALID_REQUEST {
				t.Fatalf("expected 400 INVALID_REQUEST on product_id mismatch for %s, got code=%d err=%+v", path, code, &errResp)
			}
		}

		// Transaction carrying a different AppAccountToken (authB.UserId) on verify is rejected with 409 Conflict.
		errResp.Reset()
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: "dev-jws:tx-mismatch:" + authB.UserId + ":" + formatInt64(futureSec),
		}, &errResp); code != http.StatusConflict || errResp.Code != pb.ErrorCode_ERROR_CODE_CONFLICT {
			t.Fatalf("expected 409 CONFLICT on appAccountToken mismatch, got code=%d err=%+v", code, &errResp)
		}

		// User A verifies tx-bound (with appAccountToken == authA.UserId) -> succeeds and activates User A.
		var verifyA pb.EntitlementStatus
		jwsBoundToA := "dev-jws:tx-bound:" + authA.UserId + ":" + formatInt64(futureSec)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: jwsBoundToA,
		}, &verifyA); code != http.StatusOK {
			t.Fatalf("verifyA status %d", code)
		}
		if !verifyA.Active || verifyA.EntitledUntil != futureSec {
			t.Fatalf("expected active entitlement until %d, got %+v", futureSec, &verifyA)
		}

		// User B calling verify on tx-bound (appAccountToken == userA) MUST fail with 409 Conflict, leaving User A active.
		errResp.Reset()
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authB.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: jwsBoundToA,
		}, &errResp); code != http.StatusConflict || errResp.Code != pb.ErrorCode_ERROR_CODE_CONFLICT {
			t.Fatalf("expected 409 CONFLICT on cross-account verify, got code=%d err=%+v", code, &errResp)
		}
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &statusA); code != http.StatusOK || !statusA.Active {
			t.Fatalf("expected User A to remain active after failed verify, got code=%d status=%+v", code, &statusA)
		}

		// User B calling restore on tx-bound (appAccountToken == userA) atomically transfers entitlement to B and zeros A!
		var restoreB pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/restore", authB.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: jwsBoundToA,
		}, &restoreB); code != http.StatusOK {
			t.Fatalf("restoreB status %d", code)
		}
		if !restoreB.Active || restoreB.EntitledUntil != futureSec {
			t.Fatalf("expected User B active until %d, got %+v", futureSec, &restoreB)
		}

		var statusAAfter pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &statusAAfter); code != http.StatusOK {
			t.Fatalf("billing status A after restore: %d", code)
		}
		if statusAAfter.Active || statusAAfter.EntitledUntil != 0 {
			t.Fatalf("expected User A entitlement zeroed after restore transfer, got %+v", &statusAAfter)
		}

		// Subsequent yearly renewal verify on User B (still carrying userA's appAccountToken) MUST succeed!
		renewalSec := clk.Now().Add(730 * 24 * time.Hour).Unix()
		var renewB pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authB.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: "dev-jws:tx-bound:" + authA.UserId + ":" + formatInt64(renewalSec),
		}, &renewB); code != http.StatusOK {
			t.Fatalf("subsequent renewal verify on transferred account failed with status %d", code)
		}
		if !renewB.Active || renewB.EntitledUntil != renewalSec {
			t.Fatalf("expected User B entitlement extended to %d, got %+v", renewalSec, &renewB)
		}

		// Older transaction for the same account must NOT shorten active entitlement (max(existing, new)).
		olderSec := clk.Now().Add(30 * 24 * time.Hour).Unix()
		var olderVerifyB pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authB.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: "dev-jws:tx-bound:" + authA.UserId + ":" + formatInt64(olderSec),
		}, &olderVerifyB); code != http.StatusOK {
			t.Fatalf("older tx verify status %d", code)
		}
		if !olderVerifyB.Active || olderVerifyB.EntitledUntil != renewalSec {
			t.Fatalf("expected existing entitlement %d preserved over older %d, got %+v", renewalSec, olderSec, &olderVerifyB)
		}
		var statusB pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authB.DeviceToken, nil, &statusB); code != http.StatusOK {
			t.Fatalf("billing status B: %d", code)
		}
		if !statusB.Active || statusB.EntitledUntil != renewalSec {
			t.Fatalf("expected stored entitlement %d preserved, got %+v", renewalSec, &statusB)
		}
	})
}

func formatInt64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestPostAccountDeleteRevocationFailureAndSuccess(t *testing.T) {
	t.Run("unconfigured_verifier_fails_503_without_deleting", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		cfg := DefaultConfig() // EnableDevAuth=false, AppleAuthVerifier=nil
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

		if err := store.EnsureAccount(context.Background(), "user-keep", clk.Now().Add(time.Hour), clk.Now()); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		tok, hash, _ := e2ee.GenerateOpaqueToken()
		if err := store.CreateUserSession(context.Background(), "user-keep", hash); err != nil {
			t.Fatalf("CreateUserSession: %v", err)
		}
		var errResp pb.ErrorResponse
		code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/delete", tok, &pb.DeleteAccountRequest{
			AuthorizationCode: "auth-code-1",
		}, &errResp)
		if code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
			t.Fatalf("expected 503 SERVICE_UNREACHABLE, got code=%d err=%+v", code, &errResp)
		}
		if _, err := store.GetAccount(context.Background(), "user-keep"); err != nil {
			t.Fatalf("expected account preserved on 503, got %v", err)
		}
	})

	t.Run("revocation_failure_preserves_account_and_success_revokes_deletes_closes_ws", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		verifier := &mockAppleVerifier{
			subjects:  map[string]string{"apple-jwt-1": "apple-sub-del"},
			revokeErr: errors.New("apple revocation endpoint unreachable"),
		}
		cfg := DefaultConfig()
		cfg.AppleAuthVerifier = verifier
		cfg.AppStoreVerifier = devAppStoreVerifier{clock: clk}
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// Sign in with Apple and activate entitlement.
		var authResp pb.AppleAuthResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "apple-jwt-1",
			DeviceName:    "MacBook",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		}, &authResp); code != http.StatusOK {
			t.Fatalf("apple sign-in status %d", code)
		}
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: "dev-jws:tx-del:" + authResp.UserId,
		}, nil); code != http.StatusOK {
			t.Fatalf("verify billing status %d", code)
		}

		// Pair a host and open a live host WebSocket.
		acctKey, _ := e2ee.GenerateAccountKey()
		hostPair, _ := e2ee.StartHostPairing("del-box")
		var initResp pb.PairingInitResponse
		doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
			LookupId:         hostPair.LookupID,
			HostEphemeralPub: hostPair.PublicKey,
			PubMac:           hostPair.PubMAC,
			HostName:         hostPair.HostName,
		}, &initResp)
		var view pb.PairingSessionView
		doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPair.LookupID, authResp.DeviceToken, nil, &view)
		hostID := "host-del-box"
		hostKey, _ := e2ee.DeriveHostKey(acctKey, hostID)
		rawHostTok, hostTokHash, _ := e2ee.GenerateOpaqueToken()
		enc, ct, _ := e2ee.SealPairingSecret(hostPair.Code, &view, &pb.PairingSecretPayload{
			HostId:    hostID,
			HostKey:   hostKey,
			HostToken: rawHostTok,
			UserId:    authResp.UserId,
		})
		doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPair.LookupID+"/approve", authResp.DeviceToken, &pb.PairingApproveRequest{
			HostId:         hostID,
			HpkeEnc:        enc,
			HpkeCiphertext: ct,
			HostName:       view.HostName,
			HostTokenHash:  hostTokHash,
		}, nil)
		pollReq := httptest.NewRequest(http.MethodGet, "/v1/pairings/"+hostPair.LookupID+"/status", nil)
		pollReq.Header.Set("X-Pairing-Poll-Token", initResp.PollToken)
		pollRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(pollRec, pollReq)
		var pollResp pb.PairingPollResponse
		_ = proto.Unmarshal(pollRec.Body.Bytes(), &pollResp)
		opened, _ := hostPair.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
		hostToken := opened.HostToken

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-del-ws",
			Payload: dummyEnvelope(t, hostKey, "req-del-ws", hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create request status %d", code)
		}
		hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-del-ws/host", hostToken)
		defer hostConn.CloseNow()
		waitForHostAttached(t, srv, "req-del-ws")

		// 1. Revocation failure -> must fail loudly and preserve account + tokens + WS!
		var errResp pb.ErrorResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/delete", authResp.DeviceToken, &pb.DeleteAccountRequest{
			AuthorizationCode: "auth-code-fail",
		}, &errResp); code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
			t.Fatalf("expected 503 SERVICE_UNREACHABLE when revocation fails, got code=%d err=%+v", code, &errResp)
		}
		if _, err := store.GetAccount(context.Background(), authResp.UserId); err != nil {
			t.Fatalf("expected account preserved after failed revocation, got %v", err)
		}
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", authResp.DeviceToken, nil, nil); code != http.StatusOK {
			t.Fatalf("expected token still valid after failed revocation, got %d", code)
		}

		// 2. Revocation succeeds -> revokes code, deletes account, closes live WS, clears scheduler!
		verifier.mu.Lock()
		verifier.revokeErr = nil
		verifier.mu.Unlock()

		wsClosed := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _, err := hostConn.Read(ctx)
			wsClosed <- err
		}()

		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/delete", authResp.DeviceToken, &pb.DeleteAccountRequest{
			AuthorizationCode: "auth-code-ok",
		}, nil); code != http.StatusNoContent {
			t.Fatalf("expected 204 on successful account delete, got %d", code)
		}

		verifier.mu.Lock()
		revoked := append([]revokedCodeCall(nil), verifier.revokedCodes...)
		verifier.mu.Unlock()
		if len(revoked) != 2 || revoked[1].code != "auth-code-ok" || revoked[1].expectedSubject != "apple-sub-del" {
			t.Fatalf("expected RevokeAuthorizationCode called with expectedSubject=apple-sub-del code=auth-code-ok, got %+v", revoked)
		}

		select {
		case err := <-wsClosed:
			if websocket.CloseStatus(err) != CloseCodeRequestTerminal {
				t.Fatalf("expected host WS closed with CloseCodeRequestTerminal, got %v (err=%v)", websocket.CloseStatus(err), err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for live WebSocket close on account deletion")
		}

		if _, err := store.GetAccount(context.Background(), authResp.UserId); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got %v", err)
		}
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", authResp.DeviceToken, nil, nil); code != http.StatusUnauthorized {
			t.Fatalf("expected 401 after delete, got %d", code)
		}
	})

	t.Run("dev_verifier_validates_expected_apple_subject", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		cfg := DefaultConfig()
		cfg.EnableDevAuth = true
		srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

		var authResp pb.AppleAuthResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:apple-sub-dev",
			DeviceName:    "iPhone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &authResp); code != http.StatusOK {
			t.Fatalf("apple sign-in status %d", code)
		}

		// Mismatched dev-code subject fails with 401 and preserves account.
		var errResp pb.ErrorResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/delete", authResp.DeviceToken, &pb.DeleteAccountRequest{
			AuthorizationCode: "dev-code:other-apple-sub",
		}, &errResp); code != http.StatusUnauthorized || errResp.Code != pb.ErrorCode_ERROR_CODE_UNAUTHORIZED {
			t.Fatalf("expected 401 UNAUTHORIZED on dev-code subject mismatch, got code=%d err=%+v", code, &errResp)
		}
		if _, err := store.GetAccount(context.Background(), authResp.UserId); err != nil {
			t.Fatalf("expected account preserved on 401, got %v", err)
		}

		// Matching dev-code subject succeeds with 204 and deletes account.
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/delete", authResp.DeviceToken, &pb.DeleteAccountRequest{
			AuthorizationCode: "dev-code:apple-sub-dev",
		}, nil); code != http.StatusNoContent {
			t.Fatalf("expected 204 on matching dev-code subject, got %d", code)
		}
		if _, err := store.GetAccount(context.Background(), authResp.UserId); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got %v", err)
		}
	})
}

func TestListRequestsLongPollWakesOnCreateAndStateChange(t *testing.T) {
	srv, _, _, _, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Invalid wait_seconds returns 400.
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests?wait_seconds=-1", macToken, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative wait_seconds, got %d", code)
	}

	// 1. Long-poll with 0 existing requests wakes immediately upon CreateRequest.
	type listResult struct {
		status int
		resp   *pb.ListRequestsResponse
		err    error
	}
	resCh := make(chan listResult, 1)
	start := time.Now()
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/requests?wait_seconds=5", nil)
		req.Header.Set("Authorization", "Bearer "+macToken)
		resp, err := ts.Client().Do(req)
		if err != nil {
			resCh <- listResult{err: err}
			return
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		out := &pb.ListRequestsResponse{}
		_ = proto.Unmarshal(buf.Bytes(), out)
		resCh <- listResult{status: resp.StatusCode, resp: out}
	}()

	waitUntil(t, 2*time.Second, "user long-poll waiter registered", func() bool {
		srv.userWaitersMu.Lock()
		defer srv.userWaitersMu.Unlock()
		return len(srv.userWaiters["user-1"]) == 1
	})

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-longpoll-1",
		Payload: dummyEnvelope(t, hostKey, "req-longpoll-1", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("long-poll request error: %v", res.err)
		}
		if res.status != http.StatusOK || len(res.resp.Requests) != 1 || res.resp.Requests[0].Id != "req-longpoll-1" {
			t.Fatalf("unexpected long-poll response: status=%d requests=%+v", res.status, res.resp.Requests)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("expected immediate wakeup (<2s), took %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for GET /v1/requests?wait_seconds=5 to wake on CreateRequest")
	}

	// 2. Long-poll with 1 existing request blocks until state change (Deny) and wakes immediately.
	resCh2 := make(chan listResult, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/requests?wait_seconds=5", nil)
		req.Header.Set("Authorization", "Bearer "+macToken)
		resp, err := ts.Client().Do(req)
		if err != nil {
			resCh2 <- listResult{err: err}
			return
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		out := &pb.ListRequestsResponse{}
		_ = proto.Unmarshal(buf.Bytes(), out)
		resCh2 <- listResult{status: resp.StatusCode, resp: out}
	}()

	waitUntil(t, 2*time.Second, "second user long-poll waiter registered", func() bool {
		srv.userWaitersMu.Lock()
		defer srv.userWaitersMu.Unlock()
		return len(srv.userWaiters["user-1"]) == 1
	})

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-longpoll-1/deny", macToken, nil, nil); code != http.StatusOK {
		t.Fatalf("deny request status %d", code)
	}

	select {
	case res := <-resCh2:
		if res.err != nil {
			t.Fatalf("second long-poll error: %v", res.err)
		}
		if res.status != http.StatusOK || len(res.resp.Requests) != 0 {
			t.Fatalf("expected empty active requests after deny, got status=%d requests=%+v", res.status, res.resp.Requests)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for GET /v1/requests?wait_seconds=5 to wake on DenyRequest")
	}
}

func makeDevJWS(t *testing.T, claims any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return hdr + "." + payload + ".devsig"
}

func postAppleNotificationJSON(t *testing.T, handler http.Handler, body string) (int, *pb.ErrorResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/notifications/apple", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var errResp pb.ErrorResponse
	if rec.Body.Len() > 0 && rec.Code >= 400 {
		_ = proto.Unmarshal(rec.Body.Bytes(), &errResp)
	}
	return rec.Code, &errResp
}

func pairTestHost(t *testing.T, srv *Server, deviceToken, userID, hostID, hostName string) (string, []byte) {
	t.Helper()
	acctKey, _ := e2ee.GenerateAccountKey()
	hostPair, err := e2ee.StartHostPairing(hostName)
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}
	var initResp pb.PairingInitResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
		LookupId:         hostPair.LookupID,
		HostEphemeralPub: hostPair.PublicKey,
		PubMac:           hostPair.PubMAC,
		HostName:         hostPair.HostName,
	}, &initResp); code != http.StatusCreated {
		t.Fatalf("pairing init status %d", code)
	}
	var view pb.PairingSessionView
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hostPair.LookupID, deviceToken, nil, &view); code != http.StatusOK {
		t.Fatalf("pairing get status %d", code)
	}
	hostKey, _ := e2ee.DeriveHostKey(acctKey, hostID)
	rawHostToken, hostTokenHash, _ := e2ee.GenerateOpaqueToken()
	enc, ct, err := e2ee.SealPairingSecret(hostPair.Code, &view, &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   hostKey,
		HostToken: rawHostToken,
		UserId:    userID,
	})
	if err != nil {
		t.Fatalf("SealPairingSecret: %v", err)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hostPair.LookupID+"/approve", deviceToken, &pb.PairingApproveRequest{
		HostId:         hostID,
		HpkeEnc:        enc,
		HpkeCiphertext: ct,
		HostName:       view.HostName,
		HostTokenHash:  hostTokenHash,
	}, nil); code != http.StatusOK {
		t.Fatalf("pairing approve status %d", code)
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/v1/pairings/"+hostPair.LookupID+"/status", nil)
	pollReq.Header.Set("X-Pairing-Poll-Token", initResp.PollToken)
	pollRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pollRec, pollReq)
	if pollRec.Code != http.StatusOK {
		t.Fatalf("pairing poll status %d", pollRec.Code)
	}
	var pollResp pb.PairingPollResponse
	if err := proto.Unmarshal(pollRec.Body.Bytes(), &pollResp); err != nil {
		t.Fatalf("unmarshal poll: %v", err)
	}
	opened, err := hostPair.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
	if err != nil {
		t.Fatalf("OpenPairingSecret: %v", err)
	}
	return opened.HostToken, hostKey
}

func TestAppleNotificationWebhookV2(t *testing.T) {
	t.Run("unconfigured_verifier_returns_503", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		srv := NewServer(NewMemoryStore(), clk, &recordingNotifier{}, nil, DefaultConfig())
		code, errResp := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"a.b.c"}`)
		if code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
			t.Fatalf("expected 503 SERVICE_UNREACHABLE, got code=%d err=%+v", code, errResp)
		}
	})

	t.Run("did_renew_grace_period_refund_revoke_and_invalid_jws", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		store := NewMemoryStore()
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		cfg := DefaultConfig()
		cfg.EnableDevAuth = true
		srv := NewServer(store, clk, &recordingNotifier{}, logger, cfg)

		// Sign in and verify initial 1-hour subscription.
		var authA pb.AppleAuthResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
			IdentityToken: "dev-token:sub-notif-a",
			DeviceName:    "iPhone",
			Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		}, &authA); code != http.StatusOK {
			t.Fatalf("apple sign-in status %d", code)
		}
		hostToken, hostKey := pairTestHost(t, srv, authA.DeviceToken, authA.UserId, "host-notif", "notif-box")

		initialExpiry := clk.Now().Add(time.Hour)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
			SignedTransactionJws: "dev-jws:tx-notif-1:" + authA.UserId + ":" + formatInt64(initialExpiry.Unix()),
		}, nil); code != http.StatusOK {
			t.Fatalf("verify initial tx status %d", code)
		}

		// Invalid JSON and invalid JWS must be rejected with 400.
		for _, badBody := range []string{
			`not-json`,
			`{}`,
			`{"signedPayload":""}`,
			`{"signedPayload":"not-a-valid-jws"}`,
			`{"signedPayload":"hdr.!!!invalidbase64.sig"}`,
		} {
			code, errResp := postAppleNotificationJSON(t, srv.Handler(), badBody)
			if code != http.StatusBadRequest || errResp.Code != pb.ErrorCode_ERROR_CODE_INVALID_REQUEST {
				t.Fatalf("expected 400 INVALID_REQUEST for body %q, got code=%d err=%+v", badBody, code, errResp)
			}
		}

		// Unknown transaction returns 200 OK without failing.
		unknownJWS := makeDevJWS(t, map[string]any{
			"notificationType": "DID_RENEW",
			"notificationUUID": "uuid-unknown-tx",
			"data": map[string]any{
				"environment": "Sandbox",
				"signedTransactionInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId": "tx-does-not-exist",
					"productId":             cfg.ExpectedProductID,
					"expiresDate":           clk.Now().Add(24 * time.Hour).UnixMilli(),
				}),
			},
		})
		if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"`+unknownJWS+`"}`); code != http.StatusOK {
			t.Fatalf("expected 200 OK for unknown transaction notification, got %d", code)
		}

		// DID_RENEW extends entitlement to +30 days.
		renewExpiry := clk.Now().Add(30 * 24 * time.Hour)
		renewJWS := makeDevJWS(t, map[string]any{
			"notificationType": "DID_RENEW",
			"notificationUUID": "uuid-renew-1",
			"data": map[string]any{
				"environment": "Sandbox",
				"signedTransactionInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId": "tx-notif-1",
					"appAccountToken":       authA.UserId,
					"productId":             cfg.ExpectedProductID,
					"expiresDate":           renewExpiry.UnixMilli(),
				}),
			},
		})
		if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"`+renewJWS+`"}`); code != http.StatusOK {
			t.Fatalf("DID_RENEW status %d", code)
		}
		var status pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &status); code != http.StatusOK {
			t.Fatalf("billing status %d", code)
		}
		if !status.Active || status.EntitledUntil != renewExpiry.Unix() {
			t.Fatalf("expected active until %d after DID_RENEW, got %+v", renewExpiry.Unix(), &status)
		}

		// Advance past renewExpiry, then send DID_FAIL_TO_RENEW with GRACE_PERIOD -> stays active through grace period!
		clk.Advance(31 * 24 * time.Hour)
		graceExpiry := clk.Now().Add(16 * 24 * time.Hour)
		graceJWS := makeDevJWS(t, map[string]any{
			"notificationType": "DID_FAIL_TO_RENEW",
			"subtype":          "GRACE_PERIOD",
			"notificationUUID": "uuid-grace-1",
			"data": map[string]any{
				"environment": "Sandbox",
				"signedTransactionInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId": "tx-notif-1",
					"appAccountToken":       authA.UserId,
					"productId":             cfg.ExpectedProductID,
					"expiresDate":           renewExpiry.UnixMilli(),
				}),
				"signedRenewalInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId":  "tx-notif-1",
					"gracePeriodExpiresDate": graceExpiry.UnixMilli(),
				}),
			},
		})
		if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"`+graceJWS+`"}`); code != http.StatusOK {
			t.Fatalf("DID_FAIL_TO_RENEW grace period status %d", code)
		}
		var statusAfterGrace pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &statusAfterGrace); code != http.StatusOK {
			t.Fatalf("billing status after grace %d", code)
		}
		if !statusAfterGrace.Active || statusAfterGrace.EntitledUntil != graceExpiry.Unix() {
			t.Fatalf("expected active until grace %d, got %+v", graceExpiry.Unix(), &statusAfterGrace)
		}
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-during-grace",
			Payload: dummyEnvelope(t, hostKey, "req-during-grace", "host-notif"),
		}, nil); code != http.StatusCreated {
			t.Fatalf("expected request allowed during grace period, got %d", code)
		}

		// REFUND immediately deactivates even before graceExpiry!
		refundJWS := makeDevJWS(t, map[string]any{
			"notificationType": "REFUND",
			"notificationUUID": "uuid-refund-1",
			"data": map[string]any{
				"environment": "Production",
				"signedTransactionInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId": "tx-notif-1",
					"productId":             cfg.ExpectedProductID,
					"expiresDate":           graceExpiry.UnixMilli(),
					"revocationDate":        clk.Now().UnixMilli(),
				}),
			},
		})
		if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"`+refundJWS+`"}`); code != http.StatusOK {
			t.Fatalf("REFUND status %d", code)
		}
		var statusAfterRefund pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &statusAfterRefund); code != http.StatusOK {
			t.Fatalf("billing status after refund %d", code)
		}
		if statusAfterRefund.Active || statusAfterRefund.EntitledUntil != 0 {
			t.Fatalf("expected immediate deactivation after REFUND, got %+v", &statusAfterRefund)
		}
		var errResp pb.ErrorResponse
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-after-refund",
			Payload: dummyEnvelope(t, hostKey, "req-after-refund", "host-notif"),
		}, &errResp); code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
			t.Fatalf("expected 402 SUBSCRIPTION_INACTIVE after REFUND, got code=%d err=%+v", code, &errResp)
		}

		// Re-activate via DID_RENEW (with strictly newer signedDate), then verify REVOKE also immediately deactivates.
		clk.Advance(time.Second)
		reRenewExpiry := clk.Now().Add(90 * 24 * time.Hour)
		reRenewJWS := makeDevJWS(t, map[string]any{
			"notificationType": "DID_RENEW",
			"notificationUUID": "uuid-renew-2",
			"data": map[string]any{
				"environment": "Sandbox",
				"signedTransactionInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId": "tx-notif-1",
					"productId":             cfg.ExpectedProductID,
					"expiresDate":           reRenewExpiry.UnixMilli(),
				}),
			},
		})
		if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"`+reRenewJWS+`"}`); code != http.StatusOK {
			t.Fatalf("re-renew status %d", code)
		}
		revokeJWS := makeDevJWS(t, map[string]any{
			"notificationType": "REVOKE",
			"notificationUUID": "uuid-revoke-1",
			"data": map[string]any{
				"environment": "Sandbox",
				"signedTransactionInfo": makeDevJWS(t, map[string]any{
					"originalTransactionId": "tx-notif-1",
					"productId":             cfg.ExpectedProductID,
					"expiresDate":           reRenewExpiry.UnixMilli(),
				}),
			},
		})
		if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"`+revokeJWS+`"}`); code != http.StatusOK {
			t.Fatalf("REVOKE status %d", code)
		}
		var statusAfterRevoke pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authA.DeviceToken, nil, &statusAfterRevoke); code != http.StatusOK {
			t.Fatalf("billing status after revoke %d", code)
		}
		if statusAfterRevoke.Active || statusAfterRevoke.EntitledUntil != 0 {
			t.Fatalf("expected immediate deactivation after REVOKE, got %+v", &statusAfterRevoke)
		}

		// Structured non-PII logs for app store notifications must contain notification_type,
		// notification_uuid, environment, and no user_id/tx_id.
		var notifLogLines []string
		for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
			if strings.Contains(line, `"app store notification`) {
				notifLogLines = append(notifLogLines, line)
			}
		}
		notifLogs := strings.Join(notifLogLines, "\n")
		for _, want := range []string{`"notification_type":"DID_RENEW"`, `"notification_uuid":"uuid-renew-1"`, `"notification_type":"REFUND"`, `"environment":"Production"`} {
			if !strings.Contains(notifLogs, want) {
				t.Fatalf("expected structured notification log to contain %s, got logs:\n%s", want, notifLogs)
			}
		}
		if strings.Contains(notifLogs, authA.UserId) || strings.Contains(notifLogs, "tx-notif-1") {
			t.Fatalf("expected notification logs to omit PII/user_id/tx_id, got logs:\n%s", notifLogs)
		}
	})
}

type recordingAppStoreVerifier struct {
	mu          sync.Mutex
	clock       Clock
	latestTx    *VerifiedTransaction
	latestErr   error
	queryCalls  int
	queriedTxID []string
}

func (m *recordingAppStoreVerifier) VerifySignedTransaction(ctx context.Context, signedJWS string) (*VerifiedTransaction, error) {
	return devAppStoreVerifier{clock: m.clock}.VerifySignedTransaction(ctx, signedJWS)
}

func (m *recordingAppStoreVerifier) VerifyNotificationV2(ctx context.Context, signedPayload string) (*AppStoreNotification, error) {
	return devAppStoreVerifier{clock: m.clock}.VerifyNotificationV2(ctx, signedPayload)
}

func (m *recordingAppStoreVerifier) QueryLatestTransaction(_ context.Context, originalTransactionID string) (*VerifiedTransaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queryCalls++
	m.queriedTxID = append(m.queriedTxID, originalTransactionID)
	if m.latestErr != nil {
		return nil, m.latestErr
	}
	if m.latestTx == nil {
		return nil, errors.New("no latest tx configured")
	}
	cp := *m.latestTx
	return &cp, nil
}

func (m *recordingAppStoreVerifier) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.queryCalls
}

func TestOneTimeEntitlementRequeryOnExpiry(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	verifier := &recordingAppStoreVerifier{clock: clk}
	cfg := DefaultConfig()
	cfg.AppleAuthVerifier = devAppleAuthVerifier{}
	cfg.AppStoreVerifier = verifier
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

	var authResp pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-requery",
		DeviceName:    "MacBook",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &authResp); code != http.StatusOK {
		t.Fatalf("apple sign-in status %d", code)
	}
	hostToken, hostKey := pairTestHost(t, srv, authResp.DeviceToken, authResp.UserId, "host-req", "requery-box")

	// Verify initial subscription expiring at T1 (+1h).
	t1 := clk.Now().Add(time.Hour)
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-requery-1",
		AppAccountToken:       authResp.UserId,
		EntitledUntil:         t1,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Sandbox",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-requery-1:" + authResp.UserId + ":" + formatInt64(t1.Unix()),
	}, nil); code != http.StatusOK {
		t.Fatalf("verify tx status %d", code)
	}

	// Reset call counter after verify's reconciliation call so expiry re-query counts are clear.
	verifier.mu.Lock()
	if verifier.queryCalls != 1 {
		verifier.mu.Unlock()
		t.Fatalf("expected 1 reconciliation query on /verify, got %d", verifier.queryCalls)
	}
	verifier.queryCalls = 0
	verifier.mu.Unlock()

	// While active, neither billing status nor create request triggers Apple re-query.
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, nil); code != http.StatusOK {
		t.Fatalf("billing status while active: %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-before-expiry",
		Payload: dummyEnvelope(t, hostKey, "req-before-expiry", "host-req"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request before expiry: %d", code)
	}
	if verifier.calls() != 0 {
		t.Fatalf("expected 0 Apple queries while entitled, got %d", verifier.calls())
	}

	// 1. Advance past T1; Apple reports renewal/grace period T2 (+16 days).
	clk.Advance(time.Hour + time.Minute)
	t2 := clk.Now().Add(16 * 24 * time.Hour)
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-requery-1",
		EntitledUntil:         t2,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Sandbox",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()

	// CreateRequest triggers exactly 1 Apple re-query, refreshes entitlement to T2, and succeeds (201)!
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-after-t1-renewed",
		Payload: dummyEnvelope(t, hostKey, "req-after-t1-renewed", "host-req"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("expected 201 after Apple re-query renewal, got %d", code)
	}
	if verifier.calls() != 1 {
		t.Fatalf("expected exactly 1 Apple re-query on T1 expiry, got %d", verifier.calls())
	}
	var status pb.EntitlementStatus
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &status); code != http.StatusOK {
		t.Fatalf("billing status after renewal %d", code)
	}
	if !status.Active || status.EntitledUntil != t2.Unix() {
		t.Fatalf("expected active until T2 (%d), got %+v", t2.Unix(), &status)
	}
	if verifier.calls() != 1 {
		t.Fatalf("expected no extra Apple query while T2 active, got %d", verifier.calls())
	}

	// 2. Advance past T2; Apple reports STILL EXPIRED (same T2).
	clk.Advance(16*24*time.Hour + time.Minute)
	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-after-t2-expired-1",
		Payload: dummyEnvelope(t, hostKey, "req-after-t2-expired-1", "host-req"),
	}, &errResp); code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
		t.Fatalf("expected 402 SUBSCRIPTION_INACTIVE after T2 expiry, got code=%d err=%+v", code, &errResp)
	}
	if verifier.calls() != 2 {
		t.Fatalf("expected exactly 1 new Apple re-query on T2 expiry (total 2), got %d", verifier.calls())
	}

	// 3. Subsequent CreateRequest and GET /v1/billing/status polls MUST stay 402 / inactive WITHOUT calling Apple again!
	for i := 0; i < 5; i++ {
		errResp.Reset()
		reqID := "req-poll-" + formatInt64(int64(i))
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqID,
			Payload: dummyEnvelope(t, hostKey, reqID, "host-req"),
		}, &errResp); code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
			t.Fatalf("poll %d: expected 402 SUBSCRIPTION_INACTIVE, got code=%d err=%+v", i, code, &errResp)
		}
		var pollStatus pb.EntitlementStatus
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &pollStatus); code != http.StatusOK || pollStatus.Active {
			t.Fatalf("poll %d: expected inactive billing status, got code=%d status=%+v", i, code, &pollStatus)
		}
	}
	if verifier.calls() != 2 {
		t.Fatalf("expected Apple re-query NOT to repeat for same expired T2 (wanted 2 calls), got %d", verifier.calls())
	}

	// 4. Verify GET /v1/billing/status also triggers the one-time re-query on expiry.
	t3 := clk.Now().Add(time.Hour)
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-requery-1",
		AppAccountToken:       authResp.UserId,
		EntitledUntil:         t3,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Sandbox",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-requery-1:" + authResp.UserId + ":" + formatInt64(t3.Unix()),
	}, nil); code != http.StatusOK {
		t.Fatalf("verify T3 status %d", code)
	}
	clk.Advance(time.Hour + time.Minute)
	t4 := clk.Now().Add(7 * 24 * time.Hour)
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-requery-1",
		EntitledUntil:         t4,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Sandbox",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()

	var renewedViaStatus pb.EntitlementStatus
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &renewedViaStatus); code != http.StatusOK {
		t.Fatalf("billing status on T3 expiry %d", code)
	}
	if !renewedViaStatus.Active || renewedViaStatus.EntitledUntil != t4.Unix() {
		t.Fatalf("expected billing status to refresh to T4 (%d), got %+v", t4.Unix(), &renewedViaStatus)
	}
	if verifier.calls() != 4 {
		t.Fatalf("expected 1 verify reconcile + 1 re-query via GET /v1/billing/status (total 4), got %d", verifier.calls())
	}
}

func TestClearDeviceAPNsToken(t *testing.T) {
	srv, store, _, _, userToken, _, _, iosID, _, _, _, _ := setupTestEnv(t)
	ctx := context.Background()

	// Confirm iOS device starts with APNs token from setupTestEnv.
	devs, _, err := store.ListDevicesAndHosts(ctx, "user-1")
	if err != nil {
		t.Fatalf("ListDevicesAndHosts: %v", err)
	}
	var iosDev *StoredDevice
	for _, d := range devs {
		if d.ID == iosID {
			iosDev = d
			if d.APNSToken != "apns-token-iphone" {
				t.Fatalf("expected initial apns-token-iphone, got %q", d.APNSToken)
			}
		}
	}
	if iosDev == nil {
		t.Fatalf("missing ios device %s", iosID)
	}

	// Mismatched expected token, userID, generation, or timestamp does NOT clear current token.
	if err := store.ClearDeviceAPNsToken(ctx, "user-1", iosID, "stale-other-token", iosDev.APNsGeneration, iosDev.APNsUpdatedAt.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken mismatch: %v", err)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "other-user", iosID, "apns-token-iphone", iosDev.APNsGeneration, iosDev.APNsUpdatedAt.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken wrong user: %v", err)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "user-1", iosID, "apns-token-iphone", iosDev.APNsGeneration+1, iosDev.APNsUpdatedAt.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken wrong gen: %v", err)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "user-1", iosID, "apns-token-iphone", iosDev.APNsGeneration, iosDev.APNsUpdatedAt.Add(-time.Millisecond).UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken stale ts: %v", err)
	}
	devs, _, _ = store.ListDevicesAndHosts(ctx, "user-1")
	for _, d := range devs {
		if d.ID == iosID && d.APNSToken != "apns-token-iphone" {
			t.Fatalf("expected APNSToken preserved on mismatch, got %q", d.APNSToken)
		}
	}

	// ClearDeviceAPNsToken removes stale token on 410 Unregistered while keeping device active.
	if err := store.ClearDeviceAPNsToken(ctx, "user-1", iosID, "apns-token-iphone", iosDev.APNsGeneration, iosDev.APNsUpdatedAt.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken: %v", err)
	}
	devs, _, err = store.ListDevicesAndHosts(ctx, "user-1")
	if err != nil {
		t.Fatalf("ListDevicesAndHosts after clear: %v", err)
	}
	for _, d := range devs {
		if d.ID == iosID && d.APNSToken != "" {
			t.Fatalf("expected empty APNSToken after ClearDeviceAPNsToken, got %q", d.APNSToken)
		}
	}

	// Clearing an already-removed or unknown device must succeed without error.
	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+iosID, userToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoke device status %d", code)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "user-1", iosID, "apns-token-iphone", iosDev.APNsGeneration, iosDev.APNsUpdatedAt.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken on deleted device failed: %v", err)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "user-1", "dev_does_not_exist", "apns-token-iphone", 1, 0); err != nil {
		t.Fatalf("ClearDeviceAPNsToken on unknown device failed: %v", err)
	}
}

func TestAppStoreVerifyRequiresTokenReconcilesAndRestoreRejectsInactive(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	verifier := &recordingAppStoreVerifier{clock: clk}
	cfg := DefaultConfig()
	cfg.AppleAuthVerifier = devAppleAuthVerifier{}
	cfg.AppStoreVerifier = verifier
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

	var authA, authB pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-v-a",
		DeviceName:    "iPhone-A",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &authA); code != http.StatusOK {
		t.Fatalf("authA status %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-v-b",
		DeviceName:    "iPhone-B",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &authB); code != http.StatusOK {
		t.Fatalf("authB status %d", code)
	}

	future := clk.Now().Add(30 * 24 * time.Hour)

	// 1. POST /v1/billing/appstore/verify rejects empty appAccountToken on unbound tx.
	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-empty-acct::" + formatInt64(future.Unix()),
	}, &errResp); code != http.StatusBadRequest || errResp.Code != pb.ErrorCode_ERROR_CODE_INVALID_REQUEST {
		t.Fatalf("expected 400 for empty appAccountToken on verify, got code=%d err=%+v", code, &errResp)
	}
	if verifier.calls() != 0 {
		t.Fatalf("expected QueryLatestTransaction not called when appAccountToken empty, got %d", verifier.calls())
	}

	// 2. Verify reconciles with Apple QueryLatestTransaction: if Apple says revoked, entitlement is NOT granted!
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-reconcile-revoked",
		AppAccountToken:       authA.UserId,
		EntitledUntil:         time.Time{},
		ProductID:             cfg.ExpectedProductID,
		Revoked:               true,
		Active:                false,
		Environment:           "Sandbox",
		SignedDate:            clk.Now().Add(time.Second),
	}
	verifier.mu.Unlock()

	var entRevoked pb.EntitlementStatus
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-reconcile-revoked:" + authA.UserId + ":" + formatInt64(future.Unix()),
	}, &entRevoked); code != http.StatusOK {
		t.Fatalf("verify revoked reconcile status %d", code)
	}
	if entRevoked.Active || entRevoked.EntitledUntil != 0 {
		t.Fatalf("expected inactive status when QueryLatestTransaction reports revoked, got %+v", &entRevoked)
	}
	chain, err := store.GetEntitlementChain(context.Background(), "tx-reconcile-revoked")
	if err != nil || !chain.Revoked {
		t.Fatalf("expected chain marked revoked, got %+v err=%v", chain, err)
	}

	// 3. Grant active tx-live to User A, then User B attempts restore with expired/revoked Apple status -> MUST reject 402 WITHOUT stealing ownership!
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-live",
		AppAccountToken:       authA.UserId,
		EntitledUntil:         future,
		ProductID:             cfg.ExpectedProductID,
		Revoked:               false,
		Active:                true,
		Environment:           "Sandbox",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-live:" + authA.UserId + ":" + formatInt64(future.Unix()),
	}, nil); code != http.StatusOK {
		t.Fatalf("verify tx-live status %d", code)
	}

	// Now Apple reports tx-live is revoked/expired when User B calls /restore.
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-live",
		AppAccountToken:       authA.UserId,
		EntitledUntil:         clk.Now().Add(-time.Minute),
		ProductID:             cfg.ExpectedProductID,
		Revoked:               false,
		Active:                false,
		Environment:           "Sandbox",
		SignedDate:            clk.Now().Add(time.Second),
	}
	verifier.mu.Unlock()
	errResp.Reset()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/restore", authB.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-live:" + authA.UserId + ":" + formatInt64(future.Unix()),
	}, &errResp); code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
		t.Fatalf("expected 402 SUBSCRIPTION_INACTIVE on inactive restore, got code=%d err=%+v", code, &errResp)
	}
	// Ownership must remain with User A!
	ownerChain, _ := store.GetEntitlementChain(context.Background(), "tx-live")
	if ownerChain == nil || ownerChain.OwnerUserID != authA.UserId {
		t.Fatalf("expected tx-live ownership preserved on User A (%s), got %+v", authA.UserId, ownerChain)
	}
}

type blockingAppStoreVerifier struct {
	mu        sync.Mutex
	clock     Clock
	calls     int
	startedCh chan struct{}
	releaseCh chan struct{}
	latestTx  *VerifiedTransaction
	latestErr error
}

func (b *blockingAppStoreVerifier) VerifySignedTransaction(ctx context.Context, signedJWS string) (*VerifiedTransaction, error) {
	return devAppStoreVerifier{clock: b.clock}.VerifySignedTransaction(ctx, signedJWS)
}

func (b *blockingAppStoreVerifier) VerifyNotificationV2(ctx context.Context, signedPayload string) (*AppStoreNotification, error) {
	return devAppStoreVerifier{clock: b.clock}.VerifyNotificationV2(ctx, signedPayload)
}

func (b *blockingAppStoreVerifier) QueryLatestTransaction(_ context.Context, _ string) (*VerifiedTransaction, error) {
	b.mu.Lock()
	b.calls++
	started := b.startedCh
	release := b.releaseCh
	b.mu.Unlock()

	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if release != nil {
		<-release
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.latestErr != nil {
		return nil, b.latestErr
	}
	if b.latestTx == nil {
		return nil, errors.New("no latest tx")
	}
	cp := *b.latestTx
	return &cp, nil
}

func TestConcurrentExpiryRequerySingleflightAndTransientBackoff(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	startedCh := make(chan struct{}, 4)
	releaseCh := make(chan struct{})
	verifier := &blockingAppStoreVerifier{
		clock:     clk,
		startedCh: startedCh,
		releaseCh: releaseCh,
	}
	cfg := DefaultConfig()
	cfg.AppleAuthVerifier = devAppleAuthVerifier{}
	cfg.AppStoreVerifier = verifier
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

	var authResp pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-sf",
		DeviceName:    "MacBook",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &authResp); code != http.StatusOK {
		t.Fatalf("apple sign-in status %d", code)
	}
	hostToken, hostKey := pairTestHost(t, srv, authResp.DeviceToken, authResp.UserId, "host-sf", "sf-box")

	// Seed an expired subscription.
	t1 := clk.Now().Add(-time.Minute)
	if _, err := store.VerifyOrRestoreEntitlement(context.Background(), authResp.UserId, "tx-sf-1", authResp.UserId, t1, false, t1, false, clk.Now()); err != nil {
		t.Fatalf("seed expired entitlement: %v", err)
	}

	t2 := clk.Now().Add(30 * 24 * time.Hour)
	verifier.mu.Lock()
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-sf-1",
		EntitledUntil:         t2,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Production",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()

	// Fire two concurrent callers (CreateRequest + GET /v1/billing/status) while Apple lookup is in flight.
	var wg sync.WaitGroup
	var createCode, statusCode int
	var statusResp pb.EntitlementStatus
	wg.Add(1)
	go func() {
		defer wg.Done()
		createCode = doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      "req-sf-1",
			Payload: dummyEnvelope(t, hostKey, "req-sf-1", "host-sf"),
		}, nil)
	}()

	<-startedCh
	wg.Add(1)
	go func() {
		defer wg.Done()
		statusCode = doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &statusResp)
	}()
	time.Sleep(15 * time.Millisecond)
	close(releaseCh)
	wg.Wait()

	if createCode != http.StatusCreated {
		t.Fatalf("expected concurrent CreateRequest to succeed (201), got %d", createCode)
	}
	if statusCode != http.StatusOK || !statusResp.Active || statusResp.EntitledUntil != t2.Unix() {
		t.Fatalf("expected concurrent billing status to share live renewal, got code=%d status=%+v", statusCode, &statusResp)
	}
	verifier.mu.Lock()
	if verifier.calls != 1 {
		verifier.mu.Unlock()
		t.Fatalf("expected singleflight to deduplicate to 1 Apple query, got %d", verifier.calls)
	}
	verifier.calls = 0
	verifier.releaseCh = nil
	verifier.startedCh = nil
	verifier.latestErr = ErrUpstreamApple
	verifier.mu.Unlock()

	// Advance past T2 and test transient failure -> 503 + claim released with 10s backoff.
	clk.Advance(30*24*time.Hour + time.Minute)
	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &errResp); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on ErrUpstreamApple re-query, got %d (%+v)", code, &errResp)
	}
	verifier.mu.Lock()
	if verifier.calls != 1 {
		verifier.mu.Unlock()
		t.Fatalf("expected 1 Apple query on T2 expiry, got %d", verifier.calls)
	}
	verifier.latestErr = nil
	t3 := clk.Now().Add(7 * 24 * time.Hour)
	verifier.latestTx = &VerifiedTransaction{
		OriginalTransactionID: "tx-sf-1",
		EntitledUntil:         t3,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Production",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()

	// Within 10s backoff, Apple is NOT queried again.
	clk.Advance(5 * time.Second)
	var withinBackoff pb.EntitlementStatus
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &withinBackoff); code != http.StatusOK || withinBackoff.Active {
		t.Fatalf("expected cached inactive status during 10s backoff, got code=%d status=%+v", code, &withinBackoff)
	}
	verifier.mu.Lock()
	if verifier.calls != 1 {
		verifier.mu.Unlock()
		t.Fatalf("expected no Apple query during 10s backoff, got %d", verifier.calls)
	}
	verifier.mu.Unlock()

	// After 10s backoff, re-query runs and succeeds!
	clk.Advance(6 * time.Second)
	var recovered pb.EntitlementStatus
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, &recovered); code != http.StatusOK || !recovered.Active || recovered.EntitledUntil != t3.Unix() {
		t.Fatalf("expected recovered active entitlement after backoff, got code=%d status=%+v", code, &recovered)
	}
	verifier.mu.Lock()
	if verifier.calls != 2 {
		verifier.mu.Unlock()
		t.Fatalf("expected Apple retry after 10s backoff (total 2), got %d", verifier.calls)
	}
	verifier.mu.Unlock()
}

type customAppleAndStoreMock struct {
	subject   string
	verifyErr error
	revokeErr error
	tx        *VerifiedTransaction
	txErr     error
	latestTx  *VerifiedTransaction
	latestErr error
	notif     *AppStoreNotification
	notifErr  error
}

func (m *customAppleAndStoreMock) VerifyIdentityToken(_ context.Context, _ string) (string, error) {
	return m.subject, m.verifyErr
}
func (m *customAppleAndStoreMock) RevokeAuthorizationCode(_ context.Context, _, _ string) error {
	return m.revokeErr
}
func (m *customAppleAndStoreMock) VerifySignedTransaction(_ context.Context, _ string) (*VerifiedTransaction, error) {
	return m.tx, m.txErr
}
func (m *customAppleAndStoreMock) QueryLatestTransaction(_ context.Context, _ string) (*VerifiedTransaction, error) {
	return m.latestTx, m.latestErr
}
func (m *customAppleAndStoreMock) VerifyNotificationV2(_ context.Context, _ string) (*AppStoreNotification, error) {
	return m.notif, m.notifErr
}

func TestAppleVerifyErrorLoggingAndUpstream503Mapping(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	mock := &customAppleAndStoreMock{}
	cfg := DefaultConfig()
	cfg.AppleAuthVerifier = mock
	cfg.AppStoreVerifier = mock
	srv := NewServer(store, clk, &recordingNotifier{}, logger, cfg)

	// 1. ErrUpstreamApple on /v1/auth/apple -> 503 + apple_verify_error without leaking token.
	mock.verifyErr = ErrUpstreamApple
	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "secret-apple-id-token-xyz",
		DeviceName:    "iPhone",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &errResp); code != http.StatusServiceUnavailable || errResp.Code != pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE {
		t.Fatalf("expected 503 on upstream apple auth error, got code=%d err=%+v", code, &errResp)
	}

	// Sign in normally so we have a valid device token.
	mock.verifyErr = nil
	mock.subject = "sub-err-log"
	var authResp pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "valid-apple-id-token",
		DeviceName:    "iPhone",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &authResp); code != http.StatusOK {
		t.Fatalf("auth status %d", code)
	}

	// 2. ErrUpstreamApple on /v1/billing/appstore/verify -> 503.
	mock.txErr = ErrUpstreamApple
	errResp.Reset()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "secret-signed-jws-payload",
	}, &errResp); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on upstream verify tx error, got %d", code)
	}

	// 3. ErrUpstreamApple on webhook -> 503.
	mock.notifErr = ErrUpstreamApple
	code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"secret-webhook-jws"}`)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on upstream webhook error, got %d", code)
	}

	// 4. Ignored notification returns 200 OK without applying entitlement changes.
	mock.notifErr = nil
	mock.notif = &AppStoreNotification{
		NotificationType: "TEST",
		NotificationUUID: "uuid-test-ignored",
		Environment:      "Sandbox",
		SignedDate:       clk.Now(),
		Ignored:          true,
	}
	code, _ = postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"test-notif-jws"}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 OK for ignored notification, got %d", code)
	}

	// 5. Notification UUID deduplication skips duplicate UUIDs.
	t1 := clk.Now().Add(24 * time.Hour)
	if _, err := store.VerifyOrRestoreEntitlement(context.Background(), authResp.UserId, "tx-dedupe", authResp.UserId, t1, false, clk.Now(), false, clk.Now()); err != nil {
		t.Fatalf("seed tx-dedupe: %v", err)
	}
	t2 := clk.Now().Add(48 * time.Hour)
	mock.notif = &AppStoreNotification{
		NotificationType: "DID_RENEW",
		NotificationUUID: "uuid-dedupe-1",
		Environment:      "Production",
		SignedDate:       clk.Now().Add(time.Minute),
		Transaction: &VerifiedTransaction{
			OriginalTransactionID: "tx-dedupe",
			EntitledUntil:         t2,
			ProductID:             cfg.ExpectedProductID,
			Active:                true,
			SignedDate:            clk.Now().Add(time.Minute),
		},
	}
	if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"renew-1"}`); code != http.StatusOK {
		t.Fatalf("first webhook status %d", code)
	}
	// Duplicate UUID carrying a REFUND must be ignored due to NOTIF# deduplication!
	mock.notif = &AppStoreNotification{
		NotificationType: "REFUND",
		NotificationUUID: "uuid-dedupe-1",
		Environment:      "Production",
		SignedDate:       clk.Now().Add(2 * time.Minute),
		Transaction: &VerifiedTransaction{
			OriginalTransactionID: "tx-dedupe",
			Revoked:               true,
			ProductID:             cfg.ExpectedProductID,
			SignedDate:            clk.Now().Add(2 * time.Minute),
		},
	}
	if code, _ := postAppleNotificationJSON(t, srv.Handler(), `{"signedPayload":"dup-uuid-refund"}`); code != http.StatusOK {
		t.Fatalf("duplicate webhook status %d", code)
	}
	entAfterDup, _ := store.GetEntitlementStatus(context.Background(), authResp.UserId, clk.Now())
	if !entAfterDup.Active || entAfterDup.EntitledUntil != t2.Unix() {
		t.Fatalf("expected duplicate notification UUID ignored, got %+v", entAfterDup)
	}

	// 6. Revoke failure on /v1/account/delete emits apple_verify_error without leaking auth code.
	mock.revokeErr = ErrUpstreamApple
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/account/delete", authResp.DeviceToken, &pb.DeleteAccountRequest{
		AuthorizationCode: "secret-auth-code-999",
	}, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on upstream revoke error, got %d", code)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"event":"apple_verify_error"`) {
		t.Fatalf("expected apple_verify_error structured log event, got:\n%s", logs)
	}
	for _, secret := range []string{"secret-apple-id-token-xyz", "secret-signed-jws-payload", "secret-webhook-jws", "secret-auth-code-999"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("apple_verify_error logs leaked sensitive token/code %q:\n%s", secret, logs)
		}
	}
}

func TestWebSocketKeepalivePingLoop(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	cfg.WSKeepaliveInterval = 20 * time.Millisecond
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var authResp pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-ws-ping",
		DeviceName:    "iPhone",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &authResp); code != http.StatusOK {
		t.Fatalf("apple sign-in status %d", code)
	}
	future := clk.Now().Add(24 * time.Hour)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-ws-ping:" + authResp.UserId + ":" + formatInt64(future.Unix()),
	}, nil); code != http.StatusOK {
		t.Fatalf("verify status %d", code)
	}
	hostToken, hostKey := pairTestHost(t, srv, authResp.DeviceToken, authResp.UserId, "host-ws-ping", "ping-box")
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-ws-ping",
		Payload: dummyEnvelope(t, hostKey, "req-ws-ping", "host-ws-ping"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-ws-ping/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-ws-ping")

	var readyResp pb.ReadyResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-ws-ping/ready", authResp.DeviceToken, &pb.ReadyRequest{
		DeviceId: authResp.Device.Id,
	}, &readyResp); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-ws-ping/app?attempt=1", authResp.DeviceToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-ws-ping", 1)

	// Pump reads on both clients while multiple 20ms keepalive Ping cycles run,
	// then send a real frame in each direction to prove both WebSockets stayed
	// alive and usable without racing Read context cancellation against Pong writes.
	sessionCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type readResult struct {
		data []byte
		err  error
	}
	hostGot := make(chan readResult, 1)
	appGot := make(chan readResult, 1)
	go func() {
		_, data, err := hostConn.Read(sessionCtx)
		hostGot <- readResult{data: data, err: err}
	}()
	go func() {
		_, data, err := appConn.Read(sessionCtx)
		appGot <- readResult{data: data, err: err}
	}()

	time.Sleep(120 * time.Millisecond)

	hostNonce := randomSessionNonce(t)
	appNonce := randomSessionNonce(t)
	appToHost, err := proto.Marshal(&pb.WireFrame{
		RequestId: "req-ws-ping",
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	})
	if err != nil {
		t.Fatalf("marshal appToHost: %v", err)
	}
	hostToApp, err := proto.Marshal(&pb.WireFrame{
		RequestId: "req-ws-ping",
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	})
	if err != nil {
		t.Fatalf("marshal hostToApp: %v", err)
	}
	if err := appConn.Write(sessionCtx, websocket.MessageBinary, appToHost); err != nil {
		t.Fatalf("app write after keepalive pings failed: %v", err)
	}
	if err := hostConn.Write(sessionCtx, websocket.MessageBinary, hostToApp); err != nil {
		t.Fatalf("host write after keepalive pings failed: %v", err)
	}

	if res := <-hostGot; res.err != nil || !bytes.Equal(res.data, appToHost) {
		t.Fatalf("expected host to receive frame after keepalive pings, got len=%d err=%v", len(res.data), res.err)
	}
	if res := <-appGot; res.err != nil || !bytes.Equal(res.data, hostToApp) {
		t.Fatalf("expected app to receive frame after keepalive pings, got len=%d err=%v", len(res.data), res.err)
	}
}

type multiTxAppStoreVerifier struct {
	mu           sync.Mutex
	clock        Clock
	txByID       map[string]*VerifiedTransaction
	errByID      map[string]error
	queriedOrder []string
	startedCh    chan struct{}
	releaseCh    chan struct{}
}

func (m *multiTxAppStoreVerifier) VerifySignedTransaction(ctx context.Context, signedJWS string) (*VerifiedTransaction, error) {
	return devAppStoreVerifier{clock: m.clock}.VerifySignedTransaction(ctx, signedJWS)
}

func (m *multiTxAppStoreVerifier) VerifyNotificationV2(ctx context.Context, signedPayload string) (*AppStoreNotification, error) {
	return devAppStoreVerifier{clock: m.clock}.VerifyNotificationV2(ctx, signedPayload)
}

func (m *multiTxAppStoreVerifier) QueryLatestTransaction(_ context.Context, originalTransactionID string) (*VerifiedTransaction, error) {
	m.mu.Lock()
	m.queriedOrder = append(m.queriedOrder, originalTransactionID)
	started := m.startedCh
	release := m.releaseCh
	m.mu.Unlock()

	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if release != nil {
		<-release
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.errByID[originalTransactionID]; err != nil {
		return nil, err
	}
	if tx := m.txByID[originalTransactionID]; tx != nil {
		cp := *tx
		return &cp, nil
	}
	return nil, ErrNotFound
}

type failingApplyStore struct {
	Store
	mu           sync.Mutex
	failApply    bool
	applyErr     error
	releaseCalls int
}

func (f *failingApplyStore) ApplyEntitlementUpdate(ctx context.Context, userID, originalTxID string, entitledUntil time.Time, revoked bool, signedDate time.Time, claimVersion uint64, notificationUUID string, now time.Time) (*pb.EntitlementStatus, error) {
	f.mu.Lock()
	shouldFail := f.failApply
	err := f.applyErr
	f.mu.Unlock()
	if shouldFail {
		return nil, err
	}
	return f.Store.ApplyEntitlementUpdate(ctx, userID, originalTxID, entitledUntil, revoked, signedDate, claimVersion, notificationUUID, now)
}

func (f *failingApplyStore) ReleaseEntitlementRequeryClaim(ctx context.Context, userID, originalTxID string, expiredUntil time.Time, claimVersion uint64, now time.Time) error {
	f.mu.Lock()
	f.releaseCalls++
	f.mu.Unlock()
	return f.Store.ReleaseEntitlementRequeryClaim(ctx, userID, originalTxID, expiredUntil, claimVersion, now)
}

func TestAuthoritativeAppStoreReconciliationEnvAndShorten(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	verifier := &multiTxAppStoreVerifier{
		clock:   clk,
		txByID:  make(map[string]*VerifiedTransaction),
		errByID: make(map[string]error),
	}
	cfg := DefaultConfig()
	cfg.AppleAuthVerifier = devAppleAuthVerifier{}
	cfg.AppStoreVerifier = verifier
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)

	var authA pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-auth-reconcile",
		DeviceName:    "iPhone",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &authA); code != http.StatusOK {
		t.Fatalf("authA status %d", code)
	}

	future := clk.Now().Add(30 * 24 * time.Hour)

	// 1. Environment mismatch between submitted JWS (Sandbox) and reconciled Server API (Production) -> 400!
	verifier.mu.Lock()
	verifier.txByID["tx-env-mismatch"] = &VerifiedTransaction{
		OriginalTransactionID: "tx-env-mismatch",
		AppAccountToken:       authA.UserId,
		EntitledUntil:         future,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Production",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()
	var errResp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-env-mismatch:" + authA.UserId + ":" + formatInt64(future.Unix()),
	}, &errResp); code != http.StatusBadRequest || errResp.Code != pb.ErrorCode_ERROR_CODE_INVALID_REQUEST {
		t.Fatalf("expected 400 INVALID_REQUEST on environment mismatch, got code=%d err=%+v", code, &errResp)
	}

	// 2. Seed tx-1 active (+30d) and tx-2 active (+10d), then reconcile tx-1 as billing-retry/inactive
	//    using a submitted JWS with NEWER signedDate and future expiresDate: reconciled inactive MUST win and clear tx-1,
	//    while preserving unrelated active tx-2!
	t1 := clk.Now().Add(30 * 24 * time.Hour)
	t2 := clk.Now().Add(10 * 24 * time.Hour)
	if _, err := store.VerifyOrRestoreEntitlement(context.Background(), authA.UserId, "tx-1", authA.UserId, t1, false, clk.Now(), false, clk.Now()); err != nil {
		t.Fatalf("seed tx-1: %v", err)
	}
	if _, err := store.VerifyOrRestoreEntitlement(context.Background(), authA.UserId, "tx-2", authA.UserId, t2, false, clk.Now(), false, clk.Now()); err != nil {
		t.Fatalf("seed tx-2: %v", err)
	}

	// Advance clock so submitted dev-jws has SignedDate = clk.Now() (+5m), while reconciled API has older SignedDate (-1m) and Active=false.
	clk.Advance(5 * time.Minute)
	verifier.mu.Lock()
	verifier.txByID["tx-1"] = &VerifiedTransaction{
		OriginalTransactionID: "tx-1",
		AppAccountToken:       authA.UserId,
		EntitledUntil:         clk.Now(),
		ProductID:             cfg.ExpectedProductID,
		Revoked:               false,
		Active:                false,
		Environment:           "Sandbox",
		SignedDate:            clk.Now().Add(-time.Minute),
	}
	verifier.mu.Unlock()

	var statusAfterVerify pb.EntitlementStatus
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authA.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-1:" + authA.UserId + ":" + formatInt64(future.Unix()),
	}, &statusAfterVerify); code != http.StatusOK {
		t.Fatalf("verify tx-1 status %d", code)
	}
	// tx-1 shortened to inactive, so account falls back to tx-2 (+10d)!
	if !statusAfterVerify.Active || statusAfterVerify.EntitledUntil != t2.Unix() {
		t.Fatalf("expected tx-1 shortened and account falling back to tx-2 (%d), got %+v", t2.Unix(), &statusAfterVerify)
	}
	ch1, _ := store.GetEntitlementChain(context.Background(), "tx-1")
	if ch1 == nil || ch1.EntitledUntil.After(clk.Now()) {
		t.Fatalf("expected tx-1 chain shortened to <= now, got %+v", ch1)
	}
}

func TestMultiChainExpiryRequeryLeaderCancelAndStoreSaveRelease(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	baseStore := NewMemoryStore()
	fStore := &failingApplyStore{Store: baseStore}
	verifier := &multiTxAppStoreVerifier{
		clock:   clk,
		txByID:  make(map[string]*VerifiedTransaction),
		errByID: make(map[string]error),
	}
	cfg := DefaultConfig()
	cfg.AppleAuthVerifier = devAppleAuthVerifier{}
	cfg.AppStoreVerifier = verifier
	srv := NewServer(fStore, clk, &recordingNotifier{}, nil, cfg)

	var authResp pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:sub-mc-rq",
		DeviceName:    "iPhone",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_IOS,
	}, &authResp); code != http.StatusOK {
		t.Fatalf("apple sign-in status %d", code)
	}

	// User owns two expired chains: tx-a (expired at -1m) and tx-b (expired at -2m).
	tAExp := clk.Now().Add(-time.Minute)
	tBExp := clk.Now().Add(-2 * time.Minute)
	if _, err := baseStore.VerifyOrRestoreEntitlement(context.Background(), authResp.UserId, "tx-a", authResp.UserId, tAExp, false, tAExp, false, clk.Now()); err != nil {
		t.Fatalf("seed tx-a: %v", err)
	}
	if _, err := baseStore.VerifyOrRestoreEntitlement(context.Background(), authResp.UserId, "tx-b", authResp.UserId, tBExp, false, tBExp, false, clk.Now()); err != nil {
		t.Fatalf("seed tx-b: %v", err)
	}

	// 1. Store ApplyEntitlementUpdate fails transiently -> ReleaseEntitlementRequeryClaim MUST be called!
	tRenew := clk.Now().Add(30 * 24 * time.Hour)
	verifier.mu.Lock()
	verifier.txByID["tx-a"] = &VerifiedTransaction{
		OriginalTransactionID: "tx-a",
		EntitledUntil:         tAExp,
		ProductID:             cfg.ExpectedProductID,
		Active:                false,
		Environment:           "Production",
		SignedDate:            clk.Now(),
	}
	verifier.txByID["tx-b"] = &VerifiedTransaction{
		OriginalTransactionID: "tx-b",
		EntitledUntil:         tRenew,
		ProductID:             cfg.ExpectedProductID,
		Active:                true,
		Environment:           "Production",
		SignedDate:            clk.Now(),
	}
	verifier.mu.Unlock()

	fStore.mu.Lock()
	fStore.failApply = true
	fStore.applyErr = errors.New("transient store save error")
	fStore.mu.Unlock()

	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/billing/status", authResp.DeviceToken, nil, nil); code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when store save fails, got %d", code)
	}
	fStore.mu.Lock()
	releases := fStore.releaseCalls
	fStore.failApply = false
	fStore.mu.Unlock()
	if releases != 2 {
		t.Fatalf("expected ReleaseEntitlementRequeryClaim called for both failed saves, got %d", releases)
	}

	// 2. After 10s backoff, cancel leader HTTP context mid-flight: singleflight leader MUST complete
	//    via context.WithoutCancel, check tx-a (expired) AND tx-b (renewed!), and deliver active to follower!
	clk.Advance(11 * time.Second)
	startedCh := make(chan struct{}, 4)
	releaseCh := make(chan struct{})
	verifier.mu.Lock()
	verifier.startedCh = startedCh
	verifier.releaseCh = releaseCh
	verifier.queriedOrder = nil
	verifier.mu.Unlock()

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, err := srv.ensureCurrentEntitlement(leaderCtx, authResp.UserId)
		leaderDone <- err
	}()

	<-startedCh
	followerDone := make(chan *pb.EntitlementStatus, 1)
	go func() {
		ent, err := srv.ensureCurrentEntitlement(context.Background(), authResp.UserId)
		if err != nil {
			t.Errorf("follower ensureCurrentEntitlement failed: %v", err)
		}
		followerDone <- ent
	}()
	time.Sleep(15 * time.Millisecond)

	// Cancel leader's request context BEFORE Apple finishes!
	cancelLeader()
	close(releaseCh)

	if err := <-leaderDone; err != nil {
		t.Fatalf("leader should complete via context.WithoutCancel, got %v", err)
	}
	followerEnt := <-followerDone
	if followerEnt == nil || !followerEnt.Active || followerEnt.EntitledUntil != tRenew.Unix() {
		t.Fatalf("expected follower to receive renewed tx-b (%d), got %+v", tRenew.Unix(), followerEnt)
	}
	verifier.mu.Lock()
	queried := append([]string(nil), verifier.queriedOrder...)
	verifier.mu.Unlock()
	if len(queried) != 2 || queried[0] != "tx-a" || queried[1] != "tx-b" {
		t.Fatalf("expected both tx-a and tx-b queried in order, got %v", queried)
	}
}

func TestServerGracefulShutdownDrainsHealthzLongPollAndWebSockets(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      "req-shutdown-drain",
		Payload: dummyEnvelope(t, hostKey, "req-shutdown-drain", hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	hostConn := dialTestWS(t, ts.URL, "/v1/sessions/req-shutdown-drain/host", hostToken)
	defer hostConn.CloseNow()
	waitForHostAttached(t, srv, "req-shutdown-drain")

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/req-shutdown-drain/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn := dialTestWS(t, ts.URL, "/v1/sessions/req-shutdown-drain/app?attempt=1", macToken)
	defer appConn.CloseNow()
	waitForAppAttached(t, srv, "req-shutdown-drain", 1)

	// Start a 25s long-poll on GET /v1/requests; Shutdown must wake it immediately with 200.
	longPollDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/requests?wait_seconds=25", nil)
		req.Header.Set("Authorization", "Bearer "+macToken)
		req.Header.Set("Accept", protocol.ContentTypeProtobuf)
		resp, err := ts.Client().Do(req)
		if err != nil {
			longPollDone <- -1
			return
		}
		_ = resp.Body.Close()
		longPollDone <- resp.StatusCode
	}()

	hostClosed := make(chan error, 1)
	go func() {
		readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _, err := hostConn.Read(readCtx)
		hostClosed <- err
	}()
	appClosed := make(chan error, 1)
	go func() {
		readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _, err := appConn.Read(readCtx)
		appClosed <- err
	}()

	time.Sleep(40 * time.Millisecond)

	// /healthz returns 200 before shutdown.
	healthBefore, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil || healthBefore.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200 before shutdown, got resp=%+v err=%v", healthBefore, err)
	}
	_ = healthBefore.Body.Close()

	// Initiate graceful drain.
	srv.Shutdown()

	// 1. /healthz immediately flips to 503 Service Unavailable.
	healthAfter, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil || healthAfter.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 after shutdown, got resp=%+v err=%v", healthAfter, err)
	}
	_ = healthAfter.Body.Close()

	// 2. Active long-poll returns 200 promptly.
	select {
	case code := <-longPollDone:
		if code != http.StatusOK {
			t.Fatalf("expected long-poll to return 200 on drain, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for long-poll to drain on Shutdown")
	}

	// 3. Active host and app WebSockets receive 1001 Going Away.
	for name, ch := range map[string]chan error{"host": hostClosed, "app": appClosed} {
		select {
		case err := <-ch:
			if websocket.CloseStatus(err) != websocket.StatusGoingAway {
				t.Fatalf("expected %s WS closed with StatusGoingAway (1001), got %v (%v)", name, websocket.CloseStatus(err), err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s WS close on Shutdown", name)
		}
	}

	// 4. Ready lock was released back to PENDING so another relay instance can resume it.
	var rec pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/req-shutdown-drain", hostToken, nil, &rec); code != http.StatusOK || rec.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected request returned to PENDING after Shutdown drain, got code=%d state=%v", code, rec.State)
	}

	// 5. New WebSocket upgrades are rejected with 503 during drain.
	wsReq := httptest.NewRequest(http.MethodGet, "/v1/sessions/req-shutdown-drain/host", nil)
	wsReq.Header.Set("Authorization", "Bearer "+hostToken)
	wsReq.Header.Set(protocol.HostNonceHeader, base64.RawURLEncoding.EncodeToString(randomSessionNonce(t)))
	wsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for new host WS during drain, got %d", wsRec.Code)
	}
}

type panicOnListDevicesStore struct {
	*MemoryStore
	panicVal string
}

func (s *panicOnListDevicesStore) ListDevicesAndHosts(_ context.Context, _ string) ([]*StoredDevice, []*StoredHost, error) {
	panic(s.panicVal)
}

func TestServerPanicRecoveryMiddlewareReturnsProtobuf500WithoutLeakingSecrets(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	panicSecret := "https://secret-idp.example/oauth?code=super-secret-oauth-code"
	store := &panicOnListDevicesStore{
		MemoryStore: NewMemoryStore(),
		panicVal:    panicSecret,
	}
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv := NewServer(store, clk, &recordingNotifier{}, logger, cfg)

	var devResp pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-panic",
		ActiveSubscription: true,
	}, &devResp); code != http.StatusOK {
		t.Fatalf("dev session status %d", code)
	}

	var errResp pb.ErrorResponse
	code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", devResp.SessionToken, nil, &errResp)
	if code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 on panic, got %d", code)
	}
	if errResp.Code != pb.ErrorCode_ERROR_CODE_UNSPECIFIED || errResp.Message != "internal error" {
		t.Fatalf("expected internal error protobuf response, got %+v", &errResp)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, `"event":"http_panic"`) || !strings.Contains(logs, `"/v1/devices"`) {
		t.Fatalf("expected safe http_panic log entry, got: %s", logs)
	}
	if strings.Contains(logs, panicSecret) || strings.Contains(logs, devResp.SessionToken) {
		t.Fatalf("panic log leaked sensitive value: %s", logs)
	}
}

func TestServerHTTPRequestAccessLogsSanitizeMetadata(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv := NewServer(NewMemoryStore(), clk, &recordingNotifier{}, logger, cfg)

	// Healthy /healthz must not spam access logs.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", rec.Code)
	}
	if strings.Contains(logBuf.String(), `"event":"http_request"`) {
		t.Fatalf("expected healthy /healthz to suppress http_request log, got: %s", logBuf.String())
	}

	// Authenticated route with dynamic ID and query string logs only sanitized route pattern.
	secretToken := "super-secret-bearer-token"
	secretLookup := "lookup-secret-value-123"
	req := httptest.NewRequest(http.MethodGet, "/v1/pairings/"+secretLookup+"?token=secret-query", nil)
	req.Header.Set("Authorization", "Bearer "+secretToken)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid token, got %d", rec2.Code)
	}

	logs := logBuf.String()
	for _, want := range []string{`"event":"http_request"`, `"method":"GET"`, `"route":"/v1/pairings/{lookup_id}"`, `"status":401`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected access log to contain %s, got:\n%s", want, logs)
		}
	}
	for _, forbidden := range []string{secretToken, secretLookup, "secret-query"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("access log leaked sensitive value %q:\n%s", forbidden, logs)
		}
	}
}

func TestServerUnmatched404SuppressedAtInfoLevel(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	clk := newFakeClock(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	cfg := DefaultConfig()
	srv := NewServer(NewMemoryStore(), clk, &recordingNotifier{}, logger, cfg)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wp-login.php", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	if strings.Contains(logBuf.String(), `"event":"http_request"`) {
		t.Fatalf("expected unmatched 404 scanner probe suppressed at INFO level, got:\n%s", logBuf.String())
	}
}

func TestWSKeepaliveToleratesMissedPingsBeforeClosing(t *testing.T) {
	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &logMu, buf: &logBuf}, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Raw WebSocket peer that completes handshake, ignores Ping frames (0x9),
	// and closes TCP as soon as it sees a Close frame (0x8) so closeHandshake returns immediately.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		rawConn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer rawConn.Close()
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = rw.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\n" +
				"Upgrade: websocket\r\n" +
				"Connection: Upgrade\r\n" +
				"Sec-WebSocket-Accept: " + accept + "\r\n\r\n",
		)
		_ = rw.Flush()

		buf := make([]byte, 512)
		for {
			_ = rawConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := rawConn.Read(buf)
			if err != nil || n == 0 {
				return
			}
			// WebSocket Close frame has opcode 0x8.
			if buf[0]&0x0f == 0x8 {
				return
			}
		}
	}))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer clientConn.CloseNow()

	readDone := make(chan error, 1)
	go func() {
		_, _, rErr := clientConn.Read(ctx)
		readDone <- rErr
	}()

	stop := startWSKeepalive(ctx, clientConn, 25*time.Millisecond, 30*time.Millisecond, 2, logger, "app", "req-keepalive", 1)
	defer stop()

	select {
	case rErr := <-readDone:
		if rErr == nil {
			t.Fatal("expected read error after missed keepalive pings")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for keepalive close")
	}

	stop()
	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, `"event":"ws_keepalive_timeout"`) || !strings.Contains(logs, `"missed_pings":1`) {
		t.Fatalf("expected first missed ping logged as ws_keepalive_timeout, got:\n%s", logs)
	}
	if !strings.Contains(logs, `"event":"ws_keepalive_failed"`) || !strings.Contains(logs, `"missed_pings":2`) {
		t.Fatalf("expected second missed ping logged as ws_keepalive_failed, got:\n%s", logs)
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
