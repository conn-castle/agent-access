package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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
	pushEvents  []string
	clearEvents []string
	failPush    bool
	onPush      func(devices []*StoredDevice) MobilePushResult // Overrides the result when set.
}

func (n *recordingNotifier) NotifyMobilePush(_ context.Context, _, reqID string, devices []*StoredDevice) MobilePushResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(devices) == 0 {
		return MobilePushResult{}
	}
	if n.failPush {
		return MobilePushResult{TransientErr: DeviceIDs(devices)}
	}
	if n.onPush != nil {
		return n.onPush(devices)
	}
	n.pushEvents = append(n.pushEvents, reqID)
	return MobilePushResult{Sent: DeviceIDs(devices)}
}

func (n *recordingNotifier) ClearNotifications(_ context.Context, _, reqID string, devices []*StoredDevice) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(devices) == 0 {
		return
	}
	n.clearEvents = append(n.clearEvents, reqID)
}

func (n *recordingNotifier) setFailPush(fail bool) {
	n.mu.Lock()
	n.failPush = fail
	n.mu.Unlock()
}

func (n *recordingNotifier) counts() (push, clear int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.pushEvents), len(n.clearEvents)
}

func testReqID(n int) string {
	return fmt.Sprintf("req_%032x", n)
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

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func randomSessionNonce(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func dialServerlessWS(t *testing.T, httpBaseURL, query, bearer string, extra http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(httpBaseURL, "http") + "/?" + query
	hdr := make(http.Header)
	if bearer != "" {
		hdr.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extra {
		hdr[k] = append([]string(nil), v...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err == nil && conn != nil {
		conn.SetReadLimit(protocol.MaxWebSocketFrameBytes)
	}
	return conn, resp, err
}

func sendSocketFrame(t *testing.T, conn *websocket.Conn, frame *pb.RelaySocketFrame) {
	t.Helper()
	text, err := protocol.EncodeRelaySocketFrame(frame)
	if err != nil {
		t.Fatalf("EncodeRelaySocketFrame: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, []byte(text)); err != nil {
		t.Fatalf("ws write: %v", err)
	}
}

func readSocketFrame(t *testing.T, conn *websocket.Conn, timeout time.Duration) (*pb.RelaySocketFrame, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	msgType, raw, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if msgType != websocket.MessageText {
		return nil, fmt.Errorf("expected text frame, got %v", msgType)
	}
	return protocol.DecodeRelaySocketFrame(raw)
}

func connectMacWS(t *testing.T, httpBaseURL, macToken string, status pb.MacPresenceStatus, shown ...string) *websocket.Conn {
	t.Helper()
	conn, resp, err := dialServerlessWS(t, httpBaseURL, "role=mac", macToken, nil)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("dial mac WS failed (status=%d): %v", code, err)
	}
	sendSocketFrame(t, conn, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
			MacPresenceUpdate: &pb.MacPresenceUpdate{
				Status:          status,
				ShownRequestIds: shown,
			},
		},
	})
	for {
		f, err := readSocketFrame(t, conn, 3*time.Second)
		if err != nil {
			t.Fatalf("mac WS handshake read: %v", err)
		}
		if f.GetSocketPong() != nil {
			return conn
		}
	}
}

func connectHostWS(t *testing.T, httpBaseURL, reqID, hostToken string, hostNonce []byte) *websocket.Conn {
	t.Helper()
	if len(hostNonce) == 0 {
		hostNonce = randomSessionNonce(t)
	}
	conn, resp, err := dialServerlessWS(t, httpBaseURL, "role=host&request_id="+reqID, hostToken, nil)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("dial host WS failed (status=%d): %v", code, err)
	}
	sendSocketFrame(t, conn, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_HostSessionJoin{
			HostSessionJoin: &pb.HostSessionJoin{HostNonce: hostNonce},
		},
	})
	f, err := readSocketFrame(t, conn, 3*time.Second)
	if err != nil {
		t.Fatalf("read HostSessionJoined: %v", err)
	}
	if f.GetHostSessionJoined() == nil {
		t.Fatalf("expected HostSessionJoined, got %+v", f)
	}
	return conn
}

func connectAppWS(t *testing.T, httpBaseURL, reqID string, attempt uint32, deviceToken string) (*websocket.Conn, []byte) {
	t.Helper()
	conn, resp, err := dialServerlessWS(t, httpBaseURL, fmt.Sprintf("role=app&request_id=%s&attempt=%d", reqID, attempt), deviceToken, nil)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("dial app WS failed (status=%d): %v", code, err)
	}
	sendSocketFrame(t, conn, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_AppSessionJoin{
			AppSessionJoin: &pb.AppSessionJoin{},
		},
	})
	f, err := readSocketFrame(t, conn, 3*time.Second)
	if err != nil {
		t.Fatalf("read AppSessionJoined: %v", err)
	}
	joined := f.GetAppSessionJoined()
	if joined == nil || len(joined.HostNonce) != 32 {
		t.Fatalf("expected AppSessionJoined with 32-byte host_nonce, got %+v", f)
	}
	return conn, joined.HostNonce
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

	var resp2 pb.RegisterAccountKeyResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/account/key", iosToken, &pb.RegisterAccountKeyRequest{KeyId: keyA}, &resp2)
	if code != http.StatusOK || resp2.Created || resp2.KeyId != keyA {
		t.Fatalf("expected idempotent match, got status=%d resp=%+v", code, &resp2)
	}

	var resp3 pb.RegisterAccountKeyResponse
	code = doProto(t, srv.Handler(), http.MethodPost, "/v1/account/key", iosToken, &pb.RegisterAccountKeyRequest{KeyId: keyB}, &resp3)
	if code != http.StatusConflict || resp3.Created || resp3.KeyId != keyA {
		t.Fatalf("expected 409 conflict returning existing %s, got status=%d resp=%+v", keyA, code, &resp3)
	}
}

func TestAtomicFirstReadyWinsLock(t *testing.T) {
	srv, _, _, _, _, macID, macToken, iosID, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
	reqID := testReqID(1)

	var created pb.AuthRequestRecord
	code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, &created)
	if code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	var wg sync.WaitGroup
	results := make(chan int, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		results <- doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil)
	}()
	go func() {
		defer wg.Done()
		results <- doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", iosToken, &pb.ReadyRequest{DeviceId: iosID}, nil)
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

func TestParkedMacPresenceAckEscalationSnoozeAndExpiry(t *testing.T) {
	srv, _, clk, notif, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx := context.Background()

	// 1. Online unlocked Mac via parked WS -> notifies Mac via RequestsChanged poke, NO mobile push yet.
	macConn := connectMacWS(t, ts.URL, macToken, pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED)
	defer macConn.CloseNow()

	reqID := testReqID(10)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}
	poke, err := readSocketFrame(t, macConn, 3*time.Second)
	if err != nil || poke.GetRequestsChanged() == nil {
		t.Fatalf("expected RequestsChanged poke on Mac WS, got frame=%+v err=%v", poke, err)
	}
	if pushC, _ := notif.counts(); pushC != 0 {
		t.Fatalf("expected 0 mobile pushes initially, got %d", pushC)
	}

	// 2. Mac acks shown within 10s -> prevents 10s ack-timeout escalation.
	clk.Advance(5 * time.Second)
	sendSocketFrame(t, macConn, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
			MacPresenceUpdate: &pb.MacPresenceUpdate{
				Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
				ShownRequestIds: []string{reqID},
			},
		},
	})
	if f, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || f.GetSocketPong() == nil {
		t.Fatalf("expected SocketPong, got %+v err=%v", f, err)
	}

	clk.Advance(20 * time.Second)
	srv.FireDueTimers(ctx)
	if pushC, _ := notif.counts(); pushC != 0 {
		t.Fatalf("expected ack to suppress 10s timeout escalation, got push=%d", pushC)
	}

	// 3. Advance past 5m -> escalates to iOS.
	clk.Advance(5 * time.Minute)
	srv.FireDueTimers(ctx)
	if pushC, _ := notif.counts(); pushC != 1 {
		t.Fatalf("expected 1 mobile push after 5m escalation, got %d", pushC)
	}

	// 4. Snooze 15m -> clears mobile notifications and starts a fresh cycle on resume.
	var snoozed pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/snooze", macToken, &pb.SnoozeRequest{
		DurationSeconds: 15 * 60,
	}, &snoozed); code != http.StatusOK || snoozed.State != pb.RequestState_REQUEST_STATE_SNOOZED {
		t.Fatalf("snooze status=%d state=%v", code, snoozed.State)
	}
	if _, clearC := notif.counts(); clearC != 1 {
		t.Fatalf("expected 1 clear notification on snooze, got %d", clearC)
	}
	// Drain RequestsChanged poke emitted by snooze.
	if f, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || f.GetRequestsChanged() == nil {
		t.Fatalf("expected RequestsChanged after snooze, got %+v err=%v", f, err)
	}

	// Resume at +15m -> pokes Mac again, still no second push yet until 10s ack timeout.
	clk.Advance(15 * time.Minute)
	srv.FireDueTimers(ctx)
	if f, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || f.GetRequestsChanged() == nil {
		t.Fatalf("expected RequestsChanged on snooze resume, got %+v err=%v", f, err)
	}
	if pushC, _ := notif.counts(); pushC != 1 {
		t.Fatalf("expected no immediate push on snooze resume while Mac unlocked, got %d", pushC)
	}

	// 5. No shown-ack within 10s -> escalates via 10s ack timeout.
	clk.Advance(11 * time.Second)
	srv.FireDueTimers(ctx)
	if pushC, _ := notif.counts(); pushC != 2 {
		t.Fatalf("expected 2nd mobile push after 10s unacked resume, got %d", pushC)
	}

	// 6. 24h expiry clears mobile notifications and transitions to EXPIRED.
	clk.Advance(24 * time.Hour)
	srv.FireDueTimers(ctx)
	var after pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &after); code != http.StatusOK || after.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected EXPIRED, got code=%d state=%v", code, after.State)
	}
	if _, clearC := notif.counts(); clearC != 2 {
		t.Fatalf("expected clear notification on expiry, got %d", clearC)
	}
}

func TestImmediateEscalationGraceWindowAndAPNsRetry(t *testing.T) {
	t.Run("no_mac_connected_escalates_immediately", func(t *testing.T) {
		srv, _, _, notif, _, _, _, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
		reqID := testReqID(20)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqID,
			Payload: dummyEnvelope(t, hostKey, reqID, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create status %d", code)
		}
		if pushC, _ := notif.counts(); pushC != 1 {
			t.Fatalf("expected immediate mobile push with no Mac connected, got %d", pushC)
		}
	})

	for _, status := range []pb.MacPresenceStatus{
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_SLEEPING,
	} {
		t.Run("mac_"+status.String(), func(t *testing.T) {
			srv, _, clk, notif, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			macConn := connectMacWS(t, ts.URL, macToken, pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED)
			defer macConn.CloseNow()

			reqID := testReqID(21 + int(status))
			if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
				Id:      reqID,
				Payload: dummyEnvelope(t, hostKey, reqID, hostID),
			}, nil); code != http.StatusCreated {
				t.Fatalf("create status %d", code)
			}
			_, _ = readSocketFrame(t, macConn, 3*time.Second) // drain poke

			clk.Advance(2 * time.Second)
			sendSocketFrame(t, macConn, &pb.RelaySocketFrame{
				Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
					MacPresenceUpdate: &pb.MacPresenceUpdate{Status: status},
				},
			})
			if f, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || f.GetSocketPong() == nil {
				t.Fatalf("expected SocketPong after presence update, got %+v err=%v", f, err)
			}

			if pushC, _ := notif.counts(); pushC != 1 {
				t.Fatalf("expected immediate mobile push on %v, got %d", status, pushC)
			}
		})
	}

	t.Run("mac_unexpected_disconnect_uses_45s_grace", func(t *testing.T) {
		srv, _, clk, notif, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		ctx := context.Background()

		macConn := connectMacWS(t, ts.URL, macToken, pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED)
		reqID := testReqID(25)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqID,
			Payload: dummyEnvelope(t, hostKey, reqID, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create status %d", code)
		}
		_, _ = readSocketFrame(t, macConn, 3*time.Second)

		// Ack shown so 10s ack timeout won't fire.
		sendSocketFrame(t, macConn, &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
				MacPresenceUpdate: &pb.MacPresenceUpdate{
					Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
					ShownRequestIds: []string{reqID},
				},
			},
		})
		if f, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || f.GetSocketPong() == nil {
			t.Fatalf("expected SocketPong after ack, got %+v err=%v", f, err)
		}

		// Disconnect Mac unexpectedly -> sets 45s mac_grace_until BEFORE deleting WSMAC.
		_ = macConn.Close(websocket.StatusNormalClosure, "drop")
		waitUntil(t, 2*time.Second, "mac disconnect processed", func() bool {
			macs, _ := srv.store.ListWSMacs(ctx, "user-1", clk.Now())
			return len(macs) == 0
		})
		if pushC, _ := notif.counts(); pushC != 0 {
			t.Fatalf("expected 45s grace before escalating on Mac disconnect, got push=%d", pushC)
		}

		// At +44s still within grace.
		clk.Advance(44 * time.Second)
		srv.FireDueTimers(ctx)
		if pushC, _ := notif.counts(); pushC != 0 {
			t.Fatalf("expected no push before 45s grace expires, got %d", pushC)
		}

		// At +45s grace expires and escalates to mobile.
		clk.Advance(1 * time.Second)
		srv.FireDueTimers(ctx)
		if pushC, _ := notif.counts(); pushC != 1 {
			t.Fatalf("expected mobile push after 45s disconnect grace, got %d", pushC)
		}
	})

	t.Run("transient_apns_failure_retries_after_30s", func(t *testing.T) {
		srv, _, clk, notif, _, _, _, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
		ctx := context.Background()
		notif.setFailPush(true)

		reqID := testReqID(26)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqID,
			Payload: dummyEnvelope(t, hostKey, reqID, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create status %d", code)
		}
		if pushC, _ := notif.counts(); pushC != 0 {
			t.Fatalf("expected 0 successful pushes while APNs fails, got %d", pushC)
		}

		// A short outage retries quietly; one that outlasts the escalation delay is reported.
		for _, step := range []struct {
			advance time.Duration
			want    bool
		}{{30 * time.Second, false}, {5 * time.Minute, true}} {
			clk.Advance(step.advance)
			srv.FireDueTimers(ctx)
			if rec, err := srv.store.GetRequest(ctx, reqID, clk.Now()); err != nil || rec.Undeliverable != step.want {
				t.Fatalf("after %v: got %+v err=%v, want undeliverable=%v", step.advance, rec, err, step.want)
			}
		}

		// Still failing until 30s backoff passes.
		notif.setFailPush(false)
		clk.Advance(29 * time.Second)
		srv.FireDueTimers(ctx)
		if pushC, _ := notif.counts(); pushC != 0 {
			t.Fatalf("expected no retry before 30s backoff, got %d", pushC)
		}

		clk.Advance(1 * time.Second)
		srv.FireDueTimers(ctx)
		if pushC, _ := notif.counts(); pushC != 1 {
			t.Fatalf("expected APNs retry to succeed at 30s, got %d", pushC)
		}
		if rec, err := srv.store.GetRequest(ctx, reqID, clk.Now()); err != nil || rec.Undeliverable {
			t.Fatalf("expected delivery to clear undeliverable, got %+v err=%v", rec, err)
		}
	})

	for _, register := range []bool{false, true} {
		t.Run(fmt.Sprintf("zero_mobile_tokens_undeliverable_until_updated_app_uploads_token/register=%v", register), func(t *testing.T) {
			srv, store, _, notif, userToken, macID, macToken, iosID, _, hostID, hostToken, hostKey := setupTestEnv(t)
			ctx := context.Background()
			// Revoke the iPhone so user has 0 mobile tokens.
			if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+iosID, userToken, nil, nil); code != http.StatusNoContent {
				t.Fatalf("revoke ios status %d", code)
			}
			reqID := testReqID(27)
			var created pb.AuthRequestRecord
			if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
				Id:      reqID,
				Payload: dummyEnvelope(t, hostKey, reqID, hostID),
			}, &created); code != http.StatusCreated || !created.Undeliverable {
				t.Fatalf("create status %d undeliverable=%v", code, created.Undeliverable)
			}
			if pushC, _ := notif.counts(); pushC != 0 {
				t.Fatalf("expected 0 pushes with no mobile tokens, got %d", pushC)
			}
			meta, err := store.GetRequestMeta(ctx, reqID)
			if err != nil || !meta.MobileEscalated {
				t.Fatalf("expected mobile_escalated=true with 0 mobile tokens, got meta=%+v err=%v", meta, err)
			}

			// The updated app registers for push: the same request is delivered and still actionable.
			token := "updated-app"
			if register {
				if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices", userToken, &pb.RegisterDeviceRequest{Name: "iPad", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IPADOS, ApnsToken: &token}, nil); code != http.StatusCreated {
					t.Fatalf("register status %d", code)
				}
			} else if code := doProto(t, srv.Handler(), http.MethodPut, "/v1/devices/"+macID+"/apns-token", macToken, &pb.UpdateAPNsTokenRequest{ApnsToken: token}, nil); code != http.StatusNoContent {
				t.Fatalf("update token status %d", code)
			}
			if pushC, _ := notif.counts(); pushC != 1 {
				t.Fatalf("expected the pending request to be pushed to the updated app, got %d", pushC)
			}
			var list pb.ListRequestsResponse
			if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests", macToken, nil, &list); code != http.StatusOK || len(list.Requests) != 1 ||
				list.Requests[0].Id != reqID || list.Requests[0].State != pb.RequestState_REQUEST_STATE_PENDING || list.Requests[0].Undeliverable {
				t.Fatalf("expected the original request pending and delivered, got code=%d %+v", code, list.Requests)
			}
		})
	}
}

func TestSubscriptionInactiveAndHostRevocation(t *testing.T) {
	srv, store, clk, _, userToken, _, _, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	_ = store.EnsureAccount(ctx, "user-1", clk.Now().Add(-time.Minute), clk.Now())
	var errResp pb.ErrorResponse
	reqID1 := testReqID(30)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID1,
		Payload: dummyEnvelope(t, hostKey, reqID1, hostID),
	}, &errResp); code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
		t.Fatalf("expected 402 SUBSCRIPTION_INACTIVE, got %d %+v", code, &errResp)
	}

	_ = store.EnsureAccount(ctx, "user-1", clk.Now().Add(24*time.Hour), clk.Now())
	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+hostID, userToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoke host status %d", code)
	}
	reqID2 := testReqID(31)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID2,
		Payload: dummyEnvelope(t, hostKey, reqID2, hostID),
	}, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after host revocation, got %d", code)
	}
}

func TestDeleteAccountRevokesSessionsHostsAndRequests(t *testing.T) {
	srv, store, _, _, userToken, _, macToken, _, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
	ctx := context.Background()

	var otherSession pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-2",
		ActiveSubscription: true,
	}, &otherSession); code != http.StatusOK {
		t.Fatalf("user-2 dev session status %d", code)
	}

	reqID := testReqID(40)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/account", hostToken, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for host token deleting account, got %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/account", userToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting account, got %d", code)
	}

	for name, tok := range map[string]string{
		"user": userToken,
		"mac":  macToken,
		"ios":  iosToken,
		"host": hostToken,
	} {
		if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests", tok, nil, nil); code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for deleted user's %s token, got %d", name, code)
		}
	}

	if _, err := store.GetAccount(ctx, "user-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for deleted account, got %v", err)
	}
	if _, err := store.GetRequest(ctx, reqID, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for deleted user's request, got %v", err)
	}
	devs, hosts, err := store.ListDevicesAndHosts(ctx, "user-1")
	if err != nil || len(devs) != 0 || len(hosts) != 0 {
		t.Fatalf("expected 0 devices/hosts after deletion, got devs=%d hosts=%d err=%v", len(devs), len(hosts), err)
	}
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", otherSession.SessionToken, nil, nil); code != http.StatusOK {
		t.Fatalf("expected user-2 session still valid (200), got %d", code)
	}
}

func TestListDevices(t *testing.T) {
	srv, _, _, _, userToken, macID, _, iosID, _, hostID, hostToken, _ := setupTestEnv(t)

	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", hostToken, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for host token on GET /v1/devices, got %d", code)
	}
	var resp pb.ListDevicesResponse
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", userToken, nil, &resp); code != http.StatusOK {
		t.Fatalf("expected 200 on GET /v1/devices, got %d", code)
	}
	if len(resp.Devices) != 2 || len(resp.Hosts) != 1 || resp.Hosts[0].Id != hostID {
		t.Fatalf("unexpected devices/hosts: %+v", &resp)
	}
	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+iosID, userToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoke ios status %d", code)
	}
	var respAfter pb.ListDevicesResponse
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/devices", userToken, nil, &respAfter); code != http.StatusOK {
		t.Fatalf("GET /v1/devices after revoke status %d", code)
	}
	if len(respAfter.Devices) != 1 || respAfter.Devices[0].Id != macID {
		t.Fatalf("expected only mac device remaining, got %+v", respAfter.Devices)
	}
}

func TestSnoozeClampedTo24hExpiresAt(t *testing.T) {
	srv, _, clk, _, _, _, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	reqID := testReqID(50)

	var created pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, &created); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	clk.Advance(24*time.Hour - 10*time.Minute)
	var snoozed pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/snooze", macToken, &pb.SnoozeRequest{
		DurationSeconds: 30 * 60,
	}, &snoozed); code != http.StatusOK {
		t.Fatalf("snooze status %d", code)
	}
	if snoozed.State != pb.RequestState_REQUEST_STATE_SNOOZED || snoozed.TriggerAt != created.ExpiresAt || snoozed.GetSnoozeUntil() != created.ExpiresAt {
		t.Fatalf("expected snooze clamped to expires_at=%d, got %+v", created.ExpiresAt, &snoozed)
	}

	clk.Advance(10 * time.Minute)
	srv.FireDueTimers(context.Background())
	var after pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &after); code != http.StatusOK || after.State != pb.RequestState_REQUEST_STATE_EXPIRED {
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
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings", "", &pb.PairingInitRequest{
			LookupId:         hp.LookupID,
			HostEphemeralPub: hp.PublicKey,
			PubMac:           hp.PubMAC,
			HostName:         hp.HostName,
		}, &initResp); code != http.StatusCreated {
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

	hp1, pollTok1 := startPairing("host-1")
	if code := pollWithToken(hp1.LookupID, ""); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing X-Pairing-Poll-Token, got %d", code)
	}
	if code := pollWithToken(hp1.LookupID, "wrong-poll-token"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad X-Pairing-Poll-Token, got %d", code)
	}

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
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/pairings/"+hp1.LookupID, macToken, nil, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 on GET after approve, got %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/pairings/"+hp1.LookupID+"/approve", macToken, approveReq, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 on double approve, got %d", code)
	}
	if code := pollWithToken(hp1.LookupID, pollTok1); code != http.StatusOK {
		t.Fatalf("expected 200 on valid poll, got %d", code)
	}
	if code := pollWithToken(hp1.LookupID, pollTok1); code != http.StatusNotFound {
		t.Fatalf("expected 404 after one-time poll consumption, got %d", code)
	}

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

func TestDenyAndCompleteRequestValidation(t *testing.T) {
	srv, _, clk, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)

	// Deny stores opaque reason and closes active host WS with REQUEST_TERMINAL.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	reqDeny := testReqID(60)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqDeny,
		Payload: dummyEnvelope(t, hostKey, reqDeny, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}
	hostConn := connectHostWS(t, ts.URL, reqDeny, hostToken, nil)
	defer hostConn.CloseNow()

	denyEnv, err := e2ee.SealDenyReason(hostKey, reqDeny, hostID, &pb.DenyReasonPayload{Reason: "not now"})
	if err != nil {
		t.Fatalf("SealDenyReason: %v", err)
	}
	var denied pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqDeny+"/deny", macToken, &pb.DenyRequestRequest{
		DenyReason: denyEnv,
	}, &denied); code != http.StatusOK || denied.State != pb.RequestState_REQUEST_STATE_DENIED || denied.DenyReason == nil {
		t.Fatalf("unexpected deny response: code=%d rec=%+v", code, &denied)
	}
	openedReason, err := e2ee.OpenDenyReason(hostKey, reqDeny, hostID, denied.DenyReason)
	if err != nil || openedReason.Reason != "not now" {
		t.Fatalf("unexpected opened deny reason: %+v err=%v", openedReason, err)
	}
	closedFrame, err := readSocketFrame(t, hostConn, 3*time.Second)
	if err != nil || closedFrame.GetSocketClosed() == nil || closedFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
		t.Fatalf("expected SocketClosed(REQUEST_TERMINAL) on deny, got frame=%+v err=%v", closedFrame, err)
	}

	// CompleteRequest rejects expired requests with ErrExpired.
	reqExp := testReqID(61)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqExp,
		Payload: dummyEnvelope(t, hostKey, reqExp, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqExp+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	clk.Advance(DefaultConfig().RequestLifetime + time.Second)
	if _, err := srv.store.CompleteRequest(context.Background(), reqExp, 1, clk.Now()); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired completing expired request, got %v", err)
	}
}

func TestTwoPhaseWSJoinConnectStatusCodesAndHostOffline(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	reqID := testReqID(70)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	// Connect status codes table.
	for _, tc := range []struct {
		name   string
		query  string
		bearer string
		extra  http.Header
		want   int
	}{
		{name: "missing_auth", query: "role=mac", bearer: "", want: http.StatusUnauthorized},
		{name: "cross_origin", query: "role=host&request_id=" + reqID, bearer: hostToken, extra: http.Header{"Origin": {"https://evil.example"}}, want: http.StatusForbidden},
		{name: "bad_role", query: "role=bogus", bearer: macToken, want: http.StatusBadRequest},
		{name: "bad_req_id", query: "role=host&request_id=req-bad", bearer: hostToken, want: http.StatusBadRequest},
		{name: "host_on_mac_role", query: "role=mac", bearer: hostToken, want: http.StatusForbidden},
		{name: "ios_on_mac_role", query: "role=mac", bearer: iosToken, want: http.StatusForbidden},
		{name: "missing_request", query: "role=host&request_id=" + testReqID(999), bearer: hostToken, want: http.StatusNotFound},
		{name: "app_before_ready", query: "role=app&request_id=" + reqID + "&attempt=1", bearer: macToken, want: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, resp, err := dialServerlessWS(t, ts.URL, tc.query, tc.bearer, tc.extra)
			if err == nil {
				_ = conn.CloseNow()
				t.Fatalf("expected dial failure with %d, succeeded", tc.want)
			}
			if resp == nil || resp.StatusCode != tc.want {
				t.Fatalf("expected HTTP %d, got resp=%+v err=%v", tc.want, resp, err)
			}
		})
	}

	// Disconnect the host between Ready and the app upgrade. The app must
	// still connect and receive the normal host-offline abort.
	host := connectHostWS(t, ts.URL, reqID, hostToken, nil)
	defer host.CloseNow()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	meta, err := srv.store.GetRequestMeta(t.Context(), reqID)
	if err != nil || meta.HostConnID == "" {
		t.Fatalf("expected bound host, got %+v err=%v", meta, err)
	}
	srv.HandleWSDisconnect(t.Context(), meta.HostConnID)
	appConn, _, err := dialServerlessWS(t, ts.URL, "role=app&request_id="+reqID+"&attempt=1", macToken, nil)
	if err != nil {
		t.Fatalf("dial app WS: %v", err)
	}
	defer appConn.CloseNow()
	sendSocketFrame(t, appConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_AppSessionJoin{AppSessionJoin: &pb.AppSessionJoin{}}})
	closedFrame, err := readSocketFrame(t, appConn, 3*time.Second)
	if err != nil || closedFrame.GetSocketClosed() == nil || closedFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED || closedFrame.GetSocketClosed().Attempt != 1 {
		t.Fatalf("expected SocketClosed(ATTEMPT_ABORTED, attempt=1) when host offline, got frame=%+v err=%v", closedFrame, err)
	}
	var rec pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &rec); code != http.StatusOK || rec.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected lock released back to PENDING, got code=%d state=%v", code, rec.State)
	}
}

func TestCommitBeforeForwardAndLateFrameDrain(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	reqID := testReqID(80)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	hostNonce := randomSessionNonce(t)
	hostConn := connectHostWS(t, ts.URL, reqID, hostToken, hostNonce)
	defer hostConn.CloseNow()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn, gotHostNonce := connectAppWS(t, ts.URL, reqID, 1, macToken)
	defer appConn.CloseNow()
	if !bytes.Equal(gotHostNonce, hostNonce) {
		t.Fatalf("host_nonce mismatch")
	}

	appNonce := randomSessionNonce(t)

	// Host sends CommandExited(COMPLETED) -> relay commits terminal state BEFORE forwarding AND keeps bindings alive for drain!
	exitFrame := &pb.WireFrame{
		RequestId:       reqID,
		Attempt:         1,
		Direction:       pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:        &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 2, Ciphertext: make([]byte, 16)},
		HostNonce:       hostNonce,
		AppNonce:        appNonce,
		TerminalOutcome: pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED,
	}
	sendSocketFrame(t, hostConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: exitFrame}})

	gotExit, err := readSocketFrame(t, appConn, 3*time.Second)
	if err != nil || gotExit.GetWireFrame() == nil || gotExit.GetWireFrame().GetEnvelope().GetSeq() != 2 {
		t.Fatalf("expected forwarded CommandExited frame, got %+v err=%v", gotExit, err)
	}

	// Request is already COMPLETED in store.
	var rec pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &rec); code != http.StatusOK || rec.State != pb.RequestState_REQUEST_STATE_COMPLETED {
		t.Fatalf("expected COMPLETED persisted before forward, got code=%d state=%v", code, rec.State)
	}

	// Late in-flight frame (e.g., seq 1 delivered out of order after seq 2) STILL drains through preserved bindings!
	lateFrame := &pb.WireFrame{
		RequestId: reqID,
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	}
	sendSocketFrame(t, hostConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: lateFrame}})
	gotLate, err := readSocketFrame(t, appConn, 3*time.Second)
	if err != nil || gotLate.GetWireFrame() == nil || gotLate.GetWireFrame().GetEnvelope().GetSeq() != 1 {
		t.Fatalf("expected late in-flight frame seq=1 to drain post-COMPLETED, got %+v err=%v", gotLate, err)
	}

	// Next SocketPing from app closes cleanly with REQUEST_TERMINAL.
	sendSocketFrame(t, appConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}}})
	closedFrame, err := readSocketFrame(t, appConn, 3*time.Second)
	if err != nil || closedFrame.GetSocketClosed() == nil || closedFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
		t.Fatalf("expected SocketClosed(REQUEST_TERMINAL) on post-terminal ping, got %+v err=%v", closedFrame, err)
	}
}

func TestRollingAttemptLeaseAndDroppedDisconnectRecovery(t *testing.T) {
	srv, _, clk, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx := context.Background()

	reqID := testReqID(90)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	hostConn := connectHostWS(t, ts.URL, reqID, hostToken, nil)
	defer hostConn.CloseNow()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn, _ := connectAppWS(t, ts.URL, reqID, 1, macToken)
	defer appConn.CloseNow()

	// App pings at +30s -> renews rolling 45s lease to +75s.
	clk.Advance(30 * time.Second)
	sendSocketFrame(t, appConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}}})
	if f, err := readSocketFrame(t, appConn, 3*time.Second); err != nil || f.GetSocketPong() == nil {
		t.Fatalf("expected SocketPong, got %+v err=%v", f, err)
	}

	// At +60s (past original 45s lease, before renewed +75s), request is STILL IN_PROGRESS!
	clk.Advance(30 * time.Second)
	srv.FireDueTimers(ctx)
	var rec pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &rec); code != http.StatusOK || rec.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		t.Fatalf("expected IN_PROGRESS while lease renewed, got code=%d state=%v", code, rec.State)
	}

	// Simulate dropped $disconnect on app WS (API GW best-effort $disconnect drop).
	meta, err := srv.store.GetRequestMeta(ctx, reqID)
	if err != nil || meta.AppConnID == "" {
		t.Fatalf("expected app_conn_id bound, got meta=%+v err=%v", meta, err)
	}
	srv.LocalGateway().SetDropDisconnect(meta.AppConnID, true)
	_ = appConn.CloseNow()

	// Advance past renewed 45s lease -> timer fires, releases lock back to PENDING, and sends ATTEMPT_ABORTED to host!
	clk.Advance(16 * time.Second)
	srv.FireDueTimers(ctx)

	abortedFrame, err := readSocketFrame(t, hostConn, 3*time.Second)
	if err != nil || abortedFrame.GetSocketClosed() == nil || abortedFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED || abortedFrame.GetSocketClosed().Attempt != 1 {
		t.Fatalf("expected SocketClosed(ATTEMPT_ABORTED, attempt=1) on lease expiry, got %+v err=%v", abortedFrame, err)
	}
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqID, hostToken, nil, &rec); code != http.StatusOK || rec.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected PENDING after lease expiry, got code=%d state=%v", code, rec.State)
	}
}

func TestHostReplacementAndLocalGatewayFaultInjection(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	reqID := testReqID(100)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	original := connectHostWS(t, ts.URL, reqID, hostToken, nil)
	defer original.CloseNow()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	// Replacement before the app binds preserves Ready and supplies the new nonce.
	nonce := randomSessionNonce(t)
	hostConn1 := connectHostWS(t, ts.URL, reqID, hostToken, nonce)
	defer hostConn1.CloseNow()
	if f, err := readSocketFrame(t, original, 3*time.Second); err != nil || f.GetSocketClosed().GetReason() != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED {
		t.Fatalf("expected original host to be replaced, got %+v err=%v", f, err)
	}
	appConn1, gotNonce := connectAppWS(t, ts.URL, reqID, 1, macToken)
	defer appConn1.CloseNow()
	if !bytes.Equal(gotNonce, nonce) {
		t.Fatal("app did not receive replacement host nonce")
	}

	// Host reconnects while IN_PROGRESS -> old host gets REPLACED, active app gets ATTEMPT_ABORTED, lock releases to PENDING.
	hostNonce2 := randomSessionNonce(t)
	hostConn2 := connectHostWS(t, ts.URL, reqID, hostToken, hostNonce2)
	defer hostConn2.CloseNow()

	oldHostFrame, err := readSocketFrame(t, hostConn1, 3*time.Second)
	if err != nil || oldHostFrame.GetSocketClosed() == nil || oldHostFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED {
		t.Fatalf("expected REPLACED on old host, got %+v err=%v", oldHostFrame, err)
	}
	oldAppFrame, err := readSocketFrame(t, appConn1, 3*time.Second)
	if err != nil || oldAppFrame.GetSocketClosed() == nil || oldAppFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED || oldAppFrame.GetSocketClosed().Attempt != 1 {
		t.Fatalf("expected ATTEMPT_ABORTED(attempt=1) on active app when host reconnected, got %+v err=%v", oldAppFrame, err)
	}

	// LocalGateway enforces API Gateway constraints: binary frames rejected with 1003, >32 KiB rejected with 1009.
	binConn, _, err := dialServerlessWS(t, ts.URL, "role=mac", macToken, nil)
	if err != nil {
		t.Fatalf("dial mac for binary test: %v", err)
	}
	defer binConn.CloseNow()
	wCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = binConn.Write(wCtx, websocket.MessageBinary, []byte("binary"))
	if _, _, rErr := binConn.Read(wCtx); websocket.CloseStatus(rErr) != websocket.StatusUnsupportedData {
		t.Fatalf("expected StatusUnsupportedData (1003) on binary frame, got %v (err=%v)", websocket.CloseStatus(rErr), rErr)
	}

	bigConn, _, err := dialServerlessWS(t, ts.URL, "role=mac", macToken, nil)
	if err != nil {
		t.Fatalf("dial mac for oversize test: %v", err)
	}
	defer bigConn.CloseNow()
	_ = bigConn.Write(wCtx, websocket.MessageText, bytes.Repeat([]byte("A"), protocol.MaxWebSocketFrameBytes+128))
	if _, _, rErr := bigConn.Read(wCtx); websocket.CloseStatus(rErr) != websocket.StatusMessageTooBig {
		t.Fatalf("expected StatusMessageTooBig (1009) on >32KiB frame, got %v (err=%v)", websocket.CloseStatus(rErr), rErr)
	}

	// LocalGateway InjectRawText delivers non-protocol API GW JSON frame without breaking the socket.
	meta, err := srv.store.GetRequestMeta(context.Background(), reqID)
	if err != nil || meta.HostConnID == "" {
		t.Fatalf("expected active hostConn2 bound, got meta=%+v err=%v", meta, err)
	}
	if err := srv.LocalGateway().InjectRawText(wCtx, meta.HostConnID, `{"message":"Internal server error","connectionId":"abc"}`); err != nil {
		t.Fatalf("InjectRawText: %v", err)
	}
	msgType, rawJSON, err := hostConn2.Read(wCtx)
	if err != nil || msgType != websocket.MessageText || !strings.Contains(string(rawJSON), "Internal server error") {
		t.Fatalf("expected injected JSON text frame, got type=%v body=%q err=%v", msgType, string(rawJSON), err)
	}
}

func TestSessionBlobSideChannel(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create second user to verify cross-user 403.
	var user2 pb.DevSessionResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/dev/session", "", &pb.DevSessionRequest{
		UserId:             "user-other",
		ActiveSubscription: true,
	}, &user2); code != http.StatusOK {
		t.Fatalf("user-other session status %d", code)
	}

	reqID := testReqID(110)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create status %d", code)
	}

	hostNonce := randomSessionNonce(t)
	appNonce := randomSessionNonce(t)
	hostConn := connectHostWS(t, ts.URL, reqID, hostToken, hostNonce)
	defer hostConn.CloseNow()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn, _ := connectAppWS(t, ts.URL, reqID, 1, macToken)
	defer appConn.CloseNow()

	blobPathHost := fmt.Sprintf("/v1/sessions/%s/blobs/1/host_to_app/7", reqID)
	blobPathApp := fmt.Sprintf("/v1/sessions/%s/blobs/1/app_to_host/3", reqID)

	validHostFrame := &pb.WireFrame{
		RequestId: reqID,
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 7, Ciphertext: bytes.Repeat([]byte{0x42}, 30*1024)},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	}

	// Host cannot PUT app_to_host (403); app cannot PUT host_to_app (403); other user gets 403.
	if code := doProto(t, srv.Handler(), http.MethodPut, blobPathApp, hostToken, validHostFrame, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for host PUT app_to_host, got %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPut, blobPathHost, macToken, validHostFrame, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for app PUT host_to_app, got %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodPut, blobPathHost, user2.SessionToken, validHostFrame, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for other user PUT, got %d", code)
	}

	// CommandExited outcome frames are forbidden in blob uploads (must travel inline).
	outcomeFrame := &pb.WireFrame{
		RequestId:       reqID,
		Attempt:         1,
		Direction:       pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:        &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 7, Ciphertext: make([]byte, 32)},
		HostNonce:       hostNonce,
		AppNonce:        appNonce,
		TerminalOutcome: pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED,
	}
	if code := doProto(t, srv.Handler(), http.MethodPut, blobPathHost, hostToken, outcomeFrame, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting outcome blob upload, got %d", code)
	}

	// Over 2.5 MiB payload rejected with 413.
	oversizeReq := httptest.NewRequest(http.MethodPut, blobPathHost, bytes.NewReader(make([]byte, protocol.MaxBlobBytes+1)))
	oversizeReq.Header.Set("Authorization", "Bearer "+hostToken)
	oversizeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oversizeRec, oversizeReq)
	if oversizeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >2.5MiB blob, got %d", oversizeRec.Code)
	}

	// Host PUTs valid host_to_app blob -> 204 No Content.
	if code := doProto(t, srv.Handler(), http.MethodPut, blobPathHost, hostToken, validHostFrame, nil); code != http.StatusNoContent {
		t.Fatalf("expected 204 for valid host blob PUT, got %d", code)
	}

	// Host cannot GET its own host_to_app blob (403); user-owned app (mac or ios) CAN GET it; other user gets 403.
	if code := doProto(t, srv.Handler(), http.MethodGet, blobPathHost, hostToken, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for host GET host_to_app, got %d", code)
	}
	if code := doProto(t, srv.Handler(), http.MethodGet, blobPathHost, user2.SessionToken, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for other user GET, got %d", code)
	}

	// Complete the request via CommandExited frame first, then verify app STILL fetches the blob post-COMPLETED!
	exitFrame := &pb.WireFrame{
		RequestId:       reqID,
		Attempt:         1,
		Direction:       pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:        &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 8, Ciphertext: make([]byte, 16)},
		HostNonce:       hostNonce,
		AppNonce:        appNonce,
		TerminalOutcome: pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED,
	}
	sendSocketFrame(t, hostConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: exitFrame}})
	if _, err := readSocketFrame(t, appConn, 3*time.Second); err != nil {
		t.Fatalf("expected forwarded CommandExited frame: %v", err)
	}
	var gotBlob pb.WireFrame
	if code := doProto(t, srv.Handler(), http.MethodGet, blobPathHost, iosToken, nil, &gotBlob); code != http.StatusOK {
		t.Fatalf("expected 200 fetching blob post-COMPLETED, got %d", code)
	}
	if gotBlob.GetEnvelope().GetSeq() != 7 || len(gotBlob.GetEnvelope().GetCiphertext()) != 30*1024 {
		t.Fatalf("fetched blob payload mismatch: seq=%d len=%d", gotBlob.GetEnvelope().GetSeq(), len(gotBlob.GetEnvelope().GetCiphertext()))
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
	p, err := store.LookupToken(ctx, sharedHash)
	if err != nil || p.UserID != "user-1" || p.Kind != PrincipalUser {
		t.Fatalf("expected user-1 principal preserved, got %+v err=%v", p, err)
	}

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

func TestScopedRevocationDoesNotAffectOtherUserWithSameID(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	srv := NewServer(store, clk, &recordingNotifier{}, nil, cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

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
	rawHostTokenA, hostKeyA := pairTestHost(t, srv, userASess.SessionToken, "user-a", sharedID, "host-a")
	rawHostTokenB, hostKeyB := pairTestHost(t, srv, userBSess.SessionToken, "user-b", "host-b", "host-b")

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

	reqA := testReqID(120)
	reqB := testReqID(121)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", rawHostTokenA, &pb.CreateRequestRequest{
		Id:      reqA,
		Payload: dummyEnvelope(t, hostKeyA, reqA, sharedID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create req-a status %d", code)
	}
	hostConnA := connectHostWS(t, ts.URL, reqA, rawHostTokenA, nil)
	defer hostConnA.CloseNow()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", rawHostTokenB, &pb.CreateRequestRequest{
		Id:      reqB,
		Payload: dummyEnvelope(t, hostKeyB, reqB, "host-b"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create req-b status %d", code)
	}
	hostNonceB := randomSessionNonce(t)
	hostConnB := connectHostWS(t, ts.URL, reqB, rawHostTokenB, hostNonceB)
	defer hostConnB.CloseNow()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqB+"/ready", devTokenB, &pb.ReadyRequest{
		DeviceId: sharedID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready req-b status %d", code)
	}
	appConnB, _ := connectAppWS(t, ts.URL, reqB, 1, devTokenB)
	defer appConnB.CloseNow()

	// User A revokes "shared-id".
	if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+sharedID, userASess.SessionToken, nil, nil); code != http.StatusNoContent {
		t.Fatalf("user-a revoke shared-id status %d", code)
	}

	closedA, err := readSocketFrame(t, hostConnA, 3*time.Second)
	if err != nil || closedA.GetSocketClosed() == nil || closedA.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
		t.Fatalf("expected user-a host WS closed with REQUEST_TERMINAL, got %+v err=%v", closedA, err)
	}
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqA, rawHostTokenA, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected user-a host token 401 after revocation, got %d", code)
	}

	// User B's device token and active WS session MUST remain completely untouched!
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqB, devTokenB, nil, nil); code != http.StatusOK {
		t.Fatalf("expected user-b device token still valid (200), got %d", code)
	}
	wf := &pb.WireFrame{
		RequestId: reqB,
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: hostNonceB,
		AppNonce:  randomSessionNonce(t),
	}
	sendSocketFrame(t, appConnB, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf}})
	gotB, err := readSocketFrame(t, hostConnB, 3*time.Second)
	if err != nil || gotB.GetWireFrame() == nil || gotB.GetWireFrame().GetEnvelope().GetSeq() != 1 {
		t.Fatalf("expected user-b hostConnB to receive forwarded frame, got %+v err=%v", gotB, err)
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

		reqDelWS := testReqID(200)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqDelWS,
			Payload: dummyEnvelope(t, hostKey, reqDelWS, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create request status %d", code)
		}
		hostConn := connectHostWS(t, ts.URL, reqDelWS, hostToken, nil)
		defer hostConn.CloseNow()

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

		// 2. Revocation succeeds -> revokes code, deletes account, closes live WS!
		verifier.mu.Lock()
		verifier.revokeErr = nil
		verifier.mu.Unlock()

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

		closedFrame, err := readSocketFrame(t, hostConn, 2*time.Second)
		if err != nil || closedFrame.GetSocketClosed() == nil || closedFrame.GetSocketClosed().Reason != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
			t.Fatalf("expected host WS closed with REQUEST_TERMINAL, got frame=%+v err=%v", closedFrame, err)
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

func TestParkedMacWSRequestsChangedPokeOnCreateAndDeny(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Legacy HTTP presence endpoint is removed (404).
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/devices/"+macID+"/presence", macToken, nil, nil); code != http.StatusNotFound {
		t.Fatalf("expected 404 for removed presence endpoint, got %d", code)
	}

	macConn := connectMacWS(t, ts.URL, macToken, pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED)
	defer macConn.CloseNow()

	reqID := testReqID(201)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}
	if poke, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || poke.GetRequestsChanged() == nil {
		t.Fatalf("expected RequestsChanged poke on CreateRequest, got %+v err=%v", poke, err)
	}

	var list pb.ListRequestsResponse
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests", macToken, nil, &list); code != http.StatusOK || len(list.Requests) != 1 || list.Requests[0].Id != reqID {
		t.Fatalf("unexpected GET /v1/requests: code=%d resp=%+v", code, &list)
	}

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/deny", macToken, nil, nil); code != http.StatusOK {
		t.Fatalf("deny request status %d", code)
	}
	if poke, err := readSocketFrame(t, macConn, 3*time.Second); err != nil || poke.GetRequestsChanged() == nil {
		t.Fatalf("expected RequestsChanged poke on DenyRequest, got %+v err=%v", poke, err)
	}
	list.Reset()
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests", macToken, nil, &list); code != http.StatusOK || len(list.Requests) != 0 {
		t.Fatalf("expected empty active list after deny, got code=%d resp=%+v", code, &list)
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
			Id:      testReqID(301),
			Payload: dummyEnvelope(t, hostKey, testReqID(301), "host-notif"),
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
			Id:      testReqID(302),
			Payload: dummyEnvelope(t, hostKey, testReqID(302), "host-notif"),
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
		Id:      testReqID(303),
		Payload: dummyEnvelope(t, hostKey, testReqID(303), "host-req"),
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
		Id:      testReqID(304),
		Payload: dummyEnvelope(t, hostKey, testReqID(304), "host-req"),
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
		Id:      testReqID(305),
		Payload: dummyEnvelope(t, hostKey, testReqID(305), "host-req"),
	}, &errResp); code != http.StatusPaymentRequired || errResp.Code != pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE {
		t.Fatalf("expected 402 SUBSCRIPTION_INACTIVE after T2 expiry, got code=%d err=%+v", code, &errResp)
	}
	if verifier.calls() != 2 {
		t.Fatalf("expected exactly 1 new Apple re-query on T2 expiry (total 2), got %d", verifier.calls())
	}

	// 3. Subsequent CreateRequest and GET /v1/billing/status polls MUST stay 402 / inactive WITHOUT calling Apple again!
	for i := 0; i < 5; i++ {
		errResp.Reset()
		reqID := testReqID(310 + i)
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

func TestAPNsTargets(t *testing.T) {
	offline := &StoredDevice{ID: "offline", Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS, APNSToken: "a"}
	online := &StoredDevice{ID: "online", Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS, APNSToken: "b"}
	devs := []*StoredDevice{offline, online, {Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS, APNSToken: " "}}
	if got := apnsTargets(devs, nil); !slices.Equal(got, []*StoredDevice{offline, online}) {
		t.Fatalf("expected both registered Macs, got %d targets", len(got))
	}
	if got := apnsTargets(devs, []*WSMacRecord{{DeviceID: online.ID}}); !slices.Equal(got, []*StoredDevice{offline}) {
		t.Fatal("only the offline Mac should receive an alert")
	}
}

func TestMacOfflineFallbackAPNsEscalationAndClear(t *testing.T) {
	for _, status := range []pb.MacPresenceStatus{
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_SLEEPING,
	} {
		t.Run(status.String(), func(t *testing.T) {
			srv, store, clk, _, userToken, macID, macToken, _, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
			handler := srv.Handler()
			update := &pb.UpdateAPNsTokenRequest{ApnsToken: "connected"}
			if code := doProto(t, handler, http.MethodPut, "/v1/devices/"+macID+"/apns-token", macToken, update, nil); code != http.StatusNoContent {
				t.Fatalf("update Mac token status %d", code)
			}
			register := func(token string, platform pb.DevicePlatform) string {
				var resp pb.RegisterDeviceResponse
				req := &pb.RegisterDeviceRequest{Name: token, Platform: platform, ApnsToken: &token}
				if code := doProto(t, handler, http.MethodPost, "/v1/devices", userToken, req, &resp); code != http.StatusCreated {
					t.Fatalf("register %s status %d", token, code)
				}
				return resp.Device.Id
			}
			register("offline", pb.DevicePlatform_DEVICE_PLATFORM_MACOS)
			register("ipad", pb.DevicePlatform_DEVICE_PLATFORM_IPADOS)
			staleID := register("stale", pb.DevicePlatform_DEVICE_PLATFORM_MACOS)

			var mu sync.Mutex
			pushes := map[string][]string{}
			apns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token := strings.TrimPrefix(r.URL.Path, "/3/device/")
				kind := r.Header.Get("apns-push-type")
				mu.Lock()
				pushes[kind] = append(pushes[kind], token)
				mu.Unlock()
				if token == "stale" {
					w.WriteHeader(http.StatusGone)
					fmt.Fprintf(w, `{"reason":"Unregistered","timestamp":%d}`, clk.Now().UnixMilli())
				}
			}))
			defer apns.Close()
			_, key := generateTestES256PEM(t)
			notifier, err := NewAPNsNotifier(APNsConfig{
				Topic: "com.conncastle.agentaccess", TeamID: "TEAM123456", KeyID: "APNSKEY123",
				PrivateKeyPEM: key, EndpointOverride: apns.URL, Clock: clk,
				OnUnregistered: func(ctx context.Context, uid, did, tok string, gen uint64, ts int64) {
					if err := store.ClearDeviceAPNsToken(ctx, uid, did, tok, gen, ts); err != nil {
						t.Error(err)
					}
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			srv.notifier = notifier
			ts := httptest.NewServer(handler)
			defer ts.Close()
			conn := connectMacWS(t, ts.URL, macToken, status)
			defer conn.CloseNow()

			id := testReqID(930)
			req := &pb.CreateRequestRequest{Id: id, Payload: dummyEnvelope(t, hostKey, id, hostID)}
			if code := doProto(t, handler, http.MethodPost, "/v1/requests", hostToken, req, nil); code != http.StatusCreated {
				t.Fatalf("create status %d", code)
			}
			if status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				clk.Advance(11 * time.Second)
				srv.FireDueTimers(context.Background())
			}
			action, body := "deny", proto.Message(&pb.DenyRequestRequest{})
			if status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED {
				action, body = "snooze", &pb.SnoozeRequest{DurationSeconds: 60}
			}
			if code := doProto(t, handler, http.MethodPost, "/v1/requests/"+id+"/"+action, iosToken, body, nil); code != http.StatusOK {
				t.Fatalf("%s status %d", action, code)
			}
			mu.Lock()
			defer mu.Unlock()
			slices.Sort(pushes["alert"])
			slices.Sort(pushes["background"])
			wantAlerts := []string{"apns-token-iphone", "ipad", "offline", "stale"}
			if status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				// An unlocked Mac that never showed the request needs the alert too.
				wantAlerts = slices.Insert(wantAlerts, 1, "connected")
			}
			if !slices.Equal(pushes["alert"], wantAlerts) {
				t.Fatalf("alert targets %v", pushes["alert"])
			}
			// The connected Mac receives the clear, while the 410 token has been removed.
			if !slices.Equal(pushes["background"], []string{"apns-token-iphone", "connected", "ipad", "offline"}) {
				t.Fatalf("%s clear targets %v", action, pushes["background"])
			}
			if active, err := store.IsDeviceActive(context.Background(), "user-1", staleID); err != nil || !active {
				t.Fatalf("410 should keep Mac registered: active=%v err=%v", active, err)
			}
		})
	}

	// Mac-only account: when the only APNs device is a connected Mac, escalation
	// defers instead of marking MobileEscalated so a later disconnect or WSMAC
	// expiry still delivers the offline fallback alert.
	for _, tc := range []struct {
		name           string
		status         pb.MacPresenceStatus
		dropDisconnect bool
	}{
		{"unlocked_disconnects_after_escalate", pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED, false},
		{"locked_disconnects_later", pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED, false},
		{"locked_wsmac_expires_without_disconnect", pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, store, clk, notif, userToken, macID, macToken, iosID, _, hostID, hostToken, hostKey := setupTestEnv(t)
			handler := srv.Handler()
			ctx := context.Background()
			if code := doProto(t, handler, http.MethodDelete, "/v1/devices/"+iosID, userToken, nil, nil); code != http.StatusNoContent {
				t.Fatalf("revoke ios status %d", code)
			}
			if code := doProto(t, handler, http.MethodPut, "/v1/devices/"+macID+"/apns-token", macToken, &pb.UpdateAPNsTokenRequest{ApnsToken: "only-mac"}, nil); code != http.StatusNoContent {
				t.Fatalf("put mac token status %d", code)
			}
			ts := httptest.NewServer(handler)
			defer ts.Close()
			conn := connectMacWS(t, ts.URL, macToken, tc.status)
			defer conn.CloseNow()

			id := testReqID(935)
			if code := doProto(t, handler, http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{Id: id, Payload: dummyEnvelope(t, hostKey, id, hostID)}, nil); code != http.StatusCreated {
				t.Fatalf("create status %d", code)
			}
			if tc.status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				_, _ = readSocketFrame(t, conn, 3*time.Second)
				sendSocketFrame(t, conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
					MacPresenceUpdate: &pb.MacPresenceUpdate{Status: tc.status, ShownRequestIds: []string{id}},
				}})
				_, _ = readSocketFrame(t, conn, 3*time.Second)
				clk.Advance(6 * time.Minute)
				srv.FireDueTimers(ctx)
			}
			if pushes, _ := notif.counts(); pushes != 0 {
				t.Fatalf("expected 0 pushes while only Mac is connected, got %d", pushes)
			}
			if meta, err := store.GetRequestMeta(ctx, id); err != nil || meta.MobileEscalated {
				t.Fatalf("expected MobileEscalated=false while Mac is excluded, got meta=%+v err=%v", meta, err)
			}

			if tc.dropDisconnect {
				clk.Advance(wsConnTTL)
				srv.FireDueTimers(ctx)
			} else {
				_ = conn.Close(websocket.StatusNormalClosure, "updater")
				waitUntil(t, 2*time.Second, "mac disconnect delivers fallback alert", func() bool {
					pushes, _ := notif.counts()
					return pushes == 1
				})
			}
			if pushes, _ := notif.counts(); pushes != 1 {
				t.Fatalf("expected fallback push after Mac went offline, got %d", pushes)
			}
			if meta, err := store.GetRequestMeta(ctx, id); err != nil || !meta.MobileEscalated {
				t.Fatalf("expected MobileEscalated=true after fallback push, got meta=%+v err=%v", meta, err)
			}
		})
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
			Id:      testReqID(320),
			Payload: dummyEnvelope(t, hostKey, testReqID(320), "host-sf"),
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

func TestServerlessSocketPingAndBidirectionalForwarding(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := NewMemoryStore()
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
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
	reqID := testReqID(401)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, "host-ws-ping"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	hostNonce := randomSessionNonce(t)
	hostConn := connectHostWS(t, ts.URL, reqID, hostToken, hostNonce)
	defer hostConn.CloseNow()

	var readyResp pb.ReadyResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", authResp.DeviceToken, &pb.ReadyRequest{
		DeviceId: authResp.Device.Id,
	}, &readyResp); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn, gotHostNonce := connectAppWS(t, ts.URL, reqID, 1, authResp.DeviceToken)
	defer appConn.CloseNow()
	if !bytes.Equal(gotHostNonce, hostNonce) {
		t.Fatalf("host_nonce mismatch")
	}

	// Both sides round-trip SocketPing -> SocketPong cleanly.
	sendSocketFrame(t, hostConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}}})
	if f, err := readSocketFrame(t, hostConn, 3*time.Second); err != nil || f.GetSocketPong() == nil {
		t.Fatalf("expected host SocketPong, got %+v err=%v", f, err)
	}
	sendSocketFrame(t, appConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}}})
	if f, err := readSocketFrame(t, appConn, 3*time.Second); err != nil || f.GetSocketPong() == nil {
		t.Fatalf("expected app SocketPong, got %+v err=%v", f, err)
	}

	appNonce := randomSessionNonce(t)
	appToHost := &pb.WireFrame{
		RequestId: reqID,
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	}
	hostToApp := &pb.WireFrame{
		RequestId: reqID,
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:  &pb.EncryptedEnvelope{Version: protocol.EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 16)},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	}
	sendSocketFrame(t, appConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: appToHost}})
	sendSocketFrame(t, hostConn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: hostToApp}})

	if f, err := readSocketFrame(t, hostConn, 3*time.Second); err != nil || !proto.Equal(f.GetWireFrame(), appToHost) {
		t.Fatalf("expected host to receive appToHost, got %+v err=%v", f, err)
	}
	if f, err := readSocketFrame(t, appConn, 3*time.Second); err != nil || !proto.Equal(f.GetWireFrame(), hostToApp) {
		t.Fatalf("expected app to receive hostToApp, got %+v err=%v", f, err)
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

func TestServerGracefulShutdownDrainsHealthzAndLocalGateway(t *testing.T) {
	srv, _, _, _, _, macID, macToken, _, _, hostID, hostToken, hostKey := setupTestEnv(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	reqID := testReqID(402)
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: dummyEnvelope(t, hostKey, reqID, hostID),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	hostConn := connectHostWS(t, ts.URL, reqID, hostToken, nil)
	defer hostConn.CloseNow()

	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{
		DeviceId: macID,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}
	appConn, _ := connectAppWS(t, ts.URL, reqID, 1, macToken)
	defer appConn.CloseNow()

	healthBefore, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil || healthBefore.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200 before shutdown, got resp=%+v err=%v", healthBefore, err)
	}
	_ = healthBefore.Body.Close()

	srv.Shutdown()

	healthAfter, err := ts.Client().Get(ts.URL + "/healthz")
	if err != nil || healthAfter.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 after shutdown, got resp=%+v err=%v", healthAfter, err)
	}
	_ = healthAfter.Body.Close()

	// Both active LocalGateway WebSockets are closed on shutdown.
	for name, conn := range map[string]*websocket.Conn{"host": hostConn, "app": appConn} {
		if _, err := readSocketFrame(t, conn, 2*time.Second); err == nil {
			t.Fatalf("expected %s WS closed on shutdown", name)
		}
	}

	// New WS connects return 503 during shutdown.
	if _, resp, err := dialServerlessWS(t, ts.URL, "role=host&request_id="+reqID, hostToken, nil); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for new host WS during drain, got resp=%+v err=%v", resp, err)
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

func TestRequestReaderUpgrade(t *testing.T) {
	srv, _, _, _, _, _, mac, _, _, _, host, _ := setupTestEnv(t)
	srv.cfg.RequireSealedReader = true
	var resp pb.ErrorResponse
	if code := doProto(t, srv.Handler(), "GET", "/v1/requests", mac, nil, &resp); code != 426 || !strings.Contains(resp.Message, "App Store") {
		t.Fatalf("stale reader: %d %v", code, &resp)
	}
	req := httptest.NewRequest("GET", "/v1/requests", nil)
	req.Header.Set("Authorization", "Bearer "+mac)
	req.Header.Set("X-Agent-Access-Sealed-Requests", "1")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("current reader: %d", rec.Code)
	}
	create := &pb.CreateRequestRequest{Id: testReqID(900), Payload: &pb.SealedEnvelope{Version: 1, Ciphertext: make([]byte, 32)}}
	if code := doProto(t, srv.Handler(), "POST", "/v1/requests", host, create, nil); code != 400 {
		t.Fatalf("unsalted write without released version: %d", code)
	}
}

// Steps run in order against a phone and an offline Mac that both have push
// tokens. wantPushes lists the devices alerted by each delivery attempt.
func TestDeliveryAcrossAppVersions(t *testing.T) {
	for _, tc := range []struct {
		name, steps       string
		wantUndeliverable bool
		wantPushes        string
	}{
		{"updated app gets every waiting request", "reject:mac list-old:phone submit submit list-new:phone list-new:phone", false, "mac+phone mac+phone mac+phone mac+phone"},
		{"outdated app reports in while its alert is in flight", "reject:mac inflight-list-old:phone submit", true, "mac+phone mac+phone"},
		{"current apps do not repeat failed alerts", "reject:mac reject:phone submit list-new:phone list-new:mac", true, "mac+phone"},
		{"token replaced while the old one fails", "reject:mac reject:phone inflight-token:phone submit", false, "mac+phone mac+phone2"},
		{"outdated app replaces its token while the old one fails", "list-old:phone reject:mac reject:phone inflight-token-old:phone submit", true, "mac+phone mac+phone2"},
		{"outdated app replaces its token after accepting the alert", "list-old:phone reject:mac inflight-token-old:phone submit", true, "mac+phone"},
		{"alert reached only an app later found outdated", "reject:mac submit list-old:phone", true, "mac+phone mac+phone"},
		{"alert also reached a current app", "submit list-old:phone", false, "mac+phone"},
		{"current app outage alerts outdated app once", "list-old:phone outage:mac submit accept:mac retry retry", false, "mac+phone mac"},
		{"outdated app outage is retried after a current app alert", "list-old:phone outage:phone submit accept:phone retry retry", false, "mac+phone phone"},
		{"outdated app outage is reported and retried", "list-old:phone reject:mac outage:phone submit accept:phone retry retry", true, "mac+phone phone"},
		{"locked current Mac holds the request", "connect:LOCKED list-old:phone reject:phone submit", false, "phone"},
		{"locked current Mac disconnects", "connect:LOCKED list-old:phone submit disconnect", false, "phone mac"},
		{"locked Mac turns out to be outdated", "connect:LOCKED reject:phone submit list-old:mac", true, "phone mac"},
		{"unlocked Mac cannot be poked", "connect:ONLINE_UNLOCKED break-pokes reject:phone submit", false, "mac+phone"},
		{"unlocked Mac cannot be poked or alerted", "connect:ONLINE_UNLOCKED break-pokes reject:mac reject:phone submit", true, "mac+phone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, clk, notif, _, macID, macToken, iosID, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
			srv.cfg.RequireSealedReader = true
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()
			ids, bearers := map[string]string{"mac": macID, "phone": iosID}, map[string]string{"mac": macToken, "phone": iosToken}
			call := func(device, method, path, sealed string, body proto.Message, want int) {
				t.Helper()
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.Header.Set("X-Agent-Access-Sealed-Requests", sealed)
					srv.Handler().ServeHTTP(w, r)
				})
				if code := doProto(t, h, method, path, bearers[device], body, nil); code != want {
					t.Fatalf("%s %s status %d, want %d", method, path, code, want)
				}
			}
			putToken := func(device, token, sealed string) {
				call(device, "PUT", "/v1/devices/"+ids[device]+"/apns-token", sealed, &pb.UpdateAPNsTokenRequest{ApnsToken: token}, 204)
			}
			putToken("mac", "mac", "1")
			putToken("phone", "phone", "1")

			var pushes, requests []string
			var inflight string
			var conn *websocket.Conn
			outcomes := map[string]string{}
			var run func(step string)
			notif.onPush = func(devs []*StoredDevice) (res MobilePushResult) {
				var tokens []string
				for _, d := range devs {
					tokens = append(tokens, d.APNSToken)
					switch outcomes[d.APNSToken] {
					case "reject":
						res.PermanentErr = append(res.PermanentErr, d.ID)
					case "outage":
						res.TransientErr = append(res.TransientErr, d.ID)
					default:
						res.Sent = append(res.Sent, d.ID)
					}
				}
				slices.Sort(tokens)
				pushes = append(pushes, strings.Join(tokens, "+"))
				if step := inflight; step != "" {
					inflight = ""
					run(step)
				}
				return res
			}
			run = func(step string) {
				if rest, ok := strings.CutPrefix(step, "inflight-"); ok {
					inflight = rest
					return
				}
				verb, arg, _ := strings.Cut(step, ":")
				switch verb {
				case "accept", "reject", "outage":
					outcomes[arg] = verb
				case "list-old":
					call(arg, "GET", "/v1/requests", "", nil, 426)
				case "list-new":
					call(arg, "GET", "/v1/requests", "1", nil, 200)
				case "token":
					putToken(arg, arg+"2", "1")
				case "token-old":
					putToken(arg, arg+"2", "")
				case "submit":
					id := testReqID(940 + len(requests))
					requests = append(requests, id)
					if code := doProto(t, srv.Handler(), "POST", "/v1/requests", hostToken, &pb.CreateRequestRequest{Id: id, Payload: dummyEnvelope(t, hostKey, id, hostID)}, nil); code != 201 {
						t.Fatalf("create status %d", code)
					}
				case "retry":
					clk.Advance(srv.cfg.APNsRetryBackoff)
					srv.FireDueTimers(context.Background())
				case "connect":
					conn = connectMacWS(t, ts.URL, macToken, pb.MacPresenceStatus(pb.MacPresenceStatus_value["MAC_PRESENCE_STATUS_"+arg]))
				case "disconnect":
					_ = conn.CloseNow()
					waitUntil(t, 2*time.Second, "mac disconnect processed", func() bool {
						meta, err := srv.store.GetRequestMeta(context.Background(), requests[0])
						return err == nil && meta.MobileEscalated
					})
				case "break-pokes":
					srv.LocalGateway().SetPostInterceptor(func(string, []byte, func([]byte) error) error { return errors.New("gateway unavailable") })
				default:
					t.Fatalf("unknown step %q", step)
				}
			}
			for _, step := range strings.Fields(tc.steps) {
				run(step)
			}
			for _, id := range requests {
				var rec pb.AuthRequestRecord
				if code := doProto(t, srv.Handler(), "GET", "/v1/requests/"+id, hostToken, nil, &rec); code != 200 || rec.Undeliverable != tc.wantUndeliverable {
					t.Errorf("code=%d undeliverable=%v, want %v", code, rec.Undeliverable, tc.wantUndeliverable)
				}
			}
			if got := strings.Join(pushes, " "); got != tc.wantPushes {
				t.Errorf("pushes %q, want %q", got, tc.wantPushes)
			}
		})
	}
}

type hookedRelayStore struct {
	*MemoryStore
	onGetRequestMeta func() error
	onComplete       func() error
	onReleaseReady   func() error
	onSetMacGrace    func() error
	onListWSMacs     func() ([]*WSMacRecord, error, bool)
}

func (h *hookedRelayStore) GetRequestMeta(ctx context.Context, requestID string) (*RequestMeta, error) {
	if h.onGetRequestMeta != nil {
		if err := h.onGetRequestMeta(); err != nil {
			return nil, err
		}
	}
	return h.MemoryStore.GetRequestMeta(ctx, requestID)
}

func (h *hookedRelayStore) CompleteRequest(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	if h.onComplete != nil {
		if err := h.onComplete(); err != nil {
			return nil, err
		}
	}
	return h.MemoryStore.CompleteRequest(ctx, requestID, attempt, now)
}

func (h *hookedRelayStore) ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, bool, error) {
	if h.onReleaseReady != nil {
		if err := h.onReleaseReady(); err != nil {
			return nil, false, err
		}
	}
	return h.MemoryStore.ReleaseReadyLock(ctx, requestID, attempt, now)
}

func (h *hookedRelayStore) SetRequestMacGrace(ctx context.Context, userID, requestID string, graceUntil, nowSec int64) (bool, error) {
	if h.onSetMacGrace != nil {
		if err := h.onSetMacGrace(); err != nil {
			return false, err
		}
	}
	return h.MemoryStore.SetRequestMacGrace(ctx, userID, requestID, graceUntil, nowSec)
}

func (h *hookedRelayStore) ListWSMacs(ctx context.Context, userID string, now time.Time) ([]*WSMacRecord, error) {
	if h.onListWSMacs != nil {
		if macs, err, override := h.onListWSMacs(); override {
			return macs, err
		}
	}
	return h.MemoryStore.ListWSMacs(ctx, userID, now)
}

type failingTimerScheduler struct {
	err error
}

func (f *failingTimerScheduler) Schedule(context.Context, string, time.Time) error {
	return f.err
}

type capturingGateway struct {
	mu     sync.Mutex
	frames map[string][]*pb.RelaySocketFrame
}

func newCapturingGateway() *capturingGateway {
	return &capturingGateway{frames: make(map[string][]*pb.RelaySocketFrame)}
}

func (g *capturingGateway) PostToConnection(_ context.Context, connID string, payload []byte) error {
	frame, err := protocol.DecodeRelaySocketFrame(payload)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.frames[connID] = append(g.frames[connID], frame)
	g.mu.Unlock()
	return nil
}

func (g *capturingGateway) DeleteConnection(context.Context, string) error { return nil }

func (g *capturingGateway) count(connID string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.frames[connID])
}

func (g *capturingGateway) last(connID string) *pb.RelaySocketFrame {
	g.mu.Lock()
	defer g.mu.Unlock()
	list := g.frames[connID]
	if len(list) == 0 {
		return nil
	}
	return list[len(list)-1]
}

func TestCommandExitedCommitBeforeForwardErrorAndIdempotency(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	setupBound := func(t *testing.T, reqID string) (*Server, *hookedRelayStore, *capturingGateway, *fakeClock) {
		t.Helper()
		clk := newFakeClock(now)
		hs := &hookedRelayStore{MemoryStore: NewMemoryStore()}
		gw := newCapturingGateway()
		cfg := DefaultConfig()
		cfg.Gateway = gw
		srv := NewServer(hs, clk, &recordingNotifier{}, nil, cfg)
		_ = hs.EnsureAccount(ctx, "u1", now.Add(time.Hour), now)
		_ = hs.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         reqID,
			UserId:     "u1",
			HostId:     "h1",
			State:      pb.RequestState_REQUEST_STATE_PENDING,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Unix(),
			EscalateAt: now.Add(5 * time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
		})
		if _, err := hs.BindHostSession(ctx, reqID, "h1", "conn-host", bytes.Repeat([]byte{0x11}, protocol.SessionNonceSize), now); err != nil {
			t.Fatal(err)
		}
		if _, err := hs.TryAcquireReadyLock(ctx, "u1", reqID, "dev-1", now.Add(45*time.Second), now); err != nil {
			t.Fatal(err)
		}
		if _, err := hs.BindAppSession(ctx, reqID, "u1", "dev-1", "conn-app", 1, now.Add(45*time.Second), now); err != nil {
			t.Fatal(err)
		}
		return srv, hs, gw, clk
	}

	makeExitFrame := func(reqID string, outcome pb.CommandOutcome) []byte {
		raw, err := protocol.EncodeRelaySocketFrame(&pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_WireFrame{
				WireFrame: &pb.WireFrame{
					RequestId:       reqID,
					Attempt:         1,
					Direction:       pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
					HostNonce:       bytes.Repeat([]byte{0x11}, protocol.SessionNonceSize),
					AppNonce:        bytes.Repeat([]byte{0x22}, protocol.SessionNonceSize),
					TerminalOutcome: outcome,
					Envelope: &pb.EncryptedEnvelope{
						Version:    1,
						Seq:        2,
						Ciphertext: bytes.Repeat([]byte{0xaa}, protocol.AESGCMTagSize+4),
					},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// 1. CompleteRequest store error -> returns 500 and MUST NOT forward CommandExited(COMPLETED).
	req1 := testReqID(911)
	srv1, hs1, gw1, _ := setupBound(t, req1)
	hs1.onComplete = func() error { return errors.New("ddb unavailable") }
	if status := srv1.HandleWSMessage(ctx, "conn-host", makeExitFrame(req1, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED)); status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on CompleteRequest store error, got %d", status)
	}
	if gw1.count("conn-app") != 0 {
		t.Fatalf("expected 0 forwarded frames on CompleteRequest error, got %d", gw1.count("conn-app"))
	}

	// 2. Concurrent cancellation before CommandExited(COMPLETED) -> MUST NOT forward COMPLETED.
	req2 := testReqID(912)
	srv2, hs2, gw2, _ := setupBound(t, req2)
	if _, err := hs2.CancelRequest(ctx, "u1", "h1", req2, now); err != nil {
		t.Fatal(err)
	}
	if status := srv2.HandleWSMessage(ctx, "conn-host", makeExitFrame(req2, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED)); status != http.StatusOK {
		t.Fatalf("expected 200 on cancelled CompleteRequest, got %d", status)
	}
	if gw2.count("conn-app") != 0 {
		t.Fatalf("expected 0 forwarded frames after cancellation, got %d", gw2.count("conn-app"))
	}

	// 3. Expired before CommandExited(COMPLETED) -> triggers NotifyRequestTerminal(REQUEST_TERMINAL), NOT COMPLETED.
	req3 := testReqID(913)
	srv3, _, gw3, clk3 := setupBound(t, req3)
	clk3.Advance(2 * time.Hour)
	srv3.HandleWSMessage(ctx, "conn-host", makeExitFrame(req3, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED))
	last3 := gw3.last("conn-app")
	if last3 == nil || last3.GetSocketClosed().GetReason() != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
		t.Fatalf("expected REQUEST_TERMINAL close on expired CommandExited, got %+v", last3)
	}

	// 4. Successful COMPLETED + idempotent duplicate COMPLETED both forward cleanly.
	req4 := testReqID(914)
	srv4, _, gw4, _ := setupBound(t, req4)
	exitCompleted := makeExitFrame(req4, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED)
	if status := srv4.HandleWSMessage(ctx, "conn-host", exitCompleted); status != http.StatusOK {
		t.Fatalf("first COMPLETED status %d", status)
	}
	if status := srv4.HandleWSMessage(ctx, "conn-host", exitCompleted); status != http.StatusOK {
		t.Fatalf("duplicate COMPLETED status %d", status)
	}
	if gw4.count("conn-app") != 2 {
		t.Fatalf("expected 2 forwarded COMPLETED frames (initial + idempotent duplicate), got %d", gw4.count("conn-app"))
	}

	// 5. ReleaseReadyLock store error on FAILED -> returns 500 and MUST NOT forward.
	req5 := testReqID(915)
	srv5, hs5, gw5, _ := setupBound(t, req5)
	hs5.onReleaseReady = func() error { return errors.New("ddb write error") }
	if status := srv5.HandleWSMessage(ctx, "conn-host", makeExitFrame(req5, pb.CommandOutcome_COMMAND_OUTCOME_FAILED)); status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on ReleaseReadyLock error, got %d", status)
	}
	if gw5.count("conn-app") != 0 {
		t.Fatalf("expected 0 forwarded frames on ReleaseReadyLock error, got %d", gw5.count("conn-app"))
	}

	// 6. Expired before CommandExited(FAILED) -> runs NotifyRequestTerminal(REQUEST_TERMINAL), NOT FAILED.
	req6 := testReqID(916)
	srv6, _, gw6, clk6 := setupBound(t, req6)
	clk6.Advance(2 * time.Hour)
	srv6.HandleWSMessage(ctx, "conn-host", makeExitFrame(req6, pb.CommandOutcome_COMMAND_OUTCOME_FAILED))
	last6 := gw6.last("conn-app")
	if last6 == nil || last6.GetSocketClosed().GetReason() != pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
		t.Fatalf("expected REQUEST_TERMINAL on expired FAILED exit, got %+v", last6)
	}
}

func TestEvaluateRequestErrorPropagationAndMacGraceRaceOrdering(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	t.Run("propagates_store_and_scheduler_errors_while_missing_and_terminal_are_nil", func(t *testing.T) {
		clk := newFakeClock(now)
		hs := &hookedRelayStore{MemoryStore: NewMemoryStore()}
		cfg := DefaultConfig()
		cfg.TimerScheduler = &failingTimerScheduler{err: errors.New("sfn throttled")}
		srv := NewServer(hs, clk, &recordingNotifier{}, nil, cfg)

		// Missing request -> idempotent nil.
		if err := srv.EvaluateRequest(ctx, testReqID(920), now); err != nil {
			t.Fatalf("expected nil for missing request, got %v", err)
		}

		// Store read error -> non-nil operational error.
		hs.onGetRequestMeta = func() error { return errors.New("ddb transient read failure") }
		if err := srv.EvaluateRequest(ctx, testReqID(921), now); err == nil {
			t.Fatal("expected error from EvaluateRequest on transient GetRequestMeta failure")
		}
		hs.onGetRequestMeta = nil

		// Scheduler failure -> non-nil operational error.
		reqID := testReqID(922)
		_ = hs.EnsureAccount(ctx, "u1", now.Add(time.Hour), now)
		_ = hs.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         reqID,
			UserId:     "u1",
			HostId:     "h1",
			State:      pb.RequestState_REQUEST_STATE_SNOOZED,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Add(5 * time.Minute).Unix(),
			EscalateAt: now.Add(10 * time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
		})
		if err := srv.EvaluateRequest(ctx, reqID, now); err == nil {
			t.Fatal("expected error from EvaluateRequest on TimerScheduler.Schedule failure")
		}
	})

	t.Run("rechecks_grace_after_observing_no_macs_and_retains_wsmac_on_grace_error_and_explicit_lock_clears_grace", func(t *testing.T) {
		clk := newFakeClock(now)
		hs := &hookedRelayStore{MemoryStore: NewMemoryStore()}
		notif := &recordingNotifier{}
		gw := newCapturingGateway()
		cfg := DefaultConfig()
		cfg.Gateway = gw
		srv := NewServer(hs, clk, notif, nil, cfg)

		_ = hs.EnsureAccount(ctx, "u1", now.Add(time.Hour), now)
		_, dHash, _ := e2ee.GenerateOpaqueToken()
		_ = hs.CreateDevice(ctx, &StoredDevice{
			ID: "dev-mac", UserID: "u1", Name: "Mac", Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS, CreatedAt: now,
		}, dHash)
		_, iHash, _ := e2ee.GenerateOpaqueToken()
		_ = hs.CreateDevice(ctx, &StoredDevice{
			ID: "dev-ios", UserID: "u1", Name: "iPhone", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS, APNSToken: "tok-ios", CreatedAt: now,
		}, iHash)
		_ = hs.PutWSMac(ctx, &WSMacRecord{
			UserID: "u1", DeviceID: "dev-mac", ConnID: "conn-mac-1",
			Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED, ExpiresAt: now.Add(time.Hour),
		})

		reqID := testReqID(923)
		_ = hs.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         reqID,
			UserId:     "u1",
			HostId:     "h1",
			State:      pb.RequestState_REQUEST_STATE_PENDING,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Unix(),
			EscalateAt: now.Add(5 * time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
		})
		if err := srv.EvaluateRequest(ctx, reqID, now); err != nil {
			t.Fatalf("initial EvaluateRequest: %v", err)
		}
		_, _ = hs.MarkRequestMacAcked(ctx, "u1", reqID)

		// Sub-case A: Failed SetRequestMacGrace during handleMacGone must NOT delete WSMAC.
		hs.onSetMacGrace = func() error { return errors.New("ddb grace write failed") }
		srv.handleMacGone(ctx, "u1", "dev-mac", "conn-mac-1", now.Add(5*time.Second), "")
		hs.onSetMacGrace = nil
		macsAfterErr, _ := hs.ListWSMacs(ctx, "u1", now.Add(5*time.Second))
		if len(macsAfterErr) != 1 {
			t.Fatalf("expected WSMAC retained when SetRequestMacGrace fails, got %d", len(macsAfterErr))
		}

		// Sub-case B: Race where EvaluateRequest reads MacGraceUntil==0, then handleMacGone writes
		// grace and deletes WSMAC BEFORE ListWSMacs returns 0 Macs. Recheck must prevent immediate APNs!
		raceInjected := false
		hs.onListWSMacs = func() ([]*WSMacRecord, error, bool) {
			if !raceInjected {
				raceInjected = true
				srv.handleMacGone(ctx, "u1", "dev-mac", "conn-mac-1", now.Add(5*time.Second), reqID)
			}
			return nil, nil, false
		}
		if err := srv.EvaluateRequest(ctx, reqID, now.Add(5*time.Second)); err != nil {
			t.Fatalf("race EvaluateRequest: %v", err)
		}
		hs.onListWSMacs = nil
		if pushes, _ := notif.counts(); pushes != 0 {
			t.Fatalf("expected 0 APNs pushes during 45s disconnect grace despite stale initial meta, got %d", pushes)
		}

		// Sub-case C: Mac reconnects during the 45s grace window, then user explicitly sends LOCKED.
		// Explicit LOCKED must clear the leftover future mac_grace_until and escalate immediately!
		_ = hs.PutWSConn(ctx, &WSConnRecord{
			ConnID: "conn-mac-2", Role: WSRoleMac, UserID: "u1", DeviceID: "dev-mac", ExpiresAt: now.Add(time.Hour),
		})
		_ = hs.PutWSMac(ctx, &WSMacRecord{
			UserID: "u1", DeviceID: "dev-mac", ConnID: "conn-mac-2",
			Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED, ExpiresAt: now.Add(time.Hour),
		})
		clk.Advance(10 * time.Second) // still 40s left in old disconnect grace!
		lockBytes, err := protocol.EncodeRelaySocketFrame(&pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_MacPresenceUpdate{
				MacPresenceUpdate: &pb.MacPresenceUpdate{
					Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		srv.HandleWSMessage(ctx, "conn-mac-2", lockBytes)
		if pushes, _ := notif.counts(); pushes != 1 {
			t.Fatalf("expected explicit LOCKED after reconnect to override old grace and escalate immediately, got %d pushes", pushes)
		}
	})

	t.Run("mac_ping_never_overwrites_lock_or_resurrects_disconnected_wsmac", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 5, 1, 15, 0, 0, 0, time.UTC))
		now := clk.Now()
		hs := &hookedRelayStore{MemoryStore: NewMemoryStore()}
		gw := newCapturingGateway()
		cfg := DefaultConfig()
		cfg.Gateway = gw
		srv := NewServer(hs, clk, nil, nil, cfg)

		_ = hs.EnsureAccount(ctx, "u1", now.Add(time.Hour), now)
		_, dHash, _ := e2ee.GenerateOpaqueToken()
		_ = hs.CreateDevice(ctx, &StoredDevice{
			ID: "dev-mac", UserID: "u1", Name: "Mac", Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS, CreatedAt: now,
		}, dHash)
		_ = hs.PutWSConn(ctx, &WSConnRecord{
			ConnID: "conn-mac", Role: WSRoleMac, UserID: "u1", DeviceID: "dev-mac", ExpiresAt: now.Add(wsConnTTL),
		})
		_ = hs.PutWSMac(ctx, &WSMacRecord{
			UserID: "u1", DeviceID: "dev-mac", ConnID: "conn-mac",
			Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED, ExpiresAt: now.Add(wsConnTTL),
		})

		pingBytes, err := protocol.EncodeRelaySocketFrame(&pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Case A: Concurrent LOCKED update lands right as ping's ListWSMacs returns the older ONLINE_UNLOCKED snapshot.
		hs.onListWSMacs = func() ([]*WSMacRecord, error, bool) {
			snapshot, listErr := hs.MemoryStore.ListWSMacs(ctx, "u1", clk.Now())
			// Simulate concurrent Lambda updating status to LOCKED before ping finishes.
			_ = hs.MemoryStore.PutWSMac(ctx, &WSMacRecord{
				UserID: "u1", DeviceID: "dev-mac", ConnID: "conn-mac",
				Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED, ExpiresAt: now.Add(wsConnTTL),
			})
			return snapshot, listErr, true
		}
		srv.HandleWSMessage(ctx, "conn-mac", pingBytes)
		hs.onListWSMacs = nil

		macs, _ := hs.ListWSMacs(ctx, "u1", now)
		if len(macs) != 1 || macs[0].Status != pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED {
			t.Fatalf("expected concurrent LOCKED status preserved across Mac ping, got %+v", macs)
		}
		if len(gw.frames["conn-mac"]) == 0 || gw.frames["conn-mac"][len(gw.frames["conn-mac"])-1].GetSocketPong() == nil {
			t.Fatalf("expected SocketPong reply on Mac ping, got %+v", gw.frames["conn-mac"])
		}

		// Case B: Concurrent $disconnect deletes WSMAC right as ping's ListWSMacs returns the stale snapshot.
		hs.onListWSMacs = func() ([]*WSMacRecord, error, bool) {
			snapshot, listErr := hs.MemoryStore.ListWSMacs(ctx, "u1", clk.Now())
			_ = hs.MemoryStore.DeleteWSMac(ctx, "u1", "dev-mac", "conn-mac")
			return snapshot, listErr, true
		}
		srv.HandleWSMessage(ctx, "conn-mac", pingBytes)
		hs.onListWSMacs = nil

		macsAfterDisconnect, _ := hs.ListWSMacs(ctx, "u1", now)
		if len(macsAfterDisconnect) != 0 {
			t.Fatalf("expected Mac ping not to resurrect disconnected WSMAC, got %+v", macsAfterDisconnect)
		}
	})

	t.Run("app_disconnect_and_device_revocation_emit_scoped_attempt_aborted", func(t *testing.T) {
		srv, _, _, _, _, macID, macToken, iosID, iosToken, hostID, hostToken, hostKey := setupTestEnv(t)
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		reqID := testReqID(924)
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
			Id:      reqID,
			Payload: dummyEnvelope(t, hostKey, reqID, hostID),
		}, nil); code != http.StatusCreated {
			t.Fatalf("create status %d", code)
		}
		hostConn := connectHostWS(t, ts.URL, reqID, hostToken, nil)
		defer hostConn.CloseNow()

		// Attempt 1: app disconnects -> host receives ATTEMPT_ABORTED with Attempt == 1.
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", macToken, &pb.ReadyRequest{DeviceId: macID}, nil); code != http.StatusOK {
			t.Fatalf("ready 1 status %d", code)
		}
		appConn1, _ := connectAppWS(t, ts.URL, reqID, 1, macToken)
		_ = appConn1.Close(websocket.StatusNormalClosure, "gone")
		abort1, err := readSocketFrame(t, hostConn, 3*time.Second)
		if err != nil || abort1.GetSocketClosed().GetReason() != pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED || abort1.GetSocketClosed().GetAttempt() != 1 {
			t.Fatalf("expected ATTEMPT_ABORTED(attempt=1) on app disconnect, got %+v err=%v", abort1, err)
		}

		// Attempt 2: active device revoked -> both app and host receive ATTEMPT_ABORTED with Attempt == 2.
		if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqID+"/ready", iosToken, &pb.ReadyRequest{DeviceId: iosID}, nil); code != http.StatusOK {
			t.Fatalf("ready 2 status %d", code)
		}
		appConn2, _ := connectAppWS(t, ts.URL, reqID, 2, iosToken)
		defer appConn2.CloseNow()
		if code := doProto(t, srv.Handler(), http.MethodDelete, "/v1/devices/"+iosID, macToken, nil, nil); code != http.StatusNoContent {
			t.Fatalf("revoke device status %d", code)
		}
		appAbort2, err := readSocketFrame(t, appConn2, 3*time.Second)
		if err != nil || appAbort2.GetSocketClosed().GetReason() != pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED || appAbort2.GetSocketClosed().GetAttempt() != 2 {
			t.Fatalf("expected ATTEMPT_ABORTED(attempt=2) on revoked app, got %+v err=%v", appAbort2, err)
		}
		hostAbort2, err := readSocketFrame(t, hostConn, 3*time.Second)
		if err != nil || hostAbort2.GetSocketClosed().GetReason() != pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED || hostAbort2.GetSocketClosed().GetAttempt() != 2 {
			t.Fatalf("expected ATTEMPT_ABORTED(attempt=2) on host after device revocation, got %+v err=%v", hostAbort2, err)
		}
	})

	t.Run("memory_blob_store_overwrites_remain_evictable_within_byte_cap", func(t *testing.T) {
		bs := NewMemoryBlobStore()
		oneMiB := bytes.Repeat([]byte{0x11}, 1024*1024)
		twoHalfMiB := bytes.Repeat([]byte{0x22}, protocol.MaxBlobBytes)

		// Fill to the 64 MiB cap with 64 x 1 MiB blobs.
		for i := 0; i < 64; i++ {
			if err := bs.Put(ctx, fmt.Sprintf("k-%02d", i), oneMiB); err != nil {
				t.Fatalf("initial put %d: %v", i, err)
			}
		}
		// Repeatedly overwrite older keys with larger 2.5 MiB blobs: previously skipping
		// evict==key dropped overwritten keys from m.order and blew past maxMemoryBlobBytes.
		for i := 0; i < 32; i++ {
			key := fmt.Sprintf("k-%02d", i)
			if err := bs.Put(ctx, key, twoHalfMiB); err != nil {
				t.Fatalf("overwrite put %d: %v", i, err)
			}
			bs.mu.Lock()
			total := bs.totalBytes
			blobCount := len(bs.blobs)
			orderCount := len(bs.order)
			bs.mu.Unlock()
			if total > maxMemoryBlobBytes {
				t.Fatalf("after overwrite %d: totalBytes %d exceeded cap %d", i, total, maxMemoryBlobBytes)
			}
			if blobCount != orderCount {
				t.Fatalf("after overwrite %d: blobs (%d) != eviction queue (%d)", i, blobCount, orderCount)
			}
		}
		// Earliest overwritten keys must have been evicted by later 2.5 MiB overwrites.
		if _, err := bs.Get(ctx, "k-00"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected earliest overwritten key k-00 to be evicted, got err=%v", err)
		}
		// Most recently overwritten key must still be present with its new payload.
		got, err := bs.Get(ctx, "k-31")
		if err != nil || len(got) != len(twoHalfMiB) {
			t.Fatalf("expected latest overwritten key k-31 intact, len=%d err=%v", len(got), err)
		}
	})
}
