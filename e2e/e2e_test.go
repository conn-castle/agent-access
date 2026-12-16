package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/cli"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"github.com/conn-castle/agent-access/relay"
	"google.golang.org/protobuf/proto"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// simulatedApp models an Apple client holding AccountKey and device bearer token.
type simulatedApp struct {
	baseURL     string
	accountKey  []byte
	userID      string
	deviceID    string
	deviceToken string
	httpClient  *http.Client
}

func (a *simulatedApp) doProto(t *testing.T, method, path string, reqMsg, respMsg proto.Message) int {
	t.Helper()
	var body io.Reader
	if reqMsg != nil {
		raw, err := proto.Marshal(reqMsg)
		if err != nil {
			t.Fatalf("marshal %T: %v", reqMsg, err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, a.baseURL+path, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if reqMsg != nil {
		req.Header.Set("Content-Type", protocol.ContentTypeProtobuf)
	}
	req.Header.Set("Authorization", "Bearer "+a.deviceToken)
	resp, err := a.httpClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if respMsg != nil && len(data) > 0 && resp.StatusCode < 400 {
		if err := protocol.UnmarshalStrict(data, respMsg, nil); err != nil {
			t.Fatalf("unmarshal %T: %v", respMsg, err)
		}
	}
	return resp.StatusCode
}

func (a *simulatedApp) approvePairingCode(t *testing.T, code, hostID string) {
	t.Helper()
	lookupID, err := e2ee.PairingLookupID(code)
	if err != nil {
		t.Fatalf("PairingLookupID: %v", err)
	}
	var view pb.PairingSessionView
	if st := a.doProto(t, http.MethodGet, "/v1/pairings/"+lookupID, nil, &view); st != http.StatusOK {
		t.Fatalf("GET pairing view status %d", st)
	}
	hostKey, err := e2ee.DeriveHostKey(a.accountKey, hostID)
	if err != nil {
		t.Fatalf("DeriveHostKey: %v", err)
	}
	hostToken, hostTokenHash, err := e2ee.GenerateOpaqueToken()
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	enc, ct, err := e2ee.SealPairingSecret(code, &view, &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   hostKey,
		HostToken: hostToken,
		UserId:    a.userID,
	})
	if err != nil {
		t.Fatalf("SealPairingSecret: %v", err)
	}
	var approveResp pb.PairingApproveResponse
	if st := a.doProto(t, http.MethodPost, "/v1/pairings/"+lookupID+"/approve", &pb.PairingApproveRequest{
		HostId:         hostID,
		HpkeEnc:        enc,
		HpkeCiphertext: ct,
		HostName:       view.HostName,
		HostTokenHash:  hostTokenHash,
	}, &approveResp); st != http.StatusOK {
		t.Fatalf("POST pairing approve status %d", st)
	}
}

func randomSessionNonce(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, protocol.SessionNonceSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand session nonce: %v", err)
	}
	return b
}

func (a *simulatedApp) tryDialAppSession(ctx context.Context, reqID string, attempt uint32) (*websocket.Conn, []byte, bool, error) {
	u, err := url.Parse(a.baseURL)
	if err != nil {
		return nil, nil, false, err
	}
	u.Scheme = "ws"
	u.Path = "/"
	u.RawQuery = fmt.Sprintf("role=app&request_id=%s&attempt=%d", reqID, attempt)
	conn, resp, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + a.deviceToken}},
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, nil, false, err
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	conn.SetReadLimit(protocol.MaxWebSocketFrameBytes)

	joinRaw, err := protocol.EncodeRelaySocketFrame(&pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_AppSessionJoin{AppSessionJoin: &pb.AppSessionJoin{}},
	})
	if err != nil {
		_ = conn.CloseNow()
		return nil, nil, false, err
	}
	if err := conn.Write(ctx, websocket.MessageText, joinRaw); err != nil {
		_ = conn.CloseNow()
		return nil, nil, false, err
	}
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		_ = conn.CloseNow()
		return nil, nil, false, err
	}
	if msgType != websocket.MessageText {
		_ = conn.CloseNow()
		return nil, nil, false, fmt.Errorf("expected text frame, got %v", msgType)
	}
	frame, err := protocol.DecodeRelaySocketFrame(data)
	if err != nil {
		_ = conn.CloseNow()
		return nil, nil, false, err
	}
	if closed := frame.GetSocketClosed(); closed != nil && closed.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return nil, nil, true, nil
	}
	joined := frame.GetAppSessionJoined()
	if joined == nil || len(joined.HostNonce) != protocol.SessionNonceSize {
		_ = conn.CloseNow()
		return nil, nil, false, fmt.Errorf("expected AppSessionJoined with 32-byte host_nonce, got %+v", frame)
	}
	return conn, joined.HostNonce, false, nil
}

func (a *simulatedApp) dialAppSession(t *testing.T, ctx context.Context, reqID string, attempt uint32) (*websocket.Conn, []byte) {
	t.Helper()
	conn, hostNonce, offline, err := a.tryDialAppSession(ctx, reqID, attempt)
	if err != nil || offline {
		t.Fatalf("dial app ws failed: offline=%v err=%v", offline, err)
	}
	return conn, hostNonce
}

func startLocalRelay(t *testing.T) (*httptest.Server, *relay.MemoryStore, *lockedBuffer, *simulatedApp) {
	t.Helper()
	store := relay.NewMemoryStore()
	httpSrv, logBuf, app := startLocalRelayWithStore(t, store)
	return httpSrv, store, logBuf, app
}

func startLocalRelayWithStore(t *testing.T, store relay.Store) (*httptest.Server, *lockedBuffer, *simulatedApp) {
	t.Helper()
	httpSrv, _, logBuf, app := startLocalRelayServerWithStore(t, store)
	return httpSrv, logBuf, app
}

func startLocalRelayServerWithStore(t *testing.T, store relay.Store) (*httptest.Server, *relay.Server, *lockedBuffer, *simulatedApp) {
	t.Helper()
	logBuf := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))
	cfg := relay.DefaultConfig()
	cfg.EnableDevAuth = true

	srv := relay.NewServer(store, relay.RealClock{}, nil, logger, cfg)
	t.Cleanup(srv.Shutdown)

	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)

	// Bootstrap simulated Apple app account & Mac device via dev session.
	rawReq, _ := proto.Marshal(&pb.DevSessionRequest{UserId: "user-e2e", ActiveSubscription: true})
	resp, err := http.Post(httpSrv.URL+"/v1/dev/session", protocol.ContentTypeProtobuf, bytes.NewReader(rawReq))
	if err != nil {
		t.Fatalf("dev session: %v", err)
	}
	devBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var devSess pb.DevSessionResponse
	if err := proto.Unmarshal(devBytes, &devSess); err != nil {
		t.Fatalf("unmarshal dev session: %v", err)
	}

	acctKey, err := e2ee.GenerateAccountKey()
	if err != nil {
		t.Fatalf("GenerateAccountKey: %v", err)
	}
	app := &simulatedApp{
		baseURL:     httpSrv.URL,
		accountKey:  acctKey,
		userID:      "user-e2e",
		deviceToken: devSess.SessionToken,
		httpClient:  httpSrv.Client(),
	}

	keyID, _ := e2ee.AccountKeyID(acctKey)
	var keyResp pb.RegisterAccountKeyResponse
	if st := app.doProto(t, http.MethodPost, "/v1/account/key", &pb.RegisterAccountKeyRequest{KeyId: keyID}, &keyResp); st != http.StatusOK {
		t.Fatalf("register key status %d", st)
	}
	var regDev pb.RegisterDeviceResponse
	if st := app.doProto(t, http.MethodPost, "/v1/devices", &pb.RegisterDeviceRequest{
		Name:     "E2E Mac",
		Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &regDev); st != http.StatusCreated {
		t.Fatalf("register device status %d", st)
	}
	app.deviceID = regDev.Device.Id
	app.deviceToken = regDev.DeviceToken
	return httpSrv, srv, logBuf, app
}

func buildCLIBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agent-access")
	cmd := exec.Command("go", "build", "-o", bin, "../cli/cmd/agent-access")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cli binary: %v\n%s", err, string(out))
	}
	return bin
}

func pairCLI(t *testing.T, cliBin, relayURL, cfgDir string, app *simulatedApp, hostID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	initOut := &lockedBuffer{}
	cmd := exec.CommandContext(ctx, cliBin, "init", "--relay", relayURL, "--name", "e2e-host", "--poll-interval", "100ms")
	cmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	cmd.Stdout = initOut
	cmd.Stderr = initOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start init: %v", err)
	}

	codeRe := regexp.MustCompile(`Code:\s+([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})`)
	var code string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m := codeRe.FindStringSubmatch(initOut.String()); len(m) == 2 {
			code = m[1]
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if code == "" {
		t.Fatalf("pairing code not printed by init; output:\n%s", initOut.String())
	}

	app.approvePairingCode(t, code, hostID)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("init did not complete cleanly: %v\noutput:\n%s", err, initOut.String())
	}
}

func sendAppFrame(t *testing.T, ctx context.Context, conn *websocket.Conn, cipher *e2ee.SessionCipher, frame *pb.SessionFrame) {
	t.Helper()
	wf, err := cipher.Seal(frame, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("seal app frame: %v", err)
	}
	encoded, err := protocol.EncodeRelaySocketFrame(&pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf},
	})
	if err != nil {
		t.Fatalf("encode socket frame: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, encoded); err != nil {
		t.Fatalf("write app frame: %v", err)
	}
}

func readHostFrame(t *testing.T, ctx context.Context, conn *websocket.Conn, cipher *e2ee.SessionCipher) *pb.SessionFrame {
	t.Helper()
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read host frame: %v", err)
	}
	if msgType != websocket.MessageText {
		t.Fatalf("expected text frame from host, got %v", msgType)
	}
	sf, err := protocol.DecodeRelaySocketFrame(data)
	if err != nil {
		t.Fatalf("decode host socket frame: %v", err)
	}
	wf := sf.GetWireFrame()
	if wf == nil {
		t.Fatalf("expected WireFrame from host, got %+v", sf)
	}
	frame, err := cipher.Open(wf)
	if err != nil {
		t.Fatalf("open host frame: %v", err)
	}
	return frame
}

func TestEndToEndPairingLazyStartPTYLoopbackAndRelayBlindness(t *testing.T) {
	httpSrv, store, logBuf, app := startLocalRelay(t)
	cliBin := buildCLIBinary(t)
	cfgDir := t.TempDir()

	// 1. Real MITM-resistant E2EE pairing via CLI `init`.
	const hostID = "host-e2e-1"
	pairCLI(t, cliBin, httpSrv.URL, cfgDir, app, hostID)

	// Start a local loopback OAuth callback server to simulate a CLI login server.
	// The fake login script below will print an OAuth URL, trigger $BROWSER,
	// require a pasted stdin confirmation code, and wait until the local
	// loopback callback server receives the forwarded OAuth code!
	workDir := t.TempDir()
	sentinelFile := filepath.Join(workDir, "started.marker")
	callbackDoneFile := filepath.Join(workDir, "callback.marker")

	// Bind a real loopback listener on the host to verify forwarded callback replay.
	const secretOAuthCode = "SUPER_SECRET_OAUTH_CODE_987654"
	const secretOAuthCodeV6 = "SUPER_SECRET_V6_OAUTH_CODE_112233"
	const secretStdinOTP = "OTP-SECRET-442211"
	const secretReason = "SECRET_REASON_TOKEN_XYZ_AUTH_FOR_DEPLOY"

	var gotCallbackHost string
	var gotCallbackCode string
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	cbPort := ln.Addr().(*net.TCPAddr).Port
	secretOAuthURL := fmt.Sprintf("https://auth.example.invalid/oauth/authorize?state=SECRET_STATE_ABC&redirect_uri=http://localhost:%d/callback", cbPort)
	cbSrv := &httptest.Server{
		Listener: ln,
		Config: &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotCallbackHost = r.Host
				gotCallbackCode = r.URL.Query().Get("code")
				_ = os.WriteFile(callbackDoneFile, []byte("ok"), 0o600)
				w.Header().Set("Location", "https://auth.example.invalid/success")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte("callback accepted"))
			}),
		},
	}
	cbSrv.Start()
	defer cbSrv.Close()

	// Also bind an IPv6 loopback listener ([::1]:0) if the host supports IPv6 loopback.
	var (
		cbPort6          int
		cbSrv6           *httptest.Server
		gotV6Host        string
		gotV6Code        string
		secretOAuthURLV6 string
	)
	if ln6, err6 := net.Listen("tcp6", "[::1]:0"); err6 == nil {
		cbPort6 = ln6.Addr().(*net.TCPAddr).Port
		secretOAuthURLV6 = fmt.Sprintf("https://auth.example.invalid/oauth/authorize?state=SECRET_STATE_V6&redirect_uri=http://[::1]:%d/callback", cbPort6)
		cbSrv6 = &httptest.Server{
			Listener: ln6,
			Config: &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotV6Host = r.Host
					gotV6Code = r.URL.Query().Get("code")
					w.Header().Set("Location", "https://auth.example.invalid/v6-success")
					w.WriteHeader(http.StatusFound)
					_, _ = w.Write([]byte("v6 callback accepted"))
				}),
			},
		}
		cbSrv6.Start()
		defer cbSrv6.Close()
	} else {
		t.Logf("skipping IPv6 [::1] E2E sub-assertion: %v", err6)
	}

	// Create a login script that:
	// - Fails on first run (tests recoverable retry -> attempt 2!)
	// - On second run: writes sentinel, invokes `open` shim + prints URL,
	//   reads secret OTP from stdin, prints resized PTY dimensions, waits for
	//   loopback callback marker, exits 0!
	failOnceFile := filepath.Join(workDir, "failed-once")
	scriptPath := filepath.Join(workDir, "fake-login.sh")
	v6Line := ""
	if secretOAuthURLV6 != "" {
		v6Line = fmt.Sprintf("echo \"IPv6 %s\"\n", secretOAuthURLV6)
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "started" > %q
if [ ! -f %q ]; then
  echo "first attempt simulated failure" > %q
  echo "Transient login failure, please retry"
  exit 1
fi
open %q
echo "Visit %s"
%sprintf "Enter OTP: "
IFS= read -r otp
if [ "$otp" != %q ]; then
  echo "wrong otp: $otp"
  exit 2
fi
echo "PTY_SIZE=$(stty size)"
i=0
while [ ! -f %q ] && [ "$i" -lt 100 ]; do
  sleep 0.05
  i=$((i + 1))
done
if [ ! -f %q ]; then
  echo "callback never received"
  exit 3
fi
echo "LOGIN_COMPLETE_OK"
exit 0
`, sentinelFile, failOnceFile, failOnceFile, secretOAuthURL, secretOAuthURL, v6Line, secretStdinOTP, callbackDoneFile, callbackDoneFile)
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	// 2. Submit request via real CLI binary -> parent exits immediately while detached helper survives!
	reqCmd := exec.Command(cliBin,
		"request",
		"--reason", secretReason,
		"--account", "ops@example.invalid",
		"--harness", "codex",
		"--model", "gpt-6.2-sol",
		"--reasoning", "high",
		"--ttl", "5m",
		"--json",
		"--",
		scriptPath,
	)
	reqCmd.Dir = workDir
	reqCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	reqOut, err := reqCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cli request failed: %v\n%s", err, string(reqOut))
	}
	var reqJSON struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(reqOut, &reqJSON); err != nil {
		t.Fatalf("parse request json %q: %v", string(reqOut), err)
	}
	if reqJSON.ID == "" || reqJSON.State != "pending" {
		t.Fatalf("unexpected request json: %+v", reqJSON)
	}
	reqID := reqJSON.ID
	assertHelperDetached(t, reqID, reqCmd.Process.Pid)

	// Verify lazy-start invariant: sentinel MUST NOT exist before Ready!
	time.Sleep(250 * time.Millisecond)
	if _, err := os.Stat(sentinelFile); !os.IsNotExist(err) {
		t.Fatal("command started before user tapped Ready (violated lazy-start invariant)")
	}

	// Verify bounded `wait --timeout 0` returns pending without cancelling.
	waitCheck := exec.Command(cliBin, "wait", reqID, "--timeout", "0")
	waitCheck.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	wcOut, err := waitCheck.CombinedOutput()
	if err != nil || strings.TrimSpace(string(wcOut)) != "pending" {
		t.Fatalf("wait --timeout 0 failed: err=%v out=%q", err, string(wcOut))
	}

	// App lists active requests and decrypts RequestPayload using HKDF(AccountKey, hostID).
	var listResp pb.ListRequestsResponse
	if st := app.doProto(t, http.MethodGet, "/v1/requests", nil, &listResp); st != http.StatusOK || len(listResp.Requests) != 1 {
		t.Fatalf("list requests status=%d len=%d", st, len(listResp.Requests))
	}
	rec := listResp.Requests[0]
	hostKey, _ := e2ee.DeriveHostKey(app.accountKey, rec.HostId)
	decryptedReq, err := e2ee.OpenRequestPayload(hostKey, rec.Id, rec.HostId, rec.Payload)
	if err != nil {
		t.Fatalf("app OpenRequestPayload: %v", err)
	}
	resolvedWorkDir, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		resolvedWorkDir = workDir
	}
	if decryptedReq.Reason != secretReason ||
		decryptedReq.GetTtlSeconds() != 300 ||
		decryptedReq.GetAccount() != "ops@example.invalid" ||
		decryptedReq.GetHostName() != "e2e-host" ||
		decryptedReq.GetRequester().GetAgent().GetHarness() != "codex" ||
		decryptedReq.GetRequester().GetAgent().GetModel() != "gpt-6.2-sol" ||
		decryptedReq.GetRequester().GetAgent().GetReasoning() != "high" ||
		decryptedReq.GetProject().GetGitRepo() != nil ||
		decryptedReq.GetProject().GetDirectory().GetPath() != resolvedWorkDir {
		t.Fatalf("unexpected decrypted payload: %+v (want dir=%q)", decryptedReq, resolvedWorkDir)
	}

	// 3. First Ready attempt (attempt 1) fails -> recoverable return to pending!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var ready1 pb.ReadyResponse
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &ready1); st != http.StatusOK || ready1.Request.Attempt != 1 {
		t.Fatalf("ready attempt 1 status=%d rec=%+v", st, ready1.Request)
	}
	appWS1, hostNonce1 := app.dialAppSession(t, ctx, reqID, 1)
	appNonce1 := randomSessionNonce(t)
	appCipher1, err := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce1, appNonce1)
	if err != nil {
		t.Fatalf("NewSessionCipher 1: %v", err)
	}
	sendAppFrame(t, ctx, appWS1, appCipher1, &pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce1, AppNonce: appNonce1}},
	})
	var sawExit1 bool
	for !sawExit1 {
		f := readHostFrame(t, ctx, appWS1, appCipher1)
		if ex := f.GetCommandExited(); ex != nil {
			if ex.ExitCode != 1 {
				t.Fatalf("expected attempt 1 exit code 1, got %d", ex.ExitCode)
			}
			sawExit1 = true
		}
	}
	_ = appWS1.Close(websocket.StatusNormalClosure, "")

	// Wait briefly for relay state transition back to pending.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var cur pb.AuthRequestRecord
		app.doProto(t, http.MethodGet, "/v1/requests/"+reqID, nil, &cur)
		if cur.State == pb.RequestState_REQUEST_STATE_PENDING {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 4. Start `agent-access wait` concurrently while attempt 2 completes!
	waitCh := make(chan string, 1)
	go func() {
		wCmd := exec.CommandContext(ctx, cliBin, "wait", reqID, "--timeout", "15s")
		wCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
		out, err := wCmd.CombinedOutput()
		if err != nil {
			waitCh <- "ERR:" + err.Error() + ":" + string(out)
			return
		}
		waitCh <- strings.TrimSpace(string(out))
	}()

	// 5. Second Ready attempt (attempt 2): live PTY, shim URL capture, StdinInput, loopback replay, exit 0!
	var ready2 pb.ReadyResponse
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &ready2); st != http.StatusOK || ready2.Request.Attempt != 2 {
		t.Fatalf("ready attempt 2 status=%d rec=%+v", st, ready2.Request)
	}
	appWS2, hostNonce2 := app.dialAppSession(t, ctx, reqID, 2)
	defer appWS2.Close(websocket.StatusNormalClosure, "")
	appNonce2 := randomSessionNonce(t)
	appCipher2, err := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce2, appNonce2)
	if err != nil {
		t.Fatalf("NewSessionCipher 2: %v", err)
	}

	sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 100, Rows: 30, HostNonce: hostNonce2, AppNonce: appNonce2}},
	})

	var (
		capturedURLs   []string
		ptyOut         strings.Builder
		sawOTPPrompt   bool
		sentOTP        bool
		sentLoopback   bool
		sentV6Loopback bool
		gotLoopResp    bool
		gotUnboundResp bool
		gotBadHostResp bool
		gotV6Resp      = cbSrv6 == nil
		gotExit0       bool
	)
	maybeSendResizeAndOTP := func() {
		if !sentOTP && sawOTPPrompt && gotLoopResp && gotUnboundResp && gotBadHostResp && gotV6Resp {
			sentOTP = true
			sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
				Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 132, Rows: 40}},
			})
			sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
				Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte(secretStdinOTP + "\n")}},
			})
		}
	}
	for !gotExit0 {
		f := readHostFrame(t, ctx, appWS2, appCipher2)
		switch p := f.Payload.(type) {
		case *pb.SessionFrame_TerminalOutput:
			ptyOut.Write(p.TerminalOutput.Data)
			if strings.Contains(ptyOut.String(), "Enter OTP:") {
				sawOTPPrompt = true
				maybeSendResizeAndOTP()
			}
		case *pb.SessionFrame_CapturedUrl:
			capturedURLs = append(capturedURLs, p.CapturedUrl.Url)
			if p.CapturedUrl.Url == secretOAuthURL && !sentLoopback {
				sentLoopback = true
				// Unbound port/path must be rejected by redirect_uri allowlist.
				sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
					Payload: &pb.SessionFrame_LoopbackHttpRequest{
						LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
							CorrelationId: "cb-unbound",
							Port:          uint32(cbPort),
							Method:        "GET",
							PathAndQuery:  "/unbound-path?code=" + secretOAuthCode,
							HostHeader:    fmt.Sprintf("localhost:%d", cbPort),
						},
					},
				})
				// Non-loopback HostHeader must be rejected.
				sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
					Payload: &pb.SessionFrame_LoopbackHttpRequest{
						LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
							CorrelationId: "cb-bad-host",
							Port:          uint32(cbPort),
							Method:        "GET",
							PathAndQuery:  "/callback?code=" + secretOAuthCode,
							HostHeader:    fmt.Sprintf("evil.example:%d", cbPort),
						},
					},
				})
				sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
					Payload: &pb.SessionFrame_LoopbackHttpRequest{
						LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
							CorrelationId: "cb-1",
							Port:          uint32(cbPort),
							Method:        "GET",
							PathAndQuery:  "/callback?code=" + secretOAuthCode,
							HostHeader:    fmt.Sprintf("localhost:%d", cbPort),
						},
					},
				})
			}
			if cbSrv6 != nil && p.CapturedUrl.Url == secretOAuthURLV6 && !sentV6Loopback {
				sentV6Loopback = true
				sendAppFrame(t, ctx, appWS2, appCipher2, &pb.SessionFrame{
					Payload: &pb.SessionFrame_LoopbackHttpRequest{
						LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
							CorrelationId: "cb-v6",
							Port:          uint32(cbPort6),
							Method:        "GET",
							PathAndQuery:  "/callback?code=" + secretOAuthCodeV6,
							HostHeader:    fmt.Sprintf("[::1]:%d", cbPort6),
						},
					},
				})
			}
		case *pb.SessionFrame_LoopbackHttpResponse:
			lb := p.LoopbackHttpResponse
			switch lb.CorrelationId {
			case "cb-unbound":
				if !strings.Contains(lb.ErrorMessage, "not bound to captured redirect_uri") {
					t.Fatalf("expected unbound loopback path to be rejected, got: %+v", lb)
				}
				gotUnboundResp = true
			case "cb-bad-host":
				if !strings.Contains(lb.ErrorMessage, "invalid host_header") {
					t.Fatalf("expected non-loopback host_header to be rejected, got: %+v", lb)
				}
				gotBadHostResp = true
			case "cb-1":
				if lb.StatusCode != http.StatusFound || string(lb.Body) != "callback accepted" {
					t.Fatalf("unexpected loopback response: %+v", lb)
				}
				gotLoopResp = true
			case "cb-v6":
				if lb.StatusCode != http.StatusFound || string(lb.Body) != "v6 callback accepted" {
					t.Fatalf("unexpected ipv6 loopback response: %+v", lb)
				}
				gotV6Resp = true
			default:
				t.Fatalf("unexpected loopback correlation id: %+v", lb)
			}
			maybeSendResizeAndOTP()
		case *pb.SessionFrame_CommandExited:
			if p.CommandExited.ExitCode != 0 {
				t.Fatalf("attempt 2 exited with %d (%s); pty output:\n%s", p.CommandExited.ExitCode, p.CommandExited.ErrorMessage, ptyOut.String())
			}
			gotExit0 = true
		}
	}

	wantCapturedCount := 1
	if cbSrv6 != nil {
		wantCapturedCount = 2
	}
	if len(capturedURLs) != wantCapturedCount || capturedURLs[0] != secretOAuthURL {
		t.Fatalf("expected %d deduplicated captured URL(s) starting with %q, got %v", wantCapturedCount, secretOAuthURL, capturedURLs)
	}
	if !gotLoopResp || !gotUnboundResp || !gotBadHostResp || gotCallbackCode != secretOAuthCode || gotCallbackHost != fmt.Sprintf("localhost:%d", cbPort) {
		t.Fatalf("loopback callback verification failed: gotResp=%v gotUnbound=%v gotBadHost=%v code=%q host=%q", gotLoopResp, gotUnboundResp, gotBadHostResp, gotCallbackCode, gotCallbackHost)
	}
	if cbSrv6 != nil {
		wantV6Host := fmt.Sprintf("[::1]:%d", cbPort6)
		if !gotV6Resp || gotV6Code != secretOAuthCodeV6 || gotV6Host != wantV6Host {
			t.Fatalf("ipv6 loopback callback verification failed: gotResp=%v code=%q host=%q wantHost=%q", gotV6Resp, gotV6Code, gotV6Host, wantV6Host)
		}
	}
	if !strings.Contains(ptyOut.String(), "PTY_SIZE=40 132") {
		t.Fatalf("expected TerminalResize PTY_SIZE=40 132 in PTY output, got:\n%s", ptyOut.String())
	}
	if !strings.Contains(ptyOut.String(), "LOGIN_COMPLETE_OK") {
		t.Fatalf("expected LOGIN_COMPLETE_OK in PTY output, got:\n%s", ptyOut.String())
	}

	// Verify CLI `wait` returned "completed" and detached helper exited cleanly.
	select {
	case waitRes := <-waitCh:
		if waitRes != "completed" {
			t.Fatalf("expected CLI wait to return completed, got %q", waitRes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for CLI wait command")
	}
	waitForHelperExit(t, reqID, 3*time.Second)

	// 6. Relay blindness assertion: ZERO plaintext secrets in relay logs or store!
	sensitiveStrings := []string{
		secretReason,
		secretOAuthURL,
		secretOAuthCode,
		secretOAuthCodeV6,
		secretStdinOTP,
		"ops@example.invalid",
		"codex",
		"gpt-6.2-sol",
		workDir,
		resolvedWorkDir,
		"fake-login.sh",
		"LOGIN_COMPLETE_OK",
	}
	if secretOAuthURLV6 != "" {
		sensitiveStrings = append(sensitiveStrings, secretOAuthURLV6)
	}
	relayLogs := logBuf.String()
	reqs, pairings := store.RawSnapshotForTesting()
	var storeDump bytes.Buffer
	for _, r := range reqs {
		raw, _ := proto.Marshal(r)
		storeDump.Write(raw)
	}
	for _, p := range pairings {
		storeDump.WriteString(p.LookupID)
		storeDump.Write(p.HPKECiphertext)
	}

	for _, secret := range sensitiveStrings {
		if strings.Contains(relayLogs, secret) {
			t.Fatalf("RELAY BLINDNESS VIOLATION: secret %q found in relay logs", secret)
		}
		if bytes.Contains(storeDump.Bytes(), []byte(secret)) {
			t.Fatalf("RELAY BLINDNESS VIOLATION: secret %q found in relay store", secret)
		}
	}
}

func TestEndToEndSnoozeDenyAndCancel(t *testing.T) {
	httpSrv, _, _, app := startLocalRelay(t)
	cliBin := buildCLIBinary(t)
	cfgDir := t.TempDir()
	pairCLI(t, cliBin, httpSrv.URL, cfgDir, app, "host-e2e-2")

	runCLI := func(args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command(cliBin, args...)
		cmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out)), cmd.Process.Pid
	}

	// 1. Snooze -> wait reports snoozed with resume_at, then Deny -> wait reports denied and helper exits.
	id1, pid1 := runCLI("request", "--reason", "Test snooze and deny", "--", "true")
	assertHelperDetached(t, id1, pid1)
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+id1+"/snooze", &pb.SnoozeRequest{DurationSeconds: 900}, nil); st != http.StatusOK {
		t.Fatalf("snooze status %d", st)
	}
	snoozeOut, _ := runCLI("wait", id1, "--timeout", "0")
	if !strings.HasPrefix(snoozeOut, "snoozed (resume_at=") {
		t.Fatalf("expected snoozed with resume_at, got %q", snoozeOut)
	}
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+id1+"/deny", nil, nil); st != http.StatusOK {
		t.Fatalf("deny status %d", st)
	}
	if got, _ := runCLI("wait", id1, "--timeout", "0"); got != "denied" {
		t.Fatalf("expected denied, got %q", got)
	}
	waitForHelperExit(t, id1, 3*time.Second)

	// 2. Bounded wait (--timeout 300ms) returns pending with exit 0, then Cancel -> wait reports cancelled and helper exits.
	id2, pid2 := runCLI("request", "--reason", "Test cancel", "--", "true")
	assertHelperDetached(t, id2, pid2)
	if got, _ := runCLI("wait", id2, "--timeout", "300ms"); got != "pending" {
		t.Fatalf("expected pending from bounded wait --timeout 300ms, got %q", got)
	}
	if got, _ := runCLI("cancel", id2); got != "cancelled" {
		t.Fatalf("expected cancelled from cancel command, got %q", got)
	}
	if got, _ := runCLI("wait", id2, "--timeout", "0"); got != "cancelled" {
		t.Fatalf("expected cancelled from wait, got %q", got)
	}
	waitForHelperExit(t, id2, 3*time.Second)
}

func TestEndToEndGitRepoProjectDetection(t *testing.T) {
	httpSrv, _, _, app := startLocalRelay(t)
	cliBin := buildCLIBinary(t)
	cfgDir := t.TempDir()
	pairCLI(t, cliBin, httpSrv.URL, cfgDir, app, "host-e2e-git")

	gitRoot := filepath.Join(t.TempDir(), "sample-git-project")
	gitInit := exec.Command("git", "init", gitRoot)
	if out, err := gitInit.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}
	subDir := filepath.Join(gitRoot, "nested", "dir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}

	reqCmd := exec.Command(cliBin, "request", "--no-helper", "--reason", "Detect git repo", "--", "true")
	reqCmd.Dir = subDir
	reqCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	out, err := reqCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("request in git repo failed: %v\n%s", err, string(out))
	}
	reqID := strings.TrimSpace(string(out))

	var rec pb.AuthRequestRecord
	if st := app.doProto(t, http.MethodGet, "/v1/requests/"+reqID, nil, &rec); st != http.StatusOK {
		t.Fatalf("get request status %d", st)
	}
	hostKey, _ := e2ee.DeriveHostKey(app.accountKey, rec.HostId)
	payload, err := e2ee.OpenRequestPayload(hostKey, rec.Id, rec.HostId, rec.Payload)
	if err != nil {
		t.Fatalf("OpenRequestPayload: %v", err)
	}
	if payload.GetProject().GetDirectory() != nil || payload.GetProject().GetGitRepo().GetName() != "sample-git-project" {
		t.Fatalf("expected GitRepo sample-git-project, got %+v", payload.GetProject())
	}

	cancelCmd := exec.Command(cliBin, "cancel", reqID)
	cancelCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	if out, err := cancelCmd.CombinedOutput(); err != nil {
		t.Fatalf("cancel failed: %v\n%s", err, string(out))
	}
}

func TestEndToEndAbortAttemptAndHostOfflineRetry(t *testing.T) {
	httpSrv, _, _, app := startLocalRelay(t)
	cliBin := buildCLIBinary(t)
	cfgDir := t.TempDir()
	pairCLI(t, cliBin, httpSrv.URL, cfgDir, app, "host-e2e-abort")

	reqCmd := exec.Command(cliBin, "request", "--no-helper", "--reason", "Test 503 retry and abort", "--", "/bin/sh", "-c", "echo ATTEMPT_STARTED; sleep 30")
	reqCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	out, err := reqCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("request failed: %v\n%s", err, string(out))
	}
	reqID := strings.TrimSpace(string(out))

	// 1. Host offline: Ready succeeds (attempt 1), AppSessionJoin receives ATTEMPT_ABORTED and releases lock back to pending.
	var ready1 pb.ReadyResponse
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &ready1); st != http.StatusOK || ready1.Request.Attempt != 1 {
		t.Fatalf("ready attempt 1 status=%d rec=%+v", st, ready1.Request)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if _, _, offline, err := app.tryDialAppSession(ctx, reqID, 1); err != nil || !offline {
		t.Fatalf("expected ATTEMPT_ABORTED when host offline, got offline=%v err=%v", offline, err)
	}
	var afterOffline pb.AuthRequestRecord
	if st := app.doProto(t, http.MethodGet, "/v1/requests/"+reqID, nil, &afterOffline); st != http.StatusOK || afterOffline.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected request returned to pending after host offline, got status=%d state=%v", st, afterOffline.State)
	}

	// 2. Start host helper now and retry Ready until host session is online.
	helperCmd := exec.CommandContext(ctx, cliBin, "_helper", "--request-id", reqID)
	helperCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	if err := helperCmd.Start(); err != nil {
		t.Fatalf("start _helper: %v", err)
	}
	helperDone := make(chan error, 1)
	go func() {
		helperDone <- helperCmd.Wait()
	}()
	t.Cleanup(func() {
		if helperCmd.Process != nil {
			_ = helperCmd.Process.Kill()
		}
	})

	var (
		appWS     *websocket.Conn
		hostNonce []byte
		attempt   uint32
	)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var readyResp pb.ReadyResponse
		if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &readyResp); st != http.StatusOK {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		attempt = readyResp.Request.Attempt
		conn, hn, offline, err := app.tryDialAppSession(ctx, reqID, attempt)
		if err == nil && !offline {
			appWS = conn
			hostNonce = hn
			break
		}
		if err != nil {
			t.Fatalf("unexpected dial error waiting for host helper: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if appWS == nil {
		t.Fatal("timed out retrying Ready after host helper started")
	}
	defer appWS.Close(websocket.StatusNormalClosure, "")
	if attempt < 2 {
		t.Fatalf("expected retry attempt >= 2 after 503, got %d", attempt)
	}

	hostKey, _ := e2ee.DeriveHostKey(app.accountKey, "host-e2e-abort")
	appNonce := randomSessionNonce(t)
	appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, attempt, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher: %v", err)
	}
	sendAppFrame(t, ctx, appWS, appCipher, &pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}},
	})

	var ptyOut strings.Builder
	for !strings.Contains(ptyOut.String(), "ATTEMPT_STARTED") {
		f := readHostFrame(t, ctx, appWS, appCipher)
		if to := f.GetTerminalOutput(); to != nil {
			ptyOut.Write(to.Data)
		}
	}

	// 3. Send AbortAttempt -> command terminates non-zero and request returns to pending.
	sendAppFrame(t, ctx, appWS, appCipher, &pb.SessionFrame{
		Payload: &pb.SessionFrame_AbortAttempt{AbortAttempt: &pb.AbortAttempt{}},
	})
	var sawExited bool
	for !sawExited {
		f := readHostFrame(t, ctx, appWS, appCipher)
		if ex := f.GetCommandExited(); ex != nil {
			if ex.ExitCode == 0 {
				t.Fatalf("expected non-zero exit code after AbortAttempt, got 0")
			}
			sawExited = true
		}
	}
	_ = appWS.Close(websocket.StatusNormalClosure, "")

	deadline = time.Now().Add(3 * time.Second)
	var returnedPending bool
	for time.Now().Before(deadline) {
		var cur pb.AuthRequestRecord
		app.doProto(t, http.MethodGet, "/v1/requests/"+reqID, nil, &cur)
		if cur.State == pb.RequestState_REQUEST_STATE_PENDING {
			returnedPending = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !returnedPending {
		t.Fatal("request did not return to pending after AbortAttempt")
	}

	// 4. Cancel request and verify _helper terminates cleanly.
	cancelCmd := exec.Command(cliBin, "cancel", reqID)
	cancelCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
	if out, err := cancelCmd.CombinedOutput(); err != nil {
		t.Fatalf("cancel failed: %v\n%s", err, string(out))
	}
	select {
	case err := <-helperDone:
		if err != nil {
			t.Fatalf("expected _helper to exit cleanly after cancel, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for _helper to exit after cancel")
	}
}

func findHelperProcess(reqID string) (pid, ppid int, found bool) {
	out, err := exec.Command("ps", "-eo", "pid=,ppid=,args=").Output()
	if err != nil {
		return 0, 0, false
	}
	needle := "_helper --request-id " + reqID
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, needle) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		p, err1 := strconv.Atoi(fields[0])
		pp, err2 := strconv.Atoi(fields[1])
		if err1 == nil && err2 == nil {
			return p, pp, true
		}
	}
	return 0, 0, false
}

func assertHelperDetached(t *testing.T, reqID string, parentPID int) {
	t.Helper()
	var (
		pid, ppid int
		found     bool
	)
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		pid, ppid, found = findHelperProcess(reqID)
		if found && ppid != parentPID {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !found || pid <= 0 {
		t.Fatalf("expected detached _helper process for %s to survive parent exit", reqID)
	}
	t.Cleanup(func() {
		if p, _, ok := findHelperProcess(reqID); ok && p > 0 {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
	})
	if ppid == parentPID {
		t.Fatalf("expected _helper pid=%d to reparent away from exited parent pid=%d", pid, parentPID)
	}
	if ppid != 1 {
		// On systems with a child subreaper, PPID can be the subreaper rather than 1;
		// verify the parent process itself is gone so survival is proven.
		if err := syscall.Kill(parentPID, 0); err == nil {
			t.Fatalf("expected parent pid=%d to have exited while _helper pid=%d (ppid=%d) survived", parentPID, pid, ppid)
		}
	}
}

func waitForHelperExit(t *testing.T, reqID string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, _, found := findHelperProcess(reqID); !found {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	pid, ppid, _ := findHelperProcess(reqID)
	t.Fatalf("detached _helper for %s still running after %v (pid=%d ppid=%d)", reqID, timeout, pid, ppid)
}

func TestEndToEndCancelAndDenyKillActiveCommandGroup(t *testing.T) {
	httpSrv, _, _, app := startLocalRelay(t)
	cliBin := buildCLIBinary(t)
	cfgDir := t.TempDir()
	pairCLI(t, cliBin, httpSrv.URL, cfgDir, app, "host-e2e-kill-active")

	for _, mode := range []string{"cancel", "deny"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			// Script spawns a background child in the same process group and waits.
			cmdScript := "sleep 30 & child=$!; echo \"SHELL_PID=$$\"; echo \"CHILD_PID=$child\"; wait \"$child\""
			reqCmd := exec.Command(cliBin, "request", "--reason", "Test "+mode+" active kill", "--", "/bin/sh", "-c", cmdScript)
			reqCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
			out, err := reqCmd.CombinedOutput()
			if err != nil {
				t.Fatalf("request failed: %v\n%s", err, string(out))
			}
			reqID := strings.TrimSpace(string(out))
			assertHelperDetached(t, reqID, reqCmd.Process.Pid)

			// Wait briefly for detached helper to connect and go online, then tap Ready.
			var (
				appWS     *websocket.Conn
				hostNonce []byte
				attempt   uint32
			)
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				var readyResp pb.ReadyResponse
				if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &readyResp); st != http.StatusOK {
					time.Sleep(25 * time.Millisecond)
					continue
				}
				attempt = readyResp.Request.Attempt
				conn, hn, offline, err := app.tryDialAppSession(ctx, reqID, attempt)
				if err == nil && !offline {
					appWS = conn
					hostNonce = hn
					break
				}
				if err != nil {
					t.Fatalf("unexpected dial error: %v", err)
				}
				time.Sleep(25 * time.Millisecond)
			}
			if appWS == nil {
				t.Fatal("timed out connecting app session to running helper")
			}
			defer appWS.Close(websocket.StatusNormalClosure, "")

			hostKey, _ := e2ee.DeriveHostKey(app.accountKey, "host-e2e-kill-active")
			appNonce := randomSessionNonce(t)
			appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, attempt, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			if err != nil {
				t.Fatalf("NewSessionCipher: %v", err)
			}
			sendAppFrame(t, ctx, appWS, appCipher, &pb.SessionFrame{
				Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}},
			})

			pidRe := regexp.MustCompile(`SHELL_PID=(\d+)\s+CHILD_PID=(\d+)`)
			var ptyOut strings.Builder
			var shellPID, childPID int
			for shellPID == 0 || childPID == 0 {
				f := readHostFrame(t, ctx, appWS, appCipher)
				if to := f.GetTerminalOutput(); to != nil {
					ptyOut.Write(to.Data)
					if m := pidRe.FindStringSubmatch(ptyOut.String()); len(m) == 3 {
						shellPID, _ = strconv.Atoi(m[1])
						childPID, _ = strconv.Atoi(m[2])
					}
				}
			}

			t.Cleanup(func() {
				if childPID > 0 {
					_ = syscall.Kill(childPID, syscall.SIGKILL)
				}
				if shellPID > 0 {
					_ = syscall.Kill(shellPID, syscall.SIGKILL)
				}
			})

			if mode == "cancel" {
				cancelCmd := exec.Command(cliBin, "cancel", reqID)
				cancelCmd.Env = append(os.Environ(), cli.EnvConfigDir+"="+cfgDir)
				if cOut, err := cancelCmd.CombinedOutput(); err != nil {
					t.Fatalf("cancel failed: %v\n%s", err, string(cOut))
				} else if strings.TrimSpace(string(cOut)) != "cancelled" {
					t.Fatalf("expected cancelled, got %q", string(cOut))
				}
			} else {
				if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/deny", nil, nil); st != http.StatusOK {
					t.Fatalf("deny status %d", st)
				}
			}

			// Verify detached _helper exits and both shell and background child are dead.
			waitForHelperExit(t, reqID, 5*time.Second)

			killDeadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(killDeadline) {
				errShell := syscall.Kill(shellPID, 0)
				errChild := syscall.Kill(childPID, 0)
				if errShell != nil && errChild != nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if err := syscall.Kill(shellPID, 0); err == nil {
				t.Fatalf("expected shell process %d to be killed after %s", shellPID, mode)
			}
			if err := syscall.Kill(childPID, 0); err == nil {
				t.Fatalf("expected child process %d in process group to be killed after %s", childPID, mode)
			}
		})
	}
}

type exitCommitFaultStore struct {
	*relay.MemoryStore
	failCompleteLeft atomic.Int32
	failReleaseLeft  atomic.Int32
	completeCalls    atomic.Int32
	releaseCalls     atomic.Int32
}

func (s *exitCommitFaultStore) CompleteRequest(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	s.completeCalls.Add(1)
	if s.failCompleteLeft.Add(-1) >= 0 {
		return nil, errors.New("injected CompleteRequest failure")
	}
	return s.MemoryStore.CompleteRequest(ctx, requestID, attempt, now)
}

func (s *exitCommitFaultStore) ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, bool, error) {
	s.releaseCalls.Add(1)
	if s.failReleaseLeft.Add(-1) >= 0 {
		return nil, false, errors.New("injected ReleaseReadyLock failure")
	}
	return s.MemoryStore.ReleaseReadyLock(ctx, requestID, attempt, now)
}

func TestEndToEndHelperCommandExitedCommitFailureRecovery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		command      []string
		failComplete int32
		failRelease  int32
		wantState    pb.RequestState
		wantExitCode *int32
		wantAborted  bool
	}{
		{
			name:         "transient_completed_commit_failure_recovers_via_sealed_retry",
			command:      []string{"/bin/sh", "-c", "exit 0"},
			failComplete: 1,
			wantState:    pb.RequestState_REQUEST_STATE_COMPLETED,
			wantExitCode: func() *int32 { v := int32(0); return &v }(),
		},
		{
			name:         "persistent_completed_commit_failure_disconnects_to_release",
			command:      []string{"/bin/sh", "-c", "exit 0"},
			failComplete: 100,
			wantState:    pb.RequestState_REQUEST_STATE_PENDING,
			wantAborted:  true,
		},
		{
			name:         "transient_failed_commit_failure_recovers_via_sealed_retry",
			command:      []string{"/bin/sh", "-c", "exit 7"},
			failRelease:  1,
			wantState:    pb.RequestState_REQUEST_STATE_PENDING,
			wantExitCode: func() *int32 { v := int32(7); return &v }(),
		},
		{
			name:        "persistent_startup_failure_commit_failure_disconnects_to_release",
			command:     []string{"/nonexistent/agent-access-missing-binary-for-test"},
			failRelease: 100,
			wantState:   pb.RequestState_REQUEST_STATE_PENDING,
			wantAborted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &exitCommitFaultStore{MemoryStore: relay.NewMemoryStore()}
			httpSrv, _, app := startLocalRelayWithStore(t, store)

			// Pair an in-process host directly so we can run cli.RunHelper against the real LocalGateway + Server.
			hostID := "host-commit-recovery"
			hostKey, err := e2ee.DeriveHostKey(app.accountKey, hostID)
			if err != nil {
				t.Fatalf("DeriveHostKey: %v", err)
			}
			pairSess, err := e2ee.StartHostPairing("recovery-host")
			if err != nil {
				t.Fatalf("StartHostPairing: %v", err)
			}
			tmpClient, err := cli.NewClient(httpSrv.URL, "")
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			initResp, err := tmpClient.InitPairing(context.Background(), &pb.PairingInitRequest{
				LookupId:         pairSess.LookupID,
				HostEphemeralPub: pairSess.PublicKey,
				PubMac:           pairSess.PubMAC,
				HostName:         pairSess.HostName,
			})
			if err != nil {
				t.Fatalf("InitPairing: %v", err)
			}
			app.approvePairingCode(t, pairSess.Code, hostID)
			pollResp, err := tmpClient.PollPairing(context.Background(), pairSess.LookupID, initResp.PollToken)
			if err != nil || !pollResp.Approved {
				t.Fatalf("PollPairing: resp=%+v err=%v", pollResp, err)
			}
			secret, err := pairSess.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
			if err != nil {
				t.Fatalf("OpenPairingSecret: %v", err)
			}
			hostClient, err := cli.NewClient(httpSrv.URL, secret.HostToken)
			if err != nil {
				t.Fatalf("NewClient(host): %v", err)
			}
			var randID [16]byte
			if _, err := rand.Read(randID[:]); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}
			reqID := fmt.Sprintf("req_%x", randID)
			sealedPayload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
				Command:   tc.command,
				Reason:    tc.name,
				Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
				Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
				HostName:  "recovery-host",
			})
			if err != nil {
				t.Fatalf("SealRequestPayload: %v", err)
			}
			if _, err := hostClient.CreateRequest(context.Background(), &pb.CreateRequestRequest{
				Id:      reqID,
				Payload: sealedPayload,
			}); err != nil {
				t.Fatalf("CreateRequest: %v", err)
			}

			t.Setenv(cli.EnvConfigDir, t.TempDir())
			cfg := &cli.HostConfig{
				RelayURL:      httpSrv.URL,
				HostID:        hostID,
				HostName:      "recovery-host",
				HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
				HostToken:     secret.HostToken,
				UserID:        app.userID,
			}

			helperCtx, cancelHelper := context.WithCancel(context.Background())
			helperDone := make(chan error, 1)
			go func() {
				helperDone <- cli.RunHelper(helperCtx, cfg, reqID)
			}()
			t.Cleanup(func() {
				cancelHelper()
				select {
				case <-helperDone:
				case <-time.After(3 * time.Second):
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()

			// Wait for helper to bind host session, then start attempt 1 from app.
			var (
				appWS     *websocket.Conn
				hostNonce []byte
				attempt   uint32
			)
			connectDeadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(connectDeadline) {
				var readyResp pb.ReadyResponse
				if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &readyResp); st != http.StatusOK {
					time.Sleep(25 * time.Millisecond)
					continue
				}
				attempt = readyResp.Request.Attempt
				conn, hn, offline, err := app.tryDialAppSession(ctx, reqID, attempt)
				if err == nil && !offline {
					appWS = conn
					hostNonce = hn
					break
				}
				if err != nil {
					t.Fatalf("tryDialAppSession: %v", err)
				}
				time.Sleep(25 * time.Millisecond)
			}
			if appWS == nil {
				t.Fatal("timed out connecting app session to helper")
			}
			defer appWS.Close(websocket.StatusNormalClosure, "")

			appNonce := randomSessionNonce(t)
			appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, attempt, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			if err != nil {
				t.Fatalf("NewSessionCipher: %v", err)
			}
			// Arm commit fault injection only after the helper is online and the app has joined.
			store.completeCalls.Store(0)
			store.releaseCalls.Store(0)
			store.failCompleteLeft.Store(tc.failComplete)
			store.failReleaseLeft.Store(tc.failRelease)

			sendAppFrame(t, ctx, appWS, appCipher, &pb.SessionFrame{
				Payload: &pb.SessionFrame_StartCommand{
					StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce},
				},
			})

			gotAborted := false
			var gotExit *pb.CommandExited
			for gotExit == nil && !gotAborted {
				_, raw, err := appWS.Read(ctx)
				if err != nil {
					t.Fatalf("appWS.Read: %v", err)
				}
				sf, err := protocol.DecodeRelaySocketFrame(raw)
				if err != nil {
					t.Fatalf("DecodeRelaySocketFrame: %v", err)
				}
				switch k := sf.Kind.(type) {
				case *pb.RelaySocketFrame_WireFrame:
					frame, err := appCipher.Open(k.WireFrame)
					if err != nil {
						t.Fatalf("appCipher.Open: %v", err)
					}
					if ex := frame.GetCommandExited(); ex != nil {
						gotExit = ex
					}
				case *pb.RelaySocketFrame_SocketClosed:
					if k.SocketClosed.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED {
						gotAborted = true
					} else {
						t.Fatalf("unexpected SocketClosed: %+v", k.SocketClosed)
					}
				}
			}

			if tc.wantAborted {
				if !gotAborted {
					t.Fatalf("expected app to receive ATTEMPT_ABORTED after persistent commit failure, got exit=%+v", gotExit)
				}
			} else {
				if gotExit == nil || gotExit.ExitCode != *tc.wantExitCode {
					t.Fatalf("expected CommandExited(%d), got %+v", *tc.wantExitCode, gotExit)
				}
			}

			// Verify relay state matches expected final state (never stranded IN_PROGRESS!).
			deadline := time.Now().Add(4 * time.Second)
			var lastState pb.RequestState
			for time.Now().Before(deadline) {
				cur, err := hostClient.GetRequest(ctx, reqID)
				if err == nil {
					lastState = cur.State
					if cur.State == tc.wantState {
						break
					}
				}
				time.Sleep(25 * time.Millisecond)
			}
			if lastState != tc.wantState {
				t.Fatalf("expected relay state %v, got %v", tc.wantState, lastState)
			}
			if tc.failComplete > 0 && store.completeCalls.Load() < 2 {
				t.Fatalf("expected sealed CommandExited(COMPLETED) retries, completeCalls=%d", store.completeCalls.Load())
			}
			if tc.failRelease > 0 && store.releaseCalls.Load() < 2 {
				t.Fatalf("expected sealed CommandExited(FAILED) retries, releaseCalls=%d", store.releaseCalls.Load())
			}
			if tc.wantState == pb.RequestState_REQUEST_STATE_COMPLETED {
				select {
				case err := <-helperDone:
					if err != nil {
						t.Fatalf("RunHelper returned error after completion recovery: %v", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("RunHelper did not exit after recovered completion")
				}
			}
		})
	}
}

func pairInProcessHostAndCreateRequest(
	t *testing.T,
	httpSrv *httptest.Server,
	app *simulatedApp,
	hostID string,
	command []string,
) (*cli.HostConfig, *cli.Client, []byte, string) {
	t.Helper()
	hostKey, err := e2ee.DeriveHostKey(app.accountKey, hostID)
	if err != nil {
		t.Fatalf("DeriveHostKey: %v", err)
	}
	pairSess, err := e2ee.StartHostPairing(hostID)
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}
	tmpClient, err := cli.NewClient(httpSrv.URL, "")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	initResp, err := tmpClient.InitPairing(context.Background(), &pb.PairingInitRequest{
		LookupId:         pairSess.LookupID,
		HostEphemeralPub: pairSess.PublicKey,
		PubMac:           pairSess.PubMAC,
		HostName:         pairSess.HostName,
	})
	if err != nil {
		t.Fatalf("InitPairing: %v", err)
	}
	app.approvePairingCode(t, pairSess.Code, hostID)
	pollResp, err := tmpClient.PollPairing(context.Background(), pairSess.LookupID, initResp.PollToken)
	if err != nil || !pollResp.Approved {
		t.Fatalf("PollPairing: resp=%+v err=%v", pollResp, err)
	}
	secret, err := pairSess.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
	if err != nil {
		t.Fatalf("OpenPairingSecret: %v", err)
	}
	hostClient, err := cli.NewClient(httpSrv.URL, secret.HostToken)
	if err != nil {
		t.Fatalf("NewClient(host): %v", err)
	}
	var randID [16]byte
	if _, err := rand.Read(randID[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	reqID := fmt.Sprintf("req_%x", randID)
	sealedPayload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   command,
		Reason:    "test " + hostID,
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  hostID,
	})
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}
	if _, err := hostClient.CreateRequest(context.Background(), &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: sealedPayload,
	}); err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	cfg := &cli.HostConfig{
		RelayURL:      httpSrv.URL,
		HostID:        hostID,
		HostName:      hostID,
		HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
		HostToken:     secret.HostToken,
		UserID:        app.userID,
	}
	return cfg, hostClient, hostKey, reqID
}

func waitForHostBound(t *testing.T, store *relay.MemoryStore, reqID string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		meta, err := store.GetRequestMeta(context.Background(), reqID)
		if err == nil && meta != nil && meta.HostConnID != "" {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for host to bind request %s", reqID)
}

func waitReadyAndDialApp(t *testing.T, ctx context.Context, app *simulatedApp, reqID string) (*websocket.Conn, []byte, uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var readyResp pb.ReadyResponse
		if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &readyResp); st != http.StatusOK {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		attempt := readyResp.Request.Attempt
		conn, hostNonce, offline, err := app.tryDialAppSession(ctx, reqID, attempt)
		if err == nil && !offline {
			return conn, hostNonce, attempt
		}
		if err != nil {
			t.Fatalf("tryDialAppSession: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out connecting app session to helper")
	return nil, nil, 0
}

func TestEndToEndHostAbortOrderingWithLocalGatewayInterceptor(t *testing.T) {
	t.Run("delayed_start_command_after_attempt_aborted_while_idle_never_launches", func(t *testing.T) {
		store := relay.NewMemoryStore()
		httpSrv, srv, _, app := startLocalRelayServerWithStore(t, store)

		markerPath := filepath.Join(t.TempDir(), "ran.txt")
		cfg, _, hostKey, reqID := pairInProcessHostAndCreateRequest(
			t, httpSrv, app, "host-abort-idle",
			[]string{"/bin/sh", "-c", fmt.Sprintf("printf 'ran\\n' >> %q", markerPath)},
		)
		t.Setenv(cli.EnvConfigDir, t.TempDir())

		// Intercept host-bound frames on LocalGateway: hold StartCommand(attempt=1),
		// deliver ATTEMPT_ABORTED(attempt=1) first, then deliver the delayed StartCommand(1).
		var interceptMu sync.Mutex
		var heldStart1 []byte
		startHeldCh := make(chan struct{})
		delayedStartDeliveredCh := make(chan error, 1)

		srv.LocalGateway().SetPostInterceptor(func(connID string, payload []byte, next func([]byte) error) error {
			frame, err := protocol.DecodeRelaySocketFrame(payload)
			if err != nil {
				return next(payload)
			}
			if wf := frame.GetWireFrame(); wf != nil &&
				wf.Direction == pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST &&
				wf.Attempt == 1 &&
				wf.GetEnvelope().GetSeq() == 1 {
				interceptMu.Lock()
				if heldStart1 == nil {
					heldStart1 = append([]byte(nil), payload...)
					close(startHeldCh)
					interceptMu.Unlock()
					return nil
				}
				interceptMu.Unlock()
			}
			if sc := frame.GetSocketClosed(); sc != nil &&
				sc.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED &&
				sc.Attempt == 1 {
				if err := next(payload); err != nil {
					return err
				}
				interceptMu.Lock()
				delayed := heldStart1
				heldStart1 = nil
				interceptMu.Unlock()
				if delayed != nil {
					delayedStartDeliveredCh <- next(delayed)
				}
				return nil
			}
			return next(payload)
		})

		helperCtx, cancelHelper := context.WithCancel(context.Background())
		helperDone := make(chan error, 1)
		go func() {
			helperDone <- cli.RunHelper(helperCtx, cfg, reqID)
		}()
		t.Cleanup(func() {
			cancelHelper()
			select {
			case <-helperDone:
			case <-time.After(3 * time.Second):
			}
		})

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		// Attempt 1: wait for helper to bind, send StartCommand(1) (held by interceptor), then disconnect app immediately.
		waitForHostBound(t, store, reqID)
		appWS1, hostNonce1, att1 := waitReadyAndDialApp(t, ctx, app, reqID)
		if att1 != 1 {
			t.Fatalf("expected attempt 1, got %d", att1)
		}
		appNonce1 := randomSessionNonce(t)
		cipher1, err := e2ee.NewSessionCipher(hostKey, reqID, att1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce1, appNonce1)
		if err != nil {
			t.Fatalf("NewSessionCipher(1): %v", err)
		}
		sendAppFrame(t, ctx, appWS1, cipher1, &pb.SessionFrame{
			Payload: &pb.SessionFrame_StartCommand{
				StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce1, AppNonce: appNonce1},
			},
		})
		select {
		case <-startHeldCh:
		case <-ctx.Done():
			t.Fatal("timed out waiting for interceptor to hold StartCommand(1)")
		}
		_ = appWS1.CloseNow()

		select {
		case delErr := <-delayedStartDeliveredCh:
			if delErr != nil {
				t.Fatalf("failed delivering delayed StartCommand(1) after ATTEMPT_ABORTED(1): %v", delErr)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for ATTEMPT_ABORTED(1) + delayed StartCommand(1)")
		}

		// Give helper ample time to process the delayed StartCommand(1); it MUST NOT launch.
		time.Sleep(250 * time.Millisecond)
		if _, statErr := os.Stat(markerPath); statErr == nil {
			t.Fatal("delayed StartCommand(1) launched command after idle ATTEMPT_ABORTED(1)")
		}

		// Attempt 2: runs cleanly once and completes.
		appWS2, hostNonce2, att2 := waitReadyAndDialApp(t, ctx, app, reqID)
		defer appWS2.CloseNow()
		if att2 != 2 {
			t.Fatalf("expected attempt 2, got %d", att2)
		}
		appNonce2 := randomSessionNonce(t)
		cipher2, err := e2ee.NewSessionCipher(hostKey, reqID, att2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce2, appNonce2)
		if err != nil {
			t.Fatalf("NewSessionCipher(2): %v", err)
		}
		sendAppFrame(t, ctx, appWS2, cipher2, &pb.SessionFrame{
			Payload: &pb.SessionFrame_StartCommand{
				StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce2, AppNonce: appNonce2},
			},
		})
		for {
			f := readHostFrame(t, ctx, appWS2, cipher2)
			if ex := f.GetCommandExited(); ex != nil {
				if ex.ExitCode != 0 {
					t.Fatalf("expected attempt 2 exit 0, got %d (%q)", ex.ExitCode, ex.ErrorMessage)
				}
				break
			}
		}
		select {
		case err := <-helperDone:
			if err != nil {
				t.Fatalf("RunHelper: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("RunHelper did not exit after attempt 2 completed")
		}
		data, err := os.ReadFile(markerPath)
		if err != nil || strings.Count(string(data), "ran") != 1 {
			t.Fatalf("expected command to run exactly once on attempt 2, got data=%q err=%v", string(data), err)
		}
	})

	t.Run("delayed_duplicate_attempt_aborted_during_newer_attempt_is_ignored", func(t *testing.T) {
		store := relay.NewMemoryStore()
		httpSrv, srv, _, app := startLocalRelayServerWithStore(t, store)

		cfg, _, hostKey, reqID := pairInProcessHostAndCreateRequest(
			t, httpSrv, app, "host-abort-stale",
			[]string{"/bin/sh", "-c", "printf 'READY\\n'; IFS= read -r line; printf 'GOT:%s\\n' \"$line\""},
		)
		t.Setenv(cli.EnvConfigDir, t.TempDir())

		attempt2RunningCh := make(chan struct{})
		dupAbortDeliveredCh := make(chan error, 1)
		var dupScheduled atomic.Bool

		srv.LocalGateway().SetPostInterceptor(func(connID string, payload []byte, next func([]byte) error) error {
			frame, err := protocol.DecodeRelaySocketFrame(payload)
			if err == nil {
				if sc := frame.GetSocketClosed(); sc != nil &&
					sc.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED &&
					sc.Attempt == 1 &&
					dupScheduled.CompareAndSwap(false, true) {
					dupPayload := append([]byte(nil), payload...)
					if err := next(payload); err != nil {
						return err
					}
					go func() {
						<-attempt2RunningCh
						dupAbortDeliveredCh <- next(dupPayload)
					}()
					return nil
				}
			}
			return next(payload)
		})

		helperCtx, cancelHelper := context.WithCancel(context.Background())
		helperDone := make(chan error, 1)
		go func() {
			helperDone <- cli.RunHelper(helperCtx, cfg, reqID)
		}()
		t.Cleanup(func() {
			cancelHelper()
			select {
			case <-helperDone:
			case <-time.After(3 * time.Second):
			}
		})

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		// Attempt 1: wait for helper to bind, start command, wait for READY, then disconnect app to trigger ATTEMPT_ABORTED(1).
		waitForHostBound(t, store, reqID)
		appWS1, hostNonce1, att1 := waitReadyAndDialApp(t, ctx, app, reqID)
		if att1 != 1 {
			t.Fatalf("expected attempt 1, got %d", att1)
		}
		appNonce1 := randomSessionNonce(t)
		cipher1, err := e2ee.NewSessionCipher(hostKey, reqID, att1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce1, appNonce1)
		if err != nil {
			t.Fatalf("NewSessionCipher(1): %v", err)
		}
		sendAppFrame(t, ctx, appWS1, cipher1, &pb.SessionFrame{
			Payload: &pb.SessionFrame_StartCommand{
				StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce1, AppNonce: appNonce1},
			},
		})
		var out1 strings.Builder
		for !strings.Contains(out1.String(), "READY") {
			f := readHostFrame(t, ctx, appWS1, cipher1)
			if to := f.GetTerminalOutput(); to != nil {
				out1.Write(to.Data)
			}
		}
		_ = appWS1.CloseNow()

		// Attempt 2: start command and wait for READY, then inject duplicate ATTEMPT_ABORTED(1) mid-flight!
		appWS2, hostNonce2, att2 := waitReadyAndDialApp(t, ctx, app, reqID)
		defer appWS2.CloseNow()
		if att2 != 2 {
			t.Fatalf("expected attempt 2, got %d", att2)
		}
		appNonce2 := randomSessionNonce(t)
		cipher2, err := e2ee.NewSessionCipher(hostKey, reqID, att2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce2, appNonce2)
		if err != nil {
			t.Fatalf("NewSessionCipher(2): %v", err)
		}
		sendAppFrame(t, ctx, appWS2, cipher2, &pb.SessionFrame{
			Payload: &pb.SessionFrame_StartCommand{
				StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce2, AppNonce: appNonce2},
			},
		})
		var out2 strings.Builder
		for !strings.Contains(out2.String(), "READY") {
			f := readHostFrame(t, ctx, appWS2, cipher2)
			if to := f.GetTerminalOutput(); to != nil {
				out2.Write(to.Data)
			}
		}

		// Deliver the delayed/duplicate ATTEMPT_ABORTED(1) while attempt 2 is actively waiting on stdin.
		close(attempt2RunningCh)
		select {
		case dupErr := <-dupAbortDeliveredCh:
			if dupErr != nil {
				t.Fatalf("failed delivering duplicate ATTEMPT_ABORTED(1): %v", dupErr)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for duplicate ATTEMPT_ABORTED(1) delivery")
		}
		time.Sleep(150 * time.Millisecond)

		// Attempt 2 must STILL be alive and consume stdin cleanly!
		sendAppFrame(t, ctx, appWS2, cipher2, &pb.SessionFrame{
			Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("still-alive\n")}},
		})
		for {
			f := readHostFrame(t, ctx, appWS2, cipher2)
			if to := f.GetTerminalOutput(); to != nil {
				out2.Write(to.Data)
			}
			if ex := f.GetCommandExited(); ex != nil {
				if ex.ExitCode != 0 {
					t.Fatalf("stale ATTEMPT_ABORTED(1) interrupted attempt 2: exit=%d err=%q out=%q", ex.ExitCode, ex.ErrorMessage, out2.String())
				}
				break
			}
		}
		if !strings.Contains(out2.String(), "GOT:still-alive") {
			t.Fatalf("expected GOT:still-alive on attempt 2, got %q", out2.String())
		}
		select {
		case err := <-helperDone:
			if err != nil {
				t.Fatalf("RunHelper: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("RunHelper did not exit after attempt 2 completed")
		}
	})
}
