package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

func (a *simulatedApp) dialAppSession(t *testing.T, ctx context.Context, reqID string, attempt uint32) (*websocket.Conn, []byte) {
	t.Helper()
	u, err := url.Parse(a.baseURL)
	if err != nil {
		t.Fatalf("parse baseURL: %v", err)
	}
	u.Scheme = "ws"
	u.Path = fmt.Sprintf("/v1/sessions/%s/app", reqID)
	u.RawQuery = fmt.Sprintf("attempt=%d", attempt)
	conn, resp, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + a.deviceToken}},
	})
	if err != nil {
		t.Fatalf("dial app ws: %v", err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	hostNonce, err := base64.RawURLEncoding.DecodeString(resp.Header.Get(protocol.HostNonceHeader))
	if err != nil || len(hostNonce) != protocol.SessionNonceSize {
		t.Fatalf("missing/invalid %s on app ws upgrade: err=%v len=%d", protocol.HostNonceHeader, err, len(hostNonce))
	}
	conn.SetReadLimit(4 * 1024 * 1024)
	return conn, hostNonce
}

func startLocalRelay(t *testing.T) (*httptest.Server, *relay.MemoryStore, *lockedBuffer, *simulatedApp) {
	t.Helper()
	store := relay.NewMemoryStore()
	logBuf := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, nil))
	cfg := relay.DefaultConfig()
	cfg.EnableDevAuth = true
	cfg.TickInterval = 50 * time.Millisecond

	srv := relay.NewServer(store, relay.RealClock{}, nil, logger, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	go srv.RunScheduler(ctx)
	t.Cleanup(cancel)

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
	return httpSrv, store, logBuf, app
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
	raw, err := proto.Marshal(wf)
	if err != nil {
		t.Fatalf("marshal wire frame: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageBinary, raw); err != nil {
		t.Fatalf("write app frame: %v", err)
	}
}

func readHostFrame(t *testing.T, ctx context.Context, conn *websocket.Conn, cipher *e2ee.SessionCipher) *pb.SessionFrame {
	t.Helper()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read host frame: %v", err)
	}
	var wf pb.WireFrame
	if err := protocol.UnmarshalStrict(data, &wf, protocol.ValidateWireFrame); err != nil {
		t.Fatalf("unmarshal host wire frame: %v", err)
	}
	frame, err := cipher.Open(&wf)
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

	// 1. Snooze -> wait reports snoozed with resume_at, then Deny with an encrypted reason -> wait reports denied with the reason and helper exits.
	id1, pid1 := runCLI("request", "--reason", "Test snooze and deny", "--", "true")
	assertHelperDetached(t, id1, pid1)
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+id1+"/snooze", &pb.SnoozeRequest{DurationSeconds: 900}, nil); st != http.StatusOK {
		t.Fatalf("snooze status %d", st)
	}
	snoozeOut, _ := runCLI("wait", id1, "--timeout", "0")
	if !strings.HasPrefix(snoozeOut, "snoozed (resume_at=") {
		t.Fatalf("expected snoozed with resume_at, got %q", snoozeOut)
	}
	const denyReason = "Wrong account; retry with the prod profile."
	hostKey, err := e2ee.DeriveHostKey(app.accountKey, "host-e2e-2")
	if err != nil {
		t.Fatalf("DeriveHostKey: %v", err)
	}
	denyEnv, err := e2ee.SealDenyReason(hostKey, id1, "host-e2e-2", &pb.DenyReasonPayload{Reason: denyReason})
	if err != nil {
		t.Fatalf("SealDenyReason: %v", err)
	}
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+id1+"/deny", &pb.DenyRequestRequest{DenyReason: denyEnv}, nil); st != http.StatusOK {
		t.Fatalf("deny status %d", st)
	}
	if got, _ := runCLI("wait", id1, "--timeout", "0"); got != "denied (reason="+denyReason+")" {
		t.Fatalf("expected denied with reason, got %q", got)
	}
	jsonOut, _ := runCLI("wait", id1, "--timeout", "0", "--json")
	var waitJSON map[string]string
	if err := json.Unmarshal([]byte(jsonOut), &waitJSON); err != nil || waitJSON["state"] != "denied" || waitJSON["deny_reason"] != denyReason {
		t.Fatalf("expected denied JSON with deny_reason, got %q (err=%v)", jsonOut, err)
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

	// 1. Host offline: Ready succeeds (attempt 1), but dialing app session returns 503 and releases lock back to pending.
	var ready1 pb.ReadyResponse
	if st := app.doProto(t, http.MethodPost, "/v1/requests/"+reqID+"/ready", &pb.ReadyRequest{DeviceId: app.deviceID}, &ready1); st != http.StatusOK || ready1.Request.Attempt != 1 {
		t.Fatalf("ready attempt 1 status=%d rec=%+v", st, ready1.Request)
	}
	u, err := url.Parse(app.baseURL)
	if err != nil {
		t.Fatalf("parse baseURL: %v", err)
	}
	u.Scheme = "ws"
	u.Path = fmt.Sprintf("/v1/sessions/%s/app", reqID)
	u.RawQuery = "attempt=1"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, resp, dialErr := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + app.deviceToken}},
	})
	if dialErr == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("expected 503 when host offline, got err=%v status=%d", dialErr, status)
	}
	var afterOffline pb.AuthRequestRecord
	if st := app.doProto(t, http.MethodGet, "/v1/requests/"+reqID, nil, &afterOffline); st != http.StatusOK || afterOffline.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected request returned to pending after 503, got status=%d state=%v", st, afterOffline.State)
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
		u.RawQuery = fmt.Sprintf("attempt=%d", attempt)
		conn, r, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + app.deviceToken}},
		})
		if err == nil {
			if r != nil && r.Body != nil {
				_ = r.Body.Close()
			}
			hn, decErr := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
			if decErr != nil || len(hn) != protocol.SessionNonceSize {
				t.Fatalf("missing/invalid %s on app ws upgrade: err=%v len=%d", protocol.HostNonceHeader, decErr, len(hn))
			}
			conn.SetReadLimit(4 * 1024 * 1024)
			appWS = conn
			hostNonce = hn
			break
		}
		if r == nil || r.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("unexpected dial error waiting for host helper: %v (resp=%+v)", err, r)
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
				u, _ := url.Parse(app.baseURL)
				u.Scheme = "ws"
				u.Path = fmt.Sprintf("/v1/sessions/%s/app", reqID)
				u.RawQuery = fmt.Sprintf("attempt=%d", attempt)
				conn, r, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
					HTTPHeader: http.Header{"Authorization": []string{"Bearer " + app.deviceToken}},
				})
				if err == nil {
					if r != nil && r.Body != nil {
						_ = r.Body.Close()
					}
					hn, decErr := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
					if decErr != nil || len(hn) != protocol.SessionNonceSize {
						t.Fatalf("missing/invalid %s on app ws upgrade: err=%v len=%d", protocol.HostNonceHeader, decErr, len(hn))
					}
					conn.SetReadLimit(4 * 1024 * 1024)
					appWS = conn
					hostNonce = hn
					break
				}
				if r == nil || r.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("unexpected dial error: %v (resp=%+v)", err, r)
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
