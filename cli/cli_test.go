package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

func TestURLScannerANSIWrappingAndDedup(t *testing.T) {
	sc := NewURLScanner()

	// ANSI escape codes + split across chunks + trailing punctuation.
	got1 := sc.Feed([]byte("\x1b[32mOpen \x1b[4mhttps://auth.example.com/device?code=AB"))
	if len(got1) != 0 {
		t.Fatalf("expected buffered incomplete URL, got %v", got1)
	}
	got2 := sc.Feed([]byte("CD-1234\x1b[0m).\r\nRepeat https://auth.example.com/device?code=ABCD-1234\n"))
	if len(got2) != 1 || got2[0] != "https://auth.example.com/device?code=ABCD-1234" {
		t.Fatalf("unexpected URLs: %v", got2)
	}

	// Pre-marked shim URL should not re-emit from terminal output.
	sc.MarkSeen("https://login.example.com/oauth")
	got3 := sc.Feed([]byte("Opening https://login.example.com/oauth now\n"))
	if len(got3) != 0 {
		t.Fatalf("expected shim-deduped URL not to emit, got %v", got3)
	}
}

func TestURLScannerFlushAtEOFWithoutNewline(t *testing.T) {
	sc := NewURLScanner()

	// URL at EOF without trailing newline or trailing whitespace stays buffered until Flush.
	got := sc.Feed([]byte("Open \x1b[36mhttps://auth.example.com/eof?code=99\x1b[0m."))
	if len(got) != 0 {
		t.Fatalf("expected URL at EOF without newline to stay buffered until Flush, got %v", got)
	}

	flushed := sc.Flush()
	if len(flushed) != 1 || flushed[0] != "https://auth.example.com/eof?code=99" {
		t.Fatalf("expected flushed EOF URL, got %v", flushed)
	}

	// Second Flush should be empty.
	if again := sc.Flush(); len(again) != 0 {
		t.Fatalf("expected empty second Flush, got %v", again)
	}
}

func TestURLShimCapturesBrowserOpenAndXDGOpen(t *testing.T) {
	shim, err := NewURLShim()
	if err != nil {
		t.Fatalf("NewURLShim: %v", err)
	}
	defer shim.Close()

	cmd := exec.Command("/bin/sh", "-c", `open -a "Google Chrome" "https://github.com/login/device" && xdg-open "https://sso.example.com/start?x=1" && "$BROWSER" "http://127.0.0.1:1455/auth"`)
	cmd.Env = shim.Env(os.Environ())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shim command failed: %v (%s)", err, string(out))
	}

	want := []string{
		"https://github.com/login/device",
		"https://sso.example.com/start?x=1",
		"http://127.0.0.1:1455/auth",
	}
	for _, w := range want {
		select {
		case got := <-shim.URLs():
			if got != w {
				t.Fatalf("shim URL got %q, want %q", got, w)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for shim URL %q", w)
		}
	}
}

func TestReplayLoopbackIPv4IPv6HostHeaderAndNoRedirect(t *testing.T) {
	makeHandler := func(gotHost *string, gotPath *string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*gotHost = r.Host
			*gotPath = r.URL.RequestURI()
			w.Header().Set("Location", "https://provider.example/done")
			w.Header().Set("X-Custom", "ok")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("redirect-body"))
		})
	}

	// 1. IPv4 loopback listener.
	var v4Host, v4Path string
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ipv4: %v", err)
	}
	srv4 := &httptest.Server{Listener: ln4, Config: &http.Server{Handler: makeHandler(&v4Host, &v4Path)}}
	srv4.Start()
	defer srv4.Close()

	port4 := ln4.Addr().(*net.TCPAddr).Port
	wantHost4 := fmt.Sprintf("localhost:%d", port4)
	resp4 := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
		CorrelationId: "c-v4",
		Port:          uint32(port4),
		Method:        "GET",
		PathAndQuery:  "/callback?code=secret123&state=xyz",
		HostHeader:    wantHost4,
		Headers:       []*pb.HTTPHeader{{Name: "X-Test", Value: "1"}},
	})
	if resp4.ErrorMessage != "" {
		t.Fatalf("unexpected ipv4 replay error: %s", resp4.ErrorMessage)
	}
	if resp4.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 (no redirect following), got %d", resp4.StatusCode)
	}
	if v4Host != wantHost4 {
		t.Fatalf("expected preserved Host %s, got %q", wantHost4, v4Host)
	}
	if v4Path != "/callback?code=secret123&state=xyz" {
		t.Fatalf("unexpected path: %q", v4Path)
	}
	if string(resp4.Body) != "redirect-body" {
		t.Fatalf("unexpected body: %q", string(resp4.Body))
	}

	// 2. IPv6 loopback listener ([::1]).
	t.Run("IPv6LoopbackHostPreservation", func(t *testing.T) {
		ln6, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		var v6Host, v6Path string
		srv6 := &httptest.Server{Listener: ln6, Config: &http.Server{Handler: makeHandler(&v6Host, &v6Path)}}
		srv6.Start()
		defer srv6.Close()

		port6 := ln6.Addr().(*net.TCPAddr).Port
		for _, wantHost := range []string{fmt.Sprintf("localhost:%d", port6), fmt.Sprintf("[::1]:%d", port6)} {
			v6Host = ""
			resp6 := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
				CorrelationId: "c-v6",
				Port:          uint32(port6),
				Method:        "GET",
				PathAndQuery:  "/cb?ok=1",
				HostHeader:    wantHost,
			})
			if resp6.ErrorMessage != "" || resp6.StatusCode != http.StatusFound || v6Host != wantHost {
				t.Fatalf("unexpected ipv6 replay result for Host %q: resp=%+v gotHost=%q", wantHost, resp6, v6Host)
			}
		}
	})

	// 3. Unbound port returns recoverable error_message.
	closedLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	respErr := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
		CorrelationId: "c-err",
		Port:          uint32(closedPort),
		Method:        "GET",
		PathAndQuery:  "/callback",
		HostHeader:    fmt.Sprintf("localhost:%d", closedPort),
	})
	if respErr.ErrorMessage == "" {
		t.Fatal("expected error_message when no loopback listener is bound")
	}
}

func TestCLIValidationAndNotPairedErrors(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	var out, errBuf bytes.Buffer
	// Missing -- command.
	code := Run(context.Background(), []string{"request", "--reason", "need auth"}, &out, &errBuf)
	if code != ExitInvalidArguments {
		t.Fatalf("expected ExitInvalidArguments, got %d (%s)", code, errBuf.String())
	}

	// Harness without model.
	errBuf.Reset()
	code = Run(context.Background(), []string{"request", "--reason", "need auth", "--harness", "codex", "--", "gh", "auth", "login"}, &out, &errBuf)
	if code != ExitInvalidArguments {
		t.Fatalf("expected ExitInvalidArguments for unpaired harness, got %d", code)
	}

	// Valid args but host not paired -> not-paired (exit 2).
	errBuf.Reset()
	code = Run(context.Background(), []string{"request", "--reason", "need auth", "--", "gh", "auth", "login"}, &out, &errBuf)
	if code != ExitNotPaired || !strings.Contains(errBuf.String(), ErrCodeNotPaired) {
		t.Fatalf("expected not-paired, got code=%d stderr=%q", code, errBuf.String())
	}

	// Config file permissions check.
	cfg := &HostConfig{
		RelayURL:      "http://127.0.0.1:1",
		HostID:        "host-1",
		HostName:      "dev",
		HostKeyBase64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		HostToken:     "tok",
		UserID:        "user-1",
	}
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	info, err := os.Stat(filepath.Join(cfgDir, "config.json"))
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 config permissions, got %o", info.Mode().Perm())
	}

	// Unreachable relay -> service-unreachable (exit 3).
	errBuf.Reset()
	code = Run(context.Background(), []string{"request", "--reason", "need auth", "--", "gh", "auth", "login"}, &out, &errBuf)
	if code != ExitServiceUnreachable || !strings.Contains(errBuf.String(), ErrCodeServiceUnreachable) {
		t.Fatalf("expected service-unreachable, got code=%d stderr=%q", code, errBuf.String())
	}
}

func saveTestConfig(t *testing.T, relayURL string) {
	t.Helper()
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)
	if err := SaveConfig(&HostConfig{
		RelayURL:      relayURL,
		HostID:        "host-test",
		HostName:      "dev",
		HostKeyBase64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		HostToken:     "tok-test",
		UserID:        "user-test",
	}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
}

func validTestRecord(id string, state pb.RequestState) *pb.AuthRequestRecord {
	return &pb.AuthRequestRecord{
		Id:         id,
		UserId:     "user-test",
		HostId:     "host-test",
		State:      state,
		CreatedAt:  100,
		TriggerAt:  100,
		EscalateAt: 400,
		ExpiresAt:  1000,
		Payload: &pb.SealedEnvelope{
			Version:    1,
			Salt:       make([]byte, protocol.KeySize),
			Ciphertext: make([]byte, 16),
		},
	}
}

func TestCLIInitPollIntervalAndTTLValidation(t *testing.T) {
	t.Setenv(EnvConfigDir, t.TempDir())

	cases := []struct {
		name string
		args []string
	}{
		{name: "init poll-interval zero", args: []string{"init", "--poll-interval", "0"}},
		{name: "init poll-interval negative", args: []string{"init", "--poll-interval", "-1s"}},
		{name: "ttl zero", args: []string{"request", "--reason", "need auth", "--ttl", "0", "--", "true"}},
		{name: "ttl sub-second", args: []string{"request", "--reason", "need auth", "--ttl", "500ms", "--", "true"}},
		{name: "ttl numeric uint32 overflow", args: []string{"request", "--reason", "need auth", "--ttl", "9999999999", "--", "true"}},
		{name: "ttl duration uint32 overflow", args: []string{"request", "--reason", "need auth", "--ttl", "2000000h", "--", "true"}},
		{name: "ttl duration int64 overflow", args: []string{"request", "--reason", "need auth", "--ttl", "9999999h", "--", "true"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), tc.args, &out, &errBuf)
			if code != ExitInvalidArguments || !strings.Contains(errBuf.String(), ErrCodeInvalidArguments) {
				t.Fatalf("expected ExitInvalidArguments (%d), got code=%d stderr=%q", ExitInvalidArguments, code, errBuf.String())
			}
		})
	}
}

func TestCLIHTTPErrorExitCodes(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		errCode   pb.ErrorCode
		errMsg    string
		args      []string
		wantExit  int
		wantToken string
	}{
		{
			name:      "subscription inactive 402",
			status:    http.StatusPaymentRequired,
			errCode:   pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE,
			errMsg:    "subscription inactive",
			args:      []string{"request", "--no-helper", "--reason", "need auth", "--", "true"},
			wantExit:  ExitSubscriptionInactive,
			wantToken: ErrCodeSubscriptionInactive,
		},
		{
			name:      "not found 404",
			status:    http.StatusNotFound,
			errCode:   pb.ErrorCode_ERROR_CODE_NOT_FOUND,
			errMsg:    "not found",
			args:      []string{"wait", "--timeout", "0", "req-missing"},
			wantExit:  ExitNotFound,
			wantToken: ErrCodeNotFound,
		},
		{
			name:      "revoked token 401 maps to not-paired",
			status:    http.StatusUnauthorized,
			errCode:   pb.ErrorCode_ERROR_CODE_UNAUTHORIZED,
			errMsg:    "invalid or revoked token",
			args:      []string{"wait", "--timeout", "0", "req-1"},
			wantExit:  ExitNotPaired,
			wantToken: ErrCodeNotPaired,
		},
		{
			name:      "503 maps to service-unreachable",
			status:    http.StatusServiceUnavailable,
			errCode:   pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE,
			errMsg:    "relay unavailable",
			args:      []string{"wait", "--timeout", "0", "req-1"},
			wantExit:  ExitServiceUnreachable,
			wantToken: ErrCodeServiceUnreachable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				raw, _ := proto.Marshal(&pb.ErrorResponse{
					Code:    tc.errCode,
					Message: tc.errMsg,
				})
				w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
				w.WriteHeader(tc.status)
				_, _ = w.Write(raw)
			}))
			defer srv.Close()

			saveTestConfig(t, srv.URL)
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), tc.args, &out, &errBuf)
			if code != tc.wantExit || !strings.Contains(errBuf.String(), tc.wantToken) {
				t.Fatalf("got code=%d stderr=%q, want code=%d containing %q", code, errBuf.String(), tc.wantExit, tc.wantToken)
			}
		})
	}
}

func TestClientHTTPTimeoutMapsToServiceUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(500 * time.Millisecond):
		}
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c.httpClient.Timeout = 40 * time.Millisecond

	_, err = c.GetRequest(context.Background(), "req_00000000000000000000000000000010")
	if err == nil {
		t.Fatal("expected error when httpClient.Timeout fires")
	}
	var cliErr *CLIError
	if !errors.As(err, &cliErr) || cliErr.ExitCode != ExitServiceUnreachable || cliErr.Code != ErrCodeServiceUnreachable {
		t.Fatalf("expected ExitServiceUnreachable (%d), got %T: %v", ExitServiceUnreachable, err, err)
	}

	// Parent context deadline must still propagate when parent ctx itself expires.
	c2, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	c2.httpClient.Timeout = 5 * time.Second
	parentCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = c2.GetRequest(parentCtx, "req_00000000000000000000000000000011")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when parent ctx expires, got %v", err)
	}
}

func TestWaitBoundedTimeoutPending(t *testing.T) {
	origPoll := waitPollInterval
	waitPollInterval = 50 * time.Millisecond
	t.Cleanup(func() { waitPollInterval = origPoll })

	const reqID = "req_00000000000000000000000000000012"
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("wait_seconds") != "" {
			t.Errorf("unexpected wait_seconds query parameter on serverless GET: %s", r.URL.RawQuery)
		}
		polls.Add(1)
		raw, _ := proto.Marshal(validTestRecord(reqID, pb.RequestState_REQUEST_STATE_PENDING))
		w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	saveTestConfig(t, srv.URL)
	for _, timeout := range []string{"150ms", "300ms"} {
		t.Run("timeout_"+timeout, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), []string{"wait", "--timeout", timeout, reqID}, &out, &errBuf)
			if code != 0 || strings.TrimSpace(out.String()) != "pending" || errBuf.Len() != 0 {
				t.Fatalf("wait --timeout %s failed: code=%d stdout=%q stderr=%q", timeout, code, out.String(), errBuf.String())
			}
		})
	}
	if polls.Load() < 3 {
		t.Fatalf("expected multiple polling calls, got %d", polls.Load())
	}
}

func TestWaitTransientNetworkFailureRecovers(t *testing.T) {
	origPoll := waitPollInterval
	waitPollInterval = 50 * time.Millisecond
	t.Cleanup(func() { waitPollInterval = origPoll })

	const reqID = "req_00000000000000000000000000000013"
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		switch n {
		case 1:
			// Simulate abrupt TCP connection drop on initial poll.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			raw, _ := proto.Marshal(&pb.ErrorResponse{
				Code:    pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE,
				Message: "temporarily unavailable",
			})
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(raw)
		default:
			raw, _ := proto.Marshal(validTestRecord(reqID, pb.RequestState_REQUEST_STATE_COMPLETED))
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
		}
	}))
	defer srv.Close()

	saveTestConfig(t, srv.URL)
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"wait", "--timeout", "5s", reqID}, &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "completed" || errBuf.Len() != 0 {
		t.Fatalf("expected wait recovery to succeed with completed, got code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	if calls.Load() < 3 {
		t.Fatalf("expected at least 3 attempts across transient failures, got %d", calls.Load())
	}
}

func TestURLScannerSplitANSISequenceAcrossChunks(t *testing.T) {
	sc := NewURLScanner()

	if got := sc.Feed([]byte("Open \x1b[3")); len(got) != 0 {
		t.Fatalf("expected no URLs on partial ANSI chunk, got %v", got)
	}
	got := sc.Feed([]byte("2mhttps://auth.example.com/split-ansi\n"))
	if len(got) != 1 || got[0] != "https://auth.example.com/split-ansi" {
		t.Fatalf("expected clean URL after split CSI sequence, got %v", got)
	}

	if got := sc.Feed([]byte("https://auth.example.com/\x1b[3")); len(got) != 0 {
		t.Fatalf("expected buffered URL with split mid-URL ANSI, got %v", got)
	}
	got = sc.Feed([]byte("8;5;196mcb\n"))
	if len(got) != 1 || got[0] != "https://auth.example.com/cb" {
		t.Fatalf("expected clean URL after split mid-URL ANSI, got %v", got)
	}

	if got := sc.Feed([]byte("\x1b]0;ti")); len(got) != 0 {
		t.Fatalf("expected no URLs on partial OSC chunk, got %v", got)
	}
	got = sc.Feed([]byte("tle\x07https://auth.example.com/osc\n"))
	if len(got) != 1 || got[0] != "https://auth.example.com/osc" {
		t.Fatalf("expected clean URL after split OSC sequence, got %v", got)
	}
}

func TestLoadConfigRejectsInsecurePermissions(t *testing.T) {
	saveTestConfig(t, "http://127.0.0.1:8080")
	cfgPath, err := ConfigPath()
	if err != nil {
		t.Fatalf("ConfigPath: %v", err)
	}

	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		if err := os.Chmod(cfgPath, mode); err != nil {
			t.Fatalf("chmod %o: %v", mode, err)
		}
		if _, err := LoadConfig(); err == nil {
			t.Fatalf("expected LoadConfig to reject %04o permissions", mode)
		}
	}

	if err := os.Chmod(cfgPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	if _, err := LoadConfig(); err != nil {
		t.Fatalf("expected LoadConfig to accept 0600 permissions, got: %v", err)
	}
}

func TestNewClientSecurityAndNoRedirects(t *testing.T) {
	for _, badURL := range []string{
		"http://relay.example.com",
		"http://192.0.2.1:8080",
		"ws://relay.example.com",
		"ftp://127.0.0.1:8080",
		"http://",
	} {
		if _, err := NewClient(badURL, "tok"); err == nil {
			t.Fatalf("expected NewClient to reject %q", badURL)
		}
	}

	for _, goodURL := range []string{
		"https://relay.example.com",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
	} {
		if _, err := NewClient(goodURL, "tok"); err != nil {
			t.Fatalf("expected NewClient to accept %q, got: %v", goodURL, err)
		}
	}

	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			targetHits.Add(1)
			raw, _ := proto.Marshal(validTestRecord("req_00000000000000000000000000000014", pb.RequestState_REQUEST_STATE_COMPLETED))
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.GetRequest(context.Background(), "req_00000000000000000000000000000014"); err == nil {
		t.Fatal("expected GetRequest to refuse HTTP redirect")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was followed (%d hits)", targetHits.Load())
	}
}

func TestCancelAlreadyTerminalAndNotFound(t *testing.T) {
	cases := []struct {
		name         string
		cancelStatus int
		cancelCode   pb.ErrorCode
		getState     pb.RequestState
		wantExit     int
		wantStdout   string
		wantStderr   string
	}{
		{
			name:         "409 conflict fetches completed state",
			cancelStatus: http.StatusConflict,
			cancelCode:   pb.ErrorCode_ERROR_CODE_INVALID_REQUEST,
			getState:     pb.RequestState_REQUEST_STATE_COMPLETED,
			wantExit:     0,
			wantStdout:   "completed",
		},
		{
			name:         "410 gone fetches expired state",
			cancelStatus: http.StatusGone,
			cancelCode:   pb.ErrorCode_ERROR_CODE_EXPIRED,
			getState:     pb.RequestState_REQUEST_STATE_EXPIRED,
			wantExit:     0,
			wantStdout:   "expired",
		},
		{
			name:         "404 returns not-found",
			cancelStatus: http.StatusNotFound,
			cancelCode:   pb.ErrorCode_ERROR_CODE_NOT_FOUND,
			wantExit:     ExitNotFound,
			wantStderr:   ErrCodeNotFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel") {
					raw, _ := proto.Marshal(&pb.ErrorResponse{
						Code:    tc.cancelCode,
						Message: "cannot cancel",
					})
					w.WriteHeader(tc.cancelStatus)
					_, _ = w.Write(raw)
					return
				}
				if r.Method == http.MethodGet {
					raw, _ := proto.Marshal(validTestRecord("req_00000000000000000000000000000015", tc.getState))
					_, _ = w.Write(raw)
					return
				}
				w.WriteHeader(http.StatusMethodNotAllowed)
			}))
			defer srv.Close()

			saveTestConfig(t, srv.URL)
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), []string{"cancel", "req_00000000000000000000000000000015"}, &out, &errBuf)
			if code != tc.wantExit {
				t.Fatalf("got exit=%d want=%d (stdout=%q stderr=%q)", code, tc.wantExit, out.String(), errBuf.String())
			}
			if tc.wantStdout != "" && strings.TrimSpace(out.String()) != tc.wantStdout {
				t.Fatalf("got stdout=%q want=%q", out.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(errBuf.String(), tc.wantStderr) {
				t.Fatalf("got stderr=%q want substring %q", errBuf.String(), tc.wantStderr)
			}
		})
	}
}

func TestWaitAndCancelSurfaceEncryptedDenyReason(t *testing.T) {
	const (
		reqDenied = "req_00000000000000000000000000000016"
		reqOther  = "req_00000000000000000000000000000017"
	)
	const reason = "Wrong AWS account; retry with --profile prod."
	key := make([]byte, e2ee.KeySize) // Matches saveTestConfig.
	rec := validTestRecord(reqDenied, pb.RequestState_REQUEST_STATE_DENIED)
	run := func(args []string, wantErr string) string {
		t.Helper()
		raw, err := proto.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			if r.Method == http.MethodPost {
				conflict, _ := proto.Marshal(&pb.ErrorResponse{Code: pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, Message: "invalid state"})
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write(conflict)
				return
			}
			_, _ = w.Write(raw)
		}))
		defer srv.Close()
		saveTestConfig(t, srv.URL)
		var out, stderr bytes.Buffer
		code := Run(context.Background(), args, &out, &stderr)
		if wantErr != "" {
			if code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), wantErr) {
				t.Fatalf("expected %q, got exit=%d stdout=%q stderr=%q", wantErr, code, out.String(), stderr.String())
			}
		} else if code != 0 {
			t.Fatalf("%v: exit=%d stderr=%q", args, code, stderr.String())
		}
		return out.String()
	}

	wait := []string{"wait", "--json", reqDenied}
	cancel := []string{"cancel", reqDenied}
	var err error
	rec.DenyReason, err = e2ee.SealDenyReason(key, rec.Id, rec.HostId, &pb.DenyReasonPayload{Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"id": rec.Id, "state": "denied", "deny_reason": reason}
	var got map[string]string
	if out := run(wait, ""); json.Unmarshal([]byte(out), &got) != nil || !maps.Equal(got, want) {
		t.Fatalf("expected %v, got %q", want, out)
	}
	if out := run(cancel, ""); out != "denied (reason="+reason+")\n" {
		t.Fatalf("unexpected cancel output %q", out)
	}

	const unreadable = reqDenied + " was denied, but its deny reason could not be read"
	// An empty protobuf payload decrypts successfully but has no required reason.
	rec.DenyReason, err = e2ee.SealStandalone(key, e2ee.PurposeDenyReason, rec.Id, rec.HostId, nil)
	if err != nil {
		t.Fatal(err)
	}
	run(wait, unreadable)

	// Reject both a replayed envelope and substitution of the entire valid record.
	rec.DenyReason, err = e2ee.SealDenyReason(key, reqOther, rec.HostId, &pb.DenyReasonPayload{Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	run(wait, unreadable)

	// A structurally malformed envelope still reports the denial, but never
	// for a record that belongs to a different request.
	rec.DenyReason.Salt = rec.DenyReason.Salt[:len(rec.DenyReason.Salt)-1]
	run(wait, unreadable)
	run(cancel, unreadable)
	rec.Id = reqOther
	const wrongRecord = `relay returned request "` + reqOther + `", expected "` + reqDenied + `"`
	run(wait, wrongRecord)
	run(cancel, wrongRecord)
}

func TestReplayLoopbackBodyLimitAndNoRetryAfterHTTPReadError(t *testing.T) {
	// 1. Response exceeding maxLoopbackBody returns explicit error (not truncated).
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), maxLoopbackBody+1))
	}))
	defer bigSrv.Close()

	bigPort := bigSrv.Listener.Addr().(*net.TCPAddr).Port
	bigResp := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
		CorrelationId: "c-big",
		Port:          uint32(bigPort),
		Method:        "GET",
		PathAndQuery:  "/callback",
		HostHeader:    fmt.Sprintf("127.0.0.1:%d", bigPort),
	})
	if !strings.Contains(bigResp.ErrorMessage, "exceeds") {
		t.Fatalf("expected body limit error, got %+v", bigResp)
	}

	// 2. HTTP read/timeout failure on 127.0.0.1 must NOT retry [::1].
	var v4Hits, v6Hits atomic.Int32
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ipv4: %v", err)
	}
	defer ln4.Close()
	port := ln4.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, acceptErr := ln4.Accept()
			if acceptErr != nil {
				return
			}
			v4Hits.Add(1)
			// Read request line then drop TCP connection without sending HTTP response.
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()

	if ln6, err6 := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err6 == nil {
		srv6 := &httptest.Server{
			Listener: ln6,
			Config: &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					v6Hits.Add(1)
					w.WriteHeader(http.StatusOK)
				}),
			},
		}
		srv6.Start()
		defer srv6.Close()
	}

	resp := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
		CorrelationId: "c-noretry",
		Port:          uint32(port),
		Method:        "GET",
		PathAndQuery:  "/callback?code=123",
		HostHeader:    fmt.Sprintf("localhost:%d", port),
	})
	if resp.ErrorMessage == "" {
		t.Fatal("expected error when 127.0.0.1 dropped HTTP response")
	}
	if v4Hits.Load() != 1 {
		t.Fatalf("expected 1 hit on 127.0.0.1, got %d", v4Hits.Load())
	}
	if v6Hits.Load() != 0 {
		t.Fatalf("expected 0 hits on [::1] after 127.0.0.1 HTTP read error, got %d", v6Hits.Load())
	}
}

func TestReplayLoopbackRejectsBadAuthorityAndMatchesDialFamily(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ipv4: %v", err)
	}
	var v4Hits atomic.Int32
	srv4 := &httptest.Server{
		Listener: ln4,
		Config: &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				v4Hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}),
		},
	}
	srv4.Start()
	defer srv4.Close()
	port4 := uint32(ln4.Addr().(*net.TCPAddr).Port)

	for _, badHost := range []string{
		"",
		fmt.Sprintf("evil.example:%d", port4),
		fmt.Sprintf("127.0.0.2:%d", port4),
		fmt.Sprintf("localhost.evil:%d", port4),
		"::1",
		"localhost",
		fmt.Sprintf("localhost:%d", port4+1),
		fmt.Sprintf("user@127.0.0.1:%d", port4),
		fmt.Sprintf("127.0.0.1:%d/path", port4),
	} {
		resp := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
			CorrelationId: "c-bad-host",
			Port:          port4,
			Method:        "GET",
			PathAndQuery:  "/callback",
			HostHeader:    badHost,
		})
		if resp.ErrorMessage == "" {
			t.Fatalf("expected error_message for invalid HostHeader %q, got success", badHost)
		}
	}
	if v4Hits.Load() != 0 {
		t.Fatalf("expected 0 hits for rejected HostHeaders, got %d", v4Hits.Load())
	}

	// Literal 127.0.0.1 HostHeader must NOT fall back to [::1], and literal [::1] must NOT fall back to 127.0.0.1.
	t.Run("LiteralHostDoesNotCrossDialFamilies", func(t *testing.T) {
		// 1. Only [::1] is listening; HostHeader 127.0.0.1:<port> must fail without dialing [::1].
		ln6, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		var v6Hits atomic.Int32
		srv6 := &httptest.Server{
			Listener: ln6,
			Config: &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					v6Hits.Add(1)
					w.WriteHeader(http.StatusOK)
				}),
			},
		}
		srv6.Start()
		defer srv6.Close()
		port6 := ln6.Addr().(*net.TCPAddr).Port

		// Ensure 127.0.0.1:port6 is unbound; if bound by another process skip this check.
		if probe, probeErr := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port6)); probeErr == nil {
			_ = probe.Close()
			resp := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
				CorrelationId: "c-v4-only",
				Port:          uint32(port6),
				Method:        "GET",
				PathAndQuery:  "/callback",
				HostHeader:    fmt.Sprintf("127.0.0.1:%d", port6),
			})
			if resp.ErrorMessage == "" {
				t.Fatalf("expected 127.0.0.1 HostHeader to fail when only [::1] is listening, got %+v", resp)
			}
			if v6Hits.Load() != 0 {
				t.Fatalf("expected 0 hits on [::1] for literal 127.0.0.1 HostHeader, got %d", v6Hits.Load())
			}
		}

		// 2. Only 127.0.0.1 is listening; HostHeader [::1]:<port> must fail without dialing 127.0.0.1.
		if probe6, probeErr6 := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port4)); probeErr6 == nil {
			_ = probe6.Close()
			v4Hits.Store(0)
			resp := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
				CorrelationId: "c-v6-only",
				Port:          port4,
				Method:        "GET",
				PathAndQuery:  "/callback",
				HostHeader:    fmt.Sprintf("[::1]:%d", port4),
			})
			if resp.ErrorMessage == "" {
				t.Fatalf("expected [::1] HostHeader to fail when only 127.0.0.1 is listening, got %+v", resp)
			}
			if v4Hits.Load() != 0 {
				t.Fatalf("expected 0 hits on 127.0.0.1 for literal [::1] HostHeader, got %d", v4Hits.Load())
			}
		}
	})
}

func TestAttemptLoopbackPolicy(t *testing.T) {
	pol := newAttemptLoopbackPolicy()
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c1",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/callback",
		HostHeader:    "127.0.0.1:1455",
	}); err == nil {
		t.Fatal("expected rejection before any URL is captured")
	}

	pol.RecordCapturedURL("https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcallback")
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c2",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/callback?code=ok",
		HostHeader:    "127.0.0.1:1455",
	}); err != nil {
		t.Fatalf("expected bound host/port/path to be allowed: %v", err)
	}
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c3",
		Port:          9999,
		Method:        "GET",
		PathAndQuery:  "/callback?code=ok",
		HostHeader:    "127.0.0.1:9999",
	}); err == nil {
		t.Fatal("expected unbound port to be rejected")
	}
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c4",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/other?code=ok",
		HostHeader:    "127.0.0.1:1455",
	}); err == nil {
		t.Fatal("expected unbound path to be rejected")
	}
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c4b",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/callback?code=ok",
		HostHeader:    "localhost:1455",
	}); err == nil {
		t.Fatal("expected mismatched host authority localhost vs 127.0.0.1 to be rejected")
	}
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c4c",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/callback?code=ok",
		HostHeader:    "evil.example:1455",
	}); err == nil {
		t.Fatal("expected non-loopback HostHeader to be rejected")
	}
	if err := pol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c4d",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/callback?code=ok",
		HostHeader:    "127.0.0.1",
	}); err == nil {
		t.Fatal("expected HostHeader missing port (implied 80) to be rejected for port 1455")
	}

	// Non-loopback or malformed redirect_uri MUST NOT enable pasted fallback.
	for _, raw := range []string{
		"https://auth.example.com/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
		"https://auth.example.com/authorize?redirect_uri=https%3A%2F%2F127.0.0.1%3A1455%2Fcb",
		"https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%2Fcb",
		"https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A%2Fcb",
		"https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A0%2Fcb",
		"https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A080%2Fcb",
		"https://auth.example.com/authorize?redirect_uri=",
		"https://auth.example.com/authorize?redirect_uri=%ZZ",
	} {
		badRedirectPol := newAttemptLoopbackPolicy()
		badRedirectPol.RecordCapturedURL(raw)
		if err := badRedirectPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-bad-redirect",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err == nil {
			t.Fatalf("expected URL %q NOT to enable pasted fallback", raw)
		}
	}

	// Omitted port in http:// redirect_uri defaults to port 80 and matches HostHeader with omitted or :80 port.
	defaultPortPol := newAttemptLoopbackPolicy()
	defaultPortPol.RecordCapturedURL("https://auth.example.com/authorize?redirect_uri=http%3A%2F%2Flocalhost%2Fcb")
	if err := defaultPortPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c-default-80-implicit",
		Port:          80,
		Method:        "GET",
		PathAndQuery:  "/cb?code=ok",
		HostHeader:    "localhost",
	}); err != nil {
		t.Fatalf("expected omitted-port redirect_uri to default to port 80: %v", err)
	}
	if err := defaultPortPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c-default-80-explicit",
		Port:          80,
		Method:        "GET",
		PathAndQuery:  "/cb?code=ok",
		HostHeader:    "localhost:80",
	}); err != nil {
		t.Fatalf("expected omitted-port redirect_uri to allow explicit :80 HostHeader: %v", err)
	}
	if err := defaultPortPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c-default-80-wrong-port",
		Port:          1455,
		Method:        "GET",
		PathAndQuery:  "/cb?code=ok",
		HostHeader:    "localhost:1455",
	}); err == nil {
		t.Fatal("expected omitted-port redirect_uri to reject port 1455")
	}

	// Percent-encoded callback paths must match byte-for-byte without decoding aliases.
	t.Run("PercentEncodedPaths", func(t *testing.T) {
		spacePol := newAttemptLoopbackPolicy()
		// redirect_uri = http://127.0.0.1:1455/cb%20test
		spacePol.RecordCapturedURL("https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb%2520test")
		if err := spacePol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-enc-space-match",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb%20test?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err != nil {
			t.Fatalf("expected exact /cb%%20test callback path to be allowed: %v", err)
		}
		if err := spacePol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-raw-space-reject",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb test?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err == nil {
			t.Fatal("expected decoded '/cb test' NOT to alias '/cb%20test'")
		}

		slashPol := newAttemptLoopbackPolicy()
		// redirect_uri = http://127.0.0.1:1455/cb%2F1
		slashPol.RecordCapturedURL("https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb%252F1")
		if err := slashPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-enc-slash-match",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb%2F1?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err != nil {
			t.Fatalf("expected exact /cb%%2F1 callback path to be allowed: %v", err)
		}
		if err := slashPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-raw-slash-reject",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb/1?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err == nil {
			t.Fatal("expected '/cb/1' NOT to alias '/cb%2F1'")
		}

		literalSlashPol := newAttemptLoopbackPolicy()
		// redirect_uri = http://127.0.0.1:1455/cb/1
		literalSlashPol.RecordCapturedURL("https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb%2F1")
		if err := literalSlashPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-lit-slash-match",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb/1?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err != nil {
			t.Fatalf("expected exact /cb/1 callback path to be allowed: %v", err)
		}
		if err := literalSlashPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "c-enc-slash-reject",
			Port:          1455,
			Method:        "GET",
			PathAndQuery:  "/cb%2F1?code=ok",
			HostHeader:    "127.0.0.1:1455",
		}); err == nil {
			t.Fatal("expected '/cb%2F1' NOT to alias '/cb/1'")
		}
	})

	// Fallback pasted-URL case (no redirect_uri in captured URL): single-use GET/POST only.
	fallbackPol := newAttemptLoopbackPolicy()
	fallbackPol.RecordCapturedURL("https://auth.example.com/device")
	if err := fallbackPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c5-bad-host",
		Port:          54321,
		Method:        "GET",
		PathAndQuery:  "/cb?code=ok",
		HostHeader:    "evil.example:54321",
	}); err == nil {
		t.Fatal("expected fallback to reject non-loopback HostHeader")
	}
	if err := fallbackPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c5-bad-method",
		Port:          54321,
		Method:        "DELETE",
		PathAndQuery:  "/cb?code=ok",
		HostHeader:    "localhost:54321",
	}); err == nil {
		t.Fatal("expected fallback to reject non-GET/POST method")
	}
	if err := fallbackPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c5",
		Port:          54321,
		Method:        "GET",
		PathAndQuery:  "/cb?code=ok",
		HostHeader:    "localhost:54321",
	}); err != nil {
		t.Fatalf("expected fallback loopback to be allowed once when URL captured without redirect_uri: %v", err)
	}
	if err := fallbackPol.Allows(&pb.LoopbackHTTPRequest{
		CorrelationId: "c5-reuse",
		Port:          54321,
		Method:        "GET",
		PathAndQuery:  "/cb?code=ok2",
		HostHeader:    "localhost:54321",
	}); err == nil {
		t.Fatal("expected pasted fallback to be single-use")
	}

	// Discovered child loopback listener (OAuth PAR): allows exact child-bound (host, port)
	// with any origin-form path, rejects other ports/hosts, and revokes on close.
	t.Run("DiscoveredChildListeners", func(t *testing.T) {
		parPol := newAttemptLoopbackPolicy()
		parPol.RecordCapturedURL("https://circleci.com/oauth/authorize?request_uri=urn:example")
		parPol.SetDiscoveredListeners([]discoveredLoopbackTarget{{host: "127.0.0.1", port: 49152}})

		dialHosts, err := parPol.Authorize(&pb.LoopbackHTTPRequest{
			CorrelationId: "par-ok",
			Port:          49152,
			Method:        "GET",
			PathAndQuery:  "/callback?code=abc",
			HostHeader:    "127.0.0.1:49152",
		})
		if err != nil || len(dialHosts) != 1 || dialHosts[0] != "127.0.0.1" {
			t.Fatalf("expected discovered 127.0.0.1:49152 to be allowed, got dial=%v err=%v", dialHosts, err)
		}
		// Host: localhost on a child-bound port dials strictly the child-bound IP family.
		dialHosts, err = parPol.Authorize(&pb.LoopbackHTTPRequest{
			CorrelationId: "par-localhost",
			Port:          49152,
			Method:        "GET",
			PathAndQuery:  "/oauth/cb?code=abc",
			HostHeader:    "localhost:49152",
		})
		if err != nil || len(dialHosts) != 1 || dialHosts[0] != "127.0.0.1" {
			t.Fatalf("expected localhost on child-bound port to dial 127.0.0.1 only, got dial=%v err=%v", dialHosts, err)
		}
		for _, tc := range []struct {
			name string
			req  *pb.LoopbackHTTPRequest
		}{
			{"other port", &pb.LoopbackHTTPRequest{CorrelationId: "p1", Port: 9999, Method: "GET", PathAndQuery: "/callback", HostHeader: "127.0.0.1:9999"}},
			{"wrong family ::1", &pb.LoopbackHTTPRequest{CorrelationId: "p2", Port: 49152, Method: "GET", PathAndQuery: "/callback", HostHeader: "[::1]:49152"}},
			{"non-loopback host", &pb.LoopbackHTTPRequest{CorrelationId: "p3", Port: 49152, Method: "GET", PathAndQuery: "/callback", HostHeader: "evil.example:49152"}},
		} {
			if err := parPol.Allows(tc.req); err == nil {
				t.Fatalf("expected discovered policy to reject %s", tc.name)
			}
		}

		// Revoking listeners immediately blocks further callbacks (never falls through to pasted fallback).
		parPol.SetDiscoveredListeners(nil)
		if err := parPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "par-revoked",
			Port:          49152,
			Method:        "GET",
			PathAndQuery:  "/callback?code=late",
			HostHeader:    "127.0.0.1:49152",
		}); err == nil {
			t.Fatal("expected revoked child listener to be rejected")
		}

		// Explicit redirect_uri keeps exact path enforcement even when discovered listener exists on same port.
		explicitPol := newAttemptLoopbackPolicy()
		explicitPol.RecordCapturedURL("https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A49152%2Fexact")
		explicitPol.SetDiscoveredListeners([]discoveredLoopbackTarget{{host: "127.0.0.1", port: 49152}})
		if err := explicitPol.Allows(&pb.LoopbackHTTPRequest{
			CorrelationId: "exp-other-path",
			Port:          49152,
			Method:        "GET",
			PathAndQuery:  "/other",
			HostHeader:    "127.0.0.1:49152",
		}); err == nil {
			t.Fatal("expected explicit redirect_uri to reject non-matching path even with discovered listener")
		}
	})
}

func TestLoopbackDiscoveryHelperProcess(t *testing.T) {
	mode := os.Getenv("AGENT_ACCESS_TEST_CHILD_LISTENER")
	if mode != "1" && mode != "http" {
		return
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	var srv *http.Server
	if mode == "http" {
		srv = &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "CHILD_OK")
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		fmt.Fprintf(os.Stdout, "PORT=%d\n", port)
		fmt.Fprintln(os.Stdout, "https://circleci.com/oauth/authorize?request_uri=urn:example")
	} else {
		fmt.Fprintf(os.Stdout, "%d\n", port)
	}
	reader := bufio.NewReader(os.Stdin)
	_, _ = reader.ReadString('\n')
	if srv != nil {
		_ = srv.Close()
	} else {
		_ = ln.Close()
	}
	fmt.Fprintln(os.Stdout, "closed")
	_, _ = reader.ReadString('\n')
	os.Exit(0)
}

func TestChildLoopbackDiscovery(t *testing.T) {
	// Real child process ephemeral 127.0.0.1:0 listener (scoped strictly to child, excluding parent listener).
	unrelated, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen unrelated: %v", err)
	}
	defer unrelated.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestLoopbackDiscoveryHelperProcess$")
	cmd.Env = append(os.Environ(), "AGENT_ACCESS_TEST_CHILD_LISTENER=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child helper: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	rd := bufio.NewReader(stdout)
	portLine, err := rd.ReadString('\n')
	if err != nil {
		t.Fatalf("read child port: %v", err)
	}
	childPort, err := strconv.Atoi(strings.TrimSpace(portLine))
	if err != nil || childPort <= 0 {
		t.Fatalf("invalid child port %q: %v", portLine, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := discoverChildLoopbackListeners(ctx, cmd.Process.Pid)
	if err != nil {
		t.Fatalf("discoverChildLoopbackListeners: %v", err)
	}
	want := []discoveredLoopbackTarget{{host: "127.0.0.1", port: uint32(childPort)}}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("discovered listeners = %+v, want %+v (unrelated port=%d)", got, want, unrelated.Addr().(*net.TCPAddr).Port)
	}

	// Closing the child listener revokes it cleanly.
	_, _ = io.WriteString(stdin, "close\n")
	if _, err := rd.ReadString('\n'); err != nil {
		t.Fatalf("wait closed ack: %v", err)
	}
	gotAfter, err := discoverChildLoopbackListeners(ctx, cmd.Process.Pid)
	if err != nil {
		t.Fatalf("discoverChildLoopbackListeners after close: %v", err)
	}
	if len(gotAfter) != 0 {
		t.Fatalf("expected no listeners after close, got %+v", gotAfter)
	}
	_, _ = io.WriteString(stdin, "exit\n")
	_ = stdin.Close()
	_ = cmd.Wait()

	// Cross-platform parser checks for Linux /proc and macOS lsof/ps helpers.
	pids := collectProcessTreePIDs(100, parsePSProcessTable("100 1 100\n101 100 100\n102 101 200\n103 1 100\n999 1 999\n"))
	if fmt.Sprint(pids) != "[100 101 102 103]" {
		t.Fatalf("unexpected tree pids: %v", pids)
	}
	if ppid, pgid, ok := parseProcStatPIDs("101 (my (weird) proc) S 100 100 100 0"); !ok || ppid != 100 || pgid != 100 {
		t.Fatalf("parseProcStatPIDs failed: ppid=%d pgid=%d ok=%t", ppid, pgid, ok)
	}
	lsofGot := parseLsofNameOutput("p100\nf4\nn127.0.0.1:49152\nf5\nn[::1]:49153\nf6\nn*:8080\nf7\nn192.168.1.5:8080\n")
	if len(lsofGot) != 2 || lsofGot[0] != (discoveredLoopbackTarget{host: "127.0.0.1", port: 49152}) || lsofGot[1] != (discoveredLoopbackTarget{host: "::1", port: 49153}) {
		t.Fatalf("unexpected lsof parse: %+v", lsofGot)
	}
	v4Hex := fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{127, 0, 0, 1}))
	v6LoHex := fmt.Sprintf("%08X%08X%08X%08X",
		binary.NativeEndian.Uint32([]byte{0, 0, 0, 0}),
		binary.NativeEndian.Uint32([]byte{0, 0, 0, 0}),
		binary.NativeEndian.Uint32([]byte{0, 0, 0, 0}),
		binary.NativeEndian.Uint32([]byte{0, 0, 0, 1}),
	)
	inodes := map[uint64]struct{}{111: {}, 222: {}}
	tcp4 := "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" +
		fmt.Sprintf("   0: %s:C000 00000000:0000 0A 0:0 0:0 0 501 0 111\n", v4Hex) +
		fmt.Sprintf("   1: %s:C001 00000000:0000 01 0:0 0:0 0 501 0 111\n", v4Hex) +
		fmt.Sprintf("   2: 00000000:C002 00000000:0000 0A 0:0 0:0 0 501 0 111\n") +
		fmt.Sprintf("   3: %s:C003 00000000:0000 0A 0:0 0:0 0 501 0 999\n", v4Hex)
	if p4 := parseProcNetTCP(tcp4, false, inodes); len(p4) != 1 || p4[0] != (discoveredLoopbackTarget{host: "127.0.0.1", port: 0xC000}) {
		t.Fatalf("unexpected /proc/net/tcp parse: %+v", p4)
	}
	tcp6 := "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n" +
		fmt.Sprintf("   0: %s:C005 00000000000000000000000000000000:0000 0A 0:0 0:0 0 501 0 222\n", v6LoHex)
	if p6 := parseProcNetTCP(tcp6, true, inodes); len(p6) != 1 || p6[0] != (discoveredLoopbackTarget{host: "::1", port: 0xC005}) {
		t.Fatalf("unexpected /proc/net/tcp6 parse: %+v", p6)
	}
}

func TestDiscoveredLoopbackRecheckRejectsPortTakeoverAndInspectionFailure(t *testing.T) {
	t.Run("InspectionFailureWithdrawsStaleTargetsWithoutFallback", func(t *testing.T) {
		origDiscover := discoverChildLoopbackListenersFn
		origInterval := loopbackDiscoveryPollInterval
		defer func() {
			discoverChildLoopbackListenersFn = origDiscover
			loopbackDiscoveryPollInterval = origInterval
		}()

		var failInspection atomic.Bool
		discoverChildLoopbackListenersFn = func(context.Context, int) ([]discoveredLoopbackTarget, error) {
			if failInspection.Load() {
				return nil, errors.New("socket inspection failed")
			}
			return []discoveredLoopbackTarget{{host: "127.0.0.1", port: 49152}}, nil
		}
		loopbackDiscoveryPollInterval = 10 * time.Second

		pol := newAttemptLoopbackPolicy()
		pol.RecordCapturedURL("https://circleci.com/oauth/authorize?request_uri=urn:example")
		var changesMu sync.Mutex
		var updates [][]discoveredLoopbackTarget

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		w := startChildLoopbackWatcher(ctx, os.Getpid(), func(targets []discoveredLoopbackTarget) {
			pol.SetDiscoveredListeners(targets)
			changesMu.Lock()
			updates = append(updates, targets)
			changesMu.Unlock()
		})
		defer w.Stop()

		if err := w.VerifyNow(ctx); err != nil {
			t.Fatalf("initial VerifyNow: %v", err)
		}
		req := &pb.LoopbackHTTPRequest{
			CorrelationId: "c-live",
			Port:          49152,
			Method:        "GET",
			PathAndQuery:  "/callback?code=ok",
			HostHeader:    "127.0.0.1:49152",
		}
		if err := pol.Allows(req); err != nil {
			t.Fatalf("expected active discovered target to be allowed: %v", err)
		}

		// Inspection error must fail VerifyNow, withdraw stale targets, and NOT re-enable one-shot pasted fallback.
		failInspection.Store(true)
		if err := w.VerifyNow(ctx); err == nil {
			t.Fatal("expected VerifyNow to fail when inspection fails")
		}
		if err := pol.Allows(req); err == nil {
			t.Fatal("expected stale discovered target to be rejected after inspection failure (without fallback)")
		}
		changesMu.Lock()
		gotUpdates := len(updates)
		lastEmpty := gotUpdates >= 2 && len(updates[gotUpdates-1]) == 0
		changesMu.Unlock()
		if !lastEmpty {
			t.Fatalf("expected stale targets to be withdrawn via onChange(nil), updates=%+v", updates)
		}
	})

	t.Run("PortTakeoverByUnrelatedListenerRejectedBeforeNextPoll", func(t *testing.T) {
		origInterval := loopbackDiscoveryPollInterval
		loopbackDiscoveryPollInterval = 10 * time.Second
		defer func() { loopbackDiscoveryPollInterval = origInterval }()

		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		t.Setenv("AGENT_ACCESS_TEST_CHILD_LISTENER", "http")

		hostKey := make([]byte, e2ee.KeySize)
		if _, err := rand.Read(hostKey); err != nil {
			t.Fatalf("rand hostKey: %v", err)
		}
		const reqID = "req_0123456789abcdef0123456789abcde9"
		var (
			childPort     uint32
			unrelatedHits atomic.Int32
			takeoverDone  = make(chan struct{})
			testErrCh     = make(chan error, 1)
		)
		var unrelatedLn net.Listener
		var unrelatedSrv *http.Server
		defer func() {
			if unrelatedSrv != nil {
				_ = unrelatedSrv.Close()
			}
			if unrelatedLn != nil {
				_ = unrelatedLn.Close()
			}
		}()

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()
			appNonce := make([]byte, protocol.SessionNonceSize)
			_, _ = rand.Read(appNonce)
			appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			if err != nil {
				testErrCh <- err
				return
			}
			sendApp := func(sf *pb.SessionFrame) error {
				wf, err := appCipher.Seal(sf, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				if err != nil {
					return err
				}
				return writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{
					Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf},
				})
			}
			if err := sendApp(&pb.SessionFrame{
				Payload: &pb.SessionFrame_StartCommand{
					StartCommand: &pb.StartCommand{
						Cols:                      80,
						Rows:                      24,
						HostNonce:                 hostNonce,
						AppNonce:                  appNonce,
						SupportsLoopbackListeners: true,
					},
				},
			}); err != nil {
				testErrCh <- err
				return
			}

			var termBuf strings.Builder
			sentFirstCB := false
			sentClose := false
			sentTakeoverCB := false
			sawRevoked := false
			for {
				sockFrame, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					testErrCh <- err
					return
				}
				wf := sockFrame.GetWireFrame()
				if wf == nil {
					continue
				}
				sf, err := appCipher.Open(wf)
				if err != nil {
					testErrCh <- err
					return
				}
				switch p := sf.Payload.(type) {
				case *pb.SessionFrame_LoopbackListeners:
					if len(p.LoopbackListeners.Targets) == 1 && childPort == 0 {
						childPort = p.LoopbackListeners.Targets[0].Port
					} else if len(p.LoopbackListeners.Targets) == 0 && sentTakeoverCB {
						sawRevoked = true
					}
				case *pb.SessionFrame_CapturedUrl:
					if !sentFirstCB && childPort != 0 {
						sentFirstCB = true
						_ = sendApp(&pb.SessionFrame{
							Payload: &pb.SessionFrame_LoopbackHttpRequest{
								LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
									CorrelationId: "cb-child",
									Port:          childPort,
									Method:        "GET",
									PathAndQuery:  "/callback?code=child",
									HostHeader:    fmt.Sprintf("127.0.0.1:%d", childPort),
								},
							},
						})
					}
				case *pb.SessionFrame_TerminalOutput:
					termBuf.Write(p.TerminalOutput.Data)
					if sentClose && !sentTakeoverCB && strings.Contains(termBuf.String(), "closed") {
						// Bind an unrelated listener in this test process on the exact same port.
						addr := fmt.Sprintf("127.0.0.1:%d", childPort)
						var bindErr error
						for range 20 {
							unrelatedLn, bindErr = net.Listen("tcp", addr)
							if bindErr == nil {
								break
							}
							time.Sleep(15 * time.Millisecond)
						}
						if bindErr != nil {
							testErrCh <- fmt.Errorf("bind unrelated listener on %s: %w", addr, bindErr)
							return
						}
						unrelatedSrv = &http.Server{
							Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
								unrelatedHits.Add(1)
								w.WriteHeader(http.StatusOK)
								_, _ = io.WriteString(w, "UNRELATED_HIJACK")
							}),
						}
						go func() { _ = unrelatedSrv.Serve(unrelatedLn) }()
						sentTakeoverCB = true
						_ = sendApp(&pb.SessionFrame{
							Payload: &pb.SessionFrame_LoopbackHttpRequest{
								LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
									CorrelationId: "cb-takeover",
									Port:          childPort,
									Method:        "GET",
									PathAndQuery:  "/callback?code=hijack",
									HostHeader:    fmt.Sprintf("127.0.0.1:%d", childPort),
								},
							},
						})
					}
				case *pb.SessionFrame_LoopbackHttpResponse:
					switch p.LoopbackHttpResponse.CorrelationId {
					case "cb-child":
						if p.LoopbackHttpResponse.StatusCode != 200 || string(p.LoopbackHttpResponse.Body) != "CHILD_OK" {
							testErrCh <- fmt.Errorf("unexpected child callback response: status=%d body=%q err=%q",
								p.LoopbackHttpResponse.StatusCode, string(p.LoopbackHttpResponse.Body), p.LoopbackHttpResponse.ErrorMessage)
							return
						}
						sentClose = true
						_ = sendApp(&pb.SessionFrame{
							Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("close\n")}},
						})
					case "cb-takeover":
						if strings.TrimSpace(p.LoopbackHttpResponse.ErrorMessage) == "" || p.LoopbackHttpResponse.StatusCode != 0 {
							testErrCh <- fmt.Errorf("expected takeover callback to be rejected, got status=%d body=%q err=%q",
								p.LoopbackHttpResponse.StatusCode, string(p.LoopbackHttpResponse.Body), p.LoopbackHttpResponse.ErrorMessage)
							return
						}
						_ = sendApp(&pb.SessionFrame{
							Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("exit\n")}},
						})
					}
				case *pb.SessionFrame_CommandExited:
					if !sawRevoked {
						testErrCh <- errors.New("expected empty LoopbackListeners revocation frame after port takeover")
						return
					}
					close(takeoverDone)
					return
				}
			}
		}))
		defer srv.Close()

		client, err := NewClient(srv.URL, "tok")
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs, err := dialAndJoinHostSession(ctx, client, reqID, 1)
		if err != nil {
			t.Fatalf("dialAndJoinHostSession: %v", err)
		}
		defer hs.closeNormal()

		var highest uint32
		var nextGen atomic.Uint64
		nextGen.Store(1)
		_, _, _ = serveHostConnection(
			ctx, hs, &nextGen, nil, hostKey, reqID,
			[]string{exe, "-test.run=^TestLoopbackDiscoveryHelperProcess$"},
			&highest, 0, 0,
		)

		select {
		case err := <-testErrCh:
			t.Fatal(err)
		case <-takeoverDone:
		case <-ctx.Done():
			t.Fatal("timed out waiting for port takeover verification test")
		}
		if hits := unrelatedHits.Load(); hits != 0 {
			t.Fatalf("unrelated listener received %d callback(s), want 0", hits)
		}
	})
}

func acceptTestHostSession(t *testing.T, w http.ResponseWriter, r *http.Request, wantReqID string) (*websocket.Conn, []byte) {
	t.Helper()
	if r.URL.Query().Get("role") != "host" || r.URL.Query().Get("request_id") != wantReqID {
		http.Error(w, "bad host ws query", http.StatusBadRequest)
		return nil, nil
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return nil, nil
	}
	conn.SetReadLimit(protocol.MaxWebSocketFrameBytes)
	msgType, raw, err := conn.Read(r.Context())
	if err != nil || msgType != websocket.MessageText {
		_ = conn.CloseNow()
		return nil, nil
	}
	frame, err := protocol.DecodeRelaySocketFrame(raw)
	if err != nil || frame.GetHostSessionJoin() == nil || len(frame.GetHostSessionJoin().HostNonce) != protocol.SessionNonceSize {
		_ = conn.CloseNow()
		return nil, nil
	}
	if err := writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_HostSessionJoined{HostSessionJoined: &pb.HostSessionJoined{}},
	}); err != nil {
		_ = conn.CloseNow()
		return nil, nil
	}
	return conn, frame.GetHostSessionJoin().HostNonce
}

func readTestRelaySocketFrame(ctx context.Context, conn *websocket.Conn) (*pb.RelaySocketFrame, error) {
	msgType, raw, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if msgType != websocket.MessageText {
		return nil, fmt.Errorf("expected text frame, got %v", msgType)
	}
	return protocol.DecodeRelaySocketFrame(raw)
}

func TestDialAndJoinHostSessionEarlyBufferLimit(t *testing.T) {
	const reqID = "req_0000000000000000000000000000002c"
	nonce := bytes.Repeat([]byte{0x11}, protocol.SessionNonceSize)
	appFrame := func(seq uint64, payloadBytes int) *pb.RelaySocketFrame {
		return &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_WireFrame{
				WireFrame: &pb.WireFrame{
					RequestId: reqID,
					Attempt:   1,
					Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
					HostNonce: nonce,
					AppNonce:  nonce,
					Envelope: &pb.EncryptedEnvelope{
						Version:    1,
						Seq:        seq,
						Ciphertext: bytes.Repeat([]byte{0xaa}, payloadBytes),
					},
				},
			},
		}
	}
	abortFrame := func(attempt uint32) *pb.RelaySocketFrame {
		return &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_SocketClosed{
				SocketClosed: &pb.SocketClosed{
					Reason:  pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED,
					Attempt: attempt,
					Detail:  "aborted",
				},
			},
		}
	}

	for _, tc := range []struct {
		name   string
		frames func() []*pb.RelaySocketFrame
	}{
		{
			name: "item_limit_shared_across_app_and_abort_frames",
			frames: func() []*pb.RelaySocketFrame {
				frames := make([]*pb.RelaySocketFrame, 0, hostWSEarlyMaxItems+1)
				for i := range hostWSEarlyMaxItems {
					if i%2 == 0 {
						frames = append(frames, appFrame(uint64(i+1), protocol.AESGCMTagSize+1))
					} else {
						frames = append(frames, abortFrame(uint32(i+1)))
					}
				}
				frames = append(frames, abortFrame(hostWSEarlyMaxItems+1))
				return frames
			},
		},
		{
			name: "byte_limit_with_large_app_frames",
			frames: func() []*pb.RelaySocketFrame {
				// ~20 KiB ciphertext encodes to ~27 KiB base64 text (< 32 KiB single-frame cap);
				// 10 frames exceed hostWSEarlyMaxBytes (256 KiB) well under hostWSEarlyMaxItems.
				frames := make([]*pb.RelaySocketFrame, 0, 12)
				for i := range 12 {
					frames = append(frames, appFrame(uint64(i+1), 20*1024))
				}
				return frames
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peerClosed := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				defer conn.CloseNow()
				if _, err := readTestRelaySocketFrame(r.Context(), conn); err != nil {
					return
				}
				for _, frame := range tc.frames() {
					if err := writeSocketFrame(r.Context(), conn, frame); err != nil {
						break
					}
				}
				if _, _, err := conn.Read(r.Context()); err != nil {
					close(peerClosed)
				}
			}))
			defer srv.Close()

			client, err := NewClient(srv.URL, "host-tok")
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			hs, err := dialAndJoinHostSession(ctx, client, reqID, 1)
			if hs != nil {
				hs.closeNormal()
			}
			if !errors.Is(err, errPreJoinBufferExceeded) {
				t.Fatalf("expected errPreJoinBufferExceeded, got hs=%v err=%v", hs, err)
			}
			if got := safeHelperErrorCode(err); got != "pre_join_buffer_exceeded" {
				t.Fatalf("safeHelperErrorCode = %q, want pre_join_buffer_exceeded", got)
			}
			select {
			case <-peerClosed:
			case <-ctx.Done():
				t.Fatal("expected dialAndJoinHostSession to close connection on overflow")
			}
		})
	}
}

func TestRunHelperRejectsAttemptReplayAcrossReconnects(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	const (
		reqID  = "req_00000000000000000000000000000020"
		hostID = "host-replay"
		token  = "host-tok"
	)
	hostKey := bytes.Repeat([]byte{0x42}, e2ee.KeySize)
	runLogPath := filepath.Join(t.TempDir(), "runs.log")
	payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   []string{"/bin/sh", "-c", fmt.Sprintf("echo run >> %q; if [ $(wc -l < %q) -eq 1 ]; then exit 1; fi; exit 0", runLogPath, runLogPath)},
		Reason:    "test attempt replay",
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "dev",
	})
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}

	var mu sync.Mutex
	state := pb.RequestState_REQUEST_STATE_PENDING
	var wsConns atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/requests/"+reqID {
			mu.Lock()
			st := state
			mu.Unlock()
			rec := validTestRecord(reqID, st)
			rec.HostId = hostID
			rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
			rec.Payload = payload
			raw, _ := proto.Marshal(rec)
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()
			appNonce := make([]byte, protocol.SessionNonceSize)
			if _, err := rand.Read(appNonce); err != nil {
				t.Fatalf("rand appNonce: %v", err)
			}
			connNum := wsConns.Add(1)

			if connNum == 1 {
				// Attempt 1: fails with exit code 1, then relay closes WS to force reconnect.
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				wf1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf1}})

				for {
					f, err := readTestRelaySocketFrame(r.Context(), conn)
					if err != nil {
						return
					}
					if wf := f.GetWireFrame(); wf != nil && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_FAILED {
						_ = conn.Close(websocket.StatusNormalClosure, "retry")
						return
					}
				}
			}

			// Connection 2: first replay attempt 1 (must be ignored!), then send attempt 2.
			replayCipher, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wfReplay, _ := replayCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wfReplay}})

			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wf2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf2}})

			for {
				f, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					return
				}
				wf := f.GetWireFrame()
				if wf == nil {
					continue
				}
				if wf.Attempt == 1 {
					t.Errorf("helper executed replayed attempt 1 across reconnect!")
				}
				if wf.Attempt == 2 && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
					mu.Lock()
					state = pb.RequestState_REQUEST_STATE_COMPLETED
					mu.Unlock()
					_ = conn.Close(websocket.StatusNormalClosure, "completed")
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := &HostConfig{
		RelayURL:      srv.URL,
		HostID:        hostID,
		HostName:      "dev",
		HostKeyBase64: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=",
		HostToken:     token,
		UserID:        "user-test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := RunHelper(ctx, cfg, reqID); err != nil {
		t.Fatalf("RunHelper: %v", err)
	}

	runsData, err := os.ReadFile(runLogPath)
	if err != nil {
		t.Fatalf("read runs.log: %v", err)
	}
	if lines := strings.Count(string(runsData), "run"); lines != 2 {
		t.Fatalf("expected exactly 2 command runs (attempt 1 and 2, no replay), got %d (%q)", lines, string(runsData))
	}

	// Verify helper.log was created with 0600 permissions for the rejected replay/abort events.
	helperLogPath := filepath.Join(cfgDir, "helper.log")
	info, err := os.Stat(helperLogPath)
	if err != nil {
		t.Fatalf("stat helper.log: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected helper.log permissions 0600, got %o", info.Mode().Perm())
	}
	logContent, _ := os.ReadFile(helperLogPath)
	if !strings.Contains(string(logContent), "attempt_replay_rejected") {
		t.Fatalf("expected attempt_replay_rejected in helper.log, got:\n%s", string(logContent))
	}
}

func TestRunHelperDoesNotExitWhenCompletedDeliveryFails(t *testing.T) {
	origTimeout := completedConfirmTimeout
	completedConfirmTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		completedConfirmTimeout = origTimeout
	})

	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	const (
		reqID  = "req_00000000000000000000000000000021"
		hostID = "host-confirm"
		token  = "host-tok"
	)
	hostKey := bytes.Repeat([]byte{0x42}, e2ee.KeySize)
	payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   []string{"/bin/sh", "-c", "exit 0"},
		Reason:    "test completed confirmation",
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "dev",
	})
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}

	var mu sync.Mutex
	state := pb.RequestState_REQUEST_STATE_PENDING
	var wsConns atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/requests/"+reqID {
			mu.Lock()
			st := state
			mu.Unlock()
			rec := validTestRecord(reqID, st)
			rec.HostId = hostID
			rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
			rec.Payload = payload
			raw, _ := proto.Marshal(rec)
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()
			appNonce := make([]byte, protocol.SessionNonceSize)
			if _, err := rand.Read(appNonce); err != nil {
				t.Fatalf("rand appNonce: %v", err)
			}
			connNum := wsConns.Add(1)

			if connNum == 1 {
				// Attempt 1: command exits 0, but relay drops / fails to persist COMPLETED state!
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				wf1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf1}})

				for {
					f, err := readTestRelaySocketFrame(r.Context(), conn)
					if err != nil {
						return
					}
					if wf := f.GetWireFrame(); wf != nil && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
						_ = conn.Close(websocket.StatusInternalError, "dropped")
						return
					}
				}
			}

			// Attempt 2: relay confirms COMPLETED after receiving CommandExited(0).
			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wf2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf2}})

			for {
				f, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					return
				}
				if wf := f.GetWireFrame(); wf != nil && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
					mu.Lock()
					state = pb.RequestState_REQUEST_STATE_COMPLETED
					mu.Unlock()
					_ = conn.Close(websocket.StatusNormalClosure, "completed")
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := &HostConfig{
		RelayURL:      srv.URL,
		HostID:        hostID,
		HostName:      "dev",
		HostKeyBase64: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=",
		HostToken:     token,
		UserID:        "user-test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := RunHelper(ctx, cfg, reqID); err != nil {
		t.Fatalf("RunHelper: %v", err)
	}
	if wsConns.Load() < 2 {
		t.Fatalf("expected RunHelper to stay alive and reconnect after unconfirmed completion, got %d connections", wsConns.Load())
	}
}

func TestResolveWebSocketBaseURLAndDialValidation(t *testing.T) {
	t.Setenv(EnvWSURL, "")
	for _, tc := range []struct {
		httpURL string
		want    string
	}{
		{DefaultRelayURL, DefaultWSURL},
		{"https://api.agent-access.dev/", DefaultWSURL},
		{"http://127.0.0.1:8080", "ws://127.0.0.1:8080"},
		{"http://localhost:9000/", "ws://localhost:9000"},
		{"https://relay.example.com", "wss://relay.example.com"},
	} {
		got, err := ResolveWebSocketBaseURL(tc.httpURL)
		if err != nil || got != tc.want {
			t.Fatalf("ResolveWebSocketBaseURL(%q) = (%q, %v), want %q", tc.httpURL, got, err, tc.want)
		}
	}

	t.Setenv(EnvWSURL, "wss://custom-ws.example.com/")
	if got, err := ResolveWebSocketBaseURL(DefaultRelayURL); err != nil || got != "wss://custom-ws.example.com" {
		t.Fatalf("override ResolveWebSocketBaseURL = (%q, %v)", got, err)
	}
	t.Setenv(EnvWSURL, "ws://insecure.example.com")
	if _, err := ResolveWebSocketBaseURL(DefaultRelayURL); err == nil {
		t.Fatal("expected non-loopback ws:// override to be rejected")
	}
	t.Setenv(EnvWSURL, "")

	c, err := NewClient("https://api.agent-access.dev", "tok")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.DialHostSession(context.Background(), "req-bad"); err == nil {
		t.Fatal("expected DialHostSession to reject invalid request_id")
	}
}

func TestRunHelperSecondHelperRejectsReplayedStartCommandAndAcceptsFreshNonce(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	const (
		reqID  = "req_00000000000000000000000000000022"
		hostID = "host-second-helper"
		token  = "host-tok"
	)
	hostKey := bytes.Repeat([]byte{0x42}, e2ee.KeySize)
	runLogPath := filepath.Join(t.TempDir(), "runs.log")
	payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   []string{"/bin/sh", "-c", fmt.Sprintf("echo run >> %q; if [ $(wc -l < %q) -eq 1 ]; then exit 1; fi; exit 0", runLogPath, runLogPath)},
		Reason:    "test second helper host_nonce",
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "dev",
	})
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}

	var (
		mu             sync.Mutex
		state          = pb.RequestState_REQUEST_STATE_PENDING
		firstHostNonce []byte
		firstWF        *pb.WireFrame
		wsConns        atomic.Int32
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/requests/"+reqID {
			mu.Lock()
			st := state
			mu.Unlock()
			rec := validTestRecord(reqID, st)
			rec.HostId = hostID
			rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
			rec.Payload = payload
			raw, _ := proto.Marshal(rec)
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()
			appNonce := make([]byte, protocol.SessionNonceSize)
			if _, err := rand.Read(appNonce); err != nil {
				t.Fatalf("rand appNonce: %v", err)
			}
			connNum := wsConns.Add(1)

			if connNum == 1 {
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				wf1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)

				mu.Lock()
				firstHostNonce = append([]byte(nil), hostNonce...)
				firstWF = proto.Clone(wf1).(*pb.WireFrame)
				mu.Unlock()

				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf1}})
				for {
					f, err := readTestRelaySocketFrame(r.Context(), conn)
					if err != nil {
						return
					}
					if wf := f.GetWireFrame(); wf != nil && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_FAILED {
						_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{
							Kind: &pb.RelaySocketFrame_SocketClosed{
								SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, Detail: "replaced by second helper"},
							},
						})
						_ = conn.Close(websocket.StatusNormalClosure, "replaced")
						return
					}
				}
			}

			// Second helper connection: must generate a fresh, distinct host_nonce.
			mu.Lock()
			prevHostNonce := append([]byte(nil), firstHostNonce...)
			replayWF := proto.Clone(firstWF).(*pb.WireFrame)
			tamperedWF := proto.Clone(firstWF).(*pb.WireFrame)
			mu.Unlock()
			if bytes.Equal(hostNonce, prevHostNonce) {
				t.Errorf("expected second helper to generate a distinct host_nonce")
			}

			// (a1) Replay the exact StartCommand WireFrame from the first helper.
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: replayWF}})

			// (a2) Also test rewriting plaintext WireFrame.HostNonce to hostNonce while keeping ciphertext bound to prevHostNonce.
			tamperedWF.HostNonce = append([]byte(nil), hostNonce...)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: tamperedWF}})

			time.Sleep(200 * time.Millisecond)
			if runsData, err := os.ReadFile(runLogPath); err == nil {
				if lines := strings.Count(string(runsData), "run"); lines != 1 {
					t.Errorf("second helper executed replayed StartCommand! runs=%d", lines)
				}
			}

			// (b) Send a fresh StartCommand authenticated to the second helper's host_nonce.
			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wf2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf2}})

			for {
				f, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					return
				}
				if wf := f.GetWireFrame(); wf != nil && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
					mu.Lock()
					state = pb.RequestState_REQUEST_STATE_COMPLETED
					mu.Unlock()
					_ = conn.Close(websocket.StatusNormalClosure, "completed")
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := &HostConfig{
		RelayURL:      srv.URL,
		HostID:        hostID,
		HostName:      "dev",
		HostKeyBase64: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=",
		HostToken:     token,
		UserID:        "user-test",
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel1()
	if err := RunHelper(ctx1, cfg, reqID); err != nil {
		t.Fatalf("first RunHelper: %v", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	if err := RunHelper(ctx2, cfg, reqID); err != nil {
		t.Fatalf("second RunHelper: %v", err)
	}

	runsData, err := os.ReadFile(runLogPath)
	if err != nil {
		t.Fatalf("read runs.log: %v", err)
	}
	if lines := strings.Count(string(runsData), "run"); lines != 2 {
		t.Fatalf("expected exactly 2 command runs (first helper + fresh second helper), got %d (%q)", lines, string(runsData))
	}

	logContent, err := os.ReadFile(filepath.Join(cfgDir, "helper.log"))
	if err != nil {
		t.Fatalf("read helper.log: %v", err)
	}
	if !strings.Contains(string(logContent), "session_nonce_mismatch") {
		t.Fatalf("expected session_nonce_mismatch in helper.log, got:\n%s", string(logContent))
	}
	if !strings.Contains(string(logContent), "decrypt_start_frame_failed") {
		t.Fatalf("expected decrypt_start_frame_failed in helper.log, got:\n%s", string(logContent))
	}
}

func TestURLScannerOSC8WrappedURLsAndSplitEscapes(t *testing.T) {
	sc := NewURLScanner()
	sc.SetCols(80)

	// 1. OSC-8 hyperlink with hidden URI (different visible label), split across chunks.
	got1 := sc.Feed([]byte("Sign in: \x1b]8;;https://claude.ai/oauth/authorize?z=secret"))
	if len(got1) != 0 {
		t.Fatalf("expected incomplete OSC-8 sequence to be buffered, got %v", got1)
	}
	got2 := sc.Feed([]byte("123&scope=openid\x07Click here\x1b]8;;\x07\r\n"))
	if len(got2) != 1 || got2[0] != "https://claude.ai/oauth/authorize?z=secret123&scope=openid" {
		t.Fatalf("expected OSC-8 URI extracted, got %v", got2)
	}

	// 2. 80-column hard-wrapped 3-line OAuth URL with 2-space indent reassembles cleanly.
	fullURL := "https://auth.example.com/oauth2/authorize?client_id=test-client-id-1234567890&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcallback&state=abcdef0123456789abcdef0123456789&code_challenge=xyz123"
	// Wrap across 80-col lines with 2-space indent (78 URL chars on lines 1 and 2, remainder on line 3).
	line1 := "  " + fullURL[:78] + "\r\n"
	line2 := "  " + fullURL[78:156] + "\r\n"
	line3 := "  " + fullURL[156:] + "\r\n"
	if got := sc.Feed([]byte(line1 + line2)); len(got) != 0 || !sc.HasPendingWrap() {
		t.Fatalf("expected wrapped URL held across 80-col margin, got=%v pending=%v", got, sc.HasPendingWrap())
	}
	gotWrapped := sc.Feed([]byte(line3))
	if len(gotWrapped) != 1 || gotWrapped[0] != fullURL {
		t.Fatalf("expected reassembled wrapped URL %q, got %v", fullURL, gotWrapped)
	}
	if sc.HasPendingWrap() {
		t.Fatal("expected pending wrap cleared after short final line")
	}

	// 3. Short URL followed immediately by prose (muse login layout) must NOT join next line.
	museChunk := "Open this page to sign in:\r\n  https://auth.meta.com/oauth/device/?code=ABCD-EFGH\r\nconfirm this code matches:\r\n  ABCD-EFGH\r\n"
	gotMuse := sc.Feed([]byte(museChunk))
	if len(gotMuse) != 1 || gotMuse[0] != "https://auth.meta.com/oauth/device/?code=ABCD-EFGH" {
		t.Fatalf("expected muse short URL uncorrupted, got %v", gotMuse)
	}

	// 4. Split CSI + 2-byte ESC sequences (\x1b7 / \x1b8) stripped without leaking garbage into URL.
	if got := sc.Feed([]byte("\x1b7\x1b[38;2;92;")); len(got) != 0 {
		t.Fatalf("expected incomplete CSI buffered, got %v", got)
	}
	gotSplit := sc.Feed([]byte("217;230mhttps://example.org/ok\x1b[0m\x1b8\r\n"))
	if len(gotSplit) != 1 || gotSplit[0] != "https://example.org/ok" {
		t.Fatalf("expected clean URL after split CSI and 2-byte ESC, got %v", gotSplit)
	}
}

func TestRunAttemptAnswersPTYQueriesAndCleansUpGrandchildProcessGroup(t *testing.T) {
	t.Run("answers_termenv_and_survey_dsr_queries", func(t *testing.T) {
		// Reproduces gh auth login (termenv + survey) sending OSC 11 + DSR \x1b[6n
		// and bottom-right size probe \x1b7\x1b[999;999f\x1b[6n on /dev/tty.
		script := `
stty -echo raw 2>/dev/null || true
printf '\033]11;?\033\\\033[6n'
r1=""
while IFS= read -r -n1 ch; do
  r1="$r1$ch"
  [ "$ch" = "R" ] && break
done
printf '\0337\033[999;999f\033[6n'
r2=""
while IFS= read -r -n1 ch; do
  r2="$r2$ch"
  [ "$ch" = "R" ] && break
done
stty sane 2>/dev/null || true
printf 'R1=%s R2=%s\n' "${r1#*[}" "${r2#*[}"
read -r answer
printf 'ANS=%s https://github.com/login/device\n' "$answer"
`
		hostKey := bytes.Repeat([]byte{0x51}, e2ee.KeySize)
		const reqID = "req_00000000000000000000000000000023"
		const hostID = "host-pty-dsr"
		payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
			Command:   []string{"/bin/bash", "-c", script},
			Reason:    "verify PTY DSR query responder",
			Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
			Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
			HostName:  "dev",
		})
		if err != nil {
			t.Fatalf("SealRequestPayload: %v", err)
		}

		var stateMu sync.Mutex
		state := pb.RequestState_REQUEST_STATE_PENDING
		var outputBuf bytes.Buffer
		var capturedURLs []string
		var exitCode atomic.Int32
		exitCode.Store(-1)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/requests/"+reqID {
				stateMu.Lock()
				st := state
				stateMu.Unlock()
				rec := validTestRecord(reqID, st)
				rec.HostId = hostID
				rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
				rec.Payload = payload
				raw, _ := proto.Marshal(rec)
				w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
				_, _ = w.Write(raw)
				return
			}
			if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
				conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
				if conn == nil {
					return
				}
				defer conn.CloseNow()
				appNonce := make([]byte, protocol.SessionNonceSize)
				_, _ = rand.Read(appNonce)

				appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				if err != nil {
					t.Errorf("NewSessionCipher: %v", err)
					return
				}
				startWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: startWF}})

				sentStdin := false
				for {
					f, err := readTestRelaySocketFrame(r.Context(), conn)
					if err != nil {
						return
					}
					wf := f.GetWireFrame()
					if wf == nil {
						continue
					}
					frame, err := appCipher.Open(wf)
					if err != nil {
						t.Errorf("appCipher.Open: %v", err)
						return
					}
					switch p := frame.Payload.(type) {
					case *pb.SessionFrame_TerminalOutput:
						outputBuf.Write(p.TerminalOutput.Data)
						if !sentStdin && strings.Contains(outputBuf.String(), "R2=24;80R") {
							sentStdin = true
							stdinWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("Y\n")}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
							_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: stdinWF}})
						}
					case *pb.SessionFrame_CapturedUrl:
						capturedURLs = append(capturedURLs, p.CapturedUrl.Url)
					case *pb.SessionFrame_CommandExited:
						exitCode.Store(p.CommandExited.ExitCode)
						stateMu.Lock()
						state = pb.RequestState_REQUEST_STATE_COMPLETED
						stateMu.Unlock()
						_ = conn.Close(websocket.StatusNormalClosure, "completed")
						return
					}
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		cfgDir := t.TempDir()
		t.Setenv(EnvConfigDir, cfgDir)
		cfg := &HostConfig{
			RelayURL:      srv.URL,
			HostID:        hostID,
			HostName:      "dev",
			HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
			HostToken:     "host-tok",
			UserID:        "user-test",
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := RunHelper(ctx, cfg, reqID); err != nil {
			t.Fatalf("RunHelper: %v", err)
		}
		out := outputBuf.String()
		if exitCode.Load() != 0 {
			t.Fatalf("expected exit 0, got %d (output=%q)", exitCode.Load(), out)
		}
		if !strings.Contains(out, "R1=1;1R R2=24;80R") || !strings.Contains(out, "ANS=Y") {
			t.Fatalf("expected DSR responses and stdin delivery, got output=%q", out)
		}
		if len(capturedURLs) != 1 || capturedURLs[0] != "https://github.com/login/device" {
			t.Fatalf("expected captured device URL, got %v", capturedURLs)
		}
	})

	t.Run("abort_kills_sigterm_ignoring_parent_and_grandchild", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
		script := fmt.Sprintf(`
trap '' TERM
sleep 60 &
echo $! > %q
echo READY
sleep 60
`, pidFile)

		hostKey := bytes.Repeat([]byte{0x52}, e2ee.KeySize)
		const reqID = "req_00000000000000000000000000000024"
		const hostID = "host-pty-pgid"
		payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
			Command:   []string{"/bin/sh", "-c", script},
			Reason:    "verify process group cleanup on abort",
			Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
			Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
			HostName:  "dev",
		})
		if err != nil {
			t.Fatalf("SealRequestPayload: %v", err)
		}

		var stateMu sync.Mutex
		state := pb.RequestState_REQUEST_STATE_PENDING

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/requests/"+reqID {
				stateMu.Lock()
				st := state
				stateMu.Unlock()
				rec := validTestRecord(reqID, st)
				rec.HostId = hostID
				rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
				rec.Payload = payload
				raw, _ := proto.Marshal(rec)
				w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
				_, _ = w.Write(raw)
				return
			}
			if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
				conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
				if conn == nil {
					return
				}
				defer conn.CloseNow()
				appNonce := make([]byte, protocol.SessionNonceSize)
				_, _ = rand.Read(appNonce)

				appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				if err != nil {
					t.Errorf("NewSessionCipher: %v", err)
					return
				}
				startWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: startWF}})

				aborted := false
				for {
					f, err := readTestRelaySocketFrame(r.Context(), conn)
					if err != nil {
						return
					}
					wf := f.GetWireFrame()
					if wf == nil {
						continue
					}
					frame, err := appCipher.Open(wf)
					if err != nil {
						t.Errorf("appCipher.Open: %v", err)
						return
					}
					switch p := frame.Payload.(type) {
					case *pb.SessionFrame_TerminalOutput:
						if !aborted && strings.Contains(string(p.TerminalOutput.Data), "READY") {
							aborted = true
							abortWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_AbortAttempt{AbortAttempt: &pb.AbortAttempt{Reason: "test abort"}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
							_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: abortWF}})
						}
					case *pb.SessionFrame_CommandExited:
						stateMu.Lock()
						state = pb.RequestState_REQUEST_STATE_CANCELLED
						stateMu.Unlock()
						_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{
							Kind: &pb.RelaySocketFrame_SocketClosed{
								SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, Detail: "cancelled"},
							},
						})
						_ = conn.Close(websocket.StatusNormalClosure, "cancelled")
						return
					}
				}
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		cfgDir := t.TempDir()
		t.Setenv(EnvConfigDir, cfgDir)
		cfg := &HostConfig{
			RelayURL:      srv.URL,
			HostID:        hostID,
			HostName:      "dev",
			HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
			HostToken:     "host-tok",
			UserID:        "user-test",
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := RunHelper(ctx, cfg, reqID); err != nil {
			t.Fatalf("RunHelper: %v", err)
		}

		rawPID, err := os.ReadFile(pidFile)
		if err != nil {
			t.Fatalf("read grandchild pid: %v", err)
		}
		gcPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
		if err != nil || gcPID <= 0 {
			t.Fatalf("invalid grandchild pid %q: %v", string(rawPID), err)
		}
		// Grandchild in the child process group MUST be dead after abort completes.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(gcPID, 0); errors.Is(err, syscall.ESRCH) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = syscall.Kill(gcPID, syscall.SIGKILL)
		t.Fatalf("grandchild pid %d survived AbortAttempt process group cleanup", gcPID)
	})
}

func TestReplayLoopbackStripsHopByHopHeaders(t *testing.T) {
	// Use a raw TCP listener so the server emits a literal Connection header
	// nominating X-Resp-Hop (Go's net/http server rewrites Connection on
	// DisableKeepAlives requests before writing to the wire).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	rawReqCh := make(chan string, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		rawReqCh <- string(buf[:n])
		_, _ = conn.Write([]byte(
			"HTTP/1.1 302 Found\r\n" +
				"Connection: Keep-Alive, X-Resp-Hop\r\n" +
				"Keep-Alive: timeout=5\r\n" +
				"X-Resp-Hop: drop-me\r\n" +
				"Location: https://auth.example.com/done\r\n" +
				"Content-Length: 8\r\n\r\nredirect",
		))
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	resp := ReplayLoopbackHTTP(context.Background(), &pb.LoopbackHTTPRequest{
		CorrelationId: "c-hop",
		Port:          uint32(port),
		Method:        "GET",
		PathAndQuery:  "/callback?code=1",
		HostHeader:    fmt.Sprintf("127.0.0.1:%d", port),
		Headers: []*pb.HTTPHeader{
			{Name: "Connection", Value: "X-Custom-Hop, Keep-Alive"},
			{Name: "X-Custom-Hop", Value: "should-strip"},
			{Name: "Proxy-Connection", Value: "keep-alive"},
			{Name: "X-Keep", Value: "preserved"},
		},
	})
	if resp.ErrorMessage != "" || resp.StatusCode != http.StatusFound {
		t.Fatalf("unexpected response: %+v", resp)
	}
	rawReq := <-rawReqCh
	if strings.Contains(strings.ToLower(rawReq), "x-custom-hop") || strings.Contains(strings.ToLower(rawReq), "proxy-connection") {
		t.Fatalf("expected hop-by-hop request headers stripped, got raw request:\n%s", rawReq)
	}
	if !strings.Contains(rawReq, "X-Keep: preserved") {
		t.Fatalf("expected normal request header preserved, got raw request:\n%s", rawReq)
	}
	var gotLocation bool
	for _, h := range resp.Headers {
		lower := strings.ToLower(h.Name)
		if lower == "connection" || lower == "keep-alive" || lower == "x-resp-hop" {
			t.Fatalf("expected hop-by-hop response header %q stripped, got %+v", h.Name, resp.Headers)
		}
		if lower == "location" && h.Value == "https://auth.example.com/done" {
			gotLocation = true
		}
	}
	if !gotLocation {
		t.Fatalf("expected Location response header preserved, got %+v", resp.Headers)
	}
}

func TestWaitCommandHandlesExpiredError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		raw, _ := proto.Marshal(&pb.ErrorResponse{
			Code:    pb.ErrorCode_ERROR_CODE_EXPIRED,
			Message: "request expired",
		})
		w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)
	if err := SaveConfig(&HostConfig{
		RelayURL:      srv.URL,
		HostID:        "host-1",
		HostName:      "dev",
		HostKeyBase64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, e2ee.KeySize)),
		HostToken:     "tok",
		UserID:        "user-1",
	}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"wait", "req_00000000000000000000000000000025"}, &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "expired" {
		t.Fatalf("expected exit=0 stdout=expired, got exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIVersionFlag(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-v"} {
		var out, errBuf bytes.Buffer
		code := Run(context.Background(), []string{arg}, &out, &errBuf)
		if code != 0 || strings.TrimSpace(out.String()) != Version || errBuf.Len() != 0 {
			t.Fatalf("arg %q: expected exit=0 stdout=%q stderr='', got exit=%d stdout=%q stderr=%q", arg, Version, code, out.String(), errBuf.String())
		}
	}
}

func TestSafeHelperErrorCodeClassifiesErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"socket_closed_aborted", &socketClosedError{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED}, "socket_closed_attempt_aborted"},
		{"socket_closed_terminal", &socketClosedError{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL}, "socket_closed_request_terminal"},
		{"ws_close", websocket.CloseError{Code: websocket.StatusGoingAway, Reason: "bye"}, "ws_close_1001"},
		{"eof", io.EOF, "eof"},
		{"unexpected_eof", io.ErrUnexpectedEOF, "unexpected_eof"},
		{"conn_reset", syscall.ECONNRESET, "conn_reset"},
		{"conn_refused", syscall.ECONNREFUSED, "conn_refused"},
		{"broken_pipe", syscall.EPIPE, "broken_pipe"},
		{"dns", &net.DNSError{Err: "no such host", Name: "example.invalid"}, "dns_error"},
		{"deadline", context.DeadlineExceeded, "context_deadline_exceeded"},
	}
	for _, tc := range cases {
		if got := safeHelperErrorCode(tc.err); got != tc.want {
			t.Errorf("%s: safeHelperErrorCode=%q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestLogHelperEventFieldsRotatesAndPreservesPermissions(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	origMax := helperLogMaxBytes
	helperLogMaxBytes = 256
	defer func() { helperLogMaxBytes = origMax }()

	for i := 0; i < 10; i++ {
		logHelperEventFields("req-rot", "attempt_started", nil, fmt.Sprintf("attempt=%d", i+1), "cols=120", "rows=40")
	}

	logPath := filepath.Join(cfgDir, "helper.log")
	rotatedPath := filepath.Join(cfgDir, "helper.log.1")
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat helper.log: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected helper.log mode 0600, got %o", info.Mode().Perm())
	}
	rotInfo, err := os.Stat(rotatedPath)
	if err != nil {
		t.Fatalf("expected rotated helper.log.1 after exceeding max bytes: %v", err)
	}
	if rotInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected helper.log.1 mode 0600, got %o", rotInfo.Mode().Perm())
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read helper.log: %v", err)
	}
	if !strings.Contains(string(raw), "event=attempt_started") || !strings.Contains(string(raw), "cols=120") {
		t.Fatalf("expected structured fields in helper.log, got:\n%s", string(raw))
	}
}

func TestMachineFingerprintParityAndIOPlatformUUIDParsing(t *testing.T) {
	sample := `    |   "IOPlatformUUID" = "11223344-5566-7788-99aa-bbccddeeff00"`
	parsed := parseIOPlatformUUID(sample)
	if parsed != "11223344-5566-7788-99aa-bbccddeeff00" {
		t.Fatalf("parseIOPlatformUUID=%q", parsed)
	}
	fpLower := machineFingerprintForPlatformUUID(parsed)
	fpUpper := machineFingerprintForPlatformUUID("11223344-5566-7788-99AA-BBCCDDEEFF00")
	if fpLower != fpUpper || len(fpLower) != 64 {
		t.Fatalf("expected deterministic 64-hex fingerprint, got lower=%q upper=%q", fpLower, fpUpper)
	}
	// Cross-language SHA-256 vector of "agent-access/v1/machine-id|11223344-5566-7788-99AA-BBCCDDEEFF00"
	const want = "92e8b3c575fe1cff859e21129e6759df102493bf46b9aab1a30badfaa0a71194"
	if fpLower != want {
		t.Fatalf("machineFingerprintForPlatformUUID=%q, want %q", fpLower, want)
	}
	if got := machineFingerprintForPlatformUUID("   "); got != "" {
		t.Fatalf("expected empty fingerprint for blank UUID, got %q", got)
	}
}

func TestResolveHostWSKeepaliveConfigValidation(t *testing.T) {
	t.Setenv(EnvWSKeepaliveInterval, "")
	t.Setenv(EnvWSKeepaliveTimeout, "")
	interval, timeout, err := resolveHostWSKeepaliveConfig()
	if err != nil {
		t.Fatalf("defaults failed: %v", err)
	}
	if interval != hostWSKeepaliveInterval || timeout != hostWSPingTimeout {
		t.Fatalf("got (%v, %v), want (%v, %v)", interval, timeout, hostWSKeepaliveInterval, hostWSPingTimeout)
	}

	t.Setenv(EnvWSKeepaliveInterval, "1s")
	t.Setenv(EnvWSKeepaliveTimeout, "5s")
	interval, timeout, err = resolveHostWSKeepaliveConfig()
	if err != nil || interval != time.Second || timeout != 5*time.Second {
		t.Fatalf("valid overrides failed: interval=%v timeout=%v err=%v", interval, timeout, err)
	}

	for _, tc := range []struct {
		interval string
		timeout  string
	}{
		{interval: "bogus"},
		{interval: "0s"},
		{interval: "-1s"},
		{timeout: "nope"},
		{timeout: "0"},
		{timeout: "-200ms"},
	} {
		t.Setenv(EnvWSKeepaliveInterval, tc.interval)
		t.Setenv(EnvWSKeepaliveTimeout, tc.timeout)
		if _, _, err := resolveHostWSKeepaliveConfig(); err == nil {
			t.Fatalf("expected error for invalid keepalive env %+v", tc)
		}
	}
}

func TestSessionReorderBufferOutOfOrderDuplicatesAndWindow(t *testing.T) {
	buf := NewSessionReorderBuffer()
	now := time.Now()
	mk := func(seq uint64) ReorderEntry {
		return ReorderEntry{WireFrame: &pb.WireFrame{Envelope: &pb.EncryptedEnvelope{Seq: seq}}}
	}

	// Out-of-order seq=3 and seq=2 buffer until seq=1 arrives.
	if ready, err := buf.Push(mk(3), now); err != nil || len(ready) != 0 || !buf.HasGap() {
		t.Fatalf("push 3: ready=%v err=%v gap=%v", ready, err, buf.HasGap())
	}
	// Duplicate seq=3 dropped silently.
	if ready, err := buf.Push(mk(3), now); err != nil || len(ready) != 0 {
		t.Fatalf("dup 3: ready=%v err=%v", ready, err)
	}
	if ready, err := buf.Push(mk(2), now); err != nil || len(ready) != 0 {
		t.Fatalf("push 2: ready=%v err=%v", ready, err)
	}
	ready, err := buf.Push(mk(1), now)
	if err != nil || len(ready) != 3 || ready[0].Seq() != 1 || ready[1].Seq() != 2 || ready[2].Seq() != 3 || buf.HasGap() {
		t.Fatalf("push 1 drain: ready=%v err=%v gap=%v", ready, err, buf.HasGap())
	}
	// Already-delivered seq=2 dropped silently.
	if ready, err := buf.Push(mk(2), now); err != nil || len(ready) != 0 {
		t.Fatalf("stale 2: ready=%v err=%v", ready, err)
	}
	// Exceeding 64-frame window fails explicitly.
	if _, err := buf.Push(mk(4+reorderMaxWindow), now); !errors.Is(err, errReorderWindowExceeded) {
		t.Fatalf("expected errReorderWindowExceeded, got %v", err)
	}
}

func TestRunHelperPreCipherReorderBlobSideChannelAndProactiveReconnect(t *testing.T) {
	origProactive := hostWSProactiveReconnect
	origJitter := hostWSProactiveReconnectJitter
	origCoalesceBytes := ptyCoalesceMaxBytes
	hostWSProactiveReconnect = 120 * time.Millisecond
	hostWSProactiveReconnectJitter = 0
	// Force >20KiB single PTY frame so host exercises S3 blob upload side-channel.
	ptyCoalesceMaxBytes = 24 * 1024
	t.Cleanup(func() {
		hostWSProactiveReconnect = origProactive
		hostWSProactiveReconnectJitter = origJitter
		ptyCoalesceMaxBytes = origCoalesceBytes
	})

	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	const (
		reqID  = "req_00000000000000000000000000000030"
		hostID = "host-serverless-cli"
	)
	hostKey := bytes.Repeat([]byte{0x61}, e2ee.KeySize)
	// Reads one line from stdin, prints 26 KiB of output (triggers >20KiB blob upload), exits 0.
	script := `read -r line; printf 'ECHO=%s\n' "$line"; head -c 26000 /dev/zero | tr '\0' 'Z'; printf '\nDONE\n'`
	payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   []string{"/bin/sh", "-c", script},
		Reason:    "verify reorder, blobs, JSON ignore, proactive reconnect",
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "dev",
	})
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}

	var (
		mu           sync.Mutex
		state        = pb.RequestState_REQUEST_STATE_PENDING
		blobs        = make(map[string][]byte)
		hostConns    atomic.Int32
		firstConnCh  = make(chan *websocket.Conn, 1)
		sawBlobRef   atomic.Bool
		collectedOut bytes.Buffer
		collectedMu  sync.Mutex
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/requests/"+reqID {
			mu.Lock()
			st := state
			mu.Unlock()
			rec := validTestRecord(reqID, st)
			rec.HostId = hostID
			rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
			rec.Payload = payload
			raw, _ := proto.Marshal(rec)
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/sessions/"+reqID+"/blobs/") {
			if r.Method == http.MethodPut {
				data, _ := io.ReadAll(r.Body)
				mu.Lock()
				blobs[r.URL.Path] = data
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if r.Method == http.MethodGet {
				mu.Lock()
				data, ok := blobs[r.URL.Path]
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
				_, _ = w.Write(data)
				return
			}
		}
		if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()
			num := hostConns.Add(1)

			if num == 1 {
				// Inject non-protocol API Gateway JSON frame on connection 1 and stay idle until proactive swap!
				_ = conn.Write(r.Context(), websocket.MessageText, []byte(`{"message":"Internal server error","connectionId":"c1"}`))
				firstConnCh <- conn
				for {
					if _, _, err := conn.Read(r.Context()); err != nil {
						return
					}
				}
			}

			// Connection 2 (proactive reconnect!): send SocketClosed(REPLACED) on superseded conn 1!
			select {
			case oldConn := <-firstConnCh:
				_ = writeSocketFrame(r.Context(), oldConn, &pb.RelaySocketFrame{
					Kind: &pb.RelaySocketFrame_SocketClosed{
						SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, Detail: "superseded"},
					},
				})
				_ = oldConn.Close(websocket.StatusNormalClosure, "replaced")
			default:
			}

			appNonce := make([]byte, protocol.SessionNonceSize)
			_, _ = rand.Read(appNonce)
			appCipher, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)

			startWF, _ := appCipher.Seal(&pb.SessionFrame{
				Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}},
			}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			stdinWF, _ := appCipher.Seal(&pb.SessionFrame{
				Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("OUT_OF_ORDER_OK\n")}},
			}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)

			// Upload stdinWF (seq=2) as an app->host blob and send WireFrameBlobRef BEFORE seq=1 (StartCommand)!
			rawStdin, _ := proto.Marshal(stdinWF)
			mu.Lock()
			blobs[fmt.Sprintf("/v1/sessions/%s/blobs/1/app_to_host/2", reqID)] = rawStdin
			mu.Unlock()

			// Send seq=2 BlobRef FIRST, duplicate it, then send seq=1 StartCommand!
			blobRefFrame := &pb.RelaySocketFrame{
				Kind: &pb.RelaySocketFrame_WireFrameBlobRef{
					WireFrameBlobRef: &pb.WireFrameBlobRef{
						RequestId: reqID,
						Attempt:   1,
						Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
						Seq:       2,
					},
				},
			}
			_ = writeSocketFrame(r.Context(), conn, blobRefFrame)
			_ = writeSocketFrame(r.Context(), conn, blobRefFrame)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: startWF}})

			for {
				f, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					return
				}
				var wf *pb.WireFrame
				if ref := f.GetWireFrameBlobRef(); ref != nil {
					sawBlobRef.Store(true)
					path := fmt.Sprintf("/v1/sessions/%s/blobs/%d/host_to_app/%d", ref.RequestId, ref.Attempt, ref.Seq)
					mu.Lock()
					blobData := blobs[path]
					mu.Unlock()
					var fetched pb.WireFrame
					if err := proto.Unmarshal(blobData, &fetched); err != nil {
						t.Errorf("unmarshal host blob: %v", err)
						return
					}
					wf = &fetched
				} else {
					wf = f.GetWireFrame()
				}
				if wf == nil {
					continue
				}
				frame, err := appCipher.Open(wf)
				if err != nil {
					t.Errorf("open frame seq=%d: %v", wf.GetEnvelope().GetSeq(), err)
					return
				}
				switch p := frame.Payload.(type) {
				case *pb.SessionFrame_TerminalOutput:
					collectedMu.Lock()
					collectedOut.Write(p.TerminalOutput.Data)
					collectedMu.Unlock()
				case *pb.SessionFrame_CommandExited:
					mu.Lock()
					state = pb.RequestState_REQUEST_STATE_COMPLETED
					mu.Unlock()
					_ = conn.Close(websocket.StatusNormalClosure, "done")
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := &HostConfig{
		RelayURL:      srv.URL,
		HostID:        hostID,
		HostName:      "dev",
		HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
		HostToken:     "host-tok",
		UserID:        "user-test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := RunHelper(ctx, cfg, reqID); err != nil {
		t.Fatalf("RunHelper: %v", err)
	}
	if hostConns.Load() < 2 {
		t.Fatalf("expected proactive reconnect (>=2 host connections), got %d", hostConns.Load())
	}
	if !sawBlobRef.Load() {
		t.Fatal("expected host to upload >20 KiB PTY output via S3 blob side-channel")
	}
	collectedMu.Lock()
	outStr := collectedOut.String()
	collectedMu.Unlock()
	if !strings.Contains(outStr, "ECHO=OUT_OF_ORDER_OK") || !strings.Contains(outStr, "DONE") {
		t.Fatalf("expected pre-cipher reordered stdin + full output, got len=%d", len(outStr))
	}
}

func TestLoadConfigMigratesLegacyProductionRelayURLOnly(t *testing.T) {
	hostKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, e2ee.KeySize))
	cases := []struct {
		name     string
		stored   string
		wantHTTP string
		wantWS   string
	}{
		{"legacy_prod_exact", "https://relay.agent-access.dev", DefaultRelayURL, DefaultWSURL},
		{"legacy_prod_trailing_slash", "https://relay.agent-access.dev/", DefaultRelayURL, DefaultWSURL},
		{"legacy_prod_443_mixed_case", "HTTPS://RELAY.AGENT-ACCESS.DEV:443", DefaultRelayURL, DefaultWSURL},
		{"current_prod_preserved", DefaultRelayURL, DefaultRelayURL, DefaultWSURL},
		{"custom_relay_preserved", "https://custom.relay.example.com", "https://custom.relay.example.com", "wss://custom.relay.example.com"},
		{"loopback_preserved", "http://127.0.0.1:8080", "http://127.0.0.1:8080", "ws://127.0.0.1:8080"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvConfigDir, t.TempDir())
			t.Setenv(EnvWSURL, "")
			orig := &HostConfig{
				RelayURL:      tc.stored,
				HostID:        "host-1",
				HostName:      "dev",
				HostKeyBase64: hostKey,
				HostToken:     "tok-1",
				UserID:        "user-1",
			}
			if err := SaveConfig(orig); err != nil {
				t.Fatalf("SaveConfig: %v", err)
			}
			loaded, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if loaded.RelayURL != tc.wantHTTP {
				t.Fatalf("RelayURL: got %q, want %q", loaded.RelayURL, tc.wantHTTP)
			}
			if loaded.HostID != orig.HostID || loaded.HostToken != orig.HostToken || loaded.HostKeyBase64 != orig.HostKeyBase64 {
				t.Fatalf("credentials altered during load: %+v", loaded)
			}
			gotWS, err := ResolveWebSocketBaseURL(loaded.RelayURL)
			if err != nil || gotWS != tc.wantWS {
				t.Fatalf("ResolveWebSocketBaseURL(%q): got %q err=%v, want %q", loaded.RelayURL, gotWS, err, tc.wantWS)
			}
		})
	}
}

func TestHelperPreCipherAbortDisconnectsAndRejectsLateSeq1(t *testing.T) {
	origGap := reorderGapTimeout
	reorderGapTimeout = 150 * time.Millisecond
	defer func() { reorderGapTimeout = origGap }()

	hostKey := bytes.Repeat([]byte{0x61}, e2ee.KeySize)
	const reqID = "req_00000000000000000000000000000099"
	const hostID = "host-precipher"
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)
	markerPath := filepath.Join(cfgDir, "ran.txt")

	payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   []string{"/bin/sh", "-c", fmt.Sprintf("echo ran >> %q", markerPath)},
		Reason:    "verify pre-cipher abort",
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "dev",
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	state := pb.RequestState_REQUEST_STATE_PENDING
	var connCount atomic.Int32
	var conn1Closed atomic.Bool
	appNonce := bytes.Repeat([]byte{0x22}, protocol.SessionNonceSize)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/requests/"+reqID {
			mu.Lock()
			st := state
			mu.Unlock()
			rec := validTestRecord(reqID, st)
			rec.HostId = hostID
			rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
			rec.Payload = payload
			raw, _ := proto.Marshal(rec)
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()
			n := connCount.Add(1)
			switch n {
			case 1:
				// Connection 1: send seq=2 without seq=1 for attempt=1 -> triggers pre-cipher gap timeout abort + disconnect!
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				_, _ = c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				seq2WF, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("hi\n")}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: seq2WF}})
				// Expect helper to disconnect cleanly so relay releases the attempt lock.
				_, _, _ = conn.Read(r.Context())
				conn1Closed.Store(true)
				return

			case 2:
				// Connection 2: send a LATE seq=1 for aborted attempt=1 (must be rejected!), then valid attempt=2!
				cLate, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				lateStart1, _ := cLate.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: lateStart1}})

				time.Sleep(150 * time.Millisecond)
				if _, statErr := os.Stat(markerPath); statErr == nil {
					t.Errorf("aborted attempt=1 late seq=1 launched command!")
				}

				// Now send attempt=2 StartCommand -> should run once and complete!
				c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				start2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: start2}})
				for {
					f, err := readTestRelaySocketFrame(r.Context(), conn)
					if err != nil {
						return
					}
					if wf := f.GetWireFrame(); wf != nil && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
						mu.Lock()
						state = pb.RequestState_REQUEST_STATE_COMPLETED
						mu.Unlock()
						_ = conn.Close(websocket.StatusNormalClosure, "completed")
						return
					}
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := &HostConfig{
		RelayURL:      srv.URL,
		HostID:        hostID,
		HostName:      "dev",
		HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
		HostToken:     "host-tok",
		UserID:        "user-test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := RunHelper(ctx, cfg, reqID); err != nil {
		t.Fatalf("RunHelper: %v", err)
	}
	if !conn1Closed.Load() || connCount.Load() < 2 {
		t.Fatalf("expected helper to disconnect on pre-cipher gap timeout and reconnect (conn1Closed=%v, conns=%d)", conn1Closed.Load(), connCount.Load())
	}
	data, err := os.ReadFile(markerPath)
	if err != nil || strings.Count(string(data), "ran") != 1 {
		t.Fatalf("expected command to run exactly once on attempt 2, got data=%q err=%v", string(data), err)
	}
}

func TestHelperAbortsActiveAttemptOnOpenFailure(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	markerPath := filepath.Join(t.TempDir(), "stdin.txt")
	const (
		reqID  = "req_00000000000000000000000000000095"
		hostID = "host-open-fail"
	)
	hostKey := bytes.Repeat([]byte{0x61}, e2ee.KeySize)
	payload, err := e2ee.SealRequestPayload(hostKey, reqID, hostID, &pb.RequestPayload{
		Command:   []string{"/bin/sh", "-c", fmt.Sprintf("IFS= read -r line && printf 'GOT:%%s\\n' \"$line\" > %q", markerPath)},
		Reason:    "verify open failure aborts active attempt",
		Project:   &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "dev",
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	state := pb.RequestState_REQUEST_STATE_PENDING
	var attempt1Failed atomic.Bool
	appNonce := bytes.Repeat([]byte{0x33}, protocol.SessionNonceSize)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/requests/"+reqID {
			mu.Lock()
			st := state
			mu.Unlock()
			rec := validTestRecord(reqID, st)
			rec.HostId = hostID
			rec.ExpiresAt = time.Now().Add(5 * time.Minute).Unix()
			rec.Payload = payload
			raw, _ := proto.Marshal(rec)
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("role") == "host" {
			conn, hostNonce := acceptTestHostSession(t, w, r, reqID)
			if conn == nil {
				return
			}
			defer conn.CloseNow()

			// Attempt 1: send valid seq=1 StartCommand, then corrupt seq=2, followed by valid seq=2 & seq=3 StdinInput.
			c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			start1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			validSeq2, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("first\n")}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			validSeq3, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("second\n")}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)

			corruptSeq2 := proto.Clone(validSeq2).(*pb.WireFrame)
			corruptSeq2.Envelope.Ciphertext[0] ^= 0xff

			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: start1}})
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: corruptSeq2}})
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: validSeq2}})
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: validSeq3}})

			for {
				f, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					return
				}
				if wf := f.GetWireFrame(); wf != nil && wf.Attempt == 1 && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_FAILED {
					attempt1Failed.Store(true)
					break
				}
			}

			if _, statErr := os.Stat(markerPath); statErr == nil {
				t.Errorf("attempt 1 should have aborted before delivering stdin after corrupt seq=2")
			}

			// Attempt 2 on the same host connection succeeds cleanly with valid stdin.
			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			start2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			stdin2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("ok\n")}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: start2}})
			_ = writeSocketFrame(r.Context(), conn, &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: stdin2}})

			for {
				f, err := readTestRelaySocketFrame(r.Context(), conn)
				if err != nil {
					return
				}
				if wf := f.GetWireFrame(); wf != nil && wf.Attempt == 2 && wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
					mu.Lock()
					state = pb.RequestState_REQUEST_STATE_COMPLETED
					mu.Unlock()
					_ = conn.Close(websocket.StatusNormalClosure, "completed")
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := &HostConfig{
		RelayURL:      srv.URL,
		HostID:        hostID,
		HostName:      "dev",
		HostKeyBase64: base64.StdEncoding.EncodeToString(hostKey),
		HostToken:     "host-tok",
		UserID:        "user-test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := RunHelper(ctx, cfg, reqID); err != nil {
		t.Fatalf("RunHelper: %v", err)
	}
	if !attempt1Failed.Load() {
		t.Fatal("expected attempt 1 to abort with CommandExited(FAILED) on SessionCipher.Open failure")
	}
	data, err := os.ReadFile(markerPath)
	if err != nil || strings.TrimSpace(string(data)) != "GOT:ok" {
		t.Fatalf("expected attempt 2 stdin output GOT:ok, got %q err=%v", string(data), err)
	}
}
