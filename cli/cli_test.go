package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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

	_, err = c.GetRequest(context.Background(), "req-timeout", 0)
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
	_, err = c2.GetRequest(parentCtx, "req-parent-timeout", 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when parent ctx expires, got %v", err)
	}
}

func TestWaitBoundedTimeoutPending(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		waitSec := 0
		if raw := r.URL.Query().Get("wait_seconds"); raw != "" {
			waitSec, _ = strconv.Atoi(raw)
		}
		if waitSec > 0 {
			timer := time.NewTimer(time.Duration(waitSec) * time.Second)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
				return
			case <-timer.C:
			}
		}
		raw, _ := proto.Marshal(validTestRecord("req-pending", pb.RequestState_REQUEST_STATE_PENDING))
		w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	saveTestConfig(t, srv.URL)
	for _, timeout := range []string{"200ms", "1s"} {
		t.Run("timeout_"+timeout, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), []string{"wait", "--timeout", timeout, "req-pending"}, &out, &errBuf)
			if code != 0 || strings.TrimSpace(out.String()) != "pending" || errBuf.Len() != 0 {
				t.Fatalf("wait --timeout %s failed: code=%d stdout=%q stderr=%q", timeout, code, out.String(), errBuf.String())
			}
		})
	}
}

func TestWaitTransientNetworkFailureRecovers(t *testing.T) {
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
			raw, _ := proto.Marshal(validTestRecord("req-recover", pb.RequestState_REQUEST_STATE_COMPLETED))
			w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
			_, _ = w.Write(raw)
		}
	}))
	defer srv.Close()

	saveTestConfig(t, srv.URL)
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"wait", "--timeout", "5s", "req-recover"}, &out, &errBuf)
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
			raw, _ := proto.Marshal(validTestRecord("req-1", pb.RequestState_REQUEST_STATE_COMPLETED))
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
	if _, err := c.GetRequest(context.Background(), "req-1", 0); err == nil {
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
					raw, _ := proto.Marshal(validTestRecord("req-term", tc.getState))
					_, _ = w.Write(raw)
					return
				}
				w.WriteHeader(http.StatusMethodNotAllowed)
			}))
			defer srv.Close()

			saveTestConfig(t, srv.URL)
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), []string{"cancel", "req-term"}, &out, &errBuf)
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
	const reason = "Wrong AWS account; retry with --profile prod."
	hostKey := make([]byte, e2ee.KeySize) // Matches saveTestConfig's host key.
	sealFor := func(reqID string, key []byte, plaintext []byte) *pb.SealedEnvelope {
		t.Helper()
		env, err := e2ee.SealStandalone(key, e2ee.PurposeDenyReason, reqID, "host-test", plaintext)
		if err != nil {
			t.Fatalf("SealStandalone: %v", err)
		}
		return env
	}
	marshal := func(text string) []byte {
		t.Helper()
		raw, err := proto.Marshal(&pb.DenyReasonPayload{Reason: text})
		if err != nil {
			t.Fatalf("marshal deny reason: %v", err)
		}
		return raw
	}
	seal := func(key []byte, plaintext []byte) *pb.SealedEnvelope {
		t.Helper()
		return sealFor("req-denied", key, plaintext)
	}
	const unreadable = "req-denied was denied, but its deny reason could not be read"
	const wrongRecord = `relay returned request "req-other", expected "req-denied"`

	cases := []struct {
		name       string
		args       []string
		recordID   string // Record ID the relay returns; defaults to the requested "req-denied".
		denyReason *pb.SealedEnvelope
		wantExit   int
		wantStdout string // Exact trimmed stdout for text output.
		wantJSON   map[string]any
		wantStderr string
	}{
		{
			name:       "wait text with reason",
			args:       []string{"wait", "--timeout", "0", "req-denied"},
			denyReason: seal(hostKey, marshal(reason)),
			wantStdout: "denied (reason=" + reason + ")",
		},
		{
			name:       "wait json with reason",
			args:       []string{"wait", "--timeout", "0", "--json", "req-denied"},
			denyReason: seal(hostKey, marshal(reason)),
			wantJSON:   map[string]any{"id": "req-denied", "state": "denied", "deny_reason": reason},
		},
		{
			name:       "long-poll wait with reason",
			args:       []string{"wait", "--timeout", "5s", "req-denied"},
			denyReason: seal(hostKey, marshal(reason)),
			wantStdout: "denied (reason=" + reason + ")",
		},
		{
			name:       "wait text without reason",
			args:       []string{"wait", "--timeout", "0", "req-denied"},
			wantStdout: "denied",
		},
		{
			name:     "wait json without reason omits deny_reason",
			args:     []string{"wait", "--timeout", "0", "--json", "req-denied"},
			wantJSON: map[string]any{"id": "req-denied", "state": "denied"},
		},
		{
			name:       "cancel of an already denied request with reason",
			args:       []string{"cancel", "req-denied"},
			denyReason: seal(hostKey, marshal(reason)),
			wantStdout: "denied (reason=" + reason + ")",
		},
		{
			name:       "reason sealed with another host key fails",
			args:       []string{"wait", "--timeout", "0", "req-denied"},
			denyReason: seal(bytes.Repeat([]byte{0x01}, e2ee.KeySize), marshal(reason)),
			wantExit:   1,
			wantStderr: unreadable,
		},
		{
			name:       "another request's reason replayed onto this record fails",
			args:       []string{"wait", "--timeout", "0", "req-denied"},
			denyReason: sealFor("req-other", hostKey, marshal(reason)),
			wantExit:   1,
			wantStderr: unreadable,
		},
		{
			name:       "wait rejects another request's denied record and reason",
			args:       []string{"wait", "--timeout", "0", "req-denied"},
			recordID:   "req-other",
			denyReason: sealFor("req-other", hostKey, marshal(reason)),
			wantExit:   1,
			wantStderr: wrongRecord,
		},
		{
			name:       "terminal cancel rejects another request's denied record and reason",
			args:       []string{"cancel", "--json", "req-denied"},
			recordID:   "req-other",
			denyReason: sealFor("req-other", hostKey, marshal(reason)),
			wantExit:   1,
			wantStderr: wrongRecord,
		},
		{
			name:       "blank decrypted reason fails validation",
			args:       []string{"wait", "--timeout", "0", "--json", "req-denied"},
			denyReason: seal(hostKey, marshal("   ")),
			wantExit:   1,
			wantStderr: unreadable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", protocol.ContentTypeProtobuf)
				if r.Method == http.MethodPost {
					raw, _ := proto.Marshal(&pb.ErrorResponse{Code: pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, Message: "invalid state"})
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write(raw)
					return
				}
				recordID := tc.recordID
				if recordID == "" {
					recordID = "req-denied"
				}
				rec := validTestRecord(recordID, pb.RequestState_REQUEST_STATE_DENIED)
				rec.DenyReason = tc.denyReason
				raw, _ := proto.Marshal(rec)
				_, _ = w.Write(raw)
			}))
			defer srv.Close()

			saveTestConfig(t, srv.URL)
			var out, errBuf bytes.Buffer
			code := Run(context.Background(), tc.args, &out, &errBuf)
			if code != tc.wantExit {
				t.Fatalf("got exit=%d want=%d (stdout=%q stderr=%q)", code, tc.wantExit, out.String(), errBuf.String())
			}
			switch {
			case tc.wantExit != 0:
				if out.Len() != 0 || !strings.Contains(errBuf.String(), tc.wantStderr) {
					t.Fatalf("expected explicit failure %q with empty stdout, got stdout=%q stderr=%q", tc.wantStderr, out.String(), errBuf.String())
				}
			case tc.wantJSON != nil:
				var got map[string]any
				if err := json.Unmarshal(out.Bytes(), &got); err != nil {
					t.Fatalf("unmarshal stdout %q: %v", out.String(), err)
				}
				if !reflect.DeepEqual(got, tc.wantJSON) {
					t.Fatalf("got JSON=%v want=%v", got, tc.wantJSON)
				}
			default:
				if strings.TrimSpace(out.String()) != tc.wantStdout {
					t.Fatalf("got stdout=%q want=%q", out.String(), tc.wantStdout)
				}
			}
		})
	}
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
}

func TestRunHelperRejectsAttemptReplayAcrossReconnects(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	const (
		reqID  = "req-replay-check"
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
		if r.URL.Path == "/v1/sessions/"+reqID+"/host" {
			hostNonce, err := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
			if err != nil || len(hostNonce) != protocol.SessionNonceSize {
				http.Error(w, "invalid host nonce", http.StatusBadRequest)
				return
			}
			appNonce := make([]byte, protocol.SessionNonceSize)
			if _, err := rand.Read(appNonce); err != nil {
				t.Fatalf("rand appNonce: %v", err)
			}

			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.CloseNow()
			connNum := wsConns.Add(1)

			if connNum == 1 {
				// Attempt 1: fails with exit code 1, then relay closes WS to force reconnect.
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				wf1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				raw1, _ := proto.Marshal(wf1)
				_ = conn.Write(r.Context(), websocket.MessageBinary, raw1)

				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var wf pb.WireFrame
					_ = proto.Unmarshal(data, &wf)
					if wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_FAILED {
						_ = conn.Close(protocol.CloseCodeAttemptAborted, "retry")
						return
					}
				}
			}

			// Connection 2: first replay attempt 1 (must be ignored!), then send attempt 2.
			replayCipher, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wfReplay, _ := replayCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			rawReplay, _ := proto.Marshal(wfReplay)
			_ = conn.Write(r.Context(), websocket.MessageBinary, rawReplay)

			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wf2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			raw2, _ := proto.Marshal(wf2)
			_ = conn.Write(r.Context(), websocket.MessageBinary, raw2)

			for {
				_, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				var wf pb.WireFrame
				_ = proto.Unmarshal(data, &wf)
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
		reqID  = "req-confirm-completed"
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
		if r.URL.Path == "/v1/sessions/"+reqID+"/host" {
			hostNonce, err := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
			if err != nil || len(hostNonce) != protocol.SessionNonceSize {
				http.Error(w, "invalid host nonce", http.StatusBadRequest)
				return
			}
			appNonce := make([]byte, protocol.SessionNonceSize)
			if _, err := rand.Read(appNonce); err != nil {
				t.Fatalf("rand appNonce: %v", err)
			}

			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.CloseNow()
			connNum := wsConns.Add(1)

			if connNum == 1 {
				// Attempt 1: command exits 0, but relay drops / fails to persist COMPLETED state!
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				wf1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				raw1, _ := proto.Marshal(wf1)
				_ = conn.Write(r.Context(), websocket.MessageBinary, raw1)

				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var wf pb.WireFrame
					_ = proto.Unmarshal(data, &wf)
					if wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
						// Intentionally do NOT mark state COMPLETED; helper must reconnect!
						_ = conn.Close(websocket.StatusInternalError, "dropped")
						return
					}
				}
			}

			// Attempt 2: relay confirms COMPLETED after receiving CommandExited(0).
			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 2, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wf2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			raw2, _ := proto.Marshal(wf2)
			_ = conn.Write(r.Context(), websocket.MessageBinary, raw2)

			for {
				_, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				var wf pb.WireFrame
				_ = proto.Unmarshal(data, &wf)
				if wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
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

func TestDialHostSessionValidatesHostNonceLength(t *testing.T) {
	c, err := NewClient("https://relay.example.com", "tok")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.DialHostSession(context.Background(), "req-1", []byte("short")); err == nil {
		t.Fatal("expected DialHostSession to reject short host_nonce")
	}
	if _, err := c.DialHostSession(context.Background(), "req-1", nil); err == nil {
		t.Fatal("expected DialHostSession to reject nil host_nonce")
	}
}

func TestRunHelperSecondHelperRejectsReplayedStartCommandAndAcceptsFreshNonce(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv(EnvConfigDir, cfgDir)

	const (
		reqID  = "req-second-helper"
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
		firstStartRaw  []byte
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
		if r.URL.Path == "/v1/sessions/"+reqID+"/host" {
			hostNonce, err := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
			if err != nil || len(hostNonce) != protocol.SessionNonceSize {
				http.Error(w, "invalid host nonce", http.StatusBadRequest)
				return
			}
			appNonce := make([]byte, protocol.SessionNonceSize)
			if _, err := rand.Read(appNonce); err != nil {
				t.Fatalf("rand appNonce: %v", err)
			}

			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer conn.CloseNow()
			connNum := wsConns.Add(1)

			if connNum == 1 {
				c1, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				wf1, _ := c1.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				raw1, _ := proto.Marshal(wf1)

				mu.Lock()
				firstHostNonce = append([]byte(nil), hostNonce...)
				firstStartRaw = append([]byte(nil), raw1...)
				firstWF = proto.Clone(wf1).(*pb.WireFrame)
				mu.Unlock()

				_ = conn.Write(r.Context(), websocket.MessageBinary, raw1)
				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var wf pb.WireFrame
					_ = proto.Unmarshal(data, &wf)
					if wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_FAILED {
						// Replace first helper cleanly so a fresh second helper starts with highestAttempt=0.
						_ = conn.Close(protocol.CloseCodeReplaced, "replaced by second helper")
						return
					}
				}
			}

			// Second helper connection: must generate a fresh, distinct host_nonce.
			mu.Lock()
			prevHostNonce := append([]byte(nil), firstHostNonce...)
			replayRaw := append([]byte(nil), firstStartRaw...)
			tamperedWF := proto.Clone(firstWF).(*pb.WireFrame)
			mu.Unlock()
			if bytes.Equal(hostNonce, prevHostNonce) {
				t.Errorf("expected second helper to generate a distinct host_nonce")
			}

			// (a1) Replay the exact StartCommand WireFrame from the first helper.
			_ = conn.Write(r.Context(), websocket.MessageBinary, replayRaw)

			// (a2) Also test rewriting plaintext WireFrame.HostNonce to hostNonce while keeping ciphertext bound to prevHostNonce.
			tamperedWF.HostNonce = append([]byte(nil), hostNonce...)
			tamperedRaw, _ := proto.Marshal(tamperedWF)
			_ = conn.Write(r.Context(), websocket.MessageBinary, tamperedRaw)

			// Wait briefly to prove neither replayed frame starts the command on the second helper.
			time.Sleep(200 * time.Millisecond)
			if runsData, err := os.ReadFile(runLogPath); err == nil {
				if lines := strings.Count(string(runsData), "run"); lines != 1 {
					t.Errorf("second helper executed replayed StartCommand! runs=%d", lines)
				}
			}

			// (b) Send a fresh StartCommand authenticated to the second helper's host_nonce.
			c2, _ := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
			wf2, _ := c2.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
			raw2, _ := proto.Marshal(wf2)
			_ = conn.Write(r.Context(), websocket.MessageBinary, raw2)

			for {
				_, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				var wf pb.WireFrame
				_ = proto.Unmarshal(data, &wf)
				if wf.TerminalOutcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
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
		const reqID = "req-pty-dsr"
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
			if r.URL.Path == "/v1/sessions/"+reqID+"/host" {
				hostNonce, err := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
				if err != nil || len(hostNonce) != protocol.SessionNonceSize {
					http.Error(w, "invalid host nonce", http.StatusBadRequest)
					return
				}
				appNonce := make([]byte, protocol.SessionNonceSize)
				_, _ = rand.Read(appNonce)
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				defer conn.CloseNow()

				appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				if err != nil {
					t.Errorf("NewSessionCipher: %v", err)
					return
				}
				startWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				rawStart, _ := proto.Marshal(startWF)
				_ = conn.Write(r.Context(), websocket.MessageBinary, rawStart)

				sentStdin := false
				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var wf pb.WireFrame
					if err := proto.Unmarshal(data, &wf); err != nil {
						return
					}
					frame, err := appCipher.Open(&wf)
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
							rawIn, _ := proto.Marshal(stdinWF)
							_ = conn.Write(r.Context(), websocket.MessageBinary, rawIn)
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
		const reqID = "req-pty-pgid"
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
			if r.URL.Path == "/v1/sessions/"+reqID+"/host" {
				hostNonce, _ := base64.RawURLEncoding.DecodeString(r.Header.Get(protocol.HostNonceHeader))
				appNonce := make([]byte, protocol.SessionNonceSize)
				_, _ = rand.Read(appNonce)
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				defer conn.CloseNow()

				appCipher, err := e2ee.NewSessionCipher(hostKey, reqID, 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
				if err != nil {
					t.Errorf("NewSessionCipher: %v", err)
					return
				}
				startWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
				rawStart, _ := proto.Marshal(startWF)
				_ = conn.Write(r.Context(), websocket.MessageBinary, rawStart)

				aborted := false
				for {
					_, data, err := conn.Read(r.Context())
					if err != nil {
						return
					}
					var wf pb.WireFrame
					if proto.Unmarshal(data, &wf) != nil {
						return
					}
					frame, err := appCipher.Open(&wf)
					if err != nil {
						t.Errorf("appCipher.Open: %v", err)
						return
					}
					switch p := frame.Payload.(type) {
					case *pb.SessionFrame_TerminalOutput:
						if !aborted && strings.Contains(string(p.TerminalOutput.Data), "READY") {
							aborted = true
							abortWF, _ := appCipher.Seal(&pb.SessionFrame{Payload: &pb.SessionFrame_AbortAttempt{AbortAttempt: &pb.AbortAttempt{Reason: "test abort"}}}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
							rawAbort, _ := proto.Marshal(abortWF)
							_ = conn.Write(r.Context(), websocket.MessageBinary, rawAbort)
						}
					case *pb.SessionFrame_CommandExited:
						stateMu.Lock()
						state = pb.RequestState_REQUEST_STATE_CANCELLED
						stateMu.Unlock()
						_ = conn.Close(protocol.CloseCodeRequestTerminal, "cancelled")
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
	code := Run(context.Background(), []string{"wait", "req-expired"}, &out, &errBuf)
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
		{"ws_close", websocket.CloseError{Code: protocol.CloseCodeAttemptAborted, Reason: "abort"}, "ws_close_4001"},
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
