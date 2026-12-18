package cli

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"github.com/creack/pty"
	"google.golang.org/protobuf/proto"
)

const (
	EnvWSKeepaliveInterval = "AGENT_ACCESS_WS_KEEPALIVE_INTERVAL"
	EnvWSKeepaliveTimeout  = "AGENT_ACCESS_WS_KEEPALIVE_TIMEOUT"

	hostWSEarlyMaxItems = reorderMaxWindow
	hostWSEarlyMaxBytes = 256 * 1024
)

var errPreJoinBufferExceeded = errors.New("pre-join buffer exceeded")

var (
	completedConfirmTimeout              = 3 * time.Second
	hostWSJoinTimeout                    = 10 * time.Second
	hostWSKeepaliveInterval              = 5 * time.Minute
	hostWSPingTimeout                    = 15 * time.Second
	hostWSProactiveReconnect             = 105 * time.Minute
	hostWSProactiveReconnectJitter       = 2 * time.Minute
	ptyCoalesceMaxBytes                  = 16 * 1024
	ptyCoalesceMaxDelay                  = 25 * time.Millisecond
	urlWrapIdleFlushDelay                = 150 * time.Millisecond
	helperLogMaxBytes              int64 = 512 * 1024
	helperLogMu                    sync.Mutex
)

type socketClosedError struct {
	Reason pb.SocketCloseReason
	Detail string
}

func (e *socketClosedError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("socket closed (%s): %s", e.Reason.String(), e.Detail)
	}
	return fmt.Sprintf("socket closed (%s)", e.Reason.String())
}

func resolveHostWSKeepaliveConfig() (time.Duration, time.Duration, error) {
	interval := hostWSKeepaliveInterval
	if raw := strings.TrimSpace(os.Getenv(EnvWSKeepaliveInterval)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid duration for %s: %w", EnvWSKeepaliveInterval, err)
		}
		if d <= 0 {
			return 0, 0, fmt.Errorf("%s must be > 0, got %s", EnvWSKeepaliveInterval, d)
		}
		interval = d
	}
	timeout := hostWSPingTimeout
	if raw := strings.TrimSpace(os.Getenv(EnvWSKeepaliveTimeout)); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid duration for %s: %w", EnvWSKeepaliveTimeout, err)
		}
		if d <= 0 {
			return 0, 0, fmt.Errorf("%s must be > 0, got %s", EnvWSKeepaliveTimeout, d)
		}
		timeout = d
	}
	return interval, timeout, nil
}

func safeHelperErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var cliErr *CLIError
	if errors.As(err, &cliErr) && cliErr.Code != "" {
		return cliErr.Code
	}
	var scErr *socketClosedError
	if errors.As(err, &scErr) {
		switch scErr.Reason {
		case pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL:
			return "socket_closed_request_terminal"
		case pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED:
			return "socket_closed_replaced"
		case pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED:
			return "socket_closed_attempt_aborted"
		default:
			return "socket_closed"
		}
	}
	var closeErr websocket.CloseError
	if errors.As(err, &closeErr) {
		return fmt.Sprintf("ws_close_%d", closeErr.Code)
	}
	if errors.Is(err, protocol.ErrExpired) {
		return "expired"
	}
	if errors.Is(err, errConflict) {
		return "conflict"
	}
	if errors.Is(err, errReorderWindowExceeded) {
		return "reorder_window_exceeded"
	}
	if errors.Is(err, errReorderGapTimeout) {
		return "reorder_gap_timeout"
	}
	if errors.Is(err, errPreJoinBufferExceeded) {
		return "pre_join_buffer_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "context_canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "context_deadline_exceeded"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return fmt.Sprintf("exit_code_%d", exitErr.ExitCode())
	}
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "unexpected_eof"
	}
	if errors.Is(err, net.ErrClosed) {
		return "conn_closed"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error"
	}
	var tlsRecordErr tls.RecordHeaderError
	var x509Unknown x509.UnknownAuthorityError
	var x509Invalid x509.CertificateInvalidError
	var x509Hostname x509.HostnameError
	if errors.As(err, &tlsRecordErr) || errors.As(err, &x509Unknown) || errors.As(err, &x509Invalid) || errors.As(err, &x509Hostname) {
		return "tls_error"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "conn_refused"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "conn_reset"
	}
	if errors.Is(err, syscall.EPIPE) {
		return "broken_pipe"
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return "net_unreachable"
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "net_timeout"
		}
		return "net_error"
	}
	return "error"
}

// logHelperEvent appends a non-sensitive diagnostic line to <configDir>/helper.log (0600).
// Commands, reasons, URLs, tokens, and stdin are never written.
func logHelperEvent(requestID, event string, err error) {
	logHelperEventFields(requestID, event, err)
}

func logHelperEventFields(requestID, event string, err error, fields ...string) {
	dir, dirErr := ConfigDir()
	if dirErr != nil || strings.TrimSpace(dir) == "" {
		return
	}
	if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
		return
	}
	logPath := filepath.Join(dir, "helper.log")
	rotatedPath := filepath.Join(dir, "helper.log.1")

	var b strings.Builder
	b.WriteString(time.Now().UTC().Format(time.RFC3339Nano))
	b.WriteString(" request_id=")
	b.WriteString(sanitizeLogToken(requestID))
	b.WriteString(" event=")
	b.WriteString(sanitizeLogToken(event))
	if code := safeHelperErrorCode(err); code != "" {
		b.WriteString(" code=")
		b.WriteString(sanitizeLogToken(code))
	}
	for _, field := range fields {
		clean := sanitizeLogToken(field)
		if clean != "" {
			b.WriteByte(' ')
			b.WriteString(clean)
		}
	}
	b.WriteByte('\n')
	line := b.String()

	helperLogMu.Lock()
	defer helperLogMu.Unlock()
	if maxBytes := helperLogMaxBytes; maxBytes > 0 {
		if info, statErr := os.Stat(logPath); statErr == nil && info.Size()+int64(len(line)) > maxBytes {
			_ = os.Remove(rotatedPath)
			_ = os.Rename(logPath, rotatedPath)
			_ = os.Chmod(rotatedPath, 0o600)
		}
	}
	f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if openErr != nil {
		return
	}
	defer f.Close()
	_ = f.Chmod(0o600)
	_, _ = f.WriteString(line)
}

func sanitizeLogToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

// SpawnDetachedHelper launches `agent-access _helper --request-id <id>` in a
// new session with stdio attached to /dev/null so it survives parent exit and
// reparents cleanly to PID 1 while inheriting the caller's cwd, user, and env.
func SpawnDetachedHelper(requestID string) error {
	exe, err := executablePathFn()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	// Keep the launch path stable when Homebrew switches versioned kegs.
	if link, ok := homebrewLinkedBinaryPath(exe); ok && runtimeGOOS == "darwin" {
		original, err := os.Stat(exe)
		if err != nil {
			return fmt.Errorf("stat running keg: %w", err)
		}
		linked, err := os.Stat(link)
		if err != nil {
			return fmt.Errorf("stat Homebrew link: %w", err)
		}
		if !os.SameFile(original, linked) {
			return errors.New("Homebrew changed versions before helper launch; retry via the linked agent-access")
		}
		exe = link
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	cmd := exec.Command(exe, "_helper", "--request-id", requestID)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start detached helper: %w", err)
	}
	return cmd.Process.Release()
}

type hostSocket struct {
	conn       *websocket.Conn
	hostNonce  []byte
	gen        uint64
	writeMu    sync.Mutex
	pongCh     chan struct{}
	earlyItems []wsReadItem
	superseded atomic.Bool
}

func (hs *hostSocket) sendSocketFrame(ctx context.Context, frame *pb.RelaySocketFrame) error {
	hs.writeMu.Lock()
	defer hs.writeMu.Unlock()
	return writeSocketFrame(ctx, hs.conn, frame)
}

func (hs *hostSocket) closeNormal() {
	_ = hs.conn.Close(websocket.StatusNormalClosure, "")
}

func randomJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(max))
}

func dialAndJoinHostSession(ctx context.Context, client *Client, requestID string, gen uint64) (*hostSocket, error) {
	hostNonce := make([]byte, protocol.SessionNonceSize)
	if _, err := rand.Read(hostNonce); err != nil {
		return nil, fmt.Errorf("generate host nonce: %w", err)
	}
	conn, err := client.DialHostSession(ctx, requestID)
	if err != nil {
		return nil, err
	}

	joinCtx, cancelJoin := context.WithTimeout(ctx, hostWSJoinTimeout)
	defer cancelJoin()

	if err := writeSocketFrame(joinCtx, conn, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_HostSessionJoin{
			HostSessionJoin: &pb.HostSessionJoin{HostNonce: hostNonce},
		},
	}); err != nil {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("send HostSessionJoin: %w", err)
	}

	var earlyItems []wsReadItem
	earlyBytes := 0
	bufferEarly := func(item wsReadItem, rawLen int) error {
		if len(earlyItems) >= hostWSEarlyMaxItems || rawLen > hostWSEarlyMaxBytes-earlyBytes {
			_ = conn.CloseNow()
			return fmt.Errorf("%w (%d items, %d bytes)", errPreJoinBufferExceeded, len(earlyItems)+1, earlyBytes+rawLen)
		}
		earlyItems = append(earlyItems, item)
		earlyBytes += rawLen
		return nil
	}
	for {
		msgType, raw, err := conn.Read(joinCtx)
		if err != nil {
			_ = conn.CloseNow()
			return nil, fmt.Errorf("wait for HostSessionJoined: %w", err)
		}
		if msgType != websocket.MessageText {
			continue
		}
		if isGatewayJSONPayload(raw) {
			logHelperEvent(requestID, "ws_gateway_json_ignored", nil)
			continue
		}
		frame, err := protocol.DecodeRelaySocketFrame(raw)
		if err != nil {
			logHelperEvent(requestID, "invalid_socket_frame", err)
			continue
		}
		switch k := frame.Kind.(type) {
		case *pb.RelaySocketFrame_HostSessionJoined:
			return &hostSocket{
				conn:       conn,
				hostNonce:  hostNonce,
				gen:        gen,
				pongCh:     make(chan struct{}, 1),
				earlyItems: earlyItems,
			}, nil
		case *pb.RelaySocketFrame_SocketClosed:
			if k.SocketClosed.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED {
				if err := bufferEarly(wsReadItem{closed: k.SocketClosed}, len(raw)); err != nil {
					return nil, err
				}
				continue
			}
			_ = conn.Close(websocket.StatusNormalClosure, "")
			return nil, &socketClosedError{Reason: k.SocketClosed.Reason, Detail: k.SocketClosed.Detail}
		default:
			if item, ok := appReadItem(frame, requestID); ok {
				if err := bufferEarly(item, len(raw)); err != nil {
					return nil, err
				}
			}
		}
	}
}

// RunHelper connects the requesting host to the relay for a single request ID,
// waits for an authenticated StartCommand frame, executes the requested command
// inside a PTY with URL capture and loopback replay, and exits once the request
// reaches any terminal state.
func RunHelper(ctx context.Context, cfg *HostConfig, requestID string) error {
	keepaliveInterval, keepaliveTimeout, err := resolveHostWSKeepaliveConfig()
	if err != nil {
		logHelperEvent(requestID, "ws_keepalive_config_invalid", err)
		return err
	}
	hostKey, err := cfg.HostKey()
	if err != nil {
		logHelperEvent(requestID, "host_key_invalid", err)
		return err
	}
	client, err := NewClient(cfg.RelayURL, cfg.HostToken)
	if err != nil {
		logHelperEvent(requestID, "invalid_relay_url", err)
		return err
	}

	rec, err := client.GetRequest(ctx, requestID)
	if err != nil {
		if errors.Is(err, protocol.ErrExpired) {
			return nil
		}
		logHelperEvent(requestID, "initial_get_request_failed", err)
		return err
	}
	if protocol.IsTerminalState(rec.State) || time.Now().Unix() >= rec.ExpiresAt {
		logHelperEventFields(requestID, "helper_exited", nil, "reason=already_terminal", "state="+protocol.FormatRequestState(rec.State))
		return nil
	}
	payload, err := e2ee.OpenRequestPayload(hostKey, requestID, cfg.HostID, rec.Payload)
	if err != nil {
		logHelperEvent(requestID, "decrypt_request_payload_failed", err)
		return fmt.Errorf("decrypt request payload: %w", err)
	}

	expiresInSec := rec.ExpiresAt - time.Now().Unix()
	if expiresInSec < 0 {
		expiresInSec = 0
	}
	logHelperEventFields(requestID, "helper_started", nil,
		"state="+protocol.FormatRequestState(rec.State),
		fmt.Sprintf("expires_in_s=%d", expiresInSec),
	)

	helperCtx, cancelHelper := context.WithDeadline(ctx, time.Unix(rec.ExpiresAt, 0).Add(15*time.Second))
	defer cancelHelper()

	var highestAttempt uint32
	var nextGen atomic.Uint64
	var preJoined *hostSocket
	backoff := 250 * time.Millisecond

	for {
		if ctx.Err() != nil {
			if preJoined != nil {
				preJoined.closeNormal()
			}
			logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
			return ctx.Err()
		}
		if helperCtx.Err() != nil || time.Now().Unix() >= rec.ExpiresAt {
			if preJoined != nil {
				preJoined.closeNormal()
			}
			logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
			return nil
		}

		hs := preJoined
		preJoined = nil
		if hs == nil {
			cur, err := client.GetRequest(helperCtx, requestID)
			if err != nil {
				if ctx.Err() != nil {
					logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
					return ctx.Err()
				}
				if helperCtx.Err() != nil || errors.Is(err, protocol.ErrExpired) || time.Now().Unix() >= rec.ExpiresAt {
					logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
					return nil
				}
				var cliErr *CLIError
				if errors.As(err, &cliErr) && (cliErr.Code == ErrCodeNotFound || cliErr.Code == ErrCodeNotPaired) {
					logHelperEvent(requestID, "get_request_terminal_error", err)
					return err
				}
				logHelperEvent(requestID, "get_request_retry", err)
				if !sleepUntilRetry(ctx, helperCtx, rec.ExpiresAt, &backoff) {
					if ctx.Err() != nil {
						logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
						return ctx.Err()
					}
					logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
					return nil
				}
				continue
			}
			if protocol.IsTerminalState(cur.State) || time.Now().Unix() >= cur.ExpiresAt {
				logHelperEventFields(requestID, "helper_exited", nil, "reason=terminal_state", "state="+protocol.FormatRequestState(cur.State))
				return nil
			}

			gen := nextGen.Add(1)
			hs, err = dialAndJoinHostSession(helperCtx, client, requestID, gen)
			if err != nil {
				if ctx.Err() != nil {
					logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
					return ctx.Err()
				}
				if helperCtx.Err() != nil || errors.Is(err, protocol.ErrExpired) || time.Now().Unix() >= cur.ExpiresAt {
					logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
					return nil
				}
				var scErr *socketClosedError
				if errors.As(err, &scErr) {
					if scErr.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
						logHelperEventFields(requestID, "helper_exited", err, "reason=ws_terminal")
						return nil
					}
					if scErr.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED {
						logHelperEventFields(requestID, "session_replaced", err)
						return nil
					}
				}
				var cliErr *CLIError
				if errors.As(err, &cliErr) && (cliErr.Code == ErrCodeNotFound || cliErr.Code == ErrCodeNotPaired) {
					logHelperEvent(requestID, "dial_host_session_terminal_error", err)
					return err
				}
				logHelperEvent(requestID, "dial_host_session_retry", err)
				if !sleepUntilRetry(ctx, helperCtx, cur.ExpiresAt, &backoff) {
					if ctx.Err() != nil {
						logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
						return ctx.Err()
					}
					logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
					return nil
				}
				continue
			}
		}

		connStart := time.Now()
		attemptBefore := highestAttempt
		logHelperEventFields(requestID, "ws_connected", nil, fmt.Sprintf("highest_attempt=%d", highestAttempt), fmt.Sprintf("gen=%d", hs.gen))
		done, replacement, serveErr := serveHostConnection(helperCtx, hs, &nextGen, client, hostKey, requestID, payload.Command, &highestAttempt, keepaliveInterval, keepaliveTimeout)
		hs.closeNormal()
		connDurationMs := time.Since(connStart).Milliseconds()
		if done {
			if replacement != nil {
				replacement.closeNormal()
			}
			logHelperEventFields(requestID, "helper_exited", nil,
				"reason=completed",
				fmt.Sprintf("duration_ms=%d", connDurationMs),
				fmt.Sprintf("highest_attempt=%d", highestAttempt),
			)
			return nil
		}
		if replacement != nil {
			// Seamless same-process proactive 105-min reconnect; switch immediately.
			backoff = 250 * time.Millisecond
			preJoined = replacement
			logHelperEventFields(requestID, "ws_proactive_reconnected", nil,
				fmt.Sprintf("duration_ms=%d", connDurationMs),
				fmt.Sprintf("old_gen=%d", hs.gen),
				fmt.Sprintf("new_gen=%d", replacement.gen),
			)
			continue
		}
		if time.Since(connStart) >= 5*time.Second || highestAttempt > attemptBefore {
			backoff = 250 * time.Millisecond
		}
		if serveErr != nil {
			var scErr *socketClosedError
			if errors.As(serveErr, &scErr) {
				switch scErr.Reason {
				case pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL:
					logHelperEventFields(requestID, "helper_exited", serveErr, "reason=ws_terminal", fmt.Sprintf("duration_ms=%d", connDurationMs))
					return nil
				case pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED:
					logHelperEventFields(requestID, "session_replaced", serveErr, fmt.Sprintf("duration_ms=%d", connDurationMs))
					return nil
				default:
					logHelperEventFields(requestID, "host_session_closed", serveErr, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
				}
			} else {
				logHelperEventFields(requestID, "host_session_error", serveErr, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
			}
		} else {
			logHelperEventFields(requestID, "ws_disconnected", nil, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
		}
		if !sleepUntilRetry(ctx, helperCtx, rec.ExpiresAt, &backoff) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nil
		}
	}
}

func sleepUntilRetry(ctx, helperCtx context.Context, expiresAt int64, backoff *time.Duration) bool {
	sleep := *backoff
	untilExpiry := time.Until(time.Unix(expiresAt, 0))
	if untilExpiry <= 0 {
		return false
	}
	if untilExpiry < sleep {
		sleep = untilExpiry
	}
	select {
	case <-ctx.Done():
		return false
	case <-helperCtx.Done():
		return false
	case <-time.After(sleep):
		if *backoff < 5*time.Second {
			*backoff *= 2
		}
		return true
	}
}

type wsReadItem struct {
	attempt uint32
	entry   ReorderEntry
	closed  *pb.SocketClosed
	err     error
}

type loopbackTarget struct {
	host string
	port uint32
	path string
}

type attemptLoopbackPolicy struct {
	mu                        sync.Mutex
	capturedCount             int
	allowedTargets            map[loopbackTarget]struct{}
	discoveredTargets         map[discoveredLoopbackTarget]struct{}
	observedDiscoveredTargets bool
	pastedFallbackEligible    bool
	pastedFallbackUsed        bool
}

func newAttemptLoopbackPolicy() *attemptLoopbackPolicy {
	return &attemptLoopbackPolicy{
		allowedTargets:    make(map[loopbackTarget]struct{}),
		discoveredTargets: make(map[discoveredLoopbackTarget]struct{}),
	}
}

func (p *attemptLoopbackPolicy) SetDiscoveredListeners(targets []discoveredLoopbackTarget) {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.discoveredTargets)
	for _, t := range targets {
		if (t.host == "127.0.0.1" || t.host == "::1") && t.port >= 1 && t.port <= 65535 {
			p.discoveredTargets[t] = struct{}{}
			p.observedDiscoveredTargets = true
		}
	}
}

func (p *attemptLoopbackPolicy) NeedsLiveDiscoveredVerification() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.capturedCount > 0 && len(p.allowedTargets) == 0 && p.observedDiscoveredTargets
}

func normalizeLoopbackPath(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

func requestTargetPath(pathAndQuery string) string {
	path := pathAndQuery
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	return normalizeLoopbackPath(path)
}

func (p *attemptLoopbackPolicy) RecordCapturedURL(rawURL string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.capturedCount++

	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	uScheme := strings.ToLower(u.Scheme)
	if (uScheme != "http" && uScheme != "https") || u.Hostname() == "" {
		return false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	vals, hasRedirectURI := q["redirect_uri"]
	if !hasRedirectURI {
		p.pastedFallbackEligible = true
		return false
	}
	if len(vals) != 1 || strings.TrimSpace(vals[0]) == "" {
		return false
	}
	ru, err := url.Parse(vals[0])
	if err != nil {
		return false
	}
	if !strings.EqualFold(ru.Scheme, "http") || ru.User != nil {
		return false
	}
	host, port, err := parseLoopbackAuthority(ru.Host)
	if err != nil {
		return false
	}
	p.allowedTargets[loopbackTarget{
		host: host,
		port: port,
		path: normalizeLoopbackPath(ru.EscapedPath()),
	}] = struct{}{}
	return true
}

func (p *attemptLoopbackPolicy) Allows(req *pb.LoopbackHTTPRequest) error {
	_, err := p.Authorize(req)
	return err
}

func (p *attemptLoopbackPolicy) Authorize(req *pb.LoopbackHTTPRequest) ([]string, error) {
	if req == nil {
		return nil, errors.New("loopback request is required")
	}
	if !strings.HasPrefix(req.PathAndQuery, "/") {
		return nil, fmt.Errorf("loopback replay rejected: path_and_query must start with '/', got %q", req.PathAndQuery)
	}
	authHost, authPort, err := parseLoopbackAuthority(req.HostHeader)
	if err != nil {
		return nil, fmt.Errorf("loopback replay rejected: invalid host_header: %w", err)
	}
	if authPort != req.Port {
		return nil, fmt.Errorf("loopback replay rejected: host_header port %d does not match request port %d", authPort, req.Port)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.capturedCount == 0 {
		return nil, errors.New("loopback replay rejected: no auth URL captured in active attempt")
	}
	if len(p.allowedTargets) > 0 {
		path := requestTargetPath(req.PathAndQuery)
		if _, ok := p.allowedTargets[loopbackTarget{host: authHost, port: req.Port, path: path}]; !ok {
			return nil, fmt.Errorf("loopback replay rejected: host %q port %d path %q is not bound to captured redirect_uri", authHost, req.Port, path)
		}
		return nil, nil
	}
	if p.observedDiscoveredTargets {
		switch authHost {
		case "127.0.0.1", "::1":
			if _, ok := p.discoveredTargets[discoveredLoopbackTarget{host: authHost, port: req.Port}]; ok {
				return []string{authHost}, nil
			}
		case "localhost":
			var dialHosts []string
			if _, ok := p.discoveredTargets[discoveredLoopbackTarget{host: "127.0.0.1", port: req.Port}]; ok {
				dialHosts = append(dialHosts, "127.0.0.1")
			}
			if _, ok := p.discoveredTargets[discoveredLoopbackTarget{host: "::1", port: req.Port}]; ok {
				dialHosts = append(dialHosts, "::1")
			}
			if len(dialHosts) > 0 {
				return dialHosts, nil
			}
		}
		return nil, fmt.Errorf("loopback replay rejected: host %q port %d is not an active child loopback listener", authHost, req.Port)
	}
	if p.pastedFallbackEligible && !p.pastedFallbackUsed {
		if req.Method != "GET" && req.Method != "POST" {
			return nil, fmt.Errorf("loopback replay rejected: pasted fallback method %q not permitted", req.Method)
		}
		p.pastedFallbackUsed = true
		return nil, nil
	}
	if p.pastedFallbackUsed {
		return nil, errors.New("loopback replay rejected: pasted fallback already used")
	}
	return nil, errors.New("loopback replay rejected: no eligible loopback target or pasted fallback")
}

const maxCommandExitedRetries = 3

func sendAndConfirmCommandExited(
	connCtx context.Context,
	hs *hostSocket,
	client *Client,
	sessCipher *e2ee.SessionCipher,
	requestID string,
	attempt uint32,
	exitCode int32,
	errMsg string,
	outcome pb.CommandOutcome,
) (completed bool, connErr error) {
	wf, err := sessCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{
			CommandExited: &pb.CommandExited{
				ExitCode:     exitCode,
				ErrorMessage: errMsg,
			},
		},
	}, outcome)
	if err != nil {
		return false, err
	}
	sockFrame := &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf},
	}
	writeExit := func() error {
		wCtx, cancel := context.WithTimeout(connCtx, 15*time.Second)
		defer cancel()
		return hs.sendSocketFrame(wCtx, sockFrame)
	}
	if err := writeExit(); err != nil {
		logHelperEvent(requestID, "send_command_exited_failed", err)
		return false, err
	}
	if client == nil {
		return false, nil
	}

	pollCtx, cancel := context.WithTimeout(connCtx, completedConfirmTimeout)
	defer cancel()

	retryInterval := completedConfirmTimeout / (maxCommandExitedRetries + 1)
	if retryInterval < 50*time.Millisecond {
		retryInterval = 50 * time.Millisecond
	}
	if retryInterval > 500*time.Millisecond {
		retryInterval = 500 * time.Millisecond
	}
	pollInterval := 50 * time.Millisecond
	if completedConfirmTimeout < 200*time.Millisecond {
		pollInterval = 20 * time.Millisecond
	}

	lastSendAt := time.Now()
	retriesSent := 0
	var lastObserved *pb.AuthRequestRecord

	for {
		cur, err := client.GetRequest(pollCtx, requestID)
		switch {
		case err == nil:
			lastObserved = cur
			if protocol.IsTerminalState(cur.State) {
				return true, nil
			}
			if outcome == pb.CommandOutcome_COMMAND_OUTCOME_FAILED {
				if cur.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || cur.Attempt != attempt {
					return false, nil
				}
			}
			if cur.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS &&
				cur.Attempt == attempt &&
				retriesSent < maxCommandExitedRetries &&
				time.Since(lastSendAt) >= retryInterval {
				retriesSent++
				lastSendAt = time.Now()
				logHelperEventFields(requestID, "command_exited_retry", nil,
					fmt.Sprintf("attempt=%d", attempt),
					fmt.Sprintf("retry=%d", retriesSent),
					fmt.Sprintf("outcome=%v", outcome),
				)
				if writeErr := writeExit(); writeErr != nil {
					logHelperEvent(requestID, "send_command_exited_failed", writeErr)
					return false, writeErr
				}
			}
		case errors.Is(err, protocol.ErrExpired):
			return true, nil
		default:
			var cliErr *CLIError
			if errors.As(err, &cliErr) && (cliErr.Code == ErrCodeNotFound || cliErr.Code == ErrCodeNotPaired) {
				return false, err
			}
		}

		select {
		case <-connCtx.Done():
			return false, connCtx.Err()
		case <-pollCtx.Done():
			if outcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
				logHelperEventFields(requestID, "completion_not_confirmed", nil, fmt.Sprintf("attempt=%d", attempt))
			} else {
				logHelperEventFields(requestID, "failed_exit_not_confirmed", nil, fmt.Sprintf("attempt=%d", attempt))
			}
			// If the relay still holds this attempt IN_PROGRESS (or status could not be
			// verified at all), disconnect so $disconnect / reconnect HostSessionJoin
			// releases the attempt lock instead of stranding the app on a dead attempt.
			if lastObserved == nil ||
				(lastObserved.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS && lastObserved.Attempt == attempt) {
				return false, fmt.Errorf("command exited (%v) for attempt %d not confirmed on relay; disconnecting to release attempt", outcome, attempt)
			}
			return false, nil
		case <-time.After(pollInterval):
		}
	}
}

func startHostSocketKeepalive(
	parentCtx context.Context,
	hs *hostSocket,
	requestID string,
	interval time.Duration,
	pingTimeout time.Duration,
) func() {
	if interval <= 0 {
		return func() {}
	}
	if pingTimeout <= 0 {
		pingTimeout = 15 * time.Second
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Drain any stale buffered pong before sending the new ping.
				select {
				case <-hs.pongCh:
				default:
				}
				pingStart := time.Now()
				wCtx, wCancel := context.WithTimeout(ctx, pingTimeout)
				err := hs.sendSocketFrame(wCtx, &pb.RelaySocketFrame{
					Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}},
				})
				wCancel()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					if requestID != "" {
						logHelperEvent(requestID, "ws_keepalive_failed", err)
					}
					_ = hs.conn.Close(websocket.StatusGoingAway, "keepalive ping write failed")
					return
				}

				timer := time.NewTimer(pingTimeout)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-hs.pongCh:
					timer.Stop()
					if requestID != "" {
						logHelperEventFields(requestID, "ws_ping_ok", nil,
							fmt.Sprintf("rtt_ms=%d", time.Since(pingStart).Milliseconds()),
						)
					}
				case <-timer.C:
					if requestID != "" {
						logHelperEvent(requestID, "ws_keepalive_failed", context.DeadlineExceeded)
					}
					_ = hs.conn.Close(websocket.StatusGoingAway, "keepalive ping timeout")
					return
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// ptyQueryResponder inspects streaming PTY output for standard terminal status
// queries (such as DSR cursor position ESC[6n used by interactive TUI CLIs like
// `gh auth login`) and returns the synthetic terminal responses to write back
// to the PTY master so CLIs never deadlock waiting for a terminal emulator.
type ptyQueryResponder struct {
	mu                 sync.Mutex
	rows               uint16
	cols               uint16
	pending            []byte
	probingBottomRight bool
}

func newPTYQueryResponder(rows, cols uint16) *ptyQueryResponder {
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	return &ptyQueryResponder{rows: rows, cols: cols}
}

func (r *ptyQueryResponder) SetSize(rows, cols uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rows > 0 {
		r.rows = rows
	}
	if cols > 0 {
		r.cols = cols
	}
}

func (r *ptyQueryResponder) Feed(chunk []byte) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()

	data := chunk
	if len(r.pending) > 0 {
		data = append(append([]byte(nil), r.pending...), chunk...)
		r.pending = nil
	}

	var replies [][]byte
	for i := 0; i < len(data); i++ {
		if data[i] != 0x1b {
			continue
		}
		if i+1 >= len(data) {
			r.pending = append([]byte(nil), data[i:]...)
			break
		}
		if data[i+1] != '[' {
			continue
		}
		end := -1
		for j := i + 2; j < len(data); j++ {
			b := data[j]
			if b >= 0x40 && b <= 0x7e {
				end = j
				break
			}
			if b < 0x20 || b > 0x3f {
				end = -2
				break
			}
		}
		if end == -1 {
			if len(data)-i <= 64 {
				r.pending = append([]byte(nil), data[i:]...)
			}
			break
		}
		if end == -2 {
			continue
		}

		params := string(data[i+2 : end])
		final := data[end]
		switch final {
		case 'f', 'H':
			if isBottomRightProbe(params) {
				r.probingBottomRight = true
			} else {
				r.probingBottomRight = false
			}
		case 'n':
			switch params {
			case "6", "?6":
				if r.probingBottomRight {
					r.probingBottomRight = false
					replies = append(replies, []byte(fmt.Sprintf("\x1b[%d;%dR", r.rows, r.cols)))
				} else {
					replies = append(replies, []byte("\x1b[1;1R"))
				}
			case "5":
				replies = append(replies, []byte("\x1b[0n"))
			}
		case 'c':
			if params == "" || params == "0" {
				replies = append(replies, []byte("\x1b[?1;2c"))
			}
		}
		i = end
	}
	return replies
}

func isBottomRightProbe(params string) bool {
	parts := strings.Split(params, ";")
	if len(parts) != 2 {
		return false
	}
	return len(parts[0]) >= 3 && len(parts[1]) >= 3 &&
		strings.Trim(parts[0], "9") == "" && strings.Trim(parts[1], "9") == ""
}

func appReadItem(frame *pb.RelaySocketFrame, requestID string) (wsReadItem, bool) {
	if wf := frame.GetWireFrame(); wf != nil && wf.RequestId == requestID && wf.Direction == pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST {
		return wsReadItem{attempt: wf.Attempt, entry: ReorderEntry{WireFrame: wf}}, true
	}
	if ref := frame.GetWireFrameBlobRef(); ref != nil && ref.RequestId == requestID && ref.Direction == pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST {
		return wsReadItem{attempt: ref.Attempt, entry: ReorderEntry{BlobRef: ref}}, true
	}
	return wsReadItem{}, false
}

// Compact backwards so a later abort prevents an early StartCommand from
// launching. Keep the abort itself to retire the attempt against replays.
func filterAbortedEarlyItems(items []wsReadItem) []wsReadItem {
	start := len(items)
	var abortedThrough uint32
	for _, item := range slices.Backward(items) {
		if item.closed != nil {
			abortedThrough = max(abortedThrough, item.closed.Attempt)
			if item.closed.Attempt == 0 {
				abortedThrough = math.MaxUint32
			}
		} else if item.attempt <= abortedThrough {
			continue
		}
		start--
		items[start] = item
	}
	return items[start:]
}

func serveHostConnection(
	ctx context.Context,
	hs *hostSocket,
	nextGen *atomic.Uint64,
	client *Client,
	hostKey []byte,
	requestID string,
	command []string,
	highestAttempt *uint32,
	keepaliveInterval time.Duration,
	keepaliveTimeout time.Duration,
) (terminal bool, replacement *hostSocket, err error) {
	if len(hs.hostNonce) != protocol.SessionNonceSize {
		return false, nil, fmt.Errorf("host_nonce must be %d bytes, got %d", protocol.SessionNonceSize, len(hs.hostNonce))
	}
	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	stopKeepalive := startHostSocketKeepalive(connCtx, hs, requestID, keepaliveInterval, keepaliveTimeout)
	defer stopKeepalive()

	proactiveDelay := hostWSProactiveReconnect + randomJitter(hostWSProactiveReconnectJitter)
	var proactiveTimer *time.Timer
	var proactiveCh <-chan time.Time
	if hostWSProactiveReconnect > 0 && client != nil {
		proactiveTimer = time.NewTimer(proactiveDelay)
		defer proactiveTimer.Stop()
		proactiveCh = proactiveTimer.C
	}
	proactiveDue := false

	// Single reader goroutine owns hs.conn.Read so per-attempt cancellation never
	// tears down a healthy WebSocket connection. Queue early frames first
	// so both the idle helper and the running PTY read them in order.
	early := filterAbortedEarlyItems(hs.earlyItems)
	hs.earlyItems = nil
	inbound := make(chan wsReadItem, 64)
	go func() {
		defer close(inbound)
		for _, item := range early {
			select {
			case inbound <- item:
			case <-connCtx.Done():
				return
			}
		}
		for {
			msgType, raw, readErr := hs.conn.Read(connCtx)
			if readErr != nil {
				inbound <- wsReadItem{err: readErr}
				return
			}
			if msgType != websocket.MessageText {
				continue
			}
			if isGatewayJSONPayload(raw) {
				logHelperEvent(requestID, "ws_gateway_json_ignored", nil)
				continue
			}
			frame, decErr := protocol.DecodeRelaySocketFrame(raw)
			if decErr != nil {
				logHelperEvent(requestID, "invalid_socket_frame", decErr)
				continue
			}
			switch k := frame.Kind.(type) {
			case *pb.RelaySocketFrame_SocketPong:
				select {
				case hs.pongCh <- struct{}{}:
				default:
				}
			case *pb.RelaySocketFrame_SocketClosed:
				if k.SocketClosed.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED && hs.superseded.Load() {
					// Superseded by same-process proactive reconnect; ignore.
					return
				}
				inbound <- wsReadItem{closed: k.SocketClosed}
				if k.SocketClosed.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL ||
					k.SocketClosed.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED {
					return
				}
			default:
				if item, ok := appReadItem(frame, requestID); ok {
					inbound <- item
				}
			}
		}
	}()

	tryProactiveSwap := func() (*hostSocket, bool, error) {
		if client == nil || nextGen == nil {
			return nil, false, nil
		}
		hs.superseded.Store(true)
		newGen := nextGen.Add(1)
		newHS, swapErr := dialAndJoinHostSession(connCtx, client, requestID, newGen)
		if swapErr == nil {
			return newHS, false, nil
		}
		hs.superseded.Store(false)
		var scErr *socketClosedError
		if errors.As(swapErr, &scErr) && scErr.Reason == pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL {
			return nil, true, nil
		}
		logHelperEvent(requestID, "ws_proactive_reconnect_retry", swapErr)
		return nil, false, swapErr
	}

	preCipherBufs := make(map[uint32]*SessionReorderBuffer)
	var pendingItems []wsReadItem
	gapSweep := time.NewTicker(250 * time.Millisecond)
	defer gapSweep.Stop()

	// Retire attempts monotonically, keeping any buffered frames for newer attempts.
	retireThrough := func(attempt uint32) {
		*highestAttempt = max(*highestAttempt, attempt)
		for att := range preCipherBufs {
			if att <= attempt {
				delete(preCipherBufs, att)
			}
		}
	}
	abortPreCipherAttempt := func(att uint32, event string, cause error) (bool, *hostSocket, error) {
		logHelperEventFields(requestID, event, cause, fmt.Sprintf("attempt=%d", att))
		retireThrough(att)
		return false, nil, fmt.Errorf("abort attempt %d (%s): %w", att, event, cause)
	}

	for {
		if proactiveDue && len(preCipherBufs) == 0 && len(pendingItems) == 0 {
			newHS, isTerm, swapErr := tryProactiveSwap()
			if isTerm {
				return true, nil, nil
			}
			if newHS != nil {
				return false, newHS, nil
			}
			if swapErr != nil {
				// Retry proactive swap after a short delay while keeping active socket alive.
				proactiveDue = false
				if proactiveTimer != nil {
					proactiveTimer.Reset(30 * time.Second)
				}
			}
		}

		var item wsReadItem
		if len(pendingItems) > 0 {
			item = pendingItems[0]
			pendingItems = pendingItems[1:]
		} else {
			select {
			case <-connCtx.Done():
				return false, nil, connCtx.Err()

			case <-proactiveCh:
				proactiveDue = true
				continue

			case now := <-gapSweep.C:
				for att, buf := range preCipherBufs {
					if buf.HasGap() && now.Sub(buf.GapSince()) >= reorderGapTimeout {
						return abortPreCipherAttempt(att, "pre_cipher_reorder_gap_timeout", errReorderGapTimeout)
					}
				}
				continue

			case nextItem, ok := <-inbound:
				if !ok {
					return false, nil, nil
				}
				item = nextItem
			}
		}

		if item.err != nil {
			return false, nil, item.err
		}
		if item.closed != nil {
			switch item.closed.Reason {
			case pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL,
				pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED:
				return false, nil, &socketClosedError{Reason: item.closed.Reason, Detail: item.closed.Detail}
			case pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED:
				abortedAtt := item.closed.Attempt
				if abortedAtt > 0 {
					retireThrough(abortedAtt)
				} else {
					clear(preCipherBufs)
				}
				logHelperEventFields(requestID, "attempt_aborted_idle", nil,
					fmt.Sprintf("aborted_attempt=%d", abortedAtt),
					fmt.Sprintf("highest_attempt=%d", *highestAttempt),
				)
				continue
			default:
				continue
			}
		}

		if item.attempt <= *highestAttempt {
			logHelperEvent(requestID, "attempt_replay_rejected", nil)
			continue
		}

		buf := preCipherBufs[item.attempt]
		if buf == nil {
			buf = NewSessionReorderBuffer()
			preCipherBufs[item.attempt] = buf
		}
		ready, pushErr := buf.Push(item.entry, time.Now())
		if pushErr != nil {
			return abortPreCipherAttempt(item.attempt, "pre_cipher_reorder_failed", pushErr)
		}
		if len(ready) == 0 {
			continue
		}

		// The first ready frame must be StartCommand. Discard this buffer
		// on validation failure, or transfer it to the running attempt.
		delete(preCipherBufs, item.attempt)
		wf, resErr := resolveReorderEntry(connCtx, client, ready[0])
		buf.ResetGapClock(time.Now())
		if resErr != nil {
			return abortPreCipherAttempt(item.attempt, "start_blob_fetch_failed", resErr)
		}
		if len(wf.HostNonce) != protocol.SessionNonceSize || len(wf.AppNonce) != protocol.SessionNonceSize || !hmac.Equal(wf.HostNonce, hs.hostNonce) {
			logHelperEvent(requestID, "session_nonce_mismatch", nil)
			continue
		}

		sessCipher, err := e2ee.NewSessionCipher(hostKey, requestID, wf.Attempt, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hs.hostNonce, wf.AppNonce)
		if err != nil {
			logHelperEvent(requestID, "session_cipher_init_failed", err)
			continue
		}
		frame, err := sessCipher.Open(wf)
		if err != nil {
			// Cannot decrypt (forged by relay or wrong key) -> never start command!
			logHelperEvent(requestID, "decrypt_start_frame_failed", err)
			continue
		}
		startCmd := frame.GetStartCommand()
		if startCmd == nil {
			continue
		}
		if !hmac.Equal(startCmd.HostNonce, hs.hostNonce) || !hmac.Equal(startCmd.AppNonce, wf.AppNonce) {
			logHelperEvent(requestID, "start_command_nonce_mismatch", nil)
			continue
		}

		retireThrough(wf.Attempt)
		completed, retiredAtt, deferred, readErr := runPTYAttempt(connCtx, hs, client, requestID, wf.Attempt, inbound, buf, ready[1:], sessCipher, command, startCmd)
		retireThrough(retiredAtt)
		if len(deferred) > 0 {
			pendingItems = append(deferred, pendingItems...)
		}
		if completed {
			return true, nil, nil
		}
		if readErr != nil {
			return false, nil, readErr
		}
		// Check if proactive reconnect fired while this attempt was attached.
		select {
		case <-proactiveCh:
			proactiveDue = true
		default:
		}
	}
}

func runPTYAttempt(
	connCtx context.Context,
	hs *hostSocket,
	client *Client,
	requestID string,
	attempt uint32,
	inbound <-chan wsReadItem,
	attemptBuf *SessionReorderBuffer,
	initialReady []ReorderEntry,
	sessCipher *e2ee.SessionCipher,
	command []string,
	startCmd *pb.StartCommand,
) (completed bool, retiredAttempt uint32, deferredItems []wsReadItem, connErr error) {
	retiredAttempt = attempt
	attemptStartedAt := time.Now()
	var terminalBytes atomic.Uint64
	var urlsCaptured atomic.Uint64
	var loopbacksReplayed atomic.Uint64
	var highestAbortedAttempt atomic.Uint32
	highestAbortedAttempt.Store(attempt)
	attemptCtx, cancelAttempt := context.WithCancel(connCtx)
	defer cancelAttempt()

	var sendMu sync.Mutex
	sendFrame := func(frame *pb.SessionFrame, outcome pb.CommandOutcome) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		wf, err := sessCipher.Seal(frame, outcome)
		if err != nil {
			return err
		}
		raw, err := proto.Marshal(wf)
		if err != nil {
			return err
		}
		writeCtx, cancel := context.WithTimeout(connCtx, 15*time.Second)
		defer cancel()

		// CommandExited must ALWAYS travel inline so the relay sees terminal_outcome
		// and commits state before forwarding. Oversize non-exit frames use S3 blobs.
		if outcome == pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED && len(raw) > protocol.MaxInlineWireFrameBytes {
			if client == nil {
				return fmt.Errorf("frame size %d exceeds inline WS cap %d without blob client", len(raw), protocol.MaxInlineWireFrameBytes)
			}
			if err := client.PutSessionBlob(writeCtx, wf.RequestId, wf.Attempt, wf.Direction, wf.Envelope.Seq, raw); err != nil {
				return fmt.Errorf("put session blob: %w", err)
			}
			return hs.sendSocketFrame(writeCtx, &pb.RelaySocketFrame{
				Kind: &pb.RelaySocketFrame_WireFrameBlobRef{
					WireFrameBlobRef: &pb.WireFrameBlobRef{
						RequestId: wf.RequestId,
						Attempt:   wf.Attempt,
						Direction: wf.Direction,
						Seq:       wf.Envelope.Seq,
					},
				},
			})
		}
		return hs.sendSocketFrame(writeCtx, &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: wf},
		})
	}

	shim, err := NewURLShim()
	if err != nil {
		logHelperEvent(requestID, "url_shim_failed", err)
		sendMu.Lock()
		defer sendMu.Unlock()
		comp, cErr := sendAndConfirmCommandExited(connCtx, hs, client, sessCipher, requestID, attempt, -1, err.Error(), pb.CommandOutcome_COMMAND_OUTCOME_FAILED)
		return comp, attempt, nil, cErr
	}
	defer shim.Close()

	cols := uint16(startCmd.Cols)
	rows := uint16(startCmd.Rows)
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}

	logHelperEventFields(requestID, "attempt_started", nil,
		fmt.Sprintf("attempt=%d", attempt),
		fmt.Sprintf("cols=%d", cols),
		fmt.Sprintf("rows=%d", rows),
	)

	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = shim.Env(os.Environ())
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		logHelperEvent(requestID, "pty_start_failed", err)
		sendMu.Lock()
		defer sendMu.Unlock()
		comp, cErr := sendAndConfirmCommandExited(connCtx, hs, client, sessCipher, requestID, attempt, -1, fmt.Sprintf("start command: %v", err), pb.CommandOutcome_COMMAND_OUTCOME_FAILED)
		return comp, attempt, nil, cErr
	}
	defer ptmx.Close()

	var killTimerMu sync.Mutex
	var killTimer *time.Timer
	var childExited bool
	var abortRequested bool
	killChildGroup := func() {
		if cmd.Process == nil {
			return
		}
		killTimerMu.Lock()
		defer killTimerMu.Unlock()
		abortRequested = true
		if childExited {
			return
		}
		pgid := -cmd.Process.Pid
		_ = syscall.Kill(pgid, syscall.SIGTERM)
		if killTimer == nil {
			killTimer = time.AfterFunc(1500*time.Millisecond, func() {
				killTimerMu.Lock()
				exited := childExited
				killTimerMu.Unlock()
				if !exited {
					_ = syscall.Kill(pgid, syscall.SIGKILL)
				}
			})
		}
	}
	stopParentCancelWatch := context.AfterFunc(connCtx, killChildGroup)
	defer stopParentCancelWatch()

	var ptyWriteMu sync.Mutex
	writePTY := func(b []byte) {
		if len(b) == 0 {
			return
		}
		ptyWriteMu.Lock()
		_, _ = ptmx.Write(b)
		ptyWriteMu.Unlock()
	}

	scanner := NewURLScanner()
	scanner.SetCols(int(cols))
	queryResponder := newPTYQueryResponder(rows, cols)
	lbPolicy := newAttemptLoopbackPolicy()

	listenerWatcher := startChildLoopbackWatcher(attemptCtx, cmd.Process.Pid, func(targets []discoveredLoopbackTarget) {
		lbPolicy.SetDiscoveredListeners(targets)
		logHelperEventFields(requestID, "loopback_listeners_updated", nil,
			fmt.Sprintf("attempt=%d", attempt),
			fmt.Sprintf("count=%d", len(targets)),
		)
		if startCmd.GetSupportsLoopbackListeners() {
			_ = sendFrame(&pb.SessionFrame{
				Payload: &pb.SessionFrame_LoopbackListeners{
					LoopbackListeners: discoveredTargetsToProto(targets),
				},
			}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
		}
	})
	defer listenerWatcher.Stop()

	emitCapturedURL := func(u, source string) {
		hasLoopback := lbPolicy.RecordCapturedURL(u)
		if !hasLoopback && isExternalNonLoopbackURL(u) {
			listenerWatcher.RefreshNow(attemptCtx)
		}
		urlsCaptured.Add(1)
		logHelperEventFields(requestID, "url_captured", nil,
			fmt.Sprintf("attempt=%d", attempt),
			"source="+source,
			fmt.Sprintf("has_loopback=%t", hasLoopback),
		)
		_ = sendFrame(&pb.SessionFrame{
			Payload: &pb.SessionFrame_CapturedUrl{
				CapturedUrl: &pb.CapturedURL{Url: u, Source: source},
			},
		}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	}

	// PTY output coalescer (16 KiB / 25ms) prevents concurrent Lambda fan-out
	// throttling on rapid PTY output while staying under the 20 KiB inline cap.
	ptyChunks := make(chan []byte, 64)
	var ioWG sync.WaitGroup
	ioWG.Add(1)
	go func() {
		defer ioWG.Done()
		var buf []byte
		var flushTimer *time.Timer
		var flushCh <-chan time.Time
		flush := func() {
			if flushTimer != nil {
				flushTimer.Stop()
				flushTimer = nil
				flushCh = nil
			}
			if len(buf) == 0 {
				return
			}
			out := buf
			buf = nil
			_ = sendFrame(&pb.SessionFrame{
				Payload: &pb.SessionFrame_TerminalOutput{
					TerminalOutput: &pb.TerminalOutput{Data: out},
				},
			}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
		}
		for {
			select {
			case chunk, ok := <-ptyChunks:
				if !ok {
					flush()
					return
				}
				if len(buf) > 0 && len(buf)+len(chunk) > ptyCoalesceMaxBytes {
					flush()
				}
				buf = append(buf, chunk...)
				if len(buf) >= ptyCoalesceMaxBytes {
					flush()
				} else if flushTimer == nil {
					flushTimer = time.NewTimer(ptyCoalesceMaxDelay)
					flushCh = flushTimer.C
				}
			case <-flushCh:
				flush()
			}
		}
	}()

	// 1. Stream PTY output, respond to terminal status queries, and extract terminal URLs.
	ioWG.Add(1)
	go func() {
		defer ioWG.Done()
		defer close(ptyChunks)
		var wrapTimerMu sync.Mutex
		var wrapTimer *time.Timer
		stopWrapTimer := func() {
			wrapTimerMu.Lock()
			if wrapTimer != nil {
				wrapTimer.Stop()
				wrapTimer = nil
			}
			wrapTimerMu.Unlock()
		}
		defer stopWrapTimer()

		buf := make([]byte, 4096)
		for {
			n, readErr := ptmx.Read(buf)
			if n > 0 {
				terminalBytes.Add(uint64(n))
				chunk := append([]byte(nil), buf[:n]...)
				stopWrapTimer()

				for _, reply := range queryResponder.Feed(chunk) {
					writePTY(reply)
				}

				ptyChunks <- chunk

				for _, u := range scanner.Feed(chunk) {
					emitCapturedURL(u, "terminal")
				}
				if scanner.HasPendingWrap() {
					wrapTimerMu.Lock()
					wrapTimer = time.AfterFunc(urlWrapIdleFlushDelay, func() {
						for _, u := range scanner.FlushPendingWrap() {
							emitCapturedURL(u, "terminal")
						}
					})
					wrapTimerMu.Unlock()
				}
			}
			if readErr != nil {
				break
			}
		}
		stopWrapTimer()
		for _, u := range scanner.Flush() {
			emitCapturedURL(u, "terminal")
		}
	}()

	// 2. Forward URLs captured by BROWSER / open / xdg-open shim.
	ioWG.Add(1)
	go func() {
		defer ioWG.Done()
		for u := range shim.URLs() {
			if scanner.MarkSeen(u) {
				emitCapturedURL(u, "shim")
			}
		}
	}()

	// 3. Dispatch inbound app frames (through SessionReorderBuffer + head-of-line blob fetch) while command runs.
	var readErrMu sync.Mutex
	var wsReadErr error
	var deferred []wsReadItem
	var inboundWG sync.WaitGroup
	inboundWG.Add(1)
	go func() {
		defer inboundWG.Done()
		var loopbackWG sync.WaitGroup
		defer loopbackWG.Wait()

		dispatchEntries := func(entries []ReorderEntry) bool {
			for _, e := range entries {
				wf, resErr := resolveReorderEntry(attemptCtx, client, e)
				attemptBuf.ResetGapClock(time.Now())
				if resErr != nil {
					if attemptCtx.Err() == nil {
						logHelperEventFields(requestID, "blob_fetch_failed", resErr, fmt.Sprintf("attempt=%d", attempt))
					}
					killChildGroup()
					return false
				}
				frame, openErr := sessCipher.Open(wf)
				if openErr != nil {
					if attemptCtx.Err() == nil {
						logHelperEventFields(requestID, "decrypt_frame_failed", openErr, fmt.Sprintf("attempt=%d", attempt))
					}
					killChildGroup()
					return false
				}
				switch p := frame.Payload.(type) {
				case *pb.SessionFrame_StdinInput:
					writePTY(p.StdinInput.Data)
				case *pb.SessionFrame_TerminalResize:
					newCols := uint16(p.TerminalResize.Cols)
					newRows := uint16(p.TerminalResize.Rows)
					_ = pty.Setsize(ptmx, &pty.Winsize{
						Cols: newCols,
						Rows: newRows,
					})
					scanner.SetCols(int(newCols))
					queryResponder.SetSize(newRows, newCols)
				case *pb.SessionFrame_LoopbackHttpRequest:
					reqCopy := proto.Clone(p.LoopbackHttpRequest).(*pb.LoopbackHTTPRequest)
					loopbackWG.Add(1)
					go func() {
						defer loopbackWG.Done()
						lbStart := time.Now()
						var lbResp *pb.LoopbackHTTPResponse
						rejected := false
						var dialHosts []string
						var allowErr error
						if lbPolicy.NeedsLiveDiscoveredVerification() {
							if verifyErr := listenerWatcher.VerifyNow(attemptCtx); verifyErr != nil {
								allowErr = fmt.Errorf("loopback replay rejected: unable to verify active child loopback listener: %w", verifyErr)
							}
						}
						if allowErr == nil {
							dialHosts, allowErr = lbPolicy.Authorize(reqCopy)
						}
						if allowErr != nil {
							rejected = true
							lbResp = &pb.LoopbackHTTPResponse{
								CorrelationId: reqCopy.CorrelationId,
								ErrorMessage:  allowErr.Error(),
							}
						} else {
							lbResp = replayLoopbackHTTPWithDialHosts(attemptCtx, reqCopy, dialHosts)
						}
						loopbacksReplayed.Add(1)
						logHelperEventFields(requestID, "loopback_replayed", nil,
							fmt.Sprintf("attempt=%d", attempt),
							fmt.Sprintf("port=%d", reqCopy.Port),
							fmt.Sprintf("status=%d", lbResp.StatusCode),
							fmt.Sprintf("duration_ms=%d", time.Since(lbStart).Milliseconds()),
							fmt.Sprintf("rejected=%t", rejected),
							fmt.Sprintf("has_error=%t", strings.TrimSpace(lbResp.ErrorMessage) != ""),
						)
						if err := sendFrame(&pb.SessionFrame{
							Payload: &pb.SessionFrame_LoopbackHttpResponse{
								LoopbackHttpResponse: lbResp,
							},
						}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED); err != nil {
							logHelperEvent(requestID, "send_loopback_response_failed", err)
						}
					}()
				case *pb.SessionFrame_AbortAttempt:
					logHelperEventFields(requestID, "attempt_abort_frame", nil, fmt.Sprintf("attempt=%d", attempt))
					killChildGroup()
				}
			}
			return true
		}

		if len(initialReady) > 0 {
			if !dispatchEntries(initialReady) {
				return
			}
		}

		gapTick := time.NewTicker(100 * time.Millisecond)
		defer gapTick.Stop()

		for {
			select {
			case <-attemptCtx.Done():
				return
			case now := <-gapTick.C:
				if attemptBuf.HasGap() && now.Sub(attemptBuf.GapSince()) >= reorderGapTimeout {
					logHelperEventFields(requestID, "reorder_gap_timeout", errReorderGapTimeout, fmt.Sprintf("attempt=%d", attempt))
					killChildGroup()
					return
				}
			case item, ok := <-inbound:
				if !ok {
					readErrMu.Lock()
					wsReadErr = errors.New("host session closed")
					readErrMu.Unlock()
					killChildGroup()
					return
				}
				if item.err != nil {
					readErrMu.Lock()
					wsReadErr = item.err
					readErrMu.Unlock()
					killChildGroup()
					return
				}
				if item.closed != nil {
					switch item.closed.Reason {
					case pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED:
						if item.closed.Attempt > 0 && item.closed.Attempt < attempt {
							// Stale or duplicate abort for an earlier attempt; ignore so the active attempt continues.
							logHelperEventFields(requestID, "attempt_aborted_stale_ignored", nil,
								fmt.Sprintf("aborted_attempt=%d", item.closed.Attempt),
								fmt.Sprintf("active_attempt=%d", attempt),
							)
							continue
						}
						if item.closed.Attempt > highestAbortedAttempt.Load() {
							highestAbortedAttempt.Store(item.closed.Attempt)
						}
						// Peer app disconnected or attempt lease expired; abort command and keep host WS ready.
						logHelperEventFields(requestID, "attempt_aborted_signal", nil,
							fmt.Sprintf("aborted_attempt=%d", item.closed.Attempt),
							fmt.Sprintf("attempt=%d", attempt),
						)
						killChildGroup()
						return
					default:
						readErrMu.Lock()
						wsReadErr = &socketClosedError{Reason: item.closed.Reason, Detail: item.closed.Detail}
						readErrMu.Unlock()
						killChildGroup()
						return
					}
				}
				if item.attempt < attempt {
					continue
				}
				if item.attempt > attempt {
					// A newer attempt already started on the relay (e.g., after lease expiry
					// before ATTEMPT_ABORTED(attempt) reached this helper). Preserve the frame
					// for the outer pre-cipher loop and terminate this superseded attempt.
					logHelperEventFields(requestID, "attempt_superseded_by_newer_frame", nil,
						fmt.Sprintf("active_attempt=%d", attempt),
						fmt.Sprintf("newer_attempt=%d", item.attempt),
					)
					readErrMu.Lock()
					deferred = append(deferred, item)
					readErrMu.Unlock()
					killChildGroup()
					return
				}
				ready, pushErr := attemptBuf.Push(item.entry, time.Now())
				if pushErr != nil {
					logHelperEventFields(requestID, "reorder_window_exceeded", pushErr, fmt.Sprintf("attempt=%d", attempt))
					killChildGroup()
					return
				}
				if len(ready) > 0 {
					if !dispatchEntries(ready) {
						return
					}
				}
			}
		}
	}()

	// Wait for command exit and drain PTY/shim output.
	waitErr := cmd.Wait()
	listenerWatcher.Stop()
	lbPolicy.SetDiscoveredListeners(nil)
	killTimerMu.Lock()
	childExited = true
	wasAborted := abortRequested
	if killTimer != nil {
		killTimer.Stop()
	}
	killTimerMu.Unlock()
	stopParentCancelWatch()

	// Ensure no orphaned grandchildren survive an abort or disconnect.
	if (wasAborted || connCtx.Err() != nil) && cmd.Process != nil {
		pgid := -cmd.Process.Pid
		if syscall.Kill(pgid, 0) == nil {
			_ = syscall.Kill(pgid, syscall.SIGTERM)
			deadline := time.Now().Add(1500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if syscall.Kill(pgid, 0) != nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if syscall.Kill(pgid, 0) == nil {
				_ = syscall.Kill(pgid, syscall.SIGKILL)
			}
		}
	}

	shim.Close()
	if shim.Dropped() > 0 {
		logHelperEvent(requestID, "shim_urls_dropped", nil)
	}
	ptyDone := make(chan struct{})
	go func() {
		ioWG.Wait()
		close(ptyDone)
	}()
	select {
	case <-ptyDone:
	case <-time.After(2 * time.Second):
		_ = ptmx.Close()
		<-ptyDone
	}

	// Stop inbound dispatch cleanly (WebSocket remains open).
	cancelAttempt()
	inboundWG.Wait()

	readErrMu.Lock()
	rErr := wsReadErr
	deferredOut := deferred
	readErrMu.Unlock()

	exitCode := 0
	errMsg := ""
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
			errMsg = fmt.Sprintf("command exited with code %d", exitCode)
		} else {
			exitCode = -1
			errMsg = waitErr.Error()
		}
	}

	attemptDurationMs := time.Since(attemptStartedAt).Milliseconds()
	outcome := pb.CommandOutcome_COMMAND_OUTCOME_FAILED
	if exitCode == 0 && rErr == nil && !wasAborted {
		outcome = pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED
	}
	if rErr != nil {
		logHelperEventFields(requestID, "command_exited", rErr,
			fmt.Sprintf("attempt=%d", attempt),
			fmt.Sprintf("exit_code=%d", exitCode),
			fmt.Sprintf("duration_ms=%d", attemptDurationMs),
			fmt.Sprintf("aborted=%t", wasAborted),
			fmt.Sprintf("terminal_bytes=%d", terminalBytes.Load()),
			fmt.Sprintf("urls=%d", urlsCaptured.Load()),
			fmt.Sprintf("loopbacks=%d", loopbacksReplayed.Load()),
			"outcome=aborted",
		)
		return false, highestAbortedAttempt.Load(), deferredOut, rErr
	}
	sendMu.Lock()
	confirmedCompleted, confirmErr := sendAndConfirmCommandExited(connCtx, hs, client, sessCipher, requestID, attempt, int32(exitCode), errMsg, outcome)
	sendMu.Unlock()
	if outcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
		logHelperEventFields(requestID, "command_exited", confirmErr,
			fmt.Sprintf("attempt=%d", attempt),
			"exit_code=0",
			fmt.Sprintf("duration_ms=%d", attemptDurationMs),
			fmt.Sprintf("aborted=%t", wasAborted),
			fmt.Sprintf("terminal_bytes=%d", terminalBytes.Load()),
			fmt.Sprintf("urls=%d", urlsCaptured.Load()),
			fmt.Sprintf("loopbacks=%d", loopbacksReplayed.Load()),
			"outcome=completed",
		)
		return confirmedCompleted, highestAbortedAttempt.Load(), deferredOut, confirmErr
	}
	logHelperEventFields(requestID, fmt.Sprintf("command_exited_nonzero_%d", exitCode), confirmErr,
		fmt.Sprintf("attempt=%d", attempt),
		fmt.Sprintf("exit_code=%d", exitCode),
		fmt.Sprintf("duration_ms=%d", attemptDurationMs),
		fmt.Sprintf("aborted=%t", wasAborted),
		fmt.Sprintf("terminal_bytes=%d", terminalBytes.Load()),
		fmt.Sprintf("urls=%d", urlsCaptured.Load()),
		fmt.Sprintf("loopbacks=%d", loopbacksReplayed.Load()),
		"outcome=failed",
	)
	return confirmedCompleted, highestAbortedAttempt.Load(), deferredOut, confirmErr
}
