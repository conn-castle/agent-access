package cli

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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
)

var (
	completedConfirmTimeout       = 3 * time.Second
	hostWSKeepaliveInterval       = 30 * time.Second
	hostWSPingTimeout             = 10 * time.Second
	hostWSMaxMissedPings          = 3
	urlWrapIdleFlushDelay         = 150 * time.Millisecond
	helperLogMaxBytes       int64 = 512 * 1024
	helperLogMu             sync.Mutex
)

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

	rec, err := client.GetRequest(ctx, requestID, 0)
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
	backoff := 250 * time.Millisecond

	for {
		if ctx.Err() != nil {
			logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
			return ctx.Err()
		}
		if helperCtx.Err() != nil || time.Now().Unix() >= rec.ExpiresAt {
			logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
			return nil
		}
		cur, err := client.GetRequest(helperCtx, requestID, 0)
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
			sleep := backoff
			if untilExpiry := time.Until(time.Unix(rec.ExpiresAt, 0)); untilExpiry <= 0 {
				logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
				return nil
			} else if untilExpiry < sleep {
				sleep = untilExpiry
			}
			select {
			case <-ctx.Done():
				logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
				return ctx.Err()
			case <-helperCtx.Done():
				logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
				return nil
			case <-time.After(sleep):
				if backoff < 5*time.Second {
					backoff *= 2
				}
				continue
			}
		}
		if protocol.IsTerminalState(cur.State) || time.Now().Unix() >= cur.ExpiresAt {
			logHelperEventFields(requestID, "helper_exited", nil, "reason=terminal_state", "state="+protocol.FormatRequestState(cur.State))
			return nil
		}

		hostNonce := make([]byte, protocol.SessionNonceSize)
		if _, err := rand.Read(hostNonce); err != nil {
			return fmt.Errorf("generate host nonce: %w", err)
		}

		conn, err := client.DialHostSession(helperCtx, requestID, hostNonce)
		if err != nil {
			if ctx.Err() != nil {
				logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
				return ctx.Err()
			}
			if helperCtx.Err() != nil || errors.Is(err, protocol.ErrExpired) || time.Now().Unix() >= cur.ExpiresAt {
				logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
				return nil
			}
			logHelperEvent(requestID, "dial_host_session_retry", err)
			sleep := backoff
			if untilExpiry := time.Until(time.Unix(cur.ExpiresAt, 0)); untilExpiry <= 0 {
				logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
				return nil
			} else if untilExpiry < sleep {
				sleep = untilExpiry
			}
			select {
			case <-ctx.Done():
				logHelperEventFields(requestID, "helper_exited", ctx.Err(), "reason=canceled")
				return ctx.Err()
			case <-helperCtx.Done():
				logHelperEventFields(requestID, "helper_exited", nil, "reason=expired")
				return nil
			case <-time.After(sleep):
				if backoff < 5*time.Second {
					backoff *= 2
				}
				continue
			}
		}
		connStart := time.Now()
		attemptBefore := highestAttempt
		logHelperEventFields(requestID, "ws_connected", nil, fmt.Sprintf("highest_attempt=%d", highestAttempt))
		done, err := serveHostConnection(helperCtx, conn, client, hostKey, requestID, hostNonce, payload.Command, &highestAttempt, keepaliveInterval, keepaliveTimeout)
		_ = conn.Close(websocket.StatusNormalClosure, "")
		connDurationMs := time.Since(connStart).Milliseconds()
		if done {
			logHelperEventFields(requestID, "helper_exited", nil,
				"reason=completed",
				fmt.Sprintf("duration_ms=%d", connDurationMs),
				fmt.Sprintf("highest_attempt=%d", highestAttempt),
			)
			return nil
		}
		if time.Since(connStart) >= 5*time.Second || highestAttempt > attemptBefore {
			backoff = 250 * time.Millisecond
		}
		fastReconnect := false
		if err != nil {
			var closeErr websocket.CloseError
			if errors.As(err, &closeErr) {
				switch closeErr.Code {
				case protocol.CloseCodeRequestTerminal:
					logHelperEventFields(requestID, "helper_exited", err, "reason=ws_terminal", fmt.Sprintf("duration_ms=%d", connDurationMs))
					return nil
				case protocol.CloseCodeReplaced:
					logHelperEventFields(requestID, "session_replaced", err, fmt.Sprintf("duration_ms=%d", connDurationMs))
					return nil
				case protocol.CloseCodeAttemptAborted:
					logHelperEventFields(requestID, "attempt_aborted", err, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
					fastReconnect = true
				default:
					logHelperEventFields(requestID, "host_session_closed", err, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
				}
			} else {
				logHelperEventFields(requestID, "host_session_error", err, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
			}
		} else {
			logHelperEventFields(requestID, "ws_disconnected", nil, fmt.Sprintf("duration_ms=%d", connDurationMs), fmt.Sprintf("attempt=%d", highestAttempt))
		}
		if !fastReconnect {
			sleep := backoff
			if untilExpiry := time.Until(time.Unix(cur.ExpiresAt, 0)); untilExpiry <= 0 {
				return nil
			} else if untilExpiry < sleep {
				sleep = untilExpiry
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-helperCtx.Done():
				return nil
			case <-time.After(sleep):
				if backoff < 5*time.Second {
					backoff *= 2
				}
			}
		}
	}
}

type wsReadItem struct {
	wf  *pb.WireFrame
	err error
}

type loopbackTarget struct {
	host string
	port uint32
	path string
}

type attemptLoopbackPolicy struct {
	mu                     sync.Mutex
	capturedCount          int
	allowedTargets         map[loopbackTarget]struct{}
	pastedFallbackEligible bool
	pastedFallbackUsed     bool
}

func newAttemptLoopbackPolicy() *attemptLoopbackPolicy {
	return &attemptLoopbackPolicy{
		allowedTargets: make(map[loopbackTarget]struct{}),
	}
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
	if req == nil {
		return errors.New("loopback request is required")
	}
	if !strings.HasPrefix(req.PathAndQuery, "/") {
		return fmt.Errorf("loopback replay rejected: path_and_query must start with '/', got %q", req.PathAndQuery)
	}
	authHost, authPort, err := parseLoopbackAuthority(req.HostHeader)
	if err != nil {
		return fmt.Errorf("loopback replay rejected: invalid host_header: %w", err)
	}
	if authPort != req.Port {
		return fmt.Errorf("loopback replay rejected: host_header port %d does not match request port %d", authPort, req.Port)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.capturedCount == 0 {
		return errors.New("loopback replay rejected: no auth URL captured in active attempt")
	}
	if len(p.allowedTargets) > 0 {
		path := requestTargetPath(req.PathAndQuery)
		if _, ok := p.allowedTargets[loopbackTarget{host: authHost, port: req.Port, path: path}]; !ok {
			return fmt.Errorf("loopback replay rejected: host %q port %d path %q is not bound to captured redirect_uri", authHost, req.Port, path)
		}
		return nil
	}
	if p.pastedFallbackEligible && !p.pastedFallbackUsed {
		if req.Method != "GET" && req.Method != "POST" {
			return fmt.Errorf("loopback replay rejected: pasted fallback method %q not permitted", req.Method)
		}
		p.pastedFallbackUsed = true
		return nil
	}
	if p.pastedFallbackUsed {
		return errors.New("loopback replay rejected: pasted fallback already used")
	}
	return errors.New("loopback replay rejected: no eligible loopback target or pasted fallback")
}

func confirmCompletedWithRelay(ctx context.Context, client *Client, requestID string) bool {
	if client == nil {
		return false
	}
	pollCtx, cancel := context.WithTimeout(ctx, completedConfirmTimeout)
	defer cancel()

	for {
		cur, err := client.GetRequest(pollCtx, requestID, 0)
		if err == nil {
			if cur.State == pb.RequestState_REQUEST_STATE_COMPLETED || protocol.IsTerminalState(cur.State) {
				return true
			}
		} else if errors.Is(err, protocol.ErrExpired) {
			return true
		} else {
			var cliErr *CLIError
			if errors.As(err, &cliErr) && (cliErr.Code == ErrCodeNotFound || cliErr.Code == ErrCodeNotPaired) {
				return false
			}
		}
		select {
		case <-pollCtx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func startHostWSKeepalive(parentCtx context.Context, conn *websocket.Conn, interval, pingTimeout time.Duration) func() {
	return startHostWSKeepaliveWithLogging(parentCtx, conn, "", interval, pingTimeout, hostWSMaxMissedPings)
}

func startHostWSKeepaliveWithLogging(
	parentCtx context.Context,
	conn *websocket.Conn,
	requestID string,
	interval time.Duration,
	pingTimeout time.Duration,
	maxMissed int,
) func() {
	if interval <= 0 {
		return func() {}
	}
	if pingTimeout <= 0 {
		pingTimeout = 10 * time.Second
	}
	if maxMissed <= 0 {
		maxMissed = 3
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		missed := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pingStart := time.Now()
				pCtx, pCancel := context.WithTimeout(ctx, pingTimeout)
				err := conn.Ping(pCtx)
				pCancel()
				if err == nil {
					missed = 0
					if requestID != "" {
						logHelperEventFields(requestID, "ws_ping_ok", nil,
							fmt.Sprintf("rtt_ms=%d", time.Since(pingStart).Milliseconds()),
						)
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				missed++
				if errors.Is(err, context.DeadlineExceeded) && missed < maxMissed {
					if requestID != "" {
						logHelperEventFields(requestID, "ws_keepalive_timeout", err,
							fmt.Sprintf("missed=%d", missed),
							fmt.Sprintf("max_missed=%d", maxMissed),
						)
					}
					continue
				}
				if requestID != "" {
					logHelperEventFields(requestID, "ws_keepalive_failed", err,
						fmt.Sprintf("missed=%d", missed),
					)
				}
				_ = conn.Close(websocket.StatusGoingAway, "keepalive ping failed")
				return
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
		// Find CSI final byte (0x40..0x7E).
		end := -1
		for j := i + 2; j < len(data); j++ {
			b := data[j]
			if b >= 0x40 && b <= 0x7e {
				end = j
				break
			}
			// Guard against malformed/non-CSI bytes.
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

func serveHostConnection(
	ctx context.Context,
	conn *websocket.Conn,
	client *Client,
	hostKey []byte,
	requestID string,
	hostNonce []byte,
	command []string,
	highestAttempt *uint32,
	keepaliveInterval time.Duration,
	keepaliveTimeout time.Duration,
) (terminal bool, err error) {
	if len(hostNonce) != protocol.SessionNonceSize {
		return false, fmt.Errorf("host_nonce must be %d bytes, got %d", protocol.SessionNonceSize, len(hostNonce))
	}
	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	stopKeepalive := startHostWSKeepaliveWithLogging(connCtx, conn, requestID, keepaliveInterval, keepaliveTimeout, hostWSMaxMissedPings)
	defer stopKeepalive()

	// Single reader goroutine owns conn.Read so per-attempt cancellation never
	// tears down a healthy WebSocket connection.
	inbound := make(chan wsReadItem, 64)
	go func() {
		defer close(inbound)
		for {
			msgType, data, readErr := conn.Read(connCtx)
			if readErr != nil {
				inbound <- wsReadItem{err: readErr}
				return
			}
			if msgType != websocket.MessageBinary {
				continue
			}
			var wf pb.WireFrame
			if err := protocol.UnmarshalStrict(data, &wf, protocol.ValidateWireFrame); err != nil {
				logHelperEvent(requestID, "invalid_wire_frame", err)
				continue
			}
			if wf.RequestId != requestID || wf.Direction != pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST {
				continue
			}
			inbound <- wsReadItem{wf: &wf}
		}
	}()

	for item := range inbound {
		if item.err != nil {
			return false, item.err
		}
		wf := item.wf
		if wf.Attempt <= *highestAttempt {
			// Reject attempt replay so AES-GCM nonces/keys can never be reused.
			logHelperEvent(requestID, "attempt_replay_rejected", nil)
			continue
		}
		if len(wf.HostNonce) != protocol.SessionNonceSize || len(wf.AppNonce) != protocol.SessionNonceSize || !hmac.Equal(wf.HostNonce, hostNonce) {
			logHelperEvent(requestID, "session_nonce_mismatch", nil)
			continue
		}

		sessCipher, err := e2ee.NewSessionCipher(hostKey, requestID, wf.Attempt, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hostNonce, wf.AppNonce)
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
		if !hmac.Equal(startCmd.HostNonce, hostNonce) || !hmac.Equal(startCmd.AppNonce, wf.AppNonce) {
			logHelperEvent(requestID, "start_command_nonce_mismatch", nil)
			continue
		}
		*highestAttempt = wf.Attempt

		completed, readErr := runPTYAttempt(connCtx, conn, client, requestID, wf.Attempt, inbound, sessCipher, command, startCmd)
		if completed {
			return true, nil
		}
		if readErr != nil {
			return false, readErr
		}
		// Recoverable failure on live connection: stay connected for next Ready attempt.
	}
	return false, nil
}

func runPTYAttempt(
	connCtx context.Context,
	conn *websocket.Conn,
	client *Client,
	requestID string,
	attempt uint32,
	inbound <-chan wsReadItem,
	sessCipher *e2ee.SessionCipher,
	command []string,
	startCmd *pb.StartCommand,
) (completed bool, connErr error) {
	attemptStartedAt := time.Now()
	var terminalBytes atomic.Uint64
	var urlsCaptured atomic.Uint64
	var loopbacksReplayed atomic.Uint64
	attemptCtx, cancelAttempt := context.WithCancel(connCtx)
	defer cancelAttempt()

	var writeMu sync.Mutex
	sendFrame := func(frame *pb.SessionFrame, outcome pb.CommandOutcome) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		wf, err := sessCipher.Seal(frame, outcome)
		if err != nil {
			return err
		}
		raw, err := proto.Marshal(wf)
		if err != nil {
			return err
		}
		writeCtx, cancel := context.WithTimeout(connCtx, 10*time.Second)
		defer cancel()
		return conn.Write(writeCtx, websocket.MessageBinary, raw)
	}

	shim, err := NewURLShim()
	if err != nil {
		logHelperEvent(requestID, "url_shim_failed", err)
		if sendErr := sendFrame(&pb.SessionFrame{
			Payload: &pb.SessionFrame_CommandExited{
				CommandExited: &pb.CommandExited{ExitCode: -1, ErrorMessage: err.Error()},
			},
		}, pb.CommandOutcome_COMMAND_OUTCOME_FAILED); sendErr != nil {
			logHelperEvent(requestID, "send_command_exited_failed", sendErr)
			return false, sendErr
		}
		return false, nil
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
		if sendErr := sendFrame(&pb.SessionFrame{
			Payload: &pb.SessionFrame_CommandExited{
				CommandExited: &pb.CommandExited{ExitCode: -1, ErrorMessage: fmt.Sprintf("start command: %v", err)},
			},
		}, pb.CommandOutcome_COMMAND_OUTCOME_FAILED); sendErr != nil {
			logHelperEvent(requestID, "send_command_exited_failed", sendErr)
			return false, sendErr
		}
		return false, nil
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

	emitCapturedURL := func(u, source string) {
		hasLoopback := lbPolicy.RecordCapturedURL(u)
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

	var ioWG sync.WaitGroup
	// 1. Stream PTY output, respond to terminal status queries, and extract terminal URLs.
	ioWG.Add(1)
	go func() {
		defer ioWG.Done()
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

				_ = sendFrame(&pb.SessionFrame{
					Payload: &pb.SessionFrame_TerminalOutput{
						TerminalOutput: &pb.TerminalOutput{Data: chunk},
					},
				}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)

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

	// 3. Dispatch inbound app frames while command runs.
	var readErrMu sync.Mutex
	var wsReadErr error
	var inboundWG sync.WaitGroup
	inboundWG.Add(1)
	go func() {
		defer inboundWG.Done()
		var loopbackWG sync.WaitGroup
		defer loopbackWG.Wait()
		for {
			select {
			case <-attemptCtx.Done():
				return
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
				frame, err := sessCipher.Open(item.wf)
				if err != nil {
					continue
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
						if err := lbPolicy.Allows(reqCopy); err != nil {
							rejected = true
							lbResp = &pb.LoopbackHTTPResponse{
								CorrelationId: reqCopy.CorrelationId,
								ErrorMessage:  err.Error(),
							}
						} else {
							lbResp = ReplayLoopbackHTTP(attemptCtx, reqCopy)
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
		}
	}()

	// Wait for command exit and drain PTY/shim output.
	waitErr := cmd.Wait()
	killTimerMu.Lock()
	childExited = true
	wasAborted := abortRequested
	if killTimer != nil {
		killTimer.Stop()
	}
	killTimerMu.Unlock()
	stopParentCancelWatch()

	// Ensure no orphaned grandchildren (e.g. callback HTTP servers spawned by a
	// shell/Python wrapper) survive an abort or disconnect.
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
	if exitCode == 0 && rErr == nil {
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
		return false, rErr
	}
	sendErr := sendFrame(&pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{
			CommandExited: &pb.CommandExited{
				ExitCode:     int32(exitCode),
				ErrorMessage: errMsg,
			},
		},
	}, outcome)
	if sendErr != nil {
		logHelperEvent(requestID, "send_command_exited_failed", sendErr)
		return false, sendErr
	}
	if outcome == pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED {
		logHelperEventFields(requestID, "command_exited", nil,
			fmt.Sprintf("attempt=%d", attempt),
			"exit_code=0",
			fmt.Sprintf("duration_ms=%d", attemptDurationMs),
			fmt.Sprintf("aborted=%t", wasAborted),
			fmt.Sprintf("terminal_bytes=%d", terminalBytes.Load()),
			fmt.Sprintf("urls=%d", urlsCaptured.Load()),
			fmt.Sprintf("loopbacks=%d", loopbacksReplayed.Load()),
			"outcome=completed",
		)
		if confirmCompletedWithRelay(connCtx, client, requestID) {
			return true, nil
		}
		logHelperEvent(requestID, "completion_not_confirmed", nil)
		return false, nil
	}
	logHelperEventFields(requestID, fmt.Sprintf("command_exited_nonzero_%d", exitCode), nil,
		fmt.Sprintf("attempt=%d", attempt),
		fmt.Sprintf("exit_code=%d", exitCode),
		fmt.Sprintf("duration_ms=%d", attemptDurationMs),
		fmt.Sprintf("aborted=%t", wasAborted),
		fmt.Sprintf("terminal_bytes=%d", terminalBytes.Load()),
		fmt.Sprintf("urls=%d", urlsCaptured.Load()),
		fmt.Sprintf("loopbacks=%d", loopbacksReplayed.Load()),
		"outcome=failed",
	)
	return false, nil
}
