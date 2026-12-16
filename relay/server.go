package relay

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

const (
	ContentTypeProtobuf = protocol.ContentTypeProtobuf
	maxHTTPBodyBytes    = 1 * 1024 * 1024 // 1 MiB.
	maxWaitSeconds      = 60
)

// AppleAuthVerifier verifies Sign in with Apple identity tokens and revokes
// Apple authorization codes during account deletion.
type AppleAuthVerifier interface {
	VerifyIdentityToken(ctx context.Context, token string) (subject string, err error)
	RevokeAuthorizationCode(ctx context.Context, expectedAppleSubject, authorizationCode string) error
}

// VerifiedTransaction holds the verified fields extracted from an App Store
// StoreKit 2 signed transaction JWS or App Store Server API response.
type VerifiedTransaction struct {
	OriginalTransactionID string
	AppAccountToken       string
	EntitledUntil         time.Time
	ProductID             string
	Revoked               bool
	Active                bool
	Environment           string
	SignedDate            time.Time
}

// AppStoreNotification holds the verified fields extracted from an App Store
// Server Notifications v2 signedPayload.
type AppStoreNotification struct {
	NotificationType string
	Subtype          string
	NotificationUUID string
	Environment      string
	SignedDate       time.Time
	Ignored          bool
	Transaction      *VerifiedTransaction
}

// AppStoreVerifier verifies StoreKit 2 signed transaction JWS payloads,
// queries the App Store Server API, and verifies App Store Server Notifications v2.
type AppStoreVerifier interface {
	VerifySignedTransaction(ctx context.Context, signedJWS string) (*VerifiedTransaction, error)
	QueryLatestTransaction(ctx context.Context, originalTransactionID string) (*VerifiedTransaction, error)
	VerifyNotificationV2(ctx context.Context, signedPayload string) (*AppStoreNotification, error)
}

// Config controls relay timings and optional dev-only helpers.
type Config struct {
	MacLeaseTTL          time.Duration
	MacAckTimeout        time.Duration
	EscalateDelay        time.Duration
	RequestLifetime      time.Duration
	PairingLifetime      time.Duration
	ReadyLeaseTTL        time.Duration
	TickInterval         time.Duration
	WSKeepaliveInterval  time.Duration
	WSKeepaliveTimeout   time.Duration
	WSKeepaliveMaxMissed int
	EnableDevAuth        bool
	RequireSealedReader  bool
	ExpectedProductID    string
	ReleaseRevision      string
	MinCLIVersion        string
	LatestCLIVersion     string
	CLIReleasesLatestURL string
	CLIVersionCacheTTL   time.Duration
	AppleAuthVerifier    AppleAuthVerifier
	AppStoreVerifier     AppStoreVerifier
}

func DefaultConfig() Config {
	return Config{
		MacLeaseTTL:          45 * time.Second,
		MacAckTimeout:        10 * time.Second,
		EscalateDelay:        5 * time.Minute,
		RequestLifetime:      24 * time.Hour,
		PairingLifetime:      10 * time.Minute,
		ReadyLeaseTTL:        30 * time.Second,
		TickInterval:         250 * time.Millisecond,
		WSKeepaliveInterval:  30 * time.Second,
		WSKeepaliveTimeout:   defaultWSPingTimeout,
		WSKeepaliveMaxMissed: defaultWSMaxMissedPings,
		EnableDevAuth:        false,
		ExpectedProductID:    "com.conncastle.agentaccess.pro.yearly",
	}
}

type requeryCall struct {
	done chan struct{}
	ent  *pb.EntitlementStatus
	err  error
}

// Server serves the Agent Access HTTP (Protobuf) + WebSocket blind relay.
type Server struct {
	store            Store
	clock            Clock
	notifier         Notifier
	logger           *slog.Logger
	cfg              Config
	appleVerifier    AppleAuthVerifier
	appStoreVerifier AppStoreVerifier
	cliVersions      *cliVersionTracker
	hub              *sessionHub
	scheduler        *Scheduler
	mux              *http.ServeMux

	userWaitersMu sync.Mutex
	userWaiters   map[string]map[chan struct{}]struct{}

	requeryMu       sync.Mutex
	requeryInFlight map[string]*requeryCall

	shutdownOnce sync.Once
	shuttingDown chan struct{}
}

func NewServer(store Store, clock Clock, notifier Notifier, logger *slog.Logger, cfg Config) *Server {
	if store == nil {
		store = NewMemoryStore()
	}
	if clock == nil {
		clock = RealClock{}
	}
	if notifier == nil {
		notifier = noopNotifier{}
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	defaults := DefaultConfig()
	if cfg.MacLeaseTTL <= 0 {
		cfg.MacLeaseTTL = defaults.MacLeaseTTL
	}
	if cfg.MacAckTimeout <= 0 {
		cfg.MacAckTimeout = defaults.MacAckTimeout
	}
	if cfg.EscalateDelay <= 0 {
		cfg.EscalateDelay = defaults.EscalateDelay
	}
	if cfg.RequestLifetime <= 0 {
		cfg.RequestLifetime = defaults.RequestLifetime
	}
	if cfg.PairingLifetime <= 0 {
		cfg.PairingLifetime = defaults.PairingLifetime
	}
	if cfg.ReadyLeaseTTL <= 0 {
		cfg.ReadyLeaseTTL = defaults.ReadyLeaseTTL
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = defaults.TickInterval
	}
	if cfg.WSKeepaliveInterval <= 0 {
		cfg.WSKeepaliveInterval = defaults.WSKeepaliveInterval
	}
	if cfg.WSKeepaliveTimeout <= 0 {
		cfg.WSKeepaliveTimeout = defaults.WSKeepaliveTimeout
	}
	if cfg.WSKeepaliveMaxMissed <= 0 {
		cfg.WSKeepaliveMaxMissed = defaults.WSKeepaliveMaxMissed
	}
	if strings.TrimSpace(cfg.ExpectedProductID) == "" {
		cfg.ExpectedProductID = defaults.ExpectedProductID
	}

	appleVerifier := cfg.AppleAuthVerifier
	if appleVerifier == nil && cfg.EnableDevAuth {
		appleVerifier = devAppleAuthVerifier{}
	}
	appStoreVerifier := cfg.AppStoreVerifier
	if appStoreVerifier == nil && cfg.EnableDevAuth {
		appStoreVerifier = newDevAppStoreVerifier(clock)
	} else if devV, ok := appStoreVerifier.(devAppStoreVerifier); ok {
		appStoreVerifier = newDevAppStoreVerifier(devV.clock)
	}

	s := &Server{
		store:            store,
		clock:            clock,
		notifier:         notifier,
		logger:           logger,
		cfg:              cfg,
		appleVerifier:    appleVerifier,
		appStoreVerifier: appStoreVerifier,
		cliVersions:      newCLIVersionTracker(cfg, clock),
		mux:              http.NewServeMux(),
		userWaiters:      make(map[string]map[chan struct{}]struct{}),
		requeryInFlight:  make(map[string]*requeryCall),
		shuttingDown:     make(chan struct{}),
	}
	s.hub = newSessionHub(func(reqID string, attempt uint32) {
		if released, err := store.ReleaseReadyLock(context.Background(), reqID, attempt, clock.Now()); err == nil && released != nil {
			s.hub.notifyWaiters(reqID)
			s.notifyUserWaiters(released.UserId)
			s.scheduler.Step(context.Background())
		}
	})
	s.scheduler = NewScheduler(store, clock, notifier, logger, cfg, s.hub.TryReleaseStaleAttempt, func(reqID string, rec *pb.AuthRequestRecord) {
		s.hub.notifyWaiters(reqID)
		if rec != nil {
			s.notifyUserWaiters(rec.UserId)
		}
		if rec != nil && protocol.IsTerminalState(rec.State) {
			s.hub.closeTerminal(reqID, CloseCodeRequestTerminal, protocol.FormatRequestState(rec.State))
		}
	})
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.recoverMiddleware(s.cliVersionMiddleware(s.mux))
}

// Shutdown initiates graceful drain for ECS/rolling deploys: marks /healthz
// unhealthy, wakes all active long-poll handlers to return current state
// cleanly, and closes live WebSocket sessions with 1001 Going Away.
func (s *Server) Shutdown() {
	s.shutdownOnce.Do(func() {
		close(s.shuttingDown)
		s.hub.CloseAll(websocket.StatusGoingAway, "server shutting down")
	})
}

func (s *Server) isShuttingDown() bool {
	select {
	case <-s.shuttingDown:
		return true
	default:
		return false
	}
}

type statusTrackingWriter struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
	hijacked    bool
}

func (w *statusTrackingWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusTrackingWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func (w *statusTrackingWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *statusTrackingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err == nil {
		w.hijacked = true
	}
	return conn, rw, err
}

func (w *statusTrackingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func safeRouteLabel(r *http.Request) string {
	pattern := strings.TrimSpace(r.Pattern)
	if pattern == "" {
		return "unmatched"
	}
	if _, path, ok := strings.Cut(pattern, " "); ok && path != "" {
		return path
	}
	return pattern
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		tw := &statusTrackingWriter{ResponseWriter: w}
		panicked := false
		defer func() {
			route := safeRouteLabel(r)
			if rec := recover(); rec != nil {
				panicked = true
				// Log only safe routing metadata; never log auth headers, tokens, or payloads.
				s.logger.Error("recovered http handler panic",
					slog.String("event", "http_panic"),
					slog.String("method", r.Method),
					slog.String("route", route),
				)
				if !tw.wroteHeader && !tw.hijacked {
					s.writeError(tw, http.StatusInternalServerError, pb.ErrorCode_ERROR_CODE_UNSPECIFIED, "internal error")
				}
			}

			status := tw.status
			if status == 0 && !tw.hijacked {
				status = http.StatusOK
			}
			// Suppress noisy healthy ALB health checks; always log non-200 healthz.
			if r.Method == http.MethodGet && route == "/healthz" && status == http.StatusOK && !panicked {
				return
			}
			clientCanceled := errors.Is(r.Context().Err(), context.Canceled)
			attrs := []any{
				slog.String("event", "http_request"),
				slog.String("method", r.Method),
				slog.String("route", route),
				slog.Int("status", status),
				slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				slog.Int("bytes", tw.bytes),
			}
			if tw.hijacked {
				attrs = append(attrs, slog.Bool("hijacked", true))
			}
			if clientCanceled {
				attrs = append(attrs, slog.Bool("client_canceled", true))
			}
			if r.URL.Query().Get("wait_seconds") != "" {
				attrs = append(attrs, slog.Bool("long_poll", true))
			}
			if status >= http.StatusInternalServerError || clientCanceled {
				s.logger.Warn("http request", attrs...)
			} else if route == "unmatched" && status == http.StatusNotFound && !panicked {
				// Avoid drowning production CloudWatch logs with random internet 404 scanner probes.
				s.logger.Debug("http request", attrs...)
			} else {
				s.logger.Info("http request", attrs...)
			}
		}()
		next.ServeHTTP(tw, r)
	})
}

// StepScheduler runs one deterministic scheduler tick (also invoked periodically
// by RunScheduler).
func (s *Server) StepScheduler(ctx context.Context) {
	s.scheduler.Step(ctx)
}

// RunScheduler runs the background timer sweep until ctx is cancelled.
func (s *Server) RunScheduler(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.TickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.scheduler.Step(ctx)
		}
	}
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if s.isShuttingDown() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("draining\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.HandleFunc("GET /v1/cli/version", s.handleCLIVersion)

	// Local dev-only session and un-revoked delete helpers (never enabled by default).
	if s.cfg.EnableDevAuth {
		s.mux.HandleFunc("POST /v1/dev/session", s.handleDevSession)
		s.mux.HandleFunc("DELETE /v1/account", s.requireAuth(s.handleDeleteAccount))
	}

	// Sign in with Apple & App Store billing.
	s.mux.HandleFunc("POST /v1/auth/apple", s.handleAppleAuth)
	s.mux.HandleFunc("POST /v1/account/delete", s.requireAuth(s.handlePostDeleteAccount))
	s.mux.HandleFunc("POST /v1/billing/appstore/verify", s.requireAuth(s.handleVerifyAppStoreTransaction))
	s.mux.HandleFunc("POST /v1/billing/appstore/restore", s.requireAuth(s.handleRestoreAppStoreTransaction))
	s.mux.HandleFunc("GET /v1/billing/status", s.requireAuth(s.handleBillingStatus))
	s.mux.HandleFunc("POST /v1/notifications/apple", s.handleAppleNotificationWebhook)

	// Host pairing (host init + poll, app view + approve).
	s.mux.HandleFunc("POST /v1/pairings", s.handlePairingInit)
	s.mux.HandleFunc("GET /v1/pairings/{lookup_id}/status", s.handlePairingPoll)
	s.mux.HandleFunc("GET /v1/pairings/{lookup_id}", s.requireAuth(s.handlePairingGet))
	s.mux.HandleFunc("POST /v1/pairings/{lookup_id}/approve", s.requireAuth(s.handlePairingApprove))

	// Account key, devices, presence.
	s.mux.HandleFunc("POST /v1/account/key", s.requireAuth(s.handleRegisterAccountKey))
	s.mux.HandleFunc("POST /v1/devices", s.requireAuth(s.handleRegisterDevice))
	s.mux.HandleFunc("GET /v1/devices", s.requireAuth(s.handleListDevices))
	s.mux.HandleFunc("DELETE /v1/devices/{id}", s.requireAuth(s.handleRevokeDeviceOrHost))
	s.mux.HandleFunc("PUT /v1/devices/{id}/apns-token", s.requireAuth(s.handleUpdateAPNsToken))
	s.mux.HandleFunc("POST /v1/devices/{id}/presence", s.requireAuth(s.handleUpdatePresence))

	// Auth requests.
	s.mux.HandleFunc("POST /v1/requests", s.requireAuth(s.handleCreateRequest))
	s.mux.HandleFunc("GET /v1/requests", s.requireAuth(s.handleListRequests))
	s.mux.HandleFunc("GET /v1/requests/{id}", s.requireAuth(s.handleGetRequest))
	s.mux.HandleFunc("POST /v1/requests/{id}/cancel", s.requireAuth(s.handleCancelRequest))
	s.mux.HandleFunc("POST /v1/requests/{id}/ready", s.requireAuth(s.handleReadyRequest))
	s.mux.HandleFunc("POST /v1/requests/{id}/snooze", s.requireAuth(s.handleSnoozeRequest))
	s.mux.HandleFunc("POST /v1/requests/{id}/deny", s.requireAuth(s.handleDenyRequest))

	// Blind WebSocket session bridge.
	s.mux.HandleFunc("GET /v1/sessions/{id}/host", s.requireAuth(s.handleHostSessionWS))
	s.mux.HandleFunc("GET /v1/sessions/{id}/app", s.requireAuth(s.handleAppSessionWS))
}

func randomID(prefix string) (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(buf[:]), nil
}

func (s *Server) requireAuth(next func(http.ResponseWriter, *http.Request, *AuthPrincipal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "missing bearer token")
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if token == "" {
			s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "empty bearer token")
			return
		}
		principal, err := s.store.LookupToken(r.Context(), e2ee.HashToken(token))
		if err != nil {
			s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "invalid or revoked token")
			return
		}
		if s.cfg.RequireSealedReader && principal.Kind != PrincipalHost &&
			strings.HasPrefix(r.URL.Path, "/v1/requests") && r.Header.Get("X-Agent-Access-Sealed-Requests") != "1" {
			s.writeError(w, http.StatusUpgradeRequired, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST,
				"Update Agent Access from the App Store or TestFlight on this device to open requests. Keep your existing pairing.")
			return
		}
		next(w, r, principal)
	}
}

func readProtoBody[T proto.Message](r *http.Request, msg T, validate func(T) error) error {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxHTTPBodyBytes {
		return errors.New("request body exceeds maximum allowed size")
	}
	return protocol.UnmarshalStrict(data, msg, validate)
}

func (s *Server) writeProto(w http.ResponseWriter, status int, msg proto.Message) {
	data, err := proto.Marshal(msg)
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ContentTypeProtobuf)
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) writeError(w http.ResponseWriter, status int, code pb.ErrorCode, msg string) {
	s.writeProto(w, status, &pb.ErrorResponse{
		Code:    code,
		Message: msg,
	})
}

func (s *Server) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUpstreamApple):
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "upstream apple service unavailable")
	case errors.Is(err, ErrNotFound):
		s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "not found")
	case errors.Is(err, ErrUnauthorized):
		s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "unauthorized")
	case errors.Is(err, ErrAlreadyInProgress):
		s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_ALREADY_IN_PROGRESS, "already in progress")
	case errors.Is(err, ErrConflict):
		s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_CONFLICT, "conflict")
	case errors.Is(err, ErrExpired):
		s.writeError(w, http.StatusGone, pb.ErrorCode_ERROR_CODE_EXPIRED, "expired")
	case errors.Is(err, ErrInvalidState):
		s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid state")
	default:
		s.writeError(w, http.StatusInternalServerError, pb.ErrorCode_ERROR_CODE_UNSPECIFIED, "internal error")
	}
}

func classifyAppleErrorCategory(err error) string {
	switch {
	case err == nil:
		return "invalid_response"
	case errors.Is(err, ErrUpstreamApple):
		return "upstream_unavailable"
	case errors.Is(err, ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "verification_failed"
	}
}

func (s *Server) logAppleVerifyError(operation, category string) {
	s.logger.Warn("apple verification error",
		slog.String("event", "apple_verify_error"),
		slog.String("operation", operation),
		slog.String("error_category", category),
	)
}

func (s *Server) handleDevSession(w http.ResponseWriter, r *http.Request) {
	var req pb.DevSessionRequest
	if err := readProtoBody(r, &req, func(m *pb.DevSessionRequest) error {
		if strings.TrimSpace(m.UserId) == "" {
			return errors.New("user_id is required")
		}
		return nil
	}); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	now := s.clock.Now()
	entitledUntil := now.Add(-time.Hour)
	if req.ActiveSubscription {
		entitledUntil = now.Add(365 * 24 * time.Hour)
	}
	if err := s.store.EnsureAccount(r.Context(), req.UserId, entitledUntil, now); err != nil {
		s.writeStoreError(w, err)
		return
	}
	token, hash, err := e2ee.GenerateOpaqueToken()
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if err := s.store.CreateUserSession(r.Context(), req.UserId, hash); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeProto(w, http.StatusOK, &pb.DevSessionResponse{
		UserId:       req.UserId,
		SessionToken: token,
	})
}

func (s *Server) handleRegisterAccountKey(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	var req pb.RegisterAccountKeyRequest
	if err := readProtoBody(r, &req, protocol.ValidateRegisterAccountKeyRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	existingKeyID, created, err := s.store.RegisterAccountKey(r.Context(), principal.UserID, req.KeyId)
	if errors.Is(err, ErrConflict) {
		s.writeProto(w, http.StatusConflict, &pb.RegisterAccountKeyResponse{
			KeyId:   existingKeyID,
			Created: false,
		})
		return
	}
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeProto(w, http.StatusOK, &pb.RegisterAccountKeyResponse{
		KeyId:   existingKeyID,
		Created: created,
	})
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	if err := s.store.DeleteAccount(r.Context(), principal.UserID); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.hub.CloseByUser(principal.UserID)
	s.scheduler.ClearUser(principal.UserID)
	s.notifyUserWaiters(principal.UserID)
	s.logger.Info("account deleted", slog.String("user_id", principal.UserID))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAppleAuth(w http.ResponseWriter, r *http.Request) {
	var req pb.AppleAuthRequest
	if err := readProtoBody(r, &req, protocol.ValidateAppleAuthRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if s.appleVerifier == nil {
		s.logAppleVerifyError("apple_auth", "verifier_unconfigured")
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "apple authentication verifier is not configured")
		return
	}
	subject, err := s.appleVerifier.VerifyIdentityToken(r.Context(), req.IdentityToken)
	if err != nil || strings.TrimSpace(subject) == "" {
		s.logAppleVerifyError("apple_auth", classifyAppleErrorCategory(err))
		if errors.Is(err, ErrUpstreamApple) {
			s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "apple authentication service unavailable")
			return
		}
		s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "invalid apple identity token")
		return
	}
	token, hash, err := e2ee.GenerateOpaqueToken()
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	now := s.clock.Now()
	userID, dev, devToken, ent, err := s.store.SignInWithApple(r.Context(), subject, req.DeviceName, req.Platform, token, hash, now)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("apple sign-in succeeded",
		slog.String("user_id", userID),
		slog.String("device_id", dev.Id),
		slog.String("platform", dev.Platform.String()),
	)
	s.writeProto(w, http.StatusOK, &pb.AppleAuthResponse{
		UserId:      userID,
		Device:      dev,
		DeviceToken: devToken,
		Entitlement: ent,
	})
}

func (s *Server) handlePostDeleteAccount(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	var req pb.DeleteAccountRequest
	if err := readProtoBody(r, &req, protocol.ValidateDeleteAccountRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if s.appleVerifier == nil {
		s.logAppleVerifyError("account_delete", "verifier_unconfigured")
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "apple authentication verifier is not configured")
		return
	}
	expectedSubject, err := s.store.GetAccountAppleSubject(r.Context(), principal.UserID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if err := s.appleVerifier.RevokeAuthorizationCode(r.Context(), expectedSubject, req.AuthorizationCode); err != nil {
		s.logAppleVerifyError("account_delete", classifyAppleErrorCategory(err))
		if errors.Is(err, ErrUnauthorized) {
			s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "apple authorization code revocation unauthorized")
			return
		}
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "failed to revoke apple authorization code")
		return
	}
	if err := s.store.DeleteAccount(r.Context(), principal.UserID); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.hub.CloseByUser(principal.UserID)
	s.scheduler.ClearUser(principal.UserID)
	s.notifyUserWaiters(principal.UserID)
	s.logger.Info("account deleted with apple revocation", slog.String("user_id", principal.UserID))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUpdateAPNsToken(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind != PrincipalDevice {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device token required")
		return
	}
	deviceID := r.PathValue("id")
	if deviceID != principal.DeviceID {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device_id mismatch")
		return
	}
	var req pb.UpdateAPNsTokenRequest
	if err := readProtoBody(r, &req, protocol.ValidateUpdateAPNsTokenRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if err := s.store.UpdateDeviceAPNsToken(r.Context(), principal.UserID, deviceID, req.ApnsToken, s.clock.Now()); err != nil {
		s.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleVerifyAppStoreTransaction(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	s.handleAppStoreEntitlement(w, r, principal, false)
}

func (s *Server) handleRestoreAppStoreTransaction(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	s.handleAppStoreEntitlement(w, r, principal, true)
}

func (s *Server) handleAppStoreEntitlement(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal, allowTransfer bool) {
	op := "appstore_verify"
	if allowTransfer {
		op = "appstore_restore"
	}
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	var req pb.VerifyAppStoreTransactionRequest
	if err := readProtoBody(r, &req, protocol.ValidateVerifyAppStoreTransactionRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if s.appStoreVerifier == nil {
		s.logAppleVerifyError(op, "verifier_unconfigured")
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "app store verifier is not configured")
		return
	}
	tx, err := s.appStoreVerifier.VerifySignedTransaction(r.Context(), req.SignedTransactionJws)
	if err != nil || tx == nil || strings.TrimSpace(tx.OriginalTransactionID) == "" {
		s.logAppleVerifyError(op, classifyAppleErrorCategory(err))
		if errors.Is(err, ErrUpstreamApple) {
			s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "app store verification service unavailable")
			return
		}
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid signed app store transaction")
		return
	}
	if tx.ProductID != s.cfg.ExpectedProductID {
		s.logAppleVerifyError(op, "unexpected_product_id")
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "unexpected app store product_id")
		return
	}

	if !allowTransfer {
		existingChain, chainErr := s.store.GetEntitlementChain(r.Context(), tx.OriginalTransactionID)
		if chainErr != nil && !errors.Is(chainErr, ErrNotFound) {
			s.writeStoreError(w, chainErr)
			return
		}
		if existingChain != nil {
			if existingChain.OwnerUserID != principal.UserID {
				s.logAppleVerifyError(op, "ownership_conflict")
				s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_CONFLICT, "transaction belongs to another account")
				return
			}
		} else {
			appAcct := strings.TrimSpace(tx.AppAccountToken)
			if appAcct == "" {
				s.logAppleVerifyError(op, "missing_app_account_token")
				s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "appAccountToken is required")
				return
			}
			if !strings.EqualFold(appAcct, principal.UserID) {
				s.logAppleVerifyError(op, "app_account_token_mismatch")
				s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_CONFLICT, "appAccountToken does not match authenticated user")
				return
			}
		}
	}

	latest, queryErr := s.appStoreVerifier.QueryLatestTransaction(r.Context(), tx.OriginalTransactionID)
	if queryErr != nil || latest == nil {
		s.logAppleVerifyError(op, classifyAppleErrorCategory(queryErr))
		if errors.Is(queryErr, ErrUpstreamApple) {
			s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "app store server API unavailable")
			return
		}
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "unable to verify current app store transaction status")
		return
	}
	if latest.ProductID != "" && latest.ProductID != s.cfg.ExpectedProductID {
		s.logAppleVerifyError(op, "unexpected_product_id")
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "unexpected app store product_id")
		return
	}
	if tx.Environment != "" && latest.Environment != "" && tx.Environment != latest.Environment {
		s.logAppleVerifyError(op, "environment_mismatch")
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "app store transaction environment mismatch")
		return
	}

	now := s.clock.Now()
	effectiveEntitledUntil := latest.EntitledUntil
	effectiveRevoked := latest.Revoked
	effectiveActive := latest.Active && !effectiveRevoked && !effectiveEntitledUntil.IsZero() && now.Before(effectiveEntitledUntil)
	effectiveSignedDate := latest.SignedDate
	if effectiveSignedDate.IsZero() {
		effectiveSignedDate = tx.SignedDate
	}
	if effectiveRevoked {
		effectiveEntitledUntil = time.Time{}
		effectiveActive = false
	} else if !effectiveActive && (effectiveEntitledUntil.IsZero() || effectiveEntitledUntil.After(now)) {
		effectiveEntitledUntil = now
	}
	appAccountToken := strings.TrimSpace(tx.AppAccountToken)
	if appAccountToken == "" {
		appAccountToken = strings.TrimSpace(latest.AppAccountToken)
	}

	if allowTransfer && !effectiveActive {
		s.logAppleVerifyError(op, "inactive_or_revoked_restore")
		s.writeError(w, http.StatusPaymentRequired, pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE, "cannot restore inactive or revoked subscription")
		return
	}
	ent, err := s.store.VerifyOrRestoreEntitlement(
		r.Context(),
		principal.UserID,
		tx.OriginalTransactionID,
		appAccountToken,
		effectiveEntitledUntil,
		effectiveRevoked,
		effectiveSignedDate,
		allowTransfer,
		now,
	)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("app store entitlement verified",
		slog.String("operation", op),
		slog.String("environment", latest.Environment),
		slog.Bool("active", ent.Active),
		slog.Bool("revoked", effectiveRevoked),
	)
	s.writeProto(w, http.StatusOK, ent)
}

func (s *Server) ensureCurrentEntitlement(ctx context.Context, userID string) (*pb.EntitlementStatus, error) {
	now := s.clock.Now()
	ent, err := s.store.GetEntitlementStatus(ctx, userID, now)
	if err != nil {
		return nil, err
	}
	if ent.Active || ent.EntitledUntil <= 0 || s.appStoreVerifier == nil {
		return ent, nil
	}

	s.requeryMu.Lock()
	if existing, ok := s.requeryInFlight[userID]; ok {
		s.requeryMu.Unlock()
		select {
		case <-existing.done:
			return existing.ent, existing.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &requeryCall{done: make(chan struct{})}
	s.requeryInFlight[userID] = call
	s.requeryMu.Unlock()

	defer func() {
		s.requeryMu.Lock()
		if s.requeryInFlight[userID] == call {
			delete(s.requeryInFlight, userID)
		}
		s.requeryMu.Unlock()
		close(call.done)
	}()

	leaderCtx, leaderCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer leaderCancel()

	now = s.clock.Now()
	ent, err = s.store.GetEntitlementStatus(leaderCtx, userID, now)
	if err != nil {
		call.err = err
		return nil, err
	}
	if ent.Active || ent.EntitledUntil <= 0 {
		call.ent = ent
		return ent, nil
	}

	chains, err := s.store.ListUserEntitlementChains(leaderCtx, userID)
	if err != nil {
		call.err = err
		return nil, err
	}

	releaseClaim := func(txID string, expiredUntil time.Time, claimVer uint64) {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.store.ReleaseEntitlementRequeryClaim(releaseCtx, userID, txID, expiredUntil, claimVer, s.clock.Now())
	}

	var lastErr error
	var latestStatus *pb.EntitlementStatus
	for _, ch := range chains {
		if ch == nil || ch.Revoked || ch.EntitledUntil.IsZero() || ch.EntitledUntil.Unix() <= 0 {
			continue
		}
		checkNow := s.clock.Now()
		if checkNow.Before(ch.EntitledUntil) {
			if refreshed, getErr := s.store.GetEntitlementStatus(leaderCtx, userID, checkNow); getErr == nil && refreshed.Active {
				call.ent = refreshed
				return refreshed, nil
			}
			continue
		}

		expiredUntil := ch.EntitledUntil
		claimVer, claimed, claimErr := s.store.TryClaimEntitlementRequery(leaderCtx, userID, ch.OriginalTransactionID, expiredUntil, checkNow)
		if claimErr != nil {
			lastErr = claimErr
			continue
		}
		if !claimed {
			continue
		}

		tx, queryErr := s.appStoreVerifier.QueryLatestTransaction(leaderCtx, ch.OriginalTransactionID)
		if queryErr != nil || tx == nil {
			s.logAppleVerifyError("expiry_requery", classifyAppleErrorCategory(queryErr))
			if !errors.Is(queryErr, ErrNotFound) {
				releaseClaim(ch.OriginalTransactionID, expiredUntil, claimVer)
			}
			if errors.Is(queryErr, ErrUpstreamApple) || errors.Is(queryErr, context.DeadlineExceeded) || errors.Is(queryErr, context.Canceled) {
				lastErr = queryErr
				if lastErr == nil {
					lastErr = ErrUpstreamApple
				}
			}
			continue
		}
		if tx.ProductID != "" && tx.ProductID != s.cfg.ExpectedProductID {
			s.logAppleVerifyError("expiry_requery", "unexpected_product_id")
			continue
		}

		saveNow := s.clock.Now()
		effectiveEntitledUntil := tx.EntitledUntil
		effectiveRevoked := tx.Revoked
		if effectiveRevoked {
			effectiveEntitledUntil = time.Time{}
		} else if !tx.Active && (effectiveEntitledUntil.IsZero() || effectiveEntitledUntil.After(saveNow)) {
			effectiveEntitledUntil = saveNow
		}

		updated, saveErr := s.store.ApplyEntitlementUpdate(
			leaderCtx,
			userID,
			ch.OriginalTransactionID,
			effectiveEntitledUntil,
			effectiveRevoked,
			tx.SignedDate,
			claimVer,
			"",
			saveNow,
		)
		if saveErr != nil {
			releaseClaim(ch.OriginalTransactionID, expiredUntil, claimVer)
			if !errors.Is(saveErr, ErrConflict) {
				lastErr = saveErr
			}
			continue
		}
		latestStatus = updated
		if updated.Active {
			call.ent = updated
			return updated, nil
		}
	}

	if refreshed, getErr := s.store.GetEntitlementStatus(leaderCtx, userID, s.clock.Now()); getErr == nil {
		if refreshed.Active {
			call.ent = refreshed
			return refreshed, nil
		}
		latestStatus = refreshed
	}
	if lastErr != nil {
		call.err = lastErr
		return nil, lastErr
	}
	if latestStatus != nil {
		call.ent = latestStatus
		return latestStatus, nil
	}
	call.ent = ent
	return ent, nil
}

func (s *Server) handleBillingStatus(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	ent, err := s.ensureCurrentEntitlement(r.Context(), principal.UserID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeProto(w, http.StatusOK, ent)
}

func (s *Server) handleAppleNotificationWebhook(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "failed reading request body")
		return
	}
	if len(data) > maxHTTPBodyBytes {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "request body exceeds maximum allowed size")
		return
	}
	var payload struct {
		SignedPayload string `json:"signedPayload"`
	}
	if err := json.Unmarshal(data, &payload); err != nil || strings.TrimSpace(payload.SignedPayload) == "" {
		s.logAppleVerifyError("webhook", "missing_signed_payload")
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "signedPayload is required")
		return
	}
	if s.appStoreVerifier == nil {
		s.logAppleVerifyError("webhook", "verifier_unconfigured")
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "app store verifier is not configured")
		return
	}
	notif, err := s.appStoreVerifier.VerifyNotificationV2(r.Context(), payload.SignedPayload)
	if err != nil || notif == nil {
		s.logAppleVerifyError("webhook", classifyAppleErrorCategory(err))
		if errors.Is(err, ErrUpstreamApple) {
			s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "app store verification service unavailable")
			return
		}
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid app store notification")
		return
	}
	s.logger.Info("app store notification received",
		slog.String("notification_type", notif.NotificationType),
		slog.String("notification_uuid", notif.NotificationUUID),
		slog.String("environment", notif.Environment),
	)

	if notif.Ignored {
		w.WriteHeader(http.StatusOK)
		return
	}

	tx := notif.Transaction
	if tx == nil || strings.TrimSpace(tx.OriginalTransactionID) == "" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if tx.ProductID != "" && tx.ProductID != s.cfg.ExpectedProductID {
		s.logAppleVerifyError("webhook", "unexpected_product_id")
		s.logger.Warn("ignoring app store notification for unexpected product_id",
			slog.String("notification_type", notif.NotificationType),
			slog.String("notification_uuid", notif.NotificationUUID),
			slog.String("product_id", tx.ProductID),
		)
		w.WriteHeader(http.StatusOK)
		return
	}

	revoked := tx.Revoked || notif.NotificationType == "REFUND" || notif.NotificationType == "REVOKE"
	if !revoked && tx.EntitledUntil.IsZero() {
		w.WriteHeader(http.StatusOK)
		return
	}

	now := s.clock.Now()
	entitledUntil := tx.EntitledUntil
	if revoked {
		entitledUntil = time.Time{}
	} else if !tx.Active && entitledUntil.After(now) {
		entitledUntil = now
	}
	signedDate := notif.SignedDate
	if tx.SignedDate.After(signedDate) {
		signedDate = tx.SignedDate
	}
	if _, err := s.store.ApplyEntitlementUpdate(r.Context(), "", tx.OriginalTransactionID, entitledUntil, revoked, signedDate, 0, notif.NotificationUUID, now); err != nil {
		if errors.Is(err, ErrNotFound) {
			s.logger.Info("ignoring app store notification for unknown transaction",
				slog.String("notification_type", notif.NotificationType),
				slog.String("notification_uuid", notif.NotificationUUID),
			)
			w.WriteHeader(http.StatusOK)
			return
		}
		s.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleRegisterDevice(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	var req pb.RegisterDeviceRequest
	if err := readProtoBody(r, &req, protocol.ValidateRegisterDeviceRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	devID, err := randomID("dev")
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	token, hash, err := e2ee.GenerateOpaqueToken()
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	now := s.clock.Now()
	dev := &StoredDevice{
		ID:        devID,
		UserID:    principal.UserID,
		Name:      req.Name,
		Platform:  req.Platform,
		APNSToken: req.GetApnsToken(),
		CreatedAt: now,
	}
	if err := s.store.CreateDevice(r.Context(), dev, hash); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("device registered",
		slog.String("user_id", principal.UserID),
		slog.String("device_id", devID),
		slog.String("platform", req.Platform.String()),
	)
	s.writeProto(w, http.StatusCreated, &pb.RegisterDeviceResponse{
		Device: &pb.DeviceRecord{
			Id:        dev.ID,
			Name:      dev.Name,
			Platform:  dev.Platform,
			CreatedAt: dev.CreatedAt.Unix(),
		},
		DeviceToken: token,
	})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	devs, hosts, err := s.store.ListDevicesAndHosts(r.Context(), principal.UserID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	resp := &pb.ListDevicesResponse{}
	for _, d := range devs {
		resp.Devices = append(resp.Devices, &pb.DeviceRecord{
			Id:        d.ID,
			Name:      d.Name,
			Platform:  d.Platform,
			CreatedAt: d.CreatedAt.Unix(),
		})
	}
	for _, h := range hosts {
		resp.Hosts = append(resp.Hosts, &pb.HostRecord{
			Id:        h.ID,
			Name:      h.Name,
			CreatedAt: h.CreatedAt.Unix(),
		})
	}
	s.writeProto(w, http.StatusOK, resp)
}

func (s *Server) handleRevokeDeviceOrHost(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	targetID := r.PathValue("id")
	kind, err := s.store.RevokeDeviceOrHost(r.Context(), principal.UserID, targetID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	switch kind {
	case PrincipalHost:
		s.hub.CloseByHost(principal.UserID, targetID)
	case PrincipalDevice:
		s.hub.CloseByDevice(principal.UserID, targetID)
		s.scheduler.RemoveDeviceLease(r.Context(), principal.UserID, targetID)
	default:
		s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "device or host not found")
		return
	}
	s.logger.Info("device or host revoked",
		slog.String("user_id", principal.UserID),
		slog.String("target_id", targetID),
	)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUpdatePresence(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind != PrincipalDevice || principal.Platform != pb.DevicePlatform_DEVICE_PLATFORM_MACOS {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "macOS device token required")
		return
	}
	deviceID := r.PathValue("id")
	if deviceID != principal.DeviceID {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device_id mismatch")
		return
	}
	var req pb.UpdatePresenceRequest
	if err := readProtoBody(r, &req, protocol.ValidateUpdatePresenceRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	var verifiedShownIDs []string
	if len(req.ShownRequestIds) > 0 {
		now := s.clock.Now()
		for _, reqID := range req.ShownRequestIds {
			rec, err := s.store.GetRequest(r.Context(), reqID, now)
			if err != nil {
				continue
			}
			if rec.UserId != principal.UserID {
				s.logger.Warn("ignoring unauthorized shown_request_id",
					slog.String("user_id", principal.UserID),
					slog.String("request_id", reqID),
				)
				continue
			}
			verifiedShownIDs = append(verifiedShownIDs, reqID)
		}
	}
	s.scheduler.UpdateMacPresence(r.Context(), principal.UserID, deviceID, req.Status, verifiedShownIDs)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePairingInit(w http.ResponseWriter, r *http.Request) {
	var req pb.PairingInitRequest
	if err := readProtoBody(r, &req, protocol.ValidatePairingInitRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	pollToken, pollHash, err := e2ee.GenerateOpaqueToken()
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	expiresAt := s.clock.Now().Add(s.cfg.PairingLifetime)
	sess := &PairingSession{
		LookupID:         req.LookupId,
		HostEphemeralPub: req.HostEphemeralPub,
		PubMAC:           req.PubMac,
		HostName:         req.HostName,
		PollTokenHash:    pollHash,
		ExpiresAt:        expiresAt,
	}
	if err := s.store.CreatePairingSession(r.Context(), sess); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("pairing initiated", slog.String("lookup_id", req.LookupId))
	s.writeProto(w, http.StatusCreated, &pb.PairingInitResponse{
		LookupId:  req.LookupId,
		PollToken: pollToken,
		ExpiresAt: expiresAt.Unix(),
	})
}

func (s *Server) handlePairingGet(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	lookupID := r.PathValue("lookup_id")
	sess, err := s.store.GetPairingSession(r.Context(), lookupID, s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeProto(w, http.StatusOK, &pb.PairingSessionView{
		LookupId:         sess.LookupID,
		HostEphemeralPub: sess.HostEphemeralPub,
		PubMac:           sess.PubMAC,
		HostName:         sess.HostName,
		ExpiresAt:        sess.ExpiresAt.Unix(),
	})
}

func (s *Server) handlePairingApprove(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	lookupID := r.PathValue("lookup_id")
	var req pb.PairingApproveRequest
	if err := readProtoBody(r, &req, protocol.ValidatePairingApproveRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	now := s.clock.Now()
	host := &StoredHost{
		ID:        req.HostId,
		UserID:    principal.UserID,
		Name:      req.HostName,
		CreatedAt: now,
	}
	if err := s.store.ApprovePairingSession(r.Context(), lookupID, host, req.HostTokenHash, req.HpkeEnc, req.HpkeCiphertext, now); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("pairing approved",
		slog.String("user_id", principal.UserID),
		slog.String("host_id", host.ID),
		slog.String("lookup_id", lookupID),
	)
	s.writeProto(w, http.StatusOK, &pb.PairingApproveResponse{
		Host: &pb.HostRecord{
			Id:        host.ID,
			Name:      host.Name,
			CreatedAt: host.CreatedAt.Unix(),
		},
	})
}

func (s *Server) handlePairingPoll(w http.ResponseWriter, r *http.Request) {
	lookupID := r.PathValue("lookup_id")
	pollToken := strings.TrimSpace(r.Header.Get("X-Pairing-Poll-Token"))
	if pollToken == "" {
		s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "missing X-Pairing-Poll-Token")
		return
	}
	sess, err := s.store.PollPairingSession(r.Context(), lookupID, e2ee.HashToken(pollToken), s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	resp := &pb.PairingPollResponse{Approved: sess.Approved}
	if sess.Approved {
		resp.HostId = sess.HostID
		resp.HpkeEnc = sess.HPKEEnc
		resp.HpkeCiphertext = sess.HPKECiphertext
	}
	s.writeProto(w, http.StatusOK, resp)
}

func (s *Server) handleCreateRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind != PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host token required")
		return
	}
	var req pb.CreateRequestRequest
	if err := readProtoBody(r, &req, protocol.ValidateCreateRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if req.Payload.Salt == nil && !s.cliVersions.acceptsLegacyRequest(r.Header.Get(HeaderCLIVersion)) {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "new requests require a salted envelope")
		return
	}
	now := s.clock.Now()
	ent, err := s.ensureCurrentEntitlement(r.Context(), principal.UserID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if !ent.Active {
		s.writeError(w, http.StatusPaymentRequired, pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE, "subscription inactive")
		return
	}

	rec := &pb.AuthRequestRecord{
		Id:         req.Id,
		UserId:     principal.UserID,
		HostId:     principal.HostID,
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(s.cfg.EscalateDelay).Unix(),
		ExpiresAt:  now.Add(s.cfg.RequestLifetime).Unix(),
		Payload:    req.Payload,
	}
	if err := s.store.CreateRequest(r.Context(), rec); err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.logger.Info("auth request created",
		slog.String("request_id", rec.Id),
		slog.String("user_id", rec.UserId),
		slog.String("host_id", rec.HostId),
		slog.String("state", protocol.FormatRequestState(rec.State)),
	)
	s.scheduler.Step(r.Context())
	s.notifyUserWaiters(principal.UserID)
	s.writeProto(w, http.StatusCreated, rec)
}

func parseWaitSeconds(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("wait_seconds")
	if raw == "" {
		return 0, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 0 {
		return 0, errors.New("invalid wait_seconds")
	}
	if parsed > maxWaitSeconds {
		parsed = maxWaitSeconds
	}
	return parsed, nil
}

func (s *Server) subscribeUserWait(userID string) (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.userWaitersMu.Lock()
	if s.userWaiters[userID] == nil {
		s.userWaiters[userID] = make(map[chan struct{}]struct{})
	}
	s.userWaiters[userID][ch] = struct{}{}
	s.userWaitersMu.Unlock()

	cancel := func() {
		s.userWaitersMu.Lock()
		if set := s.userWaiters[userID]; set != nil {
			delete(set, ch)
			if len(set) == 0 {
				delete(s.userWaiters, userID)
			}
		}
		s.userWaitersMu.Unlock()
	}
	return ch, cancel
}

func (s *Server) notifyUserWaiters(userID string) {
	if userID == "" {
		return
	}
	s.userWaitersMu.Lock()
	set := s.userWaiters[userID]
	for ch := range set {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.userWaitersMu.Unlock()
}

func requestListChanged(a, b []*pb.AuthRequestRecord) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].Id != b[i].Id ||
			a[i].State != b[i].State ||
			a[i].Attempt != b[i].Attempt ||
			a[i].TriggerAt != b[i].TriggerAt ||
			a[i].EscalateAt != b[i].EscalateAt ||
			a[i].GetActiveDeviceId() != b[i].GetActiveDeviceId() ||
			(a[i].SnoozeUntil == nil) != (b[i].SnoozeUntil == nil) ||
			a[i].GetSnoozeUntil() != b[i].GetSnoozeUntil() {
			return true
		}
	}
	return false
}

func (s *Server) handleListRequests(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	waitSec, err := parseWaitSeconds(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}

	s.scheduler.Step(r.Context())
	initial, err := s.store.ListActiveRequests(r.Context(), principal.UserID, s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if waitSec == 0 {
		s.writeProto(w, http.StatusOK, &pb.ListRequestsResponse{Requests: initial})
		return
	}

	userCh, cancelUser := s.subscribeUserWait(principal.UserID)
	defer cancelUser()

	wakeCh := make(chan struct{}, 1)
	done := make(chan struct{})
	var wg sync.WaitGroup
	cancelReqs := make([]func(), 0, len(initial))
	defer func() {
		close(done)
		for _, cancel := range cancelReqs {
			cancel()
		}
		wg.Wait()
	}()
	for _, rec := range initial {
		reqCh, cancelReq := s.hub.subscribeWait(rec.Id)
		cancelReqs = append(cancelReqs, cancelReq)
		wg.Add(1)
		go func(ch chan struct{}) {
			defer wg.Done()
			for {
				select {
				case <-ch:
					select {
					case wakeCh <- struct{}{}:
					default:
					}
				case <-done:
					return
				}
			}
		}(reqCh)
	}

	// Re-check after subscribing to close any race window.
	cur, err := s.store.ListActiveRequests(r.Context(), principal.UserID, s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if requestListChanged(initial, cur) {
		s.writeProto(w, http.StatusOK, &pb.ListRequestsResponse{Requests: cur})
		return
	}

	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shuttingDown:
			cur, err = s.store.ListActiveRequests(r.Context(), principal.UserID, s.clock.Now())
			if err != nil {
				s.writeStoreError(w, err)
				return
			}
			s.writeProto(w, http.StatusOK, &pb.ListRequestsResponse{Requests: cur})
			return
		case <-timer.C:
			cur, err = s.store.ListActiveRequests(r.Context(), principal.UserID, s.clock.Now())
			if err != nil {
				s.writeStoreError(w, err)
				return
			}
			s.writeProto(w, http.StatusOK, &pb.ListRequestsResponse{Requests: cur})
			return
		case <-userCh:
		case <-wakeCh:
		}
		cur, err = s.store.ListActiveRequests(r.Context(), principal.UserID, s.clock.Now())
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		if requestListChanged(initial, cur) {
			s.writeProto(w, http.StatusOK, &pb.ListRequestsResponse{Requests: cur})
			return
		}
	}
}

func (s *Server) handleGetRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	reqID := r.PathValue("id")
	waitSec, err := parseWaitSeconds(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}

	fetch := func() (*pb.AuthRequestRecord, bool) {
		rec, err := s.store.GetRequest(r.Context(), reqID, s.clock.Now())
		if err != nil {
			s.writeStoreError(w, err)
			return nil, false
		}
		if rec.UserId != principal.UserID || (principal.Kind == PrincipalHost && rec.HostId != principal.HostID) {
			s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "request not found")
			return nil, false
		}
		return rec, true
	}

	rec, ok := fetch()
	if !ok {
		return
	}
	if waitSec == 0 || protocol.IsTerminalState(rec.State) {
		s.writeProto(w, http.StatusOK, rec)
		return
	}

	initialState := rec.State
	initialTrigger := rec.TriggerAt
	ch, cancel := s.hub.subscribeWait(reqID)
	defer cancel()

	// Re-check after subscribing to close any race window.
	rec, ok = fetch()
	if !ok {
		return
	}
	if protocol.IsTerminalState(rec.State) || rec.State != initialState || rec.TriggerAt != initialTrigger {
		s.writeProto(w, http.StatusOK, rec)
		return
	}

	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shuttingDown:
			rec, ok = fetch()
			if ok {
				s.writeProto(w, http.StatusOK, rec)
			}
			return
		case <-timer.C:
			rec, ok = fetch()
			if ok {
				s.writeProto(w, http.StatusOK, rec)
			}
			return
		case <-ch:
			rec, ok = fetch()
			if !ok {
				return
			}
			if protocol.IsTerminalState(rec.State) || rec.State != initialState || rec.TriggerAt != initialTrigger {
				s.writeProto(w, http.StatusOK, rec)
				return
			}
		}
	}
}

func (s *Server) cleanupExpiredRequest(userID, reqID string) {
	if userID != "" {
		s.scheduler.ClearDelivery(userID, reqID)
	}
	s.hub.closeTerminal(reqID, CloseCodeRequestTerminal, "expired")
	s.hub.notifyWaiters(reqID)
	if userID != "" {
		s.notifyUserWaiters(userID)
	}
}

func (s *Server) handleCancelRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind != PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host token required")
		return
	}
	reqID := r.PathValue("id")
	rec, err := s.store.CancelRequest(r.Context(), principal.UserID, principal.HostID, reqID, s.clock.Now())
	if err != nil {
		if errors.Is(err, ErrExpired) {
			s.cleanupExpiredRequest(principal.UserID, reqID)
		}
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("request cancelled",
		slog.String("request_id", reqID),
		slog.String("host_id", principal.HostID),
	)
	s.scheduler.ClearDelivery(rec.UserId, reqID)
	s.hub.closeTerminal(reqID, CloseCodeRequestTerminal, "cancelled")
	s.hub.notifyWaiters(reqID)
	s.notifyUserWaiters(rec.UserId)
	s.writeProto(w, http.StatusOK, rec)
}

func (s *Server) handleReadyRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind != PrincipalDevice {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device token required")
		return
	}
	reqID := r.PathValue("id")
	var req pb.ReadyRequest
	if err := readProtoBody(r, &req, protocol.ValidateReadyRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if req.DeviceId != principal.DeviceID {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device_id mismatch")
		return
	}
	rec, err := s.store.TryAcquireReadyLock(r.Context(), principal.UserID, reqID, principal.DeviceID, s.clock.Now())
	if err != nil {
		if errors.Is(err, ErrExpired) {
			s.cleanupExpiredRequest(principal.UserID, reqID)
		}
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("ready lock acquired",
		slog.String("request_id", reqID),
		slog.String("device_id", principal.DeviceID),
		slog.Uint64("attempt", uint64(rec.Attempt)),
	)
	s.hub.notifyWaiters(reqID)
	s.notifyUserWaiters(principal.UserID)
	s.writeProto(w, http.StatusOK, &pb.ReadyResponse{Request: rec})
}

func (s *Server) handleSnoozeRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	reqID := r.PathValue("id")
	var req pb.SnoozeRequest
	if err := readProtoBody(r, &req, protocol.ValidateSnoozeRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	now := s.clock.Now()
	triggerAt := now.Add(time.Duration(req.DurationSeconds) * time.Second)
	escalateAt := triggerAt.Add(s.cfg.EscalateDelay)

	rec, err := s.store.SnoozeRequest(r.Context(), principal.UserID, reqID, triggerAt, escalateAt, now)
	if err != nil {
		if errors.Is(err, ErrExpired) {
			s.cleanupExpiredRequest(principal.UserID, reqID)
		}
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("request snoozed",
		slog.String("request_id", reqID),
		slog.Int64("trigger_at", rec.TriggerAt),
	)
	s.scheduler.ClearDelivery(rec.UserId, reqID)
	s.hub.notifyWaiters(reqID)
	s.notifyUserWaiters(rec.UserId)
	s.writeProto(w, http.StatusOK, rec)
}

func (s *Server) handleDenyRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	reqID := r.PathValue("id")
	// An empty body decodes to a denial without a reason. The relay stores the
	// deny reason as an opaque envelope and never reads it.
	var req pb.DenyRequestRequest
	if err := readProtoBody(r, &req, protocol.ValidateDenyRequestRequest); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	rec, err := s.store.DenyRequest(r.Context(), principal.UserID, reqID, req.DenyReason, s.clock.Now())
	if err != nil {
		if errors.Is(err, ErrExpired) {
			s.cleanupExpiredRequest(principal.UserID, reqID)
		}
		s.writeStoreError(w, err)
		return
	}
	s.logger.Info("request denied",
		slog.String("request_id", reqID),
		slog.String("user_id", principal.UserID),
	)
	s.scheduler.ClearDelivery(rec.UserId, reqID)
	s.hub.closeTerminal(reqID, CloseCodeRequestTerminal, "denied")
	s.hub.notifyWaiters(reqID)
	s.notifyUserWaiters(rec.UserId)
	s.writeProto(w, http.StatusOK, rec)
}

type devAppleAuthVerifier struct{}

func (devAppleAuthVerifier) VerifyIdentityToken(_ context.Context, token string) (string, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return "", ErrUnauthorized
	}
	if strings.HasPrefix(trimmed, "dev-token:") {
		sub := strings.TrimSpace(strings.TrimPrefix(trimmed, "dev-token:"))
		if sub == "" {
			return "", ErrUnauthorized
		}
		return sub, nil
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) == 3 {
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err == nil {
			var claims struct {
				Sub string `json:"sub"`
			}
			if json.Unmarshal(payloadBytes, &claims) == nil && strings.TrimSpace(claims.Sub) != "" {
				return strings.TrimSpace(claims.Sub), nil
			}
		}
	}
	return "", ErrUnauthorized
}

func (devAppleAuthVerifier) RevokeAuthorizationCode(_ context.Context, expectedAppleSubject, authorizationCode string) error {
	trimmed := strings.TrimSpace(authorizationCode)
	if trimmed == "" {
		return ErrInvalidState
	}
	expected := strings.TrimSpace(expectedAppleSubject)
	if strings.HasPrefix(trimmed, "dev-code:") {
		sub := strings.TrimSpace(strings.TrimPrefix(trimmed, "dev-code:"))
		if sub == "" {
			return ErrUnauthorized
		}
		if expected != "" && sub != expected {
			return ErrUnauthorized
		}
		return nil
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) == 3 {
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err == nil {
			var claims struct {
				Sub string `json:"sub"`
			}
			if json.Unmarshal(payloadBytes, &claims) == nil && strings.TrimSpace(claims.Sub) != "" {
				if expected != "" && strings.TrimSpace(claims.Sub) != expected {
					return ErrUnauthorized
				}
				return nil
			}
		}
	}
	return nil
}

type devAppStoreState struct {
	mu  sync.Mutex
	txs map[string]*VerifiedTransaction
}

type devAppStoreVerifier struct {
	clock Clock
	state *devAppStoreState
}

func newDevAppStoreVerifier(clock Clock) devAppStoreVerifier {
	return devAppStoreVerifier{
		clock: clock,
		state: &devAppStoreState{
			txs: make(map[string]*VerifiedTransaction),
		},
	}
}

func (v devAppStoreVerifier) parseSignedTransaction(signedJWS string) (*VerifiedTransaction, error) {
	trimmed := strings.TrimSpace(signedJWS)
	if trimmed == "" {
		return nil, errors.New("empty signed transaction jws")
	}
	now := time.Now().UTC()
	if v.clock != nil {
		now = v.clock.Now()
	}
	if strings.HasPrefix(trimmed, "dev-jws:") {
		parts := strings.Split(strings.TrimPrefix(trimmed, "dev-jws:"), ":")
		txID := strings.TrimSpace(parts[0])
		if txID == "" {
			return nil, errors.New("missing original transaction id in dev-jws")
		}
		var appAccountToken string
		if len(parts) > 1 {
			appAccountToken = strings.TrimSpace(parts[1])
		}
		entitledUntil := now.Add(365 * 24 * time.Hour)
		if len(parts) > 2 && strings.TrimSpace(parts[2]) != "" {
			sec, err := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
			if err != nil {
				return nil, err
			}
			if sec <= 0 {
				entitledUntil = time.Time{}
			} else {
				entitledUntil = time.Unix(sec, 0).UTC()
			}
		}
		productID := "com.conncastle.agentaccess.pro.yearly"
		if len(parts) > 3 && strings.TrimSpace(parts[3]) != "" {
			productID = strings.TrimSpace(parts[3])
		}
		revoked := len(parts) > 4 && strings.EqualFold(strings.TrimSpace(parts[4]), "revoked")
		return &VerifiedTransaction{
			OriginalTransactionID: txID,
			AppAccountToken:       appAccountToken,
			EntitledUntil:         entitledUntil,
			ProductID:             productID,
			Revoked:               revoked,
			Active:                !revoked && !entitledUntil.IsZero() && now.Before(entitledUntil),
			Environment:           "Sandbox",
			SignedDate:            now,
		}, nil
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) == 3 {
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, err
		}
		var claims struct {
			OriginalTransactionID string `json:"originalTransactionId"`
			TransactionID         string `json:"transactionId"`
			AppAccountToken       string `json:"appAccountToken"`
			SignedDate            int64  `json:"signedDate"`
			ExpiresDate           int64  `json:"expiresDate"`
			RevocationDate        int64  `json:"revocationDate"`
			ProductID             string `json:"productId"`
			Environment           string `json:"environment"`
		}
		if err := json.Unmarshal(payloadBytes, &claims); err != nil {
			return nil, err
		}
		txID := strings.TrimSpace(claims.OriginalTransactionID)
		if txID == "" {
			txID = strings.TrimSpace(claims.TransactionID)
		}
		if txID == "" {
			return nil, errors.New("missing originalTransactionId in JWS")
		}
		entitledUntil := now.Add(365 * 24 * time.Hour)
		if claims.ExpiresDate > 0 {
			entitledUntil = time.UnixMilli(claims.ExpiresDate).UTC()
		}
		signedDate := now
		if claims.SignedDate > 0 {
			signedDate = time.UnixMilli(claims.SignedDate).UTC()
		}
		env := strings.TrimSpace(claims.Environment)
		if env == "" {
			env = "Sandbox"
		}
		revoked := claims.RevocationDate > 0
		return &VerifiedTransaction{
			OriginalTransactionID: txID,
			AppAccountToken:       strings.TrimSpace(claims.AppAccountToken),
			EntitledUntil:         entitledUntil,
			ProductID:             strings.TrimSpace(claims.ProductID),
			Revoked:               revoked,
			Active:                !revoked && !entitledUntil.IsZero() && now.Before(entitledUntil),
			Environment:           env,
			SignedDate:            signedDate,
		}, nil
	}
	return nil, errors.New("invalid dev signed transaction jws")
}

func (v devAppStoreVerifier) VerifySignedTransaction(_ context.Context, signedJWS string) (*VerifiedTransaction, error) {
	tx, err := v.parseSignedTransaction(signedJWS)
	if err != nil {
		return nil, err
	}
	if v.state != nil {
		v.state.mu.Lock()
		cp := *tx
		v.state.txs[tx.OriginalTransactionID] = &cp
		v.state.mu.Unlock()
	}
	return tx, nil
}

func (v devAppStoreVerifier) QueryLatestTransaction(_ context.Context, originalTransactionID string) (*VerifiedTransaction, error) {
	txID := strings.TrimSpace(originalTransactionID)
	if txID == "" {
		return nil, errors.New("missing originalTransactionId")
	}
	if v.state != nil {
		v.state.mu.Lock()
		tx, ok := v.state.txs[txID]
		v.state.mu.Unlock()
		if ok && tx != nil {
			cp := *tx
			return &cp, nil
		}
	}
	now := time.Now().UTC()
	if v.clock != nil {
		now = v.clock.Now()
	}
	return &VerifiedTransaction{
		OriginalTransactionID: txID,
		EntitledUntil:         now.Add(365 * 24 * time.Hour),
		ProductID:             "com.conncastle.agentaccess.pro.yearly",
		Active:                true,
		Environment:           "Sandbox",
		SignedDate:            now,
	}, nil
}

func (v devAppStoreVerifier) VerifyNotificationV2(_ context.Context, signedPayload string) (*AppStoreNotification, error) {
	trimmed := strings.TrimSpace(signedPayload)
	if trimmed == "" {
		return nil, errors.New("empty signedPayload")
	}
	now := time.Now().UTC()
	if v.clock != nil {
		now = v.clock.Now()
	}
	if strings.HasPrefix(trimmed, "dev-notif:") {
		parts := strings.Split(strings.TrimPrefix(trimmed, "dev-notif:"), ":")
		notifType := strings.TrimSpace(parts[0])
		if notifType == "" {
			return nil, errors.New("missing notificationType in dev-notif")
		}
		var subtype, txID string
		if len(parts) > 1 {
			subtype = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			txID = strings.TrimSpace(parts[2])
		}
		entitledUntil := now.Add(365 * 24 * time.Hour)
		if len(parts) > 3 && strings.TrimSpace(parts[3]) != "" {
			sec, err := strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64)
			if err != nil {
				return nil, err
			}
			if sec <= 0 {
				entitledUntil = time.Time{}
			} else {
				entitledUntil = time.Unix(sec, 0).UTC()
			}
		}
		revoked := (len(parts) > 4 && strings.EqualFold(strings.TrimSpace(parts[4]), "revoked")) ||
			notifType == "REFUND" || notifType == "REVOKE"
		var tx *VerifiedTransaction
		if txID != "" {
			tx = &VerifiedTransaction{
				OriginalTransactionID: txID,
				EntitledUntil:         entitledUntil,
				ProductID:             "com.conncastle.agentaccess.pro.yearly",
				Revoked:               revoked,
				Active:                !revoked && !entitledUntil.IsZero() && now.Before(entitledUntil),
				Environment:           "Sandbox",
				SignedDate:            now,
			}
		}
		return &AppStoreNotification{
			NotificationType: notifType,
			Subtype:          subtype,
			NotificationUUID: "dev-uuid-" + notifType,
			Environment:      "Sandbox",
			SignedDate:       now,
			Transaction:      tx,
		}, nil
	}

	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid dev notification jws")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var body struct {
		NotificationType string `json:"notificationType"`
		Subtype          string `json:"subtype"`
		NotificationUUID string `json:"notificationUUID"`
		SignedDate       int64  `json:"signedDate"`
		Data             struct {
			Environment           string `json:"environment"`
			SignedTransactionInfo string `json:"signedTransactionInfo"`
			SignedRenewalInfo     string `json:"signedRenewalInfo"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payloadBytes, &body); err != nil {
		return nil, err
	}
	notifType := strings.TrimSpace(body.NotificationType)
	if notifType == "" {
		return nil, errors.New("missing notificationType in JWS")
	}
	env := strings.TrimSpace(body.Data.Environment)
	if env == "" {
		env = "Sandbox"
	}
	signedDate := now
	if body.SignedDate > 0 {
		signedDate = time.UnixMilli(body.SignedDate).UTC()
	}

	var tx *VerifiedTransaction
	if strings.TrimSpace(body.Data.SignedTransactionInfo) != "" {
		tx, err = v.parseSignedTransaction(body.Data.SignedTransactionInfo)
		if err != nil {
			return nil, err
		}
		if tx.Environment == "" {
			tx.Environment = env
		}
	}
	if strings.TrimSpace(body.Data.SignedRenewalInfo) != "" && tx != nil {
		rParts := strings.Split(strings.TrimSpace(body.Data.SignedRenewalInfo), ".")
		if len(rParts) == 3 {
			if rBytes, err := base64.RawURLEncoding.DecodeString(rParts[1]); err == nil {
				var renewal struct {
					GracePeriodExpiresDate int64 `json:"gracePeriodExpiresDate"`
				}
				if json.Unmarshal(rBytes, &renewal) == nil && renewal.GracePeriodExpiresDate > 0 {
					grace := time.UnixMilli(renewal.GracePeriodExpiresDate).UTC()
					if notifType == "DID_FAIL_TO_RENEW" || grace.After(tx.EntitledUntil) {
						tx.EntitledUntil = grace
					}
				}
			}
		}
	}
	if tx != nil {
		if notifType == "REFUND" || notifType == "REVOKE" {
			tx.Revoked = true
		}
		tx.Active = !tx.Revoked && !tx.EntitledUntil.IsZero() && now.Before(tx.EntitledUntil)
	}

	return &AppStoreNotification{
		NotificationType: notifType,
		Subtype:          strings.TrimSpace(body.Subtype),
		NotificationUUID: strings.TrimSpace(body.NotificationUUID),
		Environment:      env,
		SignedDate:       signedDate,
		Transaction:      tx,
	}, nil
}
