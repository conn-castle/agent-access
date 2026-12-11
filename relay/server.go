package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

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

// Config controls relay timings and optional dev-only helpers.
type Config struct {
	MacLeaseTTL     time.Duration
	MacAckTimeout   time.Duration
	EscalateDelay   time.Duration
	RequestLifetime time.Duration
	PairingLifetime time.Duration
	ReadyLeaseTTL   time.Duration
	TickInterval    time.Duration
	EnableDevAuth   bool
}

func DefaultConfig() Config {
	return Config{
		MacLeaseTTL:     45 * time.Second,
		MacAckTimeout:   10 * time.Second,
		EscalateDelay:   5 * time.Minute,
		RequestLifetime: 24 * time.Hour,
		PairingLifetime: 10 * time.Minute,
		ReadyLeaseTTL:   30 * time.Second,
		TickInterval:    250 * time.Millisecond,
		EnableDevAuth:   false,
	}
}

// Server serves the Agent Access HTTP (Protobuf) + WebSocket blind relay.
type Server struct {
	store     Store
	clock     Clock
	notifier  Notifier
	logger    *slog.Logger
	cfg       Config
	hub       *sessionHub
	scheduler *Scheduler
	mux       *http.ServeMux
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

	s := &Server{
		store:    store,
		clock:    clock,
		notifier: notifier,
		logger:   logger,
		cfg:      cfg,
		mux:      http.NewServeMux(),
	}
	s.hub = newSessionHub(func(reqID string, attempt uint32) {
		if released, err := store.ReleaseReadyLock(context.Background(), reqID, attempt, clock.Now()); err == nil && released != nil {
			s.hub.notifyWaiters(reqID)
			s.scheduler.Step(context.Background())
		}
	})
	s.scheduler = NewScheduler(store, clock, notifier, logger, cfg, s.hub.TryReleaseStaleAttempt, func(reqID string, rec *pb.AuthRequestRecord) {
		s.hub.notifyWaiters(reqID)
		if rec != nil && protocol.IsTerminalState(rec.State) {
			s.hub.closeTerminal(reqID, CloseCodeRequestTerminal, protocol.FormatRequestState(rec.State))
		}
	})
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler { return s.mux }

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
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	// Local dev-only session helper (never enabled by default).
	if s.cfg.EnableDevAuth {
		s.mux.HandleFunc("POST /v1/dev/session", s.handleDevSession)
	}

	// Host pairing (host init + poll, app view + approve).
	s.mux.HandleFunc("POST /v1/pairings", s.handlePairingInit)
	s.mux.HandleFunc("GET /v1/pairings/{lookup_id}/status", s.handlePairingPoll)
	s.mux.HandleFunc("GET /v1/pairings/{lookup_id}", s.requireAuth(s.handlePairingGet))
	s.mux.HandleFunc("POST /v1/pairings/{lookup_id}/approve", s.requireAuth(s.handlePairingApprove))

	// Account key, devices, presence.
	s.mux.HandleFunc("POST /v1/account/key", s.requireAuth(s.handleRegisterAccountKey))
	s.mux.HandleFunc("DELETE /v1/account", s.requireAuth(s.handleDeleteAccount))
	s.mux.HandleFunc("POST /v1/devices", s.requireAuth(s.handleRegisterDevice))
	s.mux.HandleFunc("GET /v1/devices", s.requireAuth(s.handleListDevices))
	s.mux.HandleFunc("DELETE /v1/devices/{id}", s.requireAuth(s.handleRevokeDeviceOrHost))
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
	s.logger.Info("account deleted", slog.String("user_id", principal.UserID))
	w.WriteHeader(http.StatusNoContent)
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
	now := s.clock.Now()
	acct, err := s.store.GetAccount(r.Context(), principal.UserID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if !now.Before(acct.EntitledUntil) {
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
	s.writeProto(w, http.StatusCreated, rec)
}

func (s *Server) handleListRequests(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	s.scheduler.Step(r.Context())
	list, err := s.store.ListActiveRequests(r.Context(), principal.UserID, s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeProto(w, http.StatusOK, &pb.ListRequestsResponse{Requests: list})
}

func (s *Server) handleGetRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	reqID := r.PathValue("id")
	waitSec := 0
	if raw := r.URL.Query().Get("wait_seconds"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid wait_seconds")
			return
		}
		if parsed > maxWaitSeconds {
			parsed = maxWaitSeconds
		}
		waitSec = parsed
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
	s.writeProto(w, http.StatusOK, rec)
}

func (s *Server) handleDenyRequest(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if principal.Kind == PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "user or device token required")
		return
	}
	reqID := r.PathValue("id")
	rec, err := s.store.DenyRequest(r.Context(), principal.UserID, reqID, s.clock.Now())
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
	s.writeProto(w, http.StatusOK, rec)
}
