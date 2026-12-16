package relay

import (
	"context"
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
)

const wsConnTTL = 3 * time.Hour

// HandleWSConnect authenticates and validates a WebSocket $connect upgrade
// without posting any frames (API Gateway rejects PostToConnection during $connect).
// Returns the exact HTTP status code (200 on success, 400/401/403/404/409/410 on error).
func (s *Server) HandleWSConnect(ctx context.Context, req WSConnectRequest) int {
	if s.isShuttingDown() {
		return http.StatusServiceUnavailable
	}
	if strings.TrimSpace(req.OriginHeader) != "" {
		return http.StatusForbidden
	}
	auth := req.AuthHeader
	if !strings.HasPrefix(auth, "Bearer ") {
		return http.StatusUnauthorized
	}
	token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if token == "" {
		return http.StatusUnauthorized
	}
	principal, err := s.store.LookupToken(ctx, e2ee.HashToken(token))
	if err != nil {
		return http.StatusUnauthorized
	}

	now := s.clock.Now()
	role := WSRole(strings.TrimSpace(req.Query.Get("role")))
	switch role {
	case WSRoleMac:
		if principal.Kind != PrincipalDevice || principal.Platform != pb.DevicePlatform_DEVICE_PLATFORM_MACOS {
			return http.StatusForbidden
		}
		if err := s.store.PutWSConn(ctx, &WSConnRecord{
			ConnID:    req.ConnID,
			Role:      WSRoleMac,
			UserID:    principal.UserID,
			DeviceID:  principal.DeviceID,
			ExpiresAt: now.Add(wsConnTTL),
		}); err != nil {
			s.logger.Error("failed persisting mac ws_conn", slog.String("error", err.Error()))
			return http.StatusInternalServerError
		}
		return http.StatusOK

	case WSRoleHost:
		if principal.Kind != PrincipalHost {
			return http.StatusForbidden
		}
		reqID := strings.TrimSpace(req.Query.Get("request_id"))
		if !protocol.IsValidRequestID(reqID) {
			return http.StatusBadRequest
		}
		meta, err := s.store.GetRequestMeta(ctx, reqID)
		if errors.Is(err, ErrNotFound) {
			return http.StatusNotFound
		}
		if err != nil {
			return http.StatusInternalServerError
		}
		if meta.Record.UserId != principal.UserID || meta.Record.HostId != principal.HostID {
			return http.StatusForbidden
		}
		if protocol.IsTerminalState(meta.Record.State) || now.Unix() >= meta.Record.ExpiresAt {
			return http.StatusGone
		}
		if err := s.store.PutWSConn(ctx, &WSConnRecord{
			ConnID:    req.ConnID,
			Role:      WSRoleHost,
			UserID:    principal.UserID,
			HostID:    principal.HostID,
			RequestID: reqID,
			ExpiresAt: now.Add(wsConnTTL),
		}); err != nil {
			s.logger.Error("failed persisting host ws_conn", slog.String("error", err.Error()))
			return http.StatusInternalServerError
		}
		return http.StatusOK

	case WSRoleApp:
		if principal.Kind != PrincipalDevice {
			return http.StatusForbidden
		}
		reqID := strings.TrimSpace(req.Query.Get("request_id"))
		if !protocol.IsValidRequestID(reqID) {
			return http.StatusBadRequest
		}
		attempt64, parseErr := strconv.ParseUint(strings.TrimSpace(req.Query.Get("attempt")), 10, 32)
		if parseErr != nil || attempt64 == 0 {
			return http.StatusBadRequest
		}
		attempt := uint32(attempt64)

		meta, err := s.store.GetRequestMeta(ctx, reqID)
		if errors.Is(err, ErrNotFound) {
			return http.StatusNotFound
		}
		if err != nil {
			return http.StatusInternalServerError
		}
		if meta.Record.UserId != principal.UserID {
			return http.StatusForbidden
		}
		if protocol.IsTerminalState(meta.Record.State) || now.Unix() >= meta.Record.ExpiresAt {
			return http.StatusGone
		}
		if meta.Record.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || meta.Record.Attempt != attempt {
			return http.StatusConflict
		}
		if meta.Record.GetActiveDeviceId() != principal.DeviceID {
			return http.StatusForbidden
		}
		if err := s.store.PutWSConn(ctx, &WSConnRecord{
			ConnID:    req.ConnID,
			Role:      WSRoleApp,
			UserID:    principal.UserID,
			DeviceID:  principal.DeviceID,
			RequestID: reqID,
			Attempt:   attempt,
			ExpiresAt: now.Add(wsConnTTL),
		}); err != nil {
			s.logger.Error("failed persisting app ws_conn", slog.String("error", err.Error()))
			return http.StatusInternalServerError
		}
		return http.StatusOK

	default:
		return http.StatusBadRequest
	}
}

// HandleWSMessage handles an incoming Base64-encoded RelaySocketFrame on $default.
func (s *Server) HandleWSMessage(ctx context.Context, connID string, rawText []byte) int {
	frame, err := protocol.DecodeRelaySocketFrame(rawText)
	if err != nil {
		s.logger.Warn("invalid websocket frame", slog.String("error", err.Error()))
		return http.StatusBadRequest
	}
	now := s.clock.Now()

	// Fast path: E2EE session frames & S3 blob refs authorize SOLELY from REQUEST
	// (never WS_CONN, which $disconnect deletes immediately) so late in-flight
	// frames drain cleanly across terminal/release transitions.
	switch k := frame.Kind.(type) {
	case *pb.RelaySocketFrame_WireFrame:
		return s.handleSessionForward(ctx, connID, rawText, k.WireFrame.RequestId, k.WireFrame.Attempt, k.WireFrame.Direction, k.WireFrame.TerminalOutcome, now)
	case *pb.RelaySocketFrame_WireFrameBlobRef:
		return s.handleSessionForward(ctx, connID, rawText, k.WireFrameBlobRef.RequestId, k.WireFrameBlobRef.Attempt, k.WireFrameBlobRef.Direction, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED, now)
	}

	// Control frames require authenticated WS_CONN tuple.
	conn, err := s.store.GetWSConn(ctx, connID)
	if errors.Is(err, ErrNotFound) {
		_ = PostSocketFrame(ctx, s.gateway, connID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, "connection unregistered"))
		return http.StatusOK
	}
	if err != nil {
		s.logger.Error("failed reading ws_conn", slog.String("error", err.Error()))
		return http.StatusInternalServerError
	}

	switch k := frame.Kind.(type) {
	case *pb.RelaySocketFrame_MacPresenceUpdate:
		s.handleWSMacPresence(ctx, conn, k.MacPresenceUpdate, now)
	case *pb.RelaySocketFrame_HostSessionJoin:
		s.handleWSHostJoin(ctx, conn, k.HostSessionJoin, now)
	case *pb.RelaySocketFrame_AppSessionJoin:
		s.handleWSAppJoin(ctx, conn, now)
	case *pb.RelaySocketFrame_SocketPing:
		s.handleWSPing(ctx, conn, now)
	default:
		return http.StatusBadRequest
	}
	return http.StatusOK
}

// HandleWSDisconnect cleans up WS_CONN and updates role-specific routing/presence state.
func (s *Server) HandleWSDisconnect(ctx context.Context, connID string) {
	conn, err := s.store.GetWSConn(ctx, connID)
	_ = s.store.DeleteWSConn(ctx, connID)
	if err != nil || conn == nil {
		return
	}
	now := s.clock.Now()
	switch conn.Role {
	case WSRoleMac:
		s.handleMacGone(ctx, conn.UserID, conn.DeviceID, connID, now, "")
	case WSRoleHost:
		s.handleHostGone(ctx, conn.RequestID, connID, now)
	case WSRoleApp:
		s.handleAppGone(ctx, conn.RequestID, connID, conn.Attempt, now)
	}
}

func (s *Server) handleSessionForward(
	ctx context.Context,
	connID string,
	rawText []byte,
	reqID string,
	attempt uint32,
	dir pb.FrameDirection,
	terminalOutcome pb.CommandOutcome,
	now time.Time,
) int {
	meta, err := s.store.GetRequestMeta(ctx, reqID)
	if errors.Is(err, ErrNotFound) {
		return http.StatusOK
	}
	if err != nil {
		s.logger.Error("failed reading request meta for forward", slog.String("request_id", reqID), slog.String("error", err.Error()))
		return http.StatusInternalServerError
	}
	if meta == nil || meta.Record == nil {
		return http.StatusOK
	}

	switch dir {
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP:
		if connID != meta.HostConnID || attempt != meta.AppAttempt || meta.AppConnID == "" {
			return http.StatusOK
		}
		// Commit-before-forward on CommandExited so request state is durable before
		// the app receives CommandExited and closes its session (never closing either
		// socket from the server so endpoints drain their reorder buffers cleanly).
		// Forward ONLY after a successful commit or confirmation that the exact same
		// outcome for this attempt was already committed (idempotent duplicate).
		switch terminalOutcome {
		case pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED:
			_, err := s.store.CompleteRequest(ctx, reqID, attempt, now)
			switch {
			case err == nil:
				s.logger.Info("request completed",
					slog.String("request_id", reqID),
					slog.Uint64("attempt", uint64(attempt)),
				)
				s.NotifyRequestTerminal(ctx, reqID, false)
			case errors.Is(err, ErrExpired):
				s.NotifyRequestTerminal(ctx, reqID, true)
				return http.StatusOK
			case errors.Is(err, ErrNotFound):
				return http.StatusOK
			case errors.Is(err, ErrInvalidState), errors.Is(err, ErrConflict):
				cur, getErr := s.store.GetRequestMeta(ctx, reqID)
				if errors.Is(getErr, ErrNotFound) {
					return http.StatusOK
				}
				if getErr != nil {
					s.logger.Error("failed confirming completed request state", slog.String("request_id", reqID), slog.String("error", getErr.Error()))
					return http.StatusInternalServerError
				}
				if cur == nil || cur.Record == nil ||
					cur.Record.State != pb.RequestState_REQUEST_STATE_COMPLETED ||
					cur.Record.Attempt != attempt {
					return http.StatusOK
				}
			default:
				s.logger.Error("failed committing completed request", slog.String("request_id", reqID), slog.String("error", err.Error()))
				return http.StatusInternalServerError
			}

		case pb.CommandOutcome_COMMAND_OUTCOME_FAILED:
			_, released, err := s.store.ReleaseReadyLock(ctx, reqID, attempt, now)
			switch {
			case errors.Is(err, ErrExpired):
				s.NotifyRequestTerminal(ctx, reqID, true)
				return http.StatusOK
			case errors.Is(err, ErrNotFound):
				return http.StatusOK
			case err != nil:
				s.logger.Error("failed releasing lock on failed command", slog.String("request_id", reqID), slog.String("error", err.Error()))
				return http.StatusInternalServerError
			case released:
				s.logger.Info("attempt failed; lock released",
					slog.String("request_id", reqID),
					slog.Uint64("attempt", uint64(attempt)),
				)
				s.pokeMacs(ctx, meta.Record.UserId, now, reqID)
				s.evaluateRequestBestEffort(ctx, reqID, now)
			default:
				cur, getErr := s.store.GetRequestMeta(ctx, reqID)
				if errors.Is(getErr, ErrNotFound) {
					return http.StatusOK
				}
				if getErr != nil {
					s.logger.Error("failed confirming failed attempt state", slog.String("request_id", reqID), slog.String("error", getErr.Error()))
					return http.StatusInternalServerError
				}
				// Allow idempotent duplicate CommandExited(FAILED) only if this exact
				// attempt has already released back to PENDING without a newer attempt.
				if cur == nil || cur.Record == nil ||
					cur.Record.State != pb.RequestState_REQUEST_STATE_PENDING ||
					cur.Record.Attempt != attempt ||
					cur.AppAttempt != attempt {
					return http.StatusOK
				}
			}
		}

		if err := s.gateway.PostToConnection(ctx, meta.AppConnID, rawText); errors.Is(err, ErrConnectionGone) {
			s.handleAppGone(ctx, reqID, meta.AppConnID, meta.AppAttempt, now)
		}

	case pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
		if connID != meta.AppConnID || attempt != meta.AppAttempt || meta.HostConnID == "" {
			return http.StatusOK
		}
		if err := s.gateway.PostToConnection(ctx, meta.HostConnID, rawText); errors.Is(err, ErrConnectionGone) {
			s.handleHostGone(ctx, reqID, meta.HostConnID, now)
		}
	}
	return http.StatusOK
}

func (s *Server) handleWSMacPresence(ctx context.Context, conn *WSConnRecord, update *pb.MacPresenceUpdate, now time.Time) {
	if conn.Role != WSRoleMac {
		return
	}
	active, err := s.store.IsDeviceActive(ctx, conn.UserID, conn.DeviceID)
	if err != nil {
		return
	}
	if !active {
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "device revoked"))
		_ = s.gateway.DeleteConnection(ctx, conn.ConnID)
		return
	}

	if err := s.store.PutWSMac(ctx, &WSMacRecord{
		UserID:    conn.UserID,
		DeviceID:  conn.DeviceID,
		ConnID:    conn.ConnID,
		Status:    update.Status,
		ExpiresAt: now.Add(wsConnTTL),
	}); err != nil {
		s.logger.Error("failed writing ws_mac", slog.String("error", err.Error()))
		return
	}

	for _, reqID := range update.ShownRequestIds {
		_, _ = s.store.MarkRequestMacAcked(ctx, conn.UserID, reqID)
	}

	// Explicit LOCKED / SLEEPING: if 0 ONLINE_UNLOCKED Macs remain, immediately
	// evaluate active unescalated PENDING requests -> immediate mobile escalation.
	if update.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED ||
		update.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_SLEEPING {
		macs, err := s.store.ListWSMacs(ctx, conn.UserID, now)
		if err != nil {
			return
		}
		unlocked := 0
		for _, m := range macs {
			if m.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				unlocked++
			}
		}
		if unlocked == 0 {
			metas, err := s.store.ListActiveRequestMetas(ctx, conn.UserID)
			if err != nil {
				return
			}
			for _, m := range metas {
				if m.Record.State == pb.RequestState_REQUEST_STATE_PENDING && !m.MobileEscalated {
					// Explicit LOCKED/SLEEPING must override any prior disconnect grace window.
					if _, clearErr := s.store.ClearRequestMacGrace(ctx, conn.UserID, m.Record.Id); clearErr != nil {
						s.logger.Warn("failed clearing mac disconnect grace on explicit lock/sleep",
							slog.String("request_id", m.Record.Id),
							slog.String("error", clearErr.Error()),
						)
						continue
					}
					s.evaluateRequestBestEffort(ctx, m.Record.Id, now)
				}
			}
		}
	}

	_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_SocketPong{SocketPong: &pb.SocketPong{}},
	})
}

func (s *Server) handleWSHostJoin(ctx context.Context, conn *WSConnRecord, join *pb.HostSessionJoin, now time.Time) {
	if conn.Role != WSRoleHost {
		return
	}
	active, err := s.store.IsHostActive(ctx, conn.UserID, conn.HostID)
	if err != nil {
		return
	}
	if !active {
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "host revoked"))
		_ = s.gateway.DeleteConnection(ctx, conn.ConnID)
		return
	}

	res, err := s.store.BindHostSession(ctx, conn.RequestID, conn.HostID, conn.ConnID, join.HostNonce, now)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnauthorized) {
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "request unavailable"))
		return
	}
	if err != nil {
		s.logger.Error("failed binding host session", slog.String("request_id", conn.RequestID), slog.String("error", err.Error()))
		return
	}
	if res.WasTerminal {
		detail := "terminal"
		if res.Meta != nil && res.Meta.Record != nil {
			detail = protocol.FormatRequestState(res.Meta.Record.State)
		}
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, detail))
		return
	}

	s.logger.Info("host session connected",
		slog.String("request_id", conn.RequestID),
		slog.String("host_id", conn.HostID),
	)
	_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_HostSessionJoined{HostSessionJoined: &pb.HostSessionJoined{}},
	})

	if res.OldHostConnID != "" && res.OldHostConnID != conn.ConnID {
		_ = PostSocketFrame(ctx, s.gateway, res.OldHostConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, "superseded by new host connection"))
		_ = s.gateway.DeleteConnection(ctx, res.OldHostConnID)
	}
	if res.ReleasedAttempt > 0 {
		if res.OldAppConnID != "" {
			_ = PostSocketFrame(ctx, s.gateway, res.OldAppConnID, attemptAbortedFrame(res.ReleasedAttempt, "host reconnected"))
		}
		s.pokeMacs(ctx, conn.UserID, now, conn.RequestID)
		s.evaluateRequestBestEffort(ctx, conn.RequestID, now)
	}
}

func (s *Server) handleWSAppJoin(ctx context.Context, conn *WSConnRecord, now time.Time) {
	if conn.Role != WSRoleApp {
		return
	}
	active, err := s.store.IsDeviceActive(ctx, conn.UserID, conn.DeviceID)
	if err != nil {
		return
	}
	if !active {
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, attemptAbortedFrame(conn.Attempt, "device revoked"))
		_ = s.gateway.DeleteConnection(ctx, conn.ConnID)
		return
	}

	leaseUntil := now.Add(s.cfg.AttemptLeaseTTL)
	res, err := s.store.BindAppSession(ctx, conn.RequestID, conn.UserID, conn.DeviceID, conn.ConnID, conn.Attempt, leaseUntil, now)
	switch {
	case errors.Is(err, ErrHostOffline):
		_, released, relErr := s.store.ReleaseReadyLock(ctx, conn.RequestID, conn.Attempt, now)
		if errors.Is(relErr, ErrExpired) {
			s.NotifyRequestTerminal(ctx, conn.RequestID, true)
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "expired"))
			return
		}
		if released {
			s.pokeMacs(ctx, conn.UserID, now, conn.RequestID)
		}
		s.evaluateRequestBestEffort(ctx, conn.RequestID, now)
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, attemptAbortedFrame(conn.Attempt, "host offline"))
		return
	case errors.Is(err, ErrExpired), errors.Is(err, ErrInvalidState), errors.Is(err, ErrNotFound):
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "request ended"))
		return
	case errors.Is(err, ErrConflict):
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, attemptAbortedFrame(conn.Attempt, "attempt no longer active"))
		return
	case err != nil:
		s.logger.Error("failed binding app session", slog.String("request_id", conn.RequestID), slog.String("error", err.Error()))
		return
	}

	s.logger.Info("app session connected",
		slog.String("request_id", conn.RequestID),
		slog.String("device_id", conn.DeviceID),
		slog.Uint64("attempt", uint64(conn.Attempt)),
	)
	_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_AppSessionJoined{
			AppSessionJoined: &pb.AppSessionJoined{
				HostNonce: res.HostNonce,
			},
		},
	})
	if res.OldAppConnID != "" && res.OldAppConnID != conn.ConnID {
		_ = PostSocketFrame(ctx, s.gateway, res.OldAppConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, "superseded by new app connection"))
		_ = s.gateway.DeleteConnection(ctx, res.OldAppConnID)
	}
	s.evaluateRequestBestEffort(ctx, conn.RequestID, now)
}

func (s *Server) handleWSPing(ctx context.Context, conn *WSConnRecord, now time.Time) {
	switch conn.Role {
	case WSRoleMac:
		active, err := s.store.IsDeviceActive(ctx, conn.UserID, conn.DeviceID)
		if err != nil {
			return
		}
		if !active {
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "device revoked"))
			_ = s.gateway.DeleteConnection(ctx, conn.ConnID)
			return
		}
		macs, err := s.store.ListWSMacs(ctx, conn.UserID, now)
		if err != nil {
			return
		}
		var current *WSMacRecord
		for _, m := range macs {
			if m.DeviceID == conn.DeviceID && m.ConnID == conn.ConnID {
				current = m
				break
			}
		}
		if current == nil {
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, "mac registration missing"))
			return
		}
		// Do NOT write WSMAC on ping: wsConnTTL (3h) already exceeds API Gateway's
		// 2h connection cap and the Mac's 105m proactive reconnect, and rewriting the
		// whole WSMAC item races with concurrent LOCKED/SLEEPING updates or $disconnect.
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_SocketPong{SocketPong: &pb.SocketPong{}},
		})

	case WSRoleHost:
		meta, err := s.store.GetRequestMeta(ctx, conn.RequestID)
		if errors.Is(err, ErrNotFound) {
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "not found"))
			return
		}
		if err != nil {
			return
		}
		if !protocol.IsTerminalState(meta.Record.State) && now.Unix() >= meta.Record.ExpiresAt {
			s.evaluateRequestBestEffort(ctx, conn.RequestID, now)
			return
		}
		if protocol.IsTerminalState(meta.Record.State) {
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, protocol.FormatRequestState(meta.Record.State)))
			return
		}
		if meta.HostConnID != conn.ConnID {
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, "host connection replaced"))
			return
		}
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_SocketPong{SocketPong: &pb.SocketPong{}},
		})

	case WSRoleApp:
		leaseUntil := now.Add(s.cfg.AttemptLeaseTTL)
		meta, renewed, err := s.store.RenewAppLease(ctx, conn.RequestID, conn.ConnID, conn.Attempt, leaseUntil, now)
		if errors.Is(err, ErrNotFound) {
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, "not found"))
			return
		}
		if err != nil {
			return
		}
		if !renewed {
			if meta != nil && meta.Record != nil && (protocol.IsTerminalState(meta.Record.State) || now.Unix() >= meta.Record.ExpiresAt) {
				detail := protocol.FormatRequestState(meta.Record.State)
				if !protocol.IsTerminalState(meta.Record.State) && now.Unix() >= meta.Record.ExpiresAt {
					s.evaluateRequestBestEffort(ctx, conn.RequestID, now)
					detail = "expired"
				}
				_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, detail))
				return
			}
			_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, attemptAbortedFrame(conn.Attempt, "attempt no longer active"))
			return
		}
		_ = PostSocketFrame(ctx, s.gateway, conn.ConnID, &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_SocketPong{SocketPong: &pb.SocketPong{}},
		})
	}
}

func (s *Server) handleHostGone(ctx context.Context, requestID, deadConnID string, now time.Time) {
	res, err := s.store.UnbindHostSession(ctx, requestID, deadConnID, now)
	if err != nil || res == nil || !res.Unbound {
		return
	}
	if res.ReleasedAttempt > 0 {
		if res.OldAppConnID != "" {
			_ = PostSocketFrame(ctx, s.gateway, res.OldAppConnID, attemptAbortedFrame(res.ReleasedAttempt, "host disconnected"))
		}
		if res.Meta != nil && res.Meta.Record != nil {
			s.pokeMacs(ctx, res.Meta.Record.UserId, now, requestID)
		}
		s.evaluateRequestBestEffort(ctx, requestID, now)
	}
}

func (s *Server) handleAppGone(ctx context.Context, requestID, deadConnID string, deadAttempt uint32, now time.Time) {
	res, err := s.store.UnbindAppSession(ctx, requestID, deadConnID, deadAttempt, now)
	if err != nil || res == nil || !res.Unbound {
		return
	}
	if res.ReleasedAttempt > 0 {
		if res.HostConnID != "" {
			_ = PostSocketFrame(ctx, s.gateway, res.HostConnID, attemptAbortedFrame(res.ReleasedAttempt, "app disconnected"))
		}
		if res.Meta != nil && res.Meta.Record != nil {
			s.pokeMacs(ctx, res.Meta.Record.UserId, now, requestID)
		}
		s.evaluateRequestBestEffort(ctx, requestID, now)
	}
}

func socketClosedFrame(reason pb.SocketCloseReason, detail string) *pb.RelaySocketFrame {
	return &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_SocketClosed{
			SocketClosed: &pb.SocketClosed{
				Reason: reason,
				Detail: detail,
			},
		},
	}
}

func attemptAbortedFrame(attempt uint32, detail string) *pb.RelaySocketFrame {
	return &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_SocketClosed{
			SocketClosed: &pb.SocketClosed{
				Reason:  pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED,
				Detail:  detail,
				Attempt: attempt,
			},
		},
	}
}

// --- S3 E2EE Blob Side-Channel HTTP Endpoints (§3.4) ---

func (s *Server) parseAndAuthorizeBlobRoute(
	w http.ResponseWriter,
	r *http.Request,
	principal *AuthPrincipal,
	isPut bool,
) (reqID string, attempt uint32, dir pb.FrameDirection, dirStr string, seq uint64, ok bool) {
	reqID = r.PathValue("id")
	if !protocol.IsValidRequestID(reqID) {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid request_id")
		return "", 0, 0, "", 0, false
	}
	attempt64, err := strconv.ParseUint(r.PathValue("attempt"), 10, 32)
	if err != nil || attempt64 == 0 {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid attempt")
		return "", 0, 0, "", 0, false
	}
	attempt = uint32(attempt64)

	dirStr = r.PathValue("direction")
	dir, err = protocol.ParseFrameDirection(dirStr)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid direction")
		return "", 0, 0, "", 0, false
	}

	seq, err = strconv.ParseUint(r.PathValue("seq"), 10, 64)
	if err != nil || seq == 0 {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "invalid seq")
		return "", 0, 0, "", 0, false
	}

	// Principal kind strictly fixes allowed direction.
	switch principal.Kind {
	case PrincipalHost:
		if isPut && dir != pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP {
			s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host may only PUT host_to_app blobs")
			return "", 0, 0, "", 0, false
		}
		if !isPut && dir != pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST {
			s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host may only GET app_to_host blobs")
			return "", 0, 0, "", 0, false
		}
	case PrincipalDevice:
		if isPut && dir != pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST {
			s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device may only PUT app_to_host blobs")
			return "", 0, 0, "", 0, false
		}
		if !isPut && dir != pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP {
			s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device may only GET host_to_app blobs")
			return "", 0, 0, "", 0, false
		}
	default:
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host or device token required")
		return "", 0, 0, "", 0, false
	}

	meta, err := s.store.GetRequestMeta(r.Context(), reqID)
	if err != nil {
		s.writeStoreError(w, err)
		return "", 0, 0, "", 0, false
	}
	if meta.Record.UserId != principal.UserID || (principal.Kind == PrincipalHost && meta.Record.HostId != principal.HostID) {
		s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "request not found")
		return "", 0, 0, "", 0, false
	}
	// Authorized regardless of terminal state, provided attempt <= REQUEST.attempt.
	if attempt > meta.Record.Attempt {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "attempt not authorized")
		return "", 0, 0, "", 0, false
	}
	return reqID, attempt, dir, dirStr, seq, true
}

func (s *Server) handlePutSessionBlob(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	reqID, attempt, dir, dirStr, seq, ok := s.parseAndAuthorizeBlobRoute(w, r, principal, true)
	if !ok {
		return
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(protocol.MaxBlobBytes)+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "failed reading blob body")
		return
	}
	if len(data) == 0 {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "empty blob body")
		return
	}
	if len(data) > protocol.MaxBlobBytes {
		s.writeError(w, http.StatusRequestEntityTooLarge, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "blob exceeds maximum size")
		return
	}
	var wf pb.WireFrame
	if err := protocol.UnmarshalStrict(data, &wf, protocol.ValidateWireFrame); err != nil {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, err.Error())
		return
	}
	if wf.RequestId != reqID || wf.Attempt != attempt || wf.Direction != dir || wf.Envelope.Seq != seq {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "wire frame metadata does not match blob path")
		return
	}
	if wf.TerminalOutcome != pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "terminal frames must be sent inline")
		return
	}
	if err := s.blobStore.Put(r.Context(), sessionBlobKey(reqID, attempt, dirStr, seq), data); err != nil {
		s.logger.Error("failed storing session blob", slog.String("request_id", reqID), slog.String("error", err.Error()))
		s.writeError(w, http.StatusInternalServerError, pb.ErrorCode_ERROR_CODE_UNSPECIFIED, "failed storing session blob")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetSessionBlob(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	reqID, attempt, _, dirStr, seq, ok := s.parseAndAuthorizeBlobRoute(w, r, principal, false)
	if !ok {
		return
	}
	data, err := s.blobStore.Get(r.Context(), sessionBlobKey(reqID, attempt, dirStr, seq))
	if errors.Is(err, ErrNotFound) {
		s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "blob not found")
		return
	}
	if err != nil {
		s.logger.Error("failed reading session blob", slog.String("request_id", reqID), slog.String("error", err.Error()))
		s.writeError(w, http.StatusInternalServerError, pb.ErrorCode_ERROR_CODE_UNSPECIFIED, "failed reading session blob")
		return
	}
	w.Header().Set("Content-Type", ContentTypeProtobuf)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
