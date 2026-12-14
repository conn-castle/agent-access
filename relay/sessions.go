package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

const (
	// Custom WebSocket close codes so the host helper distinguishes recoverable
	// attempt aborts from terminal request endings without relay frame forging.
	CloseCodeAttemptAborted  = protocol.CloseCodeAttemptAborted
	CloseCodeRequestTerminal = protocol.CloseCodeRequestTerminal
	CloseCodeReplaced        = protocol.CloseCodeReplaced

	maxWireFrameBytes       = 4 * 1024 * 1024 // 4 MiB safety cap per frame.
	wsForwardWriteTimeout   = 10 * time.Second
	defaultWSPingTimeout    = 10 * time.Second
	defaultWSMaxMissedPings = 3
)

type activeSession struct {
	mu                  sync.Mutex
	host                *websocket.Conn
	hostNonce           []byte
	app                 *websocket.Conn
	attempt             uint32
	attachedAttempt     uint32
	appReservingAttempt uint32
	userID              string
	hostID              string
	deviceID            string
}

type wsReservation struct {
	userID      string
	kind        PrincipalKind
	targetID    string
	invalidated bool
}

type sessionHub struct {
	mu           sync.Mutex
	closed       bool
	sessions     map[string]*activeSession
	reservations map[*wsReservation]struct{}
	waiters      map[string]map[chan struct{}]struct{}
	onAbort      func(requestID string, attempt uint32)
}

func newSessionHub(onAbort func(requestID string, attempt uint32)) *sessionHub {
	return &sessionHub{
		sessions:     make(map[string]*activeSession),
		reservations: make(map[*wsReservation]struct{}),
		waiters:      make(map[string]map[chan struct{}]struct{}),
		onAbort:      onAbort,
	}
}

func (h *sessionHub) reserveHost(userID, hostID string) *wsReservation {
	res := &wsReservation{
		userID:   userID,
		kind:     PrincipalHost,
		targetID: hostID,
	}
	h.mu.Lock()
	if h.closed {
		res.invalidated = true
	} else {
		h.reservations[res] = struct{}{}
	}
	h.mu.Unlock()
	return res
}

func (h *sessionHub) releaseReservation(res *wsReservation) {
	if res == nil {
		return
	}
	h.mu.Lock()
	delete(h.reservations, res)
	h.mu.Unlock()
}

func (h *sessionHub) attachHost(requestID, userID, hostID string, hostNonce []byte, conn *websocket.Conn, res *wsReservation) (*activeSession, *websocket.Conn, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if res != nil {
		delete(h.reservations, res)
	}
	if res == nil || res.invalidated {
		return nil, nil, false
	}
	sess, ok := h.sessions[requestID]
	if !ok {
		sess = &activeSession{}
		h.sessions[requestID] = sess
	}
	sess.mu.Lock()
	prevHost := sess.host
	sess.host = conn
	sess.hostNonce = bytes.Clone(hostNonce)
	sess.userID = userID
	sess.hostID = hostID
	sess.mu.Unlock()
	return sess, prevHost, true
}

func (h *sessionHub) hasOnlineHost(requestID string) bool {
	h.mu.Lock()
	sess, ok := h.sessions[requestID]
	h.mu.Unlock()
	if !ok {
		return false
	}
	sess.mu.Lock()
	online := sess.host != nil
	sess.mu.Unlock()
	return online
}

func (h *sessionHub) TryReleaseStaleAttempt(reqID string, attempt uint32, releaseFn func() error) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	sess, ok := h.sessions[reqID]
	if !ok {
		if releaseFn != nil {
			return releaseFn() == nil
		}
		return true
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if !(sess.app == nil && sess.appReservingAttempt != attempt && sess.attachedAttempt < attempt) {
		return false
	}
	prevAttached := sess.attachedAttempt
	sess.attachedAttempt = attempt
	if releaseFn != nil {
		if err := releaseFn(); err != nil {
			sess.attachedAttempt = prevAttached
			return false
		}
	}
	return true
}

func (h *sessionHub) reserveAppAttempt(requestID, userID, deviceID string, attempt uint32) (sess *activeSession, res *wsReservation, hostNonce []byte, hostOnline bool, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, nil, nil, false, false
	}
	sess, exists := h.sessions[requestID]
	if !exists {
		return nil, nil, nil, false, false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.host == nil || len(sess.hostNonce) != protocol.SessionNonceSize {
		return nil, nil, nil, false, false
	}
	if sess.app != nil || attempt <= sess.attachedAttempt || attempt <= sess.appReservingAttempt {
		return nil, nil, nil, true, false
	}
	res = &wsReservation{
		userID:   userID,
		kind:     PrincipalDevice,
		targetID: deviceID,
	}
	h.reservations[res] = struct{}{}
	sess.appReservingAttempt = attempt
	sess.userID = userID
	sess.deviceID = deviceID
	return sess, res, bytes.Clone(sess.hostNonce), true, true
}

func (h *sessionHub) rollbackAppAttempt(requestID string, sess *activeSession, attempt uint32, res *wsReservation) {
	h.mu.Lock()
	if res != nil {
		delete(h.reservations, res)
	}
	sess.mu.Lock()
	if sess.app == nil && sess.appReservingAttempt == attempt {
		sess.appReservingAttempt = 0
		sess.deviceID = ""
	}
	empty := sess.host == nil && sess.app == nil
	sess.mu.Unlock()
	if empty && h.sessions[requestID] == sess {
		delete(h.sessions, requestID)
	}
	h.mu.Unlock()
}

func (h *sessionHub) completeAppAttach(requestID string, sess *activeSession, conn *websocket.Conn, attempt uint32, res *wsReservation) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if res != nil {
		delete(h.reservations, res)
	}
	cur, exists := h.sessions[requestID]
	if !exists || cur != sess {
		return false
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if res == nil || res.invalidated || sess.host == nil || sess.app != nil || sess.appReservingAttempt != attempt || sess.attachedAttempt >= attempt {
		if sess.appReservingAttempt == attempt {
			sess.appReservingAttempt = 0
			sess.deviceID = ""
		}
		return false
	}
	sess.app = conn
	sess.appReservingAttempt = 0
	sess.attachedAttempt = attempt
	sess.attempt = attempt
	return true
}

func (h *sessionHub) cleanupIfEmpty(requestID string, sess *activeSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cur, ok := h.sessions[requestID]
	if !ok || cur != sess {
		return
	}
	sess.mu.Lock()
	empty := sess.host == nil && sess.app == nil
	sess.mu.Unlock()
	if empty {
		delete(h.sessions, requestID)
	}
}

func (h *sessionHub) subscribeWait(requestID string) (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.waiters[requestID] == nil {
		h.waiters[requestID] = make(map[chan struct{}]struct{})
	}
	h.waiters[requestID][ch] = struct{}{}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		if set := h.waiters[requestID]; set != nil {
			delete(set, ch)
			if len(set) == 0 {
				delete(h.waiters, requestID)
			}
		}
		h.mu.Unlock()
	}
	return ch, cancel
}

func (h *sessionHub) notifyWaiters(requestID string) {
	h.mu.Lock()
	set := h.waiters[requestID]
	for ch := range set {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
}

func (h *sessionHub) closeTerminal(requestID string, code websocket.StatusCode, reason string) {
	h.mu.Lock()
	sess, ok := h.sessions[requestID]
	if ok {
		delete(h.sessions, requestID)
	}
	h.mu.Unlock()
	if !ok {
		return
	}
	sess.mu.Lock()
	host := sess.host
	app := sess.app
	sess.host = nil
	sess.hostNonce = nil
	sess.app = nil
	sess.appReservingAttempt = 0
	sess.hostID = ""
	sess.deviceID = ""
	sess.userID = ""
	sess.mu.Unlock()
	if host != nil {
		_ = host.Close(code, reason)
	}
	if app != nil {
		_ = app.Close(code, reason)
	}
}

type closedSessionItem struct {
	reqID   string
	host    *websocket.Conn
	app     *websocket.Conn
	attempt uint32
}

// CloseByHost synchronously closes all live WebSocket sessions for a revoked
// host, invalidates any in-flight host handshakes, and removes them from the hub.
func (h *sessionHub) CloseByHost(userID, hostID string) {
	var toClose []closedSessionItem
	h.mu.Lock()
	for res := range h.reservations {
		if res.userID == userID && res.kind == PrincipalHost && res.targetID == hostID {
			res.invalidated = true
		}
	}
	for reqID, sess := range h.sessions {
		sess.mu.Lock()
		if sess.userID == userID && sess.hostID == hostID {
			toClose = append(toClose, closedSessionItem{
				reqID:   reqID,
				host:    sess.host,
				app:     sess.app,
				attempt: sess.attempt,
			})
			sess.host = nil
			sess.hostNonce = nil
			sess.app = nil
			sess.appReservingAttempt = 0
			sess.hostID = ""
			sess.deviceID = ""
			sess.userID = ""
			delete(h.sessions, reqID)
		}
		sess.mu.Unlock()
	}
	h.mu.Unlock()

	for _, item := range toClose {
		if item.host != nil {
			_ = item.host.Close(CloseCodeRequestTerminal, "host revoked")
		}
		if item.app != nil {
			_ = item.app.Close(CloseCodeAttemptAborted, "host revoked")
			if h.onAbort != nil {
				h.onAbort(item.reqID, item.attempt)
			}
		}
		h.notifyWaiters(item.reqID)
	}
}

// CloseByDevice synchronously closes all live WebSocket sessions for a revoked
// device, invalidates any in-flight device handshakes, aborts any paired host
// attempt, releases locks, and cleans the hub.
func (h *sessionHub) CloseByDevice(userID, deviceID string) {
	var toClose []closedSessionItem
	h.mu.Lock()
	for res := range h.reservations {
		if res.userID == userID && res.kind == PrincipalDevice && res.targetID == deviceID {
			res.invalidated = true
		}
	}
	for reqID, sess := range h.sessions {
		sess.mu.Lock()
		if sess.userID == userID && sess.deviceID == deviceID {
			item := closedSessionItem{
				reqID:   reqID,
				app:     sess.app,
				attempt: sess.attempt,
			}
			sess.app = nil
			sess.appReservingAttempt = 0
			sess.deviceID = ""
			if item.app != nil {
				item.host = sess.host
				sess.host = nil
				sess.hostNonce = nil
				sess.hostID = ""
				sess.userID = ""
				delete(h.sessions, reqID)
			} else if sess.host == nil {
				delete(h.sessions, reqID)
			}
			toClose = append(toClose, item)
		}
		sess.mu.Unlock()
	}
	h.mu.Unlock()

	for _, item := range toClose {
		if item.app != nil {
			_ = item.app.Close(CloseCodeAttemptAborted, "device revoked")
			if item.host != nil {
				_ = item.host.Close(CloseCodeAttemptAborted, "device revoked")
			}
			if h.onAbort != nil {
				h.onAbort(item.reqID, item.attempt)
			}
			h.notifyWaiters(item.reqID)
		}
	}
}

// CloseByUser synchronously closes all live WebSocket sessions belonging to a
// deleted account, invalidates in-flight handshakes, and cleans them from the hub.
func (h *sessionHub) CloseByUser(userID string) {
	var toClose []closedSessionItem
	h.mu.Lock()
	for res := range h.reservations {
		if res.userID == userID {
			res.invalidated = true
		}
	}
	for reqID, sess := range h.sessions {
		sess.mu.Lock()
		if sess.userID == userID {
			toClose = append(toClose, closedSessionItem{
				reqID: reqID,
				host:  sess.host,
				app:   sess.app,
			})
			sess.host = nil
			sess.hostNonce = nil
			sess.app = nil
			sess.appReservingAttempt = 0
			sess.userID = ""
			sess.hostID = ""
			sess.deviceID = ""
			delete(h.sessions, reqID)
		}
		sess.mu.Unlock()
	}
	h.mu.Unlock()

	for _, item := range toClose {
		if item.host != nil {
			_ = item.host.Close(CloseCodeRequestTerminal, "account deleted")
		}
		if item.app != nil {
			_ = item.app.Close(CloseCodeRequestTerminal, "account deleted")
		}
		h.notifyWaiters(item.reqID)
	}
}

// CloseAll closes all active WebSocket sessions during graceful server
// shutdown, invalidates in-flight handshakes, and releases active ready locks
// so clients can cleanly reconnect to another relay instance.
func (h *sessionHub) CloseAll(code websocket.StatusCode, reason string) {
	var toClose []closedSessionItem
	h.mu.Lock()
	h.closed = true
	for res := range h.reservations {
		res.invalidated = true
	}
	for reqID, sess := range h.sessions {
		sess.mu.Lock()
		toClose = append(toClose, closedSessionItem{
			reqID:   reqID,
			host:    sess.host,
			app:     sess.app,
			attempt: sess.attempt,
		})
		sess.host = nil
		sess.hostNonce = nil
		sess.app = nil
		sess.appReservingAttempt = 0
		sess.userID = ""
		sess.hostID = ""
		sess.deviceID = ""
		sess.mu.Unlock()
		delete(h.sessions, reqID)
	}
	h.mu.Unlock()

	for _, item := range toClose {
		if item.host != nil {
			_ = item.host.Close(code, reason)
		}
		if item.app != nil {
			_ = item.app.Close(code, reason)
			if item.attempt > 0 && h.onAbort != nil {
				h.onAbort(item.reqID, item.attempt)
			}
		}
		h.notifyWaiters(item.reqID)
	}
}

func (s *Server) handleHostSessionWS(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if s.isShuttingDown() {
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "server shutting down")
		return
	}
	if principal.Kind != PrincipalHost {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host token required")
		return
	}
	rawNonce := r.Header.Get(protocol.HostNonceHeader)
	hostNonce, err := base64.RawURLEncoding.DecodeString(rawNonce)
	if err != nil || len(hostNonce) != protocol.SessionNonceSize {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "valid X-Host-Nonce header required")
		return
	}
	reqID := r.PathValue("id")
	rec, err := s.store.GetRequest(r.Context(), reqID, s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if rec.UserId != principal.UserID || rec.HostId != principal.HostID {
		s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "request not found")
		return
	}
	if protocol.IsTerminalState(rec.State) {
		s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "request already terminal")
		return
	}
	active, err := s.store.IsHostActive(r.Context(), principal.UserID, principal.HostID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if !active {
		s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "host revoked")
		return
	}

	res := s.hub.reserveHost(principal.UserID, principal.HostID)
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		s.hub.releaseReservation(res)
		return
	}
	conn.SetReadLimit(maxWireFrameBytes)

	active, err = s.store.IsHostActive(r.Context(), principal.UserID, principal.HostID)
	if err != nil || !active {
		s.hub.releaseReservation(res)
		_ = conn.Close(CloseCodeRequestTerminal, "host revoked")
		return
	}

	sess, prevHost, ok := s.hub.attachHost(reqID, principal.UserID, principal.HostID, hostNonce, conn, res)
	if !ok {
		_ = conn.Close(CloseCodeRequestTerminal, "host revoked")
		return
	}
	if prevHost != nil {
		_ = prevHost.Close(CloseCodeReplaced, "replaced by newer host connection")
	}

	connectedAt := time.Now()
	var framesIn atomic.Uint64
	var framesOut atomic.Uint64
	readEndKind := "normal"
	readEndCode := -1

	s.logger.Info("host session connected",
		slog.String("request_id", reqID),
		slog.String("host_id", principal.HostID),
	)

	stopKeepalive := startWSKeepalive(
		r.Context(),
		conn,
		s.cfg.WSKeepaliveInterval,
		s.cfg.WSKeepaliveTimeout,
		s.cfg.WSKeepaliveMaxMissed,
		s.logger,
		"host",
		reqID,
		0,
	)

	defer func() {
		stopKeepalive()
		var appToClose *websocket.Conn
		var activeAttempt uint32
		sess.mu.Lock()
		if sess.host == conn {
			sess.host = nil
			sess.hostNonce = nil
			sess.hostID = ""
			if sess.app != nil {
				appToClose = sess.app
				activeAttempt = sess.attempt
				sess.app = nil
				sess.deviceID = ""
			}
		}
		sess.mu.Unlock()

		_ = conn.Close(websocket.StatusNormalClosure, "")
		if appToClose != nil {
			s.logger.Info("host disconnect aborting active app",
				slog.String("request_id", reqID),
				slog.String("host_id", principal.HostID),
				slog.Uint64("attempt", uint64(activeAttempt)),
			)
			_ = appToClose.Close(CloseCodeAttemptAborted, "host disconnected")
			if released, err := s.store.ReleaseReadyLock(context.Background(), reqID, activeAttempt, s.clock.Now()); err == nil && released != nil {
				s.hub.notifyWaiters(reqID)
				s.notifyUserWaiters(released.UserId)
				s.scheduler.Step(context.Background())
			}
		}
		s.hub.cleanupIfEmpty(reqID, sess)
		s.logger.Info("host session disconnected",
			slog.String("request_id", reqID),
			slog.String("host_id", principal.HostID),
			slog.Int64("duration_ms", time.Since(connectedAt).Milliseconds()),
			slog.Uint64("frames_in", framesIn.Load()),
			slog.Uint64("frames_out", framesOut.Load()),
			slog.String("error_kind", readEndKind),
			slog.Int("ws_close_code", readEndCode),
			slog.Bool("aborted_app", appToClose != nil),
		)
	}()

	for {
		msgType, data, err := conn.Read(r.Context())
		if err != nil {
			readEndKind, readEndCode = classifyWSError(err)
			if !errors.Is(err, context.Canceled) {
				s.logger.Info("host session read ended",
					slog.String("request_id", reqID),
					slog.String("host_id", principal.HostID),
					slog.Int64("duration_ms", time.Since(connectedAt).Milliseconds()),
					slog.Uint64("frames_in", framesIn.Load()),
					slog.Uint64("frames_out", framesOut.Load()),
					slog.String("error_kind", readEndKind),
					slog.Int("ws_close_code", readEndCode),
				)
			}
			return
		}
		framesIn.Add(1)
		if msgType != websocket.MessageBinary {
			readEndKind = "unsupported_message_type"
			_ = conn.Close(websocket.StatusUnsupportedData, "binary protobuf frames required")
			return
		}
		var wf pb.WireFrame
		if err := protocol.UnmarshalStrict(data, &wf, protocol.ValidateWireFrame); err != nil {
			readEndKind = "invalid_wire_frame"
			_ = conn.Close(websocket.StatusPolicyViolation, "invalid wire frame")
			return
		}
		if wf.RequestId != reqID || wf.Direction != pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP {
			readEndKind = "routing_mismatch"
			_ = conn.Close(websocket.StatusPolicyViolation, "wire frame routing mismatch")
			return
		}

		// Forward encrypted envelope blindly to the active app connection.
		sess.mu.Lock()
		if sess.host != conn {
			sess.mu.Unlock()
			readEndKind = "replaced"
			return
		}
		appConn := sess.app
		curAttempt := sess.attempt
		sess.mu.Unlock()

		if appConn != nil && wf.Attempt == curAttempt {
			writeCtx, writeCancel := context.WithTimeout(r.Context(), wsForwardWriteTimeout)
			writeErr := appConn.Write(writeCtx, websocket.MessageBinary, data)
			writeCancel()
			if writeErr != nil {
				wKind, wCode := classifyWSError(writeErr)
				s.logger.Warn("failed forwarding host frame to app",
					slog.String("request_id", reqID),
					slog.Uint64("attempt", uint64(wf.Attempt)),
					slog.String("error_kind", wKind),
					slog.Int("ws_close_code", wCode),
				)
				_ = appConn.Close(CloseCodeAttemptAborted, "app write failed")
			} else {
				framesOut.Add(1)
			}
		}

		// Handle plaintext terminal outcome reported by host on CommandExited.
		switch wf.TerminalOutcome {
		case pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED:
			updated, err := s.store.CompleteRequest(r.Context(), reqID, wf.Attempt, s.clock.Now())
			if err != nil {
				if errors.Is(err, ErrExpired) {
					s.cleanupExpiredRequest(principal.UserID, reqID)
					return
				}
				continue
			}
			s.logger.Info("request completed",
				slog.String("request_id", reqID),
				slog.Uint64("attempt", uint64(wf.Attempt)),
			)
			sess.mu.Lock()
			if sess.app != nil {
				appConn = sess.app
				sess.app = nil
				sess.deviceID = ""
			}
			if sess.host == conn {
				sess.host = nil
				sess.hostNonce = nil
				sess.hostID = ""
			}
			sess.mu.Unlock()
			s.hub.closeTerminal(reqID, websocket.StatusNormalClosure, "completed")
			s.scheduler.ClearDelivery(updated.UserId, reqID)
			s.hub.notifyWaiters(reqID)
			s.notifyUserWaiters(updated.UserId)
			if appConn != nil {
				_ = appConn.Close(websocket.StatusNormalClosure, "completed")
			}
			return
		case pb.CommandOutcome_COMMAND_OUTCOME_FAILED:
			updated, err := s.store.ReleaseReadyLock(r.Context(), reqID, wf.Attempt, s.clock.Now())
			if err == nil {
				s.logger.Info("attempt failed; request returned to pending",
					slog.String("request_id", reqID),
					slog.Uint64("attempt", uint64(wf.Attempt)),
					slog.String("state", protocol.FormatRequestState(updated.State)),
				)
				var appToClose *websocket.Conn
				sess.mu.Lock()
				if sess.app == appConn && sess.attempt == wf.Attempt {
					appToClose = sess.app
					sess.app = nil
					sess.deviceID = ""
				}
				sess.mu.Unlock()
				if appToClose != nil {
					_ = appToClose.Close(websocket.StatusNormalClosure, "attempt failed")
				}
				s.hub.notifyWaiters(reqID)
				s.notifyUserWaiters(updated.UserId)
				s.scheduler.Step(r.Context())
			}
		}
	}
}

func (s *Server) handleAppSessionWS(w http.ResponseWriter, r *http.Request, principal *AuthPrincipal) {
	if s.isShuttingDown() {
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "server shutting down")
		return
	}
	if principal.Kind != PrincipalDevice {
		s.writeError(w, http.StatusForbidden, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device token required")
		return
	}
	reqID := r.PathValue("id")
	attemptNum, err := strconv.ParseUint(r.URL.Query().Get("attempt"), 10, 32)
	if err != nil || attemptNum == 0 {
		s.writeError(w, http.StatusBadRequest, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST, "valid attempt query parameter required")
		return
	}
	attempt := uint32(attemptNum)

	rec, err := s.store.GetRequest(r.Context(), reqID, s.clock.Now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if rec.UserId != principal.UserID {
		s.writeError(w, http.StatusNotFound, pb.ErrorCode_ERROR_CODE_NOT_FOUND, "request not found")
		return
	}
	if rec.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS ||
		rec.ActiveDeviceId == nil || *rec.ActiveDeviceId != principal.DeviceID ||
		rec.Attempt != attempt {
		s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_ALREADY_IN_PROGRESS, "device does not hold active ready lock for attempt")
		return
	}

	active, err := s.store.IsDeviceActive(r.Context(), principal.UserID, principal.DeviceID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if !active {
		s.writeError(w, http.StatusUnauthorized, pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, "device revoked")
		return
	}

	sess, res, hostNonce, hostOnline, ok := s.hub.reserveAppAttempt(reqID, principal.UserID, principal.DeviceID, attempt)
	if !hostOnline {
		// Host offline is a recoverable failure: release lock back to pending.
		_, _ = s.store.ReleaseReadyLock(r.Context(), reqID, attempt, s.clock.Now())
		s.hub.notifyWaiters(reqID)
		s.notifyUserWaiters(principal.UserID)
		s.scheduler.Step(r.Context())
		s.writeError(w, http.StatusServiceUnavailable, pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE, "requesting host is offline")
		return
	}
	if !ok {
		s.writeError(w, http.StatusConflict, pb.ErrorCode_ERROR_CODE_ALREADY_IN_PROGRESS, "attempt already has an attached app session")
		return
	}

	w.Header().Set(protocol.HostNonceHeader, base64.RawURLEncoding.EncodeToString(hostNonce))
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		s.hub.rollbackAppAttempt(reqID, sess, attempt, res)
		return
	}
	conn.SetReadLimit(maxWireFrameBytes)

	// Re-verify device activity and ready lock after WebSocket upgrade in case
	// a concurrent revocation/timeout/release/expiry occurred during handshake.
	active, err = s.store.IsDeviceActive(r.Context(), principal.UserID, principal.DeviceID)
	curRec, reqErr := s.store.GetRequest(r.Context(), reqID, s.clock.Now())
	if err != nil || !active || reqErr != nil ||
		curRec.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS ||
		curRec.ActiveDeviceId == nil || *curRec.ActiveDeviceId != principal.DeviceID ||
		curRec.Attempt != attempt {
		s.hub.rollbackAppAttempt(reqID, sess, attempt, res)
		if err == nil && !active && reqErr == nil &&
			curRec.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS &&
			curRec.ActiveDeviceId != nil && *curRec.ActiveDeviceId == principal.DeviceID &&
			curRec.Attempt == attempt {
			_, _ = s.store.ReleaseReadyLock(context.Background(), reqID, attempt, s.clock.Now())
			s.hub.notifyWaiters(reqID)
			s.notifyUserWaiters(principal.UserID)
			s.scheduler.Step(context.Background())
		}
		_ = conn.Close(CloseCodeAttemptAborted, "device revoked or ready lock no longer active")
		return
	}

	if !s.hub.completeAppAttach(reqID, sess, conn, attempt, res) {
		_, _ = s.store.ReleaseReadyLock(context.Background(), reqID, attempt, s.clock.Now())
		s.hub.notifyWaiters(reqID)
		s.notifyUserWaiters(principal.UserID)
		s.scheduler.Step(context.Background())
		_ = conn.Close(CloseCodeAttemptAborted, "host disconnected or device revoked")
		s.hub.cleanupIfEmpty(reqID, sess)
		return
	}

	connectedAt := time.Now()
	var framesIn atomic.Uint64
	var framesOut atomic.Uint64
	readEndKind := "normal"
	readEndCode := -1

	s.logger.Info("app session connected",
		slog.String("request_id", reqID),
		slog.String("device_id", principal.DeviceID),
		slog.Uint64("attempt", uint64(attempt)),
	)

	stopKeepalive := startWSKeepalive(
		r.Context(),
		conn,
		s.cfg.WSKeepaliveInterval,
		s.cfg.WSKeepaliveTimeout,
		s.cfg.WSKeepaliveMaxMissed,
		s.logger,
		"app",
		reqID,
		attempt,
	)

	defer func() {
		stopKeepalive()
		var hostToAbort *websocket.Conn
		sess.mu.Lock()
		stillActive := sess.app == conn && sess.attempt == attempt
		if stillActive {
			sess.app = nil
			sess.deviceID = ""
			hostToAbort = sess.host
		}
		sess.mu.Unlock()

		_ = conn.Close(websocket.StatusNormalClosure, "")
		abortedHost := false
		if stillActive {
			// Check if request is still in_progress for this attempt (i.e. app
			// disconnected before CommandExited completed/failed).
			cur, err := s.store.GetRequest(context.Background(), reqID, s.clock.Now())
			if err == nil && cur.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS && cur.Attempt == attempt {
				abortedHost = true
				s.logger.Info("app disconnect aborting host attempt",
					slog.String("request_id", reqID),
					slog.String("device_id", principal.DeviceID),
					slog.Uint64("attempt", uint64(attempt)),
					slog.Bool("host_online", hostToAbort != nil),
					slog.String("error_kind", readEndKind),
					slog.Int("ws_close_code", readEndCode),
				)
				_, _ = s.store.ReleaseReadyLock(context.Background(), reqID, attempt, s.clock.Now())
				if hostToAbort != nil {
					_ = hostToAbort.Close(CloseCodeAttemptAborted, "app disconnected")
				}
				s.hub.notifyWaiters(reqID)
				s.notifyUserWaiters(principal.UserID)
				s.scheduler.Step(context.Background())
			}
		}
		s.hub.cleanupIfEmpty(reqID, sess)
		s.logger.Info("app session disconnected",
			slog.String("request_id", reqID),
			slog.String("device_id", principal.DeviceID),
			slog.Uint64("attempt", uint64(attempt)),
			slog.Int64("duration_ms", time.Since(connectedAt).Milliseconds()),
			slog.Uint64("frames_in", framesIn.Load()),
			slog.Uint64("frames_out", framesOut.Load()),
			slog.String("error_kind", readEndKind),
			slog.Int("ws_close_code", readEndCode),
			slog.Bool("aborted_host", abortedHost),
		)
	}()

	for {
		msgType, data, err := conn.Read(r.Context())
		if err != nil {
			readEndKind, readEndCode = classifyWSError(err)
			if !errors.Is(err, context.Canceled) {
				s.logger.Info("app session read ended",
					slog.String("request_id", reqID),
					slog.String("device_id", principal.DeviceID),
					slog.Uint64("attempt", uint64(attempt)),
					slog.Int64("duration_ms", time.Since(connectedAt).Milliseconds()),
					slog.Uint64("frames_in", framesIn.Load()),
					slog.Uint64("frames_out", framesOut.Load()),
					slog.String("error_kind", readEndKind),
					slog.Int("ws_close_code", readEndCode),
				)
			}
			return
		}
		framesIn.Add(1)
		if msgType != websocket.MessageBinary {
			readEndKind = "unsupported_message_type"
			_ = conn.Close(websocket.StatusUnsupportedData, "binary protobuf frames required")
			return
		}
		var wf pb.WireFrame
		if err := protocol.UnmarshalStrict(data, &wf, protocol.ValidateWireFrame); err != nil {
			readEndKind = "invalid_wire_frame"
			_ = conn.Close(websocket.StatusPolicyViolation, "invalid wire frame")
			return
		}
		if wf.RequestId != reqID || wf.Attempt != attempt || wf.Direction != pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST {
			readEndKind = "routing_mismatch"
			_ = conn.Close(websocket.StatusPolicyViolation, "wire frame routing mismatch")
			return
		}

		// Blindly forward encrypted envelope to host.
		sess.mu.Lock()
		if sess.app != conn || sess.attempt != wf.Attempt {
			sess.mu.Unlock()
			readEndKind = "attempt_inactive"
			_ = conn.Close(CloseCodeAttemptAborted, "attempt no longer active")
			return
		}
		hostConn := sess.host
		sess.mu.Unlock()
		if hostConn == nil {
			readEndKind = "host_offline"
			_ = conn.Close(CloseCodeAttemptAborted, "host disconnected")
			return
		}
		writeCtx, writeCancel := context.WithTimeout(r.Context(), wsForwardWriteTimeout)
		writeErr := hostConn.Write(writeCtx, websocket.MessageBinary, data)
		writeCancel()
		if writeErr != nil {
			readEndKind, readEndCode = classifyWSError(writeErr)
			s.logger.Warn("failed forwarding app frame to host",
				slog.String("request_id", reqID),
				slog.Uint64("attempt", uint64(attempt)),
				slog.String("error_kind", readEndKind),
				slog.Int("ws_close_code", readEndCode),
			)
			_ = conn.Close(CloseCodeAttemptAborted, "host write failed")
			return
		}
		framesOut.Add(1)
	}
}

func classifyWSError(err error) (string, int) {
	if err == nil {
		return "normal", -1
	}
	if status := websocket.CloseStatus(err); status != -1 {
		return "close", int(status)
	}
	if errors.Is(err, context.Canceled) {
		return "canceled", -1
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", -1
	}
	if errors.Is(err, io.EOF) {
		return "eof", -1
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "unexpected_eof", -1
	}
	if errors.Is(err, net.ErrClosed) {
		return "closed_local", -1
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "net_timeout", -1
		}
		return "net_error", -1
	}
	return "error", -1
}

func startWSKeepalive(
	parentCtx context.Context,
	conn *websocket.Conn,
	interval time.Duration,
	pingTimeout time.Duration,
	maxMissed int,
	logger *slog.Logger,
	role string,
	requestID string,
	attempt uint32,
) func() {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if pingTimeout <= 0 {
		pingTimeout = defaultWSPingTimeout
	}
	if maxMissed <= 0 {
		maxMissed = defaultWSMaxMissedPings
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
				pingCtx, pingCancel := context.WithTimeout(ctx, pingTimeout)
				err := conn.Ping(pingCtx)
				pingCancel()
				if err == nil {
					missed = 0
					if logger != nil {
						logger.Info("ws keepalive ping ok",
							slog.String("event", "ws_ping_ok"),
							slog.String("role", role),
							slog.String("request_id", requestID),
							slog.Uint64("attempt", uint64(attempt)),
							slog.Int64("rtt_ms", time.Since(pingStart).Milliseconds()),
						)
					}
					continue
				}
				if ctx.Err() != nil {
					return
				}
				missed++
				if errors.Is(err, context.DeadlineExceeded) && missed < maxMissed {
					if logger != nil {
						logger.Warn("ws keepalive ping timeout",
							slog.String("event", "ws_keepalive_timeout"),
							slog.String("role", role),
							slog.String("request_id", requestID),
							slog.Uint64("attempt", uint64(attempt)),
							slog.Int("missed_pings", missed),
							slog.Int("max_missed", maxMissed),
						)
					}
					continue
				}
				errKind, closeCode := classifyWSError(err)
				if logger != nil {
					logger.Warn("ws keepalive failed",
						slog.String("event", "ws_keepalive_failed"),
						slog.String("role", role),
						slog.String("request_id", requestID),
						slog.Uint64("attempt", uint64(attempt)),
						slog.Int("missed_pings", missed),
						slog.String("error_kind", errKind),
						slog.Int("ws_close_code", closeCode),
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
