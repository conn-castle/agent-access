package relay

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

// Clock abstracts time so escalation, disconnect grace, attempt leases, Snooze,
// and 24-hour expiration can be tested deterministically.
type Clock interface {
	Now() time.Time
}

type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now().UTC() }

// Notifier dispatches generic mobile APNs push signals (strictly zero payload text).
type Notifier interface {
	NotifyMobilePush(ctx context.Context, userID, requestID string, mobileDevices []*StoredDevice) MobilePushResult
	ClearNotifications(ctx context.Context, userID, requestID string, mobileDevices []*StoredDevice)
}

type noopNotifier struct{}

func (noopNotifier) NotifyMobilePush(context.Context, string, string, []*StoredDevice) MobilePushResult {
	return MobilePushResult{Sent: 1}
}
func (noopNotifier) ClearNotifications(context.Context, string, string, []*StoredDevice) {}

func mobileDevicesWithTokens(devs []*StoredDevice) []*StoredDevice {
	var mobile []*StoredDevice
	for _, d := range devs {
		if d == nil {
			continue
		}
		if (d.Platform == pb.DevicePlatform_DEVICE_PLATFORM_IOS || d.Platform == pb.DevicePlatform_DEVICE_PLATFORM_IPADOS) &&
			strings.TrimSpace(d.APNSToken) != "" {
			mobile = append(mobile, d)
		}
	}
	return mobile
}

func (s *Server) clearMobileNotifications(ctx context.Context, userID, requestID string) {
	if s.notifier == nil {
		return
	}
	devs, _, err := s.store.ListDevicesAndHosts(ctx, userID)
	if err != nil {
		return
	}
	mobile := mobileDevicesWithTokens(devs)
	if len(mobile) == 0 {
		return
	}
	s.notifier.ClearNotifications(ctx, userID, requestID, mobile)
}

// NotifyRequestTerminal runs the shared post-terminal side effects after any
// terminal transition (Complete, Deny, Cancel, Expire). For Complete, pass
// sendSocketClosed=false so endpoints drain their reorder buffers and close
// cleanly themselves.
func (s *Server) NotifyRequestTerminal(ctx context.Context, requestID string, sendSocketClosed bool) {
	meta, err := s.store.GetRequestMeta(ctx, requestID)
	if err != nil || meta == nil || meta.Record == nil {
		return
	}
	if meta.MobileEscalated {
		s.clearMobileNotifications(ctx, meta.Record.UserId, requestID)
	}
	if sendSocketClosed {
		closedFrame := &pb.RelaySocketFrame{
			Kind: &pb.RelaySocketFrame_SocketClosed{
				SocketClosed: &pb.SocketClosed{
					Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL,
					Detail: protocol.FormatRequestState(meta.Record.State),
				},
			},
		}
		if meta.HostConnID != "" {
			_ = PostSocketFrame(ctx, s.gateway, meta.HostConnID, closedFrame)
		}
		if meta.AppConnID != "" {
			_ = PostSocketFrame(ctx, s.gateway, meta.AppConnID, closedFrame)
		}
	}
	s.pokeMacs(ctx, meta.Record.UserId, s.clock.Now(), requestID)
}

// pokeMacs sends an empty RequestsChanged poke to every active Mac socket for
// userID, pruning any 410 Gone connections via the race-free disconnect grace
// ordering, and returns the count of ONLINE_UNLOCKED Macs that accepted the poke.
func (s *Server) pokeMacs(ctx context.Context, userID string, now time.Time, skipEvalReqID string) int {
	if userID == "" {
		return 0
	}
	macs, err := s.store.ListWSMacs(ctx, userID, now)
	if err != nil || len(macs) == 0 {
		return 0
	}
	pokeFrame := &pb.RelaySocketFrame{
		Kind: &pb.RelaySocketFrame_RequestsChanged{
			RequestsChanged: &pb.RequestsChanged{},
		},
	}
	pushedUnlocked := 0
	for _, mac := range macs {
		if s.gateway == nil {
			if mac.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				pushedUnlocked++
			}
			continue
		}
		err := PostSocketFrame(ctx, s.gateway, mac.ConnID, pokeFrame)
		if errors.Is(err, ErrConnectionGone) {
			s.handleMacGone(ctx, mac.UserID, mac.DeviceID, mac.ConnID, now, skipEvalReqID)
			continue
		}
		if err != nil {
			s.logger.Warn("failed poking mac websocket",
				slog.String("user_id", userID),
				slog.String("device_id", mac.DeviceID),
				slog.String("error", err.Error()),
			)
			continue
		}
		if mac.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
			pushedUnlocked++
		}
	}
	return pushedUnlocked
}

// handleMacGone enforces the race-free unexpected Mac disconnect ordering:
// if deleting this WSMAC row leaves 0 ONLINE_UNLOCKED Macs, write
// mac_grace_until = now + 45s onto active unescalated PENDING requests FIRST,
// THEN delete the WSMAC row, and finally evaluate those requests to arm the
// 45s timer.
func (s *Server) handleMacGone(ctx context.Context, userID, deviceID, connID string, now time.Time, skipEvalReqID string) {
	macs, err := s.store.ListWSMacs(ctx, userID, now)
	if err != nil {
		_ = s.store.DeleteWSMac(ctx, userID, deviceID, connID)
		return
	}
	wasUnlocked := false
	otherUnlocked := 0
	for _, m := range macs {
		if m.DeviceID == deviceID && m.ConnID == connID {
			if m.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				wasUnlocked = true
			}
			continue
		}
		if m.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
			otherUnlocked++
		}
	}

	var affectedIDs []string
	if wasUnlocked && otherUnlocked == 0 {
		metas, listErr := s.store.ListActiveRequestMetas(ctx, userID)
		if listErr == nil {
			nowSec := now.Unix()
			graceUntil := now.Add(s.cfg.MacLeaseTTL).Unix()
			for _, m := range metas {
				if m.Record.State == pb.RequestState_REQUEST_STATE_PENDING && !m.MobileEscalated {
					_, _ = s.store.SetRequestMacGrace(ctx, userID, m.Record.Id, graceUntil, nowSec)
					if m.Record.Id != skipEvalReqID {
						affectedIDs = append(affectedIDs, m.Record.Id)
					}
				}
			}
		}
	}

	_ = s.store.DeleteWSMac(ctx, userID, deviceID, connID)

	for _, reqID := range affectedIDs {
		s.EvaluateRequest(ctx, reqID, now)
	}
}

// EvaluateRequest is the single idempotent state-machine evaluation function
// called on mutations, lazy reads, and Step Functions timer callbacks.
func (s *Server) EvaluateRequest(ctx context.Context, requestID string, evalTime time.Time) {
	meta, err := s.store.GetRequestMeta(ctx, requestID)
	if err != nil || meta == nil || meta.Record == nil || protocol.IsTerminalState(meta.Record.State) {
		return
	}

	evalSec := evalTime.Unix()

	// Step 2: 24h expiry.
	if evalSec >= meta.Record.ExpiresAt {
		if _, expErr := s.store.ExpireRequest(ctx, requestID, evalTime); expErr == nil {
			s.logger.Info("request expired", slog.String("request_id", requestID))
			s.NotifyRequestTerminal(ctx, requestID, true)
		}
		return
	}

	// Step 3: Snooze wakeup.
	if meta.Record.State == pb.RequestState_REQUEST_STATE_SNOOZED && evalSec >= meta.Record.TriggerAt {
		if resumed, resErr := s.store.ResumeSnoozedRequest(ctx, requestID, evalTime); resErr == nil && resumed != nil {
			s.logger.Info("snoozed request resumed", slog.String("request_id", requestID))
			if protocol.IsTerminalState(resumed.State) {
				s.NotifyRequestTerminal(ctx, requestID, true)
				return
			}
			s.pokeMacs(ctx, resumed.UserId, evalTime, requestID)
		}
		meta, err = s.store.GetRequestMeta(ctx, requestID)
		if err != nil || meta == nil || meta.Record == nil || protocol.IsTerminalState(meta.Record.State) {
			return
		}
	}

	// Step 4: Rolling attempt lease expiry.
	if meta.Record.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS && meta.AttemptLeaseUntil > 0 && evalSec >= meta.AttemptLeaseUntil {
		expiredAttempt := meta.Record.Attempt
		updatedMeta, released, relErr := s.store.ReleaseExpiredAttemptLease(ctx, requestID, expiredAttempt, evalTime)
		if relErr != nil || updatedMeta == nil || updatedMeta.Record == nil {
			return
		}
		if released {
			s.logger.Info("released expired attempt lease",
				slog.String("request_id", requestID),
				slog.Uint64("attempt", uint64(expiredAttempt)),
			)
			abortFrame := &pb.RelaySocketFrame{
				Kind: &pb.RelaySocketFrame_SocketClosed{
					SocketClosed: &pb.SocketClosed{
						Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED,
						Detail: "attempt lease expired",
					},
				},
			}
			if updatedMeta.HostConnID != "" {
				_ = PostSocketFrame(ctx, s.gateway, updatedMeta.HostConnID, abortFrame)
			}
			if updatedMeta.AppConnID != "" && updatedMeta.AppAttempt == expiredAttempt {
				_ = PostSocketFrame(ctx, s.gateway, updatedMeta.AppConnID, abortFrame)
			}
			s.pokeMacs(ctx, updatedMeta.Record.UserId, evalTime, requestID)
		}
		meta = updatedMeta
		if protocol.IsTerminalState(meta.Record.State) {
			return
		}
	}

	// Step 5: Pending delivery & mobile APNs escalation.
	var retryAt int64
	if meta.Record.State == pb.RequestState_REQUEST_STATE_PENDING && !meta.MobileEscalated {
		macs, _ := s.store.ListWSMacs(ctx, meta.Record.UserId, evalTime)
		unlockedCount := 0
		for _, m := range macs {
			if m.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				unlockedCount++
			}
		}

		shouldEscalate := false
		if meta.MacNotifiedAt == 0 {
			if unlockedCount > 0 {
				pushed := s.pokeMacs(ctx, meta.Record.UserId, evalTime, requestID)
				if pushed > 0 {
					if ok, _ := s.store.MarkRequestMacNotified(ctx, requestID, evalSec); ok {
						meta.MacNotifiedAt = evalSec
						meta.MacGraceUntil = 0
					}
				} else {
					shouldEscalate = true
				}
			} else {
				shouldEscalate = true
			}
		} else {
			ackDeadline := meta.MacNotifiedAt + int64(s.cfg.MacAckTimeout.Seconds())
			switch {
			case !meta.MacAcked && evalSec >= ackDeadline:
				shouldEscalate = true
			case evalSec >= meta.Record.EscalateAt:
				shouldEscalate = true
			case unlockedCount == 0 && (meta.MacGraceUntil == 0 || evalSec >= meta.MacGraceUntil):
				shouldEscalate = true
			}
		}

		if shouldEscalate {
			if meta.APNsRetryAt > 0 && evalSec < meta.APNsRetryAt {
				// Still within transient APNs retry backoff; preserve APNsRetryAt for Step 6.
			} else {
				devs, _, listErr := s.store.ListDevicesAndHosts(ctx, meta.Record.UserId)
				if listErr == nil {
					mobile := mobileDevicesWithTokens(devs)
					if len(mobile) == 0 {
						_, _ = s.store.MarkRequestMobileEscalated(ctx, requestID)
						meta.MobileEscalated = true
						meta.APNsRetryAt = 0
					} else {
						res := s.notifier.NotifyMobilePush(ctx, meta.Record.UserId, requestID, mobile)
						if res.Sent > 0 || res.TransientErr == 0 {
							_, _ = s.store.MarkRequestMobileEscalated(ctx, requestID)
							meta.MobileEscalated = true
							meta.APNsRetryAt = 0
						} else {
							retryAt = evalSec + int64(s.cfg.APNsRetryBackoff.Seconds())
							_, _ = s.store.SetRequestAPNsRetryAt(ctx, requestID, retryAt)
							meta.APNsRetryAt = retryAt
						}
					}
				}
			}
		}
	}

	// Step 6: Arm next earliest timer.
	if protocol.IsTerminalState(meta.Record.State) {
		return
	}
	nextFireAt := meta.Record.ExpiresAt
	consider := func(ts int64) {
		if ts > evalSec && (nextFireAt == 0 || ts < nextFireAt) {
			nextFireAt = ts
		}
	}
	switch meta.Record.State {
	case pb.RequestState_REQUEST_STATE_SNOOZED:
		consider(meta.Record.TriggerAt)
	case pb.RequestState_REQUEST_STATE_IN_PROGRESS:
		if meta.AttemptLeaseUntil > 0 {
			consider(meta.AttemptLeaseUntil)
		}
	case pb.RequestState_REQUEST_STATE_PENDING:
		if !meta.MobileEscalated {
			apnsBackoff := retryAt
			if meta.APNsRetryAt > apnsBackoff {
				apnsBackoff = meta.APNsRetryAt
			}
			if apnsBackoff > evalSec {
				consider(apnsBackoff)
			} else {
				consider(meta.Record.EscalateAt)
				if meta.MacNotifiedAt > 0 && !meta.MacAcked {
					consider(meta.MacNotifiedAt + int64(s.cfg.MacAckTimeout.Seconds()))
				}
				if meta.MacGraceUntil > evalSec {
					consider(meta.MacGraceUntil)
				}
			}
		}
	}

	if nextFireAt > evalSec &&
		(meta.ScheduledFireAt == 0 || nextFireAt < meta.ScheduledFireAt || evalSec >= meta.ScheduledFireAt) {
		if s.timerScheduler != nil {
			if err := s.timerScheduler.Schedule(ctx, requestID, time.Unix(nextFireAt, 0).UTC()); err != nil {
				s.logger.Warn("failed scheduling request timer",
					slog.String("request_id", requestID),
					slog.Int64("fire_at", nextFireAt),
					slog.String("error", err.Error()),
				)
			} else {
				_ = s.store.UpdateRequestScheduledFireAt(ctx, requestID, nextFireAt, evalSec)
			}
		}
	}
}

// FireDueTimers runs any due in-process LocalTimerScheduler entries up to
// s.clock.Now(). Used by deterministic unit tests with a fake clock.
func (s *Server) FireDueTimers(ctx context.Context) int {
	if s.localTimer == nil {
		return 0
	}
	return s.localTimer.FireDue(ctx, s.clock.Now())
}
