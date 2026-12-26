package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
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

func (noopNotifier) NotifyMobilePush(_ context.Context, _, _ string, devs []*StoredDevice) MobilePushResult {
	return MobilePushResult{Sent: DeviceIDs(devs)}
}
func (noopNotifier) ClearNotifications(context.Context, string, string, []*StoredDevice) {}

// Exclude connected Macs from alerts only. Silent clears pass nil to reach every device.
func apnsTargets(devs []*StoredDevice, excludeMacs []*WSMacRecord) []*StoredDevice {
	connected := make(map[string]bool, len(excludeMacs))
	for _, mac := range excludeMacs {
		if mac != nil {
			connected[mac.DeviceID] = true
		}
	}
	var targets []*StoredDevice
	for _, d := range devs {
		if d == nil || strings.TrimSpace(d.APNSToken) == "" {
			continue
		}
		switch d.Platform {
		case pb.DevicePlatform_DEVICE_PLATFORM_IOS, pb.DevicePlatform_DEVICE_PLATFORM_IPADOS:
			targets = append(targets, d)
		case pb.DevicePlatform_DEVICE_PLATFORM_MACOS:
			if !connected[d.ID] {
				targets = append(targets, d)
			}
		}
	}
	return targets
}

// macsAbleToShow drops Macs with an outdated app, and unlocked Macs that could
// not be poked or that let the ack deadline pass without showing the request.
// Those need an alert like any offline device; locked or sleeping Macs show the
// request on their next unlock.
func (s *Server) macsAbleToShow(meta *RequestMeta, macs []*WSMacRecord, devs []*StoredDevice, pokeFailed bool, evalSec int64) []*WSMacRecord {
	missed := pokeFailed
	if meta.MacNotifiedAt > 0 {
		missed = evalSec >= meta.MacNotifiedAt+int64(s.cfg.MacAckTimeout.Seconds())
	}
	return slices.DeleteFunc(macs, func(m *WSMacRecord) bool {
		return !anyCurrentReader(devs, []string{m.DeviceID}) ||
			(missed && !meta.MacAcked && m.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED)
	})
}

// anyCurrentReader reports whether any of the given devices has an app that can
// open current requests. Outdated apps only get as far as an alert and the
// relay's update message.
func anyCurrentReader(devs []*StoredDevice, ids []string) bool {
	return slices.ContainsFunc(devs, func(d *StoredDevice) bool {
		return !d.OutdatedReader && slices.Contains(ids, d.ID)
	})
}

// recordReader stores whether a device's app can open current requests, then
// redelivers the pending requests whose delivery outcome this overturns.
func (s *Server) recordReader(ctx context.Context, userID, deviceID string, outdated, newToken bool) error {
	changed, err := s.store.SetDeviceOutdatedReader(ctx, userID, deviceID, outdated)
	if err != nil {
		return err
	}
	if !changed && !outdated && !newToken {
		return nil
	}
	devs, _, err := s.store.ListDevicesAndHosts(ctx, userID)
	if err != nil {
		return err
	}
	metas, err := s.store.ListActiveRequestMetas(ctx, userID)
	if err != nil {
		return err
	}
	for _, m := range metas {
		overturned := m.MobileEscalated && !anyCurrentReader(devs, m.AlertedDevices)
		if m.Record.Undeliverable {
			overturned = newToken || !outdated
		}
		if !overturned {
			continue
		}
		// Only the caller that restarts the cycle evaluates it, so alerts are not duplicated.
		restarted, err := s.store.RestartRequestDelivery(ctx, m)
		if err != nil {
			return err
		}
		if restarted {
			s.evaluateRequestBestEffort(ctx, m.Record.Id, s.clock.Now())
		}
	}
	return nil
}

// restartIfDevicesChanged restarts a just-finished delivery cycle when a device
// checked in while its alerts were being sent and that overturns the outcome.
// recordReader ran before the cycle finished, so it could not restart it.
func (s *Server) restartIfDevicesChanged(ctx context.Context, meta *RequestMeta) (bool, error) {
	devs, _, err := s.store.ListDevicesAndHosts(ctx, meta.Record.UserId)
	if err != nil {
		return false, err
	}
	overturned := !anyCurrentReader(devs, meta.AlertedDevices)
	if meta.Record.Undeliverable {
		// An untried token overturns it, as does an alerted app that was since updated.
		overturned = slices.ContainsFunc(apnsTargets(devs, nil), func(d *StoredDevice) bool {
			alerted := d.OutdatedReader && slices.Contains(meta.AlertedDevices, d.ID)
			return !alerted && !slices.Contains(meta.RejectedPushes, apnsPushID(d))
		})
	}
	if !overturned {
		return false, nil
	}
	return s.store.RestartRequestDelivery(ctx, meta)
}

// apnsPushID identifies a device's current push token without exposing it.
func apnsPushID(d *StoredDevice) string {
	return fmt.Sprintf("%s#%d", d.ID, d.APNsGeneration)
}

func (s *Server) clearMobileNotifications(ctx context.Context, userID, requestID string) {
	if s.notifier == nil {
		return
	}
	devs, _, err := s.store.ListDevicesAndHosts(ctx, userID)
	if err != nil {
		return
	}
	targets := apnsTargets(devs, nil)
	if len(targets) == 0 {
		return
	}
	s.notifier.ClearNotifications(ctx, userID, requestID, targets)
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
	if meta.alertsShown() {
		s.clearMobileNotifications(ctx, meta.Record.UserId, requestID)
	}
	if sendSocketClosed {
		closedFrame := socketClosedFrame(pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, protocol.FormatRequestState(meta.Record.State))
		_ = s.postSocketFrame(ctx, meta.HostConnID, closedFrame)
		_ = s.postSocketFrame(ctx, meta.AppConnID, closedFrame)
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
		err := s.postSocketFrame(ctx, mac.ConnID, pokeFrame)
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
// 45s timer. If reading WSMAC/requests or writing grace fails operationally,
// WSMAC is NOT deleted so concurrent evaluations cannot escalate without grace.
func (s *Server) handleMacGone(ctx context.Context, userID, deviceID, connID string, now time.Time, skipEvalReqID string) {
	macs, err := s.store.ListWSMacs(ctx, userID, now)
	if err != nil {
		s.logger.Warn("failed listing ws_macs during mac disconnect; retaining ws_mac",
			slog.String("user_id", userID),
			slog.String("device_id", deviceID),
			slog.String("error", err.Error()),
		)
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
		if listErr != nil {
			s.logger.Warn("failed listing active requests during mac disconnect; retaining ws_mac",
				slog.String("user_id", userID),
				slog.String("device_id", deviceID),
				slog.String("error", listErr.Error()),
			)
			return
		}
		nowSec := now.Unix()
		graceUntil := now.Add(s.cfg.MacLeaseTTL).Unix()
		for _, m := range metas {
			if m.Record.State == pb.RequestState_REQUEST_STATE_PENDING && !m.MobileEscalated {
				if _, graceErr := s.store.SetRequestMacGrace(ctx, userID, m.Record.Id, graceUntil, nowSec); graceErr != nil {
					s.logger.Warn("failed persisting mac disconnect grace; retaining ws_mac",
						slog.String("user_id", userID),
						slog.String("request_id", m.Record.Id),
						slog.String("error", graceErr.Error()),
					)
					return
				}
				if m.Record.Id != skipEvalReqID {
					affectedIDs = append(affectedIDs, m.Record.Id)
				}
			}
		}
	}

	if delErr := s.store.DeleteWSMac(ctx, userID, deviceID, connID); delErr != nil {
		s.logger.Warn("failed deleting ws_mac during disconnect",
			slog.String("user_id", userID),
			slog.String("device_id", deviceID),
			slog.String("error", delErr.Error()),
		)
		return
	}

	// Re-evaluate unescalated pending requests even when the departing Mac was
	// locked/sleeping or another Mac stays unlocked, so deferred offline-Mac
	// fallback alerts fire promptly on disconnect.
	if !(wasUnlocked && otherUnlocked == 0) {
		if metas, listErr := s.store.ListActiveRequestMetas(ctx, userID); listErr == nil {
			for _, m := range metas {
				if m.Record.State == pb.RequestState_REQUEST_STATE_PENDING && !m.MobileEscalated && m.Record.Id != skipEvalReqID {
					affectedIDs = append(affectedIDs, m.Record.Id)
				}
			}
		}
	}

	for _, reqID := range affectedIDs {
		s.evaluateRequestBestEffort(ctx, reqID, now)
	}
}

func (s *Server) evaluateRequestBestEffort(ctx context.Context, requestID string, evalTime time.Time) {
	if err := s.EvaluateRequest(ctx, requestID, evalTime); err != nil {
		s.logger.Warn("request evaluation failed",
			slog.String("request_id", requestID),
			slog.String("error", err.Error()),
		)
	}
}

// EvaluateRequest is the single idempotent state-machine evaluation function
// called on mutations, lazy reads, and Step Functions timer callbacks. Missing,
// terminal, and stale/concurrently-mutated evaluations return nil cleanly;
// operational store or timer scheduling errors are returned so Step Functions
// retries and alarms trigger.
func (s *Server) EvaluateRequest(ctx context.Context, requestID string, evalTime time.Time) error {
	meta, err := s.store.GetRequestMeta(ctx, requestID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if meta == nil || meta.Record == nil || protocol.IsTerminalState(meta.Record.State) {
		return nil
	}

	evalSec := evalTime.Unix()

	// Step 2: 24h expiry.
	if evalSec >= meta.Record.ExpiresAt {
		_, expErr := s.store.ExpireRequest(ctx, requestID, evalTime)
		if expErr == nil {
			s.logger.Info("request expired", slog.String("request_id", requestID))
			s.NotifyRequestTerminal(ctx, requestID, true)
			return nil
		}
		if errors.Is(expErr, ErrNotFound) || errors.Is(expErr, ErrInvalidState) {
			return nil
		}
		return expErr
	}

	// Step 3: Snooze wakeup.
	if meta.Record.State == pb.RequestState_REQUEST_STATE_SNOOZED && evalSec >= meta.Record.TriggerAt {
		resumed, resErr := s.store.ResumeSnoozedRequest(ctx, requestID, evalTime)
		if resErr == nil && resumed != nil {
			s.logger.Info("snoozed request resumed", slog.String("request_id", requestID))
			if protocol.IsTerminalState(resumed.State) {
				s.NotifyRequestTerminal(ctx, requestID, true)
				return nil
			}
			s.pokeMacs(ctx, resumed.UserId, evalTime, requestID)
		} else if resErr != nil && !errors.Is(resErr, ErrNotFound) && !errors.Is(resErr, ErrInvalidState) {
			return resErr
		}
		meta, err = s.store.GetRequestMeta(ctx, requestID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if meta == nil || meta.Record == nil || protocol.IsTerminalState(meta.Record.State) {
			return nil
		}
	}

	// Step 4: Rolling attempt lease expiry.
	if meta.Record.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS && meta.AttemptLeaseUntil > 0 && evalSec >= meta.AttemptLeaseUntil {
		expiredAttempt := meta.Record.Attempt
		updatedMeta, released, relErr := s.store.ReleaseExpiredAttemptLease(ctx, requestID, expiredAttempt, evalTime)
		if errors.Is(relErr, ErrNotFound) {
			return nil
		}
		if relErr != nil {
			return relErr
		}
		if updatedMeta == nil || updatedMeta.Record == nil {
			return nil
		}
		if released {
			s.logger.Info("released expired attempt lease",
				slog.String("request_id", requestID),
				slog.Uint64("attempt", uint64(expiredAttempt)),
			)
			abortFrame := attemptAbortedFrame(expiredAttempt, "attempt lease expired")
			if updatedMeta.HostConnID != "" {
				_ = s.postSocketFrame(ctx, updatedMeta.HostConnID, abortFrame)
			}
			if updatedMeta.AppConnID != "" && updatedMeta.AppAttempt == expiredAttempt {
				_ = s.postSocketFrame(ctx, updatedMeta.AppConnID, abortFrame)
			}
			s.pokeMacs(ctx, updatedMeta.Record.UserId, evalTime, requestID)
		}
		meta = updatedMeta
		if protocol.IsTerminalState(meta.Record.State) {
			return nil
		}
	}

	// An earlier relay version finished delivery without recording its outcome.
	// Deliver once more, so a waiting agent learns if no app can be notified.
	if meta.Record.State == pb.RequestState_REQUEST_STATE_PENDING && meta.MobileEscalated &&
		!meta.MacAcked && !meta.Record.Undeliverable && len(meta.AlertedDevices) == 0 {
		restarted, err := s.store.RestartRequestDelivery(ctx, meta)
		if err != nil {
			return err
		}
		if restarted {
			return s.EvaluateRequest(ctx, requestID, evalTime)
		}
	}

	// Step 5: Pending delivery & mobile APNs escalation.
	var deferredUntil int64
	if meta.Record.State == pb.RequestState_REQUEST_STATE_PENDING && !meta.MobileEscalated {
		macs, listMacsErr := s.store.ListWSMacs(ctx, meta.Record.UserId, evalTime)
		if listMacsErr != nil {
			return listMacsErr
		}
		unlockedCount := 0
		for _, m := range macs {
			if m.Status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
				unlockedCount++
			}
		}

		shouldEscalate := false
		checkGraceAfterNoMacs := false
		pokeFailed := false
		if meta.MacNotifiedAt == 0 {
			if unlockedCount > 0 {
				pushed := s.pokeMacs(ctx, meta.Record.UserId, evalTime, requestID)
				if pushed > 0 {
					ok, markErr := s.store.MarkRequestMacNotified(ctx, requestID, evalSec)
					if markErr != nil {
						return markErr
					}
					if ok {
						meta.MacNotifiedAt = evalSec
						meta.MacGraceUntil = 0
					}
				} else {
					pokeFailed = true
					checkGraceAfterNoMacs = true
				}
			} else {
				checkGraceAfterNoMacs = true
			}
		} else {
			ackDeadline := meta.MacNotifiedAt + int64(s.cfg.MacAckTimeout.Seconds())
			switch {
			case !meta.MacAcked && evalSec >= ackDeadline:
				shouldEscalate = true
			case evalSec >= meta.Record.EscalateAt:
				shouldEscalate = true
			case unlockedCount == 0:
				checkGraceAfterNoMacs = true
			}
		}

		// Linearizability barrier for Mac disconnect grace: handleMacGone writes
		// mac_grace_until BEFORE deleting WSMAC. Re-reading REQUEST after
		// observing 0 unlocked Macs guarantees we see any concurrent grace
		// window written before the last WSMAC disappeared.
		if checkGraceAfterNoMacs && !shouldEscalate {
			freshMeta, freshErr := s.store.GetRequestMeta(ctx, requestID)
			if errors.Is(freshErr, ErrNotFound) {
				return nil
			}
			if freshErr != nil {
				return freshErr
			}
			if freshMeta == nil || freshMeta.Record == nil || protocol.IsTerminalState(freshMeta.Record.State) {
				return nil
			}
			meta = freshMeta
			if meta.Record.State == pb.RequestState_REQUEST_STATE_PENDING &&
				!meta.MobileEscalated &&
				(meta.MacGraceUntil == 0 || evalSec >= meta.MacGraceUntil) {
				shouldEscalate = true
			}
		}

		if shouldEscalate && evalSec >= meta.APNsRetryAt {
			devs, _, err := s.store.ListDevicesAndHosts(ctx, meta.Record.UserId)
			if err != nil {
				return err
			}
			// Recheck after pokes and device lookup, just before sending alerts.
			activeMacs, err := s.store.ListWSMacs(ctx, meta.Record.UserId, evalTime)
			if err != nil {
				return err
			}
			activeMacs = s.macsAbleToShow(meta, activeMacs, devs, pokeFailed, evalSec)
			// Requests are evaluated on every poll, so alert each device only once per cycle.
			targets := slices.DeleteFunc(apnsTargets(devs, activeMacs), func(d *StoredDevice) bool {
				return slices.Contains(meta.AlertedDevices, d.ID) || slices.Contains(meta.RejectedPushes, apnsPushID(d))
			})
			var result MobilePushResult
			if len(targets) > 0 {
				result = s.notifier.NotifyMobilePush(ctx, meta.Record.UserId, requestID, targets)
			}
			meta.AlertedDevices = append(meta.AlertedDevices, result.Sent...)
			for _, d := range targets {
				if !slices.Contains(result.Sent, d.ID) && !slices.Contains(result.TransientErr, d.ID) {
					meta.RejectedPushes = append(meta.RejectedPushes, apnsPushID(d))
				}
			}

			// Outdated apps are alerted so the human finds their update message,
			// but only an app that can open the request counts as delivery. A
			// connected Mac can still show it, so stay eligible for fallback push
			// when that Mac disconnects (handleMacGone) or its WSMAC lease expires
			// without a $disconnect.
			delivered := anyCurrentReader(devs, meta.AlertedDevices)
			beforeEscalateAt := evalSec < meta.Record.EscalateAt
			retrying := len(result.TransientErr) > 0 && (!delivered || beforeEscalateAt)
			meta.MobileEscalated = !retrying && (delivered || len(activeMacs) == 0)
			meta.APNsRetryAt = 0
			if retrying {
				meta.APNsRetryAt = evalSec + int64(s.cfg.APNsRetryBackoff.Seconds())
			}
			for _, m := range activeMacs {
				if exp := m.ExpiresAt.Unix(); deferredUntil == 0 || exp < deferredUntil {
					deferredUntil = exp
				}
			}

			// Report a push outage once it outlasts the normal escalation delay,
			// while still retrying.
			mayDeliver := delivered || len(activeMacs) > 0 ||
				(beforeEscalateAt && anyCurrentReader(devs, result.TransientErr))
			wasUndeliverable := meta.Record.Undeliverable
			meta.Record.Undeliverable = !mayDeliver && !meta.MacAcked
			if meta.Record.Undeliverable && !wasUndeliverable {
				s.logger.Warn("request undeliverable: no app able to open it could be notified",
					slog.String("request_id", requestID),
					slog.Int("alerted_outdated_apps", len(meta.AlertedDevices)),
					slog.Int("rejected_pushes", len(meta.RejectedPushes)),
				)
			}
			if len(targets) > 0 || meta.MobileEscalated || meta.Record.Undeliverable != wasUndeliverable {
				saved, err := s.store.SaveDeliveryAttempt(ctx, meta)
				if err != nil {
					return err
				}
				if saved && meta.MobileEscalated {
					restarted, err := s.restartIfDevicesChanged(ctx, meta)
					if err != nil {
						return err
					}
					if restarted {
						return s.EvaluateRequest(ctx, requestID, evalTime)
					}
				}
			}
		}
	}

	// Step 6: Arm next earliest timer.
	if protocol.IsTerminalState(meta.Record.State) {
		return nil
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
			if meta.APNsRetryAt > evalSec {
				consider(meta.APNsRetryAt)
			} else {
				consider(meta.Record.EscalateAt)
				if meta.MacNotifiedAt > 0 && !meta.MacAcked {
					consider(meta.MacNotifiedAt + int64(s.cfg.MacAckTimeout.Seconds()))
				}
				consider(meta.MacGraceUntil)
				consider(deferredUntil)
			}
		}
	}

	if nextFireAt > evalSec &&
		(meta.ScheduledFireAt == 0 || nextFireAt < meta.ScheduledFireAt || evalSec >= meta.ScheduledFireAt) {
		if err := s.timerScheduler.Schedule(ctx, requestID, time.Unix(nextFireAt, 0).UTC()); err != nil {
			s.logger.Warn("failed scheduling request timer",
				slog.String("request_id", requestID),
				slog.Int64("fire_at", nextFireAt),
				slog.String("error", err.Error()),
			)
			return err
		}
		return s.store.UpdateRequestScheduledFireAt(ctx, requestID, nextFireAt, evalSec)
	}
	return nil
}

// FireDueTimers runs any due in-process LocalTimerScheduler entries up to
// s.clock.Now(). Used by deterministic unit tests with a fake clock.
func (s *Server) FireDueTimers(ctx context.Context) int {
	if local, ok := s.timerScheduler.(*LocalTimerScheduler); ok {
		return local.FireDue(ctx, s.clock.Now())
	}
	return 0
}
