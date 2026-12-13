package relay

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

// Clock abstracts time so presence leases, 5-minute escalation, Snooze, and
// 24-hour expiration can be tested deterministically.
type Clock interface {
	Now() time.Time
}

type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now().UTC() }

// Notifier dispatches generic delivery signals (strictly zero payload text).
type Notifier interface {
	NotifyMac(userID, requestID string, macDeviceIDs []string)
	NotifyMobilePush(userID, requestID string, mobileDevices []*StoredDevice)
	ClearNotifications(userID, requestID string)
}

type noopNotifier struct{}

func (noopNotifier) NotifyMac(string, string, []string)               {}
func (noopNotifier) NotifyMobilePush(string, string, []*StoredDevice) {}
func (noopNotifier) ClearNotifications(string, string)                {}

type macLease struct {
	userID         string
	deviceID       string
	status         pb.MacPresenceStatus
	leaseExpiresAt time.Time
}

type deliveryState struct {
	userID          string
	triggerAt       int64
	macNotifiedAt   time.Time
	macNotified     bool
	macAcked        bool
	mobileEscalated bool
}

// Scheduler coordinates Mac presence leases, 10s Mac shown-ack fallback,
// 5-minute mobile escalation, Snooze resume timers, unattached ready claim
// leases, and 24-hour expiration.
type Scheduler struct {
	store                  Store
	clock                  Clock
	notifier               Notifier
	logger                 *slog.Logger
	tryReleaseStaleAttempt func(requestID string, attempt uint32, releaseFn func() error) bool
	onChange               func(requestID string, rec *pb.AuthRequestRecord)

	macLeaseTTL     time.Duration
	macAckTimeout   time.Duration
	escalateDelay   time.Duration
	requestLifetime time.Duration
	readyLeaseTTL   time.Duration

	mu       sync.Mutex
	leases   map[string]*macLease      // deviceID -> lease
	delivery map[string]*deliveryState // requestID -> delivery state
}

func NewScheduler(
	store Store,
	clock Clock,
	notifier Notifier,
	logger *slog.Logger,
	cfg Config,
	tryReleaseStaleAttempt func(requestID string, attempt uint32, releaseFn func() error) bool,
	onChange func(string, *pb.AuthRequestRecord),
) *Scheduler {
	if clock == nil {
		clock = RealClock{}
	}
	if notifier == nil {
		notifier = noopNotifier{}
	}
	if logger == nil {
		logger = slog.Default()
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
	if cfg.ReadyLeaseTTL <= 0 {
		cfg.ReadyLeaseTTL = defaults.ReadyLeaseTTL
	}
	return &Scheduler{
		store:                  store,
		clock:                  clock,
		notifier:               notifier,
		logger:                 logger,
		tryReleaseStaleAttempt: tryReleaseStaleAttempt,
		onChange:               onChange,
		macLeaseTTL:            cfg.MacLeaseTTL,
		macAckTimeout:          cfg.MacAckTimeout,
		escalateDelay:          cfg.EscalateDelay,
		requestLifetime:        cfg.RequestLifetime,
		readyLeaseTTL:          cfg.ReadyLeaseTTL,
		leases:                 make(map[string]*macLease),
		delivery:               make(map[string]*deliveryState),
	}
}

// UpdateMacPresence updates a Mac device's presence lease and shown-request
// acknowledgements, then immediately evaluates pending requests for that user.
func (s *Scheduler) UpdateMacPresence(ctx context.Context, userID, deviceID string, status pb.MacPresenceStatus, shownRequestIDs []string) {
	now := s.clock.Now()
	s.mu.Lock()
	lease := &macLease{
		userID:   userID,
		deviceID: deviceID,
		status:   status,
	}
	if status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED {
		lease.leaseExpiresAt = now.Add(s.macLeaseTTL)
		for _, reqID := range shownRequestIDs {
			if st, ok := s.delivery[reqID]; ok && st.userID == userID && st.macNotified {
				st.macAcked = true
			}
		}
	}
	s.leases[deviceID] = lease
	s.mu.Unlock()

	s.Step(ctx)
}

// RemoveDeviceLease drops any cached presence lease when a device is revoked.
func (s *Scheduler) RemoveDeviceLease(ctx context.Context, userID, deviceID string) {
	s.mu.Lock()
	if l, ok := s.leases[deviceID]; ok && l.userID == userID {
		delete(s.leases, deviceID)
	}
	s.mu.Unlock()
	s.Step(ctx)
}

// ClearDelivery clears delivery tracking and dismisses notifications for a
// request (called on Snooze, Deny, Cancel, Complete, or Expiry).
func (s *Scheduler) ClearDelivery(userID, requestID string) {
	s.mu.Lock()
	delete(s.delivery, requestID)
	s.mu.Unlock()
	s.notifier.ClearNotifications(userID, requestID)
}

// ClearUser removes all presence leases and delivery state for a deleted user
// and dismisses any outstanding notifications.
func (s *Scheduler) ClearUser(userID string) {
	var clearedReqIDs []string
	s.mu.Lock()
	for devID, l := range s.leases {
		if l.userID == userID {
			delete(s.leases, devID)
		}
	}
	for reqID, st := range s.delivery {
		if st.userID == userID {
			delete(s.delivery, reqID)
			clearedReqIDs = append(clearedReqIDs, reqID)
		}
	}
	s.mu.Unlock()
	for _, reqID := range clearedReqIDs {
		s.notifier.ClearNotifications(userID, reqID)
	}
}

func (s *Scheduler) onlineMacsLocked(userID string, now time.Time) []string {
	var ids []string
	for _, l := range s.leases {
		if l.userID == userID &&
			l.status == pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED &&
			now.Before(l.leaseExpiresAt) {
			ids = append(ids, l.deviceID)
		}
	}
	return ids
}

func (s *Scheduler) clearDeliveryIfTriggerMatches(requestID string, triggerAt int64) {
	s.mu.Lock()
	if st, ok := s.delivery[requestID]; ok && st.triggerAt == triggerAt {
		delete(s.delivery, requestID)
	}
	s.mu.Unlock()
}

// Step evaluates expirations, snooze wakeups, stale unattached ready leases,
// Mac delivery, 10s Mac ack timeouts, and 5-minute mobile escalations
// deterministically at clock.Now().
func (s *Scheduler) Step(ctx context.Context) {
	now := s.clock.Now()
	records, err := s.store.ListAllNonTerminalRequests(ctx, now)
	if err != nil {
		s.logger.Error("scheduler failed listing non-terminal requests", slog.Any("error", err))
		return
	}

	for _, rec := range records {
		// 1. 24-hour expiration check.
		if now.Unix() >= rec.ExpiresAt {
			expired, err := s.store.ExpireRequest(ctx, rec.Id, now)
			if err != nil {
				s.logger.Error("scheduler failed expiring request",
					slog.String("request_id", rec.Id),
					slog.Any("error", err),
				)
				continue
			}
			s.logger.Info("scheduler expired request",
				slog.String("event", "request_expired"),
				slog.String("request_id", rec.Id),
				slog.String("user_id", rec.UserId),
			)
			s.ClearDelivery(rec.UserId, rec.Id)
			if s.onChange != nil {
				s.onChange(rec.Id, expired)
			}
			continue
		}

		// 2. Snooze wakeup check.
		if rec.State == pb.RequestState_REQUEST_STATE_SNOOZED && now.Unix() >= rec.TriggerAt {
			resumed, err := s.store.ResumeSnoozedRequest(ctx, rec.Id, now)
			if err != nil {
				s.logger.Error("scheduler failed resuming snoozed request",
					slog.String("request_id", rec.Id),
					slog.Any("error", err),
				)
				continue
			}
			s.logger.Info("scheduler resumed snoozed request",
				slog.String("event", "request_snooze_resumed"),
				slog.String("request_id", rec.Id),
				slog.String("user_id", rec.UserId),
			)
			rec = resumed
			if s.onChange != nil {
				s.onChange(rec.Id, resumed)
			}
		}

		// 2b. Unattached IN_PROGRESS claim lease (30s).
		if rec.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			readyAt, ok, err := s.store.ReadyAt(ctx, rec.Id)
			if err != nil {
				s.logger.Error("scheduler failed reading ready timestamp",
					slog.String("request_id", rec.Id),
					slog.Any("error", err),
				)
				continue
			}
			if !ok || now.Sub(readyAt) < s.readyLeaseTTL {
				continue
			}
			var released *pb.AuthRequestRecord
			releaseFn := func() error {
				var releaseErr error
				released, releaseErr = s.store.ReleaseReadyLock(ctx, rec.Id, rec.Attempt, now)
				if releaseErr != nil {
					s.logger.Error("scheduler failed releasing stale ready lock",
						slog.String("request_id", rec.Id),
						slog.Uint64("attempt", uint64(rec.Attempt)),
						slog.Any("error", releaseErr),
					)
				}
				return releaseErr
			}
			var didRelease bool
			if s.tryReleaseStaleAttempt != nil {
				didRelease = s.tryReleaseStaleAttempt(rec.Id, rec.Attempt, releaseFn)
			} else {
				didRelease = releaseFn() == nil
			}
			if !didRelease {
				continue
			}
			if released != nil {
				s.logger.Info("scheduler released stale ready lock",
					slog.String("event", "ready_lock_released"),
					slog.String("request_id", rec.Id),
					slog.Uint64("attempt", uint64(rec.Attempt)),
					slog.String("state", protocol.FormatRequestState(released.State)),
				)
				if protocol.IsTerminalState(released.State) {
					s.ClearDelivery(released.UserId, released.Id)
				} else if released.State == pb.RequestState_REQUEST_STATE_PENDING {
					s.mu.Lock()
					delete(s.delivery, released.Id)
					s.mu.Unlock()
				}
				if s.onChange != nil {
					s.onChange(rec.Id, released)
				}
				rec = released
			}
		}

		// 3. Pending delivery & escalation state machine.
		if rec.State != pb.RequestState_REQUEST_STATE_PENDING {
			continue
		}

		snap := rec
		// Re-check store state before mutating delivery state so a concurrent
		// Snooze/Deny/Cancel is not overwritten by a stale snapshot.
		cur, err := s.store.GetRequest(ctx, snap.Id, now)
		if err != nil {
			s.logger.Error("scheduler failed refreshing request before delivery",
				slog.String("request_id", snap.Id),
				slog.Any("error", err),
			)
			continue
		}
		if cur.State != pb.RequestState_REQUEST_STATE_PENDING || cur.State != snap.State || cur.TriggerAt != snap.TriggerAt {
			continue
		}

		var notifyMacs []string
		var escalateMobile bool
		var escalateReason string

		s.mu.Lock()
		st, ok := s.delivery[snap.Id]
		if !ok || st.triggerAt != snap.TriggerAt {
			st = &deliveryState{
				userID:    snap.UserId,
				triggerAt: snap.TriggerAt,
			}
			s.delivery[snap.Id] = st
		}
		onlineMacs := s.onlineMacsLocked(snap.UserId, now)

		if !st.macNotified && !st.mobileEscalated {
			if len(onlineMacs) > 0 {
				st.macNotified = true
				st.macNotifiedAt = now
				notifyMacs = onlineMacs
			} else {
				st.mobileEscalated = true
				escalateMobile = true
				escalateReason = "no_online_mac"
			}
		} else if !st.mobileEscalated {
			ackTimedOut := st.macNotified && !st.macAcked && !now.Before(st.macNotifiedAt.Add(s.macAckTimeout))
			escalateReached := now.Unix() >= snap.EscalateAt
			noMacsLeft := len(onlineMacs) == 0
			if noMacsLeft || ackTimedOut || escalateReached {
				st.mobileEscalated = true
				escalateMobile = true
				switch {
				case noMacsLeft:
					escalateReason = "mac_went_offline"
				case ackTimedOut:
					escalateReason = "mac_ack_timeout"
				default:
					escalateReason = "escalate_delay"
				}
			}
		}
		s.mu.Unlock()

		if len(notifyMacs) == 0 && !escalateMobile {
			continue
		}

		// Re-verify store state before dispatching notifications so a concurrent
		// Snooze/Deny/Cancel between GetRequest and s.mu.Unlock cannot trigger
		// stale Mac or mobile push notifications.
		cur2, err := s.store.GetRequest(ctx, snap.Id, now)
		if err != nil {
			s.logger.Error("scheduler failed verifying request before notify",
				slog.String("request_id", snap.Id),
				slog.Any("error", err),
			)
			s.clearDeliveryIfTriggerMatches(snap.Id, snap.TriggerAt)
			continue
		}
		if cur2.State != pb.RequestState_REQUEST_STATE_PENDING || cur2.State != snap.State || cur2.TriggerAt != snap.TriggerAt {
			s.clearDeliveryIfTriggerMatches(snap.Id, snap.TriggerAt)
			continue
		}

		if len(notifyMacs) > 0 {
			s.logger.Info("scheduler notifying mac",
				slog.String("event", "delivery_mac"),
				slog.String("request_id", snap.Id),
				slog.String("user_id", snap.UserId),
				slog.Int("mac_count", len(notifyMacs)),
			)
			s.notifier.NotifyMac(snap.UserId, snap.Id, notifyMacs)
		}
		if escalateMobile {
			devs, _, err := s.store.ListDevicesAndHosts(ctx, snap.UserId)
			if err != nil {
				s.logger.Error("scheduler failed listing devices for mobile push",
					slog.String("user_id", snap.UserId),
					slog.String("request_id", snap.Id),
					slog.Any("error", err),
				)
				continue
			}
			cur3, err := s.store.GetRequest(ctx, snap.Id, now)
			if err != nil {
				s.logger.Error("scheduler failed verifying request before mobile push",
					slog.String("request_id", snap.Id),
					slog.Any("error", err),
				)
				s.clearDeliveryIfTriggerMatches(snap.Id, snap.TriggerAt)
				continue
			}
			if cur3.State != pb.RequestState_REQUEST_STATE_PENDING || cur3.State != snap.State || cur3.TriggerAt != snap.TriggerAt {
				s.clearDeliveryIfTriggerMatches(snap.Id, snap.TriggerAt)
				continue
			}
			var mobile []*StoredDevice
			tokenCount := 0
			for _, d := range devs {
				if d.Platform == pb.DevicePlatform_DEVICE_PLATFORM_IOS || d.Platform == pb.DevicePlatform_DEVICE_PLATFORM_IPADOS {
					mobile = append(mobile, d)
					if strings.TrimSpace(d.APNSToken) != "" {
						tokenCount++
					}
				}
			}
			s.logger.Info("scheduler escalating to mobile",
				slog.String("event", "delivery_mobile"),
				slog.String("request_id", snap.Id),
				slog.String("user_id", snap.UserId),
				slog.String("reason", escalateReason),
				slog.Int("mobile_count", len(mobile)),
				slog.Int("token_count", tokenCount),
			)
			s.notifier.NotifyMobilePush(snap.UserId, snap.Id, mobile)
		}
	}
}
