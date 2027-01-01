package relay

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrAlreadyInProgress = errors.New("request already in progress")
	ErrInvalidState      = errors.New("invalid state transition")
	ErrConflict          = errors.New("conflict")
	ErrExpired           = protocol.ErrExpired
	ErrHostOffline       = errors.New("host offline")
)

const (
	requestHistoryWindow = 7 * 24 * time.Hour
	maxHistoryRequests   = 100
)

func newestRequestHistory(records []*pb.AuthRequestRecord) []*pb.AuthRequestRecord {
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt == records[j].CreatedAt {
			return records[i].Id < records[j].Id
		}
		return records[i].CreatedAt > records[j].CreatedAt
	})
	if len(records) > maxHistoryRequests {
		clear(records[maxHistoryRequests:])
		return records[:maxHistoryRequests]
	}
	return records
}

// WSRole identifies the authenticated role of a WebSocket connection.
type WSRole string

const (
	WSRoleMac  WSRole = "mac"
	WSRoleHost WSRole = "host"
	WSRoleApp  WSRole = "app"
)

// WSConnRecord stores authenticated WebSocket routing metadata written on $connect.
type WSConnRecord struct {
	ConnID    string
	Role      WSRole
	UserID    string
	DeviceID  string
	HostID    string
	RequestID string
	Attempt   uint32
	ExpiresAt time.Time
}

// WSMacRecord stores an active parked macOS WebSocket connection and presence state.
type WSMacRecord struct {
	UserID    string
	DeviceID  string
	ConnID    string
	Status    pb.MacPresenceStatus
	ExpiresAt time.Time
}

// APNsJWTRecord stores the shared APNs ES256 provider JWT cached across Lambda instances.
type APNsJWTRecord struct {
	JWT      string
	IssuedAt time.Time
}

// RequestMeta wraps AuthRequestRecord with relay-only session bindings and
// delivery/timer state folded onto the REQUEST item (PK=REQ#<id>, SK=META).
type RequestMeta struct {
	Record *pb.AuthRequestRecord

	HostConnID        string
	HostNonce         []byte
	AppConnID         string
	AppAttempt        uint32
	AttemptLeaseUntil int64 // unix seconds; 0 = none

	MacNotifiedAt   int64 // unix seconds; 0 = not notified
	MacAcked        bool
	MobileEscalated bool
	MacGraceUntil   int64 // unix seconds; 0 = none
	APNsRetryAt     int64 // unix seconds; 0 = none
	ScheduledFireAt int64 // unix seconds; 0 = none

	AlertedDevices []string // Device IDs accepted by APNs.
	RejectedPushes []string // Device IDs and token generations permanently rejected by APNs.
}

// alertsShown reports whether devices may be showing alerts that need clearing.
func (m *RequestMeta) alertsShown() bool {
	return m.MobileEscalated || len(m.AlertedDevices) > 0
}

// BindHostResult reports the atomic outcome of HostSessionJoin.
type BindHostResult struct {
	Meta            *RequestMeta
	OldHostConnID   string
	ReleasedAttempt uint32
	WasTerminal     bool
}

// UnbindResult reports the atomic outcome of a host or app disconnect/410.
type UnbindResult struct {
	Unbound         bool
	Meta            *RequestMeta
	ReleasedAttempt uint32
}

// BindAppResult reports the atomic outcome of AppSessionJoin.
type BindAppResult struct {
	HostNonce    []byte
	HostConnID   string
	OldAppConnID string
}

type PrincipalKind int

const (
	PrincipalUser PrincipalKind = iota + 1
	PrincipalDevice
	PrincipalHost
)

// AuthPrincipal identifies the caller authenticated by a hashed bearer token.
type AuthPrincipal struct {
	Kind     PrincipalKind
	UserID   string
	DeviceID string
	HostID   string
	Platform pb.DevicePlatform
}

// AccountRecord tracks relay-side account state (no plaintext credentials).
type AccountRecord struct {
	UserID                string
	AppleSubject          string
	KeyID                 string
	OriginalTransactionID string
	EntitledUntil         time.Time
	LastRequeryAt         time.Time
	LastRequeriedUntil    int64
	CreatedAt             time.Time
}

// StoredDevice represents a paired Apple device (macOS, iOS, iPadOS).
type StoredDevice struct {
	ID             string
	UserID         string
	Name           string
	Platform       pb.DevicePlatform
	APNSToken      string
	APNsGeneration uint64
	APNsUpdatedAt  time.Time
	OutdatedReader bool // The installed app is too old to open requests, though it still receives alerts.
	CreatedAt      time.Time
}

// StoredHost represents a paired CLI host machine.
type StoredHost struct {
	ID        string
	UserID    string
	Name      string
	CreatedAt time.Time
}

// PairingSession holds temporary host pairing metadata while awaiting app approval.
type PairingSession struct {
	LookupID         string
	HostEphemeralPub []byte
	PubMAC           []byte
	HostName         string
	PollTokenHash    []byte
	ExpiresAt        time.Time

	Approved       bool
	HostID         string
	HPKEEnc        []byte
	HPKECiphertext []byte
}

// EntitlementChain tracks per-originalTransactionId App Store subscription state
// so multi-chain accounts, transfers, refunds, and out-of-order updates remain isolated.
type EntitlementChain struct {
	OriginalTransactionID string
	OwnerUserID           string
	EntitledUntil         time.Time
	Revoked               bool
	LastSignedDate        time.Time
	LastRequeriedUntil    int64
	LastRequeryAt         time.Time
	RequeryClaimVersion   uint64
}

// Store defines the persistence boundary aligned with DynamoDB single-table
// conditional-write semantics.
type Store interface {
	EnsureAccount(ctx context.Context, userID string, entitledUntil time.Time, now time.Time) error
	GetAccount(ctx context.Context, userID string) (*AccountRecord, error)
	GetAccountAppleSubject(ctx context.Context, userID string) (string, error)
	SetAccountEntitlement(ctx context.Context, userID string, entitledUntil time.Time) error
	RegisterAccountKey(ctx context.Context, userID, keyID string) (existingKeyID string, created bool, err error)
	DeleteAccount(ctx context.Context, userID string) error
	SignInWithApple(ctx context.Context, appleSubject, deviceName string, platform pb.DevicePlatform, token string, tokenHash []byte, now time.Time) (userID string, dev *pb.DeviceRecord, deviceToken string, ent *pb.EntitlementStatus, err error)
	VerifyOrRestoreEntitlement(ctx context.Context, userID, originalTxID, appAccountToken string, entitledUntil time.Time, revoked bool, signedDate time.Time, allowTransfer bool, now time.Time) (*pb.EntitlementStatus, error)
	GetEntitlementChain(ctx context.Context, originalTxID string) (*EntitlementChain, error)
	ListUserEntitlementChains(ctx context.Context, userID string) ([]*EntitlementChain, error)
	GetEntitlementStatus(ctx context.Context, userID string, now time.Time) (*pb.EntitlementStatus, error)
	GetUserOriginalTransactionID(ctx context.Context, userID string) (string, error)
	TryClaimEntitlementRequery(ctx context.Context, userID, originalTxID string, expiredUntil time.Time, now time.Time) (claimVersion uint64, claimed bool, err error)
	ReleaseEntitlementRequeryClaim(ctx context.Context, userID, originalTxID string, expiredUntil time.Time, claimVersion uint64, now time.Time) error
	ApplyEntitlementUpdate(ctx context.Context, userID, originalTxID string, entitledUntil time.Time, revoked bool, signedDate time.Time, claimVersion uint64, notificationUUID string, now time.Time) (*pb.EntitlementStatus, error)

	CreateUserSession(ctx context.Context, userID string, tokenHash []byte) error
	LookupToken(ctx context.Context, tokenHash []byte) (*AuthPrincipal, error)

	CreateDevice(ctx context.Context, dev *StoredDevice, tokenHash []byte) error
	UpdateDeviceAPNsToken(ctx context.Context, userID, deviceID, apnsToken string, now time.Time) error
	ClearDeviceAPNsToken(ctx context.Context, userID, deviceID, expectedToken string, expectedGen uint64, eventTimestampMs int64) error
	// SetDeviceOutdatedReader reports whether the stored value changed.
	SetDeviceOutdatedReader(ctx context.Context, userID, deviceID string, outdated bool) (bool, error)
	ListDevicesAndHosts(ctx context.Context, userID string) ([]*StoredDevice, []*StoredHost, error)
	RevokeDeviceOrHost(ctx context.Context, userID, targetID string) (PrincipalKind, error)
	IsHostActive(ctx context.Context, userID, hostID string) (bool, error)
	IsDeviceActive(ctx context.Context, userID, deviceID string) (bool, error)

	CreatePairingSession(ctx context.Context, sess *PairingSession) error
	GetPairingSession(ctx context.Context, lookupID string, now time.Time) (*PairingSession, error)
	ApprovePairingSession(ctx context.Context, lookupID string, host *StoredHost, hostTokenHash, hpkeEnc, hpkeCiphertext []byte, now time.Time) error
	PollPairingSession(ctx context.Context, lookupID string, pollTokenHash []byte, now time.Time) (*PairingSession, error)

	CreateRequest(ctx context.Context, rec *pb.AuthRequestRecord) error
	GetRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	GetRequestMeta(ctx context.Context, requestID string) (*RequestMeta, error)
	ListActiveRequests(ctx context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error)
	ListRequestHistory(ctx context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error)
	ListActiveRequestMetas(ctx context.Context, userID string) ([]*RequestMeta, error)
	TryAcquireReadyLock(ctx context.Context, userID, requestID, deviceID string, leaseUntil, now time.Time) (*pb.AuthRequestRecord, error)
	ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, bool, error)
	ReleaseExpiredAttemptLease(ctx context.Context, requestID string, attempt uint32, evalTime time.Time) (*RequestMeta, bool, error)
	CompleteRequest(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error)
	SnoozeRequest(ctx context.Context, userID, requestID string, triggerAt, escalateAt, now time.Time) (*pb.AuthRequestRecord, bool, error)
	ResumeSnoozedRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	// DenyRequest atomically transitions a request to DENIED and stores the
	// optional opaque encrypted deny reason (nil for a denial without a reason).
	DenyRequest(ctx context.Context, userID, requestID string, denyReason *pb.SealedEnvelope, now time.Time) (*pb.AuthRequestRecord, error)
	CancelRequest(ctx context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	ExpireRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error)

	// Folded live-session binding & delivery/timer mutations on REQUEST.
	BindHostSession(ctx context.Context, requestID, hostID, connID string, hostNonce []byte, now time.Time) (*BindHostResult, error)
	UnbindHostSession(ctx context.Context, requestID, deadConnID string, now time.Time) (*UnbindResult, error)
	BindAppSession(ctx context.Context, requestID, userID, deviceID, connID string, attempt uint32, leaseUntil, now time.Time) (*BindAppResult, error)
	RenewAppLease(ctx context.Context, requestID, connID string, attempt uint32, leaseUntil, now time.Time) (*RequestMeta, bool, error)
	UnbindAppSession(ctx context.Context, requestID, deadConnID string, deadAttempt uint32, now time.Time) (*UnbindResult, error)

	MarkRequestMacNotified(ctx context.Context, requestID string, notifiedAt int64) (bool, error)
	MarkRequestMacAcked(ctx context.Context, userID, requestID string) (bool, error)
	SetRequestMacGrace(ctx context.Context, userID, requestID string, graceUntil, nowSec int64) (bool, error)
	ClearRequestMacGrace(ctx context.Context, userID, requestID string) (bool, error)
	// SaveDeliveryAttempt stores meta's push outcome: MobileEscalated, APNsRetryAt,
	// Undeliverable, AlertedDevices, and RejectedPushes. It reports false if the
	// delivery cycle already finished. A Mac ack always wins over undeliverable:
	// the human has already seen the request.
	SaveDeliveryAttempt(ctx context.Context, meta *RequestMeta) (bool, error)
	// RestartRequestDelivery resets an undeliverable request, or a delivered one
	// whose alerted devices are still the observed ones, unless a Mac acked it.
	RestartRequestDelivery(ctx context.Context, observed *RequestMeta) (bool, error)
	UpdateRequestScheduledFireAt(ctx context.Context, requestID string, fireAt, evalTime int64) error

	// WebSocket connection, parked Mac presence, and shared APNs JWT cache.
	PutWSConn(ctx context.Context, conn *WSConnRecord) error
	GetWSConn(ctx context.Context, connID string) (*WSConnRecord, error)
	DeleteWSConn(ctx context.Context, connID string) error

	PutWSMac(ctx context.Context, mac *WSMacRecord) error
	ListWSMacs(ctx context.Context, userID string, now time.Time) ([]*WSMacRecord, error)
	DeleteWSMac(ctx context.Context, userID, deviceID, connID string) error
	DeleteWSMacsByDevice(ctx context.Context, userID, deviceID string) ([]*WSMacRecord, error)

	GetAPNsJWT(ctx context.Context) (*APNsJWTRecord, error)
	PutAPNsJWT(ctx context.Context, prevIssuedAt time.Time, rec *APNsJWTRecord) (bool, error)
}

func cloneChain(c *EntitlementChain) *EntitlementChain {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

// applyChainEntitlementUpdate evaluates event-ordering and revocation
// invariants for a single EntitlementChain without mutating existing in place.
func applyChainEntitlementUpdate(
	existing *EntitlementChain,
	ownerUserID, originalTxID string,
	entitledUntil time.Time,
	revoked bool,
	signedDate time.Time,
	isVerifyOrRestore bool,
	now time.Time,
) (*EntitlementChain, bool) {
	authoritativeInactive := isVerifyOrRestore && (revoked || entitledUntil.IsZero() || !now.Before(entitledUntil))

	var cp EntitlementChain
	if existing != nil {
		cp = *existing
		if !authoritativeInactive && !signedDate.IsZero() && !existing.LastSignedDate.IsZero() && signedDate.Before(existing.LastSignedDate) {
			return &cp, false
		}
		if existing.Revoked && !revoked {
			if signedDate.IsZero() || !signedDate.After(existing.LastSignedDate) {
				return &cp, false
			}
		}
	} else {
		cp = EntitlementChain{
			OriginalTransactionID: originalTxID,
			OwnerUserID:           ownerUserID,
		}
	}

	cp.OwnerUserID = ownerUserID
	if revoked {
		cp.Revoked = true
		cp.EntitledUntil = time.Time{}
		cp.LastRequeriedUntil = 0
		cp.LastRequeryAt = time.Time{}
		cp.RequeryClaimVersion++
		if signedDate.After(cp.LastSignedDate) {
			cp.LastSignedDate = signedDate
		}
		return &cp, true
	}

	if existing != nil && existing.Revoked {
		cp.Revoked = false
		cp.EntitledUntil = entitledUntil
		cp.LastRequeriedUntil = 0
		cp.LastRequeryAt = time.Time{}
		cp.RequeryClaimVersion++
		cp.LastSignedDate = signedDate
		return &cp, true
	}

	if authoritativeInactive {
		if entitledUntil.Unix() != cp.EntitledUntil.Unix() {
			cp.LastRequeriedUntil = 0
			cp.LastRequeryAt = time.Time{}
			cp.RequeryClaimVersion++
		}
		cp.EntitledUntil = entitledUntil
		if signedDate.After(cp.LastSignedDate) {
			cp.LastSignedDate = signedDate
		}
		return &cp, true
	}

	if !isVerifyOrRestore && !signedDate.IsZero() && (existing == nil || signedDate.After(existing.LastSignedDate)) {
		if entitledUntil.Unix() != cp.EntitledUntil.Unix() {
			cp.LastRequeriedUntil = 0
			cp.LastRequeryAt = time.Time{}
			cp.RequeryClaimVersion++
		}
		cp.EntitledUntil = entitledUntil
		cp.LastSignedDate = signedDate
		return &cp, true
	}

	if entitledUntil.After(cp.EntitledUntil) {
		cp.EntitledUntil = entitledUntil
		cp.LastRequeriedUntil = 0
		cp.LastRequeryAt = time.Time{}
		cp.RequeryClaimVersion++
	}
	if signedDate.After(cp.LastSignedDate) {
		cp.LastSignedDate = signedDate
	}
	return &cp, true
}

// recomputeEntitlementFromChains derives AccountRecord.EntitledUntil and
// OriginalTransactionID from the user's non-revoked owned chains.
func recomputeEntitlementFromChains(chains []*EntitlementChain, preferredTxID string) (bestTxID string, bestUntil time.Time, lastRequeriedUntil int64) {
	sorted := make([]*EntitlementChain, 0, len(chains))
	for _, c := range chains {
		if c == nil || c.Revoked {
			continue
		}
		sorted = append(sorted, c)
	}
	if len(sorted) == 0 {
		return "", time.Time{}, 0
	}
	sort.Slice(sorted, func(i, j int) bool {
		if !sorted[i].EntitledUntil.Equal(sorted[j].EntitledUntil) {
			return sorted[i].EntitledUntil.After(sorted[j].EntitledUntil)
		}
		if sorted[i].OriginalTransactionID == preferredTxID {
			return true
		}
		if sorted[j].OriginalTransactionID == preferredTxID {
			return false
		}
		return sorted[i].OriginalTransactionID < sorted[j].OriginalTransactionID
	})
	best := sorted[0]
	return best.OriginalTransactionID, best.EntitledUntil, best.LastRequeriedUntil
}
