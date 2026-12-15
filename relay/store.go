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
)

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
	ListActiveRequests(ctx context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error)
	ListAllNonTerminalRequests(ctx context.Context, now time.Time) ([]*pb.AuthRequestRecord, error)
	TryAcquireReadyLock(ctx context.Context, userID, requestID, deviceID string, now time.Time) (*pb.AuthRequestRecord, error)
	ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error)
	ReadyAt(ctx context.Context, requestID string) (time.Time, bool, error)
	CompleteRequest(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error)
	SnoozeRequest(ctx context.Context, userID, requestID string, triggerAt, escalateAt, now time.Time) (*pb.AuthRequestRecord, error)
	ResumeSnoozedRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	// DenyRequest atomically transitions a request to DENIED and stores the
	// optional opaque encrypted deny reason (nil for a denial without a reason).
	DenyRequest(ctx context.Context, userID, requestID string, denyReason *pb.SealedEnvelope, now time.Time) (*pb.AuthRequestRecord, error)
	CancelRequest(ctx context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	ExpireRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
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
