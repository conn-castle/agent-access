package relay

import (
	"context"
	"errors"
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
	ID        string
	UserID    string
	Name      string
	Platform  pb.DevicePlatform
	APNSToken string
	CreatedAt time.Time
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
	VerifyOrRestoreEntitlement(ctx context.Context, userID, originalTxID, appAccountToken string, entitledUntil time.Time, allowTransfer bool, now time.Time) (*pb.EntitlementStatus, error)
	GetEntitlementStatus(ctx context.Context, userID string, now time.Time) (*pb.EntitlementStatus, error)
	GetUserOriginalTransactionID(ctx context.Context, userID string) (string, error)
	TryClaimEntitlementRequery(ctx context.Context, userID string, expiredUntil time.Time, now time.Time) (bool, error)
	ApplyEntitlementUpdate(ctx context.Context, userID, originalTxID string, entitledUntil time.Time, revoked bool, now time.Time) (*pb.EntitlementStatus, error)

	CreateUserSession(ctx context.Context, userID string, tokenHash []byte) error
	LookupToken(ctx context.Context, tokenHash []byte) (*AuthPrincipal, error)

	CreateDevice(ctx context.Context, dev *StoredDevice, tokenHash []byte) error
	UpdateDeviceAPNsToken(ctx context.Context, userID, deviceID, apnsToken string) error
	ClearDeviceAPNsToken(ctx context.Context, deviceID string) error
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
	DenyRequest(ctx context.Context, userID, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	CancelRequest(ctx context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
	ExpireRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error)
}
