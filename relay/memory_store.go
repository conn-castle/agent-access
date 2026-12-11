package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

// MemoryStore is an in-memory Store implementation for local development and
// deterministic integration tests.
type MemoryStore struct {
	mu sync.RWMutex

	accounts      map[string]*AccountRecord
	appleSubjects map[string]string              // appleSubject -> userID
	chains        map[string]*EntitlementChain   // originalTransactionID -> chain
	userChains    map[string]map[string]struct{} // userID -> set of originalTransactionID
	notifications map[string]time.Time           // notificationUUID -> ttl
	tokens        map[string]*AuthPrincipal      // hex(sha256(token)) -> principal
	devices       map[string]*StoredDevice
	hosts         map[string]*StoredHost
	pairings      map[string]*PairingSession
	requests      map[string]*pb.AuthRequestRecord
	readyAt       map[string]time.Time // requestID -> timestamp when current IN_PROGRESS attempt started
}

const entitlementRequeryRetryBackoff = 10 * time.Second

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		accounts:      make(map[string]*AccountRecord),
		appleSubjects: make(map[string]string),
		chains:        make(map[string]*EntitlementChain),
		userChains:    make(map[string]map[string]struct{}),
		notifications: make(map[string]time.Time),
		tokens:        make(map[string]*AuthPrincipal),
		devices:       make(map[string]*StoredDevice),
		hosts:         make(map[string]*StoredHost),
		pairings:      make(map[string]*PairingSession),
		requests:      make(map[string]*pb.AuthRequestRecord),
		readyAt:       make(map[string]time.Time),
	}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func entitlementStatus(entitledUntil, now time.Time) *pb.EntitlementStatus {
	if entitledUntil.IsZero() || entitledUntil.Unix() <= 0 {
		return &pb.EntitlementStatus{
			Active:        false,
			EntitledUntil: 0,
		}
	}
	return &pb.EntitlementStatus{
		Active:        now.Before(entitledUntil),
		EntitledUntil: entitledUntil.Unix(),
	}
}

func tokenKey(hash []byte) string {
	return hex.EncodeToString(hash)
}

func cloneRecord(r *pb.AuthRequestRecord) *pb.AuthRequestRecord {
	if r == nil {
		return nil
	}
	return proto.Clone(r).(*pb.AuthRequestRecord)
}

func cloneDevice(d *StoredDevice) *StoredDevice {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

func cloneHost(h *StoredHost) *StoredHost {
	if h == nil {
		return nil
	}
	cp := *h
	return &cp
}

func clonePairing(p *PairingSession) *PairingSession {
	if p == nil {
		return nil
	}
	cp := *p
	cp.HostEphemeralPub = bytes.Clone(p.HostEphemeralPub)
	cp.PubMAC = bytes.Clone(p.PubMAC)
	cp.PollTokenHash = bytes.Clone(p.PollTokenHash)
	cp.HPKEEnc = bytes.Clone(p.HPKEEnc)
	cp.HPKECiphertext = bytes.Clone(p.HPKECiphertext)
	return &cp
}

func applyExpiryInPlace(r *pb.AuthRequestRecord, now time.Time) bool {
	if r == nil || protocol.IsTerminalState(r.State) {
		return false
	}
	if now.Unix() >= r.ExpiresAt {
		r.State = pb.RequestState_REQUEST_STATE_EXPIRED
		r.ActiveDeviceId = nil
		r.SnoozeUntil = nil
		return true
	}
	return false
}

func (s *MemoryStore) EnsureAccount(_ context.Context, userID string, entitledUntil, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if acct, ok := s.accounts[userID]; ok {
		if !acct.EntitledUntil.Equal(entitledUntil) {
			acct.LastRequeriedUntil = 0
			acct.LastRequeryAt = time.Time{}
		}
		acct.EntitledUntil = entitledUntil
		return nil
	}
	s.accounts[userID] = &AccountRecord{
		UserID:        userID,
		EntitledUntil: entitledUntil,
		CreatedAt:     now,
	}
	return nil
}

func (s *MemoryStore) GetAccount(_ context.Context, userID string) (*AccountRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	acct, ok := s.accounts[userID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *acct
	return &cp, nil
}

func (s *MemoryStore) GetAccountAppleSubject(_ context.Context, userID string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	acct, ok := s.accounts[userID]
	if !ok {
		return "", ErrNotFound
	}
	return acct.AppleSubject, nil
}

func (s *MemoryStore) SetAccountEntitlement(_ context.Context, userID string, entitledUntil time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accounts[userID]
	if !ok {
		return ErrNotFound
	}
	if !acct.EntitledUntil.Equal(entitledUntil) {
		acct.LastRequeriedUntil = 0
		acct.LastRequeryAt = time.Time{}
	}
	acct.EntitledUntil = entitledUntil
	return nil
}

func (s *MemoryStore) RegisterAccountKey(_ context.Context, userID, keyID string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accounts[userID]
	if !ok {
		return "", false, ErrNotFound
	}
	if acct.KeyID == "" {
		acct.KeyID = keyID
		return keyID, true, nil
	}
	if acct.KeyID == keyID {
		return acct.KeyID, false, nil
	}
	return acct.KeyID, false, ErrConflict
}

func (s *MemoryStore) DeleteAccount(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.accounts[userID]
	if !ok {
		return ErrNotFound
	}
	delete(s.accounts, userID)
	if acct.AppleSubject != "" {
		delete(s.appleSubjects, acct.AppleSubject)
	}
	if owned := s.userChains[userID]; owned != nil {
		for txID := range owned {
			if ch, ok := s.chains[txID]; ok && ch.OwnerUserID == userID {
				delete(s.chains, txID)
			}
		}
		delete(s.userChains, userID)
	}
	for txID, ch := range s.chains {
		if ch.OwnerUserID == userID {
			delete(s.chains, txID)
		}
	}
	for k, p := range s.tokens {
		if p.UserID == userID {
			delete(s.tokens, k)
		}
	}
	for id, d := range s.devices {
		if d.UserID == userID {
			delete(s.devices, id)
		}
	}
	for id, h := range s.hosts {
		if h.UserID == userID {
			delete(s.hosts, id)
		}
	}
	for id, r := range s.requests {
		if r.UserId == userID {
			delete(s.requests, id)
			delete(s.readyAt, id)
		}
	}
	return nil
}

func (s *MemoryStore) SignInWithApple(
	_ context.Context,
	appleSubject, deviceName string,
	platform pb.DevicePlatform,
	token string,
	tokenHash []byte,
	now time.Time,
) (string, *pb.DeviceRecord, string, *pb.EntitlementStatus, error) {
	if strings.TrimSpace(appleSubject) == "" || strings.TrimSpace(deviceName) == "" || token == "" || len(tokenHash) == 0 {
		return "", nil, "", nil, ErrInvalidState
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	k := tokenKey(tokenHash)
	if _, exists := s.tokens[k]; exists {
		return "", nil, "", nil, ErrConflict
	}

	userID, exists := s.appleSubjects[appleSubject]
	var acct *AccountRecord
	if exists {
		acct = s.accounts[userID]
	}
	if !exists || acct == nil {
		for {
			candidate, err := newUUIDv4()
			if err != nil {
				return "", nil, "", nil, err
			}
			if _, taken := s.accounts[candidate]; !taken {
				userID = candidate
				break
			}
		}
		acct = &AccountRecord{
			UserID:       userID,
			AppleSubject: appleSubject,
			CreatedAt:    now,
		}
		s.accounts[userID] = acct
		s.appleSubjects[appleSubject] = userID
	}

	var devID string
	for {
		candidate, err := randomID("dev")
		if err != nil {
			return "", nil, "", nil, err
		}
		if _, taken := s.devices[candidate]; !taken {
			devID = candidate
			break
		}
	}
	dev := &StoredDevice{
		ID:        devID,
		UserID:    userID,
		Name:      deviceName,
		Platform:  platform,
		CreatedAt: now,
	}
	s.devices[devID] = dev

	s.tokens[k] = &AuthPrincipal{
		Kind:     PrincipalDevice,
		UserID:   userID,
		DeviceID: dev.ID,
		Platform: dev.Platform,
	}

	devRec := &pb.DeviceRecord{
		Id:        dev.ID,
		Name:      dev.Name,
		Platform:  dev.Platform,
		CreatedAt: dev.CreatedAt.Unix(),
	}
	return userID, devRec, token, entitlementStatus(acct.EntitledUntil, now), nil
}

func (s *MemoryStore) recomputeAccountEntitlementLocked(userID string) {
	acct, ok := s.accounts[userID]
	if !ok {
		return
	}
	var owned []*EntitlementChain
	for txID := range s.userChains[userID] {
		if ch := s.chains[txID]; ch != nil && ch.OwnerUserID == userID {
			owned = append(owned, ch)
		}
	}
	bestTxID, bestUntil, chainLastRequeried := recomputeEntitlementFromChains(owned, acct.OriginalTransactionID)
	if bestUntil.Unix() != acct.EntitledUntil.Unix() {
		acct.LastRequeriedUntil = chainLastRequeried
		acct.LastRequeryAt = time.Time{}
	}
	acct.EntitledUntil = bestUntil
	acct.OriginalTransactionID = bestTxID
}

func (s *MemoryStore) VerifyOrRestoreEntitlement(
	_ context.Context,
	userID, originalTxID, appAccountToken string,
	entitledUntil time.Time,
	revoked bool,
	signedDate time.Time,
	allowTransfer bool,
	now time.Time,
) (*pb.EntitlementStatus, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if originalTxID == "" {
		return nil, ErrInvalidState
	}
	appAccountToken = strings.TrimSpace(appAccountToken)

	s.mu.Lock()
	defer s.mu.Unlock()

	acct, ok := s.accounts[userID]
	if !ok {
		return nil, ErrNotFound
	}

	existing := s.chains[originalTxID]
	bound := existing != nil
	boundUserID := ""
	if bound {
		boundUserID = existing.OwnerUserID
	}

	if !allowTransfer {
		if bound && boundUserID != userID {
			return nil, ErrConflict
		}
		if !bound || boundUserID != userID {
			if appAccountToken == "" {
				return nil, ErrInvalidState
			}
			if !strings.EqualFold(appAccountToken, userID) {
				return nil, ErrConflict
			}
		}
	}

	updated, changed := applyChainEntitlementUpdate(existing, userID, originalTxID, entitledUntil, revoked, signedDate, true)
	if !changed {
		if bound && boundUserID != userID {
			return nil, ErrConflict
		}
		return entitlementStatus(acct.EntitledUntil, now), nil
	}

	if bound && boundUserID != userID {
		if set := s.userChains[boundUserID]; set != nil {
			delete(set, originalTxID)
			if len(set) == 0 {
				delete(s.userChains, boundUserID)
			}
		}
		s.chains[originalTxID] = updated
		if s.userChains[userID] == nil {
			s.userChains[userID] = make(map[string]struct{})
		}
		s.userChains[userID][originalTxID] = struct{}{}
		s.recomputeAccountEntitlementLocked(boundUserID)
	} else {
		s.chains[originalTxID] = updated
		if s.userChains[userID] == nil {
			s.userChains[userID] = make(map[string]struct{})
		}
		s.userChains[userID][originalTxID] = struct{}{}
	}

	s.recomputeAccountEntitlementLocked(userID)
	return entitlementStatus(acct.EntitledUntil, now), nil
}

func (s *MemoryStore) GetEntitlementChain(_ context.Context, originalTxID string) (*EntitlementChain, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if originalTxID == "" {
		return nil, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ch, ok := s.chains[originalTxID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneChain(ch), nil
}

func (s *MemoryStore) GetEntitlementStatus(_ context.Context, userID string, now time.Time) (*pb.EntitlementStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	acct, ok := s.accounts[userID]
	if !ok {
		return nil, ErrNotFound
	}
	return entitlementStatus(acct.EntitledUntil, now), nil
}

func (s *MemoryStore) GetUserOriginalTransactionID(_ context.Context, userID string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	acct, ok := s.accounts[userID]
	if !ok {
		return "", ErrNotFound
	}
	if acct.OriginalTransactionID != "" {
		if ch := s.chains[acct.OriginalTransactionID]; ch == nil || (ch.OwnerUserID == userID && !ch.Revoked) {
			return acct.OriginalTransactionID, nil
		}
	}
	var owned []*EntitlementChain
	for txID := range s.userChains[userID] {
		if ch := s.chains[txID]; ch != nil && ch.OwnerUserID == userID {
			owned = append(owned, ch)
		}
	}
	bestTxID, _, _ := recomputeEntitlementFromChains(owned, acct.OriginalTransactionID)
	return bestTxID, nil
}

func (s *MemoryStore) TryClaimEntitlementRequery(_ context.Context, userID string, expiredUntil time.Time, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acct, ok := s.accounts[userID]
	if !ok {
		return false, ErrNotFound
	}
	if acct.EntitledUntil.IsZero() || acct.EntitledUntil.Unix() <= 0 {
		return false, nil
	}
	if now.Before(acct.EntitledUntil) {
		return false, nil
	}
	expiredUnix := expiredUntil.Unix()
	if expiredUnix <= 0 || acct.EntitledUntil.Unix() != expiredUnix {
		return false, nil
	}
	if acct.LastRequeriedUntil == expiredUnix {
		return false, nil
	}
	if !acct.LastRequeryAt.IsZero() && now.Before(acct.LastRequeryAt.Add(entitlementRequeryRetryBackoff)) {
		return false, nil
	}
	acct.LastRequeriedUntil = expiredUnix
	acct.LastRequeryAt = now
	if acct.OriginalTransactionID != "" {
		if ch := s.chains[acct.OriginalTransactionID]; ch != nil && ch.OwnerUserID == userID {
			ch.LastRequeriedUntil = expiredUnix
		}
	}
	return true, nil
}

func (s *MemoryStore) ReleaseEntitlementRequeryClaim(_ context.Context, userID string, expiredUntil time.Time, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acct, ok := s.accounts[userID]
	if !ok {
		return ErrNotFound
	}
	expiredUnix := expiredUntil.Unix()
	if expiredUnix <= 0 || acct.EntitledUntil.Unix() != expiredUnix || acct.LastRequeriedUntil != expiredUnix {
		return nil
	}
	acct.LastRequeriedUntil = 0
	acct.LastRequeryAt = now
	if acct.OriginalTransactionID != "" {
		if ch := s.chains[acct.OriginalTransactionID]; ch != nil && ch.OwnerUserID == userID && ch.LastRequeriedUntil == expiredUnix {
			ch.LastRequeriedUntil = 0
		}
	}
	return nil
}

func (s *MemoryStore) ApplyEntitlementUpdate(_ context.Context, userID, originalTxID string, entitledUntil time.Time, revoked bool, signedDate time.Time, now time.Time) (*pb.EntitlementStatus, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if userID == "" && originalTxID == "" {
		return nil, ErrInvalidState
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var existing *EntitlementChain
	if originalTxID != "" {
		existing = s.chains[originalTxID]
	}
	if userID == "" {
		if existing == nil {
			return nil, ErrNotFound
		}
		userID = existing.OwnerUserID
	}
	acct, ok := s.accounts[userID]
	if !ok {
		return nil, ErrNotFound
	}
	if originalTxID == "" {
		if revoked {
			acct.EntitledUntil = time.Time{}
			acct.LastRequeriedUntil = 0
			acct.LastRequeryAt = time.Time{}
		} else {
			if entitledUntil.Unix() != acct.EntitledUntil.Unix() {
				acct.LastRequeriedUntil = 0
				acct.LastRequeryAt = time.Time{}
			}
			acct.EntitledUntil = entitledUntil
		}
		return entitlementStatus(acct.EntitledUntil, now), nil
	}

	if existing != nil && existing.OwnerUserID != userID {
		return nil, ErrConflict
	}

	updated, changed := applyChainEntitlementUpdate(existing, userID, originalTxID, entitledUntil, revoked, signedDate, false)
	if !changed {
		return entitlementStatus(acct.EntitledUntil, now), nil
	}
	s.chains[originalTxID] = updated
	if s.userChains[userID] == nil {
		s.userChains[userID] = make(map[string]struct{})
	}
	s.userChains[userID][originalTxID] = struct{}{}

	s.recomputeAccountEntitlementLocked(userID)
	return entitlementStatus(acct.EntitledUntil, now), nil
}

func (s *MemoryStore) RecordNotificationUUID(_ context.Context, notificationUUID string, ttl time.Time) (bool, error) {
	notificationUUID = strings.TrimSpace(notificationUUID)
	if notificationUUID == "" {
		return false, ErrInvalidState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.notifications[notificationUUID]; exists {
		return false, nil
	}
	s.notifications[notificationUUID] = ttl
	return true, nil
}

func (s *MemoryStore) CreateUserSession(_ context.Context, userID string, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[userID]; !ok {
		return ErrNotFound
	}
	k := tokenKey(tokenHash)
	if _, exists := s.tokens[k]; exists {
		return ErrConflict
	}
	s.tokens[k] = &AuthPrincipal{
		Kind:   PrincipalUser,
		UserID: userID,
	}
	return nil
}

func (s *MemoryStore) LookupToken(_ context.Context, tokenHash []byte) (*AuthPrincipal, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.tokens[tokenKey(tokenHash)]
	if !ok {
		return nil, ErrUnauthorized
	}
	if _, ok := s.accounts[p.UserID]; !ok {
		return nil, ErrUnauthorized
	}
	switch p.Kind {
	case PrincipalUser:
	case PrincipalDevice:
		d, ok := s.devices[p.DeviceID]
		if !ok || d.UserID != p.UserID {
			return nil, ErrUnauthorized
		}
	case PrincipalHost:
		h, ok := s.hosts[p.HostID]
		if !ok || h.UserID != p.UserID {
			return nil, ErrUnauthorized
		}
	default:
		return nil, ErrUnauthorized
	}
	cp := *p
	return &cp, nil
}

func (s *MemoryStore) CreateDevice(_ context.Context, dev *StoredDevice, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[dev.UserID]; !ok {
		return ErrNotFound
	}
	if _, exists := s.devices[dev.ID]; exists {
		return ErrConflict
	}
	k := tokenKey(tokenHash)
	if _, exists := s.tokens[k]; exists {
		return ErrConflict
	}
	if dev.APNSToken != "" {
		for _, d := range s.devices {
			if d.UserID == dev.UserID && d.APNSToken == dev.APNSToken {
				d.APNSToken = ""
			}
		}
	}
	s.devices[dev.ID] = cloneDevice(dev)
	s.tokens[k] = &AuthPrincipal{
		Kind:     PrincipalDevice,
		UserID:   dev.UserID,
		DeviceID: dev.ID,
		Platform: dev.Platform,
	}
	return nil
}

func (s *MemoryStore) UpdateDeviceAPNsToken(_ context.Context, userID, deviceID, apnsToken string) error {
	if strings.TrimSpace(apnsToken) == "" {
		return ErrInvalidState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[userID]; !ok {
		return ErrNotFound
	}
	dev, ok := s.devices[deviceID]
	if !ok || dev.UserID != userID {
		return ErrNotFound
	}
	for id, d := range s.devices {
		if d.UserID == userID && id != deviceID && d.APNSToken == apnsToken {
			d.APNSToken = ""
		}
	}
	dev.APNSToken = apnsToken
	return nil
}

func (s *MemoryStore) ClearDeviceAPNsToken(_ context.Context, deviceID, expectedToken string) error {
	if strings.TrimSpace(expectedToken) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if dev, ok := s.devices[deviceID]; ok && dev.APNSToken == expectedToken {
		dev.APNSToken = ""
	}
	return nil
}

func (s *MemoryStore) ListDevicesAndHosts(_ context.Context, userID string) ([]*StoredDevice, []*StoredHost, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var devs []*StoredDevice
	for _, d := range s.devices {
		if d.UserID == userID {
			devs = append(devs, cloneDevice(d))
		}
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].CreatedAt.Before(devs[j].CreatedAt) })

	var hosts []*StoredHost
	for _, h := range s.hosts {
		if h.UserID == userID {
			hosts = append(hosts, cloneHost(h))
		}
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].CreatedAt.Before(hosts[j].CreatedAt) })
	return devs, hosts, nil
}

func (s *MemoryStore) RevokeDeviceOrHost(_ context.Context, userID, targetID string) (PrincipalKind, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.devices[targetID]; ok && d.UserID == userID {
		delete(s.devices, targetID)
		for k, p := range s.tokens {
			if p.Kind == PrincipalDevice && p.UserID == userID && p.DeviceID == targetID {
				delete(s.tokens, k)
			}
		}
		return PrincipalDevice, nil
	}
	if h, ok := s.hosts[targetID]; ok && h.UserID == userID {
		delete(s.hosts, targetID)
		for k, p := range s.tokens {
			if p.Kind == PrincipalHost && p.UserID == userID && p.HostID == targetID {
				delete(s.tokens, k)
			}
		}
		return PrincipalHost, nil
	}
	return 0, nil
}

func (s *MemoryStore) IsHostActive(_ context.Context, userID, hostID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.accounts[userID]; !ok {
		return false, nil
	}
	h, ok := s.hosts[hostID]
	return ok && h.UserID == userID, nil
}

func (s *MemoryStore) IsDeviceActive(_ context.Context, userID, deviceID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.accounts[userID]; !ok {
		return false, nil
	}
	d, ok := s.devices[deviceID]
	return ok && d.UserID == userID, nil
}

func (s *MemoryStore) CreatePairingSession(_ context.Context, sess *PairingSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.pairings[sess.LookupID]; exists {
		return ErrConflict
	}
	s.pairings[sess.LookupID] = clonePairing(sess)
	return nil
}

func (s *MemoryStore) GetPairingSession(_ context.Context, lookupID string, now time.Time) (*PairingSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[lookupID]
	if !ok {
		return nil, ErrNotFound
	}
	if !now.Before(p.ExpiresAt) {
		delete(s.pairings, lookupID)
		return nil, ErrExpired
	}
	if p.Approved {
		return nil, ErrConflict
	}
	return clonePairing(p), nil
}

func (s *MemoryStore) ApprovePairingSession(_ context.Context, lookupID string, host *StoredHost, hostTokenHash, hpkeEnc, hpkeCiphertext []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[lookupID]
	if !ok {
		return ErrNotFound
	}
	if !now.Before(p.ExpiresAt) {
		delete(s.pairings, lookupID)
		return ErrExpired
	}
	if p.Approved {
		return ErrConflict
	}
	if _, exists := s.hosts[host.ID]; exists {
		return ErrConflict
	}
	k := tokenKey(hostTokenHash)
	if _, exists := s.tokens[k]; exists {
		return ErrConflict
	}
	s.hosts[host.ID] = cloneHost(host)
	s.tokens[k] = &AuthPrincipal{
		Kind:   PrincipalHost,
		UserID: host.UserID,
		HostID: host.ID,
	}
	p.Approved = true
	p.HostID = host.ID
	p.HPKEEnc = bytes.Clone(hpkeEnc)
	p.HPKECiphertext = bytes.Clone(hpkeCiphertext)
	return nil
}

func (s *MemoryStore) PollPairingSession(_ context.Context, lookupID string, pollTokenHash []byte, now time.Time) (*PairingSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[lookupID]
	if !ok {
		return nil, ErrNotFound
	}
	if len(p.PollTokenHash) != sha256.Size || len(pollTokenHash) != sha256.Size ||
		subtle.ConstantTimeCompare(p.PollTokenHash, pollTokenHash) != 1 {
		return nil, ErrUnauthorized
	}
	if !now.Before(p.ExpiresAt) {
		delete(s.pairings, lookupID)
		return nil, ErrExpired
	}
	cp := clonePairing(p)
	if p.Approved {
		// One-time retrieval: remove pairing session once delivered to host.
		delete(s.pairings, lookupID)
	}
	return cp, nil
}

func (s *MemoryStore) CreateRequest(_ context.Context, rec *pb.AuthRequestRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.requests[rec.Id]; exists {
		return ErrConflict
	}
	s.requests[rec.Id] = cloneRecord(rec)
	return nil
}

func (s *MemoryStore) GetRequest(_ context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneRecord(r)
	applyExpiryInPlace(cp, now)
	return cp, nil
}

func (s *MemoryStore) ListActiveRequests(_ context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*pb.AuthRequestRecord
	for _, r := range s.requests {
		if r.UserId != userID {
			continue
		}
		cp := cloneRecord(r)
		applyExpiryInPlace(cp, now)
		if !protocol.IsTerminalState(cp.State) {
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].Id < out[j].Id
		}
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out, nil
}

func (s *MemoryStore) ListAllNonTerminalRequests(_ context.Context, now time.Time) ([]*pb.AuthRequestRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*pb.AuthRequestRecord
	for _, r := range s.requests {
		if !protocol.IsTerminalState(r.State) {
			out = append(out, cloneRecord(r))
		}
	}
	return out, nil
}

func (s *MemoryStore) TryAcquireReadyLock(_ context.Context, userID, requestID, deviceID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok || r.UserId != userID {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return nil, ErrExpired
	}
	switch r.State {
	case pb.RequestState_REQUEST_STATE_IN_PROGRESS:
		return nil, ErrAlreadyInProgress
	case pb.RequestState_REQUEST_STATE_PENDING, pb.RequestState_REQUEST_STATE_SNOOZED:
		r.State = pb.RequestState_REQUEST_STATE_IN_PROGRESS
		dev := deviceID
		r.ActiveDeviceId = &dev
		r.SnoozeUntil = nil
		r.Attempt++
		s.readyAt[requestID] = now
		return cloneRecord(r), nil
	default:
		return nil, ErrInvalidState
	}
}

func (s *MemoryStore) ReleaseReadyLock(_ context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return cloneRecord(r), nil
	}
	if r.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || r.Attempt != attempt {
		return cloneRecord(r), nil
	}
	r.State = pb.RequestState_REQUEST_STATE_PENDING
	r.ActiveDeviceId = nil
	delete(s.readyAt, requestID)
	return cloneRecord(r), nil
}

func (s *MemoryStore) ReadyAt(_ context.Context, requestID string) (time.Time, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	at, ok := s.readyAt[requestID]
	return at, ok, nil
}

func (s *MemoryStore) CompleteRequest(_ context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return nil, ErrExpired
	}
	if r.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || r.Attempt != attempt {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_COMPLETED
	r.ActiveDeviceId = nil
	r.SnoozeUntil = nil
	delete(s.readyAt, requestID)
	return cloneRecord(r), nil
}

func (s *MemoryStore) SnoozeRequest(_ context.Context, userID, requestID string, triggerAt, escalateAt, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok || r.UserId != userID {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return nil, ErrExpired
	}
	if r.State != pb.RequestState_REQUEST_STATE_PENDING && r.State != pb.RequestState_REQUEST_STATE_SNOOZED {
		return nil, ErrInvalidState
	}
	trigUnix := triggerAt.Unix()
	if trigUnix >= r.ExpiresAt {
		trigUnix = r.ExpiresAt
	}
	escUnix := escalateAt.Unix()
	if escUnix > r.ExpiresAt {
		escUnix = r.ExpiresAt
	}
	r.State = pb.RequestState_REQUEST_STATE_SNOOZED
	r.TriggerAt = trigUnix
	r.EscalateAt = escUnix
	r.SnoozeUntil = &trigUnix
	r.ActiveDeviceId = nil
	delete(s.readyAt, requestID)
	return cloneRecord(r), nil
}

func (s *MemoryStore) ResumeSnoozedRequest(_ context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return cloneRecord(r), nil
	}
	if r.State != pb.RequestState_REQUEST_STATE_SNOOZED || now.Unix() < r.TriggerAt {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_PENDING
	r.SnoozeUntil = nil
	return cloneRecord(r), nil
}

func (s *MemoryStore) DenyRequest(_ context.Context, userID, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok || r.UserId != userID {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return nil, ErrExpired
	}
	if protocol.IsTerminalState(r.State) {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_DENIED
	r.ActiveDeviceId = nil
	r.SnoozeUntil = nil
	delete(s.readyAt, requestID)
	return cloneRecord(r), nil
}

func (s *MemoryStore) CancelRequest(_ context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok || r.UserId != userID || r.HostId != hostID {
		return nil, ErrNotFound
	}
	if applyExpiryInPlace(r, now) {
		delete(s.readyAt, requestID)
		return nil, ErrExpired
	}
	if protocol.IsTerminalState(r.State) {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_CANCELLED
	r.ActiveDeviceId = nil
	r.SnoozeUntil = nil
	delete(s.readyAt, requestID)
	return cloneRecord(r), nil
}

func (s *MemoryStore) ExpireRequest(_ context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	if !applyExpiryInPlace(r, now) {
		return nil, ErrInvalidState
	}
	delete(s.readyAt, requestID)
	return cloneRecord(r), nil
}

// RawSnapshotForTesting returns a copy of all stored records and pairings for
// relay-blindness tests.
func (s *MemoryStore) RawSnapshotForTesting() (requests []*pb.AuthRequestRecord, pairings []*PairingSession) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.requests {
		requests = append(requests, cloneRecord(r))
	}
	for _, p := range s.pairings {
		pairings = append(pairings, clonePairing(p))
	}
	return requests, pairings
}
