package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"slices"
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

	accounts          map[string]*AccountRecord
	appleSubjects     map[string]string              // appleSubject -> userID
	chains            map[string]*EntitlementChain   // originalTransactionID -> chain
	userChains        map[string]map[string]struct{} // userID -> set of originalTransactionID
	notifications     map[string]time.Time           // notificationUUID -> ttl
	tokens            map[string]*AuthPrincipal      // hex(sha256(token)) -> principal
	devices           map[string]*StoredDevice
	deviceTokenHashes map[string][]byte // deviceID -> current sha256(token)
	hosts             map[string]*StoredHost
	hostTokenHashes   map[string][]byte // hostID -> current sha256(token)
	pairings          map[string]*PairingSession
	requests          map[string]*RequestMeta
	wsConns           map[string]*WSConnRecord
	wsMacs            map[string]map[string]*WSMacRecord // userID -> (deviceID+"#"+connID) -> record
	apnsJWT           *APNsJWTRecord
}

const entitlementRequeryRetryBackoff = 10 * time.Second

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		accounts:          make(map[string]*AccountRecord),
		appleSubjects:     make(map[string]string),
		chains:            make(map[string]*EntitlementChain),
		userChains:        make(map[string]map[string]struct{}),
		notifications:     make(map[string]time.Time),
		tokens:            make(map[string]*AuthPrincipal),
		devices:           make(map[string]*StoredDevice),
		deviceTokenHashes: make(map[string][]byte),
		hosts:             make(map[string]*StoredHost),
		hostTokenHashes:   make(map[string][]byte),
		pairings:          make(map[string]*PairingSession),
		requests:          make(map[string]*RequestMeta),
		wsConns:           make(map[string]*WSConnRecord),
		wsMacs:            make(map[string]map[string]*WSMacRecord),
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

func cloneRequestMeta(m *RequestMeta) *RequestMeta {
	if m == nil {
		return nil
	}
	cp := *m
	cp.Record = cloneRecord(m.Record)
	cp.HostNonce = bytes.Clone(m.HostNonce)
	cp.AlertedDevices = slices.Clone(m.AlertedDevices)
	cp.RejectedPushes = slices.Clone(m.RejectedPushes)
	return &cp
}

func cloneWSConn(c *WSConnRecord) *WSConnRecord {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

func cloneWSMac(m *WSMacRecord) *WSMacRecord {
	if m == nil {
		return nil
	}
	cp := *m
	return &cp
}

// Keep both socket bindings so already-sent frames can drain.
func (m *RequestMeta) releaseAttempt() {
	m.Record.State = pb.RequestState_REQUEST_STATE_PENDING
	m.Record.ActiveDeviceId = nil
	m.AttemptLeaseUntil = 0
	resetDeliveryFields(m)
}

func resetDeliveryFields(m *RequestMeta) {
	m.MacNotifiedAt = 0
	m.MacAcked = false
	m.MobileEscalated = false
	m.MacGraceUntil = 0
	m.APNsRetryAt = 0
	m.AlertedDevices = nil
	m.RejectedPushes = nil
	m.Record.Undeliverable = false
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
		r.ResolvedAt = proto.Int64(r.ExpiresAt)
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
			delete(s.deviceTokenHashes, id)
		}
	}
	for id, h := range s.hosts {
		if h.UserID == userID {
			delete(s.hosts, id)
			delete(s.hostTokenHashes, id)
		}
	}
	for id, m := range s.requests {
		if m.Record.UserId == userID {
			delete(s.requests, id)
		}
	}
	delete(s.wsMacs, userID)
	for cid, c := range s.wsConns {
		if c.UserID == userID {
			delete(s.wsConns, cid)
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
	s.deviceTokenHashes[devID] = bytes.Clone(tokenHash)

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

	updated, changed := applyChainEntitlementUpdate(existing, userID, originalTxID, entitledUntil, revoked, signedDate, true, now)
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

func (s *MemoryStore) ListUserEntitlementChains(_ context.Context, userID string) ([]*EntitlementChain, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.accounts[userID]; !ok {
		return nil, ErrNotFound
	}
	var out []*EntitlementChain
	for txID := range s.userChains[userID] {
		if ch := s.chains[txID]; ch != nil && ch.OwnerUserID == userID {
			out = append(out, cloneChain(ch))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].EntitledUntil.Equal(out[j].EntitledUntil) {
			return out[i].EntitledUntil.After(out[j].EntitledUntil)
		}
		return out[i].OriginalTransactionID < out[j].OriginalTransactionID
	})
	return out, nil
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

func (s *MemoryStore) TryClaimEntitlementRequery(_ context.Context, userID, originalTxID string, expiredUntil time.Time, now time.Time) (uint64, bool, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if strings.TrimSpace(userID) == "" || originalTxID == "" {
		return 0, false, ErrInvalidState
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.accounts[userID]; !ok {
		return 0, false, ErrNotFound
	}
	expiredUnix := expiredUntil.Unix()
	if expiredUnix <= 0 {
		return 0, false, nil
	}
	ch := s.chains[originalTxID]
	if ch == nil || ch.OwnerUserID != userID || ch.Revoked {
		return 0, false, nil
	}
	if ch.EntitledUntil.IsZero() || ch.EntitledUntil.Unix() != expiredUnix || now.Before(ch.EntitledUntil) {
		return 0, false, nil
	}
	if ch.LastRequeriedUntil == expiredUnix {
		return 0, false, nil
	}
	if !ch.LastRequeryAt.IsZero() && now.Before(ch.LastRequeryAt.Add(entitlementRequeryRetryBackoff)) {
		return 0, false, nil
	}
	ch.RequeryClaimVersion++
	ch.LastRequeriedUntil = expiredUnix
	ch.LastRequeryAt = now
	return ch.RequeryClaimVersion, true, nil
}

func (s *MemoryStore) ReleaseEntitlementRequeryClaim(_ context.Context, userID, originalTxID string, expiredUntil time.Time, claimVersion uint64, now time.Time) error {
	originalTxID = strings.TrimSpace(originalTxID)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.accounts[userID]; !ok {
		return ErrNotFound
	}
	expiredUnix := expiredUntil.Unix()
	if originalTxID == "" || claimVersion == 0 || expiredUnix <= 0 {
		return nil
	}
	ch := s.chains[originalTxID]
	if ch == nil || ch.OwnerUserID != userID || ch.EntitledUntil.Unix() != expiredUnix || ch.LastRequeriedUntil != expiredUnix || ch.RequeryClaimVersion != claimVersion {
		return nil
	}
	ch.LastRequeriedUntil = 0
	ch.LastRequeryAt = now
	ch.RequeryClaimVersion++
	return nil
}

func (s *MemoryStore) ApplyEntitlementUpdate(
	_ context.Context,
	userID, originalTxID string,
	entitledUntil time.Time,
	revoked bool,
	signedDate time.Time,
	claimVersion uint64,
	notificationUUID string,
	now time.Time,
) (*pb.EntitlementStatus, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if originalTxID == "" {
		return nil, ErrInvalidState
	}
	notificationUUID = strings.TrimSpace(notificationUUID)

	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.chains[originalTxID]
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
	if existing != nil && existing.OwnerUserID != userID {
		return nil, ErrConflict
	}
	if notificationUUID != "" {
		if _, exists := s.notifications[notificationUUID]; exists {
			return entitlementStatus(acct.EntitledUntil, now), nil
		}
	}
	if claimVersion > 0 {
		if existing == nil || existing.RequeryClaimVersion != claimVersion {
			return nil, ErrConflict
		}
	}

	updated, changed := applyChainEntitlementUpdate(existing, userID, originalTxID, entitledUntil, revoked, signedDate, false, now)
	if !changed {
		return entitlementStatus(acct.EntitledUntil, now), nil
	}
	if claimVersion > 0 && existing != nil && updated.RequeryClaimVersion == existing.RequeryClaimVersion {
		updated.RequeryClaimVersion++
	}
	s.chains[originalTxID] = updated
	if s.userChains[userID] == nil {
		s.userChains[userID] = make(map[string]struct{})
	}
	s.userChains[userID][originalTxID] = struct{}{}
	if notificationUUID != "" {
		s.notifications[notificationUUID] = now.Add(7 * 24 * time.Hour)
	}

	s.recomputeAccountEntitlementLocked(userID)
	return entitlementStatus(acct.EntitledUntil, now), nil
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
		if !ok || d.UserID != p.UserID || subtle.ConstantTimeCompare(s.deviceTokenHashes[p.DeviceID], tokenHash) != 1 {
			return nil, ErrUnauthorized
		}
	case PrincipalHost:
		h, ok := s.hosts[p.HostID]
		if !ok || h.UserID != p.UserID || subtle.ConstantTimeCompare(s.hostTokenHashes[p.HostID], tokenHash) != 1 {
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
	cpDev := cloneDevice(dev)
	if cpDev.APNSToken != "" {
		if cpDev.APNsGeneration == 0 {
			cpDev.APNsGeneration = 1
		}
		if cpDev.APNsUpdatedAt.IsZero() {
			if !cpDev.CreatedAt.IsZero() {
				cpDev.APNsUpdatedAt = cpDev.CreatedAt
			} else {
				cpDev.APNsUpdatedAt = time.Now().UTC()
			}
		}
		for _, d := range s.devices {
			if d.UserID == dev.UserID && d.APNSToken == dev.APNSToken {
				d.APNSToken = ""
			}
		}
	}
	s.devices[dev.ID] = cpDev
	s.deviceTokenHashes[dev.ID] = bytes.Clone(tokenHash)
	s.tokens[k] = &AuthPrincipal{
		Kind:     PrincipalDevice,
		UserID:   dev.UserID,
		DeviceID: dev.ID,
		Platform: dev.Platform,
	}
	return nil
}

func (s *MemoryStore) UpdateDeviceAPNsToken(_ context.Context, userID, deviceID, apnsToken string, now time.Time) error {
	if strings.TrimSpace(apnsToken) == "" {
		return ErrInvalidState
	}
	if now.IsZero() {
		now = time.Now().UTC()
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
	dev.APNsGeneration++
	dev.APNsUpdatedAt = now
	return nil
}

func (s *MemoryStore) SetDeviceOutdatedReader(_ context.Context, userID, deviceID string, outdated bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok || dev.UserID != userID || dev.OutdatedReader == outdated {
		return false, nil
	}
	dev.OutdatedReader = outdated
	return true, nil
}

func (s *MemoryStore) ClearDeviceAPNsToken(_ context.Context, userID, deviceID, expectedToken string, expectedGen uint64, eventTimestampMs int64) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(deviceID) == "" || strings.TrimSpace(expectedToken) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok || dev.UserID != userID || dev.APNSToken != expectedToken || dev.APNsGeneration != expectedGen {
		return nil
	}
	if eventTimestampMs > 0 && !dev.APNsUpdatedAt.IsZero() && eventTimestampMs < dev.APNsUpdatedAt.UnixMilli() {
		return nil
	}
	dev.APNSToken = ""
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
		delete(s.deviceTokenHashes, targetID)
		for k, p := range s.tokens {
			if p.Kind == PrincipalDevice && p.UserID == userID && p.DeviceID == targetID {
				delete(s.tokens, k)
			}
		}
		return PrincipalDevice, nil
	}
	if h, ok := s.hosts[targetID]; ok && h.UserID == userID {
		delete(s.hosts, targetID)
		delete(s.hostTokenHashes, targetID)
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
	if _, ok := s.accounts[host.UserID]; !ok {
		return ErrNotFound
	}
	if _, exists := s.hosts[host.ID]; exists {
		return ErrConflict
	}
	k := tokenKey(hostTokenHash)
	if _, exists := s.tokens[k]; exists {
		return ErrConflict
	}
	s.hosts[host.ID] = cloneHost(host)
	s.hostTokenHashes[host.ID] = bytes.Clone(hostTokenHash)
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
	if _, ok := s.accounts[rec.UserId]; !ok {
		return ErrNotFound
	}
	if _, exists := s.requests[rec.Id]; exists {
		return ErrConflict
	}
	s.requests[rec.Id] = &RequestMeta{
		Record: cloneRecord(rec),
	}
	return nil
}

func (s *MemoryStore) GetRequest(_ context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneRecord(m.Record)
	applyExpiryInPlace(cp, now)
	return cp, nil
}

func (s *MemoryStore) GetRequestMeta(_ context.Context, requestID string) (*RequestMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneRequestMeta(m), nil
}

func (s *MemoryStore) ListActiveRequests(_ context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*pb.AuthRequestRecord
	for _, m := range s.requests {
		if m.Record.UserId != userID {
			continue
		}
		cp := cloneRecord(m.Record)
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

func (s *MemoryStore) ListRequestHistory(_ context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cutoff := now.Add(-requestHistoryWindow).Unix()
	var records []*pb.AuthRequestRecord
	for _, m := range s.requests {
		rec := m.Record
		if rec.UserId != userID || rec.CreatedAt < cutoff {
			continue
		}
		view := cloneRecord(rec)
		applyExpiryInPlace(view, now)
		if protocol.IsTerminalState(view.State) {
			records = append(records, view)
		}
	}
	return newestRequestHistory(records), nil
}

func (s *MemoryStore) ListActiveRequestMetas(_ context.Context, userID string) ([]*RequestMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*RequestMeta
	for _, m := range s.requests {
		if m.Record.UserId != userID || protocol.IsTerminalState(m.Record.State) {
			continue
		}
		out = append(out, cloneRequestMeta(m))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Record.CreatedAt == out[j].Record.CreatedAt {
			return out[i].Record.Id < out[j].Record.Id
		}
		return out[i].Record.CreatedAt < out[j].Record.CreatedAt
	})
	return out, nil
}

func (s *MemoryStore) TryAcquireReadyLock(_ context.Context, userID, requestID, deviceID string, leaseUntil, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID {
		return nil, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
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
		if !leaseUntil.IsZero() {
			m.AttemptLeaseUntil = leaseUntil.Unix()
		} else {
			m.AttemptLeaseUntil = 0
		}
		return cloneRecord(r), nil
	default:
		return nil, ErrInvalidState
	}
}

func (s *MemoryStore) ReleaseReadyLock(_ context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, false, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
		return nil, false, ErrExpired
	}
	if r.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || r.Attempt != attempt {
		return cloneRecord(r), false, nil
	}
	m.releaseAttempt()
	return cloneRecord(r), true, nil
}

func (s *MemoryStore) ReleaseExpiredAttemptLease(_ context.Context, requestID string, attempt uint32, evalTime time.Time) (*RequestMeta, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, false, ErrNotFound
	}
	r := m.Record
	if r.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || r.Attempt != attempt {
		return cloneRequestMeta(m), false, nil
	}
	if m.AttemptLeaseUntil <= 0 || evalTime.Unix() < m.AttemptLeaseUntil {
		return cloneRequestMeta(m), false, nil
	}
	if evalTime.Unix() >= r.ExpiresAt {
		return cloneRequestMeta(m), false, nil
	}
	m.releaseAttempt()
	return cloneRequestMeta(m), true, nil
}

func (s *MemoryStore) CompleteRequest(_ context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
		return nil, ErrExpired
	}
	if r.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || r.Attempt != attempt {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_COMPLETED
	r.ResolvedAt = proto.Int64(max(now.Unix(), r.CreatedAt))
	r.ActiveDeviceId = nil
	r.SnoozeUntil = nil
	m.AttemptLeaseUntil = 0
	return cloneRecord(r), nil
}

func (s *MemoryStore) SnoozeRequest(_ context.Context, userID, requestID string, triggerAt, escalateAt, now time.Time) (*pb.AuthRequestRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID {
		return nil, false, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
		return nil, false, ErrExpired
	}
	if r.State != pb.RequestState_REQUEST_STATE_PENDING && r.State != pb.RequestState_REQUEST_STATE_SNOOZED {
		return nil, false, ErrInvalidState
	}
	hadAlerts := m.alertsShown()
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
	m.AttemptLeaseUntil = 0
	resetDeliveryFields(m)
	return cloneRecord(r), hadAlerts, nil
}

func (s *MemoryStore) ResumeSnoozedRequest(_ context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
		return cloneRecord(r), nil
	}
	if r.State != pb.RequestState_REQUEST_STATE_SNOOZED || now.Unix() < r.TriggerAt {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_PENDING
	r.SnoozeUntil = nil
	resetDeliveryFields(m)
	return cloneRecord(r), nil
}

func (s *MemoryStore) DenyRequest(_ context.Context, userID, requestID string, denyReason *pb.SealedEnvelope, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID {
		return nil, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
		return nil, ErrExpired
	}
	if protocol.IsTerminalState(r.State) {
		return nil, ErrInvalidState
	}
	if denyReason != nil && r.GetPayload().GetSalt() == nil {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_DENIED
	r.ResolvedAt = proto.Int64(max(now.Unix(), r.CreatedAt))
	r.ActiveDeviceId = nil
	r.SnoozeUntil = nil
	r.DenyReason = proto.CloneOf(denyReason)
	m.AttemptLeaseUntil = 0
	return cloneRecord(r), nil
}

func (s *MemoryStore) CancelRequest(_ context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID || m.Record.HostId != hostID {
		return nil, ErrNotFound
	}
	r := m.Record
	if applyExpiryInPlace(r, now) {
		m.AttemptLeaseUntil = 0
		return nil, ErrExpired
	}
	if protocol.IsTerminalState(r.State) {
		return nil, ErrInvalidState
	}
	r.State = pb.RequestState_REQUEST_STATE_CANCELLED
	r.ResolvedAt = proto.Int64(max(now.Unix(), r.CreatedAt))
	r.ActiveDeviceId = nil
	r.SnoozeUntil = nil
	m.AttemptLeaseUntil = 0
	return cloneRecord(r), nil
}

func (s *MemoryStore) ExpireRequest(_ context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	r := m.Record
	if !applyExpiryInPlace(r, now) {
		return nil, ErrInvalidState
	}
	m.AttemptLeaseUntil = 0
	return cloneRecord(r), nil
}

// A Ready lock survives host changes until an app binds and receives the host nonce.
func (m *RequestMeta) releaseBoundAttempt() uint32 {
	if m.Record.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS || m.AppAttempt == 0 || m.AppAttempt != m.Record.Attempt {
		return 0
	}
	m.releaseAttempt()
	return m.AppAttempt
}

func (s *MemoryStore) BindHostSession(_ context.Context, requestID, hostID, connID string, hostNonce []byte, now time.Time) (*BindHostResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, ErrNotFound
	}
	if m.Record.HostId != hostID {
		return nil, ErrUnauthorized
	}
	if protocol.IsTerminalState(m.Record.State) || now.Unix() >= m.Record.ExpiresAt {
		return &BindHostResult{Meta: cloneRequestMeta(m), WasTerminal: true}, nil
	}
	if m.HostConnID == connID {
		return &BindHostResult{Meta: cloneRequestMeta(m)}, nil
	}
	res := &BindHostResult{
		OldHostConnID: m.HostConnID,
	}
	m.HostConnID = connID
	m.HostNonce = bytes.Clone(hostNonce)
	res.ReleasedAttempt = m.releaseBoundAttempt()
	res.Meta = cloneRequestMeta(m)
	return res, nil
}

func (s *MemoryStore) UnbindHostSession(_ context.Context, requestID, deadConnID string, _ time.Time) (*UnbindResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return &UnbindResult{}, nil
	}
	if protocol.IsTerminalState(m.Record.State) || m.HostConnID != deadConnID {
		return &UnbindResult{Meta: cloneRequestMeta(m)}, nil
	}
	res := &UnbindResult{Unbound: true}
	m.HostConnID = ""
	m.HostNonce = nil
	res.ReleasedAttempt = m.releaseBoundAttempt()
	res.Meta = cloneRequestMeta(m)
	return res, nil
}

func (s *MemoryStore) BindAppSession(_ context.Context, requestID, userID, deviceID, connID string, attempt uint32, leaseUntil, now time.Time) (*BindAppResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID {
		return nil, ErrNotFound
	}
	if protocol.IsTerminalState(m.Record.State) {
		return nil, ErrInvalidState
	}
	if now.Unix() >= m.Record.ExpiresAt {
		return nil, ErrExpired
	}
	if m.Record.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS ||
		m.Record.GetActiveDeviceId() != deviceID ||
		m.Record.Attempt != attempt {
		return nil, ErrConflict
	}
	if m.HostConnID == "" || len(m.HostNonce) != protocol.SessionNonceSize {
		return nil, ErrHostOffline
	}
	oldAppConnID := ""
	if m.AppConnID != "" && m.AppConnID != connID && m.AppAttempt == attempt {
		oldAppConnID = m.AppConnID
	}
	m.AppConnID = connID
	m.AppAttempt = attempt
	m.AttemptLeaseUntil = leaseUntil.Unix()
	return &BindAppResult{
		HostNonce:    bytes.Clone(m.HostNonce),
		HostConnID:   m.HostConnID,
		OldAppConnID: oldAppConnID,
	}, nil
}

func (s *MemoryStore) RenewAppLease(_ context.Context, requestID, connID string, attempt uint32, leaseUntil, now time.Time) (*RequestMeta, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return nil, false, ErrNotFound
	}
	if m.Record.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS ||
		m.Record.Attempt != attempt ||
		m.AppConnID != connID ||
		m.AppAttempt != attempt ||
		m.HostConnID == "" ||
		now.Unix() >= m.Record.ExpiresAt {
		return cloneRequestMeta(m), false, nil
	}
	m.AttemptLeaseUntil = leaseUntil.Unix()
	return cloneRequestMeta(m), true, nil
}

func (s *MemoryStore) UnbindAppSession(_ context.Context, requestID, deadConnID string, deadAttempt uint32, _ time.Time) (*UnbindResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok {
		return &UnbindResult{}, nil
	}
	if m.AppConnID != deadConnID || m.AppAttempt != deadAttempt {
		return &UnbindResult{Meta: cloneRequestMeta(m)}, nil
	}
	res := &UnbindResult{Unbound: true}
	m.AppConnID = ""
	if m.Record.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS && m.Record.Attempt == deadAttempt {
		res.ReleasedAttempt = deadAttempt
		m.releaseAttempt()
	}
	res.Meta = cloneRequestMeta(m)
	return res, nil
}

func (s *MemoryStore) MarkRequestMacNotified(_ context.Context, requestID string, notifiedAt int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.State != pb.RequestState_REQUEST_STATE_PENDING || m.MacNotifiedAt != 0 {
		return false, nil
	}
	m.MacNotifiedAt = notifiedAt
	m.MacGraceUntil = 0
	return true, nil
}

func (s *MemoryStore) MarkRequestMacAcked(_ context.Context, userID, requestID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID || m.Record.State != pb.RequestState_REQUEST_STATE_PENDING {
		return false, nil
	}
	m.MacAcked = true
	m.Record.Undeliverable = false
	return true, nil
}

func (s *MemoryStore) SetRequestMacGrace(_ context.Context, userID, requestID string, graceUntil, nowSec int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID || m.Record.State != pb.RequestState_REQUEST_STATE_PENDING || m.MobileEscalated {
		return false, nil
	}
	if m.MacGraceUntil >= nowSec {
		return false, nil
	}
	m.MacGraceUntil = graceUntil
	return true, nil
}

func (s *MemoryStore) ClearRequestMacGrace(_ context.Context, userID, requestID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || m.Record.UserId != userID || m.Record.State != pb.RequestState_REQUEST_STATE_PENDING || m.MobileEscalated {
		return false, nil
	}
	m.MacGraceUntil = 0
	return true, nil
}

func (s *MemoryStore) SaveDeliveryAttempt(_ context.Context, meta *RequestMeta) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[meta.Record.Id]
	if !ok || m.Record.State != pb.RequestState_REQUEST_STATE_PENDING || m.MobileEscalated {
		return false, nil
	}
	m.MobileEscalated = meta.MobileEscalated
	m.APNsRetryAt = meta.APNsRetryAt
	m.Record.Undeliverable = meta.Record.Undeliverable && !m.MacAcked
	m.AlertedDevices = slices.Clone(meta.AlertedDevices)
	m.RejectedPushes = slices.Clone(meta.RejectedPushes)
	return true, nil
}

func (s *MemoryStore) RestartRequestDelivery(_ context.Context, observed *RequestMeta) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[observed.Record.Id]
	if !ok || m.Record.State != pb.RequestState_REQUEST_STATE_PENDING || m.MacAcked || m.Record.Undeliverable != observed.Record.Undeliverable {
		return false, nil
	}
	if !m.Record.Undeliverable && (!m.MobileEscalated || !slices.Equal(m.AlertedDevices, observed.AlertedDevices)) {
		return false, nil
	}
	resetDeliveryFields(m)
	return true, nil
}

func (s *MemoryStore) UpdateRequestScheduledFireAt(_ context.Context, requestID string, fireAt, evalTime int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.requests[requestID]
	if !ok || protocol.IsTerminalState(m.Record.State) {
		return nil
	}
	if m.ScheduledFireAt == 0 || fireAt < m.ScheduledFireAt || m.ScheduledFireAt <= evalTime {
		m.ScheduledFireAt = fireAt
	}
	return nil
}

func (s *MemoryStore) PutWSConn(_ context.Context, conn *WSConnRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wsConns[conn.ConnID] = cloneWSConn(conn)
	return nil
}

func (s *MemoryStore) GetWSConn(_ context.Context, connID string) (*WSConnRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.wsConns[connID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneWSConn(c), nil
}

func (s *MemoryStore) DeleteWSConn(_ context.Context, connID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.wsConns, connID)
	return nil
}

func wsMacMapKey(deviceID, connID string) string {
	return deviceID + "#" + connID
}

func (s *MemoryStore) PutWSMac(_ context.Context, mac *WSMacRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wsMacs[mac.UserID] == nil {
		s.wsMacs[mac.UserID] = make(map[string]*WSMacRecord)
	}
	s.wsMacs[mac.UserID][wsMacMapKey(mac.DeviceID, mac.ConnID)] = cloneWSMac(mac)
	return nil
}

func (s *MemoryStore) ListWSMacs(_ context.Context, userID string, now time.Time) ([]*WSMacRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nowSec := now.Unix()
	var out []*WSMacRecord
	for _, m := range s.wsMacs[userID] {
		if m.ExpiresAt.Unix() > nowSec {
			out = append(out, cloneWSMac(m))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceID != out[j].DeviceID {
			return out[i].DeviceID < out[j].DeviceID
		}
		return out[i].ConnID < out[j].ConnID
	})
	return out, nil
}

func (s *MemoryStore) DeleteWSMac(_ context.Context, userID, deviceID, connID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if byUser := s.wsMacs[userID]; byUser != nil {
		delete(byUser, wsMacMapKey(deviceID, connID))
		if len(byUser) == 0 {
			delete(s.wsMacs, userID)
		}
	}
	return nil
}

func (s *MemoryStore) DeleteWSMacsByDevice(_ context.Context, userID, deviceID string) ([]*WSMacRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byUser := s.wsMacs[userID]
	if byUser == nil {
		return nil, nil
	}
	var deleted []*WSMacRecord
	for k, m := range byUser {
		if m.DeviceID == deviceID {
			deleted = append(deleted, cloneWSMac(m))
			delete(byUser, k)
		}
	}
	if len(byUser) == 0 {
		delete(s.wsMacs, userID)
	}
	sort.Slice(deleted, func(i, j int) bool { return deleted[i].ConnID < deleted[j].ConnID })
	return deleted, nil
}

func (s *MemoryStore) GetAPNsJWT(_ context.Context) (*APNsJWTRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.apnsJWT == nil {
		return nil, ErrNotFound
	}
	cp := *s.apnsJWT
	return &cp, nil
}

func (s *MemoryStore) PutAPNsJWT(_ context.Context, prevIssuedAt time.Time, rec *APNsJWTRecord) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prevIssuedAt.IsZero() {
		if s.apnsJWT != nil {
			return false, nil
		}
	} else {
		if s.apnsJWT != nil && s.apnsJWT.IssuedAt.UnixNano() != prevIssuedAt.UnixNano() {
			return false, nil
		}
	}
	cp := *rec
	s.apnsJWT = &cp
	return true, nil
}

// RawSnapshotForTesting returns a copy of all stored records and pairings for
// relay-blindness tests.
func (s *MemoryStore) RawSnapshotForTesting() (requests []*pb.AuthRequestRecord, pairings []*PairingSession) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.requests {
		requests = append(requests, cloneRecord(m.Record))
	}
	for _, p := range s.pairings {
		pairings = append(pairings, clonePairing(p))
	}
	return requests, pairings
}
