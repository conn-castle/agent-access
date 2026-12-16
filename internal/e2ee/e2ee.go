package e2ee

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

const (
	KeySize   = 32
	NonceSize = 12
)

// GenerateAccountKey returns a fresh 32-byte Account Key for iCloud Keychain storage.
func GenerateAccountKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate account key: %w", err)
	}
	return key, nil
}

// GenerateOpaqueToken returns a 32-byte base64url-encoded bearer token and its
// 32-byte SHA-256 hash.
func GenerateOpaqueToken() (token string, hash []byte, err error) {
	raw := make([]byte, KeySize)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("generate token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:], nil
}

// HashToken computes the 32-byte SHA-256 hash of an opaque bearer token.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// AccountKeyID computes a domain-separated SHA-256 hex identifier for an
// Account Key (stored on the relay for the iCloud Keychain race guard).
func AccountKeyID(accountKey []byte) (string, error) {
	if len(accountKey) != KeySize {
		return "", fmt.Errorf("account key must be %d bytes, got %d", KeySize, len(accountKey))
	}
	h := sha256.New()
	h.Write([]byte("agent-access/v1/key-id|"))
	h.Write(accountKey)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DeriveHostKey derives the per-host 32-byte key HKDF-SHA256(AccountKey, host_id).
func DeriveHostKey(accountKey []byte, hostID string) ([]byte, error) {
	if len(accountKey) != KeySize {
		return nil, fmt.Errorf("account key must be %d bytes, got %d", KeySize, len(accountKey))
	}
	if hostID == "" {
		return nil, errors.New("host_id is required")
	}
	return hkdf.Key(sha256.New, accountKey, nil, "agent-access/v1/host-key/"+hostID, KeySize)
}

func appendLenPrefixed(dst []byte, part []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(part)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, part...)
}

func counterNonce(seq uint64) []byte {
	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("aes-256 key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

const (
	// PurposeRequestPayload domain-separates sealed RequestPayload envelopes.
	PurposeRequestPayload = "request-payload"
	// PurposeDenyReason domain-separates sealed DenyReasonPayload envelopes.
	PurposeDenyReason = "deny-reason"
)

func sealedInfoBytes(purpose, requestID, hostID string) []byte {
	out := []byte("agent-access/v1/sealed|")
	out = appendLenPrefixed(out, []byte(purpose))
	out = appendLenPrefixed(out, []byte(requestID))
	out = appendLenPrefixed(out, []byte(hostID))
	return out
}

func sealedAAD(purpose, requestID, hostID string, salt []byte) []byte {
	return appendLenPrefixed(sealedInfoBytes(purpose, requestID, hostID), salt)
}

// SealStandalone encrypts plaintext into a self-contained SealedEnvelope using
// a fresh 32-byte random salt, per-seal HKDF-SHA256 subkey, and domain-separated AAD.
func SealStandalone(hostKey []byte, purpose, requestID, hostID string, plaintext []byte) (*pb.SealedEnvelope, error) {
	if len(hostKey) != KeySize {
		return nil, fmt.Errorf("host key must be %d bytes, got %d", KeySize, len(hostKey))
	}
	if purpose == "" || requestID == "" || hostID == "" {
		return nil, errors.New("purpose, request_id, and host_id are required")
	}
	salt := make([]byte, KeySize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate envelope salt: %w", err)
	}
	subkey, err := hkdf.Key(sha256.New, hostKey, salt, string(sealedInfoBytes(purpose, requestID, hostID)), KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive sealed payload key: %w", err)
	}
	aead, err := newAESGCM(subkey)
	if err != nil {
		return nil, err
	}
	// Fresh per-seal salt makes subkey single-use, so fixed nonce 0 is never reused under the same key.
	ct := aead.Seal(nil, counterNonce(0), plaintext, sealedAAD(purpose, requestID, hostID, salt))
	return &pb.SealedEnvelope{
		Version:    protocol.EnvelopeVersionV1,
		Salt:       salt,
		Ciphertext: ct,
	}, nil
}

// OpenStandalone validates and decrypts a standalone SealedEnvelope.
func OpenStandalone(hostKey []byte, purpose, requestID, hostID string, env *pb.SealedEnvelope) ([]byte, error) {
	if len(hostKey) != KeySize {
		return nil, fmt.Errorf("host key must be %d bytes, got %d", KeySize, len(hostKey))
	}
	if purpose == "" || requestID == "" || hostID == "" {
		return nil, errors.New("purpose, request_id, and host_id are required")
	}
	info := string(sealedInfoBytes(purpose, requestID, hostID))
	var aad []byte
	if purpose == PurposeRequestPayload && env != nil && env.Salt == nil {
		if err := protocol.ValidateRequestEnvelope(env); err != nil {
			return nil, err
		}
		info = "agent-access/v1/request-payload/" + requestID
		aad = appendLenPrefixed([]byte("agent-access/v1/request-payload|"), []byte(requestID))
		aad = appendLenPrefixed(aad, []byte(hostID))
	} else {
		if err := protocol.ValidateSealedEnvelope(env); err != nil {
			return nil, err
		}
		aad = sealedAAD(purpose, requestID, hostID, env.Salt)
	}
	subkey, err := hkdf.Key(sha256.New, hostKey, env.Salt, info, KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive sealed payload key: %w", err)
	}
	aead, err := newAESGCM(subkey)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, counterNonce(0), env.Ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", purpose, err)
	}
	return plaintext, nil
}

// SealRequestPayload validates and encrypts a RequestPayload into a SealedEnvelope.
func SealRequestPayload(hostKey []byte, requestID, hostID string, payload *pb.RequestPayload) (*pb.SealedEnvelope, error) {
	if err := protocol.ValidateRequestPayload(payload); err != nil {
		return nil, fmt.Errorf("invalid request payload: %w", err)
	}
	plaintext, err := proto.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request payload: %w", err)
	}
	return SealStandalone(hostKey, PurposeRequestPayload, requestID, hostID, plaintext)
}

// OpenRequestPayload decrypts and strictly validates a RequestPayload envelope.
func OpenRequestPayload(hostKey []byte, requestID, hostID string, env *pb.SealedEnvelope) (*pb.RequestPayload, error) {
	plaintext, err := OpenStandalone(hostKey, PurposeRequestPayload, requestID, hostID, env)
	if err != nil {
		return nil, err
	}
	var payload pb.RequestPayload
	if err := protocol.UnmarshalStrict(plaintext, &payload, protocol.ValidateRequestPayload); err != nil {
		return nil, fmt.Errorf("decode request payload: %w", err)
	}
	return &payload, nil
}

// SealDenyReason validates and encrypts a DenyReasonPayload into a SealedEnvelope.
func SealDenyReason(hostKey []byte, requestID, hostID string, payload *pb.DenyReasonPayload) (*pb.SealedEnvelope, error) {
	if err := protocol.ValidateDenyReasonPayload(payload); err != nil {
		return nil, fmt.Errorf("invalid deny reason payload: %w", err)
	}
	plaintext, err := proto.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal deny reason payload: %w", err)
	}
	return SealStandalone(hostKey, PurposeDenyReason, requestID, hostID, plaintext)
}

// OpenDenyReason decrypts and strictly validates a DenyReasonPayload envelope.
func OpenDenyReason(hostKey []byte, requestID, hostID string, env *pb.SealedEnvelope) (*pb.DenyReasonPayload, error) {
	plaintext, err := OpenStandalone(hostKey, PurposeDenyReason, requestID, hostID, env)
	if err != nil {
		return nil, err
	}
	var payload pb.DenyReasonPayload
	if err := protocol.UnmarshalStrict(plaintext, &payload, protocol.ValidateDenyReasonPayload); err != nil {
		return nil, fmt.Errorf("decode deny reason payload: %w", err)
	}
	return &payload, nil
}

func directionLabel(dir pb.FrameDirection) (string, error) {
	switch dir {
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP:
		return "host_to_app", nil
	case pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
		return "app_to_host", nil
	default:
		return "", fmt.Errorf("invalid frame direction %v", dir)
	}
}

func frameAAD(requestID string, attempt uint32, dirLabel string, seq uint64, outcome pb.CommandOutcome, hostNonce, appNonce []byte) []byte {
	out := []byte("agent-access/v1/frame|")
	out = appendLenPrefixed(out, []byte(requestID))
	var meta [4 + 8]byte
	binary.BigEndian.PutUint32(meta[0:4], attempt)
	binary.BigEndian.PutUint64(meta[4:12], seq)
	out = append(out, meta[:]...)
	out = appendLenPrefixed(out, []byte(dirLabel))
	var outcomeBuf [4]byte
	binary.BigEndian.PutUint32(outcomeBuf[:], uint32(outcome))
	out = append(out, outcomeBuf[:]...)
	out = appendLenPrefixed(out, hostNonce)
	out = appendLenPrefixed(out, appNonce)
	return out
}

func validateFrameOutcome(frame *pb.SessionFrame, outcome pb.CommandOutcome) error {
	if ce, ok := frame.Payload.(*pb.SessionFrame_CommandExited); ok {
		want := pb.CommandOutcome_COMMAND_OUTCOME_FAILED
		if ce.CommandExited != nil && ce.CommandExited.ExitCode == 0 {
			want = pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED
		}
		if outcome != want {
			return fmt.Errorf("terminal_outcome %v does not match CommandExited exit_code %d (want %v)", outcome, ce.CommandExited.GetExitCode(), want)
		}
		return nil
	}
	if outcome != pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED {
		return fmt.Errorf("terminal_outcome must be UNSPECIFIED for %T, got %v", frame.Payload, outcome)
	}
	return nil
}

// SessionCipher encrypts and decrypts live session frames for one (requestID, attempt)
// using distinct per-direction HKDF subkeys bound to hostNonce/appNonce,
// monotonic counter nonces, and full AAD.
type SessionCipher struct {
	requestID string
	attempt   uint32
	sendDir   pb.FrameDirection
	recvDir   pb.FrameDirection
	sendLabel string
	recvLabel string
	hostNonce []byte
	appNonce  []byte
	sendAEAD  cipher.AEAD
	recvAEAD  cipher.AEAD

	sendMu  sync.Mutex
	sendSeq uint64

	recvMu  sync.Mutex
	recvSeq uint64
}

// NewSessionCipher creates a SessionCipher for either the host or app side of
// a single attempt, bound to 32-byte hostNonce and appNonce.
func NewSessionCipher(hostKey []byte, requestID string, attempt uint32, sendDir pb.FrameDirection, hostNonce, appNonce []byte) (*SessionCipher, error) {
	if len(hostKey) != KeySize {
		return nil, fmt.Errorf("host key must be %d bytes, got %d", KeySize, len(hostKey))
	}
	if requestID == "" {
		return nil, errors.New("request_id is required")
	}
	if attempt == 0 {
		return nil, errors.New("attempt must be >= 1")
	}
	if len(hostNonce) != KeySize {
		return nil, fmt.Errorf("host_nonce must be %d bytes, got %d", KeySize, len(hostNonce))
	}
	if len(appNonce) != KeySize {
		return nil, fmt.Errorf("app_nonce must be %d bytes, got %d", KeySize, len(appNonce))
	}
	var recvDir pb.FrameDirection
	switch sendDir {
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP:
		recvDir = pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST
	case pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
		recvDir = pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP
	default:
		return nil, fmt.Errorf("invalid send direction %v", sendDir)
	}
	sendLabel, _ := directionLabel(sendDir)
	recvLabel, _ := directionLabel(recvDir)

	sendKey, err := hkdf.Key(sha256.New, hostKey, nil, fmt.Sprintf("agent-access/v1/session/%s/%d/%s/%x/%x", requestID, attempt, sendLabel, hostNonce, appNonce), KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive send key: %w", err)
	}
	recvKey, err := hkdf.Key(sha256.New, hostKey, nil, fmt.Sprintf("agent-access/v1/session/%s/%d/%s/%x/%x", requestID, attempt, recvLabel, hostNonce, appNonce), KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive recv key: %w", err)
	}
	sendAEAD, err := newAESGCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newAESGCM(recvKey)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{
		requestID: requestID,
		attempt:   attempt,
		sendDir:   sendDir,
		recvDir:   recvDir,
		sendLabel: sendLabel,
		recvLabel: recvLabel,
		hostNonce: append([]byte(nil), hostNonce...),
		appNonce:  append([]byte(nil), appNonce...),
		sendAEAD:  sendAEAD,
		recvAEAD:  recvAEAD,
	}, nil
}

// Seal validates and encrypts a SessionFrame into a WireFrame with the next
// monotonic counter nonce.
func (c *SessionCipher) Seal(frame *pb.SessionFrame, outcome pb.CommandOutcome) (*pb.WireFrame, error) {
	if err := protocol.ValidateSessionFrame(frame, c.sendDir); err != nil {
		return nil, fmt.Errorf("invalid outbound session frame: %w", err)
	}
	if sc, ok := frame.Payload.(*pb.SessionFrame_StartCommand); ok {
		if sc.StartCommand == nil || !hmac.Equal(sc.StartCommand.HostNonce, c.hostNonce) || !hmac.Equal(sc.StartCommand.AppNonce, c.appNonce) {
			return nil, errors.New("start_command session nonces do not match session cipher")
		}
	}
	if err := validateFrameOutcome(frame, outcome); err != nil {
		return nil, err
	}
	plaintext, err := proto.Marshal(frame)
	if err != nil {
		return nil, fmt.Errorf("marshal session frame: %w", err)
	}

	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.sendSeq == math.MaxUint64 {
		return nil, errors.New("session frame sequence counter exhausted")
	}
	seq := c.sendSeq + 1
	aad := frameAAD(c.requestID, c.attempt, c.sendLabel, seq, outcome, c.hostNonce, c.appNonce)
	ct := c.sendAEAD.Seal(nil, counterNonce(seq), plaintext, aad)
	c.sendSeq = seq

	return &pb.WireFrame{
		RequestId: c.requestID,
		Attempt:   c.attempt,
		Direction: c.sendDir,
		Envelope: &pb.EncryptedEnvelope{
			Version:    protocol.EnvelopeVersionV1,
			Seq:        seq,
			Ciphertext: ct,
		},
		TerminalOutcome: outcome,
		HostNonce:       append([]byte(nil), c.hostNonce...),
		AppNonce:        append([]byte(nil), c.appNonce...),
	}, nil
}

// Open verifies routing metadata, session nonces, monotonic sequence order,
// AAD, and decrypts an inbound WireFrame into a strictly validated SessionFrame.
func (c *SessionCipher) Open(wf *pb.WireFrame) (*pb.SessionFrame, error) {
	if err := protocol.ValidateWireFrame(wf); err != nil {
		return nil, err
	}
	if wf.RequestId != c.requestID {
		return nil, fmt.Errorf("wire frame request_id mismatch: got %q, want %q", wf.RequestId, c.requestID)
	}
	if wf.Attempt != c.attempt {
		return nil, fmt.Errorf("wire frame attempt mismatch: got %d, want %d", wf.Attempt, c.attempt)
	}
	if wf.Direction != c.recvDir {
		return nil, fmt.Errorf("wire frame direction mismatch: got %v, want %v", wf.Direction, c.recvDir)
	}
	if !hmac.Equal(wf.HostNonce, c.hostNonce) {
		return nil, errors.New("wire frame host_nonce mismatch")
	}
	if !hmac.Equal(wf.AppNonce, c.appNonce) {
		return nil, errors.New("wire frame app_nonce mismatch")
	}

	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	expectedSeq := c.recvSeq + 1
	if wf.Envelope.Seq != expectedSeq {
		return nil, fmt.Errorf("wire frame sequence mismatch: got %d, expected %d", wf.Envelope.Seq, expectedSeq)
	}
	aad := frameAAD(c.requestID, c.attempt, c.recvLabel, expectedSeq, wf.TerminalOutcome, c.hostNonce, c.appNonce)
	plaintext, err := c.recvAEAD.Open(nil, counterNonce(expectedSeq), wf.Envelope.Ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt session frame seq %d: %w", expectedSeq, err)
	}
	var frame pb.SessionFrame
	if err := protocol.UnmarshalStrict(plaintext, &frame, func(f *pb.SessionFrame) error {
		if err := protocol.ValidateSessionFrame(f, c.recvDir); err != nil {
			return err
		}
		if sc, ok := f.Payload.(*pb.SessionFrame_StartCommand); ok {
			if sc.StartCommand == nil || !hmac.Equal(sc.StartCommand.HostNonce, c.hostNonce) || !hmac.Equal(sc.StartCommand.AppNonce, c.appNonce) {
				return errors.New("start_command session nonces do not match session cipher")
			}
		}
		return validateFrameOutcome(f, wf.TerminalOutcome)
	}); err != nil {
		return nil, fmt.Errorf("decode session frame seq %d: %w", expectedSeq, err)
	}
	c.recvSeq = expectedSeq
	return &frame, nil
}
