package e2ee

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

const (
	crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	pairingCodeChars  = 20 // 20 * 5 bits = 100 bits of entropy.
	pairingURIScheme  = "agent-access"
)

// PairingHostSession holds the host's ephemeral pairing state until approval completes.
type PairingHostSession struct {
	Code       string // Formatted XXXX-XXXX-XXXX-XXXX-XXXX
	QRURI      string // agent-access://pair?code=...
	LookupID   string
	HostName   string
	PubMAC     []byte
	PrivateKey *ecdh.PrivateKey
	PublicKey  []byte
}

// GeneratePairingCode generates a 20-character Crockford Base32 code (100 bits
// of entropy) formatted as XXXX-XXXX-XXXX-XXXX-XXXX.
func GeneratePairingCode() (string, error) {
	// 13 random bytes = 104 bits; use 20 * 5 = 100 bits uniformly.
	var raw [13]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate pairing code: %w", err)
	}
	var sb strings.Builder
	sb.Grow(pairingCodeChars)
	bitPos := 0
	for i := 0; i < pairingCodeChars; i++ {
		byteIdx := bitPos / 8
		bitOff := bitPos % 8
		val := uint16(raw[byteIdx])<<8 | uint16(raw[byteIdx+1])
		idx := (val >> (16 - 5 - bitOff)) & 0x1F
		sb.WriteByte(crockfordAlphabet[idx])
		bitPos += 5
	}
	return FormatPairingCode(sb.String()), nil
}

// FormatPairingCode formats a canonical 20-char code into 4-char hyphen groups.
func FormatPairingCode(canonical string) string {
	var groups [5]string
	for i := 0; i < 5; i++ {
		groups[i] = canonical[i*4 : (i+1)*4]
	}
	return strings.Join(groups[:], "-")
}

// ParsePairingCode accepts either a formatted/unformatted 20-char Crockford
// Base32 code or an agent-access://pair?code=... QR URI and returns the
// canonical uppercase 20-char string.
func ParsePairingCode(input string) (string, error) {
	s := strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToLower(s), pairingURIScheme+"://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("parse pairing uri: %w", err)
		}
		if !strings.EqualFold(u.Scheme, pairingURIScheme) || u.Host != "pair" {
			return "", errors.New("invalid pairing uri")
		}
		s = u.Query().Get("code")
	}

	var out strings.Builder
	out.Grow(pairingCodeChars)
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r':
			continue
		case r == 'I' || r == 'L':
			r = '1'
		case r == 'O':
			r = '0'
		}
		if !strings.ContainsRune(crockfordAlphabet, r) {
			return "", fmt.Errorf("invalid pairing code character %q", r)
		}
		out.WriteRune(r)
	}
	if out.Len() != pairingCodeChars {
		return "", fmt.Errorf("pairing code must contain %d characters, got %d", pairingCodeChars, out.Len())
	}
	return out.String(), nil
}

// PairingLookupID derives the 128-bit relay lookup ID from the pairing code
// without revealing the pairing code itself to the relay.
func PairingLookupID(code string) (string, error) {
	canonical, err := ParsePairingCode(code)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("agent-access/v1/pair-lookup|"))
	h.Write([]byte(canonical))
	sum := h.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}

func pairingAuthKey(canonicalCode string) ([]byte, error) {
	return hkdf.Key(sha256.New, []byte(canonicalCode), nil, "agent-access/v1/pair-auth", KeySize)
}

// ComputePairingPubMAC authenticates (lookupID, hostPub, hostName) under the
// pairing code so a malicious relay cannot substitute hostPub or spoof hostName.
func ComputePairingPubMAC(code, lookupID string, hostPub []byte, hostName string) ([]byte, error) {
	canonical, err := ParsePairingCode(code)
	if err != nil {
		return nil, err
	}
	if lookupID == "" || len(hostPub) != KeySize || hostName == "" {
		return nil, errors.New("lookup_id, 32-byte host_pub, and host_name are required")
	}
	authKey, err := pairingAuthKey(canonical)
	if err != nil {
		return nil, fmt.Errorf("derive pairing auth key: %w", err)
	}
	msg := []byte("agent-access/v1/pair-pub|")
	msg = appendLenPrefixed(msg, []byte(lookupID))
	msg = appendLenPrefixed(msg, hostPub)
	msg = appendLenPrefixed(msg, []byte(hostName))

	mac := hmac.New(sha256.New, authKey)
	mac.Write(msg)
	return mac.Sum(nil), nil
}

// VerifyPairingPubMAC verifies the host's ephemeral public key MAC against the
// pairing code entered or scanned on the Apple app.
func VerifyPairingPubMAC(code, lookupID string, hostPub []byte, hostName string, mac []byte) error {
	if len(mac) != KeySize {
		return errors.New("invalid pairing pub_mac length")
	}
	expected, err := ComputePairingPubMAC(code, lookupID, hostPub, hostName)
	if err != nil {
		return err
	}
	if !hmac.Equal(expected, mac) {
		return errors.New("pairing public key authentication failed (possible MITM or wrong code)")
	}
	return nil
}

func pairingConfirmKey(code string) ([]byte, error) {
	canonical, err := ParsePairingCode(code)
	if err != nil {
		return nil, err
	}
	authKey, err := pairingAuthKey(canonical)
	if err != nil {
		return nil, fmt.Errorf("derive pairing auth key: %w", err)
	}
	return hkdf.Key(sha256.New, authKey, nil, "agent-access/v1/pair-confirm", KeySize)
}

func pairingHPKEInfo(lookupID string, pairConfirm []byte) []byte {
	return []byte("agent-access/v1/pair-hpke|" + lookupID + "|" + hex.EncodeToString(pairConfirm))
}

func pairingHPKEAAD(lookupID, hostID string, pubMAC []byte) []byte {
	out := []byte("agent-access/v1/pair-aad|")
	out = appendLenPrefixed(out, []byte(lookupID))
	out = appendLenPrefixed(out, []byte(hostID))
	out = appendLenPrefixed(out, pubMAC)
	return out
}

// StartHostPairing creates an ephemeral X25519 keypair, pairing code, QR URI,
// lookup ID, and authenticating MAC for `agent-access init`.
func StartHostPairing(hostName string) (*PairingHostSession, error) {
	if strings.TrimSpace(hostName) == "" {
		return nil, errors.New("host_name is required")
	}
	code, err := GeneratePairingCode()
	if err != nil {
		return nil, err
	}
	lookupID, err := PairingLookupID(code)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral x25519 key: %w", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	pubMAC, err := ComputePairingPubMAC(code, lookupID, pubBytes, hostName)
	if err != nil {
		return nil, err
	}
	return &PairingHostSession{
		Code:       code,
		QRURI:      fmt.Sprintf("%s://pair?code=%s", pairingURIScheme, code),
		LookupID:   lookupID,
		HostName:   hostName,
		PubMAC:     pubMAC,
		PrivateKey: priv,
		PublicKey:  pubBytes,
	}, nil
}

// SealPairingSecret verifies the host's pub_mac against the pairing code and
// seals PairingSecretPayload to hostPub using RFC 9180 HPKE Base mode
// (DHKEM(X25519), HKDF-SHA256, AES-256-GCM).
func SealPairingSecret(code string, view *pb.PairingSessionView, secret *pb.PairingSecretPayload) (enc []byte, ciphertext []byte, err error) {
	if view == nil {
		return nil, nil, errors.New("pairing session view is required")
	}
	expectedLookup, err := PairingLookupID(code)
	if err != nil {
		return nil, nil, err
	}
	if view.LookupId != expectedLookup {
		return nil, nil, errors.New("pairing lookup_id does not match code")
	}
	if err := VerifyPairingPubMAC(code, view.LookupId, view.HostEphemeralPub, view.HostName, view.PubMac); err != nil {
		return nil, nil, err
	}
	if err := protocol.ValidatePairingSecretPayload(secret); err != nil {
		return nil, nil, fmt.Errorf("invalid pairing secret payload: %w", err)
	}
	plaintext, err := proto.Marshal(secret)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal pairing secret: %w", err)
	}

	pairConfirm, err := pairingConfirmKey(code)
	if err != nil {
		return nil, nil, err
	}
	ecdhPub, err := ecdh.X25519().NewPublicKey(view.HostEphemeralPub)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid host ephemeral x25519 pubkey: %w", err)
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(ecdhPub)
	if err != nil {
		return nil, nil, fmt.Errorf("wrap hpke pubkey: %w", err)
	}
	enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(), hpke.AES256GCM(), pairingHPKEInfo(view.LookupId, pairConfirm))
	if err != nil {
		return nil, nil, fmt.Errorf("init hpke sender: %w", err)
	}
	ct, err := sender.Seal(pairingHPKEAAD(view.LookupId, secret.HostId, view.PubMac), plaintext)
	if err != nil {
		return nil, nil, fmt.Errorf("hpke seal: %w", err)
	}
	return enc, ct, nil
}

// OpenPairingSecret decrypts the HPKE-sealed PairingSecretPayload on the host
// and validates its contents and host_id binding.
func (s *PairingHostSession) OpenPairingSecret(hostID string, enc, ciphertext []byte) (*pb.PairingSecretPayload, error) {
	if s == nil || s.PrivateKey == nil || s.Code == "" {
		return nil, errors.New("invalid host pairing session")
	}
	if hostID == "" {
		return nil, errors.New("host_id is required")
	}
	pairConfirm, err := pairingConfirmKey(s.Code)
	if err != nil {
		return nil, err
	}
	hpkePriv, err := hpke.NewDHKEMPrivateKey(s.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("wrap hpke privkey: %w", err)
	}
	recipient, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), pairingHPKEInfo(s.LookupID, pairConfirm))
	if err != nil {
		return nil, fmt.Errorf("init hpke recipient: %w", err)
	}
	plaintext, err := recipient.Open(pairingHPKEAAD(s.LookupID, hostID, s.PubMAC), ciphertext)
	if err != nil {
		return nil, fmt.Errorf("hpke open pairing secret: %w", err)
	}
	var payload pb.PairingSecretPayload
	if err := protocol.UnmarshalStrict(plaintext, &payload, protocol.ValidatePairingSecretPayload); err != nil {
		return nil, fmt.Errorf("decode pairing secret: %w", err)
	}
	if payload.HostId != hostID {
		return nil, fmt.Errorf("pairing host_id mismatch: payload=%q, outer=%q", payload.HostId, hostID)
	}
	return &payload, nil
}
