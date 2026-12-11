//go:build darwin

package e2ee

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// TestGoSwiftCryptoKitInterop proves on macOS that Go 1.26 crypto/hpke +
// crypto/hkdf + AES-256-GCM + shared AgentAccessProtocol strict Protobuf
// validation match Apple CryptoKit and SwiftProtobuf byte-for-byte.
func TestGoSwiftCryptoKitInterop(t *testing.T) {
	if _, err := exec.LookPath("swift"); err != nil {
		t.Skip("swift not available on PATH")
	}

	protocolDir, err := filepath.Abs(filepath.Join("..", "..", "protocol"))
	if err != nil {
		t.Fatalf("resolve protocol dir: %v", err)
	}

	// 1. Go host starts pairing; Swift CryptoKit verifies pub_mac and seals via HPKE; Go opens.
	hostSession, err := StartHostPairing("swift-interop-host")
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}
	canonicalCode, _ := ParsePairingCode(hostSession.Code)
	acctKey, _ := GenerateAccountKey()
	hostID := "host-swift-1"
	expectedHostKey, _ := DeriveHostKey(acctKey, hostID)
	expectedKeyID, _ := AccountKeyID(acctKey)

	// 1b. Go seals a second pairing secret via HPKE; Swift CryptoKit opens it.
	hostSession2, err := StartHostPairing("swift-hpke-open-host")
	if err != nil {
		t.Fatalf("StartHostPairing 2: %v", err)
	}
	canonicalCode2, _ := ParsePairingCode(hostSession2.Code)
	secret2 := &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   expectedHostKey,
		HostToken: "tok-go-to-swift",
		UserId:    "user-swift",
	}
	secret2Bytes, err := proto.Marshal(secret2)
	if err != nil {
		t.Fatalf("marshal secret2: %v", err)
	}
	enc2, ct2, err := SealPairingSecret(hostSession2.Code, &pb.PairingSessionView{
		LookupId:         hostSession2.LookupID,
		HostEphemeralPub: hostSession2.PublicKey,
		PubMac:           hostSession2.PubMAC,
		HostName:         hostSession2.HostName,
		ExpiresAt:        9999999999,
	}, secret2)
	if err != nil {
		t.Fatalf("SealPairingSecret: %v", err)
	}

	// 2. Seal a RequestPayload in Go and decrypt + strictly decode in Swift.
	const reqID = "req-swift-1"
	reqPayload := &pb.RequestPayload{
		Command:   []string{"gh", "auth", "login"},
		Reason:    "Swift interop check",
		Project:   &pb.Project{Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: "agent-access"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "swift-interop-host",
	}
	reqPlain, err := proto.Marshal(reqPayload)
	if err != nil {
		t.Fatalf("marshal reqPayload: %v", err)
	}
	reqEnv, err := SealRequestPayload(expectedHostKey, reqID, hostID, reqPayload)
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}

	// 3. Bidirectional live SessionCipher frames (attempt = 2, seq = 1..2) bound to hostNonce + appNonce.
	const attempt uint32 = 2
	hostNonce := make([]byte, KeySize)
	appNonce := make([]byte, KeySize)
	if _, err := rand.Read(hostNonce); err != nil {
		t.Fatalf("rand hostNonce: %v", err)
	}
	if _, err := rand.Read(appNonce); err != nil {
		t.Fatalf("rand appNonce: %v", err)
	}

	hostCipher, err := NewSessionCipher(expectedHostKey, reqID, attempt, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher: %v", err)
	}

	// Go -> Swift (HOST_TO_APP)
	hostFrame1 := &pb.SessionFrame{
		Payload: &pb.SessionFrame_TerminalOutput{
			TerminalOutput: &pb.TerminalOutput{Data: []byte("Open auth URL\r\n")},
		},
	}
	hostFrame2 := &pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{
			CommandExited: &pb.CommandExited{ExitCode: 0},
		},
	}
	hostPlain1, err := proto.Marshal(hostFrame1)
	if err != nil {
		t.Fatalf("marshal hostFrame1: %v", err)
	}
	hostPlain2, err := proto.Marshal(hostFrame2)
	if err != nil {
		t.Fatalf("marshal hostFrame2: %v", err)
	}
	wfHost1, err := hostCipher.Seal(hostFrame1, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("hostCipher.Seal 1: %v", err)
	}
	wfHost2, err := hostCipher.Seal(hostFrame2, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED)
	if err != nil {
		t.Fatalf("hostCipher.Seal 2: %v", err)
	}

	// Swift -> Go (APP_TO_HOST)
	appFrame1 := &pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{
			StartCommand: &pb.StartCommand{
				Cols:      120,
				Rows:      40,
				HostNonce: hostNonce,
				AppNonce:  appNonce,
			},
		},
	}
	appFrame2 := &pb.SessionFrame{
		Payload: &pb.SessionFrame_StdinInput{
			StdinInput: &pb.StdinInput{Data: []byte("otp-998877\n")},
		},
	}
	appPlain1, err := proto.Marshal(appFrame1)
	if err != nil {
		t.Fatalf("marshal appFrame1: %v", err)
	}
	appPlain2, err := proto.Marshal(appFrame2)
	if err != nil {
		t.Fatalf("marshal appFrame2: %v", err)
	}

	secret := &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   expectedHostKey,
		HostToken: "tok-swift-interop",
		UserId:    "user-swift",
	}
	secretBytes, err := proto.Marshal(secret)
	if err != nil {
		t.Fatalf("marshal secret: %v", err)
	}

	// 4. Construct shared negative wire fixtures and assert BOTH Go and Swift reject every one.
	var unkField []byte
	unkField = protowire.AppendTag(unkField, 99, protowire.BytesType)
	unkField = protowire.AppendString(unkField, "unexpected-field")

	mustMarshal := func(m proto.Message) []byte {
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		return b
	}

	badReqUnknown := append(append([]byte{}, reqPlain...), unkField...)

	reqNested := proto.Clone(reqPayload).(*pb.RequestPayload)
	reqNested.Project.ProtoReflect().SetUnknown(unkField)
	badReqNestedUnknown := mustMarshal(reqNested)

	reqMissingProj := proto.Clone(reqPayload).(*pb.RequestPayload)
	reqMissingProj.Project = nil
	badReqMissingProject := mustMarshal(reqMissingProj)

	// Unicode scalar vs grapheme cluster parity: "e\u0301" has 1 grapheme, 2 Unicode scalars.
	req500Graphemes := proto.Clone(reqPayload).(*pb.RequestPayload)
	req500Graphemes.Reason = strings.Repeat("e\u0301", 500)
	badReqReason500Graphemes := mustMarshal(req500Graphemes)

	req251Graphemes := proto.Clone(reqPayload).(*pb.RequestPayload)
	req251Graphemes.Reason = strings.Repeat("e\u0301", 251)
	badReqReason251Graphemes := mustMarshal(req251Graphemes)

	req61AccountGraphemes := proto.Clone(reqPayload).(*pb.RequestPayload)
	acc61 := strings.Repeat("e\u0301", 61)
	req61AccountGraphemes.Account = &acc61
	badReqAccount61Graphemes := mustMarshal(req61AccountGraphemes)

	// Split singular Project field across two tag=3 entries with conflicting oneof arms.
	reqBaseNoProj := proto.Clone(reqPayload).(*pb.RequestPayload)
	reqBaseNoProj.Project = nil
	projArm1 := mustMarshal(&pb.Project{Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: "repo"}}})
	projArm2 := mustMarshal(&pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}})
	badReqConflictingProjectOneof := mustMarshal(reqBaseNoProj)
	badReqConflictingProjectOneof = protowire.AppendTag(badReqConflictingProjectOneof, 3, protowire.BytesType)
	badReqConflictingProjectOneof = protowire.AppendBytes(badReqConflictingProjectOneof, projArm1)
	badReqConflictingProjectOneof = protowire.AppendTag(badReqConflictingProjectOneof, 3, protowire.BytesType)
	badReqConflictingProjectOneof = protowire.AppendBytes(badReqConflictingProjectOneof, projArm2)

	// SessionFrame negative fixtures
	badFrameUnknown := append(append([]byte{}, hostPlain1...), unkField...)
	badFrameEmpty := mustMarshal(&pb.SessionFrame{})
	badFrameConflictingOneof := append(append([]byte{}, appPlain1...), appPlain2...)
	badFrameDuplicateOneof := append(append([]byte{}, appPlain2...), appPlain2...)

	badFrameStartBadHostNonce := mustMarshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{
			StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: []byte{1, 2, 3}, AppNonce: appNonce},
		},
	})
	badFrameStartBadAppNonce := mustMarshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{
			StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: []byte{1, 2, 3}},
		},
	})
	badFrameResizeOverflow := mustMarshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_TerminalResize{
			TerminalResize: &pb.TerminalResize{Cols: 65536, Rows: 24},
		},
	})
	badFrameLoopbackZeroStatus := mustMarshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_LoopbackHttpResponse{
			LoopbackHttpResponse: &pb.LoopbackHTTPResponse{CorrelationId: "corr-1", StatusCode: 0},
		},
	})

	// WireFrame negative fixtures
	badWireUnknownDir := mustMarshal(&pb.WireFrame{
		RequestId: reqID,
		Attempt:   attempt,
		Direction: pb.FrameDirection(99),
		Envelope:  wfHost1.Envelope,
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	})
	badWireUnknownOutcome := mustMarshal(&pb.WireFrame{
		RequestId:       reqID,
		Attempt:         attempt,
		Direction:       pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope:        wfHost2.Envelope,
		TerminalOutcome: pb.CommandOutcome(99),
		HostNonce:       hostNonce,
		AppNonce:        appNonce,
	})
	badWireBadHostNonce := mustMarshal(&pb.WireFrame{
		RequestId: reqID,
		Attempt:   attempt,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  wfHost1.Envelope,
		HostNonce: []byte{1},
		AppNonce:  appNonce,
	})
	badWireBadAppNonce := mustMarshal(&pb.WireFrame{
		RequestId: reqID,
		Attempt:   attempt,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  wfHost1.Envelope,
		HostNonce: hostNonce,
		AppNonce:  []byte{1},
	})

	// Verify Go rejects every single shared negative wire fixture before running Swift!
	for _, tc := range []struct {
		name string
		raw  []byte
		fn   func([]byte) error
	}{
		{"bad_req_unknown", badReqUnknown, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_req_nested_unknown", badReqNestedUnknown, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_req_missing_project", badReqMissingProject, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_req_reason_500_graphemes", badReqReason500Graphemes, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_req_reason_251_graphemes", badReqReason251Graphemes, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_req_account_61_graphemes", badReqAccount61Graphemes, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_req_conflicting_project_oneof", badReqConflictingProjectOneof, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"bad_frame_unknown", badFrameUnknown, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP)
			})
		}},
		{"bad_frame_empty", badFrameEmpty, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP)
			})
		}},
		{"bad_frame_conflicting_oneof", badFrameConflictingOneof, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"bad_frame_duplicate_oneof", badFrameDuplicateOneof, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"bad_frame_start_bad_host_nonce", badFrameStartBadHostNonce, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"bad_frame_start_bad_app_nonce", badFrameStartBadAppNonce, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"bad_frame_resize_overflow", badFrameResizeOverflow, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"bad_frame_loopback_zero_status", badFrameLoopbackZeroStatus, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP)
			})
		}},
		{"bad_wire_unknown_dir", badWireUnknownDir, func(b []byte) error {
			var m pb.WireFrame
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateWireFrame)
		}},
		{"bad_wire_unknown_outcome", badWireUnknownOutcome, func(b []byte) error {
			var m pb.WireFrame
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateWireFrame)
		}},
		{"bad_wire_bad_host_nonce", badWireBadHostNonce, func(b []byte) error {
			var m pb.WireFrame
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateWireFrame)
		}},
		{"bad_wire_bad_app_nonce", badWireBadAppNonce, func(b []byte) error {
			var m pb.WireFrame
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateWireFrame)
		}},
	} {
		if err := tc.fn(tc.raw); err == nil {
			t.Fatalf("Go unexpectedly accepted negative fixture %s", tc.name)
		}
	}

	tmpDir := t.TempDir()
	pkgDir := filepath.Join(tmpDir, "SwiftInteropPkg")
	srcDir := filepath.Join(pkgDir, "Sources", "SwiftInterop")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir SwiftInterop: %v", err)
	}

	packageSwift := `// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SwiftInteropPkg",
    platforms: [.macOS(.v15)],
    dependencies: [
        .package(path: "` + protocolDir + `"),
    ],
    targets: [
        .executableTarget(
            name: "SwiftInterop",
            dependencies: [
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
    ]
)
`
	if err := os.WriteFile(filepath.Join(pkgDir, "Package.swift"), []byte(packageSwift), 0o644); err != nil {
		t.Fatalf("write Package.swift: %v", err)
	}

	mainSwift := `
import AgentAccessProtocol
import CryptoKit
import Foundation

struct InteropError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

func hexToData(_ hex: String) -> Data {
    var data = Data()
    var i = hex.startIndex
    while i < hex.endIndex {
        let next = hex.index(i, offsetBy: 2)
        data.append(UInt8(hex[i..<next], radix: 16)!)
        i = next
    }
    return data
}

func dataToHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func appendLenPrefixed(_ dst: inout Data, _ part: Data) {
    var len = UInt32(part.count).bigEndian
    withUnsafeBytes(of: &len) { dst.append(contentsOf: $0) }
    dst.append(part)
}

func counterNonce(_ seq: UInt64) throws -> AES.GCM.Nonce {
    var raw = Data(repeating: 0, count: 4)
    var be = seq.bigEndian
    withUnsafeBytes(of: &be) { raw.append(contentsOf: $0) }
    return try AES.GCM.Nonce(data: raw)
}

func derivePairConfirm(canonicalCode: String) -> Data {
    let authKey = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: Data(canonicalCode.utf8)),
        salt: Data(),
        info: Data("agent-access/v1/pair-auth".utf8),
        outputByteCount: 32
    )
    let confirmKey = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: authKey,
        salt: Data(),
        info: Data("agent-access/v1/pair-confirm".utf8),
        outputByteCount: 32
    )
    return confirmKey.withUnsafeBytes { Data($0) }
}

func pairingHPKEInfo(lookupID: String, pairConfirm: Data) -> Data {
    Data(("agent-access/v1/pair-hpke|" + lookupID + "|" + dataToHex(pairConfirm)).utf8)
}

func frameAAD(
    requestID: String,
    attempt: UInt32,
    dirLabel: String,
    seq: UInt64,
    outcome: UInt32,
    hostNonce: Data,
    appNonce: Data
) -> Data {
    var out = Data("agent-access/v1/frame|".utf8)
    appendLenPrefixed(&out, Data(requestID.utf8))
    var attemptBE = attempt.bigEndian
    withUnsafeBytes(of: &attemptBE) { out.append(contentsOf: $0) }
    var seqBE = seq.bigEndian
    withUnsafeBytes(of: &seqBE) { out.append(contentsOf: $0) }
    appendLenPrefixed(&out, Data(dirLabel.utf8))
    var outcomeBE = outcome.bigEndian
    withUnsafeBytes(of: &outcomeBE) { out.append(contentsOf: $0) }
    appendLenPrefixed(&out, hostNonce)
    appendLenPrefixed(&out, appNonce)
    return out
}

func openGCM(_ combined: Data, key: SymmetricKey, seq: UInt64, aad: Data) throws -> Data {
    let nonce = try counterNonce(seq)
    let tagIdx = combined.count - 16
    let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: combined[..<tagIdx], tag: combined[tagIdx...])
    return try AES.GCM.open(sealedBox, using: key, authenticating: aad)
}

func sealGCM(_ plaintext: Data, key: SymmetricKey, seq: UInt64, aad: Data) throws -> Data {
    let nonce = try counterNonce(seq)
    let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
    return box.ciphertext + box.tag
}

func assertRejected(_ name: String, _ block: () throws -> Void) throws {
    do {
        try block()
    } catch {
        return
    }
    throw InteropError("Swift unexpectedly accepted negative fixture \(name)")
}

let inputPath = CommandLine.arguments[1]
let inputData = try Data(contentsOf: URL(fileURLWithPath: inputPath))
let input = try JSONSerialization.jsonObject(with: inputData) as! [String: String]

let canonicalCode = input["canonical_code"]!
let lookupID = input["lookup_id"]!
let hostPub = hexToData(input["host_pub"]!)
let hostName = input["host_name"]!
let expectedPubMAC = hexToData(input["expected_pub_mac"]!)
let acctKey = hexToData(input["acct_key"]!)
let hostID = input["host_id"]!
let reqID = input["req_id"]!
let reqCT = hexToData(input["req_ct"]!)
let secretPlaintext = hexToData(input["secret_plaintext"]!)
let attempt = UInt32(input["attempt"]!)!
let hostNonce = hexToData(input["host_nonce"]!)
let appNonce = hexToData(input["app_nonce"]!)
let hostCT1 = hexToData(input["host_ct_1"]!)
let hostCT2 = hexToData(input["host_ct_2"]!)
let appPlain1 = hexToData(input["app_plain_1"]!)
let appPlain2 = hexToData(input["app_plain_2"]!)
let canonicalCode2 = input["canonical_code_2"]!
let hostPriv2 = hexToData(input["host_priv_2"]!)
let lookupID2 = input["lookup_id_2"]!
let pubMAC2 = hexToData(input["pub_mac_2"]!)
let enc2 = hexToData(input["enc_2"]!)
let ct2 = hexToData(input["ct_2"]!)

// 1. Verify KeyID
var keyIDInput = Data("agent-access/v1/key-id|".utf8)
keyIDInput.append(acctKey)
let keyID = SHA256.hash(data: keyIDInput).map { String(format: "%02x", $0) }.joined()

// 2. Derive hostKey via HKDF-SHA256
let hostKeySym = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: SymmetricKey(data: acctKey),
    salt: Data(),
    info: Data(("agent-access/v1/host-key/" + hostID).utf8),
    outputByteCount: 32
)
let hostKeyData = hostKeySym.withUnsafeBytes { Data($0) }

// 3. Verify pairing pub_mac
let authKey = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: SymmetricKey(data: Data(canonicalCode.utf8)),
    salt: Data(),
    info: Data("agent-access/v1/pair-auth".utf8),
    outputByteCount: 32
)
var macMsg = Data("agent-access/v1/pair-pub|".utf8)
appendLenPrefixed(&macMsg, Data(lookupID.utf8))
appendLenPrefixed(&macMsg, hostPub)
appendLenPrefixed(&macMsg, Data(hostName.utf8))
let mac = Data(HMAC<SHA256>.authenticationCode(for: macMsg, using: authKey))
guard mac == expectedPubMAC else {
    throw InteropError("pub_mac mismatch")
}

// 4. HPKE Base seal using CryptoKit.HPKE with pairConfirm in info (Swift -> Go)
let pairConfirm = derivePairConfirm(canonicalCode: canonicalCode)
let recipientKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: hostPub)
let cs = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
var sender = try HPKE.Sender(
    recipientKey: recipientKey,
    ciphersuite: cs,
    info: pairingHPKEInfo(lookupID: lookupID, pairConfirm: pairConfirm)
)
var pairAAD = Data("agent-access/v1/pair-aad|".utf8)
appendLenPrefixed(&pairAAD, Data(lookupID.utf8))
appendLenPrefixed(&pairAAD, Data(hostID.utf8))
appendLenPrefixed(&pairAAD, expectedPubMAC)
let hpkeCT = try sender.seal(secretPlaintext, authenticating: pairAAD)
let hpkeEnc = sender.encapsulatedKey

// 4b. HPKE Base open using CryptoKit.HPKE with pairConfirm in info (Go -> Swift)
let pairConfirm2 = derivePairConfirm(canonicalCode: canonicalCode2)
let recipientPriv2 = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hostPriv2)
var recipient2 = try HPKE.Recipient(
    privateKey: recipientPriv2,
    ciphersuite: cs,
    info: pairingHPKEInfo(lookupID: lookupID2, pairConfirm: pairConfirm2),
    encapsulatedKey: enc2
)
var pairAAD2 = Data("agent-access/v1/pair-aad|".utf8)
appendLenPrefixed(&pairAAD2, Data(lookupID2.utf8))
appendLenPrefixed(&pairAAD2, Data(hostID.utf8))
appendLenPrefixed(&pairAAD2, pubMAC2)
let openedSecret2 = try recipient2.open(ct2, authenticating: pairAAD2)
_ = try StrictProtobuf.decode(
    Agentaccess_V1_PairingSecretPayload.self,
    from: openedSecret2,
    validate: validatePairingSecretPayload
)

// 5. Decrypt Go-sealed RequestPayload in Swift CryptoKit and decode strictly via AgentAccessProtocol
let reqKey = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: hostKeySym,
    salt: Data(),
    info: Data(("agent-access/v1/request-payload/" + reqID).utf8),
    outputByteCount: 32
)
var reqAAD = Data("agent-access/v1/request-payload|".utf8)
appendLenPrefixed(&reqAAD, Data(reqID.utf8))
appendLenPrefixed(&reqAAD, Data(hostID.utf8))
let openedReq = try openGCM(reqCT, key: reqKey, seq: 0, aad: reqAAD)
let decodedReq = try StrictProtobuf.decode(
    Agentaccess_V1_RequestPayload.self,
    from: openedReq,
    validate: validateRequestPayload
)
guard decodedReq.command == ["gh", "auth", "login"], decodedReq.hostName == "swift-interop-host" else {
    throw InteropError("decoded RequestPayload content mismatch")
}

// 6. SessionCipher bidirectional live frames bound to hostNonce + appNonce
let hostNonceHex = dataToHex(hostNonce)
let appNonceHex = dataToHex(appNonce)
let hostToAppKey = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: hostKeySym,
    salt: Data(),
    info: Data("agent-access/v1/session/\(reqID)/\(attempt)/host_to_app/\(hostNonceHex)/\(appNonceHex)".utf8),
    outputByteCount: 32
)
let appToHostKey = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: hostKeySym,
    salt: Data(),
    info: Data("agent-access/v1/session/\(reqID)/\(attempt)/app_to_host/\(hostNonceHex)/\(appNonceHex)".utf8),
    outputByteCount: 32
)

let openedHost1 = try openGCM(
    hostCT1,
    key: hostToAppKey,
    seq: 1,
    aad: frameAAD(requestID: reqID, attempt: attempt, dirLabel: "host_to_app", seq: 1, outcome: 0, hostNonce: hostNonce, appNonce: appNonce)
)
let decodedHost1 = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: openedHost1) { frame in
    try validateSessionFrame(frame, dir: .hostToApp)
    try validateFrameOutcome(frame, outcome: .unspecified)
}
guard case .terminalOutput(let to) = decodedHost1.payload, to.data == Data("Open auth URL\r\n".utf8) else {
    throw InteropError("decoded hostFrame1 mismatch")
}

// Tampering terminal_outcome or nonces in frameAAD must fail AEAD open.
do {
    _ = try openGCM(
        hostCT1,
        key: hostToAppKey,
        seq: 1,
        aad: frameAAD(requestID: reqID, attempt: attempt, dirLabel: "host_to_app", seq: 1, outcome: 1, hostNonce: hostNonce, appNonce: appNonce)
    )
    throw InteropError("tampered terminal_outcome unexpectedly decrypted")
} catch is InteropError {
    throw InteropError("tampered terminal_outcome unexpectedly decrypted")
} catch {
    // Expected CryptoKit authenticationFailure.
}

do {
    let wrongNonce = Data(repeating: 0xFF, count: 32)
    _ = try openGCM(
        hostCT1,
        key: hostToAppKey,
        seq: 1,
        aad: frameAAD(requestID: reqID, attempt: attempt, dirLabel: "host_to_app", seq: 1, outcome: 0, hostNonce: wrongNonce, appNonce: appNonce)
    )
    throw InteropError("tampered host_nonce unexpectedly decrypted")
} catch is InteropError {
    throw InteropError("tampered host_nonce unexpectedly decrypted")
} catch {
    // Expected CryptoKit authenticationFailure.
}

let openedHost2 = try openGCM(
    hostCT2,
    key: hostToAppKey,
    seq: 2,
    aad: frameAAD(requestID: reqID, attempt: attempt, dirLabel: "host_to_app", seq: 2, outcome: 1, hostNonce: hostNonce, appNonce: appNonce)
)
let decodedHost2 = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: openedHost2) { frame in
    try validateSessionFrame(frame, dir: .hostToApp)
    try validateFrameOutcome(frame, outcome: .completed)
}
guard case .commandExited(let ce) = decodedHost2.payload, ce.exitCode == 0 else {
    throw InteropError("decoded hostFrame2 mismatch")
}

// 7. Shared negative wire fixture parity checks via AgentAccessProtocol
try assertRejected("bad_req_unknown") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_unknown"]!), validate: validateRequestPayload)
}
try assertRejected("bad_req_nested_unknown") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_nested_unknown"]!), validate: validateRequestPayload)
}
try assertRejected("bad_req_missing_project") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_missing_project"]!), validate: validateRequestPayload)
}
try assertRejected("bad_req_reason_500_graphemes") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_reason_500_graphemes"]!), validate: validateRequestPayload)
}
try assertRejected("bad_req_reason_251_graphemes") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_reason_251_graphemes"]!), validate: validateRequestPayload)
}
try assertRejected("bad_req_account_61_graphemes") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_account_61_graphemes"]!), validate: validateRequestPayload)
}
try assertRejected("bad_req_conflicting_project_oneof") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: hexToData(input["bad_req_conflicting_project_oneof"]!), validate: validateRequestPayload)
}

try assertRejected("bad_frame_unknown") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_unknown"]!)) {
        try validateSessionFrame($0, dir: .hostToApp)
    }
}
try assertRejected("bad_frame_empty") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_empty"]!)) {
        try validateSessionFrame($0, dir: .hostToApp)
    }
}
try assertRejected("bad_frame_conflicting_oneof") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_conflicting_oneof"]!)) {
        try validateSessionFrame($0, dir: .appToHost)
    }
}
try assertRejected("bad_frame_duplicate_oneof") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_duplicate_oneof"]!)) {
        try validateSessionFrame($0, dir: .appToHost)
    }
}
try assertRejected("bad_frame_start_bad_host_nonce") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_start_bad_host_nonce"]!)) {
        try validateSessionFrame($0, dir: .appToHost)
    }
}
try assertRejected("bad_frame_start_bad_app_nonce") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_start_bad_app_nonce"]!)) {
        try validateSessionFrame($0, dir: .appToHost)
    }
}
try assertRejected("bad_frame_resize_overflow") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_resize_overflow"]!)) {
        try validateSessionFrame($0, dir: .appToHost)
    }
}
try assertRejected("bad_frame_loopback_zero_status") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: hexToData(input["bad_frame_loopback_zero_status"]!)) {
        try validateSessionFrame($0, dir: .hostToApp)
    }
}

try assertRejected("bad_wire_unknown_dir") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hexToData(input["bad_wire_unknown_dir"]!), validate: validateWireFrame)
}
try assertRejected("bad_wire_unknown_outcome") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hexToData(input["bad_wire_unknown_outcome"]!), validate: validateWireFrame)
}
try assertRejected("bad_wire_bad_host_nonce") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hexToData(input["bad_wire_bad_host_nonce"]!), validate: validateWireFrame)
}
try assertRejected("bad_wire_bad_app_nonce") {
    _ = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hexToData(input["bad_wire_bad_app_nonce"]!), validate: validateWireFrame)
}

// 8. Also validate appPlain1/appPlain2 strictly before sealing Swift -> Go frames
_ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: appPlain1) {
    try validateSessionFrame($0, dir: .appToHost)
}
_ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: appPlain2) {
    try validateSessionFrame($0, dir: .appToHost)
}

let appCT1 = try sealGCM(
    appPlain1,
    key: appToHostKey,
    seq: 1,
    aad: frameAAD(requestID: reqID, attempt: attempt, dirLabel: "app_to_host", seq: 1, outcome: 0, hostNonce: hostNonce, appNonce: appNonce)
)
let appCT2 = try sealGCM(
    appPlain2,
    key: appToHostKey,
    seq: 2,
    aad: frameAAD(requestID: reqID, attempt: attempt, dirLabel: "app_to_host", seq: 2, outcome: 0, hostNonce: hostNonce, appNonce: appNonce)
)

let result: [String: String] = [
    "key_id": keyID,
    "host_key": dataToHex(hostKeyData),
    "hpke_enc": dataToHex(hpkeEnc),
    "hpke_ct": dataToHex(hpkeCT),
    "opened_secret2": dataToHex(openedSecret2),
    "opened_req": dataToHex(openedReq),
    "opened_host_1": dataToHex(openedHost1),
    "opened_host_2": dataToHex(openedHost2),
    "app_ct_1": dataToHex(appCT1),
    "app_ct_2": dataToHex(appCT2),
]
let jsonData = try JSONSerialization.data(withJSONObject: result)
print(String(data: jsonData, encoding: .utf8)!)
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.swift"), []byte(mainSwift), 0o644); err != nil {
		t.Fatalf("write main.swift: %v", err)
	}

	inputPayload := map[string]string{
		"canonical_code":                    canonicalCode,
		"lookup_id":                         hostSession.LookupID,
		"host_pub":                          hex.EncodeToString(hostSession.PublicKey),
		"host_name":                         hostSession.HostName,
		"expected_pub_mac":                  hex.EncodeToString(hostSession.PubMAC),
		"acct_key":                          hex.EncodeToString(acctKey),
		"host_id":                           hostID,
		"req_id":                            reqID,
		"req_ct":                            hex.EncodeToString(reqEnv.Ciphertext),
		"secret_plaintext":                  hex.EncodeToString(secretBytes),
		"attempt":                           "2",
		"host_nonce":                        hex.EncodeToString(hostNonce),
		"app_nonce":                         hex.EncodeToString(appNonce),
		"host_ct_1":                         hex.EncodeToString(wfHost1.Envelope.Ciphertext),
		"host_ct_2":                         hex.EncodeToString(wfHost2.Envelope.Ciphertext),
		"app_plain_1":                       hex.EncodeToString(appPlain1),
		"app_plain_2":                       hex.EncodeToString(appPlain2),
		"canonical_code_2":                  canonicalCode2,
		"host_priv_2":                       hex.EncodeToString(hostSession2.PrivateKey.Bytes()),
		"lookup_id_2":                       hostSession2.LookupID,
		"pub_mac_2":                         hex.EncodeToString(hostSession2.PubMAC),
		"enc_2":                             hex.EncodeToString(enc2),
		"ct_2":                              hex.EncodeToString(ct2),
		"bad_req_unknown":                   hex.EncodeToString(badReqUnknown),
		"bad_req_nested_unknown":            hex.EncodeToString(badReqNestedUnknown),
		"bad_req_missing_project":           hex.EncodeToString(badReqMissingProject),
		"bad_req_reason_500_graphemes":      hex.EncodeToString(badReqReason500Graphemes),
		"bad_req_reason_251_graphemes":      hex.EncodeToString(badReqReason251Graphemes),
		"bad_req_account_61_graphemes":      hex.EncodeToString(badReqAccount61Graphemes),
		"bad_req_conflicting_project_oneof": hex.EncodeToString(badReqConflictingProjectOneof),
		"bad_frame_unknown":                 hex.EncodeToString(badFrameUnknown),
		"bad_frame_empty":                   hex.EncodeToString(badFrameEmpty),
		"bad_frame_conflicting_oneof":       hex.EncodeToString(badFrameConflictingOneof),
		"bad_frame_duplicate_oneof":         hex.EncodeToString(badFrameDuplicateOneof),
		"bad_frame_start_bad_host_nonce":    hex.EncodeToString(badFrameStartBadHostNonce),
		"bad_frame_start_bad_app_nonce":     hex.EncodeToString(badFrameStartBadAppNonce),
		"bad_frame_resize_overflow":         hex.EncodeToString(badFrameResizeOverflow),
		"bad_frame_loopback_zero_status":    hex.EncodeToString(badFrameLoopbackZeroStatus),
		"bad_wire_unknown_dir":              hex.EncodeToString(badWireUnknownDir),
		"bad_wire_unknown_outcome":          hex.EncodeToString(badWireUnknownOutcome),
		"bad_wire_bad_host_nonce":           hex.EncodeToString(badWireBadHostNonce),
		"bad_wire_bad_app_nonce":            hex.EncodeToString(badWireBadAppNonce),
	}
	inputJSON, err := json.Marshal(inputPayload)
	if err != nil {
		t.Fatalf("marshal input json: %v", err)
	}
	inputFile := filepath.Join(tmpDir, "input.json")
	if err := os.WriteFile(inputFile, inputJSON, 0o600); err != nil {
		t.Fatalf("write input json: %v", err)
	}

	args := []string{"run", "--package-path", pkgDir}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		args = append(args, "--scratch-path", filepath.Join(cacheDir, "agent-access-swift-interop"))
	}
	args = append(args, "SwiftInterop", inputFile)

	cmd := exec.Command("swift", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("swift interop failed: %v\noutput:\n%s", err, string(out))
	}

	// swift run may emit build lines before JSON; extract the final JSON line.
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	jsonLine := lines[len(lines)-1]

	var res map[string]string
	if err := json.Unmarshal(jsonLine, &res); err != nil {
		t.Fatalf("unmarshal swift output %q: %v", string(out), err)
	}
	if res["key_id"] != expectedKeyID {
		t.Fatalf("key_id mismatch: swift=%s go=%s", res["key_id"], expectedKeyID)
	}
	if res["host_key"] != hex.EncodeToString(expectedHostKey) {
		t.Fatalf("host_key mismatch: swift=%s go=%s", res["host_key"], hex.EncodeToString(expectedHostKey))
	}

	openedReqBytes, err := hex.DecodeString(res["opened_req"])
	if err != nil {
		t.Fatalf("decode opened_req: %v", err)
	}
	if !bytes.Equal(openedReqBytes, reqPlain) {
		t.Fatalf("opened_req bytes mismatch:\ngot:  %x\nwant: %x", openedReqBytes, reqPlain)
	}

	// Verify Swift CryptoKit HPKE seal -> Go OpenPairingSecret.
	enc, err := hex.DecodeString(res["hpke_enc"])
	if err != nil {
		t.Fatalf("decode hpke_enc: %v", err)
	}
	ct, err := hex.DecodeString(res["hpke_ct"])
	if err != nil {
		t.Fatalf("decode hpke_ct: %v", err)
	}
	opened, err := hostSession.OpenPairingSecret(hostID, enc, ct)
	if err != nil {
		t.Fatalf("Go OpenPairingSecret failed on Swift CryptoKit HPKE output: %v", err)
	}
	if opened.HostToken != "tok-swift-interop" || opened.UserId != "user-swift" {
		t.Fatalf("unexpected opened secret from Swift: %+v", opened)
	}

	// Verify Go SealPairingSecret -> Swift CryptoKit HPKE open.
	openedSecret2Bytes, err := hex.DecodeString(res["opened_secret2"])
	if err != nil {
		t.Fatalf("decode opened_secret2: %v", err)
	}
	if !bytes.Equal(openedSecret2Bytes, secret2Bytes) {
		t.Fatalf("Go HPKE seal -> Swift HPKE open mismatch:\ngot:  %x\nwant: %x", openedSecret2Bytes, secret2Bytes)
	}

	// Verify Go -> Swift HOST_TO_APP decrypted frame bytes.
	openedHost1, err := hex.DecodeString(res["opened_host_1"])
	if err != nil {
		t.Fatalf("decode opened_host_1: %v", err)
	}
	if !bytes.Equal(openedHost1, hostPlain1) {
		t.Fatalf("HOST_TO_APP seq 1 mismatch:\ngot:  %x\nwant: %x", openedHost1, hostPlain1)
	}
	openedHost2, err := hex.DecodeString(res["opened_host_2"])
	if err != nil {
		t.Fatalf("decode opened_host_2: %v", err)
	}
	if !bytes.Equal(openedHost2, hostPlain2) {
		t.Fatalf("HOST_TO_APP seq 2 mismatch:\ngot:  %x\nwant: %x", openedHost2, hostPlain2)
	}

	// Verify Swift -> Go APP_TO_HOST encrypted frames open cleanly via Go SessionCipher.
	appCT1, err := hex.DecodeString(res["app_ct_1"])
	if err != nil {
		t.Fatalf("decode app_ct_1: %v", err)
	}
	appCT2, err := hex.DecodeString(res["app_ct_2"])
	if err != nil {
		t.Fatalf("decode app_ct_2: %v", err)
	}
	gotApp1, err := hostCipher.Open(&pb.WireFrame{
		RequestId: reqID,
		Attempt:   attempt,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope: &pb.EncryptedEnvelope{
			Version:    protocol.EnvelopeVersionV1,
			Seq:        1,
			Ciphertext: appCT1,
		},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	})
	if err != nil {
		t.Fatalf("hostCipher.Open Swift seq 1: %v", err)
	}
	if !proto.Equal(gotApp1, appFrame1) {
		t.Fatalf("APP_TO_HOST seq 1 mismatch: got=%v want=%v", gotApp1, appFrame1)
	}
	gotApp2, err := hostCipher.Open(&pb.WireFrame{
		RequestId: reqID,
		Attempt:   attempt,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope: &pb.EncryptedEnvelope{
			Version:    protocol.EnvelopeVersionV1,
			Seq:        2,
			Ciphertext: appCT2,
		},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	})
	if err != nil {
		t.Fatalf("hostCipher.Open Swift seq 2: %v", err)
	}
	if !proto.Equal(gotApp2, appFrame2) {
		t.Fatalf("APP_TO_HOST seq 2 mismatch: got=%v want=%v", gotApp2, appFrame2)
	}
}
