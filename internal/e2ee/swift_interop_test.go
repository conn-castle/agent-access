//go:build darwin

package e2ee

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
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
// validation match the shared AgentAccessE2EE Swift package byte-for-byte.
func TestGoSwiftCryptoKitInterop(t *testing.T) {
	if _, err := exec.LookPath("swift"); err != nil {
		t.Skip("swift not available on PATH")
	}

	corePkgDir, err := filepath.Abs(filepath.Join("..", "..", "apple", "Packages", "AgentAccessCore"))
	if err != nil {
		t.Fatalf("resolve AgentAccessCore dir: %v", err)
	}

	// 1. Go host starts pairing; Swift AgentAccessE2EE verifies pub_mac and seals via HPKE; Go opens.
	hostSession, err := StartHostPairing("swift-interop-host")
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}
	acctKey, _ := GenerateAccountKey()
	hostID := "host-swift-1"
	expectedHostKey, _ := DeriveHostKey(acctKey, hostID)
	expectedKeyID, _ := AccountKeyID(acctKey)

	// 1b. Go seals a second pairing secret via HPKE; Swift AgentAccessE2EE opens it.
	hostSession2, err := StartHostPairing("swift-hpke-open-host")
	if err != nil {
		t.Fatalf("StartHostPairing 2: %v", err)
	}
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

	// 2. Seal a RequestPayload in Go and decrypt + strictly decode in Swift (and vice versa).
	const reqID = "req_0123456789abcdef0123456789abcdef"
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
	reqEnvBytes, err := proto.Marshal(reqEnv)
	if err != nil {
		t.Fatalf("marshal reqEnv: %v", err)
	}

	const denyReason = "Wrong account — retry with the prod profile ✋"
	denyEnv, err := SealDenyReason(expectedHostKey, reqID, hostID, &pb.DenyReasonPayload{Reason: denyReason})
	if err != nil {
		t.Fatalf("SealDenyReason: %v", err)
	}

	// 3. Bidirectional live SessionCipher frames (attempt = 2, seq = 1..3) bound to hostNonce + appNonce.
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
		Payload: &pb.SessionFrame_CapturedUrl{
			CapturedUrl: &pb.CapturedURL{
				Url:    "https://github.com/login/device",
				Source: "shim",
			},
		},
	}
	hostFrame3 := &pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{
			CommandExited: &pb.CommandExited{ExitCode: 0},
		},
	}
	mustMarshal := func(m proto.Message) []byte {
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		return b
	}
	hostPlain1 := mustMarshal(hostFrame1)
	hostPlain2 := mustMarshal(hostFrame2)
	hostPlain3 := mustMarshal(hostFrame3)

	wfHost1, err := hostCipher.Seal(hostFrame1, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("hostCipher.Seal 1: %v", err)
	}
	wfHost2, err := hostCipher.Seal(hostFrame2, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("hostCipher.Seal 2: %v", err)
	}
	wfHost3, err := hostCipher.Seal(hostFrame3, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED)
	if err != nil {
		t.Fatalf("hostCipher.Seal 3: %v", err)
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
	appPlain1 := mustMarshal(appFrame1)
	appPlain2 := mustMarshal(appFrame2)

	secret := &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   expectedHostKey,
		HostToken: "tok-swift-interop",
		UserId:    "user-swift",
	}
	secretBytes := mustMarshal(secret)

	// 4. Construct shared forward-compat and negative wire fixtures for Go/Swift parity.
	var unkField []byte
	unkField = protowire.AppendTag(unkField, 99, protowire.BytesType)
	unkField = protowire.AppendString(unkField, "future-optional-field")

	fwdReqUnknown := append(append([]byte{}, reqPlain...), unkField...)

	reqNested := proto.Clone(reqPayload).(*pb.RequestPayload)
	reqNested.Project.ProtoReflect().SetUnknown(unkField)
	fwdReqNestedUnknown := mustMarshal(reqNested)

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

	// SessionFrame negative fixtures (unknown oneof variant only, with no known payload arm)
	badFrameUnknownVariant := append([]byte{}, unkField...)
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
		Envelope:        wfHost3.Envelope,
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

	// Verify Go accepts forward-compatible additive optional fields.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"fwd_req_unknown", fwdReqUnknown},
		{"fwd_req_nested_unknown", fwdReqNestedUnknown},
	} {
		var decoded pb.RequestPayload
		if err := protocol.UnmarshalStrict(tc.raw, &decoded, protocol.ValidateRequestPayload); err != nil {
			t.Fatalf("Go rejected forward-compat fixture %s: %v", tc.name, err)
		}
		if decoded.Reason != reqPayload.Reason || decoded.HostName != reqPayload.HostName {
			t.Fatalf("Go forward-compat fixture %s decoded mismatch", tc.name)
		}
	}

	// Verify Go rejects every single shared negative wire fixture before running Swift.
	for _, tc := range []struct {
		name string
		raw  []byte
		fn   func([]byte) error
	}{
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
		{"bad_frame_unknown_variant", badFrameUnknownVariant, func(b []byte) error {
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

	inputPayload := map[string]string{
		"pairing_code":                      hostSession.Code,
		"pairing_uri":                       hostSession.QRURI,
		"lookup_id":                         hostSession.LookupID,
		"host_pub":                          hex.EncodeToString(hostSession.PublicKey),
		"host_name":                         hostSession.HostName,
		"expected_pub_mac":                  hex.EncodeToString(hostSession.PubMAC),
		"acct_key":                          hex.EncodeToString(acctKey),
		"host_id":                           hostID,
		"req_id":                            reqID,
		"req_env":                           hex.EncodeToString(reqEnvBytes),
		"deny_env":                          hex.EncodeToString(mustMarshal(denyEnv)),
		"secret_plaintext":                  hex.EncodeToString(secretBytes),
		"attempt":                           "2",
		"host_nonce":                        hex.EncodeToString(hostNonce),
		"app_nonce":                         hex.EncodeToString(appNonce),
		"host_wf_1":                         hex.EncodeToString(mustMarshal(wfHost1)),
		"host_wf_2":                         hex.EncodeToString(mustMarshal(wfHost2)),
		"host_wf_3":                         hex.EncodeToString(mustMarshal(wfHost3)),
		"app_plain_1":                       hex.EncodeToString(appPlain1),
		"app_plain_2":                       hex.EncodeToString(appPlain2),
		"pairing_code_2":                    hostSession2.Code,
		"host_priv_2":                       hex.EncodeToString(hostSession2.PrivateKey.Bytes()),
		"lookup_id_2":                       hostSession2.LookupID,
		"pub_mac_2":                         hex.EncodeToString(hostSession2.PubMAC),
		"enc_2":                             hex.EncodeToString(enc2),
		"ct_2":                              hex.EncodeToString(ct2),
		"fwd_req_unknown":                   hex.EncodeToString(fwdReqUnknown),
		"fwd_req_nested_unknown":            hex.EncodeToString(fwdReqNestedUnknown),
		"bad_req_missing_project":           hex.EncodeToString(badReqMissingProject),
		"bad_req_reason_500_graphemes":      hex.EncodeToString(badReqReason500Graphemes),
		"bad_req_reason_251_graphemes":      hex.EncodeToString(badReqReason251Graphemes),
		"bad_req_account_61_graphemes":      hex.EncodeToString(badReqAccount61Graphemes),
		"bad_req_conflicting_project_oneof": hex.EncodeToString(badReqConflictingProjectOneof),
		"bad_frame_unknown_variant":         hex.EncodeToString(badFrameUnknownVariant),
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
	inputFile := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(inputFile, inputJSON, 0o600); err != nil {
		t.Fatalf("write input json: %v", err)
	}

	args := []string{"run", "--package-path", corePkgDir}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		args = append(args, "--scratch-path", filepath.Join(cacheDir, "agent-access-swift-core"))
	}
	args = append(args, "AgentAccessInteropHarness", inputFile)

	cmd := exec.Command("swift", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("swift interop harness failed: %v\noutput:\n%s", err, string(out))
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

	swiftEnvelope := func(field string) *pb.SealedEnvelope {
		t.Helper()
		raw, err := hex.DecodeString(res[field])
		if err != nil {
			t.Fatalf("decode %s: %v", field, err)
		}
		var env pb.SealedEnvelope
		if err := protocol.UnmarshalStrict(raw, &env, protocol.ValidateSealedEnvelope); err != nil {
			t.Fatalf("unmarshal %s: %v", field, err)
		}
		return &env
	}
	openedSwiftReq, err := OpenRequestPayload(expectedHostKey, reqID, hostID, swiftEnvelope("swift_req_env"))
	if err != nil {
		t.Fatalf("Go OpenRequestPayload failed on Swift E2EE.sealRequestPayload output: %v", err)
	}
	if !proto.Equal(openedSwiftReq, reqPayload) {
		t.Fatalf("Swift SealRequestPayload -> Go OpenRequestPayload mismatch: got=%v want=%v", openedSwiftReq, reqPayload)
	}

	openedSwiftDeny, err := OpenDenyReason(expectedHostKey, reqID, hostID, swiftEnvelope("swift_deny_env"))
	if err != nil || openedSwiftDeny.Reason != denyReason {
		t.Fatalf("deny reason round trip: got=%v err=%v", openedSwiftDeny, err)
	}

	// Verify Swift PairingCrypto.sealPairingSecret -> Go OpenPairingSecret.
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

	// Verify Go SealPairingSecret -> Swift PairingCrypto.openPairingSecret.
	openedSecret2Bytes, err := hex.DecodeString(res["opened_secret2"])
	if err != nil {
		t.Fatalf("decode opened_secret2: %v", err)
	}
	if !bytes.Equal(openedSecret2Bytes, secret2Bytes) {
		t.Fatalf("Go HPKE seal -> Swift HPKE open mismatch:\ngot:  %x\nwant: %x", openedSecret2Bytes, secret2Bytes)
	}

	// Verify Go -> Swift HOST_TO_APP decrypted frame bytes (TerminalOutput, CapturedURL, CommandExited).
	for i, want := range [][]byte{hostPlain1, hostPlain2, hostPlain3} {
		key := []string{"opened_host_1", "opened_host_2", "opened_host_3"}[i]
		got, err := hex.DecodeString(res[key])
		if err != nil {
			t.Fatalf("decode %s: %v", key, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("HOST_TO_APP seq %d mismatch:\ngot:  %x\nwant: %x", i+1, got, want)
		}
	}

	// Verify Swift -> Go APP_TO_HOST WireFrames open cleanly via Go SessionCipher.
	for i, want := range []*pb.SessionFrame{appFrame1, appFrame2} {
		key := []string{"app_wf_1", "app_wf_2"}[i]
		rawWF, err := hex.DecodeString(res[key])
		if err != nil {
			t.Fatalf("decode %s: %v", key, err)
		}
		var wf pb.WireFrame
		if err := protocol.UnmarshalStrict(rawWF, &wf, protocol.ValidateWireFrame); err != nil {
			t.Fatalf("unmarshal %s: %v", key, err)
		}
		got, err := hostCipher.Open(&wf)
		if err != nil {
			t.Fatalf("hostCipher.Open Swift seq %d: %v", i+1, err)
		}
		if !proto.Equal(got, want) {
			t.Fatalf("APP_TO_HOST seq %d mismatch: got=%v want=%v", i+1, got, want)
		}
	}
}

// TestGoSwiftWireGroupRejection verifies both Go and Swift strict Protobuf
// decoders immediately reject wire group tags (including deeply nested 0x0B
// StartGroup bytes) without recursion or stack exhaustion.
func TestGoSwiftWireGroupRejection(t *testing.T) {
	deepStartGroup := bytes.Repeat([]byte{0x0B}, 5000)
	singleStartGroup := []byte{0x0B}
	singleEndGroup := []byte{0x0C}

	validReq := &pb.RequestPayload{
		Command:   []string{"gh", "auth", "login"},
		Reason:    "Wire group rejection check",
		Project:   &pb.Project{Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: "agent-access"}}},
		Requester: &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}},
		HostName:  "swift-interop-host",
	}
	validReqRaw, err := proto.Marshal(validReq)
	if err != nil {
		t.Fatalf("marshal validReq: %v", err)
	}
	reqWithGroup := append(append([]byte{}, validReqRaw...), protowire.AppendTag(nil, 99, protowire.StartGroupType)...)

	baseReq := proto.Clone(validReq).(*pb.RequestPayload)
	baseReq.Project = nil
	baseReqRaw, err := proto.Marshal(baseReq)
	if err != nil {
		t.Fatalf("marshal baseReq: %v", err)
	}
	nestedProjectGroup := append([]byte{}, baseReqRaw...)
	nestedProjectGroup = protowire.AppendTag(nestedProjectGroup, 3, protowire.BytesType)
	nestedProjectGroup = protowire.AppendBytes(nestedProjectGroup, deepStartGroup)

	for _, tc := range []struct {
		name string
		raw  []byte
		fn   func([]byte) error
	}{
		{"deep_5000_start_group_req", deepStartGroup, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"single_start_group_req", singleStartGroup, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"single_end_group_req", singleEndGroup, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"valid_prefix_with_start_group_req", reqWithGroup, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"nested_5000_start_group_project", nestedProjectGroup, func(b []byte) error {
			var m pb.RequestPayload
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateRequestPayload)
		}},
		{"deep_5000_start_group_frame", deepStartGroup, func(b []byte) error {
			var m pb.SessionFrame
			return protocol.UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return protocol.ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"deep_5000_start_group_wire", deepStartGroup, func(b []byte) error {
			var m pb.WireFrame
			return protocol.UnmarshalStrict(b, &m, protocol.ValidateWireFrame)
		}},
	} {
		if err := tc.fn(tc.raw); err == nil {
			t.Fatalf("Go unexpectedly accepted wire-group fixture %s", tc.name)
		}
	}

	if _, err := exec.LookPath("swift"); err != nil {
		t.Skip("swift not available on PATH")
	}
	protocolPkgDir, err := filepath.Abs(filepath.Join("..", "..", "protocol"))
	if err != nil {
		t.Fatalf("resolve protocol dir: %v", err)
	}
	args := []string{"test", "--package-path", protocolPkgDir}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		args = append(args, "--scratch-path", filepath.Join(cacheDir, "agent-access-swift-protocol"))
	}
	const test = "strictProtobufRejectsWireGroupTags"
	reports := t.TempDir()
	args = append(args, "--filter", test, "--xunit-output", filepath.Join(reports, "result.xml"))
	out, err := exec.Command("swift", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("swift wire-group rejection test failed: %v\noutput:\n%s", err, string(out))
	}
	files, err := filepath.Glob(filepath.Join(reports, "*.xml"))
	if err != nil {
		t.Fatal(err)
	}
	passed := 0
	for _, path := range files {
		var report struct {
			Cases []struct {
				Name    string    `xml:"name,attr"`
				Skipped *struct{} `xml:"skipped"`
			} `xml:"testsuite>testcase"`
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := xml.Unmarshal(data, &report); err != nil {
			t.Fatal(err)
		}
		for _, c := range report.Cases {
			if c.Name == test+"()" && c.Skipped == nil {
				passed++
			}
		}
	}
	if passed != 1 {
		t.Fatalf("expected one passing Swift test for %s, got %d", test, passed)
	}
}
