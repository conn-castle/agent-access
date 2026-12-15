package e2ee

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

func testSessionNonces(seed byte) ([]byte, []byte) {
	return bytes.Repeat([]byte{seed}, KeySize), bytes.Repeat([]byte{seed + 0x10}, KeySize)
}

func TestHostKeyDerivationIsolation(t *testing.T) {
	acctKey, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("GenerateAccountKey: %v", err)
	}
	keyID1, err := AccountKeyID(acctKey)
	if err != nil {
		t.Fatalf("AccountKeyID: %v", err)
	}
	keyID2, err := AccountKeyID(acctKey)
	if err != nil {
		t.Fatalf("AccountKeyID repeat: %v", err)
	}
	if keyID1 != keyID2 || len(keyID1) != 64 {
		t.Fatalf("unexpected key ID: %q vs %q", keyID1, keyID2)
	}

	hostA, err := DeriveHostKey(acctKey, "host-a")
	if err != nil {
		t.Fatalf("DeriveHostKey A: %v", err)
	}
	hostB, err := DeriveHostKey(acctKey, "host-b")
	if err != nil {
		t.Fatalf("DeriveHostKey B: %v", err)
	}
	if bytes.Equal(hostA, hostB) {
		t.Fatal("distinct hosts must derive distinct HKDF keys")
	}
	if bytes.Equal(hostA, acctKey) {
		t.Fatal("host key must differ from account key")
	}
}

func TestPairingRoundTripAndMITMRejection(t *testing.T) {
	hostSession, err := StartHostPairing("macbook-pro")
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}
	if len(strings.ReplaceAll(hostSession.Code, "-", "")) != 20 {
		t.Fatalf("expected 20-char code, got %q", hostSession.Code)
	}

	// Parse both formatted code, lowercase/no-hyphen variant, and QR URI.
	c1, err := ParsePairingCode(hostSession.Code)
	if err != nil {
		t.Fatalf("ParsePairingCode formatted: %v", err)
	}
	c2, err := ParsePairingCode(strings.ToLower(strings.ReplaceAll(hostSession.Code, "-", "")))
	if err != nil {
		t.Fatalf("ParsePairingCode unformatted: %v", err)
	}
	c3, err := ParsePairingCode(hostSession.QRURI)
	if err != nil {
		t.Fatalf("ParsePairingCode QR URI: %v", err)
	}
	if c1 != c2 || c1 != c3 {
		t.Fatalf("pairing code normalization mismatch: %q %q %q", c1, c2, c3)
	}

	acctKey, _ := GenerateAccountKey()
	hostID := "host-123"
	hostKey, _ := DeriveHostKey(acctKey, hostID)
	hostToken, _, _ := GenerateOpaqueToken()

	view := &pb.PairingSessionView{
		LookupId:         hostSession.LookupID,
		HostEphemeralPub: hostSession.PublicKey,
		PubMac:           hostSession.PubMAC,
		HostName:         hostSession.HostName,
	}
	secret := &pb.PairingSecretPayload{
		HostId:    hostID,
		HostKey:   hostKey,
		HostToken: hostToken,
		UserId:    "user-abc",
	}

	// MITM relay substitutes host ephemeral public key -> rejected BEFORE sealing.
	attackerPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mitmPubView := proto.Clone(view).(*pb.PairingSessionView)
	mitmPubView.HostEphemeralPub = attackerPriv.PublicKey().Bytes()
	if _, _, err := SealPairingSecret(hostSession.Code, mitmPubView, secret); err == nil {
		t.Fatal("expected MITM host pubkey substitution to be rejected")
	}

	// MITM relay spoofs host_name -> rejected BEFORE sealing.
	mitmNameView := proto.Clone(view).(*pb.PairingSessionView)
	mitmNameView.HostName = "evil-host"
	if _, _, err := SealPairingSecret(hostSession.Code, mitmNameView, secret); err == nil {
		t.Fatal("expected MITM host_name spoofing to be rejected")
	}

	// Genuine approval succeeds and host decrypts exact secret.
	enc, ct, err := SealPairingSecret(hostSession.QRURI, view, secret)
	if err != nil {
		t.Fatalf("SealPairingSecret: %v", err)
	}
	opened, err := hostSession.OpenPairingSecret(hostID, enc, ct)
	if err != nil {
		t.Fatalf("OpenPairingSecret: %v", err)
	}
	if opened.HostId != hostID || !bytes.Equal(opened.HostKey, hostKey) || opened.HostToken != hostToken || opened.UserId != "user-abc" {
		t.Fatalf("decrypted pairing secret mismatch: %+v", opened)
	}

	// Wrong host_id AAD fails decryption on host.
	if _, err := hostSession.OpenPairingSecret("wrong-host-id", enc, ct); err == nil {
		t.Fatal("expected host_id AAD mismatch to fail HPKE open")
	}
}

func TestPairingRelayForgeryRejected(t *testing.T) {
	hostSession, err := StartHostPairing("victim-host")
	if err != nil {
		t.Fatalf("StartHostPairing: %v", err)
	}

	// Malicious relay sees everything in PairingInitRequest:
	// LookupId, HostEphemeralPub, HostName, PubMac (but NOT the pairing code).
	evilAcctKey, _ := GenerateAccountKey()
	evilHostID := "evil-host-id"
	evilHostKey, _ := DeriveHostKey(evilAcctKey, evilHostID)
	evilSecret := &pb.PairingSecretPayload{
		HostId:    evilHostID,
		HostKey:   evilHostKey,
		HostToken: "evil-host-token",
		UserId:    "attacker-user",
	}
	plaintext, err := proto.Marshal(evilSecret)
	if err != nil {
		t.Fatalf("marshal evil secret: %v", err)
	}

	ecdhPub, err := ecdh.X25519().NewPublicKey(hostSession.PublicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(ecdhPub)
	if err != nil {
		t.Fatalf("NewDHKEMPublicKey: %v", err)
	}

	aad := pairingHPKEAAD(hostSession.LookupID, evilHostID, hostSession.PubMAC)
	guessedConfirm := make([]byte, KeySize)
	_, _ = rand.Read(guessedConfirm)

	for _, tc := range []struct {
		name string
		info []byte
	}{
		{"legacy info without pairConfirm", []byte("agent-access/v1/pair-hpke|" + hostSession.LookupID)},
		{"empty info", nil},
		{"guessed pairConfirm", pairingHPKEInfo(hostSession.LookupID, guessedConfirm)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(), hpke.AES256GCM(), tc.info)
			if err != nil {
				t.Fatalf("NewSender: %v", err)
			}
			ct, err := sender.Seal(aad, plaintext)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if _, err := hostSession.OpenPairingSecret(evilHostID, enc, ct); err == nil {
				t.Fatalf("expected OpenPairingSecret to reject relay-forged PairingPollResponse (%s)", tc.name)
			}
		})
	}
}

func TestRequestPayloadSealOpenAndAADBinding(t *testing.T) {
	acctKey, _ := GenerateAccountKey()
	hostKey, _ := DeriveHostKey(acctKey, "host-1")
	otherHostKey, _ := DeriveHostKey(acctKey, "host-2")

	payload := &pb.RequestPayload{
		Command: []string{"gh", "auth", "login"},
		Reason:  "Push branch for PR",
		Project: &pb.Project{Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: "agent-access"}}},
		Requester: &pb.Requester{
			Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}},
		},
		HostName: "devbox",
	}

	env, err := SealRequestPayload(hostKey, "req-1", "host-1", payload)
	if err != nil {
		t.Fatalf("SealRequestPayload: %v", err)
	}
	if len(env.Salt) != KeySize {
		t.Fatalf("expected %d-byte salt, got %d", KeySize, len(env.Salt))
	}
	if bytes.Contains(env.Ciphertext, []byte("gh")) || bytes.Contains(env.Ciphertext, []byte("Push branch")) {
		t.Fatal("ciphertext leaked plaintext")
	}

	// Re-sealing the same request uses a fresh salt and produces distinct ciphertext.
	env2, err := SealRequestPayload(hostKey, "req-1", "host-1", payload)
	if err != nil {
		t.Fatalf("second SealRequestPayload: %v", err)
	}
	if bytes.Equal(env.Salt, env2.Salt) || bytes.Equal(env.Ciphertext, env2.Ciphertext) {
		t.Fatal("expected distinct salt and ciphertext on repeated seal")
	}

	decoded, err := OpenRequestPayload(hostKey, "req-1", "host-1", env)
	if err != nil {
		t.Fatalf("OpenRequestPayload: %v", err)
	}
	if !proto.Equal(payload, decoded) {
		t.Fatalf("decoded payload mismatch:\ngot:  %v\nwant: %v", decoded, payload)
	}

	// Wrong host key, wrong request_id, wrong host_id, wrong purpose, and tampered salt must all fail.
	if _, err := OpenRequestPayload(otherHostKey, "req-1", "host-1", env); err == nil {
		t.Fatal("expected wrong host key to fail")
	}
	if _, err := OpenRequestPayload(hostKey, "req-2", "host-1", env); err == nil {
		t.Fatal("expected wrong request_id to fail")
	}
	if _, err := OpenRequestPayload(hostKey, "req-1", "host-2", env); err == nil {
		t.Fatal("expected wrong host_id AAD to fail")
	}
	if _, err := OpenStandalone(hostKey, "other-purpose", "req-1", "host-1", env); err == nil {
		t.Fatal("expected wrong purpose to fail")
	}
	tampered := proto.Clone(env).(*pb.SealedEnvelope)
	tampered.Salt[0] ^= 0xff
	if _, err := OpenRequestPayload(hostKey, "req-1", "host-1", tampered); err == nil {
		t.Fatal("expected tampered salt to fail")
	}

}

func TestDenyReasonSealOpenAndDomainSeparation(t *testing.T) {
	acctKey, _ := GenerateAccountKey()
	hostKey, _ := DeriveHostKey(acctKey, "host-1")
	otherHostKey, _ := DeriveHostKey(acctKey, "host-2")
	const reason = "Wrong AWS account; retry with the prod profile."

	env, err := SealDenyReason(hostKey, "req-1", "host-1", &pb.DenyReasonPayload{Reason: reason})
	if err != nil {
		t.Fatalf("SealDenyReason: %v", err)
	}
	if bytes.Contains(env.Ciphertext, []byte("AWS")) {
		t.Fatal("ciphertext leaked plaintext")
	}
	decoded, err := OpenDenyReason(hostKey, "req-1", "host-1", env)
	if err != nil {
		t.Fatalf("OpenDenyReason: %v", err)
	}
	if decoded.Reason != reason {
		t.Fatalf("decoded reason = %q, want %q", decoded.Reason, reason)
	}

	// Bound to host key, request_id, host_id, and the deny-reason purpose.
	if _, err := OpenDenyReason(otherHostKey, "req-1", "host-1", env); err == nil {
		t.Fatal("expected wrong host key to fail")
	}
	if _, err := OpenDenyReason(hostKey, "req-2", "host-1", env); err == nil {
		t.Fatal("expected wrong request_id to fail")
	}
	if _, err := OpenDenyReason(hostKey, "req-1", "host-2", env); err == nil {
		t.Fatal("expected wrong host_id to fail")
	}
	if _, err := OpenStandalone(hostKey, PurposeRequestPayload, "req-1", "host-1", env); err == nil {
		t.Fatal("expected deny reason envelope to fail under the request-payload purpose")
	}

	// Invalid payloads are rejected on seal and, when sealed by a non-conforming peer, on open.
	for name, bad := range map[string]string{
		"blank":    " \n ",
		"too long": strings.Repeat("x", protocol.MaxReasonRunes+1),
		"empty":    "",
	} {
		payload := &pb.DenyReasonPayload{Reason: bad}
		if _, err := SealDenyReason(hostKey, "req-1", "host-1", payload); err == nil {
			t.Fatalf("expected SealDenyReason to reject %s reason", name)
		}
		raw, err := proto.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal %s payload: %v", name, err)
		}
		badEnv, err := SealStandalone(hostKey, PurposeDenyReason, "req-1", "host-1", raw)
		if err != nil {
			t.Fatalf("SealStandalone %s: %v", name, err)
		}
		if _, err := OpenDenyReason(hostKey, "req-1", "host-1", badEnv); err == nil {
			t.Fatalf("expected OpenDenyReason to reject %s reason", name)
		}
	}
}

func TestSessionCipherMonotonicNoncesDirectionsAndAttempts(t *testing.T) {
	acctKey, _ := GenerateAccountKey()
	hostKey, _ := DeriveHostKey(acctKey, "host-1")
	hostNonce, appNonce := testSessionNonces(0x11)

	appCipher, err := NewSessionCipher(hostKey, "req-1", 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher app: %v", err)
	}
	hostCipher, err := NewSessionCipher(hostKey, "req-1", 1, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher host: %v", err)
	}

	// App sends StartCommand (seq 1) and StdinInput (seq 2).
	wf1, err := appCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      100,
			Rows:      30,
			HostNonce: hostNonce,
			AppNonce:  appNonce,
		}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("seal seq 1: %v", err)
	}
	if !bytes.Equal(wf1.HostNonce, hostNonce) || !bytes.Equal(wf1.AppNonce, appNonce) {
		t.Fatalf("WireFrame did not carry session nonces")
	}
	wf2, err := appCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("123456\n")}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("seal seq 2: %v", err)
	}

	// Out-of-order (seq 2 before seq 1) rejected!
	if _, err := hostCipher.Open(wf2); err == nil {
		t.Fatal("expected out-of-order seq 2 before seq 1 to be rejected")
	}

	// In-order seq 1 then seq 2 succeed.
	f1, err := hostCipher.Open(wf1)
	if err != nil {
		t.Fatalf("open seq 1: %v", err)
	}
	if f1.GetStartCommand().GetCols() != 100 {
		t.Fatalf("unexpected start command: %+v", f1)
	}

	// Replaying seq 1 rejected!
	if _, err := hostCipher.Open(wf1); err == nil {
		t.Fatal("expected replay of seq 1 to be rejected")
	}

	f2, err := hostCipher.Open(wf2)
	if err != nil {
		t.Fatalf("open seq 2: %v", err)
	}
	if string(f2.GetStdinInput().GetData()) != "123456\n" {
		t.Fatalf("unexpected stdin: %q", f2.GetStdinInput().GetData())
	}

	// Cross-direction reflection (feeding app's own wf1 back to app) rejected!
	if _, err := appCipher.Open(wf1); err == nil {
		t.Fatal("expected cross-direction frame to be rejected")
	}

	// Cross-attempt replay (replaying attempt 1 StartCommand into attempt 2) rejected!
	hostAttempt2, err := NewSessionCipher(hostKey, "req-1", 2, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher attempt 2: %v", err)
	}
	if _, err := hostAttempt2.Open(wf1); err == nil {
		t.Fatal("expected attempt 1 frame to be rejected on attempt 2")
	}
	// Even if relay rewrites outer attempt header from 1 -> 2, AAD/subkey mismatch fails!
	rewritten := proto.Clone(wf1).(*pb.WireFrame)
	rewritten.Attempt = 2
	if _, err := hostAttempt2.Open(rewritten); err == nil {
		t.Fatal("expected forged attempt header to fail decryption")
	}
}

func TestSessionCipherNonceBindingAndStartCommandChecks(t *testing.T) {
	acctKey, _ := GenerateAccountKey()
	hostKey, _ := DeriveHostKey(acctKey, "host-1")
	hostNonce, appNonce := testSessionNonces(0x31)
	otherHostNonce := bytes.Repeat([]byte{0x99}, KeySize)
	otherAppNonce := bytes.Repeat([]byte{0x88}, KeySize)

	// Invalid nonce lengths rejected by NewSessionCipher.
	if _, err := NewSessionCipher(hostKey, "req-n", 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, []byte{1}, appNonce); err == nil {
		t.Fatal("expected short host_nonce to fail")
	}
	if _, err := NewSessionCipher(hostKey, "req-n", 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, []byte{1}); err == nil {
		t.Fatal("expected short app_nonce to fail")
	}

	appCipher, err := NewSessionCipher(hostKey, "req-n", 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher app: %v", err)
	}
	hostCipher, err := NewSessionCipher(hostKey, "req-n", 1, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher host: %v", err)
	}

	// Seal rejects StartCommand with mismatched host_nonce or app_nonce without advancing seq.
	if _, err := appCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      80,
			Rows:      24,
			HostNonce: otherHostNonce,
			AppNonce:  appNonce,
		}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED); err == nil {
		t.Fatal("expected Seal to reject mismatched StartCommand.HostNonce")
	}
	if _, err := appCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      80,
			Rows:      24,
			HostNonce: hostNonce,
			AppNonce:  otherAppNonce,
		}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED); err == nil {
		t.Fatal("expected Seal to reject mismatched StartCommand.AppNonce")
	}

	// Valid StartCommand still gets seq=1.
	wfStart, err := appCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      80,
			Rows:      24,
			HostNonce: hostNonce,
			AppNonce:  appNonce,
		}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("Seal valid StartCommand: %v", err)
	}
	if wfStart.Envelope.Seq != 1 {
		t.Fatalf("expected seq 1 after rejected Seals, got %d", wfStart.Envelope.Seq)
	}

	// Tampered WireFrame.HostNonce or WireFrame.AppNonce rejected before decrypting without advancing recvSeq.
	tamperHost := proto.Clone(wfStart).(*pb.WireFrame)
	tamperHost.HostNonce = otherHostNonce
	if _, err := hostCipher.Open(tamperHost); err == nil {
		t.Fatal("expected Open to reject mismatched WireFrame.HostNonce")
	}
	tamperApp := proto.Clone(wfStart).(*pb.WireFrame)
	tamperApp.AppNonce = otherAppNonce
	if _, err := hostCipher.Open(tamperApp); err == nil {
		t.Fatal("expected Open to reject mismatched WireFrame.AppNonce")
	}

	// Different session nonces cannot decrypt wfStart even with matching requestID/attempt.
	otherSessionHost, err := NewSessionCipher(hostKey, "req-n", 1, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, otherHostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher otherSessionHost: %v", err)
	}
	if _, err := otherSessionHost.Open(wfStart); err == nil {
		t.Fatal("expected different host_nonce session to reject frame")
	}
	rewrittenToOther := proto.Clone(wfStart).(*pb.WireFrame)
	rewrittenToOther.HostNonce = otherHostNonce
	if _, err := otherSessionHost.Open(rewrittenToOther); err == nil {
		t.Fatal("expected rewritten WireFrame.HostNonce to fail subkey/AAD decryption")
	}

	// Valid wfStart still opens on seq 1.
	if _, err := hostCipher.Open(wfStart); err != nil {
		t.Fatalf("Open valid wfStart: %v", err)
	}

	// Even if a compromised sender seals a StartCommand with wrong inner nonces under valid outer AAD/subkey,
	// Open rejects the inner StartCommand nonce mismatch!
	sendKey, _ := hkdf.Key(sha256.New, hostKey, nil, fmt.Sprintf("agent-access/v1/session/req-n/1/app_to_host/%x/%x", hostNonce, appNonce), KeySize)
	aead, _ := newAESGCM(sendKey)
	badStartPlain, _ := proto.Marshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      80,
			Rows:      24,
			HostNonce: otherHostNonce,
			AppNonce:  appNonce,
		}},
	})
	badStartCT := aead.Seal(nil, counterNonce(2), badStartPlain, frameAAD("req-n", 1, "app_to_host", 2, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED, hostNonce, appNonce))
	badStartWF := &pb.WireFrame{
		RequestId: "req-n",
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope: &pb.EncryptedEnvelope{
			Version:    protocol.EnvelopeVersionV1,
			Seq:        2,
			Ciphertext: badStartCT,
		},
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	}
	if _, err := hostCipher.Open(badStartWF); err == nil {
		t.Fatal("expected Open to reject StartCommand with inner nonce mismatch")
	}
}

func TestSessionCipherTerminalOutcomeBinding(t *testing.T) {
	acctKey, _ := GenerateAccountKey()
	hostKey, _ := DeriveHostKey(acctKey, "host-1")
	hostNonce, appNonce := testSessionNonces(0x51)

	hostCipher, err := NewSessionCipher(hostKey, "req-outcome", 1, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher host: %v", err)
	}
	appCipher, err := NewSessionCipher(hostKey, "req-outcome", 1, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, hostNonce, appNonce)
	if err != nil {
		t.Fatalf("NewSessionCipher app: %v", err)
	}

	// Seal rejects mismatched ExitCode / TerminalOutcome combinations without advancing seq.
	badCases := []struct {
		name    string
		frame   *pb.SessionFrame
		outcome pb.CommandOutcome
	}{
		{
			name:    "exit 0 with FAILED",
			frame:   &pb.SessionFrame{Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 0}}},
			outcome: pb.CommandOutcome_COMMAND_OUTCOME_FAILED,
		},
		{
			name:    "exit 0 with UNSPECIFIED",
			frame:   &pb.SessionFrame{Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 0}}},
			outcome: pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED,
		},
		{
			name:    "exit 1 with COMPLETED",
			frame:   &pb.SessionFrame{Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 1}}},
			outcome: pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED,
		},
		{
			name:    "exit 1 with UNSPECIFIED",
			frame:   &pb.SessionFrame{Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 1}}},
			outcome: pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED,
		},
		{
			name:    "TerminalOutput with COMPLETED",
			frame:   &pb.SessionFrame{Payload: &pb.SessionFrame_TerminalOutput{TerminalOutput: &pb.TerminalOutput{Data: []byte("hi")}}},
			outcome: pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED,
		},
	}
	for _, tc := range badCases {
		if _, err := hostCipher.Seal(tc.frame, tc.outcome); err == nil {
			t.Fatalf("expected Seal error for %s", tc.name)
		}
	}

	// Valid TerminalOutput (seq 1) and CommandExited exit=0 (seq 2).
	wfOut, err := hostCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_TerminalOutput{TerminalOutput: &pb.TerminalOutput{Data: []byte("ok")}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED)
	if err != nil {
		t.Fatalf("seal TerminalOutput: %v", err)
	}

	// Relay tampering with TerminalOutcome on TerminalOutput fails AEAD decryption.
	tamperedOut := proto.Clone(wfOut).(*pb.WireFrame)
	tamperedOut.TerminalOutcome = pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED
	if _, err := appCipher.Open(tamperedOut); err == nil {
		t.Fatal("expected tampered terminal_outcome on TerminalOutput to fail AEAD decryption")
	}

	// Untampered frame still opens (recvSeq did not advance on tampered failure).
	if _, err := appCipher.Open(wfOut); err != nil {
		t.Fatalf("open valid seq 1 after rejected tamper: %v", err)
	}

	wfExit, err := hostCipher.Seal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 0}},
	}, pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED)
	if err != nil {
		t.Fatalf("seal CommandExited: %v", err)
	}
	tamperedExit := proto.Clone(wfExit).(*pb.WireFrame)
	tamperedExit.TerminalOutcome = pb.CommandOutcome_COMMAND_OUTCOME_FAILED
	if _, err := appCipher.Open(tamperedExit); err == nil {
		t.Fatal("expected tampered terminal_outcome on CommandExited to fail AEAD decryption")
	}
	if _, err := appCipher.Open(wfExit); err != nil {
		t.Fatalf("open valid seq 2 after rejected tamper: %v", err)
	}

	// Even if a compromised sender seals mismatched ExitCode/outcome directly with valid AAD,
	// Open rejects the invariant mismatch.
	sendKey, _ := hkdf.Key(sha256.New, hostKey, nil, fmt.Sprintf("agent-access/v1/session/req-outcome/1/host_to_app/%x/%x", hostNonce, appNonce), KeySize)
	aead, _ := newAESGCM(sendKey)
	mismatchPlain, _ := proto.Marshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 0}},
	})
	mismatchOutcome := pb.CommandOutcome_COMMAND_OUTCOME_FAILED
	mismatchCT := aead.Seal(nil, counterNonce(3), mismatchPlain, frameAAD("req-outcome", 1, "host_to_app", 3, mismatchOutcome, hostNonce, appNonce))
	mismatchWF := &pb.WireFrame{
		RequestId: "req-outcome",
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		Envelope: &pb.EncryptedEnvelope{
			Version:    protocol.EnvelopeVersionV1,
			Seq:        3,
			Ciphertext: mismatchCT,
		},
		TerminalOutcome: mismatchOutcome,
		HostNonce:       hostNonce,
		AppNonce:        appNonce,
	}
	if _, err := appCipher.Open(mismatchWF); err == nil {
		t.Fatal("expected Open to reject mismatched ExitCode=0 / COMMAND_OUTCOME_FAILED")
	}
}
