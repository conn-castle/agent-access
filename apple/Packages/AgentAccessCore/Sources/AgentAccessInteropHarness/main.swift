import AgentAccessE2EE
import AgentAccessProtocol
import CryptoKit
import Foundation

struct InteropError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

func hexToData(_ hex: String) throws -> Data {
    guard hex.count % 2 == 0 else {
        throw InteropError("odd hex length: \(hex.count)")
    }
    var data = Data()
    data.reserveCapacity(hex.count / 2)
    var i = hex.startIndex
    while i < hex.endIndex {
        let next = hex.index(i, offsetBy: 2)
        guard let byte = UInt8(hex[i..<next], radix: 16) else {
            throw InteropError("invalid hex byte: \(hex[i..<next])")
        }
        data.append(byte)
        i = next
    }
    return data
}

func dataToHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func assertRejected(_ name: String, _ block: () throws -> Void) throws {
    do {
        try block()
    } catch {
        return
    }
    throw InteropError("Swift unexpectedly accepted negative fixture \(name)")
}

func run() throws {
    guard CommandLine.arguments.count >= 2 else {
        throw InteropError("usage: AgentAccessInteropHarness <input.json>")
    }
    let inputPath = CommandLine.arguments[1]
    let inputData = try Data(contentsOf: URL(fileURLWithPath: inputPath))
    guard let input = try JSONSerialization.jsonObject(with: inputData) as? [String: String] else {
        throw InteropError("input JSON must be a [String: String] dictionary")
    }

    func require(_ key: String) throws -> String {
        guard let val = input[key] else {
            throw InteropError("missing input key: \(key)")
        }
        return val
    }

    let pairingCode = try require("pairing_code")
    let pairingURI = try require("pairing_uri")
    let lookupID = try require("lookup_id")
    let hostPub = try hexToData(require("host_pub"))
    let hostName = try require("host_name")
    let expectedPubMAC = try hexToData(require("expected_pub_mac"))
    let acctKey = try hexToData(require("acct_key"))
    let hostID = try require("host_id")
    let reqID = try require("req_id")
    let reqEnvBytes = try hexToData(require("req_env"))
    let denyEnvBytes = try hexToData(require("deny_env"))
    let secretPlaintext = try hexToData(require("secret_plaintext"))
    guard let attempt = UInt32(try require("attempt")) else {
        throw InteropError("invalid attempt")
    }
    let hostNonce = try hexToData(require("host_nonce"))
    let appNonce = try hexToData(require("app_nonce"))
    let hostWF1Bytes = try hexToData(require("host_wf_1"))
    let hostWF2Bytes = try hexToData(require("host_wf_2"))
    let hostWF3Bytes = try hexToData(require("host_wf_3"))
    let appPlain1 = try hexToData(require("app_plain_1"))
    let appPlain2 = try hexToData(require("app_plain_2"))

    let pairingCode2 = try require("pairing_code_2")
    let hostPriv2 = try hexToData(require("host_priv_2"))
    let lookupID2 = try require("lookup_id_2")
    let pubMAC2 = try hexToData(require("pub_mac_2"))
    let enc2 = try hexToData(require("enc_2"))
    let ct2 = try hexToData(require("ct_2"))

    // 1. AccountKeyID & DeriveHostKey
    let keyID = try E2EE.accountKeyID(acctKey)
    let hostKeyData = try E2EE.deriveHostKey(accountKey: acctKey, hostID: hostID)

    // 2. Pairing code normalization, URI parsing, LookupID, and VerifyPairingPubMAC
    let normalizedFromCode = try PairingCrypto.normalizePairingCode(pairingCode)
    let normalizedFromURI = try PairingCrypto.parsePairingURI(pairingURI)
    guard normalizedFromCode == normalizedFromURI else {
        throw InteropError("pairing code vs URI normalization mismatch")
    }
    let derivedLookupID = try PairingCrypto.pairingLookupID(code: pairingURI)
    guard derivedLookupID == lookupID else {
        throw InteropError("lookup_id mismatch: got \(derivedLookupID), want \(lookupID)")
    }
    try PairingCrypto.verifyPairingPubMAC(
        code: pairingCode,
        lookupID: lookupID,
        hostPub: hostPub,
        hostName: hostName,
        mac: expectedPubMAC
    )

    // 3. Bidirectional HPKE pairing
    // 3a. Swift -> Go: SealPairingSecret
    var view = Agentaccess_V1_PairingSessionView()
    view.lookupID = lookupID
    view.hostEphemeralPub = hostPub
    view.pubMac = expectedPubMAC
    view.hostName = hostName
    view.expiresAt = 9_999_999_999

    let secret = try StrictProtobuf.decode(
        Agentaccess_V1_PairingSecretPayload.self,
        from: secretPlaintext,
        validate: validatePairingSecretPayload
    )
    let (hpkeEnc, hpkeCT) = try PairingCrypto.sealPairingSecret(code: pairingURI, view: view, secret: secret)

    // 3b. Go -> Swift: OpenPairingSecret
    let priv2 = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hostPriv2)
    let openedSecret2 = try PairingCrypto.openPairingSecret(
        code: pairingCode2,
        privateKey: priv2,
        lookupID: lookupID2,
        hostID: hostID,
        pubMAC: pubMAC2,
        enc: enc2,
        ciphertext: ct2
    )
    let openedSecret2Bytes = try openedSecret2.serializedData()

    // 4. RequestPayload: Go -> Swift OpenRequestPayload & Swift -> Go SealRequestPayload
    let reqEnv = try StrictProtobuf.decode(
        Agentaccess_V1_SealedEnvelope.self,
        from: reqEnvBytes,
        validate: validateSealedEnvelope
    )
    let decodedReq = try E2EE.openRequestPayload(
        hostKey: hostKeyData,
        requestID: reqID,
        hostID: hostID,
        envelope: reqEnv
    )
    guard decodedReq.command == ["gh", "auth", "login"], decodedReq.hostName == "swift-interop-host" else {
        throw InteropError("decoded RequestPayload content mismatch")
    }
    let openedReqBytes = try decodedReq.serializedData()
    let swiftSealedReqEnv = try E2EE.sealRequestPayload(
        hostKey: hostKeyData,
        requestID: reqID,
        hostID: hostID,
        payload: decodedReq
    )
    let swiftSealedReqEnvBytes = try swiftSealedReqEnv.serializedData()

    // 4b. DenyReasonPayload: Go -> Swift openDenyReason & Swift -> Go sealDenyReason
    let denyEnv = try StrictProtobuf.decode(
        Agentaccess_V1_SealedEnvelope.self,
        from: denyEnvBytes,
        validate: validateSealedEnvelope
    )
    let decodedDeny = try E2EE.openDenyReason(
        hostKey: hostKeyData,
        requestID: reqID,
        hostID: hostID,
        envelope: denyEnv
    )
    try assertRejected("deny_env_opened_as_request_payload") {
        _ = try E2EE.openRequestPayload(hostKey: hostKeyData, requestID: reqID, hostID: hostID, envelope: denyEnv)
    }
    let swiftSealedDenyEnvBytes = try E2EE.sealDenyReason(
        hostKey: hostKeyData,
        requestID: reqID,
        hostID: hostID,
        payload: decodedDeny
    ).serializedData()

    // 5. Bidirectional SessionCipher frames bound to hostNonce + appNonce
    let appCipher = try SessionCipher(
        hostKey: hostKeyData,
        requestID: reqID,
        attempt: attempt,
        sendDirection: .appToHost,
        hostNonce: hostNonce,
        appNonce: appNonce
    )

    let hostWF1 = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hostWF1Bytes, validate: validateWireFrame)
    let hostWF2 = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hostWF2Bytes, validate: validateWireFrame)
    let hostWF3 = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: hostWF3Bytes, validate: validateWireFrame)

    // 5a. Open seq 1 (TerminalOutput)
    let decodedHost1 = try appCipher.open(hostWF1)
    guard case .terminalOutput(let to) = decodedHost1.payload,
          to.data == Data("Open auth URL\r\n".utf8) else {
        throw InteropError("decoded hostFrame1 mismatch")
    }

    // Tampering terminal_outcome or host_nonce on seq 2 must fail AEAD open without advancing recvSeq!
    var tamperedOutcomeWF = hostWF2
    tamperedOutcomeWF.terminalOutcome = .completed
    try assertRejected("tampered_terminal_outcome_on_captured_url") {
        _ = try appCipher.open(tamperedOutcomeWF)
    }

    var tamperedNonceWF = hostWF2
    tamperedNonceWF.hostNonce = Data(repeating: 0xFF, count: E2EE.keySize)
    try assertRejected("tampered_host_nonce") {
        _ = try appCipher.open(tamperedNonceWF)
    }

    // 5b. Open seq 2 (CapturedURL) - confirms recvSeq stayed at 1 across failed opens
    let decodedHost2 = try appCipher.open(hostWF2)
    guard case .capturedURL(let cu) = decodedHost2.payload,
          cu.url == "https://github.com/login/device",
          cu.source == "shim" else {
        throw InteropError("decoded hostFrame2 (CapturedURL) mismatch")
    }

    // Tampering terminal_outcome on CommandExited must fail AEAD open without advancing recvSeq!
    var tamperedExitWF = hostWF3
    tamperedExitWF.terminalOutcome = .failed
    try assertRejected("tampered_terminal_outcome_on_command_exited") {
        _ = try appCipher.open(tamperedExitWF)
    }

    // 5c. Open seq 3 (CommandExited)
    let decodedHost3 = try appCipher.open(hostWF3)
    guard case .commandExited(let ce) = decodedHost3.payload, ce.exitCode == 0 else {
        throw InteropError("decoded hostFrame3 (CommandExited) mismatch")
    }

    // 5d. Seal APP_TO_HOST frames via SessionCipher
    let appFrame1 = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: appPlain1) {
        try validateSessionFrame($0, dir: .appToHost)
    }
    let appFrame2 = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: appPlain2) {
        try validateSessionFrame($0, dir: .appToHost)
    }
    let appWF1 = try appCipher.seal(appFrame1)
    let appWF2 = try appCipher.seal(appFrame2)

    // 6. Shared forward-compat and negative wire fixture parity checks via StrictProtobuf
    for key in ["fwd_req_unknown", "fwd_req_nested_unknown"] {
        let raw = try hexToData(require(key))
        let fwdDecoded = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: raw, validate: validateRequestPayload)
        guard fwdDecoded.reason == decodedReq.reason, fwdDecoded.hostName == decodedReq.hostName else {
            throw InteropError("Swift forward-compat fixture \(key) decoded mismatch")
        }
    }

    for key in [
        "bad_req_missing_project",
        "bad_req_reason_500_graphemes",
        "bad_req_reason_251_graphemes",
        "bad_req_account_61_graphemes",
        "bad_req_conflicting_project_oneof",
    ] {
        let raw = try hexToData(require(key))
        try assertRejected(key) {
            _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: raw, validate: validateRequestPayload)
        }
    }

    for (key, dir) in [
        ("bad_frame_unknown_variant", Agentaccess_V1_FrameDirection.hostToApp),
        ("bad_frame_empty", .hostToApp),
        ("bad_frame_conflicting_oneof", .appToHost),
        ("bad_frame_duplicate_oneof", .appToHost),
        ("bad_frame_start_bad_host_nonce", .appToHost),
        ("bad_frame_start_bad_app_nonce", .appToHost),
        ("bad_frame_resize_overflow", .appToHost),
        ("bad_frame_loopback_zero_status", .hostToApp),
    ] {
        let raw = try hexToData(require(key))
        try assertRejected(key) {
            _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: raw) {
                try validateSessionFrame($0, dir: dir)
            }
        }
    }

    for key in [
        "bad_wire_unknown_dir",
        "bad_wire_unknown_outcome",
        "bad_wire_bad_host_nonce",
        "bad_wire_bad_app_nonce",
    ] {
        let raw = try hexToData(require(key))
        try assertRejected(key) {
            _ = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: raw, validate: validateWireFrame)
        }
    }

    let result: [String: String] = [
        "key_id": keyID,
        "host_key": dataToHex(hostKeyData),
        "hpke_enc": dataToHex(hpkeEnc),
        "hpke_ct": dataToHex(hpkeCT),
        "opened_secret2": dataToHex(openedSecret2Bytes),
        "opened_req": dataToHex(openedReqBytes),
        "swift_req_env": dataToHex(swiftSealedReqEnvBytes),
        "swift_deny_env": dataToHex(swiftSealedDenyEnvBytes),
        "opened_host_1": dataToHex(try decodedHost1.serializedData()),
        "opened_host_2": dataToHex(try decodedHost2.serializedData()),
        "opened_host_3": dataToHex(try decodedHost3.serializedData()),
        "app_wf_1": dataToHex(try appWF1.serializedData()),
        "app_wf_2": dataToHex(try appWF2.serializedData()),
    ]
    let jsonData = try JSONSerialization.data(withJSONObject: result)
    guard let jsonText = String(data: jsonData, encoding: .utf8) else {
        throw InteropError("failed to encode JSON output")
    }
    print(jsonText)
}

try run()
