import AgentAccessE2EE
import AgentAccessProtocol
import CryptoKit
import Foundation
import Testing

private func makeTestNonces(seed: UInt8) -> (hostNonce: Data, appNonce: Data) {
    (
        Data(repeating: seed, count: E2EE.keySize),
        Data(repeating: seed &+ 0x10, count: E2EE.keySize)
    )
}

private func makeValidRequestPayload() -> Agentaccess_V1_RequestPayload {
    var git = Agentaccess_V1_GitRepo()
    git.name = "agent-access"
    var proj = Agentaccess_V1_Project()
    proj.kind = .gitRepo(git)

    var req = Agentaccess_V1_Requester()
    req.kind = .unidentified(Agentaccess_V1_UnidentifiedCaller())

    var payload = Agentaccess_V1_RequestPayload()
    payload.command = ["gh", "auth", "login"]
    payload.reason = "Push branch for PR"
    payload.project = proj
    payload.requester = req
    payload.hostName = "devbox"
    return payload
}

private func makePairingCode() -> String {
    "2345-6789-ABCD-EFGH-JKMN"
}

private func makePubMAC(
    canonicalCode: String,
    lookupID: String,
    hostPub: Data,
    hostName: String
) -> Data {
    let authKey = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: Data(canonicalCode.utf8)),
        salt: Data(),
        info: Data("agent-access/v1/pair-auth".utf8),
        outputByteCount: E2EE.keySize
    )
    var msg = Data("agent-access/v1/pair-pub|".utf8)
    for part in [Data(lookupID.utf8), hostPub, Data(hostName.utf8)] {
        var len = UInt32(part.count).bigEndian
        withUnsafeBytes(of: &len) { msg.append(contentsOf: $0) }
        msg.append(part)
    }
    return Data(HMAC<SHA256>.authenticationCode(for: msg, using: authKey))
}

@Test func accountKeyTokenAndHostKeyDerivation() throws {
    let acct1 = try E2EE.generateAccountKey()
    let acct2 = try E2EE.generateAccountKey()
    #expect(acct1.count == E2EE.keySize)
    #expect(acct2.count == E2EE.keySize)
    #expect(acct1 != acct2)

    let (token, hash) = try E2EE.generateOpaqueToken()
    #expect(!token.isEmpty)
    #expect(!token.contains("="))
    #expect(!token.contains("+"))
    #expect(!token.contains("/"))
    #expect(hash == E2EE.hashToken(token))
    #expect(hash.count == E2EE.keySize)

    let keyID1 = try E2EE.accountKeyID(acct1)
    let keyID2 = try E2EE.accountKeyID(acct1)
    #expect(keyID1 == keyID2)
    #expect(keyID1.count == 64)
    #expect(keyID1 == keyID1.lowercased())

    let hostA = try E2EE.deriveHostKey(accountKey: acct1, hostID: "host-a")
    let hostB = try E2EE.deriveHostKey(accountKey: acct1, hostID: "host-b")
    #expect(hostA.count == E2EE.keySize)
    #expect(hostA != hostB)
    #expect(hostA != acct1)

    #expect(throws: AgentAccessE2EEError.self) {
        _ = try E2EE.accountKeyID(Data([1, 2, 3]))
    }
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try E2EE.deriveHostKey(accountKey: Data([1, 2, 3]), hostID: "host-a")
    }
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try E2EE.deriveHostKey(accountKey: acct1, hostID: "")
    }
}

@Test func requestPayloadSealOpenAndAADBinding() throws {
    let acctKey = try E2EE.generateAccountKey()
    let hostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: "host-1")
    let otherHostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: "host-2")
    let payload = makeValidRequestPayload()

    let envelope = try E2EE.sealRequestPayload(
        hostKey: hostKey,
        requestID: "req-1",
        hostID: "host-1",
        payload: payload
    )
    #expect(envelope.version == ProtocolConstants.envelopeVersionV1)
    #expect(envelope.salt.count == E2EE.keySize)

    let envelope2 = try E2EE.sealRequestPayload(
        hostKey: hostKey,
        requestID: "req-1",
        hostID: "host-1",
        payload: payload
    )
    #expect(envelope.salt != envelope2.salt)
    #expect(envelope.ciphertext != envelope2.ciphertext)

    let decoded = try E2EE.openRequestPayload(
        hostKey: hostKey,
        requestID: "req-1",
        hostID: "host-1",
        envelope: envelope
    )
    #expect(decoded == payload)

    // Wrong key, wrong requestID, wrong hostID, wrong purpose, and tampered salt all fail.
    #expect(throws: Error.self) {
        _ = try E2EE.openRequestPayload(hostKey: otherHostKey, requestID: "req-1", hostID: "host-1", envelope: envelope)
    }
    #expect(throws: Error.self) {
        _ = try E2EE.openRequestPayload(hostKey: hostKey, requestID: "req-2", hostID: "host-1", envelope: envelope)
    }
    #expect(throws: Error.self) {
        _ = try E2EE.openRequestPayload(hostKey: hostKey, requestID: "req-1", hostID: "host-2", envelope: envelope)
    }
    #expect(throws: Error.self) {
        _ = try E2EE.openStandalone(hostKey: hostKey, purpose: "other-purpose", requestID: "req-1", hostID: "host-1", envelope: envelope)
    }

    var tamperedSalt = envelope
    tamperedSalt.salt[0] ^= 0xFF
    #expect(throws: Error.self) {
        _ = try E2EE.openRequestPayload(hostKey: hostKey, requestID: "req-1", hostID: "host-1", envelope: tamperedSalt)
    }
}

@Test func denyReasonSealOpenAndDomainSeparation() throws {
    let acctKey = try E2EE.generateAccountKey()
    let hostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: "host-1")
    let otherHostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: "host-2")
    var payload = Agentaccess_V1_DenyReasonPayload()
    payload.reason = "Wrong AWS account; retry with the prod profile."

    let envelope = try E2EE.sealDenyReason(hostKey: hostKey, requestID: "req-1", hostID: "host-1", payload: payload)
    try validateSealedEnvelope(envelope)
    #expect(envelope.ciphertext.range(of: Data("AWS".utf8)) == nil)
    let decoded = try E2EE.openDenyReason(hostKey: hostKey, requestID: "req-1", hostID: "host-1", envelope: envelope)
    #expect(decoded == payload)

    // Bound to host key, requestID, hostID, and the deny-reason purpose.
    #expect(throws: Error.self) {
        _ = try E2EE.openDenyReason(hostKey: otherHostKey, requestID: "req-1", hostID: "host-1", envelope: envelope)
    }
    #expect(throws: Error.self) {
        _ = try E2EE.openDenyReason(hostKey: hostKey, requestID: "req-2", hostID: "host-1", envelope: envelope)
    }
    #expect(throws: Error.self) {
        _ = try E2EE.openDenyReason(hostKey: hostKey, requestID: "req-1", hostID: "host-2", envelope: envelope)
    }
    #expect(throws: Error.self) {
        _ = try E2EE.openStandalone(
            hostKey: hostKey, purpose: E2EE.purposeRequestPayload, requestID: "req-1", hostID: "host-1", envelope: envelope
        )
    }

    // Invalid payloads are rejected on seal and, when sealed by a non-conforming peer, on open.
    for reason in ["", "  \n ", String(repeating: "x", count: ProtocolConstants.maxReasonRunes + 1)] {
        var bad = Agentaccess_V1_DenyReasonPayload()
        bad.reason = reason
        #expect(throws: ProtocolValidationError.self) {
            _ = try E2EE.sealDenyReason(hostKey: hostKey, requestID: "req-1", hostID: "host-1", payload: bad)
        }
        let badEnvelope = try E2EE.sealStandalone(
            hostKey: hostKey,
            purpose: E2EE.purposeDenyReason,
            requestID: "req-1",
            hostID: "host-1",
            plaintext: try bad.serializedData()
        )
        #expect(throws: ProtocolValidationError.self) {
            _ = try E2EE.openDenyReason(hostKey: hostKey, requestID: "req-1", hostID: "host-1", envelope: badEnvelope)
        }
    }
}

@Test func pairingCodeNormalizationAndURIParsing() throws {
    let canonical = try PairingCrypto.normalizePairingCode("2345-6789-abcd-efgh-jkmn")
    #expect(canonical == "23456789ABCDEFGHJKMN")

    // Crockford aliases: I/L -> 1, O -> 0, whitespace ignored.
    let aliased = try PairingCrypto.normalizePairingCode("i l o 5 6789 abcd efgh jkmn")
    #expect(aliased == "11056789ABCDEFGHJKMN")

    // URI parsing accepts both raw code and agent-access://pair?code=...
    let uri = "AGENT-ACCESS://pair?code=2345-6789-abcd-efgh-jkmn"
    #expect(try PairingCrypto.parsePairingURI(uri) == canonical)
    #expect(try PairingCrypto.parsePairingURI("2345-6789-ABCD-EFGH-JKMN") == canonical)

    // normalizePairingCode rejects raw URI characters.
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try PairingCrypto.normalizePairingCode(uri)
    }

    // Invalid URIs and codes are rejected.
    #expect(throws: Error.self) {
        _ = try PairingCrypto.parsePairingURI("agent-access://other?code=\(canonical)")
    }
    #expect(throws: Error.self) {
        _ = try PairingCrypto.parsePairingURI("agent-access://pair/extra?code=\(canonical)")
    }
    #expect(throws: Error.self) {
        _ = try PairingCrypto.parsePairingURI("https://pair?code=\(canonical)")
    }
    #expect(throws: Error.self) {
        _ = try PairingCrypto.normalizePairingCode("2345-6789")
    }
    #expect(throws: Error.self) {
        _ = try PairingCrypto.normalizePairingCode("2345-6789-ABCD-EFGH-JKM!")
    }
}

@Test func pairingCryptoRoundTripAndMITMRejection() throws {
    let code = makePairingCode()
    let uri = "agent-access://pair?code=\(code)"
    let canonical = try PairingCrypto.normalizePairingCode(code)
    let lookupID = try PairingCrypto.pairingLookupID(code: uri)
    #expect(lookupID == (try PairingCrypto.pairingLookupID(code: canonical)))

    let hostPriv = Curve25519.KeyAgreement.PrivateKey()
    let hostPub = hostPriv.publicKey.rawRepresentation
    let hostName = "macbook-pro"
    let pubMAC = makePubMAC(canonicalCode: canonical, lookupID: lookupID, hostPub: hostPub, hostName: hostName)

    try PairingCrypto.verifyPairingPubMAC(code: code, lookupID: lookupID, hostPub: hostPub, hostName: hostName, mac: pubMAC)

    var view = Agentaccess_V1_PairingSessionView()
    view.lookupID = lookupID
    view.hostEphemeralPub = hostPub
    view.pubMac = pubMAC
    view.hostName = hostName
    view.expiresAt = 9_999_999_999

    let acctKey = try E2EE.generateAccountKey()
    let hostID = "host-pair-1"
    let hostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: hostID)
    let (hostToken, _) = try E2EE.generateOpaqueToken()

    var secret = Agentaccess_V1_PairingSecretPayload()
    secret.hostID = hostID
    secret.hostKey = hostKey
    secret.hostToken = hostToken
    secret.userID = "user-123"

    // MITM substitutes host ephemeral key -> rejected before sealing.
    var mitmPubView = view
    mitmPubView.hostEphemeralPub = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try PairingCrypto.sealPairingSecret(code: code, view: mitmPubView, secret: secret)
    }

    // MITM spoofs hostName -> rejected before sealing.
    var mitmNameView = view
    mitmNameView.hostName = "evil-host"
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try PairingCrypto.sealPairingSecret(code: code, view: mitmNameView, secret: secret)
    }

    // Valid seal and open via URI/code.
    let (enc, ciphertext) = try PairingCrypto.sealPairingSecret(code: uri, view: view, secret: secret)
    let opened = try PairingCrypto.openPairingSecret(
        code: code,
        privateKey: hostPriv,
        lookupID: lookupID,
        hostID: hostID,
        pubMAC: pubMAC,
        enc: enc,
        ciphertext: ciphertext
    )
    #expect(opened == secret)

    // Wrong hostID AAD fails open.
    #expect(throws: Error.self) {
        _ = try PairingCrypto.openPairingSecret(
            code: code,
            privateKey: hostPriv,
            lookupID: lookupID,
            hostID: "wrong-host-id",
            pubMAC: pubMAC,
            enc: enc,
            ciphertext: ciphertext
        )
    }

    // Wrong pairing code fails open.
    #expect(throws: Error.self) {
        _ = try PairingCrypto.openPairingSecret(
            code: "9999-8888-7777-6666-5555",
            privateKey: hostPriv,
            lookupID: lookupID,
            hostID: hostID,
            pubMAC: pubMAC,
            enc: enc,
            ciphertext: ciphertext
        )
    }
}

@Test func sessionCipherMonotonicReplayReorderDirectionAndAttempts() throws {
    let acctKey = try E2EE.generateAccountKey()
    let hostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: "host-1")
    let (hostNonce, appNonce) = makeTestNonces(seed: 0x11)

    let appCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: "req-1",
        attempt: 1,
        sendDirection: .appToHost,
        hostNonce: hostNonce,
        appNonce: appNonce
    )
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: "req-1",
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: appNonce
    )

    var start = Agentaccess_V1_StartCommand()
    start.cols = 100
    start.rows = 30
    start.hostNonce = hostNonce
    start.appNonce = appNonce
    var f1 = Agentaccess_V1_SessionFrame()
    f1.payload = .startCommand(start)

    var stdin = Agentaccess_V1_StdinInput()
    stdin.data = Data("otp-123\n".utf8)
    var f2 = Agentaccess_V1_SessionFrame()
    f2.payload = .stdinInput(stdin)

    let wf1 = try appCipher.seal(f1)
    let wf2 = try appCipher.seal(f2)
    #expect(wf1.envelope.seq == 1)
    #expect(wf2.envelope.seq == 2)

    // Out-of-order seq 2 before seq 1 rejected without advancing recvSeq.
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try hostCipher.open(wf2)
    }

    // In-order seq 1 succeeds.
    let opened1 = try hostCipher.open(wf1)
    #expect(opened1 == f1)

    // Replay of seq 1 rejected.
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try hostCipher.open(wf1)
    }

    // In-order seq 2 succeeds.
    let opened2 = try hostCipher.open(wf2)
    #expect(opened2 == f2)

    // Cross-direction reflection rejected.
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try appCipher.open(wf1)
    }

    // Cross-attempt rejected, even if outer attempt header is rewritten.
    let hostAttempt2 = try SessionCipher(
        hostKey: hostKey,
        requestID: "req-1",
        attempt: 2,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: appNonce
    )
    #expect(throws: Error.self) {
        _ = try hostAttempt2.open(wf1)
    }
    var forgedAttempt = wf1
    forgedAttempt.attempt = 2
    #expect(throws: Error.self) {
        _ = try hostAttempt2.open(forgedAttempt)
    }
}

@Test func sessionCipherNonceChecksAndTerminalOutcomeBinding() throws {
    let acctKey = try E2EE.generateAccountKey()
    let hostKey = try E2EE.deriveHostKey(accountKey: acctKey, hostID: "host-1")
    let (hostNonce, appNonce) = makeTestNonces(seed: 0x31)
    let otherNonce = Data(repeating: 0x99, count: E2EE.keySize)

    #expect(throws: AgentAccessE2EEError.self) {
        _ = try SessionCipher(hostKey: hostKey, requestID: "req", attempt: 0, sendDirection: .appToHost, hostNonce: hostNonce, appNonce: appNonce)
    }
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try SessionCipher(hostKey: hostKey, requestID: "req", attempt: 1, sendDirection: .unspecified, hostNonce: hostNonce, appNonce: appNonce)
    }
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try SessionCipher(hostKey: hostKey, requestID: "req", attempt: 1, sendDirection: .appToHost, hostNonce: Data([1]), appNonce: appNonce)
    }

    let appCipher = try SessionCipher(hostKey: hostKey, requestID: "req-o", attempt: 1, sendDirection: .appToHost, hostNonce: hostNonce, appNonce: appNonce)
    let hostCipher = try SessionCipher(hostKey: hostKey, requestID: "req-o", attempt: 1, sendDirection: .hostToApp, hostNonce: hostNonce, appNonce: appNonce)

    // Mismatched StartCommand nonces rejected without advancing sendSeq.
    var badStart = Agentaccess_V1_StartCommand()
    badStart.cols = 80
    badStart.rows = 24
    badStart.hostNonce = otherNonce
    badStart.appNonce = appNonce
    var badStartFrame = Agentaccess_V1_SessionFrame()
    badStartFrame.payload = .startCommand(badStart)
    #expect(throws: AgentAccessE2EEError.self) {
        _ = try appCipher.seal(badStartFrame)
    }

    // Mismatched terminal_outcome rejected without advancing sendSeq.
    var ceZero = Agentaccess_V1_CommandExited()
    ceZero.exitCode = 0
    var exitZeroFrame = Agentaccess_V1_SessionFrame()
    exitZeroFrame.payload = .commandExited(ceZero)
    #expect(throws: Error.self) {
        _ = try hostCipher.seal(exitZeroFrame, outcome: .failed)
    }
    #expect(throws: Error.self) {
        _ = try hostCipher.seal(exitZeroFrame, outcome: .unspecified)
    }

    var cu = Agentaccess_V1_CapturedURL()
    cu.url = "https://example.com/auth"
    cu.source = "shim"
    var cuFrame = Agentaccess_V1_SessionFrame()
    cuFrame.payload = .capturedURL(cu)
    #expect(throws: Error.self) {
        _ = try hostCipher.seal(cuFrame, outcome: .completed)
    }

    // Valid CapturedURL still gets seq = 1.
    let wfCU = try hostCipher.seal(cuFrame)
    #expect(wfCU.envelope.seq == 1)

    // Tampered outcome or nonces on WireFrame rejected without advancing recvSeq.
    var tamperedOutcome = wfCU
    tamperedOutcome.terminalOutcome = .completed
    #expect(throws: Error.self) {
        _ = try appCipher.open(tamperedOutcome)
    }
    var tamperedNonce = wfCU
    tamperedNonce.hostNonce = otherNonce
    #expect(throws: Error.self) {
        _ = try appCipher.open(tamperedNonce)
    }

    // Original wfCU opens cleanly on seq = 1.
    #expect(try appCipher.open(wfCU) == cuFrame)

    // Valid CommandExited with .completed opens cleanly on seq = 2.
    let wfExit = try hostCipher.seal(exitZeroFrame, outcome: .completed)
    #expect(wfExit.envelope.seq == 2)
    #expect(try appCipher.open(wfExit) == exitZeroFrame)
}

@Test func attemptTrackerMonotonicAndConcurrencySafe() async throws {
    let tracker = AttemptTracker()

    #expect(throws: AgentAccessE2EEError.self) {
        try tracker.claimNextAttempt(requestID: "", attempt: 1)
    }
    #expect(throws: AgentAccessE2EEError.self) {
        try tracker.claimNextAttempt(requestID: "req-1", attempt: 0)
    }

    try tracker.claimNextAttempt(requestID: "req-1", attempt: 1)
    #expect(throws: AgentAccessE2EEError.self) {
        try tracker.claimNextAttempt(requestID: "req-1", attempt: 1)
    }

    // Skipping ahead is allowed; anything <= highestSeen is rejected.
    try tracker.claimNextAttempt(requestID: "req-1", attempt: 3)
    #expect(throws: AgentAccessE2EEError.self) {
        try tracker.claimNextAttempt(requestID: "req-1", attempt: 2)
    }
    #expect(throws: AgentAccessE2EEError.self) {
        try tracker.claimNextAttempt(requestID: "req-1", attempt: 3)
    }

    // Separate request IDs are independent.
    try tracker.claimNextAttempt(requestID: "req-2", attempt: 1)

    // Concurrent claims for the same attempt number allow exactly one winner.
    let successes = await withTaskGroup(of: Int.self, returning: Int.self) { group in
        for _ in 0..<32 {
            group.addTask {
                do {
                    try tracker.claimNextAttempt(requestID: "req-concurrent", attempt: 1)
                    return 1
                } catch {
                    return 0
                }
            }
        }
        var total = 0
        for await won in group {
            total += won
        }
        return total
    }
    #expect(successes == 1)
}
