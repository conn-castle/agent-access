import AgentAccessProtocol
import CryptoKit
import Foundation

public final class SessionCipher: @unchecked Sendable {
    private let requestID: String
    private let attempt: UInt32
    private let sendDirection: Agentaccess_V1_FrameDirection
    private let recvDirection: Agentaccess_V1_FrameDirection
    private let sendLabel: String
    private let recvLabel: String
    private let hostNonce: Data
    private let appNonce: Data
    private let sendKey: SymmetricKey
    private let recvKey: SymmetricKey

    private let sendLock = NSLock()
    private var sendSeq: UInt64 = 0

    private let recvLock = NSLock()
    private var recvSeq: UInt64 = 0

    public init(
        hostKey: Data,
        requestID: String,
        attempt: UInt32,
        sendDirection: Agentaccess_V1_FrameDirection,
        hostNonce: Data,
        appNonce: Data
    ) throws {
        guard hostKey.count == E2EE.keySize else {
            throw AgentAccessE2EEError.invalidKeyLength(expected: E2EE.keySize, actual: hostKey.count)
        }
        guard !requestID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("request_id")
        }
        guard attempt >= 1 else {
            throw AgentAccessE2EEError.invalidAttempt("attempt must be >= 1")
        }
        guard hostNonce.count == E2EE.keySize else {
            throw AgentAccessE2EEError.invalidNonceLength(name: "host_nonce", expected: E2EE.keySize, actual: hostNonce.count)
        }
        guard appNonce.count == E2EE.keySize else {
            throw AgentAccessE2EEError.invalidNonceLength(name: "app_nonce", expected: E2EE.keySize, actual: appNonce.count)
        }

        let recvDirection: Agentaccess_V1_FrameDirection
        switch sendDirection {
        case .hostToApp:
            recvDirection = .appToHost
        case .appToHost:
            recvDirection = .hostToApp
        default:
            throw AgentAccessE2EEError.invalidFrameDirection("\(sendDirection)")
        }

        let sendLabel = try Self.directionLabel(sendDirection)
        let recvLabel = try Self.directionLabel(recvDirection)
        let hostNonceCopy = Data(hostNonce)
        let appNonceCopy = Data(appNonce)
        let hostNonceHex = hexEncode(hostNonceCopy)
        let appNonceHex = hexEncode(appNonceCopy)

        let hostSymKey = SymmetricKey(data: hostKey)
        self.sendKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: hostSymKey,
            salt: Data(),
            info: Data("agent-access/v1/session/\(requestID)/\(attempt)/\(sendLabel)/\(hostNonceHex)/\(appNonceHex)".utf8),
            outputByteCount: E2EE.keySize
        )
        self.recvKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: hostSymKey,
            salt: Data(),
            info: Data("agent-access/v1/session/\(requestID)/\(attempt)/\(recvLabel)/\(hostNonceHex)/\(appNonceHex)".utf8),
            outputByteCount: E2EE.keySize
        )

        self.requestID = requestID
        self.attempt = attempt
        self.sendDirection = sendDirection
        self.recvDirection = recvDirection
        self.sendLabel = sendLabel
        self.recvLabel = recvLabel
        self.hostNonce = hostNonceCopy
        self.appNonce = appNonceCopy
    }

    public func seal(
        _ frame: Agentaccess_V1_SessionFrame,
        outcome: Agentaccess_V1_CommandOutcome = .unspecified
    ) throws -> Agentaccess_V1_WireFrame {
        try validateSessionFrame(frame, dir: sendDirection)
        if case .startCommand(let sc) = frame.payload {
            guard constantTimeEqual(sc.hostNonce, hostNonce),
                  constantTimeEqual(sc.appNonce, appNonce) else {
                throw AgentAccessE2EEError.startCommandNonceMismatch
            }
        }
        try validateFrameOutcome(frame, outcome: outcome)
        let plaintext = try frame.serializedData()

        let (seq, ciphertext) = try sendLock.withLock {
            guard sendSeq < UInt64.max else {
                throw AgentAccessE2EEError.sequenceExhausted
            }
            let nextSeq = sendSeq + 1
            let aad = Self.frameAAD(
                requestID: requestID,
                attempt: attempt,
                dirLabel: sendLabel,
                seq: nextSeq,
                outcome: outcome,
                hostNonce: hostNonce,
                appNonce: appNonce
            )
            let ct = try sealGCM(plaintext, key: sendKey, seq: nextSeq, aad: aad)
            sendSeq = nextSeq
            return (nextSeq, ct)
        }

        var envelope = Agentaccess_V1_EncryptedEnvelope()
        envelope.version = ProtocolConstants.envelopeVersionV1
        envelope.seq = seq
        envelope.ciphertext = ciphertext

        var wireFrame = Agentaccess_V1_WireFrame()
        wireFrame.requestID = requestID
        wireFrame.attempt = attempt
        wireFrame.direction = sendDirection
        wireFrame.envelope = envelope
        wireFrame.terminalOutcome = outcome
        wireFrame.hostNonce = hostNonce
        wireFrame.appNonce = appNonce
        return wireFrame
    }

    public func open(_ wireFrame: Agentaccess_V1_WireFrame) throws -> Agentaccess_V1_SessionFrame {
        try validateWireFrame(wireFrame)
        guard wireFrame.requestID == requestID else {
            throw AgentAccessE2EEError.frameMetadataMismatch(
                "wire frame request_id mismatch: got \(wireFrame.requestID), want \(requestID)"
            )
        }
        guard wireFrame.attempt == attempt else {
            throw AgentAccessE2EEError.frameMetadataMismatch(
                "wire frame attempt mismatch: got \(wireFrame.attempt), want \(attempt)"
            )
        }
        guard wireFrame.direction == recvDirection else {
            throw AgentAccessE2EEError.frameMetadataMismatch(
                "wire frame direction mismatch: got \(wireFrame.direction), want \(recvDirection)"
            )
        }
        guard constantTimeEqual(wireFrame.hostNonce, hostNonce) else {
            throw AgentAccessE2EEError.frameMetadataMismatch("wire frame host_nonce mismatch")
        }
        guard constantTimeEqual(wireFrame.appNonce, appNonce) else {
            throw AgentAccessE2EEError.frameMetadataMismatch("wire frame app_nonce mismatch")
        }

        return try recvLock.withLock {
            guard recvSeq < UInt64.max else {
                throw AgentAccessE2EEError.sequenceExhausted
            }
            let expectedSeq = recvSeq + 1
            guard wireFrame.envelope.seq == expectedSeq else {
                throw AgentAccessE2EEError.sequenceMismatch(got: wireFrame.envelope.seq, expected: expectedSeq)
            }
            let aad = Self.frameAAD(
                requestID: requestID,
                attempt: attempt,
                dirLabel: recvLabel,
                seq: expectedSeq,
                outcome: wireFrame.terminalOutcome,
                hostNonce: hostNonce,
                appNonce: appNonce
            )
            let plaintext = try openGCM(
                wireFrame.envelope.ciphertext,
                key: recvKey,
                seq: expectedSeq,
                aad: aad
            )
            let expectedRecvDir = self.recvDirection
            let expectedHostNonce = self.hostNonce
            let expectedAppNonce = self.appNonce
            let frame = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: plaintext) { decoded in
                try validateSessionFrame(decoded, dir: expectedRecvDir)
                if case .startCommand(let sc) = decoded.payload {
                    guard constantTimeEqual(sc.hostNonce, expectedHostNonce),
                          constantTimeEqual(sc.appNonce, expectedAppNonce) else {
                        throw AgentAccessE2EEError.startCommandNonceMismatch
                    }
                }
                try validateFrameOutcome(decoded, outcome: wireFrame.terminalOutcome)
            }
            recvSeq = expectedSeq
            return frame
        }
    }

    // MARK: - Private Helpers

    private static func directionLabel(_ dir: Agentaccess_V1_FrameDirection) throws -> String {
        switch dir {
        case .hostToApp:
            return "host_to_app"
        case .appToHost:
            return "app_to_host"
        default:
            throw AgentAccessE2EEError.invalidFrameDirection("\(dir)")
        }
    }

    private static func frameAAD(
        requestID: String,
        attempt: UInt32,
        dirLabel: String,
        seq: UInt64,
        outcome: Agentaccess_V1_CommandOutcome,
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
        var outcomeBE = UInt32(bitPattern: Int32(outcome.rawValue)).bigEndian
        withUnsafeBytes(of: &outcomeBE) { out.append(contentsOf: $0) }
        appendLenPrefixed(&out, hostNonce)
        appendLenPrefixed(&out, appNonce)
        return out
    }
}

public final class AttemptTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var highestSeen: [String: UInt32] = [:]

    public init() {}

    public func claimNextAttempt(requestID: String, attempt: UInt32) throws {
        guard !requestID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("request_id")
        }
        guard attempt >= 1 else {
            throw AgentAccessE2EEError.invalidAttempt("attempt must be >= 1")
        }
        try lock.withLock {
            let highest = highestSeen[requestID] ?? 0
            guard attempt > highest else {
                throw AgentAccessE2EEError.attemptRejected(
                    requestID: requestID,
                    attempt: attempt,
                    highestSeen: highest
                )
            }
            highestSeen[requestID] = attempt
        }
    }
}
