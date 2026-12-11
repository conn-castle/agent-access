import AgentAccessProtocol
import CryptoKit
import Foundation
import Security

public enum E2EE {
    public static let keySize = 32
    public static let nonceSize = 12

    public static func generateAccountKey() throws -> Data {
        try randomBytes(count: keySize)
    }

    public static func generateOpaqueToken() throws -> (token: String, hash: Data) {
        let raw = try randomBytes(count: keySize)
        let token = base64URLEncode(raw)
        return (token: token, hash: hashToken(token))
    }

    public static func hashToken(_ token: String) -> Data {
        Data(SHA256.hash(data: Data(token.utf8)))
    }

    public static func accountKeyID(_ accountKey: Data) throws -> String {
        guard accountKey.count == keySize else {
            throw AgentAccessE2EEError.invalidKeyLength(expected: keySize, actual: accountKey.count)
        }
        var input = Data("agent-access/v1/key-id|".utf8)
        input.append(accountKey)
        return hexEncode(Data(SHA256.hash(data: input)))
    }

    public static func deriveHostKey(accountKey: Data, hostID: String) throws -> Data {
        guard accountKey.count == keySize else {
            throw AgentAccessE2EEError.invalidKeyLength(expected: keySize, actual: accountKey.count)
        }
        guard !hostID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("host_id")
        }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: accountKey),
            salt: Data(),
            info: Data("agent-access/v1/host-key/\(hostID)".utf8),
            outputByteCount: keySize
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    public static func sealRequestPayload(
        hostKey: Data,
        requestID: String,
        hostID: String,
        payload: Agentaccess_V1_RequestPayload
    ) throws -> Agentaccess_V1_EncryptedEnvelope {
        guard hostKey.count == keySize else {
            throw AgentAccessE2EEError.invalidKeyLength(expected: keySize, actual: hostKey.count)
        }
        guard !requestID.isEmpty, !hostID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("request_id and host_id")
        }
        try validateRequestPayload(payload)
        let plaintext = try payload.serializedData()
        let subkey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: hostKey),
            salt: Data(),
            info: Data("agent-access/v1/request-payload/\(requestID)".utf8),
            outputByteCount: keySize
        )
        let ct = try sealGCM(
            plaintext,
            key: subkey,
            seq: 0,
            aad: requestPayloadAAD(requestID: requestID, hostID: hostID)
        )
        var envelope = Agentaccess_V1_EncryptedEnvelope()
        envelope.version = ProtocolConstants.envelopeVersionV1
        envelope.seq = 0
        envelope.ciphertext = ct
        return envelope
    }

    public static func openRequestPayload(
        hostKey: Data,
        requestID: String,
        hostID: String,
        envelope: Agentaccess_V1_EncryptedEnvelope
    ) throws -> Agentaccess_V1_RequestPayload {
        guard hostKey.count == keySize else {
            throw AgentAccessE2EEError.invalidKeyLength(expected: keySize, actual: hostKey.count)
        }
        guard !requestID.isEmpty, !hostID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("request_id and host_id")
        }
        try validateEncryptedEnvelope(envelope, expectZeroSeq: true)
        let subkey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: hostKey),
            salt: Data(),
            info: Data("agent-access/v1/request-payload/\(requestID)".utf8),
            outputByteCount: keySize
        )
        let plaintext = try openGCM(
            envelope.ciphertext,
            key: subkey,
            seq: 0,
            aad: requestPayloadAAD(requestID: requestID, hostID: hostID)
        )
        return try StrictProtobuf.decode(
            Agentaccess_V1_RequestPayload.self,
            from: plaintext,
            validate: validateRequestPayload
        )
    }
}

// MARK: - Internal Helpers

func randomBytes(count: Int) throws -> Data {
    var data = Data(count: count)
    let status = data.withUnsafeMutableBytes { buf in
        guard let base = buf.baseAddress else {
            return errSecParam
        }
        return SecRandomCopyBytes(kSecRandomDefault, count, base)
    }
    guard status == errSecSuccess else {
        throw AgentAccessE2EEError.randomGenerationFailed(status)
    }
    return data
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

func sealGCM(_ plaintext: Data, key: SymmetricKey, seq: UInt64, aad: Data) throws -> Data {
    let nonce = try counterNonce(seq)
    let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
    return box.ciphertext + box.tag
}

func openGCM(_ combined: Data, key: SymmetricKey, seq: UInt64, aad: Data) throws -> Data {
    let tagSize = ProtocolConstants.aesGCMTagSize
    guard combined.count >= tagSize else {
        throw AgentAccessE2EEError.invalidCiphertext
    }
    let nonce = try counterNonce(seq)
    let ctCount = combined.count - tagSize
    let sealedBox = try AES.GCM.SealedBox(
        nonce: nonce,
        ciphertext: combined.prefix(ctCount),
        tag: combined.suffix(tagSize)
    )
    return try AES.GCM.open(sealedBox, using: key, authenticating: aad)
}

func hexEncode(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func base64URLEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for (x, y) in zip(a, b) {
        diff |= x ^ y
    }
    return diff == 0
}

private func requestPayloadAAD(requestID: String, hostID: String) -> Data {
    var out = Data("agent-access/v1/request-payload|".utf8)
    appendLenPrefixed(&out, Data(requestID.utf8))
    appendLenPrefixed(&out, Data(hostID.utf8))
    return out
}
