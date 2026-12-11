import AgentAccessProtocol
import CryptoKit
import Foundation

public enum PairingCrypto {
    private static let crockfordAlphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private static let pairingCodeChars = 20
    private static let pairingURIScheme = "agent-access"

    public static func normalizePairingCode(_ code: String) throws -> String {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        var out = ""
        out.reserveCapacity(pairingCodeChars)
        for ch in trimmed.uppercased() {
            let normalized: Character
            switch ch {
            case "-", " ", "\t", "\n", "\r":
                continue
            case "I", "L":
                normalized = "1"
            case "O":
                normalized = "0"
            default:
                normalized = ch
            }
            guard crockfordAlphabet.contains(normalized) else {
                throw AgentAccessE2EEError.invalidPairingCode("invalid pairing code character '\(normalized)'")
            }
            out.append(normalized)
        }
        guard out.count == pairingCodeChars else {
            throw AgentAccessE2EEError.invalidPairingCode("pairing code must contain \(pairingCodeChars) characters, got \(out.count)")
        }
        return out
    }

    public static func parsePairingURI(_ raw: String) throws -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("\(pairingURIScheme)://") {
            guard let components = URLComponents(string: trimmed),
                  components.scheme?.lowercased() == pairingURIScheme,
                  components.host == "pair",
                  components.path.isEmpty else {
                throw AgentAccessE2EEError.invalidPairingURI("invalid pairing uri")
            }
            let codeParam = components.queryItems?.first(where: { $0.name == "code" })?.value ?? ""
            return try normalizePairingCode(codeParam)
        }
        return try normalizePairingCode(trimmed)
    }

    public static func pairingLookupID(code: String) throws -> String {
        let canonical = try parsePairingURI(code)
        var input = Data("agent-access/v1/pair-lookup|".utf8)
        input.append(Data(canonical.utf8))
        let digest = Data(SHA256.hash(data: input))
        return base64URLEncode(digest.prefix(16))
    }

    public static func verifyPairingPubMAC(
        code: String,
        lookupID: String,
        hostPub: Data,
        hostName: String,
        mac: Data
    ) throws {
        guard mac.count == E2EE.keySize else {
            throw AgentAccessE2EEError.invalidPairingPubMAC
        }
        let canonical = try parsePairingURI(code)
        guard !lookupID.isEmpty, hostPub.count == E2EE.keySize, !hostName.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("lookup_id, 32-byte host_pub, and host_name")
        }
        let authKey = pairingAuthKey(canonicalCode: canonical)
        var msg = Data("agent-access/v1/pair-pub|".utf8)
        appendLenPrefixed(&msg, Data(lookupID.utf8))
        appendLenPrefixed(&msg, hostPub)
        appendLenPrefixed(&msg, Data(hostName.utf8))

        guard HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: msg, using: authKey) else {
            throw AgentAccessE2EEError.pairingPubMACVerificationFailed
        }
    }

    public static func sealPairingSecret(
        code: String,
        view: Agentaccess_V1_PairingSessionView,
        secret: Agentaccess_V1_PairingSecretPayload
    ) throws -> (enc: Data, ciphertext: Data) {
        let canonical = try parsePairingURI(code)
        let expectedLookup = try pairingLookupID(code: canonical)
        guard view.lookupID == expectedLookup else {
            throw AgentAccessE2EEError.pairingLookupIDMismatch
        }
        try verifyPairingPubMAC(
            code: canonical,
            lookupID: view.lookupID,
            hostPub: view.hostEphemeralPub,
            hostName: view.hostName,
            mac: view.pubMac
        )
        try validatePairingSecretPayload(secret)
        let plaintext = try secret.serializedData()

        let pairConfirm = pairingConfirmKey(canonicalCode: canonical)
        let recipientKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: view.hostEphemeralPub)
        let cs = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
        var sender = try HPKE.Sender(
            recipientKey: recipientKey,
            ciphersuite: cs,
            info: pairingHPKEInfo(lookupID: view.lookupID, pairConfirm: pairConfirm)
        )
        let aad = pairingHPKEAAD(lookupID: view.lookupID, hostID: secret.hostID, pubMAC: view.pubMac)
        let ciphertext = try sender.seal(plaintext, authenticating: aad)
        return (enc: sender.encapsulatedKey, ciphertext: ciphertext)
    }

    public static func openPairingSecret(
        code: String,
        privateKey: Curve25519.KeyAgreement.PrivateKey,
        lookupID: String,
        hostID: String,
        pubMAC: Data,
        enc: Data,
        ciphertext: Data
    ) throws -> Agentaccess_V1_PairingSecretPayload {
        let canonical = try parsePairingURI(code)
        guard !lookupID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("lookup_id")
        }
        guard !hostID.isEmpty else {
            throw AgentAccessE2EEError.missingRequiredField("host_id")
        }
        let expectedLookup = try pairingLookupID(code: canonical)
        guard lookupID == expectedLookup else {
            throw AgentAccessE2EEError.pairingLookupIDMismatch
        }
        guard pubMAC.count == E2EE.keySize else {
            throw AgentAccessE2EEError.invalidPairingPubMAC
        }
        guard enc.count == E2EE.keySize else {
            throw AgentAccessE2EEError.invalidKeyLength(expected: E2EE.keySize, actual: enc.count)
        }
        guard ciphertext.count >= ProtocolConstants.aesGCMTagSize else {
            throw AgentAccessE2EEError.invalidCiphertext
        }

        let pairConfirm = pairingConfirmKey(canonicalCode: canonical)
        let cs = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
        var recipient = try HPKE.Recipient(
            privateKey: privateKey,
            ciphersuite: cs,
            info: pairingHPKEInfo(lookupID: lookupID, pairConfirm: pairConfirm),
            encapsulatedKey: enc
        )
        let aad = pairingHPKEAAD(lookupID: lookupID, hostID: hostID, pubMAC: pubMAC)
        let plaintext = try recipient.open(ciphertext, authenticating: aad)
        let payload = try StrictProtobuf.decode(
            Agentaccess_V1_PairingSecretPayload.self,
            from: plaintext,
            validate: validatePairingSecretPayload
        )
        guard payload.hostID == hostID else {
            throw AgentAccessE2EEError.hostIDMismatch(payload: payload.hostID, outer: hostID)
        }
        return payload
    }

    // MARK: - Private Helpers

    private static func pairingAuthKey(canonicalCode: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data(canonicalCode.utf8)),
            salt: Data(),
            info: Data("agent-access/v1/pair-auth".utf8),
            outputByteCount: E2EE.keySize
        )
    }

    private static func pairingConfirmKey(canonicalCode: String) -> Data {
        let authKey = pairingAuthKey(canonicalCode: canonicalCode)
        let confirmKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: authKey,
            salt: Data(),
            info: Data("agent-access/v1/pair-confirm".utf8),
            outputByteCount: E2EE.keySize
        )
        return confirmKey.withUnsafeBytes { Data($0) }
    }

    private static func pairingHPKEInfo(lookupID: String, pairConfirm: Data) -> Data {
        Data("agent-access/v1/pair-hpke|\(lookupID)|\(hexEncode(pairConfirm))".utf8)
    }

    private static func pairingHPKEAAD(lookupID: String, hostID: String, pubMAC: Data) -> Data {
        var out = Data("agent-access/v1/pair-aad|".utf8)
        appendLenPrefixed(&out, Data(lookupID.utf8))
        appendLenPrefixed(&out, Data(hostID.utf8))
        appendLenPrefixed(&out, pubMAC)
        return out
    }
}
