import Foundation

public enum AgentAccessE2EEError: Error, LocalizedError, Sendable, Equatable {
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidNonceLength(name: String, expected: Int, actual: Int)
    case missingRequiredField(String)
    case invalidAttempt(String)
    case invalidFrameDirection(String)
    case invalidPairingCode(String)
    case invalidPairingURI(String)
    case pairingLookupIDMismatch
    case invalidPairingPubMAC
    case pairingPubMACVerificationFailed
    case invalidCiphertext
    case sequenceExhausted
    case sequenceMismatch(got: UInt64, expected: UInt64)
    case frameMetadataMismatch(String)
    case startCommandNonceMismatch
    case hostIDMismatch(payload: String, outer: String)
    case randomGenerationFailed(Int32)
    case attemptRejected(requestID: String, attempt: UInt32, highestSeen: UInt32)

    public var errorDescription: String? {
        switch self {
        case .invalidKeyLength(let expected, let actual):
            return "key must be \(expected) bytes, got \(actual)"
        case .invalidNonceLength(let name, let expected, let actual):
            return "\(name) must be \(expected) bytes, got \(actual)"
        case .missingRequiredField(let field):
            return "\(field) is required"
        case .invalidAttempt(let msg):
            return msg
        case .invalidFrameDirection(let dir):
            return "invalid frame direction \(dir)"
        case .invalidPairingCode(let msg):
            return msg
        case .invalidPairingURI(let msg):
            return msg
        case .pairingLookupIDMismatch:
            return "pairing lookup_id does not match code"
        case .invalidPairingPubMAC:
            return "invalid pairing pub_mac length"
        case .pairingPubMACVerificationFailed:
            return "pairing public key authentication failed (possible MITM or wrong code)"
        case .invalidCiphertext:
            return "ciphertext is shorter than authentication tag"
        case .sequenceExhausted:
            return "session frame sequence counter exhausted"
        case .sequenceMismatch(let got, let expected):
            return "wire frame sequence mismatch: got \(got), expected \(expected)"
        case .frameMetadataMismatch(let msg):
            return msg
        case .startCommandNonceMismatch:
            return "start_command session nonces do not match session cipher"
        case .hostIDMismatch(let payload, let outer):
            return "pairing host_id mismatch: payload=\(payload), outer=\(outer)"
        case .randomGenerationFailed(let status):
            return "secure random generation failed with status \(status)"
        case .attemptRejected(let requestID, let attempt, let highestSeen):
            return "attempt \(attempt) rejected for request \(requestID) (highest seen: \(highestSeen))"
        }
    }
}
