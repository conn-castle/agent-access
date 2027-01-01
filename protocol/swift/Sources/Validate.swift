import Foundation
import SwiftProtobuf

public enum ProtocolConstants {
    public static let envelopeVersionV1: UInt32 = 1
    public static let aesGCMTagSize = 16
    public static let keySize = 32
    public static let sessionNonceSize = 32
    public static let maxReasonRunes = 500
    public static let maxAccountRunes = 120
    public static let maxLoopbackListeners = 32
    public static let contentTypeProtobuf = "application/x-protobuf"
    public static let maxInlineWireFrameBytes = 20 * 1024
    public static let maxWebSocketFrameBytes = 32 * 1024
    public static let maxBlobBytes = 2560 * 1024
}

public struct ProtocolValidationError: Error, LocalizedError, CustomStringConvertible, Sendable {
    public let description: String

    public var errorDescription: String? { description }

    public init(_ description: String) {
        self.description = description
    }
}

public enum StrictProtobuf {
    /// Decodes a Protobuf wire payload, rejects group wire types and duplicate
    /// or conflicting real `oneof` arms in wire bytes, discards unknown optional
    /// fields for standard Protobuf forward compatibility, and runs an optional
    /// validator (which rejects missing required fields, unknown enum values,
    /// and required `oneof`s with no known arm set).
    public static func decode<M: SwiftProtobuf.Message>(
        _ type: M.Type = M.self,
        from data: Data,
        validate: ((M) throws -> Void)? = nil
    ) throws -> M {
        try validateWire(data: data, messageName: M.protoMessageName)
        var options = BinaryDecodingOptions()
        options.discardUnknownFields = true
        let msg = try M(serializedBytes: data, options: options)
        if let validate {
            try validate(msg)
        }
        return msg
    }
}

private enum WireSchema {
    struct ChildSpec {
        let messageName: String
        let isRepeated: Bool
        let oneofIndex: Int?

        init(_ type: any SwiftProtobuf.Message.Type, isRepeated: Bool = false, oneofIndex: Int? = nil) {
            messageName = type.protoMessageName
            self.isRepeated = isRepeated
            self.oneofIndex = oneofIndex
        }
    }

    // Mirror every message field in agentaccess.proto. Only known submessages
    // contain wire tags to inspect. Strings, bytes, and unknown fields stay opaque.
    // All real oneof arms in this protocol are message fields.
    static let children: [String: [Int: ChildSpec]] = [
        Agentaccess_V1_Project.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_GitRepo.self, oneofIndex: 0),
            2: ChildSpec(Agentaccess_V1_Directory.self, oneofIndex: 0),
        ],
        Agentaccess_V1_Requester.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_AgentCaller.self, oneofIndex: 0),
            2: ChildSpec(Agentaccess_V1_UnidentifiedCaller.self, oneofIndex: 0),
        ],
        Agentaccess_V1_RequestPayload.protoMessageName: [
            3: ChildSpec(Agentaccess_V1_Project.self),
            5: ChildSpec(Agentaccess_V1_Requester.self),
        ],
        Agentaccess_V1_LoopbackHTTPRequest.protoMessageName: [
            6: ChildSpec(Agentaccess_V1_HTTPHeader.self, isRepeated: true),
        ],
        Agentaccess_V1_LoopbackHTTPResponse.protoMessageName: [
            3: ChildSpec(Agentaccess_V1_HTTPHeader.self, isRepeated: true),
        ],
        Agentaccess_V1_LoopbackListeners.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_LoopbackTarget.self, isRepeated: true),
        ],
        Agentaccess_V1_SessionFrame.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_StartCommand.self, oneofIndex: 0),
            2: ChildSpec(Agentaccess_V1_TerminalResize.self, oneofIndex: 0),
            3: ChildSpec(Agentaccess_V1_StdinInput.self, oneofIndex: 0),
            4: ChildSpec(Agentaccess_V1_LoopbackHTTPRequest.self, oneofIndex: 0),
            5: ChildSpec(Agentaccess_V1_AbortAttempt.self, oneofIndex: 0),
            10: ChildSpec(Agentaccess_V1_TerminalOutput.self, oneofIndex: 0),
            11: ChildSpec(Agentaccess_V1_CapturedURL.self, oneofIndex: 0),
            12: ChildSpec(Agentaccess_V1_LoopbackHTTPResponse.self, oneofIndex: 0),
            13: ChildSpec(Agentaccess_V1_CommandExited.self, oneofIndex: 0),
            14: ChildSpec(Agentaccess_V1_LoopbackListeners.self, oneofIndex: 0),
        ],
        Agentaccess_V1_WireFrame.protoMessageName: [
            4: ChildSpec(Agentaccess_V1_EncryptedEnvelope.self),
        ],
        Agentaccess_V1_RelaySocketFrame.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_SocketPing.self, oneofIndex: 0),
            2: ChildSpec(Agentaccess_V1_SocketPong.self, oneofIndex: 0),
            3: ChildSpec(Agentaccess_V1_SocketClosed.self, oneofIndex: 0),
            4: ChildSpec(Agentaccess_V1_WireFrame.self, oneofIndex: 0),
            5: ChildSpec(Agentaccess_V1_WireFrameBlobRef.self, oneofIndex: 0),
            6: ChildSpec(Agentaccess_V1_HostSessionJoin.self, oneofIndex: 0),
            7: ChildSpec(Agentaccess_V1_HostSessionJoined.self, oneofIndex: 0),
            8: ChildSpec(Agentaccess_V1_AppSessionJoin.self, oneofIndex: 0),
            9: ChildSpec(Agentaccess_V1_AppSessionJoined.self, oneofIndex: 0),
            10: ChildSpec(Agentaccess_V1_MacPresenceUpdate.self, oneofIndex: 0),
            11: ChildSpec(Agentaccess_V1_RequestsChanged.self, oneofIndex: 0),
        ],
        Agentaccess_V1_AuthRequestRecord.protoMessageName: [
            11: ChildSpec(Agentaccess_V1_SealedEnvelope.self),
            13: ChildSpec(Agentaccess_V1_SealedEnvelope.self),
        ],
        Agentaccess_V1_CreateRequestRequest.protoMessageName: [
            2: ChildSpec(Agentaccess_V1_SealedEnvelope.self),
        ],
        Agentaccess_V1_DenyRequestRequest.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_SealedEnvelope.self),
        ],
        Agentaccess_V1_ListRequestsResponse.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_AuthRequestRecord.self, isRepeated: true),
        ],
        Agentaccess_V1_ReadyResponse.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_AuthRequestRecord.self),
        ],
        Agentaccess_V1_RegisterDeviceResponse.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_DeviceRecord.self),
        ],
        Agentaccess_V1_ListDevicesResponse.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_DeviceRecord.self, isRepeated: true),
            2: ChildSpec(Agentaccess_V1_HostRecord.self, isRepeated: true),
        ],
        Agentaccess_V1_PairingApproveResponse.protoMessageName: [
            1: ChildSpec(Agentaccess_V1_HostRecord.self),
        ],
        Agentaccess_V1_AppleAuthResponse.protoMessageName: [
            2: ChildSpec(Agentaccess_V1_DeviceRecord.self),
            4: ChildSpec(Agentaccess_V1_EntitlementStatus.self),
        ],
    ]
}

private final class WireOneofState {
    var seenOneofs: Set<Int> = []
    var children: [Int: WireOneofState] = [:]
}

private func validateWire(data: Data, messageName: String) throws {
    let bytes = [UInt8](data)
    let state = WireOneofState()
    try validateWire(bytes: bytes[...], messageName: messageName, state: state)
}

private func validateWire(
    bytes: ArraySlice<UInt8>,
    messageName: String,
    state: WireOneofState
) throws {
    let children = WireSchema.children[messageName]
    var idx = bytes.startIndex
    let end = bytes.endIndex

    while idx < end {
        let tag = try readVarint(bytes: bytes, idx: &idx)
        let fieldNumber64 = tag >> 3
        let wireType = Int(tag & 0x07)
        if fieldNumber64 == 0 || fieldNumber64 > UInt64(Int.max) {
            throw ProtocolValidationError("decode protobuf: invalid field tag")
        }
        let fieldNumber = Int(fieldNumber64)

        if wireType == 3 || wireType == 4 {
            throw ProtocolValidationError("decode protobuf: group wire type \(wireType) is not permitted")
        }

        if messageName == Agentaccess_V1_SealedEnvelope.protoMessageName, fieldNumber == 2, wireType != 2 {
            throw ProtocolValidationError("invalid request envelope salt wire type")
        }
        let child = children?[fieldNumber]
        if let oneofIndex = child?.oneofIndex {
            if state.seenOneofs.contains(oneofIndex) {
                throw ProtocolValidationError("duplicate or conflicting oneof in \(messageName)")
            }
            state.seenOneofs.insert(oneofIndex)
        }

        switch wireType {
        case 0:
            _ = try readVarint(bytes: bytes, idx: &idx)
        case 1:
            guard end - idx >= 8 else {
                throw ProtocolValidationError("decode protobuf: truncated 64-bit field")
            }
            idx += 8
        case 2:
            let len64 = try readVarint(bytes: bytes, idx: &idx)
            guard len64 <= UInt64(end - idx) else {
                throw ProtocolValidationError("decode protobuf: truncated length-delimited field")
            }
            let len = Int(len64)
            let subSlice = bytes[idx..<(idx + len)]
            idx += len
            if let child {
                let childState: WireOneofState
                if child.isRepeated {
                    childState = WireOneofState()
                } else if let existing = state.children[fieldNumber] {
                    childState = existing
                } else {
                    let created = WireOneofState()
                    state.children[fieldNumber] = created
                    childState = created
                }
                try validateWire(bytes: subSlice, messageName: child.messageName, state: childState)
            }
        case 5:
            guard end - idx >= 4 else {
                throw ProtocolValidationError("decode protobuf: truncated 32-bit field")
            }
            idx += 4
        default:
            throw ProtocolValidationError("decode protobuf: invalid wire type \(wireType)")
        }
    }
}

private func readVarint(bytes: ArraySlice<UInt8>, idx: inout ArraySlice<UInt8>.Index) throws -> UInt64 {
    var result: UInt64 = 0
    var shift: UInt64 = 0
    for _ in 0..<10 {
        guard idx < bytes.endIndex else {
            throw ProtocolValidationError("decode protobuf: truncated varint")
        }
        let b = bytes[idx]
        idx += 1
        if shift == 63 && b > 1 {
            throw ProtocolValidationError("decode protobuf: varint overflow")
        }
        result |= UInt64(b & 0x7F) << shift
        if (b & 0x80) == 0 {
            return result
        }
        shift += 7
    }
    throw ProtocolValidationError("decode protobuf: varint too long")
}

private func requireNonEmpty(_ name: String, _ value: String) throws {
    if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        throw ProtocolValidationError("\(name) is required")
    }
}

private func isLowerHex64(_ s: String) -> Bool {
    guard s.utf8.count == 64 else { return false }
    for b in s.utf8 {
        let isDigit = b >= 0x30 && b <= 0x39
        let isLowerHex = b >= 0x61 && b <= 0x66
        if !isDigit && !isLowerHex {
            return false
        }
    }
    return true
}

public func isValidRequestID(_ id: String) -> Bool {
    let bytes = Array(id.utf8)
    guard bytes.count == 36,
          bytes[0] == 0x72, // 'r'
          bytes[1] == 0x65, // 'e'
          bytes[2] == 0x71, // 'q'
          bytes[3] == 0x5F  // '_'
    else { return false }
    for b in bytes[4...] {
        let isDigit = b >= 0x30 && b <= 0x39
        let isLowerHex = b >= 0x61 && b <= 0x66
        if !isDigit && !isLowerHex {
            return false
        }
    }
    return true
}

public func validateRequestID(_ name: String, _ id: String) throws {
    guard isValidRequestID(id) else {
        throw ProtocolValidationError("\(name) must match req_<32 lowercase hex chars>")
    }
}

public func formatFrameDirection(_ dir: Agentaccess_V1_FrameDirection) throws -> String {
    switch dir {
    case .hostToApp:
        return "host_to_app"
    case .appToHost:
        return "app_to_host"
    default:
        throw ProtocolValidationError("invalid frame direction \(dir)")
    }
}

public func parseFrameDirection(_ s: String) throws -> Agentaccess_V1_FrameDirection {
    switch s {
    case "host_to_app":
        return .hostToApp
    case "app_to_host":
        return .appToHost
    default:
        throw ProtocolValidationError("invalid frame direction \(s)")
    }
}

public func encodeRelaySocketFrame(_ frame: Agentaccess_V1_RelaySocketFrame) throws -> String {
    try validateRelaySocketFrame(frame)
    let raw = try frame.serializedData()
    let encoded = raw.base64EncodedString()
    guard encoded.utf8.count <= ProtocolConstants.maxWebSocketFrameBytes else {
        throw ProtocolValidationError("encoded relay socket frame exceeds \(ProtocolConstants.maxWebSocketFrameBytes) bytes (\(encoded.utf8.count) bytes)")
    }
    return encoded
}

public func decodeRelaySocketFrame(_ text: String) throws -> Agentaccess_V1_RelaySocketFrame {
    let byteCount = text.utf8.count
    guard byteCount > 0 else {
        throw ProtocolValidationError("empty relay socket frame")
    }
    guard byteCount <= ProtocolConstants.maxWebSocketFrameBytes else {
        throw ProtocolValidationError("relay socket frame exceeds \(ProtocolConstants.maxWebSocketFrameBytes) bytes (\(byteCount) bytes)")
    }
    guard let raw = Data(base64Encoded: text) else {
        throw ProtocolValidationError("decode base64 relay socket frame: invalid base64")
    }
    return try StrictProtobuf.decode(
        Agentaccess_V1_RelaySocketFrame.self,
        from: raw,
        validate: validateRelaySocketFrame
    )
}

private func validateDevicePlatform(_ platform: Agentaccess_V1_DevicePlatform) throws {
    switch platform {
    case .macos, .ios, .ipados:
        return
    default:
        throw ProtocolValidationError("invalid device platform \(platform)")
    }
}

// MARK: - Validators (1:1 parity with protocol/validate.go)

public func validateEncryptedEnvelope(_ env: Agentaccess_V1_EncryptedEnvelope) throws {
    guard env.version == ProtocolConstants.envelopeVersionV1 else {
        throw ProtocolValidationError("unsupported envelope version \(env.version)")
    }
    guard env.seq >= 1 else {
        throw ProtocolValidationError("envelope seq must be >= 1")
    }
    guard env.ciphertext.count >= ProtocolConstants.aesGCMTagSize else {
        throw ProtocolValidationError("envelope ciphertext is too short")
    }
}

public func validateSealedEnvelope(_ env: Agentaccess_V1_SealedEnvelope) throws {
    guard env.version == ProtocolConstants.envelopeVersionV1 else {
        throw ProtocolValidationError("unsupported envelope version \(env.version)")
    }
    guard env.salt.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("envelope salt must be \(ProtocolConstants.keySize) bytes")
    }
    guard env.ciphertext.count >= ProtocolConstants.aesGCMTagSize else {
        throw ProtocolValidationError("envelope ciphertext is too short")
    }
}

// Pre-0.2 request payloads omit field 2 (proto3 seq=0).
public func validateRequestEnvelope(_ env: Agentaccess_V1_SealedEnvelope) throws {
    if !env.hasSalt, env.version == ProtocolConstants.envelopeVersionV1,
       env.ciphertext.count >= ProtocolConstants.aesGCMTagSize {
        return
    }
    try validateSealedEnvelope(env)
}

public func validateRequestPayload(_ p: Agentaccess_V1_RequestPayload) throws {
    guard !p.command.isEmpty else {
        throw ProtocolValidationError("command must contain at least one argument")
    }
    try requireNonEmpty("command[0]", p.command[0])
    try validateReason(p.reason)
    guard p.hasProject else {
        throw ProtocolValidationError("project is required")
    }
    switch p.project.kind {
    case .gitRepo(let repo):
        try requireNonEmpty("project.git_repo.name", repo.name)
    case .directory(let dir):
        try requireNonEmpty("project.directory.path", dir.path)
    case nil:
        throw ProtocolValidationError("project kind is required")
    }
    if p.hasAccount {
        try requireNonEmpty("account", p.account)
        let accountRunes = p.account.unicodeScalars.count
        guard accountRunes <= ProtocolConstants.maxAccountRunes else {
            throw ProtocolValidationError("account exceeds \(ProtocolConstants.maxAccountRunes) characters (got \(accountRunes))")
        }
    }
    guard p.hasRequester else {
        throw ProtocolValidationError("requester is required")
    }
    switch p.requester.kind {
    case .agent(let agent):
        try requireNonEmpty("requester.agent.harness", agent.harness)
        try requireNonEmpty("requester.agent.model", agent.model)
        if agent.hasReasoning {
            try requireNonEmpty("requester.agent.reasoning", agent.reasoning)
        }
    case .unidentified:
        break
    case nil:
        throw ProtocolValidationError("requester kind is required")
    }
    if p.hasTtlSeconds && p.ttlSeconds == 0 {
        throw ProtocolValidationError("ttl_seconds must be >= 1 when present")
    }
    try requireNonEmpty("host_name", p.hostName)
    if p.hasMachineID && !isLowerHex64(p.machineID) {
        throw ProtocolValidationError("machine_id must be 64 lowercase hex characters when present")
    }
}

public func validateDenyReasonPayload(_ p: Agentaccess_V1_DenyReasonPayload) throws {
    try validateReason(p.reason)
}

private func validateReason(_ reason: String) throws {
    try requireNonEmpty("reason", reason)
    let reasonRunes = reason.unicodeScalars.count
    guard reasonRunes <= ProtocolConstants.maxReasonRunes else {
        throw ProtocolValidationError("reason exceeds \(ProtocolConstants.maxReasonRunes) characters (got \(reasonRunes))")
    }
}

public func validatePairingSecretPayload(_ p: Agentaccess_V1_PairingSecretPayload) throws {
    try requireNonEmpty("host_id", p.hostID)
    guard p.hostKey.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("host_key must be \(ProtocolConstants.keySize) bytes, got \(p.hostKey.count)")
    }
    try requireNonEmpty("host_token", p.hostToken)
    try requireNonEmpty("user_id", p.userID)
}

public func validatePairingInitRequest(_ r: Agentaccess_V1_PairingInitRequest) throws {
    try requireNonEmpty("lookup_id", r.lookupID)
    guard r.hostEphemeralPub.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("host_ephemeral_pub must be \(ProtocolConstants.keySize) bytes")
    }
    guard r.pubMac.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("pub_mac must be \(ProtocolConstants.keySize) bytes")
    }
    try requireNonEmpty("host_name", r.hostName)
}

public func validatePairingApproveRequest(_ r: Agentaccess_V1_PairingApproveRequest) throws {
    try requireNonEmpty("host_id", r.hostID)
    guard r.hpkeEnc.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("hpke_enc must be \(ProtocolConstants.keySize) bytes")
    }
    guard r.hpkeCiphertext.count >= ProtocolConstants.aesGCMTagSize else {
        throw ProtocolValidationError("hpke_ciphertext is too short")
    }
    try requireNonEmpty("host_name", r.hostName)
    guard r.hostTokenHash.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("host_token_hash must be \(ProtocolConstants.keySize) bytes")
    }
}

public func validateWireFrame(_ f: Agentaccess_V1_WireFrame) throws {
    try validateRequestID("request_id", f.requestID)
    guard f.attempt >= 1 else {
        throw ProtocolValidationError("attempt must be >= 1")
    }
    switch f.direction {
    case .hostToApp, .appToHost:
        break
    default:
        throw ProtocolValidationError("invalid frame direction \(f.direction)")
    }
    guard f.hasEnvelope else {
        throw ProtocolValidationError("envelope is required")
    }
    try validateEncryptedEnvelope(f.envelope)
    switch f.terminalOutcome {
    case .unspecified:
        break
    case .completed, .failed:
        guard f.direction == .hostToApp else {
            throw ProtocolValidationError("terminal_outcome is only valid on HOST_TO_APP frames")
        }
    default:
        throw ProtocolValidationError("invalid terminal_outcome \(f.terminalOutcome)")
    }
    guard f.hostNonce.count == ProtocolConstants.sessionNonceSize else {
        throw ProtocolValidationError("host_nonce must be \(ProtocolConstants.sessionNonceSize) bytes, got \(f.hostNonce.count)")
    }
    guard f.appNonce.count == ProtocolConstants.sessionNonceSize else {
        throw ProtocolValidationError("app_nonce must be \(ProtocolConstants.sessionNonceSize) bytes, got \(f.appNonce.count)")
    }
}

public func validateWireFrameBlobRef(_ r: Agentaccess_V1_WireFrameBlobRef) throws {
    try validateRequestID("request_id", r.requestID)
    guard r.attempt >= 1 else {
        throw ProtocolValidationError("attempt must be >= 1")
    }
    switch r.direction {
    case .hostToApp, .appToHost:
        break
    default:
        throw ProtocolValidationError("invalid frame direction \(r.direction)")
    }
    guard r.seq >= 1 else {
        throw ProtocolValidationError("seq must be >= 1")
    }
}

public func validateSocketClosed(_ c: Agentaccess_V1_SocketClosed) throws {
    switch c.reason {
    case .attemptAborted:
        return
    case .requestTerminal, .replaced:
        guard c.attempt == 0 else {
            throw ProtocolValidationError("socket closed attempt must be 0 for reason \(c.reason)")
        }
        return
    default:
        throw ProtocolValidationError("invalid socket close reason \(c.reason)")
    }
}

public func validateHostSessionJoin(_ j: Agentaccess_V1_HostSessionJoin) throws {
    guard j.hostNonce.count == ProtocolConstants.sessionNonceSize else {
        throw ProtocolValidationError("host_nonce must be \(ProtocolConstants.sessionNonceSize) bytes, got \(j.hostNonce.count)")
    }
}

public func validateAppSessionJoined(_ j: Agentaccess_V1_AppSessionJoined) throws {
    guard j.hostNonce.count == ProtocolConstants.sessionNonceSize else {
        throw ProtocolValidationError("host_nonce must be \(ProtocolConstants.sessionNonceSize) bytes, got \(j.hostNonce.count)")
    }
}

public func validateMacPresenceUpdate(_ u: Agentaccess_V1_MacPresenceUpdate) throws {
    switch u.status {
    case .onlineUnlocked, .locked, .sleeping:
        break
    default:
        throw ProtocolValidationError("invalid mac presence status \(u.status)")
    }
    for id in u.shownRequestIds {
        try validateRequestID("shown_request_ids", id)
    }
}

public func validateRelaySocketFrame(_ f: Agentaccess_V1_RelaySocketFrame) throws {
    switch f.kind {
    case .socketPing, .socketPong, .hostSessionJoined, .appSessionJoin, .requestsChanged:
        return
    case .socketClosed(let closed):
        try validateSocketClosed(closed)
    case .wireFrame(let wf):
        try validateWireFrame(wf)
    case .wireFrameBlobRef(let ref):
        try validateWireFrameBlobRef(ref)
    case .hostSessionJoin(let join):
        try validateHostSessionJoin(join)
    case .appSessionJoined(let joined):
        try validateAppSessionJoined(joined)
    case .macPresenceUpdate(let update):
        try validateMacPresenceUpdate(update)
    case nil:
        throw ProtocolValidationError("relay socket frame kind is required")
    }
}

public func validateSessionFrame(
    _ f: Agentaccess_V1_SessionFrame,
    dir: Agentaccess_V1_FrameDirection
) throws {
    switch dir {
    case .appToHost:
        switch f.payload {
        case .startCommand(let sc):
            guard sc.cols <= UInt32(UInt16.max) && sc.rows <= UInt32(UInt16.max) else {
                throw ProtocolValidationError("start_command cols and rows must be <= \(UInt16.max)")
            }
            guard sc.hostNonce.count == ProtocolConstants.sessionNonceSize else {
                throw ProtocolValidationError("start_command.host_nonce must be \(ProtocolConstants.sessionNonceSize) bytes, got \(sc.hostNonce.count)")
            }
            guard sc.appNonce.count == ProtocolConstants.sessionNonceSize else {
                throw ProtocolValidationError("start_command.app_nonce must be \(ProtocolConstants.sessionNonceSize) bytes, got \(sc.appNonce.count)")
            }
        case .terminalResize(let tr):
            guard tr.cols >= 1 && tr.rows >= 1 else {
                throw ProtocolValidationError("terminal_resize cols and rows must be >= 1")
            }
            guard tr.cols <= UInt32(UInt16.max) && tr.rows <= UInt32(UInt16.max) else {
                throw ProtocolValidationError("terminal_resize cols and rows must be <= \(UInt16.max)")
            }
        case .stdinInput:
            break
        case .loopbackHTTPRequest(let req):
            try validateLoopbackHTTPRequest(req)
        case .abortAttempt:
            break
        default:
            throw ProtocolValidationError("invalid APP_TO_HOST session frame payload")
        }
    case .hostToApp:
        switch f.payload {
        case .terminalOutput:
            break
        case .capturedURL(let cu):
            try validateCapturedURL(cu)
        case .loopbackHTTPResponse(let resp):
            try validateLoopbackHTTPResponse(resp)
        case .commandExited:
            break
        case .loopbackListeners(let listeners):
            try validateLoopbackListeners(listeners)
        default:
            throw ProtocolValidationError("invalid HOST_TO_APP session frame payload")
        }
    default:
        throw ProtocolValidationError("invalid frame direction \(dir)")
    }
}

public func validateFrameOutcome(
    _ f: Agentaccess_V1_SessionFrame,
    outcome: Agentaccess_V1_CommandOutcome
) throws {
    if case .commandExited(let ce) = f.payload {
        let want: Agentaccess_V1_CommandOutcome = (ce.exitCode == 0) ? .completed : .failed
        guard outcome == want else {
            throw ProtocolValidationError("terminal_outcome \(outcome) does not match CommandExited exit_code \(ce.exitCode) (want \(want))")
        }
        return
    }
    guard outcome == .unspecified else {
        throw ProtocolValidationError("terminal_outcome must be UNSPECIFIED for non-CommandExited frame, got \(outcome)")
    }
}

public func validateCapturedURL(_ u: Agentaccess_V1_CapturedURL) throws {
    guard let parsed = URL(string: u.url),
          let scheme = parsed.scheme?.lowercased(),
          (scheme == "http" || scheme == "https"),
          let host = parsed.host,
          !host.isEmpty else {
        throw ProtocolValidationError("captured_url.url must be a valid http(s) URL: \(u.url)")
    }
    guard u.source == "shim" || u.source == "terminal" else {
        throw ProtocolValidationError("captured_url.source must be 'shim' or 'terminal', got \(u.source)")
    }
}

public func validateLoopbackHTTPRequest(_ r: Agentaccess_V1_LoopbackHTTPRequest) throws {
    try requireNonEmpty("correlation_id", r.correlationID)
    guard r.port >= 1 && r.port <= 65535 else {
        throw ProtocolValidationError("loopback port must be 1..65535, got \(r.port)")
    }
    try requireNonEmpty("method", r.method)
    guard r.pathAndQuery.hasPrefix("/") else {
        throw ProtocolValidationError("path_and_query must start with '/', got \(r.pathAndQuery)")
    }
    try requireNonEmpty("host_header", r.hostHeader)
    for h in r.headers {
        try requireNonEmpty("loopback header name", h.name)
    }
}

public func validateLoopbackHTTPResponse(_ r: Agentaccess_V1_LoopbackHTTPResponse) throws {
    try requireNonEmpty("correlation_id", r.correlationID)
    if r.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && (r.statusCode < 100 || r.statusCode > 599) {
        throw ProtocolValidationError("status_code must be 100..599 when error_message is empty, got \(r.statusCode)")
    }
    for h in r.headers {
        try requireNonEmpty("loopback header name", h.name)
    }
}

public func validateLoopbackListeners(_ l: Agentaccess_V1_LoopbackListeners) throws {
    guard l.targets.count <= ProtocolConstants.maxLoopbackListeners else {
        throw ProtocolValidationError("loopback_listeners exceeds \(ProtocolConstants.maxLoopbackListeners) targets (got \(l.targets.count))")
    }
    struct TargetKey: Hashable {
        let host: String
        let port: UInt32
    }
    var seen: Set<TargetKey> = []
    for t in l.targets {
        guard t.host == "127.0.0.1" || t.host == "::1" else {
            throw ProtocolValidationError("loopback target host must be '127.0.0.1' or '::1', got \(t.host)")
        }
        guard t.port >= 1 && t.port <= 65535 else {
            throw ProtocolValidationError("loopback target port must be 1..65535, got \(t.port)")
        }
        let key = TargetKey(host: t.host, port: t.port)
        guard seen.insert(key).inserted else {
            throw ProtocolValidationError("duplicate loopback target \(t.host):\(t.port)")
        }
    }
}

public func validateCreateRequest(_ r: Agentaccess_V1_CreateRequestRequest) throws {
    try validateRequestID("id", r.id)
    guard r.hasPayload else {
        throw ProtocolValidationError("envelope is required")
    }
    try validateRequestEnvelope(r.payload)
}

public func validateReadyRequest(_ r: Agentaccess_V1_ReadyRequest) throws {
    try requireNonEmpty("device_id", r.deviceID)
}

public func validateSnoozeRequest(_ r: Agentaccess_V1_SnoozeRequest) throws {
    guard r.durationSeconds >= 1 else {
        throw ProtocolValidationError("duration_seconds must be >= 1")
    }
}

private func validateDenyReasonEnvelope(_ env: Agentaccess_V1_SealedEnvelope) throws {
    do {
        try validateSealedEnvelope(env)
    } catch {
        throw ProtocolValidationError("deny_reason: \(error)")
    }
}

public func validateDenyRequestRequest(_ r: Agentaccess_V1_DenyRequestRequest) throws {
    if r.hasDenyReason {
        try validateDenyReasonEnvelope(r.denyReason)
    }
}

public func validateRegisterAccountKeyRequest(_ r: Agentaccess_V1_RegisterAccountKeyRequest) throws {
    guard isLowerHex64(r.keyID) else {
        throw ProtocolValidationError("key_id must be 64 lowercase hex characters")
    }
}

public func validateRegisterDeviceRequest(_ r: Agentaccess_V1_RegisterDeviceRequest) throws {
    try requireNonEmpty("name", r.name)
    try validateDevicePlatform(r.platform)
    if r.hasApnsToken {
        try requireNonEmpty("apns_token", r.apnsToken)
    }
}

public func validateAuthRequestRecord(_ r: Agentaccess_V1_AuthRequestRecord) throws {
    try validateRequestID("id", r.id)
    try requireNonEmpty("user_id", r.userID)
    try requireNonEmpty("host_id", r.hostID)
    switch r.state {
    case .pending, .snoozed, .inProgress, .completed, .denied, .cancelled, .expired:
        break
    default:
        throw ProtocolValidationError("invalid request state \(r.state)")
    }
    guard r.createdAt > 0 && r.triggerAt > 0 && r.escalateAt > 0 && r.expiresAt > 0 else {
        throw ProtocolValidationError("created_at, trigger_at, escalate_at, and expires_at must be > 0")
    }
    guard r.expiresAt > r.createdAt else {
        throw ProtocolValidationError("expires_at must be > created_at")
    }
    if r.hasResolvedAt {
        switch r.state {
        case .expired:
            guard r.resolvedAt == r.expiresAt else {
                throw ProtocolValidationError("resolved_at must equal expires_at when state is EXPIRED")
            }
        case .completed, .denied, .cancelled:
            guard r.resolvedAt >= r.createdAt && r.resolvedAt < r.expiresAt else {
                throw ProtocolValidationError("resolved_at must be within [created_at, expires_at)")
            }
        default:
            throw ProtocolValidationError("resolved_at is only valid on terminal requests")
        }
    }
    if r.hasActiveDeviceID {
        try requireNonEmpty("active_device_id", r.activeDeviceID)
    }
    if r.state == .inProgress {
        guard r.hasActiveDeviceID else {
            throw ProtocolValidationError("active_device_id is required when state is IN_PROGRESS")
        }
        guard r.attempt >= 1 else {
            throw ProtocolValidationError("attempt must be >= 1 when state is IN_PROGRESS")
        }
    }
    if r.state == .snoozed {
        guard r.hasSnoozeUntil && r.snoozeUntil > 0 else {
            throw ProtocolValidationError("snooze_until must be > 0 when state is SNOOZED")
        }
    }
    if r.hasDenyReason {
        guard r.state == .denied else {
            throw ProtocolValidationError("deny_reason is only valid when state is DENIED")
        }
        guard r.payload.hasSalt else {
            throw ProtocolValidationError("requesting CLI does not support deny reasons")
        }
        try validateDenyReasonEnvelope(r.denyReason)
    }
    guard r.hasPayload else {
        throw ProtocolValidationError("envelope is required")
    }
    // Keep a request sealed by a newer CLI readable as metadata so the app can
    // ask for an update. Opening it still rejects the unsupported version.
    guard r.payload.version <= ProtocolConstants.envelopeVersionV1 else { return }
    try validateRequestEnvelope(r.payload)
}

public func validateErrorResponse(_ r: Agentaccess_V1_ErrorResponse) throws {
    switch r.code {
    case .serviceUnreachable,
         .subscriptionInactive,
         .notPaired,
         .alreadyInProgress,
         .notFound,
         .invalidRequest,
         .unauthorized,
         .conflict,
         .expired:
        break
    default:
        throw ProtocolValidationError("invalid error code \(r.code)")
    }
    try requireNonEmpty("message", r.message)
}

public func validatePairingInitResponse(_ r: Agentaccess_V1_PairingInitResponse) throws {
    try requireNonEmpty("lookup_id", r.lookupID)
    try requireNonEmpty("poll_token", r.pollToken)
    guard r.expiresAt > 0 else {
        throw ProtocolValidationError("expires_at must be > 0")
    }
}

public func validatePairingSessionView(_ r: Agentaccess_V1_PairingSessionView) throws {
    try requireNonEmpty("lookup_id", r.lookupID)
    guard r.hostEphemeralPub.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("host_ephemeral_pub must be \(ProtocolConstants.keySize) bytes")
    }
    guard r.pubMac.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("pub_mac must be \(ProtocolConstants.keySize) bytes")
    }
    try requireNonEmpty("host_name", r.hostName)
    guard r.expiresAt > 0 else {
        throw ProtocolValidationError("expires_at must be > 0")
    }
}

public func validatePairingApproveResponse(_ r: Agentaccess_V1_PairingApproveResponse) throws {
    guard r.hasHost else {
        throw ProtocolValidationError("host record is required")
    }
    try validateHostRecord(r.host)
}

public func validatePairingPollResponse(_ r: Agentaccess_V1_PairingPollResponse) throws {
    if !r.approved {
        guard r.hostID.isEmpty && r.hpkeEnc.isEmpty && r.hpkeCiphertext.isEmpty else {
            throw ProtocolValidationError("unapproved pairing poll response must not contain approval credentials")
        }
        return
    }
    try requireNonEmpty("host_id", r.hostID)
    guard r.hpkeEnc.count == ProtocolConstants.keySize else {
        throw ProtocolValidationError("hpke_enc must be \(ProtocolConstants.keySize) bytes")
    }
    guard r.hpkeCiphertext.count >= ProtocolConstants.aesGCMTagSize else {
        throw ProtocolValidationError("hpke_ciphertext is too short")
    }
}

public func validateListRequestsResponse(_ r: Agentaccess_V1_ListRequestsResponse) throws {
    for (i, req) in r.requests.enumerated() {
        do {
            try validateAuthRequestRecord(req)
        } catch {
            throw ProtocolValidationError("requests[\(i)]: \(error)")
        }
    }
}

public func validateReadyResponse(_ r: Agentaccess_V1_ReadyResponse) throws {
    guard r.hasRequest else {
        throw ProtocolValidationError("auth request record is required")
    }
    try validateAuthRequestRecord(r.request)
}

public func validateDeviceRecord(_ d: Agentaccess_V1_DeviceRecord) throws {
    try requireNonEmpty("id", d.id)
    try requireNonEmpty("name", d.name)
    try validateDevicePlatform(d.platform)
    guard d.createdAt > 0 else {
        throw ProtocolValidationError("created_at must be > 0")
    }
}

public func validateHostRecord(_ h: Agentaccess_V1_HostRecord) throws {
    try requireNonEmpty("id", h.id)
    try requireNonEmpty("name", h.name)
    guard h.createdAt > 0 else {
        throw ProtocolValidationError("created_at must be > 0")
    }
}

public func validateRegisterDeviceResponse(_ r: Agentaccess_V1_RegisterDeviceResponse) throws {
    guard r.hasDevice else {
        throw ProtocolValidationError("device record is required")
    }
    try validateDeviceRecord(r.device)
    try requireNonEmpty("device_token", r.deviceToken)
}

public func validateListDevicesResponse(_ r: Agentaccess_V1_ListDevicesResponse) throws {
    for (i, d) in r.devices.enumerated() {
        do {
            try validateDeviceRecord(d)
        } catch {
            throw ProtocolValidationError("devices[\(i)]: \(error)")
        }
    }
    for (i, h) in r.hosts.enumerated() {
        do {
            try validateHostRecord(h)
        } catch {
            throw ProtocolValidationError("hosts[\(i)]: \(error)")
        }
    }
}

public func validateEntitlementStatus(_ e: Agentaccess_V1_EntitlementStatus) throws {
    guard e.entitledUntil >= 0 else {
        throw ProtocolValidationError("entitled_until must be >= 0")
    }
    if e.active {
        guard e.entitledUntil > 0 else {
            throw ProtocolValidationError("entitled_until must be > 0 when active")
        }
    }
}

public func validateAppleAuthRequest(_ r: Agentaccess_V1_AppleAuthRequest) throws {
    try requireNonEmpty("identity_token", r.identityToken)
    try requireNonEmpty("device_name", r.deviceName)
    try validateDevicePlatform(r.platform)
}

public func validateAppleAuthResponse(_ r: Agentaccess_V1_AppleAuthResponse) throws {
    try requireNonEmpty("user_id", r.userID)
    guard r.hasDevice else {
        throw ProtocolValidationError("device record is required")
    }
    try validateDeviceRecord(r.device)
    try requireNonEmpty("device_token", r.deviceToken)
    guard r.hasEntitlement else {
        throw ProtocolValidationError("entitlement status is required")
    }
    try validateEntitlementStatus(r.entitlement)
}

public func validateUpdateAPNsTokenRequest(_ r: Agentaccess_V1_UpdateAPNsTokenRequest) throws {
    try requireNonEmpty("apns_token", r.apnsToken)
}

public func validateVerifyAppStoreTransactionRequest(_ r: Agentaccess_V1_VerifyAppStoreTransactionRequest) throws {
    try requireNonEmpty("signed_transaction_jws", r.signedTransactionJws)
}

public func validateDeleteAccountRequest(_ r: Agentaccess_V1_DeleteAccountRequest) throws {
    try requireNonEmpty("authorization_code", r.authorizationCode)
}

public func isTerminalState(_ s: Agentaccess_V1_RequestState) -> Bool {
    switch s {
    case .completed, .denied, .cancelled, .expired:
        return true
    default:
        return false
    }
}

public func formatRequestState(_ s: Agentaccess_V1_RequestState) -> String {
    switch s {
    case .pending:
        return "pending"
    case .snoozed:
        return "snoozed"
    case .inProgress:
        return "in-progress"
    case .completed:
        return "completed"
    case .denied:
        return "denied"
    case .cancelled:
        return "cancelled"
    case .expired:
        return "expired"
    default:
        return "unknown"
    }
}
