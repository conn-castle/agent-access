import Foundation
import SwiftProtobuf
import Testing
@testable import AgentAccessProtocol

private let testReqID1 = "req_0123456789abcdef0123456789abcdef"
private let testReqID2 = "req_fedcba9876543210fedcba9876543210"

private func makeSessionEnvelope(seq: UInt64 = 1) -> Agentaccess_V1_EncryptedEnvelope {
    var env = Agentaccess_V1_EncryptedEnvelope()
    env.version = ProtocolConstants.envelopeVersionV1
    env.seq = seq
    env.ciphertext = Data(repeating: 0xCD, count: ProtocolConstants.aesGCMTagSize + 8)
    return env
}

private func makeSealedEnvelope() -> Agentaccess_V1_SealedEnvelope {
    var env = Agentaccess_V1_SealedEnvelope()
    env.version = ProtocolConstants.envelopeVersionV1
    env.salt = Data(repeating: 0x5A, count: ProtocolConstants.keySize)
    env.ciphertext = Data(repeating: 0xCD, count: ProtocolConstants.aesGCMTagSize + 8)
    return env
}

private func makeValidRequestPayload() -> Agentaccess_V1_RequestPayload {
    var git = Agentaccess_V1_GitRepo()
    git.name = "agent-access"
    var proj = Agentaccess_V1_Project()
    proj.kind = .gitRepo(git)

    var agent = Agentaccess_V1_AgentCaller()
    agent.harness = "codex"
    agent.model = "gpt-5"
    agent.reasoning = "high"
    var req = Agentaccess_V1_Requester()
    req.kind = .agent(agent)

    var payload = Agentaccess_V1_RequestPayload()
    payload.command = ["gh", "auth", "login"]
    payload.reason = "Authenticate GitHub CLI"
    payload.project = proj
    payload.account = "work-account"
    payload.requester = req
    payload.ttlSeconds = 300
    payload.hostName = "devbox"
    return payload
}

private func makeVarintTag(fieldNumber: Int, wireType: Int) -> Data {
    var v = UInt64((fieldNumber << 3) | wireType)
    var out = Data()
    while true {
        var byte = UInt8(v & 0x7F)
        v >>= 7
        if v != 0 {
            byte |= 0x80
        }
        out.append(byte)
        if v == 0 {
            return out
        }
    }
}

private func appendLengthDelimited(fieldNumber: Int, payload: Data, to dst: inout Data) {
    dst.append(makeVarintTag(fieldNumber: fieldNumber, wireType: 2))
    var len = UInt64(payload.count)
    while true {
        var byte = UInt8(len & 0x7F)
        len >>= 7
        if len != 0 {
            byte |= 0x80
        }
        dst.append(byte)
        if len == 0 {
            break
        }
    }
    dst.append(payload)
}

@Test func requestPayloadUnicodeScalarParity() throws {
    // 250 combining graphemes = 500 Unicode scalars -> valid
    var valid = makeValidRequestPayload()
    valid.reason = String(repeating: "e\u{0301}", count: 250)
    valid.account = String(repeating: "e\u{0301}", count: 60)
    try validateRequestPayload(valid)

    // 251 combining graphemes = 502 Unicode scalars -> rejected (matches Go utf8.RuneCountInString)
    var tooManyReasonScalars = valid
    tooManyReasonScalars.reason = String(repeating: "e\u{0301}", count: 251)
    #expect(throws: Error.self) {
        try validateRequestPayload(tooManyReasonScalars)
    }

    // 500 combining graphemes = 1000 Unicode scalars -> rejected
    var fiveHundredGraphemes = valid
    fiveHundredGraphemes.reason = String(repeating: "e\u{0301}", count: 500)
    #expect(throws: Error.self) {
        try validateRequestPayload(fiveHundredGraphemes)
    }

    // 61 combining graphemes in account = 122 Unicode scalars -> rejected
    var tooManyAccountScalars = valid
    tooManyAccountScalars.account = String(repeating: "e\u{0301}", count: 61)
    #expect(throws: Error.self) {
        try validateRequestPayload(tooManyAccountScalars)
    }
}

@Test func strictProtobufForwardCompatAndConflictingOneofs() throws {
    let valid = makeValidRequestPayload()
    let raw = try valid.serializedData()
    let decoded = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: raw, validate: validateRequestPayload)
    #expect(decoded == valid)

    // Top-level and nested unknown optional fields are discarded on decode.
    var unknownField = Data()
    appendLengthDelimited(fieldNumber: 99, payload: Data("future-optional".utf8), to: &unknownField)
    let decodedTop = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: raw + unknownField, validate: validateRequestPayload)
    #expect(decodedTop == valid)

    var baseNoProj = valid
    baseNoProj.clearProject()
    var nestedRaw = try baseNoProj.serializedData()
    let projRaw = try valid.project.serializedData()
    appendLengthDelimited(fieldNumber: 3, payload: projRaw + unknownField, to: &nestedRaw)
    let decodedNested = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: nestedRaw, validate: validateRequestPayload)
    #expect(decodedNested == valid)

    // Unknown-only SessionFrame (no known oneof arm) is still rejected.
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: unknownField) {
            try validateSessionFrame($0, dir: .hostToApp)
        }
    }

    // Duplicate/conflicting oneof on SessionFrame
    var start = Agentaccess_V1_StartCommand()
    start.cols = 80
    start.rows = 24
    start.hostNonce = Data(repeating: 0x11, count: 32)
    start.appNonce = Data(repeating: 0x22, count: 32)
    var f1 = Agentaccess_V1_SessionFrame()
    f1.payload = .startCommand(start)
    let f1Raw = try f1.serializedData()

    var stdinMsg = Agentaccess_V1_StdinInput()
    stdinMsg.data = Data("hi".utf8)
    var f2 = Agentaccess_V1_SessionFrame()
    f2.payload = .stdinInput(stdinMsg)
    let f2Raw = try f2.serializedData()

    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: f1Raw + f2Raw)
    }
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: f2Raw + f2Raw)
    }

    // Split singular Project field with conflicting oneof arms
    var base = valid
    base.clearProject()
    let baseRaw = try base.serializedData()

    var git = Agentaccess_V1_GitRepo()
    git.name = "repo"
    var pGit = Agentaccess_V1_Project()
    pGit.kind = .gitRepo(git)
    let pGitRaw = try pGit.serializedData()

    var dir = Agentaccess_V1_Directory()
    dir.path = "/tmp"
    var pDir = Agentaccess_V1_Project()
    pDir.kind = .directory(dir)
    let pDirRaw = try pDir.serializedData()

    var splitRaw = baseRaw
    appendLengthDelimited(fieldNumber: 3, payload: pGitRaw, to: &splitRaw)
    appendLengthDelimited(fieldNumber: 3, payload: pDirRaw, to: &splitRaw)
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: splitRaw, validate: validateRequestPayload)
    }
}

@Test func strictProtobufRejectsBalancedGroupsInNestedMessages() throws {
    let group = makeVarintTag(fieldNumber: 99, wireType: 3) + makeVarintTag(fieldNumber: 99, wireType: 4)

    func field(_ number: Int, _ payload: Data) -> Data {
        var raw = Data()
        appendLengthDelimited(fieldNumber: number, payload: payload, to: &raw)
        return raw
    }

    // Group tags are valid as opaque terminal bytes, but not as fields of TerminalOutput or LoopbackListeners.
    let output = field(1, group)
    let frame = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: field(10, output))
    #expect(frame.terminalOutput.data == group)
    #expect(throws: ProtocolValidationError.self) {
        try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: field(10, output + group))
    }
    #expect(throws: ProtocolValidationError.self) {
        try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: field(14, field(1, group)))
    }

    let envelope = try makeSessionEnvelope().serializedData()
    #expect(throws: ProtocolValidationError.self) {
        try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: field(4, envelope + group))
    }

    let sealed = try makeSealedEnvelope().serializedData()
    #expect(throws: ProtocolValidationError.self) {
        try StrictProtobuf.decode(Agentaccess_V1_DenyRequestRequest.self, from: field(1, sealed + group))
    }
    for number in [11, 13] { // payload and deny_reason
        let record = field(number, sealed + group)
        #expect(throws: ProtocolValidationError.self) {
            try StrictProtobuf.decode(Agentaccess_V1_AuthRequestRecord.self, from: record)
        }
        #expect(throws: ProtocolValidationError.self) {
            try StrictProtobuf.decode(Agentaccess_V1_ListRequestsResponse.self, from: field(1, Data()) + field(1, record))
        }
    }
}

@Test func denyReasonPayloadRequestAndRecordValidation() throws {
    let limit = String(repeating: "é", count: ProtocolConstants.maxReasonRunes)
    var payload = Agentaccess_V1_DenyReasonPayload()
    payload.reason = limit
    try validateDenyReasonPayload(payload)
    for reason in ["", " \n\t ", limit + "é"] {
        payload.reason = reason
        #expect(throws: ProtocolValidationError.self) { try validateDenyReasonPayload(payload) }
    }

    var request = Agentaccess_V1_DenyRequestRequest()
    try validateDenyRequestRequest(request)
    request.denyReason = Agentaccess_V1_SealedEnvelope()
    #expect(throws: ProtocolValidationError.self) { try validateDenyRequestRequest(request) }

    var record = Agentaccess_V1_AuthRequestRecord()
    record.id = testReqID1
    record.userID = "user-1"
    record.hostID = "host-1"
    record.state = .denied
    record.createdAt = 1000
    record.triggerAt = 1000
    record.escalateAt = 1300
    record.expiresAt = 87400
    record.payload = makeSealedEnvelope()
    try validateAuthRequestRecord(record)
    #expect(!record.hasResolvedAt)
    record.resolvedAt = record.createdAt
    let raw = try record.serializedData()
    let decoded = try StrictProtobuf.decode(Agentaccess_V1_AuthRequestRecord.self, from: raw, validate: validateAuthRequestRecord)
    #expect(decoded.hasResolvedAt)
    #expect(decoded.resolvedAt == record.createdAt)
    record.state = .pending
    #expect(throws: ProtocolValidationError.self) { try validateAuthRequestRecord(record) }
    record.state = .expired
    #expect(throws: ProtocolValidationError.self) { try validateAuthRequestRecord(record) }
    record.resolvedAt = record.expiresAt
    try validateAuthRequestRecord(record)
    record.clearResolvedAt()
    record.state = .denied
    record.denyReason = makeSealedEnvelope()
    try validateAuthRequestRecord(record)

    record.state = .pending
    #expect(throws: ProtocolValidationError.self) { try validateAuthRequestRecord(record) }
    record.state = .denied
    record.denyReason = request.denyReason
    #expect(throws: ProtocolValidationError.self) { try validateAuthRequestRecord(record) }

    // A newer envelope must not hide the request (or fail the whole list), but cannot be opened.
    record.clearDenyReason()
    record.payload.version = 2
    record.payload.clearSalt()
    try validateAuthRequestRecord(record)
    #expect(throws: ProtocolValidationError.self) { try validateRequestEnvelope(record.payload) }
}

@Test func strictProtobufRejectsWireGroupTags() throws {
    let deepStartGroup = Data(repeating: 0x0B, count: 5000)
    let singleStartGroup = Data([0x0B])
    let singleEndGroup = Data([0x0C])

    let valid = makeValidRequestPayload()
    let validRaw = try valid.serializedData()
    let reqWithGroup = validRaw + makeVarintTag(fieldNumber: 99, wireType: 3)

    var baseNoProj = valid
    baseNoProj.clearProject()
    var nestedProjectGroup = try baseNoProj.serializedData()
    appendLengthDelimited(fieldNumber: 3, payload: deepStartGroup, to: &nestedProjectGroup)

    for payload in [deepStartGroup, singleStartGroup, singleEndGroup, reqWithGroup, nestedProjectGroup] {
        #expect(throws: ProtocolValidationError.self) {
            _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: payload, validate: validateRequestPayload)
        }
    }

    #expect(throws: ProtocolValidationError.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_SessionFrame.self, from: deepStartGroup) {
            try validateSessionFrame($0, dir: .appToHost)
        }
    }

    #expect(throws: ProtocolValidationError.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_WireFrame.self, from: deepStartGroup, validate: validateWireFrame)
    }
}

@Test func wireFrameAndSessionFrameNoncesAndResponses() throws {
    let hostNonce = Data(repeating: 0xAA, count: 32)
    let appNonce = Data(repeating: 0xBB, count: 32)

    let sealed = makeSealedEnvelope()
    try validateSealedEnvelope(sealed)
    var badSalt = sealed
    badSalt.salt = Data(repeating: 0x01, count: ProtocolConstants.keySize - 1)
    #expect(throws: Error.self) { try validateSealedEnvelope(badSalt) }
    #expect(throws: Error.self) { try validateEncryptedEnvelope(makeSessionEnvelope(seq: 0)) }

    let env = makeSessionEnvelope(seq: 1)

    var wf = Agentaccess_V1_WireFrame()
    wf.requestID = testReqID1
    wf.attempt = 1
    wf.direction = .appToHost
    wf.envelope = env
    wf.hostNonce = hostNonce
    wf.appNonce = appNonce
    try validateWireFrame(wf)

    var badHostNonce = wf
    badHostNonce.hostNonce = Data(repeating: 0xAA, count: 31)
    #expect(throws: Error.self) { try validateWireFrame(badHostNonce) }

    var badAppNonce = wf
    badAppNonce.appNonce = Data()
    #expect(throws: Error.self) { try validateWireFrame(badAppNonce) }

    var sc = Agentaccess_V1_StartCommand()
    sc.cols = 80
    sc.rows = 24
    sc.hostNonce = hostNonce
    sc.appNonce = appNonce
    var sf = Agentaccess_V1_SessionFrame()
    sf.payload = .startCommand(sc)
    try validateSessionFrame(sf, dir: .appToHost)
    try validateFrameOutcome(sf, outcome: .unspecified)

    var badSC = sc
    badSC.hostNonce = Data(repeating: 0xAA, count: 16)
    var badSF = Agentaccess_V1_SessionFrame()
    badSF.payload = .startCommand(badSC)
    #expect(throws: Error.self) { try validateSessionFrame(badSF, dir: .appToHost) }

    // LoopbackHTTPResponse statusCode == 0 with empty errorMessage rejected
    var resp = Agentaccess_V1_LoopbackHTTPResponse()
    resp.correlationID = "c1"
    resp.statusCode = 0
    resp.errorMessage = ""
    #expect(throws: Error.self) { try validateLoopbackHTTPResponse(resp) }

    resp.errorMessage = "connection refused"
    try validateLoopbackHTTPResponse(resp)

    // CapturedURL with empty host rejected
    var badURL = Agentaccess_V1_CapturedURL()
    badURL.url = "http://"
    badURL.source = "shim"
    #expect(throws: Error.self) { try validateCapturedURL(badURL) }

    // LoopbackListeners valid on HOST_TO_APP (including empty), rejected on APP_TO_HOST or invalid targets.
    var t4 = Agentaccess_V1_LoopbackTarget()
    t4.host = "127.0.0.1"
    t4.port = 49152
    var t6 = Agentaccess_V1_LoopbackTarget()
    t6.host = "::1"
    t6.port = 49152
    var listeners = Agentaccess_V1_LoopbackListeners()
    listeners.targets = [t4, t6]
    var listenersFrame = Agentaccess_V1_SessionFrame()
    listenersFrame.payload = .loopbackListeners(listeners)
    try validateSessionFrame(listenersFrame, dir: .hostToApp)
    try validateFrameOutcome(listenersFrame, outcome: .unspecified)
    #expect(throws: Error.self) { try validateSessionFrame(listenersFrame, dir: .appToHost) }

    var emptyListenersFrame = Agentaccess_V1_SessionFrame()
    emptyListenersFrame.payload = .loopbackListeners(Agentaccess_V1_LoopbackListeners())
    try validateSessionFrame(emptyListenersFrame, dir: .hostToApp)

    for (badHost, badPort) in [("localhost", UInt32(8080)), ("0.0.0.0", 8080), ("127.0.0.1", 0), ("::1", 65536)] {
        var bad = Agentaccess_V1_LoopbackTarget()
        bad.host = badHost
        bad.port = badPort
        var badList = Agentaccess_V1_LoopbackListeners()
        badList.targets = [bad]
        #expect(throws: ProtocolValidationError.self) { try validateLoopbackListeners(badList) }
    }
    var dupList = Agentaccess_V1_LoopbackListeners()
    dupList.targets = [t4, t4]
    #expect(throws: ProtocolValidationError.self) { try validateLoopbackListeners(dupList) }

    var overLimit = Agentaccess_V1_LoopbackListeners()
    overLimit.targets = (0..<(ProtocolConstants.maxLoopbackListeners + 1)).map { i in
        var t = Agentaccess_V1_LoopbackTarget()
        t.host = "127.0.0.1"
        t.port = UInt32(10000 + i)
        return t
    }
    #expect(throws: ProtocolValidationError.self) { try validateLoopbackListeners(overLimit) }
}

@Test func phase2And3MessagesValidationAndStrictDecode() throws {
    var unknownField = Data()
    appendLengthDelimited(fieldNumber: 99, payload: Data("unknown".utf8), to: &unknownField)

    // 1. EntitlementStatus
    var inactiveZero = Agentaccess_V1_EntitlementStatus()
    inactiveZero.active = false
    inactiveZero.entitledUntil = 0
    try validateEntitlementStatus(inactiveZero)

    var inactivePast = Agentaccess_V1_EntitlementStatus()
    inactivePast.active = false
    inactivePast.entitledUntil = 1_700_000_000
    try validateEntitlementStatus(inactivePast)

    var active = Agentaccess_V1_EntitlementStatus()
    active.active = true
    active.entitledUntil = 1_700_086_400
    let activeRaw = try active.serializedData()
    let decodedActive = try StrictProtobuf.decode(
        Agentaccess_V1_EntitlementStatus.self,
        from: activeRaw,
        validate: validateEntitlementStatus
    )
    #expect(decodedActive == active)

    var activeZero = Agentaccess_V1_EntitlementStatus()
    activeZero.active = true
    activeZero.entitledUntil = 0
    #expect(throws: Error.self) { try validateEntitlementStatus(activeZero) }

    var activeNegative = Agentaccess_V1_EntitlementStatus()
    activeNegative.active = true
    activeNegative.entitledUntil = -1
    #expect(throws: Error.self) { try validateEntitlementStatus(activeNegative) }

    var inactiveNegative = Agentaccess_V1_EntitlementStatus()
    inactiveNegative.active = false
    inactiveNegative.entitledUntil = -10
    #expect(throws: Error.self) { try validateEntitlementStatus(inactiveNegative) }

    let fwdEnt = try StrictProtobuf.decode(
        Agentaccess_V1_EntitlementStatus.self,
        from: activeRaw + unknownField,
        validate: validateEntitlementStatus
    )
    #expect(fwdEnt.active == active.active && fwdEnt.entitledUntil == active.entitledUntil)

    // 2. AppleAuthRequest
    for platform in [Agentaccess_V1_DevicePlatform.macos, .ios, .ipados] {
        var req = Agentaccess_V1_AppleAuthRequest()
        req.identityToken = "id-token-jwt"
        req.deviceName = "iPhone 16 Pro"
        req.platform = platform
        let raw = try req.serializedData()
        let decoded = try StrictProtobuf.decode(
            Agentaccess_V1_AppleAuthRequest.self,
            from: raw,
            validate: validateAppleAuthRequest
        )
        #expect(decoded == req)
    }

    var badTokenReq = Agentaccess_V1_AppleAuthRequest()
    badTokenReq.identityToken = "  "
    badTokenReq.deviceName = "Mac"
    badTokenReq.platform = .macos
    #expect(throws: Error.self) { try validateAppleAuthRequest(badTokenReq) }

    var badDeviceNameReq = Agentaccess_V1_AppleAuthRequest()
    badDeviceNameReq.identityToken = "tok"
    badDeviceNameReq.deviceName = ""
    badDeviceNameReq.platform = .ios
    #expect(throws: Error.self) { try validateAppleAuthRequest(badDeviceNameReq) }

    var unspecifiedPlatformReq = Agentaccess_V1_AppleAuthRequest()
    unspecifiedPlatformReq.identityToken = "tok"
    unspecifiedPlatformReq.deviceName = "Mac"
    unspecifiedPlatformReq.platform = .unspecified
    #expect(throws: Error.self) { try validateAppleAuthRequest(unspecifiedPlatformReq) }

    var unknownEnumPlatformReq = Agentaccess_V1_AppleAuthRequest()
    unknownEnumPlatformReq.identityToken = "tok"
    unknownEnumPlatformReq.deviceName = "Mac"
    unknownEnumPlatformReq.platform = .UNRECOGNIZED(99)
    #expect(throws: Error.self) { try validateAppleAuthRequest(unknownEnumPlatformReq) }
    let unknownEnumRaw = try unknownEnumPlatformReq.serializedData()
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(
            Agentaccess_V1_AppleAuthRequest.self,
            from: unknownEnumRaw,
            validate: validateAppleAuthRequest
        )
    }

    // 3. AppleAuthResponse
    var dev = Agentaccess_V1_DeviceRecord()
    dev.id = "dev-1"
    dev.name = "iPhone"
    dev.platform = .ios
    dev.createdAt = 1_700_000_000

    var resp = Agentaccess_V1_AppleAuthResponse()
    resp.userID = "user-uuid-1"
    resp.device = dev
    resp.deviceToken = "dev-token-1"
    resp.entitlement = active

    let respRaw = try resp.serializedData()
    let decodedResp = try StrictProtobuf.decode(
        Agentaccess_V1_AppleAuthResponse.self,
        from: respRaw,
        validate: validateAppleAuthResponse
    )
    #expect(decodedResp == resp)

    var badUserResp = resp
    badUserResp.userID = " "
    #expect(throws: Error.self) { try validateAppleAuthResponse(badUserResp) }

    var missingDeviceResp = resp
    missingDeviceResp.clearDevice()
    #expect(throws: Error.self) { try validateAppleAuthResponse(missingDeviceResp) }

    var badDeviceResp = resp
    badDeviceResp.device.id = ""
    #expect(throws: Error.self) { try validateAppleAuthResponse(badDeviceResp) }

    var badDeviceTokenResp = resp
    badDeviceTokenResp.deviceToken = "\t"
    #expect(throws: Error.self) { try validateAppleAuthResponse(badDeviceTokenResp) }

    var missingEntitlementResp = resp
    missingEntitlementResp.clearEntitlement()
    #expect(throws: Error.self) { try validateAppleAuthResponse(missingEntitlementResp) }
    let missingEntitlementRaw = try missingEntitlementResp.serializedData()
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(
            Agentaccess_V1_AppleAuthResponse.self,
            from: missingEntitlementRaw,
            validate: validateAppleAuthResponse
        )
    }

    var badEntitlementResp = resp
    badEntitlementResp.entitlement = activeZero
    #expect(throws: Error.self) { try validateAppleAuthResponse(badEntitlementResp) }

    // 4. UpdateAPNsTokenRequest
    var apnsReq = Agentaccess_V1_UpdateAPNsTokenRequest()
    apnsReq.apnsToken = "deadbeef"
    let apnsRaw = try apnsReq.serializedData()
    let decodedAPNs = try StrictProtobuf.decode(
        Agentaccess_V1_UpdateAPNsTokenRequest.self,
        from: apnsRaw,
        validate: validateUpdateAPNsTokenRequest
    )
    #expect(decodedAPNs == apnsReq)

    var emptyAPNs = Agentaccess_V1_UpdateAPNsTokenRequest()
    emptyAPNs.apnsToken = "  "
    #expect(throws: Error.self) { try validateUpdateAPNsTokenRequest(emptyAPNs) }

    // 5. VerifyAppStoreTransactionRequest
    var verifyReq = Agentaccess_V1_VerifyAppStoreTransactionRequest()
    verifyReq.signedTransactionJws = "eyJhbGciOiJFUzI1NiJ9.payload.sig"
    let verifyRaw = try verifyReq.serializedData()
    let decodedVerify = try StrictProtobuf.decode(
        Agentaccess_V1_VerifyAppStoreTransactionRequest.self,
        from: verifyRaw,
        validate: validateVerifyAppStoreTransactionRequest
    )
    #expect(decodedVerify == verifyReq)

    var emptyVerify = Agentaccess_V1_VerifyAppStoreTransactionRequest()
    emptyVerify.signedTransactionJws = ""
    #expect(throws: Error.self) { try validateVerifyAppStoreTransactionRequest(emptyVerify) }

    // 6. DeleteAccountRequest
    var delReq = Agentaccess_V1_DeleteAccountRequest()
    delReq.authorizationCode = "c123456"
    let delRaw = try delReq.serializedData()
    let decodedDel = try StrictProtobuf.decode(
        Agentaccess_V1_DeleteAccountRequest.self,
        from: delRaw,
        validate: validateDeleteAccountRequest
    )
    #expect(decodedDel == delReq)

    var emptyDel = Agentaccess_V1_DeleteAccountRequest()
    emptyDel.authorizationCode = "\n"
    #expect(throws: Error.self) { try validateDeleteAccountRequest(emptyDel) }
}

@Test func releasedRequestRequiresAbsentSalt() throws {
    var env = makeSealedEnvelope()
    env.clearSalt()
    let wire = try env.serializedData()
    for field in [Data([0x10, 1]), Data([0x12, 0])] {
        #expect(throws: ProtocolValidationError.self) {
            _ = try StrictProtobuf.decode(Agentaccess_V1_SealedEnvelope.self, from: wire + field, validate: validateRequestEnvelope)
        }
    }
    var denial = Agentaccess_V1_DenyRequestRequest()
    denial.denyReason = env
    #expect(throws: ProtocolValidationError.self) { try validateDenyRequestRequest(denial) }
}

@Test func requestIDAndRelaySocketFrameCodec() throws {
    #expect(isValidRequestID(testReqID1))
    #expect(isValidRequestID(testReqID2))
    for bad in [
        "",
        "req-1",
        "req_0123456789ABCDEF0123456789abcdef",
        "req_0123456789abcdef0123456789abcde",
        "req_0123456789abcdef0123456789abcdef0",
        "req_0123456789abcdef0123456789abcdeg",
        "req_../0123456789abcdef0123456789ab",
    ] {
        #expect(!isValidRequestID(bad))
    }

    #expect(try formatFrameDirection(.hostToApp) == "host_to_app")
    #expect(try formatFrameDirection(.appToHost) == "app_to_host")
    #expect(try parseFrameDirection("host_to_app") == .hostToApp)
    #expect(try parseFrameDirection("app_to_host") == .appToHost)
    #expect(throws: ProtocolValidationError.self) { _ = try parseFrameDirection("other") }

    let hostNonce = Data(repeating: 0x11, count: ProtocolConstants.sessionNonceSize)
    let appNonce = Data(repeating: 0x22, count: ProtocolConstants.sessionNonceSize)

    var wf = Agentaccess_V1_WireFrame()
    wf.requestID = testReqID1
    wf.attempt = 1
    wf.direction = .hostToApp
    wf.envelope = makeSessionEnvelope(seq: 1)
    wf.hostNonce = hostNonce
    wf.appNonce = appNonce

    var blobRef = Agentaccess_V1_WireFrameBlobRef()
    blobRef.requestID = testReqID1
    blobRef.attempt = 1
    blobRef.direction = .hostToApp
    blobRef.seq = 2

    var hostJoin = Agentaccess_V1_HostSessionJoin()
    hostJoin.hostNonce = hostNonce

    var appJoined = Agentaccess_V1_AppSessionJoined()
    appJoined.hostNonce = hostNonce

    var presence = Agentaccess_V1_MacPresenceUpdate()
    presence.status = .onlineUnlocked
    presence.shownRequestIds = [testReqID1]

    var closed = Agentaccess_V1_SocketClosed()
    closed.reason = .requestTerminal
    closed.detail = "done"

    var aborted = Agentaccess_V1_SocketClosed()
    aborted.reason = .attemptAborted
    aborted.detail = "app disconnected"
    aborted.attempt = 2

    let validFrames: [Agentaccess_V1_RelaySocketFrame] = [
        .with { $0.socketPing = Agentaccess_V1_SocketPing() },
        .with { $0.socketPong = Agentaccess_V1_SocketPong() },
        .with { $0.socketClosed = closed },
        .with { $0.socketClosed = aborted },
        .with { $0.wireFrame = wf },
        .with { $0.wireFrameBlobRef = blobRef },
        .with { $0.hostSessionJoin = hostJoin },
        .with { $0.hostSessionJoined = Agentaccess_V1_HostSessionJoined() },
        .with { $0.appSessionJoin = Agentaccess_V1_AppSessionJoin() },
        .with { $0.appSessionJoined = appJoined },
        .with { $0.macPresenceUpdate = presence },
        .with { $0.requestsChanged = Agentaccess_V1_RequestsChanged() },
    ]
    for frame in validFrames {
        let encoded = try encodeRelaySocketFrame(frame)
        let decoded = try decodeRelaySocketFrame(encoded)
        #expect(decoded == frame)
    }

    // Reject API GW JSON error frame, empty frame, oversize frame, and conflicting oneofs.
    #expect(throws: ProtocolValidationError.self) {
        _ = try decodeRelaySocketFrame("{\"message\":\"Internal server error\"}")
    }
    #expect(throws: ProtocolValidationError.self) {
        _ = try decodeRelaySocketFrame("")
    }
    #expect(throws: ProtocolValidationError.self) {
        _ = try decodeRelaySocketFrame(String(repeating: "A", count: ProtocolConstants.maxWebSocketFrameBytes + 1))
    }
    let pingRaw = try Agentaccess_V1_RelaySocketFrame.with { $0.socketPing = Agentaccess_V1_SocketPing() }.serializedData()
    let pongRaw = try Agentaccess_V1_RelaySocketFrame.with { $0.socketPong = Agentaccess_V1_SocketPong() }.serializedData()
    #expect(throws: ProtocolValidationError.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_RelaySocketFrame.self, from: pingRaw + pongRaw, validate: validateRelaySocketFrame)
    }

    // Reject removed OFFLINE (4) status on MacPresenceUpdate.
    var offlinePresence = presence
    offlinePresence.status = .UNRECOGNIZED(4)
    #expect(throws: ProtocolValidationError.self) {
        try validateMacPresenceUpdate(offlinePresence)
    }

    // Reject nonzero attempt on non-ATTEMPT_ABORTED SocketClosed frames.
    var badTerminalClosed = closed
    badTerminalClosed.attempt = 1
    #expect(throws: ProtocolValidationError.self) {
        try validateSocketClosed(badTerminalClosed)
    }
    var badReplacedClosed = Agentaccess_V1_SocketClosed()
    badReplacedClosed.reason = .replaced
    badReplacedClosed.attempt = 1
    #expect(throws: ProtocolValidationError.self) {
        try validateSocketClosed(badReplacedClosed)
    }
}
