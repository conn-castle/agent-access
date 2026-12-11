import Foundation
import SwiftProtobuf
import Testing
@testable import AgentAccessProtocol

private func makeZeroSeqEnvelope() -> Agentaccess_V1_EncryptedEnvelope {
    var env = Agentaccess_V1_EncryptedEnvelope()
    env.version = ProtocolConstants.envelopeVersionV1
    env.seq = 0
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

@Test func strictProtobufRejectsUnknownAndConflictingOneofs() throws {
    let valid = makeValidRequestPayload()
    let raw = try valid.serializedData()
    let decoded = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: raw, validate: validateRequestPayload)
    #expect(decoded == valid)

    // Top-level unknown field
    var unknownField = Data()
    appendLengthDelimited(fieldNumber: 99, payload: Data("unexpected".utf8), to: &unknownField)
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: raw + unknownField, validate: validateRequestPayload)
    }

    // Nested unknown field inside Project
    var baseNoProj = valid
    baseNoProj.clearProject()
    var nestedRaw = try baseNoProj.serializedData()
    let projRaw = try valid.project.serializedData()
    appendLengthDelimited(fieldNumber: 3, payload: projRaw + unknownField, to: &nestedRaw)
    #expect(throws: Error.self) {
        _ = try StrictProtobuf.decode(Agentaccess_V1_RequestPayload.self, from: nestedRaw, validate: validateRequestPayload)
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

@Test func wireFrameAndSessionFrameNoncesAndResponses() throws {
    let hostNonce = Data(repeating: 0xAA, count: 32)
    let appNonce = Data(repeating: 0xBB, count: 32)

    var env = makeZeroSeqEnvelope()
    env.seq = 1

    var wf = Agentaccess_V1_WireFrame()
    wf.requestID = "req-1"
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
}
