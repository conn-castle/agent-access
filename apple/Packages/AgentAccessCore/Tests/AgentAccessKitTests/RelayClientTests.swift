import AgentAccessProtocol
import CryptoKit
import Foundation
import Network
import SwiftProtobuf
import Testing
@testable import AgentAccessKit

private final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (HTTPURLResponse, Data)

    private final class HandlerRegistry: @unchecked Sendable {
        let lock = NSLock()
        var handlers: [String: Handler] = [:]
    }

    private static let registry = HandlerRegistry()

    static func register(host: String, handler: @escaping Handler) {
        registry.lock.lock()
        registry.handlers[host] = handler
        registry.lock.unlock()
    }

    static func unregister(host: String) {
        registry.lock.lock()
        registry.handlers.removeValue(forKey: host)
        registry.lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool {
        guard let host = request.url?.host else { return false }
        registry.lock.lock()
        defer { registry.lock.unlock() }
        return registry.handlers[host] != nil
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let host = request.url?.host else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        Self.registry.lock.lock()
        let handler = Self.registry.handlers[host]
        Self.registry.lock.unlock()

        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }

        do {
            let (response, data) = try handler(request)
            if (300..<400).contains(response.statusCode),
               let location = response.value(forHTTPHeaderField: "Location"),
               let redirectURL = URL(string: location) {
                var redirected = URLRequest(url: redirectURL)
                redirected.httpMethod = request.httpMethod
                client?.urlProtocol(self, wasRedirectedTo: redirected, redirectResponse: response)
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty {
                client?.urlProtocol(self, didLoad: data)
            }
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private func makeMockClient(host: String, token: String? = "dev-tok") throws -> URLSessionRelayClient {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [MockURLProtocol.self]
    return try URLSessionRelayClient(
        baseURL: URL(string: "https://\(host)")!,
        deviceToken: token,
        sessionConfiguration: config
    )
}

@Test func relayURLValidatorEnforcesHTTPSExceptLoopback() throws {
    #expect(throws: RelayClientError.self) {
        try URLSessionRelayClient(baseURL: URL(string: "http://agent-access.dev")!)
    }
    #expect(throws: RelayClientError.self) {
        try RelayURLValidator.webSocketURL(baseURL: URL(string: "http://relay.example.com")!)
    }
    #expect(throws: RelayClientError.self) {
        try RelayURLValidator.validateWSBaseURL(URL(string: "ws://insecure.example.com")!)
    }

    let defaultWS = try RelayURLValidator.webSocketURL(
        baseURL: AgentAccessConstants.defaultRelayURL,
        queryItems: [URLQueryItem(name: "role", value: "mac")]
    )
    #expect(defaultWS.absoluteString == "wss://ws.agent-access.dev/?role=mac")

    let overrideWS = try RelayURLValidator.webSocketURL(
        baseURL: AgentAccessConstants.defaultRelayURL,
        wsBaseURLOverride: URL(string: "wss://custom-ws.example.com/")!,
        queryItems: [URLQueryItem(name: "role", value: "mac")]
    )
    #expect(overrideWS.absoluteString == "wss://custom-ws.example.com/?role=mac")

    let prodClient = try URLSessionRelayClient(baseURL: URL(string: "https://agent-access.dev/")!)
    #expect(prodClient.baseURL.absoluteString == "https://agent-access.dev")

    let prodWS = try RelayURLValidator.webSocketURL(
        baseURL: prodClient.baseURL,
        queryItems: [
            URLQueryItem(name: "role", value: "app"),
            URLQueryItem(name: "attempt", value: "2"),
        ]
    )
    #expect(prodWS.absoluteString == "wss://agent-access.dev/?role=app&attempt=2")

    for loopback in ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"] {
        let client = try URLSessionRelayClient(baseURL: URL(string: loopback)!)
        let ws = try RelayURLValidator.webSocketURL(
            baseURL: client.baseURL,
            queryItems: [URLQueryItem(name: "role", value: "mac")]
        )
        #expect(ws.scheme == "ws")
    }
}

@Test func relayClientBlocksHTTPRedirects() async throws {
    let targetListener = try NWListener(using: .tcp, on: .any)
    let redirectListener = try NWListener(using: .tcp, on: .any)
    let queue = DispatchQueue(label: "redirect-test-listeners")

    actor Tracker {
        var targetCalled = false
        func markTargetCalled() { targetCalled = true }
    }
    let tracker = Tracker()

    let targetPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
        nonisolated(unsafe) var resumed = false
        targetListener.stateUpdateHandler = { state in
            if case .ready = state, !resumed, let port = targetListener.port?.rawValue {
                resumed = true
                continuation.resume(returning: port)
            }
        }
        targetListener.newConnectionHandler = { conn in
            Task { await tracker.markTargetCalled() }
            conn.start(queue: queue)
            conn.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8), completion: .contentProcessed { _ in
                conn.cancel()
            })
        }
        targetListener.start(queue: queue)
    }
    defer { targetListener.cancel() }

    let redirectPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
        nonisolated(unsafe) var resumed = false
        redirectListener.stateUpdateHandler = { state in
            if case .ready = state, !resumed, let port = redirectListener.port?.rawValue {
                resumed = true
                continuation.resume(returning: port)
            }
        }
        redirectListener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                let response = [
                    "HTTP/1.1 302 Found",
                    "Location: http://127.0.0.1:\(targetPort)/v1/devices",
                    "Content-Length: 0",
                    "Connection: close",
                    "",
                    "",
                ].joined(separator: "\r\n")
                conn.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                    conn.cancel()
                })
            }
        }
        redirectListener.start(queue: queue)
    }
    defer { redirectListener.cancel() }

    let client = try URLSessionRelayClient(
        baseURL: URL(string: "http://127.0.0.1:\(redirectPort)")!,
        deviceToken: "dev-tok"
    )
    do {
        _ = try await client.listDevices()
        Issue.record("Expected redirect to be blocked")
    } catch let error as RelayClientError {
        #expect(error == .redirectBlocked(302))
    }
    #expect(await tracker.targetCalled == false)
}

@Test func relayClientAllowsUnknownOptionalFieldsAndRejectsInvalidPayloads() async throws {
    let host = "strict-proto.agent-access.invalid"
    let badHost = "bad-enum.agent-access.invalid"
    defer {
        MockURLProtocol.unregister(host: host)
        MockURLProtocol.unregister(host: badHost)
    }

    for (targetHost, platform) in [(host, Agentaccess_V1_DevicePlatform.macos), (badHost, .UNRECOGNIZED(99))] {
        MockURLProtocol.register(host: targetHost) { request in
            #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer dev-tok")
            #expect(request.value(forHTTPHeaderField: "Accept") == ProtocolConstants.contentTypeProtobuf)
            var dev = Agentaccess_V1_DeviceRecord()
            dev.id = "dev-1"; dev.name = "MacBook"; dev.platform = platform; dev.createdAt = 100
            var listResp = Agentaccess_V1_ListDevicesResponse(); listResp.devices = [dev]
            var bytes = try listResp.serializedData()
            bytes.append(contentsOf: [0x9A, 0x06, 0x03, 0x66, 0x6F, 0x6F]) // unknown optional field #99
            let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf])!
            return (resp, bytes)
        }
    }

    let list = try await makeMockClient(host: host).listDevices()
    #expect(list.devices.map(\.id) == ["dev-1"])

    do {
        _ = try await makeMockClient(host: badHost).listDevices()
        Issue.record("Expected unknown enum value to be rejected")
    } catch let error as RelayClientError {
        if case .protobufDecodeError = error {
            // Expected
        } else {
            Issue.record("Unexpected error: \(error)")
        }
    }
}

@Test func relayClientMapsErrorCodesAndAccountKey409() async throws {
    let host = "errors.agent-access.invalid"
    defer { MockURLProtocol.unregister(host: host) }

    let codes: [(Agentaccess_V1_ErrorCode, Int, RelayClientError)] = [
        (.subscriptionInactive, 402, .subscriptionInactive("sub expired")),
        (.alreadyInProgress, 409, .alreadyInProgress("busy")),
        (.unauthorized, 401, .unauthorized("bad token")),
        (.conflict, 409, .conflict("dup")),
        (.expired, 410, .expired("gone")),
        (.notFound, 404, .notFound("missing")),
        (.invalidRequest, 400, .invalidRequest("bad input")),
    ]

    for (code, status, expected) in codes {
        MockURLProtocol.register(host: host) { request in
            var errResp = Agentaccess_V1_ErrorResponse()
            errResp.code = code
            errResp.message = switch expected {
            case .subscriptionInactive(let m),
                 .alreadyInProgress(let m),
                 .unauthorized(let m),
                 .conflict(let m),
                 .expired(let m),
                 .notFound(let m),
                 .invalidRequest(let m):
                m
            default:
                "err"
            }
            let data = try errResp.serializedData()
            let resp = HTTPURLResponse(
                url: request.url!,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
            )!
            return (resp, data)
        }

        let client = try makeMockClient(host: host)
        do {
            _ = try await client.getBillingStatus()
            Issue.record("Expected error for code \(code)")
        } catch let error as RelayClientError {
            #expect(error == expected)
        }
    }

    // Verify 409 RegisterAccountKeyResponse returns existing key_id with created=false
    let existingKeyID = String(repeating: "a", count: 64)
    MockURLProtocol.register(host: host) { request in
        #expect(request.value(forHTTPHeaderField: "Content-Type") == ProtocolConstants.contentTypeProtobuf)
        var regResp = Agentaccess_V1_RegisterAccountKeyResponse()
        regResp.keyID = existingKeyID
        regResp.created = false
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 409,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try regResp.serializedData())
    }

    let client = try makeMockClient(host: host)
    let regResult = try await client.registerAccountKey(keyID: String(repeating: "b", count: 64))
    #expect(regResult.statusCode == 409)
    #expect(regResult.response.created == false)
    #expect(regResult.response.keyID == existingKeyID)

    // 409 response claiming created == true must be rejected
    MockURLProtocol.register(host: host) { request in
        var regResp = Agentaccess_V1_RegisterAccountKeyResponse()
        regResp.keyID = existingKeyID
        regResp.created = true
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 409,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try regResp.serializedData())
    }
    do {
        _ = try await client.registerAccountKey(keyID: String(repeating: "b", count: 64))
        Issue.record("Expected 409 with created=true to be rejected")
    } catch let error as RelayClientError {
        if case .invalidResponse = error {
            // Expected
        } else {
            Issue.record("Unexpected error: \(error)")
        }
    }

    // Invalid (non-64-hex) key_id in RegisterAccountKeyResponse must be rejected
    MockURLProtocol.register(host: host) { request in
        var regResp = Agentaccess_V1_RegisterAccountKeyResponse()
        regResp.keyID = "not-64-hex"
        regResp.created = false
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 409,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try regResp.serializedData())
    }
    await #expect(throws: RelayClientError.self) {
        _ = try await client.registerAccountKey(keyID: String(repeating: "b", count: 64))
    }

    // 201 Created returns (response, 201) when key_id matches candidate
    let candidateKeyID = String(repeating: "c", count: 64)
    MockURLProtocol.register(host: host) { request in
        var regResp = Agentaccess_V1_RegisterAccountKeyResponse()
        regResp.keyID = candidateKeyID
        regResp.created = true
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 201,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try regResp.serializedData())
    }
    let createdResult = try await client.registerAccountKey(keyID: candidateKeyID)
    #expect(createdResult.statusCode == 201)
    #expect(createdResult.response.created == true)
    #expect(createdResult.response.keyID == candidateKeyID)
}

@Test func relayClientUpdateBaseURLClearsDeviceTokenOnOriginChange() async throws {
    let host1 = "origin1.agent-access.invalid"
    let host2 = "origin2.agent-access.invalid"
    defer {
        MockURLProtocol.unregister(host: host1)
        MockURLProtocol.unregister(host: host2)
    }

    MockURLProtocol.register(host: host1) { request in
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer secret-tok")
        let listResp = Agentaccess_V1_ListDevicesResponse()
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try listResp.serializedData())
    }

    let client = try makeMockClient(host: host1, token: "secret-tok")

    // Updating to same origin (explicit :443 and trailing slash) preserves token.
    try client.updateBaseURL(URL(string: "https://\(host1):443/")!)
    _ = try await client.listDevices()

    // Switching to a different origin clears deviceToken so the old bearer token is never sent.
    actor Flag {
        var value = false
        func set() { value = true }
    }
    let host2Called = Flag()
    MockURLProtocol.register(host: host2) { request in
        Task { await host2Called.set() }
        let listResp = Agentaccess_V1_ListDevicesResponse()
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try listResp.serializedData())
    }

    try client.updateBaseURL(URL(string: "https://\(host2)")!)
    do {
        _ = try await client.listDevices()
        Issue.record("Expected missingDeviceToken after origin switch")
    } catch let error as RelayClientError {
        #expect(error == .missingDeviceToken)
    }
    #expect(await host2Called.value == false)
}

@Test func relayClientCallsDistinctVerifyAndRestoreBillingEndpoints() async throws {
    let host = "billing.agent-access.invalid"
    defer { MockURLProtocol.unregister(host: host) }

    actor PathRecorder {
        var paths: [String] = []
        func record(_ path: String) { paths.append(path) }
    }
    let recorder = PathRecorder()

    MockURLProtocol.register(host: host) { request in
        let path = request.url?.path ?? ""
        Task { await recorder.record(path) }
        var status = Agentaccess_V1_EntitlementStatus()
        status.active = true
        status.entitledUntil = 1_850_000_000
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try status.serializedData())
    }

    let client = try makeMockClient(host: host)
    let verifyStatus = try await client.verifyAppStoreTransaction(jws: "jws-verify")
    let restoreStatus = try await client.restoreAppStoreTransaction(jws: "jws-restore")
    #expect(verifyStatus.active == true)
    #expect(restoreStatus.active == true)

    try await Task.sleep(for: .milliseconds(20))
    let recordedPaths = await recorder.paths
    #expect(recordedPaths == ["/v1/billing/appstore/verify", "/v1/billing/appstore/restore"])
}

private func encodeServerTextWSFrame(_ text: String) -> Data {
    let payload = Data(text.utf8)
    var wsFrame = Data([0x81]) // FIN + Text frame
    if payload.count < 126 {
        wsFrame.append(UInt8(payload.count))
    } else {
        wsFrame.append(126)
        var len = UInt16(payload.count).bigEndian
        withUnsafeBytes(of: &len) { wsFrame.append(contentsOf: $0) }
    }
    wsFrame.append(payload)
    return wsFrame
}

@Test func relayClientConnectAppSessionJoinsAndExchangesTextFramesAndIgnoresGatewayJSON() async throws {
    let reqID = "req_000000000000000000000000000000a1"
    let expectedHostNonce = Data((0..<32).map { UInt8($0 + 1) })

    let listener = try NWListener(using: .tcp, on: .any)
    let portQueue = DispatchQueue(label: "ws-test-listener")

    let boundPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
        nonisolated(unsafe) var resumed = false
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if !resumed, let port = listener.port?.rawValue {
                    resumed = true
                    continuation.resume(returning: port)
                }
            case .failed(let error):
                if !resumed {
                    resumed = true
                    continuation.resume(throwing: error)
                }
            default:
                break
            }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: portQueue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                guard let data, let requestText = String(data: data, encoding: .utf8) else { return }
                let lines = requestText.components(separatedBy: "\r\n")
                var secKey = ""
                for line in lines where line.lowercased().hasPrefix("sec-websocket-key:") {
                    secKey = line.dropFirst("sec-websocket-key:".count).trimmingCharacters(in: .whitespaces)
                }
                let magic = secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                let accept = Data(Insecure.SHA1.hash(data: Data(magic.utf8))).base64EncodedString()

                let handshake = [
                    "HTTP/1.1 101 Switching Protocols",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    "Sec-WebSocket-Accept: \(accept)",
                    "",
                    "",
                ].joined(separator: "\r\n")

                conn.send(content: Data(handshake.utf8), completion: .contentProcessed { _ in
                    // Wait for client's AppSessionJoin text frame, then send gateway JSON + AppSessionJoined + WireFrame.
                    conn.receive(minimumIncompleteLength: 2, maximumLength: 8192) { _, _, _, _ in
                        var joined = Agentaccess_V1_AppSessionJoined()
                        joined.hostNonce = expectedHostNonce
                        var joinedSF = Agentaccess_V1_RelaySocketFrame()
                        joinedSF.kind = .appSessionJoined(joined)
                        let joinedText = (try? encodeRelaySocketFrame(joinedSF)) ?? ""

                        var env = Agentaccess_V1_EncryptedEnvelope()
                        env.version = 1
                        env.seq = 1
                        env.ciphertext = Data(repeating: 0xAA, count: 24)
                        var wf = Agentaccess_V1_WireFrame()
                        wf.requestID = reqID
                        wf.attempt = 2
                        wf.direction = .hostToApp
                        wf.envelope = env
                        wf.hostNonce = expectedHostNonce
                        wf.appNonce = Data(repeating: 0x22, count: 32)
                        var wfSF = Agentaccess_V1_RelaySocketFrame()
                        wfSF.kind = .wireFrame(wf)
                        let wfText = (try? encodeRelaySocketFrame(wfSF)) ?? ""

                        var out = Data()
                        out.append(encodeServerTextWSFrame(#"{"message":"Internal server error","connectionId":"c1"}"#))
                        out.append(encodeServerTextWSFrame(joinedText))
                        out.append(encodeServerTextWSFrame(#"{"message":"Endpoint request timed out"}"#))
                        out.append(encodeServerTextWSFrame(wfText))
                        conn.send(content: out, completion: .contentProcessed { _ in })
                    }
                })
            }
        }
        listener.start(queue: portQueue)
    }
    defer { listener.cancel() }

    let client = try URLSessionRelayClient(
        baseURL: URL(string: "http://127.0.0.1:\(boundPort)")!,
        deviceToken: "dev-tok"
    )
    let (socket, receivedNonce) = try await client.connectAppSession(requestID: reqID, attempt: 2)
    #expect(receivedNonce == expectedHostNonce)

    let event = try await socket.receive()
    guard case .wireFrame(let frame) = event else {
        Issue.record("Expected wireFrame, got \(event)")
        return
    }
    #expect(frame.requestID == reqID)
    #expect(frame.attempt == 2)
    #expect(frame.hostNonce == expectedHostNonce)
    socket.close(reason: nil)
}

@Test func relayClientCurrentOriginAndAtomicConnectionSnapshot() async throws {
    let host1 = "snap1.agent-access.invalid"
    let host2 = "snap2.agent-access.invalid"
    defer {
        MockURLProtocol.unregister(host: host1)
        MockURLProtocol.unregister(host: host2)
    }

    actor ViolationTracker {
        var sawCrossOriginToken = false
        func markViolation() { sawCrossOriginToken = true }
    }
    let violations = ViolationTracker()

    MockURLProtocol.register(host: host1) { request in
        if request.value(forHTTPHeaderField: "Authorization") == "Bearer tok-host2" {
            Task { await violations.markViolation() }
        }
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try Agentaccess_V1_ListDevicesResponse().serializedData())
    }
    MockURLProtocol.register(host: host2) { request in
        if request.value(forHTTPHeaderField: "Authorization") == "Bearer tok-host1" {
            Task { await violations.markViolation() }
        }
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, try Agentaccess_V1_ListDevicesResponse().serializedData())
    }

    let client = try makeMockClient(host: host1, token: "tok-host1")
    #expect(client.currentOrigin == "https://\(host1):443")
    let snap1 = client.connectionSnapshot()
    #expect(snap1.baseURL.absoluteString == "https://\(host1)")
    #expect(snap1.deviceToken == "tok-host1")

    try client.updateBaseURL(URL(string: "https://\(host1):443/")!)
    #expect(client.currentOrigin == "https://\(host1):443")
    #expect(client.connectionSnapshot().deviceToken == "tok-host1")

    // Concurrently toggle origins/tokens and dispatch requests; no request may ever carry the other origin's token.
    await withTaskGroup(of: Void.self) { group in
        group.addTask {
            for i in 0..<50 {
                if i.isMultiple(of: 2) {
                    try? client.updateBaseURL(URL(string: "https://\(host2)")!)
                    client.setDeviceToken("tok-host2")
                } else {
                    try? client.updateBaseURL(URL(string: "https://\(host1)")!)
                    client.setDeviceToken("tok-host1")
                }
                await Task.yield()
            }
        }
        for _ in 0..<4 {
            group.addTask {
                for _ in 0..<25 {
                    _ = try? await client.listDevices()
                }
            }
        }
    }

    try await Task.sleep(for: .milliseconds(20))
    #expect(await violations.sawCrossOriginToken == false)

    try client.updateBaseURL(URL(string: "https://\(host2)")!)
    #expect(client.currentOrigin == "https://\(host2):443")
    let snap2 = client.connectionSnapshot()
    #expect(snap2.baseURL.absoluteString == "https://\(host2)")
    #expect(snap2.deviceToken == nil)
}

@Test func urlSessionAppSessionSocketKeepaliveClosesUnresponsivePeer() async throws {
    let listener = try NWListener(using: .tcp, on: .any)
    let portQueue = DispatchQueue(label: "ws-keepalive-test-listener")
    final class HeldConnBox: @unchecked Sendable {
        private let lock = NSLock()
        private var conn: NWConnection?
        func hold(_ c: NWConnection) { lock.withLock { conn = c } }
        func close() { lock.withLock { conn?.cancel(); conn = nil } }
    }
    let heldConn = HeldConnBox()

    let boundPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
        nonisolated(unsafe) var resumed = false
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if !resumed, let port = listener.port?.rawValue {
                    resumed = true
                    continuation.resume(returning: port)
                }
            case .failed(let error):
                if !resumed {
                    resumed = true
                    continuation.resume(throwing: error)
                }
            default:
                break
            }
        }
        listener.newConnectionHandler = { conn in
            heldConn.hold(conn)
            conn.start(queue: portQueue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                guard let data, let requestText = String(data: data, encoding: .utf8) else { return }
                let lines = requestText.components(separatedBy: "\r\n")
                var secKey = ""
                for line in lines where line.lowercased().hasPrefix("sec-websocket-key:") {
                    secKey = line.dropFirst("sec-websocket-key:".count).trimmingCharacters(in: .whitespaces)
                }
                let magic = secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                let accept = Data(Insecure.SHA1.hash(data: Data(magic.utf8))).base64EncodedString()
                let handshake = [
                    "HTTP/1.1 101 Switching Protocols",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    "Sec-WebSocket-Accept: \(accept)",
                    "",
                    "",
                ].joined(separator: "\r\n")
                // Complete upgrade and deliberately ignore all subsequent ping frames (blackhole peer).
                conn.send(content: Data(handshake.utf8), completion: .contentProcessed { _ in })
            }
        }
        listener.start(queue: portQueue)
    }
    defer {
        heldConn.close()
        listener.cancel()
    }

    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }
    let wsTask = session.webSocketTask(with: URL(string: "ws://127.0.0.1:\(boundPort)/v1/sessions/req/app")!)
    wsTask.resume()

    let socket = URLSessionAppSessionSocket(
        task: wsTask,
        keepaliveInterval: .milliseconds(40),
        pingTimeout: .milliseconds(60)
    )

    let start = ContinuousClock.now
    await #expect(throws: RelayClientError.self) {
        _ = try await socket.receive()
    }
    let elapsed = start.duration(to: .now)
    #expect(elapsed < .seconds(2))
}

@Test func urlSessionAppSessionSocketKeepaliveSurvivesRapidPongCancellation() async throws {
    let listener = try NWListener(using: .tcp, on: .any)
    let portQueue = DispatchQueue(label: "ws-keepalive-pong-test-listener")
    final class PeerState: @unchecked Sendable {
        private let lock = NSLock()
        private var conn: NWConnection?
        private var buffer = Data()
        private var pongsSent = 0

        func hold(_ c: NWConnection) { lock.withLock { conn = c } }
        func close() { lock.withLock { conn?.cancel(); conn = nil } }
        func append(_ data: Data) { lock.withLock { buffer.append(data) } }
        func currentPongs() -> Int { lock.withLock { pongsSent } }

        /// Extracts complete WebSocket frames from the receive buffer.
        func drainFrames() -> [(opcode: UInt8, payload: Data)] {
            lock.withLock {
                var frames: [(UInt8, Data)] = []
                while buffer.count >= 2 {
                    let start = buffer.startIndex
                    let b0 = buffer[start]
                    let b1 = buffer[start + 1]
                    let opcode = b0 & 0x0F
                    let masked = (b1 & 0x80) != 0
                    var payloadLen = Int(b1 & 0x7F)
                    var offset = 2
                    if payloadLen == 126 {
                        guard buffer.count >= 4 else { break }
                        payloadLen = (Int(buffer[start + 2]) << 8) | Int(buffer[start + 3])
                        offset = 4
                    } else if payloadLen == 127 {
                        break
                    }
                    let maskLen = masked ? 4 : 0
                    let totalLen = offset + maskLen + payloadLen
                    guard buffer.count >= totalLen else { break }
                    let maskBytes: [UInt8] = masked
                        ? Array(buffer[(start + offset)..<(start + offset + 4)])
                        : []
                    let payloadStart = start + offset + maskLen
                    var payload = Data(buffer[payloadStart..<(payloadStart + payloadLen)])
                    if masked {
                        for i in 0..<payload.count {
                            payload[i] ^= maskBytes[i % 4]
                        }
                    }
                    buffer.removeFirst(totalLen)
                    frames.append((opcode, payload))
                }
                return frames
            }
        }

        func incrementPongs() -> Int {
            lock.withLock {
                pongsSent += 1
                return pongsSent
            }
        }

        func sendTextWireFrame(on conn: NWConnection) {
            var env = Agentaccess_V1_EncryptedEnvelope()
            env.version = 1
            env.seq = 1
            env.ciphertext = Data(repeating: 0xCC, count: 24)

            var wf = Agentaccess_V1_WireFrame()
            wf.requestID = "req_000000000000000000000000000000a2"
            wf.attempt = 1
            wf.direction = .hostToApp
            wf.envelope = env
            wf.hostNonce = Data(repeating: 0x11, count: 32)
            wf.appNonce = Data(repeating: 0x22, count: 32)

            var sf = Agentaccess_V1_RelaySocketFrame()
            sf.kind = .wireFrame(wf)
            let text = (try? encodeRelaySocketFrame(sf)) ?? ""
            conn.send(content: encodeServerTextWSFrame(text), completion: .contentProcessed { _ in })
        }

        func readLoop(on conn: NWConnection, targetPongs: Int) {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    self.append(data)
                    for (opcode, payload) in self.drainFrames() {
                        if opcode == 0x1,
                           let text = String(data: payload, encoding: .utf8),
                           let sf = try? decodeRelaySocketFrame(text),
                           case .socketPing = sf.kind {
                            var pongSF = Agentaccess_V1_RelaySocketFrame()
                            pongSF.kind = .socketPong(Agentaccess_V1_SocketPong())
                            let pongText = (try? encodeRelaySocketFrame(pongSF)) ?? ""
                            let count = self.incrementPongs()
                            conn.send(content: encodeServerTextWSFrame(pongText), completion: .contentProcessed { _ in
                                if count == targetPongs {
                                    self.sendTextWireFrame(on: conn)
                                }
                            })
                        } else if opcode == 0x8 {
                            return
                        }
                    }
                }
                if !isComplete && error == nil {
                    self.readLoop(on: conn, targetPongs: targetPongs)
                }
            }
        }
    }

    let targetPongs = 10
    let peer = PeerState()

    let boundPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
        nonisolated(unsafe) var resumed = false
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if !resumed, let port = listener.port?.rawValue {
                    resumed = true
                    continuation.resume(returning: port)
                }
            case .failed(let error):
                if !resumed {
                    resumed = true
                    continuation.resume(throwing: error)
                }
            default:
                break
            }
        }

        listener.newConnectionHandler = { conn in
            peer.hold(conn)
            conn.start(queue: portQueue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                guard let data, let requestText = String(data: data, encoding: .utf8) else { return }
                let lines = requestText.components(separatedBy: "\r\n")
                var secKey = ""
                for line in lines where line.lowercased().hasPrefix("sec-websocket-key:") {
                    secKey = line.dropFirst("sec-websocket-key:".count).trimmingCharacters(in: .whitespaces)
                }
                let magic = secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                let accept = Data(Insecure.SHA1.hash(data: Data(magic.utf8))).base64EncodedString()
                let handshake = [
                    "HTTP/1.1 101 Switching Protocols",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    "Sec-WebSocket-Accept: \(accept)",
                    "",
                    "",
                ].joined(separator: "\r\n")
                conn.send(content: Data(handshake.utf8), completion: .contentProcessed { _ in
                    peer.readLoop(on: conn, targetPongs: targetPongs)
                })
            }
        }
        listener.start(queue: portQueue)
    }
    defer {
        peer.close()
        listener.cancel()
    }

    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }
    let wsTask = session.webSocketTask(with: URL(string: "ws://127.0.0.1:\(boundPort)/?role=app&request_id=req_000000000000000000000000000000a2&attempt=1")!)
    wsTask.resume()

    let socket = URLSessionAppSessionSocket(
        task: wsTask,
        keepaliveInterval: .milliseconds(10),
        pingTimeout: .seconds(5)
    )
    defer { socket.close(reason: nil) }

    let event = try await socket.receive()
    guard case .wireFrame(let frame) = event else {
        Issue.record("Expected wireFrame, got \(event)")
        return
    }
    #expect(frame.requestID == "req_000000000000000000000000000000a2")
    #expect(peer.currentPongs() >= targetPongs)
}

@Test func sessionReorderBufferOutOfOrderDuplicatesAndWindow() throws {
    var buffer = SessionReorderBuffer()
    func mk(_ seq: UInt64) -> ReorderEntry {
        var env = Agentaccess_V1_EncryptedEnvelope()
        env.version = 1
        env.seq = seq
        env.ciphertext = Data(repeating: 0x01, count: 16)
        var wf = Agentaccess_V1_WireFrame()
        wf.requestID = "req_000000000000000000000000000000a3"
        wf.attempt = 1
        wf.direction = .hostToApp
        wf.envelope = env
        wf.hostNonce = Data(repeating: 1, count: 32)
        wf.appNonce = Data(repeating: 2, count: 32)
        return .wireFrame(wf)
    }

    let now = ContinuousClock.now
    #expect(try buffer.push(mk(3), now: now).isEmpty)
    #expect(buffer.hasGap)
    // Duplicate seq=3 dropped silently.
    #expect(try buffer.push(mk(3), now: now).isEmpty)
    #expect(try buffer.push(mk(2), now: now).isEmpty)
    let drained = try buffer.push(mk(1), now: now)
    #expect(drained.map(\.seq) == [1, 2, 3])
    #expect(!buffer.hasGap)
    // Already delivered seq=2 dropped silently.
    #expect(try buffer.push(mk(2), now: now).isEmpty)
    // Overflow 64-frame window throws explicitly.
    #expect(throws: SessionReorderError.self) {
        _ = try buffer.push(mk(4 + UInt64(SessionReorderBuffer.defaultMaxWindow)), now: now)
    }
}

@Test func relayClientSessionBlobPutGetAndMetadataCheck() async throws {
    let host = "blobs.agent-access.invalid"
    defer { MockURLProtocol.unregister(host: host) }

    let reqID = "req_000000000000000000000000000000a4"
    var env = Agentaccess_V1_EncryptedEnvelope()
    env.version = 1
    env.seq = 9
    env.ciphertext = Data(repeating: 0x55, count: 25 * 1024)
    var wf = Agentaccess_V1_WireFrame()
    wf.requestID = reqID
    wf.attempt = 1
    wf.direction = .hostToApp
    wf.envelope = env
    wf.hostNonce = Data(repeating: 1, count: 32)
    wf.appNonce = Data(repeating: 2, count: 32)
    let rawWF = try wf.serializedData()

    actor BlobStoreBox {
        var data: [String: Data] = [:]
        func put(_ k: String, _ v: Data) { data[k] = v }
        func get(_ k: String) -> Data? { data[k] }
    }
    let box = BlobStoreBox()

    MockURLProtocol.register(host: host) { request in
        let path = request.url?.path ?? ""
        if request.httpMethod == "PUT" {
            let body = request.httpBody ?? Data()
            Task { await box.put(path, body) }
            let resp = HTTPURLResponse(url: request.url!, statusCode: 204, httpVersion: "HTTP/1.1", headerFields: nil)!
            return (resp, Data())
        }
        let resp = HTTPURLResponse(
            url: request.url!,
            statusCode: 200,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": ProtocolConstants.contentTypeProtobuf]
        )!
        return (resp, rawWF)
    }

    let client = try makeMockClient(host: host)
    try await client.putSessionBlob(requestID: reqID, attempt: 1, direction: .appToHost, seq: 9, data: rawWF)
    let fetched = try await client.getSessionBlob(requestID: reqID, attempt: 1, direction: .hostToApp, seq: 9)
    #expect(fetched == wf)

    // Metadata mismatch (asking for seq=10 while blob carries seq=9) fails explicitly!
    await #expect(throws: SessionReorderError.blobMetadataMismatch) {
        _ = try await client.getSessionBlob(requestID: reqID, attempt: 1, direction: .hostToApp, seq: 10)
    }
}

@Test func pongWaiterBoxHandlesEarlyPongIndependentTimeoutsAndCancelCleanup() async throws {
    let box = PongWaiterBox()

    // 1. Early pong arriving BEFORE wait() is buffered and resolves immediately.
    let earlyTicket = try box.register()
    box.resolveOne()
    try await box.wait(earlyTicket, timeout: .milliseconds(50))

    // 2. First waiter finishes quickly; its timeout MUST NOT prematurely time out
    // a second waiter registered shortly before the first waiter's original timeout.
    let t1 = try box.register()
    let t1Task = Task { try await box.wait(t1, timeout: .milliseconds(80)) }
    try await Task.sleep(for: .milliseconds(10))
    box.resolveOne()
    try await t1Task.value

    try await Task.sleep(for: .milliseconds(45))
    let t2 = try box.register()
    let t2Task = Task { try await box.wait(t2, timeout: .milliseconds(250)) }
    // Wait past t1's original 80ms deadline; t2 must still be waiting and then resolve cleanly.
    try await Task.sleep(for: .milliseconds(60))
    box.resolveOne()
    try await t2Task.value

    // 3. Cancelled waiter (simulating task.send failure) does not consume the next waiter's pong.
    let failedSend = try box.register()
    box.cancel(failedSend)
    let t3 = try box.register()
    box.resolveOne()
    try await box.wait(t3, timeout: .milliseconds(50))
}

@Test func relayClientConnectAppSessionEnforcesJoinTimeoutWhenPeerIsSilentOrSendsGatewayJSON() async throws {
    let listener = try NWListener(using: .tcp, on: .any)
    let portQueue = DispatchQueue(label: "dev.agentaccess.test-ws-join-timeout")

    final class SilentPeer: @unchecked Sendable {
        private let lock = NSLock()
        private var conn: NWConnection?
        func hold(_ c: NWConnection) { lock.withLock { conn = c } }
        func close() {
            let c = lock.withLock { defer { conn = nil }; return conn }
            c?.cancel()
        }
    }
    let peer = SilentPeer()

    let boundPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
        nonisolated(unsafe) var resumed = false
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if !resumed, let port = listener.port?.rawValue {
                    resumed = true
                    continuation.resume(returning: port)
                }
            case .failed(let error):
                if !resumed {
                    resumed = true
                    continuation.resume(throwing: error)
                }
            default:
                break
            }
        }
        listener.newConnectionHandler = { conn in
            peer.hold(conn)
            conn.start(queue: portQueue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                guard let data, let requestText = String(data: data, encoding: .utf8) else { return }
                var secKey = ""
                for line in requestText.components(separatedBy: "\r\n") where line.lowercased().hasPrefix("sec-websocket-key:") {
                    secKey = line.dropFirst("sec-websocket-key:".count).trimmingCharacters(in: .whitespaces)
                }
                let magic = secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                let accept = Data(Insecure.SHA1.hash(data: Data(magic.utf8))).base64EncodedString()
                let handshake = [
                    "HTTP/1.1 101 Switching Protocols",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    "Sec-WebSocket-Accept: \(accept)",
                    "",
                    "",
                ].joined(separator: "\r\n")
                conn.send(content: Data(handshake.utf8), completion: .contentProcessed { _ in
                    // Send only a non-protocol API Gateway JSON frame and NEVER send AppSessionJoined.
                    let gwJSON = #"{"message":"Internal server error","connectionId":"c-hang","requestId":"r-hang"}"#
                    conn.send(content: encodeServerTextWSFrame(gwJSON), completion: .contentProcessed { _ in })
                })
            }
        }
        listener.start(queue: portQueue)
    }
    defer {
        peer.close()
        listener.cancel()
    }

    let client = try URLSessionRelayClient(
        baseURL: URL(string: "http://127.0.0.1:\(boundPort)")!,
        deviceToken: "tok-timeout",
        joinTimeout: .milliseconds(250)
    )
    let started = ContinuousClock.now
    do {
        _ = try await client.connectAppSession(requestID: "req_000000000000000000000000000000a5", attempt: 1)
        Issue.record("Expected handshakeTimeout")
    } catch let err as RelayClientError {
        #expect(err == .handshakeTimeout)
    }
    let elapsed = started.duration(to: .now)
    #expect(elapsed < .seconds(2), "Expected prompt cancellation on join timeout, elapsed=\(elapsed)")
}

@Test func historyUsesAuthenticatedEndpointAndRejectsInvalidRecords() async throws {
    let host = "history.example.invalid"
    let client = try makeMockClient(host: host)
    defer { MockURLProtocol.unregister(host: host) }
    MockURLProtocol.register(host: host) { request in
        #expect(request.httpMethod == "GET")
        #expect(request.url?.path == "/v1/requests/history")
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer dev-tok")
        var response = Agentaccess_V1_ListRequestsResponse()
        response.requests = [.init()]
        return (HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil,
                                headerFields: ["Content-Type": "application/x-protobuf"])!, try response.serializedData())
    }
    await #expect(throws: RelayClientError.self) { try await client.requestHistory() }
}
