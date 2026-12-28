import AgentAccessProtocol
import Foundation
import Network
import Testing
@testable import AgentAccessKit

private actor RecordedLoopbackRequests {
    private(set) var requests: [Agentaccess_V1_LoopbackHTTPRequest] = []

    func append(_ req: Agentaccess_V1_LoopbackHTTPRequest) {
        requests.append(req)
    }
}

@Test func loopbackHTTPCodecParsesValidRequestsAndChunkedBodies() throws {
    let rawGet = Data(
        (
            "GET /auth/callback?code=secret123&state=xyz HTTP/1.1\r\n" +
                "Host: localhost:1455\r\n" +
                "User-Agent: SFSafariViewController/1.0\r\n" +
                "Accept: text/html\r\n" +
                "\r\n"
        ).utf8
    )

    guard case .complete(let parsedGet) = try LoopbackHTTPCodec.parseRequest(rawGet) else {
        Issue.record("Expected complete GET parse")
        return
    }
    #expect(parsedGet.method == "GET")
    #expect(parsedGet.path == "/auth/callback")
    #expect(parsedGet.pathAndQuery == "/auth/callback?code=secret123&state=xyz")
    #expect(parsedGet.hostHeader == "localhost:1455")
    #expect(parsedGet.headers.count == 2)

    let chunkedString = [
        "POST /callback HTTP/1.1",
        "Host: 127.0.0.1:8080",
        "Transfer-Encoding: chunked",
        "",
        "4",
        "code",
        "5",
        "=1234",
        "0",
        "X-Trailer: ok",
        "",
        "",
    ].joined(separator: "\r\n")
    let chunked = Data(chunkedString.utf8)
    guard case .complete(let parsedChunked) = try LoopbackHTTPCodec.parseRequest(chunked) else {
        Issue.record("Expected complete chunked POST parse")
        return
    }
    #expect(parsedChunked.method == "POST")
    #expect(String(decoding: parsedChunked.body, as: UTF8.self) == "code=1234")

    // HTTP/1.0 without Host is allowed.
    let http10 = Data("GET /cb HTTP/1.0\r\n\r\n".utf8)
    guard case .complete(let parsed10) = try LoopbackHTTPCodec.parseRequest(http10) else {
        Issue.record("Expected complete HTTP/1.0 parse")
        return
    }
    #expect(parsed10.hostHeader == nil)
    #expect(parsed10.path == "/cb")
}

@Test func loopbackHTTPCodecRejectsMalformedRequestsSmugglingAndOverflow() throws {
    let invalidRequests: [String] = [
        // Invalid method (non-token chars)
        "G/T /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        // Non-origin-form targets
        "GET http://127.0.0.1:8080/cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        "GET /cb#frag HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        // Unsupported HTTP versions
        "GET /cb HTTP/2.0\r\nHost: 127.0.0.1:8080\r\n\r\n",
        "GET /cb http/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        // Missing Host on HTTP/1.1 & duplicate Host
        "GET /cb HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
        "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nHost: localhost:8080\r\n\r\n",
        // Whitespace before colon / obs-fold
        "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Test : val\r\n\r\n",
        "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n folded\r\n\r\n",
        // Duplicate Content-Length
        "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
        // Conflicting Content-Length and Transfer-Encoding
        "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
        // Non-chunked Transfer-Encoding
        "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: gzip\r\n\r\n",
        "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        // Chunk size integer overflow before addition
        "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
    ]

    for raw in invalidRequests {
        #expect(throws: LoopbackForwarderError.self) {
            _ = try LoopbackHTTPCodec.parseRequest(Data(raw.utf8))
        }
    }

    // Chunk trailers exceeding maxTrailerBytes must be rejected.
    let hugeTrailer = String(repeating: "a", count: LoopbackHTTPCodec.maxTrailerBytes + 16)
    let hugeTrailerReq = Data(
        (
            "POST /cb HTTP/1.1\r\n" +
                "Host: 127.0.0.1:8080\r\n" +
                "Transfer-Encoding: chunked\r\n\r\n" +
                "0\r\nX-Big: \(hugeTrailer)\r\n\r\n"
        ).utf8
    )
    #expect(throws: LoopbackForwarderError.self) {
        _ = try LoopbackHTTPCodec.parseRequest(hugeTrailerReq)
    }
}

@Test func loopbackHTTPCodecResponseSerializationValidatesStatusAndRejectsCRLFInjection() throws {
    // Reject CR/LF in header value -> 502 Bad Gateway instead of splitting response.
    var injectedResp = Agentaccess_V1_LoopbackHTTPResponse()
    injectedResp.correlationID = "c1"
    injectedResp.statusCode = 200
    var badHeader = Agentaccess_V1_HTTPHeader()
    badHeader.name = "X-Custom"
    badHeader.value = "ok\r\nSet-Cookie: evil=1"
    injectedResp.headers = [badHeader]
    injectedResp.body = Data("hello".utf8)

    let rejectedRaw = String(decoding: LoopbackHTTPCodec.serializeResponse(injectedResp), as: UTF8.self)
    #expect(rejectedRaw.hasPrefix("HTTP/1.1 502 Bad Gateway\r\n"))
    #expect(!rejectedRaw.contains("Set-Cookie: evil=1"))

    // Invalid status code (e.g. 999) -> 502 Bad Gateway.
    var badStatusResp = Agentaccess_V1_LoopbackHTTPResponse()
    badStatusResp.correlationID = "c2"
    badStatusResp.statusCode = 999
    let badStatusRaw = String(decoding: LoopbackHTTPCodec.serializeResponse(badStatusResp), as: UTF8.self)
    #expect(badStatusRaw.hasPrefix("HTTP/1.1 502 Bad Gateway\r\n"))

    // Valid 302 strips hop-by-hop headers and emits exact Content-Length.
    var validResp = Agentaccess_V1_LoopbackHTTPResponse()
    validResp.correlationID = "c3"
    validResp.statusCode = 302
    var loc = Agentaccess_V1_HTTPHeader()
    loc.name = "Location"
    loc.value = "https://idp.example.com/done"
    var te = Agentaccess_V1_HTTPHeader()
    te.name = "Transfer-Encoding"
    te.value = "chunked"
    validResp.headers = [loc, te]
    validResp.body = Data("Redirect".utf8)

    let validRaw = String(decoding: LoopbackHTTPCodec.serializeResponse(validResp), as: UTF8.self)
    #expect(validRaw.hasPrefix("HTTP/1.1 302 Found\r\n"))
    #expect(validRaw.contains("Location: https://idp.example.com/done\r\n"))
    #expect(!validRaw.contains("Transfer-Encoding"))
    #expect(validRaw.contains("Content-Length: 8\r\n"))
    #expect(validRaw.hasSuffix("\r\n\r\nRedirect"))
}

@Test func loopbackForwarderExactPercentEncodedPathMatching() async throws {
    let authURL = URL(string: "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fa%2520b%2Fcb")!
    let target = try #require(LoopbackForwarder.extractTarget(from: authURL))
    #expect(target == LoopbackTarget(port: 1455, expectedPath: "/a%20b/cb", host: "127.0.0.1"))

    let emptyPathURL = URL(string: "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A8080")!
    let emptyTarget = try #require(LoopbackForwarder.extractTarget(from: emptyPathURL))
    #expect(emptyTarget == LoopbackTarget(port: 8080, expectedPath: "/", host: "localhost"))

    let recorded = RecordedLoopbackRequests()
    let sessionID = UUID()
    let context = LoopbackForwardContext(
        requestID: "req-enc",
        attempt: 3,
        sessionInstanceID: sessionID,
        hostID: "host-1",
        isLocalMacHost: false
    ) { req in
        await recorded.append(req)
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = req.correlationID
        resp.statusCode = 200
        resp.body = Data("OK".utf8)
        return resp
    }
    let forwarder = LoopbackForwarder(target: target, context: context)
    #expect(forwarder.requestID == "req-enc")
    #expect(forwarder.attempt == 3)
    #expect(forwarder.sessionInstanceID == sessionID)

    // Decoded path "/a b/cb" must NOT match "/a%20b/cb" (404).
    let decodedParsed = ParsedLoopbackHTTPRequest(
        method: "GET",
        path: "/a%2Fb/cb",
        pathAndQuery: "/a%2Fb/cb?code=1",
        hostHeader: "127.0.0.1:1455",
        headers: [],
        body: Data()
    )
    let mismatchResp = String(decoding: await forwarder.handleParsedRequest(decodedParsed), as: UTF8.self)
    #expect(mismatchResp.hasPrefix("HTTP/1.1 404 Not Found\r\n"))

    // Exact literal percent-encoded path matches and preserves query string.
    let exactParsed = ParsedLoopbackHTTPRequest(
        method: "GET",
        path: "/a%20b/cb",
        pathAndQuery: "/a%20b/cb?code=abc&state=1",
        hostHeader: "127.0.0.1:1455",
        headers: [],
        body: Data()
    )
    let okResp = String(decoding: await forwarder.handleParsedRequest(exactParsed), as: UTF8.self)
    #expect(okResp.hasPrefix("HTTP/1.1 200 OK\r\n"))

    let forwarded = await recorded.requests
    #expect(forwarded.count == 1)
    #expect(forwarded[0].pathAndQuery == "/a%20b/cb?code=abc&state=1")
}

@Test func loopbackForwarderResolvesAndForwardsDiscoveredTargetsWithWildcardPath() async throws {
    let parURL = URL(string: "https://circleci.com/oauth/authorize?request_uri=urn:example")!
    let discovered = [LoopbackTarget(port: 49152, expectedPath: nil, host: "127.0.0.1")]
    #expect(LoopbackForwarder.resolveTargets(for: parURL, discoveredTargets: discovered) == discovered)

    // Explicit loopback redirect_uri wins over discovered targets; non-loopback redirect_uri suppresses discovered targets.
    let explicitURL = URL(string: "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fexact")!
    #expect(
        LoopbackForwarder.resolveTargets(for: explicitURL, discoveredTargets: discovered)
            == [LoopbackTarget(port: 1455, expectedPath: "/exact", host: "127.0.0.1")]
    )
    let nonLoopbackRedirect = URL(string: "https://auth.example.com/authorize?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb")!
    #expect(LoopbackForwarder.resolveTargets(for: nonLoopbackRedirect, discoveredTargets: discovered).isEmpty)

    let recorded = RecordedLoopbackRequests()
    let context = LoopbackForwardContext(
        requestID: "req-par",
        attempt: 1,
        hostID: "host-1",
        isLocalMacHost: false,
        discoveredLoopbackTargets: discovered
    ) { req in
        await recorded.append(req)
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = req.correlationID
        resp.statusCode = 200
        resp.body = Data("OK".utf8)
        return resp
    }
    let forwarder = LoopbackForwarder(target: discovered[0], context: context)

    // /favicon.ico is still answered locally (204) while arbitrary callback paths forward.
    let favicon = ParsedLoopbackHTTPRequest(
        method: "GET", path: "/favicon.ico", pathAndQuery: "/favicon.ico",
        hostHeader: "127.0.0.1:49152", headers: [], body: Data()
    )
    #expect(String(decoding: await forwarder.handleParsedRequest(favicon), as: UTF8.self).hasPrefix("HTTP/1.1 204 No Content\r\n"))

    let callback = ParsedLoopbackHTTPRequest(
        method: "GET", path: "/callback", pathAndQuery: "/callback?code=par123&state=s1",
        hostHeader: "127.0.0.1:49152", headers: [], body: Data()
    )
    #expect(String(decoding: await forwarder.handleParsedRequest(callback), as: UTF8.self).hasPrefix("HTTP/1.1 200 OK\r\n"))
    let forwarded = await recorded.requests
    #expect(forwarded.count == 1)
    #expect(forwarded[0].port == 49152)
    #expect(forwarded[0].pathAndQuery == "/callback?code=par123&state=s1")
}

@Test func loopbackForwarderBindsExactAddressFamiliesAndFailsOnLocalhostPartialCollision() async throws {
    let port = try await findFreeLoopbackPort()
    let context = LoopbackForwardContext(
        requestID: "req-bind",
        attempt: 1,
        hostID: "host-1",
        isLocalMacHost: false
    ) { req in
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = req.correlationID
        resp.statusCode = 200
        resp.body = Data("OK".utf8)
        return resp
    }

    // 1. 127.0.0.1 binds IPv4 only.
    let v4Forwarder = LoopbackForwarder(
        target: LoopbackTarget(port: port, expectedPath: "/cb", host: "127.0.0.1"),
        context: context
    )
    try await v4Forwarder.start()
    #expect(v4Forwarder.isListening)
    let v4Reply = try await sendRawTCPHTTPRequest(
        host: .ipv4(.loopback),
        port: port,
        request: "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
    )
    #expect(String(decoding: v4Reply, as: UTF8.self).hasPrefix("HTTP/1.1 200 OK\r\n"))
    v4Forwarder.stop()
    #expect(!v4Forwarder.isListening)

    // stop() returns before the port is free; the next bind on it must wait rather than collide.
    let replacement = LoopbackForwarder(target: v4Forwarder.target, context: context)
    try await replacement.start()
    #expect(replacement.isListening)
    replacement.stop()

    // 2. [::1] binds IPv6 only.
    let v6Port = try await findFreeLoopbackPort()
    let v6Forwarder = LoopbackForwarder(
        target: LoopbackTarget(port: v6Port, expectedPath: "/cb", host: "::1"),
        context: context
    )
    try await v6Forwarder.start()
    #expect(v6Forwarder.isListening)
    let v6Reply = try await sendRawTCPHTTPRequest(
        host: .ipv6(.loopback),
        port: v6Port,
        request: "GET /cb HTTP/1.1\r\nHost: [::1]:\(v6Port)\r\n\r\n"
    )
    #expect(String(decoding: v6Reply, as: UTF8.self).hasPrefix("HTTP/1.1 200 OK\r\n"))
    v6Forwarder.stop()

    // 3. localhost requires BOTH 127.0.0.1 and ::1; if ::1 is already occupied, start() must fail AND cancel 127.0.0.1!
    let conflictPort = try await findFreeLoopbackPort()
    let blocker = try await startRawListener(host: .ipv6(.loopback), port: conflictPort)
    defer { blocker.cancel() }

    let localhostForwarder = LoopbackForwarder(
        target: LoopbackTarget(port: conflictPort, expectedPath: "/cb", host: "localhost"),
        context: context
    )
    do {
        try await localhostForwarder.start()
        Issue.record("Expected localhost bind to fail when ::1 is occupied")
    } catch let error as LoopbackForwarderError {
        if case .bindFailed = error {
            // Expected
        } else {
            Issue.record("Unexpected error: \(error)")
        }
    }
    #expect(!localhostForwarder.isListening)

    // Verify the partial 127.0.0.1 bind was cancelled and is free again
    // (cancel() on NWListener tears down asynchronously on Network's queue).
    var verifyFreeV4: NWListener?
    var lastError: Error?
    for _ in 0..<10 {
        do {
            verifyFreeV4 = try await startRawListener(host: .ipv4(.loopback), port: conflictPort)
            break
        } catch {
            lastError = error
            try await Task.sleep(for: .milliseconds(10))
        }
    }
    guard let verifiedListener = verifyFreeV4 else {
        throw lastError ?? LoopbackForwarderError.bindFailed("127.0.0.1 port remained occupied")
    }
    verifiedListener.cancel()
}

@Test func loopbackForwarderEnforcesReadTimeout() async throws {
    let port = try await findFreeLoopbackPort()
    let context = LoopbackForwardContext(
        requestID: "req-timeout",
        attempt: 1,
        hostID: "host-1",
        isLocalMacHost: false
    ) { req in
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = req.correlationID
        resp.statusCode = 200
        return resp
    }

    let forwarder = LoopbackForwarder(
        target: LoopbackTarget(port: port, expectedPath: "/cb", host: "127.0.0.1"),
        context: context,
        readTimeout: .milliseconds(80)
    )
    try await forwarder.start()
    defer { forwarder.stop() }

    // Send incomplete headers and stall.
    let response = try await sendRawTCPHTTPRequest(
        host: .ipv4(.loopback),
        port: port,
        request: "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n"
    )
    #expect(String(decoding: response, as: UTF8.self).hasPrefix("HTTP/1.1 408 Request Timeout\r\n"))
}

@Test func loopbackForwarderHandlesFastBurstRequestsAndRecoversAfterFailedRebind() async throws {
    let port = try await findFreeLoopbackPort()
    let recorded = RecordedLoopbackRequests()
    let context = LoopbackForwardContext(
        requestID: "req-burst",
        attempt: 1,
        hostID: "host-1",
        isLocalMacHost: false
    ) { req in
        await recorded.append(req)
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = req.correlationID
        resp.statusCode = 200
        resp.body = Data("OK".utf8)
        return resp
    }

    let forwarder = LoopbackForwarder(
        target: LoopbackTarget(port: port, expectedPath: "/cb", host: "127.0.0.1"),
        context: context
    )
    try await forwarder.start()
    defer { forwarder.stop() }

    // 1. Burst 8 concurrent fast HTTP requests to verify finishConnectionRead never drops reads.
    try await withThrowingTaskGroup(of: String.self) { group in
        for i in 0..<8 {
            group.addTask {
                let raw = try await sendRawTCPHTTPRequest(
                    host: .ipv4(.loopback),
                    port: port,
                    request: "GET /cb?n=\(i) HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
                )
                return String(decoding: raw, as: UTF8.self)
            }
        }
        for try await reply in group {
            #expect(reply.hasPrefix("HTTP/1.1 200 OK\r\n"))
        }
    }
    #expect(await recorded.requests.count == 8)

    // 2. If a foreground rebind attempt is cancelled/fails transiently, a subsequent rebindIfNeeded()
    //    must still retry and restore listening instead of getting stuck with isStarted == false.
    let rebindPort = try await findFreeLoopbackPort()
    let dualForwarder = LoopbackForwarder(
        target: LoopbackTarget(port: rebindPort, expectedPath: "/cb", host: "localhost"),
        context: context
    )
    try await dualForwarder.start()
    defer { dualForwarder.stop() }
    #expect(dualForwarder.isListening)

    dualForwarder.markBackgrounded()
    let cancelledRebindTask = Task {
        try await dualForwarder.rebindIfNeeded()
    }
    cancelledRebindTask.cancel()
    _ = try? await cancelledRebindTask.value

    // Follow-up foreground rebind must recover cleanly even if the cancelled attempt tore down old listeners.
    try await dualForwarder.rebindIfNeeded()
    #expect(dualForwarder.isListening)
    let afterRebind = try await sendRawTCPHTTPRequest(
        host: .ipv4(.loopback),
        port: rebindPort,
        request: "GET /cb?rebound=1 HTTP/1.1\r\nHost: localhost:\(rebindPort)\r\n\r\n"
    )
    #expect(String(decoding: afterRebind, as: UTF8.self).hasPrefix("HTTP/1.1 200 OK\r\n"))
}

// MARK: - Helpers

private func findFreeLoopbackPort() async throws -> UInt16 {
    let listener = try NWListener(using: .tcp, on: .any)
    listener.newConnectionHandler = { $0.cancel() }
    let queue = DispatchQueue(label: "dev.agentaccess.test-port-probe")

    let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
        let gate = TestOnceBox()
        let captured = TestPortBox()
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                captured.set(listener.port?.rawValue ?? 0)
                listener.cancel()
            case .cancelled:
                listener.stateUpdateHandler = nil
                listener.newConnectionHandler = nil
                if gate.claim() {
                    continuation.resume(returning: captured.get())
                }
            case .failed(let error):
                listener.stateUpdateHandler = nil
                listener.newConnectionHandler = nil
                if gate.claim() {
                    listener.cancel()
                    continuation.resume(throwing: error)
                }
            default:
                break
            }
        }
        listener.start(queue: queue)
    }

    guard port > 0 else {
        throw LoopbackForwarderError.bindFailed("ephemeral port probe returned 0")
    }
    return port
}

private func startRawListener(host: NWEndpoint.Host, port: UInt16) async throws -> NWListener {
    let params = NWParameters.tcp
    params.allowLocalEndpointReuse = true
    params.requiredLocalEndpoint = NWEndpoint.hostPort(host: host, port: NWEndpoint.Port(rawValue: port)!)
    let listener = try NWListener(using: params)
    listener.newConnectionHandler = { $0.cancel() }
    let queue = DispatchQueue(label: "dev.agentaccess.test-blocker")

    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        let gate = TestOnceBox()
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if gate.claim() { continuation.resume() }
            case .failed(let error):
                if gate.claim() {
                    listener.cancel()
                    continuation.resume(throwing: error)
                }
            case .cancelled:
                if gate.claim() {
                    continuation.resume(throwing: LoopbackForwarderError.bindFailed("cancelled"))
                }
            default:
                break
            }
        }
        listener.start(queue: queue)
    }
    return listener
}

private func sendRawTCPHTTPRequest(
    host: NWEndpoint.Host,
    port: UInt16,
    request: String
) async throws -> Data {
    let nwPort = NWEndpoint.Port(rawValue: port)!
    let connection = NWConnection(host: host, port: nwPort, using: .tcp)
    let queue = DispatchQueue(label: "dev.agentaccess.test-tcp-client")

    return try await withCheckedThrowingContinuation { continuation in
        let state = TestTCPResponseBox()

        let finish: @Sendable (Result<Data, Error>) -> Void = { result in
            guard state.claimFinish() else { return }
            connection.cancel()
            continuation.resume(with: result)
        }

        @Sendable func readNext() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    state.append(data)
                }
                if isComplete {
                    finish(.success(state.snapshot()))
                } else if let error {
                    let existing = state.snapshot()
                    if !existing.isEmpty {
                        finish(.success(existing))
                    } else {
                        finish(.failure(error))
                    }
                } else {
                    readNext()
                }
            }
        }

        connection.stateUpdateHandler = { stateUpdate in
            switch stateUpdate {
            case .ready:
                connection.send(content: Data(request.utf8), completion: .contentProcessed { sendErr in
                    if let sendErr {
                        finish(.failure(sendErr))
                        return
                    }
                    readNext()
                })
            case .waiting(let err):
                finish(.failure(err))
            case .failed(let err):
                finish(.failure(err))
            default:
                break
            }
        }

        connection.start(queue: queue)
    }
}

private final class TestPortBox: @unchecked Sendable {
    private let lock = NSLock()
    private var port: UInt16 = 0
    func set(_ value: UInt16) { lock.withLock { port = value } }
    func get() -> UInt16 { lock.withLock { port } }
}

private final class TestOnceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false
    func claim() -> Bool {
        lock.withLock {
            guard !claimed else { return false }
            claimed = true
            return true
        }
    }
}

private final class TestTCPResponseBox: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false
    private var buffer = Data()
    func claimFinish() -> Bool {
        lock.withLock {
            guard !finished else { return false }
            finished = true
            return true
        }
    }
    func append(_ data: Data) { lock.withLock { buffer.append(data) } }
    func snapshot() -> Data { lock.withLock { buffer } }
}
