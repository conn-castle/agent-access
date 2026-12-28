import AgentAccessKit
import AgentAccessProtocol
import Foundation
import Network
import SwiftUI
import Testing
@testable import AgentAccessiOS

private actor RecordedForwardRequests {
    private(set) var requests: [Agentaccess_V1_LoopbackHTTPRequest] = []

    func append(_ req: Agentaccess_V1_LoopbackHTTPRequest) {
        requests.append(req)
    }
}

private enum TestMockError: Error, LocalizedError, Equatable {
    case uploadFailed
    case refreshFailed

    var errorDescription: String? {
        switch self {
        case .uploadFailed:
            return "APNs upload failed"
        case .refreshFailed:
            return "Request refresh failed"
        }
    }
}

private final class TestRelayClient: RelayClientProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var _baseURL: URL = AgentAccessConstants.defaultRelayURL
    private var _deviceToken: String?

    var baseURL: URL { lock.withLock { _baseURL } }

    func updateBaseURL(_ url: URL) throws {
        let validated = try RelayURLValidator.validateHTTPBaseURL(url)
        lock.withLock { _baseURL = validated }
    }

    func setDeviceToken(_ token: String?) {
        lock.withLock { _deviceToken = token }
    }

    var appleAuthHandler: @Sendable (String, String, Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse = { _, name, platform in
        var dev = Agentaccess_V1_DeviceRecord()
        dev.id = "dev-ios-1"
        dev.name = name
        dev.platform = platform
        dev.createdAt = 1_700_000_000

        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000

        var resp = Agentaccess_V1_AppleAuthResponse()
        resp.userID = "user-ios-1"
        resp.device = dev
        resp.deviceToken = "tok-ios-1"
        resp.entitlement = ent
        return resp
    }

    var registerAccountKeyHandler: @Sendable (String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) = { keyID in
        var resp = Agentaccess_V1_RegisterAccountKeyResponse()
        resp.keyID = keyID
        resp.created = true
        return (resp, 200)
    }

    var updateAPNsTokenHandler: @Sendable (String, String) async throws -> Void = { _, _ in }
    var listRequestsHandler: @Sendable (Int?) async throws -> Agentaccess_V1_ListRequestsResponse = { _ in
        Agentaccess_V1_ListRequestsResponse()
    }
    var listDevicesHandler: @Sendable () async throws -> Agentaccess_V1_ListDevicesResponse = {
        Agentaccess_V1_ListDevicesResponse()
    }
    var billingStatusHandler: @Sendable () async throws -> Agentaccess_V1_EntitlementStatus = {
        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000
        return ent
    }

    func signInWithApple(identityToken: String, deviceName: String, platform: Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse {
        try await appleAuthHandler(identityToken, deviceName, platform)
    }

    func deleteAccount(authorizationCode: String) async throws {}

    func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) {
        try await registerAccountKeyHandler(keyID)
    }

    func updateAPNsToken(deviceID: String, apnsToken: String) async throws {
        try await updateAPNsTokenHandler(deviceID, apnsToken)
    }

    func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse {
        try await listDevicesHandler()
    }

    func revokeDeviceOrHost(id: String) async throws {}

    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView {
        throw RelayClientError.notFound("unused")
    }

    func approvePairing(lookupID: String, request: Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse {
        throw RelayClientError.notFound("unused")
    }

    func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse {
        try await listRequestsHandler(nil)
    }

    func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord {
        throw RelayClientError.notFound("unused")
    }

    func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse {
        throw RelayClientError.notFound("unused")
    }

    func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord {
        throw RelayClientError.notFound("unused")
    }

    func denyRequest(
        id: String,
        denyReason: Agentaccess_V1_SealedEnvelope?
    ) async throws -> Agentaccess_V1_AuthRequestRecord {
        throw RelayClientError.notFound("unused")
    }

    func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        try await billingStatusHandler()
    }

    func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        try await billingStatusHandler()
    }

    func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus {
        try await billingStatusHandler()
    }

    func connectAppSession(requestID: String, attempt: UInt32) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        throw RelayClientError.serviceUnreachable("unused")
    }
}

private final class TestSubscriptionController: SubscriptionControlling, @unchecked Sendable {
    func loadProducts() async throws -> [SubscriptionProductInfo] { [] }
    func purchase(userID: String) async throws -> EntitlementSummary {
        EntitlementSummary(active: true, entitledUntil: nil)
    }
    func restorePurchases() async throws -> EntitlementSummary {
        EntitlementSummary(active: true, entitledUntil: nil)
    }
    func listenForTransactions(onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void) -> Task<Void, Never> {
        Task {}
    }
    func manageSubscriptions() async throws {}
}

// Serialized because several tests present Safari in the app's only window.
@Suite("iOS App Tests", .serialized)
struct iOSAppTests {
    @Test
    func extractLoopbackTargetFromCapturedURL() throws {
        let withExplicitPort = URL(string: "https://auth.example.com/oauth/authorize?client_id=abc&redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fauth%2Fcallback")!
        let target1 = LoopbackForwarder.extractTarget(from: withExplicitPort)
        #expect(target1 == LoopbackTarget(port: 1455, expectedPath: "/auth/callback", host: "127.0.0.1"))

        let withDefaultHTTPPortAndEmptyPath = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2Flocalhost")!
        let target2 = LoopbackForwarder.extractTarget(from: withDefaultHTTPPortAndEmptyPath)
        #expect(target2 == LoopbackTarget(port: 80, expectedPath: "/", host: "localhost"))

        let withIPv6Loopback = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2F%5B%3A%3A1%5D%3A8085%2Fcb")!
        let target3 = LoopbackForwarder.extractTarget(from: withIPv6Loopback)
        #expect(target3 == LoopbackTarget(port: 8085, expectedPath: "/cb", host: "::1"))

        let withPercentEncodedPath = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fa%2520b%2Fcb")!
        let target4 = LoopbackForwarder.extractTarget(from: withPercentEncodedPath)
        #expect(target4 == LoopbackTarget(port: 1455, expectedPath: "/a%20b/cb", host: "127.0.0.1"))

        let withoutRedirectURI = URL(string: "https://github.com/login/device")!
        #expect(LoopbackForwarder.extractTarget(from: withoutRedirectURI) == nil)

        let nonLoopbackRedirect = URL(string: "https://auth.example.com/login?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb")!
        #expect(LoopbackForwarder.extractTarget(from: nonLoopbackRedirect) == nil)
    }

    @Test
    func httpRequestParserParsesGetAndPostAndRejectsSmugglingOrOverflow() throws {
        let rawGet = Data(
            (
                "GET /auth/callback?code=secret123&state=xyz HTTP/1.1\r\n" +
                    "Host: localhost:1455\r\n" +
                    "User-Agent: SFSafariViewController/1.0\r\n" +
                    "Accept: text/html\r\n" +
                    "\r\n"
            ).utf8
        )

        let getResult = try LoopbackHTTPCodec.parseRequest(rawGet)
        guard case .complete(let parsedGet) = getResult else {
            Issue.record("Expected complete GET parse")
            return
        }
        #expect(parsedGet.method == "GET")
        #expect(parsedGet.path == "/auth/callback")
        #expect(parsedGet.pathAndQuery == "/auth/callback?code=secret123&state=xyz")
        #expect(parsedGet.hostHeader == "localhost:1455")
        #expect(parsedGet.headers.count == 2)
        #expect(parsedGet.headers[0].name == "User-Agent")
        #expect(parsedGet.headers[0].value == "SFSafariViewController/1.0")
        #expect(parsedGet.headers[1].name == "Accept")
        #expect(parsedGet.headers[1].value == "text/html")
        #expect(parsedGet.body.isEmpty)

        let bodyText = "code=post_code&state=s1"
        let rawPost = Data(
            (
                "POST /callback HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:8080\r\n" +
                    "Content-Type: application/x-www-form-urlencoded\r\n" +
                    "Content-Length: \(bodyText.utf8.count)\r\n" +
                    "\r\n" +
                    bodyText
            ).utf8
        )

        // Partial read returns incomplete until full Content-Length arrives.
        let partialPost = rawPost.prefix(rawPost.count - 4)
        #expect(try LoopbackHTTPCodec.parseRequest(partialPost) == .incomplete)

        let postResult = try LoopbackHTTPCodec.parseRequest(rawPost)
        guard case .complete(let parsedPost) = postResult else {
            Issue.record("Expected complete POST parse")
            return
        }
        #expect(parsedPost.method == "POST")
        #expect(parsedPost.path == "/callback")
        #expect(parsedPost.pathAndQuery == "/callback")
        #expect(parsedPost.hostHeader == "127.0.0.1:8080")
        #expect(String(data: parsedPost.body, encoding: .utf8) == bodyText)

        // Duplicate Content-Length, conflicting Transfer-Encoding, and chunk overflow must be rejected.
        let invalidRequests = [
            "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
            "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
            "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            "GET /cb HTTP/1.1\r\nUser-Agent: missing-host\r\n\r\n",
        ]
        for invalid in invalidRequests {
            #expect(throws: LoopbackForwarderError.self) {
                _ = try LoopbackHTTPCodec.parseRequest(Data(invalid.utf8))
            }
        }
    }

    @Test
    func loopbackForwarderExactPercentEncodedPathMatchingAndLocalFiltering() async throws {
        let recorded = RecordedForwardRequests()
        let sessionInstanceID = UUID()
        let context = LoopbackForwardContext(
            requestID: "req-1",
            attempt: 2,
            sessionInstanceID: sessionInstanceID,
            hostID: "host-1",
            isLocalMacHost: false
        ) { req in
            await recorded.append(req)
            var resp = Agentaccess_V1_LoopbackHTTPResponse()
            resp.correlationID = req.correlationID
            resp.statusCode = 302
            var loc = Agentaccess_V1_HTTPHeader()
            loc.name = "Location"
            loc.value = "https://auth.example.com/complete"
            resp.headers = [loc]
            resp.body = Data("Redirecting".utf8)
            return resp
        }

        let target = LoopbackTarget(port: 1455, expectedPath: "/auth%20cb/done")
        let forwarder = LoopbackForwarder(target: target, context: context)
        #expect(forwarder.sessionInstanceID == sessionInstanceID)

        let faviconParsed = ParsedLoopbackHTTPRequest(
            method: "GET",
            path: "/favicon.ico",
            pathAndQuery: "/favicon.ico",
            hostHeader: "127.0.0.1:1455",
            headers: [],
            body: Data()
        )
        let faviconResponseData = await forwarder.handleParsedRequest(faviconParsed)
        #expect(String(decoding: faviconResponseData, as: UTF8.self).hasPrefix("HTTP/1.1 204 No Content\r\n"))

        let strayParsed = ParsedLoopbackHTTPRequest(
            method: "GET",
            path: "/robots.txt",
            pathAndQuery: "/robots.txt",
            hostHeader: "127.0.0.1:1455",
            headers: [],
            body: Data()
        )
        let strayResponseData = await forwarder.handleParsedRequest(strayParsed)
        #expect(String(decoding: strayResponseData, as: UTF8.self).hasPrefix("HTTP/1.1 404 Not Found\r\n"))

        // Unencoded/differently encoded path must not match literal percent-encoded expectedPath.
        let wrongEncodingParsed = ParsedLoopbackHTTPRequest(
            method: "GET",
            path: "/auth%2Fcb/done",
            pathAndQuery: "/auth%2Fcb/done?code=1",
            hostHeader: "127.0.0.1:1455",
            headers: [],
            body: Data()
        )
        #expect(String(decoding: await forwarder.handleParsedRequest(wrongEncodingParsed), as: UTF8.self).hasPrefix("HTTP/1.1 404 Not Found\r\n"))
        #expect(await recorded.requests.isEmpty)

        var customHeader = Agentaccess_V1_HTTPHeader()
        customHeader.name = "X-Test"
        customHeader.value = "value"
        let callbackParsed = ParsedLoopbackHTTPRequest(
            method: "GET",
            path: "/auth%20cb/done",
            pathAndQuery: "/auth%20cb/done?code=ok",
            hostHeader: "localhost:1455",
            headers: [customHeader],
            body: Data()
        )
        let callbackResponseData = await forwarder.handleParsedRequest(callbackParsed)
        let callbackResponseText = String(decoding: callbackResponseData, as: UTF8.self)
        #expect(callbackResponseText.hasPrefix("HTTP/1.1 302 Found\r\n"))
        #expect(callbackResponseText.contains("Location: https://auth.example.com/complete\r\n"))
        #expect(callbackResponseText.contains("Content-Length: 11\r\n"))
        #expect(callbackResponseText.hasSuffix("\r\n\r\nRedirecting"))

        let forwarded = await recorded.requests
        #expect(forwarded.count == 1)
        #expect(forwarded[0].port == 1455)
        #expect(forwarded[0].method == "GET")
        #expect(forwarded[0].pathAndQuery == "/auth%20cb/done?code=ok")
        #expect(forwarded[0].hostHeader == "localhost:1455")
        #expect(forwarded[0].headers.count == 1)
    }

    @Test
    func serializeHTTPResponsePreservesHeadersAnd302WithoutAltering() throws {
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = "corr-302"
        resp.statusCode = 302
        var loc = Agentaccess_V1_HTTPHeader()
        loc.name = "Location"
        loc.value = "https://idp.example.com/done?ok=1"
        var cookie = Agentaccess_V1_HTTPHeader()
        cookie.name = "Set-Cookie"
        cookie.value = "session=abc; HttpOnly"
        var transferEncoding = Agentaccess_V1_HTTPHeader()
        transferEncoding.name = "Transfer-Encoding"
        transferEncoding.value = "chunked"
        resp.headers = [loc, cookie, transferEncoding]
        resp.body = Data("Found".utf8)

        let raw = LoopbackHTTPCodec.serializeResponse(resp)
        let text = String(decoding: raw, as: UTF8.self)
        #expect(text.hasPrefix("HTTP/1.1 302 Found\r\n"))
        #expect(text.contains("Location: https://idp.example.com/done?ok=1\r\n"))
        #expect(text.contains("Set-Cookie: session=abc; HttpOnly\r\n"))
        #expect(!text.contains("Transfer-Encoding"))
        #expect(text.contains("Content-Length: 5\r\n"))
        #expect(text.hasSuffix("\r\n\r\nFound"))
    }

    @Test
    func liveNWListenerLoopbackHandles127001IPv6LocalhostDualBindAndRebindRecovery() async throws {
        let port = try await findAvailableLoopbackPort()
        let recorded = RecordedForwardRequests()
        let context = LoopbackForwardContext(
            requestID: "req-live",
            hostID: "host-live",
            isLocalMacHost: false
        ) { req in
            await recorded.append(req)
            var resp = Agentaccess_V1_LoopbackHTTPResponse()
            resp.correlationID = req.correlationID
            resp.statusCode = 302
            var loc = Agentaccess_V1_HTTPHeader()
            loc.name = "Location"
            loc.value = "https://example.com/finish"
            resp.headers = [loc]
            resp.body = Data("OK".utf8)
            return resp
        }

        // 1. localhost dual-bind (both 127.0.0.1 and ::1)
        let localhostForwarder = LoopbackForwarder(
            target: LoopbackTarget(port: port, expectedPath: "/oauth/cb", host: "localhost"),
            context: context
        )
        try await localhostForwarder.start()
        defer { localhostForwarder.stop() }
        #expect(localhostForwarder.isListening)

        // /favicon.ico -> 204 over IPv4 127.0.0.1
        let faviconReply = try await sendRawTCPHTTPRequest(
            host: .ipv4(.loopback),
            port: port,
            request: "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
        )
        #expect(String(decoding: faviconReply, as: UTF8.self).hasPrefix("HTTP/1.1 204 No Content\r\n"))

        // Stray path -> 404 over IPv4 127.0.0.1
        let strayReply = try await sendRawTCPHTTPRequest(
            host: .ipv4(.loopback),
            port: port,
            request: "GET /stray HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
        )
        #expect(String(decoding: strayReply, as: UTF8.self).hasPrefix("HTTP/1.1 404 Not Found\r\n"))

        // Matching callback path over IPv6 ::1 -> forwarded and 302 returned
        let callbackReply = try await sendRawTCPHTTPRequest(
            host: .ipv6(.loopback),
            port: port,
            request: "GET /oauth/cb?code=live123 HTTP/1.1\r\nHost: [::1]:\(port)\r\n\r\n"
        )
        let callbackText = String(decoding: callbackReply, as: UTF8.self)
        #expect(callbackText.hasPrefix("HTTP/1.1 302 Found\r\n"))
        #expect(callbackText.contains("Location: https://example.com/finish\r\n"))

        // Foreground rebind recovery keeps listener operational
        localhostForwarder.markBackgrounded()
        try await localhostForwarder.rebindIfNeeded()
        #expect(localhostForwarder.isListening)

        let postRebindReply = try await sendRawTCPHTTPRequest(
            host: .ipv4(.loopback),
            port: port,
            request: "GET /oauth/cb?code=rebound HTTP/1.1\r\nHost: localhost:\(port)\r\n\r\n"
        )
        #expect(String(decoding: postRebindReply, as: UTF8.self).hasPrefix("HTTP/1.1 302 Found\r\n"))
        localhostForwarder.stop()

        // 2. Explicit 127.0.0.1 IPv4-only bind
        let v4Port = try await findAvailableLoopbackPort()
        let v4Forwarder = LoopbackForwarder(
            target: LoopbackTarget(port: v4Port, expectedPath: "/cb", host: "127.0.0.1"),
            context: context
        )
        try await v4Forwarder.start()
        defer { v4Forwarder.stop() }
        let v4Reply = try await sendRawTCPHTTPRequest(
            host: .ipv4(.loopback),
            port: v4Port,
            request: "GET /cb?v=4 HTTP/1.1\r\nHost: 127.0.0.1:\(v4Port)\r\n\r\n"
        )
        #expect(String(decoding: v4Reply, as: UTF8.self).hasPrefix("HTTP/1.1 302 Found\r\n"))
        v4Forwarder.stop()

        // 3. Explicit [::1] IPv6-only bind
        let v6Port = try await findAvailableLoopbackPort()
        let v6Forwarder = LoopbackForwarder(
            target: LoopbackTarget(port: v6Port, expectedPath: "/cb", host: "::1"),
            context: context
        )
        try await v6Forwarder.start()
        defer { v6Forwarder.stop() }
        let v6Reply = try await sendRawTCPHTTPRequest(
            host: .ipv6(.loopback),
            port: v6Port,
            request: "GET /cb?v=6 HTTP/1.1\r\nHost: [::1]:\(v6Port)\r\n\r\n"
        )
        #expect(String(decoding: v6Reply, as: UTF8.self).hasPrefix("HTTP/1.1 302 Found\r\n"))
        v6Forwarder.stop()

        let forwarded = await recorded.requests
        #expect(forwarded.count == 4)
        #expect(forwarded[0].pathAndQuery == "/oauth/cb?code=live123")
        #expect(forwarded[1].pathAndQuery == "/oauth/cb?code=rebound")
        #expect(forwarded[2].pathAndQuery == "/cb?v=4")
        #expect(forwarded[3].pathAndQuery == "/cb?v=6")
    }

    @Test
    @MainActor
    func safariAuthControllerCancelsPriorForwarderThrowsBeforePresentingAndStopsOnClearOrNilSession() async throws {
        let controller = SafariAuthController()

        let port1 = try await findAvailableLoopbackPort()
        let sessionID1 = UUID()
        let ctx1 = LoopbackForwardContext(
            requestID: "req-1",
            attempt: 1,
            sessionInstanceID: sessionID1,
            hostID: "host-1",
            isLocalMacHost: false
        ) { _ in Agentaccess_V1_LoopbackHTTPResponse() }
        let url1 = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2F127.0.0.1%3A\(port1)%2Fcb")!

        try await controller.openCapturedURL(url1, context: ctx1)
        let firstForwarder = try #require(controller.activeForwarder)
        #expect(firstForwarder.sessionInstanceID == sessionID1)
        #expect(firstForwarder.isListening)
        #expect(controller.lastOpenedURL == url1)

        // Starting a second URL must cancel the prior forwarder cleanly.
        let port2 = try await findAvailableLoopbackPort()
        let sessionID2 = UUID()
        let ctx2 = LoopbackForwardContext(
            requestID: "req-2",
            attempt: 1,
            sessionInstanceID: sessionID2,
            hostID: "host-1",
            isLocalMacHost: false
        ) { _ in Agentaccess_V1_LoopbackHTTPResponse() }
        let url2 = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2F127.0.0.1%3A\(port2)%2Fcb")!

        try await controller.openCapturedURL(url2, context: ctx2)
        #expect(!firstForwarder.isListening)
        let secondForwarder = try #require(controller.activeForwarder)
        #expect(secondForwarder.sessionInstanceID == sessionID2)
        #expect(secondForwarder.isListening)

        // Background + active rebinds active forwarder cleanly.
        await controller.handleScenePhaseChange(.background)
        await controller.handleScenePhaseChange(.active)
        #expect(controller.activeForwarder?.isListening == true)
        #expect(controller.lastForwarderError == nil)

        // syncActiveSession with nil activeSession cancels active forwarder.
        controller.syncActiveSession(sessionInstanceID: nil, isCompleted: false)
        #expect(controller.activeForwarder == nil)
        #expect(!secondForwarder.isListening)

        // Port collision on localhost dual-bind (::1 occupied) must throw BEFORE updating lastOpenedURL / presenting.
        let collisionPort = try await findAvailableLoopbackPort()
        let blocker = try await startRawListener(host: .ipv6(.loopback), port: collisionPort)
        defer { blocker.cancel() }

        let sessionID3 = UUID()
        let ctx3 = LoopbackForwardContext(
            requestID: "req-3",
            attempt: 1,
            sessionInstanceID: sessionID3,
            hostID: "host-1",
            isLocalMacHost: false
        ) { _ in Agentaccess_V1_LoopbackHTTPResponse() }
        let collisionURL = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2Flocalhost%3A\(collisionPort)%2Fcb")!

        await #expect(throws: LoopbackForwarderError.self) {
            try await controller.openCapturedURL(collisionURL, context: ctx3)
        }
        #expect(controller.activeForwarder == nil)
        #expect(controller.lastOpenedURL != collisionURL)
        #expect(controller.lastForwarderError != nil)

        // clearBrowserSession cancels active listeners cleanly.
        let port4 = try await findAvailableLoopbackPort()
        let ctx4 = LoopbackForwardContext(
            requestID: "req-4",
            attempt: 1,
            sessionInstanceID: UUID(),
            hostID: "host-1",
            isLocalMacHost: false
        ) { _ in Agentaccess_V1_LoopbackHTTPResponse() }
        let url4 = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2F127.0.0.1%3A\(port4)%2Fcb")!
        try await controller.openCapturedURL(url4, context: ctx4)
        let fourthForwarder = try #require(controller.activeForwarder)
        #expect(fourthForwarder.isListening)
        try await controller.clearBrowserSession()
        #expect(controller.activeForwarder == nil)
        #expect(!fourthForwarder.isListening)

        // Opaque PAR URL opened before discovery completes reconciles late targets and withdrawals
        // without re-presenting Safari.
        let parPort = try await findAvailableLoopbackPort()
        let parTarget = LoopbackTarget(port: parPort, expectedPath: nil, host: "127.0.0.1")
        let parSessionID = UUID()
        let parRecorded = RecordedForwardRequests()
        func makeParContext(targets: [LoopbackTarget]) -> LoopbackForwardContext {
            LoopbackForwardContext(
                requestID: "req-par",
                attempt: 1,
                sessionInstanceID: parSessionID,
                hostID: "host-1",
                isLocalMacHost: false,
                discoveredLoopbackTargets: targets
            ) { req in
                await parRecorded.append(req)
                var resp = Agentaccess_V1_LoopbackHTTPResponse()
                resp.correlationID = req.correlationID
                resp.statusCode = 200
                resp.body = Data("IOS PAR OK".utf8)
                return resp
            }
        }
        let parURL = URL(string: "https://circleci.com/oauth/authorize?request_uri=urn:example")!
        try await controller.openCapturedURL(parURL, context: makeParContext(targets: []))
        let presentationsAfterOpen = controller.presentationCount
        #expect(controller.activeForwarders.isEmpty)

        try await controller.reconcileLoopbackListeners(context: makeParContext(targets: [parTarget]))
        #expect(controller.presentationCount == presentationsAfterOpen)
        let parForwarder = try #require(controller.activeForwarder)
        #expect(parForwarder.target == parTarget)
        #expect(parForwarder.isListening)

        let parReply = try await sendRawTCPHTTPRequest(
            host: .ipv4(.loopback),
            port: parPort,
            request: "GET /callback?code=ios-late HTTP/1.1\r\nHost: 127.0.0.1:\(parPort)\r\n\r\n"
        )
        #expect(String(decoding: parReply, as: UTF8.self).hasPrefix("HTTP/1.1 200 OK\r\n"))
        #expect(await parRecorded.requests.count == 1)

        try await controller.reconcileLoopbackListeners(context: makeParContext(targets: []))
        #expect(controller.presentationCount == presentationsAfterOpen)
        #expect(controller.activeForwarders.isEmpty)
        #expect(!parForwarder.isListening)
        let rebindProbe = LoopbackForwarder(target: parTarget, context: makeParContext(targets: [parTarget]))
        try await rebindProbe.start()
        await rebindProbe.stopAndWait()
        controller.syncActiveSession(sessionInstanceID: nil, isCompleted: false)
    }

    /// Every step runs while UIKit is still animating the previous one, and every session reuses the same
    /// two ports. A queued or dropped presentation leaves the visible browser different from the one the
    /// controller tracks; a listener that outlives its session blocks the next bind.
    @Test
    @MainActor
    func safariReopenedMidTransitionKeepsOnlyTheCurrentSession() async throws {
        let controller = SafariAuthController()
        let url = URL(string: "https://auth.example.com/authorize?request_uri=urn:example")!
        let ports = [try await findAvailableLoopbackPort(), try await findAvailableLoopbackPort()]
        func makeContext() -> LoopbackForwardContext {
            let sessionID = UUID()
            return LoopbackForwardContext(
                requestID: "req", attempt: 1, sessionInstanceID: sessionID, hostID: "host-1", isLocalMacHost: false,
                discoveredLoopbackTargets: ports.map { LoopbackTarget(port: $0, expectedPath: nil, host: "127.0.0.1") }
            ) { req in
                var resp = Agentaccess_V1_LoopbackHTTPResponse()
                resp.correlationID = req.correlationID
                resp.statusCode = 200
                resp.body = Data(sessionID.uuidString.utf8)
                return resp
            }
        }
        /// Opens a session and checks that it owns both the visible browser and every callback port.
        func open() async throws {
            let context = makeContext()
            try await controller.openCapturedURL(url, context: context)
            let visible = UIApplication.shared.connectedScenes
                .compactMap { ($0 as? UIWindowScene)?.keyWindow?.rootViewController?.presentedViewController }.first
            #expect(try #require(visible) === controller.presentedSafariController)
            for port in ports {
                let reply = try await sendRawTCPHTTPRequest(
                    host: .ipv4(.loopback), port: port, request: "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
                )
                #expect(String(decoding: reply, as: UTF8.self).hasSuffix(context.sessionInstanceID.uuidString))
            }
        }

        try await open()
        let interruptions: [@MainActor () async throws -> Void] = [
            { controller.syncActiveSession(sessionInstanceID: nil, isCompleted: false) },
            { controller.syncActiveSession(sessionInstanceID: UUID(), isCompleted: false) },
            { try await controller.clearBrowserSession() },
            {},
        ]
        for interrupt in interruptions {
            try await interrupt()
            try await open()
        }

        // A session change cancels an open that is still replacing its predecessor, and the next open must
        // not bind until that predecessor has released its ports.
        let replaced = try #require(controller.activeForwarder)
        let superseded = Task { try await controller.openCapturedURL(url, context: makeContext()) }
        while replaced.isListening { await Task.yield() }
        controller.syncActiveSession(sessionInstanceID: UUID(), isCompleted: false)
        try await open()
        await #expect(throws: CancellationError.self) { try await superseded.value }
        controller.syncActiveSession(sessionInstanceID: nil, isCompleted: false)
    }

    @Test
    @MainActor
    func pushNotificationCoordinatorPropagatesUploadAndRefreshErrorsAndRetriesAccountKey() async throws {
        let relay = TestRelayClient()
        let keychain = InMemoryKeychainStore()
        let coordinator = AppCoordinator(
            keychain: keychain,
            relayClient: relay,
            subscriptionController: TestSubscriptionController(),
            platform: .ios,
            deviceName: "iPhone Test",
            accountKeyRetryDelays: []
        )

        try await coordinator.signInWithApple(identityToken: "tok-1")
        #expect(coordinator.isSignedIn)
        #expect(coordinator.accountKeyReady)

        let push = PushNotificationCoordinator()
        var openedListCount = 0
        push.attach(coordinator: coordinator) {
            openedListCount += 1
        }

        // 1. APNs upload failure must propagate to coordinator.lastError & lastRegistrationError.
        relay.updateAPNsTokenHandler = { _, _ in
            throw TestMockError.uploadFailed
        }
        push.didRegisterForRemoteNotifications(deviceToken: Data([0x0A, 0xFF, 0x00]))
        // Let the scheduled token-sync Task settle before inspecting / mutating handler state.
        for _ in 0..<20 where push.lastRegistrationError == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(push.lastRegistrationError == TestMockError.uploadFailed.localizedDescription)
        #expect(coordinator.lastError == TestMockError.uploadFailed.localizedDescription)

        // 2. CancellationError during upload must be ignored (must not overwrite lastError).
        coordinator.lastError = nil
        relay.updateAPNsTokenHandler = { _, _ in
            throw CancellationError()
        }
        await push.syncTokenIfPossible()
        #expect(coordinator.lastError == nil)

        // 3. Foreground/tap notification refresh failure must surface on coordinator.lastError.
        relay.listRequestsHandler = { _ in
            throw TestMockError.refreshFailed
        }
        await push.handleForegroundNotification()
        #expect(coordinator.lastError == TestMockError.refreshFailed.localizedDescription)

        coordinator.lastError = nil
        await push.handleNotificationTap()
        #expect(openedListCount == 1)
        #expect(coordinator.lastError == TestMockError.refreshFailed.localizedDescription)

        // 4. Foreground activation via iOSRootView retries accountKeySync when accountKeyReady == false.
        let relayMissingKey = TestRelayClient()
        let keychainPending = InMemoryKeychainStore()
        let registerCounter = TestCounterBox()
        relayMissingKey.registerAccountKeyHandler = { keyID in
            if registerCounter.increment() == 1 {
                throw TestMockError.refreshFailed
            }
            var resp = Agentaccess_V1_RegisterAccountKeyResponse()
            resp.keyID = keyID
            resp.created = true
            return (resp, 200)
        }
        let pendingCoordinator = AppCoordinator(
            keychain: keychainPending,
            relayClient: relayMissingKey,
            subscriptionController: TestSubscriptionController(),
            platform: .ios,
            deviceName: "iPhone Pending",
            accountKeyRetryDelays: []
        )
        // First signIn fails during ensureAccountKey(), leaving isSignedIn == true and accountKeyReady == false.
        await #expect(throws: TestMockError.self) {
            try await pendingCoordinator.signInWithApple(identityToken: "tok-2")
        }
        #expect(pendingCoordinator.isSignedIn)
        #expect(!pendingCoordinator.accountKeyReady)

        let safariController = SafariAuthController()
        let port = try await findAvailableLoopbackPort()
        let staleContext = LoopbackForwardContext(
            requestID: "req-stale",
            attempt: 1,
            sessionInstanceID: UUID(),
            hostID: "host-1",
            isLocalMacHost: false
        ) { _ in Agentaccess_V1_LoopbackHTTPResponse() }
        let staleURL = URL(string: "https://auth.example.com/login?redirect_uri=http%3A%2F%2F127.0.0.1%3A\(port)%2Fcb")!
        try await safariController.openCapturedURL(staleURL, context: staleContext)
        let staleForwarder = try #require(safariController.activeForwarder)
        #expect(staleForwarder.isListening)

        let rootView = iOSRootView(
            coordinator: pendingCoordinator,
            safariAuthController: safariController,
            pushCoordinator: push
        )
        // Because activeSession == nil, foreground activation must stop stale forwarder AND retry account key sync.
        await rootView.handleScenePhaseChange(.active)
        #expect(safariController.activeForwarder == nil)
        #expect(!staleForwarder.isListening)
        #expect(pendingCoordinator.accountKeyReady)
        #expect(registerCounter.get() == 2)
    }

    @Test
    func relayURLOverrideRespectsDebugGateAndValidator() {
        let custom = "http://127.0.0.1:8080"
        let resolvedCustom = AgentAccessiOSApp.resolvedRelayURL(environment: ["AGENT_ACCESS_RELAY_URL": custom])
        #if DEBUG
        #expect(resolvedCustom.absoluteString == custom)
        #else
        #expect(resolvedCustom == AgentAccessConstants.defaultRelayURL)
        #endif

        // Insecure non-loopback HTTP URL must always be rejected and fall back to defaultRelayURL.
        let insecure = AgentAccessiOSApp.resolvedRelayURL(environment: ["AGENT_ACCESS_RELAY_URL": "http://example.com"])
        #expect(insecure == AgentAccessConstants.defaultRelayURL)

        let missing = AgentAccessiOSApp.resolvedRelayURL(environment: [:])
        #expect(missing == AgentAccessConstants.defaultRelayURL)
    }

    @Test
    func pushTokenHexConversionIsLowercase() {
        let tokenData = Data([0x0A, 0xFF, 0x00, 0x1B, 0xCD])
        #expect(PushNotificationCoordinator.hexString(from: tokenData) == "0aff001bcd")
    }

    @Test
    @MainActor
    func pushTokenSyncDeduplicatesUnchangedUploadsAndResyncsOnChange() async throws {
        let relay = TestRelayClient()
        let keychain = InMemoryKeychainStore()
        let uploadCount = TestCounterBox()
        relay.updateAPNsTokenHandler = { _, _ in
            _ = uploadCount.increment()
        }
        let coordinator = AppCoordinator(
            keychain: keychain,
            relayClient: relay,
            subscriptionController: TestSubscriptionController(),
            platform: .ios,
            deviceName: "iPhone Dedup",
            accountKeyRetryDelays: []
        )
        try await coordinator.signInWithApple(identityToken: "tok-dedup")

        let push = PushNotificationCoordinator()
        push.attach(coordinator: coordinator) {}
        push.didRegisterForRemoteNotifications(deviceToken: Data([0xAA, 0xBB]))
        for _ in 0..<20 where uploadCount.get() == 0 {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(uploadCount.get() == 1)

        // Repeated sync for unchanged (deviceID, token) must not send duplicate PUTs.
        await push.syncTokenIfPossible()
        await push.syncTokenIfPossible()
        #expect(uploadCount.get() == 1)

        // Resetting or receiving a different token must re-upload.
        push.resetSyncedToken()
        await push.syncTokenIfPossible()
        #expect(uploadCount.get() == 2)

        push.didRegisterForRemoteNotifications(deviceToken: Data([0xCC, 0xDD]))
        for _ in 0..<20 where uploadCount.get() < 3 {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(uploadCount.get() == 3)
    }

    @Test
    func infoPlistContainsLocalNetworkUsageDescriptionAndRequiredKeys() throws {
        let localNetworkDesc = Bundle.main.object(forInfoDictionaryKey: "NSLocalNetworkUsageDescription") as? String
        #expect(localNetworkDesc != nil)
        #expect(!(localNetworkDesc?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true))

        let cameraDesc = Bundle.main.object(forInfoDictionaryKey: "NSCameraUsageDescription") as? String
        #expect(cameraDesc != nil)
        #expect(!(cameraDesc?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true))

        let backgroundModes = Bundle.main.object(forInfoDictionaryKey: "UIBackgroundModes") as? [String]
        #expect(backgroundModes?.contains("remote-notification") == true)
    }

    // MARK: - Helpers

    private func findAvailableLoopbackPort() async throws -> UInt16 {
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { connection in
            connection.cancel()
        }
        let queue = DispatchQueue(label: "dev.agentaccess.test-port-probe")

        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let gate = TestOnceBox<Void>()
            let capturedPort = TestPortBox()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    capturedPort.set(listener.port?.rawValue ?? 0)
                    listener.cancel()
                case .cancelled:
                    if gate.claim() {
                        continuation.resume(returning: capturedPort.get())
                    }
                case .failed(let error):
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
            let gate = TestOnceBox<Void>()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if gate.claim() {
                        continuation.resume()
                    }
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
}

private final class TestCounterBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    func increment() -> Int {
        lock.withLock {
            value += 1
            return value
        }
    }

    func get() -> Int {
        lock.withLock { value }
    }
}

private final class TestPortBox: @unchecked Sendable {
    private let lock = NSLock()
    private var port: UInt16 = 0

    func set(_ value: UInt16) {
        lock.withLock { port = value }
    }

    func get() -> UInt16 {
        lock.withLock { port }
    }
}

private final class TestOnceBox<T>: @unchecked Sendable {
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

    func append(_ data: Data) {
        lock.withLock {
            buffer.append(data)
        }
    }

    func snapshot() -> Data {
        lock.withLock { buffer }
    }
}
