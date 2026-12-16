import AgentAccessProtocol
import Foundation
import SwiftProtobuf

public enum RelayWebSocketCloseCode {
    public static let attemptAborted = 4001
    public static let requestTerminal = 4002
    public static let replaced = 4003
}

public enum RelayClientError: Error, LocalizedError, Equatable, Sendable {
    case invalidRelayURL(String)
    case insecureRelayURL(String)
    case redirectBlocked(Int)
    case networkError(String)
    case invalidResponse(String)
    case protobufDecodeError(String)
    case httpStatus(Int, String)
    case subscriptionInactive(String)
    case alreadyInProgress(String)
    case unauthorized(String)
    case conflict(String)
    case expired(String)
    case notFound(String)
    case invalidRequest(String)
    case serviceUnreachable(String)
    case notPaired(String)
    case missingHostNonce
    case invalidHostNonce
    case missingDeviceToken
    case sessionClosed(closeCode: Int, reason: String?)

    public var errorDescription: String? {
        switch self {
        case .invalidRelayURL(let detail):
            return "Invalid relay URL: \(detail)"
        case .insecureRelayURL(let detail):
            return "Insecure relay URL: \(detail)"
        case .redirectBlocked(let status):
            return "HTTP redirect blocked (status \(status))."
        case .networkError(let detail):
            return "Network error: \(detail)"
        case .invalidResponse(let detail):
            return "Invalid relay response: \(detail)"
        case .protobufDecodeError(let detail):
            return "Failed to decode relay response: \(detail)"
        case .httpStatus(let status, let message):
            return "Relay error (\(status)): \(message)"
        case .subscriptionInactive(let message):
            return message.isEmpty ? "Subscription inactive." : message
        case .alreadyInProgress(let message):
            return message.isEmpty ? "Already in progress." : message
        case .unauthorized(let message):
            return message.isEmpty ? "Unauthorized." : message
        case .conflict(let message):
            return message.isEmpty ? "Conflict." : message
        case .expired(let message):
            return message.isEmpty ? "Request expired." : message
        case .notFound(let message):
            return message.isEmpty ? "Not found." : message
        case .invalidRequest(let message):
            return message.isEmpty ? "Invalid request." : message
        case .serviceUnreachable(let message):
            return message.isEmpty ? "Relay service unreachable." : message
        case .notPaired(let message):
            return message.isEmpty ? "Device or host is not paired." : message
        case .missingHostNonce:
            return "Missing X-Host-Nonce header on session WebSocket handshake."
        case .invalidHostNonce:
            return "Invalid X-Host-Nonce header on session WebSocket handshake."
        case .missingDeviceToken:
            return "Device session token is missing."
        case .sessionClosed(let closeCode, let reason):
            if let reason, !reason.isEmpty {
                return "Session closed (\(closeCode)): \(reason)"
            }
            return "Session closed (\(closeCode))."
        }
    }
}

public protocol AppSessionSocket: Sendable {
    func send(_ frame: Agentaccess_V1_WireFrame) async throws
    func receive() async throws -> Agentaccess_V1_WireFrame
    func close(code: Int, reason: String?)
}

public protocol RelayClientProtocol: Sendable {
    var baseURL: URL { get }
    var currentOrigin: String { get }
    func updateBaseURL(_ url: URL) throws
    func setDeviceToken(_ token: String?)

    func signInWithApple(
        identityToken: String,
        deviceName: String,
        platform: Agentaccess_V1_DevicePlatform
    ) async throws -> Agentaccess_V1_AppleAuthResponse

    func deleteAccount(authorizationCode: String) async throws

    func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int)

    func updateAPNsToken(deviceID: String, apnsToken: String) async throws

    func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse

    func revokeDeviceOrHost(id: String) async throws

    func updateMacPresence(
        deviceID: String,
        status: Agentaccess_V1_MacPresenceStatus,
        shownRequestIDs: [String]
    ) async throws

    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView

    func approvePairing(
        lookupID: String,
        request: Agentaccess_V1_PairingApproveRequest
    ) async throws -> Agentaccess_V1_PairingApproveResponse

    func listRequests(waitSeconds: Int?) async throws -> Agentaccess_V1_ListRequestsResponse

    func getRequest(id: String, waitSeconds: Int?) async throws -> Agentaccess_V1_AuthRequestRecord

    func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse

    func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord

    func denyRequest(
        id: String,
        denyReason: Agentaccess_V1_SealedEnvelope?
    ) async throws -> Agentaccess_V1_AuthRequestRecord

    func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus

    func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus

    func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus

    func connectAppSession(
        requestID: String,
        attempt: UInt32
    ) async throws -> (socket: AppSessionSocket, hostNonce: Data)
}

public extension RelayClientProtocol {
    var currentOrigin: String {
        URLUtilities.relayOrigin(for: baseURL)
    }

    func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse {
        try await listRequests(waitSeconds: nil)
    }

    func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord {
        try await getRequest(id: id, waitSeconds: nil)
    }

    func connectAppSession(requestID: String) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        try await connectAppSession(requestID: requestID, attempt: 1)
    }
}

public enum RelayURLValidator {
    public static func validateHTTPBaseURL(_ url: URL) throws -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw RelayClientError.invalidRelayURL(url.absoluteString)
        }
        guard let scheme = components.scheme?.lowercased(), !scheme.isEmpty else {
            throw RelayClientError.invalidRelayURL("URL scheme is required")
        }
        guard let host = components.host, !host.isEmpty else {
            throw RelayClientError.invalidRelayURL("URL host is required")
        }
        switch scheme {
        case "https":
            break
        case "http":
            guard URLUtilities.isLoopbackHost(host) else {
                throw RelayClientError.insecureRelayURL("http:// is only allowed for loopback hosts (127.0.0.1, ::1, localhost)")
            }
        default:
            throw RelayClientError.invalidRelayURL("unsupported scheme \(scheme)")
        }

        while components.path.hasSuffix("/") {
            components.path.removeLast()
        }
        components.query = nil
        components.fragment = nil
        guard let normalized = components.url else {
            throw RelayClientError.invalidRelayURL(url.absoluteString)
        }
        return normalized
    }

    public static func origin(for url: URL) -> String {
        URLUtilities.relayOrigin(for: url)
    }

    public static func webSocketURL(baseURL: URL, path: String, queryItems: [URLQueryItem] = []) throws -> URL {
        let normalizedBase = try validateHTTPBaseURL(baseURL)
        guard var components = URLComponents(url: normalizedBase, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(),
              let host = components.host else {
            throw RelayClientError.invalidRelayURL(baseURL.absoluteString)
        }
        switch scheme {
        case "https":
            components.scheme = "wss"
        case "http":
            guard URLUtilities.isLoopbackHost(host) else {
                throw RelayClientError.insecureRelayURL("ws:// is only allowed for loopback hosts (127.0.0.1, ::1, localhost)")
            }
            components.scheme = "ws"
        default:
            throw RelayClientError.invalidRelayURL("unsupported scheme \(scheme)")
        }

        let cleanPath = path.hasPrefix("/") ? path : "/\(path)"
        components.path += cleanPath
        if !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        guard let wsURL = components.url else {
            throw RelayClientError.invalidRelayURL(baseURL.absoluteString)
        }
        return wsURL
    }
}

public final class RedirectBlockingDelegate: NSObject, URLSessionTaskDelegate, URLSessionWebSocketDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var wsOpenContinuations: [Int: CheckedContinuation<Data, Error>] = [:]

    public override init() {
        super.init()
    }

    public func registerWebSocketHandshake(
        taskID: Int,
        continuation: CheckedContinuation<Data, Error>
    ) {
        lock.lock()
        wsOpenContinuations[taskID] = continuation
        lock.unlock()
    }

    private func takeWebSocketContinuation(taskID: Int) -> CheckedContinuation<Data, Error>? {
        lock.lock()
        defer { lock.unlock() }
        return wsOpenContinuations.removeValue(forKey: taskID)
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        // Never follow HTTP redirects (security invariant: prevents token/header leakage).
        completionHandler(nil)
    }

    public func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didOpenWithProtocol protocol: String?
    ) {
        guard let continuation = takeWebSocketContinuation(taskID: webSocketTask.taskIdentifier) else {
            return
        }
        guard let httpResponse = webSocketTask.response as? HTTPURLResponse else {
            continuation.resume(throwing: RelayClientError.missingHostNonce)
            return
        }
        guard let rawNonce = httpResponse.value(forHTTPHeaderField: ProtocolConstants.hostNonceHeader),
              !rawNonce.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            continuation.resume(throwing: RelayClientError.missingHostNonce)
            return
        }
        guard let decoded = URLSessionRelayClient.decodeBase64URL(rawNonce),
              decoded.count == ProtocolConstants.sessionNonceSize else {
            continuation.resume(throwing: RelayClientError.invalidHostNonce)
            return
        }
        continuation.resume(returning: decoded)
    }

    public func urlSession(
        _ session: URLSession,
        webSocketTask: URLSessionWebSocketTask,
        didCloseWith closeCode: URLSessionWebSocketTask.CloseCode,
        reason: Data?
    ) {
        guard let continuation = takeWebSocketContinuation(taskID: webSocketTask.taskIdentifier) else {
            return
        }
        let reasonText = reason.flatMap { String(data: $0, encoding: .utf8) }
        continuation.resume(throwing: RelayClientError.sessionClosed(closeCode: closeCode.rawValue, reason: reasonText))
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: Error?
    ) {
        guard let continuation = takeWebSocketContinuation(taskID: task.taskIdentifier) else {
            return
        }
        if let httpResponse = task.response as? HTTPURLResponse {
            if (300..<400).contains(httpResponse.statusCode) {
                continuation.resume(throwing: RelayClientError.redirectBlocked(httpResponse.statusCode))
                return
            }
            if httpResponse.statusCode >= 400 {
                continuation.resume(throwing: URLSessionRelayClient.mapHTTPStatusWithoutBody(httpResponse.statusCode))
                return
            }
        }
        let detail = error?.localizedDescription ?? "WebSocket handshake failed"
        DiagnosticLog.warning("relay.ws", "handshake_failed", fields: [
            "path": DiagnosticLog.sanitizePath(task.originalRequest?.url?.path ?? ""),
            "error": detail,
        ])
        continuation.resume(throwing: RelayClientError.networkError(detail))
    }

    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didFinishCollecting metrics: URLSessionTaskMetrics
    ) {
        let method = task.originalRequest?.httpMethod ?? "?"
        let path = DiagnosticLog.sanitizePath(task.originalRequest?.url?.path ?? "")
        let totalMs = Int((metrics.taskInterval.duration * 1000).rounded())
        guard let tx = metrics.transactionMetrics.last else {
            DiagnosticLog.info("net.metrics", "task_metrics", fields: [
                "method": method,
                "path": path,
                "total_ms": "\(totalMs)",
                "tx_count": "\(metrics.transactionMetrics.count)",
            ])
            return
        }
        let status = (tx.response as? HTTPURLResponse)?.statusCode ?? 0
        func ms(_ start: Date?, _ end: Date?) -> String {
            guard let start, let end else { return "-" }
            return "\(Int((end.timeIntervalSince(start) * 1000).rounded()))"
        }
        DiagnosticLog.info("net.metrics", "task_metrics", fields: [
            "method": method,
            "path": path,
            "status": "\(status)",
            "proto": tx.networkProtocolName ?? "-",
            "reused": tx.isReusedConnection ? "true" : "false",
            "cellular": tx.isCellular ? "true" : "false",
            "constrained": tx.isConstrained ? "true" : "false",
            "proxy": tx.isProxyConnection ? "true" : "false",
            "dns_ms": ms(tx.domainLookupStartDate, tx.domainLookupEndDate),
            "tcp_ms": ms(tx.connectStartDate, tx.connectEndDate),
            "tls_ms": ms(tx.secureConnectionStartDate, tx.secureConnectionEndDate),
            "req_ms": ms(tx.requestStartDate, tx.requestEndDate),
            "ttfb_ms": ms(tx.requestEndDate, tx.responseStartDate),
            "total_ms": "\(totalMs)",
        ])
    }
}

private final class KeepalivePingGate: @unchecked Sendable {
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

public final class URLSessionAppSessionSocket: AppSessionSocket, @unchecked Sendable {
    public static let defaultKeepaliveInterval: Duration = .seconds(25)
    public static let defaultPingTimeout: Duration = .seconds(15)
    public static let defaultMaxConsecutivePingFailures = 3

    private enum PingOutcome: Sendable {
        case pong
        case timeout
        case error(domain: String, code: Int)
    }

    private let task: URLSessionWebSocketTask
    private let keepaliveLock = NSLock()
    private var keepaliveTask: Task<Void, Never>?
    private var consecutivePingFailures = 0

    public init(
        task: URLSessionWebSocketTask,
        keepaliveInterval: Duration? = defaultKeepaliveInterval,
        pingTimeout: Duration = defaultPingTimeout,
        maxConsecutivePingFailures: Int = defaultMaxConsecutivePingFailures
    ) {
        self.task = task
        if let keepaliveInterval, keepaliveInterval > .zero {
            let timeout = pingTimeout > .zero ? pingTimeout : Self.defaultPingTimeout
            let maxFailures = max(1, maxConsecutivePingFailures)
            self.keepaliveTask = Task { [weak self] in
                await self?.runKeepaliveLoop(
                    interval: keepaliveInterval,
                    timeout: timeout,
                    maxConsecutiveFailures: maxFailures
                )
            }
        }
    }

    deinit {
        stopKeepalive()
    }

    public func send(_ frame: Agentaccess_V1_WireFrame) async throws {
        try validateWireFrame(frame)
        let data = try frame.serializedData()
        do {
            try await task.send(.data(data))
        } catch {
            let nsErr = error as NSError
            DiagnosticLog.warning("relay.ws", "ws_send_error", fields: [
                "domain": nsErr.domain,
                "code": "\(nsErr.code)",
            ])
            throw error
        }
    }

    public func receive() async throws -> Agentaccess_V1_WireFrame {
        let message: URLSessionWebSocketTask.Message
        do {
            message = try await task.receive()
        } catch {
            stopKeepalive()
            let code = task.closeCode
            if code != .invalid {
                let reason = task.closeReason.flatMap { String(data: $0, encoding: .utf8) }
                DiagnosticLog.info("relay.ws", "ws_receive_closed", fields: [
                    "close_code": "\(code.rawValue)",
                ])
                throw RelayClientError.sessionClosed(closeCode: code.rawValue, reason: reason)
            }
            let nsErr = error as NSError
            DiagnosticLog.warning("relay.ws", "ws_receive_error", fields: [
                "domain": nsErr.domain,
                "code": "\(nsErr.code)",
                "desc": error.localizedDescription,
            ])
            throw RelayClientError.networkError(error.localizedDescription)
        }
        resetPingFailures()
        switch message {
        case .data(let data):
            do {
                return try StrictProtobuf.decode(
                    Agentaccess_V1_WireFrame.self,
                    from: data,
                    validate: validateWireFrame
                )
            } catch {
                throw RelayClientError.protobufDecodeError("\(error)")
            }
        case .string:
            throw RelayClientError.invalidResponse("expected binary protobuf WebSocket frame")
        @unknown default:
            throw RelayClientError.invalidResponse("unsupported WebSocket frame type")
        }
    }

    public func close(code: Int, reason: String?) {
        DiagnosticLog.info("relay.ws", "ws_client_close", fields: [
            "close_code": "\(code)",
        ])
        stopKeepalive()
        let closeCode = URLSessionWebSocketTask.CloseCode(rawValue: code) ?? .normalClosure
        let reasonData = reason.map { Data($0.utf8) }
        task.cancel(with: closeCode, reason: reasonData)
    }

    private func resetPingFailures() {
        keepaliveLock.withLock {
            consecutivePingFailures = 0
        }
    }

    private func recordPingFailure() -> Int {
        keepaliveLock.withLock {
            consecutivePingFailures += 1
            return consecutivePingFailures
        }
    }

    private func stopKeepalive() {
        let existing: Task<Void, Never>? = keepaliveLock.withLock {
            let current = keepaliveTask
            keepaliveTask = nil
            return current
        }
        existing?.cancel()
    }

    private func runKeepaliveLoop(interval: Duration, timeout: Duration, maxConsecutiveFailures: Int) async {
        var sleepDuration = interval
        while !Task.isCancelled {
            do {
                try await Task.sleep(for: sleepDuration)
            } catch {
                return
            }
            guard !Task.isCancelled else { return }

            let wsTask = self.task
            let pingStart = ContinuousClock.now
            let outcome = await withCheckedContinuation { (continuation: CheckedContinuation<PingOutcome, Never>) in
                let gate = KeepalivePingGate()
                let timeoutTask = Task {
                    do {
                        try await Task.sleep(for: timeout)
                    } catch {
                        return
                    }
                    guard !Task.isCancelled else { return }
                    if gate.claim() {
                        continuation.resume(returning: .timeout)
                    }
                }
                wsTask.sendPing { error in
                    let claimed = gate.claim()
                    timeoutTask.cancel()
                    if claimed {
                        if let error {
                            let nsErr = error as NSError
                            continuation.resume(returning: .error(domain: nsErr.domain, code: nsErr.code))
                        } else {
                            continuation.resume(returning: .pong)
                        }
                    }
                }
            }
            guard !Task.isCancelled else { return }

            switch outcome {
            case .pong:
                let elapsed = pingStart.duration(to: .now)
                let rttMs = max(0, Int((Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15).rounded()))
                DiagnosticLog.info("relay.ws", "ws_ping_ok", fields: [
                    "rtt_ms": "\(rttMs)",
                ])
                resetPingFailures()
                sleepDuration = interval
            case .timeout:
                let failures = recordPingFailure()
                DiagnosticLog.warning("relay.ws", "ws_ping_timeout", fields: [
                    "missed": "\(failures)",
                    "max": "\(maxConsecutiveFailures)",
                ])
                if failures >= maxConsecutiveFailures {
                    DiagnosticLog.error("relay.ws", "ws_keepalive_failed", fields: [
                        "reason": "timeout",
                        "missed": "\(failures)",
                    ])
                    wsTask.cancel(
                        with: .goingAway,
                        reason: Data("keepalive ping failed".utf8)
                    )
                    return
                }
                sleepDuration = min(interval, .seconds(5))
            case .error(let domain, let code):
                let failures = recordPingFailure()
                DiagnosticLog.warning("relay.ws", "ws_ping_error", fields: [
                    "domain": domain,
                    "code": "\(code)",
                    "missed": "\(failures)",
                    "max": "\(maxConsecutiveFailures)",
                ])
                if failures >= maxConsecutiveFailures || wsTask.closeCode != .invalid {
                    DiagnosticLog.error("relay.ws", "ws_keepalive_failed", fields: [
                        "reason": "error",
                        "domain": domain,
                        "code": "\(code)",
                        "missed": "\(failures)",
                    ])
                    wsTask.cancel(
                        with: .goingAway,
                        reason: Data("keepalive ping failed".utf8)
                    )
                    return
                }
                sleepDuration = min(interval, .seconds(5))
            }
        }
    }
}

public final class URLSessionRelayClient: RelayClientProtocol, @unchecked Sendable {
    private let stateLock = NSLock()
    private var _baseURL: URL
    private var _deviceToken: String?

    private let session: URLSession
    private let delegate: RedirectBlockingDelegate
    private let wsKeepaliveInterval: Duration?
    private let wsPingTimeout: Duration

    public var baseURL: URL {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _baseURL
    }

    public var currentOrigin: String {
        URLUtilities.relayOrigin(for: connectionSnapshot().baseURL)
    }

    func connectionSnapshot() -> (baseURL: URL, deviceToken: String?) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (_baseURL, _deviceToken)
    }

    public init(
        baseURL: URL = AgentAccessConstants.defaultRelayURL,
        deviceToken: String? = nil,
        sessionConfiguration: URLSessionConfiguration = .ephemeral,
        keepaliveInterval: Duration? = URLSessionAppSessionSocket.defaultKeepaliveInterval,
        pingTimeout: Duration = URLSessionAppSessionSocket.defaultPingTimeout
    ) throws {
        self._baseURL = try RelayURLValidator.validateHTTPBaseURL(baseURL)
        self._deviceToken = deviceToken
        self.wsKeepaliveInterval = keepaliveInterval
        self.wsPingTimeout = pingTimeout
        let delegate = RedirectBlockingDelegate()
        self.delegate = delegate
        self.session = URLSession(configuration: sessionConfiguration, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    public func updateBaseURL(_ url: URL) throws {
        let validated = try RelayURLValidator.validateHTTPBaseURL(url)
        let newOrigin = RelayURLValidator.origin(for: validated)
        stateLock.lock()
        let oldOrigin = RelayURLValidator.origin(for: _baseURL)
        _baseURL = validated
        if oldOrigin != newOrigin {
            _deviceToken = nil
        }
        stateLock.unlock()
    }

    public func setDeviceToken(_ token: String?) {
        stateLock.lock()
        _deviceToken = token
        stateLock.unlock()
    }

    // MARK: - Auth & Account

    public func signInWithApple(
        identityToken: String,
        deviceName: String,
        platform: Agentaccess_V1_DevicePlatform
    ) async throws -> Agentaccess_V1_AppleAuthResponse {
        var req = Agentaccess_V1_AppleAuthRequest()
        req.identityToken = identityToken
        req.deviceName = deviceName
        req.platform = platform
        try validateAppleAuthRequest(req)

        return try await performProto(
            method: "POST",
            path: "/v1/auth/apple",
            requiresAuth: false,
            body: req,
            responseType: Agentaccess_V1_AppleAuthResponse.self,
            validate: validateAppleAuthResponse
        )
    }

    public func deleteAccount(authorizationCode: String) async throws {
        var req = Agentaccess_V1_DeleteAccountRequest()
        req.authorizationCode = authorizationCode
        try validateDeleteAccountRequest(req)

        try await performNoContent(
            method: "POST",
            path: "/v1/account/delete",
            requiresAuth: true,
            body: req
        )
    }

    public func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) {
        var req = Agentaccess_V1_RegisterAccountKeyRequest()
        req.keyID = keyID
        try validateRegisterAccountKeyRequest(req)

        let data = try await sendRawRequest(
            method: "POST",
            path: "/v1/account/key",
            requiresAuth: true,
            bodyData: try req.serializedData(),
            allowedErrorStatuses: [409]
        )

        guard data.statusCode == 200 || data.statusCode == 201 || data.statusCode == 409 else {
            throw RelayClientError.invalidResponse("unexpected status \(data.statusCode) for POST /v1/account/key")
        }

        let decoded: Agentaccess_V1_RegisterAccountKeyResponse
        do {
            decoded = try StrictProtobuf.decode(
                Agentaccess_V1_RegisterAccountKeyResponse.self,
                from: data.body
            ) { resp in
                guard Self.isValidLowerHex64(resp.keyID) else {
                    throw ProtocolValidationError("key_id must be 64 lowercase hex characters")
                }
            }
        } catch let protoErr {
            if data.statusCode == 409 {
                throw Self.mapErrorResponse(status: 409, body: data.body)
            }
            throw RelayClientError.protobufDecodeError("\(protoErr)")
        }

        if data.statusCode == 409 {
            guard !decoded.created else {
                throw RelayClientError.invalidResponse("409 Conflict response must have created == false")
            }
        } else if decoded.created {
            guard decoded.keyID == keyID else {
                throw RelayClientError.invalidResponse("created account key_id mismatch")
            }
        }

        return (response: decoded, statusCode: data.statusCode)
    }

    // MARK: - Devices & Presence

    public func updateAPNsToken(deviceID: String, apnsToken: String) async throws {
        var req = Agentaccess_V1_UpdateAPNsTokenRequest()
        req.apnsToken = apnsToken
        try validateUpdateAPNsTokenRequest(req)

        let escapedID = try escapePathComponent(deviceID)
        try await performNoContent(
            method: "PUT",
            path: "/v1/devices/\(escapedID)/apns-token",
            requiresAuth: true,
            body: req
        )
    }

    public func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse {
        try await performProto(
            method: "GET",
            path: "/v1/devices",
            requiresAuth: true,
            responseType: Agentaccess_V1_ListDevicesResponse.self,
            validate: validateListDevicesResponse
        )
    }

    public func revokeDeviceOrHost(id: String) async throws {
        let escapedID = try escapePathComponent(id)
        try await performNoContent(
            method: "DELETE",
            path: "/v1/devices/\(escapedID)",
            requiresAuth: true
        )
    }

    public func updateMacPresence(
        deviceID: String,
        status: Agentaccess_V1_MacPresenceStatus,
        shownRequestIDs: [String]
    ) async throws {
        var req = Agentaccess_V1_UpdatePresenceRequest()
        req.status = status
        req.shownRequestIds = shownRequestIDs
        try validateUpdatePresenceRequest(req)

        let escapedID = try escapePathComponent(deviceID)
        try await performNoContent(
            method: "POST",
            path: "/v1/devices/\(escapedID)/presence",
            requiresAuth: true,
            body: req
        )
    }

    // MARK: - Pairing

    public func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView {
        let escapedID = try escapePathComponent(lookupID)
        return try await performProto(
            method: "GET",
            path: "/v1/pairings/\(escapedID)",
            requiresAuth: true,
            responseType: Agentaccess_V1_PairingSessionView.self,
            validate: validatePairingSessionView
        )
    }

    public func approvePairing(
        lookupID: String,
        request: Agentaccess_V1_PairingApproveRequest
    ) async throws -> Agentaccess_V1_PairingApproveResponse {
        try validatePairingApproveRequest(request)
        let escapedID = try escapePathComponent(lookupID)
        return try await performProto(
            method: "POST",
            path: "/v1/pairings/\(escapedID)/approve",
            requiresAuth: true,
            body: request,
            responseType: Agentaccess_V1_PairingApproveResponse.self,
            validate: validatePairingApproveResponse
        )
    }

    // MARK: - Auth Requests

    public func listRequests(waitSeconds: Int?) async throws -> Agentaccess_V1_ListRequestsResponse {
        var queryItems: [URLQueryItem] = []
        if let waitSeconds, waitSeconds > 0 {
            queryItems.append(URLQueryItem(name: "wait_seconds", value: String(waitSeconds)))
        }
        return try await performProto(
            method: "GET",
            path: "/v1/requests",
            queryItems: queryItems,
            requiresAuth: true,
            responseType: Agentaccess_V1_ListRequestsResponse.self,
            validate: validateListRequestsResponse
        )
    }

    public func getRequest(id: String, waitSeconds: Int?) async throws -> Agentaccess_V1_AuthRequestRecord {
        let escapedID = try escapePathComponent(id)
        var queryItems: [URLQueryItem] = []
        if let waitSeconds, waitSeconds > 0 {
            queryItems.append(URLQueryItem(name: "wait_seconds", value: String(waitSeconds)))
        }
        return try await performProto(
            method: "GET",
            path: "/v1/requests/\(escapedID)",
            queryItems: queryItems,
            requiresAuth: true,
            responseType: Agentaccess_V1_AuthRequestRecord.self,
            validate: validateAuthRequestRecord
        )
    }

    public func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse {
        var req = Agentaccess_V1_ReadyRequest()
        req.deviceID = deviceID
        try validateReadyRequest(req)

        let escapedID = try escapePathComponent(id)
        return try await performProto(
            method: "POST",
            path: "/v1/requests/\(escapedID)/ready",
            requiresAuth: true,
            body: req,
            responseType: Agentaccess_V1_ReadyResponse.self,
            validate: validateReadyResponse
        )
    }

    public func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord {
        var req = Agentaccess_V1_SnoozeRequest()
        req.durationSeconds = durationSeconds
        try validateSnoozeRequest(req)

        let escapedID = try escapePathComponent(id)
        return try await performProto(
            method: "POST",
            path: "/v1/requests/\(escapedID)/snooze",
            requiresAuth: true,
            body: req,
            responseType: Agentaccess_V1_AuthRequestRecord.self,
            validate: validateAuthRequestRecord
        )
    }

    public func denyRequest(
        id: String,
        denyReason: Agentaccess_V1_SealedEnvelope?
    ) async throws -> Agentaccess_V1_AuthRequestRecord {
        // Without a reason this serializes to an empty body: a bare denial.
        var req = Agentaccess_V1_DenyRequestRequest()
        if let denyReason {
            req.denyReason = denyReason
        }
        try validateDenyRequestRequest(req)

        let escapedID = try escapePathComponent(id)
        return try await performProto(
            method: "POST",
            path: "/v1/requests/\(escapedID)/deny",
            requiresAuth: true,
            body: req,
            responseType: Agentaccess_V1_AuthRequestRecord.self,
            validate: validateAuthRequestRecord
        )
    }

    // MARK: - Billing

    public func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        var req = Agentaccess_V1_VerifyAppStoreTransactionRequest()
        req.signedTransactionJws = jws
        try validateVerifyAppStoreTransactionRequest(req)

        return try await performProto(
            method: "POST",
            path: "/v1/billing/appstore/verify",
            requiresAuth: true,
            body: req,
            responseType: Agentaccess_V1_EntitlementStatus.self,
            validate: validateEntitlementStatus
        )
    }

    public func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        var req = Agentaccess_V1_VerifyAppStoreTransactionRequest()
        req.signedTransactionJws = jws
        try validateVerifyAppStoreTransactionRequest(req)

        return try await performProto(
            method: "POST",
            path: "/v1/billing/appstore/restore",
            requiresAuth: true,
            body: req,
            responseType: Agentaccess_V1_EntitlementStatus.self,
            validate: validateEntitlementStatus
        )
    }

    public func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus {
        try await performProto(
            method: "GET",
            path: "/v1/billing/status",
            requiresAuth: true,
            responseType: Agentaccess_V1_EntitlementStatus.self,
            validate: validateEntitlementStatus
        )
    }

    // MARK: - Live Session WebSocket

    public func connectAppSession(
        requestID: String,
        attempt: UInt32
    ) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        let snapshot = connectionSnapshot()
        guard let token = snapshot.deviceToken, !token.isEmpty else {
            throw RelayClientError.missingDeviceToken
        }
        let escapedID = try escapePathComponent(requestID)
        let wsURL = try RelayURLValidator.webSocketURL(
            baseURL: snapshot.baseURL,
            path: "/v1/sessions/\(escapedID)/app",
            queryItems: [URLQueryItem(name: "attempt", value: String(attempt))]
        )

        var request = URLRequest(url: wsURL)
        request.timeoutInterval = 15
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("1", forHTTPHeaderField: "X-Agent-Access-Sealed-Requests")
        request.setValue(ProtocolConstants.contentTypeProtobuf, forHTTPHeaderField: "Accept")

        let wsTask = session.webSocketTask(with: request)
        wsTask.maximumMessageSize = 4 * 1024 * 1024

        let startedAt = Date()
        DiagnosticLog.info("relay.ws", "ws_connect_start", fields: [
            "attempt": "\(attempt)",
        ])
        let hostNonce: Data = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.registerWebSocketHandshake(taskID: wsTask.taskIdentifier, continuation: continuation)
                wsTask.resume()
            }
        } onCancel: {
            wsTask.cancel(with: .goingAway, reason: nil)
        }
        let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
        DiagnosticLog.info("relay.ws", "ws_connect_ok", fields: [
            "attempt": "\(attempt)",
            "duration_ms": "\(durationMs)",
        ])
        return (
            URLSessionAppSessionSocket(
                task: wsTask,
                keepaliveInterval: wsKeepaliveInterval,
                pingTimeout: wsPingTimeout
            ),
            hostNonce
        )
    }

    // MARK: - Private HTTP Helpers

    private func performProto<Req: SwiftProtobuf.Message, Resp: SwiftProtobuf.Message>(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        requiresAuth: Bool,
        body: Req,
        responseType: Resp.Type,
        validate: ((Resp) throws -> Void)? = nil
    ) async throws -> Resp {
        let bodyData = try body.serializedData()
        let result = try await sendRawRequest(
            method: method,
            path: path,
            queryItems: queryItems,
            requiresAuth: requiresAuth,
            bodyData: bodyData
        )
        do {
            return try StrictProtobuf.decode(responseType, from: result.body, validate: validate)
        } catch {
            throw RelayClientError.protobufDecodeError("\(error)")
        }
    }

    private func performProto<Resp: SwiftProtobuf.Message>(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        requiresAuth: Bool,
        responseType: Resp.Type,
        validate: ((Resp) throws -> Void)? = nil
    ) async throws -> Resp {
        let result = try await sendRawRequest(
            method: method,
            path: path,
            queryItems: queryItems,
            requiresAuth: requiresAuth,
            bodyData: nil
        )
        do {
            return try StrictProtobuf.decode(responseType, from: result.body, validate: validate)
        } catch {
            throw RelayClientError.protobufDecodeError("\(error)")
        }
    }

    private func performNoContent<Req: SwiftProtobuf.Message>(
        method: String,
        path: String,
        requiresAuth: Bool,
        body: Req
    ) async throws {
        let bodyData = try body.serializedData()
        _ = try await sendRawRequest(
            method: method,
            path: path,
            requiresAuth: requiresAuth,
            bodyData: bodyData
        )
    }

    private func performNoContent(
        method: String,
        path: String,
        requiresAuth: Bool
    ) async throws {
        _ = try await sendRawRequest(
            method: method,
            path: path,
            requiresAuth: requiresAuth,
            bodyData: nil
        )
    }

    private func sendRawRequest(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        requiresAuth: Bool,
        bodyData: Data?,
        allowedErrorStatuses: Set<Int> = []
    ) async throws -> (statusCode: Int, body: Data) {
        let snapshot = connectionSnapshot()
        let validatedBase = try RelayURLValidator.validateHTTPBaseURL(snapshot.baseURL)
        guard var components = URLComponents(url: validatedBase, resolvingAgainstBaseURL: false) else {
            throw RelayClientError.invalidRelayURL(validatedBase.absoluteString)
        }
        let cleanPath = path.hasPrefix("/") ? path : "/\(path)"
        components.path += cleanPath
        if !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        guard let url = components.url else {
            throw RelayClientError.invalidRelayURL(validatedBase.absoluteString)
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        let waitSeconds = queryItems
            .first(where: { $0.name == "wait_seconds" })
            .flatMap { $0.value.flatMap(Int.init) } ?? 0
        let timeoutSeconds: TimeInterval = waitSeconds > 0 ? TimeInterval(waitSeconds + 15) : 25
        request.timeoutInterval = timeoutSeconds
        request.setValue("1", forHTTPHeaderField: "X-Agent-Access-Sealed-Requests")
        request.setValue(ProtocolConstants.contentTypeProtobuf, forHTTPHeaderField: "Accept")

        if let bodyData {
            request.httpBody = bodyData
            request.setValue(ProtocolConstants.contentTypeProtobuf, forHTTPHeaderField: "Content-Type")
        }

        if requiresAuth {
            guard let token = snapshot.deviceToken, !token.isEmpty else {
                throw RelayClientError.missingDeviceToken
            }
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        let sanitizedPath = DiagnosticLog.sanitizePath(cleanPath)
        let startedAt = Date()
        DiagnosticLog.info("relay.http", "request_start", fields: [
            "method": method,
            "path": sanitizedPath,
            "timeout_s": "\(Int(timeoutSeconds))",
            "wait_s": "\(waitSeconds)",
        ])

        let responseData: Data
        let urlResponse: URLResponse
        do {
            (responseData, urlResponse) = try await session.data(for: request)
        } catch {
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            let nsErr = error as NSError
            if Task.isCancelled || (nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled) {
                DiagnosticLog.info("relay.http", "request_cancelled", fields: [
                    "method": method,
                    "path": sanitizedPath,
                    "duration_ms": "\(durationMs)",
                ])
                throw CancellationError()
            }
            DiagnosticLog.error("relay.http", "request_network_error", fields: [
                "method": method,
                "path": sanitizedPath,
                "duration_ms": "\(durationMs)",
                "domain": nsErr.domain,
                "code": "\(nsErr.code)",
                "desc": error.localizedDescription,
            ])
            throw RelayClientError.networkError(error.localizedDescription)
        }

        let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
        guard let httpResponse = urlResponse as? HTTPURLResponse else {
            DiagnosticLog.error("relay.http", "request_non_http", fields: [
                "method": method,
                "path": sanitizedPath,
                "duration_ms": "\(durationMs)",
            ])
            throw RelayClientError.invalidResponse("non-HTTP response")
        }

        if (300..<400).contains(httpResponse.statusCode) {
            DiagnosticLog.warning("relay.http", "request_redirect_blocked", fields: [
                "method": method,
                "path": sanitizedPath,
                "status": "\(httpResponse.statusCode)",
                "duration_ms": "\(durationMs)",
            ])
            throw RelayClientError.redirectBlocked(httpResponse.statusCode)
        }

        if httpResponse.statusCode >= 400 && !allowedErrorStatuses.contains(httpResponse.statusCode) {
            let mapped = Self.mapErrorResponse(status: httpResponse.statusCode, body: responseData)
            DiagnosticLog.warning("relay.http", "request_http_error", fields: [
                "method": method,
                "path": sanitizedPath,
                "status": "\(httpResponse.statusCode)",
                "duration_ms": "\(durationMs)",
                "error": mapped.localizedDescription,
            ])
            throw mapped
        }

        DiagnosticLog.info("relay.http", "request_ok", fields: [
            "method": method,
            "path": sanitizedPath,
            "status": "\(httpResponse.statusCode)",
            "duration_ms": "\(durationMs)",
            "bytes": "\(responseData.count)",
        ])
        return (httpResponse.statusCode, responseData)
    }

    private func escapePathComponent(_ value: String) throws -> String {
        guard !value.isEmpty,
              let escaped = value.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) else {
            throw RelayClientError.invalidRequest("invalid path identifier")
        }
        return escaped
    }

    public static func mapErrorResponse(status: Int, body: Data) -> RelayClientError {
        if !body.isEmpty,
           let errResp = try? StrictProtobuf.decode(
               Agentaccess_V1_ErrorResponse.self,
               from: body,
               validate: validateErrorResponse
           ) {
            let msg = errResp.message
            switch errResp.code {
            case .subscriptionInactive:
                return .subscriptionInactive(msg)
            case .alreadyInProgress:
                return .alreadyInProgress(msg)
            case .unauthorized:
                return .unauthorized(msg)
            case .conflict:
                return .conflict(msg)
            case .expired:
                return .expired(msg)
            case .notFound:
                return .notFound(msg)
            case .invalidRequest:
                return .invalidRequest(msg)
            case .serviceUnreachable:
                return .serviceUnreachable(msg)
            case .notPaired:
                return .notPaired(msg)
            default:
                return .httpStatus(status, msg)
            }
        }
        return mapHTTPStatusWithoutBody(status)
    }

    static func mapHTTPStatusWithoutBody(_ status: Int) -> RelayClientError {
        let text = HTTPURLResponse.localizedString(forStatusCode: status)
        switch status {
        case 400:
            return .invalidRequest(text)
        case 401, 403:
            return .unauthorized(text)
        case 402:
            return .subscriptionInactive(text)
        case 404:
            return .notFound(text)
        case 409:
            return .conflict(text)
        case 410:
            return .expired(text)
        case 502, 503, 504:
            return .serviceUnreachable(text)
        default:
            return .httpStatus(status, text)
        }
    }

    static func decodeBase64URL(_ raw: String) -> Data? {
        var base64 = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: base64)
    }

    static func isValidLowerHex64(_ value: String) -> Bool {
        guard value.utf8.count == 64 else { return false }
        for b in value.utf8 {
            let isDigit = b >= 0x30 && b <= 0x39
            let isLowerHex = b >= 0x61 && b <= 0x66
            if !isDigit && !isLowerHex {
                return false
            }
        }
        return true
    }
}
