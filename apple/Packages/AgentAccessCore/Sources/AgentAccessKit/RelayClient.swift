import AgentAccessProtocol
import Foundation
import SwiftProtobuf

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
    case handshakeTimeout
    case socketClosed(reason: Agentaccess_V1_SocketCloseReason, detail: String?)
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
            return "Missing host_nonce in AppSessionJoined response."
        case .invalidHostNonce:
            return "Invalid host_nonce in AppSessionJoined response."
        case .missingDeviceToken:
            return "Device session token is missing."
        case .handshakeTimeout:
            return "Timed out waiting for relay session join acknowledgment."
        case .socketClosed(let reason, let detail):
            if let detail, !detail.isEmpty {
                return "Session closed (\(reason)): \(detail)"
            }
            return "Session closed (\(reason))."
        case .sessionClosed(let closeCode, let reason):
            if let reason, !reason.isEmpty {
                return "Session closed (\(closeCode)): \(reason)"
            }
            return "Session closed (\(closeCode))."
        }
    }
}

public enum AppSessionInboundEvent: Sendable, Equatable {
    case wireFrame(Agentaccess_V1_WireFrame)
    case blobRef(Agentaccess_V1_WireFrameBlobRef)
    case socketClosed(reason: Agentaccess_V1_SocketCloseReason, detail: String)
}

public enum MacSocketInboundEvent: Sendable, Equatable {
    case requestsChanged
    case socketClosed(reason: Agentaccess_V1_SocketCloseReason, detail: String)
}

public protocol AppSessionSocket: Sendable {
    func send(_ frame: Agentaccess_V1_WireFrame) async throws
    func receive() async throws -> AppSessionInboundEvent
    func close(reason: String?)
}

public extension AppSessionSocket {
    func close() {
        close(reason: nil)
    }
}

public protocol MacPresenceSocket: Sendable {
    func sendPresence(
        status: Agentaccess_V1_MacPresenceStatus,
        shownRequestIDs: [String]
    ) async throws
    func ping(timeout: Duration) async throws -> Int
    func receive() async throws -> MacSocketInboundEvent
    func close(reason: String?)
}

public extension MacPresenceSocket {
    func close() {
        close(reason: nil)
    }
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

    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView

    func approvePairing(
        lookupID: String,
        request: Agentaccess_V1_PairingApproveRequest
    ) async throws -> Agentaccess_V1_PairingApproveResponse

    func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse
    func requestHistory() async throws -> Agentaccess_V1_ListRequestsResponse

    func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord

    func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse

    func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord

    func denyRequest(
        id: String,
        denyReason: Agentaccess_V1_SealedEnvelope?
    ) async throws -> Agentaccess_V1_AuthRequestRecord

    func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus

    func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus

    func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus

    func putSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64,
        data: Data
    ) async throws

    func getSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64
    ) async throws -> Agentaccess_V1_WireFrame

    func connectMacPresenceSocket() async throws -> MacPresenceSocket

    func connectAppSession(
        requestID: String,
        attempt: UInt32
    ) async throws -> (socket: AppSessionSocket, hostNonce: Data)
}

public extension RelayClientProtocol {
    func requestHistory() async throws -> Agentaccess_V1_ListRequestsResponse {
        throw RelayClientError.serviceUnreachable("History is unavailable.")
    }

    var currentOrigin: String {
        URLUtilities.relayOrigin(for: baseURL)
    }

    func putSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64,
        data: Data
    ) async throws {
        throw RelayClientError.serviceUnreachable("session blob upload not configured")
    }

    func getSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64
    ) async throws -> Agentaccess_V1_WireFrame {
        throw RelayClientError.serviceUnreachable("session blob download not configured")
    }

    func connectMacPresenceSocket() async throws -> MacPresenceSocket {
        throw RelayClientError.serviceUnreachable("mac presence socket not configured")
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

    public static func validateWSBaseURL(_ url: URL) throws -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw RelayClientError.invalidRelayURL(url.absoluteString)
        }
        guard let scheme = components.scheme?.lowercased(), !scheme.isEmpty else {
            throw RelayClientError.invalidRelayURL("WebSocket URL scheme is required")
        }
        guard let host = components.host, !host.isEmpty else {
            throw RelayClientError.invalidRelayURL("WebSocket URL host is required")
        }
        switch scheme {
        case "wss":
            break
        case "ws":
            guard URLUtilities.isLoopbackHost(host) else {
                throw RelayClientError.insecureRelayURL("ws:// is only allowed for loopback hosts (127.0.0.1, ::1, localhost)")
            }
        default:
            throw RelayClientError.invalidRelayURL("unsupported WebSocket scheme \(scheme)")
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

    /// Resolves the serverless WebSocket endpoint for an HTTP relay base URL:
    /// - Optional `wsBaseURLOverride` (validated `wss://` or loopback `ws://`)
    /// - Loopback HTTP URLs share the same host:port with `ws://` (or `wss://`)
    /// - Production default `https://api.agent-access.dev` maps to `wss://ws.agent-access.dev`
    /// - Any other `https://` URL swaps scheme to `wss://`
    public static func webSocketURL(
        baseURL: URL,
        wsBaseURLOverride: URL? = nil,
        queryItems: [URLQueryItem] = []
    ) throws -> URL {
        let wsBase: URL
        if let override = wsBaseURLOverride {
            wsBase = try validateWSBaseURL(override)
        } else {
            let normalizedHTTP = try validateHTTPBaseURL(baseURL)
            guard var httpComponents = URLComponents(url: normalizedHTTP, resolvingAgainstBaseURL: false),
                  let scheme = httpComponents.scheme?.lowercased(),
                  let host = httpComponents.host else {
                throw RelayClientError.invalidRelayURL(baseURL.absoluteString)
            }
            if URLUtilities.isLoopbackHost(host) {
                httpComponents.scheme = scheme == "https" ? "wss" : "ws"
                guard let url = httpComponents.url else {
                    throw RelayClientError.invalidRelayURL(baseURL.absoluteString)
                }
                wsBase = url
            } else if host.lowercased() == "api.agent-access.dev" {
                wsBase = AgentAccessConstants.defaultWSURL
            } else {
                guard scheme == "https" else {
                    throw RelayClientError.insecureRelayURL("ws:// is only allowed for loopback hosts (127.0.0.1, ::1, localhost)")
                }
                httpComponents.scheme = "wss"
                guard let url = httpComponents.url else {
                    throw RelayClientError.invalidRelayURL(baseURL.absoluteString)
                }
                wsBase = url
            }
        }

        guard var components = URLComponents(url: wsBase, resolvingAgainstBaseURL: false) else {
            throw RelayClientError.invalidRelayURL(wsBase.absoluteString)
        }
        if components.path.isEmpty {
            components.path = "/"
        }
        if !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        guard let wsURL = components.url else {
            throw RelayClientError.invalidRelayURL(wsBase.absoluteString)
        }
        return wsURL
    }
}

public final class RedirectBlockingDelegate: NSObject, URLSessionTaskDelegate, URLSessionWebSocketDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var wsOpenContinuations: [Int: CheckedContinuation<Void, Error>] = [:]

    public override init() {
        super.init()
    }

    public func registerWebSocketHandshake(
        taskID: Int,
        continuation: CheckedContinuation<Void, Error>
    ) {
        lock.lock()
        wsOpenContinuations[taskID] = continuation
        lock.unlock()
    }

    private func takeWebSocketContinuation(taskID: Int) -> CheckedContinuation<Void, Error>? {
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
        continuation.resume(returning: ())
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

private func isGatewayJSONText(_ text: String) -> Bool {
    text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{")
}

private final class AtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    func set() {
        lock.withLock { value = true }
    }

    var isSet: Bool {
        lock.withLock { value }
    }
}

internal final class PongWaiterBox: @unchecked Sendable {
    struct Ticket: Sendable {
        let id: UInt64
    }

    private struct Entry {
        let id: UInt64
        var continuation: CheckedContinuation<Void, Error>?
        var resolved = false
        var error: Error?
    }

    private let lock = NSLock()
    private var nextID: UInt64 = 1
    private var entries: [Entry] = []
    private var closedError: Error?

    /// Registers a waiter before transmitting the outbound frame so an early
    /// `SocketPong` arriving before `wait(_:timeout:)` is buffered for this ticket.
    func register() throws -> Ticket {
        try lock.withLock {
            if let err = closedError {
                throw err
            }
            let id = nextID
            nextID &+= 1
            entries.append(Entry(id: id))
            return Ticket(id: id)
        }
    }

    /// Removes only the matching ticket (used when sending fails or the awaiting
    /// task is cancelled).
    func cancel(_ ticket: Ticket) {
        let cont: CheckedContinuation<Void, Error>? = lock.withLock {
            guard let idx = entries.firstIndex(where: { $0.id == ticket.id }) else { return nil }
            let entry = entries.remove(at: idx)
            return entry.continuation
        }
        cont?.resume(throwing: CancellationError())
    }

    func wait(_ ticket: Ticket, timeout: Duration) async throws {
        let timeoutTask = Task { [weak self] in
            do {
                try await Task.sleep(for: timeout)
            } catch {
                return
            }
            self?.fail(id: ticket.id, error: RelayClientError.networkError("WebSocket SocketPing timed out"))
        }
        defer { timeoutTask.cancel() }

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                enum Immediate {
                    case success
                    case failure(Error)
                    case pending
                }
                let immediate: Immediate = lock.withLock {
                    guard let idx = entries.firstIndex(where: { $0.id == ticket.id }) else {
                        if let err = closedError {
                            return .failure(err)
                        }
                        return .failure(CancellationError())
                    }
                    if entries[idx].resolved {
                        entries.remove(at: idx)
                        return .success
                    }
                    if let err = entries[idx].error {
                        entries.remove(at: idx)
                        return .failure(err)
                    }
                    if let err = closedError {
                        entries.remove(at: idx)
                        return .failure(err)
                    }
                    entries[idx].continuation = cont
                    return .pending
                }
                switch immediate {
                case .success:
                    cont.resume(returning: ())
                case .failure(let err):
                    cont.resume(throwing: err)
                case .pending:
                    break
                }
            }
        } onCancel: { [weak self] in
            self?.cancel(ticket)
        }
    }

    private func fail(id: UInt64, error: Error) {
        let cont: CheckedContinuation<Void, Error>? = lock.withLock {
            guard let idx = entries.firstIndex(where: { $0.id == id }) else { return nil }
            if entries[idx].resolved {
                return nil
            }
            if let c = entries[idx].continuation {
                entries.remove(at: idx)
                return c
            }
            entries[idx].error = error
            return nil
        }
        cont?.resume(throwing: error)
    }

    func resolveOne() {
        let cont: CheckedContinuation<Void, Error>? = lock.withLock {
            guard let idx = entries.firstIndex(where: { !$0.resolved && $0.error == nil }) else {
                return nil
            }
            if let c = entries[idx].continuation {
                entries.remove(at: idx)
                return c
            }
            entries[idx].resolved = true
            return nil
        }
        cont?.resume(returning: ())
    }

    func failAll(_ error: Error) {
        let pending: [CheckedContinuation<Void, Error>] = lock.withLock {
            closedError = error
            var conts: [CheckedContinuation<Void, Error>] = []
            for i in entries.indices {
                if let c = entries[i].continuation {
                    conts.append(c)
                } else if !entries[i].resolved && entries[i].error == nil {
                    entries[i].error = error
                }
            }
            entries.removeAll(where: { $0.continuation != nil })
            return conts
        }
        for waiter in pending {
            waiter.resume(throwing: error)
        }
    }
}

/// Active app live-session socket speaking Base64-encoded `RelaySocketFrame`
/// UTF-8 text messages over API Gateway WebSocket (with >20 KiB S3 blob upload
/// and 15s application-level `SocketPing` lease renewal).
public final class URLSessionAppSessionSocket: AppSessionSocket, @unchecked Sendable {
    public static let defaultKeepaliveInterval: Duration = .seconds(15)
    public static let defaultPingTimeout: Duration = .seconds(10)

    private let task: URLSessionWebSocketTask
    private let blobUploader: (@Sendable (Agentaccess_V1_WireFrame, Data) async throws -> Void)?
    private let pongBox = PongWaiterBox()
    private let stream: AsyncThrowingStream<AppSessionInboundEvent, Error>
    private let iteratorLock = NSLock()
    private var streamIterator: AsyncThrowingStream<AppSessionInboundEvent, Error>.AsyncIterator
    private let lifecycleLock = NSLock()
    private var readerTask: Task<Void, Never>?
    private var keepaliveTask: Task<Void, Never>?

    public init(
        task: URLSessionWebSocketTask,
        keepaliveInterval: Duration? = defaultKeepaliveInterval,
        pingTimeout: Duration = defaultPingTimeout,
        blobUploader: (@Sendable (Agentaccess_V1_WireFrame, Data) async throws -> Void)? = nil
    ) {
        self.task = task
        self.blobUploader = blobUploader
        var capturedContinuation: AsyncThrowingStream<AppSessionInboundEvent, Error>.Continuation!
        let stream = AsyncThrowingStream<AppSessionInboundEvent, Error> { continuation in
            capturedContinuation = continuation
        }
        self.stream = stream
        self.streamIterator = stream.makeAsyncIterator()

        let cont = capturedContinuation!
        self.readerTask = Task { [weak self] in
            await self?.runReadLoop(continuation: cont)
        }

        if let keepaliveInterval, keepaliveInterval > .zero {
            let timeout = pingTimeout > .zero ? pingTimeout : Self.defaultPingTimeout
            self.keepaliveTask = Task { [weak self] in
                await self?.runKeepaliveLoop(interval: keepaliveInterval, timeout: timeout)
            }
        }
    }

    deinit {
        stopBackgroundTasks()
    }

    public func send(_ frame: Agentaccess_V1_WireFrame) async throws {
        try validateWireFrame(frame)
        let rawWireFrame = try frame.serializedData()

        var socketFrame = Agentaccess_V1_RelaySocketFrame()
        if frame.terminalOutcome == .unspecified && rawWireFrame.count > ProtocolConstants.maxInlineWireFrameBytes {
            guard let blobUploader else {
                throw RelayClientError.invalidRequest("Frame exceeds inline 20 KiB cap and blob upload is unavailable.")
            }
            try await blobUploader(frame, rawWireFrame)
            var ref = Agentaccess_V1_WireFrameBlobRef()
            ref.requestID = frame.requestID
            ref.attempt = frame.attempt
            ref.direction = frame.direction
            ref.seq = frame.envelope.seq
            socketFrame.kind = .wireFrameBlobRef(ref)
        } else {
            socketFrame.kind = .wireFrame(frame)
        }

        let text = try encodeRelaySocketFrame(socketFrame)
        do {
            try await task.send(.string(text))
        } catch {
            let nsErr = error as NSError
            DiagnosticLog.warning("relay.ws", "ws_send_error", fields: [
                "domain": nsErr.domain,
                "code": "\(nsErr.code)",
            ])
            throw error
        }
    }

    public func receive() async throws -> AppSessionInboundEvent {
        // AppCoordinator owns the single sequential receive loop on this socket.
        var iter = iteratorLock.withLock { streamIterator }
        let next = try await iter.next()
        iteratorLock.withLock { streamIterator = iter }
        if let event = next {
            return event
        }
        throw RelayClientError.sessionClosed(closeCode: URLSessionWebSocketTask.CloseCode.normalClosure.rawValue, reason: nil)
    }

    public func close(reason: String?) {
        DiagnosticLog.info("relay.ws", "ws_client_close", fields: [
            "close_code": "1000",
        ])
        stopBackgroundTasks()
        pongBox.failAll(CancellationError())
        let reasonData = reason.map { Data($0.utf8) }
        task.cancel(with: .normalClosure, reason: reasonData)
    }

    private func stopBackgroundTasks() {
        let (reader, keepalive): (Task<Void, Never>?, Task<Void, Never>?) = lifecycleLock.withLock {
            let r = readerTask
            let k = keepaliveTask
            readerTask = nil
            keepaliveTask = nil
            return (r, k)
        }
        keepalive?.cancel()
        reader?.cancel()
    }

    private func runReadLoop(continuation: AsyncThrowingStream<AppSessionInboundEvent, Error>.Continuation) async {
        while !Task.isCancelled {
            let message: URLSessionWebSocketTask.Message
            do {
                message = try await task.receive()
            } catch {
                stopKeepaliveOnly()
                let mappedError: Error
                let code = task.closeCode
                if code != .invalid {
                    let reason = task.closeReason.flatMap { String(data: $0, encoding: .utf8) }
                    DiagnosticLog.info("relay.ws", "ws_receive_closed", fields: [
                        "close_code": "\(code.rawValue)",
                    ])
                    mappedError = RelayClientError.sessionClosed(closeCode: code.rawValue, reason: reason)
                } else {
                    let nsErr = error as NSError
                    DiagnosticLog.warning("relay.ws", "ws_receive_error", fields: [
                        "domain": nsErr.domain,
                        "code": "\(nsErr.code)",
                        "desc": error.localizedDescription,
                    ])
                    mappedError = RelayClientError.networkError(error.localizedDescription)
                }
                pongBox.failAll(mappedError)
                continuation.finish(throwing: mappedError)
                return
            }

            switch message {
            case .string(let text):
                if isGatewayJSONText(text) {
                    DiagnosticLog.warning("relay.ws", "ws_gateway_json_ignored")
                    continue
                }
                let frame: Agentaccess_V1_RelaySocketFrame
                do {
                    frame = try decodeRelaySocketFrame(text)
                } catch {
                    DiagnosticLog.warning("relay.ws", "ws_decode_error", fields: ["error": "\(error)"])
                    continue
                }
                switch frame.kind {
                case .socketPong:
                    pongBox.resolveOne()
                case .wireFrame(let wf):
                    continuation.yield(.wireFrame(wf))
                case .wireFrameBlobRef(let ref):
                    continuation.yield(.blobRef(ref))
                case .socketClosed(let closed):
                    continuation.yield(.socketClosed(reason: closed.reason, detail: closed.detail))
                    if closed.reason == .attemptAborted || closed.reason == .replaced {
                        stopKeepaliveOnly()
                        pongBox.failAll(RelayClientError.socketClosed(reason: closed.reason, detail: closed.detail))
                        continuation.finish()
                        return
                    }
                    // For .requestTerminal keep reading until peer closes or coordinator drains & closes.
                default:
                    break
                }
            case .data:
                DiagnosticLog.warning("relay.ws", "ws_unexpected_binary_ignored")
            @unknown default:
                break
            }
        }
        continuation.finish()
    }

    private func stopKeepaliveOnly() {
        let keepalive: Task<Void, Never>? = lifecycleLock.withLock {
            let k = keepaliveTask
            keepaliveTask = nil
            return k
        }
        keepalive?.cancel()
    }

    private func runKeepaliveLoop(interval: Duration, timeout: Duration) async {
        while !Task.isCancelled {
            do {
                try await Task.sleep(for: interval)
            } catch {
                return
            }
            guard !Task.isCancelled else { return }

            let pingStart = ContinuousClock.now
            var pingFrame = Agentaccess_V1_RelaySocketFrame()
            pingFrame.kind = .socketPing(Agentaccess_V1_SocketPing())
            do {
                let text = try encodeRelaySocketFrame(pingFrame)
                let ticket = try pongBox.register()
                do {
                    try await task.send(.string(text))
                } catch {
                    pongBox.cancel(ticket)
                    throw error
                }
                try await pongBox.wait(ticket, timeout: timeout)
                let elapsed = pingStart.duration(to: .now)
                let rttMs = max(0, Int((Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15).rounded()))
                DiagnosticLog.info("relay.ws", "ws_ping_ok", fields: [
                    "rtt_ms": "\(rttMs)",
                ])
            } catch is CancellationError {
                return
            } catch {
                DiagnosticLog.warning("relay.ws", "ws_keepalive_failed", fields: [
                    "error": error.localizedDescription,
                ])
                task.cancel(with: .goingAway, reason: Data("keepalive ping failed".utf8))
                return
            }
        }
    }
}

/// Parked macOS presence & wake-poke WebSocket (`?role=mac`).
public final class URLSessionMacPresenceSocket: MacPresenceSocket, @unchecked Sendable {
    private let task: URLSessionWebSocketTask
    private let pongBox = PongWaiterBox()
    private let stream: AsyncThrowingStream<MacSocketInboundEvent, Error>
    private let iteratorLock = NSLock()
    private var streamIterator: AsyncThrowingStream<MacSocketInboundEvent, Error>.AsyncIterator
    private let lifecycleLock = NSLock()
    private var readerTask: Task<Void, Never>?

    public init(task: URLSessionWebSocketTask) {
        self.task = task
        var capturedContinuation: AsyncThrowingStream<MacSocketInboundEvent, Error>.Continuation!
        let stream = AsyncThrowingStream<MacSocketInboundEvent, Error> { continuation in
            capturedContinuation = continuation
        }
        self.stream = stream
        self.streamIterator = stream.makeAsyncIterator()

        let cont = capturedContinuation!
        self.readerTask = Task { [weak self] in
            await self?.runReadLoop(continuation: cont)
        }
    }

    deinit {
        stopReader()
    }

    public func sendPresence(
        status: Agentaccess_V1_MacPresenceStatus,
        shownRequestIDs: [String]
    ) async throws {
        var update = Agentaccess_V1_MacPresenceUpdate()
        update.status = status
        update.shownRequestIds = shownRequestIDs
        try validateMacPresenceUpdate(update)

        var frame = Agentaccess_V1_RelaySocketFrame()
        frame.kind = .macPresenceUpdate(update)
        let text = try encodeRelaySocketFrame(frame)
        let ticket = try pongBox.register()
        do {
            try await task.send(.string(text))
        } catch {
            pongBox.cancel(ticket)
            throw error
        }
        try await pongBox.wait(ticket, timeout: .seconds(10))
    }

    public func ping(timeout: Duration = .seconds(15)) async throws -> Int {
        let pingStart = ContinuousClock.now
        var frame = Agentaccess_V1_RelaySocketFrame()
        frame.kind = .socketPing(Agentaccess_V1_SocketPing())
        let text = try encodeRelaySocketFrame(frame)
        let ticket = try pongBox.register()
        do {
            try await task.send(.string(text))
        } catch {
            pongBox.cancel(ticket)
            throw error
        }
        try await pongBox.wait(ticket, timeout: timeout)
        let elapsed = pingStart.duration(to: .now)
        let rttMs = max(0, Int((Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15).rounded()))
        DiagnosticLog.info("relay.ws", "ws_ping_ok", fields: [
            "role": "mac",
            "rtt_ms": "\(rttMs)",
        ])
        return rttMs
    }

    public func receive() async throws -> MacSocketInboundEvent {
        var iter = iteratorLock.withLock { streamIterator }
        let next = try await iter.next()
        iteratorLock.withLock { streamIterator = iter }
        if let event = next {
            return event
        }
        throw RelayClientError.sessionClosed(closeCode: URLSessionWebSocketTask.CloseCode.normalClosure.rawValue, reason: nil)
    }

    public func close(reason: String?) {
        stopReader()
        pongBox.failAll(CancellationError())
        let reasonData = reason.map { Data($0.utf8) }
        task.cancel(with: .normalClosure, reason: reasonData)
    }

    private func stopReader() {
        let r: Task<Void, Never>? = lifecycleLock.withLock {
            let current = readerTask
            readerTask = nil
            return current
        }
        r?.cancel()
    }

    private func runReadLoop(continuation: AsyncThrowingStream<MacSocketInboundEvent, Error>.Continuation) async {
        while !Task.isCancelled {
            let message: URLSessionWebSocketTask.Message
            do {
                message = try await task.receive()
            } catch {
                let code = task.closeCode
                let mapped: Error
                if code != .invalid {
                    let reason = task.closeReason.flatMap { String(data: $0, encoding: .utf8) }
                    mapped = RelayClientError.sessionClosed(closeCode: code.rawValue, reason: reason)
                } else {
                    mapped = RelayClientError.networkError(error.localizedDescription)
                }
                pongBox.failAll(mapped)
                continuation.finish(throwing: mapped)
                return
            }

            switch message {
            case .string(let text):
                if isGatewayJSONText(text) {
                    DiagnosticLog.warning("relay.ws", "ws_gateway_json_ignored", fields: ["role": "mac"])
                    continue
                }
                guard let frame = try? decodeRelaySocketFrame(text) else {
                    DiagnosticLog.warning("relay.ws", "ws_decode_error", fields: ["role": "mac"])
                    continue
                }
                switch frame.kind {
                case .socketPong:
                    pongBox.resolveOne()
                case .requestsChanged:
                    continuation.yield(.requestsChanged)
                case .socketClosed(let closed):
                    continuation.yield(.socketClosed(reason: closed.reason, detail: closed.detail))
                    pongBox.failAll(RelayClientError.socketClosed(reason: closed.reason, detail: closed.detail))
                    continuation.finish()
                    return
                default:
                    break
                }
            case .data:
                DiagnosticLog.warning("relay.ws", "ws_unexpected_binary_ignored", fields: ["role": "mac"])
            @unknown default:
                break
            }
        }
        continuation.finish()
    }
}

public final class URLSessionRelayClient: RelayClientProtocol, @unchecked Sendable {
    public static let defaultJoinTimeout: Duration = .seconds(10)

    private let stateLock = NSLock()
    private var _baseURL: URL
    private var _wsBaseURLOverride: URL?
    private var _deviceToken: String?

    private let session: URLSession
    private let delegate: RedirectBlockingDelegate
    private let wsKeepaliveInterval: Duration?
    private let wsPingTimeout: Duration
    private let wsJoinTimeout: Duration

    public var baseURL: URL {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _baseURL
    }

    public var currentOrigin: String {
        URLUtilities.relayOrigin(for: connectionSnapshot().baseURL)
    }

    func connectionSnapshot() -> (baseURL: URL, wsBaseURLOverride: URL?, deviceToken: String?) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (_baseURL, _wsBaseURLOverride, _deviceToken)
    }

    public init(
        baseURL: URL = AgentAccessConstants.defaultRelayURL,
        wsBaseURLOverride: URL? = nil,
        deviceToken: String? = nil,
        sessionConfiguration: URLSessionConfiguration = .ephemeral,
        keepaliveInterval: Duration? = URLSessionAppSessionSocket.defaultKeepaliveInterval,
        pingTimeout: Duration = URLSessionAppSessionSocket.defaultPingTimeout,
        joinTimeout: Duration = defaultJoinTimeout
    ) throws {
        self._baseURL = try RelayURLValidator.validateHTTPBaseURL(baseURL)
        if let wsBaseURLOverride {
            self._wsBaseURLOverride = try RelayURLValidator.validateWSBaseURL(wsBaseURLOverride)
        } else {
            self._wsBaseURLOverride = nil
        }
        self._deviceToken = deviceToken
        self.wsKeepaliveInterval = keepaliveInterval
        self.wsPingTimeout = pingTimeout
        self.wsJoinTimeout = joinTimeout > .zero ? joinTimeout : Self.defaultJoinTimeout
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
            _wsBaseURLOverride = nil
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

    // MARK: - Devices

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

    public func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse {
        try await performProto(
            method: "GET",
            path: "/v1/requests",
            requiresAuth: true,
            responseType: Agentaccess_V1_ListRequestsResponse.self,
            validate: validateListRequestsResponse
        )
    }

    public func requestHistory() async throws -> Agentaccess_V1_ListRequestsResponse {
        try await performProto(
            method: "GET",
            path: "/v1/requests/history",
            requiresAuth: true,
            responseType: Agentaccess_V1_ListRequestsResponse.self,
            validate: validateListRequestsResponse
        )
    }

    public func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord {
        let escapedID = try escapePathComponent(id)
        return try await performProto(
            method: "GET",
            path: "/v1/requests/\(escapedID)",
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

    // MARK: - S3 E2EE Session Blobs

    public func putSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64,
        data: Data
    ) async throws {
        guard !data.isEmpty, data.count <= ProtocolConstants.maxBlobBytes else {
            throw RelayClientError.invalidRequest("Session blob exceeds \(ProtocolConstants.maxBlobBytes) byte limit.")
        }
        let escapedID = try escapePathComponent(requestID)
        let dirStr = try formatFrameDirection(direction)
        _ = try await sendRawRequest(
            method: "PUT",
            path: "/v1/sessions/\(escapedID)/blobs/\(attempt)/\(dirStr)/\(seq)",
            requiresAuth: true,
            bodyData: data,
            timeoutSeconds: 15
        )
    }

    public func getSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64
    ) async throws -> Agentaccess_V1_WireFrame {
        let escapedID = try escapePathComponent(requestID)
        let dirStr = try formatFrameDirection(direction)
        let result = try await sendRawRequest(
            method: "GET",
            path: "/v1/sessions/\(escapedID)/blobs/\(attempt)/\(dirStr)/\(seq)",
            requiresAuth: true,
            bodyData: nil,
            timeoutSeconds: 15
        )
        guard result.body.count <= ProtocolConstants.maxBlobBytes else {
            throw RelayClientError.invalidResponse("Session blob exceeds maximum size.")
        }
        let wf: Agentaccess_V1_WireFrame
        do {
            wf = try StrictProtobuf.decode(
                Agentaccess_V1_WireFrame.self,
                from: result.body,
                validate: validateWireFrame
            )
        } catch {
            throw RelayClientError.protobufDecodeError("\(error)")
        }
        guard wf.requestID == requestID,
              wf.attempt == attempt,
              wf.direction == direction,
              wf.envelope.seq == seq,
              wf.terminalOutcome == .unspecified else {
            throw SessionReorderError.blobMetadataMismatch
        }
        return wf
    }

    // MARK: - WebSockets (Parked Mac & Live Session)

    public func connectMacPresenceSocket() async throws -> MacPresenceSocket {
        let wsTask = try await openWebSocketTask(queryItems: [
            URLQueryItem(name: "role", value: "mac"),
        ])
        return URLSessionMacPresenceSocket(task: wsTask)
    }

    public func connectAppSession(
        requestID: String,
        attempt: UInt32
    ) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        guard isValidRequestID(requestID) else {
            throw RelayClientError.invalidRequest("invalid request_id")
        }
        let startedAt = Date()
        DiagnosticLog.info("relay.ws", "ws_connect_start", fields: [
            "attempt": "\(attempt)",
        ])

        let wsTask = try await openWebSocketTask(queryItems: [
            URLQueryItem(name: "role", value: "app"),
            URLQueryItem(name: "request_id", value: requestID),
            URLQueryItem(name: "attempt", value: String(attempt)),
        ])

        // Two-phase serverless registration: send AppSessionJoin and await AppSessionJoined(host_nonce).
        var joinFrame = Agentaccess_V1_RelaySocketFrame()
        joinFrame.kind = .appSessionJoin(Agentaccess_V1_AppSessionJoin())
        let joinText = try encodeRelaySocketFrame(joinFrame)
        do {
            try await wsTask.send(.string(joinText))
        } catch {
            wsTask.cancel(with: .goingAway, reason: nil)
            throw RelayClientError.networkError(error.localizedDescription)
        }

        let hostNonce: Data
        do {
            hostNonce = try await awaitAppSessionJoined(task: wsTask, timeout: wsJoinTimeout)
        } catch {
            wsTask.cancel(with: .normalClosure, reason: nil)
            throw error
        }

        let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
        DiagnosticLog.info("relay.ws", "ws_connect_ok", fields: [
            "attempt": "\(attempt)",
            "duration_ms": "\(durationMs)",
        ])
        let socket = URLSessionAppSessionSocket(
            task: wsTask,
            keepaliveInterval: wsKeepaliveInterval,
            pingTimeout: wsPingTimeout,
            blobUploader: { [weak self] wf, rawData in
                guard let self else {
                    throw RelayClientError.serviceUnreachable("relay client deallocated")
                }
                try await self.putSessionBlob(
                    requestID: wf.requestID,
                    attempt: wf.attempt,
                    direction: wf.direction,
                    seq: wf.envelope.seq,
                    data: rawData
                )
            }
        )
        return (socket, hostNonce)
    }

    private func openWebSocketTask(queryItems: [URLQueryItem]) async throws -> URLSessionWebSocketTask {
        let snapshot = connectionSnapshot()
        guard let token = snapshot.deviceToken, !token.isEmpty else {
            throw RelayClientError.missingDeviceToken
        }
        let wsURL = try RelayURLValidator.webSocketURL(
            baseURL: snapshot.baseURL,
            wsBaseURLOverride: snapshot.wsBaseURLOverride,
            queryItems: queryItems
        )

        var request = URLRequest(url: wsURL)
        request.timeoutInterval = 15
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("1", forHTTPHeaderField: "X-Agent-Access-Sealed-Requests")
        request.setValue(ProtocolConstants.contentTypeProtobuf, forHTTPHeaderField: "Accept")

        let wsTask = session.webSocketTask(with: request)
        wsTask.maximumMessageSize = ProtocolConstants.maxWebSocketFrameBytes

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.registerWebSocketHandshake(taskID: wsTask.taskIdentifier, continuation: continuation)
                wsTask.resume()
            }
        } onCancel: {
            wsTask.cancel(with: .goingAway, reason: nil)
        }
        return wsTask
    }

    private func awaitAppSessionJoined(
        task: URLSessionWebSocketTask,
        timeout: Duration
    ) async throws -> Data {
        let timedOut = AtomicFlag()
        let timeoutTask = Task {
            do {
                try await Task.sleep(for: timeout)
            } catch {
                return
            }
            timedOut.set()
            task.cancel(with: .goingAway, reason: Data("handshake timeout".utf8))
        }
        defer { timeoutTask.cancel() }

        return try await withTaskCancellationHandler {
            while !Task.isCancelled {
                let message: URLSessionWebSocketTask.Message
                do {
                    message = try await task.receive()
                } catch {
                    if timedOut.isSet {
                        throw RelayClientError.handshakeTimeout
                    }
                    if Task.isCancelled {
                        throw CancellationError()
                    }
                    let code = task.closeCode
                    if code != .invalid {
                        let reason = task.closeReason.flatMap { String(data: $0, encoding: .utf8) }
                        throw RelayClientError.sessionClosed(closeCode: code.rawValue, reason: reason)
                    }
                    throw RelayClientError.networkError(error.localizedDescription)
                }
                guard case .string(let text) = message else {
                    continue
                }
                if isGatewayJSONText(text) {
                    DiagnosticLog.warning("relay.ws", "ws_gateway_json_ignored")
                    continue
                }
                let frame: Agentaccess_V1_RelaySocketFrame
                do {
                    frame = try decodeRelaySocketFrame(text)
                } catch {
                    throw RelayClientError.protobufDecodeError("\(error)")
                }
                switch frame.kind {
                case .appSessionJoined(let joined):
                    guard joined.hostNonce.count == ProtocolConstants.sessionNonceSize else {
                        throw RelayClientError.invalidHostNonce
                    }
                    return joined.hostNonce
                case .socketClosed(let closed):
                    if closed.reason == .attemptAborted && closed.detail.lowercased().contains("offline") {
                        throw RelayClientError.serviceUnreachable(closed.detail)
                    }
                    if closed.reason == .requestTerminal {
                        throw RelayClientError.expired(closed.detail)
                    }
                    throw RelayClientError.socketClosed(reason: closed.reason, detail: closed.detail)
                default:
                    continue
                }
            }
            if timedOut.isSet {
                throw RelayClientError.handshakeTimeout
            }
            throw CancellationError()
        } onCancel: {
            timeoutTask.cancel()
            task.cancel(with: .goingAway, reason: Data("handshake cancelled".utf8))
        }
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
        allowedErrorStatuses: Set<Int> = [],
        timeoutSeconds: TimeInterval = 25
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
