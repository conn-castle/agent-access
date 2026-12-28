import AgentAccessProtocol
import Foundation
import Network

public final class LoopbackForwarder: @unchecked Sendable {
    public let target: LoopbackTarget
    public let context: LoopbackForwardContext
    public var requestID: String { context.requestID }
    public var attempt: UInt32 { context.attempt }
    public var sessionInstanceID: UUID { context.sessionInstanceID }

    /// Stopped listeners whose sockets are still closing. Ports are shared by the whole process, so every
    /// bind waits for these, whichever forwarder owned them.
    private static let closingListeners = DispatchGroup()

    private let readTimeout: Duration
    private let queue = DispatchQueue(label: "dev.agentaccess.loopback-forwarder")

    private let lock = NSLock()
    private var listeners: [NWListener] = []
    private var activeConnections: [ObjectIdentifier: NWConnection] = [:]
    private var connectionTimeouts: [ObjectIdentifier: Task<Void, Never>] = [:]
    private var completedConnections: Set<ObjectIdentifier> = []
    private var isStarted = false
    private var isStopped = false
    private var needsRebindOnForeground = false
    private var generation: UInt64 = 0

    public init(
        target: LoopbackTarget,
        context: LoopbackForwardContext,
        readTimeout: Duration = LoopbackHTTPCodec.defaultReadTimeout
    ) {
        self.target = target
        self.context = context
        self.readTimeout = readTimeout
    }

    deinit {
        stop()
    }

    public static func extractTarget(from capturedURL: URL) -> LoopbackTarget? {
        guard let redirectURL = URLUtilities.extractLoopbackRedirectURI(from: capturedURL),
              let components = URLComponents(url: redirectURL, resolvingAgainstBaseURL: false) else {
            return nil
        }

        let resolvedPort: UInt16
        if let port = components.port {
            guard (1...65535).contains(port) else {
                return nil
            }
            resolvedPort = UInt16(port)
        } else {
            resolvedPort = 80
        }

        let host = (components.host ?? "127.0.0.1")
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        guard URLUtilities.isLoopbackHost(host) else {
            return nil
        }

        // Preserve exact percent-encoded path (empty -> "/") for literal comparison against origin-form request paths.
        let path = LoopbackTarget.normalizePath(components.percentEncodedPath)
        return LoopbackTarget(port: resolvedPort, expectedPath: path, host: host)
    }

    public static func resolveTargets(
        for capturedURL: URL,
        discoveredTargets: [LoopbackTarget]
    ) -> [LoopbackTarget] {
        if let explicit = extractTarget(from: capturedURL) {
            return [explicit]
        }
        guard let scheme = capturedURL.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = capturedURL.host,
              !host.isEmpty,
              !URLUtilities.isDirectLoopbackURL(capturedURL),
              !URLUtilities.hasRedirectURIQueryParameter(capturedURL) else {
            return []
        }
        var seen: Set<LoopbackTarget> = []
        var out: [LoopbackTarget] = []
        for target in discoveredTargets where target.port > 0 && URLUtilities.isLoopbackHost(target.host) {
            if seen.insert(target).inserted {
                out.append(target)
            }
        }
        return out
    }

    public static func buildDirectLoopbackRequest(from url: URL) -> Agentaccess_V1_LoopbackHTTPRequest? {
        guard URLUtilities.isDirectLoopbackURL(url),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let port = components.port,
              (1...65535).contains(port) else {
            return nil
        }
        var pathAndQuery = LoopbackTarget.normalizePath(components.percentEncodedPath)
        if let query = components.percentEncodedQuery, !query.isEmpty {
            pathAndQuery += "?\(query)"
        }
        let rawHost = (components.host ?? "127.0.0.1")
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        let hostHeader = rawHost == "::1" ? "[::1]:\(port)" : "\(rawHost):\(port)"

        var req = Agentaccess_V1_LoopbackHTTPRequest()
        req.correlationID = UUID().uuidString.lowercased()
        req.port = UInt32(port)
        req.method = "GET"
        req.pathAndQuery = pathAndQuery
        req.hostHeader = hostHeader
        return req
    }

    public var isListening: Bool {
        lock.withLock {
            guard isStarted, !listeners.isEmpty else { return false }
            return listeners.allSatisfy {
                if case .ready = $0.state {
                    return true
                }
                return false
            }
        }
    }

    public func start() async throws {
        guard target.port > 0 else {
            throw LoopbackForwarderError.invalidPort(target.port)
        }
        DiagnosticLog.info("loopback", "loopback_start", fields: [
            "port": "\(target.port)",
            "host_kind": Self.hostKind(target.host),
        ])
        try await startListeners()
    }

    /// Final: a `start()` or rebind already under way fails instead of reviving the listener.
    public func stop() {
        lock.withLock { isStopped = true }
        let closed = closeActiveResources()
        if closed.listeners > 0 || closed.connections > 0 {
            DiagnosticLog.info("loopback", "loopback_stop", fields: [
                "port": "\(target.port)",
                "listeners": "\(closed.listeners)",
                "connections": "\(closed.connections)",
            ])
        }
    }

    public func stopAndWait() async {
        stop()
        await Self.waitForClosingListeners()
    }

    @discardableResult
    private func closeActiveResources() -> (generation: UInt64, listeners: Int, connections: Int) {
        let (newGeneration, oldListeners, oldConnections, oldTimeouts) = lock.withLock {
            isStarted = false
            needsRebindOnForeground = false
            generation &+= 1
            defer {
                activeConnections.removeAll()
                connectionTimeouts.removeAll()
                completedConnections.removeAll()
            }
            return (
                generation, takeListenersToClose(),
                Array(activeConnections.values), Array(connectionTimeouts.values)
            )
        }
        for timeout in oldTimeouts {
            timeout.cancel()
        }
        for listener in oldListeners {
            close(listener)
        }
        for connection in oldConnections {
            connection.cancel()
        }
        return (newGeneration, oldListeners.count, oldConnections.count)
    }

    /// Call with `lock` held, then `close` each result. Counting them as closing before the lock is released
    /// means a concurrent `stop()` that finds no listeners still leaves the next bind waiting for them.
    private func takeListenersToClose() -> [NWListener] {
        for _ in listeners {
            Self.closingListeners.enter()
        }
        defer { listeners.removeAll() }
        return listeners
    }

    /// Cancels a listener from `takeListenersToClose` and reports when its port is free. Its existing state
    /// handler still runs so that a `start()` waiting on the listener fails instead of hanging.
    private func close(_ listener: NWListener) {
        queue.async {
            switch listener.state {
            case .cancelled, .failed:
                listener.stateUpdateHandler = nil
                listener.cancel()
                Self.closingListeners.leave()
            default:
                let gate = OnceContinuationGate()
                let startHandler = listener.stateUpdateHandler
                listener.newConnectionHandler = nil
                listener.stateUpdateHandler = { state in
                    startHandler?(state)
                    switch state {
                    case .cancelled, .failed:
                        if gate.claim() {
                            listener.stateUpdateHandler = nil
                            Self.closingListeners.leave()
                        }
                    default:
                        break
                    }
                }
                listener.cancel()
            }
        }
    }

    private static func waitForClosingListeners() async {
        await withCheckedContinuation { continuation in
            closingListeners.notify(queue: .global()) { continuation.resume() }
        }
    }

    public func markBackgrounded() {
        let marked = lock.withLock { () -> Bool in
            if isStarted {
                needsRebindOnForeground = true
                return true
            }
            return false
        }
        if marked {
            DiagnosticLog.info("loopback", "loopback_mark_backgrounded", fields: [
                "port": "\(target.port)",
            ])
        }
    }

    public func rebindIfNeeded() async throws {
        let shouldRebind = lock.withLock { () -> Bool in
            guard isStarted else { return false }
            if needsRebindOnForeground {
                return true
            }
            if listeners.isEmpty {
                return true
            }
            return listeners.contains { listener in
                if case .ready = listener.state {
                    return false
                }
                return true
            }
        }

        guard shouldRebind else { return }
        DiagnosticLog.info("loopback", "loopback_rebind_start", fields: [
            "port": "\(target.port)",
        ])
        do {
            try await startListeners(preserveRetryOnFailure: true)
            DiagnosticLog.info("loopback", "loopback_rebind_ok", fields: [
                "port": "\(target.port)",
            ])
        } catch {
            DiagnosticLog.warning("loopback", "loopback_rebind_error", fields: [
                "port": "\(target.port)",
                "error": error.localizedDescription,
            ])
            throw error
        }
    }

    public func handleParsedRequest(_ parsed: ParsedLoopbackHTTPRequest) async -> Data {
        // Exact literal comparison against percent-encoded expectedPath when set (nil = any origin-form path for discovered listeners).
        if parsed.path == "/favicon.ico" && target.expectedPath != "/favicon.ico" {
            return LoopbackHTTPCodec.localFaviconResponse()
        }
        if let expectedPath = target.expectedPath, parsed.path != expectedPath {
            DiagnosticLog.info("loopback", "loopback_path_mismatch", fields: [
                "port": "\(target.port)",
            ])
            return LoopbackHTTPCodec.localNotFoundResponse()
        }

        var req = Agentaccess_V1_LoopbackHTTPRequest()
        req.correlationID = UUID().uuidString.lowercased()
        req.port = UInt32(target.port)
        req.method = parsed.method
        req.pathAndQuery = parsed.pathAndQuery
        req.hostHeader = parsed.hostHeader ?? target.defaultHostHeader
        req.headers = parsed.headers
        req.body = parsed.body

        let startedAt = Date()
        do {
            let response = try await context.forwardRequest(req)
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            DiagnosticLog.info("loopback", "loopback_conn_forward_done", fields: [
                "port": "\(target.port)",
                "status": "\(response.statusCode)",
                "duration_ms": "\(durationMs)",
                "has_error": response.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "false" : "true",
            ])
            return LoopbackHTTPCodec.serializeResponse(response)
        } catch {
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            DiagnosticLog.warning("loopback", "loopback_conn_forward_error", fields: [
                "port": "\(target.port)",
                "duration_ms": "\(durationMs)",
                "error": error.localizedDescription,
            ])
            var errorResponse = Agentaccess_V1_LoopbackHTTPResponse()
            errorResponse.correlationID = req.correlationID
            errorResponse.errorMessage = error.localizedDescription
            return LoopbackHTTPCodec.serializeResponse(errorResponse)
        }
    }

    private static func hostKind(_ host: String) -> String {
        let normalized = host
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        switch normalized {
        case "127.0.0.1": return "ipv4"
        case "::1": return "ipv6"
        case "localhost": return "localhost"
        default: return "other"
        }
    }

    // MARK: - NWListener Management

    static func requiredEndpoints(for host: String) throws -> [NWEndpoint.Host] {
        let normalized = host
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        switch normalized {
        case "127.0.0.1":
            return [.ipv4(.loopback)]
        case "::1":
            return [.ipv6(.loopback)]
        case "localhost":
            return [.ipv4(.loopback), .ipv6(.loopback)]
        default:
            throw LoopbackForwarderError.bindFailed("unsupported loopback host \(host)")
        }
    }

    private func startListeners(preserveRetryOnFailure: Bool = false) async throws {
        let activeGeneration = closeActiveResources().generation
        await Self.waitForClosingListeners()

        guard let nwPort = NWEndpoint.Port(rawValue: target.port) else {
            throw LoopbackForwarderError.invalidPort(target.port)
        }

        let endpoints = try Self.requiredEndpoints(for: target.host)

        do {
            for host in endpoints {
                try Task.checkCancellation()
                try await startListener(host: host, port: nwPort, expectedGeneration: activeGeneration)
            }
        } catch {
            // Cancel any partial binds immediately before surfacing the failure; a concurrent stop() already did.
            let partialListeners = lock.withLock { () -> [NWListener] in
                guard generation == activeGeneration else { return [] }
                isStarted = preserveRetryOnFailure && !isStopped
                needsRebindOnForeground = isStarted
                return takeListenersToClose()
            }
            for listener in partialListeners {
                close(listener)
            }
            if error is CancellationError {
                throw error
            }
            if let forwarderError = error as? LoopbackForwarderError {
                throw forwarderError
            }
            throw LoopbackForwarderError.bindFailed(error.localizedDescription)
        }

        let committed = lock.withLock { () -> Bool in
            guard generation == activeGeneration else {
                return false
            }
            isStarted = true
            needsRebindOnForeground = false
            return true
        }
        guard committed else {
            throw LoopbackForwarderError.bindFailed("listener cancelled before activation")
        }
        DiagnosticLog.info("loopback", "loopback_ready", fields: [
            "port": "\(target.port)",
            "listeners": "\(endpoints.count)",
        ])
    }

    private func startListener(
        host: NWEndpoint.Host,
        port: NWEndpoint.Port,
        expectedGeneration: UInt64
    ) async throws {
        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true
        parameters.requiredLocalEndpoint = NWEndpoint.hostPort(host: host, port: port)

        let listener = try NWListener(using: parameters)
        listener.newConnectionHandler = { [weak self] connection in
            self?.acceptConnection(connection, expectedGeneration: expectedGeneration)
        }

        let portValue = target.port
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                let gate = OnceContinuationGate()

                listener.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .ready:
                        if gate.claim() {
                            continuation.resume()
                        }
                    case .failed(let error):
                        if gate.claim() {
                            DiagnosticLog.warning("loopback", "loopback_bind_error", fields: [
                                "port": "\(portValue)",
                                "error": error.localizedDescription,
                            ])
                            listener.cancel()
                            continuation.resume(throwing: LoopbackForwarderError.bindFailed("\(host): \(error.localizedDescription)"))
                        } else if let self {
                            // Post-ready listener failure (e.g., iOS reclaimed listening socket while backgrounded).
                            let shouldMark = self.lock.withLock { () -> Bool in
                                guard self.isStarted, self.generation == expectedGeneration else { return false }
                                self.needsRebindOnForeground = true
                                return true
                            }
                            if shouldMark {
                                DiagnosticLog.warning("loopback", "loopback_listener_state", fields: [
                                    "port": "\(portValue)",
                                    "state": "failed",
                                    "error": error.localizedDescription,
                                ])
                            }
                        }
                    case .waiting(let error):
                        if let self {
                            let isCurrent = self.lock.withLock { self.isStarted && self.generation == expectedGeneration }
                            if isCurrent {
                                self.lock.withLock { self.needsRebindOnForeground = true }
                                DiagnosticLog.warning("loopback", "loopback_listener_state", fields: [
                                    "port": "\(portValue)",
                                    "state": "waiting",
                                    "error": error.localizedDescription,
                                ])
                            }
                        }
                    case .cancelled:
                        if gate.claim() {
                            continuation.resume(throwing: LoopbackForwarderError.bindFailed("\(host): listener cancelled"))
                        }
                    default:
                        break
                    }
                }

                // Register before the port is bound so that stop() also closes a listener still starting.
                let isCurrent = lock.withLock { () -> Bool in
                    guard !isStopped, generation == expectedGeneration else { return false }
                    listeners.append(listener)
                    listener.start(queue: queue)
                    return true
                }
                if !isCurrent, gate.claim() {
                    listener.stateUpdateHandler = nil
                    continuation.resume(throwing: LoopbackForwarderError.bindFailed("listener cancelled before activation"))
                }
            }
        } onCancel: {
            listener.cancel()
        }
    }

    private func acceptConnection(_ connection: NWConnection, expectedGeneration: UInt64) {
        let id = ObjectIdentifier(connection)
        let accepted = lock.withLock { () -> Bool in
            guard isStarted, generation == expectedGeneration else {
                return false
            }
            activeConnections[id] = connection
            return true
        }
        guard accepted else {
            connection.cancel()
            return
        }
        DiagnosticLog.info("loopback", "loopback_conn_accept", fields: [
            "port": "\(target.port)",
        ])

        let timeoutDuration = self.readTimeout
        let timeoutTask = Task { [weak self] in
            if timeoutDuration > .zero {
                try? await Task.sleep(for: timeoutDuration)
            }
            guard !Task.isCancelled, let self else { return }
            guard self.markConnectionReadTimedOut(id: id) else { return }
            DiagnosticLog.warning("loopback", "loopback_conn_timeout", fields: [
                "port": "\(self.target.port)",
            ])
            self.sendAndClose(connection: connection, data: LoopbackHTTPCodec.localRequestTimeoutResponse())
        }

        lock.withLock {
            if activeConnections[id] != nil && !completedConnections.contains(id) {
                connectionTimeouts[id] = timeoutTask
            } else {
                timeoutTask.cancel()
            }
        }

        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                self?.removeConnection(id)
            default:
                break
            }
        }

        connection.start(queue: queue)
        receiveLoop(connection: connection, id: id, buffer: Data())
    }

    private func markConnectionReadTimedOut(id: ObjectIdentifier) -> Bool {
        lock.withLock {
            guard activeConnections[id] != nil, !completedConnections.contains(id) else {
                return false
            }
            completedConnections.insert(id)
            connectionTimeouts.removeValue(forKey: id)
            return true
        }
    }

    private func finishConnectionRead(id: ObjectIdentifier) -> Bool {
        let (didFinish, timeoutTask): (Bool, Task<Void, Never>?) = lock.withLock {
            guard activeConnections[id] != nil, !completedConnections.contains(id) else {
                return (false, nil)
            }
            completedConnections.insert(id)
            return (true, connectionTimeouts.removeValue(forKey: id))
        }
        timeoutTask?.cancel()
        return didFinish
    }

    private func removeConnection(_ id: ObjectIdentifier) {
        let timeoutTask: Task<Void, Never>? = lock.withLock {
            activeConnections.removeValue(forKey: id)
            completedConnections.remove(id)
            return connectionTimeouts.removeValue(forKey: id)
        }
        timeoutTask?.cancel()
    }

    private func receiveLoop(connection: NWConnection, id: ObjectIdentifier, buffer: Data) {
        let shouldContinue = lock.withLock {
            activeConnections[id] != nil && !completedConnections.contains(id)
        }
        guard shouldContinue else { return }

        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else {
                connection.cancel()
                return
            }

            let stillReading = self.lock.withLock {
                self.activeConnections[id] != nil && !self.completedConnections.contains(id)
            }
            guard stillReading else { return }

            var accumulated = buffer
            if let data, !data.isEmpty {
                accumulated.append(data)
            }

            do {
                switch try LoopbackHTTPCodec.parseRequest(accumulated) {
                case .incomplete:
                    if isComplete || error != nil {
                        if self.finishConnectionRead(id: id) {
                            self.sendAndClose(connection: connection, data: LoopbackHTTPCodec.localBadRequestResponse())
                        }
                    } else {
                        self.receiveLoop(connection: connection, id: id, buffer: accumulated)
                    }
                case .complete(let parsed):
                    guard self.finishConnectionRead(id: id) else { return }
                    Task {
                        let responseData = await self.handleParsedRequest(parsed)
                        self.sendAndClose(connection: connection, data: responseData)
                    }
                }
            } catch let forwarderError as LoopbackForwarderError {
                guard self.finishConnectionRead(id: id) else { return }
                switch forwarderError {
                case .bodyTooLarge:
                    self.sendAndClose(
                        connection: connection,
                        data: Data("HTTP/1.1 413 Content Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 17\r\nConnection: close\r\n\r\nContent Too Large".utf8)
                    )
                default:
                    self.sendAndClose(connection: connection, data: LoopbackHTTPCodec.localBadRequestResponse())
                }
            } catch {
                guard self.finishConnectionRead(id: id) else { return }
                self.sendAndClose(connection: connection, data: LoopbackHTTPCodec.localBadRequestResponse())
            }
        }
    }

    private func sendAndClose(connection: NWConnection, data: Data) {
        let id = ObjectIdentifier(connection)
        connection.send(content: data, completion: .contentProcessed { [weak self] _ in
            connection.cancel()
            self?.removeConnection(id)
        })
    }
}

private final class OnceContinuationGate: @unchecked Sendable {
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
