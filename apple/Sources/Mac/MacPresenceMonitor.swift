import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Foundation
import Observation

/// Maintains the macOS app's single parked `mac` WebSocket (`?role=mac`),
/// reporting lock/sleep/wake state and coalesced shown-acks via
/// `MacPresenceUpdate`, reconciling requests on `RequestsChanged` pokes and
/// 5-minute `SocketPing` ticks, and proactively cycling the socket at 105 minutes.
@MainActor
@Observable
public final class MacPresenceMonitor {
    public static let screenIsLockedNotification = Notification.Name("com.apple.screenIsLocked")
    public static let screenIsUnlockedNotification = Notification.Name("com.apple.screenIsUnlocked")
    public static let defaultKeepaliveInterval: Duration = .seconds(5 * 60)
    public static let defaultPingTimeout: Duration = .seconds(15)
    public static let defaultProactiveReconnectInterval: Duration = .seconds(105 * 60)
    public static let defaultProactiveReconnectJitter: Duration = .seconds(120)
    public static let defaultAckCoalesceDelay: Duration = .milliseconds(100)

    public struct PendingDeliveryCycle: Hashable, Sendable {
        public let requestID: String
        public let attempt: UInt32

        public init(requestID: String, attempt: UInt32) {
            self.requestID = requestID
            self.attempt = attempt
        }
    }

    public private(set) var currentStatus: Agentaccess_V1_MacPresenceStatus = .onlineUnlocked
    public private(set) var acknowledgedPendingCycles: Set<PendingDeliveryCycle> = []
    public private(set) var displayedPendingCycles: Set<PendingDeliveryCycle> = []
    public private(set) var lastReportedStatus: Agentaccess_V1_MacPresenceStatus?
    public private(set) var lastReportedAt: Date?
    public private(set) var isSocketConnected: Bool = false

    public var acknowledgedRequestIDs: Set<String> {
        Set(acknowledgedPendingCycles.map(\.requestID))
    }

    public var displayedRequestIDs: Set<String> {
        Set(displayedPendingCycles.map(\.requestID))
    }

    private let isSignedIn: @MainActor () -> Bool
    private let connectSocket: @MainActor () async throws -> MacPresenceSocket
    private let onReconcileRequests: @MainActor () async -> Void
    private let workspaceCenter: NotificationCenter
    private let distributedCenter: NotificationCenter
    private let appCenter: NotificationCenter
    private let keepaliveInterval: Duration
    private let pingTimeout: Duration
    private let proactiveReconnectInterval: Duration
    private let proactiveReconnectJitter: Duration
    private let ackCoalesceDelay: Duration
    private let clock: @Sendable () -> Date

    private var isScreenLocked = false
    private var isSleeping = false
    private var isTerminating = false
    private var isMonitoring = false
    private var pendingAttemptByID: [String: UInt32] = [:]
    private var nonPendingRequestIDs: Set<String> = []

    private var workspaceTokens: [NSObjectProtocol] = []
    private var distributedTokens: [NSObjectProtocol] = []
    private var appTokens: [NSObjectProtocol] = []

    private var activeSocket: MacPresenceSocket?
    private var connectionLoopTask: Task<Void, Never>?
    private var scheduledAckTask: Task<Void, Never>?

    public convenience init(
        coordinator: AppCoordinator,
        workspaceCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        distributedCenter: NotificationCenter = DistributedNotificationCenter.default(),
        appCenter: NotificationCenter = .default,
        keepaliveInterval: Duration = defaultKeepaliveInterval,
        pingTimeout: Duration = defaultPingTimeout,
        proactiveReconnectInterval: Duration = defaultProactiveReconnectInterval,
        proactiveReconnectJitter: Duration = defaultProactiveReconnectJitter,
        ackCoalesceDelay: Duration = defaultAckCoalesceDelay,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.init(
            isSignedIn: { coordinator.isSignedIn },
            connectSocket: {
                try await coordinator.connectMacPresenceSocket()
            },
            onReconcileRequests: {
                guard coordinator.isSignedIn else { return }
                if !coordinator.accountKeyReady || coordinator.accountKeySyncPending {
                    await coordinator.retryAccountKeySync()
                    if !coordinator.accountKeyReady || coordinator.accountKeySyncPending {
                        return
                    }
                }
                do {
                    try await coordinator.refreshRequests()
                } catch is CancellationError {
                    return
                } catch {
                    DiagnosticLog.warning("mac.presence", "reconcile_requests_error", fields: [
                        "error": error.localizedDescription,
                    ])
                }
            },
            workspaceCenter: workspaceCenter,
            distributedCenter: distributedCenter,
            appCenter: appCenter,
            keepaliveInterval: keepaliveInterval,
            pingTimeout: pingTimeout,
            proactiveReconnectInterval: proactiveReconnectInterval,
            proactiveReconnectJitter: proactiveReconnectJitter,
            ackCoalesceDelay: ackCoalesceDelay,
            clock: clock
        )
    }

    public init(
        isSignedIn: @escaping @MainActor () -> Bool,
        connectSocket: @escaping @MainActor () async throws -> MacPresenceSocket,
        onReconcileRequests: @escaping @MainActor () async -> Void,
        workspaceCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        distributedCenter: NotificationCenter = DistributedNotificationCenter.default(),
        appCenter: NotificationCenter = .default,
        keepaliveInterval: Duration = defaultKeepaliveInterval,
        pingTimeout: Duration = defaultPingTimeout,
        proactiveReconnectInterval: Duration = defaultProactiveReconnectInterval,
        proactiveReconnectJitter: Duration = defaultProactiveReconnectJitter,
        ackCoalesceDelay: Duration = defaultAckCoalesceDelay,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.isSignedIn = isSignedIn
        self.connectSocket = connectSocket
        self.onReconcileRequests = onReconcileRequests
        self.workspaceCenter = workspaceCenter
        self.distributedCenter = distributedCenter
        self.appCenter = appCenter
        self.keepaliveInterval = keepaliveInterval
        self.pingTimeout = pingTimeout
        self.proactiveReconnectInterval = proactiveReconnectInterval
        self.proactiveReconnectJitter = proactiveReconnectJitter
        self.ackCoalesceDelay = ackCoalesceDelay
        self.clock = clock
    }

    public func startMonitoring() {
        guard !isMonitoring else { return }
        isMonitoring = true
        isTerminating = false
        registerObservers()
        updateConnectionLifecycle()
    }

    public func stopMonitoring() {
        guard isMonitoring else { return }
        isMonitoring = false

        for token in workspaceTokens {
            workspaceCenter.removeObserver(token)
        }
        workspaceTokens.removeAll()

        for token in distributedTokens {
            distributedCenter.removeObserver(token)
        }
        distributedTokens.removeAll()

        for token in appTokens {
            appCenter.removeObserver(token)
        }
        appTokens.removeAll()

        disconnectSocket(reason: "monitoring stopped")
    }

    /// Re-evaluates whether the parked `mac` WS should be running based on sign-in state.
    public func updateConnectionLifecycle() {
        guard isMonitoring, !isTerminating, isSignedIn() else {
            disconnectSocket(reason: "signed out")
            return
        }
        if connectionLoopTask == nil {
            startConnectionLoop()
        }
    }

    /// Forces a clean reconcile + reconnect (e.g., after macOS wake or foreground activation).
    public func handleWakeOrActivation() {
        guard isMonitoring, !isTerminating, isSignedIn() else { return }
        if activeSocket == nil {
            updateConnectionLifecycle()
        } else {
            Task { @MainActor [weak self] in
                await self?.onReconcileRequests()
            }
        }
    }

    public func syncPendingRequests(_ requests: [DecryptedRequest]) {
        // Relay MarkRequestMacAcked only succeeds while state == PENDING, and
        // ReleaseReadyLock resets mac_acked = false when an IN_PROGRESS attempt fails
        // or its lease expires. Scope acknowledgments to (id, attempt) for .pending
        // requests only so both pending -> inProgress -> pending and missed-inProgress
        // attempt increments always emit a fresh shown-ack.
        var activePendingCycles: Set<PendingDeliveryCycle> = []
        var nextAttemptByID: [String: UInt32] = [:]
        var nextNonPendingIDs: Set<String> = []
        for request in requests {
            if request.state == .pending {
                activePendingCycles.insert(PendingDeliveryCycle(requestID: request.id, attempt: request.attempt))
                nextAttemptByID[request.id] = request.attempt
            } else {
                nextNonPendingIDs.insert(request.id)
            }
        }
        pendingAttemptByID = nextAttemptByID
        nonPendingRequestIDs = nextNonPendingIDs
        acknowledgedPendingCycles.formIntersection(activePendingCycles)
        displayedPendingCycles.formIntersection(activePendingCycles)
    }

    public func markRequestsDisplayed(_ requests: [DecryptedRequest]) {
        let pendingCycles = requests
            .filter { $0.state == .pending }
            .map { PendingDeliveryCycle(requestID: $0.id, attempt: $0.attempt) }
        for cycle in pendingCycles {
            pendingAttemptByID[cycle.requestID] = cycle.attempt
            nonPendingRequestIDs.remove(cycle.requestID)
        }
        markCyclesDisplayed(pendingCycles)
    }

    public func markRequestsDisplayed(_ requestIDs: [String]) {
        let cycles = requestIDs
            .filter { !nonPendingRequestIDs.contains($0) }
            .map { PendingDeliveryCycle(requestID: $0, attempt: pendingAttemptByID[$0] ?? 0) }
        markCyclesDisplayed(cycles)
    }

    private func markCyclesDisplayed(_ cycles: [PendingDeliveryCycle]) {
        guard !cycles.isEmpty else { return }
        displayedPendingCycles.formUnion(cycles)

        guard currentStatus == .onlineUnlocked, isSignedIn() else {
            return
        }
        let unacked = unacknowledgedDisplayedCycles()
        guard !unacked.isEmpty else { return }
        scheduleAcknowledgment()
    }

    public func flushPendingAcknowledgments() async {
        scheduledAckTask?.cancel()
        scheduledAckTask = nil
        guard currentStatus == .onlineUnlocked, isSignedIn() else { return }
        let unacked = unacknowledgedDisplayedCycles()
        guard !unacked.isEmpty else { return }
        await dispatchPresence(status: .onlineUnlocked, shownCycles: unacked)
    }

    /// Cleanly disconnects the parked Mac WebSocket on app termination so the relay
    /// observes `$disconnect` without any legacy `.offline` HTTP request.
    public func disconnectForTermination() {
        isTerminating = true
        disconnectSocket(reason: "app terminating")
    }

    public func reportCurrentStatusIfSignedIn() async {
        updateConnectionLifecycle()
        guard isSignedIn(), !isTerminating else { return }
        let status = currentStatus
        let toAck = status == .onlineUnlocked ? unacknowledgedDisplayedCycles() : []
        await dispatchPresence(status: status, shownCycles: toAck)
    }

    // MARK: - Notification Observers

    private func registerObservers() {
        let lockToken = workspaceCenter.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleScreenLocked()
            }
        }
        workspaceTokens.append(lockToken)

        let unlockToken = workspaceCenter.addObserver(
            forName: NSWorkspace.sessionDidBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleScreenUnlocked()
            }
        }
        workspaceTokens.append(unlockToken)

        for name in [NSWorkspace.screensDidSleepNotification, NSWorkspace.willSleepNotification] {
            let token = workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    self?.handleSleep()
                }
            }
            workspaceTokens.append(token)
        }

        for name in [NSWorkspace.screensDidWakeNotification, NSWorkspace.didWakeNotification] {
            let token = workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    self?.handleWake()
                }
            }
            workspaceTokens.append(token)
        }

        let distLockToken = distributedCenter.addObserver(
            forName: Self.screenIsLockedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleScreenLocked()
            }
        }
        distributedTokens.append(distLockToken)

        let distUnlockToken = distributedCenter.addObserver(
            forName: Self.screenIsUnlockedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleScreenUnlocked()
            }
        }
        distributedTokens.append(distUnlockToken)

        let terminateToken = appCenter.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleWillTerminate()
            }
        }
        appTokens.append(terminateToken)
    }

    // MARK: - State Transitions

    public func handleScreenLocked() {
        isScreenLocked = true
        updateEffectiveStatus()
    }

    public func handleScreenUnlocked() {
        isScreenLocked = false
        isSleeping = false
        updateEffectiveStatus()
    }

    public func handleSleep() {
        isSleeping = true
        updateEffectiveStatus()
    }

    public func handleWake() {
        isSleeping = false
        updateEffectiveStatus()
        handleWakeOrActivation()
    }

    public func handleWillTerminate() {
        disconnectForTermination()
    }

    private func updateEffectiveStatus() {
        let nextStatus: Agentaccess_V1_MacPresenceStatus
        if isSleeping {
            nextStatus = .sleeping
        } else if isScreenLocked {
            nextStatus = .locked
        } else {
            nextStatus = .onlineUnlocked
        }

        let changed = (nextStatus != currentStatus)
        currentStatus = nextStatus

        if nextStatus != .onlineUnlocked {
            scheduledAckTask?.cancel()
            scheduledAckTask = nil
        }

        guard changed, !isTerminating, isSignedIn() else { return }

        let toAck = nextStatus == .onlineUnlocked ? unacknowledgedDisplayedCycles() : []
        Task { [weak self] in
            await self?.dispatchPresence(status: nextStatus, shownCycles: toAck)
        }
    }

    // MARK: - Parked WebSocket Lifecycle

    private func disconnectSocket(reason: String) {
        scheduledAckTask?.cancel()
        scheduledAckTask = nil
        connectionLoopTask?.cancel()
        connectionLoopTask = nil
        activeSocket?.close(reason: reason)
        activeSocket = nil
        isSocketConnected = false
    }

    private func startConnectionLoop() {
        connectionLoopTask?.cancel()
        connectionLoopTask = Task { @MainActor [weak self] in
            var backoffSeconds: Double = 1
            while !Task.isCancelled {
                guard let self, self.isMonitoring, !self.isTerminating, self.isSignedIn() else {
                    return
                }
                let socket: MacPresenceSocket
                do {
                    socket = try await self.connectSocket()
                } catch is CancellationError {
                    return
                } catch {
                    DiagnosticLog.warning("mac.presence", "ws_connect_failed", fields: [
                        "error": error.localizedDescription,
                        "backoff_s": "\(Int(backoffSeconds))",
                    ])
                    try? await Task.sleep(for: .seconds(backoffSeconds))
                    backoffSeconds = min(backoffSeconds * 2, 30)
                    continue
                }

                guard !Task.isCancelled, self.isMonitoring, !self.isTerminating, self.isSignedIn() else {
                    socket.close(reason: "cancelled")
                    return
                }

                self.activeSocket = socket
                self.isSocketConnected = true
                backoffSeconds = 1

                // Register presence via first $default frame and reconcile authoritative list.
                let initialStatus = self.currentStatus
                let initialCycles = initialStatus == .onlineUnlocked ? self.unacknowledgedDisplayedCycles() : []
                do {
                    try await socket.sendPresence(status: initialStatus, shownRequestIDs: initialCycles.map(\.requestID))
                    self.recordPresenceDelivered(status: initialStatus, shownCycles: initialCycles)
                } catch is CancellationError {
                    socket.close(reason: "cancelled")
                    return
                } catch {
                    DiagnosticLog.warning("mac.presence", "initial_presence_failed", fields: [
                        "error": error.localizedDescription,
                    ])
                    socket.close(reason: "initial presence failed")
                    self.activeSocket = nil
                    self.isSocketConnected = false
                    try? await Task.sleep(for: .seconds(backoffSeconds))
                    backoffSeconds = min(backoffSeconds * 2, 30)
                    continue
                }

                await self.onReconcileRequests()

                // Run receive loop, 5-min ping + reconcile tick, and 105-min proactive reconnect.
                let shouldStop = await self.runSocketSession(socket: socket)
                socket.close(reason: "reconnecting")
                if self.activeSocket as AnyObject? === socket as AnyObject? {
                    self.activeSocket = nil
                    self.isSocketConnected = false
                }
                if shouldStop || Task.isCancelled || !self.isMonitoring || self.isTerminating || !self.isSignedIn() {
                    return
                }
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }

    private func runSocketSession(socket: MacPresenceSocket) async -> Bool {
        let keepalive = self.keepaliveInterval
        let pingTimeout = self.pingTimeout
        let proactiveBase = self.proactiveReconnectInterval
        let proactiveJitter = self.proactiveReconnectJitter

        let keepaliveTask = Task { @MainActor [weak self] in
            guard keepalive > .zero else { return }
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: keepalive)
                } catch {
                    return
                }
                guard !Task.isCancelled, let self else { return }
                do {
                    _ = try await socket.ping(timeout: pingTimeout)
                    await self.onReconcileRequests()
                } catch is CancellationError {
                    return
                } catch {
                    DiagnosticLog.warning("mac.presence", "ws_ping_failed", fields: [
                        "error": error.localizedDescription,
                    ])
                    socket.close(reason: "keepalive ping failed")
                    return
                }
            }
        }

        let proactiveTask = Task {
            guard proactiveBase > .zero else { return }
            let jitterSec = max(0, Double(proactiveJitter.components.seconds))
            let extra = jitterSec > 0 ? Double.random(in: 0..<jitterSec) : 0
            do {
                try await Task.sleep(for: proactiveBase + .seconds(extra))
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            DiagnosticLog.info("mac.presence", "ws_proactive_reconnect")
            socket.close(reason: "proactive reconnect")
        }

        defer {
            keepaliveTask.cancel()
            proactiveTask.cancel()
        }

        while !Task.isCancelled {
            do {
                let event = try await socket.receive()
                switch event {
                case .requestsChanged:
                    await self.onReconcileRequests()
                case .socketClosed(let reason, let detail):
                    DiagnosticLog.info("mac.presence", "ws_socket_closed", fields: [
                        "reason": "\(reason)",
                        "detail": detail,
                    ])
                    if reason == .requestTerminal && detail.lowercased().contains("revoked") {
                        return true
                    }
                    return false
                }
            } catch is CancellationError {
                return Task.isCancelled
            } catch {
                DiagnosticLog.info("mac.presence", "ws_receive_ended", fields: [
                    "error": error.localizedDescription,
                ])
                return false
            }
        }
        return true
    }

    // MARK: - Ack Coalescing & Dispatch

    private func scheduleAcknowledgment() {
        scheduledAckTask?.cancel()
        let delay = ackCoalesceDelay
        scheduledAckTask = Task { [weak self] in
            do {
                if delay > .zero {
                    try await Task.sleep(for: delay)
                }
            } catch {
                return
            }
            guard !Task.isCancelled, let self else { return }
            self.scheduledAckTask = nil
            await self.flushPendingAcknowledgments()
        }
    }

    private func unacknowledgedDisplayedCycles() -> [PendingDeliveryCycle] {
        displayedPendingCycles
            .subtracting(acknowledgedPendingCycles)
            .sorted { lhs, rhs in
                if lhs.requestID != rhs.requestID {
                    return lhs.requestID < rhs.requestID
                }
                return lhs.attempt < rhs.attempt
            }
    }

    private func dispatchPresence(
        status: Agentaccess_V1_MacPresenceStatus,
        shownCycles: [PendingDeliveryCycle]
    ) async {
        guard isSignedIn(), !isTerminating else { return }
        guard let socket = activeSocket else { return }
        do {
            try await socket.sendPresence(status: status, shownRequestIDs: shownCycles.map(\.requestID))
            recordPresenceDelivered(status: status, shownCycles: shownCycles)
        } catch is CancellationError {
            return
        } catch {
            DiagnosticLog.warning("mac.presence", "presence_send_failed", fields: [
                "error": error.localizedDescription,
            ])
        }
    }

    private func recordPresenceDelivered(
        status: Agentaccess_V1_MacPresenceStatus,
        shownCycles: [PendingDeliveryCycle]
    ) {
        lastReportedStatus = status
        lastReportedAt = clock()
        if status == .onlineUnlocked && !shownCycles.isEmpty {
            let stillDisplayed = shownCycles.filter { displayedPendingCycles.contains($0) }
            acknowledgedPendingCycles.formUnion(stillDisplayed)
        }
    }
}
