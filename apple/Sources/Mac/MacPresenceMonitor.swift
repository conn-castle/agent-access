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

    public private(set) var currentStatus: Agentaccess_V1_MacPresenceStatus = .onlineUnlocked
    public private(set) var acknowledgedRequestIDs: Set<String> = []
    public private(set) var displayedRequestIDs: Set<String> = []
    public private(set) var lastReportedStatus: Agentaccess_V1_MacPresenceStatus?
    public private(set) var lastReportedAt: Date?
    public private(set) var isSocketConnected: Bool = false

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
        let activeIDs = Set(
            requests
                .filter { $0.state == .pending || $0.state == .inProgress }
                .map(\.id)
        )
        acknowledgedRequestIDs.formIntersection(activeIDs)
        displayedRequestIDs.formIntersection(activeIDs)
    }

    public func markRequestsDisplayed(_ requestIDs: [String]) {
        let unique = Set(requestIDs)
        displayedRequestIDs.formUnion(unique)

        guard currentStatus == .onlineUnlocked, isSignedIn() else {
            return
        }
        let unacked = unacknowledgedDisplayedIDs()
        guard !unacked.isEmpty else { return }
        scheduleAcknowledgment()
    }

    public func flushPendingAcknowledgments() async {
        scheduledAckTask?.cancel()
        scheduledAckTask = nil
        guard currentStatus == .onlineUnlocked, isSignedIn() else { return }
        let unacked = unacknowledgedDisplayedIDs()
        guard !unacked.isEmpty else { return }
        await dispatchPresence(status: .onlineUnlocked, shownRequestIDs: unacked)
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
        let toAck = status == .onlineUnlocked ? unacknowledgedDisplayedIDs() : []
        await dispatchPresence(status: status, shownRequestIDs: toAck)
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

        let toAck = nextStatus == .onlineUnlocked ? unacknowledgedDisplayedIDs() : []
        Task { [weak self] in
            await self?.dispatchPresence(status: nextStatus, shownRequestIDs: toAck)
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
                let initialAck = initialStatus == .onlineUnlocked ? self.unacknowledgedDisplayedIDs() : []
                do {
                    try await socket.sendPresence(status: initialStatus, shownRequestIDs: initialAck)
                    self.recordPresenceDelivered(status: initialStatus, shownRequestIDs: initialAck)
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

    private func unacknowledgedDisplayedIDs() -> [String] {
        displayedRequestIDs.subtracting(acknowledgedRequestIDs).sorted()
    }

    private func dispatchPresence(
        status: Agentaccess_V1_MacPresenceStatus,
        shownRequestIDs: [String]
    ) async {
        guard isSignedIn(), !isTerminating else { return }
        guard let socket = activeSocket else { return }
        do {
            try await socket.sendPresence(status: status, shownRequestIDs: shownRequestIDs)
            recordPresenceDelivered(status: status, shownRequestIDs: shownRequestIDs)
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
        shownRequestIDs: [String]
    ) {
        lastReportedStatus = status
        lastReportedAt = clock()
        if status == .onlineUnlocked && !shownRequestIDs.isEmpty {
            acknowledgedRequestIDs.formUnion(shownRequestIDs)
        }
    }
}
