import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Foundation
import Observation

@MainActor
@Observable
public final class MacPresenceMonitor {
    public static let screenIsLockedNotification = Notification.Name("com.apple.screenIsLocked")
    public static let screenIsUnlockedNotification = Notification.Name("com.apple.screenIsUnlocked")
    public static let defaultLeaseRenewalInterval: Duration = .seconds(30)
    public static let defaultAckCoalesceDelay: Duration = .milliseconds(100)

    public private(set) var currentStatus: Agentaccess_V1_MacPresenceStatus = .onlineUnlocked
    public private(set) var acknowledgedRequestIDs: Set<String> = []
    public private(set) var displayedRequestIDs: Set<String> = []
    public private(set) var lastReportedStatus: Agentaccess_V1_MacPresenceStatus?
    public private(set) var lastReportedAt: Date?

    private let isSignedIn: @MainActor () -> Bool
    private let pendingRequestIDs: @MainActor () -> [String]
    private let sendPresence: @MainActor (Agentaccess_V1_MacPresenceStatus, [String]) async throws -> Void
    private let workspaceCenter: NotificationCenter
    private let distributedCenter: NotificationCenter
    private let appCenter: NotificationCenter
    private let leaseRenewalInterval: Duration
    private let ackCoalesceDelay: Duration
    private let clock: @Sendable () -> Date

    private var isScreenLocked = false
    private var isSleeping = false
    private var isTerminating = false
    private var hasReportedOfflineForTermination = false
    private var isMonitoring = false

    private var workspaceTokens: [NSObjectProtocol] = []
    private var distributedTokens: [NSObjectProtocol] = []
    private var appTokens: [NSObjectProtocol] = []

    private var leaseTask: Task<Void, Never>?
    private var scheduledAckTask: Task<Void, Never>?

    public convenience init(
        coordinator: AppCoordinator,
        workspaceCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        distributedCenter: NotificationCenter = DistributedNotificationCenter.default(),
        appCenter: NotificationCenter = .default,
        leaseRenewalInterval: Duration = defaultLeaseRenewalInterval,
        ackCoalesceDelay: Duration = defaultAckCoalesceDelay,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.init(
            isSignedIn: { coordinator.isSignedIn },
            pendingRequestIDs: {
                coordinator.requests
                    .filter { $0.state == .pending || $0.state == .inProgress }
                    .map(\.id)
            },
            sendPresence: { status, shownIDs in
                try await coordinator.updateMacPresence(status: status, shownRequestIDs: shownIDs)
            },
            workspaceCenter: workspaceCenter,
            distributedCenter: distributedCenter,
            appCenter: appCenter,
            leaseRenewalInterval: leaseRenewalInterval,
            ackCoalesceDelay: ackCoalesceDelay,
            clock: clock
        )
    }

    public init(
        isSignedIn: @escaping @MainActor () -> Bool,
        pendingRequestIDs: @escaping @MainActor () -> [String],
        sendPresence: @escaping @MainActor (Agentaccess_V1_MacPresenceStatus, [String]) async throws -> Void,
        workspaceCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        distributedCenter: NotificationCenter = DistributedNotificationCenter.default(),
        appCenter: NotificationCenter = .default,
        leaseRenewalInterval: Duration = defaultLeaseRenewalInterval,
        ackCoalesceDelay: Duration = defaultAckCoalesceDelay,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.isSignedIn = isSignedIn
        self.pendingRequestIDs = pendingRequestIDs
        self.sendPresence = sendPresence
        self.workspaceCenter = workspaceCenter
        self.distributedCenter = distributedCenter
        self.appCenter = appCenter
        self.leaseRenewalInterval = leaseRenewalInterval
        self.ackCoalesceDelay = ackCoalesceDelay
        self.clock = clock
    }

    public func startMonitoring() {
        guard !isMonitoring else { return }
        isMonitoring = true

        registerObservers()
        startLeaseRenewalLoop()

        if isSignedIn() {
            let status = currentStatus
            let toAck = status == .onlineUnlocked ? unacknowledgedDisplayedIDs() : []
            Task { [weak self] in
                await self?.dispatchPresence(status: status, shownRequestIDs: toAck)
            }
        }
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

        leaseTask?.cancel()
        leaseTask = nil
        scheduledAckTask?.cancel()
        scheduledAckTask = nil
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

    public func reportOfflineForTermination(timeout: Duration = .seconds(2)) async {
        isTerminating = true
        currentStatus = .offline
        scheduledAckTask?.cancel()
        scheduledAckTask = nil
        leaseTask?.cancel()
        leaseTask = nil

        guard isSignedIn() else {
            hasReportedOfflineForTermination = true
            return
        }

        let reportTask = Task { @MainActor [weak self] () -> Bool in
            guard let self else { return false }
            await self.dispatchPresence(status: .offline, shownRequestIDs: [])
            return self.lastReportedStatus == .offline
        }
        let completed = await withTaskGroup(of: Bool.self) { group in
            group.addTask {
                await reportTask.value
            }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return false
            }
            let firstResult = await group.next() ?? false
            reportTask.cancel()
            group.cancelAll()
            return firstResult
        }
        hasReportedOfflineForTermination = completed
    }

    public func reportCurrentStatusIfSignedIn() async {
        guard isSignedIn() else { return }
        let status = currentStatus
        let toAck = status == .onlineUnlocked ? unacknowledgedDisplayedIDs() : []
        await dispatchPresence(status: status, shownRequestIDs: toAck)
    }

    public func renewLeaseNow() async {
        // Keep the relay's 45s Mac presence lease warm whenever the Mac is
        // signed in and unlocked—even with zero pending requests—so the next
        // incoming request routes Mac-first instead of escalating immediately.
        guard isSignedIn(), currentStatus == .onlineUnlocked else { return }
        let toAck = unacknowledgedDisplayedIDs()
        await dispatchPresence(status: .onlineUnlocked, shownRequestIDs: toAck)
    }

    // MARK: - Notification Observers

    private func registerObservers() {
        let lockNames: [Notification.Name] = [
            NSWorkspace.sessionDidResignActiveNotification,
        ]
        for name in lockNames {
            let token = workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    self?.handleScreenLocked()
                }
            }
            workspaceTokens.append(token)
        }

        let unlockWorkspaceNames: [Notification.Name] = [
            NSWorkspace.sessionDidBecomeActiveNotification,
        ]
        for name in unlockWorkspaceNames {
            let token = workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    self?.handleScreenUnlocked()
                }
            }
            workspaceTokens.append(token)
        }

        let sleepNames: [Notification.Name] = [
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.willSleepNotification,
        ]
        for name in sleepNames {
            let token = workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in
                    self?.handleSleep()
                }
            }
            workspaceTokens.append(token)
        }

        let wakeNames: [Notification.Name] = [
            NSWorkspace.screensDidWakeNotification,
            NSWorkspace.didWakeNotification,
        ]
        for name in wakeNames {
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
    }

    public func handleWillTerminate() {
        isTerminating = true
        if hasReportedOfflineForTermination {
            currentStatus = .offline
            scheduledAckTask?.cancel()
            scheduledAckTask = nil
            return
        }
        updateEffectiveStatus()
    }

    private func updateEffectiveStatus() {
        let nextStatus: Agentaccess_V1_MacPresenceStatus
        if isTerminating {
            nextStatus = .offline
        } else if isSleeping {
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

        guard changed || nextStatus == .offline else { return }
        guard isSignedIn() else { return }

        let toAck = nextStatus == .onlineUnlocked ? unacknowledgedDisplayedIDs() : []
        Task { [weak self] in
            await self?.dispatchPresence(status: nextStatus, shownRequestIDs: toAck)
        }
    }

    // MARK: - Lease & Ack Scheduling

    private func startLeaseRenewalLoop() {
        leaseTask?.cancel()
        let interval = leaseRenewalInterval
        leaseTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: interval)
                guard !Task.isCancelled else { return }
                await self?.renewLeaseNow()
            }
        }
    }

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
        guard isSignedIn() else { return }
        do {
            try await sendPresence(status, shownRequestIDs)
            lastReportedStatus = status
            lastReportedAt = clock()
            if status == .onlineUnlocked && !shownRequestIDs.isEmpty {
                acknowledgedRequestIDs.formUnion(shownRequestIDs)
            }
        } catch {
            // Presence is best-effort; relay lease timeout serves as fail-safe fallback.
        }
    }
}
