import AgentAccessKit
import AppKit
import CryptoKit
import UserNotifications

struct DeliveredMacNotification: Sendable, Equatable {
    let identifier: String
    let collapseID: String?
}

@MainActor
protocol MacNotificationCenter: AnyObject {
    var delegate: UNUserNotificationCenterDelegate? { get set }
    func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool
    func deliveredMacNotifications() async -> [DeliveredMacNotification]
    func removeDeliveredNotifications(withIdentifiers identifiers: [String])
    func removeAllDeliveredNotifications()
}

extension UNUserNotificationCenter: MacNotificationCenter {
    nonisolated func deliveredMacNotifications() async -> [DeliveredMacNotification] {
        await deliveredNotifications().map { notification in
            DeliveredMacNotification(
                identifier: notification.request.identifier,
                collapseID: notification.request.content.userInfo[MacPushNotificationCoordinator.collapseIDKey] as? String
            )
        }
    }
}

@MainActor
final class MacPushNotificationCoordinator: NSObject {
    nonisolated static let collapseIDKey = "collapse_id"
    private let center: MacNotificationCenter
    private let registerForRemoteNotifications: () -> Void
    private let coordinator: AppCoordinator
    private let awaitInitialRestore: () async -> Void
    private let surfacePendingRequests: (String?) -> Void
    private var token: String?
    private var hasRequestedAuthorization = false
    // Reuse the current upload through completion, until the token or signed-in device changes.
    private var upload: (deviceID: String, task: Task<Void, Never>)?

    init(
        coordinator: AppCoordinator,
        center: MacNotificationCenter = UNUserNotificationCenter.current(),
        registerForRemoteNotifications: @escaping () -> Void = { NSApplication.shared.registerForRemoteNotifications() },
        awaitInitialRestore: @escaping () async -> Void,
        surfacePendingRequests: @escaping (String?) -> Void
    ) {
        self.coordinator = coordinator
        self.center = center
        self.registerForRemoteNotifications = registerForRemoteNotifications
        self.awaitInitialRestore = awaitInitialRestore
        self.surfacePendingRequests = surfacePendingRequests
        super.init()
        center.delegate = self
    }

    func requestAuthorizationAndRegister() async {
        hasRequestedAuthorization = true
        do {
            _ = try await center.requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            DiagnosticLog.warning("mac.push", "apns_authorization_failed", fields: ["error": error.localizedDescription])
        }
        guard !Task.isCancelled else { return }
        registerForRemoteNotifications()
        await syncTokenIfPossible()
    }

    func reregisterOrSyncIfNeeded() async {
        guard coordinator.isSignedIn else { return }
        if token == nil && hasRequestedAuthorization {
            registerForRemoteNotifications()
        }
        await syncTokenIfPossible()
    }

    func didRegisterForRemoteNotifications(deviceToken: Data) async {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        let changed = token != hex
        DiagnosticLog.info("mac.push", "apns_token_registered", fields: ["changed": String(changed)])
        if changed {
            resetSyncedToken()
            token = hex
        }
        await syncTokenIfPossible()
    }

    func resetSyncedToken() {
        upload?.task.cancel()
        upload = nil
    }

    private func syncTokenIfPossible() async {
        guard let token, !token.isEmpty, coordinator.isSignedIn,
              let deviceID = coordinator.deviceID, !deviceID.isEmpty else { return }
        if let upload, upload.deviceID == deviceID {
            await upload.task.value
            return
        }
        upload?.task.cancel()
        let task = Task {
            guard !Task.isCancelled else { return }
            do {
                try await coordinator.updateAPNsToken(token)
                DiagnosticLog.info("mac.push", "apns_token_sync_ok")
            } catch {
                guard !Task.isCancelled else { return }
                upload = nil
                guard !(error is CancellationError) else { return }
                coordinator.lastError = error.localizedDescription
                DiagnosticLog.error("mac.push", "apns_token_sync_error", fields: ["error": error.localizedDescription])
            }
        }
        upload = (deviceID, task)
        await task.value
    }

    func didReceiveRemoteNotification(userInfo: [String: Any]) async {
        guard let aps = userInfo["aps"] as? [String: Any],
              (aps["content-available"] as? NSNumber)?.intValue == 1,
              aps["alert"] == nil else { return }
        let collapseID = (userInfo[Self.collapseIDKey] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        DiagnosticLog.info("mac.push", "apns_silent_clear_received")
        let reconciled = await refreshCoordinatorRequests()
        if let collapseID, !collapseID.isEmpty {
            await removeDeliveredNotifications(matchingCollapseID: collapseID)
        }
        if reconciled && coordinator.pendingCount == 0 {
            center.removeAllDeliveredNotifications()
        }
    }

    func handleNotificationTap(collapseID: String? = nil) async {
        DiagnosticLog.info("mac.push", "apns_notification_tap")
        let reconciled = await refreshCoordinatorRequests()
        let collapseID = collapseID?.trimmingCharacters(in: .whitespacesAndNewlines)
        if reconciled && coordinator.pendingCount == 0 {
            center.removeAllDeliveredNotifications()
        } else if let collapseID, !collapseID.isEmpty {
            await removeDeliveredNotifications(matchingCollapseID: collapseID)
        }
        // Match the relay’s opaque collapse identifier without putting request IDs in APNs.
        let requestID = collapseID.flatMap { collapseID in
            coordinator.requests.first { request in
                let input = Data("agent-access/v1/apns-collapse|\(request.id)".utf8)
                let digest = SHA256.hash(data: input).map { String(format: "%02x", $0) }.joined()
                return digest == collapseID
            }?.id
        }
        surfacePendingRequests(requestID)
    }

    func handleForegroundNotification() async -> UNNotificationPresentationOptions {
        DiagnosticLog.info("mac.push", "apns_notification_foreground_suppressed")
        _ = await refreshCoordinatorRequests()
        return []
    }

    private func removeDeliveredNotifications(matchingCollapseID collapseID: String) async {
        let matchingIDs = await center.deliveredMacNotifications()
            .filter { $0.collapseID == collapseID }
            .map(\.identifier)
        if !matchingIDs.isEmpty {
            center.removeDeliveredNotifications(withIdentifiers: matchingIDs)
        }
    }

    @discardableResult
    private func refreshCoordinatorRequests() async -> Bool {
        await awaitInitialRestore()
        guard coordinator.isSignedIn else { return false }
        if !coordinator.accountKeyReady || coordinator.accountKeySyncPending {
            await coordinator.retryAccountKeySync()
            return coordinator.accountKeyReady && !coordinator.accountKeySyncPending && coordinator.lastError == nil
        }
        do {
            try await coordinator.refreshRequests()
            return true
        } catch is CancellationError {
            return false
        } catch {
            coordinator.lastError = error.localizedDescription
            return false
        }
    }
}

extension MacPushNotificationCoordinator: UNUserNotificationCenterDelegate {
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        await handleForegroundNotification()
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        let collapseID = response.notification.request.content.userInfo[Self.collapseIDKey] as? String
        await handleNotificationTap(collapseID: collapseID)
    }
}
