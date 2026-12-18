import AgentAccessKit
import AppKit
import UserNotifications

@MainActor
protocol MacNotificationCenter: AnyObject {
    var delegate: UNUserNotificationCenterDelegate? { get set }
    func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool
    func removeAllDeliveredNotifications()
}

extension UNUserNotificationCenter: MacNotificationCenter {}

@MainActor
final class MacPushNotificationCoordinator: NSObject {
    private let center: MacNotificationCenter
    private let registerForRemoteNotifications: () -> Void
    private let coordinator: AppCoordinator
    private let awaitInitialRestore: () async -> Void
    private let surfacePendingRequests: () -> Void
    private var token: String?
    private var hasRequestedAuthorization = false
    // Reuse the current upload through completion, until the token or signed-in device changes.
    private var upload: (deviceID: String, task: Task<Void, Never>)?

    init(
        coordinator: AppCoordinator,
        center: MacNotificationCenter = UNUserNotificationCenter.current(),
        registerForRemoteNotifications: @escaping () -> Void = { NSApplication.shared.registerForRemoteNotifications() },
        awaitInitialRestore: @escaping () async -> Void,
        surfacePendingRequests: @escaping () -> Void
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
              aps["content-available"] as? Int == 1, aps["alert"] == nil else { return }
        DiagnosticLog.info("mac.push", "apns_silent_clear_received")
        center.removeAllDeliveredNotifications()
        await refreshCoordinatorRequests()
    }

    func handleNotificationTap() async {
        DiagnosticLog.info("mac.push", "apns_notification_tap")
        await refreshCoordinatorRequests()
        center.removeAllDeliveredNotifications()
        surfacePendingRequests()
    }

    func handleForegroundNotification() async -> UNNotificationPresentationOptions {
        DiagnosticLog.info("mac.push", "apns_notification_foreground_suppressed")
        await refreshCoordinatorRequests()
        return []
    }

    private func refreshCoordinatorRequests() async {
        await awaitInitialRestore()
        guard coordinator.isSignedIn else { return }
        if !coordinator.accountKeyReady || coordinator.accountKeySyncPending {
            await coordinator.retryAccountKeySync()
            return
        }
        do {
            try await coordinator.refreshRequests()
        } catch is CancellationError {
            return
        } catch {
            coordinator.lastError = error.localizedDescription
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
        await handleNotificationTap()
    }
}
