import AgentAccessKit
import AppKit
import Foundation
import Observation
import UserNotifications

@MainActor
public protocol MacNotificationClient: AnyObject {
    func setDelegate(_ delegate: UNUserNotificationCenterDelegate?)
    func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool
    func authorizationStatus() async -> UNAuthorizationStatus
    func removeAllDeliveredNotifications()
    func registerForRemoteNotifications()
}

@MainActor
public final class SystemMacNotificationClient: MacNotificationClient {
    public init() {}

    private var isAppBundle: Bool {
        Bundle.main.bundleURL.pathExtension == "app"
    }

    public func setDelegate(_ delegate: UNUserNotificationCenterDelegate?) {
        guard isAppBundle else { return }
        UNUserNotificationCenter.current().delegate = delegate
    }

    public func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool {
        guard isAppBundle else { return false }
        return try await UNUserNotificationCenter.current().requestAuthorization(options: options)
    }

    public func authorizationStatus() async -> UNAuthorizationStatus {
        guard isAppBundle else { return .notDetermined }
        return await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    public func removeAllDeliveredNotifications() {
        guard isAppBundle else { return }
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    public func registerForRemoteNotifications() {
        NSApplication.shared.registerForRemoteNotifications()
    }
}

@MainActor
@Observable
public final class MacPushNotificationCoordinator: NSObject {
    public private(set) var authorizationStatus: UNAuthorizationStatus = .notDetermined
    public private(set) var latestDeviceTokenHex: String?
    public private(set) var lastRegistrationError: String?

    private let notificationClient: MacNotificationClient
    private weak var coordinator: AppCoordinator?
    private var awaitInitialRestore: (@MainActor () async -> Void)?
    private var onSurfacePendingRequests: (@MainActor () -> Void)?
    private var tokenSyncTask: Task<Void, Never>?
    private var inFlightSyncKey: (deviceID: String, token: String)?
    private var lastSyncedDeviceID: String?
    private var lastSyncedTokenHex: String?
    private var hasRequestedAuthorization = false

    public init(notificationClient: MacNotificationClient = SystemMacNotificationClient()) {
        self.notificationClient = notificationClient
        super.init()
    }

    nonisolated public static func hexString(from deviceToken: Data) -> String {
        deviceToken.map { String(format: "%02x", $0) }.joined()
    }

    nonisolated public static func isSilentClearNotification(_ userInfo: [AnyHashable: Any]) -> Bool {
        guard let aps = userInfo["aps"] as? [AnyHashable: Any] else { return false }
        let contentAvailable: Bool
        if let number = aps["content-available"] as? NSNumber {
            contentAvailable = number.intValue == 1
        } else if let intValue = aps["content-available"] as? Int {
            contentAvailable = intValue == 1
        } else {
            contentAvailable = false
        }
        return contentAvailable && aps["alert"] == nil
    }

    public func configureDelegate() {
        notificationClient.setDelegate(self)
    }

    public func attach(
        coordinator: AppCoordinator,
        awaitInitialRestore: (@MainActor () async -> Void)? = nil,
        onSurfacePendingRequests: @escaping @MainActor () -> Void
    ) {
        self.coordinator = coordinator
        self.awaitInitialRestore = awaitInitialRestore
        self.onSurfacePendingRequests = onSurfacePendingRequests
        notificationClient.setDelegate(self)
    }

    public func requestAuthorizationAndRegister() async {
        notificationClient.setDelegate(self)
        hasRequestedAuthorization = true

        do {
            _ = try await notificationClient.requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            // Permission denial or transient prompt errors must never block the app.
            lastRegistrationError = error.localizedDescription
        }

        await refreshAuthorizationStatus()
        notificationClient.registerForRemoteNotifications()
    }

    public func reregisterOrSyncIfNeeded() async {
        guard let coordinator, coordinator.isSignedIn else { return }
        await refreshAuthorizationStatus()
        if latestDeviceTokenHex == nil && hasRequestedAuthorization {
            notificationClient.registerForRemoteNotifications()
        }
        await syncTokenIfPossible()
    }

    public func refreshAuthorizationStatus() async {
        authorizationStatus = await notificationClient.authorizationStatus()
    }

    public func didRegisterForRemoteNotifications(deviceToken: Data) {
        let hexToken = Self.hexString(from: deviceToken)
        let changed = latestDeviceTokenHex != hexToken
        latestDeviceTokenHex = hexToken
        lastRegistrationError = nil
        DiagnosticLog.info("mac.push", "apns_token_registered", fields: [
            "changed": changed ? "true" : "false",
        ])
        if changed {
            lastSyncedTokenHex = nil
            tokenSyncTask?.cancel()
            tokenSyncTask = nil
            inFlightSyncKey = nil
        }
        Task { [weak self] in
            await self?.syncTokenIfPossible()
        }
    }

    public func didFailToRegisterForRemoteNotifications(error: Error) {
        lastRegistrationError = error.localizedDescription
        DiagnosticLog.warning("mac.push", "apns_register_failed", fields: [
            "error": error.localizedDescription,
        ])
    }

    public func resetSyncedToken() {
        lastSyncedDeviceID = nil
        lastSyncedTokenHex = nil
        tokenSyncTask?.cancel()
        tokenSyncTask = nil
        inFlightSyncKey = nil
    }

    public func syncTokenIfPossible(force: Bool = false) async {
        guard let token = latestDeviceTokenHex,
              !token.isEmpty,
              let coordinator,
              coordinator.isSignedIn,
              let deviceID = coordinator.deviceID,
              !deviceID.isEmpty else {
            return
        }
        if !force, lastSyncedDeviceID == deviceID, lastSyncedTokenHex == token {
            return
        }
        if let existingTask = tokenSyncTask,
           let key = inFlightSyncKey,
           key.deviceID == deviceID,
           key.token == token {
            await existingTask.value
            return
        }
        tokenSyncTask?.cancel()
        let task = Task { @MainActor [weak self, weak coordinator] in
            guard let self, let coordinator else { return }
            do {
                try await coordinator.updateAPNsToken(token)
                guard !Task.isCancelled else { return }
                self.lastSyncedDeviceID = deviceID
                self.lastSyncedTokenHex = token
                self.lastRegistrationError = nil
                DiagnosticLog.info("mac.push", "apns_token_sync_ok")
            } catch is CancellationError {
                return
            } catch {
                self.lastRegistrationError = error.localizedDescription
                coordinator.lastError = error.localizedDescription
                DiagnosticLog.error("mac.push", "apns_token_sync_error", fields: ["error": error.localizedDescription])
            }
        }
        inFlightSyncKey = (deviceID: deviceID, token: token)
        tokenSyncTask = task
        await task.value
        if inFlightSyncKey?.deviceID == deviceID && inFlightSyncKey?.token == token {
            inFlightSyncKey = nil
            tokenSyncTask = nil
        }
    }

    public func didReceiveRemoteNotification(userInfo: [AnyHashable: Any]) async {
        guard Self.isSilentClearNotification(userInfo) else { return }
        await handleSilentClearNotification()
    }

    public func handleSilentClearNotification() async {
        DiagnosticLog.info("mac.push", "apns_silent_clear_received")
        notificationClient.removeAllDeliveredNotifications()
        await awaitInitialRestore?()
        await refreshCoordinatorRequests()
    }

    func handleNotificationTap() async {
        DiagnosticLog.info("mac.push", "apns_notification_tap")
        await awaitInitialRestore?()
        await refreshCoordinatorRequests()
        notificationClient.removeAllDeliveredNotifications()
        onSurfacePendingRequests?()
    }

    func handleForegroundNotification() async -> UNNotificationPresentationOptions {
        DiagnosticLog.info("mac.push", "apns_notification_foreground_suppressed")
        await awaitInitialRestore?()
        await refreshCoordinatorRequests()
        return []
    }

    private func refreshCoordinatorRequests() async {
        guard let coordinator, coordinator.isSignedIn else { return }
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
    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        await handleForegroundNotification()
    }

    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        await handleNotificationTap()
    }
}
