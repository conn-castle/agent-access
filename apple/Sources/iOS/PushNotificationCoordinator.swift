import AgentAccessKit
import Foundation
import Observation
import UIKit
import UserNotifications

@MainActor
@Observable
public final class PushNotificationCoordinator: NSObject {
    public private(set) var authorizationStatus: UNAuthorizationStatus = .notDetermined
    public private(set) var latestDeviceTokenHex: String?
    public private(set) var lastRegistrationError: String?

    private weak var coordinator: AppCoordinator?
    private var onOpenPendingList: (@MainActor () -> Void)?
    private var tokenSyncTask: Task<Void, Never>?
    private var inFlightSyncKey: (deviceID: String, token: String)?
    private var lastSyncedDeviceID: String?
    private var lastSyncedTokenHex: String?

    public override init() {
        super.init()
    }

    nonisolated public static func hexString(from deviceToken: Data) -> String {
        deviceToken.map { String(format: "%02x", $0) }.joined()
    }

    public func attach(
        coordinator: AppCoordinator,
        onOpenPendingList: @escaping @MainActor () -> Void
    ) {
        self.coordinator = coordinator
        self.onOpenPendingList = onOpenPendingList
        UNUserNotificationCenter.current().delegate = self
    }

    public func requestAuthorizationAndRegister() async {
        let center = UNUserNotificationCenter.current()
        center.delegate = self

        do {
            _ = try await center.requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            // Permission denial or transient prompt errors must never block the app.
            lastRegistrationError = error.localizedDescription
        }

        await refreshAuthorizationStatus()
        UIApplication.shared.registerForRemoteNotifications()
    }

    public func refreshAuthorizationStatus() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        authorizationStatus = settings.authorizationStatus
    }

    public func didRegisterForRemoteNotifications(deviceToken: Data) {
        let hexToken = Self.hexString(from: deviceToken)
        let changed = latestDeviceTokenHex != hexToken
        latestDeviceTokenHex = hexToken
        lastRegistrationError = nil
        DiagnosticLog.info("ios.push", "apns_token_registered", fields: [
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
        DiagnosticLog.warning("ios.push", "apns_register_failed", fields: [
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
                DiagnosticLog.info("ios.push", "apns_token_sync_ok")
            } catch is CancellationError {
                return
            } catch {
                self.lastRegistrationError = error.localizedDescription
                coordinator.lastError = error.localizedDescription
                DiagnosticLog.error("ios.push", "apns_token_sync_error", fields: ["error": error.localizedDescription])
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

    func handleNotificationTap() async {
        DiagnosticLog.info("ios.push", "apns_notification_tap")
        onOpenPendingList?()
        await refreshCoordinatorRequests()
    }

    func handleForegroundNotification() async {
        DiagnosticLog.info("ios.push", "apns_notification_foreground")
        await refreshCoordinatorRequests()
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

extension PushNotificationCoordinator: UNUserNotificationCenterDelegate {
    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        await handleForegroundNotification()
        return [.banner, .sound, .badge]
    }

    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        await handleNotificationTap()
    }
}
