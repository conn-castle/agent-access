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
        latestDeviceTokenHex = hexToken
        lastRegistrationError = nil
        tokenSyncTask?.cancel()
        tokenSyncTask = Task { [weak self] in
            await self?.syncTokenIfPossible()
        }
    }

    public func didFailToRegisterForRemoteNotifications(error: Error) {
        lastRegistrationError = error.localizedDescription
    }

    public func syncTokenIfPossible() async {
        guard let token = latestDeviceTokenHex,
              !token.isEmpty,
              let coordinator,
              coordinator.isSignedIn else {
            return
        }
        do {
            try await coordinator.updateAPNsToken(token)
            lastRegistrationError = nil
            DiagnosticLog.info("ios.push", "apns_token_sync_ok")
        } catch is CancellationError {
            return
        } catch {
            lastRegistrationError = error.localizedDescription
            coordinator.lastError = error.localizedDescription
            DiagnosticLog.error("ios.push", "apns_token_sync_error", fields: ["error": error.localizedDescription])
        }
    }

    func handleNotificationTap() async {
        onOpenPendingList?()
        await refreshCoordinatorRequests()
    }

    func handleForegroundNotification() async {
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
