import AgentAccessKit
import AgentAccessProtocol
import SwiftUI
import UIKit
import UserNotifications

@MainActor
public final class AppDelegate: NSObject, UIApplicationDelegate {
    public let pushCoordinator = PushNotificationCoordinator()

    public func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = pushCoordinator
        return true
    }

    public func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        pushCoordinator.didRegisterForRemoteNotifications(deviceToken: deviceToken)
    }

    public func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        pushCoordinator.didFailToRegisterForRemoteNotifications(error: error)
    }
}

@main
public struct AgentAccessiOSApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    @State private var coordinator: AppCoordinator
    @State private var safariAuthController: SafariAuthController
    @State private var hasStartedInitialSetup = false

    public init() {
        let relayURL = Self.resolvedRelayURL()
        let wsOverride = Self.resolvedWSBaseURL()

        let relayClient: URLSessionRelayClient
        do {
            relayClient = try URLSessionRelayClient(baseURL: relayURL, wsBaseURLOverride: wsOverride)
        } catch {
            relayClient = try! URLSessionRelayClient(baseURL: AgentAccessConstants.defaultRelayURL)
        }

        let keychain = SystemKeychainStore()
        let subscriptionManager = StoreKitSubscriptionManager(relayClient: relayClient)
        let safariController = SafariAuthController()

        let device = UIDevice.current
        let platform: Agentaccess_V1_DevicePlatform = device.userInterfaceIdiom == .pad ? .ipados : .ios
        let rawName = device.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let deviceName = rawName.isEmpty ? (platform == .ipados ? "iPad" : "iPhone") : rawName

        let appCoordinator = AppCoordinator(
            keychain: keychain,
            relayClient: relayClient,
            subscriptionController: subscriptionManager,
            loopbackHandler: safariController,
            platform: platform,
            deviceName: deviceName
        )

        _safariAuthController = State(initialValue: safariController)
        _coordinator = State(initialValue: appCoordinator)
    }

    static func resolvedRelayURL(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        #if DEBUG
        if let envURLString = environment["AGENT_ACCESS_RELAY_URL"],
           let parsed = URL(string: envURLString),
           let validated = try? RelayURLValidator.validateHTTPBaseURL(parsed) {
            return validated
        }
        #endif
        return AgentAccessConstants.defaultRelayURL
    }

    static func resolvedWSBaseURL(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL? {
        #if DEBUG
        if let envURLString = environment["AGENT_ACCESS_WS_URL"],
           let parsed = URL(string: envURLString),
           let validated = try? RelayURLValidator.validateWSBaseURL(parsed) {
            return validated
        }
        #endif
        return nil
    }

    public var body: some Scene {
        WindowGroup {
            iOSRootView(
                coordinator: coordinator,
                safariAuthController: safariAuthController,
                pushCoordinator: appDelegate.pushCoordinator
            )
            .task {
                guard !hasStartedInitialSetup else { return }
                hasStartedInitialSetup = true
                coordinator.startTransactionListener()
                await coordinator.restoreExistingSession()
                await appDelegate.pushCoordinator.requestAuthorizationAndRegister()
                await appDelegate.pushCoordinator.syncTokenIfPossible()
            }
        }
    }
}
