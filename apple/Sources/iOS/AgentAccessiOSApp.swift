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
        #if DEBUG
        if CaptureScenario.current != nil { return true }
        #endif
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
        #if DEBUG
        if let fixture = CaptureScenario.current {
            let platform: Agentaccess_V1_DevicePlatform = UIDevice.current.userInterfaceIdiom == .pad ? .ipados : .ios
            _coordinator = State(initialValue: AppCoordinator.capture(fixture, platform: platform))
            _safariAuthController = State(initialValue: SafariAuthController())
            return
        }
        #endif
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
            #if DEBUG
            if let fixture = CaptureScenario.current {
                iOSRootView(
                    coordinator: coordinator,
                    safariAuthController: safariAuthController,
                    pushCoordinator: appDelegate.pushCoordinator,
                    capture: fixture.configuration(coordinator)
                )
                .preferredColorScheme(fixture.appearance == "dark" ? .dark : .light)
                .task { try? await fixture.waitForDisplay() }
            } else { liveRoot }
            #else
            liveRoot
            #endif
        }
    }

    private var liveRoot: some View {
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

#if DEBUG
@MainActor
private extension CaptureScenario {
    func configuration(_ coordinator: AppCoordinator) -> iOSRootView.CaptureConfiguration {
        switch scene {
        case "devices", "pairing", "revoke": return .init(tab: .devices)
        case "account", "plan", "settings": return .init(tab: .settings)
        case "requests.pending", "requests.long", "requests.deny", "requests.remote":
            // iPhone reviews these inline in the queue. Only the iPad split needs a selection.
            return .init(requestID: UIDevice.current.userInterfaceIdiom == .pad ? coordinator.requests.first?.id : nil)
        default: return .init(tab: scene.hasPrefix("history.") ? .history : .requests)
        }
    }

    func waitForDisplay() async throws {
        let style: UIUserInterfaceStyle = appearance == "dark" ? .dark : .light
        var previous: CGRect?
        var stable = 0
        while stable < 5 {
            try await Task.sleep(for: .milliseconds(100))
            guard contentReady,
                  let display = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
                    .first(where: { $0.activationState == .foregroundActive }),
                  let window = display.keyWindow, window.traitCollection.userInterfaceStyle == style,
                  let root = window.rootViewController, root.viewIfLoaded?.window != nil,
                  root.presentedViewController?.isBeingPresented != true,
                  root.transitionCoordinator == nil, !window.bounds.isEmpty else {
                stable = 0
                continue
            }
            window.layoutIfNeeded()
            stable = previous == window.bounds ? stable + 1 : 0
            previous = window.bounds
            if stable == 5 {
                ready(["width": window.bounds.width, "height": window.bounds.height,
                       "scale": display.screen.scale, "foreground": true])
            }
        }
    }
}
#endif
