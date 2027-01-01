import AgentAccessKit
import AgentAccessProtocol
import AppKit
import AuthenticationServices
#if DEBUG
import ServiceManagement
#endif
import Observation
import SwiftUI

@MainActor
@Observable
public final class AppleAuthCoordinator {
    public var lastAuthError: String?
    public private(set) var isAuthenticating: Bool = false

    private let authService: AppleAuthorizationService

    public init(authService: AppleAuthorizationService = AppleAuthorizationService()) {
        self.authService = authService
    }

    public func setAnchorWindow(_ window: NSWindow?) {
        authService.setAnchorWindow(window)
    }

    public func signIn(using coordinator: AppCoordinator) async {
        guard !isAuthenticating else { return }
        lastAuthError = nil
        isAuthenticating = true
        defer { isAuthenticating = false }
        do {
            let identityToken = try await authService.requestIdentityToken()
            try await coordinator.signInWithApple(identityToken: identityToken)
        } catch where AppleAuthorizationService.isUserCancelled(error) {
            return
        } catch {
            lastAuthError = error.localizedDescription
        }
    }

    public func reauthenticateAndDeleteAccount(using coordinator: AppCoordinator) async {
        guard !isAuthenticating else { return }
        lastAuthError = nil
        isAuthenticating = true
        defer { isAuthenticating = false }
        do {
            let authorizationCode = try await authService.requestAuthorizationCode()
            try await coordinator.deleteAccount(authorizationCode: authorizationCode)
        } catch where AppleAuthorizationService.isUserCancelled(error) {
            return
        } catch {
            lastAuthError = error.localizedDescription
        }
    }
}

public struct AppleSignInButton: NSViewRepresentable {
    @Environment(\.colorScheme) private var colorScheme
    private let onTrigger: () -> Void

    public init(onTrigger: @escaping () -> Void) {
        self.onTrigger = onTrigger
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(onTrigger: onTrigger)
    }

    public func makeNSView(context: Context) -> ASAuthorizationAppleIDButton {
        let style: ASAuthorizationAppleIDButton.Style = colorScheme == .dark ? .white : .black
        let button = ASAuthorizationAppleIDButton(type: .signIn, style: style)
        button.target = context.coordinator
        button.action = #selector(Coordinator.handleTap)
        return button
    }

    public func updateNSView(_ nsView: ASAuthorizationAppleIDButton, context: Context) {
        context.coordinator.onTrigger = onTrigger
    }

    @MainActor
    public final class Coordinator: NSObject {
        var onTrigger: () -> Void

        init(onTrigger: @escaping () -> Void) {
            self.onTrigger = onTrigger
        }

        @objc
        func handleTap() {
            onTrigger()
        }
    }
}

public struct MacSignInView: View {
    @Bindable private var coordinator: AppCoordinator
    @Bindable private var authCoordinator: AppleAuthCoordinator
    @Environment(\.colorScheme) private var colorScheme
    private let fixture: Bool

    public init(coordinator: AppCoordinator, authCoordinator: AppleAuthCoordinator, fixture: Bool = false) {
        self.coordinator = coordinator
        self.authCoordinator = authCoordinator
        self.fixture = fixture
    }

    public var body: some View {
        VStack(spacing: 16) {
            Spacer(minLength: 8)

            Image(systemName: "lock.shield.fill")
                .font(.system(size: 46))
                .foregroundStyle(.tint)

            Text("Sign in to get requests")
                .font(.title2.bold())

            Text("Complete agent sign-ins on your Apple devices. End-to-end encrypted.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)

            AppleSignInButton {
                guard !fixture else { return }
                Task {
                    await authCoordinator.signIn(using: coordinator)
                }
            }
            .id(colorScheme)
            .frame(width: 240, height: 42)
            .disabled(coordinator.isBusy || authCoordinator.isAuthenticating)

            if coordinator.isBusy || authCoordinator.isAuthenticating {
                ProgressView("Signing in…")
                    .controlSize(.small)
                    .font(.footnote)
            }

            if let error = authCoordinator.lastAuthError ?? coordinator.lastError {
                StatusBanner(
                    tone: .error,
                    message: error,
                    onDismiss: {
                        authCoordinator.lastAuthError = nil
                        coordinator.clearError()
                    }
                )
                .frame(maxWidth: 340)
            }

            Spacer(minLength: 8)

            HStack(spacing: 12) {
                Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                Link("Service Terms", destination: AgentAccessConstants.serviceTermsURL)
                Link("Apple EULA", destination: AgentAccessConstants.termsOfUseURL)
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

@MainActor
public final class MacAppDelegate: NSObject, NSApplicationDelegate {
    private static let relayURLDefaultsKey = "agentAccessRelayURL"
    private static let relayURLEnvKey = "AGENT_ACCESS_RELAY_URL"
    private static let wsURLDefaultsKey = "agentAccessWSURL"
    private static let wsURLEnvKey = "AGENT_ACCESS_WS_URL"

    public private(set) var coordinator: AppCoordinator?
    public private(set) var launchAtLoginManager: LaunchAtLoginManager?
    public private(set) var authCoordinator: AppleAuthCoordinator?
    public private(set) var presenceMonitor: MacPresenceMonitor?
    public private(set) var loopbackHandler: MacAppLoopbackHandler?
    public private(set) var floatingPanelController: FloatingPanelController?
    public private(set) var menuBarController: MenuBarController?
    private var welcomeWindow: NSWindow?
    private var reauthWindow: NSPanel?
    #if DEBUG
    private var isRenderingDebugScene = false
    #endif

    private var pushCoordinator: MacPushNotificationCoordinator?
    private var initialRestoreTask: Task<Void, Never>?
    private var pushRegistrationTask: Task<Void, Never>?
    private var observationTask: Task<Void, Never>?
    private var accountKeyRetryTask: Task<Void, Never>?
    private var activeObserverToken: NSObjectProtocol?
    private var wakeObserverToken: NSObjectProtocol?
    private var hasCompletedInitialRestore = false
    private var lastObservedSessionInstanceID: UUID?
    private var lastPresentedSessionInstanceID: UUID?
    private var wasSignedIn = false
    private var wasSocketConnected = false

    public func applicationDidFinishLaunching(_ notification: Notification) {
        #if DEBUG
        if let fixture = CaptureScenario.current {
            Task {
                do { try await capture(fixture) }
                catch { fatalError("Cannot capture \(fixture.scene): \(error)") }
            }
            return
        }
        #endif
        let baseURL = Self.configuredRelayURL()
        let wsOverride = Self.configuredWSBaseURL()
        let relayClient: URLSessionRelayClient
        do {
            relayClient = try URLSessionRelayClient(baseURL: baseURL, wsBaseURLOverride: wsOverride)
        } catch {
            relayClient = try! URLSessionRelayClient(baseURL: AgentAccessConstants.defaultRelayURL)
        }

        let loopbackHandler = MacAppLoopbackHandler()
        let coordinator = AppCoordinator(
            keychain: SystemKeychainStore(),
            relayClient: relayClient,
            subscriptionController: StoreKitSubscriptionManager(relayClient: relayClient),
            loopbackHandler: loopbackHandler,
            platform: .macos,
            deviceName: Host.current().localizedName ?? "Mac"
        )
        // UserNotifications requires an app bundle.
        if Bundle.main.bundleURL.pathExtension == "app" {
            pushCoordinator = MacPushNotificationCoordinator(
                coordinator: coordinator,
                awaitInitialRestore: { [weak self] in await self?.initialRestoreTask?.value },
                surfacePendingRequests: { [weak self] requestID in
                    self?.surfacePendingRequestsFromNotification(requestID: requestID)
                }
            )
        }
        let launchAtLoginManager = LaunchAtLoginManager()
        let authCoordinator = AppleAuthCoordinator()
        let presenceMonitor = MacPresenceMonitor(coordinator: coordinator)
        let floatingPanelController = FloatingPanelController(
            coordinator: coordinator,
            onDisplayedUnlockedRequests: { [weak self] shownIDs in
                self?.acknowledgePanelDelivery(shownIDs)
            }
        )
        let menuBarController = MenuBarController(
            coordinator: coordinator,
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator,
            onOpenWelcome: { [weak self] in
                guard let self, self.hasCompletedInitialRestore else { return }
                self.showWelcome()
            },
            onReauthenticate: { [weak self] in self?.reauthenticateForAccountDeletion() },
            onShowRequests: { [weak self] in self?.acknowledgeVisibleQueue() }
        )

        self.coordinator = coordinator
        self.launchAtLoginManager = launchAtLoginManager
        self.authCoordinator = authCoordinator
        self.loopbackHandler = loopbackHandler
        self.presenceMonitor = presenceMonitor
        self.floatingPanelController = floatingPanelController
        self.menuBarController = menuBarController

        coordinator.startTransactionListener()
        presenceMonitor.startMonitoring()

        activeObserverToken = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                await self?.handleWakeOrActivation()
            }
        }
        wakeObserverToken = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                await self?.handleWakeOrActivation()
            }
        }

        initialRestoreTask = Task { [weak self] in
            await coordinator.restoreExistingSession()
            guard !Task.isCancelled, let self else { return }
            self.hasCompletedInitialRestore = true
            self.startObservingCoordinator(coordinator)
            self.syncUIWithCoordinator()
            if !coordinator.isSignedIn {
                self.showWelcome()
            }
        }
    }

    public func application(
        _ application: NSApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        Task { await pushCoordinator?.didRegisterForRemoteNotifications(deviceToken: deviceToken) }
    }

    public func application(
        _ application: NSApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        DiagnosticLog.warning("mac.push", "apns_register_failed", fields: ["error": error.localizedDescription])
    }

    public func application(
        _ application: NSApplication,
        didReceiveRemoteNotification userInfo: [String: Any]
    ) {
        Task { await pushCoordinator?.didReceiveRemoteNotification(userInfo: userInfo) }
    }

    private func cancelTasks() {
        initialRestoreTask?.cancel()
        initialRestoreTask = nil
        pushRegistrationTask?.cancel()
        pushRegistrationTask = nil
        accountKeyRetryTask?.cancel()
        accountKeyRetryTask = nil
        observationTask?.cancel()
        observationTask = nil
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        cancelTasks()
        presenceMonitor?.disconnectForTermination()

        let handler = loopbackHandler
        Task { @MainActor in
            await handler?.cancelActiveListeners()
            NSApp.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    public func applicationWillTerminate(_ notification: Notification) {
        if let activeObserverToken {
            NotificationCenter.default.removeObserver(activeObserverToken)
            self.activeObserverToken = nil
        }
        if let wakeObserverToken {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserverToken)
            self.wakeObserverToken = nil
        }
        cancelTasks()
        let handler = loopbackHandler
        Task {
            await handler?.cancelActiveListeners()
        }
        presenceMonitor?.handleWillTerminate()
        presenceMonitor?.stopMonitoring()
        #if DEBUG
        if !isRenderingDebugScene { coordinator?.stopTransactionListener() }
        #else
        coordinator?.stopTransactionListener()
        #endif
        menuBarController?.removeStatusItem()
    }

    public func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        menuBarController?.showPopover()
        return false
    }

    @objc func openMenuSettings(_ sender: Any?) {
        guard menuBarController?.isFocused == true else { return }
        menuBarController?.openSettings()
    }

    private func surfacePendingRequestsFromNotification(requestID: String?) {
        guard coordinator?.isSignedIn == true else {
            showWelcome()
            return
        }
        syncUIWithCoordinator()
        let menu = menuBarController
        if let floatingPanelController, floatingPanelController.isVisible {
            let expanded: Bool
            if let requestID {
                expanded = floatingPanelController.expand(requestID: requestID)
            } else if coordinator?.activeSession != nil {
                floatingPanelController.expand()
                expanded = true
            } else {
                expanded = false
            }
            if expanded {
                menu?.returnToRequests(show: false)
                menu?.closePopover()
                floatingPanelController.panel.makeKey()
                return
            }
        }
        menu?.returnToRequests(show: true)
    }

    @discardableResult
    private func showWelcome(fixture: Bool = false) -> NSWindow? {
        guard let coordinator, let authCoordinator, fixture || !coordinator.isSignedIn else { return nil }
        if let welcomeWindow {
            welcomeWindow.makeKeyAndOrderFront(nil)
            NSApp.activate()
            return welcomeWindow
        }

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 400, height: 300),
            styleMask: [.titled, .closable], backing: .buffered, defer: false
        )
        window.title = "Agent Access"
        window.isReleasedWhenClosed = false
        window.contentViewController = NSHostingController(rootView: MacSignInView(
            coordinator: coordinator, authCoordinator: authCoordinator, fixture: fixture
        ))
        window.center()
        welcomeWindow = window
        authCoordinator.setAnchorWindow(window)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        return window
    }

    private func reauthenticateForAccountDeletion() {
        guard let coordinator, let authCoordinator, let menuBarController,
              coordinator.isSignedIn, reauthWindow == nil else { return }
        let returnPath = menuBarController.navigation.path
        let window = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 360, height: 104),
            styleMask: [.titled], backing: .buffered, defer: false
        )
        window.title = "Delete Account"
        let hosting = NSHostingController(rootView: VStack(spacing: 10) {
            ProgressView()
                .controlSize(.small)
            Text("Waiting for Sign in with Apple…")
        }.frame(width: 360, height: 104))
        hosting.sizingOptions = []
        window.contentViewController = hosting
        window.center()
        reauthWindow = window
        menuBarController.closePopover()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        authCoordinator.setAnchorWindow(window)
        Task {
            await authCoordinator.reauthenticateAndDeleteAccount(using: coordinator)
            window.close()
            self.reauthWindow = nil
            if coordinator.isSignedIn {
                authCoordinator.setAnchorWindow(nil)
                menuBarController.showPath(returnPath)
            }
        }
    }

    private func acknowledgeVisibleQueue() {
        guard menuBarController?.isShowingRequests == true, let coordinator else { return }
        presenceMonitor?.markRequestsDisplayed(coordinator.requests.filter { $0.state == .pending })
    }

    private func acknowledgePanelDelivery(_ ids: [String]) {
        // The panel reports only its own visible requests, independently of the popover.
        guard let coordinator else { return }
        let shown = Set(ids)
        presenceMonitor?.markRequestsDisplayed(coordinator.requests.filter { shown.contains($0.id) && $0.state == .pending })
    }

    private func handleWakeOrActivation() async {
        guard hasCompletedInitialRestore, coordinator?.isSignedIn == true else { return }
        presenceMonitor?.handleWakeOrActivation()
        await pushCoordinator?.reregisterOrSyncIfNeeded()
    }

    private func startObservingCoordinator(_ coordinator: AppCoordinator) {
        observationTask?.cancel()
        observationTask = Task { [weak self] in
            while !Task.isCancelled {
                let changeStream = AsyncStream<Void> { continuation in
                    withObservationTracking {
                        _ = coordinator.requests
                        _ = coordinator.activeSession
                        _ = coordinator.isSignedIn
                        _ = coordinator.accountKeyReady
                        _ = coordinator.accountKeySyncPending
                        _ = self?.presenceMonitor?.isSocketConnected
                    } onChange: {
                        continuation.yield()
                        continuation.finish()
                    }
                }
                self?.syncUIWithCoordinator()
                for await _ in changeStream {
                    break
                }
            }
        }
    }

    private func syncUIWithCoordinator() {
        guard let coordinator else { return }
        menuBarController?.updateBadge(pendingCount: coordinator.pendingCount)
        presenceMonitor?.syncPendingRequests(coordinator.requests)
        floatingPanelController?.update(
            requests: coordinator.requests,
            activeSession: coordinator.activeSession
        )

        let currentSession = coordinator.activeSession
        let isSessionActive = coordinator.isSignedIn
            && currentSession != nil
            && currentSession?.isCompleted == false
            && currentSession?.isFailed == false
        let currentSessionID = isSessionActive ? currentSession?.sessionInstanceID : nil
        if lastPresentedSessionInstanceID != currentSession?.sessionInstanceID {
            lastPresentedSessionInstanceID = currentSession?.sessionInstanceID
            menuBarController?.resizeForSessionChange()
            if currentSession?.isTestSession == true, isSessionActive {
                menuBarController?.closePopover()
                floatingPanelController?.expand()
            }
        }
        acknowledgeVisibleQueue()
        let signedInTransition = !wasSignedIn && coordinator.isSignedIn
        let signedOutTransition = wasSignedIn && !coordinator.isSignedIn
        let isSocketConnected = presenceMonitor?.isSocketConnected ?? false
        let socketConnectedTransition = !wasSocketConnected && isSocketConnected
        let sessionEndedOrChanged = lastObservedSessionInstanceID != nil && lastObservedSessionInstanceID != currentSessionID
        if signedOutTransition || sessionEndedOrChanged {
            let handler = loopbackHandler
            Task {
                await handler?.cancelActiveListeners()
            }
        }
        if signedInTransition || signedOutTransition {
            presenceMonitor?.updateConnectionLifecycle()
            pushRegistrationTask?.cancel()
            if signedInTransition {
                let shouldShowRequests = welcomeWindow?.isVisible == true
                welcomeWindow?.close()
                welcomeWindow = nil
                authCoordinator?.setAnchorWindow(nil)
                if shouldShowRequests { menuBarController?.returnToRequests(show: true) }
                pushRegistrationTask = Task { [pushCoordinator] in
                    await pushCoordinator?.requestAuthorizationAndRegister()
                }
            } else {
                menuBarController?.closePopover()
                menuBarController?.returnToRequests(show: false)
                floatingPanelController?.hide()
                showWelcome()
                pushRegistrationTask = nil
                pushCoordinator?.resetSyncedToken()
            }
        } else if socketConnectedTransition && coordinator.isSignedIn {
            Task { await pushCoordinator?.reregisterOrSyncIfNeeded() }
        }
        lastObservedSessionInstanceID = currentSessionID
        wasSignedIn = coordinator.isSignedIn
        wasSocketConnected = isSocketConnected

        if hasCompletedInitialRestore && coordinator.isSignedIn {
            presenceMonitor?.updateConnectionLifecycle()
        }

        updateAccountKeyRetryLoop(
            needsRetry: hasCompletedInitialRestore
                && coordinator.isSignedIn
                && (!coordinator.accountKeyReady || coordinator.accountKeySyncPending)
        )
    }

    private func updateAccountKeyRetryLoop(needsRetry: Bool) {
        if !needsRetry {
            accountKeyRetryTask?.cancel()
            accountKeyRetryTask = nil
            return
        }
        guard accountKeyRetryTask == nil else { return }
        accountKeyRetryTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let coordinator = self?.coordinator,
                      coordinator.isSignedIn,
                      (!coordinator.accountKeyReady || coordinator.accountKeySyncPending) else {
                    return
                }
                await coordinator.retryAccountKeySync()
                if Task.isCancelled { return }
                if coordinator.accountKeyReady && !coordinator.accountKeySyncPending {
                    try? await coordinator.refreshRequests()
                    return
                }
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    public static func configuredRelayURL(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        userDefaults: UserDefaults = .standard
    ) -> URL {
        #if DEBUG
        if let rawEnv = environment[relayURLEnvKey],
           let parsedEnv = URL(string: rawEnv),
           let validatedEnv = try? RelayURLValidator.validateHTTPBaseURL(parsedEnv) {
            return validatedEnv
        }
        if let rawDefaults = userDefaults.string(forKey: relayURLDefaultsKey),
           let parsedDefaults = URL(string: rawDefaults),
           let validatedDefaults = try? RelayURLValidator.validateHTTPBaseURL(parsedDefaults) {
            return validatedDefaults
        }
        #else
        _ = environment
        _ = userDefaults
        #endif
        return AgentAccessConstants.defaultRelayURL
    }

    public static func configuredWSBaseURL(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        userDefaults: UserDefaults = .standard
    ) -> URL? {
        #if DEBUG
        if let rawEnv = environment[wsURLEnvKey],
           let parsedEnv = URL(string: rawEnv),
           let validatedEnv = try? RelayURLValidator.validateWSBaseURL(parsedEnv) {
            return validatedEnv
        }
        if let rawDefaults = userDefaults.string(forKey: wsURLDefaultsKey),
           let parsedDefaults = URL(string: rawDefaults),
           let validatedDefaults = try? RelayURLValidator.validateWSBaseURL(parsedDefaults) {
            return validatedDefaults
        }
        #else
        _ = environment
        _ = userDefaults
        #endif
        return nil
    }
}

#if DEBUG
public enum MacDebugScene {
    case welcome, requests, history, settings, devices, addHost
    case host(id: String), device(id: String), revokeHost(id: String), revokeDevice(id: String)
    case account, plan, diagnostics, supportAndLegal, deleteAccount
    case incoming, requestPanel

    fileprivate var path: [MacPopoverPage] {
        let requests: [MacPopoverPage] = [.requests]
        let settings = requests + [.settings(.overview)]
        let devices = settings + [.devices]
        let account = settings + [.settings(.account)]
        switch self {
        case .welcome, .requests, .incoming, .requestPanel: return requests
        case .history: return requests + [.history]
        case .settings: return settings
        case .devices: return devices
        case .addHost: return devices + [.addHost]
        case .host(let id): return devices + [.device(.host(id))]
        case .device(let id): return devices + [.device(.device(id))]
        case .revokeHost(let id): return devices + [.device(.host(id)), .revoke(.host(id))]
        case .revokeDevice(let id): return devices + [.device(.device(id)), .revoke(.device(id))]
        case .account: return account
        case .plan: return account + [.plan]
        case .diagnostics: return settings + [.settings(.diagnostics)]
        case .supportAndLegal: return settings + [.settings(.supportAndLegal)]
        case .deleteAccount: return account + [.settings(.deleteAccount)]
        }
    }
}

private struct CaptureLaunchAtLoginController: LaunchAtLoginControlling {
    var status: SMAppService.Status { .enabled }
    func register() throws {}
    func unregister() throws {}
}

extension MacAppDelegate {
    /// Presents production views using a caller-owned fixture before normal application setup.
    @discardableResult
    func showDebugScene(_ scene: MacDebugScene, coordinator: AppCoordinator) async throws -> NSWindow? {
        precondition(self.coordinator == nil || isRenderingDebugScene, "Load the fixture before normal startup.")
        isRenderingDebugScene = true
        welcomeWindow?.close()
        welcomeWindow = nil
        menuBarController?.removeStatusItem()
        menuBarController = nil
        floatingPanelController?.hide()
        floatingPanelController = nil
        self.coordinator = coordinator
        let auth = AppleAuthCoordinator()
        let login = LaunchAtLoginManager(controller: CaptureLaunchAtLoginController())
        authCoordinator = auth
        launchAtLoginManager = login
        let menu = MenuBarController(
            coordinator: coordinator, launchAtLoginManager: login, authCoordinator: auth,
            onOpenWelcome: { [weak self] in self?.showWelcome(fixture: true) }, fixture: true
        )
        menuBarController = menu

        switch scene {
        case .welcome:
            return showWelcome(fixture: true)
        case .incoming, .requestPanel:
            let panel = FloatingPanelController(coordinator: coordinator, fixture: true)
            floatingPanelController = panel
            panel.update(requests: coordinator.requests, activeSession: coordinator.activeSession)
            if case .requestPanel = scene, panel.isVisible { panel.expand() }
            return panel.isVisible ? panel.panel : nil
        default:
            guard coordinator.isSignedIn else { return nil }
            // AppKit gives the button real bounds while its status window is still zero-height.
            for _ in 0..<100 {
                if let anchor = menu.statusItem.button?.window, anchor.isVisible,
                   anchor.screen != nil, !anchor.frame.isEmpty { break }
                try await Task.sleep(for: .milliseconds(50))
            }
            guard let anchor = menu.statusItem.button?.window, anchor.isVisible,
                  anchor.screen != nil, !anchor.frame.isEmpty else {
                fatalError("No menu bar anchor. Check available menu bar space and the active display.")
            }
            menu.popover.appearance = NSApp.appearance
            menu.showPath(scene.path)
            for _ in 0..<100 {
                if menu.popover.isShown, let window = menu.popover.contentViewController?.view.window { return window }
                try await Task.sleep(for: .milliseconds(50))
            }
            return nil
        }
    }
}
#endif

@main
@MainActor
public enum AgentAccessMacApp {
    public static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = MacAppDelegate()
        app.delegate = delegate

        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        mainMenu.addItem(appItem)
        let appMenu = NSMenu()
        let settings = NSMenuItem(
            title: "Settings…", action: #selector(MacAppDelegate.openMenuSettings(_:)), keyEquivalent: ","
        )
        settings.target = delegate
        appMenu.addItem(settings)
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Quit Agent Access", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu

        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)
        app.mainMenu = mainMenu

        withExtendedLifetime(delegate) { app.run() }
    }
}
