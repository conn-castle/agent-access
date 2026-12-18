import AgentAccessKit
import AgentAccessProtocol
import AppKit
import AuthenticationServices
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

    public init(coordinator: AppCoordinator, authCoordinator: AppleAuthCoordinator) {
        self.coordinator = coordinator
        self.authCoordinator = authCoordinator
    }

    public var body: some View {
        VStack(spacing: 18) {
            Spacer(minLength: 8)

            Image(systemName: "lock.shield.fill")
                .font(.system(size: 46))
                .foregroundStyle(.tint)

            Text("Agent Access")
                .font(.title2.bold())

            Text("When an AI agent needs you to sign in, get the request here and finish it in seconds. End-to-end encrypted.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 320)

            AppleSignInButton {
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

public struct MacSettingsContainerView: View {
    @Bindable private var coordinator: AppCoordinator
    @Bindable private var launchAtLoginManager: LaunchAtLoginManager
    @Bindable private var authCoordinator: AppleAuthCoordinator
    private let onStartedTestSession: () -> Void

    @State private var showPaywall = false

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onStartedTestSession: @escaping () -> Void = {}
    ) {
        self.coordinator = coordinator
        self.launchAtLoginManager = launchAtLoginManager
        self.authCoordinator = authCoordinator
        self.onStartedTestSession = onStartedTestSession
    }

    public var body: some View {
        SettingsView(
            coordinator: coordinator,
            onShowPaywall: { showPaywall = true },
            onStartedTestSession: onStartedTestSession,
            onRequestDeleteAccountReauth: {
                Task {
                    await authCoordinator.reauthenticateAndDeleteAccount(using: coordinator)
                }
            },
            leadingSections: {
                Section("General") {
                    Toggle(
                        "Launch at Login",
                        isOn: Binding(
                            get: { launchAtLoginManager.isEnabled },
                            set: { launchAtLoginManager.setEnabled($0) }
                        )
                    )

                    if launchAtLoginManager.requiresApproval {
                        Text("Approve Agent Access in System Settings → General → Login Items.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    if let error = launchAtLoginManager.lastError {
                        Text(error)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
            }
        )
        .onAppear {
            launchAtLoginManager.refresh()
        }
        .alert("Account Deletion Failed", isPresented: Binding(
            get: { authCoordinator.lastAuthError != nil },
            set: { if !$0 { authCoordinator.lastAuthError = nil } }
        )) {
            Button("OK", role: .cancel) {
                authCoordinator.lastAuthError = nil
            }
        } message: {
            Text(authCoordinator.lastAuthError ?? "")
        }
        .sheet(isPresented: $showPaywall) {
            NavigationStack {
                PaywallView(coordinator: coordinator) {
                    showPaywall = false
                }
            }
            .frame(minWidth: 420, minHeight: 500)
        }
    }
}

@MainActor
@Observable
public final class MacMainWindowRouter {
    public var selectedTab: MacNavigationTab? = .requests
    public var showAddHostSheet: Bool = false
    public var showPaywallSheet: Bool = false

    public init() {}

    public func navigate(to destination: MacWindowDestination) {
        switch destination {
        case .tab(let tab):
            selectedTab = tab
        case .addHost:
            selectedTab = .devices
            showAddHostSheet = true
        case .paywall:
            selectedTab = .settings
            showPaywallSheet = true
        }
    }
}

public struct MacMainContentView: View {
    @Bindable private var coordinator: AppCoordinator
    private let launchAtLoginManager: LaunchAtLoginManager
    private let authCoordinator: AppleAuthCoordinator
    @Bindable private var router: MacMainWindowRouter

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        router: MacMainWindowRouter = MacMainWindowRouter()
    ) {
        self.coordinator = coordinator
        self.launchAtLoginManager = launchAtLoginManager
        self.authCoordinator = authCoordinator
        self.router = router
    }

    public var body: some View {
        Group {
            if !coordinator.isSignedIn {
                MacSignInView(coordinator: coordinator, authCoordinator: authCoordinator)
            } else {
                NavigationSplitView {
                    List(MacNavigationTab.allCases, selection: $router.selectedTab) { tab in
                        Label(tab.rawValue, systemImage: tab.systemImage)
                            .badge(tab == .requests ? coordinator.pendingCount : 0)
                            .tag(tab)
                    }
                    .navigationSplitViewColumnWidth(min: 170, ideal: 190)
                } detail: {
                    detailView(for: router.selectedTab ?? .requests)
                }
            }
        }
        .frame(minWidth: 680, minHeight: 500)
        .sheet(isPresented: $router.showAddHostSheet) {
            NavigationStack {
                AddHostView(
                    coordinator: coordinator,
                    onPaired: { _ in
                        router.showAddHostSheet = false
                    }
                )
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            router.showAddHostSheet = false
                        }
                    }
                }
            }
            .frame(minWidth: 440, minHeight: 360)
        }
        .sheet(isPresented: $router.showPaywallSheet) {
            NavigationStack {
                PaywallView(coordinator: coordinator) {
                    router.showPaywallSheet = false
                }
            }
            .frame(minWidth: 420, minHeight: 500)
        }
    }

    @ViewBuilder
    private func detailView(for tab: MacNavigationTab) -> some View {
        switch tab {
        case .requests:
            VStack(spacing: 0) {
                if coordinator.activeSession == nil && launchAtLoginManager.shouldShowOnboardingPrompt {
                    LaunchAtLoginPromptBanner(launchAtLoginManager: launchAtLoginManager)
                        .padding(.horizontal, 16)
                        .padding(.top, 12)
                }
                RequestListView(
                    coordinator: coordinator,
                    onAddHost: { router.navigate(to: .addHost) },
                    onShowPaywall: { router.navigate(to: .paywall) }
                )
            }
        case .devices:
            DevicesView(
                coordinator: coordinator,
                onAddHost: { router.showAddHostSheet = true }
            )
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        router.showAddHostSheet = true
                    } label: {
                        Label("Add Host", systemImage: "plus")
                    }
                }
            }
        case .settings:
            MacSettingsContainerView(
                coordinator: coordinator,
                launchAtLoginManager: launchAtLoginManager,
                authCoordinator: authCoordinator,
                onStartedTestSession: {
                    router.selectedTab = .requests
                }
            )
        }
    }
}

@MainActor
public final class MacMainWindowController {
    private var window: NSWindow?
    private let coordinator: AppCoordinator
    private let launchAtLoginManager: LaunchAtLoginManager
    private let authCoordinator: AppleAuthCoordinator
    public let router = MacMainWindowRouter()

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator
    ) {
        self.coordinator = coordinator
        self.launchAtLoginManager = launchAtLoginManager
        self.authCoordinator = authCoordinator
    }

    public func showWindow(destination: MacWindowDestination? = nil) {
        if let destination {
            router.navigate(to: destination)
        }
        if let existing = window {
            existing.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            authCoordinator.setAnchorWindow(existing)
            return
        }

        let contentView = MacMainContentView(
            coordinator: coordinator,
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator,
            router: router
        )
        let hostingController = NSHostingController(rootView: contentView)
        let createdWindow = NSWindow(contentViewController: hostingController)
        createdWindow.title = "Agent Access"
        createdWindow.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        createdWindow.setContentSize(NSSize(width: 760, height: 540))
        createdWindow.center()
        createdWindow.isReleasedWhenClosed = false
        self.window = createdWindow

        createdWindow.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        authCoordinator.setAnchorWindow(createdWindow)
    }
}

@MainActor
public final class MacAppDelegate: NSObject, NSApplicationDelegate {
    private static let relayURLDefaultsKey = "agentAccessRelayURL"
    private static let relayURLEnvKey = "AGENT_ACCESS_RELAY_URL"
    private static let wsURLDefaultsKey = "agentAccessWSURL"
    private static let wsURLEnvKey = "AGENT_ACCESS_WS_URL"

    public let pushCoordinator = MacPushNotificationCoordinator()

    public private(set) var coordinator: AppCoordinator?
    public private(set) var launchAtLoginManager: LaunchAtLoginManager?
    public private(set) var authCoordinator: AppleAuthCoordinator?
    public private(set) var presenceMonitor: MacPresenceMonitor?
    public private(set) var loopbackHandler: MacAppLoopbackHandler?
    public private(set) var floatingPanelController: FloatingPanelController?
    public private(set) var menuBarController: MenuBarController?
    public private(set) var mainWindowController: MacMainWindowController?

    private var initialRestoreTask: Task<Void, Never>?
    private var pushRegistrationTask: Task<Void, Never>?
    private var observationTask: Task<Void, Never>?
    private var accountKeyRetryTask: Task<Void, Never>?
    private var activeObserverToken: NSObjectProtocol?
    private var wakeObserverToken: NSObjectProtocol?
    private var hasCompletedInitialRestore = false
    private var lastObservedSessionInstanceID: UUID?
    private var wasSignedIn = false
    private var wasSocketConnected = false

    public func applicationDidFinishLaunching(_ notification: Notification) {
        pushCoordinator.configureDelegate()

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
        let launchAtLoginManager = LaunchAtLoginManager()
        let authCoordinator = AppleAuthCoordinator()
        let mainWindowController = MacMainWindowController(
            coordinator: coordinator,
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator
        )
        let presenceMonitor = MacPresenceMonitor(coordinator: coordinator)
        let floatingPanelController = FloatingPanelController(
            coordinator: coordinator,
            onDisplayedUnlockedRequests: { [weak presenceMonitor, weak coordinator] shownIDs in
                guard let coordinator else {
                    presenceMonitor?.markRequestsDisplayed(shownIDs)
                    return
                }
                let pendingByID = Dictionary(
                    uniqueKeysWithValues: coordinator.requests
                        .filter { $0.state == .pending }
                        .map { ($0.id, $0) }
                )
                presenceMonitor?.markRequestsDisplayed(shownIDs.compactMap { pendingByID[$0] })
            }
        )
        let menuBarController = MenuBarController(
            coordinator: coordinator,
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator,
            onOpenMainWindow: { [weak mainWindowController] destination in
                mainWindowController?.showWindow(destination: destination)
            },
            onPopoverVisibilityChanged: { [weak presenceMonitor, weak coordinator] isVisible in
                guard isVisible, let coordinator else { return }
                let pendingRequests = coordinator.requests.filter { $0.state == .pending }
                if !pendingRequests.isEmpty {
                    presenceMonitor?.markRequestsDisplayed(pendingRequests)
                }
            }
        )

        self.coordinator = coordinator
        self.launchAtLoginManager = launchAtLoginManager
        self.authCoordinator = authCoordinator
        self.loopbackHandler = loopbackHandler
        self.mainWindowController = mainWindowController
        self.presenceMonitor = presenceMonitor
        self.floatingPanelController = floatingPanelController
        self.menuBarController = menuBarController

        pushCoordinator.attach(
            coordinator: coordinator,
            awaitInitialRestore: { [weak self] in
                await self?.initialRestoreTask?.value
            },
            onSurfacePendingRequests: { [weak self] in
                self?.surfacePendingRequestsFromNotification()
            }
        )

        coordinator.startTransactionListener()
        presenceMonitor.startMonitoring()

        activeObserverToken = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleApplicationDidBecomeActive()
            }
        }
        wakeObserverToken = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleSystemDidWake()
            }
        }

        initialRestoreTask = Task { [weak self] in
            await coordinator.restoreExistingSession()
            guard let self else { return }
            self.hasCompletedInitialRestore = true
            self.startObservingCoordinator(coordinator)
            self.syncUIWithCoordinator()
            if !coordinator.isSignedIn {
                mainWindowController.showWindow()
            }
        }
    }

    public func application(
        _ application: NSApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        pushCoordinator.didRegisterForRemoteNotifications(deviceToken: deviceToken)
    }

    public func application(
        _ application: NSApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        pushCoordinator.didFailToRegisterForRemoteNotifications(error: error)
    }

    public func application(
        _ application: NSApplication,
        didReceiveRemoteNotification userInfo: [String: Any]
    ) {
        guard MacPushNotificationCoordinator.isSilentClearNotification(userInfo) else { return }
        Task { @MainActor [weak self] in
            await self?.pushCoordinator.handleSilentClearNotification()
        }
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        initialRestoreTask?.cancel()
        initialRestoreTask = nil
        pushRegistrationTask?.cancel()
        pushRegistrationTask = nil
        accountKeyRetryTask?.cancel()
        accountKeyRetryTask = nil
        observationTask?.cancel()
        observationTask = nil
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
        initialRestoreTask?.cancel()
        initialRestoreTask = nil
        pushRegistrationTask?.cancel()
        pushRegistrationTask = nil
        accountKeyRetryTask?.cancel()
        accountKeyRetryTask = nil
        observationTask?.cancel()
        observationTask = nil
        let handler = loopbackHandler
        Task {
            await handler?.cancelActiveListeners()
        }
        presenceMonitor?.handleWillTerminate()
        presenceMonitor?.stopMonitoring()
        coordinator?.stopTransactionListener()
    }

    func surfacePendingRequestsFromNotification(
        activateApp: @MainActor () -> Void = { NSApp.activate(ignoringOtherApps: true) }
    ) {
        syncUIWithCoordinator()
        activateApp()
        guard let coordinator, coordinator.isSignedIn else {
            mainWindowController?.showWindow()
            return
        }
        let hasVisibleRequests = !FloatingPanelController.visiblePanelRequests(from: coordinator.requests).isEmpty
            || coordinator.activeSession != nil
        if hasVisibleRequests, let floatingPanelController {
            floatingPanelController.expand()
            floatingPanelController.panel.makeKeyAndOrderFront(nil)
        } else if let menuBarController, menuBarController.statusItem.button != nil {
            menuBarController.showPopover()
        } else {
            mainWindowController?.showWindow(destination: .tab(.requests))
        }
    }

    private func handleApplicationDidBecomeActive() {
        guard hasCompletedInitialRestore, let coordinator, coordinator.isSignedIn else { return }
        presenceMonitor?.handleWakeOrActivation()
        Task { [weak self] in
            await self?.pushCoordinator.reregisterOrSyncIfNeeded()
        }
    }

    private func handleSystemDidWake() {
        guard hasCompletedInitialRestore, let coordinator, coordinator.isSignedIn else { return }
        presenceMonitor?.handleWakeOrActivation()
        Task { [weak self] in
            await self?.pushCoordinator.reregisterOrSyncIfNeeded()
        }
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
        }
        if signedOutTransition {
            pushRegistrationTask?.cancel()
            pushRegistrationTask = nil
            pushCoordinator.resetSyncedToken()
        } else if signedInTransition {
            pushRegistrationTask?.cancel()
            pushRegistrationTask = Task { [weak self] in
                guard let self else { return }
                await self.pushCoordinator.requestAuthorizationAndRegister()
                await self.pushCoordinator.syncTokenIfPossible()
            }
        } else if socketConnectedTransition && coordinator.isSignedIn {
            Task { [weak self] in
                await self?.pushCoordinator.reregisterOrSyncIfNeeded()
            }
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

@main
public struct AgentAccessMacApp: App {
    @NSApplicationDelegateAdaptor(MacAppDelegate.self) private var appDelegate

    public init() {}

    public var body: some Scene {
        Settings {
            if let coordinator = appDelegate.coordinator,
               let launchAtLoginManager = appDelegate.launchAtLoginManager,
               let authCoordinator = appDelegate.authCoordinator {
                MacSettingsContainerView(
                    coordinator: coordinator,
                    launchAtLoginManager: launchAtLoginManager,
                    authCoordinator: authCoordinator,
                    onStartedTestSession: {
                        appDelegate.mainWindowController?.showWindow(destination: .tab(.requests))
                    }
                )
                .frame(minWidth: 460, minHeight: 520)
            } else {
                Text("Agent Access")
                    .padding()
            }
        }
    }
}
