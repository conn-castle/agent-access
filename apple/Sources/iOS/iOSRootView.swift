import AgentAccessKit
import AgentAccessProtocol
import AuthenticationServices
import SwiftUI
import UIKit

public enum iOSTab: Hashable, Sendable {
    case requests
    case history
    case devices
    case settings
}

@MainActor
final class SessionBackgroundTaskKeeper {
    private var taskID: UIBackgroundTaskIdentifier = .invalid

    func setActive(_ active: Bool) {
        if active {
            guard taskID == .invalid else { return }
            let id = UIApplication.shared.beginBackgroundTask(withName: "AgentAccessLiveSession") { [weak self] in
                Task { @MainActor [weak self] in
                    DiagnosticLog.warning("ios.lifecycle", "bg_task_expired")
                    self?.endIfNeeded()
                }
            }
            if id != .invalid {
                taskID = id
                DiagnosticLog.info("ios.lifecycle", "bg_task_begin")
            }
        } else {
            endIfNeeded()
        }
    }

    private func endIfNeeded() {
        guard taskID != .invalid else { return }
        let ending = taskID
        taskID = .invalid
        UIApplication.shared.endBackgroundTask(ending)
        DiagnosticLog.info("ios.lifecycle", "bg_task_end")
    }
}

public struct iOSRootView: View {
    @Bindable private var coordinator: AppCoordinator
    @Bindable private var safariAuthController: SafariAuthController
    @Bindable private var pushCoordinator: PushNotificationCoordinator

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorScheme) private var colorScheme

    @State private var selectedTab: iOSTab = .requests
    @State private var selectedRequestID: String?
    @State private var requestColumns: NavigationSplitViewVisibility = .all

    private var runsLifecycleSideEffects = true
    @State private var showAddHost = false
    @State private var showQRScanner = false
    @State private var scannedPairingCode: String?
    @State private var showPaywall = false
    @State private var signInError: String?
    @State private var deleteAccountError: String?

    @State private var appleAuthService = AppleAuthorizationService()
    @State private var foregroundRefreshTask: Task<Void, Never>?
    @State private var backgroundTaskKeeper = SessionBackgroundTaskKeeper()

    public init(
        coordinator: AppCoordinator,
        safariAuthController: SafariAuthController,
        pushCoordinator: PushNotificationCoordinator
    ) {
        self.coordinator = coordinator
        self.safariAuthController = safariAuthController
        self.pushCoordinator = pushCoordinator
    }

    #if DEBUG
    public struct CaptureConfiguration {
        public let tab: iOSTab
        public let requestID: String?

        public init(tab: iOSTab = .requests, requestID: String? = nil) {
            self.tab = tab
            self.requestID = requestID
        }
    }

    public init(
        coordinator: AppCoordinator,
        safariAuthController: SafariAuthController,
        pushCoordinator: PushNotificationCoordinator,
        capture: CaptureConfiguration
    ) {
        self.init(coordinator: coordinator, safariAuthController: safariAuthController, pushCoordinator: pushCoordinator)
        runsLifecycleSideEffects = false
        _showAddHost = State(initialValue: CaptureScenario.current?.scene == "pairing")
        _showPaywall = State(initialValue: CaptureScenario.current?.scene == "plan")
        _selectedTab = State(initialValue: capture.tab)
        _selectedRequestID = State(initialValue: capture.requestID)
    }
    #endif

    public var body: some View {
        Group {
            if coordinator.isSignedIn {
                signedInTabView
            } else {
                signInView
            }
        }
        .onAppear {
            guard runsLifecycleSideEffects else { return }
            pushCoordinator.attach(coordinator: coordinator, onOpenPendingList: returnToRequests)
        }
        .onChange(of: scenePhase) { _, newPhase in
            guard runsLifecycleSideEffects else { return }
            foregroundRefreshTask?.cancel()
            foregroundRefreshTask = nil
            if newPhase == .active {
                foregroundRefreshTask = Task {
                    await handleScenePhaseChange(newPhase)
                }
            } else {
                Task {
                    await handleScenePhaseChange(newPhase)
                }
            }
        }
        .onChange(of: coordinator.activeSession?.sessionInstanceID) { _, newSessionID in
            if newSessionID != nil {
                selectedRequestID = nil
            }
            syncActiveSessionSideEffects(sessionInstanceID: newSessionID)
        }
        .onChange(of: coordinator.requests.map(\.id)) { oldIDs, newIDs in
            if let id = selectedRequestID, oldIDs.contains(id), !newIDs.contains(id) {
                selectedRequestID = nil
            }
        }
        .onChange(of: coordinator.activeSession?.isCompleted) { _, _ in
            syncActiveSessionSideEffects(sessionInstanceID: coordinator.activeSession?.sessionInstanceID)
        }
        .onChange(of: coordinator.activeSession?.isFailed) { _, _ in
            syncActiveSessionSideEffects(sessionInstanceID: coordinator.activeSession?.sessionInstanceID)
        }
        .onChange(of: coordinator.isSignedIn) { _, signedIn in
            if signedIn {
                if runsLifecycleSideEffects {
                    Task { await pushCoordinator.syncTokenIfPossible() }
                }
            } else {
                if runsLifecycleSideEffects {
                    pushCoordinator.resetSyncedToken()
                    syncActiveSessionSideEffects(sessionInstanceID: nil)
                }
                returnToRequests()
            }
        }
    }

    private func syncActiveSessionSideEffects(sessionInstanceID: UUID?) {
        guard runsLifecycleSideEffects else { return }
        let isCompleted = coordinator.activeSession?.isCompleted ?? false
        let isFailed = coordinator.activeSession?.isFailed ?? false
        safariAuthController.syncActiveSession(
            sessionInstanceID: sessionInstanceID,
            isCompleted: isCompleted,
            isFailed: isFailed
        )
        let isLiveRunning = (sessionInstanceID != nil && !isCompleted && !isFailed)
        backgroundTaskKeeper.setActive(isLiveRunning)
    }

    // MARK: - Scene & Foreground Lifecycle

    func handleScenePhaseChange(_ newPhase: ScenePhase) async {
        guard runsLifecycleSideEffects else { return }
        DiagnosticLog.info("ios.lifecycle", "scene_phase_change", fields: [
            "phase": "\(newPhase)",
            "signed_in": coordinator.isSignedIn ? "true" : "false",
            "has_session": coordinator.activeSession != nil ? "true" : "false",
        ])
        safariAuthController.syncActiveSession(
            sessionInstanceID: coordinator.activeSession?.sessionInstanceID,
            isCompleted: coordinator.activeSession?.isCompleted ?? false,
            isFailed: coordinator.activeSession?.isFailed ?? false
        )
        await safariAuthController.handleScenePhaseChange(newPhase)
        if newPhase == .active {
            guard !Task.isCancelled else { return }
            if coordinator.isSignedIn {
                // Refresh requests immediately without blocking behind APNs token sync.
                await refreshForegroundAccountAndRequests()
                guard !Task.isCancelled else { return }
                await pushCoordinator.refreshAuthorizationStatus()
                guard !Task.isCancelled else { return }
                await pushCoordinator.syncTokenIfPossible()
            } else {
                await pushCoordinator.refreshAuthorizationStatus()
            }
        }
    }

    func refreshForegroundAccountAndRequests() async {
        guard runsLifecycleSideEffects, !Task.isCancelled, coordinator.isSignedIn, !coordinator.isRestoringSession else { return }
        if !coordinator.accountKeyReady || coordinator.accountKeySyncPending {
            await coordinator.retryAccountKeySync()
        } else {
            do {
                try await coordinator.refreshRequests()
            } catch is CancellationError {
                return
            } catch {
                if Task.isCancelled {
                    return
                }
                DiagnosticLog.error("ios.lifecycle", "foreground_refresh_error", fields: ["error": error.localizedDescription])
                coordinator.lastError = error.localizedDescription
            }
        }
    }

    // MARK: - Views

    private var signInView: some View {
        VStack(spacing: 24) {
            Spacer()

            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(.tint)

                Text("Agent Access")
                    .font(.largeTitle.bold())

                Text("Sign in to get requests")
                    .font(.title3.weight(.semibold))

                Text("Complete agent sign-ins on your Apple devices. End-to-end encrypted.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
            }

            if let error = signInError ?? coordinator.lastError {
                StatusBanner(
                    tone: .error,
                    message: error,
                    onDismiss: {
                        signInError = nil
                        coordinator.clearError()
                    }
                )
                .padding(.horizontal, 16)
            }

            SignInWithAppleButton(.signIn) { request in
                request.requestedScopes = []
            } onCompletion: { result in
                handleSignInWithApple(result)
            }
            .signInWithAppleButtonStyle(colorScheme == .dark ? .white : .black)
            .id(colorScheme)
            .frame(height: 50)
            .frame(maxWidth: 320)
            .disabled(coordinator.isBusy || !runsLifecycleSideEffects)

            if coordinator.isBusy {
                ProgressView("Signing in…")
                    .font(.footnote)
            }

            Spacer()

            HStack(spacing: 12) {
                Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                Link("Service Terms", destination: AgentAccessConstants.serviceTermsURL)
                Link("Apple EULA", destination: AgentAccessConstants.termsOfUseURL)
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.bottom, 16)
        }
        .padding()
    }

    private var signedInTabView: some View {
        TabView(selection: $selectedTab) {
            Tab("Requests", systemImage: "checkmark.shield", value: .requests) {
                requestsTab
            }
            .badge(coordinator.pendingCount)
            .accessibilityIdentifier("tab.requests")

            Tab("History", systemImage: "clock.arrow.circlepath", value: .history) {
                HistoryView(coordinator: coordinator)
            }
            .accessibilityIdentifier("tab.history")

            Tab("Devices", systemImage: "desktopcomputer", value: .devices) {
                DevicesView(coordinator: coordinator, onAddHost: presentAddHost, refreshOnEntry: runsLifecycleSideEffects)
            }
            .accessibilityIdentifier("tab.devices")

            Tab("Settings", systemImage: "gearshape", value: .settings) {
                settingsTab
            }
            .accessibilityIdentifier("tab.settings")
        }
        .tabViewStyle(.sidebarAdaptable)
        .sheet(isPresented: $showAddHost) {
            addHostSheet
        }
        .sheet(isPresented: $showPaywall) {
            NavigationStack {
                PaywallView(coordinator: coordinator) {
                    showPaywall = false
                }
            }
        }
    }

    private var requestsTab: some View {
        WideLayoutReader { isWide in
            // An empty queue has nothing to select, so its status uses the full width.
            if isWide && (!coordinator.requests.isEmpty || coordinator.activeSession != nil) {
                NavigationSplitView(columnVisibility: $requestColumns) {
                    requestView(.splitQueue(selectedID: selectedRequestID, onSelect: selectRequest))
                        .navigationSplitViewColumnWidth(min: 230, ideal: 280, max: 330)
                } detail: {
                    requestView(.detail(selectedRequestID))
                }
                .navigationSplitViewStyle(.balanced)
            } else {
                NavigationStack {
                    requestView(.compactQueue(onSelect: selectRequest))
                        .navigationDestination(item: $selectedRequestID) { requestID in
                            requestView(.detail(requestID, showsBanners: true))
                        }
                }
            }
        }
    }

    private func selectRequest(_ requestID: String) {
        selectedRequestID = requestID
    }

    private func requestView(_ presentation: RequestListView.Presentation) -> some View {
        RequestListView(
            coordinator: coordinator,
            onAddHost: presentAddHost,
            onShowPaywall: { showPaywall = true },
            forwarderError: safariAuthController.lastForwarderError,
            onDismissForwarderError: { safariAuthController.clearForwarderError() },
            onCopyText: runsLifecycleSideEffects ? nil : { _ in true },
            presentation: presentation,
            loadsAutomatically: runsLifecycleSideEffects
        )
        .toolbarTitleDisplayMode(.inlineLarge)
    }

    private func returnToRequests() {
        selectedTab = .requests
        selectedRequestID = nil
        requestColumns = .all
        showPaywall = false
        showAddHost = false
        showQRScanner = false
        scannedPairingCode = nil
    }

    private func presentAddHost() {
        scannedPairingCode = nil
        showAddHost = true
    }

    private var addHostSheet: some View {
        NavigationStack {
            AddHostView(
                coordinator: coordinator,
                onScanQR: {
                    if runsLifecycleSideEffects { showQRScanner = true }
                },
                onPaired: { _ in
                    showAddHost = false
                },
                externalPairingInput: $scannedPairingCode
            )
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        showAddHost = false
                    }
                }
            }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { scannedCode in
                    scannedPairingCode = scannedCode
                }
            }
        }
    }

    private var settingsTab: some View {
        SettingsView(
            coordinator: coordinator,
            onShowPaywall: {
                showPaywall = true
            },
            onStartedTestSession: {
                selectedTab = .requests
            },
            onRequestDeleteAccountReauth: {
                performDeleteAccountReauth()
            }
        )
        .alert("Account Deletion Failed", isPresented: Binding(
            get: { deleteAccountError != nil },
            set: { if !$0 { deleteAccountError = nil } }
        )) {
            Button("OK", role: .cancel) {
                deleteAccountError = nil
            }
        } message: {
            Text(deleteAccountError ?? "")
        }
    }

    // MARK: - Actions

    private func handleSignInWithApple(_ result: Result<ASAuthorization, Error>) {
        signInError = nil
        switch result {
        case .success(let authorization):
            let identityToken: String
            do {
                identityToken = try AppleAuthorizationService.extractIdentityToken(from: authorization)
            } catch {
                signInError = error.localizedDescription
                return
            }

            Task {
                do {
                    try await coordinator.signInWithApple(identityToken: identityToken)
                    await pushCoordinator.syncTokenIfPossible()
                } catch is CancellationError {
                    return
                } catch {
                    signInError = error.localizedDescription
                }
            }
        case .failure(let error):
            if AppleAuthorizationService.isUserCancelled(error) {
                return
            }
            signInError = error.localizedDescription
        }
    }

    private func performDeleteAccountReauth() {
        guard runsLifecycleSideEffects else { return }
        deleteAccountError = nil
        Task {
            do {
                let authCode = try await appleAuthService.requestAuthorizationCode()
                try await coordinator.deleteAccount(authorizationCode: authCode)
            } catch is CancellationError {
                return
            } catch {
                if AppleAuthorizationService.isUserCancelled(error) {
                    return
                }
                deleteAccountError = error.localizedDescription
            }
        }
    }
}
