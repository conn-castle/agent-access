import AgentAccessKit
import AgentAccessProtocol
import AuthenticationServices
import SwiftUI
import UIKit

public enum iOSTab: Hashable, Sendable {
    case requests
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
    @State private var showAddHost = false
    @State private var showQRScanner = false
    @State private var scannedPairingCode: String?
    @State private var showPaywall = false
    @State private var signInError: String?
    @State private var deleteAccountError: String?

    @State private var showTroubleshooting = false
    @State private var showClearBrowserConfirmation = false
    @State private var pastedLoopbackURL = ""
    @State private var pastedForwardStatus: String?
    @State private var pastedForwardError: String?
    @State private var isForwardingPastedURL = false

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

    public var body: some View {
        Group {
            if coordinator.isSignedIn {
                signedInTabView
            } else {
                signInView
            }
        }
        .onAppear {
            pushCoordinator.attach(coordinator: coordinator) {
                selectedTab = .requests
                showPaywall = false
                showAddHost = false
                showQRScanner = false
            }
        }
        .onChange(of: scenePhase) { _, newPhase in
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
            syncActiveSessionSideEffects(sessionInstanceID: newSessionID)
            resetFallbackPasteState()
        }
        .onChange(of: coordinator.activeSession?.isCompleted) { _, _ in
            syncActiveSessionSideEffects(sessionInstanceID: coordinator.activeSession?.sessionInstanceID)
            if coordinator.activeSession?.isCompleted == true || coordinator.activeSession == nil {
                resetFallbackPasteState()
            }
        }
        .onChange(of: coordinator.activeSession?.isFailed) { _, _ in
            syncActiveSessionSideEffects(sessionInstanceID: coordinator.activeSession?.sessionInstanceID)
            if coordinator.activeSession?.isFailed == true {
                resetFallbackPasteState()
            }
        }
        .onChange(of: safariAuthController.lastForwarderError) { _, newError in
            if newError != nil {
                showTroubleshooting = true
            }
        }
        .onChange(of: coordinator.isSignedIn) { _, signedIn in
            if signedIn {
                Task {
                    await pushCoordinator.syncTokenIfPossible()
                }
            } else {
                pushCoordinator.resetSyncedToken()
                backgroundTaskKeeper.setActive(false)
                safariAuthController.syncActiveSession(sessionInstanceID: nil, isCompleted: false, isFailed: false)
                resetFallbackPasteState()
                selectedTab = .requests
                showPaywall = false
                showAddHost = false
                showQRScanner = false
                scannedPairingCode = nil
            }
        }
    }

    private func syncActiveSessionSideEffects(sessionInstanceID: UUID?) {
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
        guard !Task.isCancelled, coordinator.isSignedIn, !coordinator.isRestoringSession else { return }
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

    private func resetFallbackPasteState() {
        showTroubleshooting = false
        showClearBrowserConfirmation = false
        pastedLoopbackURL = ""
        pastedForwardStatus = nil
        pastedForwardError = nil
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

                Text("When an AI agent needs you to sign in, get the request here and finish it in seconds. End-to-end encrypted.")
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
            .disabled(coordinator.isBusy)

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
            requestsTab
                .tabItem {
                    Label("Requests", systemImage: "checkmark.shield")
                }
                .badge(coordinator.pendingCount)
                .tag(iOSTab.requests)

            devicesTab
                .tabItem {
                    Label("Devices", systemImage: "desktopcomputer")
                }
                .tag(iOSTab.devices)

            settingsTab
                .tabItem {
                    Label("Settings", systemImage: "gearshape")
                }
                .tag(iOSTab.settings)
        }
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
        NavigationStack {
            VStack(spacing: 0) {
                if let forwarderError = safariAuthController.lastForwarderError {
                    StatusBanner(
                        tone: .error,
                        message: forwarderError,
                        onDismiss: { safariAuthController.clearForwarderError() }
                    )
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                }

                RequestListView(
                    coordinator: coordinator,
                    onAddHost: {
                        scannedPairingCode = nil
                        showAddHost = true
                    },
                    onShowPaywall: {
                        showPaywall = true
                    },
                    sessionTroubleshooting: { session in
                        sessionTroubleshootingView(for: session)
                    }
                )
            }
        }
    }

    @ViewBuilder
    private func sessionTroubleshootingView(for session: ActiveLiveSession) -> some View {
        let detectedCodes = URLUtilities.extractDeviceCodes(from: session.terminalText)
        let shouldShow = !session.isCompleted
            && !session.links.isEmpty
            && (detectedCodes.isEmpty || safariAuthController.lastForwarderError != nil)

        if shouldShow {
            DisclosureGroup("Trouble signing in?", isExpanded: $showTroubleshooting) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("If the browser shows an error after signing in, copy its address (starting with http://localhost or http://127.0.0.1) and paste it here.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 8) {
                        TextField("http://localhost:8080/callback?code=…", text: $pastedLoopbackURL)
                            .textFieldStyle(.roundedBorder)
                            .font(.caption.monospaced())
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()

                        PasteButton(payloadType: String.self) { items in
                            if let first = items.first {
                                pastedLoopbackURL = first.trimmingCharacters(in: .whitespacesAndNewlines)
                            }
                        }
                        .labelStyle(.iconOnly)

                        Button("Send") {
                            submitFallbackLoopbackURL(hostName: session.request.hostName)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(
                            isForwardingPastedURL ||
                                pastedLoopbackURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        )
                    }

                    if let status = pastedForwardStatus {
                        Text(status)
                            .font(.caption)
                            .foregroundStyle(.green)
                    }
                    if let error = pastedForwardError {
                        Text(error)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }

                    Button("Clear Browser Data…") {
                        showClearBrowserConfirmation = true
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 2)
                }
                .padding(.top, 8)
            }
            .font(.caption.weight(.medium))
            .foregroundStyle(.secondary)
            .confirmationDialog(
                "Clear browser sign-in data?",
                isPresented: $showClearBrowserConfirmation,
                titleVisibility: .visible
            ) {
                Button("Clear Browser Data", role: .destructive) {
                    Task {
                        await coordinator.clearBrowserSession()
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This stops any active redirect listener and clears Safari sign-in cookies used by Agent Access so you can sign in with a different account.")
            }
        }
    }

    private var devicesTab: some View {
        NavigationStack {
            DevicesView(
                coordinator: coordinator,
                onAddHost: { showAddHost = true }
            )
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        scannedPairingCode = nil
                        showAddHost = true
                    } label: {
                        Label("Add Host", systemImage: "plus")
                    }
                }
            }
        }
    }

    private var addHostSheet: some View {
        NavigationStack {
            AddHostView(
                coordinator: coordinator,
                onScanQR: {
                    showQRScanner = true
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
        NavigationStack {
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

    private func submitFallbackLoopbackURL(hostName: String) {
        pastedForwardStatus = nil
        pastedForwardError = nil
        isForwardingPastedURL = true
        let rawURL = pastedLoopbackURL

        Task {
            defer { isForwardingPastedURL = false }
            do {
                let response = try await coordinator.submitPastedLoopbackURL(rawURL)
                let errText = response.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines)
                if !errText.isEmpty {
                    pastedForwardError = errText
                } else {
                    pastedForwardStatus = "Sent to \(hostName)."
                    pastedLoopbackURL = ""
                }
            } catch is CancellationError {
                return
            } catch {
                pastedForwardError = error.localizedDescription
            }
        }
    }
}
