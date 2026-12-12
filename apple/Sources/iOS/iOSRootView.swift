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

public struct iOSRootView: View {
    @Bindable private var coordinator: AppCoordinator
    @Bindable private var safariAuthController: SafariAuthController
    @Bindable private var pushCoordinator: PushNotificationCoordinator

    @Environment(\.scenePhase) private var scenePhase

    @State private var selectedTab: iOSTab = .requests
    @State private var showAddHost = false
    @State private var showQRScanner = false
    @State private var showPaywall = false
    @State private var signInError: String?
    @State private var deleteAccountError: String?
    @State private var pairingStatusMessage: String?
    @State private var pairingErrorMessage: String?

    @State private var showFallbackPaste = false
    @State private var pastedLoopbackURL = ""
    @State private var pastedForwardStatus: String?
    @State private var pastedForwardError: String?
    @State private var isForwardingPastedURL = false

    @State private var appleAuthService = AppleAuthorizationService()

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
            Task {
                await handleScenePhaseChange(newPhase)
            }
        }
        .onChange(of: coordinator.activeSession?.sessionInstanceID) { _, newSessionID in
            safariAuthController.syncActiveSession(
                sessionInstanceID: newSessionID,
                isCompleted: coordinator.activeSession?.isCompleted ?? false
            )
            if newSessionID == nil {
                resetFallbackPasteState()
            }
        }
        .onChange(of: coordinator.activeSession?.isCompleted) { _, isCompleted in
            if isCompleted == true || coordinator.activeSession == nil {
                safariAuthController.stopForwarding()
                resetFallbackPasteState()
            }
        }
        .onChange(of: coordinator.isSignedIn) { _, signedIn in
            if signedIn {
                Task {
                    await pushCoordinator.syncTokenIfPossible()
                }
            } else {
                safariAuthController.stopForwarding()
                resetFallbackPasteState()
                selectedTab = .requests
                showPaywall = false
                showAddHost = false
                showQRScanner = false
            }
        }
    }

    // MARK: - Scene & Foreground Lifecycle

    func handleScenePhaseChange(_ newPhase: ScenePhase) async {
        DiagnosticLog.info("ios.lifecycle", "scene_phase_change", fields: [
            "phase": "\(newPhase)",
            "signed_in": coordinator.isSignedIn ? "true" : "false",
        ])
        safariAuthController.syncActiveSession(
            sessionInstanceID: coordinator.activeSession?.sessionInstanceID,
            isCompleted: coordinator.activeSession?.isCompleted ?? false
        )
        await safariAuthController.handleScenePhaseChange(newPhase)
        if newPhase == .active {
            await pushCoordinator.refreshAuthorizationStatus()
            if coordinator.isSignedIn {
                await pushCoordinator.syncTokenIfPossible()
                await refreshForegroundAccountAndRequests()
            }
        }
    }

    func refreshForegroundAccountAndRequests() async {
        guard coordinator.isSignedIn, !coordinator.isRestoringSession else { return }
        if !coordinator.accountKeyReady || coordinator.accountKeySyncPending {
            await coordinator.retryAccountKeySync()
        } else {
            do {
                try await coordinator.refreshRequests()
            } catch is CancellationError {
                return
            } catch {
                DiagnosticLog.error("ios.lifecycle", "foreground_refresh_error", fields: ["error": error.localizedDescription])
                coordinator.lastError = error.localizedDescription
            }
        }
    }

    private func resetFallbackPasteState() {
        showFallbackPaste = false
        pastedLoopbackURL = ""
        pastedForwardStatus = nil
        pastedForwardError = nil
    }

    // MARK: - Views

    private var signInView: some View {
        VStack(spacing: 24) {
            Spacer()

            VStack(spacing: 12) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 56))
                    .foregroundStyle(.tint)

                Text("Agent Access")
                    .font(.largeTitle.bold())

                Text("Approve CLI and MCP authentication requests securely from your iPhone and iPad with end-to-end encryption.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
            }

            if let error = signInError ?? coordinator.lastError {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)
            }

            SignInWithAppleButton(.signIn) { request in
                request.requestedScopes = []
            } onCompletion: { result in
                handleSignInWithApple(result)
            }
            .signInWithAppleButtonStyle(.black)
            .frame(height: 50)
            .frame(maxWidth: 320)
            .disabled(coordinator.isBusy)

            if coordinator.isBusy {
                ProgressView("Signing in...")
                    .font(.footnote)
            }

            Spacer()

            HStack(spacing: 16) {
                Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                Link("Terms of Use (EULA)", destination: AgentAccessConstants.termsOfUseURL)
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
                .badge(coordinator.requests.count)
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
    }

    private var requestsTab: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let forwarderError = safariAuthController.lastForwarderError {
                    Text(forwarderError)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .padding(.horizontal)
                        .padding(.top, 8)
                }

                RequestListView(coordinator: coordinator)
            }
            .safeAreaInset(edge: .bottom) {
                if let session = coordinator.activeSession, !session.isCompleted {
                    fallbackLoopbackBar(for: session)
                }
            }
        }
    }

    @ViewBuilder
    private func fallbackLoopbackBar(for session: ActiveLiveSession) -> some View {
        let needsFallbackHighlight = session.links.contains { !$0.hasLoopbackRedirect }

        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(
                    needsFallbackHighlight
                        ? "Fallback: Paste Failed Redirect URL"
                        : "Loopback URL Fallback",
                    systemImage: "link.badge.plus"
                )
                .font(.caption.weight(.semibold))

                Spacer()

                Button(showFallbackPaste ? "Hide" : "Paste URL") {
                    withAnimation {
                        showFallbackPaste.toggle()
                    }
                }
                .font(.caption.weight(.medium))
            }

            if showFallbackPaste {
                HStack(spacing: 8) {
                    TextField("http://localhost:8080/callback?code=...", text: $pastedLoopbackURL)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption.monospaced())
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    Button {
                        if let clipboard = UIPasteboard.general.string {
                            pastedLoopbackURL = clipboard
                        }
                    } label: {
                        Image(systemName: "doc.on.clipboard")
                    }
                    .buttonStyle(.bordered)
                    .accessibilityLabel("Paste from Clipboard")

                    Button("Forward") {
                        submitFallbackLoopbackURL()
                    }
                    .buttonStyle(.borderedProminent)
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
            }
        }
        .padding(12)
        .background(.ultraThinMaterial)
        .overlay(alignment: .top) {
            Divider()
        }
    }

    private var devicesTab: some View {
        NavigationStack {
            DevicesView(coordinator: coordinator)
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            pairingStatusMessage = nil
                            pairingErrorMessage = nil
                            showAddHost = true
                        } label: {
                            Label("Add Host", systemImage: "plus")
                        }
                    }
                }
                .sheet(isPresented: $showAddHost) {
                    addHostSheet
                }
        }
    }

    private var addHostSheet: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let pairingStatusMessage {
                    Label(pairingStatusMessage, systemImage: "checkmark.circle.fill")
                        .font(.subheadline)
                        .foregroundStyle(.green)
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.green.opacity(0.1))
                }
                if let pairingErrorMessage {
                    Text(pairingErrorMessage)
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.red.opacity(0.1))
                }

                AddHostView(coordinator: coordinator) {
                    showQRScanner = true
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") {
                        showAddHost = false
                    }
                }
            }
            .sheet(isPresented: $showQRScanner) {
                QRCodeScannerView { scannedCode in
                    approveScannedPairing(scannedCode)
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
            .sheet(isPresented: $showPaywall) {
                NavigationStack {
                    PaywallView(coordinator: coordinator) {
                        showPaywall = false
                    }
                }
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

    private func approveScannedPairing(_ rawCodeOrURI: String) {
        pairingStatusMessage = nil
        pairingErrorMessage = nil
        Task {
            do {
                let host = try await coordinator.approvePairing(rawCodeOrURI: rawCodeOrURI)
                pairingStatusMessage = "Paired host \(host.name) (\(host.id))"
            } catch is CancellationError {
                return
            } catch {
                pairingErrorMessage = error.localizedDescription
            }
        }
    }

    private func submitFallbackLoopbackURL() {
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
                    pastedForwardStatus = "Forwarded loopback callback (HTTP \(response.statusCode))."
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
