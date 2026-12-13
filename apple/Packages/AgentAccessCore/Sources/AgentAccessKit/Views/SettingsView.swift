import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct SettingsView<LeadingSections: View>: View {
    @Bindable private var coordinator: AppCoordinator
    private let onShowPaywall: () -> Void
    private let onStartedTestSession: () -> Void
    private let onRequestDeleteAccountReauth: () -> Void
    private let leadingSections: LeadingSections

    @State private var showDeleteConfirmation = false
    @State private var copiedDiagnostics = false
    @State private var copyResetTask: Task<Void, Never>?

    public init(
        coordinator: AppCoordinator,
        onShowPaywall: @escaping () -> Void = {},
        onStartedTestSession: @escaping () -> Void = {},
        onRequestDeleteAccountReauth: @escaping () -> Void = {},
        @ViewBuilder leadingSections: () -> LeadingSections = { EmptyView() }
    ) {
        self.coordinator = coordinator
        self.onShowPaywall = onShowPaywall
        self.onStartedTestSession = onStartedTestSession
        self.onRequestDeleteAccountReauth = onRequestDeleteAccountReauth
        self.leadingSections = leadingSections()
    }

    private var yearlyProduct: SubscriptionProductInfo? {
        coordinator.products.first(where: { $0.id == AgentAccessConstants.yearlyProProductID })
            ?? coordinator.products.first
    }

    private var isSubscriptionActive: Bool {
        coordinator.entitlement?.active == true
    }

    private var inactivePlanButtonTitle: String {
        if let product = yearlyProduct {
            if product.hasFreeTrial && product.isEligibleForIntroOffer {
                if let period = product.introOfferPeriodDisplay {
                    return "Start \(period.capitalized) Free Trial"
                }
                return "Start Free Trial"
            }
            return "Subscribe (\(product.displayPrice)/year)"
        }
        return "View Plan & Pricing"
    }

    public var body: some View {
        Form {
            if let error = coordinator.lastError {
                Section {
                    StatusBanner(
                        tone: .error,
                        message: error,
                        onDismiss: { coordinator.clearError() }
                    )
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            leadingSections

            Section("Account") {
                LabeledContent("Status") {
                    Text(coordinator.isSignedIn ? "Signed in with Apple" : "Signed Out")
                        .foregroundStyle(.secondary)
                }

                LabeledContent("Encryption Key") {
                    if coordinator.accountKeySyncPending {
                        Text("Syncing via iCloud Keychain…")
                            .foregroundStyle(.orange)
                    } else if coordinator.accountKeyReady {
                        HStack(spacing: 4) {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.subheadline)
                            Text("Ready")
                        }
                        .foregroundStyle(.green)
                    } else {
                        Text("Unavailable")
                            .foregroundStyle(.secondary)
                    }
                }

                if coordinator.accountKeySyncPending {
                    Button("Retry iCloud Keychain Sync") {
                        Task {
                            await coordinator.retryAccountKeySync()
                        }
                    }
                    .disabled(coordinator.isBusy)
                }
            }

            Section("Subscription") {
                LabeledContent("Plan") {
                    if let entitlement = coordinator.entitlement, entitlement.active {
                        if let until = entitlement.entitledUntil {
                            Text("Active until \(until.formatted(date: .abbreviated, time: .omitted))")
                                .foregroundStyle(.green)
                        } else {
                            Text("Active")
                                .foregroundStyle(.green)
                        }
                    } else {
                        Text("Inactive")
                            .foregroundStyle(.secondary)
                    }
                }

                if !isSubscriptionActive {
                    Button(inactivePlanButtonTitle, action: onShowPaywall)
                } else {
                    Button("Plan Details", action: onShowPaywall)
                }

                Button("Manage Subscription") {
                    Task {
                        do {
                            try await coordinator.manageSubscriptions()
                        } catch is CancellationError {
                            // Ignore task cancellation.
                        } catch {
                            coordinator.lastError = error.localizedDescription
                        }
                    }
                }
            }

            Section("Troubleshooting") {
                Button("Try a Test Session") {
                    do {
                        try coordinator.startTestRequest()
                        onStartedTestSession()
                    } catch {
                        coordinator.lastError = error.localizedDescription
                    }
                }
                .disabled(coordinator.activeSession != nil || coordinator.isStartingSession)

                Button {
                    copyDiagnosticLogs()
                } label: {
                    Label(
                        copiedDiagnostics ? "Diagnostic Log Copied" : "Copy Diagnostic Log",
                        systemImage: copiedDiagnostics ? "checkmark" : "doc.on.doc"
                    )
                }

                LabeledContent("Version") {
                    Text(Self.appVersionDisplay)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                if let userID = coordinator.userID {
                    LabeledContent("Account ID") {
                        Text(userID)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                    }
                }

                LabeledContent("Relay Server") {
                    Text(coordinator.relayURLString)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }

            Section("Support & Legal") {
                Link("Support & Help", destination: AgentAccessConstants.supportURL)
                Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                Link("Service Terms", destination: AgentAccessConstants.serviceTermsURL)
                Link("Terms of Use (Apple Standard EULA)", destination: AgentAccessConstants.termsOfUseURL)
            }

            if coordinator.isSignedIn {
                Section {
                    Button(role: .destructive) {
                        showDeleteConfirmation = true
                    } label: {
                        Text("Delete Account")
                            .foregroundStyle(.red)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
        .task {
            if coordinator.products.isEmpty && !coordinator.isLoadingProducts {
                await coordinator.loadSubscriptionProducts()
            }
        }
        .alert("Delete Account?", isPresented: $showDeleteConfirmation) {
            Button("Continue with Sign in with Apple", role: .destructive) {
                onRequestDeleteAccountReauth()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Deleting your account revokes your Sign in with Apple authorization and permanently deletes your relay account and paired devices. Apple subscription billing continues until you cancel it in Apple Settings.")
        }
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    private static var appVersionDisplay: String {
        let info = Bundle.main.infoDictionary
        let short = (info?["CFBundleShortVersionString"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let build = (info?["CFBundleVersion"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch (short.isEmpty, build.isEmpty) {
        case (false, false): return "\(short) (\(build))"
        case (false, true): return short
        case (true, false): return "(\(build))"
        case (true, true): return "Unknown"
        }
    }

    private func copyDiagnosticLogs() {
        let logs = DiagnosticLog.readRecentLogs()
        let text = logs.isEmpty ? "No diagnostic logs recorded yet." : logs
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        _ = pb.setString(text, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = text
        #endif
        copiedDiagnostics = true
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(3))
            if !Task.isCancelled {
                copiedDiagnostics = false
            }
        }
    }
}
