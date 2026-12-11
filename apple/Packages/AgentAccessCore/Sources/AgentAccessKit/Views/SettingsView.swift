import SwiftUI

public struct SettingsView: View {
    @Bindable private var coordinator: AppCoordinator
    private let onShowPaywall: () -> Void
    private let onRequestDeleteAccountReauth: () -> Void

    @State private var showDeleteConfirmation = false

    public init(
        coordinator: AppCoordinator,
        onShowPaywall: @escaping () -> Void = {},
        onRequestDeleteAccountReauth: @escaping () -> Void = {}
    ) {
        self.coordinator = coordinator
        self.onShowPaywall = onShowPaywall
        self.onRequestDeleteAccountReauth = onRequestDeleteAccountReauth
    }

    private var planButtonTitle: String {
        if let product = coordinator.products.first(where: { $0.id == AgentAccessConstants.yearlyProProductID })
            ?? coordinator.products.first {
            if product.hasFreeTrial && product.isEligibleForIntroOffer {
                return "View Plan & Trial (\(product.displayPrice)/year)"
            }
            return "View Plan (\(product.displayPrice)/year)"
        }
        return "View Plan & Pricing"
    }

    public var body: some View {
        Form {
            if let error = coordinator.lastError {
                Section {
                    Text(error)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }

            Section("Account") {
                LabeledContent("Status") {
                    Text(coordinator.isSignedIn ? "Signed in with Apple" : "Signed Out")
                }
                if let userID = coordinator.userID {
                    LabeledContent("Account ID") {
                        Text(userID)
                            .font(.caption.monospaced())
                    }
                }
                LabeledContent("Encryption Key") {
                    if coordinator.accountKeySyncPending {
                        Text("Syncing via iCloud Keychain...")
                            .foregroundStyle(.orange)
                    } else if coordinator.accountKeyReady {
                        Text("Ready")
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
                LabeledContent("Entitlement") {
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

                Button(planButtonTitle, action: onShowPaywall)

                Button("Manage Subscriptions") {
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

            Section("Diagnostics") {
                Button("Send Test Request") {
                    do {
                        try coordinator.startTestRequest()
                    } catch {
                        coordinator.lastError = error.localizedDescription
                    }
                }
                .disabled(coordinator.activeSession != nil || coordinator.isStartingSession)

                LabeledContent("Relay URL") {
                    Text(coordinator.relayURLString)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
            }

            Section("Legal") {
                Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                Link("Terms of Use (Apple Standard EULA)", destination: AgentAccessConstants.termsOfUseURL)
            }

            if coordinator.isSignedIn {
                Section("Danger Zone") {
                    Button("Delete Account", role: .destructive) {
                        showDeleteConfirmation = true
                    }
                }
            }
        }
        .navigationTitle("Settings")
        .task {
            if coordinator.products.isEmpty {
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
    }
}
