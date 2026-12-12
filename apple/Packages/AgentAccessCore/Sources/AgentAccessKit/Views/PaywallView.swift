import SwiftUI

public struct PaywallView: View {
    @Bindable private var coordinator: AppCoordinator
    private let onDismiss: (() -> Void)?

    public init(coordinator: AppCoordinator, onDismiss: (() -> Void)? = nil) {
        self.coordinator = coordinator
        self.onDismiss = onDismiss
    }

    private var yearlyProduct: SubscriptionProductInfo? {
        coordinator.products.first(where: { $0.id == AgentAccessConstants.yearlyProProductID })
            ?? coordinator.products.first
    }

    private var primaryPriceText: String {
        if let product = yearlyProduct {
            return "\(product.displayPrice)/year"
        }
        return "$12/year"
    }

    private var secondaryPriceText: String? {
        if let product = yearlyProduct {
            guard !product.monthlyEquivalentDisplay.isEmpty else { return nil }
            return "(\(product.monthlyEquivalentDisplay)/month)"
        }
        return "($1/month)"
    }

    private var isEligibleForIntroTrial: Bool {
        guard let product = yearlyProduct else {
            return false
        }
        return product.hasFreeTrial && product.isEligibleForIntroOffer
    }

    private var ctaButtonTitle: String {
        if isEligibleForIntroTrial {
            return "Start 14-Day Free Trial"
        }
        if let product = yearlyProduct {
            return "Subscribe for \(product.displayPrice)/year"
        }
        return "Subscribe"
    }

    private var finePrintText: String {
        let price = yearlyProduct?.displayPrice ?? "$12.00"
        if isEligibleForIntroTrial {
            return "Includes a 14-day free trial, then \(price)/year. Payment is charged to your Apple ID account at confirmation or at the end of the trial. Subscription automatically renews unless cancelled at least 24 hours before the end of the current period."
        }
        return "\(price)/year. Payment is charged to your Apple ID account at confirmation. Subscription automatically renews unless cancelled at least 24 hours before the end of the current period."
    }

    public var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                VStack(spacing: 8) {
                    Image(systemName: "lock.shield")
                        .font(.system(size: 44))
                        .foregroundStyle(.tint)

                    Text("Agent Access Pro")
                        .font(.title.bold())

                    Text("Hosted end-to-end encrypted authentication relay across your Mac, iPhone, and iPad.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                VStack(spacing: 4) {
                    Text(primaryPriceText)
                        .font(.system(size: 42, weight: .bold, design: .rounded))
                        .accessibilityIdentifier("paywall.primaryPrice")

                    if let secondaryPriceText {
                        Text(secondaryPriceText)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .accessibilityIdentifier("paywall.secondaryPrice")
                    }
                }
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 14))

                VStack(alignment: .leading, spacing: 8) {
                    if isEligibleForIntroTrial {
                        Label("14-day free trial included", systemImage: "checkmark.circle.fill")
                    }
                    Label("Unlocks all paired CLI hosts and Apple devices", systemImage: "checkmark.circle.fill")
                    Label("End-to-end encrypted payloads with zero relay visibility", systemImage: "checkmark.circle.fill")
                }
                .font(.subheadline)
                .frame(maxWidth: .infinity, alignment: .leading)

                if let error = coordinator.lastError {
                    Text(error)
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                }

                if coordinator.entitlement?.active == true {
                    VStack(spacing: 8) {
                        Label("Agent Access Pro is Active", systemImage: "checkmark.seal.fill")
                            .font(.headline)
                            .foregroundStyle(.green)

                        if let entitledUntil = coordinator.entitlement?.entitledUntil {
                            Text("Active through \(entitledUntil.formatted(date: .abbreviated, time: .omitted))")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 8)
                } else {
                    Button {
                        Task {
                            do {
                                try await coordinator.purchaseSubscription()
                                if coordinator.entitlement?.active == true {
                                    onDismiss?()
                                }
                            } catch SubscriptionError.purchaseCancelled, is CancellationError {
                                // User cancelled the StoreKit sheet; do not show an error banner.
                            } catch {
                                coordinator.lastError = error.localizedDescription
                            }
                        }
                    } label: {
                        if coordinator.isBusy {
                            ProgressView()
                                .frame(maxWidth: .infinity)
                        } else {
                            Text(ctaButtonTitle)
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(coordinator.isBusy || !coordinator.isSignedIn)
                }

                HStack(spacing: 16) {
                    Button("Restore Purchases") {
                        Task {
                            do {
                                try await coordinator.restorePurchases()
                                if coordinator.entitlement?.active == true {
                                    onDismiss?()
                                }
                            } catch is CancellationError {
                                // Ignore task cancellation.
                            } catch {
                                coordinator.lastError = error.localizedDescription
                            }
                        }
                    }
                    .disabled(coordinator.isBusy)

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
                .font(.footnote)

                Text(finePrintText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                HStack(spacing: 16) {
                    Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                    Link("Terms of Use (EULA)", destination: AgentAccessConstants.termsOfUseURL)
                }
                .font(.caption)

                if let onDismiss {
                    Button("Close", action: onDismiss)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(24)
        }
        .task {
            if coordinator.products.isEmpty {
                await coordinator.loadSubscriptionProducts()
            }
        }
        .onChange(of: coordinator.entitlement?.active) { _, isActive in
            if isActive == true {
                onDismiss?()
            }
        }
    }
}
