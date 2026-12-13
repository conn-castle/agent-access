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

    private var isActive: Bool {
        coordinator.entitlement?.active == true
    }

    private var isEligibleForIntroTrial: Bool {
        guard let product = yearlyProduct else {
            return false
        }
        return product.hasFreeTrial && product.isEligibleForIntroOffer
    }

    private var ctaButtonTitle: String {
        guard let product = yearlyProduct else {
            return coordinator.isLoadingProducts ? "Loading…" : "Unavailable"
        }
        if isEligibleForIntroTrial {
            if let period = product.introOfferPeriodDisplay {
                return "Start \(period.capitalized) Free Trial"
            }
            return "Start Free Trial"
        }
        return "Subscribe for \(product.displayPrice)/year"
    }

    private var finePrintText: String? {
        guard let product = yearlyProduct else { return nil }
        if isEligibleForIntroTrial {
            let trialText = product.introOfferPeriodDisplay.map { "\($0) free trial" } ?? "free trial"
            return "Includes a \(trialText), then \(product.displayPrice)/year. Payment is charged to your Apple Account at confirmation or at the end of the trial. Subscription automatically renews unless cancelled at least 24 hours before the end of the current period."
        }
        return "\(product.displayPrice)/year. Payment is charged to your Apple Account at confirmation. Subscription automatically renews unless cancelled at least 24 hours before the end of the current period."
    }

    public var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                VStack(spacing: 8) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 40))
                        .foregroundStyle(.tint)

                    Text("Agent Access Pro")
                        .font(.title2.bold())

                    Text("Get agent login requests on your Mac, iPhone, and iPad, and finish them in seconds.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                if isActive {
                    activePlanCard
                } else {
                    inactivePlanContent
                }

                if let error = coordinator.lastError {
                    StatusBanner(
                        tone: .error,
                        message: error,
                        onDismiss: { coordinator.clearError() }
                    )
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
                    .buttonStyle(.borderless)
                    .foregroundStyle(.tint)
                    .lineLimit(1)
                    .disabled(coordinator.isBusy)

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
                    .buttonStyle(.borderless)
                    .foregroundStyle(.tint)
                    .lineLimit(1)
                }
                .font(.footnote)

                if !isActive, let finePrintText {
                    Text(finePrintText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                HStack(spacing: 12) {
                    Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL)
                    Link("Service Terms", destination: AgentAccessConstants.serviceTermsURL)
                    Link("Apple EULA", destination: AgentAccessConstants.termsOfUseURL)
                }
                .font(.caption)
            }
            .padding(24)
        }
        .toolbar {
            if let onDismiss {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close", action: onDismiss)
                }
            }
        }
        .task {
            if coordinator.products.isEmpty && !coordinator.isLoadingProducts {
                await coordinator.loadSubscriptionProducts()
            }
        }
    }

    private var activePlanCard: some View {
        VStack(spacing: 12) {
            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 36))
                .foregroundStyle(.green)

            Text("Agent Access Pro is Active")
                .font(.headline)

            if let entitledUntil = coordinator.entitlement?.entitledUntil {
                Text("Active through \(entitledUntil.formatted(date: .abbreviated, time: .omitted))")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity)
        .background(.green.opacity(0.10), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(.green.opacity(0.22), lineWidth: 1)
        )
    }

    @ViewBuilder
    private var inactivePlanContent: some View {
        VStack(spacing: 4) {
            if let product = yearlyProduct {
                Text("\(product.displayPrice)/year")
                    .font(.title.bold())
                    .accessibilityIdentifier("paywall.primaryPrice")

                if !product.monthlyEquivalentDisplay.isEmpty {
                    Text("\(product.monthlyEquivalentDisplay)/month, billed yearly")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("paywall.secondaryPrice")
                }
            } else if coordinator.isLoadingProducts {
                ProgressView("Loading price…")
                    .font(.subheadline)
                    .padding(.vertical, 8)
            } else {
                VStack(spacing: 8) {
                    Text("Pricing unavailable")
                        .font(.headline)
                        .foregroundStyle(.secondary)

                    if let loadError = coordinator.productsLoadError, !loadError.isEmpty {
                        Text(loadError)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }

                    Button("Retry") {
                        Task {
                            await coordinator.loadSubscriptionProducts()
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.vertical, 4)
            }
        }
        .padding(.vertical, 16)
        .padding(.horizontal, 12)
        .frame(maxWidth: .infinity)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

        VStack(alignment: .leading, spacing: 10) {
            if isEligibleForIntroTrial {
                let trialLabel = yearlyProduct?.introOfferPeriodDisplay.map { "\($0) free trial included" } ?? "Free trial included"
                Label(trialLabel, systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.primary, .tint)
            }
            Label("Works with every paired host and Apple device", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.primary, .tint)
            Label("End-to-end encrypted — the relay never sees your logins", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.primary, .tint)
        }
        .font(.subheadline)
        .frame(maxWidth: .infinity, alignment: .leading)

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
                    .tint(.white)
            } else {
                Text(ctaButtonTitle)
            }
        }
        .buttonStyle(PrimaryActionButtonStyle(fullWidth: true))
        .disabled(coordinator.isBusy || !coordinator.isSignedIn || yearlyProduct == nil)
    }
}
