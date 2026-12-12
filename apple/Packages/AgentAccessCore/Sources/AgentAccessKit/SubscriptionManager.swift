import AgentAccessProtocol
import Foundation
import StoreKit
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

public enum SubscriptionError: Error, LocalizedError, Equatable, Sendable {
    case productUnavailable
    case invalidAccountToken
    case purchaseCancelled
    case purchasePending
    case verificationFailed(String)
    case noActiveEntitlementFound
    case unavailableOnPlatform

    public var errorDescription: String? {
        switch self {
        case .productUnavailable:
            return "The yearly subscription product is currently unavailable."
        case .invalidAccountToken:
            return "Invalid account identifier for StoreKit purchase."
        case .purchaseCancelled:
            return "Purchase was cancelled."
        case .purchasePending:
            return "Purchase is pending approval."
        case .verificationFailed(let detail):
            return "StoreKit transaction verification failed: \(detail)"
        case .noActiveEntitlementFound:
            return "No active Agent Access subscription was found to restore."
        case .unavailableOnPlatform:
            return "Unable to open subscription management on this device."
        }
    }
}

public struct SubscriptionProductInfo: Identifiable, Equatable, Sendable {
    public let id: String
    public let displayName: String
    public let displayPrice: String
    public let monthlyEquivalentDisplay: String
    public let description: String
    public let hasFreeTrial: Bool
    public let isEligibleForIntroOffer: Bool
    public let introOfferPeriodDisplay: String?

    public init(
        id: String,
        displayName: String,
        displayPrice: String,
        monthlyEquivalentDisplay: String = "",
        description: String,
        hasFreeTrial: Bool = true,
        isEligibleForIntroOffer: Bool = true,
        introOfferPeriodDisplay: String? = nil
    ) {
        self.id = id
        self.displayName = displayName
        self.displayPrice = displayPrice
        self.monthlyEquivalentDisplay = monthlyEquivalentDisplay
        self.description = description
        self.hasFreeTrial = hasFreeTrial
        self.isEligibleForIntroOffer = isEligibleForIntroOffer
        self.introOfferPeriodDisplay = introOfferPeriodDisplay
    }
}

public protocol SubscriptionControlling: Sendable {
    func loadProducts() async throws -> [SubscriptionProductInfo]
    func purchase(userID: String) async throws -> EntitlementSummary
    func restorePurchases() async throws -> EntitlementSummary
    func listenForTransactions(
        onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void
    ) -> Task<Void, Never>
    func manageSubscriptions() async throws
}

public actor StoreKitSubscriptionManager: SubscriptionControlling {
    public static let productID = AgentAccessConstants.yearlyProProductID

    private let relayClient: RelayClientProtocol
    private var cachedProducts: [Product] = []

    public init(relayClient: RelayClientProtocol) {
        self.relayClient = relayClient
    }

    public static func formatMonthlyEquivalent(
        price: Decimal,
        formatStyle: Decimal.FormatStyle.Currency
    ) -> String {
        let monthly = price / Decimal(12)
        return monthly.formatted(formatStyle)
    }

    public func loadProducts() async throws -> [SubscriptionProductInfo] {
        let startedAt = Date()
        DiagnosticLog.info("storekit", "load_products_start", fields: ["product_id": Self.productID])
        let products: [Product]
        do {
            products = try await Product.products(for: [Self.productID])
        } catch {
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            let nsErr = error as NSError
            DiagnosticLog.error("storekit", "load_products_error", fields: [
                "duration_ms": "\(durationMs)",
                "domain": nsErr.domain,
                "code": "\(nsErr.code)",
                "desc": error.localizedDescription,
            ])
            throw error
        }
        self.cachedProducts = products
        let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
        DiagnosticLog.info("storekit", "load_products_ok", fields: [
            "count": "\(products.count)",
            "duration_ms": "\(durationMs)",
        ])

        var infos: [SubscriptionProductInfo] = []
        infos.reserveCapacity(products.count)
        for product in products {
            let introOffer = product.subscription?.introductoryOffer
            let hasTrial = introOffer?.paymentMode == .freeTrial
            let introPeriodDisplay: String? = if hasTrial, let period = introOffer?.period {
                Self.formatSubscriptionPeriod(period)
            } else {
                nil
            }
            let isEligible: Bool
            if let subscription = product.subscription {
                isEligible = await subscription.isEligibleForIntroOffer
            } else {
                isEligible = false
            }
            let monthlyDisplay = Self.formatMonthlyEquivalent(
                price: product.price,
                formatStyle: product.priceFormatStyle
            )
            infos.append(
                SubscriptionProductInfo(
                    id: product.id,
                    displayName: product.displayName,
                    displayPrice: product.displayPrice,
                    monthlyEquivalentDisplay: monthlyDisplay,
                    description: product.description,
                    hasFreeTrial: hasTrial,
                    isEligibleForIntroOffer: isEligible,
                    introOfferPeriodDisplay: introPeriodDisplay
                )
            )
        }
        return infos
    }

    public static func formatSubscriptionPeriod(_ period: Product.SubscriptionPeriod) -> String {
        let value = period.value
        let unit: String
        switch period.unit {
        case .day: unit = "day"
        case .week: unit = "week"
        case .month: unit = "month"
        case .year: unit = "year"
        @unknown default: unit = "day"
        }
        return "\(value)-\(unit)"
    }

    public func purchase(userID: String) async throws -> EntitlementSummary {
        guard let accountToken = UUID(uuidString: userID) else {
            throw SubscriptionError.invalidAccountToken
        }

        if cachedProducts.isEmpty {
            _ = try await loadProducts()
        }
        guard let product = cachedProducts.first(where: { $0.id == Self.productID }) else {
            throw SubscriptionError.productUnavailable
        }

        let startedAt = Date()
        DiagnosticLog.info("storekit", "purchase_start", fields: ["product_id": Self.productID])
        let result: Product.PurchaseResult
        do {
            result = try await product.purchase(options: [.appAccountToken(accountToken)])
        } catch {
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            let nsErr = error as NSError
            DiagnosticLog.error("storekit", "purchase_error", fields: [
                "duration_ms": "\(durationMs)",
                "domain": nsErr.domain,
                "code": "\(nsErr.code)",
                "desc": error.localizedDescription,
            ])
            throw error
        }
        switch result {
        case .success(let verification):
            let transaction = try verifiedTransaction(verification)
            DiagnosticLog.info("storekit", "purchase_verified_locally", fields: [
                "product_id": transaction.productID,
            ])
            let status = try await relayClient.verifyAppStoreTransaction(jws: verification.jwsRepresentation)
            await transaction.finish()
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            DiagnosticLog.info("storekit", "purchase_relay_verified", fields: [
                "active": status.active ? "true" : "false",
                "duration_ms": "\(durationMs)",
            ])
            return EntitlementSummary(proto: status)
        case .userCancelled:
            DiagnosticLog.info("storekit", "purchase_cancelled")
            throw SubscriptionError.purchaseCancelled
        case .pending:
            DiagnosticLog.warning("storekit", "purchase_pending")
            throw SubscriptionError.purchasePending
        @unknown default:
            DiagnosticLog.warning("storekit", "purchase_unknown_result")
            throw SubscriptionError.purchasePending
        }
    }

    public func restorePurchases() async throws -> EntitlementSummary {
        let startedAt = Date()
        DiagnosticLog.info("storekit", "restore_start")
        try await AppStore.sync()

        var verifiedJWS: [String] = []
        for await verification in Transaction.currentEntitlements {
            let transaction = try verifiedTransaction(verification)
            guard transaction.productID == Self.productID else {
                continue
            }
            verifiedJWS.append(verification.jwsRepresentation)
        }

        let summary = try await restoreVerifiedTransactions(jwsRepresentations: verifiedJWS)
        let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
        DiagnosticLog.info("storekit", "restore_ok", fields: [
            "entitlement_count": "\(verifiedJWS.count)",
            "active": summary.active ? "true" : "false",
            "duration_ms": "\(durationMs)",
        ])
        return summary
    }

    func restoreVerifiedTransactions(jwsRepresentations: [String]) async throws -> EntitlementSummary {
        var latestEntitlement: EntitlementSummary?
        for jws in jwsRepresentations {
            let status = try await relayClient.restoreAppStoreTransaction(jws: jws)
            latestEntitlement = EntitlementSummary(proto: status)
        }

        if let latestEntitlement {
            return latestEntitlement
        }

        let fallback = try await relayClient.getBillingStatus()
        let summary = EntitlementSummary(proto: fallback)
        if !summary.active {
            throw SubscriptionError.noActiveEntitlementFound
        }
        return summary
    }

    public nonisolated func listenForTransactions(
        onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void
    ) -> Task<Void, Never> {
        let relayClient = self.relayClient
        return Task {
            for await verification in Transaction.updates {
                guard case .verified(let transaction) = verification else {
                    continue
                }
                guard transaction.productID == Self.productID else {
                    await transaction.finish()
                    continue
                }
                do {
                    let status = try await relayClient.verifyAppStoreTransaction(jws: verification.jwsRepresentation)
                    await transaction.finish()
                    await onUpdate(EntitlementSummary(proto: status))
                } catch {
                    // Leave transaction unfinished so StoreKit retries verification later.
                    continue
                }
            }
        }
    }

    public func manageSubscriptions() async throws {
        #if os(iOS)
        let scene = await MainActor.run {
            UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .first(where: { $0.activationState == .foregroundActive })
                ?? UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        }
        guard let scene else {
            throw SubscriptionError.unavailableOnPlatform
        }
        try await AppStore.showManageSubscriptions(in: scene)
        #elseif os(macOS)
        let didOpen = await MainActor.run {
            NSWorkspace.shared.open(AgentAccessConstants.manageSubscriptionsURL)
        }
        if !didOpen {
            throw SubscriptionError.unavailableOnPlatform
        }
        #else
        throw SubscriptionError.unavailableOnPlatform
        #endif
    }

    private func verifiedTransaction(_ verification: VerificationResult<Transaction>) throws -> Transaction {
        switch verification {
        case .verified(let transaction):
            return transaction
        case .unverified(_, let error):
            throw SubscriptionError.verificationFailed(error.localizedDescription)
        }
    }
}
