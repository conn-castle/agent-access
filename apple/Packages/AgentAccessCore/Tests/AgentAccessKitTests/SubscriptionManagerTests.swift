import AgentAccessProtocol
import Foundation
import Testing
@testable import AgentAccessKit

private final class BillingMockRelayClient: RelayClientProtocol, @unchecked Sendable {
    private let lock = NSLock()
    var baseURL: URL = URL(string: "https://agent-access.dev")!
    var verifyCalls: [String] = []
    var restoreCalls: [String] = []
    var billingStatusCalls = 0
    var billingStatusResult = Agentaccess_V1_EntitlementStatus()

    func updateBaseURL(_ url: URL) throws { baseURL = url }
    func setDeviceToken(_ token: String?) {}

    func signInWithApple(identityToken: String, deviceName: String, platform: Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse {
        Agentaccess_V1_AppleAuthResponse()
    }
    func deleteAccount(authorizationCode: String) async throws {}
    func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) {
        (Agentaccess_V1_RegisterAccountKeyResponse(), 200)
    }
    func updateAPNsToken(deviceID: String, apnsToken: String) async throws {}
    func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse { Agentaccess_V1_ListDevicesResponse() }
    func revokeDeviceOrHost(id: String) async throws {}
    func updateMacPresence(deviceID: String, status: Agentaccess_V1_MacPresenceStatus, shownRequestIDs: [String]) async throws {}
    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView { Agentaccess_V1_PairingSessionView() }
    func approvePairing(lookupID: String, request: Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse { Agentaccess_V1_PairingApproveResponse() }
    func listRequests(waitSeconds: Int?) async throws -> Agentaccess_V1_ListRequestsResponse { Agentaccess_V1_ListRequestsResponse() }
    func getRequest(id: String, waitSeconds: Int?) async throws -> Agentaccess_V1_AuthRequestRecord { Agentaccess_V1_AuthRequestRecord() }
    func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse { Agentaccess_V1_ReadyResponse() }
    func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord { Agentaccess_V1_AuthRequestRecord() }
    func denyRequest(id: String, denyReason: Agentaccess_V1_SealedEnvelope?) async throws -> Agentaccess_V1_AuthRequestRecord { Agentaccess_V1_AuthRequestRecord() }

    func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        lock.withLock { verifyCalls.append(jws) }
        var status = Agentaccess_V1_EntitlementStatus()
        status.active = true
        status.entitledUntil = 1_800_000_000
        return status
    }

    func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        lock.withLock { restoreCalls.append(jws) }
        var status = Agentaccess_V1_EntitlementStatus()
        status.active = true
        status.entitledUntil = 1_850_000_000
        return status
    }

    func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus {
        lock.withLock {
            billingStatusCalls += 1
            return billingStatusResult
        }
    }

    func connectAppSession(requestID: String, attempt: UInt32) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        throw RelayClientError.serviceUnreachable("unused")
    }
}

@Test func subscriptionProductInfoStoresPricingAndIntroOfferEligibility() {
    let info = SubscriptionProductInfo(
        id: AgentAccessConstants.yearlyProProductID,
        displayName: "Agent Access Pro",
        displayPrice: "$12.00",
        monthlyEquivalentDisplay: "$1.00",
        description: "Yearly subscription",
        hasFreeTrial: true,
        isEligibleForIntroOffer: false
    )
    #expect(info.displayPrice == "$12.00")
    #expect(info.monthlyEquivalentDisplay == "$1.00")
    #expect(info.hasFreeTrial == true)
    #expect(info.isEligibleForIntroOffer == false)

    let usdMonthly = StoreKitSubscriptionManager.formatMonthlyEquivalent(
        price: Decimal(12),
        formatStyle: Decimal.FormatStyle.Currency(code: "USD", locale: Locale(identifier: "en_US"))
    )
    #expect(usdMonthly == "$1.00")
}

@Test func restoreVerifiedTransactionsUsesRestoreEndpointNeverVerifyEndpoint() async throws {
    let relay = BillingMockRelayClient()
    let manager = StoreKitSubscriptionManager(relayClient: relay)

    let restored = try await manager.restoreVerifiedTransactions(jwsRepresentations: ["signed-jws-1"])
    #expect(restored.active == true)
    #expect(restored.entitledUntil == Date(timeIntervalSince1970: 1_850_000_000))
    #expect(relay.restoreCalls == ["signed-jws-1"])
    #expect(relay.verifyCalls.isEmpty)

    // When no local StoreKit entitlements exist and relay reports inactive, throw noActiveEntitlementFound.
    do {
        _ = try await manager.restoreVerifiedTransactions(jwsRepresentations: [])
        Issue.record("Expected noActiveEntitlementFound")
    } catch let error as SubscriptionError {
        #expect(error == .noActiveEntitlementFound)
    }
    #expect(relay.billingStatusCalls == 1)
}
