import AgentAccessE2EE
import AgentAccessProtocol
import Foundation
import Observation
import Security

public enum AppCoordinatorError: Error, LocalizedError, Equatable, Sendable {
    case notSignedIn
    case accountKeyMissing
    case accountKeySyncPending(expectedKeyID: String)
    case sessionAlreadyActive
    case noActiveSession
    case requestNotFound(String)
    case randomGenerationFailed(OSStatus)
    case loopbackTimeout
    case invalidLoopbackURL(String)
    case relayOriginChanged
    case appUpdateRequired

    public var errorDescription: String? {
        switch self {
        case .notSignedIn:
            return "Sign in with Apple is required before continuing."
        case .accountKeyMissing:
            return "Account encryption key is unavailable in iCloud Keychain."
        case .accountKeySyncPending:
            return "Waiting for your encryption key to sync via iCloud Keychain from your other Apple device."
        case .sessionAlreadyActive:
            return "Another login session is already in progress on this device."
        case .noActiveSession:
            return "No active login session."
        case .requestNotFound(let id):
            return "Request \(id) was not found."
        case .randomGenerationFailed(let status):
            return "Unable to generate cryptographic nonce (status \(status))."
        case .loopbackTimeout:
            return "Timed out waiting for loopback response from host."
        case .invalidLoopbackURL(let detail):
            return "Invalid loopback URL: \(detail)"
        case .relayOriginChanged:
            return "Relay URL changed while signing in. Please try signing in again."
        case .appUpdateRequired:
            return "Update Agent Access to start this request."
        }
    }
}

@MainActor
@Observable
public final class AppCoordinator {
    private struct PendingLoopback {
        let continuation: CheckedContinuation<Agentaccess_V1_LoopbackHTTPResponse, Error>
        let timeoutTask: Task<Void, Never>
    }

    public private(set) var isSignedIn: Bool = false
    public private(set) var userID: String?
    public private(set) var deviceID: String?
    public private(set) var accountKeyReady: Bool = false
    public private(set) var accountKeySyncPending: Bool = false
    public private(set) var expectedAccountKeyID: String?
    public private(set) var entitlement: EntitlementSummary?
    public private(set) var requests: [DecryptedRequest] = []
    public var activeSession: ActiveLiveSession?
    public private(set) var isStartingSession: Bool = false
    public private(set) var startingRequestID: String?
    public private(set) var devices: [Agentaccess_V1_DeviceRecord] = []
    public private(set) var hosts: [Agentaccess_V1_HostRecord] = []
    public private(set) var hasLoadedDevices: Bool = false
    public private(set) var localPairedHostIDs: Set<String> = []
    public private(set) var products: [SubscriptionProductInfo] = []
    public private(set) var isLoadingProducts: Bool = false
    public private(set) var productsLoadError: String?
    public private(set) var relayURLString: String
    public var lastError: String?
    public private(set) var lastErrorIsSubscriptionInactive: Bool = false
    public private(set) var isBusy: Bool = false
    public private(set) var isRestoringSession: Bool = false

    /// Canonical count of requests actively awaiting a human decision (excludes snoozed).
    public var pendingCount: Int {
        requests.filter { $0.state == .pending }.count
    }

    public var yearlyProduct: SubscriptionProductInfo? {
        products.first(where: { $0.id == AgentAccessConstants.yearlyProProductID })
            ?? products.first
    }

    public var isEligibleForFreeTrial: Bool {
        guard let product = yearlyProduct else { return false }
        return product.hasFreeTrial && product.isEligibleForIntroOffer
    }

    public func deviceDisplayName(for id: String) -> String? {
        if id == deviceID { return "this device" }
        return devices.first(where: { $0.id == id })?.name
    }

    public func clearError() {
        lastError = nil
        lastErrorIsSubscriptionInactive = false
    }

    public func clearSessionError() {
        activeSession?.errorMessage = nil
    }

    public let platform: Agentaccess_V1_DevicePlatform
    public let deviceName: String

    private let keychain: KeychainStoring
    private let relayClient: RelayClientProtocol
    private let subscriptionController: SubscriptionControlling
    private let loopbackHandler: LoopbackSessionHandling
    private let attemptTracker: AttemptTracker
    private let accountKeyRetryDelays: [Duration]
    private let loopbackTimeout: Duration
    private let completedDrainTimeout: Duration
    private let testTranscriptStepDelay: Duration
    private let localMachineFingerprint: String?
    private let clock: @Sendable () -> Date

    private var activeSocket: AppSessionSocket?
    private var activeCipher: SessionCipher?
    private var activeFrameSender: SessionFrameSender?
    private var activeScanner: ANSIURLScanner?
    private var activeTerminalBuffer: TerminalTextBuffer?
    private var activeSessionInstanceID: UUID?
    private var hasOpenedLinkInActiveSession: Bool = false
    private var openLinkGeneration: UInt64 = 0
    private var sessionReceiveTask: Task<Void, Never>?
    private var urlWrapFlushTask: Task<Void, Never>?
    private var loopbackReconcileTask: Task<Void, Never>?
    private var testSessionTask: Task<Void, Never>?
    private var completedAutoDismissTask: Task<Void, Never>?
    private var transactionListenerTask: Task<Void, Never>?
    private var pendingLoopbackResponses: [String: PendingLoopback] = [:]

    private var currentRelayOrigin: String {
        relayClient.currentOrigin
    }

    public init(
        keychain: KeychainStoring,
        relayClient: RelayClientProtocol,
        subscriptionController: SubscriptionControlling,
        loopbackHandler: LoopbackSessionHandling = DefaultLoopbackSessionHandler(),
        attemptTracker: AttemptTracker = AttemptTracker(),
        platform: Agentaccess_V1_DevicePlatform,
        deviceName: String,
        accountKeyRetryDelays: [Duration] = [
            .milliseconds(250),
            .milliseconds(500),
            .milliseconds(1000),
            .milliseconds(1500),
            .milliseconds(2000),
        ],
        loopbackTimeout: Duration = .seconds(15),
        completedDrainTimeout: Duration = .seconds(5),
        testTranscriptStepDelay: Duration = .seconds(2),
        localMachineFingerprint: String? = nil,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.keychain = keychain
        self.relayClient = relayClient
        self.subscriptionController = subscriptionController
        self.loopbackHandler = loopbackHandler
        self.attemptTracker = attemptTracker
        self.platform = platform
        self.deviceName = deviceName
        self.accountKeyRetryDelays = accountKeyRetryDelays
        self.loopbackTimeout = loopbackTimeout
        self.completedDrainTimeout = completedDrainTimeout
        self.testTranscriptStepDelay = testTranscriptStepDelay
        if let localMachineFingerprint {
            self.localMachineFingerprint = localMachineFingerprint
        } else {
            self.localMachineFingerprint = (platform == .macos) ? LocalMachineIdentity.currentFingerprint() : nil
        }
        self.clock = clock
        self.relayURLString = relayClient.baseURL.absoluteString
    }

    // MARK: - Lifecycle & Auth

    public func startTransactionListener() {
        transactionListenerTask?.cancel()
        transactionListenerTask = subscriptionController.listenForTransactions { [weak self] summary in
            await MainActor.run {
                self?.entitlement = summary
            }
        }
    }

    public func stopTransactionListener() {
        transactionListenerTask?.cancel()
        transactionListenerTask = nil
    }

    public func restoreExistingSession() async {
        if activeSession != nil || isStartingSession {
            DiagnosticLog.info("coordinator", "restore_session_skipped_active")
            return
        }
        isRestoringSession = true
        defer { isRestoringSession = false }
        DiagnosticLog.info("coordinator", "restore_session_start")
        do {
            let origin = currentRelayOrigin
            guard let storedToken = try keychain.loadDeviceToken(relayOrigin: origin), !storedToken.isEmpty,
                  let storedUserID = try keychain.loadUserID(relayOrigin: origin), !storedUserID.isEmpty,
                  let storedDeviceID = try keychain.loadDeviceID(relayOrigin: origin), !storedDeviceID.isEmpty else {
                isSignedIn = false
                DiagnosticLog.info("coordinator", "restore_session_none")
                return
            }

            relayClient.setDeviceToken(storedToken)
            self.userID = storedUserID
            self.deviceID = storedDeviceID
            self.localPairedHostIDs = try keychain.loadLocalHostIDs()
            self.isSignedIn = true

            await refreshBillingStatus()
            try await ensureAccountKey()
            try await refreshDevices()
            try await refreshRequests()
            DiagnosticLog.info("coordinator", "restore_session_ok", fields: [
                "key_ready": accountKeyReady ? "true" : "false",
                "entitled": (entitlement?.active == true) ? "true" : "false",
                "requests": "\(requests.count)",
            ])
        } catch {
            DiagnosticLog.error("coordinator", "restore_session_error", fields: ["error": error.localizedDescription])
            lastError = error.localizedDescription
        }
    }

    public func signInWithApple(identityToken: String) async throws {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        let initiatingOrigin = relayClient.currentOrigin
        let response = try await relayClient.signInWithApple(
            identityToken: identityToken,
            deviceName: deviceName,
            platform: platform
        )

        guard relayClient.currentOrigin == initiatingOrigin else {
            let err = AppCoordinatorError.relayOriginChanged
            lastError = err.localizedDescription
            throw err
        }

        try keychain.saveDeviceToken(response.deviceToken, relayOrigin: initiatingOrigin)
        try keychain.saveDeviceID(response.device.id, relayOrigin: initiatingOrigin)
        try keychain.saveUserID(response.userID, relayOrigin: initiatingOrigin)
        relayClient.setDeviceToken(response.deviceToken)

        self.userID = response.userID
        self.deviceID = response.device.id
        self.localPairedHostIDs = try keychain.loadLocalHostIDs()
        self.entitlement = EntitlementSummary(proto: response.entitlement)
        self.isSignedIn = true

        try await ensureAccountKey()
        try await refreshDevices()
        try await refreshRequests()
    }

    public func ensureAccountKey() async throws {
        guard let userID, !userID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }

        if let existingKey = try keychain.loadAccountKey(userID: userID) {
            let localKeyID = try E2EE.accountKeyID(existingKey)
            let (response, statusCode) = try await relayClient.registerAccountKey(keyID: localKeyID)
            if statusCode != 409 && response.keyID == localKeyID {
                try? keychain.clearStagedAccountKey(userID: userID)
                accountKeyReady = true
                accountKeySyncPending = false
                expectedAccountKeyID = nil
                return
            }
            if statusCode == 409 && response.keyID == localKeyID {
                // Defensive guard: never treat 409 as created; only accept if local synced key matches server key_id.
                try? keychain.clearStagedAccountKey(userID: userID)
                accountKeyReady = true
                accountKeySyncPending = false
                expectedAccountKeyID = nil
                return
            }
            try await waitForSyncedAccountKey(userID: userID, expectedKeyID: response.keyID)
            return
        }

        // Stage candidate key device-locally before POST /v1/account/key so interrupted retries reuse the same key.
        let candidateKey: Data
        if let staged = try keychain.loadStagedAccountKey(userID: userID) {
            candidateKey = staged
        } else {
            let generated = try E2EE.generateAccountKey()
            try keychain.saveStagedAccountKey(generated, userID: userID)
            candidateKey = generated
        }
        let candidateKeyID = try E2EE.accountKeyID(candidateKey)

        let (response, statusCode) = try await relayClient.registerAccountKey(keyID: candidateKeyID)

        if (statusCode == 200 || statusCode == 201) && response.keyID == candidateKeyID {
            let inserted = try keychain.saveAccountKeyIfAbsent(candidateKey, userID: userID)
            if inserted {
                try? keychain.clearStagedAccountKey(userID: userID)
                accountKeyReady = true
                accountKeySyncPending = false
                expectedAccountKeyID = nil
                return
            }
            if let synced = try keychain.loadAccountKey(userID: userID),
               (try? E2EE.accountKeyID(synced)) == response.keyID {
                try? keychain.clearStagedAccountKey(userID: userID)
                accountKeyReady = true
                accountKeySyncPending = false
                expectedAccountKeyID = nil
                return
            }
            try await waitForSyncedAccountKey(userID: userID, expectedKeyID: response.keyID)
            return
        }

        // 409 Conflict or created == false for a different key_id: another Apple device registered first.
        // Discard losing staged candidate and wait for iCloud Keychain sync without overwriting.
        try? keychain.clearStagedAccountKey(userID: userID)
        try await waitForSyncedAccountKey(userID: userID, expectedKeyID: response.keyID)
    }

    public func retryAccountKeySync() async {
        guard isSignedIn else { return }
        lastError = nil
        do {
            try await ensureAccountKey()
            await refreshBillingStatus()
            try await refreshDevices()
            try await refreshRequests()
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func waitForSyncedAccountKey(userID: String, expectedKeyID: String) async throws {
        accountKeyReady = false
        accountKeySyncPending = true
        self.expectedAccountKeyID = expectedKeyID

        if let synced = try keychain.loadAccountKey(userID: userID),
           (try? E2EE.accountKeyID(synced)) == expectedKeyID {
            try? keychain.clearStagedAccountKey(userID: userID)
            accountKeyReady = true
            accountKeySyncPending = false
            self.expectedAccountKeyID = nil
            return
        }

        for delay in accountKeyRetryDelays {
            if delay > .zero {
                try? await Task.sleep(for: delay)
            }
            try Task.checkCancellation()
            if let synced = try keychain.loadAccountKey(userID: userID),
               (try? E2EE.accountKeyID(synced)) == expectedKeyID {
                try? keychain.clearStagedAccountKey(userID: userID)
                accountKeyReady = true
                accountKeySyncPending = false
                self.expectedAccountKeyID = nil
                return
            }
        }

        accountKeyReady = false
        accountKeySyncPending = true
        let err = AppCoordinatorError.accountKeySyncPending(expectedKeyID: expectedKeyID)
        lastError = err.localizedDescription
        throw err
    }

    public func deleteAccount(authorizationCode: String) async throws {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        try await relayClient.deleteAccount(authorizationCode: authorizationCode)

        await tearDownActiveSessionState(
            reason: "account deleted",
            loopbackError: RelayClientError.socketClosed(
                reason: .requestTerminal,
                detail: "account deleted"
            )
        )

        try keychain.clearLocalState(includeAccountKeyForUserID: userID)
        relayClient.setDeviceToken(nil)

        isSignedIn = false
        userID = nil
        deviceID = nil
        accountKeyReady = false
        accountKeySyncPending = false
        expectedAccountKeyID = nil
        entitlement = nil
        requests = []
        devices = []
        hosts = []
        hasLoadedDevices = false
        localPairedHostIDs = []
        lastErrorIsSubscriptionInactive = false
    }

    // MARK: - Billing

    public func loadSubscriptionProducts() async {
        isLoadingProducts = true
        productsLoadError = nil
        defer { isLoadingProducts = false }
        do {
            products = try await subscriptionController.loadProducts()
            if products.isEmpty {
                productsLoadError = "Pricing is currently unavailable."
            }
        } catch {
            DiagnosticLog.error("coordinator", "load_products_error", fields: ["error": error.localizedDescription])
            productsLoadError = error.localizedDescription
        }
    }

    public func refreshBillingStatus() async {
        do {
            let status = try await relayClient.getBillingStatus()
            entitlement = EntitlementSummary(proto: status)
            DiagnosticLog.info("coordinator", "billing_status_ok", fields: [
                "active": (entitlement?.active == true) ? "true" : "false",
            ])
        } catch {
            DiagnosticLog.error("coordinator", "billing_status_error", fields: ["error": error.localizedDescription])
            lastError = error.localizedDescription
        }
    }

    public func purchaseSubscription() async throws {
        guard let userID, !userID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        let summary = try await subscriptionController.purchase(userID: userID)
        self.entitlement = summary
    }

    public func restorePurchases() async throws {
        isBusy = true
        defer { isBusy = false }
        lastError = nil

        let summary = try await subscriptionController.restorePurchases()
        self.entitlement = summary
    }

    public func manageSubscriptions() async throws {
        try await subscriptionController.manageSubscriptions()
    }

    // MARK: - Requests

    public func refreshRequests() async throws {
        guard let userID, !userID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        let accountKey: Data
        if let loaded = try keychain.loadAccountKey(userID: userID) {
            if accountKeySyncPending {
                if let expected = expectedAccountKeyID {
                    if (try? E2EE.accountKeyID(loaded)) == expected {
                        try? keychain.clearStagedAccountKey(userID: userID)
                        accountKeyReady = true
                        accountKeySyncPending = false
                        expectedAccountKeyID = nil
                        accountKey = loaded
                    } else {
                        throw AppCoordinatorError.accountKeySyncPending(expectedKeyID: expected)
                    }
                } else {
                    try await ensureAccountKey()
                    guard let verified = try keychain.loadAccountKey(userID: userID) else {
                        throw AppCoordinatorError.accountKeyMissing
                    }
                    accountKey = verified
                }
            } else {
                accountKey = loaded
            }
        } else if accountKeySyncPending {
            try await ensureAccountKey()
            guard let synced = try keychain.loadAccountKey(userID: userID) else {
                throw AppCoordinatorError.accountKeySyncPending(expectedKeyID: expectedAccountKeyID ?? "")
            }
            accountKey = synced
        } else {
            throw AppCoordinatorError.accountKeyMissing
        }

        let response: Agentaccess_V1_ListRequestsResponse
        do {
            response = try await relayClient.listRequests()
        } catch let relayErr as RelayClientError {
            if case .subscriptionInactive = relayErr {
                lastErrorIsSubscriptionInactive = true
                entitlement = EntitlementSummary(active: false, entitledUntil: nil)
            } else {
                lastErrorIsSubscriptionInactive = false
            }
            throw relayErr
        }
        let nowUnix = Int64(clock().timeIntervalSince1970)

        var decrypted: [DecryptedRequest] = []
        var decryptFailures = 0

        for rec in response.requests {
            if isTerminalState(rec.state) || rec.expiresAt <= nowUnix {
                continue
            }
            do {
                decrypted.append(try openRequest(rec, accountKey: accountKey))
            } catch {
                decryptFailures += 1
            }
        }

        self.requests = Self.sortRequests(decrypted)
        if decryptFailures > 0 {
            DiagnosticLog.warning("coordinator", "refresh_requests_decrypt_failures", fields: ["count": "\(decryptFailures)"])
            self.lastError = "Unable to decrypt \(decryptFailures) request(s). Verify iCloud Keychain sync."
            self.lastErrorIsSubscriptionInactive = false
        } else {
            self.lastError = nil
            self.lastErrorIsSubscriptionInactive = false
        }
    }

    // History never participates in request claiming, local host detection or presence.
    func requestHistory() async throws -> [HistoryEntry] {
        guard isSignedIn, let userID else { throw AppCoordinatorError.notSignedIn }
        guard accountKeyReady, !accountKeySyncPending,
              let key = try keychain.loadAccountKey(userID: userID) else {
            throw AppCoordinatorError.accountKeyMissing
        }
        let origin = currentRelayOrigin
        let response = try await relayClient.requestHistory()
        try Task.checkCancellation()
        guard isSignedIn, self.userID == userID, currentRelayOrigin == origin else {
            throw CancellationError()
        }
        var ids = Set<String>()
        return try response.requests.map { record in
            guard record.userID == userID, isTerminalState(record.state), ids.insert(record.id).inserted else {
                throw RelayClientError.invalidResponse("Invalid history record.")
            }
            let request: DecryptedRequest?
            do {
                request = try decryptRequest(record, accountKey: key)
            } catch {
                DiagnosticLog.warning("coordinator", "history_decrypt_failed")
                request = nil
            }
            return HistoryEntry(record: record, request: request)
        }
    }

    private func decryptRequest(_ record: Agentaccess_V1_AuthRequestRecord, accountKey: Data) throws -> DecryptedRequest {
        let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: record.hostID)
        let payload = try E2EE.openRequestPayload(
            hostKey: hostKey, requestID: record.id, hostID: record.hostID, envelope: record.payload
        )
        return DecryptedRequest(record: record, payload: payload)
    }

    /// Keep unsupported requests visible. Authentication failures still propagate.
    private func openRequest(_ record: Agentaccess_V1_AuthRequestRecord, accountKey: Data) throws -> DecryptedRequest {
        do {
            let request = try decryptRequest(record, accountKey: accountKey)
            recordLocalMacHostIfMatched(hostID: record.hostID, payload: request.payload)
            return request
        } catch is ProtocolValidationError {
            DiagnosticLog.warning("coordinator", "request_requires_app_update", fields: ["envelope_version": "\(record.payload.version)"])
            var payload = Agentaccess_V1_RequestPayload()
            payload.hostName = hosts.first { $0.id == record.hostID }?.name ?? "Paired host"
            return DecryptedRequest(record: record, payload: payload, requiresAppUpdate: true)
        }
    }

    public func snooze(requestID: String, durationSeconds: UInt32) async throws {
        lastError = nil
        let updated = try await relayClient.snoozeRequest(id: requestID, durationSeconds: durationSeconds)
        if let index = requests.firstIndex(where: { $0.id == requestID }) {
            let existing = requests[index]
            requests[index] = DecryptedRequest(
                record: updated,
                payload: existing.payload,
                requiresAppUpdate: existing.requiresAppUpdate
            )
            requests = Self.sortRequests(requests)
        } else {
            try await refreshRequests()
        }
    }

    /// Denies a request. A non-blank `reason` is end-to-end encrypted for the
    /// requesting host; a blank reason sends a bare denial.
    public func deny(requestID: String, reason: String = "") async throws {
        lastError = nil
        let denyReason = try sealDenyReason(reason, requestID: requestID)
        _ = try await relayClient.denyRequest(id: requestID, denyReason: denyReason)
        requests.removeAll { $0.id == requestID }
    }

    private func sealDenyReason(_ draft: String, requestID: String) throws -> Agentaccess_V1_SealedEnvelope? {
        let reason = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !reason.isEmpty else { return nil }
        guard let userID, !userID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        guard let accountKey = try keychain.loadAccountKey(userID: userID) else {
            throw AppCoordinatorError.accountKeyMissing
        }
        guard let request = requests.first(where: { $0.id == requestID }) else {
            throw AppCoordinatorError.requestNotFound(requestID)
        }
        guard request.supportsDenyReason else {
            throw RelayClientError.invalidRequest("Update the CLI on this host before adding a deny reason.")
        }
        var payload = Agentaccess_V1_DenyReasonPayload()
        payload.reason = reason
        return try E2EE.sealDenyReason(
            hostKey: try E2EE.deriveHostKey(accountKey: accountKey, hostID: request.hostID),
            requestID: requestID,
            hostID: request.hostID,
            payload: payload
        )
    }

    // MARK: - Live Session (Ready / Stdin / Loopback / Abort)

    public func startReady(requestID: String, cols: UInt32 = 120, rows: UInt32 = 40) async throws {
        guard (activeSession == nil || activeSession?.isFailed == true), !isStartingSession else {
            let err = AppCoordinatorError.sessionAlreadyActive
            lastError = err.localizedDescription
            throw err
        }
        guard let userID, !userID.isEmpty, let deviceID, !deviceID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        guard let accountKey = try keychain.loadAccountKey(userID: userID) else {
            throw AppCoordinatorError.accountKeyMissing
        }

        // Reserve session slot synchronously BEFORE the first await to prevent concurrent Ready races.
        let sessionInstanceID = UUID()
        completedAutoDismissTask?.cancel()
        completedAutoDismissTask = nil
        resetOpenedLinkState()
        if activeSession?.isFailed == true {
            activeSession = nil
        }
        isStartingSession = true
        startingRequestID = requestID
        activeSessionInstanceID = sessionInstanceID
        lastError = nil
        lastErrorIsSubscriptionInactive = false
        DiagnosticLog.info("session", "session_start_begin", fields: [
            "cols": "\(cols)",
            "rows": "\(rows)",
        ])

        defer {
            if isStartingSession && activeSessionInstanceID == sessionInstanceID {
                isStartingSession = false
                startingRequestID = nil
                if activeSession == nil {
                    activeSessionInstanceID = nil
                }
            }
        }

        let targetRequest: DecryptedRequest
        if let existing = requests.first(where: { $0.id == requestID }) {
            targetRequest = existing
        } else {
            let record = try await relayClient.getRequest(id: requestID)
            try ensureSessionStartStillValid(sessionInstanceID: sessionInstanceID)
            targetRequest = try openRequest(record, accountKey: accountKey)
        }
        guard !targetRequest.requiresAppUpdate else {
            throw AppCoordinatorError.appUpdateRequired
        }

        let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: targetRequest.hostID)

        let readyResponse: Agentaccess_V1_ReadyResponse
        do {
            readyResponse = try await relayClient.readyRequest(id: requestID, deviceID: deviceID)
        } catch let relayErr as RelayClientError {
            if self.activeSessionInstanceID == sessionInstanceID {
                if case .alreadyInProgress = relayErr {
                    lastError = "Already in progress."
                } else if case .expired = relayErr {
                    requests.removeAll { $0.id == requestID }
                    lastError = relayErr.localizedDescription
                } else {
                    lastError = relayErr.localizedDescription
                }
            }
            throw relayErr
        }

        do {
            try ensureSessionStartStillValid(sessionInstanceID: sessionInstanceID)
        } catch {
            if self.activeSessionInstanceID == nil {
                revertRequestToPending(requestID: requestID)
            }
            throw error
        }

        let attempt = readyResponse.request.attempt
        DiagnosticLog.info("session", "session_ready_ok", fields: [
            "attempt": "\(attempt)",
        ])
        do {
            try attemptTracker.claimNextAttempt(requestID: requestID, attempt: attempt)
        } catch {
            DiagnosticLog.error("session", "session_attempt_rejected", fields: [
                "attempt": "\(attempt)",
            ])
            revertRequestToPending(requestID: requestID)
            lastError = error.localizedDescription
            throw error
        }

        let inProgressRequest = DecryptedRequest(record: readyResponse.request, payload: targetRequest.payload)
        updateRequestInList(inProgressRequest)

        let socket: AppSessionSocket
        let hostNonce: Data
        do {
            (socket, hostNonce) = try await relayClient.connectAppSession(requestID: requestID, attempt: attempt)
        } catch {
            DiagnosticLog.warning("session", "session_connect_error", fields: [
                "attempt": "\(attempt)",
                "error": error.localizedDescription,
            ])
            if self.activeSessionInstanceID == sessionInstanceID {
                revertRequestToPending(requestID: requestID)
                lastError = error.localizedDescription
            } else if self.activeSessionInstanceID == nil {
                revertRequestToPending(requestID: requestID)
            }
            throw error
        }

        do {
            try ensureSessionStartStillValid(sessionInstanceID: sessionInstanceID)
        } catch {
            socket.close(reason: "session start cancelled")
            if self.activeSessionInstanceID == nil {
                revertRequestToPending(requestID: requestID)
            }
            throw error
        }

        var frameSender: SessionFrameSender?
        do {
            let appNonce = try Self.randomBytes(count: ProtocolConstants.sessionNonceSize)
            let cipher = try SessionCipher(
                hostKey: hostKey,
                requestID: requestID,
                attempt: attempt,
                sendDirection: .appToHost,
                hostNonce: hostNonce,
                appNonce: appNonce
            )

            let sender = SessionFrameSender(
                requestID: requestID,
                attempt: attempt,
                sessionInstanceID: sessionInstanceID,
                socket: socket,
                cipher: cipher,
                onSendFailure: { [weak self] failedInstanceID, sendError in
                    await MainActor.run {
                        self?.handleFrameSendFailure(
                            requestID: requestID,
                            sessionInstanceID: failedInstanceID,
                            error: sendError
                        )
                    }
                }
            )
            frameSender = sender

            var startCmd = Agentaccess_V1_StartCommand()
            startCmd.cols = cols
            startCmd.rows = rows
            startCmd.hostNonce = hostNonce
            startCmd.appNonce = appNonce
            startCmd.supportsLoopbackListeners = true

            var startFrame = Agentaccess_V1_SessionFrame()
            startFrame.payload = .startCommand(startCmd)

            try await sender.send(startFrame, outcome: .unspecified)
            try ensureSessionStartStillValid(sessionInstanceID: sessionInstanceID)

            self.activeSocket = socket
            self.activeCipher = cipher
            self.activeFrameSender = sender
            let scanner = ANSIURLScanner()
            scanner.setCols(Int(cols))
            self.activeScanner = scanner
            self.activeTerminalBuffer = TerminalTextBuffer()
            self.activeSession = ActiveLiveSession(
                request: inProgressRequest,
                attempt: attempt,
                sessionInstanceID: sessionInstanceID,
                startedAt: clock()
            )
            self.isStartingSession = false
            self.startingRequestID = nil
            DiagnosticLog.info("session", "session_started", fields: [
                "attempt": "\(attempt)",
            ])

            sessionReceiveTask?.cancel()
            sessionReceiveTask = Task { [weak self] in
                await self?.runSessionReceiveLoop(
                    requestID: requestID,
                    attempt: attempt,
                    sessionInstanceID: sessionInstanceID,
                    socket: socket,
                    cipher: cipher
                )
            }
        } catch {
            if let frameSender {
                await frameSender.close()
            }
            socket.close(reason: "failed to initialize session")
            if self.activeSessionInstanceID == sessionInstanceID {
                revertRequestToPending(requestID: requestID)
                resetOpenedLinkState()
                activeSocket = nil
                activeCipher = nil
                activeFrameSender = nil
                activeScanner = nil
                activeTerminalBuffer = nil
                urlWrapFlushTask?.cancel()
                urlWrapFlushTask = nil
                activeSession = nil
                activeSessionInstanceID = nil
                isStartingSession = false
                startingRequestID = nil
                lastError = error.localizedDescription
            } else if self.activeSessionInstanceID == nil {
                revertRequestToPending(requestID: requestID)
            }
            throw error
        }
    }

    public func sendStdin(_ input: String) async throws {
        guard let session = activeSession else {
            throw AppCoordinatorError.noActiveSession
        }

        if session.isTestSession {
            let trimmed = input.trimmingCharacters(in: .newlines)
            activeSession?.terminalText += "\n> \(trimmed)\nTest input accepted. Completing test login...\n"
            activeSession?.isCompleted = true
            scheduleCompletedAutoDismiss(for: session.sessionInstanceID)
            return
        }

        guard let sender = activeFrameSender,
              activeSessionInstanceID == session.sessionInstanceID else {
            throw AppCoordinatorError.noActiveSession
        }

        var stdin = Agentaccess_V1_StdinInput()
        stdin.data = Data(input.utf8)

        var frame = Agentaccess_V1_SessionFrame()
        frame.payload = .stdinInput(stdin)

        try await sender.send(frame, outcome: .unspecified)
    }

    public func abortActiveSession(reason: String = "aborted by user") async {
        guard let session = activeSession else {
            if isStartingSession {
                activeSessionInstanceID = nil
                isStartingSession = false
                startingRequestID = nil
            }
            return
        }

        if session.isTestSession {
            testSessionTask?.cancel()
            testSessionTask = nil
            resetOpenedLinkState()
            activeSession = nil
            activeSessionInstanceID = nil
            return
        }

        if session.isFailed {
            dismissFailedSession()
            return
        }

        DiagnosticLog.info("session", "session_abort", fields: [
            "attempt": "\(session.attempt)",
        ])

        let sessionInstanceID = session.sessionInstanceID
        let sender = activeFrameSender
        let socket = activeSocket

        if let sender {
            var abort = Agentaccess_V1_AbortAttempt()
            abort.reason = reason
            var frame = Agentaccess_V1_SessionFrame()
            frame.payload = .abortAttempt(abort)
            try? await sender.send(frame, outcome: .unspecified)
            await sender.close()
        }

        socket?.close(reason: reason)

        guard activeSessionInstanceID == sessionInstanceID || activeSession?.sessionInstanceID == sessionInstanceID else {
            return
        }

        sessionReceiveTask?.cancel()
        sessionReceiveTask = nil
        urlWrapFlushTask?.cancel()
        urlWrapFlushTask = nil
        resetOpenedLinkState()
        activeSocket = nil
        activeCipher = nil
        activeFrameSender = nil
        activeScanner = nil
        activeTerminalBuffer = nil
        activeSessionInstanceID = nil
        isStartingSession = false
        startingRequestID = nil
        cancelPendingLoopbackContinuations(
            with: RelayClientError.socketClosed(reason: .attemptAborted, detail: reason)
        )
        revertRequestToPending(requestID: session.request.id)
        activeSession = nil
    }

    public func dismissCompletedSession() {
        guard activeSession?.isCompleted == true else { return }
        DiagnosticLog.info("session", "session_completed_dismiss", fields: [
            "attempt": "\(activeSession?.attempt ?? 0)",
        ])
        completedAutoDismissTask?.cancel()
        completedAutoDismissTask = nil
        testSessionTask?.cancel()
        testSessionTask = nil
        resetOpenedLinkState()
        activeSession = nil
        activeSessionInstanceID = nil
    }

    public func dismissFailedSession() {
        guard activeSession?.isFailed == true else { return }
        DiagnosticLog.info("session", "session_failed_dismiss", fields: [
            "attempt": "\(activeSession?.attempt ?? 0)",
        ])
        resetOpenedLinkState()
        activeSession = nil
        activeSessionInstanceID = nil
        lastError = nil
    }

    public func retryFailedSession() async throws {
        guard let session = activeSession, session.isFailed else {
            throw AppCoordinatorError.noActiveSession
        }
        DiagnosticLog.info("session", "session_retry", fields: [
            "prev_attempt": "\(session.attempt)",
        ])
        let requestID = session.request.id
        try await startReady(requestID: requestID)
    }

    private func scheduleCompletedAutoDismiss(for sessionInstanceID: UUID) {
        completedAutoDismissTask?.cancel()
        completedAutoDismissTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(2500))
            guard !Task.isCancelled,
                  let self,
                  self.activeSession?.sessionInstanceID == sessionInstanceID,
                  self.activeSession?.isCompleted == true else {
                return
            }
            self.dismissCompletedSession()
        }
    }

    @discardableResult
    public func openCapturedLink(_ link: CapturedLink) async -> Bool {
        guard let session = activeSession else { return false }
        activeSession?.errorMessage = nil
        if session.isTestSession {
            activeSession?.terminalText += "\n[Test] Opened \(link.domain)\n"
            return true
        }

        let sessionInstanceID = session.sessionInstanceID
        let isLocalMacHost = isRequestFromLocalMac(session.request)
        if platform == .macos && !isLocalMacHost && LoopbackForwarder.buildDirectLoopbackRequest(from: link.url) != nil {
            let context = makeLoopbackForwardContext(for: session)
            DiagnosticLog.info("session", "session_open_link", fields: [
                "attempt": "\(session.attempt)",
                "source": link.source,
                "has_loopback": link.hasLoopbackRedirect ? "true" : "false",
                "discovered_targets": "\(session.discoveredLoopbackTargets.count)",
                "is_local_mac": "false",
            ])
            do {
                try await loopbackHandler.openCapturedURL(link.url, context: context)
                return true
            } catch {
                DiagnosticLog.warning("session", "session_open_link_error", fields: [
                    "attempt": "\(session.attempt)",
                    "error": error.localizedDescription,
                ])
                guard activeSessionInstanceID == sessionInstanceID else { return false }
                activeSession?.errorMessage = error.localizedDescription
                lastError = error.localizedDescription
                return false
            }
        }

        openLinkGeneration &+= 1
        let expectedOpenGeneration = openLinkGeneration
        hasOpenedLinkInActiveSession = false
        let pendingReconcile = loopbackReconcileTask
        loopbackReconcileTask = nil
        pendingReconcile?.cancel()
        await pendingReconcile?.value

        guard activeSessionInstanceID == sessionInstanceID,
              openLinkGeneration == expectedOpenGeneration,
              let currentSession = activeSession,
              !currentSession.isCompleted,
              !currentSession.isFailed else {
            return false
        }

        let attempt = currentSession.attempt
        let initialTargets = currentSession.discoveredLoopbackTargets
        let context = makeLoopbackForwardContext(for: currentSession)

        DiagnosticLog.info("session", "session_open_link", fields: [
            "attempt": "\(attempt)",
            "source": link.source,
            "has_loopback": link.hasLoopbackRedirect ? "true" : "false",
            "discovered_targets": "\(initialTargets.count)",
            "is_local_mac": isRequestFromLocalMac(currentSession.request) ? "true" : "false",
        ])

        do {
            try await loopbackHandler.openCapturedURL(link.url, context: context)
            guard activeSessionInstanceID == sessionInstanceID,
                  openLinkGeneration == expectedOpenGeneration,
                  let updatedSession = activeSession,
                  !updatedSession.isCompleted,
                  !updatedSession.isFailed else {
                return true
            }
            hasOpenedLinkInActiveSession = true
            if updatedSession.discoveredLoopbackTargets != initialTargets {
                scheduleLoopbackListenerReconciliation(sessionInstanceID: sessionInstanceID)
            }
            return true
        } catch {
            DiagnosticLog.warning("session", "session_open_link_error", fields: [
                "attempt": "\(attempt)",
                "error": error.localizedDescription,
            ])
            guard activeSessionInstanceID == sessionInstanceID,
                  openLinkGeneration == expectedOpenGeneration else { return false }
            activeSession?.errorMessage = error.localizedDescription
            lastError = error.localizedDescription
            return false
        }
    }

    private func makeLoopbackForwardContext(for session: ActiveLiveSession) -> LoopbackForwardContext {
        let sessionInstanceID = session.sessionInstanceID
        return LoopbackForwardContext(
            requestID: session.request.id,
            attempt: session.attempt,
            sessionInstanceID: sessionInstanceID,
            hostID: session.request.hostID,
            isLocalMacHost: isRequestFromLocalMac(session.request),
            discoveredLoopbackTargets: session.discoveredLoopbackTargets
        ) { [weak self] loopbackReq in
            guard let self else {
                throw AppCoordinatorError.noActiveSession
            }
            return try await self.sendLoopbackHTTPRequest(
                loopbackReq,
                expectedSessionInstanceID: sessionInstanceID
            )
        }
    }

    private func resetOpenedLinkState() {
        openLinkGeneration &+= 1
        hasOpenedLinkInActiveSession = false
        loopbackReconcileTask?.cancel()
        loopbackReconcileTask = nil
    }

    private func scheduleLoopbackListenerReconciliation(sessionInstanceID: UUID) {
        guard activeSessionInstanceID == sessionInstanceID,
              let session = activeSession,
              !session.isCompleted,
              !session.isFailed,
              hasOpenedLinkInActiveSession else {
            return
        }

        let previousTask = loopbackReconcileTask
        previousTask?.cancel()
        let expectedOpenGeneration = openLinkGeneration

        loopbackReconcileTask = Task { @MainActor [weak self] in
            await previousTask?.value
            guard !Task.isCancelled,
                  let self,
                  self.activeSessionInstanceID == sessionInstanceID,
                  self.openLinkGeneration == expectedOpenGeneration,
                  let currentSession = self.activeSession,
                  !currentSession.isCompleted,
                  !currentSession.isFailed,
                  self.hasOpenedLinkInActiveSession else {
                return
            }

            let context = self.makeLoopbackForwardContext(for: currentSession)
            do {
                try await self.loopbackHandler.reconcileLoopbackListeners(context: context)
                guard !Task.isCancelled,
                      self.activeSessionInstanceID == sessionInstanceID,
                      self.openLinkGeneration == expectedOpenGeneration else {
                    return
                }
                if let prevErr = self.activeSession?.errorMessage, self.lastError == prevErr {
                    self.lastError = nil
                }
                self.activeSession?.errorMessage = nil
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled,
                      self.activeSessionInstanceID == sessionInstanceID,
                      self.openLinkGeneration == expectedOpenGeneration else {
                    return
                }
                DiagnosticLog.warning("session", "session_reconcile_loopback_error", fields: [
                    "attempt": "\(currentSession.attempt)",
                    "error": error.localizedDescription,
                ])
                self.activeSession?.errorMessage = error.localizedDescription
                self.lastError = error.localizedDescription
            }
        }
    }

    public func updateAPNsToken(_ token: String) async throws {
        guard let deviceID, !deviceID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        try await relayClient.updateAPNsToken(deviceID: deviceID, apnsToken: token)
    }

    public func connectMacPresenceSocket() async throws -> MacPresenceSocket {
        guard isSignedIn, let deviceID, !deviceID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        return try await relayClient.connectMacPresenceSocket()
    }

    public func clearBrowserSession() async {
        resetOpenedLinkState()
        do {
            try await loopbackHandler.clearBrowserSession()
        } catch {
            activeSession?.errorMessage = error.localizedDescription
            lastError = error.localizedDescription
        }
    }

    public func submitPastedLoopbackURL(
        _ rawURLString: String
    ) async throws -> Agentaccess_V1_LoopbackHTTPResponse {
        let trimmed = rawURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let components = URLComponents(string: trimmed) else {
            throw AppCoordinatorError.invalidLoopbackURL("Enter a valid http:// loopback callback URL.")
        }
        guard components.scheme?.lowercased() == "http" else {
            throw AppCoordinatorError.invalidLoopbackURL("Loopback callback URL must use http://.")
        }
        guard let rawHost = components.host,
              !rawHost.isEmpty,
              URLUtilities.isLoopbackHost(rawHost) else {
            throw AppCoordinatorError.invalidLoopbackURL("Host must be localhost, 127.0.0.1, or [::1].")
        }
        guard let port = components.port, (1...65535).contains(port) else {
            throw AppCoordinatorError.invalidLoopbackURL("Loopback callback URL must include an explicit port (1-65535).")
        }

        let cleanHost = rawHost
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        let hostHeader = cleanHost == "::1" ? "[::1]:\(port)" : "\(cleanHost):\(port)"

        var pathAndQuery = components.percentEncodedPath
        if pathAndQuery.isEmpty {
            pathAndQuery = "/"
        } else if !pathAndQuery.hasPrefix("/") {
            pathAndQuery = "/" + pathAndQuery
        }
        if let query = components.percentEncodedQuery, !query.isEmpty {
            pathAndQuery += "?\(query)"
        }

        var loopbackRequest = Agentaccess_V1_LoopbackHTTPRequest()
        loopbackRequest.correlationID = UUID().uuidString.lowercased()
        loopbackRequest.port = UInt32(port)
        loopbackRequest.method = "GET"
        loopbackRequest.pathAndQuery = pathAndQuery
        loopbackRequest.hostHeader = hostHeader

        return try await sendLoopbackHTTPRequest(loopbackRequest)
    }

    public func sendLoopbackHTTPRequest(
        _ request: Agentaccess_V1_LoopbackHTTPRequest,
        expectedSessionInstanceID: UUID? = nil
    ) async throws -> Agentaccess_V1_LoopbackHTTPResponse {
        guard let sender = activeFrameSender,
              let currentInstanceID = activeSessionInstanceID else {
            throw AppCoordinatorError.noActiveSession
        }
        if let expectedSessionInstanceID, expectedSessionInstanceID != currentInstanceID {
            throw AppCoordinatorError.noActiveSession
        }
        try validateLoopbackHTTPRequest(request)

        let correlationID = request.correlationID
        guard pendingLoopbackResponses[correlationID] == nil else {
            throw RelayClientError.invalidRequest("duplicate loopback correlation_id \(correlationID)")
        }

        var frame = Agentaccess_V1_SessionFrame()
        frame.payload = .loopbackHTTPRequest(request)

        let timeoutDuration = self.loopbackTimeout
        let port = request.port
        let startedAt = Date()
        DiagnosticLog.info("session", "loopback_forward_start", fields: [
            "port": "\(port)",
        ])
        do {
            let response: Agentaccess_V1_LoopbackHTTPResponse = try await withCheckedThrowingContinuation { continuation in
                let timeoutTask = Task { @MainActor [weak self] in
                    if timeoutDuration > .zero {
                        try? await Task.sleep(for: timeoutDuration)
                    }
                    guard !Task.isCancelled, let self else { return }
                    guard self.activeSessionInstanceID == currentInstanceID else { return }
                    if let pending = self.pendingLoopbackResponses.removeValue(forKey: correlationID) {
                        pending.continuation.resume(throwing: AppCoordinatorError.loopbackTimeout)
                    }
                }

                pendingLoopbackResponses[correlationID] = PendingLoopback(
                    continuation: continuation,
                    timeoutTask: timeoutTask
                )

                Task { @MainActor [weak self] in
                    do {
                        try await sender.send(frame, outcome: .unspecified)
                    } catch {
                        if let pending = self?.pendingLoopbackResponses.removeValue(forKey: correlationID) {
                            pending.timeoutTask.cancel()
                            pending.continuation.resume(throwing: error)
                        }
                    }
                }
            }
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            DiagnosticLog.info("session", "loopback_forward_ok", fields: [
                "port": "\(port)",
                "status": "\(response.statusCode)",
                "duration_ms": "\(durationMs)",
                "has_error": response.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "false" : "true",
            ])
            return response
        } catch {
            let durationMs = Int((Date().timeIntervalSince(startedAt) * 1000).rounded())
            DiagnosticLog.warning("session", "loopback_forward_error", fields: [
                "port": "\(port)",
                "duration_ms": "\(durationMs)",
                "error": error.localizedDescription,
            ])
            throw error
        }
    }

    private func ensureSessionStartStillValid(sessionInstanceID: UUID) throws {
        try Task.checkCancellation()
        guard activeSessionInstanceID == sessionInstanceID else {
            throw CancellationError()
        }
    }

    private func handleFrameSendFailure(
        requestID: String,
        sessionInstanceID: UUID,
        error: Error
    ) {
        guard activeSessionInstanceID == sessionInstanceID else { return }
        handleRecoverableSessionFailure(
            requestID: requestID,
            sessionInstanceID: sessionInstanceID,
            message: error.localizedDescription,
            exitCode: nil,
            reasonKind: "frame_send_error"
        )
    }

    private func receiveWithGapDeadline(
        socket: AppSessionSocket,
        reorderBuffer: SessionReorderBuffer,
        gapTimeout: Duration,
        extraDeadline: ContinuousClock.Instant? = nil
    ) async throws -> AppSessionInboundEvent {
        let now = ContinuousClock.now
        var deadline = extraDeadline
        if let gapSince = reorderBuffer.gapSince, reorderBuffer.hasGap {
            let gapDeadline = gapSince + gapTimeout
            if let existing = deadline {
                deadline = min(existing, gapDeadline)
            } else {
                deadline = gapDeadline
            }
        }
        guard let deadline else {
            return try await socket.receive()
        }
        if now >= deadline {
            throw SessionReorderError.gapTimeout
        }
        let remaining = now.duration(to: deadline)

        final class TimeoutFlag: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set() { lock.withLock { value = true } }
            var isSet: Bool { lock.withLock { value } }
        }
        let timedOut = TimeoutFlag()
        let timeoutTask = Task {
            do {
                try await Task.sleep(for: remaining)
            } catch {
                return
            }
            timedOut.set()
            socket.close(reason: "receive deadline expired")
        }
        defer { timeoutTask.cancel() }

        do {
            return try await socket.receive()
        } catch {
            if timedOut.isSet {
                throw SessionReorderError.gapTimeout
            }
            throw error
        }
    }

    private func fetchSessionBlobWithTimeout(
        ref: Agentaccess_V1_WireFrameBlobRef,
        timeout: Duration
    ) async throws -> Agentaccess_V1_WireFrame {
        let client = self.relayClient
        return try await withThrowingTaskGroup(of: Agentaccess_V1_WireFrame.self) { group in
            group.addTask {
                try await client.getSessionBlob(
                    requestID: ref.requestID,
                    attempt: ref.attempt,
                    direction: ref.direction,
                    seq: ref.seq
                )
            }
            group.addTask {
                try await Task.sleep(for: timeout)
                throw SessionReorderError.blobFetchTimeout
            }
            let wf = try await group.next()!
            group.cancelAll()
            return wf
        }
    }

    private func finalizeTerminalSessionClose(
        requestID: String,
        attempt: UInt32,
        sessionInstanceID: UUID,
        detail: String
    ) {
        DiagnosticLog.info("session", "session_terminal_close", fields: [
            "attempt": "\(attempt)",
            "detail": detail,
        ])
        requests.removeAll { $0.id == requestID }
        cleanupLiveTransport(expectedSessionInstanceID: sessionInstanceID, clearSessionInstanceID: true)
        if activeSession?.isCompleted != true {
            activeSession = nil
        }
    }

    private func reconcileTerminalSessionClose(
        requestID: String,
        attempt: UInt32,
        sessionInstanceID: UUID,
        detail: String,
        expectedCompleted: Bool
    ) async {
        guard activeSessionInstanceID == sessionInstanceID else { return }
        if expectedCompleted {
            if let authoritative = try? await relayClient.getRequest(id: requestID) {
                guard activeSessionInstanceID == sessionInstanceID else { return }
                if authoritative.state == .completed {
                    activeSession?.isCompleted = true
                    requests.removeAll { $0.id == requestID }
                    cleanupLiveTransport(expectedSessionInstanceID: sessionInstanceID, clearSessionInstanceID: false, closeReason: "completed")
                    scheduleCompletedAutoDismiss(for: sessionInstanceID)
                    return
                }
                finalizeTerminalSessionClose(
                    requestID: requestID,
                    attempt: attempt,
                    sessionInstanceID: sessionInstanceID,
                    detail: formatRequestState(authoritative.state)
                )
                return
            }
            guard activeSessionInstanceID == sessionInstanceID else { return }
            activeSession?.isCompleted = true
            requests.removeAll { $0.id == requestID }
            cleanupLiveTransport(expectedSessionInstanceID: sessionInstanceID, clearSessionInstanceID: false, closeReason: "completed")
            scheduleCompletedAutoDismiss(for: sessionInstanceID)
            return
        }
        finalizeTerminalSessionClose(
            requestID: requestID,
            attempt: attempt,
            sessionInstanceID: sessionInstanceID,
            detail: detail
        )
    }

    private func runSessionReceiveLoop(
        requestID: String,
        attempt: UInt32,
        sessionInstanceID: UUID,
        socket: AppSessionSocket,
        cipher: SessionCipher
    ) async {
        var reorderBuffer = SessionReorderBuffer()
        var sawTerminalClose = false
        var terminalDetail = ""
        var awaitingCompletedExit = false
        var terminalDrainDeadline: ContinuousClock.Instant?

        while !Task.isCancelled {
            guard activeSessionInstanceID == sessionInstanceID else { return }
            do {
                let event = try await receiveWithGapDeadline(
                    socket: socket,
                    reorderBuffer: reorderBuffer,
                    gapTimeout: SessionReorderBuffer.defaultGapTimeout,
                    extraDeadline: terminalDrainDeadline
                )
                guard !Task.isCancelled, activeSessionInstanceID == sessionInstanceID else { return }

                let entry: ReorderEntry
                switch event {
                case .wireFrame(let wf):
                    guard wf.requestID == requestID,
                          wf.attempt == attempt,
                          wf.direction == .hostToApp else {
                        continue
                    }
                    entry = .wireFrame(wf)
                case .blobRef(let ref):
                    guard ref.requestID == requestID,
                          ref.attempt == attempt,
                          ref.direction == .hostToApp else {
                        continue
                    }
                    entry = .blobRef(ref)
                case .socketClosed(let reason, let detail):
                    if reason == .requestTerminal {
                        let isCompleted = detail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "completed"
                        if reorderBuffer.hasGap || isCompleted {
                            // Finish draining buffered frames & any in-flight ordered
                            // CommandExited (e.g. when SocketPing observed COMPLETED
                            // while the relay was clearing APNs notifications before
                            // forwarding CommandExited).
                            sawTerminalClose = true
                            terminalDetail = detail
                            if isCompleted {
                                awaitingCompletedExit = true
                                if terminalDrainDeadline == nil {
                                    terminalDrainDeadline = .now + completedDrainTimeout
                                }
                            }
                            continue
                        }
                        finalizeTerminalSessionClose(
                            requestID: requestID,
                            attempt: attempt,
                            sessionInstanceID: sessionInstanceID,
                            detail: detail
                        )
                        return
                    }
                    let msg = detail.isEmpty ? "Session interrupted (\(reason))." : detail
                    handleRecoverableSessionFailure(
                        requestID: requestID,
                        sessionInstanceID: sessionInstanceID,
                        message: msg,
                        exitCode: nil,
                        reasonKind: "socket_closed_\(reason)"
                    )
                    return
                }

                let ready = try reorderBuffer.push(entry, now: .now)
                for item in ready {
                    let wireFrame: Agentaccess_V1_WireFrame
                    switch item {
                    case .wireFrame(let wf):
                        wireFrame = wf
                    case .blobRef(let ref):
                        wireFrame = try await fetchSessionBlobWithTimeout(
                            ref: ref,
                            timeout: SessionReorderBuffer.defaultBlobFetchTimeout
                        )
                        // Exclude blob download time from reorder & completed drain timeouts.
                        let afterBlob = ContinuousClock.now
                        reorderBuffer.resetGapClock(now: afterBlob)
                        if awaitingCompletedExit {
                            terminalDrainDeadline = afterBlob + completedDrainTimeout
                        }
                    }
                    guard !Task.isCancelled, activeSessionInstanceID == sessionInstanceID else { return }
                    let sessionFrame = try cipher.open(wireFrame)
                    handleInboundSessionFrame(
                        sessionFrame,
                        requestID: requestID,
                        sessionInstanceID: sessionInstanceID
                    )
                    if activeSession == nil || activeSession?.isCompleted == true || activeSession?.isFailed == true || activeSessionInstanceID != sessionInstanceID {
                        return
                    }
                }

                if sawTerminalClose && !awaitingCompletedExit && !reorderBuffer.hasGap {
                    finalizeTerminalSessionClose(
                        requestID: requestID,
                        attempt: attempt,
                        sessionInstanceID: sessionInstanceID,
                        detail: terminalDetail
                    )
                    return
                }
            } catch is CancellationError {
                return
            } catch let reorderErr as SessionReorderError {
                guard !Task.isCancelled, activeSessionInstanceID == sessionInstanceID else { return }
                if sawTerminalClose {
                    await reconcileTerminalSessionClose(
                        requestID: requestID,
                        attempt: attempt,
                        sessionInstanceID: sessionInstanceID,
                        detail: terminalDetail,
                        expectedCompleted: awaitingCompletedExit
                    )
                    return
                }
                handleRecoverableSessionFailure(
                    requestID: requestID,
                    sessionInstanceID: sessionInstanceID,
                    message: reorderErr.localizedDescription,
                    exitCode: nil,
                    reasonKind: "reorder_error"
                )
                return
            } catch let relayErr as RelayClientError {
                guard !Task.isCancelled, activeSessionInstanceID == sessionInstanceID else { return }
                if sawTerminalClose {
                    await reconcileTerminalSessionClose(
                        requestID: requestID,
                        attempt: attempt,
                        sessionInstanceID: sessionInstanceID,
                        detail: terminalDetail,
                        expectedCompleted: awaitingCompletedExit
                    )
                    return
                }
                if case .socketClosed(let reason, let detail) = relayErr, reason == .requestTerminal {
                    finalizeTerminalSessionClose(
                        requestID: requestID,
                        attempt: attempt,
                        sessionInstanceID: sessionInstanceID,
                        detail: detail ?? ""
                    )
                    return
                }
                // On unexplained WS close/network drop, re-derive authoritative state over HTTP.
                if let authoritative = try? await relayClient.getRequest(id: requestID),
                   isTerminalState(authoritative.state) {
                    guard !Task.isCancelled, activeSessionInstanceID == sessionInstanceID else { return }
                    if authoritative.state == .completed {
                        activeSession?.isCompleted = true
                        requests.removeAll { $0.id == requestID }
                        cleanupLiveTransport(expectedSessionInstanceID: sessionInstanceID, clearSessionInstanceID: false, closeReason: "completed")
                        scheduleCompletedAutoDismiss(for: sessionInstanceID)
                    } else {
                        finalizeTerminalSessionClose(
                            requestID: requestID,
                            attempt: attempt,
                            sessionInstanceID: sessionInstanceID,
                            detail: formatRequestState(authoritative.state)
                        )
                    }
                    return
                }
                let reasonKind: String
                if case .sessionClosed(let code, _) = relayErr {
                    reasonKind = "ws_close_\(code)"
                } else {
                    reasonKind = "relay_error"
                }
                handleRecoverableSessionFailure(
                    requestID: requestID,
                    sessionInstanceID: sessionInstanceID,
                    message: relayErr.localizedDescription,
                    exitCode: nil,
                    reasonKind: reasonKind
                )
                return
            } catch {
                guard !Task.isCancelled, activeSessionInstanceID == sessionInstanceID else { return }
                handleRecoverableSessionFailure(
                    requestID: requestID,
                    sessionInstanceID: sessionInstanceID,
                    message: error.localizedDescription,
                    exitCode: nil,
                    reasonKind: "decrypt_or_transport_error"
                )
                return
            }
        }
    }

    private func handleInboundSessionFrame(
        _ frame: Agentaccess_V1_SessionFrame,
        requestID: String,
        sessionInstanceID: UUID
    ) {
        guard activeSessionInstanceID == sessionInstanceID else { return }

        switch frame.payload {
        case .terminalOutput(let output):
            if let buffer = activeTerminalBuffer {
                buffer.append(output.data)
                activeSession?.terminalText = buffer.text
            } else {
                let chunk = String(decoding: output.data, as: UTF8.self)
                activeSession?.terminalText += chunk
            }
            if let scanner = activeScanner {
                let urls = scanner.feed(output.data)
                for url in urls {
                    appendCapturedLink(url: url, source: "terminal", sessionInstanceID: sessionInstanceID)
                }
                scheduleWrapFlushIfNeeded(scanner: scanner, sessionInstanceID: sessionInstanceID)
            }
        case .capturedURL(let captured):
            activeScanner?.markSeen(captured.url)
            if let url = URL(string: captured.url) {
                appendCapturedLink(url: url, source: captured.source, sessionInstanceID: sessionInstanceID)
            }
        case .loopbackHTTPResponse(let response):
            if let pending = pendingLoopbackResponses.removeValue(forKey: response.correlationID) {
                pending.timeoutTask.cancel()
                pending.continuation.resume(returning: response)
            }
        case .loopbackListeners(let listeners):
            // SessionCipher validates host, port range and uniqueness before delivery.
            let targets = listeners.targets.map {
                LoopbackTarget(port: UInt16($0.port), expectedPath: nil, host: $0.host)
            }
            let previousTargets = activeSession?.discoveredLoopbackTargets ?? []
            activeSession?.discoveredLoopbackTargets = targets
            DiagnosticLog.info("session", "session_loopback_listeners", fields: [
                "attempt": "\(activeSession?.attempt ?? 0)",
                "count": "\(targets.count)",
            ])
            if targets != previousTargets {
                scheduleLoopbackListenerReconciliation(sessionInstanceID: sessionInstanceID)
            }
        case .commandExited(let exited):
            let durationMs = activeSession.map { Int((clock().timeIntervalSince($0.startedAt) * 1000).rounded()) } ?? 0
            let termChars = activeSession?.terminalText.count ?? 0
            let linkCount = activeSession?.links.count ?? 0
            let attemptNum = activeSession?.attempt ?? 0
            DiagnosticLog.info("session", "session_command_exited", fields: [
                "attempt": "\(attemptNum)",
                "exit_code": "\(exited.exitCode)",
                "duration_ms": "\(durationMs)",
                "terminal_chars": "\(termChars)",
                "link_count": "\(linkCount)",
            ])
            if exited.exitCode == 0 {
                if let flushed = activeScanner?.flush() {
                    for url in flushed {
                        appendCapturedLink(url: url, source: "terminal", sessionInstanceID: sessionInstanceID)
                    }
                }
                activeSession?.isCompleted = true
                requests.removeAll { $0.id == requestID }
                cleanupLiveTransport(
                    expectedSessionInstanceID: sessionInstanceID,
                    clearSessionInstanceID: false,
                    closeReason: "completed"
                )
                scheduleCompletedAutoDismiss(for: sessionInstanceID)
            } else {
                let msg = exited.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? "Command exited with code \(exited.exitCode). Review the terminal output or try again."
                    : exited.errorMessage
                handleRecoverableSessionFailure(
                    requestID: requestID,
                    sessionInstanceID: sessionInstanceID,
                    message: msg,
                    exitCode: exited.exitCode,
                    reasonKind: "command_exited_nonzero"
                )
            }
        default:
            break
        }
    }

    private func handleRecoverableSessionFailure(
        requestID: String,
        sessionInstanceID: UUID,
        message: String,
        exitCode: Int32?,
        reasonKind: String
    ) {
        guard activeSessionInstanceID == sessionInstanceID else { return }
        let attemptNum = activeSession?.attempt ?? 0
        let durationMs = activeSession.map { Int((clock().timeIntervalSince($0.startedAt) * 1000).rounded()) } ?? 0
        DiagnosticLog.warning("session", "session_recoverable_failure", fields: [
            "attempt": "\(attemptNum)",
            "reason_kind": reasonKind,
            "exit_code": exitCode.map(String.init) ?? "-",
            "duration_ms": "\(durationMs)",
            "terminal_chars": "\(activeSession?.terminalText.count ?? 0)",
        ])
        lastError = message
        cleanupLiveTransport(expectedSessionInstanceID: sessionInstanceID, clearSessionInstanceID: true)
        revertRequestToPending(requestID: requestID)
        if var session = activeSession, session.sessionInstanceID == sessionInstanceID {
            session.failureMessage = message
            session.failedExitCode = exitCode
            session.errorMessage = nil
            activeSession = session
        } else {
            activeSession = nil
        }
    }

    private func cleanupLiveTransport(
        expectedSessionInstanceID: UUID,
        clearSessionInstanceID: Bool,
        closeReason: String? = nil
    ) {
        guard activeSessionInstanceID == expectedSessionInstanceID else { return }
        activeSession?.discoveredLoopbackTargets = []
        resetOpenedLinkState()
        let senderToClose = activeFrameSender
        activeFrameSender = nil
        if let senderToClose {
            Task {
                await senderToClose.close()
            }
        }
        activeSocket?.close(reason: closeReason)
        activeSocket = nil
        activeCipher = nil
        activeScanner = nil
        activeTerminalBuffer = nil
        urlWrapFlushTask?.cancel()
        urlWrapFlushTask = nil
        sessionReceiveTask?.cancel()
        sessionReceiveTask = nil
        if clearSessionInstanceID {
            activeSessionInstanceID = nil
        }
        cancelPendingLoopbackContinuations(with: AppCoordinatorError.noActiveSession)
    }

    private func tearDownActiveSessionState(
        reason: String?,
        loopbackError: Error
    ) async {
        sessionReceiveTask?.cancel()
        sessionReceiveTask = nil
        urlWrapFlushTask?.cancel()
        urlWrapFlushTask = nil
        resetOpenedLinkState()
        testSessionTask?.cancel()
        testSessionTask = nil
        completedAutoDismissTask?.cancel()
        completedAutoDismissTask = nil
        if let sender = activeFrameSender {
            await sender.close()
        }
        activeFrameSender = nil
        activeSocket?.close(reason: reason)
        activeSocket = nil
        activeCipher = nil
        activeScanner = nil
        activeTerminalBuffer = nil
        activeSession = nil
        activeSessionInstanceID = nil
        isStartingSession = false
        startingRequestID = nil
        cancelPendingLoopbackContinuations(with: loopbackError)
    }

    private func cancelPendingLoopbackContinuations(with error: Error) {
        let pending = pendingLoopbackResponses
        pendingLoopbackResponses.removeAll()
        for (_, item) in pending {
            item.timeoutTask.cancel()
            item.continuation.resume(throwing: error)
        }
    }

    private func scheduleWrapFlushIfNeeded(scanner: ANSIURLScanner, sessionInstanceID: UUID) {
        urlWrapFlushTask?.cancel()
        urlWrapFlushTask = nil
        guard scanner.hasPendingWrap else { return }
        urlWrapFlushTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .milliseconds(150))
            } catch {
                return
            }
            guard !Task.isCancelled,
                  let self,
                  self.activeSessionInstanceID == sessionInstanceID else { return }
            self.urlWrapFlushTask = nil
            for url in scanner.flushPendingWrap() {
                self.appendCapturedLink(url: url, source: "terminal", sessionInstanceID: sessionInstanceID)
            }
        }
    }

    private func appendCapturedLink(url: URL, source: String, sessionInstanceID: UUID) {
        guard activeSessionInstanceID == sessionInstanceID,
              var session = activeSession else { return }
        if session.links.contains(where: { $0.url == url }) {
            return
        }
        let link = CapturedLink(url: url, source: source)
        DiagnosticLog.info("session", "session_url_captured", fields: [
            "attempt": "\(session.attempt)",
            "source": source,
            "has_loopback": link.hasLoopbackRedirect ? "true" : "false",
        ])
        // Insert at the end of its priority tier so external loopback OAuth URLs
        // appear ahead of manual paste links and direct http://localhost noise.
        if let insertIdx = session.links.firstIndex(where: { $0.priorityRank > link.priorityRank }) {
            session.links.insert(link, at: insertIdx)
        } else {
            session.links.append(link)
        }
        activeSession = session
    }

    private func updateRequestInList(_ request: DecryptedRequest) {
        if let idx = requests.firstIndex(where: { $0.id == request.id }) {
            requests[idx] = request
        } else {
            requests.append(request)
        }
        requests = Self.sortRequests(requests)
    }

    private func revertRequestToPending(requestID: String) {
        guard let idx = requests.firstIndex(where: { $0.id == requestID }) else { return }
        let current = requests[idx]
        requests[idx] = current.withState(.pending, activeDeviceID: nil, snoozeUntil: nil)
        requests = Self.sortRequests(requests)
    }

    public func setLocalMacHost(_ hostID: String, isLocal: Bool) throws {
        guard platform == .macos else { return }
        if isLocal {
            try keychain.addLocalHostID(hostID)
            localPairedHostIDs.insert(hostID)
        } else {
            try keychain.removeLocalHostID(hostID)
            localPairedHostIDs.remove(hostID)
        }
    }

    public func isRequestFromLocalMac(_ request: DecryptedRequest) -> Bool {
        guard platform == .macos else { return false }
        if localPairedHostIDs.contains(request.hostID) {
            return true
        }
        if request.payload.hasMachineID,
           let localFP = localMachineFingerprint,
           !localFP.isEmpty,
           request.payload.machineID == localFP {
            return true
        }
        return false
    }

    private func recordLocalMacHostIfMatched(hostID: String, payload: Agentaccess_V1_RequestPayload) {
        guard platform == .macos,
              payload.hasMachineID,
              let localFP = localMachineFingerprint,
              !localFP.isEmpty,
              payload.machineID == localFP,
              !localPairedHostIDs.contains(hostID) else {
            return
        }
        try? keychain.addLocalHostID(hostID)
        localPairedHostIDs.insert(hostID)
        DiagnosticLog.info("coordinator", "auto_detected_local_mac_host")
    }

    // MARK: - Pairing & Devices

    @discardableResult
    public func approvePairing(
        rawCodeOrURI: String,
        isLocalMacHost: Bool = false
    ) async throws -> Agentaccess_V1_HostRecord {
        guard let userID, !userID.isEmpty else {
            throw AppCoordinatorError.notSignedIn
        }
        guard let accountKey = try keychain.loadAccountKey(userID: userID) else {
            throw AppCoordinatorError.accountKeyMissing
        }

        isBusy = true
        defer { isBusy = false }
        lastError = nil

        let canonicalCode = try PairingCrypto.parsePairingURI(rawCodeOrURI)
        let lookupID = try PairingCrypto.pairingLookupID(code: canonicalCode)
        let view = try await relayClient.getPairingSession(lookupID: lookupID)

        try PairingCrypto.verifyPairingPubMAC(
            code: canonicalCode,
            lookupID: view.lookupID,
            hostPub: view.hostEphemeralPub,
            hostName: view.hostName,
            mac: view.pubMac
        )

        let hostID = "host_\(UUID().uuidString.lowercased())"
        let (hostToken, hostTokenHash) = try E2EE.generateOpaqueToken()
        let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)

        var secret = Agentaccess_V1_PairingSecretPayload()
        secret.hostID = hostID
        secret.hostKey = hostKey
        secret.hostToken = hostToken
        secret.userID = userID

        let (hpkeEnc, hpkeCiphertext) = try PairingCrypto.sealPairingSecret(
            code: canonicalCode,
            view: view,
            secret: secret
        )

        var approveRequest = Agentaccess_V1_PairingApproveRequest()
        approveRequest.hostID = hostID
        approveRequest.hpkeEnc = hpkeEnc
        approveRequest.hpkeCiphertext = hpkeCiphertext
        approveRequest.hostName = view.hostName
        approveRequest.hostTokenHash = hostTokenHash

        let response = try await relayClient.approvePairing(lookupID: lookupID, request: approveRequest)

        if isLocalMacHost && platform == .macos {
            try keychain.addLocalHostID(response.host.id)
            localPairedHostIDs.insert(response.host.id)
        }

        if !hosts.contains(where: { $0.id == response.host.id }) {
            hosts.append(response.host)
        }
        hasLoadedDevices = true
        return response.host
    }

    public func refreshDevices() async throws {
        let response = try await relayClient.listDevices()
        devices = response.devices
        hosts = response.hosts
        hasLoadedDevices = true
    }

    public func revokeDeviceOrHost(id: String) async throws {
        lastError = nil
        lastErrorIsSubscriptionInactive = false
        let isSelfRevoke = (id == self.deviceID)
        try await relayClient.revokeDeviceOrHost(id: id)
        if isSelfRevoke {
            await tearDownActiveSessionState(
                reason: "device revoked",
                loopbackError: RelayClientError.socketClosed(
                    reason: .requestTerminal,
                    detail: "device revoked"
                )
            )
            // Preserve the shared iCloud Keychain account key while clearing this device's session.
            try keychain.clearLocalState(includeAccountKeyForUserID: nil)
            relayClient.setDeviceToken(nil)
            isSignedIn = false
            userID = nil
            deviceID = nil
            accountKeyReady = false
            accountKeySyncPending = false
            expectedAccountKeyID = nil
            entitlement = nil
            requests = []
            devices = []
            hosts = []
            hasLoadedDevices = false
            localPairedHostIDs = []
            return
        }
        devices.removeAll { $0.id == id }
        hosts.removeAll { $0.id == id }
        if localPairedHostIDs.contains(id) {
            try keychain.removeLocalHostID(id)
            localPairedHostIDs.remove(id)
        }
    }

    // MARK: - Settings: Relay URL & Test Request

    public func updateRelayURL(_ url: URL) throws {
        let oldOrigin = currentRelayOrigin
        try relayClient.updateBaseURL(url)
        let newOrigin = currentRelayOrigin
        relayURLString = relayClient.baseURL.absoluteString

        if oldOrigin != newOrigin {
            sessionReceiveTask?.cancel()
            sessionReceiveTask = nil
            urlWrapFlushTask?.cancel()
            urlWrapFlushTask = nil
            resetOpenedLinkState()
            testSessionTask?.cancel()
            testSessionTask = nil
            if let sender = activeFrameSender {
                Task {
                    await sender.close()
                }
            }
            activeFrameSender = nil
            activeSocket?.close(reason: "relay origin changed")
            activeSocket = nil
            activeCipher = nil
            activeScanner = nil
            activeTerminalBuffer = nil
            activeSession = nil
            activeSessionInstanceID = nil
            isStartingSession = false
            startingRequestID = nil
            cancelPendingLoopbackContinuations(with: AppCoordinatorError.noActiveSession)

            isSignedIn = false
            userID = nil
            deviceID = nil
            accountKeyReady = false
            accountKeySyncPending = false
            expectedAccountKeyID = nil
            entitlement = nil
            requests = []
            devices = []
            hosts = []
            hasLoadedDevices = false
            lastError = nil
            lastErrorIsSubscriptionInactive = false
        }
    }

    // Per spec.md ("Send Test Request"): plays a canned transcript that completes, since no host is attached.
    public func startTestRequest() throws {
        guard activeSession == nil, !isStartingSession else {
            throw AppCoordinatorError.sessionAlreadyActive
        }

        var gitRepo = Agentaccess_V1_GitRepo()
        gitRepo.name = "agent-access"
        var project = Agentaccess_V1_Project()
        project.kind = .gitRepo(gitRepo)

        var caller = Agentaccess_V1_AgentCaller()
        caller.harness = "agent-access"
        caller.model = "test-session"
        var requester = Agentaccess_V1_Requester()
        requester.kind = .agent(caller)

        var payload = Agentaccess_V1_RequestPayload()
        payload.command = ["echo", "Agent Access test authentication"]
        payload.reason = "Verify end-to-end prompt delivery, clickable domain links, and live session controls."
        payload.project = project
        payload.account = "test@agent-access.dev"
        payload.requester = requester
        payload.ttlSeconds = 300
        payload.hostName = "Test Host"

        let now = clock()
        let sessionInstanceID = UUID()
        let request = DecryptedRequest(
            id: "test-\(UUID().uuidString.lowercased())",
            userID: userID ?? "test-user",
            hostID: "test-host",
            state: .inProgress,
            createdAt: now,
            triggerAt: now,
            escalateAt: now.addingTimeInterval(300),
            expiresAt: now.addingTimeInterval(24 * 3600),
            activeDeviceID: deviceID,
            attempt: 1,
            payload: payload
        )

        let testURL = AgentAccessConstants.privacyPolicyURL
        var session = ActiveLiveSession(
            request: request,
            attempt: 1,
            sessionInstanceID: sessionInstanceID,
            terminalText: "$ echo \"Agent Access test authentication\"\n",
            links: [],
            isTestSession: true,
            startedAt: now,
            ttlSeconds: 300
        )
        session.terminalText += "Open verification link: \(testURL.absoluteString)\n"
        session.links.append(CapturedLink(url: testURL, source: "test"))
        resetOpenedLinkState()
        self.activeSessionInstanceID = sessionInstanceID
        self.activeSession = session

        let stepDelay = self.testTranscriptStepDelay
        testSessionTask?.cancel()
        testSessionTask = Task { [weak self] in
            if stepDelay > .zero {
                try? await Task.sleep(for: stepDelay)
            }
            guard !Task.isCancelled else { return }
            await MainActor.run {
                guard let self,
                      self.activeSessionInstanceID == sessionInstanceID,
                      var current = self.activeSession,
                      current.isTestSession else { return }
                if !current.isCompleted {
                    current.terminalText += "Authentication confirmed. Command exited with code 0.\n"
                    current.isCompleted = true
                    self.activeSession = current
                    self.scheduleCompletedAutoDismiss(for: sessionInstanceID)
                }
            }
        }
    }

    // MARK: - Helpers

    private static func sortRequests(_ items: [DecryptedRequest]) -> [DecryptedRequest] {
        func priority(_ state: Agentaccess_V1_RequestState) -> Int {
            switch state {
            case .inProgress: return 0
            case .pending: return 1
            case .snoozed: return 2
            default: return 3
            }
        }
        return items.sorted { lhs, rhs in
            let pL = priority(lhs.state)
            let pR = priority(rhs.state)
            if pL != pR { return pL < pR }
            if lhs.triggerAt != rhs.triggerAt { return lhs.triggerAt < rhs.triggerAt }
            if lhs.createdAt != rhs.createdAt { return lhs.createdAt > rhs.createdAt }
            return lhs.id < rhs.id
        }
    }

    private static func randomBytes(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buf -> OSStatus in
            guard let base = buf.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else {
            throw AppCoordinatorError.randomGenerationFailed(status)
        }
        return data
    }
}

#if DEBUG
extension AppCoordinator {
    public static func capture(_ fixture: CaptureScenario, platform: Agentaccess_V1_DevicePlatform) -> AppCoordinator {
        let keys = InMemoryKeychainStore()
        let coordinator = AppCoordinator(
            keychain: keys, relayClient: fixture, subscriptionController: fixture,
            platform: platform, deviceName: "Studio", localMachineFingerprint: "fixture", clock: { fixture.now }
        )
        guard fixture.scene != "signed-out" else { return coordinator }
        try! keys.saveAccountKey(fixture.key, userID: "sample")
        coordinator.isSignedIn = true
        coordinator.userID = "sample"
        coordinator.deviceID = platform == .macos ? "studio" : (platform == .ipados ? "pad" : "phone")
        coordinator.accountKeySyncPending = fixture.scene == "key-sync"
        coordinator.accountKeyReady = !coordinator.accountKeySyncPending
        coordinator.entitlement = EntitlementSummary(active: fixture.scene != "plan", entitledUntil: nil)
        coordinator.devices = fixture.inventory.devices
        coordinator.hosts = fixture.inventory.hosts
        coordinator.hasLoadedDevices = true
        coordinator.localPairedHostIDs = platform == .macos ? ["studio-host"] : []
        coordinator.requests = fixture.queue
        coordinator.activeSession = fixture.session
        return coordinator
    }
}
#endif
