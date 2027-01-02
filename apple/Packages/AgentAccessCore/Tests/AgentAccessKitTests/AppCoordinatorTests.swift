import AgentAccessE2EE
import AgentAccessProtocol
import CryptoKit
import Foundation
import SwiftUI
import Testing
@testable import AgentAccessKit

private final class MockRelayClient: RelayClientProtocol, @unchecked Sendable {
    private let lock = NSLock()

    var _baseURL: URL = URL(string: "https://agent-access.dev")!
    var _deviceToken: String?

    var baseURL: URL {
        lock.withLock { _baseURL }
    }

    var currentOrigin: String {
        lock.withLock { URLUtilities.relayOrigin(for: _baseURL) }
    }

    func updateBaseURL(_ url: URL) throws {
        let validated = try RelayURLValidator.validateHTTPBaseURL(url)
        let newOrigin = RelayURLValidator.origin(for: validated)
        lock.withLock {
            let oldOrigin = RelayURLValidator.origin(for: _baseURL)
            _baseURL = validated
            if oldOrigin != newOrigin {
                _deviceToken = nil
            }
        }
    }

    func setDeviceToken(_ token: String?) {
        lock.withLock { _deviceToken = token }
    }

    var currentToken: String? {
        lock.withLock { _deviceToken }
    }

    var appleAuthHandler: @Sendable (String, String, Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse = { _, name, platform in
        var dev = Agentaccess_V1_DeviceRecord()
        dev.id = "dev-1"
        dev.name = name
        dev.platform = platform
        dev.createdAt = 1_700_000_000

        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000

        var resp = Agentaccess_V1_AppleAuthResponse()
        resp.userID = "11111111-1111-1111-1111-111111111111"
        resp.device = dev
        resp.deviceToken = "tok-apple-1"
        resp.entitlement = ent
        return resp
    }

    var deleteAccountHandler: @Sendable (String) async throws -> Void = { _ in }
    var registerAccountKeyHandler: @Sendable (String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) = { keyID in
        var resp = Agentaccess_V1_RegisterAccountKeyResponse()
        resp.keyID = keyID
        resp.created = true
        return (resp, 200)
    }
    var listDevicesHandler: @Sendable () async throws -> Agentaccess_V1_ListDevicesResponse = { Agentaccess_V1_ListDevicesResponse() }
    var revokeHandler: @Sendable (String) async throws -> Void = { _ in }
    var getPairingSessionHandler: @Sendable (String) async throws -> Agentaccess_V1_PairingSessionView = { _ in
        throw RelayClientError.notFound("missing")
    }
    var approvePairingHandler: @Sendable (String, Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse = { _, req in
        var host = Agentaccess_V1_HostRecord()
        host.id = req.hostID
        host.name = req.hostName
        host.createdAt = 1_700_000_000
        var resp = Agentaccess_V1_PairingApproveResponse()
        resp.host = host
        return resp
    }
    var listRequestsHandler: @Sendable (Int?) async throws -> Agentaccess_V1_ListRequestsResponse = { _ in
        Agentaccess_V1_ListRequestsResponse()
    }
    var getRequestHandler: @Sendable (String, Int?) async throws -> Agentaccess_V1_AuthRequestRecord = { _, _ in
        throw RelayClientError.notFound("missing")
    }
    var readyRequestHandler: @Sendable (String, String) async throws -> Agentaccess_V1_ReadyResponse = { _, _ in
        throw RelayClientError.notFound("missing")
    }
    var snoozeRequestHandler: @Sendable (String, UInt32) async throws -> Agentaccess_V1_AuthRequestRecord = { _, _ in
        throw RelayClientError.notFound("missing")
    }
    var denyRequestHandler: @Sendable (String, Agentaccess_V1_SealedEnvelope?) async throws -> Agentaccess_V1_AuthRequestRecord = { _, _ in
        throw RelayClientError.notFound("missing")
    }
    var verifyTransactionHandler: @Sendable (String) async throws -> Agentaccess_V1_EntitlementStatus = { _ in
        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000
        return ent
    }
    var restoreTransactionHandler: @Sendable (String) async throws -> Agentaccess_V1_EntitlementStatus = { _ in
        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000
        return ent
    }
    var billingStatusHandler: @Sendable () async throws -> Agentaccess_V1_EntitlementStatus = {
        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000
        return ent
    }
    var connectAppSessionHandler: @Sendable (String, UInt32) async throws -> (socket: AppSessionSocket, hostNonce: Data) = { _, _ in
        throw RelayClientError.serviceUnreachable("no mock socket")
    }
    var updateAPNsTokenHandler: @Sendable (String, String) async throws -> Void = { _, _ in }
    var getSessionBlobHandler: @Sendable (String, UInt32, Agentaccess_V1_FrameDirection, UInt64) async throws -> Agentaccess_V1_WireFrame = { _, _, _, _ in
        throw RelayClientError.notFound("missing blob")
    }
    var connectMacPresenceSocketHandler: @Sendable () async throws -> MacPresenceSocket = {
        throw RelayClientError.serviceUnreachable("no mock mac socket")
    }

    func signInWithApple(identityToken: String, deviceName: String, platform: Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse {
        try await appleAuthHandler(identityToken, deviceName, platform)
    }

    func deleteAccount(authorizationCode: String) async throws {
        try await deleteAccountHandler(authorizationCode)
    }

    func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) {
        try await registerAccountKeyHandler(keyID)
    }

    func updateAPNsToken(deviceID: String, apnsToken: String) async throws {
        try await updateAPNsTokenHandler(deviceID, apnsToken)
    }

    func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse {
        try await listDevicesHandler()
    }

    func revokeDeviceOrHost(id: String) async throws {
        try await revokeHandler(id)
    }

    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView {
        try await getPairingSessionHandler(lookupID)
    }

    func approvePairing(lookupID: String, request: Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse {
        try await approvePairingHandler(lookupID, request)
    }

    var history = Agentaccess_V1_ListRequestsResponse()

    func requestHistory() async throws -> Agentaccess_V1_ListRequestsResponse { history }

    func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse {
        try await listRequestsHandler(nil)
    }

    func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord {
        try await getRequestHandler(id, nil)
    }

    func getSessionBlob(
        requestID: String,
        attempt: UInt32,
        direction: Agentaccess_V1_FrameDirection,
        seq: UInt64
    ) async throws -> Agentaccess_V1_WireFrame {
        try await getSessionBlobHandler(requestID, attempt, direction, seq)
    }

    func connectMacPresenceSocket() async throws -> MacPresenceSocket {
        try await connectMacPresenceSocketHandler()
    }

    func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse {
        try await readyRequestHandler(id, deviceID)
    }

    func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord {
        try await snoozeRequestHandler(id, durationSeconds)
    }

    func denyRequest(
        id: String,
        denyReason: Agentaccess_V1_SealedEnvelope?
    ) async throws -> Agentaccess_V1_AuthRequestRecord {
        try await denyRequestHandler(id, denyReason)
    }

    func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        try await verifyTransactionHandler(jws)
    }

    func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        try await restoreTransactionHandler(jws)
    }

    func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus {
        try await billingStatusHandler()
    }

    func connectAppSession(requestID: String, attempt: UInt32) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        try await connectAppSessionHandler(requestID, attempt)
    }
}

private final class MockSubscriptionController: SubscriptionControlling, @unchecked Sendable {
    var productsToReturn: [SubscriptionProductInfo] = [
        SubscriptionProductInfo(
            id: AgentAccessConstants.yearlyProProductID,
            displayName: "Agent Access Pro",
            displayPrice: "$12.00",
            description: "Yearly subscription",
            hasFreeTrial: true
        ),
    ]
    var purchaseResult = EntitlementSummary(active: true, entitledUntil: Date(timeIntervalSince1970: 1_800_000_000))
    var restoreResult = EntitlementSummary(active: true, entitledUntil: Date(timeIntervalSince1970: 1_800_000_000))

    func loadProducts() async throws -> [SubscriptionProductInfo] { productsToReturn }
    func purchase(userID: String) async throws -> EntitlementSummary { purchaseResult }
    func restorePurchases() async throws -> EntitlementSummary { restoreResult }
    func listenForTransactions(onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void) -> Task<Void, Never> {
        Task {}
    }
    func manageSubscriptions() async throws {}
}

private final class MockLoopbackHandler: LoopbackSessionHandling, @unchecked Sendable {
    private let lock = NSLock()
    var openedContexts: [(url: URL, context: LoopbackForwardContext)] = []
    var reconciledContexts: [LoopbackForwardContext] = []
    var clearedCount = 0

    func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws {
        lock.withLock {
            openedContexts.append((url, context))
        }
    }

    func reconcileLoopbackListeners(context: LoopbackForwardContext) async throws {
        lock.withLock {
            reconciledContexts.append(context)
        }
    }

    func clearBrowserSession() async throws {
        lock.withLock {
            clearedCount += 1
        }
    }
}

private final class MockAppSessionSocket: AppSessionSocket, @unchecked Sendable {
    private let lock = NSLock()
    private var sentFrames: [Agentaccess_V1_WireFrame] = []
    private var inboundQueue: [Result<AppSessionInboundEvent, Error>] = []
    private var receiveContinuations: [CheckedContinuation<AppSessionInboundEvent, Error>] = []
    private var onSentHook: (@Sendable (Agentaccess_V1_WireFrame) -> Void)?
    private(set) var closed = false

    func setOnSent(_ hook: @escaping @Sendable (Agentaccess_V1_WireFrame) -> Void) {
        lock.withLock { onSentHook = hook }
    }

    func allSentFrames() -> [Agentaccess_V1_WireFrame] {
        lock.withLock { sentFrames }
    }

    func pushInbound(_ frame: Agentaccess_V1_WireFrame) {
        pushInboundEvent(.wireFrame(frame))
    }

    func pushInboundEvent(_ event: AppSessionInboundEvent) {
        let cont: CheckedContinuation<AppSessionInboundEvent, Error>? = lock.withLock {
            if !receiveContinuations.isEmpty {
                return receiveContinuations.removeFirst()
            }
            inboundQueue.append(.success(event))
            return nil
        }
        cont?.resume(returning: event)
    }

    func pushInboundError(_ error: Error) {
        let cont: CheckedContinuation<AppSessionInboundEvent, Error>? = lock.withLock {
            if !receiveContinuations.isEmpty {
                return receiveContinuations.removeFirst()
            }
            inboundQueue.append(.failure(error))
            return nil
        }
        cont?.resume(throwing: error)
    }

    func send(_ frame: Agentaccess_V1_WireFrame) async throws {
        let hook: (@Sendable (Agentaccess_V1_WireFrame) -> Void)? = lock.withLock {
            sentFrames.append(frame)
            return onSentHook
        }
        hook?(frame)
    }

    func receive() async throws -> AppSessionInboundEvent {
        let buffered: Result<AppSessionInboundEvent, Error>? = lock.withLock {
            if !inboundQueue.isEmpty {
                return inboundQueue.removeFirst()
            }
            return nil
        }
        if let buffered {
            return try buffered.get()
        }
        return try await withCheckedThrowingContinuation { continuation in
            let immediate: Result<AppSessionInboundEvent, Error>? = lock.withLock {
                if !inboundQueue.isEmpty {
                    return inboundQueue.removeFirst()
                }
                receiveContinuations.append(continuation)
                return nil
            }
            if let immediate {
                continuation.resume(with: immediate)
            }
        }
    }

    func close(reason: String?) {
        let continuations: [CheckedContinuation<AppSessionInboundEvent, Error>] = lock.withLock {
            closed = true
            let pending = receiveContinuations
            receiveContinuations.removeAll()
            return pending
        }
        for c in continuations {
            c.resume(throwing: RelayClientError.sessionClosed(closeCode: 1000, reason: reason))
        }
    }
}

private func makeEncryptedRecord(
    accountKey: Data,
    requestID: String,
    userID: String = "11111111-1111-1111-1111-111111111111",
    hostID: String = "host-1",
    hostName: String = "linux-box",
    state: Agentaccess_V1_RequestState = .pending,
    attempt: UInt32 = 0,
    createdAt: Int64 = 1_700_000_000,
    expiresAt: Int64 = 2_000_000_000,
    command: [String] = ["gh", "auth", "login"],
    reason: String = "Authenticate GitHub CLI for repo access",
    ttlSeconds: UInt32? = 300
) throws -> Agentaccess_V1_AuthRequestRecord {
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)
    var git = Agentaccess_V1_GitRepo()
    git.name = "agent-access"
    var project = Agentaccess_V1_Project()
    project.kind = .gitRepo(git)

    var agent = Agentaccess_V1_AgentCaller()
    agent.harness = "codex"
    agent.model = "gpt-5"
    agent.reasoning = "high"
    var requester = Agentaccess_V1_Requester()
    requester.kind = .agent(agent)

    var payload = Agentaccess_V1_RequestPayload()
    payload.command = command
    payload.reason = reason
    payload.project = project
    payload.account = "work-profile"
    payload.requester = requester
    if let ttlSeconds {
        payload.ttlSeconds = ttlSeconds
    }
    payload.hostName = hostName

    let envelope = try E2EE.sealRequestPayload(
        hostKey: hostKey,
        requestID: requestID,
        hostID: hostID,
        payload: payload
    )

    var rec = Agentaccess_V1_AuthRequestRecord()
    rec.id = requestID
    rec.userID = userID
    rec.hostID = hostID
    rec.state = state
    rec.createdAt = createdAt
    rec.triggerAt = createdAt
    rec.escalateAt = createdAt + 300
    rec.expiresAt = expiresAt
    if state == .inProgress {
        rec.activeDeviceID = "dev-1"
    }
    rec.attempt = attempt
    rec.payload = envelope
    return rec
}

@MainActor
private func makeCoordinator(
    keychain: InMemoryKeychainStore = InMemoryKeychainStore(),
    relay: MockRelayClient = MockRelayClient(),
    subs: MockSubscriptionController = MockSubscriptionController(),
    loopback: MockLoopbackHandler = MockLoopbackHandler(),
    platform: Agentaccess_V1_DevicePlatform = .ios,
    now: Date = Date(timeIntervalSince1970: 1_700_000_100)
) -> AppCoordinator {
    AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: subs,
        loopbackHandler: loopback,
        platform: platform,
        deviceName: "Test Device",
        accountKeyRetryDelays: [.milliseconds(5), .milliseconds(5)],
        testTranscriptStepDelay: .milliseconds(5),
        clock: { now }
    )
}

@Test @MainActor func accountKey409RaceGuardWaitsForICloudSyncWithoutOverwriting() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let existingAccountKey = try E2EE.generateAccountKey()
    let existingKeyID = try E2EE.accountKeyID(existingAccountKey)

    actor Counter {
        var registerCalls = 0
        func inc() -> Int {
            registerCalls += 1
            return registerCalls
        }
    }
    let counter = Counter()

    relay.registerAccountKeyHandler = { _ in
        _ = await counter.inc()
        // Simulate 409 / created=false returning existing key_id from Device A
        var resp = Agentaccess_V1_RegisterAccountKeyResponse()
        resp.keyID = existingKeyID
        resp.created = false
        return (resp, 409)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)

    // 1. If iCloud Keychain hasn't synced yet, ensureAccountKey fails with pending sync, keeps accountKeySyncPending == true, and DOES NOT overwrite key
    do {
        try await coordinator.signInWithApple(identityToken: "apple-id-tok")
        Issue.record("Expected accountKeySyncPending error when iCloud Keychain has not synced")
    } catch let err as AppCoordinatorError {
        #expect(err == .accountKeySyncPending(expectedKeyID: existingKeyID))
    }
    #expect(coordinator.accountKeyReady == false)
    #expect(coordinator.accountKeySyncPending == true)
    #expect(try keychain.loadAccountKey(userID: "11111111-1111-1111-1111-111111111111") == nil)

    // 2. Simulate iCloud Keychain delivering Device A's key while Device B retries sync
    Task {
        try? await Task.sleep(for: .milliseconds(2))
        try? keychain.saveAccountKey(existingAccountKey, userID: "11111111-1111-1111-1111-111111111111")
    }

    await coordinator.retryAccountKeySync()
    #expect(coordinator.accountKeyReady == true)
    #expect(coordinator.accountKeySyncPending == false)
    #expect(try keychain.loadAccountKey(userID: "11111111-1111-1111-1111-111111111111") == existingAccountKey)
}

@Test @MainActor func requestListDecryptsFiltersTerminalAndExpired() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let keyID = try E2EE.accountKeyID(accountKey)
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    relay.registerAccountKeyHandler = { _ in
        var resp = Agentaccess_V1_RegisterAccountKeyResponse()
        resp.keyID = keyID
        resp.created = true
        return (resp, 200)
    }

    let pendingRec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_0000000000000000000000000000000d", state: .pending)
    let completedRec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000006", state: .completed)
    let expiredRec = try makeEncryptedRecord(
        accountKey: accountKey,
        requestID: "req_00000000000000000000000000000008",
        state: .pending,
        createdAt: 1_600_000_000,
        expiresAt: 1_650_000_000
    )

    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [completedRec, expiredRec, pendingRec]
        return resp
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    #expect(coordinator.requests.count == 1)
    let req = try #require(coordinator.requests.first)
    #expect(req.id == "req_0000000000000000000000000000000d")
    #expect(req.hostName == "linux-box")
    #expect(req.projectDisplay == "agent-access")
    #expect(req.agentMetadataDisplay == "codex / gpt-5 (high)")
    #expect(req.accountDisplay == "work-profile")
    #expect(req.commandDisplay == "gh auth login")

    // A newer envelope or unsupported project stays listed alongside decryption failures.
    var newerEnvelope = pendingRec
    newerEnvelope.payload.version = 2
    // Authentic payload whose project kind this version does not know.
    var newerPayload = pendingRec
    newerPayload.id = "req_0000000000000000000000000000000b"
    newerPayload.payload = try E2EE.sealStandalone(
        hostKey: try E2EE.deriveHostKey(accountKey: accountKey, hostID: pendingRec.hostID),
        purpose: E2EE.purposeRequestPayload,
        requestID: newerPayload.id,
        hostID: pendingRec.hostID,
        plaintext: Data([0x0a, 0x02, 0x67, 0x68, 0x12, 0x01, 0x78, 0x1a, 0x00])
    )
    // Tampering is a decryption failure, not a reason to update.
    var tampered = pendingRec
    tampered.id = "req_0000000000000000000000000000000c"

    var listed = Agentaccess_V1_ListRequestsResponse()
    listed.requests = [newerEnvelope, newerPayload, tampered]
    relay.listRequestsHandler = { [listed] _ in listed }
    relay.readyRequestHandler = { _, _ in throw RelayClientError.alreadyInProgress("reached relay") }

    try await coordinator.refreshRequests()
    #expect(Set(coordinator.requests.map(\.id)) == [newerEnvelope.id, newerPayload.id])
    #expect(coordinator.requests.allSatisfy { $0.requiresAppUpdate && $0.state == .pending && !$0.hostName.isEmpty })
    #expect(coordinator.lastError?.contains("Unable to decrypt 1 request") == true)
    await #expect(throws: AppCoordinatorError.appUpdateRequired) {
        try await coordinator.startReady(requestID: newerEnvelope.id)
    }

    // The updated app understands the same pending request.
    listed.requests = [pendingRec]
    relay.listRequestsHandler = { [listed] _ in listed }
    try await coordinator.refreshRequests()
    #expect(coordinator.requests.map(\.requiresAppUpdate) == [false])
    await #expect(throws: RelayClientError.alreadyInProgress("reached relay")) {
        try await coordinator.startReady(requestID: pendingRec.id)
    }
}

@Test @MainActor func addHostRejectsMITMAndSucceedsForValidCodeOrURI() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let coordinator = makeCoordinator(keychain: keychain, relay: relay, platform: .macos)
    try await coordinator.signInWithApple(identityToken: "tok")

    // Simulate host pairing session matching CLI / Go e2ee
    let rawCode = "0123-4567-89AB-CDEF-GHJK"
    let canonical = try PairingCrypto.normalizePairingCode(rawCode)
    let lookupID = try PairingCrypto.pairingLookupID(code: canonical)
    let hostPriv = Curve25519.KeyAgreement.PrivateKey()
    let hostPub = hostPriv.publicKey.rawRepresentation
    let hostName = "dev-mac-mini"

    let authKey = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: Data(canonical.utf8)),
        salt: Data(),
        info: Data("agent-access/v1/pair-auth".utf8),
        outputByteCount: 32
    )
    func appendLenPrefixed(_ dst: inout Data, _ part: Data) {
        var len = UInt32(part.count).bigEndian
        withUnsafeBytes(of: &len) { dst.append(contentsOf: $0) }
        dst.append(part)
    }
    var macMsg = Data("agent-access/v1/pair-pub|".utf8)
    appendLenPrefixed(&macMsg, Data(lookupID.utf8))
    appendLenPrefixed(&macMsg, hostPub)
    appendLenPrefixed(&macMsg, Data(hostName.utf8))
    let validMAC = Data(HMAC<SHA256>.authenticationCode(for: macMsg, using: authKey))

    // 1. Relay substitutes attacker public key -> MITM rejected before approvePairing POST
    actor Flag {
        var approveCalled = false
        func set() { approveCalled = true }
    }
    let approveFlag = Flag()
    let attackerPriv = Curve25519.KeyAgreement.PrivateKey()

    relay.getPairingSessionHandler = { id in
        var view = Agentaccess_V1_PairingSessionView()
        view.lookupID = id
        view.hostEphemeralPub = attackerPriv.publicKey.rawRepresentation
        view.pubMac = validMAC
        view.hostName = hostName
        view.expiresAt = 2_000_000_000
        return view
    }
    relay.approvePairingHandler = { _, req in
        await approveFlag.set()
        var host = Agentaccess_V1_HostRecord()
        host.id = req.hostID
        host.name = req.hostName
        host.createdAt = 1_700_000_000
        var resp = Agentaccess_V1_PairingApproveResponse()
        resp.host = host
        return resp
    }

    do {
        _ = try await coordinator.approvePairing(rawCodeOrURI: rawCode)
        Issue.record("Expected MITM pubkey substitution to be rejected")
    } catch {
        // Expected
    }
    #expect(await approveFlag.approveCalled == false)

    // 2. Genuine view + QR URI succeeds, host can HPKE-decrypt PairingSecretPayload, and local Mac ID is tracked
    relay.getPairingSessionHandler = { id in
        var view = Agentaccess_V1_PairingSessionView()
        view.lookupID = id
        view.hostEphemeralPub = hostPub
        view.pubMac = validMAC
        view.hostName = hostName
        view.expiresAt = 2_000_000_000
        return view
    }
    actor CapturedApproval {
        var req: Agentaccess_V1_PairingApproveRequest?
        func store(_ r: Agentaccess_V1_PairingApproveRequest) { req = r }
    }
    let captured = CapturedApproval()
    relay.approvePairingHandler = { _, req in
        await captured.store(req)
        var host = Agentaccess_V1_HostRecord()
        host.id = req.hostID
        host.name = req.hostName
        host.createdAt = 1_700_000_000
        var resp = Agentaccess_V1_PairingApproveResponse()
        resp.host = host
        return resp
    }

    let paired = try await coordinator.approvePairing(
        rawCodeOrURI: "agent-access://pair?code=\(rawCode)",
        isLocalMacHost: true
    )
    #expect(paired.name == hostName)
    #expect(coordinator.localPairedHostIDs.contains(paired.id))

    let sentReq = try #require(await captured.req)
    let opened = try PairingCrypto.openPairingSecret(
        code: canonical,
        privateKey: hostPriv,
        lookupID: lookupID,
        hostID: sentReq.hostID,
        pubMAC: validMAC,
        enc: sentReq.hpkeEnc,
        ciphertext: sentReq.hpkeCiphertext
    )
    #expect(opened.hostID == paired.id)
    #expect(opened.userID == userID)
    #expect(opened.hostKey == (try E2EE.deriveHostKey(accountKey: accountKey, hostID: paired.id)))
    #expect(E2EE.hashToken(opened.hostToken) == sentReq.hostTokenHash)
}

@MainActor
private func waitUntil(
    timeout: Duration = .seconds(2),
    _ condition: () -> Bool
) async {
    let deadline = ContinuousClock.now + timeout
    while !condition() && ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(10))
    }
}

@Test @MainActor func liveSessionSingleInProgressAttemptReplayGuardAndStreamingCompletion() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let loopback = MockLoopbackHandler()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec1 = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000001", hostID: "host-1")
    let rec2 = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000002", hostID: "host-2")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec1, rec2]
        return resp
    }

    let hostNonce = Data(repeating: 0x44, count: 32)
    let socket = MockAppSessionSocket()

    relay.getRequestHandler = { id, _ in
        if id == "req_00000000000000000000000000000001" {
            return rec1
        }
        throw RelayClientError.notFound("missing")
    }
    relay.readyRequestHandler = { id, devID in
        var updated = rec1
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in
        (socket, hostNonce)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay, loopback: loopback)
    try await coordinator.signInWithApple(identityToken: "tok")

    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: "host-1")

    let hostCipherPromise = Task<SessionCipher, Error> {
        while true {
            if let first = socket.allSentFrames().first {
                let cipher = try SessionCipher(
                    hostKey: hostKey,
                    requestID: "req_00000000000000000000000000000001",
                    attempt: 1,
                    sendDirection: .hostToApp,
                    hostNonce: hostNonce,
                    appNonce: first.appNonce
                )
                let startFrame = try cipher.open(first)
                if case .startCommand = startFrame.payload {
                    return cipher
                }
            }
            try await Task.sleep(for: .milliseconds(5))
        }
    }

    try await coordinator.startReady(requestID: "req_00000000000000000000000000000001")
    #expect(coordinator.activeSession != nil)

    // Single in-progress guard blocks starting req-2 concurrently
    do {
        try await coordinator.startReady(requestID: "req_00000000000000000000000000000002")
        Issue.record("Expected sessionAlreadyActive guard")
    } catch let err as AppCoordinatorError {
        #expect(err == .sessionAlreadyActive)
    }

    let hostCipher = try await hostCipherPromise.value

    // Stream TerminalOutput with ANSI colors & URL
    var outFrame = Agentaccess_V1_SessionFrame()
    var termOut = Agentaccess_V1_TerminalOutput()
    termOut.data = Data("\u{1b}[32mVisit https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb\u{1b}[0m\n".utf8)
    outFrame.payload = .terminalOutput(termOut)
    socket.pushInbound(try hostCipher.seal(outFrame, outcome: .unspecified))

    await waitUntil {
        coordinator.activeSession?.links.first != nil
    }
    #expect(coordinator.activeSession?.terminalText.contains("https://auth.example.com/authorize") == true)
    let link = try #require(coordinator.activeSession?.links.first)
    #expect(link.domain == "auth.example.com")
    #expect(link.hasLoopbackRedirect == true)

    // Opening captured link forwards via loopbackHandler
    await coordinator.openCapturedLink(link)
    #expect(loopback.openedContexts.count == 1)
    #expect(loopback.openedContexts.first?.context.isLocalMacHost == false)

    // Send StdinInput and verify host decrypts it
    try await coordinator.sendStdin("code-1234\n")
    let stdinWire = try #require(socket.allSentFrames().last)
    let stdinFrame = try hostCipher.open(stdinWire)
    if case .stdinInput(let stdin) = stdinFrame.payload {
        #expect(String(decoding: stdin.data, as: UTF8.self) == "code-1234\n")
    } else {
        Issue.record("Expected StdinInput frame")
    }

    // Complete session with exit code 0
    var exitFrame = Agentaccess_V1_SessionFrame()
    var exited = Agentaccess_V1_CommandExited()
    exited.exitCode = 0
    exitFrame.payload = .commandExited(exited)
    socket.pushInbound(try hostCipher.seal(exitFrame, outcome: .completed))

    await waitUntil {
        coordinator.activeSession?.isCompleted == true
    }
    #expect(coordinator.activeSession?.isCompleted == true)
    #expect(coordinator.requests.contains(where: { $0.id == "req_00000000000000000000000000000001" }) == false)
    coordinator.dismissCompletedSession()
    #expect(coordinator.activeSession == nil)

    // HighestAttempt replay rejection: if relay replays attempt 1 for req-1, AttemptTracker rejects it!
    do {
        try await coordinator.startReady(requestID: "req_00000000000000000000000000000001")
        Issue.record("Expected AttemptTracker to reject replayed attempt 1")
    } catch let e2eeErr as AgentAccessE2EEError {
        if case .attemptRejected(let reqID, let attempt, let highest) = e2eeErr {
            #expect(reqID == "req_00000000000000000000000000000001")
            #expect(attempt == 1)
            #expect(highest == 1)
        } else {
            Issue.record("Unexpected E2EE error: \(e2eeErr)")
        }
    }
}

@Test @MainActor func recoverableFailureResetsRequestToPendingForRetry() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000012", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    actor AttemptCounter {
        var count: UInt32 = 0
        func next() -> UInt32 {
            count += 1
            return count
        }
    }
    let attempts = AttemptCounter()
    let socket1 = MockAppSessionSocket()
    let socket2 = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x55, count: 32)

    relay.readyRequestHandler = { _, devID in
        let attempt = await attempts.next()
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = attempt
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, attempt in
        (attempt == 1 ? socket1 : socket2, hostNonce)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    // Attempt 1 fails recoverably (e.g. AttemptAborted 4001 close)
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000012")
    #expect(coordinator.activeSession?.attempt == 1)

    socket1.pushInboundEvent(.socketClosed(reason: .attemptAborted, detail: "host disconnected"))
    await waitUntil {
        coordinator.activeSession?.isFailed == true
    }

    #expect(coordinator.activeSession?.isFailed == true)
    #expect(coordinator.activeSession?.failureMessage != nil)
    #expect(coordinator.lastError != nil)
    #expect(coordinator.requests.first?.state == .pending)

    // Attempt 2 can be retried cleanly directly from the failed session state
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000012")
    #expect(coordinator.activeSession?.attempt == 2)
    #expect(coordinator.activeSession?.isFailed == false)
    await coordinator.abortActiveSession()
}

@Test @MainActor func nonZeroCommandExitPreservesTerminalOutputAndAllowsRetry() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: "host-1")
    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000007", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    actor AttemptCounter {
        var count: UInt32 = 0
        func next() -> UInt32 {
            count += 1
            return count
        }
    }
    let attempts = AttemptCounter()
    let socket1 = MockAppSessionSocket()
    let socket2 = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x66, count: 32)

    relay.readyRequestHandler = { _, devID in
        let attempt = await attempts.next()
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = attempt
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, attempt in
        (attempt == 1 ? socket1 : socket2, hostNonce)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    try await coordinator.startReady(requestID: "req_00000000000000000000000000000007")
    let startWire = try #require(socket1.allSentFrames().first)
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: "req_00000000000000000000000000000007",
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: startWire.appNonce
    )

    var termFrame = Agentaccess_V1_SessionFrame()
    var out = Agentaccess_V1_TerminalOutput()
    out.data = Data("SSO error: code expired\n".utf8)
    termFrame.payload = .terminalOutput(out)
    socket1.pushInbound(try hostCipher.seal(termFrame, outcome: .unspecified))

    var exitFrame = Agentaccess_V1_SessionFrame()
    var exited = Agentaccess_V1_CommandExited()
    exited.exitCode = 255
    exited.errorMessage = "command exited with code 255"
    exitFrame.payload = .commandExited(exited)
    socket1.pushInbound(try hostCipher.seal(exitFrame, outcome: .failed))

    await waitUntil {
        coordinator.activeSession?.isFailed == true
    }
    #expect(coordinator.activeSession?.isFailed == true)
    #expect(coordinator.activeSession?.failedExitCode == 255)
    #expect(coordinator.activeSession?.terminalText.contains("SSO error: code expired") == true)
    #expect(coordinator.requests.first?.state == .pending)

    // Retrying from the failed state starts attempt 2 cleanly.
    try await coordinator.retryFailedSession()
    #expect(coordinator.activeSession?.attempt == 2)
    #expect(coordinator.activeSession?.isFailed == false)

    // Restoring session while live session is active must be a no-op.
    await coordinator.restoreExistingSession()
    #expect(coordinator.activeSession?.attempt == 2)

    await coordinator.abortActiveSession()
    #expect(coordinator.activeSession == nil)
}

@Test @MainActor func macCoordinatorAutoDetectsLocalMacHostViaMachineIDWithoutManualCheckbox() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let loopback = MockLoopbackHandler()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let thisMacUUID = "11223344-5566-7788-99aa-bbccddeeff00"
    let thisMacFP = try #require(LocalMachineIdentity.fingerprint(forPlatformUUID: thisMacUUID))
    let remoteMacFP = try #require(LocalMachineIdentity.fingerprint(forPlatformUUID: "AABBCCDD-1122-3344-5566-778899001122"))
    #expect(thisMacFP == "92e8b3c575fe1cff859e21129e6759df102493bf46b9aab1a30badfaa0a71194")
    #expect(thisMacFP != remoteMacFP)

    // Helper builds an encrypted record with a specific machineID.
    func makeRecord(requestID: String, hostID: String, machineID: String) throws -> Agentaccess_V1_AuthRequestRecord {
        let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)
        var repo = Agentaccess_V1_GitRepo()
        repo.name = "agent-access"
        var project = Agentaccess_V1_Project()
        project.kind = .gitRepo(repo)
        var requester = Agentaccess_V1_Requester()
        requester.kind = .unidentified(Agentaccess_V1_UnidentifiedCaller())
        var payload = Agentaccess_V1_RequestPayload()
        payload.command = ["codex", "login"]
        payload.reason = "Auth test"
        payload.project = project
        payload.requester = requester
        payload.hostName = hostID
        payload.machineID = machineID

        var rec = Agentaccess_V1_AuthRequestRecord()
        rec.id = requestID
        rec.userID = userID
        rec.hostID = hostID
        rec.state = .pending
        rec.createdAt = 1_700_000_000
        rec.triggerAt = 1_700_000_000
        rec.escalateAt = 1_700_000_300
        rec.expiresAt = 1_700_086_400
        rec.payload = try E2EE.sealRequestPayload(hostKey: hostKey, requestID: requestID, hostID: hostID, payload: payload)
        return rec
    }

    let localRec = try makeRecord(requestID: "req_00000000000000000000000000000004", hostID: "host-paired-via-iphone", machineID: thisMacFP)
    let remoteRec = try makeRecord(requestID: "req_00000000000000000000000000000011", hostID: "host-other-mac", machineID: remoteMacFP)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [localRec, remoteRec]
        return resp
    }

    let socket1 = MockAppSessionSocket()
    let socket2 = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x33, count: 32)
    relay.readyRequestHandler = { reqID, devID in
        var updated = (reqID == "req_00000000000000000000000000000004") ? localRec : remoteRec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { reqID, _ in
        (reqID == "req_00000000000000000000000000000004" ? socket1 : socket2, hostNonce)
    }

    let coordinator = AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: MockSubscriptionController(),
        loopbackHandler: loopback,
        platform: .macos,
        deviceName: "Test MacBook",
        accountKeyRetryDelays: [],
        loopbackTimeout: .seconds(5),
        testTranscriptStepDelay: .milliseconds(5),
        localMachineFingerprint: thisMacFP,
        clock: { Date(timeIntervalSince1970: 1_700_000_100) }
    )

    // Keychain starts with ZERO localPairedHostIDs (simulates pairing via iPhone QR code).
    #expect(coordinator.localPairedHostIDs.isEmpty)
    try await coordinator.signInWithApple(identityToken: "tok")

    // Auto-detected local Mac host from matching E2EE machine_id; remote Mac stays non-local.
    #expect(coordinator.localPairedHostIDs.contains("host-paired-via-iphone"))
    #expect(!coordinator.localPairedHostIDs.contains("host-other-mac"))

    // Opening a link from the local Mac host passes isLocalMacHost == true.
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000004")
    let authLink = CapturedLink(url: URL(string: "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb")!, source: "terminal")
    coordinator.activeSession?.links = [authLink]
    await coordinator.openCapturedLink(authLink)
    #expect(loopback.openedContexts.last?.context.isLocalMacHost == true)
    await coordinator.abortActiveSession()

    // Opening a link from the remote Mac host passes isLocalMacHost == false.
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000011")
    coordinator.activeSession?.links = [authLink]
    await coordinator.openCapturedLink(authLink)
    #expect(loopback.openedContexts.last?.context.isLocalMacHost == false)
    await coordinator.abortActiveSession()
}

@Test @MainActor func sendTestRequestSnoozeDenyAndDeleteAccountWipe() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)
    try keychain.addLocalHostID("host-local")

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000001")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }
    relay.snoozeRequestHandler = { _, dur in
        var snoozed = rec
        snoozed.state = .snoozed
        snoozed.snoozeUntil = 1_700_000_000 + Int64(dur)
        return snoozed
    }
    relay.denyRequestHandler = { id, reason in
        #expect(id == rec.id)
        #expect(reason == nil)
        var denied = rec
        denied.state = .denied
        return denied
    }

    actor DeleteRecorder {
        var authCode: String?
        func record(_ code: String) { authCode = code }
    }
    let deleteRec = DeleteRecorder()
    relay.deleteAccountHandler = { code in
        await deleteRec.record(code)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    // Send Test Request
    try coordinator.startTestRequest()
    let testSession = try #require(coordinator.activeSession)
    #expect(testSession.isTestSession == true)
    #expect(testSession.links.first?.domain == "agent-access.dev")
    await waitUntil {
        coordinator.activeSession?.isCompleted == true
    }
    #expect(coordinator.activeSession?.isCompleted == true)
    coordinator.dismissCompletedSession()
    #expect(coordinator.activeSession == nil)

    // Snooze 15m (900s) and Deny
    try await coordinator.snooze(requestID: "req_00000000000000000000000000000001", durationSeconds: AgentAccessConstants.snooze15MinutesSeconds)
    #expect(coordinator.requests.first?.state == .snoozed)
    #expect(coordinator.requests.first?.snoozeUntil == Date(timeIntervalSince1970: 1_700_000_900))

    await #expect(throws: ProtocolValidationError.self) {
        try await coordinator.deny(requestID: "req_00000000000000000000000000000001", reason: String(repeating: "x", count: ProtocolConstants.maxReasonRunes + 1))
    }
    #expect(coordinator.requests.first?.id == "req_00000000000000000000000000000001")
    try await coordinator.deny(requestID: "req_00000000000000000000000000000001", reason: " \n\t ")
    #expect(coordinator.requests.isEmpty)

    // Delete Account wipes Keychain, relay token, and coordinator state
    try await coordinator.deleteAccount(authorizationCode: "apple-reauth-code")
    #expect(await deleteRec.authCode == "apple-reauth-code")
    #expect(relay.currentToken == nil)
    #expect(coordinator.isSignedIn == false)
    #expect(coordinator.userID == nil)
    #expect(coordinator.deviceID == nil)
    #expect(coordinator.accountKeyReady == false)
    #expect(coordinator.localPairedHostIDs.isEmpty)
    #expect(try keychain.loadDeviceToken(relayOrigin: RelayURLValidator.origin(for: relay.baseURL)) == nil)
    #expect(try keychain.loadAccountKey(userID: userID) == nil)
}

@Test @MainActor func denyReasonDraftDoesNotSplitCharactersAtScalarLimit() {
    let prefix = String(repeating: "a", count: ProtocolConstants.maxReasonRunes - 1)
    #expect(RequestDetailCard.boundedDenyReason(prefix + "é!") == prefix + "é")
    #expect(RequestDetailCard.boundedDenyReason(prefix + "👨‍👩‍👧") == prefix)
}

@Test @MainActor func macSameMachineLoopbackFlagAndAlreadyInProgressError() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let loopback = MockLoopbackHandler()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)
    try keychain.addLocalHostID("host-local-mac")

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_0000000000000000000000000000000a", hostID: "host-local-mac")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    let coordinator = makeCoordinator(
        keychain: keychain,
        relay: relay,
        loopback: loopback,
        platform: .macos
    )
    try await coordinator.signInWithApple(identityToken: "tok")

    // 1. 409 alreadyInProgress sets clean message and keeps request in list
    relay.readyRequestHandler = { _, _ in
        throw RelayClientError.alreadyInProgress("busy elsewhere")
    }
    do {
        try await coordinator.startReady(requestID: "req_0000000000000000000000000000000a")
        Issue.record("Expected alreadyInProgress")
    } catch let err as RelayClientError {
        #expect(err == .alreadyInProgress("busy elsewhere"))
    }
    #expect(coordinator.lastError == "Already in progress.")
    #expect(coordinator.activeSession == nil)

    // 2. When approving Mac IS the requesting host, context.isLocalMacHost == true
    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x77, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    try await coordinator.startReady(requestID: "req_0000000000000000000000000000000a")
    let link = CapturedLink(
        url: URL(string: "https://auth.example.com/oauth?redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb")!,
        source: "shim"
    )
    await coordinator.openCapturedLink(link)
    #expect(loopback.openedContexts.first?.context.isLocalMacHost == true)
    await coordinator.abortActiveSession()
}

@Test func ansiURLScannerAndUtilitiesHandleSplitEscapesAndCountdown() throws {
    let scanner = ANSIURLScanner()
    let first = scanner.feed("\u{1b}[36mOpen https://auth.example.com/dev")
    #expect(first.isEmpty)
    let second = scanner.feed("ice?code=ABCD\u{1b}[0m).\r\n")
    #expect(second.map(\.absoluteString) == ["https://auth.example.com/device?code=ABCD"])

    // Duplicate is suppressed
    let dup = scanner.feed("Repeat https://auth.example.com/device?code=ABCD\n")
    #expect(dup.isEmpty)

    #expect(URLUtilities.formatCountdown(remainingSeconds: 0) == "Expired")
    #expect(URLUtilities.formatCountdown(remainingSeconds: 65) == "01:05")
    #expect(URLUtilities.formatCountdown(remainingSeconds: 3661) == "1:01:01")
    #expect(URLUtilities.isLoopbackHost("::1") == true)
    #expect(URLUtilities.isLoopbackHost("[::1]") == true)
    #expect(URLUtilities.isLoopbackHost("example.com") == false)
}

@Test @MainActor func updateAPNsTokenMacPresenceAndSubmitPastedLoopbackURL() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    actor RecordedCalls {
        var apns: (deviceID: String, token: String)?
        var macSocketConnects = 0
        func recordAPNs(_ d: String, _ t: String) { apns = (d, t) }
        func recordMacSocketConnect() { macSocketConnects += 1 }
    }
    let recorder = RecordedCalls()
    relay.updateAPNsTokenHandler = { d, t in
        await recorder.recordAPNs(d, t)
    }
    relay.connectMacPresenceSocketHandler = {
        await recorder.recordMacSocketConnect()
        throw RelayClientError.serviceUnreachable("mock")
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay, platform: .macos)

    // Unsigned-in device rejects APNs/presence forwarding
    do {
        try await coordinator.updateAPNsToken("apns-tok")
        Issue.record("Expected notSignedIn error")
    } catch let err as AppCoordinatorError {
        #expect(err == .notSignedIn)
    }

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_0000000000000000000000000000000b", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }
    try await coordinator.signInWithApple(identityToken: "tok")

    try await coordinator.updateAPNsToken("apns-hex-token")
    let recordedAPNs = await recorder.apns
    #expect(recordedAPNs?.deviceID == "dev-1")
    #expect(recordedAPNs?.token == "apns-hex-token")

    _ = try? await coordinator.connectMacPresenceSocket()
    #expect(await recorder.macSocketConnects == 1)

    // Reject non-loopback, https, or missing-port URLs
    for badURL in [
        "https://localhost:8080/callback",
        "http://example.com:8080/callback",
        "http://127.0.0.1/callback",
        "not a url",
    ] {
        do {
            _ = try await coordinator.submitPastedLoopbackURL(badURL)
            Issue.record("Expected invalidLoopbackURL for \(badURL)")
        } catch let err as AppCoordinatorError {
            if case .invalidLoopbackURL = err {
                // Expected
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
    }

    // Valid pasted loopback URL during active session forwards LoopbackHTTPRequest and returns response
    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x33, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    try await coordinator.startReady(requestID: "req_0000000000000000000000000000000b")
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: "host-1")
    var startWire: Agentaccess_V1_WireFrame?
    for _ in 0..<20 {
        if let first = socket.allSentFrames().first {
            startWire = first
            break
        }
        try await Task.sleep(for: .milliseconds(5))
    }
    let firstFrame = try #require(startWire)
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: "req_0000000000000000000000000000000b",
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: firstFrame.appNonce
    )
    _ = try hostCipher.open(firstFrame)

    socket.setOnSent { wf in
        if let frame = try? hostCipher.open(wf),
           case .loopbackHTTPRequest(let lbReq) = frame.payload {
            #expect(lbReq.port == 1455)
            #expect(lbReq.method == "GET")
            #expect(lbReq.pathAndQuery == "/auth/callback?code=xyz&state=123")
            #expect(lbReq.hostHeader == "127.0.0.1:1455")

            var lbResp = Agentaccess_V1_LoopbackHTTPResponse()
            lbResp.correlationID = lbReq.correlationID
            lbResp.statusCode = 200
            lbResp.body = Data("ok".utf8)
            var respFrame = Agentaccess_V1_SessionFrame()
            respFrame.payload = .loopbackHTTPResponse(lbResp)
            if let sealed = try? hostCipher.seal(respFrame, outcome: .unspecified) {
                socket.pushInbound(sealed)
            }
        }
    }

    let response = try await coordinator.submitPastedLoopbackURL("http://127.0.0.1:1455/auth/callback?code=xyz&state=123")
    #expect(response.statusCode == 200)
    #expect(String(decoding: response.body, as: UTF8.self) == "ok")

    await coordinator.abortActiveSession()
}


@Test @MainActor func stagedAccountKeyReusedAcrossInterruptedRegisterRetry() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let userID = "11111111-1111-1111-1111-111111111111"

    actor RegisterTracker {
        var submittedKeyIDs: [String] = []
        var failNext = true
        func record(_ keyID: String) -> Bool {
            submittedKeyIDs.append(keyID)
            if failNext {
                failNext = false
                return true
            }
            return false
        }
    }
    let tracker = RegisterTracker()

    relay.registerAccountKeyHandler = { keyID in
        if await tracker.record(keyID) {
            throw RelayClientError.networkError("dropped after server committed")
        }
        var resp = Agentaccess_V1_RegisterAccountKeyResponse()
        resp.keyID = keyID
        resp.created = false
        return (resp, 200)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)

    // First attempt stages candidateKey before failing mid-flight.
    do {
        try await coordinator.signInWithApple(identityToken: "tok")
        Issue.record("Expected network error on first registerAccountKey")
    } catch let err as RelayClientError {
        #expect(err == .networkError("dropped after server committed"))
    }
    let staged = try #require(try keychain.loadStagedAccountKey(userID: userID))
    let stagedKeyID = try E2EE.accountKeyID(staged)
    #expect(try keychain.loadAccountKey(userID: userID) == nil)

    // Retry reuses the exact staged candidateKey and promotes it via saveAccountKeyIfAbsent.
    await coordinator.retryAccountKeySync()
    #expect(coordinator.accountKeyReady == true)
    #expect(coordinator.accountKeySyncPending == false)
    #expect(try keychain.loadAccountKey(userID: userID) == staged)
    #expect(try keychain.loadStagedAccountKey(userID: userID) == nil)

    let submitted = await tracker.submittedKeyIDs
    #expect(submitted == [stagedKeyID, stagedKeyID])
}

@Test @MainActor func updateRelayURLOriginSwitchClearsSessionAndPreventsTokenLeak() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    #expect(coordinator.isSignedIn == true)
    #expect(relay.currentToken == "tok-apple-1")

    // Switch to a different relay origin: clears token and signed-in coordinator state.
    try coordinator.updateRelayURL(URL(string: "http://127.0.0.1:8080")!)
    #expect(relay.currentToken == nil)
    #expect(coordinator.isSignedIn == false)
    #expect(coordinator.userID == nil)
    #expect(coordinator.deviceID == nil)

    // Restoring session on the new origin does NOT load the old origin's bearer token.
    await coordinator.restoreExistingSession()
    #expect(coordinator.isSignedIn == false)
    #expect(relay.currentToken == nil)

    // Switching back to original origin restores that origin's session cleanly.
    try coordinator.updateRelayURL(URL(string: "https://agent-access.dev")!)
    await coordinator.restoreExistingSession()
    #expect(coordinator.isSignedIn == true)
    #expect(relay.currentToken == "tok-apple-1")
}

@Test @MainActor func concurrentStartReadyIsBlockedBeforeFirstAwait() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec1 = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_0000000000000000000000000000000f", hostID: "host-1")
    let rec2 = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000010", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec1, rec2]
        return resp
    }

    actor ReadyGate {
        private var arrivedContinuation: CheckedContinuation<Void, Never>?
        private var releaseContinuation: CheckedContinuation<Void, Never>?

        func waitForArrival() async {
            if releaseContinuation != nil { return }
            await withCheckedContinuation { cont in
                arrivedContinuation = cont
            }
        }

        func pauseInsideReady() async {
            arrivedContinuation?.resume()
            arrivedContinuation = nil
            await withCheckedContinuation { cont in
                releaseContinuation = cont
            }
        }

        func release() {
            releaseContinuation?.resume()
            releaseContinuation = nil
        }
    }
    let gate = ReadyGate()
    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x12, count: 32)

    relay.readyRequestHandler = { id, devID in
        await gate.pauseInsideReady()
        var updated = (id == "req_0000000000000000000000000000000f") ? rec1 : rec2
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    let firstTask = Task {
        try await coordinator.startReady(requestID: "req_0000000000000000000000000000000f")
    }
    await gate.waitForArrival()
    #expect(coordinator.isStartingSession == true)

    // Second concurrent startReady while first is still awaiting readyRequest MUST fail immediately.
    do {
        try await coordinator.startReady(requestID: "req_00000000000000000000000000000010")
        Issue.record("Expected sessionAlreadyActive while startReady is in flight")
    } catch let err as AppCoordinatorError {
        #expect(err == .sessionAlreadyActive)
    }

    await gate.release()
    try await firstTask.value
    #expect(coordinator.activeSession?.request.id == "req_0000000000000000000000000000000f")
    #expect(coordinator.isStartingSession == false)
    await coordinator.abortActiveSession()
}

@Test @MainActor func connectAppSessionFailureAfterReadyResetsStartingStateForRetry() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000005", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    actor Attempts {
        var count: UInt32 = 0
        func next() -> UInt32 {
            count += 1
            return count
        }
    }
    let attempts = Attempts()
    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x99, count: 32)

    relay.readyRequestHandler = { _, devID in
        let attempt = await attempts.next()
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = attempt
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, attempt in
        if attempt == 1 {
            throw RelayClientError.serviceUnreachable("host offline")
        }
        return (socket, hostNonce)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    await #expect(throws: RelayClientError.self) {
        try await coordinator.startReady(requestID: "req_00000000000000000000000000000005")
    }
    #expect(coordinator.isStartingSession == false)
    #expect(coordinator.activeSession == nil)
    #expect(coordinator.requests.first?.state == .pending)

    // Retry succeeds cleanly on attempt 2.
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000005")
    #expect(coordinator.activeSession?.attempt == 2)
    await coordinator.abortActiveSession()
}

@Test @MainActor func sessionFrameSenderSerializesConcurrentWritesAndLoopbackTimeoutFires() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000009", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x66, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: MockSubscriptionController(),
        platform: .ios,
        deviceName: "Test Device",
        accountKeyRetryDelays: [.milliseconds(5)],
        loopbackTimeout: .milliseconds(60),
        testTranscriptStepDelay: .milliseconds(5)
    )
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000009")

    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: "host-1")
    let firstFrame = try #require(socket.allSentFrames().first)
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: "req_00000000000000000000000000000009",
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: firstFrame.appNonce
    )
    _ = try hostCipher.open(firstFrame)

    // Launch concurrent stdin sends + a loopback request that times out (host never responds).
    let stdin1 = Task { try await coordinator.sendStdin("line1\n") }
    let stdin2 = Task { try await coordinator.sendStdin("line2\n") }

    var lbReq = Agentaccess_V1_LoopbackHTTPRequest()
    lbReq.correlationID = "corr-timeout-1"
    lbReq.port = 8080
    lbReq.method = "GET"
    lbReq.pathAndQuery = "/cb"
    lbReq.hostHeader = "127.0.0.1:8080"

    do {
        _ = try await coordinator.sendLoopbackHTTPRequest(lbReq)
        Issue.record("Expected loopbackTimeout")
    } catch let err as AppCoordinatorError {
        #expect(err == .loopbackTimeout)
    }

    try await stdin1.value
    try await stdin2.value

    // All sent frames must open in strict monotonic seq order (1, 2, 3, 4) with zero gaps or reordering.
    let allSent = socket.allSentFrames()
    #expect(allSent.count == 4)
    for (idx, wire) in allSent.enumerated() {
        #expect(wire.envelope.seq == UInt64(idx + 1))
        if idx > 0 {
            _ = try hostCipher.open(wire)
        }
    }

    await coordinator.abortActiveSession()
}

@Test @MainActor func sessionFrameSenderTerminatesAttemptOnSendFailure() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000013", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    final class FailingSendSocket: AppSessionSocket, @unchecked Sendable {
        private let lock = NSLock()
        var failAfterFirst = false
        var sentCount = 0
        var closed = false

        func send(_ frame: Agentaccess_V1_WireFrame) async throws {
            let shouldFail: Bool = lock.withLock {
                sentCount += 1
                return failAfterFirst && sentCount > 1
            }
            if shouldFail {
                throw RelayClientError.networkError("broken pipe")
            }
        }

        func receive() async throws -> AppSessionInboundEvent {
            try await Task.sleep(for: .seconds(5))
            throw CancellationError()
        }

        func close(reason: String?) {
            lock.withLock { closed = true }
        }
    }

    let socket = FailingSendSocket()
    let hostNonce = Data(repeating: 0x88, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000013")
    #expect(coordinator.activeSession != nil)

    socket.failAfterFirst = true
    await #expect(throws: RelayClientError.self) {
        try await coordinator.sendStdin("hello\n")
    }
    await waitUntil {
        coordinator.activeSession?.isFailed == true
    }
    #expect(coordinator.activeSession?.isFailed == true)
    #expect(coordinator.activeSession?.failureMessage?.contains("broken pipe") == true)
    #expect(coordinator.requests.first?.state == .pending)
    #expect(socket.closed == true)
    coordinator.dismissFailedSession()
    #expect(coordinator.activeSession == nil)
}

@Test @MainActor func staleSessionInstanceErrorCannotClobberNewActiveSession() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000015", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    actor Attempts {
        var count: UInt32 = 0
        func next() -> UInt32 {
            count += 1
            return count
        }
    }
    let attempts = Attempts()
    let socket1 = MockAppSessionSocket()
    let socket2 = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x77, count: 32)

    relay.readyRequestHandler = { _, devID in
        let attempt = await attempts.next()
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = attempt
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, attempt in
        (attempt == 1 ? socket1 : socket2, hostNonce)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    try await coordinator.startReady(requestID: "req_00000000000000000000000000000015")
    let firstSessionID = try #require(coordinator.activeSession?.sessionInstanceID)
    await coordinator.abortActiveSession()

    try await coordinator.startReady(requestID: "req_00000000000000000000000000000015")
    let secondSessionID = try #require(coordinator.activeSession?.sessionInstanceID)
    #expect(firstSessionID != secondSessionID)

    // Inject late failure on old socket1: must NOT clear or alter session 2.
    socket1.pushInboundError(RelayClientError.networkError("late socket1 failure"))
    try await Task.sleep(for: .milliseconds(30))
    #expect(coordinator.activeSession?.sessionInstanceID == secondSessionID)
    #expect(coordinator.activeSession?.attempt == 2)

    await coordinator.abortActiveSession()
}

@Test @MainActor func abortedStartupFailureAfterReplacementSessionDoesNotTeardownReplacementSession() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000003", hostID: "host-1")
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    actor SendGate {
        private var enteredContinuation: CheckedContinuation<Void, Never>?
        private var releaseContinuation: CheckedContinuation<Void, Error>?
        private var entered = false

        func waitForSendEntry() async {
            if entered { return }
            await withCheckedContinuation { cont in
                enteredContinuation = cont
            }
        }

        func pauseSend() async throws {
            entered = true
            enteredContinuation?.resume()
            enteredContinuation = nil
            try await withCheckedThrowingContinuation { cont in
                releaseContinuation = cont
            }
        }

        func failSend(_ error: Error) {
            releaseContinuation?.resume(throwing: error)
            releaseContinuation = nil
        }
    }

    final class BlockingStartSendSocket: AppSessionSocket, @unchecked Sendable {
        private let lock = NSLock()
        private let gate: SendGate
        private(set) var closed = false

        init(gate: SendGate) {
            self.gate = gate
        }

        func send(_ frame: Agentaccess_V1_WireFrame) async throws {
            try await gate.pauseSend()
        }

        func receive() async throws -> AppSessionInboundEvent {
            try await Task.sleep(for: .seconds(5))
            throw CancellationError()
        }

        func close(reason: String?) {
            lock.withLock { closed = true }
        }
    }

    let sendGate = SendGate()
    let socket1 = BlockingStartSendSocket(gate: sendGate)
    let socket2 = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x24, count: 32)

    actor Attempts {
        var count: UInt32 = 0
        func next() -> UInt32 {
            count += 1
            return count
        }
    }
    let attempts = Attempts()

    relay.readyRequestHandler = { _, devID in
        let attempt = await attempts.next()
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = attempt
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, attempt in
        (attempt == 1 ? socket1 : socket2, hostNonce)
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")

    let abortedStartTask = Task {
        try await coordinator.startReady(requestID: "req_00000000000000000000000000000003")
    }
    await sendGate.waitForSendEntry()
    #expect(coordinator.isStartingSession == true)
    #expect(coordinator.activeSession == nil)

    // Abort startup while socket1.send(startCommand) is still suspended.
    await coordinator.abortActiveSession()
    #expect(coordinator.isStartingSession == false)

    // Start replacement Ready session before the aborted attempt's send finishes failing.
    try await coordinator.startReady(requestID: "req_00000000000000000000000000000003")
    let replacementID = try #require(coordinator.activeSession?.sessionInstanceID)
    #expect(coordinator.activeSession?.attempt == 2)
    #expect(coordinator.requests.first?.state == .inProgress)

    // Release aborted attempt 1's send with an error and verify it does NOT tear down replacement session 2.
    await sendGate.failSend(RelayClientError.networkError("late aborted send failure"))
    do {
        try await abortedStartTask.value
        Issue.record("Expected aborted startup task to throw")
    } catch let err as RelayClientError {
        #expect(err == .networkError("late aborted send failure"))
    }
    try await Task.sleep(for: .milliseconds(20))

    #expect(socket1.closed == true)
    #expect(socket2.closed == false)
    #expect(coordinator.activeSession?.sessionInstanceID == replacementID)
    #expect(coordinator.activeSession?.attempt == 2)
    #expect(coordinator.isStartingSession == false)
    #expect(coordinator.lastError == nil)
    #expect(coordinator.requests.first?.state == .inProgress)

    try await coordinator.sendStdin("replacement-still-alive\n")
    #expect(socket2.allSentFrames().count == 2)

    await coordinator.abortActiveSession()
}

@Test @MainActor func signInWithAppleRejectsStaleTokenWhenOriginChangesMidFlight() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let origin1 = RelayURLValidator.origin(for: URL(string: "https://agent-access.dev")!)
    let origin2URL = URL(string: "http://127.0.0.1:8080")!
    let origin2 = RelayURLValidator.origin(for: origin2URL)

    actor AuthGate {
        private var enteredContinuation: CheckedContinuation<Void, Never>?
        private var releaseContinuation: CheckedContinuation<Void, Never>?
        private var entered = false

        func waitForAuthEntry() async {
            if entered { return }
            await withCheckedContinuation { cont in
                enteredContinuation = cont
            }
        }

        func pauseAuth() async {
            entered = true
            enteredContinuation?.resume()
            enteredContinuation = nil
            await withCheckedContinuation { cont in
                releaseContinuation = cont
            }
        }

        func release() {
            releaseContinuation?.resume()
            releaseContinuation = nil
        }
    }
    let gate = AuthGate()

    relay.appleAuthHandler = { _, name, platform in
        await gate.pauseAuth()
        var dev = Agentaccess_V1_DeviceRecord()
        dev.id = "dev-origin1"
        dev.name = name
        dev.platform = platform
        dev.createdAt = 1_700_000_000

        var ent = Agentaccess_V1_EntitlementStatus()
        ent.active = true
        ent.entitledUntil = 1_800_000_000

        var resp = Agentaccess_V1_AppleAuthResponse()
        resp.userID = "11111111-1111-1111-1111-111111111111"
        resp.device = dev
        resp.deviceToken = "stale-origin1-token"
        resp.entitlement = ent
        return resp
    }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    let signInTask = Task {
        try await coordinator.signInWithApple(identityToken: "apple-id-tok")
    }

    await gate.waitForAuthEntry()
    try coordinator.updateRelayURL(origin2URL)
    await gate.release()

    do {
        try await signInTask.value
        Issue.record("Expected relayOriginChanged error when relay origin changed mid-sign-in")
    } catch let err as AppCoordinatorError {
        #expect(err == .relayOriginChanged)
    }

    #expect(coordinator.isSignedIn == false)
    #expect(coordinator.userID == nil)
    #expect(coordinator.deviceID == nil)
    #expect(relay.currentToken == nil)
    #expect(coordinator.relayURLString == "http://127.0.0.1:8080")
    #expect(try keychain.loadDeviceToken(relayOrigin: origin1) == nil)
    #expect(try keychain.loadDeviceToken(relayOrigin: origin2) == nil)
    #expect(try keychain.loadDeviceID(relayOrigin: origin2) == nil)
    #expect(try keychain.loadUserID(relayOrigin: origin2) == nil)
}

@Test func ansiURLScannerAndTerminalBufferHandleOSC8WrappedURLsAndSpinners() throws {
    let scanner = ANSIURLScanner()
    scanner.setCols(80)

    // 1. OSC-8 hyperlink with hidden URI split across chunks.
    #expect(scanner.feed("Open \u{1B}]8;;https://claude.ai/oauth/authorize?z=tok").isEmpty)
    let oscURLs = scanner.feed("123\u{07}Sign In\u{1B}]8;;\u{07}\r\n")
    #expect(oscURLs.map(\.absoluteString) == ["https://claude.ai/oauth/authorize?z=tok123"])

    // 2. 80-column hard-wrapped 3-line OAuth URL with 2-space indent.
    let fullURL = "https://auth.example.com/oauth2/authorize?client_id=test-client-id-1234567890&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcallback&state=abcdef0123456789abcdef0123456789&code_challenge=xyz123"
    let idx1 = fullURL.index(fullURL.startIndex, offsetBy: 78)
    let idx2 = fullURL.index(idx1, offsetBy: 78)
    let line1 = "  " + String(fullURL[..<idx1]) + "\r\n"
    let line2 = "  " + String(fullURL[idx1..<idx2]) + "\r\n"
    let line3 = "  " + String(fullURL[idx2...]) + "\r\n"
    #expect(scanner.feed(line1 + line2).isEmpty)
    #expect(scanner.hasPendingWrap == true)
    let wrappedURLs = scanner.feed(line3)
    #expect(wrappedURLs.map(\.absoluteString) == [fullURL])
    #expect(scanner.hasPendingWrap == false)

    // 3. Short URL followed immediately by prose (muse layout) must not join lines.
    let museURLs = scanner.feed("Open this page:\r\n  https://auth.meta.com/oauth/device/?code=ABCD-EFGH\r\nconfirm this code matches:\r\n")
    #expect(museURLs.map(\.absoluteString) == ["https://auth.meta.com/oauth/device/?code=ABCD-EFGH"])

    // 4. TerminalTextBuffer strips ANSI/OSC, collapses \r\x1b[2K braille spinner updates, and enforces maxBytes.
    let buffer = TerminalTextBuffer(maxBytes: 1024)
    buffer.append("\u{1B}[32mStarting auth...\u{1B}[0m\r\n")
    buffer.append("\r\u{1B}[2K\u{1B}[32m⠋\u{1B}[0m \u{1B}[38;2;92;")
    buffer.append("217;230mWaiting for browser... 1s\u{1B}[0m")
    buffer.append("\r\u{1B}[2K\u{1B}[32m⠙\u{1B}[0m \u{1B}[38;2;92;217;230mWaiting for browser... 2s\u{1B}[0m")
    #expect(buffer.text == "Starting auth...\n⠙ Waiting for browser... 2s")
    #expect(!buffer.text.contains("\u{1B}"))
    #expect(!buffer.text.contains("1s"))

    // Overflowing maxBytes trims oldest lines while staying bounded.
    for i in 0..<100 {
        buffer.append("\nline-\(i)-" + String(repeating: "x", count: 32))
    }
    #expect(buffer.text.utf8.count <= 1024)
    #expect(buffer.text.contains("line-99-"))
}

@Test @MainActor func capturedLinkPrioritizationOrdersExternalLoopbackOAuthFirst() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let hostID = "host-prio"
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)
    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_0000000000000000000000000000000e", hostID: hostID)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x33, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: "req_0000000000000000000000000000000e")

    let sent = socket.allSentFrames()
    let appNonce = try #require(sent.first?.appNonce)
    let hostSendCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: "req_0000000000000000000000000000000e",
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: appNonce
    )

    // 1. Direct localhost noise (like codex) arrives first.
    var term = Agentaccess_V1_TerminalOutput()
    term.data = Data("Listening on http://localhost:1455.\r\nManual: \u{1B}]8;;https://claude.ai/oauth/authorize?z=manual\u{07}click\u{1B}]8;;\u{07}\r\n".utf8)
    var f1 = Agentaccess_V1_SessionFrame()
    f1.payload = .terminalOutput(term)
    socket.pushInbound(try hostSendCipher.seal(f1))

    // 2. Real loopback OAuth URL arrives via shim afterwards (like claude).
    var cap = Agentaccess_V1_CapturedURL()
    cap.url = "https://claude.com/cai/oauth/authorize?redirect_uri=http%3A%2F%2Flocalhost%3A54321%2Fcallback&state=abc"
    cap.source = "shim"
    var f2 = Agentaccess_V1_SessionFrame()
    f2.payload = .capturedURL(cap)
    socket.pushInbound(try hostSendCipher.seal(f2))

    for _ in 0..<40 where (coordinator.activeSession?.links.count ?? 0) < 3 {
        try await Task.sleep(for: .milliseconds(10))
    }

    let links = try #require(coordinator.activeSession?.links)
    #expect(links.count == 3)
    #expect(links[0].url.absoluteString == cap.url)
    #expect(links[1].url.absoluteString == "https://claude.ai/oauth/authorize?z=manual")
    #expect(links[2].url.absoluteString == "http://localhost:1455")

    await coordinator.abortActiveSession()
}

@Test func formatCommandArgumentsPreservesArgumentBoundaries() {
    #expect(
        DecryptedRequest.formatCommandArguments(["gh", "auth", "login", "--web"])
            == "gh auth login --web"
    )
    #expect(
        DecryptedRequest.formatCommandArguments(["aws", "sso", "login", "--profile", "work profile"])
            == "aws sso login --profile 'work profile'"
    )
    #expect(
        DecryptedRequest.formatCommandArguments(["aws", "sso", "login", "--profile", "work", "profile"])
            == "aws sso login --profile work profile"
    )
    #expect(
        DecryptedRequest.formatCommandArguments(["cmd", "", "a'b", "line1\nline2"])
            == "cmd '' 'a'\\''b' $'line1\\nline2'"
    )
}

@Test @MainActor func pendingCountExcludesSnoozedAndOpenLinkErrorSurfacesOnSession() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let pendingRec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_0000000000000000000000000000000c", hostID: "host-1", state: .pending)
    let snoozedRec = try makeEncryptedRecord(accountKey: accountKey, requestID: "req_00000000000000000000000000000014", hostID: "host-1", state: .snoozed)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [pendingRec, snoozedRec]
        return resp
    }

    struct FailingLoopbackHandler: LoopbackSessionHandling {
        func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws {
            throw LoopbackForwarderError.bindFailed("port 1455 in use")
        }
        func clearBrowserSession() async throws {}
    }

    let coordinator = AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: MockSubscriptionController(),
        loopbackHandler: FailingLoopbackHandler(),
        platform: .macos,
        deviceName: "Test Mac"
    )

    try await coordinator.signInWithApple(identityToken: "tok")
    #expect(coordinator.requests.count == 2)
    #expect(coordinator.pendingCount == 1)

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x44, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = pendingRec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    try await coordinator.startReady(requestID: "req_0000000000000000000000000000000c")
    let link = CapturedLink(url: URL(string: "https://example.com/oauth?redirect_uri=http%3A%2F%2F127.0.0.1%3A1455%2Fcb")!, source: "shim")
    let opened = await coordinator.openCapturedLink(link)
    #expect(opened == false)
    #expect(coordinator.activeSession?.errorMessage?.contains("port 1455 in use") == true)

    await coordinator.abortActiveSession()

    // Self-revocation signs out locally while preserving the shared iCloud Keychain account key.
    let currentDeviceID = try #require(coordinator.deviceID)
    try await coordinator.revokeDeviceOrHost(id: currentDeviceID)
    #expect(coordinator.isSignedIn == false)
    #expect(coordinator.deviceID == nil)
    #expect(coordinator.requests.isEmpty)
    #expect(try keychain.loadAccountKey(userID: userID) == accountKey)
}

@Test @MainActor func sessionReceiveLoopReordersFetchesBlobsAndDrainsBeforeTerminalClose() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    let reqID = "req_000000000000000000000000000000f1"
    let hostID = "host-reorder"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: reqID, hostID: hostID)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x33, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: reqID)

    let startWire = try #require(socket.allSentFrames().first)
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: reqID,
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: startWire.appNonce
    )

    var outMsg = Agentaccess_V1_TerminalOutput()
    outMsg.data = Data("LARGE_BLOB_OUTPUT_OK\n".utf8)
    var f1 = Agentaccess_V1_SessionFrame()
    f1.payload = .terminalOutput(outMsg)
    let wf1 = try hostCipher.seal(f1, outcome: .unspecified)

    var exitMsg = Agentaccess_V1_CommandExited()
    exitMsg.exitCode = 0
    var f2 = Agentaccess_V1_SessionFrame()
    f2.payload = .commandExited(exitMsg)
    let wf2 = try hostCipher.seal(f2, outcome: .completed)

    relay.getSessionBlobHandler = { gotReq, gotAtt, gotDir, gotSeq in
        #expect(gotReq == reqID && gotAtt == 1 && gotDir == .hostToApp && gotSeq == 1)
        return wf1
    }

    // Deliver seq=2 CommandExited(0) AND SocketClosed(REQUEST_TERMINAL) BEFORE seq=1 BlobRef!
    // Coordinator must NOT close prematurely; it must wait for seq=1, fetch blob, render output, and mark completed.
    socket.pushInbound(wf2)
    socket.pushInboundEvent(.socketClosed(reason: .requestTerminal, detail: "completed"))
    try await Task.sleep(for: .milliseconds(30))
    #expect(coordinator.activeSession != nil)
    #expect(coordinator.activeSession?.isCompleted == false)

    var ref = Agentaccess_V1_WireFrameBlobRef()
    ref.requestID = reqID
    ref.attempt = 1
    ref.direction = .hostToApp
    ref.seq = 1
    socket.pushInboundEvent(.blobRef(ref))

    await waitUntil {
        coordinator.activeSession?.isCompleted == true
    }
    #expect(coordinator.activeSession?.terminalText.contains("LARGE_BLOB_OUTPUT_OK") == true)
    #expect(coordinator.activeSession?.isCompleted == true)
}

@Test @MainActor func sessionReceiveLoopDrainsCompletedExitWhenTerminalCloseArrivesWithEmptyBuffer() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    let reqID = "req_000000000000000000000000000000f2"
    let hostID = "host-drain-empty"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: reqID, hostID: hostID)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x55, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: MockSubscriptionController(),
        loopbackHandler: MockLoopbackHandler(),
        platform: .macos,
        deviceName: "Test Mac",
        completedDrainTimeout: .milliseconds(250),
        testTranscriptStepDelay: .milliseconds(5),
        clock: { Date(timeIntervalSince1970: 1_700_000_100) }
    )
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: reqID)

    let startWire = try #require(socket.allSentFrames().first)
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: reqID,
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: startWire.appNonce
    )

    var outMsg = Agentaccess_V1_TerminalOutput()
    outMsg.data = Data("FINAL_OUTPUT_AFTER_PING_CLOSE\n".utf8)
    var f1 = Agentaccess_V1_SessionFrame()
    f1.payload = .terminalOutput(outMsg)
    let wf1 = try hostCipher.seal(f1, outcome: .unspecified)

    var exitMsg = Agentaccess_V1_CommandExited()
    exitMsg.exitCode = 0
    var f2 = Agentaccess_V1_SessionFrame()
    f2.payload = .commandExited(exitMsg)
    let wf2 = try hostCipher.seal(f2, outcome: .completed)

    // Ping observes COMPLETED and returns SocketClosed(REQUEST_TERMINAL, "completed")
    // while the reorder buffer is completely empty (no current gap).
    socket.pushInboundEvent(.socketClosed(reason: .requestTerminal, detail: "completed"))
    try await Task.sleep(for: .milliseconds(40))
    #expect(coordinator.activeSession != nil)
    #expect(coordinator.activeSession?.isCompleted == false)

    // In-flight final output + CommandExited arrive shortly after -> must be rendered and completed.
    socket.pushInbound(wf1)
    socket.pushInbound(wf2)
    await waitUntil {
        coordinator.activeSession?.isCompleted == true
    }
    #expect(coordinator.activeSession?.terminalText.contains("FINAL_OUTPUT_AFTER_PING_CLOSE") == true)
    #expect(coordinator.activeSession?.isCompleted == true)
}

@Test @MainActor func sessionReceiveLoopReconcilesCompletedWhenCommandExitedNeverArrives() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    let reqID = "req_000000000000000000000000000000f3"
    let hostID = "host-drain-timeout"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: reqID, hostID: hostID)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }
    relay.getRequestHandler = { _, _ in
        var done = rec
        done.state = .completed
        return done
    }

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x66, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: MockSubscriptionController(),
        loopbackHandler: MockLoopbackHandler(),
        platform: .macos,
        deviceName: "Test Mac",
        completedDrainTimeout: .milliseconds(80),
        testTranscriptStepDelay: .milliseconds(5),
        clock: { Date(timeIntervalSince1970: 1_700_000_100) }
    )
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: reqID)

    // SocketClosed(REQUEST_TERMINAL, "completed") arrives, but CommandExited never does.
    // Bounded drain expires cleanly and reconciles via getRequest() -> marks completed.
    socket.pushInboundEvent(.socketClosed(reason: .requestTerminal, detail: "completed"))
    await waitUntil {
        coordinator.activeSession?.isCompleted == true
    }
    #expect(coordinator.activeSession?.isCompleted == true)
    #expect(coordinator.requests.isEmpty)
}

@Test @MainActor func appCoordinatorTracksDiscoveredLoopbackListenersForPAR() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let loopbackHandler = MockLoopbackHandler()
    let accountKey = try E2EE.generateAccountKey()
    let userID = "11111111-1111-1111-1111-111111111111"
    let reqID = "req_000000000000000000000000000000f4"
    let hostID = "host-par-remote"
    try keychain.saveAccountKey(accountKey, userID: userID)

    let rec = try makeEncryptedRecord(accountKey: accountKey, requestID: reqID, hostID: hostID)
    relay.listRequestsHandler = { _ in
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = [rec]
        return resp
    }

    let socket = MockAppSessionSocket()
    let hostNonce = Data(repeating: 0x77, count: 32)
    relay.readyRequestHandler = { _, devID in
        var updated = rec
        updated.state = .inProgress
        updated.activeDeviceID = devID
        updated.attempt = 1
        var resp = Agentaccess_V1_ReadyResponse()
        resp.request = updated
        return resp
    }
    relay.connectAppSessionHandler = { _, _ in (socket, hostNonce) }

    let coordinator = makeCoordinator(
        keychain: keychain,
        relay: relay,
        loopback: loopbackHandler,
        platform: .macos
    )
    try await coordinator.signInWithApple(identityToken: "tok")
    try await coordinator.startReady(requestID: reqID)

    // Verify StartCommand advertises supports_loopback_listeners = true.
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: hostID)
    let firstFrame = try #require(socket.allSentFrames().first)
    let hostCipher = try SessionCipher(
        hostKey: hostKey,
        requestID: reqID,
        attempt: 1,
        sendDirection: .hostToApp,
        hostNonce: hostNonce,
        appNonce: firstFrame.appNonce
    )
    let startSessionFrame = try hostCipher.open(firstFrame)
    guard case .startCommand(let sc) = startSessionFrame.payload else {
        Issue.record("Expected StartCommand")
        return
    }
    #expect(sc.supportsLoopbackListeners)

    // Opaque PAR URL arrives and is opened before listener discovery completes.
    let parURLString = "https://circleci.com/oauth/authorize?request_uri=urn:example"
    var captured = Agentaccess_V1_CapturedURL()
    captured.url = parURLString
    captured.source = "terminal"
    var urlFrame = Agentaccess_V1_SessionFrame()
    urlFrame.payload = .capturedURL(captured)
    socket.pushInbound(try hostCipher.seal(urlFrame, outcome: .unspecified))

    await waitUntil {
        coordinator.activeSession?.links.count == 1
    }

    let initialSession = try #require(coordinator.activeSession)
    let link = try #require(initialSession.links.first)
    #expect(initialSession.discoveredLoopbackTargets.isEmpty)

    let opened = await coordinator.openCapturedLink(link)
    #expect(opened)
    #expect(loopbackHandler.openedContexts.count == 1)
    let openedCtx = try #require(loopbackHandler.openedContexts.last)
    #expect(openedCtx.url.absoluteString == parURLString)
    #expect(!openedCtx.context.isLocalMacHost)
    #expect(openedCtx.context.discoveredLoopbackTargets.isEmpty)

    // Late listener advertisement reconciles the active handler without reopening the browser.
    var protoTarget = Agentaccess_V1_LoopbackTarget()
    protoTarget.host = "127.0.0.1"
    protoTarget.port = 49152
    var listenersMsg = Agentaccess_V1_LoopbackListeners()
    listenersMsg.targets = [protoTarget]
    var listenersFrame = Agentaccess_V1_SessionFrame()
    listenersFrame.payload = .loopbackListeners(listenersMsg)
    socket.pushInbound(try hostCipher.seal(listenersFrame, outcome: .unspecified))

    let expectedTarget = LoopbackTarget(port: 49152, expectedPath: nil, host: "127.0.0.1")
    await waitUntil {
        coordinator.activeSession?.discoveredLoopbackTargets == [expectedTarget]
            && loopbackHandler.reconciledContexts.count == 1
    }

    let session = try #require(coordinator.activeSession)
    #expect(session.discoveredLoopbackTargets == [expectedTarget])
    #expect(LiveSessionView<EmptyView>.showsAutomaticCallbackForwarding(for: session, primaryLink: link, isLocalMacHost: false))
    #expect(!LiveSessionView<EmptyView>.showsAutomaticCallbackForwarding(for: session, primaryLink: link, isLocalMacHost: true))
    #expect(loopbackHandler.openedContexts.count == 1)
    #expect(loopbackHandler.reconciledContexts.last?.discoveredLoopbackTargets == [expectedTarget])

    // Host revoking listener clears discoveredLoopbackTargets and reconciles empty targets without reopening.
    var emptyListenersFrame = Agentaccess_V1_SessionFrame()
    emptyListenersFrame.payload = .loopbackListeners(Agentaccess_V1_LoopbackListeners())
    socket.pushInbound(try hostCipher.seal(emptyListenersFrame, outcome: .unspecified))
    await waitUntil {
        coordinator.activeSession?.discoveredLoopbackTargets.isEmpty == true
            && loopbackHandler.reconciledContexts.count == 2
    }
    #expect(coordinator.activeSession?.discoveredLoopbackTargets.isEmpty == true)
    #expect(loopbackHandler.openedContexts.count == 1)
    #expect(loopbackHandler.reconciledContexts.last?.discoveredLoopbackTargets.isEmpty == true)

    await coordinator.abortActiveSession()
}

@Test @MainActor func historyPreservesUnreadableRowsWithoutChangingQueue() async throws {
    let keychain = InMemoryKeychainStore()
    let relay = MockRelayClient()
    let key = try E2EE.generateAccountKey()
    try keychain.saveAccountKey(key, userID: "11111111-1111-1111-1111-111111111111")
    let coordinator = makeCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    var completed = try makeEncryptedRecord(accountKey: key, requestID: "req_00000000000000000000000000000001", state: .completed)
    completed.resolvedAt = completed.createdAt + 20
    let unreadable = try makeEncryptedRecord(accountKey: E2EE.generateAccountKey(),
        requestID: "req_00000000000000000000000000000002", state: .expired)
    let denied = try makeEncryptedRecord(accountKey: key, requestID: "req_00000000000000000000000000000003",
        hostName: "https://example.invalid/?code=private", state: .denied,
        command: ["cli", "--token", "synthetic"], reason: "Your device code is TEST-1234")
    relay.history.requests = [completed, unreadable, denied]
    let rows = try await coordinator.requestHistory()
    #expect(rows.map(\.id) == [completed.id, unreadable.id, denied.id])
    #expect(rows[0].details?.command == "gh auth login")
    #expect(rows[0].resolved == rows[0].requested.addingTimeInterval(20))
    #expect(rows[1].details == nil)
    #expect(rows[1].resolved == Date(timeIntervalSince1970: Double(unreadable.expiresAt)))
    #expect(rows[2].resolved == nil)
    #expect(rows[2].details?.host == "Hidden for privacy")
    #expect(rows[2].details?.reason == "Hidden for privacy")
    #expect(rows[2].details?.command == "Hidden for privacy")
    #expect(coordinator.requests.isEmpty)
    relay.history.requests[0].userID = "another"
    await #expect(throws: RelayClientError.self) { try await coordinator.requestHistory() }
    relay.history.requests = [completed, completed]
    await #expect(throws: RelayClientError.self) { try await coordinator.requestHistory() }
    relay.history.requests = [denied]
    relay.history.requests[0].state = .pending
    await #expect(throws: RelayClientError.self) { try await coordinator.requestHistory() }
}

@Test func requestMetadataDistinguishesAuthDescriptionsFromCredentials() {
    for value in ["Renew GitHub token", "Refresh AWS credentials", "Need authorization to deploy",
                  "az login --use-device-code", "project-with-an-ordinary-long-directory-name",
                  "az login --tenant 12345678-1234-1234-1234-1234567890ab",
                  "aws sso login --profile prod-us-east-1-administrator-access",
                  "agent-access-ui-revamp-20270101-staging",
                  "GitHub token is expired", "A password is required for prod-2",
                  "Use the device code flow on prod-2", "Retry after exit code 128",
                  "az login --use-device-code -t contoso", "Renew the API key for staging-2"] {
        #expect(URLUtilities.safeRequestMetadata(value) == value)
    }
    for value in ["Authorization: Bearer sample", "cli --api-key example", "cli --access-token=example",
                  "127.0.0.1:8080/callback", "device code: ABCD-EFGH", "ghp_synthetic",
                  "abc12345678901234567890123456789",
                  "Your device code is 123456", "Your password is example123",
                  "Your device code is ABCDEFGH", "Your password is samplephrase",
                  "Your token is expired-example", "Your secret is two words",
                  "Enter device code 123456", "Enter device code ABCDEFGH",
                  "cli --access-token -abc123xyz", "AWS_SECRET_ACCESS_KEY=example cli login",
                  "Enter device code ab12cd34", "API key: example"] {
        #expect(URLUtilities.safeRequestMetadata(value) == "Hidden for privacy")
    }
}
