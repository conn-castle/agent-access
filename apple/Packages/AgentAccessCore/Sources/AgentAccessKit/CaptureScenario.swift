#if DEBUG
import AgentAccessE2EE
import AgentAccessProtocol
import Foundation

/// Only the separate Debug capture bundle may boot with synthetic dependencies.
public struct CaptureScenario: RelayClientProtocol, SubscriptionControlling {
    public static let current: Self? = {
        let args = ProcessInfo.processInfo.arguments
        guard Bundle.main.bundleIdentifier?.hasSuffix(".capture") == true else {
            precondition(!args.contains("--capture-scene"), "Use the capture bundle")
            return nil
        }
        print("AgentAccessNativeCaptureFixtureV1")
        func option(_ name: String) -> String {
            guard let index = args.firstIndex(of: name), index + 1 < args.count else {
                fatalError("Missing fixture option: \(name)")
            }
            return args[index + 1]
        }
        let id = option("--capture-id")
        precondition(!id.isEmpty && id.allSatisfy { $0.isLetter || $0.isNumber })
        let mode = option("--appearance")
        precondition(["light", "dark"].contains(mode))
        let scene = option("--capture-scene")
        precondition([
            "requests.empty", "requests.pending", "requests.multiple", "requests.snoozed", "requests.long",
            "requests.remote", "requests.deny", "session.live", "session.code", "session.info",
            "session.completed", "session.failed", "history.list", "history.detail", "history.empty",
            "history.loading", "history.error", "history.unreadable", "settings", "devices", "account",
            "pairing", "revoke", "plan", "signed-out", "first-host", "key-sync", "panel.collapsed",
            "panel.expanded", "panel.live", "diagnostics", "support", "delete-account"
        ].contains(scene), "Unrecognized capture scene")
        #if os(macOS)
        let file = URL(fileURLWithPath: option("--capture-ready"))
        #else
        let file = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("tmp/aa-\(id).json")
        #endif
        return Self(scene: scene, appearance: mode, id: id, file: file)
    }()

    public let scene: String
    public let appearance: String
    private let id: String
    public let file: URL
    let now = Date(timeIntervalSince1970: 1_798_818_060)
    let key = Data(repeating: 1, count: 32)
    public let baseURL = URL(string: "https://fixture.invalid")!

    @MainActor public static var historyLoaded = false

    @MainActor public var contentReady: Bool {
        !scene.hasPrefix("history.") || scene == "history.loading" || Self.historyLoaded
    }

    @MainActor public func ready(_ geometry: [String: Any]) {
        var data = geometry
        data["id"] = id
        data["scene"] = scene
        data["appearance"] = appearance
        data["pid"] = ProcessInfo.processInfo.processIdentifier
        do {
            try JSONSerialization.data(withJSONObject: data).write(to: file, options: .atomic)
        } catch { fatalError("Could not publish fixture readiness: \(error)") }
    }

    var inventory: Agentaccess_V1_ListDevicesResponse {
        var response = Agentaccess_V1_ListDevicesResponse()
        if scene != "first-host" {
            response.hosts = ["Studio", "Build Mac"].enumerated().map { i, name in
                var host = Agentaccess_V1_HostRecord()
                host.id = i == 0 ? "studio-host" : "build-host"
                host.name = name
                return host
            }
        }
        response.devices = ["Studio", "iPhone", "iPad"].enumerated().map { i, name in
            var device = Agentaccess_V1_DeviceRecord()
            device.id = ["studio", "phone", "pad"][i]
            device.name = name
            device.platform = [.macos, .ios, .ipados][i]
            return device
        }
        return response
    }

    private func request(_ state: Agentaccess_V1_RequestState, index: Int = 0) -> DecryptedRequest {
        var payload = Agentaccess_V1_RequestPayload()
        let github = scene == "session.code" || scene.hasPrefix("history.") && index == 0
        payload.command = github ? ["gh", "auth", "login", "--web"] : ["aws", "sso", "login", "--profile", "release"]
        payload.reason = github ? "Refresh access to review the pull request." : "Sign in to publish the release."
        if scene == "requests.long" {
            payload.command += ["--profile", String(repeating: "release-candidate-", count: 10)]
            payload.reason = String(repeating: "Check the staging account before continuing. ", count: 10)
        }
        payload.ttlSeconds = 300
        payload.hostName = "Build Mac"
        payload.project.gitRepo.name = index == 0 ? "Atlas" : "Infra"
        payload.account = github ? "work" : "release"
        payload.requester.agent.harness = "Codex"
        payload.requester.agent.model = "GPT-5"
        payload.requester.agent.reasoning = "High"
        // Finished requests span two days so History shows more than one day section.
        let start = now.addingTimeInterval(-Double(60 + index * 3600 * (isTerminalState(state) ? 6 : 1)))
        return DecryptedRequest(
            id: String(format: "req_%032d", index + 1), userID: "sample", hostID: "build-host",
            state: state, createdAt: start, triggerAt: start, escalateAt: start,
            expiresAt: isTerminalState(state) ? start.addingTimeInterval(60) : now.addingTimeInterval(600),
            snoozeUntil: state == .snoozed ? now.addingTimeInterval(900) : nil,
            activeDeviceID: state == .inProgress ? "pad" : nil, attempt: 1, supportsDenyReason: true, payload: payload
        )
    }

    var queue: [DecryptedRequest] {
        switch scene {
        case "requests.pending", "requests.deny", "requests.long", "panel.collapsed", "panel.expanded": [request(.pending)]
        case "requests.multiple": [request(.pending), request(.pending, index: 1), request(.snoozed, index: 2)]
        case "requests.snoozed": [request(.snoozed)]
        case "requests.remote": [request(.inProgress)]
        default: []
        }
    }

    var session: ActiveLiveSession? {
        guard scene.hasPrefix("session.") || scene == "panel.live" else { return nil }
        let code = scene == "session.code"
        let link = URL(string: code ? "https://github.com/" : "https://signin.example.com/")!
        let output: String
        if code {
            output = "First copy your one-time code: DEMO-ONLY\nPress Enter to open the browser…"
        } else if scene == "session.live" {
            // Long enough to overflow even a full-size iPad terminal.
            output = (1...90).map { "[\($0)] Waiting for browser sign-in…" }.joined(separator: "\n")
        } else {
            output = "Waiting for sign-in…"
        }
        return ActiveLiveSession(
            request: request(.inProgress), attempt: 1,
            terminalText: output,
            links: [CapturedLink(url: link, source: "fixture")], startedAt: now, ttlSeconds: 272,
            isCompleted: scene == "session.completed", failureMessage: scene == "session.failed" ? "Connection interrupted." : nil
        )
    }

    public func requestHistory() async throws -> Agentaccess_V1_ListRequestsResponse {
        if scene == "history.loading" { try await Task.sleep(for: .seconds(120)) }
        if scene == "history.error" { throw URLError(.notConnectedToInternet) }
        var result = Agentaccess_V1_ListRequestsResponse()
        if scene == "history.empty" { return result }
        let states: [Agentaccess_V1_RequestState] = [.completed, .denied, .expired, .cancelled, .completed]
        for (i, state) in states.enumerated() {
            let req = request(state, index: i)
            var record = Agentaccess_V1_AuthRequestRecord()
            record.id = req.id
            record.hostID = req.hostID
            record.userID = req.userID
            record.state = state
            record.createdAt = Int64(req.createdAt.timeIntervalSince1970)
            record.expiresAt = Int64(req.expiresAt.timeIntervalSince1970)
            if i != states.count - 1 {
                record.resolvedAt = state == .expired ? record.expiresAt : record.createdAt + 30
                let hostKey = try E2EE.deriveHostKey(accountKey: key, hostID: req.hostID)
                record.payload = try E2EE.sealRequestPayload(hostKey: hostKey, requestID: req.id, hostID: req.hostID, payload: req.payload)
            }
            result.requests.append(record)
        }
        return result
    }

    private var blocked: Error { RelayClientError.serviceUnreachable("Disabled in screenshot mode.") }
    public func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse { inventory }
    public func loadProducts() async throws -> [SubscriptionProductInfo] {
        [.init(id: AgentAccessConstants.yearlyProProductID, displayName: "Agent Access", displayPrice: "$9.99", description: "Annual", hasFreeTrial: false, isEligibleForIntroOffer: false)]
    }
    public func listenForTransactions(onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void) -> Task<Void, Never> { Task {} }
    public func manageSubscriptions() async throws { throw blocked }
    public func purchase(userID: String) async throws -> EntitlementSummary { throw blocked }
    public func restorePurchases() async throws -> EntitlementSummary { throw blocked }
    public func updateBaseURL(_ url: URL) throws { throw blocked }
    public func setDeviceToken(_ token: String?) {}
    public func signInWithApple(identityToken: String, deviceName: String, platform: Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse { throw blocked }
    public func deleteAccount(authorizationCode: String) async throws { throw blocked }
    public func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) { throw blocked }
    public func updateAPNsToken(deviceID: String, apnsToken: String) async throws { throw blocked }
    public func revokeDeviceOrHost(id: String) async throws { throw blocked }
    public func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView { throw blocked }
    public func approvePairing(lookupID: String, request: Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse { throw blocked }
    public func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse { throw blocked }
    public func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord { throw blocked }
    public func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse { throw blocked }
    public func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord { throw blocked }
    public func denyRequest(id: String, denyReason: Agentaccess_V1_SealedEnvelope?) async throws -> Agentaccess_V1_AuthRequestRecord { throw blocked }
    public func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus { throw blocked }
    public func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus { throw blocked }
    public func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus { throw blocked }
    public func connectAppSession(requestID: String, attempt: UInt32) async throws -> (socket: AppSessionSocket, hostNonce: Data) { throw blocked }
}
#endif
