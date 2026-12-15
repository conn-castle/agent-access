import AgentAccessE2EE
import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Foundation
import Network
import ServiceManagement
import SwiftUI
import Testing
@testable import AgentAccessMac

private final class DummyRelayClient: RelayClientProtocol, @unchecked Sendable {
    let baseURL = URL(string: "https://agent-access.dev")!
    func updateBaseURL(_ url: URL) throws {}
    func setDeviceToken(_ token: String?) {}
    var signInResponse = Agentaccess_V1_AppleAuthResponse()
    var requestRecords: [Agentaccess_V1_AuthRequestRecord] = []
    private let denyLock = NSLock()
    private var recordedDenyCalls: [(id: String, denyReason: Agentaccess_V1_SealedEnvelope?)] = []
    var denyCalls: [(id: String, denyReason: Agentaccess_V1_SealedEnvelope?)] {
        denyLock.withLock { recordedDenyCalls }
    }
    func signInWithApple(identityToken: String, deviceName: String, platform: Agentaccess_V1_DevicePlatform) async throws -> Agentaccess_V1_AppleAuthResponse {
        signInResponse
    }
    func deleteAccount(authorizationCode: String) async throws {}
    func registerAccountKey(keyID: String) async throws -> (response: Agentaccess_V1_RegisterAccountKeyResponse, statusCode: Int) {
        var resp = Agentaccess_V1_RegisterAccountKeyResponse()
        resp.keyID = keyID
        resp.created = true
        return (resp, 201)
    }
    func updateAPNsToken(deviceID: String, apnsToken: String) async throws {}
    func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse {
        Agentaccess_V1_ListDevicesResponse()
    }
    func revokeDeviceOrHost(id: String) async throws {}
    func updateMacPresence(deviceID: String, status: Agentaccess_V1_MacPresenceStatus, shownRequestIDs: [String]) async throws {}
    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView {
        Agentaccess_V1_PairingSessionView()
    }
    func approvePairing(lookupID: String, request: Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse {
        Agentaccess_V1_PairingApproveResponse()
    }
    func listRequests(waitSeconds: Int?) async throws -> Agentaccess_V1_ListRequestsResponse {
        var resp = Agentaccess_V1_ListRequestsResponse()
        resp.requests = requestRecords
        return resp
    }
    func getRequest(id: String, waitSeconds: Int?) async throws -> Agentaccess_V1_AuthRequestRecord {
        Agentaccess_V1_AuthRequestRecord()
    }
    func readyRequest(id: String, deviceID: String) async throws -> Agentaccess_V1_ReadyResponse {
        Agentaccess_V1_ReadyResponse()
    }
    func snoozeRequest(id: String, durationSeconds: UInt32) async throws -> Agentaccess_V1_AuthRequestRecord {
        Agentaccess_V1_AuthRequestRecord()
    }
    func denyRequest(
        id: String,
        denyReason: Agentaccess_V1_SealedEnvelope?
    ) async throws -> Agentaccess_V1_AuthRequestRecord {
        denyLock.withLock { recordedDenyCalls.append((id, denyReason)) }
        return Agentaccess_V1_AuthRequestRecord()
    }
    func verifyAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        Agentaccess_V1_EntitlementStatus()
    }
    func restoreAppStoreTransaction(jws: String) async throws -> Agentaccess_V1_EntitlementStatus {
        Agentaccess_V1_EntitlementStatus()
    }
    func getBillingStatus() async throws -> Agentaccess_V1_EntitlementStatus {
        Agentaccess_V1_EntitlementStatus()
    }
    func connectAppSession(requestID: String, attempt: UInt32) async throws -> (socket: AppSessionSocket, hostNonce: Data) {
        throw RelayClientError.serviceUnreachable("unused")
    }
}

private final class DummySubscriptionController: SubscriptionControlling, @unchecked Sendable {
    func loadProducts() async throws -> [SubscriptionProductInfo] { [] }
    func purchase(userID: String) async throws -> EntitlementSummary { EntitlementSummary(active: true, entitledUntil: nil) }
    func restorePurchases() async throws -> EntitlementSummary { EntitlementSummary(active: true, entitledUntil: nil) }
    func listenForTransactions(onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void) -> Task<Void, Never> { Task {} }
    func manageSubscriptions() async throws {}
}

@MainActor
private func makeTestCoordinator(
    keychain: InMemoryKeychainStore = InMemoryKeychainStore(),
    relay: DummyRelayClient = DummyRelayClient()
) -> AppCoordinator {
    AppCoordinator(
        keychain: keychain,
        relayClient: relay,
        subscriptionController: DummySubscriptionController(),
        platform: .macos,
        deviceName: "Test Mac"
    )
}

private func makeSampleRequest(
    id: String = "req-1",
    state: Agentaccess_V1_RequestState = .pending
) -> DecryptedRequest {
    var repo = Agentaccess_V1_GitRepo()
    repo.name = "secret-repo-name"
    var project = Agentaccess_V1_Project()
    project.kind = .gitRepo(repo)

    var caller = Agentaccess_V1_AgentCaller()
    caller.harness = "codex"
    caller.model = "gpt-5"
    var requester = Agentaccess_V1_Requester()
    requester.kind = .agent(caller)

    var payload = Agentaccess_V1_RequestPayload()
    payload.command = ["aws", "sso", "login", "--profile", "prod-secret"]
    payload.reason = "Deploy sensitive production billing service"
    payload.project = project
    payload.account = "admin@secret-company.example"
    payload.requester = requester
    payload.hostName = "mac-studio-secret"

    let now = Date()
    return DecryptedRequest(
        id: id,
        userID: "user-1",
        hostID: "host-1",
        state: state,
        createdAt: now,
        triggerAt: now,
        escalateAt: now.addingTimeInterval(300),
        expiresAt: now.addingTimeInterval(86400),
        payload: payload
    )
}

private final class MockLaunchAtLoginController: LaunchAtLoginControlling, @unchecked Sendable {
    private let lock = NSLock()
    private var _status: SMAppService.Status = .notRegistered
    var registerCalls = 0
    var unregisterCalls = 0
    var errorToThrow: Error?

    var status: SMAppService.Status {
        lock.withLock { _status }
    }

    func setStatus(_ newStatus: SMAppService.Status) {
        lock.withLock { _status = newStatus }
    }

    func register() throws {
        try lock.withLock {
            registerCalls += 1
            if let errorToThrow { throw errorToThrow }
            _status = .enabled
        }
    }

    func unregister() throws {
        try lock.withLock {
            unregisterCalls += 1
            if let errorToThrow { throw errorToThrow }
            _status = .notRegistered
        }
    }
}

private final class PresenceRecorder: @unchecked Sendable {
    struct Call: Equatable, Sendable {
        let status: Agentaccess_V1_MacPresenceStatus
        let shownRequestIDs: [String]
    }

    private let lock = NSLock()
    private var _calls: [Call] = []
    private var _observedCancellation = false

    func record(status: Agentaccess_V1_MacPresenceStatus, shownRequestIDs: [String]) {
        lock.withLock {
            _calls.append(Call(status: status, shownRequestIDs: shownRequestIDs))
        }
    }

    func markCancelled() {
        lock.withLock {
            _observedCancellation = true
        }
    }

    var observedCancellation: Bool {
        lock.withLock { _observedCancellation }
    }

    var calls: [Call] {
        lock.withLock { _calls }
    }
}

private final class TestPortAllocator: @unchecked Sendable {
    static let shared = TestPortAllocator()
    private let lock = NSLock()
    private var usedPorts: Set<UInt16> = []

    func claim(_ port: UInt16) -> Bool {
        lock.withLock {
            usedPorts.insert(port).inserted
        }
    }
}

private func findFreeLoopbackPort() throws -> UInt16 {
    for _ in 0..<32 {
        let v4Sock = socket(AF_INET, SOCK_STREAM, 0)
        guard v4Sock >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { close(v4Sock) }

        var v4Addr = sockaddr_in()
        v4Addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        v4Addr.sin_family = sa_family_t(AF_INET)
        v4Addr.sin_port = 0
        v4Addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let v4Bind = withUnsafePointer(to: &v4Addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(v4Sock, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard v4Bind == 0 else { continue }

        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &v4Addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                getsockname(v4Sock, sockPtr, &len)
            }
        }
        guard nameRes == 0 else { continue }
        let port = UInt16(bigEndian: v4Addr.sin_port)
        guard port > 0 else { continue }

        // Ensure IPv6 loopback (::1) is also free on this port (for localhost dual-bind).
        let v6Sock = socket(AF_INET6, SOCK_STREAM, 0)
        if v6Sock >= 0 {
            defer { close(v6Sock) }
            var v6Addr = sockaddr_in6()
            v6Addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            v6Addr.sin6_family = sa_family_t(AF_INET6)
            v6Addr.sin6_port = port.bigEndian
            v6Addr.sin6_addr = in6addr_loopback
            let v6Bind = withUnsafePointer(to: &v6Addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    bind(v6Sock, sockPtr, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            if v6Bind != 0 {
                continue
            }
        }

        if TestPortAllocator.shared.claim(port) {
            return port
        }
    }
    throw LoopbackForwarderError.bindFailed("unable to allocate unique free loopback port")
}

@MainActor
@Test func floatingPanelControllerUsesExplicitAppKitSizingAndGenericCollapsedCopy() throws {
    let coordinator = makeTestCoordinator()

    // Pure geometry check against a standard 1440x900 desktop frame (independent of host display size).
    let desktopFrame = NSRect(x: 0, y: 0, width: 1440, height: 900)
    #expect(
        FloatingPanelController.topRightFrame(for: FloatingPanelController.collapsedSize, in: desktopFrame)
            == NSRect(x: 1104, y: 824, width: 320, height: 60)
    )
    #expect(
        FloatingPanelController.topRightFrame(for: FloatingPanelController.expandedSize, in: desktopFrame)
            == NSRect(x: 1004, y: 404, width: 420, height: 480)
    )

    // Live NSPanel frame check uses a frame that fits inside compact headless CI displays (e.g. 1024x768)
    // so AppKit's screen-bound clamping does not alter the expected origin.
    let visibleFrame = NSRect(x: 0, y: 0, width: 800, height: 600)
    var displayedBatches: [[String]] = []
    let controller = FloatingPanelController(
        coordinator: coordinator,
        visibleFrameProvider: { visibleFrame },
        onDisplayedUnlockedRequests: { ids in
            displayedBatches.append(ids)
        }
    )

    // Verify NSHostingController sizingOptions is explicitly empty so AppKit owns sizing.
    #expect(controller.hostingController.sizingOptions == [])
    let hostedVC = try #require(controller.panel.contentViewController as? NSHostingController<FloatingPanelRootView>)
    #expect(hostedVC.sizingOptions == [])

    // Verify non-activating floating panel configuration.
    #expect(controller.panel.styleMask.contains(.nonactivatingPanel))
    #expect(controller.panel.styleMask.contains(.borderless))
    #expect(controller.panel.level == .floating)
    #expect(controller.panel.collectionBehavior.contains(.canJoinAllSpaces))
    #expect(controller.panel.collectionBehavior.contains(.fullScreenAuxiliary))
    #expect(controller.panel.isFloatingPanel)
    #expect(!controller.panel.hidesOnDeactivate)
    #expect(!controller.panel.canBecomeMain)

    // Initial collapsed size & top-right corner placement.
    #expect(!controller.isExpanded)
    #expect(controller.panel.frame.size == NSSize(width: 320, height: 60))
    #expect(controller.panel.frame.origin == NSPoint(x: 464, y: 524))

    // Toggle to expanded explicit AppKit size (420, 480) anchored at top-right.
    controller.expand()
    #expect(controller.isExpanded)
    #expect(controller.panel.frame.size == NSSize(width: 420, height: 480))
    #expect(controller.panel.frame.origin == NSPoint(x: 364, y: 104))

    // Collapse back to (320, 60).
    controller.collapse()
    #expect(!controller.isExpanded)
    #expect(controller.panel.frame.size == NSSize(width: 320, height: 60))
    #expect(controller.panel.frame.origin == NSPoint(x: 464, y: 524))

    // Screen-sharing safety: collapsed copy has ONLY generic text and zero sensitive fields.
    let sensitiveRequest = makeSampleRequest()
    let collapsed = FloatingPanelController.collapsedDisplayContent(pendingCount: 3)
    #expect(collapsed.title == "Authentication requested")
    #expect(collapsed.subtitle.contains("Agent Access"))
    #expect(collapsed.subtitle.contains("3 pending"))
    #expect(collapsed.subtitle.contains("Click to review"))

    let activeOnlyCollapsed = FloatingPanelController.collapsedDisplayContent(pendingCount: 0, hasActiveSession: true)
    #expect(activeOnlyCollapsed.title == "Authentication in progress")
    #expect(activeOnlyCollapsed.subtitle.contains("Click to view"))

    let otherDeviceCollapsed = FloatingPanelController.collapsedDisplayContent(pendingCount: 0, hasActiveSession: false)
    #expect(otherDeviceCollapsed.title == "Authentication in progress")
    #expect(!otherDeviceCollapsed.subtitle.contains("1 pending"))

    let combinedCollapsed = "\(collapsed.title) \(collapsed.subtitle) \(activeOnlyCollapsed.title) \(activeOnlyCollapsed.subtitle) \(otherDeviceCollapsed.title) \(otherDeviceCollapsed.subtitle)"
    #expect(!combinedCollapsed.contains(sensitiveRequest.hostName))
    #expect(!combinedCollapsed.contains(sensitiveRequest.projectDisplay))
    #expect(!combinedCollapsed.contains(sensitiveRequest.commandDisplay))
    #expect(!combinedCollapsed.contains(sensitiveRequest.accountDisplay ?? ""))
    #expect(!combinedCollapsed.contains(sensitiveRequest.reason))

    // Pending requests show the panel and emit unlocked IDs; snoozed-only hides the panel.
    let snoozed = makeSampleRequest(id: "req-snoozed", state: .snoozed)
    #expect(FloatingPanelController.visiblePanelRequests(from: [snoozed]).isEmpty)
    #expect(FloatingPanelController.visiblePanelRequests(from: [sensitiveRequest, snoozed]).map(\.id) == ["req-1"])

    controller.update(requests: [sensitiveRequest, snoozed], activeSession: nil)
    #expect(controller.isVisible)
    #expect(controller.panel.frame.size == NSSize(width: 320, height: 60))
    #expect(displayedBatches == [["req-1"]])

    controller.expand()
    controller.update(requests: [sensitiveRequest, snoozed], activeSession: nil)
    #expect(controller.panel.frame.size == NSSize(width: 420, height: 480))

    // When an active session ends while another request remains, the panel auto-collapses
    // so the remaining request's sensitive fields are not exposed unexpectedly.
    let activeSession = ActiveLiveSession(request: sensitiveRequest, attempt: 1)
    controller.update(requests: [sensitiveRequest], activeSession: activeSession)
    controller.expand()
    #expect(controller.isExpanded)
    let secondRequest = makeSampleRequest(id: "req-2", state: .pending)
    controller.update(requests: [secondRequest], activeSession: nil)
    #expect(controller.isVisible)
    #expect(!controller.isExpanded)
    #expect(controller.panel.frame.size == NSSize(width: 320, height: 60))

    controller.update(requests: [snoozed], activeSession: nil)
    #expect(!controller.isVisible)
    #expect(!controller.isExpanded)
    #expect(controller.panel.frame.size == NSSize(width: 320, height: 60))
}

// Drives the real expanded floating panel with mouse and keyboard events: the optional deny
// reason is typed, bounded to the protocol limit, submitted with Return, and reaches the relay
// only as an envelope the requesting host can open, while AppKit keeps the explicit panel size.
@MainActor
@Test func floatingPanelDenyReasonKeyboardEntryKeepsExplicitSizeAndSealsReason() async throws {
    let userID = "11111111-1111-1111-1111-111111111111"
    let accountKey = try E2EE.generateAccountKey()
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: "host-1")
    let keychain = InMemoryKeychainStore()
    try keychain.saveAccountKey(accountKey, userID: userID)

    let sample = makeSampleRequest()
    var record = Agentaccess_V1_AuthRequestRecord()
    record.id = sample.id
    record.userID = userID
    record.hostID = "host-1"
    record.state = .pending
    record.createdAt = Int64(sample.createdAt.timeIntervalSince1970)
    record.triggerAt = record.createdAt
    record.escalateAt = record.createdAt + 300
    record.expiresAt = record.createdAt + 86400
    record.payload = try E2EE.sealRequestPayload(
        hostKey: hostKey, requestID: sample.id, hostID: "host-1", payload: sample.payload
    )
    let relay = DummyRelayClient()
    relay.signInResponse.userID = userID
    relay.signInResponse.device.id = "dev-1"
    relay.signInResponse.deviceToken = "dev-tok"
    relay.requestRecords = [record]
    let coordinator = makeTestCoordinator(keychain: keychain, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    try #require(coordinator.requests.map(\.id) == [sample.id])

    let visibleFrame = NSRect(x: 0, y: 0, width: 800, height: 600)
    let controller = FloatingPanelController(coordinator: coordinator, visibleFrameProvider: { visibleFrame })
    let panel = controller.panel
    defer { controller.hide() }
    controller.update(requests: coordinator.requests, activeSession: nil)
    controller.expand()
    let expandedFrame = FloatingPanelController.topRightFrame(for: FloatingPanelController.expandedSize, in: visibleFrame)

    func reasonField() -> NSTextField? {
        func find(_ view: NSView) -> NSTextField? {
            if let field = view as? NSTextField, field.isEditable {
                return field
            }
            return view.subviews.lazy.compactMap(find).first
        }
        return find(controller.hostingController.view)
    }
    func settle(sourceLocation: SourceLocation = #_sourceLocation, until condition: () -> Bool) async throws {
        for _ in 0..<100 where !condition() {
            try await Task.sleep(for: .milliseconds(20))
            controller.hostingController.view.layoutSubtreeIfNeeded()
        }
        try #require(condition(), sourceLocation: sourceLocation)
    }
    func press(keyCode: UInt16, characters: String) throws {
        panel.sendEvent(try #require(NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: panel.windowNumber, context: nil, characters: characters,
            charactersIgnoringModifiers: characters, isARepeat: false, keyCode: keyCode
        )))
    }
    // "Deny" is the trailing control of the card's bottom action row, so it is the first control
    // reached when clicking upward from the bottom of the panel in that column.
    func openDenyConfirmation(sourceLocation: SourceLocation = #_sourceLocation) async throws -> NSTextField {
        let x = FloatingPanelController.expandedSize.width - 16 - 16 - 25
        for y in stride(from: CGFloat(8), to: FloatingPanelController.expandedSize.height - 60, by: 8) where reasonField() == nil {
            for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                panel.sendEvent(try #require(NSEvent.mouseEvent(
                    with: type, location: NSPoint(x: x, y: y), modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber,
                    context: nil, eventNumber: 0, clickCount: 1, pressure: 1
                )))
            }
            try await Task.sleep(for: .milliseconds(40))
            controller.hostingController.view.layoutSubtreeIfNeeded()
        }
        let field = try #require(reasonField(), sourceLocation: sourceLocation)
        #expect(field.stringValue.isEmpty, sourceLocation: sourceLocation)
        #expect(panel.makeFirstResponder(field), sourceLocation: sourceLocation)
        return field
    }
    func type(_ text: String, into field: NSTextField) throws {
        let editor = try #require(field.currentEditor() as? NSTextView)
        editor.insertText(text, replacementRange: NSRange(location: NSNotFound, length: 0))
    }

    // Revealing the reason field never changes the explicit AppKit frame.
    var field = try await openDenyConfirmation()
    #expect(controller.hostingController.sizingOptions == [])
    #expect(panel.frame == expandedFrame)

    // Escape collapses the panel, discarding the draft without denying.
    try type("discarded draft", into: field)
    try press(keyCode: 53, characters: "\u{1B}")
    try await settle { !controller.isExpanded && reasonField() == nil }
    #expect(relay.denyCalls.isEmpty)
    controller.expand()

    // Typed text is bounded to the protocol limit, and Return submits the denial.
    field = try await openDenyConfirmation()
    let limit = ProtocolConstants.maxReasonRunes
    try type("  Wrong AWS account; use the prod profile. " + String(repeating: "x", count: limit), into: field)
    try await settle { field.stringValue.unicodeScalars.count == limit }
    #expect(panel.frame == expandedFrame)
    try press(keyCode: 36, characters: "\r")
    try await settle { relay.denyCalls.count == 1 && coordinator.requests.isEmpty }

    let call = try #require(relay.denyCalls.first)
    #expect(call.id == sample.id)
    let opened = try E2EE.openDenyReason(
        hostKey: hostKey, requestID: sample.id, hostID: "host-1", envelope: try #require(call.denyReason)
    )
    let expectedReason = String(("Wrong AWS account; use the prod profile. " + String(repeating: "x", count: limit)).prefix(limit - 2))
    #expect(opened.reason == expectedReason)
    #expect(panel.frame == expandedFrame)
}

@MainActor
@Test(arguments: [false, true])
func floatingPanelKeepsDraggedPositionUntilDisplayedRequestChanges(startExpanded: Bool) throws {
    let visibleFrame = NSRect(x: 0, y: 0, width: 800, height: 600)
    let controller = FloatingPanelController(coordinator: makeTestCoordinator(), visibleFrameProvider: { visibleFrame })
    let panel = controller.panel
    defer { controller.hide() }

    let first = makeSampleRequest()
    let inProgress = makeSampleRequest(state: .inProgress)
    let queued = makeSampleRequest(id: "req-2")
    controller.update(requests: [first], activeSession: nil)
    if startExpanded { controller.expand() }
    let initialFrame = panel.frame

    func sendMouse(_ type: NSEvent.EventType, at point: NSPoint) throws {
        let event = try #require(NSEvent.mouseEvent(
            with: type, location: point, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: panel.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1
        ))
        panel.sendEvent(event)
    }

    controller.hostingController.view.layoutSubtreeIfNeeded()
    let grab = NSPoint(x: 240, y: initialFrame.height - 20)
    let dy: CGFloat = startExpanded ? -40 : -300
    try sendMouse(.leftMouseDown, at: grab)
    try sendMouse(.leftMouseDragged, at: NSPoint(x: grab.x - 180, y: grab.y + dy))
    try sendMouse(.leftMouseUp, at: grab)
    #expect(controller.isExpanded == startExpanded)
    #expect(panel.frame == initialFrame.offsetBy(dx: -180, dy: dy))
    let draggedFrame = panel.frame

    let queuedRequests = startExpanded ? [queued, first] : [first, queued]
    for requests in [[first], queuedRequests, [inProgress, queued]] {
        controller.update(requests: requests, activeSession: nil)
        #expect(panel.frame == draggedFrame)
    }

    if !startExpanded {
        // A separate click on the same surface still opens the panel.
        try sendMouse(.leftMouseDown, at: grab)
        try sendMouse(.leftMouseUp, at: grab)
        #expect(controller.isExpanded)
    }
    #expect(panel.frame.minX == draggedFrame.minX)
    #expect(panel.frame.maxY == (startExpanded ? draggedFrame.maxY : 480))
    #expect(controller.viewModel.scopedRequestID == first.id)
    controller.collapse()
    let collapsedFrame = NSRect(x: draggedFrame.minX, y: draggedFrame.maxY - 60, width: 320, height: 60)
    #expect(panel.frame == collapsedFrame)

    if startExpanded {
        let activeSession = ActiveLiveSession(request: inProgress, attempt: 1)
        controller.update(requests: [queued], activeSession: activeSession)
        #expect(panel.frame == collapsedFrame)
        controller.expand()
        #expect(panel.frame.maxY == draggedFrame.maxY)
    }

    // The queued request takes over while this same window is still visible.
    controller.update(requests: [queued], activeSession: nil)
    #expect(controller.isVisible)
    #expect(!controller.isExpanded)
    #expect(panel.frame == NSRect(x: 464, y: 524, width: 320, height: 60))
}

@MainActor
@Test func macPresenceMonitorTransitionsLeaseRenewalAndShownAck() async throws {
    let workspaceCenter = NotificationCenter()
    let distributedCenter = NotificationCenter()
    let appCenter = NotificationCenter()
    let recorder = PresenceRecorder()

    var pendingIDs: [String] = []

    let monitor = MacPresenceMonitor(
        isSignedIn: { true },
        pendingRequestIDs: { pendingIDs },
        sendPresence: { status, shownIDs in
            recorder.record(status: status, shownRequestIDs: shownIDs)
        },
        workspaceCenter: workspaceCenter,
        distributedCenter: distributedCenter,
        appCenter: appCenter,
        leaseRenewalInterval: .milliseconds(40),
        ackCoalesceDelay: .zero
    )

    monitor.startMonitoring()
    defer { monitor.stopMonitoring() }

    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .onlineUnlocked)
    #expect(recorder.calls.first == PresenceRecorder.Call(status: .onlineUnlocked, shownRequestIDs: []))

    // Display unlocked pending requests -> acks shownRequestIDs.
    pendingIDs = ["req-1", "req-2"]
    monitor.markRequestsDisplayed(["req-1", "req-2"])
    await monitor.flushPendingAcknowledgments()
    #expect(monitor.acknowledgedRequestIDs == ["req-1", "req-2"])
    #expect(recorder.calls.contains(PresenceRecorder.Call(status: .onlineUnlocked, shownRequestIDs: ["req-1", "req-2"])))

    // Lease renewal fires periodically while pending requests exist.
    let countBeforeLease = recorder.calls.count
    try await Task.sleep(for: .milliseconds(110))
    #expect(recorder.calls.count > countBeforeLease)

    // onlineUnlocked -> locked
    distributedCenter.post(name: MacPresenceMonitor.screenIsLockedNotification, object: nil)
    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .locked)
    #expect(recorder.calls.last == PresenceRecorder.Call(status: .locked, shownRequestIDs: []))

    // locked -> sleeping
    workspaceCenter.post(name: NSWorkspace.screensDidSleepNotification, object: nil)
    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .sleeping)
    #expect(recorder.calls.last == PresenceRecorder.Call(status: .sleeping, shownRequestIDs: []))

    // sleeping -> wake while still locked remains locked
    workspaceCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .locked)

    // locked -> onlineUnlocked
    distributedCenter.post(name: MacPresenceMonitor.screenIsUnlockedNotification, object: nil)
    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .onlineUnlocked)

    // -> offline on app termination
    appCenter.post(name: NSApplication.willTerminateNotification, object: nil)
    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .offline)
    #expect(recorder.calls.last == PresenceRecorder.Call(status: .offline, shownRequestIDs: []))
}

@MainActor
@Test func macPresenceMonitorScheduledAckCompletesWithoutSelfCancellation() async throws {
    let recorder = PresenceRecorder()

    let monitor = MacPresenceMonitor(
        isSignedIn: { true },
        pendingRequestIDs: { ["req-1", "req-2"] },
        sendPresence: { status, shownIDs in
            do {
                try Task.checkCancellation()
                try await Task.sleep(for: .milliseconds(10))
                try Task.checkCancellation()
                recorder.record(status: status, shownRequestIDs: shownIDs)
            } catch is CancellationError {
                recorder.markCancelled()
                throw CancellationError()
            }
        },
        workspaceCenter: NotificationCenter(),
        distributedCenter: NotificationCenter(),
        appCenter: NotificationCenter(),
        leaseRenewalInterval: .seconds(60),
        ackCoalesceDelay: .milliseconds(25)
    )

    monitor.markRequestsDisplayed(["req-1"])
    monitor.markRequestsDisplayed(["req-2"])

    // Wait for coalesced scheduledAckTask to fire naturally without manual flush.
    for _ in 0..<25 {
        if monitor.acknowledgedRequestIDs == ["req-1", "req-2"] {
            break
        }
        try await Task.sleep(for: .milliseconds(15))
    }

    #expect(!recorder.observedCancellation)
    #expect(monitor.acknowledgedRequestIDs == ["req-1", "req-2"])
    #expect(recorder.calls.contains(PresenceRecorder.Call(status: .onlineUnlocked, shownRequestIDs: ["req-1", "req-2"])))
}

@MainActor
@Test func macPresenceMonitorReportOfflineForTerminationIsBounded() async throws {
    let fastRecorder = PresenceRecorder()
    let fastMonitor = MacPresenceMonitor(
        isSignedIn: { true },
        pendingRequestIDs: { [] },
        sendPresence: { status, shownIDs in
            fastRecorder.record(status: status, shownRequestIDs: shownIDs)
        },
        workspaceCenter: NotificationCenter(),
        distributedCenter: NotificationCenter(),
        appCenter: NotificationCenter()
    )

    await fastMonitor.reportOfflineForTermination(timeout: .seconds(2))
    #expect(fastMonitor.currentStatus == .offline)
    #expect(fastRecorder.calls.last == PresenceRecorder.Call(status: .offline, shownRequestIDs: []))

    // Hanging network call must return promptly after bounded timeout.
    let hangingMonitor = MacPresenceMonitor(
        isSignedIn: { true },
        pendingRequestIDs: { [] },
        sendPresence: { _, _ in
            try await Task.sleep(for: .seconds(10))
        },
        workspaceCenter: NotificationCenter(),
        distributedCenter: NotificationCenter(),
        appCenter: NotificationCenter()
    )

    let start = ContinuousClock.now
    await hangingMonitor.reportOfflineForTermination(timeout: .milliseconds(60))
    let elapsed = start.duration(to: .now)
    #expect(hangingMonitor.currentStatus == .offline)
    #expect(elapsed < .seconds(1))
}

private final class LoopbackTestRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var _openedURLs: [URL] = []
    private var _forwardedRequests: [Agentaccess_V1_LoopbackHTTPRequest] = []

    func recordOpenedURL(_ url: URL) {
        lock.withLock { _openedURLs.append(url) }
    }

    func recordForwardedRequest(_ request: Agentaccess_V1_LoopbackHTTPRequest) {
        lock.withLock { _forwardedRequests.append(request) }
    }

    var openedURLs: [URL] {
        lock.withLock { _openedURLs }
    }

    var forwardedRequests: [Agentaccess_V1_LoopbackHTTPRequest] {
        lock.withLock { _forwardedRequests }
    }
}

@Suite(.serialized)
struct MacLoopbackHandlerTests {
@Test func macAppLoopbackHandlerSkipsReplayForLocalMacHostAndForwardsRemoteHost() async throws {
    let recorder = LoopbackTestRecorder()

    let handler = MacAppLoopbackHandler(openURL: { url in
        recorder.recordOpenedURL(url)
        return true
    })

    // 1. Same-machine Mac host: must NOT start listener or call forwardRequest.
    let localAuthURL = URL(string: "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcallback")!
    let localSessionID = UUID()
    let localContext = LoopbackForwardContext(
        requestID: "req-local",
        attempt: 1,
        sessionInstanceID: localSessionID,
        hostID: "host-local",
        isLocalMacHost: true
    ) { req in
        recorder.recordForwardedRequest(req)
        return Agentaccess_V1_LoopbackHTTPResponse()
    }

    try await handler.openCapturedURL(localAuthURL, context: localContext)
    #expect(recorder.openedURLs == [localAuthURL])
    #expect(recorder.forwardedRequests.isEmpty)
    #expect(await handler.activeForwarderCount == 0)
    #expect(await !handler.hasActiveForwarder(for: localSessionID))

    // 2. Remote host: starts shared LoopbackForwarder, filters /favicon.ico, rejects stray paths, forwards /oauth/callback.
    let port = try findFreeLoopbackPort()
    let callbackURI = "http://127.0.0.1:\(port)/oauth/callback"
    var remoteComps = URLComponents(string: "https://auth.example.com/authorize")!
    remoteComps.queryItems = [URLQueryItem(name: "redirect_uri", value: callbackURI)]
    let remoteAuthURL = remoteComps.url!

    let remoteSession1ID = UUID()
    let remoteContext = LoopbackForwardContext(
        requestID: "req-remote",
        attempt: 2,
        sessionInstanceID: remoteSession1ID,
        hostID: "host-remote",
        isLocalMacHost: false
    ) { req in
        recorder.recordForwardedRequest(req)
        var resp = Agentaccess_V1_LoopbackHTTPResponse()
        resp.correlationID = req.correlationID
        resp.statusCode = 200
        var header = Agentaccess_V1_HTTPHeader()
        header.name = "Content-Type"
        header.value = "text/plain"
        resp.headers = [header]
        resp.body = Data("Login complete".utf8)
        return resp
    }

    try await handler.openCapturedURL(remoteAuthURL, context: remoteContext)
    #expect(recorder.openedURLs == [localAuthURL, remoteAuthURL])
    #expect(await handler.activeForwarderCount == 1)
    #expect(await handler.hasActiveForwarder(for: remoteSession1ID))

    let session = URLSession(configuration: .ephemeral)
    defer { session.invalidateAndCancel() }

    // /favicon.ico must be answered locally (204) without forwarding.
    let (_, faviconResponse) = try await session.data(from: URL(string: "http://127.0.0.1:\(port)/favicon.ico")!)
    let faviconHTTP = try #require(faviconResponse as? HTTPURLResponse)
    #expect(faviconHTTP.statusCode == 204)
    #expect(recorder.forwardedRequests.isEmpty)

    // Stray path must be answered locally (404) without forwarding.
    let (_, strayResponse) = try await session.data(from: URL(string: "http://127.0.0.1:\(port)/stray")!)
    let strayHTTP = try #require(strayResponse as? HTTPURLResponse)
    #expect(strayHTTP.statusCode == 404)
    #expect(recorder.forwardedRequests.isEmpty)

    // Matching callback path must be forwarded and return the remote host response.
    let (callbackData, callbackResponse) = try await session.data(
        from: URL(string: "http://127.0.0.1:\(port)/oauth/callback?code=abc123&state=xyz")!
    )
    let callbackHTTP = try #require(callbackResponse as? HTTPURLResponse)
    #expect(callbackHTTP.statusCode == 200)
    #expect(String(decoding: callbackData, as: UTF8.self) == "Login complete")

    let captured = recorder.forwardedRequests
    #expect(captured.count == 1)
    #expect(captured[0].port == UInt32(port))
    #expect(captured[0].method == "GET")
    #expect(captured[0].pathAndQuery == "/oauth/callback?code=abc123&state=xyz")
    #expect(captured[0].hostHeader == "127.0.0.1:\(port)")

    // 3. Starting a new forwarder cancels the previous forwarder; cancelActiveListeners() / clearBrowserSession() cleans up.
    let port2 = try findFreeLoopbackPort()
    var remoteComps2 = URLComponents(string: "https://auth.example.com/authorize")!
    remoteComps2.queryItems = [URLQueryItem(name: "redirect_uri", value: "http://127.0.0.1:\(port2)/cb")]
    let remoteAuthURL2 = remoteComps2.url!
    let remoteSession2ID = UUID()
    let remoteContext2 = LoopbackForwardContext(
        requestID: "req-remote-2",
        attempt: 1,
        sessionInstanceID: remoteSession2ID,
        hostID: "host-remote",
        isLocalMacHost: false
    ) { _ in
        Agentaccess_V1_LoopbackHTTPResponse()
    }

    try await handler.openCapturedURL(remoteAuthURL2, context: remoteContext2)
    #expect(await handler.activeForwarderCount == 1)
    #expect(await !handler.hasActiveForwarder(for: remoteSession1ID))
    #expect(await handler.hasActiveForwarder(for: remoteSession2ID))

    await handler.cancelActiveListeners()
    #expect(await handler.activeForwarderCount == 0)
    #expect(await !handler.hasActiveForwarder(for: remoteSession2ID))

    // Re-open and verify clearBrowserSession() also cancels active listeners.
    try await handler.openCapturedURL(remoteAuthURL2, context: remoteContext2)
    #expect(await handler.activeForwarderCount == 1)
    try await handler.clearBrowserSession()
    #expect(await handler.activeForwarderCount == 0)
}

@Test func macAppLoopbackHandlerSurfacesBindErrorBeforeOpeningURL() async throws {
    let port = try findFreeLoopbackPort()

    // Occupy IPv4 127.0.0.1:port so localhost dual-bind (127.0.0.1 + ::1) collides on IPv4.
    let params = NWParameters.tcp
    params.allowLocalEndpointReuse = true
    params.requiredLocalEndpoint = NWEndpoint.hostPort(
        host: .ipv4(.loopback),
        port: NWEndpoint.Port(rawValue: port)!
    )
    let blocker = try NWListener(using: params)
    let queue = DispatchQueue(label: "dev.agentaccess.test-loopback-blocker")
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        final class Gate: @unchecked Sendable {
            private let lock = NSLock()
            private var done = false
            func claim() -> Bool { lock.withLock { defer { done = true }; return !done } }
        }
        let gate = Gate()
        blocker.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if gate.claim() { continuation.resume() }
            case .failed(let err):
                if gate.claim() { continuation.resume(throwing: err) }
            case .cancelled:
                if gate.claim() { continuation.resume(throwing: CancellationError()) }
            default:
                break
            }
        }
        blocker.newConnectionHandler = { conn in conn.cancel() }
        blocker.start(queue: queue)
    }
    defer { blocker.cancel() }

    let recorder = LoopbackTestRecorder()
    let handler = MacAppLoopbackHandler(openURL: { url in
        recorder.recordOpenedURL(url)
        return true
    })

    var comps = URLComponents(string: "https://auth.example.com/authorize")!
    comps.queryItems = [URLQueryItem(name: "redirect_uri", value: "http://localhost:\(port)/callback")]
    let authURL = comps.url!

    let context = LoopbackForwardContext(
        requestID: "req-collision",
        attempt: 1,
        sessionInstanceID: UUID(),
        hostID: "host-remote",
        isLocalMacHost: false
    ) { _ in
        Agentaccess_V1_LoopbackHTTPResponse()
    }

    await #expect(throws: LoopbackForwarderError.self) {
        try await handler.openCapturedURL(authURL, context: context)
    }
    #expect(recorder.openedURLs.isEmpty)
    #expect(await handler.activeForwarderCount == 0)
}
}

@MainActor
@Test func macAppConfiguredRelayURLAndAuthCoordinatorDefaults() {
    let suiteName = "dev.agentaccess.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defaults.removePersistentDomain(forName: suiteName)
    defer { defaults.removePersistentDomain(forName: suiteName) }

    // Default when no override is configured.
    #expect(
        MacAppDelegate.configuredRelayURL(environment: [:], userDefaults: defaults)
            == AgentAccessConstants.defaultRelayURL
    )

    // Invalid / non-loopback HTTP overrides are rejected.
    defaults.set("http://insecure.example.com", forKey: "agentAccessRelayURL")
    #expect(
        MacAppDelegate.configuredRelayURL(
            environment: ["AGENT_ACCESS_RELAY_URL": "http://remote.example.com"],
            userDefaults: defaults
        ) == AgentAccessConstants.defaultRelayURL
    )

    #if DEBUG
    // Valid loopback HTTP override works in DEBUG builds.
    #expect(
        MacAppDelegate.configuredRelayURL(
            environment: ["AGENT_ACCESS_RELAY_URL": "http://127.0.0.1:8080/"],
            userDefaults: defaults
        ) == URL(string: "http://127.0.0.1:8080")!
    )
    #endif

    // Auth coordinator wraps shared AppleAuthorizationService cleanly.
    let authCoordinator = AppleAuthCoordinator()
    #expect(!authCoordinator.isAuthenticating)
    #expect(authCoordinator.lastAuthError == nil)
}

@MainActor
@Test func menuBarBadgeFormattingAndStatusItemUpdate() {
    #expect(MenuBarController.badgeTitle(forPendingCount: 0) == "")
    #expect(MenuBarController.badgeTitle(forPendingCount: -1) == "")
    #expect(MenuBarController.badgeTitle(forPendingCount: 1) == "1")
    #expect(MenuBarController.badgeTitle(forPendingCount: 12) == "12")

    #expect(MenuBarController.symbolName(forPendingCount: 0) == "lock.shield")
    #expect(MenuBarController.symbolName(forPendingCount: 2) == "lock.shield.fill")

    #expect(MenuBarController.badgeAccessibilityLabel(forPendingCount: 0) == "Agent Access")
    #expect(MenuBarController.badgeAccessibilityLabel(forPendingCount: 1) == "Agent Access, 1 pending request")
    #expect(MenuBarController.badgeAccessibilityLabel(forPendingCount: 4) == "Agent Access, 4 pending requests")

    let coordinator = makeTestCoordinator()
    let launchManager = LaunchAtLoginManager(controller: MockLaunchAtLoginController())
    let authCoordinator = AppleAuthCoordinator()
    let menuBar = MenuBarController(
        coordinator: coordinator,
        launchAtLoginManager: launchManager,
        authCoordinator: authCoordinator,
        onOpenMainWindow: { _ in },
        onQuit: {}
    )

    #expect(menuBar.currentBadgeCount == 0)
    #expect(menuBar.statusItem.button?.title == "")

    menuBar.updateBadge(pendingCount: 3)
    #expect(menuBar.currentBadgeCount == 3)
    #expect(menuBar.statusItem.button?.title == "3")

    menuBar.updateBadge(pendingCount: 0)
    #expect(menuBar.currentBadgeCount == 0)
    #expect(menuBar.statusItem.button?.title == "")
}

@MainActor
@Test func launchAtLoginManagerTogglesSMAppServiceWrapper() {
    let mockController = MockLaunchAtLoginController()
    let manager = LaunchAtLoginManager(controller: mockController)

    #expect(!manager.isEnabled)
    #expect(!manager.requiresApproval)

    manager.setEnabled(true)
    #expect(mockController.registerCalls == 1)
    #expect(manager.isEnabled)
    #expect(manager.lastError == nil)

    manager.setEnabled(false)
    #expect(mockController.unregisterCalls == 1)
    #expect(!manager.isEnabled)
    #expect(manager.lastError == nil)

    mockController.setStatus(.requiresApproval)
    manager.refresh()
    #expect(!manager.isEnabled)
    #expect(manager.requiresApproval)
}

@MainActor
@Test func macPresenceMonitorRenewsIdleUnlockedLeaseAndStopsWhenLocked() async throws {
    let distributedCenter = NotificationCenter()
    let recorder = PresenceRecorder()
    var signedIn = false

    let monitor = MacPresenceMonitor(
        isSignedIn: { signedIn },
        pendingRequestIDs: { [] }, // Zero pending requests!
        sendPresence: { status, shownIDs in
            recorder.record(status: status, shownRequestIDs: shownIDs)
        },
        workspaceCenter: NotificationCenter(),
        distributedCenter: distributedCenter,
        appCenter: NotificationCenter(),
        leaseRenewalInterval: .milliseconds(35),
        ackCoalesceDelay: .zero
    )

    // Starts monitoring BEFORE sign-in restore completes (mirrors app launch).
    monitor.startMonitoring()
    defer { monitor.stopMonitoring() }
    try await Task.sleep(for: .milliseconds(50))
    #expect(recorder.calls.isEmpty)

    // Sign-in completes -> reportCurrentStatusIfSignedIn sends initial unlocked lease immediately.
    signedIn = true
    await monitor.reportCurrentStatusIfSignedIn()
    #expect(recorder.calls.count == 1)
    #expect(recorder.calls[0] == PresenceRecorder.Call(status: .onlineUnlocked, shownRequestIDs: []))

    // Periodic lease renewal MUST keep firing even with 0 pending requests while unlocked.
    try await Task.sleep(for: .milliseconds(100))
    let countWhileUnlocked = recorder.calls.count
    #expect(countWhileUnlocked >= 3)
    #expect(recorder.calls.allSatisfy { $0.status == .onlineUnlocked })

    // Locking the screen reports .locked once and stops periodic lease renewal.
    distributedCenter.post(name: MacPresenceMonitor.screenIsLockedNotification, object: nil)
    try await Task.sleep(for: .milliseconds(30))
    #expect(monitor.currentStatus == .locked)
    let countAfterLock = recorder.calls.count
    #expect(recorder.calls.last == PresenceRecorder.Call(status: .locked, shownRequestIDs: []))

    try await Task.sleep(for: .milliseconds(100))
    #expect(recorder.calls.count == countAfterLock)
}
