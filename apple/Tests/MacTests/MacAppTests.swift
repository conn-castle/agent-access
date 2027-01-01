import AgentAccessE2EE
import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Foundation
import Network
import ServiceManagement
import SwiftUI
import Testing
import UserNotifications
@testable import AgentAccessMac

private final class DummyRelayClient: RelayClientProtocol, @unchecked Sendable {
    let baseURL = URL(string: "https://agent-access.dev")!
    func updateBaseURL(_ url: URL) throws {}
    func setDeviceToken(_ token: String?) {}
    var signInResponse = Agentaccess_V1_AppleAuthResponse()
    var listResponse = Agentaccess_V1_ListRequestsResponse()
    var apnsError: Error?
    private let lock = NSLock()
    private var recordedDenyCalls: [(id: String, denyReason: Agentaccess_V1_SealedEnvelope?)] = []
    private var recordedAPNsCalls: [(deviceID: String, token: String)] = []
    var denyCalls: [(id: String, denyReason: Agentaccess_V1_SealedEnvelope?)] {
        lock.withLock { recordedDenyCalls }
    }
    var apnsTokenCalls: [(deviceID: String, token: String)] {
        lock.withLock { recordedAPNsCalls }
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
    func updateAPNsToken(deviceID: String, apnsToken: String) async throws {
        lock.withLock { recordedAPNsCalls.append((deviceID, apnsToken)) }
        if let apnsError { throw apnsError }
    }
    func listDevices() async throws -> Agentaccess_V1_ListDevicesResponse {
        Agentaccess_V1_ListDevicesResponse()
    }
    func revokeDeviceOrHost(id: String) async throws {}
    func getPairingSession(lookupID: String) async throws -> Agentaccess_V1_PairingSessionView {
        Agentaccess_V1_PairingSessionView()
    }
    func approvePairing(lookupID: String, request: Agentaccess_V1_PairingApproveRequest) async throws -> Agentaccess_V1_PairingApproveResponse {
        Agentaccess_V1_PairingApproveResponse()
    }
    func listRequests() async throws -> Agentaccess_V1_ListRequestsResponse {
        listResponse
    }
    func getRequest(id: String) async throws -> Agentaccess_V1_AuthRequestRecord {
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
        lock.withLock { recordedDenyCalls.append((id, denyReason)) }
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

    let editorWindow = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 240, height: 36),
                                styleMask: .titled, backing: .buffered, defer: false)
    let field = NSTextField(string: "Fixture draft")
    editorWindow.contentView = field
    editorWindow.makeKeyAndOrderFront(nil)
    defer { editorWindow.orderOut(nil) }
    try #require(editorWindow.makeFirstResponder(field))
    let editor = try #require(field.currentEditor())
    let frontmost = try #require(NSWorkspace.shared.frontmostApplication?.processIdentifier)
    controller.update(requests: [sensitiveRequest, snoozed], activeSession: nil)
    #expect(NSWorkspace.shared.frontmostApplication?.processIdentifier == frontmost)
    #expect(editorWindow.firstResponder === editor)
    #expect(!controller.panel.isKeyWindow)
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

@MainActor
private func makePendingRequestCoordinator(
    sample: DecryptedRequest, relay: DummyRelayClient
) throws -> (AppCoordinator, Data) {
    let userID = "11111111-1111-1111-1111-111111111111"
    let accountKey = try E2EE.generateAccountKey()
    let hostKey = try E2EE.deriveHostKey(accountKey: accountKey, hostID: sample.hostID)
    let keychain = InMemoryKeychainStore()
    try keychain.saveAccountKey(accountKey, userID: userID)

    var record = Agentaccess_V1_AuthRequestRecord()
    record.id = sample.id
    record.userID = userID
    record.hostID = sample.hostID
    record.state = .pending
    record.createdAt = Int64(sample.createdAt.timeIntervalSince1970)
    record.triggerAt = record.createdAt
    record.escalateAt = record.createdAt + 300
    record.expiresAt = record.createdAt + 86400
    record.payload = try E2EE.sealRequestPayload(
        hostKey: hostKey, requestID: sample.id, hostID: sample.hostID, payload: sample.payload
    )
    relay.signInResponse.userID = userID
    relay.signInResponse.device.id = "dev-1"
    relay.signInResponse.deviceToken = "dev-tok"
    relay.listResponse.requests = [record]
    return (makeTestCoordinator(keychain: keychain, relay: relay), hostKey)
}

@MainActor
@Test func floatingPanelDenyReasonKeyboardEntryKeepsExplicitSizeAndSealsReason() async throws {
    let sample = makeSampleRequest()
    let relay = DummyRelayClient()
    let (coordinator, hostKey) = try makePendingRequestCoordinator(sample: sample, relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    try #require(coordinator.requests.map(\.id) == [sample.id])

    let visibleFrame = NSRect(x: 0, y: 0, width: 800, height: 600)
    let controller = FloatingPanelController(coordinator: coordinator, visibleFrameProvider: { visibleFrame })
    let panel = controller.panel
    defer { controller.hide() }
    controller.update(requests: coordinator.requests, activeSession: nil)
    controller.expand()
    let expandedFrame = FloatingPanelController.topRightFrame(for: FloatingPanelController.expandedSize, in: visibleFrame)

    let content = controller.hostingController.view
    func reasonField(in view: NSView) -> NSTextField? {
        if let field = view as? NSTextField, field.isEditable { return field }
        return view.subviews.lazy.compactMap(reasonField).first
    }
    func settle(sourceLocation: SourceLocation = #_sourceLocation, until condition: () -> Bool) async throws {
        for _ in 0..<100 where !condition() {
            try await Task.sleep(for: .milliseconds(20))
            content.layoutSubtreeIfNeeded()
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
    // Deny sits on the leading side of the action row. Scan vertically for the row
    // because the preceding request text can wrap differently across macOS versions.
    func openDenyConfirmation(sourceLocation: SourceLocation = #_sourceLocation) async throws -> NSTextField {
        let denyX: CGFloat = 50
        for y in stride(from: CGFloat(8), to: panel.frame.height - 60, by: 8) where reasonField(in: content) == nil {
            for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                panel.sendEvent(try #require(NSEvent.mouseEvent(
                    with: type, location: NSPoint(x: denyX, y: y), modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber,
                    context: nil, eventNumber: 0, clickCount: 1, pressure: 1
                )))
            }
            try await Task.sleep(for: .milliseconds(40))
            content.layoutSubtreeIfNeeded()
        }
        let field = try #require(reasonField(in: content), sourceLocation: sourceLocation)
        #expect(field.stringValue.isEmpty, sourceLocation: sourceLocation)
        #expect(panel.makeFirstResponder(field), sourceLocation: sourceLocation)
        return field
    }
    func type(_ text: String, into field: NSTextField) throws {
        let editor = try #require(field.currentEditor() as? NSTextView)
        editor.insertText(text, replacementRange: NSRange(location: NSNotFound, length: 0))
    }

    var field = try await openDenyConfirmation()
    #expect(controller.hostingController.sizingOptions == [])
    #expect(panel.frame == expandedFrame)

    // Escape collapses the panel, discarding the draft without denying.
    try type("discarded draft", into: field)
    try press(keyCode: 53, characters: "\u{1B}")
    try await settle { !controller.isExpanded && reasonField(in: content) == nil }
    #expect(relay.denyCalls.isEmpty)
    controller.expand()

    field = try await openDenyConfirmation()
    let limit = ProtocolConstants.maxReasonRunes
    let draft = "  Wrong AWS account. " + String(repeating: "x", count: limit)
    try type(draft, into: field)
    try await settle { field.stringValue.unicodeScalars.count == limit }
    #expect(panel.frame == expandedFrame)
    try press(keyCode: 36, characters: "\r")
    try await settle { relay.denyCalls.count == 1 && coordinator.requests.isEmpty }

    let call = try #require(relay.denyCalls.first)
    #expect(call.id == sample.id)
    let opened = try E2EE.openDenyReason(
        hostKey: hostKey, requestID: sample.id, hostID: sample.hostID, envelope: try #require(call.denyReason)
    )
    #expect(opened.reason == draft.prefix(limit).trimmingCharacters(in: .whitespaces))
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

private final class MockMacPresenceSocket: MacPresenceSocket, @unchecked Sendable {
    private let lock = NSLock()
    private var presenceCalls: [(status: Agentaccess_V1_MacPresenceStatus, shown: [String])] = []
    private var pingCount = 0
    private var closed = false
    private var inboundQueue: [Result<MacSocketInboundEvent, Error>] = []
    private var continuations: [CheckedContinuation<MacSocketInboundEvent, Error>] = []
    var presenceDelay: Duration = .zero

    var recordedPresence: [(status: Agentaccess_V1_MacPresenceStatus, shown: [String])] {
        lock.withLock { presenceCalls }
    }
    var recordedPings: Int { lock.withLock { pingCount } }
    var isClosed: Bool { lock.withLock { closed } }

    func pushEvent(_ event: MacSocketInboundEvent) {
        let cont: CheckedContinuation<MacSocketInboundEvent, Error>? = lock.withLock {
            if !continuations.isEmpty {
                return continuations.removeFirst()
            }
            inboundQueue.append(.success(event))
            return nil
        }
        cont?.resume(returning: event)
    }

    func sendPresence(status: Agentaccess_V1_MacPresenceStatus, shownRequestIDs: [String]) async throws {
        if presenceDelay > .zero {
            try await Task.sleep(for: presenceDelay)
        }
        lock.withLock {
            presenceCalls.append((status, shownRequestIDs))
        }
    }

    func ping(timeout: Duration) async throws -> Int {
        lock.withLock { pingCount += 1 }
        return 1
    }

    func receive() async throws -> MacSocketInboundEvent {
        let immediate: Result<MacSocketInboundEvent, Error>? = lock.withLock {
            if !inboundQueue.isEmpty {
                return inboundQueue.removeFirst()
            }
            if closed {
                return .failure(CancellationError())
            }
            return nil
        }
        if let immediate {
            return try immediate.get()
        }
        return try await withCheckedThrowingContinuation { cont in
            let next: Result<MacSocketInboundEvent, Error>? = lock.withLock {
                if !inboundQueue.isEmpty {
                    return inboundQueue.removeFirst()
                }
                if closed {
                    return .failure(CancellationError())
                }
                continuations.append(cont)
                return nil
            }
            if let next {
                cont.resume(with: next)
            }
        }
    }

    func close(reason: String?) {
        let pending: [CheckedContinuation<MacSocketInboundEvent, Error>] = lock.withLock {
            closed = true
            let current = continuations
            continuations.removeAll()
            return current
        }
        for cont in pending {
            cont.resume(throwing: CancellationError())
        }
    }
}

@MainActor
@Test func macPresenceMonitorParkedWSTransitionsPokesPingAndTermination() async throws {
    let workspaceCenter = NotificationCenter()
    let distributedCenter = NotificationCenter()
    let appCenter = NotificationCenter()

    let socket = MockMacPresenceSocket()
    var reconcileCount = 0

    let monitor = MacPresenceMonitor(
        isSignedIn: { true },
        connectSocket: { socket },
        onReconcileRequests: { reconcileCount += 1 },
        workspaceCenter: workspaceCenter,
        distributedCenter: distributedCenter,
        appCenter: appCenter,
        keepaliveInterval: .milliseconds(50),
        pingTimeout: .seconds(1),
        proactiveReconnectInterval: .seconds(600),
        proactiveReconnectJitter: .zero,
        ackCoalesceDelay: .zero
    )

    monitor.startMonitoring()
    defer { monitor.stopMonitoring() }

    for _ in 0..<30 where !monitor.isSocketConnected || reconcileCount == 0 {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(monitor.isSocketConnected)
    #expect(monitor.currentStatus == .onlineUnlocked)
    #expect(socket.recordedPresence.first?.status == .onlineUnlocked)
    #expect(reconcileCount >= 1)

    // RequestsChanged empty poke triggers immediate reconcile.
    let beforePoke = reconcileCount
    socket.pushEvent(.requestsChanged)
    for _ in 0..<30 where reconcileCount <= beforePoke {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(reconcileCount > beforePoke)

    // Display unlocked pending requests -> acks shownRequestIDs over parked WS.
    let expectedShown = ["req_00000000000000000000000000000001", "req_00000000000000000000000000000002"]
    monitor.markRequestsDisplayed(expectedShown)
    await monitor.flushPendingAcknowledgments()
    #expect(monitor.acknowledgedRequestIDs == Set(expectedShown))
    let recordedExpectedAck = socket.recordedPresence.contains { entry in
        entry.status == .onlineUnlocked && entry.shown == expectedShown
    }
    #expect(recordedExpectedAck)

    // Keepalive ping + reconcile tick fires periodically.
    for _ in 0..<30 where socket.recordedPings == 0 {
        try await Task.sleep(for: .milliseconds(15))
    }
    #expect(socket.recordedPings >= 1)

    // onlineUnlocked -> locked
    distributedCenter.post(name: MacPresenceMonitor.screenIsLockedNotification, object: nil)
    for _ in 0..<30 where socket.recordedPresence.last?.status != .locked {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(monitor.currentStatus == .locked)

    // locked -> sleeping
    workspaceCenter.post(name: NSWorkspace.screensDidSleepNotification, object: nil)
    for _ in 0..<30 where socket.recordedPresence.last?.status != .sleeping {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(monitor.currentStatus == .sleeping)

    // sleeping -> wake while still locked remains locked
    workspaceCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
    try await Task.sleep(for: .milliseconds(25))
    #expect(monitor.currentStatus == .locked)

    // locked -> onlineUnlocked
    distributedCenter.post(name: MacPresenceMonitor.screenIsUnlockedNotification, object: nil)
    for _ in 0..<30 where socket.recordedPresence.last?.status != .onlineUnlocked {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(monitor.currentStatus == .onlineUnlocked)

    // App termination disconnects parked WS cleanly (no legacy .offline presence call).
    appCenter.post(name: NSApplication.willTerminateNotification, object: nil)
    for _ in 0..<30 where !socket.isClosed {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(socket.isClosed)
    #expect(!monitor.isSocketConnected)
}

@MainActor
@Test func macPresenceMonitorScheduledAckCoalescesAndProactiveReconnectCyclesSocket() async throws {
    let socket1 = MockMacPresenceSocket()
    let socket2 = MockMacPresenceSocket()
    socket1.presenceDelay = .milliseconds(10)
    var connectCount = 0

    let monitor = MacPresenceMonitor(
        isSignedIn: { true },
        connectSocket: {
            connectCount += 1
            return connectCount == 1 ? socket1 : socket2
        },
        onReconcileRequests: {},
        workspaceCenter: NotificationCenter(),
        distributedCenter: NotificationCenter(),
        appCenter: NotificationCenter(),
        keepaliveInterval: .seconds(60),
        pingTimeout: .seconds(5),
        proactiveReconnectInterval: .milliseconds(120),
        proactiveReconnectJitter: .zero,
        ackCoalesceDelay: .milliseconds(20)
    )

    monitor.startMonitoring()
    defer { monitor.stopMonitoring() }

    for _ in 0..<30 where !monitor.isSocketConnected {
        try await Task.sleep(for: .milliseconds(10))
    }

    let r1 = "req_00000000000000000000000000000011"
    let r2 = "req_00000000000000000000000000000012"
    monitor.markRequestsDisplayed([r1])
    monitor.markRequestsDisplayed([r2])

    for _ in 0..<40 where monitor.acknowledgedRequestIDs != [r1, r2] {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(monitor.acknowledgedRequestIDs == [r1, r2])

    // Proactive reconnect timer cycles socket1 -> socket2 cleanly.
    for _ in 0..<50 where connectCount < 2 {
        try await Task.sleep(for: .milliseconds(15))
    }
    #expect(connectCount >= 2)
    #expect(socket1.isClosed)
}

@MainActor
@Test func macPresenceMonitorRescopesAcknowledgmentsAcrossPendingInProgressAndRetryAttempts() async throws {
    let socket = MockMacPresenceSocket()
    let monitor = MacPresenceMonitor(
        isSignedIn: { true },
        connectSocket: { socket },
        onReconcileRequests: {},
        workspaceCenter: NotificationCenter(),
        distributedCenter: NotificationCenter(),
        appCenter: NotificationCenter(),
        keepaliveInterval: .seconds(60),
        pingTimeout: .seconds(5),
        proactiveReconnectInterval: .seconds(600),
        proactiveReconnectJitter: .zero,
        ackCoalesceDelay: .zero
    )

    monitor.startMonitoring()
    defer { monitor.stopMonitoring() }

    for _ in 0..<30 where !monitor.isSocketConnected {
        try await Task.sleep(for: .milliseconds(10))
    }

    let reqID = "req_00000000000000000000000000000077"
    let base = makeSampleRequest(id: reqID, state: .pending)
    let pendingAttempt0 = DecryptedRequest(
        id: reqID,
        userID: base.userID,
        hostID: base.hostID,
        state: .pending,
        createdAt: base.createdAt,
        triggerAt: base.triggerAt,
        escalateAt: base.escalateAt,
        expiresAt: base.expiresAt,
        attempt: 0,
        payload: base.payload
    )
    let inProgressAttempt1 = DecryptedRequest(
        id: reqID,
        userID: base.userID,
        hostID: base.hostID,
        state: .inProgress,
        createdAt: base.createdAt,
        triggerAt: base.triggerAt,
        escalateAt: base.escalateAt,
        expiresAt: base.expiresAt,
        activeDeviceID: "dev-1",
        attempt: 1,
        payload: base.payload
    )
    let pendingAttempt1 = DecryptedRequest(
        id: reqID,
        userID: base.userID,
        hostID: base.hostID,
        state: .pending,
        createdAt: base.createdAt,
        triggerAt: base.triggerAt,
        escalateAt: base.escalateAt,
        expiresAt: base.expiresAt,
        attempt: 1,
        payload: base.payload
    )
    let pendingAttempt2 = DecryptedRequest(
        id: reqID,
        userID: base.userID,
        hostID: base.hostID,
        state: .pending,
        createdAt: base.createdAt,
        triggerAt: base.triggerAt,
        escalateAt: base.escalateAt,
        expiresAt: base.expiresAt,
        attempt: 2,
        payload: base.payload
    )

    let shownAckCount: () -> Int = {
        socket.recordedPresence.filter { $0.shown == [reqID] }.count
    }

    // Cycle 0: pending(0) is shown and acknowledged once.
    monitor.syncPendingRequests([pendingAttempt0])
    monitor.markRequestsDisplayed([pendingAttempt0])
    await monitor.flushPendingAcknowledgments()
    #expect(monitor.acknowledgedPendingCycles == [MacPresenceMonitor.PendingDeliveryCycle(requestID: reqID, attempt: 0)])
    #expect(shownAckCount() == 1)

    // Transition to inProgress(1): clears prior pending ack and refuses to ack while IN_PROGRESS.
    monitor.syncPendingRequests([inProgressAttempt1])
    #expect(monitor.acknowledgedPendingCycles.isEmpty)
    #expect(monitor.displayedPendingCycles.isEmpty)
    monitor.markRequestsDisplayed([inProgressAttempt1])
    monitor.markRequestsDisplayed([reqID])
    await monitor.flushPendingAcknowledgments()
    #expect(monitor.acknowledgedPendingCycles.isEmpty)
    #expect(shownAckCount() == 1)

    // Failed command / lease expiry releases back to pending(1): must send a fresh shown-ack for the same ID!
    monitor.syncPendingRequests([pendingAttempt1])
    monitor.markRequestsDisplayed([pendingAttempt1])
    await monitor.flushPendingAcknowledgments()
    #expect(monitor.acknowledgedPendingCycles == [MacPresenceMonitor.PendingDeliveryCycle(requestID: reqID, attempt: 1)])
    #expect(shownAckCount() == 2)

    // Even if the Mac misses the intermediate inProgress poll and jumps pending(1) -> pending(2),
    // the new attempt invalidates the prior ack and sends a fresh shown-ack.
    monitor.syncPendingRequests([pendingAttempt2])
    #expect(monitor.acknowledgedPendingCycles.isEmpty)
    monitor.markRequestsDisplayed([reqID])
    await monitor.flushPendingAcknowledgments()
    #expect(monitor.acknowledgedPendingCycles == [MacPresenceMonitor.PendingDeliveryCycle(requestID: reqID, attempt: 2)])
    #expect(shownAckCount() == 3)

    // FloatingPanelController also emits unlocked display callbacks only for .pending requests (not .inProgress).
    let coordinator = makeTestCoordinator()
    var panelBatches: [[String]] = []
    let panelController = FloatingPanelController(
        coordinator: coordinator,
        visibleFrameProvider: { NSRect(x: 0, y: 0, width: 800, height: 600) },
        onDisplayedUnlockedRequests: { ids in
            panelBatches.append(ids)
        }
    )
    panelController.update(requests: [pendingAttempt0], activeSession: nil)
    panelController.update(requests: [inProgressAttempt1], activeSession: nil)
    panelController.update(requests: [pendingAttempt1], activeSession: nil)
    #expect(panelBatches == [[reqID], [reqID]])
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
    // Use a fresh port: the cancelled listener releases port2 asynchronously.
    var remoteComps3 = URLComponents(string: "https://auth.example.com/authorize")!
    remoteComps3.queryItems = [URLQueryItem(name: "redirect_uri", value: "http://127.0.0.1:\(try findFreeLoopbackPort())/cb")]
    try await handler.openCapturedURL(remoteComps3.url!, context: remoteContext2)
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

@Test func macAppLoopbackHandlerForwardsOpaquePARURLViaDiscoveredTargetAndSkipsLocalMac() async throws {
    let port = try findFreeLoopbackPort()
    let parURL = URL(string: "https://circleci.com/oauth/authorize?request_uri=urn:example")!
    let discovered = [LoopbackTarget(port: port, expectedPath: nil, host: "127.0.0.1")]
    let recorder = LoopbackTestRecorder()
    let handler = MacAppLoopbackHandler(openURL: { url in
        recorder.recordOpenedURL(url)
        return true
    })

    let localSessionID = UUID()
    let remoteSessionID = UUID()
    func context(local: Bool, sessionID: UUID, targets: [LoopbackTarget]) -> LoopbackForwardContext {
        LoopbackForwardContext(
            requestID: "req-par", attempt: 1, sessionInstanceID: sessionID, hostID: "host-par",
            isLocalMacHost: local, discoveredLoopbackTargets: targets
        ) { req in
            recorder.recordForwardedRequest(req)
            var resp = Agentaccess_V1_LoopbackHTTPResponse()
            resp.correlationID = req.correlationID
            resp.statusCode = 200
            resp.body = Data("PAR OK".utf8)
            return resp
        }
    }

    // Same-machine Mac host never binds a forwarder on open or reconcile.
    try await handler.openCapturedURL(parURL, context: context(local: true, sessionID: localSessionID, targets: discovered))
    try await handler.reconcileLoopbackListeners(context: context(local: true, sessionID: localSessionID, targets: discovered))
    #expect(recorder.openedURLs == [parURL])
    #expect(await handler.activeForwarderCount == 0)

    // Opening PAR URL before discovery completes opens the browser once with 0 forwarders;
    // a subsequent listener advertisement starts forwarding without reopening the browser.
    try await handler.openCapturedURL(parURL, context: context(local: false, sessionID: remoteSessionID, targets: []))
    #expect(recorder.openedURLs.count == 2)
    #expect(await handler.activeForwarderCount == 0)

    try await handler.reconcileLoopbackListeners(context: context(local: false, sessionID: remoteSessionID, targets: discovered))
    #expect(recorder.openedURLs.count == 2)
    #expect(await handler.activeForwarderCount == 1)
    #expect(await handler.hasActiveForwarder(for: remoteSessionID))

    let urlSession = URLSession(configuration: .ephemeral)
    defer { urlSession.invalidateAndCancel() }
    let (data, response) = try await urlSession.data(from: URL(string: "http://127.0.0.1:\(port)/callback?code=par-ok")!)
    #expect((response as? HTTPURLResponse)?.statusCode == 200)
    #expect(String(decoding: data, as: UTF8.self) == "PAR OK")
    #expect(recorder.forwardedRequests.count == 1)
    #expect(recorder.forwardedRequests[0].port == UInt32(port))
    #expect(recorder.forwardedRequests[0].pathAndQuery == "/callback?code=par-ok")

    // Withdrawing listeners releases the bound port without reopening the browser.
    try await handler.reconcileLoopbackListeners(context: context(local: false, sessionID: remoteSessionID, targets: []))
    #expect(recorder.openedURLs.count == 2)
    #expect(await handler.activeForwarderCount == 0)
    #expect(await !handler.hasActiveForwarder(for: remoteSessionID))

    let rebindCheck = LoopbackForwarder(
        target: discovered[0],
        context: context(local: false, sessionID: remoteSessionID, targets: discovered)
    )
    try await rebindCheck.start()
    await rebindCheck.stopAndWait()
}
}

@MainActor
@Test func macSessionTroubleshootingVisibilityRespectsLocalMacHostAndDeviceCodes() throws {
    let coordinator = makeTestCoordinator()
    let remoteReq = makeSampleRequest(id: "req-troubleshoot", state: .inProgress)
    let parLink = CapturedLink(
        url: URL(string: "https://circleci.com/oauth/authorize?request_uri=urn:example")!,
        source: "terminal"
    )
    let active = ActiveLiveSession(request: remoteReq, attempt: 1, links: [parLink])

    #expect(!coordinator.isRequestFromLocalMac(remoteReq))
    #expect(SessionTroubleshootingView.shouldShow(for: active, isLocalMacHost: false, hasForwarderError: false))

    try coordinator.setLocalMacHost(remoteReq.hostID, isLocal: true)
    #expect(coordinator.isRequestFromLocalMac(remoteReq))
    #expect(!SessionTroubleshootingView.shouldShow(for: active, isLocalMacHost: true, hasForwarderError: true))

    // Device-code sessions suppress troubleshooting unless a forwarder error occurred.
    let deviceCodeSession = ActiveLiveSession(
        request: remoteReq,
        attempt: 1,
        terminalText: "Enter one-time code: ABCD-EFGH",
        links: [parLink]
    )
    #expect(!SessionTroubleshootingView.shouldShow(for: deviceCodeSession, isLocalMacHost: false, hasForwarderError: false))
    #expect(SessionTroubleshootingView.shouldShow(for: deviceCodeSession, isLocalMacHost: false, hasForwarderError: true))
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
        onOpenWelcome: {},
        onQuit: {}
    )

    defer { menuBar.removeStatusItem() }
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
    #expect(mockController.registerCalls == 0)
    #expect(!manager.isEnabled && !manager.requiresApproval)

    manager.setEnabled(true)
    #expect(mockController.registerCalls == 1)
    #expect(manager.isEnabled && manager.lastError == nil)

    manager.setEnabled(false)
    #expect(mockController.unregisterCalls == 1)
    #expect(!manager.isEnabled && manager.lastError == nil)

    mockController.setStatus(.requiresApproval)
    manager.refresh()
    #expect(!manager.isEnabled && manager.requiresApproval)
    mockController.setStatus(.notRegistered)
    mockController.errorToThrow = CocoaError(.fileWriteNoPermission)
    manager.setEnabled(true)
    #expect(!manager.isEnabled && !manager.requiresApproval && manager.lastError != nil)
}

@MainActor
@Test func macPresenceMonitorWaitsForSignInThenConnectsAndDisconnectsOnSignOut() async throws {
    let distributedCenter = NotificationCenter()
    let socket = MockMacPresenceSocket()
    var signedIn = false
    var connectCalls = 0
    var reconcileCount = 0

    let monitor = MacPresenceMonitor(
        isSignedIn: { signedIn },
        connectSocket: {
            connectCalls += 1
            return socket
        },
        onReconcileRequests: { reconcileCount += 1 },
        workspaceCenter: NotificationCenter(),
        distributedCenter: distributedCenter,
        appCenter: NotificationCenter(),
        keepaliveInterval: .seconds(60),
        pingTimeout: .seconds(5),
        proactiveReconnectInterval: .seconds(600),
        proactiveReconnectJitter: .zero,
        ackCoalesceDelay: .zero
    )

    // Starts monitoring BEFORE sign-in restore completes (mirrors app launch).
    monitor.startMonitoring()
    defer { monitor.stopMonitoring() }
    try await Task.sleep(for: .milliseconds(50))
    #expect(connectCalls == 0)
    #expect(!monitor.isSocketConnected)

    // Sign-in completes -> reportCurrentStatusIfSignedIn connects parked WS and reconciles.
    signedIn = true
    await monitor.reportCurrentStatusIfSignedIn()
    for _ in 0..<30 where !monitor.isSocketConnected || reconcileCount == 0 {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(connectCalls == 1)
    #expect(monitor.isSocketConnected)
    #expect(socket.recordedPresence.first?.status == .onlineUnlocked)

    // Locking the screen reports .locked over the parked WS.
    distributedCenter.post(name: MacPresenceMonitor.screenIsLockedNotification, object: nil)
    for _ in 0..<30 where socket.recordedPresence.last?.status != .locked {
        try await Task.sleep(for: .milliseconds(10))
    }
    #expect(monitor.currentStatus == .locked)

    // Signing out closes the parked WS cleanly.
    signedIn = false
    await monitor.reportCurrentStatusIfSignedIn()
    #expect(socket.isClosed)
    #expect(!monitor.isSocketConnected)
}

@MainActor
private final class MockMacNotificationCenter: MacNotificationCenter {
    weak var delegate: UNUserNotificationCenterDelegate?
    var requestedOptions: UNAuthorizationOptions = []
    var delivered: [DeliveredMacNotification] = []
    var removedIdentifiers: [[String]] = []
    var removeDeliveredCalls = 0

    func requestAuthorization(options: UNAuthorizationOptions) async throws -> Bool {
        requestedOptions = options
        return false
    }
    func deliveredMacNotifications() async -> [DeliveredMacNotification] { delivered }
    func removeDeliveredNotifications(withIdentifiers identifiers: [String]) {
        removedIdentifiers.append(identifiers)
        delivered.removeAll { identifiers.contains($0.identifier) }
    }
    func removeAllDeliveredNotifications() {
        removeDeliveredCalls += 1
        delivered.removeAll()
    }
}

@MainActor
@Test func macPushSyncsTokenAfterSignInAndRetriesFailedUploads() async throws {
    let relay = DummyRelayClient()
    let (coordinator, _) = try makePendingRequestCoordinator(sample: makeSampleRequest(), relay: relay)
    let center = MockMacNotificationCenter()
    var registerCalls = 0
    let push = MacPushNotificationCoordinator(
        coordinator: coordinator, center: center, registerForRemoteNotifications: { registerCalls += 1 },
        awaitInitialRestore: {}, surfacePendingRequests: { _ in }
    )
    #expect(center.delegate === push)
    let token = Data([0x0A, 0xFF, 0x00, 0x1B])
    await push.didRegisterForRemoteNotifications(deviceToken: token)
    #expect(relay.apnsTokenCalls.isEmpty)

    try await coordinator.signInWithApple(identityToken: "tok")
    await push.requestAuthorizationAndRegister()
    #expect(center.requestedOptions == [.alert, .sound, .badge] && registerCalls == 1)
    await push.didRegisterForRemoteNotifications(deviceToken: token)
    #expect(relay.apnsTokenCalls.count == 1 && relay.apnsTokenCalls[0] == ("dev-1", "0aff001b"))

    push.resetSyncedToken()
    relay.apnsError = URLError(.notConnectedToInternet)
    await push.reregisterOrSyncIfNeeded()
    #expect(coordinator.lastError == relay.apnsError?.localizedDescription)
    coordinator.clearError()
    relay.apnsError = CancellationError()
    await push.reregisterOrSyncIfNeeded()
    #expect(coordinator.lastError == nil)
    relay.apnsError = nil
    await push.reregisterOrSyncIfNeeded()
    #expect(relay.apnsTokenCalls.count == 4)
}

@MainActor
@Test func macPushSuppressesForegroundAlertsClearsAndSurfacesRefreshedRequestsOnTap() async throws {
    let relay = DummyRelayClient()
    let sample = makeSampleRequest()
    let (coordinator, _) = try makePendingRequestCoordinator(sample: sample, relay: relay)
    let pending = relay.listResponse.requests
    relay.listResponse.requests = []
    try await coordinator.signInWithApple(identityToken: "tok")

    let center = MockMacNotificationCenter()
    var restoredRequests = pending
    var surfaced: [[String]] = []
    var tappedIDs: [String?] = []
    let push = MacPushNotificationCoordinator(
        coordinator: coordinator, center: center,
        awaitInitialRestore: { relay.listResponse.requests = restoredRequests },
        surfacePendingRequests: { id in
            surfaced.append(coordinator.requests.map(\.id))
            tappedIDs.append(id)
        }
    )
    #expect((await push.handleForegroundNotification()).isEmpty)
    #expect(coordinator.requests.map(\.id) == [sample.id])
    await push.didReceiveRemoteNotification(userInfo: ["aps": ["alert": "Agent Access"]])
    #expect(center.removeDeliveredCalls == 0 && center.removedIdentifiers.isEmpty)

    // Clearing request A while request B is still pending removes only A's notification.
    center.delivered = [
        DeliveredMacNotification(identifier: "notif-a", collapseID: "cid-a"),
        DeliveredMacNotification(identifier: "notif-b", collapseID: "cid-b"),
    ]
    await push.didReceiveRemoteNotification(userInfo: ["aps": ["content-available": 1], "collapse_id": "cid-a"])
    #expect(center.removedIdentifiers == [["notif-a"]] && center.removeDeliveredCalls == 0)
    #expect(center.delivered == [DeliveredMacNotification(identifier: "notif-b", collapseID: "cid-b")])

    // A clear without collapse_id does not erase delivered alerts while another request is pending.
    await push.didReceiveRemoteNotification(userInfo: ["aps": ["content-available": 1]])
    #expect(center.removeDeliveredCalls == 0 && center.delivered.count == 1)

    // Once reconciliation confirms zero pending requests, remaining alerts are cleared.
    restoredRequests = []
    await push.didReceiveRemoteNotification(userInfo: ["aps": ["content-available": 1], "collapse_id": "cid-b"])
    #expect(center.removedIdentifiers == [["notif-a"], ["notif-b"]] && center.removeDeliveredCalls == 1)
    #expect(coordinator.requests.isEmpty && center.delivered.isEmpty && surfaced.isEmpty)

    restoredRequests = pending
    let collapseID = "65122ba8cdc5e886f1811502ae425e0165a346d55b5629d065086b53189fb3fd"
    center.delivered = [
        DeliveredMacNotification(identifier: "notif-a", collapseID: collapseID),
        DeliveredMacNotification(identifier: "notif-b", collapseID: "cid-b"),
    ]
    await push.handleNotificationTap(collapseID: collapseID)
    #expect(surfaced == [[sample.id]] && tappedIDs == [sample.id])
    #expect(center.removeDeliveredCalls == 1 && center.delivered.map(\.identifier) == ["notif-b"])

    await push.handleNotificationTap(collapseID: "unknown")
    #expect(surfaced == [[sample.id], [sample.id]] && tappedIDs == [sample.id, nil])
}

@MainActor
@Test func menuBarRestoresOnlyUnfinishedPairingAndSettingsBackReturnsToHistory() {
    let navigation = MacPopoverNavigation()
    navigation.open(.history)
    navigation.openSettings()
    #expect(navigation.page == .settings(.overview) && navigation.previousPage == .history)
    navigation.back()
    #expect(navigation.page == .history)

    navigation.dismiss(signedIn: true)
    navigation.reopen()
    #expect(navigation.page == .requests)
    navigation.open(.addHost)
    navigation.dismiss(signedIn: true)
    navigation.reopen()
    #expect(navigation.page == .addHost && navigation.previousPage == .devices)

    navigation.dismiss(signedIn: true)
    navigation.pairingFinished()
    navigation.reopen()
    #expect(navigation.page == .requests)

    navigation.open(.addHost)
    navigation.openSettings()
    #expect(navigation.previousPage == .requests)
    navigation.back()
    navigation.open(.addHost)
    navigation.dismiss(signedIn: false)
    navigation.reopen()
    #expect(navigation.page == .requests)
}

@MainActor
@Test func expandedFloatingPanelAcknowledgesOnlyItsSelectedPendingRequest() {
    var displayed: Set<String> = []
    let controller = FloatingPanelController(
        coordinator: makeTestCoordinator(),
        onDisplayedUnlockedRequests: { displayed.formUnion($0) }
    )
    defer { controller.hide() }
    let first = makeSampleRequest()
    let second = makeSampleRequest(id: "req-2")
    let third = makeSampleRequest(id: "req-3")
    controller.update(requests: [first, second], activeSession: nil)
    displayed.removeAll()

    #expect(controller.expand(requestID: second.id))
    controller.update(requests: [first, second, third], activeSession: nil)
    #expect(controller.viewModel.scopedRequestID == second.id)
    #expect(displayed == [second.id])
    #expect(!controller.expand(requestID: "gone"))
}

@MainActor
@Test func historyAndSettingsDoNotCountAsShowingTheActiveQueue() async throws {
    let relay = DummyRelayClient()
    let (coordinator, _) = try makePendingRequestCoordinator(sample: makeSampleRequest(), relay: relay)
    try await coordinator.signInWithApple(identityToken: "tok")
    let controller = MenuBarController(
        coordinator: coordinator,
        launchAtLoginManager: LaunchAtLoginManager(controller: MockLaunchAtLoginController()),
        authCoordinator: AppleAuthCoordinator(),
        onOpenWelcome: {}
    )
    controller.popoverDidShow(Notification(name: NSPopover.didShowNotification))
    defer {
        controller.popoverDidClose(Notification(name: NSPopover.didCloseNotification))
        controller.removeStatusItem()
    }
    #expect(controller.isShowingRequests)

    controller.navigation.open(.history)
    #expect(!controller.isShowingRequests)
    controller.navigation.openSettings()
    #expect(!controller.isShowingRequests)

    controller.navigation.showRequests()
    #expect(controller.isShowingRequests)
}

@MainActor
@Test func escapeClosesRequestInfoBeforeCollapsingPanel() async throws {
    let coordinator = makeTestCoordinator()
    try coordinator.startTestRequest()
    let controller = FloatingPanelController(coordinator: coordinator, fixture: true)
    let panel = controller.panel
    defer { controller.hide() }
    controller.update(requests: [], activeSession: coordinator.activeSession)
    controller.expand()
    panel.makeKeyAndOrderFront(nil)

    // The trailing Info control is vertically centered beside the two-line test title.
    try await Task.sleep(for: .milliseconds(100))
    for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
        panel.sendEvent(try #require(NSEvent.mouseEvent(
            with: type, location: NSPoint(x: panel.frame.width - 25, y: panel.frame.height - 68),
            modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber,
            context: nil, eventNumber: 0, clickCount: 1, pressure: 1
        )))
    }
    for _ in 0..<30 where !controller.viewModel.infoPresented {
        try await Task.sleep(for: .milliseconds(20))
    }
    try #require(controller.viewModel.infoPresented)
    panel.sendEvent(try #require(NSEvent.keyEvent(
        with: .keyDown, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
        windowNumber: panel.windowNumber, context: nil, characters: "\u{1B}",
        charactersIgnoringModifiers: "\u{1B}", isARepeat: false, keyCode: 53
    )))
    for _ in 0..<30 where controller.viewModel.infoPresented {
        try await Task.sleep(for: .milliseconds(20))
    }
    #expect(!controller.viewModel.infoPresented)
    #expect(controller.isExpanded)
}
