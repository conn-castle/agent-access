import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Observation
import SwiftUI

public final class NonActivatingFloatingPanel: NSPanel {
    fileprivate var displayedRequestID: String?
    fileprivate var onDrag: ((NSPoint, NSPoint) -> Void)?

    public override var canBecomeKey: Bool {
        true
    }

    public override var canBecomeMain: Bool {
        false
    }
}

@MainActor
@Observable
public final class FloatingPanelViewModel {
    public var isExpanded: Bool = false
    public var pendingCount: Int = 0
    public var hasActiveSession: Bool = false
    var infoPresented = false
    public var scopedRequestID: String?

    public init() {}
}

@MainActor
public final class FloatingPanelController {
    public static let collapsedSize = NSSize(width: 320, height: 60)
    public static let expandedSize = NSSize(width: 420, height: 480)
    public static let screenMargin: CGFloat = 16

    public struct CollapsedDisplayContent: Equatable, Sendable {
        public let title: String
        public let subtitle: String
    }

    public let panel: NonActivatingFloatingPanel
    public let viewModel = FloatingPanelViewModel()

    private let visibleFrameProvider: (@MainActor () -> NSRect?)?
    private let onDisplayedUnlockedRequests: (@MainActor ([String]) -> Void)?
    private var previousHadActiveSession: Bool = false
    private var frontRequestID: String?
    private var visibleRequests: [DecryptedRequest] = []
    private var draggedTopLeft: NSPoint?
    public let hostingController: NSHostingController<FloatingPanelRootView>

    public init(
        coordinator: AppCoordinator,
        visibleFrameProvider: (@MainActor () -> NSRect?)? = nil,
        onDisplayedUnlockedRequests: (@MainActor ([String]) -> Void)? = nil,
        fixture: Bool = false
    ) {
        self.visibleFrameProvider = visibleFrameProvider
        self.onDisplayedUnlockedRequests = onDisplayedUnlockedRequests

        let initialRect = NSRect(origin: .zero, size: Self.collapsedSize)
        let panel = NonActivatingFloatingPanel(
            contentRect: initialRect,
            styleMask: [.nonactivatingPanel, .borderless],
            backing: .buffered,
            defer: false
        )
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.isReleasedWhenClosed = false
        self.panel = panel

        weak var weakSelf: FloatingPanelController?
        let rootView = FloatingPanelRootView(
            coordinator: coordinator,
            viewModel: viewModel,
            onExpand: {
                weakSelf?.expand()
            },
            onCollapse: {
                weakSelf?.collapse()
            },
            fixture: fixture
        )
        let hostingController = NSHostingController(rootView: rootView)
        // AppKit owns explicit collapsed/expanded sizing; never let SwiftUI intrinsic sizing drive NSPanel layout.
        hostingController.sizingOptions = []
        self.hostingController = hostingController
        panel.contentViewController = hostingController
        weakSelf = self
        panel.onDrag = { [weak self] origin, pointer in
            self?.movePanel(to: origin, pointer: pointer)
        }

        applyExplicitFrame(size: Self.collapsedSize)
    }

    public var isExpanded: Bool {
        viewModel.isExpanded
    }

    public var isVisible: Bool {
        panel.isVisible
    }

    public static func collapsedDisplayContent(
        pendingCount: Int,
        hasActiveSession: Bool = false
    ) -> CollapsedDisplayContent {
        if pendingCount > 0 {
            return CollapsedDisplayContent(
                title: "Authentication requested",
                subtitle: "Agent Access · \(pendingCount) pending"
            )
        }
        if hasActiveSession {
            return CollapsedDisplayContent(
                title: "Authentication in progress",
                subtitle: "Agent Access · Click to view"
            )
        }
        return CollapsedDisplayContent(
            title: "Authentication in progress",
            subtitle: "Agent Access · In progress on another device"
        )
    }

    public static func topRightFrame(
        for size: NSSize,
        in visibleFrame: NSRect,
        margin: CGFloat = screenMargin
    ) -> NSRect {
        let originX = visibleFrame.maxX - size.width - margin
        let originY = visibleFrame.maxY - size.height - margin
        return NSRect(x: originX, y: originY, width: size.width, height: size.height)
    }

    public static func visiblePanelRequests(from requests: [DecryptedRequest]) -> [DecryptedRequest] {
        requests.filter { $0.state == .pending || $0.state == .inProgress }
    }

    public func update(requests: [DecryptedRequest], activeSession: ActiveLiveSession?) {
        visibleRequests = Self.visiblePanelRequests(from: requests)
        let pendingRequests = requests.filter { $0.state == .pending }
        viewModel.pendingCount = pendingRequests.count
        viewModel.hasActiveSession = (activeSession != nil)

        if visibleRequests.isEmpty && activeSession == nil {
            previousHadActiveSession = false
            hide()
            return
        }

        // Collapse automatically when an active session ends (regardless of which surface dismissed it)
        // or when the reviewed request leaves the queue, so a second request is never exposed unexpectedly.
        let sessionJustEnded = previousHadActiveSession && activeSession == nil
        let scopedRequestGone = viewModel.isExpanded
            && activeSession == nil
            && viewModel.scopedRequestID != nil
            && !visibleRequests.contains(where: { $0.id == viewModel.scopedRequestID })
        if sessionJustEnded || scopedRequestGone {
            viewModel.isExpanded = false
            viewModel.scopedRequestID = nil
        }
        previousHadActiveSession = (activeSession != nil)

        frontRequestID = activeSession?.request.id ?? visibleRequests.first?.id
        setDisplayedRequest(activeSession?.request.id ?? viewModel.scopedRequestID ?? frontRequestID)
        applyExplicitFrame(size: viewModel.isExpanded ? Self.expandedSize : Self.collapsedSize)
        if !panel.isVisible {
            panel.orderFrontRegardless()
        }

        reportDisplayedRequests()
    }

    public func expand() {
        reveal(requestID: panel.displayedRequestID)
    }

    @discardableResult
    func expand(requestID: String) -> Bool {
        let canShow = viewModel.hasActiveSession
            ? frontRequestID == requestID
            : visibleRequests.contains { $0.id == requestID }
        guard canShow else { return false }
        reveal(requestID: requestID)
        return true
    }

    private func reveal(requestID: String?) {
        viewModel.isExpanded = true
        viewModel.scopedRequestID = requestID
        setDisplayedRequest(requestID)
        applyExplicitFrame(size: Self.expandedSize)
        if !panel.isVisible {
            panel.orderFrontRegardless()
        }
        reportDisplayedRequests()
    }

    private func reportDisplayedRequests() {
        guard panel.isVisible, !viewModel.hasActiveSession else { return }
        let displayedIDs = visibleRequests.filter { request in
            request.state == .pending && (!viewModel.isExpanded || request.id == viewModel.scopedRequestID)
        }.map(\.id)
        if !displayedIDs.isEmpty { onDisplayedUnlockedRequests?(displayedIDs) }
    }

    public func collapse() {
        viewModel.isExpanded = false
        viewModel.scopedRequestID = nil
        setDisplayedRequest(frontRequestID)
        applyExplicitFrame(size: Self.collapsedSize)
    }

    public func toggleExpanded() {
        if viewModel.isExpanded {
            collapse()
        } else {
            expand()
        }
    }

    public func hide() {
        viewModel.isExpanded = false
        viewModel.scopedRequestID = nil
        frontRequestID = nil
        visibleRequests = []
        setDisplayedRequest(nil)
        applyExplicitFrame(size: Self.collapsedSize)
        panel.orderOut(nil)
    }

    private func setDisplayedRequest(_ requestID: String?) {
        if panel.displayedRequestID != requestID {
            panel.displayedRequestID = requestID
            draggedTopLeft = nil
        }
    }

    private func applyExplicitFrame(size: NSSize) {
        let available = visibleFrame(on: draggedTopLeft == nil ? nil : panel.screen)
        let size = available.map {
            NSSize(width: min(size.width, $0.width), height: min(size.height, $0.height))
        } ?? size
        let preferred: NSRect
        if let draggedTopLeft {
            let origin = NSPoint(x: draggedTopLeft.x, y: draggedTopLeft.y - size.height)
            preferred = NSRect(origin: origin, size: size)
        } else if let available {
            preferred = Self.topRightFrame(for: size, in: available)
        } else {
            preferred = NSRect(origin: panel.frame.origin, size: size)
        }
        let target = reachableFrame(preferred, in: available)
        if panel.frame == target { return }
        panel.setContentSize(size)
        panel.setFrame(target, display: true)
    }

    private func movePanel(to origin: NSPoint, pointer: NSPoint) {
        let screen = NSScreen.screens.first { $0.frame.contains(pointer) } ?? panel.screen
        let target = reachableFrame(NSRect(origin: origin, size: panel.frame.size), in: visibleFrame(on: screen))
        if target.origin != panel.frame.origin {
            draggedTopLeft = NSPoint(x: target.minX, y: target.maxY)
            panel.setFrameOrigin(target.origin)
        }
    }

    private func visibleFrame(on screen: NSScreen?) -> NSRect? {
        if let visibleFrameProvider {
            return visibleFrameProvider()
        }
        return (screen ?? NSScreen.main ?? NSScreen.screens.first)?.visibleFrame
    }

    private func reachableFrame(_ frame: NSRect, in visibleFrame: NSRect?) -> NSRect {
        guard let visibleFrame else { return frame }
        let x = max(visibleFrame.minX, min(frame.minX, visibleFrame.maxX - frame.width))
        let y = min(visibleFrame.maxY - frame.height, max(frame.minY, visibleFrame.minY))
        return NSRect(origin: NSPoint(x: x, y: y), size: frame.size)
    }
}

public struct FloatingPanelRootView: View {
    private let coordinator: AppCoordinator
    @Bindable private var viewModel: FloatingPanelViewModel
    private let onExpand: () -> Void
    private let onCollapse: () -> Void
    private let fixture: Bool

    public init(
        coordinator: AppCoordinator,
        viewModel: FloatingPanelViewModel,
        onExpand: @escaping () -> Void,
        onCollapse: @escaping () -> Void,
        fixture: Bool = false
    ) {
        self.coordinator = coordinator
        self.viewModel = viewModel
        self.onExpand = onExpand
        self.onCollapse = onCollapse
        self.fixture = fixture
    }

    public var body: some View {
        Group {
            if viewModel.isExpanded {
                expandedContent
            } else {
                collapsedContent
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onPreferenceChange(RequestInfoPresented.self) { viewModel.infoPresented = $0 }
        .background(Color.requestCanvas, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(.primary.opacity(0.12), lineWidth: 1)
        )
    }

    private var collapsedContent: some View {
        let copy = FloatingPanelController.collapsedDisplayContent(
            pendingCount: viewModel.pendingCount,
            hasActiveSession: viewModel.hasActiveSession
        )
        return Button(action: onExpand) {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 20))
                    .foregroundStyle(.tint)

                VStack(alignment: .leading, spacing: 2) {
                    Text(copy.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    Text(copy.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 0)

                Image(systemName: "chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint("Click to review")
        .accessibilityIdentifier("floatingPanel.collapsed")
        // Keep the SwiftUI button for keyboard and accessibility activation.
        .overlay { PanelDragSurface(onClick: onExpand) }
    }

    private var expandedContent: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "lock.shield")
                        .font(.subheadline)
                        .foregroundStyle(.tint)

                    Text("Agent Access")
                        .font(.headline)

                    if viewModel.pendingCount > 1 && !viewModel.hasActiveSession {
                        Text("\(viewModel.pendingCount) pending")
                            .font(.caption.weight(.medium))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.14), in: Capsule())
                            .foregroundStyle(.tint)
                    }

                    Spacer()
                }
                .padding(.vertical, 10)
                .overlay { PanelDragSurface() }

                Button(action: onCollapse) {
                    Image(systemName: "chevron.up")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(6)
                }
                .buttonStyle(.plain)
                .keyboardShortcut(viewModel.infoPresented ? nil : .cancelAction)
                .help("Collapse panel")
                .accessibilityLabel("Collapse panel")
            }
            .padding(.horizontal, 14)

            Divider()

            RequestListView(
                coordinator: coordinator,
                includeSnoozed: false,
                scopedRequestID: viewModel.scopedRequestID,
                onCopyText: fixture ? { _ in true } : nil,
                loadsAutomatically: !fixture
            )

        }
    }
}

private struct PanelDragSurface: NSViewRepresentable {
    var onClick: (() -> Void)?

    func makeNSView(context: Context) -> DragView { DragView() }

    func updateNSView(_ view: DragView, context: Context) {
        view.onClick = onClick
    }

    final class DragView: NSView {
        var onClick: (() -> Void)?
        private var press: (requestID: String, grabPoint: NSPoint, dragged: Bool)?

        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

        override func mouseDown(with event: NSEvent) {
            guard let requestID = (window as? NonActivatingFloatingPanel)?.displayedRequestID else { return }
            press = (requestID, event.locationInWindow, false)
        }

        override func mouseDragged(with event: NSEvent) {
            guard let panel = window as? NonActivatingFloatingPanel,
                  let press, press.requestID == panel.displayedRequestID else { return }
            let point = event.locationInWindow
            let grab = press.grabPoint
            guard press.dragged || hypot(point.x - grab.x, point.y - grab.y) >= 4 else { return }
            self.press?.dragged = true
            let pointer = panel.convertPoint(toScreen: point)
            panel.onDrag?(NSPoint(x: pointer.x - grab.x, y: pointer.y - grab.y), pointer)
        }

        override func mouseUp(with event: NSEvent) {
            defer { press = nil }
            guard let press, !press.dragged,
                  press.requestID == (window as? NonActivatingFloatingPanel)?.displayedRequestID,
                  bounds.contains(convert(event.locationInWindow, from: nil)) else { return }
            onClick?()
        }
    }
}
