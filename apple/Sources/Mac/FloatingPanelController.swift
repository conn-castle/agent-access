import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Observation
import SwiftUI

public final class NonActivatingFloatingPanel: NSPanel {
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

    private let coordinator: AppCoordinator
    private let visibleFrameProvider: @MainActor () -> NSRect?
    private let onDisplayedUnlockedRequests: (@MainActor ([String]) -> Void)?
    private var previousHadActiveSession: Bool = false
    public let hostingController: NSHostingController<FloatingPanelRootView>

    public init(
        coordinator: AppCoordinator,
        visibleFrameProvider: @escaping @MainActor () -> NSRect? = { NSScreen.main?.visibleFrame ?? NSScreen.screens.first?.visibleFrame },
        onDisplayedUnlockedRequests: (@MainActor ([String]) -> Void)? = nil
    ) {
        self.coordinator = coordinator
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
            }
        )
        let hostingController = NSHostingController(rootView: rootView)
        // AppKit owns explicit collapsed/expanded sizing; never let SwiftUI intrinsic sizing drive NSPanel layout.
        hostingController.sizingOptions = []
        self.hostingController = hostingController
        panel.contentViewController = hostingController
        weakSelf = self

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
                subtitle: "Agent Access · \(pendingCount) pending · Click to review"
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
        let visibleRequests = Self.visiblePanelRequests(from: requests)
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

        if !panel.isVisible {
            applyExplicitFrame(size: viewModel.isExpanded ? Self.expandedSize : Self.collapsedSize)
            panel.orderFrontRegardless()
        } else {
            applyExplicitFrame(size: viewModel.isExpanded ? Self.expandedSize : Self.collapsedSize)
        }

        if !visibleRequests.isEmpty {
            onDisplayedUnlockedRequests?(visibleRequests.map(\.id))
        }
    }

    public func expand() {
        viewModel.isExpanded = true
        if coordinator.activeSession == nil {
            let visible = Self.visiblePanelRequests(from: coordinator.requests)
            viewModel.scopedRequestID = visible.first?.id
        }
        applyExplicitFrame(size: Self.expandedSize)
        if !panel.isVisible {
            panel.orderFrontRegardless()
        }
    }

    public func collapse() {
        viewModel.isExpanded = false
        viewModel.scopedRequestID = nil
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
        applyExplicitFrame(size: Self.collapsedSize)
        panel.orderOut(nil)
    }

    private func applyExplicitFrame(size: NSSize) {
        let target: NSRect
        if let visibleFrame = visibleFrameProvider() {
            target = Self.topRightFrame(for: size, in: visibleFrame)
        } else {
            target = NSRect(origin: panel.frame.origin, size: size)
        }
        if panel.frame == target {
            return
        }
        panel.setContentSize(size)
        panel.setFrame(target, display: true)
    }
}

public struct FloatingPanelRootView: View {
    private let coordinator: AppCoordinator
    @Bindable private var viewModel: FloatingPanelViewModel
    private let onExpand: () -> Void
    private let onCollapse: () -> Void

    public init(
        coordinator: AppCoordinator,
        viewModel: FloatingPanelViewModel,
        onExpand: @escaping () -> Void,
        onCollapse: @escaping () -> Void
    ) {
        self.coordinator = coordinator
        self.viewModel = viewModel
        self.onExpand = onExpand
        self.onCollapse = onCollapse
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
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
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
                Image(systemName: "lock.shield.fill")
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
        .accessibilityIdentifier("floatingPanel.collapsed")
    }

    private var expandedContent: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: "lock.shield.fill")
                    .font(.subheadline)
                    .foregroundStyle(.tint)

                Text("Agent Access")
                    .font(.headline)

                if viewModel.pendingCount > 0 && coordinator.activeSession == nil {
                    Text("\(viewModel.pendingCount) pending")
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.14), in: Capsule())
                        .foregroundStyle(.tint)
                }

                Spacer()

                Button(action: onCollapse) {
                    Image(systemName: "chevron.up")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(6)
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.cancelAction)
                .help("Collapse panel")
                .accessibilityLabel("Collapse panel")
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            Divider()

            RequestListView(
                coordinator: coordinator,
                includeSnoozed: false,
                scopedRequestID: viewModel.scopedRequestID
            )
        }
    }
}
