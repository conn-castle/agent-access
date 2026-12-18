import AgentAccessKit
import AppKit
import SwiftUI

public enum MacNavigationTab: String, CaseIterable, Identifiable, Sendable {
    case requests = "Requests"
    case devices = "Devices"
    case settings = "Settings"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .requests: return "checkmark.shield"
        case .devices: return "laptopcomputer.and.iphone"
        case .settings: return "gearshape"
        }
    }
}

public enum MacWindowDestination: Equatable, Sendable {
    case tab(MacNavigationTab)
    case addHost
    case paywall
}

@MainActor
public final class MenuBarController: NSObject, NSPopoverDelegate {
    public static let popoverSize = NSSize(width: 420, height: 520)

    public let statusItem: NSStatusItem
    public let popover: NSPopover

    public private(set) var currentBadgeCount: Int = 0
    public private(set) var isPopoverShown: Bool = false

    private var pendingMenuDismissal: (menu: NSMenu, startedAt: TimeInterval)?
    private let coordinator: AppCoordinator
    private let onPopoverVisibilityChanged: (@MainActor (Bool) -> Void)?

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onOpenMainWindow: @escaping @MainActor (MacWindowDestination) -> Void,
        onQuit: @escaping @MainActor () -> Void = { NSApp.terminate(nil) },
        onPopoverVisibilityChanged: (@MainActor (Bool) -> Void)? = nil,
        statusBar: NSStatusBar = .system
    ) {
        self.coordinator = coordinator
        self.onPopoverVisibilityChanged = onPopoverVisibilityChanged
        self.statusItem = statusBar.statusItem(withLength: NSStatusItem.variableLength)
        self.popover = NSPopover()
        super.init()

        configurePopover(
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator,
            onOpenMainWindow: onOpenMainWindow,
            onQuit: onQuit
        )
        configureStatusItem()
        updateBadge(pendingCount: coordinator.pendingCount)
    }

    public static func badgeTitle(forPendingCount count: Int) -> String {
        count > 0 ? "\(count)" : ""
    }

    public static func badgeAccessibilityLabel(forPendingCount count: Int) -> String {
        if count <= 0 {
            return "Agent Access"
        }
        if count == 1 {
            return "Agent Access, 1 pending request"
        }
        return "Agent Access, \(count) pending requests"
    }

    public static func symbolName(forPendingCount count: Int) -> String {
        count > 0 ? "lock.shield.fill" : "lock.shield"
    }

    public func updateBadge(pendingCount: Int) {
        let clamped = max(0, pendingCount)
        currentBadgeCount = clamped

        guard let button = statusItem.button else { return }
        let label = Self.badgeAccessibilityLabel(forPendingCount: clamped)
        button.title = Self.badgeTitle(forPendingCount: clamped)
        button.image = NSImage(
            systemSymbolName: Self.symbolName(forPendingCount: clamped),
            accessibilityDescription: label
        )
        button.imagePosition = .imageLeading
        button.toolTip = label
        button.setAccessibilityLabel(label)
    }

    @objc
    public func togglePopover(_ sender: AnyObject?) {
        if popover.isShown {
            closePopover()
        } else {
            showPopover()
        }
    }

    public func showPopover() {
        guard let button = statusItem.button else { return }
        popover.contentSize = Self.popoverSize
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        NSApp.activate(ignoringOtherApps: true)
    }

    public func closePopover() {
        popover.performClose(nil)
    }

    // MARK: - NSPopoverDelegate

    public func popoverDidShow(_ notification: Notification) {
        NotificationCenter.default.addObserver(
            self, selector: #selector(menuDidBeginTracking), name: NSMenu.didBeginTrackingNotification, object: nil
        )
        NotificationCenter.default.addObserver(
            self, selector: #selector(menuWillSendAction), name: NSMenu.willSendActionNotification, object: nil
        )
        isPopoverShown = true
        onPopoverVisibilityChanged?(true)
    }

    public func popoverDidClose(_ notification: Notification) {
        NotificationCenter.default.removeObserver(self, name: NSMenu.didBeginTrackingNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: NSMenu.didEndTrackingNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: NSMenu.willSendActionNotification, object: nil)
        pendingMenuDismissal = nil
        isPopoverShown = false
        onPopoverVisibilityChanged?(false)
    }

    // Menu tracking can consume the click without making it NSApp.currentEvent.
    // A later key press (e.g. Escape after clicking a separator) supersedes that click.
    private func menuEndedWithOutsideClick(since start: TimeInterval, window: NSWindow) -> Bool {
        func age(of type: CGEventType) -> TimeInterval {
            CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: type)
        }

        let trackingDuration = ProcessInfo.processInfo.systemUptime - start
        let lastPressAge = min(age(of: .leftMouseDown), age(of: .rightMouseDown), age(of: .otherMouseDown))
        return lastPressAge < trackingDuration && lastPressAge < age(of: .keyDown)
            && !window.frame.contains(NSEvent.mouseLocation)
    }

    @objc private func menuDidBeginTracking(_ notification: Notification) {
        guard let menu = notification.object as? NSMenu,
              let window = popover.contentViewController?.view.window,
              NSApp.currentEvent?.window === window else { return }

        pendingMenuDismissal = (menu, ProcessInfo.processInfo.systemUptime)
        NotificationCenter.default.addObserver(
            self, selector: #selector(menuDidEndTracking), name: NSMenu.didEndTrackingNotification, object: menu
        )
    }

    @objc private func menuWillSendAction(_ notification: Notification) {
        // A selection (including one in a submenu) can be outside the popover too.
        var menu = notification.object as? NSMenu
        while let current = menu {
            if current === pendingMenuDismissal?.menu {
                pendingMenuDismissal = nil
                return
            }
            menu = current.supermenu
        }
    }

    @objc private func menuDidEndTracking(_ notification: Notification) {
        guard let menu = notification.object as? NSMenu else { return }
        NotificationCenter.default.removeObserver(self, name: NSMenu.didEndTrackingNotification, object: menu)
        guard let window = popover.contentViewController?.view.window else { return }
        if let pending = pendingMenuDismissal, pending.menu === menu,
           !menuEndedWithOutsideClick(since: pending.startedAt, window: window) {
            pendingMenuDismissal = nil
        }

        // Let AppKit dispatch the selection and restore focus before handling cancellation.
        DispatchQueue.main.async { [weak self] in
            guard let self, self.popover.isShown,
                  self.popover.contentViewController?.view.window === window else { return }
            if self.pendingMenuDismissal?.menu === menu {
                self.pendingMenuDismissal = nil
                self.closePopover()
            } else if NSApp.isActive, NSApp.keyWindow == nil {
                window.makeKey()
            }
        }
    }

    // MARK: - Setup

    private func configureStatusItem() {
        guard let button = statusItem.button else { return }
        button.target = self
        button.action = #selector(togglePopover(_:))
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
    }

    private func configurePopover(
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onOpenMainWindow: @escaping @MainActor (MacWindowDestination) -> Void,
        onQuit: @escaping @MainActor () -> Void
    ) {
        popover.behavior = .transient
        popover.animates = true
        popover.contentSize = Self.popoverSize
        popover.delegate = self

        let rootView = MenuBarPopoverView(
            coordinator: coordinator,
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator,
            onOpenMainWindow: { [weak self] destination in
                self?.closePopover()
                onOpenMainWindow(destination)
            },
            onQuit: onQuit
        )
        popover.contentViewController = NSHostingController(rootView: rootView)
    }
}

public struct MenuBarPopoverView: View {
    @Bindable private var coordinator: AppCoordinator
    private let launchAtLoginManager: LaunchAtLoginManager
    private let authCoordinator: AppleAuthCoordinator
    private let onOpenMainWindow: (MacWindowDestination) -> Void
    private let onQuit: () -> Void

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onOpenMainWindow: @escaping (MacWindowDestination) -> Void,
        onQuit: @escaping () -> Void
    ) {
        self.coordinator = coordinator
        self.launchAtLoginManager = launchAtLoginManager
        self.authCoordinator = authCoordinator
        self.onOpenMainWindow = onOpenMainWindow
        self.onQuit = onQuit
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar

            Divider()

            if !coordinator.isSignedIn {
                MacSignInView(coordinator: coordinator, authCoordinator: authCoordinator)
            } else {
                if coordinator.activeSession == nil && launchAtLoginManager.shouldShowOnboardingPrompt {
                    LaunchAtLoginPromptBanner(manager: launchAtLoginManager)
                        .padding(.horizontal, 14)
                        .padding(.top, 10)
                }
                RequestListView(
                    coordinator: coordinator,
                    onAddHost: { onOpenMainWindow(.addHost) },
                    onShowPaywall: { onOpenMainWindow(.paywall) },
                    sessionTroubleshooting: { session in
                        SessionTroubleshootingView(coordinator: coordinator, session: session)
                    }
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Divider()

            footerBar
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "lock.shield.fill")
                .font(.subheadline)
                .foregroundStyle(.tint)

            Text("Agent Access")
                .font(.headline)

            Spacer()

            if coordinator.pendingCount > 0 {
                Text("\(coordinator.pendingCount) pending")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.accentColor.opacity(0.14), in: Capsule())
                    .foregroundStyle(.tint)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var footerBar: some View {
        HStack(spacing: 12) {
            if coordinator.isSignedIn {
                Button("Hosts & Settings…") {
                    onOpenMainWindow(.tab(.devices))
                }
                .buttonStyle(.borderless)
            } else {
                Button("Open Window") {
                    onOpenMainWindow(.tab(.requests))
                }
                .buttonStyle(.borderless)
            }

            Spacer()

            Menu {
                if coordinator.isSignedIn {
                    Button("Open Window") {
                        onOpenMainWindow(.tab(.requests))
                    }
                    Button("Add Host…") {
                        onOpenMainWindow(.addHost)
                    }
                    Button("Settings…") {
                        onOpenMainWindow(.tab(.settings))
                    }
                    Divider()
                }
                Button("Quit Agent Access", action: onQuit)
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(.body)
                    .foregroundStyle(.secondary)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .accessibilityLabel("More actions")
        }
        .font(.footnote)
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }
}
