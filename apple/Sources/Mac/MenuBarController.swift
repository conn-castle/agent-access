import AgentAccessKit
import AppKit
import SwiftUI

@MainActor
public final class MenuBarController: NSObject, NSPopoverDelegate {
    public static let popoverSize = NSSize(width: 440, height: 520)

    public let statusItem: NSStatusItem
    public let popover: NSPopover

    public private(set) var currentBadgeCount: Int = 0
    public private(set) var isPopoverShown: Bool = false

    private let coordinator: AppCoordinator
    private let onPopoverVisibilityChanged: (@MainActor (Bool) -> Void)?

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onOpenMainWindow: @escaping @MainActor () -> Void,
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
        updateBadge(pendingCount: coordinator.requests.count)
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
        isPopoverShown = true
        onPopoverVisibilityChanged?(true)
    }

    public func popoverDidClose(_ notification: Notification) {
        isPopoverShown = false
        onPopoverVisibilityChanged?(false)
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
        onOpenMainWindow: @escaping @MainActor () -> Void,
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
            onOpenMainWindow: { [weak self] in
                self?.closePopover()
                onOpenMainWindow()
            },
            onQuit: onQuit
        )
        popover.contentViewController = NSHostingController(rootView: rootView)
    }
}

public enum MacNavigationTab: String, CaseIterable, Identifiable, Sendable {
    case requests = "Requests"
    case addHost = "Add Host"
    case devices = "Devices"
    case paywall = "Plan"
    case settings = "Settings"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .requests: return "shield.lefthalf.filled"
        case .addHost: return "plus.circle"
        case .devices: return "laptopcomputer.and.iphone"
        case .paywall: return "creditcard"
        case .settings: return "gearshape"
        }
    }
}

public struct MenuBarPopoverView: View {
    @Bindable private var coordinator: AppCoordinator
    private let launchAtLoginManager: LaunchAtLoginManager
    private let authCoordinator: AppleAuthCoordinator
    private let onOpenMainWindow: () -> Void
    private let onQuit: () -> Void

    @State private var selectedTab: MacNavigationTab = .requests

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onOpenMainWindow: @escaping () -> Void,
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
                Picker("Section", selection: $selectedTab) {
                    ForEach(MacNavigationTab.allCases) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .padding(.horizontal, 12)
                .padding(.vertical, 8)

                Divider()

                tabContent
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Divider()

            footerBar
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var headerBar: some View {
        HStack {
            Label("Agent Access", systemImage: "lock.shield.fill")
                .font(.headline)

            Spacer()

            if coordinator.requests.count > 0 {
                Text("\(coordinator.requests.count) pending")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(.blue.opacity(0.15), in: Capsule())
                    .foregroundStyle(.blue)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var tabContent: some View {
        switch selectedTab {
        case .requests:
            RequestListView(coordinator: coordinator)
        case .addHost:
            AddHostView(coordinator: coordinator)
        case .devices:
            DevicesView(coordinator: coordinator)
        case .paywall:
            PaywallView(coordinator: coordinator)
        case .settings:
            MacSettingsContainerView(
                coordinator: coordinator,
                launchAtLoginManager: launchAtLoginManager,
                authCoordinator: authCoordinator
            )
        }
    }

    private var footerBar: some View {
        HStack {
            Button("Open Window", action: onOpenMainWindow)
                .buttonStyle(.borderless)

            Spacer()

            Button("Quit", action: onQuit)
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
        }
        .font(.footnote)
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}
