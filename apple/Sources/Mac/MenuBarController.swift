import AgentAccessKit
import AppKit
import Observation
import SwiftUI

enum MacPopoverPage: Equatable, Hashable {
    case requests
    case history
    case settings(SettingsPage)
    case devices
    case addHost
    case device(PairedDeviceSelection)
    case revoke(PairedDeviceSelection)
    case plan

    var showsFooter: Bool { self == .requests || self == .history }

    var title: String {
        switch self {
        case .requests: "Requests"
        case .history: "History"
        case .settings(let page): page.rawValue
        case .devices: "Devices"
        case .addHost: "Add Host"
        case .device(.host): "Host Details"
        case .device(.device): "Device Details"
        case .revoke(.host): "Revoke Host"
        case .revoke(.device): "Revoke Device"
        case .plan: "Plan Details"
        }
    }
}

@MainActor
@Observable
final class MacPopoverNavigation {
    private(set) var path: [MacPopoverPage] = [.requests]
    private(set) var resumesPairing = false
    private(set) var presentationID = 0
    fileprivate(set) var isPresented = false

    var page: MacPopoverPage { path.last ?? .requests }
    var previousPage: MacPopoverPage? { path.dropLast().last }

    func open(_ page: MacPopoverPage) {
        guard self.page != page else { return }
        path.append(page)
    }

    func openSettings() {
        if page == .addHost { back() }
        if let index = path.firstIndex(of: .settings(.overview)) {
            path = Array(path.prefix(through: index))
        } else {
            open(.settings(.overview))
        }
    }

    func back() {
        if path.count > 1 { path.removeLast() }
    }

    func reopen() {
        if resumesPairing {
            path = [.requests, .settings(.overview), .devices, .addHost]
            resumesPairing = false
        }
        presentationID += 1
    }

    func dismiss(signedIn: Bool) {
        isPresented = false
        resumesPairing = signedIn && page == .addHost
        path = [.requests]
        presentationID += 1
    }

    func showRequests() {
        path = [.requests]
        resumesPairing = false
    }

    func pairingFinished() {
        if page == .addHost { back() }
        resumesPairing = false
    }

    func deviceRevoked(_ selection: PairedDeviceSelection) {
        if page == .revoke(selection) { back() }
        if page == .device(selection) { back() }
    }

    func setPath(_ path: [MacPopoverPage]) {
        self.path = path
        resumesPairing = false
    }
}

@MainActor
public final class MenuBarController: NSObject, NSPopoverDelegate {
    public static let popoverSize = NSSize(width: 408, height: 520)

    public let statusItem: NSStatusItem
    public let popover = NSPopover()
    public private(set) var currentBadgeCount = 0
    let navigation = MacPopoverNavigation()

    private var pendingMenuDismissal: (menu: NSMenu, startedAt: TimeInterval)?
    private let coordinator: AppCoordinator
    private let statusBar: NSStatusBar
    private let onOpenWelcome: @MainActor () -> Void
    private let onShowRequests: @MainActor () -> Void
    private var measuredBodyHeight: CGFloat?
    private var headerHeight: CGFloat = 42
    private var footerHeight: CGFloat = 38

    var isShowingRequests: Bool {
        navigation.isPresented && navigation.page == .requests && coordinator.activeSession == nil
    }

    var isFocused: Bool { popover.contentViewController?.view.window?.isKeyWindow == true }

    public init(
        coordinator: AppCoordinator,
        launchAtLoginManager: LaunchAtLoginManager,
        authCoordinator: AppleAuthCoordinator,
        onOpenWelcome: @escaping @MainActor () -> Void,
        onReauthenticate: @escaping @MainActor () -> Void = {},
        onShowRequests: @escaping @MainActor () -> Void = {},
        onQuit: @escaping @MainActor () -> Void = { NSApp.terminate(nil) },
        statusBar: NSStatusBar = .system,
        fixture: Bool = false
    ) {
        self.coordinator = coordinator
        self.statusBar = statusBar
        self.onOpenWelcome = onOpenWelcome
        self.onShowRequests = onShowRequests
        statusItem = statusBar.statusItem(withLength: NSStatusItem.variableLength)
        super.init()

        configureStatusItem()
        popover.behavior = .transient
        popover.animates = !fixture
        popover.delegate = self

        let root = MenuBarPopoverView(
            coordinator: coordinator,
            navigation: navigation,
            launchAtLoginManager: launchAtLoginManager,
            authCoordinator: authCoordinator,
            fixture: fixture,
            onNavigate: { [weak self] page in self?.navigate(to: page) },
            onBack: { [weak self] in self?.goBack() },
            onSettings: { [weak self] in self?.openSettings() },
            onQuit: onQuit,
            onReauthenticate: onReauthenticate,
            onPairingFinished: { [weak self] in self?.pairingFinished() },
            onDeviceRevoked: { [weak self] selection in self?.deviceRevoked(selection) },
            onBodyHeight: { [weak self] page, presentationID, height in
                guard let self, self.navigation.page == page, self.navigation.presentationID == presentationID else {
                    return
                }
                self.measuredBodyHeight = height
                self.scheduleResize()
            },
            onHeaderHeight: { [weak self] height in
                self?.headerHeight = height
                self?.scheduleResize()
            },
            onFooterHeight: { [weak self] height in
                self?.footerHeight = height
                self?.scheduleResize()
            }
        )
        let hosting = NSHostingController(rootView: root)
        hosting.sizingOptions = []
        popover.contentViewController = hosting
        updateBadge(pendingCount: coordinator.pendingCount)
    }

    func removeStatusItem() {
        closePopover()
        statusBar.removeStatusItem(statusItem)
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

    @objc public func togglePopover(_ sender: AnyObject?) {
        if popover.isShown {
            closePopover()
        } else {
            showPopover()
        }
    }

    public func showPopover() {
        guard coordinator.isSignedIn else {
            onOpenWelcome()
            return
        }
        guard !popover.isShown, let button = statusItem.button else { return }
        navigation.reopen()
        measuredBodyHeight = nil
        resizePopover()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        NSApp.activate()
    }

    public func closePopover() {
        popover.performClose(nil)
    }

    func openSettings() {
        guard popover.isShown, !(navigation.page == .addHost && coordinator.isBusy) else { return }
        let previous = navigation.page
        navigation.openSettings()
        if navigation.page != previous { pageChanged() }
    }

    func returnToRequests(show: Bool) {
        navigation.showRequests()
        measuredBodyHeight = nil
        guard show else { return }
        if popover.isShown { pageChanged() }
        else { showPopover() }
    }

    func showPath(_ path: [MacPopoverPage]) {
        navigation.setPath(path)
        if popover.isShown { pageChanged() }
        else { showPopover() }
    }

    private func navigate(to page: MacPopoverPage) {
        navigation.open(page)
        pageChanged()
    }

    private func goBack() {
        navigation.back()
        pageChanged()
    }

    private func pairingFinished() {
        navigation.pairingFinished()
        pageChanged()
    }

    private func deviceRevoked(_ selection: PairedDeviceSelection) {
        let previous = navigation.page
        navigation.deviceRevoked(selection)
        if navigation.page != previous { pageChanged() }
    }

    private func pageChanged() {
        measuredBodyHeight = nil
        scheduleResize()
        if isShowingRequests { onShowRequests() }
    }

    private func scheduleResize() {
        guard popover.isShown else { return }
        DispatchQueue.main.async { [weak self] in self?.resizePopover() }
    }

    private func resizePopover() {
        let fullSize = Self.popoverSize
        let visibleFrame = statusItem.button?.window?.screen?.visibleFrame
        let availableWidth = visibleFrame.map { max(1, $0.width - 24) } ?? fullSize.width
        let availableHeight = visibleFrame.map { max(1, $0.height - 28) } ?? fullSize.height
        let maximumHeight = min(fullSize.height, availableHeight)
        let chromeHeight = headerHeight + 1 + (navigation.page.showsFooter ? footerHeight + 1 : 0)
        let preferredHeight: CGFloat
        switch navigation.page {
        case .history:
            preferredHeight = maximumHeight
        case .requests where coordinator.activeSession != nil:
            preferredHeight = maximumHeight
        default:
            let initialBodyHeight: CGFloat = navigation.page == .requests && coordinator.requests.isEmpty ? 185 : 290
            preferredHeight = chromeHeight + (measuredBodyHeight ?? initialBodyHeight)
        }
        let size = NSSize(width: min(availableWidth, fullSize.width),
                          height: min(maximumHeight, max(175, preferredHeight.rounded(.up))))
        if popover.contentSize != size { popover.contentSize = size }
    }

    func resizeForSessionChange() {
        guard navigation.page == .requests else { return }
        measuredBodyHeight = nil
        scheduleResize()
    }

    public func popoverDidShow(_ notification: Notification) {
        NotificationCenter.default.addObserver(
            self, selector: #selector(menuDidBeginTracking), name: NSMenu.didBeginTrackingNotification, object: nil
        )
        NotificationCenter.default.addObserver(
            self, selector: #selector(menuWillSendAction), name: NSMenu.willSendActionNotification, object: nil
        )
        navigation.isPresented = true
        if isShowingRequests { onShowRequests() }
        scheduleResize()
    }

    public func popoverDidClose(_ notification: Notification) {
        NotificationCenter.default.removeObserver(self, name: NSMenu.didBeginTrackingNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: NSMenu.didEndTrackingNotification, object: nil)
        NotificationCenter.default.removeObserver(self, name: NSMenu.willSendActionNotification, object: nil)
        pendingMenuDismissal = nil
        navigation.dismiss(signedIn: coordinator.isSignedIn)
        measuredBodyHeight = nil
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

    private func configureStatusItem() {
        guard let button = statusItem.button else { return }
        button.target = self
        button.action = #selector(togglePopover(_:))
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
    }
}

private struct MenuBarPopoverView: View {
    @State private var scenePhase: ScenePhase = .active
    @State private var historySelection: String?

    let coordinator: AppCoordinator
    let navigation: MacPopoverNavigation
    let launchAtLoginManager: LaunchAtLoginManager
    let authCoordinator: AppleAuthCoordinator
    let fixture: Bool
    let onNavigate: (MacPopoverPage) -> Void
    let onBack: () -> Void
    let onSettings: () -> Void
    let onQuit: () -> Void
    let onReauthenticate: () -> Void
    let onPairingFinished: () -> Void
    let onDeviceRevoked: (PairedDeviceSelection) -> Void
    let onBodyHeight: (MacPopoverPage, Int, CGFloat) -> Void
    let onHeaderHeight: (CGFloat) -> Void
    let onFooterHeight: (CGFloat) -> Void

    var body: some View {
        VStack(spacing: 0) {
            header
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { onHeaderHeight($0) }
            Divider()
            if coordinator.isSignedIn && navigation.isPresented {
                pageContent(navigation.page, presentationID: navigation.presentationID)
                    .id(navigation.page)
                    .id(navigation.presentationID)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            }
            if navigation.page.showsFooter {
                Divider()
                footer
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { onFooterHeight($0) }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color.requestCanvas)
        .environment(\.scenePhase, scenePhase)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            scenePhase = .active
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            scenePhase = .inactive
        }
    }

    @ViewBuilder
    private func pageContent(_ page: MacPopoverPage, presentationID: Int) -> some View {
        switch page {
        case .requests:
            RequestListView(
                coordinator: coordinator,
                onAddHost: { onNavigate(.addHost) },
                onShowPaywall: { onNavigate(.plan) },
                onCopyText: fixture ? { _ in true } : nil,
                loadsAutomatically: !fixture
            )
            .onScrollGeometryChange(for: CGFloat.self) { $0.contentSize.height } action: { _, height in
                onBodyHeight(page, presentationID, height)
            }
        case .history:
            HistoryView(coordinator: coordinator, selectedID: $historySelection)
        case .plan:
            PaywallView(coordinator: coordinator, onDismiss: onBack)
                .onScrollGeometryChange(for: CGFloat.self) { $0.contentSize.height } action: { _, height in
                    onBodyHeight(page, presentationID, height)
                }
        default:
            ScrollView {
                preferences(page)
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: {
                        onBodyHeight(page, presentationID, $0)
                    }
            }
        }
    }

    @ViewBuilder
    private func preferences(_ page: MacPopoverPage) -> some View {
        switch page {
        case .settings(let settingsPage):
            SettingsView(
                coordinator: coordinator,
                onShowPaywall: { onNavigate(.plan) },
                onRequestDeleteAccountReauth: onReauthenticate,
                page: settingsPage,
                onOpenDevices: { onNavigate(.devices) },
                onNavigate: { destination in
                    if destination == .deleteAccount { authCoordinator.lastAuthError = nil }
                    if settingsPage == .deleteAccount && destination == .account {
                        onBack()
                    } else {
                        onNavigate(.settings(destination))
                    }
                },
                authError: authCoordinator.lastAuthError,
                authInProgress: authCoordinator.isAuthenticating
            ) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Launch at Login")
                        Spacer()
                        Toggle("Launch at Login", isOn: Binding(
                            get: { launchAtLoginManager.isEnabled },
                            set: { launchAtLoginManager.setEnabled($0) }
                        ))
                        .labelsHidden()
                        .toggleStyle(.switch)
                    }
                    if launchAtLoginManager.requiresApproval {
                        Text("Approve Agent Access in System Settings → General → Login Items.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    if let error = launchAtLoginManager.lastError {
                        StatusBanner(tone: .error, message: error)
                    }
                }
                .padding(12)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.primary.opacity(0.12)))
                .onAppear(perform: launchAtLoginManager.refresh)
            }
        case .devices:
            DevicesView(coordinator: coordinator, onAddHost: { onNavigate(.addHost) },
                        onSelect: { onNavigate(.device($0)) }, refreshOnEntry: !fixture)
        case .addHost:
            AddHostView(coordinator: coordinator, onPaired: { _ in onPairingFinished() }, onCancel: onBack)
        case .device(let selection), .revoke(let selection):
            DeviceDetailsView(
                coordinator: coordinator,
                selection: selection,
                confirmation: page == .revoke(selection),
                onShowConfirmation: { onNavigate(.revoke(selection)) },
                onCancelConfirmation: onBack,
                onRevoked: { onDeviceRevoked(selection) }
            )
        default:
            EmptyView()
        }
    }

    private var header: some View {
        HStack(spacing: 8) {
            if let previous = navigation.previousPage {
                let inHistoryDetail = navigation.page == .history && historySelection != nil
                Button {
                    if inHistoryDetail { historySelection = nil }
                    else { onBack() }
                } label: {
                    Label(inHistoryDetail ? "History" : previous.title, systemImage: "chevron.left")
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.tint)
                .accessibilityIdentifier("menu.back")
                .disabled(navigation.page == .addHost && coordinator.isBusy)
                if previous == .requests && !inHistoryDetail { pendingCount }
                Spacer()
                Text(inHistoryDetail ? "Request details" : navigation.page.title)
                    .accessibilityAddTraits(.isHeader)
                    .lineLimit(1)
            } else {
                Label {
                    Text("Agent Access")
                } icon: {
                    Image(systemName: "lock.shield").foregroundStyle(.tint)
                }
                pendingCount
                Spacer()
                Button("History", systemImage: "clock.arrow.circlepath") { onNavigate(.history) }
                    .labelStyle(.titleAndIcon)
                    .buttonStyle(.borderless)
                    .foregroundStyle(.tint)
                    .accessibilityIdentifier("menu.history")
            }
        }
        .font(.system(size: 15, weight: .semibold))
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
    }

    @ViewBuilder
    private var pendingCount: some View {
        if coordinator.pendingCount > 0 {
            Text("\(coordinator.pendingCount)")
                .font(.caption.weight(.semibold).monospacedDigit())
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(Color.accentColor.opacity(0.14), in: Capsule())
                .foregroundStyle(.tint)
                .accessibilityLabel("\(coordinator.pendingCount) pending requests")
        }
    }

    private var footer: some View {
        HStack {
            Button("Settings…", systemImage: "gearshape", action: onSettings)
                .labelStyle(.titleAndIcon)
                .buttonStyle(.plain)
                .keyboardShortcut(",", modifiers: .command)
                .accessibilityIdentifier("menu.settings")
            Text("⌘,").font(.caption)
                .accessibilityHidden(true)
                .foregroundStyle(.secondary)
            Spacer()
            Button("Quit", action: onQuit)
                .buttonStyle(.plain)
                .keyboardShortcut("q", modifiers: .command)
                .accessibilityIdentifier("menu.quit")
            Text("⌘Q").font(.caption)
                .accessibilityHidden(true)
                .foregroundStyle(.secondary)
        }
        .font(.system(size: 14))
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }
}
