import AgentAccessProtocol
import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public enum PairedDeviceSelection: Hashable, Sendable {
    case host(String)
    case device(String)

    var id: String {
        switch self {
        case .host(let id), .device(let id): id
        }
    }

    var isHost: Bool {
        if case .host = self { return true }
        return false
    }
}

public struct DevicesView: View {
    private let coordinator: AppCoordinator
    private let onAddHost: (() -> Void)?
    private let onSelect: ((PairedDeviceSelection) -> Void)?
    private let refreshOnEntry: Bool
    #if os(iOS)
    @State private var selection: PairedDeviceSelection?
    #endif

    public init(
        coordinator: AppCoordinator,
        onAddHost: (() -> Void)? = nil,
        onSelect: ((PairedDeviceSelection) -> Void)? = nil,
        refreshOnEntry: Bool = true
    ) {
        self.coordinator = coordinator
        self.onAddHost = onAddHost
        self.onSelect = onSelect
        self.refreshOnEntry = refreshOnEntry
        #if DEBUG && os(iOS)
        if CaptureScenario.current?.scene == "revoke" {
            _selection = State(initialValue: .host("build-host"))
        }
        #endif
    }

    public var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 12) {
            if let error = coordinator.lastError {
                StatusBanner(tone: .error, message: error, onDismiss: coordinator.clearError)
            }
            PreferenceGroup("Hosts", actionTitle: onAddHost == nil ? nil : "Add Host…", action: onAddHost) {
                hostRows
            }
            PreferenceGroup("Your Devices") {
                deviceRows
            }
        }
        .task {
            if refreshOnEntry { await refreshDevices() }
        }
        #else
        WideLayoutReader { isWide in
            if isWide {
                ListDetailSplit {
                    deviceList
                } detail: {
                    if let selection {
                        detail(for: selection)
                    } else {
                        ContentUnavailableView("Select a device or host", systemImage: "laptopcomputer.and.iphone")
                    }
                }
            } else {
                NavigationStack {
                    deviceList
                        .navigationDestination(item: $selection) { detail(for: $0) }
                }
            }
        }
        .task {
            if refreshOnEntry { await refreshDevices() }
        }
        #endif
    }

    #if os(iOS)
    private var deviceList: some View {
        List {
            if let error = coordinator.lastError {
                StatusBanner(tone: .error, message: error, onDismiss: coordinator.clearError)
            }
            Section("Hosts") { hostRows }
            Section("Your Devices") { deviceRows }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(16)
        .refreshable { await refreshDevices() }
        .navigationTitle("Devices")
        .toolbarTitleDisplayMode(.inlineLarge)
        .scrollContentBackground(.hidden)
        .background(Color.requestCanvas)
        .toolbar {
            if let onAddHost {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(action: onAddHost) {
                        HStack(spacing: 4) {
                            Image(systemName: "plus")
                            Text("Add Host")
                        }
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.tint)
                    }
                }
            }
        }
    }

    private func detail(for selection: PairedDeviceSelection) -> some View {
        Form {
            DeviceDetailsView(coordinator: coordinator, selection: selection) {
                self.selection = nil
            }
        }
        .formStyle(.grouped)
        .navigationTitle(selection.isHost ? "Host Details" : "Device Details")
        .frame(maxWidth: 620)
        .frame(maxWidth: .infinity)
        .background(Color.requestCanvas)
        .id(selection)
    }
    #endif

    @ViewBuilder
    private var hostRows: some View {
        if coordinator.hosts.isEmpty {
            Text(coordinator.hasLoadedDevices ? "No paired hosts." : "Hosts are unavailable.")
                .foregroundStyle(.secondary)
                .preferenceRow()
        }
        ForEach(coordinator.hosts, id: \.id) { host in
            if let entry = PairedDeviceEntry(coordinator: coordinator, selection: .host(host.id)) {
                row(entry)
            }
        }
    }

    @ViewBuilder
    private var deviceRows: some View {
        if coordinator.devices.isEmpty {
            Text(coordinator.hasLoadedDevices ? "No registered Apple devices." : "Devices are unavailable.")
                .foregroundStyle(.secondary)
                .preferenceRow()
        }
        ForEach(coordinator.devices, id: \.id) { device in
            if let entry = PairedDeviceEntry(coordinator: coordinator, selection: .device(device.id)) {
                row(entry)
            }
        }
    }

    @ViewBuilder
    private func row(_ entry: PairedDeviceEntry) -> some View {
        #if os(iOS)
        let selected = selection == entry.selection
        #endif
        let label = HStack(spacing: 10) {
            Image(systemName: entry.symbol)
                .foregroundStyle(Color.secondary)
                .frame(width: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.name)
                    .fontWeight(.medium)
                    #if os(iOS)
                    .foregroundStyle(selected ? Color.accentColor : .primary)
                    #endif
                Text(entry.subtitle)
                    .font(.caption)
                    .foregroundStyle(Color.secondary)
            }
            Spacer()
            Image(systemName: "info.circle")
                .foregroundStyle(.tint)
                .accessibilityHidden(true)
        }
        .preferenceRow()
        #if os(macOS)
        Button { onSelect?(entry.selection) } label: { label.contentShape(Rectangle()) }
            .buttonStyle(.plain)
        #else
        Button { selection = entry.selection } label: {
            label.contentShape(Rectangle())
        }
        .accessibilityAddTraits(selected ? .isSelected : [])
        .listRowBackground(selected ? Color.requestSelection : Color.requestSurface)
        #endif
    }

    private func refreshDevices() async {
        guard coordinator.isSignedIn else { return }
        do {
            try await coordinator.refreshDevices()
        } catch is CancellationError {
            return
        } catch {
            coordinator.lastError = error.localizedDescription
        }
    }
}

private struct PairedDeviceEntry {
    let selection: PairedDeviceSelection
    let name: String
    let subtitle: String
    let symbol: String
    let isLocalHost: Bool
    let isCurrentDevice: Bool

    @MainActor
    init?(coordinator: AppCoordinator, selection: PairedDeviceSelection) {
        self.selection = selection
        switch selection {
        case .host(let id):
            guard let host = coordinator.hosts.first(where: { $0.id == id }) else { return nil }
            name = host.name
            isLocalHost = coordinator.localPairedHostIDs.contains(id)
            isCurrentDevice = false
            symbol = isLocalHost ? "laptopcomputer" : "terminal"
            subtitle = isLocalHost ? "This Mac" : "Paired host"
        case .device(let id):
            guard let device = coordinator.devices.first(where: { $0.id == id }) else { return nil }
            name = device.name
            isLocalHost = false
            isCurrentDevice = id == coordinator.deviceID
            let platform: String
            switch device.platform {
            case .macos: (platform, symbol) = ("macOS", "laptopcomputer")
            case .ios: (platform, symbol) = ("iOS", "iphone")
            case .ipados: (platform, symbol) = ("iPadOS", "ipad")
            default: (platform, symbol) = ("Apple", "apple.logo")
            }
            subtitle = isCurrentDevice ? "\(platform) · This Device" : platform
        }
    }

    var idLabel: String { selection.isHost ? "Host ID" : "Device ID" }
    var revokeLabel: String { selection.isHost ? "Revoke Host…" : "Revoke Device…" }
    var confirmationTitle: String { isCurrentDevice ? "Revoke this device?" : "Revoke \(name)?" }
    var confirmationMessage: String {
        if isCurrentDevice { return "You’ll be signed out here and any active session will stop." }
        return "\(name) will stop receiving requests immediately."
    }
}

public struct DeviceDetailsView: View {
    private let coordinator: AppCoordinator
    private let selection: PairedDeviceSelection
    private let confirmation: Bool
    private let onShowConfirmation: (() -> Void)?
    private let onCancelConfirmation: (() -> Void)?
    private let onRevoked: () -> Void
    @State private var showConfirmation = false
    @State private var isRevoking = false
    @State private var copySucceeded = false
    @State private var error: String?

    public init(
        coordinator: AppCoordinator,
        selection: PairedDeviceSelection,
        confirmation: Bool = false,
        onShowConfirmation: (() -> Void)? = nil,
        onCancelConfirmation: (() -> Void)? = nil,
        onRevoked: @escaping () -> Void
    ) {
        self.coordinator = coordinator
        self.selection = selection
        self.confirmation = confirmation
        self.onShowConfirmation = onShowConfirmation
        self.onCancelConfirmation = onCancelConfirmation
        self.onRevoked = onRevoked
        #if DEBUG && os(iOS)
        _showConfirmation = State(initialValue: CaptureScenario.current?.scene == "revoke")
        #endif
    }

    public var body: some View {
        if let entry = PairedDeviceEntry(coordinator: coordinator, selection: selection) {
            if let error {
                StatusBanner(tone: .error, message: error, onDismiss: { self.error = nil })
            }
            if confirmation || showConfirmation {
                PreferenceGroup(entry.confirmationTitle) {
                    Text(entry.confirmationMessage)
                        .foregroundStyle(.secondary)
                        .preferenceRow()
                    Button("Cancel") {
                        if let onCancelConfirmation { onCancelConfirmation() }
                        else { showConfirmation = false }
                    }
                    .disabled(isRevoking)
                    .preferenceRow()
                    Button(entry.isCurrentDevice ? "Revoke & Sign Out" : "Revoke", role: .destructive) {
                        revoke(entry)
                    }
                    .disabled(isRevoking)
                    .preferenceRow()
                }
            } else {
                PreferenceGroup(entry.name) {
                    Label(entry.subtitle, systemImage: entry.symbol)
                        .preferenceRow()
                    VStack(alignment: .leading, spacing: 4) {
                        Text(entry.idLabel)
                        Text(selection.id)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    .preferenceRow()
                    Button(copySucceeded ? "Copied \(entry.idLabel)" : "Copy \(entry.idLabel)") {
                        copySucceeded = copyPreferenceText(selection.id)
                        if !copySucceeded { error = "Couldn’t copy the \(entry.idLabel)." }
                    }
                    .preferenceRow()
                    #if os(macOS)
                    if selection.isHost {
                        Button(entry.isLocalHost ? "Unmark as This Mac" : "Mark as This Mac") {
                            do {
                                try coordinator.setLocalMacHost(selection.id, isLocal: !entry.isLocalHost)
                            } catch {
                                self.error = error.localizedDescription
                            }
                        }
                        .preferenceRow()
                    }
                    #endif
                }
                PreferenceGroup {
                    Button(entry.revokeLabel, role: .destructive) {
                        if let onShowConfirmation { onShowConfirmation() }
                        else { showConfirmation = true }
                    }
                    .preferenceRow()
                }
            }
        } else {
            Text("This \(selection.isHost ? "host" : "device") is no longer available.")
                .foregroundStyle(.secondary)
                .preferenceRow()
        }
    }

    private func revoke(_ entry: PairedDeviceEntry) {
        guard !isRevoking else { return }
        isRevoking = true
        error = nil
        Task {
            defer { isRevoking = false }
            do {
                try await coordinator.revokeDeviceOrHost(id: entry.selection.id)
                onRevoked()
            } catch is CancellationError {
                return
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
