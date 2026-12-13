import AgentAccessProtocol
import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct DevicesView: View {
    @Bindable private var coordinator: AppCoordinator
    private let onAddHost: (() -> Void)?

    @State private var pendingRevokeID: String?
    @State private var pendingRevokeName: String = ""
    @State private var pendingRevokeIsCurrentDevice: Bool = false

    public init(
        coordinator: AppCoordinator,
        onAddHost: (() -> Void)? = nil
    ) {
        self.coordinator = coordinator
        self.onAddHost = onAddHost
    }

    public var body: some View {
        List {
            if let error = coordinator.lastError {
                Section {
                    StatusBanner(
                        tone: .error,
                        message: error,
                        onDismiss: { coordinator.clearError() }
                    )
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            Section("Hosts") {
                if coordinator.hosts.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("No paired hosts yet. Run `agent-access init` on a machine to pair it.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)

                        if let onAddHost {
                            Button("Pair a Host", action: onAddHost)
                                .buttonStyle(PrimaryActionButtonStyle(compact: true))
                        }
                    }
                    .padding(.vertical, 4)
                } else {
                    ForEach(coordinator.hosts, id: \.id) { host in
                        HStack(spacing: 12) {
                            Image(systemName: "terminal")
                                .font(.body)
                                .foregroundStyle(.secondary)
                                .frame(width: 22)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(host.name)
                                    .font(.body.weight(.medium))
                                    .lineLimit(1)

                                Text(coordinator.localPairedHostIDs.contains(host.id) ? "This Mac" : "Paired host")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            Spacer(minLength: 8)

                            Button("Revoke", role: .destructive) {
                                pendingRevokeID = host.id
                                pendingRevokeName = host.name
                                pendingRevokeIsCurrentDevice = false
                            }
                            .buttonStyle(.borderless)
                            .font(.subheadline)
                            .foregroundStyle(.red)
                        }
                        .contextMenu {
                            if coordinator.platform == .macos {
                                let isLocal = coordinator.localPairedHostIDs.contains(host.id)
                                Button {
                                    do {
                                        try coordinator.setLocalMacHost(host.id, isLocal: !isLocal)
                                    } catch {
                                        coordinator.lastError = error.localizedDescription
                                    }
                                } label: {
                                    Label(
                                        isLocal ? "Unmark as This Mac" : "Mark as This Mac",
                                        systemImage: isLocal ? "laptopcomputer.slash" : "laptopcomputer"
                                    )
                                }
                            }
                            Button {
                                copyID(host.id)
                            } label: {
                                Label("Copy Host ID", systemImage: "doc.on.doc")
                            }
                        }
                    }
                }
            }

            Section("Your Devices") {
                if coordinator.devices.isEmpty {
                    Text("No registered Apple devices.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(coordinator.devices, id: \.id) { device in
                        let isCurrent = device.id == coordinator.deviceID
                        HStack(spacing: 12) {
                            Image(systemName: platformSymbol(device.platform))
                                .font(.body)
                                .foregroundStyle(.secondary)
                                .frame(width: 22)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(device.name)
                                    .font(.body.weight(.medium))
                                    .lineLimit(1)

                                HStack(spacing: 6) {
                                    Text(platformLabel(device.platform))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .fixedSize()

                                    if isCurrent {
                                        Text("This Device")
                                            .font(.caption2.weight(.medium))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.accentColor.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.tint)
                                            .fixedSize()
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            Button("Revoke", role: .destructive) {
                                pendingRevokeID = device.id
                                pendingRevokeName = device.name
                                pendingRevokeIsCurrentDevice = isCurrent
                            }
                            .buttonStyle(.borderless)
                            .font(.subheadline)
                            .foregroundStyle(.red)
                            .fixedSize()
                        }
                        .contextMenu {
                            Button {
                                copyID(device.id)
                            } label: {
                                Label("Copy Device ID", systemImage: "doc.on.doc")
                            }
                        }
                    }
                }
            }
        }
        .navigationTitle("Devices")
        .task {
            guard coordinator.isSignedIn else { return }
            do {
                try await coordinator.refreshDevices()
            } catch is CancellationError {
                // Ignore task cancellation.
            } catch {
                coordinator.lastError = error.localizedDescription
            }
        }
        .refreshable {
            do {
                try await coordinator.refreshDevices()
            } catch is CancellationError {
                // Ignore task cancellation.
            } catch {
                coordinator.lastError = error.localizedDescription
            }
        }
        .confirmationDialog(
            pendingRevokeIsCurrentDevice
                ? "Revoke this device?"
                : "Revoke \(pendingRevokeName)?",
            isPresented: Binding(
                get: { pendingRevokeID != nil },
                set: { if !$0 { pendingRevokeID = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button(pendingRevokeIsCurrentDevice ? "Revoke & Sign Out" : "Revoke", role: .destructive) {
                guard let id = pendingRevokeID else { return }
                pendingRevokeID = nil
                Task {
                    do {
                        try await coordinator.revokeDeviceOrHost(id: id)
                    } catch is CancellationError {
                        // Ignore task cancellation.
                    } catch {
                        coordinator.lastError = error.localizedDescription
                    }
                }
            }
            Button("Cancel", role: .cancel) {
                pendingRevokeID = nil
            }
        } message: {
            if pendingRevokeIsCurrentDevice {
                Text("You will be signed out on this device and any active session will stop.")
            } else {
                Text("\(pendingRevokeName) will stop receiving requests immediately.")
            }
        }
    }

    private func platformLabel(_ platform: Agentaccess_V1_DevicePlatform) -> String {
        switch platform {
        case .macos: return "macOS"
        case .ios: return "iOS"
        case .ipados: return "iPadOS"
        default: return "Apple"
        }
    }

    private func platformSymbol(_ platform: Agentaccess_V1_DevicePlatform) -> String {
        switch platform {
        case .macos: return "laptopcomputer"
        case .ios: return "iphone"
        case .ipados: return "ipad"
        default: return "apple.logo"
        }
    }

    private func copyID(_ value: String) {
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = value
        #endif
    }
}
