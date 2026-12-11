import AgentAccessProtocol
import SwiftUI

public struct DevicesView: View {
    @Bindable private var coordinator: AppCoordinator

    @State private var pendingRevokeID: String?
    @State private var pendingRevokeName: String = ""

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        List {
            if let error = coordinator.lastError {
                Section {
                    Text(error)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }

            Section("Paired Hosts") {
                if coordinator.hosts.isEmpty {
                    Text("No paired hosts yet. Use Add Host to pair a CLI machine.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(coordinator.hosts, id: \.id) { host in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(host.name)
                                    .font(.headline)
                                Text(coordinator.localPairedHostIDs.contains(host.id) ? "Local Mac • \(host.id)" : host.id)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Revoke", role: .destructive) {
                                pendingRevokeID = host.id
                                pendingRevokeName = host.name
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }
            }

            Section("Apple Devices") {
                if coordinator.devices.isEmpty {
                    Text("No registered Apple devices.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(coordinator.devices, id: \.id) { device in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(device.name)
                                        .font(.headline)
                                    if device.id == coordinator.deviceID {
                                        Text("This Device")
                                            .font(.caption2.weight(.medium))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(.blue.opacity(0.15), in: Capsule())
                                            .foregroundStyle(.blue)
                                    }
                                }
                                Text("\(platformLabel(device.platform)) • \(device.id)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Revoke", role: .destructive) {
                                pendingRevokeID = device.id
                                pendingRevokeName = device.name
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }
            }
        }
        .navigationTitle("Devices")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    Task {
                        do {
                            try await coordinator.refreshDevices()
                        } catch is CancellationError {
                            // Ignore task cancellation.
                        } catch {
                            coordinator.lastError = error.localizedDescription
                        }
                    }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
            }
        }
        .confirmationDialog(
            "Revoke \(pendingRevokeName)?",
            isPresented: Binding(
                get: { pendingRevokeID != nil },
                set: { if !$0 { pendingRevokeID = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Revoke", role: .destructive) {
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
            Text("This device or host will immediately lose access and active sessions will terminate.")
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
}
