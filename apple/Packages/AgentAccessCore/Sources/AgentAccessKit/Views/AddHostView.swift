import AgentAccessProtocol
import SwiftUI

public struct AddHostView: View {
    @Bindable private var coordinator: AppCoordinator
    private let onScanQR: (() -> Void)?

    @State private var pairingInput = ""
    @State private var isLocalMacHost = false
    @State private var pairedHost: Agentaccess_V1_HostRecord?
    @State private var localError: String?

    public init(coordinator: AppCoordinator, onScanQR: (() -> Void)? = nil) {
        self.coordinator = coordinator
        self.onScanQR = onScanQR
    }

    public var body: some View {
        Form {
            Section("Pairing Code or QR URI") {
                TextField("XXXX-XXXX-XXXX-XXXX-XXXX or agent-access://pair?code=...", text: $pairingInput)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.characters)
                    #endif

                if let onScanQR {
                    Button {
                        onScanQR()
                    } label: {
                        Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                    }
                }

                if coordinator.platform == .macos {
                    Toggle("This host is this Mac (skip loopback forwarding)", isOn: $isLocalMacHost)
                }
            }

            if let localError {
                Section {
                    Text(localError)
                        .foregroundStyle(.red)
                        .font(.footnote)
                }
            }

            if let pairedHost {
                Section {
                    Label("Paired host \(pairedHost.name) (\(pairedHost.id))", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                }
            }

            Section {
                Button {
                    approve()
                } label: {
                    if coordinator.isBusy {
                        ProgressView()
                    } else {
                        Text("Approve Host Pairing")
                    }
                }
                .disabled(
                    coordinator.isBusy ||
                        pairingInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .navigationTitle("Add Host")
    }

    public func submitScannedURI(_ uri: String) {
        pairingInput = uri
        approve()
    }

    private func approve() {
        localError = nil
        pairedHost = nil
        let input = pairingInput
        let localMac = isLocalMacHost
        Task {
            do {
                let host = try await coordinator.approvePairing(
                    rawCodeOrURI: input,
                    isLocalMacHost: localMac
                )
                pairedHost = host
                pairingInput = ""
            } catch {
                localError = error.localizedDescription
            }
        }
    }
}
