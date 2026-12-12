import AgentAccessProtocol
import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct AddHostView: View {
    @Bindable private var coordinator: AppCoordinator
    private let onScanQR: (() -> Void)?
    private let onPaired: ((Agentaccess_V1_HostRecord) -> Void)?
    @Binding private var externalPairingInput: String?

    @State private var pairingInput = ""
    @State private var isLocalMacHost = false
    @State private var pairedHost: Agentaccess_V1_HostRecord?
    @State private var localError: String?

    public init(
        coordinator: AppCoordinator,
        onScanQR: (() -> Void)? = nil,
        onPaired: ((Agentaccess_V1_HostRecord) -> Void)? = nil,
        externalPairingInput: Binding<String?> = .constant(nil)
    ) {
        self.coordinator = coordinator
        self.onScanQR = onScanQR
        self.onPaired = onPaired
        self._externalPairingInput = externalPairingInput
    }

    public var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    Text("On the machine where your agent runs, run:")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    Text("agent-access init")
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .padding(.vertical, 2)

                if let onScanQR {
                    Button {
                        localError = nil
                        pairedHost = nil
                        onScanQR()
                    } label: {
                        Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                    }
                    .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))
                    .disabled(coordinator.isBusy)
                }
            }

            Section {
                HStack(spacing: 8) {
                    TextField(
                        "Pairing code",
                        text: $pairingInput,
                        prompt: Text("XXXX-XXXX-XXXX-XXXX-XXXX")
                    )
                    .labelsHidden()
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    #if os(macOS)
                    .textFieldStyle(.roundedBorder)
                    #elseif os(iOS)
                    .textInputAutocapitalization(.characters)
                    #endif
                    .onSubmit {
                        if !pairingInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            approve()
                        }
                    }

                    pasteControl
                }

                if coordinator.platform == .macos {
                    Toggle("This Mac is the host", isOn: $isLocalMacHost)
                }
            } header: {
                Text(onScanQR != nil ? "Or enter pairing code" : "Pairing code")
            } footer: {
                if coordinator.platform == .macos {
                    Text("Turn on if you ran agent-access init on this Mac (skips loopback forwarding).")
                }
            }

            if let localError {
                Section {
                    StatusBanner(
                        tone: .error,
                        message: localError,
                        onDismiss: { self.localError = nil }
                    )
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            if let pairedHost {
                Section {
                    StatusBanner(
                        tone: .success,
                        message: "\(pairedHost.name) is paired."
                    )
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            }

            Section {
                Button {
                    approve()
                } label: {
                    if coordinator.isBusy {
                        HStack(spacing: 8) {
                            ProgressView()
                                .controlSize(.small)
                                .tint(.white)
                            Text("Pairing…")
                        }
                    } else {
                        Text("Pair Host")
                    }
                }
                .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))
                .disabled(
                    coordinator.isBusy ||
                        pairingInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Add Host")
        .onChange(of: externalPairingInput) { _, newValue in
            guard let code = newValue, !code.isEmpty else { return }
            externalPairingInput = nil
            submitScannedURI(code)
        }
    }

    @ViewBuilder
    private var pasteControl: some View {
        #if os(iOS)
        PasteButton(payloadType: String.self) { items in
            if let first = items.first {
                pairingInput = first.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        .labelStyle(.iconOnly)
        #elseif os(macOS)
        Button {
            if let value = NSPasteboard.general.string(forType: .string) {
                pairingInput = value.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        } label: {
            Image(systemName: "doc.on.clipboard")
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .help("Paste from clipboard")
        .accessibilityLabel("Paste from clipboard")
        #endif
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
                onPaired?(host)
            } catch is CancellationError {
                return
            } catch {
                localError = error.localizedDescription
            }
        }
    }
}
