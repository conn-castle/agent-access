import AgentAccessProtocol
import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct AddHostView: View {
    private let coordinator: AppCoordinator
    private let onScanQR: (() -> Void)?
    private let onPaired: ((Agentaccess_V1_HostRecord) -> Void)?
    private let onCancel: (() -> Void)?
    @Binding private var externalPairingInput: String?

    @State private var pairingInput = ""
    @State private var isLocalMacHost = false
    @State private var pairedHost: Agentaccess_V1_HostRecord?
    @State private var localError: String?

    public init(
        coordinator: AppCoordinator,
        onScanQR: (() -> Void)? = nil,
        onPaired: ((Agentaccess_V1_HostRecord) -> Void)? = nil,
        externalPairingInput: Binding<String?> = .constant(nil),
        onCancel: (() -> Void)? = nil
    ) {
        self.coordinator = coordinator
        self.onScanQR = onScanQR
        self.onPaired = onPaired
        self._externalPairingInput = externalPairingInput
        self.onCancel = onCancel
    }

    public var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 12) {
            fields
            HStack {
                if let onCancel {
                    Button("Cancel", action: onCancel)
                        .buttonStyle(RequestPillStyle())
                        .disabled(coordinator.isBusy)
                }
                Spacer()
                pairButton
            }
        }
        .onDisappear {
            pairingInput = ""
            isLocalMacHost = false
            localError = nil
        }
        #else
        Form {
            fields
            Section { pairButton }
        }
        .formStyle(.grouped)
        .navigationTitle("Add Host")
        .onChange(of: externalPairingInput) { _, newValue in
            guard let code = newValue, !code.isEmpty else { return }
            externalPairingInput = nil
            submitScannedURI(code)
        }
        #endif
    }

    @ViewBuilder
    private var fields: some View {
        PreferenceGroup {
            VStack(alignment: .leading, spacing: 8) {
                Text("Run this in Terminal on the host.")
                    .foregroundStyle(.secondary)
                Text("agent-access init")
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
            }
            .preferenceRow()

            if let onScanQR {
                Button {
                    localError = nil
                    pairedHost = nil
                    onScanQR()
                } label: {
                    Label("Scan QR Code", systemImage: "qrcode.viewfinder")
                }
                .disabled(coordinator.isBusy)
                .preferenceRow()
            }
        }

        PreferenceGroup(onScanQR == nil ? "Pairing code" : "Or enter pairing code") {
            HStack(spacing: 8) {
                TextField("Pairing code", text: $pairingInput, prompt: Text("XXXX-XXXX-XXXX-XXXX-XXXX"))
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    #if os(macOS)
                    .textFieldStyle(.roundedBorder)
                    #elseif os(iOS)
                    .textInputAutocapitalization(.characters)
                    #endif
                    .onSubmit(approve)
                    .accessibilityIdentifier("addHost.pairingCode")

                pasteControl
            }
            .preferenceRow()

            #if os(macOS)
            Toggle("This Mac is the host", isOn: $isLocalMacHost)
                .toggleStyle(.switch)
                .preferenceRow()
            #endif
        }

        if let localError {
            StatusBanner(tone: .error, message: localError, onDismiss: { self.localError = nil })
        }
        if let pairedHost {
            StatusBanner(tone: .success, message: "\(pairedHost.name) is paired.")
        }
    }

    private var pairButton: some View {
        Button(action: approve) {
            if coordinator.isBusy {
                ProgressView("Pairing…")
                    .controlSize(.small)
            } else {
                Text("Pair Host")
            }
        }
        .buttonStyle(RequestPillStyle(primary: true))
        .disabled(coordinator.isBusy || trimmedInput.isEmpty)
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
        Button("Paste") {
            if let value = NSPasteboard.general.string(forType: .string) {
                pairingInput = value.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        #endif
    }

    public func submitScannedURI(_ uri: String) {
        pairingInput = uri
        approve(input: uri)
    }

    private var trimmedInput: String {
        pairingInput.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func approve() {
        approve(input: trimmedInput)
    }

    private func approve(input: String) {
        guard !input.isEmpty, !coordinator.isBusy else { return }
        localError = nil
        pairedHost = nil
        let localMac = isLocalMacHost
        Task {
            do {
                let host = try await coordinator.approvePairing(rawCodeOrURI: input, isLocalMacHost: localMac)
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
