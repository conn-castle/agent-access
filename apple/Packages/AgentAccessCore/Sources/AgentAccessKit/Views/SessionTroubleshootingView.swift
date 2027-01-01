import SwiftUI
#if os(macOS)
import AppKit
#endif

public struct SessionTroubleshootingView: View {
    let coordinator: AppCoordinator
    let session: ActiveLiveSession
    let forwarderError: String?

    @State private var isExpanded = false
    @State private var pastedLoopbackURL = ""
    @State private var pastedForwardStatus: String?
    @State private var pastedForwardError: String?
    @State private var isForwardingPastedURL = false
    #if os(iOS)
    @State private var showClearBrowserConfirmation = false
    #endif

    public static func shouldShow(
        for session: ActiveLiveSession,
        isLocalMacHost: Bool,
        hasForwarderError: Bool
    ) -> Bool {
        guard !session.isCompleted,
              !session.isFailed,
              !session.links.isEmpty,
              !isLocalMacHost else {
            return false
        }
        let detectedCodes = URLUtilities.extractDeviceCodes(from: session.terminalText)
        return detectedCodes.isEmpty || hasForwarderError
    }

    public var body: some View {
        Button {
            isExpanded = true
        } label: {
            Text("Trouble signing in?")
                .multilineTextAlignment(.leading)
                .requestTouchTarget()
        }
        .buttonStyle(.borderless)
        .font(.caption.weight(.medium))
        .foregroundStyle(.tint)
        .accessibilityIdentifier("session.troubleshooting")
        .popover(isPresented: $isExpanded) {
            ScrollView {
                recoveryControls
                    .padding(16)
            }
            .frame(idealWidth: 360, maxWidth: 440)
            #if os(macOS)
            .frame(minWidth: 320, idealHeight: 205, maxHeight: 315)
            #endif
        }
        .onChange(of: forwarderError, initial: true) { _, error in
            if error != nil { isExpanded = true }
        }
    }

    private var recoveryControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Trouble signing in?")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                Button {
                    isExpanded = false
                } label: {
                    Text("Done").requestTouchTarget()
                }
                .buttonStyle(.borderless)
                .accessibilityIdentifier("session.troubleshooting.done")
            }

            Text("If the browser shows an error after signing in, copy its address (starting with http://localhost or http://127.0.0.1) and paste it here.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            TextField("http://localhost:8080/callback?code=…", text: $pastedLoopbackURL)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
                .autocorrectionDisabled()
                #if os(iOS)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(isForwardingPastedURL)
                .onSubmit(submitFallbackLoopbackURL)
                .accessibilityIdentifier("session.troubleshooting.url")

            HStack(spacing: 8) {
                pasteControl

                Spacer()

                Button(action: submitFallbackLoopbackURL) {
                    Text("Send").requestTouchTarget()
                }
                .buttonStyle(.bordered)
                .disabled(
                    isForwardingPastedURL ||
                        pastedLoopbackURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
                .accessibilityIdentifier("session.troubleshooting.send")
            }

            if let status = pastedForwardStatus {
                Text(status)
                    .font(.caption)
                    .foregroundStyle(.green)
            }
            if let error = pastedForwardError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            #if os(iOS)
            Button {
                showClearBrowserConfirmation = true
            } label: {
                Text("Clear Browser Data…").requestTouchTarget()
            }
            .buttonStyle(.borderless)
            .font(.caption)
            .foregroundStyle(.secondary)
            #endif
        }

        #if os(iOS)
        .confirmationDialog(
            "Clear browser sign-in data?",
            isPresented: $showClearBrowserConfirmation,
            titleVisibility: .visible
        ) {
            Button("Clear Browser Data", role: .destructive) {
                Task {
                    await coordinator.clearBrowserSession()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This stops any active redirect listener and clears Safari sign-in cookies used by Agent Access so you can sign in with a different account.")
        }
        #endif
    }

    @ViewBuilder
    private var pasteControl: some View {
        #if os(iOS)
        PasteButton(payloadType: String.self) { items in
            if let first = items.first {
                pastedLoopbackURL = first.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        .labelStyle(.iconOnly)
        #elseif os(macOS)
        Button {
            if let value = NSPasteboard.general.string(forType: .string) {
                pastedLoopbackURL = value.trimmingCharacters(in: .whitespacesAndNewlines)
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

    private func submitFallbackLoopbackURL() {
        guard !isForwardingPastedURL else { return }
        let rawURL = pastedLoopbackURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawURL.isEmpty else { return }

        pastedForwardStatus = nil
        pastedForwardError = nil
        isForwardingPastedURL = true
        let hostName = session.request.hostName

        Task {
            defer { isForwardingPastedURL = false }
            do {
                let response = try await coordinator.submitPastedLoopbackURL(rawURL)
                let errText = response.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines)
                if !errText.isEmpty {
                    pastedForwardError = errText
                } else {
                    pastedForwardStatus = "Sent to \(hostName)."
                    pastedLoopbackURL = ""
                }
            } catch is CancellationError {
                return
            } catch {
                pastedForwardError = error.localizedDescription
            }
        }
    }
}
