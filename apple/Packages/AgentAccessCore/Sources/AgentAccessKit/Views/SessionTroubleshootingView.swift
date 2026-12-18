import SwiftUI
#if os(macOS)
import AppKit
#endif

public struct SessionTroubleshootingView: View {
    @Bindable private var coordinator: AppCoordinator
    public let session: ActiveLiveSession
    public let forwarderError: String?

    @State private var isExpanded = false
    @State private var pastedLoopbackURL = ""
    @State private var pastedForwardStatus: String?
    @State private var pastedForwardError: String?
    @State private var isForwardingPastedURL = false
    #if os(iOS)
    @State private var showClearBrowserConfirmation = false
    #endif

    public init(
        coordinator: AppCoordinator,
        session: ActiveLiveSession,
        forwarderError: String? = nil
    ) {
        self.coordinator = coordinator
        self.session = session
        self.forwarderError = forwarderError
    }

    private var isLocalMacHost: Bool {
        coordinator.isRequestFromLocalMac(session.request)
    }

    private var effectiveForwarderError: String? {
        forwarderError ?? session.errorMessage
    }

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
        let shouldShow = Self.shouldShow(
            for: session,
            isLocalMacHost: isLocalMacHost,
            hasForwarderError: effectiveForwarderError != nil
        )

        Group {
            if shouldShow {
                disclosureContent
            }
        }
        .onAppear {
            if effectiveForwarderError != nil {
                isExpanded = true
            }
        }
        .onChange(of: session.sessionInstanceID) { _, _ in
            resetState()
        }
        .onChange(of: session.isCompleted) { _, completed in
            if completed {
                resetState()
            }
        }
        .onChange(of: session.isFailed) { _, failed in
            if failed {
                resetState()
            }
        }
        .onChange(of: effectiveForwarderError) { _, newError in
            if newError != nil {
                isExpanded = true
            }
        }
    }

    private var disclosureContent: some View {
        let content = DisclosureGroup("Trouble signing in?", isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 10) {
                Text("If the browser shows an error after signing in, copy its address (starting with http://localhost or http://127.0.0.1) and paste it here.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 8) {
                    TextField("http://localhost:8080/callback?code=…", text: $pastedLoopbackURL)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption.monospaced())
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        #endif
                        .disabled(isForwardingPastedURL)
                        .onSubmit {
                            submitFallbackLoopbackURL()
                        }

                    pasteControl

                    Button("Send") {
                        submitFallbackLoopbackURL()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(
                        isForwardingPastedURL ||
                            pastedLoopbackURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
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
                Button("Clear Browser Data…") {
                    showClearBrowserConfirmation = true
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.top, 2)
                #endif
            }
            .padding(.top, 8)
        }
        .font(.caption.weight(.medium))
        .foregroundStyle(.secondary)

        #if os(iOS)
        return content.confirmationDialog(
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
        #else
        return content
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

    private func resetState() {
        isExpanded = false
        #if os(iOS)
        showClearBrowserConfirmation = false
        #endif
        pastedLoopbackURL = ""
        pastedForwardStatus = nil
        pastedForwardError = nil
        isForwardingPastedURL = false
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
