import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct LiveSessionView<TroubleshootingContent: View>: View {
    public let session: ActiveLiveSession
    public let isLocalMacHost: Bool
    public let onSendStdin: (String) async throws -> Void
    public let onOpenLink: (CapturedLink) async -> Bool
    public let onClearBrowserSession: (() -> Void)?
    public let onAbort: () -> Void
    public let onDismissCompleted: () -> Void
    public let onDismissFailed: () -> Void
    public let onRetryFailed: (() -> Void)?
    public let onDismissError: (() -> Void)?
    private let troubleshootingContent: TroubleshootingContent

    @Environment(\.colorScheme) private var colorScheme

    @State private var stdinText = ""
    @State private var isSendingStdin = false
    @State private var localError: String?
    @State private var copiedCode: String?
    @State private var copyResetTask: Task<Void, Never>?
    @State private var autoSentEnterTextLength: Int?
    @State private var expandCommand = false

    public init(
        session: ActiveLiveSession,
        isLocalMacHost: Bool = false,
        onSendStdin: @escaping (String) async throws -> Void,
        onOpenLink: @escaping (CapturedLink) async -> Bool,
        onClearBrowserSession: (() -> Void)? = nil,
        onAbort: @escaping () -> Void,
        onDismissCompleted: @escaping () -> Void,
        onDismissFailed: @escaping () -> Void = {},
        onRetryFailed: (() -> Void)? = nil,
        onDismissError: (() -> Void)? = nil,
        @ViewBuilder troubleshootingContent: () -> TroubleshootingContent = { EmptyView() }
    ) {
        self.session = session
        self.isLocalMacHost = isLocalMacHost
        self.onSendStdin = onSendStdin
        self.onOpenLink = onOpenLink
        self.onClearBrowserSession = onClearBrowserSession
        self.onAbort = onAbort
        self.onDismissCompleted = onDismissCompleted
        self.onDismissFailed = onDismissFailed
        self.onRetryFailed = onRetryFailed
        self.onDismissError = onDismissError
        self.troubleshootingContent = troubleshootingContent()
    }

    public static func showsAutomaticCallbackForwarding(
        for session: ActiveLiveSession,
        primaryLink: CapturedLink,
        isLocalMacHost: Bool
    ) -> Bool {
        guard !isLocalMacHost else { return false }
        if primaryLink.hasLoopbackRedirect {
            return true
        }
        return !LoopbackForwarder.resolveTargets(
            for: primaryLink.url,
            discoveredTargets: session.discoveredLoopbackTargets
        ).isEmpty
    }

    private var detectedDeviceCodes: [String] {
        URLUtilities.extractDeviceCodes(from: session.terminalText)
    }

    private var hasHeroAction: Bool {
        !detectedDeviceCodes.isEmpty || !session.links.isEmpty
    }

    private var activeErrorMessage: String? {
        localError ?? session.errorMessage
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerView

            if session.isCompleted {
                completedBody
            } else if session.isFailed {
                failedBody
            } else {
                activeBody
            }
        }
        .padding(16)
        .onChange(of: session.sessionInstanceID) { _, _ in
            stdinText = ""
            localError = nil
            copiedCode = nil
            autoSentEnterTextLength = nil
            expandCommand = false
        }
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    // MARK: - Header

    private var headerView: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Label(session.request.hostName, systemImage: "terminal")
                    .font(.headline)
                    .lineLimit(1)

                if session.isTestSession {
                    Text("Test")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.secondary.opacity(0.15), in: Capsule())
                        .foregroundStyle(.secondary)
                }

                Spacer(minLength: 8)

                expiryView
            }

            Text(session.request.commandDisplay)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(expandCommand ? nil : 2)
                .textSelection(.enabled)
                .onTapGesture {
                    expandCommand.toggle()
                }
        }
    }

    @ViewBuilder
    private var expiryView: some View {
        if session.isCompleted {
            Label("Signed in", systemImage: "checkmark.circle.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.green)
        } else if session.isFailed {
            let label = session.failedExitCode.map { "Exited (\($0))" } ?? "Disconnected"
            Label(label, systemImage: "exclamationmark.triangle.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.red)
        } else if let expiresAt = session.expiresAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = Int(expiresAt.timeIntervalSince(context.date).rounded(.down))
                let color: Color = remaining <= 30 ? .red : (remaining <= 120 ? .orange : .secondary)
                Label(
                    "Expires in \(URLUtilities.formatCountdown(remainingSeconds: remaining))",
                    systemImage: "timer"
                )
                .font(.caption.monospacedDigit())
                .foregroundStyle(color)
            }
        }
    }

    // MARK: - Completed Body

    private var completedSummaryLine: String? {
        session.terminalText
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .last(where: { !$0.isEmpty })
    }

    private var completedBody: some View {
        VStack(spacing: 14) {
            Spacer(minLength: 8)

            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 44))
                .foregroundStyle(.green)

            VStack(spacing: 4) {
                Text("Signed in")
                    .font(.title3.bold())

                Text("\(session.request.hostName) can continue.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            if let summary = completedSummaryLine {
                Text(summary)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            Spacer(minLength: 8)

            HStack {
                Spacer()
                Button("Done", action: onDismissCompleted)
                    .buttonStyle(PrimaryActionButtonStyle(compact: true))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Failed Body

    @ViewBuilder
    private var failedBody: some View {
        StatusBanner(
            tone: .error,
            message: session.failureMessage ?? "The login session ended unexpectedly."
        )

        terminalBox

        HStack {
            Button("Back", action: onDismissFailed)
                .buttonStyle(.bordered)

            Spacer()

            if let onRetryFailed {
                Button("Try Again", action: onRetryFailed)
                    .buttonStyle(PrimaryActionButtonStyle(compact: true))
            }
        }
    }

    // MARK: - Active Body

    @ViewBuilder
    private var activeBody: some View {
        if hasHeroAction {
            heroActionSection
        }

        if let activeErrorMessage {
            StatusBanner(
                tone: .error,
                message: activeErrorMessage,
                onDismiss: {
                    localError = nil
                    onDismissError?()
                }
            )
        }

        terminalBox

        stdinRow

        footerRow
    }

    @ViewBuilder
    private var heroActionSection: some View {
        let codes = detectedDeviceCodes
        let links = session.links

        if codes.count == 1, let code = codes.first {
            // Single device code: hero code card + one primary action.
            VStack(spacing: 10) {
                HStack(alignment: .center, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("One-time code")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Text(code)
                            .font(.system(.title2, design: .monospaced).weight(.semibold))
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                    }

                    Spacer(minLength: 8)

                    Button {
                        if !copyToClipboard(code) {
                            localError = "Unable to copy code to clipboard."
                        }
                    } label: {
                        Label(
                            copiedCode == code ? "Copied" : "Copy",
                            systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                        )
                        .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .accessibilityLabel("Copy code \(code)")
                }

                if links.count == 1, let primaryLink = links.first {
                    Button {
                        guard copyToClipboard(code) else {
                            localError = "Unable to copy code to clipboard."
                            return
                        }
                        Task {
                            await openLinkAndUnblockIfNeeded(primaryLink)
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: copiedCode == code ? "checkmark" : "safari")
                            Text("Copy & Open \(primaryLink.domain)")
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                    .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))
                } else {
                    Button {
                        if !copyToClipboard(code) {
                            localError = "Unable to copy code to clipboard."
                        }
                    } label: {
                        Label(
                            copiedCode == code ? "Code Copied" : "Copy Code",
                            systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                        )
                    }
                    .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))

                    if !links.isEmpty {
                        extraLinkChips(links)
                    }
                }
            }
            .padding(12)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.accentColor.opacity(colorScheme == .dark ? 0.14 : 0.08))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.accentColor.opacity(0.22), lineWidth: 1)
            )
        } else if codes.isEmpty, let primaryLink = links.first {
            // OAuth / browser link without a device code: prominent Open button.
            VStack(alignment: .leading, spacing: 6) {
                Button {
                    Task {
                        await openLinkAndUnblockIfNeeded(primaryLink)
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "safari")
                        Text("Open \(primaryLink.domain)")
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))

                if Self.showsAutomaticCallbackForwarding(
                    for: session,
                    primaryLink: primaryLink,
                    isLocalMacHost: isLocalMacHost
                ) {
                    Label("Sign-in callback forwards automatically.", systemImage: "arrow.left.arrow.right")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if links.count > 1 {
                    extraLinkChips(Array(links.dropFirst()))
                }
            }
        } else {
            // Multiple codes: list each code and each link explicitly without mis-pairing.
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(codes, id: \.self) { code in
                        Button {
                            _ = copyToClipboard(code)
                        } label: {
                            Label(
                                copiedCode == code ? "Copied \(code)" : "Copy \(code)",
                                systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                            )
                            .font(.caption.weight(.medium))
                        }
                        .buttonStyle(.bordered)
                    }

                    ForEach(links) { link in
                        Button {
                            Task {
                                await openLinkAndUnblockIfNeeded(link)
                            }
                        } label: {
                            Label(link.domain, systemImage: "safari")
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .buttonStyle(.bordered)
                    }
                }
            }
        }
    }

    private func extraLinkChips(_ extraLinks: [CapturedLink]) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(extraLinks) { link in
                    Button {
                        Task {
                            await openLinkAndUnblockIfNeeded(link)
                        }
                    } label: {
                        Label(link.domain, systemImage: "safari")
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }

    private var terminalBox: some View {
        let fill: Color = colorScheme == .dark ? Color.white.opacity(0.06) : Color.primary.opacity(0.05)
        let border: Color = Color.primary.opacity(colorScheme == .dark ? 0.14 : 0.10)

        return ScrollViewReader { proxy in
            ScrollView {
                Text(session.terminalText.isEmpty ? "Starting command…" : session.terminalText)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(session.terminalText.isEmpty ? .secondary : .primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .id("terminal-bottom")
            }
            .frame(minHeight: 48, maxHeight: .infinity)
            .background(fill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(border, lineWidth: 1)
            )
            .onChange(of: session.terminalText) { _, _ in
                proxy.scrollTo("terminal-bottom", anchor: .bottom)
            }
        }
    }

    private var stdinRow: some View {
        HStack(spacing: 8) {
            TextField("Reply to prompt…", text: $stdinText)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(isSendingStdin)
                .onSubmit {
                    sendInput()
                }

            if hasHeroAction {
                Button(stdinText.isEmpty ? "Send ↵" : "Send") {
                    sendInput()
                }
                .buttonStyle(.bordered)
                .disabled(isSendingStdin)
            } else {
                Button(stdinText.isEmpty ? "Send ↵" : "Send") {
                    sendInput()
                }
                .buttonStyle(PrimaryActionButtonStyle(compact: true))
                .disabled(isSendingStdin)
            }
        }
    }

    private var footerRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            troubleshootingContent

            HStack {
                if TroubleshootingContent.self == EmptyView.self, let onClearBrowserSession {
                    Button("Clear Browser Data", action: onClearBrowserSession)
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Button("Stop", role: .destructive, action: onAbort)
                    #if os(macOS)
                    .buttonStyle(PrimaryActionButtonStyle(compact: true))
                    #else
                    .buttonStyle(.bordered)
                    #endif
            }
        }
    }

    // MARK: - Actions

    private func openLinkAndUnblockIfNeeded(_ link: CapturedLink) async {
        localError = nil
        let targetSessionID = session.sessionInstanceID
        let opened = await onOpenLink(link)
        guard opened else { return }
        guard session.sessionInstanceID == targetSessionID, !session.isCompleted else { return }
        if URLUtilities.isAwaitingEnterToOpenBrowser(terminalText: session.terminalText),
           autoSentEnterTextLength != session.terminalText.count {
            autoSentEnterTextLength = session.terminalText.count
            do {
                try await onSendStdin("\r")
            } catch is CancellationError {
                return
            } catch {
                localError = error.localizedDescription
            }
        }
    }

    @discardableResult
    private func copyToClipboard(_ value: String) -> Bool {
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        guard pb.setString(value, forType: .string) else {
            return false
        }
        #elseif os(iOS)
        UIPasteboard.general.string = value
        #endif
        copiedCode = value
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(4))
            if !Task.isCancelled && copiedCode == value {
                copiedCode = nil
            }
        }
        return true
    }

    private func sendInput() {
        guard !isSendingStdin else { return }
        let payload = stdinText + "\r"
        isSendingStdin = true
        localError = nil
        Task {
            defer { isSendingStdin = false }
            do {
                try await onSendStdin(payload)
                stdinText = ""
            } catch is CancellationError {
                return
            } catch {
                localError = error.localizedDescription
            }
        }
    }
}
