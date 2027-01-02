import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

#if os(macOS)
public struct RequestInfoPresented: PreferenceKey {
    public static let defaultValue = false
    public static func reduce(value: inout Bool, nextValue: () -> Bool) {
        value = value || nextValue()
    }
}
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
    private let forwarderError: String?
    private let countdownReferenceDate: Date?
    private let onCopyText: ((String) -> Bool)?
    private let troubleshootingContent: TroubleshootingContent

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    @State private var stdinText = ""
    @State private var isSendingStdin = false
    @State private var localError: String?
    @State private var copiedCode: String?
    @State private var copyResetTask: Task<Void, Never>?
    @State private var autoSentEnterTextLength: Int?
    @State private var expandCommand = false
    @State private var showsRequestInfo = false
    @State private var restoreReplyFocus = false
    @FocusState private var focus: Focus?

    private enum Focus: Hashable { case reply, infoDone }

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
        forwarderError: String? = nil,
        countdownReferenceDate: Date? = nil,
        onCopyText: ((String) -> Bool)? = nil,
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
        self.forwarderError = forwarderError
        self.countdownReferenceDate = countdownReferenceDate
        self.onCopyText = onCopyText
        self.troubleshootingContent = troubleshootingContent()
        #if DEBUG
        _showsRequestInfo = State(initialValue: CaptureScenario.current?.scene == "session.info")
        #endif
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
        localError ?? forwarderError ?? session.errorMessage
    }

    private var isRunning: Bool { !session.isCompleted && !session.isFailed }

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if isRunning {
                activeBody
            } else {
                headerView
                if session.isCompleted {
                    completedBody
                } else {
                    failedBody
                }
            }
        }
        .padding(16)
        #if os(iOS)
        .frame(maxWidth: 690)
        .frame(maxWidth: .infinity)
        .sheet(isPresented: $showsRequestInfo, onDismiss: restoreFocusAfterInfo) {
            NavigationStack {
                ScrollView {
                    requestInfo
                        .frame(maxWidth: 600)
                        .padding(16)
                        .frame(maxWidth: .infinity, alignment: .center)
                }
                .background(Color.requestCanvas)
                .navigationTitle("Request Info")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { showsRequestInfo = false }
                            .accessibilityIdentifier("session.info.done")
                    }
                }
            }
            .onKeyPress(.escape) {
                showsRequestInfo = false
                return .handled
            }
        }
        #endif
        .onChange(of: isRunning) { _, running in
            if !running {
                restoreReplyFocus = false
                showsRequestInfo = false
                focus = nil
            }
        }
        .onChange(of: session.sessionInstanceID) { _, _ in
            stdinText = ""
            localError = nil
            copiedCode = nil
            autoSentEnterTextLength = nil
            expandCommand = false
            restoreReplyFocus = false
            showsRequestInfo = false
            focus = nil
        }
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
            copiedCode = nil
        }
    }

    // MARK: - Header

    private var headerView: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 6) {
                            projectTitle
                            if !session.request.projectDisplay.isEmpty {
                                Text("·  \(session.request.hostName)")
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: true, vertical: false)
                            }
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            projectTitle
                            if !session.request.projectDisplay.isEmpty {
                                Text(session.request.hostName)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    if session.isTestSession {
                        Text("Test session")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer(minLength: 0)

                if isRunning {
                    Button {
                        restoreReplyFocus = focus == .reply
                        focus = nil
                        showsRequestInfo = true
                    } label: {
                        Label("Request info", systemImage: "info.circle")
                            .labelStyle(.iconOnly)
                            .font(.title3)
                            .foregroundStyle(.tint)
                            .requestTouchTarget(minWidth: 44)
                    }
                    .buttonStyle(.borderless)
                    .help("Request info")
                    .accessibilityIdentifier("session.info")
                } else if session.isFailed {
                    let outcome = session.failedExitCode.map { "Exited (\($0))" } ?? "Disconnected"
                    Label(outcome, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.red)
                }
            }

            Button {
                expandCommand.toggle()
            } label: {
                Text(session.request.commandDisplay)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(expandCommand ? nil : 2)
                    .fixedSize(horizontal: false, vertical: true)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(expandCommand ? "Collapse command" : "Expand command")
            .accessibilityIdentifier("session.command")
            .contextMenu {
                Button("Copy Command") {
                    _ = writeToClipboard(session.request.commandDisplay)
                }
            }
        }
    }

    private var projectTitle: some View {
        Label(
            session.request.projectDisplay.isEmpty ? session.request.hostName : session.request.projectDisplay,
            systemImage: session.request.projectDisplay.isEmpty ? "desktopcomputer" : "folder"
        )
        .font(.headline)
        .lineLimit(2)
    }

    private var requestInfo: some View {
        SessionRequestInfoView(
            request: session.request,
            sensitiveValues: detectedDeviceCodes + session.links.map(\.url.absoluteString)
        )
    }

    private func restoreFocusAfterInfo() {
        if restoreReplyFocus && isRunning {
            focus = .reply
        }
        restoreReplyFocus = false
    }

    #if os(macOS)
    private var inlineRequestInfo: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Request info")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                Button("Done", action: closeRequestInfo)
                    .keyboardShortcut(.cancelAction)
                    .buttonStyle(.plain)
                    .foregroundStyle(.tint)
                    .fontWeight(.semibold)
                    .focusable()
                    .focused($focus, equals: .infoDone)
                    .accessibilityIdentifier("session.info.done")
            }
            ScrollView {
                requestInfo
            }
        }
        .onAppear { focus = .infoDone }
        .preference(key: RequestInfoPresented.self, value: true)
    }

    private func closeRequestInfo() {
        showsRequestInfo = false
        restoreFocusAfterInfo()
    }
    #endif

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

    private var activeBody: some View {
        VStack(alignment: .leading, spacing: 10) {
            #if os(iOS)
            ViewThatFits(in: .vertical) {
                sessionOutput()
                ScrollView { sessionOutput(terminalHeight: 144) }
            }
            // Keep the focused field mounted when the keyboard changes the available height.
            stdinRow
            #else
            VStack(alignment: .leading, spacing: 10) {
                sessionOutput()
                stdinRow
            }
                .opacity(showsRequestInfo ? 0 : 1)
                .accessibilityHidden(showsRequestInfo)
                .allowsHitTesting(!showsRequestInfo)
                .overlay {
                    if showsRequestInfo {
                        inlineRequestInfo
                    }
                }
            #endif

            footerRow
        }
    }

    private func sessionOutput(terminalHeight: CGFloat? = nil) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            headerView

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
                .frame(height: terminalHeight)
        }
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
                        _ = copyDeviceCode(code)
                    } label: {
                        Label(
                            copiedCode == code ? "Copied" : "Copy code",
                            systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                        )
                        .labelStyle(.iconOnly)
                        .font(.body.weight(.medium))
                        .foregroundStyle(copiedCode == code ? Color.green : Color.primary)
                        .requestTouchTarget(labelHeight: 38, minWidth: 38)
                    }
                    .buttonStyle(.bordered)
                    .help(copiedCode == code ? "Copied" : "Copy code")
                    .accessibilityLabel("Copy code")
                    .accessibilityValue(copiedCode == code ? "Copied" : "")
                    .accessibilityIdentifier("session.copy")
                }

                if links.count == 1, let primaryLink = links.first {
                    Button {
                        guard copyDeviceCode(code) else { return }
                        Task { await openLinkAndUnblockIfNeeded(primaryLink) }
                    } label: {
                        Label("Copy & Open \(primaryLink.domain)", systemImage: "safari")
                            .requestTouchTarget(labelHeight: 30)
                    }
                    .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))
                    .accessibilityIdentifier("session.open")
                } else {
                    Button {
                        _ = copyDeviceCode(code)
                    } label: {
                        Label(
                            copiedCode == code ? "Code Copied" : "Copy Code",
                            systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                        )
                        .requestTouchTarget(labelHeight: 30)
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
                    Label("Open \(primaryLink.domain)", systemImage: "safari")
                        .requestTouchTarget(labelHeight: 30)
                }
                .buttonStyle(PrimaryActionButtonStyle(fullWidth: true, compact: true))
                .accessibilityIdentifier("session.open")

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
                            _ = copyDeviceCode(code)
                        } label: {
                            Label(
                                copiedCode == code ? "Copied \(code)" : "Copy \(code)",
                                systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                            )
                            .font(.caption.weight(.medium))
                            .requestTouchTarget()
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
                                .requestTouchTarget()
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
                            .requestTouchTarget()
                    }
                    .buttonStyle(.bordered)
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
                    .font(.system(.callout, design: .monospaced))
                    .foregroundStyle(session.terminalText.isEmpty ? .secondary : .primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .id("terminal-bottom")
            }
            // Measure the minimum usable terminal, independent of the transcript length.
            .frame(minHeight: 48, idealHeight: 48, maxHeight: .infinity)
            .background(fill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(border, lineWidth: 1)
            )
            .defaultScrollAnchor(.bottom, for: .initialOffset)
            .onChange(of: session.terminalText) { _, _ in
                if !showsRequestInfo {
                    proxy.scrollTo("terminal-bottom", anchor: .bottom)
                }
            }
            .accessibilityIdentifier("session.terminal")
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
                .focused($focus, equals: .reply)
                .submitLabel(.send)
                .onSubmit(sendInput)
                .accessibilityIdentifier("session.reply")

            if hasHeroAction {
                sendButton.buttonStyle(.bordered)
            } else {
                sendButton.buttonStyle(PrimaryActionButtonStyle(compact: true))
            }
        }
    }

    private var sendButton: some View {
        Button(action: sendInput) {
            Text(stdinText.isEmpty ? "Send ↵" : "Send")
                .requestTouchTarget(labelHeight: hasHeroAction ? 44 : 30)
        }
        .disabled(isSendingStdin)
        .accessibilityLabel("Send")
        .accessibilityIdentifier("session.send")
    }

    private var footerRow: some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(spacing: 8))

        return VStack(alignment: .leading, spacing: 8) {
            Divider()

            layout {
                countdown
                    .frame(maxWidth: .infinity, alignment: .leading)
                recoveryAction
                stopButton
            }
        }
    }

    private var countdown: some View {
        Group {
            if let expiresAt = session.expiresAt {
                if let countdownReferenceDate {
                    remainingTime(until: expiresAt, at: countdownReferenceDate)
                } else {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        remainingTime(until: expiresAt, at: context.date)
                    }
                }
            } else {
                Label("In progress", systemImage: "timer")
                    .foregroundStyle(.secondary)
            }
        }
        .font(.caption.monospacedDigit())
        .accessibilityIdentifier("session.countdown")
    }

    private func remainingTime(until expiry: Date, at now: Date) -> some View {
        let remaining = Int(expiry.timeIntervalSince(now).rounded(.up))
        let color: Color = remaining <= 30 ? .red : (remaining <= 120 ? .orange : .secondary)
        return Label {
            if remaining <= 0 {
                Text("Expired")
            } else {
                Text("\(URLUtilities.formatCountdown(remainingSeconds: remaining)) remaining")
            }
        } icon: {
            Image(systemName: "timer")
        }
        .foregroundStyle(color)
    }

    @ViewBuilder
    private var recoveryAction: some View {
        troubleshootingContent

        if TroubleshootingContent.self == EmptyView.self, let onClearBrowserSession {
            Button(action: onClearBrowserSession) {
                Text("Clear Browser Data").requestTouchTarget()
            }
            .buttonStyle(.borderless)
            .font(.caption)
            .foregroundStyle(.secondary)
        }
    }

    private var stopButton: some View {
        Button(role: .destructive, action: onAbort) {
            Text("Stop").requestTouchTarget(labelHeight: 30)
        }
        .buttonStyle(PrimaryActionButtonStyle(compact: true))
        .accessibilityIdentifier("session.stop")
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

    private func writeToClipboard(_ value: String) -> Bool {
        if let onCopyText { return onCopyText(value) }
        #if os(macOS)
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        return pasteboard.setString(value, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = value
        return true
        #endif
    }

    private func copyDeviceCode(_ value: String) -> Bool {
        guard writeToClipboard(value) else {
            copiedCode = nil
            localError = "Unable to copy code to clipboard."
            return false
        }
        localError = nil
        copiedCode = value
        AccessibilityNotification.Announcement("Code copied").post()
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
        let draft = stdinText
        let payload = draft + "\r"
        isSendingStdin = true
        localError = nil
        Task {
            defer { isSendingStdin = false }
            do {
                try await onSendStdin(payload)
                if stdinText == draft {
                    stdinText = ""
                }
            } catch is CancellationError {
                return
            } catch {
                localError = error.localizedDescription
            }
        }
    }
}
