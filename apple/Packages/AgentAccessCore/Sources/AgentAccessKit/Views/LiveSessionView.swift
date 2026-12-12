import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public struct LiveSessionView: View {
    public let session: ActiveLiveSession
    public let onSendStdin: (String) -> Void
    public let onOpenLink: (CapturedLink) -> Void
    public let onClearBrowserSession: (() -> Void)?
    public let onAbort: () -> Void
    public let onDismissCompleted: () -> Void

    @State private var stdinText = ""
    @State private var copiedCode: String?
    @State private var copyResetTask: Task<Void, Never>?
    @State private var autoSentEnterTextLength: Int?

    public init(
        session: ActiveLiveSession,
        onSendStdin: @escaping (String) -> Void,
        onOpenLink: @escaping (CapturedLink) -> Void,
        onClearBrowserSession: (() -> Void)? = nil,
        onAbort: @escaping () -> Void,
        onDismissCompleted: @escaping () -> Void
    ) {
        self.session = session
        self.onSendStdin = onSendStdin
        self.onOpenLink = onOpenLink
        self.onClearBrowserSession = onClearBrowserSession
        self.onAbort = onAbort
        self.onDismissCompleted = onDismissCompleted
    }

    private var detectedDeviceCodes: [String] {
        URLUtilities.extractDeviceCodes(from: session.terminalText)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerView

            if !detectedDeviceCodes.isEmpty || !session.links.isEmpty {
                quickActionsBar
            }

            ScrollViewReader { proxy in
                ScrollView {
                    Text(session.terminalText.isEmpty ? "Waiting for command output..." : session.terminalText)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                        .id("terminal-bottom")
                }
                .background(.black.opacity(0.9), in: RoundedRectangle(cornerRadius: 10))
                .foregroundStyle(.green)
                .onChange(of: session.terminalText) { _, _ in
                    proxy.scrollTo("terminal-bottom", anchor: .bottom)
                }
            }

            if let errorMessage = session.errorMessage {
                Text(errorMessage)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }

            if !session.isCompleted {
                HStack(spacing: 8) {
                    TextField("Type input, or send Enter...", text: $stdinText)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            sendInput()
                        }

                    Button(stdinText.isEmpty ? "Send Enter ↵" : "Send") {
                        sendInput()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            HStack {
                if let onClearBrowserSession {
                    Button("Clear Browser Session", action: onClearBrowserSession)
                        .buttonStyle(.bordered)
                }

                Spacer()

                if session.isCompleted {
                    Button("Done", action: onDismissCompleted)
                        .buttonStyle(.borderedProminent)
                } else {
                    Button("Abort", role: .destructive, action: onAbort)
                        .buttonStyle(.bordered)
                }
            }
        }
        .padding()
        .task(id: session.isCompleted) {
            guard session.isCompleted else { return }
            try? await Task.sleep(for: .milliseconds(2500))
            if !Task.isCancelled && session.isCompleted {
                onDismissCompleted()
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    private var headerView: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(session.request.hostName, systemImage: "terminal")
                    .font(.headline)

                Spacer()

                expiryView
            }

            Text(session.request.commandDisplay)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(2)
        }
    }

    @ViewBuilder
    private var expiryView: some View {
        if session.isCompleted {
            Label("Completed", systemImage: "checkmark.circle.fill")
                .font(.caption.weight(.medium))
                .foregroundStyle(.green)
        } else if let expiresAt = session.expiresAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = Int(expiresAt.timeIntervalSince(context.date).rounded(.down))
                Label(
                    URLUtilities.formatCountdown(remainingSeconds: remaining),
                    systemImage: "timer"
                )
                .font(.caption.monospacedDigit())
                .foregroundStyle(remaining <= 30 ? .red : .secondary)
            }
        }
    }

    private var quickActionsBar: some View {
        let codes = detectedDeviceCodes
        let primaryCode = codes.first
        let primaryLink = session.links.first
        let extraLinks: [CapturedLink] = if primaryCode != nil, let primaryLink {
            session.links.filter { $0.id != primaryLink.id }
        } else {
            session.links
        }

        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                if let primaryCode, let primaryLink {
                    Button {
                        copyToClipboard(primaryCode)
                        openLinkAndUnblockIfNeeded(primaryLink)
                    } label: {
                        Label(
                            copiedCode == primaryCode
                                ? "Copied \(primaryCode) • Open \(primaryLink.domain)"
                                : "Copy \(primaryCode) & Open \(primaryLink.domain)",
                            systemImage: copiedCode == primaryCode ? "checkmark" : "doc.on.doc"
                        )
                        .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.borderedProminent)
                }

                ForEach(codes, id: \.self) { code in
                    Button {
                        copyToClipboard(code)
                    } label: {
                        Label(
                            copiedCode == code ? "Copied \(code)" : "Copy \(code)",
                            systemImage: copiedCode == code ? "checkmark" : "doc.on.doc"
                        )
                        .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                }

                ForEach(extraLinks) { link in
                    Button {
                        openLinkAndUnblockIfNeeded(link)
                    } label: {
                        Label(link.domain, systemImage: link.hasLoopbackRedirect ? "arrow.triangle.branch" : "safari")
                            .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
    }

    private func openLinkAndUnblockIfNeeded(_ link: CapturedLink) {
        onOpenLink(link)
        if !session.isCompleted,
           URLUtilities.isAwaitingEnterToOpenBrowser(terminalText: session.terminalText),
           autoSentEnterTextLength != session.terminalText.count {
            autoSentEnterTextLength = session.terminalText.count
            onSendStdin("\r")
        }
    }

    private func copyToClipboard(_ value: String) {
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = value
        #endif
        copiedCode = value
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled && copiedCode == value {
                copiedCode = nil
            }
        }
    }

    private func sendInput() {
        let payload = stdinText + "\r"
        stdinText = ""
        onSendStdin(payload)
    }
}
