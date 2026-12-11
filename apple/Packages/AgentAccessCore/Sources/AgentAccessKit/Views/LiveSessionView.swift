import SwiftUI

public struct LiveSessionView: View {
    public let session: ActiveLiveSession
    public let onSendStdin: (String) -> Void
    public let onOpenLink: (CapturedLink) -> Void
    public let onClearBrowserSession: (() -> Void)?
    public let onAbort: () -> Void
    public let onDismissCompleted: () -> Void

    @State private var stdinText = ""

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

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerView

            if !session.links.isEmpty {
                linksBar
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
                    TextField("Paste code, redirect URL, or input...", text: $stdinText)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            sendInput()
                        }

                    Button("Send") {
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
        } else {
            Label("Expiry unknown", systemImage: "clock.badge.questionmark")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var linksBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(session.links) { link in
                    Button {
                        onOpenLink(link)
                    } label: {
                        Label(link.domain, systemImage: link.hasLoopbackRedirect ? "arrow.triangle.branch" : "safari")
                            .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
    }

    private func sendInput() {
        let payload = stdinText + "\n"
        stdinText = ""
        onSendStdin(payload)
    }
}
