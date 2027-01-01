import AgentAccessProtocol
import SwiftUI

public struct RequestDetailCard: View {
    public let request: DecryptedRequest
    public let hasActiveSession: Bool
    public let isStartingThisRequest: Bool
    public let activeDeviceName: String?
    public let onReady: () -> Void
    public let onSnooze: (UInt32) -> Void
    /// Called with the optional deny reason draft (blank for a bare denial).
    public let onDeny: (String) -> Void

    @State private var confirmingDeny = false
    @State private var denyReason = ""

    public init(
        request: DecryptedRequest,
        hasActiveSession: Bool,
        isStartingThisRequest: Bool = false,
        activeDeviceName: String? = nil,
        onReady: @escaping () -> Void,
        onSnooze: @escaping (UInt32) -> Void,
        onDeny: @escaping (String) -> Void
    ) {
        self.request = request
        self.hasActiveSession = hasActiveSession
        self.isStartingThisRequest = isStartingThisRequest
        self.activeDeviceName = activeDeviceName
        self.onReady = onReady
        self.onSnooze = onSnooze
        self.onDeny = onDeny
        #if DEBUG
        _confirmingDeny = State(initialValue: CaptureScenario.current?.scene == "requests.deny")
        #endif
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Label(request.hostName, systemImage: "desktopcomputer")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                    .frame(maxWidth: .infinity, alignment: .leading)
                RequestQueueTime(request: request)
            }

            if request.requiresAppUpdate {
                updateRequiredDetail
            } else {
                requestDetail
            }

            if request.state == .inProgress {
                Label("In progress on \(activeDeviceName ?? "another device")", systemImage: "arrow.triangle.2.circlepath")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            actions
        }
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
        .overlay {
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(.primary.opacity(0.09), lineWidth: 1)
                .allowsHitTesting(false)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("requests.detail.\(request.id)")
        .onChange(of: request.id) { _, _ in cancelDeny() }
    }

    private var updateRequiredDetail: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label("Update Agent Access to continue", systemImage: "arrow.down.app")
                .font(.body.weight(.semibold))

            Text("Version \(AgentAccessConstants.appVersionDisplay) is too old to open this sign-in request. The request stays here while you update, so the agent doesn’t need to send it again.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var requestDetail: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(request.reason)
                .fixedSize(horizontal: false, vertical: true)

            Text(request.commandDisplay)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))

            VStack(alignment: .leading, spacing: 5) {
                if !request.projectDisplay.isEmpty {
                    Label(request.projectDisplay, systemImage: "folder")
                }
                if let account = request.accountDisplay, !account.isEmpty {
                    Label(account, systemImage: "person.crop.circle")
                }
                if let caller = request.agentCaller {
                    let agent = [caller.harness, caller.model, caller.hasReasoning ? caller.reasoning : ""]
                        .filter { !$0.isEmpty }
                        .joined(separator: " · ")
                    if !agent.isEmpty {
                        Label(agent, systemImage: "sparkles")
                    }
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Bounds a deny reason draft to the protocol limit without splitting a character.
    static func boundedDenyReason(_ text: String) -> String {
        var remaining = ProtocolConstants.maxReasonRunes
        return String(text.prefix { character in
            remaining -= character.unicodeScalars.count
            return remaining >= 0
        })
    }

    private func cancelDeny() {
        confirmingDeny = false
        denyReason = ""
    }

    private func confirmDeny() {
        let reason = denyReason
        cancelDeny()
        onDeny(reason)
    }

    @ViewBuilder
    private var actions: some View {
        if confirmingDeny {
            VStack(alignment: .leading, spacing: 8) {
                Text("Deny this request?")
                    .font(.subheadline.weight(.semibold))
                if request.supportsDenyReason {
                    TextField("Reason for the agent (optional)", text: $denyReason)
                        .textFieldStyle(.roundedBorder)
                        .submitLabel(.done)
                        .onSubmit(confirmDeny)
                        .onChange(of: denyReason) { _, newValue in
                            let bounded = Self.boundedDenyReason(newValue)
                            if bounded != newValue {
                                denyReason = bounded
                            }
                        }
                        .accessibilityIdentifier("requests.deny.reason")
                }

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        Spacer(minLength: 0)
                        denyConfirmationButtons
                    }
                    VStack(alignment: .trailing, spacing: 4) {
                        denyConfirmationButtons
                    }
                    .frame(maxWidth: .infinity, alignment: .trailing)
                }
            }
        } else {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    denyButton
                    Spacer(minLength: 0)
                    readyActions
                }
                VStack(alignment: .trailing, spacing: 4) {
                    readyActions
                    denyButton
                }
                .frame(maxWidth: .infinity, alignment: .trailing)
            }
        }
    }

    @ViewBuilder
    private var denyConfirmationButtons: some View {
        Button(action: cancelDeny) {
            Text("Cancel").requestTouchTarget()
        }
        .buttonStyle(.bordered)
        .accessibilityIdentifier("requests.deny.cancel")

        Button(role: .destructive, action: confirmDeny) {
            Text("Deny Request").requestTouchTarget()
        }
        .buttonStyle(.bordered)
        .accessibilityIdentifier("requests.deny.confirm")
    }

    private var denyButton: some View {
        Button(role: .destructive) {
            confirmingDeny = true
        } label: {
            Text("Deny").requestTouchTarget()
        }
        .buttonStyle(.borderless)
        .disabled(isStartingThisRequest)
        .accessibilityIdentifier("requests.deny")
    }

    @ViewBuilder
    private var readyActions: some View {
        if request.state != .inProgress {
            Menu {
                Button("15 minutes") { onSnooze(AgentAccessConstants.snooze15MinutesSeconds) }
                Button("1 hour") { onSnooze(AgentAccessConstants.snooze1HourSeconds) }
            } label: {
                Label("Snooze", systemImage: "clock").requestTouchTarget(labelHeight: 30)
            }
            .buttonStyle(.bordered)
            .disabled(isStartingThisRequest)
            .accessibilityIdentifier("requests.snooze")
        }

        if request.requiresAppUpdate {
            Link(destination: AgentAccessConstants.appStoreURL) {
                Text("Update").requestTouchTarget(labelHeight: 30)
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
        } else if request.state != .inProgress {
            Button(action: onReady) {
                HStack(spacing: 6) {
                    if isStartingThisRequest {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                    }
                    Text(isStartingThisRequest ? "Starting…" : "Start")
                }
                .requestTouchTarget(labelHeight: 30)
            }
            .buttonStyle(PrimaryActionButtonStyle(compact: true))
            .disabled(hasActiveSession || isStartingThisRequest)
            .accessibilityIdentifier("requests.start")
        }
    }
}

struct RequestQueueTime: View {
    let request: DecryptedRequest
    var inRow = false

    var body: some View {
        Group {
            if request.state == .snoozed {
                if let until = request.snoozeUntil {
                    let time = until.formatted(date: .omitted, time: .shortened)
                    if inRow {
                        Text("Until \(time)")
                    } else {
                        Text("Snoozed until \(time)")
                    }
                } else {
                    Text("Snoozed")
                }
            } else {
                Text(request.createdAt.formatted(date: .omitted, time: .shortened))
            }
        }
        .font(.caption.monospacedDigit())
        .multilineTextAlignment(.trailing)
        .foregroundStyle(.secondary)
    }
}

extension View {
    /// Reserves the label area needed for a native touch target on iOS.
    func requestTouchTarget(labelHeight: CGFloat = 44, minWidth: CGFloat? = nil) -> some View {
        #if os(iOS)
        frame(minWidth: minWidth, minHeight: labelHeight)
            .contentShape(Rectangle())
        #else
        self
        #endif
    }
}
