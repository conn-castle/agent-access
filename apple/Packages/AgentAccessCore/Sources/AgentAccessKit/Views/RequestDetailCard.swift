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
    @State private var expandReason = false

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
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerRow

            if request.requiresAppUpdate {
                updateRequiredDetail
            } else {
                requestDetail
            }

            actionRow
        }
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(.primary.opacity(0.07), lineWidth: 1)
        )
        .onChange(of: request.id) { _, _ in
            cancelDeny()
            expandReason = false
        }
    }

    private var updateRequiredDetail: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label("Update Agent Access to continue", systemImage: "arrow.down.app")
                .font(.body.weight(.semibold))
                .foregroundStyle(.primary)

            Text("Version \(AgentAccessConstants.appVersionDisplay) is too old to open this sign-in request. The request stays here while you update, so the agent doesn’t need to send it again.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var requestDetail: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(request.reason)
                .font(.body)
                .foregroundStyle(.primary)
                .lineLimit(expandReason ? nil : 3)
                .fixedSize(horizontal: false, vertical: true)
                .onTapGesture {
                    expandReason.toggle()
                }

            Text(request.commandDisplay)
                .font(.system(.callout, design: .monospaced))
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(.primary.opacity(0.08), lineWidth: 1)
                )

            if request.accountDisplay != nil || request.agentMetadataDisplay != nil {
                VStack(alignment: .leading, spacing: 2) {
                    if let account = request.accountDisplay, !account.isEmpty {
                        Label(account, systemImage: "person.crop.circle")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let agent = request.agentMetadataDisplay, !agent.isEmpty {
                        Text(agent)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }
            }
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

    private var headerRow: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Image(systemName: "desktopcomputer")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    Text(request.hostName)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                        .truncationMode(.tail)
                }

                if !request.projectDisplay.isEmpty {
                    Text(request.projectDisplay)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            trailingStatus
        }
    }

    @ViewBuilder
    private var trailingStatus: some View {
        switch request.state {
        case .snoozed:
            if let snoozeUntil = request.snoozeUntil {
                Text("Snoozed \(snoozeUntil.formatted(date: .omitted, time: .shortened))")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(.orange.opacity(0.14), in: Capsule())
                    .foregroundStyle(.orange)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            } else {
                Text("Snoozed")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(.orange.opacity(0.14), in: Capsule())
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: true, vertical: false)
            }
        default:
            Text(request.createdAt.formatted(date: .omitted, time: .shortened))
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
    }

    @ViewBuilder
    private var actionRow: some View {
        if confirmingDeny {
            VStack(alignment: .leading, spacing: 8) {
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
                }

                HStack(spacing: 8) {
                    Text("Deny this request?")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)

                    Spacer(minLength: 8)

                    Button("Cancel", action: cancelDeny)
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                    Button(role: .destructive, action: confirmDeny) {
                        Text("Deny Request")
                            .foregroundStyle(.red)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        } else {
            HStack(spacing: 8) {
                if request.requiresAppUpdate {
                    Link("Update", destination: AgentAccessConstants.appStoreURL)
                        .buttonStyle(PrimaryActionButtonStyle(compact: true))
                } else {
                    startButton
                }

                if request.state == .inProgress {
                    Text("In progress on \(activeDeviceName ?? "another device")")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Menu("Snooze") {
                        Button("15 minutes") {
                            onSnooze(AgentAccessConstants.snooze15MinutesSeconds)
                        }
                        Button("1 hour") {
                            onSnooze(AgentAccessConstants.snooze1HourSeconds)
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(isStartingThisRequest)
                }

                Spacer(minLength: 8)

                Button("Deny", role: .destructive) {
                    confirmingDeny = true
                }
                .buttonStyle(.bordered)
                .disabled(isStartingThisRequest)
            }
        }
    }

    private var startButton: some View {
        Button(action: onReady) {
            if isStartingThisRequest {
                HStack(spacing: 6) {
                    ProgressView()
                        .controlSize(.small)
                        .tint(.white)
                    Text("Starting…")
                }
            } else {
                Text("Start")
            }
        }
        .buttonStyle(PrimaryActionButtonStyle(compact: true))
        .disabled(hasActiveSession || request.state == .inProgress)
    }
}
