import AgentAccessProtocol
import SwiftUI

public struct RequestDetailCard: View {
    public let request: DecryptedRequest
    public let hasActiveSession: Bool
    public let onReady: () -> Void
    public let onSnooze: (UInt32) -> Void
    public let onDeny: () -> Void

    public init(
        request: DecryptedRequest,
        hasActiveSession: Bool,
        onReady: @escaping () -> Void,
        onSnooze: @escaping (UInt32) -> Void,
        onDeny: @escaping () -> Void
    ) {
        self.request = request
        self.hasActiveSession = hasActiveSession
        self.onReady = onReady
        self.onSnooze = onSnooze
        self.onDeny = onDeny
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                Label(request.hostName, systemImage: "desktopcomputer")
                    .font(.headline)

                Spacer()

                stateBadge
            }

            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 6) {
                GridRow {
                    Text(request.isGitRepoProject ? "Project" : "Directory")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(request.projectDisplay)
                        .font(.subheadline)
                }

                if let agent = request.agentMetadataDisplay {
                    GridRow {
                        Text("Agent")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(agent)
                            .font(.subheadline)
                    }
                }

                if let account = request.accountDisplay {
                    GridRow {
                        Text("Account")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(account)
                            .font(.subheadline)
                    }
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Reason")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(request.reason)
                    .font(.body)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Command")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(request.commandDisplay)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
            }

            if request.state == .snoozed, let snoozeUntil = request.snoozeUntil {
                Label(
                    "Snoozed until \(snoozeUntil.formatted(date: .omitted, time: .shortened))",
                    systemImage: "moon.zzz"
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            HStack(spacing: 10) {
                Button("Ready", action: onReady)
                    .buttonStyle(.borderedProminent)
                    .disabled(hasActiveSession || request.state == .inProgress)

                Menu("Snooze") {
                    Button("15 minutes") {
                        onSnooze(AgentAccessConstants.snooze15MinutesSeconds)
                    }
                    Button("1 hour") {
                        onSnooze(AgentAccessConstants.snooze1HourSeconds)
                    }
                }
                .buttonStyle(.bordered)

                Spacer()

                Button("Deny", role: .destructive, action: onDeny)
                    .buttonStyle(.bordered)
            }
        }
        .padding(16)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
    }

    @ViewBuilder
    private var stateBadge: some View {
        switch request.state {
        case .pending:
            Text("Pending")
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.blue.opacity(0.15), in: Capsule())
                .foregroundStyle(.blue)
        case .snoozed:
            Text("Snoozed")
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.orange.opacity(0.15), in: Capsule())
                .foregroundStyle(.orange)
        case .inProgress:
            Text("In Progress")
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.green.opacity(0.15), in: Capsule())
                .foregroundStyle(.green)
        default:
            Text(formatRequestState(request.state).capitalized)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.secondary.opacity(0.15), in: Capsule())
        }
    }
}
