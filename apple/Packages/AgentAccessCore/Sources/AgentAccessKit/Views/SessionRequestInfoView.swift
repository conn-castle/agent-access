import SwiftUI

struct SessionRequestInfoView: View {
    let request: DecryptedRequest
    let sensitiveValues: [String]

    var body: some View {
        let caller = request.agentCaller
        VStack(alignment: .leading, spacing: 10) {
            RequestSummary(project: safeText(request.projectDisplay), command: safeText(request.commandDisplay),
                           reason: safeText(request.reason))
            RequestField("Requested", request.createdAt.formatted(date: .abbreviated, time: .shortened))
                .requestGroup()
            RequestMetadataRows(host: safeText(request.hostName), account: request.accountDisplay.map(safeText),
                                harness: caller.map { safeText($0.harness) }, model: caller.map { safeText($0.model) },
                                reasoning: caller.flatMap { $0.hasReasoning ? safeText($0.reasoning) : nil })
        }
        .textSelection(.enabled)
        .accessibilityIdentifier("session.info.content")
    }

    // Request metadata is free text. Suppress a field if it contains a known
    // or recognizable device code, an auth link, or a loopback URL.
    private func safeText(_ value: String) -> String {
        if sensitiveValues.contains(where: { !$0.isEmpty && value.localizedCaseInsensitiveContains($0) }) {
            return String(localized: "Hidden for privacy")
        }
        return URLUtilities.safeRequestMetadata(value)
    }
}

struct RequestSummary: View {
    let project: String
    let command: String
    let reason: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if !project.isEmpty {
                Label { Text(project) } icon: { Image(systemName: "folder").foregroundStyle(.tint) }
                    .font(.headline)
            }
            Text(command)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .padding(9)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
            if !reason.isEmpty {
                Text(reason).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(12)
        .requestGroup()
    }
}

struct RequestMetadataRows: View {
    let host: String
    let account, harness, model, reasoning: String?

    var body: some View {
        DividedRows {
            RequestField("Host", host)
            if let account, !account.isEmpty { RequestField("Account", account) }
            if let harness, !harness.isEmpty { RequestField("Agent", harness) }
            if let model, !model.isEmpty { RequestField("Model", model) }
            if let reasoning, !reasoning.isEmpty { RequestField("Reasoning", reasoning) }
        }
        .requestGroup()
    }
}

struct RequestField: View {
    let title: LocalizedStringKey
    let value: String
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    init(_ title: LocalizedStringKey, _ value: String) {
        self.title = title
        self.value = value
    }

    var body: some View {
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                             : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 12))
        layout {
            Text(title).layoutPriority(1)
            Text(value)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(stacked ? .leading : .trailing)
                .frame(maxWidth: .infinity, alignment: stacked ? .leading : .trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .accessibilityElement(children: .combine)
    }
}
