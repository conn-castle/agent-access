import SwiftUI

struct SessionRequestInfoView: View {
    let request: DecryptedRequest
    let sensitiveValues: [String]

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !request.projectDisplay.isEmpty {
                Label(safeText(request.projectDisplay), systemImage: "folder")
                    .font(.headline)
            }

            Text(safeText(request.commandDisplay))
                .font(.system(.callout, design: .monospaced))
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))

            if !request.reason.isEmpty {
                Text(safeText(request.reason))
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            field("Requested", request.createdAt.formatted(date: .abbreviated, time: .shortened))
            field("Host", request.hostName)
            if let account = request.accountDisplay, !account.isEmpty {
                field("Account", account)
            }
            if let caller = request.agentCaller {
                if !caller.harness.isEmpty { field("Agent", caller.harness) }
                if !caller.model.isEmpty { field("Model", caller.model) }
                if caller.hasReasoning && !caller.reasoning.isEmpty { field("Reasoning", caller.reasoning) }
            }
        }
        .textSelection(.enabled)
        .accessibilityIdentifier("session.info.content")
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func field(_ title: LocalizedStringKey, _ value: String) -> some View {
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 12))

        return layout {
            Text(title)
                .foregroundStyle(.secondary)
                .frame(maxWidth: dynamicTypeSize.isAccessibilitySize ? nil : 90, alignment: .leading)
            Text(safeText(value))
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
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
