import AgentAccessProtocol
import Foundation

/// Only display metadata lives for the lifetime of the History view.
struct HistoryEntry: Identifiable {
    let id: String
    let state: Agentaccess_V1_RequestState
    let requested: Date
    let resolved: Date?
    let details: Details?

    struct Details {
        let command, project, reason, host: String
        let account, harness, model, reasoning: String?

        init(_ request: DecryptedRequest) {
            command = URLUtilities.safeRequestMetadata(request.commandDisplay)
            project = URLUtilities.safeRequestMetadata(request.projectDisplay)
            reason = URLUtilities.safeRequestMetadata(request.reason)
            host = URLUtilities.safeRequestMetadata(request.hostName)
            account = request.accountDisplay.map(URLUtilities.safeRequestMetadata)
            harness = request.agentCaller.map { URLUtilities.safeRequestMetadata($0.harness) }
            model = request.agentCaller.map { URLUtilities.safeRequestMetadata($0.model) }
            reasoning = request.agentCaller.flatMap { $0.hasReasoning ? URLUtilities.safeRequestMetadata($0.reasoning) : nil }
        }
    }

    init(record: Agentaccess_V1_AuthRequestRecord, request: DecryptedRequest?) {
        id = record.id
        state = record.state
        requested = Date(timeIntervalSince1970: TimeInterval(record.createdAt))
        let timestamp = state == .expired ? record.expiresAt : (record.hasResolvedAt ? record.resolvedAt : nil)
        resolved = timestamp.map { Date(timeIntervalSince1970: TimeInterval($0)) }
        details = request.map(Details.init)
    }
}

extension URLUtilities {
    /// A whole field can be unsafe, including adjacent command arguments. Never
    /// return just a partial URL, credential or device code in a metadata view.
    static func safeRequestMetadata(_ value: String) -> String {
        let link = #"(?i)://|%3a%2f%2f|(?:localhost|127\.0\.0\.1|\[::1\])[:/]"#
        // After "is", only a value with a digit counts, so "token is expired" stays visible.
        let assignment = #"(?i)(?:\b[\w-]*(?:token|secret|password|passwd|api[_-]?key|credential|authorization|cookie|private[_-]?key|code)(?:\s*[:=]|\s+is\s+(?=\S*[0-9]))|\bbearer\s+\S|--[\w-]*(?:token|secret|password|passwd|api[_-]?key|credential|authorization|cookie|private[_-]?key|code)\s+[^-\s])"#
        let opaque = #"\b(?=\w{32,}\b)(?=\w*[0-9])(?=\w*[a-zA-Z])\w+\b|\b(?:gh[pousr]_|github_pat_|sk-)[\w-]+"#
        guard ![link, assignment, opaque].contains(where: { value.range(of: $0, options: .regularExpression) != nil }),
              extractDeviceCodes(from: value).isEmpty else { return String(localized: "Hidden for privacy") }
        return value
    }
}
