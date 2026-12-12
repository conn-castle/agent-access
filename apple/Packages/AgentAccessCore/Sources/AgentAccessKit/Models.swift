import AgentAccessProtocol
import Foundation

public enum AgentAccessConstants {
    public static let defaultRelayURL = URL(string: "https://relay.agent-access.dev")!
    public static let privacyPolicyURL = URL(string: "https://agent-access.dev/privacy")!
    public static let termsOfUseURL = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!
    public static let manageSubscriptionsURL = URL(string: "https://apps.apple.com/account/subscriptions")!
    public static let yearlyProProductID = "dev.agentaccess.pro.yearly"
    public static let snooze15MinutesSeconds: UInt32 = 15 * 60
    public static let snooze1HourSeconds: UInt32 = 60 * 60
    public static let maxLoopbackBodyBytes = 2 * 1024 * 1024
}

public struct EntitlementSummary: Equatable, Sendable {
    public let active: Bool
    public let entitledUntil: Date?

    public init(active: Bool, entitledUntil: Date?) {
        self.active = active
        self.entitledUntil = entitledUntil
    }

    public init(proto: Agentaccess_V1_EntitlementStatus) {
        self.active = proto.active
        self.entitledUntil = proto.entitledUntil > 0
            ? Date(timeIntervalSince1970: TimeInterval(proto.entitledUntil))
            : nil
    }
}

public struct DecryptedRequest: Identifiable, Equatable, Sendable {
    public let id: String
    public let userID: String
    public let hostID: String
    public let state: Agentaccess_V1_RequestState
    public let createdAt: Date
    public let triggerAt: Date
    public let escalateAt: Date
    public let expiresAt: Date
    public let snoozeUntil: Date?
    public let activeDeviceID: String?
    public let attempt: UInt32
    public let payload: Agentaccess_V1_RequestPayload

    public init(record: Agentaccess_V1_AuthRequestRecord, payload: Agentaccess_V1_RequestPayload) {
        self.id = record.id
        self.userID = record.userID
        self.hostID = record.hostID
        self.state = record.state
        self.createdAt = Date(timeIntervalSince1970: TimeInterval(record.createdAt))
        self.triggerAt = Date(timeIntervalSince1970: TimeInterval(record.triggerAt))
        self.escalateAt = Date(timeIntervalSince1970: TimeInterval(record.escalateAt))
        self.expiresAt = Date(timeIntervalSince1970: TimeInterval(record.expiresAt))
        self.snoozeUntil = record.hasSnoozeUntil
            ? Date(timeIntervalSince1970: TimeInterval(record.snoozeUntil))
            : nil
        self.activeDeviceID = record.hasActiveDeviceID ? record.activeDeviceID : nil
        self.attempt = record.attempt
        self.payload = payload
    }

    public init(
        id: String,
        userID: String,
        hostID: String,
        state: Agentaccess_V1_RequestState,
        createdAt: Date,
        triggerAt: Date,
        escalateAt: Date,
        expiresAt: Date,
        snoozeUntil: Date? = nil,
        activeDeviceID: String? = nil,
        attempt: UInt32 = 0,
        payload: Agentaccess_V1_RequestPayload
    ) {
        self.id = id
        self.userID = userID
        self.hostID = hostID
        self.state = state
        self.createdAt = createdAt
        self.triggerAt = triggerAt
        self.escalateAt = escalateAt
        self.expiresAt = expiresAt
        self.snoozeUntil = snoozeUntil
        self.activeDeviceID = activeDeviceID
        self.attempt = attempt
        self.payload = payload
    }

    public var hostName: String { payload.hostName }

    public var commandDisplay: String {
        payload.command.joined(separator: " ")
    }

    public var reason: String { payload.reason }

    public var accountDisplay: String? {
        payload.hasAccount ? payload.account : nil
    }

    public var ttlSeconds: UInt32? {
        payload.hasTtlSeconds ? payload.ttlSeconds : nil
    }

    public var projectDisplay: String {
        switch payload.project.kind {
        case .gitRepo(let repo):
            return repo.name
        case .directory(let dir):
            return dir.path
        case nil:
            return ""
        }
    }

    public var isGitRepoProject: Bool {
        if case .gitRepo = payload.project.kind {
            return true
        }
        return false
    }

    public var agentCaller: Agentaccess_V1_AgentCaller? {
        if case .agent(let caller) = payload.requester.kind {
            return caller
        }
        return nil
    }

    public var agentMetadataDisplay: String? {
        guard let caller = agentCaller else { return nil }
        if caller.hasReasoning {
            return "\(caller.harness) / \(caller.model) (\(caller.reasoning))"
        }
        return "\(caller.harness) / \(caller.model)"
    }

    public func withState(
        _ newState: Agentaccess_V1_RequestState,
        activeDeviceID: String? = nil,
        snoozeUntil: Date? = nil,
        attempt: UInt32? = nil
    ) -> DecryptedRequest {
        DecryptedRequest(
            id: id,
            userID: userID,
            hostID: hostID,
            state: newState,
            createdAt: createdAt,
            triggerAt: triggerAt,
            escalateAt: escalateAt,
            expiresAt: expiresAt,
            snoozeUntil: snoozeUntil,
            activeDeviceID: activeDeviceID,
            attempt: attempt ?? self.attempt,
            payload: payload
        )
    }
}

public struct CapturedLink: Identifiable, Equatable, Sendable {
    public let id: String
    public let url: URL
    public let domain: String
    public let source: String
    public let hasLoopbackRedirect: Bool

    public init(url: URL, source: String) {
        self.id = url.absoluteString
        self.url = url
        self.domain = URLUtilities.domainLabel(for: url)
        self.source = source
        self.hasLoopbackRedirect = URLUtilities.extractLoopbackRedirectURI(from: url) != nil
            || URLUtilities.isDirectLoopbackURL(url)
    }
}

public struct ActiveLiveSession: Identifiable, Equatable, Sendable {
    public let id: String
    public let request: DecryptedRequest
    public let attempt: UInt32
    public let sessionInstanceID: UUID
    public var terminalText: String
    public var links: [CapturedLink]
    public let isTestSession: Bool
    public let startedAt: Date
    public var ttlSeconds: UInt32?
    public var expiresAt: Date?
    public var isCompleted: Bool
    public var errorMessage: String?

    public init(
        request: DecryptedRequest,
        attempt: UInt32,
        sessionInstanceID: UUID = UUID(),
        terminalText: String = "",
        links: [CapturedLink] = [],
        isTestSession: Bool = false,
        startedAt: Date = Date(),
        ttlSeconds: UInt32? = nil,
        isCompleted: Bool = false,
        errorMessage: String? = nil
    ) {
        self.id = "\(request.id)#\(attempt)"
        self.request = request
        self.attempt = attempt
        self.sessionInstanceID = sessionInstanceID
        self.terminalText = terminalText
        self.links = links
        self.isTestSession = isTestSession
        self.startedAt = startedAt
        let resolvedTTL = ttlSeconds ?? request.ttlSeconds
        self.ttlSeconds = resolvedTTL
        self.expiresAt = resolvedTTL.map { startedAt.addingTimeInterval(TimeInterval($0)) }
        self.isCompleted = isCompleted
        self.errorMessage = errorMessage
    }
}

public struct LoopbackForwardContext: Sendable {
    public let requestID: String
    public let attempt: UInt32
    public let sessionInstanceID: UUID
    public let hostID: String
    public let isLocalMacHost: Bool
    public let forwardRequest: @Sendable (Agentaccess_V1_LoopbackHTTPRequest) async throws -> Agentaccess_V1_LoopbackHTTPResponse

    public init(
        requestID: String,
        attempt: UInt32 = 1,
        sessionInstanceID: UUID = UUID(),
        hostID: String,
        isLocalMacHost: Bool,
        forwardRequest: @escaping @Sendable (Agentaccess_V1_LoopbackHTTPRequest) async throws -> Agentaccess_V1_LoopbackHTTPResponse
    ) {
        self.requestID = requestID
        self.attempt = attempt
        self.sessionInstanceID = sessionInstanceID
        self.hostID = hostID
        self.isLocalMacHost = isLocalMacHost
        self.forwardRequest = forwardRequest
    }
}

public protocol LoopbackSessionHandling: Sendable {
    func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws
    func clearBrowserSession() async throws
}

public struct DefaultLoopbackSessionHandler: LoopbackSessionHandling {
    private let onOpenURL: @Sendable (URL) async -> Void

    public init(onOpenURL: @escaping @Sendable (URL) async -> Void = { _ in }) {
        self.onOpenURL = onOpenURL
    }

    public func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws {
        await onOpenURL(url)
    }

    public func clearBrowserSession() async throws {}
}

public enum URLUtilities {
    public static func isLoopbackHost(_ host: String) -> Bool {
        let normalized = host
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return normalized == "localhost" || normalized == "127.0.0.1" || normalized == "::1"
    }

    public static func extractLoopbackRedirectURI(from url: URL) -> URL? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let queryItems = components.queryItems else {
            return nil
        }
        for item in queryItems where item.name.lowercased() == "redirect_uri" {
            guard let rawValue = item.value,
                  let redirectURL = URL(string: rawValue),
                  let scheme = redirectURL.scheme?.lowercased(),
                  scheme == "http",
                  let host = redirectURL.host,
                  isLoopbackHost(host) else {
                continue
            }
            return redirectURL
        }
        return nil
    }

    public static func isDirectLoopbackURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(),
              scheme == "http",
              let host = url.host else {
            return false
        }
        return isLoopbackHost(host)
    }

    public static func domainLabel(for url: URL) -> String {
        if let host = url.host, !host.isEmpty {
            if let port = url.port {
                return "\(host):\(port)"
            }
            return host
        }
        return url.absoluteString
    }

    public static func relayOrigin(for url: URL) -> String {
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let scheme = (components?.scheme ?? "").lowercased()
        let rawHost = (components?.host ?? "")
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        let formattedHost = rawHost.contains(":") ? "[\(rawHost)]" : rawHost
        let port = components?.port ?? ((scheme == "https" || scheme == "wss") ? 443 : 80)
        return "\(scheme)://\(formattedHost):\(port)"
    }

    public static func formatCountdown(remainingSeconds: Int) -> String {
        if remainingSeconds <= 0 {
            return "Expired"
        }
        let hours = remainingSeconds / 3600
        let minutes = (remainingSeconds % 3600) / 60
        let seconds = remainingSeconds % 60
        if hours > 0 {
            return String(format: "%d:%02d:%02d", hours, minutes, seconds)
        }
        return String(format: "%02d:%02d", minutes, seconds)
    }
}

public final class ANSIURLScanner: @unchecked Sendable {
    private let lock = NSLock()
    private var partial = ""
    private var seen: Set<String> = []

    private static let ansiRegex = try! NSRegularExpression(
        pattern: #"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))"#,
        options: []
    )
    private static let urlRegex = try! NSRegularExpression(
        pattern: #"https?://[^\s\x00-\x1f\x7f<>'"`]+"#,
        options: []
    )

    public init() {}

    public func feed(_ chunk: Data) -> [URL] {
        let str = String(decoding: chunk, as: UTF8.self)
        return feed(str)
    }

    public func feed(_ text: String) -> [URL] {
        lock.lock()
        defer { lock.unlock() }

        let combined = partial + text
        let clean = stripANSI(combined)
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")

        let lines = clean.components(separatedBy: "\n")
        var tail = lines.last ?? ""
        if tail.count > 4096 {
            tail = String(tail.suffix(4096))
        }
        partial = tail

        var found: [URL] = []
        for line in lines.dropLast() {
            found.append(contentsOf: extractLocked(from: line))
        }
        if tail.hasSuffix(" ") || tail.hasSuffix("\t") {
            found.append(contentsOf: extractLocked(from: tail))
        }
        return found
    }

    public func flush() -> [URL] {
        lock.lock()
        defer { lock.unlock() }
        guard !partial.isEmpty else { return [] }
        let clean = stripANSI(partial)
        partial = ""
        return extractLocked(from: clean)
    }

    @discardableResult
    public func markSeen(_ rawURL: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return seen.insert(rawURL).inserted
    }

    private func stripANSI(_ input: String) -> String {
        let range = NSRange(input.startIndex..., in: input)
        return Self.ansiRegex.stringByReplacingMatches(in: input, options: [], range: range, withTemplate: "")
    }

    private func extractLocked(from text: String) -> [URL] {
        let range = NSRange(text.startIndex..., in: text)
        let matches = Self.urlRegex.matches(in: text, options: [], range: range)
        var out: [URL] = []
        for match in matches {
            guard let swiftRange = Range(match.range, in: text) else { continue }
            let raw = trimTrailingPunctuation(String(text[swiftRange]))
            guard let parsed = URL(string: raw),
                  let scheme = parsed.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let host = parsed.host,
                  !host.isEmpty else {
                continue
            }
            if seen.insert(raw).inserted {
                out.append(parsed)
            }
        }
        return out
    }

    private func trimTrailingPunctuation(_ input: String) -> String {
        var s = input
        while let last = s.last {
            switch last {
            case ".", ",", ";", ":", "!", ">", "'", "\"":
                s.removeLast()
            case ")":
                let opens = s.filter { $0 == "(" }.count
                let closes = s.filter { $0 == ")" }.count
                if opens < closes {
                    s.removeLast()
                } else {
                    return s
                }
            case "]":
                let opens = s.filter { $0 == "[" }.count
                let closes = s.filter { $0 == "]" }.count
                if opens < closes {
                    s.removeLast()
                } else {
                    return s
                }
            default:
                return s
            }
        }
        return s
    }
}
