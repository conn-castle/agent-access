import AgentAccessProtocol
import Foundation

public enum AgentAccessConstants {
    public static let defaultRelayURL = URL(string: "https://api.agent-access.dev")!
    public static let defaultWSURL = URL(string: "wss://ws.agent-access.dev")!
    public static let privacyPolicyURL = URL(string: "https://agent-access.dev/privacy")!
    public static let serviceTermsURL = URL(string: "https://agent-access.dev/terms")!
    public static let supportURL = URL(string: "https://agent-access.dev/support")!
    public static let termsOfUseURL = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!
    public static let appStoreURL = URL(string: "https://apps.apple.com/us/app/agent-access-human-auth/id6846289072")!
    public static let manageSubscriptionsURL = URL(string: "https://apps.apple.com/account/subscriptions")!
    public static let yearlyProProductID = "com.conncastle.agentaccess.pro.yearly"
    public static let snooze15MinutesSeconds: UInt32 = 15 * 60
    public static let snooze1HourSeconds: UInt32 = 60 * 60
    public static let maxLoopbackBodyBytes = 2 * 1024 * 1024

    static var appVersionDisplay: String {
        let info = Bundle.main.infoDictionary
        let short = (info?["CFBundleShortVersionString"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let build = (info?["CFBundleVersion"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch (short.isEmpty, build.isEmpty) {
        case (false, false): return "\(short) (\(build))"
        case (false, true): return short
        case (true, false): return "(\(build))"
        case (true, true): return "Unknown"
        }
    }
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
    public let supportsDenyReason: Bool
    /// This app version cannot read the request; `payload` holds only the host name.
    public let requiresAppUpdate: Bool
    public let payload: Agentaccess_V1_RequestPayload

    public init(
        record: Agentaccess_V1_AuthRequestRecord,
        payload: Agentaccess_V1_RequestPayload,
        requiresAppUpdate: Bool = false
    ) {
        self.supportsDenyReason = record.payload.hasSalt && !requiresAppUpdate
        self.requiresAppUpdate = requiresAppUpdate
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
        supportsDenyReason: Bool = false,
        requiresAppUpdate: Bool = false,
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
        self.supportsDenyReason = supportsDenyReason
        self.requiresAppUpdate = requiresAppUpdate
        self.payload = payload
    }

    public var hostName: String { payload.hostName }

    public var commandDisplay: String {
        Self.formatCommandArguments(payload.command)
    }

    /// Formats argv unambiguously so argument boundaries (empty args, spaces, quotes,
    /// control characters, shell metacharacters) are immediately visible during review.
    public static func formatCommandArguments(_ arguments: [String]) -> String {
        arguments.map(formatSingleArgument).joined(separator: " ")
    }

    private static func formatSingleArgument(_ arg: String) -> String {
        if arg.isEmpty {
            return "''"
        }
        let isSimple = arg.unicodeScalars.allSatisfy { scalar in
            let v = scalar.value
            return (v >= 0x30 && v <= 0x39) // 0-9
                || (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x61 && v <= 0x7A) // a-z
                || v == 0x2D // -
                || v == 0x5F // _
                || v == 0x2E // .
                || v == 0x2F // /
                || v == 0x3A // :
                || v == 0x40 // @
                || v == 0x3D // =
                || v == 0x2B // +
                || v == 0x2C // ,
        }
        if isSimple {
            return arg
        }
        let hasControl = arg.unicodeScalars.contains { scalar in
            scalar.value < 0x20 || scalar.value == 0x7F
        }
        if !hasControl {
            let escaped = arg.replacingOccurrences(of: "'", with: "'\\''")
            return "'\(escaped)'"
        }
        var out = "$'"
        for scalar in arg.unicodeScalars {
            switch scalar.value {
            case 0x07: out += "\\a"
            case 0x08: out += "\\b"
            case 0x09: out += "\\t"
            case 0x0A: out += "\\n"
            case 0x0D: out += "\\r"
            case 0x27: out += "\\'"
            case 0x5C: out += "\\\\"
            case 0x00..<0x20, 0x7F:
                out += String(format: "\\x%02x", scalar.value)
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        out += "'"
        return out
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
            supportsDenyReason: supportsDenyReason,
            requiresAppUpdate: requiresAppUpdate,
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

    /// Lower rank appears first in the LiveSessionView link bar:
    /// 0 = external OAuth URL carrying a loopback redirect_uri (one-tap flow),
    /// 1 = other external https/http URL (e.g. device-code login),
    /// 2 = direct loopback URL (e.g. noisy http://localhost:<port> status line).
    public var priorityRank: Int {
        if URLUtilities.isDirectLoopbackURL(url) {
            return 2
        }
        if URLUtilities.extractLoopbackRedirectURI(from: url) != nil {
            return 0
        }
        return 1
    }
}

public struct ActiveLiveSession: Identifiable, Equatable, Sendable {
    public let id: String
    public let request: DecryptedRequest
    public let attempt: UInt32
    public let sessionInstanceID: UUID
    public var terminalText: String
    public var links: [CapturedLink]
    public var discoveredLoopbackTargets: [LoopbackTarget]
    public let isTestSession: Bool
    public let startedAt: Date
    public var ttlSeconds: UInt32?
    public var expiresAt: Date?
    public var isCompleted: Bool
    public var errorMessage: String?
    public var failureMessage: String?
    public var failedExitCode: Int32?

    public var isFailed: Bool {
        failureMessage != nil
    }

    public init(
        request: DecryptedRequest,
        attempt: UInt32,
        sessionInstanceID: UUID = UUID(),
        terminalText: String = "",
        links: [CapturedLink] = [],
        discoveredLoopbackTargets: [LoopbackTarget] = [],
        isTestSession: Bool = false,
        startedAt: Date = Date(),
        ttlSeconds: UInt32? = nil,
        isCompleted: Bool = false,
        errorMessage: String? = nil,
        failureMessage: String? = nil,
        failedExitCode: Int32? = nil
    ) {
        self.id = "\(request.id)#\(attempt)"
        self.request = request
        self.attempt = attempt
        self.sessionInstanceID = sessionInstanceID
        self.terminalText = terminalText
        self.links = links
        self.discoveredLoopbackTargets = discoveredLoopbackTargets
        self.isTestSession = isTestSession
        self.startedAt = startedAt
        let resolvedTTL = ttlSeconds ?? request.ttlSeconds
        self.ttlSeconds = resolvedTTL
        self.expiresAt = resolvedTTL.map { startedAt.addingTimeInterval(TimeInterval($0)) }
        self.isCompleted = isCompleted
        self.errorMessage = errorMessage
        self.failureMessage = failureMessage
        self.failedExitCode = failedExitCode
    }
}

public struct LoopbackForwardContext: Sendable {
    public let requestID: String
    public let attempt: UInt32
    public let sessionInstanceID: UUID
    public let hostID: String
    public let isLocalMacHost: Bool
    public let discoveredLoopbackTargets: [LoopbackTarget]
    public let forwardRequest: @Sendable (Agentaccess_V1_LoopbackHTTPRequest) async throws -> Agentaccess_V1_LoopbackHTTPResponse

    public init(
        requestID: String,
        attempt: UInt32 = 1,
        sessionInstanceID: UUID = UUID(),
        hostID: String,
        isLocalMacHost: Bool,
        discoveredLoopbackTargets: [LoopbackTarget] = [],
        forwardRequest: @escaping @Sendable (Agentaccess_V1_LoopbackHTTPRequest) async throws -> Agentaccess_V1_LoopbackHTTPResponse
    ) {
        self.requestID = requestID
        self.attempt = attempt
        self.sessionInstanceID = sessionInstanceID
        self.hostID = hostID
        self.isLocalMacHost = isLocalMacHost
        self.discoveredLoopbackTargets = discoveredLoopbackTargets
        self.forwardRequest = forwardRequest
    }
}

public protocol LoopbackSessionHandling: Sendable {
    func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws
    func reconcileLoopbackListeners(context: LoopbackForwardContext) async throws
    func clearBrowserSession() async throws
}

public extension LoopbackSessionHandling {
    func reconcileLoopbackListeners(context: LoopbackForwardContext) async throws {}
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

    public static func hasRedirectURIQueryParameter(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let queryItems = components.queryItems else {
            return false
        }
        return queryItems.contains { $0.name.lowercased() == "redirect_uri" }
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

    /// Extracts one-time device/verification codes (e.g., `7C4C-4605`, `ABCD-EFGH`,
    /// or keyword-labeled codes like `enter the code: A1B2C3D4`) from sanitized
    /// terminal output so the app UI can present a one-tap Copy Code button.
    public static func extractDeviceCodes(from terminalText: String) -> [String] {
        guard !terminalText.isEmpty else { return [] }

        // Strip URLs first so query/path tokens inside URLs are never mistaken for codes.
        let urlRegex = try? NSRegularExpression(pattern: #"https?://\S+"#, options: [.caseInsensitive])
        let stripped: String
        if let urlRegex {
            let fullRange = NSRange(terminalText.startIndex..., in: terminalText)
            stripped = urlRegex.stringByReplacingMatches(in: terminalText, options: [], range: fullRange, withTemplate: " ")
        } else {
            stripped = terminalText
        }

        var found: [String] = []
        var seen: Set<String> = []

        func appendIfValid(_ candidate: String, allowUnsegmented: Bool) {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            let hasUpperLetter = trimmed.unicodeScalars.contains { $0.value >= 65 && $0.value <= 90 }
            let hasDigit = trimmed.unicodeScalars.contains { $0.value >= 48 && $0.value <= 57 }
            if trimmed.contains("-") {
                // Hyphenated codes (e.g. 7C4C-4605, ABCD-EFGH): must contain an uppercase letter
                // so dates like 2026-1212 or numeric IDs are excluded.
                guard hasUpperLetter else { return }
            } else {
                guard allowUnsegmented, trimmed.count >= 6, trimmed.count <= 12, hasUpperLetter, hasDigit else {
                    return
                }
            }
            if seen.insert(trimmed).inserted {
                found.append(trimmed)
            }
        }

        // 1. Keyword-labeled codes (supports newline between label and code, e.g. aws sso / codex).
        let labeledPattern = #"(?i)(?:one-time|user|device|verification|confirmation|login|enter|type|paste)(?:\s+(?:this|the|your))?\s+code(?:\s+is)?\s*[:\s]+\s*([A-Z0-9]{4,5}-[A-Z0-9]{4,5}|[A-Z0-9]{6,12})(?![A-Za-z0-9\-])"#
        if let regex = try? NSRegularExpression(pattern: labeledPattern) {
            let range = NSRange(stripped.startIndex..., in: stripped)
            for match in regex.matches(in: stripped, options: [], range: range) {
                if match.numberOfRanges > 1, let codeRange = Range(match.range(at: 1), in: stripped) {
                    let candidate = String(stripped[codeRange])
                    // Ensure token itself is uppercase/digits (case-insensitive flag applies to the label).
                    if candidate == candidate.uppercased() {
                        appendIfValid(candidate, allowUnsegmented: true)
                    }
                }
            }
        }

        // 2. Standalone uppercase XXXX-XXXX or XXXXX-XXXXX device codes.
        let standalonePattern = #"(?<![A-Za-z0-9\-/._=])([A-Z0-9]{4,5}-[A-Z0-9]{4,5})(?![A-Za-z0-9\-/._=])"#
        if let regex = try? NSRegularExpression(pattern: standalonePattern) {
            let range = NSRange(stripped.startIndex..., in: stripped)
            for match in regex.matches(in: stripped, options: [], range: range) {
                if match.numberOfRanges > 1, let codeRange = Range(match.range(at: 1), in: stripped) {
                    appendIfValid(String(stripped[codeRange]), allowUnsegmented: false)
                }
            }
        }

        return found
    }

    /// Detects interactive prompts (such as `gh auth login --web`) that wait for
    /// a bare Enter keypress solely before opening the verification URL in a browser.
    /// When the user clicks Open / Copy & Open in the app UI, sending `\r` unblocks
    /// the CLI immediately so polling starts without a manual second step.
    public static func isAwaitingEnterToOpenBrowser(terminalText: String) -> Bool {
        let tailLines = terminalText
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .suffix(3)
        guard !tailLines.isEmpty else { return false }
        let tail = tailLines.joined(separator: " ").lowercased()
        let markers = [
            "press enter to open",
            "hit enter to open",
            "press return to open",
            "press [enter] to open",
            "press <enter> to open",
        ]
        return markers.contains { tail.contains($0) }
    }
}

public final class ANSIURLScanner: @unchecked Sendable {
    private let lock = NSLock()
    private var escapeTail = ""
    private var partial = ""
    private var pendingURL = ""
    private var pendingIndent = 0
    private var pendingLastWidth = 0
    private var pendingCols = 0
    private var cols = 0
    private var seen: Set<String> = []

    private static let ansiRegex = try! NSRegularExpression(
        pattern: #"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][A-Za-z0-9]|[ -/]*[0-~])"#,
        options: []
    )
    private static let osc8Regex = try! NSRegularExpression(
        pattern: #"\x1b\]8;[^;\x07\x1b]*;([^\x07\x1b]+)(?:\x07|\x1b\\)"#,
        options: []
    )
    private static let urlRegex = try! NSRegularExpression(
        pattern: #"https?://[^\s\x00-\x1f\x7f<>'"`]+"#,
        options: []
    )

    public init() {}

    public func setCols(_ cols: Int) {
        lock.lock()
        defer { lock.unlock() }
        if cols > 0 {
            self.cols = cols
        }
    }

    public var hasPendingWrap: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !pendingURL.isEmpty
    }

    public func feed(_ chunk: Data) -> [URL] {
        let str = String(decoding: chunk, as: UTF8.self)
        return feed(str)
    }

    public func feed(_ text: String) -> [URL] {
        lock.lock()
        defer { lock.unlock() }

        let combinedRaw = escapeTail + text
        let (completeRaw, trailingEscape) = Self.splitIncompleteEscape(combinedRaw)
        escapeTail = trailingEscape

        var found: [URL] = []
        found.append(contentsOf: extractOSC8Locked(from: completeRaw))

        let clean = partial + stripANSI(completeRaw)
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")

        let lines = clean.components(separatedBy: "\n")
        var tail = lines.last ?? ""
        if tail.count > 4096 {
            tail = String(tail.suffix(4096))
        }
        partial = tail

        for line in lines.dropLast() {
            found.append(contentsOf: processCompletedLineLocked(line))
        }
        if tail.hasSuffix(" ") || tail.hasSuffix("\t") {
            if !pendingURL.isEmpty {
                let candidate = tail.trimmingCharacters(in: .whitespaces)
                if candidate.isEmpty {
                    found.append(contentsOf: flushPendingWrapLocked())
                }
            }
            if pendingURL.isEmpty {
                found.append(contentsOf: extractLocked(from: tail))
            }
        }
        return found
    }

    public func flushPendingWrap() -> [URL] {
        lock.lock()
        defer { lock.unlock() }
        return flushPendingWrapLocked()
    }

    public func flush() -> [URL] {
        lock.lock()
        defer { lock.unlock() }
        var out: [URL] = []
        if !escapeTail.isEmpty {
            let remainingRaw = escapeTail
            escapeTail = ""
            out.append(contentsOf: extractOSC8Locked(from: remainingRaw))
            partial += stripANSI(remainingRaw)
                .replacingOccurrences(of: "\r\n", with: "\n")
                .replacingOccurrences(of: "\r", with: "\n")
        }
        if !partial.isEmpty {
            let remaining = partial
            partial = ""
            for line in remaining.components(separatedBy: "\n") {
                out.append(contentsOf: processCompletedLineLocked(line))
            }
        }
        out.append(contentsOf: flushPendingWrapLocked())
        return out
    }

    @discardableResult
    public func markSeen(_ rawURL: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return seen.insert(rawURL).inserted
    }

    private func flushPendingWrapLocked() -> [URL] {
        guard !pendingURL.isEmpty else { return [] }
        let pending = pendingURL
        pendingURL = ""
        pendingIndent = 0
        pendingLastWidth = 0
        pendingCols = 0
        return extractLocked(from: pending)
    }

    private func processCompletedLineLocked(_ line: String) -> [URL] {
        var found: [URL] = []
        if !pendingURL.isEmpty {
            if let cont = Self.wrapContinuationToken(line, expectedIndent: pendingIndent) {
                let effectiveCols = pendingCols > 0 ? pendingCols : 80
                if pendingLastWidth >= effectiveCols - 2 {
                    pendingURL += cont
                    pendingLastWidth = line.count
                    if !Self.lineReachesWrapMargin(line, cols: effectiveCols) {
                        found.append(contentsOf: flushPendingWrapLocked())
                    }
                    return found
                }
            }
            found.append(contentsOf: flushPendingWrapLocked())
        }

        if let (prefix, trailingURL, indent, lineWidth, effectiveCols) = Self.trailingWrappedURL(line, cols: cols) {
            if !prefix.isEmpty {
                found.append(contentsOf: extractLocked(from: prefix))
            }
            pendingURL = trailingURL
            pendingIndent = indent
            pendingLastWidth = lineWidth
            pendingCols = effectiveCols
            return found
        }

        found.append(contentsOf: extractLocked(from: line))
        return found
    }

    private func extractOSC8Locked(from raw: String) -> [URL] {
        let range = NSRange(raw.startIndex..., in: raw)
        let matches = Self.osc8Regex.matches(in: raw, options: [], range: range)
        var out: [URL] = []
        for match in matches {
            guard match.numberOfRanges >= 2,
                  let swiftRange = Range(match.range(at: 1), in: raw) else { continue }
            let uri = raw[swiftRange].trimmingCharacters(in: .whitespacesAndNewlines)
            if !uri.isEmpty {
                out.append(contentsOf: extractLocked(from: uri))
            }
        }
        return out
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

    static func splitIncompleteEscape(_ input: String) -> (complete: String, trailing: String) {
        let bytes = Array(input.utf8)
        let maxInspect = 4096
        let startIdx = max(0, bytes.count - maxInspect)
        var lastEsc = -1
        for i in stride(from: bytes.count - 1, through: startIdx, by: -1) {
            if bytes[i] == 0x1B {
                lastEsc = i
                break
            }
        }
        guard lastEsc >= 0 else {
            return (input, "")
        }

        let rem = bytes[lastEsc...]
        let incomplete: Bool
        if rem.count == 1 {
            incomplete = true
        } else {
            let next = bytes[lastEsc + 1]
            switch next {
            case 0x5B: // '[' CSI
                var terminated = false
                for j in (lastEsc + 2)..<bytes.count {
                    if bytes[j] >= 0x40 && bytes[j] <= 0x7E {
                        terminated = true
                        break
                    }
                }
                incomplete = !terminated
            case 0x5D, 0x50, 0x5E, 0x5F: // ']', 'P', '^', '_' OSC/DCS/PM/APC
                var terminated = false
                var j = lastEsc + 2
                while j < bytes.count {
                    if bytes[j] == 0x07 {
                        terminated = true
                        break
                    }
                    if bytes[j] == 0x1B && j + 1 < bytes.count && bytes[j + 1] == 0x5C {
                        terminated = true
                        break
                    }
                    j += 1
                }
                incomplete = !terminated
            case 0x28, 0x29: // '(', ')' charset designation
                incomplete = rem.count < 3
            default:
                incomplete = false
            }
        }

        guard incomplete else {
            return (input, "")
        }
        let splitIndex = input.utf8.index(input.utf8.startIndex, offsetBy: lastEsc)
        return (String(input[..<splitIndex]), String(input[splitIndex...]))
    }

    private static func trailingWrappedURL(
        _ line: String,
        cols: Int
    ) -> (prefix: String, trailingURL: String, indent: Int, lineWidth: Int, effectiveCols: Int)? {
        guard !line.isEmpty else { return nil }
        if line.hasSuffix(" ") || line.hasSuffix("\t") {
            return nil
        }
        let effectiveCols = cols > 0 ? cols : 80
        guard lineReachesWrapMargin(line, cols: effectiveCols) else {
            return nil
        }

        let range = NSRange(line.startIndex..., in: line)
        let matches = urlRegex.matches(in: line, options: [], range: range)
        guard let last = matches.last,
              let swiftRange = Range(last.range, in: line),
              swiftRange.upperBound == line.endIndex else {
            return nil
        }

        let indent = leadingSpaces(line)
        let prefix = String(line[..<swiftRange.lowerBound])
        let trailingURL = String(line[swiftRange])
        return (prefix, trailingURL, indent, line.count, effectiveCols)
    }

    private static func lineReachesWrapMargin(_ line: String, cols: Int) -> Bool {
        let trimmedRight = line.replacingOccurrences(of: #"[ \t]+$"#, with: "", options: .regularExpression)
        return !trimmedRight.isEmpty && trimmedRight.count == line.count && line.count >= cols - 2
    }

    private static func wrapContinuationToken(_ line: String, expectedIndent: Int) -> String? {
        guard !line.isEmpty else { return nil }
        let indent = leadingSpaces(line)
        if indent != 0 && indent != expectedIndent {
            return nil
        }
        let rest = String(line.dropFirst(indent))
        guard !rest.isEmpty else { return nil }
        if rest.lowercased().hasPrefix("http://") || rest.lowercased().hasPrefix("https://") {
            return nil
        }
        for scalar in rest.unicodeScalars {
            let v = scalar.value
            if v <= 0x20 || v == 0x7F || scalar == "<" || scalar == ">" || scalar == "'" || scalar == "\"" || scalar == "`" {
                return nil
            }
        }
        return rest
    }

    private static func leadingSpaces(_ line: String) -> Int {
        var count = 0
        for ch in line {
            if ch == " " {
                count += 1
            } else {
                break
            }
        }
        return count
    }
}

/// Bounded terminal transcript accumulator that strips ANSI/OSC escape codes
/// and collapses `\r` / erase-line (`\x1b[2K`, `\x1b[K`) spinner overwrites so
/// LiveSessionView renders clean, readable output with bounded memory usage.
public final class TerminalTextBuffer: @unchecked Sendable {
    public static let defaultMaxBytes = 64 * 1024

    private let lock = NSLock()
    private let maxBytes: Int
    private var escapeTail = ""
    private var committedLines: [String] = []
    private var currentLine = ""
    private var cursorAtLineStart = false
    private var committedBytes = 0

    public init(maxBytes: Int = defaultMaxBytes) {
        self.maxBytes = max(1024, maxBytes)
    }

    public var text: String {
        lock.lock()
        defer { lock.unlock() }
        if committedLines.isEmpty {
            return currentLine
        }
        if currentLine.isEmpty {
            return committedLines.joined(separator: "\n") + "\n"
        }
        return committedLines.joined(separator: "\n") + "\n" + currentLine
    }

    public func append(_ data: Data) {
        append(String(decoding: data, as: UTF8.self))
    }

    public func append(_ chunk: String) {
        lock.lock()
        defer { lock.unlock() }

        let combined = escapeTail + chunk
        let (complete, trailing) = ANSIURLScanner.splitIncompleteEscape(combined)
        escapeTail = trailing

        let scalars = Array(complete.unicodeScalars)
        var i = 0
        while i < scalars.count {
            let s = scalars[i]
            if s.value == 0x1B {
                // Parse escape sequence and react to erase-line / carriage-home CSI codes.
                if i + 1 >= scalars.count {
                    break
                }
                let next = scalars[i + 1]
                if next == "[" {
                    var j = i + 2
                    var params = ""
                    while j < scalars.count {
                        let v = scalars[j].value
                        if v >= 0x40 && v <= 0x7E {
                            let finalChar = scalars[j]
                            if finalChar == "K" {
                                if params.isEmpty || params == "0" || params == "2" {
                                    if params == "2" || cursorAtLineStart {
                                        currentLine = ""
                                    }
                                } else if params == "1" {
                                    currentLine = ""
                                }
                            } else if finalChar == "G" && (params.isEmpty || params == "0" || params == "1") {
                                cursorAtLineStart = true
                            }
                            j += 1
                            break
                        }
                        params.unicodeScalars.append(scalars[j])
                        j += 1
                    }
                    i = j
                    continue
                } else if next == "]" || next == "P" || next == "^" || next == "_" {
                    var j = i + 2
                    while j < scalars.count {
                        if scalars[j].value == 0x07 {
                            j += 1
                            break
                        }
                        if scalars[j].value == 0x1B && j + 1 < scalars.count && scalars[j + 1] == "\\" {
                            j += 2
                            break
                        }
                        j += 1
                    }
                    i = j
                    continue
                } else if next == "(" || next == ")" {
                    i = min(scalars.count, i + 3)
                    continue
                } else {
                    i = min(scalars.count, i + 2)
                    continue
                }
            }

            switch s.value {
            case 0x0D: // '\r'
                if i + 1 < scalars.count && scalars[i + 1].value == 0x0A {
                    commitCurrentLineLocked()
                    i += 2
                } else {
                    cursorAtLineStart = true
                    i += 1
                }
            case 0x0A: // '\n'
                commitCurrentLineLocked()
                i += 1
            case 0x08: // backspace
                if cursorAtLineStart {
                    cursorAtLineStart = false
                } else if !currentLine.isEmpty {
                    currentLine.removeLast()
                }
                i += 1
            case 0x09: // tab
                if cursorAtLineStart {
                    currentLine = ""
                    cursorAtLineStart = false
                }
                currentLine.append("\t")
                i += 1
            default:
                if s.value >= 0x20 && s.value != 0x7F {
                    if cursorAtLineStart {
                        currentLine = ""
                        cursorAtLineStart = false
                    }
                    currentLine.unicodeScalars.append(s)
                }
                i += 1
            }
        }

        trimToMaxBytesLocked()
    }

    private func commitCurrentLineLocked() {
        committedLines.append(currentLine)
        committedBytes += currentLine.utf8.count + 1
        currentLine = ""
        cursorAtLineStart = false
    }

    private func trimToMaxBytesLocked() {
        while committedBytes + currentLine.utf8.count > maxBytes && !committedLines.isEmpty {
            let removed = committedLines.removeFirst()
            committedBytes -= (removed.utf8.count + 1)
        }
        if currentLine.utf8.count > maxBytes {
            currentLine = String(currentLine.suffix(maxBytes))
        }
    }
}
