import Foundation
#if canImport(os)
import os
#endif

/// Sanitized, metadata-only diagnostic logger for Apple clients.
///
/// Writes to Apple Unified Logging (`os.Logger`) and to a small bounded
/// rotating file in `Library/Caches/agent-access-diagnostics.log` so CLI
/// tooling (`xcrun devicectl device copy from`) can inspect network and
/// lifecycle failures without opening Xcode.
///
/// Confidentiality invariant: never pass tokens, keys, OAuth URLs, auth codes,
/// pairing secrets, emails, or decrypted E2EE payloads to this logger.
public enum DiagnosticLog {
    public static let subsystem = "com.conncastle.agentaccess"
    public static let logFileName = "agent-access-diagnostics.log"
    public static let rotatedLogFileName = "agent-access-diagnostics.log.1"
    public static let maxFileBytes = 128 * 1024

    public enum Level: String, Sendable {
        case info = "INFO"
        case warning = "WARN"
        case error = "ERROR"
    }

    private final class FileSink: @unchecked Sendable {
        private let queue = DispatchQueue(label: "dev.agentaccess.diagnostic-log", qos: .utility)
        private let fileURL: URL?
        private let rotatedURL: URL?
        private let maxBytes: Int

        init(directoryURL: URL? = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first, maxBytes: Int = DiagnosticLog.maxFileBytes) {
            self.maxBytes = max(1024, maxBytes)
            if let dir = directoryURL {
                self.fileURL = dir.appendingPathComponent(DiagnosticLog.logFileName, isDirectory: false)
                self.rotatedURL = dir.appendingPathComponent(DiagnosticLog.rotatedLogFileName, isDirectory: false)
            } else {
                self.fileURL = nil
                self.rotatedURL = nil
            }
        }

        func append(_ line: String) {
            guard fileURL != nil else { return }
            queue.async { [self] in
                self.appendLocked(line)
            }
        }

        func appendSync(_ line: String) {
            guard fileURL != nil else { return }
            queue.sync {
                self.appendLocked(line)
            }
        }

        private func appendLocked(_ line: String) {
            guard let fileURL, let data = (line + "\n").data(using: .utf8) else { return }

            let fm = FileManager.default
            do {
                let dir = fileURL.deletingLastPathComponent()
                if !fm.fileExists(atPath: dir.path) {
                    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
                }
                if fm.fileExists(atPath: fileURL.path),
                   let attrs = try? fm.attributesOfItem(atPath: fileURL.path),
                   let currentSize = attrs[.size] as? NSNumber,
                   currentSize.intValue + data.count > maxBytes,
                   let rotatedURL {
                    try? fm.removeItem(at: rotatedURL)
                    try? fm.moveItem(at: fileURL, to: rotatedURL)
                }
                if !fm.fileExists(atPath: fileURL.path) {
                    fm.createFile(atPath: fileURL.path, contents: data)
                } else {
                    let handle = try FileHandle(forWritingTo: fileURL)
                    defer { try? handle.close() }
                    try handle.seekToEnd()
                    try handle.write(contentsOf: data)
                }
            } catch {
                // Best-effort cache sink; never break app execution.
            }
        }

        func readRecent(maxBytes: Int) -> String {
            guard let fileURL else { return "" }
            let boundedMax = max(1024, maxBytes)
            return queue.sync {
                var combined = Data()
                if let rotatedURL, let rotatedData = try? Data(contentsOf: rotatedURL), !rotatedData.isEmpty {
                    combined.append(rotatedData)
                }
                if let currentData = try? Data(contentsOf: fileURL), !currentData.isEmpty {
                    combined.append(currentData)
                }
                guard !combined.isEmpty else { return "" }

                if combined.count > boundedMax {
                    var slice = combined.suffix(boundedMax)
                    if let firstNewline = slice.firstIndex(of: 0x0A) {
                        let next = slice.index(after: firstNewline)
                        if next < slice.endIndex {
                            slice = slice[next...]
                        }
                    }
                    combined = Data(slice)
                }
                return String(decoding: combined, as: UTF8.self)
            }
        }

        func clear() {
            queue.sync {
                let fm = FileManager.default
                if let fileURL {
                    try? fm.removeItem(at: fileURL)
                }
                if let rotatedURL {
                    try? fm.removeItem(at: rotatedURL)
                }
            }
        }
    }

    private static let fileSink = FileSink()

    public static func readRecentLogs(maxBytes: Int = 64 * 1024) -> String {
        fileSink.readRecent(maxBytes: maxBytes)
    }

    public static func clearLogs() {
        fileSink.clear()
    }

    public static func info(_ category: String, _ event: String, fields: [String: String] = [:]) {
        log(level: .info, category: category, event: event, fields: fields)
    }

    public static func warning(_ category: String, _ event: String, fields: [String: String] = [:]) {
        log(level: .warning, category: category, event: event, fields: fields)
    }

    public static func error(_ category: String, _ event: String, fields: [String: String] = [:]) {
        log(level: .error, category: category, event: event, fields: fields)
    }

    public static func log(level: Level, category: String, event: String, fields: [String: String] = [:]) {
        let formatted = formatLine(timestamp: Date(), level: level, category: category, event: event, fields: fields)
        #if canImport(os)
        let logger = Logger(subsystem: subsystem, category: category)
        switch level {
        case .info:
            logger.info("\(formatted, privacy: .public)")
        case .warning:
            logger.warning("\(formatted, privacy: .public)")
        case .error:
            logger.error("\(formatted, privacy: .public)")
        }
        #endif
        fileSink.append(formatted)
    }

    /// Replaces dynamic resource IDs in relay API paths so logs never contain
    /// device IDs, host IDs, pairing lookup IDs, request IDs, or query strings.
    public static func sanitizePath(_ rawPath: String) -> String {
        let pathOnly = rawPath.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? rawPath
        let segments = pathOnly.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard segments.count >= 3, segments[0] == "v1" else {
            return pathOnly.isEmpty ? "/" : pathOnly
        }
        var out = segments
        switch segments[1] {
        case "devices", "hosts", "pairings", "requests", "sessions":
            out[2] = ":id"
        default:
            break
        }
        return "/" + out.joined(separator: "/")
    }

    public static func formatLine(
        timestamp: Date,
        level: Level,
        category: String,
        event: String,
        fields: [String: String]
    ) -> String {
        let ts = timestamp.formatted(Date.ISO8601FormatStyle(includingFractionalSeconds: true))
        var parts = ["\(ts)", "[\(level.rawValue)]", "[\(category)]", event]
        for key in fields.keys.sorted() {
            guard let raw = fields[key] else { continue }
            let clean = raw
                .replacingOccurrences(of: "\n", with: " ")
                .replacingOccurrences(of: "\r", with: " ")
            parts.append("\(key)=\(clean)")
        }
        return parts.joined(separator: " ")
    }

    static func writeLineForTesting(_ line: String, in directoryURL: URL, maxBytes: Int) {
        let sink = FileSink(directoryURL: directoryURL, maxBytes: maxBytes)
        sink.appendSync(line)
    }

    static func readRecentForTesting(in directoryURL: URL, maxBytes: Int) -> String {
        let sink = FileSink(directoryURL: directoryURL, maxBytes: maxBytes)
        return sink.readRecent(maxBytes: maxBytes)
    }
}
