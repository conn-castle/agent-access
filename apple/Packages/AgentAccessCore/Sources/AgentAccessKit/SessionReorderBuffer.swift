import AgentAccessProtocol
import Foundation

public enum ReorderEntry: Sendable, Equatable {
    case wireFrame(Agentaccess_V1_WireFrame)
    case blobRef(Agentaccess_V1_WireFrameBlobRef)

    public var seq: UInt64 {
        switch self {
        case .wireFrame(let wf):
            return wf.envelope.seq
        case .blobRef(let ref):
            return ref.seq
        }
    }
}

public enum SessionReorderError: Error, LocalizedError, Equatable, Sendable {
    case invalidSequence
    case windowExceeded(seq: UInt64, expected: UInt64, maxWindow: Int)
    case gapTimeout
    case blobFetchTimeout
    case blobMetadataMismatch

    public var errorDescription: String? {
        switch self {
        case .invalidSequence:
            return "Invalid session frame sequence number."
        case .windowExceeded(let seq, let expected, let maxWindow):
            return "Reorder window exceeded (seq=\(seq), expected=\(expected), window=\(maxWindow))."
        case .gapTimeout:
            return "Timed out waiting for missing session frame."
        case .blobFetchTimeout:
            return "Timed out downloading large session frame."
        case .blobMetadataMismatch:
            return "Downloaded session frame metadata did not match reference."
        }
    }
}

/// Reassembles out-of-order frames delivered by concurrent serverless WebSocket
/// invocations before E2EE decryption (ARCHITECTURE.md §3.5).
public struct SessionReorderBuffer: Sendable {
    public static let defaultMaxWindow = 64
    public static let defaultGapTimeout: Duration = .seconds(5)
    public static let defaultBlobFetchTimeout: Duration = .seconds(15)

    public private(set) var nextExpectedSeq: UInt64 = 1
    public let maxWindow: Int
    private var pending: [UInt64: ReorderEntry] = [:]
    public private(set) var gapSince: ContinuousClock.Instant?

    public init(maxWindow: Int = defaultMaxWindow) {
        self.maxWindow = max(1, maxWindow)
    }

    public var hasGap: Bool {
        !pending.isEmpty
    }

    public var pendingCount: Int {
        pending.count
    }

    /// Inserts an inbound frame/blob reference and returns all contiguous ready
    /// entries starting at `nextExpectedSeq`. Duplicates and stale sequences are
    /// dropped silently.
    public mutating func push(
        _ entry: ReorderEntry,
        now: ContinuousClock.Instant = .now
    ) throws -> [ReorderEntry] {
        let seq = entry.seq
        guard seq > 0 else {
            throw SessionReorderError.invalidSequence
        }
        if seq < nextExpectedSeq || pending[seq] != nil {
            return []
        }
        if seq >= nextExpectedSeq + UInt64(maxWindow) {
            throw SessionReorderError.windowExceeded(
                seq: seq,
                expected: nextExpectedSeq,
                maxWindow: maxWindow
            )
        }

        pending[seq] = entry
        var ready: [ReorderEntry] = []
        while let next = pending.removeValue(forKey: nextExpectedSeq) {
            ready.append(next)
            nextExpectedSeq += 1
        }

        if pending.isEmpty {
            gapSince = nil
        } else if !ready.isEmpty || gapSince == nil {
            gapSince = now
        }
        return ready
    }

    /// Resets the gap clock after completing a head-of-line blob fetch so blob
    /// download duration is never charged against the 5s gap timeout.
    public mutating func resetGapClock(now: ContinuousClock.Instant = .now) {
        if !pending.isEmpty {
            gapSince = now
        }
    }

    public func isGapExpired(
        now: ContinuousClock.Instant = .now,
        gapTimeout: Duration = defaultGapTimeout
    ) -> Bool {
        guard let since = gapSince, !pending.isEmpty else {
            return false
        }
        return since.duration(to: now) >= gapTimeout
    }
}
