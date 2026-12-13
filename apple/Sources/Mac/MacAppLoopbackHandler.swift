import AgentAccessKit
import AgentAccessProtocol
import AppKit
import Foundation

public enum MacLoopbackError: Error, LocalizedError, Equatable, Sendable {
    case failedToOpenURL(URL)

    public var errorDescription: String? {
        switch self {
        case .failedToOpenURL(let url):
            return "Unable to open URL in default browser: \(url.absoluteString)"
        }
    }
}

public actor MacAppLoopbackHandler: LoopbackSessionHandling {
    private let openURL: @Sendable (URL) async -> Bool
    private var activeForwarders: [UUID: LoopbackForwarder] = [:]
    private var idleStopTask: Task<Void, Never>?
    private var generation: UInt64 = 0

    public init(
        openURL: @escaping @Sendable (URL) async -> Bool = { url in
            await MainActor.run {
                NSWorkspace.shared.open(url)
            }
        }
    ) {
        self.openURL = openURL
    }

    public var activeForwarderCount: Int {
        activeForwarders.count
    }

    public func hasActiveForwarder(for sessionInstanceID: UUID) -> Bool {
        activeForwarders[sessionInstanceID]?.isListening ?? false
    }

    public func cancelActiveListeners() {
        generation &+= 1
        idleStopTask?.cancel()
        idleStopTask = nil
        let forwarders = activeForwarders.values
        activeForwarders.removeAll()
        for forwarder in forwarders {
            forwarder.stop()
        }
    }

    public func cancelActiveListeners(forSessionInstanceID sessionInstanceID: UUID) {
        generation &+= 1
        if let forwarder = activeForwarders.removeValue(forKey: sessionInstanceID) {
            forwarder.stop()
        }
        if activeForwarders.isEmpty {
            idleStopTask?.cancel()
            idleStopTask = nil
        }
    }

    public func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws {
        // Same-machine Mac host: the CLI helper is already listening on local loopback,
        // so never start a competing listener or replay LoopbackHTTPRequest to ourselves.
        if context.isLocalMacHost {
            cancelActiveListeners()
            guard await openURL(url) else {
                throw MacLoopbackError.failedToOpenURL(url)
            }
            return
        }

        if let directRequest = LoopbackForwarder.buildDirectLoopbackRequest(from: url) {
            _ = try await context.forwardRequest(directRequest)
            return
        }

        if let target = LoopbackForwarder.extractTarget(from: url) {
            cancelActiveListeners()
            let currentGeneration = generation

            let forwarder = LoopbackForwarder(target: target, context: context)
            try await forwarder.start()

            guard generation == currentGeneration, !Task.isCancelled else {
                forwarder.stop()
                throw CancellationError()
            }

            activeForwarders[context.sessionInstanceID] = forwarder
            scheduleIdleStop(expectedGeneration: currentGeneration)

            guard await openURL(url) else {
                cancelActiveListeners(forSessionInstanceID: context.sessionInstanceID)
                throw MacLoopbackError.failedToOpenURL(url)
            }
            return
        }

        guard await openURL(url) else {
            throw MacLoopbackError.failedToOpenURL(url)
        }
    }

    public func clearBrowserSession() async throws {
        cancelActiveListeners()
    }

    private func scheduleIdleStop(expectedGeneration: UInt64) {
        idleStopTask?.cancel()
        idleStopTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1800))
            guard !Task.isCancelled else { return }
            await self?.stopIfGenerationMatches(expectedGeneration)
        }
    }

    private func stopIfGenerationMatches(_ expectedGeneration: UInt64) {
        guard generation == expectedGeneration else { return }
        cancelActiveListeners()
    }
}
