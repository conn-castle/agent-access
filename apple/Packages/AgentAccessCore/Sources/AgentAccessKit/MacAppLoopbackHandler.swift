#if os(macOS)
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
    private var activeForwarders: [LoopbackForwarder] = []
    private var activeOpenedSession: (sessionInstanceID: UUID, url: URL)?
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
        activeForwarders.first?.sessionInstanceID == sessionInstanceID && activeForwarders.allSatisfy(\.isListening)
    }

    public func cancelActiveListeners() {
        generation &+= 1
        activeOpenedSession = nil
        idleStopTask?.cancel()
        idleStopTask = nil
        for forwarder in activeForwarders {
            forwarder.stop()
        }
        activeForwarders.removeAll()
    }

    public func cancelActiveListeners(forSessionInstanceID sessionInstanceID: UUID) {
        if activeForwarders.first?.sessionInstanceID == sessionInstanceID
            || activeOpenedSession?.sessionInstanceID == sessionInstanceID
            || (activeForwarders.isEmpty && activeOpenedSession == nil) {
            cancelActiveListeners()
        } else {
            generation &+= 1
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

        let currentGeneration = await stopForwardersAndWait(clearOpenedSession: true)
        guard generation == currentGeneration, !Task.isCancelled else {
            throw CancellationError()
        }

        let targets = LoopbackForwarder.resolveTargets(
            for: url,
            discoveredTargets: context.discoveredLoopbackTargets
        )
        if !targets.isEmpty {
            var started: [LoopbackForwarder] = []
            do {
                for target in targets {
                    let forwarder = LoopbackForwarder(target: target, context: context)
                    try await forwarder.start()
                    guard generation == currentGeneration, !Task.isCancelled else {
                        forwarder.stop()
                        throw CancellationError()
                    }
                    started.append(forwarder)
                }
            } catch {
                for forwarder in started {
                    forwarder.stop()
                }
                throw error
            }

            activeForwarders = started
            scheduleIdleStop(expectedGeneration: currentGeneration)
        }

        guard await openURL(url) else {
            if generation == currentGeneration {
                cancelActiveListeners()
            }
            throw MacLoopbackError.failedToOpenURL(url)
        }

        guard generation == currentGeneration else { return }
        if Task.isCancelled {
            cancelActiveListeners()
            throw CancellationError()
        }
        activeOpenedSession = (sessionInstanceID: context.sessionInstanceID, url: url)
    }

    public func reconcileLoopbackListeners(context: LoopbackForwardContext) async throws {
        guard let activeOpenedSession,
              activeOpenedSession.sessionInstanceID == context.sessionInstanceID else {
            return
        }

        if context.isLocalMacHost {
            await stopForwardersAndWait(clearOpenedSession: true)
            return
        }

        let desiredTargets = LoopbackForwarder.resolveTargets(
            for: activeOpenedSession.url,
            discoveredTargets: context.discoveredLoopbackTargets
        )
        if desiredTargets.isEmpty {
            await stopForwardersAndWait(clearOpenedSession: false)
            return
        }

        let desiredSet = Set(desiredTargets)
        var keptByTarget: [LoopbackTarget: LoopbackForwarder] = [:]
        var removed: [LoopbackForwarder] = []
        for forwarder in activeForwarders {
            if forwarder.sessionInstanceID == context.sessionInstanceID,
               desiredSet.contains(forwarder.target),
               forwarder.isListening,
               keptByTarget[forwarder.target] == nil {
                keptByTarget[forwarder.target] = forwarder
            } else {
                removed.append(forwarder)
            }
        }

        let targetsToStart = desiredTargets.filter { keptByTarget[$0] == nil }
        if removed.isEmpty && targetsToStart.isEmpty {
            return
        }

        generation &+= 1
        let currentGeneration = generation
        idleStopTask?.cancel()
        idleStopTask = nil
        activeForwarders = desiredTargets.compactMap { keptByTarget[$0] }

        for forwarder in removed {
            await forwarder.stopAndWait()
        }

        guard generation == currentGeneration, !Task.isCancelled else {
            throw CancellationError()
        }

        var startedByTarget: [LoopbackTarget: LoopbackForwarder] = [:]
        do {
            for target in targetsToStart {
                let forwarder = LoopbackForwarder(target: target, context: context)
                try await forwarder.start()
                guard generation == currentGeneration, !Task.isCancelled else {
                    forwarder.stop()
                    throw CancellationError()
                }
                startedByTarget[target] = forwarder
            }
        } catch {
            for forwarder in startedByTarget.values {
                forwarder.stop()
            }
            if generation == currentGeneration, !activeForwarders.isEmpty {
                scheduleIdleStop(expectedGeneration: currentGeneration)
            }
            throw error
        }

        guard generation == currentGeneration, !Task.isCancelled else {
            for forwarder in startedByTarget.values {
                forwarder.stop()
            }
            throw CancellationError()
        }

        activeForwarders = desiredTargets.compactMap { keptByTarget[$0] ?? startedByTarget[$0] }
        if !activeForwarders.isEmpty {
            scheduleIdleStop(expectedGeneration: currentGeneration)
        }
    }

    public func clearBrowserSession() async throws {
        cancelActiveListeners()
    }

    @discardableResult
    private func stopForwardersAndWait(clearOpenedSession: Bool) async -> UInt64 {
        generation &+= 1
        let currentGeneration = generation
        if clearOpenedSession {
            activeOpenedSession = nil
        }
        idleStopTask?.cancel()
        idleStopTask = nil
        let toStop = activeForwarders
        activeForwarders.removeAll()
        for forwarder in toStop {
            await forwarder.stopAndWait()
        }
        return currentGeneration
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
#endif
