import AgentAccessE2EE
import AgentAccessProtocol
import Foundation

public actor SessionFrameSender {
    private struct QueuedWrite: Sendable {
        let frame: Agentaccess_V1_SessionFrame
        let outcome: Agentaccess_V1_CommandOutcome
        let continuation: CheckedContinuation<Void, Error>
    }

    public let requestID: String
    public let attempt: UInt32
    public let sessionInstanceID: UUID

    private let socket: AppSessionSocket
    private let cipher: SessionCipher
    private let onSendFailure: (@Sendable (UUID, Error) async -> Void)?
    private let streamContinuation: AsyncStream<QueuedWrite>.Continuation

    private var isClosed = false
    private var closeError: Error?

    public init(
        requestID: String,
        attempt: UInt32,
        sessionInstanceID: UUID,
        socket: AppSessionSocket,
        cipher: SessionCipher,
        onSendFailure: (@Sendable (UUID, Error) async -> Void)? = nil
    ) {
        self.requestID = requestID
        self.attempt = attempt
        self.sessionInstanceID = sessionInstanceID
        self.socket = socket
        self.cipher = cipher
        self.onSendFailure = onSendFailure

        let (stream, continuation) = AsyncStream<QueuedWrite>.makeStream()
        self.streamContinuation = continuation
        Task { [weak self] in
            for await item in stream {
                guard let self else {
                    item.continuation.resume(throwing: AppCoordinatorError.noActiveSession)
                    continue
                }
                await self.process(item)
            }
        }
    }

    deinit {
        streamContinuation.finish()
    }

    public func send(
        _ frame: Agentaccess_V1_SessionFrame,
        outcome: Agentaccess_V1_CommandOutcome = .unspecified
    ) async throws {
        if isClosed {
            throw closeError ?? AppCoordinatorError.noActiveSession
        }

        let streamCont = self.streamContinuation
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let item = QueuedWrite(frame: frame, outcome: outcome, continuation: continuation)
            if case .terminated = streamCont.yield(item) {
                continuation.resume(throwing: AppCoordinatorError.noActiveSession)
            }
        }
    }

    public func close() {
        isClosed = true
        if closeError == nil {
            closeError = AppCoordinatorError.noActiveSession
        }
        streamContinuation.finish()
    }

    private func process(_ item: QueuedWrite) async {
        if isClosed {
            item.continuation.resume(throwing: closeError ?? AppCoordinatorError.noActiveSession)
            return
        }

        do {
            let wire = try cipher.seal(item.frame, outcome: item.outcome)
            try await socket.send(wire)
            item.continuation.resume(returning: ())
        } catch {
            isClosed = true
            closeError = error
            streamContinuation.finish()
            item.continuation.resume(throwing: error)
            if let onSendFailure {
                await onSendFailure(sessionInstanceID, error)
            }
        }
    }
}
