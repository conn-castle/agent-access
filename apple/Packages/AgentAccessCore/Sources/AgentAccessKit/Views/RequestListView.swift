import SwiftUI

public struct RequestListView<SessionTroubleshooting: View>: View {
    @Bindable private var coordinator: AppCoordinator
    private let includeSnoozed: Bool
    private let scopedRequestID: String?
    private let onAddHost: (() -> Void)?
    private let onShowPaywall: (() -> Void)?
    private let sessionTroubleshooting: (ActiveLiveSession) -> SessionTroubleshooting

    public init(
        coordinator: AppCoordinator,
        includeSnoozed: Bool = true,
        scopedRequestID: String? = nil,
        onAddHost: (() -> Void)? = nil,
        onShowPaywall: (() -> Void)? = nil,
        @ViewBuilder sessionTroubleshooting: @escaping (ActiveLiveSession) -> SessionTroubleshooting = { _ in EmptyView() }
    ) {
        self.coordinator = coordinator
        self.includeSnoozed = includeSnoozed
        self.scopedRequestID = scopedRequestID
        self.onAddHost = onAddHost
        self.onShowPaywall = onShowPaywall
        self.sessionTroubleshooting = sessionTroubleshooting
    }

    private var clearBrowserSessionAction: (() -> Void)? {
        #if os(iOS)
        return {
            Task {
                await coordinator.clearBrowserSession()
            }
        }
        #else
        return nil
        #endif
    }

    private var visibleRequests: [DecryptedRequest] {
        let base = includeSnoozed
            ? coordinator.requests
            : coordinator.requests.filter { $0.state == .pending || $0.state == .inProgress }
        if let scopedRequestID {
            let scoped = base.filter { $0.id == scopedRequestID }
            if !scoped.isEmpty {
                return scoped
            }
        }
        return base
    }

    private var isConfirmedInactiveSubscription: Bool {
        coordinator.entitlement?.active == false
    }

    private var planActionTitle: String {
        coordinator.isEligibleForFreeTrial ? "Start Free Trial" : "View Plan"
    }

    private var planBannerMessage: String {
        if coordinator.isEligibleForFreeTrial {
            return "Start your free trial to receive authentication requests from paired hosts."
        }
        return "An active plan is required to receive authentication requests from paired hosts."
    }

    public var body: some View {
        Group {
            if let session = coordinator.activeSession {
                LiveSessionView(
                    session: session,
                    isLocalMacHost: coordinator.isRequestFromLocalMac(session.request),
                    onSendStdin: { line in
                        try await coordinator.sendStdin(line)
                    },
                    onOpenLink: { link in
                        await coordinator.openCapturedLink(link)
                    },
                    onClearBrowserSession: clearBrowserSessionAction,
                    onAbort: {
                        Task {
                            await coordinator.abortActiveSession()
                        }
                    },
                    onDismissCompleted: {
                        coordinator.dismissCompletedSession()
                    },
                    onDismissFailed: {
                        coordinator.dismissFailedSession()
                    },
                    onRetryFailed: {
                        Task {
                            do {
                                try await coordinator.retryFailedSession()
                            } catch is CancellationError {
                                // Ignore task cancellation.
                            } catch {
                                coordinator.lastError = error.localizedDescription
                            }
                        }
                    },
                    onDismissError: {
                        coordinator.clearSessionError()
                        coordinator.clearError()
                    },
                    troubleshootingContent: {
                        sessionTroubleshooting(session)
                    }
                )
            } else {
                requestListBody
            }
        }
        #if os(iOS)
        .navigationTitle(coordinator.activeSession == nil ? "Requests" : "Login Request")
        .toolbarTitleDisplayMode(.inlineLarge)
        #else
        .navigationTitle(coordinator.activeSession == nil ? "Requests" : "Sign In")
        #endif
        .task {
            if coordinator.isSignedIn && coordinator.products.isEmpty && !coordinator.isLoadingProducts {
                await coordinator.loadSubscriptionProducts()
            }
        }
    }

    private var requestListBody: some View {
        ScrollView {
            LazyVStack(spacing: 12) {
                if coordinator.accountKeySyncPending {
                    StatusBanner(
                        tone: .warning,
                        message: "Waiting for iCloud Keychain to sync your encryption key from another device.",
                        actionTitle: "Retry",
                        onAction: {
                            Task {
                                await coordinator.retryAccountKeySync()
                            }
                        }
                    )
                }

                if let error = coordinator.lastError,
                   !(isConfirmedInactiveSubscription && coordinator.lastErrorIsSubscriptionInactive) {
                    StatusBanner(
                        tone: .error,
                        message: error,
                        onDismiss: {
                            coordinator.clearError()
                        }
                    )
                }

                if isConfirmedInactiveSubscription && (!visibleRequests.isEmpty || (coordinator.hasLoadedDevices && !coordinator.hosts.isEmpty)) {
                    StatusBanner(
                        tone: .info,
                        message: planBannerMessage,
                        actionTitle: onShowPaywall != nil ? planActionTitle : nil,
                        onAction: onShowPaywall
                    )
                }

                if visibleRequests.isEmpty {
                    emptyStateView
                } else {
                    ForEach(visibleRequests) { request in
                        RequestDetailCard(
                            request: request,
                            hasActiveSession: (coordinator.activeSession != nil && coordinator.activeSession?.isFailed != true) || coordinator.isStartingSession,
                            isStartingThisRequest: coordinator.startingRequestID == request.id,
                            activeDeviceName: request.activeDeviceID.flatMap { coordinator.deviceDisplayName(for: $0) },
                            onReady: {
                                Task {
                                    do {
                                        try await coordinator.startReady(requestID: request.id)
                                    } catch is CancellationError {
                                        // Ignore task cancellation.
                                    } catch {
                                        coordinator.lastError = error.localizedDescription
                                    }
                                }
                            },
                            onSnooze: { duration in
                                Task {
                                    do {
                                        try await coordinator.snooze(requestID: request.id, durationSeconds: duration)
                                    } catch is CancellationError {
                                        // Ignore task cancellation.
                                    } catch {
                                        coordinator.lastError = error.localizedDescription
                                    }
                                }
                            },
                            onDeny: { reason in
                                Task {
                                    do {
                                        try await coordinator.deny(requestID: request.id, reason: reason)
                                    } catch is CancellationError {
                                        // Ignore task cancellation.
                                    } catch {
                                        coordinator.lastError = error.localizedDescription
                                    }
                                }
                            }
                        )
                    }
                }
            }
            .padding(16)
        }
        .refreshable {
            do {
                try await coordinator.refreshRequests()
            } catch is CancellationError {
                // Ignore task cancellation.
            } catch {
                coordinator.lastError = error.localizedDescription
            }
        }
    }

    @ViewBuilder
    private var emptyStateView: some View {
        if coordinator.isRestoringSession {
            ProgressView("Loading…")
                .padding(.top, 48)
        } else if coordinator.accountKeySyncPending || (coordinator.lastError != nil && !coordinator.lastErrorIsSubscriptionInactive) {
            EmptyView()
        } else if coordinator.hasLoadedDevices && coordinator.hosts.isEmpty {
            VStack(spacing: 14) {
                Image(systemName: "laptopcomputer.and.iphone")
                    .font(.system(size: 38))
                    .foregroundStyle(.tint)

                VStack(spacing: 4) {
                    Text("Pair Your First Host")
                        .font(.headline)

                    Text("Run this command on the machine where your AI agents run, then pair it here:")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                Text("agent-access init")
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                if let onAddHost {
                    Button("Pair a Host", action: onAddHost)
                        .buttonStyle(PrimaryActionButtonStyle(compact: true))
                }

                if isConfirmedInactiveSubscription, let onShowPaywall {
                    Button(planActionTitle, action: onShowPaywall)
                        .buttonStyle(.borderless)
                        .font(.footnote)
                        .foregroundStyle(.tint)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 36)
        } else if isConfirmedInactiveSubscription {
            VStack(spacing: 14) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 38))
                    .foregroundStyle(.tint)

                VStack(spacing: 4) {
                    Text(coordinator.isEligibleForFreeTrial ? "Start Your Free Trial" : "Subscription Required")
                        .font(.headline)

                    Text("An active plan is required for paired hosts to send authentication requests.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                if let onShowPaywall {
                    Button(planActionTitle, action: onShowPaywall)
                        .buttonStyle(PrimaryActionButtonStyle(compact: true))
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 36)
        } else {
            VStack(spacing: 12) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: 38))
                    .foregroundStyle(.secondary)

                VStack(spacing: 4) {
                    Text("All Clear")
                        .font(.headline)

                    Text("When an agent requests authentication, it will appear here.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                Button("Try a Test Session") {
                    do {
                        try coordinator.startTestRequest()
                    } catch {
                        coordinator.lastError = error.localizedDescription
                    }
                }
                .buttonStyle(.borderless)
                .font(.footnote)
                .foregroundStyle(.tint)
                .padding(.top, 4)
            }
            .padding(.horizontal, 16)
            .padding(.top, 44)
        }
    }
}
