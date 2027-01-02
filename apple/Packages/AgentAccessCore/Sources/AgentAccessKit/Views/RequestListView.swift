import SwiftUI

public struct RequestListView: View {
    public enum Presentation {
        case automatic
        case compactQueue(onSelect: (String) -> Void)
        case splitQueue(selectedID: String?, onSelect: (String) -> Void)
        case detail(String?, showsBanners: Bool = false)
    }

    @Bindable private var coordinator: AppCoordinator
    private let includeSnoozed: Bool
    private let scopedRequestID: String?
    private let onAddHost: (() -> Void)?
    private let onShowPaywall: (() -> Void)?
    private let forwarderError: String?
    private let onDismissForwarderError: (() -> Void)?
    private let onCopyText: ((String) -> Bool)?
    private let presentation: Presentation
    private let loadsAutomatically: Bool

    @State private var expandedSnoozedID: String?

    public init(
        coordinator: AppCoordinator,
        includeSnoozed: Bool = true,
        scopedRequestID: String? = nil,
        onAddHost: (() -> Void)? = nil,
        onShowPaywall: (() -> Void)? = nil,
        forwarderError: String? = nil,
        onDismissForwarderError: (() -> Void)? = nil,
        onCopyText: ((String) -> Bool)? = nil,
        presentation: Presentation = .automatic,
        loadsAutomatically: Bool = true
    ) {
        self.coordinator = coordinator
        self.includeSnoozed = includeSnoozed
        self.scopedRequestID = scopedRequestID
        self.onAddHost = onAddHost
        self.onShowPaywall = onShowPaywall
        self.forwarderError = forwarderError
        self.onDismissForwarderError = onDismissForwarderError
        self.onCopyText = onCopyText
        self.presentation = presentation
        self.loadsAutomatically = loadsAutomatically
    }

    private var visibleRequests: [DecryptedRequest] {
        let base = includeSnoozed
            ? coordinator.requests
            : coordinator.requests.filter { $0.state == .pending || $0.state == .inProgress }
        if usesSplitQueue, let session = coordinator.activeSession {
            return base.filter { $0.id != session.request.id }
        }
        if let scopedRequestID {
            return base.filter { $0.id == scopedRequestID }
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
        switch presentation {
        case .automatic, .compactQueue:
            if let session = coordinator.activeSession {
                liveSession(session)
                    .navigationTitle("Sign In")
            } else {
                requestQueue
                    .navigationTitle("Requests")
            }
        case .splitQueue:
            requestQueue
                .navigationTitle("Requests")
        case .detail(let requestID, let showsBanners):
            if let session = coordinator.activeSession {
                liveSession(session)
                    .navigationTitle("Sign In")
            } else if let request = visibleRequests.first(where: { $0.id == requestID }) {
                ScrollView {
                    VStack(spacing: 12) {
                        if showsBanners {
                            queueBanners
                        }
                        requestCard(request)
                            .id(request.id)
                    }
                    .frame(maxWidth: 600)
                    .padding(16)
                    .frame(maxWidth: .infinity)
                }
                .background(Color.requestCanvas)
                .navigationTitle("Review request")
            } else {
                ContentUnavailableView("Select a request", systemImage: "checkmark.shield")
                    .accessibilityIdentifier("requests.detail.empty")
            }
        }
    }

    private func liveSession(_ session: ActiveLiveSession) -> some View {
        let isLocalMacHost = coordinator.isRequestFromLocalMac(session.request)
        let error = forwarderError ?? session.errorMessage
        return LiveSessionView(
            session: session,
            isLocalMacHost: isLocalMacHost,
            onSendStdin: { line in
                guard coordinator.activeSession?.sessionInstanceID == session.sessionInstanceID,
                      coordinator.activeSession?.isCompleted == false,
                      coordinator.activeSession?.isFailed == false else { throw CancellationError() }
                try await coordinator.sendStdin(line)
            },
            onOpenLink: { link in
                guard coordinator.activeSession?.sessionInstanceID == session.sessionInstanceID else { return false }
                return await coordinator.openCapturedLink(link)
            },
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
                onDismissForwarderError?()
                coordinator.clearSessionError()
                coordinator.clearError()
            },
            forwarderError: forwarderError,
            countdownReferenceDate: loadsAutomatically ? nil : session.startedAt,
            onCopyText: onCopyText,
            troubleshootingContent: {
                if SessionTroubleshootingView.shouldShow(
                    for: session, isLocalMacHost: isLocalMacHost, hasForwarderError: error != nil
                ) {
                    SessionTroubleshootingView(coordinator: coordinator, session: session, forwarderError: error)
                        .id(session.sessionInstanceID)
                }
            }
        )
        .id(session.sessionInstanceID)
    }

    @ViewBuilder
    private var requestQueue: some View {
        if loadsAutomatically {
            queueScrollView
                .refreshable { await refreshRequests() }
                .task {
                    if coordinator.isSignedIn && coordinator.products.isEmpty && !coordinator.isLoadingProducts {
                        await coordinator.loadSubscriptionProducts()
                    }
                }
        } else {
            queueScrollView
        }
    }

    private var queueScrollView: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                queueBanners

                if usesSplitQueue, let session = coordinator.activeSession {
                    let status = session.isCompleted ? "Completed" : (session.isFailed ? "Failed" : "In Progress")
                    Text(status).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                    RequestQueueRow(request: session.request, activeDeviceName: nil, isSelected: true)
                        .accessibilityAddTraits(.isSelected)
                }

                if visibleRequests.isEmpty && coordinator.activeSession == nil {
                    emptyStateView
                        .frame(maxWidth: .infinity)
                } else {
                    let pending = visibleRequests.filter { $0.state == .pending }
                    let inProgress = visibleRequests.filter { $0.state == .inProgress }
                    let snoozed = visibleRequests.filter { $0.state == .snoozed }
                    requestSection("In Progress", requests: inProgress, showHeading: true)
                    requestSection("Pending", requests: pending, showHeading: usesSplitQueue || pending.count > 1)
                    requestSection("Snoozed", requests: snoozed, showHeading: true)
                }
            }
            .padding(16)
        }
        .background(Color.requestCanvas)
        .accessibilityIdentifier("requests.queue")
    }

    private var usesSplitQueue: Bool {
        if case .splitQueue = presentation { return true }
        return false
    }

    @ViewBuilder
    private func requestSection(_ title: LocalizedStringKey, requests: [DecryptedRequest], showHeading: Bool) -> some View {
        if !requests.isEmpty {
            if showHeading {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)
            }
            ForEach(requests) { request in
                switch presentation {
                case .splitQueue(let selectedID, let onSelect):
                    requestRow(request, isSelected: coordinator.activeSession?.request.id == request.id ||
                               (coordinator.activeSession == nil && selectedID == request.id)) {
                        onSelect(request.id)
                    }
                    .disabled(coordinator.activeSession != nil)
                case .compactQueue(let onSelect) where request.state == .snoozed:
                    requestRow(request, isSelected: false) { onSelect(request.id) }
                case .automatic where request.state == .snoozed:
                    requestRow(request, isSelected: expandedSnoozedID == request.id) {
                        expandedSnoozedID = expandedSnoozedID == request.id ? nil : request.id
                    }
                    if expandedSnoozedID == request.id {
                        requestCard(request)
                    }
                default:
                    requestCard(request)
                }
            }
        }
    }

    private func requestRow(_ request: DecryptedRequest, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            RequestQueueRow(request: request, activeDeviceName: activeDeviceName(for: request), isSelected: isSelected)
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityIdentifier("requests.row.\(request.id)")
    }

    private func activeDeviceName(for request: DecryptedRequest) -> String? {
        request.activeDeviceID.flatMap { coordinator.deviceDisplayName(for: $0) }
    }

    private func requestCard(_ request: DecryptedRequest) -> some View {
        RequestDetailCard(
            request: request,
            hasActiveSession: (coordinator.activeSession != nil && coordinator.activeSession?.isFailed != true) || coordinator.isStartingSession,
            isStartingThisRequest: coordinator.startingRequestID == request.id,
            activeDeviceName: activeDeviceName(for: request),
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

    @ViewBuilder
    private var queueBanners: some View {
        if coordinator.accountKeySyncPending {
            StatusBanner(
                tone: .warning,
                message: "Waiting for iCloud Keychain to sync your encryption key from another device.",
                actionTitle: "Retry",
                onAction: { Task { await coordinator.retryAccountKeySync() } }
            )
        }

        if let error = coordinator.lastError,
           !(isConfirmedInactiveSubscription && coordinator.lastErrorIsSubscriptionInactive) {
            if visibleRequests.isEmpty {
                StatusBanner(
                    tone: .error,
                    message: error,
                    actionTitle: "Retry",
                    onAction: { Task { await refreshRequests() } }
                )
            } else {
                StatusBanner(tone: .error, message: error, onDismiss: { coordinator.clearError() })
            }
        }

        if isConfirmedInactiveSubscription && (!visibleRequests.isEmpty || (coordinator.hasLoadedDevices && !coordinator.hosts.isEmpty)) {
            StatusBanner(
                tone: .info,
                message: planBannerMessage,
                actionTitle: onShowPaywall != nil ? planActionTitle : nil,
                onAction: onShowPaywall
            )
        }
    }

    private func refreshRequests() async {
        do {
            if !coordinator.hasLoadedDevices {
                try await coordinator.refreshDevices()
            }
            try await coordinator.refreshRequests()
        } catch is CancellationError {
            return
        } catch {
            coordinator.lastError = error.localizedDescription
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
            .padding(.vertical, 20)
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
            .padding(.vertical, 20)
        } else if !coordinator.hasLoadedDevices {
            ProgressView("Loading…")
                .padding(.vertical, 24)
        } else {
            VStack(spacing: 12) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: 38))
                    .foregroundStyle(.tint)

                VStack(spacing: 4) {
                    Text("All clear")
                        .font(.headline)

                    Text("No requests need your attention.")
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
            .padding(.vertical, 20)
        }
    }
}


private struct RequestQueueRow: View {
    let request: DecryptedRequest
    let activeDeviceName: String?
    let isSelected: Bool

    private var context: String {
        [request.projectDisplay, request.accountDisplay ?? ""]
            .filter { !$0.isEmpty }
            .joined(separator: " · ")
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: request.state == .snoozed ? "clock" : "terminal")
                .foregroundStyle(isSelected ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                Text(request.hostName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(isSelected ? Color.accentColor : .primary)
                if request.requiresAppUpdate {
                    Text("Update required")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if !context.isEmpty {
                    Text(context)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                if request.state == .inProgress && !isSelected {
                    Text("In progress on \(activeDeviceName ?? "another device")")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer(minLength: 4)

            RequestQueueTime(request: request, inRow: true)
        }
        .padding(10)
        .requestTouchTarget()
        .background {
            RoundedRectangle(cornerRadius: 10)
                .fill(isSelected ? Color.requestSelection : Color.requestSurface)
        }
        .contentShape(.rect(cornerRadius: 10))
    }
}
