import SwiftUI

public struct RequestListView: View {
    @Bindable private var coordinator: AppCoordinator

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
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

    public var body: some View {
        Group {
            if let session = coordinator.activeSession {
                LiveSessionView(
                    session: session,
                    onSendStdin: { line in
                        Task {
                            do {
                                try await coordinator.sendStdin(line)
                            } catch is CancellationError {
                                // Ignore task cancellation.
                            } catch {
                                coordinator.lastError = error.localizedDescription
                            }
                        }
                    },
                    onOpenLink: { link in
                        Task {
                            await coordinator.openCapturedLink(link)
                        }
                    },
                    onClearBrowserSession: clearBrowserSessionAction,
                    onAbort: {
                        Task {
                            await coordinator.abortActiveSession()
                        }
                    },
                    onDismissCompleted: {
                        coordinator.dismissCompletedSession()
                    }
                )
            } else {
                requestListBody
            }
        }
        .navigationTitle("Requests")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    Task {
                        do {
                            try await coordinator.refreshRequests()
                        } catch is CancellationError {
                            // Ignore task cancellation.
                        } catch {
                            coordinator.lastError = error.localizedDescription
                        }
                    }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
            }
        }
    }

    private var requestListBody: some View {
        ScrollView {
            LazyVStack(spacing: 14) {
                if coordinator.accountKeySyncPending {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Waiting for your iCloud Keychain encryption key to sync from your other Apple device...")
                            .font(.subheadline)
                        Spacer()
                        Button("Retry") {
                            Task {
                                await coordinator.retryAccountKeySync()
                            }
                        }
                        .buttonStyle(.bordered)
                        .font(.caption)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                }

                if let error = coordinator.lastError {
                    Text(error)
                        .font(.subheadline)
                        .foregroundStyle(.red)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                }

                if coordinator.requests.isEmpty {
                    ContentUnavailableView(
                        "No Pending Requests",
                        systemImage: "checkmark.shield",
                        description: Text("When an agent requests authentication, it will appear here.")
                    )
                    .padding(.top, 48)
                } else {
                    ForEach(coordinator.requests) { request in
                        RequestDetailCard(
                            request: request,
                            hasActiveSession: coordinator.activeSession != nil || coordinator.isStartingSession,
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
                            onDeny: {
                                Task {
                                    do {
                                        try await coordinator.deny(requestID: request.id)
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
            .padding()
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
}
