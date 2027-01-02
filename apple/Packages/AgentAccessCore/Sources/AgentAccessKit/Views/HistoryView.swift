import AgentAccessProtocol
import SwiftUI

public struct HistoryView: View {
    private let coordinator: AppCoordinator
    @Environment(\.scenePhase) private var phase
    @State private var entries: [HistoryEntry]?
    @State private var failure: String?
    @State private var retrying = false
    @State private var reloadID = UUID()

    #if os(macOS)
    @Binding private var selectedID: String?

    public init(coordinator: AppCoordinator, selectedID: Binding<String?>) {
        self.coordinator = coordinator
        _selectedID = selectedID
    }
    #else
    @State private var selectedID: String?

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }
    #endif

    public var body: some View {
        Group {
            #if os(iOS)
            WideLayoutReader { isWide in
                if isWide {
                    ListDetailSplit {
                        history.navigationTitle("History")
                            .toolbarTitleDisplayMode(.inlineLarge)
                    } detail: {
                        if let selected { details(selected) }
                        else { ContentUnavailableView("Select a request", systemImage: "clock") }
                    }
                } else {
                    NavigationStack {
                        history.navigationTitle("History")
                            .toolbarTitleDisplayMode(.inlineLarge)
                            .navigationDestination(item: $selectedID) { _ in
                                if let selected { details(selected) }
                            }
                    }
                }
            }
            #else
            ZStack {
                history
                    .opacity(selected == nil ? 1 : 0)
                    .accessibilityHidden(selected != nil)
                    .allowsHitTesting(selected == nil)
                if let selected { details(selected) }
            }
            #endif
        }
        .task(id: reloadID) { await load(reloadID) }
        .onChange(of: phase) { _, new in
            if new == .active { reloadID = UUID() }
        }
        .onDisappear {
            reloadID = UUID()
            entries = nil
            selectedID = nil
            failure = nil
        }
    }

    private var selected: HistoryEntry? { entries?.first { $0.id == selectedID } }

    private func load(_ id: UUID) async {
        failure = nil
        do {
            let results = try await coordinator.requestHistory()
            try Task.checkCancellation()
            guard id == reloadID else { return }
            entries = results
            if selected == nil { selectedID = nil }
            #if DEBUG
            if let scene = CaptureScenario.current?.scene {
                CaptureScenario.historyLoaded = scene != "history.error" && (scene == "history.empty" ? results.isEmpty : results.first?.details != nil)
                if scene == "history.detail" { selectedID = results.first?.id }
                if scene == "history.unreadable" { selectedID = results.last?.id }
            }
            #endif
        } catch is CancellationError {
            return
        } catch {
            guard id == reloadID, !Task.isCancelled else { return }
            selectedID = nil
            entries = nil
            #if DEBUG
            CaptureScenario.historyLoaded = CaptureScenario.current?.scene == "history.error"
            #endif
            failure = coordinator.accountKeySyncPending || !coordinator.accountKeyReady
                ? "Waiting for your encryption key to sync via iCloud Keychain."
                : "Couldn’t load history. Check your connection and try again."
        }
    }

    private var history: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Last 7 days").font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                Spacer()
                #if os(macOS)
                Button { reloadID = UUID() } label: {
                    Label("Refresh History", systemImage: "arrow.clockwise").labelStyle(.iconOnly)
                        .requestTouchTarget(minWidth: 44)
                }
                .buttonStyle(.plain)
                .help("Refresh History")
                #endif
            }
            .padding(.horizontal, 18)
            .padding(.top, 12)
            .padding(.bottom, 6)
            .background(Color.requestCanvas)
            if let failure {
                ContentUnavailableView {
                    Label("History unavailable", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(failure)
                } actions: {
                    Button("Retry") {
                        retrying = true
                        Task {
                            defer { retrying = false }
                            if !coordinator.accountKeyReady { await coordinator.retryAccountKeySync() }
                            reloadID = UUID()
                        }
                    }.disabled(retrying)
                }
            } else if let entries {
                if entries.isEmpty {
                    ContentUnavailableView {
                        Label("No recent requests", systemImage: "checkmark.shield")
                    } description: {
                        Text("Finished requests appear here for 7 days.")
                    } actions: {
                        #if os(iOS)
                        Button("Refresh") { reloadID = UUID() }
                        #endif
                    }
                } else {
                    let days = Dictionary(grouping: entries) { Calendar.current.startOfDay(for: $0.requested) }
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 16) {
                            ForEach(days.keys.sorted(by: >), id: \.self) { day in
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(dayTitle(day))
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .padding(.leading, 6)
                                        .accessibilityAddTraits(.isHeader)
                                    DividedRows {
                                        ForEach(days[day] ?? []) { entry in
                                            Button { selectedID = entry.id } label: {
                                                historyRow(entry)
                                            }
                                            .buttonStyle(.plain)
                                            .accessibilityAddTraits(selectedID == entry.id ? .isSelected : [])
                                            .background(selectedID == entry.id ? Color.requestSelection : .clear)
                                        }
                                    }
                                    .clipShape(RoundedRectangle(cornerRadius: 14))
                                    .requestGroup()
                                }
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.bottom, 16)
                    }
                    .accessibilityIdentifier("history.list")
                    .refreshable { await load(reloadID) }
                }
            } else {
                ProgressView("Loading history…").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(Color.requestCanvas)
    }

    private func dayTitle(_ day: Date) -> String {
        if Calendar.current.isDateInToday(day) { return String(localized: "Today") }
        if Calendar.current.isDateInYesterday(day) { return String(localized: "Yesterday") }
        return day.formatted(.dateTime.month().day())
    }

    private func historyRow(_ entry: HistoryEntry) -> some View {
        HStack {
            Image(systemName: entry.symbol).foregroundStyle(entry.tint).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(entry.details?.command ?? "Can’t decrypt").privacySensitive()
                    .font(.system(.callout, design: .monospaced).weight(.semibold)).lineLimit(2)
                HStack {
                    if let details = entry.details {
                        Text(details.project).foregroundStyle(Color.accentColor).lineLimit(1)
                    }
                    Text(entry.outcome).foregroundStyle(.secondary)
                }.font(.subheadline)
            }
            Spacer()
            Text(entry.requested, style: .time).font(.caption).foregroundStyle(.secondary)
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary).accessibilityHidden(true)
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 12)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    private func details(_ entry: HistoryEntry) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Label(entry.outcome, systemImage: entry.symbol)
                    .font(.headline)
                    .foregroundStyle(entry.tint)
                if let details = entry.details {
                    RequestSummary(project: details.project, command: details.command, reason: details.reason)
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Can’t decrypt").font(.headline)
                        Text("This device can’t read the encrypted details for this request.")
                            .foregroundStyle(.secondary)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .requestGroup()
                }
                DividedRows {
                    RequestField("Requested", entry.requested.formatted(date: .abbreviated, time: .shortened))
                    RequestField(entry.state == .expired ? "Expired" : "Resolved",
                                 entry.resolved?.formatted(date: .abbreviated, time: .shortened) ?? "Unavailable")
                }.requestGroup()
                if let details = entry.details {
                    RequestMetadataRows(host: details.host, account: details.account,
                                        harness: details.harness, model: details.model, reasoning: details.reasoning)
                }
            }
            .padding(14)
            .frame(maxWidth: 620)
            .frame(maxWidth: .infinity)
        }
        .background(Color.requestCanvas)
        .accessibilityIdentifier("history.detail")
        #if os(iOS)
        .navigationTitle("Request details")
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

private extension HistoryEntry {
    var outcome: String { formatRequestState(state).capitalized }
    var symbol: String {
        switch state {
        case .completed: "checkmark.circle"
        case .denied: "nosign"
        case .cancelled: "xmark.circle"
        default: "clock"
        }
    }
    var tint: Color {
        switch state {
        case .completed: .green
        case .denied: .red
        case .expired: .orange
        default: .secondary
        }
    }
}
