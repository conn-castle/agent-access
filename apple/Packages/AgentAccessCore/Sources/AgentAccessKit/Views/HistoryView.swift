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
                    NavigationSplitView {
                        history.navigationTitle("History")
                    } detail: {
                        if let selected { details(selected) }
                        else { ContentUnavailableView("Select a request", systemImage: "clock") }
                    }
                    .navigationSplitViewStyle(.balanced)
                } else {
                    NavigationStack {
                        history.navigationTitle("History")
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
                Text("Last 7 days").font(.headline)
                Spacer()
                Button { reloadID = UUID() } label: {
                    Label("Refresh History", systemImage: "arrow.clockwise").labelStyle(.iconOnly)
                        .requestTouchTarget(minWidth: 44)
                }.buttonStyle(.borderless)
            }.padding()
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
                    ContentUnavailableView("No recent requests", systemImage: "clock",
                                           description: Text("Finished requests appear here for 7 days."))
                } else {
                    let days = Dictionary(grouping: entries) { Calendar.current.startOfDay(for: $0.requested) }
                    List {
                        ForEach(days.keys.sorted(by: >), id: \.self) { day in
                            Section(day.formatted(.dateTime.month().day())) {
                                ForEach(days[day] ?? []) { entry in
                                    Button { selectedID = entry.id } label: {
                                        historyRow(entry)
                                    }
                                    .buttonStyle(.plain)
                                    .listRowBackground(selectedID == entry.id ? Color.accentColor.opacity(0.14) : nil)
                                }
                            }
                        }
                    }
                    .accessibilityIdentifier("history.list")
                    .refreshable {
                        let id = reloadID
                        await load(id)
                    }
                }
            } else {
                ProgressView("Loading history…").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }

    }

    private func historyRow(_ entry: HistoryEntry) -> some View {
        HStack {
            Image(systemName: entry.symbol).foregroundStyle(entry.tint).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(entry.details?.command ?? "Can’t decrypt").privacySensitive()
                    .font(.system(.body, design: .monospaced).weight(.medium)).lineLimit(2)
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
        .padding(.vertical, 5)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    private func details(_ entry: HistoryEntry) -> some View {
        Form {
            Section {
                Label(entry.outcome, systemImage: entry.symbol).foregroundStyle(entry.tint)
                if let details = entry.details {
                    Label(details.project, systemImage: "folder").font(.headline)
                    Text(details.command).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    Text(details.reason)
                } else {
                    Text("Can’t decrypt").font(.headline)
                    Text("This device can’t read the encrypted details for this request.").foregroundStyle(.secondary)
                }
            }
            Section {
                LabeledContent("Requested", value: entry.requested.formatted())
                LabeledContent(entry.state == .expired ? "Expired" : "Resolved",
                               value: entry.resolved?.formatted() ?? "Unavailable")
            }
            if let details = entry.details {
                Section {
                    LabeledContent("Host", value: details.host)
                    if let account = details.account { LabeledContent("Account", value: account) }
                    if let harness = details.harness { LabeledContent("Agent", value: harness) }
                    if let model = details.model { LabeledContent("Model", value: model) }
                    if let reasoning = details.reasoning { LabeledContent("Reasoning", value: reasoning) }
                }
            }
        }
        .formStyle(.grouped)
        .accessibilityIdentifier("history.detail")
        #if os(iOS)
        .navigationTitle("Request details")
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
