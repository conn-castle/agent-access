import SwiftUI
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

struct PreferenceGroup<Content: View>: View {
    let title: String?
    let actionTitle: String?
    let action: (() -> Void)?
    let content: Content

    init(
        _ title: String? = nil,
        actionTitle: String? = nil,
        action: (() -> Void)? = nil,
        @ViewBuilder content: () -> Content
    ) {
        self.title = title
        self.actionTitle = actionTitle
        self.action = action
        self.content = content()
    }

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 6) {
            if let title {
                HStack {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    if let actionTitle, let action {
                        Button(actionTitle, systemImage: "plus", action: action)
                            .labelStyle(.titleAndIcon)
                            .buttonStyle(.plain)
                            .fontWeight(.semibold)
                            .foregroundStyle(.tint)
                    }
                }
                .padding(.horizontal, 4)
            }
            DividedRows { content }
                .requestGroup()
                .labeledContentStyle(PreferenceValueStyle())
        }
        #else
        Section {
            content
        } header: {
            if let title { Text(title) }
        }
        #endif
    }
}

#if os(macOS)
private struct PreferenceValueStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            configuration.label.layoutPriority(1)
            Spacer(minLength: 0)
            configuration.content
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
#endif

extension View {
    func preferenceRow() -> some View {
        #if os(macOS)
        frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
        #else
        frame(minHeight: 44, alignment: .leading)
            .listRowInsets(EdgeInsets(top: 1, leading: 14, bottom: 1, trailing: 14))
        #endif
    }
}

@MainActor
func copyPreferenceText(_ value: String) -> Bool {
    #if DEBUG
    if CaptureScenario.current != nil { return true }
    #endif
    #if os(macOS)
    NSPasteboard.general.clearContents()
    return NSPasteboard.general.setString(value, forType: .string)
    #else
    UIPasteboard.general.string = value
    return true
    #endif
}

public enum SettingsPage: String, CaseIterable, Identifiable {
    case overview = "Settings"
    case account = "Account"
    case subscription = "Subscription"
    case diagnostics = "Diagnostics"
    case supportAndLegal = "Support & Legal"
    case deleteAccount = "Delete Account"

    public var id: Self { self }
}

public struct SettingsView<LeadingSections: View>: View {
    private let coordinator: AppCoordinator
    private let page: SettingsPage
    private let onShowPaywall: () -> Void
    private let onStartedTestSession: () -> Void
    private let onRequestDeleteAccountReauth: () -> Void
    private let onOpenDevices: (() -> Void)?
    private let onNavigate: ((SettingsPage) -> Void)?
    private let authError: String?
    private let authInProgress: Bool
    private let leadingSections: LeadingSections

    /// iOS only: the wide sidebar selection, and the pushed page at compact width.
    @State private var selection: SettingsPage = .account
    #if os(iOS)
    @Environment(\.dynamicTypeSize) private var typeSize
    #endif
    @State private var showDeleteConfirmation = false
    @State private var copiedDiagnostics = false
    @State private var copyResetTask: Task<Void, Never>?

    public init(
        coordinator: AppCoordinator,
        onShowPaywall: @escaping () -> Void = {},
        onStartedTestSession: @escaping () -> Void = {},
        onRequestDeleteAccountReauth: @escaping () -> Void = {},
        page: SettingsPage = .overview,
        onOpenDevices: (() -> Void)? = nil,
        onNavigate: ((SettingsPage) -> Void)? = nil,
        authError: String? = nil,
        authInProgress: Bool = false,
        @ViewBuilder leadingSections: () -> LeadingSections = { EmptyView() }
    ) {
        self.coordinator = coordinator
        self.page = page
        self.onShowPaywall = onShowPaywall
        self.onStartedTestSession = onStartedTestSession
        self.onRequestDeleteAccountReauth = onRequestDeleteAccountReauth
        self.onOpenDevices = onOpenDevices
        self.onNavigate = onNavigate
        self.authError = authError
        self.authInProgress = authInProgress
        self.leadingSections = leadingSections()
    }

    public var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 12) {
            errorBanner
            if page == .overview {
                leadingSections
                PreferenceGroup("Manage") {
                    if let onOpenDevices {
                        destination("Devices", systemImage: "laptopcomputer.and.iphone", action: onOpenDevices)
                    }
                    destination("Account & Subscription", systemImage: "person.crop.circle") { navigate(.account) }
                }
                helpSection
            } else {
                content(for: page)
            }
        }
        .onDisappear(perform: resetDiagnosticsCopy)
        #else
        WideLayoutReader { isWide in
            if isWide {
                ListDetailSplit {
                    List {
                        ForEach([SettingsPage.account, .subscription, .diagnostics, .supportAndLegal]) { page in
                            Button { selection = page } label: {
                                Text(page.rawValue)
                                    .fontWeight(selection == page ? .semibold : .regular)
                                    .foregroundStyle(selection == page ? Color.accentColor : .primary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .contentShape(Rectangle())
                            }
                            .accessibilityAddTraits(selection == page ? .isSelected : [])
                            .listRowBackground(selection == page ? Color.requestSelection : Color.requestSurface)
                        }
                        PreferenceGroup("Help") { testButton.listRowBackground(Color.requestSurface) }
                    }
                    .listStyle(.insetGrouped)
                    .scrollContentBackground(.hidden)
                    .background(Color.requestCanvas)
                    .navigationTitle("Settings")
                    .toolbarTitleDisplayMode(.inlineLarge)
                } detail: {
                    Form {
                        errorBanner
                        content(for: selection)
                    }
                    .frame(maxWidth: 620)
                    .frame(maxWidth: .infinity)
                    .background(Color.requestCanvas)
                    .navigationTitle(selection.rawValue)
                    .toolbarTitleDisplayMode(.inlineLarge)
                }
            } else {
                NavigationStack {
                    List {
                        errorBanner
                        leadingSections
                        accountSection(showID: false)
                        subscriptionSection
                        helpSection
                        deleteButton
                    }
                    .listStyle(.insetGrouped)
                    .listSectionSpacing(14)
                    .toolbarTitleDisplayMode(.inlineLarge)
                    .navigationTitle("Settings")
                    .navigationDestination(item: pushedPage) { page in
                        Form { content(for: page) }
                            .navigationTitle(page.rawValue)
                    }
                }
            }
        }
        .alert("Delete Account?", isPresented: $showDeleteConfirmation) {
            Button("Continue with Sign in with Apple", role: .destructive, action: onRequestDeleteAccountReauth)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(Self.deleteMessage)
        }
        .onDisappear(perform: resetDiagnosticsCopy)
        #endif
    }

    @ViewBuilder
    private var errorBanner: some View {
        if let error = coordinator.lastError {
            StatusBanner(tone: .error, message: error, onDismiss: coordinator.clearError)
        }
    }

    @ViewBuilder
    private func content(for page: SettingsPage) -> some View {
        switch page {
        case .overview:
            EmptyView()
        case .account:
            accountSection(showID: true)
            #if os(macOS)
            subscriptionSection
            #endif
            deleteButton
        case .subscription:
            subscriptionSection
        case .diagnostics:
            diagnosticsSection
        case .supportAndLegal:
            legalSection
        case .deleteAccount:
            deleteConfirmation
        }
    }

    private func accountSection(showID: Bool) -> some View {
        PreferenceGroup("Account") {
            LabeledContent("Status", value: coordinator.isSignedIn ? "Signed in with Apple" : "Signed Out")
                .preferenceRow()
            LabeledContent("Encryption key") {
                if coordinator.accountKeySyncPending {
                    Text("Syncing via iCloud Keychain…").foregroundStyle(.orange)
                } else if coordinator.accountKeyReady {
                    HStack(spacing: 5) {
                        Image(systemName: "checkmark.circle").accessibilityHidden(true)
                        Text("Ready")
                    }
                    .foregroundStyle(.green)
                } else {
                    Text("Unavailable").foregroundStyle(.secondary)
                }
            }
            .preferenceRow()

            if showID, let userID = coordinator.userID {
                LabeledContent("Account ID", value: "•••• \(userID.suffix(4))")
                    .preferenceRow()
            }

            if coordinator.accountKeySyncPending {
                Button("Retry iCloud Keychain Sync") {
                    Task { await coordinator.retryAccountKeySync() }
                }
                .disabled(coordinator.isBusy)
                .preferenceRow()
            }
        }
    }

    private var subscriptionSection: some View {
        PreferenceGroup("Subscription") {
            #if os(macOS)
            LabeledContent("Plan") { planStatus }
                .preferenceRow()
            destination(planTitle, action: onShowPaywall)
            #else
            Button(action: onShowPaywall) {
                HStack {
                    let planLayout = typeSize.isAccessibilitySize
                        ? AnyLayout(VStackLayout(alignment: .leading))
                        : AnyLayout(HStackLayout())
                    planLayout {
                        Text(planTitle)
                            .foregroundStyle(Color.primary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        planStatus
                    }
                    Image(systemName: "chevron.right").font(.caption).foregroundStyle(Color.secondary)
                }
                .contentShape(Rectangle())
            }
            .preferenceRow()
            #endif

            Button {
                Task {
                    do {
                        try await coordinator.manageSubscriptions()
                    } catch is CancellationError {
                        return
                    } catch {
                        coordinator.lastError = error.localizedDescription
                    }
                }
            } label: {
                HStack {
                    Text("Manage Subscription…")
                    Image(systemName: "arrow.up.right").font(.caption)
                }
                .foregroundStyle(.tint)
            }
            #if os(macOS)
            .buttonStyle(.plain)
            #endif
            .preferenceRow()
        }
    }

    @ViewBuilder
    private var planStatus: some View {
        if let entitlement = coordinator.entitlement, entitlement.active {
            if let until = entitlement.entitledUntil {
                Text("Active until \(until.formatted(date: .abbreviated, time: .omitted))")
                    .foregroundStyle(.green)
            } else {
                Text("Active").foregroundStyle(.green)
            }
        } else {
            Text(coordinator.entitlement == nil ? "Unavailable" : "Inactive").foregroundStyle(Color.secondary)
        }
    }

    private var planTitle: String {
        if coordinator.entitlement?.active == true { return "Plan Details…" }
        if coordinator.isEligibleForFreeTrial { return "Start Free Trial" }
        return "View Plan & Pricing"
    }

    private var helpSection: some View {
        PreferenceGroup("Help") {
            testButton
            destination("Diagnostics") { navigate(.diagnostics) }
            destination("Support & Legal") { navigate(.supportAndLegal) }
        }
    }

    private var testButton: some View {
        Button {
            do {
                try coordinator.startTestRequest()
                onStartedTestSession()
            } catch {
                coordinator.lastError = error.localizedDescription
            }
        } label: {
            Text("Try a Test Session")
        }
        #if os(macOS)
        .buttonStyle(.plain)
        #endif
        .disabled(coordinator.activeSession != nil || coordinator.isStartingSession)
        .preferenceRow()
    }

    private var diagnosticsSection: some View {
        PreferenceGroup("Diagnostics") {
            diagnosticValue("Version", AgentAccessConstants.appVersionDisplay)
            if let userID = coordinator.userID {
                diagnosticValue("Account ID", userID)
            }
            diagnosticValue("Relay Server", coordinator.relayURLString)
            Button {
                let log = DiagnosticLog.readRecentLogs()
                copiedDiagnostics = copyPreferenceText(log.isEmpty ? "No diagnostic logs recorded yet." : log)
                if !copiedDiagnostics {
                    coordinator.lastError = "Couldn’t copy the diagnostic log."
                }
                copyResetTask?.cancel()
                copyResetTask = Task {
                    try? await Task.sleep(for: .seconds(3))
                    if !Task.isCancelled { copiedDiagnostics = false }
                }
            } label: {
                Label(copiedDiagnostics ? "Diagnostic Log Copied" : "Copy Diagnostic Log",
                      systemImage: copiedDiagnostics ? "checkmark" : "doc.on.doc")
            }
            .preferenceRow()
        }
    }

    private var legalSection: some View {
        PreferenceGroup("Support & Legal") {
            Link("Support & Help", destination: AgentAccessConstants.supportURL).preferenceRow()
            Link("Privacy Policy", destination: AgentAccessConstants.privacyPolicyURL).preferenceRow()
            Link("Service Terms", destination: AgentAccessConstants.serviceTermsURL).preferenceRow()
            Link("Terms of Use (Apple Standard EULA)", destination: AgentAccessConstants.termsOfUseURL)
                .preferenceRow()
        }
    }

    @ViewBuilder
    private var deleteButton: some View {
        if coordinator.isSignedIn {
            PreferenceGroup {
                Button("Delete Account…", role: .destructive) {
                    if let onNavigate {
                        onNavigate(.deleteAccount)
                    } else {
                        showDeleteConfirmation = true
                    }
                }
                #if os(macOS)
                .buttonStyle(.plain)
                #endif
                .foregroundStyle(.red)
                .preferenceRow()
            }
        }
    }

    private static var deleteMessage: String {
        "Deleting your account revokes your Sign in with Apple authorization and permanently deletes your relay account and paired devices. Apple subscription billing continues until you cancel it in Apple Settings."
    }

    private var deleteConfirmation: some View {
        PreferenceGroup("Delete Account?") {
            Text(Self.deleteMessage)
                .foregroundStyle(.secondary)
                .preferenceRow()
            if let authError {
                StatusBanner(tone: .error, message: authError).preferenceRow()
            }
            Button("Cancel") { navigate(.account) }
                .disabled(authInProgress)
                .preferenceRow()
            Button("Continue with Sign in with Apple", role: .destructive, action: onRequestDeleteAccountReauth)
                .disabled(authInProgress)
                .preferenceRow()
        }
    }

    private func destination(_ title: String, systemImage: String? = nil, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                if let systemImage {
                    Label { Text(title) } icon: { Image(systemName: systemImage).foregroundStyle(.tint) }
                } else {
                    Text(title)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .preferenceRow()
    }

    private func diagnosticValue(_ label: String, _ value: String) -> some View {
        LabeledContent(label) {
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .preferenceRow()
    }

    private func navigate(_ page: SettingsPage) {
        if let onNavigate { onNavigate(page) }
        else { selection = page }
    }

    #if os(iOS)
    /// Compact width shows Account and Subscription inline, so only the other pages push.
    private var pushedPage: Binding<SettingsPage?> {
        Binding(
            get: { selection == .diagnostics || selection == .supportAndLegal ? selection : nil },
            set: { selection = $0 ?? .account }
        )
    }
    #endif

    private func resetDiagnosticsCopy() {
        copyResetTask?.cancel()
        copyResetTask = nil
        copiedDiagnostics = false
    }
}
