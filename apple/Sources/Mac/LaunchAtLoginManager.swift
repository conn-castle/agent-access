import AgentAccessKit
import Foundation
import Observation
import ServiceManagement
import SwiftUI

public protocol LaunchAtLoginControlling: Sendable {
    var status: SMAppService.Status { get }
    func register() throws
    func unregister() throws
}

public struct MainAppServiceController: LaunchAtLoginControlling {
    public init() {}

    public var status: SMAppService.Status {
        SMAppService.mainApp.status
    }

    public func register() throws {
        try SMAppService.mainApp.register()
    }

    public func unregister() throws {
        try SMAppService.mainApp.unregister()
    }
}

@MainActor
@Observable
public final class LaunchAtLoginManager {
    private static let onboardingPromptCompletedDefaultsKey = "agentAccessLaunchAtLoginOnboardingCompleted"

    public private(set) var isEnabled: Bool = false
    public private(set) var requiresApproval: Bool = false
    public private(set) var lastError: String?
    private var hasCompletedOnboardingPrompt: Bool

    private let controller: LaunchAtLoginControlling
    private let userDefaults: UserDefaults

    public var shouldShowOnboardingPrompt: Bool {
        !hasCompletedOnboardingPrompt && !isEnabled && !requiresApproval
    }

    public init(
        controller: LaunchAtLoginControlling = MainAppServiceController(),
        userDefaults: UserDefaults = .standard
    ) {
        self.controller = controller
        self.userDefaults = userDefaults
        self.hasCompletedOnboardingPrompt = userDefaults.bool(forKey: Self.onboardingPromptCompletedDefaultsKey)
        refresh()
    }

    public func refresh() {
        let current = controller.status
        isEnabled = (current == .enabled)
        requiresApproval = (current == .requiresApproval)
    }

    public func setEnabled(_ enabled: Bool) {
        lastError = nil
        do {
            if enabled {
                try controller.register()
                dismissOnboardingPrompt()
            } else {
                try controller.unregister()
            }
            refresh()
        } catch {
            lastError = error.localizedDescription
            refresh()
        }
    }

    func dismissOnboardingPrompt() {
        lastError = nil
        hasCompletedOnboardingPrompt = true
        userDefaults.set(true, forKey: Self.onboardingPromptCompletedDefaultsKey)
    }
}

struct LaunchAtLoginPromptBanner: View {
    let manager: LaunchAtLoginManager

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "power.circle.fill")
                    .foregroundStyle(.tint)
                    .font(.subheadline)
                    .padding(.top, 1)

                VStack(alignment: .leading, spacing: 2) {
                    Text("Launch at Login")
                        .font(.subheadline.weight(.semibold))

                    Text("Start Agent Access automatically when you log in so authentication requests aren't missed after restarts or updates.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Button(action: manager.dismissOnboardingPrompt) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(4)
                }
                .buttonStyle(.plain)
                .help("Dismiss")
                .accessibilityLabel("Dismiss Launch at Login prompt")
            }

            if let error = manager.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack(spacing: 8) {
                Button("Enable Launch at Login") {
                    manager.setEnabled(true)
                }
                .buttonStyle(PrimaryActionButtonStyle(compact: true))

                Button("Not Now", action: manager.dismissOnboardingPrompt)
                    .buttonStyle(.borderless)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor.opacity(0.20)))
        .onAppear(perform: manager.refresh)
    }
}
