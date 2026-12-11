import Foundation
import Observation
import ServiceManagement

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
    public private(set) var isEnabled: Bool = false
    public private(set) var requiresApproval: Bool = false
    public private(set) var lastError: String?

    private let controller: LaunchAtLoginControlling

    public init(controller: LaunchAtLoginControlling = MainAppServiceController()) {
        self.controller = controller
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
            } else {
                try controller.unregister()
            }
            refresh()
        } catch {
            lastError = error.localizedDescription
            refresh()
        }
    }
}
