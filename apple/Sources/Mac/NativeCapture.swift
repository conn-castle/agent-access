#if DEBUG
import AgentAccessKit
import AppKit
import ScreenCaptureKit

@MainActor
extension MacAppDelegate {
    func capture(_ fixture: CaptureScenario) async throws {
        let appearance: NSAppearance.Name = fixture.appearance == "dark" ? .darkAqua : .aqua
        NSApp.appearance = NSAppearance(named: appearance)
        let scene: MacDebugScene = switch fixture.scene {
        case "signed-out": .welcome
        case "panel.collapsed": .incoming
        case "panel.expanded", "panel.live": .requestPanel
        case "settings": .settings
        case "devices": .devices
        case "pairing": .addHost
        case "revoke": .revokeHost(id: "build-host")
        case "account": .account
        case "plan": .plan
        case "diagnostics": .diagnostics
        case "support": .supportAndLegal
        case "delete-account": .deleteAccount
        default: fixture.scene.hasPrefix("history.") ? .history : .requests
        }

        let coordinator = AppCoordinator.capture(fixture, platform: .macos)
        guard let window = try await showDebugScene(scene, coordinator: coordinator) else {
            fatalError("No window for \(fixture.scene)")
        }
        var frame = NSRect.zero
        var stable = 0
        while stable < 4 {
            try await Task.sleep(for: .milliseconds(100))
            window.contentView?.layoutSubtreeIfNeeded()
            if window.isVisible, !window.frame.isEmpty, window.frame == frame, fixture.contentReady,
               window.effectiveAppearance.bestMatch(from: [.aqua, .darkAqua]) == appearance,
               menuBarController?.popover.contentViewController?.view.window !== window || menuBarController?.popover.isShown == true {
                stable += 1
            } else { stable = 0 }
            frame = window.frame
        }

        // The process may only enumerate its own shareable windows. No desktop capture permission.
        let content = try await SCShareableContent.currentProcess
        func snapshot(_ window: NSWindow) async throws -> [String: Any] {
            guard let own = content.windows.first(where: { $0.windowID == window.windowNumber }),
                  own.isOnScreen, let view = window.contentView else {
                fatalError("Fixture window is missing from the app's on-screen windows")
            }
            let bounds = window.frame
            let scale = window.backingScaleFactor
            let config = SCStreamConfiguration()
            config.width = Int((bounds.width * scale).rounded())
            config.height = Int((bounds.height * scale).rounded())
            config.ignoreShadowsSingleWindow = true
            let image = try await SCScreenshotManager.captureImage(
                contentFilter: SCContentFilter(desktopIndependentWindow: own), configuration: config
            )
            guard bounds == window.frame, window.isVisible,
                  let png = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else {
                fatalError("Fixture window moved, closed or failed PNG encoding")
            }
            let file = fixture.file.deletingLastPathComponent().appendingPathComponent("\(window.windowNumber).png")
            try png.write(to: file, options: .atomic)
            let top = window.convertToScreen(view.convert(view.bounds, to: nil)).maxY
            return ["window": window.windowNumber, "width": bounds.width, "height": bounds.height,
                    "scale": scale, "topInset": bounds.maxY - top]
        }
        var geometry = try await snapshot(window)
        if let sheet = window.attachedSheet { geometry["sheets"] = [try await snapshot(sheet)] }
        fixture.ready(geometry)
    }
}
#endif
