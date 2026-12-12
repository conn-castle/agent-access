import AgentAccessKit
import Foundation
import Observation
import SafariServices
import SwiftUI
import UIKit

@MainActor
@Observable
public final class SafariAuthController: NSObject, LoopbackSessionHandling {
    public private(set) var activeForwarder: LoopbackForwarder?
    public private(set) var lastOpenedURL: URL?
    public private(set) var lastForwarderError: String?

    private weak var presentedSafariController: SFSafariViewController?
    private weak var startingForwarder: LoopbackForwarder?
    private var forwarderGeneration: UInt64 = 0

    public override init() {
        super.init()
    }

    public func clearForwarderError() {
        lastForwarderError = nil
    }

    public func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws {
        stopForwarding()
        let expectedGeneration = forwarderGeneration
        lastForwarderError = nil

        if !context.isLocalMacHost, let target = LoopbackForwarder.extractTarget(from: url) {
            let forwarder = LoopbackForwarder(target: target, context: context)
            startingForwarder = forwarder
            do {
                try await forwarder.start()
            } catch {
                if startingForwarder === forwarder {
                    startingForwarder = nil
                }
                forwarder.stop()
                if !(error is CancellationError) {
                    lastForwarderError = error.localizedDescription
                }
                throw error
            }
            if startingForwarder === forwarder {
                startingForwarder = nil
            }
            guard forwarderGeneration == expectedGeneration else {
                forwarder.stop()
                throw CancellationError()
            }
            activeForwarder = forwarder
        }

        lastOpenedURL = url
        try await presentSafariViewController(url: url)
    }

    public func clearBrowserSession() async throws {
        stopForwarding()
        lastForwarderError = nil
        if let existing = presentedSafariController {
            existing.dismiss(animated: false)
            presentedSafariController = nil
        }
        await SFSafariViewController.DataStore.default.clearWebsiteData()
    }

    public func syncActiveSession(sessionInstanceID: UUID?, isCompleted: Bool) {
        guard let sessionInstanceID, !isCompleted else {
            stopForwarding()
            return
        }
        if let activeID = activeForwarder?.sessionInstanceID, activeID != sessionInstanceID {
            stopForwarding()
        } else if let startingID = startingForwarder?.sessionInstanceID, startingID != sessionInstanceID {
            stopForwarding()
        }
    }

    public func handleScenePhaseChange(_ phase: ScenePhase) async {
        switch phase {
        case .background:
            activeForwarder?.markBackgrounded()
        case .active:
            guard let forwarder = activeForwarder else { return }
            do {
                try await forwarder.rebindIfNeeded()
                lastForwarderError = nil
            } catch is CancellationError {
                return
            } catch {
                lastForwarderError = error.localizedDescription
            }
        default:
            break
        }
    }

    public func stopForwarding() {
        forwarderGeneration &+= 1
        startingForwarder?.stop()
        startingForwarder = nil
        activeForwarder?.stop()
        activeForwarder = nil
    }

    private func presentSafariViewController(url: URL) async throws {
        if let existing = presentedSafariController {
            presentedSafariController = nil
            if existing.presentingViewController != nil {
                await withCheckedContinuation { continuation in
                    existing.dismiss(animated: false) {
                        continuation.resume()
                    }
                }
            }
        }
        try presentNewSafariViewController(url: url)
    }

    private func presentNewSafariViewController(url: URL) throws {
        guard let presenter = Self.topViewController() else {
            let err = NSError(
                domain: "SafariAuthController",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Unable to open browser right now. Return to the app and try again."]
            )
            lastForwarderError = err.localizedDescription
            throw err
        }

        let configuration = SFSafariViewController.Configuration()
        configuration.entersReaderIfAvailable = false
        configuration.barCollapsingEnabled = false

        let safariVC = SFSafariViewController(url: url, configuration: configuration)
        safariVC.delegate = self
        safariVC.dismissButtonStyle = .done
        presentedSafariController = safariVC
        presenter.present(safariVC, animated: true)
    }

    private static func topViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let activeScene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first
        guard let window = activeScene?.windows.first(where: { $0.isKeyWindow }) ?? activeScene?.windows.first,
              var top = window.rootViewController else {
            return nil
        }
        while let presented = top.presentedViewController {
            if presented is SFSafariViewController {
                break
            }
            top = presented
        }
        return top
    }
}

extension SafariAuthController: SFSafariViewControllerDelegate {
    nonisolated public func safariViewControllerDidFinish(_ controller: SFSafariViewController) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            if self.presentedSafariController === controller {
                self.presentedSafariController = nil
                self.stopForwarding()
            }
        }
    }
}
