import AgentAccessKit
import Foundation
import Observation
import SafariServices
import SwiftUI
import UIKit

@MainActor
@Observable
public final class SafariAuthController: NSObject, LoopbackSessionHandling {
    public private(set) var activeForwarders: [LoopbackForwarder] = []
    public var activeForwarder: LoopbackForwarder? { activeForwarders.first }
    public private(set) var lastOpenedURL: URL?
    public private(set) var lastForwarderError: String?

    private(set) weak var presentedSafariController: SFSafariViewController?
    private var activeOpenedSession: (sessionInstanceID: UUID, url: URL)?
    private var startingForwarders: [LoopbackForwarder] = []
    private var forwarderGeneration: UInt64 = 0
    private(set) var presentationCount: Int = 0
    nonisolated(unsafe) private var backgroundObserver: NSObjectProtocol?
    nonisolated(unsafe) private var activeObserver: NSObjectProtocol?

    public override init() {
        super.init()
        let center = NotificationCenter.default
        backgroundObserver = center.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                DiagnosticLog.info("ios.safari", "app_did_enter_background", fields: [
                    "has_forwarder": self.activeForwarders.isEmpty ? "false" : "true",
                    "safari_presented": self.presentedSafariController != nil ? "true" : "false",
                ])
                for forwarder in self.activeForwarders {
                    forwarder.markBackgrounded()
                }
            }
        }
        activeObserver = center.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                DiagnosticLog.info("ios.safari", "app_did_become_active", fields: [
                    "has_forwarder": self.activeForwarders.isEmpty ? "false" : "true",
                    "safari_presented": self.presentedSafariController != nil ? "true" : "false",
                ])
                await self.rebindActiveForwarderIfNeeded()
            }
        }
    }

    deinit {
        if let backgroundObserver {
            NotificationCenter.default.removeObserver(backgroundObserver)
        }
        if let activeObserver {
            NotificationCenter.default.removeObserver(activeObserver)
        }
    }

    public func clearForwarderError() {
        lastForwarderError = nil
    }

    public func openCapturedURL(_ url: URL, context: LoopbackForwardContext) async throws {
        // Claim the session before suspending so a session change or late dismissal of the old browser
        // acts on the right one.
        dismissPresentedSafari(reason: "replaced", animated: false)
        activeOpenedSession = (sessionInstanceID: context.sessionInstanceID, url: url)
        let expectedGeneration = await stopForwardingAndWait()

        do {
            guard forwarderGeneration == expectedGeneration, !Task.isCancelled else {
                throw CancellationError()
            }
            lastForwarderError = nil

            if !context.isLocalMacHost {
                let targets = LoopbackForwarder.resolveTargets(
                    for: url,
                    discoveredTargets: context.discoveredLoopbackTargets
                )
                for target in targets {
                    let forwarder = LoopbackForwarder(target: target, context: context)
                    startingForwarders.append(forwarder)
                    try await forwarder.start()
                    guard forwarderGeneration == expectedGeneration, !Task.isCancelled else {
                        forwarder.stop()
                        throw CancellationError()
                    }
                }
                activeForwarders = startingForwarders
                startingForwarders.removeAll()
            }

            try await presentSafariViewController(url: url, expectedGeneration: expectedGeneration)
            lastOpenedURL = url
        } catch {
            guard forwarderGeneration == expectedGeneration else { throw CancellationError() }
            activeOpenedSession = nil
            stopForwarding()
            if !(error is CancellationError) {
                lastForwarderError = error.localizedDescription
            }
            throw error
        }
    }

    public func reconcileLoopbackListeners(context: LoopbackForwardContext) async throws {
        guard presentedSafariController != nil,
              let activeOpenedSession,
              activeOpenedSession.sessionInstanceID == context.sessionInstanceID else {
            return
        }

        if context.isLocalMacHost {
            self.activeOpenedSession = nil
            await stopForwardingAndWait()
            lastForwarderError = nil
            return
        }

        let desiredTargets = LoopbackForwarder.resolveTargets(
            for: activeOpenedSession.url,
            discoveredTargets: context.discoveredLoopbackTargets
        )
        if desiredTargets.isEmpty {
            await stopForwardingAndWait()
            lastForwarderError = nil
            return
        }

        let desiredSet = Set(desiredTargets)
        var keptByTarget: [LoopbackTarget: LoopbackForwarder] = [:]
        var removed: [LoopbackForwarder] = []
        for forwarder in activeForwarders {
            if forwarder.sessionInstanceID == context.sessionInstanceID,
               desiredSet.contains(forwarder.target),
               forwarder.isListening,
               keptByTarget[forwarder.target] == nil {
                keptByTarget[forwarder.target] = forwarder
            } else {
                removed.append(forwarder)
            }
        }

        let targetsToStart = desiredTargets.filter { keptByTarget[$0] == nil }
        if removed.isEmpty && targetsToStart.isEmpty {
            lastForwarderError = nil
            return
        }

        forwarderGeneration &+= 1
        let expectedGeneration = forwarderGeneration
        let staleStarting = startingForwarders
        startingForwarders.removeAll()
        activeForwarders = desiredTargets.compactMap { keptByTarget[$0] }

        for forwarder in staleStarting + removed {
            await forwarder.stopAndWait()
        }

        guard forwarderGeneration == expectedGeneration,
              !Task.isCancelled,
              presentedSafariController != nil else {
            throw CancellationError()
        }

        var startedByTarget: [LoopbackTarget: LoopbackForwarder] = [:]
        do {
            for target in targetsToStart {
                let forwarder = LoopbackForwarder(target: target, context: context)
                startingForwarders.append(forwarder)
                try await forwarder.start()
                guard forwarderGeneration == expectedGeneration,
                      !Task.isCancelled,
                      presentedSafariController != nil else {
                    forwarder.stop()
                    throw CancellationError()
                }
                startedByTarget[target] = forwarder
            }
            startingForwarders.removeAll()
            activeForwarders = desiredTargets.compactMap { keptByTarget[$0] ?? startedByTarget[$0] }
            lastForwarderError = nil
        } catch {
            guard forwarderGeneration == expectedGeneration else {
                for forwarder in startedByTarget.values {
                    forwarder.stop()
                }
                throw CancellationError()
            }
            for forwarder in startingForwarders {
                forwarder.stop()
            }
            startingForwarders.removeAll()
            for forwarder in startedByTarget.values {
                forwarder.stop()
            }
            if !(error is CancellationError) {
                lastForwarderError = error.localizedDescription
            }
            throw error
        }
    }

    public func clearBrowserSession() async throws {
        DiagnosticLog.info("ios.safari", "clear_browser_session")
        activeOpenedSession = nil
        stopForwarding()
        lastForwarderError = nil
        dismissPresentedSafari(reason: "clear_browser_session", animated: false)
        await SFSafariViewController.DataStore.default.clearWebsiteData()
    }

    public func syncActiveSession(sessionInstanceID: UUID?, isCompleted: Bool, isFailed: Bool = false) {
        guard let sessionInstanceID, !isCompleted, !isFailed else {
            activeOpenedSession = nil
            stopForwarding()
            let reason = isCompleted ? "completed" : (isFailed ? "failed" : "ended")
            dismissPresentedSafari(reason: reason, animated: true)
            return
        }
        if let openedSession = activeOpenedSession, openedSession.sessionInstanceID != sessionInstanceID {
            activeOpenedSession = nil
            stopForwarding()
            dismissPresentedSafari(reason: "session_changed", animated: false)
        }
    }

    public func handleScenePhaseChange(_ phase: ScenePhase) async {
        switch phase {
        case .background:
            for forwarder in activeForwarders {
                forwarder.markBackgrounded()
            }
        case .active:
            await rebindActiveForwarderIfNeeded()
        default:
            break
        }
    }

    private func rebindActiveForwarderIfNeeded() async {
        guard !activeForwarders.isEmpty else { return }
        do {
            for forwarder in activeForwarders {
                try await forwarder.rebindIfNeeded()
            }
            lastForwarderError = nil
        } catch is CancellationError {
            return
        } catch {
            DiagnosticLog.warning("ios.safari", "rebind_error", fields: [
                "error": error.localizedDescription,
            ])
            lastForwarderError = error.localizedDescription
        }
    }

    private func dismissPresentedSafari(reason: String, animated: Bool) {
        guard let existing = presentedSafariController else { return }
        presentedSafariController = nil
        DiagnosticLog.info("ios.safari", "safari_auto_dismiss", fields: [
            "reason": reason,
        ])
        if existing.presentingViewController != nil {
            existing.dismiss(animated: animated)
        }
    }

    public func stopForwarding() {
        forwarderGeneration &+= 1
        for forwarder in startingForwarders {
            forwarder.stop()
        }
        startingForwarders.removeAll()
        for forwarder in activeForwarders {
            forwarder.stop()
        }
        activeForwarders.removeAll()
    }

    @discardableResult
    private func stopForwardingAndWait() async -> UInt64 {
        forwarderGeneration &+= 1
        let expectedGeneration = forwarderGeneration
        let toStop = startingForwarders + activeForwarders
        startingForwarders.removeAll()
        activeForwarders.removeAll()
        for forwarder in toStop {
            await forwarder.stopAndWait()
        }
        return expectedGeneration
    }

    /// UIKit defers presentations and dismissals made during a transition and may drop them later, so
    /// present only once the screen is idle and clear; the outcome is then known synchronously.
    private func presentSafariViewController(url: URL, expectedGeneration: UInt64) async throws {
        while true {
            guard forwarderGeneration == expectedGeneration, !Task.isCancelled else {
                throw CancellationError()
            }
            guard let presenter = Self.topViewController() else {
                throw Self.presentationError
            }
            if let transition = presenter.transitionCoordinator {
                await withCheckedContinuation { continuation in
                    transition.animate(alongsideTransition: nil) { _ in continuation.resume() }
                }
            } else if let previousSafari = presenter.presentedViewController {
                await withCheckedContinuation { continuation in
                    previousSafari.dismiss(animated: false) { continuation.resume() }
                }
            } else {
                return try presentNewSafariViewController(url: url, from: presenter)
            }
        }
    }

    private static var presentationError: NSError {
        NSError(
            domain: "SafariAuthController",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "Unable to open browser right now. Return to the app and try again."]
        )
    }

    private func presentNewSafariViewController(url: URL, from presenter: UIViewController) throws {
        let configuration = SFSafariViewController.Configuration()
        configuration.entersReaderIfAvailable = false
        configuration.barCollapsingEnabled = false

        let safariVC = SFSafariViewController(url: url, configuration: configuration)
        safariVC.delegate = self
        safariVC.dismissButtonStyle = .done
        safariVC.modalPresentationStyle = .pageSheet
        presenter.present(safariVC, animated: true)
        guard safariVC.presentingViewController != nil else {
            throw Self.presentationError
        }
        presentedSafariController = safariVC
        presentationCount += 1
        DiagnosticLog.info("ios.safari", "safari_present", fields: [
            "has_forwarder": activeForwarders.isEmpty ? "false" : "true",
        ])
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
                DiagnosticLog.info("ios.safari", "safari_dismiss_user")
                self.presentedSafariController = nil
                self.activeOpenedSession = nil
                self.stopForwarding()
            }
        }
    }
}
