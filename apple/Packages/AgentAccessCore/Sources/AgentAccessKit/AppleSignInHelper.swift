#if canImport(AuthenticationServices)
import AuthenticationServices
import Foundation
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

public enum AppleAuthorizationError: Error, LocalizedError, Equatable, Sendable {
    case missingIdentityToken
    case missingAuthorizationCode
    case authorizationInProgress
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .missingIdentityToken:
            return "Apple did not return an identity token."
        case .missingAuthorizationCode:
            return "Apple did not return an authorization code."
        case .authorizationInProgress:
            return "Sign in with Apple is already in progress."
        case .cancelled:
            return "Sign in with Apple was cancelled."
        }
    }
}

@MainActor
public final class AppleAuthorizationService: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private enum PendingFlow {
        case signIn(CheckedContinuation<String, Error>)
        case deleteReauth(CheckedContinuation<String, Error>)
    }

    public private(set) var isAuthenticating: Bool = false
    public var presentationAnchorProvider: (@MainActor () -> ASPresentationAnchor)?

    #if os(macOS)
    private weak var anchorWindow: NSWindow?

    public func setAnchorWindow(_ window: NSWindow?) {
        anchorWindow = window
    }
    #endif

    private var pendingFlow: PendingFlow?

    public override init() {
        super.init()
    }

    public func requestIdentityToken(
        requestedScopes: [ASAuthorization.Scope] = []
    ) async throws -> String {
        guard pendingFlow == nil else {
            throw AppleAuthorizationError.authorizationInProgress
        }
        isAuthenticating = true
        defer { isAuthenticating = false }

        #if os(macOS)
        NSApp.activate(ignoringOtherApps: true)
        #endif

        return try await withCheckedThrowingContinuation { continuation in
            pendingFlow = .signIn(continuation)
            let request = ASAuthorizationAppleIDProvider().createRequest()
            request.requestedScopes = requestedScopes
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    public func requestAuthorizationCode() async throws -> String {
        guard pendingFlow == nil else {
            throw AppleAuthorizationError.authorizationInProgress
        }
        isAuthenticating = true
        defer { isAuthenticating = false }

        #if os(macOS)
        NSApp.activate(ignoringOtherApps: true)
        #endif

        return try await withCheckedThrowingContinuation { continuation in
            pendingFlow = .deleteReauth(continuation)
            let request = ASAuthorizationAppleIDProvider().createRequest()
            request.requestedScopes = []
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            controller.performRequests()
        }
    }

    public static func extractIdentityToken(from authorization: ASAuthorization) throws -> String {
        guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential,
              let data = credential.identityToken,
              let token = String(data: data, encoding: .utf8),
              !token.isEmpty else {
            throw AppleAuthorizationError.missingIdentityToken
        }
        return token
    }

    public static func extractAuthorizationCode(from authorization: ASAuthorization) throws -> String {
        guard let credential = authorization.credential as? ASAuthorizationAppleIDCredential,
              let data = credential.authorizationCode,
              let code = String(data: data, encoding: .utf8),
              !code.isEmpty else {
            throw AppleAuthorizationError.missingAuthorizationCode
        }
        return code
    }

    public static func isUserCancelled(_ error: Error) -> Bool {
        if let authError = error as? AppleAuthorizationError, authError == .cancelled {
            return true
        }
        if let asError = error as? ASAuthorizationError, asError.code == .canceled {
            return true
        }
        return false
    }

    // MARK: - ASAuthorizationControllerPresentationContextProviding

    public func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        if let customAnchor = presentationAnchorProvider?() {
            return customAnchor
        }
        #if os(macOS)
        if let anchorWindow, anchorWindow.isVisible {
            return anchorWindow
        }
        if let keyWindow = NSApp.keyWindow {
            return keyWindow
        }
        if let visibleWindow = NSApp.windows.first(where: { $0.isVisible && !($0 is NSPanel) }) {
            return visibleWindow
        }
        return ASPresentationAnchor()
        #elseif os(iOS)
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let activeScene = scenes.first(where: { $0.activationState == .foregroundActive }) ?? scenes.first
        if let window = activeScene?.windows.first(where: { $0.isKeyWindow }) ?? activeScene?.windows.first {
            return window
        }
        return ASPresentationAnchor()
        #else
        return ASPresentationAnchor()
        #endif
    }

    // MARK: - ASAuthorizationControllerDelegate

    public nonisolated func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        Task { @MainActor in
            guard let flow = self.pendingFlow else { return }
            self.pendingFlow = nil

            switch flow {
            case .signIn(let continuation):
                do {
                    let token = try Self.extractIdentityToken(from: authorization)
                    continuation.resume(returning: token)
                } catch {
                    continuation.resume(throwing: error)
                }
            case .deleteReauth(let continuation):
                do {
                    let code = try Self.extractAuthorizationCode(from: authorization)
                    continuation.resume(returning: code)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    public nonisolated func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        Task { @MainActor in
            guard let flow = self.pendingFlow else { return }
            self.pendingFlow = nil

            let resolvedError: Error = Self.isUserCancelled(error)
                ? AppleAuthorizationError.cancelled
                : error

            switch flow {
            case .signIn(let continuation), .deleteReauth(let continuation):
                continuation.resume(throwing: resolvedError)
            }
        }
    }
}
#endif
