#if canImport(AuthenticationServices)
import AuthenticationServices
import Testing
@testable import AgentAccessKit

@Test @MainActor func appleAuthorizationServiceInitializesAndClassifiesCancellation() {
    let service = AppleAuthorizationService()
    #expect(service.isAuthenticating == false)

    #expect(AppleAuthorizationService.isUserCancelled(AppleAuthorizationError.cancelled) == true)
    #expect(AppleAuthorizationService.isUserCancelled(ASAuthorizationError(.canceled)) == true)
    #expect(AppleAuthorizationService.isUserCancelled(AppleAuthorizationError.missingIdentityToken) == false)
}
#endif
