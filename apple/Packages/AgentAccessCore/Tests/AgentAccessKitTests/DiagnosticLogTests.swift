import Foundation
import Testing
@testable import AgentAccessKit

@Test func diagnosticLogSanitizesDynamicIDsAndQueries() {
    #expect(DiagnosticLog.sanitizePath("/v1/devices/dev_12345/apns") == "/v1/devices/:id/apns")
    #expect(DiagnosticLog.sanitizePath("/v1/hosts/host_abc/presence") == "/v1/hosts/:id/presence")
    #expect(DiagnosticLog.sanitizePath("/v1/pairings/lookup_secret/approve") == "/v1/pairings/:id/approve")
    #expect(DiagnosticLog.sanitizePath("/v1/requests/req_999/ready?wait_seconds=25") == "/v1/requests/:id/ready")
    #expect(DiagnosticLog.sanitizePath("/v1/sessions/req_999/app?attempt=2") == "/v1/sessions/:id/app")
    #expect(DiagnosticLog.sanitizePath("/v1/requests?wait_seconds=25") == "/v1/requests")
    #expect(DiagnosticLog.sanitizePath("/v1/billing/appstore/verify") == "/v1/billing/appstore/verify")
}

@Test func diagnosticLogRotatesBoundedCacheFile() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("agent-access-diag-test-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let payload = String(repeating: "x", count: 700)
    DiagnosticLog.writeLineForTesting(payload, in: tempDir, maxBytes: 1024)
    DiagnosticLog.writeLineForTesting(payload, in: tempDir, maxBytes: 1024)

    let currentURL = tempDir.appendingPathComponent(DiagnosticLog.logFileName)
    let rotatedURL = tempDir.appendingPathComponent(DiagnosticLog.rotatedLogFileName)
    #expect(FileManager.default.fileExists(atPath: currentURL.path))
    #expect(FileManager.default.fileExists(atPath: rotatedURL.path))
    let currentSize = try FileManager.default.attributesOfItem(atPath: currentURL.path)[.size] as? Int ?? 0
    #expect(currentSize <= 1024)

    let recent = DiagnosticLog.readRecentForTesting(in: tempDir, maxBytes: 2048)
    #expect(recent.contains(payload))
}

@Test func extractDeviceCodesFindsProviderCodesAndSkipsNoise() {
    let ghOutput = """
    ! First copy your one-time code: F618-BAFF
    Press Enter to open https://github.com/login/device in your browser...
    """
    #expect(URLUtilities.extractDeviceCodes(from: ghOutput) == ["F618-BAFF"])

    let awsSSOOutput = """
    Attempting to automatically open the SSO authorization page in your default browser.
    Then enter the code:

    QWRT-ZXCV
    """
    #expect(URLUtilities.extractDeviceCodes(from: awsSSOOutput) == ["QWRT-ZXCV"])

    let azOutput = "To sign in, use a web browser to open https://microsoft.com/devicelogin and enter the code E4K9P2M8A to authenticate."
    #expect(URLUtilities.extractDeviceCodes(from: azOutput) == ["E4K9P2M8A"])

    let noise = "Date 2026-1212 one-time link https://example.com/auth?code=ABCD-1234 status ok"
    #expect(URLUtilities.extractDeviceCodes(from: noise).isEmpty)
}

@Test func detectsPressEnterToOpenBrowserPrompt() {
    let ghPrompt = """
    ! First copy your one-time code: 7C43-92CF
    Press Enter to open https://github.com/login/device in your browser...
    """
    #expect(URLUtilities.isAwaitingEnterToOpenBrowser(terminalText: ghPrompt) == true)
    #expect(URLUtilities.isAwaitingEnterToOpenBrowser(terminalText: "Hit Enter to open the login page") == true)
    #expect(URLUtilities.isAwaitingEnterToOpenBrowser(terminalText: "Authentication complete!") == false)
    #expect(URLUtilities.isAwaitingEnterToOpenBrowser(terminalText: "Enter password:") == false)
}
