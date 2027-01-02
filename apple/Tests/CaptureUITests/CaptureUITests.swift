import XCTest

final class CaptureUITests: XCTestCase {
    @MainActor
    func testHistoryTabAndReturnToRequests() {
        let app = launch("history.list")
        let history = app.descendants(matching: .any)["history.list"].firstMatch
        XCTAssertTrue(history.waitForExistence(timeout: 10))

        // iOS 26 can expose SwiftUI tabs by label without the Tab's identifier.
        let tabs = app.tabBars.buttons
        let requests = tabs["Requests"].firstMatch
        XCTAssertTrue(requests.waitForExistence(timeout: 5), app.debugDescription)
        requests.tap()
        XCTAssertTrue(app.descendants(matching: .any)["requests.queue"].firstMatch.waitForExistence(timeout: 5))

        tabs["History"].firstMatch.tap()
        XCTAssertTrue(history.waitForExistence(timeout: 5))
    }

    @MainActor
    func testInfoThenDonePreservesReplyDraft() {
        let app = launch("session.live")
        let reply = app.descendants(matching: .any)["session.reply"].firstMatch
        XCTAssertTrue(reply.waitForExistence(timeout: 10))
        let terminal = app.scrollViews["session.terminal"].firstMatch
        XCTAssertTrue(terminal.waitForExistence(timeout: 5))
        XCTAssertGreaterThan(terminal.frame.height, 160, "Long output should fill the available space")
        reply.tap()
        reply.typeText("Fixture draft")

        app.buttons["session.info"].firstMatch.tap()
        let done = app.buttons["session.info.done"].firstMatch
        XCTAssertTrue(done.waitForExistence(timeout: 5))
        done.tap()

        XCTAssertTrue(reply.waitForExistence(timeout: 5))
        XCTAssertEqual(reply.value as? String, "Fixture draft")
    }

    @MainActor
    func testHostSelectionAndCompactBack() throws {
        let app = launch("devices")
        let host = app.staticTexts["Build Mac"].firstMatch
        XCTAssertTrue(host.waitForExistence(timeout: 10))
        host.tap()
        let details = app.navigationBars["Host Details"]
        XCTAssertTrue(details.waitForExistence(timeout: 5))
        if UIDevice.current.userInterfaceIdiom == .phone {
            // The compact system toolbar can place Back outside the navigation bar.
            let back = app.buttons["BackButton"]
            if back.exists { back.tap() } else { details.buttons.firstMatch.tap() }
            XCTAssertTrue(host.waitForExistence(timeout: 5))
            host.tap()
            XCTAssertTrue(details.waitForExistence(timeout: 5))
        }
    }

    @MainActor
    private func launch(_ scene: String) -> XCUIApplication {
        continueAfterFailure = false
        let app = XCUIApplication(bundleIdentifier: "com.conncastle.agentaccess.capture")
        app.launchArguments = [
            "--capture-scene", scene, "--appearance", "light",
            "--capture-id", UUID().uuidString.replacingOccurrences(of: "-", with: ""),
        ]
        app.launch()
        return app
    }
}
