import XCTest

final class RecoveryUITests: XCTestCase {
    @MainActor
    func testConfirmStagedLink() throws {
        // The product was installed and launched by the acceptance controller.
        // No launch, installation, credential input, or application reset here.
        let app = XCUIApplication(bundleIdentifier: recoveryProductID)
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let deadline = Date().addingTimeInterval(120)
        while Date() < deadline {
            let prompt = springboard.alerts.firstMatch
            if prompt.exists {
                if prompt.buttons["Open"].exists {
                    prompt.buttons["Open"].tap()
                } else if prompt.buttons["Allow"].exists {
                    prompt.buttons["Allow"].tap()
                } else {
                    XCTFail("unexpected-system-prompt")
                    return
                }
                continue
            }
            if app.state == .runningBackground || app.state == .runningBackgroundSuspended {
                app.activate()
            }
            let confirm = app.buttons["Connect"].firstMatch
            if app.state == .runningForeground && confirm.exists && confirm.isEnabled {
                if confirm.isHittable {
                    confirm.tap()
                    return
                }
                app.swipeUp()
            } else {
                Thread.sleep(forTimeInterval: 1)
            }
        }
        XCTFail("no-enabled-connect-button")
    }
}
