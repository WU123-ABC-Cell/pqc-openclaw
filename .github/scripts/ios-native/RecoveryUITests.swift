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

    @MainActor
    func testReconnectAfterApproval() throws {
        // Do not launch, reapply a setup link, edit credentials, or reset the app.
        let app = XCUIApplication(bundleIdentifier: recoveryProductID)
        if app.state == .runningBackground || app.state == .runningBackgroundSuspended {
            app.activate()
        }
        guard app.wait(for: .runningForeground, timeout: 20) else {
            XCTFail("product-not-in-foreground")
            return
        }
        let actions = [
            ("Resume After Approval", "RESUME"),
            ("Reconnect", "RECONNECT"),
            ("Retry Connection", "RETRY"),
            ("Retry connection", "RETRY")
        ]
        for index in 0..<10 {
            for (title, action) in actions {
                let matches = app.buttons.matching(NSPredicate(format: "label == %@", title))
                for button in matches.allElementsBoundByIndex where button.isEnabled && button.isHittable {
                    // Record the boundary in the driver sandbox, never in the product.
                    let path = URL.documentsDirectory.appendingPathComponent("approval-tap.txt")
                    let stamp = Int64(Date().timeIntervalSince1970 * 1000)
                    let marker = "IOS_MANUAL_\(action)_MS_\(stamp)"
                    try marker.write(to: path, atomically: true, encoding: .utf8)
                    button.tap()
                    print(marker)
                    return
                }
            }
            if index < 3 {
                app.swipeDown()
            } else {
                app.swipeUp()
            }
        }
        XCTFail("no-enabled-reconnect-button")
    }
}
