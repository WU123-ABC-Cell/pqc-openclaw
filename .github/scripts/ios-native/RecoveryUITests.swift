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

    // Use stable product identifiers for expiry. A label or list index can point
    // at a different row by the time a scrolling SwiftUI List settles.
    @MainActor
    func testQuickTapAfterExpiry() throws {
        try self.reconnectAfterExpiry(quickTap: true)
    }

    @MainActor
    func testShortPressAfterExpiry() throws {
        try self.reconnectAfterExpiry(quickTap: false)
    }

    @MainActor
    private func reconnectAfterExpiry(quickTap: Bool) throws {
        let app = XCUIApplication(bundleIdentifier: recoveryProductID)
        if app.state == .runningBackground || app.state == .runningBackgroundSuspended {
            app.activate()
        }
        guard app.wait(for: .runningForeground, timeout: 20) else {
            XCTFail("product-not-in-foreground")
            return
        }
        let identifiers = ["gateway-settings-reconnect", "gateway-detail-reconnect"]
        func visibleButtons() -> [XCUIElement] {
            identifiers.flatMap { app.buttons.matching(identifier: $0).allElementsBoundByIndex }
                .filter { $0.exists && $0.isHittable }
        }

        let deadline = Date().addingTimeInterval(90)
        var scrolls = 0
        while Date() < deadline {
            let visible = visibleButtons()
            if visible.count == 1, let button = visible.first, button.isEnabled {
                let frame = button.frame
                let identifier = button.identifier
                Thread.sleep(forTimeInterval: 0.5)
                let settled = visibleButtons()
                guard settled.count == 1, let target = settled.first,
                      target.identifier == identifier, target.isEnabled, target.frame == frame,
                      !frame.isEmpty, app.frame.contains(frame), app.state == .runningForeground,
                      !app.alerts.firstMatch.exists
                else { continue }
                // Tap once inside the label portion of the row, avoiding XCTest's
                // implicit scroll and choice of a hit point near the list edge.
                let point = target.coordinate(withNormalizedOffset: CGVector(dx: 0.25, dy: 0.5))
                guard frame.contains(point.screenPoint) else { continue }
                let row = identifier == "gateway-settings-reconnect" ? "SETTINGS" : "DETAIL"
                if quickTap {
                    try self.tapOnce(action: "RECONNECT_TAP_" + row) { point.tap() }
                } else {
                    try self.tapOnce(action: "RECONNECT_PRESS_" + row) { point.press(forDuration: 0.2) }
                }
                return
            }
            if visible.isEmpty && scrolls < 10 {
                if scrolls < 3 {
                    app.swipeDown()
                } else {
                    app.swipeUp()
                }
                scrolls += 1
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
        XCTFail("no-enabled-reconnect-button")
    }

    @MainActor
    private func tapOnce(action: String, perform: () -> Void) throws {
        // Record the boundary in the driver sandbox, never in the product.
        let path = URL.documentsDirectory.appendingPathComponent("approval-tap.txt")
        let stamp = Int64(Date().timeIntervalSince1970 * 1000)
        let marker = "IOS_MANUAL_\(action)_MS_\(stamp)"
        perform()
        try marker.write(to: path, atomically: true, encoding: .utf8)
        print(marker)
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
                    try self.tapOnce(action: action) { button.tap() }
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
