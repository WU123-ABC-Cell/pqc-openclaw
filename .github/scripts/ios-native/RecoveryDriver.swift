import SwiftUI

// Xcode may install its UI test host. Never make the installed product that host.
@main
struct RecoveryDriver: App {
    var body: some Scene {
        WindowGroup { Color.clear }
    }
}
