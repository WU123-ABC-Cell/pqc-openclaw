import Foundation
import OpenClawKit
import UIKit

#if !targetEnvironment(simulator) || !os(iOS) || !arch(arm64)
#error("The proof requires an ARM64 iOS simulator")
#endif

@main
final class IdentityProof: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool
    {
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window
        guard let nonce = ProcessInfo.processInfo.environment["PQC_TEST_NONCE"],
              UUID(uuidString: nonce) != nil else { return false }
        let output = URL.documentsDirectory.appendingPathComponent(nonce + ".json")
        do {
            let state = URL.applicationSupportDirectory.appendingPathComponent("IdentityProof", isDirectory: true)
            guard setenv("OPENCLAW_STATE_DIR", state.path, 1) == 0,
                  let identity = DeviceIdentityStore.loadOrCreatePersisted()
            else { throw ProofError.persistence }
            let time: Int64 = 1_800_000_000_000
            let fields = GatewayDeviceAuthPayload.Fields(
                deviceId: identity.deviceId,
                client: .init(id: "openclaw-ios", mode: "node"),
                role: "node",
                scopes: [],
                signedAtMs: time,
                token: "synthetic-test-token",
                nonce: nonce)
            let payloads = [
                GatewayDeviceAuthPayload.buildConnectCompatibilityPayload(fields: fields),
                GatewayDeviceAuthPayload.buildV3(fields: fields, platform: "iOS", deviceFamily: "iPhone"),
            ]
            // Only public wire fields leave the simulator.
            let devices = try payloads.map { payload in
                guard let signed = GatewayDeviceAuthPayload.signedDeviceDictionary(
                    payload: payload, identity: identity, signedAtMs: time, nonce: nonce)
                else { throw ProofError.signing }
                return signed
            }
            try JSONEncoder().encode(devices).write(to: output, options: .atomic)
        } catch {
            try? Data("failed".utf8).write(to: output, options: .atomic)
        }
        return true
    }

    private enum ProofError: Error { case persistence, signing }
}
