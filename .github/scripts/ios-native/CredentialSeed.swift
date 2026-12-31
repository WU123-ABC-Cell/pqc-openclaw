#if !targetEnvironment(simulator)
#error("Only for disposable iOS simulators")
#endif
import Foundation
import SwiftUI

// Install before, never inside, the product app. Use the same simulator bundle ID
// so the installed update sees this one scoped credential in its own Keychain.
@main
struct CredentialSeed: App {
    private struct Input: Decodable {
        let instance: UUID
        let port: UInt16
        let token: String
    }

    private struct Credential: Encodable {
        let gatewayStableID: String
        let token: String
        let suppressStoredDeviceAuth = true
    }

    init() {
        do {
            let files = FileManager.default
            let docs = files.urls(for: .documentDirectory, in: .userDomainMask)[0]
            let path = docs.appendingPathComponent("seed.json")
            let input = try JSONDecoder().decode(Input.self, from: Data(contentsOf: path))
            try files.removeItem(at: path)
            let nodeService = "ai.openclawfoundation.app.node"
            guard GenericPasswordKeychainStore.loadString(service: nodeService, account: "instanceId") == nil,
                  GenericPasswordKeychainStore.saveString(
                      input.instance.uuidString, service: nodeService, account: "instanceId")
            else { return }
            let owner = "manual|127.0.0.1|\(input.port)"
            guard let key = GatewayStableIdentifier.storageComponent(owner) else { return }
            let account = "gateway-credentials.\(input.instance.uuidString).v2.\(key)"
            let service = "ai.openclawfoundation.app.gateway"
            let data = try JSONEncoder().encode(Credential(gatewayStableID: owner, token: input.token))
            let value = String(decoding: data, as: UTF8.self)
            guard GenericPasswordKeychainStore.loadString(service: service, account: account) == nil,
                  GenericPasswordKeychainStore.saveString(value, service: service, account: account),
                  GenericPasswordKeychainStore.loadString(service: service, account: account) == value
            else { return }
            try Data("ready".utf8).write(to: docs.appendingPathComponent("seed.ready"), options: .atomic)
        } catch {
            // The controller requires a fresh ready file. Never log credential data.
            return
        }
    }

    var body: some Scene {
        WindowGroup { Color.clear }
    }
}
