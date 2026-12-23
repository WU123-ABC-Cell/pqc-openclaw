import Foundation
import OpenClawKit

enum ProofError: Error { case invalidFixture, persistenceFailed, signingFailed }

guard CommandLine.arguments.count == 2,
      let state = ProcessInfo.processInfo.environment["OPENCLAW_STATE_DIR"],
      URL(fileURLWithPath: state).lastPathComponent.hasPrefix("pqc-apple-")
else { throw ProofError.invalidFixture }
guard let identity = DeviceIdentityStore.loadOrCreatePersisted() else {
    throw ProofError.persistenceFailed
}

let nonce = CommandLine.arguments[1]
let time: Int64 = 1_800_000_000_000
let fields = GatewayDeviceAuthPayload.Fields(
    deviceId: identity.deviceId,
    client: .init(id: "openclaw-macos", mode: "ui"),
    role: "operator",
    scopes: ["operator.read"],
    signedAtMs: time,
    token: "synthetic-test-token",
    nonce: nonce)
let payloads = [
    GatewayDeviceAuthPayload.buildConnectCompatibilityPayload(fields: fields),
    GatewayDeviceAuthPayload.buildV3(fields: fields, platform: "macOS", deviceFamily: "Mac"),
]
// Emit only signed public wire fields. Never serialize the identity or its seed.
let devices = try payloads.map { payload in
    guard let signed = GatewayDeviceAuthPayload.signedDeviceDictionary(
        payload: payload, identity: identity, signedAtMs: time, nonce: nonce)
    else { throw ProofError.signingFailed }
    return signed
}
FileHandle.standardOutput.write(try JSONEncoder().encode(devices))
