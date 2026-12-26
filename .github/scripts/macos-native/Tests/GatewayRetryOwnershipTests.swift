import Foundation
import Testing
@testable import OpenClawKit

private actor ConnectRecorder {
    private var sends = 0
    private var usedDeviceToken = false

    func observe(_ message: URLSessionWebSocketTask.Message) throws {
        guard case let .data(data) = message,
              let frame = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let params = frame["params"] as? [String: Any],
              let auth = params["auth"] as? [String: Any]
        else { throw URLError(.cannotParseResponse) }
        self.sends += 1
        #expect(auth["token"] as? String == "temporary-shared")
        self.usedDeviceToken = auth["deviceToken"] as? String == "temporary-A-operator"
        #expect(self.usedDeviceToken == (self.sends == 2))
    }

    func responseCode() -> String {
        self.usedDeviceToken ? "AUTH_DEVICE_TOKEN_MISMATCH" : "AUTH_TOKEN_MISMATCH"
    }
}

@Suite(.serialized)
struct GatewayRetryOwnershipTests {
    @Test func removedCredentialIsNotReplayed() async throws {
        try await self.exercise(removeBeforeRetry: true)
    }

    @Test func rejectedCredentialOnlyClearsItsOwnRoleAndGateway() async throws {
        try await self.exercise(removeBeforeRetry: false)
    }

    @Test func delayedRejectionPreservesRotatedCredential() async throws {
        try await self.exercise(removeBeforeRetry: false, rotate: true)
    }

    @Test func unscopedRejectionPreservesGatewayCredentials() async throws {
        try await self.exercise(removeBeforeRetry: false, owner: nil)
    }

    private func exercise(removeBeforeRetry: Bool, owner: String? = "A", rotate: Bool = false) async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }

        try await DeviceIdentityStore.withStateDirectory(root) {
            let id = DeviceIdentityStore.loadOrCreate().deviceId
            for (route, role) in [("A", "operator"), ("A", "node"), ("B", "operator")] {
                _ = DeviceAuthStore.storeToken(
                    deviceId: id, role: role, token: "temporary-\(route)-\(role)", gatewayID: route)
            }
            if owner == nil {
                try #require(DeviceAuthStore.storeTokenPersisted(
                    deviceId: id, role: "operator", token: "temporary-A-operator"))
            }
            let recorder = ConnectRecorder()
            let session = GatewayTestWebSocketSession {
                GatewayTestWebSocketTask(sendHook: { _, message, _ in
                    try await recorder.observe(message)
                }, receiveHook: { task, index in
                    if index == 0 {
                        return .data(GatewayWebSocketTestSupport.connectChallengeData())
                    }
                    let request = try #require(task.snapshotConnectRequestID())
                    let detail = await recorder.responseCode()
                    if rotate && detail == "AUTH_DEVICE_TOKEN_MISMATCH" {
                        // Another connection saved a replacement after this retry was sent.
                        try #require(DeviceAuthStore.storeTokenPersisted(
                            deviceId: id, role: "operator", token: "replacement", gatewayID: owner))
                    }
                    return .data(GatewayWebSocketTestSupport.connectAuthFailureData(
                        id: request,
                        detailCode: detail,
                        canRetryWithDeviceToken: true))
                })
            }
            let channel = try GatewayChannelActor(
                url: #require(URL(string: "ws://127.0.0.1:18789")),
                token: "temporary-shared",
                session: WebSocketSessionBox(session: session),
                connectOptions: GatewayConnectOptions(
                    role: "operator", scopes: ["operator.read"], caps: [], commands: [], permissions: [:],
                    clientId: "openclaw-macos", clientMode: "ui", clientDisplayName: "Test",
                    deviceAuthGatewayID: owner))
            do {
                try await channel.connect()
                Issue.record("expected initial mismatch")
            } catch let error as GatewayConnectAuthError {
                #expect(error.detail == .authTokenMismatch)
                #expect(!error.isNonRecoverable)
                #expect(GatewayConnectionProblemMapper.map(error: error)?.pauseReconnect == false)
            }
            if removeBeforeRetry {
                DeviceAuthStore.clearToken(deviceId: id, role: "operator", gatewayID: "A")
            }
            do {
                try await channel.connect()
                Issue.record("expected retry to stop")
            } catch let error as GatewayConnectAuthError {
                #expect(error.isNonRecoverable)
                #expect(GatewayConnectionProblemMapper.map(error: error)?.pauseReconnect == true)
                #expect(error.detail == (removeBeforeRetry ? .authTokenMismatch : .authDeviceTokenMismatch))
            }
            let last = try #require(session.latestTask())
            #expect(session.snapshotMakeCount() == 2)
            #expect(last.snapshotSendCount() == (removeBeforeRetry ? 0 : 1))
            let expected: String? = rotate ? "replacement" : nil
            #expect(DeviceAuthStore.loadToken(deviceId: id, role: "operator", gatewayID: owner)?.token == expected)
            if owner == nil {
                #expect(DeviceAuthStore.loadToken(
                    deviceId: id, role: "operator", gatewayID: "A")?.token == "temporary-A-operator")
            }
            #expect(DeviceAuthStore.loadToken(deviceId: id, role: "node", gatewayID: "A")?.token == "temporary-A-node")
            #expect(DeviceAuthStore.loadToken(deviceId: id, role: "operator", gatewayID: "B")?.token == "temporary-B-operator")
            #expect(DeviceIdentityStore.loadOrCreate().deviceId == id)
            await channel.shutdown()
        }
    }
}
