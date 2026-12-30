import Foundation
import OpenClawKit

/// Approval is only a hint to repeat the normal signed handshake. No pairing
/// request, credential, or authorization is created by this observer.
struct NodeRoleApproval {
    let deviceID: String
    let requestID: String

    init?(_ refusal: GatewayConnectAuthError) {
        guard refusal.detail == .pairingRequired,
              refusal.detailsReason == "role-upgrade",
              let deviceID = refusal.pendingNodeRoleDeviceID,
              let requestID = refusal.requestId
        else { return nil }
        self.deviceID = deviceID
        self.requestID = requestID
    }

    private struct Description: Decodable {
        let nodeId: String
        let paired: Bool
    }

    @MainActor
    func waitForGrant(
        isCurrent: () -> Bool,
        describe: () async throws -> Data,
        sleep: (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) async -> Bool
    {
        // Bounded foreground observation. No approval signal means manual retry.
        for delay in [2, 4, 8, 15, 15, 15, 15, 15, 15, 15] {
            guard !Task.isCancelled, isCurrent() else { return false }
            do {
                try await sleep(.seconds(delay))
                guard !Task.isCancelled, isCurrent() else { return false }
                let result = try await describe()
                guard !Task.isCancelled, isCurrent() else { return false }
                let node = try JSONDecoder().decode(Description.self, from: result)
                guard node.nodeId == self.deviceID else { return false }
                if node.paired { return true }
            } catch let error as GatewayResponseError
                where error.code == "INVALID_REQUEST" && error.message == "unknown nodeId"
            {
                // A pending node is not visible to an operator.read session.
                continue
            } catch {
                return false
            }
        }
        return false
    }
}
