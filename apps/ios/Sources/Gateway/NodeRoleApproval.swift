import Foundation
import OpenClawKit

/// Approval is only a hint to repeat the normal signed handshake. No pairing
/// request, credential, or authorization is created by this observer.
struct NodeRoleApproval {
    let deviceID: String
    let requestID: String

    init?(_ refusal: GatewayConnectAuthError, pendingOperator: Bool = false) {
        let boundID = pendingOperator ? refusal.pendingOperatorRoleDeviceID : refusal.pendingNodeRoleDeviceID
        guard refusal.detail == .pairingRequired,
              refusal.detailsReason == "role-upgrade",
              let deviceID = boundID,
              let requestID = refusal.requestId
        else { return nil }
        self.deviceID = deviceID
        self.requestID = requestID
    }

    private struct Description: Decodable {
        let nodeId: String
        let paired: Bool
    }

    /// The observer callback and socket admission can finish in either order.
    /// Only acquire an existing route. Never replace it after the first read.
    @MainActor
    func waitForObserverRoute<Route: Sendable>(
        isCurrent: () -> Bool,
        currentRoute: @MainActor () async -> Route?,
        sleep: (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) async -> Route?
    {
        for attempt in 0...20 {
            guard !Task.isCancelled, isCurrent() else { return nil }
            if let route = await currentRoute() {
                guard !Task.isCancelled, isCurrent() else { return nil }
                return route
            }
            guard attempt < 20 else { break }
            do {
                try await sleep(.seconds(1))
            } catch {
                return nil
            }
        }
        return nil
    }

    @MainActor
    func waitForGrant(
        isCurrent: () -> Bool,
        describe: () async throws -> Data,
        sleep: (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) async -> Bool
    {
        // Keep the same ten-read cap, including timeouts. Leave room for
        // observer admission and a fresh handshake after a slow read.
        for delay in [2, 4, 8, 12, 12, 12, 12, 12, 12, 12] {
            guard !Task.isCancelled, isCurrent() else { return false }
            do {
                try await sleep(.seconds(delay))
                guard !Task.isCancelled, isCurrent() else { return false }
                let result: Data
                do {
                    result = try await describe()
                } catch where GatewayChannelActor.isRequestTimeout(error) {
                    // A deadline is not an approval. Recheck ownership before
                    // the next read on the same authenticated socket.
                    continue
                }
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
