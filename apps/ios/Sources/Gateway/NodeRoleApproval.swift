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
    /// Acquire the first live route without starting a connection.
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

    /// Only the existing channel may reconnect. An outage consumes the same
    /// bounded observation budget. Never carry a response across sockets.
    @MainActor
    func approvedRoute<Route: Equatable & Sendable>(
        isCurrent: () -> Bool,
        currentRoute: @MainActor (Route?) async -> Route?,
        describe: @MainActor (Route) async throws -> Data,
        sleep: (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) async -> Route?
    {
        guard let initial = await self.waitForObserverRoute(
            isCurrent: isCurrent,
            currentRoute: { await currentRoute(nil) },
            sleep: sleep)
        else { return nil }

        var confirmed: Route?
        let granted = await self.waitForGrant(
            isCurrent: isCurrent,
            describe: {
                guard let route = await currentRoute(initial) else { return nil }
                guard !Task.isCancelled, isCurrent() else { return nil }
                let data: Data
                do {
                    data = try await describe(route)
                } catch let error as GatewayResponseError {
                    throw error
                } catch {
                    guard await currentRoute(initial) == route else { return nil }
                    throw error
                }
                guard await currentRoute(initial) == route else { return nil }
                confirmed = route
                return data
            },
            sleep: sleep)
        return granted ? confirmed : nil
    }

    @MainActor
    func waitForGrant(
        isCurrent: () -> Bool,
        describe: @MainActor () async throws -> Data?,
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
                    guard let response = try await describe() else { continue }
                    result = response
                } catch where GatewayChannelActor.isRequestTimeout(error) {
                    // A deadline is not an approval. Recheck ownership before
                    // the next read on a live, authenticated route.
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
