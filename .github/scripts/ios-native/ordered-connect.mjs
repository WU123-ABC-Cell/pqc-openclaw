// Only the disposable loopback relay uses this gate. Forward the HTTP upgrade
// immediately. Keep original masked frames until the signed role is known.
import assert from "node:assert/strict";

export function orderedConnect(first, mark, { initialCorrection = false } = {}) {
  assert(first === "node" || first === "operator", "missing-order");
  let granted = false;
  const routes = new Map();
  let replaced = false;
  return {
    grant(role) {
      assert(!granted && role === first, "unexpected-grant");
      granted = true;
      mark(first === "node" ? "NODE_FIRST" : "OPERATOR_FIRST");
      for (const route of routes.values()) {
        route.flush();
      }
    },
    route(send) {
      let queue = [];
      let bytes = 0;
      let role;
      const state = { flush, closed: false, answered: false };
      function flush() {
        if (state.closed || !role || (role !== first && !granted) || !queue) {
          return;
        }
        for (const chunk of queue) {
          send(chunk);
        }
        queue = null;
      }
      return {
        identify(value) {
          assert(!role && !state.closed, "duplicate-connect");
          assert(value === "operator" || value === "node", "invalid-role");
          const previous = routes.get(value);
          if (previous) {
            // A fresh socket may replace a lost, unanswered secondary handshake
            // once. Never recycle a grant, a pending request or a manual tap.
            assert(initialCorrection && value !== first, "duplicate-connect");
            assert(!previous.answered, "duplicate-answered-connect");
            assert(previous.closed, "duplicate-live-connect");
            assert(!replaced, "connect-retry-limit");
            replaced = true;
            mark(value.toUpperCase() + "_CLOSED_CONNECT_RETRY");
          }
          role = value;
          routes.set(role, state);
          flush();
        },
        answered() {
          assert(role && !state.closed && !state.answered, "unexpected-connect-response");
          state.answered = true;
        },
        close() {
          if (state.closed) {
            return;
          }
          state.closed = true;
          queue = null;
          if (role && !state.answered) {
            mark(role.toUpperCase() + "_CLOSED_UNANSWERED");
          }
        },
        write(chunk) {
          assert(!state.closed, "closed-connect");
          if (!queue) {
            return send(chunk);
          }
          bytes += chunk.length;
          assert(bytes <= 1024 * 1024, "connect-buffer-limit");
          queue.push(chunk);
        },
      };
    },
  };
}
