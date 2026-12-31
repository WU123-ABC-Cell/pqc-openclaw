// Only the disposable loopback relay uses this gate. Forward the HTTP upgrade
// immediately. Keep original masked frames until the signed role is known.
import assert from "node:assert/strict";

export function orderedConnect(first, mark) {
  assert(first === "node" || first === "operator", "missing-order");
  let granted = false;
  const routes = new Map();
  return {
    grant(role) {
      assert(!granted && role === first, "unexpected-grant");
      granted = true;
      mark(first === "node" ? "NODE_FIRST" : "OPERATOR_FIRST");
      for (const flush of routes.values()) flush();
    },
    route(send) {
      let queue = [];
      let bytes = 0;
      let role;
      function flush() {
        if (!role || (role !== first && !granted) || !queue) return;
        for (const chunk of queue) send(chunk);
        queue = null;
      }
      return {
        identify(value) {
          assert(!role && !routes.has(value), "duplicate-connect");
          role = value;
          routes.set(role, flush);
          flush();
        },
        write(chunk) {
          if (!queue) return send(chunk);
          bytes += chunk.length;
          assert(bytes <= 1024 * 1024, "connect-buffer-limit");
          queue.push(chunk);
        },
      };
    },
  };
}
