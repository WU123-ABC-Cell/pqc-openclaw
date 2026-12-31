// A byte-for-byte loopback bridge observes one real Gateway session.
// Never decode in place: ws.Receiver unmasks its input buffer.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { writeFileSync, writeSync } from "node:fs";
import { createRequire } from "node:module";
import { createConnection, createServer } from "node:net";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { orderedConnect } from "./ordered-connect.mjs";
import { retryWindow } from "./retry-window.mjs";

const host = "127.0.0.1";
const { Receiver } = createRequire(resolve("package.json"))("ws");
const product = (file) => import(pathToFileURL(resolve(file)));

async function listen(server) {
  server.listen(0, host);
  await once(server, "listening");
  return server.address().port;
}

function observe(socket, fromApp, receive, fail, onClose, relay) {
  const frames = new Receiver({ isServer: fromApp, maxPayload: 16 * 1024 * 1024 });
  if (onClose) {
    frames.on("conclude", onClose);
  }
  frames.on("error", () => fail("websocket"));
  frames.on("message", (data) => {
    try {
      receive(JSON.parse(data.toString()), fromApp);
    } catch (error) {
      fail(error instanceof assert.AssertionError ? error.message : "frame");
    }
  });
  function onFrame(chunk) {
    if (relay) {
      try {
        relay.route.write(chunk);
      } catch {
        socket.destroy();
        return fail("connect-buffer-limit");
      }
    }
    frames.write(Buffer.from(chunk));
  }
  let headers = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    if (headers === null) {
      return onFrame(chunk);
    }
    headers = Buffer.concat([headers, chunk]);
    const end = headers.indexOf("\r\n\r\n");
    if (end < 0) {
      if (headers.length > 32768) {
        socket.destroy();
      }
      return;
    }
    relay?.forward(headers.subarray(0, end + 4));
    const rest = headers.subarray(end + 4);
    headers = null;
    if (rest.length) {
      onFrame(rest);
    }
  });
}

function trackSession(verify, pass, fail, mark, expected, route) {
  let challenge,
    connectId,
    device,
    hello = false;
  let rejected = false;
  let sample;
  let operator = false;
  const stamp = (name) => mark(operator ? "OPERATOR_" + name : name);
  const pending = new Map();
  const receive = (frame, fromApp) => {
    if (!fromApp && frame.type === "event" && frame.event === "connect.challenge") {
      assert(
        !challenge && frame.payload?.nonce && Number.isSafeInteger(frame.payload.ts),
        "challenge",
      );
      challenge = frame.payload;
      mark("CHALLENGE");
    } else if (fromApp && frame.type === "req" && frame.method === "connect") {
      const { client, role, scopes, device: proof } = frame.params;
      assert(!connectId && frame.id && challenge, "connect-order");
      operator = role === "operator" && client.mode === "ui" && Boolean(expected.token);
      assert(
        client.id === "openclaw-ios" && (operator || (client.mode === "node" && role === "node")),
        "client",
      );
      assert(client.platform.startsWith("iOS 26.") && client.deviceFamily === "iPhone", "platform");
      assert(proof && proof.nonce === challenge.nonce && proof.signedAt === challenge.ts, "nonce");
      assert(
        Buffer.from(proof.publicKey, "base64url").length === 1952 &&
          Buffer.from(proof.signature, "base64url").length === 3309,
        "sizes",
      );
      assert(
        verify({
          device: proof,
          connectParams: frame.params,
          role,
          scopes,
          signedAtMs: proof.signedAt,
          nonce: challenge.nonce,
        }) === "v2",
        "signature",
      );
      if (expected.token) {
        const auth = frame.params.auth;
        assert(auth?.token, "shared-token-missing");
        assert(auth.token === expected.token, "shared-token-value");
        assert(Object.keys(auth).length === 1, "additional-credential");
        stamp("SHARED_TOKEN_SENT");
      }
      device = { role, id: proof.id, publicKey: proof.publicKey, scopes: scopes ?? [] };
      route?.identify(role);
      sample = expected.window?.observe(device, expected.reject);
      connectId = frame.id;
      mark(operator ? "OPENCLAW_IOS_OPERATOR_MLDSA65_V2" : "OPENCLAW_IOS_NODE_MLDSA65_V2");
    } else if (!fromApp && frame.type === "res" && connectId && frame.id === connectId) {
      if (expected.reject) {
        const details = frame.error?.details;
        assert(
          frame.ok === false &&
            frame.payload == null &&
            details?.code === "AUTH_TOKEN_MISMATCH" &&
            details.authReason === "token_mismatch",
          "expected-token-mismatch",
        );
        stamp("AUTH_TOKEN_MISMATCH");
        rejected = true;
        return;
      }
      if (!frame.ok) {
        const details = frame.error?.details;
        const code = details?.code;
        if (
          expected.token &&
          code === "PAIRING_REQUIRED" &&
          details.reason === "role-upgrade" &&
          details.requestedRole === device.role &&
          details.deviceId === device.id &&
          details.requestId
        ) {
          mark(operator ? "OPERATOR_ROLE_APPROVAL_REQUIRED" : "NODE_ROLE_APPROVAL_REQUIRED");
          return pass({ ...device, requestId: details.requestId });
        }
        return fail(/^[A-Z_]{3,60}$/.test(code) ? code : "connect-rejected");
      }
      const data = frame.payload;
      assert(
        !hello &&
          data?.type === "hello-ok" &&
          data.auth?.role === device.role &&
          data.protocol === 4 &&
          data.server?.connId,
        "hello",
      );
      assert(
        typeof data.auth.deviceToken === "string" && data.auth.deviceToken.length > 0,
        "device-grant",
      );
      hello = true;
      expected.order?.grant(device.role);
      if (operator) {
        mark("HELLO_OK_PROTOCOL_4_OPERATOR_GRANT");
        return pass(device);
      }
      mark("HELLO_OK_PROTOCOL_4_NODE_GRANT");
    } else if (
      hello &&
      !operator &&
      fromApp &&
      frame.type === "req" &&
      frame.id &&
      ["node.protocolFeatures.update", "node.pending.pull"].includes(frame.method)
    ) {
      pending.set(frame.id, frame.method);
    } else if (hello && !fromApp && frame.type === "res" && pending.has(frame.id)) {
      const method = pending.get(frame.id);
      pending.delete(frame.id);
      if (!frame.ok) {
        return;
      }
      assert(frame.payload?.nodeId === device.id, "node-id");
      if (method === "node.pending.pull") {
        assert(Array.isArray(frame.payload?.actions), "pending-actions");
      }
      pass({ ...device, method });
    }
  };
  const onClose = (code) => {
    if (expected.reject && rejected) {
      if (code !== 1008) {
        return fail("expected-policy-close");
      }
      if (sample) {
        sample.rejected = true;
      }
      stamp("WS_1008");
      pass({ ...device, rejected: true });
    }
  };
  return { receive, onClose };
}

export async function withGateway(run, mark, scenario = "none") {
  assert(["none", "correct", "wrong", "recovery"].includes(scenario), "scenario");
  const root = process.env.OPENCLAW_STATE_DIR;
  assert(root && process.env.OPENCLAW_CONFIG_PATH === resolve(root, "openclaw.json"));
  const reservation = createServer();
  const port = await listen(reservation);
  reservation.close();
  await once(reservation, "close");
  const auth =
    scenario === "none"
      ? { mode: "none" }
      : { mode: "token", token: randomBytes(32).toString("hex"), allowTailscale: false };
  const recovery = scenario === "recovery";
  const reject = scenario === "wrong" || recovery;
  let expected = {
    reject,
    window: recovery ? retryWindow() : undefined,
    token: reject ? randomBytes(32).toString("hex") : auth.token,
  };
  assert(!reject || expected.token !== auth.token, "distinct-tokens");
  writeFileSync(
    process.env.OPENCLAW_CONFIG_PATH,
    JSON.stringify({
      gateway: { mode: "local", port, bind: "loopback", auth, controlUi: { enabled: false } },
      plugins: { enabled: false },
      discovery: { mdns: { mode: "off" } },
      cron: { enabled: false },
      logging: { level: "silent", file: resolve(root, "gateway.log") },
    }),
    { flag: "wx", mode: 0o600 },
  );
  const { startGatewayServer } = await product("src/gateway/server.ts");
  const { resolveDeviceSignaturePayloadVersion } = await product(
    "src/gateway/server/ws-connection/handshake-auth-helpers.ts",
  );
  const { getPairedDevice, listDevicePairing, approveDevicePairing } = await product(
    "src/infra/device-pairing.ts",
  );
  const { deriveDeviceIdFromPublicKey } = await product("src/infra/device-identity.ts");
  const gateway = await startGatewayServer(port, {
    host,
    auth,
    controlUiEnabled: false,
    sidecarStartup: "defer",
  });
  const sockets = new Set();
  let proof = Promise.withResolvers();
  proof.promise.catch(() => {});
  let failure;
  const fail = (reason) => {
    failure ??= new Error(reason);
    proof.reject(failure);
  };
  // The app starts both roles when configured with a shared token.
  const roles = new Map();
  const record = (result) => {
    roles.set(result.role, result);
    const node = roles.get("node");
    const operator = roles.get("operator");
    if (!node || (expected.token && !operator)) {
      return;
    }
    if (operator && (operator.id !== node.id || operator.publicKey !== node.publicKey)) {
      return fail("role-identity-mismatch");
    }
    if (node.requestId && operator?.requestId) return fail("no-admitted-role");
    proof.resolve(operator?.requestId ? operator : node);
  };
  const nextPhase = (correctToken, order) => {
    if (failure) {
      throw failure;
    }
    expected = { ...expected, token: correctToken, reject: false, order };
    proof = Promise.withResolvers();
    proof.promise.catch(() => {});
    roles.clear();
  };
  const bridge = createServer((app) => {
    const phase = expected;
    const upstream = createConnection({ host, port });
    for (const socket of [app, upstream]) {
      sockets.add(socket);
      socket.on("error", () => socket.destroy());
      socket.once("close", () => {
        sockets.delete(socket);
        (socket === app ? upstream : app).destroy();
      });
    }
    const forward = (chunk) => upstream.write(chunk);
    const route = phase.order?.route(forward);
    const { receive, onClose } = trackSession(
      resolveDeviceSignaturePayloadVersion,
      (result) => {
        if (phase === expected) {
          record(result);
        }
      },
      fail,
      mark,
      phase,
      route,
    );
    observe(app, true, receive, fail, undefined, route ? { forward, route } : undefined);
    observe(upstream, false, receive, fail, onClose);
    if (!route) app.pipe(upstream);
    upstream.pipe(app);
  });
  try {
    const appPort = await listen(bridge);
    mark("REAL_GATEWAY_LOOPBACK");
    await run(
      appPort,
      async (restart, correct, reconnect) => {
        let result = await proof.promise;
        if (recovery) {
          assert(result.rejected && expected.reject);
          await expected.window.finish();
          assert(!(await getPairedDevice(result.id)), "unexpected-pairing");
          mark("WRONG_TOKEN_UNPAIRED");
          await correct(result, () => {
            nextPhase(auth.token, orderedConnect(process.env.FIRST_ROLE, mark));
            return auth.token;
          });
          result = await proof.promise;
        }
        if (result.requestId) {
          // Only the second signed role of the disposable same-key simulator
          // can be approved. Never source administrator scopes from the peer.
          const addingOperator = result.role === "operator";
          const first = addingOperator ? "node" : "operator";
          const expectedScopes = addingOperator
            ? [
                "operator.read",
                "operator.write",
                "operator.talk.secrets",
                "operator.admin",
                "operator.approvals",
                "operator.questions",
              ].sort()
            : [];
          assert(
            (scenario === "correct" || recovery) &&
              (!recovery || first === process.env.FIRST_ROLE) &&
              deriveDeviceIdFromPublicKey(result.publicKey) === result.id,
            "unexpected-order",
          );
          const paired = await getPairedDevice(result.id);
          const { pending } = await listDevicePairing();
          const request = pending.find((entry) => entry.requestId === result.requestId);
          assert(
            paired?.publicKey === result.publicKey &&
              paired.roles?.includes(first) &&
              !paired.tokens?.[result.role] &&
              request?.deviceId === result.id &&
              request.publicKey === result.publicKey &&
              request.clientId === "openclaw-ios" &&
              request.role === result.role &&
              !request.roles?.some((r) => r !== result.role),
            "unexpected-role-request",
          );
          assert.deepEqual([...result.scopes].sort(), expectedScopes, "signed-scopes");
          assert.deepEqual([...(request.scopes ?? [])].sort(), expectedScopes, "pending-scopes");
          const approved = await approveDevicePairing(result.requestId, {
            callerScopes: expectedScopes,
          });
          assert(
            approved?.status === "approved" && approved.device.deviceId === result.id,
            "approval",
          );
          mark(addingOperator ? "OPERATOR_ROLE_APPROVED" : "NODE_ROLE_APPROVED");
          const original = result;
          const approvedSession = async () => {
            const session = await proof.promise;
            assert(
              !session.requestId &&
                session.method &&
                session.id === original.id &&
                session.publicKey === original.publicKey,
              "approved-retry",
            );
            return session;
          };
          if (recovery) {
            // Discard all pre-approval connections. No second tap or restart
            // may supply either grant for this phase.
            nextPhase(auth.token);
            mark("WAITING_FOR_LIVE_APPROVAL_RESUME");
            let timer;
            let live;
            try {
              live = await Promise.race([
                approvedSession(),
                new Promise((finish) => {
                  timer = setTimeout(() => finish(null), 180000);
                }),
              ]);
            } finally {
              clearTimeout(timer);
            }
            if (live) {
              mark("AUTO_APPROVAL_RESUMED");
            } else {
              // Keep the negative observation separate from manual recovery.
              // Only sockets opened in the explicit reconnect phase can prove it.
              writeSync(3, "IOS_LIVE_AUTO_RESUME=NOT_OBSERVED_180S\n");
              await reconnect(() => nextPhase(auth.token));
              const deadline = setTimeout(() => fail("manual-resume-timeout"), 180000);
              try {
                live = await approvedSession();
                mark("MANUAL_APPROVAL_RESUMED");
              } finally {
                clearTimeout(deadline);
              }
            }
            mark(
              live.method === "node.pending.pull" ? "LIVE_PENDING_PULL" : "LIVE_FEATURES_UPDATE",
            );
            mark("LIVE_APPROVED_BOTH_ROLES");
          }
          // A retry arriving during UI teardown must not prove a relaunch.
          await restart(() => nextPhase(auth.token), original);
          result = await approvedSession();
        } else if (recovery) {
          throw new Error("approval-path-not-exercised");
        }
        const paired = await getPairedDevice(result.id);
        if (expected.reject) {
          assert(
            result.rejected &&
              !paired &&
              deriveDeviceIdFromPublicKey(result.publicKey) === result.id,
            "unexpected-pairing",
          );
          mark("NO_PAIRED_DEVICE");
          return result;
        }
        assert(
          deriveDeviceIdFromPublicKey(result.publicKey) === result.id &&
            paired?.publicKey === result.publicKey &&
            paired.clientId === "openclaw-ios",
          "paired-device",
        );
        mark(
          result.method === "node.pending.pull"
            ? "NODE_PENDING_PULL"
            : "NODE_PROTOCOL_FEATURES_UPDATE",
        );
        mark("GATEWAY_PAIRED_IDENTITY");
        return result;
      },
      expected.token,
    );
    if (failure) {
      throw failure;
    }
  } finally {
    for (const socket of sockets) {
      socket.destroy();
    }
    bridge.close();
    await gateway.close({ reason: "iOS acceptance complete" });
  }
}
