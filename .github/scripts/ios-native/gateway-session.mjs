// A byte-for-byte loopback bridge observes one real Gateway session.
// Never decode in place: ws.Receiver unmasks its input buffer.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createConnection, createServer } from "node:net";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const host = "127.0.0.1";
const { Receiver } = createRequire(resolve("package.json"))("ws");
const product = (file) => import(pathToFileURL(resolve(file)));

async function listen(server) {
  server.listen(0, host);
  await once(server, "listening");
  return server.address().port;
}

function observe(socket, fromApp, receive, fail, onClose) {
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
  let headers = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    if (headers === null) {
      return void frames.write(Buffer.from(chunk));
    }
    headers = Buffer.concat([headers, chunk]);
    const end = headers.indexOf("\r\n\r\n");
    if (end < 0) {
      if (headers.length > 32768) {
        socket.destroy();
      }
      return;
    }
    const rest = headers.subarray(end + 4);
    headers = null;
    if (rest.length) {
      frames.write(rest);
    }
  });
}

function trackSession(verify, pass, fail, mark, expected) {
  let challenge,
    connectId,
    device,
    hello = false;
  let rejected = false;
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
      assert(client.id === "openclaw-ios" && client.mode === "node" && role === "node", "client");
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
        assert(auth?.token === expected.token && Object.keys(auth).length === 1, "shared-token");
        mark("SHARED_TOKEN_SENT");
      }
      device = { id: proof.id, publicKey: proof.publicKey };
      connectId = frame.id;
      mark("OPENCLAW_IOS_NODE_MLDSA65_V2");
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
        mark("AUTH_TOKEN_MISMATCH");
        rejected = true;
        return;
      }
      if (!frame.ok) {
        const code = frame.error?.details?.code;
        return fail(/^[A-Z_]{3,60}$/.test(code) ? code : "connect-rejected");
      }
      const data = frame.payload;
      assert(
        !hello &&
          data?.type === "hello-ok" &&
          data.auth?.role === "node" &&
          data.protocol === 4 &&
          data.server?.connId,
        "hello",
      );
      assert(
        typeof data.auth.deviceToken === "string" && data.auth.deviceToken.length > 0,
        "device-grant",
      );
      hello = true;
      mark("HELLO_OK_PROTOCOL_4_NODE_GRANT");
    } else if (
      hello &&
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
      mark("WS_1008");
      pass({ ...device, rejected: true });
    }
  };
  return { receive, onClose };
}

export async function withGateway(run, mark, scenario = "none") {
  assert(["none", "correct", "wrong"].includes(scenario), "scenario");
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
  const reject = scenario === "wrong";
  const expected = { reject, token: reject ? randomBytes(32).toString("hex") : auth.token };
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
  const { getPairedDevice } = await product("src/infra/device-pairing.ts");
  const { deriveDeviceIdFromPublicKey } = await product("src/infra/device-identity.ts");
  const gateway = await startGatewayServer(port, {
    host,
    auth,
    controlUiEnabled: false,
    sidecarStartup: "defer",
  });
  const sockets = new Set();
  const proof = Promise.withResolvers();
  proof.promise.catch(() => {});
  const fail = (reason) => proof.reject(new Error(reason));
  const bridge = createServer((app) => {
    const upstream = createConnection({ host, port });
    for (const socket of [app, upstream]) {
      sockets.add(socket);
      socket.on("error", () => socket.destroy());
      socket.once("close", () => {
        sockets.delete(socket);
        (socket === app ? upstream : app).destroy();
      });
    }
    const { receive, onClose } = trackSession(
      resolveDeviceSignaturePayloadVersion,
      proof.resolve,
      fail,
      mark,
      expected,
    );
    observe(app, true, receive, fail);
    observe(upstream, false, receive, fail, onClose);
    app.pipe(upstream).pipe(app);
  });
  try {
    const appPort = await listen(bridge);
    mark("REAL_GATEWAY_LOOPBACK");
    await run(
      appPort,
      async () => {
        const result = await proof.promise;
        const paired = await getPairedDevice(result.id);
        if (reject) {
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
  } finally {
    for (const socket of sockets) {
      socket.destroy();
    }
    bridge.close();
    await gateway.close({ reason: "iOS acceptance complete" });
  }
}
