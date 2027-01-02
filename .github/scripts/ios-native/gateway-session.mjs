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
import { verifyPause, handleDecision, verifyRequest, waitForSession } from "./approval-cases.mjs";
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
  const approvalReads = new Set();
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
      expected.watch?.connect(role);
      sample = expected.window?.observe(device, expected.reject);
      route?.identify(role);
      connectId = frame.id;
      mark(operator ? "OPENCLAW_IOS_OPERATOR_MLDSA65_V2" : "OPENCLAW_IOS_NODE_MLDSA65_V2");
    } else if (!fromApp && frame.type === "res" && connectId && frame.id === connectId) {
      route?.answered();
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
    } else if (
      hello &&
      fromApp &&
      frame.type === "req" &&
      (operator
        ? frame.method === "node.describe" && frame.params?.nodeId === device.id
        : frame.method === "node.operatorPairing.status")
    ) {
      expected.watch?.read();
      if (expected.restored && frame.id && device.role === process.env.FIRST_ROLE) {
        approvalReads.add(frame.id);
      }
    } else if (hello && !fromApp && frame.type === "res" && approvalReads.delete(frame.id)) {
      if (frame.ok && frame.payload?.nodeId === device.id && frame.payload.paired === true) {
        expected.watch.confirm(expected);
      }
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
  const { getPairedDevice, listDevicePairing } = await product("src/infra/device-pairing.ts");
  const { deriveDeviceIdFromPublicKey } = await product("src/infra/device-identity.ts");
  mark("GATEWAY_MODULES_READY");
  const gateway = await startGatewayServer(port, {
    host,
    auth,
    controlUiEnabled: false,
    sidecarStartup: "defer",
  });
  mark("GATEWAY_STARTED");
  const { callGateway } = await product("src/gateway/call.ts");
  const admin = (method, params) =>
    callGateway({
      url: "ws://" + host + ":" + port,
      token: auth.token,
      method,
      params,
      scopes: ["operator.admin"],
      timeoutMs: 30000,
    });
  const sockets = new Set();
  let offline = false;
  let waiting = false;
  let reads = 0;
  let lastReadAt;
  let blocked = 0;
  let restoredAt;
  let outageStart;
  const afterRestore = [];
  let manual;
  let completedAt;
  const manualSockets = new Map();
  const observed = Promise.withResolvers();
  let rechecked = false;
  const watch = {
    confirm(phase) {
      if (phase !== expected || rechecked) {
        return;
      }
      // Discard the observer grant. Both signed handshakes must begin after
      // the positive read, on new connections and before any app relaunch.
      expected = { ...expected, restored: false };
      roles.clear();
      rechecked = true;
      mark("RESTORED_OBSERVER_CONFIRMED");
    },
    connect(role) {
      if (restoredAt) {
        afterRestore.push({ role, at: Date.now() });
      }
      if ((waiting || expected.restored) && role !== process.env.FIRST_ROLE) {
        fail("unrequested-retry");
      }
    },
    read() {
      if (restoredAt) {
        afterRestore.push({ role: "poll", at: Date.now() });
      }
      reads++;
      lastReadAt = Date.now();
      if (reads === 1) {
        mark("OBSERVER_READ");
        observed.resolve(true);
      }
    },
  };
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
    if (node.requestId && operator?.requestId) {
      return fail("no-admitted-role");
    }
    if (manual) {
      completedAt ??= Date.now();
    }
    proof.resolve(operator?.requestId ? operator : node);
  };
  const nextPhase = (correctToken, order) => {
    if (failure) {
      throw failure;
    }
    expected = { ...expected, token: correctToken, reject: false, restored: false, order };
    proof = Promise.withResolvers();
    proof.promise.catch(() => {});
    roles.clear();
  };
  const bridge = createServer((app) => {
    if (offline) {
      blocked++;
      app.destroy();
      return;
    }
    const phase = expected;
    const opened = Date.now();
    const duringManual = manual;
    if (duringManual) {
      mark("MANUAL_TCP_ACCEPT");
    }
    const upstream = createConnection({ host, port });
    for (const socket of [app, upstream]) {
      sockets.add(socket);
      socket.on("error", () => socket.destroy());
      socket.once("close", () => {
        if (manual && !duringManual && socket === app) {
          mark("PRIOR_SOCKET_CLOSED");
        }
        sockets.delete(socket);
        const peer = socket === app ? upstream : app;
        peer.destroy();
        // Wait for both close events so a buffered response cannot race a retry.
        if (!sockets.has(peer)) {
          route?.close();
        }
      });
    }
    const forward = (chunk) => {
      if (duringManual && chunk.subarray(0, 4).toString() === "GET ") {
        mark("MANUAL_HTTP_UPGRADE");
      }
      return upstream.write(chunk);
    };
    const route = phase.order?.route(forward);
    const { receive, onClose } = trackSession(
      resolveDeviceSignaturePayloadVersion,
      (result) => {
        if (phase === expected) {
          if (manual && !manualSockets.has(result.role)) {
            manualSockets.set(result.role, opened);
          }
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
    if (!route) {
      app.pipe(upstream);
    }
    upstream.pipe(app);
  });
  try {
    assert(recovery, "recovery-required");
    await admin("device.pair.list", {});
    mark("ADMIN_RPC_READY");
    const appPort = await listen(bridge);
    mark("REAL_GATEWAY_LOOPBACK");
    await run(
      appPort,
      async (restart, correct, retryLaunch, manualResume, verifyExpiryDispatch) => {
        let result = await proof.promise;
        if (recovery) {
          assert(result.rejected && expected.reject);
          await expected.window.finish();
          assert(!(await getPairedDevice(result.id)), "unexpected-pairing");
          mark("WRONG_TOKEN_UNPAIRED");
          await correct(result, () => {
            nextPhase(
              auth.token,
              orderedConnect(process.env.FIRST_ROLE, mark, { initialCorrection: true }),
            );
            expected.watch = watch;
            return auth.token;
          });
          result = await proof.promise;
        }
        if (result.requestId) {
          const original = result;
          const first = process.env.FIRST_ROLE;
          const variant = process.env.APPROVAL_CASE;
          let originalTime;
          let originalReads;
          const verify = async (current) => {
            if (failure) {
              throw failure;
            }
            assert(deriveDeviceIdFromPublicKey(current.publicKey) === current.id, "device-key");
            const { pending } = await listDevicePairing();
            const paired = await getPairedDevice(current.id);
            verifyRequest({ result: current, original, first, paired, pending });
            if (variant === "expiry") {
              const stamp = pending.find((e) => e.requestId === current.requestId).ts;
              assert(Number.isSafeInteger(stamp) && stamp <= Date.now(), "request-time");
              originalTime ??= stamp;
              if (current === original) {
                assert(stamp === originalTime, "request-time-changed");
              } else {
                assert(stamp > originalTime + 300000, "fresh-request-time");
              }
            }
          };
          const checkRejected = async () => {
            if (failure) {
              throw failure;
            }
            const { pending } = await listDevicePairing();
            const paired = await getPairedDevice(original.id);
            assert(
              !pending.some(
                (e) => e.deviceId === original.id || e.requestId === original.requestId,
              ) &&
                paired?.publicKey === original.publicKey &&
                paired.roles?.includes(first) &&
                paired.tokens?.[first] &&
                !paired.tokens[first].revokedAtMs &&
                !paired.roles?.includes(original.role) &&
                !paired.tokens?.[original.role],
              "reject-state",
            );
          };
          waiting = true;
          await handleDecision({
            variant,
            original,
            verify,
            checkRejected,
            mark,
            decide: async (action, current) => {
              await verify(current);
              if (action === "approve") {
                waiting = false;
                nextPhase(auth.token);
              }
              const decision = await admin("device.pair." + action, {
                requestId: current.requestId,
              });
              assert(
                decision.requestId === current.requestId &&
                  (action === "approve" ? decision.device?.deviceId : decision.deviceId) ===
                    current.id,
                "decision-target",
              );
              if (action === "approve") {
                const paired = await getPairedDevice(current.id);
                assert(
                  paired?.publicKey === original.publicKey &&
                    ["node", "operator"].every(
                      (role) => paired.tokens?.[role] && !paired.tokens[role].revokedAtMs,
                    ),
                  "missing-approved-role",
                );
              }
            },
            approveStale: (requestId) => admin("device.pair.approve", { requestId }),
            reapply: async () => {
              const age = Date.now() - originalTime;
              assert(age > 300000, "before-expiry");
              writeSync(3, "IOS_EXPIRED_AGE_MS=" + age + "\n");
              assert(
                reads > 0 && reads <= 10 && Date.now() - lastReadAt >= 65000,
                "observer-not-paused",
              );
              originalReads = reads;
              writeSync(3, "IOS_PRE_EXPIRY_READS=" + originalReads + "\n");
              mark("OBSERVER_QUIET");
              const tap = await manualResume(original, () => {
                if (failure) {
                  throw failure;
                }
                assert(reads === originalReads, "late-approval-read");
                waiting = false;
                nextPhase(auth.token, orderedConnect(first, mark));
                manual = true;
              });
              const fresh = await waitForSession(proof.promise, 180000);
              if (failure) {
                throw failure;
              }
              if (!fresh) {
                const { pending } = await listDevicePairing();
                writeSync(
                  3,
                  "IOS_PENDING_AT_TIMEOUT=" +
                    pending.filter((e) => e.deviceId === original.id).length +
                    "\n",
                );
                throw new Error("reapply-timeout");
              }
              assert(
                fresh?.requestId &&
                  manualSockets.size === 2 &&
                  [...manualSockets.values()].every((at) => at > tap) &&
                  completedAt > tap,
                "missing-fresh-request-after-tap",
              );
              verifyExpiryDispatch();
              manual = false;
              waiting = true;
              writeSync(3, "IOS_REAPPLY_MS=" + (completedAt - tap) + "\n");
              mark("FRESH_REQUEST_AFTER_TAP");
              return fresh;
            },
            restartRequest: async () => {
              await retryLaunch(original, () => {
                waiting = false;
                nextPhase(auth.token);
                mark("EXPLICIT_FRESH_REQUEST");
              });
              const fresh = await waitForSession(proof.promise, 180000);
              assert(fresh, "fresh-request-timeout");
              waiting = true;
              return fresh;
            },
            interrupt: async () => {
              assert(await waitForSession(observed.promise, 60000), "observer-not-started");
              assert(sockets.size >= 2, "no-live-sockets");
              offline = true;
              const open = [...sockets];
              const closed = open.map(
                (socket) =>
                  new Promise((done) => {
                    socket.once("close", done);
                  }),
              );
              for (const socket of open) {
                socket.destroy();
              }
              await Promise.all(closed);
              assert(sockets.size === 0, "transport-open");
              outageStart = performance.now();
              mark("TRANSPORT_CLOSED");
            },
            restore: () => {
              assert(offline && sockets.size === 0, "connection-during-outage");
              if (variant === "long") {
                const elapsed = Math.round(performance.now() - outageStart);
                assert(elapsed >= 186000, "short-outage");
                writeSync(3, "IOS_OUTAGE_MS=" + elapsed + "\n");
                restoredAt = Date.now();
              } else {
                expected.restored = true;
              }
              offline = false;
              writeSync(3, "IOS_BLOCKED_SOCKETS=" + blocked + "\n");
            },
          });
          writeSync(3, "IOS_OBSERVER_READS=" + reads + "\n");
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
          if (variant === "long") {
            await new Promise((done) => {
              setTimeout(done, 65000);
            });
            if (failure) {
              throw failure;
            }
            const { pending } = await listDevicePairing();
            const paired = await getPairedDevice(original.id);
            assert(
              !pending.some((e) => e.deviceId === original.id) &&
                paired?.publicKey === original.publicKey &&
                ["node", "operator"].every(
                  (role) => paired.tokens?.[role] && !paired.tokens[role].revokedAtMs,
                ),
              "pause-state",
            );
            const pause = (tap) =>
              verifyPause({ first, events: afterRestore, restored: restoredAt, tap });
            writeSync(3, "IOS_OBSERVER_RECONNECTS_65S=" + pause(Date.now()) + "\n");
            mark("SAFE_PAUSE_65S");
            const tap = await manualResume(original, () => {
              nextPhase(auth.token);
              manual = true;
            });
            const live = await waitForSession(approvedSession(), 180000);
            assert(live, "manual-reconnect-timeout");
            if (failure) {
              throw failure;
            }
            pause(tap);
            assert(
              manualSockets.size === 2 &&
                [...manualSockets.values()].every((ms) => ms > tap) &&
                completedAt > tap,
              "pre-tap-session",
            );
            writeSync(3, "IOS_QUIET_WINDOW_MS=" + (tap - restoredAt) + "\n");
            writeSync(3, "IOS_MANUAL_RECOVERY_MS=" + (completedAt - tap) + "\n");
            manual = false;
            mark("MANUAL_BOTH_ROLES");
            mark("LIVE_APPROVED_BOTH_ROLES");
          } else if (recovery) {
            mark("WAITING_FOR_LIVE_APPROVAL_RESUME");
            let live = await waitForSession(approvedSession(), 180000);
            if (live) {
              if (variant === "offline") {
                assert(rechecked, "missing-restored-read");
              }
              mark("AUTO_APPROVAL_RESUMED");
            } else {
              mark("NO_AUTO_RESUME_180S");
              assert(variant === "offline", "automatic-resume-timeout");
              // Do not count a late autonomous reconnect as a UI result.
              await retryLaunch(original, () => {
                nextPhase(auth.token);
                mark("EXPLICIT_OFFLINE_RELAUNCH");
              });
              live = await waitForSession(approvedSession(), 180000);
              assert(live, "offline-relaunch-timeout");
              mark("RECOVERED_BY_RELAUNCH");
            }
            mark(
              live.method === "node.pending.pull" ? "LIVE_PENDING_PULL" : "LIVE_FEATURES_UPDATE",
            );
            mark("LIVE_APPROVED_BOTH_ROLES");
          }
          // A retry arriving during UI teardown must not prove a relaunch.
          await restart(() => nextPhase(auth.token), original);
          result = await approvedSession();
          if (variant === "expiry") {
            const { pending } = await listDevicePairing();
            assert(
              !pending.some(
                (e) => e.deviceId === original.id || e.requestId === original.requestId,
              ),
              "pending-after-relaunch",
            );
            mark("NO_PENDING_AFTER_RELAUNCH");
          }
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
