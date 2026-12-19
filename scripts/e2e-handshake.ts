// End-to-end handshake latency over a real network.
//
// Splits the three roles into separate processes so that the cloud, the drone
// and the user can run on different machines, and times complete handshakes
// from the authorization request to the installed session keys.
//
//   1. provision (any machine, once):
//        node --experimental-transform-types --no-warnings scripts/e2e-handshake.ts \
//          provision --out e2e-bundle.json
//      Copy e2e-bundle.json to all three machines.
//   2. cloud:  ... e2e-handshake.ts cloud --bundle e2e-bundle.json --port 4000
//   3. drone:  ... e2e-handshake.ts drone --bundle e2e-bundle.json --port 4100
//   4. user:   ... e2e-handshake.ts user  --bundle e2e-bundle.json \
//                 --cloud http://CLOUD_HOST:4000 --drone ws://DRONE_HOST:4100 \
//                 --n 200 --gap-ms 200 --link "5G" --out e2e-5g.csv
//
// MEASUREMENT HARNESS ONLY. The bundle holds every party's key material in one
// file so the three processes agree on the provisioning state; a deployment
// never does this. The drone role uses the simulator's software PUF, so the
// CSU key regeneration (about 3.0 ms, measured separately on the board) is not
// part of the timed path; pass --add-ms 3.0 on the user side to report a
// second column with that constant added.

import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { CloudService, startCloudServer } from "../src/services/cloud.ts";
import { attachDrone, enrollDrone } from "../src/services/drone.ts";
import { httpCloudClient, runUserHandshake, type UserIdentity } from "../src/services/user.ts";
import { exportPublicJwk, generateSigningKey, sha256 } from "../src/crypto/primitives.ts";
import { generatePufSeed } from "../src/crypto/puf.ts";
import { wsConnect, wsListen } from "../src/transport/websocket.ts";

type Args = Record<string, string>;

function parseArgs(argv: string[]): Args {
  const out: Args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!a.startsWith("--")) continue;
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) out[a.slice(2)] = "true";
    else { out[a.slice(2)] = next; i++; }
  }
  return out;
}

/** JSON that round-trips Buffers (Node serializes them as {type:"Buffer",data:[...]}). */
function reviveBuffers(_k: string, v: unknown): unknown {
  if (v && typeof v === "object" && (v as { type?: unknown }).type === "Buffer" &&
      Array.isArray((v as { data?: unknown }).data)) {
    return Buffer.from((v as { data: number[] }).data);
  }
  return v;
}

interface Bundle {
  droneId: string;
  userId: string;
  cloudKeyPem: string;
  userKeyPem: string;
  pufSeed: unknown;
  sealed: unknown;
  helper: unknown;
  dronePub: Buffer;
}

function loadBundle(path: string): Bundle {
  return JSON.parse(readFileSync(path, "utf8"), reviveBuffers) as Bundle;
}

function provision(a: Args): void {
  const droneId = a["drone-id"] ?? "drone-alpha";
  const userId = a["user-id"] ?? "alice";
  const cloudKey = generateSigningKey();
  const userKey = generateSigningKey();
  const seed = generatePufSeed(droneId);
  const { droneEcdhPub, sealed, helper } = enrollDrone(seed, droneId);
  const bundle: Bundle = {
    droneId,
    userId,
    cloudKeyPem: cloudKey.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    userKeyPem: userKey.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    pufSeed: seed,
    sealed,
    helper,
    dronePub: droneEcdhPub,
  };
  const out = a.out ?? "e2e-bundle.json";
  writeFileSync(out, JSON.stringify(bundle), { mode: 0o600 });
  console.log(`[provision] wrote ${out} (drone ${droneId}, user ${userId})`);
}

function runCloud(a: Args): void {
  const b = loadBundle(a.bundle ?? "e2e-bundle.json");
  const cloud = new CloudService();
  // Use the provisioned signing key so the drone and the user, which pinned its
  // public half from the bundle, accept this cloud's tokens.
  const priv = createPrivateKey(b.cloudKeyPem);
  (cloud as unknown as { cloudKey: unknown }).cloudKey = {
    privateKey: priv,
    publicKey: createPublicKey(priv),
  };
  const userPub = createPublicKey(createPrivateKey(b.userKeyPem));
  cloud.registerUser({
    userId: b.userId,
    passwordHash: sha256(Buffer.from("e2e", "utf8")).toString("base64"),
    verifyKeyJwk: exportPublicJwk(userPub),
  });
  cloud.registerDrone({
    droneId: b.droneId,
    pubKey: b.dronePub.toString("base64"),
    policy: { allowedUsers: [b.userId] },
  });
  const port = Number(a.port ?? 4000);
  startCloudServer(cloud, port);
  console.log(`[cloud] listening on :${port}`);
}

async function runDrone(a: Args): Promise<void> {
  const b = loadBundle(a.bundle ?? "e2e-bundle.json");
  const server = await wsListen(Number(a.port ?? 4100));
  attachDrone(
    server,
    {
      droneId: b.droneId,
      pufSeed: b.pufSeed as never,
      cloudVerifyKey: createPublicKey(createPrivateKey(b.cloudKeyPem)),
      authorizedUserKeys: new Map([[b.userId, createPublicKey(createPrivateKey(b.userKeyPem))]]),
      onCommand: (pt, reply) => reply(Buffer.concat([Buffer.from("ACK:", "utf8"), pt])),
    },
    b.sealed as never,
    b.helper as never,
  );
  console.log(`[drone] listening on :${server.port}`);
}

function quantile(sorted: number[], q: number): number {
  if (sorted.length === 0) return NaN;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos), hi = Math.ceil(pos);
  return sorted[lo]! + (sorted[hi]! - sorted[lo]!) * (pos - lo);
}

async function runUser(a: Args): Promise<void> {
  const b = loadBundle(a.bundle ?? "e2e-bundle.json");
  const cloudUrl = a.cloud ?? "http://127.0.0.1:4000";
  const droneUrl = a.drone ?? "ws://127.0.0.1:4100";
  const n = Number(a.n ?? 100);
  const gapMs = Number(a["gap-ms"] ?? 200);
  const addMs = Number(a["add-ms"] ?? 0);
  const link = a.link ?? "unspecified";
  const identity: UserIdentity = {
    userId: b.userId,
    signingKey: createPrivateKey(b.userKeyPem),
    pinnedDrones: new Map([[b.droneId, b.dronePub]]),
    cloudVerifyKey: createPublicKey(createPrivateKey(b.cloudKeyPem)),
  };
  const rows: string[] = ["i,link,connect_ms,handshake_ms,total_ms,ok"];
  const totals: number[] = [];
  const handshakes: number[] = [];
  let failures = 0;
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    let t1 = t0, t2 = t0, ok = 1;
    try {
      const transport = await wsConnect(droneUrl);
      t1 = performance.now();
      // Timed span: authorization request to the cloud, token check, hello,
      // finish, ack; returns once the session keys are installed.
      const session = await runUserHandshake({
        identity,
        droneId: b.droneId,
        cloud: httpCloudClient(cloudUrl),
        link: transport,
      });
      t2 = performance.now();
      session.close();
    } catch (e) {
      ok = 0; failures++; t2 = performance.now();
      console.error(`[user] handshake ${i} failed: ${(e as Error).message}`);
    }
    const connect = t1 - t0, hs = t2 - t1, total = t2 - t0;
    rows.push(`${i},${link},${connect.toFixed(3)},${hs.toFixed(3)},${total.toFixed(3)},${ok}`);
    if (ok) { totals.push(total); handshakes.push(hs); }
    if (gapMs > 0) await new Promise((r) => setTimeout(r, gapMs));
  }
  const out = a.out ?? "e2e-handshake.csv";
  writeFileSync(out, rows.join("\n") + "\n");
  const summarize = (name: string, xs: number[]) => {
    const s = [...xs].sort((x, y) => x - y);
    const mean = s.reduce((p, c) => p + c, 0) / (s.length || 1);
    console.log(
      `[user] ${name}: n=${s.length} median=${quantile(s, 0.5).toFixed(2)} ms ` +
      `p95=${quantile(s, 0.95).toFixed(2)} ms mean=${mean.toFixed(2)} ms ` +
      `min=${(s[0] ?? NaN).toFixed(2)} ms max=${(s[s.length - 1] ?? NaN).toFixed(2)} ms`,
    );
  };
  console.log(`[user] link=${link} cloud=${cloudUrl} drone=${droneUrl} failures=${failures}/${n}`);
  summarize("handshake (authorize+hello+finish+ack)", handshakes);
  summarize("total (transport connect + handshake)", totals);
  if (addMs > 0) summarize(`handshake + ${addMs} ms KEK regeneration`, handshakes.map((x) => x + addMs));
  console.log(`[user] wrote ${out}`);
}

const [role, ...rest] = process.argv.slice(2);
const args = parseArgs(rest);
switch (role) {
  case "provision": provision(args); break;
  case "cloud": runCloud(args); break;
  case "drone": void runDrone(args); break;
  case "user": void runUser(args).catch((e) => { console.error(e); process.exit(1); });
    break;
  default:
    console.error("usage: e2e-handshake.ts provision|cloud|drone|user [--options]; see the header comment");
    process.exit(2);
}
