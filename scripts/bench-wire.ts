// Byte, operation, and storage accounting for one LiteZero session.
//
//   * Message sizes: the JSON encoding actually sent by the reference
//     implementation (measured on a tapped in-process transport) and two
//     computed lower bounds from spec/litezero-v1.json: the same fields in a
//     plain binary framing (uncompressed points, DER signatures, canonical
//     JSON token), and a compact framing (compressed 49-byte points, raw
//     96-byte signatures, binary token fields).
//   * Operation counts per party for one authorized handshake and for one
//     in-band rekey, measured with the counted primitives (enableOpCounting)
//     and compared against the table claimed in the paper; the script fails
//     on any drift so the paper cannot silently go stale.
//   * Non-volatile and bounded RAM storage per party from the spec lengths
//     and the configured bounds.
//
// Output: out/wire-accounting.json, out/wire-sizes.tex, out/op-counts.tex, out/storage.tex
//
// --render-only rewrites out/storage.tex from the stored out/wire-accounting.json
// without a new capture (the DER signature lengths, and so the JSON sizes, vary
// from capture to capture).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { bootstrap, type Harness } from "../src/scenarios/bootstrap.ts";
import { runUserHandshake, type CloudClient } from "../src/services/user.ts";
import { canonicalToken } from "../src/protocol/litezero.ts";
import { enableOpCounting, opCounts } from "../src/crypto/primitives.ts";
import { tapTransport } from "../src/attacks/_tap.ts";
import { MAX_PENDING_HANDSHAKES, MAX_SEEN_HELLO_NONCES, SESSION_REPLAY_WINDOW } from "../src/config.ts";
import type { SignedAuthToken } from "../src/protocol/messages.ts";

const spec = JSON.parse(readFileSync("spec/litezero-v1.json", "utf8"));
const LEN = spec.lengths as Record<string, number>;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const PAYLOAD_BYTES = 44; // a typical MAVLink v2 ATTITUDE frame (12-byte header, 28-byte payload, 2-byte CRC, 2 bytes slack)

/* --------------------------- message sizes ---------------------------- */

interface Captured { m1: number; m2: number; hello: number; finish: number; ack: number; data: number[]; rekey: number[]; tokenJson: number; sigs: number[] }

async function captureSizes(h: Harness): Promise<Captured> {
  const cap: Captured = { m1: 0, m2: 0, hello: 0, finish: 0, ack: 0, data: [], rekey: [], tokenJson: 0, sigs: [] };
  const cloud: CloudClient = {
    async authorize(req) {
      cap.m1 = Buffer.byteLength(JSON.stringify(req));
      const r: SignedAuthToken = h.cloud.authorize(req);
      cap.m2 = Buffer.byteLength(JSON.stringify(r));
      cap.tokenJson = canonicalToken(r.token).length;
      cap.sigs.push(Buffer.from(r.cloudSig, "base64").length, Buffer.from(req.userSig, "base64").length);
      return r;
    },
  };
  let phase: "hs" | "data" | "rekey" = "hs";
  const link = tapTransport(h.connectToDrone(), (m) => {
    const n = Buffer.byteLength(m);
    let kind = "";
    try { kind = JSON.parse(m).kind; } catch { return; }
    if (kind === "hello") { cap.hello = n; cap.sigs.push(Buffer.from(JSON.parse(m).userSig, "base64").length); }
    else if (kind === "finish") cap.finish = n;
    else if (kind === "ack") cap.ack = n;
    else if (kind === "data") (phase === "rekey" ? cap.rekey : cap.data).push(n);
  });
  const s = await runUserHandshake({ identity: h.userIdentity, droneId: h.droneId, cloud, link });
  phase = "data";
  await s.send(Buffer.alloc(PAYLOAD_BYTES, 0x5a));
  await sleep(30);
  phase = "rekey";
  await s.rekey();
  await sleep(30);
  s.close();
  return cap;
}

function fieldBytes(f: { bytes?: number | string; type?: string }, mode: "binary" | "compact", ctx: { tokenJson: number; sigDer: number }): number {
  if (typeof f.bytes === "number") return f.bytes;
  if (f.bytes === "sig") return mode === "compact" ? LEN.sig_raw : ctx.sigDer;
  if (f.bytes === "point") return mode === "compact" ? LEN.point_compressed : LEN.point;
  if (f.type === "string") return f.type && (f as { name?: string }).name === "userId" ? 5 : 11; // "alice", "drone-alpha"
  if (f.type === "token") return mode === "compact" ? tokenBytes("compact", ctx) : ctx.tokenJson;
  if (f.type === "payload") return PAYLOAD_BYTES;
  return 0; // convenience copies are not counted in either bound
}
function tokenBytes(mode: "binary" | "compact", ctx: { tokenJson: number; sigDer: number }): number {
  if (mode === "binary") return ctx.tokenJson;
  let n = 0;
  for (const f of spec.token_fields as Array<{ name: string; bytes?: number | string; type?: string; note?: string }>) {
    if (f.name === "userId") n += 5;
    else if (f.name === "droneId") n += 11;
    else if (f.name === "policy") n += "control,telemetry".length;
    else n += fieldBytes(f, mode, ctx);
  }
  return n;
}

/* ---------------------------- op counts ------------------------------- */

const CLAIMED_HANDSHAKE: Record<string, number> = {
  "cloud:sha384": 1, "cloud:ecdsa_verify": 1, "cloud:ecdsa_sign": 1,
  "user:sha384": 3, "user:ecdsa_sign": 2, "user:ecdsa_verify": 1, "user:ecdh_keygen": 1, "user:point_check": 3, "user:ecdh": 2, "user:hkdf": 3, "user:hmac": 2,
  "drone:sha384": 2, "drone:ecdsa_verify": 2, "drone:point_check": 1, "drone:aes_gcm_open": 2, "drone:ecdh_keygen": 1, "drone:ecdh": 2, "drone:hkdf": 3, "drone:hmac": 2,
  "puf:puf_regenerate": 1, "puf:hkdf": 2, "puf:hmac": 1,
};
const CLAIMED_REKEY: Record<string, number> = {
  "user:ecdh_keygen": 1, "user:aes_gcm_seal": 1, "user:aes_gcm_open": 1, "user:point_check": 2, "user:ecdh": 1, "user:hkdf": 3,
  "drone:aes_gcm_open": 1, "drone:point_check": 1, "drone:ecdh_keygen": 1, "drone:ecdh": 1, "drone:hkdf": 3, "drone:aes_gcm_seal": 1,
};

function diffCounts(claimed: Record<string, number>, actual: Record<string, number>): string[] {
  const keys = new Set([...Object.keys(claimed), ...Object.keys(actual)]);
  const out: string[] = [];
  for (const k of [...keys].sort()) if ((claimed[k] ?? 0) !== (actual[k] ?? 0)) out.push(`${k}: claimed ${claimed[k] ?? 0}, measured ${actual[k] ?? 0}`);
  return out;
}

async function countOps(h: Harness): Promise<{ handshake: Record<string, number>; rekey: Record<string, number> }> {
  enableOpCounting(true);
  const s = await runUserHandshake({ identity: h.userIdentity, droneId: h.droneId, cloud: h.cloudClient, link: h.connectToDrone() });
  await sleep(20);
  const handshake = opCounts();
  enableOpCounting(true);
  await s.rekey();
  await sleep(20);
  const rekey = opCounts();
  enableOpCounting(false);
  s.close();
  return { handshake, rekey };
}

/* ------------------------------ storage ------------------------------- */

function storage(): Record<string, Record<string, number | string>> {
  const helper = LEN.helper_challenge + LEN.helper_sketch + LEN.helper_salt + LEN.helper_tag;
  // One half-open handshake, field by field (PendingSession, pendingKm, pendingTranscript in
  // src/services/drone.ts): kU2D, kD2U, K_m, the transcript hash (one shared buffer), the
  // expiry, and the fixture's user identifier and scope, which vary with the deployment.
  const halfOpen = 2 * 32 + LEN.mac_key + LEN.transcript + 8 + 5 /* alice */ + 17 /* control,telemetry */;
  const droneNv = LEN.sealed_record_kw + LEN.sealed_record_dD + helper + 11 /* droneId */ + LEN.point /* vk_C */ + LEN.point /* one pinned vk_U */;
  return {
    drone: {
      sealed_records_bytes: LEN.sealed_record_kw + LEN.sealed_record_dD, helper_data_bytes: helper, pinned_keys_bytes: 2 * LEN.point, nonvolatile_total_bytes: droneNv,
      nonce_cache_max_entries: MAX_SEEN_HELLO_NONCES, nonce_cache_bound_bytes: MAX_SEEN_HELLO_NONCES * (24 + 8),
      half_open_max: MAX_PENDING_HANDSHAKES, half_open_bound_bytes: MAX_PENDING_HANDSHAKES * halfOpen,
      replay_window_entries: SESSION_REPLAY_WINDOW, session_keys_bytes: 2 * 32,
    },
    user: { signing_key_bytes: LEN.scalar, cloud_key_bytes: LEN.point, pinned_drone_key_bytes: LEN.point, owner_cert_bytes: LEN.sig_raw, nonvolatile_total_bytes: LEN.scalar + 2 * LEN.point + LEN.sig_raw, session_keys_bytes: 2 * 32 },
    cloud: { signing_key_bytes: LEN.scalar, per_user_bytes: LEN.point + 5, per_drone_bytes: LEN.point + 11 + 5, secrets_of_endpoints_bytes: 0 },
  };
}

/* Raw state bytes under the stated assumptions (spec lengths, config bounds, one
 * pinned peer): a logical accounting of the protocol state, not a measured memory
 * footprint. The RAM figure is the sum of the two bounded caches it names. */
function storageTable(st: ReturnType<typeof storage>, origin: string): string {
  const d = st.drone as Record<string, number>, u = st.user as Record<string, number>, c = st.cloud as Record<string, number>;
  const nonceEntry = d.nonce_cache_bound_bytes / d.nonce_cache_max_entries;
  const halfOpenEntry = d.half_open_bound_bytes / d.half_open_max;
  return `% ${origin} from spec/litezero-v1.json and config.ts.
\\begin{tabular}{@{}p{2.3cm}rp{4.9cm}@{}}
\\toprule
Party & Bytes & Contents \\\\ \\midrule
Drone, non-volatile & ${d.nonvolatile_total_bytes} & $b_W$ (${LEN.sealed_record_kw} B), $b_D$ (${LEN.sealed_record_dD} B), $h_D$ (${d.helper_data_bytes} B), $\\mathit{droneId}$, $\\mathit{vk}_C$, one pinned $\\mathit{vk}_U$ \\\\
Drone, RAM caches & $\\le$${d.nonce_cache_bound_bytes + d.half_open_bound_bytes} & nonce cache $\\le$${d.nonce_cache_max_entries}$\\times$${nonceEntry} B plus half-open handshakes $\\le$${d.half_open_max}$\\times$${halfOpenEntry} B (two 32 B keys, $K_m$, $\\mathit{tr}$, 8 B expiry, and the 22 B identifier and scope of the fixture); not counted: replay window (${d.replay_window_entries} entries), ${d.session_keys_bytes} B session keys \\\\
User, non-volatile & ${u.nonvolatile_total_bytes} & $\\mathit{sk}_U$, $\\mathit{vk}_C$, one pinned $Q_D$ with its owner certificate \\\\
Cloud, per principal & ${c.per_user_bytes} / ${c.per_drone_bytes} & public $\\mathit{vk}_U$ / $Q_D$ and policy; no endpoint secret (token signing uses the protected $\\mathit{sk}_C$) \\\\
\\bottomrule
\\end{tabular}
`;
}

/* -------------------------------- main -------------------------------- */

async function main(): Promise<void> {
  const h = await bootstrap();
  const cap = await captureSizes(h);
  const sigDer = Math.round(cap.sigs.reduce((a, b) => a + b, 0) / cap.sigs.length);
  const ctx = { tokenJson: cap.tokenJson, sigDer };
  const bounds = (spec.messages as Array<{ id: string; name: string; dir: string; fields: Array<{ name: string; bytes?: number | string; type?: string }> }>).map((m) => ({
    id: m.id, name: m.name, dir: m.dir,
    binary: m.fields.reduce((s, f) => s + fieldBytes(f, "binary", ctx), 0),
    compact: m.fields.reduce((s, f) => s + fieldBytes(f, "compact", ctx), 0),
  }));
  const measured: Record<string, number> = { M1: cap.m1, M2: cap.m2, M3: cap.hello, M4: cap.finish, M5: cap.ack, D: cap.data[0] ?? 0 };
  const hsJson = cap.m1 + cap.m2 + cap.hello + cap.finish + cap.ack;
  const hsBinary = bounds.filter((b) => b.id !== "D").reduce((s, b) => s + b.binary, 0);
  const hsCompact = bounds.filter((b) => b.id !== "D").reduce((s, b) => s + b.compact, 0);

  const ops = await countOps(h);
  await h.shutdown();
  const driftHs = diffCounts(CLAIMED_HANDSHAKE, ops.handshake);
  const driftRk = diffCounts(CLAIMED_REKEY, ops.rekey);

  const st = storage();
  const result = {
    generated: new Date().toISOString(),
    payloadBytes: PAYLOAD_BYTES, tokenCanonicalJsonBytes: cap.tokenJson, derSignatureBytesMean: sigDer,
    messages: bounds.map((b) => ({ ...b, jsonMeasured: measured[b.id] })),
    handshakeTotals: { json: hsJson, binary: hsBinary, compact: hsCompact },
    dataFrame: { jsonMeasured: cap.data, rekeyFramesJson: cap.rekey },
    opCounts: ops, claimed: { handshake: CLAIMED_HANDSHAKE, rekey: CLAIMED_REKEY }, drift: { handshake: driftHs, rekey: driftRk },
    storage: st,
  };
  mkdirSync("out", { recursive: true });
  writeFileSync("out/wire-accounting.json", JSON.stringify(result, null, 2));

  // LaTeX: message sizes
  const sizesTex = `% Generated by scripts/bench-wire.ts on ${result.generated}. JSON = bytes actually sent by the reference implementation; binary = same fields in a plain binary framing (uncompressed points, DER signatures, canonical JSON token); compact = compressed points, raw 96-byte signatures, binary token fields. Convenience copies (cloud key JWK, duplicate Q_D) excluded from both bounds.
\\begin{tabular}{@{}llrrr@{}}
\\toprule
Message & Direction & JSON (B) & Binary (B) & Compact (B) \\\\ \\midrule
${bounds.filter((b) => b.id !== "D").map((b) => `${b.id} ${b.name} & $${b.dir.replace("U->C", "U\\to C").replace("C->U", "C\\to U").replace("U->D", "U\\to D").replace("D->U", "D\\to U")}$ & ${measured[b.id]} & ${b.binary} & ${b.compact} \\\\`).join("\n")}
\\midrule
Handshake total (M1--M5) & & ${hsJson} & ${hsBinary} & ${hsCompact} \\\\
Data frame (${PAYLOAD_BYTES}-byte payload) & either & ${cap.data[0] ?? 0} & ${bounds.find((b) => b.id === "D")!.binary} & ${bounds.find((b) => b.id === "D")!.compact} \\\\
\\bottomrule
\\end{tabular}
`;
  writeFileSync("out/wire-sizes.tex", sizesTex);

  // LaTeX: op counts (handshake), columns cloud / user / drone (drone includes PUF-internal ops in parentheses)
  const opsOrder: Array<[string, string]> = [["ecdsa_sign", "ECDSA sign"], ["ecdsa_verify", "ECDSA verify"], ["ecdh_keygen", "ECDH key generation"], ["ecdh", "ECDH scalar multiplication"], ["point_check", "Point validation"], ["sha384", "SHA-384"], ["hkdf", "HKDF-SHA384"], ["hmac", "HMAC-SHA384"], ["aes_gcm_open", "AES-256-GCM open (unseal)"], ["puf_regenerate", "PUF regeneration"]];
  const cell = (party: string, op: string) => ops.handshake[`${party}:${op}`] ?? 0;
  const droneCell = (op: string) => { const d = cell("drone", op); const p = cell("puf", op); return p ? `${d} (+${p})` : `${d}`; };
  const opsTex = `% Generated by scripts/bench-wire.ts on ${result.generated}; measured with counted primitives on one authorized handshake. Drone column: handshake ops, plus in parentheses the ops inside PUF regeneration (seeded extractor and helper tag).
\\begin{tabular}{@{}lccc@{}}
\\toprule
Operation & Cloud & User & Drone \\\\ \\midrule
${opsOrder.map(([op, label]) => `${label} & ${cell("cloud", op) || "--"} & ${cell("user", op) || "--"} & ${droneCell(op) === "0" ? "--" : droneCell(op)} \\\\`).join("\n")}
\\bottomrule
\\end{tabular}
`;
  writeFileSync("out/op-counts.tex", opsTex);

  writeFileSync("out/storage.tex", storageTable(st, `Generated by scripts/bench-wire.ts on ${result.generated}`));

  console.log(`[wire] JSON bytes M1..M5 = ${[cap.m1, cap.m2, cap.hello, cap.finish, cap.ack].join("/")} (total ${hsJson}); binary ${hsBinary}; compact ${hsCompact}; data frame ${cap.data[0]} B for ${PAYLOAD_BYTES} B payload; token JSON ${cap.tokenJson} B; DER sig mean ${sigDer} B`);
  console.log(`[wire] handshake ops: ${JSON.stringify(ops.handshake)}`);
  console.log(`[wire] rekey ops: ${JSON.stringify(ops.rekey)}`);
  console.log(`[wire] wrote out/wire-accounting.json, out/wire-sizes.tex, out/op-counts.tex, out/storage.tex`);
  if (driftHs.length || driftRk.length) {
    console.error(`[wire] OP-COUNT DRIFT vs the claimed table:\n  handshake: ${driftHs.join("; ") || "none"}\n  rekey: ${driftRk.join("; ") || "none"}`);
    process.exit(1);
  }
  console.log("[wire] op counts match the claimed table");
}

function renderOnly(): void {
  const stored = JSON.parse(readFileSync("out/wire-accounting.json", "utf8"));
  const st = storage();
  if (JSON.stringify(st) !== JSON.stringify(stored.storage)) {
    console.error("[wire] the storage accounting differs from out/wire-accounting.json: run the full script");
    process.exit(1);
  }
  writeFileSync("out/storage.tex", storageTable(st, `Rendered by scripts/bench-wire.ts --render-only from out/wire-accounting.json (accounting of ${stored.generated})`));
  console.log("[wire] wrote out/storage.tex from the stored accounting");
}

if (process.argv.includes("--render-only")) renderOnly();
else main().catch((e) => { console.error(e); process.exit(1); });
